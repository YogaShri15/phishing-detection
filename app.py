from flask import Flask, render_template, request, redirect, url_for, flash, send_file, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import joblib
import pandas as pd
import numpy as np
import io
import os
from datetime import datetime
from urllib.parse import urlparse
import tldextract
import whois
import ipaddress
import requests
from base64 import urlsafe_b64encode
import virustotal_python
from dotenv import load_dotenv

app = Flask(__name__)
CORS(app)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

# ===== DATABASE MODELS =====
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(50), nullable=False)
    history = db.relationship('History', backref='user', lazy=True)

class History(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(500), nullable=False)
    verdict = db.Column(db.String(50), nullable=False)
    confidence = db.Column(db.String(50), nullable=False)
    date = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

with app.app_context():
    db.create_all()

# ===== LOAD MODEL =====
model = joblib.load('phishing_model.pkl')
scaler = joblib.load('scaler.pkl')

# ===== LOGIN MANAGER =====
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ===== LEGIT DOMAINS =====
LEGIT_DOMAINS_FILE = './data/legit_domains.txt'
def load_legit_domains(filepath):
    try:
        with open(filepath, 'r') as f:
            return set(line.strip().lower().replace('https://', '').replace('http://', '') for line in f if line.strip())
    except:
        return set()
LEGIT_DOMAINS = load_legit_domains(LEGIT_DOMAINS_FILE)

HIGH_RISK_TLDS = ['xyz', 'top', 'club', 'site', 'online', 'icu', 'click', 'fit', 'tk', 'ml', 'cf', 'ga', 'gq']

# ===== HELPER FUNCTIONS =====
def is_legit_domain(domain):
    return domain.lower() in LEGIT_DOMAINS

def get_domain_age(domain):
    try:
        domain_info = whois.whois(domain)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        return (datetime.now() - creation_date).days
    except:
        return None

def is_ip_address(url):
    try:
        netloc = urlparse(url).netloc.split(':')[0]
        ipaddress.ip_address(netloc)
        return True
    except:
        return False

def get_redirection_count(url):
    count = 0
    try:
        for _ in range(5):
            response = requests.head(url, allow_redirects=False, timeout=3)
            if 300 <= response.status_code < 400:
                url = response.headers.get('Location', url)
                count += 1
            else:
                break
    except:
        pass
    return count

def is_using_cloudflare(url):
    try:
        response = requests.head(url, timeout=3)
        headers = response.headers
        return ('cloudflare' in headers.get('Server', '').lower() or
                'CF-RAY' in headers or 'CF-Cache-Status' in headers)
    except:
        return False

def check_url_with_virustotal(url):
    load_dotenv()
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        return None
    try:
        with virustotal_python.Virustotal(api_key) as vtotal:
            url_id = urlsafe_b64encode(url.encode()).decode().strip("=")
            report = vtotal.request(f"urls/{url_id}")
            data = report.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            scan_ts = data.get("data", {}).get("attributes", {}).get("last_analysis_date", 0)
            scan_date = datetime.fromtimestamp(scan_ts).strftime("%Y-%m-%d %H:%M:%S") if scan_ts else "Unknown"
            return {
                "found": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "total_scans": sum(stats.values()),
                "scan_date": scan_date
            }
    except:
        return None

# ===== FEATURE EXTRACTION =====
def extract_features(url):
    parsed = urlparse(url)
    tld_ext = tldextract.extract(url)
    domain = f"{tld_ext.domain}.{tld_ext.suffix}"

    url_length = len(url)
    n_slash = url.count('/')
    n_question = url.count('?')
    n_equal = url.count('=')
    n_at = url.count('@')
    n_and = url.count('&')
    n_excl = url.count('!')
    n_ast = url.count('*')
    n_hash = url.count('#')
    n_percent = url.count('%')
    dots_per_length = url.count('.') / (url_length + 1)
    hyphens_per_length = url.count('-') / (url_length + 1)
    is_long_url = 1 if url_length > 200 else 0
    has_many_dots = 1 if url.count('.') > 4 else 0
    has_ssl = 1 if url.startswith('https') else 0
    special_char_density = (n_slash + n_question + n_equal + n_at + n_and +
                            n_excl + n_ast + n_hash + n_percent) / (url_length + 1)
    suspicious_tld_risk = 1 if tld_ext.suffix in HIGH_RISK_TLDS else 0
    redirects = get_redirection_count(url)
    cloudflare = is_using_cloudflare(url)
    domain_age = get_domain_age(domain) or 0
    risk_score = (is_long_url * 2 + has_many_dots * 1.5 + special_char_density * 2 +
                  redirects * 3 - has_ssl * 2 - cloudflare * 5 - (domain_age / 365))
    url_complexity = url_length * 0.01 + n_slash * 0.5 + n_question * 0.7 + n_equal * 0.7 + n_at * 2

    return [
        url_length, n_slash, n_question, n_equal, n_at, n_and,
        n_excl, n_ast, n_hash, n_percent,
        dots_per_length, hyphens_per_length, is_long_url, has_many_dots,
        has_ssl, cloudflare, special_char_density, suspicious_tld_risk,
        redirects, risk_score, url_complexity
    ], domain

# ===== PREDICT =====
def predict_url(url):
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    features, domain = extract_features(url)
    feature_names = [
        "url_length", "n_slash", "n_questionmark", "n_equal", "n_at", "n_and",
        "n_exclamation", "n_asterisk", "n_hastag", "n_percent", "dots_per_length",
        "hyphens_per_length", "is_long_url", "has_many_dots", "has_ssl",
        "is_cloudflare_protected", "special_char_density", "suspicious_tld_risk",
        "has_redirects", "risk_score", "url_complexity"
    ]
    df = pd.DataFrame([features], columns=feature_names)
    scaled = scaler.transform(df)
    pred = model.predict(scaled)[0]
    conf = np.max(model.predict_proba(scaled))

    if is_legit_domain(domain):
        conf = min(conf + 0.5, 1.0)

    vt_results = check_url_with_virustotal(url)
    if conf < 0.6 and vt_results:
        if vt_results.get("malicious", 0) > 0 or vt_results.get("suspicious", 0) > 0:
            verdict = "Phishing"
        else:
            verdict = "Unknown"
    else:
        verdict = "Phishing" if pred == 1 else "Legitimate"

    return verdict, f"{conf*100:.1f}%", domain, bool(features[14]), is_ip_address(url), vt_results

# ===== ROUTES =====
@app.route('/')
@login_required
def home():
    return render_template('home.html')

@app.route('/detect', methods=['GET', 'POST'])
@login_required
def detect():
    result = None
    if request.method == 'POST':
        url = request.form['url']
        verdict, conf, domain, has_ssl, is_ip, vt = predict_url(url)
        history = History(url=url, verdict=verdict, confidence=conf, user_id=current_user.id)
        db.session.add(history)
        db.session.commit()
        result = {
            "verdict": verdict,
            "confidence": conf,
            "domain": domain,
            "has_ssl": has_ssl,
            "is_ip": is_ip,
            "vt": vt
        }
    return render_template('detect.html', result=result)

# === API for Chrome Extension ===
@app.route('/api/check_url', methods=['POST'])
def api_check_url():
    data = request.get_json()
    url = data.get('url', '')
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    
    verdict, conf, domain, has_ssl, is_ip, vt = predict_url(url)
    result = 'phishing' if verdict.lower() == 'phishing' else 'safe'
    
    # return only safe/phishing
    return jsonify({'url': url, 'result': result})


@app.route('/bulk_detect', methods=['GET', 'POST'])
@login_required
def bulk_detect():
    results = []
    if request.method == 'POST':
        file = request.files['file']
        if file and file.filename.endswith('.csv'):
            df = pd.read_csv(file)
            for url in df.iloc[:, 0]:
                verdict, conf, _, _, _, _ = predict_url(url)
                history = History(url=url, verdict=verdict, confidence=conf, user_id=current_user.id)
                db.session.add(history)
                results.append({"url": url, "verdict": verdict, "confidence": conf})
            db.session.commit()
    return render_template('bulk_detect.html', results=results)

@app.route('/history')
@login_required
def history():
    history_data = History.query.filter_by(user_id=current_user.id).all()
    return render_template('history.html', history=history_data)

@app.route('/export_history')
@login_required
def export_history():
    history_data = History.query.filter_by(user_id=current_user.id).all()
    output = io.StringIO()
    df = pd.DataFrame([(h.url, h.verdict, h.confidence, h.date) for h in history_data],
                      columns=["URL", "Verdict", "Confidence", "Date"])
    df.to_csv(output, index=False)
    output.seek(0)
    return send_file(io.BytesIO(output.getvalue().encode()), mimetype='text/csv',
                     download_name='history.csv', as_attachment=True)

@app.route('/stats')
@login_required
def stats():
    phishing_count = History.query.filter_by(user_id=current_user.id, verdict="Phishing").count()
    legit_count = History.query.filter_by(user_id=current_user.id, verdict="Legitimate").count()
    return render_template('stats.html', phishing_count=phishing_count, legit_count=legit_count)

@app.route('/about')
@login_required
def about():
    return render_template('about.html')

from werkzeug.security import generate_password_hash, check_password_hash

# ===== AUTH ROUTES =====
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('home'))
        else:
            return render_template('login.html', error="Invalid username or password")
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        confirm_password = request.form['confirm_password']

        if password != confirm_password:
            return render_template('register.html', error="Passwords do not match")
        if User.query.filter_by(username=username).first():
            return render_template('register.html', error="Username already exists")

        hashed_password = generate_password_hash(password)
        new_user = User(username=username, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)
