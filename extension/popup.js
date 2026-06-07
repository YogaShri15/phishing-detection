chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
    let currentUrl = tabs[0].url;

    fetch('http://127.0.0.1:5000/api/check_url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: currentUrl })
    })
    .then(res => res.json())
    .then(data => {
        const statusEl = document.getElementById('status');

        if (data.result === 'phishing') {
            statusEl.innerHTML = `⚠️ Phishing Website!`;
            statusEl.className = "result phishing";
        } else if (data.result === 'safe') {
            statusEl.innerHTML = `✅ Safe Website`;
            statusEl.className = "result legitimate";
        } else {
            statusEl.textContent = "Unknown result.";
        }
    })
    .catch(() => {
        document.getElementById('status').textContent = "Error checking site.";
    });
});
