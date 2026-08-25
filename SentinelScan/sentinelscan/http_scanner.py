import requests

DEFAULT_TIMEOUT = 10

def fetch(url, timeout=DEFAULT_TIMEOUT):
    headers = {
        "User-Agent": "SentinelScan/1.0 (authorized-security-testing)"
    }
    return requests.get(
        url,
        headers=headers,
        timeout=timeout,
        allow_redirects=True,
        verify=True,
    )

def check_https(url):
    return url.lower().startswith("https://")
