from types import SimpleNamespace
from sentinelscan.headers import analyze_headers

def test_missing_headers_are_detected():
    response = SimpleNamespace(headers={}, url="http://example.test")
    findings = analyze_headers(response)
    names = {f.name for f in findings}
    assert "Missing Content-Security-Policy" in names
    assert "Missing X-Frame-Options" in names
