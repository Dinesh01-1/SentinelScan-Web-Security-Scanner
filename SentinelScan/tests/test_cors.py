from types import SimpleNamespace
from sentinelscan.cors import analyze_cors

def test_wildcard_cors():
    response = SimpleNamespace(
        headers={"Access-Control-Allow-Origin": "*"},
        url="http://example.test"
    )
    findings = analyze_cors(response)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
