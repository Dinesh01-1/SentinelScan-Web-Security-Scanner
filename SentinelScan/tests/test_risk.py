from sentinelscan.models import Finding
from sentinelscan.risk import summarize

def make(severity, score):
    return Finding(
        name="test", category="test", severity=severity, score=score,
        description="", evidence="", recommendation="", url="http://test"
    )

def test_high_rating():
    result = summarize([make("HIGH", 8)])
    assert result["rating"] == "HIGH"
    assert result["counts"]["HIGH"] == 1

def test_info_rating():
    result = summarize([make("INFO", 0)])
    assert result["rating"] == "INFO"
