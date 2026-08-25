from .models import Finding
from .http_scanner import check_https

def analyze_transport(response, original_url):
    findings = []

    if not check_https(original_url):
        findings.append(Finding(
            name="HTTP Instead of HTTPS",
            category="Transport Security",
            severity="HIGH",
            score=8.0,
            description="The supplied target uses HTTP rather than HTTPS.",
            evidence=f"Target: {original_url}",
            recommendation="Use HTTPS for applications handling credentials, sessions, or sensitive data. Redirect HTTP to HTTPS.",
            url=response.url,
            cwe="CWE-319",
        ))

    if response.url.lower().startswith("http://") and original_url.lower().startswith("https://"):
        findings.append(Finding(
            name="Unexpected HTTPS Downgrade",
            category="Transport Security",
            severity="HIGH",
            score=8.0,
            description="The final URL is HTTP even though the original URL used HTTPS.",
            evidence=f"Final URL: {response.url}",
            recommendation="Ensure HTTPS is preserved throughout redirects.",
            url=response.url,
            cwe="CWE-319",
        ))
    return findings

def analyze_common_exposure(response):
    findings = []
    text = response.text.lower()

    indicators = [
        ("Debug Information Exposure", ["traceback", "stack trace", "debug=true"], "MEDIUM", 5.0),
        ("Possible Source Map Reference", [".js.map"], "LOW", 2.0),
    ]

    for name, needles, severity, score in indicators:
        matched = next((n for n in needles if n in text), None)
        if matched:
            findings.append(Finding(
                name=name,
                category="Information Disclosure",
                severity=severity,
                score=score,
                description="A response contained a string associated with potentially sensitive development information.",
                evidence=f"Matched indicator: {matched}",
                recommendation="Review production responses and avoid exposing debug output or unnecessary development artifacts.",
                url=response.url,
                cwe="CWE-200",
            ))
    return findings
