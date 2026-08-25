from .models import Finding

def analyze_cors(response):
    findings = []
    origin = response.headers.get("Access-Control-Allow-Origin")

    if origin == "*":
        findings.append(Finding(
            name="Permissive CORS Policy",
            category="CORS",
            severity="MEDIUM",
            score=5.0,
            description="The server allows cross-origin requests from any origin.",
            evidence="Access-Control-Allow-Origin: *",
            recommendation="Restrict allowed origins to trusted origins when unrestricted cross-origin access is unnecessary.",
            url=response.url,
            cwe="CWE-942",
        ))
    return findings
