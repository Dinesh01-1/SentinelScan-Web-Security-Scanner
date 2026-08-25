from .models import Finding

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "HIGH",
        8.0,
        "Helps restrict executable content and reduces several injection risks.",
        "Configure a restrictive Content-Security-Policy appropriate for the application.",
        "CWE-693",
    ),
    "X-Frame-Options": (
        "MEDIUM",
        5.0,
        "Controls whether the page may be embedded in a frame.",
        "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.",
        "CWE-1021",
    ),
    "X-Content-Type-Options": (
        "LOW",
        3.0,
        "Prevents MIME-type sniffing in supporting browsers.",
        "Set X-Content-Type-Options: nosniff.",
        "CWE-693",
    ),
    "Referrer-Policy": (
        "LOW",
        2.0,
        "Controls how much referrer information is sent with requests.",
        "Set a restrictive Referrer-Policy such as strict-origin-when-cross-origin.",
        "CWE-200",
    ),
}

def analyze_headers(response):
    findings = []
    headers = response.headers

    for header, (severity, score, description, recommendation, cwe) in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append(Finding(
                name=f"Missing {header}",
                category="Security Headers",
                severity=severity,
                score=score,
                description=description,
                evidence=f"{header} header was not present.",
                recommendation=recommendation,
                url=response.url,
                cwe=cwe,
            ))

    server = headers.get("Server")
    powered = headers.get("X-Powered-By")
    if server:
        findings.append(Finding(
            name="Server Header Disclosure",
            category="Information Disclosure",
            severity="LOW",
            score=2.0,
            description="The Server response header exposes server information.",
            evidence=f"Server: {server}",
            recommendation="Minimize unnecessary server/version information in response headers.",
            url=response.url,
            cwe="CWE-200",
        ))
    if powered:
        findings.append(Finding(
            name="Technology Header Disclosure",
            category="Information Disclosure",
            severity="LOW",
            score=2.0,
            description="The X-Powered-By header may disclose framework/runtime details.",
            evidence=f"X-Powered-By: {powered}",
            recommendation="Remove or minimize technology disclosure headers in production.",
            url=response.url,
            cwe="CWE-200",
        ))
    return findings
