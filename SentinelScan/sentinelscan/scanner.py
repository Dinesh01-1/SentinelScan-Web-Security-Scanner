from .http_scanner import fetch
from .headers import analyze_headers
from .cookies import analyze_cookies
from .cors import analyze_cors
from .forms import analyze_forms
from .security_checks import analyze_transport, analyze_common_exposure
from .risk import summarize

def scan(target):
    response = fetch(target)

    findings = []
    findings.extend(analyze_transport(response, target))
    findings.extend(analyze_headers(response))
    findings.extend(analyze_cookies(response))
    findings.extend(analyze_cors(response))
    findings.extend(analyze_forms(response))
    findings.extend(analyze_common_exposure(response))

    return response, findings, summarize(findings)
