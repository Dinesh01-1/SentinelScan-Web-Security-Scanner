from bs4 import BeautifulSoup
from urllib.parse import urljoin
from .models import Finding

def analyze_forms(response):
    findings = []
    soup = BeautifulSoup(response.text, "html.parser")

    for form in soup.find_all("form"):
        action = urljoin(response.url, form.get("action") or response.url)
        method = (form.get("method") or "get").lower()

        if method == "post":
            csrf_like = form.find(
                lambda tag: tag.name == "input" and
                str(tag.get("name", "")).lower() in {
                    "csrf", "csrf_token", "csrftoken", "_csrf", "authenticity_token"
                }
            )
            if not csrf_like:
                findings.append(Finding(
                    name="Potential CSRF Protection Missing",
                    category="Forms",
                    severity="MEDIUM",
                    score=5.0,
                    description="A POST form did not contain a commonly named CSRF token field.",
                    evidence=f"POST form action: {action}",
                    recommendation="Use a framework-supported CSRF protection mechanism and validate tokens server-side.",
                    url=response.url,
                    cwe="CWE-352",
                ))

        for field in form.find_all(["input", "textarea"]):
            field_type = (field.get("type") or "text").lower()
            name = field.get("name") or field.get("id") or ""
            if field_type in {"text", "search", "email", "url", "textarea"} and name:
                # Informational finding only; no active payload is sent.
                findings.append(Finding(
                    name=f"Input Surface Identified: {name}",
                    category="Input Analysis",
                    severity="INFO",
                    score=0.0,
                    description="An input field was identified for manual security review.",
                    evidence=f"Field: {name}; form action: {action}; method: {method.upper()}",
                    recommendation="Validate, encode, and constrain user input server-side. Perform authorized manual testing where appropriate.",
                    url=response.url,
                    cwe=None,
                ))
    return findings
