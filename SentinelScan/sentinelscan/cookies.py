from .models import Finding

def analyze_cookies(response):
    findings = []
    cookies = response.cookies

    for cookie in cookies:
        rest = {k.lower(): v for k, v in cookie._rest.items()}
        secure = cookie.secure
        httponly = "httponly" in rest
        samesite = rest.get("samesite")

        if not secure:
            findings.append(Finding(
                name=f"Insecure Cookie: {cookie.name}",
                category="Cookie Security",
                severity="MEDIUM",
                score=5.0,
                description="The cookie is not marked Secure.",
                evidence=f"Cookie {cookie.name} lacks the Secure attribute.",
                recommendation="Set Secure on cookies that should only travel over HTTPS.",
                url=response.url,
                cwe="CWE-614",
            ))

        if not httponly:
            findings.append(Finding(
                name=f"HttpOnly Missing: {cookie.name}",
                category="Cookie Security",
                severity="MEDIUM",
                score=5.0,
                description="The cookie is accessible to client-side scripts.",
                evidence=f"Cookie {cookie.name} lacks the HttpOnly attribute.",
                recommendation="Set HttpOnly for session/authentication cookies unless script access is required.",
                url=response.url,
                cwe="CWE-1004",
            ))

        if not samesite:
            findings.append(Finding(
                name=f"SameSite Missing: {cookie.name}",
                category="Cookie Security",
                severity="LOW",
                score=2.0,
                description="The cookie does not explicitly declare SameSite behavior.",
                evidence=f"Cookie {cookie.name} has no SameSite attribute.",
                recommendation="Set an appropriate SameSite value such as Lax or Strict.",
                url=response.url,
                cwe="CWE-1275",
            ))
    return findings
