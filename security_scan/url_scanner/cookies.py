"""Check Set-Cookie headers for security best-practices."""

import requests

from ..models import Finding, Severity


def scan_cookies(session: requests.Session, url: str, timeout: int = 10) -> list[Finding]:
    findings: list[Finding] = []

    try:
        response = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.exceptions.ConnectionError:
        return findings
    except requests.exceptions.Timeout:
        return findings

    set_cookie_headers = response.raw.headers.getlist("set-cookie") if hasattr(response.raw.headers, "getlist") else []
    if not set_cookie_headers:
        set_cookie_headers = [v for k, v in response.headers.items() if k.lower() == "set-cookie"]

    if not set_cookie_headers:
        return findings

    for cookie_str in set_cookie_headers:
        cookie_lower = cookie_str.lower()
        name = cookie_str.split("=")[0].strip() if "=" in cookie_str else "unknown"

        has_secure = "secure" in cookie_lower
        has_httponly = "httponly" in cookie_lower
        has_samesite = "samesite" in cookie_lower
        samesite_none = "samesite=none" in cookie_lower

        if not has_secure:
            findings.append(
                Finding(
                    check_name=f"Cookie: {name} — Secure flag missing",
                    severity=Severity.FAIL,
                    description=f"Cookie '{name}' is set without the Secure flag",
                    detail="This cookie can be transmitted over plain HTTP, exposing it to interception.",
                    remediation=f"Add 'Set-Cookie: {name}=...; Secure; HttpOnly; SameSite=Strict'",
                )
            )

        if not has_httponly:
            findings.append(
                Finding(
                    check_name=f"Cookie: {name} — HttpOnly flag missing",
                    severity=Severity.WARN,
                    description=f"Cookie '{name}' is set without the HttpOnly flag",
                    detail="This cookie is accessible to JavaScript, making it vulnerable to XSS-based theft.",
                    remediation=f"Add 'HttpOnly' to the Set-Cookie header for '{name}'.",
                )
            )

        if not has_samesite:
            findings.append(
                Finding(
                    check_name=f"Cookie: {name} — SameSite flag missing",
                    severity=Severity.WARN,
                    description=f"Cookie '{name}' is set without the SameSite flag",
                    detail="Without SameSite, this cookie may be sent on cross-site requests, enabling CSRF.",
                    remediation=f"Add 'SameSite=Strict' (or 'Lax' if cross-site access is needed).",
                )
            )
        elif samesite_none and not has_secure:
            findings.append(
                Finding(
                    check_name=f"Cookie: {name} — SameSite=None without Secure",
                    severity=Severity.WARN,
                    description=f"Cookie '{name}' uses SameSite=None without the Secure flag",
                    detail="SameSite=None requires the Secure flag per browser enforcement rules.",
                    remediation=f"Add 'Secure' flag to '{name}' or change SameSite to Strict/Lax.",
                )
            )

        if has_secure and has_httponly and has_samesite and not (samesite_none and not has_secure):
            findings.append(
                Finding(
                    check_name=f"Cookie: {name}",
                    severity=Severity.PASS,
                    description=f"Cookie '{name}' has all security flags (Secure, HttpOnly, SameSite)",
                    detail=f"Value: {cookie_str[:80]}...",
                )
            )

    return findings
