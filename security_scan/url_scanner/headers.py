"""Check HTTP response headers for security best-practices."""

import requests

from ..models import Finding, Severity

SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "short": "CSP",
        "severity_missing": Severity.FAIL,
        "description_ok": "Content-Security-Policy header is present",
        "description_missing": "Content-Security-Policy (CSP) header is missing",
        "detail_missing": "CSP prevents XSS and data injection attacks"
        " by controlling which resources browsers may load.",
        "remediation": (
            "Add a Content-Security-Policy header. Example:\n"
            "  Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'"
        ),
    },
    "Strict-Transport-Security": {
        "short": "HSTS",
        "severity_missing": Severity.FAIL,
        "description_ok": "Strict-Transport-Security (HSTS) header is present",
        "description_missing": "Strict-Transport-Security (HSTS) header is missing",
        "detail_missing": "Without HSTS, browsers may connect over plain HTTP, enabling downgrade attacks.",
        "remediation": (
            "Add Strict-Transport-Security header:\n"
            "  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        ),
    },
    "X-Frame-Options": {
        "short": "X-Frame-Options",
        "severity_missing": Severity.WARN,
        "description_ok": "X-Frame-Options header is present (clickjacking protection)",
        "description_missing": "X-Frame-Options header is missing",
        "detail_missing": "Without this header the page can be embedded in iframes, enabling clickjacking attacks.",
        "remediation": (
            "Add X-Frame-Options header:\n"
            "  X-Frame-Options: DENY\n"
            "  (or SAMEORIGIN if you legitimately embed the page in your own frames)"
        ),
    },
    "X-Content-Type-Options": {
        "short": "X-Content-Type-Options",
        "severity_missing": Severity.WARN,
        "description_ok": "X-Content-Type-Options header is present (MIME-sniff protection)",
        "description_missing": "X-Content-Type-Options header is missing",
        "detail_missing": "Browsers may MIME-sniff responses,"
        " which can allow script execution from non-JS content types.",
        "remediation": "Add header: X-Content-Type-Options: nosniff",
    },
    "X-XSS-Protection": {
        "short": "X-XSS-Protection",
        "severity_missing": Severity.INFO,
        "description_ok": "X-XSS-Protection header is present",
        "description_missing": "X-XSS-Protection header is missing (legacy browsers only)",
        "detail_missing": "Older browsers lack built-in XSS filtering without this header."
        " Modern browsers rely on CSP.",
        "remediation": "Add header: X-XSS-Protection: 1; mode=block",
    },
    "Referrer-Policy": {
        "short": "Referrer-Policy",
        "severity_missing": Severity.INFO,
        "description_ok": "Referrer-Policy header is present",
        "description_missing": "Referrer-Policy header is missing",
        "detail_missing": "Without this header, full referrer URLs (including query strings)"
        " may leak to third parties.",
        "remediation": "Add header: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "short": "Permissions-Policy",
        "severity_missing": Severity.INFO,
        "description_ok": "Permissions-Policy header is present",
        "description_missing": "Permissions-Policy header is missing",
        "detail_missing": "Without this header, third-party scripts may access sensitive browser APIs"
        " (camera, geolocation, etc.).",
        "remediation": (
            "Add header to restrict powerful features:\n  Permissions-Policy: geolocation=(), camera=(), microphone=()"
        ),
    },
}


def scan_headers(session: requests.Session, url: str, timeout: int = 10) -> list[Finding]:
    findings: list[Finding] = []

    try:
        response = session.get(url, timeout=timeout, allow_redirects=True)
        headers = {k.lower(): v for k, v in response.headers.items()}
    except requests.exceptions.ConnectionError:
        findings.append(
            Finding(
                check_name="HTTP Connection",
                severity=Severity.FAIL,
                description=f"Could not connect to {url}",
                detail="The host is unreachable or refused the connection.",
                remediation="Verify the URL is reachable and the server is running.",
            )
        )
        return findings
    except requests.exceptions.Timeout:
        findings.append(
            Finding(
                check_name="HTTP Connection",
                severity=Severity.WARN,
                description=f"Request to {url} timed out",
                remediation="Increase the --timeout value or check server performance.",
            )
        )
        return findings

    for header_name, meta in SECURITY_HEADERS.items():
        present = header_name.lower() in headers
        if present:
            value = headers[header_name.lower()]
            findings.append(
                Finding(
                    check_name=f"Header: {meta['short']}",
                    severity=Severity.PASS,
                    description=meta["description_ok"],
                    detail=f"Value: {value}",
                )
            )
        else:
            findings.append(
                Finding(
                    check_name=f"Header: {meta['short']}",
                    severity=meta["severity_missing"],
                    description=meta["description_missing"],
                    detail=meta["detail_missing"],
                    remediation=meta["remediation"],
                )
            )

    server_header = headers.get("server", "")
    if server_header:
        findings.append(
            Finding(
                check_name="Header: Server",
                severity=Severity.WARN,
                description="Server header exposes technology information",
                detail=f"Value: {server_header}",
                remediation="Remove or genericise the Server header in your web server configuration.",
            )
        )
    else:
        findings.append(
            Finding(
                check_name="Header: Server",
                severity=Severity.PASS,
                description="Server header is not exposed",
            )
        )

    x_powered = headers.get("x-powered-by", "")
    if x_powered:
        findings.append(
            Finding(
                check_name="Header: X-Powered-By",
                severity=Severity.WARN,
                description="X-Powered-By header exposes technology stack",
                detail=f"Value: {x_powered}",
                remediation="Remove the X-Powered-By header (e.g., app.disable('x-powered-by') in Express).",
            )
        )

    return findings
