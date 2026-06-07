"""Detect open redirect vulnerabilities."""

from urllib.parse import parse_qs, urlparse, urlunparse

import requests

from ..models import Finding, Severity

REDIRECT_PARAMS = [
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "return_url",
    "returnurl",
    "next",
    "goto",
    "target",
    "dest",
    "destination",
    "redir",
    "location",
    "back",
    "continue",
    "forward",
    "to",
    "link",
    "from",
    "callback",
    "callback_url",
    "rurl",
    "ref",
]

EXTERNAL_PROBE = "https://example.com"


def _inject_redirect(url: str, param: str, value: str) -> str:
    """Return a URL with <param> set to <value>, preserving other query params."""
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [value]
    new_query = "&".join(f"{k}={v[0]}" for k, v in query.items())
    return urlunparse(parsed._replace(query=new_query))


def scan_redirects(session: requests.Session, url: str, timeout: int = 10) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    try:
        session.get(url, timeout=timeout, allow_redirects=False)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return findings

    query = parse_qs(parsed.query)
    params_present = [p for p in REDIRECT_PARAMS if p in query]

    if not params_present:
        findings.append(
            Finding(
                check_name="Open Redirect",
                severity=Severity.INFO,
                description="No common redirect parameters detected in the URL",
                detail=("Redirect parameters were not found; manual review of redirect logic is still recommended."),
            )
        )
        return findings

    vulnerable_params: list[str] = []
    for param in params_present:
        probe_url = _inject_redirect(url, param, EXTERNAL_PROBE)
        try:
            r = session.get(probe_url, timeout=timeout, allow_redirects=False)
            location = r.headers.get("Location", "")
            if location and not location.startswith(origin) and location.startswith("http"):
                vulnerable_params.append(param)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            continue

    if vulnerable_params:
        findings.append(
            Finding(
                check_name="Open Redirect",
                severity=Severity.FAIL,
                description="Open redirect vulnerability detected",
                detail=(
                    f"Parameters '{', '.join(vulnerable_params)}' accepted an external URL "
                    f"({EXTERNAL_PROBE}) and redirected to it without validation."
                ),
                remediation=(
                    "Validate redirect targets server-side against an allowlist of permitted domains.\n"
                    "Never trust user-supplied redirect URLs. Use relative paths where possible."
                ),
            )
        )
    else:
        findings.append(
            Finding(
                check_name="Open Redirect",
                severity=Severity.PASS,
                description="Redirect parameters present but appear to be validated",
                detail=f"Tested parameters: {', '.join(params_present)}",
            )
        )

    return findings
