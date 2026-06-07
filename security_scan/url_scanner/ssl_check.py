"""SSL/TLS certificate validity and expiry checks."""

import datetime
import socket
import ssl
from typing import Optional
from urllib.parse import urlparse

from ..models import Finding, Severity

WARN_DAYS = 30
CRITICAL_DAYS = 7


def _get_cert_info(hostname: str, port: int, timeout: int) -> Optional[dict]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {"_error": f"Certificate verification failed: {exc}"}
    except ssl.SSLError as exc:
        return {"_error": f"SSL error: {exc}"}
    except (socket.timeout, socket.gaierror, ConnectionRefusedError) as exc:
        return {"_error": f"Connection error: {exc}"}


def scan_ssl(url: str, timeout: int = 10) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)

    if parsed.scheme != "https":
        findings.append(
            Finding(
                check_name="SSL/TLS",
                severity=Severity.FAIL,
                description="URL does not use HTTPS",
                detail="The target is being accessed over plain HTTP — all traffic is unencrypted.",
                remediation=(
                    "Obtain an SSL/TLS certificate (free via Let's Encrypt) and redirect all HTTP "
                    "traffic to HTTPS. Ensure HSTS is configured after migration."
                ),
            )
        )
        return findings

    hostname = parsed.hostname
    port = parsed.port or 443

    cert = _get_cert_info(hostname, port, timeout)
    if cert is None:
        findings.append(
            Finding(
                check_name="SSL/TLS",
                severity=Severity.WARN,
                description="Could not retrieve SSL certificate information",
            )
        )
        return findings

    if "_error" in cert:
        findings.append(
            Finding(
                check_name="SSL/TLS: Certificate Validity",
                severity=Severity.FAIL,
                description="SSL certificate is invalid or untrusted",
                detail=cert["_error"],
                remediation=(
                    "Obtain a valid certificate from a trusted CA (e.g., Let's Encrypt, DigiCert).\n"
                    "Ensure the certificate chain is complete and not self-signed in production."
                ),
            )
        )
        return findings

    findings.append(
        Finding(
            check_name="SSL/TLS: Certificate Validity",
            severity=Severity.PASS,
            description="SSL certificate is valid and trusted",
        )
    )

    not_after_str = cert.get("notAfter", "")
    if not_after_str:
        try:
            expiry = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
            now = datetime.datetime.utcnow()
            days_left = (expiry - now).days

            if days_left < 0:
                findings.append(
                    Finding(
                        check_name="SSL/TLS: Certificate Expiry",
                        severity=Severity.FAIL,
                        description=f"SSL certificate EXPIRED {abs(days_left)} day(s) ago",
                        detail=f"Expired on: {expiry.strftime('%Y-%m-%d')}",
                        remediation=(
                            "Renew the SSL certificate immediately."
                            " Use auto-renewal (certbot --renew) to prevent future lapses."
                        ),
                    )
                )
            elif days_left <= CRITICAL_DAYS:
                findings.append(
                    Finding(
                        check_name="SSL/TLS: Certificate Expiry",
                        severity=Severity.FAIL,
                        description=f"SSL certificate expires in {days_left} day(s) — critical",
                        detail=f"Expiry date: {expiry.strftime('%Y-%m-%d')}",
                        remediation=("Renew the certificate immediately. Set up auto-renewal to avoid disruption."),
                    )
                )
            elif days_left <= WARN_DAYS:
                findings.append(
                    Finding(
                        check_name="SSL/TLS: Certificate Expiry",
                        severity=Severity.WARN,
                        description=f"SSL certificate expires in {days_left} day(s)",
                        detail=f"Expiry date: {expiry.strftime('%Y-%m-%d')}",
                        remediation=(
                            "Renew the certificate soon."
                            " Consider enabling auto-renewal with certbot or your CA's ACME client."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_name="SSL/TLS: Certificate Expiry",
                        severity=Severity.PASS,
                        description=f"SSL certificate valid for {days_left} more day(s)",
                        detail=f"Expiry date: {expiry.strftime('%Y-%m-%d')}",
                    )
                )
        except ValueError:
            findings.append(
                Finding(
                    check_name="SSL/TLS: Certificate Expiry",
                    severity=Severity.WARN,
                    description="Could not parse certificate expiry date",
                    detail=f"Raw value: {not_after_str}",
                )
            )

    issuer = dict(x[0] for x in cert.get("issuer", []))
    san = [v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"]

    if hostname not in san and f"*.{'.'.join(hostname.split('.')[1:])}" not in san:
        findings.append(
            Finding(
                check_name="SSL/TLS: Hostname Match",
                severity=Severity.FAIL,
                description=f"Certificate does not cover hostname '{hostname}'",
                detail=f"SANs in cert: {', '.join(san) if san else 'none'}",
                remediation=(
                    "Obtain a certificate that includes the correct hostname in its Subject Alternative Name list."
                ),
            )
        )
    else:
        findings.append(
            Finding(
                check_name="SSL/TLS: Hostname Match",
                severity=Severity.PASS,
                description=f"Certificate hostname matches '{hostname}'",
                detail=f"Issued by: {issuer.get('organizationName', issuer.get('commonName', 'Unknown'))}",
            )
        )

    return findings
