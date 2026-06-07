"""CLI entry point for marshmallow-security-scan."""

import sys
import time

import click
import requests

from .dir_scanner import scan_deprecated_functions, scan_secrets
from .models import Report, Severity
from .reporter import export_json, print_banner, print_report
from .url_scanner import scan_exposed_files, scan_headers, scan_redirects, scan_ssl

_SEVERITY_ORDER = [Severity.INFO, Severity.PASS, Severity.WARN, Severity.FAIL]
_SEVERITY_CHOICES = click.Choice(["INFO", "PASS", "WARN", "FAIL"], case_sensitive=False)


def _filter_findings(report: Report, min_severity: str) -> Report:
    threshold = Severity(min_severity.upper())
    cutoff = _SEVERITY_ORDER.index(threshold)
    filtered = [f for f in report.findings if _SEVERITY_ORDER.index(f.severity) >= cutoff]
    return Report(
        target=report.target,
        scan_type=report.scan_type,
        findings=filtered,
        timestamp=report.timestamp,
        elapsed=report.elapsed,
    )


def _make_session(timeout: int) -> requests.Session:
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": "marshmallow-security-scan/1.0 (+https://github.com/Marshmallow-Projects/marshmallow-security-scan)"
        }
    )
    return session


@click.group()
@click.version_option(package_name="marshmallow-scan")
def cli() -> None:
    """Marshmallow Security Scan — CLI security scanner for URLs and repositories.

    \b
    Examples:
      marshmallow-scan url https://example.com
      marshmallow-scan url https://example.com --fix --output report.json
      marshmallow-scan dir ./my-project
      marshmallow-scan dir ./my-project --fix --output findings.json
    """
    print_banner()


@cli.command()
@click.argument("url")
@click.option(
    "--output",
    "-o",
    metavar="FILE",
    help="Export the report as JSON to FILE.",
)
@click.option(
    "--fix",
    is_flag=True,
    default=False,
    help="Print remediation guidance for each finding.",
)
@click.option(
    "--timeout",
    default=10,
    show_default=True,
    metavar="SECONDS",
    help="HTTP request timeout in seconds.",
)
@click.option(
    "--skip-headers",
    is_flag=True,
    default=False,
    help="Skip HTTP security header checks.",
)
@click.option(
    "--skip-ssl",
    is_flag=True,
    default=False,
    help="Skip SSL/TLS certificate checks.",
)
@click.option(
    "--skip-redirects",
    is_flag=True,
    default=False,
    help="Skip open redirect checks.",
)
@click.option(
    "--skip-exposed",
    is_flag=True,
    default=False,
    help="Skip exposed sensitive file checks.",
)
@click.option(
    "--min-severity",
    default="INFO",
    show_default=True,
    type=_SEVERITY_CHOICES,
    help="Only show findings at or above this severity level.",
)
def url(
    url: str,
    output: str,
    fix: bool,
    timeout: int,
    skip_headers: bool,
    skip_ssl: bool,
    skip_redirects: bool,
    skip_exposed: bool,
    min_severity: str,
) -> None:
    """Scan a URL for security vulnerabilities.

    \b
    Checks performed:
      • Security headers (CSP, HSTS, X-Frame-Options, …)
      • SSL/TLS certificate validity and expiry
      • Open redirect vulnerabilities
      • Exposed sensitive files (.env, .git, config files, …)
    """
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    session = _make_session(timeout)
    findings = []
    start = time.monotonic()

    if not skip_headers:
        findings.extend(scan_headers(session, url, timeout))

    if not skip_ssl:
        findings.extend(scan_ssl(url, timeout))

    if not skip_redirects:
        findings.extend(scan_redirects(session, url, timeout))

    if not skip_exposed:
        findings.extend(scan_exposed_files(session, url, timeout))

    elapsed = time.monotonic() - start
    report = Report(target=url, scan_type="url", findings=findings, elapsed=elapsed)
    display_report = _filter_findings(report, min_severity) if min_severity.upper() != "INFO" else report
    print_report(display_report, show_fix=fix)

    if output:
        export_json(report, output)

    fail_count = report.summary["fail"]
    sys.exit(1 if fail_count > 0 else 0)


@cli.command("dir")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--output",
    "-o",
    metavar="FILE",
    help="Export the report as JSON to FILE.",
)
@click.option(
    "--fix",
    is_flag=True,
    default=False,
    help="Print remediation guidance for each finding.",
)
@click.option(
    "--skip-secrets",
    is_flag=True,
    default=False,
    help="Skip hardcoded secret detection.",
)
@click.option(
    "--skip-deprecated",
    is_flag=True,
    default=False,
    help="Skip deprecated/vulnerable function checks.",
)
@click.option(
    "--min-severity",
    default="INFO",
    show_default=True,
    type=_SEVERITY_CHOICES,
    help="Only show findings at or above this severity level.",
)
def dir_scan(
    path: str,
    output: str,
    fix: bool,
    skip_secrets: bool,
    skip_deprecated: bool,
    min_severity: str,
) -> None:
    """Scan a local directory or repository for security issues.

    \b
    Checks performed:
      • Hardcoded secrets (API keys, tokens, passwords, private keys, …)
      • Deprecated or vulnerable functions (eval, pickle, MD5, shell injection, …)

    PATH defaults to the current directory.
    """
    findings = []
    start = time.monotonic()

    if not skip_secrets:
        findings.extend(scan_secrets(path))

    if not skip_deprecated:
        findings.extend(scan_deprecated_functions(path))

    elapsed = time.monotonic() - start
    report = Report(target=path, scan_type="directory", findings=findings, elapsed=elapsed)
    display_report = _filter_findings(report, min_severity) if min_severity.upper() != "INFO" else report
    print_report(display_report, show_fix=fix)

    if output:
        export_json(report, output)

    fail_count = report.summary["fail"]
    sys.exit(1 if fail_count > 0 else 0)
