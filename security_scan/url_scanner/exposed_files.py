"""Check for sensitive files accidentally exposed on the web server."""

from urllib.parse import urljoin, urlparse

import requests

from ..models import Finding, Severity

SENSITIVE_PATHS = [
    (".env", "Environment variable file", Severity.FAIL),
    (".env.local", "Local environment file", Severity.FAIL),
    (".env.production", "Production environment file", Severity.FAIL),
    (".env.backup", "Backup environment file", Severity.FAIL),
    (".git/config", "Git configuration (full repo may be clonable)", Severity.FAIL),
    (".git/HEAD", "Git HEAD reference", Severity.FAIL),
    (".gitignore", "Gitignore file (reveals project structure)", Severity.WARN),
    ("config.php", "PHP configuration file", Severity.FAIL),
    ("wp-config.php", "WordPress configuration file", Severity.FAIL),
    ("config.yml", "YAML configuration file", Severity.WARN),
    ("config.yaml", "YAML configuration file", Severity.WARN),
    ("config.json", "JSON configuration file", Severity.WARN),
    ("secrets.json", "Secrets file", Severity.FAIL),
    ("database.yml", "Database configuration", Severity.FAIL),
    ("settings.py", "Django settings file", Severity.FAIL),
    ("local_settings.py", "Django local settings", Severity.FAIL),
    ("composer.json", "PHP Composer manifest (reveals dependencies)", Severity.INFO),
    ("package.json", "Node.js package manifest (reveals dependencies)", Severity.INFO),
    ("Makefile", "Makefile (may reveal build commands)", Severity.INFO),
    ("Dockerfile", "Docker configuration", Severity.INFO),
    ("docker-compose.yml", "Docker Compose configuration", Severity.WARN),
    ("docker-compose.yaml", "Docker Compose configuration", Severity.WARN),
    ("server.key", "TLS private key", Severity.FAIL),
    ("private.key", "Private key file", Severity.FAIL),
    ("id_rsa", "SSH private key", Severity.FAIL),
    (".DS_Store", "macOS directory metadata (reveals file structure)", Severity.WARN),
    ("phpinfo.php", "PHP info page (exposes server internals)", Severity.FAIL),
    ("info.php", "PHP info page", Severity.FAIL),
    ("backup.sql", "Database backup", Severity.FAIL),
    ("dump.sql", "Database dump", Severity.FAIL),
    ("db.sql", "Database file", Severity.FAIL),
    (".htpasswd", "Apache password file", Severity.FAIL),
    (".htaccess", "Apache access control file", Severity.WARN),
    ("crossdomain.xml", "Flash cross-domain policy (may be overly permissive)", Severity.WARN),
    ("robots.txt", "Robots.txt (may reveal hidden paths)", Severity.INFO),
    ("sitemap.xml", "Sitemap (enumerates URLs)", Severity.INFO),
    ("swagger.json", "Swagger/OpenAPI spec (reveals API surface)", Severity.WARN),
    ("openapi.json", "OpenAPI spec (reveals API surface)", Severity.WARN),
    ("api-docs.json", "API documentation", Severity.WARN),
]

CONTENT_SIGNATURES = [
    b"DB_PASSWORD",
    b"SECRET_KEY",
    b"AWS_ACCESS_KEY",
    b"-----BEGIN",
    b"mysql://",
    b"postgresql://",
    b"mongodb://",
    b"password=",
    b"passwd=",
]


def _base_url(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _looks_sensitive(content: bytes) -> bool:
    return any(sig in content for sig in CONTENT_SIGNATURES)


def scan_exposed_files(session: requests.Session, url: str, timeout: int = 10) -> list[Finding]:
    findings: list[Finding] = []
    base = _base_url(url)
    exposed: list[str] = []

    for path, label, severity in SENSITIVE_PATHS:
        probe = urljoin(base + "/", path)
        try:
            r = session.get(probe, timeout=timeout, allow_redirects=False)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            continue

        if r.status_code in (200, 206):
            content_snippet = r.content[:512]
            has_secrets = _looks_sensitive(content_snippet)
            effective_severity = Severity.FAIL if has_secrets else severity

            findings.append(
                Finding(
                    check_name="Exposed File",
                    severity=effective_severity,
                    description=f"{label} is publicly accessible: /{path}",
                    detail=(
                        f"HTTP {r.status_code} at {probe}"
                        + (" — file appears to contain credentials or keys" if has_secrets else "")
                    ),
                    remediation=(
                        f"Remove or restrict access to /{path}.\n"
                        "Add the file to .gitignore and configure your web server to deny access.\n"
                        "If credentials were exposed, rotate them immediately."
                    ),
                )
            )
            exposed.append(path)

    if not exposed:
        findings.append(
            Finding(
                check_name="Exposed Files",
                severity=Severity.PASS,
                description=f"No sensitive files detected in {len(SENSITIVE_PATHS)} common paths checked",
            )
        )

    return findings
