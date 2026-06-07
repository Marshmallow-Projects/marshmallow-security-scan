"""Scan source files for hardcoded secrets using regex patterns."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, Severity

SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # pattern, label, remediation hint
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "Rotate the key in AWS IAM immediately."),
    (
        r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        "AWS Secret Access Key",
        "Rotate the key in AWS IAM and remove from source.",
    ),
    (r"sk-[A-Za-z0-9]{32,48}", "OpenAI API Key", "Revoke in OpenAI dashboard and regenerate."),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token", "Revoke in GitHub → Settings → Developer settings."),
    (r"gho_[A-Za-z0-9]{36}", "GitHub OAuth Token", "Revoke in GitHub → Settings → Developer settings."),
    (r"ghs_[A-Za-z0-9]{36}", "GitHub Actions Token", "Token auto-expires; audit workflow logs for leakage."),
    (r"xox[baprs]-[0-9A-Za-z\-]{10,48}", "Slack Token", "Revoke in Slack API dashboard."),
    (r"sk_(?:live|test)_[A-Za-z0-9]{24,}", "Stripe Secret Key", "Rotate immediately in Stripe dashboard."),
    (r"rk_(?:live|test)_[A-Za-z0-9]{24,}", "Stripe Restricted Key", "Rotate in Stripe dashboard."),
    (r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}", "SendGrid API Key", "Rotate in SendGrid → API Keys."),
    (r"AC[a-z0-9]{32}", "Twilio Account SID", "Revoke in Twilio console."),
    (r"EAACEdEose0cBA[0-9A-Za-z]+", "Facebook Access Token", "Invalidate in Facebook Developer portal."),
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API Key", "Rotate in Google Cloud Console → Credentials."),
    (
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY",
        "PEM Private Key",
        "Remove immediately. Rotate all certificates using this key.",
    ),
    (
        r"(?i)(?:database[_\-]?url|db[_\-]?url)\s*[=:]\s*['\"]?((?:mysql|postgresql|postgres|mongodb|redis|mssql):\/\/[^\s'\"]+)['\"]?",
        "Database Connection String",
        "Move to environment variables or a secrets manager (Vault, AWS SSM, etc.).",
    ),
    (
        r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"]([^'\"\s]{8,})['\"]",
        "Hardcoded Password",
        "Remove hardcoded credentials and use environment variables or secrets management.",
    ),
    (
        r"(?i)(?:api[_\-]?key|apikey|api[_\-]?secret)\s*[=:]\s*['\"]([A-Za-z0-9_\-\.]{20,})['\"]",
        "Hardcoded API Key/Secret",
        "Move secrets to environment variables or a dedicated secrets manager.",
    ),
    (
        r"(?i)(?:secret[_\-]?key|secret)\s*[=:]\s*['\"]([A-Za-z0-9_\-\.]{20,})['\"]",
        "Hardcoded Secret Key",
        "Move secrets to environment variables or a dedicated secrets manager.",
    ),
    (
        r"(?i)(?:token|auth[_\-]?token|access[_\-]?token)\s*[=:]\s*['\"]([A-Za-z0-9_\-\.]{20,})['\"]",
        "Hardcoded Token",
        "Move tokens to environment variables and refresh them.",
    ),
    (
        r"(?i)smtp[_\-]?pass(?:word)?\s*[=:]\s*['\"]([^'\"\s]{6,})['\"]",
        "SMTP Password",
        "Move to environment variables.",
    ),
    (
        r"sk-ant-[A-Za-z0-9\-_]{80,}",
        "Anthropic API Key",
        "Revoke in Anthropic console (console.anthropic.com) and regenerate.",
    ),
    (
        r"hf_[A-Za-z0-9]{34,}",
        "Hugging Face Token",
        "Revoke in Hugging Face → Settings → Access Tokens.",
    ),
    (
        r"npm_[A-Za-z0-9]{36}",
        "npm Access Token",
        "Revoke in npmjs.com → Access Tokens.",
    ),
    (
        r"(?i)cloudflare[_\-]?(?:api[_\-]?)?(?:key|token)\s*[=:]\s*['\"]([A-Za-z0-9_\-]{37,})['\"]",
        "Cloudflare API Token",
        "Revoke in Cloudflare → My Profile → API Tokens.",
    ),
    (
        r"(?i)azure[_\-]?(?:storage[_\-]?)?(?:account[_\-]?)?key\s*[=:]\s*['\"]([A-Za-z0-9+/=]{86,88})['\"]",
        "Azure Storage Account Key",
        "Rotate in Azure Portal → Storage Account → Access Keys.",
    ),
    (
        r"(?i)digitalocean[_\-]?(?:api[_\-]?)?token\s*[=:]\s*['\"]([a-f0-9]{64})['\"]",
        "DigitalOcean API Token",
        "Revoke in DigitalOcean → API → Tokens.",
    ),
]

SKIP_EXTENSIONS: set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".mp4",
    ".mp3",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".pyc",
    ".class",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
    ".lock",
    ".sum",
}

SKIP_DIRS: set[str] = {
    ".git",
    "node_modules",
    "__pycache__",
    ".tox",
    ".venv",
    "venv",
    "env",
    ".env",
    "dist",
    "build",
    "vendor",
    ".cache",
}

MAX_FILE_SIZE = 1 * 1024 * 1024  # 1 MB


@dataclass
class SecretHit:
    file: str
    line_no: int
    label: str
    match: str
    remediation: str


def _redact(match: str) -> str:
    if len(match) <= 8:
        return "***"
    return match[:4] + "***" + match[-4:]


def _scan_file(path: Path, compiled_patterns: list) -> list[SecretHit]:
    hits: list[SecretHit] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, PermissionError):
        return hits

    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern, label, remediation, compiled in compiled_patterns:
            m = compiled.search(line)
            if m:
                matched_text = m.group(0)
                hits.append(
                    SecretHit(
                        file=str(path),
                        line_no=line_no,
                        label=label,
                        match=_redact(matched_text),
                        remediation=remediation,
                    )
                )
    return hits


def scan_secrets(directory: str) -> list[Finding]:
    findings: list[Finding] = []
    root = Path(directory).resolve()

    compiled_patterns = [
        (pattern, label, remediation, re.compile(pattern)) for pattern, label, remediation in SECRET_PATTERNS
    ]

    all_hits: list[SecretHit] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in SKIP_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue

            files_scanned += 1
            hits = _scan_file(fpath, compiled_patterns)
            all_hits.extend(hits)

    if all_hits:
        for hit in all_hits:
            rel = os.path.relpath(hit.file, root)
            findings.append(
                Finding(
                    check_name=f"Secret: {hit.label}",
                    severity=Severity.FAIL,
                    description=f"Hardcoded {hit.label} found in source code",
                    detail=f"{rel}:{hit.line_no} — {hit.match}",
                    remediation=hit.remediation,
                )
            )
    else:
        findings.append(
            Finding(
                check_name="Hardcoded Secrets",
                severity=Severity.PASS,
                description=f"No hardcoded secrets detected ({files_scanned} files scanned)",
            )
        )

    return findings
