"""Detect use of deprecated or vulnerable functions and patterns."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, Severity

LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".php": "php",
    ".rb": "ruby",
    ".go": "go",
    ".java": "java",
}

# (pattern, short_name, severity, description, remediation)
RULES: dict[str, list[tuple[str, str, Severity, str, str]]] = {
    "python": [
        (
            r"\beval\s*\(",
            "eval()",
            Severity.FAIL,
            "eval() executes arbitrary code — severe injection risk",
            "Replace with ast.literal_eval() for data, or redesign to avoid dynamic evaluation.",
        ),
        (
            r"\bexec\s*\(",
            "exec()",
            Severity.FAIL,
            "exec() executes arbitrary code — severe injection risk",
            "Avoid exec() with user-controlled input. Redesign the code path.",
        ),
        (
            r"\bpickle\.loads?\s*\(",
            "pickle.load()",
            Severity.FAIL,
            "Deserializing untrusted data with pickle can execute arbitrary code",
            "Use JSON, MessagePack, or another safe format. Never unpickle untrusted data.",
        ),
        (
            r"\byaml\.load\s*\(",
            "yaml.load()",
            Severity.FAIL,
            "yaml.load() with arbitrary input can execute arbitrary Python",
            "Use yaml.safe_load() instead.",
        ),
        (
            r"\bos\.system\s*\(",
            "os.system()",
            Severity.WARN,
            "os.system() passes commands to the shell — injection risk if input is unsanitized",
            "Use subprocess.run([...], shell=False) with explicit argument lists.",
        ),
        (
            r"subprocess\.[a-z_]+\([^)]*shell\s*=\s*True",
            "subprocess(shell=True)",
            Severity.FAIL,
            "shell=True enables shell injection when any argument is user-controlled",
            "Pass arguments as a list and use shell=False (the default).",
        ),
        (
            r"\brandom\.(?:random|randint|choice|shuffle)\s*\(",
            "random module (security context)",
            Severity.WARN,
            "random is not cryptographically secure",
            "Use the secrets module for tokens, passwords, or security-sensitive randomness.",
        ),
        (
            r"hashlib\.(?:md5|sha1)\s*\(",
            "Weak hash (MD5/SHA-1)",
            Severity.WARN,
            "MD5 and SHA-1 are cryptographically broken for security purposes",
            "Use hashlib.sha256() or better. For passwords, use bcrypt/argon2/scrypt.",
        ),
        (
            r"\bMD5\s*\(",
            "MD5",
            Severity.WARN,
            "MD5 is cryptographically broken",
            "Use SHA-256 or better. For passwords, use bcrypt/argon2/scrypt.",
        ),
        (
            r"\btempfile\.mktemp\s*\(",
            "tempfile.mktemp()",
            Severity.WARN,
            "mktemp() has a TOCTOU race condition",
            "Use tempfile.mkstemp() or tempfile.TemporaryFile() instead.",
        ),
        (
            r"\bSHA1\b|\bsha1\b",
            "SHA-1",
            Severity.WARN,
            "SHA-1 is deprecated for cryptographic use",
            "Use SHA-256 or stronger.",
        ),
        (
            r"\bDES\b",
            "DES encryption",
            Severity.FAIL,
            "DES is insecure (56-bit key, broken by brute force)",
            "Use AES-256-GCM or ChaCha20-Poly1305.",
        ),
        (
            r"\bRC4\b",
            "RC4 encryption",
            Severity.FAIL,
            "RC4 is broken and deprecated",
            "Use AES-256-GCM or ChaCha20-Poly1305.",
        ),
        (
            r"ssl\._create_unverified_context|ssl\.CERT_NONE",
            "SSL verification disabled",
            Severity.FAIL,
            "Disabling SSL certificate verification exposes connections to MITM attacks",
            "Use ssl.create_default_context() and never disable certificate verification in production.",
        ),
        (
            r"verify\s*=\s*False",
            "requests verify=False",
            Severity.FAIL,
            "Disabling SSL verification in requests exposes connections to MITM attacks",
            "Remove verify=False. If using a custom CA, pass verify='/path/to/ca-bundle.crt'.",
        ),
    ],
    "javascript": [
        (
            r"\beval\s*\(",
            "eval()",
            Severity.FAIL,
            "eval() executes arbitrary code",
            "Refactor to avoid eval(). Use JSON.parse() for data, or Function() only with static strings.",
        ),
        (
            r"\.innerHTML\s*=(?!=)",
            "innerHTML assignment",
            Severity.FAIL,
            "Direct innerHTML assignment is an XSS vector",
            "Use textContent for plain text, or sanitize with DOMPurify before assigning innerHTML.",
        ),
        (
            r"\.outerHTML\s*=(?!=)",
            "outerHTML assignment",
            Severity.FAIL,
            "Direct outerHTML assignment is an XSS vector",
            "Use DOM APIs or sanitize with DOMPurify.",
        ),
        (
            r"document\.write\s*\(",
            "document.write()",
            Severity.WARN,
            "document.write() is deprecated and can be an XSS vector",
            "Use DOM manipulation methods (createElement, appendChild) instead.",
        ),
        (
            r"Math\.random\s*\(",
            "Math.random() (security context)",
            Severity.WARN,
            "Math.random() is not cryptographically secure",
            "Use crypto.getRandomValues() or crypto.randomUUID() for security-sensitive values.",
        ),
        (
            r"dangerouslySetInnerHTML",
            "React dangerouslySetInnerHTML",
            Severity.WARN,
            "dangerouslySetInnerHTML can introduce XSS if content is not sanitised",
            "Sanitize content with DOMPurify before passing to dangerouslySetInnerHTML.",
        ),
        (
            r"new\s+Function\s*\(",
            "new Function()",
            Severity.WARN,
            "new Function() is equivalent to eval() and can execute arbitrary code",
            "Avoid dynamic code generation. Refactor to use static functions.",
        ),
    ],
    "typescript": [
        (
            r"\beval\s*\(",
            "eval()",
            Severity.FAIL,
            "eval() executes arbitrary code",
            "Refactor to avoid eval(). Use JSON.parse() for data.",
        ),
        (
            r"\.innerHTML\s*=(?!=)",
            "innerHTML assignment",
            Severity.FAIL,
            "Direct innerHTML assignment is an XSS vector",
            "Use textContent or sanitize with DOMPurify.",
        ),
        (
            r"dangerouslySetInnerHTML",
            "React dangerouslySetInnerHTML",
            Severity.WARN,
            "dangerouslySetInnerHTML can introduce XSS if content is not sanitised",
            "Sanitize content with DOMPurify before passing to dangerouslySetInnerHTML.",
        ),
    ],
    "php": [
        (
            r"\beval\s*\(",
            "eval()",
            Severity.FAIL,
            "eval() executes arbitrary PHP code",
            "Eliminate eval(). Redesign the code to avoid dynamic execution.",
        ),
        (
            r"\bmd5\s*\(",
            "md5()",
            Severity.WARN,
            "md5() is cryptographically broken for password hashing",
            "Use password_hash() with PASSWORD_BCRYPT or PASSWORD_ARGON2ID.",
        ),
        (
            r"\bsha1\s*\(",
            "sha1()",
            Severity.WARN,
            "sha1() is cryptographically broken for password hashing",
            "Use password_hash() with PASSWORD_BCRYPT or PASSWORD_ARGON2ID.",
        ),
        (
            r"\bmysql_query\s*\(",
            "mysql_query() (removed in PHP 7)",
            Severity.FAIL,
            "mysql_* functions are removed in PHP 7 and vulnerable to SQL injection",
            "Use PDO or MySQLi with prepared statements.",
        ),
        (
            r"\bpreg_replace\s*\(['\"].*e['\"]",
            "preg_replace /e modifier",
            Severity.FAIL,
            "The /e modifier in preg_replace evaluates replacement as PHP code",
            "Use preg_replace_callback() instead.",
        ),
    ],
    "ruby": [
        (
            r"\beval\b",
            "eval()",
            Severity.FAIL,
            "eval() executes arbitrary Ruby code",
            "Avoid eval() with user input. Use safer alternatives.",
        ),
        (
            r"\bsystem\s*\(",
            "system()",
            Severity.WARN,
            "system() can be vulnerable to command injection",
            "Avoid shell interpolation. Pass arguments as an array.",
        ),
        (
            r"MD5\.hexdigest|Digest::MD5",
            "MD5",
            Severity.WARN,
            "MD5 is cryptographically broken",
            "Use bcrypt (bcrypt gem) for passwords; use SHA-256+ for general hashing.",
        ),
    ],
    "go": [
        (
            r"crypto/md5",
            "crypto/md5",
            Severity.WARN,
            "MD5 is cryptographically broken",
            "Use crypto/sha256 or better. For passwords use golang.org/x/crypto/bcrypt.",
        ),
        (
            r"crypto/sha1",
            "crypto/sha1",
            Severity.WARN,
            "SHA-1 is deprecated for cryptographic use",
            "Use crypto/sha256 or stronger.",
        ),
        (
            r"math/rand",
            "math/rand (security context)",
            Severity.WARN,
            "math/rand is not cryptographically secure",
            "Use crypto/rand for security-sensitive randomness.",
        ),
        (
            r"InsecureSkipVerify\s*:\s*true",
            "InsecureSkipVerify",
            Severity.FAIL,
            "Disabling TLS verification exposes connections to MITM attacks",
            "Remove InsecureSkipVerify or use a proper certificate bundle.",
        ),
    ],
    "java": [
        (
            r"MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]",
            "MD5 MessageDigest",
            Severity.WARN,
            "MD5 is cryptographically broken",
            'Use SHA-256: MessageDigest.getInstance("SHA-256").',
        ),
        (
            r"MessageDigest\.getInstance\s*\(\s*['\"]SHA-1['\"]",
            "SHA-1 MessageDigest",
            Severity.WARN,
            "SHA-1 is deprecated for cryptographic use",
            "Use SHA-256 or stronger.",
        ),
        (
            r"Runtime\.getRuntime\(\)\.exec",
            "Runtime.exec()",
            Severity.WARN,
            "Runtime.exec() can be vulnerable to command injection",
            "Avoid shell commands with user input. Use ProcessBuilder with explicit argument lists.",
        ),
    ],
}


@dataclass
class DeprecatedHit:
    file: str
    line_no: int
    language: str
    short_name: str
    severity: Severity
    description: str
    remediation: str


SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".tox",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "vendor",
    ".cache",
}

MAX_FILE_SIZE = 1 * 1024 * 1024


def _scan_file(path: Path, language: str) -> list[DeprecatedHit]:
    rules = RULES.get(language, [])
    if not rules:
        return []

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, PermissionError):
        return []

    hits: list[DeprecatedHit] = []
    lines = text.splitlines()
    compiled = [(re.compile(p), name, sev, desc, rem) for p, name, sev, desc, rem in rules]

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "*", "<!--", "'")):
            continue
        for pattern, name, sev, desc, rem in compiled:
            if pattern.search(line):
                hits.append(
                    DeprecatedHit(
                        file=str(path),
                        line_no=line_no,
                        language=language,
                        short_name=name,
                        severity=sev,
                        description=desc,
                        remediation=rem,
                    )
                )
    return hits


def scan_deprecated_functions(directory: str) -> list[Finding]:
    findings: list[Finding] = []
    root = Path(directory).resolve()
    all_hits: list[DeprecatedHit] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            lang = LANGUAGE_MAP.get(fpath.suffix.lower())
            if not lang:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue

            files_scanned += 1
            all_hits.extend(_scan_file(fpath, lang))

    if all_hits:
        for hit in all_hits:
            rel = os.path.relpath(hit.file, root)
            findings.append(
                Finding(
                    check_name=f"Deprecated: {hit.short_name}",
                    severity=hit.severity,
                    description=hit.description,
                    detail=f"{rel}:{hit.line_no} [{hit.language}]",
                    remediation=hit.remediation,
                )
            )
    else:
        findings.append(
            Finding(
                check_name="Deprecated Functions",
                severity=Severity.PASS,
                description=f"No deprecated or vulnerable function patterns detected ({files_scanned} files scanned)",
            )
        )

    return findings
