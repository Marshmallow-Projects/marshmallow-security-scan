"""Tests for exposed sensitive file scanner."""

from unittest.mock import MagicMock

import requests

from security_scan.models import Severity
from security_scan.url_scanner.exposed_files import _base_url, _looks_sensitive, scan_exposed_files


def _make_session_with_responses(url_status_map: dict) -> requests.Session:
    session = MagicMock(spec=requests.Session)

    def side_effect(url, **kwargs):
        r = MagicMock()
        status, content = url_status_map.get(url, (404, b"Not Found"))
        r.status_code = status
        r.content = content
        return r

    session.get.side_effect = side_effect
    return session


class TestBaseUrl:
    def test_extracts_base(self):
        assert _base_url("https://example.com/some/path?q=1") == "https://example.com"

    def test_preserves_scheme(self):
        assert _base_url("http://example.com/") == "http://example.com"


class TestLooksSensitive:
    def test_detects_db_password(self):
        assert _looks_sensitive(b"DB_PASSWORD=secret123")

    def test_detects_aws_key(self):
        assert _looks_sensitive(b"AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE")

    def test_detects_pem_key(self):
        assert _looks_sensitive(b"-----BEGIN RSA PRIVATE KEY-----")

    def test_normal_content_not_sensitive(self):
        assert not _looks_sensitive(b"Hello, world! This is a normal page.")


class TestExposedFileScanner:
    def test_env_file_exposed_is_fail(self):
        base = "https://example.com"
        session = _make_session_with_responses(
            {
                f"{base}/.env": (200, b"DB_PASSWORD=hunter2\nSECRET_KEY=abc123"),
            }
        )
        findings = scan_exposed_files(session, base)
        assert any(f.severity == Severity.FAIL for f in findings)
        assert any(".env" in (f.detail or "") for f in findings)

    def test_git_config_exposed_is_fail(self):
        base = "https://example.com"
        session = _make_session_with_responses(
            {
                f"{base}/.git/config": (200, b"[core]\n\trepositoryformatversion = 0"),
            }
        )
        findings = scan_exposed_files(session, base)
        assert any(f.severity in (Severity.FAIL, Severity.WARN) for f in findings)

    def test_no_exposed_files_returns_pass(self):
        session = MagicMock(spec=requests.Session)
        r = MagicMock()
        r.status_code = 404
        r.content = b""
        session.get.return_value = r

        findings = scan_exposed_files(session, "https://example.com")
        assert any(f.severity == Severity.PASS for f in findings)

    def test_302_not_flagged(self):
        session = MagicMock(spec=requests.Session)
        r = MagicMock()
        r.status_code = 302
        r.content = b""
        session.get.return_value = r

        findings = scan_exposed_files(session, "https://example.com")
        assert any(f.severity == Severity.PASS for f in findings)

    def test_exposed_file_has_remediation(self):
        base = "https://example.com"
        session = _make_session_with_responses(
            {
                f"{base}/.env": (200, b"API_KEY=test"),
            }
        )
        findings = scan_exposed_files(session, base)
        fail_findings = [f for f in findings if f.severity == Severity.FAIL]
        assert all(f.remediation is not None for f in fail_findings)
