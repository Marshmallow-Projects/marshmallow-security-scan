"""Tests for HTTP security header scanner."""

import pytest
from unittest.mock import MagicMock, patch
import requests

from security_scan.url_scanner.headers import scan_headers
from security_scan.models import Severity


def _make_session(headers: dict) -> requests.Session:
    session = MagicMock(spec=requests.Session)
    response = MagicMock()
    response.headers = headers
    response.status_code = 200
    session.get.return_value = response
    return session


def _findings_by_name(findings, name_fragment):
    return [f for f in findings if name_fragment.lower() in f.check_name.lower()]


class TestCSPHeader:
    def test_csp_present(self):
        session = _make_session({"Content-Security-Policy": "default-src 'self'"})
        findings = scan_headers(session, "https://example.com")
        csp = _findings_by_name(findings, "CSP")
        assert any(f.severity == Severity.PASS for f in csp)

    def test_csp_missing(self):
        session = _make_session({})
        findings = scan_headers(session, "https://example.com")
        csp = _findings_by_name(findings, "CSP")
        assert any(f.severity == Severity.FAIL for f in csp)

    def test_csp_missing_has_remediation(self):
        session = _make_session({})
        findings = scan_headers(session, "https://example.com")
        csp = _findings_by_name(findings, "CSP")
        fail = next(f for f in csp if f.severity == Severity.FAIL)
        assert fail.remediation is not None
        assert "Content-Security-Policy" in fail.remediation


class TestHSTSHeader:
    def test_hsts_present(self):
        session = _make_session({"Strict-Transport-Security": "max-age=31536000"})
        findings = scan_headers(session, "https://example.com")
        hsts = _findings_by_name(findings, "HSTS")
        assert any(f.severity == Severity.PASS for f in hsts)

    def test_hsts_missing(self):
        session = _make_session({})
        findings = scan_headers(session, "https://example.com")
        hsts = _findings_by_name(findings, "HSTS")
        assert any(f.severity == Severity.FAIL for f in hsts)


class TestXFrameOptions:
    def test_x_frame_present(self):
        session = _make_session({"X-Frame-Options": "DENY"})
        findings = scan_headers(session, "https://example.com")
        xfo = _findings_by_name(findings, "X-Frame-Options")
        assert any(f.severity == Severity.PASS for f in xfo)

    def test_x_frame_missing_is_warn(self):
        session = _make_session({})
        findings = scan_headers(session, "https://example.com")
        xfo = _findings_by_name(findings, "X-Frame-Options")
        assert any(f.severity == Severity.WARN for f in xfo)


class TestXContentTypeOptions:
    def test_xcto_present(self):
        session = _make_session({"X-Content-Type-Options": "nosniff"})
        findings = scan_headers(session, "https://example.com")
        xcto = _findings_by_name(findings, "X-Content-Type-Options")
        assert any(f.severity == Severity.PASS for f in xcto)

    def test_xcto_missing_is_warn(self):
        session = _make_session({})
        findings = scan_headers(session, "https://example.com")
        xcto = _findings_by_name(findings, "X-Content-Type-Options")
        assert any(f.severity == Severity.WARN for f in xcto)


class TestServerHeader:
    def test_server_header_exposed_is_warn(self):
        session = _make_session({"Server": "nginx/1.18"})
        findings = scan_headers(session, "https://example.com")
        server = _findings_by_name(findings, "Server")
        assert any(f.severity == Severity.WARN for f in server)

    def test_server_header_absent_is_pass(self):
        session = _make_session({})
        findings = scan_headers(session, "https://example.com")
        server = _findings_by_name(findings, "Server")
        assert any(f.severity == Severity.PASS for f in server)


class TestConnectionErrors:
    def test_connection_error_returns_fail(self):
        session = MagicMock(spec=requests.Session)
        session.get.side_effect = requests.exceptions.ConnectionError()
        findings = scan_headers(session, "https://unreachable.example.com")
        assert any(f.severity == Severity.FAIL for f in findings)

    def test_timeout_returns_warn(self):
        session = MagicMock(spec=requests.Session)
        session.get.side_effect = requests.exceptions.Timeout()
        findings = scan_headers(session, "https://slow.example.com")
        assert any(f.severity == Severity.WARN for f in findings)
