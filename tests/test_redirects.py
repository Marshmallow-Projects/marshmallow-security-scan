"""Tests for open redirect scanner."""

import pytest
from unittest.mock import MagicMock
import requests

from security_scan.url_scanner.redirects import scan_redirects, _inject_redirect
from security_scan.models import Severity


def _make_session(status_code=200, location="") -> requests.Session:
    session = MagicMock(spec=requests.Session)
    response = MagicMock()
    response.status_code = status_code
    response.headers = {"Location": location} if location else {}
    session.get.return_value = response
    return session


class TestInjectRedirect:
    def test_adds_param_to_url(self):
        result = _inject_redirect("https://example.com/login", "next", "https://evil.com")
        assert "next=https://evil.com" in result

    def test_preserves_existing_params(self):
        result = _inject_redirect("https://example.com/login?foo=bar", "next", "https://evil.com")
        assert "foo=bar" in result
        assert "next=https://evil.com" in result

    def test_overwrites_existing_redirect_param(self):
        result = _inject_redirect("https://example.com/login?next=/home", "next", "https://evil.com")
        assert "next=https://evil.com" in result


class TestRedirectScanner:
    def test_no_redirect_params_returns_info(self):
        session = _make_session()
        findings = scan_redirects(session, "https://example.com/page")
        assert any(f.severity == Severity.INFO for f in findings)

    def test_open_redirect_detected(self):
        session = MagicMock(spec=requests.Session)

        first_response = MagicMock()
        first_response.status_code = 200
        first_response.headers = {}

        probe_response = MagicMock()
        probe_response.status_code = 302
        probe_response.headers = {"Location": "https://evil.com"}

        session.get.side_effect = [first_response, probe_response]

        url = "https://example.com/login?redirect=https://example.com"
        findings = scan_redirects(session, url)
        assert any(f.severity == Severity.FAIL for f in findings)

    def test_validated_redirect_returns_pass(self):
        session = MagicMock(spec=requests.Session)

        first_response = MagicMock()
        first_response.status_code = 200
        first_response.headers = {}

        probe_response = MagicMock()
        probe_response.status_code = 302
        probe_response.headers = {"Location": "https://example.com/home"}

        session.get.side_effect = [first_response, probe_response]

        url = "https://example.com/login?redirect=https://example.com"
        findings = scan_redirects(session, url)
        assert any(f.severity == Severity.PASS for f in findings)

    def test_connection_error_returns_empty(self):
        session = MagicMock(spec=requests.Session)
        session.get.side_effect = requests.exceptions.ConnectionError()
        findings = scan_redirects(session, "https://unreachable.example.com/?next=/")
        assert findings == []
