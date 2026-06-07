"""Tests for SSL/TLS certificate scanner."""

import ssl
import pytest
from unittest.mock import patch, MagicMock
import datetime

from security_scan.url_scanner.ssl_check import scan_ssl, _get_cert_info
from security_scan.models import Severity


def _make_cert(days_until_expiry: int, hostname: str = "example.com") -> dict:
    future = datetime.datetime.utcnow() + datetime.timedelta(days=days_until_expiry)
    return {
        "notAfter": future.strftime("%b %d %H:%M:%S %Y GMT"),
        "subject": [[("commonName", hostname)]],
        "issuer": [[("organizationName", "Test CA")]],
        "subjectAltName": [("DNS", hostname)],
    }


class TestHTTPUrl:
    def test_http_url_is_fail(self):
        findings = scan_ssl("http://example.com")
        assert any(f.severity == Severity.FAIL for f in findings)
        assert any("HTTPS" in f.description for f in findings)


class TestCertExpiry:
    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_valid_cert_is_pass(self, mock_get):
        mock_get.return_value = _make_cert(90)
        findings = scan_ssl("https://example.com")
        expiry_findings = [f for f in findings if "Expiry" in f.check_name]
        assert any(f.severity == Severity.PASS for f in expiry_findings)

    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_expiring_soon_is_warn(self, mock_get):
        mock_get.return_value = _make_cert(20)
        findings = scan_ssl("https://example.com")
        expiry_findings = [f for f in findings if "Expiry" in f.check_name]
        assert any(f.severity == Severity.WARN for f in expiry_findings)

    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_expiring_critical_is_fail(self, mock_get):
        mock_get.return_value = _make_cert(3)
        findings = scan_ssl("https://example.com")
        expiry_findings = [f for f in findings if "Expiry" in f.check_name]
        assert any(f.severity == Severity.FAIL for f in expiry_findings)

    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_expired_cert_is_fail(self, mock_get):
        mock_get.return_value = _make_cert(-5)
        findings = scan_ssl("https://example.com")
        expiry_findings = [f for f in findings if "Expiry" in f.check_name]
        assert any(f.severity == Severity.FAIL for f in expiry_findings)
        assert any("EXPIRED" in f.description for f in expiry_findings)


class TestCertValidity:
    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_ssl_error_returns_fail(self, mock_get):
        mock_get.return_value = {"_error": "Certificate verification failed"}
        findings = scan_ssl("https://example.com")
        assert any(f.severity == Severity.FAIL for f in findings)

    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_none_cert_returns_warn(self, mock_get):
        mock_get.return_value = None
        findings = scan_ssl("https://example.com")
        assert any(f.severity == Severity.WARN for f in findings)

    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_valid_cert_validity_is_pass(self, mock_get):
        mock_get.return_value = _make_cert(90)
        findings = scan_ssl("https://example.com")
        validity_findings = [f for f in findings if "Validity" in f.check_name]
        assert any(f.severity == Severity.PASS for f in validity_findings)


class TestHostnameMatch:
    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_hostname_match_is_pass(self, mock_get):
        mock_get.return_value = _make_cert(90, "example.com")
        findings = scan_ssl("https://example.com")
        hostname_findings = [f for f in findings if "Hostname" in f.check_name]
        assert any(f.severity == Severity.PASS for f in hostname_findings)

    @patch("security_scan.url_scanner.ssl_check._get_cert_info")
    def test_hostname_mismatch_is_fail(self, mock_get):
        cert = _make_cert(90, "other.com")
        cert["subjectAltName"] = [("DNS", "other.com")]
        mock_get.return_value = cert
        findings = scan_ssl("https://example.com")
        hostname_findings = [f for f in findings if "Hostname" in f.check_name]
        assert any(f.severity == Severity.FAIL for f in hostname_findings)
