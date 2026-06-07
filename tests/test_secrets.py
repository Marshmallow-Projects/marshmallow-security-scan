"""Tests for hardcoded secret detector."""

import textwrap
from pathlib import Path

import pytest

from security_scan.dir_scanner.secrets import scan_secrets
from security_scan.models import Severity


@pytest.fixture
def tmp_repo(tmp_path):
    return tmp_path


def write_file(repo: Path, name: str, content: str) -> Path:
    p = repo / name
    p.write_text(textwrap.dedent(content))
    return p


class TestAwsKeys:
    def test_aws_access_key_detected(self, tmp_repo):
        write_file(tmp_repo, "config.py", "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any(f.severity == Severity.FAIL for f in findings)
        assert any("AWS" in f.check_name for f in findings)

    def test_aws_secret_key_detected(self, tmp_repo):
        write_file(tmp_repo, "settings.py", "aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any(f.severity == Severity.FAIL for f in findings)


class TestApiKeys:
    def test_openai_key_detected(self, tmp_repo):
        write_file(tmp_repo, "client.py", "OPENAI_KEY = 'sk-abcdefghijklmnopqrstuvwxyz123456'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any("OpenAI" in f.check_name for f in findings)

    def test_github_pat_detected(self, tmp_repo):
        write_file(tmp_repo, "ci.py", "token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any("GitHub" in f.check_name for f in findings)

    def test_stripe_key_detected(self, tmp_repo):
        # Uses sk_test_ prefix — scanner catches both live and test Stripe keys
        write_file(tmp_repo, "payment.py", "STRIPE_KEY = 'sk_test_ABCDEFGHIJKLMNOPQRSTUVWXYZabc'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any("Stripe" in f.check_name for f in findings)


class TestPasswords:
    def test_hardcoded_password_detected(self, tmp_repo):
        write_file(tmp_repo, "db.py", 'password = "super_secret_password_123"\n')
        findings = scan_secrets(str(tmp_repo))
        assert any(f.severity == Severity.FAIL for f in findings)
        assert any("Password" in f.check_name for f in findings)

    def test_database_url_detected(self, tmp_repo):
        write_file(tmp_repo, "config.py", 'DATABASE_URL = "postgresql://user:pass@localhost/mydb"\n')
        findings = scan_secrets(str(tmp_repo))
        assert any(f.severity == Severity.FAIL for f in findings)


class TestPrivateKeys:
    def test_pem_private_key_detected(self, tmp_repo):
        write_file(
            tmp_repo, "key.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQ...\n-----END RSA PRIVATE KEY-----\n"
        )
        findings = scan_secrets(str(tmp_repo))
        assert any("Private Key" in f.check_name for f in findings)


class TestCleanRepo:
    def test_clean_repo_returns_pass(self, tmp_repo):
        write_file(tmp_repo, "main.py", "def hello():\n    print('Hello, world!')\n")
        findings = scan_secrets(str(tmp_repo))
        assert any(f.severity == Severity.PASS for f in findings)
        assert not any(f.severity == Severity.FAIL for f in findings)


class TestSkipDirs:
    def test_node_modules_skipped(self, tmp_repo):
        node_mod = tmp_repo / "node_modules" / "some-pkg"
        node_mod.mkdir(parents=True)
        (node_mod / "index.js").write_text("const key = 'AKIAIOSFODNN7EXAMPLE';\n")
        findings = scan_secrets(str(tmp_repo))
        assert not any(f.severity == Severity.FAIL for f in findings)

    def test_git_dir_skipped(self, tmp_repo):
        git_dir = tmp_repo / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("token = ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678\n")
        findings = scan_secrets(str(tmp_repo))
        assert not any(f.severity == Severity.FAIL for f in findings)


class TestNewProviders:
    def test_anthropic_key_detected(self, tmp_repo):
        key = "sk-ant-" + "A" * 90
        write_file(tmp_repo, "ai.py", f"ANTHROPIC_KEY = '{key}'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any("Anthropic" in f.check_name for f in findings)

    def test_huggingface_token_detected(self, tmp_repo):
        # Constructed programmatically so static scanners don't flag the test file
        token = "hf_" + "A" * 34
        write_file(tmp_repo, "ml.py", f"HF_TOKEN = '{token}'\n")
        findings = scan_secrets(str(tmp_repo))
        assert any("Hugging Face" in f.check_name for f in findings)

    def test_npm_token_detected(self, tmp_repo):
        # Constructed programmatically so static scanners don't flag the test file
        token = "npm_" + "B" * 36
        write_file(tmp_repo, ".npmrc", f"//registry.npmjs.org/:_authToken={token}\n")
        findings = scan_secrets(str(tmp_repo))
        assert any("npm" in f.check_name for f in findings)


class TestRedaction:
    def test_secrets_are_redacted_in_detail(self, tmp_repo):
        write_file(tmp_repo, "config.py", "API_KEY = 'sk-abcdefghijklmnopqrstuvwxyz123456'\n")
        findings = scan_secrets(str(tmp_repo))
        fail_findings = [f for f in findings if f.severity == Severity.FAIL]
        for finding in fail_findings:
            if finding.detail:
                assert "abcdefghijklmnopqrstuvwxyz" not in finding.detail
