"""Tests for deprecated/vulnerable function scanner."""

import textwrap
import pytest
from pathlib import Path

from security_scan.dir_scanner.deprecated import scan_deprecated_functions
from security_scan.models import Severity


@pytest.fixture
def tmp_repo(tmp_path):
    return tmp_path


def write_file(repo: Path, name: str, content: str) -> Path:
    p = repo / name
    p.write_text(textwrap.dedent(content))
    return p


class TestPythonRules:
    def test_eval_detected(self, tmp_repo):
        write_file(tmp_repo, "app.py", "result = eval(user_input)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("eval" in f.check_name.lower() for f in findings)
        assert any(f.severity == Severity.FAIL for f in findings)

    def test_exec_detected(self, tmp_repo):
        write_file(tmp_repo, "app.py", "exec(some_code)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("exec" in f.check_name.lower() for f in findings)

    def test_pickle_loads_detected(self, tmp_repo):
        write_file(tmp_repo, "app.py", "data = pickle.loads(raw_bytes)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("pickle" in f.check_name.lower() for f in findings)

    def test_yaml_load_detected(self, tmp_repo):
        write_file(tmp_repo, "config.py", "cfg = yaml.load(stream)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("yaml" in f.check_name.lower() for f in findings)

    def test_os_system_detected(self, tmp_repo):
        write_file(tmp_repo, "runner.py", "os.system('ls -la')\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("os.system" in f.check_name.lower() for f in findings)

    def test_subprocess_shell_true_detected(self, tmp_repo):
        write_file(tmp_repo, "runner.py", "subprocess.run(cmd, shell=True)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("shell=True" in f.check_name for f in findings)

    def test_weak_hash_md5_detected(self, tmp_repo):
        write_file(tmp_repo, "crypto.py", "h = hashlib.md5(data)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("md5" in f.check_name.lower() or "hash" in f.check_name.lower() for f in findings)

    def test_ssl_verify_false_detected(self, tmp_repo):
        write_file(tmp_repo, "api.py", "requests.get(url, verify=False)\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("verify" in f.check_name.lower() for f in findings)
        assert any(f.severity == Severity.FAIL for f in findings)

    def test_comments_skipped(self, tmp_repo):
        write_file(tmp_repo, "app.py", "# result = eval(user_input)  # do not use eval\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert not any(f.severity in (Severity.FAIL, Severity.WARN) for f in findings)


class TestJavaScriptRules:
    def test_eval_in_js_detected(self, tmp_repo):
        write_file(tmp_repo, "app.js", "const result = eval(userInput);\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("eval" in f.check_name.lower() for f in findings)

    def test_inner_html_detected(self, tmp_repo):
        write_file(tmp_repo, "ui.js", "element.innerHTML = userInput;\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("innerHTML" in f.check_name for f in findings)

    def test_document_write_detected(self, tmp_repo):
        write_file(tmp_repo, "legacy.js", "document.write(content);\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("document.write" in f.check_name for f in findings)


class TestTypeScriptRules:
    def test_eval_in_ts_detected(self, tmp_repo):
        write_file(tmp_repo, "service.ts", "const x = eval(code);\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any("eval" in f.check_name.lower() for f in findings)


class TestCleanCode:
    def test_clean_python_returns_pass(self, tmp_repo):
        write_file(tmp_repo, "clean.py",
                   "import hashlib\nh = hashlib.sha256(b'data').hexdigest()\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert any(f.severity == Severity.PASS for f in findings)

    def test_unsupported_extension_skipped(self, tmp_repo):
        write_file(tmp_repo, "notes.txt", "Use eval() for dynamic evaluation.\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert not any("eval" in (f.check_name or "").lower() for f in findings)


class TestSkipDirs:
    def test_node_modules_skipped(self, tmp_repo):
        nm = tmp_repo / "node_modules" / "pkg"
        nm.mkdir(parents=True)
        (nm / "index.js").write_text("eval(input);\n")
        findings = scan_deprecated_functions(str(tmp_repo))
        assert not any(f.severity in (Severity.FAIL, Severity.WARN) for f in findings)
