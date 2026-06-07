# Contributing to Marshmallow Security Scan

Thank you for helping make the web a little more secure. All contributions are welcome — bug reports, new scanner checks, documentation improvements, and more.

---

## Table of Contents

- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Running Tests](#running-tests)
- [Code Style](#code-style)
- [Adding a New Check](#adding-a-new-check)
- [Issue Labels](#issue-labels)
- [Pull Request Guidelines](#pull-request-guidelines)
- [Code of Conduct](#code-of-conduct)

---

## Getting Started

1. Fork the repository on GitHub.
2. Clone your fork:
   ```bash
   git clone https://github.com/<your-username>/marshmallow-security-scan.git
   cd marshmallow-security-scan
   ```
3. Add the upstream remote:
   ```bash
   git remote add upstream https://github.com/Marshmallow-Projects/marshmallow-security-scan.git
   ```

---

## Development Setup

Requires **Python 3.9+**.

```bash
# Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # macOS/Linux
# .venv\Scripts\activate         # Windows

# Install the package in editable mode with dev dependencies
pip install -e ".[dev]"

# Verify the CLI works
marshmallow-scan --version
```

---

## Running Tests

```bash
# Run the full test suite
pytest

# Run with coverage report
pytest --cov=security_scan --cov-report=term-missing

# Run a specific test file
pytest tests/test_headers.py -v

# Run a specific test
pytest tests/test_secrets.py::TestAwsKeys::test_aws_access_key_detected -v
```

All tests must pass before submitting a PR. New checks **must** include corresponding tests.

---

## Code Style

This project uses [Ruff](https://github.com/astral-sh/ruff) for linting and formatting.

```bash
# Lint
ruff check security_scan/ tests/

# Auto-fix lint issues
ruff check --fix security_scan/ tests/

# Format
ruff format security_scan/ tests/

# Check formatting without applying
ruff format --check security_scan/ tests/
```

Style rules:
- Line length: **100 characters**
- No type: ignore comments without explanation
- No bare `except:` — always catch specific exceptions
- No comments that describe *what* code does — only *why*

---

## Adding a New Check

### URL scanner check

1. Create or edit a file in `security_scan/url_scanner/`.
2. Write a function with this signature:
   ```python
   def scan_<name>(session: requests.Session, url: str, timeout: int = 10) -> List[Finding]:
       ...
   ```
3. Export it from `security_scan/url_scanner/__init__.py`.
4. Wire it into `security_scan/cli.py` under the `url` command (add a `--skip-<name>` flag too).
5. Add tests in `tests/test_<name>.py`.

### Directory scanner check

1. Create or edit a file in `security_scan/dir_scanner/`.
2. Write a function:
   ```python
   def scan_<name>(directory: str) -> List[Finding]:
       ...
   ```
3. Export it from `security_scan/dir_scanner/__init__.py`.
4. Wire it into `security_scan/cli.py` under the `dir` command.
5. Add tests in `tests/test_<name>.py`.

### Severity guidelines

| Severity | When to use |
|----------|-------------|
| `FAIL`   | Direct security risk — exploitable, credential exposure, broken crypto |
| `WARN`   | Potential risk or security best-practice violation |
| `INFO`   | Informational — not a vulnerability but worth noting |
| `PASS`   | Check ran and the target is compliant |

Every `FAIL` and `WARN` finding **must** include a `remediation` string.

---

## Issue Labels

| Label | Description |
|-------|-------------|
| `bug` | Confirmed bug or incorrect scanner behaviour |
| `enhancement` | New feature or improvement to an existing check |
| `new-check` | Proposal for a new security check |
| `documentation` | README, docstrings, or wiki improvements |
| `good first issue` | Self-contained, beginner-friendly task |
| `help wanted` | Extra eyes or expertise needed |
| `needs-triage` | Newly opened, not yet reviewed |
| `wontfix` | Out of scope or intentionally not addressed |
| `duplicate` | Already tracked in another issue |
| `performance` | Scanner speed or resource usage |
| `false-positive` | Check incorrectly flags safe code |
| `false-negative` | Check misses a real vulnerability |

---

## Pull Request Guidelines

1. **Branch** off `main`: `git checkout -b feat/my-check` or `fix/my-bug`.
2. **Keep PRs focused** — one feature or fix per PR.
3. **Write tests** — all new checks require pytest coverage.
4. **Update the README** if you add a new scanner feature.
5. **Pass CI** — all checks (tests, lint, build) must be green.
6. **Describe the security impact** in the PR body — include CVE/CWE references where applicable.

---

## Code of Conduct

This project follows the [Contributor Covenant v2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/). Be respectful, inclusive, and constructive. Harassment of any kind will not be tolerated.
