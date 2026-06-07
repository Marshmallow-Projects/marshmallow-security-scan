# Roadmap

This document tracks planned and in-progress improvements to `marshmallow-scan`.
Items are roughly ordered by priority. PRs for any of these are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## v1.1 — Expanded Coverage

- [ ] **CORS misconfiguration scanner** — detect wildcard `Access-Control-Allow-Origin: *` and credentialed CORS mismatches
- [ ] **Cookie security flags** — flag cookies missing `Secure`, `HttpOnly`, or `SameSite`
- [ ] **Subdomain takeover detection** — probe dangling CNAME records pointing to unclaimed cloud services
- [ ] **TLS version/cipher audit** — flag SSLv3, TLS 1.0/1.1 and weak cipher suites via `ssl.SSLContext`
- [ ] **HTTP method enumeration** — issue `OPTIONS` request and warn on dangerous methods (`TRACE`, `CONNECT`, `DELETE`)

## v1.2 — Directory Scanner Improvements

- [ ] **Git history secret scan** — scan `git log -p` output for secrets committed and later removed
- [ ] **Dependency vulnerability check** — parse `requirements.txt` / `package.json` and cross-reference against OSV.dev
- [ ] **SAST-style taint analysis** — track user input from request handlers to dangerous sinks
- [ ] **YAML/JSON config auditor** — flag insecure default values (e.g., `debug: true`, `verify_ssl: false`)
- [ ] **Dockerfile hardening checks** — detect `USER root`, missing `HEALTHCHECK`, `latest` base image tags

## v1.3 — Developer Experience

- [ ] **`--format` flag** — support `table` (default), `json`, `sarif`, and `github-annotations` output formats
- [ ] **SARIF export** — emit [SARIF 2.1](https://sarifweb.azurewebsites.net/) for GitHub Code Scanning integration
- [ ] **Pre-commit hook** — ship a `.pre-commit-hooks.yaml` so teams can gate commits on secret detection
- [ ] **Config file support** — read `.marshmallow.toml` for per-project skip rules and severity overrides
- [ ] **CI summary mode** — `--ci` flag that outputs a compact one-line summary suitable for PR comments

## v2.0 — Platform Integrations

- [ ] **GitHub App** — scan PRs on open and post findings as review comments
- [ ] **VS Code extension** — inline gutter warnings for secrets and deprecated functions
- [ ] **Web dashboard** — store and diff scan results over time
- [ ] **Slack/Teams notifications** — post scan summaries to a webhook on each run

---

## Contributing

If you want to work on any of these items, open an issue first so we can discuss the approach and avoid duplicate effort. See the [good first issue](https://github.com/Marshmallow-Projects/marshmallow-security-scan/labels/good%20first%20issue) label for beginner-friendly tasks.
