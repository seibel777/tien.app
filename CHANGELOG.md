# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]
### Added
- Local `tien mcp` stdio server for MCP-compatible coding agents.
- Typed tools for capabilities, repository scans, authorized URL scans, and artifact diffs.
- `tien authorize dns` for generating exact-host, scoped, expiring DNS TXT grants and an operator allowlist with a distinct 256-bit challenge for every repeatable `--domain`.
- DNS TXT-only authorization with all-or-nothing batch preflight.
- MCP repository-root enforcement, operator-owned startup policy fields, and evidence redaction by default.
- URL protections for private and special-use addresses, DNS rebinding, and cross-origin redirects.
- Agent integration documentation and vendor-neutral client configuration.

### Changed
- Minimum Go version is now 1.23 for the official MCP Go SDK.
- Simplified URL authorization to DNS TXT only. Legacy `http` and `dns+http` configs now fail closed, and the authorization JSON no longer emits `http_path` or `strict_method`.
- Enforced exactly 256-bit authorization challenges instead of accepting weaker 128-bit manual values.
- Made `tien authorize dns` reject unsupported scopes instead of generating grants that URL scanning cannot use.
- Removed the stale platform-specific `tien` executable from the source tree; local builds are now ignored and release binaries remain distributed through the release channels.
- Removed arbitrary MCP target and finding ceilings; the optional `max_findings` tool argument is now only a caller-selected presentation filter.
- Replaced Tien's old 2 MB Semgrep override with explicit unlimited file-size and timeout defaults, avoiding Semgrep's implicit file and slow-rule skips. `max_target_bytes`, `timeout_seconds`, and `timeout_threshold` remain operator options.
- Kept configurable runtime, response-body, redirect, retry, and concurrency budgets while leaving target and finding counts uncapped.
- The MCP URL tool is always discoverable and fails closed unless every exact host is authorized by the startup configuration.
- Replaced legacy raw `tien=<token>` ownership proof and the global `require_ownership_proof` bypass with structured authorization and narrow local/private development exemptions.
- Replaced the broad private-DNS opt-in with the exact-host `allow_resolved_private_hosts` allowlist; a listed hostname that resolves to RFC 1918 or IPv6 ULA space also requires HTTPS transport, its exact DNS TXT grant, and pinned addresses.
- Limited the `url-scan` authorization scope to built-in `GET`/`HEAD` checks; public URL-plugin batches fail closed, while explicitly proof-exempt literal localhost/private-IP development targets remain available to plugins.
- Made explicitly selected missing, unreadable, or invalid config files fail startup instead of falling back to defaults.
- Made grant expiry during URL execution abort with authorization failure; MCP returns a tool error rather than partial success.
- Updated external-engine wrappers for current CLIs: `gitleaks dir` with a distinct findings exit code, `osv-scanner scan source`, and explicit `semgrep scan` using the official `semgrep/semgrep` image.
- Rewrote repository and in-repository rule paths to the read-only `/repo` mount for Docker engine execution instead of passing inaccessible host paths into containers.

## [0.1.0] - TBD
### Added
- Initial release of the Tien CLI.
- URL scanning with passive checks (TLS, headers, cookies, CORS, security.txt, mixed content).
- Repo scanning with gitleaks, semgrep, and osv-scanner.
- Reports (text, markdown, SARIF, JSON) and HTML plot.
- Cache, history, diff, policy mode, metrics, and plugin support.
