## Roadmap

A roadmap that actually gets this finished (instead of “infinite personal project”).

### Phase 0 — Non-negotiables (setup + guardrails)
- [x] Decide engine mode: **Hybrid** (use local gitleaks if present, fallback to Docker with warning).
- [x] Implement config loader (`~/.config/tien/config.yaml`) + flag overrides.
- [x] Implement strict safety defaults for URL scanning:
  - [x] Exact-host, scoped, expiring DNS TXT authorization with a required 256-bit challenge
  - [x] All-or-nothing authorization preflight before workers, requests, and cache access
  - [x] Limit `url-scan` to built-in GET/HEAD checks and fail closed for public URL plugins
  - [x] Localhost/private-IP access disabled by default and private DNS restricted to an exact hostname allowlist, HTTPS transport, DNS TXT authorization, and pinned addresses
  - [x] SSRF and DNS-rebinding protection plus same-origin redirect enforcement
  - [x] Configurable resource budgets for timeout, response body, redirects, retries, and concurrency
  - [x] No arbitrary target-count, finding-count, or default repository file-size caps
- [x] Define stable enums: `severity`, `confidence`, `source`, `category`.

**Exit criteria:** you can run `tien --help`, load config, and URL scan won’t run on random public targets by accident.

---

### Phase 1 — Core pipeline (foundation)
- [x] Finalize `Finding` schema (repo+url single format)
- [x] Implement deterministic `fingerprint` generation + dedup strategy
- [x] Implement storage:
  - [x] `gob` writer/reader (default)
  - [x] `jsonl` writer/reader (debug)
- [x] Implement `tien merge` (merge + dedup + stable ordering)
- [x] Implement `tien report --type text` (minimum useful output)
- [x] Implement `tien encode --to jsonl` (conversion)

**Exit criteria:** `scan → merge → report` works end-to-end with stable output ordering.

---

### Phase 2 — URL scan (passive, useful, low-noise)
- [x] Implement input handling:
  - [x] stdin targets
  - [x] `--targets file`
  - [x] normalize/validate URLs
- [x] Implement fetcher:
  - [x] HEAD preferred; fallback to GET when needed
  - [x] redirect handling (bounded)
  - [x] timeouts, size limits, concurrency worker pool
- [x] Implement checks (passive-only):
  - [x] TLS: cert validity/expiry, HTTPS posture, downgrade signals
  - [x] Headers: HSTS, CSP presence/basic pitfalls, XCTO, Referrer-Policy, Permissions-Policy, frame protections
  - [x] Cookies: Secure/HttpOnly/SameSite when Set-Cookie present
  - [x] CORS: wildcard + credentials patterns, permissive origins patterns
  - [x] `/.well-known/security.txt` existence and basic parsing
  - [x] Mixed content: bounded HTML parse for `http://` assets on https pages
- [x] Implement host summary output (counts by severity + top issues)

**Exit criteria:** scanning 500–5,000 URLs completes without memory spikes and produces actionable misconfig findings.

---

### Phase 3 — Repo scan (JS/TS-first) with real engines
Start with **one engine**, then integrate the rest cleanly.

#### 3.1 Secrets (highest ROI)
- [x] Integrate `gitleaks` runner
- [x] Parse output → normalize findings
- [x] Redact evidence by default (avoid leaking secrets in reports)

**Exit criteria:** catches common secret leaks with clean, readable findings.

#### 3.2 Dependencies (SCA)
- [x] Integrate `osv-scanner`
- [x] Support npm/yarn/pnpm lockfiles
- [x] Normalize package+version+advisory into stable fingerprints

**Exit criteria:** shows vulnerable deps with clear remediation (`upgrade to X`).

#### 3.3 SAST (JS/TS rules)
- [x] Integrate `semgrep`
- [x] Default ruleset appropriate for JS/TS (configurable)
- [x] Normalize file+line+rule into stable fingerprints

**Exit criteria:** flags real insecure patterns without drowning you in garbage.

---

### Phase 4 — Reporting that doesn’t suck
- [x] `tien report --type md` (copy/paste into PR/issue)
- [x] `tien report --type sarif` (CI / code scanning integration)
- [x] Grouping options:
  - [x] by `source` (repo/url)
  - [x] by `severity`
  - [x] by `target` (domain or file path)
- [x] Add `--min-severity` filter and `--only-tags` filter
- [x] Add “Top N” summary + totals table

**Exit criteria:** you can generate one report that is readable and prioritized.

---

### Phase 5 — Plot (HTML) + run history
- [x] `tien plot` generates a single self-contained HTML report
- [x] Visuals:
  - [x] severity distribution
  - [x] findings over time (by timestamp)
  - [x] top recurring fingerprints
- [x] Optional: store a local run index (sqlite/json) to view history

**Exit criteria:** you can open `report.html` and instantly see what matters.

---

### Phase 6 — Diff + caching (this is where it becomes “daily usable”)
- [x] `tien diff old.tien new.tien`:
  - [x] new findings
  - [x] fixed findings
  - [x] changed severity/confidence
- [x] Repo caching:
  - [x] cache key = `(commit hash + config hash + engines versions)`
  - [x] skip unchanged scans fast
- [x] URL caching (optional):
  - [x] ETag/Last-Modified based revalidation for lightweight refreshes

**Exit criteria:** you can run it on every commit and only see deltas.

---

### Phase 7 — Local scale & reliability
- [x] Shard mode for URL scanning:
  - [x] `--shard 1/5` (deterministic partition)
- [x] Resource limits:
  - [x] max runtime per target
  - [x] max concurrent targets
  - [x] max memory hints (bounded buffers, streaming writes)
- [x] Retry policy (small, controlled) for transient network failures
- [x] Graceful cancellation (CTRL+C produces partial outputs safely)

**Exit criteria:** large scans finish reliably and you can parallelize runs across machines.

---

### Phase 8 — “Finish” (closure, so future-you can maintain it)
- [x] Document every check ID (`docs/checks.md`)
- [x] Golden tests for normalizers (semgrep/osv/gitleaks parsing)
- [x] GitHub Actions:
  - [x] lint + tests
  - [x] build releases + checksums
- [x] `examples/`:
  - [x] sample repo scan output
  - [x] sample URL scan output
  - [x] sample SARIF + HTML plot
- [x] `SECURITY.md` + scope/authorization notes

**Exit criteria:** you can reinstall on a new machine and be productive in <10 minutes.

---

### Optional extensions (only after Phase 6+ is solid)
- [x] Plugin system (custom checks without forking)
- [x] Custom JS/TS rules pack (Semgrep rules tailored to your stacks: Next.js/Supabase/etc.)
- [x] Prometheus exporter during scans
- [x] “Policy mode” (fail build if severity >= X)
- [x] Minimal TUI summary (no heavy UI, just a better terminal view)

---

### Phase 9 — Distribution & packaging
- [ ] Homebrew tap + formula (auto-update on release tags)
- [ ] NPM wrapper package (`npx tien`) that fetches the right binary
- [ ] Release notes automation (Release Drafter or similar)
- [ ] Single `checksums.txt` per release (all artifacts)
- [ ] SBOM generation (CycloneDX) for release artifacts
- [ ] Artifact signing + provenance (cosign/SLSA)

**Exit criteria:** installs are one command on macOS/Linux and releases include checksums + SBOM.

---

### Phase 10 — CI/CD integrations & workflow
- [ ] GitHub Action for `tien scan` (URL/repo) with SARIF upload
- [ ] GitLab CI template snippet
- [ ] Pre-commit hook example for repo scans
- [ ] Baseline/ignore file to suppress known findings
- [ ] Config profiles for `local` vs `ci` (or a `--profile` flag)

**Exit criteria:** you can drop Tien into a CI pipeline in minutes with clean, actionable output.

---

### Phase 11 — AI-agent security workflow
- [x] Document a vendor-neutral agent contract for shell-capable coding agents
- [x] Provide deterministic JSONL/JSON findings for agent reasoning
- [x] Document the baseline → fix → test → rescan → diff loop
- [x] Keep exact-host URL authorization and explicit scope mandatory in agent guidance
- [x] Add a versioned machine-readable MCP output schema
- [x] Add a local stdio MCP server with typed tools
- [x] Restrict MCP file access to an operator-selected repository root
- [x] Expose URL scanning while failing closed unless the operator policy fields loaded at startup authorize every target
- [x] Remove fixed MCP target and finding ceilings while preserving operator resource budgets
- [x] Provide a vendor-neutral MCP client configuration template
- [ ] Stream complete MCP scan artifacts with cursor pagination and backpressure, without truncating or reducing scan coverage
- [ ] Add configurable per-host concurrency in addition to the global concurrency budget
- [ ] Define origin-bound signed capability grants for each future named URL plugin or active operation; never reuse the passive built-in `url-scan` scope
- [ ] Provide maintained client-specific templates for major coding agents
- [ ] Add an optional guided command for non-technical first-time users

**Exit criteria:** a coding agent can run Tien inside an authorized repository, explain verified evidence, propose a focused fix, and prove the delta without uploading source code or silently expanding scope.

Active testing and public URL plugins are not current capabilities. Any future active operation or named plugin must remain disabled until its dedicated signed capability, consent model, and execution isolation are implemented and reviewed.
