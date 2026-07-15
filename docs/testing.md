# Tien step-by-step testing

This guide covers the main flows and optional features.

## 1) Build the binary

```bash
go build -o tien ./cmd/tien
./tien --help
```

## 2) Quick local config

Create `~/.config/tien/config.yaml` and explicitly allow only local development targets:

```yaml
safety:
  allow_localhost_without_proof: true
  allow_private_ips_without_proof: true
```

Optional: enable history and URL cache:

```yaml
cache:
  history:
    enabled: true
  url:
    enabled: true
```

## 3) Pipeline test with examples

Use the files in `examples/` to validate encode/report/plot/diff:

```bash
./tien report --type text examples/url-scan.jsonl
./tien report --type md examples/repo-scan.jsonl > /tmp/report.md
./tien report --type sarif examples/repo-scan.jsonl > /tmp/report.sarif
./tien plot examples/repo-scan.jsonl > /tmp/report.html
./tien encode --to gob examples/url-scan.jsonl > /tmp/url.tien
./tien encode --to gob examples/repo-scan.jsonl > /tmp/repo.tien
./tien merge /tmp/url.tien /tmp/repo.tien > /tmp/all.tien
./tien diff /tmp/url.tien /tmp/repo.tien
```

## 4) URL scan (basic)

For a public domain, generate and publish a scoped authorization first:

```bash
./tien authorize dns --domain example.com --valid-for 24h
```

For a fully local smoke test, use the development exemptions from step 2 and a local HTTP server.

Create a targets file:

```bash
printf "https://example.com\n" > /tmp/targets.txt
```

Run the scan:

```bash
./tien scan url --targets /tmp/targets.txt --format jsonl > /tmp/url.jsonl
```

## 5) URL scan with shard

```bash
./tien scan url --targets /tmp/targets.txt --shard 1/2 --format gob > /tmp/url_shard.tien
```

## 6) Repo scan

If you have `gitleaks`, `semgrep`, and `osv-scanner` in PATH:

```bash
./tien scan repo --path . --format gob > /tmp/repo.tien
```

If you do not have local binaries, use `hybrid` mode with Docker installed.

## 7) History (local)

```bash
./tien history --limit 10
```

## 8) Policy mode

Fail if findings >= severity:

```bash
./tien scan url --targets /tmp/targets.txt --policy low --format gob > /tmp/url_policy.tien
```

## 9) Metrics (Prometheus)

```bash
./tien scan url --targets /tmp/targets.txt --metrics true --metrics-listen 127.0.0.1:9465 --format gob > /tmp/url.tien
```

In another terminal:

```bash
curl -s http://127.0.0.1:9465/metrics | head
```

## 10) Minimal TUI

```bash
./tien scan url --targets /tmp/targets.txt --tui --format gob > /tmp/url.tien
```

## 11) Plugin (custom check)

Example plugin that emits a fixed Finding via JSONL:

```bash
cat <<'PLUGIN' > /tmp/tien-plugin.sh
#!/usr/bin/env bash
cat <<'JSONL'
{"id":"custom.example","source":"repo","category":"other","target":"/tmp","severity":"low","confidence":"low","title":"Custom check","description":"Plugin example","timestamp":"2024-02-01T12:00:00Z"}
JSONL
PLUGIN
chmod +x /tmp/tien-plugin.sh
```

Config:

```yaml
plugins:
  - name: "example"
    kind: "repo"
    command: "/tmp/tien-plugin.sh"
    format: "jsonl"
    enabled: true
```

Run a repo scan and verify the result:

```bash
./tien scan repo --path . --format jsonl > /tmp/repo.jsonl
rg "custom.example" /tmp/repo.jsonl
```

## 12) Custom Semgrep rules

```yaml
repo:
  engines:
    semgrep:
      config: "rules/semgrep/tien-js.yml"
```

## 13) Unit tests

```bash
go test ./...
```

Example output (may vary):

```text
joaopedroseibel@192 tien % go test ./...
ok      github.com/seibel777/tien.app/cmd/tien        0.445s
ok      github.com/seibel777/tien.app/internal/app    0.398s
ok      github.com/seibel777/tien.app/internal/cache  (cached)
ok      github.com/seibel777/tien.app/internal/diff   (cached)
ok      github.com/seibel777/tien.app/internal/engines/repo   0.539s
ok      github.com/seibel777/tien.app/internal/history        (cached)
ok      github.com/seibel777/tien.app/internal/metrics        (cached)
ok      github.com/seibel777/tien.app/internal/plot   (cached)
ok      github.com/seibel777/tien.app/internal/plugins        0.850s
ok      github.com/seibel777/tien.app/internal/report (cached)
ok      github.com/seibel777/tien.app/internal/scan   1.004s
ok      github.com/seibel777/tien.app/internal/store  (cached)
ok      github.com/seibel777/tien.app/pkg/model       (cached)
ok      github.com/seibel777/tien.app/pkg/version     (cached)
```

Note: `go test` may need network access to download modules.

## 14) MCP server smoke test

Build Tien and run the included MCP client against the current repository:

```bash
go build -o /tmp/tien ./cmd/tien
go run ./examples/mcp-client /tmp/tien .
```

The client starts `tien mcp` over stdio, completes the MCP handshake, calls `tien_capabilities`, and prints the structured result. The MCP and authorization tests also cover root and symlink escapes, optional result filtering, uncapped findings and target batches, evidence exclusion, required explicitly selected config files, non-replaceable startup policy fields, exact-host DNS TXT scope, exact 256-bit challenges, execution-time expiry failure, fail-closed batch preflight, HTTPS transport plus address pinning for allowlisted private resolution, and structured diffs.
