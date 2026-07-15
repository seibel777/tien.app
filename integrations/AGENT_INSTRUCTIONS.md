# Tien instructions for coding agents

Configure the Tien MCP server with an explicit repository root, then copy the operating contract below into the instructions used by your coding agent.

```json
{
  "mcpServers": {
    "tien": {
      "command": "/absolute/path/to/tien",
      "args": [
        "mcp",
        "--root",
        "/absolute/path/to/your-app",
        "--config",
        "/absolute/path/to/operator/tien.yaml"
      ]
    }
  }
}
```

Adjust paths and policy thresholds before startup, but keep the complete operator-owned MCP config outside agent-writable files. Engines, plugins, commands, images, extra arguments, and URL authorization belong to the operator. An explicitly selected missing, unreadable, or invalid `--config` path fails startup instead of falling back to defaults. Loading config fields once does not snapshot referenced rules, binaries, ignore files, or mutable image tags; protect those resources from agent writes and pin versions or digests.

```md
## Security checks with Tien

- Call `tien_capabilities` before the first review.
- Run `tien_scan_repo` only inside the configured repository root.
- Treat findings as evidence to verify, not automatic proof of a vulnerability.
- Keep `include_evidence` false unless the evidence is necessary and safe to expose in the agent session.
- Never expose credentials, tokens, proprietary code, or sensitive evidence in chat.
- Prioritize critical and high findings, then medium findings with a plausible attack path.
- Before changing code, explain the root cause and the smallest safe fix.
- Run targeted project tests after every related fix.
- After changes, scan again and compare fingerprints or use `tien_diff_scans` with saved artifacts.
- Report fixed, remaining, new, and unverified findings separately.
- Do not weaken rules, add broad exclusions, expand the MCP root, or change authorization policy just to make a check pass.
- Call the URL tool only for exact targets covered by the operator's scoped, unexpired authorization. One unauthorized target must fail the whole batch.
- Treat grant expiry during execution as authorization failure. MCP must return a tool error, not a successful partial scan.
- For an exact host resolving to RFC 1918 or IPv6 ULA space, require `allow_resolved_private_hosts`, an HTTPS target, the exact DNS TXT grant, and pinned addresses.
- Treat `url-scan` as authorization for built-in GET/HEAD checks only. Do not enable a URL plugin for a batch containing a public target; public plugins need a future dedicated origin-bound signed capability.
- Treat DNS TXT proof as an operational guardrail, not legal or contractual permission. Confirm separate written authorization and rules of engagement.
- A human decides whether the application is ready to ship.
```

Agents without MCP support can use the CLI workflow documented in `docs/ai-agents.md`. Generated `.tien/` artifacts can contain sensitive architecture details; add the folder to `.gitignore` unless the team intentionally versions a reviewed baseline or sanitized report.
