# Security Policy

## Supported Versions

This project is a local-first CLI. Security fixes are provided for the latest released version only.

## Reporting a Vulnerability

If you discover a security issue in Tien:

- Prefer GitHub Security Advisories (private) for coordinated disclosure.
- Include steps to reproduce and any relevant logs.

Do not open a public issue for sensitive findings.

## Scope and Authorization

Tien's built-in checks are passive (GET/HEAD for URLs, static analysis for repos). You are responsible for:

- Scanning only targets you own or are authorized to assess.
- Complying with applicable laws, policies, and program rules.

Tien does not attempt exploitation or active testing.

External plugins are trusted operator processes, not sandboxed Tien checks. Review them, restrict their filesystem and network access, and ensure they remain read-only. MCP conservatively marks a scan tool as potentially destructive whenever an enabled plugin can run for that source.

Every public URL target must present a structured, scoped, and expiring DNS TXT authorization for its exact hostname. Generate it with `tien authorize dns`, then publish it at `_tien-authorization.<host>.`. Authorization is checked for the complete batch before cache access, workers, or built-in target requests run; one unauthorized target stops the complete batch.

Authorization must remain valid for the execution window. If the earliest grant expires while a URL run is executing, Tien aborts the run and reports authorization failure. MCP returns this as a tool error, never as a successful partial scan.

The `url-scan` scope authorizes only Tien's current built-in `GET`/`HEAD` checks. A batch containing any public target fails closed when a URL plugin is enabled. URL plugins can currently run only against explicitly proof-exempt literal localhost or private-IP development targets. They require a separate, origin-bound signed capability before they can be considered for public targets.

DNS TXT proof is a cooperative operational signal that helps prevent accidental scope expansion. It is not legal or contractual authorization, does not replace written permission or rules of engagement, and cannot prevent a modified binary or fork from removing the check.

Tien does not use arbitrary target-count, finding-count, or default repository file-size caps as an authorization mechanism. It retains configurable resource budgets for per-target runtime, response-body size, redirects, retries, and concurrency, and it remains passive: no exploitation, brute force, payload injection, aggressive crawling, or wordlists.

URL networking rejects credentials and fragments and restricts redirects to the same scheme, hostname, and effective port. Localhost and literal private IPs require separate explicit development exemptions. A hostname that resolves to RFC 1918 or IPv6 ULA space must appear exactly in the operator-owned `allow_resolved_private_hosts` allowlist, use an HTTPS target, and present its exact DNS TXT grant. Resolved addresses are pinned for the run. The allowlist does not permit wildcards, loopback through a non-local name, link-local, CGNAT, metadata, multicast, or unspecified addresses.

## MCP Server Boundary

`tien mcp` restricts tool file access to the repository root selected by the person starting the server. Requested repository and scan-artifact paths cannot escape that root, including through symlinks.

The MCP URL tool is discoverable, but execution fails closed until the operator-owned policy fields loaded at startup authorize every target. An explicitly selected missing, unreadable, or invalid `--config` path fails server startup instead of falling back to defaults. Neither scan tool accepts agent-controlled replacement config, so a tool call cannot introduce plugins, commands, images, extra arguments, or weaker authorization. Referenced rule files, plugin binaries, ignore files, and mutable image tags are not snapshotted by Tien and can still drift after startup; keep them outside agent-writable roots where practical, protect their permissions, and pin immutable versions or digests. MCP does not impose a target-count or finding-count ceiling, and an agent cannot trade authorization for a smaller result set.

Finding evidence is omitted from MCP responses by default. Agents must request it explicitly, and the MCP client remains responsible for protecting any evidence placed into its session.
