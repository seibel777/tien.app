# Tien documentation

The complete user documentation lives here in the CLI repository and is mirrored at [tienapp.com/docs](https://tienapp.com/docs). Product behavior and command examples should be updated here and on the site in the same change.

## Start here

- [Getting started](getting-started.md): install, first scan, reports, fix loop, and URL scanning.
- [Command reference](commands.md): every command, common flag, format, and exit code.
- [Configuration](configuration.md): complete YAML, engines, exclusions, proof, policy, cache, and plugins.

## Workflows

- [AI agent integration](ai-agents.md): safe instructions for Codex, Claude Code, Cursor, Copilot, and other shell-capable agents.
- [CI and automation](ci-automation.md): policy gates, SARIF, baselines, shards, metrics, and history.

## Safety and support

- [Security model](security-model.md): passive checks, authorization, evidence handling, and trust boundaries.
- [Troubleshooting](troubleshooting.md): common engine, proof, pipeline, performance, and policy problems.
- [Check IDs](checks.md): stable URL IDs and repository rule patterns.
- [Testing Tien](testing.md): maintainer-focused step-by-step validation.

## Flags reference
Use the built-in help output:

```bash
tien --help
tien scan url --help
tien scan repo --help
tien report --help
tien plot --help
tien diff --help
tien merge --help
tien encode --help
tien history --help
tien hybrid --help
```

## Examples
- `examples/url-scan.jsonl`
- `examples/repo-scan.jsonl`
- `examples/report.sarif`
- `examples/plot.html`

## Keeping both copies aligned

The website renders the mirrored Markdown files from `tienland/content/docs/`. Keep filenames and content identical so users, maintainers, search engines, and AI agents see the same contract.
