# Tien Check IDs

This document lists the stable check IDs emitted by Tien scans.

## URL checks

| ID | Category | Default severity | Description |
| --- | --- | --- | --- |
| `url.fetch.error` | other | info | Request failed during passive scan. |
| `url.tls.not_https` | tls | med | Target did not negotiate HTTPS. |
| `url.tls.cert_expired` | tls | high | TLS certificate has expired. |
| `url.tls.cert_expiring_soon` | tls | low | TLS certificate expires within 30 days. |
| `url.headers.hsts_missing` | headers | low | HSTS header missing on HTTPS. |
| `url.headers.csp_missing` | headers | low | CSP header missing. |
| `url.headers.xcto_missing` | headers | info | X-Content-Type-Options missing. |
| `url.headers.xfo_missing` | headers | low | X-Frame-Options missing. |
| `url.headers.referrer_policy_missing` | headers | info | Referrer-Policy missing. |
| `url.headers.permissions_policy_missing` | headers | info | Permissions-Policy missing. |
| `url.cookies.secure_missing` | cookies | med | Cookie missing Secure attribute on HTTPS. |
| `url.cookies.httponly_missing` | cookies | low | Cookie missing HttpOnly. |
| `url.cookies.samesite_missing` | cookies | info | Cookie missing SameSite. |
| `url.cookies.samesite_none_without_secure` | cookies | med | SameSite=None set without Secure. |
| `url.cors.permissive_origin` | cors | low | CORS origin is permissive (`*`, `null`, wildcard). |
| `url.cors.wildcard_with_credentials` | cors | high | Wildcard CORS with credentials enabled. |
| `url.securitytxt.missing` | securitytxt | low | `/.well-known/security.txt` not found. |
| `url.securitytxt.empty` | securitytxt | info | `/.well-known/security.txt` is empty. |
| `url.securitytxt.missing_contact` | securitytxt | info | `Contact:` missing in security.txt. |
| `url.mixed_content.http_asset` | mixed_content | low | HTTPS page references HTTP assets. |

## Repo checks

Repo checks are normalized from external engines. IDs follow these patterns:

- `repo.secrets.gitleaks.<rule_id>`
  - Source: gitleaks
  - Category: secrets
  - Default severity: high
  - Example: `repo.secrets.gitleaks.aws_access_key`

- `repo.deps.osv.<osv_id>`
  - Source: osv-scanner
  - Category: deps
  - Severity: derived from CVSS score
  - Example: `repo.deps.osv.osv_2020_1234`

- `repo.sast.semgrep.<rule_id>`
  - Source: semgrep
  - Category: sast
  - Severity: derived from Semgrep severity
  - Example: `repo.sast.semgrep.javascript_lang_security_audit_xss`

## Tags

Common tags you will see in findings:

- `engine:gitleaks`, `engine:osv`, `engine:semgrep`
- `rule:<id>` for engine rules
- `cwe:<id>`, `owasp:<id>`, `category:<id>` when provided by semgrep metadata
