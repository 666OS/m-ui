# Error Codes

All API errors and `--json` CLI errors share the same JSON format:

```json
{
  "ok": false,
  "error": "<code>",
  "message": "<human-readable summary>",
  "hint": "<actionable next step>"
}
```

CLI exit codes are `0` (success), `1` (business/runtime error), and `2` (argument/usage error).

## Error Reference

| Code | HTTP Status | CLI Exit | Typical Hint / Remediation |
| --- | --- | --- | --- |
| `invalid_config` | `400 Bad Request` | `1` | Fix the malformed configuration field or check `m-ui schema system-config --json`. |
| `config_test_failed` | `400 Bad Request` | `1` | Inspect the `mihomo -t` output in `message` and correct the offending field before retrying. |
| `validation_error` | `400 Bad Request` | `1` | Check field names, allowed values, and exact-case references via `m-ui schema <object> --json`. |
| `invalid_certificate` | `400 Bad Request` | `1` | Provide a valid PEM certificate and matching private key, or generate a self-signed certificate. |
| `unsupported_subscription_target` | `400 Bad Request` | `1` | Use a supported subscription `target` query value. |
| `unauthorized` | `401 Unauthorized` | `1` | Sign in via `POST /api/auth/login` or pass a valid, unexpired, unrevoked `Authorization: Bearer <token>`. |
| `forbidden` | `403 Forbidden` | `1` | Use a higher-role token (e.g. `write` for changes) or run admin-only commands locally via the `m-ui` CLI. |
| `password_change_required` | `403 Forbidden` | `1` | Change the initial admin password (`POST /api/auth/change-password`) before calling other APIs. |
| `not_found` | `404 Not Found` | `1` | Verify the resource ID or route path exists. |
| `conflict` | `409 Conflict` | `1` | Choose a unique name, remove duplicate/self references, or break proxy-group cycles. |
| `port_in_use` | `409 Conflict` | `1` | Check `m-ui context --json` (`listening_ports`) and select a free port or non-overlapping port spec. |
| `quota_exceeded` | `409 Conflict` | `1` | Increase the user's quota or reset traffic before re-enabling. |
| `user_expired` | `409 Conflict` | `1` | Extend or clear the user's `expires_at` timestamp before re-enabling. |
| `rate_limited` | `429 Too Many Requests` | `1` | Wait briefly before retrying login. |
| `permission_denied` | `500 Internal Server Error` | `1` | Check ownership and permissions on `--data-dir` and `--socket-dir` (recommended `0700`). |
| `store_error` | `500 Internal Server Error` | `1` | Run `m-ui doctor --json` to check database integrity. |
| `mihomo_not_found` | `502 Bad Gateway` | `1` | Install Mihomo (Meta) or pass `--mihomo-bin /path/to/mihomo`. |
| `mihomo_unavailable` | `502 Bad Gateway` | `1` | Ensure `m-ui serve` is running and `--socket-dir` contains the reachable Unix control socket. |
| `config_reload_failed` | `502 Bad Gateway` | `1` | Verify Mihomo is running, `SAFE_PATHS` includes the config directory, and inspect Mihomo logs. |
| `config_rollback_failed` | `502 Bad Gateway` | `1` | Inspect `m-ui doctor --json` and Mihomo logs; restore from backup if needed. |

## CLI & Fallback Codes

| Code | HTTP Status | CLI Exit | Meaning |
| --- | --- | --- | --- |
| `usage_error` | N/A | `2` | Unknown command, unknown flag, invalid argument count, or unknown `schema` object. |
| `doctor_failed` | N/A | `1` | `m-ui doctor` reported at least one `fail` check (`data.checks[]` contains per-check hints). |
| `internal_error` | `500 Internal Server Error` | `1` | Unexpected internal error. |
