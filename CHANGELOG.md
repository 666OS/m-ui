# Changelog

All notable changes to `m-ui` are documented in this file.

## Unreleased

- Nothing yet.

## v0.1.2 - 2026-12-26

### Added
- **Share link import for new outbounds**: Added an **Import...** dialog to the New Outbound drawer supporting single-line URIs across all 13 outbound protocols (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`/`hy2://`, `tuic://`, `anytls://`, `socks5://`/`socks://`, `http://`/`https://`, `tt://`, `snell://`, `mierus://`/`mieru://`, and `shadowquic://`) to prefill form fields for review before saving, with safe `#name` conflict fallback and explicit warnings for insecure TLS flags or unsupported parameters.
- **Dynamic proxy groups**: Added `include-all-proxies` and `exclude-type` options to Proxy Groups so groups can automatically include enabled outbounds and filter out specific protocol types without locking individual outbounds against edits or deletion.
- **Hysteria2 obfuscation and TUIC congestion control**: Added end-to-end support for Hysteria2 `obfs`/`obfs-password` (Salamander) and TUIC `congestion_controller` in outbound forms, validation, YAML rendering, and share link import.

### Improved
- **Outbounds list freshness and layout**: Refreshed Outbounds, Proxy Groups, and Rules when switching tabs or returning to the window, prevented stale responses from overwriting newer state, truncated long server targets with hover tooltips, and kept action buttons on a single line.
- **Disabled rule visibility in Used By**: Marked disabled rules explicitly inside the **Used By** popover so operators can immediately see why a referenced outbound or proxy group remains protected.
- **Proxy group naming guard**: Disabled renaming a proxy group in the drawer while it is referenced by rules (matching outbound behavior) and moved initial focus to an editable control.

### Fixed
- **Consistent route name validation**: Applied the same naming checks to outbounds and proxy groups (rejecting `.`, `..`, slashes, commas, control characters, and reserved names) while continuing to allow Unicode, spaces, and emoji names.
- **Stale API responses**: Added `Cache-Control: no-store` to dynamic JSON API responses and bypassed browser fetch caching so changes from other tabs, CLI, or API appear immediately.

### Security
- **Stateless, credential-safe URI parsing**: Restricted the URI parser endpoint to admin UI sessions, excluded it from audit logging, capped request and URI sizes, enforced pure in-memory parsing with no outbound requests (rejecting subscription or web URLs), rejected control characters across decoded fields, bounded numeric conversions, and prevented raw URIs or unknown parameter keys from leaking into errors or warnings.
- **Obfuscation secret redaction**: Ensured Hysteria2 `obfs-password` values are masked in password inputs and redacted from bearer token responses and logs.

### Upgrade Notes
- **No database migration required**: New options are stored inside existing configuration fields; existing outbounds, proxy groups, and rules continue to work unchanged without automatic edits.

## v0.1.1 - 2026-12-25

### Added
- **Reality target check**: Added `Check targets` and `Try another` to the Inbound drawer using an embedded, independently reviewed target list with TLS 1.3/h2 handshake, redirect, and known CDN signal checks, plus latency display, cached candidate rotation (`index/total`), and a compact compatibility disclaimer.
- **IP self-signed certificate cleanup banner**: Added an opt-in banner on the Certificates page when self-signed certificates use an IP as Common Name, letting operators review affected nodes and explicitly rotate them to `localhost`.
- **GitHub issue forms**: Added structured bug report and feature request templates that route questions to Discussions and security reports to `SECURITY.md`.

### Changed
- **No silent Reality default target**: Removed the hardcoded `www.microsoft.com:443` fallback from Reality inbound creation and forms; new Reality inbounds auto-check curated targets or accept manual `host:port` input, and API requests omitting `dest` now return a validation error.
- **Unified Users Manage drawer**: Combined Note, usage limits, and bound inbounds into one local draft with a standard `Delete | Cancel | Save Changes` footer, saving changes atomically in a single request instead of reloading Mihomo on every inbound toggle.

### Improved
- **Self-signed certificate defaults**: Allowed leaving Common Name blank (defaults to `localhost`) and stopped auto-prefilling IP-based `public_host` values into new self-signed certificates, avoiding unnecessary origin IP exposure while keeping domain `public_host` prefill intact.
- **TLS certificate picker**: Skipped expired certificates when preselecting a default certificate for new TLS inbounds and added a notice when all stored certificates have expired.

### Fixed
- **Explicit domain SNI in share URIs**: Always emit domain-based `sni` (including TrustTunnel custom SNI) even when it matches the server host, unify `ServerName -> CommonName` fallback priority, keep RFC 6066 suppression for IP literals, and suppress `sni=localhost` on remote share links.
- **Self-signed flags on VMess, SOCKS5, and imported certificates**: Added `allowInsecure=1` for self-signed VMess and SOCKS5 share links and detected imported self-signed X.509 leaf certificates via signature verification (without marking CA-issued certificates insecure).

### Security
- **SSRF-hardened Reality probe**: Enforced public global-unicast IP validation, literal-IP pinned dialing, disabled proxies and redirects, bounded response sizes and timeouts, a single-flight lock (`429 Retry-After`), and strict rejection of arbitrary custom target inputs.

### Upgrade Notes
- **No database migration required**: Existing certificates, bindings, and share links remain intact with zero automatic certificate rotation. Newly created self-signed certificates with an IP `public_host` will default to `localhost` instead of writing the IP.
- **Existing IP self-signed certificates**: If you prefer to clear legacy IP Common Names from old self-signed certificates, use the new opt-in **Rotate to localhost** banner on the Certificates page and re-import updated pinned share links (such as Hysteria2) on clients.
- **API change for Reality inbound creation**: Automated callers creating Reality inbounds must now supply an explicit `dest` (empty `dest` is rejected instead of falling back to `www.microsoft.com:443`).

## v0.1.0 - 2026-12-25

### Added
- **Protocol inbounds**: Create and manage VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, Snell, Mieru, TrustTunnel, ShadowQUIC, SOCKS5, and HTTP inbounds with smart defaults, automatic key generation, conflict-free high-port allocation, and dual-stack listening (`::`, falling back to `0.0.0.0`).
- **Outbounds & routing**: Configure direct/reject and proxy outbounds, proxy groups, rules, and rule providers through schema-driven forms with validation.
- **Global configuration**: Manage log level, IPv6, DNS, and Geo auto-update settings, and inspect or copy the rendered `config.yaml`.
- **Users & quotas**: Create independent users, bind them to inbounds with auto-generated credentials, set traffic quotas, expiry dates, and monthly automatic resets, and track per-user, per-inbound, and daily traffic.
- **Subscriptions & sharing**: Export standards-aligned share links (`base64` / `raw`), QR codes, and per-user subscription URLs with optional IPv6 host support.
- **Certificates**: Generate self-signed certificates, import PEM pairs, rotate certificates, and monitor expiry with in-use protection.
- **MCP, CLI & API tokens**: Run the built-in MCP server over `--stdio` or loopback HTTP, automate via the JSON CLI, issue scoped read/write/admin API tokens, and use the interactive `m-ui menu`.
- **Monitoring & diagnostics**: View live traffic, daily totals, health events, and recent activity; stream logs with level and text filters; run `m-ui doctor` diagnostics and check for updates.
- **Safe apply & rollback**: Validate every change before applying, reload atomically, and roll back automatically when activation fails.
- **Install & lifecycle**: Install with a hardened `deploy/install.sh` (SHA-256 verification, `--listen`, pre-flight port checks, config-preserving upgrades), create and download backups with offline restore, and sign in with a one-time initial password that must be changed.

### Improved
- Serve the web UI with precompressed assets and keep the panel responsive during high-frequency traffic accounting and config updates.
- Provide English and Simplified Chinese UI with adaptive light/dark themes, confirm-password fields, and show/hide password controls.
- Update the Mihomo core from the panel or CLI with verification and automatic rollback, and check for `m-ui` releases while keeping self-upgrades on the local CLI.

### Fixed
- Exclude enabled inbounds with no bound users from the generated runtime config to prevent startup failures and unauthenticated open proxies.
- Keep traffic accounting accurate across transient disconnects, reconnect baselines, failed resets, and first-time monthly reset activation.
- Preserve user reset metadata, inbound traffic counters, rule provider IDs, and error details when a failed apply rolls back.
- Check the full port range for conflicts, re-validate ports when re-enabling inbounds, and infer missing client SNI values.
- Detect the public IPv4/IPv6 address reliably on NAT and cloud hosts, with local-interface fallback.

### Security
- Bind the panel to loopback by default (`127.0.0.1:26660`), run `m-ui` and Mihomo as an unprivileged `systemd` user with only `CAP_NET_BIND_SERVICE`, and expose `26661` only when manually running `m-ui mcp --http`.
- Serve the panel and subscription under separate random paths, return `404` for `/` and unknown paths, and require a password change on first sign-in.
- Verify installer and updater binaries with SHA-256, restrict updater redirects to allowed GitHub HTTPS hosts, and throttle port-suggestion probing.
- Clear plaintext password state on sign-out and non-forced logins, bound URI decoding length, and prevent scoped API tokens from accessing logs, backups, updates, or token management.

### Upgrade Notes
- Initial release; there are no earlier versions to upgrade from.
- Requires Linux with `systemd >= 244` on `amd64` or `arm64`; TUN/TProxy and ICMP ping are not supported (least privilege only).
