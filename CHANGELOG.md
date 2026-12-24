# Changelog

All notable changes to `m-ui` are documented in this file.

## Unreleased

- Nothing yet.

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
