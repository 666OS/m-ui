# Security Policy

## Supported Versions

Security fixes are provided for the **latest release** only. Please update to the latest release before reporting an issue.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories before opening a public issue. To help us triage quickly, please include:

- `m-ui` version
- Install method (e.g., `deploy/install.sh` or manual build)
- Affected component (panel, HTTP API, subscription server, MCP server, CLI, or installer/systemd unit)
- Minimal reproduction steps
- Whether authentication is required (none, API token role, or admin session)

## Scope

- **In scope**: the `m-ui` panel, HTTP API, subscription server, MCP server, CLI, and `deploy/install.sh` / systemd unit in this repository.
- **Out of scope**:
  - Vulnerabilities in **Mihomo** itself (please report those to `MetaCubeX/mihomo`).
  - Running the panel over plain HTTP without TLS configured.
  - Issues requiring an already-authenticated admin session or write- or admin-scoped API token (still blocked from admin-only endpoints), unless they lead to unintended host code execution or file access outside the documented trust boundary.

## Trust Boundary & Hardening

By default under `systemd`, `m-ui` and the managed `mihomo` child process share the dedicated non-root user `m-ui:m-ui` with only `CAP_NET_BIND_SERVICE` (see `deploy/m-ui.service` for sandboxing directives). Because they share a Unix account, this is a **shared trust boundary**: a compromise of `mihomo` could access `/var/lib/m-ui` (database, certificates, rendered configuration) and `/run/m-ui/m-ui.sock`.

- Default `deploy/install.sh` installs `/var/lib/m-ui/bin` and the `mihomo` binary as `root:root` (`0755`), preventing a compromised `m-ui` or `mihomo` process from overwriting the core binary. The service grants only `CAP_NET_BIND_SERVICE` (no `CAP_NET_ADMIN` or `CAP_NET_RAW`, so TUN/TProxy/ICMP ping are not supported), and `ProtectHome=true` / `PrivateTmp=true` prevent `--mihomo-bin` from residing under `/home`, `/root`, `/tmp`, or `/var/tmp` (see [docs/deployment-guide.md](docs/deployment-guide.md)).
- Keep `--listen 127.0.0.1:26660` bound to loopback and terminate public TLS on a reverse proxy (Caddy, Nginx, or Cloudflare Tunnel) with `--secure-cookie` and explicit `--trusted-proxy <CIDR>`. Exposing `--listen 0.0.0.0:<port>` serves the panel over plain HTTP. Omitting `--trusted-proxy` causes `X-Forwarded-For` and `X-Forwarded-Proto` to be ignored, merging all proxied clients onto the proxy IP for login rate limiting and breaking `isHTTPS` detection (`Secure` cookies and HSTS will not be set automatically).
- Restrict public access to the panel using firewall rules, IP allowlists, or reverse-proxy authentication in addition to `m-ui`'s login and mandatory first-login password change.
- Panel and subscription routes are separated: the panel serves under a random `web_path` (a missing trailing slash redirects with `308`), subscriptions serve under `sub_path` (default `/sub/`), and `/` or unknown paths return `404`. The subscription endpoint `GET <sub_path><token>` authenticates solely by the user's `sub_token` (no session or Bearer auth).
- Bearer API tokens have `read`, `write`, or `admin` roles, and all Bearer tokens are blocked from admin-only endpoints: `/api/tokens*`, `/api/plan/*`, `/api/system/backup*`, `/api/system/config/rendered`, `/api/system/restart`, `/api/system/core/update`, `/api/system/logs*`, `/api/auth/change-password`, `/api/users/*/links`, `/api/users/*/reset-token`, and non-read `/api/rule-providers*`.
- `m-ui mcp --http` does not auto-start with `m-ui.service`; it enforces loopback binding, Bearer token authentication, and loopback `Host`/`Origin` checks, and restricts `plan_apply` to `dry_run=true`. `m-ui mcp --stdio` runs with the `admin` role locally.
- Installer and updater enforce fail-closed SHA-256 checksum verification, HTTPS-only downloads, GitHub host allowlists, and redirect limits (`deploy/install.sh` uses `--max-redirs 5`, `--proto '=https'`, `--proto-redir '=https'`, `--tlsv1.2`, and `--max-filesize`; `internal/updater` enforces HTTPS, allowlisted GitHub hosts, and at most 10 redirects).
- Retrieve the one-time initial admin password from `<data-dir>/.initial-admin-password` (`0600`); an interactive install also prints it once to the terminal. It is deleted automatically after the first password change and never written to `journald`.
- Keep the local admin Unix socket (`<socket-dir>/m-ui.sock`, mode `0600`) and `mihomo.sock` (`0600`) inside a `0700` directory.
- `m-ui update` and `m-ui uninstall` are strictly CLI-only and never exposed over HTTP API or MCP. `m-ui core` corresponds to `POST /api/system/core/update`, which returns `403` for Bearer API tokens (admin-only path); under the default `deploy/install.sh` layout, `/var/lib/m-ui/bin` is owned by `root:root` and unwritable so it fails closed, and only when a custom `--mihomo-bin` is writable by the `m-ui` user can an authenticated Web UI admin session trigger a core update.
