<div align="center">
  <h1>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-mark-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="web/public/logo-mark.svg" />
      <img src="web/public/logo-mark.svg" width="96" height="96" alt="m-ui" />
    </picture>
    <br />
    m-ui
  </h1>

  <p>Mihomo Server Control Panel</p>

  <p>
    <a href="#quick-install">Quick Install</a> ·
    <a href="docs/deployment-guide.md">Deployment Guide</a> ·
    <a href="SECURITY.md">Security</a> ·
    <a href="docs/errors.md">Errors</a> ·
    <a href="LICENSE">License</a>
  </p>
</div>

<p align="center">English | <a href="README.zh-CN.md">简体中文</a></p>

---

An AI-ready control panel for **Mihomo (Meta)** — set up nodes, manage users, and share subscriptions safely.

> **Supported:** Linux `amd64` / `arm64` (`systemd >= 244`: Debian 11+, Ubuntu 20.04+, RHEL / Rocky / Alma 9+).  
> **Not supported:** CentOS 7, OpenRC / Alpine, ARMv7, non-Linux; least privilege only (no TUN / TProxy).

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/666OS/m-ui/main/deploy/install.sh | sudo bash
```

**Next**:
1. On your local machine, open an SSH tunnel (default loopback listen): `ssh -L 26660:127.0.0.1:26660 <user>@<server>`
2. Open the `Panel` URL printed by the installer (e.g. `http://127.0.0.1:26660/<web_path>`). Root `/` returns `404` by design; re-print it anytime with `sudo -u m-ui m-ui paths --data-dir /var/lib/m-ui`.
3. Sign in with the one-time initial password printed at the end of a fresh install (also at `sudo cat /var/lib/m-ui/.initial-admin-password`); first sign-in requires a password change. On upgrades, use your existing admin password.

For `--listen 0.0.0.0:<port>` (no tunnel needed; replace `<server-ip>`), pinned versions, offline installs, reverse proxy (Nginx / Caddy), TLS, and low-memory tuning, see [docs/deployment-guide.md](docs/deployment-guide.md).

## Features

- **Set up once, never break your server**: Create and manage nodes visually with smart defaults, auto-generated keys and certificates, and conflict-free ports. Every change is tested before going live and rolled back automatically if anything fails.
- **Create users & hand out links in seconds**: Add independent accounts, bind them to any nodes with auto-generated credentials, set traffic quotas, expiry dates, and automatic monthly resets, then share QR codes or a subscription link (IPv4/IPv6 ready).
- **AI & automation ready**: Built-in MCP server (zero-port `--stdio` and local HTTP), JSON CLI, and scoped API tokens let AI assistants and scripts manage users and nodes safely without root SSH.
- **Track usage & fix issues fast**: See real-time traffic, per-user and per-node consumption, live logs, port conflicts, and built-in health checks at a glance.
- **Locked down out of the box**: Verified installer with pre-flight port checks, unprivileged `systemd` isolation, localhost-only panel access, separate subscription URLs, and CLI-only panel self-updates and uninstall.
- **Clean, approachable UI**: Lightweight web panel with an interactive terminal menu, multi-language support, and adaptive light/dark themes.

## Screenshots

![m-ui overview](docs/assets/screenshot-main.png)

## Common Commands

| Command | Description |
| --- | --- |
| `m-ui` / `m-ui menu` | Open the interactive terminal menu |
| `m-ui status --json` | Check panel and Mihomo status |
| `sudo -u m-ui m-ui doctor` | Run health and configuration diagnostics |
| `sudo -u m-ui m-ui paths --data-dir /var/lib/m-ui` | View or change panel and subscription paths |
| `sudo m-ui update` | Update `m-ui` with verification and auto-rollback |
| `sudo m-ui core update --mihomo-bin /var/lib/m-ui/bin/mihomo` | Update Mihomo with verification and auto-rollback |
| `sudo -u m-ui m-ui backup --out <file.db>` | Save a database backup |
| `sudo -u m-ui m-ui restore --file <file.db>` | Restore a backup (stop `m-ui.service` first) |
| `sudo -u m-ui m-ui reset-admin` | Reset the admin password |
| `sudo m-ui uninstall --yes [--purge]` | Uninstall (`--purge` deletes all data) |
| `m-ui mcp --stdio` | Run MCP locally (recommended) |
| `m-ui mcp --http 127.0.0.1:26661` | Run MCP over local HTTP (token required) |

## Security

- Listens on localhost only by default (`26660` for the panel; `26661` only when manually running `m-ui mcp --http`); put it behind a TLS reverse proxy for public access.
- Separates the panel URL from the subscription URL and returns `404` for `/` and unknown paths.
- Generates a one-time initial password that must be changed on first sign-in.
- Keeps panel self-updates and uninstall strictly on the local CLI; core updates and backups are available to authenticated web admin sessions only, and Bearer API tokens cannot access admin-only endpoints.
- Scoped API tokens cannot access logs, backups, updates, or token management.

## Documentation & Notes

- [Deployment Guide](docs/deployment-guide.md) — Linux `systemd`, reverse proxy, TLS, and low-memory setup.
- [Security](SECURITY.md) — Trust boundary and hardening tips.
- [Errors](docs/errors.md) — Error codes and recovery hints.
- Subscriptions export standard share links (`base64` / `raw`) with optional IPv6 host support.

## License

Licensed under [AGPL-3.0](./LICENSE).  
Bug reports and ideas are welcome via Issues. This project does not accept unsolicited pull requests — please open an Issue first to discuss.
