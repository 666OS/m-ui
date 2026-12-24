# Deployment Guide (Linux systemd VPS)

This guide covers self-hosted deployment of `m-ui` on a Linux `systemd` VPS behind a reverse proxy.

## Supported Environments

| Dimension | Supported | Not Supported |
| --- | --- | --- |
| OS & Init | Linux with `systemd` (`>= 244` recommended, e.g. Debian 11+, Ubuntu 20.04+, RHEL/Rocky/Alma 9+) | Non-Linux, CentOS 7 (`systemd 219`), Alpine / OpenRC, SysVinit, no-systemd containers |
| CPU Arch | `amd64` (`GOAMD64=v1`, Mihomo `amd64-compatible`), `arm64` | `armv7`, `386`, `riscv64`, `loong64`, `s390x`, `mips` |
| Capabilities | `CAP_NET_BIND_SERVICE` only (least-privilege proxy inbounds) | TUN, TProxy, ICMP ping (`CAP_NET_ADMIN` / `CAP_NET_RAW` are not granted) |

> **SELinux note:** On RHEL / Rocky / Alma 9 with SELinux enforcing, check `ausearch -m avc -ts recent` if `/usr/local/bin/m-ui`, `/var/lib/m-ui`, or `/run/m-ui/m-ui.sock` is blocked.

## 1. Quick Install

### Default (remote HTTPS release + fail-closed SHA-256)

```bash
curl -fsSL https://raw.githubusercontent.com/666OS/m-ui/main/deploy/install.sh | sudo bash
```

### Pin a specific version (download and inspect first)

```bash
curl -fsSL https://raw.githubusercontent.com/666OS/m-ui/v0.1.0/deploy/install.sh -o install.sh
less install.sh
sudo bash install.sh --version v0.1.0
```

### Offline / local binary install

```bash
sudo bash deploy/install.sh --bin /path/to/m-ui-linux-amd64 --mihomo-bin /path/to/mihomo
```

`--mihomo-bin` is written verbatim into the systemd `ExecStart`. The unit sets `ProtectHome=true` and `PrivateTmp=true`, so the binary must not live under `/home`, `/root`, `/tmp`, or `/var/tmp` (symlinks are resolved before checking), and it must be readable and executable by the `m-ui` user. Prefer `/var/lib/m-ui/bin/mihomo` or `/usr/local/bin/mihomo`.

## 2. Key Paths & Permissions

| Path | Purpose | Notes |
| --- | --- | --- |
| `/usr/local/bin/m-ui` | Panel binary | `0755`, replaced atomically by `m-ui update`; previous binary kept at `/usr/local/bin/m-ui.bak` |
| `/var/lib/m-ui/bin` | Core binary directory | `0755`, owned by `root:root` |
| `/var/lib/m-ui/bin/mihomo` | Mihomo core binary (default) | `0755`, owned by `root:root` (readable/executable by `m-ui`, not writable), verified via SHA-256 + `mihomo -v`; only differs when the installer was given `--mihomo-bin` or found `mihomo` on `PATH` |
| `/var/lib/m-ui` | `StateDirectory` | Mode `0700`, owned by `m-ui:m-ui`; holds SQLite DB, backups, certs, rendered `config.yaml`, and logs |
| `/run/m-ui/m-ui.sock` | Local admin Unix socket | Mode `0600` inside `0700` `RuntimeDirectory` |
| `/var/lib/m-ui/.initial-admin-password` | One-time initial password | Mode `0600`; deleted automatically after first password change |
| `/etc/systemd/system/m-ui.service` | Unit file | Runs as `m-ui:m-ui`, `UMask=0077`, `CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` |

## 3. View or Rotate Panel Paths

Always run `m-ui paths` as the `m-ui` service user so SQLite file ownership stays intact:

```bash
sudo -u m-ui m-ui paths --data-dir /var/lib/m-ui
```

To rotate `web_path` / `sub_path` or set `public_url`:

```bash
sudo -u m-ui m-ui paths set --data-dir /var/lib/m-ui --web-path /new-random-path/ --sub-path /sub/ --public-url https://sub.example.com
sudo systemctl restart m-ui
```

`public_url` is used only as the base URL for subscription links; it does not change the panel URL.

On a fresh install, the installer prints the one-time initial admin password at the end of the summary. You can also read it before the first sign-in (the file is deleted automatically after the first password change):

```bash
sudo cat /var/lib/m-ui/.initial-admin-password
```

On upgrades, keep using your existing admin password.

## 4. Reverse Proxy Setup

By default, `m-ui` binds to `127.0.0.1:26660`. Terminate TLS on a reverse proxy and add a systemd drop-in that passes `--secure-cookie` and trusts the local proxy via `--trusted-proxy`. Without `--trusted-proxy`, `m-ui` ignores `X-Forwarded-For` and `X-Forwarded-Proto`, so the client IP and HTTPS scheme are not detected.

```bash
sudo mkdir -p /etc/systemd/system/m-ui.service.d
sudo tee /etc/systemd/system/m-ui.service.d/proxy.conf >/dev/null <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/bin/m-ui serve --data-dir /var/lib/m-ui --socket-dir /run/m-ui --listen 127.0.0.1:26660 --mihomo-bin /var/lib/m-ui/bin/mihomo --secure-cookie --trusted-proxy 127.0.0.1/32
EOF
sudo systemctl daemon-reload && sudo systemctl restart m-ui
```

Keep the empty `ExecStart=` line: systemd requires it to clear the unit's original command before applying the override. If your proxy connects over IPv6 loopback, add `--trusted-proxy ::1/128`; if you installed with a custom `--listen` or `--mihomo-bin`, use those values here.

### Nginx example

```nginx
server {
    listen 443 ssl http2;
    server_name panel.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:26660;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_buffering off; # SSE: /<web_path>/api/system/logs/stream (backend also sends X-Accel-Buffering: no)
    }
}
```

### Caddy example

```caddyfile
panel.example.com {
    reverse_proxy 127.0.0.1:26660 {
        flush_interval -1
    }
}
```

## 5. Low-Memory VPS (512 MB RAM)

Add a systemd drop-in to bound the Go heap:

```bash
sudo mkdir -p /etc/systemd/system/m-ui.service.d
sudo tee /etc/systemd/system/m-ui.service.d/memory.conf >/dev/null <<'EOF'
[Service]
Environment="GOMEMLIMIT=192MiB"
EOF
sudo systemctl daemon-reload && sudo systemctl restart m-ui
```

## 6. 5-Step Post-Deploy Verification

Run these checks in order after install or upgrade:

1. **Process running with no restart loop**:
   ```bash
   systemctl status m-ui --no-pager
   systemctl show m-ui -p NRestarts
   ```
2. **Local loopback health check** (`200` or `401` on API; `404` on bare `/`):
   ```bash
   curl -sS -o /dev/null -w "%{http_code}\n" http://127.0.0.1:26660/
   sudo -u m-ui m-ui status --json
   ```
3. **Reverse-proxy entry check** (bare `/` returns `404`, configured `<web_path>` returns `200`):
   ```bash
   curl -sS -o /dev/null -w "%{http_code}\n" https://panel.example.com/
   curl -sSL -o /dev/null -w "%{http_code}\n" https://panel.example.com/<web_path>
   ```
4. **Database and socket not exposed publicly**:
   ```bash
   ss -tlnp | grep -E '26660|26661'
   ls -ld /var/lib/m-ui /run/m-ui
   ls -l /run/m-ui/m-ui.sock
   ```
   Confirm `26660` binds to `127.0.0.1` only. `26661` is not a permanent listener: it appears only while you manually run `m-ui mcp --http 127.0.0.1:26661`. Directories are `0700`, and `m-ui.sock` is `0600`.
5. **Log tail clean (no startup errors)**:
   ```bash
   journalctl -u m-ui -n 50 --no-pager
   ```

## 7. Updates & Rollback

Lifecycle commands are strictly CLI-only:

```bash
# Check/update Mihomo core (SHA-256 verified, mihomo -t post-check, auto-rollback from .bak)
sudo m-ui core status --mihomo-bin /var/lib/m-ui/bin/mihomo
sudo m-ui core update --version latest --mihomo-bin /var/lib/m-ui/bin/mihomo
sudo systemctl restart m-ui

# Update m-ui panel (SHA-256 verified, health probe, auto-rollback from .bak on failure)
sudo m-ui update --version latest
```

`m-ui core update` replaces the binary on disk but does not restart the running service; run `sudo systemctl restart m-ui` to start using the new core. If the installer used a custom `--mihomo-bin`, pass that path instead of `/var/lib/m-ui/bin/mihomo`. Upgrades through `deploy/install.sh` preserve a custom Mihomo path from the existing unit unless `--mihomo-bin`, `--mihomo-version`, or `--install-mihomo` is given.

`m-ui update` restarts the service itself after verification and writes a pre-update database backup to `/var/lib/m-ui/backups/m-ui.db.pre-update`.

If a manual rollback is needed, restore `/usr/local/bin/m-ui.bak` or `/var/lib/m-ui/bin/mihomo.bak` (or the `.bak` next to a custom Mihomo path) and restart `m-ui`.

## 8. Backup & Restore

- Save local snapshots from **Settings → Backups** or create an on-demand backup with `sudo -u m-ui m-ui backup --out <file.db>` (e.g. for a weekly cron job).
- Store off-host copies of backup `.db` files securely (they contain node credentials and certificates).
- **Restore requires service downtime** — stop `m-ui` before replacing the database. Before overwriting, `m-ui` automatically saves the current database next to it as `m-ui.db.pre-restore-<UTC>.bak` (reported as `pre_restore_bak` in `--json` output):

```bash
sudo systemctl stop m-ui
sudo -u m-ui m-ui restore --file /path/to/backup.db
sudo systemctl start m-ui
```

## 9. Uninstall

`m-ui uninstall` removes the systemd unit, drop-ins, `/usr/local/bin/m-ui`, `.bak`, and `/run/m-ui`. By default it preserves `/var/lib/m-ui`; `--purge` also deletes `/var/lib/m-ui` and the `m-ui` user/group (external custom `--mihomo-bin` paths are never deleted).

```bash
# Preview actions without changing anything
sudo m-ui uninstall --yes --dry-run

# Keep /var/lib/m-ui data (default; same as Uninstall in `sudo m-ui menu`)
sudo m-ui uninstall --yes

# Remove service, binary, ALL data, and the m-ui user/group (destructive)
sudo m-ui uninstall --yes --purge
```

`sudo m-ui menu` → `Uninstall` always preserves data (it does not expose `--purge`).

If `/usr/local/bin/m-ui` is missing or broken, fall back to the installer script:

```bash
curl -fsSL https://raw.githubusercontent.com/666OS/m-ui/main/deploy/install.sh | sudo bash -s -- --uninstall
curl -fsSL https://raw.githubusercontent.com/666OS/m-ui/main/deploy/install.sh | sudo bash -s -- --uninstall --purge
```
