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

  <p>Mihomo 服务端控制面板</p>

  <p>
    <a href="#quick-install">快速安装</a> ·
    <a href="docs/deployment-guide.md">部署指南</a> ·
    <a href="SECURITY.md">安全</a> ·
    <a href="docs/errors.md">错误码</a> ·
    <a href="LICENSE">许可证</a>
  </p>
</div>

<p align="center"><a href="README.md">English</a> | 简体中文</p>

---

面向 AI 自动化的 **Mihomo (Meta)** 控制面板——安全地配置节点、管理用户并分发订阅。

> **支持：** Linux `amd64` / `arm64`（`systemd >= 244`：Debian 11+、Ubuntu 20.04+、RHEL / Rocky / Alma 9+）。  
> **不支持：** CentOS 7、OpenRC / Alpine、ARMv7、非 Linux 系统；仅以最小权限运行（不支持 TUN / TProxy）。

<a id="quick-install"></a>

## 快速安装

```bash
curl -fsSL https://raw.githubusercontent.com/666OS/m-ui/main/deploy/install.sh | sudo bash
```

**下一步**：
1. 在本地电脑建立 SSH 隧道（默认仅监听回环）：`ssh -L 26660:127.0.0.1:26660 <user>@<server>`
2. 打开安装程序打印的 `Panel` URL（如 `http://127.0.0.1:26660/<web_path>`）。根路径 `/` 按设计返回 `404`；忘记时可用 `sudo -u m-ui m-ui paths --data-dir /var/lib/m-ui` 再查。
3. 使用全新安装结束时打印的一次性初始密码登录（也可 `sudo cat /var/lib/m-ui/.initial-admin-password`），首次登录须改密；升级则使用现有管理员密码。

如需 `--listen 0.0.0.0:<port>`（无需隧道，替换 `<server-ip>`）、固定版本、离线安装、反向代理（Nginx / Caddy）、TLS 及低内存调优，请参阅 [docs/deployment-guide.md](docs/deployment-guide.md)。

## 功能特性

- **一次配置，长期稳定**：通过可视化方式创建和管理节点，内置智能默认值、自动生成的密钥与证书以及无冲突端口。每次变更在上线前都会经过验证，任何失败都会自动回滚。
- **数秒内创建用户并分发链接**：添加独立账户，使用自动生成的凭据将其绑定到任意节点，设置流量配额、到期时间与每月自动重置，然后分享二维码或订阅链接（支持 IPv4/IPv6）。
- **为 AI 与自动化而生**：内置 MCP 服务（零端口 `--stdio` 与本地 HTTP）、JSON CLI 及限定作用域的 API 令牌，让 AI 助手和脚本无需 root SSH 即可安全管理用户与节点。
- **实时掌握用量，快速定位问题**：实时流量、按用户与按节点的消耗、实时日志、端口冲突以及内置健康检查一目了然。
- **开箱即用的安全加固**：经过验证的安装程序（含端口预检）、非特权 `systemd` 隔离、面板仅限本机访问、独立的订阅 URL，以及仅通过 CLI 完成的面板自更新与卸载。
- **简洁易用的界面**：轻量级 Web 面板，提供交互式终端菜单、多语言支持以及自适应浅色/深色主题。

## 截图

![m-ui 概览](docs/assets/screenshot-main.png)

## 常用命令

| 命令 | 说明 |
| --- | --- |
| `m-ui` / `m-ui menu` | 打开交互式终端菜单 |
| `m-ui status --json` | 查看面板与 Mihomo 状态 |
| `sudo -u m-ui m-ui doctor` | 运行健康与配置诊断 |
| `sudo -u m-ui m-ui paths --data-dir /var/lib/m-ui` | 查看或修改面板与订阅路径 |
| `sudo m-ui update` | 更新 `m-ui`（含校验与自动回滚） |
| `sudo m-ui core update --mihomo-bin /var/lib/m-ui/bin/mihomo` | 更新 Mihomo（含校验与自动回滚） |
| `sudo -u m-ui m-ui backup --out <file.db>` | 保存数据库备份 |
| `sudo -u m-ui m-ui restore --file <file.db>` | 恢复备份（请先停止 `m-ui.service`） |
| `sudo -u m-ui m-ui reset-admin` | 重置管理员密码 |
| `sudo m-ui uninstall --yes [--purge]` | 卸载（`--purge` 会删除所有数据） |
| `m-ui mcp --stdio` | 在本地运行 MCP（推荐） |
| `m-ui mcp --http 127.0.0.1:26661` | 通过本地 HTTP 运行 MCP（需要令牌） |

## 安全

- 默认仅监听本机（面板使用 `26660`；仅在手动运行 `m-ui mcp --http` 时使用 `26661`）；如需公网访问，请置于 TLS 反向代理之后。
- 将面板 URL 与订阅 URL 分离，对 `/` 及未知路径返回 `404`。
- 生成一次性初始密码，首次登录时必须修改。
- 面板自更新与卸载严格仅限本地 CLI；内核更新与备份仅对已登录的 Web 管理员会话开放，Bearer API 令牌无法访问管理员专用端点。
- 限定作用域的 API 令牌无法访问日志、备份、更新或令牌管理。

## 文档与说明

- [部署指南](docs/deployment-guide.md) — Linux `systemd`、反向代理、TLS 与低内存配置。
- [安全](SECURITY.md) — 信任边界与加固建议。
- [错误码](docs/errors.md) — 错误码与恢复提示。
- 订阅会导出标准分享链接（`base64` / `raw`），可选支持 IPv6 主机。

## 许可证

基于 [AGPL-3.0](./LICENSE) 许可发布。  
欢迎通过 Issues 反馈问题与想法。本项目不接受未经讨论的 Pull Request——请先提交 Issue 进行沟通。
