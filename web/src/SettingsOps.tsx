import { useCallback, useEffect, useState } from "react";
import { api, ApiError, APIToken, APITokenRole, BackupSnapshot, ComponentUpdateStatus, UpdatesReport } from "./api";
import { BrandMark } from "./BrandMark";
import { useI18n } from "./i18n";

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTimestamp(unix: number): string {
  if (!unix) return "—";
  const d = new Date(unix * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

interface BackupsTrayProps {
  onToast: (msg: string) => void;
}

export function BackupsTray({ onToast }: BackupsTrayProps) {
  const { t } = useI18n();
  const [snapshots, setSnapshots] = useState<BackupSnapshot[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [creating, setCreating] = useState<boolean>(false);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [err, setErr] = useState<string>("");

  const load = useCallback(async () => {
    setLoading(true);
    setErr("");
    try {
      const list = await api.listBackups();
      setSnapshots(list || []);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("settings.loadSnapshotsErr"));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSaveSnapshot = async () => {
    setCreating(true);
    setErr("");
    try {
      await api.createBackup();
      await load();
      onToast(t("settings.snapshotSaved"));
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("settings.saveSnapshotErr"));
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (name: string) => {
    setDeleting(name);
    setErr("");
    try {
      await api.deleteBackup(name);
      setConfirmDelete(null);
      await load();
      onToast(t("settings.snapshotDeleted"));
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("settings.deleteSnapshotErr"));
    } finally {
      setDeleting(null);
    }
  };

  return (
    <div className="tray">
      <div className="tray-head tray-head-stack">
        <span>{t("settings.backupsTitle")}</span>
        <div className="row" style={{ gap: 6 }}>
          <a
            href={api.backupDownloadUrl()}
            className="btn btn-secondary btn-xs"
            download
          >
            {t("settings.downloadBackup")}
          </a>
          <button
            type="button"
            className="btn btn-secondary btn-xs"
            disabled={creating}
            onClick={() => void handleSaveSnapshot()}
          >
            {creating ? t("settings.saving") : t("settings.saveSnapshot")}
          </button>
        </div>
      </div>
      <div className="tray-body">
        {err && (
          <div className="banner-inset">
            <div className="banner banner-danger" role="alert">
              <span className="banner-text">{err}</span>
            </div>
          </div>
        )}
        {snapshots.length === 0 ? (
          <div className="pad text-sm muted">
            {loading ? t("settings.loadingSnapshots") : t("settings.noSnapshots")}
          </div>
        ) : (
          <div className="backup-list">
            {snapshots.map((snap) => (
              <div key={snap.name} className="backup-row">
                <div className="backup-meta">
                  <span className="mono text-xs backup-name" title={snap.name}>
                    {snap.name}
                  </span>
                  <span className="text-xs muted tabular">
                    {formatBytes(snap.size)} · {formatTimestamp(snap.created_at)}
                  </span>
                </div>
                <div className="row" style={{ gap: 6, flexShrink: 0 }}>
                  <a
                    href={api.snapshotDownloadUrl(snap.name)}
                    className="btn btn-secondary btn-xs"
                    download
                  >
                    {t("settings.download")}
                  </a>
                  {confirmDelete === snap.name ? (
                    <>
                      <button
                        type="button"
                        className="btn btn-danger btn-xs"
                        disabled={deleting === snap.name}
                        onClick={() => void handleDelete(snap.name)}
                      >
                        {deleting === snap.name ? t("common.deleting") : t("common.confirm")}
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => setConfirmDelete(null)}
                      >
                        {t("common.cancel")}
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => setConfirmDelete(snap.name)}
                    >
                      {t("common.delete")}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
      <div className="tray-foot">
        <span>
          {t("settings.restoreHint")} <code className="mono">m-ui restore --file &lt;backup.db&gt;</code>
        </span>
      </div>
    </div>
  );
}

function updateBadgeClass(status: ComponentUpdateStatus | null): string {
  if (!status) return "badge";
  if (status.error) return "badge badge-danger";
  if (status.update_available) return "badge badge-warn";
  return "badge badge-ok";
}

interface UpdatesTrayProps extends BackupsTrayProps {
  onReport?: (report: UpdatesReport) => void;
  initialMuiVersion?: string;
  initialMihomoVersion?: string;
}

export function UpdatesTray({
  onToast,
  onReport,
  initialMuiVersion,
  initialMihomoVersion,
}: UpdatesTrayProps) {
  const { t } = useI18n();
  const [report, setReport] = useState<UpdatesReport | null>(null);
  const [checking, setChecking] = useState<boolean>(false);
  const [confirmCoreUpdate, setConfirmCoreUpdate] = useState<boolean>(false);
  const [updatingCore, setUpdatingCore] = useState<boolean>(false);
  const [err, setErr] = useState<string>("");

  const handleCheck = async () => {
    if (checking) return;
    setChecking(true);
    setErr("");
    setConfirmCoreUpdate(false);
    try {
      const data = await api.checkUpdates();
      setReport(data);
      onReport?.(data);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("settings.checkUpdatesErr"));
    } finally {
      setChecking(false);
    }
  };

  const handleUpdateCore = async (targetVersion?: string) => {
    if (updatingCore) return;
    setUpdatingCore(true);
    setErr("");
    try {
      const res = await api.updateCore(targetVersion);
      setConfirmCoreUpdate(false);
      onToast(t("settings.coreUpdatedToast", { version: res.version }));
      const nextReport = await api.checkUpdates();
      setReport(nextReport);
      onReport?.(nextReport);
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("settings.coreUpdateErr"));
      setConfirmCoreUpdate(false);
    } finally {
      setUpdatingCore(false);
    }
  };

  const handleCopy = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      onToast(t("settings.cmdCopied"));
    } catch {
      onToast(t("settings.copyFailed"));
    }
  };

  const rows: Array<{
    key: string;
    name: string;
    status: ComponentUpdateStatus | null;
    fallbackCurrent?: string;
  }> = [
    {
      key: "mui",
      name: "m-ui",
      status: report ? report.mui : null,
      fallbackCurrent: initialMuiVersion,
    },
    {
      key: "mihomo",
      name: t("settings.mihomoKernel"),
      status: report ? report.mihomo : null,
      fallbackCurrent: initialMihomoVersion,
    },
  ];

  const badgeLabel = (status: ComponentUpdateStatus | null) => {
    if (!status) return t("settings.notChecked");
    if (status.error) return t("settings.checkFailed");
    if (status.update_available) return t("settings.updateAvailable");
    return t("settings.upToDate");
  };

  return (
    <div className="tray">
      <div className="tray-head tray-head-stack">
        <span>{t("settings.updatesTitle")}</span>
        <button
          type="button"
          className="btn btn-secondary btn-xs"
          disabled={checking}
          onClick={() => void handleCheck()}
        >
          {checking ? t("settings.checking") : t("settings.checkUpdates")}
        </button>
      </div>
      <div className="tray-body">
        {err && (
          <div className="banner-inset">
            <div className="banner banner-danger" role="alert">
              <span className="banner-text">{err}</span>
            </div>
          </div>
        )}
        <div className="backup-list">
          {rows.map(({ key, name, status, fallbackCurrent }) => {
            const badgeCls = updateBadgeClass(status);
            const currentLabel = status
              ? status.current || t("settings.unknown")
              : fallbackCurrent || "—";
            return (
              <div key={key} className="backup-row" style={{ flexWrap: "wrap", gap: 8 }}>
                <div className="backup-meta" style={{ minWidth: 160 }}>
                  <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <span className="text-sm" style={{ fontWeight: 500 }}>{name}</span>
                    <span className={badgeCls}>{badgeLabel(status)}</span>
                  </div>
                  <span className="text-xs muted mono">
                    {t("settings.current")}: {currentLabel} · {t("settings.latest")}:{" "}
                    {status ? status.latest || "—" : "—"}
                  </span>
                  {status?.error && (
                    <span className="text-xs" style={{ color: "var(--danger)" }}>
                      {status.error}
                    </span>
                  )}
                </div>
                {status?.update_available && key === "mihomo" && report?.core_writable ? (
                  <div className="row-nowrap" style={{ gap: 6 }}>
                    {confirmCoreUpdate ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-primary btn-xs"
                          disabled={updatingCore}
                          onClick={() => void handleUpdateCore(status.latest || undefined)}
                        >
                          {updatingCore ? t("settings.updatingCore") : t("common.confirm")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={updatingCore}
                          onClick={() => setConfirmCoreUpdate(false)}
                        >
                          {t("common.cancel")}
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-primary btn-xs"
                        disabled={updatingCore}
                        onClick={() => setConfirmCoreUpdate(true)}
                      >
                        {updatingCore ? t("settings.updatingCore") : t("settings.updateCore")}
                      </button>
                    )}
                  </div>
                ) : status?.update_available && status.command ? (
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 4,
                      flex: "1 1 100%",
                      minWidth: 0,
                    }}
                  >
                    {key === "mihomo" && (
                      <span className="text-xs muted">{t("settings.coreReadonlyHint")}</span>
                    )}
                    <div
                      className="row-nowrap"
                      style={{
                        gap: 6,
                        alignItems: "center",
                        width: "100%",
                        minWidth: 0,
                      }}
                    >
                      <code
                        className="mono text-xs"
                        style={{
                          padding: "4px 8px",
                          borderRadius: 6,
                          background: "var(--bg-inset, var(--tray-head-bg))",
                          border: "1px solid var(--border)",
                          whiteSpace: "nowrap",
                          overflowX: "auto",
                          flex: "1 1 auto",
                          minWidth: 0,
                        }}
                      >
                        {status.command}
                      </code>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        style={{ flexShrink: 0 }}
                        onClick={() => void handleCopy(status.command!)}
                      >
                        {t("common.copy")}
                      </button>
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      </div>
      <div className="tray-foot">
        <span>
          {report
            ? t(
                report.core_writable
                  ? "settings.lastCheckedHintCoreWritable"
                  : "settings.lastCheckedHint",
                { ts: formatTimestamp(report.checked_at) }
              )
            : t("settings.checkHint")}
        </span>
      </div>
    </div>
  );
}

const MCP_STDIO_SNIPPET = JSON.stringify(
  {
    mcpServers: {
      "m-ui": {
        command: "ssh",
        args: ["user@vps", "m-ui", "mcp", "--stdio"],
      },
    },
  },
  null,
  2
);

const MCP_HTTP_SNIPPET = JSON.stringify(
  {
    mcpServers: {
      "m-ui": {
        url: "http://127.0.0.1:26661/mcp",
        headers: {
          Authorization: "Bearer <YOUR_TOKEN>",
        },
      },
    },
  },
  null,
  2
);

type TokenExpiryPreset = "never" | "24h" | "7d" | "30d" | "90d";

function expiryUnixForPreset(preset: TokenExpiryPreset): number | null {
  const nowSec = Math.floor(Date.now() / 1000);
  if (preset === "24h") return nowSec + 24 * 3600;
  if (preset === "7d") return nowSec + 7 * 86400;
  if (preset === "30d") return nowSec + 30 * 86400;
  if (preset === "90d") return nowSec + 90 * 86400;
  return null;
}

export function McpTray({ onToast }: BackupsTrayProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<"stdio" | "http">("stdio");
  const snippet = mode === "stdio" ? MCP_STDIO_SNIPPET : MCP_HTTP_SNIPPET;

  const [tokens, setTokens] = useState<APIToken[]>([]);
  const [tokensLoading, setTokensLoading] = useState(true);
  const [tokenErr, setTokenErr] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [tokenName, setTokenName] = useState("");
  const [tokenRole, setTokenRole] = useState<APITokenRole>("read");
  const [tokenExpiry, setTokenExpiry] = useState<TokenExpiryPreset>("never");
  const [creating, setCreating] = useState(false);
  const [confirmRevokeId, setConfirmRevokeId] = useState<number | null>(null);
  const [revokingId, setRevokingId] = useState<number | null>(null);
  const [createdPlain, setCreatedPlain] = useState<string | null>(null);

  const loadTokens = useCallback(async () => {
    setTokensLoading(true);
    setTokenErr("");
    try {
      const list = await api.listTokens();
      setTokens(list ?? []);
    } catch (e) {
      setTokenErr(e instanceof ApiError ? e.message : t("settings.tokensLoadErr"));
    } finally {
      setTokensLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadTokens();
  }, [loadTokens]);

  const handleCopy = async (text: string, toastKey: "settings.mcpCopied" | "settings.tokensPlainCopied") => {
    try {
      await navigator.clipboard.writeText(text);
      onToast(t(toastKey));
    } catch {
      onToast(t("settings.copyFailed"));
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = tokenName.trim();
    if (!trimmed) {
      setTokenErr(t("settings.tokensNameRequired"));
      return;
    }
    setCreating(true);
    setTokenErr("");
    try {
      const created = await api.createToken({
        name: trimmed,
        role: tokenRole,
        expires_at: expiryUnixForPreset(tokenExpiry),
      });
      setCreatedPlain(created.plain_token);
      setTokenName("");
      setTokenRole("read");
      setTokenExpiry("never");
      setShowCreate(false);
      await loadTokens();
      onToast(t("settings.tokensCreatedToast"));
    } catch (err) {
      setTokenErr(err instanceof ApiError ? err.message : t("settings.tokensCreateErr"));
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (id: number) => {
    setRevokingId(id);
    setTokenErr("");
    try {
      await api.revokeToken(id);
      setConfirmRevokeId(null);
      await loadTokens();
      onToast(t("settings.tokensRevokedToast"));
    } catch (err) {
      setTokenErr(err instanceof ApiError ? err.message : t("settings.tokensRevokeErr"));
    } finally {
      setRevokingId(null);
    }
  };

  const nowSec = Math.floor(Date.now() / 1000);

  return (
    <>
      <section className="tray" aria-label={t("settings.mcpTitle")}>
        <div className="tray-head tray-head-stack">
          <span>{t("settings.mcpTitle")}</span>
          <div className="mcp-head-actions">
            <div className="seg-tabs" role="tablist" aria-label={t("settings.mcpModeAria")}>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "stdio"}
                className={`seg-tab ${mode === "stdio" ? "is-active" : ""}`}
                onClick={() => setMode("stdio")}
              >
                {t("settings.mcpStdioSsh")}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "http"}
                className={`seg-tab ${mode === "http" ? "is-active" : ""}`}
                onClick={() => setMode("http")}
              >
                {t("settings.mcpHttp")}
              </button>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => void handleCopy(snippet, "settings.mcpCopied")}
            >
              {t("common.copy")}
            </button>
          </div>
        </div>
        <div className="tray-body">
          <pre
            className="code-surface mcp-snippet-pre mono"
            aria-label={t("settings.mcpConfigAria")}
          >
            {snippet}
          </pre>
        </div>
        <div className="tray-foot">
          <span>
            {mode === "stdio" ? (
              <>
                {t("settings.mcpStdioHint")} <code className="mono">m-ui mcp --stdio</code>
              </>
            ) : (
              t("settings.mcpHttpHint")
            )}
          </span>
        </div>
      </section>

      <section className="tray" aria-label={t("settings.tokensTitle")}>
        <div className="tray-head tray-head-stack">
          <span>{t("settings.tokensTitle")}</span>
          <button
            type="button"
            className="btn btn-secondary btn-xs"
            onClick={() => {
              setTokenErr("");
              setShowCreate((v) => !v);
            }}
          >
            {showCreate ? t("settings.tokensHideForm") : t("settings.tokensNew")}
          </button>
        </div>
        <div className="tray-body">
        {tokenErr && (
          <div className="banner-inset">
            <div className="banner banner-danger" role="alert">
              <span className="banner-text">{tokenErr}</span>
            </div>
          </div>
        )}

        {createdPlain && (
          <div className="banner-inset">
            <div className="banner banner-warn" role="status" style={{ flexDirection: "column", alignItems: "stretch", gap: 8 }}>
              <span className="banner-text">{t("settings.tokensPlainOnceWarn")}</span>
              <div className="row" style={{ gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                <code
                  className="mono text-xs"
                  style={{
                    flex: 1,
                    minWidth: 160,
                    padding: "4px 8px",
                    borderRadius: 6,
                    background: "var(--surface)",
                    border: "1px solid var(--border)",
                    wordBreak: "break-all",
                  }}
                >
                  {createdPlain}
                </code>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => void handleCopy(createdPlain, "settings.tokensPlainCopied")}
                >
                  {t("common.copy")}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => setCreatedPlain(null)}
                >
                  {t("settings.tokensDismiss")}
                </button>
              </div>
              {mode === "http" && (
                <span className="text-xs muted">{t("settings.tokensPlainHttpHint")}</span>
              )}
            </div>
          </div>
        )}

        {showCreate && (
          <form
            className="pad stack"
            style={{ borderBottom: "1px solid var(--border-subtle)" }}
            onSubmit={(e) => void handleCreateToken(e)}
            aria-busy={creating}
          >
            <div className="grid-2">
              <div className="field">
                <label htmlFor="api-token-name">{t("settings.tokensName")}</label>
                <input
                  id="api-token-name"
                  type="text"
                  required
                  value={tokenName}
                  onChange={(e) => setTokenName(e.target.value)}
                  placeholder={t("settings.tokensNamePlaceholder")}
                />
              </div>
              <div className="field">
                <label htmlFor="api-token-role">{t("settings.tokensRole")}</label>
                <select
                  id="api-token-role"
                  value={tokenRole}
                  onChange={(e) => setTokenRole(e.target.value as APITokenRole)}
                >
                  <option value="read">{t("settings.tokensRoleRead")}</option>
                  <option value="write">{t("settings.tokensRoleWrite")}</option>
                  <option value="admin">{t("settings.tokensRoleAdmin")}</option>
                </select>
              </div>
            </div>
            <div className="row" style={{ gap: 10, alignItems: "flex-end", flexWrap: "wrap" }}>
              <div className="field" style={{ flex: 1, minWidth: 160 }}>
                <label htmlFor="api-token-expires">{t("settings.tokensExpires")}</label>
                <select
                  id="api-token-expires"
                  value={tokenExpiry}
                  onChange={(e) => setTokenExpiry(e.target.value as TokenExpiryPreset)}
                >
                  <option value="never">{t("settings.tokensExpiresNever")}</option>
                  <option value="24h">{t("settings.tokensExpires24h")}</option>
                  <option value="7d">{t("settings.tokensExpires7d")}</option>
                  <option value="30d">{t("settings.tokensExpires30d")}</option>
                  <option value="90d">{t("settings.tokensExpires90d")}</option>
                </select>
              </div>
              <button type="submit" className="btn btn-primary btn-sm" disabled={creating}>
                {creating ? t("settings.tokensCreating") : t("settings.tokensCreate")}
              </button>
            </div>
          </form>
        )}

        {tokensLoading ? (
          <div className="pad muted text-sm">{t("settings.tokensLoading")}</div>
        ) : tokens.length === 0 ? (
          <div className="pad muted text-sm">{t("settings.tokensEmpty")}</div>
        ) : (
          <div className="backup-list">
            {tokens.map((tok) => {
              const isRevoked = Boolean(tok.revoked_at);
              const isExpired = !isRevoked && Boolean(tok.expires_at && tok.expires_at <= nowSec);
              const expText = tok.expires_at
                ? new Date(tok.expires_at * 1000).toISOString().slice(0, 10)
                : t("settings.tokensExpiresNever");
              return (
                <div key={tok.id} className="backup-row" style={{ flexWrap: "wrap", gap: 8 }}>
                  <div className="backup-meta" style={{ minWidth: 180 }}>
                    <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <span className="text-sm" style={{ fontWeight: 550 }}>{tok.name}</span>
                      <span className="badge mono">{tok.role}</span>
                      {isRevoked && <span className="badge badge-danger">{t("settings.tokensRevoked")}</span>}
                      {isExpired && <span className="badge badge-warn">{t("settings.tokensExpired")}</span>}
                    </div>
                    <span className="text-xs muted mono">
                      {tok.token_prefix}… · {t("settings.tokensExpires")}: {expText}
                    </span>
                  </div>
                  {!isRevoked && (
                    <div className="row" style={{ gap: 6 }}>
                      {confirmRevokeId === tok.id ? (
                        <>
                          <button
                            type="button"
                            className="btn btn-danger btn-xs"
                            disabled={revokingId === tok.id}
                            onClick={() => void handleRevoke(tok.id)}
                          >
                            {t("common.confirm")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            disabled={revokingId === tok.id}
                            onClick={() => setConfirmRevokeId(null)}
                          >
                            {t("common.cancel")}
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => setConfirmRevokeId(tok.id)}
                        >
                          {t("settings.tokensRevoke")}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
        </div>
      </section>
    </>
  );
}

function formatMuiVersion(raw?: string): string {
  const v = (raw || "").trim();
  if (!v || v === "dev") return "dev";
  return v.startsWith("v") ? v : `v${v}`;
}

interface AboutTrayProps {
  version?: string;
}

export function AboutTray({ version }: AboutTrayProps) {
  const { t } = useI18n();
  const displayVersion = formatMuiVersion(version);

  return (
    <section className="tray settings-about-tray" aria-label={t("settings.aboutTitle")}>
      <div className="tray-head">
        <span>{t("settings.aboutTitle")}</span>
      </div>
      <div className="tray-body pad about-card">
        <div className="about-brand">
          <BrandMark size={40} />
          <div className="about-copy">
            <div className="about-title-row">
              <strong className="about-name">m-ui</strong>
              <span className="badge mono">{displayVersion}</span>
            </div>
            <span className="text-sm muted">{t("settings.aboutSubtitle")}</span>
            <a
              className="text-xs about-license-link"
              href="https://github.com/666OS/m-ui/blob/main/LICENSE"
              target="_blank"
              rel="noopener noreferrer"
            >
              {t("settings.aboutLicense")}
            </a>
          </div>
        </div>
        <div className="about-actions">
          <a
            className="btn btn-secondary btn-sm"
            href="https://github.com/666OS/m-ui"
            target="_blank"
            rel="noopener noreferrer"
          >
            {t("settings.aboutGithub")}
          </a>
          <a
            className="btn btn-secondary btn-sm"
            href="https://github.com/666OS/m-ui/issues"
            target="_blank"
            rel="noopener noreferrer"
          >
            {t("settings.aboutIssues")}
          </a>
        </div>
      </div>
    </section>
  );
}
