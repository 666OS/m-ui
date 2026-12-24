import { useEffect, useState } from "react";
import { api, ApiError, Inbound, User, UserLinksPayload } from "./api";
import { useI18n } from "./i18n";
import { PROTOCOL_LABELS } from "./protocols";
import ProtocolIcon from "./ProtocolIcon";
import QrModal from "./QrModal";
import UserAvatar from "./UserAvatar";
import {
  bytesToGBInput,
  dateInputToUnix,
  formatBytes,
  formatDate,
  gbInputToBytes,
  isExpiringSoon,
  isUserExpired,
  statusBadgeMeta,
  unixToDateInput,
  usageBarMeta,
  userLimitState,
} from "./usage";

interface UsersViewProps {
  users: User[];
  inbounds: Inbound[];
  publicHost: string;
  publicHostIPv6?: string;
  onOpenSettings: () => void;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export default function UsersView({
  users,
  inbounds,
  publicHost,
  publicHostIPv6 = "",
  onOpenSettings,
  onRefresh,
  onToast,
  onError,
}: UsersViewProps) {
  const { t } = useI18n();
  const [manageId, setManageId] = useState<number | null>(null);
  const [shareId, setShareId] = useState<number | null>(null);
  const [linksData, setLinksData] = useState<UserLinksPayload | null>(null);
  const [linksLoading, setLinksLoading] = useState(false);
  const [linksErr, setLinksErr] = useState("");
  const [linksHint, setLinksHint] = useState("");
  const [confirmResetToken, setConfirmResetToken] = useState(false);
  const [boundIds, setBoundIds] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [qr, setQr] = useState<{ title: string; value: string } | null>(null);
  const [expandedURIs, setExpandedURIs] = useState<Record<number, boolean>>({});
  const [ipFamily, setIPFamily] = useState<"default" | "ipv6">("default");
  const hasIPv6Host = Boolean(publicHostIPv6.trim());

  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmResetTraffic, setConfirmResetTraffic] = useState(false);
  const [editingNote, setEditingNote] = useState(false);
  const [noteDraft, setNoteDraft] = useState("");
  const [editingLimits, setEditingLimits] = useState(false);
  const [quotaDraft, setQuotaDraft] = useState("");
  const [expiresDraft, setExpiresDraft] = useState("");
  const [resetDayDraft, setResetDayDraft] = useState("0");
  const [drawerErr, setDrawerErr] = useState("");
  const [drawerHint, setDrawerHint] = useState("");

  const managing = users.find((u) => u.id === manageId) ?? null;
  const sharing = users.find((u) => u.id === shareId) ?? null;

  useEffect(() => {
    if (manageId !== null && !users.some((u) => u.id === manageId)) {
      setManageId(null);
    }
    if (shareId !== null && !users.some((u) => u.id === shareId)) {
      setShareId(null);
    }
  }, [users, manageId, shareId]);

  useEffect(() => {
    if (!managing) {
      setBoundIds([]);
      setDrawerErr("");
      setDrawerHint("");
      return;
    }
    let cancelled = false;
    setConfirmDelete(false);
    setConfirmResetTraffic(false);
    setEditingNote(false);
    setEditingLimits(false);
    setNoteDraft(managing.note ?? "");
    setQuotaDraft(bytesToGBInput(managing.quota_bytes));
    setExpiresDraft(unixToDateInput(managing.expires_at));
    setResetDayDraft(String(managing.reset_day ?? 0));
    setDrawerErr("");
    setDrawerHint("");
    void (async () => {
      try {
        const detail = await api.getUser(managing.id);
        if (!cancelled) {
          setBoundIds(detail.bindings.map((b) => b.InboundID));
        }
      } catch (e) {
        if (!cancelled) {
          setDrawerErr(e instanceof ApiError ? e.message : t("users.loadErr"));
          setDrawerHint(e instanceof ApiError ? e.hint : "");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [managing?.id, managing?.enabled, inbounds.length]);

  useEffect(() => {
    if (!hasIPv6Host && ipFamily === "ipv6") {
      setIPFamily("default");
    }
  }, [hasIPv6Host, ipFamily]);

  useEffect(() => {
    setIPFamily("default");
  }, [shareId]);

  useEffect(() => {
    if (!sharing) {
      setLinksData(null);
      setLinksLoading(false);
      setLinksErr("");
      setLinksHint("");
      setConfirmResetToken(false);
      setExpandedURIs({});
      return;
    }
    let cancelled = false;
    setConfirmResetToken(false);
    setExpandedURIs({});
    setLinksErr("");
    setLinksHint("");
    setLinksLoading(true);
    setLinksData(null);
    const activeFamily = hasIPv6Host && ipFamily === "ipv6" ? "ipv6" : undefined;
    void (async () => {
      try {
        const links = await api.userLinks(sharing.id, activeFamily);
        if (!cancelled) {
          setLinksData(links);
        }
      } catch (e) {
        if (!cancelled) {
          setLinksErr(e instanceof ApiError ? e.message : t("users.linksLoadErr"));
          setLinksHint(e instanceof ApiError ? e.hint : "");
        }
      } finally {
        if (!cancelled) {
          setLinksLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [sharing?.id, sharing?.sub_token, publicHost, publicHostIPv6, hasIPv6Host, ipFamily]);

  useEffect(() => {
    if ((!managing && !sharing) || qr) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setManageId(null);
        setShareId(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [managing, sharing, qr]);

  const setErr = (err: unknown, fallback: string) => {
    if (err instanceof ApiError) {
      setDrawerErr(err.message);
      setDrawerHint(err.hint);
    } else {
      setDrawerErr(fallback);
      setDrawerHint("");
    }
  };

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onToast(label);
    } catch {
      onError(t("certs.clipboardErr"));
    }
  };

  const handleToggleEnabled = async () => {
    if (!managing) return;
    setBusy(true);
    setDrawerErr("");
    setDrawerHint("");
    try {
      await api.setUserEnabled(managing.id, !managing.enabled);
      await onRefresh();
      onToast(managing.enabled ? t("users.disabledToast") : t("users.enabledToast"));
    } catch (err) {
      setErr(err, t("users.updateErr"));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleInbound = async (inboundId: number) => {
    if (!managing) return;
    const prev = boundIds;
    const next = boundIds.includes(inboundId)
      ? boundIds.filter((id) => id !== inboundId)
      : [...boundIds, inboundId];
    setBusy(true);
    setDrawerErr("");
    setDrawerHint("");
    try {
      await api.replaceUserInbounds(managing.id, next);
      setBoundIds(next);
      await onRefresh();
      onToast(t("users.bindingsUpdated"));
    } catch (err) {
      setBoundIds(prev);
      setErr(err, t("users.bindingsErr"));
    } finally {
      setBusy(false);
    }
  };

  const handleResetToken = async () => {
    if (!sharing) return;
    setBusy(true);
    setLinksErr("");
    setLinksHint("");
    try {
      await api.resetUserToken(sharing.id);
      setConfirmResetToken(false);
      await onRefresh();
      const links = await api.userLinks(sharing.id);
      setLinksData(links);
      onToast(t("users.tokenResetToast"));
    } catch (err) {
      if (err instanceof ApiError) {
        setLinksErr(err.message);
        setLinksHint(err.hint);
      } else {
        setLinksErr(t("users.tokenResetErr"));
        setLinksHint("");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleResetTraffic = async () => {
    if (!managing) return;
    setBusy(true);
    setDrawerErr("");
    setDrawerHint("");
    try {
      await api.resetUserTraffic(managing.id);
      setConfirmResetTraffic(false);
      await onRefresh();
      onToast(t("users.trafficResetToast"));
    } catch (err) {
      setErr(err, t("users.trafficResetErr"));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveNote = async () => {
    if (!managing) return;
    setBusy(true);
    setDrawerErr("");
    setDrawerHint("");
    try {
      await api.updateUser(managing.id, managing.username, noteDraft.trim(), managing.enabled);
      setEditingNote(false);
      await onRefresh();
      onToast(t("users.noteUpdatedToast"));
    } catch (err) {
      setErr(err, t("users.noteErr"));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveLimits = async () => {
    if (!managing) return;
    const quotaBytes = gbInputToBytes(quotaDraft);
    const expiresAt = dateInputToUnix(expiresDraft);
    setBusy(true);
    setDrawerErr("");
    setDrawerHint("");
    try {
      await api.updateUser(managing.id, managing.username, managing.note ?? "", managing.enabled, {
        quota_bytes: quotaBytes,
        expires_at: expiresAt,
        reset_day: Number(resetDayDraft) || 0,
      });
      setEditingLimits(false);
      await onRefresh();
      onToast(t("users.limitsUpdatedToast"));
    } catch (err) {
      setErr(err, t("users.limitsErr"));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!managing) return;
    setBusy(true);
    setDrawerErr("");
    setDrawerHint("");
    try {
      await api.deleteUser(managing.id);
      setManageId(null);
      setConfirmDelete(false);
      await onRefresh();
      onToast(t("users.deletedToast"));
    } catch (err) {
      setErr(err, t("users.deleteErr"));
    } finally {
      setBusy(false);
    }
  };

  const boundLabel = (count: number) => `${count} ${count === 1 ? t("users.inboundSingular") : t("users.inboundPlural")}`;
  const stateLabel = (state: ReturnType<typeof userLimitState>) => {
    if (state === "quota_exceeded") return t("users.statusQuotaExceeded");
    if (state === "expired") return t("users.statusExpired");
    if (state === "disabled") return t("users.statusDisabled");
    return t("users.statusActive");
  };
  const renderTraffic = (u: User) => {
    const used = u.traffic_up + u.traffic_down;
    const bar = usageBarMeta(u);
    return (
      <div className="traffic-cell">
        <span className="text-sm tabular">
          {formatBytes(used)}
          {u.quota_bytes && u.quota_bytes > 0 ? (
            <span className="muted"> / {formatBytes(u.quota_bytes)}</span>
          ) : null}
        </span>
        {bar && (
          <div className="usage-bar" aria-hidden="true">
            <div className={`usage-bar-fill ${bar.toneClass}`} style={{ width: `${bar.pct}%` }} />
          </div>
        )}
      </div>
    );
  };

  const renderExpires = (u: User) => {
    if (!u.expires_at || u.expires_at <= 0) {
      return <span className="text-sm muted">{t("users.never")}</span>;
    }
    const expired = isUserExpired(u);
    const soon = isExpiringSoon(u);
    return (
      <span className="row-nowrap">
        <span className="text-sm tabular">{formatDate(u.expires_at)}</span>
        {expired && <span className="badge badge-danger">{t("users.expired")}</span>}
        {!expired && soon && <span className="badge badge-warn">{t("users.expiring")}</span>}
      </span>
    );
  };

  const managingState = managing ? userLimitState(managing) : "active";
  const managingBadge = statusBadgeMeta(managingState);
  const managingBar = managing ? usageBarMeta(managing) : null;

  return (
    <div className="stack">
      {!publicHost && users.length > 0 && (
        <div className="banner banner-warn">
          <span className="banner-text">
            {t("users.publicHostUnsetWarn")}
          </span>
          <button type="button" className="btn btn-secondary btn-xs" onClick={onOpenSettings}>
            {t("users.setPublicHost")}
          </button>
        </div>
      )}

      <div className="tray">
        <div className="tray-body">
          <div className="table-wrap inbound-desktop-table">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t("app.username")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("users.colTraffic")}</th>
                  <th>{t("users.colExpires")}</th>
                  <th>{t("users.colBound")}</th>
                  <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const state = userLimitState(u);
                  const badge = statusBadgeMeta(state);
                  const linkDisabled = !u.enabled || state === "quota_exceeded" || state === "expired";
                  return (
                    <tr
                      key={u.id}
                      className="user-row-click"
                      onClick={() => setManageId(u.id)}
                    >
                      <td style={{ maxWidth: 230 }}>
                        <div className="user-identity">
                          <UserAvatar username={u.username} />
                          <div className="user-cell">
                            <strong style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                              {u.username}
                            </strong>
                            {u.note && <span className="user-note-sub" title={u.note}>{u.note}</span>}
                          </div>
                        </div>
                      </td>
                      <td>
                        <span className={badge.className}>{stateLabel(state)}</span>
                      </td>
                      <td>{renderTraffic(u)}</td>
                      <td>{renderExpires(u)}</td>
                      <td>
                        <span className="badge">{boundLabel(u.bound_count ?? 0)}</span>
                      </td>
                      <td
                        style={{ textAlign: "right", whiteSpace: "nowrap" }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="row-nowrap" style={{ justifyContent: "flex-end" }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            disabled={linkDisabled}
                            title={linkDisabled && badge.hintKey ? t(badge.hintKey) : undefined}
                            onClick={() => {
                              setManageId(null);
                              setShareId(u.id);
                            }}
                          >
                            {t("users.share")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => {
                              setShareId(null);
                              setManageId(u.id);
                            }}
                          >
                            {t("users.manage")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="inbound-mobile-list">
            {users.map((u) => {
              const state = userLimitState(u);
              const badge = statusBadgeMeta(state);
              const linkDisabled = !u.enabled || state === "quota_exceeded" || state === "expired";
              return (
                <div key={u.id} className="inbound-card">
                  <div className="inbound-card-row1">
                    <div className="user-identity">
                      <UserAvatar username={u.username} />
                      <span className="inbound-card-name">{u.username}</span>
                    </div>
                    <span className={badge.className}>{stateLabel(state)}</span>
                  </div>
                  {u.note && <div className="user-note-sub" title={u.note}>{u.note}</div>}
                  <div>{renderTraffic(u)}</div>
                  <div className="inbound-card-row2">
                    {renderExpires(u)}
                    <span className="badge">{boundLabel(u.bound_count ?? 0)}</span>
                  </div>
                  <div className="inbound-card-actions">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={linkDisabled}
                      title={linkDisabled && badge.hintKey ? t(badge.hintKey) : undefined}
                      onClick={() => {
                        setManageId(null);
                        setShareId(u.id);
                      }}
                    >
                      {t("users.share")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => {
                        setShareId(null);
                        setManageId(u.id);
                      }}
                    >
                      {t("users.manage")}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {managing && (
        <div
          className="backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="manage-user-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setManageId(null);
          }}
        >
          <div className="drawer" aria-busy={busy}>
            <div className="drawer-head">
              <div className="row-nowrap" style={{ minWidth: 0 }}>
                <UserAvatar username={managing.username} />
                <strong id="manage-user-title" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {managing.username}
                </strong>
                <span className={managingBadge.className}>{stateLabel(managingState)}</span>
              </div>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setManageId(null)}>
                {t("common.close")}
              </button>
            </div>

            <div className="drawer-body stack">
              {drawerErr && (
                <div className="banner banner-danger" role="alert">
                  <div className="banner-text">
                    <div>{drawerErr}</div>
                    {drawerHint && <div className="banner-hint">{drawerHint}</div>}
                  </div>
                </div>
              )}

              {(managingState === "quota_exceeded" || managingState === "expired") && (
                <div className="banner banner-danger" role="alert">
                  <span className="banner-text">
                    {managingState === "quota_exceeded"
                      ? t("users.quotaExceededBanner")
                      : t("users.expiredBanner")}
                  </span>
                </div>
              )}
              {managingState === "disabled" && (
                <div className="banner banner-info">
                  <span className="banner-text">
                    {t("users.disabledBanner")}
                  </span>
                </div>
              )}

              <div className="tray">
                <div className="tray-body">
                  <dl className="kv-list">
                    <div className="kv-row">
                      <dt>{t("app.note")}</dt>
                      <dd style={{ flex: 1 }}>
                        {editingNote ? (
                          <div className="input-with-btn">
                            <input
                              type="text"
                              value={noteDraft}
                              autoFocus
                              onChange={(e) => setNoteDraft(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter") {
                                  e.preventDefault();
                                  void handleSaveNote();
                                } else if (e.key === "Escape") {
                                  e.stopPropagation();
                                  setEditingNote(false);
                                  setNoteDraft(managing.note ?? "");
                                }
                              }}
                              placeholder={t("users.optionalNote")}
                            />
                            <button type="button" className="btn btn-primary btn-xs" disabled={busy} onClick={handleSaveNote}>
                              {t("common.save")}
                            </button>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => {
                                setEditingNote(false);
                                setNoteDraft(managing.note ?? "");
                              }}
                            >
                              {t("common.cancel")}
                            </button>
                          </div>
                        ) : (
                          <div className="row" style={{ justifyContent: "flex-end" }}>
                            <span className="muted text-sm">{managing.note || "—"}</span>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => {
                                setNoteDraft(managing.note ?? "");
                                setEditingNote(true);
                              }}
                            >
                              {t("common.edit")}
                            </button>
                          </div>
                        )}
                      </dd>
                    </div>
                    <div className="kv-row">
                      <dt>{t("common.actions")}</dt>
                      <dd>
                        <div className="row" style={{ justifyContent: "flex-end" }}>
                          <button type="button" className="btn btn-secondary btn-xs" disabled={busy} onClick={handleToggleEnabled}>
                            {managing.enabled ? t("common.disable") : t("common.enable")}
                          </button>
                          {!confirmDelete ? (
                            <button type="button" className="btn btn-secondary btn-xs" disabled={busy} onClick={() => setConfirmDelete(true)}>
                              {t("common.delete")}
                            </button>
                          ) : (
                            <>
                              <button type="button" className="btn btn-danger btn-xs" disabled={busy} onClick={handleDelete}>
                                {t("common.confirm")}
                              </button>
                              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setConfirmDelete(false)}>
                                {t("common.cancel")}
                              </button>
                            </>
                          )}
                        </div>
                      </dd>
                    </div>
                  </dl>
                </div>
              </div>

              <div className="tray">
                <div className="tray-head tray-head-stack">
                  <span>{t("users.usageLimits")}</span>
                  <div className="row-nowrap">
                    {!editingLimits && !confirmResetTraffic && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => {
                          setQuotaDraft(bytesToGBInput(managing.quota_bytes));
                          setExpiresDraft(unixToDateInput(managing.expires_at));
                          setEditingLimits(true);
                        }}
                      >
                        {t("users.editLimits")}
                      </button>
                    )}
                    {!confirmResetTraffic ? (
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        disabled={busy}
                        onClick={() => setConfirmResetTraffic(true)}
                      >
                        {t("users.resetTraffic")}
                      </button>
                    ) : (
                      <>
                        <button type="button" className="btn btn-danger btn-xs" disabled={busy} onClick={handleResetTraffic}>
                          {t("users.confirmReset")}
                        </button>
                        <button type="button" className="btn btn-secondary btn-xs" onClick={() => setConfirmResetTraffic(false)}>
                          {t("common.cancel")}
                        </button>
                      </>
                    )}
                  </div>
                </div>
                <div className="tray-body">
                  <div className="usage-stats">
                    <div className="usage-stat">
                      <span className="usage-stat-label">{t("users.upload")}</span>
                      <span className="usage-stat-value">{formatBytes(managing.traffic_up)}</span>
                    </div>
                    <div className="usage-stat">
                      <span className="usage-stat-label">{t("users.download")}</span>
                      <span className="usage-stat-value">{formatBytes(managing.traffic_down)}</span>
                    </div>
                    <div className="usage-stat">
                      <span className="usage-stat-label">{t("users.total")}</span>
                      <span className="usage-stat-value">{formatBytes(managing.traffic_up + managing.traffic_down)}</span>
                    </div>
                  </div>
                  {managingBar && (
                    <div style={{ padding: "8px 14px 4px" }}>
                      <div className="usage-bar">
                        <div className={`usage-bar-fill ${managingBar.toneClass}`} style={{ width: `${managingBar.pct}%` }} />
                      </div>
                    </div>
                  )}
                  {editingLimits ? (
                    <form
                      className="pad stack"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void handleSaveLimits();
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Escape") {
                          e.stopPropagation();
                          setEditingLimits(false);
                        }
                      }}
                    >
                      <div className="grid-2">
                        <div className="field">
                          <label htmlFor="edit-quota">{t("app.trafficQuotaGb")}</label>
                          <input
                            id="edit-quota"
                            type="number"
                            min="0"
                            step="any"
                            autoFocus
                            value={quotaDraft}
                            onChange={(e) => setQuotaDraft(e.target.value)}
                            placeholder={t("users.unlimited")}
                          />
                        </div>
                        <div className="field">
                          <label htmlFor="edit-expires">{t("users.expirationDate")}</label>
                          <input
                            id="edit-expires"
                            type="date"
                            value={expiresDraft}
                            onChange={(e) => setExpiresDraft(e.target.value)}
                          />
                          <span className="field-hint">{t("users.leaveEmptyNever")}</span>
                        </div>
                      </div>
                      <div className="field">
                        <label htmlFor="edit-reset-day">{t("users.monthlyReset")}</label>
                        <select
                          id="edit-reset-day"
                          value={resetDayDraft}
                          onChange={(e) => setResetDayDraft(e.target.value)}
                        >
                          <option value="0">{t("users.resetNever")}</option>
                          {Array.from({ length: 31 }, (_, i) => i + 1).map((day) => (
                            <option key={day} value={String(day)}>
                              {t("users.resetDayOption", { day })}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div className="row" style={{ justifyContent: "flex-end" }}>
                        <button type="button" className="btn btn-secondary btn-xs" onClick={() => setEditingLimits(false)}>
                          {t("common.cancel")}
                        </button>
                        <button type="submit" className="btn btn-primary btn-xs" disabled={busy}>
                          {t("common.save")}
                        </button>
                      </div>
                    </form>
                  ) : (
                    <dl className="kv-list">
                      <div className="kv-row">
                        <dt>{t("users.quota")}</dt>
                        <dd className="text-sm tabular">
                          {managing.quota_bytes && managing.quota_bytes > 0 ? formatBytes(managing.quota_bytes) : <span className="muted">{t("users.unlimited")}</span>}
                        </dd>
                      </div>
                      <div className="kv-row">
                        <dt>{t("users.colExpires")}</dt>
                        <dd>{renderExpires(managing)}</dd>
                      </div>
                      {(managing.reset_day ?? 0) > 0 && (
                        <div className="kv-row">
                          <dt>{t("users.monthlyReset")}</dt>
                          <dd className="text-sm muted">
                            {t("users.resetsOnDay", { day: managing.reset_day ?? 0 })}
                          </dd>
                        </div>
                      )}
                    </dl>
                  )}
                </div>
              </div>

              <div className="tray">
                <div className="tray-head">
                  <span>{t("users.boundInbounds")}</span>
                  <span className="badge">{boundIds.length}</span>
                </div>
                <div className="tray-body pad">
                  {inbounds.length === 0 ? (
                    <div className="text-sm muted">{t("users.createInboundFirst")}</div>
                  ) : (
                    <div className="bound-grid">
                      {inbounds.map((inb) => {
                        const isChecked = boundIds.includes(inb.id);
                        const lockedOwner =
                          inb.protocol === "snell" &&
                          inb.exclusive_owner &&
                          inb.exclusive_owner.user_id !== managing.id &&
                          !isChecked
                            ? inb.exclusive_owner
                            : null;
                        return (
                          <label
                            key={inb.id}
                            className="bound-item"
                            style={lockedOwner ? { opacity: 0.55, cursor: "not-allowed" } : undefined}
                          >
                            <div className="bound-item-row">
                              <input
                                type="checkbox"
                                disabled={busy || Boolean(lockedOwner)}
                                checked={isChecked}
                                onChange={() => handleToggleInbound(inb.id)}
                              />
                              <span className="bound-item-name" title={inb.name}>{inb.name}</span>
                            </div>
                            <span className="bound-item-meta">
                              <ProtocolIcon protocol={inb.protocol} size={13} />
                              <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                                {PROTOCOL_LABELS[inb.protocol]} · {inb.port_spec || inb.port}
                              </span>
                            </span>
                            {lockedOwner && (
                              <span className="bound-item-meta">
                                {t("users.snellBoundTo", { username: lockedOwner.username })}
                              </span>
                            )}
                          </label>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

            </div>
          </div>
        </div>
      )}

      {sharing && (
        <div
          className="backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="share-user-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setShareId(null);
          }}
        >
          <div className="drawer" aria-busy={busy || linksLoading}>
            <div className="drawer-head">
              <div className="row-nowrap" style={{ minWidth: 0 }}>
                <UserAvatar username={sharing.username} />
                <strong id="share-user-title" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {t("users.shareTitle", { name: sharing.username })}
                </strong>
              </div>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => setShareId(null)}>
                {t("common.close")}
              </button>
            </div>

            <div className="drawer-body stack">
              {linksErr && (
                <div className="banner banner-danger" role="alert">
                  <div className="banner-text">
                    <div>{linksErr}</div>
                    {linksHint && <div className="banner-hint">{linksHint}</div>}
                  </div>
                </div>
              )}

              {!publicHost && (
                <div className="banner banner-warn">
                  <span className="banner-text">{t("users.publicHostUnsetWarn")}</span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    onClick={() => {
                      setShareId(null);
                      onOpenSettings();
                    }}
                  >
                    {t("users.setPublicHost")}
                  </button>
                </div>
              )}

              {linksLoading && !linksData && (
                <div className="tray">
                  <div className="tray-body pad text-sm muted">{t("users.loadingLinks")}</div>
                </div>
              )}

              {linksData && (
                <>
                  <div className="tray">
                    <div className="tray-head">
                      <span>{t("users.subUrlBase64")}</span>
                      {confirmResetToken ? (
                        <div className="row-nowrap">
                          <button type="button" className="btn btn-danger btn-xs" disabled={busy} onClick={() => void handleResetToken()}>
                            {t("common.confirm")}
                          </button>
                          <button type="button" className="btn btn-secondary btn-xs" disabled={busy} onClick={() => setConfirmResetToken(false)}>
                            {t("common.cancel")}
                          </button>
                        </div>
                      ) : (
                        <button type="button" className="btn btn-secondary btn-xs" disabled={busy} onClick={() => setConfirmResetToken(true)}>
                          {t("users.resetToken")}
                        </button>
                      )}
                    </div>
                    <div className="tray-body">
                      <div className="link-card">
                        <div className="link-uri mono">{linksData.sub_url}</div>
                        <div className="row-nowrap" style={{ justifyContent: "flex-end" }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => handleCopy(linksData.sub_url, t("users.subCopiedToast"))}
                          >
                            {t("common.copy")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => setQr({ title: t("users.subTitle", { name: sharing.username }), value: linksData.sub_url })}
                          >
                            {t("common.qr")}
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="tray">
                    <div className="tray-head">
                      <span>{t("users.nodeLinks")}</span>
                      {hasIPv6Host && (
                        <div className="row-nowrap" role="group" aria-label={t("users.ipFamily")}>
                          <button
                            type="button"
                            className={`btn btn-secondary btn-xs${ipFamily === "default" ? " is-active" : ""}`}
                            aria-pressed={ipFamily === "default"}
                            onClick={() => setIPFamily("default")}
                          >
                            {t("users.ipv4")}
                          </button>
                          <button
                            type="button"
                            className={`btn btn-secondary btn-xs${ipFamily === "ipv6" ? " is-active" : ""}`}
                            aria-pressed={ipFamily === "ipv6"}
                            onClick={() => setIPFamily("ipv6")}
                          >
                            {t("users.ipv6")}
                          </button>
                        </div>
                      )}
                    </div>
                    <div className="tray-body">
                      {linksData.links.length === 0 ? (
                        <div className="link-card text-sm muted">{t("users.noInboundsBound")}</div>
                      ) : (
                        linksData.links.map((item) => {
                          const isOpen = Boolean(expandedURIs[item.inbound_id]);
                          const hasLink = Boolean(item.share_link);
                          return (
                            <div key={item.inbound_id} className="link-card">
                              <div className="row-between link-card-head">
                                <span className="row-nowrap" style={{ minWidth: 0 }}>
                                  <ProtocolIcon protocol={item.protocol} size={13} />
                                  <strong className="text-sm" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                    {item.inbound_name}
                                  </strong>
                                  <span className="text-xs muted" style={{ whiteSpace: "nowrap" }}>
                                    {PROTOCOL_LABELS[item.protocol]}
                                  </span>
                                  {!item.inbound_enabled && <span className="badge badge-warn">{t("common.disabled")}</span>}
                                </span>
                                {hasLink ? (
                                  <div className="row-nowrap">
                                    <button
                                      type="button"
                                      className="btn btn-secondary btn-xs"
                                      onClick={() => setQr({ title: item.inbound_name, value: item.share_link })}
                                    >
                                      {t("common.qr")}
                                    </button>
                                    <button
                                      type="button"
                                      className={`btn btn-secondary btn-xs${isOpen ? " is-active" : ""}`}
                                      aria-expanded={isOpen}
                                      onClick={() =>
                                        setExpandedURIs((prev) => ({ ...prev, [item.inbound_id]: !isOpen }))
                                      }
                                    >
                                      {t("common.uri")}
                                    </button>
                                  </div>
                                ) : (
                                  <span className="text-xs muted">{t("users.noShareLink")}</span>
                                )}
                              </div>
                              {hasLink && isOpen && (
                                <div className="link-uri link-uri-expandable">
                                  <div className="link-uri-text">{item.share_link}</div>
                                  <div className="link-uri-actions">
                                    <button
                                      type="button"
                                      className="btn btn-secondary btn-xs"
                                      onClick={() => handleCopy(item.share_link, t("users.shareLinkCopied"))}
                                    >
                                      {t("common.copy")}
                                    </button>
                                  </div>
                                </div>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {qr && (
        <QrModal
          title={qr.title}
          value={qr.value}
          onClose={() => setQr(null)}
          onCopy={handleCopy}
        />
      )}
    </div>
  );
}
