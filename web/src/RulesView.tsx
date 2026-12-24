import { useCallback, useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import {
  api,
  ApiError,
  Inbound,
  Outbound,
  ProxyGroup,
  RuleProvider,
  RuleSet,
  RuleSpec,
  User,
} from "./api";
import RuleDrawer from "./RuleDrawer";
import ProtocolIcon from "./ProtocolIcon";
import { useI18n } from "./i18n";

interface RulesViewProps {
  headerActionsContainer?: HTMLElement | null;
  ruleSet: RuleSet;
  outbounds: Outbound[];
  proxyGroups: ProxyGroup[];
  inbounds: Inbound[];
  users: User[];
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

function statusBadge(enabled: boolean, activeLabel: string, disabledLabel: string) {
  return <span className={`badge ${enabled ? "badge-ok" : ""}`}>{enabled ? activeLabel : disabledLabel}</span>;
}

function toPayloadRule(r: RuleSpec): RuleSpec {
  return {
    enabled: r.enabled,
    type: r.type,
    payload: r.payload.trim(),
    outbound: r.outbound,
    ...((r.type === "IP-CIDR" || r.type === "RULE-SET") && r.no_resolve
      ? { no_resolve: true }
      : {}),
  };
}

export default function RulesView({
  headerActionsContainer,
  ruleSet,
  outbounds,
  proxyGroups,
  inbounds,
  users,
  onRefresh,
  onToast,
  onError,
}: RulesViewProps) {
  const { t } = useI18n();
  const [rules, setRules] = useState<RuleSpec[]>(ruleSet.rules);
  const [matchOutbound, setMatchOutbound] = useState<string>(ruleSet.match_outbound || "DIRECT");
  const [busy, setBusy] = useState(false);
  const [pageErr, setPageErr] = useState("");
  const [pageHint, setPageHint] = useState("");

  const [drawerMode, setDrawerMode] = useState<"rule" | "match" | null>(null);
  const [editingIndex, setEditingIndex] = useState<number | null>(null);

  const [providers, setProviders] = useState<RuleProvider[]>([]);

  const enabledOutbounds = useMemo(() => outbounds.filter((ob) => ob.enabled), [outbounds]);
  const providerByName = useMemo(() => {
    const m = new Map<string, RuleProvider>();
    for (const p of providers) m.set(p.name, p);
    return m;
  }, [providers]);

  useEffect(() => {
    setRules(ruleSet.rules);
    setMatchOutbound(ruleSet.match_outbound || "DIRECT");
  }, [ruleSet]);

  const loadProviders = useCallback(async () => {
    try {
      const items = await api.listRuleProviders();
      setProviders(items);
    } catch {
      // Keep existing list on transient metadata fetch errors.
    }
  }, []);

  useEffect(() => {
    void loadProviders();
  }, [loadProviders]);

  const persistRules = useCallback(
    async (
      nextRules: RuleSpec[],
      nextMatchOutbound: string,
      toastMsg: string,
      rethrow = false
    ): Promise<boolean> => {
      setBusy(true);
      setPageErr("");
      setPageHint("");
      try {
        const saved = await api.replaceRules({
          rules: nextRules.map(toPayloadRule),
          match_outbound: nextMatchOutbound,
        });
        setRules(saved.rules);
        setMatchOutbound(saved.match_outbound);
        await Promise.all([onRefresh(), loadProviders()]);
        onToast(toastMsg);
        return true;
      } catch (e) {
        if (rethrow) {
          throw e;
        }
        if (e instanceof ApiError) {
          setPageErr(e.message);
          setPageHint(e.hint);
        } else {
          const msg = t("rules.saveErr");
          setPageErr(msg);
          onError(msg);
        }
        return false;
      } finally {
        setBusy(false);
      }
    },
    [onRefresh, loadProviders, onToast, onError]
  );

  const openAddDrawer = () => {
    setPageErr("");
    setPageHint("");
    setEditingIndex(null);
    setDrawerMode("rule");
  };

  const openEditDrawer = (idx: number) => {
    setPageErr("");
    setPageHint("");
    setEditingIndex(idx);
    setDrawerMode("rule");
  };

  const openMatchDrawer = () => {
    setPageErr("");
    setPageHint("");
    setEditingIndex(null);
    setDrawerMode("match");
  };

  const handleDrawerSaveRule = async (spec: RuleSpec) => {
    const isAdd = editingIndex === null;
    const nextRules = isAdd
      ? [...rules, spec]
      : rules.map((row, i) => (i === editingIndex ? spec : row));
    await persistRules(nextRules, matchOutbound, isAdd ? t("rules.addedToast") : t("rules.updatedToast"), true);
    setDrawerMode(null);
    setEditingIndex(null);
  };

  const handleDrawerSaveMatch = async (nextMatch: string) => {
    await persistRules(rules, nextMatch, t("rules.matchUpdatedToast"), true);
    setDrawerMode(null);
    setEditingIndex(null);
  };

  const moveRule = (idx: number, dir: -1 | 1) => {
    const target = idx + dir;
    if (busy || target < 0 || target >= rules.length) return;
    const next = rules.slice();
    const [item] = next.splice(idx, 1);
    next.splice(target, 0, item);
    void persistRules(next, matchOutbound, t("rules.listUpdatedToast"));
  };

  const toggleRule = (idx: number) => {
    if (busy) return;
    const nextEnabled = !rules[idx].enabled;
    const next = rules.map((row, i) => (i === idx ? { ...row, enabled: nextEnabled } : row));
    void persistRules(next, matchOutbound, nextEnabled ? t("rules.enabledToast") : t("rules.disabledToast"));
  };

  const confirmDeleteRule = async (idx: number) => {
    if (busy) return;
    const deleted = rules[idx];
    const next = rules.filter((_, i) => i !== idx);
    const ok = await persistRules(next, matchOutbound, t("rules.deletedToast"));
    if (!ok || !deleted || deleted.type !== "RULE-SET") return;

    const stillReferenced = next.some(
      (r) => r.type === "RULE-SET" && r.payload === deleted.payload
    );
    if (stillReferenced) return;
    const orphan = providerByName.get(deleted.payload);
    if (!orphan) return;
    try {
      await api.deleteRuleProvider(orphan.id);
      await loadProviders();
    } catch {
      onToast(t("rules.deletedOrphanToast", { name: orphan.name }));
    }
  };

  const targetIconByName = useMemo(() => {
    const m = new Map<string, string>();
    m.set("DIRECT", "direct");
    m.set("REJECT", "reject");
    for (const g of proxyGroups) m.set(g.name, g.type);
    for (const ob of outbounds) m.set(ob.name, ob.type);
    return m;
  }, [outbounds, proxyGroups]);

  const renderOutboundTarget = (name: string) => {
    const iconKey = targetIconByName.get(name);
    if (!iconKey) return <span className="mono">{name}</span>;
    return (
      <span className="row-nowrap" style={{ gap: 5 }}>
        <ProtocolIcon protocol={iconKey} size={14} />
        <span className="mono">{name}</span>
      </span>
    );
  };

  const renderPayloadBadges = (rule: RuleSpec) => {
    const provider = rule.type === "RULE-SET" ? providerByName.get(rule.payload) : undefined;
    return (
      <div className="row-nowrap" style={{ gap: 6, minWidth: 0, flexWrap: "wrap" }}>
        <span className="mono" style={{ overflowWrap: "anywhere" }}>
          {rule.payload || "—"}
        </span>
        {provider && (
          <span className="badge mono text-xs muted">
            {provider.type} · {provider.type === "inline" ? provider.behavior : provider.format}
          </span>
        )}
        {(rule.type === "IP-CIDR" || rule.type === "RULE-SET") && rule.no_resolve && (
          <span className="badge mono text-xs">no-resolve</span>
        )}
      </div>
    );
  };

  const editingRule =
    drawerMode === "rule" && editingIndex !== null ? (rules[editingIndex] ?? null) : null;

  const addRuleButton = (
    <button
      type="button"
      className="btn btn-primary"
      onClick={openAddDrawer}
      disabled={busy}
    >
      {t("rules.add")}
    </button>
  );

  return (
    <>
      {headerActionsContainer && createPortal(addRuleButton, headerActionsContainer)}
      <div className="tray">
        <div className="tray-body">
          {pageErr && (
            <div className="banner banner-danger" style={{ margin: "12px 14px" }} role="alert">
              <div className="banner-text">
                <div>{pageErr}</div>
                {pageHint && <div className="banner-hint">{pageHint}</div>}
              </div>
            </div>
          )}

          <div className="table-wrap inbound-desktop-table">
            <table className="data-table rules-table">
              <thead>
                <tr>
                  <th style={{ width: 80 }}>{t("common.status")}</th>
                  <th style={{ width: 38 }}>#</th>
                  <th style={{ width: 136 }}>{t("common.type")}</th>
                  <th>{t("common.payload")}</th>
                  <th style={{ width: 148 }}>{t("common.outbound")}</th>
                  <th style={{ width: 280, textAlign: "right", whiteSpace: "nowrap" }}>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((rule, idx) => (
                  <tr
                    key={`${idx}-${rule.type}-${rule.payload}`}
                    className={`user-row-click${rule.enabled ? "" : " rule-row-disabled"}`}
                    onClick={() => openEditDrawer(idx)}
                  >
                    <td>{statusBadge(rule.enabled, t("common.active"), t("common.disabled"))}</td>
                    <td className="tabular muted">{idx + 1}</td>
                    <td>
                      <span className="badge mono">{rule.type}</span>
                    </td>
                    <td>{renderPayloadBadges(rule)}</td>
                    <td>{renderOutboundTarget(rule.outbound)}</td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }} onClick={(e) => e.stopPropagation()}>
                      <div className="row-nowrap" style={{ justifyContent: "flex-end", gap: 4 }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          aria-label={t("rules.moveUpAria", { n: idx + 1 })}
                          disabled={idx === 0 || busy}
                          onClick={() => moveRule(idx, -1)}
                        >
                          ↑
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          aria-label={t("rules.moveDownAria", { n: idx + 1 })}
                          disabled={idx === rules.length - 1 || busy}
                          onClick={() => moveRule(idx, 1)}
                        >
                          ↓
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={busy}
                          onClick={() => toggleRule(idx)}
                        >
                          {rule.enabled ? t("common.disable") : t("common.enable")}
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={busy}
                          onClick={() => openEditDrawer(idx)}
                        >
                          {t("users.manage")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                <tr className="user-row-click" onClick={openMatchDrawer}>
                  <td>{statusBadge(true, t("common.active"), t("common.disabled"))}</td>
                  <td className="muted">—</td>
                  <td>
                    <span className="badge mono">MATCH</span>
                  </td>
                  <td className="text-xs muted rule-match-payload">{t("rules.allUnmatched")}</td>
                  <td>{renderOutboundTarget(matchOutbound)}</td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }} onClick={(e) => e.stopPropagation()}>
                    <div className="row-nowrap" style={{ justifyContent: "flex-end", gap: 4 }}>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        disabled={busy}
                        onClick={openMatchDrawer}
                      >
                        {t("users.manage")}
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="inbound-mobile-list">
            {rules.map((rule, idx) => (
              <div
                key={`${idx}-${rule.type}-${rule.payload}`}
                className={`inbound-card${rule.enabled ? "" : " rule-row-disabled"}`}
              >
                <div className="inbound-card-row1">
                  <div className="row-nowrap" style={{ gap: 8 }}>
                    {statusBadge(rule.enabled, t("common.active"), t("common.disabled"))}
                    <span className="tabular muted text-xs">#{idx + 1}</span>
                    <span className="badge mono">{rule.type}</span>
                  </div>
                  <div className="row-nowrap" style={{ gap: 4 }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      aria-label={t("rules.moveUpAria", { n: idx + 1 })}
                      disabled={idx === 0 || busy}
                      onClick={() => moveRule(idx, -1)}
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      aria-label={t("rules.moveDownAria", { n: idx + 1 })}
                      disabled={idx === rules.length - 1 || busy}
                      onClick={() => moveRule(idx, 1)}
                    >
                      ↓
                    </button>
                  </div>
                </div>
                {renderPayloadBadges(rule)}
                <div className="row-between" style={{ gap: 8, flexWrap: "wrap" }}>
                  <span className="text-xs muted row-nowrap" style={{ gap: 5 }}>
                    <span>→</span>
                    {renderOutboundTarget(rule.outbound)}
                  </span>
                  <div className="row-nowrap" style={{ gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busy}
                      onClick={() => toggleRule(idx)}
                    >
                      {rule.enabled ? t("common.disable") : t("common.enable")}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={busy}
                      onClick={() => openEditDrawer(idx)}
                    >
                      {t("users.manage")}
                    </button>
                  </div>
                </div>
              </div>
            ))}
            <div className="inbound-card">
              <div className="inbound-card-row1">
                <div className="row-nowrap" style={{ gap: 8 }}>
                  {statusBadge(true, t("common.active"), t("common.disabled"))}
                  <span className="badge mono">MATCH</span>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={openMatchDrawer}
                >
                  {t("users.manage")}
                </button>
              </div>
              <div className="row-between" style={{ gap: 8 }}>
                <span className="text-xs muted">{t("rules.allUnmatched")}</span>
                <span className="text-xs muted row-nowrap" style={{ gap: 5 }}>
                  <span>→</span>
                  {renderOutboundTarget(matchOutbound)}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {drawerMode !== null && (
        <RuleDrawer
          mode={drawerMode}
          rule={editingRule}
          ruleIndex={editingIndex}
          matchOutbound={matchOutbound}
          enabledOutbounds={enabledOutbounds}
          proxyGroups={proxyGroups}
          inbounds={inbounds}
          users={users}
          providers={providers}
          onProvidersChanged={async () => {
            await Promise.all([loadProviders(), onRefresh()]);
          }}
          onToast={onToast}
          onSaveRule={handleDrawerSaveRule}
          onSaveMatch={handleDrawerSaveMatch}
          onDeleteRule={async (idx) => {
            await confirmDeleteRule(idx);
            setDrawerMode(null);
            setEditingIndex(null);
          }}
          onClose={() => {
            setDrawerMode(null);
            setEditingIndex(null);
          }}
        />
      )}
    </>
  );
}
