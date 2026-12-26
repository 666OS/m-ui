import { useState } from "react";
import { api, ApiError, Outbound, ProxyGroup, ProxyGroupType } from "./api";
import { useI18n, type I18nKey } from "./i18n";
import ProtocolIcon from "./ProtocolIcon";
import { matchDynamicOutbounds, mergedGroupMembers } from "./proxyGroups";
import UsagePopover, { formatUsageCount } from "./UsagePopover";

interface ProxyGroupsViewProps {
  groups: ProxyGroup[];
  outbounds: Outbound[];
  onCreate: () => void;
  onEdit: (g: ProxyGroup) => void;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export const GROUP_TYPE_KEYS: Record<ProxyGroupType, I18nKey> = {
  select: "groups.typeSelect",
  "url-test": "groups.typeUrlTest",
  fallback: "groups.typeFallback",
  "load-balance": "groups.typeLoadBalance",
};

function currentOf(g: ProxyGroup, merged: string[]): string {
  return g.now || g.default_selected || merged[0] || "";
}

export default function ProxyGroupsView({ groups, outbounds, onCreate, onEdit, onRefresh, onToast, onError }: ProxyGroupsViewProps) {
  const { t } = useI18n();
  const [switchingId, setSwitchingId] = useState<number | null>(null);

  const handleSelect = async (g: ProxyGroup, target: string) => {
    setSwitchingId(g.id);
    try {
      await api.selectProxyGroup(g.id, target);
      await onRefresh();
      onToast(`${g.name} → ${target}`);
    } catch (e) {
      onError(e instanceof ApiError ? e.message : t("groups.switchErr"));
    } finally {
      setSwitchingId(null);
    }
  };

  if (groups.length === 0) {
    return (
      <div className="empty-shell">
        <div className="tray">
          <div className="tray-body pad stack">
            <div>
              <strong style={{ fontSize: 16 }}>{t("groups.emptyTitle")}</strong>
              <p className="text-sm muted" style={{ margin: "4px 0 0" }}>
                {t("groups.emptyDesc")}
              </p>
            </div>
            <button type="button" className="btn btn-primary is-block" onClick={onCreate}>
              {t("groups.new")}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const renderMembers = (g: ProxyGroup) => {
    if (g.include_all_proxies) {
      const dyn = matchDynamicOutbounds(outbounds, g.exclude_type);
      const badgeLabel = t("groups.allOutboundsBadge", { count: dyn.length });
      const items = [
        ...g.proxies.map((m) => ({ key: `exp-${m}`, label: m })),
        ...dyn.filter((m) => !g.proxies.includes(m)).map((m) => ({ key: `dyn-${m}`, label: m })),
      ];
      return (
        <UsagePopover
          items={items}
          title={t("common.members")}
          countLabel={g.proxies.length > 0 ? `${badgeLabel} + ${g.proxies.length}` : badgeLabel}
        />
      );
    }
    return (
      <UsagePopover
        items={g.proxies.map((m) => ({ key: m, label: m }))}
        title={t("common.members")}
        countLabel={`${g.proxies.length} ${g.proxies.length === 1 ? t("usage.memberSingular") : t("usage.memberPlural")}`}
      />
    );
  };

  const renderCurrent = (g: ProxyGroup) => {
    const merged = mergedGroupMembers(g, outbounds);
    return g.type === "select" ? (
      <div className="row-nowrap" style={{ gap: 6 }} aria-busy={switchingId === g.id}>
        <select
          aria-label={t("groups.currentOutboundAria", { name: g.name })}
          className="rule-cell-control"
          value={currentOf(g, merged)}
          disabled={switchingId === g.id || merged.length === 0}
          onChange={(e) => handleSelect(g, e.target.value)}
        >
          {merged.map((m) => (
            <option key={m} value={m}>
              {m}
            </option>
          ))}
        </select>
        {switchingId === g.id && <span className="text-xs muted">{t("common.switching")}</span>}
      </div>
    ) : g.now ? (
      <span className="mono tabular">{g.now}</span>
    ) : (
      <span className="text-xs muted">—</span>
    );
  };

  const renderActions = (g: ProxyGroup, size: "xs" | "sm") => (
    <button type="button" className={`btn btn-secondary btn-${size}`} onClick={() => onEdit(g)}>
      {t("users.manage")}
    </button>
  );

  const renderUsedBy = (g: ProxyGroup) => {
    const items = g.used_by.map((r) => ({
      key: `${r.kind}-${r.id}-${r.name}`,
      label: r.name,
      kind: r.kind,
      enabled: r.enabled,
    }));
    return (
      <UsagePopover
        items={items}
        title={t("usage.usedBy")}
        countLabel={formatUsageCount(items, t("usage.refSingular"), t("usage.refPlural"), t)}
      />
    );
  };

  return (
    <div className="tray">
      <div className="tray-body">
        <div className="table-wrap inbound-desktop-table">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("common.name")}</th>
                <th>{t("common.type")}</th>
                <th>{t("common.members")}</th>
                <th>{t("common.current")}</th>
                <th>{t("common.usedBy")}</th>
                <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <tr key={g.id} className="user-row-click" onClick={() => onEdit(g)}>
                  <td>
                    <div style={{ fontWeight: 550 }}>{g.name}</div>
                  </td>
                  <td>
                    <span className="badge">
                      <ProtocolIcon protocol={g.type} size={14} />
                      <span>{GROUP_TYPE_KEYS[g.type] ? t(GROUP_TYPE_KEYS[g.type]) : g.type}</span>
                    </span>
                  </td>
                  <td>{renderMembers(g)}</td>
                  <td onClick={(e) => e.stopPropagation()}>{renderCurrent(g)}</td>
                  <td onClick={(e) => e.stopPropagation()}>{renderUsedBy(g)}</td>
                  <td style={{ textAlign: "right" }} onClick={(e) => e.stopPropagation()}>
                    <div className="row" style={{ justifyContent: "flex-end" }}>
                      {renderActions(g, "xs")}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="inbound-mobile-list">
          {groups.map((g) => (
            <div key={g.id} className="inbound-card">
              <div className="inbound-card-row1">
                <div className="inbound-card-name">{g.name}</div>
                <span className="badge">
                  <ProtocolIcon protocol={g.type} size={14} />
                  <span>{GROUP_TYPE_KEYS[g.type] ? t(GROUP_TYPE_KEYS[g.type]) : g.type}</span>
                </span>
              </div>
              <div className="inbound-card-row2">
                {renderMembers(g)}
                {g.used_by.length > 0 && renderUsedBy(g)}
              </div>
              <div>{renderCurrent(g)}</div>
              <div className="inbound-card-actions">{renderActions(g, "sm")}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
