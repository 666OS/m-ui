import { useMemo } from "react";
import { api, ApiError, Outbound, OutboundConfig, OutboundSchema } from "./api";
import { useI18n } from "./i18n";
import ProtocolIcon from "./ProtocolIcon";
import { formatRefNames } from "./usage";
import UsagePopover, { formatUsageCount } from "./UsagePopover";

interface OutboundsViewProps {
  outbounds: Outbound[];
  outboundSchema: OutboundSchema | null;
  onEdit: (ob: Outbound) => void;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

function parseConfig(raw: string): OutboundConfig {
  try {
    return JSON.parse(raw || "{}") as OutboundConfig;
  } catch {
    return {};
  }
}

function renderTarget(ob: Outbound, directLabel: string, dropLabel: string): { primary: string; iface?: string } {
  const cfg = parseConfig(ob.config_json);
  const iface = cfg.interface_name?.trim() || undefined;
  if (ob.type === "direct") return { primary: directLabel, iface };
  if (ob.type === "reject") return { primary: dropLabel, iface };
  return { primary: `${ob.server}:${ob.port}`, iface };
}

export default function OutboundsView({
  outbounds,
  outboundSchema,
  onEdit,
  onRefresh,
  onToast,
  onError,
}: OutboundsViewProps) {
  const { t } = useI18n();
  const typeLabels = useMemo(() => {
    const m = new Map<string, string>();
    for (const t of outboundSchema?.types ?? []) m.set(t.type, t.label);
    return m;
  }, [outboundSchema]);

  const handleToggle = async (ob: Outbound) => {
    try {
      await api.setOutboundEnabled(ob.id, !ob.enabled);
      await onRefresh();
      onToast(ob.enabled ? t("outbounds.disabledToast") : t("outbounds.enabledToast"));
    } catch (e) {
      onError(e instanceof ApiError ? e.message : t("outbounds.updateErr"));
    }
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
                <th>{t("common.target")}</th>
                <th>{t("common.status")}</th>
                <th>{t("common.usedBy")}</th>
                <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {outbounds.map((ob) => {
                const target = renderTarget(ob, t("outbounds.direct"), t("outbounds.drop"));
                const refs = ob.used_by ?? [];
                const inUse = refs.length > 0;
                const refNames = formatRefNames(refs);
                return (
                  <tr key={ob.id} className="user-row-click" onClick={() => onEdit(ob)}>
                    <td>
                      <div className="outbound-name-cell">
                        <div style={{ fontWeight: 550 }}>{ob.name}</div>
                        {ob.note && (
                          <div className="text-xs muted outbound-note" title={ob.note}>
                            {ob.note}
                          </div>
                        )}
                      </div>
                    </td>
                    <td>
                      <span className="badge">
                        <ProtocolIcon protocol={ob.type} size={14} />
                        <span>{typeLabels.get(ob.type) ?? ob.type}</span>
                      </span>
                    </td>
                    <td className="outbound-target-cell">
                      <div className="outbound-target-wrap">
                        <span className="mono tabular outbound-target-text" title={target.primary}>
                          {target.primary}
                        </span>
                        {target.iface && <span className="badge badge-transport mono">{target.iface}</span>}
                      </div>
                    </td>
                    <td>
                      <span className={`badge ${ob.enabled ? "badge-ok" : ""}`}>
                        {ob.enabled ? t("common.active") : t("common.disabled")}
                      </span>
                    </td>
                    <td>
                      <UsagePopover
                        items={refs.map((r) => ({
                          key: `${r.kind}-${r.id}-${r.name}`,
                          label: r.name,
                          kind: r.kind,
                          enabled: r.enabled,
                        }))}
                        title={t("usage.usedBy")}
                        countLabel={formatUsageCount(refs, t("usage.refSingular"), t("usage.refPlural"), t)}
                      />
                    </td>
                    <td className="outbound-actions-cell" onClick={(e) => e.stopPropagation()}>
                      <div className="row-nowrap outbound-actions">
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={inUse && ob.enabled}
                          title={
                            inUse && ob.enabled
                              ? t("usage.referencedByFirst", { names: refNames })
                              : ob.enabled
                                ? t("outbounds.disableTitle")
                                : t("outbounds.enableTitle")
                          }
                          onClick={() => void handleToggle(ob)}
                        >
                          {ob.enabled ? t("common.disable") : t("common.enable")}
                        </button>
                        <button type="button" className="btn btn-secondary btn-xs" onClick={() => onEdit(ob)}>
                          {t("users.manage")}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
              <tr>
                <td style={{ fontWeight: 550 }}>DIRECT</td>
                <td>
                  <span className="badge">
                    <ProtocolIcon protocol="direct" size={14} />
                    <span>{t("outbounds.builtIn")}</span>
                  </span>
                </td>
                <td className="mono tabular">{t("outbounds.direct")}</td>
                <td>
                  <span className="badge badge-ok">{t("common.active")}</span>
                </td>
                <td className="muted">—</td>
                <td className="muted" style={{ textAlign: "right" }}>—</td>
              </tr>
              <tr>
                <td style={{ fontWeight: 550 }}>REJECT</td>
                <td>
                  <span className="badge">
                    <ProtocolIcon protocol="reject" size={14} />
                    <span>{t("outbounds.builtIn")}</span>
                  </span>
                </td>
                <td className="mono tabular">{t("outbounds.reject")}</td>
                <td>
                  <span className="badge badge-ok">{t("common.active")}</span>
                </td>
                <td className="muted">—</td>
                <td className="muted" style={{ textAlign: "right" }}>—</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="inbound-mobile-list">
          {outbounds.map((ob) => {
            const target = renderTarget(ob, t("outbounds.direct"), t("outbounds.drop"));
            const refs = ob.used_by ?? [];
            const inUse = refs.length > 0;
            const refNames = formatRefNames(refs);
            return (
              <div key={ob.id} className="inbound-card">
                <div className="inbound-card-row1">
                  <div className="outbound-name-cell">
                    <div className="inbound-card-name">{ob.name}</div>
                    {ob.note && (
                      <div className="text-xs muted outbound-note" title={ob.note}>
                        {ob.note}
                      </div>
                    )}
                  </div>
                  <span className={`badge ${ob.enabled ? "badge-ok" : ""}`}>
                    {ob.enabled ? t("common.active") : t("common.disabled")}
                  </span>
                </div>
                <div className="inbound-card-row2">
                  <span className="badge">
                    <ProtocolIcon protocol={ob.type} size={14} />
                    <span>{typeLabels.get(ob.type) ?? ob.type}</span>
                  </span>
                  <span className="mono tabular text-xs muted outbound-target-mobile" title={target.primary}>
                    {target.primary}
                  </span>
                  {target.iface && <span className="badge badge-transport mono">{target.iface}</span>}
                </div>
                {inUse && (
                  <>
                    <div className="inbound-card-row2">
                      <span className="text-xs muted">{t("usage.usedBy")}</span>
                      <UsagePopover
                        items={refs.map((r) => ({
                          key: `${r.kind}-${r.id}-${r.name}`,
                          label: r.name,
                          kind: r.kind,
                          enabled: r.enabled,
                        }))}
                        title={t("usage.usedBy")}
                        countLabel={formatUsageCount(refs, t("usage.refSingular"), t("usage.refPlural"), t)}
                      />
                    </div>
                    <div className="text-xs muted">
                      {t("usage.inUseUpdate", { target: refs.length === 1 ? refNames : t("usage.rulesOrGroupsTarget") })}
                    </div>
                  </>
                )}
                <div className="inbound-card-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={inUse && ob.enabled}
                    title={
                      inUse && ob.enabled
                        ? t("usage.referencedByFirst", { names: refNames })
                        : ob.enabled
                          ? t("outbounds.disableTitle")
                          : t("outbounds.enableTitle")
                    }
                    onClick={() => void handleToggle(ob)}
                  >
                    {ob.enabled ? t("common.disable") : t("common.enable")}
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onEdit(ob)}>
                    {t("users.manage")}
                  </button>
                </div>
              </div>
            );
          })}
          <div className="inbound-card">
            <div className="inbound-card-row1">
              <div className="inbound-card-name">DIRECT</div>
              <span className="badge badge-ok">{t("common.active")}</span>
            </div>
            <div className="inbound-card-row2">
              <span className="badge">
                <ProtocolIcon protocol="direct" size={14} />
                <span>{t("outbounds.builtIn")}</span>
              </span>
              <span className="mono tabular text-xs muted">{t("outbounds.direct")}</span>
            </div>
          </div>
          <div className="inbound-card">
            <div className="inbound-card-row1">
              <div className="inbound-card-name">REJECT</div>
              <span className="badge badge-ok">{t("common.active")}</span>
            </div>
            <div className="inbound-card-row2">
              <span className="badge">
                <ProtocolIcon protocol="reject" size={14} />
                <span>{t("outbounds.builtIn")}</span>
              </span>
              <span className="mono tabular text-xs muted">{t("outbounds.reject")}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
