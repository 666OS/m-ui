import { api, ApiError, Inbound } from "./api";
import { useI18n } from "./i18n";
import { PROTOCOL_LABELS, PROTOCOL_TRANSPORT } from "./protocols";
import ProtocolIcon from "./ProtocolIcon";
import { formatBytes, formatRefNames } from "./usage";

interface InboundsViewProps {
  inbounds: Inbound[];
  onCreate: () => void;
  onEdit: (inb: Inbound) => void;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onError: (msg: string) => void;
}

export default function InboundsView({
  inbounds,
  onCreate,
  onEdit,
  onRefresh,
  onToast,
  onError,
}: InboundsViewProps) {
  const { t } = useI18n();

  const handleToggle = async (inb: Inbound) => {
    try {
      await api.setInboundEnabled(inb.id, !inb.enabled);
      await onRefresh();
      onToast(inb.enabled ? t("inbounds.disabledToast") : t("inbounds.enabledToast"));
    } catch (e) {
      onError(e instanceof ApiError ? e.message : t("inbounds.toggleErr"));
    }
  };

  if (inbounds.length === 0) {
    return (
      <div className="empty-shell">
        <div className="tray">
          <div className="tray-body pad stack">
            <div>
              <strong style={{ fontSize: 16 }}>{t("inbounds.getStarted")}</strong>
              <p className="text-sm muted" style={{ margin: "4px 0 0" }}>
                {t("inbounds.emptyDesc")}
              </p>
            </div>
            <ol className="steps-list">
              <li className="step-item is-current">
                <span className="step-num">1</span>
                <span>{t("inbounds.step1")}</span>
              </li>
              <li className="step-item">
                <span className="step-num">2</span>
                <span>{t("inbounds.step2")}</span>
              </li>
              <li className="step-item">
                <span className="step-num">3</span>
                <span>{t("inbounds.step3")}</span>
              </li>
            </ol>
            <button type="button" className="btn btn-primary is-block" onClick={onCreate}>
              {t("overview.newInbound")}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="tray">
      <div className="tray-body">
        <div className="table-wrap inbound-desktop-table">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("common.name")}</th>
                <th>{t("common.type")}</th>
                <th>{t("common.listen")}</th>
                <th>{t("common.traffic")}</th>
                <th>{t("common.status")}</th>
                <th style={{ textAlign: "right" }}>{t("common.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {inbounds.map((inb) => {
                const refs = inb.used_by ?? [];
                const inUse = refs.length > 0;
                const refNames = formatRefNames(refs);
                return (
                  <tr key={inb.id} className="user-row-click" onClick={() => onEdit(inb)}>
                    <td style={{ fontWeight: 550 }}>{inb.name}</td>
                    <td>
                      <div className="row-nowrap">
                        <span className="badge">
                          <ProtocolIcon protocol={inb.protocol} size={14} />
                          <span>{PROTOCOL_LABELS[inb.protocol]}</span>
                        </span>
                        <span className="badge badge-transport">{PROTOCOL_TRANSPORT[inb.protocol]}</span>
                      </div>
                    </td>
                    <td className="mono tabular">{inb.listen}:{inb.port_spec || inb.port}</td>
                    <td
                      className="mono tabular text-xs muted"
                      title={`↑ ${formatBytes(inb.traffic_up ?? 0)} / ↓ ${formatBytes(inb.traffic_down ?? 0)}`}
                    >
                      {formatBytes((inb.traffic_up ?? 0) + (inb.traffic_down ?? 0))}
                    </td>
                    <td>
                      {inb.enabled && inb.bound_users_count === 0 ? (
                        <span className="badge badge-warn" title={t("inbounds.pendingUsersHint")}>
                          {t("inbounds.pendingUsers")}
                        </span>
                      ) : (
                        <span className={`badge ${inb.enabled ? "badge-ok" : ""}`}>
                          {inb.enabled ? t("common.active") : t("common.disabled")}
                        </span>
                      )}
                    </td>
                    <td style={{ textAlign: "right" }} onClick={(e) => e.stopPropagation()}>
                      <div className="row" style={{ justifyContent: "flex-end" }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          disabled={inUse && inb.enabled}
                          title={
                            inUse && inb.enabled
                              ? t("usage.referencedByFirst", { names: refNames })
                              : inb.enabled
                                ? t("inbounds.disableTitle")
                                : t("inbounds.enableTitle")
                          }
                          onClick={() => void handleToggle(inb)}
                        >
                          {inb.enabled ? t("common.disable") : t("common.enable")}
                        </button>
                        <button type="button" className="btn btn-secondary btn-xs" onClick={() => onEdit(inb)}>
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
          {inbounds.map((inb) => {
            const refs = inb.used_by ?? [];
            const inUse = refs.length > 0;
            const refNames = formatRefNames(refs);
            return (
              <div key={inb.id} className="inbound-card">
                <div className="inbound-card-row1">
                  <span className="inbound-card-name">{inb.name}</span>
                  {inb.enabled && inb.bound_users_count === 0 ? (
                    <span className="badge badge-warn" title={t("inbounds.pendingUsersHint")}>
                      {t("inbounds.pendingUsers")}
                    </span>
                  ) : (
                    <span className={`badge ${inb.enabled ? "badge-ok" : ""}`}>
                      {inb.enabled ? t("common.active") : t("common.disabled")}
                    </span>
                  )}
                </div>
                <div className="inbound-card-row2">
                  <span className="badge">
                    <ProtocolIcon protocol={inb.protocol} size={14} />
                    <span>{PROTOCOL_LABELS[inb.protocol]}</span>
                  </span>
                  <span className="badge badge-transport">{PROTOCOL_TRANSPORT[inb.protocol]}</span>
                  <span className="mono tabular text-xs muted">{inb.listen}:{inb.port_spec || inb.port}</span>
                  <span
                    className="mono tabular text-xs muted"
                    title={`↑ ${formatBytes(inb.traffic_up ?? 0)} / ↓ ${formatBytes(inb.traffic_down ?? 0)}`}
                  >
                    {formatBytes((inb.traffic_up ?? 0) + (inb.traffic_down ?? 0))}
                  </span>
                </div>
                {inUse && (
                  <div className="text-xs muted">
                    {t("usage.inUseUpdate", { target: refs.length === 1 ? refNames : t("usage.rulesTarget") })}
                  </div>
                )}
                <div className="inbound-card-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={inUse && inb.enabled}
                    title={
                      inUse && inb.enabled
                        ? t("usage.referencedByFirst", { names: refNames })
                        : inb.enabled
                          ? t("inbounds.disableTitle")
                          : t("inbounds.enableTitle")
                    }
                    onClick={() => void handleToggle(inb)}
                  >
                    {inb.enabled ? t("common.disable") : t("common.enable")}
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onEdit(inb)}>
                    {t("users.manage")}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
