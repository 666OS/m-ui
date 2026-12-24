import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  api,
  ApiError,
  Outbound,
  OverviewEvent,
  OverviewSnapshot,
  ProxyGroup,
  RatePoint,
} from "./api";
import { useI18n, type I18nKey } from "./i18n";
import ProtocolIcon from "./ProtocolIcon";
import UserAvatar from "./UserAvatar";
import { formatBytes } from "./usage";

type OverviewTargetTab =
  | "overview"
  | "inbounds"
  | "users"
  | "outbounds"
  | "proxy-groups"
  | "rules"
  | "certificates"
  | "config"
  | "logs"
  | "settings";

type TrafficWindow = "live" | "7d" | "30d";

interface OverviewViewProps {
  headerActionsContainer?: HTMLElement | null;
  outbounds?: Outbound[];
  proxyGroups?: ProxyGroup[];
  onNavigate: (tab: OverviewTargetTab) => void;
  onRestart: () => Promise<void>;
  restartBusy?: boolean;
}

const CHART_W = 600;
const CHART_H = 148;
const CHART_PAD_TOP = 10;
const CHART_PAD_BOTTOM = 6;
const MIN_Y_CEILING = 10 * 1024;

function niceCeiling(raw: number): number {
  const target = Math.max(raw, MIN_Y_CEILING);
  const exp = Math.pow(10, Math.floor(Math.log10(target)));
  const frac = target / exp;
  if (frac <= 1) return exp;
  if (frac <= 2) return 2 * exp;
  if (frac <= 5) return 5 * exp;
  return 10 * exp;
}

function formatRate(bps: number): string {
  return `${formatBytes(Math.max(0, bps || 0))}/s`;
}

function formatUptime(seconds: number): string {
  if (!seconds || seconds <= 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  if (d > 0) return `${d}d ${h}h ${String(m).padStart(2, "0")}m`;
  if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m > 0) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${s}s`;
}

function formatRelativeTime(
  unixSec: number,
  nowSec: number,
  t: (key: I18nKey, vars?: Record<string, string | number>) => string
): string {
  const diff = Math.max(0, nowSec - unixSec);
  if (diff < 60) return t("overview.timeJustNow");
  const mins = Math.floor(diff / 60);
  if (mins < 60) return t("overview.timeMinutesAgo", { n: mins });
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return t("overview.timeHoursAgo", { n: hrs });
  const days = Math.floor(hrs / 24);
  return t("overview.timeDaysAgo", { n: days });
}

function formatDoctorTitle(code: string, fallback: string): string {
  const cleaned = code.replace(/^doctor_/, "").replace(/_/g, " ").trim();
  if (!cleaned) return fallback;
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

function eventActionTab(view?: string): OverviewTargetTab {
  switch (view) {
    case "certs":
    case "certificates":
      return "certificates";
    case "config":
      return "config";
    case "inbounds":
      return "inbounds";
    case "logs":
      return "logs";
    case "users":
      return "users";
    default:
      return "settings";
  }
}

function eventActionLabelKey(tab: OverviewTargetTab): I18nKey {
  switch (tab) {
    case "certificates":
      return "nav.certificates";
    case "config":
      return "nav.config";
    case "inbounds":
      return "nav.inbounds";
    case "logs":
      return "nav.logs";
    case "users":
      return "nav.users";
    default:
      return "nav.settings";
  }
}

function formatEventText(
  ev: OverviewEvent,
  t: (key: I18nKey, vars?: Record<string, string | number>) => string
): string {
  const count = ev.count ?? 0;
  switch (ev.code) {
    case "mihomo_stopped":
      return t("overview.event.mihomoStopped");
    case "doctor_fail":
      return t("overview.event.doctorFail", {
        target: formatDoctorTitle(ev.target ?? "", t("overview.checkFallback")),
      });
    case "doctor_warn":
      return t("overview.event.doctorWarn", {
        target: formatDoctorTitle(ev.target ?? "", t("overview.checkFallback")),
      });
    case "cert_expired":
      return ev.target
        ? t("overview.event.certExpiredSingle", { target: ev.target })
        : t("overview.event.certExpiredMany", { count });
    case "cert_expiring":
      return ev.target
        ? t("overview.event.certExpiringSingle", { target: ev.target })
        : t("overview.event.certExpiringMany", { count });
    case "user_quota_exceeded":
      return t("overview.event.userQuotaExceeded", { count });
    case "user_expired":
      return t("overview.event.userExpired", { count });
    case "user_expiring":
      return ev.target
        ? t("overview.event.userExpiringSingle", { target: ev.target })
        : t("overview.event.userExpiringMany", { count });
    case "inbound_unbound":
      return ev.target
        ? t("overview.event.inboundUnboundSingle", { target: ev.target })
        : t("overview.event.inboundUnboundMany", { count });
    case "inbound_disabled":
      return t("overview.event.inboundDisabled", { count });
    case "update_available":
      return t("overview.event.updateAvailable", { target: ev.target ?? "" });
    default:
      return t("overview.event.unknown", { code: ev.code });
  }
}

function buildChartGeometry(points: RatePoint[]) {
  let peakDown = 0;
  let peakUp = 0;
  for (const p of points) {
    if (p.down > peakDown) peakDown = p.down;
    if (p.up > peakUp) peakUp = p.up;
  }
  const yMax = niceCeiling(Math.max(peakDown, peakUp));
  const plotH = CHART_H - CHART_PAD_TOP - CHART_PAD_BOTTOM;
  const n = points.length;
  const xFor = (i: number) => (n <= 1 ? CHART_W : (i / (n - 1)) * CHART_W);
  const yFor = (v: number) => {
    const clamped = Math.max(0, Math.min(yMax, v));
    return CHART_PAD_TOP + (1 - clamped / yMax) * plotH;
  };

  let downLine = "";
  let upLine = "";
  let downArea = "";
  if (n >= 2) {
    const dParts: string[] = [];
    const uParts: string[] = [];
    for (let i = 0; i < n; i++) {
      const x = xFor(i).toFixed(2);
      const dy = yFor(points[i].down).toFixed(2);
      const uy = yFor(points[i].up).toFixed(2);
      const cmd = i === 0 ? "M" : "L";
      dParts.push(`${cmd}${x},${dy}`);
      uParts.push(`${cmd}${x},${uy}`);
    }
    downLine = dParts.join(" ");
    upLine = uParts.join(" ");
    const baseY = (CHART_H - CHART_PAD_BOTTOM).toFixed(2);
    downArea = `${downLine} L${CHART_W},${baseY} L0,${baseY} Z`;
  }

  return { peakDown, peakUp, yMax, downLine, upLine, downArea };
}

export default function OverviewView({
  headerActionsContainer,
  outbounds = [],
  proxyGroups = [],
  onNavigate,
  onRestart,
  restartBusy = false,
}: OverviewViewProps) {
  const { t } = useI18n();
  const [data, setData] = useState<OverviewSnapshot | null>(null);
  const [live, setLive] = useState(true);
  const [trafficWindow, setTrafficWindow] = useState<TrafficWindow>("live");
  const [confirmRestart, setConfirmRestart] = useState(false);
  const [liveUptime, setLiveUptime] = useState(0);
  const uptimeAnchorRef = useRef<{ base: number; fetchedAtMs: number }>({
    base: 0,
    fetchedAtMs: 0,
  });
  const busyRef = useRef(false);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");

  const load = useCallback(async (silent = false) => {
    if (busyRef.current) return;
    busyRef.current = true;
    if (!silent) {
      setLoading(true);
      setErr("");
    }
    try {
      const snap = await api.getOverview();
      const base = snap.runtime.uptime_seconds > 0 ? snap.runtime.uptime_seconds : 0;
      uptimeAnchorRef.current = { base, fetchedAtMs: Date.now() };
      setData(snap);
      setLiveUptime(base);
      if (silent) {
        setErr("");
      }
    } catch (e) {
      if (!silent) {
        setErr(e instanceof ApiError ? e.message : t("overview.loadFailed"));
      }
    } finally {
      busyRef.current = false;
      if (!silent) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load]);

  useEffect(() => {
    if (!live) return;
    const poll = () => {
      if (document.visibilityState === "visible") {
        void load(true);
      }
    };
    const timer = window.setInterval(poll, 2000);
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void load(true);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [live, load]);

  const isRunning = Boolean(data?.runtime.mihomo_running);
  useEffect(() => {
    if (!isRunning) return;
    const syncUptime = () => {
      const { base, fetchedAtMs } = uptimeAnchorRef.current;
      const elapsed = Math.max(0, Math.floor((Date.now() - fetchedAtMs) / 1000));
      setLiveUptime(base + elapsed);
    };
    const timer = window.setInterval(syncUptime, 1000);
    return () => window.clearInterval(timer);
  }, [isRunning, data?.generated_at]);

  const rateHistory = data?.rate_history ?? [];
  const chart = useMemo(() => buildChartGeometry(rateHistory), [rateHistory]);

  const targetIconByName = useMemo(() => {
    const m = new Map<string, string>();
    m.set("DIRECT", "direct");
    m.set("REJECT", "reject");
    for (const g of proxyGroups) m.set(g.name, g.type);
    for (const ob of outbounds) m.set(ob.name, ob.type);
    return m;
  }, [outbounds, proxyGroups]);

  const dailyPoints = useMemo(() => {
    const all = data?.traffic_daily ?? [];
    if (trafficWindow === "7d") return all.slice(-7);
    if (trafficWindow === "30d") return all.slice(-30);
    return [];
  }, [data?.traffic_daily, trafficWindow]);

  const dailyStats = useMemo(() => {
    let totalUp = 0;
    let totalDown = 0;
    let maxTotal = 0;
    for (const p of dailyPoints) {
      totalUp += p.up_bytes;
      totalDown += p.down_bytes;
      const sum = p.up_bytes + p.down_bytes;
      if (sum > maxTotal) maxTotal = sum;
    }
    return { totalUp, totalDown, total: totalUp + totalDown, maxTotal };
  }, [dailyPoints]);

  if (loading && !data) {
    return (
      <div className="tray" role="status" aria-live="polite">
        <div className="tray-body pad">
          <p className="muted text-sm">{t("overview.loading")}</p>
        </div>
      </div>
    );
  }

  if (err && !data) {
    return (
      <div className="banner banner-danger" role="alert">
        <span className="banner-text">{err}</span>
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load(false)}>
          {t("overview.retry")}
        </button>
      </div>
    );
  }

  if (!data) return null;

  const hasError =
    !data.runtime.mihomo_running ||
    !data.runtime.doctor_ok ||
    data.runtime.issues.some((i) => i.severity === "error");
  const hasWarn = !hasError && data.runtime.issues.length > 0;
  const runtimeBadgeCls = hasError ? "badge-danger" : hasWarn ? "badge-warn" : "badge-ok";
  const versionLabel = data.runtime.version
    ? `v${data.runtime.version.replace(/^v+/i, "")}`
    : "—";
  const uptimeLabel = data.runtime.mihomo_running ? formatUptime(liveUptime) : "—";
  const memoryLabel =
    data.runtime.mihomo_running && data.runtime.memory_bytes > 0
      ? formatBytes(data.runtime.memory_bytes)
      : "—";
  const connsLabel = data.runtime.mihomo_running ? String(data.runtime.active_connections) : "—";

  const disabledInbounds = Math.max(0, data.counts.inbounds.total - data.counts.inbounds.enabled);
  const inboundParts: string[] = [];
  if (
    data.counts.inbounds.total > 0 &&
    disabledInbounds === 0 &&
    data.counts.inbounds.unbound === 0
  ) {
    inboundParts.push(t("overview.allActive"));
  } else {
    inboundParts.push(t("overview.activeCount", { n: data.counts.inbounds.enabled }));
    if (disabledInbounds > 0) {
      inboundParts.push(t("overview.disabled", { n: disabledInbounds }));
    }
    if (data.counts.inbounds.unbound > 0) {
      inboundParts.push(t("overview.unbound", { n: data.counts.inbounds.unbound }));
    }
  }
  const inboundSub = inboundParts.join(" · ");

  const builtinOutbounds = data.counts.outbounds.builtin ?? 0;
  const proxyOutbounds =
    data.counts.outbounds.proxy ?? Math.max(0, data.counts.outbounds.total - builtinOutbounds);
  const outboundSub = t("overview.outboundsBreakdown", {
    builtin: builtinOutbounds,
    proxy: proxyOutbounds,
  });

  const userParts = [t("overview.activeCount", { n: data.counts.users.active })];
  if (data.counts.users.disabled > 0) {
    userParts.push(t("overview.disabled", { n: data.counts.users.disabled }));
  }
  if (data.counts.users.expired > 0) {
    userParts.push(t("overview.expiredCount", { n: data.counts.users.expired }));
  }
  if (data.counts.users.over_quota > 0) {
    userParts.push(t("overview.overQuotaCount", { n: data.counts.users.over_quota }));
  }
  const userSub = userParts.join(" · ");

  const matchOutbound = data.counts.match_outbound || "DIRECT";
  const matchIcon = targetIconByName.get(matchOutbound);

  const topUsers = data.top_users ?? [];
  const topInbounds = data.top_inbounds ?? [];
  const maxUserTotal = topUsers.reduce((m, u) => Math.max(m, u.total_bytes), 0);
  const maxInboundTotal = topInbounds.reduce((m, i) => Math.max(m, i.total_bytes), 0);
  const recentActivity = data.recent_activity ?? [];
  const eventCount = data.events?.length ?? 0;
  const nowSec = data.generated_at || Math.floor(Date.now() / 1000);

  const liveButton = (
    <button
      type="button"
      className={`btn btn-secondary btn-sm overview-live-btn ${live ? "is-live" : ""}`}
      aria-pressed={live}
      onClick={() => {
        const next = !live;
        setLive(next);
        if (next) void load(true);
      }}
    >
      <span className="overview-live-dot" aria-hidden="true" />
      {live ? t("overview.live") : t("overview.paused")}
    </button>
  );

  return (
    <>
      {headerActionsContainer && createPortal(liveButton, headerActionsContainer)}
      <div className="overview-stack">
        {err && (
          <div className="banner banner-danger" role="alert">
            <span className="banner-text">{err}</span>
          </div>
        )}

        <section className="tray">
          <div className="tray-head overview-runtime-head">
            <div className="overview-banner-main">
              <span className="tray-title">{t("overview.mihomo")}</span>
              <span className={`badge ${runtimeBadgeCls}`}>
                {data.runtime.mihomo_running ? t("shell.running") : t("shell.stopped")}
              </span>
            </div>
            <div className="overview-runtime-actions">
              {confirmRestart ? (
                <>
                  <button
                    type="button"
                    className="btn btn-danger btn-xs"
                    disabled={restartBusy}
                    onClick={() => {
                      void onRestart().finally(() => {
                        setConfirmRestart(false);
                        void load(true);
                      });
                    }}
                  >
                    {restartBusy ? t("settings.restartingKernel") : t("common.confirm")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    disabled={restartBusy}
                    onClick={() => setConfirmRestart(false)}
                  >
                    {t("common.cancel")}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  disabled={restartBusy}
                  onClick={() => setConfirmRestart(true)}
                >
                  {restartBusy ? t("settings.restartingKernel") : t("settings.restartKernel")}
                </button>
              )}
            </div>
          </div>
          <div className="tray-body overview-metric-grid">
            <div className="overview-metric-cell">
              <span className="overview-metric-label">{t("overview.version")}</span>
              <span className="overview-metric-value is-version mono">{versionLabel}</span>
            </div>
            <div className="overview-metric-cell">
              <span className="overview-metric-label">{t("overview.uptime")}</span>
              <span className="overview-metric-value">{uptimeLabel}</span>
            </div>
            <div className="overview-metric-cell">
              <span className="overview-metric-label">{t("overview.memory")}</span>
              <span className="overview-metric-value">{memoryLabel}</span>
            </div>
            <div className="overview-metric-cell">
              <span className="overview-metric-label">{t("overview.connections")}</span>
              <span className="overview-metric-value">{connsLabel}</span>
            </div>
          </div>
        </section>

        <section className="tray overview-traffic-tray">
          <div className="tray-head overview-traffic-head">
            <span className="tray-title">{t("overview.traffic")}</span>
            <div className="seg-tabs" role="tablist" aria-label={t("overview.trafficWindowAria")}>
              {(["live", "7d", "30d"] as const).map((win) => (
                <button
                  key={win}
                  type="button"
                  role="tab"
                  aria-selected={trafficWindow === win}
                  className={`seg-tab ${trafficWindow === win ? "is-active" : ""}`}
                  onClick={() => setTrafficWindow(win)}
                >
                  {win === "live" ? t("overview.tabLive") : win === "7d" ? "7d" : "30d"}
                </button>
              ))}
            </div>
          </div>
          <div className="tray-body overview-traffic-body">
            {trafficWindow === "live" ? (
              <>
                <div className="overview-traffic-summary">
                  <div className="overview-legend">
                    <span className="overview-legend-item">
                      <i className="overview-swatch is-ul" aria-hidden="true" />
                      {t("overview.up")}{" "}
                      <strong>
                        {formatRate(data.runtime.mihomo_running ? data.runtime.upload_rate_bps : 0)}
                      </strong>
                    </span>
                    <span className="overview-legend-item">
                      <i className="overview-swatch is-dl" aria-hidden="true" />
                      {t("overview.down")}{" "}
                      <strong>
                        {formatRate(data.runtime.mihomo_running ? data.runtime.download_rate_bps : 0)}
                      </strong>
                    </span>
                  </div>
                  <span className="overview-window-meta">{t("overview.liveRateMeta")}</span>
                </div>
                {rateHistory.length < 2 ? (
                  <div className="overview-chart-empty">
                    {data.runtime.mihomo_running ? t("overview.collectingSamples") : t("overview.mihomoStopped")}
                  </div>
                ) : (
                  <div className={`overview-chart-wrap ${data.runtime.mihomo_running ? "" : "is-offline"}`}>
                    <svg
                      className="overview-chart-svg"
                      viewBox={`0 0 ${CHART_W} ${CHART_H}`}
                      preserveAspectRatio="none"
                      role="img"
                      aria-label={t("overview.chartLabel")}
                    >
                      <defs>
                        <linearGradient id="overview-dl-fill" x1="0" y1="0" x2="0" y2="1">
                          <stop
                            offset="0%"
                            stopColor="var(--overview-chart-dl)"
                            stopOpacity="var(--overview-chart-dl-alpha)"
                          />
                          <stop offset="100%" stopColor="var(--overview-chart-dl)" stopOpacity="0" />
                        </linearGradient>
                      </defs>
                      {[0.25, 0.5, 0.75].map((frac) => {
                        const y = (CHART_PAD_TOP + frac * (CHART_H - CHART_PAD_TOP - CHART_PAD_BOTTOM)).toFixed(2);
                        return (
                          <line
                            key={frac}
                            x1="0"
                            x2={CHART_W}
                            y1={y}
                            y2={y}
                            className="overview-chart-grid"
                            vectorEffect="non-scaling-stroke"
                          />
                        );
                      })}
                      <path d={chart.downArea} fill="url(#overview-dl-fill)" />
                      <path
                        d={chart.upLine}
                        fill="none"
                        className="overview-chart-ul"
                        strokeLinejoin="round"
                        vectorEffect="non-scaling-stroke"
                      />
                      <path
                        d={chart.downLine}
                        fill="none"
                        className="overview-chart-dl"
                        strokeLinejoin="round"
                        vectorEffect="non-scaling-stroke"
                      />
                    </svg>
                  </div>
                )}
              </>
            ) : (
              <>
                <div className="overview-traffic-summary">
                  <div className="overview-legend">
                    {dailyStats.total > 0 && (
                      <>
                        <span className="overview-legend-item">
                          <i className="overview-swatch is-ul" aria-hidden="true" />
                          {t("overview.up")} <strong>{formatBytes(dailyStats.totalUp)}</strong>
                        </span>
                        <span className="overview-legend-item">
                          <i className="overview-swatch is-dl" aria-hidden="true" />
                          {t("overview.down")} <strong>{formatBytes(dailyStats.totalDown)}</strong>
                        </span>
                      </>
                    )}
                  </div>
                  <span className="overview-window-meta">
                    {dailyStats.total > 0
                      ? t("overview.dailySummaryMeta", { total: formatBytes(dailyStats.total) })
                      : t("overview.utcDailyTotals")}
                  </span>
                </div>
                {dailyStats.total <= 0 ? (
                  <div className="overview-chart-empty">{t("overview.noTraffic")}</div>
                ) : (
                  <>
                    <div
                      className="overview-bar-chart"
                      role="img"
                      aria-label={t("overview.dailyChartLabel", { days: dailyPoints.length })}
                    >
                      {dailyPoints.map((pt) => {
                        const sum = pt.up_bytes + pt.down_bytes;
                        if (sum <= 0) {
                          return <div key={pt.date} className="overview-bar-col" />;
                        }
                        const totalPct = Math.max(4, (sum / dailyStats.maxTotal) * 100);
                        const ulPct = (pt.up_bytes / sum) * 100;
                        const dlPct = (pt.down_bytes / sum) * 100;
                        return (
                          <div
                            key={pt.date}
                            className="overview-bar-col"
                            title={`${pt.date}: ↑ ${formatBytes(pt.up_bytes)} / ↓ ${formatBytes(pt.down_bytes)}`}
                          >
                            <div className="overview-bar-stack" style={{ height: `${totalPct}%` }}>
                              {ulPct > 0 && (
                                <div className="overview-bar-ul" style={{ height: `${ulPct}%` }} />
                              )}
                              {dlPct > 0 && (
                                <div className="overview-bar-dl" style={{ height: `${dlPct}%` }} />
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                    <div className="overview-bar-labels">
                      {dailyPoints.map((pt, i) => {
                        const show =
                          dailyPoints.length <= 7 || i % 5 === 0 || i === dailyPoints.length - 1;
                        return <span key={pt.date}>{show ? pt.date.slice(5) : ""}</span>;
                      })}
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        </section>

        <section className="tray">
          <div className="tray-body overview-metric-grid">
            <button
              type="button"
              className="overview-metric-cell overview-metric-btn"
              onClick={() => onNavigate("inbounds")}
            >
              <span className="overview-metric-label">{t("nav.inbounds")}</span>
              <span className="overview-metric-value">{data.counts.inbounds.total}</span>
              <span className="overview-metric-sub">{inboundSub}</span>
            </button>

            <button
              type="button"
              className="overview-metric-cell overview-metric-btn"
              onClick={() => onNavigate("outbounds")}
            >
              <span className="overview-metric-label">{t("nav.outbounds")}</span>
              <span className="overview-metric-value">{data.counts.outbounds.total}</span>
              <span className="overview-metric-sub">{outboundSub}</span>
            </button>

            <button
              type="button"
              className="overview-metric-cell overview-metric-btn"
              onClick={() => onNavigate("users")}
            >
              <span className="overview-metric-label">{t("nav.users")}</span>
              <span className="overview-metric-value">{data.counts.users.total}</span>
              <span className="overview-metric-sub">{userSub}</span>
            </button>

            <button
              type="button"
              className="overview-metric-cell overview-metric-btn"
              onClick={() => onNavigate("rules")}
            >
              <span className="overview-metric-label">{t("overview.routing")}</span>
              <span className="overview-metric-value">
                <span>{data.counts.proxy_groups}</span>
                <span className="overview-kpi-unit">{t("overview.groupsUnit")}</span>
                <span>·</span>
                <span>{data.counts.rules}</span>
                <span className="overview-kpi-unit">{t("overview.rulesUnit")}</span>
              </span>
              <span className="overview-metric-sub">
                <span>MATCH</span>
                {matchIcon ? <ProtocolIcon protocol={matchIcon} size={13} /> : <span>→</span>}
                <span className="mono" style={{ color: "var(--text)" }}>
                  {matchOutbound}
                </span>
              </span>
            </button>
          </div>
        </section>

        <div className="overview-grid grid-equal">
          <section className="tray">
            <div className="tray-head">
              <span className="tray-title">{t("overview.topUsers")}</span>
              <span className="badge">{t("overview.rankTotal")}</span>
            </div>
            <div className="tray-body">
              {topUsers.length === 0 ? (
                <div className="overview-panel-empty">{t("overview.noTraffic")}</div>
              ) : (
                <div className="overview-rank-list">
                  {topUsers.map((u) => {
                    const hasQuota = Boolean(u.quota_bytes && u.quota_bytes > 0);
                    const ratio = hasQuota
                      ? u.total_bytes / (u.quota_bytes as number)
                      : maxUserTotal > 0
                        ? u.total_bytes / maxUserTotal
                        : 0;
                    const pct = Math.max(2, Math.min(100, Math.round(ratio * 100)));
                    const isWarn = hasQuota && ratio >= 0.85;
                    return (
                      <div key={u.id} className="rank-row">
                        <div className="rank-name">
                          <UserAvatar username={u.username} />
                          <span className="rank-name-text" title={u.username}>
                            {u.username}
                          </span>
                        </div>
                        <div className={`rank-meter ${isWarn ? "is-warn" : ""}`} aria-hidden="true">
                          <i style={{ width: `${pct}%` }} />
                        </div>
                        <div className="rank-bytes">
                          {formatBytes(u.total_bytes)}
                          {hasQuota && (
                            <span className="rank-meta"> / {formatBytes(u.quota_bytes as number)}</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>

          <section className="tray">
            <div className="tray-head">
              <span className="tray-title">{t("overview.topInbounds")}</span>
              <span className="badge">{t("overview.rankTotal")}</span>
            </div>
            <div className="tray-body">
              {topInbounds.length === 0 ? (
                <div className="overview-panel-empty">{t("overview.noTraffic")}</div>
              ) : (
                <div className="overview-rank-list">
                  {topInbounds.map((inb) => {
                    const pct =
                      maxInboundTotal > 0
                        ? Math.max(2, Math.min(100, Math.round((inb.total_bytes / maxInboundTotal) * 100)))
                        : 0;
                    return (
                      <div key={inb.id} className="rank-row">
                        <div className="rank-name">
                          <span className="avatar-sigil" aria-hidden="true">
                            <ProtocolIcon protocol={inb.protocol} size={14} />
                          </span>
                          <span className="rank-name-text" title={inb.name}>
                            {inb.name}
                          </span>
                        </div>
                        <div className="rank-meter is-dl" aria-hidden="true">
                          <i style={{ width: `${pct}%` }} />
                        </div>
                        <div className="rank-bytes">{formatBytes(inb.total_bytes)}</div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>
        </div>

        <div className="overview-grid grid-equal">
          <section className="tray overview-agent-tray">
            <div className="tray-head">
              <div className="overview-banner-main">
                <span className="tray-title">{t("overview.agentMcp")}</span>
                <span className={`badge ${data.agent.mcp_stdio_ready ? "badge-ok" : "badge-danger"}`}>
                  {data.agent.mcp_stdio_ready ? t("overview.localOnly") : t("overview.offline")}
                </span>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => onNavigate("settings")}
              >
                {t("overview.configure")}
              </button>
            </div>
            <div className="tray-body overview-agent-rows">
              <div className="overview-agent-row">
                <span className="muted text-xs">{t("overview.stdio")}</span>
                <code className="overview-code">m-ui mcp --stdio</code>
              </div>
              <div className="overview-agent-row">
                <span className="muted text-xs">{t("overview.http")}</span>
                <code className="overview-code">{data.agent.mcp_http_default}</code>
              </div>
              <div className="overview-agent-row">
                <span className="muted text-xs">{t("overview.tokens")}</span>
                <strong className="text-sm tabular">{data.agent.active_tokens}</strong>
              </div>
            </div>
          </section>

          <section className="tray overview-events-tray">
            <div className="tray-head">
              <span className="tray-title">{t("overview.events")}</span>
              {eventCount === 0 ? (
                <span className="badge badge-ok">{t("overview.healthy")}</span>
              ) : (
                <span
                  className={`badge ${
                    data.events.some((e) => e.level === "error")
                      ? "badge-danger"
                      : data.events.some((e) => e.level === "warn")
                        ? "badge-warn"
                        : ""
                  }`}
                >
                  {t(eventCount === 1 ? "overview.alertOne" : "overview.alertMany", { n: eventCount })}
                </span>
              )}
            </div>
            <div className="tray-body">
              {eventCount === 0 ? (
                <div className="overview-events-healthy">
                  <span className="overview-event-dot" aria-hidden="true" />
                  <span>{t("overview.allHealthy")}</span>
                </div>
              ) : (
                <ul className="overview-event-list">
                  {data.events.map((ev, idx) => {
                    const targetTab = eventActionTab(ev.action_view);
                    const toneCls =
                      ev.level === "error" ? "is-error" : ev.level === "warn" ? "is-warn" : "";
                    return (
                      <li key={`${ev.code}-${ev.target ?? idx}`}>
                        <div className={`overview-event-row ${toneCls}`}>
                          <span className="overview-event-text">{formatEventText(ev, t)}</span>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => onNavigate(targetTab)}
                          >
                            {t(eventActionLabelKey(targetTab))}
                          </button>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </section>
        </div>

        <section className="tray">
          <div className="tray-head">
            <span className="tray-title">{t("overview.recentActivity")}</span>
            <span className="badge">{t("overview.latest5")}</span>
          </div>
          <div className="tray-body">
            {recentActivity.length === 0 ? (
              <div className="overview-panel-empty">{t("overview.noActivity")}</div>
            ) : (
              <div>
                {recentActivity.map((item, idx) => (
                  <div key={`${item.created_at}-${idx}`} className="overview-act-row">
                    <span
                      className={`badge ${item.source === "mcp" ? "badge-brand" : ""}`}
                      style={{ justifyContent: "center" }}
                    >
                      {item.source}
                    </span>
                    <span className="overview-act-text">
                      {item.action}
                      {item.target && (
                        <>
                          {" "}
                          <strong className="mono">{item.target}</strong>
                        </>
                      )}
                    </span>
                    <span className="overview-act-time">
                      {formatRelativeTime(item.created_at, nowSec, t)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>
    </>
  );
}
