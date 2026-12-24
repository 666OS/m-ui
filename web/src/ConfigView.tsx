import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  api,
  ApiError,
  ConfigValidateResult,
  DNSCacheAlgorithm,
  DNSConfig,
  LogLevel,
  RenderedConfig,
  RuntimeConfig,
  SnifferConfig,
  SniffProtocolConfig,
  SystemConfig,
} from "./api";
import { useI18n } from "./i18n";
import { tokenizeYaml } from "./yaml";

interface ConfigViewProps {
  headerActionsContainer?: HTMLElement | null;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}

type SniffProtoKey = "HTTP" | "TLS" | "QUIC";
type ConfigSectionTab = "general" | "dns" | "sniffer";

const SECTION_TABS: ConfigSectionTab[] = ["general", "dns", "sniffer"];

interface RuntimeDraft {
  log_level: LogLevel;
  ipv6: boolean;
}

function defaultRuntimeConfig(): RuntimeConfig {
  return {
    tcp_concurrent: true,
    keep_alive_idle: 0,
    keep_alive_interval: 0,
    geo_auto_update: false,
    geo_update_interval: 0,
  };
}

function emptyConfig(): SystemConfig {
  return {
    runtime: defaultRuntimeConfig(),
    dns: {
      enable: true,
      ipv6: false,
      "cache-algorithm": "arc",
      "prefer-h3": false,
      "respect-rules": false,
      "default-nameserver": ["1.1.1.1", "8.8.8.8"],
      nameserver: ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"],
      "proxy-server-nameserver": [],
      "direct-nameserver": [],
      "nameserver-policy": {},
    },
    sniffer: {
      enable: true,
      "force-dns-mapping": false,
      "parse-pure-ip": true,
      "override-destination": false,
      sniff: {
        HTTP: { enabled: true, ports: ["80", "8080-8880"] },
        TLS: { enabled: true, ports: ["443", "8443"] },
        QUIC: { enabled: true, ports: ["443", "8443"] },
      },
      "force-domain": [],
      "skip-domain": [],
      "skip-src-address": [],
      "skip-dst-address": [],
    },
  };
}

interface PolicyRow {
  id: number;
  pattern: string;
  servers: string;
}

function normalizeRuntime(r?: Partial<RuntimeConfig>): RuntimeConfig {
  return {
    tcp_concurrent: r?.tcp_concurrent ?? true,
    keep_alive_idle: r?.keep_alive_idle ?? 0,
    keep_alive_interval: r?.keep_alive_interval ?? 0,
    geo_auto_update: r?.geo_auto_update ?? false,
    geo_update_interval: r?.geo_update_interval ?? 0,
  };
}

function serializeDraft(runtime: RuntimeDraft, cfg: SystemConfig, policyRows: PolicyRow[]): string {
  const normalizedPolicy = policyRows
    .map((r) => ({
      pattern: r.pattern.trim(),
      servers: r.servers
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0),
    }))
    .sort((a, b) => a.pattern.localeCompare(b.pattern));

  return JSON.stringify({
    runtime,
    sysRuntime: normalizeRuntime(cfg.runtime),
    dns: {
      ...cfg.dns,
      "nameserver-policy": normalizedPolicy,
    },
    sniffer: cfg.sniffer,
  });
}

function tabForField(field: string): ConfigSectionTab | null {
  if (field.startsWith("dns-")) return "dns";
  if (field.startsWith("sniff")) return "sniffer";
  return null;
}

function summarizeValidationError(output: string, fallback: string): string {
  const line = output
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0);
  if (!line) return fallback;
  return line.length > 180 ? `${line.slice(0, 177)}...` : line;
}

interface StringListEditorProps {
  id: string;
  label: string;
  placeholder: string;
  items: string[];
  invalid?: boolean;
  onChange: (next: string[]) => void;
}

function StringListEditor({ id, label, placeholder, items, invalid, onChange }: StringListEditorProps) {
  const { t } = useI18n();
  const [draft, setDraft] = useState("");

  const addItem = () => {
    const val = draft.trim();
    if (!val) return;
    if (items.includes(val)) {
      setDraft("");
      return;
    }
    onChange([...items, val]);
    setDraft("");
  };

  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="config-add-row">
        <input
          id={id}
          type="text"
          value={draft}
          placeholder={placeholder}
          aria-label={label}
          aria-invalid={invalid || undefined}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              addItem();
            }
          }}
        />
        <button type="button" className="btn btn-secondary btn-sm" onClick={addItem}>
          {t("config.add")}
        </button>
      </div>
      {items.length > 0 && (
        <div className="config-chip-list">
          {items.map((item, idx) => (
            <span key={`${item}-${idx}`} className="config-chip mono">
              <span className="config-chip-text">{item}</span>
              <button
                type="button"
                className="config-chip-rm"
                aria-label={t("config.removeItemAria", { item, label })}
                onClick={() => onChange(items.filter((_, i) => i !== idx))}
              >
                ×
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export default function ConfigView({ headerActionsContainer, onRefresh, onToast }: ConfigViewProps) {
  const { t } = useI18n();
  const [runtime, setRuntime] = useState<RuntimeDraft>({ log_level: "warning", ipv6: false });
  const [savedRuntime, setSavedRuntime] = useState<RuntimeDraft>({ log_level: "warning", ipv6: false });
  const [cfg, setCfg] = useState<SystemConfig>(emptyConfig);
  const [policyRows, setPolicyRows] = useState<PolicyRow[]>([]);
  const [savedSnapshot, setSavedSnapshot] = useState<string>("");
  const [activeConfig, setActiveConfig] = useState<RenderedConfig | null>(null);
  const [activeConfigErr, setActiveConfigErr] = useState("");
  const [activeLoading, setActiveLoading] = useState(false);
  const [validation, setValidation] = useState<ConfigValidateResult | null>(null);
  const [validating, setValidating] = useState(false);
  const [sectionTab, setSectionTab] = useState<ConfigSectionTab>("general");
  const [reloadBusy, setReloadBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const nextRowId = useRef(1);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState("");
  const [errHint, setErrHint] = useState("");
  const [errField, setErrField] = useState("");
  const alertRef = useRef<HTMLDivElement>(null);
  const validateBannerRef = useRef<HTMLDivElement>(null);

  const clearValidation = useCallback(() => {
    setValidation((cur) => (cur ? null : cur));
  }, []);

  const toPolicyRows = (policy: Record<string, string[]>): PolicyRow[] => {
    const keys = Object.keys(policy || {}).sort();
    return keys.map((k) => ({
      id: nextRowId.current++,
      pattern: k,
      servers: (policy[k] || []).join(", "),
    }));
  };

  const loadActiveConfig = useCallback(async () => {
    setActiveLoading(true);
    setActiveConfigErr("");
    try {
      const rendered = await api.getRenderedConfig();
      setActiveConfig(rendered);
    } catch (e) {
      setActiveConfig(null);
      setActiveConfigErr(e instanceof ApiError ? e.message : t("config.activeUnavailable"));
    } finally {
      setActiveLoading(false);
    }
  }, [t]);

  const load = useCallback(async () => {
    setLoading(true);
    setErr("");
    setErrHint("");
    setErrField("");
    setValidation(null);
    try {
      const [settings, data] = await Promise.all([api.getSettings(), api.getSystemConfig()]);
      const nextRuntime: RuntimeDraft = {
        log_level: settings.log_level || "warning",
        ipv6: settings.ipv6 ?? false,
      };
      const normalizedData: SystemConfig = {
        ...data,
        runtime: normalizeRuntime(data.runtime),
      };
      const rows = toPolicyRows(normalizedData.dns["nameserver-policy"] || {});
      setRuntime(nextRuntime);
      setSavedRuntime(nextRuntime);
      setCfg(normalizedData);
      setPolicyRows(rows);
      setSavedSnapshot(serializeDraft(nextRuntime, normalizedData, rows));
      void loadActiveConfig();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : t("config.loadErr"));
      setErrHint(e instanceof ApiError ? e.hint : "");
      requestAnimationFrame(() => alertRef.current?.focus());
    } finally {
      setLoading(false);
    }
  }, [loadActiveConfig, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const currentSnapshot = useMemo(
    () => serializeDraft(runtime, cfg, policyRows),
    [runtime, cfg, policyRows]
  );
  const isDirty = savedSnapshot !== "" && currentSnapshot !== savedSnapshot;

  const showError = (msg: string, hint = "", field = "") => {
    setErr(msg);
    setErrHint(hint);
    setErrField(field);
    const targetTab = tabForField(field);
    if (targetTab) setSectionTab(targetTab);
    requestAnimationFrame(() => alertRef.current?.focus());
  };

  const updateRuntime = (patch: Partial<RuntimeDraft>) => {
    clearValidation();
    setRuntime((cur) => ({ ...cur, ...patch }));
  };

  const updateSystemRuntime = (patch: Partial<RuntimeConfig>) => {
    clearValidation();
    setCfg((cur) => ({
      ...cur,
      runtime: {
        ...normalizeRuntime(cur.runtime),
        ...patch,
      },
    }));
  };

  const updateDNS = <K extends keyof DNSConfig>(key: K, value: DNSConfig[K]) => {
    clearValidation();
    setCfg((cur) => ({ ...cur, dns: { ...cur.dns, [key]: value } }));
  };

  const updateSniffer = <K extends keyof SnifferConfig>(key: K, value: SnifferConfig[K]) => {
    clearValidation();
    setCfg((cur) => ({ ...cur, sniffer: { ...cur.sniffer, [key]: value } }));
  };

  const updateSniffProto = (proto: SniffProtoKey, patch: Partial<SniffProtocolConfig>) => {
    clearValidation();
    setCfg((cur) => ({
      ...cur,
      sniffer: {
        ...cur.sniffer,
        sniff: {
          ...cur.sniffer.sniff,
          [proto]: {
            ...cur.sniffer.sniff[proto],
            ...patch,
          },
        },
      },
    }));
  };

  const mapConfigErrorField = (msg: string): string => {
    if (msg.includes("proxy-server-nameserver")) return "dns-proxy-server-nameserver";
    if (msg.includes("default-nameserver")) return "dns-default-nameserver";
    if (msg.includes("direct-nameserver")) return "dns-direct-nameserver";
    if (msg.includes("nameserver-policy")) return "dns-policy";
    if (msg.includes("nameserver")) return "dns-nameserver";
    if (msg.includes("skip-src-address")) return "sniffer-skip-src";
    if (msg.includes("skip-dst-address")) return "sniffer-skip-dst";
    if (msg.includes("force-domain")) return "sniffer-force-domain";
    if (msg.includes("skip-domain")) return "sniffer-skip-domain";
    if (msg.includes("sniff.HTTP.ports") || msg.includes("sniffer HTTP")) return "sniff-HTTP-ports";
    if (msg.includes("sniff.TLS.ports") || msg.includes("sniffer TLS")) return "sniff-TLS-ports";
    if (msg.includes("sniff.QUIC.ports") || msg.includes("sniffer QUIC")) return "sniff-QUIC-ports";
    return "";
  };

  const buildPolicyMap = (): Record<string, string[]> | null => {
    const policyMap: Record<string, string[]> = {};
    for (const row of policyRows) {
      const key = row.pattern.trim();
      const vals = row.servers
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      if (!key && vals.length === 0) continue;
      if (!key) {
        showError(t("config.errPolicyEmptyPattern"), "", "dns-policy");
        return null;
      }
      if (vals.length === 0) {
        showError(t("config.errPolicyEmptyServers", { key }), "", "dns-policy");
        return null;
      }
      policyMap[key] = vals;
    }
    return policyMap;
  };

  const handleValidate = async () => {
    setErr("");
    setErrHint("");
    setErrField("");
    setValidation(null);

    const policyMap = buildPolicyMap();
    if (policyMap === null) return;

    setValidating(true);
    try {
      const res = await api.validateSystemConfig({
        log_level: runtime.log_level,
        ipv6: runtime.ipv6,
        runtime: normalizeRuntime(cfg.runtime),
        dns: {
          ...cfg.dns,
          "nameserver-policy": policyMap,
        },
        sniffer: cfg.sniffer,
      });
      setValidation(res);
      if (res.valid) {
        onToast(t("config.validationValid"));
      } else {
        const field = mapConfigErrorField(res.output);
        setErrField(field);
        const targetTab = tabForField(field);
        if (targetTab) setSectionTab(targetTab);
        requestAnimationFrame(() => validateBannerRef.current?.focus());
      }
    } catch (error) {
      setValidation({
        valid: false,
        sha256: "",
        output: error instanceof ApiError ? error.message : t("config.validateErr"),
        hint: error instanceof ApiError ? error.hint : "",
      });
      requestAnimationFrame(() => validateBannerRef.current?.focus());
    } finally {
      setValidating(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setErrHint("");
    setErrField("");
    setValidation(null);

    if (cfg.dns.enable && cfg.dns.nameserver.length === 0) {
      showError(
        t("config.errDnsNameserverEmpty"),
        t("config.errDnsNameserverEmptyHint"),
        "dns-nameserver"
      );
      return;
    }
    if (cfg.dns["respect-rules"] && cfg.dns["proxy-server-nameserver"].length === 0) {
      showError(
        t("config.errProxyNameserverReq"),
        t("config.errProxyNameserverReqHint"),
        "dns-proxy-server-nameserver"
      );
      return;
    }
    if (
      cfg.sniffer.enable &&
      !cfg.sniffer.sniff.HTTP.enabled &&
      !cfg.sniffer.sniff.TLS.enabled &&
      !cfg.sniffer.sniff.QUIC.enabled
    ) {
      showError(
        t("config.errSnifferProtoReq"),
        t("config.errSnifferProtoReqHint"),
        "sniffer-protocols"
      );
      return;
    }

    const policyMap = buildPolicyMap();
    if (policyMap === null) return;

    const payload: SystemConfig = {
      runtime: normalizeRuntime(cfg.runtime),
      dns: {
        ...cfg.dns,
        "nameserver-policy": policyMap,
      },
      sniffer: cfg.sniffer,
    };

    const runtimeChanged =
      runtime.log_level !== savedRuntime.log_level || runtime.ipv6 !== savedRuntime.ipv6;

    setSaving(true);
    let runtimeUpdated = false;
    try {
      let nextRuntime = savedRuntime;
      if (runtimeChanged) {
        const updatedSettings = await api.setSettings({
          log_level: runtime.log_level,
          ipv6: runtime.ipv6,
        });
        nextRuntime = {
          log_level: updatedSettings.log_level || runtime.log_level,
          ipv6: updatedSettings.ipv6 ?? runtime.ipv6,
        };
        setRuntime(nextRuntime);
        setSavedRuntime(nextRuntime);
        runtimeUpdated = true;
      }

      const saved = await api.setSystemConfig(payload);
      const normalizedSaved: SystemConfig = {
        ...saved,
        runtime: normalizeRuntime(saved.runtime),
      };
      const savedRows = toPolicyRows(normalizedSaved.dns["nameserver-policy"] || {});
      setCfg(normalizedSaved);
      setPolicyRows(savedRows);
      setSavedSnapshot(serializeDraft(nextRuntime, normalizedSaved, savedRows));
      await Promise.all([onRefresh(), loadActiveConfig()]);
      onToast(t("config.savedToast"));
    } catch (error) {
      if (error instanceof ApiError) {
        const field = mapConfigErrorField(error.message);
        const prefix = runtimeUpdated ? t("config.errPartialPrefix") : "";
        showError(`${prefix}${error.message}`, error.hint, field);
      } else {
        const prefix = runtimeUpdated ? t("config.errPartialSave") : t("config.saveErr");
        showError(prefix);
      }
    } finally {
      setSaving(false);
    }
  };

  const yamlLines = useMemo(
    () => (activeConfig?.yaml ? tokenizeYaml(activeConfig.yaml) : []),
    [activeConfig?.yaml]
  );
  const yamlGutterCh = `${Math.max(3, String(yamlLines.length).length)}ch`;

  const handleCopyYAML = async () => {
    if (!activeConfig?.yaml) return;
    try {
      await navigator.clipboard.writeText(activeConfig.yaml);
      setCopied(true);
      onToast(t("config.yamlCopiedToast"));
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      showError(t("config.yamlCopyErr"));
    }
  };

  const handleReloadConfig = async () => {
    setReloadBusy(true);
    try {
      await api.apply();
      await onRefresh();
      await loadActiveConfig();
      onToast(t("config.reloadOk"));
    } catch (e) {
      onToast(e instanceof ApiError ? e.message : t("config.reloadErr"));
    } finally {
      setReloadBusy(false);
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const delta = e.key === "ArrowRight" ? 1 : -1;
    const nextIdx = (idx + delta + SECTION_TABS.length) % SECTION_TABS.length;
    setSectionTab(SECTION_TABS[nextIdx]);
  };

  const actionButtons = (
    <div className="page-head-actions">
      <button
        type="button"
        className="btn btn-secondary"
        disabled={loading || saving || validating || !isDirty}
        onClick={() => void load()}
      >
        {t("config.reset")}
      </button>
      <button
        type="button"
        className="btn btn-secondary"
        disabled={loading || saving || validating}
        onClick={() => void handleValidate()}
      >
        {validating ? t("config.validating") : t("config.validate")}
      </button>
      <button
        type="submit"
        form="config-form"
        className="btn btn-primary"
        disabled={loading || saving || validating || !isDirty}
      >
        {saving ? t("config.applying") : t("config.saveApply")}
      </button>
    </div>
  );

  if (loading) {
    return (
      <>
        {headerActionsContainer && createPortal(actionButtons, headerActionsContainer)}
        <div className="tray">
          <div className="tray-body pad muted text-sm">{t("config.loading")}</div>
        </div>
      </>
    );
  }

  return (
    <>
      {headerActionsContainer && createPortal(actionButtons, headerActionsContainer)}
      <form id="config-form" className="stack" onSubmit={handleSave} aria-busy={saving}>
        {!headerActionsContainer && actionButtons}

        {err && (
          <div ref={alertRef} className="banner banner-danger" role="alert" tabIndex={-1}>
            <span className="banner-text">
              {err}
              {errHint ? ` (${errHint})` : ""}
            </span>
          </div>
        )}

        {validation && !validation.valid && (
          <div
            ref={validateBannerRef}
            tabIndex={-1}
            className="banner banner-danger config-validate-banner"
            role="alert"
            aria-live="assertive"
          >
            <div className="config-validate-head">
              <span className="banner-text" style={{ fontWeight: 600 }}>
                {summarizeValidationError(validation.output, t("config.validationFailed"))}
              </span>
              {validation.sha256 && (
                <span className="badge mono" title={`SHA-256: ${validation.sha256}`}>
                  {validation.sha256.slice(0, 8)}
                </span>
              )}
            </div>
            {validation.hint && <span className="banner-hint">{validation.hint}</span>}
            {validation.output && (
              <details className="config-validate-details">
                <summary>{t("config.rawOutput")}</summary>
                <pre className="config-validate-pre mono">{validation.output}</pre>
              </details>
            )}
          </div>
        )}

        {validation && validation.valid && validation.output && (
          <details className="config-pass-details">
            <summary>{t("config.details")}</summary>
            <pre className="config-validate-pre mono">{validation.output}</pre>
          </details>
        )}

        <div className="config-layout">
          <div className="config-form-col">
            <div className="seg-tabs is-block" role="tablist" aria-label={t("config.sectionTabsAria")}>
              {SECTION_TABS.map((tabKey, idx) => {
                const label =
                  tabKey === "general"
                    ? t("config.general")
                    : tabKey === "dns"
                      ? "DNS"
                      : t("config.sniffer");
                const selected = sectionTab === tabKey;
                return (
                  <button
                    key={tabKey}
                    id={`config-tab-${tabKey}`}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    aria-controls={`config-panel-${tabKey}`}
                    tabIndex={selected ? 0 : -1}
                    className={`seg-tab ${selected ? "is-active" : ""}`}
                    onClick={() => setSectionTab(tabKey)}
                    onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  >
                    {label}
                  </button>
                );
              })}
            </div>

            {sectionTab === "general" && (() => {
              const sysRuntime = normalizeRuntime(cfg.runtime);
              return (
              <section
                id="config-panel-general"
                role="tabpanel"
                aria-labelledby="config-tab-general"
                className="tray"
              >
                <div className="tray-body">
                  <div className="config-group">
                    <div className="field">
                      <label htmlFor="config-log-level">{t("config.logLevel")}</label>
                      <select
                        id="config-log-level"
                        aria-label={t("config.logLevelAria")}
                        value={runtime.log_level}
                        onChange={(e) => updateRuntime({ log_level: e.target.value as LogLevel })}
                      >
                        <option value="silent">silent</option>
                        <option value="error">error</option>
                        <option value="warning">warning</option>
                        <option value="info">info</option>
                        <option value="debug">debug</option>
                      </select>
                    </div>
                  </div>

                  <div className="config-group">
                    <span className="config-group-label">{t("config.keepAlive")}</span>
                    <div className="grid-2">
                      <div className="field">
                        <label htmlFor="config-keep-alive-idle" className="text-xs muted">
                          {t("config.keepAliveIdle")}
                        </label>
                        <input
                          id="config-keep-alive-idle"
                          type="number"
                          min={0}
                          max={3600}
                          step={1}
                          placeholder={t("config.defaultPlaceholder")}
                          value={sysRuntime.keep_alive_idle > 0 ? String(sysRuntime.keep_alive_idle) : ""}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            updateSystemRuntime({
                              keep_alive_idle: raw === "" ? 0 : Math.max(0, Math.trunc(Number(raw) || 0)),
                            });
                          }}
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="config-keep-alive-interval" className="text-xs muted">
                          {t("config.keepAliveInterval")}
                        </label>
                        <input
                          id="config-keep-alive-interval"
                          type="number"
                          min={0}
                          max={3600}
                          step={1}
                          placeholder={t("config.defaultPlaceholder")}
                          value={sysRuntime.keep_alive_interval > 0 ? String(sysRuntime.keep_alive_interval) : ""}
                          onChange={(e) => {
                            const raw = e.target.value.trim();
                            updateSystemRuntime({
                              keep_alive_interval: raw === "" ? 0 : Math.max(0, Math.trunc(Number(raw) || 0)),
                            });
                          }}
                        />
                      </div>
                    </div>
                  </div>

                  <div className="config-group">
                    <div className="config-toggles-stack">
                      <label className="check" htmlFor="config-global-ipv6">
                        <input
                          id="config-global-ipv6"
                          type="checkbox"
                          aria-label={t("config.enableIpv6GlobalAria")}
                          checked={runtime.ipv6}
                          onChange={(e) => updateRuntime({ ipv6: e.target.checked })}
                        />
                        <span>{t("config.enableIpv6Global")}</span>
                      </label>
                      <label className="check" htmlFor="config-tcp-concurrent">
                        <input
                          id="config-tcp-concurrent"
                          type="checkbox"
                          aria-label={t("config.tcpConcurrentAria")}
                          checked={sysRuntime.tcp_concurrent}
                          onChange={(e) => updateSystemRuntime({ tcp_concurrent: e.target.checked })}
                        />
                        <span>{t("config.tcpConcurrent")}</span>
                      </label>
                      <label className="check" htmlFor="config-geo-auto-update">
                        <input
                          id="config-geo-auto-update"
                          type="checkbox"
                          aria-label={t("config.geoAutoUpdateAria")}
                          checked={sysRuntime.geo_auto_update}
                          onChange={(e) => {
                            const enabled = e.target.checked;
                            updateSystemRuntime({
                              geo_auto_update: enabled,
                              geo_update_interval:
                                enabled && sysRuntime.geo_update_interval <= 0 ? 24 : sysRuntime.geo_update_interval,
                            });
                          }}
                        />
                        <span>{t("config.geoAutoUpdate")}</span>
                      </label>
                      {sysRuntime.geo_auto_update && (
                        <div className="field config-geo-interval">
                          <label htmlFor="config-geo-update-interval" className="text-xs muted">
                            {t("config.geoUpdateInterval")}
                          </label>
                          <input
                            id="config-geo-update-interval"
                            type="number"
                            min={1}
                            max={720}
                            step={1}
                            value={sysRuntime.geo_update_interval > 0 ? String(sysRuntime.geo_update_interval) : "24"}
                            onChange={(e) => {
                              const raw = e.target.value.trim();
                              updateSystemRuntime({
                                geo_update_interval: raw === "" ? 0 : Math.max(0, Math.trunc(Number(raw) || 0)),
                              });
                            }}
                          />
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </section>
              );
            })()}

            {sectionTab === "dns" && (
              <section
                id="config-panel-dns"
                role="tabpanel"
                aria-labelledby="config-tab-dns"
                className="tray"
              >
                <div className="tray-head">
                  <span>DNS</span>
                  <label className="check config-toggle" htmlFor="dns-enable">
                    <input
                      id="dns-enable"
                      type="checkbox"
                      aria-label={t("config.enableDnsAria")}
                      checked={cfg.dns.enable}
                      onChange={(e) => {
                        const enable = e.target.checked;
                        clearValidation();
                        setCfg((cur) => ({
                          ...cur,
                          dns: {
                            ...cur.dns,
                            enable,
                            "default-nameserver":
                              enable && cur.dns["default-nameserver"].length === 0
                                ? ["1.1.1.1", "8.8.8.8"]
                                : cur.dns["default-nameserver"],
                            nameserver:
                              enable && cur.dns.nameserver.length === 0
                                ? ["https://dns.google/dns-query", "https://cloudflare-dns.com/dns-query"]
                                : cur.dns.nameserver,
                          },
                        }));
                      }}
                    />
                    <span className="text-xs muted">{cfg.dns.enable ? t("config.on") : t("config.off")}</span>
                  </label>
                </div>
                {cfg.dns.enable && (
                  <div className="tray-body">
                    <div className="config-group">
                      <div className="field">
                        <label htmlFor="dns-cache-algorithm">{t("config.cacheAlgorithm")}</label>
                        <select
                          id="dns-cache-algorithm"
                          aria-label={t("config.cacheAlgorithmAria")}
                          value={cfg.dns["cache-algorithm"]}
                          onChange={(e) => updateDNS("cache-algorithm", e.target.value as DNSCacheAlgorithm)}
                        >
                          <option value="arc">arc</option>
                          <option value="lru">lru</option>
                        </select>
                      </div>
                      <div className="config-toggles-stack">
                        <label className="check" htmlFor="dns-ipv6">
                          <input
                            id="dns-ipv6"
                            type="checkbox"
                            aria-label={t("config.enableDnsIpv6Aria")}
                            checked={cfg.dns.ipv6}
                            onChange={(e) => updateDNS("ipv6", e.target.checked)}
                          />
                          <span>{t("config.ipv6Aaaa")}</span>
                        </label>
                        <label className="check" htmlFor="dns-prefer-h3">
                          <input
                            id="dns-prefer-h3"
                            type="checkbox"
                            aria-label={t("config.preferH3Aria")}
                            checked={cfg.dns["prefer-h3"]}
                            onChange={(e) => updateDNS("prefer-h3", e.target.checked)}
                          />
                          <span>{t("config.preferH3")}</span>
                        </label>
                        <label className="check" htmlFor="dns-respect-rules">
                          <input
                            id="dns-respect-rules"
                            type="checkbox"
                            aria-label={t("config.respectRulesAria")}
                            checked={cfg.dns["respect-rules"]}
                            onChange={(e) => updateDNS("respect-rules", e.target.checked)}
                          />
                          <span>{t("config.respectRules")}</span>
                        </label>
                      </div>

                      {cfg.dns["respect-rules"] && cfg.dns["prefer-h3"] && (
                        <div className="banner banner-warn" role="status">
                          <span className="banner-text">{t("config.respectRulesPreferH3Warn")}</span>
                        </div>
                      )}
                    </div>

                    <div className="config-group">
                      <StringListEditor
                        id="dns-default-nameserver"
                        label={t("config.defaultNameserver")}
                        placeholder="1.1.1.1"
                        items={cfg.dns["default-nameserver"]}
                        invalid={errField === "dns-default-nameserver"}
                        onChange={(next) => updateDNS("default-nameserver", next)}
                      />

                      <StringListEditor
                        id="dns-nameserver"
                        label={t("config.nameserver")}
                        placeholder="https://dns.google/dns-query"
                        items={cfg.dns.nameserver}
                        invalid={errField === "dns-nameserver"}
                        onChange={(next) => updateDNS("nameserver", next)}
                      />
                    </div>

                    <div className="config-group">
                      <StringListEditor
                        id="dns-proxy-server-nameserver"
                        label={t("config.proxyServerNameserver")}
                        placeholder="1.1.1.1"
                        items={cfg.dns["proxy-server-nameserver"]}
                        invalid={errField === "dns-proxy-server-nameserver"}
                        onChange={(next) => updateDNS("proxy-server-nameserver", next)}
                      />

                      <StringListEditor
                        id="dns-direct-nameserver"
                        label={t("config.directNameserver")}
                        placeholder="system"
                        items={cfg.dns["direct-nameserver"]}
                        invalid={errField === "dns-direct-nameserver"}
                        onChange={(next) => updateDNS("direct-nameserver", next)}
                      />
                    </div>

                    <div className="config-group">
                      <div className="field">
                        <div className="config-subhead">
                          <label>{t("config.nameserverPolicy")}</label>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => {
                              clearValidation();
                              setPolicyRows((cur) => [...cur, { id: nextRowId.current++, pattern: "", servers: "" }]);
                            }}
                          >
                            {t("config.addPolicy")}
                          </button>
                        </div>
                        {policyRows.length > 0 && (
                          <div className="stack" style={{ gap: 8 }}>
                            {policyRows.map((row) => (
                              <div key={row.id} className="config-policy-row">
                                <input
                                  type="text"
                                  aria-label={t("config.policyPatternAria")}
                                  aria-invalid={errField === "dns-policy" || undefined}
                                  placeholder="+.cn"
                                  value={row.pattern}
                                  onChange={(e) => {
                                    clearValidation();
                                    setPolicyRows((cur) =>
                                      cur.map((r) => (r.id === row.id ? { ...r, pattern: e.target.value } : r))
                                    );
                                  }}
                                />
                                <input
                                  type="text"
                                  aria-label={t("config.policyUpstreamsAria", {
                                    pattern: row.pattern || t("config.domainFallback"),
                                  })}
                                  aria-invalid={errField === "dns-policy" || undefined}
                                  placeholder="1.1.1.1, https://dns.google/dns-query"
                                  value={row.servers}
                                  onChange={(e) => {
                                    clearValidation();
                                    setPolicyRows((cur) =>
                                      cur.map((r) => (r.id === row.id ? { ...r, servers: e.target.value } : r))
                                    );
                                  }}
                                />
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-xs"
                                  aria-label={t("config.removePolicyAria", { pattern: row.pattern || row.id })}
                                  onClick={() => {
                                    clearValidation();
                                    setPolicyRows((cur) => cur.filter((r) => r.id !== row.id));
                                  }}
                                >
                                  {t("config.remove")}
                                </button>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </section>
            )}

            {sectionTab === "sniffer" && (
              <section
                id="config-panel-sniffer"
                role="tabpanel"
                aria-labelledby="config-tab-sniffer"
                className="tray"
              >
                <div className="tray-head">
                  <span>{t("config.sniffer")}</span>
                  <label className="check config-toggle" htmlFor="sniffer-enable">
                    <input
                      id="sniffer-enable"
                      type="checkbox"
                      aria-label={t("config.enableSnifferAria")}
                      checked={cfg.sniffer.enable}
                      onChange={(e) => updateSniffer("enable", e.target.checked)}
                    />
                    <span className="text-xs muted">{cfg.sniffer.enable ? t("config.on") : t("config.off")}</span>
                  </label>
                </div>
                {cfg.sniffer.enable && (
                  <div className="tray-body pad stack">
                    <div className="config-toggles-stack">
                      <label className="check" htmlFor="sniffer-force-dns-mapping">
                        <input
                          id="sniffer-force-dns-mapping"
                          type="checkbox"
                          aria-label={t("config.forceDnsMappingAria")}
                          checked={cfg.sniffer["force-dns-mapping"]}
                          onChange={(e) => updateSniffer("force-dns-mapping", e.target.checked)}
                        />
                        <span>{t("config.forceDnsMapping")}</span>
                      </label>
                      <label className="check" htmlFor="sniffer-parse-pure-ip">
                        <input
                          id="sniffer-parse-pure-ip"
                          type="checkbox"
                          aria-label={t("config.parsePureIpAria")}
                          checked={cfg.sniffer["parse-pure-ip"]}
                          onChange={(e) => updateSniffer("parse-pure-ip", e.target.checked)}
                        />
                        <span>{t("config.parsePureIp")}</span>
                      </label>
                      <label className="check" htmlFor="sniffer-override-destination">
                        <input
                          id="sniffer-override-destination"
                          type="checkbox"
                          aria-label={t("config.overrideDestGlobalAria")}
                          checked={cfg.sniffer["override-destination"]}
                          onChange={(e) => updateSniffer("override-destination", e.target.checked)}
                        />
                        <span>{t("config.overrideDest")}</span>
                      </label>
                    </div>

                    <div className="config-proto-list">
                      {(["HTTP", "TLS", "QUIC"] as SniffProtoKey[]).map((proto) => {
                        const pCfg = cfg.sniffer.sniff[proto];
                        const overrideVal =
                          pCfg["override-destination"] === undefined
                            ? "inherit"
                            : pCfg["override-destination"]
                              ? "true"
                              : "false";
                        return (
                          <div key={proto} className="config-proto-row">
                            <div className="config-proto-head">
                              <label className="check" htmlFor={`sniff-${proto}-enabled`}>
                                <input
                                  id={`sniff-${proto}-enabled`}
                                  type="checkbox"
                                  aria-label={t("config.enableProtoSniffAria", { proto })}
                                  aria-invalid={errField === "sniffer-protocols" || undefined}
                                  checked={pCfg.enabled}
                                  onChange={(e) => updateSniffProto(proto, { enabled: e.target.checked })}
                                />
                                <span style={{ fontWeight: 600 }}>{proto}</span>
                              </label>
                              {pCfg.enabled && (
                                <div className="config-override-field">
                                  <label htmlFor={`sniff-${proto}-override`} className="text-xs muted">
                                    {t("config.override")}
                                  </label>
                                  <select
                                    id={`sniff-${proto}-override`}
                                    aria-label={t("config.protoOverrideAria", { proto })}
                                    value={overrideVal}
                                    onChange={(e) => {
                                      const v = e.target.value;
                                      updateSniffProto(proto, {
                                        "override-destination": v === "inherit" ? undefined : v === "true",
                                      });
                                    }}
                                  >
                                    <option value="inherit">{t("config.inherit")}</option>
                                    <option value="true">{t("config.true")}</option>
                                    <option value="false">{t("config.false")}</option>
                                  </select>
                                </div>
                              )}
                            </div>
                            {pCfg.enabled && (
                              <StringListEditor
                                id={`sniff-${proto}-ports`}
                                label={t("config.protoPorts")}
                                placeholder={proto === "HTTP" ? "8080-8880" : "443"}
                                items={pCfg.ports}
                                invalid={errField === `sniff-${proto}-ports`}
                                onChange={(ports) => updateSniffProto(proto, { ports })}
                              />
                            )}
                          </div>
                        );
                      })}
                    </div>

                    <StringListEditor
                      id="sniffer-force-domain"
                      label={t("config.forceDomain")}
                      placeholder="+.v2ex.com"
                      items={cfg.sniffer["force-domain"]}
                      invalid={errField === "sniffer-force-domain"}
                      onChange={(next) => updateSniffer("force-domain", next)}
                    />
                    <StringListEditor
                      id="sniffer-skip-domain"
                      label={t("config.skipDomain")}
                      placeholder="+.apple.com"
                      items={cfg.sniffer["skip-domain"]}
                      invalid={errField === "sniffer-skip-domain"}
                      onChange={(next) => updateSniffer("skip-domain", next)}
                    />
                    <StringListEditor
                      id="sniffer-skip-src"
                      label={t("config.skipSrcCidr")}
                      placeholder="10.0.0.0/8"
                      items={cfg.sniffer["skip-src-address"]}
                      invalid={errField === "sniffer-skip-src"}
                      onChange={(next) => updateSniffer("skip-src-address", next)}
                    />
                    <StringListEditor
                      id="sniffer-skip-dst"
                      label={t("config.skipDstCidr")}
                      placeholder="192.168.0.0/16"
                      items={cfg.sniffer["skip-dst-address"]}
                      invalid={errField === "sniffer-skip-dst"}
                      onChange={(next) => updateSniffer("skip-dst-address", next)}
                    />
                  </div>
                )}
              </section>
            )}
          </div>

          <aside className="tray config-preview-tray" aria-label={t("config.activeConfig")}>
            <div className="tray-head">
              <div className="row" style={{ gap: 8 }}>
                <span>{t("config.activeConfig")}</span>
                {activeConfig?.sha256 && (
                  <span className="badge mono" title={`SHA-256: ${activeConfig.sha256}`}>
                    {activeConfig.sha256.slice(0, 8)}
                  </span>
                )}
              </div>
              <div className="row" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  disabled={reloadBusy}
                  onClick={() => void handleReloadConfig()}
                >
                  {reloadBusy ? t("config.reloadingConfig") : t("config.reloadConfig")}
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  aria-label={t("config.copyActiveYamlAria")}
                  disabled={!activeConfig?.yaml}
                  onClick={() => void handleCopyYAML()}
                >
                  {copied ? t("config.copied") : t("config.copyYaml")}
                </button>
              </div>
            </div>
            <div className="tray-body config-preview-body">
              {activeConfigErr ? (
                <div className="pad">
                  <div className="banner banner-danger" role="alert">
                    <span className="banner-text">{activeConfigErr}</span>
                  </div>
                </div>
              ) : activeConfig?.yaml ? (
                <pre
                  className="code-surface config-yaml-pre mono"
                  aria-label={t("config.activeYamlAria")}
                  tabIndex={0}
                  style={{ "--ln-ch": yamlGutterCh } as React.CSSProperties}
                >
                  {yamlLines.map((tokens, lineIdx) => (
                    <span key={lineIdx} className="yaml-line">
                      {tokens.length === 0
                        ? " "
                        : tokens.map((tok, tokIdx) =>
                            tok.kind === "plain" ? (
                              tok.text
                            ) : (
                              <span key={tokIdx} className={`yaml-${tok.kind}`}>
                                {tok.text}
                              </span>
                            )
                          )}
                    </span>
                  ))}
                </pre>
              ) : (
                <div className="pad muted text-sm">
                  {activeLoading ? t("config.loadingActive") : t("config.noActiveYaml")}
                </div>
              )}
            </div>
          </aside>
        </div>
      </form>
    </>
  );
}
