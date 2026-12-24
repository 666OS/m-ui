import type { ReactNode } from "react";
import {
  Outbound,
  ProxyGroup,
  RuleProvider,
  RuleProviderBehavior,
  RuleProviderFormat,
  RuleProviderPayload,
  RuleProviderType,
} from "./api";
import { useI18n, type I18nKey } from "./i18n";

const DEFAULT_PROVIDER_INTERVAL = "86400";
const DEFAULT_PROVIDER_SIZE_LIMIT = String(16 * 1024 * 1024);

export interface ProviderDraft {
  name: string;
  type: RuleProviderType;
  behavior: RuleProviderBehavior;
  format: RuleProviderFormat;
  url: string;
  path: string;
  intervalSeconds: string;
  sizeLimit: string;
  proxy: string;
  payload: string;
}

export function initialProviderDraft(provider?: RuleProvider | null): ProviderDraft {
  if (!provider) {
    return {
      name: "",
      type: "http",
      behavior: "domain",
      format: "yaml",
      url: "",
      path: "",
      intervalSeconds: DEFAULT_PROVIDER_INTERVAL,
      sizeLimit: DEFAULT_PROVIDER_SIZE_LIMIT,
      proxy: "",
      payload: "",
    };
  }
  return {
    name: provider.name,
    type: provider.type,
    behavior: provider.behavior,
    format: provider.format,
    url: provider.url,
    path: provider.path,
    intervalSeconds: String(provider.interval_seconds),
    sizeLimit: String(provider.size_limit),
    proxy: provider.proxy,
    payload: provider.payload,
  };
}

export function validateProviderDraft(
  draft: ProviderDraft,
  enabled: boolean,
  t: (key: I18nKey) => string
): { body?: RuleProviderPayload; error?: string; hint?: string } {
  const name = draft.name.trim();
  if (!name) {
    return { error: t("provider.nameRequired") };
  }
  if (draft.format === "mrs" && draft.behavior === "classical") {
    return {
      error: t("provider.mrsClassicalErr"),
      hint: t("provider.mrsClassicalHint"),
    };
  }
  if (draft.type === "http" && !draft.url.trim()) {
    return { error: t("provider.urlRequired") };
  }
  if (draft.type === "file" && !draft.path.trim()) {
    return { error: t("provider.pathRequired") };
  }
  if (draft.type === "inline" && !draft.payload.trim()) {
    return { error: t("provider.payloadRequired") };
  }
  return {
    body: {
      name,
      type: draft.type,
      behavior: draft.behavior,
      format: draft.format,
      url: draft.type === "http" ? draft.url.trim() : "",
      path: draft.type === "inline" ? "" : draft.path.trim(),
      interval_seconds: draft.type === "http" ? Math.max(0, Number(draft.intervalSeconds) || 0) : 0,
      proxy: draft.type === "http" ? draft.proxy : "",
      size_limit: draft.type === "http" ? Math.max(0, Number(draft.sizeLimit) || 0) : 0,
      payload: draft.type === "inline" ? draft.payload : "",
      enabled,
    },
  };
}

interface ProviderFieldsProps {
  draft: ProviderDraft;
  onChange: (patch: Partial<ProviderDraft>) => void;
  enabledOutbounds: Outbound[];
  proxyGroups: ProxyGroup[];
  onClearError: () => void;
  nameHint?: string;
  nameSuggestions?: string[];
  nameAction?: ReactNode;
  nameDisabled?: boolean;
  onNameBlur?: () => void;
}

export default function ProviderFields({
  draft,
  onChange,
  enabledOutbounds,
  proxyGroups,
  onClearError,
  nameHint,
  nameSuggestions = [],
  nameAction,
  nameDisabled = false,
  onNameBlur,
}: ProviderFieldsProps) {
  const { t } = useI18n();
  return (
    <>
      <div className="field">
        <div className="row-between" style={{ gap: 8 }}>
          <label htmlFor="rp-name">{t("provider.label")}</label>
          {nameAction}
        </div>
        <input
          id="rp-name"
          type="text"
          list="rp-name-list"
          className="mono"
          required
          disabled={nameDisabled}
          value={draft.name}
          onChange={(e) => {
            onClearError();
            onChange({ name: e.target.value });
          }}
          onBlur={onNameBlur}
          placeholder="cn_domain"
        />
        <datalist id="rp-name-list">
          {nameSuggestions.map((n) => (
            <option key={n} value={n} />
          ))}
        </datalist>
        {nameHint && <span className="hint">{nameHint}</span>}
      </div>

      <div className="field">
        <label htmlFor="rp-type">{t("provider.type")}</label>
        <select
          id="rp-type"
          className="mono"
          value={draft.type}
          onChange={(e) => {
            onClearError();
            onChange({ type: e.target.value as RuleProviderType });
          }}
        >
          <option value="http">http</option>
          <option value="file">file</option>
          <option value="inline">inline</option>
        </select>
      </div>

      <div className="row-nowrap" style={{ gap: 10 }}>
        <div className="field" style={{ flex: 1 }}>
          <label htmlFor="rp-behavior">{t("provider.behavior")}</label>
          <select
            id="rp-behavior"
            className="mono"
            value={draft.behavior}
            onChange={(e) => {
              const next = e.target.value as RuleProviderBehavior;
              onClearError();
              onChange({
                behavior: next,
                ...(next === "classical" && draft.format === "mrs" ? { format: "yaml" } : {}),
              });
            }}
          >
            <option value="domain">domain</option>
            <option value="ipcidr">ipcidr</option>
            <option value="classical">classical</option>
          </select>
        </div>

        <div className="field" style={{ flex: 1 }}>
          <label htmlFor="rp-format">{t("provider.format")}</label>
          <select
            id="rp-format"
            className="mono"
            value={draft.format}
            onChange={(e) => {
              onClearError();
              onChange({ format: e.target.value as RuleProviderFormat });
            }}
          >
            <option value="yaml">yaml</option>
            <option value="text">text</option>
            <option value="mrs" disabled={draft.behavior === "classical"}>
              mrs
            </option>
          </select>
        </div>
      </div>

      {draft.type === "http" && (
        <>
          <div className="field">
            <label htmlFor="rp-url">{t("provider.url")}</label>
            <input
              id="rp-url"
              type="url"
              className="mono"
              required
              value={draft.url}
              onChange={(e) => {
                onClearError();
                onChange({ url: e.target.value });
              }}
              placeholder="https://raw.githubusercontent.com/.../rules.yaml"
            />
          </div>
          <div className="row-nowrap" style={{ gap: 10 }}>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="rp-interval">{t("provider.interval")}</label>
              <input
                id="rp-interval"
                type="number"
                min={0}
                value={draft.intervalSeconds}
                onChange={(e) => onChange({ intervalSeconds: e.target.value })}
              />
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="rp-size-limit">{t("provider.sizeLimit")}</label>
              <input
                id="rp-size-limit"
                type="number"
                min={0}
                value={draft.sizeLimit}
                onChange={(e) => onChange({ sizeLimit: e.target.value })}
              />
            </div>
          </div>
          <div className="field">
            <label htmlFor="rp-proxy">{t("provider.downloadProxy")}</label>
            <select
              id="rp-proxy"
              value={draft.proxy}
              onChange={(e) => onChange({ proxy: e.target.value })}
            >
              <option value="">{t("provider.default")}</option>
              <option value="DIRECT">DIRECT</option>
              <option value="REJECT">REJECT</option>
              {enabledOutbounds.length > 0 && (
                <optgroup label={t("rules.outboundsGroup")}>
                  {enabledOutbounds.map((ob) => (
                    <option key={ob.id} value={ob.name}>
                      {ob.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {proxyGroups.length > 0 && (
                <optgroup label={t("rules.proxyGroupsGroup")}>
                  {proxyGroups.map((g) => (
                    <option key={g.id} value={g.name}>
                      {g.name}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
          </div>
        </>
      )}

      {(draft.type === "http" || draft.type === "file") && (
        <div className="field">
          <label htmlFor="rp-path">
            {draft.type === "http" ? t("provider.pathOptional") : t("provider.path")}
          </label>
          <input
            id="rp-path"
            type="text"
            className="mono"
            required={draft.type === "file"}
            value={draft.path}
            onChange={(e) => {
              onClearError();
              onChange({ path: e.target.value });
            }}
            placeholder={
              draft.type === "http"
                ? `rule_providers/${draft.name.trim() || "list"}.${draft.format}`
                : "rule_providers/custom.yaml"
            }
          />
          <span className="hint">{t("provider.pathHint")}</span>
        </div>
      )}

      {draft.type === "inline" && (
        <div className="field">
          <label htmlFor="rp-payload">{t("provider.payloadLines")}</label>
          <textarea
            id="rp-payload"
            className="mono"
            rows={6}
            required
            value={draft.payload}
            onChange={(e) => {
              onClearError();
              onChange({ payload: e.target.value });
            }}
            placeholder={
              draft.behavior === "ipcidr"
                ? "10.0.0.0/8\n192.168.0.0/16"
                : draft.behavior === "domain"
                  ? ".google.com\n.github.com"
                  : "DOMAIN-SUFFIX,google.com\nIP-CIDR,1.1.1.1/32"
            }
          />
        </div>
      )}
    </>
  );
}
