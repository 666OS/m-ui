import { useEffect, useRef, useState } from "react";
import { api, ApiError, Inbound, Outbound, ProxyGroup, RuleProvider, RuleSpec, RuleType, User } from "./api";
import { useI18n, type I18nKey } from "./i18n";
import ProviderFields, {
  initialProviderDraft,
  ProviderDraft,
  validateProviderDraft,
} from "./ProviderFields";

const RULE_TYPE_GROUPS: { labelKey: I18nKey; types: RuleType[] }[] = [
  { labelKey: "rules.groupDomain", types: ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"] },
  { labelKey: "rules.groupNetwork", types: ["IP-CIDR", "DST-PORT", "NETWORK"] },
  { labelKey: "rules.groupInboundUser", types: ["IN-NAME", "IN-USER"] },
  { labelKey: "rules.groupRuleSet", types: ["RULE-SET"] },
];

const PAYLOAD_PLACEHOLDERS: Record<RuleType, string> = {
  DOMAIN: "example.com",
  "DOMAIN-SUFFIX": "example.com",
  "DOMAIN-KEYWORD": "google",
  "IP-CIDR": "",
  "DST-PORT": "",
  NETWORK: "tcp",
  "IN-NAME": "",
  "IN-USER": "",
  "RULE-SET": "",
};

function OutboundSelect({
  id,
  value,
  enabledOutbounds,
  proxyGroups,
  onChange,
}: {
  id: string;
  value: string;
  enabledOutbounds: Outbound[];
  proxyGroups: ProxyGroup[];
  onChange: (next: string) => void;
}) {
  const { t } = useI18n();
  const isUnknown =
    value !== "" &&
    value !== "DIRECT" &&
    value !== "REJECT" &&
    !enabledOutbounds.some((ob) => ob.name === value) &&
    !proxyGroups.some((g) => g.name === value);

  return (
    <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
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
      {isUnknown && <option value={value}>{t("rules.unavailable", { name: value })}</option>}
    </select>
  );
}

interface RuleDrawerProps {
  mode: "rule" | "match";
  rule: RuleSpec | null;
  ruleIndex: number | null;
  matchOutbound?: string;
  enabledOutbounds: Outbound[];
  proxyGroups: ProxyGroup[];
  inbounds: Inbound[];
  users: User[];
  providers: RuleProvider[];
  onProvidersChanged: () => Promise<void>;
  onToast: (msg: string) => void;
  onSaveRule: (spec: RuleSpec) => Promise<void>;
  onSaveMatch: (outbound: string) => Promise<void>;
  onDeleteRule?: (idx: number) => Promise<void>;
  onClose: () => void;
}

export default function RuleDrawer({
  mode,
  rule,
  ruleIndex,
  matchOutbound = "DIRECT",
  enabledOutbounds,
  proxyGroups,
  inbounds,
  users,
  providers,
  onProvidersChanged,
  onToast,
  onSaveRule,
  onSaveMatch,
  onDeleteRule,
  onClose,
}: RuleDrawerProps) {
  const { t } = useI18n();
  const isMatch = mode === "match";
  const isEdit = isMatch || rule !== null;

  const initialBoundProvider =
    rule?.type === "RULE-SET"
      ? (providers.find((p) => p.name === rule.payload) ?? null)
      : null;

  const [type, setType] = useState<RuleType>(rule?.type ?? "DOMAIN-SUFFIX");
  const [payload, setPayload] = useState(rule?.payload ?? "");
  const [noResolve, setNoResolve] = useState(Boolean(rule?.no_resolve));
  const [outbound, setOutbound] = useState(
    isMatch ? matchOutbound || "DIRECT" : (rule?.outbound || "DIRECT")
  );
  const enabled = rule?.enabled ?? true;

  const [boundProviderId, setBoundProviderId] = useState<number | null>(
    initialBoundProvider?.id ?? null
  );
  const [providerDraft, setProviderDraft] = useState<ProviderDraft>(() =>
    initialProviderDraft(initialBoundProvider)
  );
  const [refreshing, setRefreshing] = useState(false);

  const [saving, setSaving] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [err, setErr] = useState("");
  const [errHint, setErrHint] = useState("");
  const alertRef = useRef<HTMLDivElement>(null);
  const typeRef = useRef<HTMLSelectElement>(null);
  const outboundRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (isMatch) {
      outboundRef.current?.querySelector("select")?.focus();
    } else {
      typeRef.current?.focus();
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      prev?.focus();
    };
  }, [onClose, saving, isMatch]);

  const showErr = (msg: string, hint = "") => {
    setErr(msg);
    setErrHint(hint);
    requestAnimationFrame(() => alertRef.current?.focus());
  };

  const clearErr = () => {
    setErr("");
    setErrHint("");
  };

  const enabledProviders = providers.filter((p) => p.enabled);
  const boundProvider =
    boundProviderId !== null ? (providers.find((p) => p.id === boundProviderId) ?? null) : null;

  const handleTypeChange = (nextType: RuleType) => {
    clearErr();
    let nextPayload = payload;
    if (nextType === "NETWORK") {
      nextPayload = nextPayload === "udp" ? "udp" : "tcp";
    } else if (nextType === "IN-NAME") {
      nextPayload = inbounds.some((inb) => inb.name === nextPayload)
        ? nextPayload
        : (inbounds[0]?.name ?? "");
    } else if (nextType === "IN-USER") {
      nextPayload = users.some((u) => u.username === nextPayload)
        ? nextPayload
        : (users[0]?.username ?? "");
    } else if (nextType === "RULE-SET") {
      const existing = providers.find((p) => p.name === nextPayload) ?? null;
      if (existing) {
        setBoundProviderId(existing.id);
        setProviderDraft(initialProviderDraft(existing));
        nextPayload = existing.name;
      } else {
        setBoundProviderId(null);
        setProviderDraft(initialProviderDraft(null));
        nextPayload = "";
      }
    } else if (
      type === "NETWORK" ||
      type === "IN-NAME" ||
      type === "IN-USER" ||
      type === "RULE-SET"
    ) {
      nextPayload = "";
    }
    setType(nextType);
    setPayload(nextPayload);
    if (nextType !== "IP-CIDR" && nextType !== "RULE-SET") {
      setNoResolve(false);
    }
  };

  const handleRefreshBound = async () => {
    if (!boundProvider || boundProvider.type !== "http" || !boundProvider.enabled) return;
    setRefreshing(true);
    clearErr();
    try {
      await api.refreshRuleProvider(boundProvider.id);
      onToast(t("provider.updatedToast", { name: boundProvider.name }));
    } catch (e) {
      showErr(e instanceof ApiError ? e.message : t("provider.refreshErr"));
    } finally {
      setRefreshing(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving) return;
    clearErr();

    if (!outbound) {
      showErr(t("rules.outboundRequired"));
      return;
    }

    setSaving(true);
    try {
      if (isMatch) {
        await onSaveMatch(outbound);
        return;
      }

      if (type === "RULE-SET") {
        let targetProviderName = payload.trim();
        let createdProviderId: number | null = null;
        let previousProvider: RuleProvider | null = null;

        const checked = validateProviderDraft(
          providerDraft,
          boundProvider ? boundProvider.enabled : true,
          t
        );
        if (checked.error || !checked.body) {
          showErr(checked.error || t("provider.invalidErr"), checked.hint || "");
          return;
        }
        let savedProvider: RuleProvider;
        if (boundProvider) {
          previousProvider = boundProvider;
          savedProvider = await api.updateRuleProvider(boundProvider.id, {
            ...checked.body,
            name: boundProvider.name,
          });
        } else {
          savedProvider = await api.createRuleProvider(checked.body);
          createdProviderId = savedProvider.id;
        }
        targetProviderName = savedProvider.name;

        try {
          await onSaveRule({
            enabled,
            type: "RULE-SET",
            payload: targetProviderName,
            outbound,
            ...(noResolve ? { no_resolve: true } : {}),
          });
        } catch (ruleErr) {
          if (createdProviderId !== null) {
            try {
              await api.deleteRuleProvider(createdProviderId);
            } catch {
              setBoundProviderId(createdProviderId);
            }
          } else if (previousProvider) {
            try {
              await api.updateRuleProvider(previousProvider.id, {
                name: previousProvider.name,
                type: previousProvider.type,
                behavior: previousProvider.behavior,
                format: previousProvider.format,
                url: previousProvider.url,
                path: previousProvider.path,
                interval_seconds: previousProvider.interval_seconds,
                proxy: previousProvider.proxy,
                size_limit: previousProvider.size_limit,
                payload: previousProvider.payload,
                enabled: previousProvider.enabled,
              });
            } catch {
              // Keep user's draft visible for retry.
            }
          }
          await onProvidersChanged();
          throw ruleErr;
        }

        setBoundProviderId(savedProvider.id);
        setPayload(savedProvider.name);
        setProviderDraft(initialProviderDraft(savedProvider));
        await onProvidersChanged();
        return;
      }

      const trimmed = payload.trim();
      if (!trimmed) {
        showErr(
          type === "IN-NAME"
            ? t("rules.selectInboundErr")
            : type === "IN-USER"
              ? t("rules.selectUserErr")
              : t("rules.payloadRequired")
        );
        return;
      }
      if (trimmed.includes(",") || /[\r\n]/.test(trimmed)) {
        showErr(t("rules.payloadInvalidChars"));
        return;
      }
      await onSaveRule({
        enabled,
        type,
        payload: trimmed,
        outbound,
        ...(type === "IP-CIDR" && noResolve ? { no_resolve: true } : {}),
      });
    } catch (err2) {
      if (err2 instanceof ApiError) {
        showErr(err2.message, err2.hint);
      } else {
        showErr(err2 instanceof Error ? err2.message : t("rules.saveRuleErr"));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="rule-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !saving) onClose();
      }}
    >
      <form className="drawer" onSubmit={handleSubmit} aria-busy={saving}>
        <div className="drawer-head">
          <strong id="rule-drawer-title" style={{ fontSize: 15 }}>
            {isMatch
              ? t("rules.editMatchTitle")
              : isEdit
                ? t("rules.editRuleTitle", { n: (ruleIndex ?? 0) + 1 })
                : t("rules.newRuleTitle")}
          </strong>
          <button
            type="button"
            className="btn btn-secondary btn-xs"
            disabled={saving}
            onClick={onClose}
          >
            {t("common.close")}
          </button>
        </div>

        <div className="drawer-body stack">
          {err && (
            <div ref={alertRef} tabIndex={-1} className="banner banner-danger" role="alert">
              <div className="banner-text">
                <div>{err}</div>
                {errHint && <div className="banner-hint">{errHint}</div>}
              </div>
            </div>
          )}

          <div className="tray">
            <div className="tray-body pad stack">
              {isMatch ? (
                <>
                  <div className="field">
                    <label>{t("common.type")}</label>
                    <div>
                      <span className="badge mono">MATCH</span>
                    </div>
                  </div>
                  <div className="field">
                    <label>{t("common.payload")}</label>
                    <div className="text-sm muted">{t("rules.allUnmatched")}</div>
                  </div>
                </>
              ) : (
                <>
                  <div className="field">
                    <label htmlFor="rule-type">{t("common.type")}</label>
                    <select
                      ref={typeRef}
                      id="rule-type"
                      className="mono"
                      value={type}
                      onChange={(e) => handleTypeChange(e.target.value as RuleType)}
                    >
                      {RULE_TYPE_GROUPS.map((group) => (
                        <optgroup key={group.labelKey} label={t(group.labelKey)}>
                          {group.types.map((rt) => (
                            <option key={rt} value={rt}>
                              {rt}
                            </option>
                          ))}
                        </optgroup>
                      ))}
                    </select>
                  </div>

                  {type === "RULE-SET" ? (
                    <>
                      <ProviderFields
                        draft={providerDraft}
                        onChange={(patch) => {
                          setProviderDraft((prev) => ({ ...prev, ...patch }));
                        }}
                        onNameBlur={() => {
                          if (boundProvider) return;
                          const trimmed = providerDraft.name.trim();
                          if (!trimmed) return;
                          const found = providers.find((p) => p.name === trimmed) ?? null;
                          if (found) {
                            setBoundProviderId(found.id);
                            setPayload(found.name);
                            setProviderDraft(initialProviderDraft(found));
                          }
                        }}
                        nameDisabled={Boolean(boundProvider)}
                        nameSuggestions={providers.map((p) => p.name)}
                        nameAction={
                          boundProvider &&
                          boundProvider.type === "http" &&
                          boundProvider.enabled &&
                          boundProvider.name === providerDraft.name.trim() ? (
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              disabled={refreshing || saving}
                              onClick={() => void handleRefreshBound()}
                            >
                              {refreshing ? t("provider.updating") : t("provider.update")}
                            </button>
                          ) : undefined
                        }
                        enabledOutbounds={enabledOutbounds}
                        proxyGroups={proxyGroups}
                        onClearError={clearErr}
                        nameHint={
                          boundProvider
                            ? t("provider.nameLockedHint")
                            : t("provider.nameCreateHint")
                        }
                      />
                    </>
                  ) : (
                    <div className="field">
                      <label htmlFor="rule-payload">{t("common.payload")}</label>
                      {type === "NETWORK" ? (
                        <select
                          id="rule-payload"
                          className="mono"
                          value={payload || "tcp"}
                          onChange={(e) => {
                            clearErr();
                            setPayload(e.target.value);
                          }}
                        >
                          <option value="tcp">tcp</option>
                          <option value="udp">udp</option>
                        </select>
                      ) : type === "IN-NAME" ? (
                        <select
                          id="rule-payload"
                          className="mono"
                          value={payload}
                          onChange={(e) => {
                            clearErr();
                            setPayload(e.target.value);
                          }}
                        >
                          <option value="">{t("rules.selectInbound")}</option>
                          {inbounds.map((inb) => (
                            <option key={inb.id} value={inb.name}>
                              {inb.name}
                            </option>
                          ))}
                          {payload !== "" && !inbounds.some((inb) => inb.name === payload) && (
                            <option value={payload}>{t("rules.unavailable", { name: payload })}</option>
                          )}
                        </select>
                      ) : type === "IN-USER" ? (
                        <select
                          id="rule-payload"
                          className="mono"
                          value={payload}
                          onChange={(e) => {
                            clearErr();
                            setPayload(e.target.value);
                          }}
                        >
                          <option value="">{t("rules.selectUser")}</option>
                          {users.map((u) => (
                            <option key={u.id} value={u.username}>
                              {u.username}
                            </option>
                          ))}
                          {payload !== "" && !users.some((u) => u.username === payload) && (
                            <option value={payload}>{t("rules.unavailable", { name: payload })}</option>
                          )}
                        </select>
                      ) : (
                        <input
                          id="rule-payload"
                          type="text"
                          className="mono"
                          required
                          placeholder={
                            type === "IP-CIDR"
                              ? t("rules.cidrPlaceholder")
                              : type === "DST-PORT"
                                ? t("rules.portPlaceholder")
                                : PAYLOAD_PLACEHOLDERS[type]
                          }
                          value={payload}
                          onChange={(e) => {
                            clearErr();
                            setPayload(e.target.value);
                          }}
                        />
                      )}
                    </div>
                  )}

                  {(type === "IP-CIDR" || type === "RULE-SET") && (
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={noResolve}
                        onChange={(e) => setNoResolve(e.target.checked)}
                      />
                      <span>no-resolve</span>
                    </label>
                  )}
                </>
              )}

              <div className="field" ref={outboundRef}>
                <label htmlFor="rule-outbound">{t("common.outbound")}</label>
                <OutboundSelect
                  id="rule-outbound"
                  value={outbound}
                  enabledOutbounds={enabledOutbounds}
                  proxyGroups={proxyGroups}
                  onChange={(next) => {
                    clearErr();
                    setOutbound(next);
                  }}
                />
              </div>

            </div>
          </div>
        </div>

        <div className={`drawer-foot${isEdit && !isMatch && ruleIndex !== null && onDeleteRule ? " is-split" : ""}`}>
          {isEdit && !isMatch && ruleIndex !== null && onDeleteRule && (
            <div className="drawer-foot-group">
              {confirmDelete ? (
                <>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={saving || deleting}
                    onClick={async () => {
                      setDeleting(true);
                      clearErr();
                      try {
                        await onDeleteRule(ruleIndex);
                      } catch (e) {
                        showErr(e instanceof ApiError ? e.message : t("rules.saveErr"));
                      } finally {
                        setDeleting(false);
                        setConfirmDelete(false);
                      }
                    }}
                  >
                    {deleting ? t("common.deleting") : t("common.confirm")}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={deleting}
                    onClick={() => setConfirmDelete(false)}
                  >
                    {t("common.cancel")}
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={saving || deleting}
                  onClick={() => setConfirmDelete(true)}
                >
                  {t("common.delete")}
                </button>
              )}
            </div>
          )}
          <div className="drawer-foot-group">
            <button type="button" className="btn btn-secondary" disabled={saving || deleting} onClick={onClose}>
              {t("common.cancel")}
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving || deleting}>
              {saving ? t("rules.saving") : isEdit ? t("rules.updateRule") : t("rules.add")}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
