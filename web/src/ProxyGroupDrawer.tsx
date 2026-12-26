import { useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, LoadBalanceStrategy, Outbound, ProxyGroup, ProxyGroupPayload, ProxyGroupType } from "./api";
import { GROUP_TYPE_KEYS } from "./ProxyGroupsView";
import ProtocolIcon from "./ProtocolIcon";
import { useI18n, type I18nKey } from "./i18n";
import { validateRouteName } from "./naming";
import {
  formatExcludeType,
  matchDynamicOutbounds,
  mergedGroupMembers,
  OUTBOUND_TYPE_CHOICES,
  parseExcludeTypes,
  toggleExcludeType,
} from "./proxyGroups";

interface ProxyGroupDrawerProps {
  group: ProxyGroup | null;
  outbounds: Outbound[];
  groups: ProxyGroup[];
  onSaved: (msg: string) => Promise<void>;
  onClose: () => void;
}

const TYPES: ProxyGroupType[] = ["select", "url-test", "fallback", "load-balance"];
const STRATEGIES: { value: LoadBalanceStrategy; labelKey: I18nKey }[] = [
  { value: "round-robin", labelKey: "group.roundRobin" },
  { value: "consistent-hashing", labelKey: "group.consistentHash" },
  { value: "sticky-sessions", labelKey: "group.stickySessions" },
];
const DEFAULT_URL = "https://www.gstatic.com/generate_204";

function numOrUndef(raw: string): number | undefined {
  const t = raw.trim();
  return t === "" ? undefined : Number(t);
}

function isInvalidNonNegInt(raw: string): boolean {
  const t = raw.trim();
  return t !== "" && !/^\d+$/.test(t);
}

export default function ProxyGroupDrawer({ group, outbounds, groups, onSaved, onClose }: ProxyGroupDrawerProps) {
  const { t } = useI18n();
  const isEdit = group !== null;
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const groupRefs = group?.used_by ?? [];
  const groupInUse = groupRefs.length > 0;
  const groupRefNames = groupRefs.map((r) => r.name).join(", ");
  const [name, setName] = useState(group?.name ?? "");
  const [type, setType] = useState<ProxyGroupType>(group?.type ?? "select");
  const [members, setMembers] = useState<string[]>(group?.proxies ?? []);
  const [includeAllProxies, setIncludeAllProxies] = useState(Boolean(group?.include_all_proxies));
  const [excludeTypes, setExcludeTypes] = useState<string[]>(() => parseExcludeTypes(group?.exclude_type));
  const [pick, setPick] = useState("");
  const [defaultSelected, setDefaultSelected] = useState(group?.default_selected ?? "");
  const [tolerance, setTolerance] = useState(group?.tolerance !== undefined ? String(group.tolerance) : "");
  const [strategy, setStrategy] = useState<LoadBalanceStrategy>(group?.strategy ?? "round-robin");
  const [hashKey, setHashKey] = useState<"" | "in-user">(group?.hash_key ?? "");
  const [url, setUrl] = useState(group?.url ?? "");
  const [interval, setIntervalSec] = useState(group?.interval !== undefined ? String(group.interval) : "");
  const [lazy, setLazy] = useState(group?.lazy ?? true);
  const [timeout, setTimeoutMs] = useState(group?.timeout !== undefined ? String(group.timeout) : "");
  const [maxFailed, setMaxFailed] = useState(group?.max_failed_times !== undefined ? String(group.max_failed_times) : "");
  const [expectedStatus, setExpectedStatus] = useState(group?.expected_status ?? "");
  const [disableUdp, setDisableUdp] = useState(group?.disable_udp ?? false);
  const [advancedOpen, setAdvancedOpen] = useState(
    Boolean(group?.timeout !== undefined || group?.max_failed_times !== undefined || group?.expected_status)
  );

  const [err, setErr] = useState("");
  const [errHint, setErrHint] = useState("");
  const [errField, setErrField] = useState<string>("");
  const [saving, setSaving] = useState(false);
  const alertRef = useRef<HTMLDivElement>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const typeRef = useRef<HTMLSelectElement>(null);
  const strategyRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    const prev = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!groupInUse) nameRef.current?.focus();
    else typeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      prev?.focus();
    };
  }, [onClose, groupInUse]);

  const probing = type !== "select";
  const hashing = type === "load-balance" && strategy !== "round-robin";

  const excludeTypeStr = includeAllProxies ? formatExcludeType(excludeTypes) : "";
  const dynamicMatches = useMemo(
    () => (includeAllProxies ? matchDynamicOutbounds(outbounds, excludeTypeStr) : []),
    [includeAllProxies, outbounds, excludeTypeStr]
  );
  const selectionMembers = useMemo(
    () =>
      mergedGroupMembers(
        { proxies: members, include_all_proxies: includeAllProxies, exclude_type: excludeTypeStr },
        outbounds
      ),
    [members, includeAllProxies, excludeTypeStr, outbounds]
  );

  const candidates = useMemo(
    () => ({
      builtin: ["DIRECT", "REJECT"].filter((m) => !members.includes(m)),
      outbounds: outbounds.filter((ob) => ob.enabled && !members.includes(ob.name)),
      groups: groups.filter((g) => g.id !== group?.id && !members.includes(g.name)),
    }),
    [outbounds, groups, group, members]
  );
  const hasCandidates = candidates.builtin.length + candidates.outbounds.length + candidates.groups.length > 0;

  const showErr = (msg: string, hint = "", field = "") => {
    setErr(msg);
    setErrHint(hint);
    setErrField(field);
    requestAnimationFrame(() => alertRef.current?.focus());
  };

  const clearErr = () => {
    setErr("");
    setErrHint("");
    setErrField("");
  };

  const handleRadioKey = <T extends string>(
    e: React.KeyboardEvent,
    items: readonly T[],
    current: T,
    onSelect: (next: T) => void,
    refs: React.MutableRefObject<(HTMLButtonElement | null)[]>
  ) => {
    let delta = 0;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") delta = 1;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") delta = -1;
    else return;
    e.preventDefault();
    const idx = items.indexOf(current);
    const nextIdx = (idx + delta + items.length) % items.length;
    onSelect(items[nextIdx]);
    refs.current[nextIdx]?.focus();
  };

  const addMember = () => {
    if (!pick) return;
    setMembers((cur) => [...cur, pick]);
    setPick("");
  };

  const moveMember = (idx: number, delta: -1 | 1) => {
    setMembers((cur) => {
      const next = [...cur];
      const to = idx + delta;
      if (to < 0 || to >= next.length) return cur;
      [next[idx], next[to]] = [next[to], next[idx]];
      return next;
    });
  };

  const removeMember = (m: string) => {
    setMembers((cur) => cur.filter((x) => x !== m));
    if (defaultSelected === m && !dynamicMatches.includes(m)) setDefaultSelected("");
  };

  const handleStrategyChange = (next: LoadBalanceStrategy) => {
    setStrategy(next);
    if (next === "round-robin") setHashKey("");
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    clearErr();
    const nameErr = validateRouteName(name);
    if (nameErr === "required") return showErr(t("group.nameRequired"), "", "name");
    if (nameErr === "invalid_path") return showErr(t("routeName.invalidPath"), "", "name");
    if (nameErr === "invalid_chars") return showErr(t("routeName.invalidChars"), "", "name");
    if (nameErr === "reserved") {
      return showErr(t("routeName.reserved", { name: name.trim() }), t("routeName.reservedHint"), "name");
    }
    if (members.length === 0 && !includeAllProxies) return showErr(t("group.membersRequired"), "", "members");
    for (const [labelKey, field, raw] of [
      ["group.toleranceLabel", "tolerance", type === "url-test" ? tolerance : ""],
      ["group.intervalLabel", "interval", probing ? interval : ""],
      ["group.timeoutLabel", "timeout", probing ? timeout : ""],
      ["group.maxFailedLabel", "maxFailed", probing ? maxFailed : ""],
    ] as const) {
      if (isInvalidNonNegInt(raw)) return showErr(t("group.wholeNumErr", { label: t(labelKey) }), "", field);
    }

    const payload: ProxyGroupPayload = { name: name.trim(), type, proxies: members };
    if (includeAllProxies) {
      payload.include_all_proxies = true;
      if (excludeTypeStr) payload.exclude_type = excludeTypeStr;
    }
    if (disableUdp) payload.disable_udp = true;
    if (type === "select" && defaultSelected) payload.default_selected = defaultSelected;
    if (type === "url-test") payload.tolerance = numOrUndef(tolerance);
    if (type === "load-balance") {
      payload.strategy = strategy;
      if (hashing && hashKey) payload.hash_key = hashKey;
    }
    if (probing) {
      if (url.trim()) payload.url = url.trim();
      payload.interval = numOrUndef(interval);
      payload.lazy = lazy;
      payload.timeout = numOrUndef(timeout);
      payload.max_failed_times = numOrUndef(maxFailed);
      if (expectedStatus.trim()) payload.expected_status = expectedStatus.trim();
    }

    setSaving(true);
    try {
      if (group) {
        await api.updateProxyGroup(group.id, payload);
        await onSaved(t("group.updatedToast"));
      } else {
        await api.createProxyGroup(payload);
        await onSaved(t("group.createdToast"));
      }
    } catch (e2) {
      if (e2 instanceof ApiError) showErr(e2.message, e2.hint);
      else showErr(t("group.saveErr"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="group-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <form className="drawer" onSubmit={handleSubmit} aria-busy={saving}>
        <div className="drawer-head">
          <strong id="group-drawer-title" style={{ fontSize: 15 }}>
            {isEdit ? t("group.editTitle", { name: group?.name ?? "" }) : t("group.newTitle")}
          </strong>
          <button type="button" className="btn btn-secondary btn-xs" onClick={onClose}>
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
            <div className="tray-head">{t("drawer.base")}</div>
            <div className="tray-body pad stack">
              <div className="field">
                <label htmlFor="pg-name">{t("common.name")}</label>
                <input
                  ref={nameRef}
                  id="pg-name"
                  type="text"
                  required
                  disabled={groupInUse}
                  aria-invalid={errField === "name" ? true : undefined}
                  className={errField === "name" ? "has-error" : undefined}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Proxy"
                />
                {groupInUse && (
                  <span className="field-hint">
                    {t("outbound.renameBlocked", { names: groupRefNames })}
                  </span>
                )}
              </div>
              <div className="field">
                <label htmlFor="pg-type">{t("common.type")}</label>
                <div className="row-nowrap" style={{ gap: 8 }}>
                  <ProtocolIcon protocol={type} size={15} />
                  <select
                    ref={typeRef}
                    id="pg-type"
                    style={{ flex: 1, minWidth: 0 }}
                    aria-label={t("group.typeAria")}
                    value={type}
                    onChange={(e) => {
                      setType(e.target.value as ProxyGroupType);
                      clearErr();
                    }}
                  >
                    {TYPES.map((gt) => (
                      <option key={gt} value={gt}>
                        {t(GROUP_TYPE_KEYS[gt])}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          </div>

          <div className="tray">
            <div className="tray-head">
              <span>{includeAllProxies ? t("group.extraMembers") : t("common.members")}</span>
              <span className="badge">
                {includeAllProxies
                  ? t("groups.allOutboundsBadge", { count: dynamicMatches.length }) +
                    (members.length > 0 ? ` + ${members.length}` : "")
                  : members.length}
              </span>
            </div>
            <div className="tray-body pad stack">
              <label className="check">
                <input
                  id="pg-include-all"
                  type="checkbox"
                  checked={includeAllProxies}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setIncludeAllProxies(next);
                    if (!next) setExcludeTypes([]);
                    clearErr();
                  }}
                />
                <span>{t("group.includeAllProxies")}</span>
              </label>

              {includeAllProxies && (
                <div className="stack" style={{ gap: 8 }}>
                  <span className="text-xs muted">
                    {t("group.dynamicMatchCount", { count: dynamicMatches.length })}
                  </span>
                  <div className="field">
                    <span className="field-label">{t("group.excludeTypeLabel")}</span>
                    <div className="exclude-type-chips" role="group" aria-label={t("group.excludeTypeLabel")}>
                      {OUTBOUND_TYPE_CHOICES.map((ot) => {
                        const active = excludeTypes.includes(ot);
                        return (
                          <button
                            key={ot}
                            type="button"
                            aria-pressed={active}
                            className={`type-chip mono${active ? " is-active" : ""}`}
                            onClick={() => setExcludeTypes((cur) => toggleExcludeType(cur, ot))}
                          >
                            {ot}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )}

              {members.length === 0 ? (
                <span className="text-xs muted">
                  {includeAllProxies ? t("group.extraMembersHint") : t("group.noMembers")}
                </span>
              ) : (
                <ol className="member-list">
                  {members.map((m, idx) => (
                    <li key={m} className="member-row">
                      <span className="member-index tabular">{idx + 1}</span>
                      <span className="member-name">{m}</span>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        aria-label={t("group.moveUpAria", { name: m })}
                        disabled={idx === 0}
                        onClick={() => moveMember(idx, -1)}
                      >
                        ↑
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        aria-label={t("group.moveDownAria", { name: m })}
                        disabled={idx === members.length - 1}
                        onClick={() => moveMember(idx, 1)}
                      >
                        ↓
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        aria-label={t("group.removeAria", { name: m })}
                        onClick={() => removeMember(m)}
                      >
                        {t("drawer.remove")}
                      </button>
                    </li>
                  ))}
                </ol>
              )}
              <div className="member-add">
                <select
                  aria-label={t("group.addMemberAria")}
                  aria-invalid={errField === "members" ? true : undefined}
                  className={errField === "members" ? "has-error" : undefined}
                  value={pick}
                  onChange={(e) => setPick(e.target.value)}
                  disabled={!hasCandidates}
                >
                  <option value="">{hasCandidates ? t("group.selectMember") : t("group.noMoreMembers")}</option>
                  {candidates.builtin.length > 0 && (
                    <optgroup label={t("group.builtinGroup")}>
                      {candidates.builtin.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {candidates.outbounds.length > 0 && (
                    <optgroup label={t("rules.outboundsGroup")}>
                      {candidates.outbounds.map((ob) => (
                        <option key={ob.id} value={ob.name}>
                          {ob.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {candidates.groups.length > 0 && (
                    <optgroup label={t("rules.proxyGroupsGroup")}>
                      {candidates.groups.map((g) => (
                        <option key={g.id} value={g.name}>
                          {g.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                </select>
                <button type="button" className="btn btn-secondary btn-sm" disabled={!pick} onClick={addMember}>
                  {t("drawer.add")}
                </button>
              </div>
            </div>
          </div>

          {type === "select" && (
            <div className="tray">
              <div className="tray-head">{t("group.selection")}</div>
              <div className="tray-body pad stack">
                <div className="field">
                  <label htmlFor="pg-default">{t("group.defaultSelected")}</label>
                  <select
                    id="pg-default"
                    value={defaultSelected}
                    disabled={selectionMembers.length === 0 && !defaultSelected}
                    onChange={(e) => setDefaultSelected(e.target.value)}
                  >
                    <option value="">{t("group.firstMember")}</option>
                    {selectionMembers.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                    {defaultSelected && !selectionMembers.includes(defaultSelected) && (
                      <option value={defaultSelected}>
                        {t("rules.unavailable", { name: defaultSelected })}
                      </option>
                    )}
                  </select>
                </div>
              </div>
            </div>
          )}

          {type === "url-test" && (
            <div className="tray">
              <div className="tray-head">{t("group.urlTest")}</div>
              <div className="tray-body pad stack">
                <div className="field">
                  <label htmlFor="pg-tolerance">{t("group.toleranceMs")}</label>
                  <input
                    id="pg-tolerance"
                    type="number"
                    min={0}
                    step={1}
                    aria-invalid={errField === "tolerance" ? true : undefined}
                    className={errField === "tolerance" ? "has-error" : undefined}
                    value={tolerance}
                    onChange={(e) => setTolerance(e.target.value)}
                    placeholder={t("app.optional")}
                  />
                </div>
              </div>
            </div>
          )}

          {type === "load-balance" && (
            <div className="tray">
              <div className="tray-head">{t("group.balancing")}</div>
              <div className="tray-body pad stack">
                <div className="seg-tabs" role="tablist" aria-label={t("group.strategyAria")}>
                  {STRATEGIES.map((s, i) => (
                    <button
                      key={s.value}
                      ref={(el) => {
                        strategyRefs.current[i] = el;
                      }}
                      type="button"
                      role="tab"
                      aria-selected={strategy === s.value}
                      tabIndex={strategy === s.value ? 0 : -1}
                      className={`seg-tab ${strategy === s.value ? "is-active" : ""}`}
                      onKeyDown={(e) =>
                        handleRadioKey(
                          e,
                          STRATEGIES.map((x) => x.value),
                          strategy,
                          handleStrategyChange,
                          strategyRefs
                        )
                      }
                      onClick={() => handleStrategyChange(s.value)}
                    >
                      {t(s.labelKey)}
                    </button>
                  ))}
                </div>
                <div className="field">
                  <label htmlFor="pg-hash">{t("group.hashKey")}</label>
                  <select
                    id="pg-hash"
                    value={hashKey}
                    disabled={!hashing}
                    onChange={(e) => setHashKey(e.target.value as "" | "in-user")}
                  >
                    <option value="">{t("group.hashDefault")}</option>
                    <option value="in-user">{t("group.hashInUser")}</option>
                  </select>
                  {!hashing && <span className="text-xs muted">{t("group.hashHint")}</span>}
                </div>
              </div>
            </div>
          )}

          {probing && (
            <div className="tray">
              <div className="tray-head">{t("group.healthCheck")}</div>
              <div className="tray-body pad stack">
                <div className="field">
                  <label htmlFor="pg-url">URL</label>
                  <input
                    id="pg-url"
                    type="text"
                    className="mono"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder={DEFAULT_URL}
                  />
                </div>
                <div className="grid-2">
                  <div className="field">
                    <label htmlFor="pg-interval">{t("provider.interval")}</label>
                    <input
                      id="pg-interval"
                      type="number"
                      min={0}
                      step={1}
                      aria-invalid={errField === "interval" ? true : undefined}
                      className={errField === "interval" ? "has-error" : undefined}
                      value={interval}
                      onChange={(e) => setIntervalSec(e.target.value)}
                      placeholder="300"
                    />
                  </div>
                  <label className="check" style={{ alignSelf: "end", paddingBottom: 8 }}>
                    <input type="checkbox" checked={lazy} onChange={(e) => setLazy(e.target.checked)} />
                    <span>{t("group.lazy")}</span>
                  </label>
                </div>
                <div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    aria-expanded={advancedOpen}
                    onClick={() => setAdvancedOpen((v) => !v)}
                  >
                    {advancedOpen ? t("group.hideAdvanced") : t("group.showAdvanced")}
                  </button>
                </div>
                {advancedOpen && (
                  <>
                    <div className="grid-2">
                      <div className="field">
                        <label htmlFor="pg-timeout">{t("group.timeoutMs")}</label>
                        <input
                          id="pg-timeout"
                          type="number"
                          min={0}
                          step={1}
                          aria-invalid={errField === "timeout" ? true : undefined}
                          className={errField === "timeout" ? "has-error" : undefined}
                          value={timeout}
                          onChange={(e) => setTimeoutMs(e.target.value)}
                          placeholder={t("app.optional")}
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="pg-maxfail">{t("group.maxFailedTimes")}</label>
                        <input
                          id="pg-maxfail"
                          type="number"
                          min={0}
                          step={1}
                          aria-invalid={errField === "maxFailed" ? true : undefined}
                          className={errField === "maxFailed" ? "has-error" : undefined}
                          value={maxFailed}
                          onChange={(e) => setMaxFailed(e.target.value)}
                          placeholder={t("app.optional")}
                        />
                      </div>
                    </div>
                    <div className="field">
                      <label htmlFor="pg-status">{t("group.expectedStatus")}</label>
                      <input
                        id="pg-status"
                        type="text"
                        className="mono"
                        value={expectedStatus}
                        onChange={(e) => setExpectedStatus(e.target.value)}
                        placeholder={t("group.expectedStatusPlaceholder")}
                      />
                    </div>
                  </>
                )}
              </div>
            </div>
          )}

          <div className="tray">
            <div className="tray-head">{t("drawer.transport")}</div>
            <div className="tray-body pad stack">
              <label className="check">
                <input type="checkbox" checked={disableUdp} onChange={(e) => setDisableUdp(e.target.checked)} />
                <span>{t("group.disableUdp")}</span>
              </label>
            </div>
          </div>
        </div>

        <div className={`drawer-foot${isEdit ? " is-split" : ""}`}>
          {isEdit && group && (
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
                        await api.deleteProxyGroup(group.id);
                        await onSaved(t("groups.deletedToast"));
                      } catch (e) {
                        if (e instanceof ApiError) {
                          showErr(e.message, e.hint);
                        } else {
                          showErr(t("groups.deleteErr"));
                        }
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
                  disabled={saving || deleting || groupInUse}
                  title={groupInUse ? t("usage.referencedBy", { names: groupRefNames }) : t("groups.deleteTitle")}
                  onClick={() => setConfirmDelete(true)}
                >
                  {t("common.delete")}
                </button>
              )}
            </div>
          )}
          <div className="drawer-foot-group">
            <button type="button" className="btn btn-secondary" disabled={deleting} onClick={onClose}>
              {t("common.cancel")}
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving || deleting}>
              {saving ? t("rules.saving") : isEdit ? t("drawer.saveChanges") : t("group.createBtn")}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
