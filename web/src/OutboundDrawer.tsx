import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ClientFingerprintField } from "./TransportSecurityFields";
import {
  api,
  ApiError,
  Outbound,
  OutboundConfig,
  OutboundSchema,
  OutboundType,
  OutboundTypeSchema,
  ParsedOutboundURI,
} from "./api";
import { nextSequentialName, validateRouteName } from "./naming";
import { SECURITY_LABELS, TRANSPORT_LABELS } from "./protocols";
import SchemaFields, { schemaFieldLabel } from "./SchemaFields";
import ProtocolIcon from "./ProtocolIcon";
import { formatRefNames } from "./usage";
import { useI18n } from "./i18n";

interface OutboundDrawerProps {
  outbound: Outbound | null;
  existingOutbounds: Outbound[];
  outboundSchema: OutboundSchema | null;
  onSchemaLoaded?: (schema: OutboundSchema) => void;
  onSaved: (msg: string) => Promise<void>;
  onClose: () => void;
}

interface HeaderRow {
  key: string;
  value: string;
}

function parseOutboundConfig(raw?: string): OutboundConfig {
  if (!raw) return {};
  try {
    return JSON.parse(raw) as OutboundConfig;
  } catch {
    return {};
  }
}

function formatFingerprintLabel(fp: string): string {
  if (!fp) return "Default";
  if (fp === "iOS" || fp === "QQ") return fp;
  if (fp === "qq") return "QQ";
  return fp.charAt(0).toUpperCase() + fp.slice(1);
}

function formatDefaultPort(schema?: OutboundTypeSchema): string {
  if (!schema || !schema.has_server || schema.default_port <= 0) return "";
  return String(schema.default_port);
}

export default function OutboundDrawer({
  outbound,
  existingOutbounds,
  outboundSchema,
  onSchemaLoaded,
  onSaved,
  onClose,
}: OutboundDrawerProps) {
  const { t } = useI18n();
  const isEdit = outbound !== null;
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const outboundRefs = outbound?.used_by ?? [];
  const outboundInUse = outboundRefs.length > 0;
  const outboundRefNames = formatRefNames(outboundRefs);
  const initCfg = useMemo(() => parseOutboundConfig(outbound?.config_json), [outbound?.config_json]);
  const initHeaders = useMemo<HeaderRow[]>(
    () => Object.entries(initCfg.ws_headers ?? {}).map(([key, value]) => ({ key, value })),
    [initCfg.ws_headers]
  );

  const [schema, setSchema] = useState<OutboundSchema | null>(outboundSchema);
  const [schemaLoading, setSchemaLoading] = useState(outboundSchema === null);
  const [schemaErr, setSchemaErr] = useState("");
  const [schemaErrHint, setSchemaErrHint] = useState("");

  const loadSchema = useCallback(async () => {
    setSchemaLoading(true);
    setSchemaErr("");
    setSchemaErrHint("");
    try {
      const loaded = await api.outboundSchemas();
      setSchema(loaded);
      onSchemaLoaded?.(loaded);
    } catch (e) {
      if (e instanceof ApiError) {
        setSchemaErr(e.message);
        setSchemaErrHint(e.hint);
      } else {
        setSchemaErr(t("outbound.schemaLoadErr"));
      }
    } finally {
      setSchemaLoading(false);
    }
  }, [onSchemaLoaded]);

  useEffect(() => {
    if (outboundSchema) {
      setSchema(outboundSchema);
      setSchemaLoading(false);
      setSchemaErr("");
      setSchemaErrHint("");
    }
  }, [outboundSchema]);

  useEffect(() => {
    if (!outboundSchema) {
      void loadSchema();
    }
  }, [outboundSchema, loadSchema]);

  const schemaMap = useMemo(() => {
    const m = new Map<OutboundType, OutboundTypeSchema>();
    for (const item of schema?.types ?? []) m.set(item.type, item);
    return m;
  }, [schema]);

  const initType: OutboundType = outbound?.type ?? outboundSchema?.types[0]?.type ?? "direct";
  const initTypeSchema = schemaMap.get(initType);

  const [name, setName] = useState(
    outbound?.name ?? nextSequentialName("out", existingOutbounds.map((o) => o.name))
  );
  const [type, setType] = useState<OutboundType>(initType);
  const enabled = outbound?.enabled ?? true;
  const [note, setNote] = useState(outbound?.note ?? "");

  const [server, setServer] = useState(outbound?.server ?? "");
  const [port, setPort] = useState(
    outbound && outbound.port > 0 ? String(outbound.port) : formatDefaultPort(initTypeSchema)
  );

  const [username, setUsername] = useState(initCfg.username ?? "");
  const [password, setPassword] = useState(initCfg.password ?? "");
  const [uuid, setUuid] = useState(initCfg.uuid ?? "");
  const [alterId, setAlterId] = useState(
    String(initCfg.alter_id ?? initTypeSchema?.default_alter_id ?? 0)
  );
  const [flow, setFlow] = useState(initCfg.flow ?? "");
  const [cipher, setCipher] = useState(
    initCfg.cipher ?? initTypeSchema?.ciphers?.[0] ?? outboundSchema?.ss_ciphers[0] ?? ""
  );

  const [transport, setTransport] = useState<"raw" | "quic" | "ws" | "grpc">(
    initCfg.transport?.type ?? initTypeSchema?.default_transport ?? "raw"
  );
  const [wsPath, setWsPath] = useState(initCfg.transport?.ws_path ?? "/");
  const [wsHeaders, setWsHeaders] = useState<HeaderRow[]>(initHeaders);
  const [grpcService, setGrpcService] = useState(initCfg.transport?.grpc_service_name ?? "");

  const [security, setSecurity] = useState<"none" | "tls" | "reality">(
    initCfg.security?.mode ?? initTypeSchema?.default_security ?? "none"
  );
  const [serverName, setServerName] = useState(
    initCfg.tls?.server_name ?? initCfg.security?.reality?.server_names?.[0] ?? ""
  );
  const [skipCertVerify, setSkipCertVerify] = useState(Boolean(initCfg.tls?.skip_cert_verify));
  const [clientFingerprint, setClientFingerprint] = useState(initCfg.tls?.client_fingerprint ?? "");
  const [alpnText, setAlpnText] = useState((initCfg.security?.alpn ?? []).join(", "));
  const [realityPubKey, setRealityPubKey] = useState(initCfg.security?.reality?.public_key ?? "");
  const [realityShortId, setRealityShortId] = useState(initCfg.security?.reality?.short_ids?.[0] ?? "");

  const [udp, setUdp] = useState<boolean>(initCfg.udp ?? initTypeSchema?.default_udp ?? true);
  const [interfaceName, setInterfaceName] = useState(initCfg.interface_name ?? "");
  const [routingMark, setRoutingMark] = useState(initCfg.routing_mark ? String(initCfg.routing_mark) : "");
  const [extraOptions, setExtraOptions] = useState<Record<string, unknown>>(() => ({
    ...(initCfg.options ?? {}),
  }));

  const hydratedRef = useRef(outboundSchema !== null);
  useEffect(() => {
    if (!schema || hydratedRef.current) return;
    hydratedRef.current = true;
    const active = schema.types.find((t) => t.type === type) ?? schema.types[0];
    if (!active) return;
    if (!isEdit) {
      setType(active.type);
      setPort(formatDefaultPort(active));
      setSecurity(active.default_security);
      setTransport(active.default_transport);
      setUdp(active.default_udp);
    }
    const activeCiphers = active.ciphers ?? schema.ss_ciphers;
    if (!cipher && activeCiphers.length > 0) {
      setCipher(activeCiphers[0]);
    }
  }, [schema, type, isEdit, cipher]);

  const [err, setErr] = useState("");
  const [errHint, setErrHint] = useState("");
  const [saving, setSaving] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importUri, setImportUri] = useState("");
  const [importBusy, setImportBusy] = useState(false);
  const [importErr, setImportErr] = useState("");
  const [importErrHint, setImportErrHint] = useState("");
  const [importWarnings, setImportWarnings] = useState<string[]>([]);
  const alertRef = useRef<HTMLDivElement>(null);
  const importBtnRef = useRef<HTMLButtonElement>(null);

  const closeImportModal = useCallback(() => {
    setImportOpen(false);
    requestAnimationFrame(() => importBtnRef.current?.focus());
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (importOpen) {
        if (!importBusy) closeImportModal();
        return;
      }
      onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, importOpen, importBusy, closeImportModal]);

  const showErr = (msg: string, hint = "") => {
    setErr(msg);
    setErrHint(hint);
    requestAnimationFrame(() => alertRef.current?.focus());
  };

  const activeSchema = schemaMap.get(type);
  const isLocalOnly = activeSchema ? !activeSchema.has_server : true;
  const supportsAuth = Boolean(activeSchema?.supports_auth);
  const requiresAuth = Boolean(activeSchema?.requires_auth);
  const supportsUUID = Boolean(activeSchema?.supports_uuid);
  const supportsAlterID = Boolean(activeSchema?.supports_alter_id);
  const supportsPassword = Boolean(activeSchema?.supports_password);
  const supportsCipher = Boolean(activeSchema?.supports_cipher);
  const supportsFlow = Boolean(activeSchema?.supports_flow);
  const supportsUDP = Boolean(activeSchema?.supports_udp);
  const supportsClientFingerprint = Boolean(activeSchema?.supports_client_fingerprint);
  const supportsALPN = Boolean(activeSchema?.supports_alpn);
  const transports = activeSchema?.transports ?? [];
  const securityModes = activeSchema?.security_modes ?? [];
  const flows = activeSchema?.flows ?? [];
  const supportsTransport = transports.length > 0;
  const supportsSecurity = securityModes.length > 0;
  const canUseFlow = supportsFlow && flows.length > 0 && transport === "raw" && security !== "none";
  const isSS2022 = supportsPassword && supportsCipher && cipher.startsWith("2022-");
  const isReferenced = (outbound?.used_by ?? []).length > 0;
  const ciphers = activeSchema?.ciphers ?? schema?.ss_ciphers ?? [];
  const fingerprints = schema?.fingerprints ?? [];
  const extraFields = activeSchema?.fields ?? [];
  const visibleExtraFields = useMemo(() => {
    if (type !== "hysteria2") return extraFields;
    const obfs = String(extraOptions.obfs ?? "");
    return extraFields.filter((f) => f.name !== "obfs_password" || obfs === "salamander");
  }, [type, extraFields, extraOptions.obfs]);

  const handleTypeChange = (nextType: OutboundType) => {
    const nextSchema = schemaMap.get(nextType);
    setType(nextType);
    setErr("");
    setErrHint("");
    setImportWarnings([]);
    if (!nextSchema) return;
    if (!isEdit) {
      setPort(formatDefaultPort(nextSchema));
    }
    setSecurity(nextSchema.default_security);
    setTransport(nextSchema.default_transport);
    if (
      nextSchema.supports_flow &&
      nextSchema.default_transport === "raw" &&
      nextSchema.default_security !== "none" &&
      (nextSchema.flows?.length ?? 0) > 0
    ) {
      setFlow(nextSchema.flows![0]);
    } else {
      setFlow("");
    }
    if (nextSchema.supports_cipher) {
      const nextCiphers = nextSchema.ciphers ?? schema?.ss_ciphers ?? [];
      if (nextCiphers.length > 0 && !nextCiphers.includes(cipher)) {
        setCipher(nextCiphers[0]);
      }
    }
    if (nextSchema.supports_alter_id) {
      setAlterId(String(nextSchema.default_alter_id ?? 0));
    }
    const nextExtra: Record<string, unknown> = {};
    for (const f of nextSchema.fields ?? []) {
      if (f.default !== undefined) nextExtra[f.name] = f.default;
    }
    setExtraOptions(nextExtra);
    setUdp(nextSchema.default_udp);
  };

  const handleTransportChange = (nextTr: "raw" | "quic" | "ws" | "grpc") => {
    setTransport(nextTr);
    if (nextTr !== "raw") {
      setFlow("");
    }
  };

  const handleSecurityChange = (nextSec: "none" | "tls" | "reality") => {
    setSecurity(nextSec);
    if (nextSec === "none") {
      setFlow("");
    }
  };

  const handleGenUUID = async () => {
    try {
      const res = await api.generate("uuid");
      setUuid(res.uuid || "");
    } catch (e) {
      showErr(e instanceof ApiError ? e.message : t("outbound.genUuidErr"));
    }
  };

  const handleGenSSPSK = async () => {
    try {
      const res = await api.generate("ss2022_psk", cipher);
      setPassword(res.psk || "");
    } catch (e) {
      showErr(e instanceof ApiError ? e.message : t("outbound.genKeyErr"));
    }
  };

  const applyParsedOutbound = (parsed: ParsedOutboundURI) => {
    const nextSchema = schemaMap.get(parsed.type);
    const cfg = parsed.config ?? {};
    if (parsed.name) setName(parsed.name);
    setType(parsed.type);
    setServer(parsed.server ?? "");
    setPort(parsed.port > 0 ? String(parsed.port) : formatDefaultPort(nextSchema));
    setUsername(cfg.username ?? "");
    setPassword(cfg.password ?? "");
    setUuid(cfg.uuid ?? "");
    setAlterId(String(cfg.alter_id ?? nextSchema?.default_alter_id ?? 0));
    setFlow(cfg.flow ?? "");
    setCipher(cfg.cipher ?? nextSchema?.ciphers?.[0] ?? schema?.ss_ciphers[0] ?? "");
    setTransport(cfg.transport?.type ?? nextSchema?.default_transport ?? "raw");
    setWsPath(cfg.transport?.ws_path ?? "/");
    setWsHeaders(Object.entries(cfg.ws_headers ?? {}).map(([key, value]) => ({ key, value })));
    setGrpcService(cfg.transport?.grpc_service_name ?? "");
    setSecurity(cfg.security?.mode ?? nextSchema?.default_security ?? "none");
    setServerName(cfg.tls?.server_name ?? cfg.security?.reality?.server_names?.[0] ?? "");
    setSkipCertVerify(Boolean(cfg.tls?.skip_cert_verify));
    setClientFingerprint(cfg.tls?.client_fingerprint ?? "");
    setAlpnText((cfg.security?.alpn ?? []).join(", "));
    setRealityPubKey(cfg.security?.reality?.public_key ?? "");
    setRealityShortId(cfg.security?.reality?.short_ids?.[0] ?? "");
    setUdp(cfg.udp ?? nextSchema?.default_udp ?? true);
    setExtraOptions({ ...(cfg.options ?? {}) });
    setImportWarnings(parsed.warnings ?? []);
    setErr("");
    setErrHint("");
  };

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (importBusy) return;
    setImportErr("");
    setImportErrHint("");
    if (/[\u0000-\u001f\u007f]/.test(importUri)) {
      setImportErr(t("outbound.importUriSingleLine"));
      return;
    }
    const trimmed = importUri.trim();
    if (!trimmed) {
      setImportErr(t("outbound.importUriRequired"));
      return;
    }
    setImportBusy(true);
    try {
      const parsed = await api.parseOutboundURI(trimmed);
      applyParsedOutbound(parsed);
      setImportUri("");
      closeImportModal();
    } catch (e2) {
      if (e2 instanceof ApiError) {
        setImportErr(e2.message);
        setImportErrHint(e2.hint);
      } else {
        setImportErr(t("outbound.importUriErr"));
      }
    } finally {
      setImportBusy(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeSchema) {
      showErr(t("outbound.schemaUnavailable"));
      return;
    }
    setErr("");
    setErrHint("");

    const nameErr = validateRouteName(name);
    if (nameErr === "required") {
      showErr(t("group.nameRequired"));
      return;
    }
    if (nameErr === "invalid_path") {
      showErr(t("routeName.invalidPath"));
      return;
    }
    if (nameErr === "invalid_chars") {
      showErr(t("routeName.invalidChars"));
      return;
    }
    if (nameErr === "reserved") {
      showErr(t("routeName.reserved", { name: name.trim() }), t("routeName.reservedHint"));
      return;
    }

    const markNum = routingMark.trim() === "" ? 0 : Number(routingMark);
    if (!Number.isInteger(markNum) || markNum < 0) {
      showErr(t("outbound.routingMarkErr"));
      return;
    }

    let parsedPort = 0;
    if (!isLocalOnly) {
      parsedPort = Number(port);
      if (!server.trim()) {
        showErr(t("outbound.serverRequired"));
        return;
      }
      if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
        showErr(t("outbound.portRangeErr"));
        return;
      }
    }

    const cfg: OutboundConfig = {
      ...(supportsUDP ? { udp } : {}),
      ...(interfaceName.trim() ? { interface_name: interfaceName.trim() } : {}),
      ...(markNum > 0 ? { routing_mark: markNum } : {}),
    };

    if (supportsAuth) {
      if (username.trim()) cfg.username = username.trim();
      if (password) cfg.password = password;
    }
    if (supportsUUID) {
      cfg.uuid = uuid.trim();
    }
    if (supportsAlterID) {
      const aidNum = alterId.trim() === "" ? 0 : Number(alterId);
      if (!Number.isInteger(aidNum) || aidNum < 0) {
        showErr(t("outbound.alterIdErr"));
        return;
      }
      cfg.alter_id = aidNum;
    }
    if (canUseFlow && flow) {
      cfg.flow = flow;
    }
    if (supportsPassword) {
      cfg.password = password;
    }
    if (supportsCipher) {
      cfg.cipher = cipher;
    }
    if (visibleExtraFields.length > 0) {
      const opts: Record<string, unknown> = {};
      for (const f of visibleExtraFields) {
        const rawVal = extraOptions[f.name] ?? f.default;
        if (f.type === "int") {
          const parsed = rawVal === "" || rawVal === undefined ? 0 : Number(rawVal);
          if (!Number.isInteger(parsed) || parsed < 0) {
            showErr(t("drawer.mustBeNonNegInt", { label: schemaFieldLabel(t, f, type) }));
            return;
          }
          opts[f.name] = parsed;
        } else if (f.type === "bool") {
          opts[f.name] = Boolean(rawVal);
        } else if (rawVal !== undefined && rawVal !== "") {
          opts[f.name] = rawVal;
        }
      }
      if (Object.keys(opts).length > 0) cfg.options = opts;
    }

    if (supportsTransport) {
      cfg.transport = {
        type: transport,
        ...(transport === "ws" ? { ws_path: wsPath.trim() } : {}),
        ...(transport === "grpc" ? { grpc_service_name: grpcService.trim() } : {}),
      };
      if (transport === "ws") {
        const hdrs: Record<string, string> = {};
        for (const row of wsHeaders) {
          const k = row.key.trim();
          const v = row.value.trim();
          if (k === "" && v === "") continue;
          if (k === "") {
            showErr(t("outbound.wsHeaderEmptyErr"));
            return;
          }
          hdrs[k] = v;
        }
        if (Object.keys(hdrs).length > 0) cfg.ws_headers = hdrs;
      }
    }

    if (supportsSecurity) {
      if (security === "reality") {
        cfg.security = {
          mode: "reality",
          reality: {
            public_key: realityPubKey.trim(),
            ...(realityShortId.trim() ? { short_ids: [realityShortId.trim()] } : {}),
            ...(serverName.trim() ? { server_names: [serverName.trim()] } : {}),
          },
        };
        cfg.tls = {
          ...(serverName.trim() ? { server_name: serverName.trim() } : {}),
          ...(supportsClientFingerprint && clientFingerprint ? { client_fingerprint: clientFingerprint } : {}),
        };
      } else if (security === "tls") {
        const alpnList = supportsALPN
          ? alpnText
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
        cfg.security = {
          mode: "tls",
          ...(alpnList.length > 0 ? { alpn: alpnList } : {}),
        };
        cfg.tls = {
          ...(serverName.trim() ? { server_name: serverName.trim() } : {}),
          skip_cert_verify: skipCertVerify,
          ...(supportsClientFingerprint && clientFingerprint ? { client_fingerprint: clientFingerprint } : {}),
        };
      } else {
        cfg.security = { mode: "none" };
      }
    }

    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        type,
        server: isLocalOnly ? "" : server.trim(),
        port: isLocalOnly ? 0 : parsedPort,
        config_json: JSON.stringify(cfg),
        enabled,
        note: note.trim(),
      };
      if (isEdit && outbound) {
        await api.updateOutbound(outbound.id, payload);
        await onSaved(t("outbound.updatedToast"));
      } else {
        await api.createOutbound(payload);
        await onSaved(t("outbound.createdToast"));
      }
    } catch (e) {
      if (e instanceof ApiError) {
        showErr(e.message, e.hint);
      } else {
        showErr(t("outbound.saveErr"));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
    <div
      className="backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="outbound-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !importOpen) onClose();
      }}
    >
      <form className="drawer" onSubmit={handleSubmit} aria-busy={saving || schemaLoading}>
        <div className="drawer-head">
          <strong id="outbound-drawer-title" style={{ fontSize: 15 }}>
            {isEdit ? t("outbound.editTitle", { name: outbound?.name ?? "" }) : t("outbound.newTitle")}
          </strong>
          <button type="button" className="btn btn-secondary btn-xs" onClick={onClose}>
            {t("common.close")}
          </button>
        </div>

        <div className="drawer-body stack">
          {schemaErr && (
            <div className="banner banner-danger" role="alert">
              <div className="banner-text">
                <div>{schemaErr}</div>
                {schemaErrHint && <div className="banner-hint">{schemaErrHint}</div>}
              </div>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => void loadSchema()}>
                {t("drawer.retry")}
              </button>
            </div>
          )}

          {schemaLoading && !schema && (
            <div className="tray">
              <div className="tray-body pad muted text-sm">{t("outbound.schemaLoading")}</div>
            </div>
          )}

          {err && (
            <div ref={alertRef} tabIndex={-1} className="banner banner-danger" role="alert">
              <div className="banner-text">
                <div>{err}</div>
                {errHint && <div className="banner-hint">{errHint}</div>}
              </div>
            </div>
          )}

          {importWarnings.length > 0 && (
            <div className="banner banner-warn" role="status">
              <div className="banner-text">
                <div style={{ fontWeight: 600 }}>{t("outbound.importWarningsTitle")}</div>
                <ul className="outbound-warnings-list">
                  {importWarnings.map((w, idx) => (
                    <li key={idx}>{w}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {schema && activeSchema && (
            <>
              {!isEdit && (
                <div className="tray">
                  <div className="tray-body pad row-between outbound-import-row">
                    <div className="outbound-import-meta">
                      <div style={{ fontWeight: 550, fontSize: 13 }}>{t("outbound.importUriTitle")}</div>
                      <div className="text-xs muted outbound-import-desc">{t("outbound.importUriDesc")}</div>
                    </div>
                    <button
                      ref={importBtnRef}
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={saving}
                      onClick={() => {
                        setImportUri("");
                        setImportErr("");
                        setImportErrHint("");
                        setImportOpen(true);
                      }}
                    >
                      {t("outbound.importUriBtn")}
                    </button>
                  </div>
                </div>
              )}

              <div className="tray">
                <div className="tray-head">{t("drawer.base")}</div>
                <div className="tray-body pad stack">
                  <div className="grid-2">
                    <div className="field">
                      <label htmlFor="ob-name">{t("common.name")}</label>
                      <input
                        id="ob-name"
                        type="text"
                        required
                        disabled={isReferenced}
                        autoFocus={!isEdit}
                        onFocus={(e) => e.target.select()}
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        placeholder="out-1"
                      />
                      {isReferenced && (
                        <span className="field-hint">
                          {t("outbound.renameBlocked", { names: (outbound?.used_by ?? []).map((r) => r.name).join(", ") })}
                        </span>
                      )}
                    </div>
                    <div className="field">
                      <label htmlFor="ob-type">{t("common.type")}</label>
                      <div className="row-nowrap" style={{ gap: 8 }}>
                        <ProtocolIcon protocol={type} size={15} />
                        <select
                          id="ob-type"
                          style={{ flex: 1, minWidth: 0 }}
                          value={type}
                          onChange={(e) => handleTypeChange(e.target.value as OutboundType)}
                        >
                          {schema.types.map((item) => (
                            <option key={item.type} value={item.type}>
                              {item.label}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>
                  </div>
                  <div className="field">
                    <label htmlFor="ob-note">{t("app.note")}</label>
                    <input
                      id="ob-note"
                      type="text"
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      placeholder={t("app.optional")}
                    />
                  </div>
                </div>
              </div>

              {!isLocalOnly && (
                <div className="tray">
                  <div className="tray-head">{t("outbound.serverAuth")}</div>
                  <div className="tray-body pad stack">
                    <div className="grid-2">
                      <div className="field">
                        <label htmlFor="ob-server">{t("outbound.server")}</label>
                        <input
                          id="ob-server"
                          type="text"
                          required
                          value={server}
                          onChange={(e) => setServer(e.target.value)}
                          placeholder="example.com"
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="ob-port">{t("outbound.port")}</label>
                        <input
                          id="ob-port"
                          type="number"
                          min={1}
                          max={65535}
                          step={1}
                          required
                          value={port}
                          onChange={(e) => setPort(e.target.value)}
                          placeholder={formatDefaultPort(activeSchema) || "443"}
                        />
                      </div>
                    </div>

                    {supportsAuth && (
                      <div className="grid-2">
                        <div className="field">
                          <label htmlFor="ob-user">{t("outbound.username")}</label>
                          <input
                            id="ob-user"
                            type="text"
                            autoComplete="off"
                            required={requiresAuth}
                            value={username}
                            onChange={(e) => setUsername(e.target.value)}
                            placeholder={requiresAuth ? t("drawer.required") : t("app.optional")}
                          />
                        </div>
                        <div className="field">
                          <label htmlFor="ob-pass">{t("outbound.password")}</label>
                          <input
                            id="ob-pass"
                            type="password"
                            autoComplete="new-password"
                            required={requiresAuth}
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder={requiresAuth ? t("drawer.required") : t("app.optional")}
                          />
                        </div>
                      </div>
                    )}

                    {visibleExtraFields.length > 0 && (
                      <SchemaFields
                        fields={visibleExtraFields}
                        values={extraOptions}
                        idPrefix="ob-opt"
                        proto={type}
                        onChange={(fieldName, value) =>
                          setExtraOptions((prev) =>
                            fieldName === "obfs" && value !== "salamander"
                              ? { ...prev, [fieldName]: value, obfs_password: "" }
                              : { ...prev, [fieldName]: value }
                          )
                        }
                      />
                    )}

                    {supportsUUID && (
                      <div className="field">
                        <label htmlFor="ob-uuid">UUID</label>
                        <div className="input-with-btn">
                          <input
                            id="ob-uuid"
                            type="text"
                            className="mono"
                            required
                            value={uuid}
                            onChange={(e) => setUuid(e.target.value)}
                            placeholder="00000000-0000-4000-8000-000000000000"
                          />
                          <button type="button" className="btn btn-secondary btn-sm" onClick={handleGenUUID}>
                            {t("drawer.generate")}
                          </button>
                        </div>
                      </div>
                    )}

                    {supportsAlterID && (
                      <div className="field">
                        <label htmlFor="ob-alter-id">{t("outbound.alterId")}</label>
                        <input
                          id="ob-alter-id"
                          type="number"
                          min={0}
                          step={1}
                          value={alterId}
                          onChange={(e) => setAlterId(e.target.value)}
                          placeholder="0"
                        />
                        <span className="field-hint">
                          {t("outbound.alterIdHint")}
                        </span>
                      </div>
                    )}

                    {canUseFlow && (
                      <div className="field">
                        <label htmlFor="ob-flow">{t("inbound.flow")}</label>
                        <select id="ob-flow" value={flow} onChange={(e) => setFlow(e.target.value)}>
                          <option value="">{t("drawer.none")}</option>
                          {flows.map((f) => (
                            <option key={f} value={f}>
                              {f}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    {supportsCipher && (
                      <div className="field">
                        <label htmlFor="ob-ss-cipher">{t("inbound.cipher")}</label>
                        <select id="ob-ss-cipher" value={cipher} onChange={(e) => setCipher(e.target.value)}>
                          {ciphers.map((c) => (
                            <option key={c} value={c}>
                              {c}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    {supportsPassword && !supportsCipher && (
                      <div className="field">
                        <label htmlFor="ob-password">{t("outbound.password")}</label>
                        <input
                          id="ob-password"
                          type="password"
                          autoComplete="new-password"
                          required
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                        />
                      </div>
                    )}

                    {supportsPassword && supportsCipher && (
                      <div className="field">
                        <label htmlFor="ob-ss-pw">{isSS2022 ? t("outbound.base64Key") : t("outbound.password")}</label>
                        <div className="input-with-btn">
                          <input
                            id="ob-ss-pw"
                            autoComplete="off"
                            type="text"
                            className="mono"
                            required
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder={isSS2022 ? t("outbound.ssKeyPlaceholder") : t("outbound.password")}
                          />
                          {isSS2022 && (
                            <button type="button" className="btn btn-secondary btn-sm" onClick={handleGenSSPSK}>
                              {t("drawer.generate")}
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}

              {supportsTransport && (
                <div className="tray">
                  <div className="tray-head">{t("drawer.transport")}</div>
                  <div className="tray-body pad stack">
                    <div
                      className="seg-tabs"
                      role="tablist"
                      aria-label={t("drawer.transport")}
                    >
                      {transports.map((tr) => (
                        <button
                          key={tr}
                          type="button"
                          role="tab"
                          aria-selected={transport === tr}
                          className={`seg-tab ${transport === tr ? "is-active" : ""}`}
                          onClick={() => handleTransportChange(tr)}
                        >
                          {TRANSPORT_LABELS[tr] ?? tr.toUpperCase()}
                        </button>
                      ))}
                    </div>

                    {transport === "ws" && (
                      <>
                        <div className="field">
                          <label htmlFor="ob-ws-path">{t("outbound.path")}</label>
                          <input
                            id="ob-ws-path"
                            type="text"
                            required
                            className="mono"
                            value={wsPath}
                            onChange={(e) => setWsPath(e.target.value)}
                            placeholder="/ws"
                          />
                        </div>
                        <div className="field">
                          <div className="row-between">
                            <span className="field-label">{t("outbound.headers")}</span>
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => setWsHeaders((rows) => [...rows, { key: "", value: "" }])}
                            >
                              {t("outbound.addHeader")}
                            </button>
                          </div>
                          {wsHeaders.length > 0 && (
                            <div className="stack" style={{ gap: 6 }}>
                              {wsHeaders.map((row, idx) => (
                                <div key={idx} className="ws-header-row">
                                  <input
                                    type="text"
                                    placeholder="Host"
                                    value={row.key}
                                    onChange={(e) =>
                                      setWsHeaders((rows) =>
                                        rows.map((r, i) => (i === idx ? { ...r, key: e.target.value } : r))
                                      )
                                    }
                                  />
                                  <input
                                    type="text"
                                    placeholder="cdn.example.com"
                                    value={row.value}
                                    onChange={(e) =>
                                      setWsHeaders((rows) =>
                                        rows.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r))
                                      )
                                    }
                                  />
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-xs"
                                    onClick={() => setWsHeaders((rows) => rows.filter((_, i) => i !== idx))}
                                  >
                                    {t("drawer.remove")}
                                  </button>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      </>
                    )}

                    {transport === "grpc" && (
                      <div className="field">
                        <label htmlFor="ob-grpc-svc">{t("outbound.serviceName")}</label>
                        <input
                          id="ob-grpc-svc"
                          type="text"
                          required
                          className="mono"
                          value={grpcService}
                          onChange={(e) => setGrpcService(e.target.value)}
                          placeholder="GunService"
                        />
                      </div>
                    )}
                  </div>
                </div>
              )}

              {supportsSecurity && (
                <div className="tray">
                  <div className="tray-head">
                    {t("drawer.security")} · {SECURITY_LABELS[security] ?? security}
                  </div>
                  <div className="tray-body pad stack">
                    <div
                      className="seg-tabs"
                      role="tablist"
                      aria-label={t("drawer.securityModeAria")}
                    >
                      {securityModes.map((m) => (
                        <button
                          key={m}
                          type="button"
                          role="tab"
                          aria-selected={security === m}
                          className={`seg-tab ${security === m ? "is-active" : ""}`}
                          onClick={() => handleSecurityChange(m)}
                        >
                          {m === "none" ? t("drawer.none") : (SECURITY_LABELS[m] ?? m)}
                        </button>
                      ))}
                    </div>

                    {security === "reality" && (
                      <>
                        <div className="field">
                          <label htmlFor="ob-reality-pub">{t("outbound.publicKey")}</label>
                          <input
                            id="ob-reality-pub"
                            type="text"
                            required
                            className="mono"
                            value={realityPubKey}
                            onChange={(e) => setRealityPubKey(e.target.value)}
                            placeholder={t("outbound.realityPubPlaceholder")}
                          />
                        </div>
                        <div className="grid-2">
                          <div className="field">
                            <label htmlFor="ob-reality-sid">{t("inbound.shortId")}</label>
                            <input
                              id="ob-reality-sid"
                              type="text"
                              className="mono"
                              value={realityShortId}
                              onChange={(e) => setRealityShortId(e.target.value)}
                              placeholder={t("outbound.shortIdPlaceholder")}
                            />
                          </div>
                          <div className="field">
                            <label htmlFor="ob-reality-sni">{t("inbound.sni")}</label>
                            <input
                              id="ob-reality-sni"
                              type="text"
                              value={serverName}
                              onChange={(e) => setServerName(e.target.value)}
                              placeholder="www.microsoft.com"
                            />
                          </div>
                        </div>
                        {supportsClientFingerprint && (
                          <ClientFingerprintField
                            id="ob-reality-fp"
                            value={clientFingerprint}
                            fingerprints={fingerprints}
                            formatLabel={formatFingerprintLabel}
                            onChange={setClientFingerprint}
                          />
                        )}
                      </>
                    )}

                    {security === "tls" && (
                      <>
                        <div className="field">
                          <label htmlFor="ob-tls-sni">{t("inbound.sni")}</label>
                          <input
                            id="ob-tls-sni"
                            type="text"
                            value={serverName}
                            onChange={(e) => setServerName(e.target.value)}
                            placeholder={t("outbound.sniPlaceholder")}
                          />
                        </div>
                        {supportsClientFingerprint && (
                          <ClientFingerprintField
                            id="ob-tls-fp"
                            value={clientFingerprint}
                            fingerprints={fingerprints}
                            formatLabel={formatFingerprintLabel}
                            onChange={setClientFingerprint}
                          />
                        )}
                        {supportsALPN && (
                          <div className="field">
                            <label htmlFor="ob-tls-alpn">ALPN</label>
                            <input
                              id="ob-tls-alpn"
                              type="text"
                              className="mono"
                              value={alpnText}
                              onChange={(e) => setAlpnText(e.target.value)}
                              placeholder={t("outbound.alpnPlaceholder")}
                            />
                          </div>
                        )}
                        <label className="check">
                          <input
                            type="checkbox"
                            checked={skipCertVerify}
                            onChange={(e) => setSkipCertVerify(e.target.checked)}
                          />
                          <span>{t("outbound.skipCertVerify")}</span>
                        </label>
                      </>
                    )}
                  </div>
                </div>
              )}

              <div className="tray">
                <div className="tray-head">{t("drawer.advanced")}</div>
                <div className="tray-body pad stack">
                  {supportsUDP && (
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={udp}
                        onChange={(e) => setUdp(e.target.checked)}
                      />
                      <span>{t("outbound.allowUdpRelay")}</span>
                    </label>
                  )}
                  <div className="grid-2">
                    <div className="field">
                      <label htmlFor="ob-iface">{t("outbound.interfaceName")}</label>
                      <input
                        id="ob-iface"
                        type="text"
                        className="mono"
                        value={interfaceName}
                        onChange={(e) => setInterfaceName(e.target.value)}
                        placeholder={t("outbound.interfacePlaceholder")}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="ob-mark">{t("outbound.routingMark")}</label>
                      <input
                        id="ob-mark"
                        type="number"
                        min={0}
                        step={1}
                        value={routingMark}
                        onChange={(e) => setRoutingMark(e.target.value)}
                        placeholder={t("app.optional")}
                      />
                    </div>
                  </div>
                </div>
              </div>
            </>
          )}
        </div>

        <div className={`drawer-foot${isEdit ? " is-split" : ""}`}>
          {isEdit && outbound && (
            <div className="drawer-foot-group">
              {confirmDelete ? (
                <>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={saving || deleting}
                    onClick={async () => {
                      setDeleting(true);
                      setErr("");
                      setErrHint("");
                      try {
                        await api.deleteOutbound(outbound.id);
                        await onSaved(t("outbounds.deletedToast"));
                      } catch (e) {
                        if (e instanceof ApiError) {
                          setErr(e.message);
                          setErrHint(e.hint);
                        } else {
                          setErr(t("outbounds.deleteErr"));
                          setErrHint("");
                        }
                      } finally {
                        setDeleting(false);
                        setConfirmDelete(false);
                      }
                    }}
                  >
                    {t("common.confirm")}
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
                  disabled={saving || deleting || outboundInUse}
                  title={outboundInUse ? t("usage.referencedBy", { names: outboundRefNames }) : t("outbounds.deleteTitle")}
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
            <button type="submit" className="btn btn-primary" disabled={saving || deleting || !activeSchema}>
              {saving ? t("rules.saving") : isEdit ? t("drawer.saveChanges") : t("outbound.createBtn")}
            </button>
          </div>
        </div>
      </form>
    </div>

    {importOpen && (
      <div
        className="backdrop is-center"
        style={{ zIndex: 960 }}
        role="dialog"
        aria-modal="true"
        aria-labelledby="outbound-import-title"
        onClick={(e) => {
          if (e.target === e.currentTarget && !importBusy) closeImportModal();
        }}
      >
        <form
          className="tray modal-tray"
          style={{ maxWidth: 440 }}
          onSubmit={handleImportSubmit}
          aria-busy={importBusy}
        >
          <div className="tray-head">
            <span id="outbound-import-title">{t("outbound.importModalTitle")}</span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              disabled={importBusy}
              onClick={closeImportModal}
            >
              {t("common.close")}
            </button>
          </div>
          <div className="tray-body pad stack">
            {importErr && (
              <div className="banner banner-danger" role="alert">
                <div className="banner-text">
                  <div>{importErr}</div>
                  {importErrHint && <div className="banner-hint">{importErrHint}</div>}
                </div>
              </div>
            )}
            <div className="field">
              <label htmlFor="ob-import-uri">{t("outbound.importUriLabel")}</label>
              <input
                id="ob-import-uri"
                type="text"
                className="mono"
                autoFocus
                autoComplete="off"
                spellCheck={false}
                placeholder={t("outbound.importUriPlaceholder")}
                value={importUri}
                onChange={(e) => {
                  setImportUri(e.target.value);
                  if (importErr) {
                    setImportErr("");
                    setImportErrHint("");
                  }
                }}
              />
              <span className="field-hint">{t("outbound.importUriDesc")}</span>
            </div>
            <div className="drawer-foot-group" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={importBusy}
                onClick={closeImportModal}
              >
                {t("common.cancel")}
              </button>
              <button type="submit" className="btn btn-primary" disabled={importBusy}>
                {importBusy ? t("outbound.importUriParsing") : t("outbound.importUriAction")}
              </button>
            </div>
          </div>
        </form>
      </div>
    )}
    </>
  );
}
