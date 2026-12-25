import { useEffect, useMemo, useRef, useState } from "react";
import { GRPCServiceNameField, WSPathField } from "./TransportSecurityFields";
import {
  api,
  ApiError,
  Certificate,
  Inbound,
  Outbound,
  ProtocolMeta,
  ProtocolType,
  RealityTargetResult,
  RealityTargetScanReport,
} from "./api";
import CertificatePicker from "./CertificatePicker";
import SchemaFields, { schemaFieldLabel } from "./SchemaFields";
import ProtocolIcon from "./ProtocolIcon";
import { INBOUND_PREFIX, nextSequentialName } from "./naming";
import { PROTOCOL_LABELS, PROTOCOL_TRANSPORT, randomFreePort, SECURITY_LABELS, suggestDefaultPort, TRANSPORT_LABELS } from "./protocols";
import { formatRefNames } from "./usage";
import { useI18n } from "./i18n";

interface InboundDrawerProps {
  inbound: Inbound | null;
  existingInbounds: Inbound[];
  protocolMetas: ProtocolMeta[];
  certs: Certificate[];
  publicHost?: string;
  defaultListen?: string;
  detectedIPs?: { ipv4: string[]; ipv6: string[] } | null;
  onCertsChanged: () => Promise<void>;
  onManageCerts: () => void;
  onSaved: (msg: string) => Promise<void>;
  onClose: () => void;
}

type Hy2Mode = "none" | "obfs" | "masquerade";

interface DecodedInbound {
  securityMode: "none" | "tls" | "reality";
  alpn: string[];
  dest: string;
  sni: string;
  privKey: string;
  pubKey: string;
  shortId: string;
  transportType: "raw" | "quic" | "ws" | "grpc";
  wsPath: string;
  grpcServiceName: string;
  flow: string;
  hy2Up: string;
  hy2Down: string;
  hy2IgnoreClientBW: boolean;
  hy2Mode: Hy2Mode;
  hy2ObfsPw: string;
  hy2Masq: string;
  tuicCC: string;
  ssCipher: string;
  ssPSK: string;
  ssUDP: boolean;
  socks5UDP: boolean;
  anytlsPaddingScheme: string;
  rawOptions: Record<string, unknown>;
}

function decodeInboundConfig(proto: ProtocolType, raw?: string): DecodedInbound {
  let obj: Record<string, unknown> = {};
  if (raw) {
    try {
      obj = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      obj = {};
    }
  }

  const isV2 = obj.schema_version === 2;
  const sec = isV2 ? ((obj.security ?? {}) as Record<string, unknown>) : {};
  const tr = isV2 ? ((obj.transport ?? {}) as Record<string, unknown>) : {};
  const opts = isV2 ? ((obj.options ?? {}) as Record<string, unknown>) : obj;
  const reality = isV2
    ? ((sec.reality ?? {}) as Record<string, unknown>)
    : obj;

  const alpnArr = isV2
    ? (Array.isArray(sec.alpn) ? sec.alpn : [])
    : (Array.isArray(obj.alpn) ? obj.alpn : []);

  const hy2Mode: Hy2Mode =
    opts.obfs === "salamander" ? "obfs" : opts.masquerade ? "masquerade" : "none";

  const defaultSec: "none" | "tls" | "reality" =
    proto === "vless" ? "reality" : proto === "shadowsocks" || proto === "socks5" || proto === "http" ? "none" : "tls";
  const defaultTr: "raw" | "quic" | "ws" | "grpc" =
    proto === "hysteria2" || proto === "tuic" ? "quic" : "raw";

  return {
    securityMode: (sec.mode as "none" | "tls" | "reality") || defaultSec,
    alpn: alpnArr.length > 0 ? alpnArr.map(String) : proto === "hysteria2" || proto === "tuic" ? ["h3"] : [],
    dest: String(reality.dest ?? ""),
    sni: Array.isArray(reality.server_names) ? String(reality.server_names[0] ?? "") : "",
    privKey: String(reality.private_key ?? ""),
    pubKey: String(reality.public_key ?? ""),
    shortId: Array.isArray(reality.short_ids) ? String(reality.short_ids[0] ?? "") : "",
    transportType: (tr.type as "raw" | "quic" | "ws" | "grpc") || defaultTr,
    wsPath: String(tr.ws_path ?? "/"),
    grpcServiceName: String(tr.grpc_service_name ?? "GunService"),
    flow: String(opts.flow ?? ""),
    hy2Up: Number(opts.up) > 0 ? String(opts.up) : "",
    hy2Down: Number(opts.down) > 0 ? String(opts.down) : "",
    hy2IgnoreClientBW: Boolean(opts.ignore_client_bandwidth),
    hy2Mode,
    hy2ObfsPw: String(opts.obfs_password ?? ""),
    hy2Masq: String(opts.masquerade ?? ""),
    tuicCC: String(opts.congestion_controller ?? "bbr"),
    ssCipher: String(opts.cipher ?? ""),
    ssPSK: String(opts.server_psk ?? ""),
    ssUDP: opts.udp !== false,
    socks5UDP: opts.udp !== false,
    anytlsPaddingScheme: String(opts.padding_scheme ?? ""),
    rawOptions: opts,
  };
}

function generateRandomHex(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

function firstValidCertId(certs: Certificate[]): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const valid = certs.find((c) => c.expires_at > nowSec);
  return valid ? String(valid.id) : "";
}

export default function InboundDrawer({
  inbound,
  existingInbounds,
  protocolMetas,
  certs,
  publicHost,
  defaultListen,
  detectedIPs,
  onCertsChanged,
  onManageCerts,
  onSaved,
  onClose,
}: InboundDrawerProps) {
  const { t } = useI18n();
  const isEdit = Boolean(inbound);
  const initialProto: ProtocolType = inbound?.protocol ?? protocolMetas[0]?.name ?? "vless";
  const initial = useMemo(() => decodeInboundConfig(initialProto, inbound?.config_json), [inbound, initialProto]);

  const metaMap = useMemo(() => {
    const m = new Map<ProtocolType, ProtocolMeta>();
    for (const item of protocolMetas) m.set(item.name, item);
    return m;
  }, [protocolMetas]);

  const existingNames = useMemo(() => existingInbounds.map((i) => i.name), [existingInbounds]);
  const [name, setName] = useState(() =>
    inbound ? inbound.name : nextSequentialName(INBOUND_PREFIX[initialProto], existingInbounds.map((i) => i.name))
  );
  const [nameDirty, setNameDirty] = useState(isEdit);
  const [proto, setProto] = useState<ProtocolType>(initialProto);
  const fallbackListen = defaultListen?.trim() || "::";
  const [listen, setListen] = useState(inbound?.listen ?? fallbackListen);
  const listenSuggestions = useMemo(() => {
    const out: string[] = [];
    const push = (v: string) => {
      const s = v.trim();
      if (s && !out.includes(s)) out.push(s);
    };
    push("::");
    push("0.0.0.0");
    for (const ip of detectedIPs?.ipv4 ?? []) push(ip);
    for (const ip of detectedIPs?.ipv6 ?? []) push(ip);
    return out;
  }, [detectedIPs]);
  const [port, setPort] = useState(() =>
    inbound
      ? (inbound.port_spec || String(inbound.port))
      : String(suggestDefaultPort(metaMap.get(initialProto), initialProto, existingInbounds))
  );
  const [portDirty, setPortDirty] = useState(isEdit);
  const portDirtyRef = useRef(isEdit);
  portDirtyRef.current = portDirty;
  const suggestPortSeqRef = useRef(0);
  const [suggestingPort, setSuggestingPort] = useState(false);
  const enabled = inbound?.enabled ?? true;
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const inboundRefs = inbound?.used_by ?? [];
  const inboundInUse = inboundRefs.length > 0;
  const inboundRefNames = formatRefNames(inboundRefs);

  const activeMeta = metaMap.get(proto);
  const caps = activeMeta?.capabilities;
  const label = activeMeta?.label ?? PROTOCOL_LABELS[proto];
  const network = caps?.network ?? PROTOCOL_TRANSPORT[proto];
  const supportsPortRange = caps?.supports_port_range ?? proto === "hysteria2";
  const securityModes = caps?.security_modes ?? (proto === "vless" ? ["reality", "tls", "none"] : proto === "shadowsocks" ? ["none"] : ["tls"]);
  const transports = caps?.transports ?? (proto === "vless" ? ["raw", "ws", "grpc"] : proto === "hysteria2" || proto === "tuic" ? ["quic"] : ["raw"]);

  const [securityMode, setSecurityMode] = useState<"none" | "tls" | "reality">(initial.securityMode);
  const [transportType, setTransportType] = useState<"raw" | "quic" | "ws" | "grpc">(initial.transportType);
  const [wsPath, setWSPath] = useState(initial.wsPath);
  const [grpcServiceName, setGRPCServiceName] = useState(initial.grpcServiceName);
  const [alpn, setALPN] = useState<string[]>(initial.alpn);

  const [dest, setDest] = useState(initial.dest);
  const [sni, setSni] = useState(initial.sni);
  const [realityChecking, setRealityChecking] = useState(false);
  const [realityReport, setRealityReport] = useState<RealityTargetScanReport | null>(null);
  const [realityCandidates, setRealityCandidates] = useState<RealityTargetResult[]>([]);
  const [realitySelected, setRealitySelected] = useState<RealityTargetResult | null>(null);
  const [realityError, setRealityError] = useState("");
  const realityAutoScannedRef = useRef(false);
  const realityLastAutoSNIRef = useRef("");
  const realityAbortRef = useRef<AbortController | null>(null);
  const realitySeqRef = useRef(0);
  const realitySnapshotRef = useRef({ proto, securityMode, dest, sni });
  realitySnapshotRef.current = { proto, securityMode, dest, sni };

  const [privKey, setPrivKey] = useState(initial.privKey);
  const [pubKey, setPubKey] = useState(initial.pubKey);
  const [showPriv, setShowPriv] = useState(false);
  const [shortId, setShortId] = useState(initial.shortId);

  const [certId, setCertId] = useState<string>(
    inbound?.cert_id ? String(inbound.cert_id) : firstValidCertId(certs)
  );

  const vlessFlowField = metaMap.get("vless")?.schema?.find((f) => f.name === "flow");
  const vlessFlowOptions = vlessFlowField?.options ?? [];
  const vlessDefaultFlow =
    typeof vlessFlowField?.default === "string" ? vlessFlowField.default : (vlessFlowOptions[0] ?? "");
  const [flow, setFlow] = useState(() =>
    typeof initial.rawOptions.flow === "string" ? initial.rawOptions.flow : vlessDefaultFlow
  );
  const [hy2Mode, setHy2Mode] = useState<Hy2Mode>(initial.hy2Mode);
  const [hy2Up, setHy2Up] = useState(initial.hy2Up);
  const [hy2Down, setHy2Down] = useState(initial.hy2Down);
  const [hy2IgnoreClientBW, setHy2IgnoreClientBW] = useState(initial.hy2IgnoreClientBW);
  const [hy2ObfsPw, setHy2ObfsPw] = useState(initial.hy2ObfsPw);
  const [hy2Masq, setHy2Masq] = useState(initial.hy2Masq);
  const [tuicCC, setTuicCC] = useState(initial.tuicCC);
  const ssCipherField = metaMap.get("shadowsocks")?.schema?.find((f) => f.name === "cipher");
  const ssCipherOptions = ssCipherField?.options ?? [];
  const ssDefaultCipher =
    typeof ssCipherField?.default === "string" && ssCipherField.default
      ? ssCipherField.default
      : (ssCipherOptions[0] ?? "");

  const [ssCipher, setSsCipher] = useState(() => initial.ssCipher || ssDefaultCipher);
  const [ssPSK, setSsPSK] = useState(initial.ssPSK);
  const [ssUDP, setSsUDP] = useState(initial.ssUDP);
  const [socks5UDP, setSocks5UDP] = useState(initial.socks5UDP);
  const [anytlsPaddingScheme, setAnytlsPaddingScheme] = useState(initial.anytlsPaddingScheme);
  const [genericOptions, setGenericOptions] = useState<Record<string, unknown>>(() => {
    const base: Record<string, unknown> = { ...initial.rawOptions };
    if (!isEdit) {
      const defOpts = metaMap.get(initialProto)?.defaults?.options;
      if (defOpts && typeof defOpts === "object") {
        Object.assign(base, defOpts as Record<string, unknown>);
      }
      if (initialProto === "snell") {
        base.psk = generateRandomHex(16);
      }
    }
    return base;
  });

  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [errorHint, setErrorHint] = useState("");
  const [errorCode, setErrorCode] = useState("");
  const alertRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const cancelRealityCheck = () => {
    realitySeqRef.current += 1;
    if (realityAbortRef.current) {
      realityAbortRef.current.abort();
      realityAbortRef.current = null;
    }
    setRealityChecking(false);
  };

  useEffect(() => {
    return () => {
      realitySeqRef.current += 1;
      realityAbortRef.current?.abort();
      realityAbortRef.current = null;
    };
  }, []);

  const applyRealityCandidate = (cand: RealityTargetResult) => {
    setDest(cand.dest);
    setSni(cand.host);
    realityLastAutoSNIRef.current = cand.host;
    setRealitySelected(cand);
    setRealityError("");
  };

  const runRealityCheck = async (mode: "auto" | "manual", excludeDest?: string) => {
    cancelRealityCheck();
    const seq = ++realitySeqRef.current;
    const ctrl = new AbortController();
    realityAbortRef.current = ctrl;
    setRealityChecking(true);
    setRealityError("");
    try {
      const report = await api.checkRealityTargets(ctrl.signal);
      if (realitySeqRef.current !== seq || ctrl.signal.aborted) return;
      if (realitySnapshotRef.current.securityMode !== "reality") return;

      setRealityReport(report);
      const eligible = report.candidates ?? [];
      setRealityCandidates(eligible);

      let chosen: RealityTargetResult | null = null;
      if (excludeDest) {
        const pool = eligible.filter((c) => c.dest !== excludeDest);
        if (pool.length > 0) {
          chosen = pool[Math.floor(Math.random() * pool.length)] ?? null;
        }
      }
      if (!chosen) {
        chosen = report.selected ?? eligible[0] ?? null;
      }

      if (!chosen) {
        setRealitySelected(null);
        setRealityError(t("inbound.realityNoTargets"));
        return;
      }

      if (
        mode === "auto" &&
        (realitySnapshotRef.current.dest.trim() !== "" || realitySnapshotRef.current.sni.trim() !== "")
      ) {
        return;
      }
      applyRealityCandidate(chosen);
    } catch (e) {
      if (ctrl.signal.aborted || (e instanceof DOMException && e.name === "AbortError")) return;
      if (realitySeqRef.current !== seq) return;
      if (realitySnapshotRef.current.securityMode !== "reality") return;
      setRealitySelected(null);
      if (e instanceof ApiError && e.status === 429) {
        setRealityError(t("inbound.realityScanBusy"));
      } else {
        setRealityError(t("inbound.realityScanFailed"));
      }
    } finally {
      if (realitySeqRef.current === seq) {
        realityAbortRef.current = null;
        setRealityChecking(false);
      }
    }
  };

  const handleTryAnotherTarget = () => {
    const currentDest = dest.trim();
    const pool = realityCandidates.filter((c) => c.dest !== currentDest);
    if (pool.length > 0) {
      const picked = pool[Math.floor(Math.random() * pool.length)];
      if (picked) {
        applyRealityCandidate(picked);
        return;
      }
    }
    void runRealityCheck("manual", currentDest || undefined);
  };

  const handleDestChange = (nextDest: string) => {
    cancelRealityCheck();
    setDest(nextDest);
    if (realityLastAutoSNIRef.current && sni === realityLastAutoSNIRef.current) {
      setSni("");
      realityLastAutoSNIRef.current = "";
    }
    if (realitySelected && nextDest.trim() !== realitySelected.dest) {
      setRealitySelected(null);
    }
  };

  const handleSniChange = (nextSni: string) => {
    setSni(nextSni);
    if (nextSni !== realityLastAutoSNIRef.current) {
      realityLastAutoSNIRef.current = "";
    }
  };

  const showErr = (e: unknown) => {
    if (e instanceof ApiError) {
      setErrorCode(e.code);
      setErrorMsg(e.message);
      setErrorHint(e.hint);
    } else {
      setErrorCode("error");
      setErrorMsg(e instanceof Error ? e.message : t("drawer.operationFailed"));
      setErrorHint("");
    }
    requestAnimationFrame(() => alertRef.current?.focus());
  };

  const genReality = async () => {
    try {
      const r = await api.generate("reality_keypair");
      setPrivKey(r.private_key);
      setPubKey(r.public_key);
    } catch (e) {
      showErr(e);
    }
  };

  const genShortId = async () => {
    try {
      const r = await api.generate("short_id");
      setShortId(r.short_id);
    } catch (e) {
      showErr(e);
    }
  };

  const genSSKey = async (cipher: string) => {
    try {
      const r = await api.generate("ss2022_psk", cipher);
      setSsPSK(r.psk);
    } catch (e) {
      showErr(e);
    }
  };

  const requestSuggestedPort = async (
    targetProto: ProtocolType,
    targetListen: string,
    forceRandom: boolean,
    excludePort?: number
  ) => {
    const seq = ++suggestPortSeqRef.current;
    if (forceRandom) setSuggestingPort(true);
    try {
      const res = await api.suggestInboundPort(targetProto, targetListen, inbound?.id, excludePort);
      if (suggestPortSeqRef.current !== seq) return;
      if (!forceRandom && portDirtyRef.current) return;
      setPort(String(res.port));
      if (forceRandom) setPortDirty(true);
    } catch {
      if (suggestPortSeqRef.current !== seq) return;
      if (!forceRandom && portDirtyRef.current) return;
      const meta = metaMap.get(targetProto);
      const net = meta?.capabilities.network ?? PROTOCOL_TRANSPORT[targetProto];
      const fallback = forceRandom
        ? randomFreePort(net, existingInbounds, inbound?.id, excludePort)
        : suggestDefaultPort(meta, targetProto, existingInbounds, inbound?.id, excludePort);
      setPort(String(fallback));
      if (forceRandom) setPortDirty(true);
    } finally {
      if (forceRandom && suggestPortSeqRef.current === seq) {
        setSuggestingPort(false);
      }
    }
  };

  useEffect(() => {
    if (isEdit) return;
    void requestSuggestedPort(initialProto, listen, false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (isEdit) return;
    if (securityMode === "reality") {
      if (!privKey) {
        void genReality();
        void genShortId();
      }
      if (!dest.trim() && !sni.trim() && !realityAutoScannedRef.current) {
        realityAutoScannedRef.current = true;
        void runRealityCheck("auto");
      }
    } else {
      cancelRealityCheck();
    }
    if (proto === "shadowsocks") {
      const effectiveCipher = ssCipher || ssDefaultCipher;
      if (!ssCipher && ssDefaultCipher) {
        setSsCipher(ssDefaultCipher);
      }
      if (!ssPSK && effectiveCipher) {
        void genSSKey(effectiveCipher);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [proto, securityMode, ssDefaultCipher]);

  const allowsVisionFlow = proto === "vless" && transportType === "raw" && securityMode !== "none";
  const prevAllowsVisionRef = useRef(allowsVisionFlow);
  useEffect(() => {
    const prev = prevAllowsVisionRef.current;
    prevAllowsVisionRef.current = allowsVisionFlow;
    if (proto !== "vless") return;
    if (!allowsVisionFlow && flow) {
      setFlow("");
    } else if (!isEdit && !prev && allowsVisionFlow && !flow) {
      setFlow(vlessDefaultFlow);
    }
  }, [proto, isEdit, allowsVisionFlow, flow, vlessDefaultFlow]);

  const handleProtocolChange = (next: ProtocolType) => {
    const nextMeta = metaMap.get(next);
    const nextCaps = nextMeta?.capabilities;
    setProto(next);
    setErrorMsg("");
    setErrorHint("");
    setErrorCode("");

    if (!portDirty) {
      setPort(String(suggestDefaultPort(nextMeta, next, existingInbounds)));
      void requestSuggestedPort(next, listen, false);
    }
    if (!nameDirty) {
      setName(nextSequentialName(INBOUND_PREFIX[next], existingNames));
    }

    const nextSec = nextCaps?.default_security ?? (next === "vless" ? "reality" : next === "shadowsocks" ? "none" : "tls");
    const nextTr = nextCaps?.default_transport ?? (next === "hysteria2" || next === "tuic" ? "quic" : "raw");
    setSecurityMode(nextSec);
    setTransportType(nextTr);
    setALPN(next === "hysteria2" || next === "tuic" ? ["h3"] : []);

    setHy2Mode("none");
    setHy2IgnoreClientBW(false);
    setHy2ObfsPw("");
    setHy2Masq("");
    setFlow(vlessDefaultFlow);
    setTuicCC("bbr");
    setSocks5UDP(true);
    setAnytlsPaddingScheme("");
    const nextGeneric: Record<string, unknown> = {};
    for (const f of nextMeta?.schema ?? []) {
      if (f.default !== undefined) nextGeneric[f.name] = f.default;
    }
    const defOpts = nextMeta?.defaults?.options;
    if (defOpts && typeof defOpts === "object") {
      Object.assign(nextGeneric, defOpts as Record<string, unknown>);
    }
    if (next === "snell") {
      nextGeneric.psk = generateRandomHex(16);
    }
    setGenericOptions(nextGeneric);
    if (nextSec === "tls" && !certId) {
      const validId = firstValidCertId(certs);
      if (validId) setCertId(validId);
    }
    if (nextSec === "reality") {
      setPrivKey("");
      setPubKey("");
      setShortId("");
      realityAutoScannedRef.current = false;
      setRealityError("");
    } else {
      cancelRealityCheck();
    }
    if (next === "shadowsocks") {
      if (!ssCipher && ssDefaultCipher) setSsCipher(ssDefaultCipher);
      setSsPSK("");
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg("");
    setErrorHint("");
    setErrorCode("");

    const rawPort = port.trim();
    const isRange = supportsPortRange && /[-,/]/.test(rawPort);
    let portNum = 0;
    let portSpec = "";

    if (isRange) {
      portSpec = rawPort;
      const firstSeg = rawPort.split(/[,/]/)[0]?.trim() ?? "";
      portNum = Number(firstSeg.split("-")[0]?.trim());
    } else {
      portNum = Number(rawPort);
      if (!/^\d+$/.test(rawPort) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        setErrorCode("port_invalid");
        setErrorMsg(
          supportsPortRange
            ? t("inbound.portRangeErr")
            : t("inbound.portInvalidErr")
        );
        requestAnimationFrame(() => alertRef.current?.focus());
        return;
      }
    }

    const security: Record<string, unknown> = { mode: securityMode };
    let resolvedCertId: number | null = null;
    if (securityMode === "reality") {
      security.reality = {
        dest: dest.trim(),
        server_names: [sni.trim()].filter(Boolean),
        private_key: privKey.trim(),
        public_key: pubKey.trim(),
        short_ids: [shortId.trim()].filter(Boolean),
      };
    } else if (securityMode === "tls") {
      resolvedCertId = certId ? Number(certId) : null;
      if (alpn.length > 0) {
        security.alpn = alpn;
      }
    }

    const transport: Record<string, unknown> = { type: transportType };
    if (transportType === "ws") transport.ws_path = wsPath.trim() || "/";
    if (transportType === "grpc") transport.grpc_service_name = grpcServiceName.trim() || "GunService";

    let options: Record<string, unknown> = {};
    if (proto === "vless") {
      const effectiveFlow = allowsVisionFlow ? flow : "";
      options = isEdit ? { ...initial.rawOptions, flow: effectiveFlow } : { flow: effectiveFlow };
    } else if (proto === "hysteria2") {
      const baseOpts: Record<string, unknown> = isEdit ? { ...initial.rawOptions } : {};
      delete baseOpts.obfs;
      delete baseOpts.obfs_password;
      delete baseOpts.masquerade;
      delete baseOpts.alpn;
      options = {
        ...baseOpts,
        ignore_client_bandwidth: hy2IgnoreClientBW,
        up: hy2IgnoreClientBW ? 0 : Number(hy2Up) || 0,
        down: hy2IgnoreClientBW ? 0 : Number(hy2Down) || 0,
        ...(hy2Mode === "obfs" ? { obfs: "salamander", obfs_password: hy2ObfsPw } : {}),
        ...(hy2Mode === "masquerade" ? { masquerade: hy2Masq.trim() } : {}),
      };
    } else if (proto === "tuic") {
      if (isEdit) {
        const baseOpts: Record<string, unknown> = { ...initial.rawOptions };
        delete baseOpts.alpn;
        options = {
          ...baseOpts,
          congestion_controller: tuicCC,
        };
      } else {
        options = {
          congestion_controller: tuicCC,
          max_idle_time: 15000,
          authentication_timeout: 1000,
          max_udp_relay_packet_size: 1500,
        };
      }
    } else if (proto === "shadowsocks") {
      options = {
        ...(isEdit ? initial.rawOptions : {}),
        cipher: ssCipher || ssDefaultCipher,
        server_psk: ssPSK.trim(),
        udp: ssUDP,
      };
    } else if (proto === "socks5") {
      options = {
        ...(isEdit ? initial.rawOptions : {}),
        udp: socks5UDP,
      };
    } else if (proto === "http") {
      options = isEdit ? { ...initial.rawOptions } : {};
    } else if (proto === "anytls") {
      const baseOpts: Record<string, unknown> = isEdit ? { ...initial.rawOptions } : {};
      delete baseOpts.padding_scheme;
      options = {
        ...baseOpts,
        ...(anytlsPaddingScheme.trim() ? { padding_scheme: anytlsPaddingScheme.trim() } : {}),
      };
    } else if (proto === "trojan") {
      options = isEdit ? { ...initial.rawOptions } : {};
    } else {
      options = isEdit ? { ...initial.rawOptions } : {};
      for (const f of activeMeta?.schema ?? []) {
        const rawVal = genericOptions[f.name] ?? f.default;
        if (f.type === "int") {
          if (rawVal === "" || rawVal === undefined || rawVal === null) {
            if (isEdit) delete options[f.name];
            continue;
          }
          const parsed = Number(rawVal);
          if (!Number.isInteger(parsed) || parsed < 0) {
            setErrorCode("validation_error");
            setErrorMsg(t("drawer.mustBeNonNegInt", { label: schemaFieldLabel(t, f, proto) }));
            requestAnimationFrame(() => alertRef.current?.focus());
            return;
          }
          options[f.name] = parsed;
        } else if (f.type === "bool") {
          options[f.name] = Boolean(rawVal);
        } else if (rawVal !== undefined && rawVal !== "") {
          options[f.name] = rawVal;
        } else if (isEdit) {
          delete options[f.name];
        }
      }
    }

    const configJSON = JSON.stringify({
      schema_version: 2,
      security,
      transport,
      options,
    });

    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        protocol: proto,
        listen: listen.trim() || fallbackListen,
        port: portNum,
        port_spec: portSpec,
        enabled,
        cert_id: resolvedCertId,
        config_json: configJSON,
      };
      if (isEdit && inbound) {
        await api.updateInbound(inbound.id, payload);
        await onSaved(t("inbound.updatedToast"));
      } else {
        await api.createInbound(payload);
        await onSaved(t("inbound.createdToast"));
      }
    } catch (err) {
      showErr(err);
    } finally {
      setSaving(false);
    }
  };

  const BESPOKE_PROTOCOL_UI = new Set([
    "vless",
    "hysteria2",
    "tuic",
    "shadowsocks",
    "socks5",
    "anytls",
    "trojan",
    "http",
  ]);
  const isGenericSchemaProtocol = !BESPOKE_PROTOCOL_UI.has(proto);
  const rawGenericSchemaFields = isGenericSchemaProtocol ? (activeMeta?.schema ?? []) : [];
  const genericSchemaFields =
    proto === "snell"
      ? rawGenericSchemaFields.filter((f) => {
          const ver = String(genericOptions.version ?? "5");
          const obfs = String(genericOptions.obfs_mode ?? "none").toLowerCase();
          if (f.name === "mode" && ver !== "6") return false;
          if ((f.name === "obfs_mode" || f.name === "obfs_host") && ver === "6") return false;
          if (f.name === "obfs_host" && (obfs === "" || obfs === "none")) return false;
          return true;
        })
      : proto === "trusttunnel"
        ? rawGenericSchemaFields.filter((f) => {
            const net = String(genericOptions.network ?? "tcp,udp").toLowerCase().replace(/\s+/g, "");
            if (f.name === "congestion_controller" && net === "tcp") return false;
            return true;
          })
        : rawGenericSchemaFields;
  const showProtocolTray =
    isGenericSchemaProtocol
      ? genericSchemaFields.length > 0
      : proto !== "trojan" && proto !== "http" && (proto !== "vless" || allowsVisionFlow);
  const showTransportTray = transports.length > 1;
  const showSecurityTray = securityModes.some((m) => m !== "none");
  const isPlaintextPublicListen =
    (proto === "socks5" || proto === "http") &&
    securityMode === "none" &&
    (listen.trim() === "0.0.0.0" || listen.trim() === "::");
  const protocolOptions = protocolMetas;

  return (
    <div
      className="backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="inbound-drawer-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <form className="drawer" onSubmit={handleSubmit} aria-busy={saving}>
        <div className="drawer-head">
          <strong id="inbound-drawer-title">{isEdit ? t("inbound.editTitle") : t("inbound.newTitle")}</strong>
          <button type="button" className="btn btn-secondary btn-xs" onClick={onClose}>
            {t("common.close")}
          </button>
        </div>

        <div className="drawer-body stack">
          {errorMsg && (
            <div ref={alertRef} tabIndex={-1} className="banner banner-danger" role="alert">
              <div className="banner-text">
                <div>{errorMsg}</div>
                {errorHint && <div className="banner-hint">{errorHint}</div>}
              </div>
            </div>
          )}

          <div className="tray">
            <div className="tray-head">
              <span>{t("drawer.base")}</span>
              <span className="badge badge-transport">{network}</span>
            </div>
            <div className="tray-body pad stack">
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="in-name">{t("common.name")}</label>
                  <input
                    id="in-name"
                    type="text"
                    required
                    value={name}
                    onFocus={(e) => {
                      if (!isEdit) e.target.select();
                    }}
                    onChange={(e) => {
                      setName(e.target.value);
                      setNameDirty(true);
                    }}
                    placeholder={nextSequentialName(INBOUND_PREFIX[proto], existingNames)}
                  />
                </div>

                <div className="field">
                  <label htmlFor="in-proto">{t("common.type")}</label>
                  {isEdit ? (
                    <div className="row-nowrap">
                      <span className="badge">
                        <ProtocolIcon protocol={proto} size={16} />
                        <span>{label}</span>
                      </span>
                    </div>
                  ) : (
                    <div className="row-nowrap" style={{ gap: 8 }}>
                      <ProtocolIcon protocol={proto} size={15} />
                      <select
                        id="in-proto"
                        style={{ flex: 1, minWidth: 0 }}
                        value={proto}
                        onChange={(e) => handleProtocolChange(e.target.value as ProtocolType)}
                      >
                        {protocolOptions.map((item) => (
                          <option key={item.name} value={item.name}>
                            {item.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>
              </div>

              <div className="row-nowrap listen-row" style={{ alignItems: "flex-start" }}>
                <div className="field" style={{ flex: 1 }}>
                  <label htmlFor="in-listen">{t("inbound.listenAddress")}</label>
                  <input
                    id="in-listen"
                    type="text"
                    list="in-listen-suggestions"
                    value={listen}
                    onChange={(e) => setListen(e.target.value)}
                  />
                  <datalist id="in-listen-suggestions">
                    {listenSuggestions.map((addr) => (
                      <option key={addr} value={addr} />
                    ))}
                  </datalist>
                </div>
                <div className="field" style={{ flex: 1.3 }}>
                  <label htmlFor="in-port">{t("inbound.listenPort")}</label>
                  <div className="input-with-btn">
                    <input
                      id="in-port"
                      type={supportsPortRange ? "text" : "number"}
                      min={supportsPortRange ? undefined : 1}
                      max={supportsPortRange ? undefined : 65535}
                      required
                      placeholder={supportsPortRange ? t("inbound.portRangePlaceholder") : undefined}
                      className={`${supportsPortRange ? "mono " : ""}${errorCode === "port_in_use" || errorCode === "port_invalid" ? "has-error" : ""}`}
                      value={port}
                      onChange={(e) => {
                        setPort(e.target.value);
                        setPortDirty(true);
                      }}
                    />
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={suggestingPort}
                      onClick={() => {
                        const raw = port.trim();
                        const currentPort = /^\d+$/.test(raw) ? Number(raw) : undefined;
                        void requestSuggestedPort(proto, listen, true, currentPort);
                      }}
                    >
                      {t("inbound.random")}
                    </button>
                  </div>
                  {supportsPortRange && (
                    <span className="field-hint">{t("inbound.portRangeHint")}</span>
                  )}
                </div>
              </div>

              {isPlaintextPublicListen && (
                <div className="banner banner-warn" role="note">
                  <span className="banner-text">
                    {t("inbound.plaintextWarn", { addr: listen.trim() })}
                  </span>
                </div>
              )}

            </div>
          </div>

          {showProtocolTray && (
            <div className="tray">
              <div className="tray-head">
                <span>{t("drawer.protocol")}</span>
                {proto === "shadowsocks" && (
                  <button type="button" className="btn btn-secondary btn-xs" onClick={() => genSSKey(ssCipher)}>
                    {t("inbound.generateKey")}
                  </button>
                )}
              </div>
              <div className="tray-body pad stack">
                {proto === "vless" && allowsVisionFlow && (
                  <div className="field">
                    <label htmlFor="vless-flow">{t("inbound.flow")}</label>
                    <select id="vless-flow" value={flow} onChange={(e) => setFlow(e.target.value)}>
                      {vlessFlowOptions.map((opt) => (
                        <option key={opt || "none"} value={opt}>
                          {opt || t("drawer.none")}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {proto === "hysteria2" && (
                  <>
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={hy2IgnoreClientBW}
                        onChange={(e) => setHy2IgnoreClientBW(e.target.checked)}
                      />
                      <span>{t("inbound.ignoreClientBw")}</span>
                    </label>
                    {!hy2IgnoreClientBW && (
                      <div className="row-nowrap">
                        <div className="field" style={{ flex: 1 }}>
                          <label htmlFor="hy2-up">{t("inbound.upMbps")}</label>
                          <input id="hy2-up" type="number" min={0} placeholder={t("inbound.autoBbr")} value={hy2Up} onChange={(e) => setHy2Up(e.target.value)} />
                        </div>
                        <div className="field" style={{ flex: 1 }}>
                          <label htmlFor="hy2-down">{t("inbound.downMbps")}</label>
                          <input id="hy2-down" type="number" min={0} placeholder={t("inbound.autoBbr")} value={hy2Down} onChange={(e) => setHy2Down(e.target.value)} />
                        </div>
                      </div>
                    )}
                    <div className="field">
                      <span className="field-label">{t("inbound.obfsMasq")}</span>
                      <div className="seg-tabs" role="tablist" aria-label={t("inbound.obfsMasqAria")}>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={hy2Mode === "none"}
                          className={`seg-tab ${hy2Mode === "none" ? "is-active" : ""}`}
                          onClick={() => setHy2Mode("none")}
                        >
                          {t("drawer.none")}
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={hy2Mode === "obfs"}
                          className={`seg-tab ${hy2Mode === "obfs" ? "is-active" : ""}`}
                          onClick={() => {
                            setHy2Mode("obfs");
                            if (!hy2ObfsPw.trim()) {
                              setHy2ObfsPw(generateRandomHex(16));
                            }
                          }}
                        >
                          {t("inbound.salamander")}
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={hy2Mode === "masquerade"}
                          className={`seg-tab ${hy2Mode === "masquerade" ? "is-active" : ""}`}
                          onClick={() => setHy2Mode("masquerade")}
                        >
                          {t("inbound.masquerade")}
                        </button>
                      </div>
                    </div>
                    {hy2Mode === "obfs" && (
                      <div className="field">
                        <label htmlFor="hy2-obfs-pw">{t("inbound.salamanderPw")}</label>
                        <div className="input-with-btn">
                          <input
                            id="hy2-obfs-pw"
                            type="text"
                            className="mono"
                            value={hy2ObfsPw}
                            onChange={(e) => setHy2ObfsPw(e.target.value)}
                            required
                          />
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => setHy2ObfsPw(generateRandomHex(16))}
                          >
                            {t("inbound.random")}
                          </button>
                        </div>
                      </div>
                    )}
                    {hy2Mode === "masquerade" && (
                      <div className="field">
                        <label htmlFor="hy2-masq">{t("inbound.masqUrl")}</label>
                        <input id="hy2-masq" type="text" placeholder="https://example.com" value={hy2Masq} onChange={(e) => setHy2Masq(e.target.value)} required />
                      </div>
                    )}
                  </>
                )}

                {proto === "tuic" && (
                  <div className="field">
                    <label htmlFor="tuic-cc">{t("inbound.congestionController")}</label>
                    <select id="tuic-cc" value={tuicCC} onChange={(e) => setTuicCC(e.target.value)}>
                      <option value="bbr">bbr</option>
                      <option value="cubic">cubic</option>
                      <option value="new_reno">new_reno</option>
                    </select>
                  </div>
                )}

                {proto === "shadowsocks" && (
                  <>
                    <div className="field">
                      <label htmlFor="ss-cipher">{t("inbound.cipher")}</label>
                      <select
                        id="ss-cipher"
                        value={ssCipher}
                        disabled={ssCipherOptions.length === 0}
                        onChange={(e) => {
                          const next = e.target.value;
                          setSsCipher(next);
                          void genSSKey(next);
                        }}
                      >
                        {ssCipherOptions.length === 0 ? (
                          <option value="">{t("inbound.loadingCiphers")}</option>
                        ) : (
                          ssCipherOptions.map((c) => (
                            <option key={c} value={c}>
                              {c}
                            </option>
                          ))
                        )}
                      </select>
                    </div>
                    <div className="field">
                      <label htmlFor="ss-psk">{t("inbound.serverPsk")}</label>
                      <input
                        id="ss-psk"
                        type="text"
                        className="mono"
                        placeholder={!isEdit ? t("inbound.autoGenOnCreate") : undefined}
                        value={ssPSK}
                        onChange={(e) => setSsPSK(e.target.value)}
                        required={isEdit}
                      />
                    </div>
                    <label className="check">
                      <input type="checkbox" checked={ssUDP} onChange={(e) => setSsUDP(e.target.checked)} />
                      <span>{t("inbound.enableUdp")}</span>
                    </label>
                  </>
                )}

                {proto === "socks5" && (
                  <label className="check">
                    <input type="checkbox" checked={socks5UDP} onChange={(e) => setSocks5UDP(e.target.checked)} />
                    <span>{t("inbound.enableUdp")}</span>
                  </label>
                )}

                {proto === "anytls" && (
                  <div className="field">
                    <label htmlFor="anytls-padding">{t("inbound.paddingScheme")}</label>
                    <input
                      id="anytls-padding"
                      type="text"
                      className="mono"
                      placeholder={t("inbound.paddingSchemePlaceholder")}
                      value={anytlsPaddingScheme}
                      onChange={(e) => setAnytlsPaddingScheme(e.target.value)}
                    />
                    <span className="field-hint">
                      {t("inbound.paddingSchemeHint")}
                    </span>
                  </div>
                )}

                <SchemaFields
                  fields={genericSchemaFields}
                  values={genericOptions}
                  idPrefix="proto-opt"
                  proto={proto}
                  onChange={(name, value) =>
                    setGenericOptions((prev) => ({ ...prev, [name]: value }))
                  }
                  generators={
                    proto === "snell"
                      ? {
                          psk: {
                            label: t("inbound.random"),
                            onGenerate: () =>
                              setGenericOptions((prev) => ({ ...prev, psk: generateRandomHex(16) })),
                          },
                        }
                      : undefined
                  }
                />
              </div>
            </div>
          )}

          {showTransportTray && (
            <div className="tray">
              <div className="tray-head">{t("drawer.transport")}</div>
              <div className="tray-body pad stack">
                <div className="seg-tabs" role="tablist" aria-label={t("drawer.transport")}>
                  {transports.map((tr) => (
                    <button
                      key={tr}
                      type="button"
                      role="tab"
                      aria-selected={transportType === tr}
                      className={`seg-tab ${transportType === tr ? "is-active" : ""}`}
                      onClick={() => setTransportType(tr)}
                    >
                      {tr === "raw" ? t("inbound.transportRaw") : (TRANSPORT_LABELS[tr] ?? tr.toUpperCase())}
                    </button>
                  ))}
                </div>
                {transportType === "ws" && (
                  <WSPathField id="tr-ws-path" value={wsPath} onChange={setWSPath} required />
                )}
                {transportType === "grpc" && (
                  <GRPCServiceNameField id="tr-grpc-svc" value={grpcServiceName} onChange={setGRPCServiceName} required />
                )}
              </div>
            </div>
          )}

          {showSecurityTray && (
            <div className="tray">
              <div className="tray-head tray-head-stack">
                <span>
                  {securityMode === "reality"
                    ? `${t("drawer.security")} · Reality`
                    : securityMode === "tls"
                      ? `${t("drawer.security")} · TLS`
                      : `${t("drawer.security")} · ${t("drawer.none")}`}
                </span>
                {securityMode === "reality" && (
                  <button type="button" className="btn btn-secondary btn-xs" onClick={genReality}>
                    {t("inbound.generateKeyPair")}
                  </button>
                )}
              </div>
              <div className="tray-body pad stack">
                {securityModes.length > 1 && (
                  <div className="seg-tabs" role="tablist" aria-label={t("drawer.securityModeAria")}>
                    {securityModes.map((m) => (
                      <button
                        key={m}
                        type="button"
                        role="tab"
                        aria-selected={securityMode === m}
                        className={`seg-tab ${securityMode === m ? "is-active" : ""}`}
                        onClick={() => {
                          if (m !== "reality") {
                            cancelRealityCheck();
                          } else if (!isEdit && !dest.trim() && !sni.trim()) {
                            realityAutoScannedRef.current = false;
                          }
                          setSecurityMode(m);
                          if (m === "tls" && !certId) {
                            const validId = firstValidCertId(certs);
                            if (validId) setCertId(validId);
                          }
                        }}
                      >
                        {m === "none" ? t("inbound.transportNone") : (SECURITY_LABELS[m] ?? m.toUpperCase())}
                      </button>
                    ))}
                  </div>
                )}

                {securityMode === "reality" && (
                  <>
                    <div className="field">
                      <div className="row-between">
                        <label htmlFor="vless-dest">{t("inbound.dest")}</label>
                        <div className="row" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            disabled={realityChecking}
                            onClick={() => void runRealityCheck("manual")}
                          >
                            {realityChecking ? t("inbound.realityCheckingTargets") : t("inbound.realityCheckTargets")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            disabled={realityChecking}
                            onClick={handleTryAnotherTarget}
                          >
                            {t("inbound.realityTryAnother")}
                          </button>
                        </div>
                      </div>
                      <input
                        id="vless-dest"
                        type="text"
                        placeholder={t("inbound.destPlaceholder")}
                        value={dest}
                        onChange={(e) => handleDestChange(e.target.value)}
                        required
                      />
                      {realityChecking && (
                        <span className="hint">{t("inbound.realityScanning")}</span>
                      )}
                      {!realityChecking && realitySelected && dest.trim() === realitySelected.dest && (() => {
                        const foundIdx = realityCandidates.findIndex((c) => c.dest === realitySelected.dest);
                        const index = foundIdx >= 0 ? foundIdx + 1 : 1;
                        const total = realityCandidates.length > 0 ? realityCandidates.length : 1;
                        const version = realitySelected.tls_version || "TLSv1.3";
                        const alpn = realitySelected.alpn || "h2";
                        const keyShare = realitySelected.key_share || "X25519";
                        const summary = realityReport
                          ? ` · ${realityReport.eligible_count}/${realityReport.checked_count}`
                          : "";
                        return (
                          <span
                            className="hint"
                            title={`${version} · ${alpn} · ${keyShare}${summary}`}
                          >
                            {t("inbound.realityHandshakeOk", {
                              rtt: realitySelected.tls_rtt_ms ?? 0,
                              index,
                              total,
                            })}
                          </span>
                        );
                      })()}
                      {!realityChecking && realityError && (
                        <span className="hint" style={{ color: "var(--danger-text)" }}>{realityError}</span>
                      )}
                      <span className="hint">{t("inbound.realityDisclaimer")}</span>
                    </div>
                    <div className="field">
                      <label htmlFor="vless-sni">{t("inbound.sni")}</label>
                      <input
                        id="vless-sni"
                        type="text"
                        placeholder={t("inbound.sniPlaceholder")}
                        value={sni}
                        onChange={(e) => handleSniChange(e.target.value)}
                        required
                      />
                    </div>
                    <div className="field">
                      <div className="row-between">
                        <label htmlFor="vless-priv">{t("inbound.x25519Priv")}</label>
                        <button type="button" className="btn btn-secondary btn-xs" onClick={() => setShowPriv((v) => !v)}>
                          {showPriv ? t("drawer.hide") : t("drawer.reveal")}
                        </button>
                      </div>
                      <input
                        id="vless-priv"
                        type={showPriv ? "text" : "password"}
                        className="mono"
                        placeholder={!isEdit ? t("inbound.autoGenOnCreate") : undefined}
                        value={privKey}
                        onChange={(e) => setPrivKey(e.target.value)}
                        required={isEdit}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-pub">{t("inbound.x25519Pub")}</label>
                      <input
                        id="vless-pub"
                        type="text"
                        className="mono"
                        value={pubKey}
                        onChange={(e) => setPubKey(e.target.value)}
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="vless-sid">{t("inbound.shortId")}</label>
                      <div className="input-with-btn">
                        <input
                          id="vless-sid"
                          type="text"
                          className="mono"
                          placeholder={!isEdit ? t("inbound.autoGenOnCreate") : undefined}
                          value={shortId}
                          onChange={(e) => setShortId(e.target.value)}
                          required={isEdit}
                        />
                        <button type="button" className="btn btn-secondary btn-sm" onClick={genShortId}>
                          {t("drawer.generate")}
                        </button>
                      </div>
                    </div>
                  </>
                )}

                {securityMode === "tls" && (
                  <CertificatePicker
                    certs={certs}
                    publicHost={publicHost}
                    selectedCertId={certId}
                    autoGenerateHint={!isEdit}
                    onSelect={setCertId}
                    onCertsChanged={onCertsChanged}
                    onManageCerts={onManageCerts}
                    onError={showErr}
                  />
                )}

                {securityMode === "none" && !isPlaintextPublicListen && (
                  <p className="field-hint">
                    {proto === "socks5" || proto === "http"
                      ? t("inbound.secNonePlain")
                      : t("inbound.secNoneProxy")}
                  </p>
                )}
              </div>
            </div>
          )}

          {!isEdit && (
            <p className="drawer-footnote">{t("inbound.credentialsHint")}</p>
          )}
        </div>

        <div className={`drawer-foot${isEdit ? " is-split" : ""}`}>
          {isEdit && inbound && (
            <div className="drawer-foot-group">
              {confirmDelete ? (
                <>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={saving || deleting}
                    onClick={async () => {
                      setDeleting(true);
                      setErrorMsg("");
                      setErrorHint("");
                      setErrorCode("");
                      try {
                        await api.deleteInbound(inbound.id);
                        await onSaved(t("inbounds.deletedToast"));
                      } catch (e) {
                        showErr(e);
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
                  disabled={saving || deleting || inboundInUse}
                  title={inboundInUse ? t("usage.referencedBy", { names: inboundRefNames }) : t("inbounds.deleteTitle")}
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
              {saving ? t("rules.saving") : isEdit ? t("drawer.saveChanges") : t("inbound.createBtn")}
            </button>
          </div>
        </div>
      </form>
    </div>
  );
}
