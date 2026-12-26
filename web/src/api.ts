interface ApiEnvelope<T> {
  ok: boolean;
  data?: T;
  error?: string;
  message?: string;
  hint?: string;
}

export class ApiError extends Error {
  code: string;
  hint: string;
  status: number;

  constructor(code: string, message: string, hint = "", status = 400) {
    super(message);
    this.code = code;
    this.hint = hint;
    this.status = status;
  }
}

function getBasePath(): string {
  if (typeof document === "undefined") return "/";
  const meta = document.querySelector('meta[name="m-ui-base"]');
  const raw = (meta?.getAttribute("content") || "/").trim();
  if (!raw || raw === "/") return "/";
  const withLeading = raw.startsWith("/") ? raw : `/${raw}`;
  return withLeading.endsWith("/") ? withLeading : `${withLeading}/`;
}

export function apiUrl(path: string): string {
  const base = getBasePath();
  const rel = path.startsWith("/") ? path.slice(1) : path;
  return `${base}${rel}`;
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(apiUrl(path), {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });
  const payload = (await res.json().catch(() => ({
    ok: false,
    error: "invalid_response",
    message: `Unexpected HTTP ${res.status}`,
  }))) as ApiEnvelope<T>;

  if (!res.ok || !payload.ok) {
    throw new ApiError(
      payload.error || "request_failed",
      payload.message || `Request failed (${res.status})`,
      payload.hint || "",
      res.status
    );
  }
  return payload.data as T;
}

export type LogLevel = "silent" | "error" | "warning" | "info" | "debug";

interface SystemSettings {
  public_host: string;
  public_host_ipv6?: string;
  log_level: LogLevel;
  ipv6: boolean;
}

export type DNSCacheAlgorithm = "lru" | "arc";

export interface DNSConfig {
  enable: boolean;
  ipv6: boolean;
  "cache-algorithm": DNSCacheAlgorithm;
  "prefer-h3": boolean;
  "respect-rules": boolean;
  "default-nameserver": string[];
  nameserver: string[];
  "proxy-server-nameserver": string[];
  "direct-nameserver": string[];
  "nameserver-policy": Record<string, string[]>;
}

export interface SniffProtocolConfig {
  enabled: boolean;
  ports: string[];
  "override-destination"?: boolean;
}

export interface SnifferConfig {
  enable: boolean;
  "force-dns-mapping": boolean;
  "parse-pure-ip": boolean;
  "override-destination": boolean;
  sniff: {
    HTTP: SniffProtocolConfig;
    TLS: SniffProtocolConfig;
    QUIC: SniffProtocolConfig;
  };
  "force-domain": string[];
  "skip-domain": string[];
  "skip-src-address": string[];
  "skip-dst-address": string[];
}

export interface RuntimeConfig {
  tcp_concurrent: boolean;
  keep_alive_idle: number;
  keep_alive_interval: number;
  geo_auto_update: boolean;
  geo_update_interval: number;
}

export interface SystemConfig {
  runtime?: RuntimeConfig;
  dns: DNSConfig;
  sniffer: SnifferConfig;
}

export interface RenderedConfig {
  yaml: string;
  sha256: string;
  updated_at: number;
}

interface ConfigValidateRequest {
  log_level: LogLevel;
  ipv6: boolean;
  runtime: RuntimeConfig;
  dns: DNSConfig;
  sniffer: SnifferConfig;
}

export interface ConfigValidateResult {
  valid: boolean;
  sha256: string;
  output: string;
  hint?: string;
}

export interface BackupSnapshot {
  name: string;
  size: number;
  created_at: number;
}

interface SessionInfo {
  username: string;
  must_change_password: boolean;
  expires_at?: number;
}

export interface SystemStatus {
  mui_version?: string;
  mihomo_running: boolean;
  mihomo_version?: string;
  mihomo_meta: boolean;
  inbounds_count: number;
  users_count: number;
  outbounds_count?: number;
  rules_count?: number;
  public_host: string;
  public_host_ipv6?: string;
  default_listen?: string;
  apply: {
    last_applied_at: number;
    last_error?: string;
  };
}

interface CertUsage {
  id: number;
  name: string;
  protocol: ProtocolType;
  enabled: boolean;
}

export interface Certificate {
  id: number;
  name: string;
  source: "self_signed" | "imported";
  fingerprint_sha256: string;
  common_name: string;
  expires_at: number;
  created_at: number;
  used_by: CertUsage[];
}

export type ProtocolType = "vless" | "vmess" | "mieru" | "trusttunnel" | "snell" | "shadowquic" | "hysteria2" | "tuic" | "shadowsocks" | "anytls" | "trojan" | "socks5" | "http";

export type OutboundType =
  | "direct"
  | "reject"
  | "socks5"
  | "http"
  | "vless"
  | "vmess"
  | "mieru"
  | "trusttunnel"
  | "snell"
  | "shadowquic"
  | "trojan"
  | "shadowsocks"
  | "hysteria2"
  | "tuic"
  | "anytls";

interface OutboundUsage {
  id: number;
  name: string;
  kind: string;
  protocol?: string;
  enabled: boolean;
}

interface OutboundTLSOptions {
  server_name?: string;
  skip_cert_verify?: boolean;
  client_fingerprint?: string;
}

export interface OutboundConfig {
  username?: string;
  password?: string;
  uuid?: string;
  alter_id?: number;
  flow?: string;
  cipher?: string;
  security?: {
    mode?: "none" | "tls" | "reality";
    alpn?: string[];
    reality?: {
      public_key?: string;
      short_ids?: string[];
      server_names?: string[];
    };
  };
  transport?: {
    type?: "raw" | "quic" | "ws" | "grpc";
    ws_path?: string;
    grpc_service_name?: string;
  };
  tls?: OutboundTLSOptions;
  ws_headers?: Record<string, string>;
  udp?: boolean;
  interface_name?: string;
  routing_mark?: number;
  options?: Record<string, unknown>;
}

export interface OutboundTypeSchema {
  type: OutboundType;
  label: string;
  has_server: boolean;
  default_port: number;
  security_modes: Array<"none" | "tls" | "reality">;
  default_security: "none" | "tls" | "reality";
  transports: Array<"raw" | "quic" | "ws" | "grpc">;
  default_transport: "raw" | "quic" | "ws" | "grpc";
  supports_auth: boolean;
  requires_auth?: boolean;
  supports_uuid: boolean;
  supports_alter_id: boolean;
  default_alter_id?: number;
  supports_password: boolean;
  supports_udp: boolean;
  default_udp: boolean;
  supports_flow: boolean;
  flows?: string[];
  supports_cipher: boolean;
  ciphers?: string[];
  supports_client_fingerprint: boolean;
  supports_alpn: boolean;
  fields?: FieldSchema[];
}

export interface OutboundSchema {
  types: OutboundTypeSchema[];
  fingerprints: string[];
  ss_ciphers: string[];
}

export interface Outbound {
  id: number;
  name: string;
  type: OutboundType;
  server: string;
  port: number;
  config_json: string;
  enabled: boolean;
  note: string;
  created_at: number;
  updated_at: number;
  used_by: OutboundUsage[];
}

export interface ParsedOutboundURI {
  name?: string;
  type: OutboundType;
  server: string;
  port: number;
  config: OutboundConfig;
  warnings?: string[];
}

export type ProxyGroupType = "select" | "url-test" | "fallback" | "load-balance";
export type LoadBalanceStrategy = "round-robin" | "consistent-hashing" | "sticky-sessions";

export interface ProxyGroupPayload {
  name: string;
  type: ProxyGroupType;
  proxies: string[];
  disable_udp?: boolean;
  default_selected?: string;
  include_all_proxies?: boolean;
  exclude_type?: string;
  tolerance?: number;
  strategy?: LoadBalanceStrategy;
  hash_key?: "in-user";
  url?: string;
  interval?: number;
  lazy?: boolean;
  timeout?: number;
  max_failed_times?: number;
  expected_status?: string;
}

export interface ProxyGroup extends ProxyGroupPayload {
  id: number;
  now?: string;
  used_by: OutboundUsage[];
  created_at: number;
  updated_at: number;
}

export type RuleType =
  | "DOMAIN"
  | "DOMAIN-SUFFIX"
  | "DOMAIN-KEYWORD"
  | "IP-CIDR"
  | "DST-PORT"
  | "NETWORK"
  | "IN-NAME"
  | "IN-USER"
  | "RULE-SET";

export type RuleProviderType = "http" | "file" | "inline";
export type RuleProviderBehavior = "domain" | "ipcidr" | "classical";
export type RuleProviderFormat = "yaml" | "text" | "mrs";

export interface RuleProvider {
  id: number;
  name: string;
  type: RuleProviderType;
  behavior: RuleProviderBehavior;
  format: RuleProviderFormat;
  url: string;
  path: string;
  interval_seconds: number;
  proxy: string;
  size_limit: number;
  payload: string;
  enabled: boolean;
  used_by?: OutboundUsage[];
  created_at: number;
  updated_at: number;
}

export interface RuleProviderPayload {
  name: string;
  type: RuleProviderType;
  behavior: RuleProviderBehavior;
  format: RuleProviderFormat;
  url: string;
  path: string;
  interval_seconds: number;
  proxy: string;
  size_limit: number;
  payload: string;
  enabled: boolean;
}

export interface RuleSpec {
  enabled: boolean;
  type: RuleType;
  payload: string;
  outbound: string;
  no_resolve?: boolean;
}

export interface RuleSet {
  rules: RuleSpec[];
  match_outbound: string;
}

interface ProtocolCapabilities {
  network: "TCP" | "UDP" | "TCP+UDP";
  security_modes: Array<"none" | "tls" | "reality">;
  default_security: "none" | "tls" | "reality";
  transports: Array<"raw" | "quic" | "ws" | "grpc">;
  default_transport: "raw" | "quic" | "ws" | "grpc";
  supports_port_range: boolean;
  supports_routing: boolean;
  default_port_strategy: "random";
  requires_cert_for_tls: boolean;
}

export interface FieldSchema {
  name: string;
  type: "string" | "int" | "bool" | "select" | "string_list";
  label: string;
  required: boolean;
  default?: unknown;
  placeholder?: string;
  options?: string[];
  description?: string;
}

export interface ProtocolMeta {
  name: ProtocolType;
  label: string;
  capabilities: ProtocolCapabilities;
  schema?: FieldSchema[];
  defaults?: Record<string, unknown>;
}

export interface Inbound {
  id: number;
  name: string;
  protocol: ProtocolType;
  listen: string;
  port: number;
  port_spec?: string;
  enabled: boolean;
  cert_id?: number | null;
  config_json: string;
  created_at: number;
  updated_at: number;
  traffic_up?: number;
  traffic_down?: number;
  used_by: OutboundUsage[];
  bound_users_count?: number;
  exclusive_owner?: { user_id: number; username: string };
}

export interface User {
  id: number;
  username: string;
  enabled: boolean;
  note: string;
  sub_token: string;
  bound_count?: number;
  quota_bytes?: number | null;
  expires_at?: number | null;
  reset_day?: number;
  last_reset_at?: number;
  traffic_up: number;
  traffic_down: number;
  created_at: number;
  updated_at: number;
}

interface InboundUserBinding {
  InboundID: number;
  UserID: number;
  Username: string;
  InboundKey: string;
  CredentialJSON: string;
}

interface LinkDetail {
  inbound_id: number;
  inbound_name: string;
  protocol: ProtocolType;
  port: number;
  inbound_enabled: boolean;
  inbound_key: string;
  share_link: string;
}

export interface UserLinksPayload {
  sub_token: string;
  sub_url: string;
  links: LinkDetail[];
}

interface OverviewIssue {
  severity: "error" | "warn" | "info";
  code: string;
  message: string;
  target_tab: string;
}

export interface RatePoint {
  t: number;
  up: number;
  down: number;
}

export interface OverviewEvent {
  level: "error" | "warn" | "info";
  code: string;
  target?: string;
  count?: number;
  action_view?: string;
}

export interface OverviewDailyTraffic {
  date: string;
  up_bytes: number;
  down_bytes: number;
}

export interface OverviewTopUser {
  id: number;
  username: string;
  total_bytes: number;
  quota_bytes?: number;
}

export interface OverviewTopInbound {
  id: number;
  name: string;
  protocol: string;
  total_bytes: number;
}

export interface OverviewActivityItem {
  source: "ui" | "cli" | "api" | "mcp" | string;
  action: string;
  target: string;
  created_at: number;
}

export interface OverviewSnapshot {
  runtime: {
    mihomo_running: boolean;
    status: string;
    version?: string;
    meta: boolean;
    pid?: number;
    uptime_seconds: number;
    memory_bytes: number;
    active_connections: number;
    upload_rate_bps: number;
    download_rate_bps: number;
    doctor_ok: boolean;
    issues: OverviewIssue[];
  };
  counts: {
    inbounds: { enabled: number; total: number; unbound: number };
    outbounds: { enabled: number; total: number; builtin?: number; proxy?: number };
    users: { active: number; total: number; disabled: number; expired: number; over_quota: number };
    proxy_groups: number;
    rules: number;
    match_outbound?: string;
    active_tokens: number;
  };
  traffic: {
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
  };
  today_traffic?: {
    up: number;
    down: number;
  };
  month_traffic?: {
    up: number;
    down: number;
  };
  traffic_daily?: OverviewDailyTraffic[];
  top_users?: OverviewTopUser[];
  top_inbounds?: OverviewTopInbound[];
  recent_activity?: OverviewActivityItem[];
  rate_history: RatePoint[];
  events: OverviewEvent[];
  agent: {
    mcp_stdio_ready: boolean;
    mcp_http_default: string;
    active_tokens: number;
  };
  generated_at: number;
}

export interface RealityTargetResult {
  host: string;
  port: number;
  dest: string;
  category: string;
  status: "ok" | "rejected";
  reason?: string;
  tls_rtt_ms?: number;
  tls_version?: string;
  alpn?: string;
  key_share?: string;
}

export interface RealityTargetScanReport {
  selected: RealityTargetResult | null;
  candidates: RealityTargetResult[];
  results: RealityTargetResult[];
  checked_count: number;
  eligible_count: number;
  catalog_version: number;
  catalog_reviewed_at: string;
  scanned_at: string;
  disclaimer: string;
}

export const api = {
  getOverview: () => request<OverviewSnapshot>("GET", "/api/overview"),
  login: (password: string) => request<SessionInfo>("POST", "/api/auth/login", { password }),
  logout: () => request<{ logged_out: boolean }>("POST", "/api/auth/logout"),
  me: () => request<SessionInfo>("GET", "/api/auth/me"),
  changePassword: (current_password: string, new_password: string) =>
    request<{ must_change_password: boolean }>("POST", "/api/auth/change-password", {
      current_password,
      new_password,
    }),

  status: (signal?: AbortSignal) => request<SystemStatus>("GET", "/api/system/status", undefined, signal),
  apply: () => request<SystemStatus["apply"]>("POST", "/api/system/apply"),
  restart: () => request<SystemStatus>("POST", "/api/system/restart"),
  getSettings: (signal?: AbortSignal) => request<SystemSettings>("GET", "/api/system/settings", undefined, signal),
  setSettings: (payload: Partial<SystemSettings> | string) =>
    request<SystemSettings>(
      "PUT",
      "/api/system/settings",
      typeof payload === "string" ? { public_host: payload } : payload
    ),
  getSystemConfig: () => request<SystemConfig>("GET", "/api/system/config"),
  setSystemConfig: (payload: SystemConfig) =>
    request<SystemConfig>("PUT", "/api/system/config", payload),
  getRenderedConfig: () => request<RenderedConfig>("GET", "/api/system/config/rendered"),
  validateSystemConfig: (payload: ConfigValidateRequest) =>
    request<ConfigValidateResult>("POST", "/api/system/config/validate", payload),
  detectIP: () => request<{ ipv4: string[]; ipv6: string[] }>("GET", "/api/system/detect-ip"),
  listBackups: () => request<BackupSnapshot[]>("GET", "/api/system/backups"),
  createBackup: () => request<BackupSnapshot>("POST", "/api/system/backups"),
  deleteBackup: (name: string) =>
    request<{ deleted: string }>("DELETE", `/api/system/backups/${encodeURIComponent(name)}`),
  backupDownloadUrl: () => apiUrl("/api/system/backup"),
  snapshotDownloadUrl: (name: string) =>
    apiUrl(`/api/system/backups/${encodeURIComponent(name)}/download`),

  protocolSchemas: (signal?: AbortSignal) => request<ProtocolMeta[]>("GET", "/api/protocols/schemas", undefined, signal),
  outboundSchemas: (signal?: AbortSignal) => request<OutboundSchema>("GET", "/api/outbounds/schemas", undefined, signal),
  generate: (kind: "reality_keypair" | "short_id" | "uuid" | "ss2022_psk", cipher?: string) =>
    request<Record<string, string>>("POST", "/api/protocols/generate", { kind, cipher }),

  listCerts: (signal?: AbortSignal) => request<Certificate[]>("GET", "/api/certificates", undefined, signal),
  createSelfSignedCert: (name: string, common_name: string, valid_days = 3650) =>
    request<Certificate>("POST", "/api/certificates/self-signed", { name, common_name, valid_days }),
  importCert: (name: string, cert_pem: string, key_pem: string) =>
    request<Certificate>("POST", "/api/certificates/import", { name, cert_pem, key_pem }),
  rotateCert: (
    id: number,
    payload:
      | { mode: "self_signed"; common_name?: string; valid_days?: number }
      | { mode: "import"; cert_pem: string; key_pem: string }
  ) =>
    request<Certificate & { rotated: boolean; affected_inbounds_count: number }>(
      "POST",
      `/api/certificates/${id}/rotate`,
      payload
    ),
  deleteCert: (id: number) => request<{ deleted: number }>("DELETE", `/api/certificates/${id}`),

  listInbounds: (signal?: AbortSignal) => request<Inbound[]>("GET", "/api/inbounds", undefined, signal),
  suggestInboundPort: (protocol: ProtocolType, listen?: string, excludeId?: number, excludePort?: number) => {
    const qs = new URLSearchParams({ protocol });
    if (listen?.trim()) qs.set("listen", listen.trim());
    if (excludeId !== undefined) qs.set("exclude_id", String(excludeId));
    if (excludePort !== undefined && excludePort >= 1 && excludePort <= 65535) {
      qs.set("exclude_port", String(excludePort));
    }
    return request<{ port: number }>("GET", `/api/inbounds/suggest-port?${qs.toString()}`);
  },
  checkRealityTargets: (signal?: AbortSignal) =>
    request<RealityTargetScanReport>("POST", "/api/inbounds/reality-targets/check", undefined, signal),
  createInbound: (payload: {
    name: string;
    protocol: ProtocolType;
    listen: string;
    port: number;
    port_spec?: string;
    enabled: boolean;
    cert_id?: number | null;
    config_json: string;
  }) => request<Inbound>("POST", "/api/inbounds", payload),
  updateInbound: (
    id: number,
    payload: {
      name: string;
      protocol: ProtocolType;
      listen: string;
      port: number;
      port_spec?: string;
      enabled: boolean;
      cert_id?: number | null;
      config_json: string;
    }
  ) => request<Inbound>("PUT", `/api/inbounds/${id}`, payload),
  setInboundEnabled: (id: number, enabled: boolean) =>
    request<Inbound>("PATCH", `/api/inbounds/${id}/enabled`, { enabled }),
  deleteInbound: (id: number) => request<{ deleted: number }>("DELETE", `/api/inbounds/${id}`),

  listOutbounds: (signal?: AbortSignal) => request<Outbound[]>("GET", "/api/outbounds", undefined, signal),
  parseOutboundURI: (uri: string) => request<ParsedOutboundURI>("POST", "/api/outbounds/parse-uri", { uri }),
  createOutbound: (payload: {
    name: string;
    type: OutboundType;
    server: string;
    port: number;
    config_json: string;
    enabled: boolean;
    note: string;
  }) => request<Outbound>("POST", "/api/outbounds", payload),
  updateOutbound: (
    id: number,
    payload: {
      name: string;
      type: OutboundType;
      server: string;
      port: number;
      config_json: string;
      enabled: boolean;
      note: string;
    }
  ) => request<Outbound>("PUT", `/api/outbounds/${id}`, payload),
  setOutboundEnabled: (id: number, enabled: boolean) =>
    request<Outbound>("PATCH", `/api/outbounds/${id}/enabled`, { enabled }),
  deleteOutbound: (id: number) => request<{ deleted: number }>("DELETE", `/api/outbounds/${id}`),

  listProxyGroups: (signal?: AbortSignal) => request<ProxyGroup[]>("GET", "/api/proxy-groups", undefined, signal),
  createProxyGroup: (payload: ProxyGroupPayload) => request<ProxyGroup>("POST", "/api/proxy-groups", payload),
  updateProxyGroup: (id: number, payload: ProxyGroupPayload) =>
    request<ProxyGroup>("PUT", `/api/proxy-groups/${id}`, payload),
  deleteProxyGroup: (id: number) => request<{ deleted: number }>("DELETE", `/api/proxy-groups/${id}`),
  selectProxyGroup: (id: number, name: string) =>
    request<ProxyGroup>("PUT", `/api/proxy-groups/${id}/select`, { name }),

  getRules: (signal?: AbortSignal) => request<RuleSet>("GET", "/api/rules", undefined, signal),
  replaceRules: (payload: RuleSet) => request<RuleSet>("PUT", "/api/rules", payload),

  listRuleProviders: () => request<RuleProvider[]>("GET", "/api/rule-providers"),
  createRuleProvider: (payload: RuleProviderPayload) =>
    request<RuleProvider>("POST", "/api/rule-providers", payload),
  updateRuleProvider: (id: number, payload: RuleProviderPayload) =>
    request<RuleProvider>("PUT", `/api/rule-providers/${id}`, payload),
  deleteRuleProvider: (id: number) =>
    request<{ deleted: number }>("DELETE", `/api/rule-providers/${id}`),
  refreshRuleProvider: (id: number) =>
    request<{ refreshed: number }>("POST", `/api/rule-providers/${id}/refresh`),

  listUsers: (signal?: AbortSignal) => request<User[]>("GET", "/api/users", undefined, signal),
  getUser: (id: number) =>
    request<{ user: User; bindings: InboundUserBinding[] }>("GET", `/api/users/${id}`),
  createUser: (
    username: string,
    note: string,
    enabled = true,
    limits?: { quota_bytes?: number | null; expires_at?: number | null }
  ) =>
    request<User>("POST", "/api/users", {
      username,
      note,
      enabled,
      ...(limits?.quota_bytes !== undefined ? { quota_bytes: limits.quota_bytes } : {}),
      ...(limits?.expires_at !== undefined ? { expires_at: limits.expires_at } : {}),
    }),
  updateUser: (
    id: number,
    username: string,
    note: string,
    enabled: boolean,
    limits?: { quota_bytes?: number | null; expires_at?: number | null; reset_day?: number },
    inbound_ids?: number[]
  ) =>
    request<User>("PUT", `/api/users/${id}`, {
      username,
      note,
      enabled,
      ...(limits?.quota_bytes !== undefined ? { quota_bytes: limits.quota_bytes } : {}),
      ...(limits?.expires_at !== undefined ? { expires_at: limits.expires_at } : {}),
      ...(limits?.reset_day !== undefined ? { reset_day: limits.reset_day } : {}),
      ...(inbound_ids !== undefined ? { inbound_ids } : {}),
    }),
  resetUserTraffic: (id: number) =>
    request<User>("POST", `/api/users/${id}/reset-traffic`),
  setUserEnabled: (id: number, enabled: boolean) =>
    request<User>("PATCH", `/api/users/${id}/enabled`, { enabled }),
  deleteUser: (id: number) => request<{ deleted: number }>("DELETE", `/api/users/${id}`),
  replaceUserInbounds: (id: number, inbound_ids: number[]) =>
    request<InboundUserBinding[]>("PUT", `/api/users/${id}/inbounds`, { inbound_ids }),
  userLinks: (id: number, family?: "ipv6") =>
    request<UserLinksPayload>("GET", `/api/users/${id}/links${family ? `?family=${family}` : ""}`),
  resetUserToken: (id: number) =>
    request<{ sub_token: string }>("POST", `/api/users/${id}/reset-token`),
  checkUpdates: () => request<UpdatesReport>("GET", "/api/system/updates"),
  updateCore: (version?: string) =>
    request<CoreUpdateResult>("POST", "/api/system/core/update", version ? { version } : {}),
  listTokens: () => request<APIToken[]>("GET", "/api/tokens"),
  createToken: (payload: { name: string; role: APITokenRole; expires_at?: number | null }) =>
    request<CreatedAPIToken>("POST", "/api/tokens", payload),
  revokeToken: (ref: number | string) => request<APIToken>("DELETE", `/api/tokens/${encodeURIComponent(String(ref))}`),
};

export type APITokenRole = "read" | "write" | "admin";

export interface APIToken {
  id: number;
  name: string;
  token_prefix: string;
  role: APITokenRole;
  expires_at?: number;
  revoked_at?: number;
  last_used_at?: number;
  created_at: number;
}

interface CreatedAPIToken {
  token: APIToken;
  plain_token: string;
}

export interface ComponentUpdateStatus {
  current: string;
  latest: string;
  update_available: boolean;
  command?: string;
  error?: string;
}

export interface CoreUpdateResult {
  previous_version: string;
  version: string;
  updated: boolean;
}

export interface UpdatesReport {
  checked_at: number;
  core_writable?: boolean;
  mui: ComponentUpdateStatus;
  mihomo: ComponentUpdateStatus;
}
