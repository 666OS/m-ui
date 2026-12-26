import type { ProtocolType } from "./api";

export const INBOUND_PREFIX: Record<ProtocolType, string> = {
  vless: "vless",
  vmess: "vmess",
  mieru: "mieru",
  trusttunnel: "trusttunnel",
  snell: "snell",
  shadowquic: "shadowquic",
  hysteria2: "hy2",
  tuic: "tuic",
  shadowsocks: "ss",
  anytls: "anytls",
  trojan: "trojan",
  socks5: "socks5",
  http: "http",
};

const RESERVED_ROUTE_NAMES = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "COMPATIBLE",
  "PASS",
  "GLOBAL",
]);

export type RouteNameErrorCode = "required" | "invalid_path" | "invalid_chars" | "reserved";

export function validateRouteName(raw: string): RouteNameErrorCode | null {
  const name = raw.trim();
  if (!name) return "required";
  if (name === "." || name === ".." || name.includes("/") || name.includes("\\")) {
    return "invalid_path";
  }
  if (name.includes(",") || /[\u0000-\u001f\u007f]/.test(name)) {
    return "invalid_chars";
  }
  if (RESERVED_ROUTE_NAMES.has(name.toUpperCase())) {
    return "reserved";
  }
  return null;
}

export function nextSequentialName(prefix: string, existingNames: string[]): string {
  const taken = new Set(existingNames.map((n) => n.trim().toLowerCase()));
  let n = 1;
  while (taken.has(`${prefix}-${n}`.toLowerCase())) {
    n++;
  }
  return `${prefix}-${n}`;
}
