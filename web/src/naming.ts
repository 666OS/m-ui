import { ProtocolType } from "./api";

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

export function nextSequentialName(prefix: string, existingNames: string[]): string {
  const taken = new Set(existingNames.map((n) => n.trim().toLowerCase()));
  let n = 1;
  while (taken.has(`${prefix}-${n}`.toLowerCase())) {
    n++;
  }
  return `${prefix}-${n}`;
}
