import { Inbound, ProtocolMeta, ProtocolType } from "./api";

export const TRANSPORT_LABELS: Record<string, string> = {
  raw: "TCP (Raw)",
  ws: "WebSocket",
  grpc: "gRPC",
  quic: "QUIC",
};

export const SECURITY_LABELS: Record<string, string> = {
  reality: "Reality",
  tls: "TLS",
  none: "None",
};

export const PROTOCOL_LABELS: Record<ProtocolType, string> = {
  vless: "VLESS",
  vmess: "VMess",
  mieru: "Mieru",
  trusttunnel: "TrustTunnel",
  snell: "Snell",
  shadowquic: "ShadowQUIC",
  hysteria2: "Hysteria2",
  tuic: "TUIC v5",
  shadowsocks: "Shadowsocks",
  anytls: "AnyTLS",
  trojan: "Trojan",
  socks5: "SOCKS5",
  http: "HTTP",
};

export const PROTOCOL_TRANSPORT: Record<ProtocolType, string> = {
  vless: "TCP",
  vmess: "TCP",
  mieru: "TCP+UDP",
  trusttunnel: "TCP+UDP",
  snell: "TCP+UDP",
  shadowquic: "UDP",
  hysteria2: "UDP",
  tuic: "UDP",
  shadowsocks: "TCP+UDP",
  anytls: "TCP",
  trojan: "TCP",
  socks5: "TCP+UDP",
  http: "TCP",
};

function networkUsesTCP(network: string): boolean {
  return network === "TCP" || network === "TCP+UDP";
}

function networkUsesUDP(network: string): boolean {
  return network === "UDP" || network === "TCP+UDP";
}

function isPortOccupied(
  port: number,
  network: string,
  existing: Inbound[],
  excludeId?: number
): boolean {
  return existing.some((inb) => {
    if (excludeId !== undefined && inb.id === excludeId) return false;
    if (inb.port !== port) return false;
    const otherNet = PROTOCOL_TRANSPORT[inb.protocol];
    return (networkUsesTCP(network) && networkUsesTCP(otherNet)) || (networkUsesUDP(network) && networkUsesUDP(otherNet));
  });
}

export function randomFreePort(
  network: string,
  existing: Inbound[],
  excludeId?: number,
  excludePort?: number
): number {
  const min = 10000;
  const max = 60000;
  for (let i = 0; i < 64; i++) {
    const candidate = min + Math.floor(Math.random() * (max - min + 1));
    if (excludePort !== undefined && candidate === excludePort) continue;
    if (!isPortOccupied(candidate, network, existing, excludeId)) {
      return candidate;
    }
  }
  const fallback = min + Math.floor(Math.random() * (max - min + 1));
  if (excludePort !== undefined && fallback === excludePort) {
    return fallback < max ? fallback + 1 : fallback - 1;
  }
  return fallback;
}

export function suggestDefaultPort(
  meta: ProtocolMeta | undefined,
  proto: ProtocolType,
  existing: Inbound[],
  excludeId?: number,
  excludePort?: number
): number {
  const network = meta?.capabilities.network ?? PROTOCOL_TRANSPORT[proto];
  return randomFreePort(network, existing, excludeId, excludePort);
}
