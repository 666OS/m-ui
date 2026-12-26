export const OUTBOUND_TYPE_CHOICES: readonly string[] = [
  "direct",
  "reject",
  "socks5",
  "http",
  "vless",
  "vmess",
  "mieru",
  "trusttunnel",
  "snell",
  "shadowquic",
  "trojan",
  "shadowsocks",
  "hysteria2",
  "tuic",
  "anytls",
];

export interface DynamicOutboundLike {
  name: string;
  type: string;
  enabled: boolean;
}

export function parseExcludeTypes(raw?: string): string[] {
  if (!raw) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split("|")) {
    const item = part.trim().toLowerCase();
    if (!item || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function toggleExcludeType(list: string[], type: string): string[] {
  const key = type.trim().toLowerCase();
  if (!key) return list;
  if (list.includes(key)) {
    return list.filter((item) => item !== key);
  }
  return [...list, key];
}

export function formatExcludeType(list: string[]): string {
  return parseExcludeTypes(list.join("|")).join("|");
}

export function matchDynamicOutbounds(outbounds: DynamicOutboundLike[], excludeType?: string): string[] {
  const excluded = new Set(parseExcludeTypes(excludeType));
  return outbounds
    .filter((ob) => ob.enabled && !excluded.has(ob.type.trim().toLowerCase()))
    .map((ob) => ob.name)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function mergedGroupMembers(
  group: { proxies: string[]; include_all_proxies?: boolean; exclude_type?: string },
  outbounds: DynamicOutboundLike[]
): string[] {
  if (!group.include_all_proxies) {
    return [...group.proxies];
  }
  const seen = new Set(group.proxies);
  const dynamic = matchDynamicOutbounds(outbounds, group.exclude_type).filter((name) => !seen.has(name));
  return [...group.proxies, ...dynamic];
}
