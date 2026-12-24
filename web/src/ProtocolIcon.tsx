import type { ReactNode } from "react";

type ProtocolFamily =
  | "tcp"
  | "hybrid"
  | "udp"
  | "brand"
  | "ok"
  | "warn"
  | "danger"
  | "info"
  | "muted";

interface IconEntry {
  family: ProtocolFamily;
  paths: ReactNode;
}

const PROTOCOL_ICONS: Record<string, IconEntry> = {
  vless: {
    family: "tcp",
    paths: <path d="M5 6.5 12 18l7-11.5M8.75 6.5 12 11.75 15.25 6.5" />,
  },
  vmess: {
    family: "tcp",
    paths: (
      <>
        <path d="M12 3 20 7.5v9L12 21 4 16.5v-9L12 3Z" />
        <path d="M8.5 9.5 12 15.5l3.5-6" />
      </>
    ),
  },
  trojan: {
    family: "tcp",
    paths: (
      <>
        <path d="M12 3 5 6v5.5c0 4.6 3 8.1 7 9.5 4-1.4 7-4.9 7-9.5V6l-7-3Z" />
        <path d="M12 8v8M9.2 10.8h5.6" />
      </>
    ),
  },
  anytls: {
    family: "tcp",
    paths: (
      <>
        <rect x="5" y="11" width="14" height="9.5" rx="2.5" />
        <path d="M8.5 11V8a3.5 3.5 0 0 1 7 0v3" />
        <circle cx="12" cy="15.75" r="1.25" fill="currentColor" stroke="none" />
      </>
    ),
  },
  http: {
    family: "tcp",
    paths: (
      <>
        <circle cx="12" cy="12" r="8.25" />
        <path d="M3.75 12h16.5M12 3.75c2.2 2.4 3.4 5.2 3.4 8.25s-1.2 5.85-3.4 8.25c-2.2-2.4-3.4-5.2-3.4-8.25s1.2-5.85 3.4-8.25Z" />
      </>
    ),
  },
  trusttunnel: {
    family: "hybrid",
    paths: (
      <>
        <path d="M4.5 19V11a7.5 7.5 0 0 1 15 0v8" />
        <path d="M8.5 19v-7.5a3.5 3.5 0 0 1 7 0V19" />
        <path d="M3 19h18" />
      </>
    ),
  },
  mieru: {
    family: "hybrid",
    paths: (
      <>
        <rect x="3.5" y="7" width="17" height="10" rx="5" />
        <circle cx="9" cy="12" r="1.75" />
        <circle cx="15" cy="12" r="1.75" />
        <path d="M10.75 12h2.5" />
      </>
    ),
  },
  snell: {
    family: "hybrid",
    paths: (
      <>
        <path d="M4 15.5c2.5-5 5-5 7.5 0s5 5 7.5 0" />
        <path d="M6.5 9.5c1.8-3.2 3.7-3.2 5.5 0s3.7 3.2 5.5 0" />
      </>
    ),
  },
  shadowsocks: {
    family: "hybrid",
    paths: (
      <path d="M20.25 4.25 3.75 11l6.4 2.4L18.5 6.5l-6.1 8.4V19.75l3.15-3.45 3.45 1.85 1.25-13.9Z" />
    ),
  },
  socks5: {
    family: "hybrid",
    paths: (
      <path d="M5 8.5h12.5M14 5l3.5 3.5L14 12M19 15.5H6.5M10 12l-3.5 3.5L10 19" />
    ),
  },
  hysteria2: {
    family: "udp",
    paths: (
      <path d="M13.5 3 5.5 13h5.75L10.5 21l8-10h-5.75L13.5 3Z" />
    ),
  },
  tuic: {
    family: "udp",
    paths: (
      <>
        <circle cx="12" cy="12" r="2" fill="currentColor" stroke="none" />
        <path d="M7.5 16.5a6.36 6.36 0 0 1 0-9M16.5 7.5a6.36 6.36 0 0 1 0 9M4.5 19.5a10.6 10.6 0 0 1 0-15M19.5 4.5a10.6 10.6 0 0 1 0 15" />
      </>
    ),
  },
  shadowquic: {
    family: "udp",
    paths: (
      <>
        <path d="M19.2 14.3A7.5 7.5 0 0 1 9.7 4.8a7.5 7.5 0 1 0 9.5 9.5Z" />
        <path d="M14.5 6.5a4 4 0 0 1 3 3" />
      </>
    ),
  },
  select: {
    family: "brand",
    paths: (
      <>
        <path d="M12 6h7M12 12h7M12 18h7" />
        <circle cx="6.5" cy="6" r="1.5" fill="none" stroke="currentColor" strokeWidth={1.2} />
        <circle cx="6.5" cy="12" r="1.5" fill="none" stroke="currentColor" strokeWidth={1.2} />
        <circle cx="6.5" cy="18" r="1.5" fill="none" stroke="currentColor" strokeWidth={1.2} />
      </>
    ),
  },
  "url-test": {
    family: "hybrid",
    paths: (
      <>
        <path d="M4.5 16.5a8 8 0 1 1 15 0" />
        <path d="M12 15.5l4-5" />
        <circle cx="12" cy="15.5" r="1.5" fill="currentColor" stroke="none" />
      </>
    ),
  },
  fallback: {
    family: "warn",
    paths: (
      <>
        <rect x="4" y="5" width="7" height="5" rx="1.5" />
        <rect x="13" y="14" width="7" height="5" rx="1.5" />
        <path d="M11 7.5h3.5a2 2 0 0 1 2 2V12M14.2 10.2L16.5 12.5l2.3-2.3" />
      </>
    ),
  },
  "load-balance": {
    family: "info",
    paths: (
      <>
        <circle cx="5" cy="12" r="2" />
        <circle cx="19" cy="7" r="2" />
        <circle cx="19" cy="17" r="2" />
        <path d="M7 12h3.5l4.5-5H17M10.5 12l4.5 5H17" />
      </>
    ),
  },
  direct: {
    family: "ok",
    paths: <path d="M4.5 12h14M13.5 6.5L19 12l-5.5 5.5" />,
  },
  reject: {
    family: "danger",
    paths: (
      <>
        <circle cx="12" cy="12" r="8" />
        <path d="M6.4 6.4l11.2 11.2" />
      </>
    ),
  },
};

const PROTOCOL_ALIASES: Record<string, string> = {
  socks: "socks5",
  hy2: "hysteria2",
  ss: "shadowsocks",
  ss2022: "shadowsocks",
};

const FALLBACK_ICON: IconEntry = {
  family: "muted",
  paths: (
    <>
      <rect x="4.5" y="4.5" width="15" height="15" rx="4" strokeDasharray="3 2.5" />
      <circle cx="12" cy="12" r="1.5" fill="currentColor" stroke="none" />
    </>
  ),
};

interface ProtocolIconProps {
  protocol: string;
  size?: number;
  className?: string;
}

export default function ProtocolIcon({ protocol, size = 14, className = "" }: ProtocolIconProps) {
  const key = protocol.trim().toLowerCase();
  const canonical = PROTOCOL_ALIASES[key] ?? key;
  const entry = PROTOCOL_ICONS[canonical] ?? FALLBACK_ICON;
  const cls = `proto-icon fam-${entry.family}${className ? ` ${className}` : ""}`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={cls}
      aria-hidden="true"
    >
      {entry.paths}
    </svg>
  );
}
