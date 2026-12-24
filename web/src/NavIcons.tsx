import type { ReactNode } from "react";

interface IconProps {
  children: ReactNode;
}

function NavIcon({ children }: IconProps) {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className="nav-icon"
    >
      {children}
    </svg>
  );
}

export function OverviewIcon() {
  return (
    <NavIcon>
      <rect x="3" y="3" width="7.5" height="7.5" rx="2" />
      <rect x="13.5" y="3" width="7.5" height="7.5" rx="2" />
      <rect x="3" y="13.5" width="7.5" height="7.5" rx="2" />
      <rect x="13.5" y="13.5" width="7.5" height="7.5" rx="2" />
    </NavIcon>
  );
}

export function InboundsIcon() {
  return (
    <NavIcon>
      <path d="M15 3h3a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3h-3" />
      <path d="M10 17l5-5-5-5" />
      <path d="M15 12H3" />
    </NavIcon>
  );
}

export function UsersIcon() {
  return (
    <NavIcon>
      <circle cx="12" cy="8" r="4" />
      <path d="M5 20a7 7 0 0 1 14 0" />
    </NavIcon>
  );
}

export function OutboundsIcon() {
  return (
    <NavIcon>
      <path d="M9 3H6a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3h3" />
      <path d="M16 17l5-5-5-5" />
      <path d="M21 12H9" />
    </NavIcon>
  );
}

export function ProxyGroupsIcon() {
  return (
    <NavIcon>
      <rect x="3" y="4" width="6" height="6" rx="1.5" />
      <rect x="15" y="4" width="6" height="6" rx="1.5" />
      <rect x="9" y="14" width="6" height="6" rx="1.5" />
      <path d="M9 7h6M12 10v4" />
    </NavIcon>
  );
}

export function RulesIcon() {
  return (
    <NavIcon>
      <path d="M8 6h13M8 12h13M8 18h13" />
      <circle cx="4" cy="6" r="1" />
      <circle cx="4" cy="12" r="1" />
      <circle cx="4" cy="18" r="1" />
    </NavIcon>
  );
}

export function CertificatesIcon() {
  return (
    <NavIcon>
      <path d="M12 3l8 3v6c0 5-3.4 8.2-8 9-4.6-.8-8-4-8-9V6l8-3z" />
      <path d="M9 12l2 2 4-4" />
    </NavIcon>
  );
}

export function ConfigIcon() {
  return (
    <NavIcon>
      <path d="M4 7h16M4 17h16" />
      <circle cx="9" cy="7" r="2.5" />
      <circle cx="15" cy="17" r="2.5" />
    </NavIcon>
  );
}

export function LogsIcon() {
  return (
    <NavIcon>
      <rect x="3" y="4" width="18" height="16" rx="3" />
      <path d="M7.5 9.5L10.5 12l-3 2.5" />
      <path d="M12.5 14.5h4" />
    </NavIcon>
  );
}

export function SettingsIcon() {
  return (
    <NavIcon>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
    </NavIcon>
  );
}
