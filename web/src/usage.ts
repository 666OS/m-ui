import { User } from "./api";
import type { I18nKey } from "./i18n";

const GB = 1024 * 1024 * 1024;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  const decimals = idx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${Number(value.toFixed(decimals))} ${units[idx]}`;
}

export function gbInputToBytes(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const gb = Number(trimmed);
  if (!Number.isFinite(gb) || gb <= 0) return null;
  return Math.round(gb * GB);
}

export function bytesToGBInput(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return "";
  const gb = bytes / GB;
  const fixed = gb >= 0.0001 ? gb.toFixed(6) : gb.toFixed(9);
  const trimmed = fixed.replace(/\.?0+$/, "");
  return trimmed === "0" || trimmed === "" ? String(gb) : trimmed;
}

export function dateInputToUnix(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const parts = trimmed.split("-").map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isFinite(n))) return null;
  const d = new Date(parts[0], parts[1] - 1, parts[2], 23, 59, 59);
  return Math.floor(d.getTime() / 1000);
}

export function unixToDateInput(ts?: number | null): string {
  if (!ts || ts <= 0) return "";
  const d = new Date(ts * 1000);
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

export function formatDate(ts?: number | null): string {
  if (!ts || ts <= 0) return "";
  return unixToDateInput(ts);
}

type UserLimitState = "active" | "disabled" | "quota_exceeded" | "expired";

function isQuotaExceeded(u: User): boolean {
  return Boolean(u.quota_bytes && u.quota_bytes > 0 && u.traffic_up + u.traffic_down >= u.quota_bytes);
}

export function isUserExpired(u: User, nowSec = Math.floor(Date.now() / 1000)): boolean {
  return Boolean(u.expires_at && u.expires_at > 0 && nowSec >= u.expires_at);
}

export function isExpiringSoon(u: User, nowSec = Math.floor(Date.now() / 1000)): boolean {
  if (!u.expires_at || u.expires_at <= 0) return false;
  const diff = u.expires_at - nowSec;
  return diff > 0 && diff <= 7 * 86400;
}

export function userLimitState(u: User, nowSec = Math.floor(Date.now() / 1000)): UserLimitState {
  if (isQuotaExceeded(u)) return "quota_exceeded";
  if (isUserExpired(u, nowSec)) return "expired";
  return u.enabled ? "active" : "disabled";
}

export function statusBadgeMeta(state: UserLimitState): { labelKey: I18nKey; className: string; hintKey?: I18nKey } {
  switch (state) {
    case "quota_exceeded":
      return {
        labelKey: "users.statusQuotaExceeded",
        className: "badge badge-danger",
        hintKey: "users.hintQuotaExceeded",
      };
    case "expired":
      return {
        labelKey: "users.statusExpired",
        className: "badge badge-danger",
        hintKey: "users.hintExpired",
      };
    case "disabled":
      return {
        labelKey: "users.statusDisabled",
        className: "badge",
        hintKey: "users.hintDisabled",
      };
    default:
      return { labelKey: "users.statusActive", className: "badge badge-ok" };
  }
}

export function formatRefNames(refs: { name: string }[]): string {
  return refs.map((r) => r.name).join(", ");
}

export function usageBarMeta(u: User): { pct: number; toneClass: string } | null {
  if (!u.quota_bytes || u.quota_bytes <= 0) return null;
  const used = u.traffic_up + u.traffic_down;
  const pct = Math.min(100, Math.max(0, (used / u.quota_bytes) * 100));
  const toneClass = pct >= 90 ? "is-danger" : pct >= 70 ? "is-warn" : "is-ok";
  return { pct, toneClass };
}
