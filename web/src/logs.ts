export type LogLevel = "DEBUG" | "INFO" | "WARN" | "ERROR";
export type LogLevelFilter = "ALL" | LogLevel;

export interface LogEntry {
  id: number;
  time?: string;
  level: LogLevel;
  message: string;
  fields?: Record<string, string>;
  formatted?: string;
  searchKey?: string;
}

export const LOG_LEVEL_OPTIONS: readonly { value: LogLevelFilter; label: string }[] = [
  { value: "ALL", label: "All" },
  { value: "DEBUG", label: "DEBUG" },
  { value: "INFO", label: "INFO" },
  { value: "WARN", label: "WARN" },
  { value: "ERROR", label: "ERROR" },
];

export function normalizeLogLevel(raw?: string): LogLevel {
  const lv = (raw ?? "").trim().toLowerCase();
  if (lv === "debug") return "DEBUG";
  if (lv === "warn" || lv === "warning") return "WARN";
  if (lv === "error" || lv === "err" || lv === "fatal" || lv === "panic") return "ERROR";
  return "INFO";
}

export function streamLevelForFilter(
  filter: LogLevelFilter,
): "debug" | "info" | "warning" | "error" {
  if (filter === "INFO") return "info";
  if (filter === "WARN") return "warning";
  if (filter === "ERROR") return "error";
  return "debug";
}

export function formatLogEntryText(entry: LogEntry): string {
  if (entry.formatted !== undefined) return entry.formatted;
  const parts: string[] = [];
  if (entry.time) parts.push(`time="${entry.time}"`);
  parts.push(`level=${entry.level}`);
  parts.push(`msg=${JSON.stringify(entry.message)}`);
  if (entry.fields) {
    for (const [k, v] of Object.entries(entry.fields)) {
      parts.push(`${k}=${v}`);
    }
  }
  return parts.join(" ");
}

export function prepareLogEntry(entry: LogEntry): LogEntry {
  const formatted = formatLogEntryText(entry);
  let searchKey = `${entry.time ?? ""} ${entry.level} ${entry.message}`.toLowerCase();
  if (entry.fields) {
    for (const [k, v] of Object.entries(entry.fields)) {
      searchKey += ` ${k}=${v}`.toLowerCase();
    }
  }
  return { ...entry, formatted, searchKey };
}

interface FilterLogsOptions {
  level: LogLevelFilter;
  query: string;
}

export function filterLogEntries(
  entries: readonly LogEntry[],
  options: FilterLogsOptions,
): LogEntry[] {
  const q = options.query.trim().toLowerCase();
  const hasLevel = options.level !== "ALL";
  if (!hasLevel && q.length === 0) return entries.slice();

  const out: LogEntry[] = [];
  for (const entry of entries) {
    if (hasLevel && entry.level !== options.level) continue;
    if (q.length > 0) {
      let haystack = entry.searchKey;
      if (haystack === undefined) {
        haystack = `${entry.time ?? ""} ${entry.level} ${entry.message}`.toLowerCase();
        if (entry.fields) {
          for (const [k, v] of Object.entries(entry.fields)) {
            haystack += ` ${k}=${v}`.toLowerCase();
          }
        }
      }
      if (!haystack.includes(q)) continue;
    }
    out.push(entry);
  }
  return out;
}
