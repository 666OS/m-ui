import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { apiUrl } from "./api";
import { useI18n } from "./i18n";
import {
  filterLogEntries,
  formatLogEntryText,
  LOG_LEVEL_OPTIONS,
  type LogEntry,
  type LogLevel,
  type LogLevelFilter,
  normalizeLogLevel,
  prepareLogEntry,
  streamLevelForFilter,
} from "./logs";

interface LogsViewProps {
  headerActionsContainer?: HTMLElement | null;
  onToast: (msg: string) => void;
}

interface RawSSELogEntry {
  time?: string;
  level?: string;
  message?: string;
  fields?: Record<string, string>;
}

type StreamState = "live" | "connecting" | "reconnecting" | "paused";

const MAX_LIVE_ENTRIES = 1000;
const FLUSH_INTERVAL_MS = 60;

function logLineClass(level: LogLevel): string {
  if (level === "ERROR") return "log-line log-line-error";
  if (level === "WARN") return "log-line log-line-warn";
  if (level === "DEBUG") return "log-line log-line-debug";
  return "log-line";
}

export default function LogsView({ headerActionsContainer, onToast }: LogsViewProps) {
  const { t } = useI18n();
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [search, setSearch] = useState("");
  const [level, setLevel] = useState<LogLevelFilter>("ALL");
  const [live, setLive] = useState(true);
  const [streamState, setStreamState] = useState<StreamState>("connecting");

  const viewerRef = useRef<HTMLPreElement>(null);
  const followBottomRef = useRef(true);
  const nextIdRef = useRef(1);
  const esRef = useRef<EventSource | null>(null);
  const mountedRef = useRef(true);
  const pendingRef = useRef<LogEntry[]>([]);
  const flushTimerRef = useRef<number | null>(null);
  const rafRef = useRef<number | null>(null);

  const cancelPendingFlush = useCallback(() => {
    if (flushTimerRef.current !== null) {
      window.clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    if (rafRef.current !== null) {
      window.cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
  }, []);

  const flushPending = useCallback(() => {
    flushTimerRef.current = null;
    rafRef.current = null;
    const batch = pendingRef.current;
    if (batch.length === 0 || !mountedRef.current) return;
    pendingRef.current = [];
    setEntries((prev) => {
      if (prev.length + batch.length <= MAX_LIVE_ENTRIES) {
        return prev.concat(batch);
      }
      if (batch.length >= MAX_LIVE_ENTRIES) {
        return batch.slice(batch.length - MAX_LIVE_ENTRIES);
      }
      const keep = MAX_LIVE_ENTRIES - batch.length;
      return prev.slice(prev.length - keep).concat(batch);
    });
    setStreamState("live");
  }, []);

  const scheduleFlush = useCallback(() => {
    if (flushTimerRef.current !== null || rafRef.current !== null) return;
    flushTimerRef.current = window.setTimeout(() => {
      flushTimerRef.current = null;
      rafRef.current = window.requestAnimationFrame(flushPending);
    }, FLUSH_INTERVAL_MS);
  }, [flushPending]);

  const closeStream = useCallback(() => {
    if (esRef.current) {
      esRef.current.close();
      esRef.current = null;
    }
    cancelPendingFlush();
  }, [cancelPendingFlush]);

  const openStream = useCallback(() => {
    closeStream();
    if (!mountedRef.current || document.visibilityState === "hidden") {
      setStreamState("paused");
      return;
    }
    setStreamState("connecting");
    const streamLevel = streamLevelForFilter(level);
    const es = new EventSource(apiUrl(`/api/system/logs/stream?level=${encodeURIComponent(streamLevel)}`));
    esRef.current = es;

    es.onopen = () => {
      if (!mountedRef.current || esRef.current !== es) return;
      setStreamState("live");
    };

    es.addEventListener("log", (ev) => {
      if (!mountedRef.current || esRef.current !== es) return;
      try {
        const raw = JSON.parse((ev as MessageEvent<string>).data) as RawSSELogEntry;
        const entry = prepareLogEntry({
          id: nextIdRef.current++,
          time: raw.time,
          level: normalizeLogLevel(raw.level),
          message: raw.message ?? "",
          fields: raw.fields,
        });
        pendingRef.current.push(entry);
        if (pendingRef.current.length > MAX_LIVE_ENTRIES) {
          pendingRef.current.splice(0, pendingRef.current.length - MAX_LIVE_ENTRIES);
        }
        scheduleFlush();
      } catch {
      }
    });

    es.onerror = () => {
      if (!mountedRef.current || esRef.current !== es) return;
      if (document.visibilityState === "hidden") {
        closeStream();
        setStreamState("paused");
        return;
      }
      setStreamState("reconnecting");
    };
  }, [closeStream, level, scheduleFlush]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      closeStream();
    };
  }, [closeStream]);

  useEffect(() => {
    if (!live) {
      closeStream();
      setStreamState("paused");
      return;
    }
    openStream();

    const onVisibility = () => {
      if (!mountedRef.current || !live) return;
      if (document.visibilityState === "hidden") {
        closeStream();
        setStreamState("paused");
      } else {
        openStream();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      closeStream();
    };
  }, [live, openStream, closeStream]);

  const visibleEntries = useMemo(
    () => filterLogEntries(entries, { level, query: search }),
    [entries, level, search],
  );

  useEffect(() => {
    const el = viewerRef.current;
    if (!el || !followBottomRef.current) return;
    const raf = window.requestAnimationFrame(() => {
      el.scrollTop = el.scrollHeight;
    });
    return () => window.cancelAnimationFrame(raf);
  }, [visibleEntries]);

  const handleScroll = () => {
    const el = viewerRef.current;
    if (!el) return;
    followBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
  };

  const handleClear = () => {
    pendingRef.current = [];
    setEntries([]);
    followBottomRef.current = true;
  };

  const handleCopy = async () => {
    if (visibleEntries.length === 0) return;
    try {
      await navigator.clipboard.writeText(visibleEntries.map(formatLogEntryText).join("\n"));
      onToast(t("logs.copiedToast"));
    } catch {
      onToast(t("certs.clipboardErr"));
    }
  };

  const hasFilter = level !== "ALL" || search.trim().length > 0;

  const emptyMessage = (() => {
    if (hasFilter && entries.length > 0) return t("logs.emptyFilter");
    if (!live) return t("logs.emptyPaused");
    if (streamState === "connecting") return t("logs.emptyConnecting");
    if (streamState === "reconnecting") return t("logs.emptyReconnecting");
    return t("logs.emptyWaiting");
  })();

  const statusText =
    streamState === "live"
      ? t("logs.live")
      : streamState === "connecting"
        ? t("logs.connecting")
        : streamState === "reconnecting"
          ? t("logs.reconnecting")
          : t("logs.paused");

  const liveBtnClass = `btn btn-secondary btn-sm overview-live-btn${
    streamState === "live"
      ? " is-live"
      : streamState === "connecting" || streamState === "reconnecting"
        ? " is-connecting"
        : ""
  }`;

  const headerControls = (
    <div className="page-head-actions">
      <button
        type="button"
        className={liveBtnClass}
        aria-pressed={live}
        onClick={() => setLive((v) => !v)}
      >
        <span className="overview-live-dot" aria-hidden="true" />
        {statusText}
      </button>
      <button
        type="button"
        className="btn btn-secondary btn-sm"
        disabled={visibleEntries.length === 0}
        onClick={() => void handleCopy()}
      >
        {t("common.copy")}
      </button>
      <button
        type="button"
        className="btn btn-secondary btn-sm"
        disabled={entries.length === 0}
        onClick={handleClear}
      >
        {t("logs.clear")}
      </button>
    </div>
  );

  return (
    <>
      {headerActionsContainer && createPortal(headerControls, headerActionsContainer)}
      <div className="tray logs-page-tray">
        <div className="tray-head logs-filter-head">
          <div className="logs-search-wrap">
            <input
              type="text"
              className="logs-search-input"
              placeholder={t("logs.searchPlaceholder")}
              aria-label={t("logs.searchPlaceholder")}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {search.length > 0 && (
              <button
                type="button"
                className="logs-search-clear"
                aria-label={t("logs.clearSearch")}
                onClick={() => setSearch("")}
              >
                ×
              </button>
            )}
          </div>
          <div className="logs-level-field">
            <label htmlFor="logs-level" className="text-xs muted">
              {t("logs.level")}
            </label>
            <select
              id="logs-level"
              aria-label={t("logs.levelFilterAria")}
              className="logs-level-select"
              value={level}
              onChange={(e) => setLevel(e.target.value as LogLevelFilter)}
            >
              {LOG_LEVEL_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="tray-body logs-page-body">
          {visibleEntries.length === 0 ? (
            <div className="log-empty log-empty-full text-sm muted">{emptyMessage}</div>
          ) : (
            <pre
              ref={viewerRef}
              className="code-surface log-viewer log-viewer-full"
              aria-label={t("logs.viewerAria")}
              tabIndex={0}
              onScroll={handleScroll}
            >
              {visibleEntries.map((entry, idx) => (
                <span key={entry.id} className={logLineClass(entry.level)}>
                  {entry.formatted ?? formatLogEntryText(entry)}
                  {idx < visibleEntries.length - 1 ? "\n" : ""}
                </span>
              ))}
            </pre>
          )}
        </div>
      </div>
    </>
  );
}
