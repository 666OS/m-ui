import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  filterLogEntries,
  formatLogEntryText,
  type LogEntry,
  normalizeLogLevel,
  streamLevelForFilter,
} from "../src/logs.ts";

describe("normalizeLogLevel", () => {
  it("normalizes Mihomo level names to canonical uppercase levels", () => {
    assert.equal(normalizeLogLevel("debug"), "DEBUG");
    assert.equal(normalizeLogLevel("INFO"), "INFO");
    assert.equal(normalizeLogLevel("warning"), "WARN");
    assert.equal(normalizeLogLevel("warn"), "WARN");
    assert.equal(normalizeLogLevel("error"), "ERROR");
    assert.equal(normalizeLogLevel("fatal"), "ERROR");
    assert.equal(normalizeLogLevel(""), "INFO");
    assert.equal(normalizeLogLevel(undefined), "INFO");
  });
});

describe("streamLevelForFilter", () => {
  it("maps UI log level filters to Mihomo stream level query values", () => {
    assert.equal(streamLevelForFilter("ALL"), "debug");
    assert.equal(streamLevelForFilter("DEBUG"), "debug");
    assert.equal(streamLevelForFilter("INFO"), "info");
    assert.equal(streamLevelForFilter("WARN"), "warning");
    assert.equal(streamLevelForFilter("ERROR"), "error");
  });
});

describe("formatLogEntryText", () => {
  it("formats structured entries cleanly for copy/display", () => {
    const line = formatLogEntryText({
      id: 1,
      time: "2026-12-22T11:30:00Z",
      level: "WARN",
      message: "handshake failed",
      fields: { host: "example.com" },
    });
    assert.equal(
      line,
      'time="2026-12-22T11:30:00Z" level=WARN msg="handshake failed" host=example.com',
    );
  });

  it("omits optional time and fields when absent", () => {
    const line = formatLogEntryText({ id: 2, level: "INFO", message: "ready" });
    assert.equal(line, 'level=INFO msg="ready"');
  });
});

describe("filterLogEntries", () => {
  const sample: LogEntry[] = [
    { id: 1, time: "10:00:01", level: "INFO", message: "listener started", fields: { name: "in-1" } },
    { id: 2, time: "10:00:02", level: "WARN", message: "slow DNS lookup", fields: { host: "example.com" } },
    { id: 3, time: "10:00:03", level: "ERROR", message: "TLS EOF" },
    { id: 4, time: "10:00:04", level: "DEBUG", message: "matched rule", fields: { rule: "DIRECT" } },
  ];

  it("returns all entries when no filter is active", () => {
    assert.equal(filterLogEntries(sample, { level: "ALL", query: "" }).length, 4);
  });

  it("filters by canonical level", () => {
    const res = filterLogEntries(sample, { level: "WARN", query: "" });
    assert.deepEqual(res.map((e) => e.id), [2]);
  });

  it("matches case-insensitive substring across time, level, message, and fields", () => {
    assert.deepEqual(filterLogEntries(sample, { level: "ALL", query: "EXAMPLE.COM" }).map((e) => e.id), [2]);
    assert.deepEqual(filterLogEntries(sample, { level: "ALL", query: "10:00:03" }).map((e) => e.id), [3]);
    assert.deepEqual(filterLogEntries(sample, { level: "DEBUG", query: "direct" }).map((e) => e.id), [4]);
    assert.deepEqual(filterLogEntries(sample, { level: "ERROR", query: "dns" }).map((e) => e.id), []);
  });
});
