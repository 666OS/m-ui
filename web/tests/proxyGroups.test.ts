import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  formatExcludeType,
  matchDynamicOutbounds,
  mergedGroupMembers,
  parseExcludeTypes,
  toggleExcludeType,
} from "../src/proxyGroups.ts";

describe("exclude-type helpers", () => {
  it("parses, dedupes, toggles, and formats types cleanly", () => {
    assert.deepEqual(parseExcludeTypes(" Direct | REJECT | direct || "), ["direct", "reject"]);
    assert.deepEqual(toggleExcludeType(["direct"], "reject"), ["direct", "reject"]);
    assert.deepEqual(toggleExcludeType(["direct", "reject"], "direct"), ["reject"]);
    assert.equal(formatExcludeType(["Direct", "reject", "direct"]), "direct|reject");
  });
});

describe("matchDynamicOutbounds", () => {
  const obs = [
    { name: "out-3", type: "socks5", enabled: true },
    { name: "out-1", type: "direct", enabled: true },
    { name: "out-4", type: "http", enabled: false },
    { name: "out-2", type: "trojan", enabled: true },
  ];

  it("includes only enabled non-excluded outbounds sorted by name", () => {
    assert.deepEqual(matchDynamicOutbounds(obs, "direct|reject"), ["out-2", "out-3"]);
    assert.deepEqual(matchDynamicOutbounds(obs, ""), ["out-1", "out-2", "out-3"]);
  });
});

describe("mergedGroupMembers", () => {
  const obs = [
    { name: "out-2", type: "trojan", enabled: true },
    { name: "out-1", type: "socks5", enabled: true },
    { name: "out-d", type: "direct", enabled: true },
  ];

  it("returns explicit proxies when include_all_proxies is false", () => {
    assert.deepEqual(
      mergedGroupMembers({ proxies: ["DIRECT", "out-2"], include_all_proxies: false }, obs),
      ["DIRECT", "out-2"]
    );
  });

  it("preserves explicit order and appends unique dynamic matches", () => {
    assert.deepEqual(
      mergedGroupMembers(
        { proxies: ["DIRECT", "out-2"], include_all_proxies: true, exclude_type: "direct" },
        obs
      ),
      ["DIRECT", "out-2", "out-1"]
    );
  });
});
