import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { tokenizeYaml, tokenizeYamlLine } from "../src/yaml.ts";

describe("tokenizeYamlLine", () => {
  it("highlights full-line comments", () => {
    assert.deepEqual(tokenizeYamlLine("  # active config"), [
      { kind: "comment", text: "  # active config" },
    ]);
  });

  it("highlights keys, colons, booleans, null, and numbers", () => {
    assert.deepEqual(tokenizeYamlLine("port: 443"), [
      { kind: "key", text: "port" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "num", text: "443" },
    ]);
    assert.deepEqual(tokenizeYamlLine("enable: true"), [
      { kind: "key", text: "enable" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "bool", text: "true" },
    ]);
    assert.deepEqual(tokenizeYamlLine("empty: ~"), [
      { kind: "key", text: "empty" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "bool", text: "~" },
    ]);
    assert.deepEqual(tokenizeYamlLine("opt: null"), [
      { kind: "key", text: "opt" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "bool", text: "null" },
    ]);
  });

  it("highlights quoted strings and preserves inline comments outside quotes", () => {
    assert.deepEqual(tokenizeYamlLine('name: "edge #1" # note'), [
      { kind: "key", text: "name" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "str", text: '"edge #1"' },
      { kind: "plain", text: " " },
      { kind: "comment", text: "# note" },
    ]);
    assert.deepEqual(tokenizeYamlLine("  - 'https://dns.google/dns-query'"), [
      { kind: "plain", text: "  " },
      { kind: "punct", text: "-" },
      { kind: "plain", text: " " },
      { kind: "str", text: "'https://dns.google/dns-query'" },
    ]);
  });

  it("keeps unquoted paths, hosts, and UUIDs plain", () => {
    assert.deepEqual(tokenizeYamlLine("cert: /var/lib/m-ui/certs/cert-1.crt"), [
      { kind: "key", text: "cert" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "plain", text: "/var/lib/m-ui/certs/cert-1.crt" },
    ]);
    assert.deepEqual(tokenizeYamlLine("  - 1.1.1.1"), [
      { kind: "plain", text: "  " },
      { kind: "punct", text: "-" },
      { kind: "plain", text: " " },
      { kind: "plain", text: "1.1.1.1" },
    ]);
  });

  it("handles list item mappings and multi-line documents", () => {
    assert.deepEqual(tokenizeYamlLine("  - name: vless-1"), [
      { kind: "plain", text: "  " },
      { kind: "punct", text: "-" },
      { kind: "plain", text: " " },
      { kind: "key", text: "name" },
      { kind: "punct", text: ":" },
      { kind: "plain", text: " " },
      { kind: "plain", text: "vless-1" },
    ]);
    const lines = tokenizeYaml("a: 1\nb: false");
    assert.equal(lines.length, 2);
  });
});
