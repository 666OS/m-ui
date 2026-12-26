import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createLatestGuard } from "../src/latest.ts";
import { validateRouteName } from "../src/naming.ts";

describe("createLatestGuard", () => {
  it("aborts older requests and rejects stale completions", () => {
    const guard = createLatestGuard();
    const first = guard.begin();
    assert.equal(guard.isCurrent(first.seq, first.signal), true);

    const second = guard.begin();
    assert.equal(first.signal.aborted, true);
    assert.equal(guard.isCurrent(first.seq, first.signal), false);
    assert.equal(second.signal.aborted, false);
    assert.equal(guard.isCurrent(second.seq, second.signal), true);

    guard.cancel();
    assert.equal(second.signal.aborted, true);
    assert.equal(guard.isCurrent(second.seq, second.signal), false);
  });
});

describe("validateRouteName", () => {
  it("rejects empty, traversal, slashes, commas, control chars, and reserved names", () => {
    assert.equal(validateRouteName("   "), "required");
    for (const bad of [".", "..", "a/b", "/lead", "trail/", "a\\b", "..\\etc"]) {
      assert.equal(validateRouteName(bad), "invalid_path", bad);
    }
    for (const bad of ["a,b", "a\nb", "a\rb", "a\x00b", "a\x7fb"]) {
      assert.equal(validateRouteName(bad), "invalid_chars", bad);
    }
    for (const reserved of ["DIRECT", "direct", "REJECT", "reject-drop", "COMPATIBLE", "pass", "global"]) {
      assert.equal(validateRouteName(reserved), "reserved", reserved);
    }
  });

  it("allows unicode, emoji, mixed case, digits, and boolean-like names", () => {
    for (const good of ["测试出站", "🚀-node", "out-1", "123", "true", "node.example", "a b"]) {
      assert.equal(validateRouteName(good), null, good);
    }
  });
});
