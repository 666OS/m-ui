export type YamlTokenKind = "plain" | "key" | "str" | "num" | "bool" | "comment" | "punct";

export interface YamlToken {
  kind: YamlTokenKind;
  text: string;
}

const BOOL_NULL_RE = /^(?:true|false|null|~)$/;
const NUM_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
const KEY_RE = /^(\s*(?:-\s+)?)((?:"(?:\\.|[^"])*"|'(?:''|[^'])*'|[^:#\s][^:]*?))(\s*:)(\s.*|$)/;
const LIST_DASH_RE = /^(\s*)(-)(\s+|$)(.*)$/;

function tokenizeValue(raw: string): YamlToken[] {
  if (!raw) return [];
  const lead = raw.match(/^\s*/)?.[0] ?? "";
  const rest = raw.slice(lead.length);
  const tokens: YamlToken[] = lead ? [{ kind: "plain", text: lead }] : [];
  if (!rest) return tokens;

  if (rest.startsWith("#")) {
    tokens.push({ kind: "comment", text: rest });
    return tokens;
  }

  let value = rest;
  let comment = "";
  const hashIdx = findInlineComment(rest);
  if (hashIdx >= 0) {
    value = rest.slice(0, hashIdx);
    comment = rest.slice(hashIdx);
  }

  const trail = value.match(/\s*$/)?.[0] ?? "";
  const core = trail ? value.slice(0, value.length - trail.length) : value;

  if (core) {
    if (
      (core.startsWith('"') && core.endsWith('"') && core.length >= 2) ||
      (core.startsWith("'") && core.endsWith("'") && core.length >= 2)
    ) {
      tokens.push({ kind: "str", text: core });
    } else if (BOOL_NULL_RE.test(core)) {
      tokens.push({ kind: "bool", text: core });
    } else if (NUM_RE.test(core)) {
      tokens.push({ kind: "num", text: core });
    } else {
      tokens.push({ kind: "plain", text: core });
    }
  }
  if (trail) tokens.push({ kind: "plain", text: trail });
  if (comment) tokens.push({ kind: "comment", text: comment });
  return tokens;
}

function findInlineComment(s: string): number {
  let quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === "\\" && quote === '"') {
        i++;
      } else if (ch === quote) {
        if (quote === "'" && s[i + 1] === "'") {
          i++;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#" && i > 0 && /\s/.test(s[i - 1])) {
      return i;
    }
  }
  return -1;
}

export function tokenizeYamlLine(line: string): YamlToken[] {
  if (!line) return [];
  const trimmed = line.trimStart();
  if (trimmed.startsWith("#")) {
    return [{ kind: "comment", text: line }];
  }

  const keyMatch = line.match(KEY_RE);
  if (keyMatch) {
    const [, prefix, key, colon, tail] = keyMatch;
    const tokens: YamlToken[] = [];
    if (prefix) {
      const dashIdx = prefix.indexOf("-");
      if (dashIdx >= 0) {
        if (dashIdx > 0) tokens.push({ kind: "plain", text: prefix.slice(0, dashIdx) });
        tokens.push({ kind: "punct", text: "-" });
        if (dashIdx + 1 < prefix.length) tokens.push({ kind: "plain", text: prefix.slice(dashIdx + 1) });
      } else {
        tokens.push({ kind: "plain", text: prefix });
      }
    }
    tokens.push({ kind: "key", text: key });
    tokens.push({ kind: "punct", text: colon });
    tokens.push(...tokenizeValue(tail));
    return tokens;
  }

  const dashMatch = line.match(LIST_DASH_RE);
  if (dashMatch) {
    const [, indent, dash, space, tail] = dashMatch;
    const tokens: YamlToken[] = [];
    if (indent) tokens.push({ kind: "plain", text: indent });
    tokens.push({ kind: "punct", text: dash });
    if (space) tokens.push({ kind: "plain", text: space });
    tokens.push(...tokenizeValue(tail));
    return tokens;
  }

  return tokenizeValue(line);
}

export function tokenizeYaml(yaml: string): YamlToken[][] {
  return yaml.split("\n").map(tokenizeYamlLine);
}
