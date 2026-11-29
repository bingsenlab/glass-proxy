export type DiffKind = "equal" | "add" | "remove";

export interface DiffLine {
  kind: DiffKind;
  leftLine: number | null;
  rightLine: number | null;
  text: string;
}

export interface LineDiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  equal: number;
  truncated: boolean;
}

export interface HeaderDiffRow {
  key: string;
  leftValue: string | null;
  rightValue: string | null;
  status: "equal" | "added" | "removed" | "changed";
}

/**
 * Lossless JSON pretty-formatter that validates syntax via JSON.parse while preserving
 * exact numeric literals (e.g. 64-bit snowflake IDs that IEEE-754 double would round).
 */
export function prettyFormatJsonLossless(text: string): string | null {
  try {
    JSON.parse(text);
  } catch {
    return null;
  }

  // Guard against quadratic indentation blowup on deeply nested JSON payloads
  const maxOutputLen = Math.min(4 * 1024 * 1024, Math.max(512_000, text.length * 8));
  const parts: string[] = [];
  let outLen = 0;
  let indent = 0;
  let inString = false;
  let escaped = false;
  const n = text.length;

  const push = (chunk: string): boolean => {
    outLen += chunk.length;
    if (outLen > maxOutputLen) return false;
    parts.push(chunk);
    return true;
  };

  for (let i = 0; i < n; i++) {
    const ch = text[i];
    if (inString) {
      if (!push(ch)) return null;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      continue;
    }
    if (ch === '"') {
      inString = true;
      if (!push(ch)) return null;
    } else if (ch === "{" || ch === "[") {
      // Peek next non-whitespace char to keep `{}` / `[]` compact
      let j = i + 1;
      while (j < n && (text[j] === " " || text[j] === "\t" || text[j] === "\n" || text[j] === "\r")) {
        j++;
      }
      if ((ch === "{" && text[j] === "}") || (ch === "[" && text[j] === "]")) {
        if (!push(ch + text[j])) return null;
        i = j;
      } else {
        indent += 2;
        if (outLen + indent + 2 > maxOutputLen) return null;
        if (!push(`${ch}\n${" ".repeat(indent)}`)) return null;
      }
    } else if (ch === "}" || ch === "]") {
      indent = Math.max(0, indent - 2);
      if (outLen + indent + 2 > maxOutputLen) return null;
      if (!push(`\n${" ".repeat(indent)}${ch}`)) return null;
    } else if (ch === ",") {
      if (outLen + indent + 2 > maxOutputLen) return null;
      if (!push(`,\n${" ".repeat(indent)}`)) return null;
    } else if (ch === ":") {
      if (!push(": ")) return null;
    } else {
      if (!push(ch)) return null;
    }
  }
  return parts.join("");
}

export function prettyFormatForDiff(text: string, contentType: string | null): string {
  if (!text) return "";
  const ct = (contentType ?? "").toLowerCase();
  const trimmed = text.trimStart();
  if (ct.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return prettyFormatJsonLossless(text) ?? text;
  }
  return text;
}

export function computeHeaderDiff(
  leftHeaders: [string, string][],
  rightHeaders: [string, string][],
): HeaderDiffRow[] {
  const leftMap = new Map<string, { origKey: string; values: string[] }>();
  const rightMap = new Map<string, { origKey: string; values: string[] }>();

  for (const [k, v] of leftHeaders) {
    const low = k.toLowerCase();
    const cur = leftMap.get(low);
    if (cur) cur.values.push(v);
    else leftMap.set(low, { origKey: k, values: [v] });
  }
  for (const [k, v] of rightHeaders) {
    const low = k.toLowerCase();
    const cur = rightMap.get(low);
    if (cur) cur.values.push(v);
    else rightMap.set(low, { origKey: k, values: [v] });
  }

  const allKeys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  return allKeys.map((low) => {
    const l = leftMap.get(low);
    const r = rightMap.get(low);
    const lv = l ? l.values.join("\n") : null;
    const rv = r ? r.values.join("\n") : null;
    const key = l?.origKey ?? r?.origKey ?? low;
    const sameValues =
      l !== undefined &&
      r !== undefined &&
      l.values.length === r.values.length &&
      l.values.every((val, idx) => val === r.values[idx]);
    const status: HeaderDiffRow["status"] =
      lv === null ? "added" : rv === null ? "removed" : sameValues ? "equal" : "changed";
    return { key, leftValue: lv, rightValue: rv, status };
  });
}

const MAX_LCS_CELLS = 4_000_000;

/**
 * Pure-TS LCS line diff with common prefix/suffix trimming and memory guardrail for very large bodies.
 */
export function computeLineDiff(leftText: string, rightText: string): LineDiffResult {
  const left = leftText === "" ? [] : leftText.replace(/\r\n/g, "\n").split("\n");
  const right = rightText === "" ? [] : rightText.replace(/\r\n/g, "\n").split("\n");

  let start = 0;
  while (start < left.length && start < right.length && left[start] === right[start]) {
    start++;
  }
  let endL = left.length - 1;
  let endR = right.length - 1;
  while (endL >= start && endR >= start && left[endL] === right[endR]) {
    endL--;
    endR--;
  }

  const prefix: DiffLine[] = [];
  for (let i = 0; i < start; i++) {
    prefix.push({ kind: "equal", leftLine: i + 1, rightLine: i + 1, text: left[i] });
  }

  const midL = left.slice(start, endL + 1);
  const midR = right.slice(start, endR + 1);
  const middle: DiffLine[] = [];
  let truncated = false;

  if (midL.length * midR.length > MAX_LCS_CELLS) {
    truncated = true;
    const maxLen = Math.max(midL.length, midR.length);
    for (let i = 0; i < maxLen; i++) {
      const a = midL[i];
      const b = midR[i];
      if (a !== undefined && b !== undefined && a === b) {
        middle.push({ kind: "equal", leftLine: start + i + 1, rightLine: start + i + 1, text: a });
      } else {
        if (a !== undefined) {
          middle.push({ kind: "remove", leftLine: start + i + 1, rightLine: null, text: a });
        }
        if (b !== undefined) {
          middle.push({ kind: "add", leftLine: null, rightLine: start + i + 1, text: b });
        }
      }
    }
  } else {
    const n = midL.length;
    const m = midR.length;
    const cols = m + 1;
    const dp = new Int32Array((n + 1) * cols);

    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        if (midL[i] === midR[j]) {
          dp[i * cols + j] = dp[(i + 1) * cols + (j + 1)] + 1;
        } else {
          const down = dp[(i + 1) * cols + j];
          const rightVal = dp[i * cols + (j + 1)];
          dp[i * cols + j] = down >= rightVal ? down : rightVal;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (midL[i] === midR[j]) {
        middle.push({
          kind: "equal",
          leftLine: start + i + 1,
          rightLine: start + j + 1,
          text: midL[i],
        });
        i++;
        j++;
      } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
        middle.push({ kind: "remove", leftLine: start + i + 1, rightLine: null, text: midL[i] });
        i++;
      } else {
        middle.push({ kind: "add", leftLine: null, rightLine: start + j + 1, text: midR[j] });
        j++;
      }
    }
    while (i < n) {
      middle.push({ kind: "remove", leftLine: start + i + 1, rightLine: null, text: midL[i] });
      i++;
    }
    while (j < m) {
      middle.push({ kind: "add", leftLine: null, rightLine: start + j + 1, text: midR[j] });
      j++;
    }
  }

  const suffix: DiffLine[] = [];
  const suffixLen = left.length - 1 - endL;
  for (let k = 0; k < suffixLen; k++) {
    suffix.push({
      kind: "equal",
      leftLine: endL + 2 + k,
      rightLine: endR + 2 + k,
      text: left[endL + 1 + k],
    });
  }

  const lines = [...prefix, ...middle, ...suffix];
  let added = 0;
  let removed = 0;
  let equal = 0;
  for (const line of lines) {
    if (line.kind === "add") added++;
    else if (line.kind === "remove") removed++;
    else equal++;
  }

  return { lines, added, removed, equal, truncated };
}
