import type { SslRulesConfig } from "@/types/ipc";

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.cn",
  "net.cn",
  "org.cn",
  "edu.cn",
  "gov.cn",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "com.hk",
  "com.tw",
  "com.sg",
  "co.kr",
  "com.br",
  "com.mx",
  "co.in",
  "co.nz",
  "co.za",
]);

function normalizePattern(raw: string): string {
  let text = raw.trim().toLowerCase();
  if (text.includes("://")) {
    text = text.split("://", 2)[1] ?? "";
  }
  if (text.includes("/")) {
    text = text.split("/", 2)[0] ?? "";
  }
  return text.trim();
}

function splitPatternHostPort(raw: string): { host: string; port: number | null } {
  const pat = normalizePattern(raw);
  if (!pat) return { host: "", port: null };
  if (pat.startsWith("[") && pat.includes("]:")) {
    const idx = pat.lastIndexOf("]:");
    const portPart = pat.slice(idx + 2);
    if (/^\d+$/.test(portPart)) {
      return { host: pat.slice(1, idx), port: Number(portPart) };
    }
  }
  if (pat.startsWith("[") && pat.endsWith("]")) {
    return { host: pat.slice(1, -1), port: null };
  }
  const firstColon = pat.indexOf(":");
  if (firstColon !== -1 && firstColon === pat.lastIndexOf(":")) {
    const portPart = pat.slice(firstColon + 1);
    if (/^\d+$/.test(portPart)) {
      return { host: pat.slice(0, firstColon), port: Number(portPart) };
    }
  }
  return { host: pat, port: null };
}

function stripHostPort(raw: string): string {
  return splitPatternHostPort(raw).host;
}

function isWildcardPattern(pattern: string): boolean {
  const { host } = splitPatternHostPort(pattern);
  if (!host || isIpLiteral(host)) return false;
  return /[*?[]/.test(host);
}

export function isIpLiteral(host: string): boolean {
  const h = stripHostPort(host);
  if (!h) return false;
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(h)) {
    return h.split(".").every((oct) => Number(oct) <= 255);
  }
  return h.includes(":");
}

/** Convert Python `fnmatch`-compatible glob (including `[abc]` / `[!a-z]` char classes) to RegExp. */
function globToRegex(glob: string): RegExp {
  let out = "";
  let i = 0;
  const n = glob.length;
  while (i < n) {
    const ch = glob[i++];
    if (ch === "*") {
      out += ".*";
    } else if (ch === "?") {
      out += ".";
    } else if (ch === "[") {
      let j = i;
      if (j < n && glob[j] === "!") j++;
      if (j < n && glob[j] === "]") j++;
      while (j < n && glob[j] !== "]") j++;
      if (j >= n) {
        out += "\\[";
      } else {
        let stuff = glob.slice(i, j).replace(/\\/g, "\\\\");
        if (stuff.startsWith("!")) {
          stuff = `^${stuff.slice(1)}`;
        } else if (stuff.startsWith("^")) {
          stuff = `\\${stuff}`;
        }
        out += `[${stuff}]`;
        i = j + 1;
      }
    } else {
      out += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${out}$`, "i");
}

export function hostMatchesPattern(host: string, pattern: string, port = 443): boolean {
  const { host: pat, port: targetPort } = splitPatternHostPort(pattern);
  if (!pat) return false;
  const h = stripHostPort(host);

  if (targetPort !== null && targetPort !== port) {
    return false;
  }

  if (pat === "*") return true;
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(2);
    if (h === suffix || h.endsWith(`.${suffix}`)) {
      return true;
    }
  }
  if (isIpLiteral(pat)) {
    return h === pat;
  }
  return globToRegex(pat).test(h);
}

export function isHostDecrypted(host: string, rules: SslRulesConfig | null, port = 443): boolean {
  if (!rules || !host) return false;
  // 1. Exact exclude always wins
  for (const r of rules.exclude_rules) {
    if (r.enabled && !isWildcardPattern(r.pattern) && hostMatchesPattern(host, r.pattern, port)) {
      return false;
    }
  }
  // 2. Exact include overrides broader wildcard exclude
  for (const r of rules.include_rules) {
    if (r.enabled && !isWildcardPattern(r.pattern) && hostMatchesPattern(host, r.pattern, port)) {
      return true;
    }
  }
  // 3. Wildcard exclude
  for (const r of rules.exclude_rules) {
    if (r.enabled && isWildcardPattern(r.pattern) && hostMatchesPattern(host, r.pattern, port)) {
      return false;
    }
  }
  if (rules.mode === "all") return true;
  return rules.include_rules.some(
    (r) => r.enabled && isWildcardPattern(r.pattern) && hostMatchesPattern(host, r.pattern, port),
  );
}

export function canUseWildcardForHost(host: string): boolean {
  const h = stripHostPort(host);
  if (!h || isIpLiteral(h)) return false;
  const parts = h.split(".").filter(Boolean);
  if (parts.length < 2) return false;
  if (parts.length === 2 && MULTI_LABEL_PUBLIC_SUFFIXES.has(parts.join("."))) return false;
  return true;
}

export function wildcardForHost(host: string): string {
  const h = stripHostPort(host);
  if (!h) return "*";
  if (!canUseWildcardForHost(h)) return h;
  const parts = h.split(".").filter(Boolean);
  if (parts.length >= 3 && MULTI_LABEL_PUBLIC_SUFFIXES.has(parts.slice(-2).join("."))) {
    return `*.${parts.slice(-3).join(".")}`;
  }
  return `*.${parts.slice(-2).join(".")}`;
}
