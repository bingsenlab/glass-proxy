import type { FlowFilterState, FlowScopeFilter } from "@/types/filter";
import type { FlowState, FlowSummary, TlsErrorCategory } from "@/types/flow";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null) return "—";
  if (ms < 1) return "<1 ms";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function formatClockTime(epochMs: number): string {
  const d = new Date(epochMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function shortContentType(ct: string | null): string {
  if (!ct) return "—";
  const mime = ct.split(";")[0]?.trim().toLowerCase() ?? "";
  if (mime.includes("json")) return "JSON";
  if (mime.startsWith("application/grpc")) return "gRPC";
  if (mime.includes("protobuf")) return "PB";
  if (mime.includes("event-stream")) return "SSE";
  if (mime.includes("html")) return "HTML";
  if (mime.includes("javascript") || mime.includes("ecmascript")) return "JS";
  if (mime.includes("css")) return "CSS";
  if (mime.includes("xml")) return "XML";
  if (mime.startsWith("image/")) return mime.replace("image/", "").toUpperCase();
  if (mime.startsWith("text/")) return mime.replace("text/", "").toUpperCase();
  if (mime.includes("octet-stream")) return "BIN";
  if (mime.includes("form-urlencoded")) return "FORM";
  if (mime.includes("multipart")) return "MULTI";
  return mime.split("/")[1]?.slice(0, 8).toUpperCase() || mime;
}

export function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "text-cyan bg-cyan-soft border-cyan/20";
    case "POST":
      return "text-success bg-success-soft border-success/20";
    case "PUT":
      return "text-warning bg-warning-soft border-warning/20";
    case "PATCH":
      return "text-violet bg-violet-soft border-violet/20";
    case "DELETE":
      return "text-danger bg-danger-soft border-danger/20";
    default:
      return "text-fg-secondary bg-surface-subtle border-border";
  }
}

export function statusColorClass(
  status: number | null,
  state: FlowState,
  tlsError: TlsErrorCategory | null,
): string {
  if (state === "passthrough") return "text-fg-muted";
  if (state === "paused") return "text-warning";
  if (state === "error" || tlsError) return "text-danger";
  if (state === "streaming") return "text-accent";
  if (status == null) return "text-fg-muted";
  if (status >= 200 && status < 300) return "text-success";
  if (status >= 300 && status < 400) return "text-warning";
  if (status >= 400 && status < 500) return "text-orange";
  if (status >= 500) return "text-danger";
  return "text-accent";
}

export function tlsErrorLabel(cat: TlsErrorCategory): string {
  switch (cat) {
    case "untrusted_ca":
      return "Untrusted CA";
    case "ssl_pinning":
      return "SSL Pinning";
    case "protocol_error":
      return "TLS Error";
  }
}

export function isLoopbackClientIp(ip: string | null | undefined): boolean {
  if (!ip) return true;
  const clean = ip.trim().toLowerCase();
  return clean === "127.0.0.1" || clean === "::1" || clean === "localhost";
}

export function formatClientLabel(ip: string): {
  title: string;
  subtitle: string;
  kind: "local" | "wireguard" | "lan";
} {
  const clean = ip.trim();
  if (isLoopbackClientIp(clean)) {
    return { title: "This Machine", subtitle: clean, kind: "local" };
  }
  if (clean === "10.0.0.1" || clean.startsWith("10.0.0.")) {
    return { title: "WireGuard Device", subtitle: clean, kind: "wireguard" };
  }
  return { title: clean, subtitle: "LAN Device", kind: "lan" };
}

const STRUCTURED_TOKEN_RE = /^(-?host|-?path|method|status|proto|protocol|client):(.*)$/i;
const SCHEME_PREFIX_RE = /^(?:https?|wss?):\/\//i;

export const MAX_SCOPE_PATTERNS = 100;
export const MAX_SCOPE_PATTERN_LENGTH = 256;

export interface ParsedScopePattern {
  normalized: string;
  hostPattern: string | null;
  port: number | null;
  pathPrefix: string | null;
}

export interface CompiledGlobSegment {
  literal: string;
  lps: Int32Array;
}

export interface CompiledWildcardGlob {
  hasWildcard: boolean;
  prefix: string;
  suffix: string;
  middles: readonly CompiledGlobSegment[];
  minLength: number;
}

export interface CompiledScopePattern extends ParsedScopePattern {
  hostKind: "any" | "exact" | "subdomain" | "glob";
  hostSuffix: string;
  hostGlob: CompiledWildcardGlob | null;
  pathHasWildcard: boolean;
  pathGlob: CompiledWildcardGlob | null;
}

function buildKmpLps(pat: string): Int32Array {
  const n = pat.length;
  const lps = new Int32Array(n);
  let len = 0;
  for (let i = 1; i < n; ) {
    if (pat.charCodeAt(i) === pat.charCodeAt(len)) {
      lps[i++] = ++len;
    } else if (len > 0) {
      len = lps[len - 1];
    } else {
      lps[i++] = 0;
    }
  }
  return lps;
}

function kmpIndexOf(
  text: string,
  pat: string,
  lps: Int32Array,
  start: number,
  end: number,
): number {
  const m = pat.length;
  if (m === 0) return start;
  if (end - start < m) return -1;
  let ti = start;
  let pi = 0;
  while (ti < end) {
    if (text.charCodeAt(ti) === pat.charCodeAt(pi)) {
      ti++;
      pi++;
      if (pi === m) return ti - m;
    } else if (pi > 0) {
      pi = lps[pi - 1];
    } else {
      ti++;
    }
  }
  return -1;
}

/**
 * Compile a `*`-wildcard glob once in O(M) time into prefix/suffix + KMP middle segments.
 * Matching any string of length N runs in guaranteed worst-case O(N) time.
 */
export function compileWildcardGlob(pattern: string): CompiledWildcardGlob {
  const p = pattern.toLowerCase();
  if (!p.includes("*")) {
    return { hasWildcard: false, prefix: p, suffix: "", middles: [], minLength: p.length };
  }
  const parts = p.split("*");
  const prefix = parts[0];
  const suffix = parts[parts.length - 1];
  const middles: CompiledGlobSegment[] = [];
  let minLength = prefix.length + suffix.length;
  for (let i = 1; i < parts.length - 1; i++) {
    const lit = parts[i];
    if (!lit) continue;
    middles.push({ literal: lit, lps: buildKmpLps(lit) });
    minLength += lit.length;
  }
  return { hasWildcard: true, prefix, suffix, middles, minLength };
}

/** Match an already-lowercased string against a precompiled `*`-glob in guaranteed O(N) time. */
export function matchCompiledWildcardGlob(
  textLower: string,
  compiled: CompiledWildcardGlob,
): boolean {
  if (!compiled.hasWildcard) return textLower === compiled.prefix;
  if (textLower.length < compiled.minLength) return false;
  if (compiled.prefix && !textLower.startsWith(compiled.prefix)) return false;
  if (compiled.suffix && !textLower.endsWith(compiled.suffix)) return false;
  let pos = compiled.prefix.length;
  const limit = textLower.length - compiled.suffix.length;
  for (let i = 0; i < compiled.middles.length; i++) {
    const seg = compiled.middles[i];
    const found = kmpIndexOf(textLower, seg.literal, seg.lps, pos, limit);
    if (found < 0) return false;
    pos = found + seg.literal.length;
  }
  return true;
}

/**
 * Guaranteed linear-time O(N + M) case-insensitive `*`-wildcard glob matcher.
 * Immune to both regex catastrophic backtracking and O(N*M) two-pointer degradation.
 */
export function matchWildcardGlob(text: string, pattern: string): boolean {
  return matchCompiledWildcardGlob(text.toLowerCase(), compileWildcardGlob(pattern));
}

/** Normalize a Focus/Exclude rule into canonical lowercase `host[:port][/path]` or `/path` form. */
export function normalizeScopePattern(raw: string): string {
  let text = raw.trim();
  if (!text) return "";
  text = text.replace(SCHEME_PREFIX_RE, "");
  const hashIdx = text.indexOf("#");
  if (hashIdx >= 0) text = text.slice(0, hashIdx);
  const queryIdx = text.indexOf("?");
  if (queryIdx >= 0) text = text.slice(0, queryIdx);
  text = text.trim();
  if (!text) return "";
  while (text.endsWith("/*")) {
    text = text.slice(0, -2);
  }
  while (text.length > 1 && text.endsWith("/")) {
    text = text.slice(0, -1);
  }
  text = text.trim().toLowerCase();
  if (!text || text === "/" || text.length > MAX_SCOPE_PATTERN_LENGTH) return "";
  return text;
}

export function parseScopePattern(raw: string): ParsedScopePattern | null {
  const norm = normalizeScopePattern(raw);
  if (!norm) return null;
  if (norm.startsWith("/")) {
    return { normalized: norm, hostPattern: null, port: null, pathPrefix: norm };
  }
  const slashIdx = norm.indexOf("/");
  const authority = slashIdx >= 0 ? norm.slice(0, slashIdx) : norm;
  const rest = slashIdx >= 0 ? norm.slice(slashIdx + 1) : "";
  const pathPrefix = rest ? `/${rest}` : null;

  let hostPattern = authority;
  let port: number | null = null;
  if (authority.startsWith("[")) {
    const closeIdx = authority.lastIndexOf("]:");
    if (closeIdx > 1) {
      const hPart = authority.slice(1, closeIdx);
      const pPart = authority.slice(closeIdx + 2);
      const pNum = Number(pPart);
      if (hPart && /^\d+$/.test(pPart) && pNum >= 1 && pNum <= 65535) {
        hostPattern = hPart;
        port = pNum;
      }
    } else if (authority.endsWith("]")) {
      hostPattern = authority.slice(1, -1);
    }
  } else {
    const firstColon = authority.indexOf(":");
    if (firstColon > 0 && firstColon === authority.lastIndexOf(":")) {
      const hPart = authority.slice(0, firstColon);
      const pPart = authority.slice(firstColon + 1);
      const pNum = Number(pPart);
      if (hPart && /^\d+$/.test(pPart) && pNum >= 1 && pNum <= 65535) {
        hostPattern = hPart;
        port = pNum;
      }
    }
  }

  if (!hostPattern) return null;
  return { normalized: norm, hostPattern, port, pathPrefix };
}

export function compileScopePattern(raw: string): CompiledScopePattern | null {
  const parsed = parseScopePattern(raw);
  if (!parsed) return null;
  const { hostPattern, pathPrefix } = parsed;
  let hostKind: CompiledScopePattern["hostKind"] = "any";
  let hostSuffix = "";
  let hostGlob: CompiledWildcardGlob | null = null;
  if (hostPattern !== null && hostPattern !== "*") {
    if (hostPattern.startsWith("*.") && !hostPattern.slice(2).includes("*")) {
      hostKind = "subdomain";
      hostSuffix = hostPattern.slice(2);
    } else if (hostPattern.includes("*")) {
      hostKind = "glob";
      hostGlob = compileWildcardGlob(hostPattern);
    } else {
      hostKind = "exact";
    }
  }
  const pathHasWildcard = Boolean(pathPrefix && pathPrefix.includes("*"));
  return {
    ...parsed,
    hostKind,
    hostSuffix,
    hostGlob,
    pathHasWildcard,
    pathGlob: pathHasWildcard && pathPrefix ? compileWildcardGlob(pathPrefix) : null,
  };
}

export function compileScopePatterns(patterns: readonly string[]): CompiledScopePattern[] {
  const out: CompiledScopePattern[] = [];
  for (const raw of patterns) {
    const compiled = compileScopePattern(raw);
    if (compiled) out.push(compiled);
  }
  return out;
}

export function effectiveFlowPort(flow: Pick<FlowSummary, "port" | "scheme" | "protocol">): number {
  if (typeof flow.port === "number" && flow.port > 0) return flow.port;
  const isSecure = flow.scheme === "https" || flow.protocol === "https" || flow.protocol === "wss";
  return isSecure ? 443 : 80;
}

export function buildHostScopePattern(
  host: string,
  port?: number | null,
  scheme?: string,
  protocol?: string,
): string {
  const rawHost = host.trim().toLowerCase();
  if (!rawHost) return "";
  const isSecure = scheme === "https" || protocol === "https" || protocol === "wss";
  const defaultPort = isSecure ? 443 : 80;
  const effectivePort = typeof port === "number" && port > 0 ? port : defaultPort;
  const formattedHost =
    rawHost.includes(":") && !rawHost.startsWith("[") ? `[${rawHost}]` : rawHost;
  return effectivePort !== defaultPort ? `${formattedHost}:${effectivePort}` : formattedHost;
}

export function buildPathScopePattern(
  host: string,
  path: string,
  port?: number | null,
  scheme?: string,
  protocol?: string,
): string {
  const authority = buildHostScopePattern(host, port, scheme, protocol);
  if (!authority) return "";
  const qIdx = path.indexOf("?");
  let clean = (qIdx >= 0 ? path.slice(0, qIdx) : path).trim();
  while (clean.length > 1 && clean.endsWith("/")) {
    clean = clean.slice(0, -1);
  }
  if (!clean || clean === "/") return authority;
  const withSlash = clean.startsWith("/") ? clean : `/${clean}`;
  return normalizeScopePattern(`${authority}${withSlash}`);
}

export function matchesCompiledScopePattern(
  flow: Pick<FlowSummary, "host" | "port" | "scheme" | "protocol" | "path">,
  pattern: CompiledScopePattern,
): boolean {
  if (pattern.hostKind !== "any") {
    const host = (flow.host || "").toLowerCase();
    if (pattern.hostKind === "exact") {
      if (host !== pattern.hostPattern) return false;
    } else if (pattern.hostKind === "subdomain") {
      if (host !== pattern.hostSuffix && !host.endsWith(`.${pattern.hostSuffix}`)) return false;
    } else if (pattern.hostGlob && !matchCompiledWildcardGlob(host, pattern.hostGlob)) {
      return false;
    }
  }
  if (pattern.port !== null && effectiveFlowPort(flow) !== pattern.port) {
    return false;
  }
  if (pattern.pathPrefix !== null) {
    const flowPath = (flow.path || "/").toLowerCase();
    if (pattern.pathGlob) {
      const qIdx = flowPath.indexOf("?");
      const cleanPath = qIdx >= 0 ? flowPath.slice(0, qIdx) : flowPath;
      if (!matchCompiledWildcardGlob(cleanPath, pattern.pathGlob)) return false;
    } else {
      const pref = pattern.pathPrefix;
      if (
        flowPath !== pref &&
        !flowPath.startsWith(`${pref}/`) &&
        !flowPath.startsWith(`${pref}?`)
      ) {
        return false;
      }
    }
  }
  return true;
}

export function matchesAnyCompiledScopePattern(
  flow: Pick<FlowSummary, "host" | "port" | "scheme" | "protocol" | "path">,
  compiled: readonly CompiledScopePattern[],
): boolean {
  for (let i = 0; i < compiled.length; i++) {
    if (matchesCompiledScopePattern(flow, compiled[i])) return true;
  }
  return false;
}

const compiledPatternsCache = new WeakMap<readonly string[], CompiledScopePattern[]>();

export function getCompiledScopePatterns(patterns: readonly string[]): CompiledScopePattern[] {
  let cached = compiledPatternsCache.get(patterns);
  if (!cached) {
    cached = compileScopePatterns(patterns);
    compiledPatternsCache.set(patterns, cached);
  }
  return cached;
}

export function matchesAnyScopePattern(
  flow: Pick<FlowSummary, "host" | "port" | "scheme" | "protocol" | "path">,
  patterns: readonly string[],
): boolean {
  if (patterns.length === 0) return false;
  return matchesAnyCompiledScopePattern(flow, getCompiledScopePatterns(patterns));
}

export function upsertQueryToken(query: string, prefix: string, value: string): string {
  const cleanPrefix = prefix.endsWith(":") ? prefix : `${prefix}:`;
  const lowPrefix = cleanPrefix.toLowerCase();
  const tokens = query.trim() ? query.trim().split(/\s+/) : [];
  const kept = tokens.filter((tok) => !tok.toLowerCase().startsWith(lowPrefix));
  if (value.trim()) {
    kept.push(`${cleanPrefix}${value.trim()}`);
  }
  return kept.join(" ");
}

export function hasFreeTextQuery(query: string): boolean {
  const trimmed = query.trim();
  if (!trimmed) return false;
  const tokens = trimmed.split(/\s+/);
  return tokens.some((tok) => !STRUCTURED_TOKEN_RE.test(tok));
}

export function matchesStructuredFilter(
  flow: FlowSummary,
  filter: FlowFilterState,
  scope?: FlowScopeFilter,
): boolean {
  if (scope?.excludePatterns.length && matchesAnyScopePattern(flow, scope.excludePatterns)) {
    return false;
  }
  if (scope?.focusPatterns.length && !matchesAnyScopePattern(flow, scope.focusPatterns)) {
    return false;
  }
  if (filter.host && flow.host.toLowerCase() !== filter.host.toLowerCase()) {
    return false;
  }
  if (filter.clientIp && flow.client_ip.toLowerCase() !== filter.clientIp.toLowerCase()) {
    return false;
  }
  if (filter.protocol !== "all") {
    if (filter.protocol === "ws") {
      if (flow.protocol !== "ws" && flow.protocol !== "wss") return false;
    } else if (flow.protocol !== filter.protocol) {
      return false;
    }
  }
  if (filter.statusGroup !== "all") {
    const st = flow.status_code;
    if (filter.statusGroup === "error") {
      if (flow.state !== "error" && !flow.tls_error_category && (st == null || st < 500)) {
        return false;
      }
    } else if (filter.statusGroup === "2xx" && (st == null || st < 200 || st >= 300)) {
      return false;
    } else if (filter.statusGroup === "3xx" && (st == null || st < 300 || st >= 400)) {
      return false;
    } else if (filter.statusGroup === "4xx" && (st == null || st < 400 || st >= 500)) {
      return false;
    } else if (filter.statusGroup === "5xx" && (st == null || st < 500 || st >= 600)) {
      return false;
    }
  }

  const trimmed = filter.query.trim();
  if (!trimmed) return true;
  for (const tok of trimmed.split(/\s+/)) {
    const m = tok.match(STRUCTURED_TOKEN_RE);
    if (!m) {
      // Quick client-side match on URL/host/path for non-FTS instant feedback
      const low = tok.toLowerCase();
      if (
        !flow.host.toLowerCase().includes(low) &&
        !flow.path.toLowerCase().includes(low) &&
        !(flow.url ?? "").toLowerCase().includes(low) &&
        !flow.method.toLowerCase().includes(low)
      ) {
        return false;
      }
      continue;
    }
    const key = m[1].toLowerCase();
    const val = m[2].trim().toLowerCase();
    if (!val) continue;
    const rawPath = flow.path || "/";
    const qIdx = rawPath.indexOf("?");
    const flowPathname = (qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath).toLowerCase();
    if (key === "host" && !flow.host.toLowerCase().includes(val)) return false;
    if (key === "-host" && flow.host.toLowerCase().includes(val)) return false;
    if (key === "path" && !flowPathname.includes(val)) return false;
    if (key === "-path" && flowPathname.includes(val)) return false;
    if (key === "client" && !flow.client_ip.toLowerCase().includes(val)) return false;
    if (key === "method" && flow.method.toLowerCase() !== val) return false;
    if ((key === "proto" || key === "protocol")) {
      if (val === "ws" && flow.protocol !== "ws" && flow.protocol !== "wss") return false;
      if (val !== "ws" && flow.protocol !== val) return false;
    }
    if (key === "status") {
      const st = flow.status_code;
      if (val === "1xx" && (st == null || st < 100 || st >= 200)) return false;
      else if (val === "2xx" && (st == null || st < 200 || st >= 300)) return false;
      else if (val === "3xx" && (st == null || st < 300 || st >= 400)) return false;
      else if (val === "4xx" && (st == null || st < 400 || st >= 500)) return false;
      else if (val === "5xx" && (st == null || st < 500 || st >= 600)) return false;
      else if (
        val === "error" &&
        flow.state !== "error" &&
        !flow.tls_error_category &&
        (st == null || st < 500)
      ) {
        return false;
      } else if (/^\d+$/.test(val) && st !== Number(val)) return false;
    }
  }
  return true;
}
