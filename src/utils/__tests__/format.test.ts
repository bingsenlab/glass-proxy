import { describe, expect, it } from "vitest";
import type { FlowFilterState } from "@/types/filter";
import type { FlowSummary } from "@/types/flow";
import {
  buildHostScopePattern,
  buildPathScopePattern,
  compileWildcardGlob,
  formatBytes,
  formatClientLabel,
  formatDuration,
  hasFreeTextQuery,
  MAX_SCOPE_PATTERN_LENGTH,
  matchCompiledWildcardGlob,
  matchesAnyScopePattern,
  matchesStructuredFilter,
  matchWildcardGlob,
  normalizeScopePattern,
  shortContentType,
  upsertQueryToken,
} from "../format";

const sampleFlow: FlowSummary = {
  seq_id: 1,
  id: "f1",
  protocol: "https",
  http_version: "HTTP/2",
  method: "POST",
  scheme: "https",
  host: "api.example.com",
  port: 443,
  path: "/v1/orders",
  url: "https://api.example.com/v1/orders",
  status_code: 201,
  state: "completed",
  req_content_type: "application/json",
  res_content_type: "application/json",
  req_size_bytes: 120,
  res_size_bytes: 512,
  started_at_ms: 1_700_000_000_000,
  duration_ms: 45,
  client_ip: "10.0.0.2",
  tls_error_category: null,
  is_req_streamed: false,
  is_res_streamed: false,
  event_count: 0,
  tags: [],
};

describe("format & filter helpers", () => {
  it("formats bytes, durations, content types, and client labels", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatDuration(null)).toBe("—");
    expect(formatDuration(0)).toBe("<1 ms");
    expect(formatDuration(1500)).toBe("1.50 s");
    expect(shortContentType("application/grpc+proto")).toBe("gRPC");
    expect(formatClientLabel("127.0.0.1").kind).toBe("local");
    expect(formatClientLabel("10.0.0.2").kind).toBe("wireguard");
    expect(formatClientLabel("192.168.1.40").kind).toBe("lan");
  });

  it("distinguishes structured token queries (including path:, -host:, -path:) from FTS free-text queries", () => {
    expect(hasFreeTextQuery("host:api.example.com method:POST status:2xx")).toBe(false);
    expect(hasFreeTextQuery("path:/v1/orders -host:cdn. -path:/health")).toBe(false);
    expect(hasFreeTextQuery("host:api.example.com order_id")).toBe(true);
    expect(hasFreeTextQuery("-host:cdn order_id")).toBe(true);
  });

  it("matches flows against combined structured filters, negated tokens, and Focus/Exclude scopes", () => {
    const baseFilter: FlowFilterState = {
      protocol: "https",
      statusGroup: "2xx",
      host: "api.example.com",
      clientIp: "10.0.0.2",
      query: "method:POST status:201 proto:https path:/v1/orders -host:telemetry -path:/health",
    };
    expect(matchesStructuredFilter(sampleFlow, baseFilter)).toBe(true);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, query: "method:GET" })).toBe(false);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, query: "-host:api.example" })).toBe(false);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, query: "-path:/v1/orders" })).toBe(false);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, query: "path:/v2" })).toBe(false);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, statusGroup: "4xx" })).toBe(false);

    // Scope Exclude & Focus parity with engine reader.py
    expect(
      matchesStructuredFilter(sampleFlow, baseFilter, {
        excludePatterns: ["api.example.com/v1"],
        focusPatterns: [],
      }),
    ).toBe(false);
    expect(
      matchesStructuredFilter(sampleFlow, baseFilter, {
        excludePatterns: ["api.example.com/v10"],
        focusPatterns: ["*.example.com"],
      }),
    ).toBe(true);
    expect(
      matchesStructuredFilter(sampleFlow, baseFilter, {
        excludePatterns: [],
        focusPatterns: ["api.example.com:8443"],
      }),
    ).toBe(false);
  });

  it("normalizes scope patterns and builds host/path scope helpers accurately", () => {
    expect(normalizeScopePattern("https://API.Example.com/v1/*")).toBe("api.example.com/v1");
    expect(normalizeScopePattern("wss://ws.example.com:8443/stream/?x=1")).toBe("ws.example.com:8443/stream");
    expect(normalizeScopePattern("/")).toBe("");
    expect(buildHostScopePattern("api.example.com", 443, "https", "https")).toBe("api.example.com");
    expect(buildHostScopePattern("localhost", 3000, "http", "http")).toBe("localhost:3000");
    expect(buildPathScopePattern("api.example.com", "/v1/orders?page=2", 443, "https", "https")).toBe(
      "api.example.com/v1/orders",
    );
    expect(matchesAnyScopePattern(sampleFlow, ["/v1"])).toBe(true);
    expect(matchesAnyScopePattern(sampleFlow, ["/v10"])).toBe(false);
    expect(upsertQueryToken("method:GET path:/old status:2xx", "path:", "/v1/new")).toBe(
      "method:GET status:2xx path:/v1/new",
    );
  });

  it("matches path:/-path: against pathname only, ignores empty structured prefixes, bounds pattern length, and avoids ReDoS", () => {
    const flowWithQuery: FlowSummary = {
      ...sampleFlow,
      path: "/v1/orders?token=supersecret",
      url: "https://api.example.com/v1/orders?token=supersecret",
    };
    const emptyFilter: FlowFilterState = {
      protocol: "all",
      statusGroup: "all",
      host: null,
      clientIp: null,
      query: "",
    };

    // F-01: pathname-only matching for path: and -path:
    expect(matchesStructuredFilter(flowWithQuery, { ...emptyFilter, query: "path:supersecret" })).toBe(false);
    expect(matchesStructuredFilter(flowWithQuery, { ...emptyFilter, query: "-path:supersecret" })).toBe(true);
    expect(matchesStructuredFilter(flowWithQuery, { ...emptyFilter, query: "path:/v1/orders" })).toBe(true);

    // F-12: empty-value structured keys do not trigger FTS free-text queries
    expect(hasFreeTextQuery("path: -host: -path: host: method: status: proto: client:")).toBe(false);
    expect(hasFreeTextQuery("unknown: path:")).toBe(true);
    expect(
      matchesStructuredFilter(flowWithQuery, { ...emptyFilter, query: "path: -host: -path:" }),
    ).toBe(true);

    // F-06: scope pattern max length enforcement
    expect(normalizeScopePattern("a".repeat(MAX_SCOPE_PATTERN_LENGTH))).toBe(
      "a".repeat(MAX_SCOPE_PATTERN_LENGTH),
    );
    expect(normalizeScopePattern("a".repeat(MAX_SCOPE_PATTERN_LENGTH + 1))).toBe("");

    // F-04 / R2-02: guaranteed O(N + M) wildcard glob matcher (correctness + adversarial stress)
    expect(matchWildcardGlob("", "")).toBe(true);
    expect(matchWildcardGlob("a", "")).toBe(false);
    expect(matchWildcardGlob("", "*")).toBe(true);
    expect(matchWildcardGlob("anything", "***")).toBe(true);
    expect(matchWildcardGlob("aba", "ab*ba")).toBe(false);
    expect(matchWildcardGlob("abba", "ab*ba")).toBe(true);
    expect(matchWildcardGlob("abc", "a*bc*c")).toBe(false);
    expect(matchWildcardGlob("abcc", "a*bc*c")).toBe(true);
    expect(matchWildcardGlob("api-v1.example.com", "*api*example.com")).toBe(true);
    expect(matchWildcardGlob("api-v1.example.com", "*v2*")).toBe(false);

    // Pathological multi-wildcard + long repeated-prefix worst-case (would take >1200ms in O(N*M) two-pointer)
    const longRepeated = `/${"a".repeat(4095)}`;
    const suffixTrap = compileWildcardGlob(`/*${"a".repeat(250)}b`);
    const middleTrap = compileWildcardGlob(`/*${"a".repeat(250)}b*`);
    const t0 = performance.now();
    expect(matchWildcardGlob("a".repeat(200), `${"*a".repeat(14)}*b`)).toBe(false);
    for (let i = 0; i < 500; i++) {
      expect(matchCompiledWildcardGlob(longRepeated, suffixTrap)).toBe(false);
      expect(matchCompiledWildcardGlob(longRepeated, middleTrap)).toBe(false);
    }
    expect(performance.now() - t0).toBeLessThan(150);
  });
});
