import { describe, expect, it } from "vitest";
import type { FlowFilterState } from "@/types/filter";
import type { FlowSummary } from "@/types/flow";
import {
  formatBytes,
  formatClientLabel,
  formatDuration,
  hasFreeTextQuery,
  matchesStructuredFilter,
  shortContentType,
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

  it("distinguishes structured token queries from FTS free-text queries", () => {
    expect(hasFreeTextQuery("host:api.example.com method:POST status:2xx")).toBe(false);
    expect(hasFreeTextQuery("host:api.example.com order_id")).toBe(true);
  });

  it("matches flows against combined structured filters", () => {
    const baseFilter: FlowFilterState = {
      protocol: "https",
      statusGroup: "2xx",
      host: "api.example.com",
      clientIp: "10.0.0.2",
      query: "method:POST status:201 proto:https",
    };
    expect(matchesStructuredFilter(sampleFlow, baseFilter)).toBe(true);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, query: "method:GET" })).toBe(false);
    expect(matchesStructuredFilter(sampleFlow, { ...baseFilter, statusGroup: "4xx" })).toBe(false);
  });
});
