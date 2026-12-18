import type { FlowSummary } from "@/types/flow";

export function makeFlow(seq: number, id = String(seq), host = "api.example.com"): FlowSummary {
  return {
    seq_id: seq,
    id,
    protocol: "https",
    http_version: "HTTP/2",
    method: "GET",
    scheme: "https",
    host,
    port: 443,
    path: `/item/${seq}`,
    url: `https://${host}/item/${seq}`,
    status_code: 200,
    state: "completed",
    req_content_type: null,
    res_content_type: "application/json",
    req_size_bytes: 0,
    res_size_bytes: 64,
    started_at_ms: 1_700_000_000_000 + seq * 10,
    duration_ms: 12,
    client_ip: "127.0.0.1",
    tls_error_category: null,
    is_req_streamed: false,
    is_res_streamed: false,
    event_count: 0,
    tags: [],
  };
}
