import type { FlowDetail, FlowSummary } from "@/types/flow";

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

export function makeDetail(seq: number, id = String(seq)): FlowDetail {
  return {
    ...makeFlow(seq, id),
    port: 443,
    url: "https://api.example.com/item/" + seq,
    res_size_bytes: 0,
    reason: null,
    ended_at_ms: null,
    req_headers: [],
    res_headers: [],
    query_params: [],
    server_ip: null,
    tls_version: null,
    tls_alpn: null,
    error_message: null,
    app_name: null,
    request_body_meta: null,
    response_body_meta: null,
  };
}
