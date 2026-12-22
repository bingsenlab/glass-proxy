export type FlowProtocol = "http" | "https" | "ws" | "wss" | "sse";
export type FlowState = "pending" | "paused" | "streaming" | "completed" | "passthrough" | "error";
export type TlsErrorCategory = "untrusted_ca" | "ssl_pinning" | "protocol_error";

/** Per-flow 5-stage connection & transfer timing breakdown (non-negative integer ms). */
export interface FlowTimings {
  connect_ms: number | null;
  tls_ms: number | null;
  send_ms: number | null;
  wait_ms: number | null;
  receive_ms: number | null;
  reused: boolean;
}

/** Lightweight summary stored in Zustand list (< 500 bytes/item, NEVER holds full body). */
export interface FlowSummary {
  seq_id: number;
  id: string;
  protocol: FlowProtocol;
  http_version: string;
  method: string;
  scheme: string;
  host: string;
  port?: number;
  path: string;
  url?: string;
  status_code: number | null;
  state: FlowState;
  req_content_type: string | null;
  res_content_type: string | null;
  req_size_bytes: number;
  res_size_bytes: number;
  started_at_ms: number;
  duration_ms: number | null;
  client_ip: string;
  tls_error_category: TlsErrorCategory | null;
  is_req_streamed: boolean;
  is_res_streamed: boolean;
  event_count: number;
  tags?: string[];
  timings?: FlowTimings | null;
}

export interface BodyMeta {
  encoding: string | null;
  content_type: string | null;
  size_bytes: number;
  decoded_size_bytes: number;
  is_binary: boolean;
  is_truncated: boolean;
  is_blob: boolean;
  sha256: string | null;
}

export interface FlowDetail extends FlowSummary {
  port: number;
  url: string;
  reason: string | null;
  ended_at_ms: number | null;
  req_headers: [string, string][];
  res_headers: [string, string][];
  query_params: [string, string][];
  server_ip: string | null;
  tls_version: string | null;
  tls_alpn: string | null;
  error_message: string | null;
  app_name: string | null;
  request_body_meta: BodyMeta | null;
  response_body_meta: BodyMeta | null;
}

export interface FlowBodyPayload {
  flow_id: string;
  side: "request" | "response";
  view: "text" | "raw" | "hex" | "base64";
  encoding: string | null;
  content_type: string | null;
  size_bytes: number;
  decoded_size_bytes: number;
  offset: number;
  returned_bytes: number;
  has_more: boolean;
  is_binary: boolean;
  is_truncated: boolean;
  is_blob: boolean;
  sha256: string | null;
  content: string;
}

export type AttachmentKind = "image" | "video" | "audio" | "pdf" | "text" | "binary";

export interface FlowMultipartField {
  index: number;
  name: string;
  value: string;
  content_type: string | null;
  size_bytes: number;
  truncated: boolean;
  headers: [string, string][];
}

export interface FlowAttachmentItem {
  id: string;
  part_index: number | null;
  field_name: string | null;
  filename: string;
  content_type: string | null;
  detected_mime: string;
  kind: AttachmentKind;
  size_bytes: number;
  sha256: string | null;
  width: number | null;
  height: number | null;
  previewable: boolean;
  text_preview: string | null;
  headers: [string, string][];
}

export interface FlowAttachmentsAnalysis {
  flow_id: string;
  side: "request" | "response";
  kind: "multipart" | "media" | "file" | "none";
  content_type: string | null;
  boundary: string | null;
  total_bytes: number;
  is_truncated: boolean;
  fields: FlowMultipartField[];
  attachments: FlowAttachmentItem[];
}

export type EventDecodeMode = "auto" | "none" | "gzip" | "zlib" | "raw_deflate" | "brotli";
export type EventPayloadView = "auto" | "text" | "hex" | "protobuf";

export interface FlowEvent {
  id?: number;
  flow_id: string;
  seq: number;
  kind: "sse" | "ws";
  direction: "in" | "out";
  timestamp_ms: number;
  sse_event: string | null;
  sse_id: string | null;
  sse_retry: number | null;
  ws_opcode: string | null;
  size_bytes: number;
  is_binary: boolean;
  is_blob?: boolean;
  is_preview?: boolean;
  is_truncated?: boolean;
  detected_encoding?: "gzip" | "zlib" | null;
  payload_text: string;
}

export interface FlowsPageResponse {
  items: FlowSummary[];
  next_cursor: number | null;
  total_matched: number;
}

export interface FlowFacets {
  total: number;
  protocols: Record<string, number>;
  status_groups: {
    "2xx": number;
    "3xx": number;
    "4xx": number;
    "5xx": number;
    error: number;
  };
  hosts: { host: string; count: number }[];
  clients: { ip: string; count: number }[];
}
