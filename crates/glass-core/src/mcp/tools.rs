use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

use crate::client::{AgentAuditMeta, EngineClient, FlowListQuery, RedactionQuery};
use crate::config::{AgentAccessMode, AppPaths};
use crate::diff::{compute_flow_diff, map_diff_body_res};
use crate::doctor::collect_environment_diagnostics;
use crate::duration::parse_duration;
use crate::error::AppError;
use crate::offline::{enforce_offline_redaction_policy, OfflineStore};
use crate::redaction::{redact_path, redact_url};
use crate::runtime::now_epoch_ms;
use crate::sidecar::EngineManager;

use super::protocol::{
    build_initialize_result, jsonrpc_error, jsonrpc_ok, negotiate_protocol_version,
    parse_client_info, JsonRpcRequest, McpClientInfo, JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND,
};

#[derive(Clone)]
pub enum McpEngineSource {
    /// Dynamically attaches via `<root_dir>/runtime.json` on each call (survives GUI/Daemon restarts).
    RuntimeFile { paths: Box<AppPaths>, timeout: Duration },
    /// Uses live credentials directly from the in-process `EngineManager` (GUI or Headless Daemon).
    Embedded {
        engine: Arc<EngineManager>,
        timeout: Duration,
    },
}

impl McpEngineSource {
    pub fn paths(&self) -> &AppPaths {
        match self {
            Self::RuntimeFile { paths, .. } => paths,
            Self::Embedded { engine, .. } => engine.paths(),
        }
    }

    pub fn timeout(&self) -> Duration {
        match self {
            Self::RuntimeFile { timeout, .. } => *timeout,
            Self::Embedded { timeout, .. } => *timeout,
        }
    }

    pub async fn attach(&self, audit: AgentAuditMeta) -> Result<EngineClient, AppError> {
        match self {
            Self::RuntimeFile { paths, timeout } => {
                let client = EngineClient::attach(paths, *timeout).await?;
                Ok(client.with_audit_meta(audit))
            }
            Self::Embedded { engine, timeout } => {
                let (info, token_opt) = engine.current_runtime_and_cli_token().ok_or_else(|| {
                    AppError::coded(
                        "NOT_RUNNING",
                        "GlassProxy capture engine is not running.",
                        Some("Wait for GlassProxy to finish booting or restart the capture engine.".into()),
                    )
                })?;
                if info.access_mode == AgentAccessMode::Off {
                    return Err(AppError::coded(
                        "AGENT_ACCESS_DISABLED",
                        "CLI/Agent access is currently disabled in GlassProxy settings.",
                        Some("Enable Read-Only or Debug access in GlassProxy Agent Hub.".into()),
                    ));
                }
                let tok = token_opt.filter(|t| !t.trim().is_empty()).ok_or_else(|| {
                    AppError::coded(
                        "AGENT_ACCESS_DISABLED",
                        "Agent access token is unavailable.",
                        Some("Enable CLI / Agent Access in GlassProxy Agent Hub.".into()),
                    )
                })?;
                let client = EngineClient::from_direct(info, tok, *timeout)?;
                Ok(client.with_audit_meta(audit))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct McpCallContext {
    pub transport: String,
    pub client_label: Option<String>,
    pub peer: Option<String>,
    pub access_cap: AgentAccessMode,
    pub allow_unredacted_transport: bool,
    pub allow_offline: bool,
}

impl McpCallContext {
    pub fn local_stdio(client_label: Option<String>) -> Self {
        Self {
            transport: "mcp-stdio".to_string(),
            client_label,
            peer: None,
            access_cap: AgentAccessMode::Debug,
            allow_unredacted_transport: true,
            allow_offline: true,
        }
    }

    fn effective_mode(&self, global: AgentAccessMode) -> AgentAccessMode {
        match (global, self.access_cap) {
            (AgentAccessMode::Off, _) | (_, AgentAccessMode::Off) => AgentAccessMode::Off,
            (AgentAccessMode::Read, _) | (_, AgentAccessMode::Read) => AgentAccessMode::Read,
            (AgentAccessMode::Debug, AgentAccessMode::Debug) => AgentAccessMode::Debug,
        }
    }

    fn audit_for(&self, tool_name: &str) -> AgentAuditMeta {
        AgentAuditMeta {
            transport: self.transport.clone(),
            client: self.client_label.clone(),
            tool: Some(tool_name.to_string()),
            peer: self.peer.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct McpToolOutcome {
    pub payload: Value,
    pub is_error: bool,
}

impl McpToolOutcome {
    pub fn ok(payload: Value) -> Self {
        Self {
            payload,
            is_error: false,
        }
    }

    pub fn from_error(err: &AppError) -> Self {
        Self {
            payload: json!({
                "ok": false,
                "error": {
                    "code": err.code(),
                    "message": err.to_string(),
                    "hint": err.hint(),
                }
            }),
            is_error: true,
        }
    }

    pub fn into_call_tool_result(self) -> Value {
        let text = serde_json::to_string(&self.payload).unwrap_or_else(|_| "{}".to_string());
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text,
                }
            ],
            "isError": self.is_error,
        })
    }
}

pub fn tool_required_mode(name: &str) -> Option<AgentAccessMode> {
    match name {
        "get_status" | "search_flows" | "inspect_flow" | "tail_flows" | "diff_flows"
        | "export_code" => Some(AgentAccessMode::Read),
        "replay_flow" | "compose_request" | "set_temp_mock" | "clear_temp_mocks"
        | "toggle_ssl_domain" => Some(AgentAccessMode::Debug),
        _ => None,
    }
}

/// Curated set of 11 high-cohesion intent-level MCP tools.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "get_status",
            "description": "Check live GlassProxy status (running mode, proxy host/port, active session, SSL mode, active ephemeral mock/SSL overrides, effective access mode). Set include_diagnostics=true for read-only environment & mobile diagnostics (Root CA trust, OS proxy/VPN conflicts, ADB devices, iOS Simulators, WireGuard, LAN IPs).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_diagnostics": {
                        "type": "boolean",
                        "description": "Include read-only CA trust, VPN/TUN proxy conflict, ADB, iOS Simulator, WireGuard, and LAN interface diagnostics (slower; default false).",
                        "default": false
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "search_flows",
            "description": "Search and list compact, credential-redacted captured flow summaries within token budget. Always call this before inspect_flow to locate target flow_id values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Free-text FTS5 query or filter tokens (e.g. 'host:api.example.com status:error timeout')." },
                    "host": { "type": "string", "description": "Exact hostname filter (use query=\"host:partial\" for substring matching)." },
                    "method": { "type": "string", "description": "HTTP method filter (GET, POST, PUT, DELETE, etc.)." },
                    "status": { "type": "string", "description": "Status group or code (2xx, 3xx, 4xx, 5xx, error, or exact code like 401)." },
                    "protocol": { "type": "string", "description": "Protocol filter (http, https, ws, wss, sse)." },
                    "client_ip": { "type": "string", "description": "Client IP filter (useful for isolating a mobile device on LAN)." },
                    "since": { "type": "string", "description": "Relative recency window such as '30s', '5m', '1h'." },
                    "session_id": { "type": "string", "description": "Specific session ID (defaults to active capture session)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20, "description": "Max flows to return (default 20, max 100)." },
                    "cursor_seq": { "type": "integer", "description": "Pagination cursor seq_id from previous response." },
                    "offline": { "type": "boolean", "default": false, "description": "Local stdio only: read historical SQLite directly when GlassProxy is stopped." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "inspect_flow",
            "description": "Inspect a single captured flow with redacted headers, token-budgeted request/response bodies (with automatic json_outline when truncated), multipart attachment metadata, SSE/WS stream events, and optional Protobuf decoding.",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "string", "description": "Flow ID returned by search_flows or tail_flows." },
                    "body": { "type": "string", "enum": ["none", "req", "res", "both"], "default": "both", "description": "Which body sides to include." },
                    "max_bytes": { "type": "integer", "minimum": 256, "maximum": 131072, "default": 16384, "description": "Byte budget per body side (default 16384)." },
                    "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Byte offset for paging through truncated bodies." },
                    "decode": { "type": "string", "enum": ["auto", "protobuf", "raw"], "default": "auto", "description": "Protobuf/gRPC decoding strategy." },
                    "events_limit": { "type": "integer", "minimum": 0, "maximum": 200, "default": 50, "description": "Max SSE/WS events to include." },
                    "no_redact": { "type": "boolean", "default": false, "description": "Disable default credential redaction (requires server + transport unredacted allowance)." },
                    "reveal_headers": { "type": "array", "items": { "type": "string" }, "description": "Specific sensitive header names to reveal (requires unredacted allowance)." },
                    "offline": { "type": "boolean", "default": false, "description": "Local stdio only: read directly from historical SQLite." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "tail_flows",
            "description": "Wait for live matching network traffic over WebSocket for a bounded window (returns once `count` matching updates arrive or `timeout_secs` elapses). Ideal while reproducing an action in a browser or mobile app.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Substring filter against flow URL." },
                    "host": { "type": "string", "description": "Substring filter against hostname." },
                    "method": { "type": "string", "description": "Exact HTTP method filter." },
                    "status": { "type": "string", "description": "Status filter: 2xx, 3xx, 4xx, 5xx, error, or exact status code." },
                    "count": { "type": "integer", "minimum": 1, "maximum": 50, "default": 5, "description": "Stop once N matching updates arrive (default 5, max 50)." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 60, "default": 15, "description": "Maximum wait duration in seconds (default 15, max 60)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "diff_flows",
            "description": "Compare two captured flows structurally: status code, latency delta, request/response headers added/removed/changed, and JSON-field or line-by-line body diff.",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id_a", "flow_id_b"],
                "properties": {
                    "flow_id_a": { "type": "string", "description": "Baseline flow ID." },
                    "flow_id_b": { "type": "string", "description": "Comparison flow ID." },
                    "no_redact": { "type": "boolean", "default": false },
                    "offline": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "export_code",
            "description": "Export a captured flow as a credential-sanitized reproducible code snippet (curl, fetch, axios, python_requests, dart_dio, go_http, httpie).",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "string", "description": "Flow ID to export." },
                    "format": {
                        "type": "string",
                        "enum": ["curl", "fetch", "axios", "python_requests", "dart_dio", "go_http", "httpie"],
                        "default": "curl"
                    },
                    "no_redact": { "type": "boolean", "default": false },
                    "reveal_headers": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "replay_flow",
            "description": "Replay a previously captured HTTP/HTTPS flow through GlassProxy (tagged `agent` + `replay`). Requires `debug` mode; non-idempotent methods (POST/PUT/PATCH/DELETE) require explicit `allow_mutating: true` after confirming side effects.",
            "inputSchema": {
                "type": "object",
                "required": ["flow_id"],
                "properties": {
                    "flow_id": { "type": "string", "description": "Captured flow ID to replay." },
                    "allow_mutating": { "type": "boolean", "default": false, "description": "Explicit confirmation required for POST/PUT/PATCH/DELETE replays." },
                    "max_bytes": { "type": "integer", "minimum": 256, "maximum": 65536, "default": 16384 },
                    "no_redact": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }),
        json!({
            "name": "compose_request",
            "description": "Send a custom HTTP/HTTPS probe through GlassProxy (tagged `agent`). Requires `debug` mode; non-idempotent methods require explicit `allow_mutating: true`. Targeting GlassProxy's own control or MCP plane is permanently blocked.",
            "inputSchema": {
                "type": "object",
                "required": ["method", "url"],
                "properties": {
                    "method": { "type": "string", "description": "HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)." },
                    "url": { "type": "string", "description": "Target HTTP/HTTPS URL." },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional request headers as key-value object."
                    },
                    "body": { "type": "string", "description": "Optional UTF-8 request body." },
                    "follow_redirects": { "type": "boolean", "default": false },
                    "insecure_ssl": { "type": "boolean", "default": false },
                    "allow_mutating": { "type": "boolean", "default": false, "description": "Explicit confirmation required for POST/PUT/PATCH/DELETE." },
                    "max_bytes": { "type": "integer", "minimum": 256, "maximum": 65536, "default": 16384 },
                    "no_redact": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }),
        json!({
            "name": "set_temp_mock",
            "description": "Add a temporary in-memory Map Local or Map Remote mock rule (never persisted to disk, auto-expires via TTL, live-synced to GlassProxy GUI). Requires `debug` mode.",
            "inputSchema": {
                "type": "object",
                "required": ["match_url"],
                "properties": {
                    "match_url": { "type": "string", "description": "URL glob pattern (e.g. 'https://api.example.com/v1/checkout*') or regex if is_regex=true." },
                    "name": { "type": "string", "description": "Optional display label shown in GlassProxy GUI." },
                    "methods": { "type": "array", "items": { "type": "string" }, "description": "Optional HTTP methods filter (e.g. ['POST']). Empty matches all methods." },
                    "is_regex": { "type": "boolean", "default": false },
                    "status_code": { "type": "integer", "minimum": 100, "maximum": 599, "default": 200, "description": "Map Local HTTP status code (ignored when map_remote is set)." },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Map Local response headers."
                    },
                    "body": { "type": "string", "description": "Map Local inline response body text (JSON/text)." },
                    "map_remote": { "type": "string", "description": "If set, creates a Map Remote rule redirecting matching traffic to this target base URL instead of Map Local." },
                    "ttl": { "type": "string", "default": "30m", "description": "Auto-expiry duration (e.g. '10m', '30m', '2h')." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "clear_temp_mocks",
            "description": "Remove a single temporary in-memory mock rule by `rule_id`, or clear all temporary mocks when `rule_id` is omitted. Never touches user-persisted rewrite rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": { "type": "string", "description": "Optional specific ephemeral rule ID to remove; omit to clear all ephemeral mocks." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "toggle_ssl_domain",
            "description": "Enable or disable targeted HTTPS decryption for a single domain (ephemeral in-memory by default), or clear all temporary SSL overrides (`action: 'clear_ephemeral'`). Global decrypt-all (`mode: all` / `*`) is permanently forbidden.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["enable", "disable", "clear_ephemeral"] },
                    "domain": { "type": "string", "description": "Target hostname (required for enable/disable, e.g. 'api.example.com')." },
                    "wildcard": { "type": "boolean", "default": false, "description": "Apply wildcard pattern (e.g. '*.example.com')." },
                    "persist": { "type": "boolean", "default": false, "description": "Persist into ssl_rules.json instead of ephemeral memory overlay (default false)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
    ]
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn bool_arg(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn usize_arg(args: &Value, key: &str, default: usize, min: usize, max: usize) -> usize {
    args.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(min, max))
        .unwrap_or(default)
}

fn string_vec_arg(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn headers_arg(args: &Value, key: &str) -> Vec<Vec<String>> {
    match args.get(key) {
        Some(Value::Object(map)) => map
            .iter()
            .filter_map(|(k, v)| {
                let val = v
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_bool().map(|b| b.to_string()))?;
                Some(vec![k.clone(), val])
            })
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|item| {
                let pair = item.as_array()?;
                if pair.len() >= 2 {
                    Some(vec![
                        pair[0].as_str()?.to_string(),
                        pair[1].as_str()?.to_string(),
                    ])
                } else {
                    None
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn check_unredacted_allowed(
    ctx: &McpCallContext,
    no_redact: bool,
    reveal_headers: &[String],
) -> Result<RedactionQuery, AppError> {
    if (no_redact || !reveal_headers.is_empty()) && !ctx.allow_unredacted_transport {
        return Err(AppError::coded(
            "REDACTION_ENFORCED",
            "Unredacted reads are disabled for this MCP transport (LAN HTTP enforces strict redaction by default).",
            Some("Enable 'Allow unredacted LAN MCP' in GlassProxy Agent Hub if you are on a trusted private network.".into()),
        ));
    }
    Ok(RedactionQuery {
        redact: Some(!no_redact),
        reveal_headers: reveal_headers.to_vec(),
    })
}

fn summarize_mcp_mock_rule(rule: &Value) -> Value {
    let url_pattern = rule
        .get("url_pattern")
        .and_then(|v| v.as_str())
        .map(redact_url);
    let target_url = rule
        .get("target_url")
        .and_then(|v| v.as_str())
        .map(redact_url);
    let name = rule
        .get("name")
        .and_then(|v| v.as_str())
        .map(redact_path);
    let mut obj = serde_json::Map::new();
    for key in [
        "id",
        "kind",
        "methods",
        "is_regex",
        "status_code",
        "enabled",
        "ephemeral",
        "source",
        "expires_at_ms",
    ] {
        if let Some(v) = rule.get(key) {
            obj.insert(key.to_string(), v.clone());
        }
    }
    if let Some(n) = name {
        obj.insert("name".into(), Value::String(n));
    }
    if let Some(u) = url_pattern {
        obj.insert("url_pattern".into(), Value::String(u));
    }
    if let Some(t) = target_url {
        obj.insert("target_url".into(), Value::String(t));
    }
    Value::Object(obj)
}

fn summarize_ephemeral_mocks_list(raw: &Value) -> Value {
    let map_local: Vec<Value> = raw
        .get("map_local_rules")
        .or_else(|| raw.get("map_local"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().map(summarize_mcp_mock_rule).collect())
        .unwrap_or_default();
    let map_remote: Vec<Value> = raw
        .get("map_remote_rules")
        .or_else(|| raw.get("map_remote"))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().map(summarize_mcp_mock_rule).collect())
        .unwrap_or_default();
    let count = raw
        .get("count")
        .and_then(|v| v.as_u64())
        .unwrap_or((map_local.len() + map_remote.len()) as u64);
    json!({
        "count": count,
        "map_local": map_local,
        "map_remote": map_remote,
    })
}

fn enforce_offline_redaction(
    paths: &AppPaths,
    ctx: &McpCallContext,
    no_redact: bool,
    reveal_headers: &[String],
) -> Result<(), AppError> {
    if !ctx.allow_offline {
        return Err(AppError::coded(
            "OFFLINE_FORBIDDEN",
            "Offline SQLite fallback is only supported for local stdio MCP connections.",
            None,
        ));
    }
    check_unredacted_allowed(ctx, no_redact, reveal_headers)?;
    enforce_offline_redaction_policy(paths, no_redact, reveal_headers)
}

async fn attach_checked(
    source: &McpEngineSource,
    ctx: &McpCallContext,
    tool_name: &str,
    required: AgentAccessMode,
) -> Result<EngineClient, AppError> {
    let client = source.attach(ctx.audit_for(tool_name)).await?;
    let effective = ctx.effective_mode(client.runtime().access_mode);
    if effective == AgentAccessMode::Off {
        return Err(AppError::coded(
            "AGENT_ACCESS_DISABLED",
            "Agent access is currently disabled.",
            Some("Enable Read-Only or Debug access in GlassProxy Agent Hub.".into()),
        ));
    }
    if required == AgentAccessMode::Debug && effective != AgentAccessMode::Debug {
        let hint = if ctx.access_cap == AgentAccessMode::Read {
            "LAN MCP is currently set to Read-Only mode. Switch LAN MCP to Debug in GlassProxy Agent Hub to allow write/mock/replay tools."
        } else {
            "GlassProxy Agent Access is set to Read-Only. Switch to Debug mode in GlassProxy Agent Hub."
        };
        return Err(AppError::coded(
            "CLI_FORBIDDEN",
            format!("Tool '{tool_name}' requires 'debug' access mode (effective mode is '{}').", effective.as_str()),
            Some(hint.to_string()),
        ));
    }
    Ok(client)
}

fn matches_tail_filter(
    item: &Value,
    host: Option<&str>,
    method: Option<&str>,
    status: Option<&str>,
    query: Option<&str>,
) -> bool {
    if let Some(host_f) = host {
        let h = item.get("host").and_then(|v| v.as_str()).unwrap_or("");
        if !h.to_ascii_lowercase().contains(&host_f.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(method_f) = method {
        let m = item.get("method").and_then(|v| v.as_str()).unwrap_or("");
        if !m.eq_ignore_ascii_case(method_f) {
            return false;
        }
    }
    if let Some(status_f) = status {
        let low = status_f.to_ascii_lowercase();
        let code = item.get("status_code").and_then(|v| v.as_i64());
        let state = item.get("state").and_then(|v| v.as_str()).unwrap_or("");
        let tls_err = item.get("tls_error_category").and_then(|v| v.as_str());
        let ok = match low.as_str() {
            "error" => state == "error" || tls_err.is_some() || code.is_some_and(|c| c >= 500),
            "2xx" => code.is_some_and(|c| (200..300).contains(&c)),
            "3xx" => code.is_some_and(|c| (300..400).contains(&c)),
            "4xx" => code.is_some_and(|c| (400..500).contains(&c)),
            "5xx" => code.is_some_and(|c| (500..600).contains(&c)),
            _ => low.parse::<i64>().ok().is_some_and(|n| code == Some(n)),
        };
        if !ok {
            return false;
        }
    }
    if let Some(q) = query {
        let needle = q.to_ascii_lowercase();
        let url = item.get("url").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        if !url.contains(&needle) {
            return false;
        }
    }
    true
}

pub async fn execute_tool(
    source: &McpEngineSource,
    ctx: &McpCallContext,
    name: &str,
    args: &Value,
) -> McpToolOutcome {
    let res = execute_tool_inner(source, ctx, name, args).await;
    match res {
        Ok(val) => McpToolOutcome::ok(val),
        Err(err) => McpToolOutcome::from_error(&err),
    }
}

async fn execute_tool_inner(
    source: &McpEngineSource,
    ctx: &McpCallContext,
    name: &str,
    args: &Value,
) -> Result<Value, AppError> {
    let required = tool_required_mode(name).ok_or_else(|| {
        AppError::coded(
            "UNKNOWN_TOOL",
            format!("Unknown MCP tool '{name}'."),
            Some("Call `tools/list` to inspect available GlassProxy tools.".into()),
        )
    })?;

    match name {
        "get_status" => {
            let include_diag = bool_arg(args, "include_diagnostics", false);
            let paths = source.paths();
            let rt_inspect = match source {
                McpEngineSource::Embedded { engine, .. } => {
                    engine.current_runtime_and_cli_token().map(|(info, _)| (info, true))
                }
                McpEngineSource::RuntimeFile { paths, .. } => {
                    EngineClient::inspect_runtime_file(paths)?
                }
            };

            let attach_res = attach_checked(source, ctx, name, required).await;
            let attached = if !ctx.allow_offline {
                // HTTP/LAN callers MUST fail closed whenever global Agent Access is Off or engine is unavailable.
                Some(attach_res?)
            } else {
                attach_res.ok()
            };
            let health = match &attached {
                Some(c) => c.health().await.ok(),
                None => None,
            };
            let ephemeral_mocks = match &attached {
                Some(c) => c
                    .list_ephemeral_mocks()
                    .await
                    .ok()
                    .map(|raw| summarize_ephemeral_mocks_list(&raw)),
                None => None,
            };
            let ssl_rules = match &attached {
                Some(c) => c.get_ssl_rules().await.ok(),
                None => None,
            };
            let diagnostics = if include_diag {
                Some(
                    collect_environment_diagnostics(paths, rt_inspect.as_ref(), health.as_ref())
                        .await?,
                )
            } else {
                None
            };

            let mut out = match rt_inspect {
                Some((info, true)) => {
                    let effective = ctx.effective_mode(info.access_mode);
                    json!({
                        "running": true,
                        "mode": info.mode.as_str(),
                        "host_pid": info.host_pid,
                        "engine_pid": info.engine_pid,
                        "proxy_host": info.proxy_host,
                        "proxy_port": info.proxy_port,
                        "system_proxy_managed": info.system_proxy_managed,
                        "global_access_mode": info.access_mode.as_str(),
                        "effective_access_mode": effective.as_str(),
                        "allow_unredacted": info.allow_cli_unredacted && ctx.allow_unredacted_transport,
                        "transport": ctx.transport,
                        "mcp_lan": info.mcp_lan,
                        "health": health,
                        "ephemeral_mocks": ephemeral_mocks,
                        "ssl_ephemeral_rules": ssl_rules.as_ref().and_then(|s| s.get("ephemeral_rules")),
                    })
                }
                _ => json!({
                    "running": false,
                    "mode": "stopped",
                    "transport": ctx.transport,
                    "hint": "Open GlassProxy.app, run `glassproxy daemon start`, or pass `offline: true` to local stdio history tools.",
                }),
            };
            if let Some(diag) = diagnostics {
                out["diagnostics"] = diag;
            }
            Ok(out)
        }

        "search_flows" => {
            let offline = bool_arg(args, "offline", false);
            let since_ms = if let Some(raw) = str_arg(args, "since") {
                let dur = parse_duration(raw)
                    .map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?;
                Some(now_epoch_ms().saturating_sub(dur.as_millis() as u64) as i64)
            } else {
                None
            };
            let query = FlowListQuery {
                q: str_arg(args, "query").map(str::to_string),
                host: str_arg(args, "host").map(str::to_string),
                client_ip: str_arg(args, "client_ip").map(str::to_string),
                protocol: str_arg(args, "protocol").map(str::to_string),
                status_group: str_arg(args, "status").map(str::to_string),
                method: str_arg(args, "method").map(str::to_string),
                since_ms,
                session_id: str_arg(args, "session_id").map(str::to_string),
                limit: Some(usize_arg(args, "limit", 20, 1, 100)),
                cursor_seq: args.get("cursor_seq").and_then(|v| v.as_i64()).filter(|&c| c > 0),
                redact: Some(true),
            };
            if offline {
                enforce_offline_redaction(source.paths(), ctx, false, &[])?;
                let store = OfflineStore::open(source.paths())?;
                return store.list_flows(&query);
            }
            let client = attach_checked(source, ctx, name, required).await?;
            client.list_flows(&query).await
        }

        "inspect_flow" => {
            let flow_id = str_arg(args, "flow_id").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'flow_id' is required.", None)
            })?;
            let body_mode = str_arg(args, "body").unwrap_or("both");
            let max_bytes = usize_arg(args, "max_bytes", 16384, 256, 131_072);
            let offset = usize_arg(args, "offset", 0, 0, 100_000_000);
            let decode = str_arg(args, "decode").unwrap_or("auto");
            let events_limit = usize_arg(args, "events_limit", 50, 0, 200);
            let no_redact = bool_arg(args, "no_redact", false);
            let reveal_headers = string_vec_arg(args, "reveal_headers");
            let offline = bool_arg(args, "offline", false);

            let want_req = matches!(body_mode, "req" | "both");
            let want_res = matches!(body_mode, "res" | "both");

            if offline {
                enforce_offline_redaction(source.paths(), ctx, no_redact, &reveal_headers)?;
                let store = OfflineStore::open(source.paths())?;
                let detail = store.get_flow_detail(flow_id, !no_redact, &reveal_headers)?;
                let req_body = if want_req {
                    store.get_flow_body(flow_id, "request", offset, max_bytes, !no_redact)?
                } else {
                    None
                };
                let res_body = if want_res {
                    store.get_flow_body(flow_id, "response", offset, max_bytes, !no_redact)?
                } else {
                    None
                };
                let events = if events_limit > 0
                    && detail.get("event_count").and_then(|v| v.as_i64()).unwrap_or(0) > 0
                {
                    Some(store.get_flow_events(flow_id, events_limit, !no_redact)?)
                } else {
                    None
                };
                return Ok(json!({
                    "mode": "offline",
                    "redacted": !no_redact,
                    "flow": detail,
                    "request_body": req_body,
                    "response_body": res_body,
                    "events": events,
                }));
            }

            let redaction = check_unredacted_allowed(ctx, no_redact, &reveal_headers)?;
            let client = attach_checked(source, ctx, name, required).await?;
            let detail = client.get_flow_detail(flow_id, &redaction).await?;

            let req_body = if want_req {
                client
                    .get_flow_body(flow_id, "request", "text", offset, max_bytes, &redaction)
                    .await
                    .ok()
            } else {
                None
            };
            let res_body = if want_res {
                client
                    .get_flow_body(flow_id, "response", "text", offset, max_bytes, &redaction)
                    .await
                    .ok()
            } else {
                None
            };
            let events = if events_limit > 0
                && detail.get("event_count").and_then(|v| v.as_i64()).unwrap_or(0) > 0
            {
                client
                    .get_flow_events(flow_id, 0, events_limit, &redaction)
                    .await
                    .ok()
            } else {
                None
            };

            let req_ct = detail
                .get("req_content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let res_ct = detail
                .get("res_content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            let req_attachments = if want_req && req_ct.contains("multipart/form-data") {
                client
                    .get_flow_attachments(flow_id, "request", &redaction)
                    .await
                    .ok()
            } else {
                None
            };

            let want_proto_req = want_req
                && (decode == "protobuf"
                    || (decode == "auto" && (req_ct.contains("protobuf") || req_ct.contains("grpc"))));
            let want_proto_res = want_res
                && (decode == "protobuf"
                    || (decode == "auto" && (res_ct.contains("protobuf") || res_ct.contains("grpc"))));

            let protobuf_req = if want_proto_req {
                client.decode_protobuf(flow_id, "request", &redaction).await.ok()
            } else {
                None
            };
            let protobuf_res = if want_proto_res {
                client.decode_protobuf(flow_id, "response", &redaction).await.ok()
            } else {
                None
            };

            Ok(json!({
                "redacted": !no_redact,
                "flow": detail,
                "request_body": req_body,
                "response_body": res_body,
                "request_attachments": req_attachments,
                "events": events,
                "protobuf": {
                    "request": protobuf_req,
                    "response": protobuf_res,
                }
            }))
        }

        "tail_flows" => {
            let host = str_arg(args, "host");
            let method = str_arg(args, "method");
            let status = str_arg(args, "status");
            let query = str_arg(args, "query");
            let count = usize_arg(args, "count", 5, 1, 50);
            let timeout_secs = usize_arg(args, "timeout_secs", 15, 1, 60);

            let client = attach_checked(source, ctx, name, required).await?;
            let mut ws = client.connect_ws_tail().await?;
            let deadline = Instant::now() + Duration::from_secs(timeout_secs as u64);
            let mut captured: Vec<Value> = Vec::with_capacity(count);

            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || captured.len() >= count {
                    break;
                }
                let next_msg = match tokio::time::timeout(rem, ws.next()).await {
                    Ok(Some(Ok(msg))) => msg,
                    _ => break,
                };
                if let Message::Text(txt) = next_msg {
                    let Ok(parsed) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    if parsed.get("type").and_then(|v| v.as_str()) != Some("flow.batch") {
                        continue;
                    }
                    let Some(upserts) = parsed.get("upserts").and_then(|v| v.as_array()) else {
                        continue;
                    };
                    for item in upserts {
                        if matches_tail_filter(item, host, method, status, query) {
                            captured.push(item.clone());
                            if captured.len() >= count {
                                break;
                            }
                        }
                    }
                }
            }

            Ok(json!({
                "captured_count": captured.len(),
                "requested_count": count,
                "timeout_secs": timeout_secs,
                "flows": captured,
            }))
        }

        "diff_flows" => {
            let flow_id_a = str_arg(args, "flow_id_a").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'flow_id_a' is required.", None)
            })?;
            let flow_id_b = str_arg(args, "flow_id_b").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'flow_id_b' is required.", None)
            })?;
            let no_redact = bool_arg(args, "no_redact", false);
            let offline = bool_arg(args, "offline", false);

            if offline {
                enforce_offline_redaction(source.paths(), ctx, no_redact, &[])?;
                let store = OfflineStore::open(source.paths())?;
                let da = store.get_flow_detail(flow_id_a, !no_redact, &[])?;
                let db = store.get_flow_detail(flow_id_b, !no_redact, &[])?;
                let rqa = store.get_flow_body(flow_id_a, "request", 0, 65536, !no_redact)?;
                let rqb = store.get_flow_body(flow_id_b, "request", 0, 65536, !no_redact)?;
                let rsa = store.get_flow_body(flow_id_a, "response", 0, 65536, !no_redact)?;
                let rsb = store.get_flow_body(flow_id_b, "response", 0, 65536, !no_redact)?;
                return Ok(compute_flow_diff(
                    &da,
                    rqa.as_ref(),
                    rsa.as_ref(),
                    &db,
                    rqb.as_ref(),
                    rsb.as_ref(),
                ));
            }

            let redaction = check_unredacted_allowed(ctx, no_redact, &[])?;
            let client = attach_checked(source, ctx, name, required).await?;
            let da = client.get_flow_detail(flow_id_a, &redaction).await?;
            let db = client.get_flow_detail(flow_id_b, &redaction).await?;
            let rqa = map_diff_body_res(
                client
                    .get_flow_body(flow_id_a, "request", "text", 0, 65536, &redaction)
                    .await,
            );
            let rqb = map_diff_body_res(
                client
                    .get_flow_body(flow_id_b, "request", "text", 0, 65536, &redaction)
                    .await,
            );
            let rsa = map_diff_body_res(
                client
                    .get_flow_body(flow_id_a, "response", "text", 0, 65536, &redaction)
                    .await,
            );
            let rsb = map_diff_body_res(
                client
                    .get_flow_body(flow_id_b, "response", "text", 0, 65536, &redaction)
                    .await,
            );
            Ok(compute_flow_diff(
                &da,
                rqa.as_ref(),
                rsa.as_ref(),
                &db,
                rqb.as_ref(),
                rsb.as_ref(),
            ))
        }

        "export_code" => {
            let flow_id = str_arg(args, "flow_id").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'flow_id' is required.", None)
            })?;
            let raw_fmt = str_arg(args, "format").unwrap_or("curl");
            let lang = match raw_fmt.to_ascii_lowercase().as_str() {
                "curl" => "curl",
                "fetch" => "fetch",
                "axios" => "axios",
                "python" | "python_requests" => "python_requests",
                "dio" | "dart_dio" => "dart_dio",
                "go" | "go_http" => "go_http",
                "httpie" => "httpie",
                other => {
                    return Err(AppError::coded(
                        "INVALID_ARGUMENTS",
                        format!("Unsupported export format '{other}'."),
                        None,
                    ));
                }
            };
            let no_redact = bool_arg(args, "no_redact", false);
            let reveal_headers = string_vec_arg(args, "reveal_headers");
            let redaction = check_unredacted_allowed(ctx, no_redact, &reveal_headers)?;
            let client = attach_checked(source, ctx, name, required).await?;
            client.export_code(flow_id, lang, &redaction).await
        }

        "replay_flow" => {
            let flow_id = str_arg(args, "flow_id").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'flow_id' is required.", None)
            })?;
            let allow_mutating = bool_arg(args, "allow_mutating", false);
            let max_bytes = usize_arg(args, "max_bytes", 16384, 256, 65536);
            let no_redact = bool_arg(args, "no_redact", false);
            let redaction = check_unredacted_allowed(ctx, no_redact, &[])?;
            let client = attach_checked(source, ctx, name, required).await?;
            client
                .replay_flow(flow_id, allow_mutating, max_bytes, &redaction)
                .await
        }

        "compose_request" => {
            let method = str_arg(args, "method").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'method' is required.", None)
            })?;
            let url = str_arg(args, "url").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'url' is required.", None)
            })?;
            let allow_mutating = bool_arg(args, "allow_mutating", false);
            let max_bytes = usize_arg(args, "max_bytes", 16384, 256, 65536);
            let no_redact = bool_arg(args, "no_redact", false);
            let redaction = check_unredacted_allowed(ctx, no_redact, &[])?;
            let client = attach_checked(source, ctx, name, required).await?;
            let payload = json!({
                "method": method.to_ascii_uppercase(),
                "url": url,
                "headers": headers_arg(args, "headers"),
                "body_text": args.get("body").and_then(|v| v.as_str()),
                "follow_redirects": bool_arg(args, "follow_redirects", false),
                "insecure_ssl": bool_arg(args, "insecure_ssl", false),
                "allow_mutating": allow_mutating,
                "max_bytes": max_bytes,
            });
            client.compose_request(payload, &redaction).await
        }

        "set_temp_mock" => {
            let match_url = str_arg(args, "match_url").ok_or_else(|| {
                AppError::coded("INVALID_ARGUMENTS", "Parameter 'match_url' is required.", None)
            })?;
            let methods = string_vec_arg(args, "methods");
            let is_regex = bool_arg(args, "is_regex", false);
            let ttl_raw = str_arg(args, "ttl").unwrap_or("30m");
            let ttl_dur = parse_duration(ttl_raw)
                .map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?;
            let ttl_seconds = ttl_dur.as_secs().max(1);
            let name_str = str_arg(args, "name")
                .map(str::to_string)
                .unwrap_or_else(|| format!("MCP temp mock: {}", redact_url(match_url)));

            let payload = if let Some(target_url) = str_arg(args, "map_remote") {
                json!({
                    "kind": "map_remote",
                    "source": "agent",
                    "ttl_seconds": ttl_seconds,
                    "rule": {
                        "name": name_str,
                        "url_pattern": match_url,
                        "target_url": target_url,
                        "is_regex": is_regex,
                        "methods": methods,
                        "enabled": true,
                    }
                })
            } else {
                let status_code = usize_arg(args, "status_code", 200, 100, 599) as u16;
                let headers = headers_arg(args, "headers");
                let body_text = args
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                json!({
                    "kind": "map_local",
                    "source": "agent",
                    "ttl_seconds": ttl_seconds,
                    "rule": {
                        "name": name_str,
                        "url_pattern": match_url,
                        "is_regex": is_regex,
                        "methods": methods,
                        "status_code": status_code,
                        "headers": headers,
                        "source_type": "inline",
                        "body_text": body_text,
                        "file_path": "",
                        "enabled": true,
                    }
                })
            };

            let client = attach_checked(source, ctx, name, required).await?;
            let raw = client.add_ephemeral_mock(payload).await?;
            let ephemeral_count = raw
                .get("rewrite_rules")
                .and_then(|rr| rr.get("ephemeral_count"))
                .and_then(|v| v.as_u64());
            Ok(json!({
                "rule": raw.get("rule").map(summarize_mcp_mock_rule).unwrap_or(Value::Null),
                "ephemeral_count": ephemeral_count,
            }))
        }

        "clear_temp_mocks" => {
            if let Some(map) = args.as_object() {
                for key in map.keys() {
                    if key != "rule_id" {
                        return Err(AppError::coded(
                            "INVALID_ARGUMENTS",
                            format!("Unknown argument '{key}' for clear_temp_mocks (only optional 'rule_id' is accepted)."),
                            None,
                        ));
                    }
                }
            }
            let explicit_rule_id = match args.get("rule_id") {
                None => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(AppError::coded(
                            "INVALID_ARGUMENTS",
                            "Parameter 'rule_id' cannot be empty. Omit 'rule_id' to clear all temporary mocks.",
                            None,
                        ));
                    }
                    Some(trimmed)
                }
                Some(_) => {
                    return Err(AppError::coded(
                        "INVALID_ARGUMENTS",
                        "Parameter 'rule_id' must be a non-empty string (omit 'rule_id' to clear all temporary mocks).",
                        None,
                    ));
                }
            };
            let client = attach_checked(source, ctx, name, required).await?;
            if let Some(rule_id) = explicit_rule_id {
                let raw = client.remove_ephemeral_mock(rule_id).await?;
                Ok(json!({
                    "deleted": raw.get("deleted").and_then(|v| v.as_bool()).unwrap_or(true),
                    "rule_id": raw.get("rule_id").and_then(|v| v.as_str()).unwrap_or(rule_id),
                    "ephemeral_count": raw
                        .get("rewrite_rules")
                        .and_then(|rr| rr.get("ephemeral_count"))
                        .and_then(|v| v.as_u64()),
                }))
            } else {
                let raw = client.clear_ephemeral_mocks().await?;
                Ok(json!({
                    "cleared": raw.get("cleared").and_then(|v| v.as_u64()).unwrap_or(0),
                    "ephemeral_count": raw
                        .get("rewrite_rules")
                        .and_then(|rr| rr.get("ephemeral_count"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                }))
            }
        }

        "toggle_ssl_domain" => {
            let action = str_arg(args, "action").ok_or_else(|| {
                AppError::coded(
                    "INVALID_ARGUMENTS",
                    "Parameter 'action' ('enable', 'disable', or 'clear_ephemeral') is required.",
                    None,
                )
            })?;
            let client = attach_checked(source, ctx, name, required).await?;
            match action {
                "clear_ephemeral" => client.clear_ephemeral_ssl().await,
                "enable" | "disable" => {
                    let domain = str_arg(args, "domain").ok_or_else(|| {
                        AppError::coded(
                            "INVALID_ARGUMENTS",
                            "Parameter 'domain' is required for enable/disable.",
                            None,
                        )
                    })?;
                    let wildcard = bool_arg(args, "wildcard", false);
                    let persist = bool_arg(args, "persist", false);
                    client
                        .toggle_ssl_domain(domain, action == "enable", wildcard, !persist)
                        .await
                }
                other => Err(AppError::coded(
                    "INVALID_ARGUMENTS",
                    format!("Unsupported action '{other}'. Use enable, disable, or clear_ephemeral."),
                    None,
                )),
            }
        }

        _ => unreachable!(),
    }
}

/// Dispatch a single parsed JSON-RPC 2.0 request/notification.
/// Returns `Ok(None)` for valid notifications (no `id`), or `Ok(Some((response_json, maybe_init_info)))`.
pub async fn handle_jsonrpc_request(
    source: &McpEngineSource,
    ctx: &McpCallContext,
    req: JsonRpcRequest,
) -> (Option<Value>, Option<(String, McpClientInfo)>) {
    let is_notification = req.id.is_none();
    let id = req.id.unwrap_or(Value::Null);

    if req.jsonrpc != "2.0" {
        if is_notification {
            return (None, None);
        }
        return (
            Some(jsonrpc_error(
                id,
                super::protocol::JSONRPC_INVALID_REQUEST,
                "Only JSON-RPC 2.0 is supported",
                None,
            )),
            None,
        );
    }

    match req.method.as_str() {
        "initialize" => {
            let requested = req
                .params
                .get("protocolVersion")
                .and_then(|v| v.as_str());
            let negotiated = negotiate_protocol_version(requested).to_string();
            let client_info = parse_client_info(&req.params);
            let result = build_initialize_result(&negotiated);
            (
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(id, result))
                },
                Some((negotiated, client_info)),
            )
        }
        "notifications/initialized" | "notifications/cancelled" => (None, None),
        "ping" => (
            if is_notification {
                None
            } else {
                Some(jsonrpc_ok(id, json!({})))
            },
            None,
        ),
        "tools/list" => {
            let result = json!({ "tools": tool_definitions() });
            (
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(id, result))
                },
                None,
            )
        }
        "tools/call" => {
            if is_notification {
                return (None, None);
            }
            let Some(tool_name) = req.params.get("name").and_then(|v| v.as_str()) else {
                return (
                    Some(jsonrpc_error(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "Missing required 'name' parameter in tools/call",
                        None,
                    )),
                    None,
                );
            };
            let tool_args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !tool_args.is_object() {
                return (
                    Some(jsonrpc_error(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "'arguments' must be a JSON object",
                        None,
                    )),
                    None,
                );
            }
            if tool_required_mode(tool_name).is_none() {
                return (
                    Some(jsonrpc_error(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        format!("Unknown tool '{tool_name}'. Call 'tools/list' to inspect available tools."),
                        None,
                    )),
                    None,
                );
            }
            let outcome = execute_tool(source, ctx, tool_name, &tool_args).await;
            (Some(jsonrpc_ok(id, outcome.into_call_tool_result())), None)
        }
        other => {
            if is_notification {
                return (None, None);
            }
            (
                Some(jsonrpc_error(
                    id,
                    JSONRPC_METHOD_NOT_FOUND,
                    format!("Method '{other}' is not supported by GlassProxy MCP server"),
                    None,
                )),
                None,
            )
        }
    }
}
