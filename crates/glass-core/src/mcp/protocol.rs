use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

pub const MCP_SERVER_INSTRUCTIONS: &str = "\
GlassProxy MCP provides token-budgeted, credential-redacted access to captured HTTP/HTTPS/WebSocket/SSE/Protobuf traffic. \
Recommended loop: call `get_status` to check live capture readiness and active session -> narrow with `search_flows` or `tail_flows` -> inspect exact flows with `inspect_flow` or `diff_flows` -> verify fixes using `set_temp_mock`, `toggle_ssl_domain`, `replay_flow`, or `compose_request` (mutating requests require explicit `allow_mutating: true`) -> always clean up with `clear_temp_mocks` and `toggle_ssl_domain(action=\"clear_ephemeral\")` when finished.";

pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &ver in SUPPORTED_PROTOCOL_VERSIONS {
            if ver == req {
                return ver;
            }
        }
    }
    DEFAULT_PROTOCOL_VERSION
}

pub fn is_supported_protocol_version(ver: &str) -> bool {
    SUPPORTED_PROTOCOL_VERSIONS.contains(&ver)
}

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpClientInfo {
    pub name: Option<String>,
    pub version: Option<String>,
}

impl McpClientInfo {
    pub fn display_label(&self) -> Option<String> {
        match (self.name.as_deref(), self.version.as_deref()) {
            (Some(n), Some(v)) if !n.trim().is_empty() && !v.trim().is_empty() => {
                Some(format!("{}/{}", n.trim(), v.trim()))
            }
            (Some(n), _) if !n.trim().is_empty() => Some(n.trim().to_string()),
            _ => None,
        }
    }
}

pub fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

pub fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message.into(),
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

pub fn build_initialize_result(negotiated_version: &str) -> Value {
    json!({
        "protocolVersion": negotiated_version,
        "capabilities": {
            "tools": {
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": "glassproxy",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "instructions": MCP_SERVER_INSTRUCTIONS,
    })
}

pub fn parse_client_info(params: &Value) -> McpClientInfo {
    let info = params.get("clientInfo");
    McpClientInfo {
        name: info
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
        version: info
            .and_then(|v| v.get("version"))
            .and_then(|v| v.as_str())
            .map(str::to_string),
    }
}
