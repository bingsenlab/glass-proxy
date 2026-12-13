use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

use crate::config::{AgentAccessMode, AppPaths};
use crate::error::AppError;
use crate::runtime::{is_runtime_live, read_runtime, remove_runtime_if_owner, RuntimeInfo};
use crate::sidecar::handshake::EngineHealthResponse;

pub type WsClientStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Debug, Clone)]
pub struct FlowListQuery {
    pub q: Option<String>,
    pub host: Option<String>,
    pub client_ip: Option<String>,
    pub protocol: Option<String>,
    pub status_group: Option<String>,
    pub method: Option<String>,
    pub since_ms: Option<i64>,
    pub session_id: Option<String>,
    pub limit: Option<usize>,
    pub cursor_seq: Option<i64>,
    pub redact: Option<bool>,
}

impl Default for FlowListQuery {
    fn default() -> Self {
        Self {
            q: None,
            host: None,
            client_ip: None,
            protocol: None,
            status_group: None,
            method: None,
            since_ms: None,
            session_id: None,
            limit: Some(30),
            cursor_seq: None,
            redact: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RedactionQuery {
    pub redact: Option<bool>,
    pub reveal_headers: Vec<String>,
}

impl RedactionQuery {
    fn append_params(&self, params: &mut Vec<(String, String)>, key: &str) {
        if let Some(r) = self.redact {
            params.push((key.to_string(), if r { "true" } else { "false" }.to_string()));
        }
        if !self.reveal_headers.is_empty() {
            params.push(("reveal_headers".to_string(), self.reveal_headers.join(",")));
        }
    }
}

#[derive(Debug, Clone)]
pub struct AgentAuditMeta {
    pub transport: String,
    pub client: Option<String>,
    pub tool: Option<String>,
    pub peer: Option<String>,
}

impl Default for AgentAuditMeta {
    fn default() -> Self {
        Self {
            transport: "cli".to_string(),
            client: None,
            tool: None,
            peer: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngineClient {
    runtime: RuntimeInfo,
    cli_token: String,
    http: reqwest::Client,
    audit: AgentAuditMeta,
}

impl EngineClient {
    /// Construct an `EngineClient` directly from live in-process host credentials
    /// (used by embedded GUI / Headless Daemon MCP servers without reading `runtime.json`).
    pub fn from_direct(
        runtime: RuntimeInfo,
        cli_token: String,
        timeout: Duration,
    ) -> Result<Self, AppError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()?;
        Ok(Self {
            runtime,
            cli_token,
            http,
            audit: AgentAuditMeta::default(),
        })
    }

    /// Return a lightweight clone tagged with specific transport/client/tool/peer audit metadata.
    pub fn with_audit_meta(&self, audit: AgentAuditMeta) -> Self {
        Self {
            runtime: self.runtime.clone(),
            cli_token: self.cli_token.clone(),
            http: self.http.clone(),
            audit,
        }
    }

    fn apply_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.bearer_auth(&self.cli_token);
        if !self.audit.transport.trim().is_empty() {
            req = req.header("X-Glass-Agent-Transport", self.audit.transport.trim());
        }
        if let Some(ref c) = self.audit.client {
            let trimmed = c.trim();
            if !trimmed.is_empty() {
                req = req.header("X-Glass-Agent-Client", trimmed);
            }
        }
        if let Some(ref tool) = self.audit.tool {
            let trimmed = tool.trim();
            if !trimmed.is_empty() {
                req = req.header("X-Glass-Agent-Tool", trimmed);
            }
        }
        if let Some(ref peer) = self.audit.peer {
            let trimmed = peer.trim();
            if !trimmed.is_empty() {
                req = req.header("X-Glass-Agent-Peer", trimmed);
            }
        }
        req
    }

    /// Discover and attach to a running GlassProxy GUI or Headless Daemon instance via `runtime.json`.
    pub async fn attach(paths: &AppPaths, timeout: Duration) -> Result<Self, AppError> {
        let info = read_runtime(&paths.runtime_path)?.ok_or_else(|| {
            AppError::coded(
                "NOT_RUNNING",
                "GlassProxy is not running for this data directory.",
                Some(
                    "Open GlassProxy.app, run `glassproxy daemon start`, or pass `--offline` for read-only history queries."
                        .into(),
                ),
            )
        })?;

        if !is_runtime_live(&paths.root_dir, &info) {
            remove_runtime_if_owner(&paths.runtime_path, info.host_pid);
            return Err(AppError::coded(
                "NOT_RUNNING",
                format!(
                    "Found stale runtime.json (host PID {} / engine PID {} is not active).",
                    info.host_pid, info.engine_pid
                ),
                Some("Start GlassProxy.app or run `glassproxy daemon start`.".into()),
            ));
        }

        if info.access_mode == AgentAccessMode::Off {
            return Err(AppError::coded(
                "AGENT_ACCESS_DISABLED",
                format!(
                    "{} (PID {}) is running, but CLI/Agent access is disabled.",
                    info.mode.display_name(),
                    info.host_pid
                ),
                Some("Open GlassProxy Settings -> CLI / Agent Access and choose Read-Only or Debug.".into()),
            ));
        }

        let cli_token = info.cli_token.clone().filter(|t| !t.trim().is_empty()).ok_or_else(|| {
            AppError::coded(
                "AGENT_ACCESS_DISABLED",
                "Runtime descriptor does not expose a CLI token.",
                Some("Enable CLI / Agent Access in GlassProxy Settings.".into()),
            )
        })?;

        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()?;

        let client = Self {
            runtime: info,
            cli_token,
            http,
            audit: AgentAuditMeta::default(),
        };

        let health = client.health().await?;
        if health.engine_pid > 0 && health.engine_pid != client.runtime.engine_pid {
            return Err(AppError::coded(
                "NOT_RUNNING",
                "Control plane PID did not match runtime.json (instance may have restarted).",
                Some("Retry the command to attach to the new instance.".into()),
            ));
        }
        Ok(client)
    }

    /// Inspect live `runtime.json` without failing when access is off or engine is stopped.
    pub fn inspect_runtime_file(paths: &AppPaths) -> Result<Option<(RuntimeInfo, bool)>, AppError> {
        let Some(info) = read_runtime(&paths.runtime_path)? else {
            return Ok(None);
        };
        let alive = is_runtime_live(&paths.root_dir, &info);
        Ok(Some((info, alive)))
    }

    pub fn runtime(&self) -> &RuntimeInfo {
        &self.runtime
    }

    fn encode_path_segment(raw: &str, field: &str) -> Result<String, AppError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            return Err(AppError::coded(
                "INVALID_ARGUMENTS",
                format!("Invalid {field} path segment '{raw}'."),
                None,
            ));
        }
        let mut encoded = String::with_capacity(trimmed.len());
        for b in trimmed.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                encoded.push(b as char);
            } else {
                use std::fmt::Write as _;
                let _ = write!(&mut encoded, "%{b:02X}");
            }
        }
        Ok(encoded)
    }

    fn url(&self, path: &str) -> String {
        let base = self.runtime.control_base_url.trim_end_matches('/');
        let suffix = path.trim_start_matches('/');
        format!("{base}/{suffix}")
    }

    async fn parse_json_response(resp: reqwest::Response) -> Result<Value, AppError> {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            let val = serde_json::from_str::<Value>(&text)?;
            return Ok(val);
        }
        Err(Self::map_error_response(status, &text))
    }

    fn map_error_response(status: reqwest::StatusCode, text: &str) -> AppError {
        let parsed = serde_json::from_str::<Value>(text).ok();
        let server_code = parsed
            .as_ref()
            .and_then(|v| v.get("code"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let message = parsed
            .as_ref()
            .and_then(|v| v.get("error"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if text.trim().is_empty() {
                    format!("Engine returned HTTP {status}")
                } else {
                    text.trim().to_string()
                }
            });

        let code = server_code.unwrap_or_else(|| match status.as_u16() {
            401 => "UNAUTHORIZED".to_string(),
            403 => "CLI_FORBIDDEN".to_string(),
            404 => "NOT_FOUND".to_string(),
            400 => "BAD_REQUEST".to_string(),
            _ => format!("HTTP_{}", status.as_u16()),
        });

        let hint = match code.as_str() {
            "MUTATING_REQUIRES_CONFIRMATION" => {
                Some("Pass `--allow-mutating` after confirming side effects.".into())
            }
            "REDACTION_ENFORCED" => {
                Some("Enable 'Allow unredacted CLI access' in GlassProxy Settings to unlock.".into())
            }
            "AGENT_ACCESS_DISABLED" => {
                Some("Enable CLI / Agent Access in GlassProxy Settings.".into())
            }
            "CLI_FORBIDDEN" => Some(
                "Check current access mode (`glassproxy status`) or verify endpoint is allowed for CLI."
                    .into(),
            ),
            _ => None,
        };

        AppError::coded(code, message, hint)
    }

    pub async fn health(&self) -> Result<EngineHealthResponse, AppError> {
        let resp = self
            .apply_auth(self.http.get(self.url("health")))
            .send()
            .await?;
        let val = Self::parse_json_response(resp).await?;
        let parsed: EngineHealthResponse = serde_json::from_value(val)?;
        Ok(parsed)
    }

    pub async fn list_sessions(&self) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.get(self.url("sessions")))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn create_session(&self, name: Option<&str>) -> Result<Value, AppError> {
        let body = match name {
            Some(n) if !n.trim().is_empty() => json!({ "name": n.trim() }),
            _ => json!({}),
        };
        let resp = self
            .apply_auth(self.http.post(self.url("sessions")))
            .json(&body)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn list_flows(&self, query: &FlowListQuery) -> Result<Value, AppError> {
        let mut params: Vec<(String, String)> = Vec::new();
        if let Some(ref v) = query.q {
            params.push(("q".into(), v.clone()));
        }
        if let Some(ref v) = query.host {
            params.push(("host".into(), v.clone()));
        }
        if let Some(ref v) = query.client_ip {
            params.push(("client_ip".into(), v.clone()));
        }
        if let Some(ref v) = query.protocol {
            params.push(("protocol".into(), v.clone()));
        }
        if let Some(ref v) = query.status_group {
            params.push(("status_group".into(), v.clone()));
        }
        if let Some(ref v) = query.method {
            params.push(("method".into(), v.clone()));
        }
        if let Some(ms) = query.since_ms {
            params.push(("since_ms".into(), ms.to_string()));
        }
        if let Some(ref v) = query.session_id {
            params.push(("session_id".into(), v.clone()));
        }
        if let Some(lim) = query.limit {
            params.push(("limit".into(), lim.to_string()));
        }
        if let Some(cur) = query.cursor_seq {
            params.push(("cursor_seq".into(), cur.to_string()));
        }
        if let Some(r) = query.redact {
            params.push(("redact".into(), if r { "true" } else { "false" }.into()));
        }
        let resp = self
            .apply_auth(self.http.get(self.url("flows")))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_flow_detail(
        &self,
        flow_id: &str,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let mut params: Vec<(String, String)> = Vec::new();
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_flow_debug_context(
        &self,
        flow_id: &str,
        max_bytes: usize,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let params = [("max_bytes", max_bytes.to_string())];
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}/debug-context"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_flow_body(
        &self,
        flow_id: &str,
        side: &str,
        view: &str,
        offset: usize,
        max_bytes: usize,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let side_enc = Self::encode_path_segment(side, "side")?;
        let mut params: Vec<(String, String)> = vec![
            ("view".into(), view.into()),
            ("offset".into(), offset.to_string()),
            ("max_bytes".into(), max_bytes.to_string()),
        ];
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}/body/{side_enc}"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_flow_events(
        &self,
        flow_id: &str,
        after_seq: usize,
        limit: usize,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let mut params: Vec<(String, String)> = vec![
            ("after_seq".into(), after_seq.to_string()),
            ("limit".into(), limit.to_string()),
        ];
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}/events"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_flow_attachments(
        &self,
        flow_id: &str,
        side: &str,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let side_enc = Self::encode_path_segment(side, "side")?;
        let mut params: Vec<(String, String)> = Vec::new();
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}/attachments/{side_enc}"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn decode_protobuf(
        &self,
        flow_id: &str,
        side: &str,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let side_enc = Self::encode_path_segment(side, "side")?;
        let mut params: Vec<(String, String)> = Vec::new();
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}/decode/protobuf/{side_enc}"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn export_code(
        &self,
        flow_id: &str,
        lang: &str,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let mut params: Vec<(String, String)> = vec![("lang".into(), lang.into())];
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("flows/{fid}/export/code"))))
            .query(&params)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn export_har(
        &self,
        session_id: &str,
        flow_ids: &[String],
        redaction: &RedactionQuery,
    ) -> Result<String, AppError> {
        let sid = Self::encode_path_segment(session_id, "session_id")?;
        let mut params: Vec<(String, String)> = Vec::new();
        if !flow_ids.is_empty() {
            params.push(("flow_ids".into(), flow_ids.join(",")));
        }
        redaction.append_params(&mut params, "sanitize");
        let resp = self
            .apply_auth(self.http.get(self.url(&format!("sessions/{sid}/export/har"))))
            .query(&params)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            Ok(text)
        } else {
            Err(Self::map_error_response(status, &text))
        }
    }

    pub async fn get_ssl_rules(&self) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.get(self.url("ssl-rules")))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn toggle_ssl_domain(
        &self,
        host: &str,
        enable: bool,
        wildcard: bool,
        ephemeral: bool,
    ) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.post(self.url("ssl-rules/toggle-domain")))
            .json(&json!({
                "host": host,
                "enable": enable,
                "wildcard": wildcard,
                "ephemeral": ephemeral,
            }))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn clear_ephemeral_ssl(&self) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.delete(self.url("ssl-rules/ephemeral")))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_rewrite_rules(&self) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.get(self.url("rewrite-rules")))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn list_ephemeral_mocks(&self) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.get(self.url("rewrite-rules/ephemeral")))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn add_ephemeral_mock(&self, payload: Value) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.post(self.url("rewrite-rules/ephemeral")))
            .json(&payload)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn remove_ephemeral_mock(&self, rule_id: &str) -> Result<Value, AppError> {
        let rid = Self::encode_path_segment(rule_id, "rule_id")?;
        let resp = self
            .apply_auth(self.http.delete(self.url(&format!("rewrite-rules/ephemeral/{rid}"))))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn clear_ephemeral_mocks(&self) -> Result<Value, AppError> {
        let resp = self
            .apply_auth(self.http.delete(self.url("rewrite-rules/ephemeral")))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn replay_flow(
        &self,
        flow_id: &str,
        allow_mutating: bool,
        max_bytes: usize,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let fid = Self::encode_path_segment(flow_id, "flow_id")?;
        let mut params: Vec<(String, String)> = Vec::new();
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.post(self.url(&format!("flows/{fid}/repeat"))))
            .query(&params)
            .json(&json!({
                "allow_mutating": allow_mutating,
                "max_bytes": max_bytes,
            }))
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn compose_request(
        &self,
        payload: Value,
        redaction: &RedactionQuery,
    ) -> Result<Value, AppError> {
        let mut params: Vec<(String, String)> = Vec::new();
        redaction.append_params(&mut params, "redact");
        let resp = self
            .apply_auth(self.http.post(self.url("compose")))
            .query(&params)
            .json(&payload)
            .send()
            .await?;
        Self::parse_json_response(resp).await
    }

    pub async fn connect_ws_tail(&self) -> Result<WsClientStream, AppError> {
        let (mut ws, _) = connect_async(&self.runtime.ws_url)
            .await
            .map_err(|e| AppError::coded("WS_CONNECT_FAILED", format!("WebSocket connect failed: {e}"), None))?;

        let auth_msg = json!({
            "type": "auth",
            "token": self.cli_token,
            "meta": {
                "transport": self.audit.transport,
                "client": self.audit.client,
                "tool": self.audit.tool,
                "peer": self.audit.peer,
            },
        });
        ws.send(Message::Text(auth_msg.to_string().into()))
            .await
            .map_err(|e| AppError::coded("WS_AUTH_FAILED", format!("Failed sending WS auth: {e}"), None))?;

        let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .map_err(|_| AppError::coded("WS_AUTH_TIMEOUT", "Timed out waiting for WS auth_ok", None))?
            .ok_or_else(|| AppError::coded("WS_CLOSED", "WebSocket closed during auth", None))?
            .map_err(|e| AppError::coded("WS_AUTH_FAILED", format!("WebSocket error during auth: {e}"), None))?;

        match first {
            Message::Text(txt) => {
                let parsed: Value = serde_json::from_str(&txt)?;
                if parsed.get("type").and_then(|v| v.as_str()) == Some("auth_ok") {
                    Ok(ws)
                } else {
                    Err(AppError::coded(
                        "WS_AUTH_REJECTED",
                        format!("Unexpected WS handshake response: {txt}"),
                        None,
                    ))
                }
            }
            _ => Err(AppError::coded(
                "WS_AUTH_REJECTED",
                "WebSocket server rejected CLI token during handshake.",
                None,
            )),
        }
    }
}
