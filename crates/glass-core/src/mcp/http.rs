use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use tracing::{info, warn};

use crate::config::{AgentAccessMode, LanMcpAccessMode};
use crate::error::AppError;
use crate::runtime::{now_epoch_ms, McpLanRuntimeInfo};
use crate::sidecar::handshake::generate_session_token;
use crate::sidecar::EngineManager;

use super::lan_guard::{
    is_allowed_host_header, is_allowed_lan_peer_ip, local_hostname, AuthRateLimiter,
    MAX_MCP_HTTP_BODY_BYTES,
};
use super::protocol::{
    is_supported_protocol_version, jsonrpc_error, JsonRpcRequest, McpClientInfo,
    JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR,
};
use super::secret::{constant_time_eq, McpLanSecret};
use super::tools::{handle_jsonrpc_request, McpCallContext, McpEngineSource};

const MAX_ACTIVE_SESSIONS: usize = 32;
const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_BATCH_ITEMS: usize = 16;
const MAX_MCP_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const SESSION_IDLE_TTL_MS: u64 = 30 * 60 * 1000; // 30 minutes
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const MCP_SESSION_HEADER: &str = "mcp-session-id";
const MCP_PROTOCOL_HEADER: &str = "mcp-protocol-version";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSessionInfo {
    pub session_id: String,
    pub peer_ip: String,
    pub client_name: Option<String>,
    pub client_version: Option<String>,
    pub protocol_version: String,
    pub connected_at_ms: u64,
    pub last_seen_at_ms: u64,
    pub request_count: u64,
}

impl McpSessionInfo {
    fn client_label(&self) -> Option<String> {
        McpClientInfo {
            name: self.client_name.clone(),
            version: self.client_version.clone(),
        }
        .display_label()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpHttpStatus {
    pub running: bool,
    pub enabled: bool,
    pub bind_host: String,
    pub port: u16,
    pub requested_port: u16,
    pub port_fallback: bool,
    pub access_mode: LanMcpAccessMode,
    pub effective_access_mode: AgentAccessMode,
    pub allow_unredacted: bool,
    pub local_hostname: Option<String>,
    pub active_sessions: Vec<McpSessionInfo>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSecurityEvent {
    pub ts_ms: u64,
    pub kind: String,
    pub peer_ip: String,
    pub status: u16,
    pub detail: String,
}

pub type McpEventCallback = Arc<dyn Fn(McpSecurityEvent) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct LiveHttpPolicy {
    pub token: String,
    pub access_mode: LanMcpAccessMode,
    pub allow_unredacted: bool,
    pub lan_guard_enabled: bool,
    pub own_hostname: Option<String>,
}

#[derive(Clone)]
struct SharedHttpState {
    source: McpEngineSource,
    policy: Arc<RwLock<LiveHttpPolicy>>,
    sessions: Arc<RwLock<HashMap<String, McpSessionInfo>>>,
    rate_limiter: Arc<AuthRateLimiter>,
    event_cb: Arc<Mutex<Option<McpEventCallback>>>,
    secret_file: Option<PathBuf>,
    active: Arc<AtomicBool>,
    is_lan_bind: bool,
}

impl SharedHttpState {
    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Read live policy and, when backed by a shared `mcp_lan_secret.json` file (standalone HTTP mode),
    /// hot-sync token rotations from disk and invalidate sessions immediately if rotated or removed.
    fn load_live_policy(&self) -> Result<LiveHttpPolicy, StatusCode> {
        if !self.is_active() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if let Some(ref secret_path) = self.secret_file {
            let disk_token = std::fs::read_to_string(secret_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<McpLanSecret>(&raw).ok())
                .map(|s| s.token)
                .filter(|t| !t.trim().is_empty());
            match disk_token {
                Some(tok) => {
                    let changed = self
                        .policy
                        .read()
                        .map(|p| p.token != tok)
                        .unwrap_or(true);
                    if changed {
                        if let Ok(mut pol) = self.policy.write() {
                            pol.token = tok;
                        }
                        if let Ok(mut map) = self.sessions.write() {
                            map.clear();
                        }
                    }
                }
                None => {
                    // Fail closed if shared secret file disappeared or became unreadable.
                    if let Ok(mut map) = self.sessions.write() {
                        map.clear();
                    }
                    return Err(StatusCode::UNAUTHORIZED);
                }
            }
        }
        self.policy
            .read()
            .map(|p| p.clone())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    fn emit_event(&self, kind: &str, peer_ip: IpAddr, status: u16, detail: impl Into<String>) {
        let cb = self.event_cb.lock().ok().and_then(|g| g.clone());
        if let Some(f) = cb {
            f(McpSecurityEvent {
                ts_ms: now_epoch_ms(),
                kind: kind.to_string(),
                peer_ip: peer_ip.to_string(),
                status,
                detail: detail.into(),
            });
        }
    }

    fn prune_stale_sessions(&self, map: &mut HashMap<String, McpSessionInfo>, now_ms: u64) {
        map.retain(|_, s| now_ms.saturating_sub(s.last_seen_at_ms) <= SESSION_IDLE_TTL_MS);
    }

    fn create_session(
        &self,
        peer_ip: IpAddr,
        protocol_version: String,
        client_info: McpClientInfo,
    ) -> String {
        let now = now_epoch_ms();
        let sid = generate_session_token()[..32].to_string();
        if let Ok(mut map) = self.sessions.write() {
            self.prune_stale_sessions(&mut map, now);
            if map.len() >= MAX_ACTIVE_SESSIONS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
            map.insert(
                sid.clone(),
                McpSessionInfo {
                    session_id: sid.clone(),
                    peer_ip: peer_ip.to_string(),
                    client_name: client_info.name,
                    client_version: client_info.version,
                    protocol_version,
                    connected_at_ms: now,
                    last_seen_at_ms: now,
                    request_count: 1,
                },
            );
        }
        sid
    }

    fn touch_session(&self, sid: &str) -> Option<McpSessionInfo> {
        let now = now_epoch_ms();
        let mut map = self.sessions.write().ok()?;
        self.prune_stale_sessions(&mut map, now);
        let entry = map.get_mut(sid)?;
        entry.last_seen_at_ms = now;
        entry.request_count = entry.request_count.saturating_add(1);
        Some(entry.clone())
    }

    fn has_active_session(&self, sid: &str) -> Option<McpSessionInfo> {
        let now = now_epoch_ms();
        let map = self.sessions.read().ok()?;
        let entry = map.get(sid)?;
        if now.saturating_sub(entry.last_seen_at_ms) > SESSION_IDLE_TTL_MS {
            return None;
        }
        Some(entry.clone())
    }

    fn remove_session(&self, sid: &str) -> bool {
        let now = now_epoch_ms();
        self.sessions.write().ok().is_some_and(|mut map| {
            self.prune_stale_sessions(&mut map, now);
            map.remove(sid).is_some()
        })
    }
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn json_response(
    status: StatusCode,
    body: &Value,
    session_id: Option<&str>,
) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    if bytes.len() > MAX_MCP_HTTP_RESPONSE_BYTES {
        return empty_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(sid) = session_id {
        if let Ok(val) = HeaderValue::from_str(sid) {
            builder = builder.header(MCP_SESSION_HEADER, val);
        }
    }
    builder.body(Full::new(Bytes::from(bytes))).unwrap()
}

fn extract_bearer_token(req: &Request<Incoming>) -> Option<String> {
    req.headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn verify_bearer(provided: Option<&str>, expected: &str) -> bool {
    !expected.is_empty()
        && provided.is_some_and(|p| constant_time_eq(p.as_bytes(), expected.as_bytes()))
}

fn invalid_protocol_header_response(req: &Request<Incoming>) -> Option<Response<Full<Bytes>>> {
    if let Some(proto_hdr) = req
        .headers()
        .get(MCP_PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_supported_protocol_version(proto_hdr) {
            return Some(json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({
                    "error": format!("Unsupported MCP-Protocol-Version '{proto_hdr}'")
                }),
                None,
            ));
        }
    }
    None
}

async fn handle_http_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    state: SharedHttpState,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let peer_ip = peer_addr.ip();
    let policy = match state.load_live_policy() {
        Ok(p) => p,
        Err(code) => return Ok(empty_response(code)),
    };

    // 1. Private-LAN source IP hard allowlist (blocks public internet even if host has public IP)
    if policy.lan_guard_enabled && !is_allowed_lan_peer_ip(peer_ip) {
        state.emit_event("lan_ip_blocked", peer_ip, 403, "Rejected non-LAN peer IP");
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    // 2. Reject browser Origin header (blocks cross-origin browser CSRF / website probes)
    if req.headers().contains_key(header::ORIGIN) {
        state.emit_event(
            "origin_blocked",
            peer_ip,
            403,
            "Rejected browser Origin header on MCP endpoint",
        );
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    // 3. Validate Host header against DNS rebinding
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| is_allowed_host_header(h, policy.own_hostname.as_deref()));
    if !host_ok {
        state.emit_event("host_blocked", peer_ip, 403, "Rejected disallowed Host header");
        return Ok(empty_response(StatusCode::FORBIDDEN));
    }

    // 4. Only expose `/mcp` (no other routes or fingerprints)
    let path = req.uri().path();
    if path != "/mcp" && path != "/mcp/" {
        return Ok(empty_response(StatusCode::NOT_FOUND));
    }

    // 5. Rate-limit repeated failed auth attempts per peer IP
    if state.rate_limiter.is_limited(peer_ip) {
        state.emit_event("rate_limited", peer_ip, 429, "Too many failed auth attempts");
        return Ok(Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(header::RETRY_AFTER, "30")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    // 6. Mandatory constant-time Bearer token authentication
    let provided_bearer = extract_bearer_token(&req);
    if !verify_bearer(provided_bearer.as_deref(), &policy.token) {
        state.rate_limiter.record_failure(peer_ip);
        state.emit_event("auth_failed", peer_ip, 401, "Missing or invalid Bearer token");
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::WWW_AUTHENTICATE, "Bearer")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    state.rate_limiter.clear_ip(peer_ip);

    // 7. Route MCP Streamable HTTP methods
    match *req.method() {
        Method::GET => {
            // Spec-compliant response when server does not emit unsolicited server-initiated SSE streams.
            Ok(Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header(header::ALLOW, "POST, DELETE")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
        Method::DELETE => {
            if let Some(err_resp) = invalid_protocol_header_response(&req) {
                return Ok(err_resp);
            }
            let Some(sid) = req
                .headers()
                .get(MCP_SESSION_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": "Missing Mcp-Session-Id header" }),
                    None,
                ));
            };
            if state.remove_session(sid) {
                state.emit_event("session_closed", peer_ip, 204, "MCP client closed session");
                Ok(empty_response(StatusCode::NO_CONTENT))
            } else {
                Ok(empty_response(StatusCode::NOT_FOUND))
            }
        }
        Method::POST => {
            if let Some(err_resp) = invalid_protocol_header_response(&req) {
                return Ok(err_resp);
            }
            handle_mcp_post(req, peer_ip, provided_bearer.unwrap_or_default(), state).await
        }
        _ => Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "POST, DELETE")
            .body(Full::new(Bytes::new()))
            .unwrap()),
    }
}

fn build_live_call_context(
    state: &SharedHttpState,
    provided_bearer: &str,
    peer_ip: IpAddr,
    required_sid: Option<&str>,
) -> Result<McpCallContext, StatusCode> {
    let live_policy = state.load_live_policy()?;
    if !verify_bearer(Some(provided_bearer), &live_policy.token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let client_label = if let Some(sid) = required_sid {
        match state.has_active_session(sid) {
            Some(s) => s.client_label(),
            None => return Err(StatusCode::NOT_FOUND),
        }
    } else {
        None
    };

    let transport_name = if state.is_lan_bind {
        "mcp-http-lan"
    } else {
        "mcp-http-local"
    };
    let access_cap = match live_policy.access_mode {
        LanMcpAccessMode::Read => AgentAccessMode::Read,
        LanMcpAccessMode::Debug => AgentAccessMode::Debug,
    };
    Ok(McpCallContext {
        transport: transport_name.to_string(),
        client_label,
        peer: Some(peer_ip.to_string()),
        access_cap,
        allow_unredacted_transport: live_policy.allow_unredacted,
        allow_offline: false,
    })
}

async fn handle_mcp_post(
    req: Request<Incoming>,
    peer_ip: IpAddr,
    provided_bearer: String,
    state: SharedHttpState,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let incoming_sid = req
        .headers()
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Bounded, time-limited body read (1 MiB max, 15s read timeout)
    let body_bytes = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        Limited::new(req.into_body(), MAX_MCP_HTTP_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) => return Ok(empty_response(StatusCode::PAYLOAD_TOO_LARGE)),
        Err(_) => return Ok(empty_response(StatusCode::REQUEST_TIMEOUT)),
    };

    let parsed: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(err) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {err}"),
                    None,
                ),
                None,
            ));
        }
    };

    // Only a single standalone `initialize` request is permitted without `Mcp-Session-Id`.
    let is_standalone_initialize = matches!(
        &parsed,
        Value::Object(obj) if obj.get("method").and_then(|v| v.as_str()) == Some("initialize")
    );

    if let Some(batch) = parsed.as_array() {
        if batch.is_empty() {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Empty JSON-RPC batch",
                    None,
                ),
                None,
            ));
        }
        if batch.len() > MAX_BATCH_ITEMS {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    format!("JSON-RPC batch exceeds maximum of {MAX_BATCH_ITEMS} items"),
                    None,
                ),
                None,
            ));
        }
        if batch
            .iter()
            .any(|v| v.get("method").and_then(|m| m.as_str()) == Some("initialize"))
        {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "'initialize' must be sent as a standalone JSON-RPC request, not in a batch",
                    None,
                ),
                None,
            ));
        }
    }

    // Require valid stateful `Mcp-Session-Id` on all non-initialize calls (400 if missing, 404 if invalid/expired)
    if !is_standalone_initialize {
        let Some(ref sid) = incoming_sid else {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({
                    "error": "Missing Mcp-Session-Id header. Call 'initialize' first."
                }),
                None,
            ));
        };
        if state.touch_session(sid).is_none() {
            return Ok(empty_response(StatusCode::NOT_FOUND));
        }
    }

    let mut newly_minted_sid: Option<String> = None;

    if let Some(batch) = parsed.as_array() {
        let sid_ref = incoming_sid.as_deref();
        let mut responses = Vec::with_capacity(batch.len());
        let mut approx_bytes: usize = 2;
        for item in batch {
            // Re-verify active listener, live token, policy, and session before EACH batch item!
            let ctx = match build_live_call_context(&state, &provided_bearer, peer_ip, sid_ref) {
                Ok(c) => c,
                Err(code) => return Ok(empty_response(code)),
            };
            match serde_json::from_value::<JsonRpcRequest>(item.clone()) {
                Ok(rpc) => {
                    let (resp_opt, _) = handle_jsonrpc_request(&state.source, &ctx, rpc).await;
                    if let Some(r) = resp_opt {
                        let item_bytes = serde_json::to_vec(&r).map(|v| v.len()).unwrap_or(0);
                        approx_bytes = approx_bytes.saturating_add(item_bytes + 1);
                        if approx_bytes > MAX_MCP_HTTP_RESPONSE_BYTES {
                            return Ok(empty_response(StatusCode::PAYLOAD_TOO_LARGE));
                        }
                        responses.push(r);
                    }
                }
                Err(err) => {
                    responses.push(jsonrpc_error(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        format!("Invalid request: {err}"),
                        None,
                    ));
                }
            }
        }
        if responses.is_empty() {
            return Ok(empty_response(StatusCode::ACCEPTED));
        }
        return Ok(json_response(StatusCode::OK, &Value::Array(responses), None));
    }

    let sid_ref = if is_standalone_initialize {
        None
    } else {
        incoming_sid.as_deref()
    };
    let ctx = match build_live_call_context(&state, &provided_bearer, peer_ip, sid_ref) {
        Ok(c) => c,
        Err(code) => return Ok(empty_response(code)),
    };

    match serde_json::from_value::<JsonRpcRequest>(parsed) {
        Ok(rpc) => {
            let (resp_opt, init_opt) = handle_jsonrpc_request(&state.source, &ctx, rpc).await;
            if let Some((proto, cinfo)) = init_opt {
                // Re-verify active & bearer token right before minting a new session.
                if build_live_call_context(&state, &provided_bearer, peer_ip, None).is_err() {
                    return Ok(empty_response(StatusCode::UNAUTHORIZED));
                }
                let label = cinfo
                    .display_label()
                    .unwrap_or_else(|| "MCP client".to_string());
                let sid = state.create_session(peer_ip, proto, cinfo);
                state.emit_event(
                    "session_connected",
                    peer_ip,
                    200,
                    format!("{label} connected via MCP HTTP"),
                );
                newly_minted_sid = Some(sid);
            }
            match resp_opt {
                Some(resp) => Ok(json_response(
                    StatusCode::OK,
                    &resp,
                    newly_minted_sid.as_deref(),
                )),
                None => Ok(empty_response(StatusCode::ACCEPTED)),
            }
        }
        Err(err) => Ok(json_response(
            StatusCode::BAD_REQUEST,
            &jsonrpc_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                format!("Invalid JSON-RPC request: {err}"),
                None,
            ),
            None,
        )),
    }
}

struct RunningListener {
    bind_host: String,
    port: u16,
    requested_port: u16,
    port_fallback: bool,
    active: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Hot-reconfigurable MCP Streamable HTTP Server manager shared by Desktop GUI (`src-tauri`),
/// Headless Daemon (`glass-cli daemon`), and standalone CLI (`glassproxy mcp --transport http`).
pub struct McpHttpManager {
    source: McpEngineSource,
    embedded_engine: Option<Arc<EngineManager>>,
    policy: Arc<RwLock<LiveHttpPolicy>>,
    sessions: Arc<RwLock<HashMap<String, McpSessionInfo>>>,
    rate_limiter: Arc<AuthRateLimiter>,
    event_cb: Arc<Mutex<Option<McpEventCallback>>>,
    secret_file: Option<PathBuf>,
    running: AsyncMutex<Option<RunningListener>>,
    last_error: Mutex<Option<String>>,
}

impl McpHttpManager {
    pub fn new(
        source: McpEngineSource,
        token: String,
        access_mode: LanMcpAccessMode,
        allow_unredacted: bool,
    ) -> Self {
        let embedded_engine = match &source {
            McpEngineSource::Embedded { engine, .. } => Some(engine.clone()),
            McpEngineSource::RuntimeFile { .. } => None,
        };
        Self {
            source,
            embedded_engine,
            policy: Arc::new(RwLock::new(LiveHttpPolicy {
                token,
                access_mode,
                allow_unredacted,
                lan_guard_enabled: true,
                own_hostname: local_hostname(),
            })),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            rate_limiter: Arc::new(AuthRateLimiter::new()),
            event_cb: Arc::new(Mutex::new(None)),
            secret_file: None,
            running: AsyncMutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    /// Watch a shared `mcp_lan_secret.json` file so external token rotations (e.g., from GUI)
    /// take effect immediately on standalone CLI HTTP listeners.
    pub fn with_secret_file(mut self, path: PathBuf) -> Self {
        self.secret_file = Some(path);
        self
    }

    pub fn set_event_callback<F>(&self, cb: F)
    where
        F: Fn(McpSecurityEvent) + Send + Sync + 'static,
    {
        if let Ok(mut slot) = self.event_cb.lock() {
            *slot = Some(Arc::new(cb));
        }
    }

    pub fn update_policy(
        &self,
        token: Option<String>,
        access_mode: Option<LanMcpAccessMode>,
        allow_unredacted: Option<bool>,
    ) {
        let mut token_changed = false;
        if let Ok(mut pol) = self.policy.write() {
            if let Some(tok) = token {
                if pol.token != tok {
                    pol.token = tok;
                    token_changed = true;
                }
            }
            if let Some(m) = access_mode {
                pol.access_mode = m;
            }
            if let Some(a) = allow_unredacted {
                pol.allow_unredacted = a;
            }
        }
        if token_changed {
            if let Ok(mut map) = self.sessions.write() {
                map.clear();
            }
        }
    }

    pub fn clear_sessions(&self) -> usize {
        if let Ok(mut map) = self.sessions.write() {
            let n = map.len();
            map.clear();
            return n;
        }
        0
    }

    pub fn disconnect_session(&self, session_id: &str) -> bool {
        if let Ok(mut map) = self.sessions.write() {
            return map.remove(session_id).is_some();
        }
        false
    }

    pub fn active_sessions(&self) -> Vec<McpSessionInfo> {
        let now = now_epoch_ms();
        let Ok(mut map) = self.sessions.write() else {
            return Vec::new();
        };
        map.retain(|_, s| now.saturating_sub(s.last_seen_at_ms) <= SESSION_IDLE_TTL_MS);
        let mut list: Vec<McpSessionInfo> = map.values().cloned().collect();
        list.sort_by(|a, b| b.last_seen_at_ms.cmp(&a.last_seen_at_ms));
        list
    }

    /// Start or rebind the Streamable HTTP listener without touching the mitmproxy capture engine.
    pub async fn start(
        &self,
        bind_host: &str,
        requested_port: u16,
        allow_ephemeral_fallback: bool,
    ) -> Result<u16, AppError> {
        let mut guard = self.running.lock().await;

        // If already listening on the same host & matching port (including an active fallback port
        // when the user only changed permissions/redaction without changing the configured port),
        // keep running and just sync metadata.
        if let Some(ref cur) = *guard {
            if cur.bind_host == bind_host
                && (cur.requested_port == requested_port
                    || cur.port == requested_port
                    || (requested_port == 0 && cur.port > 0))
            {
                let bound = cur.port;
                drop(guard);
                if let Err(err) = self
                    .sync_runtime_metadata(Some((bind_host.to_string(), bound)))
                    .await
                {
                    self.stop().await;
                    if let Ok(mut le) = self.last_error.lock() {
                        *le = Some(err.to_string());
                    }
                    return Err(err);
                }
                if let Ok(mut le) = self.last_error.lock() {
                    *le = None;
                }
                return Ok(bound);
            }
        }

        // Only stop the existing listener BEFORE binding if we're switching bind_host on the exact same port.
        let need_stop_before_bind = guard
            .as_ref()
            .is_some_and(|cur| cur.port == requested_port && cur.bind_host != bind_host);
        if need_stop_before_bind {
            if let Some(prev) = guard.take() {
                prev.active.store(false, Ordering::Release);
                let _ = prev.shutdown_tx.send(true);
                let _ = prev.task.await;
            }
        }

        let bind_addr = format!("{bind_host}:{requested_port}");
        let (listener, port_fallback) = match TcpListener::bind(&bind_addr).await {
            Ok(l) => (l, false),
            Err(err) if allow_ephemeral_fallback && requested_port > 0 => {
                warn!(
                    requested_port,
                    error = %err,
                    "Requested LAN MCP port unavailable; falling back to an ephemeral port"
                );
                let fallback_addr = format!("{bind_host}:0");
                let l = TcpListener::bind(&fallback_addr).await.map_err(|e| {
                    let msg = format!("Failed to bind MCP HTTP listener on {bind_host}: {e}");
                    if let Ok(mut le) = self.last_error.lock() {
                        *le = Some(msg.clone());
                    }
                    AppError::coded("MCP_BIND_FAILED", msg, None)
                })?;
                (l, true)
            }
            Err(err) => {
                let msg = format!("Port {requested_port} is unavailable on {bind_host}: {err}");
                if let Ok(mut le) = self.last_error.lock() {
                    *le = Some(msg.clone());
                }
                return Err(AppError::coded(
                    "MCP_PORT_IN_USE",
                    msg,
                    Some("Choose another port in Agent Hub -> LAN MCP settings.".into()),
                ));
            }
        };

        // Bind succeeded! Now safely tear down any previous listener & its active keep-alive connections.
        if let Some(prev) = guard.take() {
            prev.active.store(false, Ordering::Release);
            let _ = prev.shutdown_tx.send(true);
            let _ = prev.task.await;
        }

        let bound_port = listener.local_addr()?.port();
        if let Ok(mut le) = self.last_error.lock() {
            *le = None;
        }

        let is_lan_bind = !matches!(bind_host, "127.0.0.1" | "::1" | "localhost");
        let active_flag = Arc::new(AtomicBool::new(true));
        let shared = SharedHttpState {
            source: self.source.clone(),
            policy: self.policy.clone(),
            sessions: self.sessions.clone(),
            rate_limiter: self.rate_limiter.clone(),
            event_cb: self.event_cb.clone(),
            secret_file: self.secret_file.clone(),
            active: active_flag.clone(),
            is_lan_bind,
        };

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        let task = tokio::spawn(async move {
            let mut conn_tasks: JoinSet<()> = JoinSet::new();
            loop {
                // Reap finished connection tasks opportunistically
                while conn_tasks.try_join_next().is_some() {}

                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let (stream, peer_addr) = match accept_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                tracing::debug!(error = %err, "MCP HTTP accept error; backing off");
                                tokio::time::sleep(ACCEPT_ERR_BACKOFF).await;
                                continue;
                            }
                        };

                        // Reject non-LAN peer IPs immediately BEFORE spawning HTTP parser tasks.
                        let lan_guard = shared
                            .policy
                            .read()
                            .map(|p| p.lan_guard_enabled)
                            .unwrap_or(true);
                        if lan_guard && !is_allowed_lan_peer_ip(peer_addr.ip()) {
                            shared.emit_event(
                                "lan_ip_blocked",
                                peer_addr.ip(),
                                403,
                                "Rejected non-LAN peer IP at TCP accept",
                            );
                            drop(stream);
                            continue;
                        }

                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            tracing::warn!(peer = %peer_addr, "MCP HTTP connection limit reached; dropping connection");
                            drop(stream);
                            continue;
                        };

                        let st = shared.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        conn_tasks.spawn(async move {
                            let _permit = permit;
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_http_request(req, peer_addr, st.clone())
                            });
                            let conn = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(HEADER_READ_TIMEOUT)
                                .serve_connection(io, svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                res = &mut conn => {
                                    if let Err(err) = res {
                                        tracing::debug!(peer = %peer_addr, error = %err, "MCP HTTP connection ended");
                                    }
                                }
                                _ = conn_shutdown.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_millis(200), &mut conn).await;
                                }
                            }
                        });
                    }
                }
            }
            // Terminate every remaining keep-alive connection immediately upon listener shutdown/rebind.
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });

        info!(bind_host, port = bound_port, "Started GlassProxy MCP Streamable HTTP server");

        *guard = Some(RunningListener {
            bind_host: bind_host.to_string(),
            port: bound_port,
            requested_port,
            port_fallback,
            active: active_flag,
            shutdown_tx,
            task,
        });
        drop(guard);

        if let Err(err) = self
            .sync_runtime_metadata(Some((bind_host.to_string(), bound_port)))
            .await
        {
            self.stop().await;
            if let Ok(mut le) = self.last_error.lock() {
                *le = Some(err.to_string());
            }
            return Err(err);
        }
        Ok(bound_port)
    }

    pub async fn stop(&self) {
        let prev = {
            let mut guard = self.running.lock().await;
            guard.take()
        };
        if let Some(r) = prev {
            r.active.store(false, Ordering::Release);
            let _ = r.shutdown_tx.send(true);
            let _ = r.task.await;
            info!(port = r.port, "Stopped GlassProxy MCP Streamable HTTP server");
        }
        self.clear_sessions();
        let _ = self.sync_runtime_metadata(None).await;
    }

    /// Best-effort synchronous stop signal for app exit hooks.
    pub fn stop_nonblocking(&self) {
        if let Ok(mut guard) = self.running.try_lock() {
            if let Some(r) = guard.take() {
                r.active.store(false, Ordering::Release);
                let _ = r.shutdown_tx.send(true);
                r.task.abort();
            }
        }
        self.clear_sessions();
        if let Some(ref engine) = self.embedded_engine {
            engine.set_mcp_lan_runtime(None);
        }
    }

    async fn sync_runtime_metadata(&self, active: Option<(String, u16)>) -> Result<(), AppError> {
        let Some(ref engine) = self.embedded_engine else {
            return Ok(());
        };
        if let Some((bind_host, port)) = active {
            let pol = self.policy.read().ok().map(|p| p.clone());
            let global = engine.current_options().agent_access_mode;
            let (access_mode, allow_unredacted) = match pol {
                Some(p) => (
                    p.access_mode.clamp_with_global(global).as_str().to_string(),
                    p.allow_unredacted && engine.current_options().allow_cli_unredacted,
                ),
                None => ("read".to_string(), false),
            };
            engine.notify_active_mcp_port(port).await?;
            engine.set_mcp_lan_runtime(Some(McpLanRuntimeInfo {
                enabled: true,
                bind_host,
                port,
                access_mode,
                allow_unredacted,
            }));
        } else {
            engine.set_mcp_lan_runtime(None);
            let _ = engine.notify_active_mcp_port(0).await;
        }
        Ok(())
    }

    pub async fn sync_after_engine_change(&self) {
        let active = {
            let guard = self.running.lock().await;
            guard.as_ref().map(|r| (r.bind_host.clone(), r.port))
        };
        if let Err(err) = self.sync_runtime_metadata(active).await {
            self.stop().await;
            if let Ok(mut le) = self.last_error.lock() {
                *le = Some(err.to_string());
            }
        }
    }

    pub async fn status(
        &self,
        global_access_mode: AgentAccessMode,
        enabled_pref: bool,
        pref_port: u16,
    ) -> McpHttpStatus {
        let pol = self.policy.read().ok().map(|p| p.clone());
        let (access_mode, allow_unredacted, own_hostname) = match pol {
            Some(p) => (p.access_mode, p.allow_unredacted, p.own_hostname),
            None => (LanMcpAccessMode::Debug, false, local_hostname()),
        };
        let effective_access_mode = access_mode.clamp_with_global(global_access_mode);
        let guard = self.running.lock().await;
        let (running, bind_host, port, requested_port, port_fallback) = match &*guard {
            Some(r) => (
                true,
                r.bind_host.clone(),
                r.port,
                r.requested_port,
                r.port_fallback,
            ),
            None => (false, "0.0.0.0".to_string(), pref_port, pref_port, false),
        };
        drop(guard);

        let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
        McpHttpStatus {
            running,
            enabled: enabled_pref,
            bind_host,
            port,
            requested_port,
            port_fallback,
            access_mode,
            effective_access_mode,
            allow_unredacted,
            local_hostname: own_hostname,
            active_sessions: self.active_sessions(),
            last_error,
        }
    }
}
