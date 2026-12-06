use rand::Rng;
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    hex::encode(bytes)
}

#[derive(Debug, Clone, Serialize)]
pub struct SidecarHandshakeConfig {
    pub protocol_version: u32,
    pub parent_pid: u32,
    pub session_token: String,
    pub host_token: String,
    pub cli_token: String,
    pub agent_access_mode: String,
    pub allow_cli_unredacted: bool,
    pub data_dir: String,
    pub certs_dir: String,
    pub proxy_guard_state_path: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_auth: Option<String>,
    pub stream_large_bodies: String,
    pub blob_threshold_bytes: usize,
    pub max_sessions: u32,
    pub max_storage_mb: u32,
    pub wireguard_enabled: bool,
    pub wireguard_port: u16,
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SidecarStdoutEvent {
    Ready {
        protocol_version: u32,
        control_host: String,
        control_port: u16,
        proxy_host: String,
        proxy_port: u16,
        session_id: String,
        engine_pid: u32,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EngineHealthResponse {
    pub status: String,
    pub protocol_version: u32,
    pub mitmproxy_version: String,
    #[serde(default)]
    pub engine_pid: u32,
    pub session_id: String,
    pub recording: bool,
    pub proxy_host: String,
    pub proxy_port: u16,
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    #[serde(default)]
    pub local_capture: bool,
    #[serde(default)]
    pub local_capture_filter: String,
    #[serde(default)]
    pub wireguard_enabled: bool,
    #[serde(default = "default_health_wg_port")]
    pub wireguard_port: u16,
    #[serde(default)]
    pub wireguard_restore_state: String,
    #[serde(default)]
    pub cert_portal_port: u16,
    pub flow_count: u64,
    #[serde(default = "default_ssl_mode")]
    pub ssl_mode: String,
    #[serde(default)]
    pub ephemeral_ssl_count: u64,
    #[serde(default)]
    pub ephemeral_rewrite_count: u64,
    #[serde(default = "default_agent_access_mode")]
    pub agent_access_mode: String,
    #[serde(default = "default_true")]
    pub allow_cli_unredacted: bool,
}

fn default_health_wg_port() -> u16 {
    51820
}

fn default_ssl_mode() -> String {
    "allowlist".to_string()
}

fn default_agent_access_mode() -> String {
    "debug".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineConnectionInfo {
    pub generation: u64,
    pub status: String,
    pub control_base_url: String,
    pub ws_url: String,
    pub session_token: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub listen_lan: bool,
    pub upstream_proxy: Option<String>,
    pub has_upstream_auth: bool,
    pub session_id: String,
    pub mitmproxy_version: String,
    pub engine_pid: u32,
}

pub fn parse_stdout_event(line: &str) -> Result<SidecarStdoutEvent, serde_json::Error> {
    serde_json::from_str(line.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_64_char_unique_hex_tokens() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert_ne!(t1, t2);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn parses_ready_and_error_events() {
        let ready_raw = r#"{"event":"ready","protocol_version":1,"control_host":"127.0.0.1","control_port":51234,"proxy_host":"127.0.0.1","proxy_port":8888,"session_id":"abc","engine_pid":999}"#;
        match parse_stdout_event(ready_raw).expect("valid ready event") {
            SidecarStdoutEvent::Ready {
                control_port,
                proxy_port,
                engine_pid,
                ..
            } => {
                assert_eq!(control_port, 51234);
                assert_eq!(proxy_port, 8888);
                assert_eq!(engine_pid, 999);
            }
            _ => panic!("expected Ready variant"),
        }

        let err_raw = r#"{"event":"error","code":"PROXY_PORT_IN_USE","message":"Address already in use"}"#;
        match parse_stdout_event(err_raw).expect("valid error event") {
            SidecarStdoutEvent::Error { code, message } => {
                assert_eq!(code, "PROXY_PORT_IN_USE");
                assert!(message.contains("already in use"));
            }
            _ => panic!("expected Error variant"),
        }
    }
}
