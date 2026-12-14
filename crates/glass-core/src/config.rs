use std::fs::{self, OpenOptions};
use std::io::Write;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rand::Rng;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::AppError;

pub const APP_IDENTIFIER: &str = "com.bingsenlab.glassproxy";

/// Resolve the default platform application data root matching Tauri's `app_data_dir()`
/// (`com.bingsenlab.glassproxy`), with optional `GLASSPROXY_DATA_DIR` override.
pub fn default_app_root() -> PathBuf {
    if let Ok(override_dir) = std::env::var("GLASSPROXY_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join("Library")
                    .join("Application Support")
                    .join(APP_IDENTIFIER);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let trimmed = appdata.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(APP_IDENTIFIER);
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let trimmed = profile.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join("AppData")
                    .join("Roaming")
                    .join(APP_IDENTIFIER);
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(APP_IDENTIFIER);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join(".local")
                    .join("share")
                    .join(APP_IDENTIFIER);
            }
        }
    }

    std::env::temp_dir().join("glass-proxy")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AgentAccessMode {
    Off,
    Read,
    #[default]
    Debug,
}

impl AgentAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Read => "read",
            Self::Debug => "debug",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LanMcpAccessMode {
    Read,
    #[default]
    Debug,
}

impl LanMcpAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Debug => "debug",
        }
    }

    /// Compute the effective LAN MCP access mode clamped by the global `AgentAccessMode`.
    /// If global access is `Off`, LAN MCP is always `Off`. If global is `Read`, LAN MCP cannot escalate to `Debug`.
    pub fn clamp_with_global(self, global: AgentAccessMode) -> AgentAccessMode {
        match (global, self) {
            (AgentAccessMode::Off, _) => AgentAccessMode::Off,
            (AgentAccessMode::Read, _) | (_, Self::Read) => AgentAccessMode::Read,
            (AgentAccessMode::Debug, Self::Debug) => AgentAccessMode::Debug,
        }
    }
}

/// Resolved filesystem paths for a GlassProxy data root.
///
/// Wrapped behind `Arc<AppPathsInner>` inside [`AppPaths`] so cloning is O(1)
/// and `std::mem::size_of::<AppPaths>()` stays pointer-sized (8 bytes on 64-bit
/// macOS/Linux/Windows) regardless of how many derived paths are added over time.
#[derive(Debug)]
pub struct AppPathsInner {
    pub root_dir: PathBuf,
    pub data_dir: PathBuf,
    pub certs_dir: PathBuf,
    pub proxy_guard_state_path: PathBuf,
    pub adb_guard_state_path: PathBuf,
    pub settings_path: PathBuf,
    pub runtime_path: PathBuf,
    pub mcp_lan_secret_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct AppPaths(Arc<AppPathsInner>);

impl Deref for AppPaths {
    type Target = AppPathsInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AppPaths {
    /// Construct standard `AppPaths` without creating directories on disk (for read-only CLI commands).
    pub fn from_root_readonly(root_dir: PathBuf) -> Self {
        let data_dir = root_dir.join("data");
        let certs_dir = root_dir.join("certs");
        let proxy_guard_state_path = root_dir.join("proxy_guard_state.json");
        let adb_guard_state_path = root_dir.join("adb_guard_state.json");
        let settings_path = root_dir.join("settings.json");
        let runtime_path = root_dir.join("runtime.json");
        let mcp_lan_secret_path = root_dir.join("mcp_lan_secret.json");
        Self(Arc::new(AppPathsInner {
            root_dir,
            data_dir,
            certs_dir,
            proxy_guard_state_path,
            adb_guard_state_path,
            settings_path,
            runtime_path,
            mcp_lan_secret_path,
        }))
    }

    pub fn ensure_dirs(&self) -> Result<(), AppError> {
        fs::create_dir_all(&self.data_dir)?;
        fs::create_dir_all(&self.certs_dir)?;
        Ok(())
    }

    pub fn from_root(root_dir: PathBuf) -> Result<Self, AppError> {
        let paths = Self::from_root_readonly(root_dir);
        paths.ensure_dirs()?;
        Ok(paths)
    }

    pub fn ca_cert_pem_path(&self) -> PathBuf {
        self.certs_dir.join("mitmproxy-ca-cert.pem")
    }

    pub fn ca_cert_cer_path(&self) -> PathBuf {
        self.certs_dir.join("mitmproxy-ca-cert.cer")
    }
}

fn default_max_sessions() -> u32 {
    20
}

fn default_max_storage_mb() -> u32 {
    1024
}

fn default_wireguard_port() -> u16 {
    51820
}

fn default_allow_cli_unredacted() -> bool {
    true
}

pub const DEFAULT_MCP_LAN_PORT: u16 = 8889;

fn default_mcp_lan_port() -> u16 {
    DEFAULT_MCP_LAN_PORT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EngineLaunchOptions {
    pub proxy_port: u16,
    pub listen_lan: bool,
    pub stream_large_bodies: String,
    pub blob_threshold_bytes: usize,
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    #[serde(default)]
    pub upstream_auth: Option<String>,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: u32,
    #[serde(default = "default_max_storage_mb")]
    pub max_storage_mb: u32,
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(default)]
    pub wireguard_enabled: bool,
    #[serde(default = "default_wireguard_port")]
    pub wireguard_port: u16,
    #[serde(default)]
    pub adb_auto_reverse: bool,
    #[serde(default)]
    pub agent_access_mode: AgentAccessMode,
    #[serde(default = "default_allow_cli_unredacted")]
    pub allow_cli_unredacted: bool,
    #[serde(default)]
    pub mcp_lan_enabled: bool,
    #[serde(default = "default_mcp_lan_port")]
    pub mcp_lan_port: u16,
    #[serde(default)]
    pub mcp_lan_access_mode: LanMcpAccessMode,
    #[serde(default)]
    pub mcp_lan_allow_unredacted: bool,
}

impl Default for EngineLaunchOptions {
    fn default() -> Self {
        Self {
            proxy_port: 8888,
            listen_lan: false,
            stream_large_bodies: "5m".to_string(),
            blob_threshold_bytes: 262_144,
            upstream_proxy: None,
            upstream_auth: None,
            max_sessions: default_max_sessions(),
            max_storage_mb: default_max_storage_mb(),
            close_to_tray: false,
            wireguard_enabled: false,
            wireguard_port: default_wireguard_port(),
            adb_auto_reverse: false,
            agent_access_mode: AgentAccessMode::Debug,
            allow_cli_unredacted: default_allow_cli_unredacted(),
            mcp_lan_enabled: false,
            mcp_lan_port: default_mcp_lan_port(),
            mcp_lan_access_mode: LanMcpAccessMode::Debug,
            mcp_lan_allow_unredacted: false,
        }
    }
}

impl EngineLaunchOptions {
    pub fn proxy_host(&self) -> &'static str {
        if self.listen_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        }
    }

    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str::<Self>(&raw).unwrap_or_default()
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), AppError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let suffix: u64 = rand::rng().random();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("settings.json");
        let tmp = path.with_file_name(format!(
            ".{file_name}.{}.{suffix:016x}.tmp",
            std::process::id()
        ));
        let body = serde_json::to_string_pretty(self)?;

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let write_res = (|| -> Result<(), AppError> {
            let mut file = opts.open(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(body.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
        Ok(())
    }
}

/// Normalize & validate an upstream HTTP(S) proxy URL and prevent loopback self-chaining.
pub fn normalize_upstream_proxy(
    raw: Option<&str>,
    local_proxy_port: u16,
) -> Result<Option<String>, AppError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };

    let parsed = Url::parse(&candidate).map_err(|e| {
        AppError::Config(format!(
            "Invalid upstream proxy URL '{trimmed}': {e}. Expected http://host:port"
        ))
    })?;

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(AppError::Config(format!(
            "Unsupported upstream scheme '{scheme}'. mitmproxy upstream mode supports http:// or https:// (use your proxy tool's HTTP port, e.g. Surge 6152 or Clash 7890)."
        )));
    }

    let host = parsed.host_str().ok_or_else(|| {
        AppError::Config("Upstream proxy URL must include a valid host (e.g. 127.0.0.1).".into())
    })?;
    let port = parsed.port_or_known_default().ok_or_else(|| {
        AppError::Config(
            "Upstream proxy URL must include an explicit port (e.g. http://127.0.0.1:6152).".into(),
        )
    })?;
    if port == 0 {
        return Err(AppError::Config(
            "Upstream proxy port must be between 1 and 65535.".into(),
        ));
    }
    // Require explicit `:port` in the raw authority (stripping path, query, and fragment)
    // so bare hosts or query tricks like `http://proxy.example?x=:443` fail cleanly.
    let authority = candidate
        .split_once("://")
        .map(|(_, rest)| rest.split(&['/', '?', '#'][..]).next().unwrap_or(""))
        .unwrap_or("");
    let authority_host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    let has_explicit_port = if let Some((_, after_bracket)) = authority_host_port.split_once("]:") {
        !after_bracket.is_empty() && after_bracket.chars().all(|c| c.is_ascii_digit())
    } else {
        authority_host_port
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    };
    if !has_explicit_port {
        return Err(AppError::Config(
            "Upstream proxy URL must include an explicit port (e.g. http://127.0.0.1:6152).".into(),
        ));
    }

    let host_low = host.to_ascii_lowercase();
    if local_proxy_port > 0
        && matches!(host_low.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
        && port == local_proxy_port
    {
        return Err(AppError::Config(format!(
            "Upstream proxy cannot point to GlassProxy's own port ({local_proxy_port})."
        )));
    }

    Ok(Some(format!("{scheme}://{host}:{port}")))
}

/// Locate the development workspace `engine/` directory when running under `tauri dev` / `cargo test`.
pub fn resolve_dev_engine_dir() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("GLASS_ENGINE_DIR") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for ancestor in manifest_dir.ancestors().take(4) {
        let candidate = ancestor.join("engine");
        if candidate.join("pyproject.toml").exists() {
            return Some(candidate);
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        for base in cwd.ancestors().take(4) {
            let candidate = base.join("engine");
            if candidate.join("pyproject.toml").exists() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_upstream_urls() {
        assert_eq!(
            normalize_upstream_proxy(Some("127.0.0.1:6152/"), 8888).unwrap(),
            Some("http://127.0.0.1:6152".to_string())
        );
        assert_eq!(
            normalize_upstream_proxy(Some("https://proxy.corp:8443"), 8888).unwrap(),
            Some("https://proxy.corp:8443".to_string())
        );
        assert_eq!(
            normalize_upstream_proxy(Some("http://proxy.corp:80"), 8888).unwrap(),
            Some("http://proxy.corp:80".to_string())
        );
        assert_eq!(
            normalize_upstream_proxy(Some("https://proxy.corp:443"), 8888).unwrap(),
            Some("https://proxy.corp:443".to_string())
        );
        assert!(normalize_upstream_proxy(Some("http://proxy.corp"), 8888).is_err());
        assert!(normalize_upstream_proxy(Some("http://proxy.corp:0"), 8888).is_err());
        assert!(normalize_upstream_proxy(Some("http://proxy.corp?x=:443"), 8888).is_err());
        assert!(normalize_upstream_proxy(Some("http://proxy.corp#x=:443"), 8888).is_err());
        assert_eq!(normalize_upstream_proxy(Some("   "), 8888).unwrap(), None);
        assert!(normalize_upstream_proxy(Some("socks5://127.0.0.1:6153"), 8888).is_err());
        assert!(normalize_upstream_proxy(Some("http://127.0.0.1:8888"), 8888).is_err());
    }

    #[test]
    fn resolves_workspace_dev_engine_dir() {
        let dir = resolve_dev_engine_dir().expect("dev engine dir should be resolved from workspace");
        assert!(dir.join("pyproject.toml").exists());
    }

    #[test]
    fn legacy_settings_json_defaults_agent_access_to_debug_and_unredacted_allowed() {
        let legacy = r#"{"proxyPort":8888,"listenLan":false,"streamLargeBodies":"5m","blobThresholdBytes":262144}"#;
        let parsed: EngineLaunchOptions = serde_json::from_str(legacy).expect("valid legacy json");
        assert_eq!(parsed.agent_access_mode, AgentAccessMode::Debug);
        assert!(parsed.allow_cli_unredacted);
        assert!(!parsed.mcp_lan_enabled);
        assert_eq!(parsed.mcp_lan_port, DEFAULT_MCP_LAN_PORT);
        assert_eq!(parsed.mcp_lan_access_mode, LanMcpAccessMode::Debug);
        assert!(!parsed.mcp_lan_allow_unredacted);
        assert_eq!(
            LanMcpAccessMode::Debug.clamp_with_global(AgentAccessMode::Read),
            AgentAccessMode::Read
        );
        assert_eq!(
            LanMcpAccessMode::Debug.clamp_with_global(AgentAccessMode::Off),
            AgentAccessMode::Off
        );
    }

    #[test]
    fn app_paths_is_pointer_sized() {
        assert_eq!(std::mem::size_of::<AppPaths>(), std::mem::size_of::<usize>());
    }
}
