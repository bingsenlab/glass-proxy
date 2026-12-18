use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::net::TcpStream;
use url::Url;

use crate::config::{
    normalize_upstream_proxy, AgentAccessMode, AppPaths, EngineLaunchOptions, LanMcpAccessMode,
};
use crate::error::AppError;
use crate::mobile::adb::{self, AdbProxyGuard};
use crate::sidecar::handshake::EngineConnectionInfo;
use crate::sidecar::{AgentAccessUpdateResult, EngineManager};
use glass_core::mcp::McpHttpManager;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsView {
    pub proxy_port: u16,
    pub listen_lan: bool,
    pub stream_large_bodies: String,
    pub blob_threshold_bytes: usize,
    pub max_sessions: u32,
    pub max_storage_mb: u32,
    pub close_to_tray: bool,
    pub wireguard_enabled: bool,
    pub wireguard_port: u16,
    pub adb_auto_reverse: bool,
    pub agent_access_mode: AgentAccessMode,
    pub allow_cli_unredacted: bool,
    pub mcp_lan_enabled: bool,
    pub mcp_lan_port: u16,
    pub mcp_lan_access_mode: LanMcpAccessMode,
    pub mcp_lan_allow_unredacted: bool,
    pub data_dir: String,
}

impl AppSettingsView {
    pub(crate) fn from_opts(opts: &EngineLaunchOptions, paths: &AppPaths) -> Self {
        Self {
            proxy_port: opts.proxy_port,
            listen_lan: opts.listen_lan,
            stream_large_bodies: opts.stream_large_bodies.clone(),
            blob_threshold_bytes: opts.blob_threshold_bytes,
            max_sessions: opts.max_sessions,
            max_storage_mb: opts.max_storage_mb,
            close_to_tray: opts.close_to_tray,
            wireguard_enabled: opts.wireguard_enabled,
            wireguard_port: opts.wireguard_port,
            adb_auto_reverse: opts.adb_auto_reverse,
            agent_access_mode: opts.agent_access_mode,
            allow_cli_unredacted: opts.allow_cli_unredacted,
            mcp_lan_enabled: opts.mcp_lan_enabled,
            mcp_lan_port: opts.mcp_lan_port,
            mcp_lan_access_mode: opts.mcp_lan_access_mode,
            mcp_lan_allow_unredacted: opts.mcp_lan_allow_unredacted,
            data_dir: paths.root_dir.to_string_lossy().to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAgentAccessArgs {
    pub agent_access_mode: Option<AgentAccessMode>,
    pub allow_cli_unredacted: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAgentAccessResponse {
    pub settings: AppSettingsView,
    pub result: AgentAccessUpdateResult,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallCliResult {
    pub installed: bool,
    pub cli_path: String,
    pub target_path: String,
    pub message: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAppSettingsArgs {
    pub proxy_port: Option<u16>,
    pub listen_lan: Option<bool>,
    pub stream_large_bodies: Option<String>,
    pub blob_threshold_bytes: Option<usize>,
    pub max_sessions: Option<u32>,
    pub max_storage_mb: Option<u32>,
    pub close_to_tray: Option<bool>,
    pub wireguard_enabled: Option<bool>,
    pub wireguard_port: Option<u16>,
    pub adb_auto_reverse: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAppSettingsResult {
    pub settings: AppSettingsView,
    pub restarted: bool,
    pub connection: Option<EngineConnectionInfo>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartEngineArgs {
    pub proxy_port: Option<u16>,
    pub listen_lan: Option<bool>,
    pub upstream_proxy: Option<String>,
    pub upstream_auth: Option<String>,
    pub clear_upstream: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamTestResult {
    pub reachable: bool,
    pub normalized_url: String,
    pub latency_ms: Option<u64>,
    pub message: String,
}

#[tauri::command]
pub fn get_app_settings(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
) -> AppSettingsView {
    AppSettingsView::from_opts(&engine.current_options(), &paths)
}

#[tauri::command]
pub async fn update_app_settings(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
    mcp: State<'_, Arc<McpHttpManager>>,
    args: UpdateAppSettingsArgs,
) -> Result<UpdateAppSettingsResult, AppError> {
    instance_lock.ensure_held()?;
    let adb_g = adb_guard.inner().clone();
    let (saved, restarted, connection) = engine
        .apply_settings_update(
            move |prev| {
                let mut next = prev.clone();

                if let Some(p) = args.proxy_port {
                    if p == 0 {
                        return Err(AppError::Config(
                            "Proxy listen port must be between 1 and 65535.".into(),
                        ));
                    }
                    next.proxy_port = p;
                }
                if let Some(lan) = args.listen_lan {
                    next.listen_lan = lan;
                }
                if let Some(stream) = args.stream_large_bodies {
                    let cleaned = stream.trim().to_ascii_lowercase();
                    let valid = !cleaned.is_empty()
                        && cleaned
                            .trim_end_matches(['k', 'm', 'g'])
                            .parse::<u64>()
                            .is_ok_and(|n| n > 0);
                    if !valid {
                        return Err(AppError::Config(
                            "streamLargeBodies must be a positive size like '2m', '5m', or '10m'."
                                .into(),
                        ));
                    }
                    next.stream_large_bodies = cleaned;
                }
                if let Some(blob_thresh) = args.blob_threshold_bytes {
                    if !(16_384..=10_485_760).contains(&blob_thresh) {
                        return Err(AppError::Config(
                            "blobThresholdBytes must be between 16 KiB and 10 MiB.".into(),
                        ));
                    }
                    next.blob_threshold_bytes = blob_thresh;
                }
                if let Some(ms) = args.max_sessions {
                    if !(1..=200).contains(&ms) {
                        return Err(AppError::Config(
                            "maxSessions must be between 1 and 200.".into(),
                        ));
                    }
                    next.max_sessions = ms;
                }
                if let Some(mb) = args.max_storage_mb {
                    if !(50..=51200).contains(&mb) {
                        return Err(AppError::Config(
                            "maxStorageMb must be between 50 and 51200 MiB.".into(),
                        ));
                    }
                    next.max_storage_mb = mb;
                }
                if let Some(tray) = args.close_to_tray {
                    next.close_to_tray = tray;
                }
                if let Some(wg_enabled) = args.wireguard_enabled {
                    next.wireguard_enabled = wg_enabled;
                }
                if let Some(wg_port) = args.wireguard_port {
                    if wg_port == 0 {
                        return Err(AppError::Config(
                            "WireGuard UDP port must be between 1 and 65535.".into(),
                        ));
                    }
                    next.wireguard_port = wg_port;
                }
                if let Some(auto_rev) = args.adb_auto_reverse {
                    next.adb_auto_reverse = auto_rev;
                }

                if let Some(ref existing_up) = next.upstream_proxy {
                    next.upstream_proxy =
                        normalize_upstream_proxy(Some(existing_up), next.proxy_port)?;
                }

                let needs_restart = next.proxy_port != prev.proxy_port
                    || next.listen_lan != prev.listen_lan
                    || next.stream_large_bodies != prev.stream_large_bodies
                    || next.blob_threshold_bytes != prev.blob_threshold_bytes;
                Ok((next, needs_restart))
            },
            move |prev, next| {
                if next.proxy_port != prev.proxy_port {
                    let g = adb_g.clone();
                    std::thread::spawn(move || {
                        adb::restore_managed_devices_for_route_change(&g);
                    });
                } else if prev.listen_lan && !next.listen_lan {
                    let g = adb_g.clone();
                    std::thread::spawn(move || {
                        adb::restore_lan_managed_devices(&g);
                    });
                }
            },
        )
        .await?;

    if restarted {
        let _ = super::agent::reconcile_mcp_lan_listener_locked(&engine, &paths, &mcp, true).await;
    }

    Ok(UpdateAppSettingsResult {
        settings: AppSettingsView::from_opts(&saved, &paths),
        restarted,
        connection,
    })
}

#[tauri::command]
pub async fn update_agent_access(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
    mcp: State<'_, Arc<McpHttpManager>>,
    args: UpdateAgentAccessArgs,
) -> Result<UpdateAgentAccessResponse, AppError> {
    instance_lock.ensure_held()?;
    let result = engine
        .update_agent_access(args.agent_access_mode, args.allow_cli_unredacted, false)
        .await?;
    let _ = super::agent::reconcile_mcp_lan_listener_locked(&engine, &paths, &mcp, true).await;
    Ok(UpdateAgentAccessResponse {
        settings: AppSettingsView::from_opts(&engine.current_options(), &paths),
        result,
    })
}

#[tauri::command]
pub async fn rotate_cli_token(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
) -> Result<UpdateAgentAccessResponse, AppError> {
    instance_lock.ensure_held()?;
    let result = engine.update_agent_access(None, None, true).await?;
    Ok(UpdateAgentAccessResponse {
        settings: AppSettingsView::from_opts(&engine.current_options(), &paths),
        result,
    })
}

#[cfg(unix)]
pub(super) fn cli_install_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = vec!["/opt/homebrew/bin".into(), "/usr/local/bin".into()];
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(std::path::PathBuf::from(home).join(".local/bin"));
    }
    dirs
}

#[tauri::command]
pub fn install_cli_to_path() -> Result<InstallCliResult, AppError> {
    let exe = std::env::current_exe()?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| AppError::Platform("Unable to determine application executable directory.".into()))?;

    #[cfg(windows)]
    let cli_name = "glassproxy.exe";
    #[cfg(not(windows))]
    let cli_name = "glassproxy";

    let cli_binary = exe_dir.join(cli_name);
    if !glass_core::doctor::is_cli_executable(&cli_binary) {
        return Ok(InstallCliResult {
            installed: false,
            cli_path: cli_binary.to_string_lossy().to_string(),
            target_path: String::new(),
            message: format!(
                "Bundled CLI binary missing or not executable at {}. In development mode, run `cargo build -p glass-cli` or install via Homebrew Cask.",
                cli_binary.display()
            ),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let preferred_dirs = cli_install_dirs();
        for dir in &preferred_dirs {
            if !dir.exists() && dir.ends_with(".local/bin") {
                let _ = std::fs::create_dir_all(dir);
            }
            if !dir.exists() {
                continue;
            }
            let target = dir.join("glassproxy");
            if let Ok(existing) = std::fs::read_link(&target) {
                if existing == cli_binary {
                    return Ok(InstallCliResult {
                        installed: true,
                        cli_path: cli_binary.to_string_lossy().to_string(),
                        target_path: target.to_string_lossy().to_string(),
                        message: format!("CLI is already linked at {}.", target.display()),
                    });
                }
                let _ = std::fs::remove_file(&target);
            }
            if !target.exists() && symlink(&cli_binary, &target).is_ok() {
                return Ok(InstallCliResult {
                    installed: true,
                    cli_path: cli_binary.to_string_lossy().to_string(),
                    target_path: target.to_string_lossy().to_string(),
                    message: format!("Linked `glassproxy` to {}.", target.display()),
                });
            }
        }
        Ok(InstallCliResult {
            installed: false,
            cli_path: cli_binary.to_string_lossy().to_string(),
            target_path: "/usr/local/bin/glassproxy".to_string(),
            message: format!(
                "Run `sudo ln -sf \"{}\" /usr/local/bin/glassproxy` in Terminal to add `glassproxy` to PATH.",
                cli_binary.display()
            ),
        })
    }

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LPARAM;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
        };
        use winreg::enums::{RegType, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        use winreg::types::{FromRegValue, ToRegValue};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let env_key = hkcu
            .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
            .map_err(|e| AppError::Platform(format!("Failed to open HKCU\\Environment: {e}")))?;

        let (current_path, target_type) = match env_key.get_raw_value("Path") {
            Ok(raw) => {
                let decoded = String::from_reg_value(&raw).map_err(|e| {
                    AppError::Platform(format!("Failed to decode HKCU\\Environment\\Path: {e}"))
                })?;
                let vtype = if raw.vtype == RegType::REG_EXPAND_SZ || decoded.contains('%') {
                    RegType::REG_EXPAND_SZ
                } else {
                    RegType::REG_SZ
                };
                (decoded, vtype)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                (String::new(), RegType::REG_EXPAND_SZ)
            }
            Err(err) => {
                return Err(AppError::Platform(format!(
                    "Failed to read HKCU\\Environment\\Path: {err}"
                )));
            }
        };

        let dir_str = exe_dir.to_string_lossy().to_string();
        let already = current_path
            .split(';')
            .any(|seg| seg.trim().eq_ignore_ascii_case(dir_str.trim()));
        if !already {
            let next_path = if current_path.trim().is_empty() {
                dir_str.clone()
            } else if current_path.ends_with(';') {
                format!("{current_path}{dir_str}")
            } else {
                format!("{current_path};{dir_str}")
            };
            let mut reg_val = next_path.to_reg_value();
            reg_val.vtype = target_type;
            env_key
                .set_raw_value("Path", &reg_val)
                .map_err(|e| AppError::Platform(format!("Failed to update user Path: {e}")))?;

            let wide_env: Vec<u16> = OsStr::new("Environment")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    wide_env.as_ptr() as LPARAM,
                    SMTO_ABORTIFHUNG,
                    2000,
                    std::ptr::null_mut(),
                );
            }
        }
        Ok(InstallCliResult {
            installed: true,
            cli_path: cli_binary.to_string_lossy().to_string(),
            target_path: dir_str.clone(),
            message: format!(
                "Added {} to your user PATH. Reopen your terminal to use `glassproxy`.",
                dir_str
            ),
        })
    }
}

#[tauri::command]
pub async fn get_engine_connection(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
    mcp: State<'_, Arc<McpHttpManager>>,
) -> Result<EngineConnectionInfo, AppError> {
    instance_lock.ensure_held()?;
    let conn = engine.start_or_get(None).await?;
    let _ = super::agent::reconcile_mcp_lan_listener_locked(&engine, &paths, &mcp, true).await;
    Ok(conn)
}

#[tauri::command]
pub async fn restart_engine(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
    mcp: State<'_, Arc<McpHttpManager>>,
    args: RestartEngineArgs,
) -> Result<EngineConnectionInfo, AppError> {
    // Ensure this GUI still owns the data-directory instance lock (e.g., recovering after a
    // failed Windows update installer launch that temporarily released the lock).
    instance_lock.reacquire(&paths.root_dir)?;
    let adb_g = adb_guard.inner().clone();
    let (_, _, conn) = engine
        .apply_settings_update(
            move |prev| {
                let mut opts = prev.clone();
                let prev_upstream = opts.upstream_proxy.clone();
                if let Some(p) = args.proxy_port {
                    if p == 0 {
                        return Err(AppError::Config(
                            "Proxy listen port must be between 1 and 65535.".into(),
                        ));
                    }
                    opts.proxy_port = p;
                }
                if let Some(lan) = args.listen_lan {
                    opts.listen_lan = lan;
                }
                if args.clear_upstream == Some(true) {
                    opts.upstream_proxy = None;
                    opts.upstream_auth = None;
                } else if let Some(raw_up) = args.upstream_proxy.as_deref() {
                    opts.upstream_proxy = normalize_upstream_proxy(Some(raw_up), opts.proxy_port)?;
                    if opts.upstream_proxy.is_none() {
                        opts.upstream_auth = None;
                    } else if let Some(auth) = args.upstream_auth {
                        let trimmed = auth.trim();
                        opts.upstream_auth = if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed.to_string())
                        };
                    } else if opts.upstream_proxy != prev_upstream {
                        opts.upstream_auth = None;
                    }
                } else if let Some(auth) = args.upstream_auth {
                    let trimmed = auth.trim();
                    opts.upstream_auth = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }

                if let Some(ref existing_up) = opts.upstream_proxy {
                    opts.upstream_proxy =
                        normalize_upstream_proxy(Some(existing_up), opts.proxy_port)?;
                }
                Ok((opts, true))
            },
            move |prev, next| {
                if next.proxy_port != prev.proxy_port {
                    let g = adb_g.clone();
                    std::thread::spawn(move || {
                        adb::restore_managed_devices_for_route_change(&g);
                    });
                } else if prev.listen_lan && !next.listen_lan {
                    let g = adb_g.clone();
                    std::thread::spawn(move || {
                        adb::restore_lan_managed_devices(&g);
                    });
                }
            },
        )
        .await?;

    if let Err(err) =
        super::agent::reconcile_mcp_lan_listener_locked(&engine, &paths, &mcp, true).await
    {
        tracing::warn!(error = %err, "Failed to reconcile LAN MCP listener after engine restart");
    }
    conn.ok_or_else(|| AppError::engine("RESTART_FAILED", "Engine restart returned no connection"))
}

#[tauri::command]
pub async fn test_upstream_proxy(
    engine: State<'_, EngineManager>,
    upstream_url: String,
) -> Result<UpstreamTestResult, AppError> {
    let local_port = engine
        .current_connection()
        .map(|c| c.proxy_port)
        .unwrap_or_else(|| engine.current_options().proxy_port);

    let Some(normalized) = normalize_upstream_proxy(Some(&upstream_url), local_port)? else {
        return Err(AppError::Config("Upstream proxy URL cannot be empty.".into()));
    };

    let parsed = Url::parse(&normalized)
        .map_err(|e| AppError::Config(format!("Invalid upstream URL: {e}")))?;
    let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    let port = parsed.port_or_known_default().unwrap_or(8080);
    let addr = format!("{host}:{port}");

    let start = Instant::now();
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await {
        Ok(Ok(_stream)) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            Ok(UpstreamTestResult {
                reachable: true,
                normalized_url: normalized,
                latency_ms: Some(latency_ms),
                message: format!("Connected to {addr} in {latency_ms} ms."),
            })
        }
        Ok(Err(err)) => Ok(UpstreamTestResult {
            reachable: false,
            normalized_url: normalized,
            latency_ms: None,
            message: format!("Cannot connect to {addr}: {err}"),
        }),
        Err(_) => Ok(UpstreamTestResult {
            reachable: false,
            normalized_url: normalized,
            latency_ms: None,
            message: format!("Timed out after 2s connecting to {addr}."),
        }),
    }
}
