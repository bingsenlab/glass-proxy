use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::net::TcpStream;
use url::Url;

use crate::config::{normalize_upstream_proxy, AppPaths, EngineLaunchOptions};
use crate::error::AppError;
use crate::sidecar::handshake::EngineConnectionInfo;
use crate::sidecar::EngineManager;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsView {
    pub proxy_port: u16,
    pub listen_lan: bool,
    pub stream_large_bodies: String,
    pub blob_threshold_bytes: usize,
    pub max_sessions: u32,
    pub max_storage_mb: u32,
    pub close_to_tray: bool,
    pub data_dir: String,
}

impl AppSettingsView {
    fn from_opts(opts: &EngineLaunchOptions, paths: &AppPaths) -> Self {
        Self {
            proxy_port: opts.proxy_port,
            listen_lan: opts.listen_lan,
            stream_large_bodies: opts.stream_large_bodies.clone(),
            blob_threshold_bytes: opts.blob_threshold_bytes,
            max_sessions: opts.max_sessions,
            max_storage_mb: opts.max_storage_mb,
            close_to_tray: opts.close_to_tray,
            data_dir: paths.root_dir.to_string_lossy().to_string(),
        }
    }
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
    args: UpdateAppSettingsArgs,
) -> Result<UpdateAppSettingsResult, AppError> {
    let prev = engine.current_options();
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
                "streamLargeBodies must be a positive size like '2m', '5m', or '10m'.".into(),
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

    if let Some(ref existing_up) = next.upstream_proxy {
        next.upstream_proxy = normalize_upstream_proxy(Some(existing_up), next.proxy_port)?;
    }

    let needs_restart = next.proxy_port != prev.proxy_port
        || next.listen_lan != prev.listen_lan
        || next.stream_large_bodies != prev.stream_large_bodies
        || next.blob_threshold_bytes != prev.blob_threshold_bytes;

    if needs_restart {
        let conn = engine.restart(next.clone()).await?;
        Ok(UpdateAppSettingsResult {
            settings: AppSettingsView::from_opts(&engine.current_options(), &paths),
            restarted: true,
            connection: Some(conn),
        })
    } else {
        engine.save_options_without_restart(next.clone())?;
        Ok(UpdateAppSettingsResult {
            settings: AppSettingsView::from_opts(&next, &paths),
            restarted: false,
            connection: None,
        })
    }
}

#[tauri::command]
pub async fn get_engine_connection(
    engine: State<'_, EngineManager>,
) -> Result<EngineConnectionInfo, AppError> {
    engine.start_or_get(None).await
}

#[tauri::command]
pub async fn restart_engine(
    engine: State<'_, EngineManager>,
    args: RestartEngineArgs,
) -> Result<EngineConnectionInfo, AppError> {
    let mut opts = engine.current_options();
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
            // Origin changed without supplying new credentials: never leak previous proxy's credentials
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

    // Always validate the final merged (proxy_port, upstream_proxy) BEFORE touching proxy or engine
    // so changing only proxy_port to match an existing upstream_proxy fails cleanly without downtime.
    if let Some(ref existing_up) = opts.upstream_proxy {
        opts.upstream_proxy = normalize_upstream_proxy(Some(existing_up), opts.proxy_port)?;
    }

    engine.restart(opts).await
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
