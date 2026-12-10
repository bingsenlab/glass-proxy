use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use url::Url;

use crate::error::AppError;
use crate::proxy_guard::ProxyGuard;
use crate::sidecar::EngineManager;

pub const RELEASES_BASE_URL: &str = "https://github.com/bingsenlab/glass-proxy/releases";
pub const RELEASES_LATEST_URL: &str = "https://github.com/bingsenlab/glass-proxy/releases/latest";
const UPDATE_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(80);
const PROGRESS_EVENT_NAME: &str = "updater-progress";

#[derive(Default)]
pub struct UpdaterState {
    pending: Mutex<Option<Update>>,
    installing: AtomicBool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppVersionInfo {
    pub version: String,
    pub platform: &'static str,
    pub arch: &'static str,
    pub updater_configured: bool,
    pub releases_url: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub available: bool,
    pub configured: bool,
    pub version: Option<String>,
    pub date: Option<String>,
    pub body: Option<String>,
    pub release_url: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdaterProgressEvent {
    pub phase: &'static str,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdaterProxyPolicy {
    Upstream(Url),
    DirectNoProxy,
    SystemDefault,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Resolve a deadlock-free network proxy strategy for update checks and downloads:
/// 1. If the user configured an upstream proxy (e.g. Surge / Clash / corporate proxy) that does not
///    point back to GlassProxy's own port, route updater requests through it.
/// 2. Otherwise, if GlassProxy currently owns the OS System Proxy, explicitly disable proxies
///    (`no_proxy`) so update traffic never loops through our own local proxy (where throttling,
///    offline chaos, untrusted CA, or engine shutdown would break updates).
/// 3. Otherwise, use the OS/environment default proxy configuration.
pub(crate) fn resolve_updater_proxy_policy(
    upstream_proxy: Option<&str>,
    upstream_auth: Option<&str>,
    local_proxy_port: u16,
    self_system_proxy_active: bool,
) -> UpdaterProxyPolicy {
    if let Some(raw) = upstream_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(mut parsed) = Url::parse(raw) {
            let valid_scheme = matches!(parsed.scheme(), "http" | "https");
            let points_to_self = local_proxy_port > 0
                && parsed.host_str().is_some_and(is_loopback_host)
                && parsed.port_or_known_default() == Some(local_proxy_port);

            if valid_scheme && parsed.host_str().is_some() && !points_to_self {
                if let Some(auth) = upstream_auth.map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some((user, pass)) = auth.split_once(':') {
                        let _ = parsed.set_username(user);
                        let _ = parsed.set_password(Some(pass));
                    } else {
                        let _ = parsed.set_username(auth);
                    }
                }
                return UpdaterProxyPolicy::Upstream(parsed);
            }
        }
    }

    if self_system_proxy_active {
        UpdaterProxyPolicy::DirectNoProxy
    } else {
        UpdaterProxyPolicy::SystemDefault
    }
}

/// Restrict external release page openings strictly to official GlassProxy GitHub Releases URLs.
pub(crate) fn validate_release_url(raw: Option<&str>) -> Result<String, AppError> {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(RELEASES_LATEST_URL.to_string());
    };

    let parsed = Url::parse(candidate)
        .map_err(|e| AppError::Config(format!("Invalid release URL: {e}")))?;

    let valid_host = parsed.scheme() == "https"
        && parsed.host_str() == Some("github.com")
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none();

    let path = parsed.path();
    let has_traversal = path.split('/').any(|seg| seg == "..");
    let valid_path = !has_traversal
        && (path == "/bingsenlab/glass-proxy/releases"
            || path.starts_with("/bingsenlab/glass-proxy/releases/"));

    if !valid_host || !valid_path {
        return Err(AppError::Config(
            "Only official GlassProxy GitHub Releases URLs are allowed.".into(),
        ));
    }

    Ok(parsed.to_string())
}

fn configured_pubkey(app: &AppHandle) -> Option<String> {
    #[cfg(debug_assertions)]
    if let Ok(override_key) = std::env::var("GLASSPROXY_UPDATER_PUBKEY") {
        let trimmed = override_key.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    app.config()
        .plugins
        .0
        .get("updater")
        .and_then(|v| v.get("pubkey"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(debug_assertions)]
fn debug_override_endpoint() -> Option<Url> {
    std::env::var("GLASSPROXY_UPDATER_ENDPOINT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|s| Url::parse(&s).ok())
}

fn current_platform_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "linux"
    }
}

fn release_tag_url(version: &str) -> String {
    let clean = version.trim().trim_start_matches('v');
    format!("{RELEASES_BASE_URL}/tag/v{clean}")
}

fn emit_progress(
    app: &AppHandle,
    phase: &'static str,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
) {
    let _ = app.emit(
        PROGRESS_EVENT_NAME,
        UpdaterProgressEvent {
            phase,
            downloaded_bytes,
            total_bytes,
        },
    );
}

struct InstallingGuard<'a>(&'a AtomicBool);

impl Drop for InstallingGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
pub fn get_app_version(app: AppHandle) -> AppVersionInfo {
    AppVersionInfo {
        version: app.package_info().version.to_string(),
        platform: current_platform_name(),
        arch: std::env::consts::ARCH,
        updater_configured: configured_pubkey(&app).is_some(),
        releases_url: RELEASES_LATEST_URL,
    }
}

#[tauri::command]
pub async fn check_for_update(
    app: AppHandle,
    engine: State<'_, EngineManager>,
    proxy_guard: State<'_, Arc<ProxyGuard>>,
    state: State<'_, UpdaterState>,
) -> Result<UpdateCheckResult, AppError> {
    let current_version = app.package_info().version.to_string();

    let Some(pubkey) = configured_pubkey(&app) else {
        *state.pending.lock().await = None;
        return Ok(UpdateCheckResult {
            current_version,
            available: false,
            configured: false,
            version: None,
            date: None,
            body: None,
            release_url: RELEASES_LATEST_URL.to_string(),
        });
    };

    let opts = engine.current_options();
    let local_port = engine
        .current_connection()
        .map(|c| c.proxy_port)
        .unwrap_or(opts.proxy_port);
    let self_proxy_active = proxy_guard.is_active();
    let policy = resolve_updater_proxy_policy(
        opts.upstream_proxy.as_deref(),
        opts.upstream_auth.as_deref(),
        local_port,
        self_proxy_active,
    );

    let mut builder = app.updater_builder().pubkey(pubkey);

    #[cfg(debug_assertions)]
    if let Some(ep) = debug_override_endpoint() {
        info!(endpoint = %ep, "Using debug override endpoint for updater check");
        builder = builder
            .endpoints(vec![ep])
            .map_err(|e| AppError::Config(format!("Invalid debug updater endpoint: {e}")))?;
    }

    match policy {
        UpdaterProxyPolicy::Upstream(proxy_url) => {
            info!(
                scheme = proxy_url.scheme(),
                host = ?proxy_url.host_str(),
                port = ?proxy_url.port_or_known_default(),
                "Checking for updates via configured upstream proxy"
            );
            builder = builder.proxy(proxy_url);
        }
        UpdaterProxyPolicy::DirectNoProxy => {
            info!("GlassProxy system proxy is active; bypassing local proxy for update check");
            builder = builder.no_proxy();
        }
        UpdaterProxyPolicy::SystemDefault => {}
    }

    let updater = builder
        .build()
        .map_err(|e| AppError::coded("UPDATER_INIT_FAILED", format!("Failed to initialize updater: {e}"), None))?;

    let check_outcome = tokio::time::timeout(UPDATE_CHECK_TIMEOUT, updater.check())
        .await
        .map_err(|_| {
            AppError::coded(
                "UPDATER_TIMEOUT",
                "Timed out after 20s while checking for updates.".to_string(),
                Some("Check your network connection or configure an upstream proxy.".to_string()),
            )
        })?
        .map_err(|e| {
            AppError::coded(
                "UPDATER_CHECK_FAILED",
                format!("Failed to check for updates: {e}"),
                None,
            )
        })?;

    if let Some(update) = check_outcome {
        let version = update.version.clone();
        let date = update
            .raw_json
            .get("pub_date")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let body = update.body.clone();
        let release_url = release_tag_url(&version);

        *state.pending.lock().await = Some(update);

        Ok(UpdateCheckResult {
            current_version,
            available: true,
            configured: true,
            version: Some(version),
            date,
            body,
            release_url,
        })
    } else {
        *state.pending.lock().await = None;
        Ok(UpdateCheckResult {
            current_version,
            available: false,
            configured: true,
            version: None,
            date: None,
            body: None,
            release_url: RELEASES_LATEST_URL.to_string(),
        })
    }
}

#[tauri::command]
pub async fn download_and_install_update(
    app: AppHandle,
    state: State<'_, UpdaterState>,
) -> Result<(), AppError> {
    if state
        .installing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(AppError::coded(
            "UPDATER_BUSY",
            "An update installation is already in progress.".to_string(),
            None,
        ));
    }
    let _guard = InstallingGuard(&state.installing);

    let update = state.pending.lock().await.clone().ok_or_else(|| {
        AppError::coded(
            "UPDATER_NO_PENDING",
            "No pending update found. Please check for updates again.".to_string(),
            None,
        )
    })?;

    info!(version = %update.version, "Starting verified download of GlassProxy update");
    emit_progress(&app, "downloading", 0, None);

    let mut downloaded: u64 = 0;
    let mut total_known: Option<u64> = None;
    let mut last_emit = Instant::now() - PROGRESS_EMIT_INTERVAL;
    let app_for_chunk = app.clone();
    let app_for_finish = app.clone();

    // `update.download` streams the artifact AND verifies the Minisign signature before returning.
    // If download or verification fails, active capture / OS proxy / sidecar remain completely untouched.
    let bytes = update
        .download(
            move |chunk_len, content_len| {
                downloaded = downloaded.saturating_add(chunk_len as u64);
                if content_len.is_some() {
                    total_known = content_len;
                }
                let finished = total_known.is_some_and(|t| downloaded >= t);
                if finished || last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
                    last_emit = Instant::now();
                    emit_progress(&app_for_chunk, "downloading", downloaded, total_known);
                }
            },
            move || {
                emit_progress(&app_for_finish, "verifying", downloaded, total_known);
            },
        )
        .await
        .map_err(|e| {
            warn!(error = %e, "Update download or signature verification failed");
            AppError::coded(
                "UPDATER_DOWNLOAD_FAILED",
                format!("Failed to download or verify update: {e}"),
                Some("You can retry or download the installer manually from GitHub Releases.".to_string()),
            )
        })?;

    info!(
        version = %update.version,
        size_bytes = bytes.len(),
        "Update verified successfully; gracefully restoring proxies and stopping engine before install"
    );
    emit_progress(
        &app,
        "installing",
        bytes.len() as u64,
        Some(bytes.len() as u64),
    );

    // Gracefully restore OS system proxy, restore managed Android ADB devices,
    // stop the Python sidecar, and release the single-instance lock BEFORE replacing binaries.
    let app_for_install = app.clone();
    let install_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        crate::shutdown_runtime_for_exit(&app_for_install);
        update
            .install(&bytes)
            .map_err(|e| format!("Failed to install update package: {e}"))
    })
    .await
    .map_err(|e| AppError::Platform(format!("Update installer task panicked: {e}")))?;

    if let Err(err_msg) = install_res {
        error!(error = %err_msg, "Update installation failed after runtime shutdown");
        return Err(AppError::coded(
            "UPDATER_INSTALL_FAILED",
            err_msg,
            Some("Check write permissions for the application folder, or download the latest release manually.".to_string()),
        ));
    }

    *state.pending.lock().await = None;
    emit_progress(&app, "restarting", 1, Some(1));

    // Brief yield so the UI can paint the "Restarting..." state before process replacement.
    tokio::time::sleep(Duration::from_millis(120)).await;
    app.restart();
}

#[tauri::command]
pub fn open_release_page(url: Option<String>) -> Result<(), AppError> {
    let target = validate_release_url(url.as_deref())?;

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(&target)
            .spawn()
            .map_err(|e| AppError::Platform(format!("Failed to open browser: {e}")))?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        // Use rundll32 url.dll to avoid cmd.exe shell metacharacter interpretation.
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &target])
            .spawn()
            .map_err(|e| AppError::Platform(format!("Failed to open browser: {e}")))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&target)
            .spawn()
            .map_err(|e| AppError::Platform(format!("Failed to open browser: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updater_proxy_policy_prefers_valid_upstream_and_injects_auth() {
        let policy = resolve_updater_proxy_policy(
            Some("http://127.0.0.1:7890"),
            Some("alice:secret"),
            8888,
            true,
        );
        match policy {
            UpdaterProxyPolicy::Upstream(url) => {
                assert_eq!(url.scheme(), "http");
                assert_eq!(url.host_str(), Some("127.0.0.1"));
                assert_eq!(url.port(), Some(7890));
                assert_eq!(url.username(), "alice");
                assert_eq!(url.password(), Some("secret"));
            }
            other => panic!("expected Upstream policy, got {other:?}"),
        }
    }

    #[test]
    fn updater_proxy_policy_bypasses_self_proxy_to_avoid_deadlock() {
        assert_eq!(
            resolve_updater_proxy_policy(None, None, 8888, true),
            UpdaterProxyPolicy::DirectNoProxy
        );
        // Even if upstream somehow points to GlassProxy's own port, refuse to loop back.
        assert_eq!(
            resolve_updater_proxy_policy(Some("http://127.0.0.1:8888"), None, 8888, true),
            UpdaterProxyPolicy::DirectNoProxy
        );
        assert_eq!(
            resolve_updater_proxy_policy(Some("http://localhost:8888"), None, 8888, false),
            UpdaterProxyPolicy::SystemDefault
        );
    }

    #[test]
    fn updater_proxy_policy_uses_system_default_when_idle() {
        assert_eq!(
            resolve_updater_proxy_policy(None, None, 8888, false),
            UpdaterProxyPolicy::SystemDefault
        );
    }

    #[test]
    fn validate_release_url_enforces_official_github_releases_allowlist() {
        assert_eq!(validate_release_url(None).unwrap(), RELEASES_LATEST_URL);
        assert_eq!(
            validate_release_url(Some(
                "https://github.com/bingsenlab/glass-proxy/releases/tag/v0.3.1"
            ))
            .unwrap(),
            "https://github.com/bingsenlab/glass-proxy/releases/tag/v0.3.1"
        );
        assert!(validate_release_url(Some("http://github.com/bingsenlab/glass-proxy/releases")).is_err());
        assert!(validate_release_url(Some("https://evil.example/bingsenlab/glass-proxy/releases")).is_err());
        assert!(validate_release_url(Some("https://github.com/other/repo/releases")).is_err());
        assert!(validate_release_url(Some("https://github.com/bingsenlab/glass-proxy/releases/../issues")).is_err());
        assert!(validate_release_url(Some("file:///etc/passwd")).is_err());
    }
}
