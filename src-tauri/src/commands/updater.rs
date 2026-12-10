#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderValue, ACCEPT};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use url::Url;

use crate::config::AppPaths;
use crate::error::AppError;
use crate::proxy_guard::ProxyGuard;
use crate::sidecar::EngineManager;
use crate::ManagedInstanceLock;

pub const RELEASES_BASE_URL: &str = "https://github.com/bingsenlab/glass-proxy/releases";
pub const RELEASES_LATEST_URL: &str = "https://github.com/bingsenlab/glass-proxy/releases/latest";
const UPDATE_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const UPDATE_DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const UPDATE_DOWNLOAD_READ_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_UPDATE_PACKAGE_BYTES: usize = 512 * 1024 * 1024; // 512 MiB safety cap
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(80);
const PROGRESS_EVENT_NAME: &str = "updater-progress";
const UPDATER_USER_AGENT: &str = concat!("GlassProxy-Updater/", env!("CARGO_PKG_VERSION"));

#[derive(Default)]
pub struct UpdaterState {
    pending: Mutex<Option<Update>>,
    installing: AtomicBool,
}

impl UpdaterState {
    pub fn is_installing(&self) -> bool {
        self.installing.load(Ordering::SeqCst)
    }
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
    /// Clean proxy URL (credentials stripped) plus optional raw `user:pass` Basic credentials.
    Upstream {
        proxy_url: Url,
        auth: Option<String>,
    },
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
///    point back to GlassProxy's own port, route updater requests through it — keeping credentials
///    separate from the proxy URL to prevent percent-decoding corruption and debug-log leakage.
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
                let explicit_auth = upstream_auth
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);

                let inline_auth = if !parsed.username().is_empty() || parsed.password().is_some() {
                    let u = parsed.username().to_string();
                    match parsed.password() {
                        Some(p) => Some(format!("{u}:{p}")),
                        None => Some(u),
                    }
                } else {
                    None
                };

                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);

                return UpdaterProxyPolicy::Upstream {
                    proxy_url: parsed,
                    auth: explicit_auth.or(inline_auth),
                };
            }
        }
    }

    if self_system_proxy_active {
        UpdaterProxyPolicy::DirectNoProxy
    } else {
        UpdaterProxyPolicy::SystemDefault
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn encode_basic_proxy_auth(auth: &str) -> Result<HeaderValue, AppError> {
    let raw = if auth.contains(':') {
        auth.to_string()
    } else {
        format!("{auth}:")
    };
    let header = format!("Basic {}", base64_encode(raw.as_bytes()));
    HeaderValue::from_str(&header)
        .map_err(|e| AppError::Config(format!("Invalid upstream proxy credentials: {e}")))
}

/// Escape literal `%` before embedding into a `Url` passed to `tauri-plugin-updater` (`check()`),
/// because `url::Url::set_username`/`set_password` preserves `%XX` sequences while `reqwest`'s
/// proxy URL parser later percent-decodes them (which would otherwise corrupt passwords containing `%2F`).
pub(crate) fn upstream_url_with_escaped_auth(proxy_url: &Url, auth: Option<&str>) -> Url {
    let mut url = proxy_url.clone();
    if let Some(auth_str) = auth.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((user, pass)) = auth_str.split_once(':') {
            let _ = url.set_username(&user.replace('%', "%25"));
            let _ = url.set_password(Some(&pass.replace('%', "%25")));
        } else {
            let _ = url.set_username(&auth_str.replace('%', "%25"));
        }
    }
    url
}

pub(crate) fn build_updater_http_client(
    policy: &UpdaterProxyPolicy,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<reqwest::Client, AppError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(UPDATER_USER_AGENT)
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout);

    match policy {
        UpdaterProxyPolicy::Upstream { proxy_url, auth } => {
            let mut proxy = reqwest::Proxy::all(proxy_url.as_str()).map_err(|e| {
                AppError::Config(format!("Invalid upstream proxy URL for update download: {e}"))
            })?;
            if let Some(auth_str) = auth.as_deref() {
                proxy = proxy.custom_http_auth(encode_basic_proxy_auth(auth_str)?);
            }
            builder = builder.proxy(proxy);
        }
        UpdaterProxyPolicy::DirectNoProxy => {
            builder = builder.no_proxy();
        }
        UpdaterProxyPolicy::SystemDefault => {}
    }

    builder.build().map_err(|e| {
        AppError::coded(
            "UPDATER_INIT_FAILED",
            format!("Failed to initialize updater HTTP client: {e}"),
            None,
        )
    })
}

/// On macOS, `tauri-plugin-updater` replaces the `.app` bundle directory — or, if invoked from an
/// unpackaged executable (such as `target/debug/glass-proxy` in `pnpm tauri dev`), falls back to
/// replacing the executable's entire parent directory! Verify we are genuinely inside a valid
/// `<Name>.app/Contents/MacOS/<binary>` bundle with an `Info.plist` before permitting installation.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn validate_macos_install_target(exe_path: &Path) -> Result<(), AppError> {
    let resolved = std::fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    let macos_dir = resolved.parent();
    let contents_dir = macos_dir.and_then(Path::parent);
    let app_dir = contents_dir.and_then(Path::parent);

    let in_macos_dir = macos_dir
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        == Some("MacOS");
    let in_contents_dir = contents_dir
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        == Some("Contents");
    let has_app_ext = app_dir
        .and_then(Path::extension)
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"));
    let has_info_plist = contents_dir.is_some_and(|c| c.join("Info.plist").is_file());

    if in_macos_dir && in_contents_dir && has_app_ext && has_info_plist {
        Ok(())
    } else {
        Err(AppError::coded(
            "UPDATER_UNPACKAGED_BINARY",
            "In-app updates are only supported when running from an installed GlassProxy.app bundle."
                .to_string(),
            Some("Download the latest DMG manually from GitHub Releases.".to_string()),
        ))
    }
}

pub(crate) fn validate_expected_version(
    pending_version: &str,
    expected_version: Option<&str>,
) -> Result<(), AppError> {
    let Some(expected) = expected_version
        .map(str::trim)
        .map(|s| s.trim_start_matches('v'))
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let actual = pending_version.trim().trim_start_matches('v');
    if actual != expected {
        return Err(AppError::coded(
            "UPDATER_VERSION_MISMATCH",
            format!("Pending update changed from v{expected} to v{actual}. Please review and retry."),
            None,
        ));
    }
    Ok(())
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

fn current_proxy_policy(engine: &EngineManager, proxy_guard: &ProxyGuard) -> UpdaterProxyPolicy {
    let opts = engine.current_options();
    let local_port = engine
        .current_connection()
        .map(|c| c.proxy_port)
        .unwrap_or(opts.proxy_port);
    let self_proxy_active = proxy_guard.is_active();
    resolve_updater_proxy_policy(
        opts.upstream_proxy.as_deref(),
        opts.upstream_auth.as_deref(),
        local_port,
        self_proxy_active,
    )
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
    if state.installing.load(Ordering::SeqCst) {
        return Err(AppError::coded(
            "UPDATER_BUSY",
            "An update installation is already in progress.".to_string(),
            None,
        ));
    }

    let current_version = app.package_info().version.to_string();

    let Some(pubkey) = configured_pubkey(&app) else {
        if !state.installing.load(Ordering::SeqCst) {
            *state.pending.lock().await = None;
        }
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

    let policy = current_proxy_policy(&engine, proxy_guard.inner());

    let mut builder = app
        .updater_builder()
        .pubkey(pubkey)
        .configure_client(|client| {
            client
                .connect_timeout(UPDATE_CHECK_TIMEOUT)
                .read_timeout(UPDATE_CHECK_TIMEOUT)
        });

    // On Windows, override the default `cleanup_before_exit()` hook (which hides the window and
    // tears down tray resources BEFORE `ShellExecuteW` launches the installer) so that if
    // launching NSIS/MSI fails, the user keeps a visible modal to restart the engine or download
    // manually. We only release `ManagedInstanceLock` right before `ShellExecuteW` + `exit(0)`.
    #[cfg(windows)]
    {
        let win_app = app.clone();
        builder = builder.on_before_exit(move || {
            crate::finalize_runtime_for_update_exit(&win_app, false);
        });
    }

    #[cfg(debug_assertions)]
    if let Some(ep) = debug_override_endpoint() {
        info!(endpoint = %ep, "Using debug override endpoint for updater check");
        builder = builder
            .endpoints(vec![ep])
            .map_err(|e| AppError::Config(format!("Invalid debug updater endpoint: {e}")))?;
    }

    match &policy {
        UpdaterProxyPolicy::Upstream { proxy_url, auth } => {
            info!(
                scheme = proxy_url.scheme(),
                host = ?proxy_url.host_str(),
                port = ?proxy_url.port_or_known_default(),
                "Checking for updates via configured upstream proxy"
            );
            builder = builder.proxy(upstream_url_with_escaped_auth(proxy_url, auth.as_deref()));
        }
        UpdaterProxyPolicy::DirectNoProxy => {
            info!("GlassProxy system proxy is active; bypassing local proxy for update check");
            builder = builder.no_proxy();
        }
        UpdaterProxyPolicy::SystemDefault => {}
    }

    let updater = builder.build().map_err(|e| {
        AppError::coded(
            "UPDATER_INIT_FAILED",
            format!("Failed to initialize updater: {e}"),
            None,
        )
    })?;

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

    if state.installing.load(Ordering::SeqCst) {
        return Err(AppError::coded(
            "UPDATER_BUSY",
            "An update installation started while checking for updates.".to_string(),
            None,
        ));
    }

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
    engine: State<'_, EngineManager>,
    proxy_guard: State<'_, Arc<ProxyGuard>>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, ManagedInstanceLock>,
    state: State<'_, UpdaterState>,
    expected_version: Option<String>,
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

    #[cfg(target_os = "macos")]
    {
        let exe = std::env::current_exe().map_err(|e| {
            AppError::Platform(format!("Unable to resolve current executable path: {e}"))
        })?;
        validate_macos_install_target(&exe)?;
    }

    let update = state.pending.lock().await.clone().ok_or_else(|| {
        AppError::coded(
            "UPDATER_NO_PENDING",
            "No pending update found. Please check for updates again.".to_string(),
            None,
        )
    })?;

    validate_expected_version(&update.version, expected_version.as_deref())?;

    #[cfg(not(debug_assertions))]
    if update.download_url.scheme() != "https" {
        return Err(AppError::coded(
            "UPDATER_DOWNLOAD_FAILED",
            "Refusing to download update over non-HTTPS transport.".to_string(),
            Some("Download the latest release manually from GitHub Releases.".to_string()),
        ));
    }

    // Dynamically re-resolve proxy policy at download time so toggling System Proxy or changing
    // upstream proxy between check and install never causes self-proxy deadlocks or stale routes.
    let policy = current_proxy_policy(&engine, proxy_guard.inner());
    match &policy {
        UpdaterProxyPolicy::Upstream { proxy_url, .. } => {
            info!(
                version = %update.version,
                scheme = proxy_url.scheme(),
                host = ?proxy_url.host_str(),
                port = ?proxy_url.port_or_known_default(),
                "Downloading update via configured upstream proxy"
            );
        }
        UpdaterProxyPolicy::DirectNoProxy => {
            info!(
                version = %update.version,
                "GlassProxy system proxy is active; bypassing local proxy for update download"
            );
        }
        UpdaterProxyPolicy::SystemDefault => {
            info!(version = %update.version, "Starting verified download of GlassProxy update");
        }
    }

    let client = build_updater_http_client(
        &policy,
        UPDATE_DOWNLOAD_CONNECT_TIMEOUT,
        UPDATE_DOWNLOAD_READ_TIMEOUT,
    )?;

    emit_progress(&app, "downloading", 0, None);

    let mut response = client
        .get(update.download_url.clone())
        .header(ACCEPT, HeaderValue::from_static("application/octet-stream"))
        .send()
        .await
        .map_err(|e| {
            warn!(error = %e, "Update download request failed");
            AppError::coded(
                "UPDATER_DOWNLOAD_FAILED",
                format!("Failed to download update: {e}"),
                Some("You can retry or download the installer manually from GitHub Releases.".to_string()),
            )
        })?;

    if !response.status().is_success() {
        return Err(AppError::coded(
            "UPDATER_DOWNLOAD_FAILED",
            format!("Update download failed with HTTP status {}", response.status()),
            Some("You can retry or download the installer manually from GitHub Releases.".to_string()),
        ));
    }

    let total_known = response.content_length();
    if let Some(total) = total_known {
        if total as usize > MAX_UPDATE_PACKAGE_BYTES {
            return Err(AppError::coded(
                "UPDATER_DOWNLOAD_FAILED",
                format!("Update package size ({total} bytes) exceeds safety limit."),
                None,
            ));
        }
    }

    let mut bytes = Vec::with_capacity(
        total_known
            .map(|n| (n as usize).min(64 * 1024 * 1024))
            .unwrap_or(0),
    );
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now() - PROGRESS_EMIT_INTERVAL;

    while let Some(chunk) = response.chunk().await.map_err(|e| {
        warn!(error = %e, downloaded, "Update download stream interrupted or timed out");
        AppError::coded(
            "UPDATER_DOWNLOAD_FAILED",
            format!("Update download interrupted: {e}"),
            Some("Check your network connection, retry, or download manually from GitHub Releases.".to_string()),
        )
    })? {
        if bytes.len().saturating_add(chunk.len()) > MAX_UPDATE_PACKAGE_BYTES {
            return Err(AppError::coded(
                "UPDATER_DOWNLOAD_FAILED",
                "Update package exceeded maximum allowed size while downloading.".to_string(),
                None,
            ));
        }
        bytes.extend_from_slice(&chunk);
        downloaded = bytes.len() as u64;
        let finished = total_known.is_some_and(|t| downloaded >= t);
        if finished || last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            last_emit = Instant::now();
            emit_progress(&app, "downloading", downloaded, total_known);
        }
    }

    let final_total = total_known.or(Some(downloaded));
    emit_progress(&app, "verifying", downloaded, final_total);

    // Cryptographically verify Minisign signature and signed version BEFORE touching OS proxy,
    // Android ADB devices, or the running capture engine.
    let bytes_for_verify = bytes;
    let update_for_verify = update.clone();
    let verified_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        update_for_verify
            .verify(&bytes_for_verify)
            .map_err(|e| format!("Signature verification failed: {e}"))?;
        Ok(bytes_for_verify)
    })
    .await
    .map_err(|e| AppError::Platform(format!("Update verification task panicked: {e}")))?
    .map_err(|err_msg| {
        warn!(error = %err_msg, "Update Minisign verification failed");
        AppError::coded(
            "UPDATER_DOWNLOAD_FAILED",
            err_msg,
            Some("Download the latest release manually from GitHub Releases.".to_string()),
        )
    })?;

    info!(
        version = %update.version,
        size_bytes = verified_bytes.len(),
        "Update verified successfully; gracefully restoring proxies and stopping engine before install"
    );

    // Prepare runtime (abort immediately if OS System Proxy fails to restore so engine stays alive).
    let app_for_prep = app.clone();
    tokio::task::spawn_blocking(move || crate::prepare_runtime_for_update_install(&app_for_prep))
        .await
        .map_err(|e| AppError::Platform(format!("Update preparation task panicked: {e}")))??;

    emit_progress(
        &app,
        "installing",
        verified_bytes.len() as u64,
        Some(verified_bytes.len() as u64),
    );

    let install_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        update
            .install(&verified_bytes)
            .map_err(|e| format!("Failed to install update package: {e}"))
    })
    .await
    .map_err(|e| AppError::Platform(format!("Update installer task panicked: {e}")))?;

    if let Err(err_msg) = install_res {
        error!(error = %err_msg, "Update installation failed after runtime preparation");
        // On Windows, `on_before_exit` released `ManagedInstanceLock` before `ShellExecuteW` failed.
        // Re-acquire immediately so this live GUI does not run unlocked alongside another instance.
        if let Err(lock_err) = instance_lock.reacquire(&paths.root_dir) {
            warn!(error = %lock_err, "Failed to re-acquire instance lock after failed install");
        }
        return Err(AppError::coded(
            "UPDATER_INSTALL_FAILED",
            err_msg,
            Some("Check write permissions for the application folder, or download the latest release manually.".to_string()),
        ));
    }

    *state.pending.lock().await = None;
    emit_progress(&app, "restarting", 1, Some(1));

    // Brief yield so the UI can paint the "Restarting..." state before releasing the lock & restarting.
    tokio::time::sleep(Duration::from_millis(120)).await;
    crate::finalize_runtime_for_update_exit(&app, true);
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
    fn updater_proxy_policy_keeps_credentials_out_of_proxy_url() {
        let policy = resolve_updater_proxy_policy(
            Some("http://127.0.0.1:7890"),
            Some("alice:p%2Fsecret"),
            8888,
            true,
        );
        match policy {
            UpdaterProxyPolicy::Upstream { proxy_url, auth } => {
                assert_eq!(proxy_url.scheme(), "http");
                assert_eq!(proxy_url.host_str(), Some("127.0.0.1"));
                assert_eq!(proxy_url.port(), Some(7890));
                assert_eq!(proxy_url.username(), "");
                assert_eq!(proxy_url.password(), None);
                assert_eq!(auth.as_deref(), Some("alice:p%2Fsecret"));

                // Escaped URL for tauri-plugin-updater check() preserves literal `%2F` across percent-decode
                let escaped = upstream_url_with_escaped_auth(&proxy_url, auth.as_deref());
                assert_eq!(escaped.password(), Some("p%252Fsecret"));
            }
            other => panic!("expected Upstream policy, got {other:?}"),
        }

        // Inline credentials in URL are also stripped out of `proxy_url`
        let inline = resolve_updater_proxy_policy(
            Some("http://bob:pass@127.0.0.1:7890"),
            None,
            8888,
            false,
        );
        match inline {
            UpdaterProxyPolicy::Upstream { proxy_url, auth } => {
                assert_eq!(proxy_url.as_str(), "http://127.0.0.1:7890/");
                assert_eq!(auth.as_deref(), Some("bob:pass"));
            }
            other => panic!("expected Upstream policy, got {other:?}"),
        }
    }

    #[test]
    fn encode_basic_proxy_auth_preserves_literal_percent_sequences() {
        let header = encode_basic_proxy_auth("alice:p%2Fsecret").expect("valid basic auth");
        // Base64("alice:p%2Fsecret") == "YWxpY2U6cCUyRnNlY3JldA=="
        assert_eq!(header.to_str().unwrap(), "Basic YWxpY2U6cCUyRnNlY3JldA==");
    }

    #[test]
    fn build_updater_http_client_supports_all_proxy_policies() {
        let up = UpdaterProxyPolicy::Upstream {
            proxy_url: Url::parse("http://127.0.0.1:7890").unwrap(),
            auth: Some("alice:p%2Fsecret".to_string()),
        };
        assert!(build_updater_http_client(&up, Duration::from_secs(5), Duration::from_secs(10)).is_ok());
        assert!(build_updater_http_client(
            &UpdaterProxyPolicy::DirectNoProxy,
            Duration::from_secs(5),
            Duration::from_secs(10)
        )
        .is_ok());
        assert!(build_updater_http_client(
            &UpdaterProxyPolicy::SystemDefault,
            Duration::from_secs(5),
            Duration::from_secs(10)
        )
        .is_ok());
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
    fn validate_macos_install_target_accepts_app_bundle_and_rejects_dev_binary() {
        let base = std::env::temp_dir().join(format!("gp-updater-bundle-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Valid macOS .app bundle layout
        let app_macos = base.join("GlassProxy.app").join("Contents").join("MacOS");
        std::fs::create_dir_all(&app_macos).unwrap();
        let app_plist = base.join("GlassProxy.app").join("Contents").join("Info.plist");
        std::fs::write(&app_plist, "<plist/>").unwrap();
        let app_bin = app_macos.join("glass-proxy");
        std::fs::write(&app_bin, b"bin").unwrap();
        assert!(validate_macos_install_target(&app_bin).is_ok());

        // Bare development binary in target/debug MUST be rejected so updater cannot wipe target/debug
        let dev_dir = base.join("target").join("debug");
        std::fs::create_dir_all(&dev_dir).unwrap();
        let dev_bin = dev_dir.join("glass-proxy");
        std::fs::write(&dev_bin, b"bin").unwrap();
        let err = validate_macos_install_target(&dev_bin).unwrap_err();
        assert!(err.to_string().contains("GlassProxy.app"));

        // .app path missing Info.plist must also be rejected
        std::fs::remove_file(&app_plist).unwrap();
        assert!(validate_macos_install_target(&app_bin).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_expected_version_guards_against_stale_check_overwrite() {
        assert!(validate_expected_version("0.3.2", Some("0.3.2")).is_ok());
        assert!(validate_expected_version("0.3.2", Some("v0.3.2")).is_ok());
        assert!(validate_expected_version("0.3.2", None).is_ok());
        assert!(validate_expected_version("0.3.3", Some("0.3.2")).is_err());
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
