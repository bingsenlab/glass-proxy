use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::config::{
    normalize_upstream_proxy, AgentAccessMode, AppPaths, EngineLaunchOptions, LanMcpAccessMode,
};
use crate::error::AppError;
use crate::instance_lock::{acquire_single_instance_lock, is_instance_lock_held};
use crate::mcp::{load_or_create_mcp_lan_secret, McpEngineSource, McpHttpManager};
use crate::platform::default_proxy_provider;
use crate::proxy_guard::ProxyGuard;
use crate::runtime::{
    describe_runtime_conflict, is_runtime_live, read_runtime, remove_runtime_if_owner,
    write_secret_file_atomic, RuntimeInfo, RuntimeMode,
};
use crate::sidecar::process_guard::{cleanup_stale_mitmproxy_artifacts, is_pid_alive};
use crate::sidecar::EngineManager;

pub const DAEMON_UPSTREAM_AUTH_ENV: &str = "GLASSPROXY_DAEMON_UPSTREAM_AUTH";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonStartOptions {
    pub proxy_port: Option<u16>,
    pub listen_lan: Option<bool>,
    pub upstream_proxy: Option<String>,
    pub upstream_auth: Option<String>,
    pub system_proxy: bool,
    pub access_mode: Option<AgentAccessMode>,
    pub allow_cli_unredacted: Option<bool>,
    pub mcp_lan: Option<bool>,
    pub mcp_port: Option<u16>,
    pub mcp_access_mode: Option<LanMcpAccessMode>,
    pub mcp_allow_unredacted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum ReadyHandshakeFile {
    Ready { runtime: Box<RuntimeInfo> },
    Error { code: String, message: String },
}

fn daemon_stop_signal_path(root_dir: &Path, pid: u32) -> PathBuf {
    root_dir.join(format!(".daemon.stop.{pid}"))
}

fn write_ready_file(path: &Path, payload: &ReadyHandshakeFile) {
    let sanitized = match payload {
        ReadyHandshakeFile::Ready { runtime } => {
            let mut rt = runtime.clone();
            // Never persist live `cli_token` into transient `.daemon.ready.*` handshake files;
            // parent callers only inspect metadata and attach via `runtime.json`.
            rt.cli_token = None;
            ReadyHandshakeFile::Ready { runtime: rt }
        }
        other => other.clone(),
    };
    if let Ok(raw) = serde_json::to_vec(&sanitized) {
        let _ = write_secret_file_atomic(path, &raw);
    }
}

/// RAII failsafe ensuring headless daemon always restores OS System Proxy, shuts down the
/// sidecar, and cleans up `runtime.json` on ANY early error or cancellation path.
struct DaemonCleanupGuard {
    proxy_guard: Arc<ProxyGuard>,
    engine: Arc<EngineManager>,
    runtime_path: PathBuf,
    stop_marker: PathBuf,
}

impl Drop for DaemonCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.stop_marker);
        self.proxy_guard.restore_on_exit_best_effort();
        self.engine.shutdown_blocking();
        remove_runtime_if_owner(&self.runtime_path, std::process::id());
    }
}

/// Run the headless GlassProxy daemon in the current process until terminated by signal or stop marker.
pub async fn run_headless_daemon(
    paths: AppPaths,
    opts: DaemonStartOptions,
    ready_file: Option<&Path>,
) -> Result<RuntimeInfo, AppError> {
    let result = run_headless_daemon_inner(&paths, opts, ready_file).await;
    if let (Err(err), Some(rf)) = (&result, ready_file) {
        write_ready_file(
            rf,
            &ReadyHandshakeFile::Error {
                code: err.code().to_string(),
                message: err.to_string(),
            },
        );
    }
    result
}

async fn run_headless_daemon_inner(
    paths: &AppPaths,
    opts: DaemonStartOptions,
    ready_file: Option<&Path>,
) -> Result<RuntimeInfo, AppError> {
    paths.ensure_dirs()?;
    let _instance_lock = acquire_single_instance_lock(&paths.root_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AddrInUse {
            AppError::coded("INSTANCE_LOCKED", err.to_string(), None)
        } else {
            AppError::Io(err)
        }
    })?;

    // Clear any stale stop marker for our PID and arm OS termination signals BEFORE
    // starting the engine or mutating OS System Proxy so early Ctrl+C / `daemon stop`
    // always runs full ProxyGuard teardown.
    let stop_marker = daemon_stop_signal_path(&paths.root_dir, std::process::id());
    let _ = fs::remove_file(&stop_marker);
    let term_signals = TerminationSignals::install();

    cleanup_stale_mitmproxy_artifacts();

    let proxy_provider = default_proxy_provider();
    let proxy_guard = Arc::new(ProxyGuard::new(
        paths.proxy_guard_state_path.clone(),
        proxy_provider,
    ));
    if let Err(err) = proxy_guard.recover_if_dirty_on_boot() {
        warn!(error = %err, "Failed to recover dirty system proxy state on headless boot");
    }

    // Install panic hook mirroring the desktop host so OS proxy is always restored on panic.
    let panic_guard = proxy_guard.clone();
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = panic_guard.restore_on_exit_best_effort();
        prev_hook(info);
    }));

    let mut launch = EngineLaunchOptions::load_or_default(&paths.settings_path);
    if let Some(port) = opts.proxy_port {
        launch.proxy_port = port;
    }
    if let Some(lan) = opts.listen_lan {
        launch.listen_lan = lan;
    }
    if let Some(ref up) = opts.upstream_proxy {
        launch.upstream_proxy = normalize_upstream_proxy(Some(up), launch.proxy_port)?;
    }
    if let Some(ref auth) = opts.upstream_auth {
        let trimmed = auth.trim();
        launch.upstream_auth = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    let persisted_global_off = launch.agent_access_mode == AgentAccessMode::Off;
    if let Some(mode) = opts.access_mode {
        launch.agent_access_mode = mode;
    } else if persisted_global_off {
        // Headless daemon defaults local CLI access to `debug` when GUI settings had CLI access disabled.
        launch.agent_access_mode = AgentAccessMode::Debug;
    }
    if let Some(allow) = opts.allow_cli_unredacted {
        launch.allow_cli_unredacted = allow;
    }
    // Never silently resurrect LAN MCP when persisted global Agent Access was `Off`
    // unless the caller explicitly passed `--mcp-lan`.
    let mcp_lan_enabled = opts
        .mcp_lan
        .unwrap_or(launch.mcp_lan_enabled && !persisted_global_off);
    let mcp_lan_port = opts.mcp_port.unwrap_or(launch.mcp_lan_port);
    let mcp_lan_access_mode = opts.mcp_access_mode.unwrap_or(launch.mcp_lan_access_mode);
    let mcp_lan_allow_unredacted = opts
        .mcp_allow_unredacted
        .unwrap_or(launch.mcp_lan_allow_unredacted);

    let engine = Arc::new(
        EngineManager::new(paths.clone(), None)?
            .with_runtime_mode(RuntimeMode::Headless)
            .with_persist_settings(false)
            .with_proxy_guard(proxy_guard.clone()),
    );
    let _cleanup_guard = DaemonCleanupGuard {
        proxy_guard: proxy_guard.clone(),
        engine: engine.clone(),
        runtime_path: paths.runtime_path.clone(),
        stop_marker: stop_marker.clone(),
    };

    let (crash_tx, mut crash_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let crash_guard = proxy_guard.clone();
    engine.set_crash_handler(move |info| {
        error!(pid = info.pid, message = %info.message, "Headless engine crashed; restoring OS proxy");
        crash_guard.restore_on_exit_best_effort();
        let _ = crash_tx.send(info.message);
    });

    let _conn = engine.start_or_get(Some(launch)).await?;

    if opts.system_proxy {
        engine.toggle_system_proxy(true).await?;
    }

    let mcp_manager = if mcp_lan_enabled {
        let secret = load_or_create_mcp_lan_secret(&paths.mcp_lan_secret_path)?;
        let mgr = McpHttpManager::new(
            McpEngineSource::Embedded {
                engine: engine.clone(),
                timeout: Duration::from_secs(30),
            },
            secret.token,
            mcp_lan_access_mode,
            mcp_lan_allow_unredacted,
        );
        mgr.start("0.0.0.0", mcp_lan_port, false).await?;
        Some(mgr)
    } else {
        None
    };

    let runtime = read_runtime(&paths.runtime_path)?.ok_or_else(|| {
        AppError::engine("RUNTIME_WRITE_MISSING", "Headless daemon did not publish runtime.json")
    })?;

    if let Some(rf) = ready_file {
        write_ready_file(
            rf,
            &ReadyHandshakeFile::Ready {
                runtime: Box::new(runtime.clone()),
            },
        );
    }

    info!(
        pid = runtime.host_pid,
        engine_pid = runtime.engine_pid,
        proxy = %format!("{}:{}", runtime.proxy_host, runtime.proxy_port),
        system_proxy = runtime.system_proxy_managed,
        mcp_lan = runtime.mcp_lan.as_ref().map(|m| m.port).unwrap_or(0),
        "GlassProxy headless daemon ready"
    );

    // Wait for graceful termination signal, cross-platform stop marker, or unexpected sidecar crash.
    let stop_marker_watch = stop_marker.clone();
    tokio::select! {
        _ = term_signals.wait() => {}
        _ = wait_for_stop_marker(&stop_marker_watch) => {}
        crash_msg = crash_rx.recv() => {
            if let Some(msg) = crash_msg {
                warn!(message = %msg, "Headless daemon exiting after sidecar crash");
            }
        }
    }

    if let Some(mgr) = mcp_manager {
        mgr.stop().await;
    }
    drop(_cleanup_guard);
    Ok(runtime)
}

async fn wait_for_stop_marker(path: &Path) {
    let mut ticker = tokio::time::interval(Duration::from_millis(120));
    loop {
        ticker.tick().await;
        if path.exists() {
            return;
        }
    }
}

struct TerminationSignals {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sighup: Option<tokio::signal::unix::Signal>,
}

impl TerminationSignals {
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                sigint: signal(SignalKind::interrupt()).ok(),
                sigterm: signal(SignalKind::terminate()).ok(),
                sighup: signal(SignalKind::hangup()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    #[cfg_attr(not(unix), allow(unused_mut))]
    async fn wait(mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = async {
                    if let Some(ref mut s) = self.sigint {
                        s.recv().await;
                    } else {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                } => {}
                _ = async {
                    if let Some(ref mut s) = self.sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = async {
                    if let Some(ref mut s) = self.sighup {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(windows)]
fn disable_stdio_handle_inheritance() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    };

    // On Windows, `std::process::Command::spawn()` passes `bInheritHandles = TRUE` when
    // redirecting stdio (even to `Stdio::null()`). Clear `HANDLE_FLAG_INHERIT` on this
    // process's own stdio handles first so the detached daemon never inherits a parent
    // caller's stdout/stderr pipes (which would make `.output()` / Coding Agents hang on EOF).
    let handles = [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ];
    for handle in handles {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            unsafe {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Spawn `glassproxy daemon _run` detached in the background and wait for confirmed readiness.
pub fn spawn_background_daemon(
    cli_exe: &Path,
    paths: &AppPaths,
    opts: &DaemonStartOptions,
    wait_timeout: Duration,
) -> Result<RuntimeInfo, AppError> {
    if is_instance_lock_held(&paths.root_dir) {
        let conflict = describe_runtime_conflict(&paths.runtime_path).unwrap_or_else(|| {
            "Another GlassProxy instance is already running for this data directory.".into()
        });
        return Err(AppError::coded("INSTANCE_LOCKED", conflict, None));
    }
    // If lock is NOT held, any leftover runtime.json is guaranteed stale (even if OS reused the PID).
    if let Ok(Some(stale)) = read_runtime(&paths.runtime_path) {
        remove_runtime_if_owner(&paths.runtime_path, stale.host_pid);
    }
    paths.ensure_dirs()?;

    let ready_file = paths.root_dir.join(format!(
        ".daemon.ready.{}.{}.json",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = fs::remove_file(&ready_file);

    let mut cmd = Command::new(cli_exe);
    cmd.arg("--data-dir")
        .arg(&paths.root_dir)
        .arg("daemon")
        .arg("_run")
        .arg("--ready-file")
        .arg(&ready_file);

    if let Some(port) = opts.proxy_port {
        cmd.arg("--port").arg(port.to_string());
    }
    if opts.listen_lan == Some(true) {
        cmd.arg("--lan");
    }
    if let Some(ref up) = opts.upstream_proxy {
        cmd.arg("--upstream").arg(up);
    }
    if let Some(ref auth) = opts.upstream_auth {
        // Pass credentials via dedicated env var (consumed & cleared at child boot) instead of argv.
        cmd.env(DAEMON_UPSTREAM_AUTH_ENV, auth);
    }
    if opts.system_proxy {
        cmd.arg("--system-proxy");
    }
    if let Some(mode) = opts.access_mode {
        cmd.arg("--access-mode").arg(mode.as_str());
    }
    if opts.allow_cli_unredacted == Some(false) {
        cmd.arg("--forbid-unredacted");
    }
    if opts.mcp_lan == Some(true) {
        cmd.arg("--mcp-lan");
    }
    if let Some(p) = opts.mcp_port {
        cmd.arg("--mcp-port").arg(p.to_string());
    }
    if let Some(mode) = opts.mcp_access_mode {
        cmd.arg("--mcp-access-mode").arg(mode.as_str());
    }
    if opts.mcp_allow_unredacted == Some(true) {
        cmd.arg("--mcp-allow-unredacted");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        disable_stdio_handle_inheritance();
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = cmd.spawn().map_err(|e| {
        AppError::engine(
            "DAEMON_SPAWN_FAILED",
            format!("Failed to spawn background daemon: {e}"),
        )
    })?;

    let deadline = Instant::now() + wait_timeout;
    loop {
        if ready_file.exists() {
            let raw = fs::read_to_string(&ready_file).unwrap_or_default();
            let _ = fs::remove_file(&ready_file);
            let parsed: ReadyHandshakeFile = serde_json::from_str(&raw).map_err(|e| {
                AppError::engine("DAEMON_HANDSHAKE_INVALID", format!("Invalid ready payload: {e}"))
            })?;
            return match parsed {
                ReadyHandshakeFile::Ready { runtime } => Ok(*runtime),
                ReadyHandshakeFile::Error { code, message } => {
                    let _ = child.wait();
                    Err(AppError::coded(code, message, None))
                }
            };
        }

        if let Ok(Some(status)) = child.try_wait() {
            let _ = fs::remove_file(&ready_file);
            return Err(AppError::engine(
                "DAEMON_EARLY_EXIT",
                format!("Background daemon exited prematurely with status {status}."),
            ));
        }

        if Instant::now() >= deadline {
            // Request graceful teardown first so ProxyGuard & runtime.json clean up cleanly before SIGKILL.
            let child_pid = child.id();
            let marker = daemon_stop_signal_path(&paths.root_dir, child_pid);
            let _ = fs::write(&marker, b"stop\n");
            #[cfg(unix)]
            unsafe {
                libc::kill(child_pid as i32, libc::SIGTERM);
            }
            let grace = Instant::now() + Duration::from_secs(2);
            let mut exited = false;
            while Instant::now() < grace {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = fs::remove_file(&marker);
            let _ = fs::remove_file(&ready_file);
            return Err(AppError::engine(
                "DAEMON_START_TIMEOUT",
                "Timed out waiting for headless daemon to become ready.",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Gracefully stop a running headless daemon (refusing to stop an active Desktop GUI instance).
pub fn stop_background_daemon(paths: &AppPaths, timeout: Duration) -> Result<RuntimeInfo, AppError> {
    let info = read_runtime(&paths.runtime_path)?.ok_or_else(|| {
        AppError::coded("NOT_RUNNING", "No GlassProxy daemon is currently running.", None)
    })?;

    if !is_runtime_live(&paths.root_dir, &info) {
        remove_runtime_if_owner(&paths.runtime_path, info.host_pid);
        return Err(AppError::coded(
            "NOT_RUNNING",
            format!(
                "Cleaned up stale runtime.json (PID {} did not hold the active instance lock).",
                info.host_pid
            ),
            None,
        ));
    }

    if info.mode == RuntimeMode::Gui {
        return Err(AppError::coded(
            "GUI_INSTANCE_ACTIVE",
            format!(
                "GlassProxy Desktop GUI (PID {}) is running. Refusing to terminate the desktop app via `daemon stop`.",
                info.host_pid
            ),
            Some("Quit GlassProxy from its menu bar or tray icon instead.".into()),
        ));
    }

    // Write stop marker AND send SIGTERM on Unix so both platforms run full graceful ProxyGuard teardown.
    let marker = daemon_stop_signal_path(&paths.root_dir, info.host_pid);
    let _ = fs::write(&marker, b"stop\n");
    #[cfg(unix)]
    unsafe {
        libc::kill(info.host_pid as i32, libc::SIGTERM);
    }

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_pid_alive(info.host_pid) {
            let _ = fs::remove_file(&marker);
            remove_runtime_if_owner(&paths.runtime_path, info.host_pid);
            return Ok(info);
        }
        std::thread::sleep(Duration::from_millis(60));
    }

    Err(AppError::coded(
        "DAEMON_STOP_TIMEOUT",
        format!(
            "Timed out waiting for headless daemon (PID {}) to exit cleanly.",
            info.host_pid
        ),
        None,
    ))
}
