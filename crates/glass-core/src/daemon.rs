use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::config::{
    normalize_upstream_proxy, AgentAccessMode, AppPaths, EngineLaunchOptions,
};
use crate::error::AppError;
use crate::instance_lock::acquire_single_instance_lock;
use crate::platform::default_proxy_provider;
use crate::proxy_guard::ProxyGuard;
use crate::runtime::{
    describe_runtime_conflict, read_runtime, remove_runtime_if_owner, RuntimeInfo, RuntimeMode,
};
use crate::sidecar::process_guard::{cleanup_stale_mitmproxy_artifacts, is_pid_alive};
use crate::sidecar::EngineManager;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonStartOptions {
    pub proxy_port: Option<u16>,
    pub listen_lan: Option<bool>,
    pub upstream_proxy: Option<String>,
    pub upstream_auth: Option<String>,
    pub system_proxy: bool,
    pub access_mode: Option<AgentAccessMode>,
    pub allow_cli_unredacted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum ReadyHandshakeFile {
    Ready { runtime: RuntimeInfo },
    Error { code: String, message: String },
}

fn daemon_stop_signal_path(root_dir: &Path, pid: u32) -> PathBuf {
    root_dir.join(format!(".daemon.stop.{pid}"))
}

fn write_ready_file(path: &Path, payload: &ReadyHandshakeFile) {
    let tmp = path.with_extension("tmp");
    if let Ok(raw) = serde_json::to_string(payload) {
        if fs::write(&tmp, raw).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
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
    let _instance_lock = acquire_single_instance_lock(&paths.root_dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AddrInUse {
            AppError::coded("INSTANCE_LOCKED", err.to_string(), None)
        } else {
            AppError::Io(err)
        }
    })?;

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
    if let Some(mode) = opts.access_mode {
        launch.agent_access_mode = mode;
    }
    if let Some(allow) = opts.allow_cli_unredacted {
        launch.allow_cli_unredacted = allow;
    }

    let engine = EngineManager::new(paths.clone(), None)?
        .with_runtime_mode(RuntimeMode::Headless)
        .with_persist_settings(false)
        .with_proxy_guard(proxy_guard.clone());

    let (crash_tx, mut crash_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let crash_guard = proxy_guard.clone();
    engine.set_crash_handler(move |info| {
        error!(pid = info.pid, message = %info.message, "Headless engine crashed; restoring OS proxy");
        crash_guard.restore_on_exit_best_effort();
        let _ = crash_tx.send(info.message);
    });

    let _conn = engine.start_or_get(Some(launch)).await?;

    if opts.system_proxy {
        if let Err(err) = engine.toggle_system_proxy(true).await {
            proxy_guard.restore_on_exit_best_effort();
            engine.shutdown_blocking();
            return Err(err);
        }
    }

    let runtime = read_runtime(&paths.runtime_path)?.ok_or_else(|| {
        AppError::engine("RUNTIME_WRITE_MISSING", "Headless daemon did not publish runtime.json")
    })?;

    if let Some(rf) = ready_file {
        write_ready_file(
            rf,
            &ReadyHandshakeFile::Ready {
                runtime: runtime.clone(),
            },
        );
    }

    info!(
        pid = runtime.host_pid,
        engine_pid = runtime.engine_pid,
        proxy = %format!("{}:{}", runtime.proxy_host, runtime.proxy_port),
        system_proxy = runtime.system_proxy_managed,
        "GlassProxy headless daemon ready"
    );

    let stop_marker = daemon_stop_signal_path(&paths.root_dir, std::process::id());
    let _ = fs::remove_file(&stop_marker);

    // Wait for graceful termination signal, cross-platform stop marker, or unexpected sidecar crash.
    let stop_marker_watch = stop_marker.clone();
    tokio::select! {
        _ = wait_for_termination_signal() => {}
        _ = wait_for_stop_marker(&stop_marker_watch) => {}
        crash_msg = crash_rx.recv() => {
            if let Some(msg) = crash_msg {
                warn!(message = %msg, "Headless daemon exiting after sidecar crash");
            }
        }
    }

    let _ = fs::remove_file(&stop_marker);
    proxy_guard.restore_on_exit_best_effort();
    engine.shutdown_blocking();
    remove_runtime_if_owner(&paths.runtime_path, std::process::id());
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

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sighup {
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

/// Spawn `glassproxy daemon _run` detached in the background and wait for confirmed readiness.
pub fn spawn_background_daemon(
    cli_exe: &Path,
    paths: &AppPaths,
    opts: &DaemonStartOptions,
    wait_timeout: Duration,
) -> Result<RuntimeInfo, AppError> {
    if let Some(conflict) = describe_runtime_conflict(&paths.runtime_path) {
        return Err(AppError::coded("INSTANCE_LOCKED", conflict, None));
    }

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
        cmd.arg("--upstream-auth").arg(auth);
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
                ReadyHandshakeFile::Ready { runtime } => Ok(runtime),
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
            let _ = child.kill();
            let _ = child.wait();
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

    if !is_pid_alive(info.host_pid) {
        remove_runtime_if_owner(&paths.runtime_path, info.host_pid);
        return Err(AppError::coded(
            "NOT_RUNNING",
            format!("Cleaned up stale runtime.json (PID {} was not running).", info.host_pid),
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
