pub mod handshake;
pub mod process_guard;

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;
use tracing::{error, info, warn};

use crate::config::{resolve_dev_engine_dir, AppPaths, EngineLaunchOptions};
use crate::error::AppError;
use crate::proxy_guard::{ProxyGuard, SystemProxyStatus};
use handshake::{
    generate_session_token, parse_stdout_event, EngineConnectionInfo, EngineHealthResponse,
    SidecarHandshakeConfig, SidecarStdoutEvent, PROTOCOL_VERSION,
};
use process_guard::{
    cleanup_mitmproxy_artifacts_for_owner, cleanup_stale_mitmproxy_artifacts,
    configure_command_for_isolation, ProcessGuard,
};

const STDERR_TAIL_LINES: usize = 20;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineCrashInfo {
    pub generation: u64,
    pub pid: u32,
    pub proxy_restored: bool,
    pub message: String,
}

type CrashCallback = Arc<dyn Fn(EngineCrashInfo) + Send + Sync>;

struct RunningEngine {
    generation: u64,
    child: Child,
    // Kept open as the parent-liveness watchdog pipe; closing it asks Python to exit cleanly.
    stdin: Option<ChildStdin>,
    guard: ProcessGuard,
    expected_shutdown: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    connection: EngineConnectionInfo,
    /// Host-only per-launch token passed strictly over stdin and NEVER exposed to the WebView.
    host_token: String,
    options: EngineLaunchOptions,
}

/// RAII cleanup guard ensuring any spawned child process is killed and reaped on early handshake errors.
struct SpawnCleanupGuard {
    inner: Option<(Child, ProcessGuard, Arc<AtomicBool>)>,
}

impl SpawnCleanupGuard {
    fn new(child: Child, guard: ProcessGuard, expected_shutdown: Arc<AtomicBool>) -> Self {
        Self {
            inner: Some((child, guard, expected_shutdown)),
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        &mut self.inner.as_mut().expect("cleanup guard still armed").0
    }

    fn disarm(mut self) -> (Child, ProcessGuard, Arc<AtomicBool>) {
        self.inner.take().expect("cleanup guard already disarmed")
    }
}

impl Drop for SpawnCleanupGuard {
    fn drop(&mut self) {
        if let Some((mut child, guard, expected_shutdown)) = self.inner.take() {
            expected_shutdown.store(true, Ordering::SeqCst);
            guard.force_kill();
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub struct EngineManager {
    paths: AppPaths,
    resource_dir: Option<PathBuf>,
    proxy_guard: Option<Arc<ProxyGuard>>,
    state: Arc<Mutex<Option<RunningEngine>>>,
    persisted_options: Mutex<EngineLaunchOptions>,
    crash_handler: Arc<Mutex<Option<CrashCallback>>>,
    generation_seq: AtomicU64,
    /// Serializes concurrent startup/restart/proxy-toggle calls so proxy state & engine lifecycle never race.
    lifecycle_lock: AsyncMutex<()>,
    http_client: reqwest::Client,
}

impl EngineManager {
    pub fn new(paths: AppPaths, resource_dir: Option<PathBuf>) -> Result<Self, AppError> {
        // Critical: disable system proxy for loopback control plane checks so we never loop back through mitmproxy.
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let loaded_opts = EngineLaunchOptions::load_or_default(&paths.settings_path);
        Ok(Self {
            paths,
            resource_dir,
            proxy_guard: None,
            state: Arc::new(Mutex::new(None)),
            persisted_options: Mutex::new(loaded_opts),
            crash_handler: Arc::new(Mutex::new(None)),
            generation_seq: AtomicU64::new(1),
            lifecycle_lock: AsyncMutex::new(()),
            http_client,
        })
    }

    pub fn with_proxy_guard(mut self, proxy_guard: Arc<ProxyGuard>) -> Self {
        self.proxy_guard = Some(proxy_guard);
        self
    }

    /// Register a callback invoked immediately if the sidecar exits unexpectedly (e.g. crash/SIGKILL).
    pub fn set_crash_handler<F>(&self, handler: F)
    where
        F: Fn(EngineCrashInfo) + Send + Sync + 'static,
    {
        if let Ok(mut slot) = self.crash_handler.lock() {
            *slot = Some(Arc::new(handler));
        }
    }

    pub fn current_connection(&self) -> Option<EngineConnectionInfo> {
        let guard = self.state.lock().ok()?;
        guard.as_ref().map(|r| r.connection.clone())
    }

    pub(crate) fn current_host_credentials(&self) -> Option<(u64, EngineConnectionInfo, String)> {
        let guard = self.state.lock().ok()?;
        guard
            .as_ref()
            .map(|r| (r.generation, r.connection.clone(), r.host_token.clone()))
    }

    pub(crate) fn host_credentials_for_generation(
        &self,
        expected_generation: u64,
    ) -> Option<(EngineConnectionInfo, String)> {
        let guard = self.state.lock().ok()?;
        guard.as_ref().and_then(|r| {
            if r.generation == expected_generation {
                Some((r.connection.clone(), r.host_token.clone()))
            } else {
                None
            }
        })
    }

    fn current_generation_and_connection(&self) -> Option<(u64, EngineConnectionInfo)> {
        let guard = self.state.lock().ok()?;
        guard.as_ref().map(|r| (r.generation, r.connection.clone()))
    }

    fn is_generation_active(&self, generation: u64) -> bool {
        self.state
            .lock()
            .ok()
            .is_some_and(|slot| slot.as_ref().is_some_and(|r| r.generation == generation))
    }

    pub fn is_connection_port_live(&self, expected_generation: u64, expected_port: u16) -> bool {
        self.state.lock().ok().is_some_and(|slot| {
            slot.as_ref().is_some_and(|r| {
                r.generation == expected_generation && r.connection.proxy_port == expected_port
            })
        })
    }

    pub fn current_options(&self) -> EngineLaunchOptions {
        if let Ok(g) = self.state.lock() {
            if let Some(r) = g.as_ref() {
                return r.options.clone();
            }
        }
        self.persisted_options
            .lock()
            .map(|o| o.clone())
            .unwrap_or_default()
    }

    pub fn save_options_without_restart(
        &self,
        options: EngineLaunchOptions,
    ) -> Result<(), AppError> {
        if options.proxy_port > 0 {
            options.save_atomic(&self.paths.settings_path)?;
        }
        if let Ok(mut po) = self.persisted_options.lock() {
            *po = options.clone();
        }
        if let Ok(mut g) = self.state.lock() {
            if let Some(ref mut r) = *g {
                r.options = options;
            }
        }
        Ok(())
    }

    /// Toggle WireGuard on the running engine and persist `wireguard_enabled` / `wireguard_port`
    /// atomically under `lifecycle_lock` so toggles cannot race with restarts.
    pub async fn set_wireguard_and_persist(
        &self,
        enabled: bool,
        port: Option<u16>,
    ) -> Result<(bool, u16, EngineLaunchOptions, Option<String>), AppError> {
        if let Some(p) = port {
            if p == 0 {
                return Err(AppError::Config(
                    "WireGuard UDP port must be between 1 and 65535.".into(),
                ));
            }
        }
        let _lifecycle = self.lifecycle_lock.lock().await;
        let conn = self.current_connection().ok_or_else(|| {
            AppError::engine("ENGINE_NOT_RUNNING", "Capture engine is not running.")
        })?;

        let url = format!("{}/control/wireguard", conn.control_base_url);
        let payload = if let Some(p) = port {
            serde_json::json!({ "enabled": enabled, "port": p })
        } else {
            serde_json::json!({ "enabled": enabled })
        };

        let resp = match self
            .http_client
            .post(&url)
            .timeout(Duration::from_secs(12))
            .bearer_auth(&conn.session_token)
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                // If the HTTP response timed out or dropped after the sidecar applied the toggle,
                // reconcile live state from `/health` while still holding `lifecycle_lock`.
                if let Ok(health) = self.check_health(&conn).await {
                    let port_matches = !enabled || port.is_none_or(|p| health.wireguard_port == p);
                    if health.wireguard_enabled == enabled && port_matches {
                        let mut next_opts = self.current_options();
                        next_opts.wireguard_enabled = health.wireguard_enabled;
                        if health.wireguard_port > 0 {
                            next_opts.wireguard_port = health.wireguard_port;
                        }
                        let (effective_opts, save_err) =
                            match self.save_options_without_restart(next_opts.clone()) {
                                Ok(()) => (next_opts, None),
                                Err(save_e) => (self.current_options(), Some(save_e.to_string())),
                            };
                        return Ok((
                            health.wireguard_enabled,
                            health.wireguard_port,
                            effective_opts,
                            save_err,
                        ));
                    }
                }
                return Err(err.into());
            }
        };

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            let detail = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if text.trim().is_empty() {
                        format!("Engine returned HTTP {status}")
                    } else {
                        text.trim().to_string()
                    }
                });
            return Err(AppError::Platform(detail));
        }

        #[derive(serde::Deserialize)]
        struct WgResp {
            enabled: bool,
            port: u16,
        }
        let parsed: WgResp = resp.json().await.map_err(|e| {
            AppError::Platform(format!("Invalid WireGuard response from engine: {e}"))
        })?;

        let mut next_opts = self.current_options();
        next_opts.wireguard_enabled = parsed.enabled;
        if parsed.port > 0 {
            next_opts.wireguard_port = parsed.port;
        }
        let (effective_opts, save_err) = match self.save_options_without_restart(next_opts.clone()) {
            Ok(()) => (next_opts, None),
            Err(err) => {
                warn!(error = %err, "WireGuard toggled but failed to persist settings.json");
                (self.current_options(), Some(err.to_string()))
            }
        };

        Ok((parsed.enabled, parsed.port, effective_opts, save_err))
    }

    /// Atomically read `current_options()`, apply a settings mutation, and either restart or
    /// persist without restart — all serialized under `lifecycle_lock` so concurrent WireGuard
    /// toggles and settings updates can never overwrite each other's preferences.
    pub async fn apply_settings_update<F, R>(
        &self,
        mutate: F,
        before_restart: R,
    ) -> Result<(EngineLaunchOptions, bool, Option<EngineConnectionInfo>), AppError>
    where
        F: FnOnce(&EngineLaunchOptions) -> Result<(EngineLaunchOptions, bool), AppError>,
        R: FnOnce(&EngineLaunchOptions, &EngineLaunchOptions),
    {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let prev = self.current_options();
        let (next, needs_restart) = mutate(&prev)?;
        if needs_restart {
            before_restart(&prev, &next);
            let conn = self.restart_locked(next).await?;
            Ok((self.current_options(), true, Some(conn)))
        } else {
            self.save_options_without_restart(next.clone())?;
            Ok((next, false, None))
        }
    }

    pub async fn start_or_get(
        &self,
        options: Option<EngineLaunchOptions>,
    ) -> Result<EngineConnectionInfo, AppError> {
        let _lifecycle = self.lifecycle_lock.lock().await;

        if let Some(existing) = self.current_connection() {
            if options.is_none() && self.check_health(&existing).await.is_ok() {
                return Ok(existing);
            }
        }
        let opts = options.unwrap_or_else(|| self.current_options());
        self.restart_locked(opts).await
    }

    pub async fn restart(
        &self,
        options: EngineLaunchOptions,
    ) -> Result<EngineConnectionInfo, AppError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.restart_locked(options).await
    }

    /// Serialized System Proxy toggle coordinated with engine restarts and generation liveness checks.
    pub async fn toggle_system_proxy(&self, enabled: bool) -> Result<SystemProxyStatus, AppError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let guard = self.proxy_guard.as_ref().ok_or_else(|| {
            AppError::Proxy("System Proxy guard is not configured on EngineManager".into())
        })?;

        if !enabled {
            let fallback_port = self
                .current_connection()
                .map(|c| c.proxy_port)
                .unwrap_or_else(|| self.current_options().proxy_port);
            return guard.disable("127.0.0.1", fallback_port);
        }

        let (conn_gen, conn) = if let Some(pair) = self.current_generation_and_connection() {
            if self.check_health(&pair.1).await.is_ok() {
                pair
            } else {
                let opts = self.current_options();
                self.restart_locked_without_rebind(opts).await?
            }
        } else {
            let opts = self.current_options();
            self.restart_locked_without_rebind(opts).await?
        };

        // Always point local OS system proxy at 127.0.0.1 even when proxy listens on 0.0.0.0 for LAN
        let status = guard.enable("127.0.0.1", conn.proxy_port)?;

        // Re-verify the exact engine generation is still alive after enabling OS proxy.
        // Because `state` lock orders with the EOF watcher's removal before crash recovery,
        // this closes the enable-vs-crash race window completely.
        if !self.is_generation_active(conn_gen) {
            return match guard.disable("127.0.0.1", conn.proxy_port) {
                Ok(_) => Err(AppError::engine(
                    "ENGINE_STOPPED",
                    "Capture engine stopped while enabling System Proxy; original OS settings were restored.",
                )),
                Err(rb_err) => Err(AppError::engine(
                    "ENGINE_STOPPED",
                    format!(
                        "Capture engine stopped while enabling System Proxy, and restoring original OS settings failed: {rb_err}"
                    ),
                )),
            };
        }
        Ok(status)
    }

    async fn restart_locked(
        &self,
        options: EngineLaunchOptions,
    ) -> Result<EngineConnectionInfo, AppError> {
        let was_proxy_active = self.proxy_guard.as_ref().is_some_and(|g| g.is_active());
        if was_proxy_active {
            let guard = self.proxy_guard.as_ref().expect("proxy guard present");
            let current_port = self
                .current_connection()
                .map(|c| c.proxy_port)
                .unwrap_or_else(|| self.current_options().proxy_port);
            // Fail fast BEFORE stopping the currently healthy engine if OS proxy restore fails,
            // so the user never loses internet connectivity due to a partial restore + failed start.
            guard.disable("127.0.0.1", current_port)?;
        }

        let (conn_gen, info) = self.restart_locked_without_rebind(options).await?;

        if was_proxy_active {
            let guard = self.proxy_guard.as_ref().expect("proxy guard present");
            guard.enable("127.0.0.1", info.proxy_port).map_err(|err| {
                AppError::Proxy(format!(
                    "Capture engine restarted on port {}, but re-enabling System Proxy failed: {err}",
                    info.proxy_port
                ))
            })?;
            if !self.is_generation_active(conn_gen) {
                return match guard.disable("127.0.0.1", info.proxy_port) {
                    Ok(_) => Err(AppError::engine(
                        "ENGINE_STOPPED",
                        "New capture engine exited before System Proxy re-bind completed; original OS settings were restored.",
                    )),
                    Err(rb_err) => Err(AppError::engine(
                        "ENGINE_STOPPED",
                        format!(
                            "New capture engine exited before System Proxy re-bind completed, and restoring original OS settings failed: {rb_err}"
                        ),
                    )),
                };
            }
        }

        Ok(info)
    }

    async fn restart_locked_without_rebind(
        &self,
        options: EngineLaunchOptions,
    ) -> Result<(u64, EngineConnectionInfo), AppError> {
        self.shutdown_blocking();

        let generation = self.generation_seq.fetch_add(1, Ordering::SeqCst);
        let paths = self.paths.clone();
        let resource_dir = self.resource_dir.clone();
        let opts_clone = options.clone();
        let state_ref = self.state.clone();
        let crash_handler_ref = self.crash_handler.clone();

        // Spawn and perform blocking stdout Ready handshake on blocking pool
        let spawned = tokio::task::spawn_blocking(move || {
            Self::spawn_and_handshake(
                generation,
                &paths,
                resource_dir.as_deref(),
                opts_clone,
                state_ref,
                crash_handler_ref,
            )
        })
        .await
        .map_err(|e| AppError::engine("TASK_JOIN", format!("Sidecar spawn task failed: {e}")))??;

        // End-to-end health check with Bearer token over loopback HTTP
        let health = self.check_health(&spawned.connection).await;
        match health {
            Ok(h) => {
                let mut running = spawned;
                running.connection.mitmproxy_version = h.mitmproxy_version;
                running.connection.session_id = h.session_id;
                let info = running.connection.clone();
                let saved_opts = running.options.clone();

                // Atomically verify `exited == false` and publish into `self.state` under the
                // SAME mutex that the stdout EOF watcher acquires after setting `exited = true`.
                let publish_res = {
                    let mut slot = self.state.lock().map_err(|_| {
                        AppError::engine("LOCK_POISONED", "Engine state mutex poisoned")
                    })?;
                    if running.exited.load(Ordering::SeqCst) {
                        Err(running)
                    } else {
                        *slot = Some(running);
                        Ok(())
                    }
                };
                if let Err(dead_running) = publish_res {
                    Self::terminate_running(dead_running);
                    return Err(AppError::engine(
                        "EARLY_EXIT",
                        "Sidecar exited immediately after health check",
                    ));
                }

                if let Ok(mut po) = self.persisted_options.lock() {
                    *po = saved_opts.clone();
                }
                if saved_opts.proxy_port > 0 {
                    let _ = saved_opts.save_atomic(&self.paths.settings_path);
                }
                info!(
                    control_url = %info.control_base_url,
                    proxy = %format!("{}:{}", info.proxy_host, info.proxy_port),
                    upstream = ?info.upstream_proxy,
                    pid = info.engine_pid,
                    generation,
                    "GlassProxy engine sidecar ready"
                );
                Ok((generation, info))
            }
            Err(err) => {
                Self::terminate_running(spawned);
                Err(err)
            }
        }
    }

    async fn check_health(&self, conn: &EngineConnectionInfo) -> Result<EngineHealthResponse, AppError> {
        let url = format!("{}/health", conn.control_base_url);
        let resp = self
            .http_client
            .get(&url)
            .bearer_auth(&conn.session_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(AppError::engine(
                "HEALTH_FAILED",
                format!("Control plane health returned HTTP {}", resp.status()),
            ));
        }
        let body = resp.json::<EngineHealthResponse>().await?;
        if body.status != "ok" {
            return Err(AppError::engine(
                "HEALTH_NOT_OK",
                "Engine reported unhealthy status",
            ));
        }
        Ok(body)
    }

    pub fn shutdown_blocking(&self) {
        let running = {
            if let Ok(mut slot) = self.state.lock() {
                slot.take()
            } else {
                None
            }
        };
        if let Some(r) = running {
            let terminated_pid = r.child.id();
            Self::terminate_running(r);
            // Sweep only orphan Mitmproxy Redirector helpers and Unix sockets belonging to
            // the sidecar PID we just terminated (never touching unrelated files or other runs).
            cleanup_mitmproxy_artifacts_for_owner(terminated_pid);
        }
    }

    fn terminate_running(running: RunningEngine) {
        Self::terminate_running_bounded(
            running,
            Duration::from_millis(2500),
            Duration::from_millis(1000),
        );
    }

    fn terminate_running_bounded(
        mut running: RunningEngine,
        cooperative_wait: Duration,
        term_wait: Duration,
    ) {
        running.expected_shutdown.store(true, Ordering::SeqCst);

        // 1. Cooperative shutdown FIRST (stdin command + EOF) without killing the process group yet,
        //    so glass_engine has time to cleanly close Mitmproxy Redirector.app and flush SQLite WAL.
        if let Some(mut stdin) = running.stdin.take() {
            let _ = stdin.write_all(b"{\"command\":\"shutdown\"}\n");
            let _ = stdin.flush();
            drop(stdin);
        }

        // 2. Wait up to cooperative_wait (returns immediately on first poll if already dead)
        let cooperative_deadline = Instant::now() + cooperative_wait;
        loop {
            match running.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < cooperative_deadline => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                _ => break,
            }
        }

        // 3. Fallback: signal the process group gracefully and give it term_wait more
        warn!(
            pid = running.child.id(),
            "Sidecar did not exit via stdin shutdown; sending SIGTERM"
        );
        running.guard.terminate_gracefully();
        let term_deadline = Instant::now() + term_wait;
        loop {
            match running.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < term_deadline => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                _ => break,
            }
        }

        // 4. Final hard-kill entire process group / Windows job object (zero zombies)
        warn!(
            pid = running.child.id(),
            "Sidecar did not exit after SIGTERM; force killing process tree"
        );
        running.guard.force_kill();
        let _ = running.child.kill();
        let _ = running.child.wait();
    }

    fn build_engine_command(resource_dir: Option<&std::path::Path>) -> Result<Command, AppError> {
        // 1. Explicit override for testing / custom deployments
        if let Ok(bin) = std::env::var("GLASS_ENGINE_BIN") {
            return Ok(Command::new(bin));
        }

        // 2. Packaged onedir binary under resources/engine/
        if let Some(res_dir) = resource_dir {
            #[cfg(windows)]
            let packaged = res_dir.join("engine").join("glass-engine.exe");
            #[cfg(not(windows))]
            let packaged = res_dir.join("engine").join("glass-engine");

            if packaged.exists() {
                let mut cmd = Command::new(&packaged);
                if let Some(parent) = packaged.parent() {
                    cmd.current_dir(parent);
                }
                cmd.env_remove("PYTHONPATH").env_remove("PYTHONHOME");
                return Ok(cmd);
            }
        }

        // 3. Dev mode: directly invoke engine/.venv Python (avoids uv wrapper leaving orphan children)
        if let Some(engine_dir) = resolve_dev_engine_dir() {
            #[cfg(windows)]
            let venv_python = engine_dir.join(".venv").join("Scripts").join("python.exe");
            #[cfg(not(windows))]
            let venv_python = engine_dir.join(".venv").join("bin").join("python");

            if venv_python.exists() {
                let mut cmd = Command::new(venv_python);
                cmd.arg("-m").arg("glass_engine");
                cmd.current_dir(&engine_dir);
                cmd.env("PYTHONUNBUFFERED", "1");
                let src_dir = engine_dir.join("src");
                if src_dir.exists() {
                    cmd.env("PYTHONPATH", src_dir);
                }
                return Ok(cmd);
            }
        }

        Err(AppError::engine(
            "ENGINE_NOT_FOUND",
            "Could not locate GlassProxy Python engine (.venv/bin/python or bundled binary). Run `uv sync --project engine`.",
        ))
    }

    fn format_stderr_tail(stderr_tail: &Arc<Mutex<VecDeque<String>>>) -> String {
        let Ok(buf) = stderr_tail.lock() else {
            return String::new();
        };
        if buf.is_empty() {
            return String::new();
        }
        format!(
            " | stderr: {}",
            buf.iter().cloned().collect::<Vec<_>>().join(" ; ")
        )
    }

    fn spawn_and_handshake(
        generation: u64,
        paths: &AppPaths,
        resource_dir: Option<&std::path::Path>,
        options: EngineLaunchOptions,
        state_ref: Arc<Mutex<Option<RunningEngine>>>,
        crash_handler_ref: Arc<Mutex<Option<CrashCallback>>>,
    ) -> Result<RunningEngine, AppError> {
        let mut cmd = Self::build_engine_command(resource_dir)?;
        cmd.env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_command_for_isolation(&mut cmd);

        let child = cmd.spawn().map_err(|e| {
            AppError::engine("SPAWN_FAILED", format!("Failed to spawn Python sidecar: {e}"))
        })?;
        let child_pid = child.id();
        let guard = ProcessGuard::attach(&child);
        let expected_shutdown = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        // Automatically kills and reaps the spawned child if ANY early step returns Err.
        let mut cleanup = SpawnCleanupGuard::new(child, guard, expected_shutdown.clone());

        // Drain stderr continuously and retain recent tail lines for diagnostics if startup or runtime fails
        let stderr_tail: Arc<Mutex<VecDeque<String>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_TAIL_LINES)));
        if let Some(stderr) = cleanup.child_mut().stderr.take() {
            let tail_clone = stderr_tail.clone();
            std::thread::Builder::new()
                .name("glass-engine-stderr".to_string())
                .spawn(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines().map_while(Result::ok) {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            warn!(target: "glass_engine", "{trimmed}");
                            if let Ok(mut buf) = tail_clone.lock() {
                                if buf.len() >= STDERR_TAIL_LINES {
                                    buf.pop_front();
                                }
                                buf.push_back(trimmed.to_string());
                            }
                        }
                    }
                })
                .ok();
        }

        let token = generate_session_token();
        let host_token = generate_session_token();
        let handshake = SidecarHandshakeConfig {
            protocol_version: PROTOCOL_VERSION,
            parent_pid: std::process::id(),
            session_token: token.clone(),
            host_token: host_token.clone(),
            data_dir: paths.data_dir.to_string_lossy().to_string(),
            certs_dir: paths.certs_dir.to_string_lossy().to_string(),
            proxy_guard_state_path: paths.proxy_guard_state_path.to_string_lossy().to_string(),
            proxy_host: options.proxy_host().to_string(),
            proxy_port: options.proxy_port,
            upstream_proxy: options.upstream_proxy.clone(),
            upstream_auth: options.upstream_auth.clone(),
            stream_large_bodies: options.stream_large_bodies.clone(),
            blob_threshold_bytes: options.blob_threshold_bytes,
            max_sessions: options.max_sessions,
            max_storage_mb: options.max_storage_mb,
            wireguard_enabled: options.wireguard_enabled,
            wireguard_port: if options.wireguard_port == 0 {
                51820
            } else {
                options.wireguard_port
            },
            allowed_origins: vec![
                "http://localhost:1420".to_string(),
                "http://127.0.0.1:1420".to_string(),
                "tauri://localhost".to_string(),
                "http://tauri.localhost".to_string(),
                "https://tauri.localhost".to_string(),
            ],
        };

        let mut stdin = cleanup.child_mut().stdin.take().ok_or_else(|| {
            AppError::engine("STDIN_MISSING", "Sidecar stdin pipe was unavailable")
        })?;
        let payload = serde_json::to_string(&handshake)?;
        stdin.write_all(payload.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;

        let stdout = cleanup.child_mut().stdout.take().ok_or_else(|| {
            AppError::engine("STDOUT_MISSING", "Sidecar stdout pipe was unavailable")
        })?;

        // Read first non-empty line from stdout with a 15-second timeout, then keep watching stdout
        // EOF as a zero-overhead event-driven crash detector for the lifetime of the sidecar.
        let (tx, rx) = std::sync::mpsc::channel::<Result<String, std::io::Error>>();
        let expected_for_watch = expected_shutdown.clone();
        let exited_for_watch = exited.clone();
        let stderr_for_watch = stderr_tail.clone();
        std::thread::Builder::new()
            .name("glass-engine-stdout".to_string())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut first_line = String::new();
                loop {
                    first_line.clear();
                    match reader.read_line(&mut first_line) {
                        Ok(0) => {
                            let _ = tx.send(Ok(String::new()));
                            return;
                        }
                        Ok(_) if first_line.trim().is_empty() => continue,
                        Ok(_) => {
                            let _ = tx.send(Ok(first_line));
                            break;
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    }
                }

                // Keep draining stdout until EOF (process death or pipe break)
                let mut sink = String::new();
                while let Ok(n) = reader.read_line(&mut sink) {
                    if n == 0 {
                        break;
                    }
                    sink.clear();
                }

                // Mark exited BEFORE locking state so startup publish sees `exited == true` atomically.
                exited_for_watch.store(true, Ordering::SeqCst);
                if !expected_for_watch.load(Ordering::SeqCst) {
                    error!(
                        pid = child_pid,
                        generation,
                        "Python capture sidecar exited unexpectedly!"
                    );
                    let dead_child = if let Ok(mut slot) = state_ref.lock() {
                        if slot.as_ref().is_some_and(|r| r.generation == generation) {
                            slot.take()
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(dead) = dead_child {
                        // Use bounded termination (drop stdin watchdog -> try_wait -> SIGTERM -> SIGKILL)
                        // so a child that closes stdout without exiting never blocks crash recovery.
                        Self::terminate_running_bounded(
                            dead,
                            Duration::from_millis(400),
                            Duration::from_millis(600),
                        );
                    }
                    cleanup_stale_mitmproxy_artifacts();

                    let detail = Self::format_stderr_tail(&stderr_for_watch);
                    let cb = crash_handler_ref.lock().ok().and_then(|g| g.clone());
                    if let Some(handler) = cb {
                        handler(EngineCrashInfo {
                            generation,
                            pid: child_pid,
                            proxy_restored: false,
                            message: format!(
                                "Capture engine (PID {child_pid}) exited unexpectedly{detail}"
                            ),
                        });
                    }
                }
            })
            .map_err(|e| AppError::engine("THREAD_ERR", e.to_string()))?;

        let ready_line = match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(Ok(line)) if !line.trim().is_empty() => line,
            Ok(Ok(_)) => {
                std::thread::sleep(Duration::from_millis(50));
                let detail = Self::format_stderr_tail(&stderr_tail);
                return Err(AppError::engine(
                    "EARLY_EOF",
                    format!("Sidecar exited before reporting ready{detail}"),
                ));
            }
            Ok(Err(io_err)) => {
                return Err(AppError::Io(io_err));
            }
            Err(_) => {
                let detail = Self::format_stderr_tail(&stderr_tail);
                return Err(AppError::engine(
                    "READY_TIMEOUT",
                    format!("Timed out waiting 15s for mitmproxy sidecar to start{detail}"),
                ));
            }
        };

        let event = parse_stdout_event(&ready_line).map_err(|e| {
            let detail = Self::format_stderr_tail(&stderr_tail);
            AppError::engine(
                "BAD_HANDSHAKE",
                format!("Invalid sidecar stdout JSON ({e}): {ready_line}{detail}"),
            )
        })?;

        match event {
            SidecarStdoutEvent::Error { code, message } => Err(AppError::engine(code, message)),
            SidecarStdoutEvent::Ready {
                control_host,
                control_port,
                proxy_host,
                proxy_port,
                session_id,
                engine_pid,
                ..
            } => {
                let connection = EngineConnectionInfo {
                    generation,
                    status: "running".to_string(),
                    control_base_url: format!("http://{control_host}:{control_port}/api/v1"),
                    ws_url: format!("ws://{control_host}:{control_port}/api/v1/ws"),
                    session_token: token,
                    proxy_host,
                    proxy_port,
                    listen_lan: options.listen_lan,
                    upstream_proxy: options.upstream_proxy.clone(),
                    has_upstream_auth: options
                        .upstream_auth
                        .as_deref()
                        .is_some_and(|a| !a.trim().is_empty()),
                    session_id,
                    mitmproxy_version: String::new(),
                    engine_pid,
                };
                let (child, guard, expected_shutdown) = cleanup.disarm();
                Ok(RunningEngine {
                    generation,
                    child,
                    stdin: Some(stdin),
                    guard,
                    expected_shutdown,
                    exited,
                    connection,
                    host_token,
                    options,
                })
            }
        }
    }
}

impl Drop for EngineManager {
    fn drop(&mut self) {
        self.shutdown_blocking();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rust_sidecar_lifecycle_handshake_and_clean_shutdown() {
        let tmp = std::env::temp_dir().join(format!("glass-proxy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let paths = AppPaths::from_root(tmp.clone()).expect("temp paths");
        let mgr = EngineManager::new(paths, None).expect("manager");

        let opts = EngineLaunchOptions {
            proxy_port: 0, // ephemeral port so test never collides
            ..Default::default()
        };
        let conn = mgr.start_or_get(Some(opts)).await.expect("sidecar start");
        assert_eq!(conn.status, "running");
        assert!(!conn.mitmproxy_version.is_empty());
        assert!(conn.proxy_port > 0);
        let pid = conn.engine_pid;
        assert!(process_guard::is_pid_alive(pid));

        mgr.shutdown_blocking();
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !process_guard::is_pid_alive(pid),
            "sidecar pid {pid} leaked as zombie"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn concurrent_start_or_get_reuses_single_sidecar() {
        let tmp =
            std::env::temp_dir().join(format!("glass-proxy-race-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let paths = AppPaths::from_root(tmp.clone()).expect("temp paths");
        let mgr = EngineManager::new(paths, None).expect("manager");

        let seed_opts = EngineLaunchOptions {
            proxy_port: 0,
            ..Default::default()
        };
        let (r1, r2) = tokio::join!(mgr.start_or_get(Some(seed_opts)), mgr.start_or_get(None));
        let c1 = r1.expect("first concurrent start_or_get");
        let c2 = r2.expect("second concurrent start_or_get");
        assert_eq!(c1.engine_pid, c2.engine_pid);
        assert_eq!(c1.session_token, c2.session_token);
        assert_eq!(c1.control_base_url, c2.control_base_url);

        mgr.shutdown_blocking();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unexpected_sidecar_sigkill_triggers_crash_callback() {
        let tmp =
            std::env::temp_dir().join(format!("glass-proxy-crash-cb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let paths = AppPaths::from_root(tmp.clone()).expect("temp paths");
        let mgr = EngineManager::new(paths, None).expect("manager");

        let (tx, rx) = std::sync::mpsc::channel::<EngineCrashInfo>();
        mgr.set_crash_handler(move |info| {
            let _ = tx.send(info);
        });

        let opts = EngineLaunchOptions {
            proxy_port: 0,
            ..Default::default()
        };
        let conn = mgr.start_or_get(Some(opts)).await.expect("sidecar start");
        let pid = conn.engine_pid;

        // Simulate abrupt sidecar crash (SIGKILL)
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }

        let crash = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("expected crash handler to fire on SIGKILL");
        assert_eq!(crash.pid, pid);
        assert!(mgr.current_connection().is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
