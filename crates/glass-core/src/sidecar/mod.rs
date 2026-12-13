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

use crate::config::{
    resolve_dev_engine_dir, AgentAccessMode, AppPaths, EngineLaunchOptions, LanMcpAccessMode,
};
use crate::error::AppError;
use crate::proxy_guard::{ProxyGuard, SystemProxyStatus};
use crate::runtime::{
    now_epoch_ms, remove_runtime_if_owner, write_runtime_atomic, McpLanRuntimeInfo, RuntimeInfo,
    RuntimeMode, RUNTIME_SCHEMA_VERSION,
};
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
    /// Scoped per-launch (and hot-rotatable) token published to `runtime.json` when CLI access is enabled.
    cli_token: String,
    started_at_ms: u64,
    options: EngineLaunchOptions,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentAccessUpdateResult {
    pub agent_access_mode: AgentAccessMode,
    pub allow_cli_unredacted: bool,
    pub token_rotated: bool,
    pub disconnected_cli_ws: u64,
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

/// Ensures the managed sidecar shuts down ONLY when the final `EngineManager` clone is dropped.
struct EngineDropGuard {
    state: Arc<Mutex<Option<RunningEngine>>>,
    runtime_file_lock: Arc<Mutex<()>>,
    runtime_path: PathBuf,
}

impl Drop for EngineDropGuard {
    fn drop(&mut self) {
        EngineManager::shutdown_shared_blocking(
            &self.state,
            &self.runtime_file_lock,
            &self.runtime_path,
        );
    }
}

#[derive(Clone)]
pub struct EngineManager {
    paths: AppPaths,
    resource_dir: Option<PathBuf>,
    runtime_mode: RuntimeMode,
    persist_settings: bool,
    proxy_guard: Option<Arc<ProxyGuard>>,
    state: Arc<Mutex<Option<RunningEngine>>>,
    persisted_options: Arc<Mutex<EngineLaunchOptions>>,
    crash_handler: Arc<Mutex<Option<CrashCallback>>>,
    generation_seq: Arc<AtomicU64>,
    /// Serializes concurrent startup/restart/proxy-toggle calls so proxy state & engine lifecycle never race.
    lifecycle_lock: Arc<AsyncMutex<()>>,
    /// Serializes `runtime.json` write/remove operations across sync, shutdown, and crash watcher.
    runtime_file_lock: Arc<Mutex<()>>,
    /// Live LAN MCP HTTP listener metadata published into `runtime.json` (never contains secrets).
    mcp_lan_runtime: Arc<Mutex<Option<McpLanRuntimeInfo>>>,
    http_client: reqwest::Client,
    _drop_guard: Arc<EngineDropGuard>,
}

impl EngineManager {
    pub fn new(paths: AppPaths, resource_dir: Option<PathBuf>) -> Result<Self, AppError> {
        // Critical: disable system proxy for loopback control plane checks so we never loop back through mitmproxy.
        let http_client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        let loaded_opts = EngineLaunchOptions::load_or_default(&paths.settings_path);
        let state = Arc::new(Mutex::new(None));
        let runtime_file_lock = Arc::new(Mutex::new(()));
        let drop_guard = Arc::new(EngineDropGuard {
            state: state.clone(),
            runtime_file_lock: runtime_file_lock.clone(),
            runtime_path: paths.runtime_path.clone(),
        });
        Ok(Self {
            paths,
            resource_dir,
            runtime_mode: RuntimeMode::Gui,
            persist_settings: true,
            proxy_guard: None,
            state,
            persisted_options: Arc::new(Mutex::new(loaded_opts)),
            crash_handler: Arc::new(Mutex::new(None)),
            generation_seq: Arc::new(AtomicU64::new(1)),
            lifecycle_lock: Arc::new(AsyncMutex::new(())),
            runtime_file_lock,
            mcp_lan_runtime: Arc::new(Mutex::new(None)),
            http_client,
            _drop_guard: drop_guard,
        })
    }

    pub fn with_runtime_mode(mut self, mode: RuntimeMode) -> Self {
        self.runtime_mode = mode;
        self
    }

    pub fn with_persist_settings(mut self, persist: bool) -> Self {
        self.persist_settings = persist;
        self
    }

    pub fn with_proxy_guard(mut self, proxy_guard: Arc<ProxyGuard>) -> Self {
        self.proxy_guard = Some(proxy_guard);
        self
    }

    pub fn set_mcp_lan_runtime(&self, info: Option<McpLanRuntimeInfo>) {
        if let Ok(mut slot) = self.mcp_lan_runtime.lock() {
            *slot = info;
        }
        self.sync_runtime_file();
    }

    pub fn current_mcp_lan_runtime(&self) -> Option<McpLanRuntimeInfo> {
        self.mcp_lan_runtime.lock().ok().and_then(|g| g.clone())
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    /// Snapshot live `RuntimeInfo` + in-memory `cli_token` directly from the running engine.
    /// Used by embedded MCP servers (GUI / Headless Daemon) so they pick up engine restarts
    /// and token rotations automatically without polling `runtime.json`.
    pub fn current_runtime_and_cli_token(&self) -> Option<(RuntimeInfo, Option<String>)> {
        let slot = self.state.lock().ok()?;
        let r = slot.as_ref()?;
        let sys_proxy_managed = self.proxy_guard.as_ref().is_some_and(|g| g.is_active());
        let mcp_lan = self.current_mcp_lan_runtime();
        let cli_token = if r.options.agent_access_mode == AgentAccessMode::Off {
            None
        } else {
            Some(r.cli_token.clone())
        };
        let info = RuntimeInfo {
            schema_version: RUNTIME_SCHEMA_VERSION,
            protocol_version: PROTOCOL_VERSION,
            mode: self.runtime_mode,
            host_pid: std::process::id(),
            engine_pid: r.connection.engine_pid,
            generation: r.generation,
            started_at_ms: r.started_at_ms,
            control_base_url: r.connection.control_base_url.clone(),
            ws_url: r.connection.ws_url.clone(),
            proxy_host: r.connection.proxy_host.clone(),
            proxy_port: r.connection.proxy_port,
            system_proxy_managed: sys_proxy_managed,
            access_mode: r.options.agent_access_mode,
            allow_cli_unredacted: r.options.allow_cli_unredacted,
            cli_token: cli_token.clone(),
            mcp_lan,
        };
        Some((info, cli_token))
    }

    /// Acquire the engine lifecycle mutex to serialize config mutations & listener reconciliation.
    pub async fn lock_lifecycle(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.lifecycle_lock.clone().lock_owned().await
    }

    /// Notify the running Python control plane of the active local MCP HTTP port so SSRF /
    /// loopback-proxy guards block `compose` / `repeat` and proxied requests from looping into MCP itself.
    pub async fn notify_active_mcp_port(&self, mcp_port: u16) -> Result<(), AppError> {
        let Some((_, conn, host_token)) = self.current_host_credentials() else {
            return Ok(());
        };
        let url = format!("{}/host/agent-access", conn.control_base_url);
        let body = serde_json::json!({ "mcp_port": mcp_port });
        let resp = self
            .http_client
            .post(&url)
            .bearer_auth(&conn.session_token)
            .header("X-Glass-Host-Token", &host_token)
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            warn!(
                mcp_port,
                status = %status,
                body = %text,
                "Failed to register active MCP port with Python control plane"
            );
            return Err(AppError::Platform(format!(
                "Failed to register active MCP port {mcp_port} with control plane (HTTP {status}): {text}"
            )));
        }
        Ok(())
    }

    pub fn sync_runtime_file(&self) {
        let Ok(_rt_guard) = self.runtime_file_lock.lock() else {
            return;
        };
        let mcp_lan = self.current_mcp_lan_runtime();
        let info_opt = {
            let Ok(slot) = self.state.lock() else {
                return;
            };
            slot.as_ref().map(|r| {
                let sys_proxy_managed = self.proxy_guard.as_ref().is_some_and(|g| g.is_active());
                RuntimeInfo {
                    schema_version: RUNTIME_SCHEMA_VERSION,
                    protocol_version: PROTOCOL_VERSION,
                    mode: self.runtime_mode,
                    host_pid: std::process::id(),
                    engine_pid: r.connection.engine_pid,
                    generation: r.generation,
                    started_at_ms: r.started_at_ms,
                    control_base_url: r.connection.control_base_url.clone(),
                    ws_url: r.connection.ws_url.clone(),
                    proxy_host: r.connection.proxy_host.clone(),
                    proxy_port: r.connection.proxy_port,
                    system_proxy_managed: sys_proxy_managed,
                    access_mode: r.options.agent_access_mode,
                    allow_cli_unredacted: r.options.allow_cli_unredacted,
                    cli_token: if r.options.agent_access_mode == AgentAccessMode::Off {
                        None
                    } else {
                        Some(r.cli_token.clone())
                    },
                    mcp_lan: mcp_lan.clone(),
                }
            })
        };
        if let Some(info) = info_opt {
            if let Err(err) = write_runtime_atomic(&self.paths.runtime_path, &info) {
                warn!(error = %err, "Failed to write runtime.json");
            }
        } else {
            remove_runtime_if_owner(&self.paths.runtime_path, std::process::id());
        }
    }

    /// Hot-update CLI/Agent access mode, unredacted allowance, or rotate `cli_token` without restarting the engine.
    pub async fn update_agent_access(
        &self,
        access_mode: Option<AgentAccessMode>,
        allow_cli_unredacted: Option<bool>,
        rotate_token: bool,
    ) -> Result<AgentAccessUpdateResult, AppError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let prev_opts = self.current_options();
        let mut next_opts = prev_opts.clone();
        if let Some(mode) = access_mode {
            next_opts.agent_access_mode = mode;
        }
        if let Some(allow) = allow_cli_unredacted {
            next_opts.allow_cli_unredacted = allow;
        }
        // Always rotate `cli_token` when transitioning to Off so re-enabling later never revives old tokens.
        let effective_rotate = rotate_token
            || (next_opts.agent_access_mode == AgentAccessMode::Off
                && prev_opts.agent_access_mode != AgentAccessMode::Off);
        let new_cli_token = if effective_rotate {
            Some(generate_session_token())
        } else {
            None
        };

        let mut disconnected_cli_ws = 0u64;
        if let Some((_, conn, host_token)) = self.current_host_credentials() {
            let url = format!("{}/host/agent-access", conn.control_base_url);
            let mut body = serde_json::json!({
                "access_mode": next_opts.agent_access_mode.as_str(),
                "allow_cli_unredacted": next_opts.allow_cli_unredacted,
            });
            if let Some(ref tok) = new_cli_token {
                body["cli_token"] = serde_json::Value::String(tok.clone());
            }
            let resp = self
                .http_client
                .post(&url)
                .bearer_auth(&conn.session_token)
                .header("X-Glass-Host-Token", &host_token)
                .json(&body)
                .send()
                .await?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(AppError::Platform(format!(
                    "Failed to update agent access policy (HTTP {status}): {text}"
                )));
            }
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                disconnected_cli_ws = val
                    .get("disconnected_cli_ws")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
            }
        }

        if let Some(ref tok) = new_cli_token {
            if let Ok(mut slot) = self.state.lock() {
                if let Some(ref mut running) = *slot {
                    running.cli_token = tok.clone();
                }
            }
        }
        // Re-read current options under `lifecycle_lock` and merge ONLY agent access fields.
        let mut latest_opts = self.current_options();
        latest_opts.agent_access_mode = next_opts.agent_access_mode;
        latest_opts.allow_cli_unredacted = next_opts.allow_cli_unredacted;
        self.save_options_without_restart(latest_opts.clone())?;
        self.sync_runtime_file();

        Ok(AgentAccessUpdateResult {
            agent_access_mode: latest_opts.agent_access_mode,
            allow_cli_unredacted: latest_opts.allow_cli_unredacted,
            token_rotated: effective_rotate,
            disconnected_cli_ws,
        })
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

    pub fn current_host_credentials(&self) -> Option<(u64, EngineConnectionInfo, String)> {
        let guard = self.state.lock().ok()?;
        guard
            .as_ref()
            .map(|r| (r.generation, r.connection.clone(), r.host_token.clone()))
    }

    pub fn host_credentials_for_generation(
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

    /// Persist LAN MCP preferences without restarting the mitmproxy capture engine.
    pub fn save_mcp_lan_options(
        &self,
        enabled: Option<bool>,
        port: Option<u16>,
        access_mode: Option<LanMcpAccessMode>,
        allow_unredacted: Option<bool>,
    ) -> Result<EngineLaunchOptions, AppError> {
        let mut next = self.current_options();
        if let Some(en) = enabled {
            next.mcp_lan_enabled = en;
        }
        if let Some(p) = port {
            if p == 0 {
                return Err(AppError::Config(
                    "LAN MCP port must be between 1 and 65535.".into(),
                ));
            }
            next.mcp_lan_port = p;
        }
        if let Some(mode) = access_mode {
            next.mcp_lan_access_mode = mode;
        }
        if let Some(allow) = allow_unredacted {
            next.mcp_lan_allow_unredacted = allow;
        }
        self.save_options_without_restart(next.clone())?;
        Ok(next)
    }

    pub fn save_options_without_restart(
        &self,
        options: EngineLaunchOptions,
    ) -> Result<(), AppError> {
        if self.persist_settings && options.proxy_port > 0 {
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
            let res = guard.disable("127.0.0.1", fallback_port);
            self.sync_runtime_file();
            return res;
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
        self.sync_runtime_file();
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
            self.sync_runtime_file();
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
        let runtime_file_lock_ref = self.runtime_file_lock.clone();

        // Spawn and perform blocking stdout Ready handshake on blocking pool
        let spawned = tokio::task::spawn_blocking(move || {
            Self::spawn_and_handshake(
                generation,
                &paths,
                resource_dir.as_deref(),
                opts_clone,
                state_ref,
                crash_handler_ref,
                runtime_file_lock_ref,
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
                if self.persist_settings && saved_opts.proxy_port > 0 {
                    let _ = saved_opts.save_atomic(&self.paths.settings_path);
                }
                self.sync_runtime_file();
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
        Self::shutdown_shared_blocking(
            &self.state,
            &self.runtime_file_lock,
            &self.paths.runtime_path,
        );
    }

    fn shutdown_shared_blocking(
        state: &Arc<Mutex<Option<RunningEngine>>>,
        runtime_file_lock: &Arc<Mutex<()>>,
        runtime_path: &std::path::Path,
    ) {
        let running = {
            let _rt_guard = runtime_file_lock.lock().ok();
            let taken = if let Ok(mut slot) = state.lock() {
                slot.take()
            } else {
                None
            };
            remove_runtime_if_owner(runtime_path, std::process::id());
            taken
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

    fn candidate_packaged_engine_paths(
        resource_dir: Option<&std::path::Path>,
        current_exe: Option<&std::path::Path>,
    ) -> Vec<PathBuf> {
        let mut candidate_resource_dirs: Vec<PathBuf> = Vec::new();
        if let Some(res_dir) = resource_dir {
            candidate_resource_dirs.push(res_dir.to_path_buf());
        }
        if let Some(exe) = current_exe {
            let resolved = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
            if let Some(exe_dir) = resolved.parent() {
                // Windows Tauri v2 installs resources directly beside the binary (`<install>\engine\glass-engine.exe`).
                #[cfg(windows)]
                candidate_resource_dirs.push(exe_dir.to_path_buf());
                // Legacy / alternate `<install>/resources/engine/...`
                candidate_resource_dirs.push(exe_dir.join("resources"));
                // macOS `.app` bundle: `Contents/MacOS/glassproxy` -> `Contents/Resources/engine/glass-engine`
                if let Some(contents_dir) = exe_dir.parent() {
                    candidate_resource_dirs.push(contents_dir.join("Resources"));
                }
            }
        }
        candidate_resource_dirs
            .into_iter()
            .map(|res_dir| {
                #[cfg(windows)]
                {
                    res_dir.join("engine").join("glass-engine.exe")
                }
                #[cfg(not(windows))]
                {
                    res_dir.join("engine").join("glass-engine")
                }
            })
            .collect()
    }

    fn build_dev_venv_command() -> Option<Command> {
        let engine_dir = resolve_dev_engine_dir()?;
        #[cfg(windows)]
        let venv_python = engine_dir.join(".venv").join("Scripts").join("python.exe");
        #[cfg(not(windows))]
        let venv_python = engine_dir.join(".venv").join("bin").join("python");

        if !venv_python.exists() {
            return None;
        }
        let mut cmd = Command::new(venv_python);
        cmd.arg("-m").arg("glass_engine");
        cmd.current_dir(&engine_dir);
        cmd.env("PYTHONUNBUFFERED", "1");
        let src_dir = engine_dir.join("src");
        if src_dir.exists() {
            cmd.env("PYTHONPATH", src_dir);
        }
        Some(cmd)
    }

    fn build_engine_command(resource_dir: Option<&std::path::Path>) -> Result<Command, AppError> {
        // 1. Explicit override for testing / custom deployments
        if let Ok(bin) = std::env::var("GLASS_ENGINE_BIN") {
            return Ok(Command::new(bin));
        }

        // 2. In debug builds without an explicit resource_dir, prefer live workspace `.venv`
        //    so stale `tauri-build` copies in `target/debug/engine/` never shadow live Python code.
        #[cfg(debug_assertions)]
        if resource_dir.is_none() {
            if let Some(cmd) = Self::build_dev_venv_command() {
                return Ok(cmd);
            }
        }

        // 3. Packaged onedir binary under explicit resource_dir or relative to canonicalized current executable
        //    (e.g. macOS `/opt/homebrew/bin/glassproxy` -> `GlassProxy.app/Contents/Resources/engine/glass-engine`,
        //     Windows `<install>\glassproxy.exe` -> `<install>\engine\glass-engine.exe`)
        let current_exe = std::env::current_exe().ok();
        for packaged in Self::candidate_packaged_engine_paths(resource_dir, current_exe.as_deref())
        {
            if packaged.exists() {
                let mut cmd = Command::new(&packaged);
                if let Some(parent) = packaged.parent() {
                    cmd.current_dir(parent);
                }
                cmd.env_remove("PYTHONPATH").env_remove("PYTHONHOME");
                return Ok(cmd);
            }
        }

        // 4. Dev mode fallback (for release builds run inside a source checkout without bundled engine)
        if let Some(cmd) = Self::build_dev_venv_command() {
            return Ok(cmd);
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
        runtime_file_lock_ref: Arc<Mutex<()>>,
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
        let cli_token = generate_session_token();
        let handshake = SidecarHandshakeConfig {
            protocol_version: PROTOCOL_VERSION,
            parent_pid: std::process::id(),
            session_token: token.clone(),
            host_token: host_token.clone(),
            cli_token: cli_token.clone(),
            agent_access_mode: options.agent_access_mode.as_str().to_string(),
            allow_cli_unredacted: options.allow_cli_unredacted,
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
        let runtime_path_for_watch = paths.runtime_path.clone();
        let host_pid_for_watch = std::process::id();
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
                    let dead_child = {
                        let _rt_guard = runtime_file_lock_ref.lock().ok();
                        let taken = if let Ok(mut slot) = state_ref.lock() {
                            if slot.as_ref().is_some_and(|r| r.generation == generation) {
                                slot.take()
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if taken.is_some() {
                            remove_runtime_if_owner(&runtime_path_for_watch, host_pid_for_watch);
                        }
                        taken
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
                    cli_token,
                    started_at_ms: now_epoch_ms(),
                    options,
                })
            }
        }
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

    #[tokio::test]
    async fn runtime_file_attach_hot_access_update_and_token_rotation() {
        use crate::client::{EngineClient, RedactionQuery};

        let tmp = std::env::temp_dir().join(format!(
            "glass-proxy-m3-attach-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let paths = AppPaths::from_root(tmp.clone()).expect("temp paths");
        let _instance_lock =
            crate::instance_lock::acquire_single_instance_lock(&tmp).expect("instance lock");
        let mgr = EngineManager::new(paths.clone(), None)
            .expect("manager")
            .with_persist_settings(false);

        let opts = EngineLaunchOptions {
            proxy_port: 0,
            agent_access_mode: AgentAccessMode::Debug,
            allow_cli_unredacted: true,
            ..Default::default()
        };
        let conn = mgr.start_or_get(Some(opts)).await.expect("sidecar start");
        assert!(paths.runtime_path.exists(), "runtime.json must be published");

        // 1. Attach succeeds and debug endpoints work
        let client1 = EngineClient::attach(&paths, Duration::from_secs(5))
            .await
            .expect("attach to running engine");
        let health = client1.health().await.expect("health");
        assert_eq!(health.engine_pid, conn.engine_pid);
        assert_eq!(health.agent_access_mode, "debug");

        let mock_res = client1
            .add_ephemeral_mock(serde_json::json!({
                "url_pattern": "https://api.example.com/v1/test",
                "status_code": 201,
                "body_text": "{\"ok\":true}"
            }))
            .await
            .expect("add ephemeral mock in debug mode");
        assert!(mock_res["rule"]["ephemeral"].as_bool().unwrap_or(false));

        // 2. Hot-update to `read`, lock unredacted, and rotate token (zero restart)
        let upd = mgr
            .update_agent_access(Some(AgentAccessMode::Read), Some(false), true)
            .await
            .expect("hot update agent access");
        assert_eq!(upd.agent_access_mode, AgentAccessMode::Read);
        assert!(!upd.allow_cli_unredacted);
        assert!(upd.token_rotated);
        assert_eq!(
            mgr.current_connection().expect("still running").engine_pid,
            conn.engine_pid,
            "hot update must not restart sidecar"
        );

        // Old client token is rejected immediately
        let stale_err = client1.health().await.expect_err("rotated token rejected");
        assert_eq!(stale_err.code(), "UNAUTHORIZED");

        // Re-attach picks up rotated token; write is forbidden in read mode; unredacted blocked
        let client2 = EngineClient::attach(&paths, Duration::from_secs(5))
            .await
            .expect("re-attach with rotated token");
        let write_err = client2
            .clear_ephemeral_mocks()
            .await
            .expect_err("write must be rejected in read mode");
        assert_eq!(write_err.code(), "CLI_FORBIDDEN");
        let unred_err = client2
            .get_flow_detail(
                "missing",
                &RedactionQuery {
                    redact: Some(false),
                    reveal_headers: vec![],
                },
            )
            .await
            .expect_err("unredacted blocked");
        assert_eq!(unred_err.code(), "REDACTION_ENFORCED");

        // 3. Disable agent access -> runtime.json drops cli_token & auto-rotates token so re-enabling never revives old token
        let off_upd = mgr
            .update_agent_access(Some(AgentAccessMode::Off), None, false)
            .await
            .expect("disable access");
        assert!(off_upd.token_rotated);
        let off_err = EngineClient::attach(&paths, Duration::from_secs(5))
            .await
            .expect_err("attach disabled");
        assert_eq!(off_err.code(), "AGENT_ACCESS_DISABLED");

        mgr.update_agent_access(Some(AgentAccessMode::Debug), None, false)
            .await
            .expect("re-enable access");
        let old_tok_err = client2
            .health()
            .await
            .expect_err("old token must stay revoked after off -> debug cycle");
        assert_eq!(old_tok_err.code(), "UNAUTHORIZED");

        // 4. Shutdown removes runtime.json -> attach reports NOT_RUNNING
        mgr.shutdown_blocking();
        assert!(!paths.runtime_path.exists());
        let stopped_err = EngineClient::attach(&paths, Duration::from_secs(5))
            .await
            .expect_err("stopped");
        assert_eq!(stopped_err.code(), "NOT_RUNNING");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn packaged_engine_paths_resolve_symlinked_macos_bundle_and_sibling_dir() {
        let tmp = std::env::temp_dir().join(format!(
            "glass-pkg-path-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let macos_dir = tmp.join("GlassProxy.app").join("Contents").join("MacOS");
        let resources_engine_dir = tmp
            .join("GlassProxy.app")
            .join("Contents")
            .join("Resources")
            .join("engine");
        std::fs::create_dir_all(&macos_dir).unwrap();
        std::fs::create_dir_all(&resources_engine_dir).unwrap();
        let real_cli = macos_dir.join("glassproxy");
        std::fs::write(&real_cli, b"bin").unwrap();

        #[cfg(unix)]
        {
            let link_dir = tmp.join("homebrew-bin");
            std::fs::create_dir_all(&link_dir).unwrap();
            let symlink_cli = link_dir.join("glassproxy");
            std::os::unix::fs::symlink(&real_cli, &symlink_cli).unwrap();
            let candidates = EngineManager::candidate_packaged_engine_paths(None, Some(&symlink_cli));
            let expected_macos = std::fs::canonicalize(&resources_engine_dir)
                .unwrap()
                .join("glass-engine");
            assert!(
                candidates.contains(&expected_macos),
                "expected canonicalized macOS bundle engine path {expected_macos:?} in {candidates:?}"
            );
        }

        #[cfg(windows)]
        {
            let candidates = EngineManager::candidate_packaged_engine_paths(None, Some(&real_cli));
            let expected_sibling = std::fs::canonicalize(&macos_dir)
                .unwrap()
                .join("engine")
                .join("glass-engine.exe");
            assert!(
                candidates.contains(&expected_sibling),
                "expected sibling exe_dir/engine path {expected_sibling:?} in {candidates:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
