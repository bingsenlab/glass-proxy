pub mod commands;
pub mod tray;

pub use glass_core::{config, error, instance_lock, mobile, platform, proxy_guard, sidecar};

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use tracing::{error, warn};
use tracing_subscriber::EnvFilter;

use config::AppPaths;
use error::AppError;
use glass_core::mcp::{McpEngineSource, McpHttpManager};
use instance_lock::{acquire_single_instance_lock, AppInstanceLock};
use mobile::adb::AdbProxyGuard;
use platform::{default_cert_provider, default_network_provider, default_proxy_provider};
use proxy_guard::{ExitRestoreOutcome, ProxyGuard};
use sidecar::process_guard::cleanup_stale_mitmproxy_artifacts;
use sidecar::{EngineCrashInfo, EngineManager};

/// Managed wrapper around `AppInstanceLock` so in-app updates can explicitly release
/// `.glassproxy.instance.lock` immediately before restarting into the new version,
/// and safely re-acquire it if an installer launch fails before exit.
pub struct ManagedInstanceLock(Mutex<Option<AppInstanceLock>>);

impl ManagedInstanceLock {
    pub fn new(lock: AppInstanceLock) -> Self {
        Self(Mutex::new(Some(lock)))
    }

    pub fn release(&self) {
        if let Ok(mut guard) = self.0.lock() {
            let _ = guard.take();
        }
    }

    pub fn is_held(&self) -> bool {
        self.0.lock().ok().is_some_and(|guard| guard.is_some())
    }

    pub fn ensure_held(&self) -> Result<(), AppError> {
        if self.is_held() {
            Ok(())
        } else {
            Err(AppError::Platform(
                "This GlassProxy window no longer holds the data-directory instance lock. Restart the engine or reopen GlassProxy."
                    .into(),
            ))
        }
    }

    pub fn reacquire(&self, root_dir: &Path) -> Result<(), AppError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| AppError::Platform("Instance lock mutex poisoned".into()))?;
        if guard.is_some() {
            return Ok(());
        }
        let lock = acquire_single_instance_lock(root_dir)?;
        *guard = Some(lock);
        Ok(())
    }
}

/// Recoverable runtime preparation right before installing a verified update:
/// 1. Restore OS System Proxy and ABORT immediately if restoration fails (keeping sidecar alive so
///    the host OS is never left pointing at a dead proxy port).
/// 2. Restore managed Android ADB devices WITHOUT setting `AdbProxyGuard.exiting = true`, so if
///    installation fails or is cancelled, ADB polling and recovery remain fully functional.
/// 3. Stop the Python sidecar to release listening ports and remove `runtime.json`.
///
/// NOTE: `ManagedInstanceLock` is intentionally kept held here; it is released only at the
/// irreversible exit/restart handoff (`finalize_runtime_for_update_exit`).
pub(crate) fn prepare_runtime_for_update_install(app_handle: &AppHandle) -> Result<(), AppError> {
    if let Some(guard) = app_handle.try_state::<Arc<ProxyGuard>>() {
        if let ExitRestoreOutcome::Failed(err) = guard.restore_on_exit_checked() {
            return Err(AppError::coded(
                "UPDATER_PROXY_RESTORE_FAILED",
                format!("Failed to restore OS System Proxy before updating: {err}"),
                Some(
                    "Your capture engine was kept running to prevent losing internet access. Disable System Proxy manually and retry."
                        .to_string(),
                ),
            ));
        }
    }
    if let Some(adb_g) = app_handle.try_state::<Arc<AdbProxyGuard>>() {
        mobile::adb::restore_managed_devices_for_route_change(adb_g.inner());
    }
    if let Some(mcp) = app_handle.try_state::<Arc<McpHttpManager>>() {
        mcp.stop_nonblocking();
    }
    if let Some(engine) = app_handle.try_state::<EngineManager>() {
        engine.shutdown_blocking();
    }
    Ok(())
}

/// Final irreversible lock/ADB handoff invoked immediately before process replacement
/// (`app.restart()` on macOS, or Windows `on_before_exit` right before `ShellExecuteW` + `exit(0)`).
pub(crate) fn finalize_runtime_for_update_exit(app_handle: &AppHandle, mark_adb_exiting: bool) {
    if mark_adb_exiting {
        if let Some(adb_g) = app_handle.try_state::<Arc<AdbProxyGuard>>() {
            adb_g.mark_exiting();
        }
    }
    if let Some(lock) = app_handle.try_state::<ManagedInstanceLock>() {
        lock.release();
    }
}

/// Idempotent, crash-safe exit sequence shared by OS signals, tray Quit, and `RunEvent::Exit`.
/// Order matters: restore OS & Android proxies FIRST so the user never loses connectivity,
/// stop the Python sidecar, then release the single-instance lock.
pub(crate) fn shutdown_runtime_for_exit(app_handle: &AppHandle) {
    if let Some(guard) = app_handle.try_state::<Arc<ProxyGuard>>() {
        guard.restore_on_exit_best_effort();
    }
    if let Some(adb_g) = app_handle.try_state::<Arc<AdbProxyGuard>>() {
        mobile::adb::restore_all_managed_devices(adb_g.inner());
    }
    if let Some(mcp) = app_handle.try_state::<Arc<McpHttpManager>>() {
        mcp.stop_nonblocking();
    }
    if let Some(engine) = app_handle.try_state::<EngineManager>() {
        engine.shutdown_blocking();
    }
    if let Some(lock) = app_handle.try_state::<ManagedInstanceLock>() {
        lock.release();
    }
}

fn resolve_app_root(app: &tauri::App) -> PathBuf {
    if let Ok(override_dir) = std::env::var("GLASSPROXY_DATA_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| config::default_app_root())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"))
        // Prevent tauri_plugin_updater debug logs from ever printing proxy URLs with credentials.
        .add_directive(
            "tauri_plugin_updater=info"
                .parse()
                .expect("valid tracing directive"),
        );
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let root = resolve_app_root(app);
            let instance_lock = acquire_single_instance_lock(&root)?;
            let paths = AppPaths::from_root(root)?;
            let resource_dir = app.path().resource_dir().ok();

            // Startup self-healing for any stale Redirector/socket left behind by power loss / SIGKILL
            cleanup_stale_mitmproxy_artifacts();

            let proxy_provider = default_proxy_provider();
            let cert_provider = default_cert_provider();
            let network_provider = default_network_provider();

            let proxy_guard = Arc::new(ProxyGuard::new(
                paths.proxy_guard_state_path.clone(),
                proxy_provider,
            ));
            if let Err(err) = proxy_guard.recover_if_dirty_on_boot() {
                warn!(error = %err, "Failed to auto-recover dirty system proxy state on startup");
            }
            let adb_guard = Arc::new(AdbProxyGuard::new(paths.adb_guard_state_path.clone()));

            let engine = EngineManager::new(paths.clone(), resource_dir)?
                .with_proxy_guard(proxy_guard.clone());
            let initial_opts = engine.current_options();
            let mcp_manager = Arc::new(McpHttpManager::new(
                McpEngineSource::Embedded {
                    engine: Arc::new(engine.clone()),
                    timeout: std::time::Duration::from_secs(30),
                },
                String::new(),
                initial_opts.mcp_lan_access_mode,
                initial_opts.mcp_lan_allow_unredacted,
            ));
            let mcp_event_handle = app.handle().clone();
            mcp_manager.set_event_callback(move |ev| {
                let _ = mcp_event_handle.emit("mcp-lan-event", ev);
            });

            // Event-driven sidecar crash protection: immediately restore OS proxy & Android ADB proxy
            let crash_handle = app.handle().clone();
            engine.set_crash_handler(move |mut info: EngineCrashInfo| {
                error!(pid = info.pid, message = %info.message, "Sidecar crashed; restoring OS proxy immediately");
                let has_newer_engine = crash_handle
                    .try_state::<EngineManager>()
                    .is_some_and(|eng| eng.current_connection().is_some());
                if !has_newer_engine {
                    if let Some(guard) = crash_handle.try_state::<Arc<ProxyGuard>>() {
                        info.proxy_restored = guard.restore_on_exit_best_effort();
                    }
                    if let Some(adb_g) = crash_handle.try_state::<Arc<AdbProxyGuard>>() {
                        let g = adb_g.inner().clone();
                        std::thread::spawn(move || {
                            mobile::adb::restore_managed_devices_for_route_change(&g);
                        });
                    }
                }
                let _ = crash_handle.emit("engine-crashed", info);
            });

            app.manage(ManagedInstanceLock::new(instance_lock));
            app.manage(paths);
            app.manage(proxy_guard);
            app.manage(adb_guard.clone());
            app.manage(cert_provider);
            app.manage(network_provider);
            app.manage(engine);
            app.manage(mcp_manager);
            app.manage(commands::export::ExportedFilesRegistry::default());
            app.manage(commands::updater::UpdaterState::default());

            // Lightweight background ADB watcher (handles `adbAutoReverse` when window is hidden in tray
            // and auto-recovers any `pending_restore` Android devices once reconnected).
            let watcher_handle = app.handle().clone();
            let watcher_guard = adb_guard;
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let auto_port = watcher_handle
                        .try_state::<EngineManager>()
                        .and_then(|eng| {
                            let conn = eng.current_connection()?;
                            let opts = eng.current_options();
                            (opts.adb_auto_reverse && conn.proxy_port > 0)
                                .then_some(conn.proxy_port)
                        });
                    if auto_port.is_none() && !watcher_guard.has_pending_restore() {
                        continue;
                    }
                    if watcher_guard.polled_within(std::time::Duration::from_secs(4)) {
                        continue;
                    }
                    let guard_c = watcher_guard.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        mobile::adb::list_adb_devices_with_sync(&guard_c, auto_port, false)
                    })
                    .await;
                }
            });

            match tray::init_tray(app) {
                Ok(tray_state) => {
                    app.manage(tray_state);
                }
                Err(err) => {
                    warn!(error = %err, "Failed to initialize system tray icon");
                }
            }

            // Graceful OS signal handler (SIGINT / SIGTERM / SIGHUP) so terminal Ctrl+C or window close
            // restores OS proxy and gracefully tears down LocalRedirector + mitmproxy before exiting.
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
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

                let shutdown_handle = app_handle.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    shutdown_runtime_for_exit(&shutdown_handle);
                })
                .await;
                app_handle.exit(0);
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::engine::get_engine_connection,
            commands::engine::restart_engine,
            commands::engine::test_upstream_proxy,
            commands::engine::get_app_settings,
            commands::engine::update_app_settings,
            commands::engine::update_agent_access,
            commands::engine::rotate_cli_token,
            commands::engine::install_cli_to_path,
            commands::agent::get_mcp_lan_status,
            commands::agent::get_mcp_lan_token,
            commands::agent::update_mcp_lan_config,
            commands::agent::rotate_mcp_lan_token,
            commands::agent::disconnect_mcp_lan_session,
            commands::agent::get_cli_install_status,
            commands::agent::get_skill_status,
            commands::agent::install_agent_skill,
            commands::agent::update_agent_skill,
            commands::proxy::get_system_proxy_status,
            commands::proxy::toggle_system_proxy,
            commands::cert::get_ca_cert_status,
            commands::cert::install_ca_cert,
            commands::cert::reveal_ca_cert,
            commands::cert::export_ca_bundle,
            commands::cert::import_ca_bundle,
            commands::cert::get_network_interfaces,
            commands::cert::open_network_extensions_settings,
            commands::mobile::list_ios_simulators,
            commands::mobile::install_cert_to_ios_simulator,
            commands::mobile::list_adb_devices,
            commands::mobile::adb_toggle_reverse,
            commands::mobile::adb_set_proxy,
            commands::mobile::adb_restore_proxy,
            commands::mobile::adb_connect_usb_proxy,
            commands::mobile::adb_disconnect_device,
            commands::mobile::adb_install_ca_cert,
            commands::mobile::export_android_system_cert,
            commands::mobile::set_wireguard_state,
            commands::mobile::export_wireguard_keys,
            commands::mobile::import_wireguard_keys,
            commands::window::get_platform_info,
            commands::window::set_window_theme,
            commands::window::open_data_dir,
            commands::export::save_flow_attachment,
            commands::export::reveal_exported_file,
            commands::updater::get_app_version,
            commands::updater::check_for_update,
            commands::updater::download_and_install_update,
            commands::updater::open_release_page,
            tray::sync_tray_state,
        ])
        .build(tauri::generate_context!())
        .expect("error while building GlassProxy application");

    app.run(|app_handle, event| match event {
        RunEvent::WindowEvent {
            label,
            event: WindowEvent::CloseRequested { api, .. },
            ..
        } if label == "main" => {
            let close_to_tray = app_handle
                .try_state::<EngineManager>()
                .is_some_and(|eng| eng.current_options().close_to_tray);
            if close_to_tray {
                api.prevent_close();
                if let Some(w) = app_handle.get_webview_window(&label) {
                    let _ = w.hide();
                }
            }
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } if !has_visible_windows => {
            tray::show_main_window(app_handle);
        }
        RunEvent::Exit => {
            shutdown_runtime_for_exit(app_handle);
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_instance_lock_reacquires_when_free_and_fails_when_contended() {
        let dir = std::env::temp_dir().join(format!(
            "gp-managed-lock-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let lock = acquire_single_instance_lock(&dir).expect("initial lock");
        let managed = ManagedInstanceLock::new(lock);
        assert!(managed.is_held());

        // Reacquire while already held is an idempotent no-op
        managed.reacquire(&dir).expect("idempotent reacquire");
        assert!(managed.is_held());

        // Release and verify ensure_held fails until reacquired
        managed.release();
        assert!(!managed.is_held());
        assert!(managed.ensure_held().is_err());
        managed.reacquire(&dir).expect("reacquire after free release");
        assert!(managed.is_held());
        assert!(managed.ensure_held().is_ok());

        // Release, let another instance hold the lock, and confirm reacquire fails cleanly
        managed.release();
        let competing = acquire_single_instance_lock(&dir).expect("competing holder");
        assert!(managed.reacquire(&dir).is_err());
        assert!(!managed.is_held());

        drop(competing);
        managed
            .reacquire(&dir)
            .expect("reacquire once competing holder drops");
        assert!(managed.is_held());

        managed.release();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
