pub mod commands;
pub mod config;
pub mod error;
pub mod mobile;
pub mod platform;
pub mod proxy_guard;
pub mod sidecar;
pub mod tray;

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tracing::{error, warn};
use tracing_subscriber::EnvFilter;

use config::AppPaths;
use mobile::adb::AdbProxyGuard;
use platform::{default_cert_provider, default_network_provider, default_proxy_provider};
use proxy_guard::ProxyGuard;
use sidecar::process_guard::cleanup_stale_mitmproxy_artifacts;
use sidecar::{EngineCrashInfo, EngineManager};

/// OS kernel-managed single-instance lock (`<root_dir>/.glassproxy.instance.lock`).
/// Prevents two GlassProxy desktop instances from sharing the same data directory,
/// Android ADB proxy guard, and WireGuard keys simultaneously; automatically released
/// by the OS kernel on normal exit or crash.
struct AppInstanceLock(File);

impl Drop for AppInstanceLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn acquire_single_instance_lock(root_dir: &Path) -> Result<AppInstanceLock, std::io::Error> {
    std::fs::create_dir_all(root_dir)?;
    let lock_path = root_dir.join(".glassproxy.instance.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(AppInstanceLock(file)),
        Err(TryLockError::WouldBlock) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "Another GlassProxy instance is already running for this data directory.",
        )),
        Err(TryLockError::Error(err)) => Err(err),
    }
}

fn resolve_app_root(app: &tauri::App) -> PathBuf {
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("glass-proxy"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let app = tauri::Builder::default()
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

            app.manage(instance_lock);
            app.manage(paths);
            app.manage(proxy_guard);
            app.manage(adb_guard.clone());
            app.manage(cert_provider);
            app.manage(network_provider);
            app.manage(engine);
            app.manage(commands::export::ExportedFilesRegistry::default());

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

                if let Some(guard) = app_handle.try_state::<Arc<ProxyGuard>>() {
                    guard.restore_on_exit_best_effort();
                }
                if let Some(adb_g) = app_handle.try_state::<Arc<AdbProxyGuard>>() {
                    let g = adb_g.inner().clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        mobile::adb::restore_all_managed_devices(&g);
                    })
                    .await;
                }
                if let Some(eng) = app_handle.try_state::<EngineManager>() {
                    eng.shutdown_blocking();
                }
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
            // Order matters: restore system & Android proxies FIRST so user never loses connectivity
            if let Some(guard) = app_handle.try_state::<Arc<ProxyGuard>>() {
                guard.restore_on_exit_best_effort();
            }
            if let Some(adb_g) = app_handle.try_state::<Arc<AdbProxyGuard>>() {
                mobile::adb::restore_all_managed_devices(adb_g.inner());
            }
            if let Some(engine) = app_handle.try_state::<EngineManager>() {
                engine.shutdown_blocking();
            }
        }
        _ => {}
    });
}

#[cfg(test)]
mod instance_lock_tests {
    use super::*;

    #[test]
    fn single_instance_lock_blocks_second_holder_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!("glass-instance-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = acquire_single_instance_lock(&dir).expect("first instance acquires lock");
        assert!(
            acquire_single_instance_lock(&dir).is_err(),
            "second instance must be rejected while first lock is active"
        );
        drop(first);
        let second =
            acquire_single_instance_lock(&dir).expect("lock must release immediately on drop");
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
