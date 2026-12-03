pub mod commands;
pub mod config;
pub mod error;
pub mod mobile;
pub mod platform;
pub mod proxy_guard;
pub mod sidecar;
pub mod tray;

use std::path::PathBuf;
use std::sync::Arc;
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tracing::{error, warn};
use tracing_subscriber::EnvFilter;

use config::AppPaths;
use platform::{default_cert_provider, default_network_provider, default_proxy_provider};
use proxy_guard::ProxyGuard;
use sidecar::process_guard::cleanup_stale_mitmproxy_artifacts;
use sidecar::{EngineCrashInfo, EngineManager};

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

            let engine = EngineManager::new(paths.clone(), resource_dir)?
                .with_proxy_guard(proxy_guard.clone());

            // Event-driven sidecar crash protection: immediately restore OS proxy & notify frontend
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
                }
                let _ = crash_handle.emit("engine-crashed", info);
            });

            app.manage(paths);
            app.manage(proxy_guard);
            app.manage(cert_provider);
            app.manage(network_provider);
            app.manage(engine);
            app.manage(commands::export::ExportedFilesRegistry::default());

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
            commands::mobile::export_android_system_cert,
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
            // Order matters: restore system proxy FIRST so user never loses internet even briefly
            if let Some(guard) = app_handle.try_state::<Arc<ProxyGuard>>() {
                guard.restore_on_exit_best_effort();
            }
            if let Some(engine) = app_handle.try_state::<EngineManager>() {
                engine.shutdown_blocking();
            }
        }
        _ => {}
    });
}
