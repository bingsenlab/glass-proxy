use std::sync::Arc;
use tauri::State;

use crate::commands::updater::UpdaterState;
use crate::error::AppError;
use crate::proxy_guard::{ProxyGuard, SystemProxyStatus};
use crate::sidecar::EngineManager;
use crate::ManagedInstanceLock;

#[tauri::command]
pub async fn get_system_proxy_status(
    proxy_guard: State<'_, Arc<ProxyGuard>>,
    engine: State<'_, EngineManager>,
) -> Result<SystemProxyStatus, AppError> {
    let port = engine
        .current_connection()
        .map(|c| c.proxy_port)
        .unwrap_or_else(|| engine.current_options().proxy_port);
    proxy_guard.status("127.0.0.1", port)
}

#[tauri::command]
pub async fn toggle_system_proxy(
    enabled: bool,
    engine: State<'_, EngineManager>,
    updater: State<'_, UpdaterState>,
    instance_lock: State<'_, ManagedInstanceLock>,
) -> Result<SystemProxyStatus, AppError> {
    if enabled {
        if updater.is_installing() {
            return Err(AppError::coded(
                "UPDATER_BUSY",
                "Cannot enable System Proxy while an update is being installed.".to_string(),
                None,
            ));
        }
        instance_lock.ensure_held()?;
    }
    engine.toggle_system_proxy(enabled).await
}
