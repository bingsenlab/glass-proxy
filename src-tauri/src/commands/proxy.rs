use std::sync::Arc;
use tauri::State;

use crate::error::AppError;
use crate::proxy_guard::{ProxyGuard, SystemProxyStatus};
use crate::sidecar::EngineManager;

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
) -> Result<SystemProxyStatus, AppError> {
    engine.toggle_system_proxy(enabled).await
}
