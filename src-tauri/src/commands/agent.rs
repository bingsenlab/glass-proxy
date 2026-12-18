use std::sync::Arc;

use glass_core::config::{AgentAccessMode, AppPaths, LanMcpAccessMode};
use glass_core::doctor::{find_cli_in_path, is_cli_executable};
use glass_core::error::AppError;
use glass_core::mcp::{
    load_or_create_mcp_lan_secret, rotate_mcp_lan_secret, McpHttpManager, McpHttpStatus,
};
use glass_core::sidecar::EngineManager;
use glass_core::skill::{install_skill, skill_status, update_skill};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

use super::engine::AppSettingsView;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpLanTokenView {
    pub token: String,
    pub created_at_ms: u64,
    pub rotated_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateMcpLanConfigArgs {
    pub enabled: Option<bool>,
    pub port: Option<u16>,
    pub access_mode: Option<LanMcpAccessMode>,
    pub allow_unredacted: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateMcpLanConfigResponse {
    pub status: McpHttpStatus,
    pub settings: AppSettingsView,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateMcpLanTokenResponse {
    pub token: String,
    pub rotated_at_ms: u64,
    pub status: McpHttpStatus,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliInstallStatus {
    pub in_path: bool,
    pub path_resolved: Option<String>,
    pub installed_path: Option<String>,
    pub bundled_path: Option<String>,
    pub bundled_exists: bool,
    pub suggested_command: String,
}

/// Reconcile the live LAN MCP HTTP listener with current `EngineLaunchOptions`
/// (starting when both `mcp_lan_enabled` and `agent_access_mode != Off`, otherwise stopping).
/// Callers must either already hold `engine.lock_lifecycle()` or call `reconcile_mcp_lan_listener_locked`.
pub async fn reconcile_mcp_lan_listener(
    engine: &EngineManager,
    paths: &AppPaths,
    mcp: &McpHttpManager,
    allow_ephemeral_fallback: bool,
) -> Result<(), AppError> {
    let opts = engine.current_options();
    if opts.mcp_lan_enabled && opts.agent_access_mode != AgentAccessMode::Off {
        let secret = match load_or_create_mcp_lan_secret(&paths.mcp_lan_secret_path) {
            Ok(s) => s,
            Err(err) => {
                mcp.stop().await;
                return Err(err);
            }
        };
        mcp.update_policy(
            Some(secret.token),
            Some(opts.mcp_lan_access_mode),
            Some(opts.mcp_lan_allow_unredacted),
        );
        mcp.start("0.0.0.0", opts.mcp_lan_port, allow_ephemeral_fallback)
            .await?;
    } else {
        mcp.update_policy(
            None,
            Some(opts.mcp_lan_access_mode),
            Some(opts.mcp_lan_allow_unredacted),
        );
        mcp.stop().await;
    }
    Ok(())
}

/// Acquire `EngineManager`'s lifecycle lock before reconciling the LAN MCP listener so
/// concurrent settings/access updates cannot interleave stale state.
pub async fn reconcile_mcp_lan_listener_locked(
    engine: &EngineManager,
    paths: &AppPaths,
    mcp: &McpHttpManager,
    allow_ephemeral_fallback: bool,
) -> Result<(), AppError> {
    let _lifecycle = engine.lock_lifecycle().await;
    reconcile_mcp_lan_listener(engine, paths, mcp, allow_ephemeral_fallback).await
}

#[tauri::command]
pub async fn get_mcp_lan_status(
    engine: State<'_, EngineManager>,
    mcp: State<'_, Arc<McpHttpManager>>,
) -> Result<McpHttpStatus, AppError> {
    let opts = engine.current_options();
    Ok(mcp
        .status(opts.agent_access_mode, opts.mcp_lan_enabled, opts.mcp_lan_port)
        .await)
}

#[tauri::command]
pub async fn get_mcp_lan_token(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
) -> Result<McpLanTokenView, AppError> {
    let _lifecycle = engine.lock_lifecycle().await;
    let secret = load_or_create_mcp_lan_secret(&paths.mcp_lan_secret_path)?;
    Ok(McpLanTokenView {
        token: secret.token,
        created_at_ms: secret.created_at_ms,
        rotated_at_ms: secret.rotated_at_ms,
    })
}

#[tauri::command]
pub async fn update_mcp_lan_config(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
    mcp: State<'_, Arc<McpHttpManager>>,
    args: UpdateMcpLanConfigArgs,
) -> Result<UpdateMcpLanConfigResponse, AppError> {
    instance_lock.ensure_held()?;
    let _lifecycle = engine.lock_lifecycle().await;
    let prev = engine.current_options();
    let saved = engine.save_mcp_lan_options(
        args.enabled,
        args.port,
        args.access_mode,
        args.allow_unredacted,
    )?;

    if let Err(err) = reconcile_mcp_lan_listener(&engine, &paths, &mcp, false).await {
        // Roll back ONLY the 4 LAN MCP fields if the requested bind port failed so concurrent/other settings stay untouched.
        let _ = engine.save_mcp_lan_options(
            Some(prev.mcp_lan_enabled),
            Some(prev.mcp_lan_port),
            Some(prev.mcp_lan_access_mode),
            Some(prev.mcp_lan_allow_unredacted),
        );
        let _ = reconcile_mcp_lan_listener(&engine, &paths, &mcp, true).await;
        return Err(err);
    }

    let status = mcp
        .status(
            saved.agent_access_mode,
            saved.mcp_lan_enabled,
            saved.mcp_lan_port,
        )
        .await;
    Ok(UpdateMcpLanConfigResponse {
        status,
        settings: AppSettingsView::from_opts(&saved, &paths),
    })
}

#[tauri::command]
pub async fn rotate_mcp_lan_token(
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
    instance_lock: State<'_, crate::ManagedInstanceLock>,
    mcp: State<'_, Arc<McpHttpManager>>,
) -> Result<RotateMcpLanTokenResponse, AppError> {
    instance_lock.ensure_held()?;
    let _lifecycle = engine.lock_lifecycle().await;
    let secret = rotate_mcp_lan_secret(&paths.mcp_lan_secret_path)?;
    mcp.update_policy(Some(secret.token.clone()), None, None);
    let opts = engine.current_options();
    let status = mcp
        .status(opts.agent_access_mode, opts.mcp_lan_enabled, opts.mcp_lan_port)
        .await;
    Ok(RotateMcpLanTokenResponse {
        token: secret.token,
        rotated_at_ms: secret.rotated_at_ms,
        status,
    })
}

#[tauri::command]
pub async fn disconnect_mcp_lan_session(
    engine: State<'_, EngineManager>,
    mcp: State<'_, Arc<McpHttpManager>>,
    session_id: String,
) -> Result<McpHttpStatus, AppError> {
    mcp.disconnect_session(&session_id);
    let opts = engine.current_options();
    Ok(mcp
        .status(opts.agent_access_mode, opts.mcp_lan_enabled, opts.mcp_lan_port)
        .await)
}

// A GUI launched outside a shell can have a much narrower PATH.
#[cfg(unix)]
fn linked_cli(
    bundled: &std::path::Path,
    dirs: &[std::path::PathBuf],
) -> Option<std::path::PathBuf> {
    if !is_cli_executable(bundled) {
        return None;
    }
    let target = bundled.canonicalize().ok()?;
    dirs.iter()
        .map(|dir| dir.join("glassproxy"))
        .find(|link| link.is_symlink() && link.canonicalize().is_ok_and(|p| p == target))
}

#[cfg(windows)]
fn registered_cli(bundled: &std::path::Path) -> Option<std::path::PathBuf> {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let dir = bundled.parent()?.to_str()?;
    let path: String = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Environment")
        .ok()?
        .get_value("Path")
        .ok()?;
    path.split(';')
        .any(|entry| entry.trim().eq_ignore_ascii_case(dir))
        .then(|| bundled.to_path_buf())
}

#[tauri::command]
pub fn get_cli_install_status() -> CliInstallStatus {
    let path_resolved = find_cli_in_path();
    let in_path = path_resolved.is_some();

    #[cfg(windows)]
    let cli_name = "glassproxy.exe";
    #[cfg(not(windows))]
    let cli_name = "glassproxy";

    let bundled = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(cli_name)));
    let bundled_exists = bundled.as_deref().is_some_and(is_cli_executable);
    let installed_path = path_resolved.clone().or_else(|| {
        let binary = bundled.as_deref()?;
        #[cfg(unix)]
        return linked_cli(binary, &super::engine::cli_install_dirs());
        #[cfg(windows)]
        return bundled_exists.then(|| registered_cli(binary)).flatten();
    });

    let suggested_command = if in_path {
        "glassproxy".to_string()
    } else if bundled_exists {
        bundled
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "glassproxy".to_string())
    } else {
        "glassproxy".to_string()
    };

    CliInstallStatus {
        in_path,
        installed_path: installed_path.map(|p| p.to_string_lossy().to_string()),
        path_resolved: path_resolved.map(|p| p.to_string_lossy().to_string()),
        bundled_path: bundled.map(|p| p.to_string_lossy().to_string()),
        bundled_exists,
        suggested_command,
    }
}

#[tauri::command]
pub fn get_skill_status() -> Result<Value, AppError> {
    skill_status(None, None)
}

#[tauri::command]
pub fn install_agent_skill(target: String, force: Option<bool>) -> Result<Value, AppError> {
    install_skill(&target, None, force.unwrap_or(false))
}

#[tauri::command]
pub fn update_agent_skill(target: Option<String>, force: Option<bool>) -> Result<Value, AppError> {
    update_skill(target.as_deref(), None, force.unwrap_or(false))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn cli_link_is_detected_without_gui_path_only_while_valid() {
        let dir = std::env::temp_dir().join(format!("glass-cli-test-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let bundled = dir.join("bundled");
        let link = dir.join("glassproxy");
        let detect = || linked_cli(&bundled, std::slice::from_ref(&dir));
        std::fs::write(&bundled, b"test").unwrap();
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(detect(), None);
        symlink("bundled", &link).unwrap();
        assert_eq!(detect(), Some(link.clone()));
        assert_eq!(
            linked_cli(
                &std::env::current_exe().unwrap(),
                std::slice::from_ref(&dir)
            ),
            None
        );
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(detect(), None);
        std::fs::remove_file(&bundled).unwrap();
        assert_eq!(detect(), None);
        std::fs::remove_file(link).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
