use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};

use crate::commands::cert::{
    build_control_endpoint, ensure_confirmed, native_ui, parse_engine_error_response,
    read_bounded_file, sanitize_dialog_text, ConfirmLocale,
};
use crate::commands::engine::AppSettingsView;
use crate::commands::export::{
    allocate_unique_file_with_mode, parse_filename_from_content_disposition, ExportedFilesRegistry,
};
use crate::config::AppPaths;
use crate::error::AppError;
use crate::mobile::adb::AdbProxyGuard;
use crate::mobile::{
    adb, ios_sim, AdbCertPushResult, AdbDeviceList, AndroidCertExportResult, IosSimulatorList,
};
use crate::platform::CertProvider;
use crate::sidecar::EngineManager;

const MAX_WG_KEYS_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetWireGuardResult {
    pub enabled: bool,
    pub port: u16,
    pub settings: AppSettingsView,
    pub preference_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportWireGuardKeysResult {
    pub saved_path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub restricted_permissions: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ImportWireGuardKeysResult {
    pub imported: bool,
    pub server_public_key: String,
    pub client_public_key: String,
    pub enabled: bool,
    pub port: u16,
}

#[derive(Debug, Deserialize)]
struct WgIdentityResponse {
    server_public_key: String,
    client_public_key: String,
}

fn active_auto_reverse_port(engine: &EngineManager) -> Option<u16> {
    let conn = engine.current_connection()?;
    let opts = engine.current_options();
    if opts.adb_auto_reverse && conn.proxy_port > 0 {
        Some(conn.proxy_port)
    } else {
        None
    }
}

fn short_wg_key_preview(key: &str) -> String {
    let clean = sanitize_dialog_text(key, 64);
    if clean.len() <= 24 {
        clean
    } else {
        format!("{}...{}", &clean[..12], &clean[clean.len() - 8..])
    }
}

#[tauri::command]
pub async fn list_ios_simulators() -> Result<IosSimulatorList, AppError> {
    tokio::task::spawn_blocking(ios_sim::list_ios_simulators)
        .await
        .map_err(|e| AppError::Platform(format!("iOS Simulator query failed: {e}")))
}

#[tauri::command]
pub async fn install_cert_to_ios_simulator(
    udid: String,
    paths: State<'_, AppPaths>,
) -> Result<(), AppError> {
    let paths_cloned = paths.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cert_path =
            crate::commands::cert::ensure_public_cert_matches_authoritative(&paths_cloned)?;
        ios_sim::install_cert_to_simulator(&udid, &cert_path)
    })
    .await
    .map_err(|e| AppError::Cert(format!("iOS Simulator cert install task failed: {e}")))?
}

#[tauri::command]
pub async fn list_adb_devices(
    passive: Option<bool>,
    engine: State<'_, EngineManager>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
) -> Result<AdbDeviceList, AppError> {
    let guard = adb_guard.inner().clone();
    let auto_port = active_auto_reverse_port(&engine);
    let is_passive = passive.unwrap_or(false);
    tokio::task::spawn_blocking(move || adb::list_adb_devices_with_sync(&guard, auto_port, is_passive))
        .await
        .map_err(|e| AppError::Platform(format!("ADB device query failed: {e}")))
}

#[tauri::command]
pub async fn adb_toggle_reverse(
    serial: String,
    port: u16,
    enable: bool,
    engine: State<'_, EngineManager>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
) -> Result<AdbDeviceList, AppError> {
    let guard = adb_guard.inner().clone();
    let auto_port = if enable {
        active_auto_reverse_port(&engine)
    } else {
        None
    };
    tokio::task::spawn_blocking(move || {
        adb::adb_toggle_reverse_tracked(&serial, port, enable, &guard)?;
        Ok(adb::list_adb_devices_with_sync(&guard, auto_port, false))
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB reverse task failed: {e}")))?
}

#[tauri::command]
pub async fn adb_set_proxy(
    serial: String,
    proxy_addr: Option<String>,
    engine: State<'_, EngineManager>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
) -> Result<AdbDeviceList, AppError> {
    if proxy_addr.as_deref().is_some_and(|s| !s.trim().is_empty())
        && engine.current_connection().is_none()
    {
        return Err(AppError::engine(
            "ENGINE_NOT_RUNNING",
            "Capture engine is not running. Start the engine before setting Android proxy.",
        ));
    }
    let guard = adb_guard.inner().clone();
    let auto_port = active_auto_reverse_port(&engine);
    tokio::task::spawn_blocking(move || {
        let outcome = adb::adb_set_proxy_tracked(&serial, proxy_addr.as_deref(), &guard)?;
        let mut list = adb::list_adb_devices_with_sync(&guard, auto_port, false);
        list.proxy_outcome = Some(outcome);
        Ok(list)
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB proxy task failed: {e}")))?
}

#[tauri::command]
pub async fn adb_restore_proxy(
    serial: String,
    engine: State<'_, EngineManager>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
) -> Result<AdbDeviceList, AppError> {
    let guard = adb_guard.inner().clone();
    let auto_port = active_auto_reverse_port(&engine);
    tokio::task::spawn_blocking(move || {
        let outcome = adb::adb_restore_proxy_only(&serial, &guard)?;
        let mut list = adb::list_adb_devices_with_sync(&guard, auto_port, false);
        list.proxy_outcome = Some(outcome);
        Ok(list)
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB proxy restore task failed: {e}")))?
}

#[tauri::command]
pub async fn adb_connect_usb_proxy(
    serial: String,
    port: u16,
    engine: State<'_, EngineManager>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
) -> Result<AdbDeviceList, AppError> {
    let conn = engine.current_connection().ok_or_else(|| {
        AppError::engine(
            "ENGINE_NOT_RUNNING",
            "Capture engine is not running. Start the engine before routing Android USB traffic.",
        )
    })?;
    let effective_port = if conn.proxy_port > 0 { conn.proxy_port } else { port };
    let expected_gen = conn.generation;
    let guard = adb_guard.inner().clone();
    let serial_for_task = serial.clone();
    tokio::task::spawn_blocking(move || {
        adb::adb_connect_usb_proxy_tracked(&serial_for_task, effective_port, &guard)
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB USB capture task failed: {e}")))??;

    // Re-verify the exact engine generation & port are still active so a concurrent crash or
    // port switch never leaves the phone routed to a dead port.
    if !engine.is_connection_port_live(expected_gen, effective_port) {
        let guard_rb = adb_guard.inner().clone();
        let serial_rb = serial.clone();
        let _ = tokio::task::spawn_blocking(move || adb::adb_disconnect_device(&serial_rb, &guard_rb)).await;
        return Err(AppError::engine(
            "ENGINE_NOT_RUNNING",
            "Capture engine stopped or changed port while routing Android USB traffic; restored previous proxy.",
        ));
    }

    let guard_list = adb_guard.inner().clone();
    let auto_port = active_auto_reverse_port(&engine);
    tokio::task::spawn_blocking(move || adb::list_adb_devices_with_sync(&guard_list, auto_port, false))
        .await
        .map_err(|e| AppError::Platform(format!("ADB device query failed: {e}")))
}

#[tauri::command]
pub async fn adb_disconnect_device(
    serial: String,
    port: Option<u16>,
    adb_guard: State<'_, Arc<AdbProxyGuard>>,
) -> Result<AdbDeviceList, AppError> {
    let _ = port;
    let guard = adb_guard.inner().clone();
    tokio::task::spawn_blocking(move || {
        let outcome = adb::adb_disconnect_device(&serial, &guard)?;
        let mut list = adb::list_adb_devices_with_sync(&guard, None, false);
        list.proxy_outcome = Some(outcome);
        Ok(list)
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB disconnect task failed: {e}")))?
}

#[tauri::command]
pub async fn adb_install_ca_cert(
    serial: String,
    paths: State<'_, AppPaths>,
) -> Result<AdbCertPushResult, AppError> {
    let paths_cloned = paths.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cert_path =
            crate::commands::cert::ensure_public_cert_matches_authoritative(&paths_cloned)?;
        adb::adb_install_ca_cert(&serial, &cert_path)
    })
    .await
    .map_err(|e| AppError::Cert(format!("ADB CA install task failed: {e}")))?
}

#[tauri::command]
pub async fn export_android_system_cert(
    hash: String,
    reveal: Option<bool>,
    paths: State<'_, AppPaths>,
    cert_provider: State<'_, Arc<dyn CertProvider>>,
) -> Result<AndroidCertExportResult, AppError> {
    let paths_cloned = paths.inner().clone();
    let certs_dir = paths.certs_dir.clone();
    let provider = cert_provider.inner().clone();
    let should_reveal = reveal.unwrap_or(true);

    tokio::task::spawn_blocking(move || {
        let cert_path =
            crate::commands::cert::ensure_public_cert_matches_authoritative(&paths_cloned)?;
        let result = adb::export_android_system_cert(&cert_path, &certs_dir, &hash)?;
        if should_reveal {
            let _ = provider.reveal_cert(&PathBuf::from(&result.exported_path));
        }
        Ok(result)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Android system CA export task failed: {e}")))?
}

#[tauri::command]
pub async fn set_wireguard_state(
    enabled: bool,
    port: Option<u16>,
    engine: State<'_, EngineManager>,
    paths: State<'_, AppPaths>,
) -> Result<SetWireGuardResult, AppError> {
    let (actual_enabled, actual_port, saved_opts, preference_error) =
        engine.set_wireguard_and_persist(enabled, port).await?;
    Ok(SetWireGuardResult {
        enabled: actual_enabled,
        port: actual_port,
        settings: AppSettingsView::from_opts(&saved_opts, &paths),
        preference_error,
    })
}

#[tauri::command]
pub async fn export_wireguard_keys(
    app: AppHandle,
    engine: State<'_, EngineManager>,
    registry: State<'_, ExportedFilesRegistry>,
    locale: Option<String>,
) -> Result<ExportWireGuardKeysResult, AppError> {
    let target_dir = app.path().download_dir().map_err(|_| {
        AppError::Cert(
            "Unable to locate your system Downloads folder to save the WireGuard key backup.".into(),
        )
    })?;
    let (generation, conn, host_token) = engine
        .current_host_credentials()
        .ok_or_else(|| AppError::engine("ENGINE_NOT_RUNNING", "Capture engine is not running."))?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()?;

    let id_url = build_control_endpoint(&conn.control_base_url, &["wireguard", "keys", "identity"])?;
    let id_resp = client
        .get(id_url)
        .bearer_auth(&conn.session_token)
        .header("X-Glass-Host-Token", &host_token)
        .send()
        .await?;
    if !id_resp.status().is_success() {
        let status = id_resp.status();
        let text = id_resp.text().await.unwrap_or_default();
        return Err(parse_engine_error_response(status, &text));
    }
    let identity: WgIdentityResponse = id_resp
        .json()
        .await
        .map_err(|e| AppError::Cert(format!("Invalid WireGuard key identity response: {e}")))?;

    let parsed_locale = ConfirmLocale::parse(locale.as_deref());
    let downloads_display = sanitize_dialog_text(&target_dir.to_string_lossy(), 180);
    let srv_preview = short_wg_key_preview(&identity.server_public_key);
    let cli_preview = short_wg_key_preview(&identity.client_public_key);
    let (title, message, cancel_label, confirm_label) = match parsed_locale {
        ConfirmLocale::ZhCn => (
            "导出 WireGuard 隧道密钥 (.json)".to_string(),
            format!(
                "即将把包含本机 WireGuard 服务端与客户端私钥的 JSON 备份保存到下载目录：\n{downloads_display}\n\n服务端公钥：{srv_preview}\n客户端公钥：{cli_preview}\n\n导入到另一台信任的电脑后，手机无需重新扫码配置隧道。请妥善保管该文件，并在导入后及时清理。"
            ),
            "取消",
            "导出密钥",
        ),
        ConfirmLocale::En => (
            "Export WireGuard Tunnel Keys (.json)".to_string(),
            format!(
                "Save a JSON backup containing your WireGuard server and client private keys to:\n{downloads_display}\n\nServer Public Key: {srv_preview}\nClient Public Key: {cli_preview}\n\nImporting this on another trusted computer lets your phone reuse the same WireGuard tunnel without rescanning. Keep this file private and delete it after transfer."
            ),
            "Cancel",
            "Export Keys",
        ),
    };

    let approved = tokio::task::spawn_blocking(move || {
        native_ui::confirm_action(&title, &message, cancel_label, confirm_label)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Confirmation dialog task failed: {e}")))??;
    ensure_confirmed(approved, "WireGuard key export was cancelled.")?;

    let (conn, host_token) = engine.host_credentials_for_generation(generation).ok_or_else(|| {
        AppError::cert_coded(
            "engine_restarted",
            "Capture engine restarted while waiting for confirmation. Please retry export.",
        )
    })?;

    let export_url = build_control_endpoint(&conn.control_base_url, &["wireguard", "keys", "export"])?;
    let mut resp = client
        .post(export_url)
        .bearer_auth(&conn.session_token)
        .header("X-Glass-Host-Token", &host_token)
        .json(&serde_json::json!({
            "expected_server_public_key": identity.server_public_key,
            "expected_client_public_key": identity.client_public_key,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(parse_engine_error_response(status, &text));
    }

    let suggested = resp
        .headers()
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_filename_from_content_disposition)
        .unwrap_or_else(|| "glassproxy-wireguard-keys.json".to_string());

    let mut bytes = Vec::with_capacity(512);
    while let Some(chunk) = resp.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > MAX_WG_KEYS_BYTES {
            return Err(AppError::Cert(
                "Exported WireGuard key backup unexpectedly exceeds safety size limit.".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(AppError::Cert("Engine returned an empty WireGuard key backup.".into()));
    }

    let size_bytes = bytes.len() as u64;
    let (saved_path, final_name) =
        tokio::task::spawn_blocking(move || -> Result<(PathBuf, String), AppError> {
            fs::create_dir_all(&target_dir)?;
            let (path, name, mut file) =
                allocate_unique_file_with_mode(&target_dir, &suggested, Some(0o600))?;
            let write_res = file.write_all(&bytes).and_then(|()| file.sync_all());
            drop(file);
            if let Err(err) = write_res {
                let _ = fs::remove_file(&path);
                return Err(AppError::Io(err));
            }
            Ok((path, name))
        })
        .await
        .map_err(|e| AppError::Cert(format!("WireGuard key export task failed: {e}")))??;

    registry.record(saved_path.clone());
    Ok(ExportWireGuardKeysResult {
        saved_path: saved_path.to_string_lossy().to_string(),
        filename: final_name,
        size_bytes,
        restricted_permissions: cfg!(unix),
    })
}

#[tauri::command]
pub async fn import_wireguard_keys(
    app: AppHandle,
    engine: State<'_, EngineManager>,
    locale: Option<String>,
) -> Result<ImportWireGuardKeysResult, AppError> {
    let parsed_locale = ConfirmLocale::parse(locale.as_deref());
    let (generation, _, _) = engine
        .current_host_credentials()
        .ok_or_else(|| AppError::engine("ENGINE_NOT_RUNNING", "Capture engine is not running."))?;

    let (picker_title, picker_msg) = match parsed_locale {
        ConfirmLocale::ZhCn => (
            "选择 WireGuard 密钥备份文件",
            "请选择从另一台电脑导出的 WireGuard 密钥文件（.json 或 wireguard.conf）",
        ),
        ConfirmLocale::En => (
            "Choose WireGuard Key Backup",
            "Select a WireGuard key backup exported from another computer (.json or wireguard.conf)",
        ),
    };
    let selected = native_ui::pick_file(
        &app,
        picker_title,
        picker_msg,
        "WireGuard Key Backup",
        &["json", "conf"],
    )
    .await?;
    let Some(selected_path) = selected else {
        return Err(AppError::cert_coded(
            "user_cancelled",
            "WireGuard key import was cancelled.",
        ));
    };

    let raw_bytes = tokio::task::spawn_blocking(move || {
        read_bounded_file(&selected_path, MAX_WG_KEYS_BYTES, "WireGuard key file")
    })
    .await
    .map_err(|e| AppError::Cert(format!("Failed to read WireGuard key file: {e}")))??;
    let raw_text = String::from_utf8(raw_bytes).map_err(|_| {
        AppError::cert_coded(
            "invalid_format",
            "WireGuard key file must be a valid UTF-8 JSON file.",
        )
    })?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()?;

    let (conn, host_token) = engine.host_credentials_for_generation(generation).ok_or_else(|| {
        AppError::cert_coded(
            "engine_restarted",
            "Capture engine restarted while preparing import. Please retry.",
        )
    })?;
    let import_url = build_control_endpoint(&conn.control_base_url, &["wireguard", "keys", "import"])?;

    // Step 1: Dry-run validation via host-only endpoint
    let preview_resp = client
        .post(import_url.clone())
        .bearer_auth(&conn.session_token)
        .header("X-Glass-Host-Token", &host_token)
        .json(&serde_json::json!({
            "raw_text": raw_text,
            "dry_run": true,
        }))
        .send()
        .await?;
    if !preview_resp.status().is_success() {
        let status = preview_resp.status();
        let text = preview_resp.text().await.unwrap_or_default();
        return Err(parse_engine_error_response(status, &text));
    }
    let preview: ImportWireGuardKeysResult = preview_resp
        .json()
        .await
        .map_err(|e| AppError::Cert(format!("Invalid WireGuard preview response: {e}")))?;

    // Step 2: Explicit native OS confirmation displaying the validated public keys
    let srv_preview = short_wg_key_preview(&preview.server_public_key);
    let cli_preview = short_wg_key_preview(&preview.client_public_key);
    let (title, message, cancel_label, confirm_label) = match parsed_locale {
        ConfirmLocale::ZhCn => (
            "确认替换 WireGuard 隧道密钥？".to_string(),
            format!(
                "此操作将覆盖本机 WireGuard 服务端与客户端密钥；如果隧道当前正在运行，将立即热重载。\n\n新服务端公钥：{srv_preview}\n新客户端公钥：{cli_preview}\n\n仅在由你本人主动发起导入时点击确认。"
            ),
            "取消",
            "替换密钥",
        ),
        ConfirmLocale::En => (
            "Replace WireGuard Tunnel Keys?".to_string(),
            format!(
                "This will overwrite this computer's WireGuard server and client keys and hot-reload the tunnel if currently active.\n\nNew Server Public Key: {srv_preview}\nNew Client Public Key: {cli_preview}\n\nOnly proceed if you initiated this import."
            ),
            "Cancel",
            "Replace Keys",
        ),
    };
    let approved = tokio::task::spawn_blocking(move || {
        native_ui::confirm_action(&title, &message, cancel_label, confirm_label)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Confirmation dialog task failed: {e}")))??;
    ensure_confirmed(approved, "WireGuard key import was cancelled.")?;

    // Step 3: Re-verify engine generation and commit import with expected pubkeys
    let (conn, host_token) = engine.host_credentials_for_generation(generation).ok_or_else(|| {
        AppError::cert_coded(
            "engine_restarted",
            "Capture engine restarted while waiting for confirmation. Please retry import.",
        )
    })?;
    let commit_url = build_control_endpoint(&conn.control_base_url, &["wireguard", "keys", "import"])?;
    let commit_resp = client
        .post(commit_url)
        .bearer_auth(&conn.session_token)
        .header("X-Glass-Host-Token", &host_token)
        .json(&serde_json::json!({
            "raw_text": raw_text,
            "dry_run": false,
            "expected_server_public_key": preview.server_public_key,
            "expected_client_public_key": preview.client_public_key,
        }))
        .send()
        .await?;
    if !commit_resp.status().is_success() {
        let status = commit_resp.status();
        let text = commit_resp.text().await.unwrap_or_default();
        return Err(parse_engine_error_response(status, &text));
    }

    commit_resp
        .json::<ImportWireGuardKeysResult>()
        .await
        .map_err(|e| AppError::Cert(format!("Invalid WireGuard import response: {e}")))
}
