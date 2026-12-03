use std::path::PathBuf;
use std::sync::Arc;

use tauri::State;

use crate::config::AppPaths;
use crate::error::AppError;
use crate::mobile::{adb, ios_sim, AdbDeviceList, AndroidCertExportResult, IosSimulatorList};
use crate::platform::CertProvider;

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
        let cert_path = crate::commands::cert::ensure_public_cert_matches_authoritative(&paths_cloned)?;
        ios_sim::install_cert_to_simulator(&udid, &cert_path)
    })
    .await
    .map_err(|e| AppError::Cert(format!("iOS Simulator cert install task failed: {e}")))?
}

#[tauri::command]
pub async fn list_adb_devices() -> Result<AdbDeviceList, AppError> {
    tokio::task::spawn_blocking(adb::list_adb_devices)
        .await
        .map_err(|e| AppError::Platform(format!("ADB device query failed: {e}")))
}

#[tauri::command]
pub async fn adb_toggle_reverse(
    serial: String,
    port: u16,
    enable: bool,
) -> Result<AdbDeviceList, AppError> {
    tokio::task::spawn_blocking(move || {
        adb::adb_toggle_reverse(&serial, port, enable)?;
        Ok(adb::list_adb_devices())
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB reverse task failed: {e}")))?
}

#[tauri::command]
pub async fn adb_set_proxy(
    serial: String,
    proxy_addr: Option<String>,
) -> Result<AdbDeviceList, AppError> {
    tokio::task::spawn_blocking(move || {
        adb::adb_set_proxy(&serial, proxy_addr.as_deref())?;
        Ok(adb::list_adb_devices())
    })
    .await
    .map_err(|e| AppError::Platform(format!("ADB proxy task failed: {e}")))?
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
        let cert_path = crate::commands::cert::ensure_public_cert_matches_authoritative(&paths_cloned)?;
        let result = adb::export_android_system_cert(&cert_path, &certs_dir, &hash)?;
        if should_reveal {
            let _ = provider.reveal_cert(&PathBuf::from(&result.exported_path));
        }
        Ok(result)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Android system CA export task failed: {e}")))?
}
