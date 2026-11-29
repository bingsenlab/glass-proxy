use std::sync::Arc;

use serde::Serialize;
use tauri::State;

use crate::config::AppPaths;
use crate::error::AppError;
use crate::platform::{pem_cert_sha256_fingerprint, CertProvider, LanInterface, NetworkProvider};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaCertStatus {
    pub exists: bool,
    pub trusted: bool,
    pub cert_path: String,
    pub fingerprint_sha256: Option<String>,
    pub platform: String,
}

#[tauri::command]
pub async fn get_ca_cert_status(
    paths: State<'_, AppPaths>,
    cert_provider: State<'_, Arc<dyn CertProvider>>,
) -> Result<CaCertStatus, AppError> {
    let cert_path = paths.ca_cert_pem_path();
    let provider = cert_provider.inner().clone();

    tokio::task::spawn_blocking(move || {
        let exists = cert_path.exists();
        let fingerprint_sha256 = if exists {
            pem_cert_sha256_fingerprint(&cert_path).ok()
        } else {
            None
        };
        let trusted = if exists {
            provider.is_root_cert_trusted(&cert_path).unwrap_or(false)
        } else {
            false
        };

        Ok(CaCertStatus {
            exists,
            trusted,
            cert_path: cert_path.to_string_lossy().to_string(),
            fingerprint_sha256,
            platform: provider.platform_name().to_string(),
        })
    })
    .await
    .map_err(|e| AppError::Cert(format!("Certificate status task failed: {e}")))?
}

#[tauri::command]
pub async fn install_ca_cert(
    paths: State<'_, AppPaths>,
    cert_provider: State<'_, Arc<dyn CertProvider>>,
) -> Result<CaCertStatus, AppError> {
    let cert_path = paths.ca_cert_pem_path();
    let provider = cert_provider.inner().clone();

    tokio::task::spawn_blocking(move || provider.install_root_cert(&cert_path))
        .await
        .map_err(|e| AppError::Cert(format!("Certificate install task failed: {e}")))??;

    get_ca_cert_status(paths, cert_provider).await
}

#[tauri::command]
pub async fn reveal_ca_cert(
    paths: State<'_, AppPaths>,
    cert_provider: State<'_, Arc<dyn CertProvider>>,
) -> Result<(), AppError> {
    let cert_path = paths.ca_cert_pem_path();
    cert_provider.reveal_cert(&cert_path)
}

#[tauri::command]
pub async fn get_network_interfaces(
    network_provider: State<'_, Arc<dyn NetworkProvider>>,
) -> Result<Vec<LanInterface>, AppError> {
    let provider = network_provider.inner().clone();
    tokio::task::spawn_blocking(move || provider.list_physical_lan_ips())
        .await
        .map_err(|e| AppError::Platform(format!("Network interface query failed: {e}")))?
}

#[tauri::command]
pub async fn open_network_extensions_settings() -> Result<(), AppError> {
    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
            .status()?;
        if !status.success() {
            let _ = std::process::Command::new("/usr/bin/open")
                .arg("x-apple.systempreferences:com.apple.preference.security")
                .status();
        }
    }
    Ok(())
}
