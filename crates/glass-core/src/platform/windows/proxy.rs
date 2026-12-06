use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};

use crate::error::AppError;
use crate::platform::{
    PlatformProxySnapshot, ProxyConflictDiagnostic, SystemProxyProvider, WindowsProxySnapshot,
};

pub struct WindowsProxyProvider;

const INTERNET_SETTINGS_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const DEFAULT_WIN_OVERRIDE: &str = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";

fn notify_wininet_proxy_changed() -> Result<(), AppError> {
    unsafe {
        let ok_changed = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        if ok_changed == 0 {
            return Err(AppError::Proxy(format!(
                "WinInet INTERNET_OPTION_SETTINGS_CHANGED failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let ok_refresh = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
        if ok_refresh == 0 {
            return Err(AppError::Proxy(format!(
                "WinInet INTERNET_OPTION_REFRESH failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn read_reg_optional<T: winreg::types::FromRegValue>(
    key: &RegKey,
    name: &str,
) -> Result<Option<T>, AppError> {
    match key.get_value::<T, _>(name) {
        Ok(val) => Ok(Some(val)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AppError::Proxy(format!(
            "Failed to read Windows registry value '{name}': {e}"
        ))),
    }
}

fn delete_reg_if_exists(key: &RegKey, name: &str) -> Result<(), AppError> {
    match key.delete_value(name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AppError::Proxy(format!(
            "Failed to delete Windows registry value '{name}': {e}"
        ))),
    }
}

impl SystemProxyProvider for WindowsProxyProvider {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn capture_snapshot(&self) -> Result<PlatformProxySnapshot, AppError> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(INTERNET_SETTINGS_PATH, KEY_READ)
            .map_err(|e| AppError::Proxy(format!("Failed to read Windows Internet Settings: {e}")))?;

        Ok(PlatformProxySnapshot::Windows(WindowsProxySnapshot {
            proxy_enable: read_reg_optional(&key, "ProxyEnable")?,
            proxy_server: read_reg_optional(&key, "ProxyServer")?,
            proxy_override: read_reg_optional(&key, "ProxyOverride")?,
            auto_config_url: read_reg_optional(&key, "AutoConfigURL")?,
        }))
    }

    fn enable_proxy(&self, host: &str, port: u16) -> Result<Vec<String>, AppError> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(INTERNET_SETTINGS_PATH, KEY_READ | KEY_WRITE)
            .map_err(|e| AppError::Proxy(format!("Failed to write Windows Internet Settings: {e}")))?;

        let server = format!("{host}:{port}");
        key.set_value("ProxyEnable", &1u32)
            .map_err(|e| AppError::Proxy(e.to_string()))?;
        key.set_value("ProxyServer", &server)
            .map_err(|e| AppError::Proxy(e.to_string()))?;
        key.set_value("ProxyOverride", &DEFAULT_WIN_OVERRIDE)
            .map_err(|e| AppError::Proxy(e.to_string()))?;

        notify_wininet_proxy_changed()?;
        Ok(vec!["Windows Internet Settings".to_string()])
    }

    fn restore_snapshot(&self, snapshot: &PlatformProxySnapshot) -> Result<(), AppError> {
        let PlatformProxySnapshot::Windows(snap) = snapshot else {
            return Err(AppError::Proxy("Mismatched platform snapshot for Windows".into()));
        };
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(INTERNET_SETTINGS_PATH, KEY_WRITE)
            .map_err(|e| AppError::Proxy(format!("Failed to restore Windows Internet Settings: {e}")))?;

        match snap.proxy_enable {
            Some(v) => key
                .set_value("ProxyEnable", &v)
                .map_err(|e| AppError::Proxy(e.to_string()))?,
            None => delete_reg_if_exists(&key, "ProxyEnable")?,
        }
        match &snap.proxy_server {
            Some(v) => key
                .set_value("ProxyServer", v)
                .map_err(|e| AppError::Proxy(e.to_string()))?,
            None => delete_reg_if_exists(&key, "ProxyServer")?,
        }
        match &snap.proxy_override {
            Some(v) => key
                .set_value("ProxyOverride", v)
                .map_err(|e| AppError::Proxy(e.to_string()))?,
            None => delete_reg_if_exists(&key, "ProxyOverride")?,
        }
        // Note: AutoConfigURL is intentionally untouched since enable_proxy never modifies it.

        notify_wininet_proxy_changed()?;
        Ok(())
    }

    fn is_pointing_to(&self, host: &str, port: u16) -> Result<bool, AppError> {
        let PlatformProxySnapshot::Windows(snap) = self.capture_snapshot()? else {
            return Ok(false);
        };
        let expected = format!("{host}:{port}");
        Ok(snap.proxy_enable == Some(1) && snap.proxy_server.as_deref() == Some(expected.as_str()))
    }

    fn snapshot_services(&self, _snapshot: &PlatformProxySnapshot) -> Vec<String> {
        vec!["Windows Internet Settings".to_string()]
    }

    fn diagnose_effectiveness(&self, host: &str, port: u16) -> ProxyConflictDiagnostic {
        let expected = format!("{host}:{port}");
        match self.capture_snapshot() {
            Ok(PlatformProxySnapshot::Windows(snap)) => {
                if snap.proxy_enable == Some(1)
                    && snap.proxy_server.as_deref() == Some(expected.as_str())
                {
                    ProxyConflictDiagnostic::ok(Some("Windows Internet Settings".into()), expected)
                } else if snap.proxy_enable == Some(1) {
                    let other = snap.proxy_server.unwrap_or_default();
                    ProxyConflictDiagnostic {
                        effective_globally: false,
                        conflict_kind: Some("overridden_by_other_proxy".to_string()),
                        primary_interface: Some("Windows Internet Settings".to_string()),
                        effective_proxy: Some(other.clone()),
                        summary: Some(format!(
                            "Windows System Proxy is currently overridden by {other}."
                        )),
                        suggestion: Some(
                            "Disable System Proxy in the conflicting proxy app or chain it via GlassProxy Upstream Proxy."
                                .to_string(),
                        ),
                    }
                } else {
                    ProxyConflictDiagnostic {
                        effective_globally: false,
                        conflict_kind: Some("inactive".to_string()),
                        primary_interface: Some("Windows Internet Settings".to_string()),
                        effective_proxy: None,
                        summary: Some("Windows ProxyEnable is currently disabled.".to_string()),
                        suggestion: Some("Toggle System Proxy off and back on.".to_string()),
                    }
                }
            }
            _ => ProxyConflictDiagnostic::ok(None, expected),
        }
    }
}
