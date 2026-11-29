use serde::Serialize;
use tauri::{State, Theme, WebviewWindow};

use crate::config::AppPaths;
use crate::error::AppError;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub os: &'static str,
    pub overlay_titlebar: bool,
}

#[tauri::command]
pub fn get_platform_info() -> PlatformInfo {
    #[cfg(target_os = "macos")]
    {
        PlatformInfo {
            os: "macos",
            overlay_titlebar: true,
        }
    }
    #[cfg(target_os = "windows")]
    {
        PlatformInfo {
            os: "windows",
            overlay_titlebar: false,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        PlatformInfo {
            os: "linux",
            overlay_titlebar: false,
        }
    }
}

#[tauri::command]
pub fn set_window_theme(window: WebviewWindow, theme: String) -> Result<(), AppError> {
    let target = match theme.trim().to_ascii_lowercase().as_str() {
        "dark" => Some(Theme::Dark),
        "light" => Some(Theme::Light),
        "system" | "" => None,
        other => {
            return Err(AppError::Config(format!(
                "Unsupported theme '{other}'. Expected 'system', 'light', or 'dark'."
            )));
        }
    };
    window
        .set_theme(target)
        .map_err(|e| AppError::Platform(format!("Failed to update window theme: {e}")))
}

#[tauri::command]
pub fn open_data_dir(paths: State<'_, AppPaths>) -> Result<(), AppError> {
    let target = &paths.root_dir;
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(target)
            .spawn()
            .map_err(|e| AppError::Platform(format!("Failed to open data directory: {e}")))?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(target)
            .spawn()
            .map_err(|e| AppError::Platform(format!("Failed to open data directory: {e}")))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| AppError::Platform(format!("Failed to open data directory: {e}")))?;
        Ok(())
    }
}
