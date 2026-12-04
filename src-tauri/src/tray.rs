use std::sync::Arc;

use serde::Deserialize;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Runtime, State, Wry};

use crate::error::AppError;
use crate::mobile::adb::AdbProxyGuard;
use crate::proxy_guard::ProxyGuard;
use crate::sidecar::EngineManager;

const MENU_ID_SHOW: &str = "tray_show";
const MENU_ID_PROXY: &str = "tray_system_proxy";
const MENU_ID_LOCAL: &str = "tray_local_capture";
const MENU_ID_RECORDING: &str = "tray_recording";
const MENU_ID_QUIT: &str = "tray_quit";

pub struct TrayState {
    show_item: MenuItem<Wry>,
    proxy_item: CheckMenuItem<Wry>,
    local_item: CheckMenuItem<Wry>,
    recording_item: CheckMenuItem<Wry>,
    quit_item: MenuItem<Wry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayLabels {
    pub show: String,
    pub system_proxy: String,
    pub local_capture: String,
    pub recording: String,
    pub quit: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncTrayStateArgs {
    pub system_proxy: bool,
    pub local_capture: bool,
    pub recording: bool,
    pub labels: Option<TrayLabels>,
}

pub fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn init_tray(app: &tauri::App) -> tauri::Result<TrayState> {
    let show_item = MenuItem::with_id(app, MENU_ID_SHOW, "Show GlassProxy", true, None::<&str>)?;
    let proxy_item =
        CheckMenuItem::with_id(app, MENU_ID_PROXY, "System Proxy", true, false, None::<&str>)?;
    let local_item =
        CheckMenuItem::with_id(app, MENU_ID_LOCAL, "Local Capture", true, false, None::<&str>)?;
    let recording_item =
        CheckMenuItem::with_id(app, MENU_ID_RECORDING, "Recording", true, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, MENU_ID_QUIT, "Quit GlassProxy", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &sep1,
            &proxy_item,
            &local_item,
            &recording_item,
            &sep2,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id("glass-tray")
        .menu(&menu)
        .tooltip("GlassProxy")
        .show_menu_on_left_click(cfg!(target_os = "macos"));

    #[cfg(target_os = "macos")]
    {
        if let Ok(tray_icon) =
            tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))
        {
            builder = builder.icon(tray_icon).icon_as_template(true);
        } else if let Some(icon) = app.default_window_icon().cloned() {
            builder = builder.icon(icon);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(icon) = app.default_window_icon().cloned() {
            builder = builder.icon(icon);
        }
    }

    builder
        .on_menu_event(|app_handle, event| match event.id.as_ref() {
            MENU_ID_SHOW => show_main_window(app_handle),
            MENU_ID_PROXY => {
                let _ = app_handle.emit("tray-action", "toggle_system_proxy");
            }
            MENU_ID_LOCAL => {
                let _ = app_handle.emit("tray-action", "toggle_local_capture");
            }
            MENU_ID_RECORDING => {
                let _ = app_handle.emit("tray-action", "toggle_recording");
            }
            MENU_ID_QUIT => {
                if let Some(guard) = app_handle.try_state::<Arc<ProxyGuard>>() {
                    guard.restore_on_exit_best_effort();
                }
                if let Some(adb_g) = app_handle.try_state::<Arc<AdbProxyGuard>>() {
                    crate::mobile::adb::restore_all_managed_devices(adb_g.inner());
                }
                if let Some(eng) = app_handle.try_state::<EngineManager>() {
                    eng.shutdown_blocking();
                }
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if !cfg!(target_os = "macos") {
                    show_main_window(tray.app_handle());
                }
            }
        })
        .build(app)?;

    Ok(TrayState {
        show_item,
        proxy_item,
        local_item,
        recording_item,
        quit_item,
    })
}

#[tauri::command]
pub fn sync_tray_state(
    tray: State<'_, TrayState>,
    args: SyncTrayStateArgs,
) -> Result<(), AppError> {
    let _ = tray.proxy_item.set_checked(args.system_proxy);
    let _ = tray.local_item.set_checked(args.local_capture);
    let _ = tray.recording_item.set_checked(args.recording);
    if let Some(labels) = args.labels {
        let _ = tray.show_item.set_text(labels.show);
        let _ = tray.proxy_item.set_text(labels.system_proxy);
        let _ = tray.local_item.set_text(labels.local_capture);
        let _ = tray.recording_item.set_text(labels.recording);
        let _ = tray.quit_item.set_text(labels.quit);
    }
    Ok(())
}
