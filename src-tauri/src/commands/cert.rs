use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use url::Url;

use crate::commands::export::{
    allocate_unique_file_with_mode, parse_filename_from_content_disposition, ExportedFilesRegistry,
};
use crate::config::AppPaths;
use crate::error::AppError;
use crate::platform::{pem_cert_sha256_fingerprint, CertProvider, LanInterface, NetworkProvider};
use crate::sidecar::handshake::generate_session_token;
use crate::sidecar::EngineManager;

const MIN_CA_EXPORT_PASSWORD_LEN: usize = 4;
const MAX_CA_EXPORT_PASSWORD_LEN: usize = 256;
const MAX_CA_EXPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CA_IMPORT_BYTES: usize = 1024 * 1024;
const MAX_IMPORT_PASSWORD_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaCertStatus {
    pub exists: bool,
    pub trusted: bool,
    pub cert_path: String,
    pub fingerprint_sha256: Option<String>,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportCaBundleResult {
    pub saved_path: String,
    pub filename: String,
    pub size_bytes: u64,
    pub restricted_permissions: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ImportCaBundleResult {
    pub imported: bool,
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmLocale {
    En,
    ZhCn,
}

impl ConfirmLocale {
    pub(crate) fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("zh-CN" | "zh" | "zh-Hans") => Self::ZhCn,
            _ => Self::En,
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod native_ui {
    use std::ffi::{c_char, c_void, CStr};
    use std::path::PathBuf;
    use std::ptr;

    use tauri::AppHandle;

    use crate::error::AppError;

    type CFAllocatorRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFUserNotificationRef = *const c_void;
    type CFOptionFlags = usize;
    type CFIndex = isize;
    type CFTimeInterval = f64;
    type CFStringEncoding = u32;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const K_CF_USER_NOTIFICATION_CAUTION_ALERT_LEVEL: CFOptionFlags = 2;
    const K_CF_USER_NOTIFICATION_DEFAULT_RESPONSE: CFOptionFlags = 0;
    const K_CF_USER_NOTIFICATION_ALTERNATE_RESPONSE: CFOptionFlags = 1;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        static kCFTypeArrayCallBacks: c_void;
        static kCFUserNotificationAlertHeaderKey: CFStringRef;
        static kCFUserNotificationAlertMessageKey: CFStringRef;
        static kCFUserNotificationDefaultButtonTitleKey: CFStringRef;
        static kCFUserNotificationAlternateButtonTitleKey: CFStringRef;
        static kCFUserNotificationTextFieldTitlesKey: CFStringRef;
        static kCFUserNotificationTextFieldValuesKey: CFStringRef;

        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: CFStringEncoding,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(
            length: CFIndex,
            encoding: CFStringEncoding,
        ) -> CFIndex;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: CFStringEncoding,
        ) -> u8;
        fn CFArrayCreate(
            allocator: CFAllocatorRef,
            values: *const CFTypeRef,
            num_values: CFIndex,
            callbacks: *const c_void,
        ) -> CFArrayRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFUserNotificationCreate(
            allocator: CFAllocatorRef,
            timeout: CFTimeInterval,
            flags: CFOptionFlags,
            error: *mut i32,
            dictionary: CFDictionaryRef,
        ) -> CFUserNotificationRef;
        fn CFUserNotificationReceiveResponse(
            user_notification: CFUserNotificationRef,
            timeout: CFTimeInterval,
            response_flags: *mut CFOptionFlags,
        ) -> i32;
        fn CFUserNotificationGetResponseValue(
            user_notification: CFUserNotificationRef,
            key: CFStringRef,
            idx: CFIndex,
        ) -> CFStringRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "objc", kind = "dylib")]
    #[link(name = "AppKit", kind = "framework")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *const c_void;
        fn sel_registerName(name: *const c_char) -> *const c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    pub(super) struct CfOwned(CFTypeRef);

    impl CfOwned {
        pub(super) fn string(s: &str) -> Result<Self, AppError> {
            let ptr = unsafe {
                CFStringCreateWithBytes(
                    ptr::null(),
                    s.as_ptr(),
                    s.len() as CFIndex,
                    K_CF_STRING_ENCODING_UTF8,
                    0,
                )
            };
            if ptr.is_null() {
                return Err(AppError::Platform(
                    "Failed to allocate CoreFoundation string.".into(),
                ));
            }
            Ok(Self(ptr))
        }

        pub(super) fn array(items: &[&CfOwned]) -> Result<Self, AppError> {
            let raw: Vec<CFTypeRef> = items.iter().map(|it| it.as_raw()).collect();
            let ptr = unsafe {
                CFArrayCreate(
                    ptr::null(),
                    raw.as_ptr(),
                    raw.len() as CFIndex,
                    ptr::addr_of!(kCFTypeArrayCallBacks),
                )
            };
            if ptr.is_null() {
                return Err(AppError::Platform(
                    "Failed to allocate CoreFoundation array.".into(),
                ));
            }
            Ok(Self(ptr))
        }

        fn dict(keys: &[CFTypeRef], values: &[CFTypeRef]) -> Result<Self, AppError> {
            debug_assert_eq!(keys.len(), values.len());
            let ptr = unsafe {
                CFDictionaryCreate(
                    ptr::null(),
                    keys.as_ptr(),
                    values.as_ptr(),
                    keys.len() as CFIndex,
                    ptr::addr_of!(kCFTypeDictionaryKeyCallBacks),
                    ptr::addr_of!(kCFTypeDictionaryValueCallBacks),
                )
            };
            if ptr.is_null() {
                return Err(AppError::Platform(
                    "Failed to allocate CoreFoundation dictionary.".into(),
                ));
            }
            Ok(Self(ptr))
        }

        pub(super) fn as_raw(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CFRelease(self.0);
                }
            }
        }
    }

    pub(super) unsafe fn cf_string_to_rust(cf_str: CFStringRef) -> Option<String> {
        if cf_str.is_null() {
            return None;
        }
        let len = CFStringGetLength(cf_str);
        if len <= 0 {
            return Some(String::new());
        }
        let max_bytes = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
        if max_bytes <= 1 {
            return Some(String::new());
        }
        let mut buf = vec![0u8; max_bytes as usize];
        let ok = CFStringGetCString(
            cf_str,
            buf.as_mut_ptr().cast::<c_char>(),
            max_bytes,
            K_CF_STRING_ENCODING_UTF8,
        );
        if ok == 0 {
            return None;
        }
        let cstr = CStr::from_ptr(buf.as_ptr().cast::<c_char>());
        Some(cstr.to_string_lossy().into_owned())
    }

    pub fn confirm_action(
        title: &str,
        message: &str,
        cancel_label: &str,
        confirm_label: &str,
    ) -> Result<bool, AppError> {
        let cf_title = CfOwned::string(title)?;
        let cf_message = CfOwned::string(message)?;
        // Default button is Cancel (Enter/Esc cancels safely); user must explicitly click confirm.
        let cf_cancel = CfOwned::string(cancel_label)?;
        let cf_confirm = CfOwned::string(confirm_label)?;

        let (keys, vals) = unsafe {
            (
                [
                    kCFUserNotificationAlertHeaderKey,
                    kCFUserNotificationAlertMessageKey,
                    kCFUserNotificationDefaultButtonTitleKey,
                    kCFUserNotificationAlternateButtonTitleKey,
                ],
                [
                    cf_title.as_raw(),
                    cf_message.as_raw(),
                    cf_cancel.as_raw(),
                    cf_confirm.as_raw(),
                ],
            )
        };
        let dict = CfOwned::dict(&keys, &vals)?;

        let mut create_err: i32 = 0;
        let notif_raw = unsafe {
            CFUserNotificationCreate(
                ptr::null(),
                0.0,
                K_CF_USER_NOTIFICATION_CAUTION_ALERT_LEVEL,
                &mut create_err,
                dict.as_raw(),
            )
        };
        if notif_raw.is_null() || create_err != 0 {
            return Err(AppError::Platform(format!(
                "Failed to present native macOS confirmation dialog (status {create_err})."
            )));
        }
        let notif = CfOwned(notif_raw);

        let mut response: CFOptionFlags = 0;
        let rc = unsafe { CFUserNotificationReceiveResponse(notif.as_raw(), 0.0, &mut response) };
        if rc != 0 {
            return Err(AppError::Platform(format!(
                "Failed to read native macOS confirmation response (status {rc})."
            )));
        }
        Ok((response & 0x3) == K_CF_USER_NOTIFICATION_ALTERNATE_RESPONSE)
    }

    pub fn prompt_passwords(
        title: &str,
        message: &str,
        cancel_label: &str,
        confirm_label: &str,
        field_labels: &[&str],
    ) -> Result<Option<Vec<String>>, AppError> {
        let cf_title = CfOwned::string(title)?;
        let cf_message = CfOwned::string(message)?;
        let cf_confirm = CfOwned::string(confirm_label)?;
        let cf_cancel = CfOwned::string(cancel_label)?;

        let field_cf_strings: Result<Vec<CfOwned>, AppError> =
            field_labels.iter().map(|s| CfOwned::string(s)).collect();
        let field_cf_strings = field_cf_strings?;
        let field_refs: Vec<&CfOwned> = field_cf_strings.iter().collect();
        let field_array = CfOwned::array(&field_refs)?;

        let mut flags = K_CF_USER_NOTIFICATION_CAUTION_ALERT_LEVEL;
        for idx in 0..field_labels.len() {
            flags |= 1usize << (16 + idx);
        }

        let (keys, vals) = unsafe {
            (
                [
                    kCFUserNotificationAlertHeaderKey,
                    kCFUserNotificationAlertMessageKey,
                    kCFUserNotificationDefaultButtonTitleKey,
                    kCFUserNotificationAlternateButtonTitleKey,
                    kCFUserNotificationTextFieldTitlesKey,
                ],
                [
                    cf_title.as_raw(),
                    cf_message.as_raw(),
                    cf_confirm.as_raw(),
                    cf_cancel.as_raw(),
                    field_array.as_raw(),
                ],
            )
        };
        let dict = CfOwned::dict(&keys, &vals)?;

        let mut create_err: i32 = 0;
        let notif_raw = unsafe {
            CFUserNotificationCreate(ptr::null(), 0.0, flags, &mut create_err, dict.as_raw())
        };
        if notif_raw.is_null() || create_err != 0 {
            return Err(AppError::Platform(format!(
                "Failed to present native macOS password prompt (status {create_err})."
            )));
        }
        let notif = CfOwned(notif_raw);

        let mut response: CFOptionFlags = 0;
        let rc = unsafe { CFUserNotificationReceiveResponse(notif.as_raw(), 0.0, &mut response) };
        if rc != 0 {
            return Err(AppError::Platform(format!(
                "Failed to read native macOS password response (status {rc})."
            )));
        }
        if (response & 0x3) != K_CF_USER_NOTIFICATION_DEFAULT_RESPONSE {
            return Ok(None);
        }

        let mut out = Vec::with_capacity(field_labels.len());
        for idx in 0..field_labels.len() {
            let val_ref = unsafe {
                CFUserNotificationGetResponseValue(
                    notif.as_raw(),
                    kCFUserNotificationTextFieldValuesKey,
                    idx as CFIndex,
                )
            };
            let val = unsafe { cf_string_to_rust(val_ref) }.unwrap_or_default();
            out.push(val);
        }
        Ok(Some(out))
    }

    pub async fn pick_ca_file(
        app: &AppHandle,
        title: &str,
        message: &str,
    ) -> Result<Option<PathBuf>, AppError> {
        pick_file(app, title, message, "CA Certificate", &["p12", "pfx", "pem"]).await
    }

    pub async fn pick_file(
        app: &AppHandle,
        title: &str,
        message: &str,
        _filter_label: &str,
        extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        let title_owned = title.to_string();
        let message_owned = message.to_string();
        let exts_owned: Vec<String> = extensions.iter().map(|s| (*s).to_string()).collect();
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<PathBuf>, AppError>>();

        app.run_on_main_thread(move || {
            let ext_refs: Vec<&str> = exts_owned.iter().map(String::as_str).collect();
            let res = pick_file_on_main_thread(&title_owned, &message_owned, &ext_refs);
            let _ = tx.send(res);
        })
        .map_err(|e| AppError::Platform(format!("Failed to schedule native file picker: {e}")))?;

        rx.await.map_err(|_| {
            AppError::Platform("Native file picker closed without returning a result.".into())
        })?
    }

    fn pick_file_on_main_thread(
        title: &str,
        message: &str,
        extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        let cf_title = CfOwned::string(title)?;
        let cf_message = CfOwned::string(message)?;
        let cf_exts: Vec<CfOwned> = extensions
            .iter()
            .map(|e| CfOwned::string(e))
            .collect::<Result<Vec<_>, _>>()?;
        let ext_refs: Vec<&CfOwned> = cf_exts.iter().collect();
        let allowed = CfOwned::array(&ext_refs)?;

        unsafe {
            let pool = objc_autoreleasePoolPush();
            let result = (|| -> Result<Option<PathBuf>, AppError> {
                let cls = objc_getClass(c"NSOpenPanel".as_ptr());
                if cls.is_null() {
                    return Err(AppError::Platform("NSOpenPanel class unavailable.".into()));
                }

                let send_cls_obj: unsafe extern "C" fn(*const c_void, *const c_void) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let send_void_bool: unsafe extern "C" fn(*mut c_void, *const c_void, i8) =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let send_void_obj: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void) =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let send_isize: unsafe extern "C" fn(*mut c_void, *const c_void) -> isize =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let send_obj: unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const c_void);

                let panel = send_cls_obj(cls, sel_registerName(c"openPanel".as_ptr()));
                if panel.is_null() {
                    return Err(AppError::Platform(
                        "Failed to allocate NSOpenPanel.".into(),
                    ));
                }

                send_void_bool(panel, sel_registerName(c"setCanChooseFiles:".as_ptr()), 1);
                send_void_bool(
                    panel,
                    sel_registerName(c"setCanChooseDirectories:".as_ptr()),
                    0,
                );
                send_void_bool(
                    panel,
                    sel_registerName(c"setAllowsMultipleSelection:".as_ptr()),
                    0,
                );
                send_void_obj(
                    panel,
                    sel_registerName(c"setTitle:".as_ptr()),
                    cf_title.as_raw(),
                );
                send_void_obj(
                    panel,
                    sel_registerName(c"setMessage:".as_ptr()),
                    cf_message.as_raw(),
                );
                send_void_obj(
                    panel,
                    sel_registerName(c"setAllowedFileTypes:".as_ptr()),
                    allowed.as_raw(),
                );

                // NSModalResponseOK == 1
                let modal_resp = send_isize(panel, sel_registerName(c"runModal".as_ptr()));
                if modal_resp != 1 {
                    return Ok(None);
                }

                let url = send_obj(panel, sel_registerName(c"URL".as_ptr()));
                if url.is_null() {
                    return Ok(None);
                }
                let path_obj = send_obj(url, sel_registerName(c"path".as_ptr()));
                let path_str = cf_string_to_rust(path_obj.cast_const());
                Ok(path_str.filter(|s| !s.is_empty()).map(PathBuf::from))
            })();
            objc_autoreleasePoolPop(pool);
            result
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) mod native_ui {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::ptr;

    use tauri::AppHandle;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DialogBoxIndirectParamW, EndDialog, GetDlgItemTextW, GetWindowLongPtrW, MessageBoxW,
        SetWindowLongPtrW, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, DLGTEMPLATE, DS_CENTER, DS_MODALFRAME,
        ES_AUTOHSCROLL, ES_PASSWORD, GWLP_USERDATA, IDCANCEL, IDOK, IDYES, MB_DEFBUTTON2,
        MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, WM_COMMAND, WM_INITDIALOG,
        WS_BORDER, WS_CAPTION, WS_CHILD, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
    };

    use crate::error::AppError;

    const ID_FIELD_BASE: u16 = 200;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn confirm_action(
        title: &str,
        message: &str,
        _cancel_label: &str,
        _confirm_label: &str,
    ) -> Result<bool, AppError> {
        let wide_title = to_wide(title);
        let wide_msg = to_wide(message);
        let res = unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide_msg.as_ptr(),
                wide_title.as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
            )
        };
        if res == 0 {
            return Err(AppError::Platform(
                "Failed to present native Windows confirmation dialog.".into(),
            ));
        }
        Ok(res == IDYES)
    }

    pub async fn pick_ca_file(
        app: &AppHandle,
        title: &str,
        message: &str,
    ) -> Result<Option<PathBuf>, AppError> {
        pick_file(app, title, message, "CA Certificate", &["p12", "pfx", "pem"]).await
    }

    pub async fn pick_file(
        _app: &AppHandle,
        title: &str,
        _message: &str,
        filter_label: &str,
        extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        let title_owned = title.to_string();
        let patterns: String = extensions
            .iter()
            .map(|e| format!("*.{e}"))
            .collect::<Vec<_>>()
            .join(";");
        let filter_str = format!("{filter_label} ({patterns})\0{patterns}\0All Files (*.*)\0*.*\0\0");
        tokio::task::spawn_blocking(move || {
            let mut file_buf = vec![0u16; 32768];
            let filter: Vec<u16> = OsStr::new(&filter_str).encode_wide().collect();
            let wide_title = to_wide(&title_owned);
            let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
            ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
            ofn.lpstrFilter = filter.as_ptr();
            ofn.lpstrFile = file_buf.as_mut_ptr();
            ofn.nMaxFile = file_buf.len() as u32;
            ofn.lpstrTitle = wide_title.as_ptr();
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

            let ok = unsafe { GetOpenFileNameW(&mut ofn) };
            if ok == 0 {
                return Ok(None);
            }
            let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
            if end == 0 {
                return Ok(None);
            }
            Ok(Some(PathBuf::from(std::ffi::OsString::from_wide(
                &file_buf[..end],
            ))))
        })
        .await
        .map_err(|e| AppError::Platform(format!("Native file picker task failed: {e}")))?
    }

    struct PasswordDlgState {
        field_count: usize,
        values: Vec<String>,
        submitted: bool,
    }

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_i16(buf: &mut Vec<u8>, v: i16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn align4(buf: &mut Vec<u8>) {
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn push_wide(buf: &mut Vec<u8>, s: &str) {
        for u in OsStr::new(s).encode_wide().chain(Some(0)) {
            push_u16(buf, u);
        }
    }

    fn push_item(
        buf: &mut Vec<u8>,
        style: u32,
        rect: [i16; 4],
        id: u16,
        class_atom: u16,
        text: &str,
    ) {
        let [x, y, cx, cy] = rect;
        align4(buf);
        push_u32(buf, style);
        push_u32(buf, 0); // dwExtendedStyle
        push_i16(buf, x);
        push_i16(buf, y);
        push_i16(buf, cx);
        push_i16(buf, cy);
        push_u16(buf, id);
        push_u16(buf, 0xFFFF);
        push_u16(buf, class_atom);
        push_wide(buf, text);
        push_u16(buf, 0); // creation data
    }

    unsafe extern "system" fn password_dlg_proc(
        hdlg: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> isize {
        match msg {
            WM_INITDIALOG => {
                SetWindowLongPtrW(hdlg, GWLP_USERDATA, lparam);
                1
            }
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as i32;
                if id == IDOK {
                    let state_ptr = GetWindowLongPtrW(hdlg, GWLP_USERDATA) as *mut PasswordDlgState;
                    if !state_ptr.is_null() {
                        let state = &mut *state_ptr;
                        state.values.clear();
                        let mut text_buf = vec![0u16; 1024];
                        for idx in 0..state.field_count {
                            let len = GetDlgItemTextW(
                                hdlg,
                                i32::from(ID_FIELD_BASE) + idx as i32,
                                text_buf.as_mut_ptr(),
                                text_buf.len() as i32,
                            ) as usize;
                            let val = String::from_utf16_lossy(&text_buf[..len]);
                            state.values.push(val);
                            text_buf.fill(0);
                        }
                        state.submitted = true;
                    }
                    EndDialog(hdlg, IDOK as isize);
                    1
                } else if id == IDCANCEL {
                    EndDialog(hdlg, IDCANCEL as isize);
                    1
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    pub fn prompt_passwords(
        title: &str,
        message: &str,
        cancel_label: &str,
        confirm_label: &str,
        field_labels: &[&str],
    ) -> Result<Option<Vec<String>>, AppError> {
        let count = field_labels.len();
        let item_count = (1 + count * 2 + 2) as u16;
        let dlg_width: i16 = 250;
        let dlg_height: i16 = 78 + (count as i16) * 28;

        let mut buf: Vec<u8> = Vec::with_capacity(1024);
        let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME as u32 | DS_CENTER as u32;
        push_u32(&mut buf, style);
        push_u32(&mut buf, 0);
        push_u16(&mut buf, item_count);
        push_i16(&mut buf, 0);
        push_i16(&mut buf, 0);
        push_i16(&mut buf, dlg_width);
        push_i16(&mut buf, dlg_height);
        push_u16(&mut buf, 0); // menu
        push_u16(&mut buf, 0); // class
        push_wide(&mut buf, title);

        // Static message header (class 0x0082 = Static)
        push_item(
            &mut buf,
            WS_CHILD | WS_VISIBLE,
            [10, 8, dlg_width - 20, 42],
            100,
            0x0082,
            message,
        );

        let mut y = 54i16;
        for (idx, label) in field_labels.iter().enumerate() {
            push_item(
                &mut buf,
                WS_CHILD | WS_VISIBLE,
                [10, y, dlg_width - 20, 10],
                110 + idx as u16,
                0x0082,
                label,
            );
            y += 11;
            // Edit control (class 0x0081 = Edit) with ES_PASSWORD
            push_item(
                &mut buf,
                WS_CHILD
                    | WS_VISIBLE
                    | WS_BORDER
                    | WS_TABSTOP
                    | ES_PASSWORD as u32
                    | ES_AUTOHSCROLL as u32,
                [10, y, dlg_width - 20, 13],
                ID_FIELD_BASE + idx as u16,
                0x0081,
                "",
            );
            y += 17;
        }

        // Buttons (class 0x0080 = Button)
        push_item(
            &mut buf,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            [dlg_width - 122, dlg_height - 22, 54, 15],
            IDOK as u16,
            0x0080,
            confirm_label,
        );
        push_item(
            &mut buf,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            [dlg_width - 62, dlg_height - 22, 52, 15],
            IDCANCEL as u16,
            0x0080,
            cancel_label,
        );

        let mut state = PasswordDlgState {
            field_count: count,
            values: Vec::new(),
            submitted: false,
        };
        let ret = unsafe {
            DialogBoxIndirectParamW(
                ptr::null_mut(),
                buf.as_ptr().cast::<DLGTEMPLATE>(),
                ptr::null_mut(),
                Some(password_dlg_proc),
                ptr::addr_of_mut!(state) as LPARAM,
            )
        };
        if ret <= 0 {
            return Err(AppError::Platform(
                "Failed to present native Windows password dialog.".into(),
            ));
        }
        if state.submitted && ret == IDOK as isize {
            Ok(Some(state.values))
        } else {
            Ok(None)
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub(crate) mod native_ui {
    use std::path::PathBuf;
    use std::process::Command;

    use tauri::AppHandle;

    use crate::error::AppError;

    pub fn confirm_action(
        title: &str,
        message: &str,
        cancel_label: &str,
        confirm_label: &str,
    ) -> Result<bool, AppError> {
        if let Ok(status) = Command::new("zenity")
            .args([
                "--question",
                "--default-cancel",
                "--title",
                title,
                "--text",
                message,
                "--ok-label",
                confirm_label,
                "--cancel-label",
                cancel_label,
            ])
            .status()
        {
            return Ok(status.success());
        }

        if let Ok(status) = Command::new("kdialog")
            .args(["--title", title, "--warningyesno", message])
            .status()
        {
            return Ok(status.success());
        }

        Err(AppError::Platform(
            "No native OS confirmation dialog helper (zenity/kdialog) is available.".into(),
        ))
    }

    pub async fn pick_ca_file(
        app: &AppHandle,
        title: &str,
        message: &str,
    ) -> Result<Option<PathBuf>, AppError> {
        pick_file(app, title, message, "CA Certificates", &["p12", "pfx", "pem"]).await
    }

    pub async fn pick_file(
        _app: &AppHandle,
        title: &str,
        _message: &str,
        filter_label: &str,
        extensions: &[&str],
    ) -> Result<Option<PathBuf>, AppError> {
        let title_owned = title.to_string();
        let glob_list = extensions
            .iter()
            .map(|e| format!("*.{e}"))
            .collect::<Vec<_>>()
            .join(" ");
        let zenity_filter = format!("--file-filter={filter_label} | {glob_list}");
        tokio::task::spawn_blocking(move || {
            if let Ok(out) = Command::new("zenity")
                .args([
                    "--file-selection",
                    "--title",
                    &title_owned,
                    &zenity_filter,
                ])
                .output()
            {
                if !out.status.success() {
                    return Ok(None);
                }
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok((!p.is_empty()).then(|| PathBuf::from(p)));
            }

            if let Ok(out) = Command::new("kdialog")
                .args([
                    "--title",
                    &title_owned,
                    "--getopenfilename",
                    ".",
                    &glob_list,
                ])
                .output()
            {
                if !out.status.success() {
                    return Ok(None);
                }
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok((!p.is_empty()).then(|| PathBuf::from(p)));
            }

            Err(AppError::Platform(
                "No native OS file picker helper (zenity/kdialog) is available.".into(),
            ))
        })
        .await
        .map_err(|e| AppError::Platform(format!("Native file picker task failed: {e}")))?
    }

    pub fn prompt_passwords(
        title: &str,
        message: &str,
        _cancel_label: &str,
        _confirm_label: &str,
        field_labels: &[&str],
    ) -> Result<Option<Vec<String>>, AppError> {
        let mut values = Vec::with_capacity(field_labels.len());
        for label in field_labels {
            let prompt_text = format!("{message}\n\n{label}");
            if let Ok(out) = Command::new("zenity")
                .args(["--entry", "--hide-text", "--title", title, "--text", &prompt_text])
                .output()
            {
                if !out.status.success() {
                    return Ok(None);
                }
                let val = String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                values.push(val);
                continue;
            }
            if let Ok(out) = Command::new("kdialog")
                .args(["--title", title, "--password", &prompt_text])
                .output()
            {
                if !out.status.success() {
                    return Ok(None);
                }
                let val = String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                values.push(val);
                continue;
            }
            return Err(AppError::Platform(
                "No native OS password prompt helper (zenity/kdialog) is available.".into(),
            ));
        }
        Ok(Some(values))
    }
}

pub(crate) fn sanitize_dialog_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Root CA".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_fingerprint_preview(fp: &str) -> String {
    let clean: String = fp
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() <= 24 {
        return clean;
    }
    format!("{}...{}", &clean[..12], &clean[clean.len() - 12..])
}

fn build_export_password_prompt(
    locale: ConfirmLocale,
    current_fp: &str,
    downloads_dir: &str,
    retry_reason: Option<&str>,
) -> (String, String, &'static str, &'static str, [&'static str; 2]) {
    let fp_short = format_fingerprint_preview(current_fp);
    let safe_dir = sanitize_dialog_text(downloads_dir, 180);
    let notice = retry_reason
        .map(|r| format!("\n\n{r}"))
        .unwrap_or_default();
    match locale {
        ConfirmLocale::ZhCn => (
            "导出 GlassProxy 根证书备份 (.p12)".to_string(),
            format!(
                "即将把包含根证书私钥的加密 .p12 备份保存到下载目录：\n{safe_dir}\n\n当前 CA 指纹：{fp_short}\n请设置至少 4 位保护密码以确认导出。{notice}"
            ),
            "取消",
            "导出备份",
            ["保护密码（至少 4 位）", "确认密码"],
        ),
        ConfirmLocale::En => (
            "Export GlassProxy Root CA Backup (.p12)".to_string(),
            format!(
                "Save a password-encrypted .p12 archive containing your Root CA private key to:\n{safe_dir}\n\nActive CA SHA-256: {fp_short}\nSet a password (min. 4 chars) to authorize export.{notice}"
            ),
            "Cancel",
            "Export Backup",
            ["Backup Password (min. 4 chars)", "Confirm Password"],
        ),
    }
}

fn build_import_picker_labels(locale: ConfirmLocale) -> (&'static str, &'static str) {
    match locale {
        ConfirmLocale::ZhCn => (
            "选择 GlassProxy 根证书文件",
            "请选择加密备份（.p12 / .pfx）或包含私钥的合并证书（mitmproxy-ca.pem）",
        ),
        ConfirmLocale::En => (
            "Choose GlassProxy Root CA File",
            "Select an encrypted backup (.p12 / .pfx) or combined key+cert PEM (mitmproxy-ca.pem)",
        ),
    }
}

fn build_import_password_prompt(
    locale: ConfirmLocale,
    filename: &str,
    wrong_password: bool,
) -> (String, String, &'static str, &'static str, [&'static str; 1]) {
    let safe_name = sanitize_dialog_text(filename, 80);
    match locale {
        ConfirmLocale::ZhCn => (
            "输入证书解密密码".to_string(),
            if wrong_password {
                format!("密码不正确，请重新输入「{safe_name}」的保护密码。")
            } else {
                format!("文件「{safe_name}」已加密，请输入导出时设置的保护密码。")
            },
            "取消",
            "解锁并校验",
            ["证书密码"],
        ),
        ConfirmLocale::En => (
            "Unlock Encrypted Root CA".to_string(),
            if wrong_password {
                format!("Incorrect password. Please re-enter the password for \"{safe_name}\".")
            } else {
                format!("\"{safe_name}\" is password-protected. Enter its password to continue.")
            },
            "Cancel",
            "Unlock",
            ["Certificate Password"],
        ),
    }
}

fn build_import_confirm_prompt(
    locale: ConfirmLocale,
    new_subject: &str,
    new_fp: &str,
    current_fp: Option<&str>,
) -> (String, String, &'static str, &'static str) {
    let safe_subject = sanitize_dialog_text(new_subject, 80);
    let new_fp_short = format_fingerprint_preview(new_fp);
    let current_fp_short = current_fp
        .map(format_fingerprint_preview)
        .unwrap_or_else(|| "—".to_string());
    match locale {
        ConfirmLocale::ZhCn => (
            "确认替换 GlassProxy 根证书？".to_string(),
            format!(
                "此操作将覆盖当前电脑的根证书与私钥，并立即热重载抓包引擎。\n\n新证书：{safe_subject}\n新指纹：{new_fp_short}\n当前指纹：{current_fp_short}\n\n仅在由你本人主动发起导入时点击确认。"
            ),
            "取消",
            "替换根证书",
        ),
        ConfirmLocale::En => (
            "Replace GlassProxy Root CA?".to_string(),
            format!(
                "This will overwrite this computer's active Root CA private key and immediately hot-reload TLS capture.\n\nNew CA: {safe_subject}\nNew SHA-256: {new_fp_short}\nCurrent SHA-256: {current_fp_short}\n\nOnly proceed if you initiated this import."
            ),
            "Cancel",
            "Replace Root CA",
        ),
    }
}

pub(crate) fn ensure_confirmed(approved: bool, cancel_msg: &str) -> Result<(), AppError> {
    if !approved {
        return Err(AppError::cert_coded("user_cancelled", cancel_msg));
    }
    Ok(())
}

fn validate_export_password(password: &str) -> Result<(), AppError> {
    if password.contains('\0') {
        return Err(AppError::cert_coded(
            "invalid_password",
            "Export password cannot contain NUL characters.",
        ));
    }
    let char_len = password.chars().count();
    if !(MIN_CA_EXPORT_PASSWORD_LEN..=MAX_CA_EXPORT_PASSWORD_LEN).contains(&char_len)
        || password.trim().is_empty()
    {
        return Err(AppError::cert_coded(
            "invalid_password",
            format!(
                "Export password must be {MIN_CA_EXPORT_PASSWORD_LEN} to {MAX_CA_EXPORT_PASSWORD_LEN} characters and not blank."
            ),
        ));
    }
    Ok(())
}

pub(crate) fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, AppError> {
    let meta = fs::metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(AppError::cert_coded(
            "invalid_format",
            format!("Selected {label} is not a regular file."),
        ));
    }
    let file = File::open(path)?;
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    let mut buf = Vec::with_capacity(8192);
    limited.read_to_end(&mut buf)?;
    if buf.is_empty() {
        return Err(AppError::cert_coded(
            "invalid_format",
            format!("Selected {label} is empty."),
        ));
    }
    if buf.len() > max_bytes {
        let limit_desc = if max_bytes >= 1024 * 1024 {
            format!("{} MiB", max_bytes / (1024 * 1024))
        } else {
            format!("{} KiB", max_bytes / 1024)
        };
        return Err(AppError::cert_coded(
            "file_too_large",
            format!("Selected {label} exceeds the {limit_desc} size limit."),
        ));
    }
    Ok(buf)
}

fn read_bounded_ca_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, AppError> {
    read_bounded_file(path, max_bytes, "certificate file")
}

fn generate_multipart_boundary() -> String {
    // RFC 2046 limits multipart boundaries to 70 characters; 36 chars (96 bits random) is safe and fast.
    let token = generate_session_token();
    format!("GlassProxyCA{}", &token[..24])
}

fn sanitize_multipart_filename(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = basename
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\'))
        .take(120)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "ca-bundle.p12".to_string()
    } else {
        trimmed.to_string()
    }
}

struct MultipartImportFields<'a> {
    filename: &'a str,
    file_bytes: &'a [u8],
    password: Option<&'a str>,
    dry_run: bool,
    expected_fingerprint: Option<&'a str>,
    expected_current_fingerprint: Option<&'a str>,
}

fn build_import_multipart_body(boundary: &str, fields: &MultipartImportFields<'_>) -> Vec<u8> {
    let safe_filename = sanitize_multipart_filename(fields.filename);
    let mut body = Vec::with_capacity(fields.file_bytes.len() + 512);

    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(
        format!(
            "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(fields.file_bytes);
    body.extend_from_slice(b"\r\n");

    if let Some(pw) = fields.password.filter(|p| !p.is_empty()) {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(
            b"\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n",
        );
        body.extend_from_slice(pw.as_bytes());
        body.extend_from_slice(b"\r\n");
    }

    if fields.dry_run {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(
            b"\r\nContent-Disposition: form-data; name=\"dry_run\"\r\n\r\n1\r\n",
        );
    }

    if let Some(fp) = fields.expected_fingerprint.filter(|s| !s.is_empty()) {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(
            b"\r\nContent-Disposition: form-data; name=\"expected_fingerprint\"\r\n\r\n",
        );
        body.extend_from_slice(fp.as_bytes());
        body.extend_from_slice(b"\r\n");
    }

    if let Some(cur_fp) = fields.expected_current_fingerprint.filter(|s| !s.is_empty()) {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(
            b"\r\nContent-Disposition: form-data; name=\"expected_current_fingerprint\"\r\n\r\n",
        );
        body.extend_from_slice(cur_fp.as_bytes());
        body.extend_from_slice(b"\r\n");
    }

    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");
    body
}

pub(crate) fn parse_engine_error_response(status: reqwest::StatusCode, body_text: &str) -> AppError {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body_text) {
        let msg = val
            .get("error")
            .and_then(|e| e.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let code = val
            .get("code")
            .and_then(|c| c.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let (Some(code), Some(msg)) = (code, msg.clone()) {
            return AppError::cert_coded(code, msg);
        }
        if let Some(msg) = msg {
            return AppError::Cert(msg);
        }
    }
    let fallback = if body_text.trim().is_empty() {
        status.to_string()
    } else {
        body_text.trim().to_string()
    };
    AppError::Cert(fallback)
}

pub(crate) fn build_control_endpoint(base_url: &str, segments: &[&str]) -> Result<Url, AppError> {
    let mut url = Url::parse(base_url)
        .map_err(|e| AppError::Config(format!("Invalid engine control URL: {e}")))?;
    url.path_segments_mut()
        .map_err(|()| AppError::Config("Engine control URL cannot be a base.".into()))?
        .pop_if_empty()
        .extend(segments.iter().copied());
    Ok(url)
}

struct CaImportHttpParams<'a> {
    url: Url,
    session_token: &'a str,
    host_token: &'a str,
    filename: &'a str,
    file_bytes: &'a [u8],
    password: Option<&'a str>,
    dry_run: bool,
    expected_fingerprint: Option<&'a str>,
    expected_current_fingerprint: Option<&'a str>,
}

async fn post_ca_export_request(
    client: &reqwest::Client,
    url: Url,
    session_token: &str,
    host_token: &str,
    password: &str,
    expected_fingerprint: &str,
) -> Result<(Vec<u8>, String), AppError> {
    let payload = serde_json::json!({
        "password": password,
        "expected_fingerprint": expected_fingerprint,
    });

    let mut resp = client
        .post(url)
        .bearer_auth(session_token)
        .header("X-Glass-Host-Token", host_token)
        .json(&payload)
        .send()
        .await?;
    drop(payload);

    if !resp.status().is_success() {
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        return Err(parse_engine_error_response(status, &body_text));
    }

    if let Some(content_len) = resp.content_length() {
        if content_len > MAX_CA_EXPORT_BYTES as u64 {
            return Err(AppError::Cert(
                "Exported CA bundle unexpectedly exceeds safety size limit.".into(),
            ));
        }
    }

    let suggested = resp
        .headers()
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_filename_from_content_disposition)
        .unwrap_or_else(|| "glassproxy-ca.p12".to_string());

    let mut bytes = Vec::with_capacity(8192);
    while let Some(chunk) = resp.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > MAX_CA_EXPORT_BYTES {
            return Err(AppError::Cert(
                "Exported CA bundle unexpectedly exceeds safety size limit.".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    if bytes.is_empty() {
        return Err(AppError::Cert(
            "Engine returned an empty CA certificate archive.".into(),
        ));
    }

    Ok((bytes, suggested))
}

async fn post_ca_import_request(
    client: &reqwest::Client,
    params: CaImportHttpParams<'_>,
) -> Result<ImportCaBundleResult, AppError> {
    let boundary = generate_multipart_boundary();
    let body = build_import_multipart_body(
        &boundary,
        &MultipartImportFields {
            filename: params.filename,
            file_bytes: params.file_bytes,
            password: params.password,
            dry_run: params.dry_run,
            expected_fingerprint: params.expected_fingerprint,
            expected_current_fingerprint: params.expected_current_fingerprint,
        },
    );

    let resp = client
        .post(params.url)
        .bearer_auth(params.session_token)
        .header("X-Glass-Host-Token", params.host_token)
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        return Err(parse_engine_error_response(status, &body_text));
    }

    resp.json::<ImportCaBundleResult>()
        .await
        .map_err(|e| AppError::Cert(format!("Invalid CA import response from engine: {e}")))
}

/// Verify that the public CA file (`mitmproxy-ca-cert.pem`) matches authoritative `mitmproxy-ca.pem`.
/// Prevents installing, revealing, or exporting a stale public certificate if `certs_dir` was read-only
/// after an interrupted CA replacement.
pub(crate) fn ensure_public_cert_matches_authoritative(paths: &AppPaths) -> Result<PathBuf, AppError> {
    let cert_path = paths.ca_cert_pem_path();
    let auth_path = paths.certs_dir.join("mitmproxy-ca.pem");
    if auth_path.exists() {
        let auth_fp = pem_cert_sha256_fingerprint(&auth_path).map_err(|e| {
            AppError::cert_coded(
                "ca_cert_out_of_sync",
                format!("Active CA file mitmproxy-ca.pem is unreadable: {e}"),
            )
        })?;
        let pub_fp = cert_path
            .exists()
            .then(|| pem_cert_sha256_fingerprint(&cert_path).ok())
            .flatten();
        if pub_fp.as_deref() != Some(auth_fp.as_str()) {
            return Err(AppError::cert_coded(
                "ca_cert_out_of_sync",
                "Public CA certificate (mitmproxy-ca-cert.pem) is missing or out of sync with active mitmproxy-ca.pem. Ensure the certificate directory is writable and restart GlassProxy.",
            ));
        }
    }
    Ok(cert_path)
}

#[tauri::command]
pub async fn get_ca_cert_status(
    paths: State<'_, AppPaths>,
    cert_provider: State<'_, Arc<dyn CertProvider>>,
) -> Result<CaCertStatus, AppError> {
    let cert_path = paths.ca_cert_pem_path();
    let auth_path = paths.certs_dir.join("mitmproxy-ca.pem");
    let provider = cert_provider.inner().clone();

    tokio::task::spawn_blocking(move || {
        let pub_exists = cert_path.exists();
        let pub_fp = if pub_exists {
            pem_cert_sha256_fingerprint(&cert_path).ok()
        } else {
            None
        };

        let (exists, fingerprint_sha256, trusted) = if auth_path.exists() {
            match pem_cert_sha256_fingerprint(&auth_path) {
                Ok(auth_fp) => {
                    let in_sync = pub_fp.as_deref() == Some(auth_fp.as_str());
                    let is_trusted = if in_sync {
                        provider.is_root_cert_trusted(&cert_path).unwrap_or(false)
                    } else {
                        false
                    };
                    (true, Some(auth_fp), is_trusted)
                }
                Err(_) => (false, None, false),
            }
        } else {
            let is_trusted = if pub_exists {
                provider.is_root_cert_trusted(&cert_path).unwrap_or(false)
            } else {
                false
            };
            (pub_exists, pub_fp, is_trusted)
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
    let paths_cloned = paths.inner().clone();
    let provider = cert_provider.inner().clone();

    tokio::task::spawn_blocking(move || {
        let cert_path = ensure_public_cert_matches_authoritative(&paths_cloned)?;
        provider.install_root_cert(&cert_path)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Certificate install task failed: {e}")))??;

    get_ca_cert_status(paths, cert_provider).await
}

#[tauri::command]
pub async fn reveal_ca_cert(
    paths: State<'_, AppPaths>,
    cert_provider: State<'_, Arc<dyn CertProvider>>,
) -> Result<(), AppError> {
    let paths_cloned = paths.inner().clone();
    let provider = cert_provider.inner().clone();
    tokio::task::spawn_blocking(move || {
        let cert_path = ensure_public_cert_matches_authoritative(&paths_cloned)?;
        provider.reveal_cert(&cert_path)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Certificate reveal task failed: {e}")))?
}

#[tauri::command]
pub async fn export_ca_bundle(
    app: AppHandle,
    paths: State<'_, AppPaths>,
    engine: State<'_, EngineManager>,
    registry: State<'_, ExportedFilesRegistry>,
    locale: Option<String>,
) -> Result<ExportCaBundleResult, AppError> {
    // Resolve Downloads directory, active sidecar generation, and authoritative CA fingerprint upfront.
    let target_dir = app.path().download_dir().map_err(|_| {
        AppError::Cert(
            "Unable to locate your system Downloads folder to save the CA backup.".into(),
        )
    })?;
    let (generation, _, _) = engine
        .current_host_credentials()
        .ok_or_else(|| AppError::engine("ENGINE_NOT_RUNNING", "Capture engine is not running."))?;

    let authoritative_ca_pem = paths.certs_dir.join("mitmproxy-ca.pem");
    let active_fp = tokio::task::spawn_blocking(move || {
        if !authoritative_ca_pem.exists() {
            return Err(AppError::cert_coded(
                "missing_ca",
                "Root CA certificate has not been generated yet.",
            ));
        }
        pem_cert_sha256_fingerprint(&authoritative_ca_pem)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Failed to inspect active CA certificate: {e}")))??;

    let parsed_locale = ConfirmLocale::parse(locale.as_deref());
    let downloads_display = target_dir.to_string_lossy().to_string();
    let mut retry_reason: Option<String> = None;

    // Collect the backup password AND user confirmation exclusively inside a native OS secure dialog
    // so WebView JavaScript never touches CA passwords or triggers silent private-key exports.
    let password = loop {
        let (title, message, cancel_label, confirm_label, field_labels) =
            build_export_password_prompt(
                parsed_locale,
                &active_fp,
                &downloads_display,
                retry_reason.as_deref(),
            );
        let entered = tokio::task::spawn_blocking(move || {
            native_ui::prompt_passwords(
                &title,
                &message,
                cancel_label,
                confirm_label,
                &field_labels,
            )
        })
        .await
        .map_err(|e| AppError::Cert(format!("Password prompt task failed: {e}")))??;

        let Some(mut fields) = entered else {
            return Err(AppError::cert_coded(
                "user_cancelled",
                "Root CA backup export was cancelled.",
            ));
        };
        let pwd = fields.first().cloned().unwrap_or_default();
        let confirm = fields.get(1).cloned().unwrap_or_default();
        fields.clear();

        if let Err(err) = validate_export_password(&pwd) {
            retry_reason = Some(match parsed_locale {
                ConfirmLocale::ZhCn => {
                    "密码必须为 4 到 256 个非空白字符，且不能包含空字节。".to_string()
                }
                ConfirmLocale::En => err.to_string(),
            });
            continue;
        }
        if pwd != confirm {
            retry_reason = Some(match parsed_locale {
                ConfirmLocale::ZhCn => "两次输入的密码不一致，请重新输入。".to_string(),
                ConfirmLocale::En => "Passwords do not match. Please try again.".to_string(),
            });
            continue;
        }
        break pwd;
    };

    // Re-verify that the EXACT same sidecar generation is still alive before sending password/host_token.
    let (conn, host_token) = engine.host_credentials_for_generation(generation).ok_or_else(|| {
        AppError::cert_coded(
            "engine_restarted",
            "Capture engine restarted while waiting for confirmation. Please retry export.",
        )
    })?;

    let url = build_control_endpoint(&conn.control_base_url, &["cert", "export"])?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()?;

    let (bytes, suggested) = post_ca_export_request(
        &client,
        url,
        &conn.session_token,
        &host_token,
        &password,
        &active_fp,
    )
    .await?;
    drop(password);
    drop(host_token);

    let size_bytes = bytes.len() as u64;
    let (saved_path, final_name) =
        tokio::task::spawn_blocking(move || -> Result<(PathBuf, String), AppError> {
            fs::create_dir_all(&target_dir)?;
            let (path, name, mut file) =
                allocate_unique_file_with_mode(&target_dir, &suggested, Some(0o600))?;
            let write_result = file.write_all(&bytes).and_then(|()| file.sync_all());
            drop(file);
            if let Err(err) = write_result {
                let _ = fs::remove_file(&path);
                return Err(AppError::Io(err));
            }
            Ok((path, name))
        })
        .await
        .map_err(|e| AppError::Cert(format!("CA export task failed: {e}")))??;

    registry.record(saved_path.clone());

    Ok(ExportCaBundleResult {
        saved_path: saved_path.to_string_lossy().to_string(),
        filename: final_name,
        size_bytes,
        restricted_permissions: cfg!(unix),
    })
}

#[tauri::command]
pub async fn import_ca_bundle(
    app: AppHandle,
    paths: State<'_, AppPaths>,
    engine: State<'_, EngineManager>,
    locale: Option<String>,
) -> Result<ImportCaBundleResult, AppError> {
    let parsed_locale = ConfirmLocale::parse(locale.as_deref());
    let (generation, _, _) = engine
        .current_host_credentials()
        .ok_or_else(|| AppError::engine("ENGINE_NOT_RUNNING", "Capture engine is not running."))?;

    // Step 1: Select the CA file natively in Rust so WebView JS NEVER reads raw CA private key bytes.
    let (picker_title, picker_msg) = build_import_picker_labels(parsed_locale);
    let selected_path = native_ui::pick_ca_file(&app, picker_title, picker_msg).await?;
    let Some(selected_path) = selected_path else {
        return Err(AppError::cert_coded(
            "user_cancelled",
            "Root CA import was cancelled.",
        ));
    };

    let filename = selected_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ca-bundle.p12")
        .to_string();

    let path_for_read = selected_path.clone();
    let raw_bytes =
        tokio::task::spawn_blocking(move || read_bounded_ca_file(&path_for_read, MAX_CA_IMPORT_BYTES))
            .await
            .map_err(|e| AppError::Cert(format!("Failed to read selected CA file: {e}")))??;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()?;

    // Step 2: Dry-run validation + native OS password prompt loop (only if file is encrypted).
    let mut password: Option<String> = None;
    let preview = loop {
        let (conn, host_token) =
            engine.host_credentials_for_generation(generation).ok_or_else(|| {
                AppError::cert_coded(
                    "engine_restarted",
                    "Capture engine restarted while preparing import. Please retry.",
                )
            })?;
        let url = build_control_endpoint(&conn.control_base_url, &["cert", "import"])?;

        match post_ca_import_request(
            &client,
            CaImportHttpParams {
                url,
                session_token: &conn.session_token,
                host_token: &host_token,
                filename: &filename,
                file_bytes: &raw_bytes,
                password: password.as_deref(),
                dry_run: true,
                expected_fingerprint: None,
                expected_current_fingerprint: None,
            },
        )
        .await
        {
            Ok(valid_preview) => break valid_preview,
            Err(err) if matches!(err.code(), "password_required" | "invalid_password") => {
                let wrong_pw = err.code() == "invalid_password";
                let (title, message, cancel_label, confirm_label, field_labels) =
                    build_import_password_prompt(parsed_locale, &filename, wrong_pw);
                let entered = tokio::task::spawn_blocking(move || {
                    native_ui::prompt_passwords(
                        &title,
                        &message,
                        cancel_label,
                        confirm_label,
                        &field_labels,
                    )
                })
                .await
                .map_err(|e| AppError::Cert(format!("Password prompt task failed: {e}")))??;

                let Some(fields) = entered else {
                    return Err(AppError::cert_coded(
                        "user_cancelled",
                        "Root CA import was cancelled.",
                    ));
                };
                let candidate_pw = fields.into_iter().next().unwrap_or_default();
                if candidate_pw.contains('\0') || candidate_pw.len() > MAX_IMPORT_PASSWORD_BYTES {
                    return Err(AppError::cert_coded(
                        "invalid_password",
                        "Invalid certificate password.",
                    ));
                }
                password = Some(candidate_pw);
            }
            Err(err) => return Err(err),
        }
    };

    // Step 3: Require explicit native OS confirmation displaying the validated CA's subject & SHA-256.
    // Distinguish explicit NotFound (no existing CA -> "NONE") from read/parse errors on an existing
    // `mitmproxy-ca.pem`, so an unreadable existing CA keypair is never silently overwritten unverified.
    let authoritative_ca_pem = paths.certs_dir.join("mitmproxy-ca.pem");
    let current_fp = tokio::task::spawn_blocking(move || -> Result<Option<String>, AppError> {
        match fs::metadata(&authoritative_ca_pem) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(AppError::cert_coded(
                "ca_read_failed",
                format!("Failed to inspect active CA file mitmproxy-ca.pem before replacement: {err}"),
            )),
            Ok(_) => pem_cert_sha256_fingerprint(&authoritative_ca_pem)
                .map(Some)
                .map_err(|err| {
                    AppError::cert_coded(
                        "ca_read_failed",
                        format!("Active CA file mitmproxy-ca.pem exists but could not be verified before replacement: {err}"),
                    )
                }),
        }
    })
    .await
    .map_err(|e| AppError::Cert(format!("Failed to inspect active CA certificate: {e}")))??;

    let (title, message, cancel_label, confirm_label) = build_import_confirm_prompt(
        parsed_locale,
        &preview.subject,
        &preview.fingerprint_sha256,
        current_fp.as_deref(),
    );
    let approved = tokio::task::spawn_blocking(move || {
        native_ui::confirm_action(&title, &message, cancel_label, confirm_label)
    })
    .await
    .map_err(|e| AppError::Cert(format!("Confirmation dialog task failed: {e}")))??;
    ensure_confirmed(approved, "Root CA import was cancelled.")?;

    // Step 4: Re-verify sidecar generation AFTER confirmation before committing file bytes/password!
    let (conn, host_token) = engine.host_credentials_for_generation(generation).ok_or_else(|| {
        AppError::cert_coded(
            "engine_restarted",
            "Capture engine restarted while waiting for confirmation. Please retry import.",
        )
    })?;
    let url = build_control_endpoint(&conn.control_base_url, &["cert", "import"])?;

    let committed = post_ca_import_request(
        &client,
        CaImportHttpParams {
            url,
            session_token: &conn.session_token,
            host_token: &host_token,
            filename: &filename,
            file_bytes: &raw_bytes,
            password: password.as_deref(),
            dry_run: false,
            expected_fingerprint: Some(&preview.fingerprint_sha256),
            expected_current_fingerprint: Some(current_fp.as_deref().unwrap_or("NONE")),
        },
    )
    .await?;
    drop(raw_bytes);
    drop(password);
    drop(host_token);

    Ok(committed)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EngineLaunchOptions;

    #[test]
    fn validates_ca_export_password_policy() {
        assert!(validate_export_password("").is_err());
        assert!(validate_export_password("123").is_err());
        assert!(validate_export_password("    ").is_err());
        assert!(validate_export_password("pass\0word").is_err());
        assert!(validate_export_password(&"a".repeat(257)).is_err());
        assert!(validate_export_password("1234").is_ok());
        assert!(validate_export_password("密码测试").is_ok());
        assert!(validate_export_password("  pass  ").is_ok());
    }

    #[test]
    fn multipart_boundary_respects_rfc2046_70_char_limit_and_sanitizes_headers() {
        let boundary = generate_multipart_boundary();
        assert!(
            boundary.len() <= 70,
            "multipart boundary must be <= 70 chars per RFC 2046, got {}",
            boundary.len()
        );
        assert_eq!(boundary.len(), 36);

        assert_eq!(
            sanitize_dialog_text("Fake CA\n\rClick OK to win\x07", 20),
            "Fake CAClick OK to w"
        );
        assert_eq!(sanitize_dialog_text("   \n\t ", 20), "Root CA");

        let body = build_import_multipart_body(
            &boundary,
            &MultipartImportFields {
                filename: "../../my\"ca.p12",
                file_bytes: b"BIN",
                password: Some("pw"),
                dry_run: false,
                expected_fingerprint: Some("ABCDEF1234"),
                expected_current_fingerprint: Some("1122334455"),
            },
        );
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("filename=\"myca.p12\""));
        assert!(text.contains("name=\"password\"\r\n\r\npw\r\n"));
        assert!(text.contains("name=\"expected_fingerprint\"\r\n\r\nABCDEF1234\r\n"));
        assert!(text.contains("name=\"expected_current_fingerprint\"\r\n\r\n1122334455\r\n"));
        assert!(!text.contains("name=\"dry_run\""));
    }

    #[test]
    fn rejects_out_of_sync_public_cert_against_authoritative_ca() {
        let dir = std::env::temp_dir().join(format!(
            "glass-ca-sync-guard-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let paths = AppPaths::from_root(dir.clone()).expect("temp paths");

        let pem_a = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let pem_b = "-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n";

        fs::write(paths.certs_dir.join("mitmproxy-ca.pem"), pem_a).unwrap();

        // Missing public cert while authoritative CA exists -> reject
        assert_eq!(
            ensure_public_cert_matches_authoritative(&paths)
                .unwrap_err()
                .code(),
            "ca_cert_out_of_sync"
        );

        // Stale public cert (different DER/SHA-256) -> reject
        fs::write(paths.ca_cert_pem_path(), pem_b).unwrap();
        assert_eq!(
            ensure_public_cert_matches_authoritative(&paths)
                .unwrap_err()
                .code(),
            "ca_cert_out_of_sync"
        );

        // Matching public cert -> accept
        fs::write(paths.ca_cert_pem_path(), pem_a).unwrap();
        assert_eq!(
            ensure_public_cert_matches_authoritative(&paths).unwrap(),
            paths.ca_cert_pem_path()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_bounded_ca_file_and_rejects_empty_or_oversized() {
        let dir = std::env::temp_dir().join(format!("glass-ca-read-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let empty = dir.join("empty.p12");
        fs::write(&empty, b"").unwrap();
        assert_eq!(
            read_bounded_ca_file(&empty, 16).unwrap_err().code(),
            "invalid_format"
        );

        let big = dir.join("big.p12");
        fs::write(&big, vec![b'x'; 20]).unwrap();
        assert_eq!(
            read_bounded_ca_file(&big, 16).unwrap_err().code(),
            "file_too_large"
        );

        let ok = dir.join("ok.p12");
        fs::write(&ok, b"hello").unwrap();
        assert_eq!(read_bounded_ca_file(&ok, 16).unwrap(), b"hello");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirmation_gate_fails_closed_with_user_cancelled_code() {
        assert!(ensure_confirmed(true, "cancelled").is_ok());
        let err = ensure_confirmed(false, "cancelled by user").unwrap_err();
        assert_eq!(err.code(), "user_cancelled");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn corefoundation_utf8_string_and_array_roundtrip() {
        let s1 = native_ui::CfOwned::string("GlassProxy 根证书测试").expect("cf string");
        let s2 = native_ui::CfOwned::string("p12").expect("cf string");
        let arr = native_ui::CfOwned::array(&[&s1, &s2]).expect("cf array");
        assert!(!arr.as_raw().is_null());
        let back = unsafe { native_ui::cf_string_to_rust(s1.as_raw()) }.expect("decode");
        assert_eq!(back, "GlassProxy 根证书测试");
    }

    #[tokio::test]
    async fn rust_host_export_and_multipart_import_roundtrip_against_live_sidecar() {
        let tmp = std::env::temp_dir().join(format!(
            "glass-ca-e2e-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let paths = AppPaths::from_root(tmp.clone()).expect("temp paths");
        let mgr = EngineManager::new(paths.clone(), None).expect("engine manager");

        let opts = EngineLaunchOptions {
            proxy_port: 0,
            ..EngineLaunchOptions::default()
        };
        let _conn = mgr
            .start_or_get(Some(opts))
            .await
            .expect("live sidecar should start");

        let (gen_id, conn, host_token) = mgr
            .current_host_credentials()
            .expect("host credentials available");
        assert!(mgr.host_credentials_for_generation(gen_id).is_some());
        assert!(mgr.host_credentials_for_generation(gen_id + 1).is_none());

        let active_fp = pem_cert_sha256_fingerprint(&paths.certs_dir.join("mitmproxy-ca.pem"))
            .expect("sidecar should generate mitmproxy-ca.pem");

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");

        // 1. Export rejects mismatched expected_fingerprint with 409 fingerprint_mismatch
        let export_url = build_control_endpoint(&conn.control_base_url, &["cert", "export"]).unwrap();
        let mismatch_err = post_ca_export_request(
            &client,
            export_url.clone(),
            &conn.session_token,
            &host_token,
            "test-export-pw",
            &"0".repeat(64),
        )
        .await
        .unwrap_err();
        assert_eq!(mismatch_err.code(), "fingerprint_mismatch");

        // 2. Export succeeds with matching expected_fingerprint
        let (p12_bytes, suggested) = post_ca_export_request(
            &client,
            export_url,
            &conn.session_token,
            &host_token,
            "test-export-pw",
            &active_fp,
        )
        .await
        .expect("host export should succeed");
        assert!(suggested.ends_with(".p12"));
        assert!(!p12_bytes.is_empty());

        // 3. Real Rust multipart body parses cleanly in Python aiohttp MultipartReader!
        let import_url = build_control_endpoint(&conn.control_base_url, &["cert", "import"]).unwrap();

        // Dry-run without password -> password_required
        let no_pw_err = post_ca_import_request(
            &client,
            CaImportHttpParams {
                url: import_url.clone(),
                session_token: &conn.session_token,
                host_token: &host_token,
                filename: &suggested,
                file_bytes: &p12_bytes,
                password: None,
                dry_run: true,
                expected_fingerprint: None,
                expected_current_fingerprint: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(no_pw_err.code(), "password_required");

        // Dry-run with correct password -> valid preview without mutating
        let preview = post_ca_import_request(
            &client,
            CaImportHttpParams {
                url: import_url.clone(),
                session_token: &conn.session_token,
                host_token: &host_token,
                filename: &suggested,
                file_bytes: &p12_bytes,
                password: Some("test-export-pw"),
                dry_run: true,
                expected_fingerprint: None,
                expected_current_fingerprint: None,
            },
        )
        .await
        .expect("dry-run should succeed with Rust multipart body");
        assert!(!preview.imported);
        assert_eq!(preview.fingerprint_sha256, active_fp);

        // Commit without expected_fingerprint -> 400 invalid_format
        let missing_fp_err = post_ca_import_request(
            &client,
            CaImportHttpParams {
                url: import_url.clone(),
                session_token: &conn.session_token,
                host_token: &host_token,
                filename: &suggested,
                file_bytes: &p12_bytes,
                password: Some("test-export-pw"),
                dry_run: false,
                expected_fingerprint: None,
                expected_current_fingerprint: Some(&active_fp),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(missing_fp_err.code(), "invalid_format");

        // Commit with mismatched expected_current_fingerprint -> 409 fingerprint_mismatch
        let stale_cur_err = post_ca_import_request(
            &client,
            CaImportHttpParams {
                url: import_url.clone(),
                session_token: &conn.session_token,
                host_token: &host_token,
                filename: &suggested,
                file_bytes: &p12_bytes,
                password: Some("test-export-pw"),
                dry_run: false,
                expected_fingerprint: Some(&preview.fingerprint_sha256),
                expected_current_fingerprint: Some(&"F".repeat(64)),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(stale_cur_err.code(), "fingerprint_mismatch");

        // Commit with matching expected_fingerprint & expected_current_fingerprint -> imported == true
        let committed = post_ca_import_request(
            &client,
            CaImportHttpParams {
                url: import_url,
                session_token: &conn.session_token,
                host_token: &host_token,
                filename: &suggested,
                file_bytes: &p12_bytes,
                password: Some("test-export-pw"),
                dry_run: false,
                expected_fingerprint: Some(&preview.fingerprint_sha256),
                expected_current_fingerprint: Some(&active_fp),
            },
        )
        .await
        .expect("committed import should succeed");
        assert!(committed.imported);
        assert_eq!(committed.fingerprint_sha256, active_fp);

        mgr.shutdown_blocking();
        let _ = fs::remove_dir_all(&tmp);
    }
}
