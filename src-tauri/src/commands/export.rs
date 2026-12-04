use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use url::Url;

use crate::error::AppError;
use crate::sidecar::EngineManager;

const MAX_TRACKED_EXPORTS: usize = 256;
const MAX_FILENAME_CHARS: usize = 160;

#[derive(Default)]
pub struct ExportedFilesRegistry {
    paths: Mutex<VecDeque<PathBuf>>,
}

impl ExportedFilesRegistry {
    pub fn record(&self, path: PathBuf) {
        if let Ok(mut guard) = self.paths.lock() {
            if let Some(pos) = guard.iter().position(|p| p == &path) {
                guard.remove(pos);
            }
            guard.push_back(path);
            while guard.len() > MAX_TRACKED_EXPORTS {
                guard.pop_front();
            }
        }
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.paths
            .lock()
            .map(|guard| guard.iter().any(|p| p == path))
            .unwrap_or(false)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveFlowAttachmentArgs {
    pub flow_id: String,
    pub side: String,
    pub attachment_id: String,
    pub filename: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedAttachmentResult {
    pub saved_path: String,
    pub filename: String,
    pub size_bytes: u64,
}

fn is_valid_attachment_id(id: &str) -> bool {
    if id == "body" {
        return true;
    }
    if let Some(rest) = id.strip_prefix("part-") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_windows_reserved_name(name: &str) -> bool {
    let first_segment = name.split('.').next().unwrap_or(name).trim_end();
    let upper = first_segment.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

#[cfg(target_os = "macos")]
fn mark_downloaded_origin(path: &Path) -> Result<(), AppError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|e| {
        AppError::Platform(format!("Invalid file path for quarantine attribute: {e}"))
    })?;
    let attr_name = CString::new("com.apple.quarantine")
        .map_err(|e| AppError::Platform(format!("Invalid quarantine attribute name: {e}")))?;
    let ts_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 0081 = kLSQuarantineAgentTypeWebDownload (downloaded from network; triggers Gatekeeper checks)
    let value = format!("0081;{ts_secs:08x};GlassProxy;");
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            attr_name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(AppError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn mark_downloaded_origin(path: &Path) -> Result<(), AppError> {
    use std::ffi::OsString;

    let mut ads_path = OsString::from(path.as_os_str());
    ads_path.push(":Zone.Identifier");
    fs::write(PathBuf::from(ads_path), b"[ZoneTransfer]\r\nZoneId=3\r\n")?;
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn mark_downloaded_origin(_path: &Path) -> Result<(), AppError> {
    Ok(())
}

pub fn sanitize_filename(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = basename
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();

    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "attachment.bin".to_string();
    }

    let (raw_stem, raw_ext) = match trimmed.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.chars().count() <= 16 => {
            (s.trim_end_matches([' ', '.']), format!(".{e}"))
        }
        _ => (trimmed, String::new()),
    };

    let mut stem = if raw_stem.is_empty() {
        "attachment".to_string()
    } else if is_windows_reserved_name(raw_stem) {
        format!("file_{raw_stem}")
    } else {
        raw_stem.to_string()
    };

    let max_stem = MAX_FILENAME_CHARS.saturating_sub(raw_ext.chars().count()).max(8);
    if stem.chars().count() > max_stem {
        stem = stem.chars().take(max_stem).collect();
        stem = stem.trim_end_matches([' ', '.']).to_string();
        if stem.is_empty() {
            stem = "attachment".to_string();
        }
    }

    format!("{stem}{raw_ext}")
}

fn split_stem_ext(filename: &str) -> (&str, &str) {
    match filename.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 16 => {
            (stem, &filename[stem.len()..])
        }
        _ => (filename, ""),
    }
}

fn open_unique_file(path: &Path, unix_mode: Option<u32>) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(mode) = unix_mode {
            opts.mode(mode);
        }
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    opts.open(path)
}

pub(crate) fn allocate_unique_file_with_mode(
    dir: &Path,
    filename: &str,
    unix_mode: Option<u32>,
) -> Result<(PathBuf, String, File), AppError> {
    let safe_name = sanitize_filename(filename);
    let first_path = dir.join(&safe_name);
    match open_unique_file(&first_path, unix_mode) {
        Ok(file) => return Ok((first_path, safe_name, file)),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(AppError::Io(err)),
    }

    let (stem, ext) = split_stem_ext(&safe_name);
    for idx in 1..=999u32 {
        let candidate_name = format!("{stem} ({idx}){ext}");
        let candidate_path = dir.join(&candidate_name);
        match open_unique_file(&candidate_path, unix_mode) {
            Ok(file) => return Ok((candidate_path, candidate_name, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(AppError::Io(err)),
        }
    }

    Err(AppError::Platform(format!(
        "Too many duplicate files named '{safe_name}' in {}",
        dir.display()
    )))
}

fn allocate_unique_file(dir: &Path, filename: &str) -> Result<(PathBuf, String, File), AppError> {
    allocate_unique_file_with_mode(dir, filename, None)
}

pub(crate) fn parse_filename_from_content_disposition(header: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix("filename=") {
            let unquoted = rest.trim().trim_matches('"').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

#[tauri::command]
pub async fn save_flow_attachment(
    app: AppHandle,
    engine: State<'_, EngineManager>,
    registry: State<'_, ExportedFilesRegistry>,
    args: SaveFlowAttachmentArgs,
) -> Result<SavedAttachmentResult, AppError> {
    let side = args.side.trim().to_ascii_lowercase();
    if side != "request" && side != "response" {
        return Err(AppError::Config(
            "side must be 'request' or 'response'.".into(),
        ));
    }
    let flow_id = args.flow_id.trim();
    if flow_id.is_empty() || flow_id.contains(['/', '\\', '?', '#']) {
        return Err(AppError::Config("Invalid flowId.".into()));
    }
    let attachment_id = args.attachment_id.trim();
    if !is_valid_attachment_id(attachment_id) {
        return Err(AppError::Config("Invalid attachmentId.".into()));
    }

    let conn = engine
        .current_connection()
        .ok_or_else(|| AppError::engine("ENGINE_NOT_RUNNING", "Capture engine is not running."))?;

    let mut url = Url::parse(&conn.control_base_url)
        .map_err(|e| AppError::Config(format!("Invalid engine control URL: {e}")))?;
    url.path_segments_mut()
        .map_err(|()| AppError::Config("Engine control URL cannot be a base.".into()))?
        .pop_if_empty()
        .extend(["flows", flow_id, "attachments", &side, attachment_id]);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()?;

    let resp = client
        .get(url)
        .bearer_auth(&conn.session_token)
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();
        return Err(AppError::Platform(format!(
            "Failed to fetch attachment from engine ({status}): {body_text}"
        )));
    }

    let header_filename = resp
        .headers()
        .get(reqwest::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_filename_from_content_disposition);

    let suggested = args
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(header_filename)
        .unwrap_or_else(|| "attachment.bin".to_string());

    let bytes = resp.bytes().await?;
    let size_bytes = bytes.len() as u64;

    let target_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().desktop_dir())
        .unwrap_or_else(|_| std::env::temp_dir());

    let (saved_path, final_name) = tokio::task::spawn_blocking(move || -> Result<(PathBuf, String), AppError> {
        fs::create_dir_all(&target_dir)?;
        let (path, name, mut file) = allocate_unique_file(&target_dir, &suggested)?;
        let write_result = file.write_all(&bytes).and_then(|()| file.flush());
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&path);
            return Err(AppError::Io(err));
        }
        if let Err(err) = mark_downloaded_origin(&path) {
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        Ok((path, name))
    })
    .await
    .map_err(|e| AppError::Platform(format!("Attachment export task failed: {e}")))??;

    registry.record(saved_path.clone());

    Ok(SavedAttachmentResult {
        saved_path: saved_path.to_string_lossy().to_string(),
        filename: final_name,
        size_bytes,
    })
}

#[tauri::command]
pub fn reveal_exported_file(
    registry: State<'_, ExportedFilesRegistry>,
    path: String,
) -> Result<(), AppError> {
    let target = PathBuf::from(&path);
    if !registry.contains(&target) {
        return Err(AppError::Config(
            "Requested file was not exported during this session.".into(),
        ));
    }
    if !target.exists() {
        return Err(AppError::Platform(
            "Exported file no longer exists on disk.".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(&target)
            .status()?;
        if !status.success() {
            return Err(AppError::Platform(
                "Failed to reveal file in Finder.".into(),
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(format!("/select,{}", target.display()))
            .spawn()?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let dir = target.parent().unwrap_or(&target);
        std::process::Command::new("xdg-open").arg(dir).spawn()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_traversal_and_reserved_filenames() {
        assert_eq!(sanitize_filename("../../evil/avatar.jpg"), "avatar.jpg");
        assert_eq!(sanitize_filename("头像:test*.png"), "头像_test_.png");
        assert_eq!(sanitize_filename("CON.txt"), "file_CON.txt");
        assert_eq!(sanitize_filename("NUL.log.txt"), "file_NUL.log.txt");
        assert_eq!(sanitize_filename("COM1.log.bak"), "file_COM1.log.bak");
        assert_eq!(sanitize_filename("COM\u{00B9}.txt"), "file_COM\u{00B9}.txt");
        assert_eq!(sanitize_filename("..."), "attachment.bin");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn writes_macos_quarantine_attribute_on_exported_file() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let path = std::env::temp_dir().join(format!(
            "glass-quarantine-test-{}.bin",
            std::process::id()
        ));
        fs::write(&path, b"hello").unwrap();
        mark_downloaded_origin(&path).expect("should set com.apple.quarantine xattr");

        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let attr_name = CString::new("com.apple.quarantine").unwrap();
        let mut buf = [0u8; 128];
        let len = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                attr_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                0,
            )
        };
        let _ = fs::remove_file(&path);
        assert!(len > 0, "quarantine xattr should be readable");
        let val = std::str::from_utf8(&buf[..len as usize]).unwrap();
        assert!(val.starts_with("0081;"), "unexpected quarantine value: {val}");
        assert!(val.contains(";GlassProxy;"), "unexpected quarantine agent: {val}");
    }

    #[test]
    fn validates_attachment_ids() {
        assert!(is_valid_attachment_id("body"));
        assert!(is_valid_attachment_id("part-0"));
        assert!(is_valid_attachment_id("part-12"));
        assert!(!is_valid_attachment_id("part-"));
        assert!(!is_valid_attachment_id("../secret"));
        assert!(!is_valid_attachment_id("part-1/foo"));
    }

    #[test]
    fn allocates_unique_filenames_without_clobbering() {
        let dir = std::env::temp_dir().join(format!("glass-export-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (p1, n1, _) = allocate_unique_file(&dir, "avatar.jpg").unwrap();
        let (p2, n2, _) = allocate_unique_file(&dir, "avatar.jpg").unwrap();
        assert_eq!(n1, "avatar.jpg");
        assert_eq!(n2, "avatar (1).jpg");
        assert_ne!(p1, p2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn allocates_secret_files_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "glass-export-mode-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (path, name, file) =
            allocate_unique_file_with_mode(&dir, "glassproxy-ca-deadbeef.p12", Some(0o600))
                .unwrap();
        drop(file);
        assert_eq!(name, "glassproxy-ca-deadbeef.p12");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "exported CA backup must have 0600 permissions");

        let _ = fs::remove_dir_all(&dir);
    }
}
