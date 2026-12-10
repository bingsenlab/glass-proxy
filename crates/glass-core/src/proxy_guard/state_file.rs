use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::platform::PlatformProxySnapshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGuardStateFile {
    pub owner_pid: u32,
    pub active: bool,
    pub proxy_host: String,
    pub proxy_port: u16,
    pub updated_at_ms: u64,
    pub backup: PlatformProxySnapshot,
}

/// Cross-process exclusive file lock coordinating multiple GlassProxy instances
/// and the Python sidecar's emergency proxy recovery (`<state_path>.lock`).
pub struct StateFileLock {
    _file: File,
}

pub fn state_lock_path(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

pub fn acquire_state_lock(state_path: &Path) -> Result<StateFileLock, AppError> {
    let lock_path = state_lock_path(state_path);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock()?;
    Ok(StateFileLock { _file: file })
}

pub fn load_state(path: &Path) -> Result<Option<ProxyGuardStateFile>, AppError> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if content.trim().is_empty() {
        return Err(AppError::Proxy(format!(
            "Persisted system proxy backup file '{}' is empty/corrupted.",
            path.display()
        )));
    }
    let parsed = serde_json::from_str::<ProxyGuardStateFile>(&content)?;
    Ok(Some(parsed))
}

/// Atomically persist the proxy backup snapshot via an exclusive temp file + fsync + rename.
pub fn save_state_atomic(path: &Path, state: &ProxyGuardStateFile) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let suffix: u64 = rand::rng().random();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("proxy_guard_state.json");
    let tmp_path = path.with_file_name(format!(
        ".{file_name}.{}.{suffix:016x}.tmp",
        std::process::id()
    ));
    let json = serde_json::to_string_pretty(state)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> Result<(), AppError> {
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

pub fn remove_state(path: &Path) {
    let _ = fs::remove_file(path);
}
