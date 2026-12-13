use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

use crate::runtime::describe_runtime_conflict;

/// OS kernel-managed single-instance lock (`<root_dir>/.glassproxy.instance.lock`).
/// Prevents concurrent GlassProxy GUI or headless daemon instances from fighting over
/// the same data directory, SQLite WAL, Android ADB proxy guard, and WireGuard keys;
/// automatically released by the OS kernel on normal exit or crash.
pub struct AppInstanceLock(File);

impl Drop for AppInstanceLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Authoritative OS-kernel liveness probe for a GlassProxy data directory.
/// Returns `true` only when another process actively holds `.glassproxy.instance.lock`.
/// Never creates directories or lock files on disk.
pub fn is_instance_lock_held(root_dir: &Path) -> bool {
    let lock_path = root_dir.join(".glassproxy.instance.lock");
    if !lock_path.exists() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

pub fn acquire_single_instance_lock(root_dir: &Path) -> Result<AppInstanceLock, std::io::Error> {
    std::fs::create_dir_all(root_dir)?;
    let lock_path = root_dir.join(".glassproxy.instance.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(AppInstanceLock(file)),
        Err(TryLockError::WouldBlock) => {
            let detail = describe_runtime_conflict(&root_dir.join("runtime.json")).unwrap_or_else(
                || "Another GlassProxy instance is already running for this data directory.".into(),
            );
            Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, detail))
        }
        Err(TryLockError::Error(err)) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentAccessMode;
    use crate::runtime::{now_epoch_ms, write_runtime_atomic, RuntimeInfo, RuntimeMode, RUNTIME_SCHEMA_VERSION};

    #[test]
    fn single_instance_lock_blocks_second_holder_with_runtime_hint() {
        let dir = std::env::temp_dir().join(format!(
            "glass-instance-lock-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let first = acquire_single_instance_lock(&dir).expect("first instance acquires lock");
        let rt = RuntimeInfo {
            schema_version: RUNTIME_SCHEMA_VERSION,
            protocol_version: 1,
            mode: RuntimeMode::Headless,
            host_pid: std::process::id(),
            engine_pid: std::process::id(),
            generation: 1,
            started_at_ms: now_epoch_ms(),
            control_base_url: "http://127.0.0.1:50001/api/v1".into(),
            ws_url: "ws://127.0.0.1:50001/api/v1/ws".into(),
            proxy_host: "127.0.0.1".into(),
            proxy_port: 8888,
            system_proxy_managed: false,
            access_mode: AgentAccessMode::Debug,
            allow_cli_unredacted: true,
            cli_token: Some("abc".into()),
            mcp_lan: None,
        };
        write_runtime_atomic(&dir.join("runtime.json"), &rt).expect("write runtime");

        let err = acquire_single_instance_lock(&dir).err().expect("second instance rejected");
        assert!(err.to_string().contains("Headless Daemon"));
        assert!(err.to_string().contains("glassproxy daemon stop"));

        drop(first);
        let second =
            acquire_single_instance_lock(&dir).expect("lock must release immediately on drop");
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
