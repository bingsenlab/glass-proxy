use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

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
        Err(TryLockError::WouldBlock) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "Another GlassProxy instance is already running for this data directory.",
        )),
        Err(TryLockError::Error(err)) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_instance_lock_blocks_second_holder_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "glass-instance-lock-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let first = acquire_single_instance_lock(&dir).expect("first instance acquires lock");
        assert!(
            acquire_single_instance_lock(&dir).is_err(),
            "second instance must be rejected while first lock is active"
        );
        drop(first);
        let second =
            acquire_single_instance_lock(&dir).expect("lock must release immediately on drop");
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
