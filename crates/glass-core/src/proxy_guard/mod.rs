pub mod state_file;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tracing::{info, warn};

use crate::error::AppError;
use crate::platform::{default_proxy_provider, ProxyConflictDiagnostic, SystemProxyProvider};
use crate::sidecar::process_guard::is_pid_alive;
use state_file::{
    acquire_state_lock, load_state, remove_state, save_state_atomic, ProxyGuardStateFile,
};

static GLOBAL_STATE_PATH: OnceLock<PathBuf> = OnceLock::new();

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyStatus {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub recovered_on_boot: bool,
    pub recovery_message: Option<String>,
    pub platform: String,
    pub active_services: Vec<String>,
    pub diagnostic: Option<ProxyConflictDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitRestoreOutcome {
    /// No active GlassProxy-owned system proxy snapshot needed restoration.
    NotManaged,
    /// An active snapshot owned by this process (or a dead owner) was restored cleanly.
    Restored,
    /// An active snapshot owned by this process failed to restore after retries.
    Failed(String),
}

pub struct ProxyGuard {
    state_path: PathBuf,
    provider: Arc<dyn SystemProxyProvider>,
    lock: Mutex<()>,
    recovery_notice: Mutex<Option<String>>,
}

impl ProxyGuard {
    pub fn new(state_path: PathBuf, provider: Arc<dyn SystemProxyProvider>) -> Self {
        let _ = GLOBAL_STATE_PATH.set(state_path.clone());
        Self {
            state_path,
            provider,
            lock: Mutex::new(()),
            recovery_notice: Mutex::new(None),
        }
    }

    /// Startup self-healing: if a previous crash left `active=true` with a dead PID, restore original OS proxy immediately.
    pub fn recover_if_dirty_on_boot(&self) -> Result<bool, AppError> {
        let _guard = self.lock.lock().expect("proxy guard mutex");
        let _flock = acquire_state_lock(&self.state_path)?;
        let Some(existing) = load_state(&self.state_path)? else {
            return Ok(false);
        };

        let my_pid = std::process::id();
        if existing.active && existing.owner_pid != my_pid && !is_pid_alive(existing.owner_pid) {
            warn!(
                stale_pid = existing.owner_pid,
                "Detected unclean shutdown with active system proxy; restoring original proxy snapshot"
            );
            self.provider.restore_snapshot(&existing.backup)?;
            remove_state(&self.state_path);
            if let Ok(mut notice) = self.recovery_notice.lock() {
                *notice = Some(
                    "Detected an unclean previous exit and automatically restored your original system proxy settings."
                        .to_string(),
                );
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn is_active(&self) -> bool {
        let Ok(_guard) = self.lock.lock() else {
            return false;
        };
        let Ok(_flock) = acquire_state_lock(&self.state_path) else {
            return false;
        };
        load_state(&self.state_path)
            .ok()
            .flatten()
            .is_some_and(|s| s.active && s.owner_pid == std::process::id())
    }

    pub fn enable(&self, host: &str, port: u16) -> Result<SystemProxyStatus, AppError> {
        let _guard = self.lock.lock().expect("proxy guard mutex");
        let _flock = acquire_state_lock(&self.state_path)?;

        let my_pid = std::process::id();
        let existing_state = load_state(&self.state_path)?;
        if let Some(ref existing) = existing_state {
            if existing.active && existing.owner_pid != my_pid && is_pid_alive(existing.owner_pid) {
                return Err(AppError::Proxy(format!(
                    "System proxy is currently managed by another running GlassProxy instance (PID {}).",
                    existing.owner_pid
                )));
            }
        }

        // Idempotent guard: NEVER overwrite original backups for already-managed services,
        // while still capturing any newly active interface (e.g. Wi-Fi -> Ethernet switch) before modifying it.
        // Preserve original endpoints verbatim (including disabled ones) so user settings are never lost.
        let fresh = self.provider.capture_snapshot()?;
        let backup = match existing_state {
            Some(existing) if existing.active => merge_snapshots(existing.backup, fresh.clone()),
            _ => fresh.clone(),
        };

        let state = ProxyGuardStateFile {
            owner_pid: my_pid,
            active: true,
            proxy_host: host.to_string(),
            proxy_port: port,
            updated_at_ms: now_ms(),
            backup: backup.clone(),
        };
        save_state_atomic(&self.state_path, &state)?;

        // Configure only the currently active `fresh` services so removed/renamed historical
        // services in `backup` cannot fail re-enable while still being retained for full restore.
        match self.provider.enable_proxy_for_snapshot(&fresh, host, port) {
            Ok(services) => {
                let diagnostic = self.provider.diagnose_effectiveness(host, port);
                info!(
                    host,
                    port,
                    ?services,
                    effective_globally = diagnostic.effective_globally,
                    "System proxy enabled with backup snapshot persisted"
                );
                Ok(SystemProxyStatus {
                    enabled: true,
                    host: host.to_string(),
                    port,
                    recovered_on_boot: false,
                    recovery_message: None,
                    platform: self.provider.platform_name().to_string(),
                    active_services: services,
                    diagnostic: Some(diagnostic),
                })
            }
            Err(err) => {
                // Roll back OS settings; ONLY remove snapshot if restoration fully succeeded so recovery is never lost.
                match self.provider.restore_snapshot(&backup) {
                    Ok(()) => {
                        remove_state(&self.state_path);
                        Err(err)
                    }
                    Err(rb_err) => Err(AppError::Proxy(format!(
                        "{err}; rollback also failed (backup retained for recovery): {rb_err}"
                    ))),
                }
            }
        }
    }

    pub fn disable(&self, fallback_host: &str, fallback_port: u16) -> Result<SystemProxyStatus, AppError> {
        let _guard = self.lock.lock().expect("proxy guard mutex");
        let _flock = acquire_state_lock(&self.state_path)?;
        let my_pid = std::process::id();
        if let Some(existing) = load_state(&self.state_path)? {
            if existing.active {
                if existing.owner_pid != my_pid && is_pid_alive(existing.owner_pid) {
                    return Err(AppError::Proxy(format!(
                        "Cannot disable System Proxy owned by another running GlassProxy instance (PID {}).",
                        existing.owner_pid
                    )));
                }
                self.provider.restore_snapshot(&existing.backup)?;
                info!("Restored original system proxy settings from backup snapshot");
            }
            remove_state(&self.state_path);
        }

        Ok(SystemProxyStatus {
            enabled: false,
            host: fallback_host.to_string(),
            port: fallback_port,
            recovered_on_boot: false,
            recovery_message: None,
            platform: self.provider.platform_name().to_string(),
            active_services: Vec::new(),
            diagnostic: None,
        })
    }

    pub fn status(&self, current_host: &str, current_port: u16) -> Result<SystemProxyStatus, AppError> {
        let _guard = self.lock.lock().expect("proxy guard mutex");
        let _flock = acquire_state_lock(&self.state_path)?;
        let notice = self.recovery_notice.lock().ok().and_then(|n| n.clone());

        if let Some(existing) = load_state(&self.state_path)? {
            if existing.active {
                let still_pointing = self
                    .provider
                    .is_pointing_to(&existing.proxy_host, existing.proxy_port)
                    .unwrap_or(true);
                let diagnostic = if still_pointing {
                    Some(
                        self.provider
                            .diagnose_effectiveness(&existing.proxy_host, existing.proxy_port),
                    )
                } else {
                    None
                };
                return Ok(SystemProxyStatus {
                    enabled: still_pointing,
                    host: existing.proxy_host,
                    port: existing.proxy_port,
                    recovered_on_boot: notice.is_some(),
                    recovery_message: notice,
                    platform: self.provider.platform_name().to_string(),
                    active_services: self.provider.snapshot_services(&existing.backup),
                    diagnostic,
                });
            }
        }

        Ok(SystemProxyStatus {
            enabled: false,
            host: current_host.to_string(),
            port: current_port,
            recovered_on_boot: notice.is_some(),
            recovery_message: notice,
            platform: self.provider.platform_name().to_string(),
            active_services: Vec::new(),
            diagnostic: None,
        })
    }

    /// Restores OS proxy on exit/crash ONLY if owned by this process (or a dead owner).
    /// Returns a 3-state outcome distinguishing "nothing to restore", "restored", and "restore failed"
    /// so intentional operations (such as in-app updates) can abort before stopping the sidecar.
    pub fn restore_on_exit_checked(&self) -> ExitRestoreOutcome {
        let _guard = self.lock.lock().ok();
        restore_from_disk_with_retries_checked(
            &self.state_path,
            self.provider.as_ref(),
            3,
            Duration::from_millis(120),
        )
    }

    /// Restores OS proxy on exit/crash ONLY if owned by this process (or a dead owner).
    /// Returns `true` if an active snapshot was successfully restored.
    pub fn restore_on_exit_best_effort(&self) -> bool {
        matches!(self.restore_on_exit_checked(), ExitRestoreOutcome::Restored)
    }
}

/// Panic-hook safe synchronous restoration using the registered global state path.
pub fn restore_global_on_panic_best_effort() {
    if let Some(path) = GLOBAL_STATE_PATH.get() {
        let provider = default_proxy_provider();
        let _ = restore_from_disk_with_retries_checked(
            path,
            provider.as_ref(),
            3,
            Duration::from_millis(120),
        );
    }
}

fn merge_snapshots(
    existing: crate::platform::PlatformProxySnapshot,
    fresh: crate::platform::PlatformProxySnapshot,
) -> crate::platform::PlatformProxySnapshot {
    match (existing, fresh) {
        (
            crate::platform::PlatformProxySnapshot::Macos { mut services },
            crate::platform::PlatformProxySnapshot::Macos { services: new_svcs },
        ) => {
            for svc in new_svcs {
                if !services.iter().any(|s| s.service_name == svc.service_name) {
                    services.push(svc);
                }
            }
            crate::platform::PlatformProxySnapshot::Macos { services }
        }
        (orig, _) => orig,
    }
}

fn restore_from_disk_with_retries_checked(
    state_path: &Path,
    provider: &dyn SystemProxyProvider,
    max_attempts: usize,
    retry_delay: Duration,
) -> ExitRestoreOutcome {
    let _flock = match acquire_state_lock(state_path) {
        Ok(lock) => lock,
        Err(err) => {
            return ExitRestoreOutcome::Failed(format!(
                "Failed to acquire system proxy backup lock: {err}"
            ));
        }
    };
    let my_pid = std::process::id();
    let attempts = max_attempts.max(1);
    let existing = match load_state(state_path) {
        Ok(Some(state)) => state,
        Ok(None) => return ExitRestoreOutcome::NotManaged,
        Err(err) => {
            return ExitRestoreOutcome::Failed(format!(
                "Failed to read persisted system proxy backup state: {err}"
            ));
        }
    };

    if existing.active && (existing.owner_pid == my_pid || !is_pid_alive(existing.owner_pid)) {
        let mut last_err = String::from("Unknown OS proxy restoration error");
        for attempt in 1..=attempts {
            match provider.restore_snapshot(&existing.backup) {
                Ok(()) => {
                    remove_state(state_path);
                    return ExitRestoreOutcome::Restored;
                }
                Err(e) => {
                    last_err = e.to_string();
                    eprintln!(
                        "[GlassProxy] System proxy restore attempt {attempt}/{attempts} failed during exit/panic: {e}"
                    );
                    if attempt < attempts && !retry_delay.is_zero() {
                        std::thread::sleep(retry_delay);
                    }
                }
            }
        }
        return ExitRestoreOutcome::Failed(last_err);
    }

    ExitRestoreOutcome::NotManaged
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{MacProxyEndpoint, MacServiceProxySnapshot, PlatformProxySnapshot};

    struct MockProxyProvider {
        current: Mutex<PlatformProxySnapshot>,
        restore_calls: Mutex<Vec<PlatformProxySnapshot>>,
        fail_enable: Mutex<bool>,
        fail_restore: Mutex<bool>,
        fail_restore_times: Mutex<usize>,
    }

    impl MockProxyProvider {
        fn with_initial(server: &str, port: u16, enabled: bool) -> Self {
            let snap = PlatformProxySnapshot::Macos {
                services: vec![MacServiceProxySnapshot {
                    service_name: "Wi-Fi".to_string(),
                    http: MacProxyEndpoint {
                        enabled,
                        server: server.to_string(),
                        port,
                    },
                    https: MacProxyEndpoint {
                        enabled,
                        server: server.to_string(),
                        port,
                    },
                    bypass_domains: vec!["*.corp.internal".to_string()],
                }],
            };
            Self {
                current: Mutex::new(snap),
                restore_calls: Mutex::new(Vec::new()),
                fail_enable: Mutex::new(false),
                fail_restore: Mutex::new(false),
                fail_restore_times: Mutex::new(0),
            }
        }
    }

    impl SystemProxyProvider for MockProxyProvider {
        fn platform_name(&self) -> &'static str {
            "macos"
        }

        fn capture_snapshot(&self) -> Result<PlatformProxySnapshot, AppError> {
            Ok(self.current.lock().unwrap().clone())
        }

        fn enable_proxy(&self, host: &str, port: u16) -> Result<Vec<String>, AppError> {
            if *self.fail_enable.lock().unwrap() {
                return Err(AppError::Platform("simulated enable failure".into()));
            }
            let mut cur = self.current.lock().unwrap();
            *cur = PlatformProxySnapshot::Macos {
                services: vec![MacServiceProxySnapshot {
                    service_name: "Wi-Fi".to_string(),
                    http: MacProxyEndpoint {
                        enabled: true,
                        server: host.to_string(),
                        port,
                    },
                    https: MacProxyEndpoint {
                        enabled: true,
                        server: host.to_string(),
                        port,
                    },
                    bypass_domains: vec!["localhost".to_string()],
                }],
            };
            Ok(vec!["Wi-Fi".to_string()])
        }

        fn restore_snapshot(&self, snapshot: &PlatformProxySnapshot) -> Result<(), AppError> {
            if *self.fail_restore.lock().unwrap() {
                return Err(AppError::Platform("simulated restore failure".into()));
            }
            let mut remaining = self.fail_restore_times.lock().unwrap();
            if *remaining > 0 {
                *remaining -= 1;
                return Err(AppError::Platform("transient restore failure".into()));
            }
            drop(remaining);
            *self.current.lock().unwrap() = snapshot.clone();
            self.restore_calls.lock().unwrap().push(snapshot.clone());
            Ok(())
        }

        fn is_pointing_to(&self, host: &str, port: u16) -> Result<bool, AppError> {
            let cur = self.current.lock().unwrap();
            if let PlatformProxySnapshot::Macos { services } = &*cur {
                return Ok(services[0].http.enabled
                    && services[0].http.server == host
                    && services[0].http.port == port);
            }
            Ok(false)
        }

        fn snapshot_services(&self, _snapshot: &PlatformProxySnapshot) -> Vec<String> {
            vec!["Wi-Fi".to_string()]
        }

        fn diagnose_effectiveness(&self, host: &str, port: u16) -> ProxyConflictDiagnostic {
            ProxyConflictDiagnostic::ok(Some("en0".to_string()), format!("{host}:{port}"))
        }
    }

    #[test]
    fn idempotent_enable_preserves_original_backup_and_disable_restores_it() {
        let tmp = std::env::temp_dir().join(format!("glass-guard-idemp-{}.json", std::process::id()));
        remove_state(&tmp);
        let mock = Arc::new(MockProxyProvider::with_initial("10.1.2.3", 3128, true));
        let guard = ProxyGuard::new(tmp.clone(), mock.clone());

        guard.enable("127.0.0.1", 8888).expect("first enable");
        // Second enable must NOT clobber the original 10.1.2.3:3128 backup with 127.0.0.1:8888
        guard.enable("127.0.0.1", 8889).expect("second enable");

        guard.disable("127.0.0.1", 8889).expect("disable");
        let restored = mock.current.lock().unwrap().clone();
        let PlatformProxySnapshot::Macos { services } = restored else {
            panic!("expected macos snapshot");
        };
        assert!(services[0].http.enabled);
        assert_eq!(services[0].http.server, "10.1.2.3");
        assert_eq!(services[0].http.port, 3128);
        assert!(!tmp.exists());
    }

    #[test]
    fn boot_recovery_restores_stale_dead_pid_snapshot() {
        let tmp = std::env::temp_dir().join(format!("glass-guard-crash-{}.json", std::process::id()));
        remove_state(&tmp);
        let mock = Arc::new(MockProxyProvider::with_initial("127.0.0.1", 8888, true));

        // Simulate a dirty lock file left behind by a crashed PID
        let original_backup = PlatformProxySnapshot::Macos {
            services: vec![MacServiceProxySnapshot {
                service_name: "Wi-Fi".to_string(),
                http: MacProxyEndpoint {
                    enabled: false,
                    server: String::new(),
                    port: 0,
                },
                https: MacProxyEndpoint {
                    enabled: false,
                    server: String::new(),
                    port: 0,
                },
                bypass_domains: vec![],
            }],
        };
        save_state_atomic(
            &tmp,
            &ProxyGuardStateFile {
                owner_pid: 999_999_999,
                active: true,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: 8888,
                updated_at_ms: 1,
                backup: original_backup,
            },
        )
        .expect("write dirty lock");

        let guard = ProxyGuard::new(tmp.clone(), mock.clone());
        let recovered = guard.recover_if_dirty_on_boot().expect("recover");
        assert!(recovered);
        assert!(!tmp.exists());

        let status = guard.status("127.0.0.1", 8888).expect("status");
        assert!(!status.enabled);
        assert!(status.recovered_on_boot);
        assert!(status.recovery_message.is_some());
    }

    #[test]
    fn failed_enable_with_failed_rollback_preserves_state_file() {
        let tmp = std::env::temp_dir().join(format!("glass-guard-rb-{}.json", std::process::id()));
        remove_state(&tmp);
        let mock = Arc::new(MockProxyProvider::with_initial("10.1.2.3", 3128, true));
        *mock.fail_enable.lock().unwrap() = true;
        *mock.fail_restore.lock().unwrap() = true;
        let guard = ProxyGuard::new(tmp.clone(), mock.clone());

        let err = guard.enable("127.0.0.1", 8888).unwrap_err();
        assert!(err.to_string().contains("rollback also failed"));
        // Snapshot MUST remain on disk so crash/boot recovery can retry restoration
        assert!(tmp.exists());
        remove_state(&tmp);
    }

    #[test]
    fn merge_snapshots_adds_newly_discovered_macos_service() {
        let wifi = PlatformProxySnapshot::Macos {
            services: vec![MacServiceProxySnapshot {
                service_name: "Wi-Fi".to_string(),
                http: MacProxyEndpoint { enabled: false, server: String::new(), port: 0 },
                https: MacProxyEndpoint { enabled: false, server: String::new(), port: 0 },
                bypass_domains: vec![],
            }],
        };
        let eth = PlatformProxySnapshot::Macos {
            services: vec![MacServiceProxySnapshot {
                service_name: "USB 10/100/1000 LAN".to_string(),
                http: MacProxyEndpoint { enabled: true, server: "10.0.0.1".to_string(), port: 8080 },
                https: MacProxyEndpoint { enabled: true, server: "10.0.0.1".to_string(), port: 8080 },
                bypass_domains: vec!["*.local".to_string()],
            }],
        };
        let merged = merge_snapshots(wifi, eth);
        let PlatformProxySnapshot::Macos { services } = merged else {
            panic!("expected macos snapshot");
        };
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].service_name, "Wi-Fi");
        assert_eq!(services[1].service_name, "USB 10/100/1000 LAN");
    }

    #[test]
    fn rejects_disable_and_enable_when_owned_by_another_live_pid() {
        let tmp = std::env::temp_dir().join(format!(
            "glass-guard-foreign-{}.json",
            std::process::id()
        ));
        remove_state(&tmp);
        let mock = Arc::new(MockProxyProvider::with_initial("10.1.2.3", 3128, true));

        // Pick a live PID distinct from the current process (PID 1 on Unix; a live dummy child on Windows).
        #[cfg(unix)]
        let (foreign_pid, _dummy_child): (u32, Option<std::process::Child>) = (1u32, None);
        #[cfg(windows)]
        let (foreign_pid, mut _dummy_child) = {
            let child = std::process::Command::new("cmd")
                .args(["/C", "more"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn dummy live child process on Windows");
            (child.id(), Some(child))
        };
        assert_ne!(foreign_pid, std::process::id());
        save_state_atomic(
            &tmp,
            &ProxyGuardStateFile {
                owner_pid: foreign_pid,
                active: true,
                proxy_host: "127.0.0.1".to_string(),
                proxy_port: 8888,
                updated_at_ms: 1,
                backup: mock.capture_snapshot().unwrap(),
            },
        )
        .expect("write foreign active state");

        let guard = ProxyGuard::new(tmp.clone(), mock.clone());
        assert!(guard.disable("127.0.0.1", 8888).is_err());
        assert!(guard.enable("127.0.0.1", 8889).is_err());
        // Foreign snapshot must remain untouched on disk
        assert!(tmp.exists());
        assert!(mock.restore_calls.lock().unwrap().is_empty());
        #[cfg(windows)]
        if let Some(ref mut child) = _dummy_child {
            let _ = child.kill();
            let _ = child.wait();
        }
        remove_state(&tmp);
        let _ = std::fs::remove_file(state_file::state_lock_path(&tmp));
    }

    #[test]
    fn preserves_preexisting_disabled_endpoint_even_if_matching_host_port() {
        let tmp = std::env::temp_dir().join(format!(
            "glass-guard-preserve-{}.json",
            std::process::id()
        ));
        remove_state(&tmp);
        // Simulate another local tool's disabled 127.0.0.1:8888 saved before GlassProxy ran
        let mock = Arc::new(MockProxyProvider::with_initial("127.0.0.1", 8888, false));
        let guard = ProxyGuard::new(tmp.clone(), mock.clone());

        guard.enable("127.0.0.1", 8888).expect("enable proxy");
        guard.disable("127.0.0.1", 8888).expect("disable proxy");

        let restored = mock.restore_calls.lock().unwrap();
        assert_eq!(restored.len(), 1);
        let PlatformProxySnapshot::Macos { services } = &restored[0] else {
            panic!("expected macos snapshot");
        };
        assert!(!services[0].http.enabled);
        assert_eq!(services[0].http.server, "127.0.0.1");
        assert_eq!(services[0].http.port, 8888);
        assert!(!services[0].https.enabled);
        assert_eq!(services[0].https.server, "127.0.0.1");
        assert_eq!(services[0].https.port, 8888);

        remove_state(&tmp);
        let _ = std::fs::remove_file(state_file::state_lock_path(&tmp));
    }

    #[test]
    fn restore_on_exit_retries_transient_failure_and_clears_state() {
        let tmp = std::env::temp_dir().join(format!(
            "glass-guard-retry-{}.json",
            std::process::id()
        ));
        remove_state(&tmp);
        let mock = Arc::new(MockProxyProvider::with_initial("127.0.0.1", 6152, true));
        let guard = ProxyGuard::new(tmp.clone(), mock.clone());

        guard.enable("127.0.0.1", 8888).expect("enable proxy");
        *mock.fail_restore_times.lock().unwrap() = 2;

        let outcome =
            restore_from_disk_with_retries_checked(&tmp, mock.as_ref(), 3, Duration::ZERO);
        assert_eq!(outcome, ExitRestoreOutcome::Restored);
        assert!(!tmp.exists(), "state file should be removed after retry succeeds");
        assert_eq!(mock.restore_calls.lock().unwrap().len(), 1);

        // When no active snapshot exists, checked restore distinguishes NotManaged from Failed
        let idle = restore_from_disk_with_retries_checked(&tmp, mock.as_ref(), 3, Duration::ZERO);
        assert_eq!(idle, ExitRestoreOutcome::NotManaged);

        // When an active snapshot fails all retries, checked restore reports Failed and preserves state
        guard.enable("127.0.0.1", 8888).expect("re-enable proxy");
        *mock.fail_restore.lock().unwrap() = true;
        let failed = restore_from_disk_with_retries_checked(&tmp, mock.as_ref(), 2, Duration::ZERO);
        assert!(matches!(failed, ExitRestoreOutcome::Failed(ref msg) if msg.contains("simulated restore failure")));
        assert!(tmp.exists(), "state file must remain on disk when restore fails");

        // An existing truncated/empty backup file MUST report Failed rather than NotManaged
        std::fs::write(&tmp, "").expect("write truncated state file");
        let corrupted =
            restore_from_disk_with_retries_checked(&tmp, mock.as_ref(), 1, Duration::ZERO);
        assert!(matches!(corrupted, ExitRestoreOutcome::Failed(ref msg) if msg.contains("empty/corrupted")));

        remove_state(&tmp);
        let _ = std::fs::remove_file(state_file::state_lock_path(&tmp));
    }
}
