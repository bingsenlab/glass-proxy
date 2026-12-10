use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::Rng;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::AppError;
use crate::mobile::{
    AdbCertPushResult, AdbDevice, AdbDeviceList, AdbProxyActionOutcome, AndroidCertExportResult,
};

const ADB_VERSION_TIMEOUT: Duration = Duration::from_secs(2);
const ADB_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const ADB_CMD_TIMEOUT: Duration = Duration::from_secs(6);
const ADB_EXIT_BUDGET: Duration = Duration::from_millis(3500);
const ADB_EXIT_STEP_TIMEOUT: Duration = Duration::from_millis(1200);
const ADB_MAX_OUTPUT_BYTES: u64 = 1024 * 1024; // 1 MiB safety cap per stream
const ANDROID_REMOTE_CA_PATH: &str = "/sdcard/Download/GlassProxy-CA.crt";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct AdbManagedDeviceState {
    #[serde(default)]
    original_proxy: Option<String>,
    #[serde(default)]
    set_proxy: Option<String>,
    #[serde(default)]
    reverse_ports: BTreeSet<u16>,
    #[serde(default)]
    pending_restore: bool,
}

impl AdbManagedDeviceState {
    fn is_empty(&self) -> bool {
        self.set_proxy.is_none() && self.reverse_ports.is_empty()
    }

    fn has_managed_proxy(&self) -> bool {
        self.set_proxy.is_some()
    }

    fn depends_on_reverse_port(&self, port: u16) -> bool {
        let expected = format!("127.0.0.1:{port}");
        self.set_proxy.as_deref() == Some(expected.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AdbGuardStateFile {
    #[serde(default)]
    devices: HashMap<String, AdbManagedDeviceState>,
}

/// Tracks GlassProxy-owned Android `global http_proxy` backups and `adb reverse` mappings so
/// disconnect, app exit, sidecar crash, or device reconnect cleanly restores the user's device.
#[derive(Default)]
pub struct AdbProxyGuard {
    state_path: Option<PathBuf>,
    devices: Mutex<HashMap<String, AdbManagedDeviceState>>,
    suppressed_auto_reverse: Mutex<HashSet<String>>,
    auto_reverse_errors: Mutex<HashMap<String, String>>,
    last_poll_at: Mutex<Option<Instant>>,
    exiting: AtomicBool,
    pub(crate) sync_lock: Mutex<()>,
}

impl AdbProxyGuard {
    /// Initialize guard and load any leftover state from a previous crash or offline exit,
    /// marking loaded entries `pending_restore = true` so they auto-recover once devices are online.
    pub fn new(state_path: PathBuf) -> Self {
        let mut loaded = load_state_file(&state_path).unwrap_or_default().devices;
        loaded.retain(|_, st| !st.is_empty());
        for st in loaded.values_mut() {
            st.pending_restore = true;
        }
        if !loaded.is_empty() {
            let _ = write_state_file_atomic(&state_path, &loaded);
        }
        Self {
            state_path: Some(state_path),
            devices: Mutex::new(loaded),
            suppressed_auto_reverse: Mutex::new(HashSet::new()),
            auto_reverse_errors: Mutex::new(HashMap::new()),
            last_poll_at: Mutex::new(None),
            exiting: AtomicBool::new(false),
            sync_lock: Mutex::new(()),
        }
    }

    pub fn mark_exiting(&self) {
        self.exiting.store(true, Ordering::SeqCst);
    }

    pub fn has_pending_restore(&self) -> bool {
        self.devices
            .lock()
            .ok()
            .is_some_and(|map| map.values().any(|st| st.pending_restore && !st.is_empty()))
    }

    pub fn has_managed_devices(&self) -> bool {
        self.devices
            .lock()
            .ok()
            .is_some_and(|map| map.values().any(|st| !st.is_empty()))
    }

    pub fn polled_within(&self, window: Duration) -> bool {
        self.last_poll_at
            .lock()
            .ok()
            .and_then(|ts| *ts)
            .is_some_and(|t| t.elapsed() < window)
    }

    fn mark_polled_now(&self) {
        if let Ok(mut ts) = self.last_poll_at.lock() {
            *ts = Some(Instant::now());
        }
    }

    fn get_state(&self, serial: &str) -> Option<AdbManagedDeviceState> {
        self.devices.lock().ok()?.get(serial).cloned()
    }

    fn snapshot_all(&self) -> HashMap<String, AdbManagedDeviceState> {
        self.devices
            .lock()
            .ok()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    fn persist_map(&self, map: &HashMap<String, AdbManagedDeviceState>) -> Result<(), AppError> {
        if let Some(ref path) = self.state_path {
            write_state_file_atomic(path, map)?;
        }
        Ok(())
    }

    fn update_device<F>(&self, serial: &str, mutate: F) -> Result<Option<AdbManagedDeviceState>, AppError>
    where
        F: FnOnce(&mut AdbManagedDeviceState),
    {
        let mut map = self
            .devices
            .lock()
            .map_err(|_| AppError::Platform("ADB guard mutex poisoned".into()))?;
        let prev = map.get(serial).cloned();
        let mut candidate = map.clone();
        let entry = candidate.entry(serial.to_string()).or_default();
        mutate(entry);
        if entry.is_empty() {
            candidate.remove(serial);
        }
        self.persist_map(&candidate)?;
        *map = candidate;
        Ok(prev)
    }

    fn rollback_device(&self, serial: &str, prev: Option<AdbManagedDeviceState>) {
        let Ok(mut map) = self.devices.lock() else {
            return;
        };
        match prev {
            Some(st) if !st.is_empty() => {
                map.insert(serial.to_string(), st);
            }
            _ => {
                map.remove(serial);
            }
        }
        let _ = self.persist_map(&map);
    }

    fn update_device_best_effort<F>(&self, serial: &str, mutate: F)
    where
        F: FnOnce(&mut AdbManagedDeviceState),
    {
        let Ok(mut map) = self.devices.lock() else {
            return;
        };
        if let Some(entry) = map.get_mut(serial) {
            mutate(entry);
            if entry.is_empty() {
                map.remove(serial);
            }
            let _ = self.persist_map(&map);
        }
    }

    fn suppress_auto_reverse(&self, serial: &str) {
        if let Ok(mut set) = self.suppressed_auto_reverse.lock() {
            set.insert(serial.to_string());
        }
    }

    fn unsuppress_auto_reverse(&self, serial: &str) {
        if let Ok(mut set) = self.suppressed_auto_reverse.lock() {
            set.remove(serial);
        }
    }

    fn is_auto_reverse_suppressed(&self, serial: &str) -> bool {
        self.suppressed_auto_reverse
            .lock()
            .ok()
            .is_some_and(|set| set.contains(serial))
    }

    fn set_auto_reverse_error(&self, serial: &str, err: String) {
        if let Ok(mut map) = self.auto_reverse_errors.lock() {
            map.insert(serial.to_string(), err);
        }
    }

    fn clear_auto_reverse_error(&self, serial: &str) {
        if let Ok(mut map) = self.auto_reverse_errors.lock() {
            map.remove(serial);
        }
    }

    fn get_auto_reverse_error(&self, serial: &str) -> Option<String> {
        self.auto_reverse_errors
            .lock()
            .ok()
            .and_then(|map| map.get(serial).cloned())
    }

    fn retain_online_transient_state(&self, online_serials: &HashSet<&str>) {
        if let Ok(mut set) = self.suppressed_auto_reverse.lock() {
            set.retain(|s| online_serials.contains(s.as_str()));
        }
        if let Ok(mut errs) = self.auto_reverse_errors.lock() {
            errs.retain(|s, _| online_serials.contains(s.as_str()));
        }
        // USB reverse mappings disappear when a device disconnects; drop stale reverse ownership
        // for offline devices while preserving `set_proxy` / `original_proxy` for recovery.
        if let Ok(mut map) = self.devices.lock() {
            let mut changed = false;
            for (serial, st) in map.iter_mut() {
                if !online_serials.contains(serial.as_str()) && !st.reverse_ports.is_empty() {
                    st.reverse_ports.clear();
                    changed = true;
                }
            }
            if changed {
                map.retain(|_, st| !st.is_empty());
                let _ = self.persist_map(&map);
            }
        }
    }
}

fn load_state_file(path: &Path) -> Option<AdbGuardStateFile> {
    let raw = fs::read_to_string(path).ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<AdbGuardStateFile>(&raw).ok()
}

fn write_state_file_atomic(
    path: &Path,
    devices: &HashMap<String, AdbManagedDeviceState>,
) -> Result<(), AppError> {
    if devices.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(AppError::Io(err)),
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let payload = AdbGuardStateFile {
        devices: devices.clone(),
    };
    let json = serde_json::to_vec_pretty(&payload)
        .map_err(|e| AppError::Platform(format!("Failed to serialize ADB guard state: {e}")))?;

    let suffix: u64 = rand::rng().random();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("adb_guard_state.json");
    let tmp = path.with_file_name(format!(
        ".{file_name}.{}.{suffix:016x}.tmp",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&json)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(AppError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(AppError::Io(err));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawAdbDevice {
    serial: String,
    state: String,
    model: Option<String>,
    device: Option<String>,
}

fn new_adb_command(program: &Path) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn run_adb(adb: &Path, args: &[&str], timeout: Duration) -> Result<Output, AppError> {
    run_adb_cancellable(adb, args, timeout, None)
}

/// Run an `adb` command with a hard wall-clock timeout, optional exit cancellation flag, and bounded
/// output capture so a hung daemon or disconnected USB transport can never freeze exit cleanup.
fn run_adb_cancellable(
    adb: &Path,
    args: &[&str],
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<Output, AppError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Err(AppError::Platform("adb command cancelled for shutdown".into()));
    }
    let mut child = new_adb_command(adb)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe.take(ADB_MAX_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(ADB_MAX_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(AppError::Platform("adb command cancelled for shutdown".into()));
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(AppError::Platform(format!(
                        "adb command timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn is_adb_daemon_listening() -> bool {
    // If the user configured a custom ADB socket or remote server address, don't assume
    // local 127.0.0.1:5037 represents their daemon; let normal `adb devices -l` probe it.
    for key in ["ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS"] {
        if std::env::var(key)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return true;
        }
    }
    let port = std::env::var("ANDROID_ADB_SERVER_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(5037);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok()
}

fn resolve_adb_binary() -> Option<PathBuf> {
    let binary_name = if cfg!(target_os = "windows") {
        "adb.exe"
    } else {
        "adb"
    };

    // 1. Check PATH first
    if let Ok(out) = run_adb(Path::new(binary_name), &["version"], ADB_VERSION_TIMEOUT) {
        if out.status.success() {
            return Some(PathBuf::from(binary_name));
        }
    }

    // 2. Check common Android SDK / Homebrew paths (GUI apps on macOS often miss shell PATH)
    let mut candidates: Vec<PathBuf> = Vec::new();
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Ok(sdk) = std::env::var(env_key) {
            candidates.push(PathBuf::from(sdk).join("platform-tools").join(binary_name));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(home).join("Library/Android/sdk/platform-tools/adb"));
        }
        candidates.push(PathBuf::from("/opt/homebrew/bin/adb"));
        candidates.push(PathBuf::from("/usr/local/bin/adb"));
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(local_app_data)
                    .join("Android")
                    .join("Sdk")
                    .join("platform-tools")
                    .join("adb.exe"),
            );
        }
    }

    candidates.into_iter().find(|candidate| candidate.is_file())
}

fn validate_serial(serial: &str) -> Result<&str, AppError> {
    let trimmed = serial.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-' | '[' | ']'))
    {
        return Err(AppError::Config("Invalid ADB device serial".into()));
    }
    Ok(trimmed)
}

/// Strictly validate and canonicalize an Android `http_proxy` endpoint (`host:port`)
/// so untrusted characters can never reach `adb shell`.
/// Android's legacy `settings global http_proxy` parser splits on `:`, so IPv6 endpoints
/// are explicitly rejected here with an actionable error.
fn validate_and_canonicalize_proxy_addr(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') || trimmed.matches(':').count() > 1 {
        return Err(AppError::Config(
            "Android's global http_proxy setting does not support IPv6 addresses. Use an IPv4 address (e.g. 127.0.0.1:8888) or hostname."
                .into(),
        ));
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(AppError::Config(format!(
            "Invalid Android proxy address '{trimmed}'. Expected host:port (e.g. 127.0.0.1:8888)"
        )));
    };
    let host_part = if let Ok(ip) = host.parse::<Ipv4Addr>() {
        ip.to_string()
    } else if !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && !host.starts_with('-')
        && !host.ends_with('-')
    {
        host.to_ascii_lowercase()
    } else {
        return Err(AppError::Config(format!(
            "Invalid host in Android proxy address '{trimmed}'"
        )));
    };

    let port: u16 = port_str.parse().map_err(|_| {
        AppError::Config(format!("Invalid port in Android proxy address '{trimmed}'"))
    })?;
    if port == 0 {
        return Err(AppError::Config(
            "Android proxy port must be between 1 and 65535".into(),
        ));
    }
    Ok(format!("{host_part}:{port}"))
}

fn parse_adb_devices_output(stdout: &str) -> Vec<RawAdbDevice> {
    let mut devices = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with('*') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        let mut model = None;
        let mut device = None;
        for token in parts {
            if let Some(v) = token.strip_prefix("model:") {
                model = Some(v.replace('_', " "));
            } else if let Some(v) = token.strip_prefix("device:") {
                device = Some(v.to_string());
            }
        }
        devices.push(RawAdbDevice {
            serial: serial.to_string(),
            state: state.to_string(),
            model,
            device,
        });
    }
    devices
}

fn normalize_android_http_proxy(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") || trimmed == ":0" {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Parse `adb reverse --list` into `remote_port -> local_target` (e.g. `8888 -> "tcp:8888"`).
fn parse_adb_reverse_map(stdout: &str) -> BTreeMap<u16, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 3 {
            if let Some(remote_str) = tokens[1].strip_prefix("tcp:") {
                if let Ok(remote_port) = remote_str.parse::<u16>() {
                    map.insert(remote_port, tokens[2].to_string());
                }
            }
        }
    }
    map
}

fn query_device_proxy_checked(
    adb: &Path,
    serial: &str,
    timeout: Duration,
) -> Result<Option<String>, AppError> {
    let out = run_adb(
        adb,
        &["-s", serial, "shell", "settings", "get", "global", "http_proxy"],
        timeout,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(AppError::Platform(if stderr.is_empty() {
            format!("Failed to read Android http_proxy on {serial}")
        } else {
            stderr
        }));
    }
    Ok(normalize_android_http_proxy(&String::from_utf8_lossy(&out.stdout)))
}

fn query_device_reverse_map_checked(
    adb: &Path,
    serial: &str,
    timeout: Duration,
) -> Result<BTreeMap<u16, String>, AppError> {
    let out = run_adb(adb, &["-s", serial, "reverse", "--list"], timeout)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(AppError::Platform(if stderr.is_empty() {
            format!("Failed to list adb reverse mappings on {serial}")
        } else {
            stderr
        }));
    }
    Ok(parse_adb_reverse_map(&String::from_utf8_lossy(&out.stdout)))
}

fn write_device_proxy_raw(
    adb: &Path,
    serial: &str,
    proxy_addr: Option<&str>,
    timeout: Duration,
) -> Result<(), AppError> {
    if let Some(addr) = proxy_addr {
        let out = run_adb(
            adb,
            &[
                "-s",
                serial,
                "shell",
                "settings",
                "put",
                "global",
                "http_proxy",
                addr,
            ],
            timeout,
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(AppError::Platform(format!(
                "Failed to set Android http_proxy on {serial}: {stderr}"
            )));
        }
    } else {
        // Write ":0" first to immediately trigger Android ConnectivityManager proxy broadcast,
        // then delete the key so settings remain clean.
        let out_zero = run_adb(
            adb,
            &[
                "-s",
                serial,
                "shell",
                "settings",
                "put",
                "global",
                "http_proxy",
                ":0",
            ],
            timeout,
        )?;
        if !out_zero.status.success() {
            let stderr = String::from_utf8_lossy(&out_zero.stderr).trim().to_string();
            return Err(AppError::Platform(format!(
                "Failed to clear Android http_proxy on {serial}: {stderr}"
            )));
        }
        let _ = run_adb(
            adb,
            &["-s", serial, "shell", "settings", "delete", "global", "http_proxy"],
            timeout,
        );
    }
    Ok(())
}

/// Ensure `tcp:<port> -> tcp:<port>` exists on `serial`. Returns `Ok(true)` if GlassProxy newly
/// created the mapping (and recorded ownership), or `Ok(false)` if an identical mapping already existed.
fn ensure_reverse_inner(
    adb: &Path,
    serial: &str,
    port: u16,
    guard: &AdbProxyGuard,
    timeout: Duration,
) -> Result<bool, AppError> {
    let spec = format!("tcp:{port}");
    let live_map = query_device_reverse_map_checked(adb, serial, timeout)?;
    if let Some(existing_target) = live_map.get(&port) {
        if existing_target == &spec {
            return Ok(false);
        }
        return Err(AppError::Platform(format!(
            "Port {spec} on {serial} is already bound to another target ({existing_target}); refusing to overwrite external reverse mapping."
        )));
    }

    let prev = guard.update_device(serial, |st| {
        st.reverse_ports.insert(port);
    })?;

    let out = run_adb(
        adb,
        &["-s", serial, "reverse", "--no-rebind", &spec, &spec],
        timeout,
    );
    match out {
        Ok(o) if o.status.success() => Ok(true),
        Ok(o) => {
            guard.rollback_device(serial, prev);
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            Err(AppError::Platform(format!(
                "adb reverse failed for {serial}: {detail}"
            )))
        }
        Err(err) => {
            let confirmed_absent = query_device_reverse_map_checked(adb, serial, ADB_PROBE_TIMEOUT)
                .ok()
                .is_some_and(|map| map.get(&port) != Some(&spec));
            if confirmed_absent {
                guard.rollback_device(serial, prev);
            } else {
                guard.update_device_best_effort(serial, |st| st.pending_restore = true);
            }
            Err(err)
        }
    }
}

/// Remove a GlassProxy-owned `tcp:<port> -> tcp:<port>` mapping without touching external mappings.
fn remove_owned_reverse_inner(
    adb: &Path,
    serial: &str,
    port: u16,
    guard: &AdbProxyGuard,
    timeout: Duration,
) -> Result<(), AppError> {
    let spec = format!("tcp:{port}");
    let live_map = query_device_reverse_map_checked(adb, serial, timeout)?;
    match live_map.get(&port) {
        Some(target) if target == &spec => {
            let out = run_adb(adb, &["-s", serial, "reverse", "--remove", &spec], timeout)?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(AppError::Platform(format!(
                    "Failed to remove adb reverse {spec} on {serial}: {stderr}"
                )));
            }
            guard.update_device_best_effort(serial, |st| {
                st.reverse_ports.remove(&port);
            });
            Ok(())
        }
        _ => {
            // Mapping already gone or replaced externally; clear our ownership cleanly.
            guard.update_device_best_effort(serial, |st| {
                st.reverse_ports.remove(&port);
            });
            Ok(())
        }
    }
}

/// Restore a GlassProxy-managed `http_proxy` back to `original_proxy`, preserving manual edits if
/// the user already changed `http_proxy` directly on the phone.
fn restore_managed_proxy_inner(
    adb: &Path,
    serial: &str,
    guard: &AdbProxyGuard,
    timeout: Duration,
) -> Result<AdbProxyActionOutcome, AppError> {
    let Some(st) = guard.get_state(serial) else {
        return Ok(AdbProxyActionOutcome::Unverified);
    };
    let Some(expected_managed) = st.set_proxy.as_deref() else {
        return Ok(AdbProxyActionOutcome::Unverified);
    };

    let live_proxy = query_device_proxy_checked(adb, serial, timeout)?;
    if live_proxy.as_deref() != Some(expected_managed) {
        // User or external tool already changed or cleared `http_proxy` on the phone; preserve it.
        guard.update_device_best_effort(serial, |entry| {
            entry.set_proxy = None;
            entry.original_proxy = None;
            if entry.reverse_ports.is_empty() {
                entry.pending_restore = false;
            }
        });
        return Ok(match live_proxy {
            Some(p) => AdbProxyActionOutcome::Restored { proxy: p },
            None => AdbProxyActionOutcome::Cleared,
        });
    }

    write_device_proxy_raw(adb, serial, st.original_proxy.as_deref(), timeout)?;
    let outcome = match st.original_proxy {
        Some(ref orig) => AdbProxyActionOutcome::Restored {
            proxy: orig.clone(),
        },
        None => AdbProxyActionOutcome::Cleared,
    };
    guard.update_device_best_effort(serial, |entry| {
        entry.set_proxy = None;
        entry.original_proxy = None;
        if entry.reverse_ports.is_empty() {
            entry.pending_restore = false;
        }
    });
    Ok(outcome)
}

fn recover_pending_device_on_online(adb: &Path, serial: &str, guard: &AdbProxyGuard) {
    let Some(st) = guard.get_state(serial) else {
        return;
    };
    if !st.pending_restore {
        return;
    }
    let mut proxy_ok = true;
    if st.has_managed_proxy() {
        if let Err(err) = restore_managed_proxy_inner(adb, serial, guard, ADB_PROBE_TIMEOUT) {
            warn!(serial, error = %err, "Failed to auto-restore pending Android http_proxy");
            proxy_ok = false;
        }
    }
    let mut reverses_ok = true;
    for port in st.reverse_ports.iter().copied() {
        if !proxy_ok && st.depends_on_reverse_port(port) {
            reverses_ok = false;
            continue;
        }
        if let Err(err) = remove_owned_reverse_inner(adb, serial, port, guard, ADB_PROBE_TIMEOUT) {
            warn!(serial, port, error = %err, "Failed to remove pending owned adb reverse");
            reverses_ok = false;
        }
    }
    if proxy_ok && reverses_ok {
        guard.update_device_best_effort(serial, |entry| {
            entry.pending_restore = false;
        });
    }
}

pub fn list_adb_devices_with_sync(
    guard: &AdbProxyGuard,
    auto_reverse_port: Option<u16>,
    passive: bool,
) -> AdbDeviceList {
    if guard.exiting.load(Ordering::SeqCst) {
        return AdbDeviceList {
            available: true,
            adb_path: None,
            devices: Vec::new(),
            error: Some("GlassProxy is shutting down.".to_string()),
            probe_skipped: true,
            availability_unverified: true,
            proxy_outcome: None,
        };
    }
    let _sync = guard.sync_lock.lock();
    if guard.exiting.load(Ordering::SeqCst) {
        return AdbDeviceList {
            available: true,
            adb_path: None,
            devices: Vec::new(),
            error: Some("GlassProxy is shutting down.".to_string()),
            probe_skipped: true,
            availability_unverified: true,
            proxy_outcome: None,
        };
    }
    guard.mark_polled_now();

    // When polling passively in the background without auto-reverse or pending recovery, do NOT
    // spawn `adb` if no local ADB server is listening (preserves `adb kill-server`).
    if passive && auto_reverse_port.is_none() && !guard.has_pending_restore() && !is_adb_daemon_listening() {
        return AdbDeviceList {
            available: true,
            adb_path: None,
            devices: Vec::new(),
            error: None,
            probe_skipped: false,
            availability_unverified: true,
            proxy_outcome: None,
        };
    }

    let Some(adb) = resolve_adb_binary() else {
        return AdbDeviceList {
            available: false,
            adb_path: None,
            devices: Vec::new(),
            error: Some(
                "adb was not found in PATH or standard Android SDK platform-tools locations."
                    .to_string(),
            ),
            probe_skipped: false,
            availability_unverified: false,
            proxy_outcome: None,
        };
    };

    let cancel = Some(&guard.exiting);
    let output = match run_adb_cancellable(&adb, &["devices", "-l"], ADB_PROBE_TIMEOUT, cancel) {
        Ok(o) => o,
        Err(err) => {
            return AdbDeviceList {
                available: true,
                adb_path: Some(adb.to_string_lossy().to_string()),
                devices: Vec::new(),
                error: Some(err.to_string()),
                probe_skipped: false,
                availability_unverified: false,
                proxy_outcome: None,
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return AdbDeviceList {
            available: true,
            adb_path: Some(adb.to_string_lossy().to_string()),
            devices: Vec::new(),
            error: Some(if stderr.is_empty() {
                "adb devices exited with a non-zero status".to_string()
            } else {
                stderr
            }),
            probe_skipped: false,
            availability_unverified: false,
            proxy_outcome: None,
        };
    }

    let raw_devices = parse_adb_devices_output(&String::from_utf8_lossy(&output.stdout));
    let online_serials: HashSet<&str> = raw_devices
        .iter()
        .filter(|d| d.state == "device")
        .map(|d| d.serial.as_str())
        .collect();
    guard.retain_online_transient_state(&online_serials);

    // 1. Recover any pending restore entries for devices that are now online.
    for serial in &online_serials {
        if guard.exiting.load(Ordering::SeqCst) {
            break;
        }
        recover_pending_device_on_online(&adb, serial, guard);
    }

    // 2. Apply `adbAutoReverse` for online unsuppressed devices that are NOT awaiting restore.
    if let Some(port) = auto_reverse_port.filter(|&p| p > 0) {
        for serial in &online_serials {
            if guard.exiting.load(Ordering::SeqCst) {
                break;
            }
            if guard.is_auto_reverse_suppressed(serial)
                || guard.get_state(serial).is_some_and(|st| st.pending_restore)
            {
                continue;
            }
            match ensure_reverse_inner(&adb, serial, port, guard, ADB_PROBE_TIMEOUT) {
                Ok(_) => guard.clear_auto_reverse_error(serial),
                Err(err) => guard.set_auto_reverse_error(serial, err.to_string()),
            }
        }
    }

    if guard.exiting.load(Ordering::SeqCst) {
        return AdbDeviceList {
            available: true,
            adb_path: Some(adb.to_string_lossy().to_string()),
            devices: Vec::new(),
            error: Some("GlassProxy is shutting down.".to_string()),
            probe_skipped: true,
            availability_unverified: false,
            proxy_outcome: None,
        };
    }

    // 3. Build rich per-device view for toolbar pill & Mobile Connect modal.
    let devices = raw_devices
        .into_iter()
        .map(|d| {
            let is_ready = d.state == "device";
            let (current_proxy, proxy_unknown) = if is_ready {
                match query_device_proxy_checked(&adb, &d.serial, ADB_PROBE_TIMEOUT) {
                    Ok(p) => (p, false),
                    Err(_) => (None, true),
                }
            } else {
                (None, false)
            };

            let (reverse_ports, external_reverse_ports, reverse_unknown) = if is_ready {
                match query_device_reverse_map_checked(&adb, &d.serial, ADB_PROBE_TIMEOUT) {
                    Ok(map) => {
                        let mut matching = Vec::new();
                        let mut external = Vec::new();
                        for (port, target) in map {
                            if target == format!("tcp:{port}") {
                                matching.push(port);
                            } else {
                                external.push(port);
                            }
                        }
                        (matching, external, false)
                    }
                    Err(_) => (Vec::new(), Vec::new(), true),
                }
            } else {
                (Vec::new(), Vec::new(), false)
            };

            let managed = guard.get_state(&d.serial);
            let managed_by_glass = managed.as_ref().is_some_and(|st| !st.is_empty());
            let proxy_managed_by_glass = managed.as_ref().is_some_and(|st| st.has_managed_proxy());
            let owned_reverse_ports: Vec<u16> = managed
                .as_ref()
                .map(|st| {
                    reverse_ports
                        .iter()
                        .copied()
                        .filter(|p| st.reverse_ports.contains(p))
                        .collect()
                })
                .unwrap_or_default();
            let auto_reverse_error = if auto_reverse_port.is_some() {
                guard.get_auto_reverse_error(&d.serial)
            } else {
                None
            };

            AdbDevice {
                serial: d.serial,
                state: d.state,
                model: d.model,
                device: d.device,
                current_proxy,
                proxy_unknown,
                reverse_ports,
                owned_reverse_ports,
                reverse_unknown,
                external_reverse_ports,
                managed_by_glass,
                proxy_managed_by_glass,
                auto_reverse_error,
            }
        })
        .collect();

    AdbDeviceList {
        available: true,
        adb_path: Some(adb.to_string_lossy().to_string()),
        devices,
        error: None,
        probe_skipped: false,
        availability_unverified: false,
        proxy_outcome: None,
    }
}

pub fn adb_toggle_reverse_tracked(
    serial: &str,
    port: u16,
    enable: bool,
    guard: &AdbProxyGuard,
) -> Result<(), AppError> {
    let serial = validate_serial(serial)?;
    if port == 0 {
        return Err(AppError::Config("Reverse port must be non-zero".into()));
    }
    let _sync = guard.sync_lock.lock();
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;

    if enable {
        guard.unsuppress_auto_reverse(serial);
        guard.clear_auto_reverse_error(serial);
        ensure_reverse_inner(&adb, serial, port, guard, ADB_CMD_TIMEOUT)?;
        Ok(())
    } else {
        let managed = guard.get_state(serial);
        let owns_port = managed
            .as_ref()
            .is_some_and(|st| st.reverse_ports.contains(&port));
        if !owns_port {
            let live_map = query_device_reverse_map_checked(&adb, serial, ADB_CMD_TIMEOUT)?;
            if let Some(target) = live_map.get(&port) {
                return Err(AppError::Platform(format!(
                    "Port tcp:{port} on {serial} ({target}) is not managed by GlassProxy; refusing to remove an external reverse mapping."
                )));
            }
            guard.suppress_auto_reverse(serial);
            return Ok(());
        }

        // If a GlassProxy loopback proxy depends on this reverse port, restore `http_proxy` first.
        if managed
            .as_ref()
            .is_some_and(|st| st.depends_on_reverse_port(port))
        {
            restore_managed_proxy_inner(&adb, serial, guard, ADB_CMD_TIMEOUT)?;
        }

        remove_owned_reverse_inner(&adb, serial, port, guard, ADB_CMD_TIMEOUT)?;
        guard.suppress_auto_reverse(serial);
        Ok(())
    }
}

pub fn adb_connect_usb_proxy_tracked(
    serial: &str,
    port: u16,
    guard: &AdbProxyGuard,
) -> Result<(), AppError> {
    let serial = validate_serial(serial)?;
    if port == 0 {
        return Err(AppError::Config("Proxy port must be non-zero".into()));
    }
    let _sync = guard.sync_lock.lock();
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;
    let safe_addr = validate_and_canonicalize_proxy_addr(&format!("127.0.0.1:{port}"))?;

    let live_proxy = query_device_proxy_checked(&adb, serial, ADB_CMD_TIMEOUT)?;
    let original_proxy = match guard.get_state(serial) {
        Some(st) if live_proxy.is_some() && live_proxy == st.set_proxy => st.original_proxy,
        _ => live_proxy,
    };
    if let Some(ref orig) = original_proxy {
        validate_and_canonicalize_proxy_addr(orig).map_err(|e| {
            AppError::Config(format!(
                "Existing Android proxy '{orig}' cannot be safely restored automatically ({e})."
            ))
        })?;
    }

    let created_reverse = ensure_reverse_inner(&adb, serial, port, guard, ADB_CMD_TIMEOUT)?;
    let prev = match guard.update_device(serial, |st| {
        st.original_proxy = original_proxy;
        st.set_proxy = Some(safe_addr.clone());
        st.pending_restore = false;
    }) {
        Ok(p) => p,
        Err(err) => {
            if created_reverse {
                let _ = remove_owned_reverse_inner(&adb, serial, port, guard, ADB_PROBE_TIMEOUT);
            }
            return Err(err);
        }
    };

    if let Err(err) = write_device_proxy_raw(&adb, serial, Some(&safe_addr), ADB_CMD_TIMEOUT) {
        // Only roll back if we can confirm the phone does NOT already have `safe_addr` applied;
        // on timeout / mid-write USB disconnect, preserve `original_proxy` as `pending_restore`!
        let confirmed_unapplied = query_device_proxy_checked(&adb, serial, ADB_PROBE_TIMEOUT)
            .ok()
            .is_some_and(|live| live.as_deref() != Some(safe_addr.as_str()));
        if confirmed_unapplied {
            guard.rollback_device(serial, prev);
            if created_reverse {
                let _ = remove_owned_reverse_inner(&adb, serial, port, guard, ADB_PROBE_TIMEOUT);
            }
        } else {
            guard.update_device_best_effort(serial, |st| st.pending_restore = true);
        }
        return Err(err);
    }

    guard.unsuppress_auto_reverse(serial);
    guard.clear_auto_reverse_error(serial);
    Ok(())
}

pub fn adb_set_proxy_tracked(
    serial: &str,
    proxy_addr: Option<&str>,
    guard: &AdbProxyGuard,
) -> Result<AdbProxyActionOutcome, AppError> {
    let serial = validate_serial(serial)?;
    let _sync = guard.sync_lock.lock();
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;

    if let Some(raw_addr) = proxy_addr.map(str::trim).filter(|s| !s.is_empty()) {
        let safe_addr = validate_and_canonicalize_proxy_addr(raw_addr)?;
        let live_proxy = query_device_proxy_checked(&adb, serial, ADB_CMD_TIMEOUT)?;
        let original_proxy = match guard.get_state(serial) {
            Some(st) if live_proxy.is_some() && live_proxy == st.set_proxy => st.original_proxy,
            _ => live_proxy,
        };
        if let Some(ref orig) = original_proxy {
            validate_and_canonicalize_proxy_addr(orig).map_err(|e| {
                AppError::Config(format!(
                    "Existing Android proxy '{orig}' cannot be safely restored automatically ({e})."
                ))
            })?;
        }

        let prev = guard.update_device(serial, |st| {
            st.original_proxy = original_proxy;
            st.set_proxy = Some(safe_addr.clone());
            st.pending_restore = false;
        })?;
        if let Err(err) = write_device_proxy_raw(&adb, serial, Some(&safe_addr), ADB_CMD_TIMEOUT) {
            let confirmed_unapplied = query_device_proxy_checked(&adb, serial, ADB_PROBE_TIMEOUT)
                .ok()
                .is_some_and(|live| live.as_deref() != Some(safe_addr.as_str()));
            if confirmed_unapplied {
                guard.rollback_device(serial, prev);
            } else {
                guard.update_device_best_effort(serial, |st| st.pending_restore = true);
            }
            return Err(err);
        }
        Ok(AdbProxyActionOutcome::Restored { proxy: safe_addr })
    } else if guard
        .get_state(serial)
        .is_some_and(|st| st.has_managed_proxy())
    {
        restore_managed_proxy_inner(&adb, serial, guard, ADB_CMD_TIMEOUT)
    } else {
        write_device_proxy_raw(&adb, serial, None, ADB_CMD_TIMEOUT)?;
        Ok(AdbProxyActionOutcome::Cleared)
    }
}

pub fn adb_restore_proxy_only(
    serial: &str,
    guard: &AdbProxyGuard,
) -> Result<AdbProxyActionOutcome, AppError> {
    let serial = validate_serial(serial)?;
    let _sync = guard.sync_lock.lock();
    if !guard
        .get_state(serial)
        .is_some_and(|st| st.has_managed_proxy())
    {
        return Ok(AdbProxyActionOutcome::Unverified);
    }
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;
    restore_managed_proxy_inner(&adb, serial, guard, ADB_CMD_TIMEOUT)
}

pub fn adb_disconnect_device(
    serial: &str,
    guard: &AdbProxyGuard,
) -> Result<AdbProxyActionOutcome, AppError> {
    let serial = validate_serial(serial)?;
    let _sync = guard.sync_lock.lock();
    guard.suppress_auto_reverse(serial);

    let Some(st) = guard.get_state(serial) else {
        return Ok(AdbProxyActionOutcome::Unverified);
    };
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;

    let mut errors = Vec::new();
    let mut proxy_failed = false;
    let mut outcome = AdbProxyActionOutcome::Unverified;

    if st.has_managed_proxy() {
        match restore_managed_proxy_inner(&adb, serial, guard, ADB_CMD_TIMEOUT) {
            Ok(o) => outcome = o,
            Err(err) => {
                proxy_failed = true;
                errors.push(format!("proxy restore failed: {err}"));
            }
        }
    }

    for port in st.reverse_ports.iter().copied() {
        if proxy_failed && st.depends_on_reverse_port(port) {
            errors.push(format!("kept reverse tcp:{port} until proxy restore succeeds"));
            continue;
        }
        if let Err(err) = remove_owned_reverse_inner(&adb, serial, port, guard, ADB_CMD_TIMEOUT) {
            errors.push(format!("reverse remove tcp:{port} failed: {err}"));
        }
    }

    if !errors.is_empty() {
        guard.update_device_best_effort(serial, |entry| {
            entry.pending_restore = true;
        });
        return Err(AppError::Platform(errors.join("; ")));
    }
    Ok(outcome)
}

/// Best-effort bounded cleanup invoked on app exit, tray quit, OS signal, or sidecar crash.
/// Sets `exiting = true` so any in-flight poll aborts immediately, counts lock wait inside the
/// exit budget, restores reachable devices, and persists `pending_restore = true` for the rest.
pub fn restore_all_managed_devices(guard: &AdbProxyGuard) {
    guard.exiting.store(true, Ordering::SeqCst);
    restore_managed_devices_inner(guard, ADB_EXIT_BUDGET, false);
}

/// Restore all GlassProxy-managed Android routes when the engine changes proxy port
/// so no phone is left pointing at a dead port (without marking the app as exiting).
pub fn restore_managed_devices_for_route_change(guard: &AdbProxyGuard) {
    restore_managed_devices_inner(guard, ADB_EXIT_BUDGET, false);
}

/// Restore only non-loopback (LAN) managed Android proxies when LAN listening is turned off,
/// leaving valid `127.0.0.1:<port>` USB capture sessions undisturbed.
pub fn restore_lan_managed_devices(guard: &AdbProxyGuard) {
    restore_managed_devices_inner(guard, ADB_EXIT_BUDGET, true);
}

fn restore_managed_devices_inner(guard: &AdbProxyGuard, budget: Duration, lan_only: bool) {
    if !guard.has_managed_devices() {
        return;
    }
    let deadline = Instant::now() + budget;
    let _sync = loop {
        match guard.sync_lock.try_lock() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    for (serial, st) in guard.snapshot_all() {
                        if lan_only
                            && st
                                .set_proxy
                                .as_deref()
                                .is_none_or(|p| p.starts_with("127.0.0.1:"))
                        {
                            continue;
                        }
                        guard.update_device_best_effort(&serial, |s| s.pending_restore = true);
                    }
                    return;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    };
    let snapshot: HashMap<String, AdbManagedDeviceState> = guard
        .snapshot_all()
        .into_iter()
        .filter(|(_, st)| {
            !lan_only
                || st
                    .set_proxy
                    .as_deref()
                    .is_some_and(|p| !p.starts_with("127.0.0.1:"))
        })
        .collect();
    if snapshot.is_empty() {
        return;
    }

    let Some(adb) = resolve_adb_binary() else {
        for serial in snapshot.keys() {
            guard.update_device_best_effort(serial, |st| st.pending_restore = true);
        }
        return;
    };

    let list_timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(ADB_EXIT_STEP_TIMEOUT);
    let online_serials: HashSet<String> = if list_timeout.is_zero() {
        HashSet::new()
    } else {
        run_adb(&adb, &["devices", "-l"], list_timeout)
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                parse_adb_devices_output(&String::from_utf8_lossy(&o.stdout))
                    .into_iter()
                    .filter(|d| d.state == "device")
                    .map(|d| d.serial)
                    .collect()
            })
            .unwrap_or_default()
    };

    for (serial, st) in snapshot {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || !online_serials.contains(&serial) {
            guard.update_device_best_effort(&serial, |entry| entry.pending_restore = true);
            continue;
        }
        let step_timeout = remaining.min(ADB_EXIT_STEP_TIMEOUT);
        let mut proxy_ok = true;
        if st.has_managed_proxy()
            && restore_managed_proxy_inner(&adb, &serial, guard, step_timeout).is_err()
        {
            proxy_ok = false;
        }
        let mut reverse_ok = true;
        if !lan_only {
            for port in st.reverse_ports.iter().copied() {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || (!proxy_ok && st.depends_on_reverse_port(port)) {
                    reverse_ok = false;
                    continue;
                }
                if remove_owned_reverse_inner(
                    &adb,
                    &serial,
                    port,
                    guard,
                    rem.min(ADB_EXIT_STEP_TIMEOUT),
                )
                .is_err()
                {
                    reverse_ok = false;
                }
            }
        }
        if !proxy_ok || !reverse_ok {
            guard.update_device_best_effort(&serial, |entry| entry.pending_restore = true);
        }
    }
}

/// Push the GlassProxy Root CA certificate to `/sdcard/Download/GlassProxy-CA.crt` and open
/// Android's certificate installer (falling back to Security Settings if unavailable).
pub fn adb_install_ca_cert(
    serial: &str,
    cert_pem_path: &Path,
) -> Result<AdbCertPushResult, AppError> {
    let serial = validate_serial(serial)?;
    if !cert_pem_path.is_file() {
        return Err(AppError::Cert(format!(
            "CA certificate not generated yet at {}",
            cert_pem_path.display()
        )));
    }
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;

    let src_str = cert_pem_path
        .to_str()
        .ok_or_else(|| AppError::Platform("Invalid UTF-8 path for CA certificate".into()))?;
    let push_out = run_adb(
        &adb,
        &["-s", serial, "push", src_str, ANDROID_REMOTE_CA_PATH],
        ADB_CMD_TIMEOUT,
    )?;
    if !push_out.status.success() {
        let stderr = String::from_utf8_lossy(&push_out.stderr).trim().to_string();
        return Err(AppError::Platform(format!(
            "Failed to push CA certificate to {serial}: {stderr}"
        )));
    }

    let mut settings_opened = false;
    for action in [
        "android.credentials.INSTALL",
        "android.settings.SECURITY_SETTINGS",
    ] {
        if let Ok(out) = run_adb(
            &adb,
            &["-s", serial, "shell", "am", "start", "-a", action],
            ADB_PROBE_TIMEOUT,
        ) {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.success() && !stdout.contains("Error:") && !stderr.contains("Error:") {
                settings_opened = true;
                break;
            }
        }
    }

    Ok(AdbCertPushResult {
        remote_path: ANDROID_REMOTE_CA_PATH.to_string(),
        settings_opened,
    })
}

pub fn export_android_system_cert(
    cert_pem_path: &Path,
    certs_dir: &Path,
    hash: &str,
) -> Result<AndroidCertExportResult, AppError> {
    let clean_hash = hash.trim().to_ascii_lowercase();
    if clean_hash.len() != 8 || !clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::Config(
            "Invalid Android subject_hash_old value (expected 8 hex characters)".into(),
        ));
    }
    if !cert_pem_path.exists() {
        return Err(AppError::Cert(format!(
            "CA certificate not generated yet at {}",
            cert_pem_path.display()
        )));
    }

    let android_dir = certs_dir.join("android");
    fs::create_dir_all(&android_dir)?;
    let filename = format!("{clean_hash}.0");
    let target = android_dir.join(&filename);
    let tmp = android_dir.join(format!("{filename}.tmp"));

    let pem_bytes = fs::read(cert_pem_path)?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&pem_bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &target)?;

    Ok(AndroidCertExportResult {
        hash: clean_hash,
        filename,
        exported_path: target.to_string_lossy().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adb_devices_and_reverse_output() {
        let sample = r#"* daemon not running; starting now at tcp:5037
* daemon started successfully
List of devices attached
emulator-5554          device product:sdk_gphone64_arm64 model:Pixel_8_Pro device:emu64a transport_id:1
R5CX12345AB            unauthorized usb:1-1 transport_id:2
"#;
        let devices = parse_adb_devices_output(sample);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].serial, "emulator-5554");
        assert_eq!(devices[0].state, "device");
        assert_eq!(devices[0].model.as_deref(), Some("Pixel 8 Pro"));
        assert_eq!(devices[0].device.as_deref(), Some("emu64a"));
        assert_eq!(devices[1].serial, "R5CX12345AB");
        assert_eq!(devices[1].state, "unauthorized");

        let rev = "UsbFfs tcp:8888 tcp:8888\nUsbFfs tcp:9090 tcp:9090\nUsbFfs tcp:8080 tcp:3000\n";
        let rev_map = parse_adb_reverse_map(rev);
        assert_eq!(rev_map.get(&8888).map(String::as_str), Some("tcp:8888"));
        assert_eq!(rev_map.get(&9090).map(String::as_str), Some("tcp:9090"));
        assert_eq!(rev_map.get(&8080).map(String::as_str), Some("tcp:3000"));

        assert_eq!(normalize_android_http_proxy("null\n"), None);
        assert_eq!(normalize_android_http_proxy(":0\n"), None);
        assert_eq!(
            normalize_android_http_proxy("127.0.0.1:8888\n"),
            Some("127.0.0.1:8888".to_string())
        );

        assert_eq!(
            validate_and_canonicalize_proxy_addr("127.0.0.1:8888").unwrap(),
            "127.0.0.1:8888"
        );
        assert!(validate_and_canonicalize_proxy_addr("[::1]:8888").is_err());
        assert_eq!(
            validate_and_canonicalize_proxy_addr("proxy.corp.local:8080").unwrap(),
            "proxy.corp.local:8080"
        );
        assert!(validate_and_canonicalize_proxy_addr("127.0.0.1:8888;id").is_err());
        assert!(validate_and_canonicalize_proxy_addr("$(id):8888").is_err());
        assert!(validate_and_canonicalize_proxy_addr("127.0.0.1:0").is_err());
        assert_eq!(
            validate_serial("[2001:db8::1]:5555").unwrap(),
            "[2001:db8::1]:5555"
        );
        assert!(validate_serial("-bad-flag").is_err());
        assert!(validate_serial("emulator-5554;rm -rf /").is_err());
    }

    #[test]
    fn persists_and_marks_pending_restore_on_reboot() {
        let dir = std::env::temp_dir().join(format!(
            "glass-adb-guard-test-{}-{:x}",
            std::process::id(),
            rand::rng().random::<u32>()
        ));
        let state_path = dir.join("adb_guard_state.json");

        {
            let guard = AdbProxyGuard::new(state_path.clone());
            assert!(!guard.has_pending_restore());
            guard
                .update_device("pixel-1", |st| {
                    st.original_proxy = Some("corp.proxy:8080".to_string());
                    st.set_proxy = Some("127.0.0.1:8888".to_string());
                    st.reverse_ports.insert(8888);
                })
                .unwrap();
            assert!(state_path.exists());
            assert!(guard.has_managed_devices());
            assert!(!guard.has_pending_restore());
        }

        // Simulate app restart after crash: leftover entry MUST be marked pending_restore = true.
        let rebooted = AdbProxyGuard::new(state_path.clone());
        assert!(rebooted.has_pending_restore());
        let st = rebooted.get_state("pixel-1").expect("loaded state");
        assert_eq!(st.original_proxy.as_deref(), Some("corp.proxy:8080"));
        assert_eq!(st.set_proxy.as_deref(), Some("127.0.0.1:8888"));
        assert!(st.reverse_ports.contains(&8888));
        assert!(st.pending_restore);

        // Clearing all managed fields removes state file cleanly.
        rebooted.update_device_best_effort("pixel-1", |st| {
            st.original_proxy = None;
            st.set_proxy = None;
            st.reverse_ports.clear();
            st.pending_restore = false;
        });
        assert!(!rebooted.has_managed_devices());
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn suppression_clears_when_device_goes_offline() {
        let guard = AdbProxyGuard::default();
        guard.suppress_auto_reverse("dev-1");
        guard.suppress_auto_reverse("dev-2");
        assert!(guard.is_auto_reverse_suppressed("dev-1"));

        let online: HashSet<&str> = ["dev-1"].into_iter().collect();
        guard.retain_online_transient_state(&online);
        assert!(guard.is_auto_reverse_suppressed("dev-1"));
        assert!(!guard.is_auto_reverse_suppressed("dev-2"));
    }

    #[cfg(unix)]
    #[test]
    fn run_adb_enforces_wall_clock_timeout() {
        let start = Instant::now();
        let res = run_adb(Path::new("/bin/sleep"), &["5"], Duration::from_millis(120));
        assert!(res.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timed-out child must be killed promptly"
        );
    }

    #[test]
    fn exit_cleanup_respects_budget_when_sync_lock_is_contended() {
        let guard = AdbProxyGuard::default();
        guard
            .update_device("pixel-exit", |st| {
                st.original_proxy = Some("corp:8080".to_string());
                st.set_proxy = Some("127.0.0.1:8888".to_string());
            })
            .unwrap();
        let _held = guard.sync_lock.lock().unwrap();
        let start = Instant::now();
        restore_managed_devices_inner(&guard, Duration::from_millis(80), false);
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(
            guard.get_state("pixel-exit").unwrap().pending_restore,
            "unacquired devices must remain pending_restore for next startup"
        );
    }
}
