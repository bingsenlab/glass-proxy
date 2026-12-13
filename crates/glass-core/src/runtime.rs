use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::config::AgentAccessMode;
use crate::error::AppError;
use crate::instance_lock::is_instance_lock_held;
use crate::sidecar::process_guard::is_pid_alive;

pub const RUNTIME_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeMode {
    Gui,
    Headless,
}

impl RuntimeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gui => "gui",
            Self::Headless => "headless",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Gui => "GlassProxy Desktop GUI",
            Self::Headless => "GlassProxy Headless Daemon",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLanRuntimeInfo {
    pub enabled: bool,
    pub bind_host: String,
    pub port: u16,
    pub access_mode: String,
    pub allow_unredacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub schema_version: u32,
    pub protocol_version: u32,
    pub mode: RuntimeMode,
    pub host_pid: u32,
    pub engine_pid: u32,
    pub generation: u64,
    pub started_at_ms: u64,
    pub control_base_url: String,
    pub ws_url: String,
    pub proxy_host: String,
    pub proxy_port: u16,
    #[serde(default)]
    pub system_proxy_managed: bool,
    pub access_mode: AgentAccessMode,
    #[serde(default = "default_true")]
    pub allow_cli_unredacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_lan: Option<McpLanRuntimeInfo>,
}

fn default_true() -> bool {
    true
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(windows)]
fn restrict_file_to_current_user(path: &Path) -> Result<(), AppError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    // Owner full control + SYSTEM full control; no inheritance from parent directory.
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)\0".encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
            || sd.is_null()
        {
            return Err(AppError::Platform(
                "Failed to build owner-only Windows security descriptor for secret file.".into(),
            ));
        }
        let mut dacl_present = 0;
        let mut dacl_defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let ok = if GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
            != 0
            && dacl_present != 0
        {
            let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
            wide_path.push(0);
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            ) == ERROR_SUCCESS
        } else {
            false
        };
        LocalFree(sd);
        if !ok {
            return Err(AppError::Platform(format!(
                "Failed to apply owner-only Windows DACL on {}.",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Atomically write sensitive bytes with owner-only permissions (`0600` on Unix,
/// current-user + SYSTEM protected DACL on Windows).
pub fn write_secret_file_atomic(path: &Path, body: &[u8]) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let suffix: u64 = rand::rng().random();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("runtime.json");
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

    let write_res = (|| -> Result<(), AppError> {
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(windows)]
        {
            // Restrict DACL BEFORE writing secret bytes so no window exists with inherited permissions.
            restrict_file_to_current_user(&tmp)?;
        }
        file.write_all(body)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

pub fn write_runtime_atomic(path: &Path, info: &RuntimeInfo) -> Result<(), AppError> {
    let mut sanitized = info.clone();
    if sanitized.access_mode == AgentAccessMode::Off {
        sanitized.cli_token = None;
    }
    let body = serde_json::to_string_pretty(&sanitized)?;
    write_secret_file_atomic(path, body.as_bytes())
}

pub fn read_runtime(path: &Path) -> Result<Option<RuntimeInfo>, AppError> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let parsed: RuntimeInfo = serde_json::from_str(&raw)?;
    Ok(Some(parsed))
}

pub fn remove_runtime_if_owner(path: &Path, expected_host_pid: u32) {
    let Ok(Some(existing)) = read_runtime(path) else {
        return;
    };
    if existing.host_pid == expected_host_pid {
        let _ = fs::remove_file(path);
    }
}

/// Verify whether a parsed `RuntimeInfo` belongs to an actively running GlassProxy host.
/// Uses the OS-kernel `.glassproxy.instance.lock` as the authoritative liveness source so
/// OS PID reuse after a crash or reboot never fools CLI commands into signaling unrelated processes.
pub fn is_runtime_live(root_dir: &Path, info: &RuntimeInfo) -> bool {
    is_instance_lock_held(root_dir)
        && is_pid_alive(info.host_pid)
        && is_pid_alive(info.engine_pid)
}

pub fn describe_runtime_conflict(runtime_path: &Path) -> Option<String> {
    let info = read_runtime(runtime_path).ok().flatten()?;
    if let Some(root_dir) = runtime_path.parent() {
        if !is_instance_lock_held(root_dir) {
            return None;
        }
    }
    if !is_pid_alive(info.host_pid) {
        return None;
    }
    let addr = format!("{}:{}", info.proxy_host, info.proxy_port);
    match info.mode {
        RuntimeMode::Headless => Some(format!(
            "GlassProxy Headless Daemon (PID {}, proxy {}) is already running for this data directory. Run `glassproxy daemon stop` first, or use a separate `--data-dir`.",
            info.host_pid, addr
        )),
        RuntimeMode::Gui => Some(format!(
            "GlassProxy Desktop GUI (PID {}, proxy {}) is already running for this data directory. CLI commands attach automatically without starting a daemon.",
            info.host_pid, addr
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_write_omits_token_when_off_and_sets_0600() {
        let dir = std::env::temp_dir().join(format!(
            "glass-runtime-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("runtime.json");
        let info = RuntimeInfo {
            schema_version: RUNTIME_SCHEMA_VERSION,
            protocol_version: 1,
            mode: RuntimeMode::Gui,
            host_pid: std::process::id(),
            engine_pid: std::process::id(),
            generation: 1,
            started_at_ms: now_epoch_ms(),
            control_base_url: "http://127.0.0.1:50000/api/v1".into(),
            ws_url: "ws://127.0.0.1:50000/api/v1/ws".into(),
            proxy_host: "127.0.0.1".into(),
            proxy_port: 8888,
            system_proxy_managed: false,
            access_mode: AgentAccessMode::Off,
            allow_cli_unredacted: true,
            cli_token: Some("should-be-stripped".into()),
            mcp_lan: None,
        };
        write_runtime_atomic(&path, &info).expect("write runtime");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = read_runtime(&path).expect("read").expect("some");
        assert_eq!(loaded.access_mode, AgentAccessMode::Off);
        assert!(loaded.cli_token.is_none());

        remove_runtime_if_owner(&path, std::process::id() + 999);
        assert!(path.exists(), "foreign owner must not remove runtime.json");

        remove_runtime_if_owner(&path, std::process::id());
        assert!(!path.exists(), "matching owner must remove runtime.json");

        let _ = fs::remove_dir_all(&dir);
    }
}
