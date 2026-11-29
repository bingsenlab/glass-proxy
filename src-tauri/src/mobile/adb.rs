use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::AppError;
use crate::mobile::{AdbDevice, AdbDeviceList, AndroidCertExportResult};

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawAdbDevice {
    serial: String,
    state: String,
    model: Option<String>,
    device: Option<String>,
}

fn resolve_adb_binary() -> Option<PathBuf> {
    let binary_name = if cfg!(target_os = "windows") {
        "adb.exe"
    } else {
        "adb"
    };

    // 1. Check PATH first
    if let Ok(out) = Command::new(binary_name).arg("version").output() {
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
            let h = PathBuf::from(home);
            candidates.push(h.join("Library/Android/sdk/platform-tools/adb"));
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
    let host_part = if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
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
        if line.is_empty()
            || line.starts_with("List of devices")
            || line.starts_with('*')
        {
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

fn parse_adb_reverse_list(stdout: &str) -> Vec<u16> {
    // Example line: "UsbFfs tcp:8888 tcp:8888" — only accept exact same-port reverse mappings
    // so we never mistake another tool's reverse (e.g. tcp:8888 -> tcp:3000) for GlassProxy's.
    let mut ports = Vec::new();
    for line in stdout.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 3 {
            if let (Some(remote_str), Some(local_str)) = (
                tokens[1].strip_prefix("tcp:"),
                tokens[2].strip_prefix("tcp:"),
            ) {
                if let (Ok(remote_port), Ok(local_port)) =
                    (remote_str.parse::<u16>(), local_str.parse::<u16>())
                {
                    if remote_port == local_port && !ports.contains(&remote_port) {
                        ports.push(remote_port);
                    }
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

fn query_device_proxy(adb: &Path, serial: &str) -> Option<String> {
    let out = Command::new(adb)
        .args(["-s", serial, "shell", "settings", "get", "global", "http_proxy"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    normalize_android_http_proxy(&String::from_utf8_lossy(&out.stdout))
}

fn query_device_reverses(adb: &Path, serial: &str) -> Vec<u16> {
    let Ok(out) = Command::new(adb)
        .args(["-s", serial, "reverse", "--list"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_adb_reverse_list(&String::from_utf8_lossy(&out.stdout))
}

pub fn list_adb_devices() -> AdbDeviceList {
    let Some(adb) = resolve_adb_binary() else {
        return AdbDeviceList {
            available: false,
            adb_path: None,
            devices: Vec::new(),
            error: Some(
                "adb was not found in PATH or standard Android SDK platform-tools locations."
                    .to_string(),
            ),
        };
    };

    let output = match Command::new(&adb).args(["devices", "-l"]).output() {
        Ok(o) => o,
        Err(err) => {
            return AdbDeviceList {
                available: false,
                adb_path: Some(adb.to_string_lossy().to_string()),
                devices: Vec::new(),
                error: Some(format!("Failed to execute adb: {err}")),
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
        };
    }

    let raw_devices = parse_adb_devices_output(&String::from_utf8_lossy(&output.stdout));
    let devices = raw_devices
        .into_iter()
        .map(|d| {
            let is_ready = d.state == "device";
            let current_proxy = if is_ready {
                query_device_proxy(&adb, &d.serial)
            } else {
                None
            };
            let reverse_ports = if is_ready {
                query_device_reverses(&adb, &d.serial)
            } else {
                Vec::new()
            };
            AdbDevice {
                serial: d.serial,
                state: d.state,
                model: d.model,
                device: d.device,
                current_proxy,
                reverse_ports,
            }
        })
        .collect();

    AdbDeviceList {
        available: true,
        adb_path: Some(adb.to_string_lossy().to_string()),
        devices,
        error: None,
    }
}

pub fn adb_toggle_reverse(serial: &str, port: u16, enable: bool) -> Result<(), AppError> {
    let serial = validate_serial(serial)?;
    if port == 0 {
        return Err(AppError::Config("Reverse port must be non-zero".into()));
    }
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;
    let spec = format!("tcp:{port}");

    let out = if enable {
        // If our exact tcp:<port> -> tcp:<port> mapping already exists, succeed idempotently.
        if query_device_reverses(&adb, serial).contains(&port) {
            return Ok(());
        }
        // Use `--no-rebind` so we never overwrite another tool's reverse mapping on the same port.
        Command::new(&adb)
            .args(["-s", serial, "reverse", "--no-rebind", &spec, &spec])
            .output()?
    } else {
        Command::new(&adb)
            .args(["-s", serial, "reverse", "--remove", &spec])
            .output()?
    };

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(AppError::Platform(format!(
            "adb reverse failed for {serial}: {detail}"
        )));
    }
    Ok(())
}

pub fn adb_set_proxy(serial: &str, proxy_addr: Option<&str>) -> Result<(), AppError> {
    let serial = validate_serial(serial)?;
    let adb = resolve_adb_binary()
        .ok_or_else(|| AppError::Platform("adb binary not found".into()))?;

    if let Some(raw_addr) = proxy_addr.map(str::trim).filter(|s| !s.is_empty()) {
        let safe_addr = validate_and_canonicalize_proxy_addr(raw_addr)?;
        let out = Command::new(&adb)
            .args([
                "-s",
                serial,
                "shell",
                "settings",
                "put",
                "global",
                "http_proxy",
                &safe_addr,
            ])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(AppError::Platform(format!(
                "Failed to set Android http_proxy: {stderr}"
            )));
        }
    } else {
        // Set to ":0" first to trigger Android ConnectivityManager proxy broadcast immediately,
        // then delete the key so settings stay clean.
        let out_zero = Command::new(&adb)
            .args([
                "-s",
                serial,
                "shell",
                "settings",
                "put",
                "global",
                "http_proxy",
                ":0",
            ])
            .output()?;
        if !out_zero.status.success() {
            let stderr = String::from_utf8_lossy(&out_zero.stderr).trim().to_string();
            return Err(AppError::Platform(format!(
                "Failed to clear Android http_proxy: {stderr}"
            )));
        }
        let _ = Command::new(&adb)
            .args([
                "-s",
                serial,
                "shell",
                "settings",
                "delete",
                "global",
                "http_proxy",
            ])
            .output();
    }
    Ok(())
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

        let rev = "UsbFfs tcp:8888 tcp:8888\nUsbFfs tcp:9090 tcp:9090\nUsbFfs tcp:8888 tcp:3000\n";
        assert_eq!(parse_adb_reverse_list(rev), vec![8888, 9090]);

        assert_eq!(normalize_android_http_proxy("null\n"), None);
        assert_eq!(normalize_android_http_proxy(":0\n"), None);
        assert_eq!(
            normalize_android_http_proxy("127.0.0.1:8888\n"),
            Some("127.0.0.1:8888".to_string())
        );

        // Command injection defense for adb shell http_proxy
        assert_eq!(
            validate_and_canonicalize_proxy_addr("127.0.0.1:8888").unwrap(),
            "127.0.0.1:8888"
        );
        // Android global http_proxy does not support IPv6 endpoints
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
}
