use std::path::Path;

use serde::Deserialize;

use crate::error::AppError;
use crate::mobile::{IosSimulatorDevice, IosSimulatorList};

#[derive(Debug, Deserialize)]
struct SimctlListPayload {
    devices: std::collections::HashMap<String, Vec<SimctlDeviceEntry>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimctlDeviceEntry {
    udid: String,
    name: String,
    state: String,
    #[serde(default)]
    is_available: bool,
}

pub fn format_runtime_label(runtime_key: &str) -> String {
    // e.g. "com.apple.CoreSimulator.SimRuntime.iOS-27-2" -> "iOS 27.2"
    let tail = runtime_key
        .rsplit('.')
        .next()
        .unwrap_or(runtime_key)
        .trim();
    if let Some((os, version)) = tail.split_once('-') {
        format!("{os} {}", version.replace('-', "."))
    } else {
        tail.to_string()
    }
}

pub fn parse_simctl_devices_json(raw: &str) -> Result<Vec<IosSimulatorDevice>, AppError> {
    let payload: SimctlListPayload = serde_json::from_str(raw)?;
    let mut out = Vec::new();
    for (runtime_key, entries) in payload.devices {
        let runtime_label = format_runtime_label(&runtime_key);
        // Focus on iOS / iPadOS simulators
        if !runtime_label.starts_with("iOS") && !runtime_label.starts_with("iPadOS") {
            continue;
        }
        for entry in entries {
            if !entry.is_available {
                continue;
            }
            let is_booted = entry.state.eq_ignore_ascii_case("booted");
            out.push(IosSimulatorDevice {
                udid: entry.udid,
                name: entry.name,
                runtime: runtime_label.clone(),
                state: entry.state,
                is_booted,
            });
        }
    }

    // Booted simulators first, then newest runtime label, then alphabetical by device name
    out.sort_by(|a, b| {
        b.is_booted
            .cmp(&a.is_booted)
            .then_with(|| b.runtime.cmp(&a.runtime))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

#[cfg(target_os = "macos")]
pub fn list_ios_simulators() -> IosSimulatorList {
    use std::process::Command;

    let output = match Command::new("/usr/bin/xcrun")
        .current_dir("/tmp")
        .args(["simctl", "list", "devices", "available", "-j"])
        .output()
    {
        Ok(o) => o,
        Err(err) => {
            return IosSimulatorList {
                supported: true,
                available: false,
                devices: Vec::new(),
                error: Some(format!(
                    "Unable to run xcrun simctl (Xcode Command Line Tools may not be installed): {err}"
                )),
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return IosSimulatorList {
            supported: true,
            available: false,
            devices: Vec::new(),
            error: Some(if stderr.is_empty() {
                "xcrun simctl exited with a non-zero status".to_string()
            } else {
                stderr
            }),
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    match parse_simctl_devices_json(&stdout) {
        Ok(devices) => IosSimulatorList {
            supported: true,
            available: true,
            devices,
            error: None,
        },
        Err(err) => IosSimulatorList {
            supported: true,
            available: false,
            devices: Vec::new(),
            error: Some(format!("Failed to parse simctl output: {err}")),
        },
    }
}

#[cfg(not(target_os = "macos"))]
pub fn list_ios_simulators() -> IosSimulatorList {
    IosSimulatorList {
        supported: false,
        available: false,
        devices: Vec::new(),
        error: Some("iOS Simulator tools are only available on macOS with Xcode.".to_string()),
    }
}

#[cfg(target_os = "macos")]
pub fn install_cert_to_simulator(udid: &str, cert_pem_path: &Path) -> Result<(), AppError> {
    use std::process::Command;

    let udid = udid.trim();
    if udid.is_empty() || !udid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(AppError::Config("Invalid iOS Simulator UDID".into()));
    }
    if !cert_pem_path.exists() {
        return Err(AppError::Cert(format!(
            "CA certificate not generated yet at {}",
            cert_pem_path.display()
        )));
    }

    let output = Command::new("/usr/bin/xcrun")
        .current_dir("/tmp")
        .args(["simctl", "keychain", udid, "add-root-cert"])
        .arg(cert_pem_path)
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        if detail.to_ascii_lowercase().contains("shutdown") {
            return Err(AppError::Cert(
                "Simulator is currently Shutdown. Please boot the iOS Simulator first, then click Inject Root CA again."
                    .into(),
            ));
        }
        return Err(AppError::Cert(format!(
            "Failed to inject CA into iOS Simulator ({udid}): {detail}"
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn install_cert_to_simulator(_udid: &str, _cert_pem_path: &Path) -> Result<(), AppError> {
    Err(AppError::Platform(
        "iOS Simulator certificate injection is only supported on macOS.".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simctl_json_and_sorts_booted_first() {
        let sample = r#"{
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.watchOS-11-0": [
                    {"udid": "W1", "name": "Apple Watch", "state": "Booted", "isAvailable": true}
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                    {"udid": "U-SHUT", "name": "iPhone 17", "state": "Shutdown", "isAvailable": true},
                    {"udid": "U-BOOT", "name": "iPhone 17 Pro", "state": "Booted", "isAvailable": true},
                    {"udid": "U-UNAVAIL", "name": "Old", "state": "Shutdown", "isAvailable": false}
                ]
            }
        }"#;
        let devices = parse_simctl_devices_json(sample).expect("parse simctl json");
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].udid, "U-BOOT");
        assert!(devices[0].is_booted);
        assert_eq!(devices[0].runtime, "iOS 27.2");
        assert_eq!(devices[1].udid, "U-SHUT");
        assert!(!devices[1].is_booted);
    }
}
