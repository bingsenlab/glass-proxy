use std::process::Command;

use crate::error::AppError;
use crate::platform::{LanInterface, NetworkProvider};

pub struct WindowsNetworkProvider;

const EXCLUDED_KEYWORDS: &[&str] = &[
    "wsl",
    "hyper-v",
    "vethernet",
    "docker",
    "vmware",
    "virtualbox",
    "tap-windows",
    "wintun",
    "wireguard",
    "tailscale",
    "loopback",
    "bluetooth",
    "vpn",
];

impl NetworkProvider for WindowsNetworkProvider {
    fn list_physical_lan_ips(&self) -> Result<Vec<LanInterface>, AppError> {
        let script = r#"
$adapters = Get-NetIPConfiguration | Where-Object { $_.IPv4Address -ne $null -and $_.NetAdapter.Status -eq 'Up' }
foreach ($a in $adapters) {
  $primary = if ($a.IPv4DefaultGateway -ne $null) { '1' } else { '0' }
  foreach ($ip in $a.IPv4Address) {
    "$($a.InterfaceAlias)|$($a.InterfaceDescription)|$($ip.IPAddress)|$primary"
  }
}
"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()?;
        if !out.status.success() {
            return Err(AppError::Platform(
                "Failed to query Windows physical network adapters".into(),
            ));
        }

        let mut list = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<&str> = line.trim().split('|').collect();
            if parts.len() < 4 {
                continue;
            }
            let alias = parts[0];
            let desc = parts[1];
            let ip = parts[2];
            let is_primary = parts[3] == "1";

            let combined = format!("{alias} {desc}").to_ascii_lowercase();
            if EXCLUDED_KEYWORDS.iter().any(|k| combined.contains(k)) {
                continue;
            }
            if ip.starts_with("127.") || ip.starts_with("169.254.") {
                continue;
            }
            list.push(LanInterface {
                name: alias.to_string(),
                ip: ip.to_string(),
                is_primary,
            });
        }
        list.sort_by(|a, b| b.is_primary.cmp(&a.is_primary).then(a.name.cmp(&b.name)));
        Ok(list)
    }
}
