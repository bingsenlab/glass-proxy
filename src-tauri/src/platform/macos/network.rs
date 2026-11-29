use std::process::Command;

use crate::error::AppError;
use crate::platform::{LanInterface, NetworkProvider};

pub struct MacOsNetworkProvider;

const EXCLUDED_IFACE_PREFIXES: &[&str] = &[
    "lo",
    "utun",
    "awdl",
    "llw",
    "bridge",
    "anpi",
    "ap",
    "docker",
    "vmnet",
    "veth",
    "tailscale",
    "wg",
    "gif",
    "stf",
    "feth",
];

fn detect_default_route_interface() -> Option<String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

pub fn parse_ifconfig_physical_ipv4(
    ifconfig_output: &str,
    default_iface: Option<&str>,
) -> Vec<LanInterface> {
    let mut results = Vec::new();
    let mut current_iface: Option<String> = None;
    let mut current_up_running = false;

    for raw_line in ifconfig_output.lines() {
        if !raw_line.starts_with('\t') && !raw_line.starts_with(' ') {
            if let Some((iface, rest)) = raw_line.split_once(':') {
                let name = iface.trim().to_string();
                let is_excluded = EXCLUDED_IFACE_PREFIXES
                    .iter()
                    .any(|p| name.starts_with(p));
                current_up_running = !is_excluded && rest.contains("UP") && rest.contains("RUNNING");
                current_iface = if current_up_running { Some(name) } else { None };
            }
            continue;
        }

        if !current_up_running {
            continue;
        }
        let Some(ref iface) = current_iface else {
            continue;
        };
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            let ip = rest.split_whitespace().next().unwrap_or("");
            if ip.is_empty()
                || ip.starts_with("127.")
                || ip.starts_with("169.254.")
                || ip == "0.0.0.0"
            {
                continue;
            }
            results.push(LanInterface {
                name: iface.clone(),
                ip: ip.to_string(),
                is_primary: default_iface.is_some_and(|d| d == iface),
            });
        }
    }

    results.sort_by(|a, b| b.is_primary.cmp(&a.is_primary).then(a.name.cmp(&b.name)));
    results
}

impl NetworkProvider for MacOsNetworkProvider {
    fn list_physical_lan_ips(&self) -> Result<Vec<LanInterface>, AppError> {
        let out = Command::new("/sbin/ifconfig").output()?;
        if !out.status.success() {
            return Err(AppError::Platform("Failed to run ifconfig".into()));
        }
        let default_iface = detect_default_route_interface();
        Ok(parse_ifconfig_physical_ipv4(
            &String::from_utf8_lossy(&out.stdout),
            default_iface.as_deref(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_interfaces_and_prioritizes_default_route() {
        let sample = r#"lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	inet 100.64.0.1 --> 100.64.0.1 netmask 0xffffffff
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.64.1 netmask 0xffffff00
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 10.0.0.15 netmask 0xffffff00
"#;
        let ifaces = parse_ifconfig_physical_ipv4(sample, Some("en0"));
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "en0");
        assert_eq!(ifaces[0].ip, "192.168.1.42");
        assert!(ifaces[0].is_primary);
        assert_eq!(ifaces[1].name, "en5");
        assert!(!ifaces[1].is_primary);
    }
}
