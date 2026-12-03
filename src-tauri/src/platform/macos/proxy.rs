use std::io::Write;
use std::process::{Command, Stdio};

use crate::error::AppError;
use crate::platform::{
    MacProxyEndpoint, MacServiceProxySnapshot, PlatformProxySnapshot, ProxyConflictDiagnostic,
    SystemProxyProvider,
};

pub struct MacOsProxyProvider;

const DEFAULT_BYPASS_DOMAINS: &[&str] = &["localhost", "127.0.0.1", "::1", "*.local"];

fn check_networksetup_output(
    args: &[&str],
    exit_ok: bool,
    stdout: &str,
    stderr: &str,
) -> Result<String, AppError> {
    let stdout_trimmed = stdout.trim();
    let stderr_trimmed = stderr.trim();
    let combined_low = format!("{stdout_trimmed}\n{stderr_trimmed}").to_ascii_lowercase();

    // `networksetup` on macOS can return exit code 0 while emitting authorization or error
    // diagnostics to stdout (e.g. `AuthorizationCreate() failed: -60008`).
    let soft_error = [
        "authorizationcreate() failed",
        "** error:",
        "is not a recognized network service",
        "you need to be an administrator",
        "permission denied",
        "not authorized",
    ]
    .iter()
    .any(|needle| combined_low.contains(needle));

    if !exit_ok || soft_error {
        let detail = if !stderr_trimmed.is_empty() && !stdout_trimmed.is_empty() {
            format!("{stderr_trimmed} ({stdout_trimmed})")
        } else if !stderr_trimmed.is_empty() {
            stderr_trimmed.to_string()
        } else if !stdout_trimmed.is_empty() {
            stdout_trimmed.to_string()
        } else {
            "unknown networksetup error".to_string()
        };
        return Err(AppError::Proxy(format!(
            "networksetup {} failed: {}",
            args.join(" "),
            detail
        )));
    }
    Ok(stdout.to_string())
}

fn run_networksetup(args: &[&str]) -> Result<String, AppError> {
    let output = Command::new("/usr/sbin/networksetup").args(args).output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    check_networksetup_output(args, output.status.success(), &stdout, &stderr)
}

fn list_all_network_services() -> Result<Vec<String>, AppError> {
    let out = run_networksetup(&["-listallnetworkservices"])?;
    Ok(out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("An asterisk"))
        .map(|l| l.trim_start_matches('*').trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

pub fn parse_proxy_output(output: &str) -> MacProxyEndpoint {
    let mut enabled = false;
    let mut server = String::new();
    let mut port: u16 = 0;

    for line in output.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "enabled" => enabled = val.eq_ignore_ascii_case("yes"),
            "server" => server = val.to_string(),
            "port" => port = val.parse::<u16>().unwrap_or(0),
            _ => {}
        }
    }
    MacProxyEndpoint {
        enabled,
        server,
        port,
    }
}

pub fn parse_bypass_domains(output: &str) -> Vec<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed.contains("There aren't any bypass domains") {
        return Vec::new();
    }
    trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Parse `networksetup -listnetworkserviceorder` into `(service_name, bsd_device)` pairs,
/// skipping disabled services (`*`) and obvious virtual/VPN/Bluetooth entries.
pub fn parse_physical_services_from_order(order_output: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut current_service: Option<String> = None;

    for raw_line in order_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("An asterisk") {
            continue;
        }
        if let Some(dev_idx) = line.find("Device:") {
            if let Some(svc) = current_service.take() {
                let after = &line[dev_idx + "Device:".len()..];
                let dev = after
                    .trim()
                    .trim_end_matches(')')
                    .trim()
                    .to_string();
                if is_physical_network_service(&svc, &dev) {
                    result.push((svc, dev));
                }
            }
            continue;
        }
        if line.starts_with('(') {
            if let Some(idx) = line.find(')') {
                let prefix = &line[1..idx];
                let name = line[idx + 1..].trim();
                if prefix.trim() == "*" || name.is_empty() {
                    current_service = None;
                } else {
                    current_service = Some(name.to_string());
                }
            }
        }
    }
    result
}

fn is_physical_network_service(service_name: &str, device: &str) -> bool {
    let low_svc = service_name.to_ascii_lowercase();
    let low_dev = device.to_ascii_lowercase();

    let excluded_svc = [
        "bluetooth",
        "vpn",
        "wireguard",
        "tailscale",
        "clash",
        "surge",
        "shadowrocket",
        "sing-box",
        "mihomo",
        "thunderbolt bridge",
        "iphone usb",
        "ipad usb",
    ];
    if excluded_svc.iter().any(|k| low_svc.contains(k)) {
        return false;
    }

    let excluded_dev_prefix = ["utun", "bridge", "awdl", "llw", "lo", "ap", "anpi", "vmnet"];
    if excluded_dev_prefix.iter().any(|p| low_dev.starts_with(p)) {
        return false;
    }

    low_dev.starts_with("en") || low_svc.contains("wi-fi") || low_svc.contains("ethernet") || low_svc.contains("lan")
}

fn device_has_ipv4(device: &str) -> bool {
    let Ok(out) = Command::new("/sbin/ifconfig").arg(device).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().any(|line| {
        let t = line.trim();
        t.starts_with("inet ") && !t.contains("127.0.0.1") && !t.contains("169.254.")
    })
}

fn detect_target_services() -> Result<Vec<String>, AppError> {
    let order_out = run_networksetup(&["-listnetworkserviceorder"])?;
    let candidates = parse_physical_services_from_order(&order_out);

    let active: Vec<String> = candidates
        .iter()
        .filter(|(_, dev)| device_has_ipv4(dev))
        .map(|(svc, _)| svc.clone())
        .collect();
    if !active.is_empty() {
        return Ok(active);
    }

    // Fallback to Wi-Fi or first physical candidate if interface temporarily lacks an IP
    if let Some((wifi, _)) = candidates
        .iter()
        .find(|(svc, _)| svc.eq_ignore_ascii_case("Wi-Fi"))
    {
        return Ok(vec![wifi.clone()]);
    }
    if let Some((first, _)) = candidates.first() {
        return Ok(vec![first.clone()]);
    }

    Err(AppError::Proxy(
        "No active macOS physical network services (Wi-Fi / Ethernet) found".into(),
    ))
}

fn read_service_snapshot(service: &str) -> Result<MacServiceProxySnapshot, AppError> {
    let http_out = run_networksetup(&["-getwebproxy", service])?;
    let https_out = run_networksetup(&["-getsecurewebproxy", service])?;
    let bypass_out = run_networksetup(&["-getproxybypassdomains", service])?;

    Ok(MacServiceProxySnapshot {
        service_name: service.to_string(),
        http: parse_proxy_output(&http_out),
        https: parse_proxy_output(&https_out),
        bypass_domains: parse_bypass_domains(&bypass_out),
    })
}

fn enable_proxy_for_services(services: &[String], host: &str, port: u16) -> Result<(), AppError> {
    let port_str = port.to_string();
    for svc in services {
        run_networksetup(&["-setwebproxy", svc, host, &port_str])?;
        run_networksetup(&["-setsecurewebproxy", svc, host, &port_str])?;
        run_networksetup(&["-setwebproxystate", svc, "on"])?;
        run_networksetup(&["-setsecurewebproxystate", svc, "on"])?;

        let mut bypass = parse_bypass_domains(&run_networksetup(&["-getproxybypassdomains", svc])?);
        for d in DEFAULT_BYPASS_DOMAINS {
            if !bypass.iter().any(|existing| existing.eq_ignore_ascii_case(d)) {
                bypass.push((*d).to_string());
            }
        }
        let mut args: Vec<&str> = vec!["-setproxybypassdomains", svc];
        for item in &bypass {
            args.push(item.as_str());
        }
        run_networksetup(&args)?;
    }
    Ok(())
}

fn restore_service_with_runner<F>(svc: &MacServiceProxySnapshot, run: &mut F) -> Vec<String>
where
    F: FnMut(&[&str]) -> Result<String, AppError>,
{
    let name = svc.service_name.as_str();
    let mut errors = Vec::new();

    let want_http_on = svc.http.enabled && !svc.http.server.is_empty() && svc.http.port > 0;
    if want_http_on {
        let p = svc.http.port.to_string();
        if let Err(e) = run(&["-setwebproxy", name, &svc.http.server, &p]) {
            errors.push(e.to_string());
        }
        if let Err(e) = run(&["-setwebproxystate", name, "on"]) {
            errors.push(e.to_string());
        }
    } else {
        // Best-effort pre-disable so a mid-exit interruption never leaves GlassProxy enabled;
        // do not poison final restore status if this pre-disable transiently fails while the
        // subsequent endpoint restore, trailing `off`, and state readback all succeed.
        if let Err(e) = run(&["-setwebproxystate", name, "off"]) {
            tracing::warn!(service = name, error = %e, "Pre-disable HTTP proxy state failed; continuing restore");
        }
        // Restore dormant endpoint or clear GlassProxy's leftover host:port (note: `-setwebproxy` turns proxy on).
        if !svc.http.server.is_empty() && svc.http.port > 0 {
            let p = svc.http.port.to_string();
            if let Err(e) = run(&["-setwebproxy", name, &svc.http.server, &p]) {
                errors.push(e.to_string());
            }
        } else if let Err(e) = run(&["-setwebproxy", name, "", "0"]) {
            errors.push(e.to_string());
        }
        if let Err(e) = run(&["-setwebproxystate", name, "off"]) {
            errors.push(e.to_string());
        }
    }

    let want_https_on = svc.https.enabled && !svc.https.server.is_empty() && svc.https.port > 0;
    if want_https_on {
        let p = svc.https.port.to_string();
        if let Err(e) = run(&["-setsecurewebproxy", name, &svc.https.server, &p]) {
            errors.push(e.to_string());
        }
        if let Err(e) = run(&["-setsecurewebproxystate", name, "on"]) {
            errors.push(e.to_string());
        }
    } else {
        if let Err(e) = run(&["-setsecurewebproxystate", name, "off"]) {
            tracing::warn!(service = name, error = %e, "Pre-disable HTTPS proxy state failed; continuing restore");
        }
        if !svc.https.server.is_empty() && svc.https.port > 0 {
            let p = svc.https.port.to_string();
            if let Err(e) = run(&["-setsecurewebproxy", name, &svc.https.server, &p]) {
                errors.push(e.to_string());
            }
        } else if let Err(e) = run(&["-setsecurewebproxy", name, "", "0"]) {
            errors.push(e.to_string());
        }
        if let Err(e) = run(&["-setsecurewebproxystate", name, "off"]) {
            errors.push(e.to_string());
        }
    }

    // Restore bypass domains and propagate failure so snapshot is retained if incomplete
    if svc.bypass_domains.is_empty() {
        if let Err(e) = run(&["-setproxybypassdomains", name, "Empty"]) {
            errors.push(e.to_string());
        }
    } else {
        let mut args: Vec<&str> = vec!["-setproxybypassdomains", name];
        for item in &svc.bypass_domains {
            args.push(item.as_str());
        }
        if let Err(e) = run(&args) {
            errors.push(e.to_string());
        }
    }

    errors
}

impl SystemProxyProvider for MacOsProxyProvider {
    fn platform_name(&self) -> &'static str {
        "macos"
    }

    fn capture_snapshot(&self) -> Result<PlatformProxySnapshot, AppError> {
        let services = detect_target_services()?;
        let mut snapshots = Vec::with_capacity(services.len());
        for svc in services {
            snapshots.push(read_service_snapshot(&svc)?);
        }
        Ok(PlatformProxySnapshot::Macos {
            services: snapshots,
        })
    }

    fn enable_proxy(&self, host: &str, port: u16) -> Result<Vec<String>, AppError> {
        let services = detect_target_services()?;
        enable_proxy_for_services(&services, host, port)?;
        Ok(services)
    }

    fn enable_proxy_for_snapshot(
        &self,
        snapshot: &PlatformProxySnapshot,
        host: &str,
        port: u16,
    ) -> Result<Vec<String>, AppError> {
        let services = self.snapshot_services(snapshot);
        if services.is_empty() {
            return self.enable_proxy(host, port);
        }
        enable_proxy_for_services(&services, host, port)?;
        Ok(services)
    }

    fn restore_snapshot(&self, snapshot: &PlatformProxySnapshot) -> Result<(), AppError> {
        let PlatformProxySnapshot::Macos { services } = snapshot else {
            return Err(AppError::Proxy("Mismatched platform snapshot for macOS".into()));
        };

        let existing_services = list_all_network_services().ok();
        let mut errors = Vec::new();
        for svc in services {
            let name = svc.service_name.as_str();
            if let Some(ref known) = existing_services {
                if !known.iter().any(|s| s == name) {
                    tracing::warn!(service = name, "Skipping deleted/renamed macOS network service during proxy restore");
                    continue;
                }
            }

            let svc_errors = restore_service_with_runner(svc, &mut run_networksetup);
            errors.extend(svc_errors);

            // Read back and verify state before allowing ProxyGuard to delete the sole backup journal.
            match read_service_snapshot(name) {
                Ok(actual) => {
                    if let Err(mismatch) = verify_restored_service(svc, &actual) {
                        errors.push(mismatch);
                    }
                }
                Err(e) => {
                    errors.push(format!("Failed to verify restored proxy for {name}: {e}"));
                }
            }
        }

        if !errors.is_empty() {
            return Err(AppError::Proxy(errors.join("; ")));
        }
        Ok(())
    }

    fn is_pointing_to(&self, host: &str, port: u16) -> Result<bool, AppError> {
        let services = detect_target_services()?;
        for svc in services {
            let snap = read_service_snapshot(&svc)?;
            if snap.http.enabled
                && snap.http.server == host
                && snap.http.port == port
                && snap.https.enabled
                && snap.https.server == host
                && snap.https.port == port
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn snapshot_services(&self, snapshot: &PlatformProxySnapshot) -> Vec<String> {
        match snapshot {
            PlatformProxySnapshot::Macos { services } => {
                services.iter().map(|s| s.service_name.clone()).collect()
            }
            _ => Vec::new(),
        }
    }

    fn diagnose_effectiveness(&self, host: &str, port: u16) -> ProxyConflictDiagnostic {
        let scutil_proxy = Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        let global_ipv4 = query_scutil_key("State:/Network/Global/IPv4").unwrap_or_default();
        evaluate_macos_proxy_effectiveness(&scutil_proxy, &global_ipv4, host, port)
    }
}

fn verify_restored_service(
    expected: &MacServiceProxySnapshot,
    actual: &MacServiceProxySnapshot,
) -> Result<(), String> {
    let want_http_on =
        expected.http.enabled && !expected.http.server.is_empty() && expected.http.port > 0;
    let want_https_on =
        expected.https.enabled && !expected.https.server.is_empty() && expected.https.port > 0;

    if actual.http.enabled != want_http_on {
        return Err(format!(
            "HTTP proxy state verification failed for {}: expected enabled={}, got {}",
            expected.service_name, want_http_on, actual.http.enabled
        ));
    }
    if want_http_on && (actual.http.server != expected.http.server || actual.http.port != expected.http.port) {
        return Err(format!(
            "HTTP proxy endpoint verification failed for {}: expected {}:{}, got {}:{}",
            expected.service_name,
            expected.http.server,
            expected.http.port,
            actual.http.server,
            actual.http.port
        ));
    }
    if !want_http_on
        && expected.http.server.is_empty()
        && (!actual.http.server.is_empty() || actual.http.port != 0)
    {
        return Err(format!(
            "HTTP proxy endpoint was not cleared for {}: got {}:{}",
            expected.service_name, actual.http.server, actual.http.port
        ));
    }

    if actual.https.enabled != want_https_on {
        return Err(format!(
            "HTTPS proxy state verification failed for {}: expected enabled={}, got {}",
            expected.service_name, want_https_on, actual.https.enabled
        ));
    }
    if want_https_on
        && (actual.https.server != expected.https.server || actual.https.port != expected.https.port)
    {
        return Err(format!(
            "HTTPS proxy endpoint verification failed for {}: expected {}:{}, got {}:{}",
            expected.service_name,
            expected.https.server,
            expected.https.port,
            actual.https.server,
            actual.https.port
        ));
    }
    if !want_https_on
        && expected.https.server.is_empty()
        && (!actual.https.server.is_empty() || actual.https.port != 0)
    {
        return Err(format!(
            "HTTPS proxy endpoint was not cleared for {}: got {}:{}",
            expected.service_name, actual.https.server, actual.https.port
        ));
    }

    if actual.bypass_domains != expected.bypass_domains {
        return Err(format!(
            "Bypass domains verification failed for {}: expected {:?}, got {:?}",
            expected.service_name, expected.bypass_domains, actual.bypass_domains
        ));
    }
    Ok(())
}

fn query_scutil_key(key: &str) -> Option<String> {
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "show {key}");
    }
    let out = child.wait_with_output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

#[derive(Debug, Default)]
struct ScutilProxyDict {
    http_enable: bool,
    http_proxy: String,
    http_port: u16,
    https_enable: bool,
    https_proxy: String,
    https_port: u16,
}

fn parse_scutil_kv(output: &str, target_key: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        if k.trim() == target_key {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn parse_scutil_proxy(output: &str) -> ScutilProxyDict {
    ScutilProxyDict {
        http_enable: parse_scutil_kv(output, "HTTPEnable").as_deref() == Some("1"),
        http_proxy: parse_scutil_kv(output, "HTTPProxy").unwrap_or_default(),
        http_port: parse_scutil_kv(output, "HTTPPort")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0),
        https_enable: parse_scutil_kv(output, "HTTPSEnable").as_deref() == Some("1"),
        https_proxy: parse_scutil_kv(output, "HTTPSProxy").unwrap_or_default(),
        https_port: parse_scutil_kv(output, "HTTPSPort")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0),
    }
}

fn is_virtual_tunnel_iface(iface: &str) -> bool {
    let low = iface.to_ascii_lowercase();
    ["utun", "tun", "ppp", "ipsec", "wg", "tap", "feth"]
        .iter()
        .any(|p| low.starts_with(p))
}

pub fn evaluate_macos_proxy_effectiveness(
    scutil_proxy_out: &str,
    scutil_global_ipv4_out: &str,
    expected_host: &str,
    expected_port: u16,
) -> ProxyConflictDiagnostic {
    let dict = parse_scutil_proxy(scutil_proxy_out);
    let primary_iface = parse_scutil_kv(scutil_global_ipv4_out, "PrimaryInterface");
    let router = parse_scutil_kv(scutil_global_ipv4_out, "Router");

    let http_matches =
        dict.http_enable && dict.http_proxy == expected_host && dict.http_port == expected_port;
    let https_matches =
        dict.https_enable && dict.https_proxy == expected_host && dict.https_port == expected_port;

    if http_matches && https_matches {
        return ProxyConflictDiagnostic::ok(
            primary_iface,
            format!("{expected_host}:{expected_port}"),
        );
    }

    // Detect another tool actively holding global HTTP/HTTPS proxy
    if (dict.http_enable && !dict.http_proxy.is_empty() && dict.http_port > 0)
        || (dict.https_enable && !dict.https_proxy.is_empty() && dict.https_port > 0)
    {
        let other = if dict.http_enable {
            format!("{}:{}", dict.http_proxy, dict.http_port)
        } else {
            format!("{}:{}", dict.https_proxy, dict.https_port)
        };
        return ProxyConflictDiagnostic {
            effective_globally: false,
            conflict_kind: Some("overridden_by_other_proxy".to_string()),
            primary_interface: primary_iface,
            effective_proxy: Some(other.clone()),
            summary: Some(format!(
                "macOS global system proxy is currently overridden by {other} instead of {expected_host}:{expected_port}."
            )),
            suggestion: Some(format!(
                "Disable 'Set as System Proxy' in the other proxy app, and optionally set GlassProxy Upstream Proxy to http://{other} to chain traffic."
            )),
        };
    }

    // Detect TUN / VPN / Surge Enhanced Mode shadowing global proxy synthesis
    let is_tun = primary_iface
        .as_deref()
        .is_some_and(is_virtual_tunnel_iface)
        || router
            .as_deref()
            .is_some_and(|r| r.starts_with("198.18.") || r.starts_with("198.19."));

    if is_tun {
        let iface_label = primary_iface.as_deref().unwrap_or("utun");
        let router_hint = router
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        return ProxyConflictDiagnostic {
            effective_globally: false,
            conflict_kind: Some("tun_primary_interface".to_string()),
            primary_interface: primary_iface.clone(),
            effective_proxy: None,
            summary: Some(format!(
                "macOS global proxy is shadowed by virtual interface {iface_label}{router_hint} (e.g. Surge Enhanced Mode, Clash TUN, or VPN). Browser traffic bypasses GlassProxy."
            )),
            suggestion: Some(
                "Turn off Enhanced Mode / TUN from your Surge or Clash menu bar icon, and configure GlassProxy Upstream Proxy to forward through its local HTTP port instead."
                    .to_string(),
            ),
        };
    }

    ProxyConflictDiagnostic {
        effective_globally: false,
        conflict_kind: Some("inactive".to_string()),
        primary_interface: primary_iface,
        effective_proxy: None,
        summary: Some(
            "macOS global system proxy (scutil --proxy) does not currently reflect GlassProxy."
                .to_string(),
        ),
        suggestion: Some(
            "Check active network services or toggle System Proxy off and back on.".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_networksetup_webproxy_output() {
        let out = "Enabled: Yes\nServer: 127.0.0.1\nPort: 8888\nAuthenticated Proxy Enabled: 0\n";
        let ep = parse_proxy_output(out);
        assert!(ep.enabled);
        assert_eq!(ep.server, "127.0.0.1");
        assert_eq!(ep.port, 8888);
    }

    #[test]
    fn filters_virtual_and_disabled_services() {
        let sample = r#"An asterisk (*) denotes that a network service is disabled.
(1) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(2) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(*) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en7)

(3) Tailscale VPN
(Hardware Port: utun4, Device: utun4)

(4) AX88179A Ethernet
(Hardware Port: AX88179A, Device: en5)
"#;
        let parsed = parse_physical_services_from_order(sample);
        assert_eq!(
            parsed,
            vec![
                ("Wi-Fi".to_string(), "en0".to_string()),
                ("AX88179A Ethernet".to_string(), "en5".to_string()),
            ]
        );
    }

    #[test]
    fn detects_surge_enhanced_mode_tun_shadowing() {
        let scutil_proxy = "<dictionary> {\n  FTPPassive : 1\n}\n";
        let global_ipv4 = "<dictionary> {\n  PrimaryInterface : utun8\n  Router : 198.18.0.1\n}\n";
        let diag = evaluate_macos_proxy_effectiveness(scutil_proxy, global_ipv4, "127.0.0.1", 8888);
        assert!(!diag.effective_globally);
        assert_eq!(diag.conflict_kind.as_deref(), Some("tun_primary_interface"));
        assert_eq!(diag.primary_interface.as_deref(), Some("utun8"));
    }

    #[test]
    fn recognizes_effective_global_proxy_and_other_proxy_override() {
        let ok_proxy = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8888\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 8888\n  HTTPSProxy : 127.0.0.1\n}\n";
        let en0_ipv4 = "<dictionary> {\n  PrimaryInterface : en0\n  Router : 192.168.1.1\n}\n";
        let ok_diag = evaluate_macos_proxy_effectiveness(ok_proxy, en0_ipv4, "127.0.0.1", 8888);
        assert!(ok_diag.effective_globally);
        assert!(ok_diag.conflict_kind.is_none());

        let other_proxy = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 6152\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 6152\n  HTTPSProxy : 127.0.0.1\n}\n";
        let other_diag =
            evaluate_macos_proxy_effectiveness(other_proxy, en0_ipv4, "127.0.0.1", 8888);
        assert!(!other_diag.effective_globally);
        assert_eq!(
            other_diag.conflict_kind.as_deref(),
            Some("overridden_by_other_proxy")
        );
        assert_eq!(other_diag.effective_proxy.as_deref(), Some("127.0.0.1:6152"));
    }

    #[test]
    fn detects_networksetup_zero_exit_authorization_failure() {
        let err = check_networksetup_output(
            &["-setwebproxystate", "Wi-Fi", "off"],
            true,
            "AuthorizationCreate() failed: -60008\n",
            "",
        )
        .unwrap_err();
        assert!(err.to_string().contains("AuthorizationCreate() failed"));

        let ok = check_networksetup_output(
            &["-getwebproxy", "Wi-Fi"],
            true,
            "Enabled: No\nServer: \nPort: 0\n",
            "",
        )
        .unwrap();
        assert!(ok.contains("Enabled: No"));
    }

    #[test]
    fn verifies_restored_service_endpoints_and_bypass() {
        let expected = MacServiceProxySnapshot {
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
            bypass_domains: vec!["*.local".to_string()],
        };
        assert!(verify_restored_service(&expected, &expected).is_ok());

        let mut leftover = expected.clone();
        leftover.http.server = "127.0.0.1".to_string();
        leftover.http.port = 8888;
        assert!(verify_restored_service(&expected, &leftover).is_err());
    }

    #[test]
    fn restores_disabled_proxy_by_turning_off_before_and_after_endpoint_update() {
        let svc = MacServiceProxySnapshot {
            service_name: "Wi-Fi".to_string(),
            http: MacProxyEndpoint {
                enabled: false,
                server: String::new(),
                port: 0,
            },
            https: MacProxyEndpoint {
                enabled: false,
                server: "127.0.0.1".to_string(),
                port: 6152,
            },
            bypass_domains: Vec::new(),
        };

        let mut calls: Vec<Vec<String>> = Vec::new();
        let errs = restore_service_with_runner(&svc, &mut |args| {
            calls.push(args.iter().map(|s| (*s).to_string()).collect());
            // Even if clearing endpoint fails, the trailing `off` state command must still execute.
            if args.first() == Some(&"-setwebproxy") {
                return Err(AppError::Proxy("transient error".into()));
            }
            Ok(String::new())
        });

        assert_eq!(errs.len(), 1);
        assert_eq!(
            calls,
            vec![
                vec!["-setwebproxystate", "Wi-Fi", "off"],
                vec!["-setwebproxy", "Wi-Fi", "", "0"],
                vec!["-setwebproxystate", "Wi-Fi", "off"],
                vec!["-setsecurewebproxystate", "Wi-Fi", "off"],
                vec!["-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "6152"],
                vec!["-setsecurewebproxystate", "Wi-Fi", "off"],
                vec!["-setproxybypassdomains", "Wi-Fi", "Empty"],
            ]
            .into_iter()
            .map(|v| v.into_iter().map(String::from).collect::<Vec<_>>())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn restores_enabled_upstream_proxy_without_extra_off_flash() {
        let svc = MacServiceProxySnapshot {
            service_name: "Wi-Fi".to_string(),
            http: MacProxyEndpoint {
                enabled: true,
                server: "127.0.0.1".to_string(),
                port: 6152,
            },
            https: MacProxyEndpoint {
                enabled: true,
                server: "127.0.0.1".to_string(),
                port: 6152,
            },
            bypass_domains: vec!["127.0.0.1".to_string()],
        };

        let mut calls: Vec<Vec<String>> = Vec::new();
        let errs = restore_service_with_runner(&svc, &mut |args| {
            calls.push(args.iter().map(|s| (*s).to_string()).collect());
            Ok(String::new())
        });

        assert!(errs.is_empty());
        assert_eq!(
            calls,
            vec![
                vec!["-setwebproxy", "Wi-Fi", "127.0.0.1", "6152"],
                vec!["-setwebproxystate", "Wi-Fi", "on"],
                vec!["-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "6152"],
                vec!["-setsecurewebproxystate", "Wi-Fi", "on"],
                vec!["-setproxybypassdomains", "Wi-Fi", "127.0.0.1"],
            ]
            .into_iter()
            .map(|v| v.into_iter().map(String::from).collect::<Vec<_>>())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn transient_pre_disable_failure_does_not_fail_when_final_restore_succeeds() {
        let svc = MacServiceProxySnapshot {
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
            bypass_domains: Vec::new(),
        };

        let mut http_off_calls = 0usize;
        let mut https_off_calls = 0usize;
        let errs = restore_service_with_runner(&svc, &mut |args| {
            if args == ["-setwebproxystate", "Wi-Fi", "off"] {
                http_off_calls += 1;
                if http_off_calls == 1 {
                    return Err(AppError::Proxy("transient pre-off error".into()));
                }
            }
            if args == ["-setsecurewebproxystate", "Wi-Fi", "off"] {
                https_off_calls += 1;
                if https_off_calls == 1 {
                    return Err(AppError::Proxy("transient pre-off error".into()));
                }
            }
            Ok(String::new())
        });

        assert!(errs.is_empty(), "expected no errors when final commands succeed, got {errs:?}");
        assert_eq!(http_off_calls, 2);
        assert_eq!(https_off_calls, 2);
    }
}
