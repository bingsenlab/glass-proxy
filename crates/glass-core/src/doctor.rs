use std::path::PathBuf;

use serde_json::{json, Value};

use crate::config::{AppPaths, EngineLaunchOptions};
use crate::error::AppError;
use crate::mobile::adb::{list_adb_devices_with_sync, AdbProxyGuard};
use crate::mobile::ios_sim::list_ios_simulators;
use crate::mobile::AdbDeviceList;
use crate::platform::{
    default_cert_provider, default_network_provider, default_proxy_provider,
    pem_cert_sha256_fingerprint,
};
use crate::proxy_guard::ProxyGuard;
use crate::runtime::{now_epoch_ms, RuntimeInfo};
use crate::sidecar::handshake::EngineHealthResponse;
use crate::skill::doctor_skill_summary;

/// Read-only ADB probe using a non-existent temporary state path so diagnostics never mutate
/// `adb_guard_state.json` or trigger unsolicited device restores.
pub fn probe_adb_readonly(passive: bool) -> AdbDeviceList {
    let dummy_path = std::env::temp_dir().join(format!(
        "glassproxy-readonly-adb-{}-{}.json",
        std::process::id(),
        now_epoch_ms()
    ));
    let guard = AdbProxyGuard::new(dummy_path);
    list_adb_devices_with_sync(&guard, None, passive)
}

/// Check whether `glassproxy` (or `glassproxy.exe`) is resolvable on the current process PATH.
pub fn is_cli_in_path() -> bool {
    find_cli_in_path().is_some()
}

/// Ignore directories, dangling links and files without execute permission.
pub fn is_cli_executable(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

/// Return the resolved path of `glassproxy` on `PATH` if present.
pub fn find_cli_in_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let name = "glassproxy.exe";
    #[cfg(not(windows))]
    let name = "glassproxy";
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(name))
        .find(|p| is_cli_executable(p))
}

/// Run read-only environment & mobile diagnostics (CA trust, OS proxy/TUN conflict, ADB devices,
/// iOS Simulators, WireGuard state, physical LAN interfaces, CLI & Skill installation status).
pub async fn collect_environment_diagnostics(
    paths: &AppPaths,
    runtime_inspect: Option<&(RuntimeInfo, bool)>,
    health: Option<&EngineHealthResponse>,
) -> Result<Value, AppError> {
    let paths_cloned = paths.clone();
    let opts = EngineLaunchOptions::load_or_default(&paths_cloned.settings_path);
    let proxy_port = runtime_inspect
        .filter(|(_, alive)| *alive)
        .map(|(info, _)| info.proxy_port)
        .unwrap_or(opts.proxy_port);

    let ca_path = paths_cloned.ca_cert_pem_path();
    let proxy_guard_path = paths_cloned.proxy_guard_state_path.clone();

    let (
        ca_exists,
        ca_trusted,
        ca_fingerprint,
        ca_platform,
        sys_proxy_status,
        lan_interfaces,
        adb_list,
        ios_sims,
    ) = tokio::task::spawn_blocking(move || {
        let cert_provider = default_cert_provider();
        let exists = ca_path.exists();
        let trusted = if exists {
            cert_provider.is_root_cert_trusted(&ca_path).unwrap_or(false)
        } else {
            false
        };
        let fp = if exists {
            pem_cert_sha256_fingerprint(&ca_path).ok()
        } else {
            None
        };
        let platform = cert_provider.platform_name();

        let proxy_provider = default_proxy_provider();
        let guard = ProxyGuard::new(proxy_guard_path, proxy_provider);
        let sys_proxy = guard.status("127.0.0.1", proxy_port).ok();

        let net_provider = default_network_provider();
        let lan_ifs = net_provider.list_physical_lan_ips().unwrap_or_default();

        let adb = probe_adb_readonly(false);
        let ios = list_ios_simulators();
        (
            exists, trusted, fp, platform, sys_proxy, lan_ifs, adb, ios,
        )
    })
    .await
    .map_err(|e| AppError::Platform(format!("Doctor probe task failed: {e}")))?;

    let cli_in_path = is_cli_in_path();
    let agent_skill = doctor_skill_summary();
    let mode_label = match runtime_inspect {
        Some((info, true)) => info.mode.as_str(),
        _ => "stopped",
    };

    Ok(json!({
        "runtime": {
            "mode": mode_label,
            "running": runtime_inspect.is_some_and(|(_, alive)| *alive),
            "proxy_port": proxy_port,
            "data_dir": paths_cloned.root_dir.to_string_lossy(),
            "mcp_lan": runtime_inspect.filter(|(_, alive)| *alive).and_then(|(info, _)| info.mcp_lan.clone()),
        },
        "ca_cert": {
            "exists": ca_exists,
            "trusted": ca_trusted,
            "cert_path": paths_cloned.ca_cert_pem_path().to_string_lossy(),
            "fingerprint_sha256": ca_fingerprint,
            "platform": ca_platform,
        },
        "system_proxy": sys_proxy_status,
        "lan_interfaces": lan_interfaces,
        "cli": {
            "version": env!("CARGO_PKG_VERSION"),
            "in_path": cli_in_path,
            "path_resolved": find_cli_in_path().map(|p| p.to_string_lossy().to_string()),
            "executable": std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string()),
        },
        "agent_skill": agent_skill,
        "mobile": {
            "adb": adb_list,
            "ios_simulators": ios_sims,
            "wireguard": {
                "enabled": health.map(|h| h.wireguard_enabled).unwrap_or(false),
                "port": health.map(|h| h.wireguard_port).unwrap_or(opts.wireguard_port),
            }
        }
    }))
}
