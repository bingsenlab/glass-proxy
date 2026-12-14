use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_MCP_HTTP_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const AUTH_FAIL_MAX_PER_WINDOW: usize = 12;
const AUTH_TRACKER_MAX_IPS: usize = 256;

/// Check whether an IPv4 address belongs to a loopback, RFC1918 private LAN, link-local,
/// or RFC6598 CGNAT/Tailscale/WireGuard overlay range. Public internet IPs are always rejected.
pub fn is_allowed_lan_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return false;
    }
    let octets = ip.octets();
    // 127.0.0.0/8 (loopback)
    if ip.is_loopback() {
        return true;
    }
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC1918 LAN)
    if ip.is_private() {
        return true;
    }
    // 169.254.0.0/16 (link-local)
    if ip.is_link_local() {
        return true;
    }
    // 100.64.0.0/10 (RFC6598 shared / Tailscale / WireGuard overlay)
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return true;
    }
    false
}

/// Check whether an IPv6 address belongs to loopback (`::1`), ULA (`fc00::/7`),
/// link-local (`fe80::/10`), or an IPv4-mapped allowed LAN IPv4 address (`::ffff:x.x.x.x`).
pub fn is_allowed_lan_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_allowed_lan_ipv4(mapped);
    }
    if ip.is_loopback() {
        return true;
    }
    let seg0 = ip.segments()[0];
    // fc00::/7 (Unique Local Address)
    if (seg0 & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (Link-local unicast)
    if (seg0 & 0xffc0) == 0xfe80 {
        return true;
    }
    false
}

/// Check whether a TCP peer IP address is permitted to connect to GlassProxy's LAN MCP endpoint.
pub fn is_allowed_lan_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_lan_ipv4(v4),
        IpAddr::V6(v6) => is_allowed_lan_ipv6(v6),
    }
}

/// Return the normalized local OS hostname (without `.local` suffix), best-effort.
pub fn local_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(raw) = std::str::from_utf8(&buf[..end]) {
                let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                let stripped = clean.strip_suffix(".local").unwrap_or(&clean).trim();
                if !stripped.is_empty() {
                    return Some(stripped.to_string());
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Ok(raw) = std::env::var("COMPUTERNAME") {
            let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            let stripped = clean.strip_suffix(".local").unwrap_or(&clean).trim();
            if !stripped.is_empty() {
                return Some(stripped.to_string());
            }
        }
    }

    None
}

/// Validate the HTTP `Host` header against DNS-rebinding attacks.
/// Permits `localhost`, `*.localhost`, private/LAN IP literals, the machine's own hostname,
/// and single-label mDNS `<host>.local` names (RFC 6762, non-public).
pub fn is_allowed_host_header(raw_host: &str, own_hostname: Option<&str>) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return false;
    }
    // Extract host portion without optional :port, preserving IPv6 brackets.
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
        }
        inside
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        trimmed
    };

    let host_low = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host_low.is_empty() {
        return false;
    }

    if host_low == "localhost" {
        return true;
    }

    // Strip IPv6 zone index (e.g. fe80::1%en0) if present.
    let ip_candidate = host_low.split('%').next().unwrap_or(&host_low);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return is_allowed_lan_peer_ip(ip);
    }

    if let Some(own) = own_hostname {
        let own_low = own
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .trim_end_matches(".local")
            .to_string();
        if !own_low.is_empty() && host_low == format!("{own_low}.local") {
            return true;
        }
    }

    false
}

/// Sliding-window per-IP failed authentication rate limiter to mitigate LAN token brute-forcing.
#[derive(Debug, Default)]
pub struct AuthRateLimiter {
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `ip` is currently rate-limited due to repeated failed auth attempts.
    pub fn is_limited(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.failures.lock() else {
            return false;
        };
        let now = Instant::now();
        let Some(entries) = map.get_mut(&ip) else {
            return false;
        };
        while entries
            .front()
            .is_some_and(|t| now.duration_since(*t) > AUTH_FAIL_WINDOW)
        {
            entries.pop_front();
        }
        let limited = entries.len() >= AUTH_FAIL_MAX_PER_WINDOW;
        if entries.is_empty() {
            map.remove(&ip);
        }
        limited
    }

    /// Record a failed auth attempt for `ip` and return `true` if the IP has now crossed the limit.
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.failures.lock() else {
            return false;
        };
        let now = Instant::now();
        if map.len() >= AUTH_TRACKER_MAX_IPS && !map.contains_key(&ip) {
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|t| now.duration_since(*t) > AUTH_FAIL_WINDOW)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= AUTH_TRACKER_MAX_IPS {
                if let Some(first_key) = map.keys().next().copied() {
                    map.remove(&first_key);
                }
            }
        }
        let entries = map.entry(ip).or_default();
        while entries
            .front()
            .is_some_and(|t| now.duration_since(*t) > AUTH_FAIL_WINDOW)
        {
            entries.pop_front();
        }
        entries.push_back(now);
        entries.len() >= AUTH_FAIL_MAX_PER_WINDOW
    }

    pub fn clear_ip(&self, ip: IpAddr) {
        if let Ok(mut map) = self.failures.lock() {
            map.remove(&ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_ip_filter_allows_private_and_blocks_public() {
        assert!(is_allowed_lan_peer_ip("127.0.0.1".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("10.0.0.5".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("172.16.10.2".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("192.168.1.42".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("169.254.12.34".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("100.88.12.5".parse().unwrap())); // Tailscale CGNAT
        assert!(is_allowed_lan_peer_ip("::1".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("fd12:3456:789a::1".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("fe80::1".parse().unwrap()));
        assert!(is_allowed_lan_peer_ip("::ffff:192.168.1.9".parse().unwrap()));

        assert!(!is_allowed_lan_peer_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_allowed_lan_peer_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_allowed_lan_peer_ip("100.128.0.1".parse().unwrap())); // Outside 100.64/10
        assert!(!is_allowed_lan_peer_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_allowed_lan_peer_ip("2001:4860:4860::8888".parse().unwrap()));
        assert!(!is_allowed_lan_peer_ip("::ffff:8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn host_header_blocks_public_dns_rebinding_and_allows_lan_hosts() {
        assert!(is_allowed_host_header("127.0.0.1:8889", Some("dev-mac")));
        assert!(is_allowed_host_header("localhost:8889", Some("dev-mac")));
        assert!(is_allowed_host_header("192.168.1.42:8889", Some("dev-mac")));
        assert!(is_allowed_host_header("[::1]:8889", Some("dev-mac")));
        assert!(is_allowed_host_header("[fd00::1]:8889", Some("dev-mac")));
        assert!(is_allowed_host_header("dev-mac.local:8889", Some("dev-mac")));
        assert!(is_allowed_host_header("DEV-MAC.local:8889", Some("dev-mac")));

        assert!(!is_allowed_host_header("other-host.local:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("dev-mac:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("sub.localhost:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("localhost.localdomain:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("evil.com:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("8.8.8.8:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("sub.evil.local:8889", Some("dev-mac")));
        assert!(!is_allowed_host_header("", Some("dev-mac")));
    }

    #[test]
    fn auth_rate_limiter_triggers_after_threshold() {
        let limiter = AuthRateLimiter::new();
        let ip: IpAddr = "192.168.1.99".parse().unwrap();
        for _ in 0..(AUTH_FAIL_MAX_PER_WINDOW - 1) {
            assert!(!limiter.record_failure(ip));
            assert!(!limiter.is_limited(ip));
        }
        assert!(limiter.record_failure(ip));
        assert!(limiter.is_limited(ip));
        limiter.clear_ip(ip);
        assert!(!limiter.is_limited(ip));
    }
}
