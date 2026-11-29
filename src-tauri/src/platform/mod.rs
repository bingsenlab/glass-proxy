use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AppError;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MacProxyEndpoint {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MacServiceProxySnapshot {
    pub service_name: String,
    pub http: MacProxyEndpoint,
    pub https: MacProxyEndpoint,
    pub bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsProxySnapshot {
    pub proxy_enable: Option<u32>,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
    pub auto_config_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum PlatformProxySnapshot {
    Macos { services: Vec<MacServiceProxySnapshot> },
    Windows(WindowsProxySnapshot),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanInterface {
    pub name: String,
    pub ip: String,
    pub is_primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConflictDiagnostic {
    pub effective_globally: bool,
    pub conflict_kind: Option<String>,
    pub primary_interface: Option<String>,
    pub effective_proxy: Option<String>,
    pub summary: Option<String>,
    pub suggestion: Option<String>,
}

impl ProxyConflictDiagnostic {
    pub fn ok(primary_interface: Option<String>, effective_proxy: String) -> Self {
        Self {
            effective_globally: true,
            conflict_kind: None,
            primary_interface,
            effective_proxy: Some(effective_proxy),
            summary: None,
            suggestion: None,
        }
    }
}

pub trait SystemProxyProvider: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn capture_snapshot(&self) -> Result<PlatformProxySnapshot, AppError>;
    fn enable_proxy(&self, host: &str, port: u16) -> Result<Vec<String>, AppError>;
    fn enable_proxy_for_snapshot(
        &self,
        _snapshot: &PlatformProxySnapshot,
        host: &str,
        port: u16,
    ) -> Result<Vec<String>, AppError> {
        self.enable_proxy(host, port)
    }
    fn restore_snapshot(&self, snapshot: &PlatformProxySnapshot) -> Result<(), AppError>;
    fn is_pointing_to(&self, host: &str, port: u16) -> Result<bool, AppError>;
    fn snapshot_services(&self, snapshot: &PlatformProxySnapshot) -> Vec<String>;
    fn diagnose_effectiveness(&self, host: &str, port: u16) -> ProxyConflictDiagnostic;
}

pub trait CertProvider: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn is_root_cert_trusted(&self, cert_pem_path: &Path) -> Result<bool, AppError>;
    fn install_root_cert(&self, cert_pem_path: &Path) -> Result<(), AppError>;
    fn reveal_cert(&self, cert_pem_path: &Path) -> Result<(), AppError>;
}

pub trait NetworkProvider: Send + Sync {
    fn list_physical_lan_ips(&self) -> Result<Vec<LanInterface>, AppError>;
}

pub fn default_proxy_provider() -> Arc<dyn SystemProxyProvider> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::proxy::MacOsProxyProvider)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows::proxy::WindowsProxyProvider)
    }
}

pub fn default_cert_provider() -> Arc<dyn CertProvider> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::cert::MacOsCertProvider)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows::cert::WindowsCertProvider)
    }
}

pub fn default_network_provider() -> Arc<dyn NetworkProvider> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::network::MacOsNetworkProvider)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows::network::WindowsNetworkProvider)
    }
}

/// Decode the DER bytes of the first X.509 certificate in a PEM file without OpenSSL.
pub fn pem_cert_der_bytes(pem_path: &Path) -> Result<Vec<u8>, AppError> {
    let pem_text = std::fs::read_to_string(pem_path)?;
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in pem_text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            break;
        }
        if in_cert {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(AppError::Cert(format!(
            "No PEM certificate block found in {}",
            pem_path.display()
        )));
    }
    decode_base64_simple(&b64)
        .ok_or_else(|| AppError::Cert("Failed to decode base64 body of PEM certificate".into()))
}

/// Compute uppercase SHA-256 fingerprint of the first X.509 certificate in a PEM file without OpenSSL.
pub fn pem_cert_sha256_fingerprint(pem_path: &Path) -> Result<String, AppError> {
    let der = pem_cert_der_bytes(pem_path)?;
    let mut hasher = Sha256::new();
    hasher.update(&der);
    let digest = hasher.finalize();
    Ok(hex::encode_upper(digest))
}

/// Compute uppercase SHA-1 thumbprint (RFC 3174) of the first X.509 certificate in a PEM file
/// for matching against Windows `CurrentUser\Root` store thumbprints.
pub fn pem_cert_sha1_fingerprint(pem_path: &Path) -> Result<String, AppError> {
    let der = pem_cert_der_bytes(pem_path)?;
    Ok(hex::encode_upper(sha1_digest(&der)))
}

/// Minimal RFC 3174 SHA-1 implementation for X.509 certificate thumbprint lookup.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn decode_base64_simple(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        assert_eq!(
            hex::encode(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }
}
