use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::runtime::{now_epoch_ms, write_secret_file_atomic};
use crate::sidecar::handshake::generate_session_token;

const SECRET_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpLanSecret {
    pub schema_version: u32,
    pub token: String,
    pub created_at_ms: u64,
    pub rotated_at_ms: u64,
}

/// Constant-time byte comparison for bearer token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn read_secret_file(path: &Path) -> Result<Option<McpLanSecret>, AppError> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let parsed: McpLanSecret = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if parsed.token.trim().len() < 32 {
        return Ok(None);
    }
    Ok(Some(parsed))
}

/// Load existing persisted LAN MCP bearer token, or atomically create a fresh 256-bit secret
/// with owner-only permissions (`0600` on Unix / protected Owner+SYSTEM DACL on Windows).
pub fn load_or_create_mcp_lan_secret(path: &Path) -> Result<McpLanSecret, AppError> {
    if let Some(existing) = read_secret_file(path)? {
        return Ok(existing);
    }
    let now = now_epoch_ms();
    let secret = McpLanSecret {
        schema_version: SECRET_SCHEMA_VERSION,
        token: generate_session_token(),
        created_at_ms: now,
        rotated_at_ms: now,
    };
    let body = serde_json::to_vec_pretty(&secret)?;
    write_secret_file_atomic(path, &body)?;
    Ok(secret)
}

/// Rotate the persisted LAN MCP bearer token atomically, preserving `created_at_ms` when present.
pub fn rotate_mcp_lan_secret(path: &Path) -> Result<McpLanSecret, AppError> {
    let created_at_ms = read_secret_file(path)
        .ok()
        .flatten()
        .map(|s| s.created_at_ms)
        .unwrap_or_else(now_epoch_ms);
    let now = now_epoch_ms();
    let secret = McpLanSecret {
        schema_version: SECRET_SCHEMA_VERSION,
        token: generate_session_token(),
        created_at_ms,
        rotated_at_ms: now,
    };
    let body = serde_json::to_vec_pretty(&secret)?;
    write_secret_file_atomic(path, &body)?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_persists_and_rotates_secret_with_0600() {
        let dir = std::env::temp_dir().join(format!(
            "glass-mcp-secret-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("mcp_lan_secret.json");

        let s1 = load_or_create_mcp_lan_secret(&path).expect("create secret");
        assert_eq!(s1.token.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let s2 = load_or_create_mcp_lan_secret(&path).expect("reload secret");
        assert_eq!(s1.token, s2.token);

        let s3 = rotate_mcp_lan_secret(&path).expect("rotate secret");
        assert_ne!(s1.token, s3.token);
        assert_eq!(s3.token.len(), 64);
        assert_eq!(s3.created_at_ms, s1.created_at_ms);

        assert!(constant_time_eq(s3.token.as_bytes(), s3.token.as_bytes()));
        assert!(!constant_time_eq(s1.token.as_bytes(), s3.token.as_bytes()));

        let _ = fs::remove_dir_all(&dir);
    }
}
