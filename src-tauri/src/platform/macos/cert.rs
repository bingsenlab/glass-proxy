use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::AppError;
use crate::platform::CertProvider;

pub struct MacOsCertProvider;

fn parse_default_keychain_output(stdout: &str) -> Option<PathBuf> {
    stdout
        .lines()
        .map(|l| l.trim().trim_matches('"').trim())
        .find(|l| !l.is_empty())
        .map(PathBuf::from)
}

fn resolve_login_keychain_path() -> Result<PathBuf, AppError> {
    if let Ok(out) = Command::new("/usr/bin/security")
        .current_dir("/tmp")
        .arg("default-keychain")
        .output()
    {
        if out.status.success() {
            if let Some(path) = parse_default_keychain_output(&String::from_utf8_lossy(&out.stdout))
            {
                if path.exists() {
                    return Ok(path);
                }
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let fallback = PathBuf::from(home)
            .join("Library")
            .join("Keychains")
            .join("login.keychain-db");
        if fallback.exists() {
            return Ok(fallback);
        }
    }

    Err(AppError::Cert(
        "Could not locate user login keychain (~/Library/Keychains/login.keychain-db)".into(),
    ))
}

impl CertProvider for MacOsCertProvider {
    fn platform_name(&self) -> &'static str {
        "macos"
    }

    fn is_root_cert_trusted(&self, cert_pem_path: &Path) -> Result<bool, AppError> {
        if !cert_pem_path.exists() {
            return Ok(false);
        }

        // Authoritative check via macOS Security framework (evaluates User + Admin + System trust stores)
        let output = Command::new("/usr/bin/security")
            .current_dir("/tmp")
            .args(["verify-cert", "-c"])
            .arg(cert_pem_path)
            .output()?;
        Ok(output.status.success())
    }

    fn install_root_cert(&self, cert_pem_path: &Path) -> Result<(), AppError> {
        if !cert_pem_path.exists() {
            return Err(AppError::Cert(format!(
                "CA certificate not generated yet at {}",
                cert_pem_path.display()
            )));
        }

        let login_keychain = resolve_login_keychain_path()?;

        // Run directly from the Tauri Aqua GUI session (NOT via osascript) so macOS SecurityAgent
        // can present the interactive Touch ID / password authorization sheet for User Trust Settings.
        let output = Command::new("/usr/bin/security")
            .current_dir("/tmp")
            .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
            .arg(&login_keychain)
            .arg(cert_pem_path)
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(AppError::Cert(format!(
                "Failed to trust root certificate in login keychain ({}): {}",
                login_keychain.display(),
                detail
            )));
        }
        Ok(())
    }

    fn reveal_cert(&self, cert_pem_path: &Path) -> Result<(), AppError> {
        let status = Command::new("/usr/bin/open")
            .current_dir("/tmp")
            .arg("-R")
            .arg(cert_pem_path)
            .status()?;
        if !status.success() {
            return Err(AppError::Cert(
                "Failed to reveal certificate in Finder".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_security_default_keychain_output() {
        let raw = "    \"/Users/alice/Library/Keychains/login.keychain-db\"\n";
        let path = parse_default_keychain_output(raw).expect("should parse keychain path");
        assert_eq!(
            path,
            PathBuf::from("/Users/alice/Library/Keychains/login.keychain-db")
        );
    }
}
