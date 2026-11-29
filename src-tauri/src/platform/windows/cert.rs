use std::path::Path;
use std::process::Command;

use crate::error::AppError;
use crate::platform::{pem_cert_sha1_fingerprint, CertProvider};

pub struct WindowsCertProvider;

impl CertProvider for WindowsCertProvider {
    fn platform_name(&self) -> &'static str {
        "windows"
    }

    fn is_root_cert_trusted(&self, cert_pem_path: &Path) -> Result<bool, AppError> {
        if !cert_pem_path.exists() {
            return Ok(false);
        }
        // Compute exact X.509 DER SHA-1 thumbprint directly (avoiding `certutil -dump`
        // mis-matching `Key Id Hash(rfc-sha1)` instead of `Cert Hash(sha1)`).
        let sha1_fp = pem_cert_sha1_fingerprint(cert_pem_path)?;

        let out = Command::new("certutil")
            .args(["-user", "-store", "Root", &sha1_fp])
            .output()?;
        if !out.status.success() {
            return Ok(false);
        }
        let text: String = String::from_utf8_lossy(&out.stdout)
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect::<String>()
            .to_ascii_uppercase();
        Ok(text.contains(&sha1_fp))
    }

    fn install_root_cert(&self, cert_pem_path: &Path) -> Result<(), AppError> {
        if !cert_pem_path.exists() {
            return Err(AppError::Cert(format!(
                "CA certificate not found at {}",
                cert_pem_path.display()
            )));
        }
        let out = Command::new("certutil")
            .args(["-user", "-addstore", "Root"])
            .arg(cert_pem_path)
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(AppError::Cert(format!(
                "certutil failed to add root certificate: {stderr}"
            )));
        }
        Ok(())
    }

    fn reveal_cert(&self, cert_pem_path: &Path) -> Result<(), AppError> {
        Command::new("explorer")
            .arg(format!("/select,{}", cert_pem_path.display()))
            .spawn()?;
        Ok(())
    }
}
