use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Engine startup error ({code}): {message}")]
    Engine { code: String, message: String },

    #[error("{message}")]
    Coded {
        code: String,
        message: String,
        hint: Option<String>,
    },

    #[error("System proxy error: {0}")]
    Proxy(String),

    #[error("Certificate error: {0}")]
    Cert(String),

    #[error("{message}")]
    CertCoded { code: String, message: String },

    #[error("Platform error: {0}")]
    Platform(String),

    #[error("Configuration error: {0}")]
    Config(String),
}

#[derive(Debug, Serialize)]
struct SerializedError {
    code: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

impl AppError {
    pub fn engine(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Engine {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn coded(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            hint,
        }
    }

    pub fn cert_coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::CertCoded {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Io(_) => "IO_ERROR",
            Self::Serde(_) => "SERDE_ERROR",
            Self::Http(_) => "HTTP_ERROR",
            Self::Engine { code, .. } => code.as_str(),
            Self::Coded { code, .. } => code.as_str(),
            Self::Proxy(_) => "PROXY_ERROR",
            Self::Cert(_) => "CERT_ERROR",
            Self::CertCoded { code, .. } => code.as_str(),
            Self::Platform(_) => "PLATFORM_ERROR",
            Self::Config(_) => "CONFIG_ERROR",
        }
    }

    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Coded { hint, .. } => hint.as_deref(),
            _ => None,
        }
    }
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SerializedError {
            code: self.code().to_string(),
            message: self.to_string(),
            hint: self.hint().map(str::to_string),
        }
        .serialize(serializer)
    }
}
