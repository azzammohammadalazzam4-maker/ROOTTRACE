use thiserror::Error;

#[derive(Debug, Error)]
pub enum RtError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[cfg(feature = "native")]
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid project path: {0}")]
    InvalidPath(String),
    #[error("security violation: {0}")]
    Security(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("external tool unavailable: {0}")]
    ToolUnavailable(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, RtError>;

impl From<toml::de::Error> for RtError {
    fn from(value: toml::de::Error) -> Self {
        RtError::Parse(value.to_string())
    }
}

impl From<serde_yaml::Error> for RtError {
    fn from(value: serde_yaml::Error) -> Self {
        RtError::Parse(value.to_string())
    }
}

impl From<String> for RtError {
    fn from(value: String) -> Self {
        RtError::Other(value)
    }
}

impl From<&str> for RtError {
    fn from(value: &str) -> Self {
        RtError::Other(value.to_string())
    }
}
