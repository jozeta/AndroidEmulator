//! Errors for AVD management.

#[derive(Debug, thiserror::Error)]
pub enum AvdError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Ini(#[from] crate::ini::IniError),
    #[error("metadata error: {0}")]
    Toml(String),
    #[error("AVD not found: {0}")]
    NotFound(String),
    #[error("AVD is in use (locked): {0}")]
    Locked(String),
    #[error("invalid name: {0}")]
    InvalidName(String),
}
