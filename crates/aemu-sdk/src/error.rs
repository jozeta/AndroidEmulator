//! Errors for SDK repository access.

#[derive(Debug, thiserror::Error)]
pub enum SdkError {
    #[error("network error: {0}")]
    Network(String),
    #[error("invalid repository XML: {0}")]
    Xml(String),
    #[error("checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("not enough disk space: need {needed} bytes, {available} available")]
    DiskFull { needed: u64, available: u64 },
    #[error("license {id} has not been accepted")]
    LicenseNotAccepted { id: String },
    #[error("unsafe path in archive: {0}")]
    UnsafeArchivePath(String),
    #[error("no archive for this host: {0}")]
    NoArchiveForHost(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("too large: {0}")]
    TooLarge(String),
    #[error("{0} is not the pinned Frida release")]
    UnpinnedFrida(String),
    #[error("unexpected binary: {0}")]
    UnexpectedBinary(String),
    #[error("cancelled")]
    Cancelled,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
