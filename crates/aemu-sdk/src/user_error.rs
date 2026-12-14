//! Plain-language error messages for the UI.

use crate::error::SdkError;

/// What the user sees: a short title, what to do next, and the technical cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserError {
    pub title: String,
    pub next_step: String,
    pub details: String,
}

const GIB: u64 = 1024 * 1024 * 1024;

impl UserError {
    /// Like `UserError::from`, but names the component in the generic fallback title.
    pub fn for_component(err: &SdkError, path: &str) -> UserError {
        Self::build(err, &format!("Something went wrong installing {path}"))
    }

    fn build(err: &SdkError, generic_title: &str) -> UserError {
        let (title, next_step) = match err {
            SdkError::Network(_) => (
                "Couldn't reach Google's download server".to_string(),
                "Check your internet connection and try again.".to_string(),
            ),
            SdkError::ChecksumMismatch { .. } => (
                "The download was damaged".to_string(),
                "Try again. If it keeps happening, your network may be altering downloads."
                    .to_string(),
            ),
            SdkError::DiskFull { needed, available } => (
                "Not enough disk space".to_string(),
                format!(
                    "Free up {} GB and try again.",
                    needed.saturating_sub(*available).div_ceil(GIB).max(1)
                ),
            ),
            SdkError::LicenseNotAccepted { .. } => (
                "License not accepted".to_string(),
                "Read and accept the license to continue.".to_string(),
            ),
            SdkError::NoArchiveForHost(_) => (
                "Not available for this computer".to_string(),
                "Choose another version.".to_string(),
            ),
            SdkError::Cancelled => (
                "Download cancelled".to_string(),
                "Start it again when you're ready.".to_string(),
            ),
            _ => (
                generic_title.to_string(),
                "Try again; see Details for the technical cause.".to_string(),
            ),
        };
        UserError {
            title,
            next_step,
            details: err.to_string(),
        }
    }
}

impl From<&SdkError> for UserError {
    fn from(err: &SdkError) -> Self {
        Self::build(err, "Something went wrong installing this component")
    }
}
