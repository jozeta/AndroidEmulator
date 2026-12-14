//! Host detection, application paths and version for AndroidEmulator.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod host;
pub mod paths;

pub use host::{Host, HostArch, HostOs};
pub use paths::{AppPaths, PlatformError};

/// Application version, read from the repository `VERSION` file.
pub const APP_VERSION: &str = include_str!("../../../VERSION");

/// The trimmed application version.
pub fn app_version() -> &'static str {
    APP_VERSION.trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_version_matches_file() {
        assert_eq!(app_version(), "0.1.0");
    }
}
