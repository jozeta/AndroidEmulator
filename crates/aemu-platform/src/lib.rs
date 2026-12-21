//! Host detection, application paths and version for AndroidEmulator.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod accel;
pub mod disk;
pub mod host;
pub mod instance;
pub mod keystore;
pub mod limits;
pub mod net;
pub mod paths;
mod private;
pub mod process;
pub mod time;
pub mod window;

pub use accel::{AccelStatus, WINDOWS_ACCEL_HELP, parse_accel_check};
pub use disk::{MIN_FREE_DISK, free_space};
pub use host::{Host, HostArch, HostOs};
pub use instance::{InstanceLock, acquire_instance_lock};
pub use keystore::{
    FileKeyStore, KEYSTORE_SERVICE, KeyStore, KeyStoreError, MAX_SECRET, MemoryKeyStore,
    MigratingKeyStore, OsKeyStore, RefusingKeyStore, SecretBytes, valid_account,
};
pub use limits::raise_open_file_limit;
pub use paths::{AppPaths, PlatformError, create_private_file, ensure_private_dir};
pub use private::{create_owner_only_file, ensure_owner_only_dir, is_owner_only};
pub use process::reveal_in_file_manager;
pub use time::local_offset_secs;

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
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../VERSION");
        let file = std::fs::read_to_string(path).unwrap();
        assert_eq!(app_version(), file.trim());
        assert!(!app_version().is_empty());
    }
}
