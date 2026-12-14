//! Application data layout. Nothing here touches an existing Android SDK or `~/.android`.

use std::io;
use std::path::PathBuf;

use directories::BaseDirs;

const APP_DIR: &str = "AndroidEmulator";

/// Environment variable that overrides the data root (used by tests).
pub const DATA_DIR_ENV: &str = "AEMU_DATA_DIR";

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("could not determine the user data directory")]
    NoDataDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub root: PathBuf,
    pub sdk: PathBuf,
    pub avd_home: PathBuf,
    pub user_home: PathBuf,
    pub sessions: PathBuf,
    pub logs: PathBuf,
    pub settings_file: PathBuf,
}

impl AppPaths {
    pub fn from_root(root: PathBuf) -> AppPaths {
        AppPaths {
            sdk: root.join("sdk"),
            avd_home: root.join("avd"),
            user_home: root.join("android-user-home"),
            sessions: root.join("sessions"),
            logs: root.join("logs"),
            settings_file: root.join("settings.toml"),
            root,
        }
    }

    /// `AEMU_DATA_DIR` if set and non-empty, otherwise the OS default location.
    pub fn resolve() -> Result<AppPaths, PlatformError> {
        if let Some(dir) = std::env::var_os(DATA_DIR_ENV).filter(|d| !d.is_empty()) {
            return Ok(AppPaths::from_root(PathBuf::from(dir)));
        }
        let base = BaseDirs::new().ok_or(PlatformError::NoDataDir)?;
        // macOS: ~/Library/Application Support; Windows: %LOCALAPPDATA%.
        let dir = if cfg!(windows) {
            base.data_local_dir()
        } else {
            base.data_dir()
        };
        Ok(AppPaths::from_root(dir.join(APP_DIR)))
    }

    /// Create the root and all subfolders.
    pub fn ensure_dirs(&self) -> io::Result<()> {
        for dir in [
            &self.root,
            &self.sdk,
            &self.avd_home,
            &self.user_home,
            &self.sessions,
            &self.logs,
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn from_root_lays_out_subfolders() {
        let root = PathBuf::from("data-root");
        let p = AppPaths::from_root(root.clone());
        assert_eq!(p.sdk, root.join("sdk"));
        assert_eq!(p.avd_home, root.join("avd"));
        assert_eq!(p.user_home, root.join("android-user-home"));
        assert_eq!(p.sessions, root.join("sessions"));
        assert_eq!(p.logs, root.join("logs"));
        assert_eq!(p.settings_file, root.join("settings.toml"));
        assert_eq!(p.root, root);
    }

    // The only test that touches the process environment.
    #[test]
    fn resolve_honours_env_override() {
        let tmp = tempfile::tempdir().unwrap();
        // SAFETY: no other test in this crate reads or writes this variable.
        unsafe { std::env::set_var(DATA_DIR_ENV, tmp.path()) };
        let p = AppPaths::resolve().unwrap();
        unsafe { std::env::remove_var(DATA_DIR_ENV) };
        assert_eq!(p.root, tmp.path());
        assert_eq!(p.sdk, tmp.path().join("sdk"));
    }

    #[test]
    fn ensure_dirs_creates_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let p = AppPaths::from_root(tmp.path().join("new-root"));
        p.ensure_dirs().unwrap();
        for d in [&p.sdk, &p.avd_home, &p.user_home, &p.sessions, &p.logs] {
            assert!(d.is_dir(), "{d:?} missing");
        }
    }
}
