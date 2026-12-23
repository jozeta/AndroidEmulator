//! Application data layout. Nothing here touches an existing Android SDK or `~/.android`.

use std::io;
use std::path::{Path, PathBuf};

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
    /// Certificate identities: metadata and public certificates (0700).
    pub certs: PathBuf,
    /// Raw network captures (0700).
    pub captures: PathBuf,
    /// Private temporary folders (0700).
    pub tmp: PathBuf,
    /// Private keys, one owner-only file each (0700; `FileKeyStore`).
    pub keys: PathBuf,
    /// Assessment workspaces, one folder each (0700).
    pub workspaces: PathBuf,
    /// Host backups of edited device files (owner-only; never under
    /// `workspaces`, so never in a workspace export).
    pub backups: PathBuf,
    /// The user's own Frida scripts, `s-<name>.js` each (owner-only, as
    /// `backups`).
    pub scripts: PathBuf,
    /// The user's workbench notes per APK, `a-<sha256>.json` each
    /// (owner-only, as `backups`; M7 F13).
    pub annotations: PathBuf,
    /// Patched APKs, `<package>-<versionCode>-<stamp>.apk` and their
    /// re-signed splits (owner-only, as `backups`; M7 F19). Never cleaned
    /// automatically: these are the user's results.
    pub patched: PathBuf,
    /// The APK signing key's public certificate, `cert.der` (owner-only;
    /// the key itself is in `keys`, M7 F19).
    pub signing: PathBuf,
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
            certs: root.join("certs"),
            captures: root.join("captures"),
            tmp: root.join("tmp"),
            keys: root.join("keys"),
            workspaces: root.join("workspaces"),
            backups: root.join("backups"),
            scripts: root.join("scripts"),
            annotations: root.join("annotations"),
            patched: root.join("patched"),
            signing: root.join("signing"),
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

    /// Create the root and all subfolders; `certs`, `captures`, `tmp`, `workspaces`,
    /// `keys`, `backups`, `scripts`, `annotations`, `patched` and `signing` are made
    /// owner-only (0700 on Unix; on Windows `keys`, `backups`, `scripts`,
    /// `annotations`, `patched` and `signing` get the protected owner-only DACL,
    /// the rest rely on the user profile's permissions).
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
        for dir in [&self.certs, &self.captures, &self.tmp, &self.workspaces] {
            ensure_private_dir(dir)?;
        }
        crate::keystore::prepare_key_dir(&self.keys)?;
        crate::ensure_owner_only_dir(&self.backups)?;
        crate::ensure_owner_only_dir(&self.scripts)?;
        crate::ensure_owner_only_dir(&self.annotations)?;
        crate::ensure_owner_only_dir(&self.patched)?;
        crate::ensure_owner_only_dir(&self.signing)?;
        Ok(())
    }
}

/// Creates `dir` (and its parents) when missing and makes it owner-only
/// (0700) on Unix, also when it already existed with wider permissions. A
/// link (or anything but a folder) under the name is an error, so the
/// permissions of a folder elsewhere are never changed.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    mkdir_private(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a plain folder",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Creates `dir` (its parents as usual) with the folder itself owner-only
/// (0700 on Unix) from the moment it exists; an existing folder is left as
/// it is (callers check and fix its mode).
pub(crate) fn mkdir_private(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg_attr(not(unix), allow(unused_mut))] // the mode is set on Unix only
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

/// Creates a new file that is owner-only (0600 on Unix) from the start. An
/// existing file or a link under the name is an error (`create_new`), so the
/// bytes never land in a file someone else prepared.
pub fn create_private_file(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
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
        assert_eq!(p.certs, root.join("certs"));
        assert_eq!(p.captures, root.join("captures"));
        assert_eq!(p.tmp, root.join("tmp"));
        assert_eq!(p.keys, root.join("keys"));
        assert_eq!(p.workspaces, root.join("workspaces"));
        assert_eq!(p.backups, root.join("backups"));
        assert_eq!(p.scripts, root.join("scripts"));
        assert_eq!(p.annotations, root.join("annotations"));
        assert_eq!(p.patched, root.join("patched"));
        assert_eq!(p.signing, root.join("signing"));
        assert_eq!(p.root, root);
    }

    /// The user's Frida scripts are owner-only: a 0700 folder (on Windows
    /// the protected owner-only DACL), also when it existed wider.
    #[test]
    fn scripts_dir_is_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let p = AppPaths::from_root(tmp.path().join("new-root"));
        owner_only_after_ensure(&p, &p.scripts);
    }

    /// The workbench notes (M7 F13) are owner-only as the scripts are.
    #[test]
    fn annotations_dir_is_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let p = AppPaths::from_root(tmp.path().join("new-root"));
        owner_only_after_ensure(&p, &p.annotations);
    }

    /// Patched APKs (M7 F19) and the signing certificate's folder are
    /// owner-only as the scripts are.
    #[test]
    fn patched_and_signing_dirs_are_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let p = AppPaths::from_root(tmp.path().join("new-root"));
        owner_only_after_ensure(&p, &p.patched);
        owner_only_after_ensure(&p, &p.signing);
    }

    fn owner_only_after_ensure(p: &AppPaths, dir: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p.ensure_dirs().unwrap();
        assert!(dir.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            /// `FILE_FLAG_BACKUP_SEMANTICS`: needed to open a folder.
            const BACKUP_SEMANTICS: u32 = 0x0200_0000;
            let dir = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(BACKUP_SEMANTICS)
                .open(dir)
                .unwrap();
            assert!(crate::keystore::winacl::owner_only_file(&dir).unwrap());
        }
    }

    #[test]
    fn private_file_is_new_and_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f");
        drop(create_private_file(&path).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(
            create_private_file(&path).is_err(),
            "an existing file is refused"
        );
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
        for d in [
            &p.sdk,
            &p.avd_home,
            &p.user_home,
            &p.sessions,
            &p.logs,
            &p.certs,
            &p.captures,
            &p.tmp,
            &p.keys,
            &p.workspaces,
            &p.backups,
        ] {
            assert!(d.is_dir(), "{d:?} missing");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p.workspaces)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_folders_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = AppPaths::from_root(tmp.path().join("new-root"));
        std::fs::create_dir_all(&p.certs).unwrap();
        std::fs::set_permissions(&p.certs, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.ensure_dirs().unwrap();
        for d in [&p.certs, &p.captures, &p.tmp, &p.keys, &p.backups] {
            let mode = std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{d:?}");
        }
    }

    /// No chmod afterwards: the mode comes from the creation itself (the
    /// usual umask 022 would make a plain folder 0755).
    #[cfg(unix)]
    #[test]
    fn private_dir_is_0700_from_creation() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a").join("keys");
        mkdir_private(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        mkdir_private(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_refuses_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.path().join("certs");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        // A plain file under the name is refused too.
        let file = tmp.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(ensure_private_dir(&file).is_err());
    }
}
