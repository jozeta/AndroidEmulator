//! Owner-only folders and files for everything private the app keeps on
//! the host (keys, backups of device files): 0700 folders and 0600 files on
//! Unix; on Windows a protected DACL with one entry, full access for the
//! current user, wherever the data folder is.

use std::fs::File;
use std::io;
use std::path::Path;

/// Creates `dir` (its parents as usual) when missing and makes it
/// owner-only, also when it already existed with wider access. A link or a
/// file under its name is an error, so the access of a folder elsewhere is
/// never changed.
pub fn ensure_owner_only_dir(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        crate::keystore::winacl::create_dir(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::other("The folder is not a plain folder"));
        }
        crate::keystore::winacl::protect_dir(dir)
    }
    #[cfg(not(windows))]
    {
        crate::ensure_private_dir(dir)
    }
}

/// Creates a new file that only the current user can use from its first
/// moment (0600 on Unix; on Windows owned by the user with a protected DACL
/// holding only the user). An existing file or link is an error.
pub fn create_owner_only_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        crate::keystore::winacl::create_file(path)
    }
    #[cfg(not(windows))]
    {
        crate::create_private_file(path)
    }
}

/// Whether the open `file` is owner-only as [`create_owner_only_file`]
/// makes it: on Unix owned by this user with no access for group or others;
/// on Windows owned by the user with a DACL that grants nobody else
/// anything.
pub fn is_owner_only(file: &File) -> io::Result<bool> {
    #[cfg(windows)]
    {
        crate::keystore::winacl::owner_only_file(file)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        // SAFETY: `geteuid` has no preconditions and can't fail.
        let me = unsafe { libc::geteuid() };
        Ok(meta.uid() == me && meta.mode() & 0o077 == 0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_only_check_tells_private_from_shared_files() {
        let tmp = tempfile::tempdir().unwrap();
        let private = tmp.path().join("private");
        let file = create_owner_only_file(&private).unwrap();
        assert!(is_owner_only(&file).unwrap());
        drop(file);
        // A file made the ordinary way is not owner-only.
        let shared = tmp.path().join("shared");
        let file = std::fs::File::create(&shared).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        assert!(!is_owner_only(&file).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Group or others with any access is not owner-only either.
            for mode in [0o640, 0o604, 0o610] {
                file.set_permissions(std::fs::Permissions::from_mode(mode))
                    .unwrap();
                assert!(!is_owner_only(&file).unwrap(), "{mode:o}");
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .unwrap();
            assert!(is_owner_only(&file).unwrap());
        }
    }

    #[test]
    fn private_file_is_new_and_refuses_an_existing_name() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a").join("b");
        ensure_owner_only_dir(&dir).unwrap();
        // Again: an existing folder is fine.
        ensure_owner_only_dir(&dir).unwrap();
        let path = dir.join("f");
        drop(create_owner_only_file(&path).unwrap());
        assert!(create_owner_only_file(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_and_file_modes_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_owner_only_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let path = dir.join("f");
        drop(create_owner_only_file(&path).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_refuses_a_link_or_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_owner_only_dir(&link).is_err());
        let file = tmp.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(ensure_owner_only_dir(&file).is_err());
        // A link under a new file's name is never followed.
        let target_file = tmp.path().join("target");
        let file_link = tmp.path().join("file-link");
        std::os::unix::fs::symlink(&target_file, &file_link).unwrap();
        assert!(create_owner_only_file(&file_link).is_err());
        assert!(!target_file.exists());
    }

    /// The backups folder `ensure_dirs` makes has the protected owner-only
    /// DACL (only the current user, nothing inherited).
    #[cfg(windows)]
    #[test]
    fn backup_dir_has_protected_dacl() {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_BACKUP_SEMANTICS`: needed to open a folder.
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let tmp = tempfile::tempdir().unwrap();
        let paths = crate::AppPaths::from_root(tmp.path().join("root"));
        paths.ensure_dirs().unwrap();
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(BACKUP_SEMANTICS)
            .open(&paths.backups)
            .unwrap();
        assert!(crate::keystore::winacl::owner_only_file(&dir).unwrap());
        let file = create_owner_only_file(&paths.backups.join("f")).unwrap();
        assert!(crate::keystore::winacl::owner_only_file(&file).unwrap());
    }
}
