//! The file key store: one owner-only file per secret in a private folder,
//! `<dir>/<account>.key`. Every secret the app keeps lives here (owner
//! decision 2026-12-16); the OS keystore is only read once, to move an old
//! key over ([`super::MigratingKeyStore`]).
//!
//! On Unix the folder is 0700 and each file 0600; a file that is a link, is
//! open to other users or belongs to another user is refused when read. On
//! Windows the files live in the per-user data folder and inherit the
//! profile's ACL; links (reparse points) are refused there too. A new file is
//! written under a temporary name and linked into place, so `put_new` never
//! overwrites and a reader never sees half a key. Deleting overwrites the
//! file with zeros first (best effort: an SSD or a copy-on-write file system
//! may keep old blocks).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use super::{KeyStore, KeyStoreError, MAX_SECRET, SecretBytes};

/// The longest account name the file store accepts.
const ACCOUNT_MAX: usize = 128;
/// The file name suffix of a key file.
const SUFFIX: &str = ".key";
/// The most zeros written over a file being deleted (ours are at most
/// [`MAX_SECRET`] bytes; a bigger file was not written by us).
const ZERO_MAX: u64 = 1 << 20;

/// Secrets in owner-only files, `<dir>/<account>.key`. `Debug` shows only
/// the folder.
#[derive(Debug, Clone)]
pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    /// A store in `dir`, which is created (0700 on Unix) on the first write.
    pub fn new(dir: PathBuf) -> FileKeyStore {
        FileKeyStore { dir }
    }

    /// The folder the key files are in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, account: &str) -> PathBuf {
        self.dir.join(format!("{account}{SUFFIX}"))
    }

    /// Whether the folder exists; a link or a file under its name is an
    /// error, so keys are never read from or written to somewhere else.
    fn dir_exists(&self) -> Result<bool, KeyStoreError> {
        match std::fs::symlink_metadata(&self.dir) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(true),
            Ok(_) => Err(unavailable("The key folder is not a plain folder")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_error("Couldn't open the key folder", &e)),
        }
    }

    /// Creates the folder (owner-only) when missing.
    fn prepare_dir(&self) -> Result<(), KeyStoreError> {
        prepare_key_dir(&self.dir).map_err(|e| io_error("Couldn't create the key folder", &e))
    }

    /// Writes `secret` to a new owner-only file under a temporary name and
    /// returns its path.
    fn write_temp(&self, account: &str, secret: &[u8]) -> Result<PathBuf, KeyStoreError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut last = None;
        for _ in 0..8 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let tmp = self
                .dir
                .join(format!(".{account}.{}.{n}.tmp", std::process::id()));
            let mut file = match create_key_file(&tmp) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last = Some(e);
                    continue;
                }
                Err(e) => return Err(io_error("Couldn't write the key file", &e)),
            };
            let written = file.write_all(secret).and_then(|()| file.sync_all());
            drop(file);
            return match written {
                Ok(()) => Ok(tmp),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    Err(io_error("Couldn't write the key file", &e))
                }
            };
        }
        let e = last.unwrap_or_else(|| io::Error::other("no free temporary name"));
        Err(io_error("Couldn't write the key file", &e))
    }
}

/// True when `account` can name a key file: 1 to 128 of `A-Z`, `a-z`,
/// `0-9`, `.`, `_` and `-`, not `.` or `..`, and not a Windows device name
/// (`CON`, `NUL`, `COM1`, … with or without an extension), so the same names
/// work on every platform.
pub fn valid_file_account(account: &str) -> bool {
    (1..=ACCOUNT_MAX).contains(&account.len())
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && account != "."
        && account != ".."
        && !windows_device_name(account)
}

fn windows_device_name(account: &str) -> bool {
    let stem = account
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        _ => {
            stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem
                    .as_bytes()
                    .get(3)
                    .is_some_and(|d| (b'1'..=b'9').contains(d))
        }
    }
}

fn check_account(account: &str) -> Result<(), KeyStoreError> {
    if valid_file_account(account) {
        Ok(())
    } else {
        Err(KeyStoreError::InvalidAccount)
    }
}

fn check_put(account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
    check_account(account)?;
    if secret.len() > MAX_SECRET {
        return Err(KeyStoreError::TooLarge);
    }
    Ok(())
}

fn unavailable(text: &str) -> KeyStoreError {
    KeyStoreError::Unavailable(text.to_owned())
}

/// An I/O error as text: what failed and the OS reason (never the secret,
/// which no I/O error holds).
fn io_error(what: &str, e: &io::Error) -> KeyStoreError {
    KeyStoreError::Unavailable(format!("{what}: {e}"))
}

/// Creates the key folder when missing and makes it owner-only: 0700 on
/// Unix; on Windows a protected DACL with one entry, full access for the
/// current user (wherever the data folder is). A link or a file under its
/// name is an error.
pub(crate) fn prepare_key_dir(dir: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        super::winacl::create_dir(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::other("The key folder is not a plain folder"));
        }
        super::winacl::protect_dir(dir)
    }
    #[cfg(not(windows))]
    {
        crate::ensure_private_dir(dir)
    }
}

/// Creates a new key file that only the current user can use from the
/// start (0600 on Unix; on Windows owned by the user with a protected DACL
/// holding only the user). An existing file or link is an error.
fn create_key_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        super::winacl::create_file(path)
    }
    #[cfg(not(windows))]
    {
        crate::create_private_file(path)
    }
}

/// Opens an existing file without following a link at its name (for
/// writing: read access too, so its owner and links can be checked).
fn open_no_follow(path: &Path, write: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, not its target.
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    options.open(path)
}

/// Refuses an opened key file that is not a plain file of ours that only
/// its owner can use.
fn check_opened(file: &File) -> Result<(), KeyStoreError> {
    let meta = file
        .metadata()
        .map_err(|e| io_error("Couldn't read the key file", &e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(unavailable("The key file is not a plain file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(unavailable(
                "The key file is open to other users (it must be 0600); it was not used",
            ));
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(unavailable(
                "The key file belongs to another user; it was not used",
            ));
        }
    }
    #[cfg(windows)]
    {
        let owner_only = super::winacl::owner_only_file(file)
            .map_err(|e| io_error("Couldn't read the key file's permissions", &e))?;
        if !owner_only {
            return Err(unavailable(
                "The key file is open to other users or belongs to another user; it was not used",
            ));
        }
    }
    Ok(())
}

/// True when zeros may be written over the opened file: a plain file with
/// one name only (zeros would land in every other name of it too) that
/// belongs to the current user.
fn safe_to_zero(file: &File) -> bool {
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() }
    }
    #[cfg(windows)]
    {
        super::winacl::single_link_owned_by_user(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// A leftover of the store's temporary files: `.<account>.<pid>.<n>.tmp`.
fn is_leftover(name: &str) -> bool {
    name.len() > ".x.tmp".len() && name.starts_with('.') && name.ends_with(".tmp")
}

impl FileKeyStore {
    /// Removes the temporary files a crash between writing a key and
    /// linking it into place left in the folder (`.<account>.<pid>.<n>.tmp`,
    /// which may hold a key): zeroed, then removed; a link with such a name
    /// is removed without touching its target. Call it at start, under the
    /// instance lock, before any key is written. Returns how many it removed.
    pub fn sweep_leftovers(&self) -> usize {
        if !matches!(self.dir_exists(), Ok(true)) {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut removed = 0;
        for entry in entries.flatten() {
            if !entry.file_name().to_str().is_some_and(is_leftover) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                continue;
            }
            if meta.is_file() {
                let _ = zero_fill(&path);
            }
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

impl KeyStore for FileKeyStore {
    /// Replaces the file in one step (a new file renamed over the old one).
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_put(account, secret)?;
        self.prepare_dir()?;
        let tmp = self.write_temp(account, secret)?;
        std::fs::rename(&tmp, self.path(account)).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            io_error("Couldn't write the key file", &e)
        })
    }

    /// Links a fully written temporary file into place; an existing entry
    /// (also a link) under the name makes the link fail, so nothing is ever
    /// overwritten.
    fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_put(account, secret)?;
        self.prepare_dir()?;
        let tmp = self.write_temp(account, secret)?;
        let linked = std::fs::hard_link(&tmp, self.path(account));
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(KeyStoreError::AlreadyExists),
            Err(e) => Err(io_error("Couldn't write the key file", &e)),
        }
    }

    fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
        check_account(account)?;
        if !self.dir_exists()? {
            return Ok(None);
        }
        let path = self.path(account);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error("Couldn't read the key file", &e)),
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(unavailable("The key file is a link; it was not used"));
            }
            Ok(_) => {}
        }
        let file = match open_no_follow(&path, false) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_error("Couldn't read the key file", &e)),
        };
        check_opened(&file)?;
        // Sized up front so the buffer never grows (and leaves no copy).
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET + 1));
        file.take(MAX_SECRET as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| io_error("Couldn't read the key file", &e))?;
        if bytes.len() > MAX_SECRET {
            return Err(unavailable("The key file is larger than any key"));
        }
        Ok(Some(SecretBytes::new(std::mem::take(&mut *bytes))))
    }

    /// Overwrites the file with zeros, then removes it. A link under the
    /// name is removed without touching what it points to.
    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        check_account(account)?;
        if !self.dir_exists()? {
            return Ok(());
        }
        let path = self.path(account);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_error("Couldn't delete the key file", &e)),
            Ok(meta) if meta.is_dir() => {
                return Err(unavailable("The key file is a folder; it was left alone"));
            }
            Ok(meta) if meta.is_file() => {
                // Best effort: removing the file is what counts.
                let _ = zero_fill(&path);
            }
            Ok(_) => {}
        }
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(io_error("Couldn't delete the key file", &e))
            }
            _ => Ok(()),
        }
    }
}

/// Writes zeros over the whole file (up to [`ZERO_MAX`]) and syncs it.
/// Nothing is written unless [`safe_to_zero`] says so.
fn zero_fill(path: &Path) -> io::Result<()> {
    let mut file = open_no_follow(path, true)?;
    if !safe_to_zero(&file) {
        return Ok(());
    }
    let meta = file.metadata()?;
    let zeros = [0u8; 4096];
    let mut left = meta.len().min(ZERO_MAX);
    while left > 0 {
        let n = usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
        file.write_all(zeros.get(..n).unwrap_or(&zeros))?;
        left -= n as u64;
    }
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MAX_SECRET;

    fn store() -> (tempfile::TempDir, FileKeyStore) {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileKeyStore::new(tmp.path().join("keys"));
        (tmp, store)
    }

    #[test]
    fn file_store_roundtrips() {
        let (_tmp, store) = store();
        assert!(!store.is_test());
        assert!(store.get("ca-1").unwrap().is_none());
        store.put_new("ca-1", b"first").unwrap();
        store.put_new("Ca.2_x", b"other").unwrap();
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"first");
        store.put("ca-1", b"second").unwrap();
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"second");
        assert_eq!(store.get("Ca.2_x").unwrap().unwrap().expose(), b"other");
        store.put_new("big", &vec![9u8; MAX_SECRET]).unwrap();
        assert_eq!(
            store.get("big").unwrap().unwrap().expose().len(),
            MAX_SECRET
        );
        assert_eq!(
            store.put_new("bigger", &vec![9u8; MAX_SECRET + 1]),
            Err(KeyStoreError::TooLarge)
        );
        assert!(store.get("bigger").unwrap().is_none());
        // No temporary files are left behind.
        let mut names: Vec<String> = std::fs::read_dir(&store.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["Ca.2_x.key", "big.key", "ca-1.key"]);
    }

    #[test]
    fn put_new_refuses_an_existing_account() {
        let (_tmp, store) = store();
        store.put_new("ca-1", b"first").unwrap();
        assert_eq!(
            store.put_new("ca-1", b"second"),
            Err(KeyStoreError::AlreadyExists)
        );
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"first");
        assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_0600_and_dir_0700() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, store) = store();
        store.put_new("ca-1", b"secret").unwrap();
        store.put("ca-2", b"secret").unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.dir), 0o700);
        assert_eq!(mode(&store.dir.join("ca-1.key")), 0o600);
        assert_eq!(mode(&store.dir.join("ca-2.key")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_key_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, store) = store();
        store.put_new("ca-1", b"secret").unwrap();
        let path = store.dir.join("ca-1.key");
        for mode in [0o644, 0o640, 0o604, 0o620] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = store.get("ca-1").unwrap_err();
            assert!(
                matches!(&err, KeyStoreError::Unavailable(t) if t.contains("other users")),
                "{mode:o}: {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_key_file_is_refused() {
        let (tmp, store) = store();
        store.put_new("ca-1", b"real").unwrap();
        let elsewhere = tmp.path().join("elsewhere.key");
        crate::create_private_file(&elsewhere).unwrap();
        std::fs::write(&elsewhere, b"planted").unwrap();
        std::os::unix::fs::symlink(&elsewhere, store.dir.join("ca-2.key")).unwrap();
        assert!(matches!(
            store.get("ca-2"),
            Err(KeyStoreError::Unavailable(_))
        ));
        // put_new never writes through the link either.
        assert_eq!(
            store.put_new("ca-2", b"new"),
            Err(KeyStoreError::AlreadyExists)
        );
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"planted");
        // Deleting removes the link only, the file it points to stays.
        store.delete("ca-2").unwrap();
        assert!(std::fs::symlink_metadata(store.dir.join("ca-2.key")).is_err());
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"planted");
        // A linked folder is refused too.
        let linked = FileKeyStore::new(tmp.path().join("linked"));
        std::os::unix::fs::symlink(&store.dir, &linked.dir).unwrap();
        assert!(matches!(
            linked.get("ca-1"),
            Err(KeyStoreError::Unavailable(_))
        ));
    }

    #[test]
    fn bad_account_names_are_refused() {
        let (_tmp, store) = store();
        let long = "a".repeat(200);
        for account in [
            "../x",
            "a/b",
            "a\\b",
            "",
            ".",
            "..",
            long.as_str(),
            "a b",
            "ä",
            "con",
            "NUL.x",
            "com1",
        ] {
            assert_eq!(
                store.put_new(account, b"s"),
                Err(KeyStoreError::InvalidAccount),
                "{account:?}"
            );
            assert_eq!(
                store.put(account, b"s"),
                Err(KeyStoreError::InvalidAccount),
                "{account:?}"
            );
            assert_eq!(
                store.get(account).map(|s| s.is_some()),
                Err(KeyStoreError::InvalidAccount),
                "{account:?}"
            );
            assert_eq!(store.delete(account), Err(KeyStoreError::InvalidAccount));
        }
        assert!(!store.dir.exists() || std::fs::read_dir(&store.dir).unwrap().count() == 0);
        let longest = "z".repeat(128);
        for account in [
            "a",
            "ca-0123456789abcdef",
            "A.b_c-d",
            longest.as_str(),
            "..x",
            "console",
        ] {
            store.put_new(account, b"s").unwrap();
            assert!(store.get(account).unwrap().is_some(), "{account:?}");
        }
    }

    #[test]
    fn delete_removes_the_file() {
        let (_tmp, store) = store();
        assert_eq!(store.delete("ca-1"), Ok(()));
        store.put_new("ca-1", b"secret").unwrap();
        let path = store.dir.join("ca-1.key");
        assert!(path.exists());
        store.delete("ca-1").unwrap();
        assert!(!path.exists());
        assert!(store.get("ca-1").unwrap().is_none());
        assert_eq!(store.delete("ca-1"), Ok(()));
        store.put_new("ca-1", b"again").unwrap();
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"again");
    }

    #[cfg(unix)]
    #[test]
    fn delete_zeroes_the_file_first() {
        use std::io::{Read, Seek};
        let (_tmp, store) = store();
        store.put_new("ca-1", b"secret").unwrap();
        let mut open = File::open(store.dir.join("ca-1.key")).unwrap();
        store.delete("ca-1").unwrap();
        let mut left = Vec::new();
        open.rewind().unwrap();
        open.read_to_end(&mut left).unwrap();
        assert_eq!(left, [0u8; 6]);
    }

    /// A key name hard-linked to another file is only unlinked: zeros would
    /// land in the other file too.
    #[test]
    fn delete_never_zeroes_a_hard_linked_file() {
        let (tmp, store) = store();
        store.put_new("ca-1", b"secret").unwrap();
        let other = tmp.path().join("other");
        std::fs::hard_link(store.dir.join("ca-1.key"), &other).unwrap();
        store.delete("ca-1").unwrap();
        assert!(!store.dir.join("ca-1.key").exists());
        assert_eq!(std::fs::read(&other).unwrap(), b"secret");
    }

    #[test]
    fn leftover_temp_files_are_swept() {
        let (tmp, store) = store();
        assert_eq!(
            FileKeyStore::new(tmp.path().join("none")).sweep_leftovers(),
            0
        );
        store.put_new("ca-1", b"keep").unwrap();
        let left = store.dir.join(".ca-2.123.0.tmp");
        crate::create_private_file(&left)
            .unwrap()
            .write_all(b"secret")
            .unwrap();
        let notes = store.dir.join("notes.tmp");
        std::fs::write(&notes, b"not ours").unwrap();
        let swept = if cfg!(unix) { 2 } else { 1 };
        let target = tmp.path().join("target");
        std::fs::write(&target, b"other").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, store.dir.join(".x.1.0.tmp")).unwrap();
        }
        assert_eq!(store.sweep_leftovers(), swept);
        assert!(!left.exists());
        assert!(std::fs::symlink_metadata(store.dir.join(".x.1.0.tmp")).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"other");
        assert_eq!(std::fs::read(&notes).unwrap(), b"not ours");
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"keep");
        assert_eq!(store.sweep_leftovers(), 0);
    }

    #[test]
    fn debug_shows_no_secret() {
        let (_tmp, store) = store();
        store.put_new("ca-1", b"hunter2-private-key").unwrap();
        let got = store.get("ca-1").unwrap().unwrap();
        assert_eq!(format!("{got:?}"), "[secret 19 bytes]");
        assert!(!format!("{store:?}").contains("hunter2"));
        for e in [
            store.put_new("ca-1", b"hunter2-private-key").unwrap_err(),
            store.put_new("../x", b"hunter2-private-key").unwrap_err(),
        ] {
            assert!(!format!("{e:?} {e}").contains("hunter2"));
        }
    }
}
