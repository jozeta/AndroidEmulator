//! Host backups of device files, kept before the viewer writes an edited
//! file back, so "Restore backup…" can bring the original back.
//!
//! One owner-only folder per device, `<backups>/files/<device id>/` (0700
//! folders and 0600 files on Unix; on Windows the protected owner-only
//! DACL), holding `<id>.bak` (the bytes) and `<id>.json` (a sidecar: the
//! device path, size and SHA-256). An id is `<stamp>-<safe path>-<hash>`:
//! the UTC time to the millisecond (`YYYYMMDDTHHMMSSmmmZ`), the path's last
//! 96 characters with everything but `A-Z a-z 0-9 . _ -` made `_`, and the
//! first 8 hex digits of the path's SHA-256. Each device keeps at most
//! [`MAX_BACKUPS`] files and [`MAX_BACKUP_BYTES`] bytes, oldest removed
//! first, never the newest backup of a file open in a viewer.
//!
//! Files are written under a temporary name and renamed into place, and
//! nothing is ever read or written through a link. The folder is outside
//! `workspaces`, so no workspace export holds a backup. Nothing here logs a
//! path or content; `Debug` shows lengths only.
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use aemu_platform::{create_owner_only_file, ensure_owner_only_dir};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Event;
use crate::state::SharedCore;
use crate::tools::EDIT_CAP;
use crate::view::sha256_hex;

/// The most backups kept per device.
pub const MAX_BACKUPS: usize = 200;
/// The most bytes of backups kept per device (1 GiB).
pub const MAX_BACKUP_BYTES: u64 = 1 << 30;

/// The folder under the store's root that holds one folder per device.
const FILES: &str = "files";
const BAK: &str = ".bak";
const SIDECAR: &str = ".json";
/// `YYYYMMDDTHHMMSSmmmZ`.
const STAMP_LEN: usize = 19;
const HASH_LEN: usize = 8;
/// The most characters of the path's safe form in a name.
const SAFE_MAX: usize = 96;
/// The longest device id accepted as a folder name.
const DEVICE_MAX: usize = 128;
/// The biggest sidecar read (a device path is at most a few KiB).
const SIDECAR_CAP: u64 = 64 * 1024;
/// The most folder entries looked at in one scan.
const MAX_SCAN: usize = 20_000;
/// The sidecar format written.
const SIDECAR_VERSION: u32 = 1;

/// One writer at a time (puts, prunes and deletes), across every store.
static LOCK: Mutex<()> = Mutex::new(());

/// A backup's name without its extension, checked on every use.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BackupId(String);

impl BackupId {
    /// `stem` when it has the form of a backup name, else `None`.
    pub fn new(stem: &str) -> Option<BackupId> {
        valid_id(stem).then(|| BackupId(stem.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BackupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BackupId(len {})", self.0.len())
    }
}

/// One backup, as its sidecar describes it.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub id: BackupId,
    /// The device path it was taken from.
    pub path: String,
    pub size: u64,
    /// SHA-256 of the bytes, lower-case hex.
    pub sha256: String,
    /// When it was made (UTC, from its name).
    pub made: OffsetDateTime,
}

impl fmt::Debug for BackupInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupInfo")
            .field("id_len", &self.id.0.len())
            .field("path_len", &self.path.len())
            .field("size", &self.size)
            .field("made", &self.made)
            .finish_non_exhaustive()
    }
}

/// How many older backups a put removed to stay within the caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneNote {
    pub removed: u32,
}

/// The Settings commands for backups; both are answered with
/// `Event::FileBackups`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupsCommand {
    /// The total size and count of every device's backups.
    Usage,
    /// Delete every device's backups.
    DeleteAll,
}

/// What a sidecar holds.
#[derive(Serialize, Deserialize)]
struct Sidecar {
    version: u32,
    path: String,
    size: u64,
    sha256: String,
}

/// The backups under `root` (the data folder's `backups`).
#[derive(Debug, Clone)]
pub struct BackupStore {
    root: PathBuf,
    max_files: usize,
    max_bytes: u64,
}

impl BackupStore {
    /// A store in `root`; folders are made on the first put.
    pub fn new(root: PathBuf) -> BackupStore {
        BackupStore {
            root,
            max_files: MAX_BACKUPS,
            max_bytes: MAX_BACKUP_BYTES,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(root: PathBuf, max_files: usize, max_bytes: u64) -> BackupStore {
        BackupStore {
            root,
            max_files,
            max_bytes,
        }
    }

    /// Device `device`'s folder, or `None` for a name that isn't a plain
    /// folder name.
    pub fn device_dir(&self, device: &str) -> Option<PathBuf> {
        valid_device(device).then(|| self.root.join(FILES).join(device))
    }

    /// Keeps `bytes` (at most [`EDIT_CAP`]) as a new backup of `path` on
    /// `device`, then removes the oldest backups past the caps, never the
    /// new one nor the newest of each path in `pinned`.
    pub fn put(
        &self,
        device: &str,
        path: &str,
        bytes: &[u8],
        pinned: &[String],
    ) -> Result<(BackupInfo, PruneNote), io::Error> {
        if bytes.len() > EDIT_CAP {
            return Err(invalid_input("The file is over the edit limit"));
        }
        let dir = self
            .device_dir(device)
            .ok_or_else(|| invalid_input("Not a device name"))?;
        let _turn = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        ensure_owner_only_dir(&self.root)?;
        ensure_owner_only_dir(&self.root.join(FILES))?;
        ensure_owner_only_dir(&dir)?;
        let sha256 = sha256_hex(bytes);
        let path_hash = sha256_hex(path.as_bytes());
        let tail = format!(
            "-{}-{}",
            safe_form(path),
            path_hash.get(..HASH_LEN).unwrap_or_default()
        );
        let sidecar = serde_json::to_vec(&Sidecar {
            version: SIDECAR_VERSION,
            path: path.to_owned(),
            size: bytes.len() as u64,
            sha256: sha256.clone(),
        })
        .map_err(io::Error::other)?;
        let mut last = None;
        for _ in 0..8 {
            let ms = next_ms();
            let stem = format!("{}{tail}", stamp(ms));
            let bak = format!("{stem}{BAK}");
            let json = format!("{stem}{SIDECAR}");
            if taken(&dir.join(&bak)) || taken(&dir.join(&json)) {
                last = Some(io::Error::from(io::ErrorKind::AlreadyExists));
                continue;
            }
            let made = from_ms(ms).ok_or_else(|| io::Error::other("bad time"))?;
            write_atomic(&dir, &bak, bytes)?;
            if let Err(e) = write_atomic(&dir, &json, &sidecar) {
                let _ = std::fs::remove_file(dir.join(&bak));
                return Err(e);
            }
            let note = self.prune(&dir, pinned, &stem);
            let info = BackupInfo {
                id: BackupId(stem),
                path: path.to_owned(),
                size: bytes.len() as u64,
                sha256,
                made,
            };
            return Ok((info, note));
        }
        Err(last.unwrap_or_else(|| io::Error::other("no free backup name")))
    }

    /// The backups of `path` on `device`, newest first. Links, odd names
    /// and backups without a readable sidecar are left out.
    pub fn list(&self, device: &str, path: &str) -> Vec<BackupInfo> {
        let Some(dir) = self.device_dir(device) else {
            return Vec::new();
        };
        if plain_dir(&self.root.join(FILES)).is_err() {
            return Vec::new();
        }
        let mut out: Vec<BackupInfo> = scan_backups(&dir)
            .into_iter()
            .filter_map(|(stem, _)| {
                let car = read_sidecar(&dir, &stem)?;
                if car.path != path {
                    return None;
                }
                Some(BackupInfo {
                    made: from_stamp(&stem)?,
                    id: BackupId(stem),
                    path: car.path,
                    size: car.size,
                    sha256: car.sha256,
                })
            })
            .collect();
        out.sort_by(|a, b| b.id.cmp(&a.id));
        out
    }

    /// Backup `id`'s bytes: a plain file (never a link) of exactly the
    /// sidecar's size, at most [`EDIT_CAP`], with the sidecar's SHA-256.
    pub fn read(&self, device: &str, id: &BackupId) -> io::Result<Vec<u8>> {
        if !valid_id(&id.0) {
            return Err(invalid_input("Not a backup name"));
        }
        let dir = self
            .device_dir(device)
            .ok_or_else(|| invalid_input("Not a device name"))?;
        plain_dir(&self.root.join(FILES))?;
        plain_dir(&dir)?;
        let car = read_sidecar(&dir, &id.0).ok_or_else(|| invalid_data("No readable record"))?;
        let file = open_plain(&dir.join(format!("{}{BAK}", id.0)))?;
        let len = file.metadata()?.len();
        if len != car.size || car.size > EDIT_CAP as u64 {
            return Err(invalid_data("The backup's size doesn't match its record"));
        }
        let mut bytes = Vec::new();
        file.take(EDIT_CAP as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != car.size {
            return Err(invalid_data("The backup's size doesn't match its record"));
        }
        if sha256_hex(&bytes) != car.sha256 {
            return Err(invalid_data("The backup's bytes don't match its record"));
        }
        Ok(bytes)
    }

    /// Deletes device `device`'s backups (a link in place of its folder is
    /// removed, never followed).
    pub fn delete_device(&self, device: &str) {
        let Some(dir) = self.device_dir(device) else {
            return;
        };
        let _turn = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        if plain_dir(&self.root.join(FILES)).is_ok() {
            remove_path(&dir);
        }
    }

    /// The bytes and number of every device's backups.
    pub fn usage(&self) -> (u64, u64) {
        let files = self.root.join(FILES);
        if plain_dir(&files).is_err() {
            return (0, 0);
        }
        let Ok(entries) = std::fs::read_dir(&files) else {
            return (0, 0);
        };
        let (mut bytes, mut count) = (0u64, 0u64);
        for entry in entries.take(MAX_SCAN).flatten() {
            let plain = entry
                .file_type()
                .is_ok_and(|t| t.is_dir() && !t.is_symlink());
            if !plain {
                continue;
            }
            for (_, size) in scan_backups(&entry.path()) {
                bytes = bytes.saturating_add(size);
                count += 1;
            }
        }
        (bytes, count)
    }

    /// Deletes every device's backups.
    pub fn delete_all(&self) {
        let _turn = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        if plain_dir(&self.root).is_ok() {
            remove_path(&self.root.join(FILES));
        }
    }

    /// Removes the oldest backups in `dir` while it is over a cap, never
    /// `keep` nor the newest backup of a path in `pinned`; also leftover
    /// temporary files and sidecars without a backup (the caller holds
    /// the lock).
    fn prune(&self, dir: &Path, pinned: &[String], keep: &str) -> PruneNote {
        sweep_leftovers(dir);
        // Oldest first: the stamp leads the name and has a fixed width.
        let mut backups = scan_backups(dir);
        backups.sort();
        let mut protected: Vec<&str> = vec![keep];
        if !pinned.is_empty() {
            let mut found: Vec<&String> = Vec::new();
            for (stem, _) in backups.iter().rev() {
                if found.len() == pinned.len() {
                    break;
                }
                let Some(car) = read_sidecar(dir, stem) else {
                    continue;
                };
                if let Some(p) = pinned.iter().find(|p| **p == car.path)
                    && !found.contains(&p)
                {
                    found.push(p);
                    protected.push(stem);
                }
            }
        }
        let mut files = backups.len();
        let mut bytes: u64 = backups.iter().map(|(_, size)| *size).sum();
        let mut removed = 0u32;
        for (stem, size) in &backups {
            if files <= self.max_files && bytes <= self.max_bytes {
                break;
            }
            if protected.contains(&stem.as_str()) {
                continue;
            }
            if std::fs::remove_file(dir.join(format!("{stem}{BAK}"))).is_ok() {
                let _ = std::fs::remove_file(dir.join(format!("{stem}{SIDECAR}")));
                files -= 1;
                bytes = bytes.saturating_sub(*size);
                removed += 1;
            }
        }
        if removed > 0 {
            sync_dir(dir);
        }
        PruneNote { removed }
    }
}

/// Answers a Settings backups command with `Event::FileBackups`.
pub(crate) fn handle(core: &SharedCore, cmd: BackupsCommand) {
    let store = BackupStore::new(core.paths.backups.clone());
    let c = core.clone();
    tokio::spawn(async move {
        let usage = tokio::task::spawn_blocking(move || {
            if cmd == BackupsCommand::DeleteAll {
                store.delete_all();
            }
            store.usage()
        })
        .await;
        match usage {
            Ok((bytes, files)) => c.emit(Event::FileBackups { bytes, files }),
            Err(e) => c.error(crate::state::uerr(
                "Couldn't read the backups",
                "Try again; see Details for the technical cause.",
                e.to_string(),
            )),
        }
    });
}

fn invalid_input(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text)
}

fn invalid_data(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

fn safe_byte(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// 1 to 128 of `A-Z a-z 0-9 . _ -`, not `.` or `..` (an AVD id).
fn valid_device(device: &str) -> bool {
    (1..=DEVICE_MAX).contains(&device.len())
        && device.as_bytes().iter().all(safe_byte)
        && device != "."
        && device != ".."
}

/// `[0-9TZ.]{19}-[A-Za-z0-9._-]{1,96}-[0-9a-f]{8}`.
fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() < STAMP_LEN + 3 + HASH_LEN || b.len() > STAMP_LEN + 2 + SAFE_MAX + HASH_LEN {
        return false;
    }
    let (stamp, rest) = b.split_at(STAMP_LEN);
    let (middle, tail) = rest.split_at(rest.len() - (HASH_LEN + 1));
    let stamp_ok = stamp
        .iter()
        .all(|c| c.is_ascii_digit() || matches!(c, b'T' | b'Z' | b'.'));
    let middle_ok = middle.split_first().is_some_and(|(dash, safe)| {
        *dash == b'-' && (1..=SAFE_MAX).contains(&safe.len()) && safe.iter().all(safe_byte)
    });
    let tail_ok = tail.split_first().is_some_and(|(dash, hash)| {
        *dash == b'-'
            && hash
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    });
    stamp_ok && middle_ok && tail_ok
}

/// The path's last [`SAFE_MAX`] characters, each outside
/// `A-Z a-z 0-9 . _ -` made `_` (`_` for an empty path).
fn safe_form(path: &str) -> String {
    let safe: String = path
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    // ASCII only now, so any byte offset is a character boundary.
    let tail = safe
        .get(safe.len().saturating_sub(SAFE_MAX)..)
        .unwrap_or_default();
    if tail.is_empty() {
        "_".to_owned()
    } else {
        tail.to_owned()
    }
}

/// Milliseconds since the epoch, later than every earlier call's, so the
/// names of one run sort in the order they were made.
fn next_ms() -> i64 {
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or(i64::MAX);
    let mut prev = LAST.load(Ordering::Relaxed);
    loop {
        let next = now.max(prev.saturating_add(1));
        match LAST.compare_exchange(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(seen) => prev = seen,
        }
    }
}

fn from_ms(ms: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
}

/// `YYYYMMDDTHHMMSSmmmZ` (UTC).
fn stamp(ms: i64) -> String {
    let t = from_ms(ms).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// The time in a name's stamp, `None` when it isn't one of ours.
fn from_stamp(stem: &str) -> Option<OffsetDateTime> {
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        let text = stem.get(range)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    };
    if stem.get(8..9) != Some("T") || stem.get(18..19) != Some("Z") {
        return None;
    }
    let year = i32::try_from(num(0..4)?).ok()?;
    let month = time::Month::try_from(u8::try_from(num(4..6)?).ok()?).ok()?;
    let date = time::Date::from_calendar_date(year, month, u8::try_from(num(6..8)?).ok()?).ok()?;
    let clock = time::Time::from_hms_milli(
        u8::try_from(num(9..11)?).ok()?,
        u8::try_from(num(11..13)?).ok()?,
        u8::try_from(num(13..15)?).ok()?,
        u16::try_from(num(15..18)?).ok()?,
    )
    .ok()?;
    Some(date.with_time(clock).assume_utc())
}

/// Whether anything (a link included) is at `path`.
fn taken(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Refuses anything but a plain folder (a link included) at `dir`.
fn plain_dir(dir: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other("not a plain folder"));
    }
    Ok(())
}

/// The backups in `dir` as `(stem, size)`: plain files (never links) named
/// `<valid id>.bak`, from at most [`MAX_SCAN`] entries.
fn scan_backups(dir: &Path) -> Vec<(String, u64)> {
    if plain_dir(dir).is_err() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .take(MAX_SCAN)
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let stem = name.strip_suffix(BAK).filter(|s| valid_id(s))?;
            let meta = std::fs::symlink_metadata(entry.path()).ok()?;
            (meta.is_file() && !meta.file_type().is_symlink())
                .then(|| (stem.to_owned(), meta.len()))
        })
        .collect()
}

/// Removes temporary files a crash left and sidecars without a backup
/// (the caller holds the lock, so no write is under way).
fn sweep_leftovers(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(MAX_SCAN).flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let leftover = (name.starts_with('.') && name.ends_with(".tmp"))
            || name
                .strip_suffix(SIDECAR)
                .is_some_and(|stem| valid_id(stem) && !taken(&dir.join(format!("{stem}{BAK}"))));
        let plain = entry.file_type().is_ok_and(|t| !t.is_dir());
        if leftover && plain {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The sidecar of `stem` in `dir`: a plain file, at most [`SIDECAR_CAP`]
/// bytes, of our version, with a SHA-256 in lower-case hex.
fn read_sidecar(dir: &Path, stem: &str) -> Option<Sidecar> {
    let file = open_plain(&dir.join(format!("{stem}{SIDECAR}"))).ok()?;
    let mut bytes = Vec::new();
    file.take(SIDECAR_CAP + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > SIDECAR_CAP {
        return None;
    }
    let car: Sidecar = serde_json::from_slice(&bytes).ok()?;
    let hash_ok = car.sha256.len() == 64
        && car
            .sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    (car.version == SIDECAR_VERSION && hash_ok).then_some(car)
}

/// Opens a plain file for reading, never through a link (and never
/// blocking on a FIFO).
fn open_plain(path: &Path) -> io::Result<File> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid_data("not a plain file"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, not its target.
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid_data("not a plain file"));
    }
    Ok(file)
}

/// Writes `dir/name` atomically: a new owner-only temporary file, synced,
/// then renamed over the name. Anything but a plain file under the name is
/// refused; a link under the temporary name makes the create fail.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    plain_dir(dir)?;
    let path = dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if !m.is_file() || m.file_type().is_symlink() => {
            return Err(io::Error::other("not a plain file"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".{name}.{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let written = create_owner_only_file(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        // On disk before the rename, so a power loss can't leave an empty
        // file under the name.
        f.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(dir);
    Ok(())
}

/// Syncs folder `dir` so the renames in it reach the disk (Unix; elsewhere,
/// and on any error, nothing is done).
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Removes what is at `path`: a link or a file itself, a plain folder with
/// everything in it (links inside are removed, never followed).
fn remove_path(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    let result = if meta.is_dir() && !meta.file_type().is_symlink() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
    if let Err(e) = result {
        tracing::warn!("couldn't delete backups: {}", e.kind());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::tools::EDIT_CAP;
    use std::path::Path;

    const DEV: &str = "Pixel_9_Research";
    const PREFS: &str = "/data/data/com.x/shared_prefs/a b.xml";

    fn store() -> (tempfile::TempDir, BackupStore) {
        let tmp = tempfile::tempdir().unwrap();
        let store = BackupStore::new(tmp.path().join("backups"));
        (tmp, store)
    }

    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn baks(store: &BackupStore) -> usize {
        let dir = store.device_dir(DEV).unwrap();
        files_in(&dir)
            .iter()
            .filter(|n| n.ends_with(".bak"))
            .count()
    }

    #[cfg(unix)]
    #[test]
    fn backup_file_and_sidecar_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, store) = store();
        let (info, _) = store.put(DEV, PREFS, b"<map/>", &[]).unwrap();
        let dir = store.device_dir(DEV).unwrap();
        assert_eq!(dir, store.root.join("files").join(DEV));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&store.root.join("files")), 0o700);
        assert_eq!(mode(&store.root), 0o700);
        let bak = dir.join(format!("{}.bak", info.id.as_str()));
        let json = dir.join(format!("{}.json", info.id.as_str()));
        assert_eq!(mode(&bak), 0o600);
        assert_eq!(mode(&json), 0o600);
        // Nothing else is left behind (no temporary files).
        assert_eq!(files_in(&dir).len(), 2);
    }

    #[test]
    fn name_is_stamp_safe_path_and_hash() {
        let (_tmp, store) = store();
        let (info, note) = store.put(DEV, PREFS, b"x", &[]).unwrap();
        assert_eq!(note, PruneNote { removed: 0 });
        let id = info.id.as_str();
        let stem = "-_data_data_com.x_shared_prefs_a_b.xml-";
        let at = id.find(stem).unwrap();
        assert_eq!(at, 19, "a 19-character stamp first: {id}");
        assert!(
            id[..19]
                .bytes()
                .all(|b| b.is_ascii_digit() || b"TZ.".contains(&b))
        );
        let hash = &id[at + stem.len()..];
        assert_eq!(hash.len(), 8);
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        let bak = store.device_dir(DEV).unwrap().join(format!("{id}.bak"));
        let name = bak.file_name().unwrap().to_str().unwrap();
        assert!(name.ends_with(&format!("{stem}{hash}.bak")));
        assert_eq!(info.path, PREFS);
        assert_eq!(info.size, 1);
        assert_eq!(info.sha256, crate::view::sha256_hex(b"x"));
        // The same safe form from another path gets another hash.
        let (other, _) = store
            .put(DEV, "/data/data/com.x/shared_prefs/a_b.xml", b"y", &[])
            .unwrap();
        assert_ne!(&other.id.as_str()[19..], &id[19..]);
        // A very long path keeps its last 96 safe characters.
        let long = format!("/sdcard/{}/end.txt", "d".repeat(300));
        let (info, _) = store.put(DEV, &long, b"z", &[]).unwrap();
        assert!(BackupId::new(info.id.as_str()).is_some());
        assert!(info.id.as_str().contains("ddd_end.txt-"));
    }

    #[test]
    fn list_is_newest_first_for_that_path_only() {
        let (_tmp, store) = store();
        let (a, _) = store.put(DEV, PREFS, b"1", &[]).unwrap();
        store.put(DEV, "/sdcard/other.txt", b"other", &[]).unwrap();
        let (b, _) = store.put(DEV, PREFS, b"22", &[]).unwrap();
        let (c, _) = store.put(DEV, PREFS, b"333", &[]).unwrap();
        let list = store.list(DEV, PREFS);
        let ids: Vec<&BackupId> = list.iter().map(|i| &i.id).collect();
        assert_eq!(ids, vec![&c.id, &b.id, &a.id]);
        assert_eq!(list[0].size, 3);
        assert!(list[0].made >= list[2].made);
        assert_eq!(store.read(DEV, &c.id).unwrap(), b"333");
        assert!(store.list("Other_device", PREFS).is_empty());
        assert!(store.list(DEV, "/nope").is_empty());
    }

    #[test]
    fn prune_oldest_past_200() {
        let (_tmp, store) = store();
        assert_eq!(MAX_BACKUPS, 200);
        let (first, _) = store.put(DEV, PREFS, b"first", &[]).unwrap();
        let mut last = PruneNote::default();
        for i in 1..=200 {
            last = store
                .put(DEV, PREFS, format!("v{i}").as_bytes(), &[])
                .unwrap()
                .1;
        }
        assert_eq!(last, PruneNote { removed: 1 });
        assert_eq!(baks(&store), 200);
        let list = store.list(DEV, PREFS);
        assert_eq!(list.len(), 200);
        assert!(list.iter().all(|i| i.id != first.id), "the oldest went");
        // Its sidecar went with it.
        let dir = store.device_dir(DEV).unwrap();
        assert!(!dir.join(format!("{}.json", first.id.as_str())).exists());
    }

    #[test]
    fn prune_past_1_gib() {
        assert_eq!(MAX_BACKUP_BYTES, 1024 * 1024 * 1024);
        // The byte cap, scaled down: 1 GiB of real files is too much for a
        // test; the rule is the same.
        let tmp = tempfile::tempdir().unwrap();
        let store = BackupStore::with_limits(tmp.path().join("b"), MAX_BACKUPS, 1000);
        let (a, _) = store.put(DEV, PREFS, &[1; 400], &[]).unwrap();
        let (b, _) = store.put(DEV, PREFS, &[2; 400], &[]).unwrap();
        let (c, note) = store.put(DEV, PREFS, &[3; 400], &[]).unwrap();
        assert_eq!(note, PruneNote { removed: 1 });
        let ids: Vec<BackupId> = store.list(DEV, PREFS).into_iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![c.id, b.id]);
        assert!(store.read(DEV, &a.id).is_err());
        assert_eq!(store.usage(), (800, 2));
    }

    #[test]
    fn pinned_newest_never_pruned() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BackupStore::with_limits(tmp.path().join("b"), 3, MAX_BACKUP_BYTES);
        let (open_old, _) = store.put(DEV, "/sdcard/open.txt", b"o1", &[]).unwrap();
        let (open_new, _) = store.put(DEV, "/sdcard/open.txt", b"o2", &[]).unwrap();
        let pinned = vec!["/sdcard/open.txt".to_owned()];
        let mut removed = 0;
        for i in 0..4 {
            let (_, note) = store
                .put(
                    DEV,
                    "/sdcard/other.txt",
                    format!("x{i}").as_bytes(),
                    &pinned,
                )
                .unwrap();
            removed += note.removed;
        }
        let open: Vec<BackupId> = store
            .list(DEV, "/sdcard/open.txt")
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(
            open,
            vec![open_new.id],
            "only the newest of the open file is kept"
        );
        assert!(!open.contains(&open_old.id));
        assert_eq!(store.list(DEV, "/sdcard/other.txt").len(), 2);
        assert_eq!(baks(&store), 3);
        assert_eq!(removed, 3);
    }

    #[test]
    fn read_refuses_size_mismatch() {
        let (_tmp, store) = store();
        let (info, _) = store.put(DEV, PREFS, b"original", &[]).unwrap();
        let bak = store
            .device_dir(DEV)
            .unwrap()
            .join(format!("{}.bak", info.id.as_str()));
        std::fs::write(&bak, b"orig").unwrap();
        let e = store.read(DEV, &info.id).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // Over the edit cap is refused too, even when the sidecar agrees.
        let (big, _) = store.put(DEV, "/sdcard/b", b"b", &[]).unwrap();
        let dir = store.device_dir(DEV).unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join(format!("{}.bak", big.id.as_str())))
            .unwrap();
        file.set_len(EDIT_CAP as u64 + 1).unwrap();
        assert!(store.read(DEV, &big.id).is_err());
        // Changed bytes of the same size are refused by the hash.
        let (same, _) = store.put(DEV, "/sdcard/c", b"abc", &[]).unwrap();
        std::fs::write(dir.join(format!("{}.bak", same.id.as_str())), b"abd").unwrap();
        assert_eq!(
            store.read(DEV, &same.id).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn bad_backup_id_refused() {
        let (_tmp, store) = store();
        assert!(BackupId::new("../x").is_none());
        assert!(BackupId::new("").is_none());
        assert!(BackupId::new("20261218T101530123Z-a-0123abcd").is_some());
        assert!(BackupId::new("20261218T101530123Z-a/b-0123abcd").is_none());
        assert!(BackupId::new("20261218T101530123Z-a-0123ABCD").is_none());
        assert!(BackupId::new("20261218T101530123Z--0123abcd").is_none());
        assert!(
            BackupId::new(&format!("20261218T101530123Z-{}-0123abcd", "a".repeat(97))).is_none()
        );
        assert!(BackupId::new("2026121xT101530123Z-a-0123abcd").is_none());
        // A forged id is refused on use, never joined to a path.
        let forged = BackupId("../x".to_owned());
        assert_eq!(
            store.read(DEV, &forged).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // A bad device name too.
        assert!(store.put("../x", PREFS, b"x", &[]).is_err());
        assert!(store.device_dir("..").is_none());
        assert!(store.device_dir("a/b").is_none());
    }

    #[test]
    fn delete_device_removes_folder() {
        let (_tmp, store) = store();
        store.put(DEV, PREFS, b"x", &[]).unwrap();
        store.put("Other", PREFS, b"y", &[]).unwrap();
        let dir = store.device_dir(DEV).unwrap();
        assert!(dir.is_dir());
        store.delete_device(DEV);
        assert!(!dir.exists());
        assert!(store.list(DEV, PREFS).is_empty());
        assert_eq!(store.list("Other", PREFS).len(), 1);
        // Nothing there is fine, and a bad name deletes nothing.
        store.delete_device(DEV);
        store.delete_device("..");
        assert_eq!(store.list("Other", PREFS).len(), 1);
    }

    #[test]
    fn usage_and_delete_all() {
        let (_tmp, store) = store();
        assert_eq!(store.usage(), (0, 0));
        store.put(DEV, PREFS, b"12345", &[]).unwrap();
        store.put(DEV, "/sdcard/a", b"12", &[]).unwrap();
        store.put("Other", PREFS, b"123", &[]).unwrap();
        assert_eq!(store.usage(), (10, 3));
        store.delete_all();
        assert_eq!(store.usage(), (0, 0));
        assert!(store.list(DEV, PREFS).is_empty());
        // Usable again afterwards.
        store.put(DEV, PREFS, b"1", &[]).unwrap();
        assert_eq!(store.usage(), (1, 1));
    }

    #[cfg(unix)]
    #[test]
    fn link_in_backup_folder_is_not_followed() {
        let (tmp, store) = store();
        let (info, _) = store.put(DEV, PREFS, b"real", &[]).unwrap();
        let dir = store.device_dir(DEV).unwrap();
        // A link named like a backup, with a sidecar for it.
        let outside = tmp.path().join("outside");
        std::fs::write(&outside, b"secret").unwrap();
        let stem = format!("{}0", &info.id.as_str()[..18]);
        let stem = format!("{stem}{}", &info.id.as_str()[19..]);
        let forged = BackupId::new(&stem).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(format!("{stem}.bak"))).unwrap();
        std::fs::copy(
            dir.join(format!("{}.json", info.id.as_str())),
            dir.join(format!("{stem}.json")),
        )
        .unwrap();
        let list = store.list(DEV, PREFS);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, info.id);
        assert!(store.read(DEV, &forged).is_err());
        // Usage doesn't count it either.
        assert_eq!(store.usage(), (4, 1));
        // A link in place of the device folder is refused, not followed.
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, store.root.join("files").join("Linked")).unwrap();
        assert!(store.put("Linked", PREFS, b"x", &[]).is_err());
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
        store.delete_device("Linked");
        assert!(elsewhere.is_dir(), "the link's target is never deleted");
    }

    #[test]
    fn backups_are_outside_workspaces() {
        let paths = aemu_platform::AppPaths::from_root(PathBuf::from("data-root"));
        assert_eq!(paths.backups, PathBuf::from("data-root").join("backups"));
        assert!(!paths.backups.starts_with(&paths.workspaces));
        assert!(!paths.workspaces.starts_with(&paths.backups));
    }

    #[test]
    fn debug_shows_lengths_only() {
        let (_tmp, store) = store();
        let (info, _) = store.put(DEV, PREFS, b"x", &[]).unwrap();
        let text = format!("{info:?} {:?}", info.id);
        assert!(!text.contains("shared_prefs"), "{text}");
    }
}
