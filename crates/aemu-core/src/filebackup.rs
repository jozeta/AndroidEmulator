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
//! A database backup (the SQLite editor's decision 12) is one record of up
//! to three parts under one id: `<id>.bak` (the main file), `<id>.wal` and
//! `<id>.journal` (when the device had them), with a version-2 sidecar that
//! names each part's size and SHA-256. Its parts are streamed from the
//! device into owner-only temporary files of a [`DbBackupDraft`], hashed
//! here in 1 MiB reads and renamed into place by [`DbBackupDraft::commit`];
//! nothing large is held in memory. A record counts with all its parts
//! toward the caps and is pruned whole. [`BackupStore::read`] refuses a
//! database record and [`BackupStore::read_database`] a text one.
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
const WAL: &str = ".wal";
const JOURNAL: &str = ".journal";
const SIDECAR: &str = ".json";
/// The start of a database draft's temporary file names.
const DRAFT_PREFIX: &str = ".dbpart-";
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
/// The sidecar format of a text backup.
const SIDECAR_VERSION: u32 = 1;
/// The sidecar format of a database backup (with its parts).
const DB_SIDECAR_VERSION: u32 = 2;
/// The read size when a part is hashed.
const HASH_CHUNK: usize = 1024 * 1024;

/// Why a database backup isn't kept: it alone is over the byte cap.
pub const BACKUP_TOO_BIG: &str =
    "This database's backup would be over 1 GiB, so it can't be kept and nothing was written.";
/// Why [`BackupStore::read`] refuses a database record.
pub const IS_DATABASE_BACKUP: &str = "This is a database backup";
/// Why [`BackupStore::read_database`] refuses a text record.
pub const NOT_DATABASE_BACKUP: &str = "This isn't a database backup";

/// One writer at a time (puts, prunes and deletes), across every store.
static LOCK: Mutex<()> = Mutex::new(());

/// The temporary files of the database drafts alive now, which a sweep
/// leaves alone (a draft is filled from the device without [`LOCK`]).
static DRAFTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// The records being written back to a device now (by name, once per
/// [`BackupHold`]), which a prune never removes: a restore reads its parts
/// from disk after it took a backup of its own, and that backup's prune
/// must not take them away.
static HELD: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Keeps one record from being pruned while it lives (see
/// [`BackupStore::hold`]).
pub(crate) struct BackupHold(String);

impl fmt::Debug for BackupHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BackupHold(len {})", self.0.len())
    }
}

impl Drop for BackupHold {
    fn drop(&mut self) {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = held.iter().position(|s| *s == self.0) {
            held.swap_remove(i);
        }
    }
}

/// One file of a database: the main file or the `-wal` or `-journal` beside
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbPart {
    Main,
    Wal,
    Journal,
}

impl DbPart {
    /// Every part, in the order a record lists them.
    pub const ALL: [DbPart; 3] = [DbPart::Main, DbPart::Wal, DbPart::Journal];

    /// What the device file's name has after the database's: `""`, `-wal`
    /// or `-journal`.
    pub fn suffix(self) -> &'static str {
        match self {
            DbPart::Main => "",
            DbPart::Wal => "-wal",
            DbPart::Journal => "-journal",
        }
    }

    /// The backup file's extension: `.bak`, `.wal` or `.journal`.
    pub fn backup_ext(self) -> &'static str {
        match self {
            DbPart::Main => BAK,
            DbPart::Wal => WAL,
            DbPart::Journal => JOURNAL,
        }
    }

    fn word(self) -> &'static str {
        match self {
            DbPart::Main => "main",
            DbPart::Wal => "wal",
            DbPart::Journal => "journal",
        }
    }
}

/// One file of a database backup, as its sidecar names it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPart {
    pub part: DbPart,
    pub size: u64,
    /// SHA-256 of its bytes, lower-case hex.
    pub sha256: String,
}

impl fmt::Debug for BackupPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupPart")
            .field("part", &self.part)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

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
    /// A database backup's parts, main first (`size` is their sum and
    /// `sha256` the main file's); empty for a text backup.
    pub parts: Vec<BackupPart>,
}

impl BackupInfo {
    /// Whether this is a database backup (with parts).
    pub fn is_database(&self) -> bool {
        !self.parts.is_empty()
    }
}

impl fmt::Debug for BackupInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupInfo")
            .field("id_len", &self.id.0.len())
            .field("path_len", &self.path.len())
            .field("size", &self.size)
            .field("made", &self.made)
            .field("parts", &self.parts)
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

/// What a sidecar holds: version 1 (a text backup) has no `parts`;
/// version 2 (a database backup) lists them, main first.
#[derive(Serialize, Deserialize)]
struct Sidecar {
    version: u32,
    path: String,
    size: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parts: Option<Vec<BackupPart>>,
}

impl Sidecar {
    fn info(self, stem: String) -> Option<BackupInfo> {
        Some(BackupInfo {
            made: from_stamp(&stem)?,
            id: BackupId(stem),
            path: self.path,
            size: self.size,
            sha256: self.sha256,
            parts: self.parts.unwrap_or_default(),
        })
    }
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
            parts: None,
        })
        .map_err(io::Error::other)?;
        let mut last = None;
        for _ in 0..8 {
            let ms = next_ms();
            let stem = format!("{}{tail}", stamp(ms));
            let bak = format!("{stem}{BAK}");
            let json = format!("{stem}{SIDECAR}");
            if [BAK, WAL, JOURNAL, SIDECAR]
                .iter()
                .any(|ext| taken(&dir.join(format!("{stem}{ext}"))))
            {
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
                parts: Vec::new(),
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
                car.info(stem)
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
        if car.version != SIDECAR_VERSION {
            return Err(invalid_input(IS_DATABASE_BACKUP));
        }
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

    /// The most bytes of backups kept per device (a database record larger
    /// than this alone isn't kept).
    pub(crate) fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Starts a database backup of `path` on `device`: the device folder is
    /// made (owner-only), and the draft names one temporary file per part,
    /// to be filled (created new, owner-only) and then committed. Dropping
    /// the draft removes them.
    pub fn begin_database(&self, device: &str, path: &str) -> io::Result<DbBackupDraft> {
        let dir = self
            .device_dir(device)
            .ok_or_else(|| invalid_input("Not a device name"))?;
        {
            let _turn = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
            ensure_owner_only_dir(&self.root)?;
            ensure_owner_only_dir(&self.root.join(FILES))?;
            ensure_owner_only_dir(&dir)?;
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let files = DbPart::ALL.map(|part| {
            dir.join(format!(
                "{DRAFT_PREFIX}{}-{n}-{}.tmp",
                std::process::id(),
                part.word()
            ))
        });
        DRAFTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(files.iter().cloned());
        Ok(DbBackupDraft {
            store: self.clone(),
            dir,
            path: path.to_owned(),
            files,
        })
    }

    /// Keeps record `id` (of any device) from being pruned until the hold
    /// is dropped; a record already gone stays gone.
    pub(crate) fn hold(&self, id: &BackupId) -> BackupHold {
        HELD.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(id.0.clone());
        BackupHold(id.0.clone())
    }

    /// Database backup `id`'s parts, main first, each with its file and
    /// SHA-256: every part is checked to be an owner-only plain file (never a link) of
    /// the size and SHA-256 its sidecar names, hashed in 1 MiB reads. A text
    /// backup is refused.
    pub fn read_database(
        &self,
        device: &str,
        id: &BackupId,
    ) -> io::Result<Vec<(DbPart, PathBuf, String)>> {
        if !valid_id(&id.0) {
            return Err(invalid_input("Not a backup name"));
        }
        let dir = self
            .device_dir(device)
            .ok_or_else(|| invalid_input("Not a device name"))?;
        plain_dir(&self.root.join(FILES))?;
        plain_dir(&dir)?;
        let car = read_sidecar(&dir, &id.0).ok_or_else(|| invalid_data("No readable record"))?;
        let parts = match car.parts {
            Some(parts) if car.version == DB_SIDECAR_VERSION => parts,
            _ => return Err(invalid_input(NOT_DATABASE_BACKUP)),
        };
        let mut out = Vec::with_capacity(parts.len());
        for p in parts {
            let file = dir.join(format!("{}{}", id.0, p.part.backup_ext()));
            let (size, sha256) = hash_owner_only(&file)?;
            if size != p.size {
                return Err(invalid_data("The backup's size doesn't match its record"));
            }
            if sha256 != p.sha256 {
                return Err(invalid_data("The backup's bytes don't match its record"));
            }
            out.push((p.part, file, sha256));
        }
        Ok(out)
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
        let held = HELD.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let mut files = backups.len();
        let mut bytes: u64 = backups.iter().map(|(_, size)| *size).sum();
        let mut removed = 0u32;
        for (stem, size) in &backups {
            if files <= self.max_files && bytes <= self.max_bytes {
                break;
            }
            if protected.contains(&stem.as_str()) || held.contains(stem) {
                continue;
            }
            if std::fs::remove_file(dir.join(format!("{stem}{BAK}"))).is_ok() {
                // A database record goes whole.
                for ext in [WAL, JOURNAL, SIDECAR] {
                    let _ = std::fs::remove_file(dir.join(format!("{stem}{ext}")));
                }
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

/// A database backup being made (see [`BackupStore::begin_database`]): one
/// temporary file per part in the device folder, removed when the draft is
/// dropped uncommitted.
pub struct DbBackupDraft {
    store: BackupStore,
    dir: PathBuf,
    path: String,
    /// The temporary files, in [`DbPart::ALL`]'s order.
    files: [PathBuf; 3],
}

impl fmt::Debug for DbBackupDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbBackupDraft")
            .field("path_len", &self.path.len())
            .finish_non_exhaustive()
    }
}

impl DbBackupDraft {
    /// The temporary file `part` is written to (it doesn't exist yet: the
    /// writer creates it new and owner-only, never through a link).
    pub fn part_file(&self, part: DbPart) -> &Path {
        match part {
            DbPart::Main => &self.files[0],
            DbPart::Wal => &self.files[1],
            DbPart::Journal => &self.files[2],
        }
    }

    /// Keeps the `present` parts (the main file among them) as one record:
    /// each is checked to be an owner-only plain file (as `fetch` makes it) and hashed in
    /// 1 MiB reads; a record over the byte cap is refused with
    /// [`BACKUP_TOO_BIG`] (kind `FileTooLarge`) and nothing is kept. Then
    /// the parts are renamed into place (the main file last), the version-2
    /// sidecar written, and the oldest backups past the caps removed, never
    /// the new one nor the newest of each path in `pinned`.
    pub fn commit(
        self,
        present: &[DbPart],
        pinned: &[String],
    ) -> io::Result<(BackupInfo, PruneNote)> {
        if !present.contains(&DbPart::Main) {
            return Err(invalid_input("A database backup needs its main file"));
        }
        let mut parts = Vec::new();
        let mut total: u64 = 0;
        for part in DbPart::ALL.into_iter().filter(|p| present.contains(p)) {
            let (size, sha256) = hash_owner_only(self.part_file(part))?;
            total = total.saturating_add(size);
            if total > self.store.max_bytes {
                return Err(io::Error::new(io::ErrorKind::FileTooLarge, BACKUP_TOO_BIG));
            }
            parts.push(BackupPart { part, size, sha256 });
        }
        let main_sha = parts.first().map(|p| p.sha256.clone()).unwrap_or_default();
        let sidecar = serde_json::to_vec(&Sidecar {
            version: DB_SIDECAR_VERSION,
            path: self.path.clone(),
            size: total,
            sha256: main_sha.clone(),
            parts: Some(parts.clone()),
        })
        .map_err(io::Error::other)?;
        let path_hash = sha256_hex(self.path.as_bytes());
        let tail = format!(
            "-{}-{}",
            safe_form(&self.path),
            path_hash.get(..HASH_LEN).unwrap_or_default()
        );
        let _turn = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        plain_dir(&self.dir)?;
        let mut last = None;
        for _ in 0..8 {
            let ms = next_ms();
            let stem = format!("{}{tail}", stamp(ms));
            let names =
                [BAK, WAL, JOURNAL, SIDECAR].map(|ext| self.dir.join(format!("{stem}{ext}")));
            if names.iter().any(|n| taken(n)) {
                last = Some(io::Error::from(io::ErrorKind::AlreadyExists));
                continue;
            }
            let made = from_ms(ms).ok_or_else(|| io::Error::other("bad time"))?;
            // The -wal and -journal first, the main file last: a crash in
            // between leaves parts without a `.bak`, which the next sweep
            // removes.
            let mut renamed: Vec<PathBuf> = Vec::new();
            let order = parts.iter().rev().map(|p| p.part);
            let mut result = Ok(());
            for part in order {
                let to = self.dir.join(format!("{stem}{}", part.backup_ext()));
                match std::fs::rename(self.part_file(part), &to) {
                    Ok(()) => renamed.push(to),
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
            }
            let result = result.and_then(|()| {
                sync_dir(&self.dir);
                write_atomic(&self.dir, &format!("{stem}{SIDECAR}"), &sidecar)
            });
            if let Err(e) = result {
                for file in &renamed {
                    let _ = std::fs::remove_file(file);
                }
                return Err(e);
            }
            let note = self.store.prune(&self.dir, pinned, &stem);
            let info = BackupInfo {
                id: BackupId(stem),
                path: self.path.clone(),
                size: total,
                sha256: main_sha,
                made,
                parts,
            };
            return Ok((info, note));
        }
        Err(last.unwrap_or_else(|| io::Error::other("no free backup name")))
    }
}

impl Drop for DbBackupDraft {
    fn drop(&mut self) {
        for file in &self.files {
            // Gone after a commit's rename; else a temporary file to remove.
            if let Err(e) = std::fs::remove_file(file)
                && e.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!("couldn't remove a backup's temporary file: {}", e.kind());
            }
        }
        DRAFTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|f| !self.files.contains(f));
    }
}

/// The size and SHA-256 (lower-case hex) of what `reader` gives, read in
/// 1 MiB pieces.
pub(crate) fn sha256_stream(mut reader: impl Read) -> io::Result<(u64, String)> {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut size: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        ctx.update(buf.get(..n).unwrap_or_default());
        size = size.saturating_add(n as u64);
    }
    let digest = ctx.finish();
    Ok((
        size,
        digest.as_ref().iter().map(|b| format!("{b:02x}")).collect(),
    ))
}

/// The size and SHA-256 of the plain file (never a link) at `path`, which
/// must be owner-only (0600 and ours on Unix, the protected one-entry DACL
/// on Windows, checked on the open file; else `PermissionDenied`) and as
/// long as the bytes read.
fn hash_owner_only(path: &Path) -> io::Result<(u64, String)> {
    let file = open_plain(path)?;
    if !aemu_platform::is_owner_only(&file)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The backup file isn't owner-only",
        ));
    }
    let len = file.metadata()?.len();
    let (size, sha256) = sha256_stream(&file)?;
    if size != len {
        return Err(invalid_data("The file changed while it was read"));
    }
    Ok((size, sha256))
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
/// `<valid id>.bak`, from at most [`MAX_SCAN`] entries, each with the sizes
/// of its plain `<stem>.wal` and `<stem>.journal` added (a database
/// record's parts count together).
fn scan_backups(dir: &Path) -> Vec<(String, u64)> {
    let mut records = scan_mains(dir);
    for (stem, size) in &mut records {
        for ext in [WAL, JOURNAL] {
            if let Ok(meta) = std::fs::symlink_metadata(dir.join(format!("{stem}{ext}")))
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                *size = size.saturating_add(meta.len());
            }
        }
    }
    records
}

/// The `.bak` files of [`scan_backups`], each with its own size only.
fn scan_mains(dir: &Path) -> Vec<(String, u64)> {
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

/// Removes temporary files a crash left (never a live database draft's),
/// and sidecars, `.wal` and `.journal` files without a backup (the caller
/// holds the lock, so no other write is under way).
fn sweep_leftovers(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let drafts = DRAFTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for entry in entries.take(MAX_SCAN).flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let orphan = |ext: &str| {
            name.strip_suffix(ext)
                .is_some_and(|stem| valid_id(stem) && !taken(&dir.join(format!("{stem}{BAK}"))))
        };
        // A draft is known by its file name (pid and counter make it
        // unique), however its store's root is spelled.
        let live_draft = drafts
            .iter()
            .any(|d| d.file_name() == Some(entry.file_name().as_os_str()));
        let leftover = (name.starts_with('.') && name.ends_with(".tmp") && !live_draft)
            || orphan(SIDECAR)
            || orphan(WAL)
            || orphan(JOURNAL);
        let plain = entry.file_type().is_ok_and(|t| !t.is_dir());
        if leftover && plain {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The sidecar of `stem` in `dir`: a plain file, at most [`SIDECAR_CAP`]
/// bytes, with a SHA-256 in lower-case hex; version 1 without parts, or
/// version 2 whose parts (main first, each part once) have SHA-256s, sizes
/// that add up to `size`, and the main file's SHA-256 as `sha256`.
fn read_sidecar(dir: &Path, stem: &str) -> Option<Sidecar> {
    let file = open_plain(&dir.join(format!("{stem}{SIDECAR}"))).ok()?;
    let mut bytes = Vec::new();
    file.take(SIDECAR_CAP + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > SIDECAR_CAP {
        return None;
    }
    let car: Sidecar = serde_json::from_slice(&bytes).ok()?;
    let valid = is_sha256(&car.sha256)
        && match (car.version, &car.parts) {
            (SIDECAR_VERSION, None) => true,
            (DB_SIDECAR_VERSION, Some(parts)) => valid_parts(parts, car.size, &car.sha256),
            _ => false,
        };
    valid.then_some(car)
}

/// Lower-case hex SHA-256.
fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A database record's parts: the main file first with `sha256`, each part
/// at most once, every SHA-256 well formed, sizes adding up to `size`.
fn valid_parts(parts: &[BackupPart], size: u64, sha256: &str) -> bool {
    let main_first = parts
        .first()
        .is_some_and(|p| p.part == DbPart::Main && p.sha256 == sha256);
    let once = DbPart::ALL
        .iter()
        .all(|k| parts.iter().filter(|p| p.part == *k).count() <= 1);
    let sum = parts
        .iter()
        .try_fold(0u64, |acc, p| acc.checked_add(p.size));
    main_first && once && parts.iter().all(|p| is_sha256(&p.sha256)) && sum == Some(size)
}

/// Opens a plain file for reading, never through a link (and never
/// blocking on a FIFO).
pub(crate) fn open_plain(path: &Path) -> io::Result<File> {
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
pub(crate) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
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
        let draft = store.begin_database(DEV, DB).unwrap();
        let text = format!("{draft:?}");
        assert!(!text.contains("databases"), "{text}");
        assert!(!text.contains(".tmp"), "{text}");
    }

    const DB: &str = "/data/data/com.x/databases/a.db";

    /// A draft with `parts` written as given, committed.
    fn db_backup(
        store: &BackupStore,
        parts: &[(DbPart, &[u8])],
    ) -> io::Result<(BackupInfo, PruneNote)> {
        let draft = store.begin_database(DEV, DB)?;
        for (part, bytes) in parts {
            // As `fetch` makes them: new and owner-only.
            create_owner_only_file(draft.part_file(*part))
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
        let present: Vec<DbPart> = parts.iter().map(|(p, _)| *p).collect();
        draft.commit(&present, &[])
    }

    fn part_names(info: &BackupInfo) -> [String; 3] {
        let id = info.id.as_str();
        [
            format!("{id}.bak"),
            format!("{id}.wal"),
            format!("{id}.journal"),
        ]
    }

    #[test]
    fn db_part_names() {
        assert_eq!(DbPart::Main.suffix(), "");
        assert_eq!(DbPart::Wal.suffix(), "-wal");
        assert_eq!(DbPart::Journal.suffix(), "-journal");
        assert_eq!(DbPart::Main.backup_ext(), ".bak");
        assert_eq!(DbPart::Wal.backup_ext(), ".wal");
        assert_eq!(DbPart::Journal.backup_ext(), ".journal");
    }

    #[test]
    fn database_backup_keeps_main_wal_and_journal() {
        let (_tmp, store) = store();
        let (info, note) = db_backup(
            &store,
            &[
                (DbPart::Main, b"main-bytes"),
                (DbPart::Wal, b"wal"),
                (DbPart::Journal, b"journal!"),
            ],
        )
        .unwrap();
        assert_eq!(note, PruneNote { removed: 0 });
        assert!(info.is_database());
        assert_eq!(info.size, 10 + 3 + 8);
        assert_eq!(info.sha256, sha256_hex(b"main-bytes"));
        assert_eq!(
            info.parts,
            vec![
                BackupPart {
                    part: DbPart::Main,
                    size: 10,
                    sha256: sha256_hex(b"main-bytes")
                },
                BackupPart {
                    part: DbPart::Wal,
                    size: 3,
                    sha256: sha256_hex(b"wal")
                },
                BackupPart {
                    part: DbPart::Journal,
                    size: 8,
                    sha256: sha256_hex(b"journal!")
                },
            ]
        );
        let dir = store.device_dir(DEV).unwrap();
        let [bak, wal, journal] = part_names(&info);
        assert_eq!(std::fs::read(dir.join(&bak)).unwrap(), b"main-bytes");
        assert_eq!(std::fs::read(dir.join(&wal)).unwrap(), b"wal");
        assert_eq!(std::fs::read(dir.join(&journal)).unwrap(), b"journal!");
        // The sidecar is version 2 with three parts.
        let json = dir.join(format!("{}.json", info.id.as_str()));
        let car: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        assert_eq!(car["version"], 2);
        assert_eq!(car["path"], DB);
        assert_eq!(car["size"], 21);
        assert_eq!(car["parts"].as_array().unwrap().len(), 3);
        assert_eq!(car["parts"][1]["part"], "wal");
        // One record in the list, its size the sum; usage counts one.
        let list = store.list(DEV, DB);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].size, 21);
        assert_eq!(list[0].parts, info.parts);
        assert_eq!(store.usage(), (21, 1));
        // Nothing else is left (no temporary files).
        assert_eq!(files_in(&dir).len(), 4, "{:?}", files_in(&dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in [bak, wal, journal, format!("{}.json", info.id.as_str())] {
                let mode = std::fs::metadata(dir.join(&name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{name}");
            }
        }
        // Without a -wal or -journal only the main file is kept.
        let (main_only, _) = db_backup(&store, &[(DbPart::Main, b"m")]).unwrap();
        assert_eq!(main_only.parts.len(), 1);
        let [_, wal, journal] = part_names(&main_only);
        assert!(!dir.join(wal).exists());
        assert!(!dir.join(journal).exists());
    }

    #[test]
    fn database_backup_parts_are_owner_only() {
        let (_tmp, store) = store();
        let (info, _) = db_backup(
            &store,
            &[
                (DbPart::Main, b"main"),
                (DbPart::Wal, b"wal"),
                (DbPart::Journal, b"journal"),
            ],
        )
        .unwrap();
        let dir = store.device_dir(DEV).unwrap();
        let mut names = part_names(&info).to_vec();
        names.push(format!("{}.json", info.id.as_str()));
        for name in &names {
            let file = open_plain(&dir.join(name)).unwrap();
            // Unix: 0600 and ours; Windows: the protected one-entry DACL.
            assert!(aemu_platform::is_owner_only(&file).unwrap(), "{name}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = file.metadata().unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name}");
            }
        }
        // Reading the record back checks it too.
        store.read_database(DEV, &info.id).unwrap();

        // A part that isn't owner-only (made the ordinary way, with the
        // default access) is refused, and nothing is kept.
        let draft = store.begin_database(DEV, DB).unwrap();
        create_owner_only_file(draft.part_file(DbPart::Main))
            .unwrap()
            .write_all(b"m")
            .unwrap();
        let wal = std::fs::File::create(draft.part_file(DbPart::Wal)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            wal.set_permissions(std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
        drop(wal);
        let e = draft.commit(&[DbPart::Main, DbPart::Wal], &[]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(store.list(DEV, DB), vec![info.clone()]);
        let left = files_in(&dir);
        assert!(left.iter().all(|n| !n.ends_with(".tmp")), "{left:?}");

        // A kept part whose access was widened later is refused on read.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let [_, wal, _] = part_names(&info);
            std::fs::set_permissions(dir.join(wal), std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert_eq!(
                store.read_database(DEV, &info.id).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn database_backup_size_counts_toward_1_gib_and_prunes_oldest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BackupStore::with_limits(tmp.path().join("b"), 200, 100);
        let (old_db, _) =
            db_backup(&store, &[(DbPart::Main, &[0; 5]), (DbPart::Wal, &[0; 5])]).unwrap();
        let (a, _) = store.put(DEV, PREFS, &[1; 40], &[]).unwrap();
        // 10 + 40 + 40 = 90: within the cap.
        let (b, note) = store.put(DEV, PREFS, &[2; 40], &[]).unwrap();
        assert_eq!(note, PruneNote { removed: 0 });
        // 90 + 50 = 140: the oldest records go until it fits (the old
        // database record with both of its parts, then the oldest text one).
        let (new_db, note) = db_backup(
            &store,
            &[
                (DbPart::Main, &[3; 30]),
                (DbPart::Wal, &[4; 10]),
                (DbPart::Journal, &[5; 10]),
            ],
        )
        .unwrap();
        assert_eq!(note, PruneNote { removed: 2 });
        let dir = store.device_dir(DEV).unwrap();
        for name in part_names(&old_db) {
            assert!(
                !dir.join(name).exists(),
                "every part of a pruned record goes"
            );
        }
        assert!(!dir.join(format!("{}.json", old_db.id.as_str())).exists());
        assert!(!dir.join(format!("{}.bak", a.id.as_str())).exists());
        assert!(dir.join(format!("{}.bak", b.id.as_str())).exists());
        assert_eq!(store.list(DEV, DB), vec![new_db.clone()]);
        assert_eq!(store.usage(), (90, 2));
        // A text backup that pushes it over prunes the oldest (text) one;
        // the database record counts as 50 bytes, not as its main file's 30.
        let (c, note) = store.put(DEV, PREFS, &[6; 40], &[]).unwrap();
        assert_eq!(note, PruneNote { removed: 1 });
        assert_eq!(store.list(DEV, DB), vec![new_db.clone()]);
        let texts: Vec<BackupId> = store.list(DEV, PREFS).into_iter().map(|i| i.id).collect();
        assert_eq!(texts, vec![c.id]);
        assert_eq!(store.usage(), (90, 2));
        // Then a second database record pushes the first one out whole.
        let (_, note) = db_backup(&store, &[(DbPart::Main, &[7; 50])]).unwrap();
        assert_eq!(note, PruneNote { removed: 1 });
        for name in part_names(&new_db) {
            assert!(
                !dir.join(name).exists(),
                "every part of a pruned record goes"
            );
        }
    }

    #[test]
    fn a_record_over_the_byte_cap_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BackupStore::with_limits(tmp.path().join("b"), 200, 100);
        let (keep, _) = store.put(DEV, PREFS, &[1; 40], &[]).unwrap();
        let e =
            db_backup(&store, &[(DbPart::Main, &[0; 60]), (DbPart::Wal, &[0; 41])]).unwrap_err();
        assert_eq!(e.to_string(), BACKUP_TOO_BIG);
        assert!(
            BACKUP_TOO_BIG.contains("over 1 GiB") && BACKUP_TOO_BIG.contains("nothing was written")
        );
        let dir = store.device_dir(DEV).unwrap();
        let names = files_in(&dir);
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        // Nothing older was pruned for it.
        assert_eq!(store.list(DEV, PREFS), vec![keep.clone()]);
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn read_database_checks_every_part() {
        let (tmp, store) = store();
        let (info, _) = db_backup(
            &store,
            &[
                (DbPart::Main, b"main"),
                (DbPart::Wal, b"wal-bytes"),
                (DbPart::Journal, b"journal"),
            ],
        )
        .unwrap();
        let dir = store.device_dir(DEV).unwrap();
        let read = store.read_database(DEV, &info.id).unwrap();
        let [bak, wal, journal] = part_names(&info);
        assert_eq!(
            read,
            vec![
                (DbPart::Main, dir.join(&bak), sha256_hex(b"main")),
                (DbPart::Wal, dir.join(&wal), sha256_hex(b"wal-bytes")),
                (DbPart::Journal, dir.join(&journal), sha256_hex(b"journal")),
            ]
        );
        // A flipped byte in the -wal (same size) is refused.
        std::fs::write(dir.join(&wal), b"wal-bytez").unwrap();
        assert_eq!(
            store.read_database(DEV, &info.id).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::write(dir.join(&wal), b"wal-bytes").unwrap();
        store.read_database(DEV, &info.id).unwrap();
        // A -journal replaced by a link (to the same bytes) is refused.
        let outside = tmp.path().join("outside");
        std::fs::write(&outside, b"journal").unwrap();
        std::fs::remove_file(dir.join(&journal)).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(&journal)).unwrap();
        assert!(store.read_database(DEV, &info.id).is_err());
        // A missing part is refused too.
        std::fs::remove_file(dir.join(&journal)).unwrap();
        assert!(store.read_database(DEV, &info.id).is_err());
    }

    #[test]
    fn text_and_database_reads_refuse_each_other() {
        let (_tmp, store) = store();
        let (text, _) = store.put(DEV, PREFS, b"<map/>", &[]).unwrap();
        let (db, _) = db_backup(&store, &[(DbPart::Main, b"sqlite")]).unwrap();
        assert!(!text.is_database());
        assert!(text.parts.is_empty());
        let e = store.read(DEV, &db.id).unwrap_err();
        assert!(e.to_string().contains("This is a database backup"), "{e}");
        assert!(store.read_database(DEV, &text.id).is_err());
        // Each still reads its own kind.
        assert_eq!(store.read(DEV, &text.id).unwrap(), b"<map/>");
        assert_eq!(store.read_database(DEV, &db.id).unwrap().len(), 1);
        // A version-1 sidecar that names parts isn't taken as either.
        let dir = store.device_dir(DEV).unwrap();
        let json = dir.join(format!("{}.json", text.id.as_str()));
        let mut car: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        car["parts"] = serde_json::json!([{"part": "main", "size": 6, "sha256": text.sha256}]);
        std::fs::write(&json, serde_json::to_vec(&car).unwrap()).unwrap();
        assert!(store.read(DEV, &text.id).is_err());
        assert!(store.read_database(DEV, &text.id).is_err());
    }

    #[test]
    fn leftover_parts_without_a_record_are_swept() {
        let (_tmp, store) = store();
        let (db, _) = db_backup(
            &store,
            &[
                (DbPart::Main, b"m"),
                (DbPart::Wal, b"w"),
                (DbPart::Journal, b"j"),
            ],
        )
        .unwrap();
        let dir = store.device_dir(DEV).unwrap();
        // A crash left a -wal and a -journal whose main file never arrived.
        let orphan = "20200101T000000000Z-_data_data_com.x_databases_a.db-0123abcd";
        std::fs::write(dir.join(format!("{orphan}.wal")), b"w").unwrap();
        std::fs::write(dir.join(format!("{orphan}.journal")), b"j").unwrap();
        // And a crashed draft's temporary file.
        std::fs::write(dir.join(".dbpart-1-2-wal.tmp"), b"w").unwrap();
        // The next put sweeps them; the live record keeps every part.
        store.put(DEV, PREFS, b"x", &[]).unwrap();
        let names = files_in(&dir);
        assert!(!names.iter().any(|n| n.starts_with(orphan)), "{names:?}");
        assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
        for name in part_names(&db) {
            assert!(names.contains(&name), "{name} in {names:?}");
        }
    }

    #[test]
    fn dropping_a_draft_removes_its_temp_files() {
        let (_tmp, store) = store();
        let dir = store.device_dir(DEV).unwrap();
        let draft = store.begin_database(DEV, DB).unwrap();
        let mut temps = Vec::new();
        for part in [DbPart::Main, DbPart::Wal, DbPart::Journal] {
            let file = draft.part_file(part).to_path_buf();
            assert_eq!(file.parent(), Some(dir.as_path()));
            let name = file.file_name().unwrap().to_str().unwrap().to_owned();
            assert!(name.starts_with('.') && name.ends_with(".tmp"), "{name}");
            std::fs::write(&file, b"x").unwrap();
            temps.push(file);
        }
        // A put meanwhile (with its sweep) leaves a live draft's files alone.
        store.put(DEV, PREFS, b"x", &[]).unwrap();
        assert!(temps.iter().all(|t| t.exists()));
        drop(draft);
        assert!(temps.iter().all(|t| !t.exists()));
        // A commit without the main file fails and leaves nothing behind.
        let draft = store.begin_database(DEV, DB).unwrap();
        std::fs::write(draft.part_file(DbPart::Wal), b"w").unwrap();
        assert!(draft.commit(&[DbPart::Wal], &[]).is_err());
        let names = files_in(&dir);
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        assert!(store.list(DEV, DB).is_empty());
    }
}
