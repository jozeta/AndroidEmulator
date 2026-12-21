//! The private copy a device database is opened from. The file (and its
//! `-wal`, never the device's `-shm`) is read through the access that fits
//! the path by one device script each, which checks that it is a regular
//! file and `cat`s it in the same run, into a fresh folder
//! `<data>/tmp/db-<random>/` that only the owner can read; a read that gets
//! no data for [`DB_IDLE`] is given up. The copy is what SQLite opens, read-only; the device's
//! file is never touched. Copies are dropped when the database closes, on
//! `CloseAll`, when the device stops (an edit copy is kept through a stop,
//! see [`KeptCopies`]), and by a sweep at the next start.

use super::access::DataAccess;
use super::dbowner::{
    DbEditCopy, DbHashes, DbOwner, NO_OWNER, app_uid, check_owner, db_edit_block, db_owner,
    file_sha256, resolve_owned, running_or_error, stop_owner,
};
use super::files::{bad_path, fresh_marker, make_private, new_private_dir, strip_marker};
use super::{Target, ToolUpdate, target};
use crate::media::safe_file_name;
use crate::state::{SharedCore, not_running, uerr};
use aemu_adb::{AdbError, TransferLimits, validate_remote_path};
use aemu_platform::{create_owner_only_file, ensure_owner_only_dir};
use aemu_sdk::UserError;
use aemu_sqlite::EditPaths;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The most a database copy may take, its `-wal` included.
pub const DB_COPY_CAP: u64 = 256 * 1024 * 1024;
/// A copy folder older than this was left by an app that ended without
/// closing it; it is removed at the next start.
pub(crate) const STALE_DB_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// The copy folders are `db-<16 hex digits>` (`-2`, ... if taken).
pub(crate) const DIR_PREFIX: &str = "db-";
/// A copy that gets no data for this long is given up (a device or an app
/// that holds the stream open without sending).
pub(super) const DB_IDLE: Duration = Duration::from_secs(30);

/// The device script that reads the database file, checking and reading in
/// one go so nothing can change between the two: `$1` is the path, `$2` the
/// marker printed after a successful `cat`, `$3` the one printed (alone)
/// when the path isn't a regular file, a link included (`$0` is the
/// placeholder `sh`).
const DB_MAIN_SCRIPT: &str = r#"if [ -f "$1" ] && [ ! -L "$1" ]; then cat -- "$1" && printf %s "$2"; else printf %s "$3"; fi"#;

/// The device script that reads one file of an edit copy (main, `-wal` or
/// `-journal`), checking it in the same run: it enters the resolved folder
/// `$1` with `cd -P` and requires `pwd -P` to be `$1` (no folder was
/// swapped for a link since it was resolved), refuses a link, and requires
/// the file's owner (`stat -c %u`) to be `$3`, then reads `./$2` relative to
/// that pinned folder. `$4` ends a successful `cat`; alone, `$5` says it is
/// a link or not a regular file, `$6` that there is none, `$7` that the
/// folder or the owner changed (`$0` is the placeholder `sh`).
const DB_EDIT_SCRIPT: &str = r#"if cd -P -- "$1" 2>/dev/null && [ "$(pwd -P)" = "$1" ]; then :; else printf %s "$7"; exit 0; fi; f=./$2; if [ -L "$f" ]; then printf %s "$5"; elif [ -f "$f" ]; then if [ "$(stat -c %u -- "$f" 2>/dev/null)" = "$3" ]; then cat -- "$f" && printf %s "$4"; else printf %s "$7"; fi; elif [ -e "$f" ]; then printf %s "$5"; else printf %s "$6"; fi"#;

/// The device script that reads the `-wal` (`$1`, its full path): `$2` ends
/// a successful `cat`, `$3` alone says it isn't a regular file (a link
/// included), `$4` alone that there is none (`$0` is the placeholder `sh`). The device's `-shm` is never
/// read (SQLite makes its own beside the copy).
const DB_WAL_SCRIPT: &str = r#"if [ -L "$1" ]; then printf %s "$3"; elif [ -f "$1" ]; then cat -- "$1" && printf %s "$2"; elif [ -e "$1" ]; then printf %s "$3"; else printf %s "$4"; fi"#;

/// Said when the `-wal` isn't copied.
const WAL_NOT_REGULAR: &str = "Opened without the database's -wal file: it isn't a regular file, so the latest changes may be missing.";
const WAL_FAILED: &str = "Opened without the database's -wal file: it couldn't be copied, so the latest changes may be missing.";

/// One database copy: its private folder goes when this is dropped.
#[derive(Debug)]
pub(crate) struct DbCopy {
    dir: PathBuf,
    file: PathBuf,
    /// For an edit copy, the device file it was taken of and its owner;
    /// `None` for a browse copy.
    edit: Option<EditOrigin>,
    /// Held by a save of this copy; cancelled when the copy goes.
    save: SaveLock,
}

/// A save's hold on an edit copy. While it is held, `CloseDatabase` (and
/// so Discard) is refused; when the copy goes anyway (the window closes,
/// the device stops) it is cancelled first, and a save that hasn't written
/// yet stops there with nothing written.
#[derive(Debug, Clone, Default)]
pub(crate) struct SaveLock(std::sync::Arc<SaveLockState>);

#[derive(Debug, Default)]
struct SaveLockState {
    held: std::sync::atomic::AtomicBool,
    cancelled: std::sync::atomic::AtomicBool,
}

/// One save's hold; let go on drop.
#[derive(Debug)]
pub(crate) struct SaveHold(SaveLock);

impl SaveLock {
    /// The hold, unless another save has it.
    pub(crate) fn try_hold(&self) -> Option<SaveHold> {
        use std::sync::atomic::Ordering;
        self.0
            .held
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then(|| SaveHold(self.clone()))
    }

    pub(crate) fn is_held(&self) -> bool {
        self.0.held.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The copy is going: a save still before its write stops.
    pub(crate) fn cancel(&self) {
        self.0
            .cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for SaveHold {
    fn drop(&mut self) {
        self.0
            .0
            .held
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

/// What an edit copy was taken of: the device path as opened and the app
/// that owns it (the save writes only there).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EditOrigin {
    pub remote: String,
    pub owner: DbOwner,
}

impl std::fmt::Debug for EditOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EditOrigin")
            .field("remote_len", &self.remote.len())
            .field("package_len", &self.owner.package.len())
            .field("user", &self.owner.user)
            .finish()
    }
}

/// A database copy as the save sees it, taken out of the device's list
/// (the copy itself stays there).
#[derive(Debug, Clone)]
pub(crate) struct CopyRef {
    /// The copy's own folder (`db-<hex>`).
    pub dir: PathBuf,
    /// The file SQLite opens: `<dir>/work/<name>` for an edit copy.
    pub file: PathBuf,
    pub edit: Option<EditOrigin>,
    /// The copy's save lock (shared with the copy).
    pub save: SaveLock,
}

impl CopyRef {
    /// Whether this is an edit copy of `remote` whose working file is
    /// `local` (`<dir>/work/<name>`, never `base/` or a browse copy).
    pub(crate) fn is_edit_work(&self, local: &Path, remote: &str) -> bool {
        self.edit.as_ref().is_some_and(|e| e.remote == remote)
            && self.file == local
            && self.file.parent() == Some(self.dir.join(WORK_DIR).as_path())
    }

    /// The baseline folder `<dir>/base`.
    pub(crate) fn base_dir(&self) -> PathBuf {
        self.dir.join(BASE_DIR)
    }
}

impl DbCopy {
    /// The copied database file.
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// What the save needs to know of this copy.
    pub(crate) fn describe(&self) -> CopyRef {
        CopyRef {
            dir: self.dir.clone(),
            file: self.file.clone(),
            edit: self.edit.clone(),
            save: self.save.clone(),
        }
    }

    /// Whether a save holds this copy (it can't be closed now).
    pub(crate) fn saving(&self) -> bool {
        self.save.is_held()
    }
}

impl Drop for DbCopy {
    fn drop(&mut self) {
        // A save still before its write stops; one past it finishes.
        self.save.cancel();
        match std::fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            #[cfg(windows)]
            Err(e) if is_sharing_violation(&e) => {
                // Not on the command loop: a thread waits the file out.
                let dir = std::mem::take(&mut self.dir);
                std::thread::spawn(move || {
                    if let Err(e) = remove_with_retry(
                        &dir,
                        |d| std::fs::remove_dir_all(d),
                        REMOVE_TRIES,
                        REMOVE_PAUSE,
                    ) && e.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(error = %e, "could not remove a database copy");
                    }
                });
            }
            Err(e) => {
                // The sweep at the next start gets it.
                tracing::warn!(error = %e, "could not remove a database copy");
            }
            Ok(()) => {}
        }
    }
}

/// The edit copies of devices that stopped (owner decision 2026-12-21):
/// a Database view keeps its unsaved changes through a device stop, as the
/// text editor keeps its edits, so its copy (owner-only, in its own
/// `db-<hex>` folder) must outlive the device's runtime entry. They go back
/// into the device's next runtime entry ([`super::with_kept_copies`]), where
/// a save finds them again (and checks the owner, the uid and the hash as
/// always); `CloseDatabase`, `CloseAll` and a delete of the device drop
/// them. Browse copies still go with the device. A save that runs while the
/// device stops is not cancelled here: its device steps fail on their own.
#[derive(Default)]
pub(crate) struct KeptCopies(std::sync::Mutex<std::collections::HashMap<String, Vec<DbCopy>>>);

impl KeptCopies {
    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, Vec<DbCopy>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps the edit copies among `copies` for device `id`. Returns the
    /// rest, for the caller to drop (deleting them) outside any lock.
    #[must_use = "drop the browse copies outside the lock"]
    pub(crate) fn keep(&self, id: &str, copies: Vec<DbCopy>) -> Vec<DbCopy> {
        let (edit, browse): (Vec<DbCopy>, Vec<DbCopy>) =
            copies.into_iter().partition(|c| c.edit.is_some());
        if !edit.is_empty() {
            self.map().entry(id.to_owned()).or_default().extend(edit);
        }
        browse
    }

    /// Takes every copy kept for device `id`.
    #[must_use = "the copies are deleted when dropped"]
    pub(crate) fn take(&self, id: &str) -> Vec<DbCopy> {
        self.map().remove(id).unwrap_or_default()
    }

    /// Takes the copy kept for device `id` whose file is `local`.
    pub(crate) fn remove(&self, id: &str, local: &Path) -> Option<DbCopy> {
        let mut map = self.map();
        let list = map.get_mut(id)?;
        let i = list.iter().position(|c| c.file() == local)?;
        let copy = list.remove(i);
        if list.is_empty() {
            map.remove(id);
        }
        Some(copy)
    }
}

/// How often (and how long in all, about a second) a folder removal is tried
/// again on Windows when another program still holds a file (SQLite just
/// closed it, or a virus scanner reads it).
#[cfg(windows)]
const REMOVE_TRIES: u32 = 10;
#[cfg(windows)]
const REMOVE_PAUSE: Duration = Duration::from_millis(100);

/// Whether `e` is a Windows sharing (32) or lock (33) violation: another
/// program still holds a file, which clears by itself. Nothing else is tried
/// again.
#[cfg(any(windows, test))]
fn is_sharing_violation(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33))
}

/// Removes `dir` with `remove`, trying again (after `pause`) up to `tries`
/// times while the error says it is in use. Any other error, and the last
/// one, is returned.
#[cfg(any(windows, test))]
fn remove_with_retry(
    dir: &Path,
    mut remove: impl FnMut(&Path) -> std::io::Result<()>,
    tries: u32,
    pause: Duration,
) -> std::io::Result<()> {
    let mut left = tries.max(1);
    loop {
        match remove(dir) {
            Err(e) if is_sharing_violation(&e) && left > 1 => {
                left -= 1;
                std::thread::sleep(pause);
            }
            other => return other,
        }
    }
}

/// The folder the copies are made in: `<data>/tmp`.
pub(crate) fn copies_dir(data_root: &Path) -> PathBuf {
    data_root.join("tmp")
}

/// `bytes` as a whole number of MiB or KiB where it is one.
fn size_text(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Why a copy of more than `cap` bytes isn't made.
pub(crate) fn too_big(cap: u64) -> UserError {
    uerr(
        "The database is too big to open",
        format!(
            "Databases up to {} (with their -wal file) can be opened here. Pull the file to look at it with another tool.",
            size_text(cap)
        ),
        "",
    )
}

/// The last part of the device path, as a host file name.
fn file_name_of(remote: &str) -> String {
    safe_file_name(
        remote
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(""),
    )
}

/// What a fetch reads.
#[derive(Clone, Copy)]
pub(super) enum Read<'a> {
    /// A device path, checked by [`DB_MAIN_SCRIPT`] or [`DB_WAL_SCRIPT`].
    Path(&'a str),
    /// The file `file` in the resolved folder `dir`, owned by `uid`, checked
    /// by [`DB_EDIT_SCRIPT`] in the same run that reads it.
    Pinned {
        dir: &'a str,
        file: &'a str,
        uid: &'a str,
    },
}

/// The answers a fetch's script can give besides the data.
struct Markers {
    ok: String,
    not_regular: String,
    missing: String,
    moved: String,
}

/// The `exec-out` arguments of a part's script (see [`DB_MAIN_SCRIPT`],
/// [`DB_WAL_SCRIPT`], [`DB_EDIT_SCRIPT`]); the main file's path script has
/// no `missing` marker, and only the edit script a `moved` one.
fn fetch_args<'a>(part: Part, read: Read<'a>, m: &'a Markers) -> Vec<&'a str> {
    let mut call = vec!["sh", "-c"];
    match (read, part) {
        (Read::Path(remote), Part::Main) => {
            call.extend([DB_MAIN_SCRIPT, "sh", remote, &m.ok, &m.not_regular])
        }
        // The `-journal` is read like the `-wal`.
        (Read::Path(remote), Part::Wal | Part::Journal) => call.extend([
            DB_WAL_SCRIPT,
            "sh",
            remote,
            &m.ok,
            &m.not_regular,
            &m.missing,
        ]),
        (Read::Pinned { dir, file, uid }, _) => call.extend([
            DB_EDIT_SCRIPT,
            "sh",
            dir,
            file,
            uid,
            &m.ok,
            &m.not_regular,
            &m.missing,
            &m.moved,
        ]),
    }
    call
}

/// How one file's copy ended, when it didn't succeed.
pub(super) enum Fetch {
    /// Over the room left: nothing is kept.
    TooBig,
    /// The device said the path isn't a regular file.
    NotRegular,
    /// The device said there is no such file (asked only for the `-wal`).
    Missing,
    /// The resolved folder now leads elsewhere, or the file's owner changed.
    Moved,
    Failed(UserError),
}

/// Which file a fetch reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Main,
    Wal,
    Journal,
}

/// Runs the part's script (see [`DB_MAIN_SCRIPT`], [`DB_WAL_SCRIPT`]) on `remote` as
/// `access` into `dest`, at most `room` bytes, giving up after `idle`
/// without data. The success marker must end the stream, or what came is
/// the device's error text; a stream that is exactly one of the other
/// markers is that answer. `dest` is created new and owner-only
/// (`create_owner_only_file`), and removed unless the copy succeeded.
/// Returns the size.
#[allow(clippy::too_many_arguments)]
pub(super) async fn fetch(
    t: &Target,
    access: &DataAccess,
    part: Part,
    read: Read<'_>,
    dest: &Path,
    room: u64,
    idle: Duration,
    name: &str,
) -> Result<u64, Fetch> {
    let m = Markers {
        ok: fresh_marker(),
        not_regular: fresh_marker(),
        missing: fresh_marker(),
        moved: fresh_marker(),
    };
    let ok = m.ok.clone();
    let call = fetch_args(part, read, &m);
    let argv = access.wrap(&call);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let limits = TransferLimits {
        max_bytes: room.saturating_add(ok.len() as u64),
        min_free: TransferLimits::DEFAULT.min_free,
        idle: Some(idle),
    };
    // Owner-only from its first moment, as every private host file is (on
    // Windows the protected one-entry DACL, which a folder doesn't pass on).
    let file = create_owner_only_file(dest)
        .map_err(|e| Fetch::Failed(copy_error(name, &AdbError::from(e))))?;
    let written = t
        .adb
        .exec_out_into_file(&t.serial, &args, file, dest, limits, &t.progress)
        .await
        .map_err(|e| match e {
            AdbError::TooLarge { .. } => Fetch::TooBig,
            e => Fetch::Failed(copy_error(name, &e)),
        })?;
    // The other answers are short: only a file of exactly that size is read.
    let answer = |marker: &str| {
        written == marker.len() as u64 && std::fs::read(dest).is_ok_and(|b| b == marker.as_bytes())
    };
    let other = if answer(&m.not_regular) {
        Some(Fetch::NotRegular)
    } else if answer(&m.missing) {
        Some(Fetch::Missing)
    } else if answer(&m.moved) {
        Some(Fetch::Moved)
    } else {
        None
    };
    if let Some(other) = other {
        let _ = std::fs::remove_file(dest);
        return Err(other);
    }
    strip_marker(dest, &ok).map_err(|e| {
        Fetch::Failed(UserError {
            title: format!("Couldn't open {name} as a database"),
            ..e
        })
    })?;
    Ok(written.saturating_sub(ok.len() as u64))
}

fn copy_error(name: &str, e: &AdbError) -> UserError {
    let next = match e {
        AdbError::DiskLow { .. } => "Free some disk space and try again.",
        AdbError::FreeSpaceUnknown => {
            "The free disk space couldn't be read, so nothing was copied. Check the disk and try again."
        }
        AdbError::Stalled => {
            "The device stopped sending data, so the copy was given up. Try again, or restart the device."
        }
        _ => "Check that the file still exists on the device and try again.",
    };
    uerr(
        format!("Couldn't copy {name} from the device"),
        next,
        e.to_string(),
    )
}

/// Copies `remote` (and its `-wal`) into a new private folder in `root`, at
/// most `cap` bytes in all, each read given up after `idle` without data.
/// Returns the copy and a note when the `-wal` was left out.
pub(crate) async fn copy_database(
    t: &Target,
    remote: &str,
    root: &Path,
    cap: u64,
    idle: Duration,
) -> Result<(DbCopy, Option<String>), UserError> {
    let name = file_name_of(remote);
    let access = DataAccess::for_path(t, remote);
    let save_failed = |e: std::io::Error| {
        uerr(
            "Couldn't make a private copy of the database",
            "Check that the app's data folder is writable.",
            e.to_string(),
        )
    };
    let dir = new_copy_dir(root).map_err(save_failed)?;
    // From here on, any way out but success removes the folder.
    let copy = DbCopy {
        file: dir.join(&name),
        dir,
        edit: None,
        save: SaveLock::default(),
    };
    let fetched = fetch(
        t,
        &access,
        Part::Main,
        Read::Path(remote),
        &copy.file,
        cap,
        idle,
        &name,
    )
    .await;
    let size = match fetched {
        Ok(n) => n,
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular | Fetch::Missing | Fetch::Moved) => {
            return Err(uerr(
                format!("{name} can't be opened as a database"),
                "Only a regular file can be opened as a database.",
                "",
            ));
        }
        Err(Fetch::Failed(e)) => return Err(e),
    };
    // Beside the copy under the same name, where SQLite looks for it.
    let wal_path = beside(&copy.file, "-wal");
    let room = cap.saturating_sub(size);
    let remote_wal = format!("{remote}-wal");
    let wal = fetch(
        t,
        &access,
        Part::Wal,
        Read::Path(&remote_wal),
        &wal_path,
        room,
        idle,
        &name,
    )
    .await;
    let note = match wal {
        Ok(_) | Err(Fetch::Missing) => None,
        // The file and its -wal together are over the limit.
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular | Fetch::Moved) => Some(WAL_NOT_REGULAR.to_owned()),
        Err(Fetch::Failed(_)) => {
            let _ = std::fs::remove_file(&wal_path);
            Some(WAL_FAILED.to_owned())
        }
    };
    Ok((copy, note))
}

/// `PullDatabase`: copies the database and keeps the copy with the device.
pub(crate) async fn pull_database(
    core: &SharedCore,
    id: &str,
    remote: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let root = copies_dir(&core.paths.root);
    let (copy, note) = copy_database(&t, remote, &root, DB_COPY_CAP, DB_IDLE).await?;
    let local = copy.file().to_path_buf();
    // A device that stopped meanwhile keeps no copy: it is deleted here,
    // after the lock is let go.
    let left = {
        let mut live = core.live();
        match live.get_mut(id) {
            Some(l) => {
                l.db_copies.push(copy);
                None
            }
            None => Some(copy),
        }
    };
    if left.is_some() {
        drop(left);
        return Err(not_running(id));
    }
    let mut out = vec![ToolUpdate::DatabaseCopy {
        remote: remote.to_owned(),
        local,
    }];
    out.extend(note.map(ToolUpdate::Done));
    Ok(out)
}

/// The names Export database snapshots have in their copy folder:
/// `export-<n>.db`, written by the worker's `Snapshot` (decision 15).
const EXPORT_PREFIX: &str = "export-";
const EXPORT_SUFFIX: &str = ".db";

/// Whether `name` is a snapshot's name: `export-<digits>.db`.
fn is_export_name(name: &str) -> bool {
    name.strip_prefix(EXPORT_PREFIX)
        .and_then(|rest| rest.strip_suffix(EXPORT_SUFFIX))
        .is_some_and(|n| !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn export_refused() -> UserError {
    uerr(
        "Couldn't export the database",
        "Export it again from the Database view.",
        "",
    )
}

/// Publishes the snapshot `local` to `dest`, never over an existing file
/// (a taken name becomes `<stem> (2).<ext>`, ...), then removes the
/// snapshot. `local` must be a regular file named `export-<n>.db` directly
/// in one of `dirs` (this device's copy folders); anything else is refused
/// before a file is made. Blocking.
pub(crate) fn publish_export(
    dirs: &[PathBuf],
    local: &Path,
    dest: &Path,
) -> Result<PathBuf, UserError> {
    let in_a_copy = local
        .parent()
        .is_some_and(|parent| dirs.iter().any(|d| d == parent));
    let named = local
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_export_name);
    let regular = std::fs::symlink_metadata(local).is_ok_and(|m| m.file_type().is_file());
    if !(in_a_copy && named && regular) {
        return Err(export_refused());
    }
    let (Some(folder), Some(name)) = (
        dest.parent().filter(|_| dest.is_absolute()),
        dest.file_name().and_then(|n| n.to_str()),
    ) else {
        return Err(uerr(
            "Couldn't export the database",
            "Pick a file in a folder on this computer.",
            "",
        ));
    };
    let fail = |e: std::io::Error| {
        uerr(
            "Couldn't export the database",
            "Check that the folder is writable and has room.",
            e.to_string(),
        )
    };
    let path = super::files::reserve_named(folder, name, false, super::files::candidate_spaced)
        .map_err(fail)?;
    let mut cleanup = super::files::RemoveOnDrop::new(&path);
    let mut source = std::fs::File::open(local).map_err(fail)?;
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(fail)?;
    std::io::copy(&mut source, &mut target).map_err(fail)?;
    target.sync_all().map_err(fail)?;
    cleanup.disarm();
    let _ = std::fs::remove_file(local);
    Ok(path)
}

/// `ExportDatabaseFile`: publishes a snapshot of one of this device's
/// database copies to the place the user picked.
pub(crate) async fn export_database_file(
    core: &SharedCore,
    id: &str,
    local: PathBuf,
    dest: PathBuf,
) -> Result<ToolUpdate, UserError> {
    let dirs: Vec<PathBuf> = core
        .live()
        .get(id)
        .map(|l| l.db_copies.iter().map(|c| c.dir.clone()).collect())
        .ok_or_else(|| not_running(id))?;
    let path = tokio::task::spawn_blocking(move || publish_export(&dirs, &local, &dest))
        .await
        .map_err(|e| uerr("Couldn't export the database", "", e.to_string()))??;
    Ok(ToolUpdate::Saved {
        what: "Database".into(),
        path,
    })
}

/// Free bytes on the disk holding a path.
pub(crate) type FreeSpace = aemu_sqlite::FreeSpace;

/// Whether an edit worker's answer leaves the edit copy in a state nobody
/// knows: an `Apply`, `Execute` or Undo's `Rebuild` that the worker gave up
/// waiting for (its statement may still have run to the end), that was
/// answered after the worker stopped, or an Undo whose swap into place
/// failed part-way or couldn't reopen the copy. The view then offers only
/// Discard (close the copy and take a new one). A time limit, a cancel or a
/// refused statement rolls back and leaves the copy as it was: `false`.
pub fn copy_state_unknown(reply: &aemu_sqlite::DbReply) -> bool {
    use aemu_sqlite::{
        ABANDONED_MESSAGE, DbReply, REOPEN_FAILED, STOPPED_MESSAGE, SWAP_FAILED, SqlError,
        WORKER_STOPPED,
    };
    let error = match reply {
        DbReply::Changed(Err(e)) | DbReply::Rebuilt(Err(e)) => e,
        DbReply::Executed(Err(e)) => e,
        _ => return false,
    };
    matches!(
        error,
        SqlError::Other(m) if [
            ABANDONED_MESSAGE,
            STOPPED_MESSAGE,
            WORKER_STOPPED,
            SWAP_FAILED,
            REOPEN_FAILED,
        ]
        .contains(&m.as_str())
    )
}

/// Said with an edit copy that took a `-journal`.
pub(crate) const JOURNAL_COPIED: &str = "A -journal file was beside the database and was copied with it; any unfinished change in it is rolled back when the copy opens.";

/// `EditDatabase`: the edit copy, kept with the device as `PullDatabase`
/// keeps its copy, or why there is none (with the request either way).
pub(crate) async fn edit_database(
    core: &SharedCore,
    id: &str,
    remote: &str,
    request: u64,
) -> ToolUpdate {
    match edit_copy_on(core, id, remote, request).await {
        Ok(copy) => ToolUpdate::DatabaseEditCopy(Box::new(copy)),
        Err(error) => ToolUpdate::DatabaseEditFailed {
            path: remote.to_owned(),
            request,
            error,
        },
    }
}

async fn edit_copy_on(
    core: &SharedCore,
    id: &str,
    remote: &str,
    request: u64,
) -> Result<DbEditCopy, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let root = copies_dir(&core.paths.root);
    let (copy, edit) = copy_for_edit(
        &t,
        remote,
        request,
        &root,
        DB_COPY_CAP,
        DB_IDLE,
        aemu_platform::free_space,
    )
    .await?;
    // A device that stopped meanwhile keeps no copy: it is deleted here,
    // after the lock is let go.
    let left = {
        let mut live = core.live();
        match live.get_mut(id) {
            Some(l) => {
                l.db_copies.push(copy);
                None
            }
            None => Some(copy),
        }
    };
    if left.is_some() {
        drop(left);
        return Err(not_running(id));
    }
    Ok(edit)
}

/// Makes the edit copy of `remote` in a new private folder in `root`
/// (decision 8): `work/<name>` with its `-wal` and `-journal` as the device
/// has them, taken while the owner is stopped, then `base/` (the same files,
/// the baseline for Undo and Save) and `values/`. At most `cap` bytes in all
/// on the device side; the disk must have room for both copies and
/// `MIN_FREE_DISK` more (`free` tells). Any way out but success removes the
/// folder.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn copy_for_edit(
    t: &Target,
    remote: &str,
    request: u64,
    root: &Path,
    cap: u64,
    idle: Duration,
    free: FreeSpace,
) -> Result<(DbCopy, DbEditCopy), UserError> {
    let requested = remote;
    let name = file_name_of(remote);
    if let Some(reason) = db_edit_block(t.root, remote) {
        return Err(uerr(format!("{name} can't be edited"), reason, ""));
    }
    let Some(owner) = db_owner(remote) else {
        return Err(uerr(format!("{name} can't be edited"), NO_OWNER, ""));
    };
    let app_id = check_owner(t, &owner).await?;
    stop_owner(t, &owner).await?;
    // Proven on the device, with the app stopped: every read below uses the
    // resolved path, so the file copied is the file checked.
    let resolved = resolve_owned(t, remote, &owner, app_id).await?;
    let remote = resolved.as_str();
    let access = DataAccess::for_path(t, remote);
    // Each read checks the folder, the link and the owner again in its own
    // run: what was resolved can't be swapped before it is read.
    let (device_dir, device_file) = remote.rsplit_once('/').unwrap_or(("", remote));
    let uid = app_uid(owner.user, app_id).to_string();
    let save_failed = |e: std::io::Error| {
        uerr(
            "Couldn't make a private copy of the database",
            "Check that the app's data folder is writable.",
            e.to_string(),
        )
    };
    let dir = new_copy_dir(root).map_err(save_failed)?;
    let paths = EditPaths {
        work: dir.join(WORK_DIR).join(&name),
        baseline: dir.join(BASE_DIR).join(&name),
        values: dir.join(VALUES_DIR),
    };
    // From here on, any way out but success removes the whole folder.
    let copy = DbCopy {
        file: paths.work.clone(),
        dir: dir.clone(),
        edit: Some(EditOrigin {
            remote: requested.to_owned(),
            owner: owner.clone(),
        }),
        save: SaveLock::default(),
    };
    ensure_owner_only_dir(&dir.join(WORK_DIR)).map_err(save_failed)?;
    let size = match fetch(
        t,
        &access,
        Part::Main,
        Read::Pinned {
            dir: device_dir,
            file: device_file,
            uid: &uid,
        },
        &copy.file,
        cap,
        idle,
        &name,
    )
    .await
    {
        Ok(n) => n,
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular | Fetch::Missing) => {
            return Err(uerr(
                format!("{name} can't be opened as a database"),
                "Only a regular file can be opened as a database.",
                "",
            ));
        }
        Err(Fetch::Moved) => return Err(moved(&name)),
        Err(Fetch::Failed(e)) => return Err(e),
    };
    let mut total = size;
    let mut present = Vec::new();
    for (part, suffix) in [(Part::Wal, "-wal"), (Part::Journal, "-journal")] {
        let local = beside(&copy.file, suffix);
        let room = cap.saturating_sub(total);
        let side = format!("{device_file}{suffix}");
        match fetch(
            t,
            &access,
            part,
            Read::Pinned {
                dir: device_dir,
                file: &side,
                uid: &uid,
            },
            &local,
            room,
            idle,
            &name,
        )
        .await
        {
            Ok(n) => {
                total = total.saturating_add(n);
                present.push(suffix);
            }
            Err(Fetch::Missing) => {}
            Err(Fetch::TooBig) => return Err(too_big(cap)),
            Err(Fetch::Moved) => return Err(moved(&name)),
            // Without it the copy isn't the app's database, and a save
            // would remove it on the device: no edit copy.
            Err(Fetch::NotRegular) => {
                return Err(uerr(
                    format!("Couldn't copy {name}'s {suffix} file"),
                    format!(
                        "Its {suffix} file isn't a regular file, so the database can only be browsed."
                    ),
                    "",
                ));
            }
            Err(Fetch::Failed(e)) => {
                return Err(uerr(
                    format!("Couldn't copy {name}'s {suffix} file"),
                    "Without it the copy would miss changes. Try again.",
                    e.details,
                ));
            }
        }
    }
    // The app may have been woken while it was copied (a broadcast, a job).
    // This is a point in time: a wake that wrote and ended between the two
    // checks goes unseen here, and only Save's compare of the device's
    // hashes with the baseline catches it, so that compare must stay.
    if running_or_error(t, &owner).await? {
        return Err(uerr(
            format!(
                "{} started again while it was copied. Try again.",
                owner.package
            ),
            "",
            "",
        ));
    }
    let room = free(root).map_err(|e| {
        uerr(
            "The free disk space couldn't be read",
            "Nothing was kept. Check the disk and try again.",
            e.to_string(),
        )
    })?;
    if room < total.saturating_add(aemu_platform::MIN_FREE_DISK) {
        return Err(uerr(
            format!("Not enough room to edit {name}"),
            format!(
                "Editing keeps a second copy ({}) and needs {} to spare. Free some disk space and try again.",
                size_text(total),
                size_text(aemu_platform::MIN_FREE_DISK)
            ),
            "",
        ));
    }
    // The copy goes into the blocking task and comes back: an abort here
    // can't remove the folder while the task still writes into it (the
    // task drops it, and so the folder, when it ends).
    let (copy, baseline) = {
        let (dir, paths) = (dir.clone(), paths.clone());
        let suffixes: Vec<&'static str> = present.clone();
        let (copy, made) = tokio::task::spawn_blocking(move || {
            let made = make_baseline(&dir, &paths, &suffixes);
            (copy, made)
        })
        .await
        .map_err(|e| save_failed(std::io::Error::other(e.to_string())))?;
        (copy, made.map_err(save_failed)?)
    };
    let note = present
        .contains(&"-journal")
        .then(|| JOURNAL_COPIED.to_owned());
    let edit = DbEditCopy {
        request,
        remote: requested.to_owned(),
        resolved,
        owner,
        paths,
        baseline,
        note,
    };
    Ok((copy, edit))
}

/// Why an edit copy stops when a read finds the folder or the owner changed
/// since it was resolved.
fn moved(name: &str) -> UserError {
    uerr(
        format!("{name} changed while it was copied"),
        "It was moved, replaced by a link or given another owner on the device, so nothing was kept. Try again.",
        "",
    )
}

/// The edit copy's folders: the working files, the pristine baseline and
/// the stored change values.
const WORK_DIR: &str = "work";
const BASE_DIR: &str = "base";
const VALUES_DIR: &str = "values";

/// `path` with `suffix` added to its file name (`a.db` → `a.db-wal`), where
/// SQLite looks for it.
pub(super) fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// A fresh copy folder `<root>/db-<16 hex>` (`-2`, ... if taken), made new
/// and owner-only, in `root` made owner-only too (0700 on Unix; on Windows
/// the protected one-entry DACL, which no folder passes on, so each is set).
fn new_copy_dir(root: &Path) -> std::io::Result<PathBuf> {
    ensure_owner_only_dir(root)?;
    let dir = new_private_dir(root, &format!("{DIR_PREFIX}{}", fresh_marker()))?;
    if let Err(e) = ensure_owner_only_dir(&dir) {
        let _ = std::fs::remove_dir(&dir);
        return Err(e);
    }
    Ok(dir)
}

/// Copies `from` into a new owner-only file `to` (`create_owner_only_file`,
/// never over an existing name or through a link), synced.
pub(super) fn copy_owner_only(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut src = std::fs::File::open(from)?;
    let mut dest = create_owner_only_file(to)?;
    std::io::copy(&mut src, &mut dest)?;
    dest.sync_all()
}

/// Copies the working files to `base/`, makes `values/`, makes the whole
/// folder owner-only and hashes the baseline. Blocking.
fn make_baseline(dir: &Path, paths: &EditPaths, suffixes: &[&str]) -> std::io::Result<DbHashes> {
    ensure_owner_only_dir(&dir.join(BASE_DIR))?;
    copy_owner_only(&paths.work, &paths.baseline)?;
    for suffix in suffixes {
        copy_owner_only(
            &beside(&paths.work, suffix),
            &beside(&paths.baseline, suffix),
        )?;
    }
    ensure_owner_only_dir(&paths.values)?;
    make_private(dir)?;
    let hash = |suffix: &str| -> std::io::Result<Option<String>> {
        if suffixes.contains(&suffix) {
            file_sha256(&beside(&paths.baseline, suffix)).map(Some)
        } else {
            Ok(None)
        }
    };
    Ok(DbHashes {
        main: file_sha256(&paths.baseline)?,
        wal: hash("-wal")?,
        journal: hash("-journal")?,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::dbowner::DbOwner;
    use super::*;
    use aemu_adb::Adb;
    use aemu_avd::DeviceKind;
    use aemu_testkit::scripts::{AdbRule, argv_words as argv, scripted_adb};

    /// Prints the argument `k` places from the end (0: the last), like the
    /// device scripts print one of their markers.
    fn print_arg(k: usize) -> String {
        format!(r#"n=$(($# - {k})); eval "a=\${{$n}}"; eval "printf %s $a""#)
    }

    /// The main file's script: its markers are `ok` (1 from the end) and
    /// `not a regular file` (last).
    fn main_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -f\"*", "").then(shell)
    }

    /// The `-wal`'s script: `ok` (2 from the end), `not a regular file` (1)
    /// and `none` (last).
    fn wal_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -L\"*", "").then(shell)
    }

    fn main_ok(body: &str) -> AdbRule {
        main_rule(&format!("{body}; {}", print_arg(1)))
    }

    fn wal_ok(body: &str) -> AdbRule {
        wal_rule(&format!("{body}; {}", print_arg(2)))
    }

    fn no_wal() -> AdbRule {
        wal_rule(&print_arg(0))
    }

    const IDLE: Duration = Duration::from_secs(30);

    /// The scripts take a placeholder `sh` as `$0` and their values from
    /// `$1` on, like every device script.
    #[test]
    fn the_copy_scripts_take_their_values_from_one_on() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("a.db");
        std::fs::write(&db, "DATA").unwrap();
        let db = db.to_str().unwrap();
        let wal = format!("{db}-wal");
        let run = |args: &[&str]| {
            assert_eq!(&args[..2], ["sh", "-c"], "{args:?}");
            assert_eq!(args[3], "sh", "{args:?}");
            assert!(!args[2].contains("$0"), "{}", args[2]);
            let out = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let m = markers();
        let path = |part, p| run(&fetch_args(part, Read::Path(p), &m));
        assert_eq!(path(Part::Main, db), "DATAOK");
        assert_eq!(path(Part::Wal, &wal), "MS");
        let folder = dir.path().to_str().unwrap();
        assert_eq!(path(Part::Main, folder), "NR");
        assert_eq!(path(Part::Wal, folder), "NR");
        // A link at the main file is refused too.
        let link = dir.path().join("l.db");
        std::os::unix::fs::symlink(dir.path().join("a.db"), &link).unwrap();
        assert_eq!(path(Part::Main, link.to_str().unwrap()), "NR");
    }

    /// Fixed markers for the host runs of the scripts.
    fn markers() -> Markers {
        Markers {
            ok: "OK".into(),
            not_regular: "NR".into(),
            missing: "MS".into(),
            moved: "MV".into(),
        }
    }

    /// Runs [`DB_EDIT_SCRIPT`] on this host for `file` in `dir`, owned (as a
    /// fake `stat` says) by `owner`, expecting uid 4242.
    fn edit_read(dir: &Path, file: &str, owner: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = tempfile::tempdir().unwrap();
        let stat = bin.path().join("stat");
        std::fs::write(
            &stat,
            format!("#!/bin/sh\n[ \"$1 $2\" = '-c %u' ] && printf '{owner}\\n'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = markers();
        let read = Read::Pinned {
            dir: dir.to_str().unwrap(),
            file,
            uid: "4242",
        };
        let args = fetch_args(Part::Main, read, &m);
        assert_eq!(args[3], "sh");
        let out = std::process::Command::new(args[0])
            .args(&args[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", bin.path().display()))
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    /// A resolved folder with `a.db` in it, and another app's folder.
    fn edit_folders() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let mine = base.join("mine");
        let other = base.join("other");
        std::fs::create_dir(&mine).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::fs::write(mine.join("a.db"), b"DATA").unwrap();
        std::fs::write(other.join("x.db"), b"VICTIM").unwrap();
        (tmp, mine, other)
    }

    #[test]
    fn edit_read_checks_folder_link_and_owner_in_the_same_run() {
        let (_tmp, mine, _) = edit_folders();
        assert_eq!(edit_read(&mine, "a.db", "4242"), "DATAOK");
        assert_eq!(edit_read(&mine, "a.db-wal", "4242"), "MS");
        std::fs::create_dir(mine.join("d.db")).unwrap();
        assert_eq!(edit_read(&mine, "d.db", "4242"), "NR");
    }

    #[test]
    fn main_read_refuses_link_swapped_after_resolve() {
        let (_tmp, mine, other) = edit_folders();
        // After the resolve, the file is replaced by a link to another app's.
        std::fs::remove_file(mine.join("a.db")).unwrap();
        std::os::unix::fs::symlink(other.join("x.db"), mine.join("a.db")).unwrap();
        assert_eq!(edit_read(&mine, "a.db", "4242"), "NR");
    }

    #[test]
    fn read_refuses_uid_changed_after_resolve() {
        let (_tmp, mine, _) = edit_folders();
        assert_eq!(edit_read(&mine, "a.db", "10999"), "MV");
        assert_eq!(edit_read(&mine, "a.db", ""), "MV");
    }

    #[test]
    fn folder_swapped_after_resolve_is_refused() {
        let (_tmp, mine, other) = edit_folders();
        // The resolved folder is now a link into another app's folder.
        let moved_away = mine.with_file_name("mine-old");
        std::fs::rename(&mine, &moved_away).unwrap();
        std::os::unix::fs::symlink(&other, &mine).unwrap();
        std::fs::write(other.join("a.db"), b"VICTIM").unwrap();
        assert_eq!(edit_read(&mine, "a.db", "4242"), "MV");
        // Or gone.
        std::fs::remove_file(&mine).unwrap();
        assert_eq!(edit_read(&mine, "a.db", "4242"), "MV");
    }

    fn target_with(dir: &Path, rules: &[AdbRule]) -> (Target, PathBuf) {
        let (bin, log) = scripted_adb(dir, rules);
        let t = Target {
            adb: Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        };
        (t, log)
    }

    fn copy_dirs(root: &Path) -> Vec<String> {
        std::fs::read_dir(root)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn exec_outs(log: &Path) -> usize {
        argv(log).iter().filter(|a| *a == "exec-out").count()
    }

    #[test]
    fn the_copy_limit_is_256_mib_and_named() {
        assert_eq!(DB_COPY_CAP, 256 * 1024 * 1024);
        let e = too_big(DB_COPY_CAP);
        assert!(e.next_step.contains("256 MiB"), "{e:?}");
        assert_eq!(DB_IDLE, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn oversize_copy_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &[main_rule("head -c 3145728 /dev/zero")]);
        let e = copy_database(&t, "/sdcard/big.db", &root, 2 * 1024 * 1024, IDLE)
            .await
            .expect_err("over the limit");
        assert!(e.next_step.contains("2 MiB"), "{e:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new(), "nothing is left");
    }

    #[tokio::test]
    async fn the_wal_counts_toward_the_limit_and_the_shm_is_never_read() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &[
                wal_ok("head -c 1572864 /dev/zero"),
                main_ok("head -c 1048576 /dev/zero"),
            ],
        );
        let e = copy_database(&t, "/sdcard/a.db", &root, 2 * 1024 * 1024, IDLE)
            .await
            .expect_err("db and wal together are over the limit");
        assert!(e.next_step.contains("2 MiB"), "{e:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        let text = argv(&log).join(" ");
        assert!(text.contains("/sdcard/a.db-wal"), "{text}");
        assert!(!text.contains("-shm"), "{text}");
    }

    #[tokio::test]
    async fn a_wal_that_is_not_a_regular_file_is_left_out_with_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &[wal_rule(&print_arg(1)), main_ok("printf data")],
        );
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(std::fs::read(copy.file()).unwrap(), b"data");
        assert_eq!(note.as_deref(), Some(WAL_NOT_REGULAR));
        assert!(!copy.file().with_file_name("a.db-wal").exists());
        let dir = copy.file().parent().unwrap().to_path_buf();
        drop(copy);
        assert!(!dir.exists(), "dropping the copy removes its folder");
    }

    #[tokio::test]
    async fn a_wal_that_fails_to_copy_is_left_out_with_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &[
                wal_rule("printf 'cat: Permission denied'"),
                main_ok("printf data"),
            ],
        );
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(note.as_deref(), Some(WAL_FAILED));
        assert!(!copy.file().with_file_name("a.db-wal").exists());
    }

    #[tokio::test]
    async fn each_file_is_checked_and_read_by_one_script() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(tmp.path(), &[wal_ok("printf wal"), main_ok("printf main")]);
        let remote = "/data/data/com.x/databases/a.db";
        let (copy, note) = copy_database(&t, remote, &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(note, None);
        assert_eq!(copy.file().file_name().unwrap(), "a.db");
        assert_eq!(std::fs::read(copy.file()).unwrap(), b"main");
        let wal = copy.file().with_file_name("a.db-wal");
        assert_eq!(std::fs::read(wal).unwrap(), b"wal");
        // No separate check before the reads: one call per file.
        assert_eq!(exec_outs(&log), 2, "{:?}", argv(&log));
    }

    #[tokio::test]
    async fn no_wal_on_the_device_means_none_here() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &[no_wal(), main_ok("printf main")]);
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(note, None);
        assert!(!copy.file().with_file_name("a.db-wal").exists());
    }

    #[tokio::test]
    async fn a_path_that_is_not_a_regular_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(tmp.path(), &[main_rule(&print_arg(0))]);
        let e = copy_database(&t, "/sdcard/dir", &root, DB_COPY_CAP, IDLE)
            .await
            .expect_err("not a file");
        assert!(e.title.contains("dir"), "{e:?}");
        assert!(e.next_step.contains("regular file"), "{e:?}");
        assert_eq!(exec_outs(&log), 1, "the -wal isn't asked for");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_device_that_stops_sending_is_given_up() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &[main_rule("printf SQLite; sleep 10")]);
        let started = std::time::Instant::now();
        let idle = Duration::from_millis(300);
        let e = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, idle)
            .await
            .expect_err("stalled");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(e.details.contains("stopped sending data"), "{e:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
    }

    #[test]
    fn disconnect_hands_the_copies_back_to_delete_outside_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("db-0123456789abcdef");
        std::fs::create_dir(&dir).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut live = crate::state::Live::new(crate::RunState::Running, "Phone".into(), tx);
        live.db_copies.push(DbCopy {
            file: dir.join("a.db"),
            dir: dir.clone(),
            edit: None,
            save: SaveLock::default(),
        });
        let copies = live.disconnect();
        assert!(live.db_copies.is_empty());
        assert!(
            dir.exists(),
            "nothing is deleted while the caller holds the lock"
        );
        drop(copies);
        assert!(!dir.exists(), "dropping what came back deletes it");
    }

    /// A copy folder `db-<hex>` in `root` with a file; an edit copy when
    /// `edit`.
    fn copy_in(root: &Path, hex: &str, edit: bool) -> DbCopy {
        let dir = root.join(format!("db-{hex}"));
        std::fs::create_dir_all(dir.join(WORK_DIR)).unwrap();
        std::fs::write(dir.join(WORK_DIR).join("a.db"), b"x").unwrap();
        DbCopy {
            file: dir.join(WORK_DIR).join("a.db"),
            dir,
            edit: edit.then(|| EditOrigin {
                remote: "/data/data/com.x/databases/a.db".into(),
                owner: DbOwner {
                    package: "com.x".into(),
                    user: 0,
                },
            }),
            save: SaveLock::default(),
        }
    }

    /// A device stop keeps its edit copies (their unsaved changes stay with
    /// the Database view); browse copies go back to be deleted. The next
    /// run takes the kept ones back, and a close of the view deletes one.
    #[test]
    fn edit_copies_are_kept_through_a_device_stop() {
        let tmp = tempfile::tempdir().unwrap();
        let edit = copy_in(tmp.path(), "00000000000000a1", true);
        let other = copy_in(tmp.path(), "00000000000000b2", true);
        let browse = copy_in(tmp.path(), "00000000000000c3", false);
        let (edit_dir, other_dir, browse_dir) =
            (edit.dir.clone(), other.dir.clone(), browse.dir.clone());
        let other_file = other.file.clone();
        let kept = KeptCopies::default();
        let gone = kept.keep("d", vec![edit, browse, other]);
        assert_eq!(gone.len(), 1);
        drop(gone);
        assert!(!browse_dir.exists(), "a browse copy goes with the device");
        assert!(edit_dir.exists() && other_dir.exists());
        // Another device's are its own.
        assert!(kept.take("e").is_empty());
        // The view closed while the device was stopped.
        drop(kept.remove("d", &other_file).expect("kept"));
        assert!(!other_dir.exists());
        assert!(kept.remove("d", &other_file).is_none());
        // The next run takes the rest back.
        let back = kept.take("d");
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].dir, edit_dir);
        assert!(kept.take("d").is_empty());
        assert!(edit_dir.exists());
        drop(back);
        assert!(!edit_dir.exists());
    }

    /// A stopped device's kept copy is deleted by `CloseDatabase` (the view
    /// closed) and by `CloseAll` (the window closed); a new run's entry
    /// starts with the kept ones.
    #[tokio::test]
    async fn closing_a_stopped_device_s_view_deletes_its_kept_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = aemu_platform::AppPaths::from_root(tmp.path().join("data"));
        let (core, _rx) = crate::test_core(paths);
        let a = copy_in(tmp.path(), "00000000000000a1", true);
        let b = copy_in(tmp.path(), "00000000000000b2", true);
        let (a_dir, a_file, b_dir) = (a.dir.clone(), a.file.clone(), b.dir.clone());
        drop(super::super::park_copies(&core, "d", vec![a, b]));
        assert!(a_dir.exists() && b_dir.exists());
        super::super::handle(
            &core,
            "d".into(),
            super::super::ToolCommand::CloseDatabase(a_file),
        );
        assert!(!a_dir.exists(), "the view's close deletes it");
        assert!(b_dir.exists());
        super::super::handle(&core, "d".into(), super::super::ToolCommand::CloseAll);
        assert!(!b_dir.exists(), "the window's close deletes the rest");
        let c = copy_in(tmp.path(), "00000000000000c3", true);
        let c_dir = c.dir.clone();
        drop(super::super::park_copies(&core, "d", vec![c]));
        let (tx, _rx2) = tokio::sync::mpsc::unbounded_channel();
        let entry = crate::state::Live::new(crate::RunState::Starting, "Phone".into(), tx);
        let entry = super::super::with_kept_copies(&core, "d", entry);
        assert_eq!(entry.db_copies.len(), 1);
        assert!(c_dir.exists());
        drop(entry);
        assert!(!c_dir.exists());
    }

    #[test]
    fn delete_retries_on_sharing_violation() {
        let busy = || std::io::Error::from_raw_os_error(32);
        let mut calls = 0;
        let r = remove_with_retry(
            Path::new("x"),
            |_| {
                calls += 1;
                if calls <= 2 { Err(busy()) } else { Ok(()) }
            },
            5,
            Duration::ZERO,
        );
        assert!(r.is_ok());
        assert_eq!(calls, 3);
        // Gives up after the last try and returns that error.
        let mut calls = 0;
        let r = remove_with_retry(
            Path::new("x"),
            |_| {
                calls += 1;
                Err(busy())
            },
            3,
            Duration::ZERO,
        );
        assert!(r.is_err());
        assert_eq!(calls, 3);
        // Other errors (a denied access too) fail at once, without a pause.
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let mut calls = 0;
            let start = std::time::Instant::now();
            let r = remove_with_retry(
                Path::new("x"),
                |_| {
                    calls += 1;
                    Err(std::io::Error::from(kind))
                },
                5,
                Duration::from_secs(30),
            );
            assert!(r.is_err());
            assert_eq!(calls, 1, "{kind:?}");
            assert!(start.elapsed() < Duration::from_secs(5), "{kind:?} slept");
        }
    }
    // ---- The edit copy ----

    const REMOTE: &str = "/data/data/com.x/databases/a.db";

    /// `dumpsys package com.x` for an ordinary app.
    const PLAIN_APP: &str =
        "Packages:\n  Package [com.x] (abc):\n    userId=10123\n    pkgFlags=[ HAS_CODE ]\n";

    fn dumpsys(out: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'dumpsys' 'package' 'com.x'\"*", out)
    }

    fn force_stop() -> AdbRule {
        AdbRule::ok("*\"'am' 'force-stop'\"*", "")
    }

    /// The running check, answering by `shell`.
    fn running_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'set -f;\"*", "").then(shell)
    }

    fn says(state: &str) -> String {
        format!("printf '{state}\\n'; {}", print_arg(0))
    }

    /// An edit copy's read of `file` (the pinned script; its markers are
    /// `ok` 3 from the end, `not regular` 2, `missing` 1, `moved` last).
    fn e_rule(file: &str, shell: &str) -> AdbRule {
        AdbRule::ok(
            &format!("*exec-out*\"'sh' '-c' 'if cd -P\"*\"'{file}' \"*"),
            "",
        )
        .then(shell)
    }

    fn e_ok(file: &str, body: &str) -> AdbRule {
        e_rule(file, &format!("{body}; {}", print_arg(3)))
    }

    fn e_missing(file: &str) -> AdbRule {
        e_rule(file, &print_arg(1))
    }

    fn e_not_regular(file: &str) -> AdbRule {
        e_rule(file, &print_arg(2))
    }

    fn e_moved(file: &str) -> AdbRule {
        e_rule(file, &print_arg(0))
    }

    /// No `-wal` and no `-journal`, and the main file `body` prints.
    fn e_main_only(body: &str) -> [AdbRule; 3] {
        [
            e_missing("a.db-journal"),
            e_missing("a.db-wal"),
            e_ok("a.db", body),
        ]
    }

    /// Where the resolve script finds the database: `answer` before its
    /// marker (the last argument).
    fn resolve_rule(answer: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'cd -P\"*", "")
            .then(&format!("printf '{answer}'; {}", print_arg(0)))
    }

    /// The real folder of `/data/data/com.x/databases`, owned by app id
    /// 10123 for user 0.
    const RESOLVED_DIR: &str = "/data/user/0/com.x/databases";

    fn resolved_ok() -> AdbRule {
        resolve_rule(&format!("D\\n10123\\n{RESOLVED_DIR}"))
    }

    /// An ordinary app that stays stopped, with these file rules (the
    /// `-journal`'s before the `-wal`'s, whose glob also matches it).
    fn edit_rules(files: &[AdbRule]) -> Vec<AdbRule> {
        let mut rules = vec![
            dumpsys(PLAIN_APP),
            force_stop(),
            running_rule(&says("stopped")),
            resolved_ok(),
        ];
        rules.extend_from_slice(files);
        rules
    }

    fn plenty(_: &Path) -> std::io::Result<u64> {
        Ok(u64::MAX)
    }

    fn no_room(_: &Path) -> std::io::Result<u64> {
        Ok(aemu_platform::MIN_FREE_DISK)
    }

    async fn edit(
        t: &Target,
        root: &Path,
        free: FreeSpace,
    ) -> Result<(DbCopy, DbEditCopy), UserError> {
        copy_for_edit(t, REMOTE, 9, root, DB_COPY_CAP, IDLE, free).await
    }

    /// The logged words with their device quotes taken off.
    fn words_of(log: &Path) -> Vec<String> {
        argv(log)
            .iter()
            .map(|w| w.trim_matches('\'').to_owned())
            .collect()
    }

    fn sha(bytes: &[u8]) -> String {
        crate::sha256_hex(bytes)
    }

    /// The copy's own folder (`db-<hex>`).
    fn top(copy: &DbCopy) -> PathBuf {
        copy.file()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[tokio::test]
    async fn edit_copy_stops_the_app_first() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(tmp.path(), &edit_rules(&e_main_only("printf main")));
        let (_copy, edit) = edit(&t, &root, plenty).await.expect("copied");
        assert_eq!(edit.request, 9);
        assert_eq!(edit.remote, REMOTE);
        assert_eq!(
            edit.owner,
            DbOwner {
                package: "com.x".into(),
                user: 0
            }
        );
        let words = words_of(&log);
        let stop = words
            .iter()
            .position(|w| w == "force-stop")
            .expect("force-stop sent");
        assert_eq!(
            words[stop - 1..stop + 4],
            ["am", "force-stop", "--user", "0", "com.x"]
        );
        let first_read = words
            .iter()
            .position(|w| w.starts_with("if cd -P"))
            .expect("the database read");
        assert!(stop < first_read, "{words:?}");
        let dump = words
            .iter()
            .position(|w| w == "dumpsys")
            .expect("facts read");
        assert!(dump < stop, "the facts come first: {words:?}");
        // The path is proven after the stop, and read as resolved.
        let resolve = words
            .iter()
            .position(|w| w.starts_with("cd -P"))
            .expect("resolved");
        assert!(stop < resolve && resolve < first_read, "{words:?}");
        // The read is pinned to the resolved folder, the file and its uid.
        assert_eq!(
            words[first_read + 2..first_read + 5],
            [RESOLVED_DIR, "a.db", "10123"]
        );
        assert_eq!(edit.resolved, format!("{RESOLVED_DIR}/a.db"));
        // Checked again after the copy: two running checks in all.
        assert_eq!(
            words.iter().filter(|w| w.starts_with("set -f;")).count(),
            2,
            "{words:?}"
        );
    }

    #[tokio::test]
    async fn edit_copy_takes_the_wal_and_hashes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &edit_rules(&[
                e_missing("a.db-journal"),
                e_ok("a.db-wal", "printf walbytes"),
                e_ok("a.db", "printf main"),
            ]),
        );
        let (copy, edit) = edit(&t, &root, plenty).await.expect("copied");
        let dir = top(&copy);
        assert_eq!(edit.paths.work, dir.join("work").join("a.db"));
        assert_eq!(edit.paths.baseline, dir.join("base").join("a.db"));
        assert_eq!(edit.paths.values, dir.join("values"));
        assert_eq!(copy.file(), edit.paths.work);
        for side in ["work", "base"] {
            let d = dir.join(side);
            assert_eq!(std::fs::read(d.join("a.db")).unwrap(), b"main", "{side}");
            assert_eq!(
                std::fs::read(d.join("a.db-wal")).unwrap(),
                b"walbytes",
                "{side}"
            );
            assert!(!d.join("a.db-journal").exists(), "{side}");
        }
        assert!(edit.paths.values.is_dir());
        assert_eq!(
            edit.baseline,
            DbHashes {
                main: sha(b"main"),
                wal: Some(sha(b"walbytes")),
                journal: None,
            }
        );
        assert_eq!(edit.note, None);
        let text = argv(&log).join(" ");
        assert!(text.contains("a.db-wal"), "{text}");
        assert!(text.contains("a.db-journal"), "{text}");
        assert!(!text.contains("-shm"), "{text}");
        drop(copy);
        assert!(!dir.exists(), "dropping the copy removes the whole folder");
    }

    #[tokio::test]
    async fn edit_copy_takes_the_journal_and_hashes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &edit_rules(&[
                e_ok("a.db-journal", "printf jbytes"),
                e_missing("a.db-wal"),
                e_ok("a.db", "printf main"),
            ]),
        );
        let (copy, edit) = edit(&t, &root, plenty).await.expect("copied");
        let dir = top(&copy);
        for side in ["work", "base"] {
            let d = dir.join(side);
            assert_eq!(std::fs::read(d.join("a.db")).unwrap(), b"main", "{side}");
            assert_eq!(
                std::fs::read(d.join("a.db-journal")).unwrap(),
                b"jbytes",
                "{side}"
            );
            assert!(!d.join("a.db-wal").exists(), "{side}");
        }
        assert_eq!(
            edit.baseline,
            DbHashes {
                main: sha(b"main"),
                wal: None,
                journal: Some(sha(b"jbytes")),
            }
        );
        assert_eq!(edit.note.as_deref(), Some(JOURNAL_COPIED));
        assert!(!argv(&log).join(" ").contains("-shm"));
    }

    #[tokio::test]
    async fn a_wal_or_journal_that_cannot_be_copied_refuses_the_edit() {
        for files in [
            vec![
                e_missing("a.db-journal"),
                e_not_regular("a.db-wal"),
                e_ok("a.db", "printf main"),
            ],
            vec![
                e_missing("a.db-journal"),
                e_rule("a.db-wal", "printf 'cat: denied'"),
                e_ok("a.db", "printf main"),
            ],
            vec![
                e_not_regular("a.db-journal"),
                e_missing("a.db-wal"),
                e_ok("a.db", "printf main"),
            ],
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("tmp");
            let (t, _) = target_with(tmp.path(), &edit_rules(&files));
            let e = edit(&t, &root, plenty).await.expect_err("no partial copy");
            assert!(e.title.contains("a.db"), "{e:?}");
            assert_eq!(copy_dirs(&root), Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn an_app_that_starts_during_the_copy_discards_it() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let flag = tmp.path().join("checked");
        // Stopped at the first check, running at every later one.
        let check = format!(
            "if [ -e '{f}' ]; then printf 'running\\n'; else touch '{f}'; printf 'stopped\\n'; fi; {}",
            print_arg(0),
            f = flag.display()
        );
        let (t, _) = target_with(
            tmp.path(),
            &[
                dumpsys(PLAIN_APP),
                force_stop(),
                running_rule(&check),
                resolved_ok(),
                e_missing("a.db-journal"),
                e_missing("a.db-wal"),
                e_ok("a.db", "printf main"),
            ],
        );
        let e = edit(&t, &root, plenty).await.expect_err("discarded");
        assert_eq!(
            e.title,
            "com.x started again while it was copied. Try again."
        );
        assert_eq!(
            copy_dirs(&root),
            Vec::<String>::new(),
            "no db-* folder left"
        );
    }

    #[tokio::test]
    async fn an_app_that_keeps_running_is_stopped_twice_then_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &[
                dumpsys(PLAIN_APP),
                force_stop(),
                running_rule(&says("running")),
                e_ok("a.db", "printf main"),
            ],
        );
        let e = edit(&t, &root, plenty).await.expect_err("refused");
        assert_eq!(e.title, "com.x keeps running");
        assert_eq!(e.next_step, "Close it on the device and try again.");
        let words = words_of(&log);
        assert_eq!(
            words.iter().filter(|w| *w == "force-stop").count(),
            2,
            "{words:?}"
        );
        assert!(
            !words.iter().any(|w| w.starts_with("if cd -P")),
            "nothing is read"
        );
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
    }

    #[tokio::test]
    async fn persistent_or_shared_apps_are_refused() {
        for (dump, says) in [
            (
                "  Package [com.x] (1):\n    userId=10001\n    pkgFlags=[ SYSTEM PERSISTENT ]\n",
                "persistent",
            ),
            (
                "  Package [com.x] (1):\n    userId=1000\n    sharedUser=SharedUserSetting{a android.uid.system/1000}\n",
                "shares",
            ),
            ("Unable to find package: com.x\n", "isn't installed"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("tmp");
            let mut rules = edit_rules(&e_main_only("printf main"));
            rules[0] = dumpsys(dump);
            let (t, log) = target_with(tmp.path(), &rules);
            let e = edit(&t, &root, plenty).await.expect_err("refused");
            let text = format!("{} {}", e.title, e.next_step);
            assert!(text.contains(says), "{says}: {e:?}");
            let words = words_of(&log);
            assert!(!words.iter().any(|w| w == "force-stop"), "{words:?}");
            assert!(
                !words.iter().any(|w| w.starts_with("if cd -P")),
                "{words:?}"
            );
            assert_eq!(copy_dirs(&root), Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn a_cut_package_dump_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let mut rules = edit_rules(&[]);
        rules[0] = dumpsys(PLAIN_APP).then(&format!(
            "head -c {} /dev/zero | tr '\\0' ' '",
            super::super::dbowner::MAX_OWNER_DUMP
        ));
        let (t, log) = target_with(tmp.path(), &rules);
        let e = edit(&t, &root, plenty).await.expect_err("refused");
        assert!(e.title.contains("com.x"), "{e:?}");
        assert!(!words_of(&log).iter().any(|w| w == "force-stop"));
    }

    #[tokio::test]
    async fn paths_outside_an_app_folder_are_refused_before_adb() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (mut t, log) = target_with(tmp.path(), &[]);
        let e = copy_for_edit(&t, "/sdcard/a.db", 1, &root, DB_COPY_CAP, IDLE, plenty)
            .await
            .expect_err("refused");
        assert_eq!(e.next_step, super::super::dbowner::NO_OWNER);
        t.root = false;
        let path = "/data/user_de/0/com.x/databases/a.db";
        let e = copy_for_edit(&t, path, 1, &root, DB_COPY_CAP, IDLE, plenty)
            .await
            .expect_err("refused");
        assert_eq!(e.next_step, super::super::dbowner::EDIT_NEEDS_ROOT);
        assert!(argv(&log).is_empty());
    }

    /// The edit copy with the resolve script answering `answer`, for the
    /// database at `remote` (app id 10123).
    async fn edit_resolving(
        remote: &str,
        answer: &str,
    ) -> (
        Result<(DbCopy, DbEditCopy), UserError>,
        Vec<String>,
        PathBuf,
        tempfile::TempDir,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &[
                dumpsys(PLAIN_APP),
                force_stop(),
                running_rule(&says("stopped")),
                resolve_rule(answer),
                e_missing("a.db-journal"),
                e_missing("a.db-wal"),
                e_ok("a.db", "printf main"),
            ],
        );
        let r = copy_for_edit(&t, remote, 3, &root, DB_COPY_CAP, IDLE, plenty).await;
        (r, words_of(&log), root, tmp)
    }

    #[tokio::test]
    async fn link_in_path_to_another_app_is_refused() {
        // `databases` is a link into another app's folder.
        let (r, words, root, _tmp) =
            edit_resolving(REMOTE, "D\\n10123\\n/data/user/0/com.victim/databases").await;
        let e = r.expect_err("refused");
        assert_eq!(
            e.next_step,
            "This database is reached through a link; open it from /data/user/0/com.victim/databases/a.db."
        );
        assert!(
            !words.iter().any(|w| w.starts_with("if cd -P")),
            "{words:?}"
        );
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        // The file itself is a link.
        let (r, words, root, _tmp) =
            edit_resolving(REMOTE, "L\\n/data/user/0/com.victim/databases/x.db").await;
        let e = r.expect_err("refused");
        assert_eq!(
            e.next_step,
            "This database is reached through a link; open it from /data/user/0/com.victim/databases/x.db."
        );
        assert!(
            !words.iter().any(|w| w.starts_with("if cd -P")),
            "{words:?}"
        );
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        // The same app, another user's folder.
        let (r, _, _, _tmp) =
            edit_resolving(REMOTE, "D\\n10123\\n/data/user/10/com.x/databases").await;
        assert!(r.expect_err("refused").next_step.contains("through a link"));
        // No answer: refused, never read.
        let (r, words, _, _tmp) = edit_resolving(REMOTE, "cd: no such folder").await;
        assert!(r.is_err());
        assert!(
            !words.iter().any(|w| w.starts_with("if cd -P")),
            "{words:?}"
        );
    }

    #[tokio::test]
    async fn file_owned_by_other_uid_is_refused() {
        let (r, words, root, _tmp) =
            edit_resolving(REMOTE, &format!("D\\n10999\\n{RESOLVED_DIR}")).await;
        let e = r.expect_err("refused");
        assert_eq!(e.next_step, "This database isn't owned by com.x.");
        assert!(
            !words.iter().any(|w| w.starts_with("if cd -P")),
            "{words:?}"
        );
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        // Root's file in the app's folder too.
        let (r, _, _, _tmp) = edit_resolving(REMOTE, &format!("D\\n0\\n{RESOLVED_DIR}")).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn a_secondary_users_database_needs_that_users_uid() {
        let remote = "/data/user/10/com.x/databases/a.db";
        let dir = "/data/user/10/com.x/databases";
        let (r, words, _, _tmp) = edit_resolving(remote, &format!("D\\n1010123\\n{dir}")).await;
        let (_copy, edit) = r.expect("user 10's uid");
        assert_eq!(edit.owner.user, 10);
        assert_eq!(edit.resolved, format!("{dir}/a.db"));
        let stop = words.iter().position(|w| w == "force-stop").unwrap();
        assert_eq!(words[stop + 1..stop + 3], ["--user", "10"]);
        let (r, _, _, _tmp) = edit_resolving(remote, &format!("D\\n10123\\n{dir}")).await;
        assert_eq!(
            r.expect_err("user 0's uid").next_step,
            "This database isn't owned by com.x."
        );
    }

    #[tokio::test]
    async fn a_read_that_finds_the_file_swapped_or_moved_refuses_the_edit() {
        for files in [
            // The main file became a link after the resolve.
            vec![
                e_missing("a.db-journal"),
                e_missing("a.db-wal"),
                e_not_regular("a.db"),
            ],
            // The folder or the owner changed.
            vec![
                e_missing("a.db-journal"),
                e_missing("a.db-wal"),
                e_moved("a.db"),
            ],
            vec![
                e_missing("a.db-journal"),
                e_moved("a.db-wal"),
                e_ok("a.db", "printf main"),
            ],
            vec![
                e_moved("a.db-journal"),
                e_missing("a.db-wal"),
                e_ok("a.db", "printf main"),
            ],
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("tmp");
            let (t, _) = target_with(tmp.path(), &edit_rules(&files));
            let e = edit(&t, &root, plenty).await.expect_err("refused");
            assert!(e.title.contains("a.db"), "{e:?}");
            assert_eq!(copy_dirs(&root), Vec::<String>::new());
        }
        // The moved answer says so.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &edit_rules(&[
                e_missing("a.db-journal"),
                e_missing("a.db-wal"),
                e_moved("a.db"),
            ]),
        );
        let e = edit(&t, &root, plenty).await.expect_err("refused");
        assert_eq!(e.title, "a.db changed while it was copied");
    }

    #[tokio::test]
    async fn too_little_space_for_the_baseline_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &edit_rules(&e_main_only("printf main")));
        let e = edit(&t, &root, no_room).await.expect_err("no room");
        assert!(e.next_step.contains("disk space"), "{e:?}");
        assert_eq!(
            copy_dirs(&root),
            Vec::<String>::new(),
            "no base/ left behind"
        );
    }

    #[tokio::test]
    async fn edit_copy_folders_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &edit_rules(&[
                e_ok("a.db-journal", "printf j"),
                e_ok("a.db-wal", "printf w"),
                e_ok("a.db", "printf main"),
            ]),
        );
        let (copy, edit) = edit(&t, &root, plenty).await.expect("copied");
        let dir = top(&copy);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert!(
            dir.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("db-")
        );
        for d in [
            dir.clone(),
            dir.join("work"),
            dir.join("base"),
            edit.paths.values.clone(),
        ] {
            assert_eq!(mode(&d), 0o700, "{}", d.display());
        }
        for side in ["work", "base"] {
            for f in ["a.db", "a.db-wal", "a.db-journal"] {
                let p = dir.join(side).join(f);
                assert_eq!(mode(&p), 0o600, "{}", p.display());
            }
        }
    }
    #[tokio::test]
    async fn edit_copy_folders_and_baseline_are_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &edit_rules(&[
                e_ok("a.db-journal", "printf j"),
                e_ok("a.db-wal", "printf w"),
                e_ok("a.db", "printf main"),
            ]),
        );
        let (copy, edit) = edit(&t, &root, plenty).await.expect("copied");
        let dir = top(&copy);
        // The checks the platform makes (on Windows the protected DACL),
        // through the open folder or file.
        let owner_only =
            |p: &Path| aemu_platform::is_owner_only(&std::fs::File::open(p).unwrap()).unwrap();
        for d in [
            root.clone(),
            dir.clone(),
            dir.join("work"),
            dir.join("base"),
            edit.paths.values.clone(),
        ] {
            assert!(owner_only(&d), "{}", d.display());
        }
        for side in ["work", "base"] {
            for f in ["a.db", "a.db-wal", "a.db-journal"] {
                let p = dir.join(side).join(f);
                assert!(owner_only(&p), "{}", p.display());
            }
        }
        // The baseline holds the working files' bytes.
        assert_eq!(std::fs::read(&edit.paths.baseline).unwrap(), b"main");
        assert_eq!(
            std::fs::read(beside(&edit.paths.baseline, "-wal")).unwrap(),
            b"w"
        );
    }

    #[test]
    fn undo_min_free_equals_min_free_disk() {
        assert_eq!(aemu_sqlite::UNDO_MIN_FREE, aemu_platform::MIN_FREE_DISK);
    }

    #[test]
    fn copy_state_is_unknown_only_after_a_given_up_edit_or_a_failed_swap() {
        use aemu_sqlite::{
            ABANDONED_MESSAGE, DbReply, REOPEN_FAILED, STOPPED_MESSAGE, SWAP_FAILED, SqlError,
            WORKER_STOPPED,
        };
        fn other<T>(m: &str) -> Result<T, SqlError> {
            Err(SqlError::Other(m.into()))
        }
        for m in [ABANDONED_MESSAGE, STOPPED_MESSAGE, WORKER_STOPPED] {
            assert!(copy_state_unknown(&DbReply::Changed(other(m))), "{m}");
            assert!(copy_state_unknown(&DbReply::Executed(other(m))), "{m}");
            assert!(copy_state_unknown(&DbReply::Rebuilt(other(m))), "{m}");
            // A read that was given up changed nothing.
            assert!(!copy_state_unknown(&DbReply::RowsPage(other(m))), "{m}");
            assert!(!copy_state_unknown(&DbReply::Rows(other(m))), "{m}");
        }
        for m in [SWAP_FAILED, REOPEN_FAILED] {
            assert!(copy_state_unknown(&DbReply::Rebuilt(other(m))), "{m}");
            assert!(copy_state_unknown(&DbReply::Changed(other(m))), "{m}");
        }
        // Rolled back: the copy is as it was.
        for e in [
            SqlError::Timeout,
            SqlError::Other("The query was cancelled.".into()),
            SqlError::Denied("no".into()),
            SqlError::Syntax("near x".into()),
        ] {
            assert!(!copy_state_unknown(&DbReply::Changed(Err(e.clone()))));
            assert!(!copy_state_unknown(&DbReply::Executed(Err(e.clone()))));
            assert!(!copy_state_unknown(&DbReply::Rebuilt(Err(e))));
        }
        assert!(!copy_state_unknown(&DbReply::Rebuilt(Ok(
            aemu_sqlite::RebuildOutcome::Done
        ))));
    }

    /// A copy folder with an Export database snapshot in it.
    fn exported() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("db-0123456789abcdef");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("app.db"), b"the copy").unwrap();
        let snapshot = dir.join("export-1.db");
        std::fs::write(&snapshot, b"SQLite format 3\0snapshot").unwrap();
        (root, dir, snapshot)
    }

    #[test]
    fn export_database_file_only_takes_a_copy_folder_file() {
        let (root, dir, snapshot) = exported();
        let out = tempfile::tempdir().unwrap();
        let dest = out.path().join("mine.db");
        let dirs = [dir.clone()];
        // Outside every copy folder of the device.
        let elsewhere = root.path().join("export-1.db");
        std::fs::write(&elsewhere, b"x").unwrap();
        assert!(publish_export(&dirs, &elsewhere, &dest).is_err());
        assert!(publish_export(&[], &snapshot, &dest).is_err());
        // The copy itself, a folder below and other names are refused.
        assert!(publish_export(&dirs, &dir.join("app.db"), &dest).is_err());
        std::fs::create_dir(dir.join("work")).unwrap();
        let below = dir.join("work").join("export-1.db");
        std::fs::write(&below, b"x").unwrap();
        assert!(publish_export(&dirs, &below, &dest).is_err());
        assert!(publish_export(&dirs, &dir.join("export-x.db"), &dest).is_err());
        assert!(publish_export(&dirs, &dir.join("export-1.db-wal"), &dest).is_err());
        // A link named like a snapshot.
        let link = dir.join("export-2.db");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert!(publish_export(&dirs, &link, &dest).is_err());
        // A relative destination.
        assert!(publish_export(&dirs, &snapshot, Path::new("mine.db")).is_err());
        assert!(!dest.exists(), "nothing was written");
        // The snapshot: published, and gone from the copy folder.
        let written = publish_export(&dirs, &snapshot, &dest).unwrap();
        assert_eq!(written, dest);
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            b"SQLite format 3\0snapshot".to_vec()
        );
        assert!(!snapshot.exists());
        assert!(dir.join("app.db").exists(), "the copy stays");
    }

    #[test]
    fn export_database_file_never_overwrites() {
        let (_root, dir, snapshot) = exported();
        let out = tempfile::tempdir().unwrap();
        let dest = out.path().join("mine.db");
        std::fs::write(&dest, b"old").unwrap();
        let written = publish_export(&[dir], &snapshot, &dest).unwrap();
        assert_eq!(written, out.path().join("mine (2).db"));
        assert_eq!(std::fs::read(&dest).unwrap(), b"old".to_vec());
        assert_eq!(
            std::fs::read(&written).unwrap(),
            b"SQLite format 3\0snapshot".to_vec()
        );
    }
}
