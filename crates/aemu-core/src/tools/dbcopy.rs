//! The private copy a device database is opened from. The file (and its
//! `-wal`, never the device's `-shm`) is read through the access that fits
//! the path by one device script each, which checks that it is a regular
//! file and `cat`s it in the same run, into a fresh folder
//! `<data>/tmp/db-<random>/` that only the owner can read; a read that gets
//! no data for [`DB_IDLE`] is given up. The copy is what SQLite opens, read-only; the device's
//! file is never touched. Copies are dropped when the database closes, on
//! `CloseAll`, when the device stops, and by a sweep at the next start.

use super::access::DataAccess;
use super::dbowner::{
    DbEditCopy, DbHashes, NO_OWNER, check_owner, db_edit_block, db_owner, file_sha256,
    resolve_owned, running_or_error, stop_owner,
};
use super::files::{
    bad_path, create_private_dir, fresh_marker, make_private, new_private_dir, strip_marker,
};
use super::{Target, ToolUpdate, target};
use crate::media::safe_file_name;
use crate::state::{SharedCore, not_running, uerr};
use aemu_adb::{AdbError, TransferLimits, validate_remote_path};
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
const DB_IDLE: Duration = Duration::from_secs(30);

/// The device script that reads the database file, checking and reading in
/// one go so nothing can change between the two: `$1` is the path, `$2` the
/// marker printed after a successful `cat`, `$3` the one printed (alone)
/// when the path isn't a regular file (`$0` is the placeholder `sh`).
const DB_MAIN_SCRIPT: &str =
    r#"if [ -f "$1" ]; then cat -- "$1" && printf %s "$2"; else printf %s "$3"; fi"#;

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
}

impl DbCopy {
    /// The copied database file.
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }
}

impl Drop for DbCopy {
    fn drop(&mut self) {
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

/// The `exec-out` arguments of a part's script (see [`DB_MAIN_SCRIPT`],
/// [`DB_WAL_SCRIPT`]); the main file's script has no `missing` marker.
fn fetch_args<'a>(
    part: Part,
    remote: &'a str,
    ok: &'a str,
    not_regular: &'a str,
    missing: &'a str,
) -> Vec<&'a str> {
    let mut call = vec!["sh", "-c"];
    match part {
        Part::Main => call.extend([DB_MAIN_SCRIPT, "sh", remote, ok, not_regular]),
        // The `-journal` is read like the `-wal`.
        Part::Wal | Part::Journal => {
            call.extend([DB_WAL_SCRIPT, "sh", remote, ok, not_regular, missing])
        }
    }
    call
}

/// How one file's copy ended, when it didn't succeed.
enum Fetch {
    /// Over the room left: nothing is kept.
    TooBig,
    /// The device said the path isn't a regular file.
    NotRegular,
    /// The device said there is no such file (asked only for the `-wal`).
    Missing,
    Failed(UserError),
}

/// Which file a fetch reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Main,
    Wal,
    Journal,
}

/// Runs the part's script (see [`DB_MAIN_SCRIPT`], [`DB_WAL_SCRIPT`]) on `remote` as
/// `access` into `dest`, at most `room` bytes, giving up after `idle`
/// without data. The success marker must end the stream, or what came is
/// the device's error text; a stream that is exactly one of the other
/// markers is that answer. `dest` is removed unless the copy succeeded.
/// Returns the size.
#[allow(clippy::too_many_arguments)]
async fn fetch(
    t: &Target,
    access: &DataAccess,
    part: Part,
    remote: &str,
    dest: &Path,
    room: u64,
    idle: Duration,
    name: &str,
) -> Result<u64, Fetch> {
    let (ok, not_regular, missing) = (fresh_marker(), fresh_marker(), fresh_marker());
    let call = fetch_args(part, remote, &ok, &not_regular, &missing);
    let argv = access.wrap(&call);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let limits = TransferLimits {
        max_bytes: room.saturating_add(ok.len() as u64),
        min_free: TransferLimits::DEFAULT.min_free,
        idle: Some(idle),
    };
    let written = t
        .adb
        .exec_out_to_file_counted(&t.serial, &args, dest, limits, &t.progress)
        .await
        .map_err(|e| match e {
            AdbError::TooLarge { .. } => Fetch::TooBig,
            e => Fetch::Failed(copy_error(name, &e)),
        })?;
    // The other answers are short: only a file of exactly that size is read.
    let answer = |marker: &str| {
        written == marker.len() as u64 && std::fs::read(dest).is_ok_and(|b| b == marker.as_bytes())
    };
    let other = if answer(&not_regular) {
        Some(Fetch::NotRegular)
    } else if part != Part::Main && answer(&missing) {
        Some(Fetch::Missing)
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
    match create_private_dir(root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(save_failed(e)),
    }
    let dir =
        new_private_dir(root, &format!("{DIR_PREFIX}{}", fresh_marker())).map_err(save_failed)?;
    // From here on, any way out but success removes the folder.
    let copy = DbCopy {
        file: dir.join(&name),
        dir,
    };
    let fetched = fetch(t, &access, Part::Main, remote, &copy.file, cap, idle, &name).await;
    let size = match fetched {
        Ok(n) => n,
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular | Fetch::Missing) => {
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
        &remote_wal,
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
        Err(Fetch::NotRegular) => Some(WAL_NOT_REGULAR.to_owned()),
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
    let save_failed = |e: std::io::Error| {
        uerr(
            "Couldn't make a private copy of the database",
            "Check that the app's data folder is writable.",
            e.to_string(),
        )
    };
    match create_private_dir(root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(save_failed(e)),
    }
    let dir =
        new_private_dir(root, &format!("{DIR_PREFIX}{}", fresh_marker())).map_err(save_failed)?;
    let paths = EditPaths {
        work: dir.join(WORK_DIR).join(&name),
        baseline: dir.join(BASE_DIR).join(&name),
        values: dir.join(VALUES_DIR),
    };
    // From here on, any way out but success removes the whole folder.
    let copy = DbCopy {
        file: paths.work.clone(),
        dir: dir.clone(),
    };
    create_private_dir(&dir.join(WORK_DIR)).map_err(save_failed)?;
    let size = match fetch(t, &access, Part::Main, remote, &copy.file, cap, idle, &name).await {
        Ok(n) => n,
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular | Fetch::Missing) => {
            return Err(uerr(
                format!("{name} can't be opened as a database"),
                "Only a regular file can be opened as a database.",
                "",
            ));
        }
        Err(Fetch::Failed(e)) => return Err(e),
    };
    let mut total = size;
    let mut present = Vec::new();
    for (part, suffix) in [(Part::Wal, "-wal"), (Part::Journal, "-journal")] {
        let local = beside(&copy.file, suffix);
        let room = cap.saturating_sub(total);
        let side = format!("{remote}{suffix}");
        match fetch(t, &access, part, &side, &local, room, idle, &name).await {
            Ok(n) => {
                total = total.saturating_add(n);
                present.push(suffix);
            }
            Err(Fetch::Missing) => {}
            Err(Fetch::TooBig) => return Err(too_big(cap)),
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

/// The edit copy's folders: the working files, the pristine baseline and
/// the stored change values.
const WORK_DIR: &str = "work";
const BASE_DIR: &str = "base";
const VALUES_DIR: &str = "values";

/// `path` with `suffix` added to its file name (`a.db` → `a.db-wal`), where
/// SQLite looks for it.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Copies the working files to `base/`, makes `values/`, makes the whole
/// folder owner-only and hashes the baseline. Blocking.
fn make_baseline(dir: &Path, paths: &EditPaths, suffixes: &[&str]) -> std::io::Result<DbHashes> {
    create_private_dir(&dir.join(BASE_DIR))?;
    std::fs::copy(&paths.work, &paths.baseline)?;
    for suffix in suffixes {
        std::fs::copy(beside(&paths.work, suffix), beside(&paths.baseline, suffix))?;
    }
    create_private_dir(&paths.values)?;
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
        assert_eq!(run(&fetch_args(Part::Main, db, "OK", "NR", "MS")), "DATAOK");
        assert_eq!(run(&fetch_args(Part::Wal, &wal, "OK", "NR", "MS")), "MS");
        let folder = dir.path().to_str().unwrap();
        assert_eq!(run(&fetch_args(Part::Main, folder, "OK", "NR", "MS")), "NR");
        assert_eq!(run(&fetch_args(Part::Wal, folder, "OK", "NR", "MS")), "NR");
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

    /// The `-journal`'s script (the `-wal`'s form, its own path).
    fn journal_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -L\"*\"a.db-journal'\"*", "").then(shell)
    }

    fn journal_ok(body: &str) -> AdbRule {
        journal_rule(&format!("{body}; {}", print_arg(2)))
    }

    fn no_journal() -> AdbRule {
        journal_rule(&print_arg(0))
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
        let (t, log) = target_with(
            tmp.path(),
            &edit_rules(&[no_journal(), no_wal(), main_ok("printf main")]),
        );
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
            .position(|w| w.starts_with("if [ -f"))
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
        assert_eq!(words[first_read + 2], format!("{RESOLVED_DIR}/a.db"));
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
                no_journal(),
                wal_ok("printf walbytes"),
                main_ok("printf main"),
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
                journal_ok("printf jbytes"),
                no_wal(),
                main_ok("printf main"),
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
                no_journal(),
                wal_rule(&print_arg(1)),
                main_ok("printf main"),
            ],
            vec![
                no_journal(),
                wal_rule("printf 'cat: denied'"),
                main_ok("printf main"),
            ],
            vec![
                journal_rule(&print_arg(1)),
                no_wal(),
                main_ok("printf main"),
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
                no_journal(),
                no_wal(),
                main_ok("printf main"),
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
                main_ok("printf main"),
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
            !words.iter().any(|w| w.starts_with("if [ -f")),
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
            let mut rules = edit_rules(&[no_journal(), no_wal(), main_ok("printf main")]);
            rules[0] = dumpsys(dump);
            let (t, log) = target_with(tmp.path(), &rules);
            let e = edit(&t, &root, plenty).await.expect_err("refused");
            let text = format!("{} {}", e.title, e.next_step);
            assert!(text.contains(says), "{says}: {e:?}");
            let words = words_of(&log);
            assert!(!words.iter().any(|w| w == "force-stop"), "{words:?}");
            assert!(!words.iter().any(|w| w.starts_with("if [")), "{words:?}");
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
                no_journal(),
                no_wal(),
                main_ok("printf main"),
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
        assert!(!words.iter().any(|w| w.starts_with("if [")), "{words:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        // The file itself is a link.
        let (r, words, root, _tmp) =
            edit_resolving(REMOTE, "L\\n/data/user/0/com.victim/databases/x.db").await;
        let e = r.expect_err("refused");
        assert_eq!(
            e.next_step,
            "This database is reached through a link; open it from /data/user/0/com.victim/databases/x.db."
        );
        assert!(!words.iter().any(|w| w.starts_with("if [")), "{words:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        // The same app, another user's folder.
        let (r, _, _, _tmp) =
            edit_resolving(REMOTE, "D\\n10123\\n/data/user/10/com.x/databases").await;
        assert!(r.expect_err("refused").next_step.contains("through a link"));
        // No answer: refused, never read.
        let (r, words, _, _tmp) = edit_resolving(REMOTE, "cd: no such folder").await;
        assert!(r.is_err());
        assert!(!words.iter().any(|w| w.starts_with("if [")), "{words:?}");
    }

    #[tokio::test]
    async fn file_owned_by_other_uid_is_refused() {
        let (r, words, root, _tmp) =
            edit_resolving(REMOTE, &format!("D\\n10999\\n{RESOLVED_DIR}")).await;
        let e = r.expect_err("refused");
        assert_eq!(e.next_step, "This database isn't owned by com.x.");
        assert!(!words.iter().any(|w| w.starts_with("if [")), "{words:?}");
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
    async fn too_little_space_for_the_baseline_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &edit_rules(&[no_journal(), no_wal(), main_ok("printf main")]),
        );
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
                journal_ok("printf j"),
                wal_ok("printf w"),
                main_ok("printf main"),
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
}
