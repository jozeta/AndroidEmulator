//! Saving an edited database back to the device (spec call 10), and
//! writing a database backup's parts back ([`write_parts`], for the
//! automatic restore here and Restore, [`restore_database_on`], which
//! follows the same order with the backup's parts in place of the copy).
//!
//! The order never changes:
//! 1. the request is checked: a plain path, `local` the working file
//!    (`work/<name>`) of one of this device's edit copies taken of that
//!    path, with no `-wal` or `-journal` beside it ([`CHECK_AGAIN`]); the
//!    copy's save lock is taken (a Close is refused until the save ends;
//!    a copy that goes anyway cancels the save before its write);
//! 2. the owner is read again (`dumpsys`, its uid) and stopped, and the
//!    path proven on the device again (`resolve_owned`): the copy's resolved
//!    path is never trusted alone; one save per resolved path too;
//! 3. the device's main file, `-wal` and `-journal` are hashed
//!    ([`DB_HASHES_SCRIPT`]) and compared with the copy's baseline (a
//!    conflict unless the user chose Overwrite anyway; a part that isn't a
//!    regular file refuses either way);
//! 4. the present parts are backed up as one record, which must hash to
//!    what was compared (never a save without a backup; one that doesn't
//!    fit refuses);
//! 5. a snapshot of the working file, which must hash to the bytes the
//!    save preparation checked (`checked_sha`, else [`CHECK_AGAIN`]), is
//!    staged on the device and checked by SHA-256 (the snapshot becomes the
//!    new baseline on success, so the baseline is exactly what was
//!    written);
//! 6. the app must still be stopped (else it is stopped once more; still
//!    running: "<app> started again; nothing was written");
//! 7. one device run ([`DB_INPLACE_SCRIPT`] inside `WRITE_SCRIPT` or
//!    `ROOT_WRITE_SCRIPT`) pins the folder, refuses a link, checks the
//!    owner and the writer, checks that the app is not running (78),
//!    checks that `-wal`, `-shm` and `-journal` can be removed (79, nothing
//!    removed), removes them (81 when one stays: some may be gone) and
//!    writes `cat > ./<name>`;
//! 8. the hashes are read again: the main file must be the staged one, with
//!    no `-wal` or `-journal`.
//!
//! Codes 70, 71 and 73–79 changed nothing. Codes 72 and 81 and a failed
//! check after the write restore the backup through [`write_parts`], and
//! the answer says whether that was verified. A write whose answer never
//! came may still be running on the device: the main file is hashed every
//! `stable_gap` until two hashes agree (at most `stable_limit`), and only
//! then is the backup written back ([`DbSaveOutcome::WriteUncertain`]); a
//! file that never settles is left alone and the backup kept for Restore.
//!
//! Every device command is one quoted line through `device_argv`, each path
//! and the package its own argument; only markers, codes and hashes are
//! read from the device. Nothing here logs a path or content.
#![deny(clippy::indexing_slicing)]

use super::access::DataAccess;
use super::dbcopy::{CopyRef, DB_COPY_CAP, FreeSpace, beside, copy_owner_only};
use super::dbowner::{
    DbHashes, DbOwner, app_uid, check_owner, db_edit_block, db_owner, resolve_owned,
    running_or_error, stop_owner,
};
use super::dbstage::{DbSource, Staged, backup_database, sha256_file, stage_file, touch_staging};
use super::fileread::BadFacts;
use super::files::{bad_path, name_for_text};
use super::save::{
    CACHE_SWEEP_SCRIPT, IO_TIMEOUT, ROOT_WRITE_SCRIPT, SMALL_OUTPUT_CAP, SMALL_TIMEOUT, Step,
    WRITE_SCRIPT, WriteSlot, is_sha256, plain_path, staging_dir, step, step_error,
};
use super::{Target, ToolUpdate, fresh_marker, target};
use crate::filebackup::{BackupId, BackupInfo, BackupStore, DbPart};
use crate::state::{SharedCore, uerr};
use aemu_platform::{MIN_FREE_DISK, ensure_owner_only_dir};
use aemu_sdk::UserError;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The database write, run by `WRITE_SCRIPT` or `ROOT_WRITE_SCRIPT` with
/// the staging copy open on its stdin: `$1` the file (the resolved path, or
/// `./<name>` inside the folder `ROOT_WRITE_SCRIPT` pinned), `$2` the
/// marker, `$3` the package, `$4` the app's uid. A full path's folder is
/// entered with `cd -P` and must still be itself (`pwd -P`), else 75. Then:
/// a link 70, not a regular file 71; not writable, not owned by the app's
/// uid (`stat -c %u`), or written by anyone but root or the app (whose
/// processes it then sees) 77; the app running (`pidof`, or a process
/// named the package or `<package>:…`, compared literally; a process list
/// that can't be read counts as running) 78, nothing removed; a `-wal`,
/// `-shm` or `-journal` there that is neither a link nor a regular file
/// (so `rm -f` can't be trusted to remove it) 79, nothing removed; then
/// all three removed, and 81 when one is still there ("companions partly
/// removed": some may be gone, nothing written); then `cat > ./<name>` in place (owner, mode and label stay): 0,
/// or 72 when it failed (the file may be cut). Prints `<code> <marker>`.
/// The checks and the write are one run; the window between `stat` and
/// `cat` is open only to root and the stopped owner (who may change the
/// folder), as for the text save.
pub(crate) const DB_INPLACE_SCRIPT: &str = r#"k=$2
no() { printf '%s %s' "$1" "$k"; exit 0; }
case $1 in
/*) d=${1%/*}; [ -n "$d" ] || d=/
cd -P -- "$d" 2>/dev/null || no 75
[ "$(pwd -P)" = "$d" ] || no 75
f=./${1##*/};;
./*) f=$1;;
*) no 75;;
esac
case $f in ./|./.|./..|./*/*) no 75;; esac
if [ -L "$f" ]; then no 70; fi
[ -f "$f" ] || no 71
[ -w "$f" ] || no 77
case $4 in ''|*[!0-9]*) no 77;; esac
[ "$(stat -c %u -- "$f" </dev/null 2>/dev/null)" = "$4" ] || no 77
i=$(id -u </dev/null 2>/dev/null)
[ "$i" = 0 ] || [ "$i" = "$4" ] || no 77
set -f
[ -n "$3" ] || no 78
n=$(ps -A -o NAME= </dev/null 2>/dev/null) && [ -n "$n" ] || no 78
[ -z "$(pidof -- "$3" </dev/null 2>/dev/null)" ] || no 78
for p in $n; do case $p in "$3"|"$3":*) no 78;; esac; done
for s in -wal -shm -journal; do
[ -L "$f$s" ] || [ -f "$f$s" ] || [ ! -e "$f$s" ] || no 79
done
rm -f -- "$f-wal" "$f-shm" "$f-journal" </dev/null 2>/dev/null
for s in -wal -shm -journal; do
if [ -e "$f$s" ] || [ -L "$f$s" ]; then no 81; fi
done
if cat > "$f"; then no 0; fi
no 72"#;

/// Makes a database's `-wal` or `-journal` again (a restore), run like
/// [`DB_INPLACE_SCRIPT`] with its arguments, `$1` the companion's path. Its
/// folder is pinned the same way (75); then a link there 70, anything there
/// 80, not a `-wal` or `-journal` or no regular main file beside it 71; the
/// main file not owned by the app, or the writer not the app itself (the
/// new file must be the app's) 77; the app running 78. Then the file is made
/// new and owner-only (`set -C`, `umask 077`) from stdin: 0, or 72. The
/// main file's SELinux label is copied onto it where it can be (a file made
/// through `su` may get none of the app's categories).
pub(crate) const DB_CREATE_SCRIPT: &str = r#"k=$2
no() { printf '%s %s' "$1" "$k"; exit 0; }
case $1 in
/*) d=${1%/*}; [ -n "$d" ] || d=/
cd -P -- "$d" 2>/dev/null || no 75
[ "$(pwd -P)" = "$d" ] || no 75
f=./${1##*/};;
./*) f=$1;;
*) no 75;;
esac
case $f in ./|./.|./..|./*/*) no 75;; esac
if [ -L "$f" ]; then no 70; fi
if [ -e "$f" ]; then no 80; fi
case $f in *-wal) m=${f%-wal};; *-journal) m=${f%-journal};; *) no 71;; esac
if [ -L "$m" ] || [ ! -f "$m" ]; then no 71; fi
case $4 in ''|*[!0-9]*) no 77;; esac
[ "$(stat -c %u -- "$m" </dev/null 2>/dev/null)" = "$4" ] || no 77
[ "$(id -u </dev/null 2>/dev/null)" = "$4" ] || no 77
set -f
[ -n "$3" ] || no 78
n=$(ps -A -o NAME= </dev/null 2>/dev/null) && [ -n "$n" ] || no 78
[ -z "$(pidof -- "$3" </dev/null 2>/dev/null)" ] || no 78
for p in $n; do case $p in "$3"|"$3":*) no 78;; esac; done
umask 077
set -C
if cat > "$f"; then
c=$(stat -c %C -- "$m" </dev/null 2>/dev/null) && [ -n "$c" ] && chcon -- "$c" "$f" </dev/null >/dev/null 2>&1
no 0
fi
no 72"#;

/// The state of a database's three files: `$1` the resolved path, `$2` the
/// marker. Its folder is entered with `cd -P` and must still be itself
/// (`pwd -P`), else nothing (no marker) is printed. Then one line each for
/// the main file, `-wal` and `-journal`: `main`, `wal` or `journal`, a
/// space, and `absent`, `link`, `other` (not a regular file) or its
/// SHA-256 (`error` when it couldn't be hashed); then the marker.
pub(crate) const DB_HASHES_SCRIPT: &str = r#"d=${1%/*}; n=${1##*/}
[ -n "$d" ] && [ -n "$n" ] || exit 0
cd -P -- "$d" 2>/dev/null || exit 0
[ "$(pwd -P)" = "$d" ] || exit 0
for s in main wal journal; do
case $s in main) f=./$n;; wal) f=./$n-wal;; *) f=./$n-journal;; esac
if [ -L "$f" ]; then r=link
elif [ -f "$f" ]; then r=$(sha256sum -- "$f" </dev/null 2>/dev/null) || r=error; r=${r%% *}
elif [ -e "$f" ]; then r=other
else r=absent
fi
printf '%s %s\n' "$s" "$r"
done
printf %s "$2""#;

/// The wait for the three hashes (up to 256 MiB of files).
const DB_HASH_TIMEOUT: Duration = Duration::from_secs(240);

/// Said when the copy isn't ready to be written (a `-wal` or `-journal`
/// beside it: the save preparation didn't run, or something ran since).
pub const CHECK_AGAIN: &str = "Check the database again, then save.";
/// [`DbSaveOutcome::Restored`] `{ verified: true }`.
pub const RESTORED_CHECKED: &str = "The save failed, so the backup was written back and checked.";
/// [`DbSaveOutcome::Restored`] `{ verified: false }`.
pub const RESTORED_UNCHECKED: &str = "The save failed. The backup was written back but couldn't be checked; open the database again to see what it holds.";
/// [`DbSaveOutcome::RestoreFailed`].
pub const RESTORE_FAILED: &str = "The save failed and the backup couldn't be written back. It is kept on this computer: use Restore… to try again.";

/// [`DbSaveOutcome::RestoreUncertain`], after a save or a restore: the
/// write-back's own answer never came, so what the device holds can't be
/// told (never "unchanged").
pub const RESTORE_UNCERTAIN: &str = "The restore may not have finished. The backup is kept; open the file again before you try anything else.";

/// [`DbSaveOutcome::WriteUncertain`] `{ restored: Some(true) }`.
pub const MAYBE_WRITTEN_CHECKED: &str =
    "The save may have been written; the backup was restored and verified.";
/// [`DbSaveOutcome::WriteUncertain`] `{ restored: Some(false) }`.
pub const MAYBE_WRITTEN_UNCHECKED: &str =
    "The save may have been written; the backup was restored but couldn't be verified.";
/// [`DbSaveOutcome::WriteUncertain`] `{ restored: None }`.
pub const UNSETTLED: &str = "The save may have been written, and the database was still changing on the device, so the backup wasn't written back. It is kept on this computer: use Restore… once the app is stopped.";
/// Said when a Close (or Discard) comes during a save.
pub const SAVE_RUNNING: &str = "Wait for the save to finish.";
/// Said when the edit copy was closed (or its device stopped) before the
/// write.
const SAVE_CANCELLED: &str = "The database was closed before it was written; nothing was written.";

/// How long a save waits for a file whose write didn't answer: two hashes
/// `stable_gap` apart must agree, within `stable_limit`; and the largest
/// file that can be staged (`stage_cap`), which every part a save or
/// restore may have to write back must fit.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SaveTimes {
    pub stable_gap: Duration,
    pub stable_limit: Duration,
    pub stage_cap: u64,
}

/// [`SaveTimes`] on a device.
pub(crate) const SAVE_TIMES: SaveTimes = SaveTimes {
    stable_gap: Duration::from_secs(5),
    stable_limit: Duration::from_secs(60),
    stage_cap: DB_COPY_CAP,
};

/// Said when a part of the device's database (or of the chosen backup) is
/// larger than can be staged: what was there could never be written back.
pub const TOO_LARGE_TO_RESTORE: &str = "This database is too large to restore safely.";
/// The same for a save.
pub const TOO_LARGE_TO_SAVE: &str = "This database is too large to save safely.";
/// Said when the backup to write back is no longer on this computer.
pub const BACKUP_GONE: &str = "The backup of the database as it was before is gone from this computer, so it couldn't be written back.";

/// What writing a backup back after a failed write gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteBack {
    pub outcome: DbSaveOutcome,
    /// The backup was gone before it could be read: it isn't kept either.
    pub gone: bool,
}

impl WriteBack {
    /// What the dialog says: [`BACKUP_GONE`] when the backup is gone, else
    /// `text` of the outcome (the save's or the restore's wording).
    pub fn text(&self, text: fn(&DbSaveOutcome) -> Option<&'static str>) -> Option<&'static str> {
        if self.gone {
            Some(BACKUP_GONE)
        } else {
            text(&self.outcome)
        }
    }
}

/// What the Save dialog says after `DatabaseSaved`.
pub fn saved_text(app: &str) -> String {
    format!("Saved. {app} was not restarted.")
}

/// One file of a database on the device, as [`DB_HASHES_SCRIPT`] saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PartState {
    Absent,
    /// A regular file with this SHA-256 (lower-case hex).
    Sha(String),
    /// A link, a folder or anything else that isn't a regular file.
    NotRegular,
}

/// The device's main file, `-wal` and `-journal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceDbState {
    pub main: PartState,
    pub wal: PartState,
    pub journal: PartState,
}

impl DeviceDbState {
    fn part(&self, part: DbPart) -> &PartState {
        match part {
            DbPart::Main => &self.main,
            DbPart::Wal => &self.wal,
            DbPart::Journal => &self.journal,
        }
    }

    /// The parts that are there (regular files), main first.
    fn present(&self) -> Vec<DbPart> {
        DbPart::ALL
            .into_iter()
            .filter(|p| matches!(self.part(*p), PartState::Sha(_)))
            .collect()
    }

    /// The parts that are there but aren't regular files.
    fn not_regular(&self) -> Vec<DbPart> {
        DbPart::ALL
            .into_iter()
            .filter(|p| *self.part(*p) == PartState::NotRegular)
            .collect()
    }

    /// The parts whose state isn't `baseline`'s (`None` there: absent).
    fn changed_from(&self, baseline: &DbHashes) -> Vec<DbPart> {
        let want = |h: Option<&String>| match h {
            Some(sha) => PartState::Sha(sha.clone()),
            None => PartState::Absent,
        };
        DbPart::ALL
            .into_iter()
            .filter(|p| {
                let expected = match p {
                    DbPart::Main => want(Some(&baseline.main)),
                    DbPart::Wal => want(baseline.wal.as_ref()),
                    DbPart::Journal => want(baseline.journal.as_ref()),
                };
                *self.part(*p) != expected
            })
            .collect()
    }

    /// Whether exactly `parts` are there, each with its SHA-256.
    fn is_exactly(&self, parts: &[(DbPart, &str)]) -> bool {
        DbPart::ALL.into_iter().all(|p| {
            let expected = match parts.iter().find(|(q, _)| *q == p) {
                Some((_, sha)) => PartState::Sha((*sha).to_owned()),
                None => PartState::Absent,
            };
            *self.part(p) == expected
        })
    }
}

/// Reads [`DB_HASHES_SCRIPT`]'s answer (the marker taken off): exactly the
/// three lines in order, each value `absent`, `link`, `other` or 64
/// lower-case hex digits. Anything else is [`BadFacts`].
pub(crate) fn parse_db_hashes(out: &[u8]) -> Result<DeviceDbState, BadFacts> {
    if out.len() > SMALL_OUTPUT_CAP {
        return Err(BadFacts);
    }
    let text = std::str::from_utf8(out).map_err(|_| BadFacts)?;
    let body = text.strip_suffix('\n').ok_or(BadFacts)?;
    let mut lines = body.split('\n');
    let mut next = |word: &str| -> Result<PartState, BadFacts> {
        let line = lines.next().ok_or(BadFacts)?;
        let value = line
            .strip_prefix(word)
            .and_then(|r| r.strip_prefix(' '))
            .ok_or(BadFacts)?;
        match value {
            "absent" => Ok(PartState::Absent),
            "link" | "other" => Ok(PartState::NotRegular),
            sha if is_sha256(sha) => Ok(PartState::Sha(sha.to_owned())),
            _ => Err(BadFacts),
        }
    };
    let state = DeviceDbState {
        main: next("main")?,
        wal: next("wal")?,
        journal: next("journal")?,
    };
    if lines.next().is_some() {
        return Err(BadFacts);
    }
    Ok(state)
}

/// A request to write an edit copy back (see `ToolCommand::SaveDatabase`).
#[derive(Clone, PartialEq, Eq)]
pub struct DbSaveRequest {
    /// The device database as opened (the edit copy's `remote`).
    pub path: String,
    /// The edit copy's working file (`DbEditCopy::paths.work`), prepared
    /// for saving (no `-wal` or `-journal` beside it).
    pub local: PathBuf,
    /// The device's state the copy was taken from (or last saved).
    pub baseline: DbHashes,
    /// The SHA-256 of the working file as the save preparation checked
    /// it (`SavePrep::sha256`): no other bytes are written.
    pub checked_sha: String,
    /// Write even when the device's files changed (Overwrite anyway).
    pub overwrite_changed: bool,
    /// The files open in a viewer: their newest backup is never pruned.
    pub pinned: Vec<String>,
    /// The caller's number for this save; the answer echoes it.
    pub request: u64,
}

impl fmt::Debug for DbSaveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbSaveRequest")
            .field("path_len", &self.path.len())
            .field("local_len", &self.local.as_os_str().len())
            .field("baseline", &self.baseline)
            .field("checked_sha_len", &self.checked_sha.len())
            .field("overwrite_changed", &self.overwrite_changed)
            .field("pinned", &self.pinned.len())
            .field("request", &self.request)
            .finish()
    }
}

/// What a failed database save left on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbSaveOutcome {
    /// Nothing was written.
    Untouched,
    /// The write failed and the backup was written back; `verified` when
    /// every part was checked by SHA-256 afterwards.
    Restored { verified: bool },
    /// The write failed and so did writing the backup back.
    RestoreFailed,
    /// The write failed (or may have been written), and writing the
    /// backup back got no answer: it may not have finished, or may still
    /// be running. What the device holds can't be told; the backup is
    /// kept.
    RestoreUncertain,
    /// The write's answer never came, so it may have been written (or may
    /// still be writing). `Some(verified)`: once the file stopped changing
    /// the backup was written back; `None`: the file kept changing and
    /// nothing was written back (the backup is kept for Restore).
    WriteUncertain { restored: Option<bool> },
}

impl DbSaveOutcome {
    /// What the dialog says about it (`None` when nothing was written).
    pub fn text(&self) -> Option<&'static str> {
        match self {
            DbSaveOutcome::Untouched => None,
            DbSaveOutcome::Restored { verified: true } => Some(RESTORED_CHECKED),
            DbSaveOutcome::Restored { verified: false } => Some(RESTORED_UNCHECKED),
            DbSaveOutcome::RestoreFailed => Some(RESTORE_FAILED),
            DbSaveOutcome::RestoreUncertain => Some(RESTORE_UNCERTAIN),
            DbSaveOutcome::WriteUncertain {
                restored: Some(true),
            } => Some(MAYBE_WRITTEN_CHECKED),
            DbSaveOutcome::WriteUncertain {
                restored: Some(false),
            } => Some(MAYBE_WRITTEN_UNCHECKED),
            DbSaveOutcome::WriteUncertain { restored: None } => Some(UNSETTLED),
        }
    }
}

/// The answers of one database save or restore.
struct Answer<'a> {
    path: &'a str,
    request: u64,
    name: String,
    /// "save" or "restore", for the titles.
    verb: &'static str,
}

impl Answer<'_> {
    fn failed(&self, error: UserError, outcome: DbSaveOutcome) -> ToolUpdate {
        ToolUpdate::DatabaseSaveFailed {
            path: self.path.to_owned(),
            request: self.request,
            error,
            outcome,
        }
    }

    /// The title of a failure: "Couldn't save <name>".
    fn title(&self) -> String {
        format!("Couldn't {} {}", self.verb, self.name)
    }

    /// Nothing written: `next_step` says why.
    fn refused(&self, next_step: &str, details: impl Into<String>) -> ToolUpdate {
        self.failed(
            uerr(self.title(), next_step, details),
            DbSaveOutcome::Untouched,
        )
    }
}

/// How the parts written by [`write_parts`] were checked afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PartsCheck {
    /// Every part has its SHA-256 and the others are absent.
    Verified,
    /// They were written, but the device's answer couldn't be read.
    Unchecked(String),
}

/// What a failed [`write_parts`] left on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartsLeft {
    /// Nothing was written: refused before the first write, or the main
    /// file's write answered a code that changed nothing.
    Untouched,
    /// Something was (or may have been) written.
    Touched,
    /// A write's answer never came: it may still be running on the device.
    NoAnswer,
}

/// Why [`write_parts`] failed, and what it left.
#[derive(Debug)]
pub(crate) struct PartsError {
    pub error: UserError,
    pub left: PartsLeft,
}

/// Whether `parts` make one database: exactly one main file, no part twice.
fn makes_one_database(parts: &[(DbPart, PathBuf, String)]) -> bool {
    DbPart::ALL.into_iter().all(|p| {
        let n = parts.iter().filter(|(q, _, _)| *q == p).count();
        if p == DbPart::Main { n == 1 } else { n <= 1 }
    })
}

/// The edit copy that `req` names: the working file of an edit copy of
/// `req.path` in `copies` (never `base/` or a browse copy).
fn edit_copy_of<'a>(copies: &'a [CopyRef], req: &DbSaveRequest) -> Option<&'a CopyRef> {
    copies
        .iter()
        .find(|c| c.is_edit_work(&req.local, &req.path))
}

/// A copy of the working file taken for the save: what is staged, and, on
/// success, the new baseline. Its folder (`<copy>/next`) goes when this is
/// dropped unless [`Snapshot::install`] moved the file into `base/`.
struct Snapshot {
    dir: PathBuf,
    file: PathBuf,
}

/// Why no snapshot was taken.
enum SnapError {
    /// Not the bytes the preparation checked, or a `-wal` or `-journal`
    /// beside the working file: [`CHECK_AGAIN`].
    NotChecked,
    Other(String),
}

impl From<String> for SnapError {
    fn from(s: String) -> SnapError {
        SnapError::Other(s)
    }
}

impl From<&str> for SnapError {
    fn from(s: &str) -> SnapError {
        SnapError::Other(s.to_owned())
    }
}

/// Whether a `-wal` or `-journal` (of any kind) is beside `file`.
fn companion_beside(file: &Path) -> bool {
    ["-wal", "-journal"]
        .iter()
        .any(|s| std::fs::symlink_metadata(beside(file, s)).is_ok())
}

impl Snapshot {
    /// Copies `work` to `<copy dir>/next/<name>` (owner-only) when the disk
    /// has room for it and [`MIN_FREE_DISK`] more, and proves it is what
    /// the preparation checked: the copy must hash to `checked_sha`, and
    /// no `-wal` or `-journal` may be beside the working file after it.
    /// Blocking.
    fn take(copy: &CopyRef, free: FreeSpace, checked_sha: &str) -> Result<Snapshot, SnapError> {
        let name = copy.file.file_name().ok_or("No file name")?;
        let size = std::fs::metadata(&copy.file)
            .map_err(|e| e.kind().to_string())?
            .len();
        let room = free(&copy.dir).map_err(|e| e.kind().to_string())?;
        if room < size.saturating_add(MIN_FREE_DISK) {
            return Err("Not enough disk space for a copy to write.".into());
        }
        let dir = copy.dir.join("next");
        // A leftover of an earlier save that ended without its cleanup.
        let _ = std::fs::remove_dir_all(&dir);
        let snap = Snapshot {
            file: dir.join(name),
            dir,
        };
        ensure_owner_only_dir(&snap.dir).map_err(|e| e.kind().to_string())?;
        copy_owner_only(&copy.file, &snap.file).map_err(|e| e.kind().to_string())?;
        let sha = sha256_file(&snap.file).map_err(|e| e.kind().to_string())?;
        if !is_sha256(checked_sha) || sha != checked_sha || companion_beside(&copy.file) {
            return Err(SnapError::NotChecked);
        }
        Ok(snap)
    }

    /// Makes the snapshot the copy's baseline: `base/<name>` replaced, its
    /// `-wal` and `-journal` removed. Blocking.
    fn install(self, base: &Path) -> std::io::Result<()> {
        let name = self
            .file
            .file_name()
            .ok_or_else(|| std::io::Error::other("no file name"))?;
        let target = base.join(name);
        for suffix in ["-wal", "-journal"] {
            match std::fs::remove_file(beside(&target, suffix)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        std::fs::rename(&self.file, &target)?;
        Ok(())
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The parts of a backup record that match `state` exactly (the backup is
/// of what was compared).
fn backup_matches(backup: &BackupInfo, state: &DeviceDbState) -> bool {
    let parts: Vec<(DbPart, &str)> = backup
        .parts
        .iter()
        .map(|p| (p.part, p.sha256.as_str()))
        .collect();
    state.is_exactly(&parts)
}

/// Reads [`DB_HASHES_SCRIPT`] for `path` as `access`.
async fn db_hashes(t: &Target, access: &DataAccess, path: &str) -> Result<DeviceDbState, String> {
    let marker = fresh_marker();
    let words = ["sh", "-c", DB_HASHES_SCRIPT, "sh", path, marker.as_str()];
    match step(
        t,
        access,
        &words,
        &marker,
        SMALL_OUTPUT_CAP,
        DB_HASH_TIMEOUT,
    )
    .await
    {
        Step::Done(body) => parse_db_hashes(&body)
            .map_err(|BadFacts| "The device's answer couldn't be read.".to_owned()),
        other => Err(step_error(other)),
    }
}

/// Where and as whom a database is written.
struct Dest<'a> {
    access: &'a DataAccess,
    owner: &'a DbOwner,
    uid: String,
    /// The resolved path of the main file.
    path: &'a str,
}

/// Runs `inner` ([`DB_INPLACE_SCRIPT`] or [`DB_CREATE_SCRIPT`]) on `file`
/// with `staged` on its stdin, through `WRITE_SCRIPT` (or, as root,
/// `ROOT_WRITE_SCRIPT`). The code printed, or `None` when the answer
/// couldn't be read or never came (the write may not have run, may have
/// run, or may still be running on the device).
async fn run_write(
    t: &Target,
    dest: &Dest<'_>,
    file: &str,
    staged: &str,
    inner: &str,
) -> Option<String> {
    let marker = fresh_marker();
    let outer = match dest.access {
        DataAccess::Root => ROOT_WRITE_SCRIPT,
        DataAccess::Shell | DataAccess::ShellUser | DataAccess::RunAs(_) => WRITE_SCRIPT,
    };
    let words = [
        "sh",
        "-c",
        outer,
        "sh",
        file,
        staged,
        inner,
        marker.as_str(),
        dest.owner.package.as_str(),
        dest.uid.as_str(),
    ];
    match step(
        t,
        dest.access,
        &words,
        &marker,
        SMALL_OUTPUT_CAP,
        IO_TIMEOUT,
    )
    .await
    {
        Step::Done(body) => {
            let code = String::from_utf8_lossy(&body).trim().to_owned();
            let digits =
                !code.is_empty() && code.len() <= 3 && code.bytes().all(|b| b.is_ascii_digit());
            digits.then_some(code)
        }
        _ => None,
    }
}

/// An app's leftover staging folders in its cache go before its next save
/// (`run-as` only).
async fn sweep_cache(t: &Target, access: &DataAccess) {
    if let (_, Some(cache)) = staging_dir(access) {
        let marker = fresh_marker();
        let words = [
            "sh",
            "-c",
            CACHE_SWEEP_SCRIPT,
            "sh",
            &cache,
            marker.as_str(),
        ];
        let _ = step(t, access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await;
    }
}

/// Removes every staging folder in `staged`.
async fn remove_staged(staged: Vec<Staged>) {
    for s in staged {
        s.remove().await;
    }
}

/// What a write code that wrote nothing means for the user; `verb` names
/// the action ("save" or "restore").
fn untouched_reason(code: &str, verb: &str) -> Option<String> {
    Some(match code {
        "70" => {
            "The database became a link since it was checked; nothing was written through it."
                .to_owned()
        }
        "71" => "The database is no longer a regular file; nothing was written.".to_owned(),
        "73" => {
            "The copy on the device couldn't be read back. Nothing was changed; try again."
                .to_owned()
        }
        "74" => "The folder can be changed by other apps; writing as root here isn't safe".to_owned(),
        "75" => format!(
            "A folder on the database's path changed while it was written; nothing was written. Open it again, then {verb}."
        ),
        "76" => "The folder's owner or permissions couldn't be read on the device, so nothing was written. Try again in a moment.".to_owned(),
        "77" => "The database or its folder belongs to another user than its app, so it can't be written safely; nothing was written.".to_owned(),
        "78" => format!(
            "The app was running when the database was to be written, so nothing was written. Close it and {verb} again."
        ),
        "82" => super::access::SHARED_AS_ROOT.to_owned(),
        "79" => "The database's -wal, -shm or -journal isn't a regular file, so it can't be removed; nothing was changed.".to_owned(),
        _ => return None,
    })
}

/// After a write whose answer never came: waits until two hashes of the
/// database's files, `times.stable_gap` apart, agree (the write is over),
/// for at most `times.stable_limit`. `false` when they never did.
async fn wait_until_stable(t: &Target, access: &DataAccess, path: &str, times: &SaveTimes) -> bool {
    let start = tokio::time::Instant::now();
    let mut last: Option<DeviceDbState> = None;
    loop {
        tokio::time::sleep(times.stable_gap).await;
        let now = db_hashes(t, access, path).await.ok();
        if now.is_some() && now == last {
            return true;
        }
        if start.elapsed() >= times.stable_limit {
            return false;
        }
        last = now;
    }
}

/// Writes `parts` (a database backup's, main first; each with its file
/// and SHA-256) over the database at the resolved `path`, as `access`:
/// the owner is stopped, every part staged and checked, the main file
/// written with [`DB_INPLACE_SCRIPT`] (which removes `-wal`, `-shm` and
/// `-journal`), each recorded `-wal` or `-journal` made again with
/// [`DB_CREATE_SCRIPT`], and then every part's SHA-256 checked, with the
/// parts not recorded absent. `uid` is the app's (from `check_owner`).
/// `Err` when something wasn't written, saying what it left
/// ([`PartsLeft`]); `Ok(Unchecked)` when everything was written but the
/// check couldn't be read.
pub(crate) async fn write_parts(
    t: &Target,
    access: &DataAccess,
    owner: &DbOwner,
    uid: u64,
    path: &str,
    parts: &[(DbPart, PathBuf, String)],
) -> Result<PartsCheck, PartsError> {
    let name = name_for_text(path);
    let fail = |next: &str, details: String, left: PartsLeft| PartsError {
        error: uerr(format!("Couldn't write {name} back"), next, details),
        left,
    };
    if !makes_one_database(parts) || !plain_path(path) {
        return Err(fail(
            "The backup's parts don't make one database.",
            String::new(),
            PartsLeft::Untouched,
        ));
    }
    stop_owner(t, owner).await.map_err(|error| PartsError {
        error,
        left: PartsLeft::Untouched,
    })?;
    sweep_cache(t, access).await;
    let mut staged: Vec<(DbPart, Staged)> = Vec::new();
    // Main first: its write removes the companions made after it.
    let mut ordered: Vec<&(DbPart, PathBuf, String)> = parts.iter().collect();
    ordered.sort_by_key(|(p, _, _)| DbPart::ALL.iter().position(|q| q == p));
    for (part, file, sha) in ordered {
        let (dir, _) = staging_dir(access);
        // The parts staged before stay fresh while this one is sent, and
        // are touched again once it is there: a long restore never leaves
        // a live folder an hour old for a sweep.
        let earlier: Vec<String> = staged.iter().map(|(_, s)| s.dir().to_owned()).collect();
        let earlier: Vec<&str> = earlier.iter().map(String::as_str).collect();
        match stage_file(t, access, file, &dir, "f", &earlier).await {
            Ok(s) if s.sha256() == sha => {
                touch_staging(t, access, &earlier).await;
                staged.push((*part, s));
            }
            Ok(s) => {
                s.remove().await;
                remove_staged(staged.into_iter().map(|(_, s)| s).collect()).await;
                return Err(fail(
                    "The backup changed on this computer while it was sent.",
                    String::new(),
                    PartsLeft::Untouched,
                ));
            }
            Err(details) => {
                remove_staged(staged.into_iter().map(|(_, s)| s).collect()).await;
                return Err(fail(
                    "The backup couldn't be sent to the device.",
                    details,
                    PartsLeft::Untouched,
                ));
            }
        }
    }
    let dest = Dest {
        access,
        owner,
        uid: uid.to_string(),
        path,
    };
    // The main file first: its write removes the companions. A code that
    // changed nothing on it leaves the device as it was.
    let mut written = Ok(());
    for (part, s) in staged.iter() {
        let (file, inner) = match part {
            DbPart::Main => (dest.path.to_owned(), DB_INPLACE_SCRIPT),
            other => (format!("{}{}", dest.path, other.suffix()), DB_CREATE_SCRIPT),
        };
        let code = run_write(t, &dest, &file, s.path(), inner).await;
        match code.as_deref() {
            Some("0") => continue,
            None => {
                written = Err(fail(
                    "The device didn't answer the write.",
                    String::new(),
                    PartsLeft::NoAnswer,
                ));
            }
            Some(c) => {
                // Writing a backup back is a restore (the save's own
                // write-back drops this reason).
                let nothing = (*part == DbPart::Main)
                    .then(|| untouched_reason(c, "restore"))
                    .flatten();
                written = Err(match nothing {
                    Some(reason) => fail(&reason, format!("code {c}"), PartsLeft::Untouched),
                    None => fail(
                        "The backup couldn't be written on the device.",
                        format!("code {c}"),
                        PartsLeft::Touched,
                    ),
                });
            }
        }
        break;
    }
    remove_staged(staged.into_iter().map(|(_, s)| s).collect()).await;
    written?;
    let want: Vec<(DbPart, &str)> = parts.iter().map(|(p, _, sha)| (*p, sha.as_str())).collect();
    match db_hashes(t, access, path).await {
        Ok(state) if state.is_exactly(&want) => Ok(PartsCheck::Verified),
        Ok(_) => Err(fail(
            "What is on the device now doesn't match the backup.",
            String::new(),
            PartsLeft::Touched,
        )),
        Err(details) => Ok(PartsCheck::Unchecked(details)),
    }
}

/// Writes `req.local` (an edit copy in `copies`) over `req.path` on `t`, in
/// the order of the module's documentation; the backup goes to `store`
/// under `device`, the snapshot's room is checked with `free`, and a write
/// that didn't answer is waited out as `times` says. Answers
/// `DatabaseSaved`, `DatabaseConflict` or `DatabaseSaveFailed`.
pub(crate) async fn save_database_on(
    t: &Target,
    store: &BackupStore,
    device: &str,
    req: DbSaveRequest,
    copies: &[CopyRef],
    free: FreeSpace,
    times: &SaveTimes,
) -> ToolUpdate {
    let a = Answer {
        path: &req.path,
        request: req.request,
        name: name_for_text(&req.path),
        verb: "save",
    };
    if !plain_path(&req.path) {
        return a.failed(bad_path(), DbSaveOutcome::Untouched);
    }
    let Some(copy) = edit_copy_of(copies, &req) else {
        return a.refused(
            "This isn't the edit copy of that database. Open it for editing again.",
            "",
        );
    };
    // Held to the end: a Close waits; a copy that goes anyway (the window
    // closed, the device stopped) cancels the save before its write.
    let Some(_hold) = copy.save.try_hold() else {
        return busy(&req.path, req.request);
    };
    let cancelled = || copy.save.is_cancelled();
    let plain_file = std::fs::symlink_metadata(&req.local).is_ok_and(|m| m.file_type().is_file());
    if !plain_file || companion_beside(&req.local) {
        return a.refused(CHECK_AGAIN, "");
    }
    let owner = match (db_owner(&req.path), &copy.edit) {
        (Some(o), Some(e)) if o == e.owner => o,
        _ => return a.refused(super::dbowner::NO_OWNER, ""),
    };
    if let Some(reason) = db_edit_block(t.root, &req.path) {
        return a.refused(reason, "");
    }

    // The owner, read again (its uid isn't kept), and stopped; then the
    // path proven again: the copy's resolved path is never trusted alone.
    let app_id = match check_owner(t, &owner).await {
        Ok(id) => id,
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    };
    if let Err(e) = stop_owner(t, &owner).await {
        return a.failed(e, DbSaveOutcome::Untouched);
    }
    let resolved = match resolve_owned(t, &req.path, &owner, app_id).await {
        Ok(r) => r,
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    };
    let uid = app_uid(owner.user, app_id);
    let access = DataAccess::for_path(t, &resolved);
    // One save per file, however its path was spelled.
    let Some(_resolved_slot) = resolved_slot(device, &resolved) else {
        return busy(&req.path, req.request);
    };

    // Compared with the baseline (a part that isn't a regular file refuses
    // even with Overwrite anyway).
    let state = match db_hashes(t, &access, &resolved).await {
        Ok(s) => s,
        Err(details) => {
            return a.refused(
                "The database's files couldn't be checked on the device. Try again in a moment.",
                details,
            );
        }
    };
    if let Some(reason) = not_regular_reason(&state) {
        return a.refused(&reason, "");
    }
    if state.main == PartState::Absent {
        return a.refused(
            "The database isn't on the device any more, so nothing was written.",
            "",
        );
    }
    if !req.overwrite_changed {
        let changed = state.changed_from(&req.baseline);
        if !changed.is_empty() {
            return ToolUpdate::DatabaseConflict {
                path: req.path.clone(),
                request: req.request,
                changed,
            };
        }
    }

    // The snapshot to write, taken before the backup so that a disk too
    // full for it reads nothing from the device.
    if cancelled() {
        return a.refused(SAVE_CANCELLED, "");
    }
    let snap = {
        let (copy, free, checked) = (copy.clone(), free, req.checked_sha.clone());
        tokio::task::spawn_blocking(move || Snapshot::take(&copy, free, &checked))
            .await
            .unwrap_or_else(|_| Err("The copy to write couldn't be made.".into()))
    };
    let snap = match snap {
        Ok(s) => s,
        Err(SnapError::NotChecked) => return a.refused(CHECK_AGAIN, ""),
        Err(SnapError::Other(details)) => {
            return a.refused(
                "The copy to write couldn't be made on this computer. Check the free space.",
                details,
            );
        }
    };

    // The backup: never a save without one, and it must be of what was
    // compared.
    let source = DbSource {
        resolved: &resolved,
        uid,
    };
    let (backup, note) = match backup_database(
        t,
        &access,
        store,
        device,
        &req.path,
        &source,
        &state.present(),
        &req.pinned,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    };
    if !backup_matches(&backup, &state) {
        return a.refused(
            "The database changed on the device while it was backed up, so nothing was written. Try again.",
            "",
        );
    }
    // Held for the rest of the save (another save's prune can't take it),
    // and it must be one that can be written back.
    let _held = store.hold(&backup.id);
    if !fits_staging(&backup, times) {
        return a.refused(TOO_LARGE_TO_SAVE, "");
    }

    // Staged and checked.
    if cancelled() {
        return a.refused(SAVE_CANCELLED, "");
    }
    sweep_cache(t, &access).await;
    let (dir, _) = staging_dir(&access);
    let staged = match stage_file(t, &access, &snap.file, &dir, "f", &[]).await {
        Ok(s) => s,
        Err(details) => {
            return a.refused(
                "The copy to write couldn't be sent to the device. Nothing was changed; try again.",
                details,
            );
        }
    };
    let sha = staged.sha256().to_owned();

    // The app must still be stopped (a broadcast or a job may wake it).
    let running = running_after_restop(t, &owner).await;
    // The last point where a closed copy stops the save: past it the write
    // runs and is answered for.
    if running.is_ok() && cancelled() {
        staged.remove().await;
        return a.refused(SAVE_CANCELLED, "");
    }
    match running {
        Ok(false) => {}
        Ok(true) => {
            staged.remove().await;
            return a.failed(started_again(&owner), DbSaveOutcome::Untouched);
        }
        Err(e) => {
            staged.remove().await;
            return a.failed(e, DbSaveOutcome::Untouched);
        }
    }

    // The write, then its check.
    let dest = Dest {
        access: &access,
        owner: &owner,
        uid: uid.to_string(),
        path: &resolved,
    };
    let code = run_write(t, &dest, &resolved, staged.path(), DB_INPLACE_SCRIPT).await;
    if code.is_none() {
        // No answer: the write may still be running, with the staged file
        // open. Nothing more is written until the file stops changing.
        let stable = wait_until_stable(t, &access, &resolved, times).await;
        staged.remove().await;
        if !stable {
            return a.failed(
                uerr(a.title(), UNSETTLED, "The device didn't answer the write."),
                DbSaveOutcome::WriteUncertain { restored: None },
            );
        }
        let back = uncertain(
            restore_backup(t, &access, &owner, uid, &resolved, store, device, &backup).await,
        );
        let outcome = back.outcome;
        return a.failed(
            uerr(
                a.title(),
                back.text(DbSaveOutcome::text).unwrap_or_default(),
                "The device didn't answer the write.",
            ),
            outcome,
        );
    }
    staged.remove().await;
    let cause = match code.as_deref() {
        Some("0") => match db_hashes(t, &access, &resolved).await {
            Ok(s) if s.is_exactly(&[(DbPart::Main, &sha)]) => None,
            Ok(_) => Some("The database on the device didn't match what was written.".to_owned()),
            Err(details) => Some(format!(
                "The database couldn't be checked after the write: {details}"
            )),
        },
        Some(c) => match untouched_reason(c, a.verb) {
            Some(reason) => return a.refused(&reason, ""),
            None if c == "72" => Some(
                "Writing the database stopped part-way (the device may be out of space)."
                    .to_owned(),
            ),
            None if c == "81" => Some(
                "The database's -wal, -shm or -journal couldn't all be removed (some may be gone), so it wasn't written."
                    .to_owned(),
            ),
            None => Some("The device's answer to the write couldn't be read.".to_owned()),
        },
        None => Some("The device's answer to the write couldn't be read.".to_owned()),
    };
    let Some(cause) = cause else {
        // Saved: the snapshot is the new baseline.
        let base = copy.base_dir();
        let installed = tokio::task::spawn_blocking(move || snap.install(&base))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
            .and_then(|r| r);
        if let Err(e) = &installed {
            tracing::warn!(error = %e.kind(), "a saved database's new baseline wasn't kept");
        }
        return ToolUpdate::DatabaseSaved {
            path: req.path.clone(),
            request: req.request,
            baseline: DbHashes {
                main: sha,
                wal: None,
                journal: None,
            },
            backup,
            pruned: note.removed,
            baseline_kept: installed.is_ok(),
        };
    };

    // The write failed or can't be told: the backup goes back.
    let back = restore_backup(t, &access, &owner, uid, &resolved, store, device, &backup).await;
    a.failed(
        uerr(
            a.title(),
            back.text(DbSaveOutcome::text).unwrap_or_default(),
            cause,
        ),
        back.outcome,
    )
}

/// A write-back after a write whose answer never came: "may have been
/// written" with whether the write-back was checked.
fn uncertain(back: WriteBack) -> WriteBack {
    match back.outcome {
        DbSaveOutcome::Restored { verified } => WriteBack {
            outcome: DbSaveOutcome::WriteUncertain {
                restored: Some(verified),
            },
            ..back
        },
        _ => back,
    }
}

/// Why Restore in the Database view refuses a text backup.
pub const TEXT_BACKUP_ELSEWHERE: &str =
    "This is a text backup, not a database backup, so it can't be restored here.";
/// A failed restore, the database as it was before written back and
/// checked ([`DbSaveOutcome::Restored`] `{ verified: true }`).
pub const RESTORE_UNDONE_CHECKED: &str =
    "The restore failed, so the database as it was before was written back and checked.";
/// [`DbSaveOutcome::Restored`] `{ verified: false }` after a restore.
pub const RESTORE_UNDONE_UNCHECKED: &str = "The restore failed. The database as it was before was written back but couldn't be checked; open the database again to see what it holds.";
/// [`DbSaveOutcome::RestoreFailed`] after a restore.
pub const RESTORE_NOT_UNDONE: &str = "The restore failed and the database as it was before couldn't be written back. It is kept on this computer as the newest backup: use Restore… to try again.";
/// [`DbSaveOutcome::WriteUncertain`] `{ restored: Some(true) }` after a
/// restore.
pub const RESTORE_MAYBE_CHECKED: &str = "The restore may have been written; the database as it was before was written back and checked.";
/// [`DbSaveOutcome::WriteUncertain`] `{ restored: Some(false) }` after a
/// restore.
pub const RESTORE_MAYBE_UNCHECKED: &str = "The restore may have been written; the database as it was before was written back but couldn't be checked.";
/// [`DbSaveOutcome::WriteUncertain`] `{ restored: None }` after a restore.
pub const RESTORE_UNSETTLED: &str = "The restore may have been written, and the database was still changing on the device, so the database as it was before wasn't written back. It is kept on this computer as the newest backup: use Restore… once the app is stopped.";

impl DbSaveOutcome {
    /// What the dialog says about a failed restore (`None` when nothing
    /// was written). What goes back here is the record the restore took of
    /// the database as it was before.
    pub fn restore_text(&self) -> Option<&'static str> {
        match self {
            DbSaveOutcome::Untouched => None,
            DbSaveOutcome::Restored { verified: true } => Some(RESTORE_UNDONE_CHECKED),
            DbSaveOutcome::Restored { verified: false } => Some(RESTORE_UNDONE_UNCHECKED),
            DbSaveOutcome::RestoreFailed => Some(RESTORE_NOT_UNDONE),
            DbSaveOutcome::RestoreUncertain => Some(RESTORE_UNCERTAIN),
            DbSaveOutcome::WriteUncertain {
                restored: Some(true),
            } => Some(RESTORE_MAYBE_CHECKED),
            DbSaveOutcome::WriteUncertain {
                restored: Some(false),
            } => Some(RESTORE_MAYBE_UNCHECKED),
            DbSaveOutcome::WriteUncertain { restored: None } => Some(RESTORE_UNSETTLED),
        }
    }
}

/// A request to write a database backup back (see
/// `ToolCommand::RestoreDatabase`).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DbRestoreRequest {
    /// The device database the record was taken of.
    pub path: String,
    /// The record (a database backup of `path` on this device).
    pub id: BackupId,
    /// The files open in a viewer: their newest backup is never pruned
    /// (`path` always counts as open).
    pub pinned: Vec<String>,
    /// The caller's number for this restore; the answer echoes it.
    pub request: u64,
}

impl fmt::Debug for DbRestoreRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbRestoreRequest")
            .field("path_len", &self.path.len())
            .field("id", &self.id)
            .field("pinned", &self.pinned.len())
            .field("request", &self.request)
            .finish()
    }
}

/// Whether every part of `backup` can be staged (`times.stage_cap`), so
/// that it can be written back.
fn fits_staging(backup: &BackupInfo, times: &SaveTimes) -> bool {
    backup.parts.iter().all(|p| p.size <= times.stage_cap)
}

/// Why a record can't be restored here.
enum RecordError {
    /// A part is larger than can be staged.
    TooLarge,
    /// Not a backup of that path on that device (any more).
    Gone,
    /// A text backup.
    Text,
    /// Unreadable, or its parts don't match its sidecar or make no
    /// database.
    Damaged(std::io::Error),
}

/// Record `id`'s parts, main first, each checked against its sidecar
/// (`read_database`): only a database record of `path` on `device` whose
/// parts make one database, each no larger than `times.stage_cap`.
/// Blocking.
fn read_record(
    store: &BackupStore,
    device: &str,
    path: &str,
    id: &BackupId,
    times: &SaveTimes,
) -> Result<Vec<(DbPart, PathBuf, String)>, RecordError> {
    match store.list(device, path).iter().find(|b| b.id == *id) {
        None => return Err(RecordError::Gone),
        Some(b) if !b.is_database() => return Err(RecordError::Text),
        // `read_database` checks each part's size against the same sidecar.
        Some(b) if !fits_staging(b, times) => return Err(RecordError::TooLarge),
        Some(_) => {}
    }
    let parts = store
        .read_database(device, id)
        .map_err(RecordError::Damaged)?;
    if !makes_one_database(&parts) {
        return Err(RecordError::Damaged(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "The backup's parts don't make one database",
        )));
    }
    Ok(parts)
}

/// Why a state with a part that isn't a regular file can't be written over.
fn not_regular_reason(state: &DeviceDbState) -> Option<String> {
    let odd = state.not_regular();
    if odd.is_empty() {
        return None;
    }
    let names: Vec<String> = odd
        .iter()
        .map(|p| match p {
            DbPart::Main => "main file".to_owned(),
            other => format!("{} file", other.suffix()),
        })
        .collect();
    Some(format!(
        "Its {} isn't a regular file any more, so nothing was written.",
        names.join(" and ")
    ))
}

/// The device's state after `parts` were written: each part's SHA-256,
/// the others absent.
fn hashes_of(parts: &[(DbPart, PathBuf, String)]) -> DbHashes {
    let sha = |want: DbPart| {
        parts
            .iter()
            .find(|(p, _, _)| *p == want)
            .map(|(_, _, sha)| sha.clone())
    };
    DbHashes {
        main: sha(DbPart::Main).unwrap_or_default(),
        wal: sha(DbPart::Wal),
        journal: sha(DbPart::Journal),
    }
}

/// Refused: a save (or another restore) of this database runs.
fn save_running(path: &str, request: u64) -> ToolUpdate {
    ToolUpdate::DatabaseSaveFailed {
        path: path.to_owned(),
        request,
        error: uerr("A save of this file is still running", SAVE_RUNNING, ""),
        outcome: DbSaveOutcome::Untouched,
    }
}

/// Writes database backup `req.id` back over `req.path` on `t`, in the
/// save's order:
/// 1. the record is read and checked on this computer (`read_database`:
///    only a database record of this path on this device, every part the
///    size and SHA-256 its sidecar names, the parts one database); nothing
///    reaches the device before that; the record is held so that no prune
///    removes it while it is written;
/// 2. the owner is read again, stopped, and the path proven on the device
///    (`resolve_owned`); one write per resolved file;
/// 3. the device's main file, `-wal` and `-journal` are hashed (a part that
///    isn't a regular file refuses) and backed up as one more record, which
///    must hash to what was seen: never a write without a backup;
/// 4. the app must still be stopped (else it is stopped once more; still
///    running: "<app> started again; nothing was written");
/// 5. [`write_parts`] stages and checks every part, writes the main file
///    with [`DB_INPLACE_SCRIPT`] (which removes `-wal`, `-shm` and
///    `-journal`), makes each recorded `-wal` and `-journal` again with
///    [`DB_CREATE_SCRIPT`], and checks every file.
///
/// A restore whose write changed something and then failed, or couldn't be
/// checked, writes the record of step 3 back through [`write_parts`] and
/// says whether that was checked ([`DbSaveOutcome::restore_text`]); a write
/// whose answer never came is waited out as `times` says first. While a
/// save of an edit copy of `req.path` in `copies` holds its lock, the
/// restore is refused ([`SAVE_RUNNING`]). Answers `DatabaseSaved` (no edit
/// copy's `base/` changes: `baseline_kept` is false) or
/// `DatabaseSaveFailed`.
pub(crate) async fn restore_database_on(
    t: &Target,
    store: &BackupStore,
    device: &str,
    req: DbRestoreRequest,
    copies: &[CopyRef],
    times: &SaveTimes,
) -> ToolUpdate {
    let a = Answer {
        path: &req.path,
        request: req.request,
        name: name_for_text(&req.path),
        verb: "restore",
    };
    if !plain_path(&req.path) {
        return a.failed(bad_path(), DbSaveOutcome::Untouched);
    }
    let saving = copies
        .iter()
        .any(|c| c.edit.as_ref().is_some_and(|e| e.remote == req.path) && c.save.is_held());
    if saving {
        return save_running(&req.path, req.request);
    }

    // The record, checked on this computer before anything else, and held
    // (the backup below may prune).
    let _held = store.hold(&req.id);
    let parts = {
        let (s, d, p, id) = (
            store.clone(),
            device.to_owned(),
            req.path.clone(),
            req.id.clone(),
        );
        let times = *times;
        tokio::task::spawn_blocking(move || read_record(&s, &d, &p, &id, &times))
            .await
            .unwrap_or_else(|_| {
                Err(RecordError::Damaged(std::io::Error::other(
                    "the read stopped",
                )))
            })
    };
    let parts = match parts {
        Ok(parts) => parts,
        Err(RecordError::Gone) => {
            return a.refused(
                "That backup isn't there any more. Choose another backup of this database.",
                "",
            );
        }
        Err(RecordError::Text) => return a.refused(TEXT_BACKUP_ELSEWHERE, ""),
        Err(RecordError::TooLarge) => return a.refused(TOO_LARGE_TO_RESTORE, ""),
        Err(RecordError::Damaged(e)) => {
            return a.refused(
                "That backup couldn't be read or doesn't match its record, so nothing was written. Choose another backup of this database.",
                e.kind().to_string(),
            );
        }
    };
    let Some(owner) = db_owner(&req.path) else {
        return a.refused(super::dbowner::NO_OWNER, "");
    };
    if let Some(reason) = db_edit_block(t.root, &req.path) {
        return a.refused(reason, "");
    }

    // The owner, read again and stopped; the path proven on the device.
    let app_id = match check_owner(t, &owner).await {
        Ok(id) => id,
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    };
    if let Err(e) = stop_owner(t, &owner).await {
        return a.failed(e, DbSaveOutcome::Untouched);
    }
    let resolved = match resolve_owned(t, &req.path, &owner, app_id).await {
        Ok(r) => r,
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    };
    let uid = app_uid(owner.user, app_id);
    let access = DataAccess::for_path(t, &resolved);
    let Some(_resolved_slot) = resolved_slot(device, &resolved) else {
        return save_running(&req.path, req.request);
    };

    // What is there now, backed up first.
    let state = match db_hashes(t, &access, &resolved).await {
        Ok(s) => s,
        Err(details) => {
            return a.refused(
                "The database's files couldn't be checked on the device. Try again in a moment.",
                details,
            );
        }
    };
    if let Some(reason) = not_regular_reason(&state) {
        return a.refused(&reason, "");
    }
    if state.main == PartState::Absent {
        return a.refused(
            "The database isn't on the device any more, so nothing was written.",
            "",
        );
    }
    let mut pinned = req.pinned.clone();
    if !pinned.contains(&req.path) {
        pinned.push(req.path.clone());
    }
    let source = DbSource {
        resolved: &resolved,
        uid,
    };
    let (backup, note) = match backup_database(
        t,
        &access,
        store,
        device,
        &req.path,
        &source,
        &state.present(),
        &pinned,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    };
    // Held for the rest of the restore: it is what goes back on a failure.
    let _before = store.hold(&backup.id);
    if !backup_matches(&backup, &state) {
        return a.refused(
            "The database changed on the device while it was backed up, so nothing was written. Try again.",
            "",
        );
    }
    // What was there must be one that can be written back.
    if !fits_staging(&backup, times) {
        return a.refused(TOO_LARGE_TO_RESTORE, "");
    }

    // The app must still be stopped.
    match running_after_restop(t, &owner).await {
        Ok(false) => {}
        Ok(true) => return a.failed(started_again(&owner), DbSaveOutcome::Untouched),
        Err(e) => return a.failed(e, DbSaveOutcome::Untouched),
    }

    // The write and its check.
    let (cause, left) = match write_parts(t, &access, &owner, uid, &resolved, &parts).await {
        Ok(PartsCheck::Verified) => {
            return ToolUpdate::DatabaseSaved {
                path: req.path.clone(),
                request: req.request,
                baseline: hashes_of(&parts),
                backup,
                pruned: note.removed,
                baseline_kept: false,
            };
        }
        Ok(PartsCheck::Unchecked(details)) => (
            format!("The database couldn't be checked after the write: {details}"),
            PartsLeft::Touched,
        ),
        Err(PartsError {
            error,
            left: PartsLeft::Untouched,
        }) => {
            return a.failed(
                uerr(a.title(), error.next_step, error.details),
                DbSaveOutcome::Untouched,
            );
        }
        Err(PartsError { error, left }) => (
            [error.next_step, error.details]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
            left,
        ),
    };

    // The write failed or can't be told: what was there goes back.
    let back = if left == PartsLeft::NoAnswer {
        if wait_until_stable(t, &access, &resolved, times).await {
            uncertain(
                restore_backup(t, &access, &owner, uid, &resolved, store, device, &backup).await,
            )
        } else {
            WriteBack {
                outcome: DbSaveOutcome::WriteUncertain { restored: None },
                gone: false,
            }
        }
    } else {
        restore_backup(t, &access, &owner, uid, &resolved, store, device, &backup).await
    };
    a.failed(
        uerr(
            a.title(),
            back.text(DbSaveOutcome::restore_text).unwrap_or_default(),
            cause,
        ),
        back.outcome,
    )
}

/// `RestoreDatabase` on device `id`.
pub(crate) async fn restore_database(
    core: &SharedCore,
    id: &str,
    req: DbRestoreRequest,
) -> ToolUpdate {
    let Some(_slot) = WriteSlot::take(id, &req.path) else {
        return save_running(&req.path, req.request);
    };
    let t = match target(core, id).await {
        Ok(t) => t,
        Err(error) => {
            return ToolUpdate::DatabaseSaveFailed {
                path: req.path,
                request: req.request,
                error,
                outcome: DbSaveOutcome::Untouched,
            };
        }
    };
    core.edit_sweeps.ensure_swept(&t, id).await;
    let copies: Vec<CopyRef> = core
        .live()
        .get(id)
        .map(|l| l.db_copies.iter().map(|c| c.describe()).collect())
        .unwrap_or_default();
    let store = BackupStore::new(core.paths.backups.clone());
    restore_database_on(&t, &store, id, req, &copies, &SAVE_TIMES).await
}

/// Whether the app runs again (a broadcast or a job may wake it), right
/// before a write: if it does, it is stopped once more and checked again.
async fn running_after_restop(t: &Target, owner: &DbOwner) -> Result<bool, UserError> {
    let running = running_or_error(t, owner).await?;
    if !running {
        return Ok(false);
    }
    match t
        .adb
        .force_stop_user(&t.serial, &owner.package, owner.user)
        .await
    {
        Ok(()) => running_or_error(t, owner).await,
        Err(e) => Err(uerr(
            format!("Couldn't stop {}", owner.package),
            "Nothing was written. Try again.",
            e.to_string(),
        )),
    }
}

/// The app runs again after it was stopped twice: "<app> started again;
/// nothing was written".
fn started_again(owner: &DbOwner) -> UserError {
    uerr(
        format!("{} started again; nothing was written", owner.package),
        "Close it on the device and try again.",
        "",
    )
}

/// Writes `backup` back over `resolved` (the automatic restore).
#[allow(clippy::too_many_arguments)]
async fn restore_backup(
    t: &Target,
    access: &DataAccess,
    owner: &DbOwner,
    uid: u64,
    resolved: &str,
    store: &BackupStore,
    device: &str,
    backup: &BackupInfo,
) -> WriteBack {
    // Held: another save's backup may prune while this one is written.
    let _held = store.hold(&backup.id);
    // `Err(true)`: the record is gone (no file, or no longer listed).
    let parts = {
        let (s, d, id, p) = (
            store.clone(),
            device.to_owned(),
            backup.id.clone(),
            backup.path.clone(),
        );
        tokio::task::spawn_blocking(move || {
            s.read_database(&d, &id).map_err(|e| {
                e.kind() == std::io::ErrorKind::NotFound
                    || !s.list(&d, &p).iter().any(|b| b.id == id)
            })
        })
        .await
        .unwrap_or(Err(false))
    };
    let (outcome, gone) = match parts {
        Ok(parts) => match write_parts(t, access, owner, uid, resolved, &parts).await {
            Ok(PartsCheck::Verified) => (DbSaveOutcome::Restored { verified: true }, false),
            Ok(PartsCheck::Unchecked(_)) => (DbSaveOutcome::Restored { verified: false }, false),
            // No answer: the write-back may not have finished (or may
            // still run), so it is neither done nor known to have failed.
            Err(PartsError {
                left: PartsLeft::NoAnswer,
                ..
            }) => (DbSaveOutcome::RestoreUncertain, false),
            Err(_) => (DbSaveOutcome::RestoreFailed, false),
        },
        Err(gone) => (DbSaveOutcome::RestoreFailed, gone),
    };
    WriteBack { outcome, gone }
}

/// The slot of the resolved file (a prefix keeps it apart from the
/// as-typed slots): two spellings of one file never save at once.
pub(crate) fn resolved_slot(device: &str, resolved: &str) -> Option<WriteSlot> {
    WriteSlot::take(device, &format!("resolved:{resolved}"))
}

/// Refused while another save or restore of the same file runs.
fn busy(path: &str, request: u64) -> ToolUpdate {
    ToolUpdate::DatabaseSaveFailed {
        path: path.to_owned(),
        request,
        error: uerr(
            "A save of this file is still running",
            "Wait for it to end, then try again.",
            "",
        ),
        outcome: DbSaveOutcome::Untouched,
    }
}

/// `SaveDatabase` on device `id`.
pub(crate) async fn save_database(core: &SharedCore, id: &str, req: DbSaveRequest) -> ToolUpdate {
    let Some(_slot) = WriteSlot::take(id, &req.path) else {
        return busy(&req.path, req.request);
    };
    let t = match target(core, id).await {
        Ok(t) => t,
        Err(error) => {
            return ToolUpdate::DatabaseSaveFailed {
                path: req.path,
                request: req.request,
                error,
                outcome: DbSaveOutcome::Untouched,
            };
        }
    };
    core.edit_sweeps.ensure_swept(&t, id).await;
    let copies: Vec<CopyRef> = core
        .live()
        .get(id)
        .map(|l| l.db_copies.iter().map(|c| c.describe()).collect())
        .unwrap_or_default();
    let store = BackupStore::new(core.paths.backups.clone());
    save_database_on(
        &t,
        &store,
        id,
        req,
        &copies,
        aemu_platform::free_space,
        &SAVE_TIMES,
    )
    .await
}

#[cfg(all(test, unix))]
#[path = "dbsave_tests.rs"]
mod tests;
