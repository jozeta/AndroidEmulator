//! Undo by replay (plan decision 5) and the save preparation (decision 7).
//!
//! Undo never edits the working copy in place: it copies the pristine
//! baseline into a scratch folder (`<edit>/undo/`), replays the kept
//! changes there, and swaps the scratch copy in only when every replayed
//! change did what it did the first time. Anything else leaves the working
//! copy as it was.

use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode};

use crate::edit::{RaisedLimits, run_to_end};
use crate::rows::open_private;
use crate::schema::{MAX_PROBLEMS, android_name};
use crate::worker::FreeSpace;
use crate::{
    BROWSE_ONLY, CANCELLED, CELL_FILE_CAP, Change, ChangeSource, ChangeValue, CheckResult,
    Database, EditPaths, Fail, MAINT_TIMEOUT, MAX_SQL_LEN, OpenMode, SqlError, SqlValue, TableKind,
    authz, error_parts, plain_message, plain_name, raw_tables, run_pragma, text_of,
};

/// Changes an edit copy keeps at most (Undo replays them all).
pub const MAX_CHANGES: usize = 1_000;
/// Why Undo didn't start.
pub const NO_ROOM_TO_UNDO: &str =
    "There isn't enough free disk space to undo. Free some space, or discard all changes.";
/// What the Undo dialog says when a replayed change didn't match.
pub const CANT_UNDO: &str = "Can't undo past this change. Discard all changes instead?";
/// Foreign key violations [`Database::prepare_save`] lists at most.
pub const MAX_FK_SHOWN: usize = 100;
/// Free disk space Undo leaves beyond its scratch copy: equal to
/// `aemu_platform::MIN_FREE_DISK` (this crate doesn't depend on it).
pub const UNDO_MIN_FREE: u64 = 1 << 30;

/// How a rebuild ended: every change replayed and the copy swapped in, or
/// stopped at change `at` (0-based) with the reason as plain text (the
/// working copy untouched). `Debug` shows the reason's length only.
#[derive(Clone, PartialEq, Eq)]
pub enum RebuildOutcome {
    Done,
    Stopped { at: usize, reason: String },
}

impl fmt::Debug for RebuildOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RebuildOutcome::Done => f.write_str("Done"),
            RebuildOutcome::Stopped { at, reason } => {
                write!(f, "Stopped {{ at: {at}, reason_len: {} }}", reason.len())
            }
        }
    }
}

/// A row `PRAGMA foreign_key_check` reports: its table, rowid (none for a
/// `WITHOUT ROWID` table) and the parent table it names. Names plain.
#[derive(Clone, PartialEq, Eq)]
pub struct FkViolation {
    pub table: String,
    pub rowid: Option<i64>,
    pub parent: String,
}

impl fmt::Debug for FkViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FkViolation")
            .field("table_len", &self.table.len())
            .field("rowid", &self.rowid.is_some())
            .field("parent_len", &self.parent.len())
            .finish()
    }
}

/// A copy made ready to save: its integrity, foreign key violations (at
/// most [`MAX_FK_SHOWN`], `fk_more` when there were more) and the main
/// file's size, which is all there is to write.
#[derive(Clone, PartialEq, Eq)]
pub struct SavePrep {
    pub integrity: CheckResult,
    pub fk: Vec<FkViolation>,
    pub fk_more: bool,
    pub size: u64,
}

impl fmt::Debug for SavePrep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavePrep")
            .field("integrity", &self.integrity)
            .field("fk", &self.fk.len())
            .field("fk_more", &self.fk_more)
            .field("size", &self.size)
            .finish()
    }
}

impl Database {
    /// Makes the edit copy ready to write back, under one [`MAINT_TIMEOUT`]:
    /// - `PRAGMA wal_checkpoint(TRUNCATE)` folds a `-wal` into the main
    ///   file ("The copy is busy; try again." when it can't);
    /// - `PRAGMA journal_mode=DELETE`, which must answer `delete`;
    /// - `PRAGMA integrity_check`; when that can't run because a collation
    ///   or function only Android has is missing, each table is checked on
    ///   its own and `PRAGMA quick_check` is tried, and the tables the host
    ///   can't check are listed in `unchecked` (decision 7);
    /// - `PRAGMA foreign_key_check`, at most [`MAX_FK_SHOWN`] rows, which
    ///   never fails the preparation.
    ///
    /// Afterwards no `-wal` or `-journal` may be left beside the file, so
    /// the main file alone is the whole database. Edit mode only.
    pub fn prepare_save(&self) -> Result<SavePrep, SqlError> {
        if self.mode != OpenMode::Edit {
            return Err(SqlError::Denied(BROWSE_ONLY.into()));
        }
        let (integrity, fk, fk_more) = self.run_for(MAINT_TIMEOUT, false, |conn| {
            fold_journal(conn)?;
            let integrity = check_integrity(conn)?;
            let (fk, fk_more) = foreign_key_violations(conn)?;
            Ok((integrity, fk, fk_more))
        })?;
        for suffix in ["-wal", "-journal"] {
            if std::fs::symlink_metadata(beside(&self.path, suffix)).is_ok() {
                return Err(SqlError::Other(JOURNAL_LEFT.into()));
            }
        }
        let size = std::fs::metadata(&self.path)
            .map_err(|_| SqlError::Other("The copy can't be read.".into()))?
            .len();
        Ok(SavePrep {
            integrity,
            fk,
            fk_more,
            size,
        })
    }

    /// Replays `changes` in order on this copy (Undo's scratch copy), each
    /// with its own foreign key switch and as it first ran: grid SQL with
    /// its parameters (stored ones read from `values`) under the grid's
    /// raised limits, SQL-box statements as typed. Stops at the first
    /// change that fails or changes another number of rows (or, for a grid
    /// insert, makes another rowid). A cancel, the handle giving the worker
    /// up or the time running out (`until`) is an error, never a stop.
    fn replay(
        &self,
        changes: &[Change],
        values: &Path,
        until: Instant,
        closed: &dyn Fn() -> bool,
    ) -> Result<RebuildOutcome, SqlError> {
        for (at, change) in changes.iter().enumerate() {
            if closed() {
                return Err(SqlError::Other(CANCELLED.into()));
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(SqlError::Timeout);
            }
            let params = match load_params(change, values) {
                Ok(params) => params,
                Err(reason) => return Ok(stopped(at, reason)),
            };
            if change.source == ChangeSource::Sql {
                if change.sql.len() > MAX_SQL_LEN {
                    return Ok(stopped(at, SqlError::TooLong.to_string()));
                }
                if let Err(e) = authz::gate(&change.sql) {
                    return Ok(stopped(at, e.to_string()));
                }
            }
            let switch = if change.fk {
                "PRAGMA foreign_keys=ON"
            } else {
                "PRAGMA foreign_keys=OFF"
            };
            self.run_for(left, false, |conn| Ok(run_pragma(conn, switch)?))?;
            let ran = {
                let _limits =
                    (change.source == ChangeSource::Grid).then(|| RaisedLimits::grid(&self.conn));
                self.run_for(left, true, |conn| {
                    let mut stmt = conn.prepare(&change.sql)?;
                    let rows = match change.source {
                        ChangeSource::Grid => {
                            stmt.execute(rusqlite::params_from_iter(params.iter()))? as u64
                        }
                        ChangeSource::Sql => {
                            if stmt.readonly() {
                                return Err(Fail::Own(SqlError::Other(NO_LONGER_WRITES.into())));
                            }
                            run_to_end(conn, &mut stmt)?
                        }
                    };
                    Ok((rows, conn.last_insert_rowid()))
                })
            };
            let n = at + 1;
            match ran {
                Err(SqlError::Timeout) => return Err(SqlError::Timeout),
                Err(SqlError::Other(m)) if m == CANCELLED => {
                    return Err(SqlError::Other(m));
                }
                Err(e) => return Ok(stopped(at, e.to_string())),
                Ok((rows, _)) if rows != change.rows => {
                    return Ok(stopped(
                        at,
                        format!(
                            "Change {n} changed {rows} rows this time, not {}.",
                            change.rows
                        ),
                    ));
                }
                Ok((_, last)) if change.inserted.is_some_and(|id| id != last) => {
                    return Ok(stopped(
                        at,
                        format!("Change {n} made a row with another rowid this time."),
                    ));
                }
                Ok(_) => {}
            }
        }
        Ok(RebuildOutcome::Done)
    }
}

/// Why the save preparation stopped with a journal still beside the copy.
const JOURNAL_LEFT: &str = "The copy still has a journal beside it; try again.";
/// Why a checkpoint or journal mode change couldn't run.
const BUSY: &str = "The copy is busy; try again.";
/// Why a replayed SQL-box statement didn't run.
const NO_LONGER_WRITES: &str = "This statement no longer changes anything.";
/// Why a stored value couldn't be replayed.
const VALUE_MISSING: &str = "A changed value kept on this computer is missing or was changed.";
/// Why Undo refused a list longer than [`MAX_CHANGES`].
const TOO_MANY_CHANGES: &str = "Undo keeps at most 1 000 changes.";
/// The folder beside `work/` the scratch copy is built in.
const UNDO_DIR: &str = "undo";
/// Bytes a stored value's name may have (they are decimal numbers).
const MAX_VALUE_NAME: usize = 10;
/// Bytes of stored values one change may read: what a grid edit accepts
/// from files.
const MAX_CHANGE_VALUES: u64 = CELL_FILE_CAP as u64 + (1 << 20);

fn stopped(at: usize, reason: String) -> RebuildOutcome {
    RebuildOutcome::Stopped {
        at,
        reason: plain_message(&reason),
    }
}

/// `path` with `suffix` added to its file name (`-wal`, `-journal`).
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

/// The checkpoint and the switch to `DELETE` journal mode.
fn fold_journal(conn: &Connection) -> Result<(), Fail> {
    let busy = || Fail::Own(SqlError::Other(BUSY.into()));
    match conn.query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(0) => {}
        Ok(_) => return Err(busy()),
        Err(e) if is_busy(&e) => return Err(busy()),
        Err(e) => return Err(e.into()),
    }
    match conn.query_row("PRAGMA main.journal_mode=DELETE", [], |r| {
        Ok(text_of(r.get_ref(0)?))
    }) {
        Ok(mode) if mode.eq_ignore_ascii_case("delete") => Ok(()),
        Ok(_) => Err(Fail::Own(SqlError::Other(
            "The copy's journal couldn't be folded into it.".into(),
        ))),
        Err(e) if is_busy(&e) => Err(busy()),
        Err(e) => Err(e.into()),
    }
}

/// What one check pragma gave.
enum Checked {
    /// Its rows, plain: `["ok"]` when nothing is wrong.
    Rows(Vec<String>),
    /// It needs a collation, function or module the host doesn't have.
    NeedsAndroid,
    /// It failed: the reason as a problem line.
    Failed(String),
}

/// Runs a check pragma; only a time limit or a cancel is an error.
fn run_check(conn: &Connection, sql: &str) -> Result<Checked, Fail> {
    let read = || -> rusqlite::Result<Vec<String>> {
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            if out.len() < MAX_PROBLEMS {
                out.push(plain_message(&text_of(row.get_ref(0)?)));
            }
        }
        Ok(out)
    };
    match read() {
        Ok(rows) => Ok(Checked::Rows(rows)),
        Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => Err(e.into()),
        Err(e) => {
            let message = error_parts(&e).1;
            if android_name(&message).is_some() || message.starts_with("no such module") {
                Ok(Checked::NeedsAndroid)
            } else {
                Ok(Checked::Failed(plain_message(&message)))
            }
        }
    }
}

/// Adds a check's problems (rows other than a lone `ok`) to `problems`,
/// at most [`MAX_PROBLEMS`] in all; whether it found any.
fn add_problems(problems: &mut Vec<String>, rows: Vec<String>) -> bool {
    if rows == ["ok"] {
        return false;
    }
    let room = MAX_PROBLEMS.saturating_sub(problems.len());
    problems.extend(rows.into_iter().take(room));
    true
}

/// `PRAGMA integrity_check`, or per table and `quick_check` when the whole
/// check needs something only Android has (decision 7).
fn check_integrity(conn: &Connection) -> Result<CheckResult, Fail> {
    let mut problems = Vec::new();
    match run_check(
        conn,
        &format!("PRAGMA main.integrity_check({MAX_PROBLEMS})"),
    )? {
        Checked::Rows(rows) => {
            let bad = add_problems(&mut problems, rows);
            return Ok(CheckResult {
                ok: !bad,
                problems,
                unchecked: Vec::new(),
            });
        }
        Checked::Failed(reason) => {
            return Ok(CheckResult {
                ok: false,
                problems: vec![reason],
                unchecked: Vec::new(),
            });
        }
        Checked::NeedsAndroid => {}
    }
    let mut ok = true;
    let mut unchecked = Vec::new();
    for (name, kind) in raw_tables(conn)? {
        if kind != TableKind::Table {
            continue;
        }
        let sql = format!("PRAGMA main.integrity_check({})", sql_string(&name));
        match run_check(conn, &sql)? {
            Checked::Rows(rows) => ok &= !add_problems(&mut problems, rows),
            Checked::NeedsAndroid => unchecked.push(plain_name(&name)),
            Checked::Failed(reason) => {
                ok = false;
                add_problems(&mut problems, vec![reason]);
            }
        }
    }
    // The whole-file checks (free pages, pages used twice). They compile
    // the same index checks, so a missing collation usually stops them
    // too; then they are left out.
    match run_check(conn, &format!("PRAGMA main.quick_check({MAX_PROBLEMS})"))? {
        Checked::Rows(rows) => ok &= !add_problems(&mut problems, rows),
        Checked::NeedsAndroid => {}
        Checked::Failed(reason) => {
            ok = false;
            add_problems(&mut problems, vec![reason]);
        }
    }
    Ok(CheckResult {
        ok,
        problems,
        unchecked,
    })
}

/// `text` as a SQL string literal.
fn sql_string(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The rows of `PRAGMA foreign_key_check`: at most [`MAX_FK_SHOWN`], and
/// whether there were more.
fn foreign_key_violations(conn: &Connection) -> Result<(Vec<FkViolation>, bool), Fail> {
    let mut stmt = conn.prepare("PRAGMA main.foreign_key_check")?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        if out.len() == MAX_FK_SHOWN {
            return Ok((out, true));
        }
        out.push(FkViolation {
            table: plain_name(&text_of(row.get_ref(0)?)),
            rowid: match row.get_ref(1)? {
                ValueRef::Integer(i) => Some(i),
                _ => None,
            },
            parent: plain_name(&text_of(row.get_ref(2)?)),
        });
    }
    Ok((out, false))
}

/// A change's parameters as values, stored ones read from `values`; the
/// reason as plain text when one can't be.
fn load_params(change: &Change, values: &Path) -> Result<Vec<SqlValue>, String> {
    let stored: u64 = change
        .params
        .iter()
        .map(|p| match p {
            ChangeValue::Stored { len, .. } => *len,
            ChangeValue::Inline(_) => 0,
        })
        .fold(0, u64::saturating_add);
    if stored > MAX_CHANGE_VALUES {
        return Err(VALUE_MISSING.into());
    }
    change
        .params
        .iter()
        .map(|param| match param {
            ChangeValue::Inline(value) => Ok(value.clone()),
            ChangeValue::Stored { name, len, blob } => read_stored(values, name, *len, *blob),
        })
        .collect()
}

/// A stored value: the regular file `values/<name>` (a decimal name, as
/// `apply` makes them) of exactly `len` bytes, text only if UTF-8.
fn read_stored(values: &Path, name: &str, len: u64, blob: bool) -> Result<SqlValue, String> {
    let missing = || VALUE_MISSING.to_string();
    if name.is_empty()
        || name.len() > MAX_VALUE_NAME
        || !name.bytes().all(|b| b.is_ascii_digit())
        || len > CELL_FILE_CAP as u64
    {
        return Err(missing());
    }
    let path = values.join(name);
    let meta = std::fs::symlink_metadata(&path).map_err(|_| missing())?;
    if !meta.file_type().is_file() || meta.len() != len {
        return Err(missing());
    }
    let file = std::fs::File::open(&path).map_err(|_| missing())?;
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(len + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| missing())?;
    if bytes.len() as u64 != len {
        return Err(missing());
    }
    if blob {
        Ok(SqlValue::Blob(bytes))
    } else {
        String::from_utf8(bytes)
            .map(SqlValue::Text)
            .map_err(|_| missing())
    }
}

/// What the worker lends a rebuild: how to point its cancel at the
/// database running now, and whether its handle has given it up.
pub(crate) struct RebuildHooks<'a> {
    pub(crate) attach: &'a dyn Fn(Option<&Database>),
    pub(crate) closed: &'a dyn Fn() -> bool,
}

/// Undo (decision 5): copies the baseline (with its `-wal` and `-journal`)
/// into `<edit>/undo/` after checking there is room for it and
/// [`UNDO_MIN_FREE`] more, replays `changes` there, and only when every one
/// matched swaps the scratch copy in for the working copy and reopens it
/// in `db` (with the working copy's foreign key switch). On a stop or any
/// error before the swap the working copy and `db` are untouched. The
/// scratch folder is removed on every path. All of it within
/// [`MAINT_TIMEOUT`].
pub(crate) fn rebuild(
    db: &mut Result<Database, SqlError>,
    paths: &EditPaths,
    free_space: FreeSpace,
    changes: &[Change],
    hooks: &RebuildHooks<'_>,
) -> Result<RebuildOutcome, SqlError> {
    let until = Instant::now() + MAINT_TIMEOUT;
    let working = db.as_ref().map_err(Clone::clone)?;
    if working.mode != OpenMode::Edit {
        return Err(SqlError::Denied(BROWSE_ONLY.into()));
    }
    if changes.len() > MAX_CHANGES {
        return Err(SqlError::Other(TOO_MANY_CHANGES.into()));
    }
    let (undo, scratch) = scratch_paths(&paths.work)?;
    // A folder left by a rebuild that never finished.
    remove_scratch(&undo);
    let outcome = replay_in_scratch(working, paths, free_space, changes, hooks, &scratch, until);
    let result = match outcome {
        // The handle gave the worker up: it no longer expects a swap.
        Ok(RebuildOutcome::Done) if (hooks.closed)() => Err(SqlError::Other(CANCELLED.into())),
        Ok(RebuildOutcome::Done) => swap_in(db, &paths.work, &scratch, hooks),
        other => other,
    };
    remove_scratch(&undo);
    result
}

/// `<edit>/undo/` and the scratch copy's path in it (named as the working
/// copy, which is `<edit>/work/<name>`).
fn scratch_paths(work: &Path) -> Result<(PathBuf, PathBuf), SqlError> {
    let lost = || SqlError::Other("The edit copy's folder can't be found.".into());
    let name = work.file_name().ok_or_else(lost)?;
    let edit = work.parent().and_then(Path::parent).ok_or_else(lost)?;
    let undo = edit.join(UNDO_DIR);
    let scratch = undo.join(name);
    Ok((undo, scratch))
}

/// Removes the scratch folder (never following a link to it).
fn remove_scratch(undo: &Path) {
    match std::fs::symlink_metadata(undo) {
        Ok(meta) if meta.is_dir() => {
            let _ = std::fs::remove_dir_all(undo);
        }
        Ok(_) => {
            let _ = std::fs::remove_file(undo);
        }
        Err(_) => {}
    }
}

fn replay_in_scratch(
    working: &Database,
    paths: &EditPaths,
    free_space: FreeSpace,
    changes: &[Change],
    hooks: &RebuildHooks<'_>,
    scratch: &Path,
    until: Instant,
) -> Result<RebuildOutcome, SqlError> {
    let undo = scratch
        .parent()
        .ok_or_else(|| SqlError::Other("The edit copy's folder can't be found.".into()))?;
    let edit = undo.parent().unwrap_or(undo);
    let need = journal_set_size(&paths.baseline)?.saturating_add(UNDO_MIN_FREE);
    match free_space(edit) {
        Ok(free) if free >= need => {}
        _ => return Err(SqlError::Other(NO_ROOM_TO_UNDO.into())),
    }
    make_private_dir(undo)?;
    copy_journal_set(&paths.baseline, scratch)?;
    let copy = Database::open_edit(scratch, working.timeout)?;
    (hooks.attach)(Some(&copy));
    let outcome = copy.replay(changes, &paths.values, until, hooks.closed);
    (hooks.attach)(Some(working));
    // Closing folds the scratch copy's own `-wal` back into it.
    drop(copy);
    outcome
}

/// The sizes of a database and its `-wal` and `-journal` together.
fn journal_set_size(main: &Path) -> Result<u64, SqlError> {
    let mut total = 0u64;
    for suffix in ["", "-wal", "-journal"] {
        match std::fs::symlink_metadata(beside(main, suffix)) {
            Ok(meta) if meta.file_type().is_file() => total = total.saturating_add(meta.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => {}
            _ => return Err(SqlError::Other(BASELINE_UNREADABLE.into())),
        }
    }
    Ok(total)
}

/// Why the baseline couldn't be copied.
const BASELINE_UNREADABLE: &str = "The original copy can't be read.";

/// Copies a database and its `-wal` and `-journal` (each when present, a
/// regular file only) to new owner-only files at `dest`.
fn copy_journal_set(main: &Path, dest: &Path) -> Result<(), SqlError> {
    let failed = || SqlError::Other(BASELINE_UNREADABLE.into());
    for suffix in ["", "-wal", "-journal"] {
        let from = beside(main, suffix);
        match std::fs::symlink_metadata(&from) {
            Ok(meta) if meta.file_type().is_file() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => continue,
            _ => return Err(failed()),
        }
        let mut source = std::fs::File::open(&from).map_err(|_| failed())?;
        let mut target = open_private(&beside(dest, suffix)).map_err(|_| failed())?;
        std::io::copy(&mut source, &mut target).map_err(|_| failed())?;
        target.sync_all().map_err(|_| failed())?;
    }
    Ok(())
}

/// Makes a new owner-only folder (never one that exists).
fn make_private_dir(path: &Path) -> Result<(), SqlError> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|_| SqlError::Other("Undo's scratch folder couldn't be made.".into()))
}

/// The swap (plan Task 4 step 3): close the working copy, remove its
/// `-wal`, `-shm` and `-journal`, rename the scratch copy (and its `-wal`
/// or `-journal`, if any) over it, and reopen it with [`Database::open_edit`]
/// in `db`, with the foreign key switch it had.
fn swap_in(
    db: &mut Result<Database, SqlError>,
    work: &Path,
    scratch: &Path,
    hooks: &RebuildHooks<'_>,
) -> Result<RebuildOutcome, SqlError> {
    let working = db.as_ref().map_err(Clone::clone)?;
    let fk_on = working.foreign_keys_on()?;
    let timeout = working.timeout;
    let search_total = working.search_total;
    (hooks.attach)(None);
    // Closes the working connection (folding its own `-wal`).
    *db = Err(SqlError::Other(REOPEN_FAILED.into()));
    let moved = move_into_place(scratch, work);
    match Database::open_edit(work, timeout) {
        Ok(mut reopened) => {
            reopened.search_total = search_total;
            (hooks.attach)(Some(&reopened));
            *db = Ok(reopened);
        }
        Err(e) => *db = Err(e),
    }
    moved?;
    let reopened = db.as_ref().map_err(Clone::clone)?;
    if fk_on {
        reopened.set_foreign_keys(true)?;
    }
    Ok(RebuildOutcome::Done)
}

/// Why requests fail after the copy couldn't be opened again.
const REOPEN_FAILED: &str = "The copy couldn't be opened again. Close it and open it again.";

fn move_into_place(scratch: &Path, work: &Path) -> Result<(), SqlError> {
    let failed = || SqlError::Other("The undone copy couldn't be put in place.".into());
    for suffix in ["-wal", "-shm", "-journal"] {
        match std::fs::remove_file(beside(work, suffix)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(failed()),
        }
    }
    std::fs::rename(scratch, work).map_err(|_| failed())?;
    for suffix in ["-wal", "-journal"] {
        let from = beside(scratch, suffix);
        if std::fs::symlink_metadata(&from).is_ok() {
            std::fs::rename(&from, beside(work, suffix)).map_err(|_| failed())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{DbReply, DbRequest, DbWorker};
    use crate::{
        Cell, ChangeValue, EditValue, GridEdit, MAINT_TIMEOUT, QUERY_TIMEOUT, RowKey, SqlOutcome,
        SqlValue,
    };
    use std::path::PathBuf;
    use std::time::Duration;

    fn plenty(_: &Path) -> std::io::Result<u64> {
        Ok(u64::MAX)
    }

    fn no_room(_: &Path) -> std::io::Result<u64> {
        Ok(0)
    }

    /// An edit folder as the core lays it out: `base/app.db` made by `sql`,
    /// `work/app.db` a copy of it, and an empty `values/`.
    struct Copy {
        dir: tempfile::TempDir,
        paths: EditPaths,
    }

    fn edit_copy(sql: &str) -> Copy {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        let work = dir.path().join("work");
        let values = dir.path().join("values");
        for d in [&base, &work, &values] {
            std::fs::create_dir(d).unwrap();
        }
        let baseline = base.join("app.db");
        let conn = rusqlite::Connection::open(&baseline).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        let work = work.join("app.db");
        std::fs::copy(&baseline, &work).unwrap();
        Copy {
            dir,
            paths: EditPaths {
                work,
                baseline,
                values,
            },
        }
    }

    impl Copy {
        fn undo_dir(&self) -> PathBuf {
            self.dir.path().join("undo")
        }
    }

    const ROWS_1_TO_5: &str = "CREATE TABLE t(a);
         WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5)
         INSERT INTO t(rowid, a) SELECT x, x FROM c;";

    fn ask(worker: &DbWorker, req: DbRequest) -> DbReply {
        let ticket = req.ticket();
        worker.send(req);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            for response in worker.poll() {
                if response.ticket == ticket {
                    return response.reply;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("no answer for ticket {ticket}");
    }

    fn apply(worker: &DbWorker, ticket: u64, edit: GridEdit) -> Change {
        match ask(worker, DbRequest::Apply { ticket, edit }) {
            DbReply::Changed(Ok(change)) => change,
            other => panic!("{other:?}"),
        }
    }

    fn execute(worker: &DbWorker, ticket: u64, sql: &str) -> Change {
        match ask(
            worker,
            DbRequest::Execute {
                ticket,
                sql: sql.into(),
            },
        ) {
            DbReply::Executed(Ok(SqlOutcome::Changed(change))) => change,
            other => panic!("{other:?}"),
        }
    }

    fn rows(worker: &DbWorker, ticket: u64, sql: &str) -> Vec<Vec<Cell>> {
        match ask(
            worker,
            DbRequest::Query {
                ticket,
                sql: sql.into(),
            },
        ) {
            DbReply::Rows(Ok(result)) => result.rows,
            other => panic!("{other:?}"),
        }
    }

    fn ints(worker: &DbWorker, ticket: u64, sql: &str) -> Vec<i64> {
        rows(worker, ticket, sql)
            .into_iter()
            .map(|row| match row.first() {
                Some(Cell::Int(i)) => *i,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn rebuild_with(worker: &DbWorker, ticket: u64, changes: Vec<Change>) -> DbReply {
        ask(worker, DbRequest::Rebuild { ticket, changes })
    }

    fn set(table: &str, rowid: i64, column: &str, value: SqlValue) -> GridEdit {
        GridEdit::Set {
            table: table.into(),
            key: RowKey::Rowid(rowid),
            column: column.into(),
            value: EditValue::Value(value),
        }
    }

    #[test]
    fn undo_rebuilds_without_the_last_change() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        let c1 = apply(&worker, 1, set("t", 1, "a", SqlValue::Int(10)));
        let c2 = apply(&worker, 2, set("t", 2, "a", SqlValue::Int(20)));
        let _c3 = apply(&worker, 3, set("t", 3, "a", SqlValue::Int(30)));
        assert_eq!(
            ints(&worker, 4, "SELECT a FROM t ORDER BY rowid"),
            vec![10, 20, 30, 4, 5]
        );
        assert_eq!(
            rebuild_with(&worker, 5, vec![c1, c2]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Done))
        );
        assert_eq!(
            ints(&worker, 6, "SELECT a FROM t ORDER BY rowid"),
            vec![10, 20, 3, 4, 5]
        );
        assert!(!copy.undo_dir().exists());
        // The rebuilt copy takes edits as before.
        apply(&worker, 7, set("t", 5, "a", SqlValue::Int(50)));
        assert_eq!(
            ints(&worker, 8, "SELECT a FROM t WHERE rowid = 5"),
            vec![50]
        );
    }

    #[test]
    fn undo_replays_stored_values() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        let big: Vec<u8> = (0..2u32 << 20).map(|i| (i % 251) as u8).collect();
        let c1 = apply(&worker, 1, set("t", 1, "a", SqlValue::Blob(big)));
        assert!(
            matches!(&c1.params[0], ChangeValue::Stored { blob: true, len, .. } if *len == 2 << 20),
            "{c1:?}"
        );
        apply(&worker, 2, set("t", 2, "a", SqlValue::Int(20)));
        assert_eq!(
            rebuild_with(&worker, 3, vec![c1]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Done))
        );
        assert_eq!(
            rows(
                &worker,
                4,
                "SELECT length(a), hex(substr(a, 1000, 3)), typeof(a) FROM t WHERE rowid = 1"
            ),
            vec![vec![
                Cell::Int(2 << 20),
                Cell::Text("F6F7F8".into()),
                Cell::Text("blob".into())
            ]]
        );
        assert_eq!(ints(&worker, 5, "SELECT a FROM t WHERE rowid = 2"), vec![2]);
    }

    #[test]
    fn undo_stops_when_a_replay_changes_other_rows_and_leaves_the_copy_alone() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        let mut c1 = execute(&worker, 1, "DELETE FROM t WHERE a > 4");
        assert_eq!(c1.rows, 1);
        let c2 = apply(&worker, 2, set("t", 1, "a", SqlValue::Int(10)));
        let _c3 = apply(&worker, 3, set("t", 2, "a", SqlValue::Int(20)));
        // As if the first run had changed other rows (a `random()` filter).
        c1.rows = 99;
        match rebuild_with(&worker, 4, vec![c1, c2]) {
            DbReply::Rebuilt(Ok(RebuildOutcome::Stopped { at: 0, reason })) => {
                assert!(!reason.is_empty());
                assert!(reason.chars().all(|c| !c.is_control()), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            ints(&worker, 5, "SELECT a FROM t ORDER BY rowid"),
            vec![10, 20, 3, 4]
        );
        assert!(!copy.undo_dir().exists());
    }

    #[test]
    fn undo_refuses_without_free_space() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn_edit(copy.paths.clone(), no_room);
        let c1 = apply(&worker, 1, set("t", 1, "a", SqlValue::Int(10)));
        apply(&worker, 2, set("t", 2, "a", SqlValue::Int(20)));
        assert_eq!(
            rebuild_with(&worker, 3, vec![c1]),
            DbReply::Rebuilt(Err(SqlError::Other(NO_ROOM_TO_UNDO.into())))
        );
        assert_eq!(
            ints(&worker, 4, "SELECT a FROM t ORDER BY rowid"),
            vec![10, 20, 3, 4, 5]
        );
        assert!(!copy.undo_dir().exists());
    }

    #[test]
    fn undo_keeps_each_changes_foreign_key_switch() {
        let copy = edit_copy(
            "CREATE TABLE parent(id INTEGER PRIMARY KEY);
             CREATE TABLE child(id INTEGER PRIMARY KEY,
                                p INTEGER REFERENCES parent(id) ON DELETE CASCADE);
             INSERT INTO parent VALUES (1), (2);
             INSERT INTO child VALUES (1, 1), (2, 1), (3, 2);",
        );
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        assert_eq!(
            ask(
                &worker,
                DbRequest::SetForeignKeys {
                    ticket: 1,
                    on: true
                }
            ),
            DbReply::Done(Ok(()))
        );
        let c1 = apply(
            &worker,
            2,
            GridEdit::Delete {
                table: "parent".into(),
                keys: vec![RowKey::Rowid(1)],
            },
        );
        assert!(c1.fk);
        assert_eq!(ints(&worker, 3, "SELECT count(*) FROM child"), vec![1]);
        assert_eq!(
            ask(
                &worker,
                DbRequest::SetForeignKeys {
                    ticket: 4,
                    on: false
                }
            ),
            DbReply::Done(Ok(()))
        );
        let c2 = apply(&worker, 5, set("child", 3, "p", SqlValue::Int(7)));
        assert!(!c2.fk);
        assert_eq!(
            rebuild_with(&worker, 6, vec![c1]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Done))
        );
        // The cascade ran again; the second change is gone.
        assert_eq!(ints(&worker, 7, "SELECT p FROM child"), vec![2]);
    }

    #[test]
    fn prepare_save_folds_the_wal_into_the_main_file() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.db");
        let writer = rusqlite::Connection::open(&source).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t(a);
                 WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5)
                 INSERT INTO t SELECT x FROM c;
                 PRAGMA wal_checkpoint(TRUNCATE);
                 WITH RECURSIVE c(x) AS (SELECT 6 UNION ALL SELECT x + 1 FROM c WHERE x < 15)
                 INSERT INTO t SELECT x FROM c;",
            )
            .unwrap();
        let work_dir = dir.path().join("work");
        std::fs::create_dir(&work_dir).unwrap();
        let work = work_dir.join("app.db");
        std::fs::copy(&source, &work).unwrap();
        std::fs::copy(
            dir.path().join("source.db-wal"),
            work_dir.join("app.db-wal"),
        )
        .unwrap();
        drop(writer);
        // The main file alone doesn't hold the last 10 rows yet.
        let alone = dir.path().join("alone");
        std::fs::create_dir(&alone).unwrap();
        std::fs::copy(&work, alone.join("before.db")).unwrap();
        assert_eq!(
            Database::open(&alone.join("before.db"))
                .unwrap()
                .count("t")
                .unwrap(),
            5
        );

        let db = Database::open_edit(&work, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(prep.integrity.ok, "{:?}", prep.integrity.problems);
        assert!(!work_dir.join("app.db-wal").exists());
        assert!(!work_dir.join("app.db-journal").exists());
        assert_eq!(db.info().unwrap().journal_mode, "delete");
        assert_eq!(prep.size, std::fs::metadata(&work).unwrap().len());
        drop(db);

        std::fs::copy(&work, alone.join("after.db")).unwrap();
        let fresh = Database::open(&alone.join("after.db")).unwrap();
        assert_eq!(fresh.count("t").unwrap(), 15);
        assert!(!alone.join("after.db-wal").exists());
    }

    #[test]
    fn prepare_save_reports_the_first_integrity_problem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=4096;
             CREATE TABLE t(a TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 2000)
             INSERT INTO t SELECT printf('%0100d', x) FROM c;
             CREATE TABLE u(b);",
        )
        .unwrap();
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        // Zero a leaf page of `t` in the middle of the file.
        let mut bytes = std::fs::read(&path).unwrap();
        let page = (pages / 2) as usize;
        bytes[(page - 1) * 4096..page * 4096].fill(0);
        std::fs::write(&path, bytes).unwrap();

        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok);
        let first = &prep.integrity.problems[0];
        assert!(!first.is_empty());
        assert!(first.chars().all(|c| !c.is_control()), "{first}");
    }

    #[test]
    fn integrity_with_an_untouched_localized_index_is_ok_with_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE l(name TEXT);
             INSERT INTO l VALUES ('b'), ('a');
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE plain(a);
             INSERT INTO plain VALUES (1), (2);
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name = 'l';
             PRAGMA writable_schema=OFF;",
        )
        .unwrap();
        drop(conn);
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(prep.integrity.ok, "{:?}", prep.integrity.problems);
        assert!(prep.integrity.problems.is_empty());
        assert_eq!(prep.integrity.unchecked, vec!["l".to_string()]);
    }

    #[test]
    fn foreign_key_violations_are_listed_not_fatal() {
        let copy = edit_copy(
            "PRAGMA foreign_keys=OFF;
             CREATE TABLE parent(id INTEGER PRIMARY KEY);
             CREATE TABLE child(id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id));
             INSERT INTO parent VALUES (1);
             INSERT INTO child VALUES (1, 1), (2, 5), (3, 6);",
        );
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        let prep = match ask(&worker, DbRequest::PrepareSave { ticket: 1 }) {
            DbReply::Prepared(Ok(prep)) => prep,
            other => panic!("{other:?}"),
        };
        assert!(prep.integrity.ok);
        assert_eq!(prep.fk.len(), 2);
        assert!(!prep.fk_more);
        assert_eq!(
            prep.fk[0],
            FkViolation {
                table: "child".into(),
                rowid: Some(2),
                parent: "parent".into()
            }
        );
        assert_eq!(prep.fk[1].rowid, Some(3));
    }

    #[test]
    fn undo_keeps_the_working_copys_foreign_key_switch() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        assert_eq!(
            ask(
                &worker,
                DbRequest::SetForeignKeys {
                    ticket: 1,
                    on: true
                }
            ),
            DbReply::Done(Ok(()))
        );
        let c1 = apply(&worker, 2, set("t", 1, "a", SqlValue::Int(10)));
        apply(&worker, 3, set("t", 2, "a", SqlValue::Int(20)));
        assert_eq!(
            rebuild_with(&worker, 4, vec![c1]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Done))
        );
        // The reopened copy still enforces foreign keys.
        assert!(apply(&worker, 5, set("t", 3, "a", SqlValue::Int(30))).fk);
    }

    #[test]
    fn a_given_up_rebuild_leaves_the_working_copy_alone() {
        let copy = edit_copy(ROWS_1_TO_5);
        let mut db = Ok(Database::open_edit(&copy.paths.work, QUERY_TIMEOUT).unwrap());
        let values = &copy.paths.values;
        let working = db.as_ref().unwrap();
        let c1 = working
            .apply(set("t", 1, "a", SqlValue::Int(10)), values)
            .unwrap();
        working
            .apply(set("t", 2, "a", SqlValue::Int(20)), values)
            .unwrap();
        let hooks = RebuildHooks {
            attach: &|_| {},
            closed: &|| true,
        };
        assert_eq!(
            rebuild(&mut db, &copy.paths, plenty, &[c1], &hooks),
            Err(SqlError::Other(CANCELLED.into()))
        );
        let working = db.as_ref().unwrap();
        assert_eq!(
            working
                .query("SELECT a FROM t ORDER BY rowid")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].clone())
                .collect::<Vec<_>>(),
            [10, 20, 3, 4, 5].map(Cell::Int).to_vec()
        );
        assert!(!copy.undo_dir().exists());
    }

    #[test]
    fn undo_stops_at_a_stored_value_that_changed() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        let c1 = apply(&worker, 1, set("t", 1, "a", SqlValue::Int(10)));
        let c2 = apply(
            &worker,
            2,
            set("t", 2, "a", SqlValue::Blob(vec![1; 2 << 20])),
        );
        apply(&worker, 3, set("t", 3, "a", SqlValue::Int(30)));
        let ChangeValue::Stored { name, .. } = &c2.params[0] else {
            panic!("{c2:?}");
        };
        std::fs::write(copy.paths.values.join(name), b"short").unwrap();
        assert!(matches!(
            rebuild_with(&worker, 4, vec![c1, c2]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Stopped { at: 1, .. }))
        ));
        assert_eq!(
            ints(&worker, 5, "SELECT a FROM t WHERE rowid = 3"),
            vec![30]
        );
        assert!(!copy.undo_dir().exists());
    }

    #[test]
    fn a_read_only_worker_refuses_to_rebuild_or_prepare() {
        let copy = edit_copy(ROWS_1_TO_5);
        let worker = DbWorker::spawn(copy.paths.work.clone());
        assert_eq!(
            rebuild_with(&worker, 1, Vec::new()),
            DbReply::Rebuilt(Err(SqlError::Denied(crate::BROWSE_ONLY.into())))
        );
        assert_eq!(
            ask(&worker, DbRequest::PrepareSave { ticket: 2 }),
            DbReply::Prepared(Err(SqlError::Denied(crate::BROWSE_ONLY.into())))
        );
    }

    #[test]
    fn the_per_table_check_still_finds_damage_beside_a_localized_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=4096;
             CREATE TABLE l(name TEXT);
             INSERT INTO l VALUES ('b'), ('a');
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE big(a TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 2000)
             INSERT INTO big SELECT printf('%0100d', x) FROM c;
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name = 'l';
             PRAGMA writable_schema=OFF;",
        )
        .unwrap();
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        let mut bytes = std::fs::read(&path).unwrap();
        let page = (pages / 2) as usize;
        bytes[(page - 1) * 4096..page * 4096].fill(0);
        std::fs::write(&path, bytes).unwrap();

        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok);
        assert!(!prep.integrity.problems.is_empty());
        assert_eq!(prep.integrity.unchecked, vec!["l".to_string()]);
    }

    #[test]
    fn long_requests_have_long_deadlines() {
        let want = 2 * MAINT_TIMEOUT + Duration::from_secs(2);
        assert_eq!(want, Duration::from_secs(242));
        let rebuild = DbRequest::Rebuild {
            ticket: 1,
            changes: Vec::new(),
        };
        assert_eq!(rebuild.answer_deadline(), want);
        assert_eq!(DbRequest::PrepareSave { ticket: 2 }.answer_deadline(), want);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let outcome = RebuildOutcome::Stopped {
            at: 2,
            reason: "secret-table".into(),
        };
        assert!(!format!("{outcome:?}").contains("secret"));
        let v = FkViolation {
            table: "secret-t".into(),
            rowid: Some(4),
            parent: "secret-p".into(),
        };
        assert!(!format!("{v:?}").contains("secret"));
        let req = DbRequest::Rebuild {
            ticket: 1,
            changes: vec![Change {
                sql: "UPDATE secret".into(),
                params: vec![],
                rows: 1,
                inserted: None,
                fk: false,
                source: crate::ChangeSource::Sql,
            }],
        };
        assert!(!format!("{req:?}").contains("secret"));
    }
}
