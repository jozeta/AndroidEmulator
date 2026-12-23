//! Undo by replay (plan decision 5) and the save preparation (decision 7).
//!
//! Undo never edits the working copy in place: it copies the pristine
//! baseline into a scratch folder (`<edit>/undo/`), replays the kept
//! changes there, and swaps the scratch copy in only when every replayed
//! change did what it did the first time. Anything else leaves the working
//! copy as it was.

use std::cell::RefCell;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags, ffi};

use crate::edit::{RaisedLimits, run_to_end, same_file};
use crate::pages::account_pages;
use crate::rows::open_private;
use crate::schema::{MAX_PROBLEMS, missing_collation};
use crate::worker::FreeSpace;
use crate::{
    BROWSE_ONLY, CANCELLED, CELL_FILE_CAP, Change, ChangeSource, ChangeValue, CheckResult,
    Database, EditPaths, FINE_PROGRESS_STEPS, Fail, MAINT_TIMEOUT, MAX_SQL_LEN, OpenMode, SqlError,
    SqlValue, TableKind, authz, disable_load_extension, error_parts, plain_message, plain_name,
    raw_tables, run_pragma, text_of,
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
/// `WITHOUT ROWID` table) and the parent table it names; or, with
/// `warning` set, a table (empty: the whole database) whose foreign keys
/// couldn't be checked, with the reason. Names and reasons plain. Neither
/// blocks a save (spec call 2).
#[derive(Clone, PartialEq, Eq)]
pub struct FkViolation {
    pub table: String,
    pub rowid: Option<i64>,
    pub parent: String,
    pub warning: Option<String>,
}

impl fmt::Debug for FkViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FkViolation")
            .field("table_len", &self.table.len())
            .field("rowid", &self.rowid.is_some())
            .field("parent_len", &self.parent.len())
            .field("warning_len", &self.warning.as_ref().map(String::len))
            .finish()
    }
}

/// A copy made ready to save: its integrity, foreign key violations (at
/// most [`MAX_FK_SHOWN`], `fk_more` when there were more) and the main
/// file's size and SHA-256 (lower-case hex) as checked, which is all there
/// is to write: the save refuses any other bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SavePrep {
    pub integrity: CheckResult,
    pub fk: Vec<FkViolation>,
    pub fk_more: bool,
    pub size: u64,
    pub sha256: String,
}

impl fmt::Debug for SavePrep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavePrep")
            .field("integrity", &self.integrity)
            .field("fk", &self.fk.len())
            .field("fk_more", &self.fk_more)
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// The SHA-256 (lower-case hex) and length of a file, read once.
fn sha256_file(path: &std::path::Path) -> std::io::Result<(String, u64)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(buf.get(..n).unwrap_or_default());
        size = size.saturating_add(n as u64);
    }
    let hex = ctx
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((hex, size))
}

impl Database {
    /// Makes the edit copy ready to write back, under one [`MAINT_TIMEOUT`]:
    /// - `PRAGMA wal_checkpoint(TRUNCATE)` folds a `-wal` into the main
    ///   file ("The copy is busy; try again." when it can't);
    /// - `PRAGMA journal_mode=DELETE`, which must answer `delete`;
    /// - `PRAGMA integrity_check`; when a missing collation stops it, the
    ///   whole check runs on a read-only connection with byte-order stubs
    ///   for the missing collations (every structural problem counts), and
    ///   the tables whose index contents the host can't judge are listed
    ///   in `unchecked` (decision 7; see `check_integrity`);
    /// - `PRAGMA foreign_key_check`, at most [`MAX_FK_SHOWN`] rows; a check
    ///   that can't run is a warning in the same list, never a failure.
    ///
    /// Afterwards no `-wal` or `-journal` may be left beside the file, so
    /// the main file alone is the whole database. Edit mode only.
    pub fn prepare_save(&self) -> Result<SavePrep, SqlError> {
        if self.mode != OpenMode::Edit {
            return Err(SqlError::Denied(BROWSE_ONLY.into()));
        }
        // The stub check connection, opened only when a check needs it,
        // after the journal is folded (it reads the main file alone).
        let mut check: Option<CheckConn> = None;
        let (integrity, fk, fk_more) = self.run_for(MAINT_TIMEOUT, false, |conn| {
            fold_journal(conn)?;
            let mut integrity = self.check_integrity(conn, &mut check)?;
            // Independent of the pragma's own page checks, which SQLite
            // skips for some schemas (see `pages`).
            let expired = || self.guard.past_deadline();
            let pages = account_pages(conn, &self.path, MAX_PROBLEMS, &expired)?;
            if add_problems(&mut integrity.problems, pages) {
                integrity.ok = false;
            }
            let (fk, fk_more) = self.foreign_key_violations(conn, &mut check)?;
            Ok((integrity, fk, fk_more))
        })?;
        drop(check);
        for suffix in ["-wal", "-journal"] {
            if std::fs::symlink_metadata(beside(&self.path, suffix)).is_ok() {
                return Err(SqlError::Other(JOURNAL_LEFT.into()));
            }
        }
        // The bytes just checked: the save writes only these.
        let (sha256, size) = sha256_file(&self.path)
            .map_err(|_| SqlError::Other("The copy can't be read.".into()))?;
        Ok(SavePrep {
            integrity,
            fk,
            fk_more,
            size,
            sha256,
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
                    let run = || -> Result<(u64, i64), Fail> {
                        let mut stmt = conn.prepare(&change.sql)?;
                        let rows = match change.source {
                            ChangeSource::Grid => {
                                stmt.execute(rusqlite::params_from_iter(params.iter()))? as u64
                            }
                            ChangeSource::Sql => {
                                if stmt.readonly() {
                                    return Err(Fail::Own(SqlError::Other(
                                        NO_LONGER_WRITES.into(),
                                    )));
                                }
                                run_to_end(conn, &mut stmt)?
                            }
                        };
                        Ok((rows, conn.last_insert_rowid()))
                    };
                    // A full disk is Undo's lack of room, never a reason to
                    // offer discarding the changes.
                    run().map_err(|e| match e {
                        Fail::Sqlite(e) if e.sqlite_error_code() == Some(ErrorCode::DiskFull) => {
                            Fail::Own(SqlError::Other(NO_ROOM_TO_UNDO.into()))
                        }
                        other => other,
                    })
                })
            };
            let n = at + 1;
            match ran {
                Err(SqlError::Timeout) => return Err(SqlError::Timeout),
                Err(SqlError::Other(m)) if m == CANCELLED || m == NO_ROOM_TO_UNDO => {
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
    /// It needs a collation the host doesn't have (only that: a missing
    /// function or module is a failure, never a reason for a weaker check).
    NeedsCollation,
    /// It failed: the reason as a problem line.
    Failed(String),
}

fn interrupted(e: &rusqlite::Error) -> bool {
    e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted)
}

/// Runs a check pragma; only a time limit or a cancel is an error.
fn run_check(conn: &Connection, sql: &str) -> Result<Checked, Fail> {
    match check_rows(conn, sql) {
        Ok(rows) => Ok(Checked::Rows(
            rows.iter()
                .map(|r| plain_message(&String::from_utf8_lossy(r)))
                .collect(),
        )),
        Err(e) if interrupted(&e) => Err(e.into()),
        Err(e) => {
            let message = error_parts(&e).1;
            if missing_collation(&message).is_some() {
                Ok(Checked::NeedsCollation)
            } else {
                Ok(Checked::Failed(plain_message(&message)))
            }
        }
    }
}

/// A check's rows, raw (at most [`STUB_CHECK_ROWS`], each cut to
/// [`MAX_CHECK_ROW`] bytes).
fn check_rows(conn: &Connection, sql: &str) -> rusqlite::Result<Vec<Vec<u8>>> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        if out.len() >= STUB_CHECK_ROWS {
            break;
        }
        let bytes = match row.get_ref(0)? {
            ValueRef::Text(b) | ValueRef::Blob(b) => b,
            _ => &[][..],
        };
        out.push(bytes[..bytes.len().min(MAX_CHECK_ROW)].to_vec());
    }
    Ok(out)
}

/// Adds a check's problems (rows other than a lone `ok`) to `problems`,
/// at most [`MAX_PROBLEMS`] in all and each once; whether it found any.
fn add_problems(problems: &mut Vec<String>, rows: Vec<String>) -> bool {
    if rows.is_empty() || rows == ["ok"] {
        return false;
    }
    for row in rows {
        if problems.len() < MAX_PROBLEMS && !problems.contains(&row) {
            problems.push(row);
        }
    }
    true
}

/// Rows the whole check on the stub connection may give: structural lines
/// come first, then index content.
const STUB_CHECK_ROWS: usize = 1_000;
/// Bytes of a check row kept (longer rows are never dropped as index
/// lines, only cut).
const MAX_CHECK_ROW: usize = 4_096;
/// Collations the stub connection stubs at most (more stay missing, and
/// the check fails with them).
const MAX_STUBS: usize = 64;
/// Why a check that skipped tables isn't ok.
const TABLES_LEFT_OUT: &str = "Some tables couldn't be listed (too many, or names that aren't text), so they weren't checked.";

/// A read-only connection to the folded main file, never the edit
/// connection, for the checks a missing collation stops: each missing
/// collation is stubbed with a byte-order compare, which can't write and
/// so can't put a device index out of order (spec call 1 is about
/// writes). The stubbed names are kept for [`stubbed_indexes`].
struct CheckConn {
    // Dropped before `stubbed`, whose address SQLite holds.
    conn: Connection,
    stubbed: Box<RefCell<Vec<String>>>,
}

/// SQLite asks for a collation it doesn't have: stub it with a byte order
/// and record its name.
unsafe extern "C" fn stub_collation(
    arg: *mut c_void,
    db: *mut ffi::sqlite3,
    _encoding: c_int,
    name: *const c_char,
) {
    if arg.is_null() || name.is_null() {
        return;
    }
    // SAFETY: `arg` is the `RefCell` a live `CheckConn` owns (it outlives
    // its connection); `name` is a NUL-terminated string SQLite owns for
    // the call; `db` is the connection asking.
    unsafe {
        let stubbed = &*(arg as *const RefCell<Vec<String>>);
        let Ok(mut stubbed) = stubbed.try_borrow_mut() else {
            return;
        };
        if stubbed.len() >= MAX_STUBS {
            return;
        }
        let rc = ffi::sqlite3_create_collation_v2(
            db,
            name,
            ffi::SQLITE_UTF8,
            std::ptr::null_mut(),
            Some(byte_order),
            None,
        );
        if rc == ffi::SQLITE_OK {
            stubbed.push(CStr::from_ptr(name).to_string_lossy().into_owned());
        }
    }
}

/// The stub's order: a byte compare, a deterministic total order.
unsafe extern "C" fn byte_order(
    _arg: *mut c_void,
    left_len: c_int,
    left: *const c_void,
    right_len: c_int,
    right: *const c_void,
) -> c_int {
    // SAFETY: SQLite passes each side's pointer and length for the call.
    let side = |p: *const c_void, n: c_int| -> &[u8] {
        match usize::try_from(n) {
            Ok(n) if n > 0 && !p.is_null() => unsafe { std::slice::from_raw_parts(p.cast(), n) },
            _ => &[],
        }
    };
    match side(left, left_len).cmp(side(right, right_len)) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

impl Database {
    /// Opens the stub check connection (see [`CheckConn`]) on the main
    /// file: read-only, query-only, defensive, `trusted_schema` off, no
    /// extensions, and stopped by this database's time limit or cancel.
    fn check_conn(&self) -> Result<CheckConn, Fail> {
        let mut conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        for (config, on) in [
            (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
            (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false),
        ] {
            conn.set_db_config(config, on)?;
        }
        disable_load_extension(&conn).map_err(Fail::Own)?;
        for pragma in [
            "PRAGMA query_only=ON",
            "PRAGMA trusted_schema=OFF",
            "PRAGMA temp_store=MEMORY",
            "PRAGMA mmap_size=0",
        ] {
            run_pragma(&conn, pragma)?;
        }
        let stubbed = Box::new(RefCell::new(Vec::new()));
        // SAFETY: the connection is open; the pointer is to the boxed
        // `RefCell` the returned `CheckConn` keeps until after the
        // connection closes.
        let rc = unsafe {
            ffi::sqlite3_collation_needed(
                conn.handle(),
                &*stubbed as *const RefCell<Vec<String>> as *mut c_void,
                Some(stub_collation),
            )
        };
        if rc != ffi::SQLITE_OK {
            return Err(Fail::Own(SqlError::Other(
                "The copy couldn't be checked.".into(),
            )));
        }
        let guard = Arc::clone(&self.guard);
        let stop = Arc::clone(&self.search_stop);
        conn.progress_handler(
            FINE_PROGRESS_STEPS,
            Some(move || guard.past_deadline() || stop.load(Ordering::SeqCst)),
        )?;
        Ok(CheckConn { conn, stubbed })
    }
}

/// The stub connection, opened the first time it's needed.
fn checker<'a>(db: &Database, slot: &'a mut Option<CheckConn>) -> Result<&'a CheckConn, Fail> {
    if slot.is_none() {
        *slot = Some(db.check_conn()?);
    }
    slot.as_ref()
        .ok_or_else(|| Fail::Own(SqlError::Other("The copy couldn't be checked.".into())))
}

/// Exact names of the indexes with a key column in a stubbed collation.
fn stubbed_indexes(check: &CheckConn) -> rusqlite::Result<Vec<Vec<u8>>> {
    let stubbed = check.stubbed.borrow().clone();
    if stubbed.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = check.conn.prepare(
        "SELECT DISTINCT m.name, x.coll FROM main.sqlite_master AS m,
           pragma_index_xinfo(m.name, 'main') AS x
         WHERE m.type = 'index' AND x.key = 1",
    )?;
    let mut rows = stmt.query([])?;
    let mut out: Vec<Vec<u8>> = Vec::new();
    while let Some(row) = rows.next()? {
        let ValueRef::Text(name) = row.get_ref(0)? else {
            continue;
        };
        let ValueRef::Text(coll) = row.get_ref(1)? else {
            continue;
        };
        let coll = String::from_utf8_lossy(coll);
        if stubbed.iter().any(|s| s.eq_ignore_ascii_case(&coll)) && !out.iter().any(|n| n == name) {
            out.push(name.to_vec());
        }
    }
    Ok(out)
}

/// Whether `line` is one of the index-content lines `integrity_check`
/// gives for `index` (whose order a stub can't judge): `wrong # of entries
/// in index N`, `non-unique entry in index N` or `row <rowid> missing from
/// index N`, matched exactly.
fn is_index_content_line(line: &[u8], index: &[u8]) -> bool {
    let ends = |prefix: &[u8]| line.len() == prefix.len() + index.len() && line.ends_with(index);
    for prefix in [
        &b"wrong # of entries in index "[..],
        &b"non-unique entry in index "[..],
    ] {
        if ends(prefix) && line.starts_with(prefix) {
            return true;
        }
    }
    let tail = [&b" missing from index "[..], index].concat();
    let Some(middle) = line
        .strip_prefix(b"row ")
        .and_then(|rest| rest.strip_suffix(tail.as_slice()))
    else {
        return false;
    };
    let digits = middle.strip_prefix(b"-").unwrap_or(middle);
    !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
}

impl Database {
    /// `PRAGMA integrity_check` (decision 7, fix round 1). When the whole
    /// check needs a missing collation, it runs again on the stub
    /// connection: every structural line counts, and only the
    /// index-content lines of the stubbed indexes are dropped. Each table
    /// is then checked on the edit connection, and a table whose own check
    /// needs a missing collation is listed in `unchecked`. Any other reason
    /// the whole check can't run, or tables left out of the list, is not
    /// ok.
    fn check_integrity(
        &self,
        conn: &Connection,
        slot: &mut Option<CheckConn>,
    ) -> Result<CheckResult, Fail> {
        let not_ok = |reason: String| CheckResult {
            ok: false,
            problems: vec![reason],
            unchecked: Vec::new(),
        };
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
            Checked::Failed(reason) => return Ok(not_ok(reason)),
            Checked::NeedsCollation => {}
        }
        let check = checker(self, slot)?;
        let mut ok = match check_rows(
            &check.conn,
            &format!("PRAGMA main.integrity_check({STUB_CHECK_ROWS})"),
        ) {
            Ok(rows) => {
                let stubbed = stubbed_indexes(check)?;
                let kept: Vec<String> = rows
                    .iter()
                    .filter(|line| !stubbed.iter().any(|i| is_index_content_line(line, i)))
                    .map(|line| plain_message(&String::from_utf8_lossy(line)))
                    .collect();
                !add_problems(&mut problems, kept)
            }
            Err(e) if interrupted(&e) => return Err(e.into()),
            // Not ok, with the reason; the tables are still checked below.
            Err(e) => {
                add_problems(&mut problems, vec![plain_message(&error_parts(&e).1)]);
                false
            }
        };
        let mut unchecked = Vec::new();
        let tables = raw_tables(conn)?;
        for (name, kind) in &tables {
            if *kind != TableKind::Table {
                continue;
            }
            let sql = format!("PRAGMA main.integrity_check({})", sql_string(name));
            match run_check(conn, &sql)? {
                Checked::Rows(rows) => ok &= !add_problems(&mut problems, rows),
                Checked::NeedsCollation => unchecked.push(plain_name(name)),
                Checked::Failed(reason) => {
                    ok = false;
                    add_problems(&mut problems, vec![reason]);
                }
            }
        }
        let all: i64 = conn.query_row(
            "SELECT count(*) FROM main.sqlite_master WHERE type IN ('table', 'view')",
            [],
            |r| r.get(0),
        )?;
        if usize::try_from(all).unwrap_or(usize::MAX) > tables.len() {
            ok = false;
            add_problems(&mut problems, vec![TABLES_LEFT_OUT.into()]);
        }
        Ok(CheckResult {
            ok,
            problems,
            unchecked,
        })
    }

    /// `PRAGMA foreign_key_check` (spec call 2: never blocks a save). When
    /// the whole check fails on a missing collation it runs on the stub
    /// connection; when it still fails, each table is checked on its own
    /// (on the stub connection when one was needed), and a table whose
    /// check fails becomes a warning with its reason. Only a time limit or
    /// a cancel is an error.
    fn foreign_key_violations(
        &self,
        conn: &Connection,
        slot: &mut Option<CheckConn>,
    ) -> Result<(Vec<FkViolation>, bool), Fail> {
        let whole = "PRAGMA main.foreign_key_check";
        let error = match fk_rows(conn, whole) {
            Ok(found) => return Ok(found),
            Err(e) if interrupted(&e) => return Err(e.into()),
            Err(e) => e,
        };
        let stub = missing_collation(&error_parts(&error).1).is_some();
        let target = if stub {
            let check = checker(self, slot)?;
            match fk_rows(&check.conn, whole) {
                Ok(found) => return Ok(found),
                Err(e) if interrupted(&e) => return Err(e.into()),
                Err(_) => &check.conn,
            }
        } else {
            conn
        };
        let mut out = Vec::new();
        let listed: Vec<String> = raw_tables(conn)?
            .into_iter()
            .filter(|(_, kind)| *kind == TableKind::Table)
            .map(|(name, _)| name)
            .collect();
        // Tables past the list's cap, or with names that aren't text, are
        // not checked one by one: say so first, so the cap never hides it.
        let all: i64 = conn.query_row(
            "SELECT count(*) FROM main.sqlite_master WHERE type = 'table'",
            [],
            |r| r.get(0),
        )?;
        let left_out = u64::try_from(all)
            .unwrap_or(0)
            .saturating_sub(listed.len() as u64);
        if left_out > 0 {
            let tables = if left_out == 1 { "table" } else { "tables" };
            out.push(FkViolation {
                table: String::new(),
                rowid: None,
                parent: String::new(),
                warning: Some(format!(
                    "Foreign keys not checked for {left_out} {tables} that couldn't be listed."
                )),
            });
        }
        for name in listed {
            let sql = format!("PRAGMA main.foreign_key_check({})", sql_string(&name));
            let found = match fk_rows(target, &sql) {
                Ok((found, _)) => found,
                Err(e) if interrupted(&e) => return Err(e.into()),
                Err(e) => vec![FkViolation {
                    table: plain_name(&name),
                    rowid: None,
                    parent: String::new(),
                    warning: Some(plain_message(&format!(
                        "Foreign keys not checked: {}",
                        error_parts(&e).1
                    ))),
                }],
            };
            for violation in found {
                if out.len() == MAX_FK_SHOWN {
                    return Ok((out, true));
                }
                out.push(violation);
            }
        }
        Ok((out, false))
    }
}

/// `text` as a SQL string literal.
fn sql_string(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// The rows of a foreign key check: at most [`MAX_FK_SHOWN`], and whether
/// there were more.
fn fk_rows(conn: &Connection, sql: &str) -> rusqlite::Result<(Vec<FkViolation>, bool)> {
    let mut stmt = conn.prepare(sql)?;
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
            warning: None,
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
    // The handle must be the regular file just checked (not a link put
    // there since).
    if !same_file(&path, &file) || file.metadata().map_or(true, |m| m.len() != len) {
        return Err(missing());
    }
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
        return Err(SqlError::Other(format!(
            "Undo keeps at most {MAX_CHANGES} changes."
        )));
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
    // The replayed copy grows to about the working copy's size.
    let need = journal_set_size(&paths.baseline)?
        .max(journal_set_size(&paths.work).unwrap_or(0))
        .saturating_add(UNDO_MIN_FREE);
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
        let full = |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::StorageFull {
                SqlError::Other(NO_ROOM_TO_UNDO.into())
            } else {
                failed()
            }
        };
        std::io::copy(&mut source, &mut target).map_err(full)?;
        target.sync_all().map_err(full)?;
    }
    Ok(())
}

/// Makes a new owner-only folder (never one that exists).
fn make_private_dir(path: &Path) -> Result<(), SqlError> {
    #[cfg_attr(not(unix), allow(unused_mut))] // the mode is set on Unix only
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
    // The switch comes back on whatever the move did, so the reopened
    // copy matches what the view shows.
    let switched = match db.as_ref() {
        Ok(reopened) if fk_on => reopened.set_foreign_keys(true),
        Ok(_) => Ok(()),
        Err(e) => Err(e.clone()),
    };
    moved?;
    switched?;
    Ok(RebuildOutcome::Done)
}

/// Why requests fail after the copy couldn't be opened again (the copy's
/// state is then unknown to its caller).
pub const REOPEN_FAILED: &str = "The copy couldn't be opened again. Close it and open it again.";
/// Undo's answer when the swap into place failed part-way: the copy's
/// state is unknown to its caller.
pub const SWAP_FAILED: &str = "The undone copy couldn't be put in place.";

fn move_into_place(scratch: &Path, work: &Path) -> Result<(), SqlError> {
    let failed = || SqlError::Other(SWAP_FAILED.into());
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
        // The SHA-256 of the very bytes checked, for the save to prove.
        let bytes = std::fs::read(&work).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        let want: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(prep.sha256, want);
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
        // Damage blocks the save.
        assert!(prep.integrity.blocks_save());
        assert!(prep.integrity.missing_functions().is_empty());
    }

    /// An index expression or a `CHECK` constraint calling a function only
    /// Android has stops the check: not ok, but with its own flag, so the
    /// Save dialog warns ("Not checked here") rather than blocks.
    #[test]
    fn a_missing_function_in_an_index_warns_rather_than_blocks() {
        use rusqlite::functions::FunctionFlags;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.create_scalar_function(
            "phone_key",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            |ctx| ctx.get::<rusqlite::types::Value>(0),
        )
        .unwrap();
        conn.execute_batch(
            "CREATE TABLE t(a, b CHECK (phone_key(b) IS NOT NULL));
             CREATE INDEX t_key ON t(phone_key(a));
             INSERT INTO t VALUES (1, 2), (3, 4);",
        )
        .unwrap();
        drop(conn);
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok, "the check didn't run");
        assert_eq!(prep.integrity.missing_functions(), ["phone_key"]);
        assert!(
            !prep.integrity.blocks_save(),
            "{:?}",
            prep.integrity.problems
        );
        // A real problem beside it still blocks.
        let mut both = prep.integrity.clone();
        both.problems.push("row 3 missing from index t_key".into());
        assert!(both.blocks_save());
        // Not ok with no reason blocks too; ok never does.
        assert!(
            CheckResult {
                ok: false,
                ..CheckResult::default()
            }
            .blocks_save()
        );
        assert!(
            !CheckResult {
                ok: true,
                ..CheckResult::default()
            }
            .blocks_save()
        );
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
                parent: "parent".into(),
                warning: None,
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

    /// Table `l` (2 rows) with a LOCALIZED index on page 2's table, table
    /// `plain`, and a free list from a dropped table, as `probe2.py` built
    /// it; then one free-list leaf slot is pointed at `l`'s root page (2),
    /// so the next host insert would reuse that page.
    fn freelist_into_localized(path: &Path, extra: &str) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA page_size=4096;
             CREATE TABLE l(name TEXT);
             INSERT INTO l VALUES ('keep-me-1'), ('keep-me-2');
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE plain(a);
             CREATE TABLE junk(a);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 400)
             INSERT INTO junk SELECT randomblob(100) FROM c;
             DROP TABLE junk;
             {extra}
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name = 'l';
             PRAGMA writable_schema=OFF;"
        ))
        .unwrap();
        let root: i64 = conn
            .query_row(
                "SELECT rootpage FROM sqlite_master WHERE name = 'l'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(root, 2);
        drop(conn);
        let mut bytes = std::fs::read(path).unwrap();
        let trunk = u32::from_be_bytes(bytes[32..36].try_into().unwrap()) as usize;
        assert!(trunk > 0, "the fixture has a free list");
        let slot = (trunk - 1) * 4096 + 8;
        bytes[slot..slot + 4].copy_from_slice(&2u32.to_be_bytes());
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn freelist_pointing_into_localized_table_fails_integrity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        freelist_into_localized(&path, "");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok, "{:?}", prep.integrity.problems);
        assert!(
            prep.integrity
                .problems
                .iter()
                .any(|p| p.contains("2nd reference to page 2")),
            "{:?}",
            prep.integrity.problems
        );
        assert_eq!(prep.integrity.unchecked, vec!["l".to_string()]);
    }

    #[test]
    fn unknown_module_does_not_weaken_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        // A virtual table whose module the host lacks, beside the damage.
        freelist_into_localized(
            &path,
            "PRAGMA writable_schema=ON;
             INSERT INTO sqlite_master VALUES
               ('table', 'v', 'v', 0, 'CREATE VIRTUAL TABLE v USING nosuchmod()');
             PRAGMA writable_schema=OFF;",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok, "{:?}", prep.integrity.problems);
        assert!(
            prep.integrity
                .problems
                .iter()
                .any(|p| p.contains("2nd reference to page 2"))
        );
        assert_eq!(prep.integrity.unchecked, vec!["l".to_string()]);
    }

    #[test]
    fn a_stubbed_collation_hides_only_its_own_index_lines() {
        // No damage: the stub's order disagrees with the stored LOCALIZED
        // index, and only that index's content lines are dropped.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE l(name TEXT);
             INSERT INTO l VALUES ('B'), ('a'), ('C');
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE plain(a);
             INSERT INTO plain VALUES (1);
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
        assert_eq!(prep.integrity.unchecked, vec!["l".to_string()]);
    }

    fn fk_fixture(sql: &str) -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!("PRAGMA foreign_keys=OFF; {sql}"))
            .unwrap();
        drop(conn);
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        (dir, db)
    }

    #[test]
    fn fk_mismatch_is_a_warning() {
        // `parent.x` isn't unique: the whole check fails with "foreign key
        // mismatch"; `c3`'s orphan is still listed.
        let (_dir, db) = fk_fixture(
            "CREATE TABLE parent(id INTEGER, x TEXT);
             CREATE TABLE child(p REFERENCES parent(x));
             INSERT INTO child VALUES ('a');
             CREATE TABLE c3(n REFERENCES nowhere(id));
             INSERT INTO c3 VALUES (1);",
        );
        let prep = db.prepare_save().unwrap();
        let warning = prep
            .fk
            .iter()
            .find(|v| v.table == "child")
            .expect("child's check is a warning");
        let text = warning.warning.as_deref().unwrap();
        assert!(text.contains("foreign key mismatch"), "{text}");
        assert!(text.chars().all(|c| !c.is_control()));
        assert!(
            prep.fk
                .iter()
                .any(|v| v.table == "c3" && v.rowid == Some(1) && v.warning.is_none())
        );
        assert!(!prep.fk_more);
    }

    #[test]
    fn fk_on_localized_parent_is_checked_or_warned() {
        let (_dir, db) = fk_fixture(
            "CREATE TABLE p2(name TEXT UNIQUE COLLATE NOCASE);
             INSERT INTO p2 VALUES ('a');
             CREATE TABLE c2(n TEXT REFERENCES p2(name));
             INSERT INTO c2 VALUES ('a'), ('zz');
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name = 'p2';
             PRAGMA writable_schema=OFF;",
        );
        let prep = db.prepare_save().unwrap();
        let c2: Vec<&FkViolation> = prep.fk.iter().filter(|v| v.table == "c2").collect();
        assert!(!c2.is_empty(), "{:?}", prep.fk);
        // Checked with the stub: the orphan row, and nothing else.
        assert_eq!(
            c2,
            vec![&FkViolation {
                table: "c2".into(),
                rowid: Some(2),
                parent: "p2".into(),
                warning: None,
            }]
        );
    }

    /// `base/app.db` in WAL mode whose last 10 of 15 rows are only in its
    /// `-wal`, copied to `work/` as the core copies it.
    fn wal_copy() -> Copy {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.db");
        let writer = rusqlite::Connection::open(&source).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t(a);
                 WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5)
                 INSERT INTO t(rowid, a) SELECT x, x FROM c;
                 PRAGMA wal_checkpoint(TRUNCATE);
                 WITH RECURSIVE c(x) AS (SELECT 6 UNION ALL SELECT x + 1 FROM c WHERE x < 15)
                 INSERT INTO t(rowid, a) SELECT x, x FROM c;",
            )
            .unwrap();
        let mut paths = Vec::new();
        for sub in ["base", "work", "values"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
            paths.push(dir.path().join(sub).join("app.db"));
        }
        for main in &paths[..2] {
            std::fs::copy(&source, main).unwrap();
            std::fs::copy(dir.path().join("source.db-wal"), beside(main, "-wal")).unwrap();
        }
        drop(writer);
        Copy {
            paths: EditPaths {
                work: paths[1].clone(),
                baseline: paths[0].clone(),
                values: dir.path().join("values"),
            },
            dir,
        }
    }

    #[test]
    fn undo_from_a_wal_baseline_keeps_its_wal_rows() {
        let copy = wal_copy();
        let worker = DbWorker::spawn_edit(copy.paths.clone(), plenty);
        assert_eq!(ints(&worker, 1, "SELECT count(*) FROM t"), vec![15]);
        let c1 = apply(&worker, 2, set("t", 12, "a", SqlValue::Int(120)));
        apply(&worker, 3, set("t", 13, "a", SqlValue::Int(130)));
        assert_eq!(
            rebuild_with(&worker, 4, vec![c1]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Done))
        );
        assert_eq!(ints(&worker, 5, "SELECT count(*) FROM t"), vec![15]);
        assert_eq!(
            ints(
                &worker,
                6,
                "SELECT a FROM t WHERE rowid IN (12, 13) ORDER BY rowid"
            ),
            vec![120, 13]
        );
        // The baseline is untouched: still with its `-wal`.
        assert!(beside(&copy.paths.baseline, "-wal").exists());
        assert!(!copy.undo_dir().exists());
    }

    #[test]
    fn undo_from_a_baseline_with_a_hot_journal_rolls_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("h.db");
        let writer = rusqlite::Connection::open(&source).unwrap();
        writer
            .execute_batch(
                "CREATE TABLE t(a, b);
                 WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 2000)
                 INSERT INTO t(rowid, a, b) SELECT i, i, printf('%.200c', 'x') FROM c;
                 PRAGMA cache_size=1;
                 BEGIN;
                 UPDATE t SET a = -a, b = printf('%.300c', 'y');
                 DELETE FROM t WHERE a < -1000;",
            )
            .unwrap();
        let journal = dir.path().join("h.db-journal");
        assert!(std::fs::metadata(&journal).unwrap().len() > 0);
        let mut paths = Vec::new();
        for sub in ["base", "work", "values"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
            paths.push(dir.path().join(sub).join("app.db"));
        }
        for main in &paths[..2] {
            std::fs::copy(&source, main).unwrap();
            std::fs::copy(&journal, beside(main, "-journal")).unwrap();
        }
        writer.execute_batch("ROLLBACK").unwrap();
        drop(writer);
        let paths = EditPaths {
            work: paths[1].clone(),
            baseline: paths[0].clone(),
            values: dir.path().join("values"),
        };
        let worker = DbWorker::spawn_edit(paths.clone(), plenty);
        let c1 = apply(&worker, 1, set("t", 1, "a", SqlValue::Int(100)));
        apply(&worker, 2, set("t", 2, "a", SqlValue::Int(200)));
        assert_eq!(
            rebuild_with(&worker, 3, vec![c1]),
            DbReply::Rebuilt(Ok(RebuildOutcome::Done))
        );
        assert_eq!(ints(&worker, 4, "SELECT count(*) FROM t"), vec![2000]);
        assert_eq!(
            ints(
                &worker,
                5,
                "SELECT a FROM t WHERE rowid <= 3 ORDER BY rowid"
            ),
            vec![100, 2, 3]
        );
        assert_eq!(
            rows(&worker, 6, "SELECT total(a) FROM t WHERE rowid > 1"),
            vec![vec![Cell::Real((2000 * 2001 / 2 - 1) as f64)]]
        );
        // The baseline keeps its journal; the working copy has none.
        assert!(beside(&paths.baseline, "-journal").exists());
        assert!(!beside(&paths.work, "-journal").exists());
        assert!(!dir.path().join("undo").exists());
    }

    #[test]
    fn a_view_made_last_does_not_hide_freelist_damage() {
        // No Android collation: the plain whole check runs, but SQLite
        // makes it partial when a view is first in its schema hash.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=4096;
             CREATE TABLE l(name TEXT);
             INSERT INTO l VALUES ('keep-me-1'), ('keep-me-2');
             CREATE TABLE plain(a);
             CREATE TABLE junk(a);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 400)
             INSERT INTO junk SELECT randomblob(100) FROM c;
             DROP TABLE junk;
             CREATE VIEW vw AS SELECT * FROM l;",
        )
        .unwrap();
        drop(conn);
        let mut bytes = std::fs::read(&path).unwrap();
        let trunk = u32::from_be_bytes(bytes[32..36].try_into().unwrap()) as usize;
        let slot = (trunk - 1) * 4096 + 8;
        bytes[slot..slot + 4].copy_from_slice(&2u32.to_be_bytes());
        std::fs::write(&path, bytes).unwrap();
        // SQLite's own whole check misses it.
        let raw = rusqlite::Connection::open(&path).unwrap();
        let whole: String = raw
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(whole, "ok");
        drop(raw);

        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok);
        assert!(
            prep.integrity
                .problems
                .iter()
                .any(|p| p == "2nd reference to page 2"),
            "{:?}",
            prep.integrity.problems
        );
    }

    #[test]
    fn page_accounting_passes_healthy_files() {
        for vacuum in ["NONE", "FULL", "INCREMENTAL"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("app.db");
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA page_size=1024; PRAGMA auto_vacuum={vacuum};
                 CREATE TABLE big(a, b);
                 WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 300)
                 INSERT INTO big SELECT x, randomblob(3000) FROM c;
                 CREATE INDEX big_a ON big(a);
                 CREATE TABLE w(k TEXT PRIMARY KEY, v) WITHOUT ROWID;
                 INSERT INTO w SELECT printf('k%05d', a), b FROM big WHERE a < 100;
                 CREATE VIRTUAL TABLE ft USING fts5(x);
                 INSERT INTO ft SELECT printf('word%d other', a) FROM big;
                 CREATE VIEW vw AS SELECT a FROM big;
                 DELETE FROM big WHERE a % 3 = 0;
                 CREATE VIRTUAL TABLE voc USING fts5vocab(ft, 'row');"
            ))
            .unwrap();
            drop(conn);
            let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
            let prep = db.prepare_save().unwrap();
            assert!(prep.integrity.ok, "{vacuum}: {:?}", prep.integrity.problems);
        }
    }

    /// SQL that renames table `zz` to `a<0xff>`, a name that isn't UTF-8
    /// (so `raw_tables` skips it).
    const NOT_UTF8_TABLE: &str = "PRAGMA writable_schema=ON;
         UPDATE sqlite_master SET name = CAST(x'61ff' AS TEXT), tbl_name = CAST(x'61ff' AS TEXT),
           sql = CAST(x'435245415445205441424c45202261ff22286e29' AS TEXT)
           WHERE name = 'zz';
         PRAGMA writable_schema=OFF;";

    #[test]
    fn cut_table_list_is_not_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE l(name TEXT);
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE zz(n);
             {NOT_UTF8_TABLE}
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name = 'l';
             PRAGMA writable_schema=OFF;"
        ))
        .unwrap();
        drop(conn);
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let prep = db.prepare_save().unwrap();
        assert!(!prep.integrity.ok);
        assert!(
            prep.integrity.problems.iter().any(|p| p == TABLES_LEFT_OUT),
            "{:?}",
            prep.integrity.problems
        );
        assert_eq!(prep.integrity.unchecked, vec!["l".to_string()]);
    }

    #[test]
    fn fk_fallback_warns_about_tables_it_could_not_list() {
        let (_dir, db) = fk_fixture(&format!(
            "CREATE TABLE parent(id INTEGER, x TEXT);
             CREATE TABLE child(p REFERENCES parent(x));
             INSERT INTO child VALUES ('a');
             CREATE TABLE zz(n);
             {NOT_UTF8_TABLE}"
        ));
        let prep = db.prepare_save().unwrap();
        let left_out = prep
            .fk
            .iter()
            .find(|v| v.table.is_empty())
            .expect("a warning for the tables left out");
        assert_eq!(
            left_out.warning.as_deref(),
            Some("Foreign keys not checked for 1 table that couldn't be listed.")
        );
        assert!(prep.fk.iter().any(|v| v.table == "child"));
    }

    #[test]
    fn self_linked_freelist_trunk_is_one_problem_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=4096;
             CREATE TABLE keep(a);
             INSERT INTO keep VALUES (1);
             CREATE TABLE junk(a);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 800)
             INSERT INTO junk SELECT randomblob(4000) FROM c;
             DROP TABLE junk;",
        )
        .unwrap();
        drop(conn);
        let mut bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 3 << 20, "a file of a few MiB");
        let trunk = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        let at = (trunk as usize - 1) * 4096;
        // The first trunk names itself as the next one and lists nothing.
        bytes[at..at + 4].copy_from_slice(&trunk.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&0u32.to_be_bytes());
        std::fs::write(&path, bytes).unwrap();

        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let start = Instant::now();
        let prep = db.prepare_save().unwrap();
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(!prep.integrity.ok);
        assert!(prep.integrity.problems.len() <= crate::schema::MAX_PROBLEMS);
        drop(db);
        // The page accounting itself: the loop is one line.
        let conn = rusqlite::Connection::open(&path).unwrap();
        let Ok(lines) = crate::pages::account_pages(&conn, &path, 20, &|| false) else {
            panic!("the accounting failed");
        };
        assert!(lines.len() <= 20);
        let cycle = format!("Freelist: the trunk chain comes back to page {trunk}.");
        assert_eq!(
            lines.iter().filter(|p| **p == cycle).count(),
            1,
            "{lines:?}"
        );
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
            warning: Some("secret-w".into()),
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
