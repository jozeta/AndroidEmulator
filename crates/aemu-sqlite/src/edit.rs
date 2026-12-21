//! Changes to an edit copy, each recorded as a [`Change`]: grid edits keyed
//! by rowid or primary key ([`Database::apply`]) and SQL-box statements
//! ([`Database::execute`]); and the copy for Export database
//! ([`Database::snapshot_to`]).
//!
//! Grid SQL is built only from exact names the database has (never a
//! look-alike of a shown name), through [`quote_ident`], and `?n`
//! parameters. A grid edit runs inside its
//! own savepoint, so one that doesn't change the rows its keys name is
//! rolled back whole.

use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags};

use crate::rows::{
    ROW_GONE, RowKey, SqlValue, create_private, find_column, key_where, open_private,
};
use crate::schema::{KeyCols, editable_of, key_columns};
use crate::{
    BROWSE_ONLY, CELL_FILE_CAP, Database, Editable, Fail, MAINT_TIMEOUT, MAX_QUERY_ROWS,
    MAX_SQL_LEN, OpenMode, QueryResult, SqlError, authz, collect, find_table_exact,
    is_invisible_format, plain_char, quote_ident,
};

/// Rows one grid delete may name.
pub const MAX_DELETE_ROWS: usize = 1_000;
/// Bytes of a text or blob value a [`Change`] holds itself; a larger one is
/// kept as a file in the edit folder's `values/`.
pub const INLINE_VALUE_MAX: usize = 1 << 20;
/// Why a file can't be a cell's value.
pub const FILE_TOO_LARGE: &str = "The file is larger than 64 MiB.";
/// Characters of a text value [`Change::display`] shows.
const SHOWN_TEXT: usize = 200;
/// Characters of a whole [`Change::display`] line.
const SHOWN_LINE: usize = 2_000;
/// Parameters a grid statement may bind (SQLite's own default maximum):
/// a delete binds one per key value.
const GRID_VARIABLES: i32 = 32_766;
/// Room a row needs beyond its largest value (the record header and other
/// columns), so a value of [`CELL_FILE_CAP`] can be stored.
const GRID_ROW_ROOM: i32 = 1 << 20;
/// Names of stored values tried before giving up.
const MAX_VALUE_FILES: u32 = 100_000;

/// A value for a grid edit: typed, or read whole from a file (a blob, up to
/// [`CELL_FILE_CAP`]). `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub enum EditValue {
    Value(SqlValue),
    FromFile(PathBuf),
}

impl fmt::Debug for EditValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EditValue::Value(v) => f.debug_tuple("Value").field(v).finish(),
            EditValue::FromFile(p) => write!(f, "FromFile {{ path_len: {} }}", p.as_os_str().len()),
        }
    }
}

/// A change made in the grid. Table and column names are as listed.
#[derive(Clone, PartialEq)]
pub enum GridEdit {
    Set {
        table: String,
        key: RowKey,
        column: String,
        value: EditValue,
    },
    /// A new row with these columns set (none: every default).
    Insert {
        table: String,
        values: Vec<(String, EditValue)>,
    },
    /// At most [`MAX_DELETE_ROWS`] rows.
    Delete { table: String, keys: Vec<RowKey> },
}

impl fmt::Debug for GridEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GridEdit::Set {
                table,
                key,
                column,
                value,
            } => f
                .debug_struct("Set")
                .field("table_len", &table.len())
                .field("key", key)
                .field("column_len", &column.len())
                .field("value", value)
                .finish(),
            GridEdit::Insert { table, values } => f
                .debug_struct("Insert")
                .field("table_len", &table.len())
                .field("values", &values.iter().map(|(_, v)| v).collect::<Vec<_>>())
                .finish(),
            GridEdit::Delete { table, keys } => f
                .debug_struct("Delete")
                .field("table_len", &table.len())
                .field("keys", &keys.len())
                .finish(),
        }
    }
}

/// A parameter of a [`Change`]: the value itself, or (over
/// [`INLINE_VALUE_MAX`]) the name of its file in `values/`, its length and
/// whether it is a blob (else UTF-8 text). `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub enum ChangeValue {
    Inline(SqlValue),
    Stored { name: String, len: u64, blob: bool },
}

impl fmt::Debug for ChangeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeValue::Inline(v) => f.debug_tuple("Inline").field(v).finish(),
            ChangeValue::Stored { name, len, blob } => write!(
                f,
                "Stored {{ name_len: {}, len: {len}, blob: {blob} }}",
                name.len()
            ),
        }
    }
}

/// Where a change was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSource {
    Grid,
    Sql,
}

/// One change to the edit copy, as it ran: the SQL (grid SQL with `?n`
/// parameters, or the SQL box's statement as typed), its parameters, the
/// rows it changed itself (not through triggers), the rowid a grid insert
/// made, and whether foreign keys were enforced. `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub struct Change {
    pub sql: String,
    pub params: Vec<ChangeValue>,
    pub rows: u64,
    pub inserted: Option<i64>,
    pub fk: bool,
    pub source: ChangeSource,
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Change")
            .field("sql_len", &self.sql.len())
            .field("params", &self.params)
            .field("rows", &self.rows)
            .field("inserted", &self.inserted.is_some())
            .field("fk", &self.fk)
            .field("source", &self.source)
            .finish()
    }
}

impl Change {
    /// The change as one plain line of at most 2 000 characters, with its
    /// parameters in place: text quoted and cut to 200 characters, blobs as
    /// `BLOB (n bytes)`, NULL as `NULL`. `?n` inside quotes is left alone.
    /// A direction override or another invisible character is written out
    /// as `\u{...}`, never dropped, so the line shows all that is written.
    pub fn display(&self) -> String {
        let mut out = String::with_capacity(self.sql.len().min(4 * SHOWN_LINE));
        let mut chars = self.sql.chars().peekable();
        let mut quote: Option<char> = None;
        let mut stopped = false;
        while let Some(c) = chars.next() {
            // Far past what is shown.
            if out.len() > 16 * SHOWN_LINE {
                stopped = true;
                break;
            }
            match quote {
                Some(close) => {
                    out.push(c);
                    if c == close {
                        quote = None;
                    }
                }
                None if matches!(c, '\'' | '"' | '`') => {
                    quote = Some(c);
                    out.push(c);
                }
                None if c == '[' => {
                    quote = Some(']');
                    out.push(c);
                }
                None if c == '?' => {
                    let mut digits = String::new();
                    while let Some(d) = chars.next_if(char::is_ascii_digit) {
                        digits.push(d);
                    }
                    let param = digits
                        .parse::<usize>()
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .and_then(|i| self.params.get(i));
                    match param {
                        Some(p) => out.push_str(&shown(p)),
                        None => {
                            out.push('?');
                            out.push_str(&digits);
                        }
                    }
                }
                None => out.push(c),
            }
        }
        let line = escaped_line(&out);
        if line.chars().count() <= SHOWN_LINE {
            return if stopped { line + "…" } else { line };
        }
        let mut cut: String = line.chars().take(SHOWN_LINE - 1).collect();
        cut.push('…');
        cut
    }
}

/// `text` as one visible line: an invisible format character (a direction
/// override, a zero-width space) written out as `\u{...}` where it is, so
/// the line says what is written, and a control character as its picture.
fn escaped_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_invisible_format(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else if let Some(c) = plain_char(c, false) {
            out.push(c);
        }
    }
    out
}

/// A parameter as [`Change::display`] shows it.
fn shown(param: &ChangeValue) -> String {
    match param {
        ChangeValue::Inline(SqlValue::Null) => "NULL".into(),
        ChangeValue::Inline(SqlValue::Int(i)) => i.to_string(),
        ChangeValue::Inline(SqlValue::Real(r)) => format!("{r:?}"),
        ChangeValue::Inline(SqlValue::Text(t)) => {
            let mut out = String::from("'");
            for c in t.chars().take(SHOWN_TEXT) {
                if c == '\'' {
                    out.push('\'');
                }
                out.push(c);
            }
            if t.chars().nth(SHOWN_TEXT).is_some() {
                out.push('…');
            }
            out.push('\'');
            out
        }
        ChangeValue::Inline(SqlValue::Blob(b)) => format!("BLOB ({} bytes)", b.len()),
        ChangeValue::Stored {
            len, blob: true, ..
        } => format!("BLOB ({len} bytes)"),
        ChangeValue::Stored {
            len, blob: false, ..
        } => format!("TEXT ({len} bytes)"),
    }
}

/// What the SQL box's statement did.
#[derive(Clone, PartialEq)]
pub enum SqlOutcome {
    /// It read: its rows.
    Rows(QueryResult),
    /// It changed the copy (or its schema).
    Changed(Change),
}

impl fmt::Debug for SqlOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SqlOutcome::Rows(r) => write!(
                f,
                "Rows {{ columns: {}, rows: {}, truncated: {} }}",
                r.columns.len(),
                r.rows.len(),
                r.truncated
            ),
            SqlOutcome::Changed(c) => f.debug_tuple("Changed").field(c).finish(),
        }
    }
}

/// A grid edit made into SQL: its parameters (some still to be read from
/// files) and what it must change.
struct Planned {
    sql: String,
    params: Vec<EditValue>,
    /// Rows the statement must change, or it is rolled back.
    expect: Option<u64>,
    /// An insert into a table keyed by its rowid: record the new rowid.
    rowid_insert: bool,
}

const SAVEPOINT: &str = "SAVEPOINT aemu_apply";
const ROLLBACK: &str = "ROLLBACK TO aemu_apply; RELEASE aemu_apply";
const RELEASE: &str = "RELEASE aemu_apply";

impl Database {
    /// Makes a grid edit on the edit copy and returns it as a [`Change`]. A
    /// table that isn't editable is refused with its reason (in read mode,
    /// [`BROWSE_ONLY`]). A `Set` or `Delete` that doesn't change exactly the
    /// rows its keys name is rolled back with [`ROW_GONE`]. Values over
    /// [`INLINE_VALUE_MAX`] are written to new owner-only files in
    /// `values_dir`.
    pub fn apply(&self, edit: GridEdit, values_dir: &Path) -> Result<Change, SqlError> {
        if self.mode != OpenMode::Edit {
            return Err(SqlError::Denied(BROWSE_ONLY.into()));
        }
        if let GridEdit::Delete { keys, .. } = &edit {
            if keys.is_empty() {
                return Err(SqlError::Other("There are no rows to delete.".into()));
            }
            if keys.len() > MAX_DELETE_ROWS {
                return Err(SqlError::Other(
                    "Delete at most 1 000 rows at a time.".into(),
                ));
            }
        }
        let expired = || self.guard.past_deadline();
        let plan = self.run(false, |conn| plan_edit(conn, &edit, &expired))?;
        // A row can't hold more than one file's worth: refuse files that
        // together couldn't fit before reading any of them.
        let mut from_files = 0u64;
        for param in &plan.params {
            if let EditValue::FromFile(path) = param {
                let len = std::fs::metadata(path).map_or(0, |m| m.len());
                from_files = from_files.saturating_add(len);
            }
        }
        if from_files > (CELL_FILE_CAP + GRID_ROW_ROOM as usize) as u64 {
            return Err(SqlError::Other(FILE_TOO_LARGE.into()));
        }
        let mut values = Vec::with_capacity(plan.params.len());
        for param in plan.params {
            values.push(match param {
                EditValue::Value(v) => v,
                EditValue::FromFile(path) => read_value_file(&path)?,
            });
        }
        let fk = self.foreign_keys_on()?;
        self.run(false, |conn| {
            if !conn.is_autocommit() {
                return Err(Fail::Own(SqlError::Other(
                    "Another change is still open; open the database again.".into(),
                )));
            }
            Ok(conn.execute_batch(SAVEPOINT)?)
        })?;
        let ran = {
            let _limits = RaisedLimits::grid(&self.conn);
            self.run(true, |conn| {
                let mut stmt = conn.prepare(&plan.sql)?;
                let rows = stmt.execute(rusqlite::params_from_iter(values.iter()))? as u64;
                Ok((rows, conn.last_insert_rowid()))
            })
        };
        let mut stored: Vec<PathBuf> = Vec::new();
        let done = ran.and_then(|(rows, last)| {
            if plan.expect.is_some_and(|want| want != rows) {
                return Err(SqlError::Other(ROW_GONE.into()));
            }
            let mut params = Vec::with_capacity(values.len());
            for value in values {
                params.push(keep_value(value, values_dir, &mut stored)?);
            }
            Ok(Change {
                sql: plan.sql,
                params,
                rows,
                inserted: (plan.rowid_insert && rows == 1).then_some(last),
                fk,
                source: ChangeSource::Grid,
            })
        });
        let done = done.and_then(|change| {
            self.run(false, |conn| Ok(conn.execute_batch(RELEASE)?))
                .map(|()| change)
        });
        if done.is_err() {
            self.roll_back();
            for path in stored {
                let _ = std::fs::remove_file(path);
            }
        }
        done
    }

    /// Runs one statement from the SQL box. In read mode this is
    /// [`Database::query`]. In edit mode a statement that only reads answers
    /// with its rows; any other runs to its end (rows a `RETURNING` gives
    /// are dropped) and is recorded as a [`Change`] with the SQL as typed
    /// and the rows it changed itself (0 for schema changes). Its SQL
    /// carries no values of ours, so `values_dir` holds nothing from it.
    pub fn execute(&self, sql: &str, values_dir: &Path) -> Result<SqlOutcome, SqlError> {
        let _ = values_dir;
        if self.mode != OpenMode::Edit {
            return self.query(sql).map(SqlOutcome::Rows);
        }
        if sql.len() > MAX_SQL_LEN {
            return Err(SqlError::TooLong);
        }
        if sql.trim().is_empty() {
            return Err(SqlError::Syntax("There is no SQL to run.".into()));
        }
        authz::gate(sql)?;
        let fk = self.foreign_keys_on()?;
        self.run(true, |conn| {
            let mut stmt = conn.prepare(sql)?;
            if stmt.readonly() {
                return Ok(SqlOutcome::Rows(collect(&mut stmt, [], MAX_QUERY_ROWS)?));
            }
            let rows = run_to_end(conn, &mut stmt)?;
            Ok(SqlOutcome::Changed(Change {
                sql: sql.to_string(),
                params: Vec::new(),
                rows,
                inserted: None,
                fk,
                source: ChangeSource::Sql,
            }))
        })
    }

    /// Copies the database, with everything in its `-wal`, to `dest`: a new
    /// owner-only file (never over an existing one) at an absolute path. In
    /// edit mode the copy is checkpointed (`PASSIVE`) and its main file
    /// copied; a read-only copy can't be checkpointed, so it is copied page
    /// by page through SQLite's backup into the file made here (opened
    /// again without following a link, and checked to be that same file).
    /// Returns the size written. A failed copy is removed if it is still
    /// the file made here.
    pub fn snapshot_to(&self, dest: &Path) -> Result<u64, SqlError> {
        if !dest.is_absolute() {
            return Err(SqlError::Other("The path is not absolute.".into()));
        }
        let dest = resolved(dest)?;
        let file = create_private(&dest)?;
        let copied = match self.mode {
            OpenMode::Edit => self.checkpoint_copy(&file),
            OpenMode::ReadOnly => self.backup_into(&dest, &file),
        };
        let size = copied.and_then(|()| {
            file.metadata()
                .map(|m| m.len())
                .map_err(|_| SqlError::Other("The copy can't be read.".into()))
        });
        if size.is_err() && same_file(&dest, &file) {
            let _ = std::fs::remove_file(&dest);
        }
        size
    }

    fn checkpoint_copy(&self, mut file: &std::fs::File) -> Result<(), SqlError> {
        self.run_for(MAINT_TIMEOUT, false, |conn| {
            let (busy, log, done): (i64, i64, i64) =
                conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            if busy != 0 || log != done {
                return Err(Fail::Own(SqlError::Other(
                    "The database couldn't be checkpointed.".into(),
                )));
            }
            Ok(())
        })?;
        let failed = |_| SqlError::Other("The database couldn't be copied.".into());
        let mut source = std::fs::File::open(&self.path).map_err(failed)?;
        std::io::copy(&mut source, &mut file).map_err(failed)?;
        file.sync_all().map_err(failed)
    }

    /// Copies the database page by page into `dest`, which must still be
    /// the file `made` (created empty by us): opened without following a
    /// link and compared by device and inode before anything is written.
    /// The target keeps no journal (a failed copy is removed anyway).
    pub(crate) fn backup_into(&self, dest: &Path, made: &std::fs::File) -> Result<(), SqlError> {
        use rusqlite::ffi;
        let dest = resolved(dest)?;
        let target = Connection::open_with_flags(
            &dest,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| SqlError::Other("The copy couldn't be opened.".into()))?;
        if !same_file(&dest, made) {
            return Err(SqlError::Other(
                "The export file was replaced before it was written; nothing was copied.".into(),
            ));
        }
        let unprepared = |_| SqlError::Other("The copy couldn't be prepared.".into());
        let mode: String = target
            .query_row("PRAGMA journal_mode=OFF", [], |r| r.get(0))
            .map_err(unprepared)?;
        if !mode.eq_ignore_ascii_case("off") {
            return Err(SqlError::Other("The copy couldn't be prepared.".into()));
        }
        target
            .execute_batch("PRAGMA synchronous=OFF")
            .map_err(unprepared)?;
        let failed = || Fail::Own(SqlError::Other("The database couldn't be copied.".into()));
        self.run_for(MAINT_TIMEOUT, false, |conn| {
            // SAFETY: both connections are open for the whole block and used
            // only from this thread; the backup handle is finished on every
            // path before they can close.
            unsafe {
                let backup = ffi::sqlite3_backup_init(
                    target.handle(),
                    c"main".as_ptr(),
                    conn.handle(),
                    c"main".as_ptr(),
                );
                if backup.is_null() {
                    return Err(failed());
                }
                loop {
                    let rc = ffi::sqlite3_backup_step(backup, 256);
                    if rc == ffi::SQLITE_DONE {
                        break;
                    }
                    let busy = rc == ffi::SQLITE_BUSY || rc == ffi::SQLITE_LOCKED;
                    if busy {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    if (rc != ffi::SQLITE_OK && !busy) || self.guard.past_deadline() {
                        ffi::sqlite3_backup_finish(backup);
                        return Err(if self.guard.past_deadline() {
                            Fail::Own(SqlError::Timeout)
                        } else {
                            failed()
                        });
                    }
                }
                if ffi::sqlite3_backup_finish(backup) != ffi::SQLITE_OK {
                    return Err(failed());
                }
            }
            Ok(())
        })?;
        target
            .close()
            .map_err(|_| SqlError::Other("The database couldn't be copied.".into()))
    }

    /// Whether foreign keys are enforced now.
    pub(crate) fn foreign_keys_on(&self) -> Result<bool, SqlError> {
        self.run(false, |conn| {
            Ok(conn.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))? != 0)
        })
    }

    /// Undoes an `apply` whose savepoint is open; an interrupt may already
    /// have rolled the whole transaction back.
    fn roll_back(&self) {
        let _ = self.run(false, |conn| {
            if conn.is_autocommit() {
                return Ok(());
            }
            if conn.execute_batch(ROLLBACK).is_err() && !conn.is_autocommit() {
                conn.execute_batch("ROLLBACK")?;
            }
            Ok(())
        });
    }
}

/// Runs a statement that writes to its end (rows a `RETURNING` gives are
/// dropped) and gives the rows it changed itself: 0 for a schema change.
/// The SQL box's statements run, and Undo replays them, through this one
/// count.
pub(crate) fn run_to_end(
    conn: &Connection,
    stmt: &mut rusqlite::Statement<'_>,
) -> rusqlite::Result<u64> {
    let before = conn.total_changes();
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    drop(rows);
    // `changes()` keeps the last INSERT, UPDATE or DELETE's count
    // through schema changes; the total moves only when rows did.
    Ok(if conn.total_changes() == before {
        0
    } else {
        conn.changes()
    })
}

/// The edit's SQL and parameters, after checking that its table can be
/// edited (our own statements: run unrestricted).
fn plan_edit(
    conn: &Connection,
    edit: &GridEdit,
    expired: &dyn Fn() -> bool,
) -> Result<Planned, Fail> {
    let (GridEdit::Set { table, .. }
    | GridEdit::Insert { table, .. }
    | GridEdit::Delete { table, .. }) = edit;
    let raw = find_table_exact(conn, table)?;
    if let Editable::ReadOnly(reason) = editable_of(conn, OpenMode::Edit, &raw, expired)? {
        return Err(Fail::Own(SqlError::Denied(reason)));
    }
    let key = key_columns(conn, &raw)?
        .ok_or_else(|| Fail::Own(SqlError::Denied(crate::READ_ONLY_NO_KEY.into())))?;
    let t = quote_ident(&raw);
    match edit {
        GridEdit::Set {
            key: row,
            column,
            value,
            ..
        } => {
            let c = quote_ident(&find_column(conn, &raw, column)?);
            let (condition, key_values) = key_where(&key, row, 2)?;
            let mut params = vec![value.clone()];
            params.extend(key_values.into_iter().map(EditValue::Value));
            Ok(Planned {
                sql: format!("UPDATE main.{t} SET {c} = ?1 WHERE {condition}"),
                params,
                expect: Some(1),
                rowid_insert: false,
            })
        }
        GridEdit::Insert { values, .. } => {
            let rowid_insert = matches!(key, KeyCols::Rowid(_));
            if values.is_empty() {
                return Ok(Planned {
                    sql: format!("INSERT INTO main.{t} DEFAULT VALUES"),
                    params: Vec::new(),
                    expect: None,
                    rowid_insert,
                });
            }
            let mut columns = Vec::with_capacity(values.len());
            let mut marks = Vec::with_capacity(values.len());
            for (i, (column, _)) in values.iter().enumerate() {
                columns.push(quote_ident(&find_column(conn, &raw, column)?));
                marks.push(format!("?{}", i + 1));
            }
            Ok(Planned {
                sql: format!(
                    "INSERT INTO main.{t} ({}) VALUES ({})",
                    columns.join(", "),
                    marks.join(", ")
                ),
                params: values.iter().map(|(_, v)| v.clone()).collect(),
                expect: None,
                rowid_insert,
            })
        }
        GridEdit::Delete { keys, .. } => {
            let mut unique: Vec<&RowKey> = Vec::with_capacity(keys.len());
            for k in keys {
                if !unique.contains(&k) {
                    unique.push(k);
                }
            }
            let width = key.width();
            if unique.len().saturating_mul(width) > GRID_VARIABLES as usize {
                return Err(Fail::Own(SqlError::Other(
                    "Delete fewer rows at a time.".into(),
                )));
            }
            let mut params = Vec::with_capacity(unique.len() * width);
            let mut groups = Vec::with_capacity(unique.len());
            for k in &unique {
                let first = params.len() + 1;
                // Checks the key's shape; its values in key order.
                let (_, values) = key_where(&key, k, first)?;
                let marks: Vec<String> = (first..first + width).map(|n| format!("?{n}")).collect();
                groups.push(marks.join(", "));
                params.extend(values.into_iter().map(EditValue::Value));
            }
            let names = key.sql_names();
            let condition = if width == 1 {
                format!("{} IN ({})", names.join(""), groups.join(", "))
            } else {
                let rows: Vec<String> = groups.iter().map(|g| format!("({g})")).collect();
                format!("({}) IN (VALUES {})", names.join(", "), rows.join(", "))
            };
            Ok(Planned {
                sql: format!("DELETE FROM main.{t} WHERE {condition}"),
                params,
                expect: Some(unique.len() as u64),
                rowid_insert: false,
            })
        }
    }
}

/// The whole file at `path` as a blob, refused (before reading it) when it
/// isn't a file of at most [`CELL_FILE_CAP`] bytes. Checked before opening
/// too, so a pipe or device is never opened (which could wait for a writer).
fn read_value_file(path: &Path) -> Result<SqlValue, SqlError> {
    let unreadable = |_| SqlError::Other("The file can't be read.".into());
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(SqlError::Other("Not a file.".into()));
    }
    let file = std::fs::File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(SqlError::Other("Not a file.".into()));
    }
    if meta.len() > CELL_FILE_CAP as u64 {
        return Err(SqlError::Other(FILE_TOO_LARGE.into()));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(CELL_FILE_CAP as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > CELL_FILE_CAP {
        return Err(SqlError::Other(FILE_TOO_LARGE.into()));
    }
    Ok(SqlValue::Blob(bytes))
}

/// A parameter as a [`ChangeValue`]: a text or blob over
/// [`INLINE_VALUE_MAX`] goes to a new owner-only file in `dir` (its path
/// added to `stored`).
fn keep_value(
    value: SqlValue,
    dir: &Path,
    stored: &mut Vec<PathBuf>,
) -> Result<ChangeValue, SqlError> {
    let (bytes, blob) = match &value {
        SqlValue::Text(t) if t.len() > INLINE_VALUE_MAX => (t.as_bytes(), false),
        SqlValue::Blob(b) if b.len() > INLINE_VALUE_MAX => (b.as_slice(), true),
        _ => return Ok(ChangeValue::Inline(value)),
    };
    let failed = || SqlError::Other("The changed value couldn't be kept.".into());
    for n in 1..=MAX_VALUE_FILES {
        let name = n.to_string();
        let path = dir.join(&name);
        let mut file = match open_private(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(failed()),
        };
        stored.push(path);
        use std::io::Write as _;
        file.write_all(bytes).map_err(|_| failed())?;
        file.sync_all().map_err(|_| failed())?;
        return Ok(ChangeValue::Stored {
            name,
            len: bytes.len() as u64,
            blob,
        });
    }
    Err(failed())
}

/// `dest` with the links in its folder's path resolved, so SQLite's
/// `NOFOLLOW` (which refuses a link anywhere in the path, and macOS's
/// `/var` is one) refuses only a link as the file itself. Elsewhere than
/// Unix SQLite makes no such check, and the path is kept as given.
fn resolved(dest: &Path) -> Result<PathBuf, SqlError> {
    if !cfg!(unix) {
        return Ok(dest.to_path_buf());
    }
    let bad = || SqlError::Other("The export folder can't be found.".into());
    let name = dest.file_name().ok_or_else(bad)?;
    let folder = dest.parent().ok_or_else(bad)?;
    Ok(std::fs::canonicalize(folder).map_err(|_| bad())?.join(name))
}

/// Whether `path` is (still) the regular file `file` is open on: the same
/// device and inode on Unix; elsewhere, a regular file and not a link.
pub(crate) fn same_file(path: &Path, file: &std::fs::File) -> bool {
    let Ok(at_path) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !at_path.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata()
            .is_ok_and(|m| m.dev() == at_path.dev() && m.ino() == at_path.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        true
    }
}

/// Connection limits raised while one of our own statements runs and put
/// back when dropped.
pub(crate) struct RaisedLimits<'a> {
    conn: &'a Connection,
    saved: Vec<(Limit, i32)>,
}

impl<'a> RaisedLimits<'a> {
    pub(crate) fn raise(conn: &'a Connection, limits: &[(Limit, i32)]) -> Self {
        let mut saved = Vec::new();
        for &(limit, value) in limits {
            if let Ok(old) = conn.set_limit(limit, value) {
                saved.push((limit, old));
            }
        }
        RaisedLimits { conn, saved }
    }

    /// The value and parameter limits a grid statement needs: a row holding
    /// a value of [`CELL_FILE_CAP`] is a little larger than the value, and a
    /// delete binds one parameter per key value. Undo's replay of a
    /// [`ChangeSource::Grid`] change (T4) must run under these too, or a
    /// recorded 64 MiB `Set` or 1 000-key delete won't replay.
    pub(crate) fn grid(conn: &'a Connection) -> Self {
        Self::raise(
            conn,
            &[
                (
                    Limit::SQLITE_LIMIT_LENGTH,
                    CELL_FILE_CAP as i32 + GRID_ROW_ROOM,
                ),
                (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, GRID_VARIABLES),
            ],
        )
    }
}

impl Drop for RaisedLimits<'_> {
    fn drop(&mut self) {
        for (limit, old) in self.saved.drain(..) {
            let _ = self.conn.set_limit(limit, old);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BROWSE_ONLY, Cell, Database, FullValue, QUERY_TIMEOUT, READ_ONLY_VIEW, RowKey, SqlValue,
        USE_RUN, android_only,
    };
    use std::path::{Path, PathBuf};

    fn fixture(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        path
    }

    /// `t(a)` with rows 1 to 9 (rowid = a), and a values folder.
    fn nine(dir: &Path) -> (Database, PathBuf) {
        let path = fixture(
            dir,
            "CREATE TABLE t(a);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 9)
             INSERT INTO t(rowid, a) SELECT x, x FROM c;",
        );
        let values = dir.join("values");
        std::fs::create_dir(&values).unwrap();
        (Database::open_edit(&path, QUERY_TIMEOUT).unwrap(), values)
    }

    fn set(table: &str, key: RowKey, column: &str, value: EditValue) -> GridEdit {
        GridEdit::Set {
            table: table.into(),
            key,
            column: column.into(),
            value,
        }
    }

    fn int(v: i64) -> EditValue {
        EditValue::Value(SqlValue::Int(v))
    }

    #[test]
    fn grid_edits_record_their_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (db, values) = nine(dir.path());

        let change = db
            .apply(set("t", RowKey::Rowid(2), "a", int(20)), &values)
            .unwrap();
        assert_eq!(
            change.sql,
            "UPDATE main.\"t\" SET \"a\" = ?1 WHERE rowid = ?2"
        );
        assert_eq!(
            change.params,
            vec![
                ChangeValue::Inline(SqlValue::Int(20)),
                ChangeValue::Inline(SqlValue::Int(2))
            ]
        );
        assert_eq!(change.rows, 1);
        assert_eq!(change.inserted, None);
        assert!(!change.fk);
        assert_eq!(change.source, ChangeSource::Grid);
        assert_eq!(
            db.cell("t", &RowKey::Rowid(2), "a").unwrap(),
            FullValue::Int(20)
        );

        let change = db
            .apply(
                GridEdit::Insert {
                    table: "t".into(),
                    values: vec![("a".into(), int(100))],
                },
                &values,
            )
            .unwrap();
        assert_eq!(change.sql, "INSERT INTO main.\"t\" (\"a\") VALUES (?1)");
        assert_eq!(change.inserted, Some(10));
        assert_eq!(change.rows, 1);

        let change = db
            .apply(
                GridEdit::Insert {
                    table: "t".into(),
                    values: vec![],
                },
                &values,
            )
            .unwrap();
        assert_eq!(change.sql, "INSERT INTO main.\"t\" DEFAULT VALUES");
        assert_eq!(change.inserted, Some(11));

        db.set_foreign_keys(true).unwrap();
        let change = db
            .apply(
                GridEdit::Delete {
                    table: "t".into(),
                    keys: vec![RowKey::Rowid(3), RowKey::Rowid(4), RowKey::Rowid(5)],
                },
                &values,
            )
            .unwrap();
        assert_eq!(
            change.sql,
            "DELETE FROM main.\"t\" WHERE rowid IN (?1, ?2, ?3)"
        );
        assert_eq!(change.rows, 3);
        assert!(change.fk);
        assert_eq!(db.count("t").unwrap(), 8);
        // The grid's raised limits are put back.
        assert_eq!(
            db.conn.limit(Limit::SQLITE_LIMIT_LENGTH).unwrap(),
            CELL_FILE_CAP as i32
        );
        assert_eq!(
            db.conn.limit(Limit::SQLITE_LIMIT_VARIABLE_NUMBER).unwrap(),
            100
        );
    }

    #[test]
    fn grid_edits_by_primary_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE w(k TEXT, n INTEGER, v, PRIMARY KEY (k, n)) WITHOUT ROWID;
             INSERT INTO w VALUES ('a', 1, 'p'), ('a', 2, 'q'), ('b', 1, 'r');",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let values = dir.path().join("values");
        let key = |k: &str, n: i64| RowKey::Pk(vec![SqlValue::Text(k.into()), SqlValue::Int(n)]);
        let change = db
            .apply(
                set("w", key("a", 2), "v", EditValue::Value(SqlValue::Null)),
                &values,
            )
            .unwrap();
        assert_eq!(
            change.sql,
            "UPDATE main.\"w\" SET \"v\" = ?1 WHERE \"k\" = ?2 AND \"n\" = ?3"
        );
        assert_eq!(change.rows, 1);
        let change = db
            .apply(
                GridEdit::Insert {
                    table: "w".into(),
                    values: vec![
                        ("k".into(), EditValue::Value(SqlValue::Text("c".into()))),
                        ("n".into(), int(9)),
                    ],
                },
                &values,
            )
            .unwrap();
        assert_eq!(change.inserted, None);
        assert_eq!(change.rows, 1);
        let change = db
            .apply(
                GridEdit::Delete {
                    table: "w".into(),
                    keys: vec![key("a", 1), key("b", 1)],
                },
                &values,
            )
            .unwrap();
        assert_eq!(
            change.sql,
            "DELETE FROM main.\"w\" WHERE (\"k\", \"n\") IN (VALUES (?1, ?2), (?3, ?4))"
        );
        assert_eq!(change.rows, 2);
        assert_eq!(db.count("w").unwrap(), 2);
        // A key of the wrong shape is refused.
        assert!(
            db.apply(set("w", RowKey::Rowid(1), "v", int(1)), &values)
                .is_err()
        );
    }

    #[test]
    fn delete_is_capped_and_a_thousand_keys_fit() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1200)
             INSERT INTO t(rowid, a) SELECT x, x FROM c;",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let values = dir.path().join("values");
        let keys = |n: i64| (1..=n).map(RowKey::Rowid).collect::<Vec<_>>();
        assert!(
            db.apply(
                GridEdit::Delete {
                    table: "t".into(),
                    keys: keys(MAX_DELETE_ROWS as i64 + 1),
                },
                &values,
            )
            .is_err()
        );
        assert_eq!(db.count("t").unwrap(), 1200);
        let change = db
            .apply(
                GridEdit::Delete {
                    table: "t".into(),
                    keys: keys(MAX_DELETE_ROWS as i64),
                },
                &values,
            )
            .unwrap();
        assert_eq!(change.rows, 1000);
        assert_eq!(db.count("t").unwrap(), 200);
    }

    #[test]
    fn a_set_on_a_gone_row_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (db, values) = nine(dir.path());
        let gone = Err(SqlError::Other(ROW_GONE.into()));
        assert_eq!(
            db.apply(set("t", RowKey::Rowid(42), "a", int(0)), &values),
            gone
        );
        // A delete where one key is gone undoes the others too.
        assert_eq!(
            db.apply(
                GridEdit::Delete {
                    table: "t".into(),
                    keys: vec![RowKey::Rowid(1), RowKey::Rowid(42)],
                },
                &values,
            ),
            gone
        );
        assert_eq!(db.count("t").unwrap(), 9);
        let sum = db.query("SELECT sum(a) FROM t").unwrap();
        assert_eq!(sum.rows, vec![vec![Cell::Int(45)]]);
        // Nothing is left open: a later edit commits.
        db.apply(set("t", RowKey::Rowid(1), "a", int(0)), &values)
            .unwrap();
        assert_eq!(std::fs::read_dir(&values).unwrap().count(), 0);
    }

    #[test]
    fn read_only_tables_refuse_edits_with_their_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE l(name TEXT COLLATE NOCASE, n INTEGER);
             INSERT INTO l VALUES ('b', 2);
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE t(a); INSERT INTO t VALUES (1);
             CREATE VIEW v AS SELECT a FROM t;
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name = 'l';
             PRAGMA writable_schema=OFF;",
        );
        let values = dir.path().join("values");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(
            db.apply(set("v", RowKey::Rowid(1), "a", int(2)), &values),
            Err(SqlError::Denied(READ_ONLY_VIEW.into()))
        );
        assert_eq!(
            db.apply(set("l", RowKey::Rowid(1), "n", int(3)), &values),
            Err(SqlError::Denied(android_only("LOCALIZED")))
        );
        assert_eq!(
            db.apply(
                GridEdit::Delete {
                    table: "l".into(),
                    keys: vec![RowKey::Rowid(1)]
                },
                &values
            ),
            Err(SqlError::Denied(android_only("LOCALIZED")))
        );
        drop(db);
        let read = Database::open(&path).unwrap();
        assert_eq!(
            read.apply(set("t", RowKey::Rowid(1), "a", int(2)), &values),
            Err(SqlError::Denied(BROWSE_ONLY.into()))
        );
        assert_eq!(read.count("t").unwrap(), 1);
    }

    #[test]
    fn set_from_a_64_mib_file_and_save_it_back_out() {
        let dir = tempfile::tempdir().unwrap();
        let (db, values) = nine(dir.path());
        let big: Vec<u8> = (0..CELL_FILE_CAP).map(|i| (i % 251) as u8).collect();
        let src = dir.path().join("big.bin");
        std::fs::write(&src, &big).unwrap();
        let change = db
            .apply(
                set("t", RowKey::Rowid(4), "a", EditValue::FromFile(src.clone())),
                &values,
            )
            .unwrap();
        let ChangeValue::Stored { name, len, blob } = &change.params[0] else {
            panic!("not stored: {change:?}");
        };
        assert_eq!((*len, *blob), (67108864, true));
        let stored = values.join(name);
        assert_eq!(std::fs::metadata(&stored).unwrap().len(), 67108864);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&stored).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(change.params[1], ChangeValue::Inline(SqlValue::Int(4)));
        assert_eq!(
            db.cell("t", &RowKey::Rowid(4), "a").unwrap(),
            FullValue::TooLarge {
                len: 67108864,
                text: false
            }
        );
        let out = dir.path().join("out.bin");
        assert_eq!(
            db.cell_to_file("t", &RowKey::Rowid(4), "a", &out),
            Ok(67108864)
        );
        assert!(std::fs::read(&out).unwrap() == big);
        drop(big);

        // One byte more is refused before it is read whole.
        let over = dir.path().join("over.bin");
        let f = std::fs::File::create(&over).unwrap();
        f.set_len(CELL_FILE_CAP as u64 + 1).unwrap();
        drop(f);
        let r = db.apply(
            set("t", RowKey::Rowid(5), "a", EditValue::FromFile(over)),
            &values,
        );
        assert_eq!(r, Err(SqlError::Other(FILE_TOO_LARGE.into())));
        assert_eq!(
            db.cell("t", &RowKey::Rowid(5), "a").unwrap(),
            FullValue::Int(5)
        );

        // A small file is kept inline as a blob.
        let small = dir.path().join("small.bin");
        std::fs::write(&small, [1u8, 2, 3]).unwrap();
        let change = db
            .apply(
                set("t", RowKey::Rowid(6), "a", EditValue::FromFile(small)),
                &values,
            )
            .unwrap();
        assert_eq!(
            change.params[0],
            ChangeValue::Inline(SqlValue::Blob(vec![1, 2, 3]))
        );
        // Long text is stored as text.
        let text = "é".repeat(INLINE_VALUE_MAX);
        let change = db
            .apply(
                set(
                    "t",
                    RowKey::Rowid(7),
                    "a",
                    EditValue::Value(SqlValue::Text(text.clone())),
                ),
                &values,
            )
            .unwrap();
        let ChangeValue::Stored { name, len, blob } = &change.params[0] else {
            panic!("not stored");
        };
        assert_eq!((*len, *blob), (text.len() as u64, false));
        assert_eq!(std::fs::read(values.join(name)).unwrap(), text.as_bytes());
    }

    #[test]
    fn sql_box_changes_are_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (db, values) = nine(dir.path());
        let SqlOutcome::Changed(change) = db.execute("DELETE FROM t WHERE a > 5", &values).unwrap()
        else {
            panic!("not a change");
        };
        assert_eq!(change.rows, 4);
        assert_eq!(change.source, ChangeSource::Sql);
        assert_eq!(change.sql, "DELETE FROM t WHERE a > 5");
        assert!(change.params.is_empty());
        assert_eq!(change.inserted, None);

        let SqlOutcome::Rows(rows) = db.execute("SELECT a FROM t ORDER BY a", &values).unwrap()
        else {
            panic!("not rows");
        };
        assert_eq!(rows.rows.len(), 5);
        assert_eq!(
            db.execute("SELECT 1; SELECT 2", &values),
            Err(SqlError::Syntax("Run one statement at a time.".into()))
        );
        // DDL changes no rows, whatever the last DML changed.
        let SqlOutcome::Changed(change) = db.execute("CREATE TABLE z(a)", &values).unwrap() else {
            panic!("not a change");
        };
        assert_eq!(change.rows, 0);
        let SqlOutcome::Changed(change) =
            db.execute("INSERT INTO t(a) VALUES (50)", &values).unwrap()
        else {
            panic!("not a change");
        };
        assert_eq!((change.rows, change.inserted), (1, None));
        // A write with RETURNING is a change too.
        let SqlOutcome::Changed(change) = db
            .execute("UPDATE t SET a = a + 1 WHERE a < 3 RETURNING a", &values)
            .unwrap()
        else {
            panic!("not a change");
        };
        assert_eq!(change.rows, 2);
        assert!(matches!(
            db.execute("VACUUM", &values),
            Err(SqlError::Denied(_))
        ));

        drop(db);
        let read = Database::open(&dir.path().join("app.db")).unwrap();
        assert!(matches!(
            read.execute("SELECT a FROM t", &values),
            Ok(SqlOutcome::Rows(_))
        ));
        assert!(matches!(
            read.execute("DELETE FROM t", &values),
            Err(SqlError::Denied(_))
        ));
    }

    fn change(sql: &str, params: Vec<ChangeValue>) -> Change {
        Change {
            sql: sql.into(),
            params,
            rows: 1,
            inserted: None,
            fk: false,
            source: ChangeSource::Grid,
        }
    }

    #[test]
    fn change_display_shows_values_plain_and_capped() {
        let c = change(
            "UPDATE main.\"t\" SET \"a\" = ?1 WHERE rowid = ?2",
            vec![
                ChangeValue::Inline(SqlValue::Text("y".repeat(10_000))),
                ChangeValue::Inline(SqlValue::Int(3)),
            ],
        );
        let shown = c.display();
        assert_eq!(
            shown,
            format!(
                "UPDATE main.\"t\" SET \"a\" = '{}…' WHERE rowid = 3",
                "y".repeat(200)
            )
        );
        let c = change(
            "INSERT INTO main.\"x?1\" (\"a\", \"b\", \"c\", \"d\", \"e\") VALUES (?1, ?2, ?3, ?4, ?5)",
            vec![
                ChangeValue::Inline(SqlValue::Blob(vec![1, 2, 3])),
                ChangeValue::Inline(SqlValue::Text("it's\nme\u{202e}".into())),
                ChangeValue::Inline(SqlValue::Null),
                ChangeValue::Inline(SqlValue::Real(1.0)),
                ChangeValue::Stored {
                    name: "1".into(),
                    len: 5_000_000,
                    blob: false,
                },
            ],
        );
        let shown = c.display();
        assert_eq!(
            shown,
            "INSERT INTO main.\"x?1\" (\"a\", \"b\", \"c\", \"d\", \"e\") VALUES (BLOB (3 bytes), 'it''s␊me\\u{202e}', NULL, 1.0, TEXT (5000000 bytes))",
            "the override written out, never dropped or kept"
        );
        assert!(!shown.contains('\n'));
        let long = change(
            &format!("DELETE FROM t WHERE a IN ({})", "1, ".repeat(5_000)),
            vec![],
        );
        let shown = long.display();
        assert_eq!(shown.chars().count(), 2_000);
        assert!(shown.ends_with('…'));
    }

    #[test]
    fn debug_of_changes_and_values_shows_lengths() {
        let secret = "hunter2-secret";
        let c = Change {
            sql: format!("UPDATE t SET a = '{secret}'"),
            params: vec![
                ChangeValue::Inline(SqlValue::Text(secret.into())),
                ChangeValue::Stored {
                    name: secret.into(),
                    len: 3,
                    blob: true,
                },
            ],
            rows: 1,
            inserted: Some(777_777),
            fk: false,
            source: ChangeSource::Sql,
        };
        let edit = GridEdit::Set {
            table: secret.into(),
            key: RowKey::Pk(vec![SqlValue::Text(secret.into())]),
            column: secret.into(),
            value: EditValue::FromFile(PathBuf::from(secret)),
        };
        let shown = format!(
            "{c:?} {edit:?} {:?} {:?}",
            SqlOutcome::Changed(c.clone()),
            GridEdit::Insert {
                table: secret.into(),
                values: vec![(
                    secret.into(),
                    EditValue::Value(SqlValue::Text(secret.into()))
                )],
            }
        );
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains("777777"), "{shown}");
    }

    /// Reads `t`'s two columns of row 1 with a plain connection.
    fn both(path: &Path, table: &str) -> (String, String) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.query_row(
            &format!("SELECT * FROM {} WHERE rowid = 1", quote_ident(table)),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }

    #[test]
    fn lookalike_column_names_edit_the_column_shown() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(\"a\u{200b}\", a); INSERT INTO t VALUES ('hidden', 'shown');",
        );
        let values = dir.path().join("values");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let text = |s: &str| EditValue::Value(SqlValue::Text(s.into()));
        // The second column shown as "a" is the one named exactly "a".
        let page = db
            .rows(&crate::RowsQuery {
                table: "t".into(),
                order: None,
                filters: vec![],
                offset: 0,
                limit: 10,
            })
            .unwrap();
        let second = page.raw_columns[1].clone();
        db.apply(set("t", RowKey::Rowid(1), &second, text("EDITED")), &values)
            .unwrap();
        let first = page.raw_columns[0].clone();
        db.apply(set("t", RowKey::Rowid(1), &first, text("also")), &values)
            .unwrap();
        drop(db);
        assert_eq!(both(&path, "t"), ("also".into(), "EDITED".into()));
        // A name that is only a look-alike of a real one is no column.
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert!(
            db.apply(set("t", RowKey::Rowid(1), "a\u{200c}", text("x")), &values)
                .is_err()
        );
    }

    #[test]
    fn lookalike_table_names_edit_the_table_shown() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE \"t\u{200b}\"(a, b); INSERT INTO \"t\u{200b}\" VALUES ('hidden', 1);
             CREATE TABLE t(a, b); INSERT INTO t VALUES ('shown', 1);",
        );
        let values = dir.path().join("values");
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let schema = db.schema(false).unwrap();
        let raws: Vec<&str> = schema.iter().map(|o| o.raw.as_str()).collect();
        assert_eq!(raws, vec!["t", "t\u{200b}"]);
        assert!(schema.iter().all(|o| o.name == "t"));
        db.apply(
            set(
                "t",
                RowKey::Rowid(1),
                "a",
                EditValue::Value(SqlValue::Int(7)),
            ),
            &values,
        )
        .unwrap();
        db.apply(
            set(
                "t\u{200b}",
                RowKey::Rowid(1),
                "a",
                EditValue::Value(SqlValue::Int(8)),
            ),
            &values,
        )
        .unwrap();
        assert_eq!(
            db.cell("t\u{200b}", &RowKey::Rowid(1), "a").unwrap(),
            FullValue::Int(8)
        );
        // Structure and Count take exact names too: each reads its own table.
        assert_eq!(db.count("t").unwrap(), 1);
        assert_eq!(db.count("t\u{200b}").unwrap(), 1);
        assert!(db.structure("t\u{200b}").is_ok());
        assert!(db.count("t\u{200c}").is_err());
        assert!(
            db.apply(
                set(
                    "t\u{200c}",
                    RowKey::Rowid(1),
                    "a",
                    EditValue::Value(SqlValue::Int(9))
                ),
                &values
            )
            .is_err()
        );
        drop(db);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let a: (i64, i64) = conn
            .query_row(
                "SELECT (SELECT a FROM t), (SELECT a FROM \"t\u{200b}\")",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(a, (7, 8));
    }

    #[test]
    fn edit_query_refuses_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (db, _values) = nine(dir.path());
        for sql in [
            "DELETE FROM t",
            "UPDATE t SET a = 0",
            "INSERT INTO t VALUES (1)",
            "CREATE TABLE z(a)",
            "PRAGMA user_version = 3",
            "UPDATE t SET a = 0 RETURNING a",
        ] {
            assert_eq!(
                db.query(sql),
                Err(SqlError::Denied(USE_RUN.into())),
                "{sql}"
            );
        }
        assert_eq!(db.count("t").unwrap(), 9);
        assert_eq!(USE_RUN, "Use Run to change data.");
        // Reads still run.
        assert_eq!(db.query("SELECT count(*) FROM t").unwrap().rows.len(), 1);
        assert_eq!(db.query("PRAGMA table_info(t)").unwrap().rows.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn export_target_swapped_for_link_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a); INSERT INTO t VALUES (1);");
        let db = Database::open(&path).unwrap();
        let victim = dir.path().join("victim.db");
        std::fs::write(&victim, b"keep me").unwrap();

        // Swapped for a link after it was made.
        let dest = dir.path().join("export-1.db");
        let made = create_private(&dest).unwrap();
        std::fs::remove_file(&dest).unwrap();
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        assert!(db.backup_into(&dest, &made).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");

        // Swapped for another plain file.
        let dest = dir.path().join("export-2.db");
        let made = create_private(&dest).unwrap();
        std::fs::remove_file(&dest).unwrap();
        std::fs::copy(&victim, &dest).unwrap();
        assert!(db.backup_into(&dest, &made).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"keep me");

        // Untouched, it works, and leaves no journal behind.
        let dest = dir.path().join("export-3.db");
        let made = create_private(&dest).unwrap();
        db.backup_into(&dest, &made).unwrap();
        let mut journal = dest.as_os_str().to_owned();
        journal.push("-journal");
        assert!(!Path::new(&journal).exists());
        assert!(db.snapshot_to(&dir.path().join("export-4.db")).unwrap() > 0);
    }

    #[test]
    fn snapshot_is_a_checkpointed_copy_and_never_overwrites() {
        let src = tempfile::tempdir().unwrap();
        let path = src.path().join("w.db");
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t(a); INSERT INTO t VALUES (1),(2),(3);",
            )
            .unwrap();
        let wal = src.path().join("w.db-wal");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);
        let copy = tempfile::tempdir().unwrap();
        let work = copy.path().join("w.db");
        std::fs::copy(&path, &work).unwrap();
        std::fs::copy(&wal, copy.path().join("w.db-wal")).unwrap();
        drop(writer);

        for (i, db) in [
            Database::open(&work).unwrap(),
            Database::open_edit(&work, QUERY_TIMEOUT).unwrap(),
        ]
        .into_iter()
        .enumerate()
        {
            let out = copy.path().join(format!("export-{i}.db"));
            let size = db.snapshot_to(&out).unwrap();
            assert_eq!(size, std::fs::metadata(&out).unwrap().len());
            let mut wal_beside = out.as_os_str().to_owned();
            wal_beside.push("-wal");
            assert!(!Path::new(&wal_beside).exists());
            let conn = rusqlite::Connection::open(&out).unwrap();
            let n: i64 = conn
                .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 3);
            drop(conn);
            assert!(!Path::new(&wal_beside).exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&out).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }

            // Never over an existing file.
            let taken = copy.path().join(format!("taken-{i}.db"));
            std::fs::write(&taken, b"keep").unwrap();
            assert!(db.snapshot_to(&taken).is_err());
            assert_eq!(std::fs::read(&taken).unwrap(), b"keep");
        }
    }
}
