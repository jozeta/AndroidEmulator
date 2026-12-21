//! Capped access to a SQLite database pulled from the device: read-only
//! ([`Database::open`]) or, on a private edit copy, read-write under a write
//! authorizer ([`Database::open_edit`]).
//!
//! The file is untrusted: it is opened read-only (on the private copy the
//! caller pulled, never on the device), its header is checked first, and every
//! connection is hardened before the first statement runs: `query_only`,
//! `trusted_schema=OFF`, defensive mode, no ATTACH, triggers off, limits on
//! SQL length, expression depth, columns and value size, temp data in memory
//! under a heap limit, and a progress handler that stops a call after
//! [`QUERY_TIMEOUT`]. User SQL runs under an authorizer that allows only
//! reading (`SELECT`, column reads, functions other than the unsafe ones,
//! recursive CTEs), and the prepared statement must be read-only. Cells and
//! names are made plain text and capped before they leave the crate.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod authz;
mod csv;
mod edit;
mod pages;
mod replay;
mod rows;
mod schema;
mod search;
mod worker;

pub use authz::leading_keyword;
pub use csv::{csv_len, csv_text, to_csv};
pub use edit::{
    Change, ChangeSource, ChangeValue, EditValue, FILE_TOO_LARGE, GridEdit, INLINE_VALUE_MAX,
    MAX_DELETE_ROWS, SqlOutcome,
};
pub use replay::{
    CANT_UNDO, FkViolation, MAX_CHANGES, MAX_FK_SHOWN, NO_ROOM_TO_UNDO, REOPEN_FAILED,
    RebuildOutcome, SWAP_FAILED, SavePrep, UNDO_MIN_FREE,
};
pub use rows::{
    ColumnFilter, FilterOp, FullValue, ROW_GONE, RowKey, RowsPage, RowsQuery, SqlValue,
    filter_value, like_pattern,
};
pub use schema::{
    BROWSE_ONLY, CheckResult, ColumnDetail, DbInfo, Editable, ForeignKey, IndexDetail,
    MAX_CREATE_SQL, ObjectKind, READ_ONLY_NO_KEY, READ_ONLY_VIEW, READ_ONLY_VIRTUAL, SchemaObject,
    TableStructure, android_only, android_only_query,
};
pub use search::{
    DbHit, EXCERPT_CHARS, MAX_DB_HITS, MAX_SEARCH_TEXT, SEARCH_CELL_SCAN, SEARCH_TOTAL_LIMIT,
    SECRET_MARGIN, SearchOutcome, SearchSpec, SecretCheck,
};
pub use worker::{
    ABANDONED_MESSAGE, ANSWER_DEADLINE, DbReply, DbRequest, DbResponse, DbWorker, EditPaths,
    FreeSpace, MAX_ABANDONED, STOPPED_MESSAGE, WORKER_STOPPED,
};

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, InterruptHandle, OpenFlags, Statement};

/// Time one call may run before it is stopped.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Time a maintenance call (checkpoint, integrity and quick checks, Undo's
/// rebuild, Export database) may run.
pub const MAINT_TIMEOUT: Duration = Duration::from_secs(120);
/// Bytes of a cell the editor loads whole; larger ones are only replaced
/// from a file or set to NULL.
pub const CELL_EDIT_CAP: usize = 4 << 20;
/// Largest value an edit copy holds (a cell set from a file): the edit
/// mode's `SQLITE_LIMIT_LENGTH`.
pub const CELL_FILE_CAP: usize = 64 << 20;
/// Trigger nesting the edit mode allows (recursive triggers stay off).
const EDIT_TRIGGER_DEPTH: i32 = 32;
/// The edit mode's `SQLITE_LIMIT_SQL_LENGTH`. SQLite's own schema reparse
/// (after ALTER and other DDL) is bound by it, so it must fit the longest
/// object's SQL; user SQL is still refused past [`MAX_SQL_LEN`] before it
/// reaches SQLite.
pub const EDIT_SQL_LENGTH: i32 = 1 << 20;
/// The edit mode's `SQLITE_LIMIT_VDBE_OP`: far above what a real app's
/// statements and triggers compile to, far below SQLite's default, so a
/// compile bomb (which the time limit can't stop while preparing) ends
/// sooner.
pub const EDIT_VDBE_OP: i32 = 25_000_000;
/// Why a database whose schema holds longer SQL isn't opened for editing.
pub const SCHEMA_TOO_LONG: &str =
    "An object in this database's schema is longer than 1 MiB of SQL, so it can't be edited here.";
/// Why a database whose `-journal` names a super-journal isn't opened for
/// editing.
pub const SUPER_JOURNAL: &str =
    "The database's journal refers to another file, so it can't be edited here.";
/// The last 8 bytes of a journal that names a super-journal.
const SUPER_JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
/// Why an edit copy's `query` refused a statement that would write.
pub const USE_RUN: &str = "Use Run to change data.";
/// Why a table named by its shown name can't be picked.
const LOOKALIKE_TABLES: &str =
    "Two tables have names that look the same here; use the SQL box to tell them apart.";
/// The answer of a call that a cancel (not the time limit) stopped.
pub(crate) const CANCELLED: &str = "The query was cancelled.";
/// Rows a query returns at most.
pub const MAX_QUERY_ROWS: usize = 10_000;
/// Rows a table page returns at most.
pub const MAX_PAGE_ROWS: u32 = 1_000;
/// Tables and views listed at most.
pub const MAX_TABLES: usize = 1_000;
/// Bytes of user SQL accepted.
pub const MAX_SQL_LEN: usize = 10_000;
/// Bytes of a text cell kept.
pub const MAX_TEXT: usize = 4_096;
/// Bytes of a blob shown as hex.
pub const BLOB_PREVIEW: usize = 64;
/// Bytes of cell text a whole result holds at most; the rest is cut (and the
/// result marked truncated), so a wide result can't exhaust memory.
pub const MAX_RESULT_BYTES: usize = 32 << 20;

/// Columns listed per table, and columns a statement may have.
const MAX_COLUMNS: usize = 1_000;
/// Expression nesting a statement may have.
const MAX_EXPR_DEPTH: i32 = 100;
/// Largest string or blob SQLite will hold (a stored value or one a function
/// such as `zeroblob` builds); a result holding a larger stored value fails
/// with "too big to show".
const MAX_VALUE_LEN: i32 = 16 << 20;
/// SQLite's heap, process-wide (only this crate uses SQLite): sorts and temp
/// tables live in memory and fail cleanly past this instead of exhausting it.
const HEAP_LIMIT: i64 = 512 << 20;
/// Characters of a table or column name kept.
const MAX_NAME: usize = 256;
/// Characters of an error message kept.
const MAX_MESSAGE: usize = 200;
/// Virtual machine steps between two checks of the time limit.
const PROGRESS_STEPS: i32 = 1_000;
/// Opcodes between progress calls. Each call counts; the time limit is
/// checked on every [`PROGRESS_STEPS`]th opcode or so, and on every call
/// while a search runs (each match call there is one opcode, so this bounds
/// how many run past the limit).
pub(crate) const FINE_PROGRESS_STEPS: i32 = 16;
const COARSE_EVERY: u32 = (PROGRESS_STEPS / FINE_PROGRESS_STEPS) as u32;
const MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Functions refused even in plain `SELECT`s: loading code, the FTS3
/// tokenizer pointer interface, and the file functions of the sqlite3 shell
/// (not built in here, refused in case they ever are).
const UNSAFE_FUNCTIONS: &[&str] = &[
    "load_extension",
    "fts3_tokenizer",
    "readfile",
    "writefile",
    "edit",
];

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum SqlError {
    #[error("Can't open the database: {0}")]
    Open(String),
    #[error("Not allowed: {0}")]
    Denied(String),
    #[error("The query took too long and was stopped.")]
    Timeout,
    #[error("{0}")]
    Syntax(String),
    #[error("The SQL is longer than 10 000 characters.")]
    TooLong,
    #[error("{0}")]
    Other(String),
}

/// How a [`Database`] was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Browsing: read-only, only queries that read run.
    ReadOnly,
    /// A private edit copy: read-write under the write authorizer.
    Edit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableKind {
    Table,
    View,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnInfo {
    pub name: String,
    pub decl_type: String,
}

/// A table or view. Names are plain text (see [`Database::page`] for how they
/// are matched back to the real names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableInfo {
    pub name: String,
    pub kind: TableKind,
    pub columns: Vec<ColumnInfo>,
}

/// One value, made plain and capped: text at most [`MAX_TEXT`] bytes (cut
/// text ends with `…`), a blob as its length and the hex of its first
/// [`BLOB_PREVIEW`] bytes.
#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob { len: usize, preview: String },
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    /// More rows existed than were returned (row cap, page size or
    /// [`MAX_RESULT_BYTES`]).
    pub truncated: bool,
}

/// State the authorizer and the progress handler share with the connection.
struct Guard {
    /// User SQL is checked; off only while our own schema statements run.
    restricted: AtomicBool,
    base: Instant,
    /// Nanoseconds after `base` when the running call must stop; 0 = none.
    deadline: AtomicU64,
    timed_out: AtomicBool,
    /// Why the edit authorizer refused the running call, for its message.
    refusal: Mutex<Option<&'static str>>,
    /// Check the time limit on every progress call (a search runs).
    fine: AtomicBool,
    /// Progress calls so far, for the coarse check.
    ticks: std::sync::atomic::AtomicU32,
}

impl Guard {
    fn past_deadline(&self) -> bool {
        let deadline = self.deadline.load(Ordering::Relaxed);
        if deadline != 0 && nanos_since(self.base) >= deadline {
            self.timed_out.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }
}

fn nanos_since(base: Instant) -> u64 {
    u64::try_from(base.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// The authorizer's decision for user SQL.
fn authorize(ctx: &AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Recursive => {
            Authorization::Allow
        }
        // FTS3/4/5 and R-tree prepare their shadow-table statements (and
        // FTS5 reads `PRAGMA data_version`) when a query first touches them.
        // Preparing a write is harmless here: nothing can write (read-only
        // open, query_only), and `Database::query` runs only statements that
        // SQLite reports read-only, so the user's own INSERT stays refused.
        AuthAction::Insert { .. } | AuthAction::Update { .. } | AuthAction::Delete { .. } => {
            Authorization::Allow
        }
        AuthAction::Pragma {
            pragma_name,
            pragma_value: None,
        } if pragma_name.eq_ignore_ascii_case("data_version") => Authorization::Allow,
        AuthAction::Function { function_name }
            if !UNSAFE_FUNCTIONS
                .iter()
                .any(|f| f.eq_ignore_ascii_case(function_name)) =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

/// Why a call failed inside [`Database::run`].
pub(crate) enum Fail {
    Sqlite(rusqlite::Error),
    Own(SqlError),
}

impl From<rusqlite::Error> for Fail {
    fn from(e: rusqlite::Error) -> Self {
        Fail::Sqlite(e)
    }
}

/// A SQLite database, opened read-only or as an edit copy. Not `Sync`: use
/// it from one thread ([`DbWorker`] runs one on its own thread).
pub struct Database {
    conn: Connection,
    guard: Arc<Guard>,
    timeout: Duration,
    mode: OpenMode,
    path: PathBuf,
    /// Set by [`DbWorker::cancel`] to end a running search.
    pub(crate) search_stop: Arc<AtomicBool>,
    /// A search's total time limit ([`SEARCH_TOTAL_LIMIT`]; tests shorten it).
    pub(crate) search_total: Duration,
}

impl Database {
    /// Opens the database at `path` (absolute; the caller's private copy) with
    /// the [`QUERY_TIMEOUT`] limit.
    pub fn open(path: &Path) -> Result<Database, SqlError> {
        Self::open_with_timeout(path, QUERY_TIMEOUT)
    }

    /// As [`Database::open`] with another time limit per call.
    pub fn open_with_timeout(path: &Path, timeout: Duration) -> Result<Database, SqlError> {
        Self::open_inner(path, timeout, OpenMode::ReadOnly)
    }

    /// Opens the private edit copy at `path` read-write (never creating it):
    /// triggers on but not recursive, `trusted_schema` off, defensive on,
    /// foreign keys off until [`Database::set_foreign_keys`], user SQL under
    /// the write authorizer and keyword gate. The read mode's limits apply,
    /// with these exceptions:
    /// - values may be up to [`CELL_FILE_CAP`];
    /// - triggers may nest [`EDIT_TRIGGER_DEPTH`] deep;
    /// - SQL may be up to [`EDIT_SQL_LENGTH`];
    /// - the limits that bind the schema's parse (expression depth, columns,
    ///   function arguments, compound selects) stay at SQLite's defaults;
    /// - a compiled program may have up to [`EDIT_VDBE_OP`] operations.
    ///
    /// A hot `-journal` beside it is rolled back as it opens; one that names
    /// a super-journal is refused.
    pub fn open_edit(path: &Path, timeout: Duration) -> Result<Database, SqlError> {
        Self::open_inner(path, timeout, OpenMode::Edit)
    }

    /// How this database was opened.
    pub fn mode(&self) -> OpenMode {
        self.mode
    }

    /// Turns `PRAGMA foreign_keys` on or off ("Enforce foreign keys"); edit
    /// mode only.
    pub fn set_foreign_keys(&self, on: bool) -> Result<(), SqlError> {
        if self.mode != OpenMode::Edit {
            return Err(SqlError::Denied(BROWSE_ONLY.into()));
        }
        let sql = if on {
            "PRAGMA foreign_keys=ON"
        } else {
            "PRAGMA foreign_keys=OFF"
        };
        self.run(false, |conn| Ok(run_pragma(conn, sql)?))
    }

    fn open_inner(path: &Path, timeout: Duration, mode: OpenMode) -> Result<Database, SqlError> {
        check_file(path)?;
        let edit = mode == OpenMode::Edit;
        if edit && journal_names_super(path)? {
            return Err(SqlError::Open(SUPER_JOURNAL.into()));
        }
        // No SQLITE_OPEN_NOFOLLOW: it refuses a link anywhere in the path
        // (macOS's /var is one); `check_file` refuses a link as the file.
        // Without SQLITE_OPEN_CREATE the edit mode never makes a file.
        let access = if edit {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let flags = access | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let open_err = |e: rusqlite::Error| SqlError::Open(plain_message(&e.to_string()));
        let mut conn = Connection::open_with_flags(path, flags).map_err(open_err)?;
        conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
            .map_err(open_err)?;
        for (config, on) in [
            (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
            (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, edit),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER, false),
            (DbConfig::SQLITE_DBCONFIG_WRITABLE_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_CREATE, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_ATTACH_WRITE, false),
        ] {
            conn.set_db_config(config, on).map_err(open_err)?;
        }
        disable_load_extension(&conn)?;
        search::register_regexp(&conn).map_err(open_err)?;
        let guard = Arc::new(Guard {
            restricted: AtomicBool::new(true),
            base: Instant::now(),
            deadline: AtomicU64::new(0),
            timed_out: AtomicBool::new(false),
            refusal: Mutex::new(None),
            fine: AtomicBool::new(false),
            ticks: std::sync::atomic::AtomicU32::new(0),
        });
        let g = Arc::clone(&guard);
        conn.authorizer(Some(move |ctx: AuthContext<'_>| {
            if !g.restricted.load(Ordering::SeqCst) {
                return Authorization::Allow;
            }
            if !edit {
                return authorize(&ctx);
            }
            let decision = authz::authorize_edit(&ctx);
            if decision != Authorization::Allow {
                *lock(&g.refusal) = authz::edit_refusal(&ctx);
            }
            decision
        }))
        .map_err(open_err)?;
        let g = Arc::clone(&guard);
        conn.progress_handler(
            FINE_PROGRESS_STEPS,
            Some(move || {
                let coarse = !g.fine.load(Ordering::Relaxed);
                if coarse
                    && !g
                        .ticks
                        .fetch_add(1, Ordering::Relaxed)
                        .is_multiple_of(COARSE_EVERY)
                {
                    return false;
                }
                g.past_deadline()
            }),
        )
        .map_err(open_err)?;
        let db = Database {
            conn,
            guard,
            timeout,
            mode,
            path: path.to_path_buf(),
            search_stop: Arc::new(AtomicBool::new(false)),
            search_total: SEARCH_TOTAL_LIMIT,
        };
        let opened = db.run(false, |conn| {
            let mode_pragmas: &[&str] = if edit {
                &["PRAGMA recursive_triggers=OFF", "PRAGMA foreign_keys=OFF"]
            } else {
                &["PRAGMA query_only=ON"]
            };
            for pragma in mode_pragmas.iter().chain(&[
                "PRAGMA trusted_schema=OFF",
                "PRAGMA cell_size_check=ON",
                "PRAGMA temp_store=MEMORY",
                "PRAGMA mmap_size=0",
            ]) {
                run_pragma(conn, pragma)?;
            }
            run_pragma(conn, &format!("PRAGMA hard_heap_limit={HEAP_LIMIT}"))?;
            // Reads the header and the whole schema now, so a damaged file
            // fails here and not at the first query (and the edit mode rolls
            // a hot journal back here).
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
            if edit {
                // SQLite parses the whole schema again after a schema
                // change, under the length limit set below.
                let longest: i64 = conn.query_row(
                    "SELECT coalesce(max(length(CAST(sql AS BLOB))), 0) FROM main.sqlite_master",
                    [],
                    |row| row.get(0),
                )?;
                if longest > i64::from(EDIT_SQL_LENGTH) {
                    return Err(Fail::Own(SqlError::Open(SCHEMA_TOO_LONG.into())));
                }
            }
            Ok(())
        });
        opened.map_err(|e| match e {
            SqlError::Open(m) | SqlError::Other(m) | SqlError::Syntax(m) | SqlError::Denied(m) => {
                SqlError::Open(m)
            }
            SqlError::Timeout => SqlError::Open("reading the schema took too long".into()),
            SqlError::TooLong => SqlError::Open("the schema is too large".into()),
        })?;
        // Limits that also bind the schema's own SQL are set once it is
        // loaded, so a legitimate large schema still opens; they bind every
        // statement run from now on.
        // Several cap the work one opcode can do, which the progress handler
        // can't interrupt (see `worker::ANSWER_DEADLINE` for the last layer).
        let (sql_len, value_len, trigger_depth) = if edit {
            (EDIT_SQL_LENGTH, CELL_FILE_CAP as i32, EDIT_TRIGGER_DEPTH)
        } else {
            (MAX_SQL_LEN as i32, MAX_VALUE_LEN, 1)
        };
        for (limit, value) in [
            (Limit::SQLITE_LIMIT_SQL_LENGTH, sql_len),
            (Limit::SQLITE_LIMIT_LENGTH, value_len),
            (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 1_000),
            (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, trigger_depth),
            (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 100),
        ] {
            db.conn.set_limit(limit, value).map_err(open_err)?;
        }
        // These also bind SQLite's own parse of the schema, which a schema
        // change repeats in edit mode: there they stay at SQLite's compiled
        // defaults, the limits the app made its schema under. User SQL is
        // still held to `MAX_SQL_LEN` before it reaches SQLite. (Preparing
        // the box's SQL under the read limits would also compile the
        // schema's triggers and views under them, refusing edits the app
        // itself makes, so it isn't done.) The program size gets a fixed
        // edit cap instead of SQLite's default, so a compile bomb (which the
        // time limit can't stop) ends sooner.
        if !edit {
            for (limit, value) in [
                (Limit::SQLITE_LIMIT_EXPR_DEPTH, MAX_EXPR_DEPTH),
                (Limit::SQLITE_LIMIT_COLUMN, MAX_COLUMNS as i32),
                (Limit::SQLITE_LIMIT_FUNCTION_ARG, 16),
                (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 100),
                (Limit::SQLITE_LIMIT_VDBE_OP, 250_000),
            ] {
                db.conn.set_limit(limit, value).map_err(open_err)?;
            }
        } else {
            db.conn
                .set_limit(Limit::SQLITE_LIMIT_VDBE_OP, EDIT_VDBE_OP)
                .map_err(open_err)?;
        }
        Ok(db)
    }

    /// Tables and views (at most [`MAX_TABLES`], by name) with their columns.
    /// A view whose columns can't be worked out (it calls a refused
    /// function, say) is listed without columns.
    pub fn tables(&self) -> Result<Vec<TableInfo>, SqlError> {
        // One time limit for the whole listing, not one per table.
        self.run(false, |conn| {
            let raw = raw_tables(conn)?;
            let mut out = Vec::with_capacity(raw.len());
            for (name, kind) in raw {
                let columns = match raw_columns(conn, &name) {
                    Ok(cols) => cols
                        .into_iter()
                        .map(|(name, decl_type)| ColumnInfo {
                            name: plain_name(&name),
                            decl_type: plain_name(&decl_type),
                        })
                        .collect(),
                    Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => {
                        return Err(e.into());
                    }
                    Err(_) => Vec::new(),
                };
                out.push(TableInfo {
                    name: plain_name(&name),
                    kind,
                    columns,
                });
            }
            Ok(out)
        })
    }

    /// A page of `table`, optionally sorted by a column (`true` = descending).
    /// `table` and the column are names as [`Database::tables`] lists them;
    /// anything else is refused. At most [`MAX_PAGE_ROWS`] rows; `truncated`
    /// says more rows follow.
    pub fn page(
        &self,
        table: &str,
        order: Option<(&str, bool)>,
        offset: u64,
        limit: u32,
    ) -> Result<QueryResult, SqlError> {
        let (raw, order_by) = self.run(false, |conn| {
            let raw = find_table(conn, table)?;
            let order_by = match order {
                None => String::new(),
                Some((column, desc)) => {
                    let raw_col = raw_columns(conn, &raw)?
                        .into_iter()
                        .map(|(name, _)| name)
                        .find(|name| plain_name(name) == column)
                        .ok_or_else(|| {
                            Fail::Own(SqlError::Other("No such column in this table.".into()))
                        })?;
                    let dir = if desc { "DESC" } else { "ASC" };
                    format!(" ORDER BY {} {dir}", quote_ident(&raw_col))
                }
            };
            Ok((raw, order_by))
        })?;
        let limit = limit.min(MAX_PAGE_ROWS) as usize;
        let sql = format!(
            "SELECT * FROM main.{}{order_by} LIMIT ?1 OFFSET ?2",
            quote_ident(&raw)
        );
        let offset = i64::try_from(offset).unwrap_or(i64::MAX);
        self.run(true, |conn| {
            let mut stmt = conn.prepare(&sql)?;
            // One row more than asked tells whether more follow.
            let fetch = i64::try_from(limit + 1).unwrap_or(i64::MAX);
            collect(&mut stmt, (fetch, offset), limit)
        })
    }

    /// The number of rows of `table` (a name as [`Database::tables`] lists it).
    pub fn count(&self, table: &str) -> Result<u64, SqlError> {
        let raw = self.run(false, |conn| find_table(conn, table))?;
        let sql = format!("SELECT count(*) FROM main.{}", quote_ident(&raw));
        self.run(true, |conn| {
            let n: i64 = conn.query_row(&sql, [], |row| row.get(0))?;
            Ok(u64::try_from(n).unwrap_or(0))
        })
    }

    /// Runs one statement of user SQL: at most [`MAX_SQL_LEN`] bytes, under
    /// the authorizer, the time limit and [`MAX_QUERY_ROWS`]. Read-only, only
    /// a query that reads runs. In edit mode the keyword gate goes first,
    /// and a statement that would write is refused with [`USE_RUN`]: changes
    /// go through [`Database::execute`], which records them.
    pub fn query(&self, sql: &str) -> Result<QueryResult, SqlError> {
        if sql.len() > MAX_SQL_LEN {
            return Err(SqlError::TooLong);
        }
        if sql.trim().is_empty() {
            return Err(SqlError::Syntax("There is no SQL to run.".into()));
        }
        if self.mode == OpenMode::Edit {
            authz::gate(sql)?;
            return self.run(true, |conn| {
                let mut stmt = conn.prepare(sql)?;
                // Changes go only through `execute` and `apply`, which
                // record them (Undo replays that record).
                if !stmt.readonly() {
                    return Err(Fail::Own(SqlError::Denied(USE_RUN.into())));
                }
                collect(&mut stmt, [], MAX_QUERY_ROWS)
            });
        }
        self.run(true, |conn| {
            let mut stmt = conn.prepare(sql)?;
            // The authorizer doesn't see every statement (VACUUM, a REINDEX
            // with nothing to do): only a read-only statement that returns
            // columns, that is a query, runs.
            if !stmt.readonly() || stmt.column_count() == 0 {
                return Err(Fail::Own(SqlError::Denied(
                    "the database is opened read-only; only queries that read can run.".into(),
                )));
            }
            collect(&mut stmt, [], MAX_QUERY_ROWS)
        })
    }

    /// Checks the time limit every [`FINE_PROGRESS_STEPS`] opcodes while
    /// `on` (a search), else about every [`PROGRESS_STEPS`].
    pub(crate) fn set_fine_progress(&self, on: bool) {
        self.guard.fine.store(on, Ordering::Relaxed);
    }

    /// Stops the running statement from another thread.
    pub(crate) fn interrupt_handle(&self) -> InterruptHandle {
        self.conn.get_interrupt_handle()
    }

    /// Runs `f` with the time limit, and with the authorizer checking user
    /// SQL when `restricted` (our own schema statements run unrestricted).
    pub(crate) fn run<T>(
        &self,
        restricted: bool,
        f: impl FnOnce(&Connection) -> Result<T, Fail>,
    ) -> Result<T, SqlError> {
        self.run_for(self.timeout, restricted, f)
    }

    /// As [`Database::run`] with another time limit (maintenance calls).
    pub(crate) fn run_for<T>(
        &self,
        timeout: Duration,
        restricted: bool,
        f: impl FnOnce(&Connection) -> Result<T, Fail>,
    ) -> Result<T, SqlError> {
        let limit = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
        let deadline = nanos_since(self.guard.base).saturating_add(limit).max(1);
        *lock(&self.guard.refusal) = None;
        self.guard.timed_out.store(false, Ordering::Relaxed);
        self.guard.restricted.store(restricted, Ordering::SeqCst);
        self.guard.deadline.store(deadline, Ordering::Relaxed);
        let result = f(&self.conn);
        self.guard.deadline.store(0, Ordering::Relaxed);
        self.guard.restricted.store(true, Ordering::SeqCst);
        result.map_err(|e| match e {
            Fail::Own(e) => e,
            Fail::Sqlite(e) => self.map_error(e),
        })
    }

    fn map_error(&self, e: rusqlite::Error) -> SqlError {
        if matches!(e, rusqlite::Error::MultipleStatement) {
            return SqlError::Syntax("Run one statement at a time.".into());
        }
        let (code, message) = error_parts(&e);
        // A missing collation comes from the schema (or Android's own
        // names); a missing function is blamed on Android only when editing
        // and only for a name Android has, so a typo reads as one.
        if let Some(name) = schema::missing_collation(&message) {
            return SqlError::Other(android_only_query(&name));
        }
        if self.mode == OpenMode::Edit
            && let Some(name) = schema::missing_function(&message)
            && schema::is_android_function(&name)
        {
            return SqlError::Other(android_only_query(&name));
        }
        let message = plain_message(&message);
        // The edit authorizer's refusal names its reason (a refused function
        // fails with a generic code, so the message tells it apart).
        let refused = code == Some(ErrorCode::AuthorizationForStatementDenied)
            || message.contains("not authorized");
        if refused && let Some(reason) = *lock(&self.guard.refusal) {
            return SqlError::Denied(reason.into());
        }
        match code {
            Some(ErrorCode::OperationInterrupted) => {
                if self.guard.timed_out.load(Ordering::Relaxed) {
                    SqlError::Timeout
                } else {
                    SqlError::Other(CANCELLED.into())
                }
            }
            Some(ErrorCode::AuthorizationForStatementDenied | ErrorCode::ReadOnly) => {
                SqlError::Denied(message)
            }
            Some(ErrorCode::TooBig) if message.contains("statement too long") => SqlError::TooLong,
            Some(ErrorCode::TooBig) if self.mode == OpenMode::Edit => {
                SqlError::Other("A value in the result is too big to show (over 64 MiB).".into())
            }
            Some(ErrorCode::TooBig) => {
                SqlError::Other("A value in the result is too big to show (over 16 MiB).".into())
            }
            Some(ErrorCode::Unknown)
                if message.starts_with("unsafe use of") || message.contains("not authorized") =>
            {
                SqlError::Denied(message)
            }
            Some(ErrorCode::Unknown) => SqlError::Syntax(message),
            Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt) => SqlError::Other(
                plain_message(&format!("The database is damaged: {message}")),
            ),
            _ => SqlError::Other(message),
        }
    }
}

/// A rusqlite error's SQLite code and message (raw: untrusted).
pub(crate) fn error_parts(e: &rusqlite::Error) -> (Option<ErrorCode>, String) {
    match e {
        rusqlite::Error::SqliteFailure(err, msg) => (
            Some(err.code),
            msg.clone().unwrap_or_else(|| err.to_string()),
        ),
        rusqlite::Error::SqlInputError { error, msg, .. } => (Some(error.code), msg.clone()),
        other => (None, other.to_string()),
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Real names and kinds of the tables and views, by name (our own statement:
/// run it unrestricted). A name that isn't valid UTF-8 can't be named back
/// in a request, so it is left out rather than failing the whole list.
pub(crate) fn raw_tables(conn: &Connection) -> rusqlite::Result<Vec<(String, TableKind)>> {
    let mut stmt = conn.prepare(
        "SELECT name, type = 'view' FROM main.sqlite_master
         WHERE type IN ('table', 'view') AND typeof(name) = 'text'
         ORDER BY name LIMIT ?1",
    )?;
    let mut rows = stmt.query([MAX_TABLES as i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let ValueRef::Text(bytes) = row.get_ref(0)? else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(bytes) else {
            continue;
        };
        let kind = if row.get::<_, bool>(1)? {
            TableKind::View
        } else {
            TableKind::Table
        };
        out.push((name.to_string(), kind));
    }
    Ok(out)
}

/// Real column names and declared types of a table or view (our own
/// statement: run it unrestricted). Works them out without running a view.
pub(crate) fn raw_columns(
    conn: &Connection,
    raw_table: &str,
) -> rusqlite::Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare("SELECT name, type FROM pragma_table_info(?1, 'main') LIMIT ?2")?;
    let rows = stmt.query_map((raw_table, MAX_COLUMNS as i64), |row| {
        Ok((text_of(row.get_ref(0)?), text_of(row.get_ref(1)?)))
    })?;
    rows.collect()
}

/// The real name of the table or view listed as `shown`; the first one wins
/// when two names read the same once made plain.
pub(crate) fn find_table(conn: &Connection, shown: &str) -> Result<String, Fail> {
    let mut found = raw_tables(conn)?
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| plain_name(name) == shown);
    let first = found
        .next()
        .ok_or_else(|| Fail::Own(SqlError::Other("No such table or view.".into())))?;
    if found.next().is_some() {
        return Err(Fail::Own(SqlError::Other(LOOKALIKE_TABLES.into())));
    }
    Ok(first)
}

/// The table or view named exactly `raw` (as [`SchemaObject::raw`] gives
/// it), for edits and reads by key: never a look-alike.
pub(crate) fn find_table_exact(conn: &Connection, raw: &str) -> Result<String, Fail> {
    raw_tables(conn)?
        .into_iter()
        .map(|(name, _)| name)
        .find(|name| name == raw)
        .ok_or_else(|| Fail::Own(SqlError::Other("No such table or view.".into())))
}

/// Checks that `path` is an absolute path to a regular file that starts with
/// the SQLite header. Absolute paths also keep SQLite (built with URI
/// support) from reading a name as a `file:` URI.
fn check_file(path: &Path) -> Result<(), SqlError> {
    if !path.is_absolute() {
        return Err(SqlError::Open("the path is not absolute.".into()));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| SqlError::Open("the file can't be read.".into()))?;
    if !meta.file_type().is_file() {
        return Err(SqlError::Open("not a regular file.".into()));
    }
    if meta.len() == 0 {
        return Err(SqlError::Open("the file is empty.".into()));
    }
    // SQLite opens `<name>-wal` and `<name>-journal` beside the file by
    // itself: each must be a regular file too, never a link out of the
    // private folder.
    for (suffix, what) in [("-wal", "write-ahead log"), ("-journal", "journal")] {
        let mut beside = path.as_os_str().to_owned();
        beside.push(suffix);
        if let Ok(meta) = std::fs::symlink_metadata(&beside)
            && !meta.file_type().is_file()
        {
            return Err(SqlError::Open(format!(
                "the {what} beside it is not a regular file."
            )));
        }
    }
    let mut header = [0u8; 100];
    let read = std::fs::File::open(path)
        .and_then(|f| f.take(100).read(&mut header))
        .map_err(|_| SqlError::Open("the file can't be read.".into()))?;
    if read < MAGIC.len() || &header[..MAGIC.len()] != MAGIC {
        return Err(SqlError::Open(
            "this is not a SQLite database (the file header doesn't match).".into(),
        ));
    }
    Ok(())
}

/// Whether the `-journal` beside `path` ends with the super-journal magic,
/// that is, names another file SQLite would read when rolling it back. Only
/// its last 8 bytes are read (`check_file` has refused a link).
fn journal_names_super(path: &Path) -> Result<bool, SqlError> {
    use std::io::{Seek, SeekFrom};
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    let mut file = match std::fs::File::open(&journal) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => {
            return Err(SqlError::Open(
                "the journal beside it can't be read.".into(),
            ));
        }
    };
    let unreadable = |_| SqlError::Open("the journal beside it can't be read.".into());
    let len = file.metadata().map_err(unreadable)?.len();
    if len < SUPER_JOURNAL_MAGIC.len() as u64 {
        return Ok(false);
    }
    let mut tail = [0u8; 8];
    file.seek(SeekFrom::End(-8)).map_err(unreadable)?;
    file.read_exact(&mut tail).map_err(unreadable)?;
    Ok(tail == SUPER_JOURNAL_MAGIC)
}

/// Turns off the C-level extension loading switch (rusqlite has no setting
/// for it, and this SQLite build compiles loading in). The SQL function
/// `load_extension` is off too, and refused by the authorizer.
fn disable_load_extension(conn: &Connection) -> Result<(), SqlError> {
    use rusqlite::ffi;
    let mut now: std::ffi::c_int = -1;
    // SAFETY: `conn` is an open connection, so its handle is valid for the
    // call; this option takes an int (0 = off) and an int* for the new value.
    let rc = unsafe {
        ffi::sqlite3_db_config(
            conn.handle(),
            ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
            0 as std::ffi::c_int,
            &mut now as *mut std::ffi::c_int,
        )
    };
    if rc != ffi::SQLITE_OK || now != 0 {
        return Err(SqlError::Open(
            "extension loading could not be turned off.".into(),
        ));
    }
    Ok(())
}

/// Runs a pragma, ignoring any row it returns.
pub(crate) fn run_pragma(conn: &Connection, sql: &str) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

/// Reads at most `max_rows` rows (and [`MAX_RESULT_BYTES`] of cells, see
/// [`cell_cost`]).
pub(crate) fn collect<P: rusqlite::Params>(
    stmt: &mut Statement<'_>,
    params: P,
    max_rows: usize,
) -> Result<QueryResult, Fail> {
    let columns: Vec<String> = stmt.column_names().map(plain_name).collect();
    let width = columns.len();
    let mut out = QueryResult {
        columns,
        ..QueryResult::default()
    };
    let mut bytes = 0usize;
    let mut rows = stmt.query(params)?;
    while let Some(row) = rows.next()? {
        if out.rows.len() >= max_rows || bytes > MAX_RESULT_BYTES {
            out.truncated = true;
            break;
        }
        let mut cells = Vec::with_capacity(width);
        for i in 0..width {
            let cell = cell_of(row.get_ref(i)?);
            bytes += cell_cost(&cell);
            cells.push(cell);
        }
        out.rows.push(cells);
    }
    Ok(out)
}

/// What a cell counts toward [`MAX_RESULT_BYTES`]: its own size plus its
/// text, so many empty cells add up too.
fn cell_cost(cell: &Cell) -> usize {
    std::mem::size_of::<Cell>()
        + match cell {
            Cell::Text(t) => t.len(),
            Cell::Blob { preview, .. } => preview.len(),
            Cell::Null | Cell::Int(_) | Cell::Real(_) => 0,
        }
}

fn cell_of(value: ValueRef<'_>) -> Cell {
    match value {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(i) => Cell::Int(i),
        ValueRef::Real(f) => Cell::Real(f),
        ValueRef::Text(bytes) => Cell::Text(plain_bytes(bytes, MAX_TEXT, true)),
        ValueRef::Blob(bytes) => {
            let mut preview = String::with_capacity(BLOB_PREVIEW * 2);
            for b in bytes.iter().take(BLOB_PREVIEW) {
                let _ = write!(preview, "{b:02x}");
            }
            Cell::Blob {
                len: bytes.len(),
                preview,
            }
        }
    }
}

/// A value as plain text whatever its type (for schema rows).
pub(crate) fn text_of(value: ValueRef<'_>) -> String {
    match value {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]).into_owned()
        }
        ValueRef::Integer(i) => i.to_string(),
        ValueRef::Real(f) => f.to_string(),
        ValueRef::Null => String::new(),
    }
}

/// `name` as a double-quoted SQL identifier.
pub(crate) fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Characters that show nothing but change how text reads: a copy of
/// aemu-adb's `is_invisible_format` (this crate doesn't depend on aemu-adb),
/// held equal by a test in aemu-core.
pub fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Untrusted text made plain: invisible format characters dropped, control
/// characters shown as their control picture (tab, line feed and carriage
/// return kept when `keep_breaks`), cut to at most `max` bytes with `…`.
pub(crate) fn plain(text: &str, max: usize, keep_breaks: bool) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    let mut cut = false;
    for c in text.chars().filter_map(|c| plain_char(c, keep_breaks)) {
        if out.len() + c.len_utf8() > max {
            cut = true;
            break;
        }
        out.push(c);
    }
    if cut {
        out.push('…');
    }
    out
}

/// One character as [`plain`] shows it: `None` for an invisible format
/// character, a control character's picture (tab, line feed and carriage
/// return kept when `keep_breaks`), else itself.
pub(crate) fn plain_char(c: char, keep_breaks: bool) -> Option<char> {
    if is_invisible_format(c) {
        return None;
    }
    Some(match c {
        '\t' | '\n' | '\r' if keep_breaks => c,
        '\u{7f}' => '\u{2421}',
        c if (c as u32) < 0x20 => char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}'),
        c if c.is_control() => '\u{fffd}',
        c => c,
    })
}

/// Bytes of text (maybe not UTF-8) made plain; only the first `max` bytes are
/// decoded, so a huge value costs no more than a small one.
pub(crate) fn plain_bytes(bytes: &[u8], max: usize, keep_breaks: bool) -> String {
    let mut end = bytes.len().min(max);
    // Back off to a character boundary when the cut splits one.
    if end < bytes.len() {
        while end > 0 && bytes[end] & 0xc0 == 0x80 {
            end -= 1;
        }
    }
    let text = plain(&String::from_utf8_lossy(&bytes[..end]), max, keep_breaks);
    if end < bytes.len() && !text.ends_with('…') {
        text + "…"
    } else {
        text
    }
}

pub(crate) fn plain_name(name: &str) -> String {
    plain(name, MAX_NAME, false)
}

/// An error message as one plain line of at most [`MAX_MESSAGE`] characters.
pub(crate) fn plain_message(message: &str) -> String {
    let line = plain(message, message.len(), false);
    if line.chars().count() <= MAX_MESSAGE {
        return line;
    }
    let mut cut: String = line.chars().take(MAX_MESSAGE - 1).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Instant;

    /// Set in the child process [`in_own_process`] starts.
    const OWN_PROCESS: &str = "AEMU_SQLITE_TEST_OWN_PROCESS";

    /// Runs `body` in a child process of this test binary that runs only
    /// the test `name`, for a test that fills SQLite's process-wide heap
    /// limit (the other tests share it). In the child, runs `body` itself.
    pub(crate) fn in_own_process(name: &str, body: fn()) {
        if std::env::var_os(OWN_PROCESS).is_some() {
            body();
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1", "--nocapture"])
            .env(OWN_PROCESS, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Every cell counts at least its own size toward the result cap, so a
    /// result of many empty or NULL cells can't grow without bound.
    #[test]
    fn every_cell_counts_its_own_size() {
        let size = std::mem::size_of::<Cell>();
        assert_eq!(cell_cost(&Cell::Null), size);
        assert_eq!(cell_cost(&Cell::Int(1)), size);
        assert_eq!(cell_cost(&Cell::Text(String::new())), size);
        assert_eq!(cell_cost(&Cell::Text("abc".into())), size + 3);
        let blob = Cell::Blob {
            len: 9,
            preview: "0a0b".into(),
        };
        assert_eq!(cell_cost(&blob), size + 4);
    }

    /// A database built with a separate, writable connection.
    fn fixture(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        path
    }

    fn sample(dir: &Path) -> PathBuf {
        fixture(
            dir,
            "CREATE TABLE t(a INTEGER, b TEXT);
             INSERT INTO t VALUES (3,'c'),(1,'a'),(4,'d'),(2,'b');
             CREATE VIEW v AS SELECT b FROM t WHERE a > 1;",
        )
    }

    fn column(result: &QueryResult, col: usize) -> Vec<Cell> {
        result.rows.iter().map(|r| r[col].clone()).collect()
    }

    const RUNAWAY: &str = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 1000000000000) SELECT count(*) FROM c";

    #[test]
    fn limits_match_the_plan() {
        assert_eq!(QUERY_TIMEOUT, Duration::from_secs(5));
        assert_eq!(MAX_QUERY_ROWS, 10_000);
        assert_eq!(MAX_PAGE_ROWS, 1_000);
        assert_eq!(MAX_TABLES, 1_000);
        assert_eq!(MAX_SQL_LEN, 10_000);
        assert_eq!(MAX_TEXT, 4_096);
        assert_eq!(BLOB_PREVIEW, 64);
    }

    #[test]
    fn tables_lists_tables_views_and_columns() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let col = |name: &str, decl_type: &str| ColumnInfo {
            name: name.into(),
            decl_type: decl_type.into(),
        };
        assert_eq!(
            db.tables().unwrap(),
            vec![
                TableInfo {
                    name: "t".into(),
                    kind: TableKind::Table,
                    columns: vec![col("a", "INTEGER"), col("b", "TEXT")],
                },
                TableInfo {
                    name: "v".into(),
                    kind: TableKind::View,
                    columns: vec![col("b", "TEXT")],
                },
            ]
        );
    }

    #[test]
    fn page_sorts_and_offsets() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let page = db.page("t", Some(("a", true)), 1, 2).unwrap();
        assert_eq!(page.columns, vec!["a", "b"]);
        assert_eq!(column(&page, 0), vec![Cell::Int(3), Cell::Int(2)]);
        assert!(page.truncated, "a row follows the page");
        let last = db.page("t", Some(("a", false)), 2, 2).unwrap();
        assert_eq!(
            column(&last, 1),
            vec![Cell::Text("c".into()), Cell::Text("d".into())]
        );
        assert!(!last.truncated);
        assert_eq!(db.page("v", None, 0, 10).unwrap().rows.len(), 3);

        let hostile = r#"a"; drop table t; --"#;
        assert!(db.page("t", Some((hostile, false)), 0, 10).is_err());
        assert!(db.page(hostile, None, 0, 10).is_err());
        assert!(db.page("nope", None, 0, 10).is_err());
        assert!(db.count(hostile).is_err());
        assert_eq!(db.count("t").unwrap(), 4);
    }

    #[test]
    fn page_limit_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE n(x);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 1500)
             INSERT INTO n SELECT i FROM c;",
        );
        let db = Database::open(&path).unwrap();
        let page = db.page("n", None, 0, 5_000).unwrap();
        assert_eq!(page.rows.len(), MAX_PAGE_ROWS as usize);
        assert!(page.truncated);
    }

    #[test]
    fn query_runs_select() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let r = db
            .query("SELECT a, b, a * 1.5 AS r, NULL AS n FROM t WHERE a < 3 ORDER BY a")
            .unwrap();
        assert_eq!(r.columns, vec!["a", "b", "r", "n"]);
        assert_eq!(
            r.rows,
            vec![
                vec![
                    Cell::Int(1),
                    Cell::Text("a".into()),
                    Cell::Real(1.5),
                    Cell::Null
                ],
                vec![
                    Cell::Int(2),
                    Cell::Text("b".into()),
                    Cell::Real(3.0),
                    Cell::Null
                ],
            ]
        );
        assert!(!r.truncated);
        // Recursive CTEs, functions and the schema table are allowed.
        let r = db
            .query(
                "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<3)
                 SELECT sum(i), upper('x') FROM c",
            )
            .unwrap();
        assert_eq!(r.rows, vec![vec![Cell::Int(6), Cell::Text("X".into())]]);
        assert!(db.query("SELECT name FROM sqlite_master").is_ok());
    }

    #[test]
    fn syntax_errors_and_several_statements_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        assert!(matches!(db.query("SELEC 1"), Err(SqlError::Syntax(_))));
        assert!(matches!(
            db.query("SELECT * FROM nope"),
            Err(SqlError::Syntax(_))
        ));
        assert!(db.query("SELECT 1; DROP TABLE t").is_err());
        assert!(db.query("SELECT 1; SELECT 2").is_err());
        assert!(db.query("").is_err());
        assert_eq!(db.count("t").unwrap(), 4);
    }

    #[test]
    fn sql_longer_than_the_limit_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let long = format!("SELECT '{}'", "x".repeat(MAX_SQL_LEN));
        assert_eq!(db.query(&long), Err(SqlError::TooLong));
        let deep = format!("SELECT {}1{}", "1+(".repeat(150), ")".repeat(150));
        assert!(
            db.query(&format!("SELECT {}1{}", "1+(".repeat(50), ")".repeat(50)))
                .is_ok()
        );
        assert!(db.query(&deep).is_err(), "expression depth is limited");
    }

    #[test]
    fn attach_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let target = dir.path().join("x.db");
        let sql = format!("ATTACH '{}' AS y", target.display());
        let r = db.query(&sql);
        assert!(matches!(r, Err(SqlError::Denied(_))), "{r:?}");
        assert!(matches!(
            db.query("ATTACH 'x.db' AS y"),
            Err(SqlError::Denied(_))
        ));
        assert!(matches!(db.query("DETACH main"), Err(SqlError::Denied(_))));
        assert!(!target.exists());
        assert!(!Path::new("x.db").exists());
    }

    #[test]
    fn pragma_and_writes_are_denied() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let out = dir.path().join("out.db");
        for sql in [
            "PRAGMA journal_mode=DELETE".to_string(),
            "PRAGMA query_only=OFF".to_string(),
            "PRAGMA table_info(t)".to_string(),
            "INSERT INTO t VALUES (9,'z')".to_string(),
            "UPDATE t SET a = 0".to_string(),
            "DELETE FROM t".to_string(),
            "CREATE TABLE z(a)".to_string(),
            "CREATE TEMP TABLE z(a)".to_string(),
            "CREATE VIRTUAL TABLE f USING fts5(a)".to_string(),
            "DROP TABLE t".to_string(),
            "VACUUM".to_string(),
            format!("VACUUM INTO '{}'", out.display()),
            "BEGIN".to_string(),
            "ANALYZE".to_string(),
            "REINDEX".to_string(),
        ] {
            let r = db.query(&sql);
            assert!(matches!(r, Err(SqlError::Denied(_))), "{sql}: {r:?}");
        }
        assert!(!out.exists());
        assert_eq!(db.count("t").unwrap(), 4);
    }

    #[test]
    fn load_extension_is_denied() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        for sql in [
            "SELECT load_extension('/nonexistent/libx')",
            "SELECT load_extension('/nonexistent/libx', 'init')",
            "SELECT fts3_tokenizer('simple')",
        ] {
            let r = db.query(sql);
            assert!(matches!(r, Err(SqlError::Denied(_))), "{sql}: {r:?}");
        }
    }

    #[test]
    fn runaway_query_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let db = Database::open_with_timeout(&path, Duration::from_millis(300)).unwrap();
        let start = Instant::now();
        assert_eq!(db.query(RUNAWAY), Err(SqlError::Timeout));
        assert!(start.elapsed() < Duration::from_secs(7));
        // The connection is still usable afterwards.
        assert_eq!(db.count("t").unwrap(), 4);
    }

    #[test]
    fn an_expensive_view_times_out_when_paged_or_counted() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            &format!("CREATE TABLE t(a); CREATE VIEW slow AS {RUNAWAY};"),
        );
        let db = Database::open_with_timeout(&path, Duration::from_millis(300)).unwrap();
        assert_eq!(db.page("slow", None, 0, 10), Err(SqlError::Timeout));
        assert_eq!(db.count("slow"), Err(SqlError::Timeout));
        assert!(db.tables().is_ok(), "listing doesn't run the view");
    }

    #[test]
    fn huge_values_are_refused_not_built() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let r = db.query("SELECT zeroblob(1000000000)");
        assert!(matches!(r, Err(SqlError::Other(_))), "{r:?}");
        let r = db.query("SELECT length(printf('%.*c', 1000000000, 'x'))");
        assert!(r.is_err(), "{r:?}");
    }

    #[test]
    fn a_forged_schema_entry_does_not_stop_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a); INSERT INTO t VALUES (1);
             PRAGMA writable_schema=ON;
             INSERT INTO sqlite_master VALUES
               ('table', 'vt', 'vt', 0, 'CREATE VIRTUAL TABLE vt USING nosuchmodule(a)');
             PRAGMA writable_schema=OFF;",
        );
        let db = Database::open(&path).unwrap();
        let tables = db.tables().unwrap();
        let vt = tables.iter().find(|t| t.name == "vt").unwrap();
        assert!(vt.columns.is_empty());
        assert!(db.page("vt", None, 0, 10).is_err());
        assert_eq!(db.count("t").unwrap(), 1);
    }

    #[test]
    fn rows_are_capped_and_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE n(x);
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 20000)
             INSERT INTO n SELECT i FROM c;",
        );
        let db = Database::open(&path).unwrap();
        let r = db.query("SELECT x FROM n").unwrap();
        assert_eq!(r.rows.len(), MAX_QUERY_ROWS);
        assert!(r.truncated);
        let r = db.query("SELECT x FROM n LIMIT 10000").unwrap();
        assert_eq!(r.rows.len(), MAX_QUERY_ROWS);
        assert!(!r.truncated);
    }

    #[test]
    fn text_and_blob_cells_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE c(t, b);
             INSERT INTO c VALUES (replace(hex(zeroblob(5000)), '0', 'é'), zeroblob(1000));
             INSERT INTO c VALUES ('a' || char(27) || '[31m' || char(8238) || 'b' || char(10) || 'c' || char(9) || 'd', x'00ff10');
             INSERT INTO c VALUES (CAST(x'61ff62' AS TEXT), NULL);",
        );
        let db = Database::open(&path).unwrap();
        let r = db.query("SELECT t, b FROM c").unwrap();
        let Cell::Text(long) = &r.rows[0][0] else {
            panic!("{:?}", r.rows[0][0])
        };
        assert!(long.ends_with('…'));
        assert!(long.len() <= MAX_TEXT + '…'.len_utf8(), "{}", long.len());
        assert!(long.trim_end_matches('…').chars().all(|c| c == 'é'));
        assert_eq!(
            r.rows[0][1],
            Cell::Blob {
                len: 1000,
                preview: "00".repeat(BLOB_PREVIEW)
            }
        );
        // Escape becomes a control picture, the direction override goes,
        // line breaks and tabs stay (they are data, quoted in CSV).
        assert_eq!(r.rows[1][0], Cell::Text("a\u{241b}[31mb\nc\td".into()));
        assert_eq!(
            r.rows[1][1],
            Cell::Blob {
                len: 3,
                preview: "00ff10".into()
            }
        );
        assert_eq!(r.rows[2][0], Cell::Text("a\u{fffd}b".into()));
        // Column names are made plain as well.
        let r = db.query("SELECT 1 AS \"x\u{202e}y\u{1b}\"").unwrap();
        assert_eq!(r.columns, vec!["xy\u{241b}"]);
    }

    #[test]
    fn corrupt_header_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let bytes: Vec<u8> = (0..8192u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let random = dir.path().join("random.db");
        std::fs::write(&random, &bytes).unwrap();
        assert!(matches!(Database::open(&random), Err(SqlError::Open(_))));

        let empty = dir.path().join("empty.db");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(Database::open(&empty), Err(SqlError::Open(_))));

        // A real header over garbage pages: an error, never a panic.
        let mut damaged = b"SQLite format 3\0".to_vec();
        damaged.extend_from_slice(&bytes);
        let damaged_path = dir.path().join("damaged.db");
        std::fs::write(&damaged_path, &damaged).unwrap();
        if let Ok(db) = Database::open(&damaged_path) {
            let _ = db.tables();
            let _ = db.query("SELECT * FROM sqlite_master");
        }

        let missing = dir.path().join("missing.db");
        assert!(matches!(Database::open(&missing), Err(SqlError::Open(_))));
        assert!(!missing.exists(), "opening never creates a file");
        assert!(matches!(
            Database::open(Path::new("relative.db")),
            Err(SqlError::Open(_))
        ));
    }

    #[test]
    fn hostile_view_cannot_call_unsafe_functions() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a);
             INSERT INTO t VALUES (1);
             CREATE VIEW evil AS SELECT load_extension('/nonexistent/libx') AS a FROM t;
             CREATE VIEW tok AS SELECT fts3_tokenizer('simple') AS a FROM t;
             CREATE VIEW rf AS SELECT readfile('/etc/passwd') AS a FROM t;
             CREATE VIEW ok AS SELECT a FROM t;",
        );
        let db = Database::open(&path).unwrap();
        let names: Vec<String> = db.tables().unwrap().into_iter().map(|t| t.name).collect();
        assert!(names.contains(&"evil".to_string()), "{names:?}");
        for view in ["evil", "tok"] {
            let q = db.query(&format!("SELECT * FROM {view}"));
            assert!(matches!(q, Err(SqlError::Denied(_))), "{view}: {q:?}");
            let p = db.page(view, None, 0, 10);
            assert!(matches!(p, Err(SqlError::Denied(_))), "{view} page: {p:?}");
        }
        // Not built into this SQLite: unknown, so an error either way.
        assert!(db.query("SELECT * FROM rf").is_err());
        assert!(db.page("rf", None, 0, 10).is_err());
        assert_eq!(
            db.query("SELECT * FROM ok").unwrap().rows,
            vec![vec![Cell::Int(1)]]
        );
    }

    #[test]
    fn wal_rows_are_visible() {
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
        // Copied together while the writer is still open (no checkpoint).
        let copy = tempfile::tempdir().unwrap();
        std::fs::copy(&path, copy.path().join("w.db")).unwrap();
        std::fs::copy(&wal, copy.path().join("w.db-wal")).unwrap();
        drop(writer);
        let db = Database::open(&copy.path().join("w.db")).unwrap();
        assert_eq!(db.count("t").unwrap(), 3);
    }

    #[test]
    fn open_does_not_modify_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let before = std::fs::read(&path).unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        {
            let db = Database::open(&path).unwrap();
            db.tables().unwrap();
            db.page("t", Some(("a", false)), 0, 10).unwrap();
            db.query("SELECT * FROM v").unwrap();
            let _ = db.query("INSERT INTO t VALUES (5,'e')");
            let _ = db.query("VACUUM");
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), mtime);
        assert!(!dir.path().join("app.db-journal").exists());
    }

    #[test]
    fn fts_and_rtree_tables_are_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE VIRTUAL TABLE f4 USING fts4(body); INSERT INTO f4 VALUES('hello');
             CREATE VIRTUAL TABLE f5 USING fts5(body); INSERT INTO f5 VALUES('hello');
             CREATE VIRTUAL TABLE r USING rtree(id, a, b); INSERT INTO r VALUES(1, 0, 1);",
        );
        // A fresh connection, as the viewer has.
        let db = Database::open(&path).unwrap();
        for table in ["f4", "f5", "r"] {
            let q = db.query(&format!("SELECT * FROM {table}"));
            assert!(matches!(&q, Ok(r) if r.rows.len() == 1), "{table}: {q:?}");
            let p = db.page(table, None, 0, 10);
            assert!(
                matches!(&p, Ok(r) if r.rows.len() == 1),
                "{table} page: {p:?}"
            );
        }
        let m = db
            .query("SELECT body FROM f5 WHERE f5 MATCH 'hello'")
            .unwrap();
        assert_eq!(m.rows, vec![vec![Cell::Text("hello".into())]]);
        for sql in [
            "INSERT INTO f5 VALUES('x')",
            "INSERT INTO f4 VALUES('x')",
            "DELETE FROM r",
            "UPDATE f5 SET body = 'y'",
            "PRAGMA data_version=1",
            "PRAGMA journal_mode",
        ] {
            let r = db.query(sql);
            assert!(matches!(r, Err(SqlError::Denied(_))), "{sql}: {r:?}");
        }
        assert_eq!(db.count("f5").unwrap(), 1);
    }

    #[test]
    fn layered_limits_are_set() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        for (limit, value) in [
            (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 1_000),
            (Limit::SQLITE_LIMIT_FUNCTION_ARG, 16),
            (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 100),
            (Limit::SQLITE_LIMIT_VDBE_OP, 250_000),
            (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 1),
            (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 100),
            (Limit::SQLITE_LIMIT_LENGTH, 16 << 20),
            (Limit::SQLITE_LIMIT_ATTACHED, 0),
        ] {
            assert_eq!(db.conn.limit(limit).unwrap(), value, "{limit:?}");
        }
        let pattern = "%".repeat(1_001);
        assert!(db.query(&format!("SELECT 'a' LIKE '{pattern}'")).is_err());
        let args: Vec<String> = (0..17).map(|i| i.to_string()).collect();
        assert!(
            db.query(&format!("SELECT max({})", args.join(",")))
                .is_err()
        );
        let compound: Vec<String> = (0..101).map(|i| format!("SELECT {i}")).collect();
        assert!(db.query(&compound.join(" UNION ")).is_err());
        assert!(db.query("SELECT zeroblob(20000000)").is_err());
    }

    #[test]
    fn a_value_over_the_length_limit_is_too_big_to_show() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE big(b); INSERT INTO big VALUES (zeroblob(17000000));",
        );
        let db = Database::open(&path).unwrap();
        let r = db.query("SELECT b FROM big");
        assert!(
            matches!(&r, Err(SqlError::Other(m)) if m.contains("too big to show")),
            "{r:?}"
        );
    }

    #[test]
    fn load_extension_switch_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let mut on: std::ffi::c_int = -1;
        // SAFETY: a live handle; -1 only reads the setting into `on`.
        let rc = unsafe {
            rusqlite::ffi::sqlite3_db_config(
                db.conn.handle(),
                rusqlite::ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
                -1 as std::ffi::c_int,
                &mut on as *mut std::ffi::c_int,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(on, 0);
    }

    #[test]
    fn trusted_schema_refuses_unsafe_functions_in_the_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            // The writer refuses the unsafe function in a generated column
            // too, so the schema entry is forged.
            "CREATE TABLE g(a, b AS (abs(a)));
             INSERT INTO g(a) VALUES (1);
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = 'CREATE TABLE g(a, b AS (fts3_tokenizer(''simple'')))'
               WHERE name = 'g';
             PRAGMA writable_schema=OFF;",
        );
        // With trusted_schema=OFF SQLite refuses the schema itself.
        let r = Database::open(&path);
        assert!(
            matches!(&r, Err(SqlError::Open(m)) if m.contains("unsafe use of fts3_tokenizer")),
            "{:?}",
            r.err()
        );
    }

    #[test]
    fn names_that_are_not_utf8_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a);
             PRAGMA writable_schema=ON;
             INSERT INTO sqlite_master VALUES ('view', CAST(x'61ff' AS TEXT), CAST(x'61ff' AS TEXT), 0,
               CAST(x'4352454154452056494557202261ff222041532053454c4543542031' AS TEXT));
             PRAGMA writable_schema=OFF;",
        );
        let db = Database::open(&path).unwrap();
        let names: Vec<String> = db.tables().unwrap().into_iter().map(|t| t.name).collect();
        assert_eq!(names, vec!["t"]);
        assert_eq!(db.count("t").unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_wal_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("other-wal");
        std::fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("app.db-wal")).unwrap();
        assert!(matches!(Database::open(&path), Err(SqlError::Open(_))));
    }

    #[test]
    fn error_messages_are_plain_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&sample(dir.path())).unwrap();
        let name = format!("{}\u{1b}[2J", "q".repeat(400));
        let err = db.query(&format!("SELECT * FROM \"{name}\"")).unwrap_err();
        let SqlError::Syntax(text) = err else {
            panic!("{err:?}")
        };
        assert!(text.chars().count() <= 200, "{}", text.chars().count());
        assert!(!text.contains('\u{1b}'));
    }
}
