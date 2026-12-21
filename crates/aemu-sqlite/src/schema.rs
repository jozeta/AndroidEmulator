//! Schema, structure and file facts of a database, and which tables can be
//! edited (plan decisions 3 and 4).
//!
//! Everything here comes from the database: names, SQL and messages are made
//! plain and capped as they are read. Editability is worked out by
//! preparing, never running, a write on each table: a table whose write needs
//! a collation or function only Android has stays read-only, since a faked
//! one would leave the device's index out of order.

use std::collections::HashMap;
use std::fmt;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode};

use crate::{
    Database, Fail, MAINT_TIMEOUT, MAX_COLUMNS, MAX_TABLES, MAX_TEXT, OpenMode, SqlError,
    TableKind, error_parts, find_table_exact, plain, plain_bytes, plain_message, plain_name,
    quote_ident, raw_tables, text_of,
};

/// Bytes of a `CREATE` statement [`Database::structure`] keeps.
pub const MAX_CREATE_SQL: usize = 64 << 10;
pub const READ_ONLY_VIEW: &str = "Views can't be edited; change the tables they read.";
pub const READ_ONLY_VIRTUAL: &str = "Virtual tables (full-text search, R-tree) are read-only here.";
pub const READ_ONLY_NO_KEY: &str = "This table has no rowid or primary key to find a row by.";
pub const BROWSE_ONLY: &str = "Browsing a copy: start editing to change it.";
/// A virtual table's own storage tables (FTS5's `_data`, say).
const READ_ONLY_SHADOW: &str =
    "This table belongs to a virtual table; change the virtual table instead.";
/// Indexes and triggers in the sidebar.
const READ_ONLY_SCHEMA_ITEM: &str = "Indexes and triggers change only through SQL.";

/// Objects [`Database::schema`] lists at most.
const MAX_SCHEMA_OBJECTS: usize = 4 * MAX_TABLES;
/// Indexes, foreign keys and triggers a structure lists at most.
const MAX_LISTED: usize = 1_000;
/// Bytes of an object's SQL scanned for identifiers and collations.
const MAX_SCAN_SQL: usize = 1 << 20;
/// Problems a check keeps.
pub(crate) const MAX_PROBLEMS: usize = 20;
/// Characters of an Android-only collation or function name shown.
const MAX_ANDROID_NAME: usize = 64;
/// Collations only Android has that an index or trigger may name even when
/// preparing a write didn't need them.
const ANDROID_COLLATIONS: &[&str] = &["LOCALIZED", "UNICODE"];
/// SQL functions only Android's SQLite connections have.
const ANDROID_FUNCTIONS: &[&str] = &[
    "_TOKENIZE",
    "PHONE_NUMBERS_EQUAL",
    "_PHONE_NUMBER_STRIPPED_REVERSED",
    "_DELETE_FILE",
];
/// The rowid's names, in the order one is picked.
const ROWID_ALIASES: [&str; 3] = ["rowid", "_rowid_", "oid"];

/// Why a table can't be edited because it needs `name` from Android.
pub fn android_only(name: &str) -> String {
    format!(
        "Uses {name}, which only Android has, so editing it here could leave its index out of order on the device."
    )
}

/// Why a read failed because it needs `name` from Android.
pub fn android_only_query(name: &str) -> String {
    format!(
        "This needs {name}, which only Android has. Browse without sorting or filtering by that column."
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    Table,
    WithoutRowid,
    Virtual,
    View,
    Index,
    Trigger,
}

/// How rows of a table are found for an edit, or why it can't be edited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Editable {
    /// By the rowid under this name (the first not shadowed by a column).
    Rowid { alias: &'static str },
    /// By these primary key columns, in key order (names as listed).
    PrimaryKey { columns: Vec<String> },
    /// Not editable, with the reason as plain text.
    ReadOnly(String),
}

/// One table, view, index or trigger. Names are plain text, except `raw`.
/// `Debug` shows lengths only (the names are the file's).
#[derive(Clone, PartialEq, Eq)]
pub struct SchemaObject {
    pub name: String,
    /// The exact name, untrusted and never shown: what rows, cell and edit
    /// requests name the table by (two tables can look the same once made
    /// plain).
    pub raw: String,
    pub kind: ObjectKind,
    /// The table it belongs to (its own name for tables and views), plain.
    pub table: String,
    /// That table's exact name, untrusted and never shown: what an index's
    /// or trigger's table is looked up and asked for by.
    pub table_raw: String,
    /// Rows, when counted (tables only).
    pub count: Option<u64>,
    pub edit: Editable,
}

impl fmt::Debug for SchemaObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key columns and a reason can carry names too: only their
        // shape is shown.
        let edit = match &self.edit {
            Editable::Rowid { .. } => "Rowid".to_owned(),
            Editable::PrimaryKey { columns } => format!("PrimaryKey({} columns)", columns.len()),
            Editable::ReadOnly(reason) => format!("ReadOnly(len {})", reason.len()),
        };
        f.debug_struct("SchemaObject")
            .field("name_len", &self.name.len())
            .field("raw_len", &self.raw.len())
            .field("kind", &self.kind)
            .field("table_len", &self.table.len())
            .field("table_raw_len", &self.table_raw.len())
            .field("count", &self.count)
            .field("edit", &edit)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ColumnDetail {
    pub name: String,
    pub decl_type: String,
    pub not_null: bool,
    /// The default as SQL text, plain and capped at [`MAX_TEXT`].
    pub default: Option<String>,
    /// Position in the primary key (1 = first), 0 when not part of it.
    pub pk: u32,
}

impl fmt::Debug for ColumnDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColumnDetail")
            .field("name_len", &self.name.len())
            .field("decl_type_len", &self.decl_type.len())
            .field("not_null", &self.not_null)
            .field("default_len", &self.default.as_ref().map(String::len))
            .field("pk", &self.pk)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDetail {
    pub name: String,
    pub unique: bool,
    /// Key columns; `rowid` for the rowid, `<expression>` for an expression.
    pub columns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKey {
    pub from: String,
    pub table: String,
    /// Empty when the key names the parent's primary key implicitly.
    pub to: String,
    pub on_update: String,
    pub on_delete: String,
}

/// A table's or view's structure. `create_sql` is plain text (line breaks
/// kept) of at most [`MAX_CREATE_SQL`] bytes plus `…`.
#[derive(Clone, PartialEq, Eq)]
pub struct TableStructure {
    pub columns: Vec<ColumnDetail>,
    pub indexes: Vec<IndexDetail>,
    pub foreign_keys: Vec<ForeignKey>,
    pub triggers: Vec<String>,
    pub create_sql: String,
}

impl fmt::Debug for TableStructure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableStructure")
            .field("columns", &self.columns.len())
            .field("indexes", &self.indexes.len())
            .field("foreign_keys", &self.foreign_keys.len())
            .field("triggers", &self.triggers.len())
            .field("create_sql_len", &self.create_sql.len())
            .finish()
    }
}

/// Header values and the file's size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbInfo {
    pub page_size: u64,
    pub page_count: u64,
    pub file_size: u64,
    pub encoding: String,
    pub user_version: i64,
    pub application_id: i64,
    pub journal_mode: String,
}

/// A check's answer: `ok`, or at most 20 problems as plain lines; tables the
/// host couldn't check in `unchecked`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CheckResult {
    pub ok: bool,
    pub problems: Vec<String>,
    pub unchecked: Vec<String>,
}

impl CheckResult {
    /// The functions the host doesn't have that stopped a check (an index
    /// expression or a `CHECK` constraint calling one of Android's): the
    /// problems that are only "unknown function: X()" or "no such
    /// function: X", by name. Such a check didn't run, so `ok` stays false,
    /// but it says nothing about damage: "Not checked here: uses
    /// Android-only functions".
    pub fn missing_functions(&self) -> Vec<String> {
        self.problems
            .iter()
            .filter_map(|p| function_problem(p))
            .collect()
    }

    /// Whether the Save dialog refuses: not ok for any reason but a missing
    /// function (those warn; see [`Self::missing_functions`]). Structural
    /// problems, page accounting and every other failure block.
    pub fn blocks_save(&self) -> bool {
        !self.ok
            && (self.problems.is_empty()
                || self.problems.iter().any(|p| function_problem(p).is_none()))
    }
}

/// The function a check problem line names when the line is only SQLite's
/// "unknown function: X()" (a compiled expression) or "no such function:
/// X" (a statement).
fn function_problem(line: &str) -> Option<String> {
    let name = line
        .strip_prefix("unknown function: ")
        .map(|rest| rest.strip_suffix("()").unwrap_or(rest))
        .or_else(|| line.strip_prefix("no such function: "))?;
    let plain = !name.is_empty()
        && name.len() <= MAX_ANDROID_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    plain.then(|| name.to_owned())
}

impl fmt::Debug for CheckResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckResult")
            .field("ok", &self.ok)
            .field("problems", &self.problems.len())
            .field("unchecked", &self.unchecked.len())
            .finish()
    }
}

impl Database {
    /// Tables, views, indexes and triggers (at most 4 000, by name), each
    /// with whether and how it can be edited; tables are counted when
    /// `count_rows`. In [`OpenMode::ReadOnly`] every table is
    /// `ReadOnly(BROWSE_ONLY)` unless a stronger reason applies.
    pub fn schema(&self, count_rows: bool) -> Result<Vec<SchemaObject>, SqlError> {
        let mode = self.mode;
        let expired = || self.guard.past_deadline();
        let listed = self.run(false, |conn| list_schema(conn, mode, &expired, None))?;
        let (mut objects, raws): (Vec<SchemaObject>, Vec<Option<String>>) =
            listed.into_iter().unzip();
        if count_rows {
            // One time limit for every count: past it, the rest stay unknown.
            self.run(true, |conn| {
                for (object, raw) in objects.iter_mut().zip(&raws) {
                    let Some(raw) = raw else { continue };
                    let sql = format!("SELECT count(*) FROM main.{}", quote_ident(raw));
                    match conn.query_row(&sql, [], |row| row.get::<_, i64>(0)) {
                        Ok(n) => object.count = Some(u64::try_from(n).unwrap_or(0)),
                        Err(e)
                            if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) =>
                        {
                            break;
                        }
                        Err(_) => {}
                    }
                }
                Ok(())
            })?;
        }
        Ok(objects)
    }

    /// Columns, indexes, foreign keys, triggers and the `CREATE` statement
    /// of `table` (a name as [`Database::schema`] lists it).
    pub fn structure(&self, table: &str) -> Result<TableStructure, SqlError> {
        self.run(false, |conn| {
            let raw = find_table_exact(conn, table)?;
            Ok(TableStructure {
                columns: column_details(conn, &raw)?,
                indexes: index_details(conn, &raw)?,
                foreign_keys: foreign_keys(conn, &raw)?,
                triggers: triggers_of(conn, &raw)?,
                create_sql: create_sql(conn, &raw)?,
            })
        })
    }

    /// Page size and count, the file's size, encoding, `user_version`,
    /// `application_id` and journal mode.
    pub fn info(&self) -> Result<DbInfo, SqlError> {
        let file_size = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        self.run(false, |conn| {
            let int = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0));
            let text = |sql: &str| conn.query_row(sql, [], |row| Ok(text_of(row.get_ref(0)?)));
            Ok(DbInfo {
                page_size: u64::try_from(int("PRAGMA page_size")?).unwrap_or(0),
                page_count: u64::try_from(int("PRAGMA page_count")?).unwrap_or(0),
                file_size,
                encoding: plain_name(&text("PRAGMA encoding")?),
                user_version: int("PRAGMA user_version")?,
                application_id: int("PRAGMA application_id")?,
                journal_mode: plain_name(&text("PRAGMA journal_mode")?),
            })
        })
    }

    /// `PRAGMA quick_check`, under [`MAINT_TIMEOUT`]: at most 20 problems,
    /// each a plain line.
    pub fn quick_check(&self) -> Result<CheckResult, SqlError> {
        self.run_for(MAINT_TIMEOUT, false, |conn| {
            let mut stmt = conn.prepare(&format!("PRAGMA quick_check({MAX_PROBLEMS})"))?;
            let mut rows = stmt.query([])?;
            let mut problems = Vec::new();
            while let Some(row) = rows.next()? {
                if problems.len() < MAX_PROBLEMS {
                    problems.push(plain_message(&text_of(row.get_ref(0)?)));
                }
            }
            let ok = problems == ["ok"];
            if ok {
                problems.clear();
            }
            Ok(CheckResult {
                ok,
                problems,
                unchecked: Vec::new(),
            })
        })
    }
}

/// The Android-only collation or function a SQLite error message names
/// (`no such collation sequence: X`, `no such function: X`), plain and
/// capped.
/// Used where the SQL is our own probe of the schema, so any missing name
/// fails toward read-only.
pub(crate) fn android_name(message: &str) -> Option<String> {
    missing_collation(message).or_else(|| missing_function(message))
}

/// The collation `no such collation sequence: X` names, plain and capped.
pub(crate) fn missing_collation(message: &str) -> Option<String> {
    missing(message, "no such collation sequence: ")
}

/// The function `no such function: X` names, plain and capped.
pub(crate) fn missing_function(message: &str) -> Option<String> {
    missing(message, "no such function: ")
}

fn missing(message: &str, prefix: &str) -> Option<String> {
    message
        .strip_prefix(prefix)
        .map(|rest| plain(rest.trim(), MAX_ANDROID_NAME, false))
        .filter(|name| !name.is_empty())
}

/// Whether `name` is one of the SQL functions Android registers on its
/// connections (`sqlite3_android.cpp`).
pub(crate) fn is_android_function(name: &str) -> bool {
    ANDROID_FUNCTIONS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(name))
}

/// The Android-only name an error from preparing our own statement names.
fn android_in(e: &rusqlite::Error) -> Option<String> {
    android_name(&error_parts(e).1)
}

/// One row of `sqlite_master`, raw.
struct Entry {
    kind: &'static str,
    name: String,
    table: String,
    sql: String,
}

/// Lists the schema with each object's editability, and for each table the
/// raw name to count (our own statements: run unrestricted, never stepped
/// past reading the schema).
fn list_schema(
    conn: &Connection,
    mode: OpenMode,
    expired: &dyn Fn() -> bool,
    only: Option<&str>,
) -> Result<Vec<(SchemaObject, Option<String>)>, Fail> {
    let entries = schema_entries(conn)?;
    let kinds = table_kinds(conn)?;
    // Lower-cased raw table name -> the Android-only name it needs.
    let mut android: HashMap<String, String> = HashMap::new();
    let mark = |android: &mut HashMap<String, String>, table: &str, name: String| {
        android.entry(table.to_lowercase()).or_insert(name);
    };
    // Virtual tables (lower-cased) whose module this SQLite lacks: SQLite
    // can't tell their storage tables (`<name>_…`) from plain ones.
    let mut unknown_modules: Vec<String> = Vec::new();
    for entry in &entries {
        match entry.kind {
            "table" if is_virtual_sql(&entry.sql) => {
                let sql = format!("SELECT * FROM main.{}", quote_ident(&entry.name));
                if let Err(e) = conn.prepare(&sql)
                    && error_parts(&e).1.starts_with("no such module")
                {
                    unknown_modules.push(entry.name.to_lowercase());
                }
            }
            "index" | "trigger" => {
                if let Some(name) = android_collation(&entry.sql) {
                    mark(&mut android, &entry.table, name.to_string());
                }
            }
            "view" => {
                let sql = format!("SELECT * FROM main.{}", quote_ident(&entry.name));
                if let Err(e) = conn.prepare(&sql)
                    && let Some(name) = android_in(&e)
                {
                    for word in identifiers(&entry.sql) {
                        for table in entries.iter().filter(|t| t.kind == "table") {
                            if table.name.eq_ignore_ascii_case(&word) {
                                mark(&mut android, &table.name, name.clone());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        if expired() {
            return Err(Fail::Own(SqlError::Timeout));
        }
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if only.is_some_and(|raw| raw != entry.name) {
            continue;
        }
        let (kind, edit, count_name) = match entry.kind {
            "view" => (
                ObjectKind::View,
                Editable::ReadOnly(READ_ONLY_VIEW.into()),
                None,
            ),
            "index" => (
                ObjectKind::Index,
                Editable::ReadOnly(READ_ONLY_SCHEMA_ITEM.into()),
                None,
            ),
            "trigger" => (
                ObjectKind::Trigger,
                Editable::ReadOnly(READ_ONLY_SCHEMA_ITEM.into()),
                None,
            ),
            _ => {
                let facts = kinds.get(&entry.name);
                let virt = facts.is_some_and(|f| f.kind == "virtual") || is_virtual_sql(&entry.sql);
                let lower = entry.name.to_lowercase();
                let shadow = facts.is_some_and(|f| f.kind == "shadow")
                    || unknown_modules.iter().any(|v| {
                        lower
                            .strip_prefix(v.as_str())
                            .is_some_and(|rest| rest.len() > 1 && rest.starts_with('_'))
                    });
                let without_rowid = facts.is_some_and(|f| f.without_rowid);
                let kind = if virt {
                    ObjectKind::Virtual
                } else if without_rowid {
                    ObjectKind::WithoutRowid
                } else {
                    ObjectKind::Table
                };
                let edit = if virt {
                    Editable::ReadOnly(READ_ONLY_VIRTUAL.into())
                } else if shadow {
                    Editable::ReadOnly(READ_ONLY_SHADOW.into())
                } else {
                    let columns = xinfo(conn, &entry.name)?;
                    let needs = match android.get(&entry.name.to_lowercase()) {
                        Some(name) => Some(name.clone()),
                        None => probe_writes(conn, &entry.name, &columns, expired)?,
                    };
                    match (needs, key_of(&columns, without_rowid)) {
                        (Some(name), _) => Editable::ReadOnly(android_only(&name)),
                        (None, None) => Editable::ReadOnly(READ_ONLY_NO_KEY.into()),
                        (None, Some(_)) if mode == OpenMode::ReadOnly => {
                            Editable::ReadOnly(BROWSE_ONLY.into())
                        }
                        (None, Some(key)) => key,
                    }
                };
                let count = (!virt).then(|| entry.name.clone());
                (kind, edit, count)
            }
        };
        out.push((
            SchemaObject {
                name: plain_name(&entry.name),
                raw: entry.name.clone(),
                kind,
                table: plain_name(&entry.table),
                table_raw: entry.table.clone(),
                count: None,
                edit,
            },
            count_name,
        ));
        if expired() {
            return Err(Fail::Own(SqlError::Timeout));
        }
    }
    Ok(out)
}

/// The rows of `sqlite_master` the sidebar lists, by name: names that aren't
/// valid UTF-8 can't be named back in a request and are left out, as are
/// the automatic indexes (they have no SQL).
fn schema_entries(conn: &Connection) -> rusqlite::Result<Vec<Entry>> {
    let mut stmt = conn.prepare(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_master
         WHERE type IN ('table', 'view', 'index', 'trigger')
           AND typeof(name) = 'text' AND typeof(tbl_name) = 'text'
           AND NOT (type = 'index' AND sql IS NULL)
         ORDER BY name LIMIT ?1",
    )?;
    let mut rows = stmt.query([MAX_SCHEMA_OBJECTS as i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let kind = match row.get_ref(0)? {
            ValueRef::Text(b"table") => "table",
            ValueRef::Text(b"view") => "view",
            ValueRef::Text(b"index") => "index",
            ValueRef::Text(b"trigger") => "trigger",
            _ => continue,
        };
        let (Some(name), Some(table)) = (utf8(row.get_ref(1)?), utf8(row.get_ref(2)?)) else {
            continue;
        };
        let sql = match row.get_ref(3)? {
            ValueRef::Text(bytes) => {
                let end = bytes.len().min(MAX_SCAN_SQL);
                String::from_utf8_lossy(bytes.get(..end).unwrap_or_default()).into_owned()
            }
            _ => String::new(),
        };
        out.push(Entry {
            kind,
            name,
            table,
            sql,
        });
    }
    Ok(out)
}

fn utf8(value: ValueRef<'_>) -> Option<String> {
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(str::to_string),
        _ => None,
    }
}

/// What `pragma_table_list` says of a table.
struct TableFacts {
    kind: String,
    without_rowid: bool,
}

/// Each main table's kind (`table`, `virtual`, `shadow`) and rowid flag,
/// by raw name. A schema SQLite can't list this way gives an empty map (the
/// tables then count as plain).
fn table_kinds(conn: &Connection) -> Result<HashMap<String, TableFacts>, Fail> {
    let read = || -> rusqlite::Result<HashMap<String, TableFacts>> {
        let mut stmt =
            conn.prepare("SELECT name, type, wr FROM pragma_table_list WHERE schema = 'main'")?;
        let mut rows = stmt.query([])?;
        let mut out = HashMap::new();
        while let Some(row) = rows.next()? {
            let Some(name) = utf8(row.get_ref(0)?) else {
                continue;
            };
            out.insert(
                name,
                TableFacts {
                    kind: text_of(row.get_ref(1)?),
                    without_rowid: row.get::<_, i64>(2).unwrap_or(0) != 0,
                },
            );
            if out.len() > MAX_SCHEMA_OBJECTS {
                break;
            }
        }
        Ok(out)
    };
    match read() {
        Ok(map) => Ok(map),
        Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => Err(e.into()),
        Err(_) => Ok(HashMap::new()),
    }
}

/// A column as `pragma_table_xinfo` gives it.
struct RawColumn {
    name: String,
    /// `name` is the column's exact name (UTF-8, not cut), so it can find
    /// the column again.
    exact: bool,
    pk: i64,
    /// 0 normal, 1 hidden in a virtual table, 2 and 3 generated.
    hidden: i64,
}

fn xinfo(conn: &Connection, raw_table: &str) -> Result<Vec<RawColumn>, Fail> {
    let read = || -> rusqlite::Result<Vec<RawColumn>> {
        let mut stmt =
            conn.prepare("SELECT name, pk, hidden FROM pragma_table_xinfo(?1, 'main') LIMIT ?2")?;
        let rows = stmt.query_map((raw_table, MAX_COLUMNS as i64), |row| {
            let exact = matches!(row.get_ref(0)?, ValueRef::Text(b)
                if b.len() <= MAX_TEXT && std::str::from_utf8(b).is_ok());
            Ok(RawColumn {
                name: text_of(row.get_ref(0)?),
                exact,
                pk: row.get(1).unwrap_or(0),
                hidden: row.get(2).unwrap_or(0),
            })
        })?;
        rows.collect()
    };
    match read() {
        Ok(columns) => Ok(columns),
        Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => Err(e.into()),
        Err(_) => Ok(Vec::new()),
    }
}

/// Prepares (never runs) an insert, a delete and an update of each column of
/// `raw_table`, and returns the Android-only collation or function the
/// first one that fails needs. Other failures say nothing here.
fn probe_writes(
    conn: &Connection,
    raw_table: &str,
    columns: &[RawColumn],
    expired: &dyn Fn() -> bool,
) -> Result<Option<String>, Fail> {
    let table = quote_ident(raw_table);
    let mut probes = vec![
        format!("INSERT INTO main.{table} DEFAULT VALUES"),
        format!("DELETE FROM main.{table}"),
    ];
    for column in columns.iter().filter(|c| c.hidden == 0) {
        let c = quote_ident(&column.name);
        probes.push(format!("UPDATE main.{table} SET {c} = {c}"));
    }
    for sql in probes {
        // A wide table with a large trigger compiles it once per column.
        if expired() {
            return Err(Fail::Own(SqlError::Timeout));
        }
        match conn.prepare(&sql) {
            Ok(stmt) => drop(stmt),
            Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => {
                return Err(e.into());
            }
            Err(e) => {
                if let Some(name) = android_in(&e) {
                    return Ok(Some(name));
                }
            }
        }
    }
    Ok(None)
}

/// The real columns a table's rows are found by (decision 4).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum KeyCols {
    /// The rowid under this name.
    Rowid(&'static str),
    /// These primary key columns (real names), in key order.
    Pk(Vec<String>),
}

impl KeyCols {
    /// How many values a key of this table has.
    pub(crate) fn width(&self) -> usize {
        match self {
            KeyCols::Rowid(_) => 1,
            KeyCols::Pk(columns) => columns.len(),
        }
    }

    /// The key columns as SQL (the rowid name, or quoted real names).
    pub(crate) fn sql_names(&self) -> Vec<String> {
        match self {
            KeyCols::Rowid(alias) => vec![(*alias).to_string()],
            KeyCols::Pk(columns) => columns.iter().map(|c| quote_ident(c)).collect(),
        }
    }
}

/// How a table's rows are found (decision 4), or `None` when they can't be.
fn key_of(columns: &[RawColumn], without_rowid: bool) -> Option<Editable> {
    Some(match raw_key(columns, without_rowid)? {
        KeyCols::Rowid(alias) => Editable::Rowid { alias },
        KeyCols::Pk(columns) => Editable::PrimaryKey {
            columns: columns.iter().map(|c| plain_name(c)).collect(),
        },
    })
}

fn raw_key(columns: &[RawColumn], without_rowid: bool) -> Option<KeyCols> {
    if !without_rowid && let Some(alias) = free_alias(columns) {
        return Some(KeyCols::Rowid(alias));
    }
    let mut key: Vec<&RawColumn> = columns.iter().filter(|c| c.pk > 0).collect();
    key.sort_by_key(|c| c.pk);
    // A key column whose exact name can't be read can't find rows.
    (!key.is_empty() && key.iter().all(|c| c.exact))
        .then(|| KeyCols::Pk(key.into_iter().map(|c| c.name.clone()).collect()))
}

/// The first rowid name no column shadows.
fn free_alias(columns: &[RawColumn]) -> Option<&'static str> {
    ROWID_ALIASES
        .into_iter()
        .find(|alias| !columns.iter().any(|c| c.name.eq_ignore_ascii_case(alias)))
}

/// The key of the table `raw` (a real name), or `None` for a view or a
/// table without one (our own statements: run unrestricted, only prepared).
/// A table is taken as `WITHOUT ROWID` when its free rowid name can't be
/// selected.
pub(crate) fn key_columns(conn: &Connection, raw: &str) -> Result<Option<KeyCols>, Fail> {
    let is_view = raw_tables(conn)?
        .into_iter()
        .any(|(name, kind)| name == raw && kind == TableKind::View);
    if is_view {
        return Ok(None);
    }
    let columns = xinfo(conn, raw)?;
    let without_rowid = match free_alias(&columns) {
        Some(alias) => {
            match conn.prepare(&format!("SELECT {alias} FROM main.{}", quote_ident(raw))) {
                Ok(_) => false,
                Err(e) if e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) => {
                    return Err(e.into());
                }
                Err(_) => true,
            }
        }
        None => false,
    };
    Ok(raw_key(&columns, without_rowid))
}

/// Whether and how the table `raw` (a real name) can be edited, worked out
/// as [`Database::schema`] does, for it alone.
pub(crate) fn editable_of(
    conn: &Connection,
    mode: OpenMode,
    raw: &str,
    expired: &dyn Fn() -> bool,
) -> Result<Editable, Fail> {
    list_schema(conn, mode, expired, Some(raw))?
        .into_iter()
        .next()
        .map(|(object, _)| object.edit)
        .ok_or_else(|| Fail::Own(SqlError::Other("No such table or view.".into())))
}

fn column_details(conn: &Connection, raw: &str) -> rusqlite::Result<Vec<ColumnDetail>> {
    let mut stmt = conn.prepare(
        "SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_xinfo(?1, 'main')
         WHERE hidden <> 1 LIMIT ?2",
    )?;
    let rows = stmt.query_map((raw, MAX_COLUMNS as i64), |row| {
        Ok(ColumnDetail {
            name: plain_name(&text_of(row.get_ref(0)?)),
            decl_type: plain_name(&text_of(row.get_ref(1)?)),
            not_null: row.get::<_, i64>(2).unwrap_or(0) != 0,
            default: match row.get_ref(3)? {
                ValueRef::Null => None,
                ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
                    Some(plain_bytes(bytes, MAX_TEXT, false))
                }
                other => Some(text_of(other)),
            },
            pk: u32::try_from(row.get::<_, i64>(4).unwrap_or(0)).unwrap_or(0),
        })
    })?;
    rows.collect()
}

fn index_details(conn: &Connection, raw: &str) -> rusqlite::Result<Vec<IndexDetail>> {
    let mut stmt = conn.prepare(
        "SELECT name, \"unique\" FROM pragma_index_list(?1, 'main') ORDER BY name LIMIT ?2",
    )?;
    let listed: Vec<(String, bool)> = stmt
        .query_map((raw, MAX_LISTED as i64), |row| {
            Ok((
                text_of(row.get_ref(0)?),
                row.get::<_, i64>(1).unwrap_or(0) != 0,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut keys = conn
        .prepare("SELECT cid, name FROM pragma_index_info(?1, 'main') ORDER BY seqno LIMIT ?2")?;
    let mut out = Vec::with_capacity(listed.len());
    for (name, unique) in listed {
        let columns = keys
            .query_map((&name, MAX_COLUMNS as i64), |row| {
                Ok(match row.get_ref(1)? {
                    ValueRef::Null if row.get::<_, i64>(0).unwrap_or(0) == -1 => "rowid".into(),
                    ValueRef::Null => "<expression>".into(),
                    other => plain_name(&text_of(other)),
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        out.push(IndexDetail {
            name: plain_name(&name),
            unique,
            columns,
        });
    }
    Ok(out)
}

fn foreign_keys(conn: &Connection, raw: &str) -> rusqlite::Result<Vec<ForeignKey>> {
    let mut stmt = conn.prepare(
        "SELECT \"from\", \"table\", \"to\", on_update, on_delete
         FROM pragma_foreign_key_list(?1, 'main') ORDER BY id, seq LIMIT ?2",
    )?;
    let rows = stmt.query_map((raw, MAX_LISTED as i64), |row| {
        let text =
            |i: usize| -> rusqlite::Result<String> { Ok(plain_name(&text_of(row.get_ref(i)?))) };
        Ok(ForeignKey {
            from: text(0)?,
            table: text(1)?,
            to: text(2)?,
            on_update: text(3)?,
            on_delete: text(4)?,
        })
    })?;
    rows.collect()
}

fn triggers_of(conn: &Connection, raw: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT name FROM main.sqlite_master
         WHERE type = 'trigger' AND tbl_name = ?1 AND typeof(name) = 'text'
         ORDER BY name LIMIT ?2",
    )?;
    let rows = stmt.query_map((raw, MAX_LISTED as i64), |row| {
        Ok(plain_name(&text_of(row.get_ref(0)?)))
    })?;
    rows.collect()
}

fn create_sql(conn: &Connection, raw: &str) -> rusqlite::Result<String> {
    let mut stmt = conn.prepare(
        "SELECT sql FROM main.sqlite_master
         WHERE name = ?1 AND type IN ('table', 'view') LIMIT 1",
    )?;
    let mut rows = stmt.query([raw])?;
    Ok(match rows.next()? {
        Some(row) => match row.get_ref(0)? {
            ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
                plain_bytes(bytes, MAX_CREATE_SQL, true)
            }
            _ => String::new(),
        },
        None => String::new(),
    })
}

/// A token of SQL text: an identifier or keyword (quotes removed), or
/// anything else.
enum Token {
    Word(String),
    Other,
}

/// SQL text as tokens, skipping comments and whitespace; one linear pass.
fn tokens(sql: &str) -> Vec<Token> {
    let mut it = sql.chars().peekable();
    let mut out = Vec::new();
    let word_char = |c: char| c.is_alphanumeric() || c == '_' || c == '$' || !c.is_ascii();
    while let Some(c) = it.next() {
        match c {
            c if c.is_whitespace() => {}
            '-' if it.peek() == Some(&'-') => {
                for c in it.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '/' if it.peek() == Some(&'*') => {
                it.next();
                let mut prev = '\0';
                for c in it.by_ref() {
                    if prev == '*' && c == '/' {
                        break;
                    }
                    prev = c;
                }
            }
            '\'' => {
                read_quoted(&mut it, '\'');
                out.push(Token::Other);
            }
            '"' | '`' => out.push(Token::Word(read_quoted(&mut it, c))),
            '[' => out.push(Token::Word(it.by_ref().take_while(|c| *c != ']').collect())),
            c if word_char(c) => {
                let mut word = String::from(c);
                while let Some(&n) = it.peek() {
                    if !word_char(n) {
                        break;
                    }
                    word.push(n);
                    it.next();
                }
                out.push(Token::Word(word));
            }
            _ => out.push(Token::Other),
        }
    }
    out
}

/// Reads up to the closing `quote` (a doubled one is the character itself).
fn read_quoted(it: &mut std::iter::Peekable<std::str::Chars<'_>>, quote: char) -> String {
    let mut out = String::new();
    while let Some(c) = it.next() {
        if c != quote {
            out.push(c);
        } else if it.peek() == Some(&quote) {
            it.next();
            out.push(quote);
        } else {
            break;
        }
    }
    out
}

/// Whether `sql` is a `CREATE VIRTUAL TABLE` statement.
pub(crate) fn is_virtual_sql(sql: &str) -> bool {
    let words = identifiers(sql.get(..200).unwrap_or(sql));
    matches!(&words[..], [c, v, t, ..]
        if c.eq_ignore_ascii_case("CREATE")
            && v.eq_ignore_ascii_case("VIRTUAL")
            && t.eq_ignore_ascii_case("TABLE"))
}

/// The identifiers and keywords of `sql`, in order.
pub(crate) fn identifiers(sql: &str) -> Vec<String> {
    tokens(sql)
        .into_iter()
        .filter_map(|t| match t {
            Token::Word(w) => Some(w),
            Token::Other => None,
        })
        .collect()
}

/// The Android-only collation a `COLLATE` clause of `sql` names, if any.
pub(crate) fn android_collation(sql: &str) -> Option<&'static str> {
    let tokens = tokens(sql);
    tokens.windows(2).find_map(|pair| match pair {
        [Token::Word(collate), Token::Word(name)] if collate.eq_ignore_ascii_case("COLLATE") => {
            ANDROID_COLLATIONS
                .iter()
                .find(|c| c.eq_ignore_ascii_case(name))
                .copied()
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::ANSWER_DEADLINE;
    use crate::{Database, DbRequest, MAINT_TIMEOUT, QUERY_TIMEOUT, SqlError};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn fixture(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        path
    }

    fn edit_of<'a>(objects: &'a [SchemaObject], name: &str) -> &'a Editable {
        &objects
            .iter()
            .find(|o| o.name == name)
            .unwrap_or_else(|| panic!("{name} not listed"))
            .edit
    }

    fn kind_of(objects: &[SchemaObject], name: &str) -> ObjectKind {
        objects.iter().find(|o| o.name == name).unwrap().kind
    }

    /// `l` has a LOCALIZED column and index, `idx_only` only a LOCALIZED
    /// index, `plain` none. Written as NOCASE, then renamed in the schema.
    fn localized(dir: &Path) -> PathBuf {
        fixture(
            dir,
            "CREATE TABLE l(name TEXT COLLATE NOCASE, n INTEGER);
             INSERT INTO l VALUES ('b', 2), ('a', 1);
             CREATE INDEX l_name ON l(name COLLATE NOCASE);
             CREATE TABLE idx_only(name TEXT);
             INSERT INTO idx_only VALUES ('z');
             CREATE INDEX idx_only_name ON idx_only(name COLLATE NOCASE);
             CREATE TABLE plain(a);
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'LOCALIZED')
               WHERE tbl_name IN ('l', 'idx_only');
             PRAGMA writable_schema=OFF;",
        )
    }

    /// Rows of `t` and the sum of `a` as a fresh, plain connection reads
    /// `path`, or the error opening or reading it gives.
    fn plain_read(path: &Path) -> Result<(i64, i64), String> {
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| e.to_string())?;
        conn.query_row("SELECT count(*), total(a) FROM t", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)? as i64))
        })
        .map_err(|e| e.to_string())
    }

    #[test]
    fn hot_journal_is_rolled_back_when_opened_for_edit() {
        let src = tempfile::tempdir().unwrap();
        let path = src.path().join("h.db");
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "CREATE TABLE t(a, b);
                 WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 2000)
                 INSERT INTO t SELECT i, printf('%.200c', 'x') FROM c;
                 PRAGMA cache_size=1;
                 BEGIN;
                 UPDATE t SET a = -a, b = printf('%.300c', 'y');
                 DELETE FROM t WHERE a < -1000;",
            )
            .unwrap();
        let journal = src.path().join("h.db-journal");
        assert!(std::fs::metadata(&journal).unwrap().len() > 0);
        // The main file as a killed app leaves it, with and without its
        // journal.
        let with = tempfile::tempdir().unwrap();
        let without = tempfile::tempdir().unwrap();
        for dir in [&with, &without] {
            std::fs::copy(&path, dir.path().join("h.db")).unwrap();
        }
        std::fs::copy(&journal, with.path().join("h.db-journal")).unwrap();
        writer.execute_batch("ROLLBACK").unwrap();
        drop(writer);

        let original = (2000, 2000 * 2001 / 2);
        let alone = plain_read(&without.path().join("h.db"));
        assert_ne!(alone, Ok(original), "the main file alone reads differently");

        let db = Database::open_edit(&with.path().join("h.db"), QUERY_TIMEOUT).unwrap();
        assert_eq!(db.count("t").unwrap(), 2000);
        assert_eq!(
            db.query("SELECT total(a) FROM t").unwrap().rows,
            vec![vec![crate::Cell::Real(original.1 as f64)]]
        );
        let check = db.quick_check().unwrap();
        assert!(check.ok, "{check:?}");
        assert!(check.problems.is_empty());
        drop(db);
        assert!(!with.path().join("h.db-journal").exists(), "rolled back");
        assert_eq!(plain_read(&with.path().join("h.db")), Ok(original));
    }

    #[test]
    fn shadow_tables_of_an_unknown_module_are_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE VIRTUAL TABLE v USING fts5(x);
             CREATE TABLE v2(a);
             CREATE TABLE vx_data(a);
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = 'CREATE VIRTUAL TABLE v USING nosuchmod(x)'
               WHERE name = 'v';
             PRAGMA writable_schema=OFF;",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let objects = db.schema(false).unwrap();
        assert_eq!(kind_of(&objects, "v"), ObjectKind::Virtual);
        assert_eq!(
            edit_of(&objects, "v"),
            &Editable::ReadOnly(READ_ONLY_VIRTUAL.into())
        );
        for shadow in ["v_data", "v_idx", "v_content", "v_docsize", "v_config"] {
            assert_eq!(
                edit_of(&objects, shadow),
                &Editable::ReadOnly(READ_ONLY_SHADOW.into()),
                "{shadow}"
            );
        }
        // Tables that only start with the same letters stay editable.
        assert_eq!(edit_of(&objects, "v2"), &Editable::Rowid { alias: "rowid" });
        assert_eq!(
            edit_of(&objects, "vx_data"),
            &Editable::Rowid { alias: "rowid" }
        );
    }

    #[test]
    fn localized_index_makes_its_table_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_edit(&localized(dir.path()), QUERY_TIMEOUT).unwrap();
        let objects = db.schema(false).unwrap();
        for table in ["l", "idx_only"] {
            match edit_of(&objects, table) {
                Editable::ReadOnly(r) => {
                    assert!(r.contains("LOCALIZED"), "{table}: {r}");
                    assert_eq!(r, &android_only("LOCALIZED"));
                }
                other => panic!("{table}: {other:?}"),
            }
        }
        assert_eq!(
            edit_of(&objects, "plain"),
            &Editable::Rowid { alias: "rowid" }
        );
        assert_eq!(kind_of(&objects, "l_name"), ObjectKind::Index);
        let index = objects.iter().find(|o| o.name == "l_name").unwrap();
        assert_eq!(index.table, "l");
    }

    #[test]
    fn a_trigger_calling_an_android_function_makes_its_table_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.create_scalar_function(
            "_TOKENIZE",
            4,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |_| Ok(0),
        )
        .unwrap();
        conn.execute_batch(
            "CREATE TABLE notes(body TEXT);
             CREATE TABLE other(a);
             CREATE TRIGGER notes_tok AFTER INSERT ON notes BEGIN
               SELECT _TOKENIZE('a', 1, 'b', ' ');
             END;",
        )
        .unwrap();
        drop(conn);
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let objects = db.schema(false).unwrap();
        assert_eq!(
            edit_of(&objects, "notes"),
            &Editable::ReadOnly(android_only("_TOKENIZE"))
        );
        assert_eq!(
            edit_of(&objects, "other"),
            &Editable::Rowid { alias: "rowid" }
        );
        assert_eq!(kind_of(&objects, "notes_tok"), ObjectKind::Trigger);
    }

    #[test]
    fn a_view_needing_an_android_collation_makes_its_tables_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE src(name TEXT);
             CREATE TABLE apart(a);
             CREATE VIEW sorted AS SELECT name FROM src ORDER BY name COLLATE NOCASE;
             PRAGMA writable_schema=ON;
             UPDATE sqlite_master SET sql = replace(sql, 'NOCASE', 'UNICODE')
               WHERE name = 'sorted';
             PRAGMA writable_schema=OFF;",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let objects = db.schema(false).unwrap();
        assert_eq!(
            edit_of(&objects, "src"),
            &Editable::ReadOnly(android_only("UNICODE"))
        );
        assert_eq!(
            edit_of(&objects, "apart"),
            &Editable::Rowid { alias: "rowid" }
        );
        assert_eq!(
            edit_of(&objects, "sorted"),
            &Editable::ReadOnly(READ_ONLY_VIEW.into())
        );
    }

    #[test]
    fn browsing_a_localized_table_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = localized(dir.path());
        for db in [
            Database::open(&path).unwrap(),
            Database::open_edit(&path, QUERY_TIMEOUT).unwrap(),
        ] {
            let page = crate::tests::page_of(&db, "l", None, 0, 10).unwrap();
            assert_eq!(page.rows.len(), 2);
            assert_eq!(db.count("idx_only").unwrap(), 1);
        }
    }

    #[test]
    fn sorting_by_a_localized_column_says_android_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&localized(dir.path())).unwrap();
        assert_eq!(
            crate::tests::page_of(&db, "l", Some(("name", false)), 0, 10),
            Err(SqlError::Other(android_only_query("LOCALIZED")))
        );
        // Sorting by another column still works.
        assert!(crate::tests::page_of(&db, "l", Some(("n", true)), 0, 10).is_ok());
    }

    #[test]
    fn keys_follow_the_rowid_aliases_and_primary_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE shadowed(ROWID TEXT, b);
             CREATE TABLE all_aliases(rowid, _rowid_, oid);
             CREATE TABLE aliases_and_pk(rowid, _rowid_, oid, k TEXT PRIMARY KEY);
             CREATE TABLE wr(a TEXT, b INTEGER, c, PRIMARY KEY (b, a)) WITHOUT ROWID;
             CREATE TABLE wr_order(x, y, PRIMARY KEY (y, x)) WITHOUT ROWID;
             CREATE VIEW v AS SELECT * FROM wr;
             CREATE VIRTUAL TABLE f USING fts5(x);",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let objects = db.schema(false).unwrap();
        assert_eq!(
            edit_of(&objects, "shadowed"),
            &Editable::Rowid { alias: "_rowid_" }
        );
        assert_eq!(
            edit_of(&objects, "all_aliases"),
            &Editable::ReadOnly(READ_ONLY_NO_KEY.into())
        );
        assert_eq!(
            edit_of(&objects, "aliases_and_pk"),
            &Editable::PrimaryKey {
                columns: vec!["k".into()]
            }
        );
        assert_eq!(
            edit_of(&objects, "wr"),
            &Editable::PrimaryKey {
                columns: vec!["b".into(), "a".into()]
            }
        );
        assert_eq!(kind_of(&objects, "wr"), ObjectKind::WithoutRowid);
        assert_eq!(
            edit_of(&objects, "wr_order"),
            &Editable::PrimaryKey {
                columns: vec!["y".into(), "x".into()]
            }
        );
        assert_eq!(
            edit_of(&objects, "v"),
            &Editable::ReadOnly(READ_ONLY_VIEW.into())
        );
        assert_eq!(kind_of(&objects, "v"), ObjectKind::View);
        assert_eq!(
            edit_of(&objects, "f"),
            &Editable::ReadOnly(READ_ONLY_VIRTUAL.into())
        );
        assert_eq!(kind_of(&objects, "f"), ObjectKind::Virtual);
        // FTS5's own tables are listed, and never editable.
        assert!(matches!(edit_of(&objects, "f_data"), Editable::ReadOnly(_)));
    }

    #[test]
    fn read_mode_tables_are_browse_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a); INSERT INTO t VALUES (1), (2);
             CREATE TABLE nokey(rowid, _rowid_, oid);
             CREATE VIEW v AS SELECT a FROM t;",
        );
        let db = Database::open(&path).unwrap();
        let objects = db.schema(true).unwrap();
        assert_eq!(
            edit_of(&objects, "t"),
            &Editable::ReadOnly(BROWSE_ONLY.into())
        );
        assert_eq!(
            edit_of(&objects, "nokey"),
            &Editable::ReadOnly(READ_ONLY_NO_KEY.into())
        );
        assert_eq!(
            edit_of(&objects, "v"),
            &Editable::ReadOnly(READ_ONLY_VIEW.into())
        );
        let t = objects.iter().find(|o| o.name == "t").unwrap();
        assert_eq!(t.count, Some(2));
        let v = objects.iter().find(|o| o.name == "v").unwrap();
        assert_eq!(v.count, None, "views aren't counted");
        assert!(db.schema(false).unwrap().iter().all(|o| o.count.is_none()));
    }

    #[test]
    fn structure_lists_columns_indexes_keys_and_triggers() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE p(id INTEGER PRIMARY KEY);
             CREATE TABLE c(id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT 'x',
               pid INTEGER REFERENCES p(id) ON DELETE CASCADE);
             CREATE UNIQUE INDEX c_name ON c(name);
             CREATE TRIGGER c_tr AFTER INSERT ON c BEGIN SELECT 1; END;",
        );
        let db = Database::open(&path).unwrap();
        let s = db.structure("c").unwrap();
        assert_eq!(
            s.columns,
            vec![
                ColumnDetail {
                    name: "id".into(),
                    decl_type: "INTEGER".into(),
                    not_null: false,
                    default: None,
                    pk: 1,
                },
                ColumnDetail {
                    name: "name".into(),
                    decl_type: "TEXT".into(),
                    not_null: true,
                    default: Some("'x'".into()),
                    pk: 0,
                },
                ColumnDetail {
                    name: "pid".into(),
                    decl_type: "INTEGER".into(),
                    not_null: false,
                    default: None,
                    pk: 0,
                },
            ]
        );
        assert_eq!(
            s.indexes,
            vec![IndexDetail {
                name: "c_name".into(),
                unique: true,
                columns: vec!["name".into()],
            }]
        );
        assert_eq!(
            s.foreign_keys,
            vec![ForeignKey {
                from: "pid".into(),
                table: "p".into(),
                to: "id".into(),
                on_update: "NO ACTION".into(),
                on_delete: "CASCADE".into(),
            }]
        );
        assert_eq!(s.triggers, vec!["c_tr".to_string()]);
        assert!(s.create_sql.starts_with("CREATE TABLE"), "{}", s.create_sql);
        assert!(db.structure("nope").is_err());
    }

    #[test]
    fn info_reads_the_header_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "PRAGMA journal_mode=WAL; PRAGMA user_version=3; PRAGMA application_id=42;
             CREATE TABLE t(a); INSERT INTO t VALUES (1);",
        );
        let size = std::fs::metadata(&path).unwrap().len();
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let info = db.info().unwrap();
        assert_eq!(info.page_size, 4096);
        assert!(info.page_count >= 2, "{info:?}");
        assert_eq!(info.file_size, size);
        assert_eq!(info.encoding, "UTF-8");
        assert_eq!(info.user_version, 3);
        assert_eq!(info.application_id, 42);
        assert_eq!(info.journal_mode, "wal");
    }

    #[test]
    fn hostile_names_and_sql_are_plain_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            &format!(
                "CREATE TABLE \"a\u{202e}b\n\"(x);
                 CREATE TABLE big(a DEFAULT '{}');",
                "x".repeat(100 << 10)
            ),
        );
        let db = Database::open(&path).unwrap();
        let objects = db.schema(false).unwrap();
        assert!(
            objects
                .iter()
                .all(|o| !o.name.contains('\n') && !o.name.contains('\u{202e}')),
            "{objects:?}"
        );
        assert!(
            objects.iter().any(|o| o.name == "ab\u{240a}"),
            "{objects:?}"
        );
        let s = db.structure("big").unwrap();
        assert!(s.create_sql.ends_with('…'));
        assert_eq!(s.create_sql.len(), MAX_CREATE_SQL + '…'.len_utf8());
        let default = s.columns[0].default.as_deref().unwrap();
        assert!(
            default.len() <= crate::MAX_TEXT + '…'.len_utf8(),
            "{}",
            default.len()
        );
        // Debug shows lengths, never the SQL.
        assert!(!format!("{s:?}").contains("xxxx"));
        // Read by its exact name, as the view sends it; never by the shown one.
        assert!(db.structure("a\u{202e}b\n").is_ok());
        assert!(db.structure("ab\u{240a}").is_err());
    }

    #[test]
    fn quick_check_reports_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a); INSERT INTO t VALUES (1);");
        let check = Database::open(&path).unwrap().quick_check().unwrap();
        assert_eq!(
            check,
            CheckResult {
                ok: true,
                problems: Vec::new(),
                unchecked: Vec::new()
            }
        );
    }

    #[test]
    fn quick_check_has_its_own_deadline() {
        assert_eq!(MAINT_TIMEOUT, Duration::from_secs(120));
        assert_eq!(
            DbRequest::QuickCheck { ticket: 1 }.answer_deadline(),
            Duration::from_secs(242)
        );
        assert_eq!(
            DbRequest::Schema {
                ticket: 1,
                count_rows: true
            }
            .answer_deadline(),
            ANSWER_DEADLINE
        );
    }

    #[test]
    fn messages_match_the_plan() {
        assert_eq!(
            android_only("LOCALIZED"),
            "Uses LOCALIZED, which only Android has, so editing it here could leave its index out of order on the device."
        );
        assert_eq!(
            android_only_query("LOCALIZED"),
            "This needs LOCALIZED, which only Android has. Browse without sorting or filtering by that column."
        );
        assert_eq!(crate::CELL_EDIT_CAP, 4 << 20);
        assert_eq!(crate::CELL_FILE_CAP, 64 << 20);
        assert_eq!(crate::EDIT_TRIGGER_DEPTH, 32);
        assert_eq!(MAX_CREATE_SQL, 64 << 10);
    }

    #[test]
    fn identifier_tokens_skip_strings_and_comments() {
        let words =
            identifiers("SELECT \"a b\", [c], `d` FROM e -- f\n/* g */ WHERE h = 'i' COLLATE j");
        assert_eq!(
            words,
            vec![
                "SELECT", "a b", "c", "d", "FROM", "e", "WHERE", "h", "COLLATE", "j"
            ]
        );
        assert_eq!(
            android_collation("CREATE INDEX i ON t(a COLLATE \"localized\")"),
            Some("LOCALIZED")
        );
        assert_eq!(
            android_collation("CREATE INDEX i ON t(a COLLATE NOCASE)"),
            None
        );
        assert_eq!(
            android_collation("CREATE INDEX i ON t('COLLATE' UNICODE)"),
            None
        );
    }
}
