//! Rows of a table with the key each was found by, filtered by parameters
//! only, and whole cells read by key.
//!
//! Tables and columns are named by their exact names
//! ([`SchemaObject::raw`](crate::SchemaObject), [`RowsPage::raw_columns`]),
//! never by the plain names shown, which can look the same for two of them;
//! an exact name must be one the database has, and goes into SQL only
//! through [`quote_ident`]. Every value the user typed is a `?n` parameter.
//! Keys and cells are read from untrusted data: a key over [`MAX_KEY_BYTES`]
//! leaves its row without one, and a cell larger than the cap is reported by
//! its length, never loaded or cut.

use std::fmt;
use std::io::Write as _;
use std::path::Path;

use rusqlite::types::{Assign, ValueRef};
use rusqlite::{Connection, Row, Statement, ToSql};

use crate::edit::RaisedLimits;
use crate::schema::{KeyCols, key_columns};
use crate::{
    CELL_EDIT_CAP, CELL_FILE_CAP, Database, Fail, MAX_PAGE_ROWS, MAX_RESULT_BYTES, QueryResult,
    SqlError, cell_cost, cell_of, find_table_exact, plain_name, quote_ident,
};
use rusqlite::limits::Limit;

/// Why an edit or a cell read found no row (or not the rows it expected).
pub const ROW_GONE: &str = "The row is gone or changed; reload the page.";
/// Bytes a row's whole key may have; a row whose key is longer has no key
/// (it can't be edited, decision 4).
const MAX_KEY_BYTES: usize = 4 << 10;
/// Bytes of a column name that can be named exactly; a longer one can't be
/// edited, filtered or sorted by.
pub(crate) const MAX_EXACT_NAME: usize = 64 << 10;
/// Columns a table lists at most (as `lib.rs`'s `MAX_COLUMNS`).
const MAX_LISTED_COLUMNS: i64 = 1_000;
/// Filters one page may have (each is at most one parameter).
const MAX_FILTERS: usize = 64;
/// Why a table or view's rows can't be read one by one.
const NO_KEY: &str = "Rows of this table or view can't be found one by one.";

/// A value as SQLite stores it. `Debug` shows its type and length only.
#[derive(Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl fmt::Debug for SqlValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SqlValue::Null => f.write_str("Null"),
            SqlValue::Int(_) => f.write_str("Int"),
            SqlValue::Real(_) => f.write_str("Real"),
            SqlValue::Text(t) => write!(f, "Text {{ len: {} }}", t.len()),
            SqlValue::Blob(b) => write!(f, "Blob {{ len: {} }}", b.len()),
        }
    }
}

impl ToSql for SqlValue {
    fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
        let value = match self {
            SqlValue::Null => ValueRef::Null,
            SqlValue::Int(i) => ValueRef::Integer(*i),
            SqlValue::Real(r) => ValueRef::Real(*r),
            SqlValue::Text(t) => ValueRef::Text(t.as_bytes()),
            SqlValue::Blob(b) => ValueRef::Blob(b),
        };
        value.to_sql(a)
    }
}

/// How one row is found again: by its rowid, or by its primary key values
/// in key order. `Debug` shows no value.
#[derive(Clone, PartialEq)]
pub enum RowKey {
    Rowid(i64),
    Pk(Vec<SqlValue>),
}

impl fmt::Debug for RowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowKey::Rowid(_) => f.write_str("Rowid"),
            RowKey::Pk(values) => f.debug_tuple("Pk").field(values).finish(),
        }
    }
}

/// A column filter's comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterOp {
    /// The value's text holds the typed text (`LIKE`, case-insensitive for
    /// ASCII, with `%`, `_` and `\` taken literally).
    Contains,
    Eq,
    Lt,
    Gt,
    IsNull,
    NotNull,
}

/// One column's filter; `value` is ignored by `IsNull` and `NotNull`.
#[derive(Clone, PartialEq, Eq)]
pub struct ColumnFilter {
    /// The column's exact name ([`RowsPage::raw_columns`]).
    pub column: String,
    pub op: FilterOp,
    pub value: String,
}

impl fmt::Debug for ColumnFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColumnFilter")
            .field("column_len", &self.column.len())
            .field("op", &self.op)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// A page of a table: sorted by a column (`true` = descending), filtered
/// (all filters hold), at most [`MAX_PAGE_ROWS`] rows. The table and the
/// columns are exact names ([`crate::SchemaObject::raw`],
/// [`RowsPage::raw_columns`]).
#[derive(Clone, PartialEq, Eq)]
pub struct RowsQuery {
    pub table: String,
    pub order: Option<(String, bool)>,
    pub filters: Vec<ColumnFilter>,
    pub offset: u64,
    pub limit: u32,
}

impl fmt::Debug for RowsQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RowsQuery")
            .field("table_len", &self.table.len())
            .field(
                "order",
                &self.order.as_ref().map(|(c, desc)| (c.len(), *desc)),
            )
            .field("filters", &self.filters)
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .finish()
    }
}

/// A page of rows, and each row's key (`None` for a view's rows, a table
/// without a key, or a row whose key can't be used).
#[derive(Clone, PartialEq)]
pub struct RowsPage {
    /// Column names here are plain, for showing only.
    pub result: QueryResult,
    /// The exact name of each column of `result`, untrusted and never
    /// shown: what filters, sorts, cells and edits name the column by.
    pub raw_columns: Vec<String>,
    pub keys: Vec<Option<RowKey>>,
}

impl fmt::Debug for RowsPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RowsPage")
            .field("columns", &self.result.columns.len())
            .field("rows", &self.result.rows.len())
            .field("truncated", &self.result.truncated)
            .field("keys", &self.keys.iter().filter(|k| k.is_some()).count())
            .finish()
    }
}

/// A whole cell. Text keeps its bytes (it may not be UTF-8); a text or
/// blob over [`CELL_EDIT_CAP`] is only its length. `Debug` shows lengths.
#[derive(Clone, PartialEq)]
pub enum FullValue {
    Null,
    Int(i64),
    Real(f64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
    TooLarge { len: u64, text: bool },
}

impl fmt::Debug for FullValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FullValue::Null => f.write_str("Null"),
            FullValue::Int(_) => f.write_str("Int"),
            FullValue::Real(_) => f.write_str("Real"),
            FullValue::Text(t) => write!(f, "Text {{ len: {} }}", t.len()),
            FullValue::Blob(b) => write!(f, "Blob {{ len: {} }}", b.len()),
            FullValue::TooLarge { len, text } => {
                write!(f, "TooLarge {{ len: {len}, text: {text} }}")
            }
        }
    }
}

/// A filter's typed text as a value: an integer, else a finite real, else
/// the text itself.
pub fn filter_value(text: &str) -> SqlValue {
    if let Ok(i) = text.parse::<i64>() {
        return SqlValue::Int(i);
    }
    if let Ok(r) = text.parse::<f64>()
        && r.is_finite()
    {
        return SqlValue::Real(r);
    }
    SqlValue::Text(text.to_string())
}

/// A `LIKE` pattern (used with `ESCAPE '\'`) matching any text that holds
/// `text`, its `\`, `%` and `_` taken literally.
pub fn like_pattern(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('%');
    for c in text.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

impl Database {
    /// A page of `q.table` with each row's key; the key is selected as
    /// extra columns after the table's own, which the result leaves out (its
    /// bytes still count toward [`MAX_RESULT_BYTES`]). Sorting adds the key
    /// as a tie-break, so pages don't overlap.
    pub fn rows(&self, q: &RowsQuery) -> Result<RowsPage, SqlError> {
        self.rows_within(q, MAX_RESULT_BYTES)
    }

    /// As [`Database::rows`] with another byte budget.
    pub(crate) fn rows_within(&self, q: &RowsQuery, budget: usize) -> Result<RowsPage, SqlError> {
        if q.filters.len() > MAX_FILTERS {
            return Err(SqlError::Other(format!(
                "At most {MAX_FILTERS} filters at once."
            )));
        }
        let (sql, params, key) = self.run(false, |conn| rows_sql(conn, q))?;
        let limit = q.limit.min(MAX_PAGE_ROWS) as usize;
        self.run(true, |conn| {
            let mut stmt = conn.prepare(&sql)?;
            collect_keyed(&mut stmt, &params, limit, key.as_ref(), budget)
        })
    }

    /// The whole value of `column` in the row of `table` found by `key`
    /// (exact names). Its type and byte length are read first, so a value
    /// over [`CELL_EDIT_CAP`] is never loaded: it reads as
    /// [`FullValue::TooLarge`]. The cap counts bytes as stored: text of a
    /// UTF-16 database is read as UTF-8, which can be up to 1.5 times that.
    pub fn cell(&self, table: &str, key: &RowKey, column: &str) -> Result<FullValue, SqlError> {
        let (sql, params) = self.run(false, |conn| {
            cell_sql(conn, table, key, column, CELL_EDIT_CAP)
        })?;
        self.run(true, |conn| {
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
            let row = rows
                .next()?
                .ok_or(Fail::Own(SqlError::Other(ROW_GONE.into())))?;
            Ok(match read_cell(row, CELL_EDIT_CAP)? {
                Loaded::Null => FullValue::Null,
                Loaded::Int(i) => FullValue::Int(i),
                Loaded::Real(r) => FullValue::Real(r),
                Loaded::Text(t) => FullValue::Text(t),
                Loaded::Blob(b) => FullValue::Blob(b),
                Loaded::TooLarge { len, text } => FullValue::TooLarge { len, text },
            })
        })
    }

    /// Writes the whole value of a cell (up to [`CELL_FILE_CAP`], in either
    /// mode) to `dest`,
    /// a new owner-only file (never over an existing one): text and blobs
    /// as their bytes, numbers as their text. A NULL has nothing to write.
    /// Returns the bytes written.
    pub fn cell_to_file(
        &self,
        table: &str,
        key: &RowKey,
        column: &str,
        dest: &Path,
    ) -> Result<u64, SqlError> {
        let (sql, params) = self.run(false, |conn| {
            cell_sql(conn, table, key, column, CELL_FILE_CAP)
        })?;
        let mut file = create_private(dest)?;
        let read = self.run(true, |conn| {
            // The read mode's value limit (16 MiB) is raised for this read
            // only; the statement loads nothing over the cap.
            let _limits =
                RaisedLimits::raise(conn, &[(Limit::SQLITE_LIMIT_LENGTH, CELL_FILE_CAP as i32)]);
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
            let row = rows
                .next()?
                .ok_or(Fail::Own(SqlError::Other(ROW_GONE.into())))?;
            Ok(match read_cell(row, CELL_FILE_CAP)? {
                Loaded::Null => {
                    return Err(Fail::Own(SqlError::Other(
                        "The cell is NULL; there is nothing to save.".into(),
                    )));
                }
                Loaded::TooLarge { .. } => {
                    return Err(Fail::Own(SqlError::Other(
                        "The value is larger than 64 MiB.".into(),
                    )));
                }
                Loaded::Int(i) => i.to_string().into_bytes(),
                Loaded::Real(r) => format!("{r:?}").into_bytes(),
                Loaded::Text(b) | Loaded::Blob(b) => b,
            })
        });
        let written = read.and_then(|bytes| {
            file.write_all(&bytes)
                .and_then(|()| file.flush())
                .map(|()| bytes.len() as u64)
                .map_err(|_| SqlError::Other("The file couldn't be written.".into()))
        });
        if written.is_err() {
            drop(file);
            let _ = std::fs::remove_file(dest);
        }
        written
    }
}

/// A new file only the owner can read and write (create-new: never an
/// existing file or a link).
pub(crate) fn create_private(path: &Path) -> Result<std::fs::File, SqlError> {
    open_private(path).map_err(|e| {
        SqlError::Other(if e.kind() == std::io::ErrorKind::AlreadyExists {
            "A file with that name already exists.".into()
        } else {
            "The file couldn't be created.".into()
        })
    })
}

/// As [`create_private`], with the I/O error as it came.
pub(crate) fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// The column of `raw_table` named exactly `raw` (never a look-alike).
pub(crate) fn find_column(conn: &Connection, raw_table: &str, raw: &str) -> Result<String, Fail> {
    let found = || -> rusqlite::Result<bool> {
        let mut stmt = conn.prepare(
            "SELECT name FROM pragma_table_xinfo(?1, 'main') WHERE hidden <> 1 LIMIT ?2",
        )?;
        let mut rows = stmt.query((raw_table, MAX_LISTED_COLUMNS))?;
        while let Some(row) = rows.next()? {
            if let ValueRef::Text(name) = row.get_ref(0)?
                && name.len() <= MAX_EXACT_NAME
                && name == raw.as_bytes()
            {
                return Ok(true);
            }
        }
        Ok(false)
    };
    if found()? {
        Ok(raw.to_string())
    } else {
        Err(Fail::Own(SqlError::Other(
            "No such column in this table.".into(),
        )))
    }
}

/// The table named exactly `raw` and its key columns, refusing a view or a
/// table without a key.
pub(crate) fn keyed_table(conn: &Connection, raw: &str) -> Result<(String, KeyCols), Fail> {
    let raw = find_table_exact(conn, raw)?;
    let key = key_columns(conn, &raw)?.ok_or(Fail::Own(SqlError::Other(NO_KEY.into())))?;
    Ok((raw, key))
}

/// `key` as a `WHERE` condition on `cols`, numbering its parameters from
/// `?first`; a key of another shape is a row that is gone.
pub(crate) fn key_where(
    cols: &KeyCols,
    key: &RowKey,
    first: usize,
) -> Result<(String, Vec<SqlValue>), Fail> {
    match (cols, key) {
        (KeyCols::Rowid(alias), RowKey::Rowid(id)) => {
            Ok((format!("{alias} = ?{first}"), vec![SqlValue::Int(*id)]))
        }
        (KeyCols::Pk(columns), RowKey::Pk(values)) if columns.len() == values.len() => {
            let parts: Vec<String> = columns
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{} = ?{}", quote_ident(c), first + i))
                .collect();
            Ok((parts.join(" AND "), values.clone()))
        }
        _ => Err(Fail::Own(SqlError::Other(ROW_GONE.into()))),
    }
}

/// A table's key order: the `ORDER BY` terms an unsorted page lists rows
/// in (and a sorted one breaks ties by), and the condition, on parameters
/// `?1..`, that holds for exactly the rows before a key in that order. Both
/// compare by the key columns' own collations, so [`Database::locate`]'s
/// count and the page agree whatever the planner picks (a DESC key, a
/// covering index steered by planted statistics).
pub(crate) struct KeyOrder {
    pub(crate) order_by: String,
    pub(crate) before: String,
}

pub(crate) fn key_order(cols: &KeyCols) -> KeyOrder {
    let names = cols.sql_names();
    let before = match names.as_slice() {
        [one] => format!("{one} < ?1"),
        _ => {
            let marks: Vec<String> = (1..=names.len()).map(|i| format!("?{i}")).collect();
            format!("({}) < ({})", names.join(", "), marks.join(", "))
        }
    };
    KeyOrder {
        order_by: names.join(", "),
        before,
    }
}

/// The page's SQL, its parameters and the key columns it selects.
fn rows_sql(
    conn: &Connection,
    q: &RowsQuery,
) -> Result<(String, Vec<SqlValue>, Option<KeyCols>), Fail> {
    let raw = find_table_exact(conn, &q.table)?;
    let key = key_columns(conn, &raw)?;
    let key_names = key.as_ref().map(KeyCols::sql_names).unwrap_or_default();
    let mut sql = String::from("SELECT *");
    for name in &key_names {
        sql.push_str(", ");
        sql.push_str(name);
    }
    sql.push_str(" FROM main.");
    sql.push_str(&quote_ident(&raw));
    let mut params: Vec<SqlValue> = Vec::new();
    let mut conditions: Vec<String> = Vec::new();
    for filter in &q.filters {
        let column = quote_ident(&find_column(conn, &raw, &filter.column)?);
        let n = params.len() + 1;
        let (condition, value) = match filter.op {
            FilterOp::Contains => (
                format!("{column} LIKE ?{n} ESCAPE '\\'"),
                Some(SqlValue::Text(like_pattern(&filter.value))),
            ),
            FilterOp::Eq => (
                format!("{column} = ?{n}"),
                Some(filter_value(&filter.value)),
            ),
            FilterOp::Lt => (
                format!("{column} < ?{n}"),
                Some(filter_value(&filter.value)),
            ),
            FilterOp::Gt => (
                format!("{column} > ?{n}"),
                Some(filter_value(&filter.value)),
            ),
            FilterOp::IsNull => (format!("{column} IS NULL"), None),
            FilterOp::NotNull => (format!("{column} IS NOT NULL"), None),
        };
        conditions.push(condition);
        params.extend(value);
    }
    if !conditions.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&conditions.join(" AND "));
    }
    let order_by = key.as_ref().map(|k| key_order(k).order_by);
    if let Some((column, desc)) = &q.order {
        let column = quote_ident(&find_column(conn, &raw, column)?);
        let dir = if *desc { "DESC" } else { "ASC" };
        sql.push_str(&format!(" ORDER BY {column} {dir}"));
        if let Some(order_by) = &order_by {
            sql.push_str(", ");
            sql.push_str(order_by);
        }
    } else if let Some(order_by) = &order_by {
        // Unsorted pages follow the key, never the planner's scan order.
        sql.push_str(" ORDER BY ");
        sql.push_str(order_by);
    }
    let limit = i64::from(q.limit.min(MAX_PAGE_ROWS));
    let offset = i64::try_from(q.offset).unwrap_or(i64::MAX);
    let n = params.len();
    sql.push_str(&format!(" LIMIT ?{} OFFSET ?{}", n + 1, n + 2));
    // One row more than asked tells whether more follow.
    params.push(SqlValue::Int(limit + 1));
    params.push(SqlValue::Int(offset));
    Ok((sql, params, key))
}

/// As `collect`, with the last `key.width()` columns read as each row's key
/// and left out of the result. Keys and the exact column names count
/// toward `budget` as the cells do.
fn collect_keyed(
    stmt: &mut Statement<'_>,
    params: &[SqlValue],
    max_rows: usize,
    key: Option<&KeyCols>,
    budget: usize,
) -> Result<RowsPage, Fail> {
    let key_width = key.map_or(0, KeyCols::width);
    let width = stmt.column_count().saturating_sub(key_width);
    let columns: Vec<String> = stmt.column_names().take(width).map(plain_name).collect();
    let raw_columns: Vec<String> = stmt
        .column_names()
        .take(width)
        .map(str::to_string)
        .collect();
    let mut bytes: usize = raw_columns.iter().map(String::len).sum();
    let mut result = QueryResult {
        columns,
        ..QueryResult::default()
    };
    let mut keys = Vec::new();
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
    while let Some(row) = rows.next()? {
        if result.rows.len() >= max_rows || bytes > budget {
            result.truncated = true;
            break;
        }
        let mut cells = Vec::with_capacity(width);
        for i in 0..width {
            let cell = cell_of(row.get_ref(i)?);
            bytes += cell_cost(&cell);
            cells.push(cell);
        }
        result.rows.push(cells);
        let row_key = match key {
            Some(key) => read_key(row, width, key)?,
            None => None,
        };
        bytes += key_cost(row_key.as_ref());
        keys.push(row_key);
    }
    Ok(RowsPage {
        result,
        raw_columns,
        keys,
    })
}

/// What a kept key counts toward a page's byte budget.
pub(crate) fn key_cost(key: Option<&RowKey>) -> usize {
    let parts = match key {
        Some(RowKey::Pk(parts)) => parts.as_slice(),
        _ => &[],
    };
    std::mem::size_of::<Option<RowKey>>()
        + parts
            .iter()
            .map(|p| {
                std::mem::size_of::<SqlValue>()
                    + match p {
                        SqlValue::Text(t) => t.len(),
                        SqlValue::Blob(b) => b.len(),
                        _ => 0,
                    }
            })
            .sum::<usize>()
}

/// The key in columns `from..` of `row`, or `None` when it can't find the
/// row again (a NULL part, text that isn't UTF-8, or text and blobs over
/// [`MAX_KEY_BYTES`] in all).
pub(crate) fn read_key(
    row: &Row<'_>,
    from: usize,
    key: &KeyCols,
) -> rusqlite::Result<Option<RowKey>> {
    if let KeyCols::Rowid(_) = key {
        return Ok(match row.get_ref(from)? {
            ValueRef::Integer(id) => Some(RowKey::Rowid(id)),
            _ => None,
        });
    }
    let mut parts = Vec::with_capacity(key.width());
    let mut total = 0usize;
    for i in 0..key.width() {
        let value = row.get_ref(from + i)?;
        if let ValueRef::Text(b) | ValueRef::Blob(b) = value {
            total = total.saturating_add(b.len());
            if total > MAX_KEY_BYTES {
                return Ok(None);
            }
        }
        let part = match value {
            ValueRef::Integer(v) => SqlValue::Int(v),
            ValueRef::Real(v) => SqlValue::Real(v),
            ValueRef::Text(b) => match std::str::from_utf8(b) {
                Ok(t) => SqlValue::Text(t.to_string()),
                Err(_) => return Ok(None),
            },
            ValueRef::Blob(b) => SqlValue::Blob(b.to_vec()),
            ValueRef::Null => return Ok(None),
        };
        parts.push(part);
    }
    Ok(Some(RowKey::Pk(parts)))
}

/// A cell's value as read, or its length when over the cap.
enum Loaded {
    Null,
    Int(i64),
    Real(f64),
    Text(Vec<u8>),
    Blob(Vec<u8>),
    TooLarge { len: u64, text: bool },
}

/// SQL that reads a cell's type, its byte length, and the value itself
/// only when it is at most `cap` bytes, with its parameters.
fn cell_sql(
    conn: &Connection,
    table: &str,
    key: &RowKey,
    column: &str,
    cap: usize,
) -> Result<(String, Vec<SqlValue>), Fail> {
    let (raw, cols) = keyed_table(conn, table)?;
    let c = quote_ident(&find_column(conn, &raw, column)?);
    let (condition, params) = key_where(&cols, key, 1)?;
    let sql = format!(
        "SELECT typeof({c}), octet_length({c}), CASE WHEN octet_length({c}) <= {cap} THEN {c} END \
         FROM main.{} WHERE {condition}",
        quote_ident(&raw)
    );
    Ok((sql, params))
}

/// A row of [`cell_sql`] as a value; text or a blob over `cap` (its value
/// then never read) is only its length.
fn read_cell(row: &Row<'_>, cap: usize) -> Result<Loaded, Fail> {
    let kind = match row.get_ref(0)? {
        ValueRef::Text(b) => b.to_vec(),
        _ => Vec::new(),
    };
    let len = u64::try_from(row.get::<_, Option<i64>>(1)?.unwrap_or(0)).unwrap_or(0);
    let text = kind == b"text";
    if (text || kind == b"blob") && len > cap as u64 {
        return Ok(Loaded::TooLarge { len, text });
    }
    Ok(match row.get_ref(2)? {
        ValueRef::Null => Loaded::Null,
        ValueRef::Integer(i) => Loaded::Int(i),
        ValueRef::Real(r) => Loaded::Real(r),
        ValueRef::Text(b) => Loaded::Text(b.to_vec()),
        ValueRef::Blob(b) => Loaded::Blob(b.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cell, Database, QUERY_TIMEOUT};
    use std::path::{Path, PathBuf};

    fn fixture(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        path
    }

    fn query(table: &str) -> RowsQuery {
        RowsQuery {
            table: table.into(),
            order: None,
            filters: Vec::new(),
            offset: 0,
            limit: 100,
        }
    }

    fn filter(column: &str, op: FilterOp, value: &str) -> ColumnFilter {
        ColumnFilter {
            column: column.into(),
            op,
            value: value.into(),
        }
    }

    #[test]
    fn rows_carry_their_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a);
             INSERT INTO t(rowid, a) VALUES (5, 'x'), (9, 'y');
             CREATE TABLE w(k TEXT, n INTEGER, v, PRIMARY KEY (k, n)) WITHOUT ROWID;
             INSERT INTO w VALUES ('a', 1, 'p');
             CREATE TABLE r(rowid TEXT, b);
             INSERT INTO r(_rowid_, rowid, b) VALUES (3, 'shadow', 'q');
             CREATE VIEW v AS SELECT a FROM t;",
        );
        for db in [
            Database::open(&path).unwrap(),
            Database::open_edit(&path, QUERY_TIMEOUT).unwrap(),
        ] {
            let page = db.rows(&query("t")).unwrap();
            assert_eq!(page.result.columns, vec!["a"]);
            assert_eq!(
                page.result.rows,
                vec![vec![Cell::Text("x".into())], vec![Cell::Text("y".into())]]
            );
            assert_eq!(
                page.keys,
                vec![Some(RowKey::Rowid(5)), Some(RowKey::Rowid(9))]
            );

            let page = db.rows(&query("w")).unwrap();
            assert_eq!(page.result.columns, vec!["k", "n", "v"]);
            assert_eq!(
                page.keys,
                vec![Some(RowKey::Pk(vec![
                    SqlValue::Text("a".into()),
                    SqlValue::Int(1)
                ]))]
            );

            // A column named rowid: the key is the real rowid, not it.
            let page = db.rows(&query("r")).unwrap();
            assert_eq!(page.result.columns, vec!["rowid", "b"]);
            assert_eq!(page.keys, vec![Some(RowKey::Rowid(3))]);

            let page = db.rows(&query("v")).unwrap();
            assert_eq!(page.result.rows.len(), 2);
            assert_eq!(page.keys, vec![None, None]);
        }
    }

    #[test]
    fn long_or_null_key_values_leave_the_row_without_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE p(k TEXT PRIMARY KEY, rowid, _rowid_, oid);
             INSERT INTO p(k) VALUES (NULL), ('short'), (printf('%.5000c', 'x'));",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let mut q = query("p");
        q.order = Some(("k".into(), false));
        let page = db.rows(&q).unwrap();
        assert_eq!(
            page.keys,
            vec![
                None,
                Some(RowKey::Pk(vec![SqlValue::Text("short".into())])),
                None
            ]
        );
    }

    #[test]
    fn filters_are_parameters() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            r"CREATE TABLE t(a, b TEXT);
              INSERT INTO t VALUES (7, '50%_\ here'), (1, '50ab\'), (2, '5%_'),
                                   (3, NULL), (2.4, 'abc');",
        );
        let db = Database::open(&path).unwrap();
        let run = |filters: Vec<ColumnFilter>| {
            let mut q = query("t");
            q.filters = filters;
            q.order = Some(("a".into(), false));
            db.rows(&q).unwrap().result.rows
        };
        let a = |rows: Vec<Vec<Cell>>| -> Vec<Cell> {
            rows.into_iter().map(|r| r[0].clone()).collect()
        };

        assert_eq!(
            a(run(vec![filter("b", FilterOp::Contains, r"50%_\")])),
            vec![Cell::Int(7)]
        );
        assert_eq!(
            a(run(vec![filter("a", FilterOp::Eq, "7")])),
            vec![Cell::Int(7)]
        );
        assert_eq!(
            a(run(vec![filter("a", FilterOp::Lt, "2.5")])),
            vec![Cell::Int(1), Cell::Int(2), Cell::Real(2.4)]
        );
        assert_eq!(
            a(run(vec![filter("a", FilterOp::Gt, "3")])),
            vec![Cell::Int(7)]
        );
        assert_eq!(
            a(run(vec![filter("b", FilterOp::IsNull, "")])),
            vec![Cell::Int(3)]
        );
        assert_eq!(run(vec![filter("b", FilterOp::NotNull, "")]).len(), 4);
        // Two filters combine with AND.
        assert_eq!(
            a(run(vec![
                filter("a", FilterOp::Lt, "2.5"),
                filter("b", FilterOp::Contains, "5"),
            ])),
            vec![Cell::Int(1), Cell::Int(2)]
        );
        let hostile = "'); DROP TABLE t; --";
        for op in [FilterOp::Contains, FilterOp::Eq, FilterOp::Lt] {
            assert!(run(vec![filter("b", op, hostile)]).is_empty());
        }
        assert_eq!(db.count("t").unwrap(), 5);

        // Names must be listed ones; anything else is refused.
        let mut q = query("t");
        q.filters = vec![filter("a) OR (1", FilterOp::Eq, "1")];
        assert!(db.rows(&q).is_err());
    }

    #[test]
    fn filter_values_and_like_patterns() {
        assert_eq!(filter_value("7"), SqlValue::Int(7));
        assert_eq!(filter_value("-3"), SqlValue::Int(-3));
        assert_eq!(filter_value("2.5"), SqlValue::Real(2.5));
        assert_eq!(filter_value("inf"), SqlValue::Text("inf".into()));
        assert_eq!(filter_value("NaN"), SqlValue::Text("NaN".into()));
        assert_eq!(filter_value(" 7"), SqlValue::Text(" 7".into()));
        assert_eq!(filter_value("abc"), SqlValue::Text("abc".into()));
        assert_eq!(like_pattern(r"50%_\"), r"%50\%\_\\%");
        assert_eq!(like_pattern(""), "%%");
    }

    #[test]
    fn filters_and_sort_combine_with_paging() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(n INTEGER, tag TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 500)
             INSERT INTO t SELECT x, CASE x % 2 WHEN 0 THEN 'even' ELSE 'odd' END FROM c;",
        );
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        let q = RowsQuery {
            table: "t".into(),
            order: Some(("n".into(), true)),
            filters: vec![filter("tag", FilterOp::Eq, "even")],
            offset: 100,
            limit: 100,
        };
        let page = db.rows(&q).unwrap();
        let ns: Vec<Cell> = page.result.rows.iter().map(|r| r[0].clone()).collect();
        let want: Vec<Cell> = (0..100).map(|i| Cell::Int(300 - 2 * i)).collect();
        assert_eq!(ns, want);
        assert!(page.result.truncated);
        assert_eq!(page.keys.len(), 100);
        assert_eq!(page.keys[0], Some(RowKey::Rowid(300)));

        let last = RowsQuery {
            offset: 200,
            ..q.clone()
        };
        let page = db.rows(&last).unwrap();
        assert_eq!(page.result.rows.len(), 50);
        assert!(!page.result.truncated);
    }

    #[test]
    fn cell_reads_full_text_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a, b);
             INSERT INTO t VALUES (printf('%.307200c', 'é'), 1);
             INSERT INTO t VALUES (CAST(x'fffe41' AS TEXT), 2.5);
             INSERT INTO t VALUES (x'0102', NULL);",
        );
        let want: Vec<u8> = {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.query_row("SELECT CAST(a AS BLOB) FROM t WHERE rowid = 1", [], |r| {
                r.get(0)
            })
            .unwrap()
        };
        assert!(want.len() >= 300 << 10);
        for db in [
            Database::open(&path).unwrap(),
            Database::open_edit(&path, QUERY_TIMEOUT).unwrap(),
        ] {
            assert_eq!(
                db.cell("t", &RowKey::Rowid(1), "a").unwrap(),
                FullValue::Text(want.clone())
            );
            assert_eq!(
                db.cell("t", &RowKey::Rowid(2), "a").unwrap(),
                FullValue::Text(vec![0xff, 0xfe, 0x41])
            );
            assert_eq!(
                db.cell("t", &RowKey::Rowid(3), "a").unwrap(),
                FullValue::Blob(vec![1, 2])
            );
            assert_eq!(
                db.cell("t", &RowKey::Rowid(1), "b").unwrap(),
                FullValue::Int(1)
            );
            assert_eq!(
                db.cell("t", &RowKey::Rowid(2), "b").unwrap(),
                FullValue::Real(2.5)
            );
            assert_eq!(
                db.cell("t", &RowKey::Rowid(3), "b").unwrap(),
                FullValue::Null
            );
            assert_eq!(
                db.cell("t", &RowKey::Rowid(4), "a"),
                Err(SqlError::Other(ROW_GONE.into()))
            );
            assert!(db.cell("t", &RowKey::Rowid(1), "nope").is_err());
            assert!(
                db.cell("t", &RowKey::Pk(vec![SqlValue::Int(1)]), "a")
                    .is_err()
            );
        }
    }

    #[test]
    fn cell_over_4_mib_reads_as_too_large() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a);
             INSERT INTO t VALUES (zeroblob(4194305)), (zeroblob(4194304)),
                                  (printf('%.4194305c', 'x')), (zeroblob(20 << 20));",
        );
        // Over the read mode's 16 MiB value limit: it would fail if loaded.
        let read = Database::open(&path).unwrap();
        assert_eq!(
            read.cell("t", &RowKey::Rowid(4), "a").unwrap(),
            FullValue::TooLarge {
                len: 20 << 20,
                text: false
            }
        );
        drop(read);
        let db = Database::open_edit(&path, QUERY_TIMEOUT).unwrap();
        assert_eq!(
            db.cell("t", &RowKey::Rowid(1), "a").unwrap(),
            FullValue::TooLarge {
                len: 4194305,
                text: false
            }
        );
        assert!(matches!(
            db.cell("t", &RowKey::Rowid(2), "a").unwrap(),
            FullValue::Blob(b) if b.len() == 4194304
        ));
        assert_eq!(
            db.cell("t", &RowKey::Rowid(3), "a").unwrap(),
            FullValue::TooLarge {
                len: 4194305,
                text: true
            }
        );
    }

    #[test]
    fn cell_to_file_writes_create_new() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a); INSERT INTO t VALUES (x'00ff10'), ('héj'), (NULL), (42);",
        );
        let db = Database::open(&path).unwrap();
        let out = dir.path().join("cell.bin");
        assert_eq!(db.cell_to_file("t", &RowKey::Rowid(1), "a", &out), Ok(3));
        assert_eq!(std::fs::read(&out).unwrap(), vec![0, 0xff, 0x10]);
        // Never over an existing file.
        assert!(db.cell_to_file("t", &RowKey::Rowid(2), "a", &out).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), vec![0, 0xff, 0x10]);
        let text = dir.path().join("cell.txt");
        assert_eq!(db.cell_to_file("t", &RowKey::Rowid(2), "a", &text), Ok(4));
        assert_eq!(std::fs::read(&text).unwrap(), "héj".as_bytes());
        let none = dir.path().join("null.bin");
        assert!(db.cell_to_file("t", &RowKey::Rowid(3), "a", &none).is_err());
        assert!(!none.exists());
        let num = dir.path().join("num.txt");
        assert_eq!(db.cell_to_file("t", &RowKey::Rowid(4), "a", &num), Ok(2));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// Browsing, a cell between the read mode's 16 MiB value limit and
    /// 64 MiB is still saved whole.
    #[test]
    fn cell_to_file_saves_a_20_mib_cell_while_browsing() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a); INSERT INTO t VALUES (zeroblob(20 << 20));",
        );
        let db = Database::open(&path).unwrap();
        let out = dir.path().join("big.bin");
        assert_eq!(
            db.cell_to_file("t", &RowKey::Rowid(1), "a", &out),
            Ok(20 << 20)
        );
        assert_eq!(std::fs::metadata(&out).unwrap().len(), 20 << 20);
        // The read mode's limit is back afterwards.
        assert!(db.query("SELECT zeroblob(20000000)").is_err());
    }

    #[test]
    fn wide_blob_keys_count_toward_page_budget() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE w(k BLOB PRIMARY KEY, v) WITHOUT ROWID;
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 100)
             INSERT INTO w SELECT randomblob(4000), x FROM c;",
        );
        let db = Database::open(&path).unwrap();
        // Visible cells alone cost about 100 * 300 bytes: well under 100 KiB.
        let page = db.rows_within(&query("w"), 100 << 10).unwrap();
        assert!(page.result.truncated);
        assert!(page.result.rows.len() < 30, "{}", page.result.rows.len());
        assert!(page.keys.iter().all(Option::is_some));
    }

    #[test]
    fn a_key_over_4_kib_in_total_leaves_the_row_without_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE w(a BLOB, b BLOB, PRIMARY KEY (a, b)) WITHOUT ROWID;
             INSERT INTO w VALUES (zeroblob(3000), zeroblob(3000)), (zeroblob(10), zeroblob(10));",
        );
        let db = Database::open(&path).unwrap();
        let mut q = query("w");
        q.order = Some(("a".into(), true));
        let page = db.rows(&q).unwrap();
        assert_eq!(page.keys[0], None);
        assert!(page.keys[1].is_some());
    }

    #[test]
    fn pages_carry_the_exact_column_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(\"a\u{200b}\", a); INSERT INTO t VALUES ('hidden', 'shown');",
        );
        let db = Database::open(&path).unwrap();
        let page = db.rows(&query("t")).unwrap();
        assert_eq!(page.result.columns, vec!["a", "a"]);
        assert_eq!(page.raw_columns, vec!["a\u{200b}", "a"]);
        // Filters and cells name the column exactly.
        let mut q = query("t");
        q.filters = vec![filter("a", FilterOp::Eq, "shown")];
        assert_eq!(db.rows(&q).unwrap().result.rows.len(), 1);
        q.filters = vec![filter("a\u{200b}", FilterOp::Eq, "shown")];
        assert_eq!(db.rows(&q).unwrap().result.rows.len(), 0);
        assert_eq!(
            db.cell("t", &RowKey::Rowid(1), "a\u{200b}").unwrap(),
            FullValue::Text(b"hidden".to_vec())
        );
        assert_eq!(
            db.cell("t", &RowKey::Rowid(1), "a").unwrap(),
            FullValue::Text(b"shown".to_vec())
        );
    }

    #[test]
    fn debug_of_rows_and_values_shows_lengths() {
        let secret = "hunter2-secret";
        let shown = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            SqlValue::Text(secret.into()),
            RowKey::Pk(vec![SqlValue::Text(secret.into()), SqlValue::Int(424242)]),
            FullValue::Text(secret.as_bytes().to_vec()),
            filter(secret, FilterOp::Eq, secret),
            RowsQuery {
                table: secret.into(),
                order: Some((secret.into(), true)),
                filters: vec![filter(secret, FilterOp::Contains, secret)],
                offset: 0,
                limit: 1,
            },
        );
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains("424242"), "{shown}");
    }
}
