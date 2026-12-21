//! Search all tables: text across every text column of every table, as
//! `LIKE` with escapes (case-insensitive for ASCII, as SQLite's `LIKE` is),
//! `instr` (case-sensitive) or the `regexp` function this crate registers on
//! every connection (the `regex` crate, linear time, size-limited).
//!
//! Values are untrusted: a hit carries the exact table and column names and
//! the row's key (so a jump opens that row), and a plain excerpt of at most
//! [`EXCERPT_CHARS`] characters around the match, never the value. Secret
//! marking is the caller's (aemu-core's secret rules); this crate doesn't
//! depend on them. Each table runs under the query time limit, the whole
//! search under [`SEARCH_TOTAL_LIMIT`]; a stop, the total limit or the hit
//! cap ends it with what it found.

use std::fmt;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use regex::bytes::{Regex, RegexBuilder};
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;

use crate::edit::RaisedLimits;
use crate::rows::{MAX_EXACT_NAME, key_cost, key_order, key_where, keyed_table, read_key};
use crate::schema::{KeyCols, is_virtual_sql, key_columns};
use crate::{
    Database, Fail, MAX_RESULT_BYTES, MAX_TABLES, ROW_GONE, RowKey, SqlError, like_pattern, lock,
    plain_char, plain_message, plain_name, quote_ident,
};

/// Hits one search keeps.
pub const MAX_DB_HITS: usize = 2_000;
/// Time a whole search may take.
pub const SEARCH_TOTAL_LIMIT: Duration = Duration::from_secs(60);
/// Characters of a hit's excerpt.
pub const EXCERPT_CHARS: usize = 120;
/// Characters of the search text.
pub const MAX_SEARCH_TEXT: usize = 1_000;
/// Bytes of each cell a search reads (its start); a longer cell is searched
/// in its first part only, so one match call stays short. Measured
/// (release): `LIKE` with a 1 000-character needle that almost matches takes
/// about 63 ms on 64 KiB (180 ms on 256 KiB, 9.7 s on 16 MB).
pub const SEARCH_CELL_SCAN: usize = 64 << 10;
/// Bytes on each side of the excerpt the secret check also sees (within
/// the scanned part), so a secret cut by the excerpt's edge is still found.
/// The checker's whole input is the excerpt's bytes (at most 480) plus this
/// on each side: under 2 KiB, inside aemu-core's 4 KiB scan window.
pub const SECRET_MARGIN: usize = 512;

/// The caller's secret rule (aemu-core's `has_secret`): whether text holds
/// something that looks like a secret. It must examine the whole of its
/// input (at most 2 KiB, see [`SECRET_MARGIN`]); a check that reads only a
/// prefix fails open.
pub type SecretCheck = fn(&str) -> bool;

/// Columns one statement searches: each adds a term to the `OR` chain,
/// which the read mode's expression depth limit (100) bounds.
const COLUMN_CHUNK: usize = 32;
/// `size_limit` and `dfa_size_limit` of every compiled regex. Measured
/// (release, random `x`/`y` text of [`SEARCH_CELL_SCAN`] bytes): the slowest
/// `is_match` this allows, `[xy]{450}[^xy]` (bytes, Unicode off), takes
/// about 95 ms per cell,
/// and the slowest `find` (`(x|y){239}z`, whose lazy DFA gives up) about
/// 177 ms; `x[xy]{1000}z` is refused. At 1 MiB those shapes took 0.7 s per
/// 256 KiB, and 44 s per 16 MiB cell. Patterns compile as bytes with
/// Unicode off, so `\d`, `\w` and `\s` are ASCII and small, and non-ASCII
/// literal text still matches as its UTF-8 bytes (a class with non-ASCII
/// characters, such as `[éè]`, turns Unicode on for that pattern), and `.`
/// is one byte; `(?u)` turns Unicode classes and a character-wide `.` on,
/// and its classes are large.
const REGEX_SIZE_LIMIT: usize = 32 << 10;
/// Bytes of a `regexp` pattern: the longest search text in UTF-8 and the
/// `(?i)` in front of it.
const MAX_PATTERN_BYTES: usize = 4 * MAX_SEARCH_TEXT + 4;
/// Bytes of the `LIKE` pattern of the longest search text, every byte
/// escaped, with its two `%`.
const LIKE_PATTERN_BYTES: i32 = (2 * 4 * MAX_SEARCH_TEXT + 2) as i32;
/// Columns of one table read from its listing.
const MAX_LISTED_COLUMNS: i64 = 1_000;

const TOOK_TOO_LONG: &str = "took too long";
const VIRTUAL_TABLE: &str = "virtual table";
const NO_KEY: &str = "no rowid or primary key to open a row by";
const SOME_KEYLESS: &str = "some matching rows have no key to open them by";
const NO_TEXT: &str = "Type something to search for.";
const TEXT_TOO_LONG: &str = "The search text is longer than 1 000 characters.";

/// What to search for. `Debug` shows the text's length only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SearchSpec {
    pub text: String,
    pub case: bool,
    pub regex: bool,
}

impl fmt::Debug for SearchSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchSpec")
            .field("text_len", &self.text.len())
            .field("case", &self.case)
            .field("regex", &self.regex)
            .finish()
    }
}

/// One match. `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub struct DbHit {
    /// The table's exact name (untrusted): name the table by it, never show
    /// it; [`DbHit::table_shown`] is the form to show.
    pub table: String,
    /// The row's key: select the row by it after a jump.
    pub key: RowKey,
    /// The column's exact name (untrusted): name the column by it, never
    /// show it; [`DbHit::column_shown`] is the form to show.
    pub column: String,
    pub excerpt: String,
    pub at: Range<usize>,
    /// The secret check found a secret around the match.
    pub secret: bool,
}

impl DbHit {
    pub fn table_shown(&self) -> String {
        plain_name(&self.table)
    }

    pub fn column_shown(&self) -> String {
        plain_name(&self.column)
    }
}

impl fmt::Debug for DbHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbHit")
            .field("table_len", &self.table.len())
            .field("key", &self.key)
            .field("column_len", &self.column.len())
            .field("excerpt_len", &self.excerpt.len())
            .field("at", &self.at)
            .finish()
    }
}

/// What a search found.
#[derive(Clone, PartialEq, Default)]
pub struct SearchOutcome {
    pub hits: Vec<DbHit>,
    pub tables_searched: u32,
    pub skipped: Vec<(String, String)>,
    pub capped: bool,
    pub stopped: bool,
    pub timed_out: bool,
}

impl fmt::Debug for SearchOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchOutcome")
            .field("hits", &self.hits.len())
            .field("tables_searched", &self.tables_searched)
            .field("skipped", &self.skipped.len())
            .field("capped", &self.capped)
            .field("stopped", &self.stopped)
            .field("timed_out", &self.timed_out)
            .finish()
    }
}

/// How a search compares.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Like,
    Exact,
    Regex,
}

impl Mode {
    /// The condition that the scanned part of `col` (a quoted name) holds a
    /// match for `?1`.
    fn condition(self, col: &str) -> String {
        let part = scanned(col);
        let matches = match self {
            Mode::Like => format!("{part} LIKE ?1 ESCAPE '\\'"),
            Mode::Exact => format!("instr({part}, ?1) > 0"),
            Mode::Regex => format!("{part} REGEXP ?1"),
        };
        format!("(typeof({col}) = 'text' AND {matches})")
    }
}

/// The part of `col` (a quoted name) a search reads: its first
/// [`SEARCH_CELL_SCAN`] bytes as stored, as text.
fn scanned(col: &str) -> String {
    format!("CAST(substr(CAST({col} AS BLOB), 1, {SEARCH_CELL_SCAN}) AS TEXT)")
}

/// The condition that `col` is text longer than the scanned part (its
/// length is read without loading it).
fn longer_than_scanned(col: &str) -> String {
    format!("(typeof({col}) = 'text' AND octet_length({col}) > {SEARCH_CELL_SCAN})")
}

/// The note for a table whose long cells were searched in part.
fn long_cells_note() -> String {
    format!(
        "Long cells were searched in their first {} KiB",
        SEARCH_CELL_SCAN >> 10
    )
}

/// Finds the match in a value the SQL found, for its excerpt.
enum Finder {
    Exact(String),
    /// The needle with ASCII letters lowercased: SQLite's LIKE folds ASCII
    /// letters only, and so does this (lowercasing keeps every byte offset).
    AsciiFolded(String),
    Pattern(Regex),
}

impl Finder {
    fn find(&self, text: &str) -> Option<Range<usize>> {
        match self {
            Finder::Exact(needle) => text.find(needle.as_str()).map(|i| i..i + needle.len()),
            Finder::AsciiFolded(needle) => text
                .to_ascii_lowercase()
                .find(needle.as_str())
                .map(|i| i..i + needle.len()),
            // A byte match may end inside a character (`.` matches one
            // byte): widen it to whole characters.
            Finder::Pattern(re) => re.find(text.as_bytes()).map(|m| {
                let (mut start, mut end) = (m.start(), m.end());
                while !text.is_char_boundary(start) {
                    start -= 1;
                }
                while !text.is_char_boundary(end) {
                    end += 1;
                }
                start..end
            }),
        }
    }
}

/// A checked search: the mode, the `?1` parameter and the finder.
struct Plan {
    mode: Mode,
    param: String,
    finder: Finder,
}

impl Plan {
    fn new(spec: &SearchSpec) -> Result<Plan, SqlError> {
        let text = &spec.text;
        if text.is_empty() {
            return Err(SqlError::Other(NO_TEXT.into()));
        }
        if text.chars().count() > MAX_SEARCH_TEXT {
            return Err(SqlError::Other(TEXT_TOO_LONG.into()));
        }
        if spec.regex {
            let pattern = if spec.case {
                text.clone()
            } else {
                format!("(?i){text}")
            };
            let re = compile_regex(&pattern).map_err(SqlError::Syntax)?;
            return Ok(Plan {
                mode: Mode::Regex,
                param: pattern,
                finder: Finder::Pattern(re),
            });
        }
        if spec.case {
            return Ok(Plan {
                mode: Mode::Exact,
                param: text.clone(),
                finder: Finder::Exact(text.clone()),
            });
        }
        Ok(Plan {
            mode: Mode::Like,
            param: like_pattern(text),
            finder: Finder::AsciiFolded(text.to_ascii_lowercase()),
        })
    }
}

fn sized(pattern: &str) -> RegexBuilder {
    let mut builder = RegexBuilder::new(pattern);
    builder
        .unicode(false)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT);
    builder
}

/// `pattern` compiled under the size limits, or a plain message.
fn compile_regex(pattern: &str) -> Result<Regex, String> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err("The regular expression is too long.".into());
    }
    match sized(pattern).build() {
        Ok(re) => Ok(re),
        // A class holding non-ASCII characters (`[éè]`) needs Unicode on;
        // it then compiles as `(?u)` would, under the same limits.
        Err(regex::Error::Syntax(text)) if text.contains("Unicode not allowed") => sized(pattern)
            .unicode(true)
            .build()
            .map_err(|e| regex_message(&e)),
        Err(e) => Err(regex_message(&e)),
    }
}

/// A regex error as one plain line.
fn regex_message(e: &regex::Error) -> String {
    match e {
        regex::Error::CompiledTooBig(_) => "The regular expression is too complex: use a \
            smaller count or a narrower class (Unicode classes, turned on with (?u), are large)."
            .into(),
        regex::Error::Syntax(text) => {
            let detail = text
                .lines()
                .rev()
                .find_map(|line| line.trim().strip_prefix("error:"))
                .map_or("it can't be read", str::trim);
            plain_message(&format!("Not a valid regular expression: {detail}"))
        }
        _ => "Not a valid regular expression.".into(),
    }
}

fn user_error(message: &str) -> rusqlite::Error {
    rusqlite::Error::UserFunctionError(message.to_string().into())
}

/// Registers `regexp(pattern, text)` (what `text REGEXP pattern` calls):
/// direct-only, so a view, trigger or default in the schema can't call it.
/// NULL in gives NULL; a value that isn't text doesn't match. The last
/// pattern's compiled form (or its error) is kept for the next call.
pub(crate) fn register_regexp(conn: &Connection) -> rusqlite::Result<()> {
    let cache: Mutex<Option<(String, Result<Regex, String>)>> = Mutex::new(None);
    conn.create_scalar_function(
        "regexp",
        2,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_DIRECTONLY,
        move |ctx| {
            let pattern = match ctx.get_raw(0) {
                ValueRef::Null => return Ok(None),
                ValueRef::Text(bytes) => std::str::from_utf8(bytes)
                    .map_err(|_| user_error("The regular expression isn't valid text."))?,
                _ => return Err(user_error("The regular expression must be text.")),
            };
            let text = match ctx.get_raw(1) {
                ValueRef::Null => return Ok(None),
                ValueRef::Text(bytes) => bytes,
                _ => return Ok(Some(false)),
            };
            let mut cached = lock(&cache);
            if !matches!(&*cached, Some((p, _)) if p == pattern) {
                *cached = Some((pattern.to_string(), compile_regex(pattern)));
            }
            match &*cached {
                Some((_, Ok(re))) => Ok(Some(re.is_match(text))),
                Some((_, Err(message))) => Err(user_error(message)),
                None => Ok(None),
            }
        },
    )
}

/// How one table's scan ended.
enum Scan {
    /// Every row read; `keyless` when a matching row had no usable key,
    /// `long` when a text cell was longer than the scanned part.
    Done {
        keyless: bool,
        long: bool,
    },
    Capped,
    Stopped,
}

/// What one table's scan works with.
struct ScanCtx<'a> {
    plan: &'a Plan,
    stop: &'a AtomicBool,
    secret: SecretCheck,
    /// When the statement's time limit ends, for the work done in Rust.
    deadline: Instant,
}

/// Checks the time limit every `FINE_PROGRESS_STEPS` opcodes while it
/// lives (each match call is one opcode), then goes back to the usual.
struct FinerProgress<'a>(&'a Database);

impl<'a> FinerProgress<'a> {
    fn start(db: &'a Database) -> Self {
        db.set_fine_progress(true);
        FinerProgress(db)
    }
}

impl Drop for FinerProgress<'_> {
    fn drop(&mut self) {
        self.0.set_fine_progress(false);
    }
}

impl Database {
    /// Searches every table (not views; virtual tables are skipped) for
    /// `spec`. Only an empty or too-long text or an invalid regex is an
    /// error; `stop`, the total time limit and the hit cap end the search
    /// with `Ok` and the hits so far. A table that fails or takes longer than
    /// the query limit is listed in `skipped` and the search goes on. Each
    /// cell is searched in its first [`SEARCH_CELL_SCAN`] bytes, and
    /// `secret` is asked about the excerpt and [`SECRET_MARGIN`] bytes on
    /// each side of it.
    pub fn search(
        &self,
        spec: &SearchSpec,
        stop: &AtomicBool,
        secret: SecretCheck,
    ) -> Result<SearchOutcome, SqlError> {
        let plan = Plan::new(spec)?;
        let mut out = self.search_tables(&plan, stop, secret);
        // A stop that landed between statements, after the last row read.
        if stop.load(Ordering::SeqCst) {
            out.stopped = true;
        }
        Ok(out)
    }

    fn search_tables(&self, plan: &Plan, stop: &AtomicBool, secret: SecretCheck) -> SearchOutcome {
        let _finer = FinerProgress::start(self);
        let started = Instant::now();
        let mut out = SearchOutcome::default();
        let Some((limit, total)) = self.search_step(started) else {
            out.timed_out = true;
            return out;
        };
        let tables = match self.run_for(limit, false, |conn| Ok(searched_tables(conn)?)) {
            Ok(tables) => tables,
            Err(e) => {
                note_failure(&mut out, "", e, total, stop);
                return out;
            }
        };
        let mut bytes = 0usize;
        for (raw, is_virtual) in tables {
            if stop.load(Ordering::SeqCst) {
                out.stopped = true;
                break;
            }
            if is_virtual {
                out.skipped.push((plain_name(&raw), VIRTUAL_TABLE.into()));
                continue;
            }
            let Some((limit, total)) = self.search_step(started) else {
                out.timed_out = true;
                break;
            };
            let (key, columns) = match self.run_for(limit, false, |conn| table_shape(conn, &raw)) {
                Ok(Some(shape)) => shape,
                Ok(None) => {
                    out.skipped.push((plain_name(&raw), NO_KEY.into()));
                    continue;
                }
                Err(e) => {
                    if note_failure(&mut out, &raw, e, total, stop) {
                        break;
                    }
                    continue;
                }
            };
            let Some((limit, total)) = self.search_step(started) else {
                out.timed_out = true;
                break;
            };
            let ctx = ScanCtx {
                plan,
                stop,
                secret,
                deadline: Instant::now() + limit,
            };
            let scanned = self.run_for(limit, true, |conn| {
                scan_table(conn, &raw, &key, &columns, &ctx, &mut out, &mut bytes)
            });
            match scanned {
                Ok(Scan::Done { keyless, long }) => {
                    out.tables_searched += 1;
                    if keyless {
                        out.skipped.push((plain_name(&raw), SOME_KEYLESS.into()));
                    }
                    if long {
                        out.skipped.push((plain_name(&raw), long_cells_note()));
                    }
                }
                Ok(Scan::Capped) => {
                    out.capped = true;
                    break;
                }
                Ok(Scan::Stopped) => {
                    out.stopped = true;
                    break;
                }
                Err(e) => {
                    if note_failure(&mut out, &raw, e, total, stop) {
                        break;
                    }
                }
            }
        }
        out
    }

    /// The offset of the row `key` in `table` (an exact name) in key order,
    /// the order a page without sorting lists a table's rows in; a row that
    /// is gone is an error ([`ROW_GONE`]).
    pub fn locate(&self, table: &str, key: &RowKey) -> Result<u64, SqlError> {
        let (exists, before, params) = self.run(false, |conn| {
            let (raw, cols) = keyed_table(conn, table)?;
            let (condition, params) = key_where(&cols, key, 1)?;
            // The order `rows` lists an unsorted table in.
            let before = key_order(&cols).before;
            let t = quote_ident(&raw);
            Ok((
                format!("SELECT EXISTS (SELECT 1 FROM main.{t} WHERE {condition})"),
                format!("SELECT count(*) FROM main.{t} WHERE {before}"),
                params,
            ))
        })?;
        self.run(true, |conn| {
            let values = || rusqlite::params_from_iter(params.iter());
            let found: bool = conn.query_row(&exists, values(), |row| row.get(0))?;
            if !found {
                return Err(Fail::Own(SqlError::Other(ROW_GONE.into())));
            }
            let n: i64 = conn.query_row(&before, values(), |row| row.get(0))?;
            Ok(u64::try_from(n).unwrap_or(0))
        })
    }

    /// The time limit of the search's next statement (the query limit, or
    /// what is left of the total when that is less) and whether the total
    /// is the one that binds; `None` once the total is used up.
    fn search_step(&self, started: Instant) -> Option<(Duration, bool)> {
        let left = self
            .search_total
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())?;
        Some((left.min(self.timeout), left <= self.timeout))
    }
}

/// Records why a table's search failed; `true` when the search ends there
/// (stopped, or out of total time).
fn note_failure(
    out: &mut SearchOutcome,
    raw: &str,
    err: SqlError,
    total_binds: bool,
    stop: &AtomicBool,
) -> bool {
    if stop.load(Ordering::SeqCst) {
        out.stopped = true;
        return true;
    }
    if err == SqlError::Timeout {
        if total_binds {
            out.timed_out = true;
            return true;
        }
        out.skipped.push((plain_name(raw), TOOK_TOO_LONG.into()));
        return false;
    }
    out.skipped
        .push((plain_name(raw), plain_message(&err.to_string())));
    false
}

/// The main database's tables by name (at most [`MAX_TABLES`]) and whether
/// each is virtual (no b-tree of its own: `rootpage` 0, whatever its SQL
/// starts with). A name that isn't valid UTF-8 can't be named back, so it
/// is left out, as `raw_tables` does.
fn searched_tables(conn: &Connection) -> rusqlite::Result<Vec<(String, bool)>> {
    let mut stmt = conn.prepare(
        "SELECT name, substr(sql, 1, 200), rootpage = 0 FROM main.sqlite_master
         WHERE type = 'table' AND typeof(name) = 'text' ORDER BY name LIMIT ?1",
    )?;
    let mut rows = stmt.query([MAX_TABLES as i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let ValueRef::Text(name) = row.get_ref(0)? else {
            continue;
        };
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        let no_root = row.get::<_, Option<bool>>(2)?.unwrap_or(false);
        let is_virtual = no_root
            || match row.get_ref(1)? {
                ValueRef::Text(sql) => is_virtual_sql(&String::from_utf8_lossy(sql)),
                _ => false,
            };
        out.push((name.to_string(), is_virtual));
    }
    Ok(out)
}

/// The key of the table `raw` and its columns by exact name (hidden ones
/// and names that can't be named back left out), or `None` without a key.
fn table_shape(conn: &Connection, raw: &str) -> Result<Option<(KeyCols, Vec<String>)>, Fail> {
    let Some(key) = key_columns(conn, raw)? else {
        return Ok(None);
    };
    let mut stmt =
        conn.prepare("SELECT name FROM pragma_table_xinfo(?1, 'main') WHERE hidden <> 1 LIMIT ?2")?;
    let mut rows = stmt.query((raw, MAX_LISTED_COLUMNS))?;
    let mut columns = Vec::new();
    while let Some(row) = rows.next()? {
        if let ValueRef::Text(name) = row.get_ref(0)?
            && name.len() <= MAX_EXACT_NAME
            && let Ok(name) = std::str::from_utf8(name)
        {
            columns.push(name.to_string());
        }
    }
    Ok(Some((key, columns)))
}

/// Searches one table, [`COLUMN_CHUNK`] columns per statement, adding its
/// hits to `out`; `bytes` counts what the hits hold toward
/// [`MAX_RESULT_BYTES`].
/// Each cell is matched on its scanned part only (in SQL and for the
/// excerpt), so one match call stays short whatever the cell holds.
fn scan_table(
    conn: &Connection,
    raw: &str,
    key: &KeyCols,
    columns: &[String],
    ctx: &ScanCtx<'_>,
    out: &mut SearchOutcome,
    bytes: &mut usize,
) -> Result<Scan, Fail> {
    let plan = ctx.plan;
    // The longest search text's escaped LIKE pattern is over the read
    // mode's 1 000 bytes.
    let _raised = (plan.mode == Mode::Like).then(|| {
        RaisedLimits::raise(
            conn,
            &[(Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, LIKE_PATTERN_BYTES)],
        )
    });
    let keys = key.sql_names().join(", ");
    let width = key.width();
    let table = quote_ident(raw);
    let mut keyless = false;
    let mut long = false;
    for chunk in columns.chunks(COLUMN_CHUNK) {
        // A stop that lands between two statements reaches no row.
        if ctx.stop.load(Ordering::SeqCst) {
            return Ok(Scan::Stopped);
        }
        let quoted: Vec<String> = chunk.iter().map(|c| quote_ident(c)).collect();
        let conditions: Vec<String> = quoted.iter().map(|c| plan.mode.condition(c)).collect();
        let longs: Vec<String> = quoted.iter().map(|c| longer_than_scanned(c)).collect();
        let picks: Vec<String> = quoted
            .iter()
            .zip(&conditions)
            .map(|(c, condition)| format!("CASE WHEN {condition} THEN {} END", scanned(c)))
            .collect();
        // No WHERE: each cell's condition runs once, in its pick, and Rust
        // skips the rows where no pick holds text.
        let sql = format!(
            "SELECT {keys}, ({}), {} FROM main.{table}",
            longs.join(" OR "),
            picks.join(", ")
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([&plan.param])?;
        while let Some(row) = rows.next()? {
            if ctx.stop.load(Ordering::Relaxed) {
                return Ok(Scan::Stopped);
            }
            long |= row.get::<_, Option<bool>>(width)?.unwrap_or(false);
            let first = width + 1;
            let mut matched = false;
            for i in 0..chunk.len() {
                matched |= matches!(row.get_ref(first + i)?, ValueRef::Text(_));
            }
            if !matched {
                continue;
            }
            let Some(row_key) = read_key(row, 0, key)? else {
                keyless = true;
                continue;
            };
            for (i, column) in chunk.iter().enumerate() {
                let ValueRef::Text(value) = row.get_ref(first + i)? else {
                    continue;
                };
                if out.hits.len() >= MAX_DB_HITS || *bytes > MAX_RESULT_BYTES {
                    return Ok(Scan::Capped);
                }
                // The excerpt's find runs in Rust, outside SQLite's limit.
                if Instant::now() >= ctx.deadline {
                    return Err(Fail::Own(SqlError::Timeout));
                }
                let (excerpt, at, secret) = excerpt(value, &plan.finder, ctx.secret);
                let hit = DbHit {
                    table: raw.to_string(),
                    key: row_key.clone(),
                    column: column.clone(),
                    excerpt,
                    at,
                    secret,
                };
                *bytes += std::mem::size_of::<DbHit>()
                    + hit.table.len()
                    + hit.column.len()
                    + hit.excerpt.len()
                    + key_cost(Some(&hit.key));
                out.hits.push(hit);
            }
        }
    }
    Ok(Scan::Done { keyless, long })
}

/// At most [`EXCERPT_CHARS`] characters of `value` around the first match
/// `finder` sees (the start when it sees none), made plain on one line, the
/// match's character range in it, and whether `secret` sees a secret in the
/// excerpt's bytes with [`SECRET_MARGIN`] bytes on each side (so a secret the
/// excerpt's edge cuts still counts; the input stays under 2 KiB).
fn excerpt(value: &[u8], finder: &Finder, secret: SecretCheck) -> (String, Range<usize>, bool) {
    let text = String::from_utf8_lossy(value);
    let found = finder.find(&text).unwrap_or(0..0);
    let (start, end) = window(&text, &found);
    let mut lo = start.saturating_sub(SECRET_MARGIN);
    while !text.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = end.saturating_add(SECRET_MARGIN).min(text.len());
    while !text.is_char_boundary(hi) {
        hi += 1;
    }
    let is_secret = secret(text.get(lo..hi).unwrap_or(""));
    let mut out = String::new();
    let mut shown = 0usize;
    let (mut at_start, mut at_end) = (None, None);
    for (i, c) in text.get(start..end).unwrap_or("").char_indices() {
        let i = start + i;
        if i == found.start {
            at_start = Some(shown);
        }
        if i == found.end {
            at_end = Some(shown);
        }
        if let Some(c) = plain_char(c, false) {
            out.push(c);
            shown += 1;
        }
    }
    let at_start = at_start.unwrap_or(shown);
    let at_end = at_end.unwrap_or(shown).max(at_start);
    (out, at_start..at_end, is_secret)
}

/// The byte range of the excerpt around `found`: the match (cut to
/// [`EXCERPT_CHARS`]) with the room left split before and after it, a short
/// side giving its share to the other.
fn window(text: &str, found: &Range<usize>) -> (usize, usize) {
    let head = text.get(..found.start).unwrap_or("");
    let tail = text.get(found.end..).unwrap_or("");
    let from_match = text.get(found.start..).unwrap_or("");
    let match_chars = text
        .get(found.clone())
        .unwrap_or("")
        .chars()
        .take(EXCERPT_CHARS)
        .count();
    if match_chars >= EXCERPT_CHARS {
        let end = from_match
            .char_indices()
            .nth(EXCERPT_CHARS)
            .map_or(text.len(), |(i, _)| found.start + i);
        return (found.start, end);
    }
    let room = EXCERPT_CHARS - match_chars;
    let before_avail = head.chars().rev().take(room).count();
    let after_avail = tail.chars().take(room).count();
    let before = before_avail.min((room / 2).max(room.saturating_sub(after_avail)));
    let after = after_avail.min(room - before);
    let start = head
        .char_indices()
        .rev()
        .take(before)
        .last()
        .map_or(found.start, |(i, _)| i);
    let end = tail
        .char_indices()
        .nth(after)
        .map_or(text.len(), |(i, _)| found.end + i);
    (start, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cell, QUERY_TIMEOUT};
    use std::path::{Path, PathBuf};

    fn fixture(dir: &Path, sql: &str) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        path
    }

    fn no_secret(_: &str) -> bool {
        false
    }

    fn spec(text: &str) -> SearchSpec {
        SearchSpec {
            text: text.into(),
            case: false,
            regex: false,
        }
    }

    fn run(db: &Database, spec: &SearchSpec) -> SearchOutcome {
        db.search(spec, &AtomicBool::new(false), no_secret).unwrap()
    }

    /// The hit's excerpt characters `at` covers.
    fn marked(hit: &DbHit) -> String {
        hit.excerpt
            .chars()
            .skip(hit.at.start)
            .take(hit.at.len())
            .collect()
    }

    #[test]
    fn search_limits_match_the_plan() {
        assert_eq!(MAX_DB_HITS, 2_000);
        assert_eq!(SEARCH_TOTAL_LIMIT, Duration::from_secs(60));
        assert_eq!(EXCERPT_CHARS, 120);
        assert_eq!(MAX_SEARCH_TEXT, 1_000);
    }

    #[test]
    fn search_finds_text_in_every_text_column() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE alpha(n INTEGER, note TEXT);
             INSERT INTO alpha VALUES (42, 'no'), (7, 'has 42 inside');
             CREATE TABLE beta(id TEXT PRIMARY KEY, body TEXT) WITHOUT ROWID;
             INSERT INTO beta VALUES ('k1', 'nothing'), ('k2', 'a 42 here');
             CREATE TABLE gamma(\"odd name\" TEXT, other TEXT);
             INSERT INTO gamma VALUES ('x', 'y'), ('42!', 'z');
             CREATE VIEW v AS SELECT note FROM alpha;",
        );
        let db = Database::open(&path).unwrap();
        let out = run(&db, &spec("42"));
        assert_eq!(out.tables_searched, 3, "{out:?}");
        assert!(!out.capped && !out.stopped && !out.timed_out);
        assert_eq!(out.hits.len(), 3, "{:?}", out.hits);
        let alpha = &out.hits[0];
        assert_eq!(
            (alpha.table.as_str(), alpha.column.as_str()),
            ("alpha", "note")
        );
        assert_eq!(alpha.key, RowKey::Rowid(2));
        assert_eq!(alpha.excerpt, "has 42 inside");
        assert_eq!(marked(alpha), "42");
        let beta = &out.hits[1];
        assert_eq!(
            (beta.table.as_str(), beta.column.as_str()),
            ("beta", "body")
        );
        assert_eq!(
            beta.key,
            RowKey::Pk(vec![crate::SqlValue::Text("k2".into())])
        );
        let gamma = &out.hits[2];
        assert_eq!(gamma.column, "odd name");
        assert_eq!(gamma.column_shown(), "odd name");
        assert_eq!(gamma.table_shown(), "gamma");
        assert_eq!(gamma.key, RowKey::Rowid(2));
    }

    #[test]
    fn like_is_case_insensitive_and_escapes_wildcards() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT);
             INSERT INTO t VALUES ('axb'), ('A_B'), ('50%'), ('5x'), ('c\\d'), ('cxd');",
        );
        let db = Database::open(&path).unwrap();
        let found = |text: &str| -> Vec<String> {
            run(&db, &spec(text))
                .hits
                .iter()
                .map(|h| h.excerpt.clone())
                .collect()
        };
        assert_eq!(found("a_b"), vec!["A_B"]);
        assert_eq!(found("0%"), vec!["50%"]);
        assert_eq!(found("c\\d"), vec!["c\\d"]);
        let out = run(&db, &spec("a_b"));
        assert_eq!(marked(&out.hits[0]), "A_B");
    }

    #[test]
    fn case_sensitive_uses_exact_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT);
             INSERT INTO t VALUES ('Token'), ('token'), ('TOKEN'), ('to%en');",
        );
        let db = Database::open(&path).unwrap();
        let mut s = spec("token");
        s.case = true;
        let out = run(&db, &s);
        assert_eq!(out.hits.len(), 1, "{:?}", out.hits);
        assert_eq!(out.hits[0].key, RowKey::Rowid(2));
        s.text = "to%en".into();
        let out = run(&db, &s);
        assert_eq!(out.hits.len(), 1);
        assert_eq!(out.hits[0].key, RowKey::Rowid(4));
    }

    #[test]
    fn regex_search_uses_the_registered_function() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT, n INTEGER);
             INSERT INTO t VALUES ('id=123', 123), ('id=abc', 5), ('ID=9', 9);",
        );
        let db = Database::open(&path).unwrap();
        let mut s = spec("id=[0-9]+");
        s.regex = true;
        let out = run(&db, &s);
        let keys: Vec<RowKey> = out.hits.iter().map(|h| h.key.clone()).collect();
        assert_eq!(keys, vec![RowKey::Rowid(1), RowKey::Rowid(3)]);
        assert_eq!(marked(&out.hits[1]), "ID=9");
        s.case = true;
        let out = run(&db, &s);
        assert_eq!(out.hits.len(), 1);
        assert_eq!(marked(&out.hits[0]), "id=123");
        // The same function is there for the SQL box.
        let r = db
            .query("SELECT 'abc' REGEXP 'b', 'abc' REGEXP '^b'")
            .unwrap();
        assert_eq!(r.rows, vec![vec![Cell::Int(1), Cell::Int(0)]]);
    }

    #[test]
    fn an_invalid_regex_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('x');",
        );
        let db = Database::open(&path).unwrap();
        let mut s = spec("(unclosed");
        s.regex = true;
        let err = db
            .search(&s, &AtomicBool::new(false), no_secret)
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("regular expression"), "{message}");
        assert!(!message.contains('\n'), "{message}");
        // A pattern too big to compile is refused too.
        s.text = "\\w{200}\\w{200}\\w{200}".into();
        assert!(db.search(&s, &AtomicBool::new(false), no_secret).is_err());
        // Empty and too-long texts are errors.
        assert!(
            db.search(&spec(""), &AtomicBool::new(false), no_secret)
                .is_err()
        );
        let long = "x".repeat(MAX_SEARCH_TEXT + 1);
        assert!(
            db.search(&spec(&long), &AtomicBool::new(false), no_secret)
                .is_err()
        );
        let longest = "é".repeat(MAX_SEARCH_TEXT);
        assert!(
            db.search(&spec(&longest), &AtomicBool::new(false), no_secret)
                .is_ok()
        );
    }

    #[test]
    fn regexp_cannot_be_called_from_the_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('abc');
             CREATE VIEW v AS SELECT a FROM t WHERE a REGEXP 'b';",
        );
        for db in [
            Database::open(&path).unwrap(),
            Database::open_edit(&path, QUERY_TIMEOUT).unwrap(),
        ] {
            // Top-level SQL may call it ...
            let r = db.query("SELECT a FROM t WHERE a REGEXP 'b'").unwrap();
            assert_eq!(r.rows.len(), 1);
            // ... the schema may not.
            assert!(db.query("SELECT * FROM v").is_err());
        }
    }

    #[test]
    fn hits_are_capped_at_2000_and_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3000)
             INSERT INTO t SELECT 'hit ' || x FROM c;",
        );
        let db = Database::open(&path).unwrap();
        let out = run(&db, &spec("hit"));
        assert_eq!(out.hits.len(), MAX_DB_HITS);
        assert!(out.capped);
        assert!(!out.stopped && !out.timed_out);
    }

    #[test]
    fn excerpt_is_120_chars_around_the_match_and_plain() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a TEXT);");
        let mut value: Vec<char> = vec!['x'; 10_000];
        value[4_990] = '\u{202e}';
        value[4_995] = '\n';
        for (i, c) in "Needle".chars().enumerate() {
            value[5_000 + i] = c;
        }
        let value: String = value.into_iter().collect();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("INSERT INTO t VALUES (?1)", [&value]).unwrap();
        drop(conn);
        let db = Database::open(&path).unwrap();
        let out = run(&db, &spec("needle"));
        assert_eq!(out.hits.len(), 1);
        let hit = &out.hits[0];
        assert!(
            hit.excerpt.chars().count() <= EXCERPT_CHARS,
            "{}",
            hit.excerpt
        );
        assert!(hit.excerpt.chars().count() >= EXCERPT_CHARS - 2);
        assert_eq!(marked(hit), "Needle");
        assert!(!hit.excerpt.contains('\u{202e}'));
        assert!(!hit.excerpt.contains('\n'));
        assert!(hit.excerpt.contains('\u{240a}'));
        // A match longer than the excerpt is cut to it.
        let mut s = spec("x{300}");
        s.regex = true;
        let out = run(&db, &s);
        let hit = &out.hits[0];
        assert_eq!(hit.excerpt.chars().count(), EXCERPT_CHARS);
        assert_eq!(hit.at, 0..EXCERPT_CHARS);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let hit = DbHit {
            table: "secret_table".into(),
            key: RowKey::Rowid(77),
            column: "secret_column".into(),
            excerpt: "secret excerpt".into(),
            at: 0..6,
            secret: true,
        };
        let shown = format!("{hit:?} {:?}", spec("secret text"));
        assert!(!shown.contains("secret"), "{shown}");
        assert!(!shown.contains("77"), "{shown}");
    }

    #[test]
    fn a_stopped_flag_ends_the_search_with_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('hit');",
        );
        let db = Database::open(&path).unwrap();
        let out = db
            .search(&spec("hit"), &AtomicBool::new(true), no_secret)
            .unwrap();
        assert!(out.stopped);
        assert!(out.hits.is_empty());
    }

    #[test]
    fn virtual_tables_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE VIRTUAL TABLE docs USING fts5(body);
             INSERT INTO docs VALUES ('find me');
             CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('find me too');",
        );
        let db = Database::open(&path).unwrap();
        let out = run(&db, &spec("find me"));
        assert!(
            out.skipped
                .contains(&("docs".to_string(), "virtual table".to_string())),
            "{:?}",
            out.skipped
        );
        assert!(out.hits.iter().any(|h| h.table == "t"));
        assert!(out.hits.iter().all(|h| h.table != "docs"));
    }

    #[test]
    fn locate_gives_the_row_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 200)
             INSERT INTO t SELECT 'row ' || x FROM c;
             DELETE FROM t WHERE rowid IN (10, 20, 30);
             CREATE TABLE k(a TEXT, b INTEGER, PRIMARY KEY (a, b)) WITHOUT ROWID;
             INSERT INTO k VALUES ('a', 1), ('a', 2), ('b', 1);",
        );
        let db = Database::open(&path).unwrap();
        assert_eq!(db.locate("t", &RowKey::Rowid(150)).unwrap(), 146);
        assert_eq!(db.locate("t", &RowKey::Rowid(1)).unwrap(), 0);
        assert!(db.locate("t", &RowKey::Rowid(20)).is_err());
        assert!(db.locate("nope", &RowKey::Rowid(1)).is_err());
        let key = RowKey::Pk(vec![
            crate::SqlValue::Text("b".into()),
            crate::SqlValue::Int(1),
        ]);
        assert_eq!(db.locate("k", &key).unwrap(), 2);
    }

    /// `locate`'s offset, paged the way the view pages it, lands on `key`.
    fn assert_jump(db: &Database, table: &str, key: &RowKey) {
        let offset = db.locate(table, key).unwrap();
        let page = db
            .rows(&crate::RowsQuery {
                table: table.into(),
                order: None,
                filters: Vec::new(),
                offset: offset / 2 * 2,
                limit: 2,
            })
            .unwrap();
        let i = usize::try_from(offset % 2).unwrap();
        assert_eq!(page.keys[i].as_ref(), Some(key), "offset {offset}");
    }

    #[test]
    fn jump_lands_on_hit_with_desc_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE k(a TEXT PRIMARY KEY DESC, b TEXT) WITHOUT ROWID;
             INSERT INTO k VALUES ('a', 'x1'), ('b', 'x2'), ('c', 'hit'), ('d', 'x3');
             CREATE TABLE n(a TEXT COLLATE NOCASE PRIMARY KEY, b TEXT) WITHOUT ROWID;
             INSERT INTO n VALUES ('B', 'x'), ('a', 'x'), ('C', 'hit'), ('d', 'x');",
        );
        let db = Database::open(&path).unwrap();
        let out = run(&db, &spec("hit"));
        assert_eq!(out.hits.len(), 2, "{:?}", out.hits);
        for hit in &out.hits {
            assert_jump(&db, &hit.table, &hit.key);
        }
        for (table, keys) in [("k", ["a", "b", "c", "d"]), ("n", ["B", "a", "C", "d"])] {
            for k in keys {
                let key = RowKey::Pk(vec![crate::SqlValue::Text(k.into())]);
                assert_jump(&db, table, &key);
            }
        }
    }

    #[test]
    fn jump_lands_on_hit_with_planted_stat1() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(_id INTEGER PRIMARY KEY, name TEXT);
             CREATE INDEX i ON t(name);
             INSERT INTO t VALUES (1, 'zeta hit'), (2, 'alpha'), (3, 'beta'), (4, 'mid');
             ANALYZE;
             DELETE FROM sqlite_stat1;
             INSERT INTO sqlite_stat1 VALUES ('t', 'i', '4 1 sz=2');",
        );
        let db = Database::open(&path).unwrap();
        let out = run(&db, &spec("hit"));
        assert_eq!(out.hits.len(), 1);
        assert_eq!(out.hits[0].key, RowKey::Rowid(1));
        for id in 1..=4 {
            assert_jump(&db, "t", &RowKey::Rowid(id));
        }
    }

    /// Random `x`/`y` text: the haystack that makes a counted class slow.
    fn xy_text(n: usize) -> String {
        let mut state: u64 = 1;
        (0..n)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                if state >> 63 == 1 { 'x' } else { 'y' }
            })
            .collect()
    }

    #[test]
    fn worst_case_cell_call_is_quick() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE r(c TEXT); CREATE TABLE l(c TEXT);",
        );
        let conn = rusqlite::Connection::open(&path).unwrap();
        // Cells four times the scan cap: only the first part is searched.
        conn.execute("INSERT INTO r VALUES (?1)", [xy_text(4 * SEARCH_CELL_SCAN)])
            .unwrap();
        conn.execute(
            "INSERT INTO l VALUES (?1)",
            ["a".repeat(4 * SEARCH_CELL_SCAN)],
        )
        .unwrap();
        drop(conn);
        let db = Database::open(&path).unwrap();
        // Release runs take about 100 ms (LIKE about 65); tests build this crate with less
        // optimisation (SQLite and regex are optimised either way).
        let bound = if cfg!(debug_assertions) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(250)
        };
        // The largest counts the size limit lets through, of the two slowest
        // shapes measured (a counted class, and one whose lazy DFA gives up).
        let largest = |shape: fn(usize) -> String| {
            (1..=40)
                .rev()
                .map(|k| {
                    let mut s = spec(&shape(k * 50));
                    s.regex = true;
                    s.case = true;
                    s
                })
                .find(|s| db.search(s, &AtomicBool::new(false), no_secret).is_ok())
                .unwrap()
        };
        let regex = largest(|n| format!("[xy]{{{n}}}[^xy]"));
        let thrash = largest(|n| format!("(x|y){{{n}}}z"));
        eprintln!("worst patterns: {} and {}", regex.text, thrash.text);
        let like = spec(&format!("{}b", "a".repeat(MAX_SEARCH_TEXT - 1)));
        let note = format!(
            "Long cells were searched in their first {} KiB",
            SEARCH_CELL_SCAN >> 10
        );
        for s in [regex, thrash, like] {
            let start = Instant::now();
            let out = run(&db, &s);
            let took = start.elapsed();
            eprintln!("worst case search took {took:?}");
            assert!(took < bound, "{took:?}");
            assert!(out.hits.is_empty());
            assert!(
                out.skipped.iter().any(|(_, why)| *why == note),
                "{:?}",
                out.skipped
            );
        }
        // A counted class past the size limit is refused, in one plain line.
        let mut big = spec("x[xy]{1000}z");
        big.regex = true;
        let err = db
            .search(&big, &AtomicBool::new(false), no_secret)
            .unwrap_err();
        assert!(!err.to_string().contains('\n'), "{err}");
    }

    #[test]
    fn common_patterns_still_compile() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('x');",
        );
        let db = Database::open(&path).unwrap();
        for p in [
            "password\\s*=\\s*\\S+",
            "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
            "eyJ[A-Za-z0-9_-]{10,}",
            "(?-u)\\d{3}-\\d{4}",
            "https?://[^\\s\"']+",
            "(?-u)\\w{50}",
            "\\w+@\\w+",
            "\\d{3}-\\d{4}",
        ] {
            let mut s = spec(p);
            s.regex = true;
            let got = db.search(&s, &AtomicBool::new(false), no_secret);
            assert!(got.is_ok(), "{p}: {got:?}");
        }
        // Unicode classes, asked for with (?u), are large; past the limit
        // the message names them.
        let mut unicode = spec("(?u)\\w{100}");
        unicode.regex = true;
        let err = db
            .search(&unicode, &AtomicBool::new(false), no_secret)
            .unwrap_err();
        assert!(err.to_string().contains("(?u)"), "{err}");
    }

    #[test]
    fn ascii_classes_work_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT);
             INSERT INTO t VALUES ('call 555-1234 now'), ('mail a.b@c.io'),
               ('tab' || char(9) || 'here'), ('none');",
        );
        let db = Database::open(&path).unwrap();
        for (pattern, found) in [
            ("\\d{3}-\\d{4}", "555-1234"),
            ("\\w+@\\w+", "b@c"),
            ("tab\\sh", "tab\u{2409}h"),
        ] {
            let mut s = spec(pattern);
            s.regex = true;
            let out = run(&db, &s);
            assert_eq!(out.hits.len(), 1, "{pattern}: {:?}", out.hits);
            assert_eq!(marked(&out.hits[0]), found, "{pattern}");
        }
    }

    #[test]
    fn non_ascii_literal_still_matches() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT);
             INSERT INTO t VALUES ('un café noir'), ('été 東京 2024'), ('kafe');",
        );
        let db = Database::open(&path).unwrap();
        for (pattern, found) in [
            ("café", "café"),
            ("[éè]t[éè]", "été"),
            ("東京 \\d+", "東京 2024"),
            // `.` is one byte by default: the hit widens to the whole `é`.
            ("caf.", "café"),
            // (?u) makes `.` one character.
            ("(?u)caf. n", "café n"),
        ] {
            let mut s = spec(pattern);
            s.regex = true;
            let out = run(&db, &s);
            assert_eq!(out.hits.len(), 1, "{pattern}: {:?}", out.hits);
            assert_eq!(marked(&out.hits[0]), found, "{pattern}");
        }
        // A large Unicode class asked for with (?u) is still held to the
        // size limit.
        let mut big = spec("(?u)caf\\w");
        big.regex = true;
        assert!(db.search(&big, &AtomicBool::new(false), no_secret).is_err());
    }

    #[test]
    fn secret_window_fits_checker_limit() {
        /// Like aemu-core's `has_secret`: reads only its first 4 096 bytes.
        fn first_4k(text: &str) -> bool {
            let mut end = text.len().min(4_096);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text[..end].contains("ghp_FAKETOKEN0123456789")
        }
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a TEXT);");
        // A match of 20 000 characters after 5 000 of filler: the excerpt
        // is its first 120 characters, with the token inside its edge.
        let token = "ghp_FAKETOKEN0123456789"; // secret-scan:allow
        let value = format!(
            "{}x{}{token}{}z",
            "y".repeat(5_000),
            "a".repeat(90),
            "a".repeat(20_000)
        );
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("INSERT INTO t VALUES (?1)", [&value]).unwrap();
        drop(conn);
        let db = Database::open(&path).unwrap();
        let mut s = spec("x[^z]*z");
        s.regex = true;
        let out = db.search(&s, &AtomicBool::new(false), first_4k).unwrap();
        assert_eq!(out.hits.len(), 1);
        assert_eq!(out.hits[0].excerpt.chars().count(), EXCERPT_CHARS);
        assert!(out.hits[0].secret);
    }

    #[test]
    fn secret_crossing_excerpt_edge_is_flagged() {
        fn fake(text: &str) -> bool {
            text.contains("ghp_FAKETOKEN0123456789")
        }
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path(), "CREATE TABLE t(a TEXT);");
        // The match is at 5 000 and the excerpt starts at 4 943, so a token
        // starting 10 characters before that is cut by the excerpt's edge.
        let token = "ghp_FAKETOKEN0123456789"; // secret-scan:allow
        let mut value: Vec<char> = vec!['x'; 10_000];
        for (i, c) in token.chars().enumerate() {
            value[4_933 + i] = c;
        }
        for (i, c) in "needle".chars().enumerate() {
            value[5_000 + i] = c;
        }
        let flagged: String = value.into_iter().collect();
        let plain = format!("{}needle", "x".repeat(200));
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute("INSERT INTO t VALUES (?1), (?2)", [&flagged, &plain])
            .unwrap();
        drop(conn);
        let db = Database::open(&path).unwrap();
        let out = db
            .search(&spec("needle"), &AtomicBool::new(false), fake)
            .unwrap();
        assert_eq!(out.hits.len(), 2);
        assert!(!out.hits[0].excerpt.contains(token));
        assert!(out.hits[0].excerpt.contains("0123456789"));
        assert!(out.hits[0].secret);
        assert!(!out.hits[1].secret);
    }

    static LATE_STOP: AtomicBool = AtomicBool::new(false);

    #[test]
    fn a_stop_after_the_last_row_still_says_stopped() {
        fn stop_now(_: &str) -> bool {
            LATE_STOP.store(true, Ordering::SeqCst);
            false
        }
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(
            dir.path(),
            "CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('hit');",
        );
        let db = Database::open(&path).unwrap();
        let out = db.search(&spec("hit"), &LATE_STOP, stop_now).unwrap();
        assert_eq!(out.hits.len(), 1);
        assert!(out.stopped);
    }
}
