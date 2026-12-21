//! The Search all tables tab: one text, Case and Regex switches, Search
//! and Stop. The search runs on the copy's worker (`DbRequest::Search`,
//! with aemu-core's secret rule); Stop cancels that search by its ticket
//! and waits for its final answer, which always comes. Matches show in a
//! table (table, key, column, the excerpt with the match marked); an
//! excerpt that looks like a secret is hidden until "Show secret text",
//! which is per window and never saved. A click on a match asks where its
//! row is (`Locate`) and opens its table there, unsorted and unfiltered,
//! with the row (found by its key) and the cell selected.
//!
//! Every name and excerpt is untrusted: plain, capped by `aemu-sqlite`,
//! with invisible characters written out and controls drawn visibly.
//! Nothing is only on hover. `Debug` shows lengths.

use super::rows::PAGE_ROWS;
use super::{DbPane, DbTab, error_line, has_rows, small};
use crate::panels::highlights::SHOW_SECRET;
use crate::panels::listnav::ListNav;
use crate::panels::table::{self, Col, Spec, mono};
use crate::widgets::muted;
use aemu_core::sqlite::{
    DbHit, DbRequest, MAX_DB_HITS, MAX_SEARCH_TEXT, RowKey, SEARCH_CELL_SCAN, SEARCH_TOTAL_LIMIT,
    SearchOutcome, SearchSpec, SqlError, SqlValue,
};
use aemu_core::{escape_invisible, has_secret, sanitize_line};
use egui::text::{LayoutJob, TextFormat};
use egui::{Button, Id, Key, Label, TextEdit, TextStyle, Ui};
use std::fmt;

/// The tab's Search button.
pub const SEARCH: &str = "Search";
/// The tab's Stop button.
pub const STOP: &str = "Stop";
/// Said while the search runs.
pub const SEARCHING: &str = "Searching every table…";
/// Said after Stop until the search's final answer.
pub const STOPPING: &str = "Stopping…";
/// Why Search is off: no text.
pub const NO_TEXT: &str = "Type something to search for.";
/// Why Search is off: one runs.
pub const ONE_RUNS: &str = "A search is running; stop it first.";
/// Why Stop is off.
pub const NOT_RUNNING: &str = "No search is running.";
/// Under the SQL tab's Stop while a search is awaited (the query waits for
/// it rather than interrupting it).
pub const SQL_STOP_WAITS: &str = "A search is running; stop it in Search all tables.";
/// An excerpt that looks like a secret, until "Show secret text".
pub const SECRET_HIDDEN: &str = "Secret hidden";
/// The notes on how a search ended.
pub const STOPPED_NOTE: &str = "Stopped: showing what was found so far.";
pub const CAPPED_NOTE: &str = "2 000 matches shown; there are more.";
pub const TIMED_OUT_NOTE: &str = "Took too long; stopped after 60 s.";
/// Under the switches while Regex is on.
pub const UNICODE_HINT: &str =
    "Regex: \\w, \\d, \\s and . match ASCII only; start with (?u) for Unicode.";
/// Said when the worker changed under a running search (the edit copy
/// opened or went): its answer can't come.
pub const SEARCH_ENDED: &str = "The search ended when the copy changed; search again.";
/// A match whose table is no longer in the schema.
pub const TABLE_GONE: &str = "That table is no longer in the database.";
/// A match whose row isn't on the page its offset gave.
pub const ROW_MOVED: &str = "That row isn't where it was; the table changed since the search.";

/// Characters of a table or column name in the results.
const NAME_CHARS: usize = 60;
/// Characters of a skipped table's reason.
const REASON_CHARS: usize = 200;

/// The result columns.
const COLUMNS: [Col<'static>; 4] = [
    Col::new("Table", 140.0).priority(1),
    Col::new("Key", 90.0).priority(3),
    Col::new("Column", 120.0).priority(2),
    Col::fill("Match"),
];

// The notes above say these numbers: they must stay true.
const _: () = assert!(MAX_DB_HITS == 2_000);
const _: () = assert!(SEARCH_TOTAL_LIMIT.as_secs() == 60);

/// Said under the field: how much of each cell is read.
pub fn scan_note() -> String {
    format!(
        "Each cell is searched in its first {} KiB.",
        SEARCH_CELL_SCAN >> 10
    )
}

/// Whether the statement running now may be interrupted (`DbWorker::cancel`)
/// for a new query: not while a search is awaited, since the running
/// statement may be that search (the worker runs requests in order, and a
/// query whose answer isn't taken yet may already have ended), and an
/// interrupt would stop it as if Stop was pressed. The query then waits for
/// its turn instead.
pub fn may_interrupt(search: Option<u64>) -> bool {
    search.is_none()
}

/// The jump in progress: the `Rows` request of the page that holds the row,
/// and the row's key and column to select when it arrives.
struct Jump {
    ticket: u64,
    key: RowKey,
    column: String,
}

/// The tab's state, per Database view (one per viewer window).
#[derive(Default)]
pub struct DbSearch {
    pub text: String,
    pub case: bool,
    pub regex: bool,
    /// Excerpts that look like secrets are shown. Per window, never saved.
    pub show_secret: bool,
    /// The search awaited, and whether Stop was pressed for it.
    wait: Option<u64>,
    stopping: bool,
    /// The last search's answer.
    outcome: Option<SearchOutcome>,
    /// Per hit: its Key cell is hidden until "Show secret text" (the hit
    /// is secret, or its key's text looks like a secret). Worked out once,
    /// when the answer arrives.
    key_hidden: Vec<bool>,
    error: Option<String>,
    /// The `Locate` awaited, with the match.
    locate: Option<(u64, DbHit)>,
    jump: Option<Jump>,
    /// Why the last jump didn't land (plain).
    jump_note: Option<String>,
    nav: ListNav,
    scroll_top: bool,
}

impl fmt::Debug for DbSearch {
    /// Lengths only: the text and the excerpts are the user's and the
    /// file's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbSearch")
            .field("text_len", &self.text.len())
            .field("case", &self.case)
            .field("regex", &self.regex)
            .field("show_secret", &self.show_secret)
            .field("wait", &self.wait)
            .field("stopping", &self.stopping)
            .field("outcome", &self.outcome)
            .field("error_len", &self.error.as_ref().map(String::len))
            .field("locate", &self.locate.as_ref().map(|(t, _)| t))
            .finish_non_exhaustive()
    }
}

impl DbSearch {
    /// The search awaited.
    pub fn waiting(&self) -> Option<u64> {
        self.wait
    }

    /// The user went elsewhere: a `Locate` on its way no longer moves the
    /// view (its answer is dropped), nor does a jump's page.
    pub(super) fn drop_locate(&mut self) {
        self.locate = None;
        self.jump = None;
    }

    /// Whether a `Locate` is awaited.
    pub fn locate_pending(&self) -> bool {
        self.locate.is_some()
    }

    /// The `Locate` awaited.
    #[cfg(test)]
    pub fn locating(&self) -> Option<u64> {
        self.locate.as_ref().map(|(t, _)| *t)
    }

    /// The last search's matches.
    pub fn hits(&self) -> &[DbHit] {
        self.outcome.as_ref().map_or(&[], |o| &o.hits)
    }

    /// Whether Search may be pressed, or why not.
    pub fn ready(&self) -> Result<(), &'static str> {
        if self.wait.is_some() {
            Err(ONE_RUNS)
        } else if self.text.is_empty() {
            Err(NO_TEXT)
        } else {
            Ok(())
        }
    }

    /// The worker changed: whatever was awaited can't come.
    pub(super) fn worker_gone(&mut self) {
        if self.wait.take().is_some() {
            self.error = Some(SEARCH_ENDED.into());
        }
        self.stopping = false;
        self.locate = None;
        self.jump = None;
    }

    /// Makes the awaited ticket one no answer has (the test forges it).
    #[cfg(test)]
    pub fn forget_ticket_for_test(&mut self) {
        if let Some(t) = self.wait.as_mut() {
            *t += 1_000_000;
        }
    }
}

/// Whether any of a key's values looks like a secret. Each text value is
/// checked on its own (the checker reads at most its first 4 KiB, so values
/// joined could push a later one out of its window); the Key column shows
/// at most the first [`NAME_CHARS`] characters of each value, all inside
/// that window. A rowid, a number or a BLOB (shown as its size) holds no
/// text to check.
fn key_secret(key: &RowKey) -> bool {
    match key {
        RowKey::Rowid(_) => false,
        RowKey::Pk(values) => values.iter().any(|v| match v {
            SqlValue::Text(t) => has_secret(t),
            SqlValue::Null | SqlValue::Int(_) | SqlValue::Real(_) | SqlValue::Blob(_) => false,
        }),
    }
}

/// A key as shown: the rowid, or the primary key's values.
fn key_text(key: &RowKey) -> String {
    match key {
        RowKey::Rowid(n) => n.to_string(),
        RowKey::Pk(values) => values
            .iter()
            .map(|v| match v {
                SqlValue::Null => "NULL".to_owned(),
                SqlValue::Int(n) => n.to_string(),
                SqlValue::Real(x) => x.to_string(),
                SqlValue::Text(t) => plain(t, NAME_CHARS),
                SqlValue::Blob(b) => format!("BLOB ({} bytes)", b.len()),
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Untrusted text as one plain line: at most `max` characters, invisible
/// characters written out, controls drawn visibly.
fn plain(text: &str, max: usize) -> String {
    sanitize_line(&escape_invisible(text, max), false)
}

/// The excerpt before, in and after the match, each plain.
fn excerpt_parts(hit: &DbHit) -> (String, String, String) {
    let chars: Vec<char> = hit.excerpt.chars().collect();
    let end = hit.at.end.min(chars.len());
    let start = hit.at.start.min(end);
    let part = |r: std::ops::Range<usize>| -> String {
        let text: String = chars.get(r).unwrap_or_default().iter().collect();
        plain(&text, text.chars().count())
    };
    (part(0..start), part(start..end), part(end..chars.len()))
}

/// "1 match in 2 tables".
fn summary(o: &SearchOutcome) -> String {
    let matches = match o.hits.len() {
        1 => "1 match".to_owned(),
        n => format!("{} matches", super::group_digits(n as u64)),
    };
    let tables = match o.tables_searched {
        1 => "1 table".to_owned(),
        n => format!("{n} tables"),
    };
    format!("{matches} in {tables}")
}

impl DbPane {
    /// Search: the text across every table, on the worker.
    pub fn start_search(&mut self) {
        if self.search.ready().is_err() {
            return;
        }
        let spec = SearchSpec {
            text: self.search.text.clone(),
            case: self.search.case,
            regex: self.search.regex,
        };
        let ticket = self.next_ticket();
        self.send(DbRequest::Search {
            ticket,
            spec,
            secret: has_secret,
        });
        let s = &mut self.search;
        s.wait = Some(ticket);
        s.stopping = false;
        s.outcome = None;
        s.error = None;
        s.locate = None;
        s.jump_note = None;
        s.nav = ListNav::default();
        s.scroll_top = true;
    }

    /// Stop: cancels this search only (never another request); the search
    /// still answers once, with what it found.
    pub fn stop_search(&mut self) {
        if let Some(ticket) = self.search.wait
            && !self.search.stopping
        {
            self.worker.cancel_search(ticket);
            self.search.stopping = true;
        }
    }

    /// Interrupts the statement running now for a query about to be sent,
    /// unless a search sent earlier would be the one stopped.
    pub(super) fn cancel_query(&mut self) {
        if self.query_running() && may_interrupt(self.search.wait) {
            self.worker.cancel();
        }
    }

    /// The search's answer (an older one is dropped by the caller).
    pub(super) fn search_answer(&mut self, answer: Result<SearchOutcome, SqlError>) {
        let s = &mut self.search;
        s.wait = None;
        s.stopping = false;
        s.scroll_top = true;
        match answer {
            Ok(mut o) => {
                // The core checked around each match; the excerpt shown is
                // checked again here, once.
                for h in &mut o.hits {
                    h.secret = h.secret || has_secret(&h.excerpt);
                }
                s.key_hidden = o
                    .hits
                    .iter()
                    .map(|h| h.secret || key_secret(&h.key))
                    .collect();
                s.outcome = Some(o);
                s.error = None;
            }
            Err(e) => {
                s.outcome = None;
                s.key_hidden.clear();
                s.error = Some(e.to_string());
            }
        }
    }

    /// A click on match `i`: asks where its row is.
    pub fn open_hit(&mut self, i: usize) {
        let Some(hit) = self.search.hits().get(i).cloned() else {
            return;
        };
        let ticket = self.next_ticket();
        self.send(DbRequest::Locate {
            ticket,
            table: hit.table.clone(),
            key: hit.key.clone(),
        });
        self.search.locate = Some((ticket, hit));
        self.search.jump_note = None;
    }

    /// Where the row is: its table opens there, unsorted and unfiltered.
    pub(super) fn located(&mut self, ticket: u64, answer: Result<u64, SqlError>) {
        let Some((t, hit)) = self.search.locate.take() else {
            return;
        };
        if t != ticket {
            self.search.locate = Some((t, hit));
            return;
        }
        let offset = match answer {
            Ok(n) => n,
            Err(e) => {
                self.search.jump_note = Some(e.to_string());
                return;
            }
        };
        let Some(i) = self
            .schema()
            .iter()
            .position(|o| o.raw == hit.table && has_rows(o.kind))
        else {
            self.search.jump_note = Some(TABLE_GONE.into());
            return;
        };
        self.tab = DbTab::Rows;
        self.select_at(i, offset / u64::from(PAGE_ROWS));
        if let Some(ticket) = self.rows.wait {
            self.scroll_top = false;
            self.search.jump = Some(Jump {
                ticket,
                key: hit.key,
                column: hit.column,
            });
        }
    }

    /// The page asked for by a jump arrived: its row (by key) and cell are
    /// selected.
    pub(super) fn finish_jump(&mut self, ticket: u64) {
        let Some(jump) = self.search.jump.take_if(|j| j.ticket == ticket) else {
            return;
        };
        let found = self.rows.data.as_ref().and_then(|d| {
            let row = d.keys.iter().position(|k| k.as_ref() == Some(&jump.key))?;
            let col = d.raw_columns.iter().position(|c| *c == jump.column);
            Some((row, col))
        });
        let Some((row, col)) = found else {
            self.search.jump_note = Some(ROW_MOVED.into());
            return;
        };
        self.scroll_top = false;
        self.nav.restore(
            std::collections::BTreeSet::from([row]),
            Some(row),
            Some(row),
        );
        self.nav.reveal = true;
        if let Some(col) = col {
            self.select_cell(row, col);
        }
    }
}

/// The tab.
pub(super) fn show(db: &mut DbPane, ui: &mut Ui, id: &str) {
    let running = db.search.wait.is_some();
    let mut go = false;
    let mut stop = false;
    ui.horizontal_wrapped(|ui| {
        let field = ui.add_enabled(
            !running,
            TextEdit::singleline(&mut db.search.text)
                .char_limit(MAX_SEARCH_TEXT)
                .hint_text("Text to find in every table")
                .desired_width(260.0),
        );
        if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            go = true;
        }
        if crate::widgets::switch(ui, db.search.case, "Case", !running).clicked() {
            db.search.case = !db.search.case;
        }
        if crate::widgets::switch(ui, db.search.regex, "Regex", !running).clicked() {
            db.search.regex = !db.search.regex;
        }
        go |= ui
            .add_enabled(db.search.ready().is_ok(), Button::new(SEARCH))
            .clicked();
        stop = ui
            .add_enabled(running && !db.search.stopping, Button::new(STOP))
            .clicked();
    });
    if let Err(why) = db.search.ready() {
        small(ui, why);
    }
    if !running {
        small(ui, NOT_RUNNING);
    }
    if db.search.case {
        small(ui, "Case: matches the text exactly as typed.");
    } else {
        small(ui, "Not case-sensitive for A to Z.");
    }
    small(ui, &scan_note());
    if db.search.regex {
        small(ui, UNICODE_HINT);
    }
    if go {
        db.start_search();
    }
    if stop {
        db.stop_search();
    }
    if db.search.wait.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            muted(
                ui,
                if db.search.stopping {
                    STOPPING
                } else {
                    SEARCHING
                },
            );
        });
    }
    if let Some(e) = db.search.error.clone() {
        error_line(ui, &e);
    }
    results(db, ui, id);
}

/// The notes on how the search ended, the matches and the jump's note.
fn results(db: &mut DbPane, ui: &mut Ui, id: &str) {
    let Some(o) = db.search.outcome.as_ref() else {
        return;
    };
    muted(ui, summary(o));
    if o.stopped {
        small(ui, STOPPED_NOTE);
    }
    if o.capped {
        small(ui, CAPPED_NOTE);
    }
    if o.timed_out {
        small(ui, TIMED_OUT_NOTE);
    }
    for (table, reason) in &o.skipped {
        small(
            ui,
            &format!(
                "Skipped: {} ({})",
                plain(table, NAME_CHARS),
                plain(reason, REASON_CHARS)
            ),
        );
    }
    let secrets = o.hits.iter().any(|h| h.secret) || db.search.key_hidden.contains(&true);
    if secrets && crate::widgets::switch(ui, db.search.show_secret, SHOW_SECRET, true).clicked() {
        db.search.show_secret = !db.search.show_secret;
    }
    if let Some(note) = &db.search.jump_note {
        error_line(ui, note);
    }
    if db.search.locate.is_some() {
        ui.horizontal(|ui| {
            ui.spinner();
            muted(ui, "Finding the row…");
        });
    }
    let Some(o) = db.search.outcome.as_ref() else {
        return;
    };
    if o.hits.is_empty() {
        return;
    }
    small(ui, "Click a match to open its row.");
    let fit = table::fit(ui, &COLUMNS);
    let spec = Spec {
        id: Id::unique(("db-search", id)),
        columns: &COLUMNS,
        fit: &fit,
        sort: None,
        rows: o.hits.len(),
        keyboard: false,
        scroll_top: std::mem::take(&mut db.search.scroll_top),
        scroll_bottom: false,
        scroll_row: None,
    };
    let show_secret = db.search.show_secret;
    let hits = &o.hits;
    let key_hidden = &db.search.key_hidden;
    let shown = table::show(ui, &spec, &mut db.search.nav, |ui, row, col| {
        let Some(h) = hits.get(row) else {
            return;
        };
        match col {
            0 => {
                ui.add(Label::new(mono(plain(&h.table, NAME_CHARS))).truncate());
            }
            1 => {
                let hidden = !show_secret && key_hidden.get(row).copied().unwrap_or(true);
                let text = if hidden {
                    SECRET_HIDDEN.to_owned()
                } else {
                    key_text(&h.key)
                };
                ui.add(Label::new(mono(text)).truncate());
            }
            2 => {
                ui.add(Label::new(mono(plain(&h.column, NAME_CHARS))).truncate());
            }
            _ => excerpt_cell(ui, h, show_secret),
        }
    });
    if let Some((row, _)) = shown.clicked {
        db.open_hit(row);
    }
}

/// A match's excerpt with the match marked (a background and an
/// underline), or "Secret hidden".
fn excerpt_cell(ui: &mut Ui, h: &DbHit, show_secret: bool) {
    if h.secret && !show_secret {
        ui.add(Label::new(mono(SECRET_HIDDEN)).truncate());
        return;
    }
    let (a, b, c) = excerpt_parts(h);
    let font = TextStyle::Monospace.resolve(ui.style());
    let color = ui.visuals().text_color();
    let plain = TextFormat::simple(font.clone(), color);
    let marked = TextFormat {
        background: ui.visuals().selection.bg_fill,
        underline: egui::Stroke::new(1.0, color),
        ..TextFormat::simple(font, color)
    };
    let mut job = LayoutJob::default();
    job.append(&a, 0.0, plain.clone());
    job.append(&b, 0.0, marked);
    job.append(&c, 0.0, plain);
    ui.add(Label::new(job).truncate());
}

#[cfg(test)]
mod tests {
    use super::super::tests::{click_text, drawn, index_of, last_rows, last_sent, opened, pass};
    use super::super::{DbPane, DbTab};
    use super::*;
    use aemu_core::sqlite::{
        DbHit, DbReply, DbRequest, DbResponse, FilterOp, RowKey, SearchOutcome, SearchSpec,
    };
    use egui::{Context, Shape};

    /// The awaited search's answer, forged: `outcome` for the ticket the
    /// pane waits on.
    fn answer(db: &mut DbPane, outcome: SearchOutcome) {
        let ticket = db.search.waiting().expect("a search is awaited");
        db.apply(DbResponse {
            ticket,
            reply: DbReply::Search(Ok(outcome)),
        });
    }

    fn hit(table: &str, column: &str, excerpt: &str, needle: &str) -> DbHit {
        let at = excerpt.find(needle).unwrap_or(0);
        let start = excerpt[..at].chars().count();
        DbHit {
            table: table.into(),
            key: RowKey::Rowid(1),
            column: column.into(),
            excerpt: excerpt.into(),
            at: start..start + needle.chars().count(),
            secret: false,
        }
    }

    /// A search sent (the real worker's answer is not awaited) and the
    /// Search all tables tab on show.
    fn searching(db: &mut DbPane, text: &str) {
        db.set_tab(DbTab::Search);
        db.search.text = text.into();
        db.start_search();
        // The real answer is out of date from here: the forged one counts.
        db.search.forget_ticket_for_test();
    }

    /// Every text drawn in one pass, with its font size.
    fn sized(ctx: &Context, db: &mut DbPane) -> Vec<(String, f32)> {
        let mut output = ctx.run_ui(
            crate::panels::table::testing::input((900.0, 600.0), vec![]),
            |ui| db.ui(ui, "d", &mut vec![]),
        );
        output.textures_delta.clear();
        fn walk(shape: &Shape, out: &mut Vec<(String, f32)>) {
            match shape {
                Shape::Text(t) => {
                    let size = t
                        .galley
                        .job
                        .sections
                        .first()
                        .map_or(0.0, |s| s.format.font_id.size);
                    out.push((t.galley.text().to_owned(), size));
                }
                Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut out = vec![];
        for s in &output.shapes {
            walk(&s.shape, &mut out);
        }
        out
    }

    fn body_size() -> f32 {
        egui::TextStyle::Body.resolve(&egui::Style::default()).size
    }

    /// `text` is drawn, smaller than body text.
    fn assert_small(all: &[(String, f32)], text: &str) {
        let (_, size) = all
            .iter()
            .find(|(t, _)| t.contains(text))
            .unwrap_or_else(|| panic!("{text:?} is drawn: {all:?}"));
        assert!(*size < body_size(), "{text:?} is small: {size}");
    }

    #[test]
    fn search_sends_its_spec() {
        let (_dir, mut db) = opened();
        db.set_tab(DbTab::Search);
        // Nothing to search for: Search is off and says why.
        let text = drawn(&mut db);
        assert!(text.contains(NO_TEXT), "{text}");
        db.search.text = "note 147".into();
        db.search.case = true;
        let ctx = Context::default();
        click_text(&ctx, &mut db, SEARCH);
        let (spec, secret) = last_sent(&db, |r| match r {
            DbRequest::Search { spec, secret, .. } => Some((spec.clone(), *secret)),
            _ => None,
        })
        .expect("a search was sent");
        assert_eq!(
            spec,
            SearchSpec {
                text: "note 147".into(),
                case: true,
                regex: false,
            }
        );
        // The secret rule is aemu-core's.
        assert!(secret(&format!("ghp_{}", "a".repeat(36)))); // secret-scan:allow
        assert!(!secret("note 147"));
        db.settle();
        let text = drawn(&mut db);
        assert!(text.contains("notes"), "{text}");
        assert!(text.contains("147"), "{text}");
        assert!(text.contains("1 match in 2 tables"), "{text}");
    }

    #[test]
    fn stop_waits_for_the_final_answer() {
        let (_dir, mut db) = opened();
        searching(&mut db, "note");
        let text = drawn(&mut db);
        assert!(text.contains(SEARCHING), "{text}");
        assert!(!text.contains(STOPPING), "{text}");
        db.stop_search();
        let text = drawn(&mut db);
        assert!(text.contains(STOPPING), "{text}");
        // Stop and Search stay off until the answer: still awaited.
        assert!(db.search.waiting().is_some());
        db.stop_search();
        assert!(db.search.waiting().is_some());
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![hit("notes", "title", "note 001", "note")],
                tables_searched: 1,
                stopped: true,
                ..SearchOutcome::default()
            },
        );
        assert!(db.search.waiting().is_none());
        let text = drawn(&mut db);
        assert!(!text.contains(STOPPING), "{text}");
        assert!(text.contains(STOPPED_NOTE), "{text}");
        assert!(text.contains("note 001"), "{text}");
    }

    #[test]
    fn secret_excerpts_are_hidden_until_show_secret_text() {
        let (_dir, mut db) = opened();
        searching(&mut db, "token");
        let token = format!("ghp_{}", "Ab1".repeat(12)); // secret-scan:allow
        let excerpt = format!("token {token} end");
        answer(
            &mut db,
            SearchOutcome {
                // The core didn't mark it: the view checks again.
                hits: vec![hit("notes", "body", &excerpt, "token")],
                tables_searched: 2,
                ..SearchOutcome::default()
            },
        );
        let text = drawn(&mut db);
        assert!(text.contains(SECRET_HIDDEN), "{text}");
        assert!(!text.contains(&token), "{text}");
        assert!(!db.search.show_secret);
        let ctx = Context::default();
        click_text(&ctx, &mut db, crate::panels::highlights::SHOW_SECRET);
        assert!(db.search.show_secret);
        let text = drawn(&mut db);
        assert!(text.contains(&token), "{text}");
        assert!(!text.contains(SECRET_HIDDEN), "{text}");
        // Debug shows lengths, never the text.
        let debug = format!("{:?}", db.search);
        assert!(!debug.contains("token"), "{debug}");
    }

    /// A match in a text primary key that holds a token: the key and the
    /// excerpt both carry it.
    fn token_key_hit(token: &str) -> DbHit {
        let mut h = hit("tokens", "token", &format!("x {token} y"), token);
        h.key = RowKey::Pk(vec![aemu_core::sqlite::SqlValue::Text(token.into())]);
        h
    }

    #[test]
    fn secret_primary_key_is_hidden_until_show_secret_text() {
        let (_dir, mut db) = opened();
        searching(&mut db, "ghp");
        let token = format!("ghp_{}", "Zx9".repeat(12)); // secret-scan:allow
        // A second hit whose excerpt doesn't hold the token: the key alone
        // must still hide it.
        let mut bare = hit("tokens", "note", "plain words", "plain");
        bare.key = RowKey::Pk(vec![aemu_core::sqlite::SqlValue::Text(token.clone())]);
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![token_key_hit(&token), bare],
                tables_searched: 1,
                ..SearchOutcome::default()
            },
        );
        let text = drawn(&mut db);
        assert!(!text.contains(&token), "{text}");
        assert!(text.matches(SECRET_HIDDEN).count() >= 3, "{text}");
        // The words of the second excerpt aren't a secret: they show.
        assert!(text.contains("plain words"), "{text}");
        let ctx = Context::default();
        click_text(&ctx, &mut db, crate::panels::highlights::SHOW_SECRET);
        let text = drawn(&mut db);
        assert!(text.contains(&token), "{text}");
        assert!(!text.contains(SECRET_HIDDEN), "{text}");
    }

    #[test]
    fn secret_in_a_later_key_value_is_hidden() {
        let (_dir, mut db) = opened();
        searching(&mut db, "plain");
        let token = format!("ghp_{}", "Kp3".repeat(12)); // secret-scan:allow
        // The first value fills the checker's 4 KiB window on its own.
        let first = "a".repeat(5 << 10);
        let mut h = hit("tokens", "note", "plain words", "plain");
        h.key = RowKey::Pk(vec![
            aemu_core::sqlite::SqlValue::Text(first),
            aemu_core::sqlite::SqlValue::Text(token.clone()),
        ]);
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![h],
                tables_searched: 1,
                ..SearchOutcome::default()
            },
        );
        let text = drawn(&mut db);
        assert!(!text.contains(&token), "{text}");
        assert!(text.contains(SECRET_HIDDEN), "{text}");
        assert!(text.contains("plain words"), "{text}");
    }

    #[test]
    fn selecting_a_hidden_key_hit_still_opens_its_row() {
        let (_dir, mut db) = opened();
        searching(&mut db, "ghp");
        let token = format!("ghp_{}", "Qw7".repeat(12)); // secret-scan:allow
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![token_key_hit(&token)],
                tables_searched: 1,
                ..SearchOutcome::default()
            },
        );
        assert!(!drawn(&mut db).contains(&token));
        // A click on the hidden row sends the real key.
        let ctx = Context::default();
        click_text(&ctx, &mut db, SECRET_HIDDEN);
        let key = last_sent(&db, |r| match r {
            DbRequest::Locate { key, .. } => Some(key.clone()),
            _ => None,
        })
        .expect("a Locate was sent");
        assert_eq!(
            key,
            RowKey::Pk(vec![aemu_core::sqlite::SqlValue::Text(token)])
        );
    }

    #[test]
    fn sql_stop_says_why_during_a_search() {
        let (_dir, mut db) = opened();
        searching(&mut db, "note");
        db.sql_text = "SELECT 1".into();
        db.run_sql();
        // The query stays awaited (its real answer is out of date), as it
        // would while it waits behind the search.
        db.sql_wait = db.sql_wait.map(|t| t + 1_000_000);
        let text = drawn(&mut db);
        assert!(text.contains(SQL_STOP_WAITS), "{text}");
    }

    #[test]
    fn a_late_locate_after_leaving_does_not_move_the_view() {
        let (_dir, mut db) = opened();
        searching(&mut db, "note");
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![hit("notes", "title", "note 001", "note")],
                tables_searched: 2,
                ..SearchOutcome::default()
            },
        );
        db.open_hit(0);
        let ticket = db.search.locating().unwrap();
        // The user goes elsewhere before the answer.
        db.select(index_of(&db, "tags"));
        db.apply(DbResponse {
            ticket,
            reply: DbReply::Located(Ok(0)),
        });
        assert_eq!(db.selected(), Some(index_of(&db, "tags")));
        assert!(db.search.locating().is_none());
    }

    #[test]
    fn show_secret_text_is_never_saved() {
        let (_dir, mut db) = opened();
        db.search.show_secret = true;
        // The device window's kept state has no place for it, and a
        // database opened again starts hidden. This holds because the
        // Database view keeps no UI state at all: if it ever gains one
        // (`ui_state`), check here that `show_secret` stays out of it.
        let kept = format!(
            "{:?}",
            crate::panels::files::FilesView::default().ui_state()
        );
        assert!(!kept.to_lowercase().contains("secret"), "{kept}");
        let (_dir2, again) = opened();
        assert!(!again.search.show_secret);
    }

    #[test]
    fn capped_stopped_and_skipped_notes_are_small_text() {
        let (_dir, mut db) = opened();
        db.search.regex = true;
        searching(&mut db, "note");
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![hit("notes", "title", "note 001", "note")],
                tables_searched: 2,
                skipped: vec![("big\u{202e}t".into(), "took too long".into())],
                capped: true,
                stopped: true,
                timed_out: true,
            },
        );
        let ctx = Context::default();
        let mut all = vec![];
        for _ in 0..3 {
            all = sized(&ctx, &mut db);
        }
        assert_small(&all, STOPPED_NOTE);
        assert_small(&all, CAPPED_NOTE);
        assert_small(&all, TIMED_OUT_NOTE);
        assert_small(&all, "Skipped: big\\u{202e}t (took too long)");
        assert_small(&all, &scan_note());
        assert_small(&all, UNICODE_HINT);
        assert_eq!(CAPPED_NOTE, "2 000 matches shown; there are more.");
        assert_eq!(STOPPED_NOTE, "Stopped: showing what was found so far.");
        assert_eq!(TIMED_OUT_NOTE, "Took too long; stopped after 60 s.");
        assert!(scan_note().contains("64 KiB"), "{}", scan_note());
        assert!(UNICODE_HINT.contains("(?u)"));
        // Stop is off with nothing running, and says so.
        assert_small(&all, NOT_RUNNING);
    }

    #[test]
    fn a_hit_opens_its_table_at_the_row() {
        let (_dir, mut db) = opened();
        // Another table, sorted and filtered, is on show.
        db.select(index_of(&db, "notes"));
        db.settle();
        db.click_column(1);
        db.set_filter(2, FilterOp::Contains, "body");
        db.settle();
        db.select(index_of(&db, "tags"));
        db.settle();
        db.set_tab(DbTab::Search);
        db.search.text = "note 147".into();
        db.start_search();
        db.settle();
        assert_eq!(db.search.hits().len(), 1);
        db.open_hit(0);
        let (table, key) = last_sent(&db, |r| match r {
            DbRequest::Locate { table, key, .. } => Some((table.clone(), key.clone())),
            _ => None,
        })
        .expect("a Locate was sent");
        assert_eq!(table, "notes");
        assert_eq!(key, RowKey::Rowid(147));
        db.settle();
        // The table opened unsorted and unfiltered at the page with row
        // offset 146: rows 101 to 200, the 47th row selected.
        let q = last_rows(&db).expect("rows asked");
        assert_eq!(q.table, "notes");
        assert_eq!(q.offset, 100);
        assert!(q.order.is_none(), "unsorted");
        assert!(q.filters.is_empty(), "unfiltered");
        assert_eq!(db.tab(), DbTab::Rows);
        assert_eq!(db.selected(), Some(index_of(&db, "notes")));
        assert_eq!(db.page(), 1);
        assert_eq!(db.nav.selected, Some(46));
        assert_eq!(db.row_number(46), 147);
        // And its cell: the column the match was in.
        let cell = db.cell.as_ref().expect("the cell is selected");
        assert_eq!(cell.key, RowKey::Rowid(147));
        assert_eq!(cell.column, "title");
    }

    #[test]
    fn a_located_answer_selects_by_key_not_position() {
        let (_dir, mut db) = opened();
        searching(&mut db, "note");
        let mut h = hit("notes", "title", "note 150", "note");
        h.key = RowKey::Rowid(150);
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![h],
                tables_searched: 2,
                ..SearchOutcome::default()
            },
        );
        db.open_hit(0);
        let ticket = db.search.locating().expect("a Locate awaited");
        // Rows were deleted meanwhile: offset 146 now holds rowid 150.
        db.apply(DbResponse {
            ticket,
            reply: DbReply::Located(Ok(146)),
        });
        db.settle();
        assert_eq!(last_rows(&db).unwrap().offset, 100);
        // The real page has rowid 150 at position 49.
        assert_eq!(db.nav.selected, Some(49));
        assert_eq!(db.cell.as_ref().unwrap().key, RowKey::Rowid(150));
    }

    #[test]
    fn a_gone_row_says_so() {
        let (_dir, mut db) = opened();
        searching(&mut db, "note");
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![hit("notes", "title", "note 001", "note")],
                tables_searched: 2,
                ..SearchOutcome::default()
            },
        );
        db.open_hit(0);
        let ticket = db.search.locating().unwrap();
        db.apply(DbResponse {
            ticket,
            reply: DbReply::Located(Err(aemu_core::sqlite::SqlError::Other(
                "That row is no longer there.".into(),
            ))),
        });
        assert_eq!(db.tab(), DbTab::Search);
        let text = drawn(&mut db);
        assert!(text.contains("That row is no longer there."), "{text}");
    }

    #[test]
    fn hostile_excerpts_draw_plain() {
        let (_dir, mut db) = opened();
        searching(&mut db, "needle");
        answer(
            &mut db,
            SearchOutcome {
                hits: vec![hit(
                    "a\u{202e}b",
                    "c\u{1b}d",
                    "x\u{202e}y\u{7}needle\u{2066}z",
                    "needle",
                )],
                tables_searched: 1,
                ..SearchOutcome::default()
            },
        );
        let ctx = Context::default();
        let mut text = String::new();
        for _ in 0..3 {
            text = pass(&ctx, &mut db, vec![]).0;
        }
        for bad in ['\u{202e}', '\u{2066}', '\u{1b}', '\u{7}'] {
            assert!(!text.contains(bad), "{bad:?} in {text:?}");
        }
        // The table's name is written out, so it can't pass for another.
        assert!(text.contains("a\\u{202e}b"), "{text}");
        assert!(text.contains("needle"), "{text}");
    }

    #[test]
    fn a_running_search_is_not_interrupted_by_a_later_query() {
        // The worker runs requests in order: while a search is awaited, the
        // running statement may be it, and an interrupt would stop it.
        assert!(!may_interrupt(Some(5)));
        assert!(may_interrupt(None));
        let (_dir, mut db) = opened();
        searching(&mut db, "note");
        db.sql_text = "SELECT 1".into();
        db.run_sql();
        db.run_sql();
        // Neither run stopped the search: it is still awaited, not stopping.
        assert!(db.search.waiting().is_some());
        assert!(!db.search.stopping);
    }
}
