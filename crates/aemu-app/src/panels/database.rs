//! The database browser, a sub-view of the Files tab: a device SQLite file
//! opened from the private copy the core made (`ToolCommand::PullDatabase`).
//! A table list on the left, the rows of the selected table (or of a query)
//! in a table with a pager, and an SQL section. All database work runs on
//! the copy's own worker thread (`DbWorker`); the UI only sends requests and
//! polls for answers, so it never waits for SQLite. Everything from the file
//! is plain text, already made plain and capped by `aemu-sqlite`.

use super::listnav::ListNav;
use super::table::{self, Col, Fit, Spec, mono};
use crate::widgets::{muted, truncate};
use aemu_core::sqlite::{
    Cell, DbReply, DbRequest, DbResponse, DbWorker, MAX_QUERY_ROWS, MAX_SQL_LEN, QueryResult,
    TableInfo, TableKind, csv_len, to_csv,
};
use aemu_core::{Command, MAX_SAVED_TEXT_BYTES, ToolCommand, sanitize_line};
use egui::{
    Button, CollapsingHeader, Id, Key, Label, Rect, RichText, ScrollArea, Sense, TextEdit, Ui,
    UiBuilder, pos2, vec2,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

/// Rows per page of a table.
pub const PAGE_ROWS: u32 = 100;
/// Said next to Export: what the CSV does to cells that look like formulas.
pub const FORMULA_NOTE: &str = "Cells that start with =, +, -, @, a tab or a carriage return get a leading ' so a spreadsheet shows them as text, and cells with a quote, comma, semicolon, tab or line break are quoted so they stay one cell.";

/// The hover text of Export CSV.
pub fn export_hover() -> String {
    format!(
        "Saves what the grid shows to Downloads/AndroidEmulator (the notice has {}). {FORMULA_NOTE}",
        crate::widgets::REVEAL_LABEL
    )
}
/// Said in the SQL section.
pub const READ_ONLY_NOTE: &str = "Read-only, runs on a copy";
/// Why Export is off.
pub const NO_RESULT: &str = "Open a table or run a query first.";

/// What the grid shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Showing {
    Table,
    Query,
}

/// Characters of a text cell shown in the grid.
const CELL_CHARS: usize = 200;
/// The width a result column starts with.
const COLUMN_WIDTH: f32 = 140.0;
/// How much wider than that a column may be dragged (the grid scrolls
/// sideways, so nothing overflows the panel).
const COLUMN_GROW: f32 = 400.0;

/// The Export command for `result`: a CSV file in the exports folder (the
/// core refuses more than 64 MiB).
pub fn csv_save_command(result: &QueryResult) -> ToolCommand {
    ToolCommand::SaveText {
        stem: "query".into(),
        ext: "csv".into(),
        text: to_csv(result),
    }
}

/// The text shown when the pointer rests on a cell the column may cut: the
/// cell's plain text, up to [`HOVER_CHARS`] characters.
pub fn cell_hover(cell: &Cell) -> Option<String> {
    match cell {
        Cell::Text(t) if t.chars().nth(SHORT_CELL).is_some() => {
            Some(sanitize_line(&truncate(t, HOVER_CHARS), false))
        }
        Cell::Blob { .. } => Some(cell_text(cell)),
        _ => None,
    }
}

/// The most characters a cell's hover shows.
pub const HOVER_CHARS: usize = 2_000;
/// Text up to this many characters fits the narrowest column: no hover.
const SHORT_CELL: usize = 12;

/// One cell as the grid shows it: one plain line (line breaks and control
/// characters as visible symbols), cut to 200 characters.
pub fn cell_text(cell: &Cell) -> String {
    match cell {
        Cell::Null => "NULL".into(),
        Cell::Int(n) => n.to_string(),
        Cell::Real(x) => x.to_string(),
        Cell::Text(t) => sanitize_line(&truncate(t, CELL_CHARS), false),
        Cell::Blob { len, preview } => {
            format!("<blob, {len} bytes> {}", sanitize_line(preview, false))
        }
    }
}

/// One open database.
pub struct DbView {
    /// The device path and the private copy it was opened from.
    pub remote: String,
    pub local: PathBuf,
    worker: DbWorker,
    /// The tables and views (`None` until they arrive).
    pub tables: Option<Vec<TableInfo>>,
    /// Row counts that have arrived, by table name.
    pub counts: HashMap<String, u64>,
    /// Why a table's rows couldn't be counted (plain text), by table name.
    count_errors: HashMap<String, String>,
    /// The selected table (an index into `tables`).
    pub selected: Option<usize>,
    /// The column the table is sorted by, and whether descending.
    pub order: Option<(usize, bool)>,
    /// That column's name (as the table list names it).
    order_name: Option<String>,
    /// The page on show (from 0).
    pub page: u64,
    pub sql_text: String,
    /// What the grid shows.
    pub result: Option<QueryResult>,
    /// The size of `result` as CSV, measured when it arrived.
    pub csv_bytes: Option<usize>,
    pub showing: Showing,
    /// The last ticket handed out.
    ticket: u64,
    waiting_tables: Option<u64>,
    waiting_rows: Option<u64>,
    waiting_counts: HashMap<u64, String>,
    /// The last error, plain text.
    pub error: Option<String>,
    nav: ListNav,
    scroll_top: bool,
    #[cfg(test)]
    pub last_table: Option<super::table::TableOut>,
}

impl std::fmt::Debug for DbView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbView")
            .field("remote", &self.remote)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl DbView {
    /// Opens the copy at `local` (of the device file `remote`) and asks for
    /// its tables.
    pub fn open(remote: String, local: PathBuf) -> DbView {
        let worker = DbWorker::spawn(local.clone());
        let mut db = DbView {
            remote,
            local,
            worker,
            tables: None,
            counts: HashMap::new(),
            count_errors: HashMap::new(),
            selected: None,
            order: None,
            order_name: None,
            page: 0,
            sql_text: String::new(),
            result: None,
            csv_bytes: None,
            showing: Showing::Table,
            ticket: 0,
            waiting_tables: None,
            waiting_rows: None,
            waiting_counts: HashMap::new(),
            error: None,
            nav: ListNav::default(),
            scroll_top: false,
            #[cfg(test)]
            last_table: None,
        };
        let ticket = db.next_ticket();
        db.worker.send(DbRequest::Tables { ticket });
        db.waiting_tables = Some(ticket);
        db
    }

    /// Shows `result`, measuring its CSV once (Export is decided from that
    /// every frame; the text itself is built only on a click).
    fn set_result(&mut self, result: Option<QueryResult>) {
        self.csv_bytes = result.as_ref().map(csv_len);
        self.result = result;
    }

    fn next_ticket(&mut self) -> u64 {
        self.ticket += 1;
        self.ticket
    }

    /// Takes the answers that arrived; returns whether one is still awaited.
    pub fn poll(&mut self) -> bool {
        for response in self.worker.poll() {
            self.apply(response);
        }
        self.waiting_tables.is_some()
            || self.waiting_rows.is_some()
            || !self.waiting_counts.is_empty()
    }

    /// Folds in one answer; an answer to anything but the latest request of
    /// its kind is out of date and dropped.
    pub fn apply(&mut self, response: DbResponse) {
        let ticket = response.ticket;
        match response.reply {
            DbReply::Tables(answer) if self.waiting_tables == Some(ticket) => {
                self.waiting_tables = None;
                match answer {
                    Ok(list) => {
                        let any = !list.is_empty();
                        self.tables = Some(list);
                        if any {
                            self.select_table(0);
                        }
                    }
                    Err(e) => {
                        self.tables = Some(Vec::new());
                        self.error = Some(e.to_string());
                    }
                }
            }
            DbReply::Rows(answer) if self.waiting_rows == Some(ticket) => {
                self.waiting_rows = None;
                self.scroll_top = true;
                self.nav.selected = None;
                match answer {
                    Ok(result) => {
                        self.set_result(Some(result));
                        self.error = None;
                    }
                    Err(e) => {
                        self.set_result(None);
                        self.error = Some(e.to_string());
                    }
                }
            }
            DbReply::Count(answer) => {
                if let Some(name) = self.waiting_counts.remove(&ticket) {
                    match answer {
                        Ok(n) => {
                            self.count_errors.remove(&name);
                            self.counts.insert(name, n);
                        }
                        Err(e) => {
                            self.count_errors.insert(name, e.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Shows the first page of table `i`.
    pub fn select_table(&mut self, i: usize) {
        let Some(name) = self
            .tables
            .as_ref()
            .and_then(|t| t.get(i))
            .map(|t| t.name.clone())
        else {
            return;
        };
        // A query still running is of no use any more.
        if self.query_running() {
            self.worker.cancel();
        }
        self.selected = Some(i);
        self.order = None;
        self.order_name = None;
        self.page = 0;
        self.showing = Showing::Table;
        self.set_result(None);
        let counted =
            self.counts.contains_key(&name) || self.waiting_counts.values().any(|n| *n == name);
        if !counted {
            let ticket = self.next_ticket();
            self.worker.send(DbRequest::Count {
                ticket,
                table: name.clone(),
            });
            self.waiting_counts.insert(ticket, name);
        }
        self.load_page();
    }

    /// The selected table's name.
    fn table_name(&self) -> Option<String> {
        let i = self.selected?;
        self.tables.as_ref()?.get(i).map(|t| t.name.clone())
    }

    /// Asks for the page on show of the selected table.
    fn load_page(&mut self) {
        let Some(table) = self.table_name() else {
            return;
        };
        let ticket = self.next_ticket();
        let order = self
            .order_name
            .clone()
            .zip(self.order.map(|(_, descending)| descending));
        self.worker.send(DbRequest::Page {
            ticket,
            table,
            order,
            offset: self.page * u64::from(PAGE_ROWS),
            limit: PAGE_ROWS,
        });
        self.waiting_rows = Some(ticket);
        self.error = None;
    }

    /// A click on a column's title: sorts by it, or turns the order round.
    /// A query result isn't sorted (its SQL says the order).
    pub fn click_column(&mut self, col: usize) {
        if self.showing != Showing::Table {
            return;
        }
        let Some(name) = self.result.as_ref().and_then(|r| r.columns.get(col)) else {
            return;
        };
        self.order_name = Some(name.clone());
        self.order = match self.order {
            Some((c, descending)) if c == col => Some((col, !descending)),
            _ => Some((col, false)),
        };
        self.page = 0;
        self.load_page();
    }

    /// Whether a next page of the table exists (and nothing is loading).
    fn has_next_page(&self) -> bool {
        self.showing == Showing::Table
            && self.waiting_rows.is_none()
            && self.result.as_ref().is_some_and(|r| r.truncated)
    }

    fn has_prev_page(&self) -> bool {
        self.showing == Showing::Table && self.waiting_rows.is_none() && self.page > 0
    }

    pub fn next_page(&mut self) {
        if self.has_next_page() {
            self.page += 1;
            self.load_page();
        }
    }

    pub fn prev_page(&mut self) {
        if self.has_prev_page() {
            self.page -= 1;
            self.load_page();
        }
    }

    /// Runs the SQL text (one read-only statement; the worker refuses the
    /// rest).
    pub fn run_sql(&mut self) {
        let sql = self.sql_text.trim().to_owned();
        if sql.is_empty() {
            return;
        }
        if self.query_running() {
            self.worker.cancel();
        }
        let ticket = self.next_ticket();
        self.worker.send(DbRequest::Query { ticket, sql });
        self.waiting_rows = Some(ticket);
        self.showing = Showing::Query;
        self.set_result(None);
        self.error = None;
        self.order = None;
        self.order_name = None;
    }

    /// Stops the running query.
    pub fn stop(&mut self) {
        if self.query_running() {
            self.worker.cancel();
        }
    }

    pub fn query_running(&self) -> bool {
        self.showing == Showing::Query && self.waiting_rows.is_some()
    }

    /// Whether Export may be pressed, or why not. Cheap: it reads the size
    /// measured when the result arrived and builds nothing.
    pub fn export_ready(&self) -> Result<(), &'static str> {
        match (&self.result, self.csv_bytes) {
            (Some(_), Some(n)) if n > MAX_SAVED_TEXT_BYTES => {
                Err("The result is too big to export (over 64 MiB).")
            }
            (Some(_), Some(_)) => Ok(()),
            _ => Err(NO_RESULT),
        }
    }

    /// The Export command (the CSV is built here, on a click), or why there
    /// is none.
    pub fn export_command(&self) -> Result<ToolCommand, &'static str> {
        self.export_ready()?;
        self.result.as_ref().map(csv_save_command).ok_or(NO_RESULT)
    }

    /// What the table list shows beside `table`: its row count, `?` with
    /// the reason when it couldn't be counted, or nothing yet.
    pub fn count_text(&self, table: &str) -> (String, Option<String>) {
        if let Some(n) = self.counts.get(table) {
            (n.to_string(), None)
        } else if let Some(e) = self.count_errors.get(table) {
            ("?".into(), Some(format!("Couldn't count the rows: {e}")))
        } else {
            (String::new(), None)
        }
    }

    /// Draws the browser; returns whether the user went back.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) -> bool {
        if self.poll() {
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
        let mut back = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Back").clicked() {
                back = true;
            }
            ui.add(
                Label::new(
                    RichText::new(sanitize_line(&truncate(&self.remote, 80), false)).strong(),
                )
                .truncate(),
            );
        });
        CollapsingHeader::new("SQL")
            .id_salt(("db-sql", id))
            .show(ui, |ui| self.sql_section(ui));
        if let Some(e) = &self.error {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.add(Label::new(RichText::new(sanitize_line(e, false)).color(color)).wrap());
        }
        // The table list on the left; the grid and its bar on the right.
        let full = ui.available_rect_before_wrap();
        let list_width = (full.width() * 0.3).clamp(90.0, 180.0);
        let list_rect = Rect::from_min_max(full.min, pos2(full.min.x + list_width, full.max.y));
        let right = Rect::from_min_max(pos2(list_rect.max.x + 8.0, full.min.y), full.max);
        let line = ui.spacing().interact_size.y;
        let bar_height = 2.0 * line + ui.spacing().item_spacing.y + 6.0;
        let grid_rect = Rect::from_min_max(
            right.min,
            pos2(
                right.max.x,
                (right.max.y - bar_height).max(right.min.y + 40.0),
            ),
        );
        let bar_rect = Rect::from_min_max(pos2(right.min.x, grid_rect.max.y + 4.0), right.max);
        let mut list_ui = ui.new_child(UiBuilder::new().max_rect(list_rect));
        self.table_list(&mut list_ui, id);
        let mut grid_ui = ui.new_child(UiBuilder::new().max_rect(grid_rect));
        self.grid(&mut grid_ui, id);
        let mut bar_ui = ui.new_child(UiBuilder::new().max_rect(bar_rect));
        self.bar(&mut bar_ui, id, out);
        ui.allocate_rect(full, Sense::hover());
        back
    }

    /// The single-line editor, Run and Stop, and the read-only note.
    fn sql_section(&mut self, ui: &mut Ui) {
        let running = self.query_running();
        let mut run = false;
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 120.0).max(80.0);
            let edit = ui.add(
                TextEdit::singleline(&mut self.sql_text)
                    .hint_text("SELECT * FROM …")
                    .char_limit(MAX_SQL_LEN)
                    .desired_width(width),
            );
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let can_run = !self.sql_text.trim().is_empty();
            let button = ui
                .add_enabled(can_run && !running, Button::new("Run"))
                .on_disabled_hover_text(if running {
                    "A query is running."
                } else {
                    "Type a SELECT statement first."
                });
            run = button.clicked() || (enter && can_run && !running);
            if ui
                .add_enabled(running, Button::new("Stop"))
                .on_disabled_hover_text("No query is running.")
                .clicked()
            {
                self.stop();
            }
        });
        muted(ui, READ_ONLY_NOTE);
        if run {
            self.run_sql();
        }
    }

    /// The tables and views, with their row counts once known.
    fn table_list(&mut self, ui: &mut Ui, id: &str) {
        let Some(tables) = &self.tables else {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Reading the tables…");
            });
            return;
        };
        if tables.is_empty() {
            muted(ui, "No tables");
            return;
        }
        let mut clicked = None;
        let row_height = ui.spacing().interact_size.y;
        let width = ui.available_width();
        ScrollArea::vertical()
            .id_salt(("db-tables", id))
            .auto_shrink([false, false])
            .show_rows(ui, row_height, tables.len(), |ui, rows| {
                for i in rows {
                    let t = &tables[i];
                    let mut name = truncate(&t.name, 60);
                    if t.kind == TableKind::View {
                        name.push_str(" (view)");
                    }
                    let (count, why) = self.count_text(&t.name);
                    let button = Button::selectable(self.selected == Some(i), name)
                        .right_text(RichText::new(count).weak())
                        .truncate()
                        .min_size(vec2(width, row_height));
                    let mut response = ui.add(button);
                    if let Some(why) = why {
                        response = response.on_hover_text(why);
                    }
                    if response.clicked() {
                        clicked = Some(i);
                    }
                }
            });
        if let Some(i) = clicked {
            self.select_table(i);
        }
    }

    /// The rows on show, in the shared table (it scrolls sideways when the
    /// columns are wider than the room).
    fn grid(&mut self, ui: &mut Ui, id: &str) {
        let Some(result) = &self.result else {
            if self.waiting_rows.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(
                        ui,
                        if self.showing == Showing::Query {
                            "Running the query…"
                        } else {
                            "Reading the rows…"
                        },
                    );
                });
            }
            return;
        };
        if result.columns.is_empty() {
            muted(ui, "No columns");
            return;
        }
        let n = result.columns.len();
        let margins = 12.0 + 1.0;
        let room = (ui.available_width() - ui.spacing().scroll.allocated_width() - 2.0) / n as f32;
        let width = (room - margins).clamp(COLUMN_WIDTH, 400.0);
        let columns: Vec<Col<'_>> = result
            .columns
            .iter()
            .map(|c| Col::new(c.as_str(), width))
            .collect();
        let fit = Fit {
            visible: (0..n).collect(),
            slack: COLUMN_GROW * n as f32,
        };
        let sort = match self.showing {
            Showing::Table => self.order,
            Showing::Query => None,
        };
        // The grid's widths are kept per table or query.
        let salt = match self.showing {
            Showing::Table => self.table_name().unwrap_or_default(),
            Showing::Query => format!("query-{n}"),
        };
        let spec = Spec {
            id: Id::unique(("db-grid", id, salt)),
            columns: &columns,
            fit: &fit,
            sort,
            rows: result.rows.len(),
            keyboard: false,
            scroll_top: std::mem::take(&mut self.scroll_top),
            scroll_bottom: false,
            scroll_row: None,
        };
        let rows = &result.rows;
        let muted_color = crate::theme::palette_of(ui).muted;
        let mut nav = std::mem::take(&mut self.nav);
        let out = ScrollArea::horizontal()
            .id_salt(("db-grid-x", id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let hover = |row: usize, col: usize| {
                    rows.get(row).and_then(|r| r.get(col)).and_then(cell_hover)
                };
                table::show_with_hover(
                    ui,
                    &spec,
                    &mut nav,
                    |ui, row, col| {
                        let Some(cell) = rows.get(row).and_then(|r| r.get(col)) else {
                            return;
                        };
                        let text = cell_text(cell);
                        let rich = match cell {
                            Cell::Null | Cell::Blob { .. } => {
                                mono(text).italics().color(muted_color)
                            }
                            Cell::Int(_) | Cell::Real(_) => mono(text),
                            Cell::Text(_) => RichText::new(text),
                        };
                        ui.add(Label::new(rich).truncate());
                    },
                    hover,
                )
            })
            .inner;
        if let Some((row, _)) = out.clicked {
            // Selects only: the device screen keeps the keyboard.
            nav.selected = Some(row);
        }
        self.nav = nav;
        if let Some(col) = out.header_clicked {
            self.click_column(col);
        }
        #[cfg(test)]
        {
            self.last_table = Some(out);
        }
    }

    /// The pager and Export, under the grid.
    fn bar(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        ui.horizontal_wrapped(|ui| {
            if self.showing == Showing::Table && self.selected.is_some() {
                if ui
                    .add_enabled(self.has_prev_page(), Button::new("Previous"))
                    .on_hover_text("The previous page of rows")
                    .clicked()
                {
                    self.prev_page();
                }
                if ui
                    .add_enabled(self.has_next_page(), Button::new("Next"))
                    .on_hover_text("The next page of rows")
                    .clicked()
                {
                    self.next_page();
                }
            }
            if self.waiting_rows.is_some() {
                ui.spinner();
            }
            if let Some(text) = self.rows_text() {
                muted(ui, text);
            }
        });
        let ready = self.export_ready();
        let response = ui
            .add_enabled(ready.is_ok(), Button::new("Export CSV"))
            .on_hover_text(export_hover());
        let response = match ready {
            Err(reason) => response.on_disabled_hover_text(reason),
            Ok(()) => response,
        };
        if response.clicked()
            && let Ok(cmd) = self.export_command()
        {
            out.push(Command::Tool {
                id: id.to_string(),
                cmd,
            });
        }
    }

    /// "Rows 101–200 of 250" for a table page, "3 rows" for a query.
    fn rows_text(&self) -> Option<String> {
        let result = self.result.as_ref()?;
        let shown = result.rows.len() as u64;
        Some(match self.showing {
            Showing::Table => {
                let first = self.page * u64::from(PAGE_ROWS) + 1;
                let total = self
                    .table_name()
                    .and_then(|t| self.counts.get(&t))
                    .map(|n| format!(" of {n}"))
                    .unwrap_or_default();
                if shown == 0 {
                    "No rows".to_string()
                } else {
                    format!("Rows {first}–{}{total}", first + shown - 1)
                }
            }
            Showing::Query if result.truncated => format!(
                "{shown} rows (stopped at a limit: at most {MAX_QUERY_ROWS} rows and 32 MiB)"
            ),
            Showing::Query if shown == 1 => "1 row".to_string(),
            Showing::Query => format!("{shown} rows"),
        })
    }
}

#[cfg(test)]
impl DbView {
    /// Waits until every answer asked for has arrived.
    pub fn settle(&mut self) {
        let start = std::time::Instant::now();
        while self.poll() {
            assert!(start.elapsed().as_secs() < 20, "the answers never came");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::FilesView;
    use crate::panels::table::testing::{click_at, input};
    use aemu_core::sqlite::{DbReply, SqlError};

    /// The sample database (notes: 250 rows, tags: 3, the view recent) in a
    /// folder of its own.
    fn sample() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.db");
        std::fs::write(&path, include_bytes!("testdata/sample.db")).unwrap();
        (dir, path)
    }

    fn opened() -> (tempfile::TempDir, DbView) {
        let (dir, path) = sample();
        let mut db = DbView::open("/data/data/com.x/databases/sample.db".into(), path);
        db.settle();
        (dir, db)
    }

    fn names(db: &DbView) -> Vec<String> {
        db.tables.iter().flatten().map(|t| t.name.clone()).collect()
    }

    fn column(db: &DbView, name: &str) -> Vec<String> {
        let r = db.result.as_ref().expect("a result");
        let i = r.columns.iter().position(|c| c == name).expect("column");
        r.rows.iter().map(|row| cell_text(&row[i])).collect()
    }

    fn pass(
        ctx: &egui::Context,
        db: &mut DbView,
        events: Vec<egui::Event>,
    ) -> (bool, Vec<Command>) {
        let mut out = vec![];
        let mut back = false;
        let mut output = ctx.run_ui(input((700.0, 600.0), events), |ui| {
            back = db.ui(ui, "d", &mut out);
        });
        output.textures_delta.clear();
        (back, out)
    }

    /// The table list's rows are drawn as far apart as `show_rows` counts
    /// them, so the list ends at the bottom when scrolled to the end.
    #[test]
    fn table_rows_are_drawn_as_tall_as_the_list_counts_them() {
        let (_dir, mut db) = opened();
        let ctx = egui::Context::default();
        let mut want = 0.0;
        let mut o = ctx.run_ui(input((700.0, 600.0), vec![]), |ui| {
            want = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
            db.table_list(ui, "d");
        });
        o.textures_delta.clear();
        let names: Vec<String> = db
            .tables
            .iter()
            .flatten()
            .map(|t| match t.kind {
                TableKind::View => format!("{} (view)", t.name),
                _ => t.name.clone(),
            })
            .collect();
        let step = crate::panels::lines::row_step(&o.shapes, [&names[0], &names[2]], [0, 2]);
        assert!(
            (step - want).abs() < 0.5,
            "rows {step} apart, counted {want}"
        );
    }

    #[test]
    fn table_list_and_first_page_load_on_open() {
        let (_dir, db) = opened();
        let mut list = names(&db);
        list.sort();
        assert_eq!(list, ["notes", "recent", "tags"]);
        let first = db.selected.expect("a table is selected");
        let table = &db.tables.as_ref().unwrap()[first];
        assert_eq!(db.showing, Showing::Table);
        let r = db.result.as_ref().expect("its first page");
        assert_eq!(r.columns.len(), table.columns.len());
        let count = db
            .counts
            .get(&table.name)
            .copied()
            .expect("its rows were counted");
        assert_eq!(r.rows.len() as u64, count.min(u64::from(PAGE_ROWS)));
        assert_eq!(db.error, None);
    }

    #[test]
    fn pages_move_through_the_table() {
        let (_dir, mut db) = opened();
        let notes = names(&db).iter().position(|n| n == "notes").unwrap();
        db.select_table(notes);
        db.settle();
        assert_eq!(db.counts.get("notes"), Some(&250));
        assert_eq!(column(&db, "id").first().map(String::as_str), Some("1"));
        assert!(db.result.as_ref().unwrap().truncated, "more pages follow");
        db.next_page();
        db.settle();
        assert_eq!(db.page, 1);
        assert_eq!(column(&db, "id").first().map(String::as_str), Some("101"));
        db.next_page();
        db.settle();
        assert_eq!(db.result.as_ref().unwrap().rows.len(), 50);
        assert!(!db.result.as_ref().unwrap().truncated);
        // No page after the last one.
        db.next_page();
        assert_eq!(db.page, 2);
        db.prev_page();
        db.settle();
        assert_eq!(db.page, 1);
    }

    #[test]
    fn clicking_a_header_sorts_and_reloads_the_page() {
        let (_dir, mut db) = opened();
        let notes = names(&db).iter().position(|n| n == "notes").unwrap();
        db.select_table(notes);
        db.settle();
        db.next_page();
        db.settle();
        let ctx = egui::Context::default();
        for _ in 0..3 {
            pass(&ctx, &mut db, vec![]);
        }
        let title = db
            .result
            .as_ref()
            .unwrap()
            .columns
            .iter()
            .position(|c| c == "title")
            .unwrap();
        let header = db.last_table.as_ref().expect("the grid").header[title];
        assert!(header.is_positive(), "the title column is drawn");
        let [press, release] = click_at(header.center());
        pass(&ctx, &mut db, press);
        pass(&ctx, &mut db, release);
        assert_eq!(db.order, Some((title, false)));
        assert_eq!(db.page, 0, "a new sort starts at the first page");
        db.settle();
        // '=' sorts before letters.
        assert_eq!(column(&db, "title")[0], "=HYPERLINK(\"x\")");
        db.click_column(title);
        db.settle();
        assert_eq!(db.order, Some((title, true)));
        assert_eq!(column(&db, "title")[0], "note 250");
    }

    /// A long value can be read where it is: resting on its cell shows it.
    #[test]
    fn resting_on_a_long_cell_shows_its_text() {
        let (_dir, mut db) = opened();
        let long = format!("{}\u{202e}end", "word ".repeat(100));
        let r = db.result.as_mut().unwrap();
        let (row, col) = (0, 1);
        r.rows[row][col] = Cell::Text(long.clone());
        let ctx = egui::Context::default();
        for _ in 0..3 {
            pass(&ctx, &mut db, vec![]);
        }
        let rect = db
            .last_table
            .as_ref()
            .unwrap()
            .cells
            .iter()
            .find(|(r, c, _)| (*r, *c) == (row, col))
            .map(|(_, _, rect)| *rect)
            .expect("the cell is drawn");
        pass(
            &ctx,
            &mut db,
            vec![egui::Event::PointerMoved(rect.center())],
        );
        pass(&ctx, &mut db, vec![]);
        let tip = db
            .last_table
            .as_ref()
            .unwrap()
            .tip
            .clone()
            .expect("a hover");
        assert!(tip.chars().count() > CELL_CHARS, "the whole value");
        assert!(!tip.contains('\u{202e}'), "plain text: {tip:?}");
        assert!(tip.ends_with("end"));
    }

    #[test]
    fn the_grid_fits_a_narrow_panel_and_scrolls_sideways() {
        let (_dir, mut db) = opened();
        let ctx = egui::Context::default();
        let width = 330.0;
        for _ in 0..3 {
            let mut output = ctx.run_ui(input((width, 600.0), vec![]), |ui| {
                db.ui(ui, "d", &mut vec![]);
            });
            output.textures_delta.clear();
        }
        let grid = db.last_table.as_ref().expect("the grid");
        // Every column is there (none is left out), the first one starts
        // right of the table list and inside the panel; the rest scroll.
        assert_eq!(
            grid.visible.len(),
            db.result.as_ref().unwrap().columns.len()
        );
        let first = grid.header[0];
        assert!(first.min.x >= 90.0 && first.min.x < width, "{first:?}");
        assert!(
            grid.cells
                .iter()
                .all(|(_, _, r)| r.min.y >= first.max.y - 1.0)
        );
    }

    #[test]
    fn sql_runs_and_its_result_replaces_the_table() {
        let (_dir, mut db) = opened();
        db.sql_text = "SELECT tag FROM tags ORDER BY tag".into();
        db.run_sql();
        assert!(db.query_running());
        db.settle();
        assert!(!db.query_running());
        assert_eq!(db.showing, Showing::Query);
        assert_eq!(column(&db, "tag"), ["home", "work", "zeta"]);
        // An empty text runs nothing.
        db.sql_text = "   ".into();
        db.run_sql();
        assert!(!db.query_running());
    }

    #[test]
    fn sql_errors_show_as_plain_text() {
        let (_dir, mut db) = opened();
        db.sql_text = "SELEC 1".into();
        db.run_sql();
        db.settle();
        let e = db.error.clone().expect("an error");
        assert!(e.contains("syntax error"), "{e}");
        assert!(db.result.is_none(), "no result to export");
        // A name with control characters comes back plain.
        db.sql_text = "SELECT * FROM \"a\u{1b}[31m\nb\"".into();
        db.run_sql();
        db.settle();
        let e = db.error.clone().expect("an error");
        assert!(e.contains("no such table"), "{e}");
        assert!(!e.chars().any(|c| c.is_control()), "{e:?}");
        // Writes are refused, not run.
        db.sql_text = "DELETE FROM notes".into();
        db.run_sql();
        db.settle();
        assert!(db.error.is_some());
        let ctx = egui::Context::default();
        pass(&ctx, &mut db, vec![]);
    }

    #[test]
    fn a_stale_ticket_response_is_ignored() {
        let (_dir, mut db) = opened();
        let list = names(&db);
        let notes = list.iter().position(|n| n == "notes").unwrap();
        let tags = list.iter().position(|n| n == "tags").unwrap();
        // Two tables in a row: the first one's page comes first and is old.
        db.select_table(notes);
        db.select_table(tags);
        db.settle();
        assert_eq!(db.result.as_ref().unwrap().columns, ["tag", "note_id"]);
        // An answer for a ticket nobody waits for changes nothing.
        let before = db.result.clone();
        db.apply(DbResponse {
            ticket: 0,
            reply: DbReply::Rows(Ok(QueryResult {
                columns: vec!["forged".into()],
                rows: vec![],
                truncated: false,
            })),
        });
        db.apply(DbResponse {
            ticket: 999_999,
            reply: DbReply::Count(Ok(7)),
        });
        assert_eq!(db.result, before);
        assert_eq!(db.counts.get("tags"), Some(&3));
    }

    #[test]
    fn export_is_enabled_only_with_a_result_and_states_the_formula_note() {
        let (_dir, path) = sample();
        let mut db = DbView::open("/x/sample.db".into(), path);
        assert_eq!(db.export_command().err(), Some(NO_RESULT));
        db.settle();
        db.sql_text = "SELECT title FROM notes WHERE id IN (6, 7) ORDER BY id".into();
        db.run_sql();
        db.settle();
        let Ok(ToolCommand::SaveText { stem, ext, text }) = db.export_command() else {
            panic!("expected SaveText");
        };
        assert_eq!((stem.as_str(), ext.as_str()), ("query", "csv"));
        assert_eq!(text, "title\r\nnote 006\r\n\"'=HYPERLINK(\"\"x\"\")\"\r\n");
        // Every neutralised start and every quoted character is named.
        for s in [
            "=",
            "+",
            "-",
            "@",
            "tab",
            "carriage return",
            "semicolon",
            "comma",
        ] {
            assert!(FORMULA_NOTE.contains(s), "{s}: {FORMULA_NOTE}");
        }
        // An error leaves nothing to export.
        db.sql_text = "nonsense".into();
        db.run_sql();
        db.settle();
        assert!(db.export_command().is_err());
        assert!(db.export_ready().is_err());
    }

    #[test]
    fn the_export_size_is_measured_once_when_a_result_arrives() {
        let (_dir, path) = sample();
        let mut db = DbView::open("/x/sample.db".into(), path);
        assert_eq!(db.csv_bytes, None, "nothing has arrived yet");
        db.settle();
        db.sql_text = "SELECT * FROM notes".into();
        db.run_sql();
        db.settle();
        let result = db.result.clone().expect("a result");
        assert_eq!(db.csv_bytes, Some(to_csv(&result).len()));
        assert_eq!(db.export_ready(), Ok(()));
        // Over the limit: Export is off, and says why, without building it.
        db.csv_bytes = Some(MAX_SAVED_TEXT_BYTES + 1);
        assert!(db.export_ready().is_err());
        assert!(db.export_command().is_err());
        // A new page measures again; going back to the list forgets it.
        db.select_table(0);
        assert_eq!(db.csv_bytes, None);
        db.settle();
        assert!(db.csv_bytes.is_some());
    }

    #[test]
    fn a_count_that_fails_says_so_beside_the_table() {
        let (_dir, mut db) = opened();
        db.waiting_counts.insert(4242, "tags".into());
        db.counts.remove("tags");
        db.apply(DbResponse {
            ticket: 4242,
            reply: DbReply::Count(Err(SqlError::Timeout)),
        });
        assert_eq!(db.counts.get("tags"), None);
        let (text, why) = db.count_text("tags");
        assert_eq!(text, "?");
        assert!(why.is_some_and(|w| w.contains("took too long")));
        // A known count shows plainly.
        db.counts.insert("notes".into(), 250);
        assert_eq!(db.count_text("notes"), ("250".to_string(), None));
        assert_eq!(db.count_text("unknown"), (String::new(), None));
    }

    #[test]
    fn the_export_hover_names_this_systems_file_manager() {
        let hover = export_hover();
        assert!(hover.contains(crate::widgets::REVEAL_LABEL), "{hover}");
        assert!(hover.contains(FORMULA_NOTE));
    }

    #[test]
    fn cells_are_one_plain_line() {
        assert_eq!(cell_text(&Cell::Null), "NULL");
        assert_eq!(cell_text(&Cell::Int(-3)), "-3");
        assert_eq!(cell_text(&Cell::Real(1.5)), "1.5");
        let t = cell_text(&Cell::Text("a\nb\u{1b}[31m".into()));
        assert!(!t.chars().any(|c| c.is_control()), "{t:?}");
        let b = cell_text(&Cell::Blob {
            len: 3,
            preview: "616263".into(),
        });
        assert!(b.contains("3 bytes") && b.contains("616263"), "{b}");
    }

    #[test]
    fn closing_the_viewer_drops_the_worker() {
        let (_dir, path) = sample();
        let mut files = FilesView::default();
        let mut out = vec![];
        files.open_database("d", "/sdcard/sample.db".into(), &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: ToolCommand::PullDatabase(p), .. }] if p == "/sdcard/sample.db"
        ));
        files.database_copied("/sdcard/sample.db", path.clone());
        assert!(files.database.is_some());
        let mut out = vec![];
        files.close_database("d", &mut out);
        assert!(files.database.is_none(), "the view and its worker are gone");
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: ToolCommand::CloseDatabase(p), .. }] if *p == path
        ));
    }

    #[test]
    fn open_as_database_in_the_viewer_copies_opens_and_returns_to_the_viewer() {
        let (_dir, path) = sample();
        let mut t = crate::panels::Tools::default();
        let mut out = vec![];
        t.files.open_found("d", "/sdcard/sample.db", &mut out);
        t.files
            .viewer_content(crate::panels::viewer::FileContentParts {
                path: "/sdcard/sample.db".into(),
                facts: aemu_core::FileFacts::default(),
                bytes: include_bytes!("testdata/sample.db").to_vec(),
                truncated: false,
                sha256: None,
            });
        let viewer = t.files.viewer.as_mut().unwrap();
        viewer.settle();
        viewer.open_as_database();
        let ctx = egui::Context::default();
        let mut pick = None;
        let mut draw = |t: &mut crate::panels::Tools| {
            let mut out = vec![];
            let busy = t.busy.clone();
            let mut output = ctx.run_ui(input((700.0, 600.0), vec![]), |ui| {
                t.files.ui(
                    ui,
                    "d",
                    aemu_core::DeviceKind::Research,
                    &busy,
                    &mut pick,
                    &mut out,
                );
            });
            output.textures_delta.clear();
            out
        };
        let out = draw(&mut t);
        assert!(out.iter().any(|c| matches!(
            c,
            Command::Tool { cmd: ToolCommand::PullDatabase(p), .. } if p == "/sdcard/sample.db"
        )));
        // The copy runs as a transfer (the strip shows it, with Cancel).
        let key = ToolCommand::PullDatabase("/sdcard/sample.db".into())
            .action_key()
            .unwrap();
        t.busy.start(key.clone());
        assert!(t.busy.transfer().is_some());
        draw(&mut t);
        assert_eq!(t.files.database_waiting(), Some("/sdcard/sample.db"));
        t.apply(aemu_core::ToolUpdate::DatabaseCopy {
            remote: "/sdcard/sample.db".into(),
            local: path.clone(),
        });
        t.apply(aemu_core::ToolUpdate::ActionEnded(key));
        let db = t.files.database.as_mut().expect("the browser opened");
        db.settle();
        draw(&mut t);
        assert!(t.files.database.is_some());
        t.files.close_database("d", &mut vec![]);
        assert!(t.files.viewer.is_some(), "Back returns to the viewer");
    }

    #[test]
    fn a_copy_nobody_waits_for_is_closed_again() {
        let (_dir, path) = sample();
        let mut files = FilesView::default();
        let mut out = vec![];
        files.open_database("d", "/sdcard/a.db".into(), &mut out);
        files.database_copied("/sdcard/other.db", path.clone());
        assert!(files.database.is_none());
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut pick = None;
        let busy = crate::panels::Busy::default();
        let mut output = ctx.run_ui(input((700.0, 600.0), vec![]), |ui| {
            files.ui(
                ui,
                "d",
                aemu_core::DeviceKind::Research,
                &busy,
                &mut pick,
                &mut out,
            );
        });
        output.textures_delta.clear();
        assert!(out.iter().any(|c| matches!(
            c,
            Command::Tool { cmd: ToolCommand::CloseDatabase(p), .. } if *p == path
        )));
    }

    #[test]
    fn a_copy_that_ends_without_arriving_stops_the_wait() {
        let mut files = FilesView::default();
        let mut out = vec![];
        files.open_database("d", "/sdcard/a.db".into(), &mut out);
        let ctx = egui::Context::default();
        let mut pick = None;
        let mut busy = crate::panels::Busy::default();
        busy.start("open-db:/sdcard/a.db".into());
        let mut draw = |files: &mut FilesView, busy: &crate::panels::Busy| {
            let mut out = vec![];
            let mut output = ctx.run_ui(input((700.0, 600.0), vec![]), |ui| {
                files.ui(
                    ui,
                    "d",
                    aemu_core::DeviceKind::Research,
                    busy,
                    &mut pick,
                    &mut out,
                );
            });
            output.textures_delta.clear();
        };
        draw(&mut files, &busy);
        assert_eq!(files.database_waiting(), Some("/sdcard/a.db"));
        // The copy failed or was cancelled: its action ended.
        busy.end("open-db:/sdcard/a.db");
        draw(&mut files, &busy);
        assert_eq!(files.database_waiting(), None);
    }
}
