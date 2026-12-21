//! The Rows tab and the grid it shares with the SQL tab: a page of 100
//! rows with a row-number column, a header click that sorts (again:
//! descending; a third time: off), draggable column widths, NULL and BLOB
//! cells labelled, and the filter row under the column titles (one operator
//! and value per column, sent as parameters, never as SQL text). Also the
//! CSV export of what the grid shows. Every cell, name and message is
//! untrusted: made plain and capped by `aemu-sqlite`, drawn here as one
//! plain line; a title shows its column's exact name with any invisible
//! character written out (`\u{202e}`), so two columns never look the same.

use super::super::small;
use crate::panels::listnav::ListNav;
use crate::panels::table::{self, Col, Fit, Spec, TableOut, mono};
use crate::widgets::truncate;
use aemu_core::sqlite::{Cell, ColumnFilter, FilterOp, QueryResult, RowsPage, to_csv};
use aemu_core::{ToolCommand, escape_invisible, sanitize_line};
use egui::{Id, Label, RichText, ScrollArea, TextEdit, Ui};

/// Rows per page of a table.
pub const PAGE_ROWS: u32 = 100;
/// Said under Export CSV: what the CSV does to cells that look like
/// formulas.
pub const FORMULA_NOTE: &str = "Cells that start with =, +, -, @, a tab or a carriage return get a leading ' so a spreadsheet shows them as text, and cells with a quote, comma, semicolon, tab or line break are quoted so they stay one cell.";
/// Why Export CSV is off.
pub const NO_RESULT: &str = "Open a table or run a query first.";
/// Why Export CSV is off for a large result.
pub const TOO_BIG: &str = "The result is too big to export (over 64 MiB).";

/// Characters of a text cell shown in the grid.
pub(super) const CELL_CHARS: usize = 200;
/// The width a result column starts with.
const COLUMN_WIDTH: f32 = 140.0;
/// How much wider than that a column may be dragged (the grid scrolls
/// sideways, so nothing overflows the panel).
const COLUMN_GROW: f32 = 400.0;
/// The row-number column's width.
const NUMBER_WIDTH: f32 = 56.0;
/// The width of a filter's operator picker.
const FILTER_OP_WIDTH: f32 = 56.0;
/// The most characters of a column title (the cells hold 200).
const TITLE_CHARS: usize = 60;
/// The most characters a filter value may have.
const FILTER_CHARS: usize = 1_000;
/// The most characters a cell's hover shows.
pub const HOVER_CHARS: usize = 2_000;
/// Text up to this many characters fits the narrowest column: no hover.
const SHORT_CELL: usize = 12;

/// The Export CSV command for `result`: a CSV file in the exports folder
/// (the core refuses more than 64 MiB).
pub fn csv_save_command(result: &QueryResult) -> ToolCommand {
    ToolCommand::SaveText {
        stem: "query".into(),
        ext: "csv".into(),
        text: to_csv(result),
    }
}

/// One cell as the grid shows it: one plain line (line breaks and control
/// characters as visible symbols) of at most 200 characters, `NULL`, or
/// `BLOB (n bytes)`.
pub fn cell_text(cell: &Cell) -> String {
    match cell {
        Cell::Null => "NULL".into(),
        Cell::Int(n) => n.to_string(),
        Cell::Real(x) => x.to_string(),
        Cell::Text(t) => sanitize_line(&truncate(t, CELL_CHARS), false),
        Cell::Blob { len, .. } => format!("BLOB ({} bytes)", super::group_digits(*len as u64)),
    }
}

/// The text shown when the pointer rests on a cell the column may cut: the
/// cell's plain text, up to [`HOVER_CHARS`] characters. (The cell itself
/// shows its start, so nothing is only on hover.)
pub fn cell_hover(cell: &Cell) -> Option<String> {
    match cell {
        Cell::Text(t) if t.chars().nth(SHORT_CELL).is_some() => {
            Some(sanitize_line(&truncate(t, HOVER_CHARS), false))
        }
        _ => None,
    }
}

/// The name of a filter operator, as the picker shows it.
pub fn op_label(op: FilterOp) -> &'static str {
    match op {
        FilterOp::Contains => "contains",
        FilterOp::Eq => "=",
        FilterOp::Lt => "<",
        FilterOp::Gt => ">",
        FilterOp::IsNull => "IS NULL",
        FilterOp::NotNull => "IS NOT NULL",
    }
}

/// The operators, in the picker's order.
const OPS: [FilterOp; 6] = [
    FilterOp::Contains,
    FilterOp::Eq,
    FilterOp::Lt,
    FilterOp::Gt,
    FilterOp::IsNull,
    FilterOp::NotNull,
];

/// Whether `op` compares with a typed value.
fn takes_value(op: FilterOp) -> bool {
    !matches!(op, FilterOp::IsNull | FilterOp::NotNull)
}

/// "Rows 101–200 of 1 234": the rows on show of a page that starts after
/// `offset` rows, with the total when it is known; unknown, the last row
/// shown, with `+` when more follow.
pub fn page_line(offset: u64, shown: u64, total: Option<u64>, more: bool) -> String {
    if shown == 0 {
        return "No rows".into();
    }
    let first = offset + 1;
    let last = offset + shown;
    let of = match (total, more) {
        (Some(n), _) => super::group_digits(n),
        (None, true) => format!("{}+", super::group_digits(last)),
        (None, false) => super::group_digits(last),
    };
    format!(
        "Rows {}–{} of {of}",
        super::group_digits(first),
        super::group_digits(last)
    )
}

/// The rows of the selected table and how they are asked for.
#[derive(Default)]
pub(super) struct RowsState {
    /// The table's exact name.
    pub table: Option<String>,
    /// The page on show (from 0).
    pub page: u64,
    /// The column sorted by (an index into the page's columns), and
    /// whether descending.
    pub sort: Option<(usize, bool)>,
    /// That column's exact name.
    pub sort_raw: Option<String>,
    /// Each column's filter: its operator and typed value.
    pub filters: Vec<(FilterOp, String)>,
    /// The page on show.
    pub data: Option<RowsPage>,
    /// Its CSV size, measured when it arrived.
    pub csv_bytes: Option<usize>,
    /// The `Rows` request awaited.
    pub wait: Option<u64>,
}

impl std::fmt::Debug for RowsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowsState")
            .field("table_len", &self.table.as_ref().map(String::len))
            .field("page", &self.page)
            .field("sort", &self.sort)
            .field("filters", &self.filters.len())
            .field("data", &self.data)
            .finish()
    }
}

impl RowsState {
    /// A new table: first page, no sort, no filter.
    pub fn reset(&mut self, table: String) {
        *self = RowsState {
            table: Some(table),
            ..RowsState::default()
        };
    }

    /// The filters that apply, by the columns' exact names: a comparison
    /// with an empty value filters nothing.
    pub fn active_filters(&self) -> Vec<ColumnFilter> {
        let Some(data) = &self.data else {
            return Vec::new();
        };
        self.filters
            .iter()
            .zip(&data.raw_columns)
            .filter(|((op, value), _)| !takes_value(*op) || !value.is_empty())
            .map(|((op, value), column)| ColumnFilter {
                column: column.clone(),
                op: *op,
                value: if takes_value(*op) {
                    value.clone()
                } else {
                    String::new()
                },
            })
            .collect()
    }

    /// Shows `page`, measuring its CSV once; the filter row follows its
    /// columns (kept while the columns stay the same).
    pub fn show(&mut self, page: RowsPage) {
        self.csv_bytes = Some(aemu_core::sqlite::csv_len(&page.result));
        let n = page.raw_columns.len();
        let same = self
            .data
            .as_ref()
            .is_some_and(|d| d.raw_columns == page.raw_columns);
        if !same {
            self.filters = vec![(FilterOp::Contains, String::new()); n];
            if self.sort.is_some_and(|(c, _)| c >= n) {
                self.sort = None;
                self.sort_raw = None;
            }
        }
        self.data = Some(page);
    }

    /// The last request failed: the columns stay (their titles, filters and
    /// sort can still be changed), the rows go, and there is nothing to
    /// export.
    pub fn failed(&mut self) {
        if let Some(d) = self.data.as_mut() {
            d.result.rows.clear();
            d.result.truncated = false;
            d.keys.clear();
        }
        self.csv_bytes = None;
    }

    /// A click on data column `col`: sorts by it ascending, then
    /// descending, then not at all. Returns whether the order changed.
    pub fn click_column(&mut self, col: usize) -> bool {
        let Some(raw) = self.data.as_ref().and_then(|d| d.raw_columns.get(col)) else {
            return false;
        };
        let raw = raw.clone();
        self.sort = match self.sort {
            Some((c, false)) if c == col => Some((col, true)),
            Some((c, true)) if c == col => None,
            _ => Some((col, false)),
        };
        self.sort_raw = self.sort.map(|_| raw);
        self.page = 0;
        true
    }

    /// Whether a later page exists.
    pub fn more(&self) -> bool {
        self.data.as_ref().is_some_and(|d| d.result.truncated)
    }
}

/// One column's part of the filter row, under its title: the operator
/// picker and, for a comparison, the value field (as wide as the column
/// leaves). Returns whether the filter changed.
fn filter_cell(ui: &mut Ui, id: &str, col: usize, filter: &mut (FilterOp, String)) -> bool {
    let (op, value) = filter;
    let before = *op;
    ui.spacing_mut().item_spacing.x = 4.0;
    egui::ComboBox::from_id_salt(Id::unique(("db-filter-op", id, col)))
        .selected_text(op_label(*op))
        .width(FILTER_OP_WIDTH)
        .show_ui(ui, |ui| {
            for o in OPS {
                ui.selectable_value(op, o, op_label(o));
            }
        });
    let mut changed = *op != before;
    if takes_value(*op) {
        let edit = ui.add(
            TextEdit::singleline(value)
                .id(Id::unique(("db-filter-value", id, col)))
                .char_limit(FILTER_CHARS)
                .desired_width(ui.available_width().max(24.0))
                .hint_text("value"),
        );
        changed |= edit.changed();
    }
    changed
}

/// The grid of `result`: with a row-number column first when `first_row`
/// (the number of the first row) is given. Header clicks come back as
/// data-column indexes (the row-number column doesn't sort).
pub(super) struct Grid<'a> {
    pub id: &'a str,
    /// The widths are kept per salt (a table, or a query's shape).
    pub salt: String,
    pub result: &'a QueryResult,
    pub first_row: Option<u64>,
    pub sort: Option<(usize, bool)>,
    pub scroll_top: bool,
    /// The columns' exact names: the titles show them with any invisible
    /// character written out (else the result's plain names).
    pub raw_columns: Option<&'a [String]>,
    /// Each column's filter: drawn as a row under the titles.
    pub filters: Option<&'a mut Vec<(FilterOp, String)>>,
}

pub(super) struct GridOut {
    pub header_clicked: Option<usize>,
    /// A filter in the row under the titles changed.
    pub filter_changed: bool,
    /// The data cell (row, data column) clicked, and double-clicked.
    pub cell_clicked: Option<(usize, usize)>,
    pub cell_double_clicked: Option<(usize, usize)>,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "tests find where the grid drew")
    )]
    pub table: TableOut,
}

impl Grid<'_> {
    pub fn show(self, ui: &mut Ui, nav: &mut ListNav) -> GridOut {
        let result = self.result;
        let numbered = self.first_row.is_some();
        let shift = usize::from(numbered);
        let n = result.columns.len();
        let margins = 12.0 + 1.0;
        let room = (ui.available_width() - ui.spacing().scroll.allocated_width() - 2.0)
            / (n.max(1) as f32);
        let width = (room - margins).clamp(COLUMN_WIDTH, 400.0);
        let titles: Vec<String> = match self.raw_columns {
            Some(raw) if raw.len() == n => raw
                .iter()
                .map(|r| sanitize_line(&escape_invisible(r, TITLE_CHARS), false))
                .collect(),
            _ => result.columns.clone(),
        };
        let mut columns: Vec<Col<'_>> = Vec::with_capacity(n + 1);
        if numbered {
            columns.push(Col::new("#", NUMBER_WIDTH).numeric());
        }
        columns.extend(titles.iter().map(|c| Col::new(c.as_str(), width)));
        let fit = Fit {
            visible: (0..columns.len()).collect(),
            slack: COLUMN_GROW * n as f32,
        };
        let spec = Spec {
            id: Id::unique(("db-grid", self.id, &self.salt)),
            columns: &columns,
            fit: &fit,
            sort: self.sort.map(|(c, d)| (c + shift, d)),
            rows: result.rows.len(),
            keyboard: false,
            scroll_top: self.scroll_top,
            scroll_bottom: false,
            scroll_row: None,
        };
        let rows = &result.rows;
        let first = self.first_row.unwrap_or(1);
        let muted_color = crate::theme::palette_of(ui).muted;
        let id = self.id;
        let filters = self.filters;
        let mut filter_changed = false;
        let table = ScrollArea::horizontal()
            .id_salt(("db-grid-x", self.id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let hover = |row: usize, col: usize| {
                    col.checked_sub(shift)
                        .and_then(|c| rows.get(row).and_then(|r| r.get(c)))
                        .and_then(cell_hover)
                };
                let cell = |ui: &mut Ui, row: usize, col: usize| {
                    if numbered && col == 0 {
                        let number = super::group_digits(first + row as u64);
                        ui.add(Label::new(mono(number).color(muted_color)).truncate());
                        return;
                    }
                    let Some(cell) = rows.get(row).and_then(|r| r.get(col - shift)) else {
                        return;
                    };
                    let text = cell_text(cell);
                    let rich = match cell {
                        Cell::Null | Cell::Blob { .. } => mono(text).italics().color(muted_color),
                        Cell::Int(_) | Cell::Real(_) => mono(text),
                        Cell::Text(_) => RichText::new(text),
                    };
                    ui.add(Label::new(rich).truncate());
                };
                match filters {
                    None => table::show_with_hover(ui, &spec, nav, cell, hover),
                    Some(filters) => {
                        let mut row = |ui: &mut Ui, col: usize| match col.checked_sub(shift) {
                            None => {
                                ui.add(
                                    Label::new(RichText::new("Filter").small().color(muted_color))
                                        .truncate(),
                                );
                            }
                            Some(c) => {
                                if let Some(f) = filters.get_mut(c) {
                                    filter_changed |= filter_cell(ui, id, c, f);
                                }
                            }
                        };
                        table::show_with_filter_row(ui, &spec, nav, cell, hover, &mut row)
                    }
                }
            })
            .inner;
        let header_clicked = table
            .header_clicked
            .and_then(|c| c.checked_sub(shift))
            .filter(|c| *c < n);
        if let Some((row, mods)) = table.clicked {
            nav.click(row, mods);
        }
        // A cell of a data column (the row-number column picks no cell).
        let col = table
            .clicked_col
            .and_then(|c| c.checked_sub(shift))
            .filter(|c| *c < n);
        let cell_clicked = table.clicked.zip(col).map(|((row, _), c)| (row, c));
        let cell_double_clicked = table.double_clicked.zip(col);
        GridOut {
            header_clicked,
            filter_changed,
            cell_clicked,
            cell_double_clicked,
            table,
        }
    }
}

/// The CSV export line: Export CSV, and why it is off or what it does, as
/// small text.
pub(super) fn export_csv_ui(ui: &mut Ui, ready: Result<(), &'static str>) -> bool {
    let clicked = ui
        .add_enabled(ready.is_ok(), egui::Button::new("Export CSV"))
        .clicked();
    match ready {
        Err(reason) => small(ui, reason),
        Ok(()) => small(
            ui,
            &format!(
                "Saves what the grid shows to Downloads/AndroidEmulator (the notice has {}). {FORMULA_NOTE}",
                crate::widgets::REVEAL_LABEL
            ),
        ),
    }
    clicked
}
