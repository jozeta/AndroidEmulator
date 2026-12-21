//! The Database view: a SQLite file of the device, opened in the viewer
//! from the private copy the core made (`ToolCommand::PullDatabase`). A
//! sidebar of tables, views, indexes and triggers; the tabs Rows (paged,
//! sorted, filtered), Structure, Info and SQL; Export CSV and Export
//! database…. All database work runs on the copy's own worker thread
//! (`DbWorker`): the view only sends requests and polls for answers, so it
//! never waits for SQLite.
//!
//! Tables and columns are named to the worker by their exact names
//! (`SchemaObject::raw`, `RowsPage::raw_columns`), never by the plain names
//! shown, which can look the same for two of them. Everything from the
//! file is untrusted: already made plain and capped by `aemu-sqlite`, and
//! drawn as plain text; nothing is only on hover. `Debug` shows lengths.

mod cell;
mod changes;
mod editgate;
mod info;
mod rows;
pub(crate) mod savedlg;
mod search;
mod sidebar;
mod sql;
mod structure;
#[cfg(test)]
mod tests;

pub use changes::ChangeLog;
pub use editgate::EditState;
pub use rows::{PAGE_ROWS, page_line};
#[cfg(test)]
pub use savedlg::SaveStage;
pub use savedlg::untaken_answer;

use self::cell::{AddForm, CellDetail, CellEditor, DeleteAsk, FileFor};
use self::rows::{Grid, RowsState, TOO_BIG, csv_save_command};
use super::small;
use crate::panels::listnav::ListNav;
use crate::pickers::Pick;
use aemu_core::sqlite::{
    CheckResult, DbInfo, DbReply, DbRequest, DbResponse, DbWorker, ObjectKind, QueryResult,
    RowsQuery, SchemaObject, SqlOutcome, TableStructure, copy_state_unknown, leading_keyword,
};
use aemu_core::{
    Command, DbEditCopy, DbOwner, MAX_SAVED_TEXT_BYTES, ToolCommand, db_edit_block, db_owner,
    sanitize_line,
};
use egui::{Button, Label, Rect, RichText, Sense, Ui, UiBuilder, pos2};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Files up to this size have every table counted when they open
/// (decision 14); above it each table has a Count button, and the selected
/// table is counted when it opens.
pub const AUTO_COUNT_MAX: u64 = 16 << 20;
/// How long the filter row waits after the last keystroke before it reads
/// the page again (one read per pause, not one per key).
pub const FILTER_DEBOUNCE: Duration = Duration::from_millis(300);
/// Said in the SQL tab while browsing.
pub const READ_ONLY_NOTE: &str = "Read-only: runs on a copy.";
/// The viewer's note on a database too large to copy.
pub const OVER_CAP_NOTE: &str = "Databases over 256 MiB open as hex only.";
/// The viewer's note on a file named like a database that isn't SQLite.
pub const NOT_PLAIN_NOTE: &str = "Not a plain SQLite database (it may be encrypted); shown as hex.";
/// The viewer's note when the copy ended without arriving.
pub const COPY_FAILED: &str = "The database couldn't be copied (the notice says why).";

/// `n` with a space between groups of three digits.
pub fn group_digits(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// The folder an Export database snapshot is written to: the copy's own
/// folder (`<dir>` of a browse copy `<dir>/<name>`, and of an edit copy
/// `<dir>/work/<name>`), which the core publishes from.
pub fn snapshot_dir(local: &Path) -> PathBuf {
    let parent = local.parent().unwrap_or(local);
    match (parent.file_name(), parent.parent()) {
        (Some(name), Some(up)) if name == "work" => up.to_path_buf(),
        _ => parent.to_path_buf(),
    }
}

/// The tabs of the Database view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbTab {
    Rows,
    Structure,
    Info,
    Sql,
    Search,
}

impl DbTab {
    fn label(self) -> &'static str {
        match self {
            DbTab::Rows => "Rows",
            DbTab::Structure => "Structure",
            DbTab::Info => "Info",
            DbTab::Sql => "SQL",
            DbTab::Search => "Search all tables",
        }
    }
}

/// Whether the object's rows can be paged (a table or a view).
fn has_rows(kind: ObjectKind) -> bool {
    matches!(
        kind,
        ObjectKind::Table | ObjectKind::WithoutRowid | ObjectKind::Virtual | ObjectKind::View
    )
}

/// Whether the object's rows are counted (or offer Count): a stored table.
/// A view runs its query and a virtual table its module, so neither is.
fn counts_rows(kind: ObjectKind) -> bool {
    matches!(kind, ObjectKind::Table | ObjectKind::WithoutRowid)
}

/// Whether a statement starts as a write (browsing, it asks to edit
/// instead of being refused by the read-only copy). A write that starts
/// otherwise (`WITH … INSERT`) is refused by the copy with its reason.
fn writes(sql: &str) -> bool {
    leading_keyword(sql).is_some_and(|k| {
        matches!(
            k.as_str(),
            "INSERT"
                | "UPDATE"
                | "DELETE"
                | "REPLACE"
                | "CREATE"
                | "DROP"
                | "ALTER"
                | "REINDEX"
                | "ANALYZE"
        )
    })
}

/// An error line: plain text in the error colour, wrapped.
pub(super) fn error_line(ui: &mut Ui, e: &str) {
    let color = crate::theme::palette_of(ui).bad_text;
    ui.add(Label::new(RichText::new(sanitize_line(e, false)).color(color)).wrap());
}

/// One open database.
pub struct DbPane {
    /// The device path and the private copy it was opened from.
    remote: String,
    local: PathBuf,
    /// The device file's size (it decides the row counts).
    size: u64,
    /// The app whose data folder holds it (stopped for the edit copy and a
    /// save).
    owner: Option<DbOwner>,
    /// Browsing, asking, copying or editing (`editgate`).
    edit: EditState,
    /// The edit copy on show while Discard's question or copy runs.
    previous: Option<Box<DbEditCopy>>,
    /// Why the last edit copy or edit didn't happen (plain text).
    edit_error: Option<String>,
    /// The changes made to the edit copy, in order.
    changes: ChangeLog,
    /// The `Rebuild` (Undo) awaited.
    undo_wait: Option<u64>,
    /// Undo stopped at a change that didn't replay: why (the dialog shows).
    undo_stopped: Option<String>,
    /// "Enforce foreign keys" (off at each edit copy), and the
    /// `SetForeignKeys` awaited with the state it sets.
    fk_on: bool,
    fk_wait: Option<(u64, bool)>,
    /// The Changes list is shown.
    show_changes: bool,
    /// The Save dialog.
    save: savedlg::SaveFlow,
    /// The device's name (the Save dialog names it) and whether it stopped.
    device_name: String,
    device_down: bool,
    /// The database is to be opened again from the device, with this note.
    reopen: Option<String>,
    /// Why the edit copy's state is unknown (only Discard goes on).
    copy_unknown: Option<String>,
    /// The `Apply` or `Execute` awaited.
    change_wait: Option<u64>,
    /// The selected cell and the editor open on it.
    cell: Option<CellDetail>,
    editor: Option<CellEditor>,
    add_form: Option<AddForm>,
    delete_ask: Option<DeleteAsk>,
    /// The picker asked for, and what its file is for.
    file_for: Option<FileFor>,
    cell_file_wait: Option<u64>,
    /// After a reload, the table to select again (exact name).
    reselect: Option<String>,
    /// What an Execute that changed the copy said.
    sql_note: Option<String>,
    /// Commands to send at the end of the pass.
    outbox: Vec<ToolCommand>,
    worker: DbWorker,
    ticket: u64,
    schema: Option<Vec<SchemaObject>>,
    schema_wait: Option<u64>,
    /// Why the copy couldn't be read at all (plain text).
    open_error: Option<String>,
    /// Row counts asked with Count, by exact table name.
    counts: HashMap<String, Result<u64, String>>,
    count_wait: HashMap<u64, String>,
    /// The selected sidebar item (an index into the schema).
    selected: Option<usize>,
    tab: DbTab,
    rows: RowsState,
    /// The structure on show and the exact name it is of.
    structure: Option<(String, Result<TableStructure, String>)>,
    structure_wait: Option<(u64, String)>,
    /// The CREATE statement in the read-only editor, and the text it shows.
    create_view: Option<(String, super::super::editor::TextEditor)>,
    info: Option<Result<DbInfo, String>>,
    info_wait: Option<u64>,
    check: Option<Result<CheckResult, String>>,
    check_wait: Option<u64>,
    pub sql_text: String,
    sql_result: Option<QueryResult>,
    sql_csv: Option<usize>,
    sql_wait: Option<u64>,
    /// The SQL tab's last error, plain text.
    pub error: Option<String>,
    /// Why the last page of rows couldn't be read (the Rows tab's).
    rows_error: Option<String>,
    /// Snapshots made so far (their names count up).
    exports: u32,
    snapshot_wait: Option<(u64, PathBuf)>,
    export_note: Option<String>,
    pick: Option<Pick>,
    nav: ListNav,
    scroll_top: bool,
    /// Search all tables.
    pub search: search::DbSearch,
    /// When the filter row's last edit is read (see [`FILTER_DEBOUNCE`]).
    filter_due: Option<Instant>,
    #[cfg(test)]
    pub sent: Vec<DbRequest>,
    #[cfg(test)]
    pub last_table: Option<crate::panels::table::TableOut>,
}

impl std::fmt::Debug for DbPane {
    /// Lengths only: the paths and names are the device's.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbPane")
            .field("remote_len", &self.remote.len())
            .field("local_len", &self.local.as_os_str().len())
            .field("size", &self.size)
            .field("objects", &self.schema.as_ref().map(Vec::len))
            .field("tab", &self.tab)
            .field("rows", &self.rows)
            .field("edit", &self.edit)
            .field("changes", &self.changes.len())
            .field("save", &self.save.stage)
            .field("cell", &self.cell)
            .field("search", &self.search)
            .finish_non_exhaustive()
    }
}

impl DbPane {
    /// Opens the copy at `local` (of the device file `remote`, `size`
    /// bytes, on a rooted device when `root`) and asks for its schema:
    /// counted when the file is at most [`AUTO_COUNT_MAX`].
    pub fn open(remote: String, local: PathBuf, size: u64, root: bool) -> DbPane {
        let worker = DbWorker::spawn(local.clone());
        let owner = db_owner(&remote);
        let block = db_edit_block(root, &remote);
        let mut db = DbPane {
            remote,
            local,
            size,
            owner,
            edit: EditState::Browse { block },
            previous: None,
            edit_error: None,
            changes: ChangeLog::default(),
            undo_wait: None,
            undo_stopped: None,
            fk_on: false,
            fk_wait: None,
            show_changes: false,
            save: savedlg::SaveFlow::default(),
            device_name: "the device".to_owned(),
            device_down: false,
            reopen: None,
            copy_unknown: None,
            change_wait: None,
            cell: None,
            editor: None,
            add_form: None,
            delete_ask: None,
            file_for: None,
            cell_file_wait: None,
            reselect: None,
            sql_note: None,
            outbox: Vec::new(),
            worker,
            ticket: 0,
            schema: None,
            schema_wait: None,
            open_error: None,
            counts: HashMap::new(),
            count_wait: HashMap::new(),
            selected: None,
            tab: DbTab::Rows,
            rows: RowsState::default(),
            structure: None,
            structure_wait: None,
            create_view: None,
            info: None,
            info_wait: None,
            check: None,
            check_wait: None,
            sql_text: String::new(),
            sql_result: None,
            sql_csv: None,
            sql_wait: None,
            error: None,
            rows_error: None,
            exports: 0,
            snapshot_wait: None,
            export_note: None,
            pick: None,
            nav: ListNav::default(),
            scroll_top: false,
            search: search::DbSearch::default(),
            filter_due: None,
            #[cfg(test)]
            sent: Vec::new(),
            #[cfg(test)]
            last_table: None,
        };
        let ticket = db.next_ticket();
        db.send(DbRequest::Schema {
            ticket,
            count_rows: size <= AUTO_COUNT_MAX,
        });
        db.schema_wait = Some(ticket);
        db
    }

    /// The private copy (what `CloseDatabase` names).
    pub fn local(&self) -> &Path {
        &self.local
    }

    /// Why the copy couldn't be opened, when it couldn't.
    pub fn open_error(&self) -> Option<&str> {
        self.open_error.as_deref()
    }

    /// The tables, views, indexes and triggers (empty until they arrive).
    pub fn schema(&self) -> &[SchemaObject] {
        self.schema.as_deref().unwrap_or_default()
    }

    #[cfg(test)]
    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    #[cfg(test)]
    pub fn tab(&self) -> DbTab {
        self.tab
    }

    /// The picker Export database… asks for, once its snapshot is written.
    pub fn take_pick(&mut self) -> Option<Pick> {
        self.pick.take()
    }

    fn next_ticket(&mut self) -> u64 {
        self.ticket += 1;
        self.ticket
    }

    fn send(&mut self, req: DbRequest) {
        #[cfg(test)]
        self.sent.push(req.clone());
        self.worker.send(req);
    }

    /// Takes the answers that arrived; returns whether one is still awaited.
    pub fn poll(&mut self) -> bool {
        for response in self.worker.poll() {
            self.apply(response);
        }
        self.schema_wait.is_some()
            || self.rows.wait.is_some()
            || !self.count_wait.is_empty()
            || self.structure_wait.is_some()
            || self.info_wait.is_some()
            || self.check_wait.is_some()
            || self.sql_wait.is_some()
            || self.snapshot_wait.is_some()
            || self.change_wait.is_some()
            || self.cell_file_wait.is_some()
            || self.cell.as_ref().is_some_and(|c| c.ticket.is_some())
            || self.undo_wait.is_some()
            || self.fk_wait.is_some()
            || self.save.prep_wait.is_some()
            || self.search.waiting().is_some()
            || self.search.locate_pending()
    }

    /// Folds in one answer; an answer to anything but the latest request of
    /// its kind is out of date and dropped.
    pub fn apply(&mut self, response: DbResponse) {
        let ticket = response.ticket;
        // An edit given up on may still have run: whatever its ticket, the
        // copy's state is unknown from now on (carry 3).
        // The edit worker also runs while Discard's question or copy is
        // pending (`previous`), and the copy goes back to it on No (I3).
        let edit_worker = self.edit.is_editing() || self.previous.is_some();
        if edit_worker && copy_state_unknown(&response.reply) {
            self.copy_unknown = Some(editgate::COPY_UNKNOWN.into());
        }
        match response.reply {
            DbReply::Schema(answer) if self.schema_wait == Some(ticket) => {
                self.schema_wait = None;
                let want = self.reselect.take();
                match answer {
                    Ok(list) => {
                        let first = list.iter().position(|o| has_rows(o.kind));
                        let again = want.and_then(|raw| list.iter().position(|o| o.raw == raw));
                        self.schema = Some(list);
                        if let Some(i) = again {
                            self.select_keeping_tab(i);
                        } else if let Some(i) = first {
                            self.select(i);
                        }
                    }
                    Err(e) => {
                        self.schema = Some(Vec::new());
                        self.open_error = Some(e.to_string());
                    }
                }
            }
            DbReply::RowsPage(answer) if self.rows.wait == Some(ticket) => {
                self.rows.wait = None;
                self.scroll_top = true;
                // The rows chosen were of the page before.
                self.nav.restore(Default::default(), None, None);
                match answer {
                    Ok(page) => {
                        self.rows.show(page);
                        self.rows_error = None;
                        self.finish_jump(ticket);
                    }
                    Err(e) => {
                        // The columns stay (their titles, the filter row and
                        // the pager), without rows: the sort or filter that
                        // failed can be changed or cleared.
                        self.rows.failed();
                        self.rows_error = Some(e.to_string());
                    }
                }
            }
            DbReply::Rows(answer) if self.sql_wait == Some(ticket) => {
                self.sql_wait = None;
                self.scroll_top = true;
                self.nav.selected = None;
                match answer {
                    Ok(result) => {
                        self.sql_csv = Some(aemu_core::sqlite::csv_len(&result));
                        self.sql_result = Some(result);
                        self.error = None;
                    }
                    Err(e) => {
                        self.sql_result = None;
                        self.sql_csv = None;
                        self.error = Some(e.to_string());
                    }
                }
            }
            DbReply::Count(answer) => {
                if let Some(raw) = self.count_wait.remove(&ticket) {
                    self.counts.insert(raw, answer.map_err(|e| e.to_string()));
                }
            }
            DbReply::Structure(answer)
                if self
                    .structure_wait
                    .as_ref()
                    .is_some_and(|(t, _)| *t == ticket) =>
            {
                if let Some((_, raw)) = self.structure_wait.take() {
                    self.structure = Some((raw, answer.map_err(|e| e.to_string())));
                    self.create_view = None;
                }
            }
            DbReply::Info(answer) if self.info_wait == Some(ticket) => {
                self.info_wait = None;
                self.info = Some(answer.map_err(|e| e.to_string()));
            }
            DbReply::Check(answer) if self.check_wait == Some(ticket) => {
                self.check_wait = None;
                self.check = Some(answer.map_err(|e| e.to_string()));
            }
            DbReply::Written(answer)
                if self
                    .snapshot_wait
                    .as_ref()
                    .is_some_and(|(t, _)| *t == ticket) =>
            {
                if let Some((_, local)) = self.snapshot_wait.take() {
                    match answer {
                        Ok(_) => {
                            self.export_note = None;
                            self.pick = Some(Pick::ExportDatabase {
                                local,
                                name: self.file_name(),
                            });
                        }
                        Err(e) => {
                            self.export_note = Some(format!("Couldn't export the database: {e}"));
                        }
                    }
                }
            }
            DbReply::Written(answer) if self.cell_file_wait == Some(ticket) => {
                self.cell_saved(answer.map_err(|e| e.to_string()));
            }
            DbReply::Cell(answer) => self.cell_arrived(ticket, answer.map_err(|e| e.to_string())),
            DbReply::Changed(answer) if self.change_wait == Some(ticket) => {
                self.change_wait = None;
                match answer {
                    Ok(change) => {
                        self.changes.push(change);
                        self.editor = None;
                        self.after_change(false);
                    }
                    Err(e) => match self.editor.as_mut() {
                        Some(ed) => ed.error = Some(e.to_string()),
                        None => self.edit_error = Some(e.to_string()),
                    },
                }
            }
            DbReply::Rebuilt(answer) if self.undo_wait == Some(ticket) => self.rebuilt(answer),
            DbReply::Done(answer) if self.fk_wait.is_some_and(|(t, _)| t == ticket) => {
                let on = self.fk_wait.is_some_and(|(_, on)| on);
                self.foreign_keys_set(on, answer);
            }
            DbReply::Prepared(answer) if self.save.prep_wait == Some(ticket) => {
                self.prepared(answer);
            }
            DbReply::Executed(answer) if self.sql_wait == Some(ticket) => {
                self.sql_wait = None;
                if self.change_wait == Some(ticket) {
                    self.change_wait = None;
                }
                self.scroll_top = true;
                self.nav.selected = None;
                match answer {
                    Ok(SqlOutcome::Rows(result)) => {
                        self.sql_csv = Some(aemu_core::sqlite::csv_len(&result));
                        self.sql_result = Some(result);
                        self.error = None;
                    }
                    Ok(SqlOutcome::Changed(change)) => {
                        let n = change.rows;
                        self.changes.push(change);
                        self.sql_result = None;
                        self.sql_csv = None;
                        self.error = None;
                        self.sql_note = Some(if n == 1 {
                            "1 row changed in the copy.".into()
                        } else {
                            format!("{} rows changed in the copy.", group_digits(n))
                        });
                        // DDL can add, drop or rename tables: all of it is
                        // read again.
                        self.after_change(true);
                    }
                    Err(e) => {
                        self.sql_result = None;
                        self.sql_csv = None;
                        self.error = Some(e.to_string());
                    }
                }
            }
            DbReply::Search(answer) if self.search.waiting() == Some(ticket) => {
                self.search_answer(answer);
            }
            DbReply::Located(answer) => self.located(ticket, answer),
            _ => {}
        }
    }

    /// After a change to the edit copy: the page (and the cell on show)
    /// is read again and the table counted again; after SQL, the schema
    /// too.
    fn after_change(&mut self, schema: bool) {
        if schema {
            self.reselect = self.rows.table.clone();
            self.request_schema();
            return;
        }
        if let Some(raw) = self.rows.table.clone() {
            self.counts.remove(&raw);
            if let Some(o) = self
                .schema
                .as_mut()
                .and_then(|s| s.iter_mut().find(|o| o.raw == raw))
            {
                o.count = None;
            }
            self.count_raw(raw);
        }
        self.load_rows();
        if self.cell.is_some() {
            self.read_cell();
        }
    }

    /// Asks for the schema (counted for a small file).
    fn request_schema(&mut self) {
        let ticket = self.next_ticket();
        self.send(DbRequest::Schema {
            ticket,
            count_rows: self.size <= AUTO_COUNT_MAX,
        });
        self.schema_wait = Some(ticket);
    }

    /// The worker changed (the edit copy arrived): every answer awaited is
    /// gone with the old worker, and everything shown is read again, the
    /// same table selected.
    fn reload_all(&mut self) {
        self.reselect = self.rows.table.clone().or_else(|| self.target_raw());
        self.schema_wait = None;
        self.count_wait.clear();
        self.counts.clear();
        self.rows.wait = None;
        self.rows_error = None;
        self.structure = None;
        self.structure_wait = None;
        self.create_view = None;
        self.info = None;
        self.info_wait = None;
        self.check = None;
        self.check_wait = None;
        self.sql_wait = None;
        self.sql_note = None;
        self.snapshot_wait = None;
        self.change_wait = None;
        self.cell = None;
        self.editor = None;
        self.add_form = None;
        self.delete_ask = None;
        self.file_for = None;
        self.cell_file_wait = None;
        self.filter_due = None;
        self.search.worker_gone();
        self.request_schema();
    }

    /// Selects item `i` again after a reload, keeping the SQL or Info tab
    /// on show.
    fn select_keeping_tab(&mut self, i: usize) {
        let tab = self.tab;
        self.select(i);
        if matches!(tab, DbTab::Sql | DbTab::Info | DbTab::Search) {
            self.set_tab(tab);
        }
    }

    /// The device file's name (the last part of its path).
    fn file_name(&self) -> String {
        self.remote
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned()
    }

    /// The exact name of the table the selection is about: the table or
    /// view itself, or the table an index or trigger belongs to.
    fn target_raw(&self) -> Option<String> {
        let schema = self.schema.as_ref()?;
        let obj = schema.get(self.selected?)?;
        if has_rows(obj.kind) {
            return Some(obj.raw.clone());
        }
        // By the exact name: two tables can look the same once made plain.
        schema
            .iter()
            .find(|o| has_rows(o.kind) && o.raw == obj.table_raw)
            .map(|o| o.raw.clone())
    }

    /// Selects sidebar item `i`: a table or view shows its rows (or its
    /// structure on the Structure tab); an index or trigger shows the
    /// structure of its table.
    pub fn select(&mut self, i: usize) {
        // The user went elsewhere: a match's jump still on its way is
        // dropped.
        self.search.drop_locate();
        self.select_at(i, 0);
    }

    /// [`DbPane::select`], at page `page` of its rows (a search's jump).
    fn select_at(&mut self, i: usize, page: u64) {
        let Some(obj) = self.schema.as_ref().and_then(|s| s.get(i)) else {
            return;
        };
        let rows = has_rows(obj.kind);
        let countable = counts_rows(obj.kind) && obj.count.is_none();
        let raw = obj.raw.clone();
        self.cancel_query();
        self.selected = Some(i);
        self.cell = None;
        self.editor = None;
        if !rows {
            self.tab = DbTab::Structure;
        } else if matches!(self.tab, DbTab::Sql | DbTab::Info | DbTab::Search) {
            self.tab = DbTab::Rows;
        }
        let Some(target) = self.target_raw() else {
            return;
        };
        if countable && self.size > AUTO_COUNT_MAX {
            self.count_raw(raw);
        }
        self.rows.reset(target);
        self.rows.page = page;
        self.rows_error = None;
        self.load_rows();
        if self.tab == DbTab::Structure {
            self.load_structure();
        }
    }

    /// Counts the table `i` (its Count button).
    pub fn count(&mut self, i: usize) {
        if let Some(raw) = self.schema().get(i).map(|o| o.raw.clone()) {
            self.count_raw(raw);
        }
    }

    fn count_raw(&mut self, raw: String) {
        let asked = self.counts.get(&raw).is_some_and(Result::is_ok)
            || self.count_wait.values().any(|r| *r == raw);
        if asked {
            return;
        }
        let ticket = self.next_ticket();
        self.send(DbRequest::Count {
            ticket,
            table: raw.clone(),
        });
        self.count_wait.insert(ticket, raw);
    }

    /// The rows of table `i` when known: its count, `?` with the reason
    /// when it couldn't be counted, or nothing yet.
    pub fn count_text(&self, i: usize) -> (String, Option<String>) {
        let Some(obj) = self.schema().get(i) else {
            return (String::new(), None);
        };
        if let Some(n) = obj.count {
            return (group_digits(n), None);
        }
        match self.counts.get(&obj.raw) {
            Some(Ok(n)) => (group_digits(*n), None),
            Some(Err(e)) => (
                "?".into(),
                Some(format!(
                    "Couldn't count the rows: {}",
                    sanitize_line(e, false)
                )),
            ),
            None => (String::new(), None),
        }
    }

    /// The selected table's row count, when known.
    fn known_count(&self) -> Option<u64> {
        let i = self.selected?;
        let obj = self.schema().get(i)?;
        if !has_rows(obj.kind) {
            return None;
        }
        obj.count.or_else(|| {
            self.counts
                .get(&obj.raw)
                .and_then(|c| c.as_ref().ok().copied())
        })
    }

    /// Switches the tab (Structure and Info are read when first shown).
    pub fn set_tab(&mut self, tab: DbTab) {
        // The Rows and SQL grids share one list: rows chosen in one aren't
        // the other's.
        if self.tab != tab {
            self.nav.restore(Default::default(), None, None);
            self.search.drop_locate();
        }
        self.tab = tab;
        match tab {
            DbTab::Structure => self.load_structure(),
            DbTab::Info if self.info.is_none() && self.info_wait.is_none() => {
                let ticket = self.next_ticket();
                self.send(DbRequest::Info { ticket });
                self.info_wait = Some(ticket);
            }
            _ => {}
        }
    }

    /// Asks for the structure of the selected table, unless it is on show
    /// or on its way.
    fn load_structure(&mut self) {
        let Some(raw) = self.target_raw() else {
            return;
        };
        let have = self.structure.as_ref().is_some_and(|(r, _)| *r == raw)
            || self.structure_wait.as_ref().is_some_and(|(_, r)| *r == raw);
        if have {
            return;
        }
        let ticket = self.next_ticket();
        self.send(DbRequest::Structure {
            ticket,
            table: raw.clone(),
        });
        self.structure_wait = Some((ticket, raw));
    }

    /// Runs `PRAGMA quick_check` on the copy.
    pub fn quick_check(&mut self) {
        if self.check_wait.is_some() {
            return;
        }
        let ticket = self.next_ticket();
        self.send(DbRequest::QuickCheck { ticket });
        self.check_wait = Some(ticket);
        self.check = None;
    }

    /// Asks for the page on show of the selected table.
    fn load_rows(&mut self) {
        let Some(table) = self.rows.table.clone() else {
            return;
        };
        let ticket = self.next_ticket();
        let query = RowsQuery {
            table,
            order: self
                .rows
                .sort_raw
                .clone()
                .zip(self.rows.sort.map(|(_, desc)| desc)),
            filters: self.rows.active_filters(),
            offset: self.rows.page * u64::from(PAGE_ROWS),
            limit: PAGE_ROWS,
        };
        self.send(DbRequest::Rows { ticket, query });
        self.rows.wait = Some(ticket);
        self.rows_error = None;
        // Sent with the filters as they are now.
        self.filter_due = None;
    }

    /// A pager click during the filter's pause: the new filter's first page
    /// is read now instead (its page number would belong to the old filter).
    fn flush_filter(&mut self) -> bool {
        if self.filter_due.is_none() {
            return false;
        }
        self.rows.page = 0;
        self.load_rows();
        true
    }

    /// The filter row changed at `now`: the page is read again once typing
    /// rests for [`FILTER_DEBOUNCE`].
    pub fn filter_edited(&mut self, now: Instant) {
        self.filter_due = Some(now + FILTER_DEBOUNCE);
    }

    /// Reads the first page again when the filter's pause is over at `now`;
    /// otherwise how long is left (to repaint then).
    pub fn send_due_filter(&mut self, now: Instant) -> Option<Duration> {
        let due = self.filter_due?;
        if now < due {
            return Some(due - now);
        }
        self.rows.page = 0;
        self.load_rows();
        None
    }

    /// "Clear sort": the rows in their own order, first page again.
    pub fn clear_sort(&mut self) {
        self.rows.sort = None;
        self.rows.sort_raw = None;
        self.rows.page = 0;
        self.load_rows();
    }

    /// "Clear filter": every column's filter emptied, first page again.
    pub fn clear_filters(&mut self) {
        for f in &mut self.rows.filters {
            *f = (aemu_core::sqlite::FilterOp::Contains, String::new());
        }
        self.rows.page = 0;
        self.load_rows();
    }

    /// A click on data column `col`'s title: ascending, descending, off.
    pub fn click_column(&mut self, col: usize) {
        if self.rows.click_column(col) {
            self.load_rows();
        }
    }

    /// The sort of the rows on show (a data column and whether descending).
    #[cfg(test)]
    pub fn sort(&self) -> Option<(usize, bool)> {
        self.rows.sort
    }

    /// Sets column `col`'s filter; the first page is read again.
    #[cfg(test)]
    pub fn set_filter(&mut self, col: usize, op: aemu_core::sqlite::FilterOp, value: &str) {
        if let Some(f) = self.rows.filters.get_mut(col) {
            *f = (op, value.to_owned());
            self.rows.page = 0;
            self.load_rows();
        }
    }

    #[cfg(test)]
    pub fn page(&self) -> u64 {
        self.rows.page
    }

    /// The number the grid shows beside row `i` of the page.
    #[cfg(test)]
    pub fn row_number(&self, i: usize) -> u64 {
        self.rows.page * u64::from(PAGE_ROWS) + i as u64 + 1
    }

    fn has_next_page(&self) -> bool {
        self.rows.wait.is_none() && self.rows.more()
    }

    fn has_prev_page(&self) -> bool {
        self.rows.wait.is_none() && self.rows.page > 0
    }

    pub fn next_page(&mut self) {
        if self.flush_filter() {
            return;
        }
        if self.has_next_page() {
            self.rows.page += 1;
            self.load_rows();
        }
    }

    pub fn prev_page(&mut self) {
        if self.flush_filter() {
            return;
        }
        if self.has_prev_page() {
            self.rows.page -= 1;
            self.load_rows();
        }
    }

    /// "Rows 101–200 of 250" for the page on show: the table's count when
    /// it is known and no filter applies.
    pub fn rows_text(&self) -> Option<String> {
        let data = self.rows.data.as_ref()?;
        let total = if self.rows.active_filters().is_empty() {
            self.known_count()
        } else {
            None
        };
        Some(page_line(
            self.rows.page * u64::from(PAGE_ROWS),
            data.result.rows.len() as u64,
            total,
            data.result.truncated,
        ))
    }

    /// Runs the SQL text, one statement. Browsing, it only reads (`Query`;
    /// a statement that starts as a write asks to edit first). Editing, it
    /// goes through `Execute`, which records a change.
    pub fn run_sql(&mut self) {
        let sql = self.sql_text.trim().to_owned();
        if sql.is_empty() {
            return;
        }
        self.sql_note = None;
        let editing = self.edit.is_editing();
        if !editing && writes(&sql) && self.edit == (EditState::Browse { block: None }) {
            self.request_edit();
            return;
        }
        if editing && let Err(e) = self.edit_allowed() {
            self.error = Some(e);
            self.tab = DbTab::Sql;
            return;
        }
        self.cancel_query();
        let ticket = self.next_ticket();
        if editing {
            self.send(DbRequest::Execute { ticket, sql });
            self.change_wait = Some(ticket);
        } else {
            self.send(DbRequest::Query { ticket, sql });
        }
        self.sql_wait = Some(ticket);
        self.sql_result = None;
        self.sql_csv = None;
        self.error = None;
        self.tab = DbTab::Sql;
    }

    /// Stops the running query.
    pub fn stop(&mut self) {
        self.cancel_query();
    }

    pub fn query_running(&self) -> bool {
        self.sql_wait.is_some()
    }

    /// What the grid shows: the query's result on the SQL tab, else the
    /// page of the selected table.
    pub fn shown(&self) -> Option<&QueryResult> {
        match self.tab {
            DbTab::Sql => self.sql_result.as_ref(),
            _ => self.rows.data.as_ref().map(|d| &d.result),
        }
    }

    /// The size of what the grid shows as CSV, measured when it arrived.
    pub fn csv_bytes(&self) -> Option<usize> {
        match self.tab {
            DbTab::Sql => self.sql_csv,
            _ => self.rows.csv_bytes,
        }
    }

    /// Whether Export CSV may be pressed, or why not. Cheap: it reads the
    /// size measured when the result arrived and builds nothing.
    pub fn export_ready(&self) -> Result<(), &'static str> {
        match (self.shown(), self.csv_bytes()) {
            (Some(_), Some(n)) if n > MAX_SAVED_TEXT_BYTES => Err(TOO_BIG),
            (Some(_), Some(_)) => Ok(()),
            _ => Err(rows::NO_RESULT),
        }
    }

    /// The Export CSV command (the CSV is built here, on a click), or why
    /// there is none.
    pub fn export_command(&self) -> Result<ToolCommand, &'static str> {
        self.export_ready()?;
        self.shown().map(csv_save_command).ok_or(rows::NO_RESULT)
    }

    /// Export database…: the worker writes a snapshot of the copy into the
    /// copy's folder; once written, the save picker asks where it goes and
    /// the core publishes it there (`ExportDatabaseFile`).
    pub fn export_database(&mut self) {
        if self.snapshot_wait.is_some() {
            return;
        }
        self.exports += 1;
        let dest = snapshot_dir(&self.local).join(format!("export-{}.db", self.exports));
        let ticket = self.next_ticket();
        self.send(DbRequest::Snapshot {
            ticket,
            dest: dest.clone(),
        });
        self.snapshot_wait = Some((ticket, dest));
        self.export_note = None;
    }

    /// Draws the view.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        if self.poll() {
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
        if let Some(e) = &self.open_error {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.add(
                Label::new(
                    RichText::new(format!(
                        "The database couldn't be opened: {}",
                        sanitize_line(e, false)
                    ))
                    .color(color),
                )
                .wrap(),
            );
            return;
        }
        self.tab_bar(ui);
        // The sidebar on the left; the tab on the right.
        let full = ui.available_rect_before_wrap();
        let list_width = (full.width() * 0.28).clamp(120.0, 220.0);
        let list_rect = Rect::from_min_max(full.min, pos2(full.min.x + list_width, full.max.y));
        let right = Rect::from_min_max(pos2(list_rect.max.x + 8.0, full.min.y), full.max);
        let mut list_ui = ui.new_child(UiBuilder::new().max_rect(list_rect));
        sidebar::show(self, &mut list_ui, id);
        let mut right_ui = ui.new_child(UiBuilder::new().max_rect(right));
        match self.tab {
            DbTab::Rows => self.rows_ui(&mut right_ui, id, out),
            DbTab::Structure => structure::show(self, &mut right_ui, id),
            DbTab::Info => info::show(self, &mut right_ui),
            DbTab::Sql => sql::show(self, &mut right_ui, id, out),
            DbTab::Search => search::show(self, &mut right_ui, id),
        }
        ui.allocate_rect(full, Sense::hover());
        self.question_ui(ui.ctx(), id);
        self.edit_dialogs(ui.ctx(), id);
        self.undo_dialog(ui.ctx(), id);
        self.save_dialog(ui.ctx(), id);
        out.extend(self.outbox.drain(..).map(|cmd| Command::Tool {
            id: id.to_string(),
            cmd,
        }));
    }

    /// The tabs, Export database… and what the export says.
    fn tab_bar(&mut self, ui: &mut Ui) {
        let exporting = self.snapshot_wait.is_some();
        ui.horizontal_wrapped(|ui| {
            for tab in [
                DbTab::Rows,
                DbTab::Structure,
                DbTab::Info,
                DbTab::Sql,
                DbTab::Search,
            ] {
                if ui.selectable_label(self.tab == tab, tab.label()).clicked() && self.tab != tab {
                    self.set_tab(tab);
                }
            }
            ui.separator();
            if ui
                .add_enabled(!exporting, Button::new("Export database…"))
                .clicked()
            {
                self.export_database();
            }
            if exporting {
                ui.spinner();
            }
        });
        if exporting {
            small(ui, "Writing a snapshot of the copy…");
        }
        if let Some(note) = &self.export_note {
            small(ui, &sanitize_line(note, false));
        }
        self.edit_bar(ui);
    }

    /// The Rows tab: the grid with its filter row under the titles, why the
    /// last page couldn't be read (with Clear filter and Clear sort), the
    /// pager and Export CSV.
    fn rows_ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        if self.rows.data.is_none() {
            if self.rows.wait.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    crate::widgets::muted(ui, "Reading the rows…");
                });
            }
            self.rows_error_ui(ui);
            return;
        }
        // Room under the grid: the error line with its buttons, the pager
        // and its reasons, Add row and Delete rows with theirs, and Export
        // CSV with its note. The selected cell takes half of what is left.
        let line = ui.spacing().interact_size.y;
        let bar = line * 7.0 + 32.0;
        let full = ui.available_rect_before_wrap();
        let above = (full.max.y - bar).max(full.min.y + 60.0);
        let grid_bottom = if self.cell.is_some() {
            (full.min.y + (above - full.min.y) * 0.45).max(full.min.y + 60.0)
        } else {
            above
        };
        let grid_rect = Rect::from_min_max(full.min, pos2(full.max.x, grid_bottom));
        let detail_rect =
            Rect::from_min_max(pos2(full.min.x, grid_bottom + 4.0), pos2(full.max.x, above));
        let bar_rect = Rect::from_min_max(pos2(full.min.x, above + 4.0), full.max);
        let mut grid_ui = ui.new_child(UiBuilder::new().max_rect(grid_rect));
        let (clicked, filtered, cell_click, cell_double) = {
            let Some(data) = self.rows.data.as_ref() else {
                return;
            };
            let grid = Grid {
                id,
                salt: self.rows.table.clone().unwrap_or_default(),
                result: &data.result,
                first_row: Some(self.rows.page * u64::from(PAGE_ROWS) + 1),
                sort: self.rows.sort,
                scroll_top: std::mem::take(&mut self.scroll_top),
                raw_columns: Some(&data.raw_columns),
                filters: Some(&mut self.rows.filters),
            };
            let shown = grid.show(&mut grid_ui, &mut self.nav);
            let out = (
                shown.header_clicked,
                shown.filter_changed,
                shown.cell_clicked,
                shown.cell_double_clicked,
            );
            #[cfg(test)]
            {
                self.last_table = Some(shown.table);
            }
            out
        };
        if filtered {
            self.filter_edited(Instant::now());
        }
        if let Some(left) = self.send_due_filter(Instant::now()) {
            ui.ctx().request_repaint_after(left);
        }
        if let Some(col) = clicked {
            self.click_column(col);
        }
        if let Some((row, col)) = cell_double {
            self.edit_cell(row, col);
        } else if let Some((row, col)) = cell_click {
            self.select_cell(row, col);
        }
        if self.cell.is_some() {
            let mut detail_ui = ui.new_child(UiBuilder::new().max_rect(detail_rect));
            egui::ScrollArea::vertical()
                .id_salt(("db-cell", id))
                .auto_shrink([false, false])
                .show(&mut detail_ui, |ui| cell::detail_ui(self, ui, id));
        }
        let mut bar_ui = ui.new_child(UiBuilder::new().max_rect(bar_rect));
        self.rows_error_ui(&mut bar_ui);
        bar_ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.has_prev_page(), Button::new("Previous"))
                .clicked()
            {
                self.prev_page();
            }
            if ui
                .add_enabled(self.has_next_page(), Button::new("Next"))
                .clicked()
            {
                self.next_page();
            }
            if self.rows.wait.is_some() {
                ui.spinner();
            }
            if let Some(text) = self.rows_text() {
                crate::widgets::muted(ui, text);
            }
        });
        if let Some(why) = self.pager_note() {
            small(&mut bar_ui, why);
        }
        self.edit_buttons_ui(&mut bar_ui);
        self.export_csv(&mut bar_ui, id, out);
        ui.allocate_rect(full, Sense::hover());
    }

    /// Why Previous and Next are off, when a page is on show.
    fn pager_note(&self) -> Option<&'static str> {
        if self.rows.wait.is_some() || self.rows.data.is_none() {
            return None;
        }
        match (self.has_prev_page(), self.has_next_page()) {
            (false, false) => Some("On the first page. On the last page."),
            (false, true) => Some("On the first page."),
            (true, false) => Some("On the last page."),
            (true, true) => None,
        }
    }

    /// Why the last page couldn't be read, and the way out: Clear filter
    /// and Clear sort, each with why it is off.
    fn rows_error_ui(&mut self, ui: &mut Ui) {
        let Some(e) = self.rows_error.clone() else {
            return;
        };
        error_line(ui, &e);
        let filtered = !self.rows.active_filters().is_empty();
        let sorted = self.rows.sort.is_some();
        let mut clear_filter = false;
        let mut clear_sort = false;
        ui.horizontal_wrapped(|ui| {
            clear_filter = ui
                .add_enabled(filtered, Button::new("Clear filter"))
                .clicked();
            clear_sort = ui.add_enabled(sorted, Button::new("Clear sort")).clicked();
        });
        match (filtered, sorted) {
            (false, false) => small(ui, "No filter or sort to clear."),
            (false, true) => small(ui, "No filter to clear."),
            (true, false) => small(ui, "No sort to clear."),
            (true, true) => {}
        }
        if clear_filter {
            self.clear_filters();
        } else if clear_sort {
            self.clear_sort();
        }
    }

    /// Export CSV of what the grid shows.
    fn export_csv(&self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        if rows::export_csv_ui(ui, self.export_ready())
            && let Ok(cmd) = self.export_command()
        {
            out.push(Command::Tool {
                id: id.to_string(),
                cmd,
            });
        }
    }
}

#[cfg(test)]
impl DbPane {
    /// Waits until every answer asked for has arrived.
    pub fn settle(&mut self) {
        let start = std::time::Instant::now();
        while self.poll() {
            assert!(start.elapsed().as_secs() < 20, "the answers never came");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Shows `page` as the selected table's rows.
    pub fn show_page(&mut self, page: aemu_core::sqlite::RowsPage) {
        self.rows.wait = None;
        self.rows.show(page);
    }

    /// Moves to page `n` without reading it.
    pub fn next_page_for_test(&mut self, n: u64) {
        self.rows.page = n;
    }

    /// Forgets every row count.
    pub fn forget_counts(&mut self) {
        self.counts.clear();
        if let Some(s) = self.schema.as_mut() {
            for o in s {
                o.count = None;
            }
        }
    }

    /// Table `i`'s count failed with `e`.
    pub fn count_failed_for_test(&mut self, i: usize, e: aemu_core::sqlite::SqlError) {
        if let Some(o) = self.schema.as_mut().and_then(|s| s.get_mut(i)) {
            o.count = None;
            let raw = o.raw.clone();
            self.counts.insert(raw, Err(e.to_string()));
        }
    }

    pub fn set_csv_bytes(&mut self, n: Option<usize>) {
        match self.tab {
            DbTab::Sql => self.sql_csv = n,
            _ => self.rows.csv_bytes = n,
        }
    }
}
