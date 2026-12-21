//! The Save dialog of an edit copy (spec goal 7, calls 2, 4, 6 and 10).
//!
//! Save first asks the worker to make the copy ready (`PrepareSave`: the
//! `-wal` folded in, the journal mode set, the integrity and foreign-key
//! checks run). The dialog then names the device file, its size, the
//! device, the changes and the app, and says that the app is stopped and
//! its current file kept as a backup. Only a click on its Save sends
//! `SaveDatabase`, with the SHA-256 the preparation checked: no other bytes
//! are written. A copy that fails its integrity check can't be saved (the
//! first problem says why); foreign-key violations and checks that need
//! Android's own functions only warn.
//!
//! Every outcome is said as the core says it (`DbSaveOutcome::text`, or the
//! answer's own next step, which tells a backup that is gone apart): this
//! view never claims a write-back was checked when the core didn't. While a
//! save runs, the dialog has no Close and Discard is off ("Wait for the
//! save to finish"). Untrusted names (tables, problems, the path) are drawn
//! plain. `Debug` shows lengths only.

use super::super::save::{made_text, next_request};
use super::changes::count_text;
use super::editgate::{CHANGE_RUNNING, COPY_UNKNOWN, EditState};
use super::{DbPane, error_line, small};
use crate::model::format_bytes;
use crate::widgets::primary_button;
use aemu_core::sqlite::{CheckResult, SavePrep, SqlError};
use aemu_core::{
    AppAction, BackupInfo, DbHashes, DbPart, DbSaveOutcome, DbSaveRequest, SAVE_RUNNING,
    ToolCommand, ToolUpdate, UserError, escape_invisible, sanitize_line, saved_text,
};
use egui::{Id, Label, Modal, ScrollArea, Ui};

/// Save is off: the view browses a read-only copy.
pub const NOT_EDITING: &str =
    "Nothing to save: this is a read-only copy. Edit… makes a copy that can be saved.";
/// Save is off: nothing was changed.
pub const NO_CHANGES: &str = "No changes to save.";
/// Save is off: the device isn't running.
pub const DEVICE_DOWN: &str = "The device stopped. Save is off until it runs again.";
/// Said under the failure's text: the copy itself is never changed by a
/// save.
pub const CHANGES_KEPT: &str = "Your changes are still in the copy.";
/// The most characters of a name or a problem shown.
const NAME_CHARS: usize = 200;

/// The spec's sentence (goal 7.1).
pub fn stopped_text(app: &str) -> String {
    format!(
        "{app} will be stopped so it can't write to the database while it's replaced. Its current file is kept as a backup."
    )
}

/// Where the Save dialog is. `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub enum SaveStage {
    /// `PrepareSave` was sent.
    Preparing,
    /// The copy is ready: the confirm shows.
    Ready(SavePrep),
    /// The preparation failed: why, plain.
    Refused(String),
    /// `SaveDatabase` was sent.
    Saving,
    /// These files changed on the device since the copy was taken.
    Conflict(Vec<DbPart>),
    /// Saved: what the dialog says.
    Done(String),
    /// The save failed: what the core said, and what the device holds.
    Failed {
        text: String,
        outcome: DbSaveOutcome,
    },
}

impl std::fmt::Debug for SaveStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaveStage::Preparing => f.write_str("Preparing"),
            SaveStage::Ready(prep) => f.debug_tuple("Ready").field(prep).finish(),
            SaveStage::Refused(t) => write!(f, "Refused {{ text_len: {} }}", t.len()),
            SaveStage::Saving => f.write_str("Saving"),
            SaveStage::Conflict(parts) => f.debug_tuple("Conflict").field(parts).finish(),
            SaveStage::Done(t) => write!(f, "Done {{ text_len: {} }}", t.len()),
            SaveStage::Failed { text, outcome } => write!(
                f,
                "Failed {{ text_len: {}, outcome: {outcome:?} }}",
                text.len()
            ),
        }
    }
}

/// The Save dialog's state.
#[derive(Debug, Default)]
pub struct SaveFlow {
    pub stage: Option<SaveStage>,
    /// The `PrepareSave` awaited.
    pub prep_wait: Option<u64>,
    /// The `SaveDatabase` awaited.
    request: Option<u64>,
    /// The preparation the confirm (and Overwrite anyway) saves.
    prep: Option<SavePrep>,
    /// "Open the app" launches this package (after a save).
    launch: Option<String>,
}

impl SaveFlow {
    /// A preparation or a save runs.
    pub fn busy(&self) -> bool {
        matches!(self.stage, Some(SaveStage::Preparing | SaveStage::Saving))
    }
}

/// The first problem of a check that blocks a save: one that isn't only a
/// missing Android function.
fn first_blocking(check: &CheckResult) -> String {
    check
        .problems
        .iter()
        .find(|p| {
            CheckResult {
                ok: false,
                problems: vec![(*p).clone()],
                unchecked: Vec::new(),
            }
            .missing_functions()
            .is_empty()
        })
        .map_or_else(|| "the check didn't say why".to_owned(), |p| plain(p))
}

/// Untrusted text as one plain line.
fn plain(text: &str) -> String {
    sanitize_line(&escape_invisible(text, NAME_CHARS), false)
}

/// Why the confirm's Save is off: the copy fails its integrity check.
pub fn integrity_block(prep: &SavePrep) -> Option<String> {
    prep.integrity.blocks_save().then(|| {
        format!(
            "The copy fails its integrity check: {}",
            first_blocking(&prep.integrity)
        )
    })
}

/// The changed files of a conflict, named.
fn part_names(parts: &[DbPart]) -> String {
    let names: Vec<&str> = parts
        .iter()
        .map(|p| match p {
            DbPart::Main => "the main file",
            DbPart::Wal => "the -wal file",
            DbPart::Journal => "the -journal file",
        })
        .collect();
    names.join(" and ")
}

/// A failure as one text: its title and what the core said next (which
/// tells a gone backup apart), or the outcome's text when it said nothing.
pub fn failure_text(error: &UserError, outcome: DbSaveOutcome) -> String {
    let next = if error.next_step.is_empty() {
        outcome.text().unwrap_or_default()
    } else {
        error.next_step.as_str()
    };
    let mut text = error.title.clone();
    if !next.is_empty() {
        text.push_str(". ");
        text.push_str(next);
    }
    sanitize_line(&text, false)
}

impl DbPane {
    /// The device the file is on (its name for the dialog) and whether it
    /// stopped; the viewer tells each pass.
    pub fn set_device(&mut self, name: &str, down: bool) {
        if self.device_name != name {
            self.device_name = name.to_owned();
        }
        self.device_down = down;
    }

    #[cfg(test)]
    pub fn save_stage(&self) -> Option<&SaveStage> {
        self.save.stage.as_ref()
    }

    /// A save of this view's edit copy runs (Close and Discard wait).
    pub fn is_saving(&self) -> bool {
        self.save.busy()
    }

    /// Whether Save… can be clicked, or why not.
    pub fn save_ready(&self) -> Result<(), String> {
        if !self.edit.is_editing() {
            return Err(NOT_EDITING.into());
        }
        if self.device_down {
            return Err(DEVICE_DOWN.into());
        }
        if self.save.busy() {
            return Err(SAVE_RUNNING.into());
        }
        if self.undo_wait.is_some() {
            return Err(super::changes::UNDO_RUNNING.into());
        }
        if self.change_wait.is_some() || self.fk_wait.is_some() {
            return Err(CHANGE_RUNNING.into());
        }
        if self.copy_unknown.is_some() {
            return Err(COPY_UNKNOWN.into());
        }
        if self.changes.is_empty() {
            return Err(NO_CHANGES.into());
        }
        Ok(())
    }

    /// Save…: the copy is made ready first; the dialog shows when it is.
    pub fn ask_save(&mut self) {
        if self.save_ready().is_err() || self.save.stage.is_some() {
            return;
        }
        if self.query_running() {
            self.worker.cancel();
        }
        let ticket = self.next_ticket();
        self.send(aemu_core::sqlite::DbRequest::PrepareSave { ticket });
        self.save = super::savedlg::SaveFlow {
            stage: Some(SaveStage::Preparing),
            prep_wait: Some(ticket),
            ..Default::default()
        };
    }

    /// The preparation's answer.
    pub(super) fn prepared(&mut self, answer: Result<SavePrep, SqlError>) {
        self.save.prep_wait = None;
        self.save.stage = Some(match answer {
            Ok(prep) => {
                self.save.prep = Some(prep.clone());
                SaveStage::Ready(prep)
            }
            Err(e) => SaveStage::Refused(format!(
                "The copy couldn't be made ready to save: {}",
                plain(&e.to_string())
            )),
        });
    }

    /// The confirm's Save (`overwrite` false) or the conflict's Overwrite
    /// anyway: `SaveDatabase` with the checked SHA-256.
    pub fn confirm_save(&mut self, overwrite: bool) {
        let ready = match &self.save.stage {
            Some(SaveStage::Ready(prep)) => !overwrite && integrity_block(prep).is_none(),
            Some(SaveStage::Conflict(_)) => overwrite,
            _ => false,
        };
        let (EditState::Editing(copy), Some(prep)) = (&self.edit, &self.save.prep) else {
            return;
        };
        if !ready || self.device_down {
            return;
        }
        let request = next_request();
        self.outbox.push(ToolCommand::SaveDatabase(DbSaveRequest {
            path: self.remote.clone(),
            local: copy.paths.work.clone(),
            baseline: copy.baseline.clone(),
            checked_sha: prep.sha256.clone(),
            overwrite_changed: overwrite,
            pinned: vec![self.remote.clone()],
            request,
        }));
        self.save.request = Some(request);
        self.save.stage = Some(SaveStage::Saving);
    }

    /// An answer to a database save: taken when it is this view's
    /// (`path` and `request`). Returns whether it was.
    pub fn save_update(&mut self, update: &ToolUpdate) -> bool {
        let (path, request) = match update {
            ToolUpdate::DatabaseSaved { path, request, .. }
            | ToolUpdate::DatabaseConflict { path, request, .. }
            | ToolUpdate::DatabaseSaveFailed { path, request, .. } => (path, *request),
            _ => return false,
        };
        if *path != self.remote || self.save.request != Some(request) {
            return false;
        }
        self.save.request = None;
        match update {
            ToolUpdate::DatabaseSaved {
                baseline,
                backup,
                pruned,
                baseline_kept,
                ..
            } => self.saved(baseline, backup, *pruned, *baseline_kept),
            ToolUpdate::DatabaseConflict { changed, .. } => {
                self.save.stage = Some(SaveStage::Conflict(changed.clone()));
            }
            ToolUpdate::DatabaseSaveFailed { error, outcome, .. } => {
                self.save.stage = Some(SaveStage::Failed {
                    text: failure_text(error, *outcome),
                    outcome: *outcome,
                });
            }
            _ => {}
        }
        true
    }

    /// Saved: the copy is the new baseline and the Changes list empties;
    /// when its baseline couldn't be kept, the database opens again from
    /// the device.
    fn saved(&mut self, baseline: &DbHashes, backup: &BackupInfo, pruned: u32, kept: bool) {
        let app = self.app_name();
        let mut text = format!(
            "{} What was on the device before is kept as a backup from {}.",
            saved_text(&app),
            made_text(backup.made)
        );
        match pruned {
            0 => {}
            1 => text.push_str(" 1 older backup was removed to stay within the limits."),
            n => text.push_str(&format!(
                " {n} older backups were removed to stay within the limits."
            )),
        }
        self.changes.clear();
        self.show_changes = false;
        if !kept {
            text.push_str(
                " The copy couldn't be kept as the new starting point, so the database was opened again from the device.",
            );
            self.reopen = Some(text.clone());
        }
        if let EditState::Editing(copy) = &mut self.edit {
            copy.baseline = baseline.clone();
        }
        self.save.launch = self.owner.as_ref().map(|o| o.package.clone());
        self.save.stage = Some(SaveStage::Done(text));
    }

    /// The database is to be opened again from the device (a save whose
    /// new baseline wasn't kept): the note to show with it.
    pub fn take_reopen(&mut self) -> Option<String> {
        self.reopen.take()
    }

    /// "Open the app" after a save.
    pub fn open_the_app(&mut self) {
        if let Some(package) = self.save.launch.take() {
            self.outbox.push(ToolCommand::App {
                package,
                action: AppAction::Launch,
            });
        }
        self.save.stage = None;
    }

    /// Closes the dialog (never while a preparation or a save runs).
    pub fn close_save(&mut self) {
        if !self.save.busy() {
            self.save = SaveFlow::default();
        }
    }

    /// The Save dialog, while it shows.
    pub(super) fn save_dialog(&mut self, ctx: &egui::Context, id: &str) {
        let Some(stage) = self.save.stage.clone() else {
            return;
        };
        let app = self.app_name();
        let name = plain(&self.file_name());
        let device = plain(&self.device_name);
        let path = plain(&self.remote);
        let lines = self.changes.lines();
        let n = self.changes.len();
        let launch = self.save.launch.is_some();
        let mut act = None;
        let modal = Modal::new(Id::unique(("db-save", id))).show(ctx, |ui| {
            ui.set_max_width(480.0);
            act = match &stage {
                SaveStage::Preparing => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Checking the copy before saving…");
                    });
                    small(
                        ui,
                        "Wait for the check to finish: it runs on this computer.",
                    );
                    None
                }
                SaveStage::Ready(prep) => ready_body(
                    ui,
                    &Facts {
                        name: &name,
                        device: &device,
                        path: &path,
                        app: &app,
                        n,
                        lines,
                    },
                    prep,
                ),
                SaveStage::Refused(why) => {
                    error_line(ui, why);
                    close_button(ui)
                }
                SaveStage::Saving => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(format!("Saving {name} on {device}…"));
                    });
                    small(
                        ui,
                        &format!("{app} is stopped while the database is written."),
                    );
                    small(ui, SAVE_RUNNING);
                    None
                }
                SaveStage::Conflict(parts) => conflict_body(ui, &device, &path, parts),
                SaveStage::Done(text) => {
                    ui.add(Label::new(text.as_str()).wrap());
                    let mut act = None;
                    ui.horizontal(|ui| {
                        if launch && ui.button("Open the app").clicked() {
                            act = Some(SaveAct::OpenApp);
                        }
                        if ui.button("Close").clicked() {
                            act = Some(SaveAct::Close);
                        }
                    });
                    if !launch {
                        small(ui, "No app to open: this database names none.");
                    }
                    act
                }
                SaveStage::Failed { text, .. } => {
                    error_line(ui, text);
                    small(ui, CHANGES_KEPT);
                    close_button(ui)
                }
            };
        });
        if act.is_none() && modal.should_close() {
            act = Some(SaveAct::Close);
        }
        match act {
            Some(SaveAct::Save) => self.confirm_save(false),
            Some(SaveAct::Overwrite) => self.confirm_save(true),
            Some(SaveAct::OpenApp) => self.open_the_app(),
            Some(SaveAct::Close) => self.close_save(),
            None => {}
        }
    }
}

/// A click in the Save dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaveAct {
    Save,
    Overwrite,
    OpenApp,
    Close,
}

fn close_button(ui: &mut Ui) -> Option<SaveAct> {
    ui.button("Close").clicked().then_some(SaveAct::Close)
}

/// What the confirm names.
struct Facts<'a> {
    name: &'a str,
    device: &'a str,
    path: &'a str,
    app: &'a str,
    n: usize,
    lines: &'a [String],
}

fn ready_body(ui: &mut Ui, f: &Facts<'_>, prep: &SavePrep) -> Option<SaveAct> {
    let mut act = None;
    ui.heading(format!("Save {} on {}?", f.name, f.device));
    ui.add(Label::new(f.path).wrap());
    small(
        ui,
        &format!(
            "Size: {} · Device: {} · App: {}",
            format_bytes(prep.size),
            f.device,
            f.app
        ),
    );
    ui.label(format!("{}:", count_text(f.n)));
    ScrollArea::vertical()
        .id_salt("db-save-changes")
        .max_height(140.0)
        .show(ui, |ui| {
            for line in f.lines {
                ui.add(Label::new(line.as_str()).wrap());
            }
        });
    ui.add(Label::new(stopped_text(f.app)).wrap());
    fk_warning(ui, prep);
    if !prep.integrity.unchecked.is_empty() {
        let tables: Vec<String> = prep.integrity.unchecked.iter().map(|t| plain(t)).collect();
        small(
            ui,
            &format!(
                "Not checked here: uses Android-only collations: {}",
                tables.join(", ")
            ),
        );
    }
    let functions = prep.integrity.missing_functions();
    if !functions.is_empty() {
        let names: Vec<String> = functions.iter().map(|n| plain(n)).collect();
        small(
            ui,
            &format!(
                "This database uses functions only Android has: {}. The check that needs them couldn't run here; the save isn't blocked.",
                names.join(", ")
            ),
        );
    }
    let block = integrity_block(prep);
    if let Some(why) = &block {
        error_line(ui, why);
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if primary_button(ui, block.is_none(), "Save").clicked() {
            act = Some(SaveAct::Save);
        }
        if ui.button("Cancel").clicked() {
            act = Some(SaveAct::Close);
        }
    });
    act
}

/// The foreign-key violations (and checks that couldn't run), as a
/// warning: they never block a save (spec call 2).
fn fk_warning(ui: &mut Ui, prep: &SavePrep) {
    let rows: Vec<_> = prep.fk.iter().filter(|v| v.warning.is_none()).collect();
    let notes: Vec<_> = prep.fk.iter().filter(|v| v.warning.is_some()).collect();
    if !rows.is_empty() {
        let n = rows.len();
        let head = match (n, prep.fk_more) {
            (_, true) => format!("More than {n} rows break foreign keys; the save isn't blocked."),
            (1, false) => "1 row breaks foreign keys; the save isn't blocked.".to_owned(),
            (n, false) => format!("{n} rows break foreign keys; the save isn't blocked."),
        };
        ui.label(head);
        ScrollArea::vertical()
            .id_salt("db-save-fk")
            .max_height(100.0)
            .show(ui, |ui| {
                for v in &rows {
                    let row = v
                        .rowid
                        .map_or_else(|| "a row".to_owned(), |r| format!("row {r}"));
                    small(
                        ui,
                        &format!("{} {row} → {}", plain(&v.table), plain(&v.parent)),
                    );
                }
            });
        // Under the list, so it shows whatever the list's scroll.
        if prep.fk_more {
            small(ui, "and more");
        }
    }
    for v in notes {
        let table = if v.table.is_empty() {
            "the database".to_owned()
        } else {
            plain(&v.table)
        };
        small(
            ui,
            &format!(
                "Foreign keys of {table} couldn't be checked: {}",
                plain(v.warning.as_deref().unwrap_or_default())
            ),
        );
    }
}

fn conflict_body(ui: &mut Ui, device: &str, path: &str, parts: &[DbPart]) -> Option<SaveAct> {
    let mut act = None;
    ui.heading("The database changed on the device");
    ui.add(Label::new(path).wrap());
    ui.add(
        Label::new(format!(
            "Since the copy was taken, {} changed on {device}.",
            part_names(parts)
        ))
        .wrap(),
    );
    small(
        ui,
        "Overwrite anyway writes your copy over it; what is there now is kept as a backup first.",
    );
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button("Overwrite anyway").clicked() {
            act = Some(SaveAct::Overwrite);
        }
        if primary_button(ui, true, "Cancel").clicked() {
            act = Some(SaveAct::Close);
        }
    });
    act
}
