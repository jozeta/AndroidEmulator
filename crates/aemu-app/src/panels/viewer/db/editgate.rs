//! The edit gate: a database opens on a copy taken while its app runs,
//! which may be caught mid-write, so the first edit (a double-click on a
//! cell, Add row, Delete rows, a write in the SQL box or the header's
//! "Edit…") asks to stop the app and copy again. Yes sends `EditDatabase`;
//! the edit copy's arrival swaps the view's worker to edit mode on it; a
//! failure or a cancel leaves the view browsing, saying why. A path no app
//! owns (or one that needs root on a device without it) stays browse-only,
//! with the reason as small text beside a disabled "Edit…".

use super::{DbPane, error_line, small};
use aemu_core::sqlite::DbWorker;
use aemu_core::{DbEditCopy, ToolCommand, UserError, sanitize_line};
use egui::{Button, Id, Modal, Ui};
use std::path::PathBuf;

/// Said when edits can't be told apart from the copy any more (an Apply or
/// Execute given up on, an Undo whose swap failed): only Discard goes on.
pub const COPY_UNKNOWN: &str = "The last change may or may not have reached the copy, so its state is unknown. Discard changes to take a fresh copy from the device.";
/// Said past `MAX_CHANGES` (decision 5).
pub const TOO_MANY_CHANGES: &str = "Save or discard your changes before making more.";
/// Said while a change is on its way.
pub const CHANGE_RUNNING: &str = "A change is being made.";
/// Said while the edit copy is made.
pub const COPYING_NOW: &str = "The edit copy is being made.";

/// The question the first edit asks (spec, call 3).
pub fn edit_question(app: &str) -> String {
    format!("Editing needs a copy taken while {app} is stopped. Stop {app} and copy again?")
}

/// Said while the edit copy is made.
pub fn copying_text(app: &str) -> String {
    format!("Copying the database with {app} stopped…")
}

/// Said in edit mode.
pub fn editing_text(app: &str) -> String {
    format!("Editing a copy taken while {app} was stopped. Nothing is written to the device yet.")
}

/// Where the view is with editing. `Debug` shows lengths only (the copy's
/// own `Debug`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditState {
    /// Browsing the copy taken while the app ran; `block` says why this
    /// database can't be edited at all.
    Browse { block: Option<&'static str> },
    /// The question is on show.
    Asking,
    /// `EditDatabase` with this request was sent.
    Copying { request: u64 },
    /// The worker runs on this edit copy.
    Editing(Box<DbEditCopy>),
}

impl EditState {
    pub fn is_editing(&self) -> bool {
        matches!(self, EditState::Editing(_))
    }
}

/// A failed `EditDatabase` as one line.
fn failure_text(error: &UserError) -> String {
    let mut text = error.title.clone();
    if !error.next_step.is_empty() {
        text.push_str(". ");
        text.push_str(&error.next_step);
    }
    sanitize_line(&text, false)
}

impl DbPane {
    #[cfg(test)]
    pub fn edit_state(&self) -> &EditState {
        &self.edit
    }

    /// The app that is stopped for the edit copy (its package).
    pub(super) fn app_name(&self) -> String {
        self.owner
            .as_ref()
            .map_or_else(|| "the app".to_owned(), |o| o.package.clone())
    }

    /// The header's "Edit…".
    pub fn start_edit(&mut self) {
        self.request_edit();
    }

    /// An edit while browsing: asks the question, unless this database
    /// can't be edited (its reason already shows beside "Edit…").
    pub(super) fn request_edit(&mut self) {
        if self.edit == (EditState::Browse { block: None }) {
            self.edit = EditState::Asking;
            self.edit_error = None;
        }
    }

    /// "Discard changes": the same question, then a fresh edit copy; the
    /// copy on show stays until the new one arrives (or the answer is No,
    /// or the copy fails).
    pub fn discard(&mut self) {
        // A change on its way could still land in the copy (I3): wait. A
        // save writes this copy, and the Save dialog's check is of it: wait
        // for them too.
        if !self.edit.is_editing()
            || self.change_wait.is_some()
            || self.fk_wait.is_some()
            || self.undo_wait.is_some()
            || self.save.stage.is_some()
        {
            return;
        }
        if let EditState::Editing(copy) = std::mem::replace(&mut self.edit, EditState::Asking) {
            self.previous = Some(copy);
        }
        self.edit_error = None;
    }

    /// The question's answer: Yes asks the core for the edit copy.
    pub fn answer_edit(&mut self, yes: bool) {
        if self.edit != EditState::Asking {
            return;
        }
        if !yes {
            self.edit = self.back_from_copy();
            return;
        }
        let request = self.next_ticket();
        self.outbox.push(ToolCommand::EditDatabase {
            path: self.remote.clone(),
            request,
        });
        self.edit = EditState::Copying { request };
    }

    /// Where a question or a copy that didn't happen leaves the view: the
    /// edit copy it came from (Discard), or browsing.
    fn back_from_copy(&mut self) -> EditState {
        match self.previous.take() {
            Some(copy) => EditState::Editing(copy),
            None => EditState::Browse { block: None },
        }
    }

    /// The edit copy arrived. Taken when it answers this view's request:
    /// the worker opens it in edit mode and everything is read again from
    /// it. Returns the copy to close: the one the view had (taken), or this
    /// one (not taken).
    pub fn edit_copy(&mut self, copy: Box<DbEditCopy>) -> PathBuf {
        let asked = matches!(self.edit, EditState::Copying { request } if request == copy.request);
        if !asked || copy.remote != self.remote {
            return copy.paths.work.clone();
        }
        let old = std::mem::replace(&mut self.local, copy.paths.work.clone());
        self.worker = DbWorker::spawn_edit(copy.paths.clone(), aemu_platform::free_space);
        self.edit = EditState::Editing(copy);
        self.previous = None;
        self.changes.clear();
        self.copy_unknown = None;
        self.edit_error = None;
        // A new copy: the switch starts off, and nothing of the old one's
        // Undo or Save is awaited.
        self.fk_on = false;
        self.fk_wait = None;
        self.undo_wait = None;
        self.undo_stopped = None;
        self.show_changes = false;
        self.save = super::savedlg::SaveFlow::default();
        self.reload_all();
        old
    }

    /// `EditDatabase` `request` failed: the view goes back and says why.
    /// Returns whether it was this view's.
    pub fn edit_failed(&mut self, request: u64, error: &UserError) -> bool {
        if self.edit != (EditState::Copying { request }) {
            return false;
        }
        self.edit = self.back_from_copy();
        self.edit_error = Some(failure_text(error));
        true
    }

    /// The action `key` ended: a copy of this view's file that ended
    /// without an answer was cancelled (cleared by its key: a cancel
    /// carries no request).
    pub fn edit_ended(&mut self, key: &str) {
        if matches!(self.edit, EditState::Copying { .. })
            && key == aemu_core::keys::db_edit(&self.remote)
        {
            self.edit = self.back_from_copy();
            self.edit_error = Some("The edit copy was stopped before it was made.".into());
        }
    }

    /// The header's edit line: "Edit…" (off with why), the copy on its way
    /// (with Cancel), or edit mode with its changes and Discard changes.
    pub(super) fn edit_bar(&mut self, ui: &mut Ui) {
        let app = self.app_name();
        let mut start = false;
        let mut cancel = false;
        let mut discard = false;
        match &self.edit {
            EditState::Browse { block } => {
                let block = *block;
                ui.horizontal_wrapped(|ui| {
                    start = ui
                        .add_enabled(block.is_none(), Button::new("Edit…"))
                        .clicked();
                    if let Some(why) = block {
                        small(ui, why);
                    }
                });
            }
            EditState::Asking => {
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled(false, Button::new("Edit…"));
                    small(ui, "Answer the question to go on.");
                });
            }
            EditState::Copying { .. } => {
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    crate::widgets::muted(ui, copying_text(&app));
                    cancel = ui.button("Cancel").clicked();
                });
                small(ui, "Cancel stops the copy; the view stays as it is.");
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100));
            }
            EditState::Editing(_) => {
                let n = self.changes.len();
                let saving = self.save.busy();
                let running = self.change_wait.is_some() || self.undo_wait.is_some();
                let can_discard = (n > 0 || self.copy_unknown.is_some()) && !running && !saving;
                ui.horizontal_wrapped(|ui| {
                    crate::widgets::muted(ui, editing_text(&app));
                    crate::widgets::muted(ui, super::changes::count_text(n));
                    discard = ui
                        .add_enabled(can_discard, Button::new("Discard changes"))
                        .clicked();
                });
                if saving {
                    small(ui, aemu_core::SAVE_RUNNING);
                } else if running {
                    small(ui, CHANGE_RUNNING);
                } else if !can_discard {
                    small(ui, "No changes to discard.");
                }
            }
        }
        if self.copy_unknown.is_some() {
            error_line(ui, COPY_UNKNOWN);
        }
        if let Some(e) = &self.edit_error {
            error_line(ui, e);
        }
        self.changes_ui(ui);
        if start {
            self.start_edit();
        }
        if cancel {
            // Only this copy: other transfers of the device go on (I1).
            self.outbox
                .push(ToolCommand::CancelAction(aemu_core::keys::db_edit(
                    &self.remote,
                )));
        }
        if discard {
            self.discard();
        }
    }

    /// The question, while it is asked.
    pub(super) fn question_ui(&mut self, ctx: &egui::Context, id: &str) {
        if self.edit != EditState::Asking {
            return;
        }
        let app = self.app_name();
        let discarding = self.previous.is_some();
        let n = self.changes.len();
        let mut answer = None;
        let modal = Modal::new(Id::unique(("db-edit-question", id))).show(ctx, |ui| {
            if discarding && n == 0 {
                ui.label("Discard this copy and take a fresh one from the device?");
                ui.label(edit_question(&app));
            } else if discarding {
                ui.label(super::changes::discard_question(n, &app));
            } else {
                ui.label(edit_question(&app));
            }
            small(
                ui,
                &format!(
                    "{app} is stopped (force-stop) while the database is copied, and isn't started again. Nothing is written to the device until you save."
                ),
            );
            ui.horizontal(|ui| {
                if ui.button("Stop and copy").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        if answer.is_none() && modal.should_close() {
            answer = Some(false);
        }
        if let Some(a) = answer {
            self.answer_edit(a);
        }
    }
}
