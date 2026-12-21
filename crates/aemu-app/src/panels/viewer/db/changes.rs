//! The Changes list of an edit copy, Undo and the "Enforce foreign keys"
//! switch. Every change made to the copy (from the grid or the SQL box) is
//! kept in order; Undo asks the worker to rebuild the copy from its
//! baseline with all but the last (`Rebuild`), which swaps the copy in only
//! when every change replays as it ran. A replay that doesn't match leaves
//! the copy and the list as they were and offers "Discard changes". The
//! `values/` files of an undone change are left where they are (the copy's
//! folder owns them; nothing here removes a file).
//!
//! Each change is shown as `Change::display` made it (plain, at most 2 000
//! characters), with invisible format characters written out
//! (`escape_invisible`) and control characters drawn visibly
//! (`sanitize_line`).

use super::editgate::{CHANGE_RUNNING, COPY_UNKNOWN, EditState};
use super::{DbPane, error_line, small};
use aemu_core::sqlite::{CANT_UNDO, Change, DbRequest, MAX_CHANGES, RebuildOutcome, SqlError};
use aemu_core::{SAVE_RUNNING, escape_invisible, sanitize_line};
use egui::{Id, Modal, ScrollArea, Ui};

/// The most characters of one change read for the list (what
/// `Change::display` makes at most).
const LINE_CHARS: usize = 2_000;
/// Said while Undo runs.
pub const UNDO_RUNNING: &str = "Undo is running.";
/// Under the edit bar while a hidden Saving dialog's save writes.
pub const SAVE_HIDDEN: &str = "Saving… (the answer will show here)";
/// Said when there is nothing to undo.
pub const NOTHING_TO_UNDO: &str = "No changes to undo.";

/// The changes made to an edit copy, in order (at most `MAX_CHANGES`; the
/// edits stop there). `Debug` shows the count only.
#[derive(Default, Clone, PartialEq)]
pub struct ChangeLog {
    changes: Vec<Change>,
    /// Each change's shown line, made once when it is pushed (the list and
    /// the Save dialog draw them every frame).
    lines: Vec<String>,
}

impl std::fmt::Debug for ChangeLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeLog")
            .field("len", &self.changes.len())
            .finish()
    }
}

impl ChangeLog {
    pub fn push(&mut self, change: Change) {
        let n = self.changes.len() + 1;
        self.lines.push(format!("{n}. {}", shown_change(&change)));
        self.changes.push(change);
    }

    pub fn len(&self) -> usize {
        self.changes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn clear(&mut self) {
        self.changes.clear();
        self.lines.clear();
    }

    /// What Undo replays: every change but the last; `None` when there is
    /// nothing to undo.
    pub fn undo_request(&self) -> Option<Vec<Change>> {
        let (_, kept) = self.changes.split_last()?;
        Some(kept.to_vec())
    }

    /// The rebuild without the last change was swapped in.
    pub fn applied_undo(&mut self) {
        self.changes.pop();
        self.lines.pop();
    }

    /// The list as shown: `1. <change>`, in order, each one plain line (at
    /// most `MAX_CHANGES`, which the edits never pass).
    pub fn lines(&self) -> &[String] {
        self.lines.get(..MAX_CHANGES).unwrap_or(&self.lines)
    }
}

/// One change as one plain line: invisible format characters written out,
/// control characters drawn visibly.
pub fn shown_change(change: &Change) -> String {
    sanitize_line(&escape_invisible(&change.display(), LINE_CHARS), false)
}

/// "1 change", "3 changes".
pub fn count_text(n: usize) -> String {
    if n == 1 {
        "1 change".to_owned()
    } else {
        format!("{n} changes")
    }
}

/// What "Discard changes" asks.
pub fn discard_question(n: usize, app: &str) -> String {
    format!(
        "Discard {}? A fresh copy is taken from the device, which stops {app} again.",
        count_text(n)
    )
}

impl DbPane {
    /// The changes not yet saved.
    pub fn unsaved_changes(&self) -> usize {
        self.changes.len()
    }

    /// Whether Undo can run now, or why not.
    pub fn undo_ready(&self) -> Result<(), String> {
        if !self.edit.is_editing() {
            return Err(aemu_core::sqlite::BROWSE_ONLY.into());
        }
        if self.save.busy() {
            return Err(SAVE_RUNNING.into());
        }
        if self.save.stage.is_some() {
            return Err(super::savedlg::CLOSE_SAVE_DIALOG.into());
        }
        if self.undo_wait.is_some() {
            return Err(UNDO_RUNNING.into());
        }
        if self.copy_unknown.is_some() {
            return Err(COPY_UNKNOWN.into());
        }
        if self.change_wait.is_some() || self.fk_wait.is_some() {
            return Err(CHANGE_RUNNING.into());
        }
        if self.changes.is_empty() {
            return Err(NOTHING_TO_UNDO.into());
        }
        Ok(())
    }

    /// Undo: the copy is rebuilt from its baseline without the last change.
    pub fn undo(&mut self) {
        if self.undo_ready().is_err() {
            return;
        }
        let Some(changes) = self.changes.undo_request() else {
            return;
        };
        if self.query_running() {
            self.worker.cancel();
        }
        let ticket = self.next_ticket();
        self.send(DbRequest::Rebuild { ticket, changes });
        self.undo_wait = Some(ticket);
        self.undo_stopped = None;
        self.edit_error = None;
    }

    /// The rebuild's answer.
    pub(super) fn rebuilt(&mut self, answer: Result<RebuildOutcome, SqlError>) {
        self.undo_wait = None;
        match answer {
            Ok(RebuildOutcome::Done) => {
                self.changes.applied_undo();
                self.reload_all();
                // The rebuilt copy is a new connection: the switch is set
                // on it again.
                if self.fk_on {
                    self.send_foreign_keys(true);
                }
            }
            Ok(RebuildOutcome::Stopped { reason, .. }) => {
                self.undo_stopped = Some(reason);
            }
            Err(e) => self.edit_error = Some(format!("Couldn't undo: {e}")),
        }
    }

    /// The Undo dialog's choice: "Discard changes" (`true`) or Cancel.
    pub fn undo_choice(&mut self, discard: bool) {
        self.undo_stopped = None;
        if discard {
            self.discard();
        }
    }

    /// Whether "Enforce foreign keys" is on.
    #[cfg(test)]
    pub fn foreign_keys(&self) -> bool {
        self.fk_on
    }

    /// The switch was clicked: its state is sent to the worker.
    pub fn set_foreign_keys(&mut self, on: bool) {
        // The Save dialog's check holds only while the copy stays as it is.
        if !self.edit.is_editing()
            || on == self.fk_on
            || self.fk_wait.is_some()
            || self.save.stage.is_some()
        {
            return;
        }
        self.fk_on = on;
        self.send_foreign_keys(on);
    }

    fn send_foreign_keys(&mut self, on: bool) {
        let ticket = self.next_ticket();
        self.send(DbRequest::SetForeignKeys { ticket, on });
        self.fk_wait = Some((ticket, on));
    }

    /// The switch's answer: a refusal puts it back and says why.
    pub(super) fn foreign_keys_set(&mut self, on: bool, answer: Result<(), SqlError>) {
        self.fk_wait = None;
        if let Err(e) = answer {
            self.fk_on = !on;
            self.edit_error = Some(format!("Couldn't change Enforce foreign keys: {e}"));
        }
    }

    /// The edit line's second row: Undo, Save…, the switch, and the
    /// Changes list (shown on request), each off with why as small text.
    pub(super) fn changes_ui(&mut self, ui: &mut Ui) {
        if !matches!(self.edit, EditState::Editing(_)) {
            return;
        }
        if self.save_hidden() {
            small(ui, SAVE_HIDDEN);
        }
        let undo = self.undo_ready();
        let save = self.save_ready();
        let fk_busy = self.fk_wait.is_some() || self.save.busy();
        let n = self.changes.len();
        let mut clicked_undo = false;
        let mut clicked_save = false;
        let mut fk = self.fk_on;
        let mut show = self.show_changes;
        ui.horizontal_wrapped(|ui| {
            clicked_undo = ui
                .add_enabled(undo.is_ok(), egui::Button::new("Undo"))
                .clicked();
            clicked_save = ui
                .add_enabled(save.is_ok(), egui::Button::new("Save…"))
                .clicked();
            ui.add_enabled(
                !fk_busy,
                egui::Checkbox::new(&mut fk, "Enforce foreign keys"),
            );
            ui.add_enabled(
                n > 0,
                egui::Checkbox::new(&mut show, format!("Show changes ({n})")),
            );
        });
        match (&undo, &save) {
            (Err(u), Err(s)) if u == s => small(ui, u),
            (Err(u), Err(s)) => {
                small(ui, &format!("Undo: {u}"));
                small(ui, &format!("Save: {s}"));
            }
            (Err(u), Ok(())) => small(ui, &format!("Undo: {u}")),
            (Ok(()), Err(s)) => small(ui, &format!("Save: {s}")),
            (Ok(()), Ok(())) => {}
        }
        small(
            ui,
            "Enforce foreign keys is off at the start of each edit copy (SQLite's default; the app's own setting can't be known).",
        );
        if n == 0 {
            small(ui, "No changes to show.");
        }
        self.show_changes = show && n > 0;
        if self.show_changes {
            let lines = self.changes.lines();
            ScrollArea::vertical()
                .id_salt("db-changes")
                .max_height(140.0)
                .show(ui, |ui| {
                    for line in lines {
                        ui.add(egui::Label::new(line.as_str()).wrap());
                    }
                });
        }
        if fk != self.fk_on {
            self.set_foreign_keys(fk);
        }
        if clicked_undo {
            self.undo();
        }
        if clicked_save {
            self.ask_save();
        }
    }

    /// The Undo dialog, when a replay didn't match.
    pub(super) fn undo_dialog(&mut self, ctx: &egui::Context, id: &str) {
        let Some(reason) = self.undo_stopped.clone() else {
            return;
        };
        let mut choice = None;
        let modal = Modal::new(Id::unique(("db-undo", id))).show(ctx, |ui| {
            ui.set_max_width(440.0);
            ui.label(CANT_UNDO);
            if !reason.is_empty() {
                error_line(ui, &reason);
            }
            small(
                ui,
                "The copy and its changes are as they were. Discard changes takes a fresh copy from the device.",
            );
            ui.horizontal(|ui| {
                if ui.button("Discard changes").clicked() {
                    choice = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    choice = Some(false);
                }
            });
        });
        if choice.is_none() && modal.should_close() {
            choice = Some(false);
        }
        if let Some(discard) = choice {
            self.undo_choice(discard);
        }
    }
}
