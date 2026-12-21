//! Save, Restore backup… and the unsaved-edit prompt of the file viewer
//! (spec calls 1, 2, 5, 7 and 8; plan decisions 9 and 10).
//!
//! Every write to the device follows a click on a dialog that names the
//! file's full path and the device: the Save confirm, the conflict's
//! Overwrite anyway, the Restore confirm and the unsaved-edit prompt's
//! Save. Where the core would refuse a write, Save is disabled with the
//! reason as small text ([`Viewer::save_blocked`]); a refusal the core
//! makes anyway is shown as it says it. A save that failed keeps the edits
//! open and, when the file was touched, offers Restore backup….
//!
//! Nothing here logs; the dialogs draw paths and names plain
//! ([`sanitize_line`]).

use super::facts::small;
use super::{State, Viewer};
use crate::model::format_bytes;
use crate::panels::PanelKind;
use crate::panels::workspace::PromptChoice;
use crate::theme;
use crate::widgets::primary_button;
use aemu_core::{
    BackupInfo, CHANGED_ON_DEVICE, Command, DB_EDIT_ELSEWHERE, DbPart, DbSaveOutcome, DeviceKind,
    EncodeError, OffsetDateTime, SAVE_RUNNING, SaveRequest, ToolCommand, ToolUpdate, UserError,
    db_edit_block, db_owner, is_db_companion, sanitize_line, save_needs_root,
};
use egui::{Button, Id, Label, Modal, RichText, ScrollArea, Ui};
use std::sync::atomic::{AtomicU64, Ordering};

/// Said in the Save confirm (and the unsaved-edit prompt) before the
/// first write of the file since it was opened.
pub const BACKUP_FIRST: &str = "The original is kept as a backup first.";
/// Save disabled: a path only root can write on this device.
pub const ROOT_ONLY: &str = "Only root can write here: use a Research device";
/// Save disabled: the device stopped by itself while the file had edits.
pub const DEVICE_STOPPED: &str = "The device stopped. Your edits are kept here until you close \
     this file; Save is off until the device is running again.";
/// Save disabled: the file is over the edit cap and opened in pages.
pub const READ_ONLY: &str = "Read-only: files over 4 MiB can't be saved here";
/// Save disabled: the file isn't open (still reading, or it failed).
const NOT_OPEN: &str = "The file isn't open yet";
/// Save disabled: not all of the file was read, so a change on the device
/// can't be told.
const NOT_WHOLE: &str = "Only part of the file was read: open it again to save";
/// The conflict's choices.
pub const OVERWRITE_ANYWAY: &str = "Overwrite anyway";
pub const RELOAD: &str = "Reload";
/// Reload's own confirm.
pub const RELOAD_QUESTION: &str = "Discard your edits and load the device's version?";
/// The menu item and the failure's offer.
pub const RESTORE_BACKUP: &str = "Restore backup…";
/// The Restore confirm's button.
pub const RESTORE_CONFIRM: &str = "Restore";
/// The Restore window with nothing in it.
pub const NO_BACKUPS: &str = "No backups of this file yet";
const CANCEL: &str = "Cancel";
const CLOSE: &str = "Close";
/// The Restore window of a database with no database backups.
pub const NO_DB_BACKUPS: &str = "No database backups of this file yet";

/// What a database Restore's confirm asks (`time` local, 24-hour).
pub fn db_restore_question(time: &str, name: &str, device: &str, app: &str) -> String {
    format!(
        "Restore the backup from {time} to {name} on {device}? {app} will be stopped; what is there now is backed up first."
    )
}

/// A database backup's parts: "main file, -wal".
pub fn parts_text(b: &BackupInfo) -> String {
    let names: Vec<&str> = b
        .parts
        .iter()
        .map(|p| match p.part {
            DbPart::Main => "main file",
            DbPart::Wal => "-wal",
            DbPart::Journal => "-journal",
        })
        .collect();
    names.join(", ")
}

/// The most characters of a failure's details shown.
pub(super) const DETAILS_CHARS: usize = 400;

/// The numbers of save and restore requests (one counter for the app, so
/// an answer is never taken for another viewer's request).
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_request() -> u64 {
    NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
}

/// "This is a link to <target>; open the target to edit it".
pub fn link_reason(target: &str) -> String {
    format!(
        "This is a link to {}; open the target to edit it",
        sanitize_line(target, false)
    )
}

/// T4's error for a character Latin-1 can't hold, with its line.
fn latin1_reason(text: &str, e: &EncodeError) -> String {
    let EncodeError::NotLatin1 { at } = e;
    let line = text
        .get(..*at)
        .map_or(1, |head| head.bytes().filter(|b| *b == b'\n').count() + 1);
    format!("Line {line}: {e}")
}

/// The last part of a path, plain.
fn file_name(path: &str) -> String {
    let name = path.rsplit('/').find(|p| !p.is_empty()).unwrap_or(path);
    sanitize_line(name, false)
}

/// `2026-12-18 11:30:00`: a backup's time in the computer's local time,
/// on a 24-hour clock.
pub(super) fn made_text(t: OffsetDateTime) -> String {
    made_text_with(t, aemu_platform::local_offset_secs)
}

/// A file's modified time (seconds since 1970) in the computer's local time
/// on a 24-hour clock, as [`made_text`] shows a backup's; "—" when the
/// device's time is unknown or past what can be shown.
pub(crate) fn local_time_text(unix: Option<i64>) -> String {
    local_time(unix).unwrap_or_else(|| "—".to_owned())
}

/// [`local_time_text`], `None` where that shows "—".
pub(crate) fn local_time(unix: Option<i64>) -> Option<String> {
    unix.and_then(|u| OffsetDateTime::from_unix_timestamp(u).ok())
        .map(made_text)
}

/// [`made_text`] with `offset` giving the local offset in seconds at a
/// Unix time.
pub(super) fn made_text_with(t: OffsetDateTime, offset: impl Fn(i64) -> i32) -> String {
    let unix = t.unix_timestamp();
    let local = OffsetDateTime::from_unix_timestamp(unix.saturating_add(i64::from(offset(unix))))
        .unwrap_or(t);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.year(),
        u8::from(local.month()),
        local.day(),
        local.hour(),
        local.minute(),
        local.second()
    )
}

/// A dialog of the viewer's Save.
#[derive(Debug)]
pub(super) enum SaveDialog {
    /// "Save <name> on <device>?"; `Err` holds why Save is disabled.
    Confirm(Result<(), String>),
    /// The file changed on the device since it was opened.
    Conflict,
    /// Reload's own confirm.
    Reload,
    /// The save failed; the edits stay. `touched`: Restore backup… too.
    Failed { error: UserError, touched: bool },
}

/// A save or restore on its way.
#[derive(Debug)]
pub(super) struct Pending {
    request: u64,
    /// The bytes written (a save); `None` for a restore.
    bytes: Option<Vec<u8>>,
}

/// The Restore backup… window.
#[derive(Debug, Default)]
pub(super) struct RestoreWindow {
    /// The file's backups, newest first; `None` until they arrive.
    list: Option<Vec<BackupInfo>>,
    /// The backup whose Restore… was clicked: its confirm shows.
    confirm: Option<BackupInfo>,
    /// Why the last restore failed.
    error: Option<UserError>,
}

/// The viewer's save state.
#[derive(Debug, Default)]
pub(super) struct SaveFlow {
    pub(super) dialog: Option<SaveDialog>,
    pub(super) pending: Option<Pending>,
    pub(super) restore: Option<RestoreWindow>,
    /// A write since the file was opened kept its backup: later ones don't.
    saved_once: bool,
    /// Said under the toolbar after a save.
    pub(super) note: Option<String>,
    /// "Open the app" shows with the note and launches this package
    /// (after a database save or restore that opened the view again).
    pub(super) launch: Option<String>,
    /// The device's file is to be read again (Reload, or a restore).
    pub(super) reload: bool,
    /// The device stopped while the file had edits: they are kept, and
    /// nothing is written until it runs again.
    pub(super) device_down: bool,
}

impl SaveFlow {
    /// A dialog or the Restore window shows (keys go to it, Escape closes
    /// it rather than going back to the list).
    pub(super) fn showing(&self) -> bool {
        self.dialog.is_some() || self.restore.is_some()
    }
}

/// What a viewer's edits do now (the quit waits on it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditSave {
    /// No unsaved edits.
    Clean,
    /// A save is on its way.
    Saving,
    /// Edits are left: the save failed or met a conflict (the viewer says
    /// so).
    Failed,
}

impl Viewer {
    /// The device the file is on: its name for the dialogs, its kind for
    /// who can write.
    pub fn set_device(&mut self, name: &str, kind: DeviceKind) {
        if self.device_name != name {
            self.device_name = name.to_owned();
        }
        self.device_kind = kind;
    }

    /// Why nothing can be written to this file (Save and Restore), as the
    /// core would refuse it; `None` when a write can be tried.
    pub fn write_blocked(&self) -> Option<String> {
        if self.save.device_down {
            return Some(DEVICE_STOPPED.to_owned());
        }
        if let Some(target) = self
            .facts
            .facts
            .as_ref()
            .and_then(|f| f.link_target.as_deref())
        {
            return Some(link_reason(target));
        }
        // A database or its companion: only the Database view saves it.
        if self.is_sqlite() || is_db_companion(&self.path) {
            return Some(DB_EDIT_ELSEWHERE.to_owned());
        }
        match &self.state {
            State::Ready(_) => {}
            State::Paged(_) => return Some(READ_ONLY.to_owned()),
            _ => return Some(NOT_OPEN.to_owned()),
        }
        save_needs_root(self.device_kind == DeviceKind::Research, &self.path)
            .then(|| ROOT_ONLY.to_owned())
    }

    /// The device stopped (`true`) or runs again (`false`): Save is off
    /// while it is down; the edits stay.
    pub fn set_device_down(&mut self, down: bool) {
        self.save.device_down = down;
        if down {
            // Nothing can be written now; an open Save dialog closes (a
            // save on its way still gets its answer).
            self.save.dialog = None;
            self.save.restore = None;
        }
    }

    /// The device stopped while this file had edits.
    pub fn is_device_down(&self) -> bool {
        self.save.device_down
    }

    /// Why Save is disabled (the text's encoding is checked when Save is
    /// asked for); `None` when it can be tried.
    pub fn save_blocked(&self) -> Option<String> {
        self.write_blocked()
            .or_else(|| self.sha256.is_none().then(|| NOT_WHOLE.to_owned()))
    }

    /// The bytes Save writes now, or why they can't be made.
    fn bytes_to_save(&self) -> Result<Vec<u8>, String> {
        match self.current_bytes() {
            Some(Ok(bytes)) => Ok(bytes),
            Some(Err(e)) => {
                let text = match &self.state {
                    State::Ready(r) => r.editor.as_ref().map_or("", |ed| ed.text()),
                    _ => "",
                };
                Err(latin1_reason(text, &e))
            }
            None => Err(NOT_OPEN.to_owned()),
        }
    }

    /// Save (the button, ⌘S): the confirm opens, with Save disabled and
    /// its reason when it can't be written.
    pub fn ask_save(&mut self) {
        if self.save.dialog.is_some() || self.save.restore.is_some() {
            return;
        }
        let ready = match self.save_blocked() {
            Some(reason) => Err(reason),
            None => self.bytes_to_save().map(|_| ()),
        };
        self.save.dialog = Some(SaveDialog::Confirm(ready));
    }

    /// The Save confirm shows.
    #[cfg(test)]
    pub fn is_asking_save(&self) -> bool {
        matches!(self.save.dialog, Some(SaveDialog::Confirm(_)))
    }

    /// Closes the Save dialogs.
    #[cfg(test)]
    pub fn cancel_save(&mut self) {
        self.save.dialog = None;
    }

    /// A save or restore of this file is on its way (a Database view's
    /// save too, from its preparation on).
    pub fn is_saving(&self) -> bool {
        self.save.pending.is_some() || self.db_pane().is_some_and(|p| p.is_saving())
    }

    /// The request of the database save or restore writing on the device
    /// now: the view must stay to take its answer.
    pub(super) fn db_write_request(&self) -> Option<u64> {
        if !self.is_database_view() {
            return None;
        }
        match &self.save.pending {
            Some(p) => Some(p.request),
            None => self.db_pane().and_then(|p| p.writing_request()),
        }
    }

    /// The Database view's edit copy has changes not saved yet (a device
    /// stop keeps them, with Save off until the device runs again).
    pub fn db_unsaved(&self) -> bool {
        self.db_pane().is_some_and(|p| p.unsaved_changes() > 0)
    }

    /// A database save or restore is writing on the device now (the quit,
    /// a window close and a device stop wait for it).
    pub fn db_writing(&self) -> bool {
        self.db_write_request().is_some()
    }

    /// The Database view's Saving dialog is hidden while it writes: its
    /// answer is said as a notice too.
    pub fn db_save_hidden(&self) -> bool {
        self.db_pane().is_some_and(|p| p.save_hidden())
    }

    /// Back can't close the view now (a database save or restore runs).
    pub fn back_blocked(&self) -> bool {
        self.is_database_view() && self.is_saving()
    }

    /// A save of the edits is on its way, done, or left them.
    pub fn edit_save(&self) -> EditSave {
        if self.is_saving() {
            EditSave::Saving
        } else if self.is_dirty() || self.db_unsaved() {
            EditSave::Failed
        } else {
            EditSave::Clean
        }
    }

    /// Sends the save of the file as it is now (after the user's click on a
    /// dialog naming the file and the device); `overwrite`: even when it
    /// changed on the device. Returns the request's number, or why nothing
    /// was sent.
    pub fn save_now(&mut self, overwrite: bool, out: &mut Vec<Command>) -> Result<u64, String> {
        if self.save.pending.is_some() {
            return Err("A save of this file is still running".to_owned());
        }
        if let Some(reason) = self.save_blocked() {
            return Err(reason);
        }
        let bytes = self.bytes_to_save()?;
        let request = next_request();
        out.push(Command::Tool {
            id: self.id.clone(),
            cmd: ToolCommand::SaveFile(SaveRequest {
                path: self.path.clone(),
                bytes: bytes.clone().into(),
                opened_sha256: self.sha256.clone().unwrap_or_default(),
                overwrite_changed: overwrite,
                backup: !self.save.saved_once,
                pinned: vec![self.path.clone()],
                request,
            }),
        });
        self.save.pending = Some(Pending {
            request,
            bytes: Some(bytes),
        });
        self.save.note = None;
        Ok(request)
    }

    /// Takes `pending` when `path` and `request` are this viewer's.
    fn answer(&mut self, path: &str, request: u64) -> Option<Pending> {
        if path != self.path || self.save.pending.as_ref()?.request != request {
            return None;
        }
        self.save.pending.take()
    }

    /// `FileSaved`: the file on the device now has `sha256`. A save makes
    /// the edits the new start (no longer unsaved); a restore reads the
    /// file again. Returns whether it was this viewer's.
    pub fn saved(&mut self, path: &str, request: u64, sha256: &str) -> bool {
        let Some(pending) = self.answer(path, request) else {
            return false;
        };
        self.save.saved_once = true;
        self.save.dialog = None;
        match pending.bytes {
            Some(bytes) => {
                // The device has the saved bytes now: the next save is
                // checked against them.
                self.sha256 = Some(sha256.to_owned());
                // Edits typed while it saved are not in them: they stay
                // unsaved.
                let unchanged = matches!(self.current_bytes(), Some(Ok(now)) if now == bytes);
                if let State::Ready(r) = &mut self.state {
                    r.saved_as(bytes, unchanged);
                }
                self.save.note = Some(if unchanged {
                    format!("Saved on {}.", self.device_name)
                } else {
                    format!(
                        "Saved on {}. Edits made while it saved are not saved yet.",
                        self.device_name
                    )
                });
            }
            None => {
                self.save.restore = None;
                self.save.reload = true;
            }
        }
        true
    }

    /// `SaveConflict`: the file changed on the device since it was opened.
    pub fn conflict(&mut self, path: &str, request: u64) -> bool {
        if self.answer(path, request).is_none() {
            return false;
        }
        self.save.dialog = Some(SaveDialog::Conflict);
        true
    }

    /// `SaveFailed`: the edits stay; a restore's failure shows in its
    /// window.
    pub fn save_failed(
        &mut self,
        path: &str,
        request: u64,
        error: &UserError,
        touched: bool,
    ) -> bool {
        let Some(pending) = self.answer(path, request) else {
            return false;
        };
        if pending.bytes.is_none()
            && let Some(w) = self.save.restore.as_mut()
        {
            w.confirm = None;
            w.error = Some(error.clone());
            return true;
        }
        self.save.dialog = Some(SaveDialog::Failed {
            error: error.clone(),
            touched,
        });
        true
    }

    /// An answer to a database save or restore: a restore of this viewer
    /// is taken here (on success the database opens again from the
    /// device); a save goes to the Database view. Returns whether it was
    /// this viewer's.
    pub fn database_save_update(&mut self, update: &ToolUpdate) -> bool {
        let mine = |path: &str, request: u64| {
            path == self.path && self.save.pending.as_ref().map(|p| p.request) == Some(request)
        };
        match update {
            ToolUpdate::DatabaseSaved { path, request, .. } if mine(path, *request) => {
                self.save.pending = None;
                self.database_restored();
                true
            }
            ToolUpdate::DatabaseSaveFailed {
                path,
                request,
                error,
                outcome,
            } if mine(path, *request) => {
                self.save.pending = None;
                self.database_restore_failed(error, *outcome);
                true
            }
            _ => self.db_pane_mut().is_some_and(|p| p.save_update(update)),
        }
    }

    /// A database restore was written and checked: the window closes and
    /// the database opens again from the device.
    fn database_restored(&mut self) {
        let made = self
            .save
            .restore
            .as_ref()
            .and_then(|w| w.confirm.as_ref())
            .map(|b| made_text(b.made));
        let app = sanitize_line(&self.db_app(), false);
        self.save.restore = None;
        self.save.launch = db_owner(&self.path).map(|o| o.package);
        self.save.note = Some(match made {
            Some(t) => {
                format!("Restored the backup from {t} and checked it. {app} was not restarted.")
            }
            None => format!("Restored the backup and checked it. {app} was not restarted."),
        });
        self.reopen_database();
    }

    /// A database restore failed: its window says what the core said (or
    /// the outcome's text when it said nothing).
    fn database_restore_failed(&mut self, error: &UserError, outcome: DbSaveOutcome) {
        let mut error = error.clone();
        if error.next_step.is_empty() {
            error.next_step = outcome.restore_text().unwrap_or_default().to_owned();
        }
        if let Some(w) = self.save.restore.as_mut() {
            w.confirm = None;
            w.error = Some(error);
            // The state from before may be the newest backup now.
            self.pending.push(ToolCommand::ListBackups {
                path: self.path.clone(),
            });
        } else {
            self.save.note = Some(sanitize_line(
                &format!("{}. {}", error.title, error.next_step),
                false,
            ));
        }
    }

    /// Restore backup…: the window opens and the file's backups are asked
    /// for.
    pub fn open_restore(&mut self, out: &mut Vec<Command>) {
        self.save.dialog = None;
        self.save.restore = Some(RestoreWindow::default());
        out.push(Command::Tool {
            id: self.id.clone(),
            cmd: ToolCommand::ListBackups {
                path: self.path.clone(),
            },
        });
    }

    /// `Backups`: this file's backups, shown newest first.
    pub fn backups(&mut self, path: &str, mut list: Vec<BackupInfo>) {
        if path != self.path {
            return;
        }
        self.compare_backups(path, &list);
        // Text and database records never mix: each view lists its own.
        let database = self.is_database_view();
        if let Some(w) = self.save.restore.as_mut() {
            list.retain(|b| b.is_database() == database);
            list.sort_by_key(|b| std::cmp::Reverse(b.made));
            w.list = Some(list);
        }
    }

    /// Whether this file shows as a database (its Restore lists database
    /// records and writes them through `RestoreDatabase`).
    pub(super) fn is_database_view(&self) -> bool {
        matches!(self.state, State::Database(_))
    }

    /// Why Restore backup… can't write now; `None` when it can be tried.
    /// A database's goes by its owner (the core stops the app), not by the
    /// text save's rules.
    pub fn restore_blocked(&self) -> Option<String> {
        if !self.is_database_view() {
            return self.write_blocked();
        }
        if self.save.device_down {
            return Some(DEVICE_STOPPED.to_owned());
        }
        if let Some(target) = self
            .facts
            .facts
            .as_ref()
            .and_then(|f| f.link_target.as_deref())
        {
            return Some(link_reason(target));
        }
        let root = self.device_kind == DeviceKind::Research;
        if let Some(why) = db_edit_block(root, &self.path) {
            return Some(why.to_owned());
        }
        if self.db_pane().is_some_and(|p| p.is_saving()) {
            return Some(SAVE_RUNNING.to_owned());
        }
        None
    }

    /// The app a database restore stops (its package), or "the app".
    fn db_app(&self) -> String {
        db_owner(&self.path).map_or_else(|| "the app".to_owned(), |o| o.package)
    }

    /// Writes backup `b` over the file (after its confirm).
    pub(super) fn restore_now(&mut self, b: &BackupInfo, out: &mut Vec<Command>) {
        if self.save.pending.is_some() || self.restore_blocked().is_some() {
            return;
        }
        let database = self.is_database_view();
        if database != b.is_database() {
            return;
        }
        let request = next_request();
        self.save.launch = None;
        let cmd = if database {
            ToolCommand::RestoreDatabase {
                path: self.path.clone(),
                id: b.id.clone(),
                pinned: vec![self.path.clone()],
                request,
            }
        } else {
            ToolCommand::RestoreBackup {
                path: self.path.clone(),
                id: b.id.clone(),
                pinned: vec![self.path.clone()],
                request,
            }
        };
        out.push(Command::Tool {
            id: self.id.clone(),
            cmd,
        });
        self.save.pending = Some(Pending {
            request,
            bytes: None,
        });
        if let Some(w) = self.save.restore.as_mut() {
            w.error = None;
        }
    }

    /// The toolbar's Save…, with why it can't be used as small text.
    pub(super) fn save_button(&mut self, ui: &mut Ui) -> Option<String> {
        let blocked = self.write_blocked();
        let label = if self.is_saving() {
            "Saving…"
        } else {
            "Save…"
        };
        if ui
            .add_enabled(blocked.is_none() && !self.is_saving(), Button::new(label))
            .clicked()
        {
            self.ask_save();
        }
        blocked
    }

    /// The note under the toolbar after a save.
    pub(super) fn save_note(&self) -> Option<&str> {
        self.save.note.as_deref()
    }

    /// The Save dialogs and the Restore window, as modals.
    pub(super) fn save_dialogs(&mut self, ctx: &egui::Context, out: &mut Vec<Command>) {
        if self.save.restore.is_some() {
            self.restore_ui(ctx, out);
            return;
        }
        if self.save.dialog.is_none() {
            return;
        }
        let name = file_name(&self.path);
        let path = sanitize_line(&self.path, false);
        let device = sanitize_line(&self.device_name, false);
        let first = !self.save.saved_once;
        let mut action = None;
        let modal = Modal::new(Id::unique(("viewer-save", self.id.as_str()))).show(ctx, |ui| {
            ui.set_max_width(420.0);
            action = match &self.save.dialog {
                Some(SaveDialog::Confirm(ready)) => {
                    confirm_body(ui, &name, &device, &path, first, ready.as_ref().err())
                }
                Some(SaveDialog::Conflict) => conflict_body(ui, &device, &path),
                Some(SaveDialog::Reload) => reload_body(ui, &path),
                Some(SaveDialog::Failed { error, touched }) => failed_body(ui, error, *touched),
                None => None,
            };
        });
        if action.is_none() && modal.should_close() {
            action = Some(Act::Cancel);
        }
        match action {
            Some(Act::Save) => self.send_save(false, out),
            Some(Act::Overwrite) => self.send_save(true, out),
            Some(Act::AskReload) => self.save.dialog = Some(SaveDialog::Reload),
            Some(Act::Reload) => {
                self.save.dialog = None;
                self.save.reload = true;
            }
            Some(Act::Restore) => self.open_restore(out),
            Some(Act::Cancel) => self.save.dialog = None,
            None => {}
        }
    }

    /// Save or Overwrite anyway was clicked: the dialog closes, and a
    /// refusal made now (the text changed) shows as a failure.
    fn send_save(&mut self, overwrite: bool, out: &mut Vec<Command>) {
        self.save.dialog = None;
        if let Err(reason) = self.save_now(overwrite, out) {
            self.save.dialog = Some(SaveDialog::Confirm(Err(reason)));
        }
    }

    fn restore_ui(&mut self, ctx: &egui::Context, out: &mut Vec<Command>) {
        let name = file_name(&self.path);
        let path = sanitize_line(&self.path, false);
        let device = sanitize_line(&self.device_name, false);
        let blocked = self.restore_blocked();
        let restoring = self.is_saving();
        let dirty = self.is_dirty();
        let database = self.is_database_view();
        let app = sanitize_line(&self.db_app(), false);
        let unsaved = self.db_pane().map_or(0, |p| p.unsaved_changes());
        let Some(w) = self.save.restore.as_mut() else {
            return;
        };
        let mut close = false;
        let mut chosen: Option<BackupInfo> = None;
        let mut confirmed: Option<BackupInfo> = None;
        let modal = Modal::new(Id::unique(("viewer-restore", self.id.as_str()))).show(ctx, |ui| {
            ui.set_max_width(440.0);
            if let Some(b) = w.confirm.clone() {
                if database {
                    ui.add(
                        Label::new(
                            RichText::new(db_restore_question(
                                &made_text(b.made),
                                &name,
                                &device,
                                &app,
                            ))
                            .strong(),
                        )
                        .wrap(),
                    );
                    ui.add(Label::new(path.as_str()).wrap());
                    small(
                        ui,
                        &format!("{} · {}", format_bytes(b.size), parts_text(&b)),
                    );
                    small(
                        ui,
                        &format!(
                            "{app} isn't started again. The database opens again from the device afterwards."
                        ),
                    );
                    if unsaved > 0 {
                        small(
                            ui,
                            &format!(
                                "Your {} in the edit copy are discarded.",
                                if unsaved == 1 {
                                    "1 unsaved change".to_owned()
                                } else {
                                    format!("{unsaved} unsaved changes")
                                }
                            ),
                        );
                    }
                } else {
                    ui.heading(format!("Write this backup over {name} on {device}?"));
                    ui.add(Label::new(path.as_str()).wrap());
                    small(
                        ui,
                        &format!("Backup of {} · {}", made_text(b.made), format_bytes(b.size)),
                    );
                    small(ui, "What is on the device now is kept as a backup first.");
                }
                if dirty {
                    small(ui, "Your edits here are discarded.");
                }
                if let Some(reason) = &blocked {
                    small(ui, reason);
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    let label = if restoring {
                        "Restoring…"
                    } else {
                        RESTORE_CONFIRM
                    };
                    if primary_button(ui, blocked.is_none() && !restoring, label).clicked() {
                        confirmed = Some(b.clone());
                    }
                    if ui.button(CANCEL).clicked() {
                        w.confirm = None;
                    }
                });
                return;
            }
            ui.heading(format!("Backups of {name}"));
            ui.add(Label::new(path.as_str()).wrap());
            if let Some(e) = &w.error {
                error_lines(ui, e);
            }
            match &w.list {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        small(ui, "Reading the backups…");
                    });
                }
                Some(list) if list.is_empty() => {
                    small(ui, if database { NO_DB_BACKUPS } else { NO_BACKUPS });
                }
                Some(list) => {
                    small(ui, "Newest first. Times are this computer's local time.");
                    ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                        for b in list {
                            ui.horizontal(|ui| {
                                ui.label(if database {
                                    format!(
                                        "{} · {} · {}",
                                        made_text(b.made),
                                        format_bytes(b.size),
                                        parts_text(b)
                                    )
                                } else {
                                    format!("{} · {}", made_text(b.made), format_bytes(b.size))
                                });
                                if ui
                                    .add_enabled(blocked.is_none(), Button::new("Restore…"))
                                    .clicked()
                                {
                                    chosen = Some(b.clone());
                                }
                            });
                        }
                    });
                    if let Some(reason) = &blocked {
                        small(ui, reason);
                    }
                }
            }
            ui.add_space(8.0);
            if ui.button(CLOSE).clicked() {
                close = true;
            }
        });
        if !close && modal.should_close() && !restoring {
            if w.confirm.is_some() {
                w.confirm = None;
            } else {
                close = true;
            }
        }
        if let Some(b) = chosen {
            w.confirm = Some(b);
        }
        if close {
            self.save.restore = None;
        }
        if let Some(b) = confirmed {
            self.restore_now(&b, out);
        }
    }
}

/// What a click in a Save dialog asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Save,
    Overwrite,
    AskReload,
    Reload,
    Restore,
    Cancel,
}

fn confirm_body(
    ui: &mut Ui,
    name: &str,
    device: &str,
    path: &str,
    first: bool,
    blocked: Option<&String>,
) -> Option<Act> {
    let mut act = None;
    ui.heading(format!("Save {name} on {device}?"));
    ui.add(Label::new(path).wrap());
    if first {
        small(ui, BACKUP_FIRST);
    }
    if let Some(reason) = blocked {
        small(ui, reason);
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if primary_button(ui, blocked.is_none(), "Save").clicked() {
            act = Some(Act::Save);
        }
        if ui.button(CANCEL).clicked() {
            act = Some(Act::Cancel);
        }
    });
    act
}

fn conflict_body(ui: &mut Ui, device: &str, path: &str) -> Option<Act> {
    let mut act = None;
    ui.heading(CHANGED_ON_DEVICE);
    ui.add(Label::new(path).wrap());
    small(
        ui,
        &format!(
            "Overwrite anyway writes your edits over the version on {device} (it is kept as a \
             backup first on the first save). Reload drops your edits and loads it."
        ),
    );
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(OVERWRITE_ANYWAY).clicked() {
            act = Some(Act::Overwrite);
        }
        if ui.button(RELOAD).clicked() {
            act = Some(Act::AskReload);
        }
        if primary_button(ui, true, CANCEL).clicked() {
            act = Some(Act::Cancel);
        }
    });
    act
}

fn reload_body(ui: &mut Ui, path: &str) -> Option<Act> {
    let mut act = None;
    ui.heading(RELOAD_QUESTION);
    ui.add(Label::new(path).wrap());
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(RELOAD).clicked() {
            act = Some(Act::Reload);
        }
        if primary_button(ui, true, CANCEL).clicked() {
            act = Some(Act::Cancel);
        }
    });
    act
}

/// A failure's title, next step and details, plain.
fn error_lines(ui: &mut Ui, e: &UserError) {
    let color = theme::palette_of(ui).bad_text;
    ui.add(Label::new(RichText::new(sanitize_line(&e.title, false)).color(color)).wrap());
    if !e.next_step.is_empty() {
        ui.add(Label::new(sanitize_line(&e.next_step, false)).wrap());
    }
    if !e.details.is_empty() {
        let details: String = e.details.chars().take(DETAILS_CHARS).collect();
        small(ui, &sanitize_line(&details, false));
    }
}

fn failed_body(ui: &mut Ui, error: &UserError, touched: bool) -> Option<Act> {
    let mut act = None;
    error_lines(ui, error);
    small(ui, "Your edits are still open.");
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if touched && ui.button(RESTORE_BACKUP).clicked() {
            act = Some(Act::Restore);
        }
        if primary_button(ui, true, CLOSE).clicked() {
            act = Some(Act::Cancel);
        }
    });
    act
}

/// What happens once the unsaved edits are saved or discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterEdits {
    /// The viewer closes (Back).
    CloseFile,
    /// This file opens instead.
    Open(String),
    /// The Files tab is left for this one.
    LeaveTab(PanelKind),
    /// The window's close goes on (the workspace prompt is next).
    CloseWindow,
    /// The library's command for the device goes on.
    Device(DeviceAction),
    /// Nothing more (the quit waits on it itself).
    Nothing,
}

/// The library's commands that end a device run, held for unsaved edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAction {
    Stop,
    Restart,
    Delete,
}

impl DeviceAction {
    /// The device and action of a command that ends a device run.
    pub fn of(cmd: &Command) -> Option<(&str, DeviceAction)> {
        match cmd {
            Command::StopDevice(id) => Some((id, DeviceAction::Stop)),
            Command::RestartDevice(id) => Some((id, DeviceAction::Restart)),
            Command::DeleteDevice(id) => Some((id, DeviceAction::Delete)),
            _ => None,
        }
    }

    pub fn command(self, id: &str) -> Command {
        let id = id.to_owned();
        match self {
            DeviceAction::Stop => Command::StopDevice(id),
            DeviceAction::Restart => Command::RestartDevice(id),
            DeviceAction::Delete => Command::DeleteDevice(id),
        }
    }
}

/// Where the unsaved-edit prompt is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditsState {
    /// Waiting for a choice.
    Asking,
    /// Save was chosen: waiting for this request.
    Saving(u64),
    /// Saved: what follows runs at the next pass.
    Saved,
}

/// The prompt before something closes a file with unsaved edits (Save,
/// Discard, Cancel), like the workspace prompts. Its Save writes, so it
/// names the full path and the device as the Save confirm does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditsPrompt {
    /// The file's name, its full path and the device's name (plain).
    pub name: String,
    pub path: String,
    pub device: String,
    pub then: AfterEdits,
    pub state: EditsState,
    /// Why Save can't be used (Discard and Cancel still can).
    pub blocked: Option<String>,
    /// Save keeps a backup first.
    pub backup_first: bool,
    /// Not about edits: a database save or restore is writing, and what
    /// waits goes on once it ends (only Cancel can be clicked).
    pub writing: bool,
    /// About a Database view's unsaved edit-copy changes: Save opens the
    /// database's own Save flow, and the prompt hands over to it.
    pub database: bool,
}

impl EditsPrompt {
    pub fn new(
        name: String,
        path: String,
        device: String,
        then: AfterEdits,
        blocked: Option<String>,
        backup_first: bool,
    ) -> EditsPrompt {
        EditsPrompt {
            name,
            path,
            device,
            then,
            state: EditsState::Asking,
            blocked,
            backup_first,
            writing: false,
            database: false,
        }
    }
}

impl Viewer {
    /// The file's name when it has unsaved edits (a Database view's
    /// unsaved edit-copy changes too: the window close and the quit ask).
    pub fn unsaved_name(&self) -> Option<String> {
        (self.is_dirty() || self.db_unsaved()).then(|| file_name(&self.path))
    }

    /// Why the Database view's Save… can't be used now (the device stopped,
    /// a change still running, ...), or `Ok` when it can.
    pub fn db_save_ready(&self) -> Result<(), String> {
        // The window knows first; the pane hears it at its next draw.
        if self.is_device_down() {
            return Err(super::db::savedlg::DEVICE_DOWN.to_owned());
        }
        self.db_pane()
            .map_or_else(|| Err(NOT_OPEN.to_owned()), |p| p.save_ready())
    }

    /// Whether the Database view's Save flow shows.
    pub fn db_save_open(&self) -> bool {
        self.db_pane().is_some_and(|p| p.save_open())
    }

    /// The Database view's Save…: its own flow (the copy is prepared, then
    /// its confirm shows), as the button does.
    pub fn db_ask_save(&mut self) {
        if let Some(p) = self.db_pane_mut() {
            p.ask_save();
        }
    }

    /// `pruned` older backups were removed to stay within the caps: said
    /// under the toolbar with the save's note.
    pub fn pruned(&mut self, pruned: u32) {
        if pruned == 0 {
            return;
        }
        let more = match pruned {
            1 => "1 older backup was removed to stay within the limits.".to_owned(),
            n => format!("{n} older backups were removed to stay within the limits."),
        };
        self.save.note = Some(match self.save.note.take() {
            Some(note) => format!("{note} {more}"),
            None => more,
        });
    }

    /// The prompt for this viewer's unsaved edits before `then`, or `None`
    /// when there are none.
    /// While a database save or restore writes, a close (Back, opening
    /// another file, the window, Stop or Delete) waits for its answer
    /// instead; leaving the tab doesn't, since the view stays.
    pub fn edits_prompt(&self, then: AfterEdits) -> Option<EditsPrompt> {
        if let Some(request) = self.db_write_request() {
            if matches!(then, AfterEdits::LeaveTab(_)) {
                return None;
            }
            let mut p = EditsPrompt::new(
                file_name(&self.path),
                self.path.clone(),
                self.device_name.clone(),
                then,
                None,
                false,
            );
            p.state = EditsState::Saving(request);
            p.writing = true;
            return Some(p);
        }
        if !self.is_dirty() && self.db_unsaved() {
            // Fix round 1, I-2: a Database view's unsaved edit-copy changes
            // are asked about like a text file's edits. Save hands over to
            // the database's own Save flow (off with its reason, such as a
            // stopped device).
            let mut p = EditsPrompt::new(
                file_name(&self.path),
                self.path.clone(),
                self.device_name.clone(),
                then,
                self.db_save_ready().err(),
                false,
            );
            p.database = true;
            return Some(p);
        }
        self.is_dirty().then(|| {
            let blocked = self.save_blocked().or_else(|| self.bytes_to_save().err());
            EditsPrompt::new(
                file_name(&self.path),
                self.path.clone(),
                self.device_name.clone(),
                then,
                blocked,
                !self.save.saved_once,
            )
        })
    }
}

/// The prompt's note for a Database view's changes.
pub const DB_PROMPT_SAVE: &str = "These are unsaved changes in the database's edit copy. Save opens its Save dialog; what you asked for goes on once they are saved.";

/// The unsaved-edit prompt's contents; the choice made in this pass.
pub fn edits_prompt_body(ui: &mut Ui, p: &EditsPrompt) -> Option<PromptChoice> {
    let mut choice = None;
    ui.set_max_width(420.0);
    if p.writing {
        return writing_body(ui, p);
    }
    let saving = p.state != EditsState::Asking;
    ui.heading(format!(
        "Save your edits to {}?",
        sanitize_line(&p.name, false)
    ));
    ui.add(Label::new(sanitize_line(&p.path, false)).wrap());
    ui.label(format!(
        "Save writes them to the file on {}. Discard drops them.",
        sanitize_line(&p.device, false)
    ));
    if p.backup_first {
        small(ui, BACKUP_FIRST);
    }
    if p.database {
        small(ui, DB_PROMPT_SAVE);
    }
    if let Some(reason) = &p.blocked {
        small(ui, reason);
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        let label = if saving { "Saving…" } else { "Save" };
        if primary_button(ui, p.blocked.is_none() && !saving, label).clicked() {
            choice = Some(PromptChoice::Save);
        }
        if ui.add_enabled(!saving, Button::new("Discard")).clicked() {
            choice = Some(PromptChoice::Discard);
        }
        if ui.button(CANCEL).clicked() {
            choice = Some(PromptChoice::Cancel);
        }
    });
    choice
}

/// The wait for a database save or restore that is writing: only Cancel.
fn writing_body(ui: &mut Ui, p: &EditsPrompt) -> Option<PromptChoice> {
    ui.heading(format!(
        "{} is being saved on {}",
        sanitize_line(&p.name, false),
        sanitize_line(&p.device, false)
    ));
    ui.add(Label::new(sanitize_line(&p.path, false)).wrap());
    small(
        ui,
        "This goes on once the save has ended. Cancel stays here; the save goes on.",
    );
    ui.add_space(8.0);
    let mut choice = None;
    ui.horizontal_wrapped(|ui| {
        ui.spinner();
        if ui.button(CANCEL).clicked() {
            choice = Some(PromptChoice::Cancel);
        }
    });
    choice
}

/// The unsaved-edit prompt's modal; the choice made in this pass.
pub fn edits_prompt_ui(ctx: &egui::Context, id: &str, p: &EditsPrompt) -> Option<PromptChoice> {
    let mut choice = None;
    let modal = Modal::new(Id::unique(("viewer-edits", id))).show(ctx, |ui| {
        choice = edits_prompt_body(ui, p);
    });
    if choice.is_none() && modal.should_close() {
        choice = Some(PromptChoice::Cancel);
    }
    choice
}
