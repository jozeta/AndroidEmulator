//! Lab mode in the Workspace tab (M7 F18, D18.2 to D18.5).
//!
//! "Load lab…" copies a `.aemulab` pack into the workspace (the core checks
//! it); the tab then lists its challenges, each with a flag field and its
//! result line, its hints (each revealed after "Reveal hint 2 of 3?"), and
//! the user's notes on it (saved a second after the last edit). The apps'
//! links are selectable text with "Copy link": the app never opens them.
//! "New lab pack…" is the author tool, "Write-up…" the Markdown write-up
//! through the same secret check as the export preview.
//!
//! Every text of a pack (titles, descriptions, hints, links) and every note
//! may come from someone else's file: each is drawn as plain text through
//! [`clean`] or [`clean_block`], cut at its cap. The flag the user types is
//! held wiped-on-drop, handed to the core as a `SecretText` and gone from
//! the field at once; it is never in `Debug`, a log, `ui_state` or a file.

use super::app_report::clean;
use super::menu::small_note;
use crate::pickers::Pick;
use crate::widgets::{muted, primary_button};
use aemu_core::{
    Command, DraftChallenge, FlagCheck, LOOKS_LIKE_FLAG, LabApp, LabUpdate, LabView,
    MAX_CHALLENGE_NOTES, MAX_CHALLENGES, MAX_DESCRIPTION, MAX_HINT, MAX_HINTS, MAX_LAB_APPS,
    MAX_LINK, OffsetDateTime, PackDraft, SecretText, WorkspaceCommand, WriteUpPreview,
};
use egui::{CollapsingHeader, Label, Modal, RichText, ScrollArea, TextEdit, Ui};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const LAB: &str = "Lab";
pub const LOAD_LAB: &str = "Load lab…";
pub const NEW_PACK: &str = "New lab pack…";
pub const WRITE_UP: &str = "Write-up…";
pub const CHECK: &str = "Check";
pub const CHECKING: &str = "Checking…";
pub const COPY_LINK: &str = "Copy link";
pub const REVEAL_HINT: &str = "Reveal hint";
pub const REVEAL: &str = "Reveal";
pub const CANCEL: &str = "Cancel";
pub const USE_AS_HIGHLIGHT: &str = "Use as Highlight";
pub const SAVE_PACK: &str = "Save…";
pub const SAVE_WRITE_UP: &str = "Save…";
pub const ADD_APP: &str = "Add app";
pub const ADD_CHALLENGE: &str = "Add challenge";
pub const REMOVE: &str = "Remove";
/// A correct flag.
pub const CORRECT: &str = "Correct: the challenge is solved.";
/// A flag that is neither this one nor in its format.
pub const WRONG: &str = "That's not the flag.";
/// Under an empty flag field (Check is off).
pub const TYPE_A_FLAG: &str = "Type a flag to check it.";
/// Under Check while another challenge's flag is being checked.
pub const ANOTHER_CHECK: &str = "Another flag is being checked.";
pub const FLAG_NOT_SAVED: &str =
    "The flag is checked against the pack's hash, then forgotten; only the attempt is counted.";
pub const ALL_HINTS_SHOWN: &str = "Every hint of this challenge is shown.";
pub const NO_HINTS: &str = "This challenge has no hints.";
pub const LINKS_NOT_OPENED: &str = "The app never opens these links. Copy one to open it yourself.";
pub const LINK_COPIED: &str = "Link copied";
/// After "Use as Highlight" added the flag format.
pub const HIGHLIGHT_ADDED: &str = "The flag format is in Highlights now.";
pub const NO_LAB: &str = "No lab is loaded. A lab pack (.aemulab) holds challenges whose flags \
     you check here; the pack keeps only each flag's hash.";
pub const IMPORTED_PROGRESS: &str = "This workspace was imported: its lab progress is what the \
     file says, not proof that anything was solved.";
pub const SAVING_NOTES_FIRST: &str = "Saving your notes first…";
/// Under Write-up… while a Load lab… is on its way.
pub const LOADING_LAB: &str = "Loading the lab…";
/// In the write-up dialog when the lab changed while it was open.
pub const LAB_CHANGED: &str =
    "The lab changed while this was open, so the list was made again and nothing is ticked.";
pub const NOTES_HINT: &str =
    "Your notes on this challenge, saved as you type. They go in the write-up.";
pub const NOTES_CUT: &str =
    "Notes on a challenge are limited to 64 KiB; the text past that was cut.";
pub const WRITE_UP_HINT: &str = "A Markdown write-up in challenge order: each challenge's \
     status, solved time, hints used and your notes. Flags are never in it.";
pub const NO_SECRETS: &str = "Nothing in the write-up looks like a secret.";
pub const SECRETS_LEFT_OUT: &str =
    "These look like they hold secrets and are left out unless ticked:";
pub const SAVING_PACK: &str = "Saving the pack…";
pub const MAX_APPS_REACHED: &str = "A pack holds at most 20 apps.";
pub const MAX_CHALLENGES_REACHED: &str = "A pack holds at most 200 challenges.";

/// Notes are saved this long after the last edit.
pub const NOTES_SAVE_DELAY: Duration = Duration::from_secs(1);
/// Characters of a title, a name or an author shown.
const LINE_CHARS: usize = 200;
/// Characters of an error shown.
const ERROR_CHARS: usize = 300;

/// `text` as plain lines (no control, bidi or format characters), cut at
/// `max` characters with "…".
pub fn clean_block(text: &str, max: usize) -> String {
    let plain = aemu_core::sanitize_text(text);
    match plain.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &plain[..i]),
        None => plain,
    }
}

/// The confirm before hint `next` (from 1) of `total` shows.
pub fn hint_confirm_text(next: usize, total: usize) -> String {
    format!("Reveal hint {next} of {total}?")
}

/// "Solved 2026-12-21 14:05" at `at`'s own offset (24-hour).
pub fn solved_text(at: OffsetDateTime) -> String {
    format!(
        "Solved {:04}-{:02}-{:02} {:02}:{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute()
    )
}

/// The author tool's draft inside a [`Pick`]: compared field by field;
/// `Debug` shows lengths only (never a flag).
#[derive(Clone)]
pub struct DraftBox(pub Box<PackDraft>);

impl PartialEq for DraftBox {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (&self.0, &other.0);
        a.title == b.title
            && a.author == b.author
            && a.description == b.description
            && a.apps == b.apps
            && a.challenges == b.challenges
            && a.flags == b.flags
    }
}

impl Eq for DraftBox {}

impl std::fmt::Debug for DraftBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// What the lab section asks of the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabRequest {
    /// A file picker (Load lab…, the write-up's and the pack's Save…).
    Pick(Pick),
    /// "Use as Highlight": this flag format as a regex Highlights word.
    UseAsHighlight(String),
}

/// The lab section of one device window's Workspace tab.
#[derive(Default)]
pub struct LabPanel {
    /// The workspace open on the device.
    workspace: Option<String>,
    /// Its lab as the core last sent it.
    view: Option<Arc<LabView>>,
    /// Each challenge's flag field (wiped on drop).
    flags: BTreeMap<String, Zeroizing<String>>,
    /// The flag fields drawn (their egui ids), whose state is dropped when
    /// the lab goes: egui's undo history keeps plain copies of a flag typed
    /// and never checked.
    flag_fields: Vec<egui::Id>,
    /// Flag fields of a lab gone (another workspace), dropped at the next
    /// [`LabPanel::forget_stale`].
    stale_fields: Vec<egui::Id>,
    /// The challenge whose flag is being checked.
    checking: Option<String>,
    /// Each challenge's last check.
    results: BTreeMap<String, FlagCheck>,
    /// The last failure (plain text).
    error: Option<String>,
    /// The challenge whose next hint waits for its confirm.
    confirm_hint: Option<String>,
    /// Each challenge's notes as edited.
    notes: BTreeMap<String, String>,
    /// Notes edited and not written yet: since when unchanged (set at the
    /// first poll after the edit).
    dirty: BTreeMap<String, Option<Instant>>,
    /// Notes sent and not yet seen in a lab from the core, by challenge:
    /// the text sent. A lab without them (an older answer) changes neither
    /// the notes shown nor this.
    sent: BTreeMap<String, String>,
    /// Load lab… was asked for and hasn't been answered (or cancelled).
    loading: bool,
    /// Challenges whose notes reached the cap.
    notes_cut: BTreeSet<String>,
    outbox: Vec<Command>,
    requests: Vec<LabRequest>,
    /// What the last Copy link or Use as Highlight did.
    note: Option<String>,
    /// The author tool, while open.
    pub author: Option<AuthorForm>,
    /// The write-up dialog, while open.
    pub write_up: Option<WriteUpDialog>,
}

impl std::fmt::Debug for LabPanel {
    // Counts only: never a flag, a note or the pack's text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabPanel")
            .field("workspace", &self.workspace.is_some())
            .field("view", &self.view)
            .field(
                "flags",
                &self.flags.values().map(|f| f.len()).collect::<Vec<_>>(),
            )
            .field("checking", &self.checking.is_some())
            .field("results", &self.results.len())
            .field("notes", &self.notes.len())
            .field("dirty", &self.dirty.len())
            .field("author", &self.author)
            .finish()
    }
}

impl LabPanel {
    /// The workspace open on the device; another one starts the section
    /// over (its waiting notes are kept for [`LabPanel::flush_notes`]).
    pub fn set_workspace(&mut self, id: Option<&str>) {
        if self.workspace.as_deref() == id {
            return;
        }
        let waiting = self.flush_notes();
        let stale = self.take_field_ids();
        *self = LabPanel {
            workspace: id.map(str::to_owned),
            author: self.author.take(),
            outbox: waiting,
            stale_fields: stale,
            ..LabPanel::default()
        };
    }

    /// The ids of every flag field drawn or waiting to be dropped, taken
    /// out (the panel is about to be made again: see
    /// [`LabPanel::forget_later`]).
    pub fn take_field_ids(&mut self) -> Vec<egui::Id> {
        let mut ids = std::mem::take(&mut self.stale_fields);
        ids.append(&mut self.flag_fields);
        ids
    }

    /// Flag fields of a lab gone, dropped at the next
    /// [`LabPanel::forget_stale`].
    pub fn forget_later(&mut self, ids: Vec<egui::Id>) {
        self.stale_fields.extend(ids);
    }

    /// Every pass of the window: drops the state of the flag fields of a
    /// lab gone.
    pub fn forget_stale(&mut self, ctx: &egui::Context) {
        if self.stale_fields.is_empty() {
            return;
        }
        let ids = std::mem::take(&mut self.stale_fields);
        forget_text_states(ctx, &ids);
    }

    /// The window closes: drops the state of every flag field, the
    /// challenges' and the author form's.
    pub fn forget_fields(&mut self, ctx: &egui::Context) {
        let ids = self.take_field_ids();
        forget_text_states(ctx, &ids);
        if let Some(form) = &self.author {
            form.forget_flags(ctx);
        }
    }

    /// The workspace's lab as the app last heard it; true if it changed.
    /// Notes not being edited take the lab's.
    pub fn set_view(&mut self, view: Option<Arc<LabView>>) -> bool {
        if let Some(v) = &view {
            self.settle(v);
        }
        let same = match (&self.view, &view) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
            (None, None) => true,
            _ => false,
        };
        if same {
            return false;
        }
        if let Some(v) = &view {
            for p in &v.progress.challenges {
                // Notes being edited or still on their way keep what the
                // user typed: a late lab never rolls them back.
                if !self.dirty.contains_key(&p.id) && !self.sent.contains_key(&p.id) {
                    self.notes
                        .insert(p.id.clone(), clean_block(&p.notes, MAX_CHALLENGE_NOTES));
                }
            }
            // An open write-up previews this lab now, with no tick kept.
            if let Some(d) = &mut self.write_up {
                d.rebuild(v);
            }
        }
        self.view = view;
        true
    }

    /// Notes the core now holds as sent are no longer on their way.
    fn settle(&mut self, view: &LabView) {
        self.sent.retain(|id, text| {
            !view
                .progress
                .challenges
                .iter()
                .any(|p| &p.id == id && p.notes == *text)
        });
    }

    /// Why Write-up… is off now, if it is.
    fn write_up_blocked(&self) -> Option<&'static str> {
        if self.loading {
            Some(LOADING_LAB)
        } else if !self.dirty.is_empty() || !self.sent.is_empty() {
            Some(SAVING_NOTES_FIRST)
        } else {
            None
        }
    }

    /// The lab shown (for the assessment report).
    pub fn view(&self) -> Option<&Arc<LabView>> {
        self.view.as_ref()
    }

    /// A lab answer for workspace `id` (empty: a lab pack's save).
    pub fn on_update(&mut self, id: &str, update: &LabUpdate) {
        if id.is_empty() {
            if let Some(form) = &mut self.author
                && form.saving
            {
                match update {
                    LabUpdate::Saved(_) => self.author = None,
                    LabUpdate::Failed(e) => {
                        form.saving = false;
                        form.error = Some(error_text(e));
                    }
                    LabUpdate::Loaded(_) | LabUpdate::Flag(_) | LabUpdate::Hint { .. } => {}
                }
            }
            return;
        }
        if self.workspace.as_deref() != Some(id) {
            return;
        }
        match update {
            LabUpdate::Flag(check) => {
                if let Some(c) = self.checking.take() {
                    self.results.insert(c, *check);
                }
                self.error = None;
            }
            // Each failure ends only what it is about.
            LabUpdate::Failed(e) => {
                match e.title.as_str() {
                    aemu_core::FLAG_CHECK_FAILED => self.checking = None,
                    aemu_core::LAB_NOTES_FAILED => self.sent.clear(),
                    aemu_core::LAB_LOAD_FAILED => self.loading = false,
                    _ => {}
                }
                self.error = Some(error_text(e));
            }
            LabUpdate::Hint { .. } | LabUpdate::Saved(_) => self.error = None,
            // The lab itself comes through `set_view`; its answer ends a
            // load and the wait for notes it holds.
            LabUpdate::Loaded(view) => {
                self.loading = false;
                self.settle(view);
            }
        }
    }

    /// The file picker was cancelled: the author form can save again, and
    /// a Load lab… is not on its way.
    pub fn pick_cancelled(&mut self, pick: &Pick) {
        match pick {
            Pick::SaveLabPack { .. } => {
                if let Some(form) = &mut self.author {
                    form.saving = false;
                }
            }
            Pick::OpenLabPack { .. } => self.loading = false,
            _ => {}
        }
    }

    /// What "Use as Highlight" did (said under the result line).
    pub fn set_note(&mut self, text: String) {
        self.note = Some(text);
    }

    /// Takes the text of challenge `id`'s notes as edited (the field's
    /// change), cut at [`MAX_CHALLENGE_NOTES`].
    pub fn edit_notes(&mut self, id: &str, text: &str) {
        let mut text = text.to_owned();
        if cut_at(&mut text, MAX_CHALLENGE_NOTES) {
            self.notes_cut.insert(id.to_owned());
        }
        self.notes.insert(id.to_owned(), text);
        self.dirty.insert(id.to_owned(), None);
    }

    /// Every pass: writes notes unchanged for [`NOTES_SAVE_DELAY`]; how long
    /// until the next is due.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Command>) -> Option<Duration> {
        let mut due: Option<Duration> = None;
        let mut ready = vec![];
        for (id, since) in &mut self.dirty {
            let since = *since.get_or_insert(now);
            let waited = now.saturating_duration_since(since);
            if waited >= NOTES_SAVE_DELAY {
                ready.push(id.clone());
            } else {
                let left = NOTES_SAVE_DELAY - waited;
                due = Some(due.map_or(left, |d| d.min(left)));
            }
        }
        for id in ready {
            self.write_notes(&id);
        }
        out.append(&mut self.outbox);
        due
    }

    fn write_notes(&mut self, challenge: &str) {
        self.dirty.remove(challenge);
        let Some(ws) = self.workspace.clone() else {
            return;
        };
        let text = self.notes.get(challenge).cloned().unwrap_or_default();
        self.sent.insert(challenge.to_owned(), text.clone());
        self.outbox
            .push(Command::Workspace(WorkspaceCommand::SetLabNotes {
                id: ws,
                challenge: challenge.to_owned(),
                text,
            }));
    }

    /// Every waiting notes change as a command now (the window closes,
    /// another workspace opens).
    pub fn flush_notes(&mut self) -> Vec<Command> {
        self.flush_pending();
        std::mem::take(&mut self.outbox)
    }

    /// Writes every waiting notes change now; the commands go out with the
    /// next [`LabPanel::poll`].
    pub fn flush_pending(&mut self) {
        let ids: Vec<String> = self.dirty.keys().cloned().collect();
        for id in ids {
            self.write_notes(&id);
        }
    }

    /// What the section asked of the window.
    pub fn take_requests(&mut self) -> Vec<LabRequest> {
        std::mem::take(&mut self.requests)
    }

    /// Types `text` into challenge `id`'s flag field (as the user would).
    #[cfg(test)]
    pub fn set_flag(&mut self, id: &str, text: &str) {
        *self.flags.entry(id.to_owned()).or_default() = Zeroizing::new(text.to_owned());
    }

    /// Challenge `id`'s flag field as it is now.
    #[cfg(test)]
    pub fn flag_text(&self, id: &str) -> &str {
        self.flags.get(id).map_or("", |f| f.as_str())
    }

    /// Sends challenge `id`'s typed flag (trimmed by the core) and empties
    /// the field: the text moves into the command, no copy stays.
    fn submit(&mut self, ui: &Ui, field: egui::Id, challenge: &str, out: &mut Vec<Command>) {
        let Some(ws) = self.workspace.clone() else {
            return;
        };
        let Some(flag) = self.flags.get_mut(challenge) else {
            return;
        };
        if flag.trim().is_empty() || self.checking.is_some() {
            return;
        }
        let text = std::mem::take(&mut **flag);
        // The field's undo history holds what was typed: dropped too.
        ui.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(field));
        self.checking = Some(challenge.to_owned());
        self.results.remove(challenge);
        self.note = None;
        out.push(Command::Workspace(WorkspaceCommand::SubmitFlag {
            id: ws,
            challenge: challenge.to_owned(),
            flag: SecretText::new(text),
        }));
    }
}

/// The flag field of challenge `challenge` in `device`'s window (a fixed
/// id, so its state can be dropped).
pub fn flag_field_id(device: &str, challenge: &str) -> egui::Id {
    egui::Id::unique(("lab-flag", device, challenge))
}

/// Drops the text fields' state at `ids` (with its undo history).
fn forget_text_states(ctx: &egui::Context, ids: &[egui::Id]) {
    ctx.data_mut(|d| {
        for id in ids {
            d.remove::<egui::text_edit::TextEditState>(*id);
        }
    });
}

/// Cuts `text` to `max` bytes on a character boundary; whether it was cut.
fn cut_at(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

fn error_text(e: &aemu_core::UserError) -> String {
    let text = if e.next_step.is_empty() {
        e.title.clone()
    } else {
        format!("{} {}", e.title, e.next_step)
    };
    clean(&text, ERROR_CHARS)
}

fn bad_line(ui: &mut Ui, text: &str) {
    let color = crate::theme::palette_of(ui).bad_text;
    ui.add(Label::new(RichText::new(text).color(color)).wrap());
}

/// The lab section: Load lab… and New lab pack… without a lab; with one,
/// its title, apps, challenges and Write-up…. `imported`: the workspace
/// came from someone else's file.
pub fn show_lab(
    ui: &mut Ui,
    panel: &mut LabPanel,
    device: &str,
    imported: bool,
    out: &mut Vec<Command>,
) {
    ui.add_space(8.0);
    ui.label(RichText::new(LAB).strong());
    let Some(ws) = panel.workspace.clone() else {
        return;
    };
    let view = panel.view.clone();
    match &view {
        None => muted(ui, NO_LAB),
        Some(v) => lab_header(ui, panel, v, imported),
    }
    if let Some(e) = &panel.error {
        bad_line(ui, e);
    }
    // What the last Copy link or Use as Highlight did, said once.
    if let Some(note) = &panel.note {
        small_note(ui, note);
    }
    if let Some(v) = &view {
        for (i, (c, p)) in v
            .pack
            .challenges
            .iter()
            .zip(&v.progress.challenges)
            .enumerate()
        {
            challenge_ui(ui, panel, device, i + 1, c, p, out);
        }
    }
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(LOAD_LAB).clicked() {
            panel.loading = true;
            panel
                .requests
                .push(LabRequest::Pick(Pick::OpenLabPack { id: ws.clone() }));
        }
        if ui.button(NEW_PACK).clicked() && panel.author.is_none() {
            panel.author = Some(AuthorForm::default());
        }
        if let Some(v) = &view {
            let blocked = panel.write_up_blocked();
            if ui
                .add_enabled(blocked.is_none(), egui::Button::new(WRITE_UP))
                .clicked()
            {
                panel.write_up = Some(WriteUpDialog::new(&ws, v));
            }
            if let Some(why) = blocked {
                small_note(ui, why);
            }
        }
    });
    dialogs(ui, panel);
}

fn lab_header(ui: &mut Ui, panel: &mut LabPanel, v: &LabView, imported: bool) {
    let pack = &v.pack;
    ui.label(RichText::new(clean(&pack.title, LINE_CHARS)).heading());
    if !pack.author.trim().is_empty() {
        muted(ui, format!("By {}", clean(&pack.author, LINE_CHARS)));
    }
    if !pack.description.trim().is_empty() {
        ui.add(Label::new(clean_block(&pack.description, MAX_DESCRIPTION)).wrap());
    }
    muted(
        ui,
        format!("Solved {} of {}", v.solved(), pack.challenges.len()),
    );
    if imported {
        small_note(ui, IMPORTED_PROGRESS);
    }
    if pack.apps.is_empty() {
        return;
    }
    ui.add_space(4.0);
    for (i, app) in pack.apps.iter().enumerate() {
        ui.push_id(("lab-app", i), |ui| {
            ui.label(RichText::new(clean(&app.name, LINE_CHARS)).strong());
            if !app.note.trim().is_empty() {
                ui.add(Label::new(clean_block(&app.note, MAX_DESCRIPTION)).wrap());
            }
            if !app.link.trim().is_empty() {
                let link = clean(&app.link, MAX_LINK);
                ui.horizontal_wrapped(|ui| {
                    // Text, never a hyperlink: a click selects, nothing opens.
                    ui.add(Label::new(RichText::new(&link).monospace()).selectable(true));
                    if ui.button(COPY_LINK).clicked() {
                        ui.ctx().copy_text(link.clone());
                        panel.note = Some(LINK_COPIED.to_owned());
                    }
                });
            }
        });
    }
    small_note(ui, LINKS_NOT_OPENED);
}

fn challenge_ui(
    ui: &mut Ui,
    panel: &mut LabPanel,
    device: &str,
    n: usize,
    c: &aemu_core::Challenge,
    p: &aemu_core::ChallengeProgress,
    out: &mut Vec<Command>,
) {
    let title = clean(&c.title, LINE_CHARS);
    let header = match p.solved_at {
        Some(at) => format!("{n}. {title} · {}", solved_text(aemu_core::local_time(at))),
        None => format!("{n}. {title}"),
    };
    CollapsingHeader::new(header)
        .id_salt(("lab-challenge", device, &c.id))
        .default_open(p.solved_at.is_none())
        .show(ui, |ui| {
            if !c.description.trim().is_empty() {
                ui.add(Label::new(clean_block(&c.description, MAX_DESCRIPTION)).wrap());
            }
            muted(
                ui,
                format!(
                    "Hints used {} of {} · {} {}",
                    p.hints_revealed,
                    c.hints.len(),
                    p.attempts,
                    if p.attempts == 1 {
                        "attempt"
                    } else {
                        "attempts"
                    }
                ),
            );
            if p.solved_at.is_none() {
                flag_ui(ui, panel, device, c, out);
            }
            hints_ui(ui, panel, c, p, out);
            notes_ui(ui, panel, device, c);
        });
}

fn flag_ui(
    ui: &mut Ui,
    panel: &mut LabPanel,
    device: &str,
    c: &aemu_core::Challenge,
    out: &mut Vec<Command>,
) {
    let field = flag_field_id(device, &c.id);
    if !panel.flag_fields.contains(&field) {
        panel.flag_fields.push(field);
    }
    let checking = panel.checking.is_some();
    let flag = panel.flags.entry(c.id.clone()).or_default();
    let (go, empty) = ui
        .horizontal(|ui| {
            let r = ui.add(
                TextEdit::singleline(&mut **flag)
                    .id(field)
                    .hint_text("Flag")
                    .desired_width(260.0),
            );
            let entered = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let empty = flag.trim().is_empty();
            let clicked = ui
                .add_enabled(!empty && !checking, egui::Button::new(CHECK))
                .clicked();
            (clicked || (entered && !empty && !checking), empty)
        })
        .inner;
    if go {
        panel.submit(ui, field, &c.id, out);
    }
    if panel.checking.as_deref() == Some(c.id.as_str()) {
        small_note(ui, CHECKING);
    } else if checking {
        small_note(ui, ANOTHER_CHECK);
    } else if empty {
        small_note(ui, TYPE_A_FLAG);
    }
    match panel.results.get(&c.id) {
        Some(FlagCheck::Correct) => {
            let color = crate::theme::palette_of(ui).ok_text;
            ui.label(RichText::new(CORRECT).color(color));
        }
        Some(FlagCheck::Wrong) => bad_line(ui, WRONG),
        Some(FlagCheck::LooksLikeFlag) => {
            let color = crate::theme::palette_of(ui).warn_text;
            ui.label(RichText::new(LOOKS_LIKE_FLAG).color(color));
            if let Some(format) = &c.flag_format
                && ui.button(USE_AS_HIGHLIGHT).clicked()
            {
                panel
                    .requests
                    .push(LabRequest::UseAsHighlight(format.clone()));
            }
        }
        None => {}
    }
    small_note(ui, FLAG_NOT_SAVED);
}

fn hints_ui(
    ui: &mut Ui,
    panel: &mut LabPanel,
    c: &aemu_core::Challenge,
    p: &aemu_core::ChallengeProgress,
    out: &mut Vec<Command>,
) {
    let total = c.hints.len();
    if total == 0 {
        small_note(ui, NO_HINTS);
        return;
    }
    let shown = usize::from(p.hints_revealed).min(total);
    for (i, hint) in c.hints.iter().take(shown).enumerate() {
        ui.horizontal_wrapped(|ui| {
            muted(ui, format!("Hint {}:", i + 1));
            ui.add(Label::new(clean_block(hint, MAX_HINT)).wrap());
        });
    }
    if shown >= total {
        small_note(ui, ALL_HINTS_SHOWN);
        return;
    }
    if panel.confirm_hint.as_deref() == Some(c.id.as_str()) {
        ui.horizontal_wrapped(|ui| {
            ui.label(hint_confirm_text(shown + 1, total));
            if ui.button(REVEAL).clicked() {
                if let Some(ws) = &panel.workspace {
                    out.push(Command::Workspace(WorkspaceCommand::RevealHint {
                        id: ws.clone(),
                        challenge: c.id.clone(),
                    }));
                }
                panel.confirm_hint = None;
            }
            if ui.button(CANCEL).clicked() {
                panel.confirm_hint = None;
            }
        });
    } else if ui.button(REVEAL_HINT).clicked() {
        panel.confirm_hint = Some(c.id.clone());
    }
}

fn notes_ui(ui: &mut Ui, panel: &mut LabPanel, device: &str, c: &aemu_core::Challenge) {
    let mut text = panel.notes.get(&c.id).cloned().unwrap_or_default();
    let r = ui.add(
        TextEdit::multiline(&mut text)
            .id_salt(("lab-notes", device, &c.id))
            .hint_text("Notes")
            .desired_rows(3)
            .desired_width(f32::INFINITY),
    );
    if r.changed() {
        panel.edit_notes(&c.id, &text);
    }
    if panel.notes_cut.contains(&c.id) {
        bad_line(ui, NOTES_CUT);
    } else {
        small_note(ui, NOTES_HINT);
    }
}

fn dialogs(ui: &mut Ui, panel: &mut LabPanel) {
    let ctx = ui.ctx().clone();
    if let Some(form) = &mut panel.author {
        let modal = Modal::new(egui::Id::unique("lab-author")).show(&ctx, |ui| form.body(ui));
        match modal.inner {
            Some(AuthorEnd::Save(pick)) => {
                form.saving = true;
                panel.requests.push(LabRequest::Pick(pick));
            }
            Some(AuthorEnd::Cancel) => panel.author = None,
            None if modal.should_close() && !form.saving => {
                form.forget_flags(&ctx);
                panel.author = None;
            }
            None => {}
        }
    }
    if let Some(d) = &mut panel.write_up {
        let modal = Modal::new(egui::Id::unique("lab-write-up")).show(&ctx, |ui| d.body(ui));
        match modal.inner {
            Some(true) => {
                panel.requests.push(LabRequest::Pick(d.pick()));
                panel.write_up = None;
            }
            Some(false) => panel.write_up = None,
            None if modal.should_close() => panel.write_up = None,
            None => {}
        }
    }
}

/// One challenge of the author form; its flag is wiped on drop.
#[derive(Default)]
pub struct ChallengeRow {
    /// The row's own key for its fields' ids: it moves with the row when
    /// one above is removed (never reused within the form).
    pub key: u64,
    pub id: String,
    pub title: String,
    pub description: String,
    pub flag: Zeroizing<String>,
    pub format: String,
    pub hints: [String; MAX_HINTS],
}

impl std::fmt::Debug for ChallengeRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeRow")
            .field("id", &self.id.len())
            .field("title", &self.title.len())
            .field("flag", &self.flag.len())
            .finish()
    }
}

/// The author form's flag field of the challenge row with key `key` (a
/// fixed id, so its state can be dropped).
fn author_flag_id(key: u64) -> egui::Id {
    egui::Id::unique(("lab-author-flag", key))
}

/// How the author form ended.
#[derive(Debug)]
pub enum AuthorEnd {
    /// Save…: the file picker, with the draft.
    Save(Pick),
    Cancel,
}

/// "New lab pack…" (D18.4): the author form. Flags are typed in clear and
/// hashed with a fresh salt by the core on Save; the form never writes one.
#[derive(Default)]
pub struct AuthorForm {
    pub title: String,
    pub author: String,
    pub description: String,
    pub apps: Vec<LabApp>,
    pub challenges: Vec<ChallengeRow>,
    /// Why the last Save… was refused (plain text).
    pub error: Option<String>,
    /// Save… was clicked and the save hasn't ended.
    pub saving: bool,
    /// The next challenge row's key.
    next_key: u64,
}

impl std::fmt::Debug for AuthorForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorForm")
            .field("title", &self.title.len())
            .field("apps", &self.apps.len())
            .field("challenges", &self.challenges)
            .field("saving", &self.saving)
            .finish()
    }
}

impl AuthorForm {
    /// Adds an empty challenge row.
    pub fn add_challenge(&mut self) {
        if self.challenges.len() < MAX_CHALLENGES {
            self.challenges.push(ChallengeRow {
                key: self.next_key,
                ..ChallengeRow::default()
            });
            self.next_key += 1;
        }
    }

    /// Drops the flag fields' state: egui's undo history keeps plain
    /// copies of what was typed (D18.4: flags are forgotten).
    pub fn forget_flags(&self, ctx: &egui::Context) {
        let ids: Vec<egui::Id> = self
            .challenges
            .iter()
            .map(|r| author_flag_id(r.key))
            .collect();
        forget_text_states(ctx, &ids);
    }

    /// The form as the core's draft (the flags copied into wiped buffers).
    pub fn draft(&self) -> PackDraft {
        PackDraft {
            title: self.title.clone(),
            author: self.author.clone(),
            description: self.description.clone(),
            apps: self.apps.clone(),
            challenges: self
                .challenges
                .iter()
                .map(|r| DraftChallenge {
                    id: r.id.trim().to_owned(),
                    title: r.title.clone(),
                    description: r.description.clone(),
                    flag_format: Some(r.format.trim().to_owned()).filter(|f| !f.is_empty()),
                    hints: r
                        .hints
                        .iter()
                        .filter(|h| !h.trim().is_empty())
                        .cloned()
                        .collect(),
                })
                .collect(),
            flags: self.challenges.iter().map(|r| r.flag.clone()).collect(),
        }
    }

    /// The form's contents; `Some` when Save… (checked first, as the core
    /// will) or Cancel was clicked.
    pub fn body(&mut self, ui: &mut Ui) -> Option<AuthorEnd> {
        let mut end = None;
        ui.set_max_width(560.0);
        ui.heading("New lab pack");
        ui.add_space(4.0);
        let warn = crate::theme::palette_of(ui).warn_text;
        ui.add(Label::new(RichText::new(aemu_core::FLAG_ADVICE).color(warn)).wrap());
        small_note(
            ui,
            "Only each flag's salted hash is written to the pack; the flags you type are \
             forgotten after Save.",
        );
        ScrollArea::vertical()
            .max_height(420.0)
            .auto_shrink([false, true])
            .show(ui, |ui| self.fields(ui));
        if let Some(e) = &self.error {
            bad_line(ui, e);
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, !self.saving, SAVE_PACK).clicked() {
                end = self.check();
            }
            if ui.button(CANCEL).clicked() {
                end = Some(AuthorEnd::Cancel);
            }
        });
        if self.saving {
            small_note(ui, SAVING_PACK);
        }
        if end.is_some() {
            self.forget_flags(ui.ctx());
        }
        end
    }

    /// Checks the draft as the core will (on a copy: its flags are wiped
    /// with it); the picker when it passes.
    fn check(&mut self) -> Option<AuthorEnd> {
        let draft = self.draft();
        match aemu_core::build_pack(draft.clone()) {
            Ok(_) => {
                self.error = None;
                Some(AuthorEnd::Save(Pick::SaveLabPack {
                    draft: DraftBox(Box::new(draft)),
                }))
            }
            Err(e) => {
                self.error = Some(clean(&e.to_string(), ERROR_CHARS));
                None
            }
        }
    }

    fn fields(&mut self, ui: &mut Ui) {
        ui.label("Title");
        ui.add(TextEdit::singleline(&mut self.title).desired_width(f32::INFINITY));
        ui.label("Author");
        ui.add(TextEdit::singleline(&mut self.author).desired_width(f32::INFINITY));
        ui.label("Description");
        ui.add(
            TextEdit::multiline(&mut self.description)
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(6.0);
        ui.label(RichText::new("Apps").strong());
        let mut remove_app = None;
        for (i, app) in self.apps.iter_mut().enumerate() {
            ui.push_id(("author-app", i), |ui| {
                ui.horizontal(|ui| {
                    ui.add(TextEdit::singleline(&mut app.name).hint_text("Name"));
                    if ui.button(REMOVE).clicked() {
                        remove_app = Some(i);
                    }
                });
                ui.add(
                    TextEdit::singleline(&mut app.link)
                        .hint_text("Link (shown as text, never opened)")
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::singleline(&mut app.note)
                        .hint_text("Note")
                        .desired_width(f32::INFINITY),
                );
            });
        }
        if let Some(i) = remove_app {
            self.apps.remove(i);
        }
        let more_apps = self.apps.len() < MAX_LAB_APPS;
        if ui
            .add_enabled(more_apps, egui::Button::new(ADD_APP))
            .clicked()
        {
            self.apps.push(LabApp::default());
        }
        if !more_apps {
            small_note(ui, MAX_APPS_REACHED);
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Challenges").strong());
        let mut remove = None;
        for (i, row) in self.challenges.iter_mut().enumerate() {
            ui.push_id(("author-challenge", row.key), |ui| {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(format!("{}.", i + 1));
                    ui.add(
                        TextEdit::singleline(&mut row.id)
                            .hint_text("id (a-z, 0-9, -)")
                            .desired_width(140.0),
                    );
                    if ui.button(REMOVE).clicked() {
                        remove = Some(i);
                    }
                });
                ui.add(
                    TextEdit::singleline(&mut row.title)
                        .hint_text("Title")
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::multiline(&mut row.description)
                        .hint_text("Description")
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::singleline(&mut *row.flag)
                        .id(author_flag_id(row.key))
                        .hint_text("Flag (only its hash is saved)")
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    TextEdit::singleline(&mut row.format)
                        .hint_text("Flag format, a regex (optional), e.g. FLAG\\{[^}]+\\}")
                        .desired_width(f32::INFINITY),
                );
                for (h, hint) in row.hints.iter_mut().enumerate() {
                    ui.add(
                        TextEdit::singleline(hint)
                            .hint_text(format!("Hint {} (optional)", h + 1))
                            .desired_width(f32::INFINITY),
                    );
                }
            });
        }
        if let Some(i) = remove {
            // The removed row's flag field goes with it.
            let row = self.challenges.remove(i);
            forget_text_states(ui.ctx(), &[author_flag_id(row.key)]);
        }
        let more = self.challenges.len() < MAX_CHALLENGES;
        if ui
            .add_enabled(more, egui::Button::new(ADD_CHALLENGE))
            .clicked()
        {
            self.add_challenge();
        }
        if !more {
            small_note(ui, MAX_CHALLENGES_REACHED);
        }
    }
}

/// "Write-up…" (D18.5): the write-up's secret check, with a tick per
/// secret-looking piece, then where to save it.
#[derive(Debug, Clone)]
pub struct WriteUpDialog {
    pub workspace: String,
    /// The lab the preview was made from; the core writes exactly this.
    pub view: Arc<LabView>,
    pub preview: WriteUpPreview,
    pub ticked: BTreeSet<usize>,
    /// The lab changed while the dialog was open (said in it).
    pub changed: bool,
}

impl WriteUpDialog {
    pub fn new(workspace: &str, view: &LabView) -> WriteUpDialog {
        WriteUpDialog {
            workspace: workspace.to_owned(),
            view: Arc::new(view.clone()),
            preview: aemu_core::write_up_preview(view),
            ticked: BTreeSet::new(),
            changed: false,
        }
    }

    /// A new lab while open: its preview, and no tick kept (a number may
    /// name another piece now).
    pub fn rebuild(&mut self, view: &LabView) {
        if *self.view == *view {
            return;
        }
        self.view = Arc::new(view.clone());
        self.preview = aemu_core::write_up_preview(view);
        self.ticked.clear();
        self.changed = true;
    }

    /// Where to save it, with the ticked pieces and the previewed lab.
    pub fn pick(&self) -> Pick {
        Pick::SaveWriteUp {
            id: self.workspace.clone(),
            include: self.ticked.iter().copied().collect(),
            view: Box::new((*self.view).clone()),
        }
    }

    /// `Some(true)` for Save…, `Some(false)` when cancelled.
    pub fn body(&mut self, ui: &mut Ui) -> Option<bool> {
        let mut end = None;
        ui.set_max_width(520.0);
        ui.heading("Write-up");
        ui.add_space(4.0);
        ui.add(Label::new(WRITE_UP_HINT).wrap());
        if self.changed {
            let warn = crate::theme::palette_of(ui).warn_text;
            ui.add(Label::new(RichText::new(LAB_CHANGED).color(warn)).wrap());
        }
        ui.add_space(6.0);
        let p = &self.preview;
        if p.secret_looking.is_empty() {
            muted(ui, NO_SECRETS);
        } else {
            let warn = crate::theme::palette_of(ui).warn_text;
            ui.add(Label::new(RichText::new(SECRETS_LEFT_OUT).color(warn)).wrap());
            ScrollArea::vertical()
                .max_height(220.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for ((n, rule), label) in p.secret_looking.iter().zip(&p.labels) {
                        let mut on = self.ticked.contains(n);
                        let text = format!("{} · looks like {rule}", clean(label, LINE_CHARS));
                        if ui.checkbox(&mut on, text).changed() {
                            if on {
                                self.ticked.insert(*n);
                            } else {
                                self.ticked.remove(n);
                            }
                        }
                    }
                });
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, true, SAVE_WRITE_UP).clicked() {
                end = Some(true);
            }
            if ui.button(CANCEL).clicked() {
                end = Some(false);
            }
        });
        end
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table::testing::{click_at, input};
    use crate::workspaces::testing::{click, texts};
    use aemu_core::{Command, DraftChallenge, LabApp, PackDraft, WorkspaceCommand};
    use std::sync::Arc;
    use zeroize::Zeroizing;

    const WS: &str = "0123456789abcdef";
    const DEV: &str = "research_1";
    const FLAG1: &str = "FLAG{first-long-random-flag}";
    const LINK: &str = "https://lab.example/app.apk";

    fn view() -> LabView {
        let draft = PackDraft {
            title: "Intro lab".into(),
            author: "Teacher".into(),
            description: "Three small challenges.".into(),
            apps: vec![LabApp {
                name: "Vulnerable app".into(),
                link: LINK.into(),
                note: "Install it first".into(),
            }],
            challenges: vec![
                DraftChallenge {
                    id: "c1".into(),
                    title: "Find the token".into(),
                    description: "It is in the traffic.".into(),
                    flag_format: Some("FLAG\\{[^}]+\\}".into()),
                    hints: vec!["Look at headers".into(), "Two".into(), "Three".into()],
                },
                DraftChallenge {
                    id: "c2".into(),
                    title: "Second".into(),
                    description: String::new(),
                    flag_format: None,
                    hints: vec![],
                },
            ],
            flags: vec![
                Zeroizing::new(FLAG1.to_owned()),
                Zeroizing::new("FLAG{second-long-random-flag}".to_owned()),
            ],
        };
        LabView::new(aemu_core::build_pack(draft).unwrap())
    }

    fn panel() -> LabPanel {
        let mut p = LabPanel::default();
        p.set_workspace(Some(WS));
        p.set_view(Some(Arc::new(view())));
        p
    }

    fn draw(p: &mut LabPanel) -> (Vec<String>, Vec<Command>) {
        let ctx = egui::Context::default();
        let mut out = vec![];
        let t = texts(&ctx, |ui| show_lab(ui, p, DEV, false, &mut out));
        (t, out)
    }

    fn clicked(p: &mut LabPanel, label: &str) -> Vec<Command> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        click(&ctx, label, |ui| show_lab(ui, p, DEV, false, &mut out));
        out
    }

    #[test]
    fn hint_confirm_text_names_index_and_total() {
        assert_eq!(hint_confirm_text(2, 3), "Reveal hint 2 of 3?");
        let mut p = panel();
        let mut v = view();
        v.reveal_hint("c1").unwrap();
        p.set_view(Some(Arc::new(v)));
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == "Look at headers"), "{t:?}");
        assert!(!t.iter().any(|s| s == "Two"), "not revealed yet");
        // The click asks first, naming the hint and the total.
        let out = clicked(&mut p, REVEAL_HINT);
        assert!(out.is_empty(), "nothing before the confirm");
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == "Reveal hint 2 of 3?"), "{t:?}");
        let out = clicked(&mut p, REVEAL);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Workspace(WorkspaceCommand::RevealHint { id, challenge })]
                    if id == WS && challenge == "c1"
            ),
            "{out:?}"
        );
        // Every hint revealed: the button is off and says why as text.
        let mut v = view();
        for _ in 0..3 {
            v.reveal_hint("c1").unwrap();
        }
        p.set_view(Some(Arc::new(v)));
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == ALL_HINTS_SHOWN), "{t:?}");
        assert!(t.iter().any(|s| s == NO_HINTS), "c2 has none: {t:?}");
    }

    /// Runs `f` with `events` and gives the platform output's commands.
    fn commands_of(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        f: &mut impl FnMut(&mut egui::Ui),
    ) -> Vec<egui::OutputCommand> {
        // The size `workspaces::testing::pass` draws at.
        let mut out = ctx.run_ui(input((600.0, 1200.0), events), |ui| f(ui));
        out.textures_delta.clear();
        out.platform_output.commands
    }

    fn where_is(ctx: &egui::Context, text: &str, f: &mut impl FnMut(&mut egui::Ui)) -> egui::Pos2 {
        crate::workspaces::testing::pass(ctx, vec![], &mut *f);
        crate::workspaces::testing::pass(ctx, vec![], &mut *f)
            .into_iter()
            .find(|(t, _)| t == text)
            .unwrap_or_else(|| panic!("{text:?} is drawn"))
            .1
            .center()
    }

    #[test]
    fn links_selectable_copy_only_no_open() {
        let mut p = panel();
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == LINK), "the link as text: {t:?}");
        assert!(t.iter().any(|s| s == COPY_LINK), "{t:?}");
        assert!(t.iter().any(|s| s == LINKS_NOT_OPENED), "{t:?}");
        assert!(!t.iter().any(|s| s.starts_with("Open")), "{t:?}");
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut f = |ui: &mut egui::Ui| show_lab(ui, &mut p, DEV, false, &mut out);
        // A click on the link itself opens nothing.
        let at = where_is(&ctx, LINK, &mut f);
        let [down, up] = click_at(at);
        let mut cmds = commands_of(&ctx, down, &mut f);
        cmds.extend(commands_of(&ctx, up, &mut f));
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, egui::OutputCommand::OpenUrl(_))),
            "{cmds:?}"
        );
        // Copy link copies it, and still opens nothing.
        let at = where_is(&ctx, COPY_LINK, &mut f);
        let [down, up] = click_at(at);
        let mut cmds = commands_of(&ctx, down, &mut f);
        cmds.extend(commands_of(&ctx, up, &mut f));
        assert!(
            cmds.iter()
                .any(|c| matches!(c, egui::OutputCommand::CopyText(s) if s == LINK)),
            "{cmds:?}"
        );
        assert!(
            !cmds
                .iter()
                .any(|c| matches!(c, egui::OutputCommand::OpenUrl(_)))
        );
        drop(f);
        assert!(out.is_empty(), "no command: {out:?}");
    }

    #[test]
    fn looks_like_flag_message() {
        let mut p = panel();
        p.set_flag("c1", "FLAG{close-but-not-it}");
        let out = clicked(&mut p, CHECK);
        assert_eq!(out.len(), 1);
        p.on_update(WS, &LabUpdate::Flag(FlagCheck::LooksLikeFlag));
        let (t, _) = draw(&mut p);
        assert!(
            t.iter()
                .any(|s| s == "Looks like a flag, but it's not this one"),
            "{t:?}"
        );
        assert_eq!(
            aemu_core::LOOKS_LIKE_FLAG,
            "Looks like a flag, but it's not this one"
        );
        // "Use as Highlight" hands the challenge's flag format over, nothing else.
        clicked(&mut p, USE_AS_HIGHLIGHT);
        assert_eq!(
            p.take_requests(),
            [LabRequest::UseAsHighlight("FLAG\\{[^}]+\\}".into())]
        );
        // Another workspace's answer is not this one's.
        let mut q = panel();
        q.set_flag("c1", "x");
        clicked(&mut q, CHECK);
        q.on_update("fedcba9876543210", &LabUpdate::Flag(FlagCheck::Correct));
        let (t, _) = draw(&mut q);
        assert!(!t.iter().any(|s| s == CORRECT), "{t:?}");
        q.on_update(WS, &LabUpdate::Flag(FlagCheck::Wrong));
        let (t, _) = draw(&mut q);
        assert!(t.iter().any(|s| s == WRONG), "{t:?}");
    }

    #[test]
    fn author_note_about_long_random_flags() {
        let mut form = AuthorForm::default();
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            form.body(ui);
        });
        assert!(t.iter().any(|s| s == aemu_core::FLAG_ADVICE), "{t:?}");
        assert!(aemu_core::FLAG_ADVICE.contains("long and random"));
        // Save… with a flag builds a draft for the file picker; the form's
        // Debug never shows the flag.
        form.title = "Lab".into();
        form.add_challenge();
        let row = form.challenges.last_mut().unwrap();
        row.id = "c1".into();
        row.title = "One".into();
        *row.flag = FLAG1.into();
        assert!(!format!("{form:?}").contains(FLAG1));
        let mut pick = None;
        click(&ctx, SAVE_PACK, |ui| {
            if let Some(AuthorEnd::Save(p)) = form.body(ui) {
                pick = Some(p);
            }
        });
        let Some(crate::pickers::Pick::SaveLabPack { draft }) = pick else {
            panic!("a pack to save: {pick:?}");
        };
        assert_eq!(draft.0.flags.len(), 1);
        assert_eq!(draft.0.flags[0].as_str(), FLAG1);
        assert!(!format!("{draft:?}").contains(FLAG1));
        let cmds = crate::pickers::commands_for(
            DEV,
            &crate::pickers::Pick::SaveLabPack { draft },
            vec!["/tmp/lab.aemulab".into()],
        );
        assert!(matches!(
            cmds.as_slice(),
            [Command::Workspace(WorkspaceCommand::SavePack { .. })]
        ));
        // A form the core would refuse says why and picks nothing.
        let mut bad = AuthorForm::default();
        bad.add_challenge();
        let mut pick = None;
        click(&ctx, SAVE_PACK, |ui| {
            if let Some(AuthorEnd::Save(p)) = bad.body(ui) {
                pick = Some(p);
            }
        });
        assert!(pick.is_none());
        assert!(bad.error.is_some());
    }

    /// Final review item 18: the author form's flag fields keep no state
    /// (egui's undo history holds what was typed) once the form saves or
    /// is cancelled.
    #[test]
    fn author_flag_fields_leave_no_state() {
        let has_state = |ctx: &egui::Context, key: u64| {
            ctx.data(|d| {
                d.get_temp::<egui::text_edit::TextEditState>(author_flag_id(key))
                    .is_some()
            })
        };
        for button in [CANCEL, SAVE_PACK] {
            let ctx = egui::Context::default();
            let mut form = AuthorForm {
                title: "Lab".into(),
                ..AuthorForm::default()
            };
            form.add_challenge();
            let row = form.challenges.last_mut().unwrap();
            row.id = "c1".into();
            row.title = "One".into();
            *row.flag = FLAG1.into();
            let key = row.key;
            texts(&ctx, |ui| {
                form.body(ui);
            });
            assert!(has_state(&ctx, key), "the field's state is at its id");
            let mut ended = false;
            click(&ctx, button, |ui| {
                ended |= form.body(ui).is_some();
            });
            assert!(ended, "{button}");
            assert!(!has_state(&ctx, key), "{button}: state left");
        }
    }

    /// Code review: a removed challenge row's flag field state goes with
    /// it, and the rows after it keep their own fields (ids that move with
    /// the row, not its place), so no undo brings its flag into another.
    #[test]
    fn removed_author_row_takes_its_flag_state() {
        let has_state = |ctx: &egui::Context, key: u64| {
            ctx.data(|d| {
                d.get_temp::<egui::text_edit::TextEditState>(author_flag_id(key))
                    .is_some()
            })
        };
        let ctx = egui::Context::default();
        let mut form = AuthorForm::default();
        form.add_challenge();
        form.add_challenge();
        *form.challenges[0].flag = FLAG1.into();
        *form.challenges[1].flag = "FLAG{second-long-random-flag}".into();
        let (first, second) = (form.challenges[0].key, form.challenges[1].key);
        assert_ne!(first, second, "each row has its own field");
        texts(&ctx, |ui| {
            form.body(ui);
        });
        assert!(has_state(&ctx, first) && has_state(&ctx, second));
        // No apps: the first Remove is the first challenge's.
        click(&ctx, REMOVE, |ui| {
            form.body(ui);
        });
        assert_eq!(form.challenges.len(), 1);
        assert_eq!(form.challenges[0].key, second, "the second row moved up");
        assert!(!has_state(&ctx, first), "the removed row's state is gone");
        assert!(has_state(&ctx, second), "the moved row keeps its own field");
        // A row added later never takes a removed row's field.
        form.add_challenge();
        assert_ne!(form.challenges[1].key, first);
    }

    /// Code review: a flag typed and never checked leaves no field state
    /// (egui's undo history holds what was typed) once another workspace
    /// opens on the device or the window closes.
    #[test]
    fn unsent_flag_fields_leave_no_state() {
        let has_state = |ctx: &egui::Context| {
            ctx.data(|d| {
                d.get_temp::<egui::text_edit::TextEditState>(flag_field_id(DEV, "c1"))
                    .is_some()
            })
        };
        for window_closes in [false, true] {
            let ctx = egui::Context::default();
            let mut p = panel();
            p.set_flag("c1", FLAG1);
            let mut out = vec![];
            texts(&ctx, |ui| show_lab(ui, &mut p, DEV, false, &mut out));
            assert!(has_state(&ctx), "the field's state is at its id");
            if window_closes {
                p.forget_fields(&ctx);
            } else {
                p.set_workspace(Some("fedcba9876543210"));
                p.forget_stale(&ctx);
            }
            assert!(!has_state(&ctx), "window closes: {window_closes}");
        }
    }

    #[test]
    fn flag_field_cleared_after_submit() {
        let mut p = panel();
        // Nothing typed: Check is off, with its reason as text.
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == TYPE_A_FLAG), "{t:?}");
        assert!(clicked(&mut p, CHECK).is_empty());
        p.set_flag("c1", FLAG1);
        assert!(
            !format!("{p:?}").contains(FLAG1),
            "Debug shows lengths only"
        );
        let out = clicked(&mut p, CHECK);
        let [
            Command::Workspace(WorkspaceCommand::SubmitFlag {
                id,
                challenge,
                flag,
            }),
        ] = out.as_slice()
        else {
            panic!("a submit: {out:?}");
        };
        assert_eq!((id.as_str(), challenge.as_str()), (WS, "c1"));
        assert_eq!(flag.expose(), FLAG1);
        assert!(!format!("{out:?}").contains(FLAG1));
        // The field is empty at once, and stays so after the answer.
        assert_eq!(p.flag_text("c1"), "");
        let (t, _) = draw(&mut p);
        assert!(!t.iter().any(|s| s.contains(FLAG1)), "{t:?}");
        assert!(t.iter().any(|s| s == CHECKING), "{t:?}");
        p.on_update(WS, &LabUpdate::Flag(FlagCheck::Wrong));
        assert_eq!(p.flag_text("c1"), "");
        assert!(!format!("{p:?}").contains(FLAG1));
    }

    #[test]
    fn solved_time_24_hour() {
        let at = aemu_core::OffsetDateTime::from_unix_timestamp(1_797_861_900).unwrap();
        assert_eq!(solved_text(at), "Solved 2026-12-21 14:05");
        let late = at + std::time::Duration::from_secs(8 * 3600);
        assert_eq!(solved_text(late), "Solved 2026-12-21 22:05");
        // A solved challenge shows it (at this computer's offset) instead of
        // the flag field.
        let mut v = view();
        v.submit("c1", FLAG1, at).unwrap();
        let mut p = panel();
        p.set_view(Some(Arc::new(v)));
        let (t, _) = draw(&mut p);
        let line = solved_text(aemu_core::local_time(at));
        assert!(t.iter().any(|s| s.contains(&line)), "{line} in {t:?}");
        assert!(!t.iter().any(|s| s.contains("AM") || s.contains("PM")));
        assert!(t.iter().any(|s| s == "Solved 1 of 2"), "{t:?}");
    }

    #[test]
    fn pack_text_is_plain_and_capped() {
        let mut v = view();
        v.pack.title = "Lab\u{202e}gnp.exe".into();
        v.pack.description = format!("<b>x</b>\u{1b}[31m{}", "y".repeat(20_000));
        let mut p = panel();
        p.set_view(Some(Arc::new(v)));
        let (t, _) = draw(&mut p);
        assert!(
            !t.iter()
                .any(|s| s.contains('\u{202e}') || s.contains('\u{1b}'))
        );
        assert!(t.iter().any(|s| s.starts_with("<b>x</b>")), "shown as text");
        assert!(
            t.iter()
                .all(|s| s.chars().count() <= aemu_core::MAX_DESCRIPTION + 1)
        );
    }

    #[test]
    fn notes_autosave_per_challenge() {
        let mut p = panel();
        let t0 = std::time::Instant::now();
        p.edit_notes("c2", "my notes");
        let mut out = vec![];
        assert!(p.poll(t0, &mut out).is_some());
        assert!(out.is_empty(), "not yet");
        p.poll(t0 + NOTES_SAVE_DELAY, &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Workspace(WorkspaceCommand::SetLabNotes { id, challenge, text })]
                    if id == WS && challenge == "c2" && text == "my notes"
            ),
            "{out:?}"
        );
        // A waiting change is written at once on a flush.
        p.edit_notes("c1", "more");
        assert!(matches!(
            p.flush_notes().as_slice(),
            [Command::Workspace(WorkspaceCommand::SetLabNotes { challenge, .. })] if challenge == "c1"
        ));
        assert!(p.flush_notes().is_empty());
    }

    #[test]
    fn write_up_lists_secret_pieces_and_picks_a_file() {
        let mut v = view();
        v.set_notes("c1", "key AKIAABCDEFGHIJKLMNOP").unwrap(); // secret-scan:allow (a fake key) nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let mut d = WriteUpDialog::new(WS, &v);
        assert_eq!(d.preview.secret_looking.len(), 1);
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            d.body(ui);
        });
        let label = t
            .iter()
            .find(|s| s.contains(" · looks like "))
            .expect("the piece's tick")
            .clone();
        click(&ctx, &label, |ui| {
            d.body(ui);
        });
        let crate::pickers::Pick::SaveWriteUp { id, include, view } = d.pick() else {
            panic!()
        };
        assert_eq!(id, WS);
        assert_eq!(include, vec![d.preview.secret_looking[0].0]);
        // The previewed lab goes with it, so the core writes what was shown.
        assert_eq!(*view, v);
    }

    fn notes_failed() -> aemu_core::UserError {
        aemu_core::UserError {
            title: aemu_core::LAB_NOTES_FAILED.into(),
            next_step: String::new(),
            details: String::new(),
        }
    }

    /// Fix round 1: notes that change between the preview and the write
    /// (renumbering every later piece) change nothing written: the command
    /// carries the previewed view, whose pieces are the ones listed.
    #[test]
    fn write_up_writes_the_previewed_view_after_notes_renumber() {
        let aws = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow (a fake key) nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let v = view();
        let mut d = WriteUpDialog::new(WS, &v);
        assert!(d.preview.secret_looking.is_empty());
        // Every number ticked: still only the previewed pieces can go out.
        d.ticked = (0..16).collect();
        let cmds = crate::pickers::commands_for(DEV, &d.pick(), vec!["/tmp/w.md".into()]);
        let [
            Command::Workspace(WorkspaceCommand::WriteUp {
                view: sent,
                include,
                ..
            }),
        ] = cmds.as_slice()
        else {
            panic!("a write-up: {cmds:?}");
        };
        assert_eq!(**sent, v);
        // The stored lab now has secret notes on c1, before c2's title: the
        // file is rendered from the view sent, so the secret is not in it.
        let mut stored = v.clone();
        stored.set_notes("c1", &format!("key {aws}")).unwrap();
        let written = aemu_core::write_up_with(sent, include);
        assert!(!written.contains(aws), "{written}");
        assert!(
            aemu_core::write_up_with(&stored, include).contains(aws),
            "the stale way would"
        );
    }

    /// Fix round 1: a lab arriving while the write-up dialog is open
    /// rebuilds its preview and clears the ticks, and says so.
    #[test]
    fn new_lab_view_resets_open_write_up() {
        let mut p = panel();
        let mut v = view();
        v.set_notes("c1", "key AKIAABCDEFGHIJKLMNOP").unwrap(); // secret-scan:allow (a fake key) nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        p.set_view(Some(Arc::new(v.clone())));
        let mut d = WriteUpDialog::new(WS, &v);
        d.ticked.insert(d.preview.secret_looking[0].0);
        p.write_up = Some(d);
        let mut w = v.clone();
        w.set_notes("c1", "").unwrap();
        w.set_notes("c2", "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB") // secret-scan:allow (a fake token)
            .unwrap();
        p.set_view(Some(Arc::new(w.clone())));
        let d = p.write_up.as_ref().expect("still open");
        assert!(d.ticked.is_empty(), "the ticks are cleared");
        assert_eq!(d.preview, aemu_core::write_up_preview(&w));
        assert_eq!(d.view.as_ref(), &w);
        assert!(d.changed);
        let ctx = egui::Context::default();
        let mut d = d.clone();
        let t = texts(&ctx, |ui| {
            d.body(ui);
        });
        assert!(t.iter().any(|s| s == LAB_CHANGED), "{t:?}");
    }

    /// Fix round 1: Write-up… stays off (with its reason) while a notes
    /// change or a Load lab… is in flight, whatever other lab answers come
    /// back first.
    #[test]
    fn write_up_stays_off_while_notes_or_a_load_are_in_flight() {
        let mut p = panel();
        let t0 = std::time::Instant::now();
        p.edit_notes("c2", "my notes");
        let mut out = vec![];
        p.poll(t0, &mut out);
        p.poll(t0 + NOTES_SAVE_DELAY, &mut out);
        assert_eq!(out.len(), 1, "the notes are sent");
        // A flag answer's lab (without the notes) comes back first.
        let mut v = view();
        v.reveal_hint("c1").unwrap();
        p.set_view(Some(Arc::new(v.clone())));
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == SAVING_NOTES_FIRST), "{t:?}");
        assert!(clicked(&mut p, WRITE_UP).is_empty() && p.write_up.is_none());
        // Minor 1: the late lab doesn't roll the notes shown back.
        assert!(t.iter().any(|s| s == "my notes"), "{t:?}");
        // The notes' own answer: on again.
        v.set_notes("c2", "my notes").unwrap();
        p.set_view(Some(Arc::new(v.clone())));
        let (t, _) = draw(&mut p);
        assert!(!t.iter().any(|s| s == SAVING_NOTES_FIRST), "{t:?}");
        // Load lab… keeps it off until the load answers or the picker is
        // cancelled.
        clicked(&mut p, LOAD_LAB);
        let requests = p.take_requests();
        let [LabRequest::Pick(pick)] = requests.as_slice() else {
            panic!("{requests:?}");
        };
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == LOADING_LAB), "{t:?}");
        p.pick_cancelled(pick);
        let (t, _) = draw(&mut p);
        assert!(!t.iter().any(|s| s == LOADING_LAB), "{t:?}");
        clicked(&mut p, LOAD_LAB);
        p.take_requests();
        p.on_update(WS, &LabUpdate::Loaded(v.clone()));
        let (t, _) = draw(&mut p);
        assert!(!t.iter().any(|s| s == LOADING_LAB), "{t:?}");
        // A failed notes save also ends the wait.
        p.edit_notes("c1", "x");
        p.flush_notes();
        p.on_update(WS, &LabUpdate::Failed(notes_failed()));
        let (t, _) = draw(&mut p);
        assert!(!t.iter().any(|s| s == SAVING_NOTES_FIRST), "{t:?}");
    }

    /// Minor 2: a notes failure doesn't drop a flag check in flight.
    #[test]
    fn notes_failure_keeps_the_flag_check() {
        let mut p = panel();
        p.set_flag("c1", FLAG1);
        clicked(&mut p, CHECK);
        p.on_update(WS, &LabUpdate::Failed(notes_failed()));
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == CHECKING), "{t:?}");
        p.on_update(WS, &LabUpdate::Flag(FlagCheck::Wrong));
        let (t, _) = draw(&mut p);
        assert!(t.iter().any(|s| s == WRONG), "{t:?}");
    }
}
