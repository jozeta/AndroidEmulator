//! Compare: the open file side by side with one of its backups or with
//! another file on the same device (file viewer Task 18).
//!
//! The other side is read at most up to the edit cap: a backup through
//! `ReadBackup`, a device file through `ReadFile` (the core applies the
//! same access rules as for opening it, and a refusal is shown with its
//! reason). Its content is hostile: it is shown as plain text, one
//! sanitised line at a time, and nothing here logs. An answer is taken
//! only for the request that is waiting (its path, and for a backup its
//! id); any other changes nothing.
//!
//! Text (both sides valid UTF-8 without NUL) gets a line diff with `+` and
//! `−` gutters, bounded by `MAX_DIFF_LINES` and `MAX_DIFF_EDITS`; anything
//! else gets the differing byte ranges (at most `MAX_DIFF_RANGES`), and a
//! click on one jumps the hex view to it. "Identical" is said only for
//! equal bytes: lines that match while line endings differ say so.

use super::facts::small;
use super::save::made_text;
use super::{Mode, State, Viewer};
use crate::model::format_bytes;
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    BackupId, BackupInfo, ByteDiff, Command, DiffLine, DiffOp, EDIT_CAP, MAX_DIFF_EDITS,
    MAX_DIFF_LINES, MAX_DIFF_RANGES, ToolCommand, byte_diff, sanitize_line,
};
use aemu_core::{Diff, line_diff};
use egui::{Button, Id, Label, Modal, RichText, ScrollArea, TextEdit, Ui};

/// What the open file is compared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareTarget {
    Backup(BackupId),
    Device(String),
}

pub(super) const NEWEST_BACKUP: &str = "Compare with the newest backup";
pub(super) const THIS_BACKUP: &str = "Compare with this backup";
pub(super) const COMPARE_PATH: &str = "Compare with this file";
pub(super) const READING_OTHER: &str = "Reading the other side…";
const NO_BACKUPS: &str = "No backups of this file yet";
const SAME_FILE: &str = "That is the open file: choose another one";
const NEED_PATH: &str = "Type the full path of a file on this device, starting with /";
const BAD_PATH: &str = "That path has characters that can't be shown: it isn't used";
const OTHER_OVER_CAP: &str = "The other file is over 4 MiB: Compare reads at most 4 MiB";
const BACKUP_OVER_CAP: &str = "The backup is over 4 MiB: Compare reads at most 4 MiB";
const TOO_DIFFERENT: &str = "Too different to compare line by line";
/// Cut length of one shown line.
const LINE_CHARS: usize = 400;
/// Characters of a failure's reason shown.
const REASON_CHARS: usize = 300;
/// The most characters of a typed path.
const PATH_CHARS: usize = 4096;

/// Where a comparison is.
enum Phase {
    /// The picker shows.
    Choosing,
    /// The other side was asked for.
    Reading,
    /// The other side's bytes came (the open file's views may still build).
    Got(Vec<u8>),
    /// The other side couldn't be read, or can't be compared (a reason).
    Failed(String),
    Done(Box<Outcome>),
}

/// The result of a comparison.
enum Outcome {
    /// The same bytes.
    Identical,
    /// Every line equal, but the bytes differ (line endings or the final
    /// line break).
    SameLines,
    Text {
        rows: Vec<DiffLine>,
        a: Vec<String>,
        b: Vec<String>,
    },
    TooDifferent {
        a_lines: usize,
        b_lines: usize,
    },
    Binary(ByteDiff),
}

/// One comparison of the viewer's file.
pub(super) struct Compare {
    phase: Phase,
    /// The file's backups, newest first; `None` until they arrive.
    list: Option<Vec<BackupInfo>>,
    path_text: String,
    note: Option<&'static str>,
    target: Option<CompareTarget>,
}

impl Compare {
    fn choosing() -> Compare {
        Compare {
            phase: Phase::Choosing,
            list: None,
            path_text: String::new(),
            note: None,
            target: None,
        }
    }

    /// The picker shows (keys go to it, Escape closes it).
    pub(super) fn picking(&self) -> bool {
        matches!(self.phase, Phase::Choosing)
    }

    /// The backups arrived (newest first).
    pub(super) fn backups(&mut self, mut list: Vec<BackupInfo>) {
        list.sort_by_key(|b| std::cmp::Reverse(b.made));
        self.list = Some(list);
    }

    fn waiting_for(&self, target: &CompareTarget) -> bool {
        matches!(self.phase, Phase::Reading) && self.target.as_ref() == Some(target)
    }
}

/// `true` when both sides are text a line diff can show.
fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

/// A line of the other side's text, plain and cut.
fn shown_line(line: &str) -> String {
    sanitize_line(&truncate(line, LINE_CHARS), false)
}

/// Compares `left` (the open file) with `right`.
fn compare_bytes(left: &[u8], right: &[u8]) -> Outcome {
    if left == right {
        return Outcome::Identical;
    }
    if is_text(left) && is_text(right) {
        let (a, b) = (
            String::from_utf8_lossy(left),
            String::from_utf8_lossy(right),
        );
        return match line_diff(&a, &b) {
            Diff::TooDifferent { a_lines, b_lines } => Outcome::TooDifferent { a_lines, b_lines },
            Diff::Lines(rows) => {
                if rows.iter().all(|r| r.op == DiffOp::Same) {
                    Outcome::SameLines
                } else {
                    Outcome::Text {
                        rows,
                        a: a.lines().map(shown_line).collect(),
                        b: b.lines().map(shown_line).collect(),
                    }
                }
            }
        };
    }
    Outcome::Binary(byte_diff(left, right, MAX_DIFF_RANGES))
}

/// What the picker asks for.
enum PickerAct {
    Target(CompareTarget),
    Path,
    Close,
}

impl Viewer {
    /// A viewer of `left` that compares it with the device file `right`
    /// (both asked for at once; the diff waits for both).
    pub fn open_comparing(
        id: &str,
        left: String,
        right: String,
        slot: &super::BuildSlot,
        out: &mut Vec<Command>,
    ) -> Viewer {
        let mut v = Viewer::open(id, left, super::OpenAs::Auto, None, slot, out);
        v.compare_to(CompareTarget::Device(right), out);
        v
    }

    /// Why Compare can't be used now, or `None`.
    pub(super) fn compare_blocked(&self) -> Option<&'static str> {
        match &self.state {
            State::Ready(_) => None,
            State::Paged(_) => Some("Only files up to 4 MiB can be compared"),
            _ => Some("The file isn't open yet"),
        }
    }

    /// The open file turned out to be over the cap (it opens in pages): a
    /// Compare that waits ends, and its other side's answer is ignored.
    pub(super) fn compare_left_too_big(&mut self, size: u64) {
        if self.compare.take().is_none() {
            return;
        }
        let how = if size > EDIT_CAP as u64 {
            format_bytes(size)
        } else {
            "over 4 MiB".to_owned()
        };
        self.compare_note = Some(format!(
            "Compare needs both files under 4 MiB; {} is {how}",
            file_name(&self.path)
        ));
    }

    /// "Compare with…": the picker opens and the file's backups are asked
    /// for.
    pub fn open_compare(&mut self, out: &mut Vec<Command>) {
        if self.compare_blocked().is_some() {
            return;
        }
        self.compare = Some(Compare::choosing());
        self.compare_note = None;
        out.push(Command::Tool {
            id: self.id.clone(),
            cmd: ToolCommand::ListBackups {
                path: self.path.clone(),
            },
        });
    }

    /// The backups of this file arrived (the picker takes them).
    pub(super) fn compare_backups(&mut self, path: &str, list: &[BackupInfo]) {
        if path != self.path {
            return;
        }
        if let Some(c) = self.compare.as_mut().filter(|c| c.picking()) {
            c.backups(list.to_vec());
        }
    }

    /// Starts comparing with `target`: the other side is asked for.
    pub fn compare_to(&mut self, target: CompareTarget, out: &mut Vec<Command>) {
        let cmd = match &target {
            CompareTarget::Backup(id) => ToolCommand::ReadBackup {
                path: self.path.clone(),
                id: id.clone(),
            },
            CompareTarget::Device(path) => {
                let refused = if *path == self.path {
                    Some(SAME_FILE)
                } else if !path.starts_with('/') {
                    Some(NEED_PATH)
                } else if sanitize_line(path, false) != *path {
                    Some(BAD_PATH)
                } else {
                    None
                };
                if let Some(note) = refused {
                    let c = self.compare.get_or_insert_with(Compare::choosing);
                    c.note = Some(note);
                    return;
                }
                ToolCommand::ReadFile { path: path.clone() }
            }
        };
        self.compare_note = None;
        let c = self.compare.get_or_insert_with(Compare::choosing);
        c.note = None;
        c.target = Some(target);
        c.phase = Phase::Reading;
        out.push(Command::Tool {
            id: self.id.clone(),
            cmd,
        });
    }

    /// The device file being compared arrived (or is over the cap): taken
    /// only for the file waited for. `true` when it was this one.
    pub(super) fn compare_content(&mut self, path: &str, bytes: &[u8], truncated: bool) -> bool {
        let Some(c) = self.compare.as_mut() else {
            return false;
        };
        if !c.waiting_for(&CompareTarget::Device(path.to_owned())) {
            return false;
        }
        c.phase = if truncated || bytes.len() > EDIT_CAP {
            Phase::Failed(OTHER_OVER_CAP.to_owned())
        } else {
            Phase::Got(bytes.to_vec())
        };
        true
    }

    /// Reading the device file being compared failed: its reason shows.
    pub(super) fn compare_read_failed(&mut self, path: &str, reason: &str) -> bool {
        let Some(c) = self.compare.as_mut() else {
            return false;
        };
        if !c.waiting_for(&CompareTarget::Device(path.to_owned())) {
            return false;
        }
        c.phase = Phase::Failed(plain_reason(reason));
        true
    }

    /// The bytes of backup `id` of `path` arrived.
    pub fn backup_content(&mut self, path: &str, id: &BackupId, bytes: Vec<u8>) {
        if path != self.path {
            return;
        }
        let Some(c) = self.compare.as_mut() else {
            return;
        };
        if !c.waiting_for(&CompareTarget::Backup(id.clone())) {
            return;
        }
        c.phase = if bytes.len() > EDIT_CAP {
            Phase::Failed(BACKUP_OVER_CAP.to_owned())
        } else {
            Phase::Got(bytes)
        };
    }

    /// Reading backup `id` of `path` failed.
    pub fn backup_read_failed(&mut self, path: &str, id: &BackupId, reason: &str) {
        if path != self.path {
            return;
        }
        if let Some(c) = self.compare.as_mut()
            && c.waiting_for(&CompareTarget::Backup(id.clone()))
        {
            c.phase = Phase::Failed(plain_reason(reason));
        }
    }

    /// A comparison shows (not just the picker).
    pub(super) fn comparing(&self) -> bool {
        self.compare.as_ref().is_some_and(|c| !c.picking())
    }

    /// The picker shows.
    pub(super) fn compare_picking(&self) -> bool {
        self.compare.as_ref().is_some_and(Compare::picking)
    }

    /// The open file as it would be written now.
    fn compare_left(&self) -> Result<Vec<u8>, String> {
        match &self.state {
            State::Ready(r) => r
                .current_bytes()
                .map_err(|e| format!("The text can't be encoded to compare it: {e}")),
            _ => Err("The file isn't open yet".to_owned()),
        }
    }

    /// Makes the outcome once both sides are here.
    fn compare_settle(&mut self) {
        let Some(Phase::Got(_)) = self.compare.as_ref().map(|c| &c.phase) else {
            return;
        };
        if !matches!(self.state, State::Ready(_)) {
            return;
        }
        let left = self.compare_left();
        let Some(c) = self.compare.as_mut() else {
            return;
        };
        let Phase::Got(right) = std::mem::replace(&mut c.phase, Phase::Reading) else {
            return;
        };
        c.phase = match left {
            Ok(left) => Phase::Done(Box::new(compare_bytes(&left, &right))),
            Err(why) => Phase::Failed(why),
        };
    }

    /// Draws the comparison in place of the file.
    pub(super) fn compare_ui(&mut self, ui: &mut Ui) {
        self.compare_settle();
        let name = file_name(&self.path);
        let edited = self.is_dirty();
        let mut jump = None;
        if let Some(c) = &self.compare {
            let other = match &c.target {
                Some(CompareTarget::Backup(id)) => c
                    .list
                    .as_ref()
                    .and_then(|l| l.iter().find(|b| b.id == *id))
                    .map_or_else(
                        || "a backup".to_owned(),
                        |b| format!("its backup of {}", made_text(b.made)),
                    ),
                Some(CompareTarget::Device(p)) => sanitize_line(&truncate(p, 120), false),
                None => String::new(),
            };
            let edits = if edited { " (with unsaved edits)" } else { "" };
            ui.add(
                Label::new(RichText::new(format!("{name}{edits}  ↔  {other}")).strong()).truncate(),
            );
            match &c.phase {
                Phase::Choosing => {}
                Phase::Reading | Phase::Got(_) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        muted(ui, READING_OTHER);
                    });
                }
                Phase::Failed(why) => small(ui, why),
                Phase::Done(o) => jump = outcome_ui(ui, o),
            }
        }
        if let Some((offset, len)) = jump {
            self.jump_to_hex(offset, len);
        }
    }

    /// Leaves Compare and shows the hex view at a differing range.
    fn jump_to_hex(&mut self, offset: u64, len: u64) {
        self.compare = None;
        self.selection = None;
        let path = self.path.clone();
        if let State::Ready(r) = &mut self.state {
            if r.modes.contains(&Mode::Hex) {
                r.mode = Mode::Hex;
                r.sync(&path);
                r.hex.jump_to(offset, len);
            } else {
                self.compare_note =
                    Some("This file has no hex view, so the range can't be shown".to_owned());
            }
        }
    }

    /// The picker: backups to choose from, or a path.
    pub(super) fn compare_picker_ui(&mut self, ctx: &egui::Context, out: &mut Vec<Command>) {
        let name = file_name(&self.path);
        let modal_id = Id::unique(("viewer-compare", self.id.as_str()));
        let Some(c) = self.compare.as_mut().filter(|c| c.picking()) else {
            return;
        };
        let mut act = None;
        let modal = Modal::new(modal_id).show(ctx, |ui| {
            ui.set_max_width(440.0);
            ui.heading(format!("Compare {name} with…"));
            match &c.list {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        small(ui, "Reading the backups…");
                    });
                }
                Some(list) if list.is_empty() => small(ui, NO_BACKUPS),
                Some(list) => {
                    if let Some(b) = list.first()
                        && ui.button(NEWEST_BACKUP).clicked()
                    {
                        act = Some(PickerAct::Target(CompareTarget::Backup(b.id.clone())));
                    }
                    if let Some(b) = list.first() {
                        small(
                            ui,
                            &format!("{} · {}", made_text(b.made), format_bytes(b.size)),
                        );
                    }
                    small(ui, "Or choose one (newest first):");
                    ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                        for b in list {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!(
                                    "{} · {}",
                                    made_text(b.made),
                                    format_bytes(b.size)
                                ));
                                if ui.button(THIS_BACKUP).clicked() {
                                    act = Some(PickerAct::Target(CompareTarget::Backup(
                                        b.id.clone(),
                                    )));
                                }
                            });
                        }
                    });
                }
            }
            ui.separator();
            small(ui, "Another file on this device:");
            let field = ui.add(
                TextEdit::singleline(&mut c.path_text)
                    .hint_text("/sdcard/…")
                    .char_limit(PATH_CHARS)
                    .desired_width(ui.available_width()),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui
                .add_enabled(!c.path_text.is_empty(), Button::new(COMPARE_PATH))
                .clicked()
                || enter && !c.path_text.is_empty()
            {
                act = Some(PickerAct::Path);
            }
            small(
                ui,
                "It is read the way opening it would be, so a file this device can't \
                 open can't be compared. In the Files list, a file's … menu has Mark \
                 for Compare.",
            );
            if let Some(note) = c.note {
                small(ui, note);
            }
            ui.add_space(8.0);
            if ui.button("Cancel").clicked() {
                act = Some(PickerAct::Close);
            }
        });
        if modal.should_close() && act.is_none() {
            act = Some(PickerAct::Close);
        }
        let path_text = c.path_text.clone();
        match act {
            Some(PickerAct::Close) => self.compare = None,
            Some(PickerAct::Target(t)) => self.compare_to(t, out),
            Some(PickerAct::Path) => self.compare_to(CompareTarget::Device(path_text), out),
            None => {}
        }
    }

    /// Takes a view off the list the file offers.
    #[cfg(test)]
    pub fn remove_mode(&mut self, mode: Mode) {
        if let State::Ready(r) = &mut self.state {
            r.modes.retain(|m| *m != mode);
        }
    }

    #[cfg(test)]
    pub fn set_compare_path(&mut self, text: &str) {
        if let Some(c) = self.compare.as_mut() {
            c.path_text = text.to_owned();
        }
    }
}

/// A reason from the device or core, plain and short.
fn plain_reason(reason: &str) -> String {
    sanitize_line(&truncate(reason, REASON_CHARS), false)
}

/// The last part of a path, plain.
fn file_name(path: &str) -> String {
    let name = path.rsplit('/').find(|p| !p.is_empty()).unwrap_or(path);
    sanitize_line(name, false)
}

/// A line number (from 1) right-aligned, or blanks.
fn number(n: Option<usize>) -> String {
    match n {
        Some(n) => format!("{:>5}", n + 1),
        None => " ".repeat(5),
    }
}

fn marker(op: DiffOp) -> &'static str {
    match op {
        DiffOp::Same => " ",
        DiffOp::Removed => "−",
        DiffOp::Added => "+",
    }
}

/// Draws an outcome; a click on a differing byte range returns its
/// offset and length.
fn outcome_ui(ui: &mut Ui, o: &Outcome) -> Option<(u64, u64)> {
    match o {
        Outcome::Identical => {
            muted(ui, "The files are identical");
            None
        }
        Outcome::SameLines => {
            muted(
                ui,
                "Every line is the same, but the line endings or the final line break differ",
            );
            None
        }
        Outcome::TooDifferent { a_lines, b_lines } => {
            ui.add(Label::new(RichText::new(TOO_DIFFERENT).strong()).wrap());
            small(
                ui,
                &format!(
                    "The open file has {a_lines} lines and the other {b_lines}; Compare \
                     handles at most {MAX_DIFF_LINES} lines a side and {MAX_DIFF_EDITS} \
                     changed lines."
                ),
            );
            None
        }
        Outcome::Text { rows, a, b } => {
            text_rows(ui, rows, a, b);
            None
        }
        Outcome::Binary(d) => byte_ranges(ui, d),
    }
}

fn text_rows(ui: &mut Ui, rows: &[DiffLine], a: &[String], b: &[String]) {
    let p = theme::palette_of(ui);
    let row = ui.text_style_height(&egui::TextStyle::Monospace);
    ScrollArea::both()
        .id_salt("viewer-compare-text")
        .auto_shrink([false, false])
        .show_rows(ui, row, rows.len(), |ui, range| {
            for l in rows.get(range).unwrap_or_default() {
                let line = match l.op {
                    DiffOp::Added => l.b.and_then(|i| b.get(i)),
                    _ => l.a.and_then(|i| a.get(i)),
                };
                let colour = match l.op {
                    DiffOp::Same => p.text,
                    DiffOp::Removed => p.bad_text,
                    DiffOp::Added => p.ok_text,
                };
                let text = format!(
                    "{} {} {} {}",
                    number(l.a),
                    number(l.b),
                    marker(l.op),
                    line.map_or("", String::as_str)
                );
                ui.add(
                    Label::new(RichText::new(text).monospace().color(colour))
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
            }
        });
}

fn byte_ranges(ui: &mut Ui, d: &ByteDiff) -> Option<(u64, u64)> {
    let n = d.ranges.len();
    let head = match (n, d.len_a == d.len_b) {
        (0, true) => "The files are identical".to_owned(),
        (0, false) => format!(
            "No bytes differ in the common part; lengths {} and {}",
            d.len_a, d.len_b
        ),
        (1, _) => format!("1 range differs; lengths {} and {}", d.len_a, d.len_b),
        _ => format!("{n} ranges differ; lengths {} and {}", d.len_a, d.len_b),
    };
    ui.add(Label::new(RichText::new(head).strong()).wrap());
    if d.len_a != d.len_b {
        small(
            ui,
            &format!(
                "The bytes from 0x{:x} on exist only in the longer file.",
                d.len_a.min(d.len_b)
            ),
        );
    }
    if d.more {
        small(
            ui,
            &format!("Only the first {MAX_DIFF_RANGES} ranges are listed; more differ."),
        );
    }
    small(ui, "Click a range to see it in the hex view.");
    let mut jump = None;
    let row = ui.spacing().interact_size.y;
    ScrollArea::vertical()
        .id_salt("viewer-compare-ranges")
        .auto_shrink([false, false])
        .show_rows(ui, row, n, |ui, range| {
            for &(offset, len) in d.ranges.get(range).unwrap_or_default() {
                let text = format!(
                    "0x{offset:08x} · {len} byte{}",
                    if len == 1 { "" } else { "s" }
                );
                if ui.button(RichText::new(text).monospace()).clicked() {
                    jump = Some((offset, len));
                }
            }
        });
    jump
}
