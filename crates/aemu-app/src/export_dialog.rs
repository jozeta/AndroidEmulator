//! The export dialog (what a `.aemuworkspace` file would hold, with a check
//! box per part) and the import report (what an import made and left out).
//!
//! The preview's part names and capture sources, and every text of an
//! import report, may come from someone else's file: each is drawn through
//! [`plain`] (cut, no control or bidi characters), and sizes are numbers
//! formatted here. The export runs in the core; the dialog only shows its
//! progress, and may be closed at any time (later progress is ignored).
//!
//! M7 F13: the workbench notes (renames, comments, bookmarks) are kept per
//! app on this computer, not per workspace, so the dialog lists each app
//! with notes as its own check box, none ticked (fix round 1 ruling); the
//! import report says which were restored and offers to replace the ones
//! this computer already had, which an import never does by itself.

use crate::app::Action;
use crate::model::format_bytes;
use crate::theme;
use crate::widgets::{muted, primary_button};
use crate::workspaces::plain;
use aemu_core::{
    AnnotationApp, BUNDLE_EXT, Command, EXPORT_PREVIEW_FAILED, ExportOptions, ExportPreview,
    ImportReport, MAX_NOTES_BYTES, MAX_WORKSPACE_NAME, UserError, WorkspaceCommand,
};
use egui::{Checkbox, RichText, ScrollArea, Ui};
use std::path::{Path, PathBuf};

pub const EXPORT: &str = "Export…";
pub const CANCEL: &str = "Cancel";
pub const CLOSE: &str = "Close";
pub const OPEN: &str = "Open…";
pub const LOADING: &str = "Reading the workspace…";
pub const EXPORTING: &str = "Exporting…";
pub const INCLUDE_NOTES: &str = "Include notes";
/// Under Include notes: what the notes tick covers of a lab (M7 F18).
pub const LAB_NOTES: &str = "Notes include your notes on lab challenges. A loaded lab and its \
     progress are always exported; flags never are, only the pack's hashes.";
pub const TRAFFIC_WARNING: &str = "Traffic, traces and captures are exported as recorded. They \
     can contain passwords, tokens, cookies and personal data.";
pub const KEYS_NOTE: &str = "Private keys are never exported. The certificate is included so \
     the receiver can check its fingerprint.";
/// Said under a part larger than an import accepts.
pub const OVER_CAP: &str = "Larger than an import accepts, so it can't be exported";
pub const PAUSE_LEFT_OUT: &str =
    "The Intercept pause condition looks like it holds a secret and is left out";
/// Under [`PAUSE_LEFT_OUT`] while there are secret-looking rules too.
pub const PAUSE_COMES_BACK: &str =
    "Including the rules that look like they hold secrets includes it too.";
pub const PAUSE_INCLUDED: &str =
    "The Intercept pause condition, which looks like it holds a secret, is included.";
pub const FROM_SESSION: &str = "Made from a traffic recording, without a device.";
pub const NOTHING_LEFT_OUT: &str = "Everything in the file was imported.";
/// The import report's line for a bundle whose suppressions file failed its
/// checks (left out whole; the rest was imported).
pub const SUPPRESSIONS_DROPPED: &str = "The items marked Not an issue (assessment.json) couldn't \
     be read and were left out; the rest of the workspace was imported.";
pub const LAB_DROPPED: &str = "The lab (lab.json) failed its checks (a flag in plain text, \
     damage, too large or from a newer version) and was left out; the rest of the workspace \
     was imported.";
pub const CLOSE_GOES_ON: &str =
    "The export goes on if you close this; a message says when it is saved.";
/// Above the workbench notes' list: whose notes they are.
pub const ANNOTATIONS_PER_APP: &str = "Workbench renames, comments and bookmarks are kept per app \
     on this computer, not per workspace. Tick only the apps whose notes the receiver should \
     have; none are included unless ticked.";
/// Under the list: what the notes are kept by.
pub const ANNOTATIONS_PER_BUILD: &str = "They are restored only for that exact build of each app.";
/// Said when no app has workbench notes.
pub const NO_ANNOTATIONS: &str = "There are no workbench notes on this computer.";
/// Characters of an app's label shown.
const APP_CHARS: usize = 120;
/// The import report's button that replaces this computer's notes.
pub const REPLACE_NOTES: &str = "Replace with the imported notes";
/// Said once Replace was clicked.
pub const REPLACE_ASKED: &str = "Replacing the workbench notes; a message says when it is done.";

/// Characters of a part name, a capture source or a reason shown.
const TEXT_CHARS: usize = 200;
/// Missing parts named in the import report; the rest are counted.
const NAMED_PARTS: usize = 10;

/// The number of the next export: unique in this run, so the progress and
/// failure of an export whose dialog was closed never reach a new one.
fn next_export_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// "Include 2 rules that look like they hold secrets" (with none, only the
/// Intercept pause condition is held back).
pub fn secret_rules_label(n: usize) -> String {
    match n {
        0 => "Include the Intercept pause condition that looks like it holds a secret".into(),
        1 => "Include 1 rule that looks like it holds a secret".into(),
        n => format!("Include {n} rules that look like they hold secrets"),
    }
}

/// "Include 2 suppressions that look like they hold secrets": their own
/// tick, apart from the rules'.
pub fn secret_suppressions_label(n: usize) -> String {
    match n {
        1 => "Include 1 suppression that looks like it holds a secret".into(),
        n => format!("Include {n} suppressions that look like they hold secrets"),
    }
}

/// The count line of the suppressions (`total`, of which `secret` look
/// like they hold secrets; `included`: their tick is on).
pub fn suppressions_line(total: usize, secret: usize, included: bool) -> String {
    let items = if total == 1 { "item" } else { "items" };
    if secret == 0 || included {
        return format!("{total} {items} marked Not an issue are exported, with their reasons.");
    }
    let verb = if secret == 1 {
        "looks like it holds a secret and is"
    } else {
        "look like they hold secrets and are"
    };
    format!("{total} {items} marked Not an issue: {secret} {verb} left out.")
}

fn apps(n: usize) -> String {
    match n {
        1 => "1 app".into(),
        n => format!("{n} apps"),
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// One app's check box: its label (or "Unknown app"), the start of its
/// SHA-256, and its counts. Plain.
pub fn app_line(a: &AnnotationApp) -> String {
    let name = plain(a.app.trim(), APP_CHARS);
    let name = if name.trim().is_empty() {
        "Unknown app".to_owned()
    } else {
        name
    };
    let sha: String = plain(&a.sha256, 64).chars().take(12).collect();
    format!(
        "{name} · {sha} · {} · {} · {}",
        count(a.renames, "rename", "renames"),
        count(a.comments, "comment", "comments"),
        count(a.bookmarks, "bookmark", "bookmarks")
    )
}

/// How many apps' notes the export includes.
pub fn annotations_chosen(n: usize) -> String {
    match n {
        0 => "No workbench notes are included.".into(),
        n => format!("Workbench notes of {} are included.", apps(n)),
    }
}

/// The apps not offered (the least recently changed): past the bundle's
/// notes cap or the import's entry cap.
pub fn annotations_left_out(n: usize) -> String {
    format!(
        "{} with older notes {} not listed: an export holds at most {} entries, so it can't \
         take them with every part of this workspace.",
        apps(n),
        if n == 1 { "is" } else { "are" },
        aemu_core::MAX_IMPORT_ENTRIES
    )
}

/// The ticked apps' notes that look like secrets.
pub fn annotations_secret(n: usize) -> String {
    match n {
        1 => "1 of these notes looks like it holds a secret.".into(),
        n => format!("{n} of these notes look like they hold secrets."),
    }
}

/// The import report's line for notes this computer already had.
pub fn kept_notes_line(n: usize) -> String {
    format!(
        "This computer already had workbench notes for {} that differ from the imported ones; yours were kept.",
        apps(n)
    )
}

fn flows(n: u64) -> String {
    match n {
        1 => "1 flow".into(),
        n => format!("{n} flows"),
    }
}

/// Where an export stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// Ticking parts (the preview may still be on its way).
    Choosing,
    /// Sent to the core as export `seq`: bytes written of the total, so
    /// far.
    Exporting {
        seq: u64,
        dest: PathBuf,
        done: u64,
        total: u64,
    },
    Saved(PathBuf),
}

pub struct ExportDialog {
    pub id: String,
    /// The workspace's name, plain (empty when unknown).
    name: String,
    pub preview: Option<ExportPreview>,
    pub options: ExportOptions,
    phase: Phase,
    /// Why the export (or its preview) failed, or the file was refused.
    error: Option<String>,
    closed: bool,
}

impl ExportDialog {
    /// The dialog of workspace `id`, before its preview comes.
    pub fn new(id: &str, name: &str) -> ExportDialog {
        ExportDialog {
            id: id.to_owned(),
            name: plain(name, MAX_WORKSPACE_NAME),
            preview: None,
            options: ExportOptions::default(),
            phase: Phase::Choosing,
            error: None,
            closed: false,
        }
    }

    pub fn is_for(&self, id: &str) -> bool {
        self.id == id
    }

    /// The preview of workspace `id`: every part an import accepts and the
    /// notes ticked; the secret-looking rules not.
    pub fn on_preview(&mut self, id: &str, preview: ExportPreview) {
        if !self.is_for(id) || self.phase != Phase::Choosing {
            return;
        }
        let ok = |name: &&String| !preview.over_import_caps.contains(name);
        self.options = ExportOptions {
            traffic: preview
                .traffic
                .iter()
                .map(|t| &t.0)
                .filter(ok)
                .cloned()
                .collect(),
            captures: preview
                .captures
                .iter()
                .map(|c| &c.0)
                .filter(ok)
                .cloned()
                .collect(),
            notes: true,
            secret_rules: false,
            secret_suppressions: false,
            annotations: Vec::new(),
        };
        self.preview = Some(preview);
        self.error = None;
    }

    /// Bytes written so far of export `seq` of workspace `id` (only while
    /// this dialog's export, by that number, runs).
    pub fn on_progress(&mut self, id: &str, seq: u64, done_now: u64, total_now: u64) {
        if let Phase::Exporting {
            seq: ours,
            done,
            total,
            ..
        } = &mut self.phase
            && self.id == id
            && *ours == seq
        {
            *done = done_now;
            *total = total_now;
        }
    }

    /// A file was saved: whether it is this dialog's export (which then
    /// shows where it went).
    pub fn on_saved(&mut self, path: &Path) -> bool {
        match &self.phase {
            Phase::Exporting { dest, .. } if dest == path => {
                self.phase = Phase::Saved(path.to_owned());
                true
            }
            _ => false,
        }
    }

    /// A core error: whether it is this dialog's (a preview that couldn't
    /// be made), which it then shows.
    pub fn on_error(&mut self, e: &UserError) -> bool {
        let ours = self.phase == Phase::Choosing
            && self.preview.is_none()
            && e.title == EXPORT_PREVIEW_FAILED;
        if ours {
            self.show_error(e);
        }
        ours
    }

    /// Export `seq` of workspace `id` failed: whether it is this dialog's
    /// running export, which then says why and offers Export… again.
    pub fn on_failed(&mut self, id: &str, seq: u64, e: &UserError) -> bool {
        let ours =
            matches!(self.phase, Phase::Exporting { seq: s, .. } if s == seq) && self.id == id;
        if ours {
            self.show_error(e);
            self.phase = Phase::Choosing;
        }
        ours
    }

    fn show_error(&mut self, e: &UserError) {
        let text = match e.next_step.is_empty() {
            true => &e.title,
            false => &e.next_step,
        };
        self.error = Some(plain(text, TEXT_CHARS));
    }

    /// The chosen file was refused (`text`, ours) before anything was sent.
    pub fn refuse(&mut self, text: &str) {
        self.error = Some(text.to_owned());
    }

    #[cfg(test)]
    pub fn exporting(&self) -> bool {
        matches!(self.phase, Phase::Exporting { .. })
    }

    /// Bytes written and the total, while the export runs.
    #[cfg(test)]
    pub fn progress(&self) -> Option<(u64, u64)> {
        match self.phase {
            Phase::Exporting { done, total, .. } => Some((done, total)),
            _ => None,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The file name the save dialog suggests: the workspace's name without
    /// anything a file name can't hold.
    pub fn file_name(&self) -> String {
        let stem: String = self
            .name
            .chars()
            .map(|c| match c {
                c if c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.') => c,
                _ => '-',
            })
            .collect();
        let stem = stem.trim_matches(['.', ' ', '-']);
        let stem = if stem.is_empty() { "workspace" } else { stem };
        format!("{stem}.{BUNDLE_EXT}")
    }

    /// The ticked parts' bytes and the notes', as the export would hold them
    /// (before compression).
    pub fn total_bytes(&self) -> u64 {
        let Some(p) = &self.preview else {
            return 0;
        };
        let traffic: u64 = p
            .traffic
            .iter()
            .filter(|t| self.options.traffic.contains(&t.0))
            .map(|t| t.1)
            .sum();
        let captures: u64 = p
            .captures
            .iter()
            .filter(|c| self.options.captures.contains(&c.0))
            .map(|c| c.2)
            .sum();
        let notes = match self.options.notes {
            true => p.notes_bytes as u64,
            false => 0,
        };
        traffic.saturating_add(captures).saturating_add(notes)
    }

    /// The export of the ticked parts to `dest` (a new file the app has
    /// checked); the dialog then shows its progress. `None` before the
    /// preview or once started.
    pub fn start(&mut self, dest: PathBuf) -> Option<Command> {
        if self.preview.is_none() || self.phase != Phase::Choosing {
            return None;
        }
        self.error = None;
        let seq = next_export_seq();
        self.phase = Phase::Exporting {
            seq,
            dest: dest.clone(),
            done: 0,
            total: self.total_bytes(),
        };
        Some(Command::Workspace(WorkspaceCommand::Export {
            id: self.id.clone(),
            seq,
            options: self.options.clone(),
            dest,
        }))
    }

    pub fn show(&mut self, ui: &mut Ui, out: &mut Vec<Action>) {
        ui.set_max_width(560.0);
        match self.name.trim().is_empty() {
            true => ui.heading("Export workspace"),
            false => ui.heading(format!("Export {}", self.name)),
        };
        ui.add_space(6.0);
        match self.phase.clone() {
            Phase::Choosing => self.choosing(ui, out),
            Phase::Exporting { done, total, .. } => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(EXPORTING);
                });
                if total > 0 {
                    #[allow(clippy::cast_precision_loss, reason = "a progress bar")]
                    let part = done.min(total) as f32 / total as f32;
                    ui.add(egui::ProgressBar::new(part));
                }
                muted(
                    ui,
                    format!("{} of {}", format_bytes(done), format_bytes(total)),
                );
                muted(ui, CLOSE_GOES_ON);
                ui.add_space(8.0);
                if ui.button(CLOSE).clicked() {
                    self.closed = true;
                }
            }
            Phase::Saved(path) => {
                let color = theme::palette_of(ui).ok_text;
                let line = format!("Exported to {}", path.display());
                ui.add(egui::Label::new(RichText::new(line).color(color)).wrap());
                ui.add_space(8.0);
                if ui.button(CLOSE).clicked() {
                    self.closed = true;
                }
            }
        }
    }

    fn choosing(&mut self, ui: &mut Ui, out: &mut Vec<Action>) {
        let warn = theme::palette_of(ui).warn_text;
        match self.preview.clone() {
            None if self.error.is_none() => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(LOADING);
                });
            }
            None => {}
            Some(p) => {
                ScrollArea::vertical()
                    .id_salt("export-parts")
                    .max_height(360.0)
                    .show(ui, |ui| self.parts(ui, &p));
                ui.add_space(6.0);
                let total = format!(
                    "About {} before compression",
                    format_bytes(self.total_bytes())
                );
                ui.label(RichText::new(total).strong());
                if let Some((name, size)) = &p.snapshot {
                    let name = plain(name, TEXT_CHARS);
                    let what = match size {
                        0 => name,
                        size => format!("{name}, {}", format_bytes(*size)),
                    };
                    muted(
                        ui,
                        format!(
                            "The start snapshot isn't included: it is part of the device ({what})."
                        ),
                    );
                }
            }
        }
        ui.add_space(6.0);
        ui.add(egui::Label::new(RichText::new(TRAFFIC_WARNING).color(warn)).wrap());
        ui.add(egui::Label::new(KEYS_NOTE).wrap());
        if let Some(error) = &self.error {
            let color = theme::palette_of(ui).bad_text;
            ui.add(egui::Label::new(RichText::new(error.as_str()).color(color)).wrap());
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let ready = self.preview.is_some();
            if primary_button(ui, ready, EXPORT).clicked() && ready {
                out.push(Action::ChooseExportFile);
            }
            if ui.button(CANCEL).clicked() {
                self.closed = true;
            }
        });
    }

    fn parts(&mut self, ui: &mut Ui, p: &ExportPreview) {
        let warn = theme::palette_of(ui).warn_text;
        if !p.traffic.is_empty() {
            ui.label(RichText::new("Traffic recordings").strong());
        }
        for (name, bytes, n) in &p.traffic {
            let label = format!(
                "{} · {} · {}",
                plain(name, TEXT_CHARS),
                format_bytes(*bytes),
                flows(*n)
            );
            ui.push_id(("t", name), |ui| {
                part_box(ui, &mut self.options.traffic, &p.traffic, name, label, p);
            });
        }
        if !p.captures.is_empty() {
            ui.label(RichText::new("Captures").strong());
        }
        for (name, from, bytes) in &p.captures {
            let label = format!(
                "{} · {} · from {}",
                plain(name, TEXT_CHARS),
                format_bytes(*bytes),
                plain(from, TEXT_CHARS)
            );
            ui.push_id(("c", name), |ui| {
                part_box(ui, &mut self.options.captures, &p.captures, name, label, p);
            });
        }
        ui.add_space(6.0);
        ui.checkbox(&mut self.options.notes, INCLUDE_NOTES);
        crate::panels::menu::small_note(ui, LAB_NOTES);
        if p.notes_bytes == 0 {
            muted(ui, "There are no notes.");
        }
        if !p.notes_secret_kinds.is_empty() {
            let line = format!(
                "Your notes contain text that looks like: {}",
                p.notes_secret_kinds.join(", ")
            );
            ui.add(egui::Label::new(RichText::new(plain(&line, TEXT_CHARS)).color(warn)).wrap());
        }
        if p.secret_rules > 0 || p.secret_pause_condition {
            ui.add_space(6.0);
            ui.checkbox(
                &mut self.options.secret_rules,
                secret_rules_label(p.secret_rules),
            );
        }
        if p.secret_pause_condition {
            if self.options.secret_rules {
                muted(ui, PAUSE_INCLUDED);
            } else {
                ui.add(egui::Label::new(RichText::new(PAUSE_LEFT_OUT).color(warn)).wrap());
                if p.secret_rules > 0 {
                    muted(ui, PAUSE_COMES_BACK);
                }
            }
        }
        // Suppressions (M7 F10): a count line, and the secret-looking ones'
        // own tick (never the rules').
        if p.suppressions > 0 {
            ui.add_space(6.0);
            let line = suppressions_line(
                p.suppressions,
                p.secret_suppressions,
                self.options.secret_suppressions,
            );
            if p.secret_suppressions > 0 && !self.options.secret_suppressions {
                ui.add(egui::Label::new(RichText::new(line).color(warn)).wrap());
            } else {
                muted(ui, line);
            }
        }
        if p.secret_suppressions > 0 {
            ui.checkbox(
                &mut self.options.secret_suppressions,
                secret_suppressions_label(p.secret_suppressions),
            );
        }
        // The workbench notes (M7 D13.1, fix round 1): one box per app,
        // none ticked; the warning counts only the apps ticked.
        ui.add_space(6.0);
        ui.label(RichText::new("Workbench notes").strong());
        if p.annotation_apps.is_empty() {
            muted(ui, NO_ANNOTATIONS);
        } else {
            muted(ui, ANNOTATIONS_PER_APP);
            for a in &p.annotation_apps {
                let mut on = self.options.annotations.contains(&a.sha256);
                if ui.checkbox(&mut on, app_line(a)).changed() {
                    let ticked = std::mem::take(&mut self.options.annotations);
                    self.options.annotations = p
                        .annotation_apps
                        .iter()
                        .map(|x| &x.sha256)
                        .filter(|sha| {
                            (*sha == &a.sha256 && on) || (*sha != &a.sha256 && ticked.contains(sha))
                        })
                        .cloned()
                        .collect();
                }
            }
            muted(ui, ANNOTATIONS_PER_BUILD);
            muted(ui, annotations_chosen(self.options.annotations.len()));
        }
        if p.annotation_apps_left_out > 0 {
            muted(ui, annotations_left_out(p.annotation_apps_left_out));
        }
        let secret: usize = p
            .annotation_apps
            .iter()
            .filter(|a| self.options.annotations.contains(&a.sha256))
            .map(|a| a.secret_looking)
            .sum();
        if secret > 0 {
            let line = annotations_secret(secret);
            ui.add(egui::Label::new(RichText::new(line).color(warn)).wrap());
        }
    }
}

/// A part's check box: off and unticked, with the reason, when the part is
/// larger than an import accepts. `ticked` keeps the preview's order.
fn part_box<T>(
    ui: &mut Ui,
    ticked: &mut Vec<String>,
    all: &[(String, T, u64)],
    name: &str,
    label: String,
    p: &ExportPreview,
) {
    let over = p.over_import_caps.iter().any(|n| n == name);
    let mut on = !over && ticked.iter().any(|n| n == name);
    let changed = ui
        .add_enabled(!over, Checkbox::new(&mut on, label))
        .changed();
    if over {
        let color = theme::palette_of(ui).warn_text;
        ui.add(egui::Label::new(RichText::new(OVER_CAP).color(color)).wrap());
    } else if changed {
        *ticked = all
            .iter()
            .map(|a| &a.0)
            .filter(|n| (n.as_str() == name && on) || (n.as_str() != name && ticked.contains(n)))
            .cloned()
            .collect();
    }
}

/// What an import made and left out: one line per problem, then Open… (the
/// reopen dialog) and Close. Every text of the report is plain.
pub struct ImportReportDialog {
    pub report: ImportReport,
    closed: bool,
    /// Replace was clicked (sent once).
    replace_sent: bool,
}

impl ImportReportDialog {
    pub fn new(report: ImportReport) -> ImportReportDialog {
        ImportReportDialog {
            report,
            closed: false,
            replace_sent: false,
        }
    }

    /// What was restored (information, not a problem).
    fn restored_line(&self) -> Option<String> {
        match self.report.annotations_restored {
            0 => None,
            n => Some(format!("Workbench notes restored for {}.", apps(n))),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The problems, one line each (none: nothing was left out).
    pub fn lines(&self) -> Vec<String> {
        let r = &self.report;
        let mut out = vec![];
        if r.from_session {
            out.push(FROM_SESSION.to_owned());
        }
        // A dropped `assessment.json` is counted as skipped too, but said
        // as itself.
        if r.assessment_dropped {
            out.push(SUPPRESSIONS_DROPPED.to_owned());
        }
        if r.lab_dropped {
            out.push(LAB_DROPPED.to_owned());
        }
        let others = r
            .skipped_entries
            .saturating_sub(usize::from(r.assessment_dropped))
            .saturating_sub(usize::from(r.lab_dropped));
        match others {
            0 => {}
            1 => out.push("1 entry wasn't ours and was skipped".into()),
            n => out.push(format!("{n} entries weren't ours and were skipped")),
        }
        let (traffic, other): (Vec<&String>, Vec<&String>) =
            r.missing_parts.iter().partition(|n| n.starts_with("t-"));
        let (captures, other): (Vec<&String>, Vec<&String>) =
            other.into_iter().partition(|n| n.starts_with("c-"));
        for (names, one, many) in [
            (traffic, "recording was", "recordings were"),
            (captures, "capture was", "captures were"),
            (other, "part was", "parts were"),
        ] {
            if names.is_empty() {
                continue;
            }
            let what = if names.len() == 1 { one } else { many };
            let mut named: Vec<String> = names
                .iter()
                .take(NAMED_PARTS)
                .map(|n| plain(n, 64))
                .collect();
            let mut line = format!("{} {what} missing: ", names.len());
            if names.len() > NAMED_PARTS {
                named.push(format!("and {} more", names.len() - NAMED_PARTS));
            }
            line.push_str(&named.join(", "));
            out.push(line);
        }
        if r.notes_cut {
            out.push(format!(
                "The notes were cut at {} KiB",
                MAX_NOTES_BYTES / 1024
            ));
        }
        if r.certificate_dropped {
            out.push("The certificate didn't match its fingerprint and was dropped".into());
        }
        match r.annotations_dropped {
            0 => {}
            1 => out.push("1 app's workbench notes couldn't be read and were left out.".into()),
            n => out.push(format!(
                "{n} apps' workbench notes couldn't be read and were left out."
            )),
        }
        if !r.annotations_kept.is_empty() {
            out.push(kept_notes_line(r.annotations_kept.len()));
        }
        out
    }

    pub fn show(&mut self, ui: &mut Ui, out: &mut Vec<Action>) {
        ui.set_max_width(520.0);
        let name = plain(&self.report.name, MAX_WORKSPACE_NAME);
        ui.heading(format!("Imported {name}"));
        ui.add_space(6.0);
        let lines = self.lines();
        let problems = lines.iter().filter(|l| l.as_str() != FROM_SESSION).count();
        let warn = theme::palette_of(ui).warn_text;
        for line in lines {
            let text = match line == FROM_SESSION {
                true => RichText::new(line),
                false => RichText::new(line).color(warn),
            };
            ui.add(egui::Label::new(text).wrap());
        }
        if problems == 0 {
            ui.label(NOTHING_LEFT_OUT);
        }
        if let Some(line) = self.restored_line() {
            ui.add(egui::Label::new(line).wrap());
        }
        // Notes this computer had are kept; replaced only on this click.
        if let (false, Some(src)) = (
            self.report.annotations_kept.is_empty(),
            &self.report.annotations_from,
        ) {
            if self.replace_sent {
                muted(ui, REPLACE_ASKED);
            } else if ui.button(REPLACE_NOTES).clicked() {
                self.replace_sent = true;
                out.push(Action::Send(Command::Workspace(
                    WorkspaceCommand::ReplaceAnnotations {
                        src: src.clone(),
                        shas: self.report.annotations_kept.clone(),
                    },
                )));
            }
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, true, OPEN).clicked() {
                out.push(Action::ReopenWorkspace(self.report.id.clone()));
                self.closed = true;
            }
            if ui.button(CLOSE).clicked() {
                self.closed = true;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Action;
    use crate::workspaces::testing::{click, texts};
    use aemu_core::{Command, ImportReport, UserError, WorkspaceCommand};
    use std::path::{Path, PathBuf};

    const WS: &str = "0123456789abcdef";

    fn preview() -> ExportPreview {
        ExportPreview {
            traffic: vec![
                ("t-one".into(), 2048, 12),
                ("t-two".into(), 3 * 1024 * 1024, 1),
            ],
            captures: vec![("c-one".into(), "emulator-5554.pcap".into(), 4096)],
            notes_bytes: 1024,
            notes_secret_kinds: vec![],
            rules: 3,
            secret_rules: 0,
            suppressions: 0,
            secret_suppressions: 0,
            has_certificate: true,
            snapshot: Some(("clean".into(), 2 * 1024 * 1024 * 1024)),
            over_import_caps: vec![],
            secret_pause_condition: false,
            annotation_apps: vec![],
            annotation_apps_left_out: 0,
        }
    }

    fn dialog(p: ExportPreview) -> ExportDialog {
        let mut d = ExportDialog::new(WS, "Bank app");
        d.on_preview(WS, p);
        d
    }

    fn drawn(d: &mut ExportDialog) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        texts(&ctx, |ui| d.show(ui, &mut out))
    }

    fn click_in(d: &mut ExportDialog, text: &str) -> Vec<Action> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        click(&ctx, text, |ui| d.show(ui, &mut out));
        out
    }

    fn has(t: &[String], want: &str) -> bool {
        t.iter().any(|s| s == want)
    }

    #[test]
    fn preview_lists_parts_with_sizes_and_total() {
        let mut d = ExportDialog::new(WS, "Bank app");
        let t = drawn(&mut d);
        assert!(has(&t, "Export Bank app"));
        assert!(has(&t, LOADING), "{t:?}");
        d.on_preview("fedcba9876543210", preview());
        assert!(d.preview.is_none(), "another workspace's preview");
        d.on_preview(WS, preview());
        // Everything ticked by default.
        assert_eq!(d.options.traffic, ["t-one", "t-two"]);
        assert_eq!(d.options.captures, ["c-one"]);
        assert!(d.options.notes);
        let t = drawn(&mut d);
        for want in [
            "t-one · 2.0 KB · 12 flows",
            "t-two · 3.0 MB · 1 flow",
            "c-one · 4.0 KB · from emulator-5554.pcap",
            INCLUDE_NOTES,
        ] {
            assert!(has(&t, want), "{want}: {t:?}");
        }
        let total = 2048 + 3 * 1024 * 1024 + 4096 + 1024;
        assert_eq!(d.total_bytes(), total);
        assert!(has(
            &t,
            &format!("About {} before compression", format_bytes(total))
        ));
        // Unticking a part takes it out of the total.
        click_in(&mut d, "t-two · 3.0 MB · 1 flow");
        assert_eq!(d.options.traffic, ["t-one"]);
        assert_eq!(d.total_bytes(), total - 3 * 1024 * 1024);
        click_in(&mut d, INCLUDE_NOTES);
        assert!(!d.options.notes);
        assert_eq!(d.total_bytes(), 2048 + 4096);

        // A part over the import caps: shown with its reason, never ticked.
        let mut p = preview();
        p.over_import_caps = vec!["t-two".into(), "c-one".into()];
        let mut d = dialog(p);
        assert_eq!(d.options.traffic, ["t-one"]);
        assert!(d.options.captures.is_empty());
        let t = drawn(&mut d);
        assert_eq!(t.iter().filter(|s| *s == OVER_CAP).count(), 2, "{t:?}");
        click_in(&mut d, "t-two · 3.0 MB · 1 flow");
        assert_eq!(d.options.traffic, ["t-one"], "it can't be ticked");
    }

    /// T21 carry-over: secret-looking suppressions have their own tick and
    /// a count line, apart from the rules' tick; off by default.
    #[test]
    fn secret_suppressions_listed_and_separate_tick() {
        let mut p = preview();
        p.suppressions = 5;
        p.secret_suppressions = 2;
        p.secret_rules = 1;
        let mut d = dialog(p);
        assert!(!d.options.secret_suppressions);
        let t = drawn(&mut d);
        let label = secret_suppressions_label(2);
        assert_eq!(
            label,
            "Include 2 suppressions that look like they hold secrets"
        );
        assert!(has(&t, &label), "{t:?}");
        assert!(has(&t, &suppressions_line(5, 2, false)), "{t:?}");
        assert!(has(&t, &secret_rules_label(1)), "{t:?}");
        // The rules' tick leaves the suppressions alone, and the other way.
        click_in(&mut d, &secret_rules_label(1));
        assert!(d.options.secret_rules && !d.options.secret_suppressions);
        click_in(&mut d, &label);
        assert!(d.options.secret_suppressions);
        assert!(has(&drawn(&mut d), &suppressions_line(5, 2, true)));
        let Some(Command::Workspace(WorkspaceCommand::Export { options, .. })) =
            d.start(PathBuf::from("/tmp/x/s.aemuworkspace"))
        else {
            panic!("an export");
        };
        assert!(options.secret_suppressions);
        // Only suppressions look secret: their tick shows without the
        // rules' one.
        let mut p = preview();
        p.suppressions = 1;
        p.secret_suppressions = 1;
        let t = drawn(&mut dialog(p));
        assert!(has(&t, &secret_suppressions_label(1)), "{t:?}");
        assert!(!t.iter().any(|s| s.contains("rule")), "{t:?}");
        // Plain suppressions: a count line, no tick.
        let mut p = preview();
        p.suppressions = 3;
        let t = drawn(&mut dialog(p));
        assert!(has(&t, &suppressions_line(3, 0, false)), "{t:?}");
        assert!(
            !t.iter()
                .any(|s| s.starts_with("Include") && s.contains("suppression"))
        );
        assert_eq!(
            suppressions_line(3, 0, false),
            "3 items marked Not an issue are exported, with their reasons."
        );
        assert_eq!(
            suppressions_line(5, 2, false),
            "5 items marked Not an issue: 2 look like they hold secrets and are left out."
        );
    }

    #[test]
    fn secret_rules_unticked_by_default() {
        let mut p = preview();
        p.secret_rules = 2;
        p.secret_pause_condition = true;
        let mut d = dialog(p);
        assert!(!d.options.secret_rules);
        let label = "Include 2 rules that look like they hold secrets";
        let t = drawn(&mut d);
        assert!(has(&t, label), "{t:?}");
        assert!(has(&t, PAUSE_LEFT_OUT), "{t:?}");
        assert!(has(&t, PAUSE_COMES_BACK), "{t:?}");
        click_in(&mut d, label);
        assert!(d.options.secret_rules);
        let t = drawn(&mut d);
        assert!(!has(&t, PAUSE_LEFT_OUT));
        assert!(has(&t, PAUSE_INCLUDED));

        // One rule; and no secret rules, only the pause condition.
        assert_eq!(
            secret_rules_label(1),
            "Include 1 rule that looks like it holds a secret"
        );
        let mut p = preview();
        p.secret_pause_condition = true;
        let mut d = dialog(p);
        let t = drawn(&mut d);
        assert!(has(&t, PAUSE_LEFT_OUT));
        assert!(has(&t, &secret_rules_label(0)));
        // Nothing secret: no box at all (the notes' and the workbench
        // notes' own ticks aside).
        let t = drawn(&mut dialog(preview()));
        assert!(
            !t.iter()
                .any(|s| s.starts_with("Include ") && s != INCLUDE_NOTES)
        );
        assert!(!has(&t, PAUSE_LEFT_OUT));
    }

    #[test]
    fn unknown_name_says_export_workspace() {
        for name in ["", "  ", "\u{202e}"] {
            let t = drawn(&mut ExportDialog::new(WS, name));
            assert!(has(&t, "Export workspace"), "{name:?}: {t:?}");
            assert_eq!(
                ExportDialog::new(WS, name).file_name(),
                "workspace.aemuworkspace"
            );
        }
    }

    #[test]
    fn warning_texts_always_shown() {
        let mut d = ExportDialog::new(WS, "Bank app");
        let t = drawn(&mut d);
        assert!(
            has(&t, TRAFFIC_WARNING) && has(&t, KEYS_NOTE),
            "before the preview"
        );
        let mut p = preview();
        p.traffic.clear();
        p.captures.clear();
        p.has_certificate = false;
        let mut d = dialog(p);
        let t = drawn(&mut d);
        assert_eq!(
            TRAFFIC_WARNING,
            "Traffic, traces and captures are exported as recorded. They can contain passwords, \
             tokens, cookies and personal data."
        );
        assert_eq!(
            KEYS_NOTE,
            "Private keys are never exported. The certificate is included so the receiver can \
             check its fingerprint."
        );
        assert!(has(&t, TRAFFIC_WARNING) && has(&t, KEYS_NOTE));
        // What the notes tick covers of a lab (M7 F18), as text.
        assert!(has(&t, LAB_NOTES), "{t:?}");
        assert!(has(
            &t,
            "The start snapshot isn't included: it is part of the device (clean, 2.0 GB)."
        ));
        // A snapshot that is gone (size 0) is named without a size.
        let mut p = preview();
        p.snapshot = Some(("clean".into(), 0));
        assert!(has(
            &drawn(&mut dialog(p)),
            "The start snapshot isn't included: it is part of the device (clean)."
        ));
    }

    #[test]
    fn notes_kinds_shown_without_text() {
        let mut p = preview();
        p.notes_secret_kinds = vec!["aws-key", "bearer"];
        let t = drawn(&mut dialog(p));
        assert!(
            has(
                &t,
                "Your notes contain text that looks like: aws-key, bearer"
            ),
            "{t:?}"
        );
        let t = drawn(&mut dialog(preview()));
        assert!(!t.iter().any(|s| s.starts_with("Your notes contain")));
    }

    #[test]
    fn export_sends_only_ticked_parts() {
        let mut d = dialog(preview());
        click_in(&mut d, "t-one · 2.0 KB · 12 flows");
        let out = click_in(&mut d, EXPORT);
        assert!(
            matches!(out.as_slice(), [Action::ChooseExportFile]),
            "the picker first"
        );
        assert_eq!(d.file_name(), "Bank app.aemuworkspace");
        let dest = PathBuf::from("/tmp/x/Bank app.aemuworkspace");
        let Some(Command::Workspace(WorkspaceCommand::Export {
            id,
            options,
            dest: to,
            ..
        })) = d.start(dest.clone())
        else {
            panic!("an export");
        };
        assert_eq!(id, WS);
        assert_eq!(to, dest);
        assert_eq!(
            options,
            ExportOptions {
                traffic: vec!["t-two".into()],
                captures: vec!["c-one".into()],
                notes: true,
                secret_rules: false,
                secret_suppressions: false,
                annotations: vec![],
            }
        );
        // Started once: a second start sends nothing.
        assert!(d.start(dest).is_none());
        // Ticked again, a part goes back in its preview order.
        let mut d = dialog(preview());
        click_in(&mut d, "t-one · 2.0 KB · 12 flows");
        click_in(&mut d, "t-one · 2.0 KB · 12 flows");
        assert_eq!(d.options.traffic, ["t-one", "t-two"]);
        // A refused file is said in the dialog, which stays.
        d.refuse(crate::pickers::EXPORT_EXISTS);
        assert!(has(&drawn(&mut d), crate::pickers::EXPORT_EXISTS));
        // No preview yet: Export… is off.
        let mut d = ExportDialog::new(WS, "Bank app");
        assert!(click_in(&mut d, EXPORT).is_empty());
        assert!(d.start(PathBuf::from("/tmp/y.aemuworkspace")).is_none());
    }

    /// The number a started export was sent with.
    fn started(d: &mut ExportDialog, dest: &Path) -> u64 {
        match d.start(dest.to_owned()) {
            Some(Command::Workspace(WorkspaceCommand::Export { seq, .. })) => seq,
            _ => panic!("an export"),
        }
    }

    #[test]
    fn progress_shows_until_saved() {
        let mut d = dialog(preview());
        let dest = PathBuf::from("/tmp/x/out.aemuworkspace");
        d.on_progress(WS, 0, 1, 2);
        assert!(!d.exporting(), "progress before a start changes nothing");
        let seq = started(&mut d, &dest);
        assert!(d.exporting());
        let t = drawn(&mut d);
        assert!(has(&t, EXPORTING), "{t:?}");
        assert!(!has(&t, EXPORT), "no second export meanwhile");
        d.on_progress("fedcba9876543210", seq, 5, 10);
        // An earlier export of the same workspace (its dialog closed).
        d.on_progress(WS, seq.wrapping_sub(1), 7, 10);
        assert_eq!(d.progress(), Some((0, d.total_bytes())));
        d.on_progress(WS, seq, 64 << 20, 128 << 20);
        let t = drawn(&mut d);
        assert!(has(&t, "64.0 MB of 128.0 MB"), "{t:?}");
        // Another file's save is not this export's.
        assert!(!d.on_saved(Path::new("/tmp/x/other.aemuworkspace")));
        assert!(d.exporting());
        assert!(d.on_saved(&dest));
        assert!(!d.exporting());
        let t = drawn(&mut d);
        assert!(has(&t, &format!("Exported to {}", dest.display())), "{t:?}");
        assert!(!has(&t, EXPORTING));
        // Late progress after the save changes nothing.
        d.on_progress(WS, seq, 1, 2);
        assert!(!has(&drawn(&mut d), "1 B of 2 B"));
        click_in(&mut d, CLOSE);
        assert!(d.is_closed());

        // A failed export says why, and Export… is offered again; an
        // earlier export's failure is not this one's.
        let mut d = dialog(preview());
        let seq = started(&mut d, &dest);
        let failed = UserError {
            title: aemu_core::EXPORT_FAILED.into(),
            next_step: "Larger than an import accepts: t-two".into(),
            details: String::new(),
        };
        assert!(!d.on_failed(WS, seq.wrapping_sub(1), &failed));
        assert!(!d.on_failed("fedcba9876543210", seq, &failed));
        assert!(d.exporting());
        assert!(d.on_failed(WS, seq, &failed));
        assert!(!d.exporting());
        let t = drawn(&mut d);
        assert!(has(&t, "Larger than an import accepts: t-two"), "{t:?}");
        assert!(has(&t, EXPORT));
        // A preview that couldn't be made, likewise.
        let mut d = ExportDialog::new(WS, "Bank app");
        assert!(d.on_error(&UserError {
            title: aemu_core::EXPORT_PREVIEW_FAILED.into(),
            next_step: "The workspace was not found".into(),
            details: String::new(),
        }));
        assert!(has(&drawn(&mut d), "The workspace was not found"));
        // Closing while it runs is allowed (the export goes on).
        let mut d = dialog(preview());
        d.start(dest).unwrap();
        click_in(&mut d, CLOSE);
        assert!(d.is_closed());
    }

    fn report() -> ImportReport {
        ImportReport {
            id: WS.into(),
            name: "Their assessment".into(),
            skipped_entries: 3,
            missing_parts: vec!["t-a".into(), "c-b".into(), "c-c".into()],
            notes_cut: true,
            certificate_dropped: true,
            from_session: false,
            assessment_dropped: false,
            lab_dropped: false,
            annotations_restored: 0,
            annotations_kept: vec![],
            annotations_dropped: 0,
            annotations_from: None,
        }
    }

    fn note_app(sha: char, app: &str, secret: usize) -> AnnotationApp {
        AnnotationApp {
            sha256: sha.to_string().repeat(64),
            app: app.into(),
            renames: 3,
            comments: 1,
            bookmarks: 0,
            secret_looking: secret,
        }
    }

    /// M7 T24 (D13.1) with the fix round 1 ruling: the workbench notes are
    /// listed app by app, none ticked; the count chosen is said, and the
    /// secret-looking warning counts only the apps ticked.
    #[test]
    fn annotations_listed_per_app_none_ticked_by_default() {
        let (a, b) = (note_app('a', "com.bank 4.2", 0), note_app('b', "", 2));
        let p = ExportPreview {
            annotation_apps: vec![a.clone(), b.clone()],
            annotation_apps_left_out: 2,
            ..preview()
        };
        let mut d = dialog(p);
        assert!(d.options.annotations.is_empty());
        let t = drawn(&mut d);
        assert_eq!(
            app_line(&a),
            "com.bank 4.2 · aaaaaaaaaaaa · 3 renames · 1 comment · 0 bookmarks"
        );
        assert_eq!(
            app_line(&b),
            "Unknown app · bbbbbbbbbbbb · 3 renames · 1 comment · 0 bookmarks"
        );
        for want in [
            app_line(&a),
            app_line(&b),
            annotations_chosen(0),
            ANNOTATIONS_PER_APP.to_owned(),
            ANNOTATIONS_PER_BUILD.to_owned(),
            annotations_left_out(2),
        ] {
            assert!(has(&t, &want), "{want}: {t:?}");
        }
        assert!(!has(&t, &annotations_secret(2)), "nothing ticked: {t:?}");
        click_in(&mut d, &app_line(&b));
        assert_eq!(d.options.annotations, std::slice::from_ref(&b.sha256));
        let t = drawn(&mut d);
        assert!(has(&t, &annotations_chosen(1)), "{t:?}");
        assert!(has(&t, &annotations_secret(2)), "{t:?}");
        click_in(&mut d, &app_line(&a));
        assert_eq!(
            d.options.annotations,
            [a.sha256.clone(), b.sha256.clone()],
            "in the preview's order"
        );
        assert_eq!(
            annotations_chosen(2),
            "Workbench notes of 2 apps are included."
        );
        let Some(Command::Workspace(WorkspaceCommand::Export { options, .. })) =
            d.start(PathBuf::from("/tmp/x.aemuworkspace"))
        else {
            panic!("an export");
        };
        assert_eq!(options.annotations, [a.sha256, b.sha256]);
        // None on this computer: said, and no box.
        let t = drawn(&mut dialog(preview()));
        assert!(has(&t, NO_ANNOTATIONS), "{t:?}");
        assert!(!t.iter().any(|s| s.contains("bookmarks")), "{t:?}");
        // An app's label is plain.
        let hostile = note_app('c', "a\u{202e}b\nc", 0);
        assert!(!app_line(&hostile).contains(['\u{202e}', '\n']));
    }

    /// The import report: notes restored are said; notes that differ from
    /// this computer's were kept and are replaced only on the user's click.
    #[test]
    fn import_report_offers_to_replace_kept_notes() {
        let sha = "ab".repeat(32);
        let r = ImportReport {
            annotations_restored: 2,
            annotations_kept: vec![sha.clone()],
            annotations_dropped: 1,
            annotations_from: Some(PathBuf::from("/tmp/their.aemuworkspace")),
            ..report()
        };
        let mut d = ImportReportDialog::new(r);
        let t = report_texts(&mut d);
        assert!(has(&t, "Workbench notes restored for 2 apps."), "{t:?}");
        assert!(has(&t, &kept_notes_line(1)), "{t:?}");
        assert!(
            has(
                &t,
                "1 app's workbench notes couldn't be read and were left out."
            ),
            "{t:?}"
        );
        assert!(has(&t, REPLACE_NOTES), "{t:?}");
        let ctx = egui::Context::default();
        let mut out = vec![];
        click(&ctx, REPLACE_NOTES, |ui| d.show(ui, &mut out));
        let sent: Vec<&Action> = out
            .iter()
            .filter(|a| {
                matches!(a, Action::Send(Command::Workspace(
                    WorkspaceCommand::ReplaceAnnotations { src, shas }
                )) if src == Path::new("/tmp/their.aemuworkspace") && *shas == vec![sha.clone()])
            })
            .collect();
        assert_eq!(sent.len(), 1, "sent once");
        let t = report_texts(&mut d);
        assert!(!has(&t, REPLACE_NOTES), "asked once: {t:?}");
        assert!(has(&t, REPLACE_ASKED), "{t:?}");
        assert!(!d.is_closed());
    }

    /// T21 carry-over: a bad `assessment.json` is dropped whole and counted
    /// as skipped; the report says so as itself, not as "not ours".
    #[test]
    fn import_report_says_suppressions_were_dropped() {
        let r = ImportReport {
            skipped_entries: 1,
            assessment_dropped: true,
            ..report()
        };
        let t = report_texts(&mut ImportReportDialog::new(r));
        assert!(has(&t, SUPPRESSIONS_DROPPED), "{t:?}");
        assert!(!t.iter().any(|s| s.contains("wasn't ours")), "{t:?}");
        assert!(!has(&t, NOTHING_LEFT_OUT));
        // With other skipped entries, they are counted apart.
        let r = ImportReport {
            skipped_entries: 3,
            assessment_dropped: true,
            ..report()
        };
        let t = report_texts(&mut ImportReportDialog::new(r));
        assert!(has(&t, SUPPRESSIONS_DROPPED), "{t:?}");
        assert!(has(&t, "2 entries weren't ours and were skipped"), "{t:?}");
    }

    /// Final review item 22: a dropped `lab.json` is said with its reason,
    /// not as an entry that "wasn't ours".
    #[test]
    fn import_report_says_the_lab_was_dropped() {
        let r = ImportReport {
            skipped_entries: 2,
            lab_dropped: true,
            ..report()
        };
        let t = report_texts(&mut ImportReportDialog::new(r));
        assert!(has(&t, LAB_DROPPED), "{t:?}");
        assert!(has(&t, "1 entry wasn't ours and was skipped"), "{t:?}");
    }

    fn report_texts(d: &mut ImportReportDialog) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        texts(&ctx, |ui| d.show(ui, &mut out))
    }

    #[test]
    fn import_report_lists_problems() {
        let mut d = ImportReportDialog::new(report());
        let t = report_texts(&mut d);
        for want in [
            "Imported Their assessment",
            "3 entries weren't ours and were skipped",
            "1 recording was missing: t-a",
            "2 captures were missing: c-b, c-c",
            "The notes were cut at 256 KiB",
            "The certificate didn't match its fingerprint and was dropped",
            OPEN,
            CLOSE,
        ] {
            assert!(has(&t, want), "{want}: {t:?}");
        }
        assert!(!has(&t, NOTHING_LEFT_OUT));
        // One of each, and a traffic recording.
        let one = ImportReport {
            skipped_entries: 1,
            missing_parts: vec!["t-a".into(), "t-b".into()],
            notes_cut: false,
            certificate_dropped: false,
            from_session: true,
            ..report()
        };
        let t = report_texts(&mut ImportReportDialog::new(one));
        assert!(has(&t, "1 entry wasn't ours and was skipped"), "{t:?}");
        assert!(has(&t, "2 recordings were missing: t-a, t-b"));
        assert!(has(&t, FROM_SESSION));
        assert!(!t.iter().any(|s| s.starts_with("The notes")));
        // Nothing left out: said so.
        let clean = ImportReport {
            skipped_entries: 0,
            missing_parts: vec![],
            notes_cut: false,
            certificate_dropped: false,
            ..report()
        };
        assert!(has(
            &report_texts(&mut ImportReportDialog::new(clean)),
            NOTHING_LEFT_OUT
        ));
        // Many missing parts: the first ones named, the rest counted.
        let many = ImportReport {
            missing_parts: (0..30).map(|i| format!("t-{i}")).collect(),
            ..report()
        };
        let t = report_texts(&mut ImportReportDialog::new(many));
        let line = t
            .iter()
            .find(|s| s.starts_with("30 recordings were missing"))
            .expect("the line");
        assert!(line.ends_with("and 20 more"), "{line}");
        // Close closes, asking for nothing.
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut d = ImportReportDialog::new(report());
        click(&ctx, CLOSE, |ui| d.show(ui, &mut out));
        assert!(d.is_closed() && out.is_empty());
    }

    #[test]
    fn import_then_open_requests_plan() {
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut d = ImportReportDialog::new(report());
        click(&ctx, OPEN, |ui| d.show(ui, &mut out));
        assert!(matches!(out.as_slice(), [Action::ReopenWorkspace(id)] if id == WS));
        assert!(d.is_closed());
    }

    #[test]
    fn untrusted_texts_are_plain() {
        let hostile = format!("a\u{202e}b\nc\u{0007}{}", "x".repeat(5000));
        let clean = |s: &str| {
            !s.chars().any(|c| {
                c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
        };
        let p = ExportPreview {
            traffic: vec![(hostile.clone(), 1, 1)],
            captures: vec![(hostile.clone(), hostile.clone(), 1)],
            over_import_caps: vec![hostile.clone()],
            ..preview()
        };
        let mut d = ExportDialog::new(WS, &hostile);
        d.on_preview(WS, p);
        let r = ImportReport {
            name: hostile.clone(),
            missing_parts: vec![hostile.clone(), format!("t-{hostile}")],
            ..report()
        };
        let mut t = drawn(&mut d);
        t.extend(report_texts(&mut ImportReportDialog::new(r)));
        for s in &t {
            assert!(clean(s), "{s:?}");
            assert!(
                s.chars().count() <= 1200,
                "{} characters",
                s.chars().count()
            );
        }
        assert!(t.iter().any(|s| s.contains("ab␊c␇")));
        // The suggested file name holds no path or control characters.
        let name = ExportDialog::new(WS, "../a/b\\c:\u{202e}d\n").file_name();
        assert!(!name.contains(['/', '\\', ':', '\n', '\u{202e}']), "{name}");
        assert!(name.ends_with(".aemuworkspace"));
    }
}
