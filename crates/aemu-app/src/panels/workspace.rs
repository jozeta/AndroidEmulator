//! The device window's Workspace tab: the workspace open on the device, its
//! Save (traffic, traces and captures only on a click), its notes (plain
//! text, saved a second after the last edit), its traffic recordings and
//! captures, and its Frida plan; the recorded settings, "Update scripts
//! from current", "Add traffic file…" and "Close workspace" sit in a
//! collapsed Advanced section. Also the header line the window shows while
//! a workspace is open, and the prompts before a close or a quit would
//! lose unsaved flows.
//!
//! A workspace may come from someone else's file: every name and text of
//! its manifest and scripts is drawn through [`plain`] (cut, no control or
//! bidi characters), and the flow and trace counts of its recordings are
//! what the file says until a recording is opened, so they are labelled
//! "recorded". Notes are plain text in a plain field, never rendered.

use crate::model::format_bytes;
use crate::widgets::{REVEAL_LABEL, muted, primary_button};
use crate::workspaces::{NEW_FROM_DEVICE, format_ago, plain};
use aemu_core::{
    CaptureCommand, CapturePart, Command, Event, FridaCommand, FridaPlanEntry, MAX_CAPTURE_PARTS,
    MAX_NOTES_BYTES, SaveReport, TrafficPart, UnsavedCounts, WorkspaceCommand, WorkspaceDetails,
    WorkspaceOrigin,
};
use egui::{CollapsingHeader, Modal, RichText, ScrollArea, TextEdit, Ui};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const NO_WORKSPACE: &str = "No workspace is open on this device.";
pub const NO_WORKSPACE_HINT: &str = "A workspace keeps this device's traffic, captures, traces, \
     notes and settings together, so you can come back to them.";
pub const OPEN_WORKSPACE: &str = "Open a workspace…";
pub const SAVE: &str = "Save";
pub const SAVING: &str = "Saving…";
pub const NOTES: &str = "Notes";
pub const TRAFFIC: &str = "Traffic";
pub const CAPTURES: &str = "Captures";
pub const FRIDA_PLAN: &str = "Frida plan";
pub const ADVANCED: &str = "Advanced";
pub const OPEN_READ_ONLY: &str = "Open read-only";
pub const REMOVE: &str = "Remove…";
pub const SUMMARY: &str = "Summary";
pub const RUN_UNPIN: &str = "Run unpin";
pub const RUN_TRACE: &str = "Run trace";
pub const UPDATE_SCRIPTS: &str = "Update scripts from current";
pub const ADD_TRAFFIC: &str = "Add traffic file…";
pub const CLOSE_WORKSPACE: &str = "Close workspace";
pub const SAVE_AND_CLOSE: &str = "Save and close";
pub const CLOSE_WITHOUT_SAVING: &str = "Close without saving";
pub const SAVE_AND_QUIT: &str = "Save and quit";
pub const QUIT_WITHOUT_SAVING: &str = "Quit without saving";
pub const CANCEL: &str = "Cancel";
pub const CLOSE_ANYWAY: &str = "Close anyway";
pub const QUIT_ANYWAY: &str = "Quit anyway";
pub const COULDNT_COUNT: &str = "Couldn't count unsaved items";
/// Under Assessment report… until the workspace's details (and its lab)
/// are in.
pub const REPORT_WAITS: &str = "Reading the workspace and its lab first…";
/// Shown under the notes when they reached [`MAX_NOTES_BYTES`].
pub const NOTES_CUT: &str = "Notes are limited to 256 KiB; the text past that was cut.";
const NOTES_HINT: &str = "Plain text, saved as you type. Only this computer has it until you \
     export the workspace.";
const NO_TRAFFIC: &str = "No traffic saved yet. Save adds this device's new flows and traces.";
const NO_CAPTURES: &str = "No captures yet. Save adds this device's finished captures made since the workspace was \
     created.";
const NO_PLAN: &str = "No Frida plan. Run Unpin or Trace in the Frida tab, then choose Update \
     scripts from current under Advanced.";
const LOADING: &str = "Loading the workspace…";

/// Notes are saved this long after the last edit.
pub const NOTES_SAVE_DELAY: Duration = Duration::from_secs(1);
/// Characters of a name, a part's origin or a package shown.
const NAME_CHARS: usize = 80;
/// Characters of a recorded setting's text (a rule, a pause condition).
const SETTING_CHARS: usize = 120;
/// Characters of an error shown.
const ERROR_CHARS: usize = 300;
/// Rule names listed under Advanced.
const RULES_LISTED: usize = 8;

/// The workspace open on a device: its id and name (untrusted text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLink {
    pub id: String,
    pub name: String,
}

/// What the tab asks of its window or of the other tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabRequest {
    /// The New workspace dialog for this device (in the library).
    NewFromDevice,
    /// The library, to open a workspace from its list.
    OpenLibrary,
    /// The Traffic tab (a recording was opened read-only).
    ShowTraffic,
    /// The Traffic tab's capture view, with this capture's summary.
    Summarize(PathBuf),
    /// A traffic file to add to workspace `id`.
    PickTrafficFile(String),
    /// Close workspace: the window asks about unsaved items first.
    CloseWorkspace,
    /// "Assessment report…": the report dialog (M7 F10).
    AssessmentReport,
    /// What the lab section asked (M7 F18): a file picker or a Highlights
    /// word.
    Lab(super::lab::LabRequest),
}

/// Saves the notes [`NOTES_SAVE_DELAY`] after the last edit, and at once on
/// [`NotesSaver::flush`] (the window closes): the `UiStateSaver` pattern.
/// The `SetNotes` commands wait in it until [`NotesSaver::take_commands`].
#[derive(Debug, Default)]
pub struct NotesSaver {
    /// The workspace the notes are of.
    id: Option<String>,
    /// The text saved last (or loaded).
    saved: String,
    /// A newer text and when it last changed.
    pending: Option<(String, Instant)>,
    outbox: Vec<Command>,
}

impl NotesSaver {
    /// Starts over with workspace `id`'s notes as loaded (a waiting change
    /// of the workspace before is written first).
    pub fn start(&mut self, id: &str, text: &str) {
        self.flush();
        self.id = Some(id.to_owned());
        self.saved = text.to_owned();
        self.pending = None;
    }

    /// Takes the text shown at `now`; writes it once it has not changed
    /// for [`NOTES_SAVE_DELAY`]. How long until a write is due (the window
    /// wakes up then), or `None` when nothing waits.
    pub fn update(&mut self, text: &str, now: Instant) -> Option<Duration> {
        self.id.as_ref()?;
        if text == self.saved {
            self.pending = None;
            return None;
        }
        match &mut self.pending {
            Some((t, _)) if t == text => {}
            Some((t, since)) => {
                text.clone_into(t);
                *since = now;
            }
            None => self.pending = Some((text.to_owned(), now)),
        }
        let since = self.pending.as_ref().map_or(now, |(_, t)| *t);
        let waited = now.saturating_duration_since(since);
        if waited >= NOTES_SAVE_DELAY {
            self.flush();
            return None;
        }
        Some(NOTES_SAVE_DELAY - waited)
    }

    /// Writes a waiting change now.
    pub fn flush(&mut self) {
        let (Some((text, _)), Some(id)) = (self.pending.take(), self.id.clone()) else {
            return;
        };
        self.saved.clone_from(&text);
        self.outbox
            .push(Command::Workspace(WorkspaceCommand::SetNotes { id, text }));
    }

    /// Whether a change waits to be written.
    #[cfg(test)]
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The `SetNotes` commands to send.
    pub fn take_commands(&mut self) -> Vec<Command> {
        std::mem::take(&mut self.outbox)
    }
}

/// Cuts `notes` to [`MAX_NOTES_BYTES`] on a character boundary; whether it
/// was cut.
pub fn cap_notes(notes: &mut String) -> bool {
    if notes.len() <= MAX_NOTES_BYTES {
        return false;
    }
    let mut end = MAX_NOTES_BYTES;
    while !notes.is_char_boundary(end) {
        end -= 1;
    }
    notes.truncate(end);
    true
}

/// The Workspace tab of one device window.
#[derive(Debug, Default)]
pub struct WorkspaceTab {
    /// The device (its AVD id); set by the window before each pass.
    pub device: String,
    /// Why a Frida plan entry can't run now (the Frida tab's reason).
    pub frida_block: Option<String>,
    /// The workspace open on the device.
    pub link: Option<WorkspaceLink>,
    /// What the core said the workspace holds (of `link`'s id).
    pub details: Option<Box<WorkspaceDetails>>,
    /// The details are to be asked for (again).
    want_details: bool,
    /// What the device has that the workspace doesn't (the core's last
    /// count, at most a second old).
    pub unsaved: Option<UnsavedCounts>,
    /// A Save was sent and not answered yet.
    pub saving: bool,
    /// The last Save's report, or why it failed (plain text).
    pub last_save: Option<Result<SaveReport, String>>,
    /// The notes as edited.
    pub notes: String,
    /// The workspace whose notes `notes` are (loaded once per link).
    notes_of: Option<String>,
    /// The notes reached the cap (here or in the core).
    pub notes_cut: bool,
    pub saver: NotesSaver,
    /// The part (`t-…` or `c-…`) whose Remove waits for a confirmation.
    pub confirm_remove: Option<String>,
    /// The lab section (M7 F18).
    pub lab: super::lab::LabPanel,
    requests: Vec<TabRequest>,
}

impl WorkspaceTab {
    /// The workspace open on the device now (from the app, every pass).
    /// Another workspace starts the tab over: a waiting notes change of the
    /// one before is written first.
    pub fn set_link(&mut self, link: Option<WorkspaceLink>) {
        let same = self.link.as_ref().map(|l| &l.id) == link.as_ref().map(|l| &l.id);
        if same {
            self.link = link;
            return;
        }
        self.saver.flush();
        let mut outbox = self.saver.take_commands();
        outbox.extend(self.lab.flush_notes());
        let author = self.lab.author.take();
        // The old lab's flag fields are dropped at the next pass.
        let fields = self.lab.take_field_ids();
        *self = WorkspaceTab {
            device: std::mem::take(&mut self.device),
            frida_block: self.frida_block.take(),
            want_details: link.is_some(),
            link,
            ..WorkspaceTab::default()
        };
        self.lab
            .set_workspace(self.link.as_ref().map(|l| l.id.as_str()));
        self.lab.author = author;
        self.lab.forget_later(fields);
        self.saver.outbox = outbox;
    }

    /// Every waiting notes change, the workspace's and the lab's, as
    /// commands now (the window closes, the app quits).
    pub fn flush_notes(&mut self) -> Vec<Command> {
        self.saver.flush();
        let mut out = self.saver.take_commands();
        out.extend(self.lab.flush_notes());
        out
    }

    /// Takes a core event: the workspace's details, a Save's outcome, the
    /// unsaved counts, a notes cut, or a new list (the details are asked
    /// for again). Events of other devices and workspaces are left alone.
    pub fn on_event(&mut self, event: &Event) {
        let open = self.link.as_ref().map(|l| l.id.as_str());
        match event {
            Event::WorkspaceDetails { id, details } if Some(id.as_str()) == open => {
                if self.notes_of.as_deref() != Some(id) {
                    self.notes = details.notes.0.clone();
                    self.notes_cut = cap_notes(&mut self.notes);
                    self.saver.start(id, &self.notes);
                    self.notes_of = Some(id.clone());
                }
                self.details = Some(details.clone());
            }
            Event::WorkspaceSaved { device, report } if *device == self.device => {
                self.saving = false;
                self.last_save = Some(Ok(report.clone()));
                self.want_details = self.link.is_some();
            }
            Event::WorkspaceSaveFailed { device, error } if *device == self.device => {
                self.saving = false;
                let text = if error.next_step.is_empty() {
                    error.title.clone()
                } else {
                    format!("{} {}", error.title, error.next_step)
                };
                self.last_save = Some(Err(plain(&text, ERROR_CHARS)));
            }
            Event::WorkspaceUnsaved { device, counts } if *device == self.device => {
                self.unsaved = Some(*counts);
            }
            Event::WorkspaceNotes { id, cut: true, .. } if Some(id.as_str()) == open => {
                self.notes_cut = true;
            }
            Event::Workspaces(_) => self.want_details = self.link.is_some(),
            // A lab answer (the lab itself comes through `set_lab`).
            Event::Lab { id, update } => self.lab.on_update(id, update),
            _ => {}
        }
    }

    /// Every pass of the window, whatever tab shows: asks for the details
    /// when due, and saves the notes a second after the last edit. How
    /// long until the notes are due, if they wait.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Command>) -> Option<Duration> {
        if std::mem::take(&mut self.want_details)
            && let Some(link) = &self.link
        {
            out.push(Command::Workspace(WorkspaceCommand::Details(
                link.id.clone(),
            )));
        }
        let due = self.saver.update(&self.notes, now);
        out.extend(self.saver.take_commands());
        let lab_due = self.lab.poll(now, out);
        match (due, lab_due) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Asks as a click in the tab would.
    #[cfg(test)]
    pub fn push_request(&mut self, request: TabRequest) {
        self.requests.push(request);
    }

    /// What the tab asked of its window or the other tabs.
    pub fn take_requests(&mut self) -> Vec<TabRequest> {
        std::mem::take(&mut self.requests)
    }

    /// Sends a Save of the device's new flows, traces and captures.
    pub fn save(&mut self, out: &mut Vec<Command>) {
        if self.saving || self.link.is_none() {
            return;
        }
        self.saving = true;
        self.last_save = None;
        out.push(Command::Workspace(WorkspaceCommand::Save {
            device: self.device.clone(),
        }));
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Whether `c` holds anything a close or quit would leave unsaved: flows,
/// traces or captures.
pub fn anything_unsaved(c: &UnsavedCounts) -> bool {
    c.flows + c.traces + c.captures > 0
}

/// "120 flows not saved" (traces and captures too, when there are some).
pub fn unsaved_text(c: &UnsavedCounts) -> String {
    let mut parts = vec![count(c.flows, "flow", "flows")];
    if c.traces > 0 {
        parts.push(count(c.traces, "trace", "traces"));
    }
    if c.captures > 0 {
        parts.push(count(c.captures, "capture", "captures"));
    }
    format!("{} not saved", join_and(&parts))
}

/// "a", "a and b", "a, b and c".
fn join_and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// The header line: "Workspace: <name> · 120 flows not saved".
pub fn header_text(tab: &WorkspaceTab) -> Option<String> {
    let link = tab.link.as_ref()?;
    let name = plain(&link.name, NAME_CHARS);
    Some(match &tab.unsaved {
        Some(c) => format!("Workspace: {name} · {}", unsaved_text(c)),
        None => format!("Workspace: {name}"),
    })
}

/// The header line the window shows above its tabs while a workspace is
/// open on the device, with Save.
pub fn workspace_header(ui: &mut Ui, tab: &mut WorkspaceTab, out: &mut Vec<Command>) {
    let Some(text) = header_text(tab) else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(text).strong());
        save_button(ui, tab, out, true);
    });
}

fn save_button(ui: &mut Ui, tab: &mut WorkspaceTab, out: &mut Vec<Command>, small: bool) {
    let label = if tab.saving { SAVING } else { SAVE };
    let clicked = if small {
        ui.add_enabled(!tab.saving, egui::Button::new(label).small())
            .clicked()
    } else {
        primary_button(ui, !tab.saving, label).clicked()
    };
    if clicked {
        tab.save(out);
    }
}

/// The lines saying what the last Save did and what it left for later.
pub fn save_result_lines(r: &SaveReport) -> Vec<String> {
    let mut lines = vec![];
    let mut saved = vec![];
    if r.part.is_some() {
        saved.push(count(r.flows as usize, "flow", "flows"));
        if r.traces > 0 {
            saved.push(count(r.traces, "trace", "traces"));
        }
    }
    if r.captures > 0 {
        saved.push(count(r.captures, "capture", "captures"));
    }
    if saved.is_empty() {
        lines.push("Nothing new to save.".to_owned());
    } else {
        lines.push(format!("Saved {}.", join_and(&saved)));
    }
    let stays = |n: usize, one: &str, many: &str, what: &str| {
        let verb = if n == 1 { "stays" } else { "stay" };
        format!("{} {what} {verb} unsaved", count(n, one, many))
    };
    if r.flows_streaming > 0 {
        lines.push(stays(r.flows_streaming, "flow", "flows", "still streaming"));
    }
    if r.traces_recording > 0 {
        lines.push(stays(
            r.traces_recording,
            "trace",
            "traces",
            "still recording",
        ));
    }
    if r.captures_busy > 0 {
        lines.push(stays(
            r.captures_busy,
            "capture",
            "captures",
            "still being written",
        ));
    }
    if r.captures_left_out > 0 {
        lines.push(format!(
            "{} didn't fit (at most {MAX_CAPTURE_PARTS})",
            count(r.captures_left_out, "capture", "captures")
        ));
    }
    if r.traces_left_out > 0 {
        lines.push(format!(
            "{} didn't fit in the recording's limits",
            count(r.traces_left_out, "trace", "traces")
        ));
    }
    lines
}

/// A traffic recording's row: "saved 2 h ago · 120 flows recorded · 1
/// trace recorded · 1.2 MB" (the counts are the file's own until opened).
pub fn traffic_line(p: &TrafficPart, now_unix: i64) -> String {
    let mut parts = vec![
        format!("saved {}", format_ago(p.saved.unix_timestamp(), now_unix)),
        format!("{} recorded", count(p.flows as usize, "flow", "flows")),
    ];
    if !p.traces.is_empty() {
        parts.push(format!(
            "{} recorded",
            count(p.traces.len(), "trace", "traces")
        ));
    }
    parts.push(format_bytes(p.bytes));
    parts.join(" · ")
}

/// A capture's row: "from <file> · 1.2 MB · added 2 h ago".
pub fn capture_line(c: &CapturePart, now_unix: i64) -> String {
    format!(
        "from {} · {} · added {}",
        plain(&c.from, NAME_CHARS),
        format_bytes(c.size),
        format_ago(c.added.unix_timestamp(), now_unix)
    )
}

/// A Frida plan entry: "com.example.app · Unpin · Crypto, Network".
pub fn plan_line(e: &FridaPlanEntry) -> String {
    let mut parts = vec![plain(&e.package, NAME_CHARS)];
    if e.unpin {
        parts.push("Unpin".to_owned());
    }
    if !e.presets.is_empty() {
        let names: Vec<&str> = e.presets.iter().map(|p| p.label()).collect();
        parts.push(names.join(", "));
    }
    parts.join(" · ")
}

/// The recorded settings as plain lines (Advanced).
pub fn recorded_lines(d: &WorkspaceDetails) -> Vec<String> {
    let m = &d.manifest;
    let mut lines = vec![];
    lines.push(match &m.device {
        Some(dev) => format!(
            "Device: {} ({}), API {}, {}",
            plain(&dev.display_name, NAME_CHARS),
            dev.kind.label(),
            plain(&dev.api_level, 8),
            plain(&dev.abi, 16)
        ),
        None => "Device: none".to_owned(),
    });
    lines.push(match &m.start_snapshot {
        Some(s) => format!("Start snapshot: {}", plain(s, NAME_CHARS)),
        None => "Start snapshot: none (normal boot)".to_owned(),
    });
    lines.push(match &m.identity {
        Some(i) => format!(
            "Certificate: {} (SHA-256 {}…), {}",
            plain(&i.name, NAME_CHARS),
            plain(&i.fingerprint_sha256, 16),
            if m.ca_installed {
                "installed on the device"
            } else {
                "not installed on the device"
            }
        ),
        None => "Certificate: none".to_owned(),
    });
    let p = &m.proxy;
    let mut proxy = vec![if p.on { "on" } else { "off" }.to_owned()];
    if let Some((host, port)) = &p.upstream {
        proxy.push(format!("through {}:{port}", plain(host, NAME_CHARS)));
        if p.accept_invalid_upstream {
            proxy.push("accepts any server certificate".to_owned());
        }
    }
    if p.block_quic {
        proxy.push("QUIC blocked".to_owned());
    }
    lines.push(format!("Proxy: {}", proxy.join(" · ")));
    let rules = &d.scripts.rules;
    if rules.is_empty() {
        lines.push("Match & Replace rules: none".to_owned());
    } else {
        let names: Vec<String> = rules
            .iter()
            .take(RULES_LISTED)
            .map(|r| plain(&r.name, NAME_CHARS))
            .collect();
        let more = rules.len().saturating_sub(RULES_LISTED);
        let tail = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        lines.push(format!(
            "Match & Replace rules: {} ({}{tail})",
            rules.len(),
            names.join(", ")
        ));
    }
    let i = &d.scripts.intercept;
    let mut sides = vec![];
    if i.requests {
        sides.push("requests");
    }
    if i.responses {
        sides.push("responses");
    }
    let mut intercept = vec![if sides.is_empty() {
        "nothing".to_owned()
    } else {
        sides.join(" and ")
    }];
    if !i.pause_when.trim().is_empty() {
        intercept.push(format!(
            "pause when {}",
            plain(&i.pause_when, SETTING_CHARS)
        ));
    }
    if i.skip_static {
        intercept.push("static files skipped".to_owned());
    }
    if i.auto_forward_secs > 0 {
        intercept.push(format!("forwarded after {} s", i.auto_forward_secs));
    }
    lines.push(format!("Intercept: {}", intercept.join(" · ")));
    lines.push(match &m.origin {
        WorkspaceOrigin::Local => "Made on this computer".to_owned(),
        WorkspaceOrigin::Imported { file, .. } => {
            format!("Imported from {}", plain(file, NAME_CHARS))
        }
    });
    lines.push(
        "Intercept, the Match & Replace switch and Remove HSTS are never turned on by a \
                workspace."
            .to_owned(),
    );
    lines
}

fn section(ui: &mut Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(title).strong());
}

/// The Workspace tab.
pub fn show_workspace_tab(ui: &mut Ui, tab: &mut WorkspaceTab, out: &mut Vec<Command>) {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    ScrollArea::vertical()
        .id_salt(("workspace-tab", tab.device.clone()))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            if tab.link.is_none() {
                no_workspace(ui, tab);
                return;
            }
            save_section(ui, tab, out);
            notes_section(ui, tab);
            let Some(details) = tab.details.clone() else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, LOADING);
                });
                return;
            };
            let imported = matches!(details.manifest.origin, WorkspaceOrigin::Imported { .. });
            let device = tab.device.clone();
            super::lab::show_lab(ui, &mut tab.lab, &device, imported, out);
            tab.requests
                .extend(tab.lab.take_requests().into_iter().map(TabRequest::Lab));
            traffic_section(ui, tab, &details, now_unix, out);
            captures_section(ui, tab, &details, now_unix, out);
            frida_section(ui, tab, &details, out);
            advanced_section(ui, tab, &details, out);
        });
}

fn no_workspace(ui: &mut Ui, tab: &mut WorkspaceTab) {
    ui.label(RichText::new(NO_WORKSPACE).strong());
    muted(ui, NO_WORKSPACE_HINT);
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(NEW_FROM_DEVICE).clicked() {
            tab.requests.push(TabRequest::NewFromDevice);
        }
        if ui.button(OPEN_WORKSPACE).clicked() {
            tab.requests.push(TabRequest::OpenLibrary);
        }
    });
}

fn save_section(ui: &mut Ui, tab: &mut WorkspaceTab, out: &mut Vec<Command>) {
    if let Some(link) = &tab.link {
        ui.label(RichText::new(plain(&link.name, NAME_CHARS)).heading());
    }
    ui.horizontal_wrapped(|ui| {
        save_button(ui, tab, out, false);
        if let Some(c) = &tab.unsaved {
            muted(ui, unsaved_text(c));
        }
    });
    match &tab.last_save {
        Some(Ok(report)) => {
            for line in save_result_lines(report) {
                muted(ui, line);
            }
        }
        Some(Err(e)) => {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.add(egui::Label::new(RichText::new(e.as_str()).color(color)).wrap());
        }
        None => {}
    }
}

fn notes_section(ui: &mut Ui, tab: &mut WorkspaceTab) {
    section(ui, NOTES);
    let loaded = tab.notes_of.is_some();
    let response = ui.add_enabled(
        loaded,
        TextEdit::multiline(&mut tab.notes)
            .id_salt(("workspace-notes", tab.device.clone()))
            .font(egui::TextStyle::Monospace)
            .desired_rows(8)
            .desired_width(f32::INFINITY),
    );
    if response.changed() && cap_notes(&mut tab.notes) {
        tab.notes_cut = true;
    }
    if tab.notes_cut {
        let color = crate::theme::palette_of(ui).bad_text;
        ui.label(RichText::new(NOTES_CUT).color(color));
    } else {
        muted(ui, NOTES_HINT);
    }
    ui.add_space(6.0);
    // The details bring the workspace's lab: the report waits for them, so
    // it never leaves the lab out unsaid.
    let ready = tab.details.is_some();
    if ui
        .add_enabled(ready, egui::Button::new(super::assessment::REPORT_BUTTON))
        .clicked()
    {
        tab.requests.push(TabRequest::AssessmentReport);
    }
    if !ready {
        super::menu::small_note(ui, REPORT_WAITS);
    }
    muted(ui, super::assessment::REPORT_HINT);
}

/// The inline confirmation of a part's Remove; true while it shows for
/// `part`.
fn confirm_remove(
    ui: &mut Ui,
    tab: &mut WorkspaceTab,
    id: &str,
    part: &str,
    what: &str,
    out: &mut Vec<Command>,
) -> bool {
    if tab.confirm_remove.as_deref() != Some(part) {
        return false;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(format!(
            "Remove this {what} from the workspace? This can't be undone."
        ));
        if ui.button("Remove").clicked() {
            out.push(Command::Workspace(WorkspaceCommand::RemovePart {
                id: id.to_owned(),
                part: part.to_owned(),
            }));
            tab.confirm_remove = None;
        }
        if ui.button(CANCEL).clicked() {
            tab.confirm_remove = None;
        }
    });
    true
}

fn traffic_section(
    ui: &mut Ui,
    tab: &mut WorkspaceTab,
    d: &WorkspaceDetails,
    now_unix: i64,
    out: &mut Vec<Command>,
) {
    section(ui, TRAFFIC);
    let id = d.manifest.id.to_string();
    if d.manifest.traffic.is_empty() {
        muted(ui, NO_TRAFFIC);
        return;
    }
    // Newest first.
    for p in d.manifest.traffic.iter().rev() {
        ui.label(traffic_line(p, now_unix));
        if confirm_remove(ui, tab, &id, &p.name, "traffic recording", out) {
            continue;
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button(OPEN_READ_ONLY).clicked() {
                out.push(Command::Workspace(WorkspaceCommand::OpenTraffic {
                    id: id.clone(),
                    part: p.name.clone(),
                }));
                tab.requests.push(TabRequest::ShowTraffic);
            }
            if ui.button(REMOVE).clicked() {
                tab.confirm_remove = Some(p.name.clone());
            }
        });
    }
}

fn captures_section(
    ui: &mut Ui,
    tab: &mut WorkspaceTab,
    d: &WorkspaceDetails,
    now_unix: i64,
    out: &mut Vec<Command>,
) {
    section(ui, CAPTURES);
    let id = d.manifest.id.to_string();
    if d.manifest.captures.is_empty() {
        muted(ui, NO_CAPTURES);
        return;
    }
    for c in d.manifest.captures.iter().rev() {
        ui.label(capture_line(c, now_unix));
        if confirm_remove(ui, tab, &id, &c.name, "capture", out) {
            continue;
        }
        let path = d.capture_path(c);
        ui.horizontal_wrapped(|ui| {
            if ui.button(SUMMARY).clicked() {
                tab.requests.push(TabRequest::Summarize(path.clone()));
            }
            if ui.button(REVEAL_LABEL).clicked() {
                out.push(Command::Capture(CaptureCommand::Reveal(path.clone())));
            }
            if ui.button(REMOVE).clicked() {
                tab.confirm_remove = Some(c.name.clone());
            }
        });
    }
}

fn frida_section(
    ui: &mut Ui,
    tab: &mut WorkspaceTab,
    d: &WorkspaceDetails,
    out: &mut Vec<Command>,
) {
    section(ui, FRIDA_PLAN);
    let plan = &d.scripts.frida;
    if plan.is_empty() {
        muted(ui, NO_PLAN);
        return;
    }
    let block = tab.frida_block.clone();
    for e in plan {
        ui.label(plan_line(e));
        ui.horizontal_wrapped(|ui| {
            let enabled = block.is_none();
            if e.unpin
                && ui
                    .add_enabled(enabled, egui::Button::new(RUN_UNPIN))
                    .clicked()
            {
                out.push(Command::Frida(FridaCommand::Unpin {
                    device: tab.device.clone(),
                    package: e.package.clone(),
                }));
            }
            if !e.presets.is_empty()
                && ui
                    .add_enabled(enabled, egui::Button::new(RUN_TRACE))
                    .clicked()
            {
                out.push(Command::Frida(FridaCommand::Trace {
                    device: tab.device.clone(),
                    package: e.package.clone(),
                    presets: e.presets.clone(),
                    spawn: true,
                }));
            }
        });
    }
    // Shown as text, never only on hover.
    if let Some(why) = block {
        muted(ui, why);
    }
}

fn advanced_section(
    ui: &mut Ui,
    tab: &mut WorkspaceTab,
    d: &WorkspaceDetails,
    out: &mut Vec<Command>,
) {
    ui.add_space(8.0);
    CollapsingHeader::new(ADVANCED)
        .id_salt(("workspace-advanced", tab.device.clone()))
        .default_open(false)
        .show(ui, |ui| {
            for line in recorded_lines(d) {
                muted(ui, line);
            }
            ui.add_space(6.0);
            let id = d.manifest.id.to_string();
            ui.horizontal_wrapped(|ui| {
                if ui.button(UPDATE_SCRIPTS).clicked() {
                    out.push(Command::Workspace(WorkspaceCommand::UpdateScripts {
                        id: id.clone(),
                        device: tab.device.clone(),
                    }));
                }
                if ui.button(ADD_TRAFFIC).clicked() {
                    tab.requests.push(TabRequest::PickTrafficFile(id.clone()));
                }
                if ui.button(CLOSE_WORKSPACE).clicked() {
                    tab.requests.push(TabRequest::CloseWorkspace);
                }
            });
            muted(
                ui,
                "Update scripts from current records the Match & Replace rules, the Intercept \
                 settings and this device's Frida runs. Close workspace ends the link; the \
                 workspace stays in the library.",
            );
        });
}

/// What closing a device window with unsaved flows, traces or captures
/// waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosePrompt {
    /// The workspace's name (untrusted).
    pub name: String,
    /// What is unsaved; `None`: the count failed (the prompt asks anyway).
    pub counts: Option<UnsavedCounts>,
    /// What the Save left unsaved (its result lines); the window stays
    /// until "Close anyway" or Cancel.
    pub left: Vec<String>,
    /// "Save and close" was chosen; the Save runs.
    pub saving: bool,
    /// Why the Save failed (plain text); the window stays.
    pub error: Option<String>,
    /// It asks before Close workspace (the window stays), not before the
    /// window closes.
    pub workspace_only: bool,
}

/// A choice in the close and quit prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptChoice {
    /// Save and close, or Save and quit.
    Save,
    /// Close, or quit, without saving.
    Discard,
    Cancel,
}

/// Where a prompt goes after a choice or an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptStep {
    /// It stays (a Save runs, or failed).
    Stay,
    /// Go on closing (or quitting).
    Proceed,
    /// The close (or quit) is called off.
    Cancelled,
}

impl ClosePrompt {
    /// The prompt for a close with `counts` unsaved (counted now), or none
    /// when no flow, trace or capture is unsaved. A count that failed (`None`) asks.
    pub fn for_counts(link: Option<&WorkspaceLink>, counts: Option<UnsavedCounts>) -> Option<Self> {
        let link = link?;
        counts
            .is_none_or(|c| anything_unsaved(&c))
            .then(|| ClosePrompt {
                name: link.name.clone(),
                counts,
                left: vec![],
                saving: false,
                error: None,
                workspace_only: false,
            })
    }

    pub fn choose(
        &mut self,
        choice: PromptChoice,
        device: &str,
        out: &mut Vec<Command>,
    ) -> PromptStep {
        match choice {
            PromptChoice::Save => {
                if !self.saving {
                    self.saving = true;
                    self.error = None;
                    self.left.clear();
                    out.push(Command::Workspace(WorkspaceCommand::Save {
                        device: device.to_owned(),
                    }));
                }
                PromptStep::Stay
            }
            PromptChoice::Discard => PromptStep::Proceed,
            PromptChoice::Cancel => PromptStep::Cancelled,
        }
    }

    /// A core event: the window closes on this device's clean Save; it
    /// stays with the error when the Save failed, and with the Save's lines
    /// when it left anything unsaved.
    pub fn on_event(&mut self, device: &str, event: &Event) -> PromptStep {
        match event {
            Event::WorkspaceSaved { device: d, report } if d == device && self.saving => {
                self.saving = false;
                if left_unsaved(report) {
                    self.left = save_result_lines(report);
                    PromptStep::Stay
                } else {
                    PromptStep::Proceed
                }
            }
            Event::WorkspaceSaveFailed { device: d, error } if d == device && self.saving => {
                self.saving = false;
                self.error = Some(plain(&error_text(error), ERROR_CHARS));
                PromptStep::Stay
            }
            _ => PromptStep::Stay,
        }
    }
}

/// Whether a Save left anything that a close or quit should stop for:
/// flows still streaming, traces still recording or captures still being
/// written (for the next Save). Traces or captures that didn't fit (the
/// caps) are information only: another Save couldn't add them either.
pub fn left_unsaved(r: &SaveReport) -> bool {
    r.flows_streaming + r.traces_recording + r.captures_busy > 0
}

/// A failed Save's text: its title, then its next step when it has one.
fn error_text(e: &aemu_core::UserError) -> String {
    if e.next_step.is_empty() {
        e.title.clone()
    } else {
        format!("{} {}", e.title, e.next_step)
    }
}

/// The close prompt's contents; the choice made in this pass.
pub fn close_prompt_body(ui: &mut Ui, p: &ClosePrompt) -> Option<PromptChoice> {
    let mut choice = None;
    ui.set_max_width(380.0);
    let name = plain(&p.name, NAME_CHARS);
    let ends = if p.workspace_only {
        "Closing the workspace ends its link to this device"
    } else {
        "Closing the window ends the workspace's link to this device"
    };
    if !p.left.is_empty() {
        ui.heading("Not everything was saved");
        ui.label(format!("{name}: {ends}, and these stay unsaved."));
        for line in &p.left {
            ui.label(line.as_str());
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(CLOSE_ANYWAY).clicked() {
                choice = Some(PromptChoice::Discard);
            }
            if ui.button(CANCEL).clicked() {
                choice = Some(PromptChoice::Cancel);
            }
        });
        return choice;
    }
    ui.heading("Save the workspace first?");
    let what = match &p.counts {
        Some(c) => unsaved_text(c),
        None => COULDNT_COUNT.to_owned(),
    };
    ui.label(format!("{name}: {what}. {ends}."));
    if let Some(e) = &p.error {
        let color = crate::theme::palette_of(ui).bad_text;
        ui.add(egui::Label::new(RichText::new(e.as_str()).color(color)).wrap());
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        let label = if p.saving { SAVING } else { SAVE_AND_CLOSE };
        if primary_button(ui, !p.saving, label).clicked() {
            choice = Some(PromptChoice::Save);
        }
        if ui
            .add_enabled(!p.saving, egui::Button::new(CLOSE_WITHOUT_SAVING))
            .clicked()
        {
            choice = Some(PromptChoice::Discard);
        }
        if ui.button(CANCEL).clicked() {
            choice = Some(PromptChoice::Cancel);
        }
    });
    choice
}

/// The close prompt's modal; the choice made in this pass.
pub fn close_prompt_ui(ctx: &egui::Context, id: &str, p: &ClosePrompt) -> Option<PromptChoice> {
    let mut choice = None;
    let modal = Modal::new(egui::Id::unique(("workspace-close", id))).show(ctx, |ui| {
        choice = close_prompt_body(ui, p);
    });
    if choice.is_none() && modal.should_close() && !p.saving {
        choice = Some(PromptChoice::Cancel);
    }
    choice
}

/// One workspace with unsaved flows, traces or captures at quit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuitRow {
    pub device: String,
    /// The workspace's name (untrusted).
    pub name: String,
    /// What is unsaved; `None`: the count failed (the prompt asks anyway).
    pub counts: Option<UnsavedCounts>,
}

/// The quit prompt: the workspaces with anything unsaved, and the saves that
/// run after "Save and quit".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuitPrompt {
    pub rows: Vec<QuitRow>,
    /// The devices whose Save hasn't answered.
    pub waiting: BTreeSet<String>,
    /// Why a Save failed (plain text): the quit stops.
    pub error: Option<String>,
    /// Per device, what its Save left unsaved (its result lines): the quit
    /// stops until "Quit anyway" or Cancel.
    pub left: BTreeMap<String, Vec<String>>,
}

impl QuitPrompt {
    /// The prompt for `rows`, or none when nothing would be lost. A row
    /// whose count failed (`None`) is asked about.
    pub fn new(rows: Vec<QuitRow>) -> Option<QuitPrompt> {
        let rows: Vec<QuitRow> = rows
            .into_iter()
            .filter(|r| r.counts.is_none_or(|c| anything_unsaved(&c)))
            .collect();
        (!rows.is_empty()).then_some(QuitPrompt {
            rows,
            waiting: BTreeSet::new(),
            error: None,
            left: BTreeMap::new(),
        })
    }

    pub fn saving(&self) -> bool {
        !self.waiting.is_empty()
    }

    pub fn choose(&mut self, choice: PromptChoice, out: &mut Vec<Command>) -> PromptStep {
        match choice {
            PromptChoice::Save => {
                if !self.saving() {
                    self.error = None;
                    self.left.clear();
                    for r in &self.rows {
                        self.waiting.insert(r.device.clone());
                        out.push(Command::Workspace(WorkspaceCommand::Save {
                            device: r.device.clone(),
                        }));
                    }
                }
                PromptStep::Stay
            }
            PromptChoice::Discard => PromptStep::Proceed,
            PromptChoice::Cancel => PromptStep::Cancelled,
        }
    }

    /// A Save's outcome: the quit goes on once every Save is done and
    /// clean; an error, or a Save that left anything unsaved, stops it and
    /// shows (the other saves still end on their own).
    pub fn on_event(&mut self, event: &Event) -> PromptStep {
        match event {
            Event::WorkspaceSaved { device, report } if self.waiting.remove(device) => {
                if left_unsaved(report) {
                    self.left.insert(device.clone(), save_result_lines(report));
                }
                if self.waiting.is_empty() && self.error.is_none() && self.left.is_empty() {
                    PromptStep::Proceed
                } else {
                    PromptStep::Stay
                }
            }
            Event::WorkspaceSaveFailed { device, error } if self.waiting.remove(device) => {
                let name = self
                    .rows
                    .iter()
                    .find(|r| r.device == *device)
                    .map_or_else(String::new, |r| plain(&r.name, NAME_CHARS));
                self.error = Some(plain(
                    &format!("{name}: {}", error_text(error)),
                    ERROR_CHARS,
                ));
                PromptStep::Stay
            }
            _ => PromptStep::Stay,
        }
    }
}

/// A quit row's line: "Bank app: 120 flows not saved".
pub fn quit_line(r: &QuitRow) -> String {
    let name = plain(&r.name, NAME_CHARS);
    match &r.counts {
        Some(c) => format!("{name}: {}", unsaved_text(c)),
        None => format!("{name}: {COULDNT_COUNT}"),
    }
}

/// The quit prompt's contents; the choice made in this pass.
pub fn quit_prompt_body(ui: &mut Ui, p: &QuitPrompt) -> Option<PromptChoice> {
    let mut choice = None;
    ui.set_max_width(400.0);
    if !p.left.is_empty() && !p.saving() {
        ui.heading("Not everything was saved");
        ui.label("Quitting ends each workspace's link, and these stay unsaved.");
        for r in &p.rows {
            for line in p.left.get(&r.device).into_iter().flatten() {
                ui.label(format!("{}: {line}", plain(&r.name, NAME_CHARS)));
            }
        }
        if let Some(e) = &p.error {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.add(egui::Label::new(RichText::new(e.as_str()).color(color)).wrap());
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(QUIT_ANYWAY).clicked() {
                choice = Some(PromptChoice::Discard);
            }
            if ui.button(CANCEL).clicked() {
                choice = Some(PromptChoice::Cancel);
            }
        });
        return choice;
    }
    ui.heading("Save the workspaces first?");
    for r in &p.rows {
        ui.label(quit_line(r));
    }
    if let Some(e) = &p.error {
        let color = crate::theme::palette_of(ui).bad_text;
        ui.add(egui::Label::new(RichText::new(e.as_str()).color(color)).wrap());
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        let saving = p.saving();
        let label = if saving { SAVING } else { SAVE_AND_QUIT };
        if primary_button(ui, !saving, label).clicked() {
            choice = Some(PromptChoice::Save);
        }
        if ui
            .add_enabled(!saving, egui::Button::new(QUIT_WITHOUT_SAVING))
            .clicked()
        {
            choice = Some(PromptChoice::Discard);
        }
        if ui.button(CANCEL).clicked() {
            choice = Some(PromptChoice::Cancel);
        }
    });
    choice
}

/// The quit prompt's modal; the choice made in this pass.
pub fn quit_prompt_ui(ctx: &egui::Context, p: &QuitPrompt) -> Option<PromptChoice> {
    let mut choice = None;
    let modal = Modal::new(egui::Id::unique("workspace-quit")).show(ctx, |ui| {
        choice = quit_prompt_body(ui, p);
    });
    if choice.is_none() && modal.should_close() && !p.saving() {
        choice = Some(PromptChoice::Cancel);
    }
    choice
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::workspaces::testing::{click, texts};
    use aemu_core::{
        DeviceKind, DeviceRef, InterceptSettings, OffsetDateTime, Preset, UserError, WorkspaceId,
        WorkspaceManifest, WorkspaceProxy, WorkspaceScripts,
    };

    pub const ID: &str = "0123456789abcdef";
    const DEV: &str = "research_1";

    pub fn details() -> WorkspaceDetails {
        let t = OffsetDateTime::now_utc() - Duration::from_secs(7200);
        WorkspaceDetails {
            manifest: WorkspaceManifest {
                format: aemu_core::WORKSPACE_FORMAT.into(),
                version: aemu_core::WORKSPACE_VERSION,
                app: "AndroidEmulator 1.3.0".into(),
                id: WorkspaceId::parse(ID).unwrap(),
                name: "Bank app".into(),
                created: t,
                updated: t,
                origin: WorkspaceOrigin::Local,
                device: Some(DeviceRef {
                    avd_id: DEV.into(),
                    display_name: "Pixel 9".into(),
                    kind: DeviceKind::Research,
                    api_level: "36".into(),
                    abi: "arm64-v8a".into(),
                    profile_id: "pixel_9".into(),
                }),
                start_snapshot: None,
                identity: None,
                ca_installed: false,
                proxy: WorkspaceProxy {
                    on: true,
                    upstream: None,
                    accept_invalid_upstream: false,
                    block_quic: true,
                },
                traffic: vec![TrafficPart {
                    name: "t-20261217-100000".into(),
                    saved: t,
                    flows: 120,
                    traces: vec!["com-example-crypto-20261217-100000".into()],
                    bytes: 2048,
                }],
                captures: vec![CapturePart {
                    name: "c-20261217-100000".into(),
                    from: "research_1-20261217-090000.pcap".into(),
                    size: 4096,
                    added: t,
                }],
                removed_captures: vec![],
            },
            scripts: WorkspaceScripts {
                rules: vec![],
                intercept: InterceptSettings::default(),
                frida: vec![FridaPlanEntry {
                    package: "com.example.bank".into(),
                    unpin: true,
                    presets: vec![Preset::Crypto],
                }],
            },
            notes: aemu_core::NotesText("first line".into()),
            folder: PathBuf::from("/data/workspaces").join(ID),
        }
    }

    fn link() -> WorkspaceLink {
        WorkspaceLink {
            id: ID.into(),
            name: "Bank app".into(),
        }
    }

    /// A tab of `DEV` with the workspace open and its details in.
    pub fn open_tab() -> WorkspaceTab {
        let mut tab = WorkspaceTab {
            device: DEV.into(),
            ..WorkspaceTab::default()
        };
        tab.set_link(Some(link()));
        let mut out = vec![];
        tab.poll(Instant::now(), &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::Details(id))] if id == ID
        ));
        tab.on_event(&Event::WorkspaceDetails {
            id: ID.into(),
            details: Box::new(details()),
        });
        tab
    }

    fn draw(tab: &mut WorkspaceTab) -> (Vec<String>, Vec<Command>) {
        let ctx = egui::Context::default();
        let mut out = vec![];
        let t = texts(&ctx, |ui| show_workspace_tab(ui, tab, &mut out));
        (t, out)
    }

    fn clicked(tab: &mut WorkspaceTab, label: &str) -> Vec<Command> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        click(&ctx, label, |ui| show_workspace_tab(ui, tab, &mut out));
        out
    }

    /// M7 F18: the tab has the lab section; its Load lab… asks for a pack
    /// of this workspace, its answers reach it, and another workspace sends
    /// the lab notes still waiting first.
    #[test]
    fn lab_section_loads_answers_and_flushes_notes() {
        use super::super::lab::{LOAD_LAB, LabRequest, NEW_PACK, NO_LAB};
        let mut tab = open_tab();
        let (t, _) = draw(&mut tab);
        assert!(t.iter().any(|s| s == NO_LAB), "{t:?}");
        assert!(t.iter().any(|s| s == NEW_PACK), "{t:?}");
        clicked(&mut tab, LOAD_LAB);
        assert_eq!(
            tab.take_requests(),
            [TabRequest::Lab(LabRequest::Pick(
                crate::pickers::Pick::OpenLabPack { id: ID.into() }
            ))]
        );
        // A notes edit still waiting goes out when another workspace opens.
        tab.lab.edit_notes("c1", "draft");
        tab.set_link(Some(WorkspaceLink {
            id: "fedcba9876543210".into(),
            name: "Other".into(),
        }));
        let mut out = vec![];
        tab.poll(Instant::now(), &mut out);
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Workspace(WorkspaceCommand::SetLabNotes { id, .. }) if id == ID
            )),
            "{out:?}"
        );
    }

    /// Code review: a lab flag typed and never checked leaves no field
    /// state once another workspace opens on the device (the next pass
    /// drops it, whatever tab shows).
    #[test]
    fn another_workspace_drops_the_lab_flag_fields() {
        use zeroize::Zeroizing;
        let pack = aemu_core::build_pack(aemu_core::PackDraft {
            title: "Lab".into(),
            author: String::new(),
            description: String::new(),
            apps: vec![],
            challenges: vec![aemu_core::DraftChallenge {
                id: "c1".into(),
                title: "One".into(),
                description: String::new(),
                flag_format: None,
                hints: vec![],
            }],
            flags: vec![Zeroizing::new("FLAG{first-long-random-flag}".to_owned())],
        })
        .unwrap();
        let mut tab = open_tab();
        tab.lab
            .set_view(Some(std::sync::Arc::new(aemu_core::LabView::new(pack))));
        tab.lab.set_flag("c1", "FLAG{typed-and-never-checked}");
        let ctx = egui::Context::default();
        let mut out = vec![];
        texts(&ctx, |ui| show_workspace_tab(ui, &mut tab, &mut out));
        let field = super::super::lab::flag_field_id(DEV, "c1");
        let has_state = || {
            ctx.data(|d| {
                d.get_temp::<egui::text_edit::TextEditState>(field)
                    .is_some()
            })
        };
        assert!(has_state(), "the field's state is at its id");
        tab.set_link(Some(WorkspaceLink {
            id: "fedcba9876543210".into(),
            name: "Other".into(),
        }));
        tab.lab.forget_stale(&ctx);
        assert!(!has_state(), "the old workspace's flag field is gone");
    }

    /// Fix round 1 (Minor 3): before the workspace's details (and its lab)
    /// are in, Assessment report… is off and says why, so a report never
    /// leaves the lab out silently.
    #[test]
    fn report_waits_for_the_details() {
        let mut tab = WorkspaceTab {
            device: DEV.into(),
            ..WorkspaceTab::default()
        };
        tab.set_link(Some(link()));
        let (t, _) = draw(&mut tab);
        assert!(t.iter().any(|s| s == REPORT_WAITS), "{t:?}");
        clicked(&mut tab, super::super::assessment::REPORT_BUTTON);
        assert!(tab.take_requests().is_empty());
        let mut tab = open_tab();
        let (t, _) = draw(&mut tab);
        assert!(!t.iter().any(|s| s == REPORT_WAITS), "{t:?}");
        clicked(&mut tab, super::super::assessment::REPORT_BUTTON);
        assert_eq!(tab.take_requests(), [TabRequest::AssessmentReport]);
    }

    #[test]
    fn tab_without_workspace_offers_new_and_open() {
        let mut tab = WorkspaceTab {
            device: DEV.into(),
            ..WorkspaceTab::default()
        };
        let (t, out) = draw(&mut tab);
        assert!(t.iter().any(|s| s == NO_WORKSPACE));
        assert!(t.iter().any(|s| s == NEW_FROM_DEVICE));
        assert!(t.iter().any(|s| s == OPEN_WORKSPACE));
        assert!(out.is_empty());
        assert!(!t.iter().any(|s| s == SAVE));
        clicked(&mut tab, NEW_FROM_DEVICE);
        assert_eq!(tab.take_requests(), [TabRequest::NewFromDevice]);
        clicked(&mut tab, OPEN_WORKSPACE);
        assert_eq!(tab.take_requests(), [TabRequest::OpenLibrary]);
        assert!(header_text(&tab).is_none(), "no header without a workspace");
    }

    #[test]
    fn header_shows_unsaved_counts_and_save() {
        let mut tab = open_tab();
        assert_eq!(header_text(&tab).unwrap(), "Workspace: Bank app");
        tab.on_event(&Event::WorkspaceUnsaved {
            device: "other".into(),
            counts: UnsavedCounts {
                flows: 9,
                ..UnsavedCounts::default()
            },
        });
        assert_eq!(tab.unsaved, None, "another device's counts");
        tab.on_event(&Event::WorkspaceUnsaved {
            device: DEV.into(),
            counts: UnsavedCounts {
                flows: 120,
                traces: 1,
                captures: 0,
            },
        });
        assert_eq!(
            header_text(&tab).unwrap(),
            "Workspace: Bank app · 120 flows and 1 trace not saved"
        );
        let ctx = egui::Context::default();
        let mut out = vec![];
        let t = texts(&ctx, |ui| workspace_header(ui, &mut tab, &mut out));
        assert!(
            t.iter()
                .any(|s| s == "Workspace: Bank app · 120 flows and 1 trace not saved")
        );
        click(&ctx, SAVE, |ui| workspace_header(ui, &mut tab, &mut out));
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::Save { device })] if device == DEV
        ));
        assert!(tab.saving);
        // The tab says what isn't saved, and the header's name is plain.
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter().any(|s| s == "120 flows and 1 trace not saved"),
            "{t:?}"
        );
        tab.link = Some(WorkspaceLink {
            id: ID.into(),
            name: "a\u{202e}b".into(),
        });
        assert!(!header_text(&tab).unwrap().contains('\u{202e}'));
    }

    #[test]
    fn save_reports_what_stayed_unsaved() {
        let mut tab = open_tab();
        let mut out = vec![];
        tab.save(&mut out);
        tab.save(&mut out);
        assert_eq!(out.len(), 1, "one Save at a time");
        tab.on_event(&Event::WorkspaceSaved {
            device: DEV.into(),
            report: SaveReport {
                part: Some("t-1".into()),
                flows: 3,
                traces: 1,
                captures_left_out: 2,
                flows_streaming: 1,
                traces_recording: 1,
                ..SaveReport::default()
            },
        });
        assert!(!tab.saving);
        let (t, out) = draw(&mut tab);
        for line in [
            "Saved 3 flows and 1 trace.",
            "1 flow still streaming stays unsaved",
            "1 trace still recording stays unsaved",
            "2 captures didn't fit (at most 64)",
        ] {
            assert!(t.iter().any(|s| s == line), "{line}: {t:?}");
        }
        assert!(out.is_empty());
        // The details are asked for again.
        let mut out = vec![];
        tab.poll(Instant::now(), &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::Details(_))]
        ));
        tab.on_event(&Event::WorkspaceSaveFailed {
            device: DEV.into(),
            error: UserError {
                title: "Couldn't save to the workspace".into(),
                next_step: "Not enough free space".into(),
                details: String::new(),
            },
        });
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter()
                .any(|s| s == "Couldn't save to the workspace Not enough free space")
        );
        assert_eq!(
            save_result_lines(&SaveReport::default()),
            ["Nothing new to save."]
        );
    }

    #[test]
    fn notes_edits_save_after_a_second_once() {
        let mut s = NotesSaver::default();
        let t0 = Instant::now();
        assert_eq!(s.update("x", t0), None, "nothing loaded yet");
        s.start(ID, "first");
        assert_eq!(s.update("first", t0), None);
        assert_eq!(s.update("first a", t0), Some(NOTES_SAVE_DELAY));
        let half = t0 + Duration::from_millis(500);
        // Another edit: the second starts again.
        assert_eq!(s.update("first ab", half), Some(NOTES_SAVE_DELAY));
        assert!(s.take_commands().is_empty());
        assert_eq!(
            s.update("first ab", half + Duration::from_millis(400)),
            Some(Duration::from_millis(600))
        );
        assert_eq!(s.update("first ab", half + NOTES_SAVE_DELAY), None);
        let sent = s.take_commands();
        assert!(matches!(
            sent.as_slice(),
            [Command::Workspace(WorkspaceCommand::SetNotes { id, text })] if id == ID && text == "first ab"
        ));
        // Saved once.
        assert_eq!(s.update("first ab", half + NOTES_SAVE_DELAY * 3), None);
        assert!(s.take_commands().is_empty());
        assert!(!s.is_pending());
    }

    #[test]
    fn notes_flush_on_close() {
        let mut tab = open_tab();
        tab.notes.push_str(" and more");
        let mut out = vec![];
        assert!(tab.poll(Instant::now(), &mut out).is_some());
        assert!(out.is_empty(), "waits a second");
        tab.saver.flush();
        let sent = tab.saver.take_commands();
        assert!(matches!(
            sent.as_slice(),
            [Command::Workspace(WorkspaceCommand::SetNotes { text, .. })] if text == "first line and more"
        ));
        // Another workspace: the waiting notes of this one go first.
        tab.notes.push('!');
        tab.poll(Instant::now(), &mut vec![]);
        tab.set_link(Some(WorkspaceLink {
            id: "fedcba9876543210".into(),
            name: "Other".into(),
        }));
        let mut out = vec![];
        tab.poll(Instant::now(), &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [
                    Command::Workspace(WorkspaceCommand::SetNotes { id, .. }),
                    Command::Workspace(WorkspaceCommand::Details(other)),
                ] | [
                    Command::Workspace(WorkspaceCommand::Details(other)),
                    Command::Workspace(WorkspaceCommand::SetNotes { id, .. }),
                ] if id == ID && other == "fedcba9876543210"
            ),
            "{out:?}"
        );
    }

    #[test]
    fn notes_over_cap_are_cut_with_notice() {
        let mut long = "é".repeat(MAX_NOTES_BYTES);
        assert!(cap_notes(&mut long));
        assert!(long.len() <= MAX_NOTES_BYTES);
        assert!(long.chars().all(|c| c == 'é'));
        let mut short = "short".to_owned();
        assert!(!cap_notes(&mut short));
        let mut tab = open_tab();
        let (t, _) = draw(&mut tab);
        assert!(!t.iter().any(|s| s == NOTES_CUT));
        // Notes the core cut (or loaded too long) say so.
        tab.on_event(&Event::WorkspaceNotes {
            id: ID.into(),
            text: aemu_core::NotesText("x".into()),
            cut: true,
        });
        let (t, _) = draw(&mut tab);
        assert!(t.iter().any(|s| s == NOTES_CUT));
        let mut big = details();
        big.notes = aemu_core::NotesText("a".repeat(MAX_NOTES_BYTES + 10));
        let mut fresh = WorkspaceTab {
            device: DEV.into(),
            ..WorkspaceTab::default()
        };
        fresh.set_link(Some(link()));
        fresh.on_event(&Event::WorkspaceDetails {
            id: ID.into(),
            details: Box::new(big),
        });
        assert!(fresh.notes_cut);
        assert_eq!(fresh.notes.len(), MAX_NOTES_BYTES);
    }

    #[test]
    fn notes_text_is_plain() {
        let mut tab = open_tab();
        tab.notes = "<b>bold</b>\n# heading\n**not bold**".into();
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter()
                .any(|s| s == "<b>bold</b>\n# heading\n**not bold**"),
            "shown as typed: {t:?}"
        );
        // Later details never overwrite what is being typed.
        tab.on_event(&Event::WorkspaceDetails {
            id: ID.into(),
            details: Box::new(details()),
        });
        assert_eq!(tab.notes, "<b>bold</b>\n# heading\n**not bold**");
    }

    #[test]
    fn part_open_sends_open_traffic() {
        let mut tab = open_tab();
        let (t, _) = draw(&mut tab);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let part = &details().manifest.traffic[0];
        assert_eq!(
            traffic_line(part, now),
            "saved 2 h ago · 120 flows recorded · 1 trace recorded · 2.0 KB"
        );
        assert!(t.contains(&traffic_line(part, now)), "{t:?}");
        let out = clicked(&mut tab, OPEN_READ_ONLY);
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::OpenTraffic { id, part })] if id == ID && part == "t-20261217-100000"
        ));
        assert_eq!(tab.take_requests(), [TabRequest::ShowTraffic]);
    }

    #[test]
    fn remove_part_asks_first() {
        let mut tab = open_tab();
        // Both Remove… buttons: the traffic recording's comes first.
        let out = clicked(&mut tab, REMOVE);
        assert!(out.is_empty(), "nothing removed yet");
        assert_eq!(tab.confirm_remove.as_deref(), Some("t-20261217-100000"));
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter()
                .any(|s| s
                    == "Remove this traffic recording from the workspace? This can't be undone."),
            "{t:?}"
        );
        clicked(&mut tab, CANCEL);
        assert_eq!(tab.confirm_remove, None);
        clicked(&mut tab, REMOVE);
        let out = clicked(&mut tab, "Remove");
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::RemovePart { id, part })] if id == ID && part == "t-20261217-100000"
        ));
        assert_eq!(tab.confirm_remove, None);
    }

    #[test]
    fn capture_summary_uses_existing_view() {
        let mut tab = open_tab();
        let path = PathBuf::from("/data/workspaces")
            .join(ID)
            .join("captures")
            .join("c-20261217-100000.pcap");
        let out = clicked(&mut tab, SUMMARY);
        assert!(out.is_empty(), "the Traffic tab's capture view summarizes");
        assert_eq!(tab.take_requests(), [TabRequest::Summarize(path.clone())]);
        let out = clicked(&mut tab, REVEAL_LABEL);
        assert!(matches!(
            out.as_slice(),
            [Command::Capture(CaptureCommand::Reveal(p))] if *p == path
        ));
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter()
                .any(|s| s.starts_with("from research_1-20261217-090000.pcap · 4.0 KB")),
            "{t:?}"
        );
    }

    #[test]
    fn frida_entry_disabled_on_play_store_with_reason() {
        let mut tab = open_tab();
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter().any(|s| s == "com.example.bank · Unpin · Crypto"),
            "{t:?}"
        );
        let out = clicked(&mut tab, RUN_UNPIN);
        assert!(matches!(
            out.as_slice(),
            [Command::Frida(FridaCommand::Unpin { device, package })] if device == DEV && package == "com.example.bank"
        ));
        let out = clicked(&mut tab, RUN_TRACE);
        assert!(matches!(
            out.as_slice(),
            [Command::Frida(FridaCommand::Trace { presets, spawn: true, .. })] if *presets == [Preset::Crypto]
        ));
        tab.frida_block = Some(aemu_core::FRIDA_NEEDS_ROOT.into());
        let (t, _) = draw(&mut tab);
        assert!(
            t.iter().any(|s| s == aemu_core::FRIDA_NEEDS_ROOT),
            "shown, not hover-only"
        );
        let out = clicked(&mut tab, RUN_UNPIN);
        assert!(out.is_empty(), "disabled");
    }

    #[test]
    fn advanced_is_collapsed_and_holds_the_rest() {
        let mut tab = open_tab();
        let (t, _) = draw(&mut tab);
        assert!(t.iter().any(|s| s == ADVANCED));
        for hidden in [UPDATE_SCRIPTS, ADD_TRAFFIC, CLOSE_WORKSPACE] {
            assert!(!t.iter().any(|s| s == hidden), "{hidden} is folded away");
        }
        let lines = recorded_lines(&details());
        assert!(lines.contains(&"Device: Pixel 9 (Research), API 36, arm64-v8a".to_owned()));
        assert!(lines.contains(&"Proxy: on · QUIC blocked".to_owned()));
        let ctx = egui::Context::default();
        // Opened at once (no animation in a headless pass).
        ctx.all_styles_mut(|s| s.animation_time = 0.0);
        let mut out = vec![];
        click(&ctx, ADVANCED, |ui| {
            show_workspace_tab(ui, &mut tab, &mut out)
        });
        click(&ctx, UPDATE_SCRIPTS, |ui| {
            show_workspace_tab(ui, &mut tab, &mut out)
        });
        click(&ctx, ADD_TRAFFIC, |ui| {
            show_workspace_tab(ui, &mut tab, &mut out)
        });
        click(&ctx, CLOSE_WORKSPACE, |ui| {
            show_workspace_tab(ui, &mut tab, &mut out)
        });
        assert!(
            matches!(
                out.as_slice(),
                [Command::Workspace(WorkspaceCommand::UpdateScripts { id, device })]
                    if id == ID && device == DEV
            ),
            "{out:?}"
        );
        // Close workspace goes through the window's unsaved-items prompt.
        assert_eq!(
            tab.take_requests(),
            [
                TabRequest::PickTrafficFile(ID.into()),
                TabRequest::CloseWorkspace
            ]
        );
    }

    #[test]
    fn imported_text_is_plain() {
        let mut d = details();
        d.manifest.origin = WorkspaceOrigin::Imported {
            file: "x\u{202e}y.aemuworkspace".into(),
            at: OffsetDateTime::now_utc(),
        };
        d.manifest.captures[0].from = "a\u{1b}[31mb".into();
        d.scripts.frida[0].package = "com.example.\u{202e}x".into();
        let joined = recorded_lines(&d).join("\n")
            + &capture_line(&d.manifest.captures[0], 0)
            + &plan_line(&d.scripts.frida[0]);
        assert!(!joined.contains('\u{202e}') && !joined.contains('\u{1b}'));
    }

    #[test]
    fn close_with_unsaved_asks() {
        assert_eq!(
            ClosePrompt::for_counts(Some(&link()), None).map(|p| p.counts),
            Some(None),
            "a failed count asks"
        );
        assert_eq!(
            ClosePrompt::for_counts(Some(&link()), Some(UnsavedCounts::default())),
            None,
            "nothing to lose"
        );
        let counts = UnsavedCounts {
            flows: 3,
            ..UnsavedCounts::default()
        };
        assert_eq!(ClosePrompt::for_counts(None, Some(counts)), None);
        let mut p = ClosePrompt::for_counts(Some(&link()), Some(counts)).unwrap();
        assert_eq!(p.counts, Some(counts));
        let mut out = vec![];
        assert_eq!(
            p.choose(PromptChoice::Discard, DEV, &mut out),
            PromptStep::Proceed
        );
        assert_eq!(
            p.choose(PromptChoice::Cancel, DEV, &mut out),
            PromptStep::Cancelled
        );
        assert!(out.is_empty());
    }

    #[test]
    fn an_unsaved_trace_alone_asks() {
        let trace = UnsavedCounts {
            traces: 1,
            ..UnsavedCounts::default()
        };
        let p = ClosePrompt::for_counts(Some(&link()), Some(trace)).expect("a trace would be lost");
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            close_prompt_body(ui, &p);
        });
        assert!(
            t.iter()
                .any(|s| s.starts_with("Bank app: 0 flows and 1 trace not saved")),
            "{t:?}"
        );
        let q = QuitPrompt::new(vec![QuitRow {
            device: "a".into(),
            name: "Bank app".into(),
            counts: Some(trace),
        }])
        .expect("a trace with 0 flows asks at quit");
        assert_eq!(
            quit_line(&q.rows[0]),
            "Bank app: 0 flows and 1 trace not saved"
        );
        // A capture not saved yet is asked about too.
        let capture = UnsavedCounts {
            captures: 1,
            ..UnsavedCounts::default()
        };
        assert!(ClosePrompt::for_counts(Some(&link()), Some(capture)).is_some());
    }

    #[test]
    fn save_and_close_waits_for_saved() {
        let counts = UnsavedCounts {
            flows: 3,
            ..UnsavedCounts::default()
        };
        let mut p = ClosePrompt::for_counts(Some(&link()), Some(counts)).unwrap();
        let mut out = vec![];
        assert_eq!(
            p.choose(PromptChoice::Save, DEV, &mut out),
            PromptStep::Stay
        );
        assert_eq!(
            p.choose(PromptChoice::Save, DEV, &mut out),
            PromptStep::Stay
        );
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::Save { device })] if device == DEV
        ));
        let saved = |device: &str| Event::WorkspaceSaved {
            device: device.into(),
            report: SaveReport::default(),
        };
        assert_eq!(p.on_event(DEV, &saved("other")), PromptStep::Stay);
        let failed = Event::WorkspaceSaveFailed {
            device: DEV.into(),
            error: UserError {
                title: "Couldn't save to the workspace".into(),
                next_step: "Not enough free space".into(),
                details: String::new(),
            },
        };
        assert_eq!(p.on_event(DEV, &failed), PromptStep::Stay);
        assert_eq!(
            p.error.as_deref(),
            Some("Couldn't save to the workspace Not enough free space")
        );
        assert!(!p.saving);
        p.choose(PromptChoice::Save, DEV, &mut out);
        assert_eq!(p.on_event(DEV, &saved(DEV)), PromptStep::Proceed);
    }

    fn flows(n: usize) -> UnsavedCounts {
        UnsavedCounts {
            flows: n,
            ..UnsavedCounts::default()
        }
    }

    fn rows() -> Vec<QuitRow> {
        vec![
            QuitRow {
                device: "a".into(),
                name: "Bank app".into(),
                counts: Some(flows(120)),
            },
            QuitRow {
                device: "b".into(),
                name: "Shop app".into(),
                counts: Some(flows(1)),
            },
            QuitRow {
                device: "c".into(),
                name: "Saved app".into(),
                counts: Some(flows(0)),
            },
        ]
    }

    #[test]
    fn quit_with_unsaved_lists_workspaces() {
        assert_eq!(QuitPrompt::new(vec![]), None);
        let mut p = QuitPrompt::new(rows()).unwrap();
        assert_eq!(p.rows.len(), 2, "only the ones with unsaved flows");
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            quit_prompt_body(ui, &p);
        });
        assert!(
            t.iter().any(|s| s == "Bank app: 120 flows not saved"),
            "{t:?}"
        );
        assert!(t.iter().any(|s| s == "Shop app: 1 flow not saved"));
        assert!(t.iter().any(|s| s == SAVE_AND_QUIT));
        assert!(t.iter().any(|s| s == QUIT_WITHOUT_SAVING));
        assert!(t.iter().any(|s| s == CANCEL));
        let mut out = vec![];
        assert_eq!(p.choose(PromptChoice::Save, &mut out), PromptStep::Stay);
        assert_eq!(out.len(), 2, "every workspace is saved");
        let saved = |device: &str| Event::WorkspaceSaved {
            device: device.into(),
            report: SaveReport::default(),
        };
        assert_eq!(p.on_event(&saved("a")), PromptStep::Stay);
        assert_eq!(p.on_event(&saved("b")), PromptStep::Proceed);
        // An error stops the quit and shows.
        let mut p = QuitPrompt::new(rows()).unwrap();
        p.choose(PromptChoice::Save, &mut vec![]);
        let failed = Event::WorkspaceSaveFailed {
            device: "a".into(),
            error: UserError {
                title: "Couldn't save to the workspace".into(),
                next_step: String::new(),
                details: String::new(),
            },
        };
        assert_eq!(p.on_event(&failed), PromptStep::Stay);
        assert_eq!(p.on_event(&saved("b")), PromptStep::Stay);
        assert!(!p.saving());
        assert!(
            p.error
                .as_deref()
                .unwrap()
                .starts_with("Bank app: Couldn't save")
        );
        assert_eq!(
            p.choose(PromptChoice::Discard, &mut vec![]),
            PromptStep::Proceed
        );
    }

    /// A Save that left one flow streaming.
    fn streaming() -> SaveReport {
        SaveReport {
            part: Some("t-20261217-110000".into()),
            flows: 2,
            flows_streaming: 1,
            ..SaveReport::default()
        }
    }

    /// One report per kind of item a Save leaves unsaved.
    fn leftovers() -> Vec<SaveReport> {
        let one = SaveReport::default;
        vec![
            streaming(),
            SaveReport {
                traces_recording: 1,
                ..one()
            },
            SaveReport {
                captures_busy: 1,
                ..one()
            },
        ]
    }

    /// Saves that left only what can't fit: information, never blocking.
    fn cap_only() -> Vec<SaveReport> {
        let one = SaveReport::default;
        vec![
            SaveReport {
                captures_left_out: 1,
                ..one()
            },
            SaveReport {
                traces_left_out: 1,
                ..one()
            },
        ]
    }

    fn saving_close_prompt() -> ClosePrompt {
        let counts = UnsavedCounts {
            flows: 3,
            ..UnsavedCounts::default()
        };
        let mut p = ClosePrompt::for_counts(Some(&link()), Some(counts)).unwrap();
        p.choose(PromptChoice::Save, DEV, &mut vec![]);
        p
    }

    #[test]
    fn save_and_close_stays_when_the_save_left_items() {
        let mut p = saving_close_prompt();
        let saved = Event::WorkspaceSaved {
            device: DEV.into(),
            report: streaming(),
        };
        assert_eq!(p.on_event(DEV, &saved), PromptStep::Stay);
        assert!(!p.saving);
        assert_eq!(
            p.left,
            ["Saved 2 flows.", "1 flow still streaming stays unsaved"]
        );
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            close_prompt_body(ui, &p);
        });
        assert!(
            t.iter()
                .any(|s| s == "1 flow still streaming stays unsaved"),
            "{t:?}"
        );
        assert!(t.iter().any(|s| s == CLOSE_ANYWAY), "{t:?}");
        assert!(t.iter().any(|s| s == CANCEL));
        assert!(
            !t.iter()
                .any(|s| s == SAVE_AND_CLOSE || s == CLOSE_WITHOUT_SAVING)
        );
        let mut out = vec![];
        assert_eq!(
            p.choose(PromptChoice::Discard, DEV, &mut out),
            PromptStep::Proceed,
            "Close anyway"
        );
        assert!(out.is_empty());
        // Every kind of item left behind keeps the window.
        for report in leftovers() {
            let mut p = saving_close_prompt();
            let saved = Event::WorkspaceSaved {
                device: DEV.into(),
                report: report.clone(),
            };
            assert_eq!(p.on_event(DEV, &saved), PromptStep::Stay, "{report:?}");
            assert_eq!(p.left, save_result_lines(&report));
        }
        // What can't fit (the caps) never keeps the window.
        for report in cap_only() {
            let mut p = saving_close_prompt();
            let saved = Event::WorkspaceSaved {
                device: DEV.into(),
                report: report.clone(),
            };
            assert_eq!(p.on_event(DEV, &saved), PromptStep::Proceed, "{report:?}");
        }
        // A clean Save closes.
        let mut p = saving_close_prompt();
        let clean = Event::WorkspaceSaved {
            device: DEV.into(),
            report: SaveReport {
                part: Some("t-20261217-110000".into()),
                flows: 3,
                traces: 1,
                captures: 1,
                ..SaveReport::default()
            },
        };
        assert_eq!(p.on_event(DEV, &clean), PromptStep::Proceed);
    }

    #[test]
    fn close_prompt_asks_when_it_couldnt_count() {
        let p = ClosePrompt::for_counts(Some(&link()), None).expect("fails closed");
        assert_eq!(p.counts, None);
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            close_prompt_body(ui, &p);
        });
        assert!(
            t.iter()
                .any(|s| s.starts_with(&format!("Bank app: {COULDNT_COUNT}"))),
            "{t:?}"
        );
        assert!(!t.iter().any(|s| s.contains("0 flows")), "{t:?}");
        assert!(t.iter().any(|s| s == SAVE_AND_CLOSE));
        // No link: nothing to ask about.
        assert_eq!(ClosePrompt::for_counts(None, None), None);
    }

    #[test]
    fn save_and_quit_stays_when_a_save_left_items() {
        let mut p = QuitPrompt::new(rows()).unwrap();
        p.choose(PromptChoice::Save, &mut vec![]);
        let saved = |device: &str, report: SaveReport| Event::WorkspaceSaved {
            device: device.into(),
            report,
        };
        assert_eq!(p.on_event(&saved("a", streaming())), PromptStep::Stay);
        assert_eq!(
            p.on_event(&saved("b", SaveReport::default())),
            PromptStep::Stay,
            "a's flow is still streaming"
        );
        assert!(!p.saving());
        assert_eq!(
            p.left.get("a").map(Vec::as_slice),
            Some(
                &[
                    "Saved 2 flows.".to_owned(),
                    "1 flow still streaming stays unsaved".to_owned()
                ][..]
            )
        );
        assert!(!p.left.contains_key("b"), "b's Save was clean");
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            quit_prompt_body(ui, &p);
        });
        assert!(
            t.iter()
                .any(|s| s == "Bank app: 1 flow still streaming stays unsaved"),
            "{t:?}"
        );
        assert!(t.iter().any(|s| s == QUIT_ANYWAY), "{t:?}");
        assert!(t.iter().any(|s| s == CANCEL));
        assert!(
            !t.iter()
                .any(|s| s == SAVE_AND_QUIT || s == QUIT_WITHOUT_SAVING)
        );
        assert_eq!(
            p.choose(PromptChoice::Discard, &mut vec![]),
            PromptStep::Proceed,
            "Quit anyway"
        );
        // Every kind of item left behind stops the quit.
        for report in leftovers() {
            let mut p = QuitPrompt::new(rows()).unwrap();
            p.choose(PromptChoice::Save, &mut vec![]);
            assert_eq!(p.on_event(&saved("b", report.clone())), PromptStep::Stay);
            assert_eq!(
                p.on_event(&saved("a", SaveReport::default())),
                PromptStep::Stay,
                "{report:?}"
            );
        }
        // What can't fit (the caps) never stops the quit.
        for report in cap_only() {
            let mut p = QuitPrompt::new(rows()).unwrap();
            p.choose(PromptChoice::Save, &mut vec![]);
            assert_eq!(p.on_event(&saved("b", report.clone())), PromptStep::Stay);
            assert_eq!(
                p.on_event(&saved("a", SaveReport::default())),
                PromptStep::Proceed,
                "{report:?}"
            );
        }
        // Clean saves quit.
        let mut p = QuitPrompt::new(rows()).unwrap();
        p.choose(PromptChoice::Save, &mut vec![]);
        assert_eq!(
            p.on_event(&saved("a", SaveReport::default())),
            PromptStep::Stay
        );
        assert_eq!(
            p.on_event(&saved("b", SaveReport::default())),
            PromptStep::Proceed
        );
    }

    #[test]
    fn quit_asks_about_a_workspace_it_couldnt_count() {
        let p = QuitPrompt::new(vec![QuitRow {
            device: "a".into(),
            name: "Bank app".into(),
            counts: None,
        }])
        .expect("fails closed");
        assert_eq!(quit_line(&p.rows[0]), format!("Bank app: {COULDNT_COUNT}"));
    }
}
