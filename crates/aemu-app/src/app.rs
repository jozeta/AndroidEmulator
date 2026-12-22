//! The application: owns the core handle, feeds core events into
//! [`ViewState`], routes between first run and the library, and quits.

use crate::certs_settings::{
    self, CertExport, CertsData, CertsSettings, KeyStoreChoice, keystore_choice,
};
use crate::components_view::ComponentsDialogView;
use crate::device_window::{DeviceWindow, PendingOpens, hand_off_events_and_highlights};
use crate::dialogs::{self, SettingsDraft};
use crate::export_dialog::ExportDialog;
use crate::first_run::{self, FirstRunView};
use crate::library::{self, LibraryView};
use crate::model::is_active;
use crate::panels::saved_text;
use crate::panels::traffic::HeldPull;
use crate::panels::viewer::save::{DeviceAction, EditSave};
use crate::panels::workspace::{self, PromptChoice, PromptStep, QuitPrompt, QuitRow};
use crate::pickers;
use crate::shortcuts::{self, ShortcutAction};
use crate::theme;
use crate::view_state::{Effect, ViewState};
use crate::widgets;
use crate::widgets::Message;
use crate::wizard::{self, WizardState, WizardView};
use crate::workspaces::NewWorkspaceDraft;
use aemu_core::Event;
use aemu_core::{
    AppPaths, CertCommand, Command, ComponentsView, CoreHandle, Settings, ToolCommand, ToolUpdate,
    WorkspaceCommand,
};
use aemu_platform::Host;
use egui::{CentralPanel, Frame, Id, Margin, Modal, Panel, RichText, Ui};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Events handled per frame; more means another frame right away.
const EVENTS_PER_FRAME: usize = 256;

/// What a view asks the app to do (views never touch the core directly).
pub enum Action {
    Send(Command),
    Dialog(Box<Dialog>),
    RefreshComponents,
    /// Install every missing base component.
    StartInstall,
    CancelInstalls,
    CheckAccel,
    OpenWizard,
    /// Open (or bring forward) a running device's window.
    OpenDevice(String),
    /// Open (or bring forward) the Shortcuts window.
    ShowShortcuts,
    SaveSettings(Settings),
    /// Close the app (the user declined the license).
    Quit,
    /// Close now, without waiting for the devices.
    QuitAnyway,
    /// Ask where to write a certificate export, then send it.
    CertExport(crate::certs_settings::CertExport),
    /// Open Settings → Certificates (and ask for the identity list); with
    /// the Settings draft it was opened from, which comes back on close.
    OpenCertificates(Option<Box<crate::dialogs::SettingsDraft>>),
    /// Open the new-device wizard with a device's facts filled in.
    OpenWizardWith(wizard::WizardPreset),
    /// Ask what opening workspace `id` would do; its reopen dialog opens
    /// when the plan comes.
    ReopenWorkspace(String),
    /// Ask for a `.aemuworkspace` or `.aemutraffic` file, then import it.
    ImportWorkspace,
    /// Open the export dialog of workspace `id` (and ask for its preview).
    ExportWorkspace(String),
    /// Ask where to write the export dialog's file, then start the export.
    ChooseExportFile,
    /// Show workspace `id`'s folder in Finder / Explorer.
    RevealWorkspace(String),
    /// Ask for an APK file, then open it in a workbench window.
    OpenWorkbenchFile,
}

impl Action {
    pub fn dialog(dialog: Dialog) -> Action {
        Action::Dialog(Box::new(dialog))
    }
}

pub enum Dialog {
    Settings(Box<SettingsDraft>),
    About,
    /// The third-party license notices, opened from About.
    Licenses,
    Components,
    Clone {
        id: String,
        name: String,
        disk_bytes: u64,
    },
    Edit {
        id: String,
        name: String,
        ram_mb: u32,
        cores: u32,
        storage_gb: u32,
    },
    Confirm {
        title: String,
        message: String,
        confirm: String,
        command: Box<Command>,
    },
    Certificates(Box<CertsSettings>),
    NewWorkspace(NewWorkspaceDraft),
    RenameWorkspace {
        id: String,
        name: String,
    },
}

pub struct App {
    core: CoreHandle,
    state: ViewState,
    snapshot_names: BTreeMap<String, String>,
    shortcuts_open: bool,
    dialog: Option<Dialog>,
    wizard: Option<WizardState>,
    /// Open device windows by device id.
    windows: BTreeMap<String, DeviceWindow>,
    /// The developer panel's width, shared by every device window; set from
    /// the saved settings once they arrive.
    panel_width: std::sync::Arc<std::sync::atomic::AtomicU16>,
    panel_width_loaded: bool,
    /// Devices started from the library; their windows open once they run.
    open_when_running: PendingOpens,
    /// Closing the library hid it (device windows were open).
    library_hidden: bool,
    /// Keys live in memory (a debug build with `AEMU_KEYSTORE=memory`).
    memory_keystore: bool,
    /// Each device's view settings (`<data>/ui/<id>.json`).
    ui_store: aemu_core::UiStateStore,
    /// The workspaces' folder (for Show in Finder / Explorer).
    workspaces_dir: std::path::PathBuf,
    /// Quit waits for the user's choice about the workspaces' unsaved
    /// flows (or for their saves).
    quit_gate: QuitGate,
    /// The APK workbench windows.
    workbenches: crate::workbench::WorkbenchWindows,
}

/// Whether a quit may go on: files with unsaved edits are asked about
/// first ([`EditsQuit`]), then open workspaces with unsaved items
/// ([`QuitPrompt`]), each once per quit.
#[derive(Debug, Default)]
struct QuitGate {
    prompt: Option<QuitPrompt>,
    /// The unsaved items were asked about for this quit.
    checked: bool,
    edits: Option<EditsQuit>,
    /// The unsaved edits were asked about for this quit (saved or
    /// discarded).
    edits_checked: bool,
    /// The database saves (or restores) running at quit: the quit waits
    /// until each has ended, or Cancel.
    writes: Option<Vec<EditRow>>,
    /// The workbench windows' unsaved smali edits, asked about.
    smali: Option<Vec<String>>,
    /// They were asked about for this quit (discarded).
    smali_checked: bool,
}

/// A file with unsaved edits in a device window, at quit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EditRow {
    device: String,
    /// The device's name and the file's full path (untrusted, drawn plain).
    device_name: String,
    path: String,
}

/// The quit's question about unsaved edits (Save, Quit without saving,
/// Cancel), and the saves that run after Save.
#[derive(Debug)]
struct EditsQuit {
    rows: Vec<EditRow>,
    /// The devices whose save hasn't ended.
    waiting: BTreeSet<String>,
    /// Which saves didn't end clean (their windows say why): the quit
    /// stops until Quit anyway or Cancel.
    error: Option<String>,
}

/// The device a library command that ends a device run is for (Stop,
/// Restart, Delete): its window asks about unsaved edits first.
pub(crate) fn edits_device(cmd: &Command) -> Option<&str> {
    DeviceAction::of(cmd).map(|(id, _)| id)
}

/// The commands a dialog needs when it opens: Settings asks for the
/// backups' total size and count.
fn dialog_commands(d: &Dialog) -> Vec<Command> {
    match d {
        Dialog::Settings(_) => vec![Command::FileBackups(aemu_core::BackupsCommand::Usage)],
        _ => vec![],
    }
}

/// A row's line: "a.txt on Pixel 9: /sdcard/a.txt".
fn edit_row_line(r: &EditRow) -> String {
    let path = aemu_core::sanitize_line(&r.path, false);
    let name = path.rsplit('/').find(|p| !p.is_empty()).unwrap_or(&path);
    format!(
        "{name} on {}: {path}",
        aemu_core::sanitize_line(&r.device_name, false)
    )
}

/// The quit's unsaved-edit prompt; the choice made in this pass.
fn edits_quit_body(ui: &mut Ui, p: &EditsQuit) -> Option<PromptChoice> {
    let mut choice = None;
    ui.set_max_width(440.0);
    let saving = !p.waiting.is_empty();
    if p.error.is_some() && !saving {
        ui.heading("Not everything was saved");
    } else {
        ui.heading("Save your edits first?");
    }
    for r in &p.rows {
        ui.add(egui::Label::new(edit_row_line(r)).wrap());
    }
    widgets::muted(
        ui,
        "Save writes each file to its device (the original is kept as a backup first). \
         Quitting without saving loses the edits.",
    );
    if let Some(e) = &p.error {
        let color = theme::palette_of(ui).bad_text;
        ui.add(egui::Label::new(RichText::new(e.as_str()).color(color)).wrap());
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if p.error.is_none() {
            let label = if saving { "Saving…" } else { "Save and quit" };
            if widgets::primary_button(ui, !saving, label).clicked() {
                choice = Some(PromptChoice::Save);
            }
        }
        let quit = if p.error.is_some() {
            "Quit anyway"
        } else {
            "Quit without saving"
        };
        if ui.add_enabled(!saving, egui::Button::new(quit)).clicked() {
            choice = Some(PromptChoice::Discard);
        }
        if ui.button("Cancel").clicked() {
            choice = Some(PromptChoice::Cancel);
        }
    });
    choice
}

/// The quit's wait for database saves that are writing (only Cancel: a
/// write isn't left half done); whether Cancel was clicked.
fn writes_quit_body(ui: &mut Ui, rows: &[EditRow]) -> bool {
    ui.set_max_width(440.0);
    ui.heading("Waiting for a save to finish");
    for r in rows {
        ui.add(egui::Label::new(edit_row_line(r)).wrap());
    }
    widgets::muted(
        ui,
        "The app quits once each has ended. Cancel keeps the app open to see how it went.",
    );
    ui.add_space(8.0);
    let mut cancel = false;
    ui.horizontal_wrapped(|ui| {
        ui.spinner();
        cancel = ui.button("Cancel").clicked();
    });
    cancel
}

impl QuitGate {
    /// A quit request, first of all: whether it goes on now. `rows` lists
    /// the database saves writing now; it runs only when the gate asks.
    fn allows_writes(&mut self, stopping: bool, rows: impl FnOnce() -> Vec<EditRow>) -> bool {
        if self.writes.is_some() {
            return false;
        }
        if stopping {
            return true;
        }
        let rows = rows();
        if rows.is_empty() {
            return true;
        }
        self.writes = Some(rows);
        false
    }

    /// The writes the quit waits for, as each window says (`writing`):
    /// whether the quit goes on now (every one ended).
    fn feed_writes(&mut self, writing: impl Fn(&str) -> bool) -> bool {
        let Some(rows) = &mut self.writes else {
            return false;
        };
        rows.retain(|r| writing(&r.device));
        if rows.is_empty() {
            self.writes = None;
            true
        } else {
            false
        }
    }

    /// Cancel in the wait: no quit (the next one waits again).
    fn cancel_writes(&mut self) {
        self.writes = None;
    }

    /// A quit request, before the workspaces: whether it goes on now.
    /// `rows` lists the files with unsaved edits now; it runs only when the
    /// gate asks.
    fn allows_edits(&mut self, stopping: bool, rows: impl FnOnce() -> Vec<EditRow>) -> bool {
        if self.edits.is_some() {
            return false;
        }
        if self.edits_checked || self.checked || stopping {
            return true;
        }
        let rows = rows();
        if rows.is_empty() {
            return true;
        }
        self.edits = Some(EditsQuit {
            rows,
            waiting: BTreeSet::new(),
            error: None,
        });
        false
    }

    /// A choice in the unsaved-edit prompt; `save` gives the commands that
    /// save a row's file, or `None` when that window's open file is no
    /// longer the one the row names (nothing is written then, and the quit
    /// stops with a note). Returns whether the quit goes on now.
    fn choose_edits(
        &mut self,
        choice: PromptChoice,
        mut save: impl FnMut(&EditRow) -> Option<Vec<Command>>,
        out: &mut Vec<Command>,
    ) -> bool {
        let Some(e) = &mut self.edits else {
            return false;
        };
        match choice {
            PromptChoice::Save => {
                if e.waiting.is_empty() && e.error.is_none() {
                    let mut unnamed = vec![];
                    for r in &e.rows {
                        match save(r) {
                            Some(commands) => {
                                e.waiting.insert(r.device.clone());
                                out.extend(commands);
                            }
                            None => unnamed.push(edit_row_line(r)),
                        }
                    }
                    if !unnamed.is_empty() {
                        e.error = Some(format!(
                            "Nothing was saved for {}: another file is open there now. \
                             Cancel and quit again to be asked about it.",
                            unnamed.join("; ")
                        ));
                    }
                }
                false
            }
            PromptChoice::Discard => {
                self.edits = None;
                self.edits_checked = true;
                true
            }
            PromptChoice::Cancel => {
                self.edits = None;
                false
            }
        }
    }

    /// The saves after "Save and quit", as each window says (`status`):
    /// whether the quit goes on now (every one saved clean).
    fn feed_edits(&mut self, status: impl Fn(&str) -> EditSave) -> bool {
        let Some(e) = &mut self.edits else {
            return false;
        };
        if e.waiting.is_empty() {
            return false;
        }
        let mut failed = vec![];
        e.waiting.retain(|d| match status(d) {
            EditSave::Saving => true,
            EditSave::Clean => false,
            EditSave::Failed => {
                failed.push(d.clone());
                false
            }
        });
        if !failed.is_empty() {
            let names: Vec<String> = e
                .rows
                .iter()
                .filter(|r| failed.contains(&r.device))
                .map(edit_row_line)
                .collect();
            let failed = format!("Not saved: {}. Its window says why.", names.join("; "));
            e.error = Some(match e.error.take() {
                Some(earlier) => format!("{earlier} {failed}"),
                None => failed,
            });
        }
        if e.waiting.is_empty() && e.error.is_none() {
            self.edits = None;
            self.edits_checked = true;
            true
        } else {
            false
        }
    }

    /// A quit request, after the files' edits: whether it goes on now.
    /// `rows` lists the workbench windows with unsaved smali edits now; it
    /// runs only when the gate asks.
    fn allows_smali(&mut self, stopping: bool, rows: impl FnOnce() -> Vec<String>) -> bool {
        if self.smali.is_some() {
            return false;
        }
        if self.smali_checked || self.checked || stopping {
            return true;
        }
        let rows = rows();
        if rows.is_empty() {
            return true;
        }
        self.smali = Some(rows);
        false
    }

    /// A choice in the smali prompt: whether the quit goes on now.
    fn choose_smali(&mut self, choice: PromptChoice) -> bool {
        if self.smali.take().is_none() {
            return false;
        }
        let discard = choice == PromptChoice::Discard;
        self.smali_checked = discard;
        discard
    }

    /// A quit request: whether it goes on now. `rows` counts each open
    /// workspace's unsaved items now; it runs only when the gate asks.
    fn allows(&mut self, stopping: bool, rows: impl FnOnce() -> Vec<QuitRow>) -> bool {
        if self.prompt.is_some() {
            return false;
        }
        if self.checked || stopping {
            return true;
        }
        self.prompt = QuitPrompt::new(rows());
        self.prompt.is_none()
    }

    /// The saves that ended: whether the quit goes on now.
    fn feed(&mut self, saves: &[Event]) -> bool {
        let Some(prompt) = &mut self.prompt else {
            return false;
        };
        let mut proceed = false;
        for event in saves {
            proceed |= prompt.on_event(event) == PromptStep::Proceed;
        }
        self.step(if proceed {
            PromptStep::Proceed
        } else {
            PromptStep::Stay
        })
    }

    /// A choice in the prompt (its commands go to `out`): whether the quit
    /// goes on now.
    fn choose(&mut self, choice: PromptChoice, out: &mut Vec<Command>) -> bool {
        let Some(prompt) = &mut self.prompt else {
            return false;
        };
        let step = prompt.choose(choice, out);
        self.step(step)
    }

    fn step(&mut self, step: PromptStep) -> bool {
        match step {
            PromptStep::Stay => false,
            PromptStep::Proceed => {
                self.prompt = None;
                self.checked = true;
                true
            }
            PromptStep::Cancelled => {
                self.prompt = None;
                // The next quit asks about unsaved edits again.
                self.edits_checked = false;
                self.smali_checked = false;
                false
            }
        }
    }
}

/// Each open workspace's unsaved counts, counted now by `counts` (`None`
/// when a count failed: the quit prompt asks about it).
fn unsaved_rows(
    counts: impl Fn(&str) -> Option<aemu_core::UnsavedCounts>,
    links: &BTreeMap<String, workspace::WorkspaceLink>,
) -> Vec<QuitRow> {
    links
        .iter()
        .map(|(device, link)| QuitRow {
            device: device.clone(),
            name: link.name.clone(),
            counts: counts(device),
        })
        .collect()
}

/// The keystore the core gets: owner-only files in `keys_dir`, in front of
/// the OS keystore, which is only read (and emptied) once to move a key
/// kept there by an earlier version; or, in a debug build with
/// `AEMU_KEYSTORE=memory`, one in memory (keys gone at quit). Tests of the
/// core never come here: they build it with a `MemoryKeyStore` themselves.
fn make_keystore(
    choice: KeyStoreChoice,
    keys_dir: &std::path::Path,
) -> std::sync::Arc<dyn aemu_platform::KeyStore> {
    #[cfg(debug_assertions)]
    if choice == KeyStoreChoice::Memory {
        tracing::warn!("using a test key store in memory; keys are lost at quit");
        return std::sync::Arc::new(aemu_platform::MemoryKeyStore::new());
    }
    let _ = choice;
    std::sync::Arc::new(aemu_platform::MigratingKeyStore::new(
        aemu_platform::FileKeyStore::new(keys_dir.to_path_buf()),
        std::sync::Arc::new(aemu_platform::OsKeyStore::new()),
    ))
}

/// What the core calls (from its own threads) when it has new events. Always
/// wakes the main window, whose `logic` drains them: a plain
/// `request_repaint` targets the viewport whose pass is running at that
/// moment, so a wake-up during a device window's pass was lost and, with it,
/// the frame store's one pending `FrameReady` (the window froze).
/// A new frame also wakes its device's window, which fetches it itself (a
/// hidden main window is repainted at most 10 times a second); the main
/// window is woken for every event, so the queue never piles up.
fn core_waker(ctx: egui::Context) -> aemu_core::Waker {
    Box::new(move |frame_of| {
        if let Some(id) = frame_of {
            ctx.request_repaint_of(crate::device_window::viewport_for(id));
        }
        ctx.request_repaint_of(egui::ViewportId::ROOT);
    })
}

/// Takes up to `max` events from the core, and whether more may be waiting
/// (`Err` if the core is gone). A `FrameReady` for a device that already has
/// one in the batch, with no other event after it, is dropped and not
/// counted: the store keeps only the newest frame, so one read is enough.
fn take_events(rx: &Receiver<Event>, max: usize) -> (Vec<Event>, Result<bool, ()>) {
    let mut batch = Vec::new();
    // Devices whose `FrameReady` in the batch nothing has followed yet.
    let mut framed: BTreeSet<String> = BTreeSet::new();
    while batch.len() < max {
        match rx.try_recv() {
            Ok(Event::FrameReady(id)) => {
                if framed.insert(id.clone()) {
                    batch.push(Event::FrameReady(id));
                }
            }
            Ok(event) => {
                framed.clear();
                batch.push(event);
            }
            Err(TryRecvError::Empty) => return (batch, Ok(false)),
            Err(TryRecvError::Disconnected) => return (batch, Err(())),
        }
    }
    (batch, Ok(true))
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, paths: AppPaths) -> App {
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        // The composition root: the only place the key store (and the OS
        // keystore it moves old keys out of) is made.
        let choice = keystore_choice(
            cfg!(debug_assertions),
            std::env::var("AEMU_KEYSTORE").ok().as_deref(),
        );
        let options = aemu_core::CoreOptions {
            keystore: Some(make_keystore(choice, &paths.keys)),
            ..aemu_core::CoreOptions::default()
        };
        let ui_store = aemu_core::UiStateStore::new(&paths.root);
        // Temporary files a crash left (no window writes yet).
        ui_store.sweep();
        let workspaces_dir = paths.workspaces.clone();
        let core = aemu_core::start_with(paths, core_waker(ctx), options);
        let mut app = App {
            core,
            state: ViewState::new(),
            snapshot_names: BTreeMap::new(),
            shortcuts_open: false,
            dialog: None,
            wizard: None,
            windows: BTreeMap::new(),
            panel_width: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(
                aemu_core::DEFAULT_PANEL_WIDTH,
            )),
            panel_width_loaded: false,
            open_when_running: PendingOpens::default(),
            library_hidden: false,
            memory_keystore: choice == KeyStoreChoice::Memory,
            ui_store,
            workspaces_dir,
            quit_gate: QuitGate::default(),
            workbenches: crate::workbench::WorkbenchWindows::default(),
        };
        app.send(Command::RefreshComponents);
        app.send(Command::Workspace(WorkspaceCommand::List));
        // The identities, for the devices' Certificate sections.
        app.send(Command::Certs(CertCommand::List));
        app
    }

    fn send(&mut self, command: Command) {
        if self.core.commands.send(command).is_err() {
            self.state.core_disconnected();
        }
    }

    /// Takes up to [`EVENTS_PER_FRAME`] events from the core.
    fn drain_events(&mut self, ctx: &egui::Context) {
        let (batch, more) = take_events(&self.core.events, EVENTS_PER_FRAME);
        match more {
            Ok(true) => ctx.request_repaint(),
            Ok(false) => {}
            Err(()) => self.state.core_disconnected(),
        }
        for effect in self.state.apply_batch(batch) {
            match effect {
                Effect::Clipboard(text) => ctx.copy_text(text),
                Effect::CopySecret(text) => ctx.copy_text(text.expose().to_owned()),
                Effect::Close => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            }
        }
        self.forward_installs();
    }

    /// Tells the wizard about finished installs (it creates its device once
    /// its image is in) and about the core's answer to the create (it closes
    /// on success and stays open on a rejection).
    fn forward_installs(&mut self) {
        for (path, ok) in std::mem::take(&mut self.state.finished_installs) {
            let Some(w) = &mut self.wizard else {
                continue;
            };
            if let Some(command) = w.on_install_result(&path, ok) {
                self.send(command);
            }
        }
        for ok in std::mem::take(&mut self.state.device_answers) {
            if let Some(w) = &mut self.wizard
                && w.on_device_created(ok)
            {
                self.wizard = None;
            }
        }
    }

    /// Opens the device's window, or brings it forward if it is open.
    fn open_window(&mut self, ctx: &egui::Context, id: &str) {
        if let Some(w) = self.windows.get(id) {
            ctx.send_viewport_cmd_to(w.viewport(), egui::ViewportCommand::Focus);
            return;
        }
        let Some(device) = self.state.devices.iter().find(|d| d.id == id) else {
            return;
        };
        let monitor = ctx.input(|i| i.viewport().monitor_size);
        self.windows.insert(
            id.to_string(),
            DeviceWindow::new(device.clone(), monitor)
                .with_panel_width(self.panel_width.clone())
                .with_frames(std::sync::Arc::new(self.core.frames.clone()))
                .with_traces(self.core.traces())
                .with_output(std::sync::Arc::new(self.core.output_probe()))
                .with_inspect(std::sync::Arc::new(self.core.inspect_probe()))
                .with_ui_store(self.ui_store.clone())
                .with_unsaved_probe({
                    let probe = self.core.unsaved_probe();
                    std::sync::Arc::new(move |device: &str| probe.counts(device))
                }),
        );
    }

    /// Hands new frames and device states to the open windows, opens the
    /// windows of devices that started and drops closed windows. Runs in
    /// `logic`, so it also runs while the main window is hidden.
    fn sync_windows(&mut self, ctx: &egui::Context) {
        if !self.panel_width_loaded
            && let Some(settings) = &self.state.settings
        {
            self.panel_width.store(
                aemu_core::clamp_panel_width(settings.panel_width),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.panel_width_loaded = true;
        }
        if let Some(settings) = &self.state.settings {
            for window in self.windows.values() {
                window.set_saved_filters(&settings.saved_filters);
                window.set_traffic_prefs(&settings.traffic);
                window.set_intercept_settings(&settings.intercept);
                window.set_rules_settings(&settings.match_replace);
            }
        }
        if std::mem::take(&mut self.state.want_identities) {
            self.send(Command::Certs(CertCommand::List));
        }
        // The device list changed: whether each workspace's device is here.
        if std::mem::take(&mut self.state.want_workspaces) {
            self.send(Command::Workspace(WorkspaceCommand::List));
        }
        for (id, window) in &self.windows {
            if window.set_workspace_link(self.state.links.get(id).cloned()) {
                ctx.request_repaint_of(window.viewport());
            }
            // The suppressions of the workspace open on it (M7 F10).
            let list = self
                .state
                .links
                .get(id)
                .and_then(|l| self.state.suppressions.get(&l.id))
                .cloned();
            if window.set_suppressions(list) {
                ctx.request_repaint_of(window.viewport());
            }
            // And its lab (M7 F18).
            let lab = self
                .state
                .links
                .get(id)
                .and_then(|l| self.state.labs.get(&l.id))
                .cloned();
            if window.set_lab(lab) {
                ctx.request_repaint_of(window.viewport());
            }
            // "New workspace from this device…" in its Workspace tab.
            if window.take_new_workspace_request() {
                self.dialog = Some(Dialog::NewWorkspace(NewWorkspaceDraft::for_device(id)));
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        }
        for window in self.windows.values() {
            if window.set_identities(self.state.identities_seq, &self.state.identities) {
                ctx.request_repaint_of(window.viewport());
            }
        }
        // The Frida download (both of its packages together).
        let frida = self
            .state
            .progress
            .iter()
            .filter(|(path, _)| crate::view_state::is_frida_path(path))
            .fold(None, |acc: Option<(u64, u64)>, (_, p)| {
                let (done, total) = acc.unwrap_or((0, 0));
                Some((done + p.done, total + p.total))
            });
        for window in self.windows.values() {
            if window.set_frida_install(frida, self.state.frida_installs_ended) {
                ctx.request_repaint_of(window.viewport());
            }
        }
        // The flows shown (live or a saved session) and each device's proxy.
        let flows = self.core.flows();
        for (id, window) in &self.windows {
            let info = self.state.traffic.get_mut(id);
            if window.update_traffic(flows.clone(), info) {
                ctx.request_repaint_of(window.viewport());
            }
        }
        // The window events, then the highlight words (one list for every
        // window) and, after a `HighlightsChanged` handed off just now or
        // for a new window, the Traffic matches.
        let core = &self.core;
        let (repaint, orphans) = hand_off_events_and_highlights(
            &core.frames,
            &mut self.state.window_events,
            &self.windows,
            self.state.highlights.as_ref(),
            || core.traffic_highlights(),
        );
        for viewport in repaint {
            ctx.request_repaint_of(viewport);
        }
        // Held Intercept items, after a change (the events above): the
        // list (light views, no body text) only for an Intercept view on
        // screen, else the count; the open item's body once. The countdown
        // ticks in the window.
        let now = std::time::Instant::now();
        for (id, window) in &self.windows {
            let mut changed = true;
            match window.held_pull(now) {
                HeldPull::List => window.set_held(self.core.intercept_held(id), now),
                HeldPull::Count => window.set_held_count(self.core.intercept_held_count(id)),
                HeldPull::Nothing => changed = false,
            }
            if let Some(held) = window.take_body_wanted() {
                window.set_held_body(held, self.core.intercept_held_body(id, held));
                changed = true;
            }
            // The body search, after `SearchProgress` (the events above).
            if window.take_search_stale() {
                window.set_search(self.core.flow_search(id));
                changed = true;
            }
            // The findings, after `FindingsChanged` (one snapshot for all).
            if window.take_findings_stale() {
                window.set_findings(self.core.findings());
                changed = true;
            }
            if changed {
                ctx.request_repaint_of(window.viewport());
            }
        }
        // The workbench answers, then the windows' commands and a Close for
        // each window closed.
        let mut workbench_out = vec![];
        let devices = &self.state.devices;
        self.workbenches.set_device_abis(|device| {
            devices
                .iter()
                .find(|d| d.id == device)
                .map(|d| d.abi.clone())
        });
        // Patching (M7 F19): the running devices an install can choose,
        // then the patch answers to their windows.
        self.workbenches.set_patch_devices(
            devices
                .iter()
                .filter(|d| d.state == aemu_core::RunState::Running)
                .map(|d| crate::panels::patch::PatchDevice {
                    id: d.id.clone(),
                    name: d.display_name.clone(),
                    api_level: d.api_level.clone(),
                })
                .collect(),
        );
        for (request, update) in std::mem::take(&mut self.state.patch_events) {
            for viewport in self.workbenches.route_patch(request, update) {
                ctx.request_repaint_of(viewport);
            }
        }
        for (id, request, update) in std::mem::take(&mut self.state.workbench_events) {
            // An answer no workbench window waits for may be an App report's
            // summary session's (its device window's).
            let update = if self.workbenches.claims(id, request) {
                update
            } else {
                let mut pending = Err(update);
                for w in self.windows.values() {
                    let Err(u) = pending else { break };
                    pending = w.workbench_update(id, request, u).map(|()| w.viewport());
                }
                match pending {
                    Ok(viewport) => {
                        ctx.request_repaint_of(viewport);
                        continue;
                    }
                    Err(update) => update,
                }
            };
            if let Some(viewport) = self
                .workbenches
                .route(id, request, update, &mut workbench_out)
            {
                ctx.request_repaint_of(viewport);
            }
        }
        // "Open in workbench" from the App reports, and the Close commands
        // their summary sessions left.
        for w in self.windows.values() {
            let (opens, commands) = w.take_workbench();
            workbench_out.extend(commands);
            for source in opens {
                workbench_out.push(crate::workbench::open_workbench(
                    &mut self.workbenches,
                    source,
                ));
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        }
        // The trace views' JNI rows: which apps have a workbench session
        // on each device, and "Open in workbench" to that app's window.
        for (device, w) in &self.windows {
            if w.set_workbench_apps(self.workbenches.app_packages(device)) {
                ctx.request_repaint_of(w.viewport());
            }
            for jump in w.take_native_jumps() {
                if let Some(viewport) = self.workbenches.open_native_at(
                    device,
                    &jump.package,
                    jump.lib_file,
                    jump.offset,
                ) {
                    ctx.send_viewport_cmd_to(viewport, egui::ViewportCommand::Focus);
                    ctx.request_repaint_of(viewport);
                }
            }
        }
        workbench_out.extend(self.workbenches.sync());
        for command in workbench_out {
            self.send(command);
        }
        // "Hook this" templates go to their device's window (its Frida
        // tab), or to the clipboard when that window isn't open.
        let actions = self.workbenches.take_actions();
        for done in crate::device_window::hand_off_workbench_actions(&self.windows, actions) {
            if let Some(text) = done.copy {
                ctx.copy_text(text);
            }
            if let Some(viewport) = done.focus {
                ctx.send_viewport_cmd_to(viewport, egui::ViewportCommand::Focus);
                ctx.request_repaint_of(viewport);
            }
            self.workbenches.notice(ctx, done.request, done.note);
        }
        for message in orphans.iter().filter_map(banner_for) {
            self.state.push_message(message);
        }
        // Library (⌘L) in a device window showed the library. Every
        // window's flag is taken (no short-circuit).
        let shown = self
            .windows
            .values()
            .filter(|w| w.take_library_shown())
            .count();
        if shown > 0 {
            self.library_hidden = false;
        }
        let asked = self
            .windows
            .values()
            .any(DeviceWindow::take_shortcuts_request);
        if asked {
            self.open_shortcuts(ctx);
        }
        let ready = self.open_when_running.take_ready(&self.state.devices);
        if !ready.is_empty() {
            // New windows appear in the next `ui` pass; ask for one even
            // if the main window is minimized.
            ctx.send_viewport_cmd_to(
                egui::ViewportId::ROOT,
                egui::ViewportCommand::RequestPaintWhileHidden,
            );
        }
        for id in ready {
            self.open_window(ctx, &id);
        }
        let devices = &self.state.devices;
        let failures = &self.state.failure_details;
        let commands = &self.core.commands;
        // The summary sessions of the App reports of windows that close.
        let mut wb_orphans = Vec::new();
        self.windows.retain(|id, w| {
            let device = devices.iter().find(|d| d.id == *id);
            let keep = !w.is_closed() && device.is_some();
            if let Some(d) = device
                && keep
                && w.update_device(d, failures.get(id))
            {
                ctx.request_repaint_of(w.viewport());
            }
            if !keep {
                // The notes' last change (a gone core is reported
                // elsewhere).
                for command in w.flush_notes() {
                    let _ = commands.send(command);
                }
                if device.is_some() {
                    w.flush_ui_state();
                } else {
                    // The device is gone (deleted): its file went with it,
                    // and a waiting change mustn't bring it back.
                    w.discard_ui_state();
                }
                // Their reports' summary sessions: closed now, or on the
                // first answer when the id hasn't come yet.
                let (closes, orphans) = w.abandon_workbench();
                for command in closes {
                    let _ = commands.send(command);
                }
                wb_orphans.extend(orphans);
                // A gone core is reported elsewhere.
                let _ = commands.send(Command::CloseStream(id.clone()));
                // Ends the window's logcat and shell sessions.
                let _ = commands.send(Command::Tool {
                    id: id.clone(),
                    cmd: ToolCommand::CloseAll,
                });
            }
            keep
        });
        for request in wb_orphans {
            self.workbenches.adopt_orphan(request);
        }
    }

    /// Opens the Shortcuts window, or brings it forward if it is open.
    fn open_shortcuts(&mut self, ctx: &egui::Context) {
        self.shortcuts_open = true;
        // The window is declared in the next `ui` pass of the main window;
        // ask for one even if it is minimized.
        ctx.send_viewport_cmd_to(
            egui::ViewportId::ROOT,
            egui::ViewportCommand::RequestPaintWhileHidden,
        );
        ctx.send_viewport_cmd_to(shortcuts::viewport(), egui::ViewportCommand::Focus);
    }

    /// Declares the open windows; every `ui` pass must, or they close.
    fn show_windows(&mut self, ctx: &egui::Context) {
        for w in self.windows.values() {
            w.show(ctx, self.core.commands.clone());
        }
        self.workbenches.show(ctx, &self.core.commands);
        if self.shortcuts_open && shortcuts::show_window(ctx) {
            self.shortcuts_open = false;
        }
    }

    fn request_quit(&mut self, ctx: &egui::Context) {
        // Unsaved items of an open workspace are asked about first
        // (counted now).
        let stopping = self.state.quit.is_stopping() || self.state.quit.is_ready();
        let windows = &self.windows;
        // A database save that is writing ends first (the app it stopped,
        // the files it replaces).
        let writes = || {
            windows
                .iter()
                .filter_map(|(device, w)| {
                    let (device_name, path) = w.db_write_at()?;
                    Some(EditRow {
                        device: device.clone(),
                        device_name,
                        path,
                    })
                })
                .collect()
        };
        if !self.quit_gate.allows_writes(stopping, writes) {
            self.library_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            return;
        }
        let edits = || {
            windows
                .iter()
                .filter_map(|(device, w)| {
                    let (device_name, path) = w.unsaved_edit_at()?;
                    Some(EditRow {
                        device: device.clone(),
                        device_name,
                        path,
                    })
                })
                .collect()
        };
        if !self.quit_gate.allows_edits(stopping, edits) {
            self.library_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            return;
        }
        let workbenches = &self.workbenches;
        if !self
            .quit_gate
            .allows_smali(stopping, || workbenches.unsaved_smali())
        {
            self.library_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            return;
        }
        let probe = self.core.unsaved_probe();
        let links = &self.state.links;
        if !self
            .quit_gate
            .allows(stopping, || unsaved_rows(|d| probe.counts(d), links))
        {
            self.library_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            return;
        }
        let mut notes = vec![];
        for w in self.windows.values() {
            w.flush_ui_state();
            notes.extend(w.flush_notes());
        }
        for command in notes {
            self.send(command);
        }
        let now = ctx.input(|i| i.time);
        if self.state.quit.request(now) {
            // The workbench folders go with their windows.
            for command in self.workbenches.close_all() {
                self.send(command);
            }
            self.send(Command::Quit);
        }
        if self.state.quit.is_ready() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Hands the saves that ended to the quit prompt; the quit goes on once
    /// they are all done.
    fn feed_quit_prompt(&mut self, ctx: &egui::Context) {
        let saves = std::mem::take(&mut self.state.workspace_saves);
        if saves.is_empty() || self.quit_gate.prompt.is_none() {
            return;
        }
        ctx.request_repaint_of(egui::ViewportId::ROOT);
        if self.quit_gate.feed(&saves) {
            self.request_quit(ctx);
        }
    }

    /// The saves of "Save and quit" for unsaved edits: the quit goes on
    /// once each window's file is saved.
    fn feed_edits_prompt(&mut self, ctx: &egui::Context) {
        if self
            .quit_gate
            .edits
            .as_ref()
            .is_none_or(|e| e.waiting.is_empty())
        {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(100));
        let windows = &self.windows;
        let status = |d: &str| windows.get(d).map_or(EditSave::Clean, |w| w.edit_save());
        if self.quit_gate.feed_edits(status) {
            self.request_quit(ctx);
        }
    }

    /// The database saves the quit waits for: it goes on once each ended
    /// (a window that closed has nothing writing any more).
    fn feed_writes(&mut self, ctx: &egui::Context) {
        if self.quit_gate.writes.is_none() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(100));
        let windows = &self.windows;
        let writing = |d: &str| windows.get(d).is_some_and(|w| w.db_write_at().is_some());
        if self.quit_gate.feed_writes(writing) {
            self.request_quit(ctx);
        }
    }

    /// The quit's wait for database saves that are writing.
    fn show_writes_quit_prompt(&mut self, ctx: &egui::Context) {
        let Some(rows) = &self.quit_gate.writes else {
            return;
        };
        let mut cancel = false;
        let modal = Modal::new(Id::unique("viewer-writes-quit")).show(ctx, |ui| {
            cancel = writes_quit_body(ui, rows);
        });
        if cancel || modal.should_close() {
            self.quit_gate.cancel_writes();
        }
    }

    /// The quit prompt about unsaved edits in the device windows.
    fn show_edits_quit_prompt(&mut self, ctx: &egui::Context) {
        let Some(prompt) = &self.quit_gate.edits else {
            return;
        };
        let mut choice = None;
        let modal = Modal::new(Id::unique("viewer-edits-quit")).show(ctx, |ui| {
            choice = edits_quit_body(ui, prompt);
        });
        if choice.is_none() && modal.should_close() && prompt.waiting.is_empty() {
            choice = Some(PromptChoice::Cancel);
        }
        let Some(choice) = choice else {
            return;
        };
        let mut out = vec![];
        let windows = &self.windows;
        // Only the file each row named is written.
        let save = |r: &EditRow| windows.get(&r.device)?.save_edit_now(&r.path);
        let proceed = self.quit_gate.choose_edits(choice, save, &mut out);
        for command in out {
            self.send(command);
        }
        if proceed {
            self.request_quit(ctx);
        }
    }

    /// The quit prompt about the workbench windows' unsaved smali edits.
    fn show_smali_quit_prompt(&mut self, ctx: &egui::Context) {
        let Some(rows) = &self.quit_gate.smali else {
            return;
        };
        let mut choice = None;
        let modal = Modal::new(Id::unique("wb-smali-quit")).show(ctx, |ui| {
            choice = crate::panels::patch::smali_prompt_body(ui, rows, "Quit without saving");
        });
        if choice.is_none() && modal.should_close() {
            choice = Some(PromptChoice::Cancel);
        }
        let Some(choice) = choice else {
            return;
        };
        if self.quit_gate.choose_smali(choice) {
            self.request_quit(ctx);
        }
    }

    /// The quit prompt about the workspaces' unsaved flows.
    fn show_quit_prompt(&mut self, ctx: &egui::Context) {
        let Some(prompt) = &self.quit_gate.prompt else {
            return;
        };
        let Some(choice) = workspace::quit_prompt_ui(ctx, prompt) else {
            return;
        };
        let mut out = vec![];
        let proceed = self.quit_gate.choose(choice, &mut out);
        for command in out {
            self.send(command);
        }
        if proceed {
            self.request_quit(ctx);
        }
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) || self.state.quit.is_ready() {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        match on_library_close(self.windows.len() + self.workbenches.len()) {
            // The device windows keep running; Library (⌘L) shows it again.
            CloseAction::Hide => {
                self.library_hidden = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            // Keep the window until the devices are handled.
            CloseAction::Quit => self.request_quit(ctx),
        }
    }

    /// Shows the library again once its last device window is gone.
    fn reveal_library_if_alone(&mut self, ctx: &egui::Context) {
        let open = self.windows.len() + self.workbenches.len();
        if show_library_again(self.library_hidden, open) {
            self.library_hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }

    fn apply(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::Send(command) => {
                // Stop, Restart or Delete of a device whose viewer has
                // unsaved edits: its window asks first, and sends it after.
                if let Some(id) = edits_device(&command)
                    && let Some(w) = self.windows.get(id)
                    && w.hold_for_edits(&command)
                {
                    let viewport = crate::device_window::viewport_for(id);
                    ctx.send_viewport_cmd_to(viewport, egui::ViewportCommand::Focus);
                    ctx.request_repaint_of(viewport);
                    return;
                }
                if let Command::StartDevice { id, .. } = &command {
                    self.open_when_running.insert(id.clone());
                }
                // A clone copies the view settings from disk: write the
                // source window's waiting change first.
                if let Command::CloneDevice { id, .. } = &command
                    && let Some(w) = self.windows.get(id)
                {
                    w.flush_ui_state();
                }
                self.send(command);
            }
            Action::OpenDevice(id) => self.open_window(ctx, &id),
            Action::Dialog(d) => {
                for command in dialog_commands(&d) {
                    self.send(command);
                }
                if matches!(*d, Dialog::Settings(_)) {
                    // Counted again: the answer replaces it.
                    self.state.file_backups = None;
                }
                self.dialog = Some(*d);
            }
            Action::RefreshComponents => {
                self.state.begin_refresh();
                self.send(Command::RefreshComponents);
            }
            Action::StartInstall => {
                for path in self.state.begin_install() {
                    self.send(Command::InstallComponent(path));
                }
            }
            Action::CancelInstalls => {
                let paths: Vec<String> = self.state.installing.iter().cloned().collect();
                for path in paths {
                    self.send(Command::CancelInstall(path));
                }
            }
            Action::OpenWizard => self.wizard = Some(WizardState::new()),
            Action::CheckAccel => {
                self.state.begin_accel_check();
                self.send(Command::CheckAccel);
            }
            Action::ShowShortcuts => self.open_shortcuts(ctx),
            Action::SaveSettings(settings) => self.send(Command::UpdateSettings(settings)),
            Action::Quit => self.request_quit(ctx),
            Action::QuitAnyway => {
                self.state.quit.force();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Action::CertExport(export) => self.run_cert_export(export),
            Action::OpenCertificates(back) => {
                self.send(Command::Certs(CertCommand::List));
                let seen = self.state.cert_note.as_ref().map_or(0, |n| n.seq);
                let mut certs = CertsSettings::new(seen);
                certs.back = back;
                self.dialog = Some(Dialog::Certificates(Box::new(certs)));
            }
            Action::OpenWizardWith(preset) => {
                let images = self.state.view.as_ref().map_or(&[][..], |v| &v.images[..]);
                self.wizard = Some(WizardState::from_preset(&preset, images));
            }
            Action::ReopenWorkspace(id) => {
                if let Some(seq) = self.state.begin_reopen(id.clone()) {
                    self.send(Command::Workspace(WorkspaceCommand::Plan {
                        id,
                        target: None,
                        seq,
                    }));
                }
            }
            Action::ImportWorkspace => {
                if let Some(command) =
                    pickers::pick_workspace_import().and_then(pickers::import_command)
                {
                    self.send(command);
                }
            }
            Action::ExportWorkspace(id) => {
                let name = self
                    .state
                    .workspaces
                    .iter()
                    .find(|w| w.id == id)
                    .map_or("", |w| w.name.as_str());
                self.state.export = Some(ExportDialog::new(&id, name));
                self.send(Command::Workspace(WorkspaceCommand::ExportPreview(id)));
            }
            Action::ChooseExportFile => self.run_workspace_export(),
            Action::OpenWorkbenchFile => {
                if let Some(path) = pickers::pick_workbench_apk() {
                    let command = crate::workbench::open_workbench(
                        &mut self.workbenches,
                        aemu_core::WorkbenchSource::File(path),
                    );
                    self.send(command);
                    // The window is declared in the next `ui` pass.
                    ctx.request_repaint_of(egui::ViewportId::ROOT);
                }
            }
            Action::RevealWorkspace(id) => {
                // Only a real workspace id names a folder (never a path).
                if let Some(id) = aemu_core::WorkspaceId::parse(&id) {
                    aemu_platform::reveal_in_file_manager(&self.workspaces_dir.join(id.as_str()));
                }
            }
        }
    }

    /// Asks where to write a certificate export (a native save dialog),
    /// then sends it; an existing file is refused (exports are new files).
    fn run_cert_export(&mut self, export: CertExport) {
        let (title, filter, ext) = certs_settings::export_picker(&export);
        let chosen = rfd::FileDialog::new()
            .set_title(title)
            .add_filter(filter, &[ext])
            .set_file_name(certs_settings::export_file_name(export.name(), ext))
            .save_file();
        let Some(dest) = chosen else {
            return;
        };
        if std::fs::symlink_metadata(&dest).is_ok() {
            if let Some(Dialog::Certificates(s)) = &mut self.dialog {
                s.refuse(certs_settings::EXPORT_EXISTS);
            }
            return;
        }
        self.send(certs_settings::export_command(export, dest));
    }

    /// Asks where to write the export dialog's file (a native save dialog,
    /// a new file only), then starts the export in the core.
    fn run_workspace_export(&mut self) {
        let Some(dialog) = &mut self.state.export else {
            return;
        };
        let Some(path) = pickers::pick_workspace_export(&dialog.file_name()) else {
            return;
        };
        let command = match pickers::export_dest(path) {
            Ok(dest) => dialog.start(dest),
            Err(refusal) => {
                dialog.refuse(refusal);
                None
            }
        };
        if let Some(command) = command {
            self.send(command);
        }
    }

    fn show_messages(&mut self, ui: &mut Ui) {
        let mut dismiss = None;
        for (i, m) in self.state.messages.iter().enumerate() {
            ui.push_id(i, |ui| {
                if widgets::banner(ui, m) {
                    dismiss = Some(i);
                }
            });
            ui.add_space(6.0);
        }
        if let Some(i) = dismiss {
            self.state.messages.remove(i);
        }
    }

    fn show_footer(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            let version = format!("v{}", aemu_platform::app_version());
            if ui
                .link(RichText::new(version).small())
                .on_hover_text("About AndroidEmulator")
                .clicked()
            {
                actions.push(Action::dialog(Dialog::About));
            }
            if ui.link("Components").clicked() {
                actions.push(Action::dialog(Dialog::Components));
            }
            if ui.link("Settings").clicked() {
                let settings = self.state.settings.clone().unwrap_or_default();
                actions.push(Action::dialog(Dialog::Settings(Box::new(
                    SettingsDraft::from_settings(&settings),
                ))));
            }
            if ui
                .link("Certificates")
                .on_hover_text("The proxy's certificate identities")
                .clicked()
            {
                actions.push(Action::OpenCertificates(None));
            }
            if ui
                .link("Open APK in workbench…")
                .on_hover_text("Look at an APK file's entries, manifest, resources and strings")
                .clicked()
            {
                actions.push(Action::OpenWorkbenchFile);
            }
            if self.memory_keystore {
                let p = theme::palette_of(ui);
                ui.label(RichText::new("Test key store").small().color(p.warn_text))
                    .on_hover_text(certs_settings::TEST_KEYSTORE_BANNER);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let tools = ui
                    .link("Use with my tools")
                    .on_hover_text("Copy the line that points your own adb at this app's server");
                if tools.clicked() {
                    self.state.begin_tools_copy();
                    actions.push(Action::Send(Command::CopyToolsEnv));
                }
                if ui
                    .link("Shortcuts")
                    .on_hover_text("Show the keyboard shortcuts")
                    .clicked()
                {
                    actions.push(Action::ShowShortcuts);
                }
                if let Some(line) = &self.state.tools_line {
                    let mut open = true;
                    tools_popup(&tools, line, &mut open);
                    if !open {
                        self.state.tools_line = None;
                    }
                }
            });
        });
    }

    fn show_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(mut dialog) = self.dialog.take() else {
            return;
        };
        let empty = ComponentsView::default();
        let components = ComponentsDialogView {
            view: self.state.view.as_ref().unwrap_or(&empty),
            progress: &self.state.progress,
            installing: &self.state.installing,
            devices_active: self.state.devices.iter().any(|d| is_active(&d.state)),
        };
        let restart_required = self.state.restart_required;
        let certs = CertsData {
            identities: &self.state.identities,
            note: self.state.cert_note.as_ref(),
            memory_keystore: self.memory_keystore,
        };
        if !dialogs::show(
            ctx,
            &mut dialog,
            &components,
            &certs,
            restart_required,
            self.state.file_backups,
            &self.state.mcp,
            &self.state.devices,
            actions,
        ) {
            self.dialog = Some(dialog);
        } else {
            self.dialog = dialogs::after_close(dialog, self.state.settings.as_ref());
        }
    }

    /// The reopen dialog, while there is one. Escape or a click outside
    /// closes it, except while its steps run.
    fn show_reopen(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(dialog) = &mut self.state.reopen else {
            return;
        };
        let response = Modal::new(Id::unique("reopen-workspace")).show(ctx, |ui| {
            dialog.show(ui, actions);
        });
        if dialog.is_closed() || (response.should_close() && dialog.may_close()) {
            self.state.reopen = None;
        }
    }

    /// The export dialog, while there is one; Escape or a click outside
    /// closes it (an export that runs goes on).
    fn show_export(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(dialog) = &mut self.state.export else {
            return;
        };
        let response = Modal::new(Id::unique("export-workspace")).show(ctx, |ui| {
            dialog.show(ui, actions);
        });
        if dialog.is_closed() || response.should_close() {
            self.state.export = None;
        }
    }

    /// What the last import made and left out, until closed.
    fn show_import_report(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(dialog) = &mut self.state.import_report else {
            return;
        };
        let response = Modal::new(Id::unique("import-report")).show(ctx, |ui| {
            dialog.show(ui, actions);
        });
        if dialog.is_closed() || response.should_close() {
            self.state.import_report = None;
        }
    }

    fn show_wizard(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(mut w) = self.wizard.take() else {
            return;
        };
        let empty = ComponentsView::default();
        let view = self.state.view.as_ref().unwrap_or(&empty);
        // The license on screen needs its reading time, like on first run.
        let needs_license = w.step == wizard::WizardStep::Confirm
            && w.image.as_ref().is_some_and(|i| !i.installed)
            && w.installing().is_none();
        let now = ctx.input(|i| i.time);
        let first = view.licenses_pending.first().map(|l| l.id.clone());
        let license_armed = match first {
            Some(id) if needs_license => {
                let armed = self.state.license_armed(&id, now);
                if !armed {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
                armed
            }
            _ => false,
        };
        let view = self.state.view.as_ref().unwrap_or(&empty);
        let v = WizardView {
            view,
            progress: &self.state.progress,
            license_armed,
            host_abi: Host::current().image_abi(),
        };
        if !wizard::show(ctx, &mut w, &v, &mut self.state.messages, actions) {
            self.wizard = Some(w);
        }
    }

    fn show_quit_overlay(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        if !self.state.quit.is_stopping() {
            return;
        }
        // Wake up to show the "Quit anyway" button when its time comes.
        ctx.request_repaint_after(Duration::from_millis(250));
        let now = ctx.input(|i| i.time);
        let can_force = self.state.quit.can_force(now);
        Modal::new(Id::unique("quitting")).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Stopping devices…");
            });
            if can_force {
                widgets::muted(ui, "This is taking longer than expected.");
                if ui.button("Quit anyway").clicked() {
                    actions.push(Action::QuitAnyway);
                }
            }
        });
    }
}

/// The popup under "Use with my tools": the copied line and what to do with it.
fn tools_popup(anchor: &egui::Response, line: &str, open: &mut bool) {
    egui::Popup::from_response(anchor)
        .open_bool(open)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .width(380.0)
        .show(|ui| {
            ui.label(RichText::new("Copied to the clipboard").strong());
            ui.add(
                egui::Label::new(RichText::new(line).monospace())
                    .wrap()
                    .selectable(true),
            );
            widgets::muted(
                ui,
                "Paste it in a terminal, then adb, Frida and other tools see this app's devices.",
            );
            ui.horizontal(|ui| {
                if ui.button("Copy again").clicked() {
                    ui.ctx().copy_text(line.to_string());
                }
                if ui.button("Close").clicked() {
                    ui.close();
                }
            });
        });
}

/// ⌘/ was pressed and no text field wants the keys. A clicked link or button
/// may keep the focus; that must not block the shortcut.
fn wants_shortcuts_window(ctx: &egui::Context) -> bool {
    !ctx.text_edit_focused() && ctx.input(shortcuts::matched) == Some(ShortcutAction::ShowShortcuts)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// The library banner for a tool update whose device window isn't open:
/// failures (of a command, or the device's own) and saved or installed
/// files. A tab's own failure (its list, log or shell) only means something
/// in that tab, so it is dropped with the window, like streamed output.
pub fn banner_for(update: &ToolUpdate) -> Option<Message> {
    match update {
        ToolUpdate::Failed(e) | ToolUpdate::UnpinFailed { error: e, .. } => {
            Some(Message::error(e.clone()))
        }
        ToolUpdate::Saved { what, path } => Some(Message::info(saved_text(what, path))),
        ToolUpdate::Installed { file_name } => {
            Some(Message::info(format!("Installed {file_name}")))
        }
        ToolUpdate::Note(text) => Some(Message::info(text.clone())),
        _ => None,
    }
}

/// What closing the library window does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    /// Hide it; the device windows keep running.
    Hide,
    /// Quit the app (asking about running devices first).
    Quit,
}

/// Closing the library while device windows are open only hides it; with
/// none open it quits as before.
pub fn on_library_close(device_windows_open: usize) -> CloseAction {
    if device_windows_open > 0 {
        CloseAction::Hide
    } else {
        CloseAction::Quit
    }
}

/// A hidden library comes back once no device window is left, so the app
/// never runs without a visible window.
pub fn show_library_again(hidden: bool, device_windows_open: usize) -> bool {
    hidden && device_windows_open == 0
}

impl eframe::App for App {
    /// Runs before every `ui` pass and also while the main window is
    /// minimized or covered (when `ui` doesn't run), so core events and
    /// frames keep flowing to the device windows.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);
        self.feed_writes(ctx);
        self.feed_edits_prompt(ctx);
        self.feed_quit_prompt(ctx);
        self.handle_close_request(ctx);
        self.sync_windows(ctx);
        self.reveal_library_if_alone(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = vec![];
        // ⌘/ opens the Shortcuts window from the main window too.
        if wants_shortcuts_window(&ctx) {
            actions.push(Action::ShowShortcuts);
        }

        let p = theme::palette_of(ui);
        Panel::bottom("footer")
            .frame(
                Frame::new()
                    .fill(p.sidebar)
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ui, |ui| self.show_footer(ui, &mut actions));

        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(20, 8)),
            )
            .show(ui, |ui| {
                self.show_messages(ui);
                let state = &mut self.state;
                if state.view.is_none() {
                    ui.add_space(48.0);
                    ui.vertical_centered(|ui| ui.spinner());
                } else if state.needs_first_run() {
                    let emulator_installed = state.emulator_installed();
                    let now = ui.ctx().input(|i| i.time);
                    let pending = state
                        .view
                        .as_ref()
                        .and_then(|v| v.licenses_pending.first())
                        .map(|l| l.id.clone());
                    let license_armed = match pending {
                        Some(id) => {
                            let armed = state.license_armed(&id, now);
                            if !armed {
                                // Enable the button without waiting for input.
                                ui.ctx().request_repaint_after(Duration::from_millis(100));
                            }
                            armed
                        }
                        None => false,
                    };
                    if let Some(view) = &state.view {
                        first_run::show(
                            ui,
                            &FirstRunView {
                                view,
                                refresh: state.refresh,
                                license_armed,
                                accel: &state.accel,
                                emulator_installed,
                                progress: &state.progress,
                                installing: &state.installing,
                                install_failed: state.install_failed,
                            },
                            &mut actions,
                        );
                    }
                } else {
                    library::show(
                        ui,
                        LibraryView {
                            devices: &state.devices,
                            devices_loaded: state.devices_loaded,
                            accel: &state.accel,
                            emulator_installed: state.emulator_installed(),
                            now_unix: now_unix(),
                            snapshot_names: &mut self.snapshot_names,
                            workspaces: &state.workspaces,
                        },
                        &mut actions,
                    );
                }
            });

        self.show_dialog(&ctx, &mut actions);
        self.show_reopen(&ctx, &mut actions);
        self.show_export(&ctx, &mut actions);
        self.show_import_report(&ctx, &mut actions);
        self.show_wizard(&ctx, &mut actions);
        self.show_quit_overlay(&ctx, &mut actions);
        self.show_writes_quit_prompt(&ctx);
        self.show_edits_quit_prompt(&ctx);
        self.show_smali_quit_prompt(&ctx);
        self.show_quit_prompt(&ctx);
        for action in actions {
            self.apply(&ctx, action);
        }
        // A private key dialog that is gone (also by Escape or a click
        // outside the Certificates dialog) leaves no password field state.
        let certs = match &self.dialog {
            Some(Dialog::Certificates(s)) => Some(&**s),
            _ => None,
        };
        certs_settings::sweep_password_state(&ctx, certs);
        self.show_windows(&ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links() -> BTreeMap<String, workspace::WorkspaceLink> {
        ["a", "b"]
            .into_iter()
            .map(|d| {
                (
                    d.to_owned(),
                    workspace::WorkspaceLink {
                        id: format!("{d}123456789abcdef"),
                        name: format!("Workspace {d}"),
                    },
                )
            })
            .collect()
    }

    fn unsaved(flows: usize) -> Option<aemu_core::UnsavedCounts> {
        Some(aemu_core::UnsavedCounts {
            flows,
            ..Default::default()
        })
    }

    fn saved(device: &str, report: aemu_core::SaveReport) -> Event {
        Event::WorkspaceSaved {
            device: device.into(),
            report,
        }
    }

    #[test]
    fn quit_rows_fail_closed_when_a_count_fails() {
        let rows = unsaved_rows(|d| if d == "a" { None } else { unsaved(0) }, &links());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].counts, None, "a's count failed");
        assert_eq!(rows[1].counts, unsaved(0));
        let p = QuitPrompt::new(rows).expect("a is asked about");
        assert_eq!(p.rows.len(), 1);
    }

    #[test]
    fn a_trace_with_no_flows_asks_at_quit() {
        let trace = || {
            Some(aemu_core::UnsavedCounts {
                traces: 1,
                ..Default::default()
            })
        };
        let mut gate = QuitGate::default();
        assert!(!gate.allows(false, || unsaved_rows(|_| trace(), &links())));
        assert!(gate.prompt.is_some());
    }

    #[test]
    fn quit_waits_for_the_prompt_and_every_clean_save() {
        let links = links();
        // Nothing unsaved: the quit goes on, and the count ran once.
        let mut gate = QuitGate::default();
        let calls = std::cell::Cell::new(0);
        let count = |_: &str| {
            calls.set(calls.get() + 1);
            unsaved(0)
        };
        assert!(gate.allows(false, || unsaved_rows(count, &links)));
        assert_eq!(calls.get(), 2);
        // A quit already stopping isn't asked about again.
        let mut gate = QuitGate::default();
        assert!(gate.allows(true, || panic!("not counted")));
        // Unsaved flows: held back until the choice.
        let mut gate = QuitGate::default();
        assert!(!gate.allows(false, || unsaved_rows(|_| unsaved(3), &links)));
        assert!(gate.prompt.is_some());
        assert!(
            !gate.allows(false, || panic!("asked once")),
            "a second quit waits"
        );
        assert!(!gate.choose(PromptChoice::Cancel, &mut vec![]));
        assert!(gate.prompt.is_none());
        // Save and quit: each workspace is saved; the quit waits for every
        // Save.
        assert!(!gate.allows(false, || unsaved_rows(|_| unsaved(3), &links)));
        let mut out = vec![];
        assert!(!gate.choose(PromptChoice::Save, &mut out));
        assert_eq!(out.len(), 2);
        assert!(!gate.feed(&[]));
        assert!(!gate.feed(&[saved("a", Default::default())]));
        assert!(gate.feed(&[saved("b", Default::default())]));
        assert!(gate.prompt.is_none());
        assert!(
            gate.allows(false, || panic!("checked once per quit")),
            "the quit goes on"
        );
        // A Save that leaves a flow streaming stops the quit until Quit
        // anyway.
        let mut gate = QuitGate::default();
        assert!(!gate.allows(false, || unsaved_rows(|_| unsaved(3), &links)));
        gate.choose(PromptChoice::Save, &mut vec![]);
        let streaming = aemu_core::SaveReport {
            flows_streaming: 1,
            ..Default::default()
        };
        assert!(!gate.feed(&[saved("a", streaming), saved("b", Default::default())]));
        assert!(gate.prompt.is_some(), "the prompt shows what stays unsaved");
        assert!(!gate.allows(false, || panic!("still asking")));
        assert!(
            gate.choose(PromptChoice::Discard, &mut vec![]),
            "Quit anyway"
        );
        assert!(gate.allows(false, || panic!("checked")));
    }

    fn edit_row() -> Vec<EditRow> {
        vec![EditRow {
            device: "a".into(),
            device_name: "Pixel 9".into(),
            path: "/sdcard/a.txt".into(),
        }]
    }

    /// Fix round 1 of Task 37: a workbench's unsaved smali edits are asked
    /// about at quit (Discard or Cancel), once per quit.
    #[test]
    fn quit_gate_asks_about_unsaved_smali() {
        let mut gate = QuitGate::default();
        assert!(gate.allows_smali(false, Vec::new));
        let rows = || vec!["Lcom/a/B; in Workbench: com.a".to_owned()];
        assert!(!gate.allows_smali(false, rows));
        assert!(!gate.allows_smali(false, || panic!("asked once")));
        // Cancel: no quit, and the next quit asks again.
        assert!(!gate.choose_smali(PromptChoice::Cancel));
        assert!(gate.smali.is_none());
        assert!(!gate.allows_smali(false, rows));
        // Discard: the quit goes on and doesn't ask again.
        assert!(gate.choose_smali(PromptChoice::Discard));
        assert!(gate.allows_smali(false, || panic!("discarded")));
        // A cancelled workspace prompt asks again next time.
        gate.step(PromptStep::Cancelled);
        assert!(!gate.allows_smali(false, rows));
        // Stopping: never asked.
        let mut gate = QuitGate::default();
        assert!(gate.allows_smali(true, || panic!("stopping")));
    }

    #[test]
    fn quit_gate_counts_unsaved_edit() {
        use crate::panels::viewer::save::EditSave;
        // Nothing edited: the quit goes on.
        let mut gate = QuitGate::default();
        assert!(gate.allows_edits(false, Vec::new));
        // An unsaved edit: asked first, once.
        let mut gate = QuitGate::default();
        assert!(!gate.allows_edits(false, edit_row));
        assert!(gate.edits.is_some());
        assert!(!gate.allows_edits(false, || panic!("asked once")));
        let t = crate::workspaces::testing::texts(&egui::Context::default(), |ui| {
            if let Some(p) = &gate.edits {
                edits_quit_body(ui, p);
            }
        });
        assert!(
            t.iter().any(|s| s == "a.txt on Pixel 9: /sdcard/a.txt"),
            "{t:?}"
        );
        // Cancel: no quit.
        assert!(!gate.choose_edits(PromptChoice::Cancel, |_| panic!("no save"), &mut vec![]));
        assert!(gate.edits.is_none());
        // Discard: the quit goes on (to the workspaces' question).
        assert!(!gate.allows_edits(false, edit_row));
        assert!(gate.choose_edits(PromptChoice::Discard, |_| panic!("no save"), &mut vec![]));
        assert!(gate.allows_edits(false, || panic!("checked")));
        // A quit already stopping isn't asked about.
        assert!(QuitGate::default().allows_edits(true, || panic!("not counted")));
        // Save: each file is saved; the quit waits for every save.
        let mut gate = QuitGate::default();
        gate.allows_edits(false, edit_row);
        let mut out = vec![];
        let save = |r: &EditRow| {
            Some(vec![Command::Tool {
                id: r.device.clone(),
                cmd: aemu_core::ToolCommand::CancelTransfer,
            }])
        };
        assert!(!gate.choose_edits(PromptChoice::Save, save, &mut out));
        assert_eq!(out.len(), 1);
        assert!(!gate.feed_edits(|_| EditSave::Saving));
        assert!(gate.feed_edits(|_| EditSave::Clean));
        assert!(gate.edits.is_none());
        // A save that fails stops the quit until Quit anyway or Cancel.
        let mut gate = QuitGate::default();
        gate.allows_edits(false, edit_row);
        gate.choose_edits(PromptChoice::Save, save, &mut vec![]);
        assert!(!gate.feed_edits(|_| EditSave::Failed));
        assert!(gate.edits.as_ref().is_some_and(|e| e.error.is_some()));
        assert!(gate.choose_edits(PromptChoice::Discard, |_| panic!("no save"), &mut vec![]));
        // The workspaces' prompt cancelled: the next quit asks again.
        let mut gate = QuitGate::default();
        gate.allows_edits(false, edit_row);
        gate.choose_edits(PromptChoice::Discard, |_| Some(vec![]), &mut vec![]);
        assert!(!gate.allows(false, || unsaved_rows(|_| unsaved(3), &links())));
        gate.choose(PromptChoice::Cancel, &mut vec![]);
        assert!(!gate.allows_edits(false, edit_row));
    }

    #[test]
    fn save_and_quit_never_writes_unnamed_file() {
        use crate::panels::viewer::save::EditSave;
        let mut gate = QuitGate::default();
        gate.allows_edits(false, edit_row);
        // The window's open file is no longer the one named: it writes
        // nothing, and the quit stops with a note.
        let mut named = vec![];
        let mut out = vec![];
        let save = |r: &EditRow| {
            named.push(r.path.clone());
            None
        };
        assert!(!gate.choose_edits(PromptChoice::Save, save, &mut out));
        assert_eq!(named, vec!["/sdcard/a.txt".to_owned()], "asked by path");
        assert!(out.is_empty(), "{out:?}");
        let e = gate.edits.as_ref().expect("still asking");
        assert!(e.waiting.is_empty());
        let note = e.error.as_deref().expect("a note");
        assert!(note.contains("a.txt on Pixel 9: /sdcard/a.txt"), "{note}");
        assert!(note.contains("Nothing was saved"), "{note}");
        assert!(!gate.feed_edits(|_| EditSave::Clean), "no quit by itself");
        // Quit anyway or Cancel.
        assert!(!gate.choose_edits(PromptChoice::Cancel, |_| panic!("no save"), &mut out));
    }

    #[test]
    fn quit_waits_for_a_database_save() {
        let writing = || {
            vec![EditRow {
                device: "a".into(),
                device_name: "Pixel 9".into(),
                path: "/data/data/com.x/databases/a.db".into(),
            }]
        };
        // No database save running: the quit goes on.
        let mut gate = QuitGate::default();
        assert!(gate.allows_writes(false, Vec::new));
        // One running: the quit waits for it, and says so.
        assert!(!gate.allows_writes(false, writing));
        assert!(!gate.allows_writes(false, || panic!("counted once")));
        let t = crate::workspaces::testing::texts(&egui::Context::default(), |ui| {
            if let Some(rows) = &gate.writes {
                writes_quit_body(ui, rows);
            }
        });
        assert!(
            t.iter()
                .any(|s| s == "a.db on Pixel 9: /data/data/com.x/databases/a.db"),
            "{t:?}"
        );
        assert!(t.iter().any(|s| s.contains("quits once")), "{t:?}");
        assert!(
            !t.iter().any(|s| s.contains("Quit")),
            "no quit in the middle of a write: {t:?}"
        );
        assert!(!gate.feed_writes(|_| true), "still writing");
        assert!(gate.feed_writes(|_| false), "written: the quit goes on");
        assert!(gate.writes.is_none());
        // Cancel: no quit, and the next quit waits again.
        let mut gate = QuitGate::default();
        gate.allows_writes(false, writing);
        gate.cancel_writes();
        assert!(!gate.feed_writes(|_| false), "nothing waits");
        assert!(!gate.allows_writes(false, writing));
        // A quit already stopping isn't held.
        assert!(QuitGate::default().allows_writes(true, || panic!("not counted")));
    }

    #[test]
    fn library_stop_and_delete_are_held_for_edits() {
        assert_eq!(edits_device(&Command::StopDevice("d".into())), Some("d"));
        assert_eq!(edits_device(&Command::DeleteDevice("d".into())), Some("d"));
        assert_eq!(edits_device(&Command::RestartDevice("d".into())), Some("d"));
        assert_eq!(edits_device(&Command::Screenshot("d".into())), None);
    }

    #[test]
    fn settings_opened_asks_for_backup_usage() {
        let settings = Dialog::Settings(Box::new(crate::dialogs::SettingsDraft::from_settings(
            &aemu_core::Settings::default(),
        )));
        assert!(matches!(
            dialog_commands(&settings).as_slice(),
            [Command::FileBackups(aemu_core::BackupsCommand::Usage)]
        ));
        assert!(dialog_commands(&Dialog::About).is_empty());
    }

    /// The file choice writes keys as files in the given folder. Only
    /// `put_new` and a read of that key are used, which never reach the
    /// OS keystore behind it (it is read only when a file is missing).
    #[test]
    fn file_keystore_keeps_keys_in_the_keys_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("keys");
        let store = make_keystore(KeyStoreChoice::File, &dir);
        assert!(!store.is_test());
        store.put_new("ca-1", b"key").unwrap();
        assert_eq!(std::fs::read(dir.join("ca-1.key")).unwrap(), b"key");
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"key");
        assert!(make_keystore(KeyStoreChoice::Memory, &dir).is_test() == cfg!(debug_assertions));
    }

    #[test]
    fn the_core_wakes_the_main_window_even_during_a_device_window_pass() {
        // Events are drained only in the main window's `logic`. A wake-up
        // that lands while a device window's pass runs must still repaint
        // the main window: otherwise the event is never read.
        let (by_wake, _) = woken_during_a_device_pass(None);
        assert_eq!(by_wake, vec![egui::ViewportId::ROOT]);
    }

    #[test]
    fn a_new_frame_wakes_its_device_window_and_the_main_window() {
        // The window fetches the frame itself, so a hidden main window
        // (repainted at most 10 times a second) doesn't slow it down; the
        // main window still drains the event queue.
        let (by_wake, device) = woken_during_a_device_pass(Some("d"));
        assert_eq!(by_wake, vec![device, egui::ViewportId::ROOT]);
        assert_ne!(device, egui::ViewportId::ROOT);
    }

    #[test]
    fn one_main_window_pass_drains_a_backlog_of_frames() {
        // Device windows read the frames between two main window passes,
        // so one `FrameReady` per frame piles up in the queue.
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..(EVENTS_PER_FRAME * 4) {
            tx.send(Event::FrameReady("d".into())).unwrap();
        }
        let (batch, more) = take_events(&rx, EVENTS_PER_FRAME);
        assert!(matches!(batch.as_slice(), [Event::FrameReady(id)] if id == "d"));
        assert_eq!(more, Ok(false));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn frames_are_merged_only_up_to_another_event() {
        let (tx, rx) = std::sync::mpsc::channel();
        for e in [
            Event::FrameReady("a".into()),
            Event::FrameReady("b".into()),
            Event::FrameReady("a".into()),
            Event::StreamEnded("a".into()),
            Event::FrameReady("a".into()),
            Event::FrameReady("a".into()),
        ] {
            tx.send(e).unwrap();
        }
        let (batch, _) = take_events(&rx, EVENTS_PER_FRAME);
        let names: Vec<String> = batch
            .iter()
            .map(|e| match e {
                Event::FrameReady(id) => format!("frame {id}"),
                Event::StreamEnded(id) => format!("end {id}"),
                _ => "other".into(),
            })
            .collect();
        assert_eq!(names, ["frame a", "frame b", "end a", "frame a"]);
    }

    /// The viewports `core_waker` asks to repaint for `frame_of`, called
    /// during the pass of device "d"'s window; and that window's viewport.
    fn woken_during_a_device_pass(
        frame_of: Option<&str>,
    ) -> (Vec<egui::ViewportId>, egui::ViewportId) {
        let ctx = egui::Context::default();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let seen = asked.clone();
        ctx.set_repaint_observer(move |info| seen.lock().unwrap().push(info.viewport_id));
        let wake = core_waker(ctx.clone());
        let device = crate::device_window::viewport_for("d");
        let mut input = egui::RawInput {
            viewport_id: device,
            ..Default::default()
        };
        input.viewports.insert(device, Default::default());
        let mut by_wake = vec![];
        let mut output = ctx.run_pass(input, |_| {
            asked.lock().unwrap().clear();
            wake(frame_of);
            by_wake = std::mem::take(&mut *asked.lock().unwrap());
        });
        output.textures_delta.clear();
        (by_wake, device)
    }

    #[test]
    fn closing_the_library_hides_it_while_device_windows_are_open() {
        assert_eq!(on_library_close(0), CloseAction::Quit);
        assert_eq!(on_library_close(1), CloseAction::Hide);
        assert_eq!(on_library_close(3), CloseAction::Hide);
    }

    #[test]
    fn a_hidden_library_comes_back_with_the_last_device_window() {
        assert!(show_library_again(true, 0));
        assert!(
            !show_library_again(true, 1),
            "a device window is still open"
        );
        assert!(!show_library_again(false, 0), "it is not hidden");
    }

    #[test]
    fn tool_updates_without_a_window_become_banners() {
        use crate::widgets::MessageKind;
        let failed = ToolUpdate::Failed(aemu_core::UserError {
            title: "Couldn't install".into(),
            next_step: "Try again.".into(),
            details: String::new(),
        });
        let m = banner_for(&failed).expect("a banner");
        assert_eq!(m.kind, MessageKind::Error);
        assert_eq!(m.title, "Couldn't install");
        let saved = ToolUpdate::Saved {
            what: "APK".into(),
            path: std::path::PathBuf::from("/tmp/a.apk"),
        };
        let m = banner_for(&saved).expect("a banner");
        assert_eq!(
            (m.kind, m.title.as_str()),
            (MessageKind::Info, "APK saved to /tmp/a.apk")
        );
        let installed = ToolUpdate::Installed {
            file_name: "a.apk".into(),
        };
        assert_eq!(
            banner_for(&installed).map(|m| m.title),
            Some("Installed a.apk".to_string())
        );
        let note = ToolUpdate::Note(aemu_core::CHROME_FIX_RESTART.into());
        assert_eq!(
            banner_for(&note).map(|m| (m.kind, m.title)),
            Some((MessageKind::Info, aemu_core::CHROME_FIX_RESTART.to_string()))
        );
        let err = || aemu_core::UserError {
            title: "Couldn't".into(),
            next_step: String::new(),
            details: String::new(),
        };
        // A tab's own failure only means something in its tab: with the
        // window closed, it is dropped.
        for update in [
            ToolUpdate::AppsFailed(err()),
            ToolUpdate::LogcatFailed(err()),
            ToolUpdate::ProcessesFailed(err()),
            ToolUpdate::ShellFailed {
                session: aemu_core::ShellId(0),
                request: 1,
                error: err(),
            },
            ToolUpdate::FilesFailed {
                path: "/sdcard".into(),
                error: err(),
            },
        ] {
            assert!(banner_for(&update).is_none(), "{update:?}");
        }
        assert!(banner_for(&ToolUpdate::Logcat(vec![])).is_none());
        assert!(banner_for(&ToolUpdate::Done("x".into())).is_none());
        assert!(banner_for(&ToolUpdate::Apps(vec![])).is_none());
    }

    fn pass(ctx: &egui::Context, events: Vec<egui::Event>, ui: impl FnMut(&mut Ui)) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(400.0, 300.0),
            )),
            events,
            ..Default::default()
        };
        ctx.run_ui(input, ui).textures_delta.clear();
    }

    fn slash() -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key: egui::Key::Slash,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        }]
    }

    #[test]
    fn shortcuts_key_works_after_a_link_kept_the_focus() {
        let ctx = egui::Context::default();
        pass(&ctx, vec![], |ui| {
            ui.link("Shortcuts").request_focus();
        });
        pass(&ctx, vec![], |ui| {
            let _ = ui.link("Shortcuts");
        });
        assert!(ctx.memory(|m| m.focused()).is_some(), "the link has focus");
        let mut got = false;
        pass(&ctx, slash(), |ui| {
            let _ = ui.link("Shortcuts");
            got = wants_shortcuts_window(ui.ctx());
        });
        assert!(got);
    }

    #[test]
    fn shortcuts_key_leaves_a_text_field_alone() {
        let ctx = egui::Context::default();
        let mut text = String::new();
        pass(&ctx, vec![], |ui| {
            ui.text_edit_singleline(&mut text).request_focus();
        });
        let mut got = true;
        pass(&ctx, slash(), |ui| {
            ui.text_edit_singleline(&mut text);
            got = wants_shortcuts_window(ui.ctx());
        });
        assert!(!got);
    }
}
