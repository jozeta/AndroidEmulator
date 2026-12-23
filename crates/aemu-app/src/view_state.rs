//! What the window knows, folded from core events. No egui in here, so the
//! rules (refresh result, quit, accel check, installs) are unit-tested.

use crate::certs_settings::CertNote;
use crate::export_dialog::{ExportDialog, ImportReportDialog};
use crate::first_run::Progress;
use crate::panels::certs::DeviceCertView;
use crate::panels::traffic::ProxyStatus;
use crate::panels::workspace::WorkspaceLink;
use crate::reopen_dialog::ReopenDialog;
use crate::widgets::{Message, truncate};
use aemu_core::{
    AccelStatus, CertStatus, ComponentEvent, ComponentsView, DeviceSummary, Event, HostIsolation,
    IdentityView, RunState, Settings, ToolUpdate, TrustStore, UserError, sanitize_line,
};
use std::collections::{BTreeMap, BTreeSet};

/// Banners kept at once; older ones are dropped.
const MAX_MESSAGES: usize = 4;
/// Seconds a license must be on screen before it can be accepted.
pub const LICENSE_ARM_AFTER: f64 = 1.0;
/// Seconds after which a stuck quit offers "Quit anyway".
pub const FORCE_QUIT_AFTER: f64 = 15.0;
/// Patch answers kept until the workbench takes them.
pub const MAX_PATCH_EVENTS: usize = 64;

/// Whether the component list from Google has arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    Loading,
    Done,
    Failed,
}

/// The hardware acceleration check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccelState {
    /// Not checked yet (the check needs the emulator).
    Unknown,
    Checking,
    Known(AccelStatus),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum QuitPhase {
    Running,
    /// `Command::Quit` is sent at this time; waiting for `QuitReady`.
    Stopping {
        since: f64,
    },
    Ready,
}

/// The quit sequence: ask the core, wait, close. If the core is gone
/// nothing will answer, so that counts as done.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Quit {
    pub phase: QuitPhase,
    pub core_gone: bool,
}

impl Quit {
    pub fn new() -> Quit {
        Quit {
            phase: QuitPhase::Running,
            core_gone: false,
        }
    }

    /// The user wants to quit. Returns true if `Command::Quit` must be sent.
    pub fn request(&mut self, now: f64) -> bool {
        match self.phase {
            QuitPhase::Running if self.core_gone => {
                self.phase = QuitPhase::Ready;
                false
            }
            QuitPhase::Running => {
                self.phase = QuitPhase::Stopping { since: now };
                true
            }
            _ => false,
        }
    }

    pub fn core_ready(&mut self) {
        self.phase = QuitPhase::Ready;
    }

    /// The core's event channel closed.
    pub fn core_disconnected(&mut self) {
        self.core_gone = true;
        if matches!(self.phase, QuitPhase::Stopping { .. }) {
            self.phase = QuitPhase::Ready;
        }
    }

    /// Stopping for long enough that "Quit anyway" is offered.
    pub fn can_force(&self, now: f64) -> bool {
        matches!(self.phase, QuitPhase::Stopping { since } if now - since >= FORCE_QUIT_AFTER)
    }

    pub fn force(&mut self) {
        self.phase = QuitPhase::Ready;
    }

    pub fn is_stopping(&self) -> bool {
        matches!(self.phase, QuitPhase::Stopping { .. })
    }

    pub fn is_ready(&self) -> bool {
        self.phase == QuitPhase::Ready
    }
}

/// Something the app must do with the outside world after an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Clipboard(String),
    /// On the clipboard only, never shown (its `Debug` prints `[secret]`).
    CopySecret(aemu_core::SecretText),
    Close,
}

/// Something a device window must hear about, kept in arrival order.
#[derive(Debug, Clone)]
pub enum WindowEvent {
    /// A frame waits in the core's frame store for this device.
    Frame(String),
    /// The device's screen stream ended.
    StreamEnded(String),
    /// A developer tool's answer for this device.
    Tool(String, ToolUpdate),
    /// For every window's Traffic tab: the flows changed, a saved session
    /// is shown, or a capture list, summary or failure (each tab keeps
    /// what is its own).
    Traffic(Event),
    /// For this device's Frida tab (no token is ever in it).
    Frida(String, FridaUpdate),
    /// For every window's Workspace tab and close prompt (each takes what
    /// is its own): a workspace's details, notes cut, unsaved counts, a
    /// Save's outcome, or a new workspace list.
    Workspace(Event),
    /// For every window's Frida Scripts (each takes what is its own): the
    /// script list, a script's text, a new script's name.
    Scripts(Event),
}

/// What the core said about Frida on one device.
#[derive(Debug, Clone)]
pub enum FridaUpdate {
    View(aemu_core::FridaView),
    Run(aemu_core::RunId, aemu_core::RunUpdate),
}

/// Whether a component path is one of Frida's packages.
pub fn is_frida_path(path: &str) -> bool {
    path.starts_with("frida;")
}

/// What the core said about one device's proxy, kept for its window (which
/// may open later).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceTraffic {
    pub proxy: ProxyStatus,
    /// Bumped by every `ProxyState`, so a window sees each answer (also one
    /// equal to the last).
    pub proxy_seq: u64,
    pub isolation: Option<HostIsolation>,
    /// A proxy notice not yet taken by the device's window (plain text).
    pub notice: Option<String>,
    /// The device trusts its certificate as a system CA.
    pub system_trusted: bool,
    /// What the core last said about the device's certificate.
    pub cert: Option<DeviceCertView>,
    /// Bumped by every `DeviceCert`, so a window sees each answer.
    pub cert_seq: u64,
    /// A certificate error not yet taken by the device's window (plain
    /// text).
    pub cert_error: Option<String>,
    /// The device's per-app redirects as last sent (M7 F21), by uid;
    /// memory only.
    pub redirects: Vec<aemu_core::RedirectRow>,
}

/// The certificate export answers the Certificates dialog shows.
fn is_cert_export(what: &str) -> bool {
    what.starts_with("Certificate")
}

/// A core error as one line of text (title and next step).
fn error_text(e: &UserError) -> String {
    let text = if e.next_step.is_empty() {
        e.title.clone()
    } else {
        format!("{} {}", e.title, e.next_step)
    };
    sanitize_line(&truncate(&text, 500), false)
}

pub struct ViewState {
    pub settings: Option<Settings>,
    /// Saved settings that only apply after a restart (the adb port).
    pub restart_required: bool,
    /// The backups of edited files: total bytes and count, once Settings
    /// asked (`None` while it waits).
    pub file_backups: Option<(u64, u64)>,
    /// Settings › AI connection: the switch, port, last error and activity
    /// as the core last said (memory only).
    pub mcp: crate::mcp_settings::McpView,
    /// Each workspace's suppressions as last sent (M7 F10), by workspace
    /// id; shown by the Findings, App analysis and TLS rejection views
    /// (each window takes its workspace's list, shared).
    pub suppressions: BTreeMap<String, std::sync::Arc<Vec<aemu_core::Suppression>>>,
    /// Each workspace's lab as last sent (M7 F18), by workspace id; the lab
    /// view (T32) shows it.
    pub labs: BTreeMap<String, std::sync::Arc<aemu_core::LabView>>,
    pub view: Option<ComponentsView>,
    pub refresh: Refresh,
    pub devices: Vec<DeviceSummary>,
    pub devices_loaded: bool,
    pub accel: AccelState,
    pub progress: BTreeMap<String, Progress>,
    pub installing: BTreeSet<String>,
    pub install_failed: bool,
    /// Installs that ended since the app last looked: `(path, succeeded)`.
    pub finished_installs: Vec<(String, bool)>,
    /// Answers to `CreateDevice` since the app last looked: `true` if created.
    pub device_answers: Vec<bool>,
    /// Frida installs that ended (installed, failed or refused), so far:
    /// the Frida tabs ask for a new view when it changes.
    pub frida_installs_ended: u64,
    pub messages: Vec<Message>,
    /// Screen events for the device windows, in the order they arrived.
    pub window_events: Vec<WindowEvent>,
    /// Workbench answers for the workbench windows, in the order they
    /// arrived.
    pub workbench_events: Vec<WorkbenchEvent>,
    /// Patch answers (M7 F19) with their request, in the order they
    /// arrived, at most [`MAX_PATCH_EVENTS`] (the oldest go first); the
    /// app hands them to the workbench windows each pass.
    pub patch_events: Vec<(u64, aemu_core::PatchUpdate)>,
    /// Each device's proxy, host isolation and certificate trust.
    pub traffic: BTreeMap<String, DeviceTraffic>,
    /// Technical details of the error that made a device fail, by device
    /// id, while it is failed (the device window shows them).
    pub failure_details: BTreeMap<String, String>,
    /// Details of the newest error: the core reports a device's failure
    /// just before the device list that shows it failed.
    last_error_details: Option<String>,
    pub quit: Quit,
    /// The "Use with my tools" line the popup shows; `None` while closed.
    pub tools_line: Option<String>,
    /// The license on screen and when it first appeared.
    license_shown: Option<(String, f64)>,
    /// The certificate identities (`Event::Identities`), and a number
    /// bumped with each list.
    pub identities: Vec<IdentityView>,
    pub identities_seq: u64,
    /// The highlight words, their problems and the matcher
    /// (`Event::Highlights`), for every window.
    pub highlights: Option<aemu_core::HighlightsState>,
    /// The last certificate error without a device, or the last saved
    /// export, for the Certificates dialog.
    pub cert_note: Option<CertNote>,
    /// A device named an identity the list doesn't hold: the app asks for
    /// the list (once per such identity).
    pub want_identities: bool,
    asked_identities: BTreeSet<String>,
    /// The workspaces the library lists (`Event::Workspaces`).
    pub workspaces: Vec<aemu_core::WorkspaceSummary>,
    /// Devices came or went: the app asks for the workspace list again
    /// (each card says whether its device is here).
    pub want_workspaces: bool,
    /// The reopen dialog, once the plan a card's Open… asked for came.
    pub reopen: Option<ReopenDialog>,
    /// The workspace and request number whose plan opens the reopen
    /// dialog when it comes.
    pub awaiting_plan: Option<(String, u64)>,
    /// The export dialog, while there is one: the export's preview,
    /// progress and outcome go to it (and are dropped once it is closed).
    pub export: Option<ExportDialog>,
    /// What the last import made and left out, until closed.
    pub import_report: Option<ImportReportDialog>,
    /// The workspace open on each device (by device id).
    pub links: BTreeMap<String, WorkspaceLink>,
    /// Saves that ended since the app last looked (`WorkspaceSaved` and
    /// `WorkspaceSaveFailed`), for the quit prompt.
    pub workspace_saves: Vec<Event>,
}

/// A workbench answer: the workbench, the request and the update.
pub type WorkbenchEvent = (aemu_core::WorkbenchId, u64, aemu_core::WorkbenchUpdate);

impl ViewState {
    pub fn new() -> ViewState {
        ViewState {
            settings: None,
            restart_required: false,
            file_backups: None,
            mcp: crate::mcp_settings::McpView::default(),
            suppressions: BTreeMap::new(),
            labs: BTreeMap::new(),
            view: None,
            refresh: Refresh::Loading,
            devices: vec![],
            devices_loaded: false,
            accel: AccelState::Unknown,
            progress: BTreeMap::new(),
            installing: BTreeSet::new(),
            install_failed: false,
            finished_installs: vec![],
            device_answers: vec![],
            frida_installs_ended: 0,
            messages: vec![],
            window_events: vec![],
            workbench_events: vec![],
            patch_events: vec![],
            traffic: BTreeMap::new(),
            failure_details: BTreeMap::new(),
            last_error_details: None,
            tools_line: None,
            quit: Quit::new(),
            license_shown: None,
            identities: vec![],
            identities_seq: 0,
            highlights: None,
            cert_note: None,
            want_identities: false,
            asked_identities: BTreeSet::new(),
            workspaces: vec![],
            want_workspaces: false,
            reopen: None,
            awaiting_plan: None,
            export: None,
            import_report: None,
            links: BTreeMap::new(),
            workspace_saves: vec![],
        }
    }

    /// Open… of workspace `id` (a card or an import report): asks for its
    /// plan, and returns the request's number. Refused, with a notice,
    /// while another reopen's steps run (its dialog stays).
    pub fn begin_reopen(&mut self, id: String) -> Option<u64> {
        if self.reopen.as_ref().is_some_and(|d| !d.may_close()) {
            self.push_message(Message::info(
                "A workspace is being opened. Open this one when that has finished.",
            ));
            return None;
        }
        let seq = crate::reopen_dialog::next_plan_seq();
        self.reopen = None;
        self.awaiting_plan = Some((id, seq));
        Some(seq)
    }

    /// A reply to a reopen plan request: the one a card's Open… waits for
    /// opens the dialog (or says why it can't); others go to the dialog,
    /// which takes only the reply to its latest request.
    fn on_reopen_plan(
        &mut self,
        id: String,
        seq: u64,
        plan: Result<aemu_core::ReopenPlan, aemu_core::UserError>,
    ) {
        if self
            .awaiting_plan
            .as_ref()
            .is_some_and(|(w, s)| *w == id && *s == seq)
        {
            self.awaiting_plan = None;
            match plan {
                Ok(plan) => {
                    let recorded = self
                        .workspaces
                        .iter()
                        .find(|w| w.id == plan.workspace)
                        .and_then(|w| w.device.clone());
                    self.reopen = Some(ReopenDialog::new(plan, recorded, &self.devices));
                }
                Err(e) => self.push_error(e),
            }
            return;
        }
        if let Some(d) = &mut self.reopen
            && d.is_for(&id)
        {
            d.on_plan(seq, plan, &self.devices);
        }
    }

    /// Notes a certificate answer for the Certificates dialog.
    fn note_cert(&mut self, ok: bool, text: String) {
        let seq = self.cert_note.as_ref().map_or(0, |n| n.seq) + 1;
        self.cert_note = Some(CertNote { seq, ok, text });
    }

    /// Whether Accept may be clicked for this license: it must have been
    /// on screen for [`LICENSE_ARM_AFTER`] seconds, so a double click or a
    /// click during a switch can't accept a license nobody has seen.
    pub fn license_armed(&mut self, id: &str, now: f64) -> bool {
        match &self.license_shown {
            Some((shown, since)) if shown == id => now - since >= LICENSE_ARM_AFTER,
            _ => {
                self.license_shown = Some((id.to_string(), now));
                false
            }
        }
    }

    /// Shows `message`; the same message shown before (same kind, text and
    /// device) is replaced, so one problem is one banner.
    pub fn push_message(&mut self, message: Message) {
        self.messages.retain(|m| {
            (m.kind, &m.title, &m.next_step, &m.details, &m.device)
                != (
                    message.kind,
                    &message.title,
                    &message.next_step,
                    &message.details,
                    &message.device,
                )
        });
        self.messages.push(message);
        if self.messages.len() > MAX_MESSAGES {
            self.messages.remove(0);
        }
    }

    /// "Use with my tools" was clicked: the old popup goes; the core answers
    /// with the line (shown again) or with an error (shown as a banner).
    pub fn begin_tools_copy(&mut self) {
        self.tools_line = None;
    }

    pub fn push_error(&mut self, e: UserError) {
        self.push_message(Message::error(e));
    }

    /// Applies a batch; of several `Devices` or `Components` events only the
    /// newest matters, so only that one is applied.
    pub fn apply_batch(&mut self, events: Vec<Event>) -> Vec<Effect> {
        let last_devices = events.iter().rposition(|e| matches!(e, Event::Devices(_)));
        let last_view = events
            .iter()
            .rposition(|e| matches!(e, Event::Components(_)));
        let mut effects = vec![];
        for (i, event) in events.into_iter().enumerate() {
            let stale = match &event {
                Event::Devices(_) => Some(i) != last_devices,
                Event::Components(_) => Some(i) != last_view,
                _ => false,
            };
            if !stale {
                effects.extend(self.apply(event));
            }
        }
        effects
    }

    pub fn apply(&mut self, event: Event) -> Vec<Effect> {
        if let Event::Saved { what, path } = &event
            && is_cert_export(what)
        {
            self.note_cert(true, crate::panels::saved_text(what, path));
        }
        match event {
            Event::Components(view) => self.view = Some(view),
            Event::ComponentsRefreshed(Ok(())) => self.refresh = Refresh::Done,
            Event::ComponentsRefreshed(Err(e)) => {
                self.refresh = Refresh::Failed;
                self.push_error(e);
            }
            Event::Settings {
                settings,
                restart_required,
            } => {
                // The first one is the startup state; later ones answer a save.
                if self.settings.is_some() {
                    let text = if restart_required {
                        "Settings saved. The adb port applies after you restart the app."
                    } else {
                        "Settings saved."
                    };
                    self.push_message(Message::info(text));
                }
                self.settings = Some(settings);
                self.restart_required = restart_required;
            }
            Event::SavedFilters(filters) => {
                if let Some(settings) = &mut self.settings {
                    settings.saved_filters = filters;
                }
            }
            Event::TrafficPrefs(prefs) => {
                if let Some(settings) = &mut self.settings {
                    settings.traffic = prefs;
                }
            }
            Event::InterceptSettings(intercept) => {
                if let Some(settings) = &mut self.settings {
                    settings.intercept = intercept;
                }
            }
            // The windows list the saved rules from the live settings.
            Event::MatchReplaceSettings(rules) => {
                if let Some(settings) = &mut self.settings {
                    settings.match_replace = rules;
                }
            }
            // For the Traffic tabs' Intercept view; several changes of one
            // device in a batch need one pull.
            Event::InterceptState { .. }
            | Event::InterceptChanged { .. }
            | Event::InterceptRefused { .. } => {
                let again = matches!(&event, Event::InterceptChanged { device } if self
                    .window_events
                    .iter()
                    .any(|w| matches!(w, WindowEvent::Traffic(Event::InterceptChanged { device: d }) if d == device)));
                if !again {
                    self.window_events.push(WindowEvent::Traffic(event));
                }
            }
            // A window's body search has news; several in a batch need
            // one pull.
            Event::SearchProgress { window } => {
                let again = self.window_events.iter().any(|w| {
                    matches!(w, WindowEvent::Traffic(Event::SearchProgress { window: d }) if *d == window)
                });
                if !again {
                    self.window_events
                        .push(WindowEvent::Traffic(Event::SearchProgress { window }));
                }
            }
            // The findings changed (for every window); several in a batch
            // need one pull.
            Event::FindingsChanged => {
                let again = self
                    .window_events
                    .iter()
                    .any(|w| matches!(w, WindowEvent::Traffic(Event::FindingsChanged)));
                if !again {
                    self.window_events
                        .push(WindowEvent::Traffic(Event::FindingsChanged));
                }
            }
            Event::ComponentProgress(ev) => self.on_component_event(ev),
            Event::InstallRejected { path, error } => {
                if is_frida_path(&path) {
                    self.frida_installs_ended += 1;
                }
                self.finished_installs.push((path, false));
                self.push_error(error);
            }
            Event::DeviceCreated(result) => {
                self.device_answers.push(result.is_ok());
                if let Err(e) = result {
                    self.push_error(e);
                }
            }
            Event::Devices(devices) => {
                self.note_failures(&devices);
                self.forget_stopped_device_errors(&devices);
                let ids = |list: &[DeviceSummary]| -> BTreeSet<String> {
                    list.iter().map(|d| d.id.clone()).collect()
                };
                if ids(&devices) != ids(&self.devices) {
                    self.want_workspaces = true;
                }
                self.devices = devices;
                self.devices_loaded = true;
            }
            Event::FrameReady(id) => {
                self.window_events.push(WindowEvent::Frame(id));
            }
            Event::StreamEnded(id) => {
                self.window_events.push(WindowEvent::StreamEnded(id));
            }
            // The device list carries the screen state; windows and the
            // library read it from there.
            Event::ScreenOn { .. } => {}
            // The device's window gets it; without a window it may become a
            // banner (`app::banner_for`).
            Event::Tool { id, update, .. } => {
                self.window_events.push(WindowEvent::Tool(id, update));
            }
            Event::Saved { what, path } => {
                if let Some(d) = &mut self.export {
                    d.on_saved(&path);
                }
                self.push_message(Message::info(crate::panels::saved_text(&what, &path)));
                // The Traffic tab also says it by the control that saved.
                if what == aemu_core::SAVED_HAR
                    || what == aemu_core::SAVED_HAR_LEFT_OUT
                    || what == aemu_core::SAVED_SESSION
                    || what == aemu_core::SAVED_FINDINGS
                    || what == aemu_core::SAVED_ENDPOINTS
                {
                    self.window_events
                        .push(WindowEvent::Traffic(Event::Saved { what, path }));
                }
            }
            Event::Clipboard(text) => {
                self.tools_line = Some(text.clone());
                return vec![Effect::Clipboard(text)];
            }
            Event::CopySecret { text, note } => {
                self.push_message(Message::info(note));
                return vec![Effect::CopySecret(text)];
            }
            Event::Error(e) => {
                // The export dialog shows its own failures.
                if let Some(d) = &mut self.export
                    && d.on_error(&e)
                {
                    return vec![];
                }
                if e.title == aemu_core::SESSION_SAVE_FAILED
                    || e.title == aemu_core::SESSION_OPEN_FAILED
                    || e.title == aemu_core::FINDINGS_SAVE_FAILED
                    || e.title == aemu_core::ENDPOINTS_SAVE_FAILED
                {
                    self.window_events
                        .push(WindowEvent::Traffic(Event::Error(e.clone())));
                }
                self.last_error_details = Some(e.details.clone());
                if self.accel == AccelState::Checking {
                    self.accel = AccelState::Unknown;
                }
                self.push_error(e);
            }
            // The Traffic tab labels TLS-rejected flows by it; a good check
            // settles the device's earlier failed checks (not its other
            // certificate errors).
            Event::DeviceCert {
                device,
                status,
                currency,
                identity,
                detail,
            } => {
                if let Some(id) = &identity
                    && !self.identities.iter().any(|i| &i.id == id)
                    && self.asked_identities.insert(id.clone())
                {
                    self.want_identities = true;
                }
                let t = self.traffic.entry(device.clone()).or_default();
                t.system_trusted = matches!(
                    status,
                    CertStatus::Trusted(TrustStore::System | TrustStore::SystemAndUser)
                );
                t.cert = Some(DeviceCertView {
                    status,
                    currency,
                    identity,
                    detail,
                });
                t.cert_seq += 1;
                self.messages.retain(|m| {
                    m.device.as_deref() != Some(device.as_str())
                        || !m.title.starts_with(aemu_core::CERT_CHECK_FAILED)
                });
            }
            Event::ProxyState { .. } => {
                // An export's or decode's error goes to the Traffic tabs (the
                // one that started it shows it).
                if let Event::ProxyState { error: Some(e), .. } = &event
                    && (e.title == aemu_core::HAR_EXPORT_FAILED
                        || e.title == aemu_core::DECODE_FAILED)
                {
                    self.window_events.push(WindowEvent::Traffic(event.clone()));
                }
                if let Some((device, status)) = ProxyStatus::of_event(&event) {
                    let t = self.traffic.entry(device.to_string()).or_default();
                    t.proxy = status;
                    t.proxy_seq += 1;
                }
            }
            Event::HostIsolation { device, state } => {
                self.traffic.entry(device).or_default().isolation = Some(state);
            }
            // Kept per device; the device's window takes them with its
            // traffic state (the app detail view, Traffic and Frida show
            // them).
            Event::Redirect { device, rows } => {
                self.traffic.entry(device).or_default().redirects = rows;
            }
            Event::ProxyNotice { device, message } => {
                self.traffic.entry(device).or_default().notice =
                    Some(sanitize_line(&truncate(&message, 500), false));
            }
            // For the Traffic tabs (Match & Replace is the same for every
            // window; a Repeater answer and Intruder progress are for
            // their window only).
            Event::FlowsChanged
            | Event::RulesState { .. }
            | Event::RuleTest { .. }
            | Event::RepeaterResult { .. }
            | Event::IntruderProgress { .. }
            | Event::IntruderFileCounted { .. }
            | Event::RemoveHsts { .. }
            | Event::ChromeHsts { .. }
            | Event::SessionLoaded { .. }
            | Event::BodyDecoded { .. }
            | Event::Captures { .. }
            | Event::CaptureRecorder { .. }
            | Event::CaptureSummary { .. }
            | Event::CaptureFailed { .. } => {
                // Several changes in a batch need one repaint.
                let again = matches!(event, Event::FlowsChanged)
                    && self
                        .window_events
                        .iter()
                        .any(|w| matches!(w, WindowEvent::Traffic(Event::FlowsChanged)));
                if !again {
                    self.window_events.push(WindowEvent::Traffic(event));
                }
            }
            Event::Identities(list) => {
                self.identities = list;
                self.identities_seq += 1;
            }
            // Also shown where the action was started: by the device's
            // button, or in the Certificates dialog.
            Event::CertFailed { device, error } => match device {
                Some(id) => {
                    self.traffic.entry(id.clone()).or_default().cert_error =
                        Some(error_text(&error));
                    self.push_message(Message::device_error(id, error));
                }
                None => {
                    self.note_cert(false, error_text(&error));
                    self.push_error(error);
                }
            },
            Event::Accel(status) => self.accel = AccelState::Known(status),
            // Shown by the Frida panel, which isn't there yet.
            Event::Frida { device, view } => {
                self.window_events
                    .push(WindowEvent::Frida(device, FridaUpdate::View(view)));
            }
            Event::FridaRun {
                device,
                run,
                update,
            } => {
                self.window_events
                    .push(WindowEvent::Frida(device, FridaUpdate::Run(run, update)));
            }
            // For the device's window (its Traffic and Logcat jumps and
            // the Timeline).
            Event::DeviceClock { .. } => {
                self.window_events.push(WindowEvent::Traffic(event));
            }
            // For the device's window: its Timeline shows the user's own
            // actions.
            Event::TimelineMarkers { .. } => {
                self.window_events.push(WindowEvent::Traffic(event));
            }
            Event::Workspaces(list) => {
                // A rename shows in the device's header too.
                for link in self.links.values_mut() {
                    if let Some(w) = list.iter().find(|w| w.id == link.id && !w.damaged) {
                        link.name.clone_from(&w.name);
                    }
                }
                self.window_events
                    .push(WindowEvent::Workspace(Event::Workspaces(list.clone())));
                self.workspaces = list;
            }
            // Its texts come from the imported file: the dialog draws them
            // plain.
            Event::WorkspaceImported(report) => {
                self.import_report = Some(ImportReportDialog::new(report));
            }
            Event::WorkspacePlan { id, seq, plan } => self.on_reopen_plan(id, seq, plan),
            // The open dialog shows the end and its reason; without it, a
            // failure is a banner.
            Event::WorkspaceReopenEnded { id, error } => match &mut self.reopen {
                Some(d) if d.running && d.is_for(&id) => d.on_ended(&id, error),
                _ => {
                    if let Some(e) = error {
                        self.push_error(e);
                    }
                }
            },
            Event::WorkspaceStep { id, step, state } => {
                if let Some(d) = &mut self.reopen {
                    d.on_step(&id, &step, state);
                }
            }
            Event::WorkspaceOpened { device, id, name } => {
                self.links.insert(device, WorkspaceLink { id, name });
            }
            Event::WorkspaceNotice(text) => self.push_message(Message::info(text)),
            // Each answer goes to its workbench window (the app routes it).
            Event::Workbench {
                id,
                request,
                update,
            } => self.workbench_events.push((id, request, update)),
            // Kept until the app hands them to the workbench windows
            // (`WorkbenchWindows::route_patch`), the newest last.
            Event::Patch { request, update } => {
                if self.patch_events.len() >= MAX_PATCH_EVENTS {
                    self.patch_events.remove(0);
                }
                self.patch_events.push((request, update));
            }
            // For the Frida tabs' Scripts (each takes its own).
            Event::Scripts(_)
            | Event::ScriptText { .. }
            | Event::ScriptDone { .. }
            | Event::ScriptRenamed { .. } => {
                self.window_events.push(WindowEvent::Scripts(event));
            }
            // The Settings backups row.
            Event::FileBackups { bytes, files } => self.file_backups = Some((bytes, files)),
            // Settings › AI connection (the activity stays across states).
            Event::McpState { on, port, error } => {
                self.mcp.on = on;
                self.mcp.port = port;
                self.mcp.error = error;
            }
            // Replace token's own answer (never another command's).
            Event::McpTokenReplaced { error } => {
                self.mcp.replace_error = error;
                self.mcp.replaces += 1;
            }
            Event::McpActivity(list) => self.mcp.activity = list,
            // Kept per workspace; the window of the device it is open on
            // hands them to its views (M7 T22).
            Event::Suppressions { id, list } => {
                self.suppressions.insert(id, std::sync::Arc::new(list));
            }
            // The lab's state per workspace (M7 F18), handed to the window it
            // is open on each pass; every answer also goes to the windows'
            // Workspace tabs (a flag check's result, a pack's save, the end
            // of a load). A save and a failure are said at once too.
            Event::Lab { id, update } => {
                match &update {
                    aemu_core::LabUpdate::Loaded(view) => {
                        self.labs
                            .insert(id.clone(), std::sync::Arc::new(view.clone()));
                    }
                    aemu_core::LabUpdate::Saved(path) => {
                        self.push_message(Message::info(crate::panels::saved_text("Lab", path)));
                    }
                    aemu_core::LabUpdate::Failed(e) => self.push_error(e.clone()),
                    aemu_core::LabUpdate::Flag(_) | aemu_core::LabUpdate::Hint { .. } => {}
                }
                self.window_events
                    .push(WindowEvent::Workspace(Event::Lab { id, update }));
            }
            Event::WorkspaceClosed { device } => {
                self.links.remove(&device);
            }
            // A Save's outcome is for its window and for the quit prompt.
            Event::WorkspaceSaved { .. } | Event::WorkspaceSaveFailed { .. } => {
                self.workspace_saves.push(event.clone());
                self.window_events.push(WindowEvent::Workspace(event));
            }
            // For the Workspace tabs (each takes its own).
            Event::WorkspaceNotes { .. }
            | Event::WorkspaceUnsaved { .. }
            | Event::WorkspaceDetails { .. } => {
                self.window_events.push(WindowEvent::Workspace(event));
            }
            // For the export dialog; after it closed, nobody waits for them.
            Event::WorkspaceExportPreview { id, preview } => {
                if let Some(d) = &mut self.export {
                    d.on_preview(&id, preview);
                }
            }
            Event::WorkspaceProgress {
                id,
                seq,
                done,
                total,
            } => {
                if let Some(d) = &mut self.export {
                    d.on_progress(&id, seq, done, total);
                }
            }
            // The dialog of that export shows its failure; else a banner.
            Event::WorkspaceExportFailed { id, seq, error } => {
                if !self
                    .export
                    .as_mut()
                    .is_some_and(|d| d.on_failed(&id, seq, &error))
                {
                    self.push_error(error);
                }
            }
            Event::Highlights(state) => self.highlights = Some(state),
            // The Traffic matches moved (for every window); several in a
            // batch need one pull.
            Event::HighlightsChanged => {
                let again = self
                    .window_events
                    .iter()
                    .any(|w| matches!(w, WindowEvent::Traffic(Event::HighlightsChanged)));
                if !again {
                    self.window_events
                        .push(WindowEvent::Traffic(Event::HighlightsChanged));
                }
            }
            Event::QuitReady => {
                self.quit.core_ready();
                return vec![Effect::Close];
            }
        }
        vec![]
    }

    /// Drops the banners about device `id`.
    fn forget_device_errors(&mut self, id: &str) {
        self.messages.retain(|m| m.device.as_deref() != Some(id));
    }

    /// Drops the banners about devices whose run ended (stopped, restarting
    /// or gone) or whose new run began (starting, or attached straight as
    /// running): they were about an earlier run. One that arrives after its
    /// device stopped so goes at the next start.
    fn forget_stopped_device_errors(&mut self, devices: &[DeviceSummary]) {
        let starting = |s: &RunState| matches!(s, RunState::Starting | RunState::Booting);
        let mut done: Vec<String> = self
            .devices
            .iter()
            .filter(|d| {
                d.state == RunState::Running
                    && !devices
                        .iter()
                        .any(|n| n.id == d.id && n.state == RunState::Running)
            })
            .map(|d| d.id.clone())
            .collect();
        for n in devices {
            let before = self.devices.iter().find(|d| d.id == n.id).map(|d| &d.state);
            let began = match &n.state {
                s if starting(s) => !before.is_some_and(starting),
                // Only a device listed before: at app start an attached
                // device's error can come before its first list.
                RunState::Running => {
                    before.is_some_and(|b| !starting(b) && *b != RunState::Running)
                }
                _ => false,
            };
            if began {
                done.push(n.id.clone());
            }
        }
        for id in done {
            self.forget_device_errors(&id);
        }
    }

    /// Remembers why devices that just failed did, and forgets devices that
    /// are no longer failed.
    fn note_failures(&mut self, devices: &[DeviceSummary]) {
        let failed = |d: &DeviceSummary| matches!(d.state, RunState::Failed(_));
        for d in devices.iter().filter(|d| failed(d)) {
            let was_failed = self.devices.iter().any(|old| old.id == d.id && failed(old));
            if !was_failed
                && let Some(details) = self.last_error_details.as_ref().filter(|s| !s.is_empty())
            {
                self.failure_details.insert(d.id.clone(), details.clone());
            }
        }
        self.failure_details
            .retain(|id, _| devices.iter().any(|d| d.id == *id && failed(d)));
    }

    fn on_component_event(&mut self, ev: ComponentEvent) {
        match ev {
            ComponentEvent::Progress {
                path,
                phase,
                done,
                total,
            } => {
                self.progress.insert(path, Progress { phase, done, total });
            }
            ComponentEvent::Installed(c) => {
                if is_frida_path(&c.path) {
                    self.frida_installs_ended += 1;
                }
                self.progress.remove(&c.path);
                self.installing.remove(&c.path);
                self.finished_installs.push((c.path, true));
            }
            ComponentEvent::Failed { path, error } => {
                if is_frida_path(&path) {
                    self.frida_installs_ended += 1;
                }
                self.progress.remove(&path);
                self.installing.remove(&path);
                self.install_failed = true;
                self.finished_installs.push((path, false));
                self.push_error(error);
            }
        }
    }

    /// The core's event channel closed without a `QuitReady`.
    pub fn core_disconnected(&mut self) {
        let first = !self.quit.core_gone;
        self.quit.core_disconnected();
        if first && !self.quit.is_ready() {
            self.push_error(UserError {
                title: "The background service stopped".into(),
                next_step: "Restart the app.".into(),
                details: String::new(),
            });
        }
    }

    /// A refresh was requested: the next `ComponentsRefreshed` answers it.
    pub fn begin_refresh(&mut self) {
        self.refresh = Refresh::Loading;
    }

    /// Marks the missing base components as installing; returns the ones
    /// that still need an install command.
    pub fn begin_install(&mut self) -> Vec<String> {
        self.install_failed = false;
        let missing = self
            .view
            .as_ref()
            .map(|v| v.missing_base.clone())
            .unwrap_or_default();
        missing
            .into_iter()
            .filter(|p| self.installing.insert(p.clone()))
            .collect()
    }

    pub fn begin_accel_check(&mut self) {
        self.accel = AccelState::Checking;
    }

    pub fn emulator_installed(&self) -> bool {
        self.view
            .as_ref()
            .is_some_and(|v| v.installed.iter().any(|c| c.path == "emulator"))
    }

    pub fn needs_first_run(&self) -> bool {
        self.view
            .as_ref()
            .is_some_and(|v| !v.licenses_pending.is_empty() || !v.missing_base.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(title: &str) -> UserError {
        UserError {
            title: title.into(),
            next_step: String::new(),
            details: String::new(),
        }
    }

    #[test]
    fn patch_answers_are_kept_capped_newest_last() {
        let mut s = ViewState::new();
        for r in 0..(MAX_PATCH_EVENTS as u64 + 5) {
            s.apply(Event::Patch {
                request: r,
                update: aemu_core::PatchUpdate::Installed,
            });
        }
        assert_eq!(s.patch_events.len(), MAX_PATCH_EVENTS);
        assert_eq!(s.patch_events.first().map(|e| e.0), Some(5));
        assert_eq!(
            s.patch_events.last().map(|e| e.0),
            Some(MAX_PATCH_EVENTS as u64 + 4)
        );
    }

    #[test]
    fn refresh_failure_is_not_overwritten_by_the_next_view() {
        let mut s = ViewState::new();
        assert_eq!(s.refresh, Refresh::Loading);
        s.apply(Event::Components(ComponentsView::default()));
        assert_eq!(
            s.refresh,
            Refresh::Loading,
            "the startup view isn't an answer"
        );
        // The core sends the view first, then the result.
        s.apply(Event::Components(ComponentsView::default()));
        s.apply(Event::ComponentsRefreshed(Err(err("offline"))));
        assert_eq!(s.refresh, Refresh::Failed);
        assert_eq!(s.messages.len(), 1);
        // Later views (after an install, a license) keep the result.
        s.apply(Event::Components(ComponentsView::default()));
        assert_eq!(s.refresh, Refresh::Failed);
        s.begin_refresh();
        assert_eq!(s.refresh, Refresh::Loading);
        s.apply(Event::ComponentsRefreshed(Ok(())));
        assert_eq!(s.refresh, Refresh::Done);
    }

    #[test]
    fn failed_install_is_remembered_and_cleared_on_retry() {
        let mut s = ViewState::new();
        s.apply(Event::Components(ComponentsView {
            missing_base: vec!["emulator".into(), "platform-tools".into()],
            ..Default::default()
        }));
        assert_eq!(s.begin_install(), vec!["emulator", "platform-tools"]);
        assert!(s.begin_install().is_empty(), "no double install");
        s.apply(Event::ComponentProgress(ComponentEvent::Failed {
            path: "emulator".into(),
            error: err("download failed"),
        }));
        assert!(s.install_failed);
        assert!(!s.installing.contains("emulator"));
        assert_eq!(s.begin_install(), vec!["emulator"]);
        assert!(!s.install_failed);
    }

    #[test]
    fn window_events_keep_arrival_order() {
        let mut s = ViewState::new();
        for e in [
            Event::FrameReady("a".into()),
            Event::StreamEnded("a".into()),
            Event::FrameReady("b".into()),
        ] {
            s.apply(e);
        }
        assert_eq!(
            format!("{:?}", s.window_events),
            format!(
                "{:?}",
                [
                    WindowEvent::Frame("a".into()),
                    WindowEvent::StreamEnded("a".into()),
                    WindowEvent::Frame("b".into()),
                ]
            )
        );
    }

    #[test]
    fn frida_events_go_to_their_window_and_installs_are_counted() {
        let mut s = ViewState::new();
        let view = aemu_core::FridaView {
            support: Err(aemu_core::FRIDA_NEEDS_ROOT.into()),
            installed: None,
            on_device: false,
            server: aemu_core::ServerHealth::Stopped,
            runs: vec![],
        };
        s.apply(Event::Frida {
            device: "a".into(),
            view: view.clone(),
        });
        s.apply(Event::FridaRun {
            device: "a".into(),
            run: aemu_core::RunId(3),
            update: aemu_core::RunUpdate::Dropped(4),
        });
        assert!(matches!(
            s.window_events.as_slice(),
            [
                WindowEvent::Frida(a, FridaUpdate::View(v)),
                WindowEvent::Frida(b, FridaUpdate::Run(aemu_core::RunId(3), aemu_core::RunUpdate::Dropped(4))),
            ] if a == "a" && b == "a" && *v == view
        ));
        // Only Frida's installs count for the Frida tabs.
        let failed = |path: &str| {
            Event::ComponentProgress(ComponentEvent::Failed {
                path: path.into(),
                error: err("x"),
            })
        };
        s.apply(failed("emulator"));
        assert_eq!(s.frida_installs_ended, 0);
        s.apply(failed("frida;server;android-arm64"));
        s.apply(Event::InstallRejected {
            path: "frida;inject;android-arm64".into(),
            error: err("busy"),
        });
        assert_eq!(s.frida_installs_ended, 2);
    }

    #[test]
    fn tool_updates_go_to_the_windows_in_order() {
        let mut s = ViewState::new();
        s.apply(Event::FrameReady("a".into()));
        s.apply(Event::Tool {
            id: "a".into(),
            update: ToolUpdate::Done("Stopped com.example.notes".into()),
            credit: Default::default(),
        });
        assert!(matches!(
            s.window_events.as_slice(),
            [WindowEvent::Frame(_), WindowEvent::Tool(id, ToolUpdate::Done(_))] if id == "a"
        ));
        assert!(s.messages.is_empty(), "not a library banner by itself");
    }

    #[test]
    fn accel_check_states() {
        let mut s = ViewState::new();
        s.begin_accel_check();
        assert_eq!(s.accel, AccelState::Checking);
        s.apply(Event::Error(err("Couldn't check hardware acceleration")));
        assert_eq!(s.accel, AccelState::Unknown);
        s.begin_accel_check();
        let status = AccelStatus::Ready {
            detail: "ok".into(),
        };
        s.apply(Event::Accel(status.clone()));
        assert_eq!(s.accel, AccelState::Known(status));
    }

    #[test]
    fn settings_events() {
        let mut s = ViewState::new();
        s.apply(Event::Settings {
            settings: Settings::default(),
            restart_required: false,
        });
        assert!(s.messages.is_empty(), "startup state is silent");
        s.apply(Event::Settings {
            settings: Settings::default(),
            restart_required: true,
        });
        assert!(s.restart_required);
        assert_eq!(s.messages.len(), 1);
    }

    #[test]
    fn batch_applies_only_the_newest_list() {
        let mut s = ViewState::new();
        let device = |name: &str| {
            let mut d = sample_device();
            d.display_name = name.into();
            d
        };
        s.apply_batch(vec![
            Event::Devices(vec![device("old")]),
            Event::Clipboard("x".into()),
            Event::Devices(vec![device("new")]),
        ]);
        assert_eq!(s.devices.len(), 1);
        assert_eq!(s.devices[0].display_name, "new");
    }

    #[test]
    fn clipboard_and_quit_ready_are_effects() {
        let mut s = ViewState::new();
        assert_eq!(
            s.apply(Event::Clipboard("line".into())),
            vec![Effect::Clipboard("line".into())]
        );
        assert_eq!(s.apply(Event::QuitReady), vec![Effect::Close]);
        assert!(s.quit.is_ready());
    }

    #[test]
    fn copy_server_access_never_shows_or_debugs_the_token() {
        let mut s = ViewState::new();
        let token = "0123456789abcdef0123456789abcdef";
        let event = Event::CopySecret {
            text: aemu_core::SecretText::new(format!("adb forward\n--token {token}")),
            note: "Server access copied".into(),
        };
        assert!(!format!("{event:?} {event:#?}").contains(token));
        let effects = s.apply(event);
        // Only the clipboard gets it; nothing on screen holds it.
        let [Effect::CopySecret(text)] = effects.as_slice() else {
            panic!("{effects:?}");
        };
        assert!(text.expose().ends_with(token));
        assert!(!format!("{effects:?}").contains(token));
        assert_eq!(s.tools_line, None);
        assert_eq!(s.messages.len(), 1);
        assert_eq!(s.messages[0].title, "Server access copied");
        assert!(!format!("{:?}", s.messages).contains(token));
    }

    #[test]
    fn tools_link_shows_the_copied_line() {
        let mut s = ViewState::new();
        assert_eq!(s.tools_line, None);
        let line = "ADB_SERVER_SOCKET=tcp:127.0.0.1:5137";
        let effects = s.apply(Event::Clipboard(line.into()));
        assert_eq!(effects, vec![Effect::Clipboard(line.into())]);
        assert_eq!(s.tools_line.as_deref(), Some(line));
    }

    #[test]
    fn a_failed_tools_copy_shows_the_error_and_no_popup() {
        let mut s = ViewState::new();
        s.apply(Event::Clipboard(
            "ADB_SERVER_SOCKET=tcp:127.0.0.1:5137".into(),
        ));
        s.begin_tools_copy();
        s.apply(Event::Error(err("Couldn't start the adb server")));
        assert_eq!(s.tools_line, None);
        assert_eq!(s.messages.len(), 1);
    }

    #[test]
    fn messages_are_capped() {
        let mut s = ViewState::new();
        for i in 0..10 {
            s.push_message(Message::info(format!("m{i}")));
        }
        assert_eq!(s.messages.len(), MAX_MESSAGES);
        assert_eq!(s.messages[0].title, "m6");
    }

    #[test]
    fn quit_normal_path() {
        let mut q = Quit::new();
        assert!(q.request(1.0), "the first request sends Quit");
        assert!(!q.request(2.0), "not twice");
        assert!(q.is_stopping());
        assert!(!q.can_force(10.0));
        assert!(q.can_force(16.0));
        q.core_ready();
        assert!(q.is_ready());
    }

    #[test]
    fn quit_when_the_core_dies_while_stopping() {
        let mut q = Quit::new();
        q.request(0.0);
        q.core_disconnected();
        assert!(q.is_ready(), "nobody is left to answer");
    }

    #[test]
    fn quit_when_the_core_is_already_gone() {
        let mut s = ViewState::new();
        s.core_disconnected();
        assert_eq!(s.messages.len(), 1, "the user is told once");
        s.core_disconnected();
        assert_eq!(s.messages.len(), 1);
        assert!(!s.quit.request(0.0), "no Quit is sent to a dead core");
        assert!(s.quit.is_ready());
    }

    #[test]
    fn accept_is_armed_after_a_second_and_resets_per_license() {
        let mut s = ViewState::new();
        assert!(!s.license_armed("a", 10.0));
        assert!(!s.license_armed("a", 10.5));
        assert!(s.license_armed("a", 11.0));
        // The next license starts its own timer, even right after a click.
        assert!(!s.license_armed("b", 11.1));
        assert!(!s.license_armed("b", 11.9));
        assert!(s.license_armed("b", 12.1));
    }

    #[test]
    fn quit_anyway_works() {
        let mut q = Quit::new();
        q.request(0.0);
        q.force();
        assert!(q.is_ready());
    }

    fn sample_device() -> DeviceSummary {
        use aemu_core::{DeviceKind, FormFactor, RunState};
        DeviceSummary {
            id: "d".into(),
            display_name: "d".into(),
            kind: DeviceKind::Research,
            form_factor: FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2424),
            state: RunState::Stopped,
            last_used: None,
            disk_bytes: 0,
            snapshots: vec![],
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        }
    }

    #[test]
    fn reopen_plans_and_steps_reach_the_dialog() {
        use aemu_core::{DeviceMatch, ReopenPlan, ReopenStep, StepKind, StepState};
        const WS: &str = "0123456789abcdef";
        let traffic = || StepKind::ShowTraffic("t-a".into());
        let plan = |target: Option<&str>| ReopenPlan {
            workspace: WS.into(),
            name: "Bank app".into(),
            target: target.map(Into::into),
            device: DeviceMatch::NoDevice,
            candidates: vec![],
            steps: vec![ReopenStep {
                kind: traffic(),
                text: "Show the saved traffic (t-a, 1 flow)".into(),
                checked: true,
                enabled: Ok(()),
                note: None,
                depends_on: None,
            }],
            ca_variants: None,
            proxy_installs_ca: false,
            details: Default::default(),
        };
        let reply = |seq: u64, target: Option<&str>| Event::WorkspacePlan {
            id: WS.into(),
            seq,
            plan: Ok(plan(target)),
        };
        let mut s = ViewState::new();
        // A plan nobody asked for opens nothing.
        s.apply(reply(1, None));
        assert!(s.reopen.is_none());
        // Only the reply to the card's request opens the dialog.
        s.awaiting_plan = Some((WS.into(), 7));
        s.apply(reply(6, Some("stale")));
        assert!(s.reopen.is_none() && s.awaiting_plan.is_some());
        s.apply(reply(7, None));
        assert!(s.awaiting_plan.is_none());
        assert!(s.reopen.as_ref().is_some_and(|d| d.is_for(WS)));
        // A reply the dialog didn't ask for changes nothing.
        s.apply(reply(7, Some("other")));
        let target = |s: &ViewState| s.reopen.as_ref().and_then(|d| d.plan.target.clone());
        assert_eq!(target(&s), None);
        // Steps reach it once it runs, then its end; no banner for a
        // reason the dialog shows.
        s.reopen.as_mut().unwrap().running = true;
        s.apply(Event::WorkspaceStep {
            id: WS.into(),
            step: traffic(),
            state: StepState::Done,
        });
        assert_eq!(
            s.reopen.as_ref().unwrap().progress,
            [(traffic(), StepState::Done)]
        );
        s.apply(Event::WorkspaceReopenEnded {
            id: WS.into(),
            error: Some(err(aemu_core::REOPEN_FAILED)),
        });
        assert!(s.reopen.as_ref().unwrap().finished());
        assert!(s.messages.is_empty(), "said in the dialog only");
        // Without its dialog, a failed reopen or plan is a banner.
        s.reopen = None;
        s.apply(Event::WorkspaceReopenEnded {
            id: WS.into(),
            error: Some(err(aemu_core::REOPEN_FAILED)),
        });
        assert_eq!(s.messages.len(), 1);
        s.awaiting_plan = Some((WS.into(), 8));
        s.apply(Event::WorkspacePlan {
            id: WS.into(),
            seq: 8,
            plan: Err(err(aemu_core::REOPEN_PLAN_FAILED)),
        });
        assert!(s.awaiting_plan.is_none());
        assert_eq!(s.messages.len(), 2);
    }

    #[test]
    fn open_never_discards_a_reopen_that_runs() {
        use aemu_core::{DeviceMatch, ReopenPlan};
        const WS: &str = "0123456789abcdef";
        let plan = ReopenPlan {
            workspace: WS.into(),
            name: "Bank app".into(),
            target: None,
            device: DeviceMatch::NoDevice,
            candidates: vec![],
            steps: vec![],
            ca_variants: None,
            proxy_installs_ca: false,
            details: Default::default(),
        };
        let mut s = ViewState::new();
        s.reopen = Some(ReopenDialog::new(plan, None, &[]));
        s.reopen
            .as_mut()
            .unwrap()
            .set_running(vec![aemu_core::StepKind::ProxyOn]);
        // Open… from an import report while it runs: refused, said.
        assert_eq!(s.begin_reopen("fedcba9876543210".into()), None);
        assert!(s.reopen.as_ref().is_some_and(|d| d.is_for(WS)));
        assert!(s.awaiting_plan.is_none());
        assert_eq!(s.messages.len(), 1);
        // Once it has ended, a new Open… replaces it.
        s.apply(Event::WorkspaceReopenEnded {
            id: WS.into(),
            error: None,
        });
        let seq = s.begin_reopen("fedcba9876543210".into()).expect("asked");
        assert!(s.reopen.is_none());
        assert_eq!(s.awaiting_plan, Some(("fedcba9876543210".into(), seq)));
    }

    #[test]
    fn workspace_links_and_saves_reach_the_windows_and_the_quit_prompt() {
        let mut s = ViewState::new();
        s.apply(Event::WorkspaceOpened {
            device: "d".into(),
            id: "0123456789abcdef".into(),
            name: "Bank app".into(),
        });
        assert_eq!(s.links.get("d").map(|l| l.name.as_str()), Some("Bank app"));
        // A rename in the list renames the header too.
        let mut renamed = aemu_core::WorkspaceSummary {
            id: "0123456789abcdef".into(),
            name: "Bank app v2".into(),
            device: None,
            device_present: false,
            open_on: Some("d".into()),
            traffic_parts: 0,
            captures: 0,
            bytes: 0,
            updated: None,
            imported: false,
            damaged: false,
            missing_parts: 0,
        };
        s.apply(Event::Workspaces(vec![renamed.clone()]));
        assert_eq!(s.links["d"].name, "Bank app v2");
        renamed.damaged = true;
        renamed.name = String::new();
        s.apply(Event::Workspaces(vec![renamed]));
        assert_eq!(
            s.links["d"].name, "Bank app v2",
            "a damaged entry has no name"
        );
        s.window_events.clear();
        s.apply(Event::WorkspaceSaved {
            device: "d".into(),
            report: aemu_core::SaveReport::default(),
        });
        s.apply(Event::WorkspaceUnsaved {
            device: "d".into(),
            counts: aemu_core::UnsavedCounts::default(),
        });
        assert_eq!(s.workspace_saves.len(), 1, "only Save outcomes");
        assert!(matches!(
            s.window_events.as_slice(),
            [
                WindowEvent::Workspace(Event::WorkspaceSaved { .. }),
                WindowEvent::Workspace(Event::WorkspaceUnsaved { .. }),
            ]
        ));
        s.apply(Event::WorkspaceClosed { device: "d".into() });
        assert!(s.links.is_empty());
    }

    #[test]
    fn workspace_notice_is_an_info_banner() {
        let mut s = ViewState::new();
        s.apply(Event::WorkspaceNotice("Created Bank app.".into()));
        assert!(
            s.messages
                .iter()
                .any(|m| m.title == "Created Bank app."
                    && m.kind == crate::widgets::MessageKind::Info),
            "{:?}",
            s.messages
        );
    }

    #[test]
    fn workspaces_are_kept_and_listed_again_when_devices_change() {
        let mut s = ViewState::new();
        let w = aemu_core::WorkspaceSummary {
            id: "0123456789abcdef".into(),
            name: "Bank app".into(),
            device: None,
            device_present: false,
            open_on: None,
            traffic_parts: 0,
            captures: 0,
            bytes: 0,
            updated: None,
            imported: false,
            damaged: false,
            missing_parts: 0,
        };
        s.apply(Event::Workspaces(vec![w.clone()]));
        assert_eq!(s.workspaces, [w]);
        s.apply(Event::Devices(vec![sample_device()]));
        assert!(std::mem::take(&mut s.want_workspaces), "a device came");
        let running = DeviceSummary {
            state: aemu_core::RunState::Running,
            ..sample_device()
        };
        s.apply(Event::Devices(vec![running]));
        assert!(!s.want_workspaces, "only its state changed");
        s.apply(Event::Devices(vec![]));
        assert!(s.want_workspaces, "the device went");
        // An import says so, its name as plain text.
        s.apply(Event::WorkspaceImported(aemu_core::ImportReport {
            id: "0123456789abcdef".into(),
            name: "a\u{202e}b\nc".into(),
            skipped_entries: 0,
            missing_parts: vec![],
            notes_cut: false,
            certificate_dropped: false,
            from_session: false,
            assessment_dropped: false,
            lab_dropped: false,
            annotations_restored: 0,
            annotations_kept: vec![],
            annotations_dropped: 0,
            annotations_from: None,
        }));
        // The report dialog says what the import did (no banner).
        assert!(s.messages.is_empty());
        let report = s.import_report.as_ref().expect("the report dialog");
        assert_eq!(report.report.id, "0123456789abcdef");
    }

    #[test]
    fn suppressions_are_kept_per_workspace() {
        let mut s = ViewState::new();
        let mut a = aemu_core::Assessment::default();
        a.suppress(
            aemu_core::SuppressKey::note("com.a", "n"),
            "fine",
            aemu_core::OffsetDateTime::UNIX_EPOCH,
        )
        .unwrap();
        s.apply(Event::Suppressions {
            id: "0123456789abcdef".into(),
            list: a.suppressions.clone(),
        });
        assert_eq!(*s.suppressions["0123456789abcdef"], a.suppressions);
        s.apply(Event::Suppressions {
            id: "0123456789abcdef".into(),
            list: vec![],
        });
        assert!(s.suppressions["0123456789abcdef"].is_empty());
    }

    #[test]
    fn lab_state_is_kept_per_workspace() {
        let mut s = ViewState::new();
        let draft = aemu_core::PackDraft {
            title: "Lab".into(),
            challenges: vec![aemu_core::DraftChallenge {
                id: "c1".into(),
                title: "First".into(),
                ..aemu_core::DraftChallenge::default()
            }],
            flags: vec![zeroize::Zeroizing::new("FLAG{a1b2c3d4}".into())],
            ..aemu_core::PackDraft::default()
        };
        let view = aemu_core::LabView::new(aemu_core::build_pack(draft).unwrap());
        let ws = "0123456789abcdef";
        s.apply(Event::Lab {
            id: ws.into(),
            update: aemu_core::LabUpdate::Loaded(view.clone()),
        });
        assert_eq!(*s.labs[ws], view);
        // Handed on too: its answer ends a Load lab… in the tab.
        assert_eq!(s.window_events.len(), 1);
        s.window_events.clear();
        // Its other answers go to the windows' Workspace tabs.
        s.apply(Event::Lab {
            id: ws.into(),
            update: aemu_core::LabUpdate::Flag(aemu_core::FlagCheck::Wrong),
        });
        assert!(matches!(
            s.window_events.as_slice(),
            [WindowEvent::Workspace(Event::Lab {
                id,
                update: aemu_core::LabUpdate::Flag(aemu_core::FlagCheck::Wrong)
            })] if id == ws
        ));
        // A failure is said, and handed on too.
        let before = s.messages.len();
        s.apply(Event::Lab {
            id: ws.into(),
            update: aemu_core::LabUpdate::Failed(err(aemu_core::FLAG_CHECK_FAILED)),
        });
        assert_eq!(s.messages.len(), before + 1);
        assert_eq!(s.window_events.len(), 2);
    }

    #[test]
    fn redirect_rows_are_kept_per_device() {
        let mut s = ViewState::new();
        let row = aemu_core::RedirectRow {
            package: "com.a".into(),
            packages: vec!["com.a".into(), "com.b".into()],
            uid: 10_123,
            other_ports: 2,
            failed: false,
        };
        s.apply(Event::Redirect {
            device: "dev_1".into(),
            rows: vec![row.clone()],
        });
        // Kept with the device's traffic state, for its window (which may
        // open later).
        assert_eq!(s.traffic["dev_1"].redirects, [row]);
        s.apply(Event::Redirect {
            device: "dev_1".into(),
            rows: vec![],
        });
        assert!(s.traffic["dev_1"].redirects.is_empty());
    }

    #[test]
    fn export_events_reach_the_open_dialog_only() {
        use crate::export_dialog::ExportDialog;
        const WS: &str = "0123456789abcdef";
        let preview = aemu_core::ExportPreview {
            traffic: vec![("t-one".into(), 10, 1)],
            captures: vec![],
            notes_bytes: 0,
            notes_secret_kinds: vec![],
            rules: 0,
            secret_rules: 0,
            suppressions: 0,
            secret_suppressions: 0,
            has_certificate: false,
            snapshot: None,
            over_import_caps: vec![],
            secret_pause_condition: false,
            annotation_apps: vec![],
            annotation_apps_left_out: 0,
        };
        let mut s = ViewState::new();
        // Without a dialog, the events change nothing and show nothing.
        s.apply(Event::WorkspaceExportPreview {
            id: WS.into(),
            preview: preview.clone(),
        });
        s.apply(Event::WorkspaceProgress {
            id: WS.into(),
            seq: 1,
            done: 1,
            total: 2,
        });
        assert!(s.export.is_none() && s.messages.is_empty());
        s.export = Some(ExportDialog::new(WS, "Bank app"));
        s.apply(Event::WorkspaceExportPreview {
            id: WS.into(),
            preview: preview.clone(),
        });
        assert!(s.export.as_ref().unwrap().preview.is_some());
        let dest = std::path::PathBuf::from("/tmp/x/out.aemuworkspace");
        let seq_of = |c: Option<aemu_core::Command>| match c {
            Some(aemu_core::Command::Workspace(aemu_core::WorkspaceCommand::Export {
                seq,
                ..
            })) => seq,
            _ => panic!("an export"),
        };
        let first = seq_of(s.export.as_mut().unwrap().start(dest.clone()));
        // Closed while it runs, and opened again for a second export.
        s.export = Some(ExportDialog::new(WS, "Bank app"));
        s.apply(Event::WorkspaceExportPreview {
            id: WS.into(),
            preview: preview.clone(),
        });
        let dest2 = std::path::PathBuf::from("/tmp/x/out2.aemuworkspace");
        let second = seq_of(s.export.as_mut().unwrap().start(dest2.clone()));
        assert_ne!(first, second);
        // The first export's late progress and failure are not the new
        // dialog's; the failure is a banner.
        s.apply(Event::WorkspaceProgress {
            id: WS.into(),
            seq: first,
            done: 1,
            total: 2,
        });
        assert_eq!(s.export.as_ref().unwrap().progress(), Some((0, 10)));
        let no = UserError {
            title: aemu_core::EXPORT_FAILED.into(),
            next_step: "No".into(),
            details: String::new(),
        };
        s.apply(Event::WorkspaceExportFailed {
            id: WS.into(),
            seq: first,
            error: no.clone(),
        });
        assert_eq!(s.messages.len(), 1);
        assert!(s.export.as_ref().unwrap().exporting());
        s.messages.clear();
        s.apply(Event::WorkspaceProgress {
            id: WS.into(),
            seq: second,
            done: 1,
            total: 2,
        });
        assert_eq!(s.export.as_ref().unwrap().progress(), Some((1, 2)));
        // Its own failure goes to the dialog, not to a banner.
        s.apply(Event::WorkspaceExportFailed {
            id: WS.into(),
            seq: second,
            error: no.clone(),
        });
        assert!(s.messages.is_empty());
        assert!(!s.export.as_ref().unwrap().exporting());
        // Saved ends the progress (and says so in a banner too).
        s.export.as_mut().unwrap().start(dest.clone()).unwrap();
        s.apply(Event::Saved {
            what: "Workspace".into(),
            path: dest.clone(),
        });
        assert!(!s.export.as_ref().unwrap().exporting());
        assert_eq!(s.messages.len(), 1);
        // Closed: a later failure is a banner.
        s.export = None;
        s.apply(Event::WorkspaceExportFailed {
            id: WS.into(),
            seq: second,
            error: no,
        });
        assert_eq!(s.messages.len(), 2);
    }

    #[test]
    fn failed_install_is_reported_for_the_wizard() {
        let mut s = ViewState::new();
        s.apply(Event::ComponentProgress(ComponentEvent::Failed {
            path: "system-images;x".into(),
            error: err("no"),
        }));
        assert_eq!(
            s.finished_installs,
            [("system-images;x".to_string(), false)]
        );
    }

    #[test]
    fn rejected_install_and_create_answers_reach_the_wizard() {
        let mut s = ViewState::new();
        s.apply(Event::InstallRejected {
            path: "p".into(),
            error: err("busy"),
        });
        assert_eq!(s.finished_installs, [("p".to_string(), false)]);
        s.apply(Event::DeviceCreated(Err(err("bad name"))));
        s.apply(Event::DeviceCreated(Ok("id".into())));
        assert_eq!(s.device_answers, [false, true]);
        assert_eq!(s.messages.len(), 2, "one banner per failure, no more");
    }

    #[test]
    fn a_device_certificate_error_shows_once_and_goes_when_settled() {
        use aemu_core::{CertCurrency, CertStatus, TrustStore};
        let mut s = ViewState::new();
        let with_state = |state: RunState| {
            let mut d = sample_device();
            d.state = state;
            d
        };
        let failed = |device: &str| Event::CertFailed {
            device: Some(device.into()),
            error: UserError {
                title: "Couldn't check the certificate on d".into(),
                next_step: "x".into(),
                details: "the device didn't run the script".into(),
            },
        };
        let checked = Event::DeviceCert {
            device: "d".into(),
            status: CertStatus::Trusted(TrustStore::System),
            currency: CertCurrency::Current,
            identity: None,
            detail: None,
        };
        s.apply(Event::Devices(vec![with_state(RunState::Running)]));
        s.apply(failed("d"));
        s.apply(failed("d"));
        assert_eq!(s.messages.len(), 1, "the same error replaces the old one");
        // The same error for another device is its own banner.
        s.apply(failed("e"));
        assert_eq!(s.messages.len(), 2);
        // A later good check clears that device's error only.
        s.apply(checked);
        assert_eq!(s.messages.len(), 1);
        assert_eq!(s.messages[0].device.as_deref(), Some("e"));
        // Stopping (or restarting) the device clears its errors.
        s.apply(failed("d"));
        s.apply(Event::Error(err("Unrelated")));
        assert_eq!(s.messages.len(), 3);
        s.apply(Event::Devices(vec![with_state(RunState::Stopping)]));
        let left: Vec<_> = s.messages.iter().map(|m| m.device.clone()).collect();
        assert_eq!(left, [Some("e".to_owned()), None]);
    }

    #[test]
    fn a_good_check_clears_only_the_devices_check_error() {
        use aemu_core::{CertCurrency, CertStatus};
        let mut s = ViewState::new();
        let mut d = sample_device();
        d.state = RunState::Running;
        s.apply(Event::Devices(vec![d]));
        let failed = |title: &str| Event::CertFailed {
            device: Some("d".into()),
            error: err(title),
        };
        s.apply(failed("Couldn't check the certificate on d"));
        s.apply(failed("Couldn't install the certificate on d"));
        s.apply(Event::DeviceCert {
            device: "d".into(),
            status: CertStatus::Unknown("Use Verify to check".into()),
            currency: CertCurrency::Current,
            identity: None,
            detail: None,
        });
        let left: Vec<_> = s.messages.iter().map(|m| m.title.as_str()).collect();
        assert_eq!(left, ["Couldn't install the certificate on d"]);
    }

    #[test]
    fn certs_events_reach_the_device_and_the_dialog() {
        use aemu_core::{CertCurrency, CertStatus, IdentityStatus, IdentityView};
        let mut s = ViewState::new();
        // A device names an identity the list doesn't hold: ask once.
        let cert = |identity: &str| Event::DeviceCert {
            device: "d".into(),
            status: CertStatus::NotTrusted,
            currency: CertCurrency::Current,
            identity: Some(identity.into()),
            detail: Some("no root\u{1b}".into()),
        };
        s.apply(cert("0123456789abcdef"));
        assert!(std::mem::take(&mut s.want_identities));
        s.apply(cert("0123456789abcdef"));
        assert!(!s.want_identities, "asked once");
        let t = &s.traffic["d"];
        assert_eq!(t.cert_seq, 2);
        assert_eq!(
            t.cert.as_ref().map(|c| c.status.clone()),
            Some(CertStatus::NotTrusted)
        );
        // The list is kept, with a number that changes.
        s.apply(Event::Identities(vec![IdentityView {
            id: "0123456789abcdef".into(),
            name: "Default".into(),
            created: "2026-12-16".into(),
            expires: "2028-12-16".into(),
            fingerprint: "ab".repeat(32),
            status: IdentityStatus::Active,
            is_default: true,
            devices: vec![],
        }]));
        assert_eq!((s.identities.len(), s.identities_seq), (1, 1));
        // A device's error goes to its button (and a banner); one without
        // a device to the dialog.
        s.apply(Event::CertFailed {
            device: Some("d".into()),
            error: err("Couldn't install the certificate on d"),
        });
        let e = s.traffic.get_mut("d").and_then(|t| t.cert_error.take());
        assert!(e.is_some_and(|e| e.starts_with("Couldn't install")));
        s.apply(Event::CertFailed {
            device: None,
            error: err("Couldn't rotate the identity"),
        });
        let note = s.cert_note.clone().expect("note");
        assert!(!note.ok && note.text.starts_with("Couldn't rotate") && note.seq == 1);
        s.apply(Event::Saved {
            what: "Certificate".into(),
            path: "/tmp/ca.pem".into(),
        });
        let note = s.cert_note.clone().expect("note");
        assert!(note.ok && note.seq == 2, "{note:?}");
    }

    #[test]
    fn a_cert_error_before_the_first_device_list_stays() {
        // An attached device's check can answer before the list that shows
        // it running: that is this run's error, not an earlier one's.
        let mut s = ViewState::new();
        s.apply(Event::CertFailed {
            device: Some("d".into()),
            error: err("Couldn't check the certificate on d"),
        });
        let mut d = sample_device();
        d.state = RunState::Running;
        s.apply(Event::Devices(vec![d]));
        assert_eq!(s.messages.len(), 1);
    }

    #[test]
    fn a_cert_error_after_the_device_stopped_goes_when_it_starts_again() {
        let mut s = ViewState::new();
        let with_state = |state: RunState| {
            let mut d = sample_device();
            d.state = state;
            d
        };
        s.apply(Event::Devices(vec![with_state(RunState::Running)]));
        s.apply(Event::Devices(vec![with_state(RunState::Stopped)]));
        // A check that was still running when the device stopped.
        s.apply(Event::CertFailed {
            device: Some("d".into()),
            error: err("Couldn't check the certificate on d"),
        });
        s.apply(Event::Error(err("Unrelated")));
        assert_eq!(s.messages.len(), 2);
        s.apply(Event::Devices(vec![with_state(RunState::Starting)]));
        let left: Vec<_> = s.messages.iter().map(|m| m.title.as_str()).collect();
        assert_eq!(left, ["Unrelated"]);
        // An attach (stopped straight to running) counts as a start too.
        s.apply(Event::Devices(vec![with_state(RunState::Stopped)]));
        s.apply(Event::CertFailed {
            device: Some("d".into()),
            error: err("Couldn't check the certificate on d"),
        });
        s.apply(Event::Devices(vec![with_state(RunState::Running)]));
        assert_eq!(s.messages.len(), 1);
    }

    #[test]
    fn a_failed_device_keeps_the_details_of_its_error() {
        let mut s = ViewState::new();
        let with_state = |state: RunState| {
            let mut d = sample_device();
            d.state = state;
            d
        };
        s.apply(Event::Devices(vec![with_state(RunState::Starting)]));
        s.apply(Event::Error(UserError {
            title: "Couldn't start".into(),
            next_step: String::new(),
            details: "exit code Some(1)\nstderr tail".into(),
        }));
        s.apply(Event::Devices(vec![with_state(RunState::Failed(
            "x".into(),
        ))]));
        assert_eq!(s.failure_details["d"], "exit code Some(1)\nstderr tail");
        // A later, unrelated error doesn't replace them.
        s.apply(Event::Error(err("other")));
        s.apply(Event::Devices(vec![with_state(RunState::Failed(
            "x".into(),
        ))]));
        assert_eq!(s.failure_details["d"], "exit code Some(1)\nstderr tail");
        // Started again: forgotten.
        s.apply(Event::Devices(vec![with_state(RunState::Starting)]));
        assert!(s.failure_details.is_empty());
    }

    #[test]
    fn saved_filters_update_the_settings_quietly() {
        let mut s = ViewState::new();
        s.apply(Event::Settings {
            settings: Settings::default(),
            restart_required: false,
        });
        s.apply(Event::SavedFilters(vec![aemu_core::SavedFilter {
            name: "Errors".into(),
            query: "level:error".into(),
        }]));
        assert_eq!(s.settings.as_ref().map(|x| x.saved_filters.len()), Some(1));
        assert!(s.messages.is_empty(), "no 'Settings saved.' for a filter");
    }

    #[test]
    fn saved_rules_update_the_settings_quietly() {
        let mut s = ViewState::new();
        s.apply(Event::Settings {
            settings: Settings::default(),
            restart_required: false,
        });
        let rules = aemu_core::MatchReplaceSettings {
            rules: aemu_core::presets(),
        };
        s.apply(Event::MatchReplaceSettings(rules.clone()));
        assert_eq!(
            s.settings.as_ref().map(|x| x.match_replace.clone()),
            Some(rules)
        );
        assert!(s.messages.is_empty(), "no 'Settings saved.' for a rule");
    }

    #[test]
    fn traffic_prefs_update_the_settings_quietly() {
        let mut s = ViewState::new();
        s.apply(Event::Settings {
            settings: Settings::default(),
            restart_required: false,
        });
        let prefs = aemu_core::TrafficPrefs {
            columns: Some(vec!["path".into()]),
            filters_open: true,
        };
        s.apply(Event::TrafficPrefs(prefs.clone()));
        assert_eq!(s.settings.as_ref().map(|x| x.traffic.clone()), Some(prefs));
        assert!(s.messages.is_empty(), "no 'Settings saved.' for a column");
    }

    #[test]
    fn proxy_events_are_kept_per_device_for_its_window() {
        use aemu_core::{CertCurrency, CertStatus, TrustStore};
        let mut s = ViewState::new();
        let state = |on| Event::ProxyState {
            device: "d".into(),
            on,
            port: on.then_some(4000),
            quic_blocked: None,
            error: None,
        };
        s.apply(state(true));
        s.apply(state(true));
        let t = s.traffic.get("d").expect("kept");
        assert!(t.proxy.on && t.proxy.port == Some(4000));
        assert_eq!(t.proxy_seq, 2, "every answer counts, also an equal one");
        // A failed export or decode is no proxy answer: the switch (its
        // pending state and real error) is left alone, and no device entry
        // is made for a flow of an unknown device.
        for (device, title) in [
            ("d", aemu_core::HAR_EXPORT_FAILED),
            ("gone", aemu_core::DECODE_FAILED),
        ] {
            s.apply(Event::ProxyState {
                device: device.into(),
                on: false,
                port: None,
                quic_blocked: None,
                error: Some(aemu_core::UserError {
                    title: title.into(),
                    next_step: String::new(),
                    details: String::new(),
                }),
            });
        }
        let t = s.traffic.get("d").expect("kept");
        assert!(t.proxy.on && t.proxy_seq == 2, "unchanged");
        assert!(!s.traffic.contains_key("gone"));
        s.window_events.clear();
        s.apply(Event::ProxyNotice {
            device: "d".into(),
            message: "A proxy set outside the app was left alone".into(),
        });
        s.apply(Event::HostIsolation {
            device: "d".into(),
            state: HostIsolation::Blocked,
        });
        s.apply(Event::DeviceCert {
            device: "d".into(),
            status: CertStatus::Trusted(TrustStore::System),
            currency: CertCurrency::Current,
            identity: None,
            detail: None,
        });
        let t = s.traffic.get("d").expect("kept");
        assert!(t.notice.is_some() && t.system_trusted);
        assert_eq!(t.isolation, Some(HostIsolation::Blocked));
        // Flow changes go to every window, once per batch.
        s.apply(Event::FlowsChanged);
        s.apply(Event::FlowsChanged);
        assert_eq!(s.window_events.len(), 1);
        assert!(matches!(
            s.window_events[0],
            WindowEvent::Traffic(Event::FlowsChanged)
        ));
    }

    #[test]
    fn a_device_clock_reaches_the_windows() {
        let mut s = ViewState::new();
        s.apply(Event::DeviceClock {
            device: "d".into(),
            clock: Ok(aemu_core::DeviceClock {
                offset_secs: 0,
                skew_secs: 1,
            }),
        });
        assert!(matches!(
            s.window_events.as_slice(),
            [WindowEvent::Traffic(Event::DeviceClock { device, clock: Ok(_) })] if device == "d"
        ));
    }

    #[test]
    fn a_pcap_recorder_state_reaches_the_traffic_tabs() {
        let mut s = ViewState::new();
        s.apply(Event::CaptureRecorder {
            device: "d".into(),
            recording: Some(aemu_core::PcapRecording {
                started: 1,
                size: 24,
            }),
        });
        assert!(matches!(
            s.window_events.as_slice(),
            [WindowEvent::Traffic(Event::CaptureRecorder { device, .. })] if device == "d"
        ));
    }

    #[test]
    fn intercept_events_reach_the_traffic_tabs() {
        let mut s = ViewState::new();
        let changed = |device: &str| Event::InterceptChanged {
            device: device.into(),
        };
        s.apply(Event::InterceptState {
            device: "d".into(),
            on: true,
            error: None,
        });
        s.apply(changed("d"));
        s.apply(changed("d"));
        s.apply(changed("e"));
        s.apply(Event::InterceptRefused {
            device: "d".into(),
            id: aemu_core::HeldId(1),
            reason: "It isn't held any more".into(),
        });
        assert!(
            matches!(
                s.window_events.as_slice(),
                [
                    WindowEvent::Traffic(Event::InterceptState { on: true, .. }),
                    WindowEvent::Traffic(Event::InterceptChanged { device: a }),
                    WindowEvent::Traffic(Event::InterceptChanged { device: b }),
                    WindowEvent::Traffic(Event::InterceptRefused { .. }),
                ] if a == "d" && b == "e"
            ),
            "{:?}",
            s.window_events
        );
        assert!(s.messages.is_empty());
    }

    #[test]
    fn search_progress_reaches_the_traffic_tabs_once_per_window() {
        let mut s = ViewState::new();
        let progress = |window: &str| Event::SearchProgress {
            window: window.into(),
        };
        s.apply(progress("d"));
        s.apply(progress("d"));
        s.apply(progress("e"));
        assert!(
            matches!(
                s.window_events.as_slice(),
                [
                    WindowEvent::Traffic(Event::SearchProgress { window: a }),
                    WindowEvent::Traffic(Event::SearchProgress { window: b }),
                ] if a == "d" && b == "e"
            ),
            "{:?}",
            s.window_events
        );
    }

    #[test]
    fn highlights_state_is_kept_and_changes_reach_the_windows_once() {
        let mut s = ViewState::new();
        assert!(s.highlights.is_none());
        let words = vec![aemu_core::HighlightWord {
            pattern: "abc".into(),
            regex: false,
            match_case: false,
            color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Teal),
            on: true,
            session_only: false,
        }];
        let (matcher, problems) = aemu_core::Highlighter::compile(&words, 3);
        s.apply(Event::Highlights(aemu_core::HighlightsState {
            words,
            problems,
            matcher: std::sync::Arc::new(matcher),
            warning: None,
        }));
        assert_eq!(
            s.highlights.as_ref().map(|h| h.matcher.generation()),
            Some(3)
        );
        s.apply(Event::HighlightsChanged);
        s.apply(Event::HighlightsChanged);
        assert!(
            matches!(
                s.window_events.as_slice(),
                [WindowEvent::Traffic(Event::HighlightsChanged)]
            ),
            "{:?}",
            s.window_events
        );
    }

    #[test]
    fn findings_changes_and_report_answers_reach_the_traffic_tabs() {
        let mut s = ViewState::new();
        s.apply(Event::FindingsChanged);
        s.apply(Event::FindingsChanged);
        s.apply(Event::Saved {
            what: aemu_core::SAVED_FINDINGS.into(),
            path: "/tmp/f.md".into(),
        });
        assert!(
            matches!(
                s.window_events.as_slice(),
                [
                    WindowEvent::Traffic(Event::FindingsChanged),
                    WindowEvent::Traffic(Event::Saved { .. }),
                ]
            ),
            "{:?}",
            s.window_events
        );
    }

    #[test]
    fn hsts_answers_reach_the_traffic_tabs() {
        let mut s = ViewState::new();
        s.apply(Event::RemoveHsts {
            device: "d".into(),
            on: true,
            error: None,
        });
        s.apply(Event::ChromeHsts {
            device: "d".into(),
            result: Ok(aemu_core::CHROME_HSTS_NONE.into()),
        });
        assert!(matches!(
            s.window_events.as_slice(),
            [
                WindowEvent::Traffic(Event::RemoveHsts { on: true, .. }),
                WindowEvent::Traffic(Event::ChromeHsts { .. }),
            ]
        ));
        assert!(s.messages.is_empty());
    }
}
