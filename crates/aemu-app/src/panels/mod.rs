//! The developer tools panel on the right of a device window: one tab at a
//! time (Apps, Logcat, Traffic, Frida, Processes, Device, Files, Shell, adb, Workspace), a notice for the last tool
//! result, and the rules for files dropped on the window.
//!
//! The panel's width is the window's width beyond the screen and the toolbar.
//! The device window can't be resized by hand, except in width while the
//! panel is open: that changes the panel only. Opening the panel widens the
//! window by the panel's width ([`DEFAULT_PANEL_WIDTH`] until the user
//! changes it) and closing it narrows it again; the device screen keeps its
//! size (see [`window_size_with_panel`]).

pub mod adb;
pub mod adb_complete;
pub mod app_detail;
pub mod app_report;
pub mod apps;
pub mod assessment;
pub mod capture;
pub mod certs;
pub mod classes;
pub mod clipboard;
pub mod compare;
pub mod context;
pub mod deeplinks;
pub mod device;
pub mod editor;
pub mod endpoints;
pub mod files;
pub mod find;
pub mod finding_explain;
pub mod findings;
pub mod frida;
pub mod h2tab;
pub mod hexbuf;
pub mod hexview;
pub mod highlight;
pub mod highlights;
pub mod imagepreview;
pub mod inspector;
pub mod intercept;
pub mod intruder;
pub mod keys;
pub mod keystore;
pub mod lab;
pub mod launcher;
pub mod lines;
pub mod listnav;
pub mod logbuffer;
pub mod logcat;
pub mod logquery_bar;
pub mod marks;
pub mod memsearch;
pub mod menu;
pub mod patch;
pub mod processes;
pub mod rawedit;
pub mod redirect;
pub mod repeater;
pub mod rules;
pub mod scripts;
pub mod shell;
pub mod sweep;
pub mod syntax;
pub mod table;
pub mod terminal;
pub mod text;
pub mod timeline;
pub mod tlsreject;
pub mod traces;
pub mod traffic;
pub mod traffic_filters;
pub mod viewer;
pub mod watch;
pub mod workspace;
pub mod wsview;

pub use adb::AdbView;
pub use apps::AppsView;
pub use context::{AppContext, context_chip};
pub use files::FilesView;
pub use frida::FridaTab;
pub use logcat::LogcatView;
pub use processes::ProcessesView;
pub use shell::ShellView;
pub use traffic::TrafficView;
pub use workspace::WorkspaceTab;

use crate::device_window::fit_window;
use crate::pickers::Pick;
use crate::toolbar::{NAV_BAR_HEIGHT, TOOLBAR_WIDTH};
use crate::widgets::{self, Message, MessageKind, muted};
use aemu_core::{
    Command, DeviceClock, DeviceKind, FlowPart, FlowSummary, HighlightSource, HighlightWord,
    Highlighter, HighlightsState, JumpTarget, MatchList, ToolUpdate, TrafficHighlights, UserError,
    WordKey,
};
use egui::{Button, Ui, Vec2, vec2};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use timeline::TimelineAction;
use traffic::TrafficMode;

/// Width of the developer panel, in points, until the user changes it.
pub const DEFAULT_PANEL_WIDTH: f32 = aemu_core::DEFAULT_PANEL_WIDTH as f32;
/// The least and the most the panel can be made, in points.
pub const MIN_PANEL_WIDTH: f32 = aemu_core::MIN_PANEL_WIDTH as f32;
pub const MAX_PANEL_WIDTH: f32 = aemu_core::MAX_PANEL_WIDTH as f32;
/// Seconds an info notice stays; errors stay until dismissed.
pub const NOTICE_SECONDS: f64 = 6.0;
/// Shown when files other than APKs are dropped outside the Files tab.
pub const ONLY_APKS: &str =
    "Only .apk files can be installed. To copy other files, open Files and drop them there.";

/// The panel's tabs, in tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelKind {
    Apps,
    Logcat,
    Traffic,
    Frida,
    Processes,
    Device,
    Files,
    Shell,
    Adb,
    Workspace,
    Highlights,
}

impl PanelKind {
    pub const ALL: [PanelKind; 11] = [
        PanelKind::Apps,
        PanelKind::Logcat,
        PanelKind::Traffic,
        PanelKind::Frida,
        PanelKind::Processes,
        PanelKind::Device,
        PanelKind::Files,
        PanelKind::Shell,
        PanelKind::Adb,
        PanelKind::Workspace,
        PanelKind::Highlights,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PanelKind::Apps => "Apps",
            PanelKind::Logcat => "Logcat",
            PanelKind::Traffic => "Traffic",
            PanelKind::Frida => "Frida",
            PanelKind::Processes => "Processes",
            PanelKind::Device => device::TAB,
            PanelKind::Files => "Files",
            PanelKind::Shell => "Shell",
            PanelKind::Adb => "adb",
            PanelKind::Workspace => "Workspace",
            PanelKind::Highlights => highlights::TAB,
        }
    }
}

/// The value of `all` whose `Debug` name is `name` (how the per-device
/// view settings store a choice); `None` for a name no longer known.
pub fn named<T: Copy + std::fmt::Debug>(all: &[T], name: Option<&str>) -> Option<T> {
    let name = name?;
    all.iter().copied().find(|v| format!("{v:?}") == name)
}

/// Whether a tab works on this kind of device, or why not.
pub fn panel_availability(_kind: PanelKind, _device: DeviceKind) -> Result<(), &'static str> {
    Ok(())
}

/// Window inner size for a device screen of `screen` points with a panel
/// `panel` points wide (0: closed): the screen plus the toolbar, the panel
/// and the navigation bar. If that is wider or higher than 90% of the monitor, the
/// screen shrinks just enough, keeping its aspect (no bars beside it).
pub fn window_size_with_panel(screen: Vec2, panel: f32, monitor: Option<Vec2>) -> Vec2 {
    fit_window(screen, chrome(panel), monitor)
}

/// The bars around the device screen: the toolbar and the panel (`panel`
/// points wide, 0 when closed) beside it, the navigation bar under it.
pub fn chrome(panel: f32) -> Vec2 {
    vec2(TOOLBAR_WIDTH + panel, NAV_BAR_HEIGHT)
}

/// What to do with files dropped on the device window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropPlan {
    Install(Vec<PathBuf>),
    Push(Vec<PathBuf>),
}

/// Files dropped while the Files tab shows are copied to its folder; else
/// `.apk` files are installed and anything else is refused with a message.
pub fn plan_drop(
    paths: Vec<PathBuf>,
    files_tab_showing: bool,
) -> (Option<DropPlan>, Option<&'static str>) {
    if paths.is_empty() {
        return (None, None);
    }
    if files_tab_showing {
        return (Some(DropPlan::Push(paths)), None);
    }
    let total = paths.len();
    let apks: Vec<PathBuf> = paths.into_iter().filter(|p| is_apk(p)).collect();
    let message = (apks.len() < total).then_some(ONLY_APKS);
    let plan = (!apks.is_empty()).then_some(DropPlan::Install(apks));
    (plan, message)
}

fn is_apk(path: &std::path::Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
}

/// The actions that are running (see `ToolCommand::action_key`), with the
/// bytes a transfer has copied so far: their buttons show busy and can't
/// start the same action twice.
#[derive(Debug, Default, Clone)]
pub struct Busy(HashMap<String, Option<u64>>);

impl Busy {
    pub fn is(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub fn start(&mut self, key: String) {
        self.0.entry(key).or_insert(None);
    }

    pub fn end(&mut self, key: &str) {
        self.0.remove(key);
    }

    pub fn progress(&mut self, key: &str, bytes: u64) {
        if let Some(b) = self.0.get_mut(key) {
            *b = Some(bytes);
        }
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The package of the backup that runs, if any, with its bytes so far.
    pub fn backup(&self) -> Option<(&str, Option<u64>)> {
        self.0
            .iter()
            .find_map(|(k, b)| Some((k.strip_prefix(aemu_core::BACKUP_KEY_PREFIX)?, *b)))
    }

    /// The running file transfer, if any, with its bytes so far.
    pub fn transfer(&self) -> Option<Option<u64>> {
        self.0
            .iter()
            .find(|(k, _)| is_transfer_key(k))
            .map(|(_, b)| *b)
    }
}

fn is_transfer_key(key: &str) -> bool {
    aemu_core::keys::is_transfer(key)
}

/// A device window's developer tools: which tab is open, the last notice and
/// the state of each tab.
#[derive(Debug)]
pub struct Tools {
    /// The open tab; `None` while the panel is closed.
    pub panel: Option<PanelKind>,
    /// The tab the panel opens with next time.
    pub last: PanelKind,
    pub notice: Option<Message>,
    /// The tab the notice belongs to (the one that was open when it came); it
    /// shows only there, and goes when another tab opens unless it's an error.
    pub notice_tab: Option<PanelKind>,
    /// The file the notice is about (Show in Finder).
    pub notice_path: Option<PathBuf>,
    /// The running actions.
    pub busy: Busy,
    /// The text field to put the keyboard in on the next pass (the adb or
    /// shell tab was just opened by a click on its tab).
    pub focus_input: bool,
    /// When the notice was first on screen (window time); `None` until then,
    /// so an info notice gets its full time even if it arrives while the
    /// window isn't drawn.
    pub notice_at: Option<f64>,
    pub apps: AppsView,
    pub logcat: LogcatView,
    pub processes: ProcessesView,
    pub files: FilesView,
    pub shell: ShellView,
    pub adb: AdbView,
    pub traffic: TrafficView,
    pub frida: FridaTab,
    /// The Processes tab's Search memory window (its hits in memory only).
    pub memsearch: memsearch::MemSearchView,
    pub workspace: WorkspaceTab,
    pub device: device::DeviceTab,
    /// The user's own actions on the device, for the Timeline (the core's,
    /// in memory only).
    pub markers: Vec<aemu_core::Marker>,
    /// The Frida traces (the core's store), for the Frida tab and the
    /// Traffic tab's Save session.
    pub traces: Option<traces::SharedTraces>,
    /// Custom script runs' kept output (the core's), for the Frida tab's Output
    /// panel.
    pub output: Option<traces::SharedOutput>,
    /// Class listings and watched calls (the core's memory-only stores),
    /// for the Frida tab's Classes and Watched calls.
    pub inspect: Option<watch::SharedInspect>,
    /// The app the Logcat, Files and Processes tabs are scoped to.
    pub context: Option<AppContext>,
    /// The context changed since the tabs last looked (see
    /// [`Tools::take_context_change`]).
    pub context_changed: bool,
    /// A file picker a tab asked for; the window opens it once its lock is
    /// released.
    pub pick: Option<Pick>,
    /// How tall the strips over the panel's bottom were in the last pass (0
    /// when there are none): the tab leaves that room at its bottom.
    strip_height: f32,
    /// The device's clock, read once per device run.
    pub clock: Option<DeviceClock>,
    /// A `Command::DeviceClock` is out.
    clock_asked: bool,
    /// Reading the clock failed in this run (asked again only on request).
    clock_failed: bool,
    /// A jump between Traffic and Logcat waiting for the clock.
    pending_jump: Option<Jump>,
    /// What the Workspace tab asked of the window (the library).
    window_requests: Vec<workspace::TabRequest>,
    pub highlights: highlights::HighlightsTab,
    /// The highlight words in use (the core's), for marking text.
    pub highlighter: Arc<Highlighter>,
    /// This window's matches from its own sources (not Traffic).
    pub matches: MatchList,
    /// The core's Traffic matches of the store shown, every device's.
    traffic_hl: Arc<TrafficHighlights>,
    /// `Event::HighlightsChanged` came (or the window is new): pull them.
    traffic_hl_stale: bool,
    /// The Findings matches of this device's flows, and the matcher that
    /// lists them a frame's share at a time.
    findings_hl: highlights::Relisted<()>,
    findings_matcher: finding_explain::FindingsMatcher,
    /// Matches the device's traces (into `matches`), and how far: calls
    /// checked and in all.
    trace_matcher: traces::TraceMatcher,
    trace_progress: (usize, usize),
    /// The App analysis matches, per package (at most `MAX_REPORT_APPS`,
    /// the least recently viewed going first), and the report request and words
    /// the shown app's were made for.
    reports_hl: highlights::Relisted<String>,
    report_made: Option<(String, u64, u64)>,
    /// The workspace's suppressions and the "Not an issue…" and
    /// assessment report dialogs (M7 F10).
    pub assessment: assessment::AssessmentState,
    /// The device's per-app redirects and their consent (M7 F21).
    pub redirect: redirect::RedirectState,
}

/// The most Logcat lines matched with the highlight words per frame.
const REMATCH_LINES: usize = 5_000;

/// A jump between Traffic and Logcat that needs the device's clock.
#[derive(Debug, Clone)]
enum Jump {
    /// "Show Logcat around this" on this flow.
    LogcatAround(Box<FlowSummary>),
    /// "Show traffic before this crash" on the Logcat line numbered so.
    TrafficBefore(u64),
}

impl Default for Tools {
    fn default() -> Self {
        Tools {
            panel: None,
            last: PanelKind::Apps,
            notice: None,
            notice_tab: None,
            notice_path: None,
            busy: Busy::default(),
            focus_input: false,
            notice_at: None,
            apps: AppsView::default(),
            logcat: LogcatView::default(),
            processes: ProcessesView::default(),
            files: FilesView::default(),
            shell: ShellView::default(),
            adb: AdbView::default(),
            traffic: TrafficView::default(),
            frida: FridaTab::default(),
            memsearch: memsearch::MemSearchView::default(),
            workspace: WorkspaceTab::default(),
            device: device::DeviceTab::default(),
            markers: Vec::new(),
            traces: None,
            output: None,
            inspect: None,
            context: None,
            context_changed: false,
            pick: None,
            strip_height: 0.0,
            clock: None,
            clock_asked: false,
            clock_failed: false,
            pending_jump: None,
            window_requests: Vec::new(),
            highlights: highlights::HighlightsTab::default(),
            highlighter: Arc::new(Highlighter::empty()),
            matches: MatchList::default(),
            traffic_hl: Arc::default(),
            traffic_hl_stale: true,
            findings_hl: highlights::Relisted::default(),
            findings_matcher: finding_explain::FindingsMatcher::default(),
            trace_matcher: traces::TraceMatcher::default(),
            trace_progress: (0, 0),
            reports_hl: highlights::Relisted::with_cap(highlights::MAX_REPORT_APPS),
            report_made: None,
            assessment: assessment::AssessmentState::default(),
            redirect: redirect::RedirectState::default(),
        }
    }
}

impl Tools {
    /// The device's view settings as they are now (saved by the window).
    ///
    /// Never part of them, by owner decision (binding): the Intercept
    /// switch and the Match & Replace master switch (both start off every
    /// run), Remove HSTS (per device, never saved), the Repeater tabs
    /// (memory only), and nothing secret: no flow data, bodies or device
    /// output. Shell and adb keep only their own command history store.
    pub fn ui_state(&self) -> aemu_core::DeviceUiState {
        aemu_core::DeviceUiState {
            version: aemu_core::UI_STATE_VERSION,
            window: aemu_core::WindowUi {
                tab: Some(format!("{:?}", self.last)),
            },
            traffic: self.traffic.ui_state(),
            logcat: self.logcat.ui_state(),
            apps: self.apps.ui_state(),
            processes: self.processes.ui_state(),
            files: self.files.ui_state(),
            frida: self.frida.ui_state(),
            device: self.device.ui_state(),
        }
    }

    /// Takes back the device's saved view settings (the window opens). A
    /// tab that is unknown or not available on `device` stays the default.
    pub fn restore_ui(&mut self, s: &aemu_core::DeviceUiState, device: DeviceKind) {
        if let Some(tab) = named(&PanelKind::ALL, s.window.tab.as_deref())
            .filter(|k| panel_availability(*k, device).is_ok())
        {
            self.last = tab;
        }
        self.traffic.restore_ui(&s.traffic);
        self.logcat.restore_ui(&s.logcat);
        self.apps.restore_ui(&s.apps);
        self.processes.restore_ui(&s.processes);
        self.files.restore_ui(&s.files);
        self.frida.restore_ui(&s.frida);
        self.device.restore_ui(&s.device);
    }

    /// Opens the panel on its last tab, or closes it.
    pub fn toggle(&mut self) {
        // A list's keyboard goes with the panel.
        self.release_keys();
        self.panel = match self.panel {
            Some(_) => None,
            None => Some(self.last),
        };
    }

    pub fn open(&mut self, kind: PanelKind) {
        // Leaving the Files tab with unsaved edits in its viewer asks first.
        if self.panel == Some(PanelKind::Files)
            && kind != PanelKind::Files
            && self
                .files
                .ask_edits(viewer::save::AfterEdits::LeaveTab(kind))
        {
            return;
        }
        if self.panel != Some(kind) {
            self.release_keys();
            // A result of another tab doesn't follow to this one; an error
            // waits for its tab.
            if self
                .notice
                .as_ref()
                .is_some_and(|m| m.kind == MessageKind::Info)
                && self.notice_tab.is_some_and(|t| t != kind)
            {
                self.dismiss_notice();
            }
        }
        self.panel = Some(kind);
        self.last = kind;
    }

    /// Shows the log of process `pid`: the Logcat query becomes `pid:<pid>`
    /// and the Logcat tab opens.
    pub fn open_logcat_for_pid(&mut self, pid: u32) {
        self.logcat.set_query(&format!("pid:{pid}"));
        self.open(PanelKind::Logcat);
    }

    /// "Show Logcat around this": the Logcat query becomes the flow's app
    /// (when known) and [`aemu_core::AROUND`] each side of it in the
    /// device's time, and the Logcat tab opens. Without the device's clock
    /// it is asked for first; the filter follows when it arrives.
    pub fn show_logcat_around(&mut self, flow: &FlowSummary, out: &mut Vec<Command>) {
        match self.clock {
            Some(clock) => {
                self.logcat
                    .set_query(&timeline::logcat_around_query(flow, clock));
                self.open(PanelKind::Logcat);
            }
            None => {
                self.pending_jump = Some(Jump::LogcatAround(Box::new(flow.clone())));
                self.ask_clock(&flow.device, out);
            }
        }
    }

    /// "Show traffic before this crash" on Logcat line `line_index` (a
    /// crash or ANR): Traffic opens on Flows, filtered to the line's app
    /// and from [`aemu_core::BEFORE_CRASH`] before to
    /// [`aemu_core::AFTER_CRASH`] after it in this computer's time. Without
    /// the device's clock it is asked for first (on the next pass).
    pub fn show_traffic_before(&mut self, line_index: usize) {
        let Some(seq) = self.logcat.buffer.seq_at(line_index) else {
            return;
        };
        match self.clock {
            Some(clock) => self.traffic_before(seq, clock),
            None => self.pending_jump = Some(Jump::TrafficBefore(seq)),
        }
    }

    fn traffic_before(&mut self, seq: u64, clock: DeviceClock) {
        let buffer = &self.logcat.buffer;
        let Some(index) = buffer.index_of_seq(seq) else {
            self.set_notice(Message::info("That log line is no longer kept"));
            return;
        };
        let app = buffer.app_at(index).and_then(timeline::filter_app);
        let at = buffer
            .line(index)
            .and_then(|l| aemu_core::parse_log_time_ms(&l.time))
            .and_then(|ms| {
                timeline::host_time_of_log(ms, aemu_core::OffsetDateTime::now_utc(), clock)
            });
        let Some(at) = at else {
            self.set_notice(Message::info("That log line has no time to go by"));
            return;
        };
        let query = timeline::traffic_before_query(app, at);
        self.traffic.set_query(&query);
        self.traffic.set_mode(TrafficMode::Flows);
        self.open(PanelKind::Traffic);
    }

    /// Asks the core for the device's clock unless that is under way.
    fn ask_clock(&mut self, id: &str, out: &mut Vec<Command>) {
        if !self.clock_asked {
            self.clock_asked = true;
            out.push(Command::DeviceClock(id.to_owned()));
        }
    }

    /// The core's answer to `Command::DeviceClock`: a jump waiting for it
    /// goes on, or says why it can't.
    pub fn set_clock(&mut self, clock: Result<DeviceClock, UserError>) {
        self.clock_asked = false;
        match clock {
            Ok(c) => {
                self.clock = Some(c);
                self.clock_failed = false;
                match self.pending_jump.take() {
                    Some(Jump::LogcatAround(flow)) => {
                        self.logcat
                            .set_query(&timeline::logcat_around_query(&flow, c));
                        self.open(PanelKind::Logcat);
                    }
                    Some(Jump::TrafficBefore(seq)) => self.traffic_before(seq, c),
                    None => {}
                }
            }
            Err(e) => {
                self.clock_failed = true;
                if self.pending_jump.take().is_some() {
                    self.set_notice(Message::error(e));
                }
            }
        }
    }

    /// The device's clock is to be read again (its run changed).
    fn forget_clock(&mut self) {
        self.clock = None;
        self.clock_failed = false;
        self.pending_jump = None;
    }

    /// Shows Logcat line `seq` (from the Timeline): Logcat opens with the
    /// line chosen; a filter that hides it goes.
    pub fn show_line(&mut self, seq: u64) {
        self.logcat.show_line(seq);
        self.open(PanelKind::Logcat);
    }

    /// What the Timeline view asked for.
    fn timeline_action(&mut self, action: TimelineAction, id: &str, out: &mut Vec<Command>) {
        match action {
            TimelineAction::ShowFlow(flow) => self.traffic.show_flow(id, flow),
            TimelineAction::ShowLine(seq) => self.show_line(seq),
            TimelineAction::StartLogcat => self.logcat.start(id, out),
            TimelineAction::ReadClock => {
                self.clock_failed = false;
                self.ask_clock(id, out);
            }
        }
    }

    /// Hands the Timeline view what it needs from the other tabs (Logcat's
    /// app events only when they changed, at most once a second) and asks
    /// for the device's clock once per run.
    fn feed_timeline(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.traffic.mode() != TrafficMode::Timeline {
            return;
        }
        let context = self.context_package().map(str::to_owned);
        let t = &mut self.traffic.timeline;
        t.context = context;
        t.logcat_running = self.logcat.running;
        t.clock = self.clock;
        t.clock_failed = self.clock_failed;
        let newest = |m: &[aemu_core::Marker]| (m.len(), m.last().map(|m| m.id));
        if newest(&t.actions) != newest(&self.markers) {
            t.actions.clone_from(&self.markers);
        }
        let buffer = &self.logcat.buffer;
        t.offer_logs(std::time::Instant::now(), buffer.version(), || {
            buffer.markers()
        });
        if self.clock.is_none() && !self.clock_failed && self.traffic.running {
            self.ask_clock(id, out);
        }
    }

    /// Hands the TLS rejections view the device's Frida state (asked for
    /// once per device run on a running Research device, as the Frida tab
    /// does).
    fn feed_tls(&mut self, id: &str, device: DeviceKind, now: f64, out: &mut Vec<Command>) {
        if self.traffic.mode() != TrafficMode::TlsRejections {
            return;
        }
        if device == DeviceKind::Research && self.traffic.running {
            self.frida.ask_view(id, now, out);
        }
        if self.traffic.tls.frida != self.frida.view {
            self.traffic.tls.frida = self.frida.view.clone();
        }
    }

    /// The user clicked the tab `kind`: opens it, and puts the keyboard in
    /// the input of the tabs that have one (a click on the tab is a move
    /// into the panel).
    pub fn click_tab(&mut self, kind: PanelKind) {
        self.open(kind);
        self.focus_input = matches!(kind, PanelKind::Adb | PanelKind::Shell);
    }

    /// The name of the file the viewer has unsaved edits of (the window,
    /// the library's Stop and Delete, and the quit ask about it).
    pub fn unsaved_edit(&self) -> Option<String> {
        self.files.unsaved_edit()
    }

    /// A choice in the unsaved-edit prompt; leaving the Files tab is done
    /// here, and what is left for the window (closing it, a device command)
    /// is returned.
    pub fn edits_choice(
        &mut self,
        id: &str,
        choice: workspace::PromptChoice,
        out: &mut Vec<Command>,
    ) -> Option<viewer::save::AfterEdits> {
        let then = self.files.edits_choice(id, choice, out)?;
        self.after_edits(then)
    }

    /// The prompt's Save ended clean: what waited goes on (see
    /// [`Tools::edits_choice`]).
    pub fn take_edits_done(
        &mut self,
        id: &str,
        out: &mut Vec<Command>,
    ) -> Option<viewer::save::AfterEdits> {
        let then = self.files.take_edits_done(id, out)?;
        self.after_edits(then)
    }

    fn after_edits(&mut self, then: viewer::save::AfterEdits) -> Option<viewer::save::AfterEdits> {
        match then {
            viewer::save::AfterEdits::LeaveTab(kind) => {
                self.open(kind);
                None
            }
            other => Some(other),
        }
    }

    /// Whether a panel list has the keyboard (a row was clicked).
    pub fn has_list_keys(&self) -> bool {
        self.panel.is_some()
            && (self.apps.nav.focused
                || self.logcat.nav.focused
                || self.processes.nav.focused
                || self.files.nav.focused
                || self.traffic.nav.focused
                || self.viewer_has_keys())
    }

    /// The file viewer's hex view has the keyboard (it keeps keys off the
    /// device and owns ⌘L, its Go to, while it has them).
    pub fn viewer_has_keys(&self) -> bool {
        self.panel == Some(PanelKind::Files)
            && self
                .files
                .viewer
                .as_ref()
                .is_some_and(viewer::Viewer::has_keys)
    }

    /// The Files tab shows its folder list (not the viewer or a database):
    /// its ⌘L and ⌘R are the browser's while no text field has the
    /// keyboard.
    pub fn files_browser_shows(&self) -> bool {
        self.panel == Some(PanelKind::Files) && self.files.browser_shows()
    }

    /// Gives the keyboard back to the device screen.
    pub fn release_keys(&mut self) {
        self.apps.nav.release();
        self.logcat.nav.release();
        self.processes.nav.release();
        self.files.nav.release();
        self.traffic.nav.release();
        if let Some(v) = self.files.viewer.as_mut() {
            v.release_keys();
        }
    }

    /// The core's highlight words after a change: the matcher to mark
    /// with, the editor's list, and the matches of words no longer in use
    /// go (a colour or order change keeps them).
    pub fn set_highlights(&mut self, state: &HighlightsState) {
        self.highlighter = Arc::clone(&state.matcher);
        self.highlights.set_state(state);
        let keys: Vec<WordKey> = self
            .highlights
            .applied()
            .iter()
            .map(HighlightWord::key)
            .collect();
        self.matches.retain_words(&keys);
        self.logcat.buffer.matches.retain_words(&keys);
        self.logcat.buffer.set_highlighter(&self.highlighter);
        self.adb.matches.retain_words(&keys);
        self.adb.set_highlighter(&self.highlighter);
        self.shell.retain_words(&keys);
        self.shell.set_highlighter(&self.highlighter);
        self.traffic.set_highlighter(&self.highlighter);
        // The traces' record of what is listed follows the list's own
        // update (`matches` above).
        self.trace_matcher.set_words(&self.highlighter);
        self.frida.set_highlighter(&self.highlighter);
        self.apps.set_highlighter(&self.highlighter);
        self.processes.set_highlighter(&self.highlighter);
        self.files.set_highlighter(&self.highlighter);
        self.findings_hl.retain_words(&keys);
        self.reports_hl.retain_words(&keys);
    }

    /// Lists the Findings of this device's flows when the findings or the
    /// words changed, a frame's share at a time (`FindingsMatcher`): each
    /// flow's titles and details, one entry per flow and word; the source
    /// is replaced when a pass ends.
    fn relist_findings(&mut self, id: &str) {
        let snap = self.traffic.findings_snapshot();
        let store = self.traffic.source().map(|(s, e)| (Arc::clone(s), e));
        let hl = Arc::clone(&self.highlighter);
        let fresh =
            self.findings_matcher
                .step(snap, store.as_ref().map(|(s, e)| (&**s, *e)), id, &hl);
        if let Some(fresh) = fresh {
            self.findings_hl
                .replace((), HighlightSource::Findings, &hl.keys(), fresh);
        }
    }

    /// Matches a frame's share of the rows of the Apps, Processes and Files
    /// lists refreshed (or of the last ones, after a word change); true
    /// while rows are left.
    fn relist_rows(&mut self) -> bool {
        let apps = self.apps.rows_hl.step(highlights::ROWS_PER_FRAME);
        let processes = self.processes.rows_hl.step(highlights::ROWS_PER_FRAME);
        let files = self.files.rows_hl.step(highlights::ROWS_PER_FRAME);
        apps || processes || files
    }

    /// Lists the App analysis of the app whose detail shows when its report
    /// arrived or the words changed: one entry per section and word, that
    /// package's entries replaced. The apps whose detail was viewed least
    /// recently go first (at most `MAX_REPORT_APPS`).
    fn relist_report(&mut self) {
        let Some(d) = &self.apps.detail else {
            return;
        };
        self.reports_hl.touch(&d.package);
        let Some(report) = d.report.report() else {
            return;
        };
        // The request is new for every report asked for (`next_id`).
        let made = (
            d.package.clone(),
            d.report.request,
            self.highlighter.generation(),
        );
        if self.report_made.as_ref() == Some(&made) {
            return;
        }
        let hl = Arc::clone(&self.highlighter);
        let package = d.package.clone();
        let mut fresh = MatchList::default();
        let time = highlights::clock_now();
        for (section, text) in app_report::section_texts(report) {
            fresh.add_text(&hl, HighlightSource::AppAnalysis, &time, &text, || {
                JumpTarget::AppReport {
                    package: package.clone(),
                    section,
                }
            });
        }
        self.reports_hl
            .replace(package, HighlightSource::AppAnalysis, &hl.keys(), fresh);
        self.report_made = Some(made);
    }

    /// The core's Traffic matches (after `Event::HighlightsChanged`); this
    /// window shows device `id`'s, and only those of the store its Traffic
    /// tab shows are listed (and counted).
    pub fn set_traffic_highlights(&mut self, _id: &str, snap: Arc<TrafficHighlights>) {
        self.traffic_hl = snap;
    }

    /// Whether the Traffic matches are to be pulled again (once per
    /// `Event::HighlightsChanged`, and when the window opens).
    pub fn take_highlights_stale(&mut self) -> bool {
        std::mem::take(&mut self.traffic_hl_stale)
    }

    /// `Event::HighlightsChanged` came.
    pub fn highlights_changed(&mut self) {
        self.traffic_hl_stale = true;
    }

    /// Whether the Traffic matches are of the store the Traffic tab shows.
    fn traffic_hl_current(&self) -> bool {
        self.traffic.source_epoch() == Some(self.traffic_hl.epoch)
    }

    /// Device `id`'s Traffic matches in the store shown. Until a new
    /// snapshot comes after a word change, the last one stays (the tab
    /// lists only the words in use, by key).
    fn traffic_matches(&self, id: &str) -> Option<&MatchList> {
        if !self.traffic_hl_current() {
            return None;
        }
        self.traffic_hl.by_device.get(id).map(|l| &**l)
    }

    /// Matches listed on the Highlights tab for device `id`, for the pill.
    /// Every list's entries and those that fell off, over the applied
    /// words (Gone entries count while they are listed). Walks each list's
    /// buckets, never its entries.
    pub fn highlights_count(&self, id: &str) -> u64 {
        let mut lists = self.own_matches();
        lists.extend(self.traffic_matches(id));
        self.highlights.listed_total(&lists)
    }

    /// This window's own match lists (every source but Traffic).
    fn own_matches(&self) -> Vec<&MatchList> {
        let mut lists = vec![
            &self.matches,
            &self.logcat.buffer.matches,
            &self.adb.matches,
        ];
        lists.extend(self.shell.lists());
        lists.extend(self.findings_hl.lists());
        lists.extend(self.frida.matches.lists());
        lists.extend(self.reports_hl.lists());
        lists.extend(self.apps.rows_hl.lists());
        lists.extend(self.processes.rows_hl.lists());
        lists.extend(self.files.rows_hl.lists());
        lists
    }

    /// A tab's label in the strip.
    pub fn tab_label(&self, kind: PanelKind) -> String {
        kind.label().to_string()
    }

    /// What the Highlights tab says is stale or left out.
    pub fn highlight_status(&self) -> Vec<String> {
        let mut status = Vec::new();
        if !self.highlighter.is_empty() {
            status.push(match self.logcat.buffer.unmatched() {
                0 => highlights::LOGCAT_WHEN.to_string(),
                1 => "Logcat: checking 1 line…".to_string(),
                n => format!("Logcat: checking {n} lines…"),
            });
            if self.shell.sessions.iter().any(|s| s.open || s.ended)
                || self.shell.lists().iter().any(|l| l.added() > 0)
            {
                status.push(highlights::SHELL_WHEN.to_string());
            }
            if self.findings_matcher.busy() {
                let (checked, total) = self.findings_matcher.progress();
                status.push(format!(
                    "Findings: checking {checked} of {total} {}…",
                    if total == 1 { "flow" } else { "flows" }
                ));
            }
            let (checked, total) = self.trace_progress;
            if total > 0 {
                status.push(format!(
                    "Traces: {checked} of {total} {} checked",
                    if total == 1 { "call" } else { "calls" }
                ));
            }
            if !self.reports_hl.is_empty() {
                status.push(highlights::APP_ANALYSIS_WHEN.to_string());
            }
            status.extend(self.apps.rows_hl.status());
            status.extend(self.processes.rows_hl.status());
            status.extend(self.files.rows_hl.status());
        }
        if !self.traffic_hl_current() {
            return status;
        }
        let snap = &self.traffic_hl;
        let plural = |n: usize, one: &str, many: &str| {
            if n == 1 {
                format!("1 {one}")
            } else {
                format!("{n} {many}")
            }
        };
        if snap.pending > 0 {
            status.push(format!(
                "Traffic: checking {}…",
                plural(snap.pending, "flow", "flows")
            ));
        }
        if snap.unreadable > 0 {
            status.push(format!(
                "Traffic: {} couldn't be read and {} skipped",
                plural(snap.unreadable, "body", "bodies"),
                if snap.unreadable == 1 { "was" } else { "were" }
            ));
        }
        if snap.devices_left_out > 0 {
            status.push(format!(
                "Traffic: matches on {} more {} weren't kept (at most {} devices)",
                snap.devices_left_out,
                if snap.devices_left_out == 1 {
                    "device"
                } else {
                    "devices"
                },
                aemu_core::MAX_HIGHLIGHT_DEVICES
            ));
        }
        status
    }

    /// Goes to a match's place: opens its tab and shows it, or says why not.
    /// Shell and adb open their tab (their output scrolls and rotates, so
    /// the snippet is the point); a flow opens in Traffic's Flows with the
    /// inspector on the part matched; the other sources come with their
    /// tabs.
    pub fn jump(
        &mut self,
        target: &JumpTarget,
        id: &str,
        out: &mut Vec<Command>,
    ) -> Result<(), &'static str> {
        if let Some(why) = self.gone_in(id, target) {
            return Err(why);
        }
        match target {
            JumpTarget::LogLine { seq } => self.show_line(*seq),
            JumpTarget::Shell => self.open(PanelKind::Shell),
            JumpTarget::Adb => self.open(PanelKind::Adb),
            JumpTarget::Flow { id: flow, part, .. } => {
                self.traffic.show_flow_part(id, *flow, *part)?;
                self.open(PanelKind::Traffic);
            }
            // A finding: its flow, on the inspector's Overview (which
            // explains its findings).
            JumpTarget::Finding { flow, .. } => {
                self.traffic.show_flow_part(id, *flow, FlowPart::Url)?;
                self.open(PanelKind::Traffic);
            }
            JumpTarget::FridaRun { run } => {
                self.frida.open_run(*run);
                self.open(PanelKind::Frida);
            }
            JumpTarget::TraceCall { trace, index } => {
                self.frida.traces.show_call(trace, *index);
                self.open(PanelKind::Frida);
            }
            JumpTarget::AppReport { package, section } => {
                if !self.apps.show_report_section(id, package, *section, out) {
                    return Err(highlights::APP_NOT_OPENED);
                }
                self.open(PanelKind::Apps);
            }
            JumpTarget::App { package } => {
                if !self.apps.select_package(package) {
                    return Err(highlights::ROW_NOT_SHOWN);
                }
                self.open(PanelKind::Apps);
            }
            JumpTarget::Process { pid, .. } => {
                if !self.processes.select_pid(*pid) {
                    return Err(highlights::ROW_NOT_SHOWN);
                }
                self.open(PanelKind::Processes);
            }
            // The folder opens even when the file is gone (it says so).
            JumpTarget::File { dir, name } => {
                self.files
                    .reveal_after_listing(id, dir.clone(), name.clone(), out);
                self.open(PanelKind::Files);
            }
        }
        Ok(())
    }

    /// [`gone_in`](Self::gone_in) on device "d" (tests).
    #[cfg(test)]
    fn gone(&self, target: &JumpTarget) -> Option<&'static str> {
        self.gone_in("d", target)
    }

    /// Why a match's place is gone, if it is. Shell and adb are never gone
    /// (Jump opens the tab); a flow (or a finding's) is gone when another
    /// store is shown than the one it was matched in, or the store dropped
    /// it; a Frida run when the tab no longer lists it; a trace call when
    /// device `id` no longer has its trace; an app when the Apps list no
    /// longer has it; a process when it ended or its pid is another's. A
    /// file is never gone here: Jump opens its folder, which says so.
    fn gone_in(&self, id: &str, target: &JumpTarget) -> Option<&'static str> {
        match target {
            JumpTarget::Finding { epoch, flow } => {
                let kept = self
                    .traffic
                    .source()
                    .filter(|(_, shown)| shown == epoch)
                    .is_some_and(|(store, _)| store.detail(*flow).is_some());
                (!kept).then_some(highlights::FLOW_GONE)
            }
            JumpTarget::FridaRun { run } => {
                (!self.frida.has_run(*run)).then_some(highlights::RUN_GONE)
            }
            JumpTarget::TraceCall { trace, index } => {
                let kept = self.traces.as_ref().is_some_and(|t| {
                    t.0.traces(id).iter().any(|m| {
                        &m.name == trace && usize::try_from(m.events).is_ok_and(|n| *index < n)
                    })
                });
                (!kept).then_some(highlights::TRACE_GONE)
            }
            JumpTarget::AppReport { .. } => None,
            JumpTarget::LogLine { seq } => self
                .logcat
                .buffer
                .index_of_seq(*seq)
                .is_none()
                .then_some(highlights::LINE_GONE),
            JumpTarget::Flow { epoch, id, .. } => {
                let kept = self
                    .traffic
                    .source()
                    .filter(|(_, shown)| shown == epoch)
                    .is_some_and(|(store, _)| store.detail(*id).is_some());
                (!kept).then_some(highlights::FLOW_GONE)
            }
            JumpTarget::App { package } => {
                (!self.apps.has_package(package)).then_some(highlights::APP_GONE)
            }
            JumpTarget::Process { pid, name } => {
                (!self.processes.has_process(*pid, name)).then_some(highlights::PROCESS_GONE)
            }
            JumpTarget::Shell | JumpTarget::Adb | JumpTarget::File { .. } => None,
        }
    }

    /// The Highlights tab, with this window's lists; a Jump clicked goes.
    fn highlights_tab(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let mut tab = std::mem::take(&mut self.highlights);
        let status = self.highlight_status();
        let jump = {
            let mut lists = self.own_matches();
            lists.extend(self.traffic_matches(id));
            tab.ui(ui, &lists, &status, &|t| self.gone_in(id, t), out)
        };
        self.highlights = tab;
        if let Some(target) = jump
            && let Err(why) = self.jump(&target, id, out)
        {
            self.set_notice(Message::info(why));
        }
    }

    /// The saved log queries (the core's); the Logcat tab lists them.
    pub fn set_saved_filters(&mut self, filters: &[aemu_core::SavedFilter]) {
        self.logcat.set_saved_filters(filters);
    }

    /// Folds in a tool's answer for this device.
    pub fn apply(&mut self, update: ToolUpdate) {
        match update {
            ToolUpdate::Failed(e) => {
                self.adb.clipboard.failed();
                self.frida.tool_failed();
                self.set_notice(Message::error(e));
            }
            ToolUpdate::UnpinFailed { package, error } => {
                self.frida.tool_failed();
                self.traffic.tls.unpin_failed(&package, &error);
                self.set_notice(Message::error(error));
            }
            ToolUpdate::Clipboard(state) => self.adb.clipboard.answered(state),
            ToolUpdate::Sim(update) => self.device.apply_sim(update),
            ToolUpdate::Sweep(update) => self.apps.sweep_update(update),
            ToolUpdate::Net(reply) => self.net_answer(reply.cmd, Ok(reply.text)),
            ToolUpdate::NetFailed { cmd, error } => self.net_answer(cmd, Err(error)),
            // The open App report asked; an answer for another app (or a
            // report that's gone) is dropped.
            ToolUpdate::AppLinks { package, result } => {
                self.apps.app_links_update(&package, &result);
            }
            ToolUpdate::Screen(result) => self.device.screen.answer(result),
            ToolUpdate::FileReadFailed { path, error } => {
                self.files.viewer_failed(&path, &error.title);
                self.set_notice(Message::error(error));
            }
            ToolUpdate::AppsFailed(e) => {
                self.apps.failed();
                self.set_notice(Message::error(e));
            }
            ToolUpdate::AppDetail(detail) => self.apps.set_detail(*detail),
            ToolUpdate::AppReport { id, report, .. } => self.apps.set_report(id, report),
            ToolUpdate::AppReportFailed { id, reason } => self.apps.report_failed(id, reason),
            ToolUpdate::RejectionFacts { package, rules, .. } => {
                self.traffic.tls.facts_answered(&package, rules);
            }
            ToolUpdate::RejectionFactsFailed { package, error } => {
                self.traffic.tls.facts_failed(&package, &error);
            }
            ToolUpdate::BackupWaiting { package } => self.apps.backup_asked = Some(package),
            ToolUpdate::AppDetailFailed { package, error } => {
                self.apps.detail_failed(&package, error);
            }
            ToolUpdate::Installed { file_name } => {
                self.apps.stale = true;
                self.set_notice(Message::info(format!("Installed {file_name}")));
            }
            ToolUpdate::Note(text) => {
                self.set_notice(Message::info(text));
            }
            ToolUpdate::DatabaseCopy { remote, local } => {
                self.files.database_copied(&remote, local);
            }
            // The Database view that asked swaps to it; any other copy is
            // closed again.
            ToolUpdate::DatabaseEditCopy(edit) => self.files.database_edit_copy(edit),
            ToolUpdate::DatabaseEditFailed {
                path,
                request,
                error,
            } => {
                // The view says why itself; a failure nobody waits for is
                // still said.
                if !self.files.database_edit_failed(&path, request, &error) {
                    self.set_notice(Message::error(error));
                }
            }
            // The Database view's Save dialog and the viewer's Restore take
            // their own answers; a failure nobody waits for is still said.
            ToolUpdate::DatabaseSaved { .. }
            | ToolUpdate::DatabaseConflict { .. }
            | ToolUpdate::DatabaseSaveFailed { .. } => {
                // An answer no view takes (it closed, or closes now) is
                // said here: never dropped.
                if !self.files.database_save_update(&update) {
                    if let ToolUpdate::DatabaseSaveFailed { error, .. } = update {
                        self.set_notice(Message::error(error));
                    } else if let Some((error, title, next_step)) =
                        viewer::db::untaken_answer(&update)
                    {
                        let kind = if error {
                            MessageKind::Error
                        } else {
                            MessageKind::Info
                        };
                        self.set_notice(Message {
                            kind,
                            next_step,
                            ..Message::info(title)
                        });
                    }
                }
            }
            ToolUpdate::DatabaseCloseRefused { error, .. } => {
                self.set_notice(Message::error(error));
            }
            ToolUpdate::Saved { what, path } => {
                // Only the notice of this file gets its Show button.
                if self.set_notice(Message::info(saved_text(&what, &path))) {
                    self.notice_path = Some(path);
                }
            }
            ToolUpdate::ActionEnded(key) => {
                if key.starts_with(aemu_core::BACKUP_KEY_PREFIX) {
                    self.apps.backup_asked = None;
                }
                if aemu_core::keys::is_db_edit(&key) {
                    self.files.database_edit_ended(&key);
                }
                self.busy.end(&key);
            }
            ToolUpdate::Progress { key, bytes } => self.busy.progress(&key, bytes),
            ToolUpdate::DeviceReset => self.device_reset(),
            ToolUpdate::Done(text) => {
                self.set_notice(Message::info(text));
            }
            ToolUpdate::Apps(apps) => self.apps.set_apps(apps),
            ToolUpdate::Logcat(lines) => self.logcat.lines_arrived(lines),
            ToolUpdate::SystemPid(pid) => self.logcat.stream_started(pid),
            ToolUpdate::LogcatEnded => self.logcat.stream_ended(),
            ToolUpdate::LogcatFailed(e) => self.logcat.failed(&e),
            ToolUpdate::Processes(list) => self.processes.set_list(list),
            ToolUpdate::ProcessesFailed(e) => {
                self.processes.list_failed();
                self.set_notice(Message::error(e));
            }
            ToolUpdate::ProcessDetail(d) => {
                self.processes.set_detail(*d);
                self.take_processes_notice();
            }
            ToolUpdate::ProcessProperties(p) => {
                self.processes.set_properties(*p);
                self.take_processes_notice();
            }
            ToolUpdate::ProcessPropertiesFailed { pid, error } => {
                // The window says so itself; a Go to that waited is told.
                self.processes.properties_error(pid, error);
                self.take_processes_notice();
            }
            ToolUpdate::ProcessDetailFailed { pid, error } => {
                // An answer for a pane that was closed meanwhile is not news
                // (a failed app check only keeps Stop app off).
                let open = self.processes.detail_for == Some(pid);
                self.processes.detail_error(pid);
                if open {
                    self.set_notice(Message::error(error));
                }
                self.take_processes_notice();
            }
            ToolUpdate::Files { path, listing } => self.files.set_listing(&path, listing),
            ToolUpdate::FileContent {
                path,
                facts,
                bytes,
                truncated,
                sha256,
            } => self.files.viewer_content(viewer::FileContentParts {
                path,
                facts,
                bytes: bytes.into_inner(),
                truncated,
                sha256,
            }),
            ToolUpdate::FilePages {
                path,
                first,
                bytes,
                total,
            } => self
                .files
                .viewer_pages(&path, first, bytes.into_inner(), total),
            ToolUpdate::FileSearch {
                request,
                matches,
                done,
            } => self.files.search_update(request, &matches, done.as_ref()),
            ToolUpdate::FileStrings {
                request,
                runs,
                done,
                more,
                stopped,
            } => self
                .files
                .viewer_strings(request, runs.into_inner(), done, more, stopped),
            ToolUpdate::PastePlan {
                dest,
                mode,
                items,
                existing,
                refusal,
            } => self
                .files
                .paste_plan(&dest, mode, &items, &existing, refusal),
            ToolUpdate::FileProperties { request, props } => {
                self.files.viewer_properties(request, &props)
            }
            ToolUpdate::FilePropertiesFailed {
                request,
                path,
                error,
            } => {
                // The viewer's facts say why under the hashes.
                self.files
                    .viewer_properties_failed(request, &path, &error.title);
            }
            // The viewer's Save and Restore backup (its dialogs say how it
            // went), and the unsaved-edit prompt waiting for a save.
            ToolUpdate::FileSaved { .. }
            | ToolUpdate::SaveConflict { .. }
            | ToolUpdate::SaveFailed { .. }
            | ToolUpdate::Backups { .. } => self.files.save_update(&update),
            // Compare takes the backup's bytes, or why they couldn't be read.
            ToolUpdate::BackupContent { path, id, bytes } => {
                self.files
                    .viewer_backup_content(&path, &id, bytes.into_inner());
            }
            ToolUpdate::BackupReadFailed { path, id, error } => {
                self.files.viewer_backup_failed(&path, &id, &error.title);
            }
            // The App report's launcher form takes its own answer; one for a
            // form that is gone is dropped, but a refusal still says why.
            ToolUpdate::LaunchResult { .. } => {
                self.apps.launch_update(&update);
            }
            ToolUpdate::LaunchFailed { ref error, .. } => {
                if !self.apps.launch_update(&update) {
                    self.set_notice(Message::error(error.clone()));
                }
            }
            ToolUpdate::Recent {
                dir,
                minutes,
                listing,
            } => self.files.find.set_recent(dir, minutes, listing),
            ToolUpdate::SecretFindings {
                dir,
                findings,
                truncated,
            } => self.files.find.set_secrets(dir, findings, truncated),
            ToolUpdate::ItemResolved { path, resolved } => {
                self.files.item_resolved(&path, &resolved)
            }
            ToolUpdate::FileOpDone { parent, summary } => {
                self.files.op_done(&parent);
                self.set_notice(Message::info(summary));
            }
            ToolUpdate::FilesFailed { path, error } => {
                if self.files.list_failed(&path) {
                    self.set_notice(Message::error(error));
                }
            }
            // Output of a session that was closed may still arrive.
            ToolUpdate::ShellData {
                session,
                epoch,
                bytes,
            } => {
                // Only the session its tab asked for (Restart replaces it).
                if let Some(tab) = self.shell.live_tab(session, epoch) {
                    tab.push_data(bytes.into_inner());
                }
            }
            ToolUpdate::ShellOpened {
                session,
                root,
                epoch,
                request,
            } => {
                if let Some(tab) = self.shell.tab_mut(session)
                    && tab.open
                    && tab.is_request(request)
                {
                    tab.opened(root, epoch);
                }
            }
            ToolUpdate::ShellStalled { session, epoch } => {
                if self.shell.live_tab(session, epoch).is_some()
                    && let Some(title) = self.shell.stalled(session)
                {
                    self.set_notice(Message::error(UserError {
                        title,
                        next_step: String::new(),
                        details: shell::SHELL_STALLED_DETAILS.into(),
                    }));
                }
            }
            // Only the stalled session's recovery (or end) takes its notice.
            ToolUpdate::ShellRecovered { session, epoch } => {
                if self.shell.live_tab(session, epoch).is_some() && self.shell.recovered(session) {
                    self.dismiss_stall_notice();
                }
            }
            ToolUpdate::ShellEnded { session, epoch } => {
                if let Some(tab) = self.shell.live_tab(session, epoch) {
                    tab.session_ended();
                    if self.shell.recovered(session) {
                        self.dismiss_stall_notice();
                    }
                }
            }
            ToolUpdate::AdbOutput(lines) => self.adb.push_output(lines.into_inner()),
            ToolUpdate::AdbDone { exit, saved } => self.adb.done(exit, &saved),
            ToolUpdate::AdbFailed(e) => self.adb.failed(&e),
            ToolUpdate::AdbHistory(lines) => self.adb.history_loaded(lines.into_inner()),
            ToolUpdate::ShellHistory(lines) => self.shell.history_loaded(lines.into_inner()),
            ToolUpdate::ShellFailed {
                session,
                request,
                error,
            } => {
                if let Some(tab) = self.shell.tab_mut(session)
                    && tab.open
                    && tab.is_request(request)
                {
                    tab.failed(&error);
                }
            }
        }
    }

    /// adbd restarted (a snapshot was loaded): the tab that shows asks again
    /// (Apps, Processes, Files) or reconnects (Logcat).
    pub fn device_reset(&mut self) {
        // The snapshot may not have the app the context names.
        self.clear_context();
        self.forget_clock();
        self.apps.device_reset();
        self.apps.stale |= self.apps.loaded;
        self.processes.refresh_now();
        self.files.reload();
        self.logcat.reconnect_after_reset();
    }

    /// The notice to show at window time `now`; an info notice expires after
    /// [`NOTICE_SECONDS`] on screen, an error stays until dismissed.
    pub fn notice(&mut self, now: f64) -> Option<&Message> {
        let kind = self.notice.as_ref()?.kind;
        let at = *self.notice_at.get_or_insert(now);
        if kind == MessageKind::Info && now - at >= NOTICE_SECONDS {
            self.dismiss_notice();
            return None;
        }
        self.notice.as_ref()
    }

    /// The panel closed (or the window left it): the log stops streaming and
    /// the shell closes.
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        self.release_keys();
        self.logcat.panel_closed(id, out);
        self.shell.panel_closed(id, out);
        self.adb.panel_closed(id, out);
    }

    /// The device stopped: what the tabs showed is out of date.
    pub fn device_stopped(&mut self) {
        self.busy.clear();
        self.forget_clock();
        self.clear_context();
        self.release_keys();
        self.apps.device_stopped();
        self.logcat.device_stopped();
        self.processes.device_stopped();
        self.files.device_stopped();
        self.shell.device_stopped();
        self.adb.device_stopped();
        self.traffic.device_stopped();
        self.frida.device_stopped();
        self.memsearch.device_stopped();
        self.device.device_stopped();
    }

    /// The device's markers of the user's own actions (all of them, oldest
    /// first), for the Timeline.
    pub fn set_markers(&mut self, markers: Vec<aemu_core::Marker>) {
        self.markers = markers;
    }

    /// The answer to a network, Doze or App Standby command: App Standby's
    /// go to the app detail, the rest to the Device tab.
    fn net_answer(&mut self, cmd: aemu_core::NetCommand, result: Result<String, UserError>) {
        match &cmd {
            aemu_core::NetCommand::SetInactive { package, .. }
            | aemu_core::NetCommand::GetInactive(package) => {
                if let Some(view) = self.apps.detail.as_mut()
                    && view.package == *package
                {
                    view.standby.answer(&cmd, result);
                }
            }
            _ => self.device.apply_net(cmd, result),
        }
    }

    pub fn dismiss_notice(&mut self) {
        self.notice = None;
        self.notice_at = None;
        self.notice_tab = None;
        self.notice_path = None;
    }

    /// A message of ours (not from the device) as an error notice.
    pub fn error(&mut self, title: &str) {
        self.set_notice(Message::error(UserError {
            title: title.to_string(),
            next_step: String::new(),
            details: String::new(),
        }));
    }

    /// Shows `message`, unless it is information and an error shows (the
    /// error stays until dismissed). Returns whether it was shown.
    fn set_notice(&mut self, message: Message) -> bool {
        if message.kind == MessageKind::Info
            && self
                .notice
                .as_ref()
                .is_some_and(|m| m.kind == MessageKind::Error)
        {
            return false;
        }
        self.notice = Some(message);
        self.notice_at = None;
        self.notice_tab = self.panel;
        self.notice_path = None;
        true
    }

    /// The device folder dropped files are copied to: the Files tab's folder
    /// while it shows (for a drop at `pos`, the list's folder row there).
    pub fn drop_folder_at(&self, pos: Option<egui::Pos2>) -> Option<String> {
        match self.panel {
            Some(PanelKind::Files) => self.files.drop_folder_at(pos),
            _ => None,
        }
    }

    /// The strips over the bottom of the panel's contents (nothing moves
    /// when they come and go): the running transfer with its Cancel, and the
    /// notice of the open tab. `bottom_left` is where the contents end,
    /// `width` their width. (The Shell tab has a band of its own instead.)
    pub fn overlay(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        bottom_left: egui::Pos2,
        width: f32,
        now: f64,
        out: &mut Vec<Command>,
    ) {
        let message = self.notice_for_tab(now);
        let transfer = self.busy.transfer();
        if message.is_none() && transfer.is_none() {
            self.strip_height = 0.0;
            return;
        }
        self.repaint_for_notice(ctx, now);
        let shown = egui::Area::new(egui::Id::unique(("panel-strips", id)))
            .order(egui::Order::Foreground)
            .fixed_pos(bottom_left)
            .pivot(egui::Align2::LEFT_BOTTOM)
            .interactable(true)
            .show(ctx, |ui| {
                ui.set_width(width);
                if let Some(bytes) = transfer {
                    let text = match bytes {
                        Some(b) => format!("Copying… {}", crate::model::format_bytes(b)),
                        None => "Copying…".to_string(),
                    };
                    let buttons = widgets::StripButtons {
                        cancel: true,
                        ..Default::default()
                    };
                    let action = widgets::strip(ui, &text, "", MessageKind::Info, buttons);
                    if action.cancel {
                        out.push(Command::Tool {
                            id: id.to_string(),
                            cmd: aemu_core::ToolCommand::CancelTransfer,
                        });
                    }
                    ui.add_space(4.0);
                }
                if let Some(message) = message {
                    let action = draw_notice(ui, &message, self.notice_path.is_some());
                    self.notice_action(action, id, out);
                }
            });
        // The tab leaves this room free from the next pass on.
        let height = shown.response.rect.height();
        if (height - self.strip_height).abs() > 0.5 {
            self.strip_height = height;
            ctx.request_repaint();
        }
    }

    /// The notice to show on the open tab, if it belongs to it.
    fn notice_for_tab(&mut self, now: f64) -> Option<Message> {
        let (tab, panel) = (self.notice_tab, self.panel);
        self.notice(now)
            .filter(|_| tab.is_none() || tab == panel)
            .cloned()
    }

    /// Takes the stalled-shell notice away (the shell restarted or recovered).
    fn dismiss_stall_notice(&mut self) {
        if self
            .notice
            .as_ref()
            .is_some_and(|m| shell::is_stall_title(&m.title))
        {
            self.dismiss_notice();
        }
    }

    /// A stall notice whose session is no longer stalled (its tab closed) goes.
    fn sync_stall_notice(&mut self) {
        if self.shell.stalled_session().is_none() {
            self.dismiss_stall_notice();
        }
    }

    /// Closes the Shell tab's session tab at `index` (its adb child ends).
    #[cfg(test)]
    pub fn close_shell_session(&mut self, index: usize, id: &str, out: &mut Vec<Command>) {
        self.shell.close_session(index, id, out);
        self.sync_stall_notice();
    }

    /// What a click on the notice's strip asks for.
    fn notice_action(&mut self, action: widgets::StripAction, id: &str, out: &mut Vec<Command>) {
        if action.reveal
            && let Some(path) = &self.notice_path
        {
            aemu_platform::reveal_in_file_manager(path);
        }
        if action.restart {
            self.shell.restart_stalled(id, out);
        }
        if action.dismissed || action.restart {
            self.dismiss_notice();
        }
    }

    /// Does what the Workspace tab asked of the other tabs; what it asks of
    /// the window (the library) stays for the window.
    fn workspace_requests(&mut self, out: &mut Vec<Command>) {
        for request in self.workspace.take_requests() {
            match request {
                workspace::TabRequest::ShowTraffic => self.open(PanelKind::Traffic),
                workspace::TabRequest::Summarize(path) => {
                    self.traffic.show_capture_summary(path, out);
                    self.open(PanelKind::Traffic);
                }
                workspace::TabRequest::PickTrafficFile(id) => {
                    self.pick = Some(Pick::WorkspaceTrafficFile { id });
                }
                workspace::TabRequest::AssessmentReport => self.assessment.want_report = true,
                workspace::TabRequest::Lab(lab::LabRequest::Pick(pick)) => self.pick = Some(pick),
                workspace::TabRequest::Lab(lab::LabRequest::UseAsHighlight(format)) => {
                    let note = match aemu_core::with_flag_format(&self.highlights.words, &format) {
                        Ok(words) => {
                            out.push(Command::SetHighlights(words));
                            lab::HIGHLIGHT_ADDED.to_owned()
                        }
                        Err(e) => lab::clean_block(&e, 300),
                    };
                    self.workspace.lab.set_note(note);
                }
                other @ (workspace::TabRequest::NewFromDevice
                | workspace::TabRequest::OpenLibrary
                | workspace::TabRequest::CloseWorkspace) => self.window_requests.push(other),
            }
        }
    }

    /// The workspace's suppressions as the app last heard them; whether
    /// the window must redraw.
    pub fn set_suppressions(&mut self, list: Option<Arc<Vec<aemu_core::Suppression>>>) -> bool {
        let ws = self.workspace.link.as_ref().map(|l| l.id.clone());
        self.assessment.set(ws.as_deref(), list)
    }

    /// The lab of the workspace open on the device (M7 F18), as the app
    /// last heard it; whether the window must redraw.
    pub fn set_lab(&mut self, view: Option<Arc<aemu_core::LabView>>) -> bool {
        self.workspace.lab.set_view(view)
    }

    /// The device's redirect rows (M7 F21) for every view that shows them;
    /// true if they changed.
    pub fn set_redirects(&mut self, rows: &[aemu_core::RedirectRow]) -> bool {
        if self.redirect.rows == rows {
            return false;
        }
        self.redirect.set_rows(rows.to_vec());
        self.traffic.redirects = rows.to_vec();
        self.frida.redirected = redirect::redirected(rows);
        true
    }

    /// The redirect switches the app detail view and the Frida tab asked
    /// for: on opens the consent (never switched on without it), off goes
    /// at once; and the detail view's jumps to Traffic.
    pub fn redirect_requests(&mut self, id: &str, now: f64, out: &mut Vec<Command>) {
        if let Some((package, on)) = self.apps.redirect_request.take() {
            self.redirect.request(id, &package, on, now, out);
        }
        if let Some(package) = self.frida.take_redirect_ask() {
            self.redirect.request(id, &package, true, now, out);
        }
        if let Some(query) = self.apps.show_traffic.take() {
            self.traffic.set_query(&query);
            self.traffic.set_mode(TrafficMode::Flows);
            self.open(PanelKind::Traffic);
        }
    }

    /// The assessment report of device `id` (M7 F10 D10.3): this window's
    /// findings and TLS rejections (the traffic shown), the App analysis
    /// reports analysed here, the workspace's suppressions, its lab and notes as
    /// edited. Times at this computer's offset. Nothing else: no command
    /// run and no script.
    pub fn report_input(&self, id: &str, kind: DeviceKind) -> Option<aemu_core::ReportInput> {
        let link = self.workspace.link.as_ref()?;
        let mut items = self.traffic.report_items(id, kind);
        let mut apps = self.traffic.report_apps(id);
        let mut analysed = Vec::new();
        for r in self.apps.analysed() {
            items.extend(app_report::report_items(r));
            apps.insert(r.manifest.package.clone());
            analysed.push(r.manifest.package.clone());
        }
        items.truncate(aemu_core::MAX_REPORT_ITEMS);
        let device = self
            .workspace
            .details
            .as_ref()
            .and_then(|d| d.manifest.device.as_ref())
            .map_or_else(|| id.to_owned(), |d| d.display_name.clone());
        Some(aemu_core::ReportInput {
            workspace: link.name.clone(),
            range: self
                .traffic
                .report_range(id)
                .map(|(a, b)| (aemu_core::local_time(a), aemu_core::local_time(b))),
            saved: aemu_core::local_time(aemu_core::OffsetDateTime::now_utc()),
            devices: vec![device],
            apps: apps.into_iter().collect(),
            analysed,
            items,
            suppressions: self.assessment.cx.list.to_vec(),
            notes: self.workspace.notes.clone(),
            app_version: aemu_platform::app_version().to_owned(),
            // The lab as this window shows it, so the preview numbers its
            // secret-looking pieces as the report will (M7 D10.3).
            lab: self.workspace.lab.view().map(|v| Box::new((**v).clone())),
        })
    }

    /// The views' "Not an issue…" requests, and the dialogs (M7 F10).
    fn assessment_ui(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        kind: DeviceKind,
        out: &mut Vec<Command>,
    ) {
        let mut actions = self.traffic.take_suppress_actions();
        actions.extend(self.apps.take_suppress_actions());
        self.assessment.apply(actions, out);
        // The report first asks for the app facts every TLS rejection
        // needs (drawn or not), and waits for them up to a limit.
        if std::mem::take(&mut self.assessment.want_report) && self.workspace.link.is_some() {
            self.traffic.ask_report_facts(id, kind, out);
            self.assessment.gathering = Some(std::time::Instant::now());
        }
        if let Some(since) = self.assessment.gathering {
            let waiting = self.traffic.report_facts_pending(id, kind);
            if waiting == 0 || since.elapsed() >= assessment::REPORT_FACTS_WAIT {
                self.assessment.gathering = None;
                if let (Some(link), Some(input)) =
                    (self.workspace.link.clone(), self.report_input(id, kind))
                {
                    self.assessment.report = Some(assessment::ReportDialog::new(&link.id, input));
                }
            } else if assessment::gathering_ui(ctx, waiting) {
                self.assessment.gathering = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        if let Some(d) = &mut self.assessment.dialog
            && assessment::suppress_dialog_ui(ctx, d, out)
        {
            self.assessment.dialog = None;
        }
        if let Some(d) = &mut self.assessment.report {
            let (pick, closed) = assessment::report_dialog_ui(ctx, d);
            if let Some(pick) = pick {
                self.pick = Some(pick);
            }
            if closed {
                self.assessment.report = None;
            }
        }
    }

    /// What the Workspace tab asked of the window.
    pub fn take_window_requests(&mut self) -> Vec<workspace::TabRequest> {
        std::mem::take(&mut self.window_requests)
    }

    /// Asks for a pass when the info notice on screen expires.
    pub fn repaint_for_notice(&self, ctx: &egui::Context, now: f64) {
        if let (Some(m), Some(at)) = (&self.notice, self.notice_at)
            && m.kind == MessageKind::Info
        {
            let left = (NOTICE_SECONDS - (now - at)).max(0.0);
            ctx.request_repaint_after(Duration::from_secs_f64(left + 0.05));
        }
    }

    /// The panel's contents: the tab row, the notice and the open tab.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        now: f64,
        out: &mut Vec<Command>,
    ) {
        // Whatever the tab: the workspace open on the device and its Save.
        workspace::workspace_header(ui, &mut self.workspace, out);
        // The views offer "Not an issue…" for the workspace open here.
        if self.assessment.cx.workspace.as_deref()
            != self.workspace.link.as_ref().map(|l| l.id.as_str())
        {
            // Another workspace: its list comes from the app.
            let ws = self.workspace.link.as_ref().map(|l| l.id.clone());
            self.assessment.set(ws.as_deref(), None);
        }
        self.traffic.set_suppress(&self.assessment.cx);
        self.apps.set_suppress(&self.assessment.cx);
        // The Search memory window stays while another tab shows.
        let runs = self
            .frida
            .view
            .as_ref()
            .map_or(&[][..], |v| v.runs.as_slice());
        let frida = self.frida.memory_availability().map_or(Ok(()), Err);
        self.memsearch.ui(ui.ctx(), id, runs, frida, now, out);
        let pill = highlights::pill_text(self.highlights_count(id));
        ui.horizontal_wrapped(|ui| {
            for kind in PanelKind::ALL {
                let available = panel_availability(kind, device);
                let selected = self.panel == Some(kind);
                let response = ui.add_enabled(
                    available.is_ok(),
                    Button::selectable(selected, self.tab_label(kind)),
                );
                let counted = pill.as_deref().filter(|_| kind == PanelKind::Highlights);
                if let Some(count) = counted {
                    // The count is part of the tab's name, not only a colour.
                    let name = format!("{}, {} matches", kind.label(), count);
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(egui::Role::Button, true, selected, &name)
                    });
                    // The tab itself is the control; the pill only shows.
                    highlights::count_pill(ui, count);
                }
                match available {
                    Err(reason) => {
                        response.on_disabled_hover_text(reason);
                    }
                    Ok(()) => {
                        if response.clicked() {
                            self.click_tab(kind);
                        }
                    }
                }
            }
            context_chip(ui, self);
        });
        ui.separator();
        // The log streams while the panel is open, whatever the tab, and
        // its new lines (or all, after a word change) are matched a frame's
        // share at a time.
        self.logcat.ensure_started(id, out);
        if self.logcat.buffer.rematch(&self.highlighter, REMATCH_LINES) {
            ui.ctx().request_repaint();
        }
        // The Shell's text is listed again when it changed, at most once a
        // second, a frame's share at a time.
        match self.shell.refresh_highlights(now) {
            shell::Refresh::Idle => {}
            shell::Refresh::Working => ui.ctx().request_repaint(),
            shell::Refresh::WaitFor(seconds) => ui
                .ctx()
                .request_repaint_after(Duration::from_secs_f64(seconds.max(0.0))),
        }
        // The shown app's report is listed when it (or the words) change;
        // the Findings and the traces a frame's share at a time.
        self.relist_findings(id);
        if self.findings_matcher.busy() {
            ui.ctx().request_repaint();
        }
        self.relist_report();
        // The rows of the lists refreshed, a frame's share at a time.
        if self.relist_rows() {
            ui.ctx().request_repaint();
        }
        if let Some(t) = self.traces.clone() {
            self.trace_progress =
                self.trace_matcher
                    .step(&*t.0, id, &self.highlighter, &mut self.matches);
            if self.trace_progress.0 < self.trace_progress.1 {
                ui.ctx().request_repaint();
            }
        }
        let Some(kind) = self.panel else {
            return;
        };
        if let Err(reason) = panel_availability(kind, device) {
            muted(ui, reason);
            return;
        }
        let first = out.len();
        let focus_input = std::mem::take(&mut self.focus_input);
        let busy = self.busy.clone();
        self.files.app_context = self.context_package().map(str::to_owned);
        self.processes.app_context = self.context_package().map(str::to_owned);
        self.files.app_debuggable = self.context_package().and_then(|p| self.apps.debuggable(p));
        if self.logcat.context.as_deref() != self.context_package() {
            self.logcat.context = self.context_package().map(str::to_owned);
        }
        if self.take_context_change() {
            self.logcat.context_changed();
        }
        // The strips float over the bottom of the panel; the tab ends above
        // them, so they never cover its last rows (nothing above moves).
        // The terminal's are not: its grid would change with them, so they
        // float over the top of that tab instead (its header).
        let shell = kind == PanelKind::Shell;
        let mut room = ui.available_rect_before_wrap();
        if !shell {
            room.max.y = (room.max.y - self.strip_height).max(room.min.y + 40.0);
        }
        // The terminal tab has a band of its own for the notice.
        let band_action = std::cell::Cell::new(widgets::StripAction::default());
        let band_message = if shell {
            self.repaint_for_notice(ui.ctx(), now);
            self.notice_for_tab(now)
        } else {
            None
        };
        let has_path = self.notice_path.is_some();
        if kind == PanelKind::Traffic {
            self.feed_timeline(id, out);
            // Save session offers the traces it would save.
            let count = self.traces.as_ref().map_or(0, |t| {
                if self.traffic.session_shown() {
                    t.0.loaded().len()
                } else {
                    t.0.traces(id).len()
                }
            });
            self.traffic.set_traces(id, count);
            self.feed_tls(id, device, now, out);
        }
        if kind == PanelKind::Frida && device == DeviceKind::Research && self.apps.wants_list() {
            // The app choice is the Apps tab's list.
            self.apps.request(id, out);
        }
        let redirect_ok =
            redirect::availability(device, self.traffic.running, self.traffic.proxy.on);
        let mut body = ui.new_child(egui::UiBuilder::new().max_rect(room));
        {
            let ui = &mut body;
            match kind {
                PanelKind::Apps => {
                    if let Some(d) = self.apps.detail.as_mut() {
                        d.redirect_in = Some(self.redirect.inputs(&d.package, redirect_ok, now));
                    }
                    // A keystore run the detail view took up (or still
                    // waits for) is asked for its result.
                    if let Some(d) = self.apps.detail.as_mut()
                        && let Some(run) = d.keystore.take_pull(now)
                        && let Some(source) = &self.inspect
                    {
                        let result = source.0.keystore(id, run);
                        d.keystore.result_ready(run, result);
                    }
                    if self.apps.detail.is_some() {
                        self.apps.keystore_in = keystore::KeystoreInputs {
                            device: id.to_owned(),
                            frida: self.frida.memory_availability(),
                            runs: self
                                .frida
                                .view
                                .as_ref()
                                .map(|v| v.runs.clone())
                                .unwrap_or_default(),
                            now,
                        };
                    }
                    self.apps.ui(ui, id, device, &busy, &mut self.pick, out);
                }
                PanelKind::Logcat => self.logcat.ui(ui, id, &busy, out),
                PanelKind::Traffic => self.traffic.ui(ui, id, device, &mut self.pick, out),
                PanelKind::Frida => {
                    let traces = self
                        .traces
                        .as_ref()
                        .map(|t| &*t.0 as &dyn traces::TraceSource);
                    let output = self
                        .output
                        .as_ref()
                        .map(|o| &*o.0 as &dyn traces::OutputSource);
                    let inspect = self
                        .inspect
                        .as_ref()
                        .map(|s| &*s.0 as &dyn watch::InspectSource);
                    self.frida.ui(
                        ui,
                        id,
                        device,
                        &self.apps.apps,
                        traces,
                        output,
                        inspect,
                        now,
                        &mut self.pick,
                        out,
                    );
                }
                PanelKind::Processes => {
                    self.processes.memory_frida = self.frida.memory_availability();
                    self.processes.ui(ui, id, device, now, &busy, out);
                    if let Some((pid, name)) = self.processes.search_memory.take() {
                        self.memsearch.open(pid, &name);
                    }
                }
                PanelKind::Device => {
                    self.device.running = self.traffic.running;
                    self.device.ui(ui, id, &mut self.pick, out);
                }
                PanelKind::Files => self.files.ui(ui, id, device, &busy, &mut self.pick, out),
                PanelKind::Shell => {
                    let mut band = |ui: &mut Ui| {
                        if let Some(m) = &band_message {
                            band_action.set(draw_notice(ui, m, has_path));
                        }
                    };
                    self.shell.ui(ui, id, device, focus_input, &mut band, out);
                }
                PanelKind::Adb => {
                    let context = self.context.as_ref().map(|c| c.package.as_str());
                    self.adb
                        .ui(ui, id, focus_input, context, &self.apps.apps, out);
                }
                PanelKind::Workspace => {
                    if device == DeviceKind::Research && self.traffic.running {
                        // The Frida plan's reasons need the Frida view.
                        self.frida.ask_view(id, now, out);
                    }
                    self.workspace.frida_block = self
                        .frida
                        .plan_availability(device, self.traffic.running)
                        .err();
                    workspace::show_workspace_tab(ui, &mut self.workspace, out);
                }
                PanelKind::Highlights => self.highlights_tab(ui, id, out),
            }
        }
        self.workspace_requests(out);
        self.assessment_ui(ui.ctx(), id, device, out);
        self.redirect_requests(id, now, out);
        self.redirect
            .device_name
            .clone_from(&self.files.device_name);
        self.redirect
            .consent_ui(ui.ctx(), id, redirect_ok, now, out);
        if shell {
            self.notice_action(band_action.get(), id, out);
        }
        // The Properties window shows whatever the tab (a Go to keeps it).
        self.processes.properties_window(ui.ctx(), id, device, out);
        self.files.properties_window(ui.ctx(), id, out);
        self.files.search_windows(ui.ctx(), id, device, &busy, out);
        self.take_processes_notice();
        self.apply_requested_context();
        self.apply_requested_folder(id, out);
        if let Some(pid) = self.processes.jump_to_log.take() {
            self.open_logcat_for_pid(pid);
        }
        if let Some(flow) = self.traffic.take_logcat_around() {
            self.show_logcat_around(&flow, out);
        }
        if let Some(action) = self.traffic.take_timeline_request() {
            self.timeline_action(action, id, out);
        }
        if self.traffic.take_open_frida() {
            self.open(PanelKind::Frida);
        }
        if let Some(index) = self.logcat.jump_to_traffic.take() {
            self.show_traffic_before(index);
        }
        if self.pending_jump.is_some() && self.clock.is_none() {
            self.ask_clock(id, out);
        }
        if self.shell.take_started() {
            self.dismiss_stall_notice();
        }
        self.sync_stall_notice();
        ui.allocate_rect(body.min_rect(), egui::Sense::hover());
        for c in &out[first..] {
            if let Command::Tool { cmd, .. } = c
                && let Some(key) = cmd.action_key()
            {
                self.busy.start(key);
            }
        }
        if let Some(e) = self.logcat.save_error.take() {
            self.set_notice(Message::error(e));
        }
        let rect = ui.max_rect();
        if !shell {
            self.overlay(ui.ctx(), id, rect.left_bottom(), rect.width(), now, out);
        }
    }
}

/// The strip of a notice, with the buttons it needs.
fn draw_notice(ui: &mut Ui, message: &Message, has_path: bool) -> widgets::StripAction {
    let text = if message.next_step.is_empty() {
        message.title.clone()
    } else {
        format!("{} {}", message.title, message.next_step)
    };
    let buttons = widgets::StripButtons {
        dismiss: true,
        reveal: has_path,
        restart: shell::is_stall_title(&message.title),
        ..Default::default()
    };
    widgets::strip(ui, &text, &message.details, message.kind, buttons)
}

fn hash_of(salt: &impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    salt.hash(&mut h);
    h.finish()
}

/// What a click on a list row did.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RowClick {
    pub clicked: bool,
}

/// One list row, as wide as the list and one line high: it can be clicked
/// anywhere that isn't one of the buttons or names the
/// row holds, shows when it is selected (more strongly while its list has
/// the keyboard) and when the pointer is on it. `add` fills it. A disabled
/// list (`enabled` false) takes no clicks.
pub(super) fn list_row(
    ui: &mut Ui,
    salt: impl std::hash::Hash,
    selected: bool,
    keyboard: bool,
    add: impl FnOnce(&mut Ui),
) -> RowClick {
    let height = ui.spacing().interact_size.y;
    let rect = egui::Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), height));
    // First, so the buttons and labels in the row are above it and keep
    // their own clicks.
    let response = ui.interact(
        rect,
        egui::Id::unique(("list-row", ui.scope_id(), hash_of(&salt))),
        egui::Sense::click(),
    );
    let p = crate::theme::palette_of(ui);
    if selected {
        let alpha = if keyboard { 0.35 } else { 0.18 };
        ui.painter()
            .rect_filled(rect, 3.0, p.accent.gamma_multiply(alpha));
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, 3.0, p.elevated.gamma_multiply(0.6));
    }
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
        ui.set_height(height);
        // A selectable label would take the clicks the row is for.
        ui.style_mut().interaction.selectable_labels = false;
        add(ui);
    });
    ui.advance_cursor_after_rect(rect);
    RowClick {
        clicked: response.clicked(),
    }
}

/// Draws a ring around a list that has the keyboard.
pub(super) fn focus_ring(ui: &Ui, rect: egui::Rect, focused: bool) {
    if focused {
        let p = crate::theme::palette_of(ui);
        ui.painter().rect_stroke(
            rect,
            crate::theme::card_radius(),
            egui::Stroke::new(1.5, p.accent),
            egui::StrokeKind::Inside,
        );
    }
}

/// Paints the background of a list that fills the rest of the panel (down to
/// `height` points), so its full extent shows even when it holds few rows.
pub(super) fn list_background(ui: &Ui, height: f32) {
    let rect = egui::Rect::from_min_size(
        ui.available_rect_before_wrap().min,
        vec2(
            ui.available_width(),
            height.min(ui.available_height()).max(0.0),
        ),
    );
    let p = crate::theme::palette_of(ui);
    ui.painter()
        .rect_filled(rect, crate::theme::card_radius(), p.code);
}

/// "<what> saved to <path>", as the library says it for screenshots.
pub fn saved_text(what: &str, path: &std::path::Path) -> String {
    format!("{what} saved to {}", path.display())
}

/// The commands for a drop plan on device `id` (`folder`: where pushed
/// files go).
pub fn drop_commands(id: &str, plan: DropPlan, folder: Option<String>) -> Vec<Command> {
    use aemu_core::ToolCommand;
    let tool = |cmd| Command::Tool {
        id: id.to_string(),
        cmd,
    };
    match plan {
        DropPlan::Install(paths) => paths
            .into_iter()
            .map(|p| tool(ToolCommand::InstallApk(p)))
            .collect(),
        DropPlan::Push(local) => match folder {
            Some(remote_dir) => vec![tool(ToolCommand::Push { local, remote_dir })],
            None => vec![],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Draws the panel with `kind` open in a tall area and returns how far
    /// the contents reach: the bottom of what was drawn and of the area.
    fn filled(setup: impl FnOnce(&mut Tools), kind: PanelKind) -> (f32, f32) {
        drawn(setup, kind).1
    }

    /// [`filled`], with the tools as they ended up.
    fn drawn(setup: impl FnOnce(&mut Tools), kind: PanelKind) -> (Tools, (f32, f32)) {
        let ctx = egui::Context::default();
        let mut tools = Tools::default();
        tools.open(kind);
        let mut setup = Some(setup);
        let mut reach = (0.0, 0.0);
        // The first pass starts the tab's stream (which clears what it
        // shows); then the content arrives, and the next pass measures the
        // text before the last one counts.
        for pass in 0..3 {
            if pass == 1
                && let Some(setup) = setup.take()
            {
                setup(&mut tools);
            }
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(440.0, 1000.0),
                )),
                ..Default::default()
            };
            let mut out = vec![];
            let mut output = ctx.run_ui(input, |ui| {
                let area = egui::Rect::from_min_size(egui::pos2(10.0, 10.0), vec2(420.0, 900.0));
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(area));
                tools.ui(&mut child, "d", DeviceKind::Research, 1.0, &mut out);
                reach = (child.min_rect().bottom(), area.bottom());
            });
            output.textures_delta.clear();
        }
        (tools, reach)
    }

    #[test]
    fn workspace_requests_reach_the_other_tabs_and_the_window() {
        use workspace::TabRequest;
        assert_eq!(PanelKind::Workspace.label(), "Workspace");
        let mut t = Tools::default();
        t.open(PanelKind::Workspace);
        let path = PathBuf::from("/data/workspaces/0123456789abcdef/captures/c-1.pcap");
        t.workspace
            .push_request(TabRequest::Summarize(path.clone()));
        let mut out = vec![];
        t.workspace_requests(&mut out);
        assert_eq!(t.panel, Some(PanelKind::Traffic), "the capture view shows");
        assert!(matches!(
            out.as_slice(),
            [Command::Capture(aemu_core::CaptureCommand::Summarize(p))] if *p == path
        ));
        t.workspace
            .push_request(TabRequest::PickTrafficFile("0123456789abcdef".into()));
        t.workspace.push_request(TabRequest::NewFromDevice);
        t.workspace.push_request(TabRequest::ShowTraffic);
        t.workspace.push_request(TabRequest::CloseWorkspace);
        t.workspace_requests(&mut out);
        assert_eq!(
            t.pick,
            Some(Pick::WorkspaceTrafficFile {
                id: "0123456789abcdef".into()
            })
        );
        assert_eq!(
            t.take_window_requests(),
            [TabRequest::NewFromDevice, TabRequest::CloseWorkspace]
        );
        assert!(t.take_window_requests().is_empty());
    }

    /// M7 F18: the lab section's pickers and "Use as Highlight" reach the
    /// window, and the assessment report gets the lab the tab shows (so its
    /// preview numbers the lab's pieces as the report will).
    #[test]
    fn lab_requests_and_report_input_carry_the_lab() {
        use workspace::{TabRequest, WorkspaceLink};
        const WS: &str = "0123456789abcdef";
        let mut t = Tools::default();
        t.workspace.set_link(Some(WorkspaceLink {
            id: WS.into(),
            name: "Lab".into(),
        }));
        let pick = Pick::OpenLabPack { id: WS.into() };
        t.workspace
            .push_request(TabRequest::Lab(lab::LabRequest::Pick(pick.clone())));
        t.workspace
            .push_request(TabRequest::Lab(lab::LabRequest::UseAsHighlight(
                "FLAG\\{[^}]+\\}".into(),
            )));
        let mut out = vec![];
        t.workspace_requests(&mut out);
        assert_eq!(t.pick, Some(pick));
        let [Command::SetHighlights(words)] = out.as_slice() else {
            panic!("the word list: {out:?}");
        };
        assert!(
            words
                .iter()
                .any(|w| w.regex && w.pattern == "FLAG\\{[^}]+\\}")
        );
        assert!(t.take_window_requests().is_empty());
        // The report's input: no lab, then the lab shown.
        assert!(
            t.report_input("d", DeviceKind::Research)
                .unwrap()
                .lab
                .is_none()
        );
        let draft = aemu_core::PackDraft {
            title: "Lab".into(),
            challenges: vec![aemu_core::DraftChallenge {
                id: "c1".into(),
                title: "First".into(),
                ..aemu_core::DraftChallenge::default()
            }],
            flags: vec![zeroize::Zeroizing::new("FLAG{a1b2c3d4e5f6}".into())],
            ..aemu_core::PackDraft::default()
        };
        let view = aemu_core::LabView::new(aemu_core::build_pack(draft).unwrap());
        assert!(t.set_lab(Some(Arc::new(view.clone()))));
        assert!(!t.set_lab(Some(Arc::new(view.clone()))), "no change");
        let input = t.report_input("d", DeviceKind::Research).unwrap();
        assert_eq!(input.lab.as_deref(), Some(&view));
    }

    #[test]
    fn every_tab_with_content_fills_the_height_of_the_panel() {
        use aemu_core::{LogLevel, LogLine};
        let log = |n: usize| LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 1,
            tid: 1,
            level: LogLevel::Info,
            tag: "T".into(),
            message: format!("line {n}"),
            process: None,
        };
        type Setup = Box<dyn FnOnce(&mut Tools)>;
        let cases: Vec<(&str, PanelKind, Setup)> = vec![
            (
                "logcat",
                PanelKind::Logcat,
                Box::new(move |t| t.apply(ToolUpdate::Logcat((0..5).map(log).collect()))),
            ),
            (
                "processes",
                PanelKind::Processes,
                Box::new(|t| {
                    t.apply(ToolUpdate::Processes(
                        (1..6)
                            .map(|i| aemu_core::ProcessInfo {
                                pid: i,
                                ppid: 1,
                                user: "root".into(),
                                state: "S".into(),
                                name: format!("p{i}"),
                                rss_kb: None,
                                cpu_tenths: None,
                            })
                            .collect(),
                    ));
                }),
            ),
            (
                "shell",
                PanelKind::Shell,
                Box::new(|t| {
                    t.apply(ToolUpdate::ShellOpened {
                        session: aemu_core::ShellId(0),
                        root: true,
                        epoch: 1,
                        request: t.shell.active().request(),
                    });
                    t.apply(ToolUpdate::ShellData {
                        session: aemu_core::ShellId(0),
                        epoch: 1,
                        bytes: b"a\r\nb".to_vec().into(),
                    });
                }),
            ),
            (
                "adb",
                PanelKind::Adb,
                Box::new(|t| t.apply(ToolUpdate::AdbOutput(vec!["a".into(), "b".into()].into()))),
            ),
        ];
        for (name, kind, setup) in cases {
            let (bottom, area) = filled(setup, kind);
            assert!(
                (area - bottom).abs() <= 1.0,
                "{name}: the contents end at {bottom}, the panel at {area}"
            );
        }
    }

    #[test]
    fn the_query_bar_compiles_the_text_and_the_list_draws_markers_and_crashes() {
        use aemu_core::{LogLevel, LogLine};
        let line = |pid: u32, tag: &str, message: &str| LogLine {
            time: "12-15 10:00:00.000".into(),
            pid,
            tid: pid,
            level: LogLevel::Error,
            tag: tag.into(),
            message: message.into(),
            process: None,
        };
        let (tools, (bottom, area)) = drawn(
            |t| {
                t.apply(ToolUpdate::SystemPid(Some(1830)));
                t.apply(ToolUpdate::Logcat(vec![
                    line(
                        1830,
                        "ActivityManager",
                        "Start proc 4021:com.example.notes/u0a1 for x",
                    ),
                    line(4021, "AndroidRuntime", "FATAL EXCEPTION: main"),
                    line(4021, "AndroidRuntime", "\tat a.B.c(B.java:1)"),
                    line(1830, "ActivityManager", "ANR in com.example.notes"),
                ]));
                t.logcat.active.filter.query_text = "level:bogus".into();
            },
            PanelKind::Logcat,
        );
        assert_eq!(
            tools.logcat.active.errors().len(),
            1,
            "the bad token is reported"
        );
        // One marker row above the start line, then the four lines.
        assert_eq!(tools.logcat.buffer.shown().len(), 5);
        assert!((area - bottom).abs() <= 1.0, "{bottom} {area}");
    }

    /// The Files browser fills its room down to the status bar: with a
    /// notice the room ends above the notice's strip, so the status bar
    /// moves up with it and is never covered (the rest stays put).
    #[test]
    fn the_files_status_bar_stays_above_a_notice() {
        let plain = filled(|_| {}, PanelKind::Files);
        assert_eq!(plain.0, plain.1, "the browser fills its room");
        let (tools, with_info) = drawn(
            |t| t.apply(ToolUpdate::Done("Opened a.b".into())),
            PanelKind::Files,
        );
        assert!(tools.strip_height > 0.0);
        assert!(
            (with_info.0 - (plain.0 - tools.strip_height)).abs() <= 0.5,
            "{with_info:?} {}",
            tools.strip_height
        );
    }

    #[test]
    fn a_notice_floats_over_the_tab_and_moves_nothing() {
        for kind in [PanelKind::Logcat, PanelKind::Apps] {
            let plain = filled(|_| {}, kind);
            let with_info = filled(|t| t.apply(ToolUpdate::Done("Opened a.b".into())), kind);
            let with_error = filled(
                |t| {
                    t.apply(ToolUpdate::Failed(UserError {
                        title: "Couldn't".into(),
                        next_step: "Try again.".into(),
                        details: "d".into(),
                    }))
                },
                kind,
            );
            assert_eq!(plain, with_info, "{kind:?}");
            assert_eq!(plain, with_error, "{kind:?}");
        }
    }

    #[test]
    fn a_notice_in_the_shell_tab_never_changes_the_terminals_grid() {
        let plain = drawn(|_| {}, PanelKind::Shell);
        let with = |update: ToolUpdate| drawn(move |t| t.apply(update), PanelKind::Shell);
        let info = with(ToolUpdate::Done("Opened a.b".into()));
        let error = with(ToolUpdate::Failed(UserError {
            title: "Couldn't".into(),
            next_step: "Try again.".into(),
            details: "some details".into(),
        }));
        for (name, (tools, reach)) in [("info", info), ("error", error)] {
            assert!(tools.notice.is_some(), "{name}: the notice is showing");
            assert_eq!(
                tools.shell.active().terminal.size(),
                plain.0.shell.active().terminal.size(),
                "{name}: a notice resized the terminal"
            );
            assert_eq!(reach, plain.1, "{name}");
        }
    }

    #[test]
    fn a_notice_in_the_shell_tab_covers_neither_the_buttons_nor_the_terminal() {
        let ctx = egui::Context::default();
        let mut tools = Tools::default();
        tools.open(PanelKind::Shell);
        let mut out = vec![];
        for pass in 0..4 {
            if pass == 1 {
                tools.shell.active_mut().start("d", &mut vec![]);
                tools.shell.active_mut().take_started();
                tools.apply(ToolUpdate::ShellOpened {
                    session: aemu_core::ShellId(0),
                    root: true,
                    epoch: 1,
                    request: tools.shell.active().request(),
                });
                tools.apply(ToolUpdate::ShellStalled {
                    session: aemu_core::ShellId(0),
                    epoch: 1,
                });
            }
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(440.0, 1000.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                let area = egui::Rect::from_min_size(egui::pos2(10.0, 10.0), vec2(420.0, 900.0));
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(area));
                tools.ui(&mut child, "d", DeviceKind::Research, 1.0, &mut out);
            });
            output.textures_delta.clear();
        }
        assert!(tools.notice.is_some());
        // The button row ends above the notice band: nothing floats over it.
        let y = tools.shell.buttons_bottom - 10.0;
        let top = ctx.layer_id_at(egui::pos2(30.0, y)).map(|l| l.order);
        assert_ne!(
            top,
            Some(egui::Order::Foreground),
            "a strip covers the buttons"
        );
        // The notice's Restart shell button closes and reopens the session.
        out.clear();
        tools.notice_action(
            widgets::StripAction {
                restart: true,
                ..Default::default()
            },
            "d",
            &mut out,
        );
        assert!(tools.notice.is_none());
        assert_eq!(out.len(), 2, "close and open: {out:?}");
    }

    #[test]
    fn a_notice_leaves_room_at_the_bottom_of_a_list_so_it_covers_no_row() {
        use aemu_core::{LogLevel, LogLine};
        let log = |n: usize| LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 1,
            tid: 1,
            level: LogLevel::Info,
            tag: "T".into(),
            message: format!("line {n}"),
            process: None,
        };
        let lines = move |t: &mut Tools| t.apply(ToolUpdate::Logcat((0..80).map(log).collect()));
        let plain = filled(lines, PanelKind::Logcat);
        let with_notice = filled(
            move |t| {
                lines(t);
                t.apply(ToolUpdate::Done("Saved the log".into()));
            },
            PanelKind::Logcat,
        );
        assert_eq!(plain.1, with_notice.1, "the panel is as tall as before");
        assert!(
            with_notice.0 < plain.0 - 15.0,
            "the list ends above the strip: {plain:?} {with_notice:?}"
        );
    }

    #[test]
    fn a_result_never_replaces_an_error_that_is_still_there() {
        let mut t = Tools::default();
        t.open(PanelKind::Files);
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't open /x".into(),
            next_step: String::new(),
            details: String::new(),
        }));
        t.apply(ToolUpdate::Done("Stopped x".into()));
        assert_eq!(
            t.notice.as_ref().map(|m| m.title.as_str()),
            Some("Couldn't open /x")
        );
        t.dismiss_notice();
        t.apply(ToolUpdate::Done("Stopped x".into()));
        assert_eq!(
            t.notice.as_ref().map(|m| m.title.as_str()),
            Some("Stopped x")
        );
    }

    #[test]
    fn a_result_stays_with_its_tab_and_an_error_waits_for_it() {
        let mut t = Tools::default();
        t.open(PanelKind::Apps);
        t.apply(ToolUpdate::Done("Opened a.b".into()));
        assert_eq!(t.notice_tab, Some(PanelKind::Apps));
        t.open(PanelKind::Logcat);
        assert!(
            t.notice.is_none(),
            "an info notice doesn't follow to another tab"
        );
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't".into(),
            next_step: String::new(),
            details: String::new(),
        }));
        t.open(PanelKind::Files);
        assert!(t.notice.is_some(), "an error stays until dismissed");
        assert_eq!(t.notice_tab, Some(PanelKind::Logcat));
    }

    #[test]
    fn a_saved_file_can_be_shown_in_the_file_manager() {
        let mut t = Tools::default();
        t.open(PanelKind::Files);
        t.apply(ToolUpdate::Saved {
            what: "File".into(),
            path: PathBuf::from("/x/y.txt"),
        });
        assert_eq!(t.notice_path.as_deref(), Some(Path::new("/x/y.txt")));
        t.dismiss_notice();
        assert!(t.notice_path.is_none());
    }

    /// A saved file that comes while an error shows doesn't replace it, so
    /// the error strip gets no button for that file either.
    #[test]
    fn a_saved_file_under_an_error_gets_no_show_button() {
        let mut t = Tools::default();
        t.open(PanelKind::Files);
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't copy it".into(),
            next_step: "Try again.".into(),
            details: String::new(),
        }));
        t.apply(ToolUpdate::Saved {
            what: "File".into(),
            path: PathBuf::from("/x/other.txt"),
        });
        assert!(
            t.notice
                .as_ref()
                .is_some_and(|m| m.kind == MessageKind::Error)
        );
        assert!(t.notice_path.is_none());
    }

    #[test]
    fn a_started_action_is_busy_until_it_ends_and_a_device_stop_clears_it() {
        let mut b = Busy::default();
        b.start("pull:/x".into());
        b.start("app:a.b".into());
        assert!(b.is("pull:/x") && b.transfer() == Some(None));
        b.progress("pull:/x", 2048);
        assert_eq!(b.transfer(), Some(Some(2048)));
        b.end("pull:/x");
        assert!(!b.is("pull:/x") && b.transfer().is_none());
        let mut t = Tools::default();
        t.busy.start("app:a.b".into());
        t.device_stopped();
        assert!(!t.busy.is("app:a.b"));
    }

    #[test]
    fn a_backup_is_not_a_transfer_and_its_question_ends_with_it() {
        let mut t = Tools::default();
        let key = aemu_core::backup_key("com.a.b");
        t.busy.start(key.clone());
        // Its Stop is in the app's details, not the transfers' Cancel strip.
        assert!(t.busy.transfer().is_none());
        assert_eq!(t.busy.backup(), Some(("com.a.b", None)));
        t.apply(ToolUpdate::BackupWaiting {
            package: "com.a.b".into(),
        });
        assert!(t.apps.backup_state(&t.busy).asked);
        t.apply(ToolUpdate::ActionEnded(key));
        assert!(t.apps.backup_asked.is_none());
        assert_eq!(t.busy.backup(), None);
    }

    #[test]
    fn commands_a_tab_sends_make_their_action_busy() {
        let ctx = egui::Context::default();
        let mut t = Tools::default();
        t.open(PanelKind::Apps);
        t.apps.set_apps(vec![aemu_core::PackageInfo {
            package: "com.a.b".into(),
            apk_path: String::new(),
        }]);
        t.apps.nav.click(0, egui::Modifiers::NONE);
        let mut out = vec![];
        let run = |t: &mut Tools, events, out: &mut Vec<Command>| {
            let mut o = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(440.0, 600.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| t.ui(ui, "d", DeviceKind::Research, 1.0, out),
            );
            o.textures_delta.clear();
        };
        run(&mut t, vec![], &mut out);
        out.clear();
        let enter = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        run(&mut t, vec![enter.clone()], &mut out);
        assert!(t.busy.is("app:com.a.b"), "{out:?}");
        // Enter again while it runs does nothing more.
        out.clear();
        run(&mut t, vec![enter], &mut out);
        assert!(
            !out.iter().any(|c| matches!(
                c,
                Command::Tool {
                    cmd: aemu_core::ToolCommand::App { .. },
                    ..
                }
            )),
            "{out:?}"
        );
        t.apply(ToolUpdate::ActionEnded("app:com.a.b".into()));
        assert!(!t.busy.is("app:com.a.b"));
    }

    #[test]
    fn a_reset_device_makes_the_tabs_ask_again() {
        let mut t = Tools::default();
        t.apps.set_apps(vec![]);
        t.processes.set_list(vec![]);
        t.processes.last_request = Some(5.0);
        t.apply(ToolUpdate::DeviceReset);
        assert!(t.apps.wants_list(), "Apps asks again");
        assert!(t.processes.due(5.1), "Processes asks at the next pass");
    }

    #[test]
    fn panel_availability_by_kind() {
        // Every tab works on both kinds, the shell included (as the shell user
        // on a Play Store device); the Frida tab says on a Play Store device
        // why it has nothing to offer.
        for kind in PanelKind::ALL {
            assert_eq!(panel_availability(kind, DeviceKind::Research), Ok(()));
            assert_eq!(panel_availability(kind, DeviceKind::PlayStore), Ok(()));
        }
        let labels: Vec<&str> = PanelKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(
            labels,
            [
                "Apps",
                "Logcat",
                "Traffic",
                "Frida",
                "Processes",
                "Device",
                "Files",
                "Shell",
                "adb",
                "Workspace",
                "Highlights"
            ]
        );
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn drop_plan_cases() {
        assert_eq!(
            plan_drop(paths(&["a.apk", "B.APK"]), false),
            (Some(DropPlan::Install(paths(&["a.apk", "B.APK"]))), None)
        );
        assert_eq!(
            plan_drop(paths(&["a.apk", "b.txt"]), false),
            (Some(DropPlan::Install(paths(&["a.apk"]))), Some(ONLY_APKS))
        );
        assert_eq!(plan_drop(paths(&["b.txt"]), false), (None, Some(ONLY_APKS)));
        assert_eq!(
            plan_drop(paths(&["a.apk", "b.txt"]), true),
            (Some(DropPlan::Push(paths(&["a.apk", "b.txt"]))), None)
        );
        // A folder named like an APK, or no extension at all.
        assert_eq!(plan_drop(paths(&["apk"]), false), (None, Some(ONLY_APKS)));
        assert_eq!(plan_drop(vec![], false), (None, None));
    }

    #[test]
    fn drop_commands_install_each_apk_and_push_once() {
        let install = drop_commands("d", DropPlan::Install(paths(&["a.apk", "b.apk"])), None);
        assert_eq!(install.len(), 2);
        assert!(matches!(
            &install[1],
            Command::Tool { id, cmd: aemu_core::ToolCommand::InstallApk(p) }
                if id == "d" && p == Path::new("b.apk")
        ));
        let push = drop_commands(
            "d",
            DropPlan::Push(paths(&["x", "y"])),
            Some("/sdcard".into()),
        );
        assert!(matches!(
            push.as_slice(),
            [Command::Tool { cmd: aemu_core::ToolCommand::Push { local, remote_dir }, .. }]
                if local.len() == 2 && remote_dir == "/sdcard"
        ));
        assert!(drop_commands("d", DropPlan::Push(paths(&["x"])), None).is_empty());
    }

    #[test]
    fn panel_widens_window_and_stays_on_monitor() {
        // A 400 x 760 screen: 444 x 800 without the panel, 884 x 800 with it.
        let screen = vec2(400.0, 760.0);
        assert_eq!(
            window_size_with_panel(screen, DEFAULT_PANEL_WIDTH, None),
            vec2(884.0, 800.0)
        );
        assert_eq!(
            window_size_with_panel(screen, 0.0, None),
            vec2(444.0, 800.0)
        );
        let big = Some(vec2(2560.0, 1440.0));
        assert_eq!(
            window_size_with_panel(screen, DEFAULT_PANEL_WIDTH, big),
            vec2(884.0, 800.0)
        );
        // An 800-point-wide monitor (90% = 720): the screen shrinks, aspect kept.
        let s = window_size_with_panel(screen, DEFAULT_PANEL_WIDTH, Some(vec2(800.0, 900.0)));
        assert_eq!(s.x, 720.0);
        let shrunk = s - vec2(TOOLBAR_WIDTH + DEFAULT_PANEL_WIDTH, NAV_BAR_HEIGHT);
        assert!(
            (shrunk.x / shrunk.y - 400.0 / 760.0).abs() < 0.01,
            "{shrunk:?}"
        );
    }

    fn info_update() -> ToolUpdate {
        ToolUpdate::Done("Launched com.example.notes".into())
    }

    #[test]
    fn a_failed_tool_update_shows_a_notice_until_dismissed() {
        let mut t = Tools::default();
        assert!(t.notice(0.0).is_none());
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't install".into(),
            next_step: String::new(),
            details: String::new(),
        }));
        assert_eq!(t.notice(0.0).map(|m| m.kind), Some(MessageKind::Error));
        assert!(t.notice(100.0).is_some(), "errors stay");
        t.dismiss_notice();
        assert!(t.notice(100.0).is_none());
        // Info notices go 6 s after they were first shown.
        t.apply(info_update());
        assert_eq!(t.notice(200.0).map(|m| m.kind), Some(MessageKind::Info));
        assert!(t.notice(205.9).is_some());
        assert!(t.notice(206.1).is_none());
    }

    #[test]
    fn saved_and_installed_become_info_notices() {
        let mut t = Tools::default();
        t.apps.loaded = true;
        t.apply(ToolUpdate::Installed {
            file_name: "notes.apk".into(),
        });
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Installed notes.apk")
        );
        assert!(t.apps.stale, "the app list is out of date");
        t.apply(ToolUpdate::Saved {
            what: "APK".into(),
            path: PathBuf::from("/tmp/x.apk"),
        });
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("APK saved to /tmp/x.apk")
        );
        t.apply(ToolUpdate::Note(aemu_core::CHROME_FIX_RESTART.into()));
        assert_eq!(
            t.notice(0.0).map(|m| (m.kind, m.title.as_str())),
            Some((
                crate::widgets::MessageKind::Info,
                aemu_core::CHROME_FIX_RESTART
            ))
        );
    }

    fn error(title: &str) -> UserError {
        UserError {
            title: title.into(),
            next_step: String::new(),
            details: String::new(),
        }
    }

    #[test]
    fn only_a_failed_app_list_stops_the_apps_tab_waiting() {
        let mut t = Tools::default();
        let mut out = vec![];
        t.apps.request("d", &mut out);
        // Another command failed meanwhile: the list may still come.
        t.apply(ToolUpdate::Failed(error("Couldn't launch")));
        assert!(t.apps.loading);
        t.apply(ToolUpdate::AppsFailed(error("Couldn't list the apps")));
        assert!(!t.apps.loading);
        assert!(!t.apps.wants_list(), "no request loop after a failure");
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Couldn't list the apps")
        );
    }

    #[test]
    fn a_restarted_device_lists_its_apps_again() {
        let mut t = Tools::default();
        t.apps.set_apps(vec![]);
        assert!(!t.apps.wants_list());
        t.device_stopped();
        assert!(t.apps.wants_list());
    }

    fn listing_of(n: usize) -> aemu_core::DirListing {
        aemu_core::DirListing {
            entries: (0..n)
                .map(|i| aemu_core::FileEntry {
                    name: format!("f{i}"),
                    display_name: format!("f{i}"),
                    kind: aemu_core::FileKind::File,
                    size: Some(1),
                    mode: String::new(),
                    owner: String::new(),
                    group: String::new(),
                    context: None,
                    modified: String::new(),
                    link_target: None,
                    exact: true,
                })
                .collect(),
            truncated: false,
            hidden: 0,
        }
    }

    #[test]
    fn viewing_a_file_asks_for_it_and_shows_what_arrives() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(1),
        });
        let mut out = Vec::new();
        t.files.view("d", "f0", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: aemu_core::ToolCommand::ReadFile { path }, .. }]
                if path == "/sdcard/f0"
        ));
        t.apply(ToolUpdate::FileContent {
            path: "/sdcard/f0".into(),
            bytes: b"hello".to_vec().into(),
            truncated: false,
            facts: aemu_core::FileFacts::default(),
            sha256: None,
        });
        let v = t.files.viewer.as_mut().expect("viewer open");
        v.settle();
        assert_eq!(v.kind(), Some(aemu_core::ViewKind::Text));
    }

    /// Tools on the Files tab viewing `/sdcard/f0`, its text edited.
    fn edited_viewer(dirty: bool) -> Tools {
        let mut t = Tools::default();
        t.open(PanelKind::Files);
        t.files.open_found("d", "/sdcard/f0", &mut vec![]);
        t.apply(ToolUpdate::FileContent {
            path: "/sdcard/f0".into(),
            bytes: b"hello".to_vec().into(),
            truncated: false,
            facts: aemu_core::FileFacts::default(),
            sha256: Some(aemu_core::sha256_hex(b"hello")),
        });
        let v = t.files.viewer.as_mut().expect("viewer open");
        v.settle();
        if dirty {
            v.set_text("edited");
        }
        t
    }

    #[test]
    fn leaving_files_tab_asks() {
        let mut t = edited_viewer(true);
        assert_eq!(t.unsaved_edit().as_deref(), Some("f0"));
        t.open(PanelKind::Logcat);
        assert_eq!(t.panel, Some(PanelKind::Files), "asked first");
        assert_eq!(
            t.files.edits_prompt.as_ref().map(|p| p.then.clone()),
            Some(viewer::save::AfterEdits::LeaveTab(PanelKind::Logcat))
        );
        // Cancel: it stays on Files with the edits.
        assert_eq!(
            t.edits_choice("d", workspace::PromptChoice::Cancel, &mut vec![]),
            None
        );
        assert_eq!(t.panel, Some(PanelKind::Files));
        assert!(t.unsaved_edit().is_some());
        // Discard: the tab changes and the edits go.
        t.open(PanelKind::Logcat);
        assert_eq!(
            t.edits_choice("d", workspace::PromptChoice::Discard, &mut vec![]),
            None
        );
        assert_eq!(t.panel, Some(PanelKind::Logcat));
        assert_eq!(t.unsaved_edit(), None);
        // No edits: the tab changes at once.
        let mut t = edited_viewer(false);
        t.open(PanelKind::Logcat);
        assert_eq!(t.panel, Some(PanelKind::Logcat));
    }

    #[test]
    fn a_failed_read_stops_the_viewer_waiting() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(1),
        });
        t.files.view("d", "f0", &mut Vec::new());
        // Another command's failure, or another file's, doesn't end the wait.
        t.apply(ToolUpdate::Failed(error("Couldn't install")));
        t.apply(ToolUpdate::FileReadFailed {
            path: "/sdcard/earlier".into(),
            error: error("Couldn't open earlier"),
        });
        t.apply(ToolUpdate::FileReadFailed {
            path: "/sdcard/f0".into(),
            error: error("Couldn't open f0"),
        });
        t.apply(ToolUpdate::FileContent {
            path: "/sdcard/f0".into(),
            bytes: b"late".to_vec().into(),
            truncated: false,
            facts: aemu_core::FileFacts::default(),
            sha256: None,
        });
        let v = t.files.viewer.as_mut().expect("viewer open");
        v.settle();
        assert!(v.kind().is_none(), "a late answer is ignored");
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Couldn't open f0")
        );
    }

    #[test]
    fn stale_listing_is_ignored() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(1),
        });
        t.apply(ToolUpdate::Files {
            path: "/data".into(),
            listing: listing_of(3),
        });
        assert_eq!(t.files.listing.as_ref().map(|l| l.entries.len()), Some(1));
        assert_eq!(t.files.path, "/sdcard");
    }

    #[test]
    fn failed_lists_stop_the_tabs_waiting() {
        let mut t = Tools::default();
        t.files.go("d", "/data".into(), &mut vec![]);
        t.apply(ToolUpdate::FilesFailed {
            path: "/other".into(),
            error: error("old"),
        });
        assert!(t.files.loading, "an old failure changes nothing");
        assert!(t.notice(0.0).is_none());
        t.apply(ToolUpdate::FilesFailed {
            path: "/data".into(),
            error: error("Couldn't open /data"),
        });
        assert!(!t.files.loading);
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Couldn't open /data")
        );
        t.apply(ToolUpdate::ProcessesFailed(error("Couldn't list")));
        assert!(t.processes.loaded && t.processes.failed);
        t.apply(ToolUpdate::Processes(vec![]));
        assert!(!t.processes.failed);
    }

    #[test]
    fn jump_to_logcat_sets_the_pid_query_and_opens_the_tab() {
        let mut t = Tools::default();
        t.open(PanelKind::Processes);
        t.processes.open_detail("d", 1, &mut vec![]);
        t.logcat.set_query("level:error");
        t.open_logcat_for_pid(4021);
        assert_eq!(t.panel, Some(PanelKind::Logcat));
        assert_eq!(t.last, PanelKind::Logcat);
        assert_eq!(t.logcat.active.filter.query_text, "pid:4021");
        assert!(t.logcat.query_errors().is_empty());
        t.apply(ToolUpdate::ProcessDetailFailed {
            pid: 1,
            error: error("Couldn't read process 1"),
        });
        assert!(t.notice.is_some(), "a failed read is told");
    }

    #[test]
    fn a_process_go_to_opens_files_at_the_folder_with_the_file_selected() {
        let mut t = Tools::default();
        t.open(PanelKind::Processes);
        t.processes.open_in_files = Some(processes::FilesJump {
            folder: "/system/bin".into(),
            select: Some("adbd".into()),
        });
        let mut out = vec![];
        t.apply_requested_folder("d", &mut out);
        assert_eq!(t.panel, Some(PanelKind::Files));
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: aemu_core::ToolCommand::ListFiles(p), .. }] if p == "/system/bin"
        ));
        assert!(t.context.is_none(), "a process jump sets no app context");
        // A Go to whose path couldn't be read is told, not jumped.
        t.processes.go_to(
            "d",
            612,
            processes::GoTarget::Executable,
            DeviceKind::PlayStore,
            &mut vec![],
        );
        t.apply(ToolUpdate::ProcessProperties(Box::new(
            aemu_core::ProcessProperties {
                pid: 612,
                ..Default::default()
            },
        )));
        assert!(t.notice.is_some());
        assert!(t.processes.open_in_files.is_none());
    }

    #[test]
    fn a_push_answers_with_the_folder_again_and_it_replaces_the_listing() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(1),
        });
        t.apply(ToolUpdate::Done("Copied 1 item(s) to /sdcard".into()));
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(2),
        });
        assert_eq!(t.files.listing.as_ref().map(|l| l.entries.len()), Some(2));
    }

    #[test]
    fn files_dropped_go_to_the_folder_on_show() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard/x".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard/x".into(),
            listing: listing_of(1),
        });
        assert_eq!(t.drop_folder_at(None), None, "another tab shows");
        t.open(PanelKind::Files);
        assert_eq!(t.drop_folder_at(None).as_deref(), Some("/sdcard/x"));
        t.device_stopped();
        assert_eq!(t.drop_folder_at(None), None);
    }

    #[test]
    fn shell_updates_fill_end_and_fail_the_session() {
        let mut t = Tools::default();
        let data = |epoch, text: &str| ToolUpdate::ShellData {
            session: aemu_core::ShellId(0),
            epoch,
            bytes: text.as_bytes().to_vec().into(),
        };
        t.apply(data(1, "late"));
        assert!(
            !t.shell.active_mut().terminal.has_pending(),
            "no session, no output"
        );
        t.shell.active_mut().start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 1,
            request: t.shell.active().request(),
        });
        t.apply(data(1, "uid=0(root)"));
        assert!(t.shell.active_mut().terminal.has_pending());
        t.apply(ToolUpdate::ShellEnded {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        assert!(t.shell.active_mut().ended && !t.shell.active_mut().open);
        t.apply(ToolUpdate::ShellFailed {
            session: aemu_core::ShellId(0),
            request: 0,
            error: error("late"),
        });
        assert!(
            t.shell.active_mut().failure.is_none(),
            "no session, nothing to fail"
        );
        t.shell.active_mut().start("d", &mut vec![]);
        let request = t.shell.active().request();
        t.apply(ToolUpdate::ShellFailed {
            session: aemu_core::ShellId(0),
            request,
            error: UserError {
                title: "Can't open the shell".into(),
                next_step: "Try again.".into(),
                details: String::new(),
            },
        });
        assert!(t.shell.active_mut().ended);
        assert_eq!(
            t.shell.active_mut().failure.as_deref(),
            Some("Can't open the shell Try again.")
        );
    }

    #[test]
    fn the_shell_opened_update_sets_what_the_session_is() {
        let mut t = Tools::default();
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: false,
            epoch: 1,
            request: t.shell.active().request(),
        });
        assert!(
            !t.shell.active_mut().confirmed,
            "no session, nothing to confirm"
        );
        t.shell.active_mut().start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: false,
            epoch: 1,
            request: t.shell.active().request(),
        });
        assert!(t.shell.active_mut().confirmed && t.shell.active_mut().plain_user);
    }

    #[test]
    fn sessions_are_independent() {
        use aemu_core::{ShellId, ToolCommand};
        let mut t = Tools::default();
        t.shell.add_session().unwrap();
        for (n, epoch) in [(0u8, 10u64), (1, 11)] {
            let tab = t.shell.tab_mut(ShellId(n)).unwrap();
            tab.start("d", &mut vec![]);
            let request = tab.request();
            t.apply(ToolUpdate::ShellOpened {
                session: ShellId(n),
                root: true,
                epoch,
                request,
            });
        }
        let data = |session, epoch, text: &str| ToolUpdate::ShellData {
            session: ShellId(session),
            epoch,
            bytes: text.as_bytes().to_vec().into(),
        };
        // Output of session 1 reaches only its tab; with session 0's epoch
        // (or any other) it reaches none.
        t.apply(data(1, 11, "one"));
        t.apply(data(1, 10, "forged"));
        t.apply(data(0, 11, "forged"));
        let text = |t: &mut Tools, n| {
            let tab = t.shell.tab_mut(ShellId(n)).unwrap();
            tab.pump("d", &mut vec![]);
            tab.terminal.screen().contents()
        };
        assert!(text(&mut t, 1).starts_with("one"));
        assert!(!text(&mut t, 1).contains("forged"));
        assert!(text(&mut t, 0).trim().is_empty());
        // The end of session 1 ends only its tab.
        t.apply(ToolUpdate::ShellEnded {
            session: ShellId(1),
            epoch: 11,
        });
        assert!(t.shell.tab_mut(ShellId(1)).unwrap().ended);
        assert!(t.shell.tab_mut(ShellId(0)).unwrap().open);
        // A failure is its open's: another request's is ignored.
        t.apply(ToolUpdate::ShellFailed {
            session: ShellId(0),
            request: 0,
            error: error("late"),
        });
        assert!(t.shell.tab_mut(ShellId(0)).unwrap().open);
        // The stall notice's Restart restarts the session that stalled.
        t.apply(ToolUpdate::ShellStalled {
            session: ShellId(0),
            epoch: 10,
        });
        t.shell.select(1);
        let mut out = vec![];
        t.notice_action(
            widgets::StripAction {
                restart: true,
                ..Default::default()
            },
            "d",
            &mut out,
        );
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::OpenShell {
                        session: ShellId(0),
                        ..
                    },
                    ..
                }
            )),
            "{out:?}"
        );
    }

    #[test]
    fn output_of_an_older_session_is_ignored_after_a_restart() {
        let mut t = Tools::default();
        let data = |epoch, text: &str| ToolUpdate::ShellData {
            session: aemu_core::ShellId(0),
            epoch,
            bytes: text.as_bytes().to_vec().into(),
        };
        let screen = |t: &mut Tools| {
            t.shell.active_mut().pump("d", &mut vec![]);
            t.shell.active_mut().terminal.screen().contents()
        };
        t.shell.active_mut().start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 5,
            request: t.shell.active().request(),
        });
        t.apply(data(5, "first"));
        assert!(screen(&mut t).contains("first"));
        // Restart: the old session's last bytes arrive after the new open.
        t.shell.active_mut().restart("d", &mut vec![]);
        t.apply(data(5, "stale"));
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 6,
            request: t.shell.active().request(),
        });
        t.apply(data(5, "stale"));
        t.apply(data(6, "fresh"));
        let text = screen(&mut t);
        assert!(
            text.contains("fresh") && !text.contains("stale"),
            "{text:?}"
        );
        assert!(!text.contains("first"), "a fresh screen: {text:?}");
    }

    #[test]
    fn a_stalled_shell_says_so_and_the_session_stays() {
        let mut t = Tools::default();
        t.apply(ToolUpdate::ShellStalled {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        assert!(t.notice.is_none(), "no session, nothing to report");
        t.shell.active_mut().start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellStalled {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        assert!(t.notice.is_none(), "not this session's: none opened yet");
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 2,
            request: t.shell.active().request(),
        });
        t.apply(ToolUpdate::ShellStalled {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        assert!(t.notice.is_none(), "an older session's");
        t.apply(ToolUpdate::ShellStalled {
            session: aemu_core::ShellId(0),
            epoch: 2,
        });
        let notice = t.notice.as_ref().expect("a notice");
        assert!(notice.title.contains("isn't reading input"), "{notice:?}");
        assert!(t.shell.active_mut().open && !t.shell.active_mut().ended);
    }

    #[test]
    fn a_late_open_of_an_older_request_is_ignored() {
        let mut t = Tools::default();
        t.shell.active_mut().start("d", &mut vec![]);
        let first = t.shell.active().request();
        t.shell.active_mut().restart("d", &mut vec![]);
        let second = t.shell.active().request();
        assert_ne!(first, second);
        // The first open's answer arrives after the restart: not ours.
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: false,
            epoch: 9,
            request: first,
        });
        assert!(!t.shell.active_mut().confirmed && !t.shell.active_mut().is_session(9));
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: false,
            epoch: 3,
            request: second,
        });
        assert!(
            t.shell.active_mut().confirmed && t.shell.active_mut().is_session(3),
            "by request, not by size"
        );
    }

    #[test]
    fn the_end_of_an_older_session_does_not_end_the_new_one() {
        let mut t = Tools::default();
        t.shell.active_mut().start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 5,
            request: t.shell.active().request(),
        });
        t.shell.active_mut().restart("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 6,
            request: t.shell.active().request(),
        });
        t.apply(ToolUpdate::ShellEnded {
            session: aemu_core::ShellId(0),
            epoch: 5,
        });
        assert!(
            t.shell.active_mut().open && !t.shell.active_mut().ended,
            "session 6 lives"
        );
        t.apply(ToolUpdate::ShellEnded {
            session: aemu_core::ShellId(0),
            epoch: 6,
        });
        assert!(t.shell.active_mut().ended);
    }

    #[test]
    fn the_stall_notice_names_its_session_and_goes_with_its_recovery_only() {
        use aemu_core::ShellId;
        let mut t = Tools::default();
        t.shell.add_session().unwrap();
        for (n, epoch) in [(0u8, 10u64), (1, 11)] {
            let tab = t.shell.tab_mut(ShellId(n)).unwrap();
            tab.start("d", &mut vec![]);
            let request = tab.request();
            t.apply(ToolUpdate::ShellOpened {
                session: ShellId(n),
                root: true,
                epoch,
                request,
            });
        }
        t.apply(ToolUpdate::ShellStalled {
            session: ShellId(1),
            epoch: 11,
        });
        let n = t.notice.as_ref().expect("a notice");
        assert_eq!(n.title, "Shell 2 isn't reading input.");
        assert!(shell::is_stall_title(&n.title));
        // Session 1 (tab "1") recovering says nothing about tab "2".
        t.apply(ToolUpdate::ShellRecovered {
            session: ShellId(0),
            epoch: 10,
        });
        assert!(t.notice.is_some(), "another session's recovery");
        t.apply(ToolUpdate::ShellRecovered {
            session: ShellId(1),
            epoch: 11,
        });
        assert!(t.notice.is_none(), "its own recovery");
        // Closing the stalled session's tab takes the notice too.
        t.apply(ToolUpdate::ShellStalled {
            session: ShellId(1),
            epoch: 11,
        });
        assert!(t.notice.is_some());
        t.close_shell_session(1, "d", &mut vec![]);
        assert!(t.notice.is_none(), "its session is gone");
    }

    #[test]
    fn the_stall_notice_is_short_goes_with_a_restart_and_with_recovery() {
        let mut t = Tools::default();
        t.shell.active_mut().start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened {
            session: aemu_core::ShellId(0),
            root: true,
            epoch: 1,
            request: t.shell.active().request(),
        });
        t.apply(ToolUpdate::ShellStalled {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        let n = t.notice.as_ref().expect("a notice");
        assert!(n.title.len() < 40 && n.next_step.is_empty(), "{n:?}");
        assert!(n.details.contains("Restart the shell if it stays stuck"));
        t.apply(ToolUpdate::ShellRecovered {
            session: aemu_core::ShellId(0),
            epoch: 2,
        });
        assert!(t.notice.is_some(), "another session's recovery");
        t.apply(ToolUpdate::ShellRecovered {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        assert!(t.notice.is_none(), "the shell reads again");
        // A restart takes it away too, whichever button asked for it.
        t.apply(ToolUpdate::ShellStalled {
            session: aemu_core::ShellId(0),
            epoch: 1,
        });
        assert!(t.notice.is_some());
        t.open(PanelKind::Shell);
        t.shell.active_mut().restart("d", &mut vec![]);
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            t.ui(ui, "d", DeviceKind::Research, 1.0, &mut out);
        });
        output.textures_delta.clear();
        assert!(t.notice.is_none(), "a restart took the notice away");
    }

    #[test]
    fn adb_updates_fill_end_and_fail_the_command() {
        let mut t = Tools::default();
        t.apply(ToolUpdate::AdbOutput(vec!["late".into()].into()));
        assert!(t.adb.output.is_empty(), "no command, no output");
        t.adb.input = "devices".into();
        assert!(t.adb.submit().is_some());
        t.apply(ToolUpdate::AdbOutput(
            vec!["List of devices attached".into()].into(),
        ));
        t.apply(ToolUpdate::AdbDone {
            exit: aemu_core::AdbExit::Code(0),
            saved: vec![],
        });
        assert!(!t.adb.running);
        assert_eq!(
            t.adb.output.len(),
            3,
            "the line, its output and the exit code"
        );
        // A refusal shows in the tab's output, not as a notice.
        t.adb.input = "kill-server".into();
        t.adb.submit();
        t.apply(ToolUpdate::AdbFailed(error(
            "kill-server isn't allowed here.",
        )));
        assert!(!t.adb.running);
        assert!(t.notice(0.0).is_none());
    }

    #[test]
    fn toggling_reopens_the_last_tab() {
        let mut t = Tools::default();
        t.toggle();
        assert_eq!(t.panel, Some(PanelKind::Apps));
        t.open(PanelKind::Files);
        t.toggle();
        assert_eq!(t.panel, None);
        t.toggle();
        assert_eq!(t.panel, Some(PanelKind::Files));
    }

    const CLOCK: DeviceClock = DeviceClock {
        offset_secs: 3600,
        skew_secs: 5,
    };

    fn logcat_query(t: &Tools) -> &str {
        &t.logcat.active.filter.query_text
    }

    fn window(flow: &FlowSummary) -> (String, String) {
        let ten = std::time::Duration::from_secs(10);
        (
            aemu_core::log_time_of(flow.started - ten, CLOCK),
            aemu_core::log_time_of(flow.started + ten, CLOCK),
        )
    }

    #[test]
    fn around_sets_logcat_query_with_app_and_window() {
        let mut t = Tools::default();
        t.set_clock(Ok(CLOCK));
        let flow = timeline::testing::flow(1, 0, Some("com.example.notes"));
        let mut out = vec![];
        t.show_logcat_around(&flow, &mut out);
        assert!(out.is_empty(), "the clock is known: {out:?}");
        let (from, to) = window(&flow);
        assert_eq!(
            logcat_query(&t),
            format!("package:com.example.notes after:\"{from}\" before:\"{to}\"")
        );
        assert_eq!(t.panel, Some(PanelKind::Logcat));
        assert!(
            t.logcat.active.errors().is_empty(),
            "{:?}",
            t.logcat.active.errors()
        );
    }

    #[test]
    fn around_without_app_omits_package() {
        for package in [None, Some("unknown"), Some("not a package")] {
            let mut t = Tools::default();
            t.set_clock(Ok(CLOCK));
            let flow = timeline::testing::flow(1, 0, package);
            t.show_logcat_around(&flow, &mut vec![]);
            let (from, to) = window(&flow);
            assert_eq!(
                logcat_query(&t),
                format!("after:\"{from}\" before:\"{to}\""),
                "{package:?}"
            );
        }
    }

    #[test]
    fn around_waits_for_the_clock() {
        let mut t = Tools::default();
        let flow = timeline::testing::flow(1, 0, Some("com.a"));
        let mut out = vec![];
        t.show_logcat_around(&flow, &mut out);
        assert!(
            matches!(out.as_slice(), [Command::DeviceClock(d)] if d == "d"),
            "{out:?}"
        );
        assert_eq!(logcat_query(&t), "", "nothing yet");
        assert_eq!(t.panel, None);
        // Asked once while the answer is on its way.
        let mut again = vec![];
        t.show_logcat_around(&flow, &mut again);
        assert!(again.is_empty(), "{again:?}");
        t.set_clock(Ok(CLOCK));
        assert!(logcat_query(&t).starts_with("package:com.a after:"));
        assert_eq!(t.panel, Some(PanelKind::Logcat));
        // A failure says why, and the jump is dropped.
        let mut t = Tools::default();
        t.show_logcat_around(&flow, &mut vec![]);
        t.set_clock(Err(UserError {
            title: "Couldn't read the device's clock".into(),
            next_step: String::new(),
            details: String::new(),
        }));
        assert_eq!(logcat_query(&t), "");
        assert!(
            t.notice
                .as_ref()
                .is_some_and(|m| m.kind == MessageKind::Error)
        );
        t.set_clock(Ok(CLOCK));
        assert_eq!(logcat_query(&t), "", "the failed jump doesn't come back");
    }

    #[test]
    fn before_crash_sets_traffic_query() {
        use aemu_core::{LogLevel, LogLine};
        let line = |pid: u32, tag: &str, message: &str| LogLine {
            time: "12-15 10:00:30.250".into(),
            pid,
            tid: pid,
            level: LogLevel::Error,
            tag: tag.into(),
            message: message.into(),
            process: None,
        };
        let mut t = Tools::default();
        t.apply(ToolUpdate::SystemPid(Some(1830)));
        t.apply(ToolUpdate::Logcat(vec![
            line(
                1830,
                "ActivityManager",
                "Start proc 4021:com.example.notes/u0a1 for x",
            ),
            line(4021, "AndroidRuntime", "FATAL EXCEPTION: main"),
            line(1830, "ActivityManager", "ANR in com.example.other (pid 77)"),
        ]));
        let ms = aemu_core::parse_log_time_ms("12-15 10:00:30.250").expect("time");
        let now = aemu_core::OffsetDateTime::now_utc();
        let at = timeline::host_time_of_log(ms, now, CLOCK).expect("a time");
        let expect = |app: &str| {
            format!(
                "package:={app} after:\"{}\" before:\"{}\"",
                aemu_core::query_time(at - std::time::Duration::from_secs(60)),
                aemu_core::query_time(at + std::time::Duration::from_secs(2)),
            )
        };
        // Waits for the clock, asked on the next pass.
        t.show_traffic_before(1);
        assert_eq!(t.traffic.query_text(), traffic_filters::DEFAULT_QUERY);
        t.set_clock(Ok(CLOCK));
        assert_eq!(t.traffic.query_text(), expect("com.example.notes"));
        assert_eq!(t.traffic.mode(), TrafficMode::Flows);
        assert_eq!(t.panel, Some(PanelKind::Traffic));
        // An ANR's app is the one it names.
        t.traffic.set_mode(TrafficMode::Map);
        t.show_traffic_before(2);
        assert_eq!(t.traffic.query_text(), expect("com.example.other"));
        assert_eq!(t.traffic.mode(), TrafficMode::Flows);
    }

    #[test]
    fn tls_rejections_view_gets_frida_facts_and_opens_the_frida_tab() {
        let draw = |t: &mut Tools| {
            let ctx = egui::Context::default();
            let mut out = vec![];
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                t.ui(ui, "d", DeviceKind::Research, 1.0, &mut out);
            });
            output.textures_delta.clear();
            out
        };
        let mut t = Tools::default();
        t.open(PanelKind::Traffic);
        t.traffic.set_mode(TrafficMode::TlsRejections);
        t.traffic.running = true;
        // Frida's state is asked for once, before the Frida tab opens.
        let checks = |out: &[Command]| {
            out.iter()
                .filter(|c| {
                    matches!(c, Command::Frida(aemu_core::FridaCommand::CheckServer(d)) if d == "d")
                })
                .count()
        };
        assert_eq!(checks(&draw(&mut t)), 1);
        assert_eq!(checks(&draw(&mut t)), 0);
        let view = aemu_core::FridaView {
            support: Ok(aemu_core::FridaAbi::Arm64),
            installed: None,
            on_device: false,
            server: aemu_core::ServerHealth::Stopped,
            runs: vec![],
        };
        t.frida.on_view(view.clone());
        draw(&mut t);
        assert_eq!(t.traffic.tls.frida.as_ref(), Some(&view));
        // The app's facts reach the view.
        t.traffic.tls.expect_facts("com.a");
        t.apply(ToolUpdate::RejectionFactsFailed {
            package: "com.a".into(),
            error: UserError {
                title: "Couldn't pull the app".into(),
                next_step: String::new(),
                details: String::new(),
            },
        });
        assert_eq!(
            t.traffic.tls.facts_error("com.a").as_deref(),
            Some("Couldn't pull the app")
        );
        // "Download Frida first" opens the Frida tab.
        t.traffic.click_open_frida();
        draw(&mut t);
        assert_eq!(t.panel, Some(PanelKind::Frida));
    }

    #[test]
    fn the_log_buffer_lists_app_events() {
        use aemu_core::{LogLevel, LogLine};
        use timeline::MarkerKind;
        let line = |pid: u32, tag: &str, message: &str| LogLine {
            time: "12-15 10:00:30.250".into(),
            pid,
            tid: pid,
            level: LogLevel::Info,
            tag: tag.into(),
            message: message.into(),
            process: None,
        };
        let mut t = Tools::default();
        t.apply(ToolUpdate::SystemPid(Some(1830)));
        t.apply(ToolUpdate::Logcat(vec![
            line(
                1830,
                "ActivityManager",
                "Start proc 4021:com.a:remote/u0a1 for x",
            ),
            line(4021, "Notes", "hello"),
            line(4021, "AndroidRuntime", "FATAL EXCEPTION: main"),
            line(1830, "ActivityManager", "ANR in com.b"),
            // Not from system_server: not an event.
            line(99, "ActivityManager", "Start proc 5:com.evil/u0a1 for x"),
            line(
                1830,
                "ActivityManager",
                "Process com.a:remote (pid 4021) has died",
            ),
        ]));
        let got: Vec<(MarkerKind, String)> = t
            .logcat
            .buffer
            .markers()
            .into_iter()
            .map(|m| (m.kind, m.app))
            .collect();
        assert_eq!(
            got,
            [
                (MarkerKind::Started, "com.a".to_owned()),
                (MarkerKind::Crash, "com.a".to_owned()),
                (MarkerKind::Anr, "com.b".to_owned()),
                (MarkerKind::Ended, "com.a".to_owned()),
            ]
        );
        let v = t.logcat.buffer.version();
        t.apply(ToolUpdate::Logcat(vec![line(4021, "Notes", "more")]));
        assert_ne!(t.logcat.buffer.version(), v, "a new line changes it");
    }

    #[test]
    fn the_clock_is_forgotten_when_the_device_stops() {
        let mut t = Tools::default();
        t.set_clock(Ok(CLOCK));
        assert_eq!(t.clock, Some(CLOCK));
        t.device_stopped();
        assert_eq!(t.clock, None, "read again in the next run");
    }

    mod highlights_tab {
        use super::*;
        use aemu_core::{
            HighlightColor, HighlightSource, HighlightWord, Highlighter, HighlightsState,
            JumpTarget, MatchEntry, MatchList, PresetColor, Snippet, StoreLimits,
            TrafficHighlights,
        };
        use std::sync::Arc;

        fn word(pattern: &str) -> HighlightWord {
            HighlightWord {
                pattern: pattern.to_string(),
                regex: false,
                match_case: false,
                color: HighlightColor::Preset(PresetColor::Yellow),
                on: true,
                session_only: false,
            }
        }

        fn state(words: Vec<HighlightWord>, generation: u64) -> HighlightsState {
            let (matcher, problems) = Highlighter::compile(&words, generation);
            HighlightsState {
                words,
                problems,
                matcher: Arc::new(matcher),
                warning: None,
            }
        }

        fn entry(w: &HighlightWord, source: HighlightSource, text: &str) -> MatchEntry {
            let at = text.find(&w.pattern).unwrap_or(0);
            MatchEntry {
                word: w.key(),
                source,
                time: "10:00:00".into(),
                snippet: Snippet::of(text, at..at + w.pattern.len()),
                hits: 1,
                capped: false,
                target: JumpTarget::Shell,
            }
        }

        fn store(dir: &tempfile::TempDir) -> Arc<aemu_core::FlowStore> {
            Arc::new(aemu_core::FlowStore::new(
                dir.path().join("spill"),
                StoreLimits::default(),
            ))
        }

        /// The texts of a pass of the panel of device `id`, after a first.
        fn texts(t: &mut Tools, id: &str) -> Vec<String> {
            fn walk(shape: &egui::Shape, texts: &mut Vec<String>) {
                match shape {
                    egui::Shape::Text(t) => texts.push(t.galley.text().to_string()),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                    _ => {}
                }
            }
            let ctx = egui::Context::default();
            let mut texts = vec![];
            for _ in 0..2 {
                texts.clear();
                let input = crate::panels::table::testing::input((440.0, 1400.0), vec![]);
                let mut out = vec![];
                let mut output = ctx.run_ui(input, |ui| {
                    t.ui(ui, id, DeviceKind::Research, 1.0, &mut out);
                });
                output.textures_delta.clear();
                for c in &output.shapes {
                    walk(&c.shape, &mut texts);
                }
            }
            texts
        }

        #[test]
        fn highlights_tab_is_last_and_always_available() {
            assert_eq!(PanelKind::ALL.last(), Some(&PanelKind::Highlights));
            assert_eq!(PanelKind::Highlights.label(), "Highlights");
            assert_eq!(
                panel_availability(PanelKind::Highlights, DeviceKind::PlayStore),
                Ok(())
            );
        }

        #[test]
        fn each_window_shows_its_own_device_traffic_matches() {
            let dir = tempfile::tempdir().expect("dir");
            let w = word("needle");
            let mut a = MatchList::default();
            a.push(entry(&w, HighlightSource::Traffic, "GET /a-needle"));
            let mut b = MatchList::default();
            b.push(entry(&w, HighlightSource::Traffic, "GET /b-needle"));
            let snap = Arc::new(TrafficHighlights {
                epoch: 7,
                generation: 1,
                version: 1,
                by_device: [
                    ("a".to_string(), Arc::new(a)),
                    ("b".to_string(), Arc::new(b)),
                ]
                .into_iter()
                .collect(),
                ..TrafficHighlights::default()
            });
            let store = store(&dir);
            let mut shown = vec![];
            for id in ["a", "b"] {
                let mut t = Tools::default();
                t.set_highlights(&state(vec![w.clone()], 1));
                t.traffic.set_source(Arc::clone(&store), 7);
                t.set_traffic_highlights(id, Arc::clone(&snap));
                t.open(PanelKind::Highlights);
                shown.push(texts(&mut t, id));
            }
            let has = |i: usize, s: &str| shown[i].iter().any(|t| t == s);
            assert!(has(0, "GET /a-needle"), "{:?}", shown[0]);
            assert!(!has(0, "GET /b-needle"));
            assert!(has(1, "GET /b-needle"), "{:?}", shown[1]);
            assert!(!has(1, "GET /a-needle"));
            // Another store's matches aren't shown.
            let mut t = Tools::default();
            t.set_highlights(&state(vec![w.clone()], 1));
            t.traffic.set_source(store, 8);
            t.set_traffic_highlights("a", snap);
            t.open(PanelKind::Highlights);
            assert!(!texts(&mut t, "a").iter().any(|s| s == "GET /a-needle"));
        }

        #[test]
        fn tab_remembered_in_ui_state() {
            let mut t = Tools::default();
            t.open(PanelKind::Highlights);
            t.highlights.reveal = true;
            let saved = t.ui_state();
            assert_eq!(saved.window.tab.as_deref(), Some("Highlights"));
            let mut back = Tools::default();
            back.restore_ui(&saved, DeviceKind::PlayStore);
            assert_eq!(back.last, PanelKind::Highlights);
            assert!(!back.highlights.reveal, "Show secret text is never kept");
        }

        #[test]
        fn highlights_count_is_the_listed_total_and_never_clears_on_viewing() {
            let w = word("e");
            let mut t = Tools::default();
            t.set_highlights(&state(vec![w.clone()], 1));
            assert_eq!(t.highlights_count("d"), 0);
            for _ in 0..3 {
                t.matches.push(entry(&w, HighlightSource::Shell, "e"));
            }
            assert_eq!(t.highlights_count("d"), 3);
            assert_eq!(t.tab_label(PanelKind::Highlights), "Highlights");
            assert_eq!(t.tab_label(PanelKind::Logcat), "Logcat");
            t.open(PanelKind::Highlights);
            let shown = texts(&mut t, "d");
            assert!(shown.iter().any(|s| s == "Highlights"), "{shown:?}");
            assert_eq!(t.highlights_count("d"), 3, "viewing the tab keeps it");
            t.matches.push(entry(&w, HighlightSource::Shell, "e"));
            assert_eq!(t.highlights_count("d"), 4);
        }

        #[test]
        fn the_pill_follows_the_tab_with_an_accessible_name_with_the_count() {
            let w = word("e");
            let mut t = Tools::default();
            t.set_highlights(&state(vec![w.clone()], 1));
            let run = |t: &mut Tools| {
                let ctx = egui::Context::default();
                ctx.enable_accesskit();
                let mut names = vec![];
                for _ in 0..2 {
                    let input = crate::panels::table::testing::input((900.0, 600.0), vec![]);
                    let mut output = ctx.run_ui(input, |ui| {
                        t.ui(ui, "d", DeviceKind::Research, 1.0, &mut vec![]);
                    });
                    output.textures_delta.clear();
                    if let Some(update) = output.platform_output.accesskit_update {
                        names = update
                            .nodes
                            .iter()
                            .filter_map(|(_, n)| n.label().map(str::to_owned))
                            .collect();
                    }
                }
                names
            };
            let names = run(&mut t);
            assert!(names.iter().any(|n| n == "Highlights"), "{names:?}");
            for _ in 0..348 {
                t.matches.push(entry(&w, HighlightSource::Shell, "e"));
            }
            let names = run(&mut t);
            assert!(
                names.iter().any(|n| n == "Highlights, 348 matches"),
                "{names:?}"
            );
            for _ in 0..700 {
                t.matches.push(entry(&w, HighlightSource::Shell, "e"));
            }
            let shown = texts(&mut t, "d");
            let at = shown.iter().position(|s| s == "Highlights").expect("tab");
            assert_eq!(shown.get(at + 1).map(String::as_str), Some("999+"));
        }

        #[test]
        fn traffic_matches_count_toward_the_pill_as_listed() {
            let dir = tempfile::tempdir().expect("dir");
            let w = word("e");
            let mut t = Tools::default();
            t.set_highlights(&state(vec![w.clone()], 1));
            t.traffic.set_source(store(&dir), 1);
            let snap = |n: usize, generation: u64| {
                let mut l = MatchList::default();
                for _ in 0..n {
                    l.push(entry(&w, HighlightSource::Traffic, "e"));
                }
                Arc::new(TrafficHighlights {
                    epoch: 1,
                    generation,
                    by_device: [("d".to_string(), Arc::new(l))].into_iter().collect(),
                    ..TrafficHighlights::default()
                })
            };
            t.set_traffic_highlights("d", snap(2, 1));
            t.set_traffic_highlights("d", snap(5, 1));
            assert_eq!(t.highlights_count("d"), 5);
            // A colour change republishes the same list: still 5, not 10.
            t.set_traffic_highlights("d", snap(5, 2));
            assert_eq!(t.highlights_count("d"), 5);
            // Another store's matches aren't listed, so they don't count.
            let other = Arc::new(TrafficHighlights {
                epoch: 9,
                ..(*snap(7, 2)).clone()
            });
            t.set_traffic_highlights("d", other);
            assert_eq!(t.highlights_count("d"), 0);
        }

        #[test]
        fn word_changes_keep_or_drop_the_windows_matches() {
            let (a, b) = (word("apple"), word("berry"));
            let mut t = Tools::default();
            t.set_highlights(&state(vec![a.clone(), b.clone()], 1));
            t.matches.push(entry(&a, HighlightSource::Shell, "apple"));
            t.matches.push(entry(&b, HighlightSource::Shell, "berry"));
            let red = HighlightWord {
                color: HighlightColor::Preset(PresetColor::Red),
                ..a.clone()
            };
            t.set_highlights(&state(vec![red, b.clone()], 2));
            assert_eq!(t.matches.total(a.key()), 1, "a colour change keeps them");
            assert_eq!(t.highlighter.generation(), 2);
            t.set_highlights(&state(vec![b.clone()], 3));
            assert_eq!(t.matches.total(a.key()), 0, "a removed word's go");
            let off = HighlightWord {
                on: false,
                ..b.clone()
            };
            t.set_highlights(&state(vec![off], 4));
            assert_eq!(
                t.matches.total(b.key()),
                0,
                "a word switched off loses them"
            );
        }

        #[test]
        fn jump_opens_shell_and_adb() {
            let mut t = Tools::default();
            let mut out = vec![];
            assert_eq!(t.jump(&JumpTarget::Shell, "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Shell));
            assert_eq!(t.jump(&JumpTarget::Adb, "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Adb));
            assert_eq!(t.gone(&JumpTarget::Shell), None);
            assert!(out.is_empty());
        }

        /// Every listed row matched (the frames' shares run out).
        fn settle_rows(t: &mut Tools) {
            while t.relist_rows() {}
        }

        fn listing(entries: &[&str]) -> aemu_core::DirListing {
            aemu_core::DirListing {
                entries: entries
                    .iter()
                    .map(|n| aemu_core::FileEntry {
                        name: (*n).into(),
                        display_name: (*n).into(),
                        kind: aemu_core::FileKind::File,
                        size: Some(1),
                        mode: "-rw-r--r--".into(),
                        owner: "root".into(),
                        group: "root".into(),
                        context: None,
                        modified: "2026-12-15 10:02".into(),
                        link_target: None,
                        exact: true,
                    })
                    .collect(),
                truncated: false,
                hidden: 0,
            }
        }

        fn proc(pid: u32, ppid: u32, name: &str) -> aemu_core::ProcessInfo {
            aemu_core::ProcessInfo {
                pid,
                ppid,
                user: "root".into(),
                state: "S".into(),
                name: name.into(),
                rss_kb: None,
                cpu_tenths: None,
            }
        }

        /// init(1) ─ zygote64(300) ─ notes(4021) ─ helper(5000); adbd(612)
        fn family() -> Vec<aemu_core::ProcessInfo> {
            vec![
                proc(1, 0, "init"),
                proc(300, 1, "zygote64"),
                proc(612, 1, "adbd"),
                proc(4021, 300, "com.example.notes"),
                proc(5000, 4021, "/data/local/tmp/helper"),
            ]
        }

        fn app(package: &str) -> aemu_core::PackageInfo {
            aemu_core::PackageInfo {
                package: package.into(),
                apk_path: format!("/data/app/{package}/base.apk"),
            }
        }

        #[test]
        fn jump_to_app_selects_its_row() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("notes")], 1));
            t.apps
                .set_apps(vec![app("com.android.settings"), app("com.example.notes")]);
            settle_rows(&mut t);
            let target = JumpTarget::App {
                package: "com.example.notes".into(),
            };
            assert!(t.own_matches().iter().any(|l| {
                l.bucket(word("notes").key(), HighlightSource::Apps)
                    .is_some_and(|b| b.entries.iter().any(|e| e.target == target))
            }));
            t.apps.filter = "settings".into();
            let mut out = vec![];
            assert_eq!(t.gone(&target), None);
            assert_eq!(t.jump(&target, "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Apps));
            assert!(t.apps.filter.is_empty(), "the hiding filter is cleared");
            let row = t.apps.nav.selected.expect("selected");
            assert_eq!(t.apps.visible()[row].package, "com.example.notes");
            assert!(t.apps.nav.reveal);
            t.apps.set_apps(vec![app("com.android.settings")]);
            assert_eq!(t.gone(&target), Some(highlights::APP_GONE));
            assert_eq!(t.jump(&target, "d", &mut out), Err(highlights::APP_GONE));
        }

        #[test]
        fn jump_to_process_expands_tree_and_selects() {
            let mut t = Tools::default();
            t.processes.set_tree(true);
            t.processes.set_list(family());
            // Collapsed above the process, and filtered out.
            t.processes.expanded.remove(&300);
            t.processes.filter = "adbd".into();
            let target = JumpTarget::Process {
                pid: 5000,
                name: "/data/local/tmp/helper".into(),
            };
            assert_eq!(t.gone(&target), None);
            let mut out = vec![];
            assert_eq!(t.jump(&target, "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Processes));
            assert!(t.processes.expanded.contains(&300));
            assert!(t.processes.expanded.contains(&4021));
            assert!(t.processes.filter.is_empty());
            assert_eq!(t.processes.selected_pid, Some(5000));
            assert!(t.processes.nav.reveal, "scrolled into view");
            assert!(t.processes.visible().iter().any(|p| p.pid == 5000));
        }

        #[test]
        fn jump_to_ended_process_shows_gone() {
            let mut t = Tools::default();
            t.processes.set_list(family());
            let target = JumpTarget::Process {
                pid: 4021,
                name: "com.example.notes".into(),
            };
            assert_eq!(t.gone(&target), None);
            let mut list = family();
            list.retain(|p| p.pid != 4021);
            t.processes.set_list(list.clone());
            assert_eq!(t.gone(&target), Some(highlights::PROCESS_GONE));
            let mut out = vec![];
            assert_eq!(
                t.jump(&target, "d", &mut out),
                Err(highlights::PROCESS_GONE)
            );
            // Its pid taken by another process is gone too.
            list.push(proc(4021, 1, "other"));
            t.processes.set_list(list);
            assert_eq!(t.gone(&target), Some(highlights::PROCESS_GONE));
            assert_eq!(t.processes.selected_pid, None);
        }

        fn list_files(out: &[Command]) -> Vec<String> {
            out.iter()
                .filter_map(|c| match c {
                    Command::Tool {
                        cmd: aemu_core::ToolCommand::ListFiles(p),
                        ..
                    } => Some(p.clone()),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn files_listing_marked_and_jump_navigates_then_selects() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("notes")], 1));
            let mut out = vec![];
            t.files.go("d", "/sdcard".into(), &mut out);
            t.files
                .set_listing("/sdcard", listing(&["a.txt", "notes.db", "z.txt"]));
            settle_rows(&mut t);
            let target = JumpTarget::File {
                dir: "/sdcard".into(),
                name: "notes.db".into(),
            };
            let entries: Vec<MatchEntry> = t
                .own_matches()
                .iter()
                .filter_map(|l| l.bucket(word("notes").key(), HighlightSource::Files))
                .flat_map(|b| b.entries.iter().cloned())
                .collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].target, target);
            // The name cell is drawn marked.
            t.open(PanelKind::Files);
            let ctx = egui::Context::default();
            let mut marked = vec![];
            for _ in 0..2 {
                let mut o = ctx.run_ui(
                    crate::panels::table::testing::input((900.0, 900.0), vec![]),
                    |ui| t.ui(ui, "d", DeviceKind::Research, 1.0, &mut vec![]),
                );
                o.textures_delta.clear();
                marked = app_report::tests::marked_in(&o.shapes);
            }
            assert!(marked.iter().any(|m| m == "notes"), "{marked:?}");
            // Elsewhere, Jump asks for the folder and selects the file
            // when it arrives.
            t.files.go("d", "/data".into(), &mut out);
            t.files.set_listing("/data", listing(&["x"]));
            out.clear();
            assert_eq!(t.gone(&target), None);
            assert_eq!(t.jump(&target, "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Files));
            assert_eq!(list_files(&out), ["/sdcard"]);
            t.files
                .set_listing("/sdcard", listing(&["a.txt", "notes.db", "z.txt"]));
            assert_eq!(
                t.files.selected_entry().map(|e| e.name.as_str()),
                Some("notes.db")
            );
            assert!(t.files.nav.reveal);
            assert_eq!(t.files.arrival_note, None);
        }

        #[test]
        fn file_gone_still_opens_folder() {
            let mut t = Tools::default();
            let target = JumpTarget::File {
                dir: "/sdcard".into(),
                name: "gone.txt".into(),
            };
            assert_eq!(t.gone(&target), None, "the folder can still open");
            let mut out = vec![];
            assert_eq!(t.jump(&target, "d", &mut out), Ok(()));
            assert_eq!(list_files(&out), ["/sdcard"]);
            t.files.set_listing("/sdcard", listing(&["a.txt"]));
            assert!(t.files.selected_entry().is_none());
            assert_eq!(t.files.arrival_note, Some(highlights::FILE_GONE));
            // The next folder opened forgets it.
            t.files.go("d", "/data".into(), &mut out);
            assert_eq!(t.files.arrival_note, None);
        }

        #[test]
        fn status_names_last_refresh_time() {
            let is_clock = |t: &str| {
                t.len() == 8
                    && t.char_indices().all(|(i, c)| {
                        if i == 2 || i == 5 {
                            c == ':'
                        } else {
                            c.is_ascii_digit()
                        }
                    })
            };
            let line = |t: &Tools, source: &str| {
                let prefix = format!("{source}: matched when the list last refreshed at ");
                t.highlight_status()
                    .into_iter()
                    .find_map(|s| s.strip_prefix(&prefix).map(str::to_owned))
            };
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("x")], 1));
            for source in ["Apps", "Processes", "Files"] {
                assert_eq!(line(&t, source), None, "not listed yet");
            }
            t.apps.set_apps(vec![app("a.b")]);
            t.processes.set_list(family());
            t.files.go("d", "/sdcard".into(), &mut vec![]);
            t.files.set_listing("/sdcard", listing(&["a"]));
            for source in ["Apps", "Processes", "Files"] {
                let time = line(&t, source).unwrap_or_default();
                assert!(is_clock(&time), "{source}: {time:?}");
            }
            // Without words there is nothing to say.
            t.set_highlights(&state(vec![], 2));
            assert_eq!(line(&t, "Apps"), None);
        }

        fn log_line(n: usize) -> aemu_core::LogLine {
            aemu_core::LogLine {
                time: "12-15 10:00:00.000".into(),
                pid: 1,
                tid: 1,
                level: aemu_core::LogLevel::Info,
                tag: "T".into(),
                message: format!("line {n}"),
                process: None,
            }
        }

        fn logcat_tools(lines: usize) -> Tools {
            let mut t = Tools::default();
            t.apply(ToolUpdate::Logcat((0..lines).map(log_line).collect()));
            t
        }

        #[test]
        fn jump_to_line_selects_and_reveals() {
            let mut t = logcat_tools(5);
            let mut out = vec![];
            assert_eq!(t.gone(&JumpTarget::LogLine { seq: 3 }), None);
            assert_eq!(
                t.jump(&JumpTarget::LogLine { seq: 3 }, "d", &mut out),
                Ok(())
            );
            assert_eq!(t.panel, Some(PanelKind::Logcat));
            let row = t.logcat.nav.selected.expect("a row is selected");
            assert_eq!(t.logcat.buffer.shown()[row].index, 3);
            assert!(t.logcat.nav.reveal);
            assert!(out.is_empty());
        }

        #[test]
        fn jump_clears_hiding_query() {
            let mut t = logcat_tools(5);
            t.logcat.set_query("line 1");
            let mut out = vec![];
            assert_eq!(
                t.jump(&JumpTarget::LogLine { seq: 3 }, "d", &mut out),
                Ok(())
            );
            assert_eq!(t.logcat.active.filter.query_text, "");
            let row = t.logcat.nav.selected.expect("a row is selected");
            assert_eq!(t.logcat.buffer.shown()[row].index, 3);
        }

        #[test]
        fn jump_to_rotated_line_shows_gone() {
            const GONE: &str = "Gone: the line rotated out of the log";
            let mut t = logcat_tools(logbuffer::LOG_MAX_LINES + 5);
            let target = JumpTarget::LogLine { seq: 2 };
            assert_eq!(t.gone(&target), Some(GONE));
            t.logcat.set_query("line 9");
            let mut out = vec![];
            assert_eq!(t.jump(&target, "d", &mut out), Err(GONE));
            // Nothing changed: no tab, and the filter stays.
            assert_eq!(t.panel, None);
            assert_eq!(t.logcat.active.filter.query_text, "line 9");
            assert_eq!(t.gone(&JumpTarget::LogLine { seq: 5 }), None);
        }

        #[test]
        fn logcat_lines_are_matched_each_frame_and_counted() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("line 1")], 1));
            t.apply(ToolUpdate::Logcat((0..12).map(log_line).collect()));
            t.open(PanelKind::Logcat);
            let shown = texts(&mut t, "d");
            // "line 1", "line 10", "line 11".
            let key = word("line 1").key();
            let listed = t
                .logcat
                .buffer
                .matches
                .bucket(key, HighlightSource::Logcat)
                .map_or(0, |b| b.entries.len());
            assert_eq!(listed, 3);
            assert_eq!(t.highlights_count("d"), 3);
            assert!(shown.iter().any(|s| s == "Highlights"), "{shown:?}");
            assert!(shown.iter().any(|s| s == "3"), "the pill: {shown:?}");
            // A word removed drops its Logcat matches too.
            t.set_highlights(&state(vec![word("other")], 2));
            assert!(
                t.logcat
                    .buffer
                    .matches
                    .bucket(key, HighlightSource::Logcat)
                    .is_none()
            );
            // The new word's matching waits for the next frames.
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s.starts_with("Logcat: checking ") && s.ends_with(" lines…")),
                "{:?}",
                t.highlight_status()
            );
            texts(&mut t, "d");
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s == "Logcat: matched while the panel is open")
            );
        }

        #[test]
        fn a_word_removed_and_added_back_between_frames_lists_logcat_again() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("line 1")], 1));
            t.apply(ToolUpdate::Logcat((0..12).map(log_line).collect()));
            t.open(PanelKind::Logcat);
            texts(&mut t, "d");
            let key = word("line 1").key();
            let count = |t: &Tools| {
                t.logcat
                    .buffer
                    .matches
                    .bucket(key, HighlightSource::Logcat)
                    .map_or(0, |b| b.entries.len())
            };
            assert_eq!(count(&t), 3);
            // Another window edits the list twice before this one draws.
            t.set_highlights(&state(vec![], 2));
            t.set_highlights(&state(vec![word("line 1")], 3));
            texts(&mut t, "d");
            assert_eq!(count(&t), 3);
        }

        #[test]
        fn shell_jump_opens_tab() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("apple")], 1));
            t.shell.active_mut().terminal.process(b"an apple\r\n");
            t.open(PanelKind::Logcat);
            let shown = texts(&mut t, "d");
            let key = word("apple").key();
            let entries = &t.shell.lists()[0]
                .bucket(key, HighlightSource::Shell)
                .expect("listed")
                .entries;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].target, JumpTarget::Shell);
            assert!(shown.iter().any(|s| s == "Highlights"), "{shown:?}");
            assert!(shown.iter().any(|s| s == "1"), "the pill: {shown:?}");
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s == "Shell: matched when the output last changed")
            );
            let mut out = vec![];
            assert_eq!(t.jump(&entries[0].target.clone(), "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Shell));
            // Removing the word drops the Shell's matches at once.
            t.set_highlights(&state(vec![], 2));
            assert!(
                t.shell.lists()[0]
                    .bucket(key, HighlightSource::Shell)
                    .is_none()
            );
        }

        #[test]
        fn status_says_what_logcat_and_shell_are_doing() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("line")], 1));
            let status = t.highlight_status();
            assert!(
                status.iter().any(|s| s == highlights::LOGCAT_WHEN),
                "{status:?}"
            );
            // No shell session yet: nothing to say about it.
            assert!(
                !status.iter().any(|s| s == highlights::SHELL_WHEN),
                "{status:?}"
            );
            // Lines waiting for their turn are counted.
            t.apply(ToolUpdate::Logcat((0..12).map(log_line).collect()));
            let status = t.highlight_status();
            assert!(
                status.iter().any(|s| s == "Logcat: checking 12 lines…"),
                "{status:?}"
            );
            t.shell.active_mut().open = true;
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s == highlights::SHELL_WHEN)
            );
        }

        #[test]
        fn adb_output_is_matched_through_the_window() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("apple")], 1));
            t.adb.running = true;
            t.apply(ToolUpdate::AdbOutput(vec!["an apple".to_string()].into()));
            assert_eq!(t.highlights_count("d"), 1);
            let key = word("apple").key();
            assert!(t.adb.matches.bucket(key, HighlightSource::Adb).is_some());
            t.set_highlights(&state(vec![word("pear")], 2));
            assert!(t.adb.matches.bucket(key, HighlightSource::Adb).is_none());
        }

        #[test]
        fn status_names_pending_flows_and_left_out_devices() {
            let dir = tempfile::tempdir().expect("dir");
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("e")], 1));
            t.traffic.set_source(store(&dir), 1);
            t.set_traffic_highlights(
                "d",
                Arc::new(TrafficHighlights {
                    epoch: 1,
                    pending: 12,
                    unreadable: 2,
                    devices_left_out: 3,
                    ..TrafficHighlights::default()
                }),
            );
            let status = t.highlight_status();
            let has = |s: &str| status.iter().any(|t| t == s);
            assert!(has("Traffic: checking 12 flows…"), "{status:?}");
            assert!(
                has("Traffic: 2 bodies couldn't be read and were skipped"),
                "{status:?}"
            );
            assert!(
                has("Traffic: matches on 3 more devices weren't kept (at most 16 devices)"),
                "{status:?}"
            );
        }

        #[test]
        fn status_shows_pending_flows() {
            let dir = tempfile::tempdir().expect("dir");
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("e")], 1));
            t.traffic.set_source(store(&dir), 1);
            t.set_traffic_highlights(
                "d",
                Arc::new(TrafficHighlights {
                    epoch: 1,
                    pending: 1,
                    ..TrafficHighlights::default()
                }),
            );
            t.open(PanelKind::Highlights);
            let shown = texts(&mut t, "d");
            assert!(
                shown.iter().any(|s| s == "Traffic: checking 1 flow…"),
                "{shown:?}"
            );
            // Another store's count isn't this tab's.
            t.traffic.set_source(store(&dir), 2);
            assert!(
                !t.highlight_status()
                    .iter()
                    .any(|s| s.starts_with("Traffic: checking"))
            );
        }

        /// A finished flow of device `d` with `method` to `host`.
        fn flow(s: &aemu_core::FlowStore, method: &str, host: &str) -> aemu_core::FlowId {
            let id = s.begin(
                aemu_core::NewFlow {
                    started: aemu_core::OffsetDateTime::from_unix_timestamp(1_800_000_000)
                        .expect("time"),
                    device: "d".into(),
                    conn: 1,
                    method: method.into(),
                    scheme: "https".into(),
                    host: host.into(),
                    path: "/x".into(),
                    protocol: Some(aemu_core::Protocol::Http1),
                    transport: aemu_core::Transport::Tcp,
                    origin: aemu_core::Origin::Device,
                },
                vec![],
            );
            s.respond(id, 200, vec![]);
            s.finish(id, aemu_core::FlowState::Complete);
            id
        }

        fn target(epoch: u64, id: aemu_core::FlowId, part: FlowPart) -> JumpTarget {
            JumpTarget::Flow { epoch, id, part }
        }

        /// Whether flow `id` is a row the Flows view shows for `d`.
        fn listed(t: &Tools, id: aemu_core::FlowId) -> bool {
            t.traffic
                .visible("d")
                .iter()
                .any(|&i| t.traffic.rows()[i].id == id)
        }

        use crate::panels::inspector::InspectTab;
        use aemu_core::{FlowPart, Side};

        #[test]
        fn jump_to_request_body_opens_body_tab_request_side() {
            let dir = tempfile::tempdir().expect("dir");
            let s = store(&dir);
            flow(&s, "POST", "b.test");
            let id = flow(&s, "GET", "a.test");
            let mut t = Tools::default();
            t.traffic.set_source(Arc::clone(&s), 7);
            // GET unchecked in Filters: every GET row is hidden.
            t.traffic.set_query("-method:get");
            t.traffic.set_mode(TrafficMode::Map);
            t.traffic.inspector.pick_side(Side::Response);
            let to = target(7, id, FlowPart::RequestBody);
            assert_eq!(t.gone(&to), None);
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Traffic));
            assert_eq!(t.traffic.mode(), TrafficMode::Flows);
            assert_eq!(
                t.traffic.selected_ids(),
                &std::collections::BTreeSet::from([id])
            );
            assert!(listed(&t, id), "the filter that hid it went");
            assert_eq!(t.traffic.inspector.tab, InspectTab::Body);
            assert_eq!(t.traffic.inspector.side, Side::Request);
            // It stays so once drawn.
            texts(&mut t, "d");
            assert_eq!(t.traffic.inspector.tab, InspectTab::Body);
            assert_eq!(t.traffic.inspector.side, Side::Request);
            assert_eq!(
                t.traffic.selected_ids(),
                &std::collections::BTreeSet::from([id])
            );
        }

        #[test]
        fn jump_to_response_headers_opens_headers_tab() {
            let dir = tempfile::tempdir().expect("dir");
            let s = store(&dir);
            // A CONNECT row, which the default filter hides.
            let id = flow(&s, "CONNECT", "a.test");
            let mut t = Tools::default();
            t.traffic.set_source(Arc::clone(&s), 3);
            t.traffic.inspector.pick_side(Side::Request);
            let to = target(3, id, FlowPart::ResponseHeaders);
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            assert!(listed(&t, id), "{}", t.traffic.query_text());
            assert_eq!(t.traffic.inspector.tab, InspectTab::Headers);
            assert_eq!(t.traffic.inspector.side, Side::Response);
            // The URL opens on the Overview, under the request line.
            let to = target(3, id, FlowPart::Url);
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            assert_eq!(t.traffic.inspector.tab, InspectTab::Overview);
        }

        #[test]
        fn jump_to_evicted_flow_shows_gone() {
            let dir = tempfile::tempdir().expect("dir");
            let s = Arc::new(aemu_core::FlowStore::new(
                dir.path().join("spill"),
                StoreLimits {
                    max_flows: 2,
                    ..StoreLimits::default()
                },
            ));
            let first = flow(&s, "GET", "a.test");
            flow(&s, "GET", "b.test");
            let last = flow(&s, "GET", "c.test");
            assert!(s.detail(first).is_none(), "dropped by the store");
            let mut t = Tools::default();
            t.traffic.set_source(Arc::clone(&s), 1);
            let to = target(1, first, FlowPart::Url);
            assert_eq!(t.gone(&to), Some(highlights::FLOW_GONE));
            assert_eq!(t.jump(&to, "d", &mut vec![]), Err(highlights::FLOW_GONE));
            assert_ne!(t.panel, Some(PanelKind::Traffic));
            assert!(t.traffic.selected_ids().is_empty());
            assert_eq!(t.gone(&target(1, last, FlowPart::Url)), None);
        }

        #[test]
        fn jump_after_epoch_change_shows_gone() {
            let dir = tempfile::tempdir().expect("dir");
            let s = store(&dir);
            let id = flow(&s, "GET", "a.test");
            let mut t = Tools::default();
            t.traffic.set_source(Arc::clone(&s), 4);
            let to = target(4, id, FlowPart::ResponseBody);
            assert_eq!(t.gone(&to), None);
            // A session opened (or closed): another store is shown, even
            // when it holds a flow with the same id.
            t.traffic.set_source(Arc::clone(&s), 5);
            assert_eq!(t.gone(&to), Some(highlights::FLOW_GONE));
            assert_eq!(t.jump(&to, "d", &mut vec![]), Err(highlights::FLOW_GONE));
            // No store shown at all.
            assert_eq!(Tools::default().gone(&to), Some(highlights::FLOW_GONE));
        }

        // ---- Findings, Frida, traces and App analysis ----

        use aemu_core::{
            Finding, FindingKind, FindingsSnapshot, FridaRunState, FridaView, RunId, RunKind,
            RunUpdate, RunView, ServerHealth, Where,
        };
        use traces::testing::{FakeTraces, call};

        /// A finished flow of `device`.
        fn flow_of(s: &aemu_core::FlowStore, device: &str, host: &str) -> aemu_core::FlowId {
            let id = flow(s, "GET", host);
            if device == "d" {
                return id;
            }
            let other = s.begin(
                aemu_core::NewFlow {
                    started: aemu_core::OffsetDateTime::from_unix_timestamp(1_800_000_000)
                        .expect("time"),
                    device: device.into(),
                    conn: 2,
                    method: "GET".into(),
                    scheme: "http".into(),
                    host: host.into(),
                    path: "/x".into(),
                    protocol: Some(aemu_core::Protocol::Http1),
                    transport: aemu_core::Transport::Tcp,
                    origin: aemu_core::Origin::Device,
                },
                vec![],
            );
            s.respond(other, 200, vec![]);
            s.finish(other, aemu_core::FlowState::Complete);
            other
        }

        /// A finding in a query parameter whose name (from the traffic)
        /// holds the word "cleartext"; only that name is marked or listed.
        fn cleartext() -> Finding {
            Finding {
                kind: FindingKind::TokenInUrl,
                side: aemu_core::Side::Request,
                at: Where::Query("cleartext_token".into()),
                rule: "token-in-url",
            }
        }

        /// A window of device "d" showing store `s` (epoch 3) with findings
        /// on `flows`, and the word "cleartext".
        fn findings_tools(s: &Arc<aemu_core::FlowStore>, flows: &[aemu_core::FlowId]) -> Tools {
            let mut t = Tools::default();
            t.traffic.set_source(Arc::clone(s), 3);
            t.traffic.set_findings(Arc::new(FindingsSnapshot {
                epoch: 3,
                version: 1,
                by_flow: flows.iter().map(|f| (*f, vec![cleartext()])).collect(),
                tech: std::collections::HashMap::new(),
                pending: 0,
            }));
            t.set_highlights(&state(vec![word("cleartext")], 1));
            t
        }

        fn listed_targets(t: &Tools, source: HighlightSource) -> Vec<JumpTarget> {
            let key = word("cleartext").key();
            let mut out = vec![];
            for l in t.own_matches() {
                if let Some(b) = l.bucket(key, source) {
                    out.extend(b.entries.iter().map(|e| e.target.clone()));
                }
            }
            out
        }

        #[test]
        fn findings_detail_marked_and_listed_per_device() {
            let dir = tempfile::tempdir().expect("dir");
            let s = store(&dir);
            let mine = flow_of(&s, "d", "a.test");
            let theirs = flow_of(&s, "e", "b.test");
            let mut t = findings_tools(&s, &[mine, theirs]);
            texts(&mut t, "d");
            assert_eq!(
                listed_targets(&t, HighlightSource::Findings),
                [JumpTarget::Finding {
                    epoch: 3,
                    flow: mine
                }],
                "only this device's flows"
            );
            assert_eq!(t.highlights_count("d"), 1);
            // Drawn again, and a new snapshot of the same findings: listed
            // once, counted once.
            texts(&mut t, "d");
            let snap = t.traffic.findings_snapshot().expect("findings");
            t.traffic.set_findings(Arc::new(FindingsSnapshot {
                version: 2,
                by_flow: snap.by_flow.clone(),
                tech: snap.tech.clone(),
                ..*snap
            }));
            texts(&mut t, "d");
            assert_eq!(listed_targets(&t, HighlightSource::Findings).len(), 1);
            assert_eq!(t.highlights_count("d"), 1);
            // The Overview marks the parameter's name, never the title.
            let (shown, more) = finding_explain::explain(&[cleartext()]);
            let hl = Arc::clone(&t.highlighter);
            let mut marks = marks::TextMarks::default();
            let ctx = egui::Context::default();
            let mut o = ctx.run_ui(egui::RawInput::default(), |ui| {
                finding_explain::show_explained(ui, &shown, more, (&hl, &mut marks));
            });
            o.textures_delta.clear();
            let marked = app_report::tests::marked_in(&o.shapes);
            assert_eq!(marked, ["cleartext"], "{marked:?}");
        }

        /// Lists the Findings until the pass that one call starts ends.
        fn finish_findings(t: &mut Tools) {
            t.relist_findings("d");
            for _ in 0..100 {
                if !t.findings_matcher.busy() {
                    return;
                }
                t.relist_findings("d");
            }
            panic!("the pass never ends");
        }

        #[test]
        fn findings_listed_a_frame_at_a_time_and_only_changed_flows_again() {
            let dir = tempfile::tempdir().expect("dir");
            let s = store(&dir);
            let budget = finding_explain::FINDINGS_PER_FRAME;
            let n = budget * 2 + 10;
            let mut flows: Vec<_> = (0..n)
                .map(|i| flow_of(&s, "d", &format!("h{i}.test")))
                .collect();
            let mut t = findings_tools(&s, &flows);
            // One call does one frame's share, and lists nothing until the
            // pass ends.
            t.relist_findings("d");
            assert_eq!(t.findings_matcher.progress(), (budget, n));
            assert_eq!(t.findings_matcher.matched, budget);
            assert!(listed_targets(&t, HighlightSource::Findings).is_empty());
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|l| l.starts_with("Findings: checking"))
            );
            finish_findings(&mut t);
            assert_eq!(t.findings_matcher.progress(), (n, n));
            // Every flow listed exactly once.
            let listed = listed_targets(&t, HighlightSource::Findings);
            let unique: std::collections::HashSet<_> = listed.iter().collect();
            assert_eq!((listed.len(), unique.len()), (n, n));
            assert_eq!(t.highlights_count("d"), n as u64);
            assert_eq!(t.findings_matcher.matched, n);
            // A new snapshot with one new flow: only that one is matched.
            flows.push(flow_of(&s, "d", "new.test"));
            t.traffic.set_findings(Arc::new(FindingsSnapshot {
                epoch: 3,
                version: 2,
                by_flow: flows.iter().map(|f| (*f, vec![cleartext()])).collect(),
                tech: std::collections::HashMap::new(),
                pending: 0,
            }));
            finish_findings(&mut t);
            assert_eq!(t.findings_matcher.matched, n + 1);
            assert_eq!(listed_targets(&t, HighlightSource::Findings).len(), n + 1);
            assert_eq!(t.highlights_count("d"), n as u64 + 1);
            // A word change matches everything again.
            t.set_highlights(&state(vec![word("cleartext"), word("zzz-unseen")], 2));
            finish_findings(&mut t);
            assert_eq!(t.findings_matcher.matched, 2 * (n + 1));
            assert_eq!(listed_targets(&t, HighlightSource::Findings).len(), n + 1);
            assert_eq!(t.highlights_count("d"), n as u64 + 1);
        }

        #[test]
        fn findings_jump_shows_flow_overview() {
            let dir = tempfile::tempdir().expect("dir");
            let s = store(&dir);
            let id = flow_of(&s, "d", "a.test");
            let mut t = findings_tools(&s, &[id]);
            t.traffic.set_mode(TrafficMode::Findings);
            t.traffic.inspector.show_part(id, InspectTab::Headers, None);
            let to = JumpTarget::Finding { epoch: 3, flow: id };
            assert_eq!(t.gone(&to), None);
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Traffic));
            assert_eq!(t.traffic.mode(), TrafficMode::Flows);
            assert_eq!(
                t.traffic.selected_ids(),
                &std::collections::BTreeSet::from([id])
            );
            assert_eq!(t.traffic.inspector.tab, InspectTab::Overview);
            // Another store shown: gone.
            let gone = JumpTarget::Finding { epoch: 2, flow: id };
            assert_eq!(t.gone(&gone), Some(highlights::FLOW_GONE));
        }

        fn frida_view(runs: Vec<RunView>) -> FridaView {
            FridaView {
                support: Ok(aemu_core::FridaAbi::Arm64),
                installed: None,
                on_device: false,
                server: ServerHealth::Stopped,
                runs,
            }
        }

        fn run_view(id: u64, package: &str) -> RunView {
            RunView {
                run: RunId(id),
                package: package.into(),
                kind: RunKind::Bypass(vec![aemu_core::BypassPart::Unpin]),
                started: aemu_core::OffsetDateTime::UNIX_EPOCH,
                spawned: None,
                ended: None,
                state: FridaRunState::Running,
                ready_parts: vec![],
                hooked: vec![],
                missing: vec![],
                hits: 0,
                events: 0,
                dropped: 0,
                too_long: 0,
                errors: 0,
                output_lines: 0,
            }
        }

        #[test]
        fn frida_run_texts_listed_and_jump_opens_details() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("cleartext")], 1));
            t.frida
                .on_view(frida_view(vec![run_view(5, "com.example.app")]));
            assert!(listed_targets(&t, HighlightSource::Frida).is_empty());
            // A bypassed host and a script error name the word.
            t.frida.on_run(
                RunId(5),
                RunUpdate::Hit {
                    what: "okhttp".into(),
                    host: Some("cleartext.example\u{202e}".into()),
                },
            );
            t.frida
                .on_run(RunId(5), RunUpdate::ScriptError("cleartext refused".into()));
            assert_eq!(
                listed_targets(&t, HighlightSource::Frida),
                [JumpTarget::FridaRun { run: RunId(5) }],
                "one entry per run and word"
            );
            assert_eq!(t.highlights_count("d"), 1);
            // A trace batch changes no text: nothing listed again.
            t.frida.on_run(RunId(5), RunUpdate::Trace(vec![]));
            assert_eq!(t.highlights_count("d"), 1);
            // The snippet is plain.
            let key = word("cleartext").key();
            let lists = t.own_matches();
            let e = lists
                .iter()
                .find_map(|l| l.bucket(key, HighlightSource::Frida))
                .and_then(|b| b.entries.front())
                .expect("listed");
            assert!(!e.snippet.shown(true).text.contains('\u{202e}'));
            // Jump opens the tab with the run's details open.
            let to = JumpTarget::FridaRun { run: RunId(5) };
            assert_eq!(t.gone(&to), None);
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Frida));
            assert!(t.frida.is_open(RunId(5)));
            // The details show the hosts and the error, marked.
            let ctx = egui::Context::default();
            let mut marked = vec![];
            for _ in 0..2 {
                let input = crate::panels::table::testing::input((440.0, 1400.0), vec![]);
                let mut o = ctx.run_ui(input, |ui| {
                    t.ui(ui, "d", DeviceKind::Research, 1.0, &mut vec![]);
                });
                o.textures_delta.clear();
                marked = app_report::tests::marked_in(&o.shapes);
            }
            assert!(marked.len() >= 2, "{marked:?}");
            // A run no longer listed: its matches stay, shown as gone.
            t.frida.on_view(frida_view(vec![]));
            assert_eq!(t.gone(&to), Some(highlights::RUN_GONE));
            assert_eq!(
                listed_targets(&t, HighlightSource::Frida),
                std::slice::from_ref(&to)
            );
            assert_eq!(t.highlights_count("d"), 1);
        }

        #[test]
        fn frida_run_marks_and_lists_only_device_text() {
            // The labels are the app's words.
            let ours = ["hooked", "not found", "latest", "script error", "hosts"];
            let mut t = Tools::default();
            t.set_highlights(&state(ours.iter().map(|w| word(w)).collect(), 1));
            let mut r = run_view(5, "com.example.app");
            r.hooked = vec!["okhttp3.CertificatePinner.check".into()];
            r.missing = vec!["TrustKit".into()];
            t.frida.on_view(frida_view(vec![r]));
            t.frida
                .on_run(RunId(5), RunUpdate::ScriptError("boom refused".into()));
            t.frida.on_run(
                RunId(5),
                RunUpdate::Hit {
                    what: "okhttp".into(),
                    host: Some("pinned.example".into()),
                },
            );
            let listed = |t: &Tools, w: &str| -> usize {
                t.own_matches()
                    .iter()
                    .filter_map(|l| l.bucket(word(w).key(), HighlightSource::Frida))
                    .map(|b| b.entries.len())
                    .sum()
            };
            for w in ours {
                assert_eq!(listed(&t, w), 0, "{w}");
            }
            let to = JumpTarget::FridaRun { run: RunId(5) };
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            let draw = |t: &mut Tools| {
                let ctx = egui::Context::default();
                let mut marked = vec![];
                for _ in 0..2 {
                    let input = crate::panels::table::testing::input((440.0, 1400.0), vec![]);
                    let mut o = ctx.run_ui(input, |ui| {
                        t.ui(ui, "d", DeviceKind::Research, 1.0, &mut vec![]);
                    });
                    o.textures_delta.clear();
                    marked = app_report::tests::marked_in(&o.shapes);
                }
                marked
            };
            let marked = draw(&mut t);
            assert!(marked.is_empty(), "{marked:?}");
            // What the phone sent (the error, the host): marked and listed.
            let device = ["boom", "pinned"];
            t.set_highlights(&state(device.iter().map(|w| word(w)).collect(), 2));
            for w in device {
                assert_eq!(listed(&t, w), 1, "{w}");
            }
            let mut marked = draw(&mut t);
            marked.sort();
            assert_eq!(marked, ["boom", "pinned"]);
        }

        #[test]
        fn frida_hook_list_is_never_highlighted() {
            // The methods hooked and not found are from our script's fixed
            // hook list: never marked or listed.
            let hooks = ["pinner", "trustkit", "okhttp3"];
            let mut t = Tools::default();
            t.set_highlights(&state(hooks.iter().map(|w| word(w)).collect(), 1));
            let mut r = run_view(5, "com.example.app");
            r.hooked = vec!["okhttp3.CertificatePinner.check".into()];
            r.missing = vec!["TrustKit".into()];
            t.frida.on_view(frida_view(vec![r]));
            for w in hooks {
                let n: usize = t
                    .own_matches()
                    .iter()
                    .filter_map(|l| l.bucket(word(w).key(), HighlightSource::Frida))
                    .map(|b| b.entries.len())
                    .sum();
                assert_eq!(n, 0, "{w}");
            }
            let to = JumpTarget::FridaRun { run: RunId(5) };
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            let ctx = egui::Context::default();
            let mut marked = vec![];
            let mut texts = vec![];
            for _ in 0..2 {
                let input = crate::panels::table::testing::input((440.0, 1400.0), vec![]);
                let mut o = ctx.run_ui(input, |ui| {
                    t.ui(ui, "d", DeviceKind::Research, 1.0, &mut vec![]);
                });
                o.textures_delta.clear();
                marked = app_report::tests::marked_in(&o.shapes);
                texts = o
                    .shapes
                    .iter()
                    .filter_map(|c| match &c.shape {
                        egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                        _ => None,
                    })
                    .collect();
            }
            assert!(
                texts
                    .iter()
                    .any(|t| t == "Hooked: okhttp3.CertificatePinner.check"),
                "{texts:?}"
            );
            assert!(marked.is_empty(), "{marked:?}");
        }

        #[test]
        fn frida_run_matches_stay_gone_after_a_stop_and_the_oldest_go() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("cleartext")], 1));
            let run = |id| run_view(id, "com.cleartext.app");
            t.frida.on_view(frida_view(vec![run(5)]));
            let first = JumpTarget::FridaRun { run: RunId(5) };
            assert_eq!(
                listed_targets(&t, HighlightSource::Frida),
                std::slice::from_ref(&first)
            );
            // The device stops: the entry stays and its jump says gone.
            t.device_stopped();
            assert_eq!(
                listed_targets(&t, HighlightSource::Frida),
                std::slice::from_ref(&first)
            );
            assert_eq!(t.gone(&first), Some(highlights::RUN_GONE));
            assert_eq!(t.jump(&first, "d", &mut vec![]), Err(highlights::RUN_GONE));
            // Runs that are gone make room for new ones, oldest first; the
            // runs the tab lists always stay.
            let cap = frida::MAX_RUN_LISTS;
            let many: Vec<u64> = (100..100 + cap as u64).collect();
            for &id in &many {
                t.frida.on_view(frida_view(vec![run(id)]));
            }
            t.frida.on_view(frida_view(vec![run(100), run(500)]));
            let listed = listed_targets(&t, HighlightSource::Frida);
            assert_eq!(listed.len(), cap);
            assert!(!listed.contains(&first), "the oldest went");
            assert!(!listed.contains(&JumpTarget::FridaRun { run: RunId(101) }));
            for id in [100, 500] {
                assert!(listed.contains(&JumpTarget::FridaRun { run: RunId(id) }));
            }
            // The pill counts what is listed.
            assert_eq!(t.highlights_count("d"), cap as u64);
            // Other words: the gone runs are listed again from their text.
            t.set_highlights(&state(vec![word("app")], 2));
            assert!(listed_targets(&t, HighlightSource::Frida).is_empty());
            let key = word("app").key();
            let runs: usize = t
                .own_matches()
                .iter()
                .filter_map(|l| l.bucket(key, HighlightSource::Frida))
                .map(|b| b.entries.len())
                .sum();
            assert_eq!(runs, cap);
        }

        /// The test report with "cleartext" in its manifest's text (the
        /// APK's own words; the grid's labels are the app's and never listed).
        fn cleartext_report() -> aemu_core::AppReport {
            let mut r = app_report::tests::report();
            r.manifest_text = "<application android:usesCleartextTraffic=\"true\"/>".into();
            r
        }

        #[test]
        fn app_report_lists_keep_the_recently_viewed_apps() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("cleartext")], 1));
            let show = |t: &mut Tools, package: &str| {
                t.apps.open_detail("d", package, &mut vec![]);
                let d = t.apps.detail.as_mut().expect("detail");
                d.report.state = app_report::ReportState::Idle;
                d.report.request(&mut vec![]);
                let id = d.report.request;
                t.apply(ToolUpdate::AppReport {
                    id,
                    package: Some(package.into()),
                    report: Arc::new(cleartext_report()),
                });
                t.relist_report();
            };
            let cap = highlights::MAX_REPORT_APPS;
            for i in 0..cap {
                show(&mut t, &format!("com.app{i}"));
            }
            // com.app0 is viewed again (its report still loading).
            t.apps.open_detail("d", "com.app0", &mut vec![]);
            t.relist_report();
            show(&mut t, "com.extra");
            let packages: std::collections::HashSet<String> =
                listed_targets(&t, HighlightSource::AppAnalysis)
                    .into_iter()
                    .filter_map(|t| match t {
                        JumpTarget::AppReport { package, .. } => Some(package),
                        _ => None,
                    })
                    .collect();
            assert_eq!(packages.len(), cap);
            assert!(packages.contains("com.app0"), "viewed again: kept");
            assert!(packages.contains("com.extra"));
            assert!(
                !packages.contains("com.app1"),
                "least recently viewed: gone"
            );
            // Every app's entries together stay within one list's cap.
            let key = word("cleartext").key();
            let total: u64 = t
                .own_matches()
                .iter()
                .filter_map(|l| l.bucket(key, HighlightSource::AppAnalysis))
                .map(|b| b.entries.len() as u64 + b.more)
                .sum();
            assert!(total <= aemu_core::MAX_KEPT as u64, "{total}");
            const {
                assert!(
                    highlights::MAX_REPORT_APPS * app_report::REPORT_SECTIONS
                        <= aemu_core::MAX_KEPT
                );
            }
        }

        fn traced(calls: usize) -> (Arc<FakeTraces>, Tools) {
            let calls = (0..calls)
                .map(|i| call(&format!("a.B.n{i}"), &["cleartext"], None))
                .collect();
            let fake = Arc::new(FakeTraces::with_device("t1", calls));
            let t = Tools {
                traces: Some(traces::SharedTraces(fake.clone())),
                ..Tools::default()
            };
            (fake, t)
        }

        #[test]
        fn traces_jump_to_a_call_pages_and_selects() {
            let (fake, mut t) = traced(1_200);
            // A filter that hides the call is cleared by the jump.
            t.frida.traces.filter = "nothing like it".into();
            let to = JumpTarget::TraceCall {
                trace: "t1".into(),
                index: 700,
            };
            assert_eq!(t.gone(&to), None);
            assert_eq!(t.jump(&to, "d", &mut vec![]), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Frida));
            let ctx = egui::Context::default();
            for _ in 0..2 {
                let input = crate::panels::table::testing::input((440.0, 900.0), vec![]);
                let mut o = ctx.run_ui(input, |ui| t.frida.traces.ui(ui, "d", &*fake, 1.0));
                o.textures_delta.clear();
            }
            assert_eq!(
                t.frida.traces.selected_row().map(|e| e.api.as_str()),
                Some("a.B.n700")
            );
            assert_eq!(t.frida.traces.filter, "");
        }

        #[test]
        fn traces_jump_to_a_dropped_trace_shows_gone() {
            let (_fake, mut t) = traced(10);
            let dropped = JumpTarget::TraceCall {
                trace: "t0".into(),
                index: 3,
            };
            assert_eq!(t.gone(&dropped), Some(highlights::TRACE_GONE));
            assert_eq!(
                t.jump(&dropped, "d", &mut vec![]),
                Err(highlights::TRACE_GONE)
            );
            assert_eq!(t.panel, None);
            // A call past the trace's end, and no trace source at all.
            let past = JumpTarget::TraceCall {
                trace: "t1".into(),
                index: 10,
            };
            assert_eq!(t.gone(&past), Some(highlights::TRACE_GONE));
            let kept = JumpTarget::TraceCall {
                trace: "t1".into(),
                index: 9,
            };
            assert_eq!(t.gone(&kept), None);
            assert_eq!(Tools::default().gone(&kept), Some(highlights::TRACE_GONE));
        }

        #[test]
        fn traces_are_listed_a_frame_at_a_time_with_their_status() {
            let (_fake, mut t) = traced(4_500);
            t.set_highlights(&state(vec![word("cleartext")], 1));
            texts(&mut t, "d");
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s == "Traces: 4000 of 4500 calls checked"),
                "{:?}",
                t.highlight_status()
            );
            texts(&mut t, "d");
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s == "Traces: 4500 of 4500 calls checked")
            );
            let key = word("cleartext").key();
            let b = t
                .matches
                .bucket(key, HighlightSource::Frida)
                .expect("listed");
            assert_eq!(b.entries.len() as u64 + b.more, 4_500);
        }

        #[test]
        fn app_report_new_report_replaces_its_package_entries() {
            let mut t = Tools::default();
            t.set_highlights(&state(vec![word("cleartext")], 1));
            let mut out = vec![];
            t.apps.open_detail("d", "com.example.app", &mut out);
            let ask = |t: &mut Tools| {
                let d = t.apps.detail.as_mut().expect("detail");
                d.report.state = app_report::ReportState::Idle;
                d.report.request(&mut vec![]);
                d.report.request
            };
            let id = ask(&mut t);
            t.apply(ToolUpdate::AppReport {
                id,
                package: Some("com.example.app".into()),
                report: Arc::new(cleartext_report()),
            });
            texts(&mut t, "d");
            // The manifest's `usesCleartextTraffic` is in the Manifest
            // section (its "Cleartext HTTP (manifest)" label is the app's).
            let manifest = JumpTarget::AppReport {
                package: "com.example.app".into(),
                section: aemu_core::ReportSection::Manifest,
            };
            assert_eq!(
                listed_targets(&t, HighlightSource::AppAnalysis),
                std::slice::from_ref(&manifest)
            );
            assert_eq!(t.highlights_count("d"), 1);
            assert!(
                t.highlight_status()
                    .iter()
                    .any(|s| s == highlights::APP_ANALYSIS_WHEN)
            );
            // A new report of the same app replaces its entries.
            let mut r = cleartext_report();
            r.permissions[0].name = "com.example.CLEARTEXT_OK".into();
            let id = ask(&mut t);
            t.apply(ToolUpdate::AppReport {
                id,
                package: Some("com.example.app".into()),
                report: Arc::new(r),
            });
            texts(&mut t, "d");
            let mut listed = listed_targets(&t, HighlightSource::AppAnalysis);
            listed.sort_by_key(|t| format!("{t:?}"));
            let permissions = JumpTarget::AppReport {
                package: "com.example.app".into(),
                section: aemu_core::ReportSection::Permissions,
            };
            assert_eq!(listed, [manifest.clone(), permissions]);
            assert_eq!(t.highlights_count("d"), 2);
            // Jump opens Apps, the app's detail and the section.
            assert_eq!(t.gone(&manifest), None);
            assert_eq!(t.jump(&manifest, "d", &mut out), Ok(()));
            assert_eq!(t.panel, Some(PanelKind::Apps));
            assert_eq!(
                t.apps.detail.as_ref().map(|d| d.report.pending_section),
                Some(Some(aemu_core::ReportSection::Manifest))
            );
        }

        #[test]
        fn traces_text_stays_plain() {
            let e = call(
                "a.\u{202e}B\x1b[31m",
                &["cleartext\u{200f}\x07"],
                Some("x\ny"),
            );
            // One line per argument, return value and thread; each plain.
            let text = traces::call_text(&e);
            assert_eq!(text.split('\n').count(), 3, "{text:?}");
            assert!(
                !text
                    .split('\n')
                    .flat_map(str::chars)
                    .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200f}'),
                "{text:?}"
            );
            let hl = Arc::new(Highlighter::compile(&[word("cleartext")], 1).0);
            let mut list = MatchList::default();
            let mut m = traces::TraceMatcher::default();
            let fake = FakeTraces::with_device("t1", vec![e]);
            assert_eq!(m.step(&fake, "d", &hl, &mut list), (1, 1));
            let b = list
                .bucket(word("cleartext").key(), HighlightSource::Frida)
                .expect("listed");
            let shown = b.entries[0].snippet.shown(true).text;
            assert!(
                !shown
                    .chars()
                    .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200f}'),
                "{shown:?}"
            );
        }
    }

    /// Fix round 1: "Assessment report…" asks for every TLS rejection's
    /// app facts (the TLS view never drawn), shows "Gathering facts…", and
    /// opens the report once they are in, or at the limit with the reason
    /// said as not yet known.
    mod assessment_report {
        use super::super::*;
        use aemu_core::{
            CertCurrency, CertStatus, Masvs, REASON_NOT_KNOWN, StoreLimits, ToolCommand, TrustStore,
        };

        fn rejected_tools(dir: &tempfile::TempDir) -> Tools {
            let s = Arc::new(aemu_core::FlowStore::new(
                dir.path().join("spill"),
                StoreLimits::default(),
            ));
            let id = s.begin(
                aemu_core::NewFlow {
                    started: aemu_core::OffsetDateTime::from_unix_timestamp(1_800_000_000)
                        .expect("time"),
                    device: "d".into(),
                    conn: 1,
                    method: "CONNECT".into(),
                    scheme: "https".into(),
                    host: "a.test".into(),
                    path: "/".into(),
                    protocol: Some(aemu_core::Protocol::Http1),
                    transport: aemu_core::Transport::Tcp,
                    origin: aemu_core::Origin::Device,
                },
                vec![],
            );
            s.finish(id, aemu_core::FlowState::TlsRejected);
            s.set_package_for_conn("d", 1, "com.a".into());
            let mut t = Tools::default();
            t.traffic.set_source(Arc::clone(&s), 1);
            t.traffic.pull(&s, 1);
            t.traffic.running = true;
            t.traffic.api = 34;
            t.traffic.cert.set_status(certs::DeviceCertView {
                status: CertStatus::Trusted(TrustStore::User),
                currency: CertCurrency::Current,
                identity: None,
                detail: None,
            });
            t.workspace.link = Some(workspace::WorkspaceLink {
                id: "0123456789abcdef".into(),
                name: "W".into(),
            });
            t
        }

        fn frame(t: &mut Tools, out: &mut Vec<Command>) {
            let ctx = egui::Context::default();
            let mut o = ctx.run_ui(egui::RawInput::default(), |ui| {
                t.assessment_ui(ui.ctx(), "d", DeviceKind::Research, out);
            });
            o.textures_delta.clear();
        }

        fn asked(out: &[Command]) -> usize {
            out.iter()
                .filter(|c| {
                    matches!(
                        c,
                        Command::Tool {
                            cmd: ToolCommand::RejectionFacts { .. },
                            ..
                        }
                    )
                })
                .count()
        }

        #[test]
        fn waits_for_tls_facts_then_opens() {
            let dir = tempfile::tempdir().expect("dir");
            let mut t = rejected_tools(&dir);
            t.assessment.want_report = true;
            let mut out = vec![];
            frame(&mut t, &mut out);
            assert_eq!(asked(&out), 1, "{out:?}");
            assert!(t.assessment.gathering.is_some() && t.assessment.report.is_none());
            // Still waiting: no second ask, no dialog.
            frame(&mut t, &mut out);
            assert_eq!(asked(&out), 1);
            assert!(t.assessment.report.is_none());
            t.traffic
                .tls
                .facts_answered("com.a", vec![("a.test".into(), true, true)]);
            frame(&mut t, &mut out);
            assert!(t.assessment.gathering.is_none());
            let d = t.assessment.report.as_ref().expect("the dialog");
            assert_eq!(d.input.items.len(), 1);
            assert_eq!(d.input.items[0].row.category, Masvs::Network);
        }

        #[test]
        fn at_the_limit_the_reason_is_not_yet_known() {
            let dir = tempfile::tempdir().expect("dir");
            let mut t = rejected_tools(&dir);
            t.assessment.want_report = true;
            frame(&mut t, &mut vec![]);
            t.assessment.gathering = std::time::Instant::now()
                .checked_sub(assessment::REPORT_FACTS_WAIT + Duration::from_secs(1));
            frame(&mut t, &mut vec![]);
            let d = t.assessment.report.as_ref().expect("the dialog");
            assert_eq!(d.input.items[0].what, REASON_NOT_KNOWN);
            assert_eq!(d.input.items[0].row.category, Masvs::Info);
        }
    }

    // M7 T29: the per-app redirect's rows and requests.

    fn redirect_row(packages: &[&str], failed: bool) -> aemu_core::RedirectRow {
        aemu_core::RedirectRow {
            package: packages[0].into(),
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            uid: 10_123,
            other_ports: 0,
            failed,
        }
    }

    #[test]
    fn redirect_rows_reach_every_view() {
        let mut t = Tools::default();
        let rows = vec![
            redirect_row(&["com.a", "com.b"], false),
            redirect_row(&["com.c"], true),
        ];
        assert!(t.set_redirects(&rows));
        assert!(!t.set_redirects(&rows), "the same rows change nothing");
        // Every package of a working redirect's uid is redirected; a
        // failed one's rules may be missing, so the Flutter note stays.
        assert_eq!(
            t.frida
                .redirected
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["com.a", "com.b"]
        );
        assert_eq!(t.traffic.redirects, rows);
        assert_eq!(t.redirect.rows, rows);
        assert!(t.set_redirects(&[]));
        assert!(t.frida.redirected.is_empty());
    }

    #[test]
    fn redirect_requests_from_the_detail_view_and_frida_ask_first() {
        let mut t = Tools::default();
        let mut out = vec![];
        t.apps.redirect_request = Some(("com.a".into(), true));
        t.redirect_requests("d", 0.0, &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(t.redirect.asking(), Some("com.a"));
        t.redirect = redirect::RedirectState::default();
        t.frida.ask_redirect = Some("com.b".into());
        t.redirect_requests("d", 0.0, &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(t.redirect.asking(), Some("com.b"));
        // Off goes at once.
        t.apps.redirect_request = Some(("com.a".into(), false));
        t.redirect_requests("d", 0.0, &mut out);
        assert!(
            matches!(out.as_slice(), [Command::Redirect(aemu_core::RedirectCommand::Off { device, package })]
                if device == "d" && package == "com.a"),
            "{out:?}"
        );
        // A jump to the rows it couldn't redirect opens Traffic on them.
        t.apps.show_traffic = Some("method:connect is:error".into());
        t.redirect_requests("d", 0.0, &mut out);
        assert_eq!(t.panel, Some(PanelKind::Traffic));
        assert_eq!(t.traffic.query_text(), "method:connect is:error");
    }
}
