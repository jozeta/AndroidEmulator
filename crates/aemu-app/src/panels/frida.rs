//! The Frida tab (Research devices): top to bottom, Frida's status and its
//! download (behind its license, accepted by the user's click), the
//! frida-server switch with its health and "Use with my tools", the app
//! actions (Unpin and restart, Bypass root detection, Allow screenshots,
//! Trace…), one row per injection run, the user's own scripts
//! ([`super::scripts`]), and the trace view ([`super::traces`]), which a
//! script run's Output panel takes the place of while it is open.
//!
//! The tab's state lives here, not in widgets, so it survives the panel
//! closing and opening. Nothing secret ever reaches it: the server's token
//! goes from the core to the clipboard only (`Event::CopySecret`). Run
//! texts (package names, hooked and missing lists, script errors, end
//! texts) come from the device: plain text, cut, never markup.

use super::classes::{ClassesView, InspectContext};
use super::highlights::{Relisted, clock_now};
use super::marks::TextMarks;
use super::scripts::{RunContext, ScriptsPane};
use super::traces::{OutputSource, OutputView, TraceSource, TraceView, plain, preset_names};
use super::watch::{InspectSource, WatchView};
use crate::model::Availability;
use crate::pickers::Pick;
use crate::widgets::{self, muted, primary_button};
use aemu_core::{
    BypassPart, Command, ConsentFacts, DUMP_OUTSIDE, DeviceKind, DumpKind, DumpMeta, DumpRow,
    DumpSource, DumpState, FRIDA_LICENSE_ID, FRIDA_LICENSE_TEXT, FRIDA_NEEDS_ROOT, FRIDA_VERSION,
    FridaAbi, FridaCommand, FridaRunState, FridaUi, FridaView, HighlightSource, Highlighter,
    InspectUpdate, JumpTarget, MAX_RUNS_PER_DEVICE, MatchList, NOTE_ATTESTATION, NOTE_DEFAULT_PORT,
    NOTE_FLUTTER_PROXY, NOTE_PROC_FILES, PackageInfo, Preset, RUN_COULDNT_START, RunId, RunKind,
    RunUpdate, RunView, ServerHealth, WorkbenchSource, consent_text,
};
use egui::{Id, Label, Modal, ProgressBar, RichText, ScrollArea, Ui};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

/// The license dialog's accept button.
pub const ACCEPT_LABEL: &str = "Accept and download";
/// Runs whose highlight matches are kept: every run the tab lists (at most
/// 12) and the newest that are gone.
pub const MAX_RUN_LISTS: usize = 16;
/// The server switch's label.
pub const SERVER_LABEL: &str = "Run the server";
pub const TOOLS_LABEL: &str = "Use with my tools…";
pub const UNPIN_LABEL: &str = "Unpin and restart";
pub const ROOT_LABEL: &str = "Bypass root detection";
pub const SCREENSHOTS_LABEL: &str = "Allow screenshots";
pub const ANTIFRIDA_LABEL: &str = "Bypass Frida detection";
pub const EMULATOR_LABEL: &str = "Bypass emulator detection";
pub const FLUTTER_LABEL: &str = "Bypass Flutter TLS checks";
/// The Flutter proxy note's button (D15.4): opens the app's redirect
/// consent (M7 F21); never switches it on itself.
pub const REDIRECT_BUTTON: &str = "Send all web traffic through the proxy…";
/// What the bypass parts can't do, always shown as small text under their
/// buttons (D2.2, D2.3).
pub const BYPASS_NOTES: [&str; 3] = [NOTE_DEFAULT_PORT, NOTE_ATTESTATION, NOTE_PROC_FILES];
/// A watch run's button that shows its calls under Watched calls.
pub const CALLS_LABEL: &str = "Calls";
/// A script run's button that shows its Output panel.
pub const OUTPUT_LABEL: &str = "Output";
pub use super::traces::SAVE_OUTPUT_LABEL;
pub const TRACE_LABEL: &str = "Trace…";
pub const START_TRACE_LABEL: &str = "Start trace";
/// What "Use with my tools" asks the user to understand before the copy.
pub const TOKEN_WARNING: &str =
    "Anyone with this token and access to this device can control every app on it.";
/// The confirm dialog's copy button.
pub const COPY_LABEL: &str = "Copy";
/// The help's title, at the top of the tab.
pub const HELP_TITLE: &str = "How to use Frida";
/// Seconds between health checks while the server runs and the tab shows.
const CHECK_EVERY: f64 = 10.0;
/// Most entries of a hooked or missing list shown.
const LIST_SHOWN: usize = 60;
/// Most characters of one entry, a package name or an error.
const NAME_CHARS: usize = 160;
const ERROR_CHARS: usize = 600;

pub(crate) const NOT_DOWNLOADED: &str = "Download Frida first";
const NO_APP: &str = "Choose an app first";
pub(crate) const TOO_MANY: &str = "At most 4 Frida runs at a time. Stop one first.";
const NO_PRESET: &str = "Choose at least one preset";
const NOT_RUNNING: &str = "Start the server first";
/// Why the bypasses wait: a script run is never replaced (decision 6).
pub(crate) const SCRIPT_RUNS: &str = "A script runs in this app. Stop it first.";
/// Why a script or a watch can't run: one long Frida run per app (an
/// inspection may run beside it, M7 §9).
const APP_HAS_RUN: &str = "This app already has a Frida run. Stop it first.";
/// Why a listing waits: one short inspection per app at a time.
const INSPECT_RUNS: &str = "An inspection runs in this app. Wait for it to end.";
const DOWNLOADING: &str = "Frida is being downloaded";
/// What the status says while Frida's download runs.
const DOWNLOADING_TEXT: &str = "Downloading Frida…";
/// Frida's packages for one device (its server and its inject tool): an
/// install ends once each of them has ended (installed, failed or refused).
const FRIDA_PACKAGES: u64 = 2;

/// The tab's state for one device window.
#[derive(Debug)]
pub struct FridaTab {
    /// The core's last view of Frida on the device (`None` until asked).
    pub view: Option<FridaView>,
    /// The view was asked for in this device run.
    asked: bool,
    /// When the server's health was last asked for (window time).
    last_check: f64,
    /// The server switch was turned (to this) and the core hasn't answered.
    server_pending: Option<bool>,
    /// The app the actions are for.
    pub package: Option<String>,
    /// The presets ticked for Trace, in `Preset::ALL` order.
    pub presets: Vec<Preset>,
    /// Trace by starting the app (true) or by attaching to it.
    pub spawn: bool,
    /// The Trace… box is open.
    trace_open: bool,
    /// The license dialog is open, and since when (window time; `None`
    /// until first drawn).
    license: Option<Option<f64>>,
    /// The "Use with my tools" confirmation is open.
    confirm_copy: bool,
    /// The install started by "Accept and download", while it runs: the
    /// count of ended Frida installs when it began. It is one job for both
    /// packages, so the download button stays away until both have ended.
    install_job: Option<u64>,
    /// The download's bytes so far and in all, while it runs.
    progress: Option<(u64, u64)>,
    /// Frida installs that ended so far (the app counts them).
    installs_ended: u64,
    /// Each run's latest script error (plain, cut), by run id.
    last_error: HashMap<u64, String>,
    /// Each run's hosts whose pinning checks were bypassed (plain, cut, at
    /// most [`LIST_SHOWN`] each), by run id.
    hit_hosts: HashMap<u64, Vec<String>>,
    /// The highlight words the run rows are marked and listed with.
    hl: Option<Arc<Highlighter>>,
    /// The runs' highlight matches (the Highlights tab's Frida source),
    /// kept after a run is gone (shown as gone), at most [`MAX_RUN_LISTS`].
    pub matches: Relisted<u64>,
    /// The text and time each listed run was last listed with (a word
    /// change lists the gone ones again from it).
    listed_texts: HashMap<u64, (String, String)>,
    marks: TextMarks,
    /// A jump's run, scrolled to in the next pass.
    scroll_to_run: Option<u64>,
    /// Runs whose details are open.
    open_runs: BTreeSet<u64>,
    /// "How to use Frida" is open (closed at first; never saved).
    help_open: bool,
    pub traces: TraceView,
    /// The user's scripts: the list, the editor and Run.
    pub scripts: ScriptsPane,
    /// A script run's Output panel (shown in the trace view's place).
    pub output: OutputView,
    /// The Classes view: listings and the ticks of a watch.
    pub classes: ClassesView,
    /// The watch runs' calls, as pulled (memory only).
    pub watch: WatchView,
    /// The DEX dump runs' lists, as pulled (memory only), and the
    /// workbenches asked for.
    pub dumps: DumpsView,
    /// The apps whose transparent redirect is on (memory only; the
    /// redirect fills it in, M7 F21). The Flutter part's proxy note is
    /// shown for the others.
    pub redirected: BTreeSet<String>,
    /// The app whose redirect consent the Flutter note's button asked for
    /// (the panel opens it).
    pub ask_redirect: Option<String>,
}

/// The Flutter part's proxy note (D15.4): while `parts` holds the Flutter
/// part and the app's transparent redirect is off. It offers the redirect,
/// never switches it on (the redirect has its own consent).
pub fn flutter_proxy_note(parts: &[BypassPart], redirect_on: bool) -> Option<&'static str> {
    (parts.contains(&BypassPart::Flutter) && !redirect_on).then_some(NOTE_FLUTTER_PROXY)
}

/// The help's steps: a title and its plain text (never Markdown), naming
/// the tab's real labels.
pub fn help_steps() -> Vec<(&'static str, String)> {
    let presets: Vec<&str> = Preset::ALL.iter().map(|p| p.label()).collect();
    let (flutter_first, flutter_last) = aemu_core::flutter_checked_range();
    vec![
        (
            "What Frida does here",
            "Frida hooks into apps on Research devices: to switch off an app's certificate \
             pinning, root detection or screenshot block, to record the APIs it calls, or to \
             run your own scripts."
                .to_owned(),
        ),
        (
            "What you need",
            format!(
                "A Research device. Frida needs root, and Play Store devices can't be rooted \
                 (Google signs their images for release), so their Frida tab only says \
                 \"{FRIDA_NEEDS_ROOT}\" Frida {FRIDA_VERSION} is downloaded once, after you \
                 accept its license."
            ),
        ),
        (
            "1. Download Frida",
            format!(
                "Under Frida, click \"{}\", read the license, then click \"{ACCEPT_LABEL}\". The \
                 server and inject tool come from Frida's GitHub releases and are checked against \
                 pinned hashes. Nothing goes on the device until you use it.",
                download_label()
            ),
        ),
        (
            "2. Bypass certificate pinning",
            format!(
                "Under Apps, choose the app, then click \"{UNPIN_LABEL}\". The app is force-stopped \
                 and started again with pinning switched off (OkHttp, TrustKit, Conscrypt, WebView \
                 and the network security config). With the proxy on and the certificate installed, \
                 its HTTPS traffic then shows in the Traffic tab. Starting from Traffic's TLS \
                 rejections view instead, its \"Unpin and restart this app\" does the same and then \
                 says whether the app's next connection works. Pinning in native code is not \
                 bypassed by Unpin: the card then says \"Still rejected\". For Flutter apps, use \
                 \"{FLUTTER_LABEL}\" (below)."
            ),
        ),
        (
            "3. Bypass root, Frida and emulator detection, and allow screenshots",
            format!(
                "Next to \"{UNPIN_LABEL}\", \"{ROOT_LABEL}\" hides root from the app (RootBeer's \
                 checks, su and Magisk files, su commands, build tags and properties), \
                 \"{SCREENSHOTS_LABEL}\" clears the secure flag that blocks screenshots and screen \
                 recording, \"{ANTIFRIDA_LABEL}\" hides Frida's threads and files from the app's \
                 /proc reads and string checks, and \"{EMULATOR_LABEL}\" makes the device read as \
                 a Pixel 8 (build fields, properties, emulator files and the phone's operator and \
                 IMEI). \"{FLUTTER_LABEL}\" makes a Flutter app's engine accept the proxy's \
                 certificate: it waits for libflutter.so and replaces its certificate check only \
                 in an engine it was checked on (Flutter {flutter_first} to {flutter_last}), and \
                 says \"Flutter engine not supported\" otherwise. Flutter ignores the proxy \
                 setting, so its traffic needs the app's redirect to show in Traffic. Each \
                 restarts the app with every bypass it already has, in one run. \
                 While a script runs in the app they wait: stop the script first, or tick the \
                 bypass under the script's Run options."
            ),
        ),
        (
            "4. Trace an app's API calls",
            format!(
                "Under Apps, choose the app and click \"{TRACE_LABEL}\". Tick the presets ({}), \
                 then pick \"Start the app\" (force-stops it and traces it from its first call) or \
                 \"Attach to it\" (it must be running), and click \"{START_TRACE_LABEL}\". The calls \
                 show in the trace view below: time, preset, API, arguments and return value, 500 a \
                 page. Type in the filter to keep the calls whose API, arguments or return value \
                 contain the text, and click a call to see it in full. Each device keeps its last 8 \
                 traces until the app quits; to keep them, use \"Save session…\" in Traffic with \
                 \"Include Frida traces\" ticked (arguments may hold secrets). Only Java calls are \
                 traced.",
                presets.join(", ")
            ),
        ),
        (
            "5. Run your own scripts",
            format!(
                "Under Scripts, click \"{new}\" (or \"Hook this\" in the workbench, or \"{open}\"), \
                 write the script and click \"{save}\". \"{run}\" saves it, then asks before it \
                 runs as root in the app chosen under Apps, every time. Its lines show under the \
                 run's \"{OUTPUT_LABEL}\", with a filter, Copy all and \"{SAVE_OUTPUT_LABEL}\".",
                new = super::scripts::NEW_LABEL,
                open = super::scripts::IMPORT_LABEL,
                save = super::scripts::SAVE_LABEL,
                run = super::scripts::RUN_LABEL,
            ),
        ),
        (
            "6. The server and your own tools",
            format!(
                "Unpin and Trace don't need the server. Turn on \"{SERVER_LABEL}\" only to use \
                 Frida's own tools on this computer with this device: it runs on the device's own \
                 127.0.0.1 with a fresh token and stops with the switch, the window, the device or \
                 the app. \"{TOOLS_LABEL}\" copies the adb forward command and the token to the \
                 clipboard; the token is never shown. {TOKEN_WARNING}"
            ),
        ),
        (
            "7. Runs",
            format!(
                "Each bypass, trace or script is a run with a row under Runs: its state, the hits \
                 (checks bypassed) or calls, and \"Stop\" to end it. At most {MAX_RUNS_PER_DEVICE} \
                 runs can be active per device, one per app. A new bypass of an app restarts it \
                 with the bypasses it already had and the new one. Click the app's name to see \
                 \"Hooked\", the hooks that were placed, and \"Not found\", the classes or \
                 methods the app doesn't have (usual for libraries it doesn't use)."
            ),
        ),
        (
            "If something doesn't work",
            format!(
                "\"{RUN_COULDNT_START}: …\": the app couldn't be started or attached to, or the \
                 script didn't load. For \"Attach to it\", open the app first, or use \"Start the \
                 app\". \"{TOO_MANY}\": click \"Stop\" on a run you no longer need. \"Not \
                 responding: …\": click \"Restart\" next to it. No HTTPS in Traffic after \
                 unpinning: check that the proxy is on and the certificate is installed."
            ),
        ),
    ]
}

impl Default for FridaTab {
    fn default() -> Self {
        FridaTab {
            view: None,
            asked: false,
            last_check: f64::NEG_INFINITY,
            server_pending: None,
            package: None,
            presets: vec![Preset::Crypto, Preset::Network],
            spawn: true,
            trace_open: false,
            license: None,
            confirm_copy: false,
            install_job: None,
            progress: None,
            installs_ended: 0,
            last_error: HashMap::new(),
            open_runs: BTreeSet::new(),
            hit_hosts: HashMap::new(),
            hl: None,
            matches: Relisted::with_cap(MAX_RUN_LISTS),
            listed_texts: HashMap::new(),
            marks: TextMarks::default(),
            scroll_to_run: None,
            help_open: false,
            traces: TraceView::default(),
            scripts: ScriptsPane::default(),
            output: OutputView::default(),
            classes: ClassesView::default(),
            watch: WatchView::default(),
            dumps: DumpsView::default(),
            redirected: BTreeSet::new(),
            ask_redirect: None,
        }
    }
}

/// The least height of the sections above the trace view.
const UPPER_MIN: f32 = 96.0;

/// One of the tab's sections under a header that folds it away (open at
/// first; egui keeps the choice while the app runs).
fn section(ui: &mut Ui, id: &str, name: &str, add: impl FnOnce(&mut Ui)) {
    egui::CollapsingHeader::new(RichText::new(name).strong())
        .id_salt(("frida-section", name, id))
        .default_open(true)
        .show(ui, add);
}

/// The download button: "Download Frida <pinned version>…".
pub fn download_label() -> String {
    format!("Download Frida {FRIDA_VERSION}…")
}

/// The ABI as Android names it.
fn abi_name(abi: FridaAbi) -> &'static str {
    match abi {
        FridaAbi::Arm64 => "arm64-v8a",
        FridaAbi::X86_64 => "x86_64",
    }
}

fn count(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

fn is_active(r: &RunView) -> bool {
    !matches!(r.state, FridaRunState::Ended(_))
}

/// The bypass parts' names, as the UI shows them ("Unpin, Root detection").
fn part_names(parts: &[BypassPart]) -> String {
    parts
        .iter()
        .map(|p| p.label())
        .collect::<Vec<_>>()
        .join(", ")
}

fn kind_text(kind: &RunKind) -> String {
    match kind {
        RunKind::Bypass(parts) => format!("Bypass: {}", part_names(parts)),
        RunKind::Trace(p) => format!("Trace: {}", preset_names(p)),
        RunKind::Script { name, also } if also.is_empty() => {
            format!("Script: {}", plain(name, NAME_CHARS))
        }
        RunKind::Script { name, also } => format!(
            "Script: {} (also: {})",
            plain(name, NAME_CHARS),
            part_names(also)
        ),
        RunKind::Watch { also, .. } => with_also("Watch", also),
        RunKind::DexDump { also } => with_also("Dex dump", also),
        RunKind::Inspect(i) => format!("Inspect: {}", inspect_name(*i)),
    }
}

/// A run's label with the bypass parts added under "Also".
fn with_also(label: &str, also: &[BypassPart]) -> String {
    if also.is_empty() {
        label.to_owned()
    } else {
        format!("{label} (also: {})", part_names(also))
    }
}

/// What a short inspection reads, as the run list names it.
fn inspect_name(i: aemu_core::Inspect) -> &'static str {
    match i {
        aemu_core::Inspect::Classes => "Classes",
        aemu_core::Inspect::Memory => "Memory",
        aemu_core::Inspect::Keystore => "Keystore",
    }
}

fn state_text(s: &FridaRunState) -> String {
    match s {
        FridaRunState::Starting => "Starting…".to_owned(),
        FridaRunState::Running => "Running".to_owned(),
        FridaRunState::Ended(t) => plain(t, ERROR_CHARS),
    }
}

/// One line of a run's row or details: its text, and the ranges of it that
/// came from the device (the only ones the highlight words mark or list;
/// the labels and "… N more" are the app's).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunLine {
    text: String,
    device: Vec<std::ops::Range<usize>>,
}

impl RunLine {
    /// `label`, then `items` (plain already) joined by ", ", and
    /// "… N more" when `total` is more than were given.
    fn new(label: &str, items: &[String], total: usize) -> RunLine {
        let mut text = label.to_owned();
        let mut device = Vec::new();
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                text.push_str(", ");
            }
            if !item.is_empty() {
                device.push(text.len()..text.len() + item.len());
            }
            text.push_str(item);
        }
        if total > items.len() {
            text.push_str(&format!(", … {} more", total - items.len()));
        }
        RunLine { text, device }
    }

    /// A list of our hook names (hooked or not found) after `label`: at
    /// most `LIST_SHOWN` items, made plain. The names come from our
    /// script's fixed hook list (the phone only decides which attach), so
    /// none of the line is the phone's: never marked or listed.
    fn hooks(label: &str, items: &[String]) -> RunLine {
        let shown: Vec<String> = items
            .iter()
            .take(LIST_SHOWN)
            .map(|s| plain(s, NAME_CHARS))
            .collect();
        RunLine {
            device: Vec::new(),
            ..RunLine::new(label, &shown, items.len())
        }
    }

    /// The device's text of the line, one part per line.
    fn device_text(&self) -> impl Iterator<Item = &str> {
        self.device.iter().filter_map(|r| self.text.get(r.clone()))
    }
}

/// The server's health as one line.
pub fn health_text(h: &ServerHealth) -> String {
    match h {
        ServerHealth::Stopped => "Stopped".to_owned(),
        ServerHealth::Running { port, .. } => format!("Running on the device's 127.0.0.1:{port}"),
        ServerHealth::Unhealthy(why) => format!("Not responding: {}", plain(why, ERROR_CHARS)),
    }
}

impl FridaTab {
    /// The core's new view of Frida on the device.
    pub fn on_view(&mut self, view: FridaView) {
        self.server_pending = None;
        self.last_error
            .retain(|run, _| view.runs.iter().any(|r| r.run.0 == *run));
        self.open_runs
            .retain(|run| view.runs.iter().any(|r| r.run.0 == *run));
        self.hit_hosts
            .retain(|run, _| view.runs.iter().any(|r| r.run.0 == *run));
        // A watch's rows stay while the tab lists its run.
        self.watch
            .retain(|run| view.runs.iter().any(|r| r.run == run));
        self.dumps
            .retain(|run| view.runs.iter().any(|r| r.run == run));
        if let Some(run) = self.output.run
            && !view.runs.iter().any(|r| r.run == run)
        {
            self.output.close();
        }
        if view.installed.as_deref() == Some(FRIDA_VERSION) && self.progress.is_none() {
            self.install_job = None;
        }
        self.view = Some(view);
        self.relist();
    }

    /// What run `run` reported (between views).
    pub fn on_run(&mut self, run: RunId, update: RunUpdate) {
        if let RunUpdate::ScriptError(text) = &update {
            self.last_error.insert(run.0, plain(text, ERROR_CHARS));
        }
        if let RunUpdate::Output(lines) = &update {
            self.output.on_output(run, lines);
        }
        if let RunUpdate::Hit {
            host: Some(host), ..
        } = &update
        {
            let host = plain(host, NAME_CHARS);
            let hosts = self.hit_hosts.entry(run.0).or_default();
            if hosts.len() < LIST_SHOWN && !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        let Some(r) = self
            .view
            .as_mut()
            .and_then(|v| v.runs.iter_mut().find(|r| r.run == run))
        else {
            return;
        };
        match update {
            RunUpdate::State(s) => r.state = s,
            // One part's report: added once, as the core's view merges it.
            RunUpdate::Hooks {
                part,
                hooked,
                missing,
            } => {
                if !r.ready_parts.contains(&part) {
                    r.ready_parts.push(part);
                    r.ready_parts
                        .sort_by_key(|p| BypassPart::ALL.iter().position(|a| a == p));
                    r.hooked.extend(hooked);
                    r.missing.extend(missing);
                }
            }
            RunUpdate::Hit { .. } => r.hits = r.hits.saturating_add(1),
            RunUpdate::Trace(events) => {
                r.events = r.events.saturating_add(events.len() as u64);
            }
            RunUpdate::Dropped(total) => r.dropped = r.dropped.max(total),
            RunUpdate::ScriptError(_) => r.errors = r.errors.saturating_add(1),
            // Counted here; an open Output panel took the lines above.
            RunUpdate::Output(lines) => {
                r.output_lines = r.output_lines.saturating_add(lines.len() as u64);
            }
            // Counts only: the views pull the values from the core's
            // memory-only stores (`pull_inspect`).
            RunUpdate::Inspect(InspectUpdate::Classes { .. }) => {
                self.classes.listing_ready(&r.package);
            }
            RunUpdate::Inspect(InspectUpdate::Watched { new }) => {
                r.events = r.events.saturating_add(u64::from(new));
                self.watch.watched(run, &r.package);
            }
            // The list is pulled under Loaded code; its count is the run's
            // events.
            RunUpdate::Inspect(InspectUpdate::Dumped { rows, .. }) => {
                r.events = u64::from(rows);
                self.dumps.dumped(run, &r.package);
            }
            // The Search memory window pulls the hits (memory only); the
            // run counts them.
            RunUpdate::Inspect(InspectUpdate::Memory { hits, .. }) => {
                r.events = u64::from(hits);
            }
            // The app detail's Keystore section pulls the result (memory
            // only); the run counts its entries and key uses.
            RunUpdate::Inspect(InspectUpdate::Keystore { entries, uses, .. }) => {
                r.events = u64::from(entries).saturating_add(u64::from(uses));
            }
        }
        self.relist();
    }

    /// Pulls what the inspection runs reported from the core's memory-only
    /// stores: a ready class listing, new watched calls and changed dump
    /// lists.
    pub fn pull_inspect(&mut self, device: &str, src: &dyn InspectSource) {
        self.classes.pull(device, src);
        self.watch.pull(device, src);
        self.dumps.pull(device, src);
    }

    /// The workbenches "Open in workbench" asked for (the app opens them).
    pub fn take_workbench_opens(&mut self) -> Vec<WorkbenchSource> {
        std::mem::take(&mut self.dumps.opens)
    }

    /// As a click on "Open in workbench" (tests of the device window).
    #[cfg(test)]
    pub fn ask_workbench(&mut self, source: WorkbenchSource) {
        self.dumps.opens.push(source);
    }

    /// The highlight words changed: the rows are marked and listed with
    /// them (a colour or order change lists nothing again).
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.traces.set_highlighter(hl);
        self.output.set_highlighter(hl);
        if self.hl.as_ref().is_some_and(|old| old.same_words(hl)) {
            self.hl = Some(Arc::clone(hl));
            return;
        }
        self.hl = Some(Arc::clone(hl));
        // Every kept run, gone ones too, is listed again from its text
        // (oldest first, so the oldest stay the first to go).
        let mut kept: Vec<(u64, (String, String))> = self.listed_texts.drain().collect();
        kept.sort_by_key(|(run, _)| *run);
        for (run, (text, time)) in kept {
            self.list_run(hl, run, text, time);
        }
        self.relist();
    }

    /// Opens run `run`'s details and scrolls to it (a jump).
    pub fn open_run(&mut self, run: RunId) {
        self.open_runs.insert(run.0);
        self.scroll_to_run = Some(run.0);
    }

    /// Whether run `run`'s details are open (tests).
    #[cfg(test)]
    pub fn is_open(&self, run: RunId) -> bool {
        self.open_runs.contains(&run.0)
    }

    /// Whether the tab lists run `run`.
    pub fn has_run(&self, run: RunId) -> bool {
        self.view
            .as_ref()
            .is_some_and(|v| v.runs.iter().any(|r| r.run == run))
    }

    /// The texts of a run's row and details, as the tab shows them: the
    /// package, the hooked and missing lists, the latest script error and
    /// the hosts whose pinning was bypassed (each with the device's part).
    fn run_lines(&self, r: &RunView) -> Vec<RunLine> {
        let package = plain(&r.package, NAME_CHARS);
        let mut lines = vec![RunLine::new("", std::slice::from_ref(&package), 1)];
        if !r.hooked.is_empty() {
            lines.push(RunLine::hooks("Hooked: ", &r.hooked));
        }
        if !r.missing.is_empty() {
            lines.push(RunLine::hooks("Not found: ", &r.missing));
        }
        if let Some(e) = self.last_error.get(&r.run.0) {
            lines.push(RunLine::new(
                "Latest script error: ",
                std::slice::from_ref(e),
                1,
            ));
        }
        if let Some(hosts) = self.hit_hosts.get(&r.run.0).filter(|h| !h.is_empty()) {
            lines.push(RunLine::new("Hosts: ", hosts, hosts.len()));
        }
        lines
    }

    /// What a run's matches are listed from: only the device's parts of its
    /// lines, one per line.
    fn run_text(&self, r: &RunView) -> String {
        let lines = self.run_lines(r);
        let parts: Vec<&str> = lines.iter().flat_map(RunLine::device_text).collect();
        parts.join("\n")
    }

    /// Lists the runs whose texts changed (each run's matches replace its
    /// last ones, new matches at the time they were listed). A run no
    /// longer listed keeps its matches (shown as gone) until newer runs
    /// need the room; the runs the tab lists are the most recent, so they
    /// always stay.
    fn relist(&mut self) {
        let Some(hl) = self.hl.clone() else {
            return;
        };
        let runs = self
            .view
            .as_ref()
            .map(|v| v.runs.clone())
            .unwrap_or_default();
        for r in &runs {
            self.matches.touch(&r.run.0);
        }
        for r in &runs {
            let text = self.run_text(r);
            if self
                .listed_texts
                .get(&r.run.0)
                .is_some_and(|(t, _)| *t == text)
            {
                continue;
            }
            self.list_run(&hl, r.run.0, text, clock_now());
        }
        let matches = &self.matches;
        self.listed_texts.retain(|run, _| matches.contains(run));
    }

    /// Run `run`'s matches in `text`, replacing its last ones.
    fn list_run(&mut self, hl: &Highlighter, run: u64, text: String, time: String) {
        let mut fresh = MatchList::default();
        fresh.add_text(hl, HighlightSource::Frida, &time, &text, || {
            JumpTarget::FridaRun { run: RunId(run) }
        });
        self.matches
            .replace(run, HighlightSource::Frida, &hl.keys(), fresh);
        self.listed_texts.insert(run, (text, time));
    }

    /// The Frida download's progress (`None`: none runs) and how many
    /// Frida installs have ended; a package that ended means a new view.
    /// The tab's install job ends once both of its packages have ended and
    /// nothing downloads any more.
    pub fn set_install(&mut self, progress: Option<(u64, u64)>, ended: u64) -> bool {
        let mut changed = self.progress != progress;
        self.progress = progress;
        if ended != self.installs_ended {
            self.installs_ended = ended;
            self.asked = false;
            changed = true;
        }
        if let Some(start) = self.install_job
            && ended.saturating_sub(start) >= FRIDA_PACKAGES
            && progress.is_none()
        {
            self.install_job = None;
            changed = true;
        }
        changed
    }

    /// The device's error notice came. A server switch waiting for its
    /// answer stops waiting; an install doesn't (the core ends each of its
    /// packages, even when it fails before downloading).
    pub fn tool_failed(&mut self) {
        self.server_pending = None;
    }

    fn installing(&self) -> bool {
        self.install_job.is_some() || self.progress.is_some()
    }

    /// The device stopped: its server and runs are gone.
    pub fn device_stopped(&mut self) {
        self.view = None;
        self.asked = false;
        self.server_pending = None;
        self.confirm_copy = false;
        self.last_error.clear();
        self.open_runs.clear();
        self.hit_hosts.clear();
        self.output.close();
        self.scripts.consent = None;
        self.classes.device_stopped();
        self.watch.clear();
        self.dumps.clear();
        self.relist();
    }

    /// Whether a run is starting or running.
    pub fn any_active(&self) -> bool {
        self.active_runs() > 0
    }

    fn active_runs(&self) -> usize {
        self.view
            .as_ref()
            .map_or(0, |v| v.runs.iter().filter(|r| is_active(r)).count())
    }

    pub fn ui_state(&self) -> FridaUi {
        let filter = self.traces.filter.trim();
        FridaUi {
            trace_filter: (!filter.is_empty()).then(|| filter.to_owned()),
            presets: Some(self.presets.iter().map(|p| p.id().to_owned()).collect()),
            spawn: Some(self.spawn),
            script: self.scripts.selected_name(),
        }
    }

    pub fn restore_ui(&mut self, s: &FridaUi) {
        if let Some(f) = &s.trace_filter {
            self.traces.filter = f.chars().take(200).collect();
        }
        if let Some(p) = &s.presets {
            self.presets = Preset::ALL
                .into_iter()
                .filter(|preset| p.iter().any(|id| id == preset.id()))
                .collect();
        }
        if let Some(spawn) = s.spawn {
            self.spawn = spawn;
        }
        if let Some(name) = s.script.as_deref() {
            self.scripts.restore(Some(name));
        }
    }

    /// Asks the core for Frida's state on the device once per device run
    /// (the tab's first draw, or the TLS rejections view before it).
    pub fn ask_view(&mut self, id: &str, now: f64, out: &mut Vec<Command>) {
        if !self.asked {
            self.asked = true;
            self.last_check = now;
            out.push(Command::Frida(FridaCommand::CheckServer(id.to_owned())));
        }
    }

    fn installed(&self) -> bool {
        self.view.as_ref().is_some_and(|v| v.installed.is_some())
    }

    fn health(&self) -> ServerHealth {
        self.view
            .as_ref()
            .map_or(ServerHealth::Stopped, |v| v.server.clone())
    }

    /// Whether a workspace's Frida plan can run on this device now, or
    /// why not (the reasons this tab gives).
    pub fn plan_availability(&self, device: DeviceKind, running: bool) -> Result<(), String> {
        if device == DeviceKind::PlayStore {
            return Err(FRIDA_NEEDS_ROOT.to_owned());
        }
        if !running {
            return Err("Start the device first".to_owned());
        }
        if let Some(Err(why)) = self.view.as_ref().map(|v| &v.support) {
            return Err(plain(why, ERROR_CHARS));
        }
        if !self.installed() {
            return Err(format!("{NOT_DOWNLOADED} (in the Frida tab)"));
        }
        if self.active_runs() >= MAX_RUNS_PER_DEVICE {
            return Err(TOO_MANY.to_owned());
        }
        Ok(())
    }

    /// Whether Unpin and Trace can be used, or why not.
    fn run_availability(&self) -> Availability {
        if !self.installed() {
            Err(NOT_DOWNLOADED)
        } else if self.package.is_none() {
            Err(NO_APP)
        } else if self.active_runs() >= MAX_RUNS_PER_DEVICE {
            Err(TOO_MANY)
        } else {
            Ok(())
        }
    }

    /// Why a memory search can't start now (the Processes tab's "Search
    /// memory…"), or `None` when it can; the device kind and the process
    /// are checked there.
    pub fn memory_availability(&self) -> Option<&'static str> {
        if !self.installed() {
            Some(NOT_DOWNLOADED)
        } else if self.active_runs() >= MAX_RUNS_PER_DEVICE {
            Some(TOO_MANY)
        } else {
            None
        }
    }

    /// Whether a script runs in `package` now.
    fn script_runs_in(&self, package: &str) -> bool {
        self.view.as_ref().is_some_and(|v| {
            v.runs.iter().any(|r| {
                is_active(r) && r.package == package && matches!(r.kind, RunKind::Script { .. })
            })
        })
    }

    /// Whether the bypasses (Unpin, root detection, screenshots) can be
    /// used, or why not: as Unpin and Trace, and never over a running
    /// script (decision 6).
    fn bypass_availability(&self, device: DeviceKind) -> Availability {
        if device == DeviceKind::PlayStore {
            return Err(FRIDA_NEEDS_ROOT);
        }
        self.run_availability()?;
        match &self.package {
            Some(p) if self.script_runs_in(p) => Err(SCRIPT_RUNS),
            _ => Ok(()),
        }
    }

    /// Whether a script can run now, or why not (the editor adds its own
    /// reasons).
    fn script_availability(&self, device: DeviceKind) -> Availability {
        if device == DeviceKind::PlayStore {
            return Err(FRIDA_NEEDS_ROOT);
        }
        self.run_availability()?;
        if self.long_run_in_app() {
            Err(APP_HAS_RUN)
        } else {
            Ok(())
        }
    }

    /// Whether the chosen app has an active run of the kind `short` says:
    /// the core keeps one long run (Bypass, Trace, Script, Watch, DEX dump)
    /// and one short inspection per app, and lets them run side by side.
    fn app_has_active(&self, short: bool) -> bool {
        self.package.as_deref().is_some_and(|p| {
            self.view.as_ref().is_some_and(|v| {
                v.runs
                    .iter()
                    .any(|r| is_active(r) && r.package == p && r.kind.is_short() == short)
            })
        })
    }

    /// The proxy note for the chosen app, while one of its active runs
    /// (a bypass, or a script with the part ticked) holds the Flutter part.
    fn flutter_note(&self) -> Option<&'static str> {
        let package = self.package.as_deref()?;
        let runs = &self.view.as_ref()?.runs;
        let parts: Vec<BypassPart> = runs
            .iter()
            .filter(|r| is_active(r) && r.package == package)
            .flat_map(|r| match &r.kind {
                RunKind::Bypass(parts) | RunKind::Script { also: parts, .. } => parts.clone(),
                _ => vec![],
            })
            .collect();
        flutter_proxy_note(&parts, self.redirected.contains(package))
    }

    /// The app whose redirect consent was asked for, once.
    pub fn take_redirect_ask(&mut self) -> Option<String> {
        self.ask_redirect.take()
    }

    /// Whether the chosen app's redirect is on.
    fn redirect_on(&self) -> bool {
        self.package
            .as_deref()
            .is_some_and(|p| self.redirected.contains(p))
    }

    fn long_run_in_app(&self) -> bool {
        self.app_has_active(false)
    }

    /// Whether "List classes" can run now, or why not.
    fn list_availability(&self, device: DeviceKind) -> Availability {
        if device == DeviceKind::PlayStore {
            return Err(FRIDA_NEEDS_ROOT);
        }
        self.run_availability()?;
        if self.app_has_active(true) {
            Err(INSPECT_RUNS)
        } else {
            Ok(())
        }
    }

    /// Whether a watch can start now (before its ticks), or why not.
    fn watch_availability(&self, device: DeviceKind) -> Availability {
        self.script_availability(device)
    }

    /// The Classes view and the watched calls.
    fn inspect_ui(&mut self, ui: &mut Ui, id: &str, device: DeviceKind) {
        let package = self.package.clone();
        let cx = InspectContext {
            device: id,
            package: package.as_deref(),
            list: self.list_availability(device),
            watch: self.watch_availability(device),
        };
        self.classes.ui(ui, &cx);
    }

    fn watch_rows_ui(&mut self, ui: &mut Ui) {
        let hl = self
            .hl
            .clone()
            .unwrap_or_else(|| Arc::new(Highlighter::empty()));
        self.watch.ui(ui, &hl);
    }

    /// The device's ABI as Android names it, once known.
    fn device_abi(&self) -> Option<&'static str> {
        match self.view.as_ref().map(|v| &v.support) {
            Some(Ok(abi)) => Some(abi_name(*abi)),
            _ => None,
        }
    }

    /// A hook template from the workbench ("Hook this"): a new unsaved
    /// script in the editor (the device window shows this tab).
    pub fn open_hook_template(&mut self, name_hint: String, text: String, abi: Option<String>) {
        self.scripts.open_template(name_hint, text, abi);
    }

    /// The Scripts section: the list, the editor, Save and Run.
    fn scripts_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        let package = self.package.clone();
        let cx = RunContext {
            device: id,
            package: package.as_deref(),
            run: self.script_availability(device),
            device_abi: self.device_abi(),
            redirect_on: self.redirect_on(),
        };
        self.scripts.ui(ui, &cx, pick, out);
        if self.scripts.take_redirect_ask() {
            self.ask_redirect.clone_from(&self.package);
        }
    }

    /// The bypass buttons (Unpin, root detection, screenshots) in one row,
    /// with Trace… after them where `trace` says so, and the reasons they
    /// can't be used as text under the row (each once).
    fn action_row(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        trace: Option<Availability>,
        out: &mut Vec<Command>,
    ) {
        let bypass = self.bypass_availability(device);
        ui.horizontal_wrapped(|ui| {
            if widgets::action_button(ui, UNPIN_LABEL, bypass)
                && let Some(package) = self.package.clone()
            {
                out.push(Command::Frida(FridaCommand::Unpin {
                    device: id.to_owned(),
                    package,
                }));
            }
            for (label, part) in [
                (ROOT_LABEL, BypassPart::Root),
                (SCREENSHOTS_LABEL, BypassPart::Screenshots),
                (ANTIFRIDA_LABEL, BypassPart::AntiFrida),
                (EMULATOR_LABEL, BypassPart::Emulator),
                (FLUTTER_LABEL, BypassPart::Flutter),
            ] {
                if widgets::action_button(ui, label, bypass)
                    && let Some(package) = self.package.clone()
                {
                    out.push(Command::Frida(FridaCommand::Bypass {
                        device: id.to_owned(),
                        package,
                        parts: vec![part],
                    }));
                }
            }
            if let Some(available) = trace {
                let button = ui.add_enabled(
                    available.is_ok(),
                    egui::Button::selectable(self.trace_open, TRACE_LABEL),
                );
                match available {
                    Ok(()) => {
                        if button
                            .on_hover_text(
                                "Records the app's calls to the APIs of the presets you choose",
                            )
                            .clicked()
                        {
                            self.trace_open = !self.trace_open;
                        }
                    }
                    Err(why) => {
                        button.on_disabled_hover_text(why);
                    }
                }
            }
        });
        if let Err(why) = bypass {
            muted(ui, why);
        }
        // What the bypasses can't do: always shown, never only on hover.
        for note in BYPASS_NOTES {
            super::menu::small_note(ui, note);
        }
        if let Some(note) = self.flutter_note() {
            super::menu::small_note(ui, note);
            if ui.button(REDIRECT_BUTTON).clicked() {
                self.ask_redirect.clone_from(&self.package);
            }
        }
        if let Some(Err(why)) = trace
            && bypass != Err(why)
        {
            muted(ui, why);
        }
    }

    /// The tab. `apps`: the Apps tab's list (the package choice).
    #[allow(clippy::too_many_arguments)]
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        apps: &[PackageInfo],
        traces: Option<&dyn TraceSource>,
        output: Option<&dyn OutputSource>,
        inspect: Option<&dyn InspectSource>,
        now: f64,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        if let Some(src) = inspect {
            self.pull_inspect(id, src);
        }
        let has_loaded = traces.is_some_and(|t| !t.loaded().is_empty());
        if device == DeviceKind::PlayStore {
            // Frida needs root: the bypasses and Run say so; scripts can
            // still be written (a workbench's "Hook this" opens here).
            ui.label(RichText::new(FRIDA_NEEDS_ROOT).strong());
            ScrollArea::vertical()
                .id_salt(("frida-tab", id))
                .max_height(if has_loaded {
                    (ui.available_height() - super::traces::VIEW_MIN).max(UPPER_MIN)
                } else {
                    f32::INFINITY
                })
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    self.help(ui, id);
                    section(ui, id, "Apps", |ui| {
                        self.action_row(ui, id, device, None, out)
                    });
                    section(ui, id, "Classes", |ui| self.inspect_ui(ui, id, device));
                    section(ui, id, "Scripts", |ui| {
                        self.scripts_ui(ui, id, device, pick, out);
                    });
                });
            if let (true, Some(t)) = (has_loaded, traces) {
                ui.add_space(8.0);
                self.traces.ui(ui, id, t, now);
            }
            self.dialogs(ui, id, device, out);
            return;
        }
        self.ask_view(id, now, out);
        if matches!(self.health(), ServerHealth::Running { .. })
            && now - self.last_check >= CHECK_EVERY
        {
            self.last_check = now;
            out.push(Command::Frida(FridaCommand::CheckServer(id.to_owned())));
        }
        if matches!(self.health(), ServerHealth::Running { .. }) {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs_f64(CHECK_EVERY));
        }
        let supported = match self.view.as_ref().map(|v| &v.support) {
            Some(Err(why)) => Err(plain(why, ERROR_CHARS)),
            Some(Ok(abi)) => Ok(Some(*abi)),
            None => Ok(None),
        };
        let has_device_traces = traces.is_some_and(|t| !t.traces(id).is_empty());
        let show_output = self.output.run.is_some();
        let show_traces = show_output || (traces.is_some() && (has_loaded || has_device_traces));
        // The trace view keeps the height it needs (its pager and the
        // selected call stay on screen); the sections above scroll in the
        // rest, and each folds away.
        let top = if show_traces {
            (ui.available_height() - super::traces::VIEW_MIN).max(UPPER_MIN)
        } else {
            f32::INFINITY
        };
        ScrollArea::vertical()
            .id_salt(("frida-tab", id))
            .max_height(top)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                self.help(ui, id);
                match &supported {
                    Err(why) => {
                        ui.label(RichText::new(why.as_str()).strong());
                    }
                    Ok(abi) => {
                        section(ui, id, "Frida", |ui| self.status(ui, *abi));
                        section(ui, id, "Server", |ui| self.server(ui, id, out));
                        section(ui, id, "Apps", |ui| self.apps(ui, id, device, apps, out));
                        section(ui, id, "Runs", |ui| self.runs(ui, id, out));
                        section(ui, id, "Classes", |ui| self.inspect_ui(ui, id, device));
                        section(ui, id, "Watched calls", |ui| self.watch_rows_ui(ui));
                        section(ui, id, "Loaded code", |ui| self.dumps_ui(ui, id, device));
                        section(ui, id, "Scripts", |ui| {
                            self.scripts_ui(ui, id, device, pick, out);
                        });
                    }
                }
            });
        if show_traces {
            ui.separator();
            if self.any_active() {
                active_line(ui);
            }
            if show_output {
                self.output.ui(ui, id, output, pick);
            } else if let Some(t) = traces {
                self.traces.ui(ui, id, t, now);
            }
        }
        self.license_dialog(ui, id, now, out);
        self.copy_dialog(ui, id, out);
        self.dialogs(ui, id, device, out);
    }

    /// The Scripts section's questions (consent, discard, delete).
    fn dialogs(&mut self, ui: &mut Ui, id: &str, device: DeviceKind, out: &mut Vec<Command>) {
        let package = self.package.clone();
        let cx = RunContext {
            device: id,
            package: package.as_deref(),
            run: self.script_availability(device),
            device_abi: self.device_abi(),
            redirect_on: self.redirect_on(),
        };
        self.scripts.dialogs(ui, &cx, out);
        let inspect = InspectContext {
            device: id,
            package: package.as_deref(),
            list: self.list_availability(device),
            watch: self.watch_availability(device),
        };
        self.classes.dialogs(ui, &inspect, out);
        self.dumps_consent(ui, id, out);
    }

    /// Loaded code: "Record loaded code" with its spawn choice (and why it
    /// can't run, as text), then the lists.
    fn dumps_ui(&mut self, ui: &mut Ui, id: &str, device: DeviceKind) {
        let available = self.script_availability(device);
        ui.horizontal_wrapped(|ui| {
            if widgets::action_button(ui, RECORD_DUMPS_LABEL, available)
                && let Some(package) = self.package.clone()
            {
                self.dumps.consent = Some((package, self.dumps.spawn));
            }
            ui.checkbox(&mut self.dumps.spawn, DUMP_SPAWN_LABEL);
        });
        if let Err(why) = available {
            super::menu::small_note(ui, why);
        }
        super::menu::small_note(ui, DUMPS_NOTE);
        self.dumps.ui(ui, id);
    }

    /// The DEX dump run's consent (every run; no "don't ask again"): the
    /// run goes only from "Run as root", and the consent is used once.
    fn dumps_consent(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let Some((package, spawn)) = self.dumps.consent.clone() else {
            return;
        };
        let kind = RunKind::DexDump { also: vec![] };
        let question = consent_text(&kind, &package, &ConsentFacts::default());
        let mut close = false;
        let response = Modal::new(Id::unique(("frida-dump-consent", id))).show(ui.ctx(), |ui| {
            ui.set_width(460.0);
            ui.heading("Record loaded code as root?");
            ui.add_space(4.0);
            ui.add(Label::new(question.as_str()).wrap());
            muted(
                ui,
                if spawn {
                    "The app is force-stopped and started again with the recording."
                } else {
                    "The recording is put into the app as it runs now."
                },
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button(super::classes::CONSENT_RUN).clicked() {
                    out.push(Command::Frida(FridaCommand::DexDump {
                        device: id.to_owned(),
                        package: package.clone(),
                        spawn,
                        also: vec![],
                    }));
                    close = true;
                }
                if primary_button(ui, true, super::scripts::CANCEL_LABEL).clicked() {
                    close = true;
                }
            });
        });
        if close || response.should_close() {
            self.dumps.consent = None;
        }
    }

    /// "How to use Frida": closed until clicked, kept open or shut while
    /// the window lives (not saved).
    fn help(&mut self, ui: &mut Ui, id: &str) {
        let response = egui::CollapsingHeader::new(HELP_TITLE)
            .id_salt(("frida-help", id))
            .open(Some(self.help_open))
            .show(ui, |ui| {
                for (title, body) in help_steps() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(title).strong());
                    ui.add(Label::new(body).wrap());
                }
            });
        if response.header_response.clicked() {
            self.help_open = !self.help_open;
        }
    }

    /// Frida's state on this computer, and the download.
    fn status(&mut self, ui: &mut Ui, abi: Option<FridaAbi>) {
        let Some(view) = &self.view else {
            muted(ui, "Checking Frida…");
            return;
        };
        if let Some(abi) = abi {
            muted(ui, format!("Research device · {}", abi_name(abi)));
        }
        match &view.installed {
            Some(v) => {
                ui.label(format!("Frida {} downloaded", plain(v, 32)));
            }
            None => {
                ui.label("Frida isn't downloaded yet");
            }
        }
        let current = view.installed.as_deref() == Some(FRIDA_VERSION);
        if let Some((done, total)) = self.progress {
            let fraction = if total > 0 {
                done as f32 / total as f32
            } else {
                0.0
            };
            let mut text = format!("{DOWNLOADING_TEXT} {}", crate::model::format_bytes(done));
            if total > 0 {
                text.push_str(&format!(" of {}", crate::model::format_bytes(total)));
            }
            ui.add(ProgressBar::new(fraction.clamp(0.0, 1.0)).text(text));
        } else if self.install_job.is_some() {
            muted(ui, DOWNLOADING_TEXT);
        } else if !current {
            ui.horizontal_wrapped(|ui| {
                if primary_button(ui, true, &download_label())
                    .on_hover_text("Shows Frida's license; it is downloaded once you accept it")
                    .clicked()
                {
                    self.license = Some(None);
                }
            });
            muted(
                ui,
                "Frida's server and inject tool for this device, from Frida's GitHub releases, \
                 checked against pinned hashes.",
            );
        }
    }

    /// The server switch, its health and "Use with my tools".
    fn server(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let health = self.health();
        let on = !matches!(health, ServerHealth::Stopped);
        let available: Availability = if !self.installed() {
            Err(NOT_DOWNLOADED)
        } else if self.installing() {
            Err(DOWNLOADING)
        } else {
            Ok(())
        };
        ui.horizontal_wrapped(|ui| {
            let shown = self.server_pending.unwrap_or(on);
            let r = widgets::switch(ui, shown, SERVER_LABEL, available.is_ok());
            match available {
                Err(why) => {
                    r.on_hover_text(why);
                }
                Ok(()) => {
                    if r.on_hover_text(
                        "Starts or stops Frida's server on the device (loopback only)",
                    )
                    .clicked()
                    {
                        let cmd = if shown {
                            FridaCommand::StopServer(id.to_owned())
                        } else {
                            FridaCommand::StartServer(id.to_owned())
                        };
                        self.server_pending = Some(!shown);
                        out.push(Command::Frida(cmd));
                    }
                }
            }
        });
        if let Err(why) = available {
            muted(ui, why);
        }
        let text = match self.server_pending {
            Some(true) => "Starting…".to_owned(),
            Some(false) => "Stopping…".to_owned(),
            None => health_text(&health),
        };
        ui.horizontal_wrapped(|ui| {
            let p = crate::theme::palette_of(ui);
            let dot = match health {
                ServerHealth::Running { .. } => p.ok,
                ServerHealth::Unhealthy(_) => p.bad,
                ServerHealth::Stopped => p.muted,
            };
            widgets::status_dot(ui, dot);
            ui.add(Label::new(text).wrap());
            if matches!(health, ServerHealth::Unhealthy(_))
                && self.server_pending.is_none()
                && available.is_ok()
                && ui
                    .button("Restart")
                    .on_hover_text("Stops the server and starts it again")
                    .clicked()
            {
                self.server_pending = Some(true);
                out.push(Command::Frida(FridaCommand::StartServer(id.to_owned())));
            }
        });
        let copy: Availability = if matches!(health, ServerHealth::Running { .. }) {
            Ok(())
        } else {
            Err(NOT_RUNNING)
        };
        ui.horizontal_wrapped(|ui| {
            if widgets::action_button(ui, TOOLS_LABEL, copy) {
                self.confirm_copy = true;
            }
            if let Err(why) = copy {
                muted(ui, why);
            }
        });
    }

    /// The app choice and its actions.
    fn apps(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        apps: &[PackageInfo],
        out: &mut Vec<Command>,
    ) {
        let selected = self
            .package
            .as_deref()
            .map_or_else(|| "Choose an app".to_owned(), |p| plain(p, NAME_CHARS));
        egui::ComboBox::from_id_salt(("frida-app", id))
            .selected_text(selected)
            .width(ui.available_width().min(320.0))
            .show_ui(ui, |ui| {
                if apps.is_empty() {
                    muted(ui, "No apps listed yet");
                }
                for a in apps {
                    let chosen = self.package.as_deref() == Some(a.package.as_str());
                    if ui
                        .selectable_label(chosen, plain(&a.package, NAME_CHARS))
                        .clicked()
                    {
                        self.package = Some(a.package.clone());
                    }
                }
            });
        let available = self.run_availability();
        self.action_row(ui, id, device, Some(available), out);
        if available.is_err() {
            return;
        }
        if self.trace_open {
            self.trace_box(ui, id, out);
        }
    }

    /// Trace…: the presets, Spawn or Attach, and Start trace.
    fn trace_box(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        widgets::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for preset in Preset::ALL {
                    let mut on = self.presets.contains(&preset);
                    if ui.checkbox(&mut on, preset.label()).changed() {
                        self.presets = Preset::ALL
                            .into_iter()
                            .filter(|p| {
                                if *p == preset {
                                    on
                                } else {
                                    self.presets.contains(p)
                                }
                            })
                            .collect();
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.radio_value(&mut self.spawn, true, "Start the app")
                    .on_hover_text(
                        "Force-stops the app, then starts it traced from its first call",
                    );
                ui.radio_value(&mut self.spawn, false, "Attach to it")
                    .on_hover_text("Traces the app as it runs now; it must be running");
            });
            let available: Availability = if self.presets.is_empty() {
                Err(NO_PRESET)
            } else {
                Ok(())
            };
            ui.horizontal_wrapped(|ui| {
                if widgets::action_button(ui, START_TRACE_LABEL, available)
                    && let Some(package) = self.package.clone()
                {
                    out.push(Command::Frida(FridaCommand::Trace {
                        device: id.to_owned(),
                        package,
                        presets: self.presets.clone(),
                        spawn: self.spawn,
                    }));
                    self.trace_open = false;
                }
                if let Err(why) = available {
                    muted(ui, why);
                }
            });
        });
    }

    /// One row per run, newest first.
    fn runs(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let mut runs: Vec<RunView> = self
            .view
            .as_ref()
            .map(|v| v.runs.clone())
            .unwrap_or_default();
        runs.sort_by_key(|r| std::cmp::Reverse(r.started));
        let active = runs.iter().filter(|r| is_active(r)).count();
        if active > 0 {
            muted(ui, format!("{active} active"));
        }
        if runs.is_empty() {
            muted(
                ui,
                "No runs yet. Bypass, trace or run a script in an app to start one.",
            );
            return;
        }
        for r in &runs {
            self.run_row(ui, id, r, out);
        }
    }

    fn run_row(&mut self, ui: &mut Ui, id: &str, r: &RunView, out: &mut Vec<Command>) {
        let p = crate::theme::palette_of(ui);
        let error = self.last_error.get(&r.run.0).cloned();
        let has_hosts = self.hit_hosts.get(&r.run.0).is_some_and(|h| !h.is_empty());
        let has_details =
            !r.hooked.is_empty() || !r.missing.is_empty() || error.is_some() || has_hosts;
        let open = self.open_runs.contains(&r.run.0);
        let hl = self
            .hl
            .clone()
            .unwrap_or_else(|| Arc::new(Highlighter::empty()));
        let lines = self.run_lines(r);
        let scroll = self.scroll_to_run == Some(r.run.0);
        if scroll {
            self.scroll_to_run = None;
        }
        ui.horizontal_wrapped(|ui| {
            let mut toggle = false;
            if has_details {
                toggle |= super::table::disclosure(ui, open);
            }
            let dot = match &r.state {
                FridaRunState::Running => p.ok,
                FridaRunState::Starting => p.warn,
                FridaRunState::Ended(t) if t.starts_with(RUN_COULDNT_START) => p.bad,
                FridaRunState::Ended(_) => p.muted,
            };
            widgets::status_dot(ui, dot);
            let package = lines.first().map_or("", |l| l.text.as_str());
            let marks = self.marks.of(&hl, package);
            let label = if marks.is_empty() {
                RichText::new(package).strong().into()
            } else {
                super::marks::marked_text(ui, package, &marks, &hl, false)
            };
            let name = ui.add(Label::new(label).sense(egui::Sense::click()));
            if scroll {
                name.scroll_to_me(Some(egui::Align::Center));
            }
            if has_details {
                toggle |= name
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked();
            }
            muted(ui, kind_text(&r.kind));
            ui.label(state_text(&r.state));
            let counted = match r.kind {
                RunKind::Bypass(_) | RunKind::Script { .. } => count(r.hits, "hit", "hits"),
                RunKind::Trace(_) | RunKind::Watch { .. } => count(r.events, "call", "calls"),
                RunKind::DexDump { .. } | RunKind::Inspect(_) => {
                    count(r.events, "result", "results")
                }
            };
            muted(ui, counted);
            if r.dropped > 0 {
                let mut text = format!("{} dropped", r.dropped);
                if r.too_long > 0 {
                    text.push_str(&format!(
                        " ({})",
                        count(r.too_long, "line too long", "lines too long")
                    ));
                }
                ui.label(RichText::new(text).color(p.warn_text))
                    .on_hover_text("Calls or lines over the rate or size limits were not kept");
            }
            if matches!(r.kind, RunKind::Script { .. }) || r.output_lines > 0 {
                let shown = self.output.run == Some(r.run);
                if ui.selectable_label(shown, OUTPUT_LABEL).clicked() {
                    if shown {
                        self.output.close();
                    } else {
                        self.output.open(r.run, output_title(r));
                    }
                }
                muted(ui, count(r.output_lines, "line", "lines"));
            }
            if matches!(r.kind, RunKind::Watch { .. })
                && ui
                    .button(CALLS_LABEL)
                    .on_hover_text("Shows this run's calls under Watched calls")
                    .clicked()
            {
                self.watch.show(r.run);
            }
            if r.errors > 0 {
                let label = ui.label(
                    RichText::new(count(r.errors, "script error", "script errors"))
                        .color(p.bad_text),
                );
                if let Some(e) = &error {
                    label.on_hover_text(format!("Latest: {e}"));
                }
            }
            if is_active(r)
                && ui
                    .button("Stop")
                    .on_hover_text("Stops this run on the device")
                    .clicked()
            {
                out.push(Command::Frida(FridaCommand::StopRun {
                    device: id.to_owned(),
                    run: r.run,
                }));
            }
            if toggle {
                if open {
                    self.open_runs.remove(&r.run.0);
                } else {
                    self.open_runs.insert(r.run.0);
                }
            }
        });
        if open && has_details {
            // Hooked, not found, the latest error and the hosts, the
            // device's part of each with its highlight words marked.
            ui.indent(("frida-run", r.run.0), |ui| {
                for line in lines.iter().skip(1) {
                    let marks = self.marks.of_parts(&hl, &line.text, &line.device);
                    let text = super::marks::marked_text(ui, &line.text, &marks, &hl, false);
                    ui.add(Label::new(text).wrap());
                }
            });
        }
    }

    /// Frida's license, in full, before the download: the download starts
    /// only with the user's click on "Accept and download", once the text
    /// has been on screen for a moment.
    fn license_dialog(&mut self, ui: &mut Ui, id: &str, now: f64, out: &mut Vec<Command>) {
        let Some(since) = self.license else {
            return;
        };
        let since = since.unwrap_or(now);
        self.license = Some(Some(since));
        let armed = now - since >= crate::view_state::LICENSE_ARM_AFTER;
        if !armed {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }
        let mut close = false;
        let response = Modal::new(Id::unique(("frida-license", id))).show(ui.ctx(), |ui| {
            ui.set_width(520.0);
            ui.heading("Frida's license");
            ui.add_space(4.0);
            ui.label(
                "Frida is free software by its authors, downloaded from its GitHub releases. \
                 Read and accept its license to download it.",
            );
            ui.horizontal(|ui| {
                muted(ui, format!("License: {FRIDA_LICENSE_ID}"));
                muted(ui, "·");
                ui.label("frida.re");
            });
            ui.add_space(4.0);
            crate::dialogs::text_box(ui, FRIDA_LICENSE_TEXT, "frida-license-text", 300.0);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let accept = primary_button(ui, armed, ACCEPT_LABEL);
                if !armed {
                    accept.on_disabled_hover_text("Read the license first");
                } else if accept.clicked() {
                    out.push(Command::Frida(FridaCommand::AcceptAndInstall {
                        device: id.to_owned(),
                    }));
                    self.install_job = Some(self.installs_ended);
                    close = true;
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if close || response.should_close() {
            self.license = None;
        }
    }

    /// "Use with my tools": what the copy gives away, before it is made.
    fn copy_dialog(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        if !self.confirm_copy {
            return;
        }
        let mut close = false;
        let response = Modal::new(Id::unique(("frida-copy", id))).show(ui.ctx(), |ui| {
            ui.set_width(420.0);
            ui.heading("Use with my tools");
            ui.add_space(4.0);
            ui.label(
                "Copies the adb forward command and the server's token, for Frida's own tools \
                 on this computer. The token is never shown.",
            );
            let p = crate::theme::palette_of(ui);
            ui.label(RichText::new(TOKEN_WARNING).color(p.warn_text).strong());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                // The risky choice is not the accent button.
                if ui.button(COPY_LABEL).clicked() {
                    out.push(Command::Frida(FridaCommand::CopyServerAccess(
                        id.to_owned(),
                    )));
                    close = true;
                }
                if primary_button(ui, true, "Cancel").clicked() {
                    close = true;
                }
            });
        });
        if close || response.should_close() {
            self.confirm_copy = false;
        }
    }
}

// ---- loaded code (M7 F6, D6.4) ----

/// The button that starts a DEX dump run (after its consent).
pub const RECORD_DUMPS_LABEL: &str = "Record loaded code";
/// A dump row's button: a workbench of that copy.
pub const OPEN_DUMP_LABEL: &str = "Open in workbench";
/// One workbench of every copy that can open.
pub const OPEN_ALL_DUMPS_LABEL: &str = "Open all in workbench";
/// Why a copy doesn't open yet: the DEX model checks it first.
pub const DUMP_CHECKING: &str = "Checking it with the DEX model…";
/// Why a dump doesn't open yet: its copy runs.
pub const DUMP_COPYING: &str = "Being copied from the device…";
/// Why a dump has no copy of its own.
pub const DUMP_SAME: &str = "The same file as an earlier dump, listed once";
/// The run's spawn or attach choice.
pub const DUMP_SPAWN_LABEL: &str = "Restart the app recorded";
/// What the section's runs do, always shown.
const DUMPS_NOTE: &str = "Each DEX file the app loads is copied to this computer, owner-only, and \
                          removed with the run's list. The list itself is memory only: never saved.";
/// Most characters of a path, a loader or a frame.
const PATH_CHARS: usize = 600;
const FRAME_CHARS: usize = 512;
/// DEX dump runs whose lists are kept (the tab lists at most 12 runs).
const MAX_DUMP_RUNS: usize = 12;

/// Whether "Open in workbench" can open dump `row`, or why not: only a
/// copy, and only once the DEX model has checked it (D6.4). A copy that
/// failed the check opens too, for its hex.
pub fn dump_open_state(row: &DumpRow) -> Result<(), String> {
    match &row.state {
        DumpState::Pulled(_) if row.checked.is_some() => Ok(()),
        DumpState::Pulled(_) => Err(DUMP_CHECKING.to_owned()),
        DumpState::Pulling => Err(DUMP_COPYING.to_owned()),
        DumpState::Outside => Err(DUMP_OUTSIDE.to_owned()),
        DumpState::Duplicate => Err(DUMP_SAME.to_owned()),
        DumpState::Failed(why) => Err(plain(why, ERROR_CHARS)),
    }
}

/// `n` bytes as "70 000 bytes (0.07 MiB)".
fn dump_size(n: u64) -> String {
    format!(
        "{} bytes ({:.2} MiB)",
        super::viewer::db::group_digits(n),
        n as f64 / (1024.0 * 1024.0)
    )
}

/// Where a dump came from, as shown: "in memory" or its path (plain).
fn dump_place(row: &DumpRow) -> String {
    match &row.source {
        DumpSource::Memory { .. } => "in memory".to_owned(),
        DumpSource::File { path, .. } => plain(path, PATH_CHARS),
    }
}

/// One DEX dump run's list, as pulled.
struct DumpRun {
    run: RunId,
    package: String,
    rows: Vec<DumpRow>,
    meta: DumpMeta,
    /// New rows or states wait in the core.
    dirty: bool,
}

/// The Loaded code section: each DEX dump run's list (memory only, kept
/// while the tab lists the run), the record button's consent, and the
/// workbenches asked for.
pub struct DumpsView {
    runs: Vec<DumpRun>,
    /// Restart the app recorded (the default) or attach to it.
    pub spawn: bool,
    /// The app and spawn choice a consent is asked for.
    consent: Option<(String, bool)>,
    /// Workbenches asked for, taken by the app.
    opens: Vec<WorkbenchSource>,
}

impl Default for DumpsView {
    fn default() -> Self {
        DumpsView {
            runs: Vec::new(),
            spawn: true,
            consent: None,
            opens: Vec::new(),
        }
    }
}

impl std::fmt::Debug for DumpsView {
    /// Counts only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DumpsView")
            .field("runs", &self.runs.len())
            .field(
                "rows",
                &self.runs.iter().map(|r| r.rows.len()).sum::<usize>(),
            )
            .field("consent", &self.consent.is_some())
            .field("opens", &self.opens.len())
            .finish()
    }
}

impl DumpsView {
    /// DEX dump run `run` in `package` changed: pulled at the next
    /// [`DumpsView::pull`].
    fn dumped(&mut self, run: RunId, package: &str) {
        if let Some(r) = self.runs.iter_mut().find(|r| r.run == run) {
            r.dirty = true;
            return;
        }
        if self.runs.len() >= MAX_DUMP_RUNS {
            self.runs.remove(0);
        }
        self.runs.push(DumpRun {
            run,
            package: package.to_owned(),
            rows: Vec::new(),
            meta: DumpMeta::default(),
            dirty: true,
        });
    }

    /// Pulls the lists that changed (at most 16 rows a run). A list the
    /// core already dropped keeps what was pulled last.
    fn pull(&mut self, device: &str, src: &dyn InspectSource) {
        for r in self.runs.iter_mut().filter(|r| r.dirty) {
            r.dirty = false;
            let (rows, meta) = src.dumps(device, r.run);
            if rows.is_empty() && meta == DumpMeta::default() {
                continue;
            }
            r.rows = rows;
            r.meta = meta;
        }
    }

    fn retain(&mut self, listed: impl Fn(RunId) -> bool) {
        self.runs.retain(|r| listed(r.run));
    }

    fn clear(&mut self) {
        self.runs.clear();
        self.consent = None;
    }

    /// The lists, newest run first, each row with its place, size, time,
    /// SHA-256, check, "Open in workbench" and stack.
    fn ui(&mut self, ui: &mut Ui, id: &str) {
        if self.runs.is_empty() {
            muted(ui, "No loaded code recorded yet.");
            return;
        }
        let p = crate::theme::palette_of(ui);
        let mut opens = Vec::new();
        for r in self.runs.iter().rev() {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Run {} · {}",
                        r.run.0,
                        plain(&r.package, NAME_CHARS)
                    ))
                    .strong(),
                );
                muted(ui, count(r.rows.len() as u64, "file", "files"));
            });
            if r.meta.partial() {
                ui.label(
                    RichText::new(format!(
                        "Partial: {} refused, {} lost",
                        r.meta.refused, r.meta.lost
                    ))
                    .color(p.warn_text),
                );
                super::menu::small_note(
                    ui,
                    "Loads past 16 a run, or reports lost on the way, aren't listed.",
                );
            }
            if !r.meta.missing.is_empty() {
                super::menu::small_note(
                    ui,
                    &format!(
                        "Not hooked: {}",
                        plain(&r.meta.missing.join(", "), ERROR_CHARS)
                    ),
                );
            }
            let openable: Vec<PathBuf> = r
                .rows
                .iter()
                .filter(|row| dump_open_state(row).is_ok())
                .filter_map(|row| match &row.state {
                    DumpState::Pulled(path) => Some(path.clone()),
                    _ => None,
                })
                .collect();
            if openable.len() > 1 && ui.button(OPEN_ALL_DUMPS_LABEL).clicked() {
                opens.push(WorkbenchSource::Dumped {
                    device: id.to_owned(),
                    package: r.package.clone(),
                    files: openable,
                });
            }
            for (i, row) in r.rows.iter().enumerate() {
                if let Some(path) = dump_row_ui(ui, r.run, i, row) {
                    opens.push(WorkbenchSource::Dumped {
                        device: id.to_owned(),
                        package: r.package.clone(),
                        files: vec![path],
                    });
                }
                ui.separator();
            }
        }
        self.opens.extend(opens);
    }
}

/// One dump's row; the copy to open when "Open in workbench" was clicked.
fn dump_row_ui(ui: &mut Ui, run: RunId, i: usize, row: &DumpRow) -> Option<PathBuf> {
    let p = crate::theme::palette_of(ui);
    ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(RichText::new(dump_place(row)).strong()).wrap());
        muted(ui, dump_size(row.size));
        muted(ui, super::watch::call_time(row.at_ms));
    });
    if let DumpSource::File { loader, .. } = &row.source {
        super::menu::small_note(ui, &format!("Loader: {}", plain(loader, PATH_CHARS)));
    }
    if !row.sha256.is_empty() {
        ui.add(
            Label::new(
                RichText::new(format!("SHA-256 {}", plain(&row.sha256, 64)))
                    .monospace()
                    .small(),
            )
            .wrap(),
        );
    }
    match &row.checked {
        Some(Ok(DumpKind::Dex)) => super::menu::small_note(ui, "A DEX file"),
        Some(Ok(DumpKind::Archive)) => {
            super::menu::small_note(ui, "An archive with a DEX file; it opens like an APK")
        }
        Some(Err(why)) => {
            ui.label(RichText::new(plain(why, ERROR_CHARS)).color(p.warn_text));
        }
        None => {}
    }
    let open = dump_open_state(row);
    let clicked = ui
        .add_enabled(open.is_ok(), egui::Button::new(OPEN_DUMP_LABEL))
        .clicked();
    if let Err(why) = &open {
        super::menu::small_note(ui, why);
    }
    if !row.stack.is_empty() {
        egui::CollapsingHeader::new(format!("Stack ({} frames)", row.stack.len()))
            .id_salt(("frida-dump-stack", run.0, i))
            .default_open(false)
            .show(ui, |ui| {
                for frame in &row.stack {
                    ui.add(
                        Label::new(
                            RichText::new(format!("at {}", plain(frame, FRAME_CHARS)))
                                .monospace()
                                .small(),
                        )
                        .wrap(),
                    );
                }
            });
    }
    match (&row.state, clicked && open.is_ok()) {
        (DumpState::Pulled(path), true) => Some(path.clone()),
        _ => None,
    }
}

/// The Output panel's title: the script and the app (plain).
fn output_title(r: &RunView) -> String {
    match &r.kind {
        RunKind::Script { name, .. } => format!(
            "Output of “{}” in {}",
            plain(name, NAME_CHARS),
            plain(&r.package, NAME_CHARS)
        ),
        kind => format!(
            "Output of {} in {}",
            kind_text(kind),
            plain(&r.package, NAME_CHARS)
        ),
    }
}

/// The line over the trace view while runs record.
fn active_line(ui: &mut Ui) {
    let p = crate::theme::palette_of(ui);
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 2.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.accent);
}

#[cfg(test)]
mod tests {
    use super::super::table::testing as input;
    use super::super::traces::testing::{FakeOutput, FakeTraces, call};
    use super::*;
    use aemu_core::{OffsetDateTime, OutputLine};

    fn texts(output: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    /// The tab of one test: its window context, the device and the time.
    struct Bench {
        ctx: egui::Context,
        tab: FridaTab,
        device: DeviceKind,
        apps: Vec<PackageInfo>,
        traces: Option<FakeTraces>,
        output: Option<FakeOutput>,
        pick: Option<crate::pickers::Pick>,
        now: f64,
        /// The window's size.
        size: (f32, f32),
    }

    impl Bench {
        fn new(device: DeviceKind) -> Bench {
            Bench {
                ctx: egui::Context::default(),
                tab: FridaTab::default(),
                device,
                apps: vec![PackageInfo {
                    package: "com.example.app".into(),
                    apk_path: "/data/app/base.apk".into(),
                }],
                traces: None,
                output: None,
                pick: None,
                now: 1.0,
                size: (900.0, 1400.0),
            }
        }

        fn research() -> Bench {
            let mut b = Bench::new(DeviceKind::Research);
            b.tab
                .on_view(view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![]));
            b
        }

        /// One pass: the commands and what was drawn.
        fn pass(&mut self, events: Vec<egui::Event>) -> (Vec<Command>, egui::FullOutput) {
            let mut out = vec![];
            let (tab, device, apps, now) = (&mut self.tab, self.device, &self.apps, self.now);
            let traces = self.traces.as_ref().map(|t| t as &dyn TraceSource);
            let source = self.output.as_ref().map(|o| o as &dyn OutputSource);
            let pick = &mut self.pick;
            let mut output = self.ctx.run_ui(input::input(self.size, events), |ui| {
                tab.ui(
                    ui, "d", device, apps, traces, source, None, now, pick, &mut out,
                );
            });
            output.textures_delta.clear();
            (out, output)
        }

        fn drawn(&mut self) -> Vec<String> {
            self.pass(vec![]);
            texts(&self.pass(vec![]).1)
                .into_iter()
                .map(|t| t.0)
                .collect()
        }

        /// Clicks the last text `label` drawn; the commands of the click.
        fn click(&mut self, label: &str) -> Vec<Command> {
            self.pass(vec![]);
            let shown = texts(&self.pass(vec![]).1);
            let at = shown
                .iter()
                .rev()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {shown:?}"))
                .1
                .center();
            let [down, up] = input::click_at(at);
            let mut out = self.pass(down).0;
            out.extend(self.pass(up).0);
            out
        }
    }

    fn frida(out: &[Command]) -> Vec<&FridaCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Frida(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    fn not_check(out: &[Command]) -> Vec<&FridaCommand> {
        frida(out)
            .into_iter()
            .filter(|c| !matches!(c, FridaCommand::CheckServer(_)))
            .collect()
    }

    fn view(installed: Option<&str>, server: ServerHealth, runs: Vec<RunView>) -> FridaView {
        FridaView {
            support: Ok(FridaAbi::Arm64),
            installed: installed.map(str::to_owned),
            on_device: installed.is_some(),
            server,
            runs,
        }
    }

    fn run(id: u64, kind: RunKind, state: FridaRunState) -> RunView {
        RunView {
            run: RunId(id),
            package: "com.example.app".into(),
            kind,
            started: OffsetDateTime::UNIX_EPOCH,
            spawned: None,
            ended: None,
            state,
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

    fn running() -> ServerHealth {
        ServerHealth::Running {
            pid: 1,
            port: 41234,
        }
    }

    /// The Workspace tab's Frida plan: each reason it can't run, in order.
    #[test]
    fn plan_availability_names_each_reason() {
        let tab = |v: Option<FridaView>| {
            let mut t = FridaTab::default();
            if let Some(v) = v {
                t.on_view(v);
            }
            t
        };
        let ready = || Some(view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![]));
        let research = DeviceKind::Research;
        // Play Store comes first, even with everything else ready.
        assert_eq!(
            tab(ready()).plan_availability(DeviceKind::PlayStore, true),
            Err(FRIDA_NEEDS_ROOT.to_owned())
        );
        assert_eq!(
            tab(ready()).plan_availability(research, false),
            Err("Start the device first".to_owned())
        );
        let mut unsupported = view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![]);
        unsupported.support = Err("Frida has no Android build for mips.\u{202e}".into());
        let why = tab(Some(unsupported))
            .plan_availability(research, true)
            .unwrap_err();
        assert!(
            why.starts_with("Frida has no Android build for mips."),
            "{why}"
        );
        assert!(!why.contains('\u{202e}'), "plain text");
        assert_eq!(
            tab(Some(view(None, ServerHealth::Stopped, vec![]))).plan_availability(research, true),
            Err(format!("{NOT_DOWNLOADED} (in the Frida tab)"))
        );
        assert_eq!(
            tab(None).plan_availability(research, true),
            Err(format!("{NOT_DOWNLOADED} (in the Frida tab)")),
            "no view yet"
        );
        let full: Vec<RunView> = (0..MAX_RUNS_PER_DEVICE as u64)
            .map(|i| {
                run(
                    i,
                    RunKind::Bypass(vec![aemu_core::BypassPart::Unpin]),
                    FridaRunState::Running,
                )
            })
            .collect();
        assert_eq!(
            tab(Some(view(Some(FRIDA_VERSION), ServerHealth::Stopped, full)))
                .plan_availability(research, true),
            Err(TOO_MANY.to_owned())
        );
        // Ended runs don't count.
        let ended: Vec<RunView> = (0..MAX_RUNS_PER_DEVICE as u64)
            .map(|i| {
                run(
                    i,
                    RunKind::Bypass(vec![aemu_core::BypassPart::Unpin]),
                    FridaRunState::Ended("done".into()),
                )
            })
            .collect();
        assert_eq!(
            tab(Some(view(
                Some(FRIDA_VERSION),
                ServerHealth::Stopped,
                ended
            )))
            .plan_availability(research, true),
            Ok(())
        );
        assert_eq!(tab(ready()).plan_availability(research, true), Ok(()));
    }

    #[test]
    fn play_store_shows_reason_and_no_frida_actions() {
        let mut b = Bench::new(DeviceKind::PlayStore);
        b.traces = Some(FakeTraces::default());
        let mut all = b.pass(vec![]).0;
        let (out, output) = b.pass(vec![]);
        all.extend(out);
        let shown: Vec<String> = texts(&output).into_iter().map(|t| t.0).collect();
        assert!(shown.iter().any(|t| t == FRIDA_NEEDS_ROOT), "{shown:?}");
        for label in [
            download_label().as_str(),
            SERVER_LABEL,
            TOOLS_LABEL,
            TRACE_LABEL,
            "Stop",
        ] {
            assert!(!shown.iter().any(|t| t == label), "{label} in {shown:?}");
        }
        // Frida isn't asked about; only the script list is (scripts can
        // be written here, not run).
        assert!(frida(&all).is_empty(), "{all:?}");
        assert!(
            all.iter()
                .all(|c| matches!(c, Command::Scripts(aemu_core::ScriptCommand::List))),
            "{all:?}"
        );
        // A Research device's view naming a reason shows it, without buttons.
        let mut b = Bench::new(DeviceKind::Research);
        let mut v = view(None, ServerHealth::Stopped, vec![]);
        v.support = Err("Frida has no Android build for mips.".into());
        b.tab.on_view(v);
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Frida has no Android build for mips.")
        );
        assert!(
            !shown
                .iter()
                .any(|t| *t == download_label() || t == UNPIN_LABEL || t == SERVER_LABEL)
        );
    }

    #[test]
    fn download_needs_license_accept_click() {
        let mut b = Bench::new(DeviceKind::Research);
        // The view is asked for once.
        let (out, _) = b.pass(vec![]);
        assert!(matches!(frida(&out).as_slice(), [FridaCommand::CheckServer(d)] if d == "d"));
        b.tab.on_view(view(None, ServerHealth::Stopped, vec![]));
        assert!(b.drawn().iter().any(|t| t == "Frida isn't downloaded yet"));
        // The download button only opens the license.
        let out = b.click(&download_label());
        assert!(not_check(&out).is_empty(), "{out:?}");
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "Frida's license"), "{shown:?}");
        // Before the license has been on screen a moment, Accept does nothing.
        let out = b.click(ACCEPT_LABEL);
        assert!(not_check(&out).is_empty(), "{out:?}");
        // Cancel closes it with nothing sent.
        let out = b.click("Cancel");
        assert!(not_check(&out).is_empty(), "{out:?}");
        assert!(!b.drawn().iter().any(|t| t == "Frida's license"));
        // The user reads, then clicks Accept and download.
        b.click(&download_label());
        b.now += crate::view_state::LICENSE_ARM_AFTER + 0.5;
        let out = b.click(ACCEPT_LABEL);
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::AcceptAndInstall { device }] if device == "d"),
            "{out:?}"
        );
        // It closed, and the download's progress shows.
        let shown = b.drawn();
        assert!(!shown.iter().any(|t| t == "Frida's license"));
        assert!(shown.iter().any(|t| t == "Downloading Frida…"), "{shown:?}");
        b.tab.set_install(Some((512, 2048)), 0);
        assert!(
            b.drawn()
                .iter()
                .any(|t| t.starts_with("Downloading Frida…"))
        );
        // A package ended: the view is asked for again.
        assert!(b.tab.set_install(None, 1));
        let (out, _) = b.pass(vec![]);
        assert!(matches!(
            frida(&out).as_slice(),
            [FridaCommand::CheckServer(_)]
        ));
        // Both failed (each package ends once, whatever went wrong): the
        // button is back for another try.
        b.tab.set_install(None, 2);
        let shown = b.drawn();
        assert!(!shown.iter().any(|t| t == "Downloading Frida…"));
        assert!(shown.iter().any(|t| *t == download_label()), "{shown:?}");
    }

    #[test]
    fn download_button_stays_hidden_between_packages() {
        let mut b = Bench::new(DeviceKind::Research);
        b.pass(vec![]);
        b.tab.on_view(view(None, ServerHealth::Stopped, vec![]));
        b.click(&download_label());
        b.now += crate::view_state::LICENSE_ARM_AFTER + 0.5;
        let out = b.click(ACCEPT_LABEL);
        assert_eq!(not_check(&out).len(), 1, "{out:?}");
        let waiting = |b: &mut Bench| {
            let shown = b.drawn();
            assert!(!shown.iter().any(|t| *t == download_label()), "{shown:?}");
            assert!(
                shown.iter().any(|t| t.starts_with("Downloading Frida…")),
                "{shown:?}"
            );
        };
        // The core's view, sent as the job starts, has no Frida yet.
        b.tab.on_view(view(None, ServerHealth::Stopped, vec![]));
        waiting(&mut b);
        // The server package downloads and ends; the inject package
        // hasn't begun, and the view asked for meanwhile has no Frida.
        b.tab.set_install(Some((10, 100)), 0);
        waiting(&mut b);
        b.tab.set_install(None, 1);
        b.pass(vec![]);
        b.tab.on_view(view(None, ServerHealth::Stopped, vec![]));
        waiting(&mut b);
        // Another tool's failure on the device doesn't end it either.
        b.tab.tool_failed();
        waiting(&mut b);
        // The second package runs and ends: Frida is there.
        b.tab.set_install(Some((5, 50)), 1);
        waiting(&mut b);
        b.tab.set_install(None, 2);
        b.tab
            .on_view(view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![]));
        let shown = b.drawn();
        assert!(!shown.iter().any(|t| t.starts_with("Downloading Frida…")));
        assert!(!shown.iter().any(|t| *t == download_label()));
        assert!(
            shown
                .iter()
                .any(|t| *t == format!("Frida {FRIDA_VERSION} downloaded")),
            "{shown:?}"
        );
    }

    #[test]
    fn trace_pager_and_detail_visible_in_a_600px_window() {
        let mut b = Bench::research();
        b.size = (900.0, 600.0);
        b.tab.package = Some("com.example.app".into());
        let mut runs = vec![];
        for id in 1..=3 {
            let mut r = run(
                id,
                RunKind::Trace(vec![Preset::Crypto]),
                FridaRunState::Running,
            );
            r.hooked = (0..40).map(|i| format!("a.B.hooked{i}")).collect();
            runs.push(r);
        }
        b.tab.on_view(view(Some(FRIDA_VERSION), running(), runs));
        b.tab.open_runs.extend([1, 2, 3]);
        let calls: Vec<_> = (0..1200)
            .map(|i| call(&format!("a.B.m{i}"), &["x"], None))
            .collect();
        b.traces = Some(FakeTraces::with_device("t1", calls));
        b.click("a.B.m0");
        b.pass(vec![]);
        let shown = texts(&b.pass(vec![]).1);
        let rect = |what: &str| {
            shown
                .iter()
                .find(|(t, _)| t == what)
                .unwrap_or_else(|| panic!("{what} in {shown:?}"))
                .1
        };
        // The pager's buttons and the selected call's details are on screen.
        for label in ["Next", "Previous"] {
            assert!(rect(label).bottom() <= 600.0, "{label}: {:?}", rect(label));
        }
        let detail = super::super::traces::detail_text(&call("a.B.m0", &["x"], None));
        let r = rect(&detail);
        assert!(r.top() >= 0.0 && r.bottom() <= 600.0, "{r:?}");
        // The upper sections fold away (Apps first: with its bypass notes
        // it fills the 280 px left above the trace view).
        for header in ["Server", "Apps"] {
            assert!(shown.iter().any(|(t, _)| t == header), "{header}");
        }
        b.click("Apps");
        for _ in 0..30 {
            b.pass(vec![]);
        }
        assert!(b.drawn().iter().any(|t| t == "Runs"));
        b.click("Runs");
        // (The fold is animated over a few frames.)
        for _ in 0..30 {
            b.pass(vec![]);
        }
        let shown = b.drawn();
        assert!(
            !shown.iter().any(|t| t.starts_with("Trace: Crypto")),
            "{shown:?}"
        );
    }

    #[test]
    fn license_dialog_shows_full_text() {
        let mut b = Bench::new(DeviceKind::Research);
        b.tab.on_view(view(None, ServerHealth::Stopped, vec![]));
        b.click(&download_label());
        let shown = b.drawn();
        // The whole text, as plain text, in its scrolling box.
        assert!(
            shown.iter().any(|t| t == FRIDA_LICENSE_TEXT),
            "the full license text"
        );
        assert!(FRIDA_LICENSE_TEXT.len() > 1000);
        assert!(shown.iter().any(|t| t == "frida.re"), "{shown:?}");
        assert!(shown.iter().any(|t| t == ACCEPT_LABEL));
        assert!(shown.iter().any(|t| t == "Cancel"));
        // An installed current Frida offers no download.
        let mut b = Bench::research();
        let shown = b.drawn();
        assert!(!shown.iter().any(|t| *t == download_label()));
        assert!(
            shown
                .iter()
                .any(|t| *t == format!("Frida {FRIDA_VERSION} downloaded"))
        );
    }

    #[test]
    fn server_switch_sends_start_and_stop() {
        // Without Frida the switch can't be used, and says why.
        let mut b = Bench::new(DeviceKind::Research);
        b.tab.on_view(view(None, ServerHealth::Stopped, vec![]));
        assert!(b.drawn().iter().any(|t| t == NOT_DOWNLOADED));
        assert!(not_check(&b.click(SERVER_LABEL)).is_empty());
        let mut b = Bench::research();
        assert!(b.drawn().iter().any(|t| t == "Stopped"));
        let out = b.click(SERVER_LABEL);
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::StartServer(d)] if d == "d"),
            "{out:?}"
        );
        assert!(b.drawn().iter().any(|t| t == "Starting…"));
        b.tab.on_view(view(Some(FRIDA_VERSION), running(), vec![]));
        assert!(
            b.drawn()
                .iter()
                .any(|t| t == "Running on the device's 127.0.0.1:41234")
        );
        let out = b.click(SERVER_LABEL);
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::StopServer(d)] if d == "d"),
            "{out:?}"
        );
        // Not responding: the reason (plain) and Restart.
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Unhealthy("the server's process ended\u{1b}[2J".into()),
            vec![],
        ));
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Not responding: the server's process ended␛[2J"),
            "{shown:?}"
        );
        let out = b.click("Restart");
        assert!(matches!(
            not_check(&out).as_slice(),
            [FridaCommand::StartServer(_)]
        ));
        // While it runs, its health is asked for now and then.
        b.tab.on_view(view(Some(FRIDA_VERSION), running(), vec![]));
        b.pass(vec![]);
        b.now += CHECK_EVERY + 1.0;
        let (out, _) = b.pass(vec![]);
        assert!(matches!(
            frida(&out).as_slice(),
            [FridaCommand::CheckServer(_)]
        ));
    }

    #[test]
    fn use_with_my_tools_confirms_before_copy() {
        // Only for a running server.
        let mut b = Bench::research();
        assert!(b.drawn().iter().any(|t| t == NOT_RUNNING));
        assert!(not_check(&b.click(TOOLS_LABEL)).is_empty());
        assert!(!b.drawn().iter().any(|t| t == TOKEN_WARNING));
        b.tab.on_view(view(Some(FRIDA_VERSION), running(), vec![]));
        let out = b.click(TOOLS_LABEL);
        assert!(not_check(&out).is_empty(), "{out:?}");
        assert!(b.drawn().iter().any(|t| t == TOKEN_WARNING));
        // Cancel copies nothing.
        assert!(not_check(&b.click("Cancel")).is_empty());
        assert!(!b.drawn().iter().any(|t| t == TOKEN_WARNING));
        b.click(TOOLS_LABEL);
        let out = b.click(COPY_LABEL);
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::CopyServerAccess(d)] if d == "d"),
            "{out:?}"
        );
        assert!(!b.drawn().iter().any(|t| t == TOKEN_WARNING));
    }

    #[test]
    fn copy_server_access_never_shows_the_token() {
        let token = "tok-0123456789abcdef0123456789abcdef";
        let mut b = Bench::research();
        b.tab.on_view(view(Some(FRIDA_VERSION), running(), vec![]));
        b.click(TOOLS_LABEL);
        let out = b.click(COPY_LABEL);
        assert!(!format!("{out:?}").contains("tok-"));
        // The core answers with the secret: it goes to the clipboard only.
        let mut state = crate::view_state::ViewState::new();
        let effects = state.apply(aemu_core::Event::CopySecret {
            text: aemu_core::SecretText::new(format!("adb forward\n--token {token}")),
            note: aemu_core::SERVER_ACCESS_COPIED.into(),
        });
        assert!(matches!(
            effects.as_slice(),
            [crate::view_state::Effect::CopySecret(_)]
        ));
        assert!(!format!("{effects:?}").contains(token));
        // Nothing reaches the window, and the tab shows no part of it.
        assert!(state.window_events.is_empty());
        for (_, output) in [b.pass(vec![]), b.pass(vec![])] {
            for (t, _) in texts(&output) {
                assert!(!t.contains(token) && !t.contains("--token"), "{t}");
            }
            assert!(
                !output
                    .platform_output
                    .commands
                    .iter()
                    .any(|c| matches!(c, egui::OutputCommand::CopyText(t) if t.contains(token)))
            );
        }
        assert!(!format!("{:?}", b.tab).contains(token));
        assert!(
            state
                .messages
                .iter()
                .all(|m| !format!("{m:?}").contains(token))
        );
    }

    #[test]
    fn active_runs_show_coloured_line() {
        let line = |b: &mut Bench| {
            b.pass(vec![]);
            let (_, output) = b.pass(vec![]);
            output.shapes.iter().any(|c| match &c.shape {
                egui::Shape::Rect(r) => {
                    r.rect.height() <= 2.5
                        && r.rect.width() > 100.0
                        && (r.fill == crate::theme::DARK.accent
                            || r.fill == crate::theme::LIGHT.accent)
                }
                _ => false,
            })
        };
        let mut b = Bench::research();
        b.traces = Some(FakeTraces::with_device(
            "t1",
            vec![call("a.B.c", &[], None)],
        ));
        let trace = RunKind::Trace(vec![Preset::Crypto]);
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![run(1, trace.clone(), FridaRunState::Running)],
        ));
        assert!(line(&mut b), "a running run shows the line");
        b.tab.on_run(
            RunId(1),
            RunUpdate::State(FridaRunState::Ended("Stopped".into())),
        );
        assert!(!line(&mut b), "no line once every run ended");
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![run(2, trace, FridaRunState::Starting)],
        ));
        assert!(line(&mut b), "a starting run shows it too");
    }

    #[test]
    fn trace_table_values_are_sanitized() {
        // The tab's own rows: package names, hooked lists and end texts
        // from the device are plain text.
        let mut b = Bench::research();
        let mut r = run(
            1,
            RunKind::Bypass(vec![aemu_core::BypassPart::Unpin]),
            FridaRunState::Ended("Frida couldn't start: bad\u{1b}[31m".into()),
        );
        r.package = "com.evil\u{202e}gpj".into();
        r.hooked = vec!["okhttp3\u{0}CertificatePinner".into()];
        b.tab
            .on_view(view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![r]));
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "com.evilgpj"), "{shown:?}");
        assert!(shown.iter().any(|t| t == "Frida couldn't start: bad␛[31m"));
        b.click("com.evilgpj");
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Hooked: okhttp3␀CertificatePinner"),
            "{shown:?}"
        );
        for t in &shown {
            assert!(
                !t.contains('\u{1b}') && !t.contains('\u{202e}') && !t.contains('\u{0}'),
                "{t:?}"
            );
        }
        // And the trace table under them.
        b.traces = Some(FakeTraces::with_device(
            "t1",
            vec![call("a.B.c\u{1b}[2J", &["x\u{202e}y"], Some("\u{0}"))],
        ));
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "a.B.c␛[2J"), "{shown:?}");
        for t in &shown {
            assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'), "{t:?}");
        }
    }

    #[test]
    fn trace_filter_matches_args() {
        let mut b = Bench::research();
        b.traces = Some(FakeTraces::with_device(
            "t1",
            vec![
                call("okhttp3.Call.execute", &["https://api.test/login"], None),
                call("java.io.File.<init>", &["/data/x"], None),
            ],
        ));
        b.tab.traces.filter = "API.TEST".into();
        b.drawn();
        let apis: Vec<&str> = b.tab.traces.rows().iter().map(|e| e.api.as_str()).collect();
        assert_eq!(apis, ["okhttp3.Call.execute"]);
        // The filter is one of the tab's saved choices (no device text).
        let saved = b.tab.ui_state();
        assert_eq!(saved.trace_filter.as_deref(), Some("API.TEST"));
        let mut again = FridaTab::default();
        again.restore_ui(&saved);
        assert_eq!(again.traces.filter, "API.TEST");
        assert_eq!(again.presets, b.tab.presets);
    }

    #[test]
    fn script_errors_show_count_and_text() {
        let mut b = Bench::research();
        let trace = RunKind::Trace(vec![Preset::Crypto]);
        let mut r = run(5, trace, FridaRunState::Running);
        r.events = 10;
        r.dropped = 3;
        r.too_long = 2;
        b.tab
            .on_view(view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![r]));
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "10 calls"), "{shown:?}");
        assert!(
            shown.iter().any(|t| t == "3 dropped (2 lines too long)"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|t| t.contains("script error")));
        b.tab.on_run(
            RunId(5),
            RunUpdate::ScriptError("TypeError: x is null\u{1b}[31m\u{202e}".into()),
        );
        b.tab
            .on_run(RunId(5), RunUpdate::Trace(vec![call("a.B.c", &[], None)]));
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "1 script error"), "{shown:?}");
        assert!(shown.iter().any(|t| t == "11 calls"), "{shown:?}");
        // The latest text, plain, in the run's details.
        b.click("com.example.app");
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Latest script error: TypeError: x is null␛[31m"),
            "{shown:?}"
        );
        b.tab
            .on_run(RunId(5), RunUpdate::ScriptError("second".into()));
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "2 script errors"));
        assert!(shown.iter().any(|t| t == "Latest script error: second"));
        // Stop goes to the core for this run.
        let out = b.click("Stop");
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::StopRun { device, run }] if device == "d" && run.0 == 5),
            "{out:?}"
        );
    }

    /// Whether some drawn text contains `part`.
    fn shows(shown: &[String], part: &str) -> bool {
        shown.iter().any(|t| t.contains(part))
    }

    /// Opens the help (the fold is animated over a few frames).
    fn open_help(b: &mut Bench) -> Vec<String> {
        let out = b.click(HELP_TITLE);
        assert!(not_check(&out).is_empty(), "{out:?}");
        for _ in 0..30 {
            b.pass(vec![]);
        }
        b.drawn()
    }

    #[test]
    fn frida_help_is_closed_by_default() {
        let mut b = Bench::research();
        assert!(!b.tab.help_open);
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == HELP_TITLE), "{shown:?}");
        for (title, _) in help_steps() {
            assert!(!shown.iter().any(|t| *t == title), "{title} in {shown:?}");
        }
        // It is the tab's own state, never saved with the view settings.
        assert!(
            !format!("{:?}", b.tab.ui_state())
                .to_lowercase()
                .contains("help")
        );
    }

    #[test]
    fn frida_help_opens_and_lists_steps() {
        let mut b = Bench::research();
        let shown = open_help(&mut b);
        assert!(b.tab.help_open);
        for (title, body) in help_steps() {
            assert!(shown.iter().any(|t| *t == title), "{title} in {shown:?}");
            assert!(shown.contains(&body), "{body} in {shown:?}");
        }
        // The steps name the real buttons.
        for label in [
            UNPIN_LABEL,
            TRACE_LABEL,
            START_TRACE_LABEL,
            SERVER_LABEL,
            TOOLS_LABEL,
            ACCEPT_LABEL,
            download_label().as_str(),
            TOKEN_WARNING,
            TOO_MANY,
        ] {
            assert!(
                shows(&shown, &format!("\"{label}\"")) || shows(&shown, label),
                "{label}"
            );
        }
        assert!(shows(&shown, &format!("\"{UNPIN_LABEL}\"")));
        assert!(shows(&shown, &format!("\"{TRACE_LABEL}\"")));
        assert!(shows(&shown, FRIDA_VERSION));
        // Plain text: no Markdown markers.
        for (title, body) in help_steps() {
            for t in [title, body.as_str()] {
                assert!(
                    !t.contains("**") && !t.contains('`') && !t.contains("# "),
                    "{t}"
                );
            }
        }
        // A click on the title closes it again.
        b.click(HELP_TITLE);
        assert!(!b.tab.help_open);
    }

    #[test]
    fn frida_help_shows_on_play_store_devices_too() {
        let mut b = Bench::new(DeviceKind::PlayStore);
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == FRIDA_NEEDS_ROOT), "{shown:?}");
        assert!(shown.iter().any(|t| t == HELP_TITLE), "{shown:?}");
        let mut all = vec![];
        let shown = open_help(&mut b);
        all.extend(b.pass(vec![]).0);
        // Why Frida isn't available there.
        assert!(
            shown
                .iter()
                .any(|t| t.contains("Play Store") && t.contains("root")),
            "{shown:?}"
        );
        assert!(shows(&shown, &format!("\"{UNPIN_LABEL}\"")));
        // Still no server or trace, and nothing asked of Frida.
        for label in [SERVER_LABEL, TOOLS_LABEL, TRACE_LABEL] {
            assert!(!shown.iter().any(|t| t == label), "{label} in {shown:?}");
        }
        assert!(frida(&all).is_empty(), "{all:?}");
    }

    #[test]
    fn run_kinds_name_their_parts() {
        use aemu_core::BypassPart;
        assert_eq!(
            kind_text(&RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Root])),
            "Bypass: Unpin, Root detection"
        );
        assert_eq!(
            kind_text(&RunKind::Bypass(vec![BypassPart::Unpin])),
            "Bypass: Unpin"
        );
        assert_eq!(
            kind_text(&RunKind::Script {
                name: "probe".into(),
                also: vec![BypassPart::Screenshots],
            }),
            "Script: probe (also: Screenshots)"
        );
        // M7's runs (pre-flight #1).
        assert_eq!(
            kind_text(&RunKind::Watch {
                methods: vec!["a".into()],
                also: vec![],
            }),
            "Watch"
        );
        assert_eq!(
            kind_text(&RunKind::DexDump {
                also: vec![BypassPart::Unpin],
            }),
            "Dex dump (also: Unpin)"
        );
        assert_eq!(
            kind_text(&RunKind::Inspect(aemu_core::Inspect::Classes)),
            "Inspect: Classes"
        );
        assert_eq!(
            kind_text(&RunKind::Inspect(aemu_core::Inspect::Memory)),
            "Inspect: Memory"
        );
        assert_eq!(
            kind_text(&RunKind::Inspect(aemu_core::Inspect::Keystore)),
            "Inspect: Keystore"
        );
        // A part's report is merged once, as the core merges it.
        let mut tab = FridaTab {
            view: Some(view(
                None,
                ServerHealth::Stopped,
                vec![run(
                    1,
                    RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Root]),
                    FridaRunState::Running,
                )],
            )),
            ..FridaTab::default()
        };
        for _ in 0..2 {
            tab.on_run(
                RunId(1),
                RunUpdate::Hooks {
                    part: BypassPart::Root,
                    hooked: vec!["java.io.File.exists".into()],
                    missing: vec![],
                },
            );
        }
        let r = &tab.view.as_ref().unwrap().runs[0];
        assert_eq!(r.ready_parts, [BypassPart::Root]);
        assert_eq!(r.hooked, ["java.io.File.exists"]);
    }

    #[test]
    fn unpin_and_trace_need_an_app_and_send_their_commands() {
        let mut b = Bench::research();
        assert!(b.drawn().iter().any(|t| t == NO_APP));
        assert!(not_check(&b.click(UNPIN_LABEL)).is_empty());
        b.tab.package = Some("com.example.app".into());
        let out = b.click(UNPIN_LABEL);
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::Unpin { device, package }] if device == "d" && package == "com.example.app"),
            "{out:?}"
        );
        b.click(TRACE_LABEL);
        b.click("Attach to it");
        b.click("File");
        let out = b.click(START_TRACE_LABEL);
        assert!(
            matches!(not_check(&out).as_slice(), [FridaCommand::Trace { presets, spawn: false, .. }]
                if *presets == [Preset::Crypto, Preset::File, Preset::Network]),
            "{out:?}"
        );
        // No preset: Start trace says why.
        b.click(TRACE_LABEL);
        for p in ["Crypto", "File", "Network"] {
            b.click(p);
        }
        assert!(b.drawn().iter().any(|t| t == NO_PRESET));
        assert!(not_check(&b.click(START_TRACE_LABEL)).is_empty());
        // Four active runs: no fifth.
        let runs = (1..=4)
            .map(|i| {
                run(
                    i,
                    RunKind::Bypass(vec![aemu_core::BypassPart::Unpin]),
                    FridaRunState::Running,
                )
            })
            .collect();
        b.tab
            .on_view(view(Some(FRIDA_VERSION), ServerHealth::Stopped, runs));
        assert!(b.drawn().iter().any(|t| t == TOO_MANY));
        assert!(TOO_MANY.contains(&MAX_RUNS_PER_DEVICE.to_string()));
    }

    fn bypasses(out: &[Command]) -> Vec<(&str, &[BypassPart])> {
        frida(out)
            .into_iter()
            .filter_map(|c| match c {
                FridaCommand::Bypass {
                    device,
                    package,
                    parts,
                } if device == "d" => Some((package.as_str(), parts.as_slice())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn bypass_buttons_send_bypass_with_their_part() {
        let mut b = Bench::research();
        // No app chosen: they say why and send nothing.
        assert!(b.drawn().iter().any(|t| t == NO_APP));
        assert!(bypasses(&b.click(ROOT_LABEL)).is_empty());
        b.tab.package = Some("com.example.app".into());
        let out = b.click(ROOT_LABEL);
        assert_eq!(
            bypasses(&out),
            [("com.example.app", &[BypassPart::Root][..])],
            "{out:?}"
        );
        let out = b.click(SCREENSHOTS_LABEL);
        assert_eq!(
            bypasses(&out),
            [("com.example.app", &[BypassPart::Screenshots][..])],
            "{out:?}"
        );
        let out = b.click(ANTIFRIDA_LABEL);
        assert_eq!(
            bypasses(&out),
            [("com.example.app", &[BypassPart::AntiFrida][..])],
            "{out:?}"
        );
        let out = b.click(EMULATOR_LABEL);
        assert_eq!(
            bypasses(&out),
            [("com.example.app", &[BypassPart::Emulator][..])],
            "{out:?}"
        );
        // They sit with Unpin, which keeps its own command.
        let out = b.click(UNPIN_LABEL);
        assert!(matches!(
            not_check(&out).as_slice(),
            [FridaCommand::Unpin { .. }]
        ));
    }

    // M7 T26: the Flutter TLS part.

    #[test]
    fn flutter_button_sends_bypass_with_its_part() {
        let mut b = Bench::research();
        b.tab.package = Some("com.example.app".into());
        let out = b.click(FLUTTER_LABEL);
        assert_eq!(
            bypasses(&out),
            [("com.example.app", &[BypassPart::Flutter][..])],
            "{out:?}"
        );
        // The help names it.
        let help: String = help_steps().into_iter().map(|(_, t)| t).collect();
        assert!(help.contains(FLUTTER_LABEL), "{help}");
    }

    #[test]
    fn research_only() {
        let mut b = Bench::new(DeviceKind::PlayStore);
        b.tab.package = Some("com.example.app".into());
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == FLUTTER_LABEL), "{shown:?}");
        assert!(frida(&b.click(FLUTTER_LABEL)).is_empty());
        assert!(shown.iter().any(|t| t == FRIDA_NEEDS_ROOT), "{shown:?}");
    }

    /// Whether the proxy note's first line is drawn, and smaller than a
    /// button's label (never only on hover).
    fn proxy_note_shown(b: &mut Bench) -> bool {
        b.pass(vec![]);
        let drawn = sizes(&b.pass(vec![]).1);
        let label = drawn
            .iter()
            .find(|(t, _)| t == ROOT_LABEL)
            .map_or(0.0, |(_, s)| *s);
        drawn
            .iter()
            .find(|(t, _)| NOTE_FLUTTER_PROXY.starts_with(t.as_str()) && t.len() > 10)
            .is_some_and(|(_, size)| *size < label)
    }

    #[test]
    fn proxy_note_shown_when_no_redirect() {
        assert_eq!(
            flutter_proxy_note(&[BypassPart::Flutter], false),
            Some(NOTE_FLUTTER_PROXY)
        );
        assert_eq!(flutter_proxy_note(&[BypassPart::Flutter], true), None);
        assert_eq!(flutter_proxy_note(&[BypassPart::Unpin], false), None);
        let mut b = Bench::research();
        b.tab.package = Some("com.example.app".into());
        // No Flutter part running: no note.
        assert!(!proxy_note_shown(&mut b));
        for kind in [
            RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Flutter]),
            RunKind::Script {
                name: "probe".into(),
                also: vec![BypassPart::Flutter],
            },
        ] {
            b.tab.on_view(view(
                Some(FRIDA_VERSION),
                ServerHealth::Stopped,
                vec![run(3, kind.clone(), FridaRunState::Running)],
            ));
            b.tab.redirected.clear();
            assert!(proxy_note_shown(&mut b), "{kind:?}");
            // With the app's redirect on, the note goes.
            b.tab.redirected.insert("com.example.app".into());
            assert!(!proxy_note_shown(&mut b), "{kind:?}");
        }
        // Another app's Flutter run doesn't show it for this one, and an
        // ended run doesn't either.
        b.tab.redirected.clear();
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![run(
                3,
                RunKind::Bypass(vec![BypassPart::Flutter]),
                FridaRunState::Running,
            )],
        ));
        b.apps.push(PackageInfo {
            package: "com.other".into(),
            apk_path: "/data/app/o.apk".into(),
        });
        b.tab.package = Some("com.other".into());
        assert!(!proxy_note_shown(&mut b));
        b.tab.package = Some("com.example.app".into());
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![run(
                3,
                RunKind::Bypass(vec![BypassPart::Flutter]),
                FridaRunState::Ended("Stopped".into()),
            )],
        ));
        assert!(!proxy_note_shown(&mut b));
    }

    #[test]
    fn flutter_note_button_opens_consent_never_switches() {
        let mut b = Bench::research();
        b.tab.package = Some("com.example.app".into());
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![run(
                3,
                RunKind::Bypass(vec![BypassPart::Flutter]),
                FridaRunState::Running,
            )],
        ));
        assert!(b.drawn().iter().any(|t| t == REDIRECT_BUTTON));
        let out = b.click(REDIRECT_BUTTON);
        // It asks for the redirect's own consent; nothing is switched on.
        assert!(
            !out.iter().any(|c| matches!(c, Command::Redirect(_))),
            "{out:?}"
        );
        assert!(frida(&out).is_empty(), "{out:?}");
        assert_eq!(
            b.tab.take_redirect_ask().as_deref(),
            Some("com.example.app")
        );
        assert_eq!(b.tab.take_redirect_ask(), None);
        // Redirected: no note, no button.
        b.tab.redirected.insert("com.example.app".into());
        assert!(!b.drawn().iter().any(|t| t == REDIRECT_BUTTON));
        // The script editor's Run options say it too, with the same button,
        // while the Flutter part is ticked.
        b.tab.redirected.clear();
        b.tab
            .on_view(view(Some(FRIDA_VERSION), ServerHealth::Stopped, vec![]));
        b.tab.scripts.also = vec![BypassPart::Flutter];
        let note = super::super::scripts::run_options_note(&b.tab.scripts.also, false);
        assert_eq!(note, Some(NOTE_FLUTTER_PROXY));
        assert_eq!(
            super::super::scripts::run_options_note(&b.tab.scripts.also, true),
            None
        );
        assert_eq!(
            super::super::scripts::run_options_note(&[BypassPart::Root], false),
            None
        );
    }

    #[test]
    fn bypass_buttons_disabled_on_play_store_with_reason() {
        let mut b = Bench::new(DeviceKind::PlayStore);
        b.tab.package = Some("com.example.app".into());
        let shown = b.drawn();
        for label in [
            UNPIN_LABEL,
            ROOT_LABEL,
            SCREENSHOTS_LABEL,
            ANTIFRIDA_LABEL,
            EMULATOR_LABEL,
            FLUTTER_LABEL,
        ] {
            assert!(shown.iter().any(|t| t == label), "{label} in {shown:?}");
            let out = b.click(label);
            assert!(frida(&out).is_empty(), "{label}: {out:?}");
        }
        // The reason is text, under the buttons (not only on hover).
        let reasons = shown.iter().filter(|t| *t == FRIDA_NEEDS_ROOT).count();
        assert!(reasons >= 2, "the header and the buttons: {shown:?}");
    }

    #[test]
    fn bypass_disabled_while_script_runs_with_reason() {
        let mut b = Bench::research();
        b.tab.package = Some("com.example.app".into());
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![run(
                3,
                RunKind::Script {
                    name: "probe".into(),
                    also: vec![],
                },
                FridaRunState::Running,
            )],
        ));
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == SCRIPT_RUNS), "{shown:?}");
        for label in [
            UNPIN_LABEL,
            ROOT_LABEL,
            SCREENSHOTS_LABEL,
            ANTIFRIDA_LABEL,
            EMULATOR_LABEL,
            FLUTTER_LABEL,
        ] {
            assert!(not_check(&b.click(label)).is_empty(), "{label}");
        }
        // Another app is free.
        b.apps.push(PackageInfo {
            package: "com.other".into(),
            apk_path: "/data/app/o.apk".into(),
        });
        b.tab.package = Some("com.other".into());
        assert!(!b.drawn().iter().any(|t| t == SCRIPT_RUNS));
        assert_eq!(bypasses(&b.click(ROOT_LABEL)).len(), 1);
    }

    /// The font size of each text drawn.
    fn sizes(output: &egui::FullOutput) -> Vec<(String, f32)> {
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some((
                    t.galley.text().to_string(),
                    t.galley
                        .job
                        .sections
                        .first()
                        .map_or(0.0, |s| s.format.font_id.size),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn ui_notes_always_shown_as_small_text() {
        // Shown with no app chosen, with one, and on a Play Store device
        // (where the buttons are off): never only on hover.
        let mut research = Bench::research();
        let mut chosen = Bench::research();
        chosen.tab.package = Some("com.example.app".into());
        let mut store = Bench::new(DeviceKind::PlayStore);
        for b in [&mut research, &mut chosen, &mut store] {
            b.pass(vec![]);
            let drawn = sizes(&b.pass(vec![]).1);
            let label = drawn
                .iter()
                .find(|(t, _)| t == ROOT_LABEL)
                .map(|(_, s)| *s)
                .unwrap_or_else(|| panic!("{ROOT_LABEL} in {drawn:?}"));
            for note in BYPASS_NOTES {
                // A long note wraps: its first line starts the note.
                let size = drawn
                    .iter()
                    .find(|(t, _)| note.starts_with(t.as_str()) && t.len() > 10)
                    .map(|(_, s)| *s)
                    .unwrap_or_else(|| panic!("{note} in {drawn:?}"));
                assert!(size < label, "{note}: {size} vs {label}");
            }
        }
        assert_eq!(
            BYPASS_NOTES,
            [
                aemu_core::NOTE_DEFAULT_PORT,
                aemu_core::NOTE_ATTESTATION,
                aemu_core::NOTE_PROC_FILES
            ]
        );
    }

    fn script_run(id: u64, lines: u64) -> RunView {
        let mut r = run(
            id,
            RunKind::Script {
                name: "probe".into(),
                also: vec![BypassPart::Root],
            },
            FridaRunState::Running,
        );
        r.output_lines = lines;
        r
    }

    fn out_line(text: &str) -> OutputLine {
        OutputLine {
            at_ms: 1_797_494_887_123,
            kind: aemu_core::OutputKind::Console,
            text: text.into(),
        }
    }

    #[test]
    fn script_run_row_shows_name_and_parts() {
        let mut b = Bench::research();
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![
                script_run(1, 2),
                run(
                    2,
                    RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Screenshots]),
                    FridaRunState::Running,
                ),
            ],
        ));
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Script: probe (also: Root detection)"),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t == "Bypass: Unpin, Screenshots"),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == OUTPUT_LABEL), "{shown:?}");
        assert!(shown.iter().any(|t| t == "2 lines"), "{shown:?}");
        // A batch counts on the row.
        b.tab
            .on_run(RunId(1), RunUpdate::Output(vec![out_line("x")]));
        assert!(b.drawn().iter().any(|t| t == "3 lines"));
    }

    #[test]
    fn output_rows_sanitized_and_filterable() {
        let mut b = Bench::research();
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![script_run(1, 3)],
        ));
        let source = FakeOutput::default();
        source.lines.lock().unwrap().extend([
            out_line("Script loaded"),
            out_line("token=\u{202e}abc\u{1b}[31m"),
            out_line("login ok"),
        ]);
        b.output = Some(source);
        b.click(OUTPUT_LABEL);
        let shown = b.drawn();
        assert!(
            shown.iter().any(|t| t.ends_with("Script loaded")),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.ends_with("token=abc␛[31m")),
            "{shown:?}"
        );
        for t in &shown {
            assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'), "{t:?}");
        }
        // Pulled once on open, then batches are added.
        assert_eq!(*b.output.as_ref().unwrap().pulls.lock().unwrap(), 1);
        b.tab
            .on_run(RunId(1), RunUpdate::Output(vec![out_line("login failed")]));
        let shown = b.drawn();
        assert!(
            shown.iter().any(|t| t.ends_with("login failed")),
            "{shown:?}"
        );
        assert_eq!(*b.output.as_ref().unwrap().pulls.lock().unwrap(), 1);
        // The filter keeps the lines whose text holds it, in any case.
        b.tab.output.filter = "LOGIN".into();
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t.ends_with("login ok")));
        assert!(shown.iter().any(|t| t.ends_with("login failed")));
        assert!(
            !shown.iter().any(|t| t.ends_with("Script loaded")),
            "{shown:?}"
        );
        // Copy all copies the filtered lines as plain text.
        assert_eq!(b.tab.output.copy_text().lines().count(), 2);
        // The filter's text isn't saved with the window.
        let saved = format!("{:?}", b.tab.ui_state());
        assert!(!saved.contains("LOGIN"), "{saved}");
    }

    #[test]
    fn output_batch_already_pulled_is_not_shown_twice() {
        let at = |ms: i64, text: &str| OutputLine {
            at_ms: ms,
            kind: aemu_core::OutputKind::Console,
            text: text.into(),
        };
        let mut b = Bench::research();
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![script_run(1, 3)],
        ));
        let source = FakeOutput::default();
        source
            .lines
            .lock()
            .unwrap()
            .extend([at(1, "a"), at(2, "b"), at(2, "c")]);
        b.output = Some(source);
        b.click(OUTPUT_LABEL);
        b.drawn();
        // A batch the pull already held (still queued for the window),
        // then one with a new line at the same millisecond and a later one.
        b.tab
            .on_run(RunId(1), RunUpdate::Output(vec![at(2, "b"), at(2, "c")]));
        b.tab
            .on_run(RunId(1), RunUpdate::Output(vec![at(2, "d"), at(3, "e")]));
        let copied = b.tab.output.copy_text();
        let texts: Vec<&str> = copied
            .lines()
            .map(|l| l.rsplit("  ").next().unwrap())
            .collect();
        assert_eq!(texts, ["a", "b", "c", "d", "e"], "{copied}");
        // Later batches are kept whole, repeats included.
        b.tab.on_run(RunId(1), RunUpdate::Output(vec![at(3, "e")]));
        assert_eq!(b.tab.output.copy_text().lines().count(), 6);
    }

    #[test]
    fn save_output_uses_picker() {
        let mut b = Bench::research();
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            ServerHealth::Stopped,
            vec![script_run(1, 0)],
        ));
        b.click(OUTPUT_LABEL);
        b.tab.output.filter = "ok".into();
        let out = b.click(SAVE_OUTPUT_LABEL);
        assert!(out.is_empty(), "the picker first: {out:?}");
        let pick = b.pick.take().expect("a picker");
        assert_eq!(
            pick,
            crate::pickers::Pick::SaveFridaOutput {
                run: RunId(1),
                filter: aemu_core::OutputFilter("ok".into()),
            }
        );
        // The path chosen becomes the core's command; cancelled: nothing.
        assert!(crate::pickers::commands_for("d", &pick, vec![]).is_empty());
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/o.txt".into()]);
        assert!(
            matches!(cmds.as_slice(), [Command::Frida(FridaCommand::SaveOutput { device, run, filter, dest })]
                if device == "d" && run.0 == 1 && filter.0 == "ok" && dest.ends_with("o.txt")),
            "{cmds:?}"
        );
    }

    #[test]
    fn script_text_never_in_ui_state() {
        let mut tab = FridaTab::default();
        tab.scripts
            .open_template("hook-x".into(), "SECRET_BODY".into(), None);
        assert_eq!(tab.ui_state().script, None, "an unsaved script has no name");
        tab.scripts.open = Some(super::super::scripts::OpenScript {
            name: Some("probe".into()),
            hint: "probe".into(),
            text: "SECRET_BODY".into(),
            dirty: false,
            abi: None,
        });
        let saved = tab.ui_state();
        assert_eq!(saved.script.as_deref(), Some("probe"));
        assert!(!format!("{saved:?}").contains("SECRET_BODY"));
        assert!(!format!("{tab:?}").contains("SECRET_BODY"));
        // Restored, the name is opened once the list shows it.
        let mut again = FridaTab::default();
        again.restore_ui(&saved);
        assert_eq!(again.scripts.selected_name().as_deref(), Some("probe"));
    }

    /// The app matches the core (M7 §9): a script or a watch may start
    /// beside an inspection, never beside another long run; a listing
    /// waits only for another inspection.
    #[test]
    fn script_and_watch_allowed_beside_an_inspect_run() {
        let inspect = run(
            1,
            RunKind::Inspect(aemu_core::Inspect::Classes),
            FridaRunState::Running,
        );
        let mut t = FridaTab {
            package: Some("com.example.app".into()),
            ..FridaTab::default()
        };
        t.on_view(view(Some(FRIDA_VERSION), running(), vec![inspect]));
        assert_eq!(t.script_availability(DeviceKind::Research), Ok(()));
        assert_eq!(t.watch_availability(DeviceKind::Research), Ok(()));
        assert_eq!(t.list_availability(DeviceKind::Research), Err(INSPECT_RUNS));
        let watch = run(
            2,
            RunKind::Watch {
                methods: vec!["La/B;->m()V".into()],
                also: vec![],
            },
            FridaRunState::Running,
        );
        t.on_view(view(Some(FRIDA_VERSION), running(), vec![watch]));
        assert_eq!(
            t.script_availability(DeviceKind::Research),
            Err(APP_HAS_RUN)
        );
        assert_eq!(t.watch_availability(DeviceKind::Research), Err(APP_HAS_RUN));
        assert_eq!(t.list_availability(DeviceKind::Research), Ok(()));
        assert_eq!(
            t.list_availability(DeviceKind::PlayStore),
            Err(FRIDA_NEEDS_ROOT)
        );
    }

    /// `RunUpdate::Inspect` carries counts; the tab pulls the values, keeps
    /// a watch's rows past the run's end and drops them on a device stop.
    #[test]
    fn inspect_updates_pull_listing_and_calls() {
        use super::super::watch::testing::{FakeInspect, call};
        let watch_kind = RunKind::Watch {
            methods: vec!["La/B;->m()V".into()],
            also: vec![],
        };
        let mut t = FridaTab::default();
        t.on_view(view(
            Some(FRIDA_VERSION),
            running(),
            vec![
                run(
                    1,
                    RunKind::Inspect(aemu_core::Inspect::Classes),
                    FridaRunState::Running,
                ),
                run(2, watch_kind, FridaRunState::Running),
            ],
        ));
        let src = FakeInspect::default().with_listing(
            "com.example.app",
            aemu_core::ClassListing {
                prefix: "com.example.app".into(),
                classes: vec![],
                partial: vec![],
            },
        );
        src.add(RunId(2), vec![call(1, &["v"], None), call(2, &["w"], None)]);
        t.on_run(
            RunId(1),
            RunUpdate::Inspect(InspectUpdate::Classes {
                classes: 0,
                methods: 0,
                partial: false,
            }),
        );
        t.on_run(
            RunId(2),
            RunUpdate::Inspect(InspectUpdate::Watched { new: 2 }),
        );
        t.pull_inspect("d", &src);
        assert!(t.classes.listing().is_some());
        assert_eq!(t.watch.calls(RunId(2)), 2);
        let events = t.view.as_ref().unwrap().runs[1].events;
        assert_eq!(events, 2);
        // The run's last batch is flushed, then the run ends, before the
        // app pulls: the core keeps an ended run's calls, so the late pull
        // still finds them and the row's count matches the calls shown.
        src.add(RunId(2), vec![call(3, &["x"], None)]);
        t.on_run(
            RunId(2),
            RunUpdate::Inspect(InspectUpdate::Watched { new: 1 }),
        );
        t.on_run(
            RunId(2),
            RunUpdate::State(FridaRunState::Ended("Stopped".into())),
        );
        t.pull_inspect("d", &src);
        let events = t.view.as_ref().unwrap().runs[1].events;
        assert_eq!(events, 3);
        assert_eq!(
            t.watch.calls(RunId(2)) as u64,
            events,
            "rows match the row's count"
        );
        src.forget(RunId(2));
        t.pull_inspect("d", &src);
        assert_eq!(t.watch.calls(RunId(2)), 3, "kept after the core forgot");
        t.device_stopped();
        assert_eq!(t.watch.calls(RunId(2)), 0);
        assert!(t.classes.listing().is_none());
    }

    // ---- loaded code (M7 F6, D6.4) ----

    const COPY: &str = "/data/tmp/dexdump-1/d-0.dex";

    fn dump(
        source: DumpSource,
        state: DumpState,
        checked: Option<Result<DumpKind, String>>,
    ) -> DumpRow {
        DumpRow {
            source,
            size: 70_000,
            sha256: "ab".repeat(32),
            at_ms: 1_700_000_000_123,
            stack: vec![
                "com.example.app.Loader.load(Loader.java:12)".into(),
                "com.example.app.Main.onCreate(Main.java:3)".into(),
            ],
            state,
            checked,
        }
    }

    fn pulled(checked: Option<Result<DumpKind, String>>) -> DumpRow {
        dump(
            DumpSource::Memory { n: 0 },
            DumpState::Pulled(COPY.into()),
            checked,
        )
    }

    /// A research tab with DEX dump run 5 of `com.example.app`, its rows
    /// `rows` pulled from a fake core.
    fn dump_bench(rows: Vec<DumpRow>, meta: DumpMeta) -> Bench {
        use super::super::watch::testing::FakeInspect;
        let mut b = Bench::research();
        b.tab.package = Some("com.example.app".into());
        b.tab.on_view(view(
            Some(FRIDA_VERSION),
            running(),
            vec![run(
                5,
                RunKind::DexDump { also: vec![] },
                FridaRunState::Running,
            )],
        ));
        let src = FakeInspect::default();
        let n = u32::try_from(rows.len()).unwrap();
        src.set_dumps(RunId(5), rows, meta);
        b.tab.on_run(
            RunId(5),
            RunUpdate::Inspect(InspectUpdate::Dumped {
                rows: n,
                pulling: 0,
                partial: false,
            }),
        );
        b.tab.pull_inspect("d", &src);
        b
    }

    #[test]
    fn open_in_workbench_disabled_until_checked() {
        // Each state's reason, or open.
        assert_eq!(
            dump_open_state(&pulled(None)),
            Err(DUMP_CHECKING.to_owned())
        );
        assert_eq!(dump_open_state(&pulled(Some(Ok(DumpKind::Dex)))), Ok(()));
        assert_eq!(
            dump_open_state(&pulled(Some(Ok(DumpKind::Archive)))),
            Ok(())
        );
        // A file that fails the check still opens, for its hex (D6.4).
        let failed = pulled(Some(Err("Not a DEX we can read: damaged header".into())));
        assert_eq!(dump_open_state(&failed), Ok(()));
        let memory = DumpSource::Memory { n: 1 };
        assert_eq!(
            dump_open_state(&dump(memory.clone(), DumpState::Pulling, None)),
            Err(DUMP_COPYING.to_owned())
        );
        assert_eq!(
            dump_open_state(&dump(memory.clone(), DumpState::Outside, None)),
            Err(aemu_core::DUMP_OUTSIDE.to_owned())
        );
        assert_eq!(
            dump_open_state(&dump(memory.clone(), DumpState::Duplicate, None)),
            Err(DUMP_SAME.to_owned())
        );
        assert_eq!(
            dump_open_state(&dump(
                memory,
                DumpState::Failed("Over 128 MiB\u{202e}, so".into()),
                None
            )),
            Err("Over 128 MiB, so".to_owned())
        );
        // In the tab: the button with its reason as text, and a click
        // that opens nothing.
        let mut b = dump_bench(vec![pulled(None)], DumpMeta::default());
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == OPEN_DUMP_LABEL), "{shown:?}");
        assert!(shown.iter().any(|t| t == DUMP_CHECKING), "{shown:?}");
        b.click(OPEN_DUMP_LABEL);
        assert!(b.tab.take_workbench_opens().is_empty());
        // Checked: the click asks for a workbench of exactly that copy.
        let mut b = dump_bench(vec![pulled(Some(Ok(DumpKind::Dex)))], DumpMeta::default());
        assert!(!b.drawn().iter().any(|t| t == DUMP_CHECKING));
        b.click(OPEN_DUMP_LABEL);
        assert_eq!(
            b.tab.take_workbench_opens(),
            vec![aemu_core::WorkbenchSource::Dumped {
                device: "d".into(),
                package: "com.example.app".into(),
                files: vec![COPY.into()],
            }]
        );
        assert!(b.tab.take_workbench_opens().is_empty(), "asked once");
        // A failed check says why, as text, and still opens for its hex.
        let mut b = dump_bench(vec![failed], DumpMeta::default());
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Not a DEX we can read: damaged header"),
            "{shown:?}"
        );
        b.click(OPEN_DUMP_LABEL);
        assert_eq!(b.tab.take_workbench_opens().len(), 1);
        // Two checked copies: "Open all" opens both in one workbench.
        let second = dump(
            DumpSource::Memory { n: 1 },
            DumpState::Pulled("/data/tmp/dexdump-1/d-1.dex".into()),
            Some(Ok(DumpKind::Dex)),
        );
        let mut b = dump_bench(
            vec![pulled(Some(Ok(DumpKind::Dex))), second, pulled(None)],
            DumpMeta::default(),
        );
        b.click(OPEN_ALL_DUMPS_LABEL);
        match b.tab.take_workbench_opens().as_slice() {
            [aemu_core::WorkbenchSource::Dumped { files, .. }] => assert_eq!(files.len(), 2),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn dump_list_shows_in_memory_size_sha_time_stack() {
        let file = dump(
            DumpSource::File {
                path: "/data/data/com.example.app/files/\u{202e}p\u{7}.jar".into(),
                loader: "dalvik.system.DexClassLoader".into(),
            },
            DumpState::Pulled("/data/tmp/dexdump-1/d-1.jar".into()),
            Some(Ok(DumpKind::Archive)),
        );
        let meta = DumpMeta {
            refused: 2,
            lost: 1,
            ..DumpMeta::default()
        };
        let mut b = dump_bench(vec![pulled(Some(Ok(DumpKind::Dex))), file], meta);
        let shown = b.drawn();
        let has = |part: &str| shown.iter().any(|t| t.contains(part));
        assert!(shown.iter().any(|t| t == "in memory"), "{shown:?}");
        assert!(
            has("/data/data/com.example.app/files/p\u{2407}.jar"),
            "{shown:?}"
        );
        assert!(!has("\u{202e}") && !has("\u{7}"), "device text made plain");
        assert!(has("dalvik.system.DexClassLoader"), "{shown:?}");
        assert!(has("70 000 bytes"), "{shown:?}");
        assert!(has(&"ab".repeat(32)), "{shown:?}");
        // The host time, on the 24-hour clock.
        let time = aemu_core::output_clock(1_700_000_000_123);
        assert!(has(&time), "{shown:?}");
        let hour: u32 = time[..2].parse().unwrap();
        assert!(hour < 24 && !time.contains('M'));
        // Partial counts said as text.
        assert!(has("Partial: 2 refused, 1 lost"), "{shown:?}");
        // The stack is text, one frame a line, behind a click (never a
        // hover).
        assert!(!has("Loader.load"));
        b.click("Stack (2 frames)");
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t.contains("com.example.app.Loader.load(Loader.java:12)")),
            "{shown:?}"
        );
        // Memory only: the view's Debug has counts, never the rows' text.
        let debug = format!("{:?}", b.tab);
        assert!(
            !debug.contains("in memory") && !debug.contains("Loader") && !debug.contains("abab")
        );
        // Gone with the device.
        b.tab.device_stopped();
        assert!(format!("{:?}", b.tab.dumps).contains("runs: 0, rows: 0"));
    }

    #[test]
    fn record_loaded_code_asks_consent_every_time() {
        let mut b = Bench::research();
        b.tab.package = Some("com.example.app".into());
        assert!(
            frida(&b.click(RECORD_DUMPS_LABEL)).is_empty(),
            "nothing before consent"
        );
        let question = aemu_core::consent_text(
            &RunKind::DexDump { also: vec![] },
            "com.example.app",
            &aemu_core::ConsentFacts::default(),
        );
        assert!(b.drawn().contains(&question));
        let out = b.click(super::super::classes::CONSENT_RUN);
        match frida(&out).as_slice() {
            [
                FridaCommand::DexDump {
                    device,
                    package,
                    spawn,
                    also,
                },
            ] => {
                assert_eq!(
                    (device.as_str(), package.as_str()),
                    ("d", "com.example.app")
                );
                assert!(*spawn, "spawned by default");
                assert!(also.is_empty());
            }
            other => panic!("{other:?}"),
        }
        assert!(!b.drawn().contains(&question), "a consent is used once");
        // Without an app the button says why, as text.
        let mut b = Bench::research();
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == RECORD_DUMPS_LABEL));
        assert!(shown.iter().any(|t| t == NO_APP));
    }
}
