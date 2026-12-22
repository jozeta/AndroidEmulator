//! The APK report sections of the Apps tab: the manifest summary, the
//! permissions, the exported components and the package facts of an app (or
//! of an APK file chosen on this computer). Everything shown comes out of an
//! APK, which is untrusted: every string goes through `clean` (control and
//! bidi characters made harmless, cut to a limit) and is drawn as plain text.
//! Long lists draw only the rows on screen.
//!
//! M7 F10: each note shows its MASVS category and MASTG tests and offers
//! "Not an issue…" (keyed by package and the note's text); the exported
//! components say the tests of each unprotected kind.

use super::assessment::{
    SuppressAction, SuppressCtx, suppress_control, suppress_header, tag_label, tag_text,
};
use super::deeplinks::{DeepLinksPane, show_deep_links, try_form};
use super::launcher::{LauncherForm, NO_DEVICE, action_buttons, show_launcher};
use super::marks::{TextMarks, append_marked};
use super::menu::small_note;
use super::sweep::{SweepPane, show_sweep};
use super::viewer::next_request;
use crate::model::format_bytes;
use crate::theme::palette_of;
use crate::widgets::muted;
use aemu_core::{
    AppLinkState, AppReport, ClassifiedPermission, Command, ComponentKind, DeepLinkRow, Exported,
    ExportedComponent, FLAG_PRIVILEGED, Highlighter, MAX_MATCH_TEXT, MasvsSource, NOTE_INCOMPLETE,
    NOTE_NSC_INCOMPLETE, Note, NoteLevel, PackageFacts, PermissionClass, Protection,
    ProtectionBase, ReportItem, ReportSection, SuppressKey, ToolCommand, ToolUpdate, UserError,
    WorkbenchCommand, WorkbenchId, WorkbenchSource, WorkbenchSummary, WorkbenchUpdate, masvs_for,
    sanitize_line,
};
use egui::text::{LayoutJob, TextWrapping};
use egui::{
    Align, Button, CollapsingHeader, Id, Label, Layout, Response, RichText, ScrollArea, Sense,
    TextEdit, TextStyle, Ui, vec2,
};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The last request or window id given; ids only grow.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Characters of one value shown in the summary grid.
const VALUE_LIMIT: usize = 160;
/// Characters of a name shown in a list row.
const NAME_LIMIT: usize = 200;
/// Characters of a note shown.
const NOTE_LIMIT: usize = 400;
/// Characters of a manifest line shown.
const LINE_LIMIT: usize = 2_000;
/// Most manifest lines kept for the text view.
const MAX_LINES: usize = 50_000;
/// Most matching lines a find lists.
const MAX_FOUND: usize = 5_000;
/// Height of a scrolling list.
const LIST_HEIGHT: f32 = 260.0;
/// Padding inside a row.
const ROW_PAD: f32 = 6.0;
/// Space between a row's marks.
const MARK_GAP: f32 = 10.0;
/// DEX entries Android doesn't load, named in the Workbench section.
const MAX_NOT_LOADED_SHOWN: usize = 8;
/// Shown for a value the APK doesn't give.
const DASH: &str = "–";

/// Where the report comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Source {
    /// An app installed on the device.
    App(String),
    /// An APK file on this computer.
    File(PathBuf),
}

#[derive(Debug, Clone)]
pub enum ReportState {
    /// Not asked for yet (the sections have not been opened).
    Idle,
    Loading,
    Loaded(Arc<AppReport>),
    Failed(UserError),
}

/// The manifest as text, ready to scroll and search.
#[derive(Debug, Default)]
struct ManifestText {
    lines: Vec<String>,
    /// Lines were left out ([`MAX_LINES`]) or the report cut the text.
    cut: bool,
    find: String,
    /// The lines that contain `find` (lower-cased), worked out once per query.
    found: Option<(String, Vec<usize>)>,
}

/// One report on show: its state and what the user typed into its filters.
#[derive(Debug)]
pub struct ReportView {
    /// The device the commands go to (not used for a file).
    pub device: String,
    pub source: Source,
    pub state: ReportState,
    /// Whether the sections start open (a file's window shows them at once;
    /// an app's report waits until the user opens it).
    pub default_open: bool,
    pub permission_filter: String,
    pub component_filter: String,
    pub entry_filter: String,
    /// The id of the analysis asked for last: only its answer is taken.
    pub request: u64,
    /// This view's own id (a window's id and scroll state follow it).
    pub uid: u64,
    /// The last copy had to use the cleaned form of a name.
    copy_note: bool,
    manifest: Option<ManifestText>,
    /// The highlight words every shown line is marked with.
    hl: Arc<Highlighter>,
    marks: TextMarks,
    /// A jump's section, opened (with the header over it) in the next pass
    /// that draws the report; dropped if the report fails.
    pub pending_section: Option<ReportSection>,
    /// A jump opens the header once (the user can fold it again while the
    /// report loads).
    open_header: bool,
    /// The launcher form open under the exported components, if any.
    pub launcher: Option<LauncherForm>,
    /// Launches go through `su 2000` (a Research device).
    pub shell_user: bool,
    /// The Workbench section's counts: a short session of its own.
    wb: WorkbenchProbe,
    /// "Open in workbench" was clicked: the app opens the window.
    wb_open: Option<WorkbenchSource>,
    /// The Deep links section: the catalogue and the App Links state.
    pub deep_links: DeepLinksPane,
    /// The workspace's suppressions (set by the window each pass).
    pub suppress: SuppressCtx,
    /// The exported activity sweep and its sheet (memory only).
    pub sweep: SweepPane,
    /// What the notes' "Not an issue…" controls asked for.
    actions: Vec<SuppressAction>,
}

/// An app report's notes and unprotected exported components as report
/// items (M7 F10).
pub fn report_items(r: &AppReport) -> Vec<ReportItem> {
    let package = &r.manifest.package;
    r.notes
        .iter()
        .map(|n| ReportItem::note(package, &n.text))
        .chain(
            r.exported
                .iter()
                .filter(|c| c.unprotected)
                .map(|c| ReportItem::exported(c.component.kind, &c.component.name)),
        )
        .collect()
}

impl ReportView {
    /// What the notes' "Not an issue…" controls asked for since last taken.
    pub fn take_actions(&mut self) -> Vec<SuppressAction> {
        std::mem::take(&mut self.actions)
    }

    /// The highlight words to mark the report with.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.hl = Arc::clone(hl);
    }

    /// Opens section `section` (and the report's header) in the next pass:
    /// a jump to a match in it.
    pub fn open_section(&mut self, section: ReportSection) {
        self.manifest = None;
        self.pending_section = Some(section);
        self.open_header = true;
    }

    /// The report, once it has arrived.
    pub fn report(&self) -> Option<&Arc<AppReport>> {
        match &self.state {
            ReportState::Loaded(r) => Some(r),
            _ => None,
        }
    }

    pub fn for_app(device: &str, package: &str) -> ReportView {
        ReportView::new(device, Source::App(package.to_owned()), false)
    }

    /// A report of a file; call [`ReportView::request`] to ask for it.
    pub fn for_file(device: &str, path: PathBuf) -> ReportView {
        ReportView::new(device, Source::File(path), true)
    }

    fn new(device: &str, source: Source, default_open: bool) -> ReportView {
        let package = match &source {
            Source::App(p) => p.clone(),
            Source::File(_) => String::new(),
        };
        ReportView {
            device: device.to_owned(),
            source,
            state: ReportState::Idle,
            default_open,
            permission_filter: String::new(),
            component_filter: String::new(),
            entry_filter: String::new(),
            request: 0,
            uid: next_id(),
            copy_note: false,
            manifest: None,
            hl: Arc::new(Highlighter::empty()),
            marks: TextMarks::default(),
            pending_section: None,
            open_header: false,
            launcher: None,
            shell_user: false,
            wb: WorkbenchProbe::default(),
            wb_open: None,
            deep_links: DeepLinksPane::default(),
            suppress: SuppressCtx::default(),
            sweep: SweepPane::new(&package),
            actions: Vec::new(),
        }
    }

    /// Asks for the analysis once: a view that has asked (or answered) does
    /// not ask again until [`ReportView::retry`].
    pub fn request(&mut self, out: &mut Vec<Command>) {
        if !matches!(self.state, ReportState::Idle) {
            return;
        }
        self.request = next_id();
        let cmd = match &self.source {
            Source::App(package) => ToolCommand::AnalyzeApp(package.clone(), self.request),
            Source::File(path) => ToolCommand::AnalyzeApkFile(path.clone(), self.request),
        };
        out.push(Command::Tool {
            id: self.device.clone(),
            cmd,
        });
        self.state = ReportState::Loading;
    }

    /// Asks again after a failure.
    pub fn retry(&mut self, out: &mut Vec<Command>) {
        if matches!(self.state, ReportState::Failed(_)) {
            self.state = ReportState::Idle;
            self.request(out);
        }
    }

    /// Whether the answer is awaited.
    pub fn loading(&self) -> bool {
        matches!(self.state, ReportState::Loading)
    }

    /// The report of request `id` arrived; another request's, a late one
    /// or one nobody asked for is ignored.
    pub fn loaded(&mut self, id: u64, report: Arc<AppReport>) {
        if self.loading() && id == self.request {
            self.state = ReportState::Loaded(report);
            self.deep_links = DeepLinksPane::default();
        }
    }

    /// The analysis failed or stopped; the reason is shown with Try again.
    pub fn failed(&mut self, id: u64, error: UserError) {
        if self.loading() && id == self.request {
            self.state = ReportState::Failed(error);
            self.pending_section = None;
        }
    }

    /// What the workbench opens for this report.
    pub fn workbench_source(&self) -> WorkbenchSource {
        match &self.source {
            Source::App(package) => WorkbenchSource::App {
                device: self.device.clone(),
                package: package.clone(),
            },
            Source::File(path) => WorkbenchSource::File(path.clone()),
        }
    }

    /// "Open in workbench": the app opens the window (see
    /// [`ReportView::take_workbench_open`]).
    pub fn open_in_workbench(&mut self) {
        self.wb_open = Some(self.workbench_source());
    }

    /// The workbench to open, once.
    pub fn take_workbench_open(&mut self) -> Option<WorkbenchSource> {
        self.wb_open.take()
    }

    /// An answer of the core's workbench for this report's summary
    /// session: the commands it calls for, or the update back when it
    /// isn't this report's.
    pub fn workbench_update(
        &mut self,
        id: WorkbenchId,
        request: u64,
        update: WorkbenchUpdate,
    ) -> Result<Vec<Command>, WorkbenchUpdate> {
        self.wb.answer(id, request, update)
    }

    /// The view goes: what its summary session leaves to clean up.
    pub fn abandon(&mut self) -> Leftover {
        self.wb.abandon()
    }

    /// An App Links answer for `package`: taken when this is that app's
    /// report and it asked; false otherwise.
    pub fn app_links_update(
        &mut self,
        package: &str,
        result: &Result<Vec<(String, AppLinkState)>, String>,
    ) -> bool {
        matches!(&self.source, Source::App(p) if p == package)
            && self.deep_links.take_answer(result)
    }

    /// "Try" on a deep link: the launcher's Open link form for its
    /// activity, and the Exported components section opened on it.
    fn try_deep_link(&mut self, report: &AppReport, row: &DeepLinkRow) {
        if let Some(form) = try_form(report, row) {
            self.launcher = Some(form);
            self.pending_section = Some(ReportSection::Exported);
        }
    }

    /// A launch's answer for this report's form; false when not its own.
    pub fn launch_update(&mut self, update: &ToolUpdate) -> bool {
        self.launcher
            .as_mut()
            .is_some_and(|f| f.take_update(update))
    }
}

/// What a gone report's summary session leaves: a `Close` to send, or the
/// open request whose id hasn't come yet (closed when it does).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Leftover {
    pub close: Option<WorkbenchId>,
    pub orphan: Option<u64>,
}

/// Where the Workbench section's counts are.
#[derive(Debug, Default)]
enum ProbeState {
    /// Not asked yet (the section hasn't been opened).
    #[default]
    Idle,
    /// The session opens (the APK is pulled or copied, then read).
    Opening,
    /// The session is open and its summary asked for.
    Asking,
    Done(WorkbenchSummary),
    Failed(String),
}

/// The Workbench section's short session: opened when the section first
/// opens, asked for its `Summary`, and closed as soon as that (or a
/// failure) comes. Its requests come from the same sequence as the
/// workbench windows', so the app can't mistake one for the other.
#[derive(Debug, Default)]
struct WorkbenchProbe {
    state: ProbeState,
    open_request: u64,
    /// The session's id, from the open's first answer until it is closed.
    id: Option<WorkbenchId>,
    ask: u64,
    progress: Option<String>,
}

impl WorkbenchProbe {
    /// The `Open` to send, the first time only.
    fn start(&mut self, source: WorkbenchSource) -> Option<Command> {
        if !matches!(self.state, ProbeState::Idle) {
            return None;
        }
        self.open_request = next_request();
        self.state = ProbeState::Opening;
        self.progress = None;
        Some(Command::Workbench(WorkbenchCommand::Open {
            source,
            request: self.open_request,
        }))
    }

    /// Asks again after a failure (in the next pass that draws it).
    fn retry(&mut self) {
        if matches!(self.state, ProbeState::Failed(_)) {
            self.state = ProbeState::Idle;
        }
    }

    fn fail(&mut self, e: &UserError) -> Vec<Command> {
        self.state = ProbeState::Failed(crate::workbench::user_text(e));
        // A refused open's id names no session: closing it does nothing.
        self.id
            .take()
            .map(|id| Command::Workbench(WorkbenchCommand::Close(id)))
            .into_iter()
            .collect()
    }

    fn answer(
        &mut self,
        id: WorkbenchId,
        request: u64,
        update: WorkbenchUpdate,
    ) -> Result<Vec<Command>, WorkbenchUpdate> {
        let known = self.id.is_none_or(|k| k == id);
        match self.state {
            ProbeState::Opening if request == self.open_request && known => {
                self.id = Some(id);
                Ok(match update {
                    WorkbenchUpdate::Progress(t) => {
                        self.progress = Some(clean(&t, NOTE_LIMIT));
                        vec![]
                    }
                    WorkbenchUpdate::Opened { .. } => {
                        self.ask = next_request();
                        self.state = ProbeState::Asking;
                        vec![Command::Workbench(WorkbenchCommand::Summary {
                            id,
                            request: self.ask,
                        })]
                    }
                    WorkbenchUpdate::Failed(e) => self.fail(&e),
                    _ => vec![],
                })
            }
            ProbeState::Asking if request == self.ask && self.id == Some(id) => Ok(match update {
                WorkbenchUpdate::Summary(s) => {
                    self.state = ProbeState::Done(s);
                    self.id = None;
                    vec![Command::Workbench(WorkbenchCommand::Close(id))]
                }
                WorkbenchUpdate::Failed(e) => self.fail(&e),
                _ => vec![],
            }),
            // The core removed the session (the app changed on the device).
            ProbeState::Opening | ProbeState::Asking if request == 0 && self.id == Some(id) => {
                Ok(match update {
                    WorkbenchUpdate::Failed(e) => {
                        let _ = self.fail(&e);
                        vec![]
                    }
                    _ => vec![],
                })
            }
            _ => Err(update),
        }
    }

    /// The view goes: the session to close, or the open whose id hasn't
    /// come yet.
    fn abandon(&mut self) -> Leftover {
        let left = match self.state {
            ProbeState::Opening | ProbeState::Asking => match self.id {
                Some(id) => Leftover {
                    close: Some(id),
                    orphan: None,
                },
                None => Leftover {
                    close: None,
                    orphan: Some(self.open_request),
                },
            },
            _ => Leftover::default(),
        };
        self.id = None;
        self.state = ProbeState::Idle;
        left
    }
}

fn plural(n: u32, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The summary's counts as lines of the app's own words.
pub fn summary_lines(s: &WorkbenchSummary) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{} · {} · {}",
            plural(s.dex_files, "DEX file", "DEX files"),
            plural(s.classes, "class", "classes"),
            plural(s.methods, "method", "methods")
        ),
        format!(
            "{} · {}",
            plural(s.libs, "native library", "native libraries"),
            plural(s.jni_exports, "JNI export", "JNI exports")
        ),
        plural(s.likely_secrets, "likely secret", "likely secrets"),
    ];
    if s.likely_secrets > 0 {
        lines.push("The workbench's Strings tab lists them (Find likely secrets).".to_owned());
    }
    lines
}

// ---- Text helpers (everything from the APK goes through `clean`) --------

/// Plain, one-line text of an APK string: control and invisible characters
/// (bidi marks too) made harmless, cut to `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    let plain = sanitize_line(text, false);
    match plain.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &plain[..i]),
        None => plain,
    }
}

fn number_or_dash(n: Option<impl ToString>) -> String {
    n.map_or_else(|| DASH.to_owned(), |n| n.to_string())
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

pub fn class_label(class: PermissionClass) -> &'static str {
    match class {
        PermissionClass::Dangerous => "dangerous",
        PermissionClass::Signature => "signature",
        PermissionClass::Normal => "normal",
        PermissionClass::Custom => "custom",
        PermissionClass::Unknown => "other app's",
    }
}

/// The level by its base (`Protection::base`), with the privileged flag.
pub fn protection_label(protection: Option<Protection>) -> String {
    let Some(p) = protection else {
        return "defined by another app".to_owned();
    };
    let base = match p.base {
        ProtectionBase::Normal => "normal",
        ProtectionBase::Dangerous => "dangerous",
        ProtectionBase::Signature => "signature",
        ProtectionBase::SignatureOrSystem => "signature or system",
        ProtectionBase::Internal => "internal",
        ProtectionBase::Unknown => "unknown",
    };
    if p.flags & FLAG_PRIVILEGED != 0 {
        format!("{base}, privileged")
    } else {
        base.to_owned()
    }
}

/// "3 dangerous · 2 signature · …", only the classes that occur.
pub fn class_summary(permissions: &[ClassifiedPermission]) -> String {
    const ORDER: [PermissionClass; 5] = [
        PermissionClass::Dangerous,
        PermissionClass::Signature,
        PermissionClass::Normal,
        PermissionClass::Custom,
        PermissionClass::Unknown,
    ];
    let parts: Vec<String> = ORDER
        .iter()
        .filter_map(|c| {
            let n = permissions.iter().filter(|p| p.class == *c).count();
            (n > 0).then(|| format!("{n} {}", class_label(*c)))
        })
        .collect();
    if parts.is_empty() {
        "No permissions".to_owned()
    } else {
        parts.join(" · ")
    }
}

fn kind_label(kind: ComponentKind) -> &'static str {
    match kind {
        ComponentKind::Activity => "Activity",
        ComponentKind::ActivityAlias => "Activity alias",
        ComponentKind::Service => "Service",
        ComponentKind::Receiver => "Receiver",
        ComponentKind::Provider => "Provider",
    }
}

/// The words marking a component that needs a look (never colour alone).
pub fn component_marks(c: &ExportedComponent) -> Vec<&'static str> {
    let mut marks = vec![];
    if c.unprotected {
        marks.push("Unprotected");
    }
    if !c.component.enabled {
        marks.push("Disabled");
    }
    if c.component.differs_by_config {
        marks.push("Varies by device");
    }
    if c.component.missing_exported_on_31 {
        marks.push("No exported attribute (Android 12+ won't install it)");
    }
    marks
}

/// The muted second line of a component row.
pub fn component_detail(c: &ExportedComponent) -> String {
    component_detail_parts(c).0
}

/// [`component_detail`] with the ranges of the APK's permission names in
/// it (the only part the highlight words mark or list; "none", the kind
/// and how it is exported are the app's).
pub fn component_detail_parts(c: &ExportedComponent) -> (String, Vec<Range<usize>>) {
    let k = &c.component;
    let how = match k.exported {
        Exported::Explicit(_) => "explicit",
        Exported::Implicit(_) => "implicit",
    };
    let mut text = format!("{} · exported ({how}) · ", kind_label(k.kind));
    let mut names = Vec::new();
    let mut permission = |text: &mut String, label: &str, p: &Option<String>| {
        text.push_str(label);
        match p.as_deref().map(|s| clean(s, 80)) {
            Some(name) if !name.is_empty() => {
                names.push(text.len()..text.len() + name.len());
                text.push_str(&name);
            }
            Some(_) => {}
            None => text.push_str("none"),
        }
    };
    if k.kind == ComponentKind::Provider {
        permission(&mut text, "read ", &k.read_permission);
        permission(&mut text, ", write ", &k.write_permission);
    } else {
        permission(&mut text, "permission ", &k.permission);
    }
    (text, names)
}

fn contains_ci(hay: &str, needle_lower: &str) -> bool {
    needle_lower.is_empty() || hay.to_lowercase().contains(needle_lower)
}

/// The permissions whose name, class or level contains `filter`.
pub fn filter_permissions<'a>(
    list: &'a [ClassifiedPermission],
    filter: &str,
) -> Vec<&'a ClassifiedPermission> {
    let q = filter.trim().to_lowercase();
    list.iter()
        .filter(|p| {
            contains_ci(&p.name, &q)
                || contains_ci(class_label(p.class), &q)
                || contains_ci(&protection_label(p.protection), &q)
        })
        .collect()
}

/// The components whose name, kind or permission contains `filter`.
pub fn filter_components<'a>(
    list: &'a [ExportedComponent],
    filter: &str,
) -> Vec<&'a ExportedComponent> {
    let q = filter.trim().to_lowercase();
    list.iter()
        .filter(|c| {
            q.is_empty()
                || contains_ci(&c.component.name, &q)
                || contains_ci(kind_label(c.component.kind), &q)
                || contains_ci(&component_detail(c), &q)
        })
        .collect()
}

/// The network security verdict as the lines to show.
#[derive(Debug, PartialEq, Eq)]
pub struct Network {
    /// Not every config could be checked: trust is shown as the most
    /// permissive reading.
    pub incomplete: bool,
    pub cleartext: String,
    pub user_certs: String,
    pub pinned_domains: usize,
}

pub fn network(r: &AppReport) -> Network {
    let incomplete = !r.manifest.app.nsc_complete
        || r.nsc.as_ref().is_some_and(|n| n.truncated)
        || !r.nsc_effective.complete;
    let e = &r.nsc_effective;
    let some = |anywhere: bool, base: bool| -> String {
        if base {
            "yes".to_owned()
        } else if anywhere {
            "for some domains".to_owned()
        } else {
            "no".to_owned()
        }
    };
    let (cleartext, user_certs) = if incomplete {
        (
            "yes (not every config could be checked)".to_owned(),
            "yes (not every config could be checked)".to_owned(),
        )
    } else {
        (
            some(e.cleartext_anywhere(), e.base.cleartext),
            some(e.trusts_user_anywhere(), e.base.trusts_user),
        )
    };
    Network {
        incomplete,
        cleartext,
        user_certs,
        pinned_domains: e.pinned_domains(),
    }
}

/// Whether the report didn't check everything.
pub fn is_incomplete(r: &AppReport) -> bool {
    !r.complete || !r.manifest.complete
}

/// The rows of the manifest summary grid.
pub fn manifest_rows(r: &AppReport) -> Vec<(&'static str, String)> {
    let m = &r.manifest;
    let version = match (&m.version_name, m.version_code) {
        (Some(n), Some(c)) => format!("{} ({c})", clean(n, VALUE_LIMIT)),
        (Some(n), None) => clean(n, VALUE_LIMIT),
        (None, Some(c)) => format!("({c})"),
        (None, None) => DASH.to_owned(),
    };
    let flag = |b: bool| {
        if m.app.differs_by_config {
            format!("{} (varies by device)", yes_no(b))
        } else {
            yes_no(b).to_owned()
        }
    };
    let net = network(r);
    let mut rows = vec![
        ("Package", clean(&m.package, VALUE_LIMIT)),
        ("Version", version),
        ("Min SDK", number_or_dash(m.min_sdk)),
        ("Target SDK", number_or_dash(m.target_sdk)),
        ("Compile SDK", number_or_dash(m.compile_sdk)),
        (
            "Shared user ID",
            m.shared_user_id
                .as_deref()
                .map_or_else(|| DASH.to_owned(), |s| clean(s, VALUE_LIMIT)),
        ),
        ("Debuggable", flag(m.app.debuggable)),
        ("Allow backup", flag(m.app.allow_backup)),
        ("Cleartext HTTP (manifest)", flag(m.app.cleartext_allowed)),
        ("Test only", yes_no(m.app.test_only).to_owned()),
        ("Cleartext allowed", net.cleartext),
        ("User certificates trusted", net.user_certs),
        ("Pinned domains", net.pinned_domains.to_string()),
    ];
    if let Some(path) = &m.app.network_security_config {
        rows.push(("Network security config", clean(path, VALUE_LIMIT)));
    }
    rows
}

/// "v1, v2, v3" or "none found", with a note when the signing block was
/// only partly read (a scheme shown as absent may be there).
pub fn signing_text(p: &PackageFacts) -> String {
    let s = &p.signing;
    let names: Vec<&str> = [("v1", s.v1), ("v2", s.v2), ("v3", s.v3), ("v3.1", s.v31)]
        .into_iter()
        .filter_map(|(n, on)| on.then_some(n))
        .collect();
    let mut text = if names.is_empty() {
        "none found".to_owned()
    } else {
        names.join(", ")
    };
    if s.incomplete {
        text.push_str(" (signing block only partly read; there may be more)");
    }
    text
}

/// The manifest's text as plain lines: each line cleaned, long ones cut, the
/// count capped. Returns the lines and whether any were left out.
fn manifest_lines(text: &str) -> (Vec<String>, bool) {
    let mut lines: Vec<String> = text
        .lines()
        .take(MAX_LINES + 1)
        .map(|l| clean(l, LINE_LIMIT))
        .collect();
    let cut = lines.len() > MAX_LINES;
    lines.truncate(MAX_LINES);
    (lines, cut)
}

/// Lines joined into one text, up to the matcher's cap (later lines are
/// left out, so a long manifest never builds a huge text).
fn joined(lines: impl IntoIterator<Item = String>) -> String {
    let mut text = String::new();
    for line in lines {
        if text.len() + line.len() + 1 > MAX_MATCH_TEXT {
            break;
        }
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&line);
    }
    text
}

/// A permission's detail line, as its row shows it.
fn permission_detail(p: &ClassifiedPermission) -> String {
    let mut detail = format!(
        "{} · level {}",
        class_label(p.class),
        protection_label(p.protection)
    );
    if let Some(max) = p.max_sdk {
        detail.push_str(&format!(" · up to SDK {max}"));
    }
    detail
}

/// The package section's grid, as it shows.
fn package_rows(r: &AppReport) -> Vec<(&'static str, String)> {
    let p = &r.package;
    vec![
        ("Size", format_bytes(p.size)),
        ("Files in the APK", p.entries.to_string()),
        ("Signing schemes", signing_text(p)),
        ("Dex files", p.dex_files.to_string()),
        (
            "Native ABIs",
            if p.native_abis.is_empty() {
                "none".to_owned()
            } else {
                p.native_abis
                    .iter()
                    .map(|a| clean(a, 40))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
        ("Splits", r.splits.len().to_string()),
    ]
}

/// The manifest grid's rows whose value is the APK's own text (a name, a
/// version, an SDK level, a path); the others are the app's words (Yes and
/// No, its verdicts and counts).
const APK_MANIFEST_ROWS: [&str; 7] = [
    "Package",
    "Version",
    "Min SDK",
    "Target SDK",
    "Compile SDK",
    "Shared user ID",
    "Network security config",
];
/// The package grid's rows whose value is the APK's own text.
const APK_PACKAGE_ROWS: [&str; 1] = ["Native ABIs"];

/// Whether a grid row's `value` is the APK's own text (`rows` names the
/// rows that hold such values; a dash or "none" is the app's).
fn from_apk(rows: &[&str], label: &str, value: &str) -> bool {
    rows.contains(&label) && value != DASH && value != "none"
}

/// The report's text per section for the highlight words: only what came
/// from the APK, cleaned as it is shown (the APK's values in the grids, the
/// manifest's lines, the permission, component and file names, a
/// component's permission names), never the
/// app's labels, notes, classes, levels or details; one text per section
/// (at most the matcher's 1 MiB).
pub fn section_texts(r: &AppReport) -> [(ReportSection, String); REPORT_SECTIONS] {
    let mut manifest: Vec<String> = manifest_rows(r)
        .into_iter()
        .filter(|(label, value)| from_apk(&APK_MANIFEST_ROWS, label, value))
        .map(|(_, value)| value)
        .collect();
    manifest.extend(manifest_lines(&r.manifest_text).0);
    let permissions = r.permissions.iter().map(|p| clean(&p.name, NAME_LIMIT));
    let exported = r.exported.iter().flat_map(|c| {
        // The component's name, then the APK's permission names in its
        // detail line.
        let (detail, names) = component_detail_parts(c);
        let names: Vec<String> = names
            .into_iter()
            .filter_map(|n| detail.get(n).map(str::to_owned))
            .collect();
        std::iter::once(clean(&c.component.name, NAME_LIMIT)).chain(names)
    });
    let p = &r.package;
    let mut package: Vec<String> = package_rows(r)
        .into_iter()
        .filter(|(label, value)| from_apk(&APK_PACKAGE_ROWS, label, value))
        .map(|(_, value)| value)
        .collect();
    package.extend(p.largest.iter().map(|e| clean(&e.name, NAME_LIMIT)));
    [
        (ReportSection::Manifest, joined(manifest)),
        (ReportSection::Permissions, joined(permissions)),
        (ReportSection::Exported, joined(exported)),
        (ReportSection::Package, joined(package)),
    ]
}

/// Sections [`section_texts`] gives: an app's list has at most one entry
/// per section and word.
pub const REPORT_SECTIONS: usize = 4;

/// A note as shown: "Warning: …" or "Note: …".
fn note_text(n: &Note) -> String {
    let word = match n.level {
        NoteLevel::Warn => "Warning: ",
        NoteLevel::Info => "Note: ",
    };
    format!("{word}{}", clean(&n.text, NOTE_LIMIT))
}

/// `text` (shown already cleaned) with its highlight words marked, in
/// `color` (the label's default when `None`).
fn marked(
    ui: &Ui,
    (hl, marks): (&Highlighter, &mut TextMarks),
    text: &str,
    color: Option<egui::Color32>,
) -> egui::WidgetText {
    let found = marks.of(hl, text);
    if found.is_empty() {
        let t = RichText::new(text);
        return match color {
            Some(c) => t.color(c).into(),
            None => t.into(),
        };
    }
    let font = TextStyle::Body.resolve(ui.style());
    let color = color.unwrap_or_else(|| ui.visuals().text_color());
    let mut job = LayoutJob::default();
    append_marked(&mut job, text, &found, hl, &font, color);
    job.into()
}

// ---- Drawing ------------------------------------------------------------

/// The sections under one header "App analysis": asks for the analysis the
/// first time the header is open. Gives the header's id.
pub fn show_report_sections(
    ui: &mut Ui,
    view: &mut ReportView,
    out: &mut Vec<Command>,
) -> egui::Id {
    let salt = format!("{:?}", view.source);
    // A jump opens the header once (and its section when the report shows).
    let jump = std::mem::take(&mut view.open_header).then_some(true);
    CollapsingHeader::new("App analysis")
        .id_salt(("app-report", salt))
        .default_open(view.default_open)
        .open(jump)
        .show(ui, |ui| show_report_body(ui, view, out))
        .header_response
        .id
}

/// The sections themselves, without the header (a file's own window).
pub fn show_report_body(ui: &mut Ui, view: &mut ReportView, out: &mut Vec<Command>) {
    view.request(out);
    match view.state.clone() {
        ReportState::Idle | ReportState::Loading => {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Reading the APK…");
            });
        }
        ReportState::Failed(e) => {
            let bad = palette_of(ui).bad_text;
            ui.add(
                Label::new(
                    RichText::new(clean(&e.title, NOTE_LIMIT))
                        .strong()
                        .color(bad),
                )
                .wrap(),
            );
            if !e.next_step.is_empty() {
                ui.add(Label::new(clean(&e.next_step, NOTE_LIMIT)).wrap());
            }
            if !e.details.is_empty() {
                muted(ui, clean(&e.details, NOTE_LIMIT));
            }
            if ui.button("Try again").clicked() {
                view.retry(out);
            }
        }
        ReportState::Loaded(report) => {
            if view.manifest.is_some() {
                manifest_text_view(ui, view);
            } else {
                sections(ui, view, &report, out);
            }
        }
    }
}

fn warn_label(ui: &mut Ui, text: &str) {
    let warn = palette_of(ui).warn_text;
    ui.add(Label::new(RichText::new(text).strong().color(warn)).wrap());
}

fn sections(ui: &mut Ui, view: &mut ReportView, r: &AppReport, out: &mut Vec<Command>) {
    // Said in words at the top, not on hover: part of the app wasn't checked.
    if is_incomplete(r) {
        warn_label(ui, &format!("Incomplete: {NOTE_INCOMPLETE}"));
        ui.add_space(4.0);
    }
    // A jump opens its section and scrolls to it, once.
    let jump = view.pending_section.take();
    let opened = |s: ReportSection| (jump == Some(s)).then_some(true);
    let scroll = |s: ReportSection, header: &Response| {
        if jump == Some(s) {
            header.scroll_to_me(Some(egui::Align::TOP));
        }
    };
    let h = CollapsingHeader::new("Manifest")
        .default_open(true)
        .open(opened(ReportSection::Manifest))
        .show(ui, |ui| manifest_section(ui, view, r));
    scroll(ReportSection::Manifest, &h.header_response);
    let h = CollapsingHeader::new(format!("Permissions ({})", r.permissions.len()))
        .default_open(false)
        .open(opened(ReportSection::Permissions))
        .show(ui, |ui| permissions_section(ui, view, r));
    scroll(ReportSection::Permissions, &h.header_response);
    let h = CollapsingHeader::new(format!("Exported components ({})", r.exported.len()))
        .default_open(false)
        .open(opened(ReportSection::Exported))
        .show(ui, |ui| components_section(ui, view, r, out));
    scroll(ReportSection::Exported, &h.header_response);
    let count = view.deep_links.count(r);
    let mut tried = None;
    CollapsingHeader::new(format!("Deep links ({count})"))
        .id_salt(("report-deeplinks", view.uid))
        .default_open(false)
        .show(ui, |ui| {
            let check = match &view.source {
                Source::App(package) => Some((view.device.as_str(), package.as_str())),
                Source::File(_) => None,
            };
            tried = show_deep_links(ui, &mut view.deep_links, r, check, out);
        });
    if let Some(row) = tried {
        view.try_deep_link(r, &row);
    }
    CollapsingHeader::new("Workbench")
        .id_salt(("report-workbench", view.uid))
        .default_open(false)
        .show(ui, |ui| workbench_section(ui, view, out));
    let h = CollapsingHeader::new("Package")
        .default_open(false)
        .open(opened(ReportSection::Package))
        .show(ui, |ui| package_section(ui, view, r));
    scroll(ReportSection::Package, &h.header_response);
}

fn manifest_section(ui: &mut Ui, view: &mut ReportView, r: &AppReport) {
    egui::Grid::new(("report-manifest", &r.manifest.package))
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            for (label, value) in manifest_rows(r) {
                muted(ui, label);
                let value = if from_apk(&APK_MANIFEST_ROWS, label, &value) {
                    marked(ui, (&view.hl, &mut view.marks), &value, None)
                } else {
                    RichText::new(value).into()
                };
                ui.add(Label::new(value).wrap());
                ui.end_row();
            }
        });
    if network(r).incomplete {
        ui.add_space(2.0);
        warn_label(ui, &format!("Warning: {NOTE_NSC_INCOMPLETE}"));
    }
    if !r.notes.is_empty() {
        ui.add_space(6.0);
        ui.label(RichText::new("Notes").strong());
        suppress_header(ui, &view.suppress, &mut view.actions);
        let suppress = &view.suppress;
        let actions = &mut view.actions;
        let package = &r.manifest.package;
        ScrollArea::vertical()
            .id_salt(("report-notes", &r.manifest.package))
            .max_height(LIST_HEIGHT)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let p = palette_of(ui);
                for n in ordered_notes(r) {
                    let key = SuppressKey::note(package, &n.text);
                    if suppress.hides(&key) {
                        continue;
                    }
                    let color = match n.level {
                        NoteLevel::Warn => p.warn_text,
                        NoteLevel::Info => p.muted,
                    };
                    // Notes are the app's words: never marked.
                    let text = RichText::new(note_text(n)).color(color);
                    ui.add(Label::new(text).wrap());
                    ui.horizontal_wrapped(|ui| {
                        tag_label(ui, masvs_for(MasvsSource::Note(&n.text)));
                        let what = format!("{} · {}", clean(package, NAME_LIMIT), note_text(n));
                        suppress_control(ui, suppress, &key, &what, actions);
                    });
                    ui.add_space(2.0);
                }
            });
    }
    ui.add_space(6.0);
    if ui.button("Show manifest").clicked() {
        let (lines, cut) = manifest_lines(&r.manifest_text);
        view.manifest = Some(ManifestText {
            lines,
            cut: cut || r.manifest_cut,
            find: String::new(),
            found: None,
        });
    }
}

/// The manifest as text, with Find: with a search the lines that contain it
/// are listed (with their numbers), otherwise all of them.
fn manifest_text_view(ui: &mut Ui, view: &mut ReportView) {
    let Some(text) = view.manifest.as_mut() else {
        return;
    };
    let mut back = false;
    ui.horizontal_wrapped(|ui| {
        if ui.button("Back").clicked() {
            back = true;
        }
        let find = ui.add(
            TextEdit::singleline(&mut text.find)
                .hint_text("Find in the manifest")
                .char_limit(255)
                .desired_width(ui.available_width().clamp(120.0, 240.0)),
        );
        // Escape leaves the view only from its own field (it is not read
        // from the whole window's input).
        if find.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            back = true;
        }
        if ui.button("Copy all").clicked() {
            // The lines are already cleaned (control and bidi characters
            // made harmless), so this is the cleaned text.
            ui.ctx().copy_text(copy_all_text(&text.lines));
        }
    });
    if text.cut {
        muted(ui, "The manifest is cut: showing the first part.");
    }
    let q = text.find.trim().to_lowercase();
    if q.is_empty() {
        text.found = None;
    } else if text.found.as_ref().is_none_or(|(k, _)| *k != q) {
        let hits = text
            .lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.to_lowercase().contains(&q))
            .map(|(i, _)| i)
            .take(MAX_FOUND)
            .collect();
        text.found = Some((q.clone(), hits));
    }
    let shown: Vec<usize> = match &text.found {
        Some((_, hits)) => hits.clone(),
        None => (0..text.lines.len()).collect(),
    };
    if !q.is_empty() {
        muted(
            ui,
            if shown.is_empty() {
                "No line contains that.".to_owned()
            } else if shown.len() >= MAX_FOUND {
                format!("Showing the first {MAX_FOUND} matching lines")
            } else {
                format!("{} matching lines", shown.len())
            },
        );
    }
    let font = TextStyle::Monospace.resolve(ui.style());
    let row_height = ui.fonts_mut(|f| f.row_height(&font));
    ScrollArea::both()
        .id_salt(("report-manifest-text", view.uid))
        .max_height(ui.available_height().max(LIST_HEIGHT))
        .auto_shrink([false, false])
        .show_rows(ui, row_height, shown.len(), |ui, range| {
            for &i in shown.get(range).unwrap_or_default() {
                if let Some(line) = text.lines.get(i) {
                    // The line's highlight words marked (not its number).
                    let found = view.marks.of(&view.hl, line);
                    let number = format!("{:>5}  ", i + 1);
                    let shown: egui::WidgetText = if found.is_empty() {
                        RichText::new(format!("{number}{line}")).monospace().into()
                    } else {
                        let color = ui.visuals().text_color();
                        let mut job = LayoutJob::default();
                        append_marked(&mut job, &number, &[], &view.hl, &font, color);
                        append_marked(&mut job, line, &found, &view.hl, &font, color);
                        job.into()
                    };
                    ui.add(Label::new(shown).wrap_mode(egui::TextWrapMode::Extend));
                }
            }
        });
    if back {
        view.manifest = None;
    }
}

/// The lines for Copy all.
fn copy_all_text(lines: &[String]) -> String {
    lines.join("\n")
}

/// What a click on a name puts on the clipboard: its cleaned form (control,
/// direction and invisible characters made harmless, never cut), and whether
/// the raw name had any such character.
pub fn copy_name(raw: &str) -> (String, bool) {
    let cleaned = sanitize_line(raw, false);
    let hidden = cleaned != raw;
    (cleaned, hidden)
}

fn note_copy(flag: &mut bool, copied: Option<bool>) {
    if let Some(hidden) = copied {
        *flag = hidden;
    }
}

fn copy_note(ui: &mut Ui, show: bool) {
    if show {
        muted(
            ui,
            "This name has hidden characters; copied the cleaned form",
        );
    }
}

/// The notes in the order shown: the incomplete-report note, then the
/// manifest's own notes in their order (its cap, budget and incomplete-read
/// notes come first there), then the warnings, then the other information.
pub fn ordered_notes(r: &AppReport) -> Vec<&Note> {
    let mut order: Vec<usize> = Vec::with_capacity(r.notes.len());
    let mut take = |text: &str| {
        let next = r
            .notes
            .iter()
            .enumerate()
            .find(|(i, n)| n.text == text && !order.contains(i))
            .map(|(i, _)| i);
        order.extend(next);
    };
    take(NOTE_INCOMPLETE);
    for m in &r.manifest.notes {
        take(m);
    }
    for want in [NoteLevel::Warn, NoteLevel::Info] {
        for (i, n) in r.notes.iter().enumerate() {
            if n.level == want && !order.contains(&i) {
                order.push(i);
            }
        }
    }
    order.into_iter().filter_map(|i| r.notes.get(i)).collect()
}

fn filter_field(ui: &mut Ui, text: &mut String, hint: &str) {
    ui.add(
        TextEdit::singleline(text)
            .hint_text(hint)
            .char_limit(255)
            .desired_width(ui.available_width().clamp(120.0, 240.0)),
    );
}

fn permissions_section(ui: &mut Ui, view: &mut ReportView, r: &AppReport) {
    muted(ui, class_summary(&r.permissions));
    filter_field(ui, &mut view.permission_filter, "Filter permissions");
    let rows = filter_permissions(&r.permissions, &view.permission_filter);
    if rows.is_empty() {
        muted(ui, "No permissions match.");
        return;
    }
    list(ui, "report-permissions", rows.len(), |ui, i| {
        let Some(p) = rows.get(i) else { return };
        let (_, copied) = info_row(
            ui,
            Id::unique(("perm", &view.source, i)),
            &p.name,
            &[],
            (&permission_detail(p), &[]),
            (&view.hl, &mut view.marks),
        );
        note_copy(&mut view.copy_note, copied);
    });
    copy_note(ui, view.copy_note);
}

fn components_section(ui: &mut Ui, view: &mut ReportView, r: &AppReport, out: &mut Vec<Command>) {
    let unprotected = r.exported.iter().filter(|c| c.unprotected).count();
    muted(
        ui,
        format!("{} exported, {unprotected} unprotected", r.exported.len()),
    );
    for line in unprotected_tags(r) {
        small_note(ui, &line);
    }
    // Only an installed app's report launches; a file's says why, in words.
    let device = match view.source {
        Source::App(_) => Some(view.device.clone()),
        Source::File(_) => None,
    };
    if device.is_none() {
        small_note(ui, NO_DEVICE);
    }
    filter_field(ui, &mut view.component_filter, "Filter components");
    let rows = filter_components(&r.exported, &view.component_filter);
    // The sweep starts the exported activities the filter shows.
    let activities = sweep_activities(&rows);
    show_sweep(ui, &mut view.sweep, &activities, device.as_deref(), out);
    let mut pick = None;
    if rows.is_empty() {
        muted(ui, "No exported components match.");
    } else {
        let h = row_height(ui);
        list(ui, "report-components", rows.len(), |ui, i| {
            let Some(c) = rows.get(i) else { return };
            let size = vec2(ui.available_width(), h);
            let layout = Layout::right_to_left(Align::Center);
            ui.allocate_ui_with_layout(size, layout, |ui| {
                for (action, label) in action_buttons(c).into_iter().rev() {
                    if ui
                        .add_enabled(device.is_some(), Button::new(label))
                        .clicked()
                    {
                        pick = Some((i, action));
                    }
                }
                let (detail, names) = component_detail_parts(c);
                let (_, copied) = info_row(
                    ui,
                    Id::unique(("comp", &view.source, i)),
                    &c.component.name,
                    &component_marks(c),
                    (&detail, &names),
                    (&view.hl, &mut view.marks),
                );
                note_copy(&mut view.copy_note, copied);
            });
        });
    }
    copy_note(ui, view.copy_note);
    if let Some(c) = pick.and_then(|(i, action)| rows.get(i).map(|c| (c, action))) {
        view.launcher = Some(LauncherForm::new(c.0, c.1));
    }
    if let Some(form) = &mut view.launcher {
        form.shell_user = view.shell_user;
        ui.separator();
        show_launcher(ui, form, r, device.as_deref(), out);
        if form.closed {
            view.launcher = None;
        }
    }
}

/// The exported activities (and aliases) among `rows`, each once, in
/// order: what a sweep starts.
pub fn sweep_activities(rows: &[&ExportedComponent]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in rows {
        let k = &c.component;
        if matches!(
            k.kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias
        ) && k.exported.is_exported()
            && !out.contains(&k.name)
        {
            out.push(k.name.clone());
        }
    }
    out
}

/// One line per kind of unprotected exported component: its MASVS tag.
pub fn unprotected_tags(r: &AppReport) -> Vec<String> {
    let mut kinds: Vec<ComponentKind> = Vec::new();
    for c in r.exported.iter().filter(|c| c.unprotected) {
        if !kinds.contains(&c.component.kind) {
            kinds.push(c.component.kind);
        }
    }
    kinds
        .into_iter()
        .map(|k| {
            let row = masvs_for(MasvsSource::Exported(k));
            format!(
                "Unprotected {}: {}",
                kind_label(k).to_lowercase(),
                tag_text(row)
            )
        })
        .collect()
}

/// The Workbench section: the counts (asked the first time it opens) and
/// "Open in workbench".
fn workbench_section(ui: &mut Ui, view: &mut ReportView, out: &mut Vec<Command>) {
    if let Some(cmd) = view.wb.start(view.workbench_source()) {
        out.push(cmd);
    }
    match &view.wb.state {
        ProbeState::Idle | ProbeState::Opening | ProbeState::Asking => {
            let text = view
                .wb
                .progress
                .clone()
                .unwrap_or_else(|| "Reading the APK's code and libraries…".to_owned());
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, text);
            });
        }
        ProbeState::Done(s) => {
            for line in summary_lines(s) {
                muted(ui, line);
            }
            if !s.not_loaded.is_empty() {
                let names: Vec<String> = s
                    .not_loaded
                    .iter()
                    .take(MAX_NOT_LOADED_SHOWN)
                    .map(|n| clean(n, NAME_LIMIT))
                    .collect();
                let more = s.not_loaded.len().saturating_sub(MAX_NOT_LOADED_SHOWN);
                let tail = if more > 0 {
                    format!(" … {more} more")
                } else {
                    String::new()
                };
                small_note(
                    ui,
                    &format!("DEX that Android doesn't load: {}{tail}", names.join(", ")),
                );
            }
        }
        ProbeState::Failed(why) => {
            let why = why.clone();
            warn_label(ui, &why);
            if ui.button("Try again").clicked() {
                view.wb.retry();
            }
        }
    }
    if ui.button("Open in workbench").clicked() {
        view.open_in_workbench();
    }
    small_note(
        ui,
        "The workbench shows the APK's files, manifest, resources, code, strings and native libraries.",
    );
}

/// The Workbench section alone (other modules' tests).
#[cfg(test)]
pub(crate) fn show_workbench_section_for_tests(
    ui: &mut Ui,
    view: &mut ReportView,
    out: &mut Vec<Command>,
) {
    workbench_section(ui, view, out);
}

fn package_section(ui: &mut Ui, view: &mut ReportView, r: &AppReport) {
    let p = &r.package;
    egui::Grid::new(("report-package", &r.manifest.package))
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            for (label, value) in package_rows(r) {
                muted(ui, label);
                let value = if from_apk(&APK_PACKAGE_ROWS, label, &value) {
                    marked(ui, (&view.hl, &mut view.marks), &value, None)
                } else {
                    RichText::new(value).into()
                };
                ui.add(Label::new(value).wrap());
                ui.end_row();
            }
        });
    sha_row(ui, "SHA-256", &p.sha256);
    if p.odd_names > 0 {
        warn_label(
            ui,
            &format!("Warning: {} odd file names in the APK", p.odd_names),
        );
    }
    for o in &p.oddities {
        // An oddity is the app's note about the APK: never marked.
        let muted_color = palette_of(ui).muted;
        let text = RichText::new(clean(o, NOTE_LIMIT)).color(muted_color);
        ui.add(Label::new(text).wrap());
    }
    for (n, s) in r.splits.iter().enumerate() {
        sha_row(
            ui,
            &format!("Split {} ({})", n + 1, format_bytes(s.size)),
            &s.sha256,
        );
    }
    if !p.largest.is_empty() {
        ui.add_space(6.0);
        ui.label(RichText::new("Largest files").strong());
        filter_field(ui, &mut view.entry_filter, "Filter files");
        let q = view.entry_filter.trim().to_lowercase();
        let rows: Vec<_> = p
            .largest
            .iter()
            .filter(|e| contains_ci(&e.name, &q))
            .collect();
        if rows.is_empty() {
            muted(ui, "No files match.");
        } else {
            list(ui, "report-entries", rows.len(), |ui, i| {
                let Some(e) = rows.get(i) else { return };
                let detail = format!(
                    "{} · {} compressed",
                    format_bytes(e.size),
                    format_bytes(e.compressed)
                );
                let (_, copied) = info_row(
                    ui,
                    Id::unique(("entry", &view.source, i)),
                    &e.name,
                    &[],
                    (&detail, &[]),
                    (&view.hl, &mut view.marks),
                );
                note_copy(&mut view.copy_note, copied);
            });
            copy_note(ui, view.copy_note);
        }
    }
}

/// A label, the hash and a Copy button.
fn sha_row(ui: &mut Ui, label: &str, sha: &str) {
    ui.horizontal_wrapped(|ui| {
        muted(ui, label);
        ui.add(Label::new(RichText::new(clean(sha, 64)).monospace()).wrap());
        if ui.button("Copy").clicked() {
            ui.ctx().copy_text(clean(sha, 64));
        }
    });
}

/// The height of a two-line row.
fn row_height(ui: &Ui) -> f32 {
    let body = TextStyle::Body.resolve(ui.style());
    let small = TextStyle::Small.resolve(ui.style());
    let (a, b) = ui.fonts_mut(|f| (f.row_height(&body), f.row_height(&small)));
    a + b + 2.0 * ROW_PAD
}

/// A scrolling list drawing only the rows on screen.
fn list(ui: &mut Ui, salt: &str, len: usize, mut row: impl FnMut(&mut Ui, usize)) {
    let h = row_height(ui);
    ScrollArea::vertical()
        .id_salt(salt)
        .max_height(LIST_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(ui, h, len, |ui, range| {
            for i in range {
                row(ui, i);
            }
        });
}

/// One row: the name, then the marks (in words) and a muted detail line.
/// Focusable with Tab; Enter or a click copies the name.
fn info_row(
    ui: &mut Ui,
    id: Id,
    name: &str,
    marks: &[&str],
    (detail, detail_names): (&str, &[Range<usize>]),
    (hl, words): (&Highlighter, &mut TextMarks),
) -> (Response, Option<bool>) {
    let p = palette_of(ui);
    let h = row_height(ui);
    let (_, rect) = ui.allocate_space(vec2(ui.available_width(), h));
    let row = ui.interact(rect, id, Sense::click());
    let shown = clean(name, NAME_LIMIT);
    row.widget_info(|| {
        let mut label = shown.clone();
        for m in marks {
            label.push_str(&format!(", {m}"));
        }
        label.push_str(&format!(", {detail}"));
        egui::WidgetInfo::labeled(egui::Role::Button, true, &label)
    });
    // Only the cleaned form goes to the clipboard: a name with a newline or
    // a direction mark must not reach a terminal.
    let copied = row.clicked().then(|| {
        let (text, hidden) = copy_name(name);
        ui.ctx().copy_text(text);
        hidden
    });
    if !ui.is_rect_visible(rect) {
        return (row, copied);
    }
    let paint = ui.painter_at(rect);
    let radius = ui.visuals().widgets.inactive.corner_radius;
    if row.hovered() || row.has_focus() {
        paint.rect(
            rect,
            radius,
            p.elevated,
            egui::Stroke::new(1.0, p.border),
            egui::StrokeKind::Inside,
        );
    }
    if row.has_focus() {
        paint.rect_stroke(
            rect.shrink(1.0),
            radius,
            egui::Stroke::new(1.5, p.accent),
            egui::StrokeKind::Inside,
        );
    }
    let width = (rect.width() - 2.0 * ROW_PAD).max(20.0);
    // The name (the APK's) carries the highlight words (matched once per
    // text), and so do the APK's names in the detail line (`detail_names`:
    // a component's permissions); the marks in words and the rest of the
    // detail (the app's words: a class, a level, how it is exported, sizes)
    // never do.
    let mut cut_marked =
        |text: String, font: TextStyle, color: egui::Color32, w: f32, parts: &[Range<usize>]| {
            let found = words.of_parts(hl, &text, parts);
            let mut job = LayoutJob::default();
            append_marked(
                &mut job,
                &text,
                &found,
                hl,
                &font.resolve(ui.style()),
                color,
            );
            job.wrap = TextWrapping::truncate_at_width(w);
            paint.layout_job(job)
        };
    let whole = 0..shown.len();
    let name_galley = cut_marked(
        shown,
        TextStyle::Body,
        p.text,
        width,
        std::slice::from_ref(&whole),
    );
    let line1_h = name_galley.size().y;
    paint.galley(
        egui::pos2(rect.left() + ROW_PAD, rect.top() + ROW_PAD),
        name_galley,
        p.text,
    );
    let mut x = rect.left() + ROW_PAD;
    let y = rect.top() + ROW_PAD + line1_h;
    let right = rect.right() - ROW_PAD;
    for m in marks {
        let g = cut_marked(
            (*m).to_owned(),
            TextStyle::Small,
            p.warn_text,
            (right - x).max(1.0),
            &[],
        );
        let w = g.size().x;
        paint.galley(egui::pos2(x, y), g, p.warn_text);
        x += w + MARK_GAP;
    }
    if x < right {
        let g = cut_marked(
            detail.to_owned(),
            TextStyle::Small,
            p.muted,
            right - x,
            detail_names,
        );
        paint.galley(egui::pos2(x, y), g, p.muted);
    }
    (row, copied)
}

/// The window of one APK file's report.
pub fn show_file_window(
    ctx: &egui::Context,
    view: &mut ReportView,
    out: &mut Vec<Command>,
) -> bool {
    let n = view.uid;
    let title = match &view.source {
        Source::File(path) => path
            .file_name()
            .map_or_else(|| "APK".to_owned(), |f| clean(&f.to_string_lossy(), 60)),
        Source::App(package) => clean(package, 60),
    };
    let mut open = true;
    egui::Window::new(format!("Analysis of {title}"))
        .id(Id::unique(("apk-report-window", n)))
        .open(&mut open)
        .default_size([560.0, 520.0])
        .show(ctx, |ui| {
            ScrollArea::vertical()
                .id_salt(("apk-report-scroll", n))
                .auto_shrink([false, false])
                .show(ui, |ui| show_report_body(ui, view, out));
        });
    open
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aemu_core::{
        ApkEntry, AppFlags, Component, EffectiveNsc, EffectiveRules, Manifest, Note, SigningSchemes,
    };

    fn manifest() -> Manifest {
        Manifest {
            package: "com.example.app".into(),
            version_code: Some(7),
            version_name: Some("1.2".into()),
            min_sdk: Some(24),
            target_sdk: Some(34),
            exposure_target_sdk: 34,
            compile_sdk: Some(34),
            shared_user_id: None,
            app: AppFlags::default(),
            uses_permissions: vec![],
            defined_permissions: vec![],
            components: vec![],
            notes: vec![],
            complete: true,
        }
    }

    fn facts() -> PackageFacts {
        PackageFacts {
            size: 2 * 1024 * 1024,
            sha256: "ab".repeat(32),
            entries: 12,
            dex_files: 2,
            native_abis: vec!["arm64-v8a".into()],
            signing: SigningSchemes {
                v1: true,
                v2: true,
                ..SigningSchemes::default()
            },
            largest: vec![ApkEntry {
                name: "classes.dex".into(),
                size: 1000,
                compressed: 500,
            }],
            odd_names: 0,
            oddities: vec![],
        }
    }

    fn perm(name: &str, class: PermissionClass) -> ClassifiedPermission {
        ClassifiedPermission {
            name: name.into(),
            class,
            protection: Some(Protection {
                base: ProtectionBase::Normal,
                flags: 0,
            }),
            max_sdk: None,
        }
    }

    fn component(name: &str, unprotected: bool, enabled: bool) -> ExportedComponent {
        ExportedComponent {
            component: Component {
                kind: ComponentKind::Activity,
                name: name.into(),
                exported: Exported::Implicit(true),
                enabled,
                permission: None,
                read_permission: None,
                write_permission: None,
                authorities: None,
                grant_uri: false,
                intent_filters: 1,
                actions: vec![],
                missing_exported_on_31: false,
                conditional_on_flag: None,
                differs_by_config: false,
                path_permissions: vec![],
                path_permissions_complete: true,
                filters: vec![],
                filters_complete: true,
            },
            unprotected,
        }
    }

    pub(crate) fn report() -> AppReport {
        AppReport {
            manifest: manifest(),
            permissions: vec![
                perm("android.permission.CAMERA", PermissionClass::Dangerous),
                perm(
                    "android.permission.RECORD_AUDIO",
                    PermissionClass::Dangerous,
                ),
                perm("android.permission.INTERNET", PermissionClass::Normal),
            ],
            exported: vec![component("com.example.app.Main", true, true)],
            nsc: None,
            nsc_effective: EffectiveNsc {
                base: EffectiveRules {
                    cleartext: false,
                    trusts_user: false,
                },
                domains: vec![],
                candidates: 1,
                complete: true,
            },
            notes: vec![Note {
                level: NoteLevel::Warn,
                text: "Debuggable".into(),
            }],
            frameworks: vec![],
            package: facts(),
            splits: vec![],
            manifest_text: "<manifest/>".into(),
            manifest_cut: false,
            complete: true,
        }
    }

    fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    fn screen() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(700.0, 900.0),
            )),
            ..Default::default()
        }
    }

    /// One pass of `f`; the text it drew.
    fn run(ctx: &egui::Context, f: impl FnMut(&mut Ui)) -> Vec<String> {
        let mut o = ctx.run_ui(screen(), f);
        o.textures_delta.clear();
        texts_in(&o.shapes)
    }

    /// Draws `view` three passes and returns the text of the last.
    fn draw(view: &mut ReportView, out: &mut Vec<Command>) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut shown = vec![];
        for _ in 0..3 {
            shown = run(&ctx, |ui| {
                show_report_sections(ui, view, out);
            });
        }
        shown
    }

    #[test]
    fn sections_request_analysis_once_on_first_open() {
        let mut view = ReportView::for_app("d", "com.example.app");
        view.default_open = true;
        let mut out = vec![];
        let _ = draw(&mut view, &mut out);
        let _ = draw(&mut view, &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Tool { id, cmd: ToolCommand::AnalyzeApp(p, _) }]
                    if id == "d" && p == "com.example.app"
            ),
            "{out:?}"
        );
        assert!(view.loading());
        // A closed header asks for nothing.
        let mut closed = ReportView::for_app("d", "com.example.app");
        let mut out = vec![];
        let _ = draw(&mut closed, &mut out);
        assert!(out.is_empty());
        assert!(matches!(closed.state, ReportState::Idle));
    }

    #[test]
    fn loaded_report_shows_counts_per_class() {
        let r = report();
        assert_eq!(class_summary(&r.permissions), "2 dangerous · 1 normal");
        assert_eq!(class_summary(&[]), "No permissions");
        // The sections show the summary text.
        let mut view = ReportView::for_app("d", "com.example.app");
        view.default_open = true;
        view.state = ReportState::Loaded(Arc::new(r.clone()));
        let ctx = egui::Context::default();
        let mut all = vec![];
        for _ in 0..3 {
            all = run(&ctx, |ui| sections_open(ui, &mut view, &r));
        }
        assert!(all.iter().any(|t| t == "2 dangerous · 1 normal"), "{all:?}");
        assert!(all.iter().any(|t| t == "com.example.app"), "{all:?}");
    }

    /// The sections with every header forced open.
    fn sections_open(ui: &mut Ui, view: &mut ReportView, r: &AppReport) {
        manifest_section(ui, view, r);
        permissions_section(ui, view, r);
        components_section(ui, view, r, &mut vec![]);
        package_section(ui, view, r);
    }

    #[test]
    fn workbench_section_asks_summary_once_and_opens_window() {
        use aemu_core::{WorkbenchCommand, WorkbenchSummary};
        let mut view = ReportView::for_app("dev-1", "com.example.app");
        view.state = ReportState::Loaded(Arc::new(report()));
        let ctx = egui::Context::default();
        let mut out = vec![];
        for _ in 0..3 {
            run(&ctx, |ui| workbench_section(ui, &mut view, &mut out));
        }
        let [Command::Workbench(WorkbenchCommand::Open { source, request })] = out.as_slice()
        else {
            panic!("one Open: {out:?}");
        };
        let open = *request;
        assert_eq!(
            source,
            &WorkbenchSource::App {
                device: "dev-1".into(),
                package: "com.example.app".into()
            },
            "the device window's key"
        );
        // Another request's answer isn't this report's.
        let id = WorkbenchId(9);
        let other = view.workbench_update(id, open + 1000, WorkbenchUpdate::Progress("x".into()));
        assert!(other.is_err());
        // The open's progress, then its end: the summary is asked once.
        assert!(matches!(
            view.workbench_update(id, open, WorkbenchUpdate::Progress("Pulling".into())),
            Ok(c) if c.is_empty()
        ));
        let opened = WorkbenchUpdate::Opened {
            title: "com.example.app 1.2".into(),
            apks: vec!["base.apk".into()],
            entries: 3,
            dex_magic: vec![],
            left_out: 0,
        };
        let cmds = view.workbench_update(id, open, opened).expect("its own");
        let [
            Command::Workbench(WorkbenchCommand::Summary {
                id: sid,
                request: ask,
            }),
        ] = cmds.as_slice()
        else {
            panic!("{cmds:?}");
        };
        assert_eq!(*sid, id);
        let ask = *ask;
        // Drawing again asks nothing more.
        let mut more = vec![];
        for _ in 0..2 {
            run(&ctx, |ui| workbench_section(ui, &mut view, &mut more));
        }
        assert!(more.is_empty(), "{more:?}");
        let summary = WorkbenchSummary {
            dex_files: 3,
            classes: 1200,
            methods: 9000,
            libs: 2,
            jni_exports: 5,
            likely_secrets: 4,
            not_loaded: vec!["base.apk!/assets/\u{202e}x.dex".into()],
            // Shown once, in the report's notes above, not here again.
            frameworks: vec![aemu_core::Framework::Cordova],
        };
        let cmds = view
            .workbench_update(id, ask, WorkbenchUpdate::Summary(summary))
            .expect("its own");
        assert!(
            matches!(cmds.as_slice(), [Command::Workbench(WorkbenchCommand::Close(c))] if *c == id),
            "the session ends once the counts came: {cmds:?}"
        );
        let shown = run(&ctx, |ui| workbench_section(ui, &mut view, &mut more)).join("\n");
        for part in [
            "3 DEX files",
            "1200 classes",
            "9000 methods",
            "2 native libraries",
            "5 JNI exports",
            "4 likely secrets",
            "Open in workbench",
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }
        assert!(!shown.contains('\u{202e}'), "{shown:?}");
        assert!(!shown.contains("Cordova:"), "{shown:?}");
        assert!(more.is_empty(), "{more:?}");
        // Nothing is left to close.
        assert_eq!(view.abandon(), Leftover::default());
        // Open in workbench: the window opens on the same source, once.
        assert_eq!(view.take_workbench_open(), None);
        view.open_in_workbench();
        assert_eq!(
            view.take_workbench_open(),
            Some(WorkbenchSource::App {
                device: "dev-1".into(),
                package: "com.example.app".into()
            })
        );
        assert_eq!(view.take_workbench_open(), None);
        // A view that goes while its session opens leaves it to close.
        let mut gone = ReportView::for_app("dev-1", "com.example.app");
        let mut out = vec![];
        run(&ctx, |ui| workbench_section(ui, &mut gone, &mut out));
        let Some(Command::Workbench(WorkbenchCommand::Open { request, .. })) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(
            gone.abandon(),
            Leftover {
                close: None,
                orphan: Some(*request)
            }
        );
        let mut known = ReportView::for_app("dev-1", "com.example.app");
        let mut out = vec![];
        run(&ctx, |ui| workbench_section(ui, &mut known, &mut out));
        let Some(Command::Workbench(WorkbenchCommand::Open { request, .. })) = out.first() else {
            panic!("{out:?}");
        };
        let _ = known.workbench_update(
            WorkbenchId(4),
            *request,
            WorkbenchUpdate::Progress("p".into()),
        );
        assert_eq!(
            known.abandon(),
            Leftover {
                close: Some(WorkbenchId(4)),
                orphan: None
            }
        );
    }

    #[test]
    fn components_get_launch_buttons_and_one_form() {
        let mut view = ReportView::for_app("d", "com.example.app");
        let r = report();
        view.state = ReportState::Loaded(Arc::new(r.clone()));
        let ctx = egui::Context::default();
        let shown = run(&ctx, |ui| {
            components_section(ui, &mut view, &r, &mut vec![])
        });
        assert!(shown.iter().any(|t| t == "Launch"), "{shown:?}");
        view.launcher = Some(LauncherForm::new(
            &r.exported[0],
            aemu_core::LaunchAction::StartActivity,
        ));
        let shown = run(&ctx, |ui| {
            components_section(ui, &mut view, &r, &mut vec![])
        });
        let line = aemu_core::preview_line(
            &[
                "am",
                "start",
                "-W",
                "-n",
                "com.example.app/com.example.app.Main",
            ]
            .map(str::to_owned),
        );
        assert!(shown.contains(&line), "{shown:?}");
        // A file's report says why it can't launch, without hover.
        let mut file = ReportView::for_file("d", PathBuf::from("/x/a.apk"));
        file.state = ReportState::Loaded(Arc::new(r.clone()));
        let shown = run(&ctx, |ui| {
            components_section(ui, &mut file, &r, &mut vec![])
        });
        assert!(
            shown
                .iter()
                .any(|t| t == crate::panels::launcher::NO_DEVICE),
            "{shown:?}"
        );
    }

    #[test]
    fn deep_link_try_opens_the_launcher_and_answers_route_by_package() {
        use aemu_core::{DataSpec, IntentFilterInfo, LaunchAction, PathKind, PathSpec};
        let mut r = report();
        r.exported[0].component.filters = vec![IntentFilterInfo {
            actions: vec!["android.intent.action.VIEW".into()],
            categories: vec!["android.intent.category.BROWSABLE".into()],
            data: vec![DataSpec {
                scheme: Some("allsafe".into()),
                host: Some("infosecadventures".into()),
                port: None,
                path: Some(PathSpec {
                    kind: PathKind::Prefix,
                    value: "/congrats".into(),
                }),
                mime_type: None,
            }],
            complete: true,
            auto_verify: false,
        }];
        let mut view = ReportView::for_app("d", "com.example.app");
        view.state = ReportState::Loaded(Arc::new(r.clone()));
        let row = view.deep_links.rows(&r)[0].clone();
        view.try_deep_link(&r, &row);
        let form = view.launcher.as_ref().expect("the form");
        assert_eq!(form.action, LaunchAction::OpenLink);
        assert_eq!(form.data, "allsafe://infosecadventures/congrats");
        assert_eq!(view.pending_section, Some(ReportSection::Exported));
        // The header counts the rows.
        let ctx = egui::Context::default();
        let shown = run(&ctx, |ui| sections(ui, &mut view, &r, &mut vec![]));
        assert!(shown.iter().any(|t| t == "Deep links (1)"), "{shown:?}");
        // Answers: only this app's, and only when asked.
        let ok = Ok(vec![]);
        assert!(!view.app_links_update("com.example.app", &ok));
        let mut out = vec![];
        view.deep_links.check("d", "com.example.app", &mut out);
        assert!(!view.app_links_update("com.other", &ok));
        assert!(view.app_links_update("com.example.app", &ok));
        // A file's report never takes one.
        let mut file = ReportView::for_file("d", PathBuf::from("/x/a.apk"));
        file.deep_links.check("d", "com.example.app", &mut out);
        assert!(!file.app_links_update("com.example.app", &ok));
    }

    #[test]
    fn unprotected_component_is_marked_without_hover() {
        let r = report();
        assert_eq!(
            component_marks(&r.exported[0]),
            ["Unprotected"],
            "a word, not only a colour"
        );
        let both = component("x.Y", true, false);
        assert_eq!(component_marks(&both), ["Unprotected", "Disabled"]);
        assert!(component_marks(&component("x.Z", false, true)).is_empty());
        let mut view = ReportView::for_app("d", "com.example.app");
        let ctx = egui::Context::default();
        let all = run(&ctx, |ui| {
            components_section(ui, &mut view, &r, &mut vec![])
        });
        assert!(all.iter().any(|t| t == "Unprotected"), "{all:?}");
        assert!(
            all.iter().any(|t| t.contains("exported (implicit)")),
            "{all:?}"
        );
    }

    #[test]
    fn failed_report_shows_reason_and_retry() {
        let mut view = ReportView::for_app("d", "com.example.app");
        view.default_open = true;
        view.state = ReportState::Loading;
        view.request = 5;
        view.failed(
            5,
            UserError {
                title: "An analysis is still finishing".into(),
                next_step: "Try again in a moment.".into(),
                details: String::new(),
            },
        );
        let mut out = vec![];
        let shown = draw(&mut view, &mut out);
        assert!(
            shown.iter().any(|t| t == "An analysis is still finishing"),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == "Try again in a moment."));
        assert!(shown.iter().any(|t| t == "Try again"));
        assert!(out.is_empty(), "drawing a failure asks for nothing");
        view.retry(&mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AnalyzeApp(..),
                ..
            }]
        ));
        assert!(view.loading());
        // An answer nobody waits for changes nothing.
        let mut idle = ReportView::for_app("d", "a.b");
        idle.loaded(0, Arc::new(report()));
        assert!(matches!(idle.state, ReportState::Idle));
    }

    #[test]
    fn manifest_text_is_sanitized() {
        let dirty = "<a name=\"x\u{202e}evil\u{200f}\x1b[31m\" \u{0}/>\n\ttwo\r";
        let (lines, cut) = manifest_lines(dirty);
        assert!(!cut);
        assert_eq!(lines.len(), 2);
        for l in &lines {
            assert!(
                !l.chars()
                    .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200f}'),
                "{l:?}"
            );
        }
        assert!(lines[0].contains('\u{241b}'), "escape made visible");
        assert_eq!(clean("a\u{202e}b\x07", 10), "ab\u{2407}");
        // The summary grid and the rows clean the same way.
        let mut r = report();
        r.manifest.package = "com.\u{202e}evil\x1b".into();
        let rows = manifest_rows(&r);
        assert!(
            !rows[0].1.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{:?}",
            rows[0]
        );
    }

    #[test]
    fn long_values_are_truncated() {
        let long = "a".repeat(10_000);
        let c = clean(&long, 200);
        assert_eq!(c.chars().count(), 201);
        assert!(c.ends_with('…'));
        let mut r = report();
        r.manifest.package = long.clone();
        r.manifest.version_name = Some(long.clone());
        for (_, v) in manifest_rows(&r) {
            assert!(v.chars().count() <= VALUE_LIMIT + 40, "{}", v.len());
        }
        let text = format!("{}\n", long.repeat(3));
        let (lines, _) = manifest_lines(&text);
        assert_eq!(lines[0].chars().count(), LINE_LIMIT + 1);
        let many = "x\n".repeat(MAX_LINES + 10);
        let (lines, cut) = manifest_lines(&many);
        assert_eq!((lines.len(), cut), (MAX_LINES, true));
    }

    #[test]
    fn incomplete_network_check_shows_the_note_and_the_open_reading() {
        let mut r = report();
        assert!(!network(&r).incomplete);
        assert_eq!(network(&r).cleartext, "no");
        r.manifest.app.nsc_complete = false;
        let n = network(&r);
        assert!(n.incomplete);
        assert!(n.cleartext.starts_with("yes"), "{}", n.cleartext);
        assert!(n.user_certs.starts_with("yes"));
        // A cut config or an unreadable file counts the same.
        let mut r = report();
        r.nsc_effective.complete = false;
        assert!(network(&r).incomplete);
        // The page shows the note, and the report as incomplete in words.
        r.manifest.complete = false;
        assert!(is_incomplete(&r));
        let mut view = ReportView::for_app("d", "a.b");
        let ctx = egui::Context::default();
        let all = run(&ctx, |ui| manifest_section(ui, &mut view, &r));
        assert!(
            all.iter().any(|t| t.contains(NOTE_NSC_INCOMPLETE)),
            "{all:?}"
        );
        let all = run(&ctx, |ui| sections(ui, &mut view, &r, &mut vec![]));
        assert!(all.iter().any(|t| t.contains("Incomplete")), "{all:?}");
    }

    #[test]
    fn filters_match_name_class_and_level() {
        let r = report();
        assert_eq!(filter_permissions(&r.permissions, "").len(), 3);
        assert_eq!(filter_permissions(&r.permissions, "camera").len(), 1);
        assert_eq!(filter_permissions(&r.permissions, "NORMAL").len(), 3);
        assert_eq!(filter_permissions(&r.permissions, "nothing").len(), 0);
        let list = vec![
            component("a.Main", true, true),
            component("a.Other", false, true),
        ];
        assert_eq!(filter_components(&list, "other").len(), 1);
        assert_eq!(filter_components(&list, "activity").len(), 2);
        assert_eq!(signing_text(&facts()), "v1, v2");
        let mut partly = facts();
        partly.signing.incomplete = true;
        assert_eq!(
            signing_text(&partly),
            "v1, v2 (signing block only partly read; there may be more)"
        );
        partly.signing = SigningSchemes {
            incomplete: true,
            ..SigningSchemes::default()
        };
        assert_eq!(
            signing_text(&partly),
            "none found (signing block only partly read; there may be more)"
        );
        assert_eq!(
            protection_label(Some(Protection {
                base: ProtectionBase::Signature,
                flags: FLAG_PRIVILEGED
            })),
            "signature, privileged"
        );
    }

    #[test]
    fn a_file_report_window_draws_and_stays_open() {
        let mut view = ReportView::for_file("d", PathBuf::from("/x/\u{202e}a.apk"));
        view.state = ReportState::Loaded(Arc::new(report()));
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut open = false;
        for _ in 0..2 {
            let mut o = ctx.run_ui(screen(), |ui| {
                open = show_file_window(ui.ctx(), &mut view, &mut out);
            });
            o.textures_delta.clear();
        }
        assert!(open && out.is_empty());
    }

    #[test]
    fn cap_notes_come_first() {
        let mut r = report();
        r.manifest.notes = vec![
            "Too many resource references; some values couldn't be read".into(),
            "<activity>: something".into(),
        ];
        let info = |t: &str| Note {
            level: NoteLevel::Info,
            text: t.into(),
        };
        r.notes = vec![
            Note {
                level: NoteLevel::Warn,
                text: "Debuggable".into(),
            },
            info("Certificate pins for 2 domains"),
            info("<activity>: something"),
            info("Too many resource references; some values couldn't be read"),
            Note {
                level: NoteLevel::Warn,
                text: NOTE_INCOMPLETE.into(),
            },
        ];
        let order: Vec<&str> = ordered_notes(&r).iter().map(|n| n.text.as_str()).collect();
        assert_eq!(
            order,
            [
                NOTE_INCOMPLETE,
                "Too many resource references; some values couldn't be read",
                "<activity>: something",
                "Debuggable",
                "Certificate pins for 2 domains",
            ]
        );
    }

    #[test]
    fn copy_never_puts_control_or_bidi_on_the_clipboard() {
        let (text, hidden) = copy_name("com.ex\u{202e}evil\nrm -rf\x1b[0m");
        assert!(hidden);
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() || c == '\u{202e}' || c == '\n'),
            "{text:?}"
        );
        assert_eq!(
            copy_name("com.example.Main"),
            ("com.example.Main".into(), false)
        );
        assert_eq!(
            copy_all_text(&manifest_lines("<a\u{202e} b=\"\x07\"/>\nline\u{200f}two").0),
            "<a b=\"\u{2407}\"/>\nlinetwo"
        );
        // Through the row: a click copies the cleaned form and says so.
        let mut r = report();
        r.exported = vec![component("com.ex\u{202e}evil\nrm", true, true)];
        let mut view = ReportView::for_app("d", "a.b");
        let ctx = egui::Context::default();
        let size = (700.0, 900.0);
        let mut at = None;
        let mut o = ctx.run_ui(crate::panels::table::testing::input(size, vec![]), |ui| {
            components_section(ui, &mut view, &r, &mut vec![])
        });
        for s in &o.shapes {
            if let egui::Shape::Text(t) = &s.shape
                && t.galley.text().starts_with("com.ex")
            {
                at = Some(t.visual_bounding_rect().center());
            }
        }
        o.textures_delta.clear();
        let at = at.expect("the row is drawn");
        let mut copied = vec![];
        let [down, up] = crate::panels::table::testing::click_at(at);
        for events in [down, up] {
            let mut o = ctx.run_ui(crate::panels::table::testing::input(size, events), |ui| {
                components_section(ui, &mut view, &r, &mut vec![])
            });
            for c in &o.platform_output.commands {
                if let egui::OutputCommand::CopyText(t) = c {
                    copied.push(t.clone());
                }
            }
            o.textures_delta.clear();
        }
        assert_eq!(copied.len(), 1, "{copied:?}");
        assert!(
            !copied[0].chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{:?}",
            copied[0]
        );
        assert!(view.copy_note);
        let all = run(&ctx, |ui| {
            components_section(ui, &mut view, &r, &mut vec![])
        });
        assert!(
            all.iter().any(|t| t.contains("hidden characters")),
            "{all:?}"
        );
    }

    #[test]
    fn only_visible_rows_are_drawn() {
        let mut r = report();
        r.permissions = (0..2_000)
            .map(|i| perm(&format!("com.example.PERM_{i:04}"), PermissionClass::Custom))
            .collect();
        let mut view = ReportView::for_app("d", "a.b");
        let ctx = egui::Context::default();
        let names = run(&ctx, |ui| permissions_section(ui, &mut view, &r))
            .into_iter()
            .filter(|t| t.starts_with("com.example.PERM_"))
            .count();
        assert!(names > 0 && names < 60, "{names} rows drawn");
    }

    pub(crate) fn highlighter(words: &[&str]) -> Arc<aemu_core::Highlighter> {
        let words: Vec<aemu_core::HighlightWord> = words
            .iter()
            .map(|p| aemu_core::HighlightWord {
                pattern: (*p).to_owned(),
                regex: false,
                match_case: false,
                color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Yellow),
                on: true,
                session_only: false,
            })
            .collect();
        Arc::new(aemu_core::Highlighter::compile(&words, 1).0)
    }

    /// The pieces of text drawn on a highlight background.
    pub(crate) fn marked_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        fn walk(shape: &egui::Shape, out: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => {
                    let job = &t.galley.job;
                    for sec in &job.sections {
                        if sec.format.background != egui::Color32::TRANSPARENT {
                            out.extend(
                                job.text
                                    .get(sec.byte_range.start.0..sec.byte_range.end.0)
                                    .map(str::to_owned),
                            );
                        }
                    }
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut out = vec![];
        for s in shapes {
            walk(&s.shape, &mut out);
        }
        out
    }

    #[test]
    fn app_report_lines_marked_and_section_jump_expands() {
        let mut view = ReportView::for_app("d", "com.example.app");
        view.state = ReportState::Loaded(Arc::new(report()));
        view.set_highlighter(&highlighter(&["record_audio", "debuggable"]));
        // The header starts closed; a jump opens it and the section.
        view.open_section(ReportSection::Permissions);
        let ctx = egui::Context::default();
        let mut out = vec![];
        let (mut texts, mut marked) = (vec![], vec![]);
        for _ in 0..3 {
            let mut o = ctx.run_ui(screen(), |ui| {
                show_report_sections(ui, &mut view, &mut out);
            });
            o.textures_delta.clear();
            texts = texts_in(&o.shapes);
            marked = marked_in(&o.shapes);
        }
        assert!(
            texts.iter().any(|t| t == "android.permission.RECORD_AUDIO"),
            "{texts:?}"
        );
        assert!(marked.iter().any(|m| m == "RECORD_AUDIO"), "{marked:?}");
        // The note "Debuggable" is the app's own wording: never marked.
        assert!(!marked.iter().any(|m| m == "Debuggable"), "{marked:?}");
        assert!(view.pending_section.is_none(), "the jump is taken once");
        // Each section's text is what it shows, one text per section.
        let texts = section_texts(&report());
        let sections: Vec<ReportSection> = texts.iter().map(|(s, _)| *s).collect();
        assert_eq!(
            sections,
            [
                ReportSection::Manifest,
                ReportSection::Permissions,
                ReportSection::Exported,
                ReportSection::Package
            ]
        );
        assert!(texts[1].1.contains("android.permission.RECORD_AUDIO"));
        assert!(texts[2].1.contains("com.example.app.Main"));
    }

    #[test]
    fn report_marks_and_lists_only_apk_text() {
        let mut r = report();
        r.package.oddities = vec!["An entry name with odd characters".into()];
        let draw = |words: &[&str]| -> Vec<String> {
            let mut view = ReportView::for_app("d", "com.example.app");
            view.set_highlighter(&highlighter(words));
            let ctx = egui::Context::default();
            let mut marked = vec![];
            let tall = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(700.0, 4000.0),
                )),
                ..Default::default()
            };
            for _ in 0..3 {
                let mut o = ctx.run_ui(tall.clone(), |ui| {
                    manifest_section(ui, &mut view, &r);
                    permissions_section(ui, &mut view, &r);
                    components_section(ui, &mut view, &r, &mut vec![]);
                    package_section(ui, &mut view, &r);
                });
                o.textures_delta.clear();
                marked = marked_in(&o.shapes);
            }
            marked
        };
        // The app's words: labels, notes, classes and levels, the kind and
        // how a component is exported, Yes and No, sizes, oddity notes.
        let ours = [
            "debuggable",
            "warning",
            "dangerous",
            "level",
            "normal",
            "activity",
            "implicit",
            "permission none",
            "yes",
            "compressed",
            "odd characters",
        ];
        let marked = draw(&ours);
        assert!(marked.is_empty(), "{marked:?}");
        for (section, text) in section_texts(&r) {
            let text = text.to_lowercase();
            for w in ours {
                assert!(!text.contains(w), "{section:?} lists {w}: {text}");
            }
        }
        // The APK's own text still is: names, the version, the ABI.
        let mut marked = draw(&["camera", "main", "1.2", "arm64", "classes"]);
        marked.sort();
        assert_eq!(marked, ["1.2", "CAMERA", "Main", "arm64", "classes"]);
    }

    #[test]
    fn component_permission_names_are_highlighted() {
        // The permission names in a component's detail are the APK's; the
        // words around them ("Activity · exported (implicit) · permission")
        // are the app's.
        let mut r = report();
        let mut gated = component("com.example.app.Main", false, true);
        gated.component.permission = Some("com.x.GATE".into());
        let mut provider = component("com.example.app.Files", false, true);
        provider.component.kind = ComponentKind::Provider;
        provider.component.read_permission = Some("com.x.READP".into());
        provider.component.write_permission = None;
        r.exported = vec![gated, provider];
        let words = [
            "gate", "readp", "exported", "implicit", "provider", "none", "write",
        ];
        let mut view = ReportView::for_app("d", "com.example.app");
        view.set_highlighter(&highlighter(&words));
        let ctx = egui::Context::default();
        let mut marked = vec![];
        for _ in 0..3 {
            let mut o = ctx.run_ui(screen(), |ui| {
                components_section(ui, &mut view, &r, &mut vec![]);
            });
            o.textures_delta.clear();
            marked = marked_in(&o.shapes);
        }
        marked.sort();
        assert_eq!(marked, ["GATE", "READP"]);
        // Listed under Exported too, without the app's words.
        let (_, exported) = section_texts(&r)
            .into_iter()
            .find(|(s, _)| *s == ReportSection::Exported)
            .expect("exported");
        assert!(exported.contains("com.x.GATE"), "{exported}");
        assert!(exported.contains("com.x.READP"), "{exported}");
        let lower = exported.to_lowercase();
        for w in ["exported", "implicit", "provider", "none", "read "] {
            assert!(!lower.contains(w), "{w}: {exported}");
        }
    }

    #[test]
    fn jump_opens_the_header_once_even_when_the_report_fails() {
        let mut view = ReportView::for_app("d", "com.example.app");
        view.state = ReportState::Loading;
        view.open_section(ReportSection::Permissions);
        use egui::collapsing_header::CollapsingState;
        let ctx = egui::Context::default();
        let mut id = egui::Id::NULL;
        // One frame; `close` folds the header first, as a click would.
        let mut frame = |view: &mut ReportView, close: bool| {
            if close && let Some(mut s) = CollapsingState::load(&ctx, id) {
                s.set_open(false);
                s.store(&ctx);
            }
            let mut o = ctx.run_ui(screen(), |ui| {
                id = show_report_sections(ui, view, &mut vec![]);
            });
            o.textures_delta.clear();
            CollapsingState::load(&ctx, id).is_some_and(|s| s.is_open())
        };
        assert!(frame(&mut view, false), "the jump opens the header");
        // The user folds it while the report loads: it stays folded.
        assert!(!frame(&mut view, true));
        assert!(!frame(&mut view, false));
        // The report fails: the header isn't forced open again, and the
        // section's jump is dropped.
        let id = view.request;
        view.failed(
            id,
            UserError {
                title: "Couldn't read the APK".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        assert!(!frame(&mut view, false));
        assert!(
            view.pending_section.is_none(),
            "a failed load drops the jump"
        );
    }

    #[test]
    fn report_text_stays_plain() {
        let mut r = report();
        r.permissions[0].name = "evil\u{202e}needle\x1b[31m".into();
        r.manifest_text = "<a b=\"needle\u{200f}\x07\"/>".into();
        let hostile = |text: &str| {
            text.chars()
                .any(|c| (c.is_control() && c != '\n') || c == '\u{202e}' || c == '\u{200f}')
        };
        let texts = section_texts(&r);
        for (_, text) in &texts {
            assert!(!hostile(text), "{text:?}");
        }
        // The hostile lines are there, as plain text, and listed.
        let hl = highlighter(&["needle"]);
        let key = hl.keys()[0];
        for section in [ReportSection::Permissions, ReportSection::Manifest] {
            let (_, text) = texts.iter().find(|(s, _)| *s == section).expect("section");
            assert!(text.contains("needle"), "{section:?}: {text:?}");
            let mut list = aemu_core::MatchList::default();
            list.add_text(
                &hl,
                aemu_core::HighlightSource::AppAnalysis,
                "t",
                text,
                || aemu_core::JumpTarget::AppReport {
                    package: "p".into(),
                    section,
                },
            );
            let entry = list
                .bucket(key, aemu_core::HighlightSource::AppAnalysis)
                .and_then(|b| b.entries.front())
                .expect("listed");
            let shown = entry.snippet.shown(true).text;
            assert!(shown.contains("needle") && !hostile(&shown), "{shown:?}");
        }
    }

    /// A sweep starts the exported activities the filter shows, each once;
    /// other kinds and hidden rows aren't in it.
    #[test]
    fn sweep_takes_the_filtered_activities() {
        let mut alias = component("com.example.notes.Alias", false, true);
        alias.component.kind = ComponentKind::ActivityAlias;
        let mut rx = component("com.example.notes.Rx", true, true);
        rx.component.kind = ComponentKind::Receiver;
        let list = vec![
            component("com.example.notes.Main", true, true),
            alias,
            rx,
            component("com.example.notes.Main", true, true),
            component("com.example.notes.Other", false, true),
        ];
        let all = filter_components(&list, "");
        assert_eq!(
            sweep_activities(&all),
            [
                "com.example.notes.Main",
                "com.example.notes.Alias",
                "com.example.notes.Other"
            ]
        );
        let some = filter_components(&list, "main");
        assert_eq!(sweep_activities(&some), ["com.example.notes.Main"]);
    }
}
