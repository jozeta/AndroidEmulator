//! The APK analysis workbench (M6 decisions 16, 18 and 25): one window per
//! APK, opened from a local file or an installed app. The left pane is the
//! file tree; above the content sit Back/Forward (Cmd/Ctrl+[ and ]) and the
//! breadcrumb; the tabs are Hex, Manifest, Resources, Code, Strings, Xrefs
//! and Native.
//!
//! The window only draws and sends `WorkbenchCommand`s; the core's session
//! does the reading. The core picks the session's id: the window sends one
//! `Open` with its request number and learns the id from the first answer.
//! A window closed before then is remembered by that request, and the
//! first later answer to it gets a `Close(id)`. Closing a window sends
//! `Close(id)` (and so does quit). Every answer carries its request; an
//! answer no view waits for is dropped. Everything from the APK is drawn
//! as plain text through `clean`, nothing is hover-only, and `Debug` shows
//! lengths only.
//!
//! The Code tab is the DEX browser (`code.rs`) and the Xrefs tab lists
//! uses (`xrefs.rs`). "Hook this" on a method makes the Java method hook
//! template: a workbench of an installed app hands it to that device's
//! window as a [`WorkbenchAction`] (its Frida tab); one opened on a file
//! has no device and copies it ("Template copied"). The Native tab
//! (`native.rs`) lists the native libraries and shows a library's tables
//! and disassembly; its "Hook this" asks the core for the Native hook of
//! a function by offset (M7 D4.2) and hands it off the same way, only for
//! a library of the device's ABI (the app tells each window
//! its device's ABI through `WorkbenchWindows::set_device_abis`).
//!
//! Patching (M7 F19): "Edit smali…" on a class opens the window's
//! [`PatchPane`] in the Code tab, and the left pane's "Patched APKs" shows
//! the [`PatchShared`] part every window shares (the patched folder, the
//! install, the signing key). The app hands each `Event::Patch` to
//! [`WorkbenchWindows::route_patch`]: an answer with a request goes to the
//! window that asked, one with request 0 to the shared part. "Open patched
//! APK" opens a new window, so each patch is its own session.

pub mod code;
pub mod files;
pub mod native;
pub mod nav;
pub mod strings;
pub mod xrefs;

pub use nav::{Nav, Place};

use crate::panels::app_report::clean;
use crate::panels::menu::small_note;
use crate::panels::patch::{PatchDevice, PatchPane, PatchShared, smali_prompt_body};
use crate::panels::viewer::next_request;
use crate::panels::workspace::PromptChoice;
use crate::theme::palette_of;
use aemu_core::{
    AnnotationSummary, Command, DisasmStart, HexFile, HookTemplate, MAX_RENAMES, MappingSummary,
    UserError, WORKBENCH_APP_CHANGED, WorkbenchCommand, WorkbenchId, WorkbenchSource,
    WorkbenchSummary, WorkbenchUpdate, call_this, framework_note, java_method_hook,
    split_entry_key,
};
use code::{CodeAction, CodePane};
use egui::{Button, CentralPanel, Id, Key, Modifiers, Panel, RichText, Ui, ViewportId};
use files::{HexPane, TreeCache, TreeClick};
use native::{NativeAction, NativePane};
use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use strings::{HitAction, ManifestView, ResourcesView, StringsView};
use xrefs::{XrefOpen, XrefsAction, XrefsPane};

/// Characters of a title, name or line shown.
const TITLE_LIMIT: usize = 120;
const NAME_LIMIT: usize = 300;
const NOTE_LIMIT: usize = 400;
/// Opens whose window closed before their id came, remembered at most.
/// The core answers every Open at once (a refusal or a progress note), so
/// an orphan waits a moment at most; 64 is far past what a user can close
/// in that moment.
const MAX_ORPHANS: usize = 64;

/// Said when a hook template was put on the clipboard.
pub const TEMPLATE_COPIED: &str = "Template copied";
/// Said when a hook template went to the device window's Frida tab.
pub const TEMPLATE_SENT: &str = "The hook template is in the device window's Frida tab";
/// Said while the core makes a native hook template.
pub const HOOK_MAKING: &str = "Making the hook template…";
/// Said when the device window that should take a template isn't open.
pub const TEMPLATE_COPIED_NO_WINDOW: &str =
    "Template copied: the device's window isn't open, so it can't take the template";

/// What a workbench window asks the app to do outside it.
#[derive(Clone, PartialEq, Eq)]
pub enum WorkbenchAction {
    /// Open this hook template (a new unsaved script named after
    /// `name_hint`) in the device window's Frida tab. `abi` is the
    /// library's ABI for a native hook (`None` for Java).
    HookTemplate {
        name_hint: String,
        text: String,
        abi: Option<String>,
    },
}

impl fmt::Debug for WorkbenchAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkbenchAction::HookTemplate {
                name_hint,
                text,
                abi,
            } => write!(
                f,
                "HookTemplate(name_hint: {} bytes, text: {} bytes, abi: {:?} bytes)",
                name_hint.len(),
                text.len(),
                abi.as_ref().map(String::len)
            ),
        }
    }
}

/// The labels of a pair of step buttons and why each is off: one reason
/// when one is off, `neither` when both are.
#[derive(Clone, Copy)]
pub struct StepReasons {
    pub back: &'static str,
    pub forward: &'static str,
    pub no_back: &'static str,
    pub no_forward: &'static str,
    pub neither: &'static str,
}

/// The reason shown beside a pair of step buttons, if any is off.
pub fn step_reason(r: &StepReasons, can_back: bool, can_forward: bool) -> Option<&'static str> {
    match (can_back, can_forward) {
        (false, false) => Some(r.neither),
        (false, true) => Some(r.no_back),
        (true, false) => Some(r.no_forward),
        (true, true) => None,
    }
}

/// Two step buttons with the reason for an off one as small text: -1 or 1
/// for the one clicked, else 0.
pub fn step_buttons(ui: &mut Ui, r: &StepReasons, can_back: bool, can_forward: bool) -> i8 {
    let mut step = 0;
    if ui.add_enabled(can_back, Button::new(r.back)).clicked() {
        step = -1;
    }
    if ui
        .add_enabled(can_forward, Button::new(r.forward))
        .clicked()
    {
        step = 1;
    }
    if let Some(reason) = step_reason(r, can_back, can_forward) {
        small_note(ui, reason);
    }
    step
}

const NAV_STEPS: StepReasons = StepReasons {
    back: "◀ Back",
    forward: "Forward ▶",
    no_back: "Nothing to go back to",
    no_forward: "Nothing ahead",
    neither: "Back and Forward (Cmd/Ctrl+[ and ]) follow the places you open",
};

/// The tabs of a workbench window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WbTab {
    #[default]
    Hex,
    Manifest,
    Resources,
    Code,
    Strings,
    Xrefs,
    Native,
}

impl WbTab {
    const ALL: [WbTab; 7] = [
        WbTab::Hex,
        WbTab::Manifest,
        WbTab::Resources,
        WbTab::Code,
        WbTab::Strings,
        WbTab::Xrefs,
        WbTab::Native,
    ];

    fn label(self) -> &'static str {
        match self {
            WbTab::Hex => "Hex",
            WbTab::Manifest => "Manifest",
            WbTab::Resources => "Resources",
            WbTab::Code => "Code",
            WbTab::Strings => "Strings",
            WbTab::Xrefs => "Xrefs",
            WbTab::Native => "Native",
        }
    }
}

/// A core error as one plain line: its title and next step.
pub fn user_text(e: &UserError) -> String {
    let title = clean(&e.title, NOTE_LIMIT);
    if e.next_step.is_empty() {
        title
    } else {
        format!("{title}. {}", clean(&e.next_step, NOTE_LIMIT))
    }
}

/// One request a view waits for: its number, the last progress note and
/// why it failed.
#[derive(Default)]
pub struct Ask {
    request: Option<u64>,
    pub progress: Option<String>,
    pub failed: Option<String>,
}

impl fmt::Debug for Ask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ask(request: {:?}, failed: {})",
            self.request,
            self.failed.is_some()
        )
    }
}

impl Ask {
    /// A new request number to wait for (an earlier one is forgotten, so
    /// its answer is dropped).
    pub fn begin(&mut self) -> u64 {
        let r = next_request();
        self.request = Some(r);
        self.progress = None;
        self.failed = None;
        r
    }

    /// Nothing is waited for and nothing failed.
    pub fn idle(&self) -> bool {
        self.request.is_none() && self.failed.is_none()
    }

    pub fn waiting(&self) -> bool {
        self.request.is_some()
    }

    /// Forgets a failure (Retry asks again).
    pub fn clear(&mut self) {
        self.failed = None;
    }

    /// `update` if it answers the request waited for: `Some` with the
    /// answer, `None` for a progress note or a failure (kept here), or the
    /// update back when it is another request's.
    pub fn take(
        &mut self,
        request: u64,
        update: WorkbenchUpdate,
    ) -> Result<Option<WorkbenchUpdate>, WorkbenchUpdate> {
        if self.request != Some(request) {
            return Err(update);
        }
        match update {
            WorkbenchUpdate::Progress(t) => {
                self.progress = Some(clean(&t, NOTE_LIMIT));
                Ok(None)
            }
            WorkbenchUpdate::Failed(e) => {
                self.request = None;
                self.progress = None;
                self.failed = Some(user_text(&e));
                Ok(None)
            }
            other => {
                self.request = None;
                self.progress = None;
                Ok(Some(other))
            }
        }
    }

    /// A spinner with the progress note while waiting; the failure in the
    /// warning colour.
    pub fn status_ui(&self, ui: &mut Ui, waiting: &str) {
        if self.waiting() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(self.progress.as_deref().unwrap_or(waiting));
            });
        }
        if let Some(reason) = &self.failed {
            ui.colored_label(palette_of(ui).warn_text, reason);
        }
    }
}

/// One workbench window's state.
pub struct WorkbenchWindow {
    id: Option<WorkbenchId>,
    open_request: u64,
    source: WorkbenchSource,
    /// The device an installed app's workbench came from.
    device: Option<String>,
    /// That device's ABI (`arm64-v8a`), when the app knows it.
    device_abi: Option<String>,
    tab: WbTab,
    nav: Nav,
    closed: bool,
    /// The window's close waits for the answer about unsaved smali edits.
    close_prompt: bool,
    /// The open's answers: progress, the title and APKs, or its failure.
    opened: Option<Opened>,
    open_progress: Option<String>,
    open_failed: Option<UserError>,
    /// The core removed the session (the app changed on the device).
    gone: Option<String>,
    summary_ask: Ask,
    summary: Option<WorkbenchSummary>,
    /// A native "Hook this" waiting for the core's template.
    hook_ask: Ask,
    /// A trace's JNI row waiting for its library and vaddr (M7 D4.5).
    native_at_ask: Ask,
    tree: TreeCache,
    hex: Option<HexPane>,
    manifest: ManifestView,
    resources: ResourcesView,
    strings: StringsView,
    code: CodePane,
    xrefs: XrefsPane,
    native: NativePane,
    out: Vec<WorkbenchCommand>,
    /// What the app is asked to do (a hook template for the device).
    actions: Vec<WorkbenchAction>,
    /// Text to put on the clipboard in the next pass.
    clipboard: Option<String>,
    /// The last thing done (a copy, a template sent), said under the
    /// breadcrumb.
    notice: Option<String>,
    /// The user's notes on this APK (M7 F13).
    notes: NotesState,
    /// The smali editor (M7 F19).
    patch: PatchPane,
    /// The part of patching every window shares.
    patch_shared: Arc<Mutex<PatchShared>>,
    /// Patched APKs to open in new windows.
    opens: Vec<PathBuf>,
}

/// The window's side of the user's notes: their counts and bookmarks, a
/// change waiting for the core, and the last mapping import.
#[derive(Default)]
struct NotesState {
    /// The counts (and bookmarks) asked for.
    fetch: Ask,
    /// A rename, comment or bookmark waiting for the core.
    change: Ask,
    /// A mapping import waiting for the core.
    mapping_ask: Ask,
    summary: Option<AnnotationSummary>,
    mapping: Option<MappingSummary>,
}

/// Said under the notes' counts: they belong to this build.
pub const NOTES_PER_BUILD: &str = "Your renames, comments and bookmarks are kept on this \
     computer for this exact build of the app (by the SHA-256 of base.apk): a new build starts \
     with no notes.";
/// Said while a mapping file is read.
const MAPPING_READING: &str = "Reading the mapping file…";

/// The notes' counts in one line.
fn notes_counts(s: &AnnotationSummary) -> String {
    let n = |count: usize, one: &str, many: &str| {
        format!("{count} {}", if count == 1 { one } else { many })
    };
    format!(
        "{} · {} from a mapping · {} · {}",
        n(s.user_renames, "rename", "renames"),
        s.mapped_renames,
        n(s.comments, "comment", "comments"),
        n(s.bookmarks.len(), "bookmark", "bookmarks"),
    )
}

/// What a mapping import did, one line each (nothing left out: no line).
fn mapping_lines(m: &MappingSummary) -> Vec<String> {
    let s = |n: u64| if n == 1 { "" } else { "s" };
    let mut lines = vec![format!(
        "Mapping: {} rename{} added.",
        m.added,
        s(m.added as u64)
    )];
    if m.left_out > 0 {
        lines.push(format!(
            "{} left out: an app keeps at most {MAX_RENAMES} renames.",
            m.left_out
        ));
    }
    if m.skipped > 0 {
        let (verb, those) = if m.skipped == 1 {
            ("line couldn't", "was")
        } else {
            ("lines couldn't", "were")
        };
        lines.push(format!("{} {verb} be read and {those} skipped.", m.skipped));
    }
    if m.unknown_classes > 0 {
        let (what, is) = if m.unknown_classes == 1 {
            ("class", "isn't")
        } else {
            ("classes", "aren't")
        };
        lines.push(format!(
            "{} {what} in the mapping {is} in this app.",
            m.unknown_classes
        ));
    }
    lines
}

/// What `Opened` said.
struct Opened {
    title: String,
    apks: Vec<String>,
    left_out: usize,
}

impl fmt::Debug for WorkbenchWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WorkbenchWindow(id: {:?}, {:?}, device: {:?} bytes, {:?}, {:?}, opened: {}, closed: {})",
            self.id,
            self.source,
            self.device.as_ref().map(String::len),
            self.tab,
            self.nav,
            self.opened.is_some(),
            self.closed
        )
    }
}

impl WorkbenchWindow {
    fn new(
        source: WorkbenchSource,
        open_request: u64,
        patch_shared: Arc<Mutex<PatchShared>>,
    ) -> WorkbenchWindow {
        // A dump's workbench hands its hook templates to the device window
        // it was recorded in, as an installed app's does.
        let device = match &source {
            WorkbenchSource::App { device, .. } | WorkbenchSource::Dumped { device, .. } => {
                Some(device.clone())
            }
            WorkbenchSource::File(_) => None,
        };
        WorkbenchWindow {
            id: None,
            open_request,
            source,
            device,
            device_abi: None,
            tab: WbTab::Hex,
            nav: Nav::default(),
            closed: false,
            close_prompt: false,
            opened: None,
            open_progress: None,
            open_failed: None,
            gone: None,
            summary_ask: Ask::default(),
            summary: None,
            hook_ask: Ask::default(),
            native_at_ask: Ask::default(),
            tree: TreeCache::default(),
            hex: None,
            manifest: ManifestView::default(),
            resources: ResourcesView::default(),
            strings: StringsView::default(),
            code: CodePane::default(),
            xrefs: XrefsPane::default(),
            native: NativePane::default(),
            out: Vec::new(),
            actions: Vec::new(),
            clipboard: None,
            notice: None,
            notes: NotesState::default(),
            patch: PatchPane::default(),
            patch_shared,
            opens: Vec::new(),
        }
    }

    /// The smali editor (tests).
    #[cfg(test)]
    pub fn patch(&mut self) -> &mut PatchPane {
        &mut self.patch
    }

    /// "Create key and write" in the key confirm (tests): the window's
    /// lock, then the shared part's, as in a pass.
    #[cfg(test)]
    pub fn create_key(&mut self) {
        let shared = self.patch_shared.clone();
        self.patch.create_key(&mut lock_shared(&shared));
    }

    /// This window's patch commands.
    pub fn take_patch_commands(&mut self) -> Vec<aemu_core::PatchCommand> {
        self.patch.take_commands()
    }

    /// Patched APKs to open in new windows.
    fn take_opens(&mut self) -> Vec<PathBuf> {
        self.opens.extend(self.patch.take_opens());
        std::mem::take(&mut self.opens)
    }

    /// "Workbench: " and the package and version (or the file name).
    pub fn title(&self) -> String {
        let name = match (&self.opened, &self.source) {
            (Some(o), _) => o.title.clone(),
            (None, WorkbenchSource::File(path)) => path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            (None, WorkbenchSource::App { package, .. }) => package.clone(),
            (None, WorkbenchSource::Dumped { package, .. }) => format!("{package} · loaded code"),
        };
        format!("Workbench: {}", clean(&name, TITLE_LIMIT))
    }

    #[cfg(test)]
    pub fn tab(&self) -> WbTab {
        self.tab
    }

    #[cfg(test)]
    pub fn nav(&self) -> &Nav {
        &self.nav
    }

    /// The ABI of the device this window's app came from (`None` when it
    /// isn't known, or for a file).
    pub fn set_device_abi(&mut self, abi: Option<String>) {
        if self.device.is_some() {
            self.device_abi = abi;
        }
    }

    /// The app's package when this window shows an installed app of
    /// `device` and its session is open.
    fn app_on(&self, device: &str) -> Option<&str> {
        match &self.source {
            WorkbenchSource::App { device: d, package }
                if d == device && self.id.is_some() && self.opened.is_some() && !self.closed =>
            {
                Some(package)
            }
            _ => None,
        }
    }

    /// A trace's JNI row: asks where library `lib_file` holds runtime
    /// `offset`, then shows its disassembly there. False while the session
    /// isn't open.
    pub fn open_native_at(&mut self, lib_file: String, offset: u64) -> bool {
        let Some(id) = self.id.filter(|_| self.opened.is_some()) else {
            return false;
        };
        let request = self.native_at_ask.begin();
        self.out.push(WorkbenchCommand::OpenNativeAt {
            id,
            lib_file,
            offset,
            request,
        });
        true
    }

    /// The user closed the window.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// The window's close button: unsaved smali edits are asked about
    /// first (Discard or Cancel); otherwise it closes. Whether the close
    /// goes on now.
    pub fn ask_close_window(&mut self) -> bool {
        if self.closed || !self.patch.unsaved() {
            self.close();
            return true;
        }
        self.close_prompt = true;
        false
    }

    #[cfg(test)]
    pub fn close_prompt_shown(&self) -> bool {
        self.close_prompt
    }

    /// The choice in the close prompt: Discard closes the window.
    pub fn close_prompt_choice(&mut self, choice: PromptChoice) {
        self.close_prompt = false;
        if choice == PromptChoice::Discard {
            self.close();
        }
    }

    /// "<class> in <title>" while the smali editor holds edits no patched
    /// APK holds (asked about at the window's close and at quit).
    pub fn unsaved_smali(&self) -> Option<String> {
        if self.closed || !self.patch.unsaved() {
            return None;
        }
        let class = self.patch.class().unwrap_or_default();
        Some(format!("{} in {}", clean(class, TITLE_LIMIT), self.title()))
    }

    /// The file the Hex tab shows.
    #[cfg(test)]
    pub fn hex_file(&self) -> Option<HexFile> {
        self.hex.as_ref().and_then(|h| h.file().cloned())
    }

    pub fn take_commands(&mut self) -> Vec<WorkbenchCommand> {
        let mut all = std::mem::take(&mut self.out);
        if let Some(h) = &mut self.hex {
            all.extend(h.take_commands());
        }
        all.extend(self.code.take_commands());
        all
    }

    /// An entry of the tree was clicked: it opens in hex.
    pub fn entry_clicked(&mut self, row: &aemu_core::TreeRow) {
        self.go(Place::Entry(row.key.clone()));
    }

    /// Find uses or Open on a hit.
    pub fn hit_action(&mut self, action: HitAction) {
        match action {
            HitAction::FindUses(target) => self.go(Place::Xrefs(target)),
            HitAction::Open(place) => self.go(place),
            HitAction::CopyAll(text, rows) => self.copied_rows(text, rows),
        }
    }

    /// What the Xrefs tab asked for.
    pub fn xrefs_action(&mut self, action: XrefsAction) {
        match action {
            XrefsAction::Open(open) => self.open_xref(open),
            XrefsAction::Copy(text, rows) => self.copied_rows(text, rows),
        }
    }

    /// "Copy all": the rows to the clipboard, and how many said.
    fn copied_rows(&mut self, text: String, rows: usize) {
        self.clipboard = Some(text);
        let s = if rows == 1 { "" } else { "s" };
        self.notice = Some(format!("Copied {rows} row{s}"));
    }

    /// Opens bookmark `i`: a step in the history, scrolled to its line.
    pub fn go_bookmark(&mut self, i: usize) {
        self.notice = None;
        let Some((place, offset)) = self.nav.go_bookmark(i) else {
            return;
        };
        self.visit(place);
        if let Some(offset) = offset {
            self.code.scroll_to(code::Anchor {
                method: None,
                offset: Some(offset),
            });
        }
    }

    /// Reads a ProGuard or R8 `mapping.txt` into this APK's renames.
    pub fn import_mapping(&mut self, path: std::path::PathBuf) {
        let Some(id) = self.id else {
            return;
        };
        self.notes.mapping = None;
        let request = self.notes.mapping_ask.begin();
        self.out
            .push(WorkbenchCommand::ImportMapping { id, path, request });
    }

    /// Asks for the notes' counts and bookmarks.
    fn fetch_notes(&mut self) {
        let Some(id) = self.id else {
            return;
        };
        let request = self.notes.fetch.begin();
        self.out.push(WorkbenchCommand::Annotations { id, request });
    }

    /// The core's notes changed: the counts, the bookmarks, and the code
    /// shown again with them.
    fn notes_changed(&mut self, s: AnnotationSummary) {
        self.nav.set_bookmarks(s.bookmarks.clone());
        self.code.bookmarked = s.bookmarks.iter().map(|b| b.target.clone()).collect();
        self.notes.summary = Some(s);
        let mut out = std::mem::take(&mut self.out);
        self.code.refresh(&mut out);
        self.out = out;
    }

    /// Sends one rename, comment or bookmark change.
    fn note_change(&mut self, change: code::NoteChange) {
        let Some(id) = self.id else {
            return;
        };
        self.notice = None;
        let request = self.notes.change.begin();
        self.out.push(change.command(id, request));
    }

    /// Goes to `place` (a step in the history unless it is the place
    /// shown) and shows it; showing the same place again retries what
    /// failed there (a view asks only for what it neither holds nor waits
    /// for).
    fn go(&mut self, place: Place) {
        self.notice = None;
        self.nav.go(place.clone());
        self.visit(place);
    }

    fn back(&mut self) {
        if let Some(place) = self.nav.back() {
            self.visit(place);
        }
    }

    fn forward(&mut self) {
        if let Some(place) = self.nav.forward() {
            self.visit(place);
        }
    }

    fn set_tab(&mut self, tab: WbTab) {
        if tab != WbTab::Hex
            && let Some(h) = &mut self.hex
        {
            h.release_keys();
        }
        if tab != WbTab::Code {
            self.code.release_keys();
        }
        self.tab = tab;
    }

    /// "Edit smali…" on class `class`, as the Code tab asks for it (tests).
    #[cfg(test)]
    pub fn edit_smali(&mut self, class: &str) {
        self.code_action(CodeAction::EditSmali(class.to_owned()));
    }

    /// What the Code tab asked for.
    fn code_action(&mut self, action: CodeAction) {
        match action {
            CodeAction::Go(place) => self.go(place),
            CodeAction::Hook(key) => self.hook(&key),
            CodeAction::Call(key) => self.call(&key),
            CodeAction::Copy(text, note) => {
                self.clipboard = Some(text);
                self.notice = Some(note.to_owned());
            }
            CodeAction::Note(change) => self.note_change(change),
            CodeAction::EditSmali(class) => {
                if let Some(id) = self.id {
                    self.notice = None;
                    self.set_tab(WbTab::Code);
                    self.patch.open(id, class);
                }
            }
        }
    }

    /// A row of the Xrefs tab: its method, scrolled to the use.
    fn open_xref(&mut self, open: XrefOpen) {
        self.go(open.place);
        if let Some(anchor) = open.anchor {
            self.code.scroll_to(anchor);
        }
    }

    /// "Hook this" on method `key`: the template goes to the device's
    /// window, or (no device) to the clipboard.
    fn hook(&mut self, key: &str) {
        match java_method_hook(key) {
            Ok(t) => self.hand_off(t, None),
            Err(r) => self.notice = Some(code::refusal_text(r).to_owned()),
        }
    }

    /// "Call this…" on method `key` (M7 D5.2): the call template goes where
    /// a hook template goes.
    fn call(&mut self, key: &str) {
        match call_this(key) {
            Ok(t) => self.hand_off(t, None),
            Err(r) => self.notice = Some(code::refusal_text(r).to_owned()),
        }
    }

    /// What the Native tab asked for.
    fn native_action(&mut self, action: NativeAction) {
        match action {
            NativeAction::Go(place) => self.go(place),
            NativeAction::Hook { lib, vaddr, label } => self.native_hook(lib, vaddr, label),
        }
    }

    /// "Hook this" on the function at `vaddr` of library `lib`: checked
    /// again here (the device's ABI), then asked of the core, which reads
    /// the function's bytes and makes the offset template (M7 D4.2); its
    /// answer is handed off as a Java hook is.
    fn native_hook(&mut self, lib: String, vaddr: u64, label: String) {
        let Some(row) = self.native.lib(&lib).cloned() else {
            self.notice = Some("That library isn't in this app".to_owned());
            return;
        };
        if let Some(reason) = native::native_hook_problem(&row, self.device_abi.as_deref()) {
            self.notice = Some(reason);
            return;
        }
        let Some(id) = self.id else {
            return;
        };
        let request = self.hook_ask.begin();
        self.out.push(WorkbenchCommand::NativeHook {
            id,
            lib,
            vaddr,
            label,
            request,
        });
        self.notice = Some(HOOK_MAKING.to_owned());
    }

    /// A template goes to the device's window, or (no device) to the
    /// clipboard.
    fn hand_off(&mut self, t: HookTemplate, abi: Option<String>) {
        if self.device.is_some() {
            self.actions.push(WorkbenchAction::HookTemplate {
                name_hint: t.name_hint,
                text: t.text,
                abi,
            });
            self.notice = Some(TEMPLATE_SENT.to_owned());
        } else {
            self.clipboard = Some(t.text);
            self.notice = Some(TEMPLATE_COPIED.to_owned());
        }
    }

    /// Shows `place` (no history step).
    fn visit(&mut self, place: Place) {
        let Some(id) = self.id else {
            return;
        };
        self.set_tab(place.tab());
        let out = &mut self.out;
        match place {
            Place::Entry(key) => {
                let label = entry_label(&key);
                if let Some(h) = &mut self.hex {
                    h.open(HexFile::Entry(key), 0, label);
                }
            }
            Place::Hex(file, at) => {
                let label = match &file {
                    HexFile::Entry(key) => entry_label(key),
                    HexFile::Apk(apk) => format!("{} (raw bytes)", clean(apk, NAME_LIMIT)),
                    HexFile::Device { .. } => String::new(),
                };
                if let Some(h) = &mut self.hex {
                    h.open(file, at, label);
                }
            }
            Place::Manifest => self.manifest.ensure(id, out),
            Place::Resources => self.resources.ensure(id, out),
            Place::Package(p) => self.code.package(id, p, out),
            place @ (Place::Class(_) | Place::Method(..)) => self.code.open(id, place, out),
            Place::Strings(q) => self.strings.restore(q),
            Place::Xrefs(t) => self.xrefs.find(id, t, out),
            Place::NativeLibs => self.native.show_list(id, out),
            Place::Lib(key, kind) => self.native.show_lib(id, key, kind, out),
            Place::Disasm(key, start) => self.native.show_disasm(id, key, start, out),
        }
    }

    /// A tab was chosen: Manifest and Resources are places; the others
    /// keep what they show.
    fn choose_tab(&mut self, tab: WbTab) {
        match tab {
            WbTab::Manifest => self.go(Place::Manifest),
            WbTab::Resources => self.go(Place::Resources),
            other => self.set_tab(other),
        }
    }

    /// One answer of the core for this window.
    fn apply(&mut self, id: WorkbenchId, request: u64, update: WorkbenchUpdate) {
        self.id.get_or_insert(id);
        if request == self.open_request && self.opened.is_none() {
            match update {
                WorkbenchUpdate::Progress(t) => self.open_progress = Some(clean(&t, NOTE_LIMIT)),
                WorkbenchUpdate::Opened {
                    title,
                    apks,
                    entries,
                    left_out,
                    ..
                } => {
                    self.opened = Some(Opened {
                        title,
                        apks,
                        left_out,
                    });
                    self.tree = TreeCache::new(entries);
                    self.hex = Some(HexPane::new(id));
                    let request = self.summary_ask.begin();
                    self.out.push(WorkbenchCommand::Summary { id, request });
                    self.fetch_notes();
                }
                WorkbenchUpdate::Failed(e) => self.open_failed = Some(e),
                _ => {}
            }
            return;
        }
        if request == 0 {
            if let WorkbenchUpdate::Failed(e) = update
                && e.title == WORKBENCH_APP_CHANGED
            {
                self.gone = Some(user_text(&e));
            }
            return;
        }
        let update = match update {
            WorkbenchUpdate::Tree(rows) => {
                self.tree.answer(request, rows);
                return;
            }
            WorkbenchUpdate::Failed(e) => {
                if self.tree.fail(request, user_text(&e)) {
                    return;
                }
                WorkbenchUpdate::Failed(e)
            }
            other => other,
        };
        let update = match &mut self.hex {
            Some(h) => match h.answer(request, update) {
                Ok(()) => return,
                Err(u) => u,
            },
            None => update,
        };
        let Err(update) = self.manifest.answer(request, update) else {
            return;
        };
        let Err(update) = self.resources.answer(request, update) else {
            return;
        };
        let Err(update) = self.strings.answer(request, update) else {
            return;
        };
        let update = match self.code.answer(request, update) {
            Ok(Some(action)) => return self.code_action(action),
            Ok(None) => return,
            Err(u) => u,
        };
        let Err(update) = self.xrefs.answer(request, update) else {
            return;
        };
        let Err(update) = self.native.answer(request, update) else {
            return;
        };
        let update = match self.hook_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::NativeHook { template, abi })) => {
                match template {
                    Ok(t) => self.hand_off(t, Some(abi)),
                    Err(r) => self.notice = Some(code::refusal_text(r).to_owned()),
                }
                return;
            }
            Ok(_) => {
                if let Some(why) = self.hook_ask.failed.take() {
                    self.notice = Some(why);
                }
                return;
            }
            Err(u) => u,
        };
        let update = match self.native_at_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::NativeAt { lib, vaddr })) => {
                self.go(Place::Disasm(lib, DisasmStart::Address(vaddr)));
                return;
            }
            Ok(_) => {
                if let Some(why) = self.native_at_ask.failed.take() {
                    self.notice = Some(why);
                }
                return;
            }
            Err(u) => u,
        };
        let update = match self.notes.change.take(request, update) {
            Ok(Some(WorkbenchUpdate::Annotations(s))) => return self.notes_changed(s),
            Ok(_) => {
                // Refused (a member the class doesn't define, a bad name):
                // said as the core said it.
                if let Some(why) = self.notes.change.failed.take() {
                    self.notice = Some(why);
                }
                return;
            }
            Err(u) => u,
        };
        let update = match self.notes.fetch.take(request, update) {
            Ok(Some(WorkbenchUpdate::Annotations(s))) => return self.notes_changed(s),
            Ok(_) => return,
            Err(u) => u,
        };
        let update = match self.notes.mapping_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::MappingImported(m))) => {
                self.notes.mapping = Some(m);
                self.fetch_notes();
                return;
            }
            Ok(_) => return,
            Err(u) => u,
        };
        if let Ok(Some(WorkbenchUpdate::Summary(s))) = self.summary_ask.take(request, update) {
            self.summary = Some(s);
        }
        // Anything else answers a request no view waits for: dropped.
    }

    /// Draws the window.
    /// The prompt about unsaved smali edits before the window closes.
    fn close_prompt_ui(&mut self, ui: &mut Ui) {
        if !self.close_prompt {
            return;
        }
        let Some(row) = self.unsaved_smali() else {
            self.close_prompt = false;
            return;
        };
        let mut choice = None;
        let modal = egui::Modal::new(Id::unique("wb-smali-close")).show(ui.ctx(), |ui| {
            choice = smali_prompt_body(ui, &[row], "Close without saving");
        });
        if choice.is_none() && modal.should_close() {
            choice = Some(PromptChoice::Cancel);
        }
        if let Some(c) = choice {
            self.close_prompt_choice(c);
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        if let Some(e) = &self.open_failed {
            let (title, next) = (clean(&e.title, NOTE_LIMIT), clean(&e.next_step, NOTE_LIMIT));
            let mut close = false;
            CentralPanel::default().show(ui, |ui| {
                ui.heading(title);
                if !next.is_empty() {
                    ui.label(next);
                }
                ui.add_space(8.0);
                close = ui.button("Close this window").clicked();
            });
            if close {
                self.closed = true;
            }
            return;
        }
        let (Some(id), Some(opened)) = (self.id, &self.opened) else {
            CentralPanel::default().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Opening the APK…");
                });
                if let Some(p) = &self.open_progress {
                    small_note(ui, p);
                }
            });
            return;
        };
        let title = clean(&opened.title, TITLE_LIMIT);
        let apks = opened.apks.clone();
        let left_out = opened.left_out;
        if let Some(gone) = &self.gone {
            let gone = gone.clone();
            let mut close = false;
            CentralPanel::default().show(ui, |ui| {
                ui.colored_label(palette_of(ui).warn_text, gone);
                close = ui.button("Close this window").clicked();
            });
            if close {
                self.closed = true;
            }
            return;
        }
        if let Some(text) = self.clipboard.take() {
            ui.ctx().copy_text(text);
        }
        let back = ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::OpenBracket));
        let forward = ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::CloseBracket));
        if back {
            self.back();
        }
        if forward {
            self.forward();
        }
        let mut click = None;
        Panel::left("wb-left")
            .resizable(true)
            .default_size(300.0)
            .show(ui, |ui| {
                ui.label(RichText::new(title).strong());
                self.summary_ui(ui, id);
                ui.separator();
                self.notes_ui(ui);
                ui.separator();
                egui::CollapsingHeader::new("Patched APKs")
                    .id_salt("wb-patched")
                    .show(ui, |ui| {
                        let mut shared = lock_shared(&self.patch_shared);
                        shared.ui(ui);
                        self.opens.extend(shared.take_opens());
                    });
                ui.separator();
                if left_out > 0 {
                    small_note(
                        ui,
                        &format!(
                            "{left_out} entries aren't listed (the list stops at its cap); search and hex still read the whole APK."
                        ),
                    );
                }
                let selected = match self.nav.current() {
                    Some(Place::Entry(k)) => Some(k.clone()),
                    _ => None,
                };
                click = files::tree_ui(
                    ui,
                    &mut self.tree,
                    &apks,
                    selected.as_deref(),
                    id,
                    &mut self.out,
                );
            });
        match click {
            Some(TreeClick::Entry(row)) => self.entry_clicked(&row),
            Some(TreeClick::Apk(apk)) => self.go(Place::Hex(HexFile::Apk(apk), 0)),
            None => {}
        }
        CentralPanel::default().show(ui, |ui| {
            self.nav_ui(ui);
            ui.horizontal(|ui| {
                for tab in WbTab::ALL {
                    if ui.selectable_label(self.tab == tab, tab.label()).clicked() {
                        self.choose_tab(tab);
                    }
                }
            });
            ui.separator();
            self.tab_ui(ui, id);
        });
    }

    fn summary_ui(&mut self, ui: &mut Ui, id: WorkbenchId) {
        self.summary_ask
            .status_ui(ui, "Counting classes and secrets…");
        if self.summary_ask.failed.is_some() && ui.button("Retry").clicked() {
            self.retry_summary(id);
        }
        let Some(s) = &self.summary else {
            return;
        };
        small_note(
            ui,
            &format!(
                "{} DEX files · {} classes · {} methods · {} native libraries · {} JNI exports · {} likely secrets",
                s.dex_files, s.classes, s.methods, s.libs, s.jni_exports, s.likely_secrets
            ),
        );
        // Our fixed wording; a Hermes version is only a number from the file.
        for f in &s.frameworks {
            small_note(ui, &framework_note(f));
        }
        if !s.not_loaded.is_empty() {
            ui.colored_label(
                palette_of(ui).warn_text,
                RichText::new(
                    "DEX files not loaded by Android (searchable, not in the class list):",
                )
                .small(),
            );
            for place in &s.not_loaded {
                small_note(ui, &clean(place, NAME_LIMIT));
            }
        }
    }

    /// The notes panel: the counts and what they belong to, and Import
    /// mapping.txt… with its result.
    fn notes_ui(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("Your notes").strong());
        self.notes.fetch.status_ui(ui, "Reading your notes…");
        if let Some(s) = &self.notes.summary {
            small_note(ui, &notes_counts(s));
            if s.dropped > 0 {
                let p = palette_of(ui);
                let (what, was) = if s.dropped == 1 {
                    ("entry", "was")
                } else {
                    ("entries", "were")
                };
                ui.label(
                    RichText::new(format!(
                        "{} {what} of the notes file broke a rule and {was} left out.",
                        s.dropped
                    ))
                    .small()
                    .color(p.warn_text),
                );
            }
            if s.secret_looking > 0 {
                small_note(
                    ui,
                    &format!(
                        "{} of your notes look like secrets; a workspace export takes them only when you tick this app.",
                        s.secret_looking
                    ),
                );
            }
        }
        small_note(ui, NOTES_PER_BUILD);
        let busy = self.notes.mapping_ask.waiting();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Import mapping.txt…"))
                .clicked()
                && let Some(path) = crate::pickers::pick_mapping()
            {
                self.import_mapping(path);
            }
            if busy {
                small_note(ui, "An import is running");
            }
        });
        small_note(
            ui,
            "A ProGuard or R8 mapping.txt fills in the original names; your own renames win.",
        );
        self.notes.mapping_ask.status_ui(ui, MAPPING_READING);
        if let Some(m) = &self.notes.mapping {
            for line in mapping_lines(m) {
                small_note(ui, &line);
            }
        }
    }

    fn nav_ui(&mut self, ui: &mut Ui) {
        let mut go = None;
        let (can_back, can_forward) = (self.nav.can_back(), self.nav.can_forward());
        let mut step = 0i8;
        let mut bookmark = None;
        ui.horizontal_wrapped(|ui| {
            step = step_buttons(ui, &NAV_STEPS, can_back, can_forward);
            let marks = self.nav.bookmarks();
            if marks.is_empty() {
                ui.add_enabled(false, egui::Button::new("Bookmarks"));
                small_note(ui, "No bookmarks yet");
            } else {
                ui.menu_button("Bookmarks", |ui| {
                    for (i, b) in marks.iter().enumerate() {
                        let name = nav::bookmark_label(b);
                        if ui.button(&name).clicked() {
                            bookmark = Some(i);
                            ui.close();
                        }
                        small_note(ui, &nav::target_name(&b.target));
                    }
                });
            }
            for (i, (label, place)) in self.nav.breadcrumb().into_iter().enumerate() {
                if i > 0 {
                    ui.label("›");
                }
                if ui.link(label).clicked() {
                    go = Some(place);
                }
            }
        });
        match step {
            -1 => self.back(),
            1 => self.forward(),
            _ => {}
        }
        if let Some(place) = go {
            self.go(place);
        }
        if let Some(i) = bookmark {
            self.go_bookmark(i);
        }
        if self.notes.change.waiting() {
            small_note(ui, "Saving your note…");
        }
        if let Some(n) = &self.notice {
            small_note(ui, n);
        }
    }

    /// Asks for the summary again (after it failed).
    fn retry_summary(&mut self, id: WorkbenchId) {
        let request = self.summary_ask.begin();
        self.out.push(WorkbenchCommand::Summary { id, request });
    }

    fn tab_ui(&mut self, ui: &mut Ui, id: WorkbenchId) {
        match self.tab {
            WbTab::Hex => {
                let view_id = Id::unique(("wb-hex", self.open_request));
                if let Some(h) = &mut self.hex {
                    h.ui(ui, view_id);
                }
            }
            WbTab::Manifest => self.manifest.ui(ui, id, &mut self.out),
            WbTab::Resources => self.resources.ui(ui, id, &mut self.out),
            WbTab::Strings => {
                let before = self.out.len();
                let action = self.strings.ui(ui, id, &mut self.out);
                let searched = self.out.get(before..).is_some_and(|new| {
                    new.iter()
                        .any(|c| matches!(c, WorkbenchCommand::Search { .. }))
                });
                if searched {
                    // A step back returns to the earlier search's text.
                    self.nav.go(Place::Strings(self.strings.text.clone()));
                }
                if let Some(action) = action {
                    self.hit_action(action);
                }
            }
            WbTab::Code if self.patch.is_open() => {
                let editor_id = Id::unique(("wb-patch", self.open_request));
                let shared = self.patch_shared.clone();
                let mut shared = lock_shared(&shared);
                self.patch.ui(ui, &mut shared, editor_id);
            }
            WbTab::Code => {
                let hex_id = Id::unique(("wb-method-hex", self.open_request));
                if let Some(action) = self.code.ui(ui, id, hex_id, &mut self.out) {
                    self.code_action(action);
                }
            }
            WbTab::Xrefs => {
                if let Some(action) = self.xrefs.ui(ui, id, &mut self.out) {
                    self.xrefs_action(action);
                }
            }
            WbTab::Native => {
                let abi = self.device_abi.clone();
                if let Some(action) = self.native.ui(ui, id, abi.as_deref(), &mut self.out) {
                    self.native_action(action);
                }
            }
        }
    }
}

/// An entry's label: its name inside its APK, plain.
fn entry_label(key: &str) -> String {
    let name = split_entry_key(key).map_or(key, |(_, name)| name);
    clean(name, NAME_LIMIT)
}

fn lock(state: &Mutex<WorkbenchWindow>) -> MutexGuard<'_, WorkbenchWindow> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// The shared patch part. Taken after a window's lock, never before it.
fn lock_shared(state: &Mutex<PatchShared>) -> MutexGuard<'_, PatchShared> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// One open window.
struct Handle {
    viewport: ViewportId,
    state: Arc<Mutex<WorkbenchWindow>>,
}

/// The open workbench windows, and the opens whose window closed before
/// their id came.
#[derive(Default)]
pub struct WorkbenchWindows {
    windows: Vec<Handle>,
    orphans: VecDeque<u64>,
    /// The part of patching every window shares (M7 F19).
    patch: Arc<Mutex<PatchShared>>,
}

impl fmt::Debug for WorkbenchWindows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WorkbenchWindows({} open, {} orphans)",
            self.windows.len(),
            self.orphans.len()
        )
    }
}

impl WorkbenchWindows {
    pub fn len(&self) -> usize {
        self.windows.len()
    }

    /// Remembers an open whose owner is gone (a closed device window's
    /// summary session): its first answer gets a `Close`.
    pub fn adopt_orphan(&mut self, request: u64) {
        self.orphans.push_back(request);
        if self.orphans.len() > MAX_ORPHANS {
            self.orphans.pop_front();
        }
    }

    /// Whether an answer is a window's, or an orphaned open's (which
    /// [`WorkbenchWindows::route`] closes).
    pub fn claims(&self, id: WorkbenchId, request: u64) -> bool {
        self.orphans.contains(&request)
            || self.windows.iter().any(|h| {
                let w = lock(&h.state);
                match w.id {
                    Some(known) => known == id,
                    None => request == w.open_request,
                }
            })
    }

    /// Hands an answer to its window (its viewport, to repaint); an answer
    /// to an open whose window is gone gets `Close(id)` in `out`.
    pub fn route(
        &mut self,
        id: WorkbenchId,
        request: u64,
        update: WorkbenchUpdate,
        out: &mut Vec<Command>,
    ) -> Option<ViewportId> {
        for h in &self.windows {
            let mut w = lock(&h.state);
            let mine = match w.id {
                Some(known) => known == id,
                None => request == w.open_request,
            };
            if mine {
                w.apply(id, request, update);
                return Some(h.viewport);
            }
        }
        if let Some(at) = self.orphans.iter().position(|r| *r == request) {
            self.orphans.remove(at);
            out.push(Command::Workbench(WorkbenchCommand::Close(id)));
        }
        None
    }

    /// The windows' commands, and `Close` for each window closed (whose
    /// state goes now); the patch commands, and an `Open` for each patched
    /// APK a window asked to open (a new window each).
    pub fn sync(&mut self) -> Vec<Command> {
        let mut out = Vec::new();
        let mut orphans = Vec::new();
        let mut opens = Vec::new();
        self.windows.retain(|h| {
            let mut w = lock(&h.state);
            out.extend(w.take_commands().into_iter().map(Command::Workbench));
            out.extend(w.take_patch_commands().into_iter().map(Command::Patch));
            opens.extend(w.take_opens());
            if !w.closed {
                return true;
            }
            match w.id {
                Some(id) => out.push(Command::Workbench(WorkbenchCommand::Close(id))),
                None => orphans.push(w.open_request),
            }
            false
        });
        for r in orphans {
            self.orphans.push_back(r);
            if self.orphans.len() > MAX_ORPHANS {
                self.orphans.pop_front();
            }
        }
        {
            let mut shared = lock_shared(&self.patch);
            out.extend(shared.take_commands().into_iter().map(Command::Patch));
            opens.extend(shared.take_opens());
        }
        for path in opens {
            out.push(open_workbench(self, WorkbenchSource::File(path)));
        }
        out
    }

    /// Hands one patch answer on (M7 F19): one with a request to the
    /// window that asked (a new patched APK lists the folder again), one
    /// with request 0 to the shared part (a key step's end to the window
    /// that waits for the key). The viewports to redraw.
    pub fn route_patch(&mut self, request: u64, update: aemu_core::PatchUpdate) -> Vec<ViewportId> {
        let all: Vec<ViewportId> = self.windows.iter().map(|h| h.viewport).collect();
        if request == 0 {
            let (key, why) = {
                let mut shared = lock_shared(&self.patch);
                let key = shared.answer(update);
                (key, shared.failure().cloned())
            };
            if let Some(present) = key {
                for h in &self.windows {
                    lock(&h.state).patch.key_ready(present, why.clone());
                }
            }
            return all;
        }
        let mut pending = Some(update);
        for h in &self.windows {
            let Some(update) = pending.take() else {
                break;
            };
            let created = matches!(update, aemu_core::PatchUpdate::Created(_));
            let answered = lock(&h.state).patch.answer(request, update);
            match answered {
                Ok(()) if created => {
                    lock_shared(&self.patch).refresh();
                    return all;
                }
                Ok(()) => return vec![h.viewport],
                Err(u) => pending = Some(*u),
            }
        }
        // An answer no window waits for (its window closed): dropped.
        Vec::new()
    }

    /// The running devices patched APKs can be installed on.
    pub fn set_patch_devices(&self, devices: Vec<PatchDevice>) {
        lock_shared(&self.patch).set_devices(devices);
    }

    /// What the windows ask of the app: each with its window (its open
    /// request) and the device it came from.
    pub fn take_actions(&mut self) -> Vec<(u64, String, WorkbenchAction)> {
        let mut all = Vec::new();
        for h in &self.windows {
            let mut w = lock(&h.state);
            let actions = std::mem::take(&mut w.actions);
            if let Some(device) = w.device.clone() {
                all.extend(
                    actions
                        .into_iter()
                        .map(|a| (w.open_request, device.clone(), a)),
                );
            }
        }
        all
    }

    /// Tells each window of an installed app its device's ABI (`abi_of`
    /// the device's id), for the Native tab's "this device" and Hook this.
    pub fn set_device_abis(&self, abi_of: impl Fn(&str) -> Option<String>) {
        for h in &self.windows {
            let mut w = lock(&h.state);
            // An empty ABI (a config without `abi.type`) is unknown.
            let abi = w
                .device
                .as_deref()
                .and_then(&abi_of)
                .filter(|a| !a.is_empty());
            w.set_device_abi(abi);
        }
    }

    /// The apps of `device` with a workbench window whose session is open.
    pub fn app_packages(&self, device: &str) -> Vec<String> {
        let mut apps: Vec<String> = self
            .windows
            .iter()
            .filter_map(|h| lock(&h.state).app_on(device).map(str::to_owned))
            .collect();
        apps.sort();
        apps.dedup();
        apps
    }

    /// A trace's JNI row on `device`: the first open workbench window of
    /// `package` there shows the library at the offset; its viewport (to
    /// focus), or `None` when no such window is open.
    pub fn open_native_at(
        &self,
        device: &str,
        package: &str,
        lib_file: String,
        offset: u64,
    ) -> Option<ViewportId> {
        for h in &self.windows {
            let mut w = lock(&h.state);
            if w.app_on(device) == Some(package) && w.open_native_at(lib_file.clone(), offset) {
                return Some(h.viewport);
            }
        }
        None
    }

    /// Says `text` in the window opened by `request` (and redraws it).
    pub fn notice(&self, ctx: &egui::Context, request: u64, text: &str) {
        for h in &self.windows {
            let mut w = lock(&h.state);
            if w.open_request == request {
                w.notice = Some(text.to_owned());
                ctx.request_repaint_of(h.viewport);
            }
        }
    }

    /// Each window's unsaved smali edits ("<class> in <title>"), asked
    /// about at quit.
    pub fn unsaved_smali(&self) -> Vec<String> {
        self.windows
            .iter()
            .filter_map(|h| lock(&h.state).unsaved_smali())
            .collect()
    }

    /// Closes every window (at quit): their `Close` commands.
    pub fn close_all(&mut self) -> Vec<Command> {
        for h in &self.windows {
            lock(&h.state).close();
        }
        self.sync()
    }

    /// Declares the open windows; every `ui` pass of the root must.
    pub fn show(&self, ctx: &egui::Context, commands: &Sender<Command>) {
        for h in &self.windows {
            let title = lock(&h.state).title();
            let builder = crate::icon::with_app_icon(egui::ViewportBuilder::default())
                .with_title(title)
                .with_inner_size([1100.0, 720.0])
                .with_min_inner_size([640.0, 400.0]);
            let state = h.state.clone();
            let commands = commands.clone();
            ctx.show_viewport_deferred(h.viewport, builder, move |ui, _class| {
                let closing = ui.ctx().input(|i| i.viewport().close_requested());
                let mut w = lock(&state);
                if closing && !w.ask_close_window() {
                    // Unsaved smali edits: asked about first.
                    ui.ctx()
                        .send_viewport_cmd(egui::ViewportCommand::CancelClose);
                }
                w.ui(ui);
                w.close_prompt_ui(ui);
                for c in w.take_commands() {
                    // A gone core is reported by the main window.
                    let _ = commands.send(Command::Workbench(c));
                }
                let patch_waits = w.patch.has_commands()
                    || !w.opens.is_empty()
                    || lock_shared(&w.patch_shared).has_commands();
                if w.closed || !w.actions.is_empty() || patch_waits {
                    // The main window drops it (and sends Close), hands
                    // its actions on, or sends its patch commands, next
                    // pass.
                    ui.ctx().request_repaint_of(ViewportId::ROOT);
                }
            });
        }
    }

    /// Queues `action` as if window `i` asked for it (tests).
    #[cfg(test)]
    pub(crate) fn push_action(&self, i: usize, action: WorkbenchAction) {
        lock(&self.windows[i].state).actions.push(action);
    }

    #[cfg(test)]
    pub(crate) fn with<R>(&self, i: usize, f: impl FnOnce(&mut WorkbenchWindow) -> R) -> R {
        f(&mut lock(&self.windows[i].state))
    }
}

/// Opens a workbench window on `source`: the `Open` command to send (once;
/// every answer to it carries the request).
pub fn open_workbench(set: &mut WorkbenchWindows, source: WorkbenchSource) -> Command {
    let request = next_request();
    let window = WorkbenchWindow::new(source.clone(), request, set.patch.clone());
    set.windows.push(Handle {
        viewport: ViewportId::from_hash_of(("workbench", request)),
        state: Arc::new(Mutex::new(window)),
    });
    Command::Workbench(WorkbenchCommand::Open { source, request })
}

#[cfg(test)]
mod tests {
    use super::strings::HitAction;
    use super::*;
    use aemu_core::{HexFile, TreeRow, UserError, WorkbenchSummary, XrefTarget};

    fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    fn draw(set: &WorkbenchWindows, i: usize) -> Vec<String> {
        let ctx = egui::Context::default();
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1100.0, 800.0),
            )),
            ..Default::default()
        };
        let mut shown = vec![];
        for _ in 0..2 {
            let mut o = ctx.run_ui(input(), |ui| set.with(i, |w| w.ui(ui)));
            o.textures_delta.clear();
            shown = texts_in(&o.shapes);
        }
        shown
    }

    fn uerr(title: &str, next: &str) -> UserError {
        UserError {
            title: title.into(),
            next_step: next.into(),
            details: String::new(),
        }
    }

    fn open_request(cmd: &Command) -> u64 {
        match cmd {
            Command::Workbench(WorkbenchCommand::Open { request, .. }) => *request,
            other => panic!("not an open: {other:?}"),
        }
    }

    fn opened(title: &str) -> WorkbenchUpdate {
        WorkbenchUpdate::Opened {
            title: title.into(),
            apks: vec!["base.apk".into()],
            entries: 3,
            dex_magic: vec![],
            left_out: 2,
        }
    }

    /// A window opened on a file and answered `Opened` with `id`.
    fn open_one(set: &mut WorkbenchWindows, id: u64) -> u64 {
        let cmd = open_workbench(set, WorkbenchSource::File("/x/app.apk".into()));
        let request = open_request(&cmd);
        let mut out = vec![];
        set.route(WorkbenchId(id), request, opened("com.ex 1.2"), &mut out);
        assert!(out.is_empty(), "{out:?}");
        request
    }

    fn workbench_commands(cmds: Vec<Command>) -> Vec<WorkbenchCommand> {
        cmds.into_iter()
            .filter_map(|c| match c {
                Command::Workbench(w) => Some(w),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn open_sends_open_once_and_shows_title() {
        let mut set = WorkbenchWindows::default();
        let cmd = open_workbench(
            &mut set,
            WorkbenchSource::File("/x/My\u{202e}App.apk".into()),
        );
        let request = open_request(&cmd);
        assert_eq!(set.len(), 1);
        assert_eq!(set.with(0, |w| w.title()), "Workbench: MyApp.apk");
        let shown = draw(&set, 0);
        assert!(shown.iter().any(|t| t.contains("Opening")), "{shown:?}");
        let mut out = vec![];
        set.route(
            WorkbenchId(5),
            request,
            WorkbenchUpdate::Progress("Copying the APK file".into()),
            &mut out,
        );
        set.route(WorkbenchId(5), request, opened("com.ex 1.2"), &mut out);
        assert!(out.is_empty());
        assert_eq!(set.with(0, |w| w.title()), "Workbench: com.ex 1.2");
        let sent = workbench_commands(set.sync());
        assert!(
            !sent
                .iter()
                .any(|c| matches!(c, WorkbenchCommand::Open { .. })),
            "Open is sent once: {sent:?}"
        );
        assert!(
            sent.iter().any(|c| matches!(
                c,
                WorkbenchCommand::Summary {
                    id: WorkbenchId(5),
                    ..
                }
            )),
            "{sent:?}"
        );
        let shown = draw(&set, 0);
        assert!(
            shown.iter().any(|t| t.contains("2 entries aren't listed")),
            "left_out is shown: {shown:?}"
        );
        // Drawing asks for the tree's first page.
        let sent = workbench_commands(set.sync());
        assert!(
            sent.iter()
                .any(|c| matches!(c, WorkbenchCommand::Tree { from: 0, .. })),
            "{sent:?}"
        );
    }

    #[test]
    fn jni_row_opens_the_apps_workbench_at_the_vaddr() {
        let mut set = WorkbenchWindows::default();
        let app = |package: &str| WorkbenchSource::App {
            device: "dev".into(),
            package: package.into(),
        };
        let cmd = open_workbench(&mut set, app("com.a"));
        // Not open yet: no app listed, nothing sent.
        assert!(set.app_packages("dev").is_empty());
        assert_eq!(
            set.open_native_at("dev", "com.a", "libfoo.so".into(), 0x100),
            None
        );
        let mut out = vec![];
        set.route(
            WorkbenchId(7),
            open_request(&cmd),
            opened("com.a 1"),
            &mut out,
        );
        open_one(&mut set, 8);
        set.sync();
        assert_eq!(set.app_packages("dev"), ["com.a"]);
        assert!(set.app_packages("other").is_empty());
        assert_eq!(
            set.open_native_at("dev", "com.b", "libfoo.so".into(), 0x100),
            None
        );
        assert!(
            set.open_native_at("dev", "com.a", "libfoo.so".into(), 0x100)
                .is_some()
        );
        let sent = workbench_commands(set.sync());
        let Some(request) = sent.iter().find_map(|c| match c {
            WorkbenchCommand::OpenNativeAt {
                id: WorkbenchId(7),
                lib_file,
                offset: 0x100,
                request,
            } if lib_file == "libfoo.so" => Some(*request),
            _ => None,
        }) else {
            panic!("{sent:?}");
        };
        // The answer goes to the library's disassembly at the vaddr.
        set.route(
            WorkbenchId(7),
            request,
            WorkbenchUpdate::NativeAt {
                lib: "base.apk/lib/arm64-v8a/libfoo.so".into(),
                vaddr: 0x4100,
            },
            &mut out,
        );
        assert_eq!(
            set.with(0, |w| w.nav().current().cloned()),
            Some(Place::Disasm(
                "base.apk/lib/arm64-v8a/libfoo.so".into(),
                DisasmStart::Address(0x4100)
            ))
        );
        // A refusal is said in the window.
        assert!(
            set.open_native_at("dev", "com.a", "libfoo.so".into(), 1)
                .is_some()
        );
        let request = workbench_commands(set.sync())
            .iter()
            .find_map(|c| match c {
                WorkbenchCommand::OpenNativeAt { request, .. } => Some(*request),
                _ => None,
            })
            .expect("sent");
        set.route(
            WorkbenchId(7),
            request,
            WorkbenchUpdate::Failed(uerr("That offset isn't in this library's code", "")),
            &mut out,
        );
        assert!(
            set.with(0, |w| w.notice.clone())
                .is_some_and(|n| n.contains("That offset isn't in this library's code")),
        );
        // A closed window is no longer listed.
        set.with(0, |w| w.close());
        assert!(set.app_packages("dev").is_empty());
    }

    #[test]
    fn fifth_window_shows_refusal() {
        let mut set = WorkbenchWindows::default();
        for id in 1..=4 {
            open_one(&mut set, id);
        }
        let cmd = open_workbench(&mut set, WorkbenchSource::File("/x/five.apk".into()));
        let mut out = vec![];
        set.route(
            WorkbenchId(5),
            open_request(&cmd),
            WorkbenchUpdate::Failed(uerr(
                "Close a workbench window first",
                "At most 4 workbenches can be open.",
            )),
            &mut out,
        );
        let shown = draw(&set, 4);
        assert!(
            shown
                .iter()
                .any(|t| t.contains("Close a workbench window first")),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t.contains("At most 4")), "{shown:?}");
    }

    #[test]
    fn entry_click_opens_hex_and_pushes_nav() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        set.sync();
        let row = TreeRow {
            apk: "base.apk".into(),
            name: "classes.dex".into(),
            key: "base.apk/classes.dex".into(),
            size: 100,
            compressed: 50,
            dex: true,
            odd: false,
        };
        set.with(0, |w| w.entry_clicked(&row));
        let sent = workbench_commands(set.sync());
        let request = sent
            .iter()
            .find_map(|c| match c {
                WorkbenchCommand::HexOpen {
                    id: WorkbenchId(5),
                    entry,
                    request,
                } if entry == "base.apk/classes.dex" => Some(*request),
                _ => None,
            })
            .expect("HexOpen with the row's key");
        set.with(0, |w| {
            assert_eq!(w.tab(), WbTab::Hex);
            assert_eq!(
                w.nav().current(),
                Some(&Place::Entry("base.apk/classes.dex".into()))
            );
        });
        let mut out = vec![];
        set.route(
            WorkbenchId(5),
            request,
            WorkbenchUpdate::EntryReady {
                file: HexFile::Entry("base.apk/classes.dex".into()),
                size: 100,
            },
            &mut out,
        );
        assert_eq!(
            set.with(0, |w| w.hex_file()),
            Some(HexFile::Entry("base.apk/classes.dex".into()))
        );
    }

    #[test]
    fn find_uses_goes_to_xrefs() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        set.sync();
        set.with(0, |w| w.hit_action(HitAction::Open(Place::Manifest)));
        let target = XrefTarget::Str("api_key".into());
        set.with(0, |w| w.hit_action(HitAction::FindUses(target.clone())));
        set.with(0, |w| {
            assert_eq!(w.tab(), WbTab::Xrefs);
            assert_eq!(w.nav().current(), Some(&Place::Xrefs(target.clone())));
        });
        let sent = workbench_commands(set.sync());
        assert!(
            sent.iter().any(|c| matches!(
                c,
                WorkbenchCommand::Xrefs { id: WorkbenchId(5), target: t, .. } if *t == target
            )),
            "{sent:?}"
        );
    }

    #[test]
    fn close_window_sends_close() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 9);
        set.sync();
        set.with(0, WorkbenchWindow::close);
        let sent = workbench_commands(set.sync());
        assert!(
            sent.iter()
                .any(|c| matches!(c, WorkbenchCommand::Close(WorkbenchId(9)))),
            "{sent:?}"
        );
        assert_eq!(set.len(), 0);
        // Closed before the id came: the open's answer gets a Close.
        let cmd = open_workbench(&mut set, WorkbenchSource::File("/x/b.apk".into()));
        let request = open_request(&cmd);
        set.with(0, WorkbenchWindow::close);
        assert!(
            workbench_commands(set.sync()).is_empty(),
            "no id to close yet"
        );
        let mut out = vec![];
        set.route(
            WorkbenchId(11),
            request,
            WorkbenchUpdate::Progress("Copying".into()),
            &mut out,
        );
        set.route(WorkbenchId(11), request, opened("x"), &mut out);
        let sent = workbench_commands(out);
        assert!(
            sent.iter()
                .any(|c| matches!(c, WorkbenchCommand::Close(WorkbenchId(11)))),
            "{sent:?}"
        );
    }

    #[test]
    fn app_changed_and_summary_are_shown() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        let summary = set
            .sync()
            .into_iter()
            .find_map(|c| match c {
                Command::Workbench(WorkbenchCommand::Summary { request, .. }) => Some(request),
                _ => None,
            })
            .expect("summary asked");
        let mut out = vec![];
        set.route(
            WorkbenchId(5),
            summary,
            WorkbenchUpdate::Summary(WorkbenchSummary {
                dex_files: 2,
                classes: 10,
                methods: 40,
                libs: 1,
                jni_exports: 3,
                likely_secrets: 4,
                not_loaded: vec!["base.apk!/assets/hidden\u{202e}.dex".into()],
                frameworks: vec![
                    aemu_core::Framework::Flutter,
                    aemu_core::Framework::ReactNativeHermes { version: 96 },
                ],
            }),
            &mut out,
        );
        let shown = draw(&set, 0);
        for f in [
            aemu_core::Framework::Flutter,
            aemu_core::Framework::ReactNativeHermes { version: 96 },
        ] {
            let note = aemu_core::framework_note(&f);
            assert!(shown.iter().any(|t| t.contains(&note)), "{note}: {shown:?}");
        }
        assert!(
            shown.iter().any(|t| t.contains("Hermes bytecode v96")),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.contains("not loaded by Android")),
            "{shown:?}"
        );
        assert!(
            shown
                .iter()
                .any(|t| t.contains("base.apk!/assets/hidden.dex")),
            "{shown:?}"
        );
        set.route(
            WorkbenchId(5),
            0,
            WorkbenchUpdate::Failed(uerr(aemu_core::WORKBENCH_APP_CHANGED, "Open it again.")),
            &mut out,
        );
        let shown = draw(&set, 0);
        assert!(
            shown
                .iter()
                .any(|t| t.contains(aemu_core::WORKBENCH_APP_CHANGED)),
            "{shown:?}"
        );
    }

    fn hex_opens(cmds: Vec<Command>) -> Vec<u64> {
        workbench_commands(cmds)
            .into_iter()
            .filter_map(|c| match c {
                WorkbenchCommand::HexOpen { request, .. } => Some(request),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_failed_entry_opens_again_on_click_and_stale_answers_are_dropped() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        set.sync();
        let row = TreeRow {
            apk: "base.apk".into(),
            name: "big.bin".into(),
            key: "base.apk/big.bin".into(),
            size: 1,
            compressed: 1,
            dex: false,
            odd: false,
        };
        set.with(0, |w| w.entry_clicked(&row));
        set.with(0, |w| w.entry_clicked(&row));
        let first = hex_opens(set.sync());
        assert_eq!(first.len(), 1, "a second click while it opens asks nothing");
        let mut out = vec![];
        set.route(
            WorkbenchId(5),
            first[0],
            WorkbenchUpdate::Failed(uerr("Unpacking the entry took too long", "")),
            &mut out,
        );
        let shown = draw(&set, 0);
        assert!(
            shown.iter().any(|t| t.contains("took too long")),
            "{shown:?}"
        );
        set.with(0, |w| w.entry_clicked(&row));
        let again = hex_opens(set.sync());
        assert_eq!(again.len(), 1, "clicked again, it is asked again");
        // The first request's late answer opens nothing.
        set.route(
            WorkbenchId(5),
            first[0],
            WorkbenchUpdate::EntryReady {
                file: HexFile::Entry("base.apk/big.bin".into()),
                size: 1,
            },
            &mut out,
        );
        assert_eq!(set.with(0, |w| w.hex_file()), None);
        assert!(out.is_empty());
    }

    // ---- T17 review Minors, fixed in T18 ----

    #[test]
    fn one_disabled_step_button_says_why() {
        assert_eq!(
            step_reason(&NAV_STEPS, false, true),
            Some("Nothing to go back to")
        );
        assert_eq!(step_reason(&NAV_STEPS, true, false), Some("Nothing ahead"));
        assert_eq!(step_reason(&NAV_STEPS, true, true), None);
        assert_eq!(
            step_reason(&NAV_STEPS, false, false),
            Some(NAV_STEPS.neither)
        );
        // Drawn: two places opened, so nothing is ahead.
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        set.with(0, |w| {
            w.go(Place::Manifest);
            w.go(Place::Resources);
        });
        let shown = draw(&set, 0);
        assert!(shown.iter().any(|t| t == "Nothing ahead"), "{shown:?}");
        set.with(0, |w| {
            w.back();
            w.back();
        });
        let shown = draw(&set, 0);
        assert!(
            shown.iter().any(|t| t == "Nothing to go back to"),
            "{shown:?}"
        );
    }

    #[test]
    fn failed_packages_and_summary_can_be_retried() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        let summary = set
            .sync()
            .into_iter()
            .find_map(|c| match c {
                Command::Workbench(WorkbenchCommand::Summary { request, .. }) => Some(request),
                _ => None,
            })
            .expect("summary asked");
        let mut out = vec![];
        set.route(
            WorkbenchId(5),
            summary,
            WorkbenchUpdate::Failed(uerr("Counting took too long", "")),
            &mut out,
        );
        set.with(0, |w| w.choose_tab(WbTab::Code));
        let shown = draw(&set, 0);
        let packages = workbench_commands(set.sync())
            .into_iter()
            .find_map(|c| match c {
                WorkbenchCommand::Packages { request, .. } => Some(request),
                _ => None,
            })
            .expect("the Code tab asks for the packages");
        assert!(shown.iter().any(|t| t == "Retry"), "{shown:?}");
        set.route(
            WorkbenchId(5),
            packages,
            WorkbenchUpdate::Failed(uerr("The class index took too long", "")),
            &mut out,
        );
        let shown = draw(&set, 0);
        assert_eq!(
            shown.iter().filter(|t| *t == "Retry").count(),
            2,
            "the summary's and the Code tab's: {shown:?}"
        );
        set.with(0, |w| {
            w.retry_summary(WorkbenchId(5));
            let id = WorkbenchId(5);
            let mut out = vec![];
            w.code.retry_failed(id, &mut out);
            w.out.extend(out);
        });
        let sent = workbench_commands(set.sync());
        assert!(
            sent.iter()
                .any(|c| matches!(c, WorkbenchCommand::Summary { .. })),
            "{sent:?}"
        );
        assert!(
            sent.iter()
                .any(|c| matches!(c, WorkbenchCommand::Packages { .. })),
            "{sent:?}"
        );
    }

    #[test]
    fn back_to_another_search_drops_its_results() {
        let mut set = WorkbenchWindows::default();
        open_one(&mut set, 5);
        set.with(0, |w| {
            w.strings.text = "token".into();
            let (request, _) = w.strings.start().expect("starts");
            w.nav.go(Place::Strings("token".into()));
            assert!(
                w.strings
                    .answer(
                        request,
                        WorkbenchUpdate::SearchResults(aemu_core::CodeResults {
                            hits: vec![],
                            more: false,
                            notes: vec![],
                        }),
                    )
                    .is_ok()
            );
            w.strings.text = "password".into();
            let (request, _) = w.strings.start().expect("starts");
            w.nav.go(Place::Strings("password".into()));
            assert!(
                w.strings
                    .answer(
                        request,
                        WorkbenchUpdate::SearchResults(aemu_core::CodeResults {
                            hits: vec![],
                            more: false,
                            notes: vec![],
                        }),
                    )
                    .is_ok()
            );
            assert!(w.strings.has_results());
            w.back();
            assert_eq!(w.strings.text, "token");
            assert!(!w.strings.has_results(), "password's results are gone");
        });
        let shown = draw(&set, 0);
        assert!(
            shown.iter().any(|t| t == strings::SEARCH_AGAIN),
            "{shown:?}"
        );
    }
}
