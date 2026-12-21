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
//! This task (M6 T17) draws the files, hex, manifest, resources and
//! strings; the Code, Xrefs and Native tabs show the core's lists and text
//! plainly until T18 and T19 build their browsers.

pub mod files;
pub mod nav;
pub mod strings;

pub use nav::{Nav, Place};

use crate::panels::app_report::clean;
use crate::panels::menu::small_note;
use crate::panels::viewer::next_request;
use crate::theme::palette_of;
use aemu_core::{
    ClassRow, CodeView, Command, HexFile, MAX_METHODS_PER_REQUEST, NativeLibRow, UserError,
    WORKBENCH_APP_CHANGED, WorkbenchCommand, WorkbenchId, WorkbenchSource, WorkbenchSummary,
    WorkbenchUpdate, XrefRow, XrefTarget, XrefUse, split_entry_key,
};
use egui::{
    Button, CentralPanel, Id, Key, Label, Modifiers, Panel, RichText, ScrollArea, Ui, ViewportId,
};
use files::{HexPane, TreeCache, TreeClick};
use std::collections::VecDeque;
use std::fmt;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use strings::{HitAction, ManifestView, ResourcesView, StringsView};

/// Characters of a title, name or line shown.
const TITLE_LIMIT: usize = 120;
const NAME_LIMIT: usize = 300;
const LINE_LIMIT: usize = 2_000;
const NOTE_LIMIT: usize = 400;
/// Classes listed per package.
const CLASS_PAGE: usize = 2_000;
/// Opens whose window closed before their id came, remembered at most.
const MAX_ORPHANS: usize = 64;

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

/// Packages with their class counts.
type Packages = Vec<(String, u32)>;

/// The Code tab: the packages, a package's classes and a class's or
/// method's smali (T18 builds the full browser on these).
#[derive(Default)]
struct CodePane {
    packages_ask: Ask,
    /// (package, class count) and the class index's notes.
    packages: Option<(Packages, Vec<String>)>,
    classes_ask: Ask,
    classes: Option<(String, Vec<ClassRow>)>,
    asked_package: String,
    code_ask: Ask,
    asked_place: Option<Place>,
    /// The place shown, its lines (plain) and whether methods were left out.
    code: Option<(Place, Vec<String>, bool)>,
}

impl CodePane {
    fn ensure(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if self.packages.is_none() && self.packages_ask.idle() {
            let request = self.packages_ask.begin();
            out.push(WorkbenchCommand::Packages { id, request });
        }
    }

    fn package(&mut self, id: WorkbenchId, package: String, out: &mut Vec<WorkbenchCommand>) {
        self.ensure(id, out);
        self.code = None;
        self.asked_place = None;
        if self.classes.as_ref().is_some_and(|(p, _)| *p == package) {
            return;
        }
        let request = self.classes_ask.begin();
        self.asked_package.clone_from(&package);
        out.push(WorkbenchCommand::Classes {
            id,
            package,
            from: 0,
            n: CLASS_PAGE,
            request,
        });
    }

    fn open(&mut self, id: WorkbenchId, place: Place, out: &mut Vec<WorkbenchCommand>) {
        if self.code.as_ref().is_some_and(|(p, ..)| *p == place) {
            return;
        }
        let request = self.code_ask.begin();
        let command = match &place {
            Place::Class(class) => WorkbenchCommand::ClassView {
                id,
                class: class.clone(),
                view: CodeView::Smali,
                methods: 0..MAX_METHODS_PER_REQUEST,
                request,
            },
            Place::Method(method, view) => WorkbenchCommand::MethodView {
                id,
                method: method.clone(),
                view: *view,
                request,
            },
            _ => return,
        };
        self.asked_place = Some(place);
        out.push(command);
    }

    /// An answer for this tab (with a hex place to show for `CodeAt`), or
    /// the update back.
    fn answer(
        &mut self,
        request: u64,
        update: WorkbenchUpdate,
    ) -> Result<Option<Place>, WorkbenchUpdate> {
        let update = match self.packages_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Packages { packages, notes })) => {
                self.packages = Some((packages, notes));
                return Ok(None);
            }
            Ok(_) => return Ok(None),
            Err(u) => u,
        };
        let update = match self.classes_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Classes(rows))) => {
                self.classes = Some((std::mem::take(&mut self.asked_package), rows));
                return Ok(None);
            }
            Ok(_) => return Ok(None),
            Err(u) => u,
        };
        match self.code_ask.take(request, update)? {
            Some(WorkbenchUpdate::Code(text)) => {
                let lines = text.text.lines().map(|l| clean(l, LINE_LIMIT)).collect();
                if let Some(place) = self.asked_place.take() {
                    self.code = Some((place, lines, text.more_methods));
                }
                Ok(None)
            }
            Some(WorkbenchUpdate::CodeAt { file, offset, .. }) => {
                self.asked_place = None;
                Ok(Some(Place::Hex(file, offset)))
            }
            _ => Ok(None),
        }
    }

    fn ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<Place> {
        self.ensure(id, out);
        let mut go = None;
        self.packages_ask.status_ui(ui, "Reading the classes…");
        self.classes_ask.status_ui(ui, "Listing the classes…");
        self.code_ask.status_ui(ui, "Printing the code…");
        if let Some((_, notes)) = &self.packages {
            for note in notes {
                small_note(ui, &clean(note, NOTE_LIMIT));
            }
        }
        if let Some((_, lines, more)) = &self.code {
            if *more {
                small_note(
                    ui,
                    "More methods follow; only the first ones are printed here.",
                );
            }
            let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
            ScrollArea::both()
                .id_salt("wb-code")
                .auto_shrink([false, false])
                .show_rows(ui, row_h, lines.len(), |ui, range| {
                    for line in lines.get(range).unwrap_or(&[]) {
                        ui.add(Label::new(RichText::new(line).monospace()).extend());
                    }
                });
            return None;
        }
        let Some((packages, _)) = &self.packages else {
            return None;
        };
        if packages.is_empty() {
            small_note(ui, "No classes were found in this APK's DEX files.");
            return None;
        }
        ui.columns(2, |cols| {
            let [left, right] = cols else {
                return;
            };
            let row_h = left.spacing().interact_size.y;
            ScrollArea::vertical()
                .id_salt("wb-packages")
                .auto_shrink([false, false])
                .show_rows(left, row_h, packages.len(), |ui, range| {
                    for (pkg, count) in packages.get(range).unwrap_or(&[]) {
                        let chosen = self.classes.as_ref().is_some_and(|(p, _)| p == pkg);
                        let text = format!("{} ({count})", nav::package_label(pkg));
                        if ui.selectable_label(chosen, text).clicked() {
                            go = Some(Place::Package(pkg.clone()));
                        }
                    }
                });
            match &self.classes {
                Some((_, rows)) => {
                    if rows.len() >= CLASS_PAGE {
                        small_note(
                            right,
                            &format!("The first {CLASS_PAGE} classes are listed."),
                        );
                    }
                    let row_h = right.spacing().interact_size.y;
                    ScrollArea::vertical()
                        .id_salt("wb-classes")
                        .auto_shrink([false, false])
                        .show_rows(right, row_h, rows.len(), |ui, range| {
                            for c in rows.get(range).unwrap_or(&[]) {
                                let mut text = clean(&c.name, NAME_LIMIT);
                                if !c.complete {
                                    text.push_str(" (partly unreadable)");
                                }
                                if ui.selectable_label(false, text).clicked() {
                                    go = Some(Place::Class(c.key.clone()));
                                }
                            }
                        });
                }
                None => small_note(right, "Choose a package to list its classes."),
            }
        });
        go
    }
}

/// The Xrefs tab: the uses of one target (T18 opens the sites).
#[derive(Default)]
struct XrefsPane {
    ask: Ask,
    target: Option<XrefTarget>,
    sites: Vec<XrefRow>,
    more: bool,
    partial: Vec<String>,
    loaded: bool,
}

impl XrefsPane {
    fn find(&mut self, id: WorkbenchId, target: XrefTarget, out: &mut Vec<WorkbenchCommand>) {
        if self.target.as_ref() == Some(&target) && (self.loaded || self.ask.waiting()) {
            return;
        }
        let request = self.ask.begin();
        self.target = Some(target.clone());
        self.loaded = false;
        self.sites.clear();
        self.partial.clear();
        self.more = false;
        out.push(WorkbenchCommand::Xrefs {
            id,
            target,
            request,
        });
    }

    fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(WorkbenchUpdate::Xrefs {
            sites,
            more,
            partial,
        }) = self.ask.take(request, update)?
        {
            self.sites = sites;
            self.more = more;
            self.partial = partial;
            self.loaded = true;
        }
        Ok(())
    }

    fn ui(&mut self, ui: &mut Ui) {
        let Some(target) = &self.target else {
            small_note(
                ui,
                "Choose Find uses on a hit in the Strings tab to list where it is used.",
            );
            return;
        };
        ui.label(RichText::new(nav::target_label(target)).strong());
        self.ask
            .status_ui(ui, "Finding uses (the first time builds the index)…");
        for note in &self.partial {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        if !self.loaded {
            return;
        }
        ui.label(format!("{} uses", self.sites.len()));
        if self.more {
            small_note(ui, "Only the first uses are listed.");
        }
        let p = palette_of(ui);
        let row_h = ui.spacing().interact_size.y;
        ScrollArea::both()
            .id_salt("wb-xrefs")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, self.sites.len(), |ui, range| {
                for s in self.sites.get(range).unwrap_or(&[]) {
                    ui.horizontal(|ui| {
                        let kind = match s.kind {
                            XrefUse::Call => "calls",
                            XrefUse::Read => "reads",
                            XrefUse::Write => "writes",
                            XrefUse::Uses => "uses",
                        };
                        ui.label(RichText::new(kind).small().color(p.muted));
                        ui.add(
                            Label::new(RichText::new(clean(&s.shown, NAME_LIMIT)).monospace())
                                .extend(),
                        );
                        let at = if s.on_field {
                            "static value".to_owned()
                        } else {
                            format!("at {:#x}", s.offset)
                        };
                        ui.label(
                            RichText::new(format!("{at} · {}", clean(&s.dex, 120)))
                                .small()
                                .color(p.muted),
                        );
                    });
                }
            });
    }
}

/// The Native tab: the libraries and their notes (T19 builds the views).
#[derive(Default)]
struct NativePane {
    ask: Ask,
    libs: Option<(Vec<NativeLibRow>, Vec<String>)>,
}

impl NativePane {
    fn ensure(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if self.libs.is_none() && self.ask.idle() {
            let request = self.ask.begin();
            out.push(WorkbenchCommand::NativeLibs { id, request });
        }
    }

    fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(WorkbenchUpdate::Native { libs, notes }) = self.ask.take(request, update)? {
            self.libs = Some((libs, notes));
        }
        Ok(())
    }

    fn ui(&mut self, ui: &mut Ui, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        self.ensure(id, out);
        self.ask.status_ui(ui, "Reading the native libraries…");
        if self.ask.failed.is_some() && ui.button("Retry").clicked() {
            self.ask.clear();
        }
        let Some((libs, notes)) = &self.libs else {
            return;
        };
        for note in notes {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        if libs.is_empty() {
            small_note(ui, "This APK has no native libraries.");
            return;
        }
        let p = palette_of(ui);
        ScrollArea::vertical()
            .id_salt("wb-native")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for lib in libs {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(clean(&lib.file, NAME_LIMIT)).strong());
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {}",
                                clean(&lib.abi, 40),
                                crate::model::format_bytes(lib.size),
                                clean(&lib.apk, 120)
                            ))
                            .small()
                            .color(p.muted),
                        );
                    });
                    match &lib.error {
                        Some(e) => {
                            ui.colored_label(p.warn_text, clean(e, NOTE_LIMIT));
                        }
                        None => {
                            let onload = if lib.jni_onload { ", JNI_OnLoad" } else { "" };
                            small_note(
                                ui,
                                &format!(
                                    "{} exports, {} imports, {} needed libraries, {} JNI functions{onload}",
                                    lib.exports, lib.imports, lib.needed, lib.jni
                                ),
                            );
                        }
                    }
                    let flags = [
                        (lib.truncated, "Lists were cut at their caps."),
                        (lib.sections_unreadable, "The section list couldn't be read."),
                        (lib.symbols_unreadable, "The symbols couldn't be read."),
                        (lib.plt_unreadable, "The import stubs couldn't be read."),
                    ];
                    for (on, text) in flags {
                        if on {
                            small_note(ui, text);
                        }
                    }
                    for note in &lib.notes {
                        small_note(ui, &clean(note, NOTE_LIMIT));
                    }
                    ui.separator();
                }
            });
    }
}

/// One workbench window's state.
pub struct WorkbenchWindow {
    id: Option<WorkbenchId>,
    open_request: u64,
    source: WorkbenchSource,
    /// The device an installed app's workbench came from.
    device: Option<String>,
    tab: WbTab,
    nav: Nav,
    closed: bool,
    /// The open's answers: progress, the title and APKs, or its failure.
    opened: Option<Opened>,
    open_progress: Option<String>,
    open_failed: Option<UserError>,
    /// The core removed the session (the app changed on the device).
    gone: Option<String>,
    summary_ask: Ask,
    summary: Option<WorkbenchSummary>,
    tree: TreeCache,
    hex: Option<HexPane>,
    manifest: ManifestView,
    resources: ResourcesView,
    strings: StringsView,
    code: CodePane,
    xrefs: XrefsPane,
    native: NativePane,
    out: Vec<WorkbenchCommand>,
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
    fn new(source: WorkbenchSource, open_request: u64) -> WorkbenchWindow {
        let device = match &source {
            WorkbenchSource::App { device, .. } => Some(device.clone()),
            WorkbenchSource::File(_) => None,
        };
        WorkbenchWindow {
            id: None,
            open_request,
            source,
            device,
            tab: WbTab::Hex,
            nav: Nav::default(),
            closed: false,
            opened: None,
            open_progress: None,
            open_failed: None,
            gone: None,
            summary_ask: Ask::default(),
            summary: None,
            tree: TreeCache::default(),
            hex: None,
            manifest: ManifestView::default(),
            resources: ResourcesView::default(),
            strings: StringsView::default(),
            code: CodePane::default(),
            xrefs: XrefsPane::default(),
            native: NativePane::default(),
            out: Vec::new(),
        }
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

    /// The user closed the window.
    pub fn close(&mut self) {
        self.closed = true;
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
        }
    }

    /// Goes to `place` (a step in the history unless it is the place
    /// shown) and shows it; showing the same place again retries what
    /// failed there (a view asks only for what it neither holds nor waits
    /// for).
    fn go(&mut self, place: Place) {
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
        self.tab = tab;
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
            Place::Strings(q) => {
                if !q.is_empty() {
                    self.strings.text = q;
                }
            }
            Place::Xrefs(t) => self.xrefs.find(id, t, out),
            Place::Lib(..) | Place::Disasm(..) => self.native.ensure(id, out),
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
            Ok(Some(place)) => return self.go(place),
            Ok(None) => return,
            Err(u) => u,
        };
        let Err(update) = self.xrefs.answer(request, update) else {
            return;
        };
        let Err(update) = self.native.answer(request, update) else {
            return;
        };
        if let Ok(Some(WorkbenchUpdate::Summary(s))) = self.summary_ask.take(request, update) {
            self.summary = Some(s);
        }
        // Anything else answers a request no view waits for: dropped.
    }

    /// Draws the window.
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
                self.summary_ui(ui);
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

    fn summary_ui(&mut self, ui: &mut Ui) {
        self.summary_ask
            .status_ui(ui, "Counting classes and secrets…");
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

    fn nav_ui(&mut self, ui: &mut Ui) {
        let mut go = None;
        let (can_back, can_forward) = (self.nav.can_back(), self.nav.can_forward());
        let mut step = 0i8;
        ui.horizontal(|ui| {
            if ui.add_enabled(can_back, Button::new("◀ Back")).clicked() {
                step = -1;
            }
            if ui
                .add_enabled(can_forward, Button::new("Forward ▶"))
                .clicked()
            {
                step = 1;
            }
            if !can_back && !can_forward {
                small_note(
                    ui,
                    "Back and Forward (Cmd/Ctrl+[ and ]) follow the places you open",
                );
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
            WbTab::Code => {
                if let Some(place) = self.code.ui(ui, id, &mut self.out) {
                    self.go(place);
                }
            }
            WbTab::Xrefs => self.xrefs.ui(ui),
            WbTab::Native => self.native.ui(ui, id, &mut self.out),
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
    /// state goes now).
    pub fn sync(&mut self) -> Vec<Command> {
        let mut out = Vec::new();
        let mut orphans = Vec::new();
        self.windows.retain(|h| {
            let mut w = lock(&h.state);
            out.extend(w.take_commands().into_iter().map(Command::Workbench));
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
        out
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
            let builder = egui::ViewportBuilder::default()
                .with_title(title)
                .with_inner_size([1100.0, 720.0])
                .with_min_inner_size([640.0, 400.0]);
            let state = h.state.clone();
            let commands = commands.clone();
            ctx.show_viewport_deferred(h.viewport, builder, move |ui, _class| {
                let closing = ui.ctx().input(|i| i.viewport().close_requested());
                let mut w = lock(&state);
                if closing {
                    w.close();
                }
                w.ui(ui);
                for c in w.take_commands() {
                    // A gone core is reported by the main window.
                    let _ = commands.send(Command::Workbench(c));
                }
                if w.closed {
                    // The main window drops it (and sends Close) next pass.
                    ui.ctx().request_repaint_of(ViewportId::ROOT);
                }
            });
        }
    }

    #[cfg(test)]
    fn with<R>(&self, i: usize, f: impl FnOnce(&mut WorkbenchWindow) -> R) -> R {
        f(&mut lock(&self.windows[i].state))
    }
}

/// Opens a workbench window on `source`: the `Open` command to send (once;
/// every answer to it carries the request).
pub fn open_workbench(set: &mut WorkbenchWindows, source: WorkbenchSource) -> Command {
    let request = next_request();
    let window = WorkbenchWindow::new(source.clone(), request);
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
            }),
            &mut out,
        );
        let shown = draw(&set, 0);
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
}
