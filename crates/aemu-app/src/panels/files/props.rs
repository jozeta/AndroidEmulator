//! The Properties window of a file or folder in the Files tab, laid out
//! like the Processes tab's: groups of labelled rows, and a "—" field's
//! reason as small text under its group. Hashes and a folder's totals are
//! asked for only by their buttons. Everything the device said is plain
//! text (control characters made visible, direction overrides dropped),
//! cut at 4 000 characters (`sanitize_line`'s limit); nothing here is
//! logged. Each read carries a request number the window keeps: only the
//! answer to the latest one of each kind is taken.

use super::FilesView;
use crate::model::format_bytes;
use crate::panels::menu::small_note;
use crate::panels::table::mono;
use crate::panels::viewer::{access_text, mode_text};
use crate::widgets::muted;
use aemu_core::{Command, FileKind, FileProperties, ToolCommand, sanitize_line};
use egui::{Button, Id, Label, RichText, Ui};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

/// Said under a link's group (the core says it again when asked).
const LINK_NOTE: &str = "This is a link; totals count only real folders";
/// Why a field of a group that waits for the device is "—".
const NOT_READ: &str = "Not read yet";

/// A value as plain text, cut at `sanitize_line`'s 4 000 characters.
fn plain(text: &str) -> String {
    sanitize_line(text, false)
}

/// The next request number (never 0: the viewer's own reads carry 0, and
/// the window ignores it).
fn next_request() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The item's name: the last part of its path.
fn name_of(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("/")
}

/// The window's title: the item's name, then "Properties".
pub(super) fn title_of(path: &str) -> String {
    format!(
        "{} · Properties",
        crate::widgets::truncate(&sanitize_line(name_of(path), false), 40)
    )
}

/// The Properties window of one item.
#[derive(Debug)]
pub struct FilePropsWindow {
    /// The full device path asked about.
    pub(super) path: String,
    /// What the listing said the item is (decides the groups drawn).
    kind: FileKind,
    /// What the device answered, hashes and totals merged in as they came.
    pub(super) props: Option<FileProperties>,
    /// The last read failed.
    pub(super) failed: bool,
    /// Why it failed.
    reason: String,
    pub(super) asked_hashes: bool,
    pub(super) asked_totals: bool,
    /// The request numbers last sent for the facts, the hashes and the
    /// totals (0: none). Only an answer with one of them is taken.
    pub(super) facts_req: u64,
    pub(super) hashes_req: u64,
    pub(super) totals_req: u64,
}

/// What a request asks the device for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    Facts,
    Hashes,
    Totals,
}

/// What a click in the window asks for.
#[derive(Debug, PartialEq, Eq)]
enum Act {
    Hashes,
    Totals,
    Copy(String),
}

impl FilePropsWindow {
    /// The answer to the latest facts read: it replaces the facts and keeps
    /// the hashes and totals already known.
    fn take_facts(&mut self, answer: &FileProperties) {
        let mut new = answer.clone();
        new.hashes = None;
        new.hashes_error = None;
        new.totals = None;
        new.totals_error = None;
        if let Some(old) = &self.props {
            new.hashes = old.hashes.clone();
            new.hashes_error = old.hashes_error.clone();
            new.totals = old.totals;
            new.totals_error = old.totals_error.clone();
        }
        self.failed = false;
        self.props = Some(new);
    }
}

impl FilesView {
    /// Opens the Properties window of the item at `path` (closing another
    /// one) and asks the device for its facts.
    pub fn open_properties(
        &mut self,
        id: &str,
        path: &str,
        kind: FileKind,
        out: &mut Vec<Command>,
    ) {
        self.props_window = Some(FilePropsWindow {
            path: path.to_owned(),
            kind,
            props: None,
            failed: false,
            reason: String::new(),
            asked_hashes: false,
            asked_totals: false,
            facts_req: 0,
            hashes_req: 0,
            totals_req: 0,
        });
        self.ask_properties(id, Ask::Facts, out);
    }

    /// Sends one read with a new number; the window keeps it as the one
    /// to wait for (an older read of the same kind is then ignored).
    fn ask_properties(&mut self, id: &str, what: Ask, out: &mut Vec<Command>) {
        let Some(w) = self.props_window.as_mut() else {
            return;
        };
        let request = next_request();
        match what {
            Ask::Facts => w.facts_req = request,
            Ask::Hashes => w.hashes_req = request,
            Ask::Totals => w.totals_req = request,
        }
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::FileProperties {
                request,
                path: w.path.clone(),
                hashes: what == Ask::Hashes,
                totals: what == Ask::Totals,
            },
        });
    }

    /// The device's answer to read `request`: the window takes it only
    /// when it is the latest read of its kind for its path.
    pub fn properties_answer(&mut self, request: u64, props: &FileProperties) {
        let Some(w) = self.props_window.as_mut().filter(|w| w.path == props.path) else {
            return;
        };
        if request == 0 {
            return;
        }
        if request == w.facts_req {
            w.take_facts(props);
        } else if let Some(p) = w.props.as_mut() {
            if request == w.hashes_req {
                p.hashes = props.hashes.clone();
                p.hashes_error = props.hashes_error.clone();
            } else if request == w.totals_req {
                p.totals = props.totals;
                p.totals_error = props.totals_error.clone();
            }
        }
    }

    /// Read `request` of `path` failed.
    pub fn properties_failed(&mut self, request: u64, path: &str, reason: &str) {
        let Some(w) = self.props_window.as_mut().filter(|w| w.path == path) else {
            return;
        };
        if request == 0 {
            return;
        }
        if request == w.facts_req {
            w.failed = true;
            w.reason = reason.to_owned();
        } else if let Some(p) = w.props.as_mut() {
            // A failed hash or totals read says so where its answer goes.
            if request == w.hashes_req {
                p.hashes_error = Some(plain(reason));
            } else if request == w.totals_req {
                p.totals_error = Some(plain(reason));
            }
        }
    }

    /// The Properties window, when one is open.
    pub fn properties_window(&mut self, ctx: &egui::Context, id: &str, out: &mut Vec<Command>) {
        let Some(w) = self.props_window.as_ref() else {
            return;
        };
        let mut open = true;
        let mut refresh = false;
        let mut act = None;
        #[cfg(test)]
        let mut buttons: Vec<(&'static str, egui::Rect)> = Vec::new();
        let shown = egui::Window::new(title_of(&w.path))
            .id(Id::unique(("file-properties", id)))
            .open(&mut open)
            .default_size([460.0, 520.0])
            .collapsible(false)
            .show(ctx, |ui| {
                let b = ui.button("Refresh").on_hover_text("Read the item again");
                #[cfg(test)]
                buttons.push(("Refresh", b.rect));
                refresh = b.clicked();
                if w.props.is_none() && !w.failed {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        muted(ui, "Reading the properties…");
                    });
                }
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt(("file-properties-scroll", id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        act = props_body(ui, w, &mut |label, rect| {
                            #[cfg(test)]
                            buttons.push((label, rect));
                            #[cfg(not(test))]
                            let _ = (label, rect);
                        });
                    });
            });
        #[cfg(test)]
        {
            self.props_rect = shown.as_ref().map(|r| r.response.rect);
            self.props_buttons = buttons;
        }
        #[cfg(not(test))]
        let _ = shown;
        if !open {
            self.props_window = None;
            return;
        }
        if refresh && let Some(w) = self.props_window.as_mut() {
            // Reads sent before are no longer waited for.
            w.hashes_req = 0;
            w.totals_req = 0;
            w.props = None;
            w.failed = false;
            w.asked_hashes = false;
            w.asked_totals = false;
            self.ask_properties(id, Ask::Facts, out);
            return;
        }
        match act {
            Some(Act::Hashes) => {
                if let Some(w) = self.props_window.as_mut() {
                    w.asked_hashes = true;
                    if let Some(p) = w.props.as_mut() {
                        p.hashes = None;
                        p.hashes_error = None;
                    }
                }
                self.ask_properties(id, Ask::Hashes, out);
            }
            Some(Act::Totals) => {
                if let Some(w) = self.props_window.as_mut() {
                    w.asked_totals = true;
                    if let Some(p) = w.props.as_mut() {
                        p.totals = None;
                        p.totals_error = None;
                    }
                }
                self.ask_properties(id, Ask::Totals, out);
            }
            Some(Act::Copy(text)) => ctx.copy_text(text),
            None => {}
        }
    }
}

/// The rows of the window, grouped; returns what a button asked for.
/// `sink` gets each button's place (tests click them).
fn props_body(
    ui: &mut Ui,
    w: &FilePropsWindow,
    sink: &mut dyn FnMut(&'static str, egui::Rect),
) -> Option<Act> {
    let p = w.props.as_ref();
    let mut act = None;
    if w.failed {
        muted(ui, plain(&w.reason));
        small_note(ui, "Press Refresh to try again.");
    }
    // The reasons of the "—" fields of the group being drawn.
    let why: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let dash = |reason: &str| {
        let mut why = why.borrow_mut();
        if !why.iter().any(|r| r == reason) {
            why.push(reason.to_owned());
        }
    };
    let row = |ui: &mut Ui, label: &str, value: Result<String, &str>| {
        muted(ui, label);
        match value {
            Ok(v) => {
                ui.add(Label::new(mono(plain(&v))).selectable(true).wrap());
            }
            Err(reason) => {
                ui.label("—");
                dash(reason);
            }
        }
        ui.end_row();
    };
    let flush = |ui: &mut Ui| {
        for reason in why.borrow_mut().drain(..) {
            small_note(ui, &format!("—: {reason}"));
        }
    };
    let heading = |ui: &mut Ui, text: &str| {
        ui.add_space(6.0);
        ui.label(RichText::new(text).strong());
    };
    let from = |f: &dyn Fn(&FileProperties) -> Option<String>, none: &'static str| {
        p.map_or(Err(NOT_READ), |p| f(p).ok_or(none))
    };

    heading(ui, "General");
    egui::Grid::new("file-props-general")
        .num_columns(2)
        .show(ui, |ui| {
            row(ui, "Name", Ok(name_of(&w.path).to_owned()));
            row(ui, "Path", Ok(w.path.clone()));
            let kind = from(
                &|p| {
                    Some(if p.facts.link_target.is_some() {
                        "Link".to_owned()
                    } else if p.facts.regular {
                        p.head_type.label().to_owned()
                    } else if w.kind == FileKind::Dir {
                        "Folder".to_owned()
                    } else {
                        "Not a regular file".to_owned()
                    })
                },
                NOT_READ,
            );
            row(ui, "Type", kind);
            let size = from(
                &|p| {
                    let text = format!("{} ({} bytes)", format_bytes(p.facts.size), p.facts.size);
                    Some(if p.facts.link_target.is_some() {
                        format!("{text}, the link itself")
                    } else {
                        text
                    })
                },
                NOT_READ,
            );
            row(ui, "Size", size);
        });
    flush(ui);

    heading(ui, "Access");
    egui::Grid::new("file-props-access")
        .num_columns(2)
        .show(ui, |ui| {
            row(
                ui,
                "Owner",
                from(&|p| Some(p.facts.owner.clone()), NOT_READ),
            );
            row(
                ui,
                "Group",
                from(&|p| Some(p.facts.group.clone()), NOT_READ),
            );
            row(
                ui,
                "Mode",
                from(&|p| Some(mode_text(&p.facts.mode)), NOT_READ),
            );
            row(
                ui,
                "SELinux label",
                from(&|p| p.facts.label.clone(), "The device didn't give a label"),
            );
            row(
                ui,
                "Read as",
                from(&|p| Some(access_text(&p.access)), NOT_READ),
            );
        });
    flush(ui);

    heading(ui, "Times");
    egui::Grid::new("file-props-times")
        .num_columns(2)
        .show(ui, |ui| {
            row(
                ui,
                "Modified",
                from(
                    &|p| crate::panels::viewer::local_time(p.facts.modified_unix),
                    "The device gave a time out of range",
                ),
            );
        });
    flush(ui);

    let is_link = w.kind == FileKind::Symlink || p.is_some_and(|p| p.facts.link_target.is_some());
    if is_link {
        heading(ui, "Link");
        egui::Grid::new("file-props-link")
            .num_columns(2)
            .show(ui, |ui| {
                row(
                    ui,
                    "Target",
                    from(
                        &|p| p.facts.link_target.clone(),
                        "The device didn't give a target",
                    ),
                );
            });
        flush(ui);
        small_note(ui, LINK_NOTE);
    }

    if w.kind == FileKind::Dir {
        heading(ui, "Folder");
        let totals = p.and_then(|p| p.totals);
        let error = p.and_then(|p| p.totals_error.clone());
        let counting = w.asked_totals && totals.is_none() && error.is_none() && p.is_some();
        let unknown = if counting {
            "Counting…"
        } else {
            "Not counted yet"
        };
        egui::Grid::new("file-props-folder")
            .num_columns(2)
            .show(ui, |ui| {
                let items = totals.map(|t| {
                    if t.items_capped {
                        "1 000 000 or more".to_owned()
                    } else {
                        t.items.to_string()
                    }
                });
                row(ui, "Items", items.ok_or(unknown));
                let size = match totals {
                    None => Err(unknown),
                    Some(t) if t.items_capped => {
                        Err("Not counted when there are 1 000 000 or more items")
                    }
                    Some(t) => t
                        .kib
                        .map(|k| format_bytes(k.saturating_mul(1024)))
                        .ok_or("The device gave no size"),
                };
                row(ui, "Total size", size);
            });
        flush(ui);
        if let Some(e) = error {
            small_note(ui, &plain(&e));
        }
        let b = ui.add_enabled(p.is_some() && !counting, Button::new("Count items"));
        sink("Count items", b.rect);
        if p.is_none() {
            small_note(ui, "Available once the properties are read");
        }
        if b.clicked() {
            act = Some(Act::Totals);
        }
    } else {
        heading(ui, "Hashes");
        let hashes = p.and_then(|p| p.hashes.as_ref());
        let error = p.and_then(|p| p.hashes_error.clone());
        let pending = w.asked_hashes && hashes.is_none() && error.is_none() && p.is_some();
        let unknown = if pending {
            "Computing…"
        } else {
            "Not computed yet"
        };
        egui::Grid::new("file-props-hashes")
            .num_columns(2)
            .show(ui, |ui| {
                for (label, copy, hash) in [
                    ("MD5", "Copy MD5", hashes.map(|h| h.md5.clone())),
                    ("SHA-1", "Copy SHA-1", hashes.map(|h| h.sha1.clone())),
                    ("SHA-256", "Copy SHA-256", hashes.map(|h| h.sha256.clone())),
                ] {
                    muted(ui, label);
                    match hash {
                        Some(h) => {
                            ui.horizontal_wrapped(|ui| {
                                ui.add(Label::new(mono(h.clone())).selectable(true).wrap());
                                let b = ui.small_button("Copy");
                                sink(copy, b.rect);
                                if b.clicked() {
                                    act = Some(Act::Copy(h));
                                }
                            });
                        }
                        None => {
                            ui.label("—");
                            dash(unknown);
                        }
                    }
                    ui.end_row();
                }
            });
        flush(ui);
        if let Some(e) = error {
            small_note(ui, &plain(&e));
        }
        let b = ui.add_enabled(p.is_some() && !pending, Button::new("Compute hashes"));
        sink("Compute hashes", b.rect);
        if p.is_none() {
            small_note(ui, "Available once the properties are read");
        }
        if b.clicked() {
            act = Some(Act::Hashes);
        }
    }
    act
}

#[cfg(test)]
mod tests {
    use super::super::FilesView;
    use super::*;
    use crate::panels::table::testing::{click_at, input};
    use aemu_core::{
        AccessKind, Command, FileFacts, FileKind, FileProperties, FileType, FolderTotals, Hashes,
        MAX_TOTAL_ITEMS, ToolCommand,
    };

    const PATH: &str = "/sdcard/a.txt";

    fn facts() -> FileFacts {
        FileFacts {
            size: 300,
            link_target: None,
            regular: true,
            mode: "660".into(),
            owner: "u0_a1".into(),
            group: "sdcard_rw".into(),
            label: Some("u:object_r:sdcardfs:s0".into()),
            modified_unix: Some(1_797_588_123),
            file_type: FileType::Text,
        }
    }

    fn props(path: &str) -> FileProperties {
        FileProperties {
            path: path.into(),
            facts: facts(),
            head_type: FileType::Text,
            hashes: None,
            hashes_error: None,
            totals: None,
            totals_error: None,
            access: AccessKind::Shell,
        }
    }

    fn asked(out: &[Command]) -> Vec<(String, bool, bool)> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd:
                        ToolCommand::FileProperties {
                            path,
                            hashes,
                            totals,
                            ..
                        },
                    ..
                } => Some((path.clone(), *hashes, *totals)),
                _ => None,
            })
            .collect()
    }

    /// One pass of the window; the commands and the egui output.
    fn pass(
        ctx: &egui::Context,
        v: &mut FilesView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, egui::PlatformOutput) {
        let mut out = vec![];
        let mut output = ctx.run_ui(input((700.0, 700.0), events), |ui| {
            v.properties_window(ui.ctx(), "d", &mut out);
        });
        output.textures_delta.clear();
        (out, output.platform_output)
    }

    fn click_button(
        ctx: &egui::Context,
        v: &mut FilesView,
        label: &str,
    ) -> (Vec<Command>, egui::PlatformOutput) {
        for _ in 0..3 {
            pass(ctx, v, vec![]);
        }
        let at = v
            .props_buttons
            .iter()
            .find(|(n, _)| *n == label)
            .unwrap_or_else(|| panic!("{label} in {:?}", v.props_buttons))
            .1
            .center();
        let [press, release] = click_at(at);
        pass(ctx, v, press);
        pass(ctx, v, release)
    }

    /// The request id the window last sent for its facts.
    fn facts_id(v: &FilesView) -> u64 {
        v.props_window.as_ref().unwrap().facts_req
    }

    /// Answers the window's latest request of the kind `p` carries.
    fn answer(v: &mut FilesView, p: &FileProperties) {
        let w = v.props_window.as_ref().unwrap();
        let request = if p.hashes.is_some() || p.hashes_error.is_some() {
            w.hashes_req
        } else if p.totals.is_some() || p.totals_error.is_some() {
            w.totals_req
        } else {
            w.facts_req
        };
        v.properties_answer(request, p);
    }

    fn texts(w: &FilePropsWindow) -> Vec<String> {
        let ctx = egui::Context::default();
        crate::workspaces::testing::texts(&ctx, |ui| {
            props_body(ui, w, &mut |_, _| {});
        })
    }

    fn opened(kind: FileKind, path: &str) -> (FilesView, Vec<Command>) {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.open_properties("d", path, kind, &mut out);
        (v, out)
    }

    #[test]
    fn properties_opens_and_asks_device() {
        let (mut v, out) = opened(FileKind::File, PATH);
        assert_eq!(asked(&out), [(PATH.to_owned(), false, false)]);
        assert_eq!(v.props_window.as_ref().map(|w| w.path.as_str()), Some(PATH));
        assert_eq!(title_of(PATH), "a.txt · Properties");
        answer(&mut v, &props(PATH));
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, vec![]);
        assert!(v.props_rect.is_some(), "the window shows");
        let t = texts(v.props_window.as_ref().unwrap());
        // Local time on a 24-hour clock, as in the list and the backups.
        let modified = crate::panels::viewer::local_time_text(Some(1_797_588_123));
        assert!(!modified.contains("UTC"), "{modified}");
        for want in [
            "Text",
            "u0_a1",
            "sdcard_rw",
            "rw-rw---- (660)",
            "u:object_r:sdcardfs:s0",
            modified.as_str(),
            PATH,
        ] {
            assert!(t.iter().any(|s| s == want), "{want} in {t:?}");
        }
        // Another path's answer changes nothing.
        let mut other = props("/sdcard/b.txt");
        other.facts.owner = "other".into();
        answer(&mut v, &other);
        let w = v.props_window.as_ref().unwrap();
        assert_eq!(
            w.props.as_ref().map(|p| p.facts.owner.as_str()),
            Some("u0_a1")
        );
    }

    #[test]
    fn hashes_only_on_request() {
        let (mut v, out) = opened(FileKind::File, PATH);
        assert_eq!(asked(&out), [(PATH.to_owned(), false, false)]);
        answer(&mut v, &props(PATH));
        let ctx = egui::Context::default();
        let (out, _) = click_button(&ctx, &mut v, "Compute hashes");
        assert_eq!(asked(&out), [(PATH.to_owned(), true, false)]);
        let mut with = props(PATH);
        with.hashes = Some(Hashes {
            md5: "a".repeat(32),
            sha1: "b".repeat(40),
            sha256: "c".repeat(64),
        });
        answer(&mut v, &with);
        let t = texts(v.props_window.as_ref().unwrap());
        for h in ["a".repeat(32), "b".repeat(40), "c".repeat(64)] {
            assert!(t.contains(&h), "{h}");
        }
        // Copy puts one hash on the clipboard.
        let (_, output) = click_button(&ctx, &mut v, "Copy SHA-256");
        let want = "c".repeat(64);
        assert!(
            output
                .commands
                .iter()
                .any(|c| matches!(c, egui::OutputCommand::CopyText(t) if *t == want)),
            "copied"
        );
        // A hash answer nobody asked for (the viewer's) is not taken.
        let (mut v, _) = opened(FileKind::File, PATH);
        answer(&mut v, &props(PATH));
        answer(&mut v, &with);
        let got = v.props_window.as_ref().unwrap().props.as_ref().unwrap();
        assert!(got.hashes.is_none());
    }

    #[test]
    fn folder_totals_only_on_request_and_capped_text() {
        let (mut v, out) = opened(FileKind::Dir, "/sdcard/DCIM");
        assert_eq!(asked(&out), [("/sdcard/DCIM".to_owned(), false, false)]);
        let mut p = props("/sdcard/DCIM");
        p.facts.regular = false;
        answer(&mut v, &p);
        let ctx = egui::Context::default();
        let (out, _) = click_button(&ctx, &mut v, "Count items");
        assert_eq!(asked(&out), [("/sdcard/DCIM".to_owned(), false, true)]);
        let mut capped = p.clone();
        capped.totals = Some(FolderTotals {
            items: MAX_TOTAL_ITEMS,
            items_capped: true,
            kib: None,
        });
        answer(&mut v, &capped);
        let t = texts(v.props_window.as_ref().unwrap());
        assert!(t.iter().any(|s| s == "1 000 000 or more"), "{t:?}");
        // An exact count with its size.
        let mut exact = p.clone();
        exact.totals = Some(FolderTotals {
            items: 12,
            items_capped: false,
            kib: Some(2048),
        });
        exact.totals_error =
            Some("Some folders couldn't be read; the count/size is a lower bound".to_owned());
        answer(&mut v, &exact);
        let t = texts(v.props_window.as_ref().unwrap());
        assert!(t.iter().any(|s| s == "12"), "{t:?}");
        assert!(t.iter().any(|s| s == "2.0 MB"), "{t:?}");
        assert!(
            t.iter().any(|s| s.contains("count/size is a lower bound")),
            "the core's text as it came: {t:?}"
        );
    }

    #[test]
    fn dash_fields_have_reason_text() {
        let (mut v, _) = opened(FileKind::File, PATH);
        let mut p = props(PATH);
        p.facts.label = None;
        answer(&mut v, &p);
        let t = texts(v.props_window.as_ref().unwrap());
        assert!(
            t.iter()
                .any(|s| s.contains("The device didn't give a label")),
            "{t:?}"
        );
        assert!(t.iter().any(|s| s.contains("Not computed yet")), "{t:?}");
        // A time too large to show is "—" with its reason under the group.
        let (mut v, _) = opened(FileKind::File, PATH);
        let mut p = props(PATH);
        p.facts.modified_unix = None;
        answer(&mut v, &p);
        let t = texts(v.props_window.as_ref().unwrap());
        assert!(t.iter().any(|s| s == "—"), "{t:?}");
        assert!(
            t.iter()
                .any(|s| s == "—: The device gave a time out of range"),
            "{t:?}"
        );
        // Before the answer, every device field says it is not read yet.
        let (v, _) = opened(FileKind::Dir, "/sdcard");
        let t = texts(v.props_window.as_ref().unwrap());
        assert!(t.iter().any(|s| s.contains("Not read yet")), "{t:?}");
        assert!(t.iter().any(|s| s.contains("Not counted yet")), "{t:?}");
    }

    #[test]
    fn link_group_shows_target_plain() {
        let (mut v, _) = opened(FileKind::Symlink, "/sdcard/ln");
        let mut p = props("/sdcard/ln");
        p.facts.regular = false;
        p.facts.link_target = Some("/t/\u{202e}evil\u{7}".to_owned());
        answer(&mut v, &p);
        let t = texts(v.props_window.as_ref().unwrap());
        let target = t.iter().find(|s| s.contains("/t/")).expect("target shown");
        assert!(
            !target.contains('\u{202e}') && !target.contains('\u{7}'),
            "{target:?}"
        );
        // The string given to the label is cut at the core's 4 000.
        let cut = plain(&"x".repeat(10_000));
        assert_eq!(cut, format!("{}…", "x".repeat(4000)));
    }

    #[test]
    fn refresh_asks_again() {
        let (mut v, _) = opened(FileKind::File, PATH);
        answer(&mut v, &props(PATH));
        let ctx = egui::Context::default();
        let (out, _) = click_button(&ctx, &mut v, "Refresh");
        assert_eq!(asked(&out), [(PATH.to_owned(), false, false)]);
        let w = v.props_window.as_ref().unwrap();
        assert!(w.props.is_none() && !w.asked_hashes && !w.asked_totals);
        answer(&mut v, &props(PATH));
        assert!(v.props_window.as_ref().unwrap().props.is_some());
    }

    #[test]
    fn answers_in_reverse_order_keep_newest() {
        let (mut v, _) = opened(FileKind::File, PATH);
        let first = facts_id(&v);
        answer(&mut v, &props(PATH));
        let ctx = egui::Context::default();
        let (out, _) = click_button(&ctx, &mut v, "Compute hashes");
        assert_eq!(asked(&out), [(PATH.to_owned(), true, false)]);
        let hashes = v.props_window.as_ref().unwrap().hashes_req;
        let (out, _) = click_button(&ctx, &mut v, "Refresh");
        assert_eq!(asked(&out), [(PATH.to_owned(), false, false)]);
        let second = facts_id(&v);
        assert!(second > hashes && hashes > first);
        // The newest read answers first, then the older ones.
        let mut newer = props(PATH);
        newer.facts.owner = "new".into();
        v.properties_answer(second, &newer);
        let mut old = props(PATH);
        old.facts.owner = "old".into();
        v.properties_answer(first, &old);
        let mut late = props(PATH);
        late.hashes = Some(Hashes {
            md5: "a".repeat(32),
            sha1: "b".repeat(40),
            sha256: "c".repeat(64),
        });
        v.properties_answer(hashes, &late);
        let got = v.props_window.as_ref().unwrap().props.as_ref().unwrap();
        assert_eq!(got.facts.owner, "new");
        assert!(got.hashes.is_none(), "the old hash read is not current");
    }

    #[test]
    fn viewer_answer_for_same_path_ignored_by_window() {
        let (mut v, _) = opened(FileKind::File, PATH);
        // The viewer's own request carries no window id.
        let mut theirs = props(PATH);
        theirs.facts.owner = "viewer".into();
        v.viewer_properties(0, &theirs);
        v.viewer_properties(facts_id(&v) + 1000, &theirs);
        assert!(v.props_window.as_ref().unwrap().props.is_none());
        v.properties_failed(0, PATH, "viewer failed");
        assert!(!v.props_window.as_ref().unwrap().failed);
        answer(&mut v, &props(PATH));
        let got = v.props_window.as_ref().unwrap().props.as_ref().unwrap();
        assert_eq!(got.facts.owner, "u0_a1");
    }

    #[test]
    fn reopen_ignores_previous_window_answers() {
        let (mut v, _) = opened(FileKind::File, PATH);
        let before = facts_id(&v);
        let mut out = vec![];
        v.open_properties("d", PATH, FileKind::File, &mut out);
        assert!(facts_id(&v) > before);
        let mut old = props(PATH);
        old.facts.owner = "old".into();
        v.properties_answer(before, &old);
        v.properties_failed(before, PATH, "old failed");
        let w = v.props_window.as_ref().unwrap();
        assert!(w.props.is_none() && !w.failed);
        answer(&mut v, &props(PATH));
        assert!(v.props_window.as_ref().unwrap().props.is_some());
    }

    #[test]
    fn failure_shows_reason() {
        let (mut v, _) = opened(FileKind::File, PATH);
        v.properties_failed(
            facts_id(&v),
            "/sdcard/other",
            "Couldn't read the properties of other",
        );
        assert!(!v.props_window.as_ref().unwrap().failed, "another path");
        v.properties_failed(facts_id(&v), PATH, "Couldn't read the properties of a.txt");
        let w = v.props_window.as_ref().unwrap();
        assert!(w.failed);
        let t = texts(w);
        assert!(
            t.iter()
                .any(|s| s.contains("Couldn't read the properties of a.txt")),
            "{t:?}"
        );
    }
}
