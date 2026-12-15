//! The Files tab: browse the device's folders, pull a file or folder to the
//! exports folder, push files from the computer. File names and link
//! targets come from the device: plain, truncated labels only.

use super::listnav::ListNav;
use super::{Busy, focus_ring, list_row};
use crate::model::format_bytes;
use crate::pickers::Pick;
use crate::widgets::{muted, truncate};
use aemu_core::{Command, DeviceKind, DirListing, FileEntry, FileKind, MAX_ITEMS, ToolCommand};
use egui::{Align, Button, Id, Key, Label, Layout, ScrollArea, Sense, TextEdit, Ui, vec2};

/// Characters of a name, path or link target shown.
const NAME_LIMIT: usize = 120;
const SIZE_WIDTH: f32 = 62.0;
const MODIFIED_WIDTH: f32 = 104.0;
/// Most characters of a path typed into the path field.
const PATH_LIMIT: usize = 4096;
/// Shown under the header on Play Store devices.
pub const PLAY_STORE_NOTE: &str = "No root on Play Store devices: some folders can't be read.";

/// The id of the path field of device `device`'s Files tab.
pub fn path_id(device: &str) -> Id {
    Id::unique(("files-path", device))
}

/// The folder the tab opens in: the shared storage, where users look, on
/// both kinds of device.
pub fn start_path(_kind: DeviceKind) -> &'static str {
    "/sdcard"
}

/// The places the tab offers a jump to: (label, folder, needs root).
pub const QUICK_LINKS: [(&str, &str, bool); 4] = [
    ("Storage", "/sdcard", false),
    ("Download", "/sdcard/Download", false),
    ("tmp", "/data/local/tmp", false),
    ("App data", "/data/data", true),
];

/// The segments of `path` as (label, path up to it): `/` then each folder.
pub fn crumbs(path: &str) -> Vec<(String, String)> {
    let mut out = vec![("/".to_string(), "/".to_string())];
    let mut so_far = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        so_far.push('/');
        so_far.push_str(part);
        out.push((part.to_string(), so_far.clone()));
    }
    out
}

/// How the folder asked for was reached, for the Back and Forward lists.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Move {
    #[default]
    New,
    Back,
    Forward,
}

/// `name` inside the folder `dir`.
pub fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

/// The folder above `path`; the root stays the root.
pub fn parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
    }
}

#[derive(Debug, Default)]
pub struct FilesView {
    /// The package of the app context (set by the panel each frame): adds
    /// quick links to the app's folders.
    pub app_context: Option<String>,
    /// Whether the app context is debuggable, when the app's info card has
    /// said (set by the panel each frame).
    pub app_debuggable: Option<bool>,
    /// The folder asked for (the path field's folder).
    pub path: String,
    /// The last folder that arrived.
    pub listing: Option<DirListing>,
    /// A `ListFiles` is on its way.
    pub loading: bool,
    /// A folder (a name in the folder on show) waiting for the user to
    /// confirm its Pull: its size is unknown.
    pub confirm_pull: Option<String>,
    /// Folders visited before and after the one on show.
    back: Vec<String>,
    forward: Vec<String>,
    /// How the folder being asked for is reached.
    how: Move,
    /// The list's keyboard use and selected row.
    pub nav: ListNav,
    /// The folder `listing` is of.
    shown: String,
    /// The path field's text.
    edit: String,
    /// The first folder has been asked for.
    started: bool,
    /// The folder on show is to be asked for again at the next pass.
    reload_pending: bool,
}

impl FilesView {
    /// Asks for the folder `path` and makes it the one on show.
    pub fn go(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
        self.how = Move::New;
        self.ask(id, path, out);
    }

    /// Back to the folder before this one, if any.
    pub fn go_back(&mut self, id: &str, out: &mut Vec<Command>) {
        if let Some(path) = self.back.last().cloned() {
            self.ask(id, path, out);
            self.how = Move::Back;
        }
    }

    /// Forward again after Back.
    pub fn go_forward(&mut self, id: &str, out: &mut Vec<Command>) {
        if let Some(path) = self.forward.last().cloned() {
            self.ask(id, path, out);
            self.how = Move::Forward;
        }
    }

    pub fn can_go_back(&self) -> bool {
        !self.back.is_empty()
    }

    pub fn can_go_forward(&self) -> bool {
        !self.forward.is_empty()
    }

    /// The folder on show is asked for again (the device was reset).
    pub fn reload(&mut self) {
        if self.listing.is_some() {
            self.reload_pending = true;
        }
    }

    fn ask(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
        self.edit.clone_from(&path);
        self.path.clone_from(&path);
        self.loading = true;
        self.started = true;
        self.confirm_pull = None;
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ListFiles(path),
        });
    }

    /// A folder arrived; one for any other path than the one asked for last
    /// is out of date and ignored.
    pub fn set_listing(&mut self, path: &str, listing: DirListing) {
        if path != self.path {
            return;
        }
        // The folder left behind goes to the history (not twice in a row).
        if !self.shown.is_empty() && self.shown != path {
            match self.how {
                Move::New => {
                    self.back.push(self.shown.clone());
                    self.forward.clear();
                }
                Move::Back => {
                    self.back.pop();
                    self.forward.push(self.shown.clone());
                }
                Move::Forward => {
                    self.forward.pop();
                    self.back.push(self.shown.clone());
                }
            }
        }
        self.how = Move::New;
        self.nav.selected = None;
        self.shown = path.to_string();
        self.listing = Some(listing);
        self.loading = false;
    }

    /// Asking for `path` failed (`ToolUpdate::FilesFailed`): stop waiting and
    /// go back to the folder on show. Returns whether it was the folder asked
    /// for last (else the failure is out of date and nothing is shown).
    pub fn list_failed(&mut self, path: &str) -> bool {
        if path != self.path {
            return false;
        }
        self.loading = false;
        self.how = Move::New;
        if self.listing.is_some() {
            self.path.clone_from(&self.shown);
            self.edit.clone_from(&self.shown);
        }
        true
    }

    /// The device stopped: the folders are gone; the tab starts over.
    pub fn device_stopped(&mut self) {
        *self = FilesView::default();
    }

    /// The folder files pushed to the device go to: the one on show, once
    /// one has arrived.
    pub fn push_folder(&self) -> Option<String> {
        self.listing.is_some().then(|| self.shown.clone())
    }

    /// Where files dropped on the window go.
    pub fn drop_folder(&self) -> Option<String> {
        self.push_folder()
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        busy: &Busy,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        if !self.started {
            self.go(id, start_path(device).to_string(), out);
        }
        if std::mem::take(&mut self.reload_pending) {
            let path = self.path.clone();
            self.go(id, path, out);
        }
        let mut target = None;
        let mut back = false;
        let mut forward = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.can_go_back(), Button::new("Back"))
                .clicked()
            {
                back = true;
            }
            if ui
                .add_enabled(self.can_go_forward(), Button::new("Forward"))
                .clicked()
            {
                forward = true;
            }
            if ui.button("Up").clicked() {
                target = Some(parent(&self.path));
            }
            if ui.button("Refresh").clicked() {
                target = Some(self.path.clone());
            }
            if self.loading {
                ui.spinner();
            }
        });
        // Each part of the path is a button.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            for (label, path) in crumbs(&self.path) {
                if ui.small_button(truncate(&label, 24)).clicked() {
                    target = Some(path);
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            for (label, path, needs_root) in QUICK_LINKS {
                let allowed = !needs_root || device == DeviceKind::Research;
                let button = ui.add_enabled(allowed, Button::new(label).small());
                if !allowed {
                    button.on_disabled_hover_text("Needs root: use a Research device.");
                } else if button.on_hover_text(path).clicked() {
                    target = Some(path.to_string());
                }
            }
            if let Some(package) = self.app_context.as_deref() {
                for link in super::context::context_links(package, device, self.app_debuggable) {
                    let button = ui.add_enabled(link.enabled, Button::new(link.label).small());
                    let button = match (link.note, link.enabled) {
                        (Some(n), false) => button.on_disabled_hover_text(n),
                        (Some(n), true) => button.on_hover_text(format!("{}\n{n}", link.path)),
                        (None, _) => button.on_hover_text(&link.path),
                    };
                    if button.clicked() {
                        target = Some(link.path);
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            let field = ui.add(
                TextEdit::singleline(&mut self.edit)
                    .id(path_id(id))
                    .hint_text("Folder on the device")
                    .char_limit(PATH_LIMIT)
                    .desired_width((ui.available_width() - 110.0).max(100.0)),
            );
            if field.lost_focus()
                && ui.input(|i| i.key_pressed(Key::Enter))
                && !self.edit.is_empty()
            {
                target = Some(self.edit.clone());
            }
            let pushing = busy.is("push");
            let push = ui.add_enabled(
                self.listing.is_some() && !pushing,
                Button::new("Push files…"),
            );
            if let Some(remote_dir) = self.push_folder() {
                if push.clicked() {
                    *pick = Some(Pick::Push { remote_dir });
                }
            } else {
                push.on_disabled_hover_text("Open a folder first.");
            }
            if pushing {
                ui.spinner();
            }
        });
        if device == DeviceKind::PlayStore {
            muted(ui, PLAY_STORE_NOTE);
        }
        ui.add_space(4.0);
        if back {
            self.go_back(id, out);
        } else if forward {
            self.go_forward(id, out);
        } else if let Some(next) = target {
            self.go(id, next, out);
        }
        let Some(listing) = &self.listing else {
            if self.loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, format!("Opening {}…", truncate(&self.path, 60)));
                });
            } else {
                muted(ui, "The folder couldn't be opened.");
                if ui.button("Try again").clicked() {
                    let path = self.path.clone();
                    self.go(id, path, out);
                }
            }
            return;
        };
        if listing.truncated {
            muted(ui, format!("Showing the first {MAX_ITEMS} entries"));
        }
        if listing.entries.is_empty() {
            muted(ui, "This folder is empty.");
            return;
        }
        let row_height = ui.spacing().interact_size.y;
        if let Some(name) = self.confirm_pull.clone() {
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    Label::new(format!(
                        "Copy the whole folder {} to Downloads/AndroidEmulator? Its size is unknown, and it stops at 2 GiB.",
                        truncate(&name, 40)
                    ))
                    .wrap(),
                );
                if ui.button("Pull").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
            if let Some(yes) = answer {
                self.confirm_pull = None;
                if yes {
                    out.push(Command::Tool {
                        id: id.to_string(),
                        cmd: ToolCommand::PullFolder(join(&self.shown, &name)),
                    });
                }
            }
            ui.add_space(4.0);
        }
        // While the next folder loads, the old one is dimmed and takes no
        // clicks, and the keyboard is not its either.
        let loading = self.loading;
        if loading {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, format!("Opening {}…", truncate(&self.path, 60)));
            });
        }
        let total = listing.entries.len();
        let keys = ui.input_mut(|i| {
            if loading {
                Default::default()
            } else {
                self.nav.take_keys(i, total, 8)
            }
        });
        let mut action = None;
        if keys.activate
            && let Some(entry) = self.nav.selected.and_then(|i| listing.entries.get(i))
            && matches!(entry.kind, FileKind::Dir | FileKind::Symlink)
            && is_usable(entry)
        {
            action = Some(RowAction::Open(entry.name.clone()));
        }
        let list_rect = ui.available_rect_before_wrap();
        let mut clicked = None;
        let (selected, keyboard) = (self.nav.selected, self.nav.focused && !loading);
        let area = self.nav.scroll(
            ScrollArea::vertical()
                .id_salt(("files", &self.shown))
                .auto_shrink([false, false]),
            row_height + ui.spacing().item_spacing.y,
        );
        let shown = ui
            .add_enabled_ui(!loading, |ui| {
                area.show_rows(ui, row_height, total, |ui, range| {
                    for (i, entry) in range.clone().zip(&listing.entries[range]) {
                        let mut row_action = None;
                        let click = list_row(ui, i, selected == Some(i), keyboard, |ui| {
                            row_action = entry_row(ui, entry, busy, &self.shown);
                        });
                        if click.clicked {
                            clicked = Some(i);
                        }
                        // A double click anywhere on a folder's row opens it.
                        if click.double
                            && matches!(entry.kind, FileKind::Dir | FileKind::Symlink)
                            && is_usable(entry)
                        {
                            row_action = Some(RowAction::Open(entry.name.clone()));
                        }
                        if row_action.is_some() {
                            clicked = Some(i);
                            action = row_action;
                        }
                    }
                })
            })
            .inner;
        self.nav.seen(&shown);
        if let Some(i) = clicked {
            self.nav.click(i);
        }
        focus_ring(ui, list_rect, self.nav.focused && !loading);
        match action {
            Some(RowAction::Open(name)) => {
                let path = join(&self.shown, &name);
                self.go(id, path, out);
            }
            Some(RowAction::Pull(name, FileKind::Dir)) => self.confirm_pull = Some(name),
            Some(RowAction::Pull(name, _)) => out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::Pull(join(&self.shown, &name)),
            }),
            None => {}
        }
    }
}

enum RowAction {
    Open(String),
    Pull(String, FileKind),
}

/// A name from the device is a single path part; anything else is refused
/// rather than joined into a path.
/// Whether the device's raw `name` can be joined onto the folder on show to
/// reach the file: not a path, and not a name `ls -b` escaped (it writes `\n`
/// and `\033`), which no longer matches the real name.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\'])
}

fn size_text(entry: &FileEntry) -> String {
    match (entry.kind, entry.size) {
        (FileKind::File, Some(size)) => format_bytes(size),
        _ => "—".to_string(),
    }
}

fn name_text(entry: &FileEntry) -> String {
    let name = truncate(&entry.display_name, NAME_LIMIT);
    match (entry.kind, &entry.link_target) {
        (FileKind::Dir, _) => format!("{name}/"),
        (FileKind::Symlink, Some(target)) => {
            format!("{name} → {}", truncate(target, NAME_LIMIT))
        }
        _ => name,
    }
}

/// Why Open and Pull are disabled for a name that isn't usable.
const UNUSABLE_NAME: &str =
    "The device's name for this item can't be read reliably, so it can't be opened or copied";

/// Whether Open and Pull may build a device path from the entry's name: the
/// name must be one plain path part and certain (see `FileEntry::exact`).
fn is_usable(entry: &FileEntry) -> bool {
    entry.exact && is_plain_name(&entry.name)
}

fn entry_row(ui: &mut Ui, entry: &FileEntry, busy: &Busy, folder: &str) -> Option<RowAction> {
    let plain = is_usable(entry);
    let mut action = None;
    let pulling = busy.is(&format!("pull:{}", join(folder, &entry.name)));
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let h = ui.spacing().interact_size.y;
        let pullable = plain && entry.kind != FileKind::Other && !pulling;
        let pull = ui.add_enabled(pullable, Button::new("Pull").small());
        let pull = if entry.kind == FileKind::Dir {
            pull.on_hover_text("Copies the whole folder to Downloads/AndroidEmulator")
        } else {
            pull.on_hover_text("Copies the file to Downloads/AndroidEmulator")
        };
        let pull = pull.on_disabled_hover_text(if pulling { "Copying…" } else { UNUSABLE_NAME });
        if pull.clicked() {
            action = Some(RowAction::Pull(entry.name.clone(), entry.kind));
        }
        if pulling {
            ui.spinner();
        }
        ui.allocate_ui_with_layout(
            vec2(MODIFIED_WIDTH, h),
            Layout::right_to_left(Align::Center),
            |ui| {
                ui.add(Label::new(truncate(&entry.modified, 24)).truncate());
            },
        );
        ui.allocate_ui_with_layout(
            vec2(SIZE_WIDTH, h),
            Layout::right_to_left(Align::Center),
            |ui| {
                ui.add(Label::new(size_text(entry)));
            },
        );
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            let name = name_text(entry);
            let opens = matches!(entry.kind, FileKind::Dir | FileKind::Symlink) && plain;
            // The name of a folder opens it with one click.
            let label = if opens {
                Label::new(name.clone()).truncate().sense(Sense::click())
            } else {
                Label::new(name.clone()).truncate()
            };
            let response = ui.add(label).on_hover_text(name);
            if opens {
                let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
                if response.clicked() {
                    action = Some(RowAction::Open(entry.name.clone()));
                }
            }
        });
    });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(names: &[&str]) -> DirListing {
        DirListing {
            entries: names
                .iter()
                .map(|n| FileEntry {
                    name: (*n).into(),
                    display_name: (*n).into(),
                    kind: FileKind::File,
                    size: Some(10),
                    mode: "-rw-r--r--".into(),
                    owner: "root".into(),
                    group: "root".into(),
                    modified: "2026-12-15 10:02".into(),
                    link_target: None,
                    exact: true,
                })
                .collect(),
            truncated: false,
        }
    }

    #[test]
    fn paths_join_and_parent() {
        assert_eq!(join("/", "sdcard"), "/sdcard");
        assert_eq!(join("/sdcard", "My Documents"), "/sdcard/My Documents");
        assert_eq!(join("/sdcard/", "a"), "/sdcard/a");
        assert_eq!(parent("/sdcard/a"), "/sdcard");
        assert_eq!(parent("/sdcard"), "/");
        assert_eq!(parent("/"), "/");
        assert_eq!(parent("/sdcard/a/"), "/sdcard");
    }

    #[test]
    fn both_kinds_of_device_start_in_the_shared_storage() {
        assert_eq!(start_path(DeviceKind::Research), "/sdcard");
        assert_eq!(start_path(DeviceKind::PlayStore), "/sdcard");
    }

    #[test]
    fn the_path_becomes_buttons_one_per_part() {
        assert_eq!(crumbs("/"), [("/".to_string(), "/".to_string())]);
        let c = crumbs("/sdcard/Download/x");
        let paths: Vec<&str> = c.iter().map(|(_, p)| p.as_str()).collect();
        assert_eq!(
            paths,
            ["/", "/sdcard", "/sdcard/Download", "/sdcard/Download/x"]
        );
        assert_eq!(c[2].0, "Download");
    }

    #[test]
    fn back_and_forward_walk_the_folders_visited() {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.go("d", "/sdcard".into(), &mut out);
        v.set_listing("/sdcard", listing(&["a"]));
        v.go("d", "/sdcard/a".into(), &mut out);
        v.set_listing("/sdcard/a", listing(&["b"]));
        v.go("d", "/sdcard/a/b".into(), &mut out);
        v.set_listing("/sdcard/a/b", listing(&["c"]));
        assert!(v.can_go_back() && !v.can_go_forward());
        v.go_back("d", &mut out);
        v.set_listing("/sdcard/a", listing(&["b"]));
        assert_eq!(v.push_folder().as_deref(), Some("/sdcard/a"));
        assert!(v.can_go_back() && v.can_go_forward());
        v.go_back("d", &mut out);
        v.set_listing("/sdcard", listing(&["a"]));
        assert!(!v.can_go_back());
        v.go_forward("d", &mut out);
        v.set_listing("/sdcard/a", listing(&["b"]));
        assert!(v.can_go_back() && v.can_go_forward());
        // A new folder ends the way forward.
        v.go("d", "/data".into(), &mut out);
        v.set_listing("/data", listing(&["z"]));
        assert!(!v.can_go_forward());
    }

    #[test]
    fn a_folder_that_fails_to_open_leaves_the_history_alone() {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.go("d", "/sdcard".into(), &mut out);
        v.set_listing("/sdcard", listing(&["a"]));
        v.go("d", "/data".into(), &mut out);
        assert!(v.list_failed("/data"));
        assert!(!v.can_go_back());
    }

    #[test]
    fn a_reset_device_asks_for_the_folder_on_show_again() {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.go("d", "/sdcard/x".into(), &mut out);
        v.set_listing("/sdcard/x", listing(&["a"]));
        v.reload();
        assert!(v.reload_pending);
        assert_eq!(v.path, "/sdcard/x", "the folder is kept");
    }

    #[test]
    fn a_listing_for_another_folder_is_ignored() {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.go("d", "/sdcard".into(), &mut out);
        v.set_listing("/sdcard", listing(&["a"]));
        assert!(!v.loading);
        v.go("d", "/sdcard/x".into(), &mut out);
        // The answer for the folder left behind arrives late.
        v.set_listing("/sdcard", listing(&["a", "b"]));
        assert!(v.loading, "still waiting for /sdcard/x");
        assert_eq!(v.listing.as_ref().map(|l| l.entries.len()), Some(1));
        assert!(!v.list_failed("/data"), "a stale failure is ignored");
        assert!(v.loading);
    }

    #[test]
    fn a_folder_pull_needs_confirming_and_navigating_cancels_it() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.confirm_pull = Some("DCIM".into());
        v.go("d", "/sdcard/DCIM".into(), &mut vec![]);
        assert!(v.confirm_pull.is_none());
    }

    #[test]
    fn a_failed_folder_goes_back_to_the_one_on_show() {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.go("d", "/sdcard".into(), &mut out);
        v.set_listing("/sdcard", listing(&["a"]));
        v.go("d", "/data".into(), &mut out);
        assert!(v.list_failed("/data"));
        assert!(!v.loading);
        assert_eq!(v.path, "/sdcard");
        assert_eq!(v.drop_folder().as_deref(), Some("/sdcard"));
        assert_eq!(v.push_folder().as_deref(), Some("/sdcard"));
        // A first folder that fails leaves no listing, and no spinner.
        let mut v = FilesView::default();
        v.go("d", "/".into(), &mut out);
        assert!(v.list_failed("/"));
        assert!(!v.loading && v.listing.is_none());
        assert_eq!(v.push_folder(), None, "no push into a folder never seen");
        assert_eq!(v.drop_folder(), None);
    }

    #[test]
    fn dropped_files_have_a_folder_only_once_one_has_arrived() {
        let mut v = FilesView::default();
        assert_eq!(v.drop_folder(), None);
        v.go("d", "/sdcard".into(), &mut vec![]);
        assert_eq!(v.drop_folder(), None, "still loading");
        v.set_listing("/sdcard", listing(&["a"]));
        assert_eq!(v.drop_folder().as_deref(), Some("/sdcard"));
        v.device_stopped();
        assert_eq!(v.drop_folder(), None);
    }

    #[test]
    fn names_from_the_device_are_one_path_part() {
        assert!(is_plain_name("My Documents"));
        assert!(!is_plain_name(".."));
        assert!(!is_plain_name("a/b"));
        assert!(!is_plain_name(""));
        // Names that arrived escaped or made plain no longer match the real one.
        assert!(!is_plain_name("x\\n-rwxr"));
    }

    #[test]
    fn an_entry_whose_name_is_not_certain_cannot_be_opened_or_pulled() {
        let mut e = listing(&["ab"]).entries.remove(0);
        assert!(is_usable(&e));
        e.exact = false;
        assert!(!is_usable(&e));
    }

    #[test]
    fn a_name_with_a_hidden_character_is_drawn_plain_but_acted_on_raw() {
        let mut e = listing(&["ab"]).entries.remove(0);
        e.name = "a\u{200b}b".into();
        e.display_name = "ab".into();
        assert_eq!(name_text(&e), "ab");
        assert!(is_plain_name(&e.name));
        // Open and Pull join the raw name onto the folder.
        assert_eq!(join("/sdcard", &e.name), "/sdcard/a\u{200b}b");
    }

    #[test]
    fn rows_show_slashes_arrows_and_sizes() {
        let mut e = listing(&["notes.txt"]).entries.remove(0);
        e.size = Some(2048);
        assert_eq!(size_text(&e), "2.0 KB");
        assert_eq!(name_text(&e), "notes.txt");
        e.kind = FileKind::Dir;
        assert_eq!(name_text(&e), "notes.txt/");
        assert_eq!(size_text(&e), "—");
        e.kind = FileKind::Symlink;
        e.link_target = Some("/sdcard".into());
        assert_eq!(name_text(&e), "notes.txt → /sdcard");
    }
}
