//! The Files tab: browse the device's folders, pull a file or folder to the
//! exports folder, push files from the computer. File names and link
//! targets come from the device: plain, truncated labels only.

use crate::model::format_bytes;
use crate::pickers::Pick;
use crate::widgets::{muted, truncate};
use aemu_core::{Command, DeviceKind, DirListing, FileEntry, FileKind, MAX_ITEMS, ToolCommand};
use egui::{Align, Button, Id, Key, Label, Layout, ScrollArea, TextEdit, Ui, vec2};

/// Characters of a name, path or link target shown.
const NAME_LIMIT: usize = 120;
const SIZE_WIDTH: f32 = 62.0;
const MODIFIED_WIDTH: f32 = 104.0;
const OPEN_WIDTH: f32 = 44.0;
/// Most characters of a path typed into the path field.
const PATH_LIMIT: usize = 4096;
/// Shown under the header on Play Store devices.
pub const PLAY_STORE_NOTE: &str = "No root on Play Store devices: some folders can't be read.";

/// The id of the path field of device `device`'s Files tab.
pub fn path_id(device: &str) -> Id {
    Id::unique(("files-path", device))
}

/// The folder the tab opens in: everything on a Research device (root), the
/// shared storage on a Play Store device.
pub fn start_path(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Research => "/",
        DeviceKind::PlayStore => "/sdcard",
    }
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
    /// The folder asked for (the path field's folder).
    pub path: String,
    /// The last folder that arrived.
    pub listing: Option<DirListing>,
    /// A `ListFiles` is on its way.
    pub loading: bool,
    /// A folder (a name in the folder on show) waiting for the user to
    /// confirm its Pull: its size is unknown.
    pub confirm_pull: Option<String>,
    /// The folder `listing` is of.
    shown: String,
    /// The path field's text.
    edit: String,
    /// The first folder has been asked for.
    started: bool,
}

impl FilesView {
    /// Asks for the folder `path` and makes it the one on show.
    pub fn go(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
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
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        if !self.started {
            self.go(id, start_path(device).to_string(), out);
        }
        let mut target = None;
        ui.horizontal(|ui| {
            let field = ui.add(
                TextEdit::singleline(&mut self.edit)
                    .id(path_id(id))
                    .hint_text("Folder on the device")
                    .char_limit(PATH_LIMIT)
                    .desired_width(210.0),
            );
            if field.lost_focus()
                && ui.input(|i| i.key_pressed(Key::Enter))
                && !self.edit.is_empty()
            {
                target = Some(self.edit.clone());
            }
            if ui.button("Up").clicked() {
                target = Some(parent(&self.path));
            }
            if ui.button("Refresh").clicked() {
                target = Some(self.path.clone());
            }
        });
        ui.horizontal(|ui| {
            let push = ui.add_enabled(self.listing.is_some(), Button::new("Push files…"));
            if let Some(remote_dir) = self.push_folder() {
                if push.clicked() {
                    *pick = Some(Pick::Push { remote_dir });
                }
            } else {
                push.on_disabled_hover_text("Open a folder first.");
            }
            if self.loading {
                ui.spinner();
            }
        });
        if device == DeviceKind::PlayStore {
            muted(ui, PLAY_STORE_NOTE);
        }
        ui.add_space(4.0);
        if let Some(next) = target {
            self.go(id, next, out);
        }
        let Some(listing) = &self.listing else {
            if !self.loading {
                muted(ui, "The folder couldn't be opened.");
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
        let mut action = None;
        ScrollArea::vertical()
            .id_salt(("files", &self.shown))
            .auto_shrink([false, false])
            .show_rows(ui, row_height, listing.entries.len(), |ui, range| {
                for (i, entry) in range.clone().zip(&listing.entries[range]) {
                    if let Some(a) = entry_row(ui, i, entry) {
                        action = Some(a);
                    }
                }
            });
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

fn entry_row(ui: &mut Ui, index: usize, entry: &FileEntry) -> Option<RowAction> {
    let plain = is_usable(entry);
    let mut action = None;
    ui.push_id(index, |ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let h = ui.spacing().interact_size.y;
            let pullable = plain && entry.kind != FileKind::Other;
            let pull = ui.add_enabled(pullable, Button::new("Pull").small());
            let pull = if entry.kind == FileKind::Dir {
                pull.on_hover_text("Copies the whole folder to Downloads/AndroidEmulator")
            } else {
                pull.on_hover_text("Copies the file to Downloads/AndroidEmulator")
            };
            let pull = pull.on_disabled_hover_text(UNUSABLE_NAME);
            if pull.clicked() {
                action = Some(RowAction::Pull(entry.name.clone(), entry.kind));
            }
            if matches!(entry.kind, FileKind::Dir | FileKind::Symlink) {
                let open = ui
                    .add_enabled(plain, Button::new("Open").small())
                    .on_disabled_hover_text(UNUSABLE_NAME);
                if open.clicked() {
                    action = Some(RowAction::Open(entry.name.clone()));
                }
            } else {
                ui.add_space(OPEN_WIDTH);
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
                ui.add(Label::new(name.clone()).truncate())
                    .on_hover_text(name);
            });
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
    fn start_path_by_kind() {
        assert_eq!(start_path(DeviceKind::Research), "/");
        assert_eq!(start_path(DeviceKind::PlayStore), "/sdcard");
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
