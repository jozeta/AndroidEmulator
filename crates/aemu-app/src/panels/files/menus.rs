//! The Files tab's menus (plan decisions 13 and 14): the file menu and the
//! folder row menu of a row, and the folder menu of the folder on show.
//! Each opens from a right click (on a row; on the empty list or the ".."
//! row for the folder menu), from the row's visible "⋯" (the "⋯" beside the
//! path bar for the folder menu), and from the Menu key or Shift+F10 on the
//! selected row. Every item is listed; one that can't run is disabled with
//! its reason as small text under it. Nothing runs without a click, and a
//! delete still asks with the items named.
//!
//! With several rows selected, Download…, Cut, Copy and Delete… act on all
//! of them; the items for one item say "Select one item".

use super::*;
use crate::panels::menu::{MenuLog, menu_item, small_note};
use aemu_core::DownloadItem;
use egui::{Popup, PopupAnchor, PopupCloseBehavior, PopupKind};

/// Why an item for one item is off while several are selected.
pub(super) const SELECT_ONE: &str = "Select one item";
/// Said above the table while nothing is selected.
pub(super) const MENU_HINT: &str =
    "Right-click an item, or use its ⋯, to see what you can do with it.";
/// Why an item that is neither a file, a folder nor a link can't be used.
const OTHER_KIND: &str = "This kind of item can't be opened or downloaded.";
/// Why Compare is off for anything but a regular file.
const FILES_ONLY: &str = "Only regular files can be compared";
/// Why Search in this file… is off for anything but a regular file.
const SEARCH_FILES_ONLY: &str = "Only regular files can be searched";
/// Why Download… waits.
const DOWNLOADING: &str = "A download is running; one at a time.";
/// Under Download… when a folder is chosen (decision 13).
const FOLDER_CAP_NOTE: &str = "A folder's size is unknown; its download stops at 2 GiB.";
/// Why Upload… waits.
const UPLOADING: &str = "Uploading…";

/// What a menu is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MenuTarget {
    /// The folder on show (the folder menu).
    Here,
    /// The entry `name` of the folder on show (its file or folder row menu).
    Row { name: String },
}

/// A menu on show: what it is for and where it opened.
#[derive(Debug, Clone)]
pub(super) struct OpenMenu {
    pub(super) target: MenuTarget,
    pub(super) at: egui::Pos2,
}

/// What a new item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NewKind {
    File,
    Folder,
}

/// A new file or folder whose name is being typed in the name row.
#[derive(Debug, Clone)]
pub(super) struct NewItem {
    pub(super) kind: NewKind,
    /// The folder it is made in.
    pub(super) parent: String,
    pub(super) edit: NameEdit,
}

/// What a menu item asked for (no `Debug`: it holds device names).
pub(super) enum MenuAction {
    /// Open, Open in viewer, Rename…, Copy path and Compare's mark pair.
    Row(RowAction),
    ViewHex(String),
    /// The Properties window of a row (its name and kind).
    Properties(String, FileKind),
    /// The Properties window of the folder on show.
    FolderProperties,
    /// Compare with…: the viewer opens with Compare's picker.
    CompareWith(String),
    Download(Vec<DownloadItem>),
    Upload(String),
    /// Delete… of the selected items (asks first).
    Delete,
    New(NewKind, String),
    /// Search in this folder… and Search in this file…: the search window
    /// on this path (`true`: one file).
    Search(String, bool),
    /// Recently modified…: its window on this folder.
    Recent(String),
    /// Copy path of the folder on show.
    CopyText(String),
    /// Cut (`Move`) or Copy of these names of the folder on show.
    Mark(aemu_core::PasteMode, Vec<String>),
    /// Paste the marked items into this folder.
    Paste(String),
    Refresh,
    Back,
    Forward,
}

/// What a menu needs to know, gathered before it is drawn.
struct Facts {
    folder: String,
    /// A folder is on show and none is loading.
    has_folder: bool,
    pushing: bool,
    downloading: bool,
    can_back: bool,
    can_forward: bool,
    mark: Option<String>,
    /// The row the menu is for, and every item it acts on (the selection,
    /// or the row alone).
    target: Option<FileEntry>,
    chosen: Vec<FileEntry>,
    /// Delete's and Rename's verdict for each of `chosen`.
    states: Vec<Result<(), &'static str>>,
    /// Paste into the folder on show, and into the target row's folder.
    paste_here: Result<(), &'static str>,
    paste_row: Result<(), &'static str>,
}

impl Facts {
    /// `Ok` when the menu acts on one item.
    fn one(&self) -> Result<(), &'static str> {
        if self.chosen.len() > 1 {
            Err(SELECT_ONE)
        } else {
            Ok(())
        }
    }

    /// Whether every chosen item may be deleted (the first reason if not).
    fn all_changeable(&self) -> Result<(), &'static str> {
        self.states
            .iter()
            .copied()
            .find(Result::is_err)
            .unwrap_or(Ok(()))
    }

    /// Whether every chosen item can be cut or copied.
    fn markable(&self) -> Result<(), &'static str> {
        if self.chosen.iter().all(is_usable) {
            Ok(())
        } else {
            Err(UNUSABLE_NAME)
        }
    }

    /// The download of every chosen item, or why not.
    fn download(&self) -> Result<Vec<DownloadItem>, &'static str> {
        if self.downloading {
            return Err(DOWNLOADING);
        }
        self.chosen
            .iter()
            .map(|e| {
                if !is_usable(e) {
                    Err(UNUSABLE_NAME)
                } else if e.kind == FileKind::Other {
                    Err(OTHER_KIND)
                } else {
                    Ok(DownloadItem {
                        path: join(&self.folder, &e.name),
                        folder: e.kind == FileKind::Dir,
                    })
                }
            })
            .collect()
    }
}

/// `Err(reason)` unless `entry` is a plain, certain name.
fn usable(entry: &FileEntry) -> Result<(), &'static str> {
    if is_usable(entry) {
        Ok(())
    } else {
        Err(UNUSABLE_NAME)
    }
}

/// Draws the item `label` with `keys` as its shortcut text; a disabled one
/// says why under it.
fn keys_item(
    ui: &mut Ui,
    label: &'static str,
    keys: String,
    allowed: Result<(), &'static str>,
    items: &mut MenuLog,
) -> bool {
    let b = ui.add_enabled(allowed.is_ok(), Button::new(label).shortcut_text(keys));
    #[cfg(test)]
    items.push(crate::panels::menu::MenuItem {
        label,
        rect: b.rect,
        enabled: allowed.is_ok(),
        reason: allowed.err(),
    });
    #[cfg(not(test))]
    let _ = items;
    let clicked = match allowed {
        Err(reason) => {
            small_note(ui, reason);
            false
        }
        Ok(()) => b.clicked(),
    };
    if clicked {
        ui.close();
    }
    clicked
}

/// Cut and Copy of every chosen item.
fn mark_items(ui: &mut Ui, f: &Facts, items: &mut MenuLog) -> Option<MenuAction> {
    let names = || f.chosen.iter().map(|e| e.name.clone()).collect();
    let mut picked = None;
    if menu_item(ui, "Cut", f.markable(), items) {
        picked = Some(MenuAction::Mark(aemu_core::PasteMode::Move, names()));
    }
    if menu_item(ui, "Copy", f.markable(), items) {
        picked = Some(MenuAction::Mark(aemu_core::PasteMode::Copy, names()));
    }
    picked
}

/// The file menu of `entry` (a file, or another kind of item).
fn file_menu(ui: &mut Ui, f: &Facts, entry: &FileEntry, items: &mut MenuLog) -> Option<MenuAction> {
    let mut picked = None;
    let name = entry.name.clone();
    let one = f.one();
    let openable = one
        .and(usable(entry))
        .and(if entry.kind == FileKind::Other {
            Err(OTHER_KIND)
        } else {
            Ok(())
        });
    if menu_item(ui, "Open in viewer", openable, items) {
        picked = Some(MenuAction::Row(RowAction::View(name.clone())));
    }
    if menu_item(ui, "Open as hex", openable, items) {
        picked = Some(MenuAction::ViewHex(name.clone()));
    }
    if menu_item(ui, "Properties", one.and(usable(entry)), items) {
        picked = Some(MenuAction::Properties(name.clone(), entry.kind));
    }
    picked = copy_path_item(ui, f, entry, items).or(picked);
    picked = download_item(ui, f, items).or(picked);
    ui.separator();
    picked = mark_items(ui, f, items).or(picked);
    picked = rename_delete_items(ui, f, entry, items).or(picked);
    ui.separator();
    let comparable = one.and(usable(entry)).and(if entry.kind == FileKind::File {
        Ok(())
    } else {
        Err(FILES_ONLY)
    });
    if menu_item(ui, "Compare with…", comparable, items) {
        picked = Some(MenuAction::CompareWith(name.clone()));
    }
    let searchable = one.and(usable(entry)).and(if entry.kind == FileKind::File {
        Ok(())
    } else {
        Err(SEARCH_FILES_ONLY)
    });
    if menu_item(ui, "Search in this file…", searchable, items) {
        picked = Some(MenuAction::Search(join(&f.folder, &name), true));
    }
    // T18's pair: mark one file, then compare another with it.
    let this = join(&f.folder, &name);
    if menu_item(ui, "Mark for Compare", comparable, items) {
        picked = Some(MenuAction::Row(RowAction::MarkCompare(name.clone())));
    }
    match f.mark.as_deref() {
        Some(mark) if mark != this => {
            if menu_item(ui, "Compare with the marked file", comparable, items) {
                picked = Some(MenuAction::Row(RowAction::CompareMarked(name)));
            }
            small_note(
                ui,
                &format!(
                    "Marked: {}",
                    aemu_core::sanitize_line(&truncate(mark, 80), false)
                ),
            );
        }
        Some(_) => small_note(ui, "This is the marked file: mark another to compare"),
        None => {}
    }
    picked
}

/// The folder row menu of `entry` (a folder, or a link: Open goes into it).
fn folder_row_menu(
    ui: &mut Ui,
    f: &Facts,
    entry: &FileEntry,
    items: &mut MenuLog,
) -> Option<MenuAction> {
    let mut picked = None;
    let name = entry.name.clone();
    let inside = join(&f.folder, &name);
    let one_usable = f.one().and(usable(entry));
    if menu_item(ui, "Open", one_usable, items) {
        picked = Some(MenuAction::Row(RowAction::Open(name.clone())));
    }
    if menu_item(ui, "Properties", one_usable, items) {
        picked = Some(MenuAction::Properties(name.clone(), entry.kind));
    }
    picked = copy_path_item(ui, f, entry, items).or(picked);
    picked = download_item(ui, f, items).or(picked);
    let upload = one_usable.and(if f.pushing { Err(UPLOADING) } else { Ok(()) });
    if menu_item(ui, "Upload…", upload, items) {
        picked = Some(MenuAction::Upload(inside.clone()));
    }
    ui.separator();
    picked = mark_items(ui, f, items).or(picked);
    if menu_item(ui, "Paste", one_usable.and(f.paste_row), items) {
        picked = Some(MenuAction::Paste(inside.clone()));
    }
    picked = rename_delete_items(ui, f, entry, items).or(picked);
    ui.separator();
    if menu_item(ui, "New file…", one_usable, items) {
        picked = Some(MenuAction::New(NewKind::File, inside.clone()));
    }
    if menu_item(ui, "New folder…", one_usable, items) {
        picked = Some(MenuAction::New(NewKind::Folder, inside.clone()));
    }
    if menu_item(ui, "Search in this folder…", one_usable, items) {
        picked = Some(MenuAction::Search(inside.clone(), false));
    }
    if menu_item(ui, "Recently modified…", one_usable, items) {
        picked = Some(MenuAction::Recent(inside));
    }
    picked
}

/// The folder menu of the folder on show (Back and Forward first, with
/// their keys as text: the history's visible way).
fn folder_menu(ui: &mut Ui, f: &Facts, items: &mut MenuLog) -> Option<MenuAction> {
    let mut picked = None;
    let back = if f.can_back {
        Ok(())
    } else {
        Err("No folder before this one yet.")
    };
    if keys_item(ui, "Back", crate::shortcuts::files_back_keys(), back, items) {
        picked = Some(MenuAction::Back);
    }
    let forward = if f.can_forward {
        Ok(())
    } else {
        Err("Nothing to go forward to.")
    };
    if keys_item(
        ui,
        "Forward",
        crate::shortcuts::files_forward_keys(),
        forward,
        items,
    ) {
        picked = Some(MenuAction::Forward);
    }
    ui.separator();
    if menu_item(ui, "Refresh", Ok(()), items) {
        picked = Some(MenuAction::Refresh);
    }
    let here = if f.has_folder {
        Ok(())
    } else {
        Err(OPEN_A_FOLDER)
    };
    if menu_item(ui, "Paste", here.and(f.paste_here), items) {
        picked = Some(MenuAction::Paste(f.folder.clone()));
    }
    let upload = here.and(if f.pushing { Err(UPLOADING) } else { Ok(()) });
    if menu_item(ui, "Upload…", upload, items) {
        picked = Some(MenuAction::Upload(f.folder.clone()));
    }
    ui.separator();
    if menu_item(ui, "New file…", here, items) {
        picked = Some(MenuAction::New(NewKind::File, f.folder.clone()));
    }
    if menu_item(ui, "New folder…", here, items) {
        picked = Some(MenuAction::New(NewKind::Folder, f.folder.clone()));
    }
    if menu_item(ui, "Search in this folder…", here, items) {
        picked = Some(MenuAction::Search(f.folder.clone(), false));
    }
    if menu_item(ui, "Recently modified…", here, items) {
        picked = Some(MenuAction::Recent(f.folder.clone()));
    }
    ui.separator();
    if menu_item(ui, "Properties", here, items) {
        picked = Some(MenuAction::FolderProperties);
    }
    let copy = here.and(
        editable_path(&f.folder)
            .map(|_| ())
            .map_err(|_| UNUSABLE_PATH),
    );
    if menu_item(ui, "Copy path", copy, items) {
        picked = Some(MenuAction::CopyText(f.folder.clone()));
    }
    picked
}

/// Copy path of one item.
fn copy_path_item(
    ui: &mut Ui,
    f: &Facts,
    entry: &FileEntry,
    items: &mut MenuLog,
) -> Option<MenuAction> {
    let copy = f.one().and(if copy_path_allowed(&f.folder, entry) {
        Ok(())
    } else {
        Err(UNUSABLE_PATH)
    });
    menu_item(ui, "Copy path", copy, items)
        .then(|| MenuAction::Row(RowAction::CopyPath(entry.name.clone())))
}

/// Download… of every chosen item.
fn download_item(ui: &mut Ui, f: &Facts, items: &mut MenuLog) -> Option<MenuAction> {
    let download = f.download();
    let clicked = menu_item(
        ui,
        "Download…",
        download.as_ref().map(|_| ()).map_err(|e| *e),
        items,
    );
    // Decision 13: a folder's size is unknown, so say where it stops first.
    if download.as_ref().is_ok_and(|d| d.iter().any(|i| i.folder)) {
        small_note(ui, FOLDER_CAP_NOTE);
    }
    clicked
        .then_some(())
        .and(download.ok())
        .map(MenuAction::Download)
}

/// Rename… (one item) and Delete… (every chosen item; it asks first).
fn rename_delete_items(
    ui: &mut Ui,
    f: &Facts,
    entry: &FileEntry,
    items: &mut MenuLog,
) -> Option<MenuAction> {
    let mut picked = None;
    let rename = f.one().and(f.all_changeable());
    if menu_item(ui, "Rename…", rename, items) {
        picked = Some(MenuAction::Row(RowAction::Rename(entry.name.clone())));
    }
    if menu_item(ui, "Delete…", f.all_changeable(), items) {
        picked = Some(MenuAction::Delete);
    }
    picked
}

impl FilesView {
    /// Opens the menu for `target` at `at` (a new popup each time).
    pub(super) fn open_menu(&mut self, target: MenuTarget, at: egui::Pos2) {
        self.menu_seq += 1;
        self.menu = Some(OpenMenu { target, at });
    }

    /// Opens the menu of `row`: the folder menu on "..", else the row's
    /// menu; a row outside the selection becomes the selection first.
    pub(super) fn open_row_menu(&mut self, row: usize, at: egui::Pos2) {
        if self.is_dotdot_row(row) {
            self.open_menu(MenuTarget::Here, at);
            return;
        }
        let Some(name) = self.entry_of_row(row).map(|e| e.name.clone()) else {
            return;
        };
        if !self.nav.is_selected(row) {
            self.nav.click(row, egui::Modifiers::NONE);
        }
        self.nav.focused = true;
        self.open_menu(MenuTarget::Row { name }, at);
    }

    /// What the menu on show needs, or `None` when its row is gone.
    fn menu_facts(&self, id: &str, target: &MenuTarget, busy: &Busy) -> Option<Facts> {
        let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
        let (target, chosen) = match target {
            MenuTarget::Here => (None, vec![]),
            MenuTarget::Row { name } => {
                let entry = entries.iter().find(|e| &e.name == name)?.clone();
                let selected: Vec<FileEntry> =
                    self.selected_entries().into_iter().cloned().collect();
                let chosen = if selected.iter().any(|e| e.name == entry.name) {
                    selected
                } else {
                    vec![entry.clone()]
                };
                (Some(entry), chosen)
            }
        };
        let states = chosen
            .iter()
            .map(|e| item_state(e, &self.shown, busy))
            .collect();
        let paste_here = self.paste_state(id, &self.shown, busy);
        let paste_row = target.as_ref().map_or(paste_here, |e: &FileEntry| {
            self.paste_state(id, &join(&self.shown, &e.name), busy)
        });
        Some(Facts {
            folder: self.shown.clone(),
            has_folder: self.listing.is_some() && !self.loading,
            pushing: busy.is(aemu_core::PUSH_KEY),
            downloading: busy.is(&aemu_core::keys::download()),
            can_back: self.can_go_back(),
            can_forward: self.can_go_forward(),
            mark: self.compare_mark.clone(),
            target,
            chosen,
            states,
            paste_here,
            paste_row,
        })
    }

    /// Draws the menu on show; returns the item picked.
    pub(super) fn menu_ui(&mut self, ui: &mut Ui, id: &str, busy: &Busy) -> Option<MenuAction> {
        let Some(menu) = self.menu.clone() else {
            #[cfg(test)]
            self.menu_items.clear();
            return None;
        };
        let Some(facts) = self.menu_facts(id, &menu.target, busy) else {
            // Its row went (the folder was read again).
            self.menu = None;
            return None;
        };
        let mut open = true;
        let mut items = MenuLog::default();
        let picked = Popup::new(
            Id::unique(("files-menu", self.menu_seq)),
            ui.ctx().clone(),
            PopupAnchor::Position(menu.at),
            ui.layer_id(),
        )
        .kind(PopupKind::Menu)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .open_bool(&mut open)
        .show(|ui| {
            ui.set_min_width(200.0);
            match &facts.target {
                None => folder_menu(ui, &facts, &mut items),
                Some(entry) if matches!(entry.kind, FileKind::Dir | FileKind::Symlink) => {
                    folder_row_menu(ui, &facts, entry, &mut items)
                }
                Some(entry) => file_menu(ui, &facts, entry, &mut items),
            }
        })
        .and_then(|r| r.inner);
        if !open || picked.is_some() {
            self.menu = None;
        }
        #[cfg(test)]
        {
            self.menu_items = items;
        }
        picked
    }

    /// Acts on a menu item. Nothing is changed on the device here: a
    /// delete asks, a new item asks for its name, a picker asks where.
    pub(super) fn apply_menu(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        action: MenuAction,
        busy: &Busy,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        match action {
            MenuAction::Row(RowAction::CopyPath(name)) => ctx.copy_text(join(&self.shown, &name)),
            MenuAction::Row(action) => self.apply(id, action, out),
            MenuAction::ViewHex(name) => {
                let path = join(&self.shown, &name);
                self.open_viewer_as(id, path, OpenAs::Hex, out);
            }
            MenuAction::Properties(name, kind) => {
                let path = join(&self.shown, &name);
                self.open_properties(id, &path, kind, out);
            }
            MenuAction::FolderProperties => {
                let path = self.shown.clone();
                self.open_properties(id, &path, FileKind::Dir, out);
            }
            MenuAction::CompareWith(name) => {
                let path = join(&self.shown, &name);
                self.open_viewer(id, path, out);
                if let Some(v) = self.viewer.as_mut() {
                    v.compare_when_open();
                }
            }
            MenuAction::Download(items) => {
                // One file: a save dialog for its name; else a folder.
                let single = matches!(items.as_slice(), [one] if !one.folder);
                *pick = Some(Pick::Download { items, single });
            }
            MenuAction::Upload(remote_dir) => *pick = Some(Pick::Push { remote_dir }),
            MenuAction::Delete => self.ask_delete(id, busy, out),
            MenuAction::New(kind, parent) => {
                self.confirm_delete = None;
                self.rename = None;
                self.new_item = Some(NewItem {
                    kind,
                    parent,
                    edit: NameEdit::default(),
                });
            }
            MenuAction::Search(root, file) => self.search.open(root, file),
            MenuAction::Recent(folder) => self.recent = Some(recent::RecentWindow::new(folder)),
            MenuAction::CopyText(text) => ctx.copy_text(text),
            MenuAction::Mark(mode, names) => self.mark_items(ctx, id, mode, &names),
            MenuAction::Paste(dest) => self.begin_paste(id, dest, busy, out),
            MenuAction::Refresh => {
                let path = self.path.clone();
                self.go(id, path, out);
            }
            MenuAction::Back => self.go_back(id, out),
            MenuAction::Forward => self.go_forward(id, out),
        }
    }

    /// The name row of a new file or folder: Create sends it (the device
    /// never replaces an existing item), Cancel or Escape drops it.
    pub(super) fn new_item_ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let shown = self.shown.clone();
        let Some(item) = self.new_item.as_mut() else {
            return;
        };
        let hint = match item.kind {
            NewKind::File => "Name of the new file",
            NewKind::Folder => "Name of the new folder",
        };
        if item.parent.trim_end_matches('/') != shown.trim_end_matches('/') {
            let folder = item.parent.rsplit('/').next().unwrap_or_default();
            muted(
                ui,
                format!(
                    "In {}",
                    truncate(&aemu_core::sanitize_line(folder, false), 60)
                ),
            );
        }
        let mut answer = None;
        ui.horizontal_wrapped(|ui| {
            answer = item.edit.ui(ui, hint);
        });
        if item.edit.error {
            muted(ui, BAD_NAME);
        }
        if answer.is_some() {
            // The Enter or Escape that ended the name is the field's: it
            // doesn't also open or leave the selected row.
            ui.input_mut(|i| {
                i.consume_key(egui::Modifiers::NONE, Key::Enter);
                i.consume_key(egui::Modifiers::NONE, Key::Escape);
            });
        }
        match answer {
            Some(NameAnswer::Commit(name)) => {
                let Some(item) = self.new_item.take() else {
                    return;
                };
                let request = match item.kind {
                    NewKind::File => FileOpRequest::NewFile {
                        parent: item.parent,
                        name,
                    },
                    NewKind::Folder => FileOpRequest::NewFolder {
                        parent: item.parent,
                        name,
                    },
                };
                out.push(Command::Tool {
                    id: id.to_string(),
                    cmd: ToolCommand::FileOp(request),
                });
            }
            Some(NameAnswer::Cancel) => self.new_item = None,
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        click_text, drawn_pass, entry, key_with, mixed_view, pass, settled, shown_view, texts_of,
        tools_of,
    };
    use super::super::{FilesView, PROTECTED};
    use super::*;
    use crate::panels::Busy;
    use crate::panels::viewer::OpenAs;
    use crate::pickers::Pick;
    use aemu_core::ToolCommand;
    use aemu_core::{Command, DeviceKind, DirListing, DownloadItem, FileKind, FileOpRequest};
    use egui::{Key, Modifiers, Pos2};

    const FILE_MENU: [&str; 11] = [
        "Open in viewer",
        "Open as hex",
        "Properties",
        "Copy path",
        "Download…",
        "Cut",
        "Copy",
        "Rename…",
        "Delete…",
        "Compare with…",
        "Search in this file…",
    ];
    const FOLDER_ROW_MENU: [&str; 14] = [
        "Open",
        "Properties",
        "Copy path",
        "Download…",
        "Upload…",
        "Cut",
        "Copy",
        "Paste",
        "Rename…",
        "Delete…",
        "New file…",
        "New folder…",
        "Search in this folder…",
        "Recently modified…",
    ];
    const FOLDER_MENU: [&str; 11] = [
        "Back",
        "Forward",
        "Refresh",
        "Paste",
        "Upload…",
        "New file…",
        "New folder…",
        "Search in this folder…",
        "Recently modified…",
        "Properties",
        "Copy path",
    ];

    /// The centre of row `row`'s Name cell in the last pass.
    fn row_at(v: &FilesView, row: usize) -> Pos2 {
        v.last_table
            .as_ref()
            .expect("table")
            .cells
            .iter()
            .find(|(r, c, _)| *r == row && *c == 0)
            .map(|(_, _, rect)| rect.center())
            .unwrap_or_else(|| panic!("row {row} drawn"))
    }

    /// Right-clicks at `pos` and draws until the menu shows.
    fn right_click(ctx: &egui::Context, v: &mut FilesView, pos: Pos2) {
        // A pass first: a menu that just closed is gone from under the
        // pointer (as it is by the time a person clicks again).
        pass(ctx, v, vec![]);
        let [press, release] = crate::panels::table::testing::right_click_at(pos);
        pass(ctx, v, press);
        pass(ctx, v, release);
        pass(ctx, v, vec![]);
    }

    /// The labels of the menu drawn in the last pass, in order.
    /// Compare's mark pair (T18), kept at the end of a file's menu.
    const MARK_PAIR: [&str; 2] = ["Mark for Compare", "Compare with the marked file"];

    /// The labels of the menu drawn in the last pass, in order (without
    /// Compare's mark pair, which follows the brief's items).
    fn labels(v: &FilesView) -> Vec<&'static str> {
        let all: Vec<&'static str> = v.menu_items.iter().map(|i| i.label).collect();
        if let Some(at) = all.iter().position(|l| MARK_PAIR.contains(l)) {
            assert!(
                all[at..].iter().all(|l| MARK_PAIR.contains(l)),
                "the pair comes last: {all:?}"
            );
        }
        all.into_iter().filter(|l| !MARK_PAIR.contains(l)).collect()
    }

    fn item<'a>(v: &'a FilesView, label: &str) -> &'a crate::panels::menu::MenuItem {
        v.menu_items
            .iter()
            .find(|i| i.label == label)
            .unwrap_or_else(|| panic!("{label} in {:?}", labels(v)))
    }

    /// Clicks the menu item `label`; returns the commands and the picker.
    fn click_item(
        ctx: &egui::Context,
        v: &mut FilesView,
        label: &str,
    ) -> (Vec<Command>, Option<Pick>) {
        let at = item(v, label).rect.center();
        let busy = Busy::default();
        let [press, release] = crate::panels::table::testing::click_at(at);
        let (mut out, mut pick, _) = drawn_pass(ctx, v, 700.0, DeviceKind::Research, &busy, press);
        let (more, p, _) = drawn_pass(ctx, v, 700.0, DeviceKind::Research, &busy, release);
        out.extend(more);
        pick = pick.or(p);
        (out, pick)
    }

    fn chosen(v: &FilesView) -> Vec<&str> {
        v.selected_entries()
            .iter()
            .map(|e| e.name.as_str())
            .collect()
    }

    #[test]
    fn right_click_selects_and_opens_file_menu() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // Row 4 is b.txt (".." first, folders first, then by name).
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        assert_eq!(chosen(&v), ["b.txt"], "the row is selected");
        assert_eq!(labels(&v), FILE_MENU);
        // A folder row has its own menu.
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        assert!(v.menu.is_none(), "Escape closes it");
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        assert_eq!(chosen(&v), ["alpha"]);
        assert_eq!(labels(&v), FOLDER_ROW_MENU);
    }

    #[test]
    fn dots_button_opens_same_menu() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let dots = v
            .row_dots
            .iter()
            .find(|(r, _)| *r == 4)
            .map(|(_, rect)| *rect)
            .expect("every row has a visible ⋯");
        assert!(v.row_dots.iter().any(|(r, _)| *r == 1), "folders too");
        super::super::tests::click(&ctx, &mut v, dots.center());
        pass(&ctx, &mut v, vec![]);
        assert_eq!(chosen(&v), ["b.txt"]);
        assert_eq!(labels(&v), FILE_MENU);
    }

    #[test]
    fn menu_key_and_shift_f10_open_menu() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 4);
        super::super::tests::click(&ctx, &mut v, at);
        assert!(v.nav.focused);
        pass(&ctx, &mut v, key_with(Key::Menu, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        assert_eq!(labels(&v), FILE_MENU, "the Menu key");
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        assert!(v.menu.is_none());
        pass(&ctx, &mut v, key_with(Key::F10, Modifiers::SHIFT));
        pass(&ctx, &mut v, vec![]);
        assert_eq!(labels(&v), FILE_MENU, "Shift+F10");
        // On ".." the folder menu.
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        v.nav.click(0, Modifiers::NONE);
        pass(&ctx, &mut v, key_with(Key::Menu, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        assert_eq!(labels(&v), FOLDER_MENU);
    }

    #[test]
    fn empty_area_and_dotdot_open_folder_menu() {
        let mut v = shown_view(&["a"]);
        let ctx = settled(&mut v);
        // Below the last row.
        let table = v.last_table.as_ref().expect("table").rect;
        let below = egui::pos2(table.center().x, table.bottom() - 20.0);
        right_click(&ctx, &mut v, below);
        assert_eq!(labels(&v), FOLDER_MENU);
        assert!(chosen(&v).is_empty(), "nothing selected");
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        // On "..".
        let at = row_at(&v, 0);
        right_click(&ctx, &mut v, at);
        assert_eq!(labels(&v), FOLDER_MENU);
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        // The "⋯" beside the path bar.
        click_text(&ctx, &mut v, "⋯");
        pass(&ctx, &mut v, vec![]);
        assert_eq!(labels(&v), FOLDER_MENU);
        // Back and Forward carry their keys as text, off without history.
        let texts = texts_of(&ctx, &mut v);
        let has = |t: &str| texts.iter().any(|(x, _)| x == t);
        assert!(has(&crate::shortcuts::files_back_keys()), "Back's keys");
        assert!(!item(&v, "Back").enabled && !item(&v, "Forward").enabled);
        // Refresh reads the folder again.
        let (out, _) = click_item(&ctx, &mut v, "Refresh");
        assert_eq!(super::super::tests::listed(&out), ["/sdcard"]);
    }

    #[test]
    fn disabled_items_show_reason_text() {
        let mut v = FilesView::default();
        v.go("d", "/".into(), &mut vec![]);
        v.set_listing(
            "/",
            DirListing {
                entries: vec![entry("data", FileKind::File, Some(1), "2026-12-15 10:02")],
                truncated: false,
                hidden: 0,
            },
        );
        let ctx = settled(&mut v);
        // No ".." at the root: row 0 is "data".
        let at = row_at(&v, 0);
        right_click(&ctx, &mut v, at);
        let delete = item(&v, "Delete…").clone();
        assert!(!delete.enabled);
        assert_eq!(delete.reason, Some(PROTECTED));
        let texts = texts_of(&ctx, &mut v);
        let delete = item(&v, "Delete…").rect;
        // Rename…'s reason is the same text: the one under Delete….
        let reason = texts
            .iter()
            .filter(|(t, r)| t == PROTECTED && r.top() >= delete.bottom() - 1.0)
            .map(|(_, r)| *r)
            .next()
            .expect("the reason is drawn");
        assert!(
            reason.top() >= delete.bottom() - 1.0 && reason.top() < delete.bottom() + 30.0,
            "under Delete…: {reason:?} {delete:?}"
        );
        // An unusable name says so on Open in viewer.
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        let mut odd = entry("x", FileKind::File, Some(1), "2026-12-15 10:02");
        odd.exact = false;
        v.set_listing(
            "/sdcard",
            DirListing {
                entries: vec![odd],
                truncated: false,
                hidden: 0,
            },
        );
        let ctx = settled(&mut v);
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        assert_eq!(
            item(&v, "Open in viewer").reason,
            Some(super::super::UNUSABLE_NAME)
        );
        // A busy item says so on Rename…; the folder menu waits for a folder.
        let mut v = shown_view(&["a"]);
        let mut busy = Busy::default();
        busy.start("file-op:/sdcard/a".into());
        let ctx = settled(&mut v);
        let at = row_at(&v, 1);
        let [press, release] = crate::panels::table::testing::right_click_at(at);
        for events in [press, release, vec![]] {
            drawn_pass(&ctx, &mut v, 700.0, DeviceKind::Research, &busy, events);
        }
        assert!(
            item(&v, "Rename…")
                .reason
                .is_some_and(|r| r.contains("Working"))
        );
    }

    #[test]
    fn properties_opens_the_window_for_a_file_a_folder_a_link_and_the_folder_on_show() {
        // (row, expected path, expected kind)
        for (row, path, _kind) in [
            (4, "/sdcard/b.txt", FileKind::File),
            (1, "/sdcard/alpha", FileKind::Dir),
            (5, "/sdcard/link", FileKind::Symlink),
        ] {
            let mut v = mixed_view();
            let ctx = settled(&mut v);
            let at = row_at(&v, row);
            right_click(&ctx, &mut v, at);
            assert!(item(&v, "Properties").enabled, "{path}");
            let (out, _) = click_item(&ctx, &mut v, "Properties");
            assert!(
                out.iter().any(|c| matches!(c, Command::Tool {
                    cmd: ToolCommand::FileProperties { path: p, hashes: false, totals: false, .. }, ..
                } if p == path)),
                "{path}: {out:?}"
            );
            assert!(v.viewer.is_none(), "the viewer isn't opened");
            let w = v.props_window.as_ref().expect("the window");
            assert_eq!(w.path, path);
        }
        // The folder menu: the folder on show.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(0, Modifiers::NONE);
        pass(&ctx, &mut v, key_with(Key::Menu, Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        assert!(item(&v, "Properties").enabled);
        let (out, _) = click_item(&ctx, &mut v, "Properties");
        assert!(
            out.iter().any(|c| matches!(c, Command::Tool {
                cmd: ToolCommand::FileProperties { path: p, .. }, ..
            } if p == "/sdcard")),
            "{out:?}"
        );
    }

    #[test]
    fn search_in_this_file_has_its_own_reason() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing(
            "/sdcard",
            DirListing {
                entries: vec![entry("fifo", FileKind::Other, None, "2026-12-15 10:02")],
                truncated: false,
                hidden: 0,
            },
        );
        let ctx = settled(&mut v);
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        assert_eq!(
            item(&v, "Search in this file…").reason,
            Some(SEARCH_FILES_ONLY)
        );
        assert_eq!(item(&v, "Compare with…").reason, Some(FILES_ONLY));
    }

    #[test]
    fn multi_select_disables_single_item_entries() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // a.log (3) and b.txt (4).
        v.nav.click(3, Modifiers::NONE);
        v.nav.click(4, Modifiers::COMMAND);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        assert_eq!(chosen(&v), ["a.log", "b.txt"], "the selection is kept");
        for single in [
            "Open in viewer",
            "Open as hex",
            "Properties",
            "Copy path",
            "Rename…",
            "Compare with…",
            "Search in this file…",
        ] {
            assert_eq!(item(&v, single).reason, Some(SELECT_ONE), "{single}");
        }
        assert!(item(&v, "Download…").enabled && item(&v, "Delete…").enabled);
        let texts = texts_of(&ctx, &mut v);
        assert!(texts.iter().any(|(t, _)| t == SELECT_ONE), "drawn");
        click_item(&ctx, &mut v, "Delete…");
        assert_eq!(
            v.confirm_delete,
            Some(vec![
                ("a.log".to_owned(), FileKind::File),
                ("b.txt".to_owned(), FileKind::File)
            ])
        );
    }

    #[test]
    fn download_one_file_uses_file_picker_many_use_folder_picker() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        let (_, pick) = click_item(&ctx, &mut v, "Download…");
        assert_eq!(
            pick,
            Some(Pick::Download {
                items: vec![DownloadItem {
                    path: "/sdcard/b.txt".into(),
                    folder: false
                }],
                single: true
            })
        );
        // A folder and a file: the folder picker.
        v.nav.click(1, Modifiers::NONE);
        v.nav.click(4, Modifiers::COMMAND);
        pass(&ctx, &mut v, vec![]);
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        let (_, pick) = click_item(&ctx, &mut v, "Download…");
        assert_eq!(
            pick,
            Some(Pick::Download {
                items: vec![
                    DownloadItem {
                        path: "/sdcard/alpha".into(),
                        folder: true
                    },
                    DownloadItem {
                        path: "/sdcard/b.txt".into(),
                        folder: false
                    }
                ],
                single: false
            })
        );
        // One folder alone: the folder picker too.
        v.nav.click(1, Modifiers::NONE);
        pass(&ctx, &mut v, vec![]);
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        let (_, pick) = click_item(&ctx, &mut v, "Download…");
        assert!(
            matches!(&pick, Some(Pick::Download { single: false, items }) if items.len() == 1),
            "{pick:?}"
        );
        // One download at a time.
        let mut busy = Busy::default();
        busy.start(aemu_core::keys::download());
        let at = row_at(&v, 4);
        let [press, release] = crate::panels::table::testing::right_click_at(at);
        for events in [vec![], press, release, vec![]] {
            drawn_pass(&ctx, &mut v, 700.0, DeviceKind::Research, &busy, events);
        }
        assert_eq!(item(&v, "Download…").reason, Some(DOWNLOADING));
    }

    #[test]
    fn menu_cut_copy_and_paste_mark_and_ask() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // Paste waits for marks, and says so.
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        assert_eq!(
            item(&v, "Paste").reason,
            Some(super::super::clipboard::MARK_FIRST)
        );
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        // Copy of b.txt (row 4) from its menu.
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        assert!(item(&v, "Cut").enabled && item(&v, "Copy").enabled);
        click_item(&ctx, &mut v, "Copy");
        // (The note saying so moves the rows down a line.)
        pass(&ctx, &mut v, vec![]);
        // Paste on the alpha row (row 1) asks about that folder.
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        let (out, _) = click_item(&ctx, &mut v, "Paste");
        assert!(
            tools_of(&out).iter().any(|c| matches!(
                c,
                ToolCommand::PastePlan { items, dest, mode: aemu_core::PasteMode::Copy }
                    if dest == "/sdcard/alpha" && items == &["/sdcard/b.txt".to_owned()]
            )),
            "{out:?}"
        );
        // The folder menu's Paste is into the folder on show; a paste
        // running there turns it off.
        let mut busy = Busy::default();
        busy.start(aemu_core::keys::paste("/sdcard"));
        let table = v.last_table.as_ref().expect("table").rect;
        let below = egui::pos2(table.center().x, table.bottom() - 20.0);
        let [press, release] = crate::panels::table::testing::right_click_at(below);
        for events in [vec![], press, release, vec![]] {
            drawn_pass(&ctx, &mut v, 700.0, DeviceKind::Research, &busy, events);
        }
        assert_eq!(
            item(&v, "Paste").reason,
            Some(super::super::clipboard::PASTING)
        );
    }

    #[test]
    fn upload_into_folder_row_targets_it() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        let (_, pick) = click_item(&ctx, &mut v, "Upload…");
        assert_eq!(
            pick,
            Some(Pick::Push {
                remote_dir: "/sdcard/alpha".into()
            })
        );
        // The folder menu uploads into the folder on show.
        click_text(&ctx, &mut v, "⋯");
        pass(&ctx, &mut v, vec![]);
        let (_, pick) = click_item(&ctx, &mut v, "Upload…");
        assert_eq!(
            pick,
            Some(Pick::Push {
                remote_dir: "/sdcard".into()
            })
        );
        // Nothing says Pull any more.
        let texts = texts_of(&ctx, &mut v);
        assert!(texts.iter().all(|(t, _)| t != "Pull" && t != "Save to Mac"));
    }

    #[test]
    fn new_file_inline_name_sends_new_file() {
        let mut v = shown_view(&["a"]);
        let ctx = settled(&mut v);
        click_text(&ctx, &mut v, "⋯");
        pass(&ctx, &mut v, vec![]);
        let (out, _) = click_item(&ctx, &mut v, "New file…");
        assert!(tools_of(&out).is_empty(), "only the name row opens");
        assert!(v.new_item.is_some());
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![egui::Event::Text("notes.txt".into())]);
        let out = pass(&ctx, &mut v, key_with(Key::Enter, Modifiers::NONE));
        assert!(
            matches!(
                tools_of(&out)[..],
                [ToolCommand::FileOp(FileOpRequest::NewFile { parent, name })]
                    if parent == "/sdcard" && name == "notes.txt"
            ),
            "{out:?}"
        );
        assert!(v.new_item.is_none());
        // A folder row's New folder… makes it inside that folder.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        click_item(&ctx, &mut v, "New folder…");
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![egui::Event::Text("sub".into())]);
        let out = pass(&ctx, &mut v, key_with(Key::Enter, Modifiers::NONE));
        assert!(
            matches!(
                tools_of(&out)[..],
                [ToolCommand::FileOp(FileOpRequest::NewFolder { parent, name })]
                    if parent == "/sdcard/alpha" && name == "sub"
            ),
            "{out:?}"
        );
    }

    #[test]
    fn open_as_hex_opens_viewer_in_hex() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        let (out, _) = click_item(&ctx, &mut v, "Open as hex");
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ReadFile { path }] if path == "/sdcard/b.txt"),
            "{out:?}"
        );
        let viewer = v.viewer.as_ref().expect("the viewer");
        assert_eq!(viewer.path(), "/sdcard/b.txt");
        assert_eq!(viewer.opened_as(), OpenAs::Hex);
        // Open in viewer picks the view that fits.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        click_item(&ctx, &mut v, "Open in viewer");
        assert_eq!(v.viewer.as_ref().map(|x| x.opened_as()), Some(OpenAs::Auto));
    }

    /// Compare with… opens the file, then Compare's picker (it asks for
    /// the file's backups) once the file is open.
    #[test]
    fn compare_with_opens_the_viewer_then_its_picker() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        let (out, _) = click_item(&ctx, &mut v, "Compare with…");
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ReadFile { path }] if path == "/sdcard/b.txt"),
            "{out:?}"
        );
        v.viewer_content(crate::panels::viewer::FileContentParts {
            path: "/sdcard/b.txt".into(),
            facts: aemu_core::FileFacts::default(),
            bytes: b"hello\n".to_vec(),
            truncated: false,
            sha256: Some(aemu_core::sha256_hex(b"hello\n")),
        });
        v.viewer.as_mut().expect("viewer").settle();
        let out = pass(&ctx, &mut v, vec![]);
        assert!(
            tools_of(&out)
                .iter()
                .any(|c| matches!(c, ToolCommand::ListBackups { path } if path == "/sdcard/b.txt")),
            "the picker asks for the backups: {out:?}"
        );
        // Asked once.
        let out = pass(&ctx, &mut v, vec![]);
        assert!(
            !tools_of(&out)
                .iter()
                .any(|c| matches!(c, ToolCommand::ListBackups { .. })),
            "{out:?}"
        );
    }

    /// Decision 13: a folder's size is unknown, so Download… says where it
    /// stops before it runs.
    #[test]
    fn download_folder_shows_2_gib_note() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // alpha (1) is a folder.
        let at = row_at(&v, 1);
        right_click(&ctx, &mut v, at);
        let texts = texts_of(&ctx, &mut v);
        let note = texts
            .iter()
            .find(|(t, _)| t == FOLDER_CAP_NOTE)
            .map(|(_, r)| *r)
            .expect("the note is drawn");
        let download = item(&v, "Download…").rect;
        assert!(
            note.top() >= download.bottom() - 1.0 && note.top() < download.bottom() + 30.0,
            "under Download…: {note:?} {download:?}"
        );
        // A file and a folder chosen together: the note too.
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        v.nav.click(1, Modifiers::NONE);
        v.nav.click(4, Modifiers::COMMAND);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        let texts = texts_of(&ctx, &mut v);
        assert!(texts.iter().any(|(t, _)| t == FOLDER_CAP_NOTE));
    }

    #[test]
    fn download_files_only_no_note() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(3, Modifiers::NONE);
        v.nav.click(4, Modifiers::COMMAND);
        let at = row_at(&v, 4);
        right_click(&ctx, &mut v, at);
        assert!(item(&v, "Download…").enabled);
        let texts = texts_of(&ctx, &mut v);
        assert!(
            texts.iter().all(|(t, _)| !t.contains("2 GiB")),
            "no cap note for files"
        );
    }
}
