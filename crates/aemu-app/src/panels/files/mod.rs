//! The Files tab: browse the device's folders, pull a file or folder to the
//! exports folder, push files from the computer. File names and link
//! targets come from the device: plain, truncated labels only.
//!
//! Laid out like a desktop file browser: a toolbar (the breadcrumb path
//! bar, Refresh, the name filter and the "⋯" folder menu), the places
//! beside the list ([`places`]), and a status bar under it ([`status`]).
//! The history is on the keyboard and the mouse's back and forward buttons
//! only.

mod pathbar;
pub mod places;
pub mod status;

use super::database::DbView;
use super::highlights::{self, ListedRow, RowLister, RowSource};
use super::listnav::ListNav;
use super::marks::{TextMarks, append_marked, marked_text};
use super::table::{self, Col, Spec, mono};
use super::viewer::save::{AfterEdits, DEVICE_STOPPED, EditsPrompt, EditsState};
use super::viewer::{BuildSlot, FileContentParts, OpenAs, Viewer};
use super::workspace::PromptChoice;
use super::{Busy, focus_ring};
use crate::model::format_bytes;
use crate::pickers::Pick;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, DeviceKind, DirListing, FileEntry, FileKind, FileOpRequest, HighlightSource,
    Highlighter, JumpTarget, MAX_ITEMS, ToolCommand, protected_path, valid_entry_name,
};
use egui::{
    Align, Button, Id, Key, Label, Layout, Rect, RichText, Sense, Stroke, TextEdit, Ui, UiBuilder,
    pos2, vec2,
};
use std::cmp::Ordering;
use std::sync::Arc;

/// Characters of a name, path or link target shown.
const NAME_LIMIT: usize = 120;
/// Folders whose highlight matches are kept; the one listed least recently
/// goes first.
pub const MAX_FILE_DIRS: usize = 16;
/// Highlight matches kept over every folder (a match can hold a path of
/// 4 096 characters, so this bounds their memory to about 34 MB); the
/// folders listed least recently go first, and one folder keeps at most
/// this many.
pub const MAX_FILE_ENTRIES: usize = 2_000;

/// The Files matches: one list per folder, replaced when it is listed again.
#[derive(Debug, Default)]
pub struct FileRows;

impl RowSource for FileRows {
    const SOURCE: HighlightSource = HighlightSource::Files;
    const MAX_PARTS: usize = MAX_FILE_DIRS;
    const MAX_ENTRIES: usize = MAX_FILE_ENTRIES;
}

/// The cells of an entry of folder `dir` a match is looked for in, as
/// plain text: its name, owner and link target (the name first: it gives
/// the snippet).
fn listed_row(dir: &str, e: &FileEntry) -> ListedRow {
    let mut cells = vec![e.display_name.clone(), e.owner.clone()];
    if e.kind == FileKind::Symlink {
        cells.extend(e.link_target.clone());
    }
    ListedRow {
        cells,
        target: JumpTarget::File {
            dir: dir.to_owned(),
            name: e.name.clone(),
        },
    }
}

/// The columns a folder can be sorted by, in the order the table shows them
/// (the last four only with "Columns" on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileSort {
    #[default]
    Name,
    Size,
    Modified,
    Mode,
    Owner,
    Group,
    Label,
}

impl FileSort {
    pub const ALL: [FileSort; 7] = [
        FileSort::Name,
        FileSort::Size,
        FileSort::Modified,
        FileSort::Mode,
        FileSort::Owner,
        FileSort::Group,
        FileSort::Label,
    ];

    fn column(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
}

/// The table's columns (in [`FileSort::ALL`] order); the first three always
/// show.
/// In a narrow panel the SELinux label goes first, then Group, Owner and
/// Mode (then Modified and Size).
pub const COLUMNS: [Col<'static>; 7] = [
    Col::fill("Name"),
    Col::new("Size", 70.0).numeric().priority(1),
    Col::new("Modified", 124.0).priority(2),
    Col::new("Mode", 92.0).priority(3),
    Col::new("Owner", 76.0).priority(4),
    Col::new("Group", 76.0).priority(5),
    Col::new("SELinux label", 140.0)
        .hover("The item's SELinux context.")
        .priority(6),
];

/// The columns on show.
fn columns(all: bool) -> &'static [Col<'static>] {
    if all { &COLUMNS } else { &COLUMNS[..3] }
}
/// Most characters of a new name typed into a rename or new-folder field.
const NAME_FIELD_LIMIT: usize = 255;
/// Shown under a rename or new-folder field that holds a name the device
/// can't take.
/// Said when a rename field was filled with the plain form of the name.
const PLAIN_NAME_NOTE: &str =
    "Characters that don't show were left out of the name; a new name can't hold them.";
const BAD_NAME: &str = "Use a name without / or control characters, up to 255 bytes.";
/// The hover text of a disabled Delete or Rename on a protected path.
const PROTECTED: &str = "Outside app and user storage — use the Shell tab for system files";
/// Most characters of a path typed into the path field.
const PATH_LIMIT: usize = 4096;
/// Most characters of the name filter.
const FILTER_LIMIT: usize = 255;
/// Shown under the header on Play Store devices.
pub const PLAY_STORE_NOTE: &str = "No root on Play Store devices: some folders can't be read.";
/// The ⌘ keys (without Shift) the browser uses itself while it shows and
/// no text field has the keyboard (plan decision 6): ⌘L edits the path and
/// ⌘R reads the folder again; elsewhere they are Library and Rotate.
pub const BROWSER_KEYS: &[Key] = &[Key::L, Key::R];
/// The panel width from which the places are a sidebar (a row above the
/// list in a narrower one).
const SIDEBAR_FROM: f32 = 560.0;
/// The sidebar's width.
const SIDEBAR_WIDTH: f32 = 150.0;
/// The panel width from which the toolbar is one line.
const ONE_LINE_FROM: f32 = 460.0;
/// The name filter's width on a one-line toolbar.
const FILTER_WIDTH: f32 = 140.0;
/// Why a folder action waits.
const OPEN_A_FOLDER: &str = "Open a folder first.";

/// The id of the path field of device `device`'s Files tab.
pub fn path_id(device: &str) -> Id {
    Id::unique(("files-path", device))
}

/// The id of the name filter of device `device`'s Files tab.
pub fn filter_id(device: &str) -> Id {
    Id::unique(("files-filter", device))
}

/// Whether `entry` shows under the name filter `lower` (already lower
/// case): a case-insensitive part of its shown name (plan decision 16).
/// ".." always shows.
pub fn name_shown(lower: &str, entry: &FileEntry) -> bool {
    lower.is_empty() || entry.name == ".." || entry.display_name.to_lowercase().contains(lower)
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
/// The labels are plain text (device names may hold invisible or bidi
/// characters); the paths stay exact.
pub fn crumbs(path: &str) -> Vec<(String, String)> {
    let mut out = vec![("/".to_string(), "/".to_string())];
    let mut so_far = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        so_far.push('/');
        so_far.push_str(part);
        out.push((aemu_core::sanitize_line(part, false), so_far.clone()));
    }
    out
}

/// The line shown while the folder `path` opens (plain text).
fn opening_text(path: &str) -> String {
    format!(
        "Opening {}…",
        truncate(&aemu_core::sanitize_line(path, false), 60)
    )
}

/// Whether Copy path may put `name` of `folder` on the clipboard: only a
/// path that is already plain text (what is copied is what is shown).
fn copy_path_allowed(folder: &str, entry: &FileEntry) -> bool {
    let path = join(folder, &entry.name);
    is_usable(entry) && aemu_core::sanitize_line(&path, false) == path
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

/// A database copy being waited for.
#[derive(Debug)]
struct DbWait {
    remote: String,
    /// The tab has been drawn since the copy was asked for, so its action is
    /// in the busy set unless it already ended.
    armed: bool,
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
    /// An item (a name in the folder on show, and its kind) waiting for the
    /// user to confirm its deletion.
    pub confirm_delete: Option<(String, FileKind)>,
    /// Where the item to delete really is, once the device has said: the
    /// confirmation names it when it is reached through a link.
    resolved: Option<(String, String)>,
    /// The item being renamed in its row.
    rename: Option<NameEdit>,
    /// The name being typed for a new folder in the folder on show.
    new_folder: Option<NameEdit>,
    /// Show the mode, owner, group and SELinux label columns.
    pub show_columns: bool,
    /// The column the folder is sorted by (folders always come first).
    pub sort: FileSort,
    pub descending: bool,
    /// The entries of `listing` in the order shown (indices into it); the
    /// selection (`nav.selected`) is a position in this order.
    order: Vec<usize>,
    /// Lets one viewer build run at a time.
    builds: BuildSlot,
    /// Another folder arrived: the table starts at its top.
    scroll_top: bool,
    /// The entry to select when this folder arrives (`go_select`).
    select_on_arrival: Option<(String, String)>,
    /// A folder to read again once a change in it worked.
    refresh: Option<String>,
    /// Folders visited before and after the one on show.
    back: Vec<String>,
    forward: Vec<String>,
    /// How the folder being asked for is reached.
    how: Move,
    /// The list's keyboard use and selected row.
    pub nav: ListNav,
    /// The Find section (opened from the folder menu): files changed
    /// lately and the secret search.
    pub find: super::find::FindView,
    /// The file on show instead of the list.
    pub viewer: Option<Viewer>,
    /// The file marked for Compare (its full path): the left side.
    compare_mark: Option<String>,
    /// The highlight words the viewer marks.
    hl: Option<Arc<Highlighter>>,
    /// The database on show instead of the viewer.
    pub database: Option<DbView>,
    /// The database whose copy is awaited.
    db_wait: Option<DbWait>,
    /// Copies that came for nobody: closed at the next pass.
    db_forget: Vec<std::path::PathBuf>,
    /// The folder `listing` is of.
    shown: String,
    /// The path field's text.
    edit: String,
    /// The exact path `edit` was made from (`edit` shows its plain form).
    edit_raw: String,
    /// Why the path field's text was not taken (until the next folder opens).
    path_refused: Option<&'static str>,
    /// The path bar shows the path field instead of the breadcrumb.
    path_editing: bool,
    /// The path field takes the keyboard (and its text is selected) at the
    /// next pass.
    focus_path: bool,
    /// The name filter's text (cleared when another folder shows).
    pub filter: String,
    /// Where the breadcrumb's empty end was drawn (tests click it).
    #[cfg(test)]
    pub path_end: Option<egui::Rect>,
    /// The first folder has been asked for.
    started: bool,
    /// The folder on show is to be asked for again at the next pass.
    reload_pending: bool,
    /// The folder kept from the last run, tried when the tab first opens.
    restored: Option<String>,
    /// The first listing asked for is the kept folder: a failure falls
    /// back to the start folder without a notice.
    trying_restored: bool,
    /// The table of the last pass (tests look at it).
    #[cfg(test)]
    pub last_table: Option<table::TableOut>,
    /// Where the action bar's buttons were drawn (tests click them).
    #[cfg(test)]
    pub bar: Vec<(&'static str, egui::Rect)>,
    /// The bar's line of what the table leaves out (tests read it).
    #[cfg(test)]
    pub bar_detail: Option<String>,
    /// The folders' highlight matches, each made again when it is listed.
    pub rows_hl: RowLister<String, FileRows>,
    /// The marks of the names, owners and link targets drawn.
    marks: TextMarks,
    /// What a jump found when its folder arrived (its file was gone);
    /// shown until another folder is asked for.
    pub arrival_note: Option<&'static str>,
    /// The prompt before something closes the viewer's unsaved edits; the
    /// device window draws it (and asks it before closing).
    pub edits_prompt: Option<EditsPrompt>,
    /// The device's name and kind (the viewer's Save dialogs name it).
    pub device_name: String,
    device_kind: Option<DeviceKind>,
}

impl FilesView {
    /// The choices kept for the device (see `aemu_core::ui_state`): the
    /// folder on show (or the kept one, before the tab first opens).
    pub fn ui_state(&self) -> aemu_core::FilesUi {
        let path = if self.shown.is_empty() {
            self.restored.clone()
        } else {
            Some(self.shown.clone())
        };
        aemu_core::FilesUi {
            path,
            sort: Some(format!("{:?}", self.sort)),
            descending: Some(self.descending),
            show_columns: Some(self.show_columns),
            search: None,
            columns: None,
        }
    }

    /// Takes back the kept choices (the window opens). The folder is only
    /// remembered here: it is checked when the tab first opens, and if the
    /// device can't list it the tab quietly starts in its usual folder.
    pub fn restore_ui(&mut self, s: &aemu_core::FilesUi) {
        self.restored = s.path.clone().filter(|p| restorable_path(p));
        if let Some(sort) = super::named(&FileSort::ALL, s.sort.as_deref()) {
            self.sort = sort;
        }
        if let Some(d) = s.descending {
            self.descending = d;
        }
        if let Some(c) = s.show_columns {
            self.show_columns = c;
        }
    }

    /// Asks for the folder `path` and makes it the one on show.
    pub fn go(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
        self.how = Move::New;
        self.ask(id, path, out);
    }

    /// Asks for the folder `dir` and selects its entry `name` when it
    /// arrives (a jump to a match); when the entry is gone the folder still
    /// opens, and says so.
    pub fn reveal_after_listing(
        &mut self,
        id: &str,
        dir: String,
        name: String,
        out: &mut Vec<Command>,
    ) {
        self.go_select(id, dir, name, out);
    }

    /// The highlight words to mark and list with.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.rows_hl.set_highlighter(hl);
        self.hl = Some(Arc::clone(hl));
    }

    /// Asks for the folder `path` and selects its entry `name` when it
    /// arrives (another process's executable, from the Processes tab).
    pub fn go_select(&mut self, id: &str, path: String, name: String, out: &mut Vec<Command>) {
        self.go(id, path.clone(), out);
        self.select_on_arrival = Some((path, name));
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

    /// The path to open when Enter is pressed in the field. The field shows
    /// the plain form of the path; unchanged, it opens the exact path, and a
    /// changed one is only taken when the exact path shows as it is.
    /// The path field's text was edited: an earlier refusal no longer applies.
    fn edit_changed(&mut self) {
        self.path_refused = None;
    }

    fn submitted_path(&self) -> Result<String, &'static str> {
        if self.edit == aemu_core::sanitize_line(&self.edit_raw, false) {
            Ok(self.edit_raw.clone())
        } else {
            editable_path(&self.edit_raw).map(|_| self.edit.clone())
        }
    }

    /// Puts `path` in the path field: its plain form is shown, the exact one
    /// kept.
    fn set_edit(&mut self, path: &str) {
        self.edit = aemu_core::sanitize_line(path, false);
        self.edit_raw = path.to_owned();
    }

    fn ask(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
        self.select_on_arrival = None;
        self.arrival_note = None;
        self.set_edit(&path);
        self.path_refused = None;
        self.path_editing = false;
        self.path.clone_from(&path);
        self.loading = true;
        self.started = true;
        self.confirm_pull = None;
        self.confirm_delete = None;
        self.rename = None;
        self.new_folder = None;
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
        // The same folder read again keeps its selected entry (by name).
        let keep = (self.shown == path)
            .then(|| self.selected_entry().map(|e| e.name.clone()))
            .flatten();
        // Rows are chosen again in the new order (by name below).
        self.nav.restore(Default::default(), None, None);
        if self.shown != path {
            // Another folder: the name filter starts empty.
            self.filter.clear();
        }
        self.scroll_top |= self.shown != path;
        self.shown = path.to_string();
        self.rows_hl.refresh(
            path.to_owned(),
            listing
                .entries
                .iter()
                .map(|e| listed_row(path, e))
                .collect(),
        );
        self.listing = Some(listing);
        self.loading = false;
        self.resort();
        if let Some(name) = keep {
            let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
            self.nav.selected = self
                .order
                .iter()
                .position(|&i| entries.get(i).is_some_and(|e| e.name == name));
        }
        if let Some((_, name)) = self
            .select_on_arrival
            .take_if(|(folder, _)| folder.as_str() == path)
        {
            let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
            let row = self
                .order
                .iter()
                .position(|&i| entries.get(i).is_some_and(|e| e.name == name));
            if row.is_some() {
                self.nav.restore(row.into_iter().collect(), row, row);
                self.nav.reveal = true;
                self.scroll_top = false;
            } else {
                self.arrival_note = Some(highlights::FILE_GONE);
            }
        }
    }

    /// Puts the entries that pass the name filter in the order of the sort;
    /// the chosen entries stay chosen (those the filter hides are dropped).
    fn resort(&mut self) {
        let index = |r: Option<usize>| r.and_then(|r| self.order.get(r).copied());
        let selected = index(self.nav.selected);
        let anchor = index(self.nav.anchor());
        let chosen: Vec<usize> = self
            .nav
            .selection()
            .iter()
            .filter_map(|&r| self.order.get(r).copied())
            .collect();
        let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
        let lower = self.filter.to_lowercase();
        let mut order: Vec<usize> = (0..entries.len())
            .filter(|&i| name_shown(&lower, &entries[i]))
            .collect();
        order.sort_by(|&a, &b| {
            compare_entries(&entries[a], &entries[b], self.sort, self.descending)
        });
        let row = |i: usize| order.iter().position(|&o| o == i);
        let selection = chosen.into_iter().filter_map(row).collect();
        let selected = selected.and_then(row);
        let anchor = anchor.and_then(row);
        self.nav.restore(selection, selected, anchor);
        self.order = order;
    }

    /// Sets the name filter (the field's text) and shows what passes it.
    pub fn set_filter(&mut self, text: &str) {
        self.filter = text.chars().take(FILTER_LIMIT).collect();
        self.resort();
    }

    /// The entries chosen in the list (one after a plain click).
    pub fn chosen_entries(&self) -> Vec<&FileEntry> {
        let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
        (0..self.order.len())
            .filter(|&r| self.nav.is_selected(r))
            .filter_map(|r| self.order.get(r).and_then(|&i| entries.get(i)))
            .collect()
    }

    /// The status bar's parts for the folder on show on `device`.
    pub fn status_parts(&self, device: DeviceKind) -> Vec<String> {
        let folder = if self.shown.is_empty() {
            &self.path
        } else {
            &self.shown
        };
        match &self.listing {
            Some(l) => status::parts(
                self.order.len(),
                l.entries.len(),
                &self.chosen_entries(),
                device,
                folder,
            ),
            None => vec![status::access_text(device, folder)],
        }
    }

    /// Whether the folder list shows (not the viewer or the database).
    pub fn browser_shows(&self) -> bool {
        self.viewer.is_none() && self.database.is_none() && self.db_wait.is_none()
    }

    /// The index in `listing` of the selected entry.
    fn selected_index(&self) -> Option<usize> {
        self.nav.selected.and_then(|r| self.order.get(r).copied())
    }

    /// The selected entry.
    pub fn selected_entry(&self) -> Option<&FileEntry> {
        let i = self.selected_index()?;
        self.listing.as_ref()?.entries.get(i)
    }

    /// The names of the entries in the order shown.
    #[cfg(test)]
    pub fn shown_names(&self) -> Vec<&str> {
        let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
        self.order
            .iter()
            .map(|&i| entries[i].name.as_str())
            .collect()
    }

    /// A click on a column's title: sorts by it, or turns the order round
    /// when it already does.
    pub fn click_column(&mut self, sort: FileSort) {
        if self.sort == sort {
            self.descending = !self.descending;
        } else {
            self.sort = sort;
            self.descending = false;
        }
        self.resort();
    }

    /// Asking for `path` failed (`ToolUpdate::FilesFailed`): stop waiting and
    /// go back to the folder on show. Returns whether it was the folder asked
    /// for last (else the failure is out of date and nothing is shown).
    pub fn list_failed(&mut self, path: &str) -> bool {
        if path != self.path {
            return false;
        }
        if std::mem::take(&mut self.trying_restored) && self.listing.is_none() {
            // The kept folder is gone (or needs root now): start as usual.
            self.loading = false;
            self.started = false;
            return false;
        }
        self.loading = false;
        self.how = Move::New;
        if self.listing.is_some() {
            self.path.clone_from(&self.shown);
            let shown = self.shown.clone();
            self.set_edit(&shown);
        }
        true
    }

    /// The device said where `path` really is.
    pub fn item_resolved(&mut self, path: &str, resolved: &str) {
        self.resolved = Some((path.to_owned(), resolved.to_owned()));
    }

    /// A delete, rename or new folder worked in `parent`: the folder is read
    /// again if it is the one on show.
    pub fn op_done(&mut self, parent: &str) {
        self.refresh = Some(parent.to_owned());
    }

    /// Acts on a row's button or menu item. Deleting only asks; the command
    /// goes out when the user confirms.
    fn apply(&mut self, id: &str, action: RowAction, out: &mut Vec<Command>) {
        match action {
            RowAction::Open(name) => {
                let path = join(&self.shown, &name);
                self.go(id, path, out);
            }
            RowAction::View(name) => self.view(id, &name, out),
            RowAction::Pull(name, FileKind::Dir) => self.confirm_pull = Some(name),
            RowAction::Pull(name, _) => out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::Pull(join(&self.shown, &name)),
            }),
            RowAction::Rename(name) => {
                self.confirm_delete = None;
                self.rename = Some(NameEdit::renaming(&name));
            }
            RowAction::Delete(name, kind) => {
                self.rename = None;
                self.resolved = None;
                out.push(Command::Tool {
                    id: id.to_string(),
                    cmd: ToolCommand::ResolveItem(join(&self.shown, &name)),
                });
                self.confirm_delete = Some((name, kind));
            }
            RowAction::RenameTo(new_name) => {
                if let Some(edit) = self.rename.take() {
                    out.push(Command::Tool {
                        id: id.to_string(),
                        cmd: ToolCommand::FileOp(FileOpRequest::Rename {
                            path: join(&self.shown, &edit.name),
                            new_name,
                        }),
                    });
                }
            }
            RowAction::CopyPath(_) => {}
            RowAction::MarkCompare(name) => {
                self.compare_mark = Some(join(&self.shown, &name));
            }
            RowAction::CompareMarked(name) => {
                if let Some(left) = self.compare_mark.take() {
                    self.compare_files(id, left, join(&self.shown, &name), out);
                }
            }
        }
    }

    /// Opens `left` in the viewer, compared with the file `right` on the
    /// same device (after asking about unsaved edits there are none to ask
    /// about: the list shows).
    pub fn compare_files(&mut self, id: &str, left: String, right: String, out: &mut Vec<Command>) {
        let mut v = Viewer::open_comparing(id, left, right, &self.builds, out);
        v.set_device(
            &self.device_name,
            self.device_kind.unwrap_or(DeviceKind::Research),
        );
        self.viewer = Some(v);
    }

    /// Opens the file `name` of the folder on show in the viewer (after
    /// asking about unsaved edits).
    pub fn view(&mut self, id: &str, name: &str, out: &mut Vec<Command>) {
        let path = join(&self.shown, name);
        self.open_asking(id, path, out);
    }

    /// Opens `path` in the viewer, unless the open one has unsaved edits:
    /// then the prompt asks first, and opens it after.
    fn open_asking(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
        if !self.ask_edits(AfterEdits::Open(path.clone())) {
            self.open_viewer(id, path, out);
        }
    }

    /// Opens `path` in the viewer at once.
    fn open_viewer(&mut self, id: &str, path: String, out: &mut Vec<Command>) {
        let mut v = Viewer::open(id, path, OpenAs::Auto, None, &self.builds, out);
        v.set_device(
            &self.device_name,
            self.device_kind.unwrap_or(DeviceKind::Research),
        );
        self.viewer = Some(v);
    }

    /// The name of the viewer's file when it has unsaved edits.
    pub fn unsaved_edit(&self) -> Option<String> {
        self.viewer.as_ref()?.unsaved_name()
    }

    fn edits_prompt_for(&self, then: AfterEdits) -> Option<EditsPrompt> {
        self.viewer.as_ref()?.edits_prompt(then)
    }

    /// Asks about the viewer's unsaved edits before `then`: whether it
    /// asks (or already does, for something else), so `then` waits.
    pub fn ask_edits(&mut self, then: AfterEdits) -> bool {
        if self.edits_prompt.is_some() {
            return true;
        }
        self.edits_prompt = self.edits_prompt_for(then);
        self.edits_prompt.is_some()
    }

    /// Back in the viewer: it closes, after asking about unsaved edits.
    pub fn close_viewer(&mut self) {
        if !self.ask_edits(AfterEdits::CloseFile) {
            self.viewer = None;
        }
    }

    /// A choice in the unsaved-edit prompt. Save sends the save (the
    /// prompt names the file and the device) and waits for it; Discard
    /// drops the edits and goes on; Cancel calls it off. Closing or
    /// opening a file is done here; what is left for the window is
    /// returned.
    pub fn edits_choice(
        &mut self,
        id: &str,
        choice: PromptChoice,
        out: &mut Vec<Command>,
    ) -> Option<AfterEdits> {
        let prompt = self.edits_prompt.as_mut()?;
        match choice {
            PromptChoice::Save => {
                if prompt.state != EditsState::Asking {
                    return None;
                }
                match self.viewer.as_mut().map(|v| v.save_now(false, out)) {
                    Some(Ok(request)) => prompt.state = EditsState::Saving(request),
                    Some(Err(reason)) => prompt.blocked = Some(reason),
                    None => {
                        let then = self.edits_prompt.take()?.then;
                        return self.after_edits(id, then, out);
                    }
                }
                None
            }
            PromptChoice::Discard => {
                let then = self.edits_prompt.take()?.then;
                self.viewer = None;
                self.after_edits(id, then, out)
            }
            PromptChoice::Cancel => {
                self.edits_prompt = None;
                None
            }
        }
    }

    /// The prompt's Save ended clean: what was waiting goes on (closing or
    /// opening a file here; the rest is returned for the window).
    pub fn take_edits_done(&mut self, id: &str, out: &mut Vec<Command>) -> Option<AfterEdits> {
        if self.edits_prompt.as_ref()?.state != EditsState::Saved {
            return None;
        }
        let then = self.edits_prompt.take()?.then;
        self.after_edits(id, then, out)
    }

    fn after_edits(
        &mut self,
        id: &str,
        then: AfterEdits,
        out: &mut Vec<Command>,
    ) -> Option<AfterEdits> {
        match then {
            AfterEdits::CloseFile => {
                self.viewer = None;
                None
            }
            AfterEdits::Open(path) => {
                self.open_viewer(id, path, out);
                None
            }
            other => Some(other),
        }
    }

    /// An answer to a save, a restore or a backups list: the viewer takes
    /// its own, and the unsaved-edit prompt waiting for that save goes on
    /// (saved) or is called off (the viewer shows why).
    pub fn save_update(&mut self, update: &aemu_core::ToolUpdate) {
        use aemu_core::ToolUpdate as U;
        let Some(v) = self.viewer.as_mut() else {
            return;
        };
        let (request, ok) = match update {
            U::FileSaved {
                path,
                request,
                sha256,
                pruned,
                ..
            } => {
                if !v.saved(path, *request, sha256) {
                    return;
                }
                v.pruned(*pruned);
                (*request, true)
            }
            U::SaveConflict { path, request } => {
                if !v.conflict(path, *request) {
                    return;
                }
                (*request, false)
            }
            U::SaveFailed {
                path,
                request,
                error,
                touched,
            } => {
                if !v.save_failed(path, *request, error, *touched) {
                    return;
                }
                (*request, false)
            }
            U::Backups { path, list } => {
                v.backups(path, list.clone());
                return;
            }
            _ => return,
        };
        if self
            .edits_prompt
            .as_ref()
            .is_some_and(|p| p.state == EditsState::Saving(request))
        {
            if ok {
                if let Some(p) = self.edits_prompt.as_mut() {
                    p.state = EditsState::Saved;
                }
            } else {
                self.edits_prompt = None;
            }
        }
    }

    /// The facts and first bytes of a file arrived for the viewer (one
    /// for another file changes nothing).
    pub fn viewer_content(&mut self, parts: FileContentParts) {
        if let Some(v) = self.viewer.as_mut() {
            v.content(parts);
        }
    }

    /// The bytes of a backup arrived for the viewer's Compare.
    pub fn viewer_backup_content(&mut self, path: &str, id: &aemu_core::BackupId, bytes: Vec<u8>) {
        if let Some(v) = self.viewer.as_mut() {
            v.backup_content(path, id, bytes);
        }
    }

    /// Reading a backup for the viewer's Compare failed.
    pub fn viewer_backup_failed(&mut self, path: &str, id: &aemu_core::BackupId, reason: &str) {
        if let Some(v) = self.viewer.as_mut() {
            v.backup_read_failed(path, id, reason);
        }
    }

    /// Pages of `path` arrived for the paged viewer.
    pub fn viewer_pages(&mut self, path: &str, first: u64, bytes: Vec<u8>, total: u64) {
        if let Some(v) = self.viewer.as_mut()
            && v.path() == path
        {
            v.pages(first, bytes, total);
        }
    }

    /// Matches of a `SearchFiles` request (the viewer takes only its own).
    pub fn viewer_search(
        &mut self,
        request: u64,
        matches: &[aemu_core::FileMatch],
        done: Option<&aemu_core::SearchStats>,
    ) {
        if let Some(v) = self.viewer.as_mut() {
            v.search_update(request, matches, done);
        }
    }

    /// Strings of a `FileStrings` request (the viewer takes only its own).
    pub fn viewer_strings(
        &mut self,
        request: u64,
        runs: Vec<aemu_core::StringRun>,
        done: bool,
        more: bool,
        stopped: Option<&'static str>,
    ) {
        if let Some(v) = self.viewer.as_mut() {
            v.strings_update(request, runs, done, more, stopped);
        }
    }

    /// A file's properties (the viewer takes the hashes it asked for).
    pub fn viewer_properties(&mut self, props: &aemu_core::FileProperties) {
        if let Some(v) = self.viewer.as_mut() {
            v.properties(props);
        }
    }

    /// Reading the properties of `path` failed.
    pub fn viewer_properties_failed(&mut self, path: &str, reason: &str) {
        if let Some(v) = self.viewer.as_mut() {
            v.properties_failed(path, reason);
        }
    }

    /// Opens the file at the full device path `path` (a find result) in the
    /// viewer (after asking about unsaved edits).
    pub fn open_found(&mut self, id: &str, path: &str, out: &mut Vec<Command>) {
        self.open_asking(id, path.to_owned(), out);
    }

    /// Reading `path` failed: the viewer waiting for it stops waiting, and
    /// pages on their way show the failure.
    pub fn viewer_failed(&mut self, path: &str, reason: &str) {
        if let Some(v) = self.viewer.as_mut() {
            v.read_failed(path, reason);
        }
    }

    /// Asks for a private copy of the database `remote` to open (a database
    /// on show closes first).
    pub fn open_database(&mut self, id: &str, remote: String, out: &mut Vec<Command>) {
        self.close_database(id, out);
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::PullDatabase(remote.clone()),
        });
        self.db_wait = Some(DbWait {
            remote,
            armed: false,
        });
    }

    /// The device file whose copy is awaited.
    pub fn database_waiting(&self) -> Option<&str> {
        self.db_wait.as_ref().map(|w| w.remote.as_str())
    }

    /// The copy of `remote` is at `local`: it opens if it is the one awaited;
    /// any other copy is closed again at the next pass.
    pub fn database_copied(&mut self, remote: &str, local: std::path::PathBuf) {
        if self.database_waiting() == Some(remote) {
            self.db_wait = None;
            self.database = Some(DbView::open(remote.to_owned(), local));
        } else {
            self.db_forget.push(local);
        }
    }

    /// Closes the database on show (its worker stops) and asks the core to
    /// delete its copy.
    pub fn close_database(&mut self, id: &str, out: &mut Vec<Command>) {
        if let Some(db) = self.database.take() {
            let local = db.local.clone();
            drop(db);
            out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::CloseDatabase(local),
            });
        }
    }

    /// The database part of a pass: copies nobody wants are closed, a copy
    /// that is awaited shows a spinner (until it comes, or its action ends
    /// without it), an open database is drawn. Returns whether it drew the
    /// tab.
    fn database_ui(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) -> bool {
        for local in self.db_forget.drain(..) {
            out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::CloseDatabase(local),
            });
        }
        if let Some(wait) = self.db_wait.as_mut() {
            let copying = busy.is(&aemu_core::keys::db_copy(&wait.remote));
            if wait.armed && !copying {
                // It failed or was cancelled (the notice says which).
                self.db_wait = None;
            } else {
                wait.armed = true;
                let mut cancel = false;
                ui.horizontal_wrapped(|ui| {
                    cancel = ui.button("Cancel").clicked();
                    ui.spinner();
                    muted(ui, "Copying the database…");
                });
                if cancel {
                    // A copy that still comes is closed again.
                    self.db_wait = None;
                }
                return true;
            }
        }
        if let Some(db) = self.database.as_mut() {
            if db.ui(ui, id, out) {
                self.close_database(id, out);
            }
            return true;
        }
        false
    }

    /// The device stopped: the folders are gone; the tab starts over (the
    /// sort and the columns stay).
    pub fn device_stopped(&mut self) {
        self.rows_hl.device_stopped();
        // A file with unsaved edits stays open with them (Save off until
        // the device runs again), and so does a question about them.
        let mut viewer = self
            .viewer
            .take()
            .filter(|v| v.is_device_down() || v.is_dirty());
        if let Some(v) = viewer.as_mut() {
            v.set_device_down(true);
        }
        let edits_prompt = if viewer.is_some() {
            self.edits_prompt.take().map(|mut p| {
                if p.state == EditsState::Asking {
                    p.blocked = Some(DEVICE_STOPPED.to_owned());
                }
                p
            })
        } else {
            None
        };
        *self = FilesView {
            viewer,
            edits_prompt,
            sort: self.sort,
            descending: self.descending,
            show_columns: self.show_columns,
            builds: self.builds.clone(),
            rows_hl: std::mem::take(&mut self.rows_hl),
            marks: std::mem::take(&mut self.marks),
            hl: self.hl.take(),
            device_name: std::mem::take(&mut self.device_name),
            device_kind: self.device_kind,
            ..FilesView::default()
        };
    }

    /// The device runs (again): a file kept through a stop can be saved
    /// again (still checked against the hash it was opened with).
    pub fn device_running(&mut self) {
        if let Some(v) = self.viewer.as_mut().filter(|v| v.is_device_down()) {
            v.set_device_down(false);
            if let Some(p) = self.edits_prompt.as_mut()
                && p.blocked.as_deref() == Some(DEVICE_STOPPED)
            {
                p.blocked = v.save_blocked();
            }
        }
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
            match self.restored.take() {
                Some(path) if restorable_path(&path) => {
                    self.trying_restored = true;
                    self.go(id, path, out);
                }
                _ => self.go(id, start_path(device).to_string(), out),
            }
        }
        if std::mem::take(&mut self.reload_pending) {
            let path = self.path.clone();
            self.go(id, path, out);
        }
        if let Some(parent) = self.refresh.take()
            && !self.shown.is_empty()
            && parent.trim_end_matches('/') == self.shown.trim_end_matches('/')
        {
            let path = self.shown.clone();
            self.go(id, path, out);
        }
        if self.database_ui(ui, id, busy, out) {
            return;
        }
        self.device_kind = Some(device);
        if let Some(viewer) = self.viewer.as_mut() {
            let hl = self
                .hl
                .clone()
                .unwrap_or_else(|| Arc::new(Highlighter::empty()));
            viewer.set_device(&self.device_name, device);
            let vo = viewer.ui(ui, id, device, &hl, out);
            if let Some(p) = vo.pick {
                *pick = Some(p);
            }
            if vo.reload {
                // Reload (its own confirm) or a restored backup: the
                // device's file again, the edits dropped.
                let path = viewer.path().to_owned();
                self.open_viewer(id, path, out);
            } else if vo.back {
                self.close_viewer();
            } else if let Some(remote) = vo.database {
                // "Open in Database browser": the browser shows instead of
                // the viewer and Back returns to it.
                self.open_database(id, remote, out);
            }
            return;
        }
        self.browser(ui, id, device, busy, pick, out);
    }

    /// The keys and mouse buttons the browser takes this pass (plan
    /// decision 6). While no text field has the keyboard: ⌘L edits the
    /// path, F5 and ⌘R read the folder again, ⌘[ and ⌘] walk the history;
    /// Alt+Left and Alt+Right too, and Backspace goes up, but only while
    /// the list has the keyboard (else they are the device's keys). The mouse's back and forward
    /// buttons work over the tab. Each key taken is consumed, so it reaches
    /// neither a widget nor the device.
    fn browser_keys(&self, ui: &Ui) -> BrowserKeys {
        let ctx = ui.ctx();
        let mut k = BrowserKeys::default();
        if !ctx.text_edit_focused() {
            let list = self.nav.focused;
            ctx.input_mut(|i| {
                let cmd = egui::Modifiers::COMMAND;
                k.edit_path = i.consume_key(cmd, Key::L);
                k.refresh = i.consume_key(cmd, Key::R);
                k.refresh |= i.consume_key(egui::Modifiers::NONE, Key::F5);
                k.back = i.consume_key(cmd, Key::OpenBracket);
                k.forward = i.consume_key(cmd, Key::CloseBracket);
                if list {
                    k.back |= i.consume_key(egui::Modifiers::ALT, Key::ArrowLeft);
                    k.forward |= i.consume_key(egui::Modifiers::ALT, Key::ArrowRight);
                    k.up = i.consume_key(egui::Modifiers::NONE, Key::Backspace);
                }
            });
        }
        let area = ui.max_rect();
        ctx.input(|i| {
            if i.pointer.interact_pos().is_some_and(|p| area.contains(p)) {
                k.back |= i.pointer.button_pressed(egui::PointerButton::Extra1);
                k.forward |= i.pointer.button_pressed(egui::PointerButton::Extra2);
            }
        });
        k
    }

    /// The folder browser: the toolbar, the places beside the list (above
    /// it in a narrow panel) and the status bar under both.
    fn browser(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        busy: &Busy,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        let keys = self.browser_keys(ui);
        let mut target = None;
        if keys.refresh {
            target = Some(self.path.clone());
        }
        if keys.up && !self.path.trim_end_matches('/').is_empty() {
            target = Some(parent(&self.path));
        }
        if keys.edit_path {
            self.begin_path_edit();
        }
        let (mut back_now, mut forward_now) = (false, false);
        let bar = self.toolbar(ui, id, busy);
        if bar.refresh {
            target = Some(self.path.clone());
        }
        if bar.path.target.is_some() {
            target = bar.path.target;
        }
        if bar.path.refused.is_some() {
            self.path_refused = bar.path.refused;
        }
        match bar.menu {
            Some(FolderAction::NewFolder) => {
                self.confirm_delete = None;
                self.rename = None;
                self.new_folder = Some(NameEdit::default());
            }
            Some(FolderAction::Upload(remote_dir)) => *pick = Some(Pick::Push { remote_dir }),
            Some(FolderAction::Find) => self.find.open = true,
            Some(FolderAction::Back) => back_now = true,
            Some(FolderAction::Forward) => forward_now = true,
            Some(FolderAction::Row(action)) => self.apply(id, action, out),
            None => {}
        }
        if let Some(reason) = self.path_refused {
            muted(ui, reason);
        }
        if let Some(note) = self.arrival_note {
            muted(ui, note);
        }
        if device == DeviceKind::PlayStore {
            muted(ui, PLAY_STORE_NOTE);
        }
        ui.add_space(2.0);
        // The body: the places and the list, the status bar under them.
        let status_height = ui.spacing().interact_size.y;
        let body = ui.available_rect_before_wrap();
        let list_bottom = (body.bottom() - status_height).max(body.top());
        let places = places::places(device, self.app_context.as_deref(), self.app_debuggable);
        let sidebar = body.width() >= SIDEBAR_FROM;
        let mut main_rect = Rect::from_min_max(body.min, pos2(body.right(), list_bottom));
        if sidebar {
            let side_rect =
                Rect::from_min_max(body.min, pos2(body.left() + SIDEBAR_WIDTH, list_bottom));
            let mut side = ui.new_child(
                UiBuilder::new()
                    .max_rect(side_rect)
                    .layout(Layout::top_down(Align::Min)),
            );
            side.set_clip_rect(side_rect.intersect(ui.clip_rect()));
            let shown = self.shown.as_str();
            egui::ScrollArea::vertical()
                .id_salt(("files-places", id))
                .auto_shrink([false, false])
                .show(&mut side, |ui| {
                    if let Some(t) = places::sidebar(ui, &places, shown) {
                        target = Some(t);
                    }
                });
            let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
            ui.painter()
                .vline(side_rect.right() + 6.0, side_rect.y_range(), stroke);
            main_rect.min.x = side_rect.right() + 12.0;
        }
        let mut main = ui.new_child(
            UiBuilder::new()
                .max_rect(main_rect)
                .layout(Layout::top_down(Align::Min)),
        );
        if !sidebar && let Some(t) = places::row(&mut main, &places, &self.shown) {
            target = Some(t);
        }
        if self.find.open {
            let access = super::find::find_access(
                device,
                &self.shown,
                self.app_context.as_deref(),
                self.app_debuggable,
            );
            let folder = self.listing.is_some().then(|| self.shown.clone());
            let found = self
                .find
                .ui(&mut main, id, folder.as_deref(), access, busy, out);
            if let Some(super::find::FindAction::Open(path)) = found {
                self.open_found(id, &path, out);
                ui.allocate_rect(body, Sense::hover());
                return;
            }
            main.add_space(4.0);
        }
        if keys.back || back_now {
            self.go_back(id, out);
        } else if keys.forward || forward_now {
            self.go_forward(id, out);
        } else if let Some(next) = target {
            self.go(id, next, out);
        }
        self.list_ui(&mut main, id, busy, out);
        let status_rect = Rect::from_min_max(pos2(body.left(), list_bottom), body.max);
        let mut status_ui = ui.new_child(
            UiBuilder::new()
                .max_rect(status_rect)
                .layout(Layout::left_to_right(Align::Center)),
        );
        status::bar(&mut status_ui, &self.status_parts(device));
        ui.allocate_rect(body, Sense::hover());
    }

    /// The toolbar: Refresh, the path bar, the name filter and the "⋯"
    /// folder menu, on one line in a wide panel (the path bar on its own
    /// line in a narrow one).
    fn toolbar(&mut self, ui: &mut Ui, id: &str, busy: &Busy) -> ToolbarOut {
        let mut t = ToolbarOut::default();
        let pushing = busy.is(aemu_core::PUSH_KEY);
        let gap = ui.spacing().item_spacing.x;
        let menu_width = 28.0 + gap + if pushing { 22.0 } else { 0.0 };
        if ui.available_width() >= ONE_LINE_FROM {
            ui.horizontal(|ui| {
                t.refresh = ui.button("Refresh").clicked();
                let path_width =
                    (ui.available_width() - FILTER_WIDTH - menu_width - 2.0 * gap).max(80.0);
                t.path = self.path_bar(ui, id, path_width);
                self.filter_field(ui, id, FILTER_WIDTH);
                t.menu = self.folder_menu(ui, busy);
                if pushing {
                    ui.spinner();
                }
            });
        } else {
            let width = ui.available_width();
            t.path = self.path_bar(ui, id, width);
            ui.horizontal(|ui| {
                t.refresh = ui.button("Refresh").clicked();
                let filter_width = (ui.available_width() - menu_width - gap).max(60.0);
                self.filter_field(ui, id, filter_width);
                t.menu = self.folder_menu(ui, busy);
                if pushing {
                    ui.spinner();
                }
            });
        }
        t
    }

    /// The name filter (plan decision 16): the list shows the names that
    /// hold its text, in any case.
    fn filter_field(&mut self, ui: &mut Ui, id: &str, width: f32) {
        let mut text = self.filter.clone();
        let field = ui.add(
            TextEdit::singleline(&mut text)
                .id(filter_id(id))
                .hint_text("Filter names")
                .char_limit(FILTER_LIMIT)
                .desired_width(width),
        );
        if field.changed() {
            self.set_filter(&text);
        }
    }

    /// The "⋯" folder menu. Until the row and folder menus replace it, it
    /// holds what left the toolbar: New folder, Upload…, Find in this
    /// folder, the extra columns, and Compare for the selected file. A
    /// disabled item says why in small text under it.
    fn folder_menu(&mut self, ui: &mut Ui, busy: &Busy) -> Option<FolderAction> {
        let mut action = None;
        let can_create = self.listing.is_some() && !self.loading;
        let pushing = busy.is(aemu_core::PUSH_KEY);
        let upload_to = self.push_folder().filter(|_| !pushing);
        let selected = self.selected_entry().cloned();
        let folder = self.shown.clone();
        let mark = self.compare_mark.clone();
        let mut columns = self.show_columns;
        let (can_back, can_forward) = (self.can_go_back(), self.can_go_forward());
        ui.menu_button("⋯", |ui| {
            // The history's only visible way (the keys and mouse buttons
            // are the others): keep it when the folder menu replaces this.
            for (label, keys, enabled, item, none) in [
                (
                    "Back",
                    crate::shortcuts::files_back_keys(),
                    can_back,
                    FolderAction::Back,
                    "No folder before this one yet.",
                ),
                (
                    "Forward",
                    crate::shortcuts::files_forward_keys(),
                    can_forward,
                    FolderAction::Forward,
                    "Nothing to go forward to.",
                ),
            ] {
                if ui
                    .add_enabled(enabled, Button::new(label).shortcut_text(keys))
                    .clicked()
                {
                    action = Some(item);
                    ui.close();
                }
                if !enabled {
                    muted(ui, none);
                }
            }
            ui.separator();
            if ui
                .add_enabled(can_create, Button::new("New folder"))
                .clicked()
            {
                action = Some(FolderAction::NewFolder);
                ui.close();
            }
            if !can_create {
                muted(ui, OPEN_A_FOLDER);
            }
            let upload = ui.add_enabled(upload_to.is_some(), Button::new("Upload…"));
            if let Some(dir) = upload_to.clone()
                && upload.clicked()
            {
                action = Some(FolderAction::Upload(dir));
                ui.close();
            }
            if pushing {
                muted(ui, "Uploading…");
            } else if upload_to.is_none() {
                muted(ui, OPEN_A_FOLDER);
            }
            if ui.button("Find in this folder").clicked() {
                action = Some(FolderAction::Find);
                ui.close();
            }
            ui.separator();
            ui.checkbox(&mut columns, "Show more columns");
            muted(ui, "Mode, owner, group and SELinux label");
            ui.separator();
            match &selected {
                Some(entry) => {
                    if let Some(a) = compare_items(ui, &folder, entry, mark.as_deref()) {
                        action = Some(FolderAction::Row(a));
                    }
                }
                None => muted(ui, "Select a file to compare it."),
            }
        });
        self.show_columns = columns;
        action
    }

    /// The list part of the browser: a new folder's name, the folder's
    /// notes and confirmations, the action bar and the table.
    fn list_ui(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        if let Some(edit) = self.new_folder.as_mut() {
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                answer = edit.ui(ui, "Name of the new folder");
            });
            if edit.error {
                muted(ui, BAD_NAME);
            }
            match answer {
                Some(NameAnswer::Commit(name)) => {
                    self.new_folder = None;
                    out.push(Command::Tool {
                        id: id.to_string(),
                        cmd: ToolCommand::FileOp(FileOpRequest::NewFolder {
                            parent: self.shown.clone(),
                            name,
                        }),
                    });
                }
                Some(NameAnswer::Cancel) => self.new_folder = None,
                None => {}
            }
        }
        let Some(listing) = &self.listing else {
            if self.loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, opening_text(&self.path));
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
        if listing.hidden > 0 {
            muted(
                ui,
                format!("Couldn't read all columns; {} rows hidden", listing.hidden),
            );
        }
        if listing.truncated {
            muted(ui, format!("Showing the first {MAX_ITEMS} entries"));
        }
        if listing.entries.is_empty() {
            muted(ui, "This folder is empty.");
            return;
        }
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
        if let Some((name, kind)) = self.confirm_delete.clone() {
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                let shown = listing
                    .entries
                    .iter()
                    .find(|e| e.name == name)
                    .map_or(name.as_str(), |e| e.display_name.as_str());
                let path = join(&self.shown, &name);
                let via = self
                    .resolved
                    .as_ref()
                    .filter(|(p, r)| *p == path && !aemu_core::same_place(p, r))
                    .map(|(_, r)| r.as_str());
                ui.add(Label::new(delete_prompt(shown, kind, via)).wrap());
                if ui.button("Delete").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
            if let Some(yes) = answer {
                self.confirm_delete = None;
                if yes {
                    out.push(Command::Tool {
                        id: id.to_string(),
                        cmd: ToolCommand::FileOp(FileOpRequest::Delete(join(&self.shown, &name))),
                    });
                }
            }
            ui.add_space(4.0);
        }
        if self.rename.as_ref().is_some_and(|e| e.error) {
            muted(ui, BAD_NAME);
        }
        if self.rename.as_ref().is_some_and(|e| e.note) {
            muted(ui, PLAIN_NAME_NOTE);
        }
        // While the next folder loads, the old one is dimmed and takes no
        // clicks, and the keyboard is not its either.
        let loading = self.loading;
        if loading {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, opening_text(&self.path));
            });
        }
        // One answer to "which columns fit" for the bar, the hint and the table.
        let fit = table::fit(ui, columns(self.show_columns));
        let mut action = ui
            .add_enabled_ui(!loading, |ui| self.action_bar(ui, busy, &fit.visible))
            .inner;
        let total = self.order.len();
        let keys = ui.input_mut(|i| {
            if loading {
                Default::default()
            } else {
                self.nav.take_keys(i, total, 8)
            }
        });
        if keys.activate
            && let Some(entry) = self.selected_entry()
        {
            action = open_action(entry).or(action);
        }
        if let Some(hint) =
            table::hidden_sort_hint(columns(self.show_columns), &fit.visible, self.sort.column())
        {
            muted(ui, hint);
        }
        let spec = Spec {
            id: Id::unique(("files-table", id, self.show_columns)),
            columns: columns(self.show_columns),
            fit: &fit,
            sort: Some((self.sort.column(), self.descending)),
            rows: total,
            keyboard: self.nav.focused && !loading,
            scroll_top: std::mem::take(&mut self.scroll_top),
            scroll_bottom: false,
            scroll_row: None,
        };
        let Some(listing) = &self.listing else {
            return;
        };
        let (order, folder, rename) = (&self.order, self.shown.as_str(), &mut self.rename);
        let hl = Arc::clone(self.rows_hl.hl());
        let marks = &mut self.marks;
        let mut cell_action = None;
        let t = ui
            .add_enabled_ui(!loading, |ui| {
                table::show(ui, &spec, &mut self.nav, |ui, row, col| {
                    let Some(entry) = order.get(row).and_then(|&i| listing.entries.get(i)) else {
                        return;
                    };
                    let what = FileSort::ALL[col];
                    let marking = (&mut *marks, &*hl);
                    if let Some(a) = entry_cell(ui, entry, what, folder, busy, rename, marking) {
                        cell_action = Some(a);
                    }
                })
            })
            .inner;
        if let Some(row) = t.double_clicked
            && let Some(entry) = order.get(row).and_then(|&i| listing.entries.get(i))
        {
            // A double click anywhere on a row opens it.
            action = open_action(entry).or(action);
        }
        if cell_action.is_some() {
            action = cell_action;
        }
        if let Some(i) = t.header_clicked {
            self.click_column(FileSort::ALL[i]);
        }
        if let Some((row, _)) = t.clicked {
            self.nav.click(row, egui::Modifiers::NONE);
        }
        focus_ring(ui, t.rect, self.nav.focused && !loading);
        #[cfg(test)]
        {
            self.last_table = Some(t);
        }
        if let Some(RowAction::CopyPath(name)) = &action {
            ui.ctx().copy_text(join(&self.shown, name));
        } else if let Some(action) = action {
            self.apply(id, action, out);
        }
    }

    /// The buttons for the selected item: Open or View, Pull, Rename,
    /// Delete, and a menu with Copy path. Delete only asks.
    fn action_bar(&mut self, ui: &mut Ui, busy: &Busy, visible: &[usize]) -> Option<RowAction> {
        #[cfg(test)]
        {
            self.bar.clear();
            self.bar_detail = None;
        }
        let Some(entry) = self.selected_entry().cloned() else {
            muted(ui, "Select an item to open, pull, rename or delete it.");
            return None;
        };
        let folder = self.shown.as_str();
        let plain = is_usable(&entry);
        let pulling = busy.is(&aemu_core::keys::pull(&join(folder, &entry.name)));
        let changing = busy.is(&file_op_key(folder, &entry.name));
        let state = item_state(&entry, folder, busy);
        let pullable = plain && entry.kind != FileKind::Other && !pulling;
        let mut action = None;
        #[cfg(test)]
        let mut bar: Vec<(&'static str, egui::Rect)> = Vec::new();
        ui.horizontal(|ui| {
            let (label, open) = match entry.kind {
                FileKind::File => ("View", RowAction::View(entry.name.clone())),
                _ => ("Open", RowAction::Open(entry.name.clone())),
            };
            let can_open = plain && entry.kind != FileKind::Other;
            let button = ui.add_enabled(can_open, Button::new(label));
            #[cfg(test)]
            bar.push((label, button.rect));
            let button = if entry.kind == FileKind::Other {
                button.on_disabled_hover_text("This kind of item can't be opened.")
            } else {
                button.on_disabled_hover_text(UNUSABLE_NAME)
            };
            if button.clicked() {
                action = Some(open);
            }
            let pull = ui.add_enabled(pullable, Button::new("Pull"));
            #[cfg(test)]
            bar.push(("Pull", pull.rect));
            let pull = if entry.kind == FileKind::Dir {
                pull.on_hover_text("Copies the whole folder to Downloads/AndroidEmulator")
            } else {
                pull.on_hover_text("Copies the file to Downloads/AndroidEmulator")
            };
            let pull =
                pull.on_disabled_hover_text(if pulling { "Copying…" } else { UNUSABLE_NAME });
            if pull.clicked() {
                action = Some(RowAction::Pull(entry.name.clone(), entry.kind));
            }
            for (label, name) in [("Rename…", "Rename"), ("Delete…", "Delete")] {
                let button = ui.add_enabled(state.is_ok(), Button::new(label));
                #[cfg(test)]
                bar.push((name, button.rect));
                if let Err(reason) = state {
                    button.clone().on_disabled_hover_text(reason);
                }
                if button.clicked() {
                    action = Some(if name == "Rename" {
                        RowAction::Rename(entry.name.clone())
                    } else {
                        RowAction::Delete(entry.name.clone(), entry.kind)
                    });
                }
            }
            ui.menu_button("…", |ui| {
                if ui
                    .add_enabled(copy_path_allowed(folder, &entry), Button::new("Copy path"))
                    .on_disabled_hover_text(UNUSABLE_PATH)
                    .clicked()
                {
                    action = Some(RowAction::CopyPath(entry.name.clone()));
                    ui.close();
                }
                if let Some(a) = compare_items(ui, folder, &entry, self.compare_mark.as_deref()) {
                    action = Some(a);
                }
            })
            .response
            .on_hover_text("More: copy the path, mark files for Compare");
            if pulling || changing {
                ui.spinner();
            }
            ui.add(
                Label::new(
                    RichText::new(truncate(&entry.display_name, NAME_LIMIT))
                        .color(crate::theme::palette_of(ui).muted),
                )
                .truncate(),
            );
        });
        // What the table leaves out of a narrow panel, under the buttons.
        let detail = dropped_text(&entry, visible, self.show_columns);
        if let Some(detail) = &detail {
            ui.add(
                Label::new(RichText::new(detail).color(crate::theme::palette_of(ui).muted))
                    .truncate(),
            );
        }
        #[cfg(test)]
        {
            self.bar = bar;
            self.bar_detail = detail;
        }
        action
    }
}

/// The keys and mouse buttons of one pass of the browser.
#[derive(Debug, Default, Clone, Copy)]
struct BrowserKeys {
    up: bool,
    back: bool,
    forward: bool,
    refresh: bool,
    edit_path: bool,
}

/// What the toolbar asked for in one pass.
#[derive(Default)]
struct ToolbarOut {
    path: pathbar::PathBarOut,
    refresh: bool,
    menu: Option<FolderAction>,
}

/// An item of the "⋯" folder menu.
enum FolderAction {
    /// Back and Forward through the folders visited.
    Back,
    Forward,
    NewFolder,
    /// Upload files into this folder (the file picker asks which).
    Upload(String),
    /// Show the Find section.
    Find,
    /// Compare's items, for the selected file.
    Row(RowAction),
}

/// "Mark for Compare" and "Compare with the marked file" for `entry` of
/// `folder`, with what is marked (and why an item is off) in small text.
fn compare_items(
    ui: &mut Ui,
    folder: &str,
    entry: &FileEntry,
    mark: Option<&str>,
) -> Option<RowAction> {
    let mut action = None;
    let this = join(folder, &entry.name);
    let markable = is_usable(entry) && entry.kind == FileKind::File;
    if ui
        .add_enabled(markable, Button::new("Mark for Compare"))
        .clicked()
    {
        action = Some(RowAction::MarkCompare(entry.name.clone()));
        ui.close();
    }
    match mark {
        Some(mark) if mark != this => {
            if ui
                .add_enabled(markable, Button::new("Compare with the marked file"))
                .clicked()
            {
                action = Some(RowAction::CompareMarked(entry.name.clone()));
                ui.close();
            }
            muted(
                ui,
                format!(
                    "Marked: {}",
                    aemu_core::sanitize_line(&truncate(mark, 80), false)
                ),
            );
        }
        Some(_) => muted(ui, "This is the marked file: mark another to compare"),
        None => muted(ui, "Mark a file, then pick another to compare them"),
    }
    if !markable {
        muted(ui, "Only regular files can be compared");
    }
    action
}

/// What opening an entry does: a folder or link opens, a file shows in the
/// viewer; nothing for an unusable name or another kind of item.
fn open_action(entry: &FileEntry) -> Option<RowAction> {
    if !is_usable(entry) {
        return None;
    }
    match entry.kind {
        FileKind::Dir | FileKind::Symlink => Some(RowAction::Open(entry.name.clone())),
        FileKind::File => Some(RowAction::View(entry.name.clone())),
        FileKind::Other => None,
    }
}

/// The order of two entries: folders first, then by `sort` (ties by name).
/// Sorting by size compares files only: links and other items come before
/// the files, by name, in either direction.
fn compare_entries(a: &FileEntry, b: &FileEntry, sort: FileSort, descending: bool) -> Ordering {
    let group = |e: &FileEntry| match (e.kind, sort) {
        (FileKind::Dir, _) => 0,
        (FileKind::File, FileSort::Size) => 2,
        (_, FileSort::Size) => 1,
        _ => 2,
    };
    let by_name = |a: &FileEntry, b: &FileEntry| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    };
    let main = match sort {
        FileSort::Name => by_name(a, b),
        FileSort::Size if a.kind == FileKind::File && b.kind == FileKind::File => {
            a.size.cmp(&b.size)
        }
        FileSort::Size => Ordering::Equal,
        FileSort::Modified => a.modified.cmp(&b.modified),
        FileSort::Mode => a.mode.cmp(&b.mode),
        FileSort::Owner => a.owner.cmp(&b.owner),
        FileSort::Group => a.group.cmp(&b.group),
        FileSort::Label => a.context.cmp(&b.context),
    };
    let main = if descending { main.reverse() } else { main };
    group(a)
        .cmp(&group(b))
        .then(if group(a) == 0 && sort == FileSort::Size {
            Ordering::Equal
        } else {
            main
        })
        .then_with(|| by_name(a, b))
}

enum RowAction {
    Open(String),
    /// Show the file's contents.
    View(String),
    Pull(String, FileKind),
    /// Start renaming (the inline field opens).
    Rename(String),
    /// The inline field was confirmed with this new name.
    RenameTo(String),
    /// Ask whether to delete.
    Delete(String, FileKind),
    CopyPath(String),
    /// Mark the file as the left side of a Compare.
    MarkCompare(String),
    /// Compare the marked file with this one.
    CompareMarked(String),
}

/// How a name field ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NameAnswer {
    Commit(String),
    Cancel,
}

/// A name being typed: the new name of a renamed item (`name` is the old
/// one) or of a new folder (`name` is empty).
#[derive(Debug, Default, Clone)]
struct NameEdit {
    name: String,
    text: String,
    /// The field has been given the keyboard once.
    started: bool,
    /// The last Enter held a name the device can't take.
    error: bool,
    /// The name was made plain to fill the field.
    note: bool,
}

impl NameEdit {
    /// A field for renaming `name`. The field holds the name as drawn
    /// (plain): a name with characters that don't show would be refused as a
    /// new name, so those are left out and `note` says so.
    fn renaming(name: &str) -> Self {
        let plain = aemu_core::sanitize_line(name, false);
        Self {
            name: name.to_owned(),
            note: plain != name,
            text: plain,
            ..Self::default()
        }
    }

    /// What Escape, Enter and (for a field without buttons) losing the
    /// keyboard do. An unchanged name only closes the field; a name the
    /// device can't take keeps it open with an error.
    fn finish(&mut self, enter: bool, escape: bool, blur_cancels: bool) -> Option<NameAnswer> {
        if escape {
            return Some(NameAnswer::Cancel);
        }
        if enter {
            if !self.name.is_empty()
                && (self.text == self.name
                    || self.text == aemu_core::sanitize_line(&self.name, false))
            {
                return Some(NameAnswer::Cancel);
            }
            if valid_entry_name(&self.text) {
                return Some(NameAnswer::Commit(self.text.clone()));
            }
            self.error = true;
            return None;
        }
        blur_cancels.then_some(NameAnswer::Cancel)
    }

    /// The field with Create and Cancel buttons (a new folder).
    fn ui(&mut self, ui: &mut Ui, hint: &str) -> Option<NameAnswer> {
        let field = ui.add(
            TextEdit::singleline(&mut self.text)
                .hint_text(hint)
                .char_limit(NAME_FIELD_LIMIT)
                .desired_width(200.0),
        );
        if !self.started {
            field.request_focus();
            self.started = true;
        }
        let (enter, escape) = ui.input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
        let typing = field.lost_focus() || field.has_focus();
        let mut answer = self.finish(enter && typing, escape && typing, false);
        if answer.is_none() && enter && typing {
            field.request_focus();
        }
        if ui.button("Create").clicked() {
            answer = self.finish(true, false, false);
        }
        if ui.button("Cancel").clicked() {
            answer = Some(NameAnswer::Cancel);
        }
        answer
    }
}

/// The busy key of a change to the item `name` of `folder`.
fn file_op_key(folder: &str, name: &str) -> String {
    aemu_core::keys::file_op(&join(folder, name))
}

/// Whether Delete and Rename may run for this entry now: `Err` holds the
/// reason shown on the disabled button.
fn item_state(entry: &FileEntry, folder: &str, busy: &Busy) -> Result<(), &'static str> {
    if !is_usable(entry) {
        return Err(UNUSABLE_NAME);
    }
    if protected_path(&join(folder, &entry.name)) {
        return Err(PROTECTED);
    }
    if busy.is(&file_op_key(folder, &entry.name)) {
        return Err("Working on this item…");
    }
    Ok(())
}

/// The question before a delete: it names the item, and for a folder says
/// that everything inside goes too.
fn delete_prompt(name: &str, kind: FileKind, via: Option<&str>) -> String {
    let name = truncate(&aemu_core::sanitize_line(name, false), 40);
    let mut text = match kind {
        FileKind::Dir => {
            format!("Delete the folder {name} and everything inside it? This can't be undone.")
        }
        FileKind::Symlink => {
            format!("Delete the link {name} (not its target)? This can't be undone.")
        }
        _ => format!("Delete {name}? This can't be undone."),
    };
    if let Some(real) = via {
        text.push_str(&format!(
            " It is in a folder reached via link to {}.",
            truncate(&aemu_core::sanitize_line(real, false), 80)
        ));
    }
    text
}

/// Whether the device's raw `name` of an existing item can be joined onto the
/// folder on show to reach it: one path part by the rules `aemu-adb` applies
/// to an existing name (1 to 255 bytes, no `/`, no control character; invisible
/// characters such as ZWNJ and ZWJ are real parts of names), and not a name
/// `ls -b` escaped (it writes `\n` and `\033`), which no longer matches.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && !name.contains(char::is_control)
}

/// Why a path that holds characters that don't show can't be edited by hand.
const UNEDITABLE_PATH: &str =
    "This path has characters that don't show; pick it from the list instead";

/// The path as the field may be edited: unchanged when drawing it plain
/// changes nothing, else refused (the typed text would not be the path).
/// Whether a kept folder may be asked for again: an absolute device path
/// of at most 4 096 bytes that shows as it is (no control or invisible
/// characters) and has no `..` part.
fn restorable_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 4096
        && editable_path(path).is_ok()
        && !path.split('/').any(|part| part == "..")
}

pub fn editable_path(raw: &str) -> Result<String, &'static str> {
    if aemu_core::sanitize_line(raw, false) == raw {
        Ok(raw.to_owned())
    } else {
        Err(UNEDITABLE_PATH)
    }
}

fn size_text(entry: &FileEntry) -> String {
    match (entry.kind, entry.size) {
        (FileKind::File, Some(size)) => format_bytes(size),
        _ => "—".to_string(),
    }
}

/// The name as drawn (plain, cut), without the link target.
fn name_text(entry: &FileEntry) -> String {
    truncate(&entry.display_name, NAME_LIMIT)
}

/// What comes before a link's target in its row.
const LINK_ARROW: &str = " → ";

/// The target of a link whose target is known, as drawn (cut).
fn link_target_text(entry: &FileEntry) -> Option<String> {
    match (entry.kind, &entry.link_target) {
        (FileKind::Symlink, Some(target)) => Some(truncate(target, NAME_LIMIT)),
        _ => None,
    }
}

/// Whether the name starts with a dot (a hidden file): drawn a little dimmer.
fn is_hidden(entry: &FileEntry) -> bool {
    entry.display_name.starts_with('.')
}

/// Why Open and Pull are disabled for a name that isn't usable.
const UNUSABLE_NAME: &str =
    "The device's name for this item can't be read reliably, so it can't be opened or copied";

/// Why Copy path is off: the path holds characters that don't show, so the
/// copy wouldn't be what the screen says.
const UNUSABLE_PATH: &str = "This path holds characters that don't show (invisible or direction-control), so it isn't copied";

/// Whether Open and Pull may build a device path from the entry's name: the
/// name must be one plain path part and certain (see `FileEntry::exact`).
fn is_usable(entry: &FileEntry) -> bool {
    entry.exact && is_plain_name(&entry.name)
}

/// Paints a small glyph for the kind of item: a folder, a page, a link
/// arrow, or a dot for anything else.
fn kind_glyph(ui: &mut Ui, kind: FileKind) {
    let (rect, response) = ui.allocate_exact_size(vec2(16.0, 12.0), Sense::hover());
    let p = crate::theme::palette_of(ui);
    let painter = ui.painter();
    let r = rect.shrink2(vec2(2.0, 1.0));
    let stroke = Stroke::new(1.2, p.muted);
    let what = match kind {
        FileKind::Dir => {
            let body = egui::Rect::from_min_max(egui::pos2(r.left(), r.top() + 2.0), r.max);
            let tab = egui::Rect::from_min_size(r.min, vec2(r.width() * 0.45, 3.0));
            let fill = p.accent.gamma_multiply(0.85);
            painter.rect_filled(tab, 1.0, fill);
            painter.rect_filled(body, 1.5, fill);
            "Folder"
        }
        FileKind::File => {
            let page = egui::Rect::from_center_size(r.center(), vec2(r.height() * 0.8, r.height()));
            painter.rect_stroke(page, 1.0, stroke, egui::StrokeKind::Inside);
            "File"
        }
        FileKind::Symlink => {
            let (a, b) = (r.left_bottom(), r.right_top());
            let accent = Stroke::new(1.4, p.accent);
            painter.line_segment([a, b], accent);
            painter.line_segment([b, egui::pos2(b.x - 4.0, b.y)], accent);
            painter.line_segment([b, egui::pos2(b.x, b.y + 4.0)], accent);
            "Link"
        }
        FileKind::Other => {
            painter.circle_filled(r.center(), 2.5, p.muted);
            "Device, pipe or socket"
        }
    };
    response.on_hover_text(what);
}

/// Fills one cell of an entry's row: the name (with its glyph, or the
/// rename field), size, date, mode, owner, group or label. Returns an
/// action from the rename field.
/// The values of the selected item's columns the table leaves out (with
/// Columns on), for the line under the bar: "-rw-r--r-- · root · root".
fn dropped_text(entry: &FileEntry, visible: &[usize], all: bool) -> Option<String> {
    let parts: Vec<String> = FileSort::ALL[..columns(all).len()]
        .iter()
        .filter(|s| **s != FileSort::Name && !visible.contains(&s.column()))
        .map(|s| match s {
            FileSort::Name => String::new(),
            FileSort::Size => size_text(entry),
            FileSort::Modified => truncate(&entry.modified, 24),
            FileSort::Mode => truncate(&entry.mode, 12),
            FileSort::Owner => truncate(&entry.owner, 32),
            FileSort::Group => truncate(&entry.group, 32),
            FileSort::Label => entry
                .context
                .as_deref()
                .map_or_else(|| "—".to_owned(), |c| truncate(c, 80)),
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn entry_cell(
    ui: &mut Ui,
    entry: &FileEntry,
    what: FileSort,
    folder: &str,
    busy: &Busy,
    rename: &mut Option<NameEdit>,
    (marks, hl): (&mut TextMarks, &Highlighter),
) -> Option<RowAction> {
    let p = crate::theme::palette_of(ui);
    let plain_cell = |ui: &mut Ui, text: String, color: egui::Color32| {
        ui.add(Label::new(RichText::new(text.clone()).color(color)).truncate())
            .on_hover_text(text);
    };
    match what {
        FileSort::Size => {
            ui.label(mono(size_text(entry)));
        }
        FileSort::Modified => {
            ui.add(Label::new(mono(truncate(&entry.modified, 24))).truncate());
        }
        FileSort::Mode => {
            ui.add(Label::new(mono(truncate(&entry.mode, 12))).truncate());
        }
        FileSort::Owner => {
            let owner = truncate(&entry.owner, 32);
            let m = marks.of(hl, &owner);
            ui.add(Label::new(marked_text(ui, &owner, &m, hl, false)).truncate())
                .on_hover_text(owner);
        }
        FileSort::Group => plain_cell(ui, truncate(&entry.group, 32), p.text),
        FileSort::Label => plain_cell(
            ui,
            entry
                .context
                .as_deref()
                .map_or_else(|| "—".to_owned(), |c| truncate(c, 80)),
            p.muted,
        ),
        FileSort::Name => {
            ui.spacing_mut().item_spacing.x = 4.0;
            kind_glyph(ui, entry.kind);
            if let Some(edit) = rename.as_mut().filter(|e| e.name == entry.name) {
                // As high as the row: no vertical margin, no taller than it.
                ui.spacing_mut().interact_size.y = ui.available_height();
                let field = ui.add(
                    TextEdit::singleline(&mut edit.text)
                        .font(egui::TextStyle::Monospace)
                        .char_limit(NAME_FIELD_LIMIT)
                        .margin(egui::Margin::symmetric(4, 0))
                        .desired_width(ui.available_width()),
                );
                if !edit.started {
                    field.request_focus();
                    edit.started = true;
                }
                let (enter, escape) =
                    ui.input(|i| (i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
                let ended = field.lost_focus();
                let answer = edit.finish(enter && ended, escape && ended, ended);
                if answer.is_none() && enter && ended {
                    field.request_focus();
                }
                match answer {
                    Some(NameAnswer::Commit(new_name)) => {
                        return Some(RowAction::RenameTo(new_name));
                    }
                    Some(NameAnswer::Cancel) => *rename = None,
                    None => {}
                }
                return None;
            }
            if busy.is(&aemu_core::keys::pull(&join(folder, &entry.name)))
                || busy.is(&file_op_key(folder, &entry.name))
            {
                ui.add(egui::Spinner::new().size(ui.available_height().min(14.0)));
            }
            let name = name_text(entry);
            let color = if is_hidden(entry) {
                p.text.lerp_to_gamma(p.muted, 0.6)
            } else {
                p.text
            };
            let font = egui::TextStyle::Body.resolve(ui.style());
            let mut job = egui::text::LayoutJob::default();
            let m = marks.of(hl, &name);
            append_marked(&mut job, &name, &m, hl, &font, color);
            let link = link_target_text(entry);
            if let Some(target) = &link {
                job.append(
                    LINK_ARROW,
                    0.0,
                    egui::TextFormat::simple(font.clone(), p.muted),
                );
                let m = marks.of(hl, target);
                append_marked(&mut job, target, &m, hl, &font, p.muted);
            }
            let hover = format!(
                "{name}{}",
                link.map(|t| format!("{LINK_ARROW}{t}")).unwrap_or_default()
            );
            ui.add(Label::new(job).truncate()).on_hover_text(hover);
        }
    }
    None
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

    /// Device names reach the screen and the clipboard only as plain text:
    /// a bidi or invisible character could make two paths look alike.
    #[test]
    fn device_names_in_the_path_are_shown_plain_and_never_copied() {
        let odd = "/sdcard/a\u{202e}txt.exe/b\u{200b}c";
        let c = crumbs(odd);
        assert_eq!(c[2].1, "/sdcard/a\u{202e}txt.exe", "the path stays exact");
        for (label, _) in &c {
            assert_eq!(*label, aemu_core::sanitize_line(label, false), "{label:?}");
        }
        let opening = opening_text(odd);
        assert!(!opening.contains(['\u{202e}', '\u{200b}']), "{opening:?}");
        let plain = entry("c.txt", FileKind::File, Some(1), "");
        assert!(copy_path_allowed("/sdcard", &plain));
        assert!(!copy_path_allowed("/sdcard/a\u{202e}b", &plain));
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
    fn plain_name_matches_adb_rules_for_existing_names() {
        // ZWNJ and ZWJ are part of real Persian and emoji names.
        assert!(is_plain_name(
            "\u{646}\u{627}\u{645}\u{647}\u{200c}\u{647}\u{627}.txt"
        ));
        assert!(is_plain_name("\u{1f469}\u{200d}\u{1f4bb}.txt"));
        assert!(!is_plain_name("a\u{0}b"));
        assert!(!is_plain_name("a\x1bb"));
        assert!(!is_plain_name("a\nb"));
        assert!(is_plain_name(&"a".repeat(255)));
        assert!(!is_plain_name(&"a".repeat(256)));
    }

    #[test]
    fn path_field_shows_the_sanitized_form() {
        let mut v = FilesView::default();
        v.ask("d", "/sdcard/a\u{202e}b\u{200b}c".into(), &mut vec![]);
        assert_eq!(v.edit, "/sdcard/abc");
        assert_eq!(
            v.path, "/sdcard/a\u{202e}b\u{200b}c",
            "the path stays exact"
        );
    }

    #[test]
    fn editing_a_differing_sanitized_path_is_refused() {
        assert_eq!(editable_path("/sdcard/ab").as_deref(), Ok("/sdcard/ab"));
        let why = editable_path("/sdcard/a\u{200b}b").unwrap_err();
        assert_eq!(why, UNEDITABLE_PATH);
        // Entering the field unchanged goes to the exact path; a changed
        // field over a path that doesn't show is refused.
        let mut v = FilesView::default();
        v.ask("d", "/sdcard/a\u{200b}b".into(), &mut vec![]);
        assert_eq!(v.submitted_path().as_deref(), Ok("/sdcard/a\u{200b}b"));
        v.edit.push('x');
        assert_eq!(v.submitted_path(), Err(UNEDITABLE_PATH));
        let mut w = FilesView::default();
        w.ask("d", "/sdcard".into(), &mut vec![]);
        w.edit = "/sdcard/x".into();
        assert_eq!(w.submitted_path().as_deref(), Ok("/sdcard/x"));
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
    fn rows_show_names_link_targets_and_sizes() {
        let mut e = listing(&["notes.txt"]).entries.remove(0);
        e.size = Some(2048);
        assert_eq!(size_text(&e), "2.0 KB");
        assert_eq!(name_text(&e), "notes.txt");
        assert_eq!(link_target_text(&e), None);
        e.kind = FileKind::Dir;
        assert_eq!(name_text(&e), "notes.txt", "the glyph says it is a folder");
        assert_eq!(size_text(&e), "—");
        e.kind = FileKind::Symlink;
        e.link_target = Some("/sdcard".into());
        assert_eq!(link_target_text(&e).as_deref(), Some("/sdcard"));
        assert!(!is_hidden(&e));
        e.display_name = ".nomedia".into();
        assert!(is_hidden(&e));
    }

    fn entry(name: &str, kind: FileKind, size: Option<u64>, modified: &str) -> FileEntry {
        FileEntry {
            name: name.into(),
            display_name: name.into(),
            kind,
            size,
            mode: "-rw-r--r--".into(),
            owner: "root".into(),
            group: "root".into(),
            context: None,
            modified: modified.into(),
            link_target: None,
            exact: true,
        }
    }

    fn mixed_view() -> FilesView {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing(
            "/sdcard",
            DirListing {
                entries: vec![
                    entry("b.txt", FileKind::File, Some(300), "2026-12-15 10:02"),
                    entry("Zeta", FileKind::Dir, None, "2026-12-14 09:00"),
                    entry("a.log", FileKind::File, Some(5000), "2026-12-13 08:00"),
                    entry("alpha", FileKind::Dir, None, "2026-12-15 11:00"),
                    entry("link", FileKind::Symlink, None, "2026-12-12 07:00"),
                ],
                truncated: false,
                hidden: 0,
            },
        );
        v
    }

    #[test]
    fn folders_come_first_whatever_the_sort() {
        let mut v = mixed_view();
        assert_eq!(v.shown_names(), ["alpha", "Zeta", "a.log", "b.txt", "link"]);
        v.click_column(FileSort::Size);
        assert_eq!(v.shown_names(), ["alpha", "Zeta", "link", "b.txt", "a.log"]);
        v.click_column(FileSort::Size);
        assert_eq!(v.shown_names(), ["alpha", "Zeta", "link", "a.log", "b.txt"]);
        v.click_column(FileSort::Modified);
        assert_eq!(v.shown_names(), ["Zeta", "alpha", "link", "a.log", "b.txt"]);
        // The selection stays on its entry when the order changes.
        v.nav.click(3, egui::Modifiers::NONE);
        assert_eq!(v.selected_entry().map(|e| e.name.as_str()), Some("a.log"));
        v.click_column(FileSort::Name);
        assert_eq!(v.selected_entry().map(|e| e.name.as_str()), Some("a.log"));
        assert_eq!(v.nav.selected, Some(2));
    }

    #[test]
    fn marking_a_file_then_another_compares_them() {
        let mut v = mixed_view();
        let mut out = vec![];
        // Nothing marked: nothing happens.
        v.apply("d", RowAction::CompareMarked("b.txt".into()), &mut out);
        assert!(out.is_empty() && v.viewer.is_none());
        v.apply("d", RowAction::MarkCompare("a.log".into()), &mut out);
        v.apply("d", RowAction::CompareMarked("b.txt".into()), &mut out);
        let reads: Vec<&str> = out
            .iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::ReadFile { path },
                    ..
                } => Some(path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(reads, ["/sdcard/a.log", "/sdcard/b.txt"]);
        assert_eq!(v.viewer.as_ref().map(|x| x.path()), Some("/sdcard/a.log"));
        assert!(v.compare_mark.is_none(), "the mark is used up");
    }

    #[test]
    fn go_select_opens_the_folder_with_the_file_selected() {
        let mut v = mixed_view();
        let mut out = vec![];
        v.go_select("d", "/system/bin".into(), "b.txt".into(), &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: ToolCommand::ListFiles(p), .. }] if p == "/system/bin"
        ));
        // Another folder's answer doesn't take the selection.
        v.set_listing("/sdcard", mixed_view().listing.clone().unwrap());
        v.set_listing("/system/bin", mixed_view().listing.clone().unwrap());
        assert_eq!(v.selected_entry().map(|e| e.name.as_str()), Some("b.txt"));
        assert!(v.nav.reveal, "scrolled into view");
        // A later plain go selects nothing.
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", mixed_view().listing.clone().unwrap());
        assert!(v.selected_entry().is_none());
    }

    /// Draws the tab in a 700×600 window with `events`; returns the commands.
    fn pass(ctx: &egui::Context, v: &mut FilesView, events: Vec<egui::Event>) -> Vec<Command> {
        pass_with(ctx, v, 700.0, &Busy::default(), events)
    }

    fn pass_with(
        ctx: &egui::Context,
        v: &mut FilesView,
        width: f32,
        busy: &Busy,
        events: Vec<egui::Event>,
    ) -> Vec<Command> {
        let mut out = vec![];
        let mut pick = None;
        let mut output = ctx.run_ui(
            crate::panels::table::testing::input((width, 600.0), events),
            |ui| {
                v.ui(ui, "d", DeviceKind::Research, busy, &mut pick, &mut out);
            },
        );
        output.textures_delta.clear();
        out
    }

    fn click(ctx: &egui::Context, v: &mut FilesView, pos: egui::Pos2) -> Vec<Command> {
        let [press, release] = crate::panels::table::testing::click_at(pos);
        let mut out = pass(ctx, v, press);
        out.extend(pass(ctx, v, release));
        out
    }

    fn settled(v: &mut FilesView) -> egui::Context {
        let ctx = egui::Context::default();
        for _ in 0..3 {
            pass(&ctx, v, vec![]);
        }
        ctx
    }

    #[test]
    fn the_files_table_has_a_header_and_its_columns_line_up() {
        let mut v = mixed_view();
        v.show_columns = true;
        let ctx = egui::Context::default();
        for _ in 0..3 {
            pass_with(&ctx, &mut v, 1100.0, &Busy::default(), vec![]);
        }
        let t = v.last_table.as_ref().expect("a table");
        assert_eq!(t.visible.len(), COLUMNS.len(), "one title per column");
        for col in 0..COLUMNS.len() {
            let xs: Vec<(f32, f32)> = t
                .cells
                .iter()
                .filter(|(_, c, _)| *c == col)
                .map(|(_, _, r)| (r.left(), r.right()))
                .collect();
            assert_eq!(xs.len(), 5, "column {col}: a cell per row");
            assert!(xs.iter().all(|x| *x == xs[0]), "column {col}: {xs:?}");
            assert_eq!(xs[0].0, t.header[col].left(), "title over its cells");
        }
        // Without "Columns": name, size and date only.
        v.show_columns = false;
        let _ctx = settled(&mut v);
        assert_eq!(v.last_table.as_ref().expect("table").visible.len(), 3);
    }

    #[test]
    fn the_files_columns_fit_narrow_panels() {
        for width in [300.0, 420.0, 700.0] {
            let mut v = mixed_view();
            v.show_columns = true;
            let ctx = egui::Context::default();
            for _ in 0..3 {
                pass_with(&ctx, &mut v, width, &Busy::default(), vec![]);
            }
            let t = v.last_table.as_ref().expect("a table");
            assert!(
                t.rect.right() <= width + 0.5,
                "{width}: the table fits {:?}",
                t.rect
            );
            for &col in &t.visible {
                let h = t.header[col];
                assert!(
                    h.left() >= t.rect.left() - 0.5 && h.right() <= t.rect.right() + 0.5,
                    "{width}: title {col} outside"
                );
            }
            assert!(
                t.header[0].width() >= 120.0,
                "{width}: Name {}",
                t.header[0].width()
            );
            // The label goes first, then group, owner and mode: what shows
            // is always a leading part of the columns.
            assert!(!t.visible.contains(&FileSort::Label.column()), "{width}");
            assert_eq!(
                t.visible,
                (0..t.visible.len()).collect::<Vec<_>>(),
                "{width}"
            );
        }
    }

    #[test]
    fn the_bar_shows_what_a_narrow_table_leaves_out() {
        let mut v = mixed_view();
        v.show_columns = true;
        v.nav.click(3, egui::Modifiers::NONE);
        let entry = v.selected_entry().cloned().expect("b.txt");
        // Name, size and date shown: mode, owner, group and label in the bar.
        let text = dropped_text(&entry, &[0, 1, 2], true).expect("a line");
        assert_eq!(
            text,
            format!(
                "{} · {} · {} · {}",
                entry.mode,
                entry.owner,
                entry.group,
                entry.context.clone().unwrap_or_else(|| "—".into())
            )
        );
        assert_eq!(dropped_text(&entry, &[0, 1, 2, 3, 4, 5, 6], true), None);
        assert_eq!(dropped_text(&entry, &[0, 1, 2], false), None, "Columns off");
        // In a 420 pt panel the bar says it.
        let ctx = egui::Context::default();
        for _ in 0..3 {
            pass_with(&ctx, &mut v, 420.0, &Busy::default(), vec![]);
        }
        let visible = v.last_table.as_ref().expect("table").visible.clone();
        assert!(visible.len() < COLUMNS.len());
        assert_eq!(v.bar_detail, dropped_text(&entry, &visible, true));
        assert!(v.bar_detail.is_some());
    }

    #[test]
    fn size_sorts_files_only_and_folders_and_links_by_name() {
        let mut v = mixed_view();
        v.click_column(FileSort::Size);
        assert_eq!(v.shown_names(), ["alpha", "Zeta", "link", "b.txt", "a.log"]);
        v.click_column(FileSort::Size);
        assert_eq!(
            v.shown_names(),
            ["alpha", "Zeta", "link", "a.log", "b.txt"],
            "folders and links stay by name, first"
        );
    }

    #[test]
    fn the_same_folder_listed_again_keeps_the_selection() {
        let mut v = mixed_view();
        v.nav.click(3, egui::Modifiers::NONE);
        assert_eq!(v.selected_entry().map(|e| e.name.as_str()), Some("b.txt"));
        // Read again with one more file in front of it.
        let mut again = mixed_view().listing.expect("listing");
        again.entries.insert(
            0,
            entry("aa.txt", FileKind::File, Some(1), "2026-12-15 10:00"),
        );
        v.set_listing("/sdcard", again);
        assert_eq!(v.selected_entry().map(|e| e.name.as_str()), Some("b.txt"));
        // Another folder starts without one.
        v.go("d", "/sdcard/x".into(), &mut vec![]);
        v.set_listing("/sdcard/x", mixed_view().listing.expect("listing"));
        assert!(v.selected_entry().is_none());
    }

    #[test]
    fn the_spinner_and_the_rename_field_fit_their_row() {
        let mut v = mixed_view();
        let mut busy = Busy::default();
        busy.start("pull:/sdcard/a.log".into());
        v.apply("d", RowAction::Rename("b.txt".into()), &mut vec![]);
        let ctx = egui::Context::default();
        for _ in 0..3 {
            pass_with(&ctx, &mut v, 700.0, &busy, vec![]);
        }
        let t = v.last_table.as_ref().expect("a table");
        for row in [2, 3] {
            let (cell, used) = t
                .used
                .iter()
                .find(|(r, c, _, _)| *r == row && *c == 0)
                .map(|(_, _, cell, used)| (*cell, *used))
                .expect("name cell");
            assert!(
                used.height() <= cell.height() + 0.5,
                "row {row}: contents {used:?} taller than the row {cell:?}"
            );
        }
    }

    #[test]
    fn clicking_a_files_title_sorts_by_it() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let size = v.last_table.as_ref().expect("table").header[FileSort::Size.column()];
        click(&ctx, &mut v, size.center());
        assert_eq!((v.sort, v.descending), (FileSort::Size, false));
        assert_eq!(v.shown_names()[..2], ["alpha", "Zeta"], "folders first");
    }

    #[test]
    fn the_files_action_bar_acts_on_the_selected_row() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        assert!(v.bar.is_empty(), "nothing selected: no buttons");
        // Row 3 is b.txt (folders first, then by name).
        let row = v
            .last_table
            .as_ref()
            .expect("table")
            .cells
            .iter()
            .find(|(r, c, _)| *r == 3 && *c == FileSort::Modified.column())
            .map(|(_, _, rect)| *rect)
            .expect("row 3");
        click(&ctx, &mut v, row.center());
        assert_eq!(v.selected_entry().map(|e| e.name.as_str()), Some("b.txt"));
        pass(&ctx, &mut v, vec![]);
        let button = |v: &FilesView, name: &str| {
            v.bar
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("{name} in {:?}", v.bar))
        };
        let pull = button(&v, "Pull").center();
        let out = click(&ctx, &mut v, pull);
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::Pull(p)] if p == "/sdcard/b.txt"),
            "{out:?}"
        );
        pass(&ctx, &mut v, vec![]);
        let delete = button(&v, "Delete").center();
        let out = click(&ctx, &mut v, delete);
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ResolveItem(p)] if p == "/sdcard/b.txt"),
            "only asks: {out:?}"
        );
        assert_eq!(v.confirm_delete, Some(("b.txt".into(), FileKind::File)));
    }

    #[test]
    fn a_new_folder_starts_at_the_top_of_the_table() {
        let names: Vec<String> = (0..200).map(|n| format!("f{n:03}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut v = shown_view(&names);
        let ctx = settled(&mut v);
        v.nav.selected = Some(150);
        v.nav.reveal = true;
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![]);
        assert!(v.nav.offset > 100.0, "scrolled down: {}", v.nav.offset);
        v.go("d", "/sdcard/x".into(), &mut vec![]);
        v.set_listing("/sdcard/x", listing(&names));
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![]);
        assert_eq!(v.nav.offset, 0.0, "another folder opens at its top");
    }

    #[test]
    fn enter_and_double_click_open_the_row_on_show() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(1, egui::Modifiers::NONE);
        let enter = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let out = pass(&ctx, &mut v, vec![enter]);
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ListFiles(p)] if p == "/sdcard/Zeta"),
            "the second row in the sorted order: {out:?}"
        );
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let row = v
            .last_table
            .as_ref()
            .expect("table")
            .cells
            .iter()
            .find(|(r, c, _)| *r == 2 && *c == FileSort::Size.column())
            .map(|(_, _, rect)| *rect)
            .expect("row 2");
        let [press, release] = crate::panels::table::testing::click_at(row.center());
        let mut out = pass(&ctx, &mut v, press.clone());
        out.extend(pass(&ctx, &mut v, release.clone()));
        out.extend(pass(&ctx, &mut v, press));
        out.extend(pass(&ctx, &mut v, release));
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ReadFile { path }] if path == "/sdcard/a.log"),
            "{out:?}"
        );
        assert!(v.viewer.is_some());
    }

    fn tools_of(out: &[Command]) -> Vec<&ToolCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool { cmd, .. } => Some(cmd),
                _ => None,
            })
            .collect()
    }

    fn shown_view(names: &[&str]) -> FilesView {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", listing(names));
        v
    }

    #[test]
    fn the_extra_columns_are_off_by_default() {
        // The narrow panel stays clean: name, size and date.
        assert!(!FilesView::default().show_columns);
        assert_eq!(columns(false).len(), 3);
        let titles: Vec<&str> = columns(true).iter().map(|c| c.title).collect();
        assert_eq!(
            titles,
            [
                "Name",
                "Size",
                "Modified",
                "Mode",
                "Owner",
                "Group",
                "SELinux label"
            ]
        );
        assert!(COLUMNS[FileSort::Size.column()].numeric);
    }

    #[test]
    fn delete_asks_for_confirmation_naming_the_item_and_folders_say_everything_inside() {
        let file = delete_prompt("notes.txt", FileKind::File, None);
        assert!(file.contains("notes.txt") && file.contains("can't be undone"));
        assert!(!file.contains("everything inside"));
        let dir = delete_prompt("DCIM", FileKind::Dir, None);
        assert!(dir.contains("folder DCIM") && dir.contains("everything inside it"));
        let link = delete_prompt("lnk", FileKind::Symlink, None);
        assert!(link.contains("link lnk") && link.contains("not its target"));
        let via = delete_prompt("a", FileKind::File, Some("/data/media/0/Real"));
        assert!(via.contains("via link to /data/media/0/Real"));
        // Choosing Delete only asks: no command goes out until it is confirmed.
        let mut v = shown_view(&["a b"]);
        let mut out = vec![];
        v.apply(
            "d",
            RowAction::Delete("a b".into(), FileKind::File),
            &mut out,
        );
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ResolveItem(p)] if p == "/sdcard/a b"),
            "only the check of the place goes out: {out:?}"
        );
        assert_eq!(v.confirm_delete, Some(("a b".into(), FileKind::File)));
        // Moving to another folder drops the question.
        v.go("d", "/sdcard/x".into(), &mut out);
        assert!(v.confirm_delete.is_none());
    }

    #[test]
    fn delete_prompt_shows_the_sanitized_name() {
        let p = delete_prompt("a\u{202e}b\u{200d}c", FileKind::File, None);
        assert!(p.contains("Delete abc?"), "{p}");
        let via = delete_prompt("a", FileKind::File, Some("/x/\u{202e}y"));
        assert!(!via.contains('\u{202e}'), "{via}");
    }

    #[test]
    fn rename_prefills_the_plain_name_and_says_why() {
        let mut e = NameEdit::renaming("a\u{200d}b");
        assert_eq!(e.text, "ab");
        assert!(e.note);
        // Enter without a change closes the field; it is not a rename to "ab".
        assert_eq!(e.finish(true, false, false), Some(NameAnswer::Cancel));
        assert!(!NameEdit::renaming("plain").note);
    }

    #[test]
    fn a_path_refusal_goes_when_the_field_text_changes() {
        let mut v = FilesView::default();
        v.ask("d", "/sdcard/a\u{200b}b".into(), &mut vec![]);
        v.edit.push('x');
        assert!(v.submitted_path().is_err());
        v.path_refused = Some(UNEDITABLE_PATH);
        v.edit_changed();
        assert_eq!(v.path_refused, None);
    }

    #[test]
    fn rename_is_inline_and_escape_cancels() {
        let mut v = shown_view(&["old"]);
        let mut out = vec![];
        v.apply("d", RowAction::Rename("old".into()), &mut out);
        assert!(out.is_empty(), "opening the field sends nothing");
        let edit = v.rename.as_mut().expect("inline field");
        assert_eq!(edit.text, "old");
        edit.text = "new".into();
        assert_eq!(edit.finish(false, true, false), Some(NameAnswer::Cancel));
        // Enter with the same name closes without a command.
        let mut same = NameEdit::renaming("old");
        assert_eq!(same.finish(true, false, false), Some(NameAnswer::Cancel));
        // Losing the keyboard cancels a row's field.
        assert_eq!(same.finish(false, false, true), Some(NameAnswer::Cancel));
        assert_eq!(same.finish(false, false, false), None);
        // A name with a separator or control character stays open with an error.
        for bad in ["a/b", "..", "", "x\ny", "../x"] {
            let mut e = NameEdit::renaming("old");
            e.text = bad.into();
            assert_eq!(e.finish(true, false, false), None, "{bad:?}");
            assert!(e.error);
        }
        // A good name is confirmed and goes out as a rename in the folder on show.
        let mut e = NameEdit::renaming("old");
        e.text = "new name".into();
        assert_eq!(
            e.finish(true, false, false),
            Some(NameAnswer::Commit("new name".into()))
        );
        v.apply("d", RowAction::RenameTo("new name".into()), &mut out);
        assert!(
            matches!(
                tools_of(&out)[..],
                [ToolCommand::FileOp(FileOpRequest::Rename { path, new_name })]
                    if path == "/sdcard/old" && new_name == "new name"
            ),
            "{out:?}"
        );
        assert!(v.rename.is_none());
    }

    #[test]
    fn busy_button_blocks_a_second_delete() {
        let e = listing(&["a"]).entries.remove(0);
        let mut busy = Busy::default();
        assert_eq!(item_state(&e, "/sdcard", &busy), Ok(()));
        busy.start("file-op:/sdcard/a".into());
        assert!(item_state(&e, "/sdcard", &busy).is_err());
        // Another item stays free.
        let other = listing(&["b"]).entries.remove(0);
        assert_eq!(item_state(&other, "/sdcard", &busy), Ok(()));
        busy.end("file-op:/sdcard/a");
        assert_eq!(item_state(&e, "/sdcard", &busy), Ok(()));
    }

    #[test]
    fn protected_and_unreadable_names_cannot_be_deleted_or_renamed() {
        let busy = Busy::default();
        let e = listing(&["data"]).entries.remove(0);
        assert_eq!(item_state(&e, "/", &busy), Err(PROTECTED));
        let e = listing(&["data"]).entries.remove(0);
        assert_eq!(item_state(&e, "/data", &busy), Err(PROTECTED));
        let mut e = listing(&["a"]).entries.remove(0);
        e.exact = false;
        assert_eq!(item_state(&e, "/sdcard", &busy), Err(UNUSABLE_NAME));
        let e = listing(&["x\\nb"]).entries.remove(0);
        assert_eq!(item_state(&e, "/sdcard", &busy), Err(UNUSABLE_NAME));
    }

    #[test]
    fn a_kept_folder_is_checked_and_falls_back_quietly() {
        let ctx = egui::Context::default();
        let mut pick = None;
        let busy = Busy::default();
        let mut run = |v: &mut FilesView| {
            let mut out = vec![];
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                v.ui(ui, "d", DeviceKind::Research, &busy, &mut pick, &mut out);
            });
            output.textures_delta.clear();
            out
        };
        let kept = |path: &str| aemu_core::FilesUi {
            path: Some(path.into()),
            sort: Some("Size".into()),
            descending: Some(true),
            show_columns: Some(true),
            search: None,
            columns: None,
        };
        // A kept folder is asked for when the tab first opens.
        let mut v = FilesView::default();
        v.restore_ui(&kept("/sdcard/Download"));
        assert_eq!(v.sort, FileSort::Size);
        assert!(v.descending && v.show_columns);
        assert_eq!(v.ui_state().path.as_deref(), Some("/sdcard/Download"));
        let out = run(&mut v);
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ListFiles(p)] if p == "/sdcard/Download"),
            "{out:?}"
        );
        // It is gone: no notice, and the usual folder instead.
        assert!(!v.list_failed("/sdcard/Download"));
        let out = run(&mut v);
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ListFiles(p)] if p == "/sdcard"),
            "{out:?}"
        );
        // A later failure is reported as usual.
        assert!(v.list_failed("/sdcard"));
        // Paths that don't check out are never asked for.
        for bad in ["sdcard", "/sdcard/../data", "/sdcard/\u{202e}x", "/a\nb"] {
            let mut v = FilesView::default();
            v.restore_ui(&kept(bad));
            assert_eq!(v.ui_state().path, None, "{bad:?}");
            let out = run(&mut v);
            assert!(
                matches!(tools_of(&out)[..], [ToolCommand::ListFiles(p)] if p == "/sdcard"),
                "{bad:?}: {out:?}"
            );
        }
        // An unknown sort stays the default.
        let mut v = FilesView::default();
        v.restore_ui(&aemu_core::FilesUi {
            sort: Some("Colour".into()),
            ..kept("/sdcard")
        });
        assert_eq!(v.sort, FileSort::Name);
    }

    #[test]
    fn a_change_that_worked_reads_the_folder_on_show_again() {
        let ctx = egui::Context::default();
        let mut v = shown_view(&["a"]);
        let mut pick = None;
        let busy = Busy::default();
        let mut run = |v: &mut FilesView| {
            let mut out = vec![];
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                v.ui(ui, "d", DeviceKind::Research, &busy, &mut pick, &mut out);
            });
            output.textures_delta.clear();
            out
        };
        v.op_done("/sdcard/other");
        assert!(tools_of(&run(&mut v)).is_empty(), "another folder: nothing");
        v.op_done("/sdcard/");
        let out = run(&mut v);
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ListFiles(p)] if p == "/sdcard"),
            "{out:?}"
        );
    }

    /// Opens `dir` with `names` and matches every row.
    fn list_in(v: &mut FilesView, dir: &str, names: &[&str]) {
        v.go("d", dir.into(), &mut vec![]);
        v.set_listing(dir, listing(names));
        while v.rows_hl.step(super::super::highlights::ROWS_PER_FRAME) {}
    }

    /// The folders of the kept File matches.
    fn matched_dirs(v: &FilesView) -> std::collections::BTreeSet<String> {
        v.rows_hl
            .lists()
            .flat_map(|l| {
                v.rows_hl
                    .hl()
                    .keys()
                    .into_iter()
                    .filter_map(|k| l.bucket(k, aemu_core::HighlightSource::Files))
                    .flat_map(|b| b.entries.iter())
                    .filter_map(|e| match &e.target {
                        aemu_core::JumpTarget::File { dir, .. } => Some(dir.clone()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[test]
    fn file_matches_keep_the_newest_folders_only() {
        let mut v = FilesView::default();
        v.set_highlighter(&super::super::app_report::tests::highlighter(&["log"]));
        for i in 0..MAX_FILE_DIRS + 4 {
            list_in(&mut v, &format!("/sdcard/d{i}"), &["a.log", "b.txt"]);
        }
        let dirs = matched_dirs(&v);
        assert_eq!(dirs.len(), MAX_FILE_DIRS);
        assert_eq!(v.rows_hl.entries(), MAX_FILE_DIRS);
        assert!(!dirs.contains("/sdcard/d0"), "the oldest went");
        assert!(dirs.contains(&format!("/sdcard/d{}", MAX_FILE_DIRS + 3)));
    }

    #[test]
    fn file_matches_keep_at_most_the_entry_cap() {
        // Eight words, each in every name: eight entries a row (a word's
        // bucket keeps 500, so one word alone never reaches the cap).
        let words = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let mut v = FilesView::default();
        v.set_highlighter(&super::super::app_report::tests::highlighter(&words));
        let rows = |n: usize| -> Vec<String> { (0..n).map(|i| format!("abcdefgh-{i}")).collect() };
        let some = rows(MAX_FILE_ENTRIES * 3 / 4 / words.len());
        let some: Vec<&str> = some.iter().map(String::as_str).collect();
        list_in(&mut v, "/sdcard/a", &some);
        assert_eq!(v.rows_hl.entries(), some.len() * words.len());
        // A second such folder would pass the cap: the older one goes.
        list_in(&mut v, "/sdcard/b", &some);
        assert_eq!(v.rows_hl.entries(), some.len() * words.len());
        assert_eq!(matched_dirs(&v), ["/sdcard/b".to_string()].into());
        // One folder with more matches than the cap keeps the cap's worth.
        let many = rows(MAX_FILE_ENTRIES * 2 / words.len());
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        list_in(&mut v, "/sdcard/c", &many);
        assert_eq!(v.rows_hl.entries(), MAX_FILE_ENTRIES);
        assert_eq!(matched_dirs(&v), ["/sdcard/c".to_string()].into());
    }

    /// A Files tab viewing `/sdcard/a.txt` ("hello\n") on "Pixel 9", its
    /// text edited when `dirty`.
    fn viewing_edited(dirty: bool) -> FilesView {
        let mut v = FilesView {
            device_name: "Pixel 9".into(),
            ..FilesView::default()
        };
        v.open_found("d", "/sdcard/a.txt", &mut vec![]);
        v.viewer_content(FileContentParts {
            path: "/sdcard/a.txt".into(),
            facts: aemu_core::FileFacts::default(),
            bytes: b"hello\n".to_vec(),
            truncated: false,
            sha256: Some(aemu_core::sha256_hex(b"hello\n")),
        });
        let viewer = v.viewer.as_mut().expect("viewer");
        viewer.settle();
        if dirty {
            viewer.set_text("edited\n");
        }
        v
    }

    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn viewed(v: &FilesView) -> Option<&str> {
        v.viewer.as_ref().map(Viewer::path)
    }

    #[test]
    fn device_stop_keeps_edits_and_disables_save() {
        // A clean viewer goes with the device, as before.
        let mut v = viewing_edited(false);
        v.device_stopped();
        assert!(v.viewer.is_none());
        // Edits: kept, every frame the device stays down.
        let mut v = viewing_edited(true);
        v.device_stopped();
        v.device_stopped();
        assert_eq!(viewed(&v), Some("/sdcard/a.txt"));
        assert!(v.viewer.as_ref().is_some_and(Viewer::is_dirty));
        let viewer = v.viewer.as_ref().expect("viewer");
        assert_eq!(viewer.save_blocked().as_deref(), Some(DEVICE_STOPPED));
        // The note shows as text under the tools row.
        let ctx = egui::Context::default();
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            v.ui(
                ui,
                "d",
                DeviceKind::Research,
                &Busy::default(),
                &mut None,
                &mut vec![],
            );
        });
        assert!(t.iter().any(|s| s == DEVICE_STOPPED), "{t:?}");
        // Closing asks, with Save off for that reason.
        v.close_viewer();
        let p = v.edits_prompt.as_ref().expect("asked");
        assert_eq!(p.blocked.as_deref(), Some(DEVICE_STOPPED));
        let mut out = vec![];
        assert_eq!(v.edits_choice("d", PromptChoice::Save, &mut out), None);
        assert!(out.is_empty(), "nothing written: {out:?}");
        assert_eq!(v.edits_choice("d", PromptChoice::Cancel, &mut out), None);
        // Running again: Save is back, still checked against the opened hash.
        v.device_running();
        let viewer = v.viewer.as_mut().expect("viewer");
        assert_eq!(viewer.save_blocked(), None);
        let mut out = vec![];
        viewer.save_now(false, &mut out).expect("sent");
        match tools_of(&out)[..] {
            [ToolCommand::SaveFile(r)] => {
                assert_eq!(r.opened_sha256, aemu_core::sha256_hex(b"hello\n"));
                assert!(!r.overwrite_changed);
            }
            _ => panic!("one save: {out:?}"),
        }
    }

    #[test]
    fn closing_dirty_file_asks() {
        // No edits: Back closes it.
        let mut v = viewing_edited(false);
        assert_eq!(v.unsaved_edit(), None);
        v.close_viewer();
        assert!(v.viewer.is_none());
        assert!(v.edits_prompt.is_none());
        // Edits: asked first; the file stays open.
        let mut v = viewing_edited(true);
        assert_eq!(v.unsaved_edit().as_deref(), Some("a.txt"));
        v.close_viewer();
        assert_eq!(viewed(&v), Some("/sdcard/a.txt"));
        let p = v.edits_prompt.as_ref().expect("asked");
        assert_eq!(p.then, AfterEdits::CloseFile);
        assert_eq!(p.path, "/sdcard/a.txt");
        assert_eq!(p.device, "Pixel 9");
        // Cancel: nothing changes.
        let mut out = vec![];
        assert_eq!(v.edits_choice("d", PromptChoice::Cancel, &mut out), None);
        assert!(out.is_empty());
        assert!(v.edits_prompt.is_none());
        assert!(v.viewer.as_ref().is_some_and(Viewer::is_dirty));
        // Back (Escape) in the viewer asks too.
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![key(egui::Key::Escape)]);
        assert!(v.edits_prompt.is_some(), "Back asks");
        assert!(v.viewer.is_some());
        // Save: the file is written first, and closes once it is saved.
        let mut out = vec![];
        assert_eq!(v.edits_choice("d", PromptChoice::Save, &mut out), None);
        let request = match tools_of(&out)[..] {
            [ToolCommand::SaveFile(r)] => {
                assert_eq!(r.bytes.as_slice(), b"edited\n");
                assert!(r.backup);
                r.request
            }
            _ => panic!("one save: {out:?}"),
        };
        assert!(v.viewer.is_some(), "open while it saves");
        v.save_update(&aemu_core::ToolUpdate::FileSaved {
            path: "/sdcard/a.txt".into(),
            request,
            sha256: aemu_core::sha256_hex(b"edited\n"),
            backup: None,
            pruned: 0,
        });
        assert_eq!(v.take_edits_done("d", &mut vec![]), None, "closed here");
        assert!(v.viewer.is_none());
        assert!(v.edits_prompt.is_none());
        // A failed save calls the close off; the viewer says why.
        let mut v = viewing_edited(true);
        v.close_viewer();
        let mut out = vec![];
        v.edits_choice("d", PromptChoice::Save, &mut out);
        let request = match tools_of(&out)[..] {
            [ToolCommand::SaveFile(r)] => r.request,
            _ => panic!("one save: {out:?}"),
        };
        v.save_update(&aemu_core::ToolUpdate::SaveConflict {
            path: "/sdcard/a.txt".into(),
            request,
        });
        assert!(v.edits_prompt.is_none());
        assert_eq!(v.take_edits_done("d", &mut vec![]), None);
        assert!(v.viewer.as_ref().is_some_and(Viewer::is_dirty));
    }

    #[test]
    fn opening_another_file_asks() {
        let mut v = viewing_edited(true);
        let mut out = vec![];
        v.open_found("d", "/sdcard/b.txt", &mut out);
        assert!(out.is_empty(), "nothing read yet: {out:?}");
        assert_eq!(viewed(&v), Some("/sdcard/a.txt"));
        assert_eq!(
            v.edits_prompt.as_ref().map(|p| p.then.clone()),
            Some(AfterEdits::Open("/sdcard/b.txt".into()))
        );
        // Discard: the other file opens, nothing is written.
        let mut out = vec![];
        assert_eq!(v.edits_choice("d", PromptChoice::Discard, &mut out), None);
        assert_eq!(viewed(&v), Some("/sdcard/b.txt"));
        assert!(
            matches!(tools_of(&out)[..], [ToolCommand::ReadFile { path }] if path == "/sdcard/b.txt"),
            "{out:?}"
        );
        // No edits: it opens at once.
        let mut v = viewing_edited(false);
        v.open_found("d", "/sdcard/b.txt", &mut vec![]);
        assert_eq!(viewed(&v), Some("/sdcard/b.txt"));
        assert!(v.edits_prompt.is_none());
    }

    #[test]
    fn discard_closes_without_saving() {
        let mut v = viewing_edited(true);
        v.close_viewer();
        let mut out = vec![];
        assert_eq!(v.edits_choice("d", PromptChoice::Discard, &mut out), None);
        assert!(out.is_empty(), "nothing written: {out:?}");
        assert!(v.viewer.is_none());
        assert!(v.edits_prompt.is_none());
        assert_eq!(v.unsaved_edit(), None);
    }

    // ---- The layout: toolbar, path bar, places, status bar, history keys.

    /// One pass of the tab on `device`, `width` wide; returns the commands,
    /// the file picker asked for and every text drawn with its place.
    fn drawn_pass(
        ctx: &egui::Context,
        v: &mut FilesView,
        width: f32,
        device: DeviceKind,
        busy: &Busy,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Option<Pick>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let mut pick = None;
        let mut output = ctx.run_ui(
            crate::panels::table::testing::input((width, 600.0), events),
            |ui| {
                v.ui(ui, "d", device, busy, &mut pick, &mut out);
            },
        );
        output.textures_delta.clear();
        fn walk(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => texts.push((
                    t.galley.text().to_owned(),
                    egui::Rect::from_min_size(t.pos, t.galley.size()),
                )),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        let mut texts = vec![];
        for c in &output.shapes {
            walk(&c.shape, &mut texts);
        }
        (out, pick, texts)
    }

    /// The texts drawn by one pass of the tab (700 wide, Research).
    fn texts_of(ctx: &egui::Context, v: &mut FilesView) -> Vec<(String, egui::Rect)> {
        let busy = Busy::default();
        drawn_pass(ctx, v, 700.0, DeviceKind::Research, &busy, vec![]).2
    }

    /// Where `text` is drawn (panics when it isn't).
    fn place_of(texts: &[(String, egui::Rect)], text: &str) -> egui::Rect {
        texts
            .iter()
            .find(|(t, _)| t == text)
            .map(|(_, r)| *r)
            .unwrap_or_else(|| {
                let all: Vec<&str> = texts.iter().map(|(t, _)| t.as_str()).collect();
                panic!("{text:?} is drawn: {all:?}")
            })
    }

    /// Clicks the text `text` of the tab; returns the commands and the
    /// picker asked for.
    fn click_text(
        ctx: &egui::Context,
        v: &mut FilesView,
        text: &str,
    ) -> (Vec<Command>, Option<Pick>) {
        let at = place_of(&texts_of(ctx, v), text).center();
        let busy = Busy::default();
        let [press, release] = crate::panels::table::testing::click_at(at);
        let (mut out, mut pick, _) = drawn_pass(ctx, v, 700.0, DeviceKind::Research, &busy, press);
        let (more, p, _) = drawn_pass(ctx, v, 700.0, DeviceKind::Research, &busy, release);
        out.extend(more);
        pick = pick.or(p);
        (out, pick)
    }

    /// A key pressed and released with `modifiers`.
    fn key_with(key: Key, modifiers: egui::Modifiers) -> Vec<egui::Event> {
        let event = |pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        };
        vec![event(true), event(false)]
    }

    /// The folders asked for in `out`.
    fn listed(out: &[Command]) -> Vec<&str> {
        tools_of(out)
            .into_iter()
            .filter_map(|c| match c {
                ToolCommand::ListFiles(p) => Some(p.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn toolbar_has_no_back_forward_up_or_new_folder() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let texts = texts_of(&ctx, &mut v);
        let has = |label: &str| texts.iter().any(|(t, _)| t == label);
        for gone in [
            "Back",
            "Forward",
            "Up",
            "New folder",
            "Push files…",
            "Upload…",
            "Columns",
            "Find",
        ] {
            assert!(!has(gone), "{gone:?} is drawn");
        }
        for kept in ["Refresh", "⋯", "Filter names"] {
            assert!(has(kept), "{kept:?} is not drawn");
        }
    }

    #[test]
    fn history_keys_and_mouse_buttons_walk_back_and_forward() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", listing(&["a"]));
        v.go("d", "/sdcard/a".into(), &mut vec![]);
        v.set_listing("/sdcard/a", listing(&["b"]));
        let ctx = settled(&mut v);
        let cmd = egui::Modifiers::COMMAND;
        let out = pass(&ctx, &mut v, key_with(Key::OpenBracket, cmd));
        assert_eq!(listed(&out), ["/sdcard"], "⌘[ goes back");
        v.set_listing("/sdcard", listing(&["a"]));
        let out = pass(&ctx, &mut v, key_with(Key::CloseBracket, cmd));
        assert_eq!(listed(&out), ["/sdcard/a"], "⌘] goes forward");
        v.set_listing("/sdcard/a", listing(&["b"]));
        // Alt+arrows are the list's while it has the keyboard (else the
        // device's).
        let out = pass(&ctx, &mut v, key_with(Key::ArrowLeft, egui::Modifiers::ALT));
        assert!(listed(&out).is_empty(), "{out:?}");
        v.nav.focused = true;
        let out = pass(&ctx, &mut v, key_with(Key::ArrowLeft, egui::Modifiers::ALT));
        assert_eq!(listed(&out), ["/sdcard"], "Alt+Left goes back");
        v.set_listing("/sdcard", listing(&["a"]));
        let out = pass(
            &ctx,
            &mut v,
            key_with(Key::ArrowRight, egui::Modifiers::ALT),
        );
        assert_eq!(listed(&out), ["/sdcard/a"], "Alt+Right goes forward");
        v.set_listing("/sdcard/a", listing(&["b"]));
        // The mouse's back and forward buttons over the tab.
        let at = egui::pos2(350.0, 300.0);
        let mouse = |button, pressed| egui::Event::PointerButton {
            pos: at,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let extra1 = egui::PointerButton::Extra1;
        let extra2 = egui::PointerButton::Extra2;
        let out = pass(
            &ctx,
            &mut v,
            vec![egui::Event::PointerMoved(at), mouse(extra1, true)],
        );
        pass(&ctx, &mut v, vec![mouse(extra1, false)]);
        assert_eq!(listed(&out), ["/sdcard"], "mouse back");
        v.set_listing("/sdcard", listing(&["a"]));
        let out = pass(&ctx, &mut v, vec![mouse(extra2, true)]);
        pass(&ctx, &mut v, vec![mouse(extra2, false)]);
        assert_eq!(listed(&out), ["/sdcard/a"], "mouse forward");
    }

    /// Up left the toolbar: Backspace in the list goes up (plan decision 6),
    /// and only while the list has the keyboard.
    #[test]
    fn backspace_in_the_list_goes_up() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard/a".into(), &mut vec![]);
        v.set_listing("/sdcard/a", listing(&["b"]));
        let ctx = settled(&mut v);
        let backspace = || key_with(Key::Backspace, egui::Modifiers::NONE);
        assert!(listed(&pass(&ctx, &mut v, backspace())).is_empty());
        v.nav.focused = true;
        assert_eq!(listed(&pass(&ctx, &mut v, backspace())), ["/sdcard"]);
        v.set_listing("/sdcard", listing(&["a"]));
        v.go("d", "/".into(), &mut vec![]);
        v.set_listing("/", listing(&["sdcard"]));
        v.nav.focused = true;
        assert!(
            listed(&pass(&ctx, &mut v, backspace())).is_empty(),
            "the root has nothing above it"
        );
    }

    #[test]
    fn refresh_keys_reload() {
        let mut v = shown_view(&["a", "b"]);
        let ctx = settled(&mut v);
        let out = pass(&ctx, &mut v, key_with(Key::F5, egui::Modifiers::NONE));
        assert_eq!(listed(&out), ["/sdcard"], "F5");
        v.set_listing("/sdcard", listing(&["a", "b"]));
        let out = pass(&ctx, &mut v, key_with(Key::R, egui::Modifiers::COMMAND));
        assert_eq!(listed(&out), ["/sdcard"], "⌘R");
        v.set_listing("/sdcard", listing(&["a", "b"]));
        // The Refresh button does the same.
        let (out, _) = click_text(&ctx, &mut v, "Refresh");
        assert_eq!(listed(&out), ["/sdcard"], "Refresh");
        v.set_listing("/sdcard", listing(&["a", "b"]));
        // A text field with the keyboard keeps its keys.
        ctx.memory_mut(|m| m.request_focus(filter_id("d")));
        pass(&ctx, &mut v, vec![]);
        let out = pass(&ctx, &mut v, key_with(Key::F5, egui::Modifiers::NONE));
        assert!(listed(&out).is_empty(), "{out:?}");
    }

    #[test]
    fn breadcrumb_click_goes_and_end_click_edits() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard/Download/x".into(), &mut vec![]);
        v.set_listing("/sdcard/Download/x", listing(&["a"]));
        let ctx = settled(&mut v);
        let (out, _) = click_text(&ctx, &mut v, "Download");
        assert_eq!(listed(&out), ["/sdcard/Download"]);
        v.set_listing("/sdcard/Download", listing(&["x"]));
        pass(&ctx, &mut v, vec![]);
        assert!(!v.path_editing());
        let end = v.path_end.expect("the breadcrumb's end is drawn");
        assert!(end.width() >= 24.0, "{end:?}");
        click(&ctx, &mut v, end.center());
        assert!(v.path_editing(), "the end click edits the path");
        pass(&ctx, &mut v, vec![]);
        assert!(ctx.memory(|m| m.has_focus(path_id("d"))));
        // Escape returns to the breadcrumb.
        pass(&ctx, &mut v, key_with(Key::Escape, egui::Modifiers::NONE));
        pass(&ctx, &mut v, vec![]);
        assert!(!v.path_editing());
        assert!(!ctx.memory(|m| m.has_focus(path_id("d"))));
    }

    #[test]
    fn cmd_l_focuses_path_field() {
        let mut v = shown_view(&["a"]);
        let ctx = settled(&mut v);
        pass(&ctx, &mut v, key_with(Key::L, egui::Modifiers::COMMAND));
        assert!(v.path_editing());
        pass(&ctx, &mut v, vec![]);
        assert!(ctx.memory(|m| m.has_focus(path_id("d"))));
        // The path on show is selected: typing replaces it, Enter goes.
        pass(
            &ctx,
            &mut v,
            vec![egui::Event::Text("/data/local/tmp".into())],
        );
        let out = pass(&ctx, &mut v, key_with(Key::Enter, egui::Modifiers::NONE));
        assert_eq!(listed(&out), ["/data/local/tmp"]);
        assert!(!v.path_editing());
    }

    #[test]
    fn places_show_disabled_reason_as_text() {
        let busy = Busy::default();
        for width in [420.0, 700.0] {
            let mut v = shown_view(&["a"]);
            v.app_context = Some("com.example.app".into());
            v.app_debuggable = Some(false);
            let ctx = egui::Context::default();
            let mut texts = vec![];
            for _ in 0..3 {
                texts = drawn_pass(&ctx, &mut v, width, DeviceKind::PlayStore, &busy, vec![]).2;
            }
            let says = |part: &str| texts.iter().any(|(t, _)| t.contains(part));
            assert!(says(places::NEEDS_ROOT), "{width}: App data says why");
            assert!(
                says(crate::panels::context::DATA_NOT_DEBUGGABLE),
                "{width}: the app's data folder says why"
            );
            for label in [
                "Storage",
                "Download",
                "tmp",
                "App data",
                "This app's storage",
            ] {
                assert!(says(label), "{width}: {label}");
            }
        }
        let p = places::places(DeviceKind::PlayStore, None, None);
        let app_data = p.iter().find(|p| p.label == "App data").expect("App data");
        assert!(!app_data.enabled && app_data.note == Some(places::NEEDS_ROOT));
        let r = places::places(DeviceKind::Research, None, None);
        assert!(r.iter().all(|p| p.enabled && p.note.is_none()));
    }

    #[test]
    fn status_counts_items_and_selected_size() {
        let mut v = FilesView::default();
        let mut l = listing(&["a.bin", "b.bin", "c.bin"]);
        for e in &mut l.entries {
            e.size = Some(1024 * 1024);
        }
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", l);
        assert_eq!(
            v.status_parts(DeviceKind::Research),
            ["3 items", "Read as root"]
        );
        v.nav.click(0, egui::Modifiers::NONE);
        v.nav.click(1, egui::Modifiers::COMMAND);
        assert_eq!(
            v.status_parts(DeviceKind::Research),
            ["3 items", "2 selected, 2.0 MB", "Read as root"]
        );
        // The bar draws them.
        let ctx = settled(&mut v);
        let texts = texts_of(&ctx, &mut v);
        assert!(
            texts.iter().any(|(t, _)| t.contains("2 selected, 2.0 MB")),
            "drawn"
        );
        // Folders have no size: "M selected" alone.
        let mut v = mixed_view();
        v.nav.click(0, egui::Modifiers::NONE);
        assert_eq!(v.status_parts(DeviceKind::Research)[1], "1 selected");
        assert_eq!(status::items_text(1, 1), "1 item");
    }

    #[test]
    fn status_names_access_run_as() {
        let play = DeviceKind::PlayStore;
        assert_eq!(
            status::access_text(play, "/data/data/com.x/files"),
            "Read as com.x (run-as)"
        );
        assert_eq!(
            status::access_text(play, "/sdcard"),
            "Read as the shell user"
        );
        assert_eq!(
            status::access_text(DeviceKind::Research, "/data/data/com.x"),
            "Read as root"
        );
        let mut v = FilesView::default();
        v.go("d", "/data/data/com.x".into(), &mut vec![]);
        v.set_listing("/data/data/com.x", listing(&["files"]));
        assert_eq!(
            v.status_parts(play).last().map(String::as_str),
            Some("Read as com.x (run-as)")
        );
    }

    #[test]
    fn name_filter_hides_rows_but_not_dotdot() {
        let mut v = FilesView::default();
        let mut l = listing(&["..", "alpha", "Beta.txt", "gamma.log"]);
        l.entries[0].kind = FileKind::Dir;
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", l.clone());
        v.set_filter("BET");
        assert_eq!(v.shown_names(), ["..", "Beta.txt"]);
        assert_eq!(v.status_parts(DeviceKind::Research)[0], "2 of 4 items");
        v.set_filter("");
        assert_eq!(v.shown_names().len(), 4);
        // Typed into the field.
        let ctx = settled(&mut v);
        ctx.memory_mut(|m| m.request_focus(filter_id("d")));
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![egui::Event::Text("GAM".into())]);
        assert_eq!(v.shown_names(), ["..", "gamma.log"]);
        // Another folder starts unfiltered.
        v.go("d", "/sdcard/x".into(), &mut vec![]);
        v.set_listing("/sdcard/x", l);
        assert!(v.filter.is_empty());
        assert_eq!(v.shown_names().len(), 4);
    }

    #[test]
    fn database_wait_button_says_cancel() {
        let mut v = shown_view(&["a.db"]);
        v.open_database("d", "/sdcard/a.db".into(), &mut vec![]);
        let mut busy = Busy::default();
        busy.start(aemu_core::keys::db_copy("/sdcard/a.db"));
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            texts = drawn_pass(&ctx, &mut v, 700.0, DeviceKind::Research, &busy, vec![]).2;
        }
        assert!(texts.iter().all(|(t, _)| t != "Back"), "no Back");
        let at = place_of(&texts, "Cancel").center();
        let [press, release] = crate::panels::table::testing::click_at(at);
        drawn_pass(&ctx, &mut v, 700.0, DeviceKind::Research, &busy, press);
        drawn_pass(&ctx, &mut v, 700.0, DeviceKind::Research, &busy, release);
        assert_eq!(v.database_waiting(), None, "Cancel stops waiting");
    }

    /// Back and Forward are in the "⋯" menu (a visible way back for a
    /// trackpad), each with its keys as text, on only with history.
    #[test]
    fn folder_menu_back_forward_follow_history() {
        let mut v = shown_view(&["a"]);
        let ctx = settled(&mut v);
        click_text(&ctx, &mut v, "⋯");
        let texts = texts_of(&ctx, &mut v);
        let has = |t: &str| texts.iter().any(|(x, _)| x == t);
        assert!(has("Back") && has("Forward"), "listed");
        assert!(
            has(&crate::shortcuts::files_back_keys()),
            "Back's keys shown"
        );
        assert!(
            has(&crate::shortcuts::files_forward_keys()),
            "Forward's keys shown"
        );
        // No history: clicking does nothing.
        let (out, _) = click_text(&ctx, &mut v, "Back");
        assert!(listed(&out).is_empty(), "{out:?}");
        // After a move, Back goes back and then Forward is on.
        pass(&ctx, &mut v, key_with(Key::Escape, egui::Modifiers::NONE));
        v.go("d", "/sdcard/a".into(), &mut vec![]);
        v.set_listing("/sdcard/a", listing(&["b"]));
        pass(&ctx, &mut v, vec![]);
        click_text(&ctx, &mut v, "⋯");
        let (out, _) = click_text(&ctx, &mut v, "Back");
        assert_eq!(listed(&out), ["/sdcard"]);
        v.set_listing("/sdcard", listing(&["a"]));
        pass(&ctx, &mut v, vec![]);
        click_text(&ctx, &mut v, "⋯");
        let (out, _) = click_text(&ctx, &mut v, "Forward");
        assert_eq!(listed(&out), ["/sdcard/a"]);
    }

    /// Until the row and folder menus come, the "⋯" button holds what left
    /// the toolbar: New folder, Upload, Find, the extra columns and Compare.
    #[test]
    fn folder_menu_keeps_the_moved_actions_reachable() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        click_text(&ctx, &mut v, "⋯");
        let (_, _) = click_text(&ctx, &mut v, "New folder");
        assert!(v.new_folder.is_some(), "New folder asks for a name");
        v.new_folder = None;
        click_text(&ctx, &mut v, "⋯");
        let (_, pick) = click_text(&ctx, &mut v, "Upload…");
        assert!(
            matches!(&pick, Some(Pick::Push { remote_dir }) if remote_dir == "/sdcard"),
            "{pick:?}"
        );
        click_text(&ctx, &mut v, "⋯");
        click_text(&ctx, &mut v, "Find in this folder");
        assert!(v.find.open);
        pass(&ctx, &mut v, vec![]);
        let texts = texts_of(&ctx, &mut v);
        assert!(texts.iter().any(|(t, _)| t == "Modified in the last"));
        click_text(&ctx, &mut v, "⋯");
        click_text(&ctx, &mut v, "Show more columns");
        assert!(v.show_columns);
        // Compare acts on the selected file.
        v.nav.click(3, egui::Modifiers::NONE);
        pass(&ctx, &mut v, vec![]);
        click_text(&ctx, &mut v, "⋯");
        click_text(&ctx, &mut v, "Mark for Compare");
        assert_eq!(v.compare_mark.as_deref(), Some("/sdcard/b.txt"));
    }
}
