//! The Files list: the columns (Name, Size, Kind and Modified, and the
//! optional Permissions, Owner, Group and SELinux from the header's menu),
//! the ".." row (plan decision 14), the selection, the list's keys and
//! inline rename. Device names are drawn plain (`display_name`), never
//! acted on: every action builds its path from the raw `name`.

use super::keys::{ListKeys, first_starting};
use super::kinds::{KindIcon, kind_icon, kind_of};
use super::*;
use std::collections::BTreeSet;

/// The columns a folder can be sorted by, in the order the table shows
/// them (the last four only when chosen in the header's menu).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileSort {
    #[default]
    Name,
    Size,
    Kind,
    Modified,
    /// The permissions (`ls` mode).
    Mode,
    Owner,
    Group,
    /// The SELinux label.
    Label,
}

impl FileSort {
    pub const ALL: [FileSort; 8] = [
        FileSort::Name,
        FileSort::Size,
        FileSort::Kind,
        FileSort::Modified,
        FileSort::Mode,
        FileSort::Owner,
        FileSort::Group,
        FileSort::Label,
    ];

    /// The columns the header's menu turns on and off.
    pub const OPTIONAL: [FileSort; 4] = [
        FileSort::Mode,
        FileSort::Owner,
        FileSort::Group,
        FileSort::Label,
    ];

    /// The column's place in [`COLUMNS`].
    pub fn column(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }

    pub fn optional(self) -> bool {
        Self::OPTIONAL.contains(&self)
    }

    /// The name an optional column is kept under (`FilesUi::columns`).
    pub fn key(self) -> &'static str {
        match self {
            FileSort::Name => "name",
            FileSort::Size => "size",
            FileSort::Kind => "kind",
            FileSort::Modified => "modified",
            FileSort::Mode => "permissions",
            FileSort::Owner => "owner",
            FileSort::Group => "group",
            FileSort::Label => "selinux",
        }
    }
}

/// The table's columns (in [`FileSort::ALL`] order); the first four always
/// show. In a narrow panel the rightmost go first: SELinux, then Group,
/// Owner and Permissions, then Modified, Kind and Size.
pub const COLUMNS: [Col<'static>; 8] = [
    Col::fill("Name"),
    Col::new("Size", 70.0).numeric().priority(1),
    Col::new("Kind", 100.0).priority(2),
    Col::new("Modified", 124.0).priority(3),
    Col::new("Permissions", 92.0).priority(4),
    Col::new("Owner", 76.0).priority(5),
    Col::new("Group", 76.0).priority(6),
    Col::new("SELinux", 140.0)
        .hover("The item's SELinux context.")
        .priority(7),
];

/// The room kept right of the table for the header's "⋯" column button.
const MORE_STRIP: f32 = 26.0;
/// The ".." row's Kind text.
const DOTDOT_KIND: &str = "Parent folder";
/// A second click on the selected row renames it in place when it comes
/// this long (in seconds) after the first, with the pointer still.
const SLOW_CLICK: std::ops::RangeInclusive<f64> = 0.5..=1.5;
/// How far (in points) the pointer may move between the two clicks.
const SLOW_CLICK_SLOP: f32 = 3.0;
/// Names shown in a delete question for several items; the rest are counted.
const DELETE_NAMES_SHOWN: usize = 5;
/// Said under the column menu's check boxes.
const ALWAYS_SHOWN: &str = "Name, Size, Kind and Modified always show.";

/// Whether `e` is a "." or ".." the device listed itself (the list draws
/// its own "..", and never shows either).
pub(super) fn is_dot(e: &FileEntry) -> bool {
    e.name == "." || e.name == ".."
}

impl FilesView {
    /// Whether the column `sort` shows (the first four always do).
    pub fn column_on(&self, sort: FileSort) -> bool {
        !sort.optional() || self.extra.contains(&sort)
    }

    /// Turns the optional column `sort` on or off. A column turned off that
    /// the folder is sorted by gives the sort back to Name.
    pub fn toggle_column(&mut self, sort: FileSort) {
        if !sort.optional() {
            return;
        }
        let on = !self.extra.contains(&sort);
        self.set_extra(|s| (s == sort).then_some(on));
    }

    /// Turns every optional column on or off.
    pub fn set_all_columns(&mut self, on: bool) {
        self.set_extra(|_| Some(on));
    }

    /// Sets the optional columns: `change(column)` gives its new state, or
    /// `None` to leave it.
    pub(super) fn set_extra(&mut self, change: impl Fn(FileSort) -> Option<bool>) {
        self.extra = FileSort::OPTIONAL
            .into_iter()
            .filter(|s| change(*s).unwrap_or_else(|| self.extra.contains(s)))
            .collect();
        if !self.column_on(self.sort) {
            self.sort = FileSort::Name;
            self.descending = false;
            self.resort();
        }
    }

    /// The columns on show, in table order.
    pub(super) fn shown_sorts(&self) -> Vec<FileSort> {
        FileSort::ALL
            .into_iter()
            .filter(|s| self.column_on(*s))
            .collect()
    }

    /// Whether the list draws a ".." row: a folder is on show and it isn't `/`.
    pub(super) fn has_dotdot(&self) -> bool {
        self.listing.is_some() && !self.shown.trim_end_matches('/').is_empty()
    }

    /// The rows before the first entry (the ".." row, when drawn).
    pub(super) fn row_offset(&self) -> usize {
        usize::from(self.has_dotdot())
    }

    /// The rows drawn: "..", then the entries that pass the filter.
    pub(super) fn row_count(&self) -> usize {
        self.order.len() + self.row_offset()
    }

    /// Whether `row` is the ".." row.
    pub(super) fn is_dotdot_row(&self, row: usize) -> bool {
        self.has_dotdot() && row == 0
    }

    /// The index in `listing` of the entry on `row` (never "..").
    pub(super) fn index_of_row(&self, row: usize) -> Option<usize> {
        let pos = row.checked_sub(self.row_offset())?;
        self.order.get(pos).copied()
    }

    /// The entry on `row` (none for "..").
    pub(super) fn entry_of_row(&self, row: usize) -> Option<&FileEntry> {
        let i = self.index_of_row(row)?;
        self.listing.as_ref()?.entries.get(i)
    }

    /// The row of the entry named `name` (exact), if it shows.
    pub(super) fn row_of_name(&self, name: &str) -> Option<usize> {
        let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
        self.order
            .iter()
            .position(|&i| entries.get(i).is_some_and(|e| e.name == name))
            .map(|p| p + self.row_offset())
    }

    /// The entries chosen in the list (one after a plain click), in the
    /// order shown; never "..".
    pub fn selected_entries(&self) -> Vec<&FileEntry> {
        (0..self.row_count())
            .filter(|&r| self.nav.is_selected(r))
            .filter_map(|r| self.entry_of_row(r))
            .collect()
    }

    /// The names of the rows in the order shown, ".." included.
    #[cfg(test)]
    pub fn row_names(&self) -> Vec<&str> {
        let mut names = Vec::new();
        if self.has_dotdot() {
            names.push("..");
        }
        names.extend(self.shown_names());
        names
    }

    /// What opening `row` does: ".." goes up; a folder or link opens, a
    /// file shows in the viewer.
    pub(super) fn row_action(&self, row: usize) -> Option<RowAction> {
        if self.is_dotdot_row(row) {
            return Some(RowAction::Up);
        }
        open_action(self.entry_of_row(row)?)
    }

    /// The list's own keys of this pass (taken while it has the keyboard).
    pub(super) fn apply_list_keys(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        keys: &ListKeys,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) {
        if keys.cut {
            self.mark_selected(ctx, id, aemu_core::PasteMode::Move);
        } else if keys.copy {
            self.mark_selected(ctx, id, aemu_core::PasteMode::Copy);
        }
        if keys.paste {
            let dest = self.shown.clone();
            self.begin_paste(id, dest, busy, out);
        }
        if keys.select_all {
            self.list_note = None;
            let (from, to) = (self.row_offset(), self.row_count());
            if to > from {
                self.nav.select_rows(from..to);
            }
        }
        if !keys.typed.is_empty() {
            let prefix = self.type_select.push(&keys.typed, keys.time).to_owned();
            let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
            let names = self
                .order
                .iter()
                .filter_map(|&i| entries.get(i))
                .map(|e| e.display_name.as_str());
            if let Some(pos) = first_starting(names, &prefix) {
                let row = pos + self.row_offset();
                self.nav
                    .restore(BTreeSet::from([row]), Some(row), Some(row));
                self.nav.reveal = true;
            }
        }
        if keys.rename {
            self.begin_rename(busy);
        }
        if keys.delete {
            self.ask_delete(id, busy, out);
        }
        if keys.menu {
            self.menu_key = true;
        }
    }

    /// Opens the inline rename of the selected entry (not ".."), or says
    /// why it can't be renamed.
    pub(super) fn begin_rename(&mut self, busy: &Busy) {
        let Some(entry) = self.selected_entry() else {
            return;
        };
        match item_state(entry, &self.shown, busy) {
            Ok(()) => {
                let name = entry.name.clone();
                self.list_note = None;
                self.confirm_delete = None;
                self.rename = Some(NameEdit::renaming(&name));
            }
            Err(reason) => self.list_note = Some(reason.to_owned()),
        }
    }

    /// Asks whether to delete every selected entry (".." never is one).
    /// Nothing is asked when one of them can't be deleted: the note says
    /// which and why.
    pub(super) fn ask_delete(&mut self, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        let entries = self.selected_entries();
        if entries.is_empty() {
            return;
        }
        for e in &entries {
            if let Err(reason) = item_state(e, &self.shown, busy) {
                self.list_note = Some(format!(
                    "{} can't be deleted: {reason}",
                    truncate(&e.display_name, 40)
                ));
                return;
            }
        }
        let items: Vec<(String, FileKind)> =
            entries.iter().map(|e| (e.name.clone(), e.kind)).collect();
        self.list_note = None;
        self.rename = None;
        self.resolved = None;
        if let [(name, _)] = items.as_slice() {
            // One item: its question says where it really is.
            out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::ResolveItem(join(&self.shown, name)),
            });
        }
        self.confirm_delete = Some(items);
    }

    /// A click on `row` with `mods`: selects (with Shift, a range; with
    /// Cmd or Ctrl, one more or one less). Returns whether it was a slow
    /// second click on the only selected row, which renames it in place.
    fn row_clicked(
        &mut self,
        row: usize,
        mods: egui::Modifiers,
        double: bool,
        now: f64,
        pos: Option<egui::Pos2>,
    ) -> bool {
        let sole = self.nav.selection().len() <= 1 && self.nav.selected == Some(row);
        let slow = !double
            && mods.is_none()
            && sole
            && self.last_click.is_some_and(|(r, at, p)| {
                r == row
                    && SLOW_CLICK.contains(&(now - at))
                    && pos.is_some_and(|q| q.distance(p) <= SLOW_CLICK_SLOP)
            });
        self.list_note = None;
        self.nav.click(row, mods);
        self.last_click = if double || slow {
            None
        } else {
            pos.map(|p| (row, now, p))
        };
        slow
    }

    /// The list part of the browser: a new item's name, the folder's
    /// notes and confirmations, the selection line, the table and how its
    /// menus open.
    pub(super) fn list_ui(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        self.new_item_ui(ui, id, out);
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
        if listing.entries.iter().all(is_dot) {
            muted(ui, "This folder is empty.");
            if !self.has_dotdot() {
                return;
            }
        }
        self.delete_question(ui, id, out);
        self.paste_question(ui, id, out);
        if let Some(edit) = self.rename.as_ref() {
            if edit.error {
                muted(ui, BAD_NAME);
            }
            if edit.note {
                muted(ui, PLAIN_NAME_NOTE);
            }
            if let Some(taken) = &edit.taken {
                muted(ui, name_taken_text(taken));
            }
        }
        if let Some(note) = &self.list_note {
            muted(ui, note.as_str());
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
        // One answer to "which columns fit" for the bar, the hint and the
        // table (which leaves room on its right for the "⋯" button).
        let sorts = self.shown_sorts();
        let cols: Vec<Col<'static>> = sorts.iter().map(|s| COLUMNS[s.column()]).collect();
        let bar_width = ui.spacing().scroll.allocated_width();
        let fit = table::fitting_columns(
            &cols,
            (ui.available_width() - MORE_STRIP).max(0.0),
            bar_width,
        );
        ui.add_enabled_ui(!loading, |ui| {
            self.selection_line(ui, &sorts, &fit.visible);
        });
        let mut action = None;
        let total = self.row_count();
        // A text field with the keyboard (the inline rename) keeps Enter,
        // Escape and the arrows.
        let typing = ui.ctx().text_edit_focused();
        // An open menu has the keyboard: Escape closes it (the list keeps
        // the keyboard), its arrows are the menu's.
        if self.menu.is_some()
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape))
        {
            self.menu = None;
        }
        let menu_open = self.menu.is_some();
        let keys = ui.input_mut(|i| {
            if loading || typing || menu_open {
                Default::default()
            } else {
                self.nav.take_keys(i, total, 8)
            }
        });
        if keys.activate
            && let Some(row) = self.nav.selected
        {
            action = self.row_action(row).or(action);
        }
        let sort_at = sorts.iter().position(|s| *s == self.sort);
        if let Some(hint) = sort_at.and_then(|at| table::hidden_sort_hint(&cols, &fit.visible, at))
        {
            muted(ui, hint);
        }
        let mask = self.extra.iter().fold(0u8, |m, s| m | (1 << s.column()));
        let spec = Spec {
            id: Id::unique(("files-table", id, mask)),
            columns: &cols,
            fit: &fit,
            sort: sort_at.map(|at| (at, self.descending)),
            rows: total,
            keyboard: self.nav.focused && !loading,
            scroll_top: std::mem::take(&mut self.scroll_top),
            scroll_bottom: false,
            scroll_row: None,
        };
        let area = ui.available_rect_before_wrap();
        let table_rect = Rect::from_min_max(
            area.min,
            pos2((area.right() - MORE_STRIP).max(area.left()), area.bottom()),
        );
        let mut table_ui = ui.new_child(
            UiBuilder::new()
                .max_rect(table_rect)
                .layout(Layout::top_down(Align::Min)),
        );
        let Some(listing) = &self.listing else {
            return;
        };
        let off = self.row_offset();
        let (order, folder, rename) = (&self.order, self.shown.as_str(), &mut self.rename);
        let hl = Arc::clone(self.rows_hl.hl());
        let marks = &mut self.marks;
        let on: Vec<FileSort> = self.extra.clone();
        let mut toggled: Vec<FileSort> = Vec::new();
        let mut cell_action = None;
        // The row whose "⋯" was clicked, and where the selected row is (the
        // Menu key's menu opens there).
        let mut dots_clicked: Option<(usize, Rect)> = None;
        let mut dots: Vec<(usize, Rect)> = Vec::new();
        // Each drawn row's Name cell (where dragged rows and files go).
        let mut name_cells: Vec<(usize, Rect)> = Vec::new();
        let cursor = self.nav.selected;
        let mut cursor_rect: Option<Rect> = None;
        let t = {
            let mut header_menu = |ui: &mut Ui| {
                if let Some(s) = columns_menu(ui, &on) {
                    toggled.push(s);
                }
            };
            table_ui
                .add_enabled_ui(!loading, |ui| {
                    table::show_with_menus(
                        ui,
                        &spec,
                        &mut self.nav,
                        |ui, row, col| {
                            let Some(&what) = sorts.get(col) else {
                                return;
                            };
                            let mut fill = |ui: &mut Ui| {
                                if off == 1 && row == 0 {
                                    dotdot_cell(ui, what);
                                    return;
                                }
                                let Some(entry) = row
                                    .checked_sub(off)
                                    .and_then(|p| order.get(p))
                                    .and_then(|&i| listing.entries.get(i))
                                else {
                                    return;
                                };
                                let marking = (&mut *marks, &*hl);
                                if let Some(a) =
                                    entry_cell(ui, entry, what, folder, busy, rename, marking)
                                {
                                    cell_action = Some(a);
                                }
                            };
                            if what != FileSort::Name {
                                fill(ui);
                                return;
                            }
                            if cursor == Some(row) {
                                cursor_rect = Some(ui.max_rect());
                            }
                            name_cells.push((row, ui.max_rect().intersect(ui.clip_rect())));
                            // The row's visible "⋯" at the cell's end (the
                            // same menu as a right click).
                            let button = with_dots(ui, fill);
                            dots.push((row, button.rect));
                            if button.clicked() {
                                dots_clicked = Some((row, button.rect));
                            }
                        },
                        |_, _| None::<String>,
                        None,
                        Some(&mut header_menu),
                    )
                })
                .inner
        };
        // The "⋯" button at the end of the header row opens the same menu.
        let header = table::row_stride(ui);
        let more_rect = Rect::from_min_size(
            pos2(table_rect.right() + 2.0, area.top()),
            vec2(MORE_STRIP - 2.0, header),
        );
        let mut more_ui = ui.new_child(
            UiBuilder::new()
                .max_rect(more_rect)
                .layout(Layout::top_down(Align::Center)),
        );
        let more = more_ui.menu_button("⋯", |ui| {
            if let Some(s) = columns_menu(ui, &on) {
                toggled.push(s);
            }
        });
        #[cfg(test)]
        {
            self.header_more = Some(more.response.rect);
        }
        #[cfg(not(test))]
        let _ = more;
        ui.advance_cursor_after_rect(area);
        for s in toggled {
            self.toggle_column(s);
        }
        let double = t.double_clicked;
        if let Some(row) = double {
            // A double click anywhere on a row opens it.
            action = self.row_action(row).or(action);
        }
        if cell_action.is_some() {
            action = cell_action;
        }
        if let Some(i) = t.header_clicked
            && let Some(&sort) = sorts.get(i)
        {
            self.click_column(sort);
        }
        if let Some((row, mods)) = t.clicked {
            let (now, pos) = ui.input(|i| (i.time, i.pointer.interact_pos()));
            if self.row_clicked(row, mods, double.is_some(), now, pos) {
                self.begin_rename(busy);
            }
        }
        // The menus: a right click on a row or on the empty list, a row's
        // "⋯", or the Menu key (Shift+F10) on the selected row.
        let pointer = ui.input(|i| i.pointer.interact_pos());
        // Only a click on this layer: not one on a menu or window above it.
        let on_list = pointer.is_some_and(|p| ui.ctx().layer_id_at(p) == Some(ui.layer_id()));
        let empty_right_click = !loading
            && t.secondary_clicked.is_none()
            && t.hovered
            && on_list
            && ui.input(|i| i.pointer.secondary_clicked());
        if loading {
            self.folder_rows.clear();
        } else {
            self.note_folder_rows(&name_cells, t.rect);
        }
        self.drag_ui(ui, id, t.hovered_row, on_list && !loading, out);
        self.paint_drop_row(ui, &name_cells, t.rect);
        if !loading {
            if let Some(row) = t.secondary_clicked {
                let at = pointer.unwrap_or(t.rect.left_top());
                self.open_row_menu(row, at);
            } else if empty_right_click {
                let at = pointer.unwrap_or(t.rect.left_top());
                self.open_menu(super::menus::MenuTarget::Here, at);
            } else if let Some((row, rect)) = dots_clicked {
                self.open_row_menu(row, rect.left_bottom());
            }
        }
        if std::mem::take(&mut self.menu_key) {
            let at = cursor_rect.map_or(t.rect.left_top(), |r| r.left_bottom());
            match self.nav.selected {
                Some(row) => self.open_row_menu(row, at),
                None => self.open_menu(super::menus::MenuTarget::Here, at),
            }
        }
        focus_ring(ui, t.rect, self.nav.focused && !loading);
        #[cfg(test)]
        {
            self.last_table = Some(t);
            self.row_dots = dots;
        }
        #[cfg(not(test))]
        let _ = dots;
        if let Some(RowAction::CopyPath(name)) = &action {
            ui.ctx().copy_text(join(&self.shown, name));
        } else if let Some(action) = action {
            self.apply(id, action, out);
        }
    }

    /// The question before a delete: one item is named with what it is
    /// (and where, when reached through a link); several are named up to
    /// five, then counted.
    fn delete_question(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let Some(items) = self.confirm_delete.clone() else {
            return;
        };
        let entries = self.listing.as_ref().map_or(&[][..], |l| &l.entries[..]);
        let shown = |name: &str| -> String {
            entries
                .iter()
                .find(|e| e.name == name)
                .map_or(name, |e| e.display_name.as_str())
                .to_owned()
        };
        let text = match items.as_slice() {
            [(name, kind)] => {
                let path = join(&self.shown, name);
                let via = self
                    .resolved
                    .as_ref()
                    .filter(|(p, r)| *p == path && !aemu_core::same_place(p, r))
                    .map(|(_, r)| r.as_str());
                delete_prompt(&shown(name), *kind, via)
            }
            many => {
                let named: Vec<(String, FileKind)> =
                    many.iter().map(|(n, k)| (shown(n), *k)).collect();
                delete_many_prompt(&named)
            }
        };
        let mut answer = None;
        ui.horizontal_wrapped(|ui| {
            ui.add(Label::new(text).wrap());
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
                for (name, _) in &items {
                    out.push(Command::Tool {
                        id: id.to_string(),
                        cmd: ToolCommand::FileOp(FileOpRequest::Delete(join(&self.shown, name))),
                    });
                }
            }
        }
        ui.add_space(4.0);
    }
}

/// The question before deleting several items (`(shown name, kind)`): the
/// first five named (plain, cut), the rest counted.
pub(super) fn delete_many_prompt(items: &[(String, FileKind)]) -> String {
    let n = items.len();
    let mut list = items
        .iter()
        .take(DELETE_NAMES_SHOWN)
        .map(|(name, _)| truncate(&aemu_core::sanitize_line(name, false), 40))
        .collect::<Vec<_>>()
        .join(", ");
    if n > DELETE_NAMES_SHOWN {
        list.push_str(&format!(" and {} more", n - DELETE_NAMES_SHOWN));
    }
    let folders = if items.iter().any(|(_, k)| *k == FileKind::Dir) {
        " Folders go with everything inside them."
    } else {
        ""
    };
    format!("Delete these {n} items: {list}?{folders} This can't be undone.")
}

/// Said when a new name is already taken in the folder (plain, cut).
pub(super) fn name_taken_text(name: &str) -> String {
    format!(
        "An item named {} is already in this folder.",
        truncate(&aemu_core::sanitize_line(name, false), 60)
    )
}

/// The column menu (the header's right click and its "⋯" button): a check
/// box per optional column. Returns the column clicked.
fn columns_menu(ui: &mut Ui, on: &[FileSort]) -> Option<FileSort> {
    let mut clicked = None;
    for s in FileSort::OPTIONAL {
        let mut checked = on.contains(&s);
        if ui
            .checkbox(&mut checked, COLUMNS[s.column()].title)
            .changed()
        {
            clicked = Some(s);
        }
    }
    muted(ui, ALWAYS_SHOWN);
    clicked
}

/// The order of two entries: folders first, then by `sort` (ties by name).
/// Sorting by size compares files only: links and other items come before
/// the files, by name, in either direction.
pub(super) fn compare_entries(
    a: &FileEntry,
    b: &FileEntry,
    sort: FileSort,
    descending: bool,
) -> Ordering {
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
        FileSort::Kind => kind_of(a).1.cmp(&kind_of(b).1),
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

/// The text of an entry's cell in column `sort` (plain, cut).
fn cell_text(entry: &FileEntry, sort: FileSort) -> String {
    match sort {
        FileSort::Name => name_text(entry),
        FileSort::Size => size_text(entry),
        FileSort::Kind => kind_of(entry).1,
        FileSort::Modified => truncate(&entry.modified, 24),
        FileSort::Mode => truncate(&entry.mode, 12),
        FileSort::Owner => truncate(&entry.owner, 32),
        FileSort::Group => truncate(&entry.group, 32),
        FileSort::Label => entry
            .context
            .as_deref()
            .map_or_else(|| "—".to_owned(), |c| truncate(c, 80)),
    }
}

/// The values of the selected item's columns the table leaves out (of the
/// columns `sorts` on show, `visible` of them drawn), for the line under
/// the bar: "Text · -rw-r--r-- · root".
pub(super) fn dropped_text(
    entry: &FileEntry,
    sorts: &[FileSort],
    visible: &[usize],
) -> Option<String> {
    let parts: Vec<String> = sorts
        .iter()
        .enumerate()
        .filter(|(i, s)| **s != FileSort::Name && !visible.contains(i))
        .map(|(_, s)| cell_text(entry, *s))
        .collect();
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// A Name cell with the row's "⋯" button at its right end: the button is
/// drawn first, and `fill` gets the room left of it. Returns the button.
fn with_dots(ui: &mut Ui, fill: impl FnOnce(&mut Ui)) -> egui::Response {
    let height = ui.available_height();
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let button = ui
            .scope(|ui| {
                ui.spacing_mut().interact_size.y = height;
                ui.spacing_mut().button_padding.y = 0.0;
                ui.add(Button::new("⋯").frame(false))
            })
            .inner;
        ui.with_layout(Layout::left_to_right(Align::Center), fill);
        button
    })
    .inner
}

/// Fills one cell of the ".." row: the folder icon and "..", and its kind.
fn dotdot_cell(ui: &mut Ui, what: FileSort) {
    let p = crate::theme::palette_of(ui);
    match what {
        FileSort::Name => {
            ui.spacing_mut().item_spacing.x = 4.0;
            kind_icon(ui, KindIcon::Folder);
            ui.add(Label::new(RichText::new("..").color(p.text)).truncate());
        }
        FileSort::Kind => {
            ui.add(Label::new(RichText::new(DOTDOT_KIND).color(p.muted)).truncate());
        }
        _ => {}
    }
}

/// Fills one cell of an entry's row: the name (with its kind icon, or the
/// rename field), size, kind, date, permissions, owner, group or label.
/// Returns an action from the rename field.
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
        FileSort::Kind => plain_cell(ui, kind_of(entry).1, p.muted),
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
        FileSort::Group => plain_cell(ui, cell_text(entry, FileSort::Group), p.text),
        FileSort::Label => plain_cell(ui, cell_text(entry, FileSort::Label), p.muted),
        FileSort::Name => {
            ui.spacing_mut().item_spacing.x = 4.0;
            kind_icon(ui, kind_of(entry).0);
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
    use super::super::tests::{
        click_text, key_with, listing, mixed_view, pass, pass_with, place_of, settled, texts_of,
    };
    use super::super::{FileSort, FilesView};
    use aemu_core::{Command, DeviceKind, FileKind};
    use egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput};

    fn listed(out: &[Command]) -> Vec<&str> {
        super::super::tests::listed(out)
    }

    fn run(ctx: &egui::Context, v: &mut FilesView, raw: RawInput) -> Vec<Command> {
        let mut out = vec![];
        let mut pick = None;
        let busy = crate::panels::Busy::default();
        let mut output = ctx.run_ui(raw, |ui| {
            v.ui(ui, "d", DeviceKind::Research, &busy, &mut pick, &mut out);
        });
        output.textures_delta.clear();
        out
    }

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

    /// A click at `pos` with `mods` held, pressed at `t`.
    fn click_at(
        ctx: &egui::Context,
        v: &mut FilesView,
        pos: Pos2,
        mods: Modifiers,
        t: f64,
    ) -> Vec<Command> {
        let raw = |mut events: Vec<Event>, t: f64| {
            events.insert(0, Event::ModifiersChanged(mods));
            let mut raw = crate::panels::table::testing::input((700.0, 600.0), events);
            raw.time = Some(t);
            raw
        };
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: mods,
        };
        let mut out = run(ctx, v, raw(vec![Event::PointerMoved(pos), button(true)], t));
        out.extend(run(ctx, v, raw(vec![button(false)], t + 0.02)));
        if mods != Modifiers::NONE {
            let mut done = crate::panels::table::testing::input(
                (700.0, 600.0),
                vec![Event::ModifiersChanged(Modifiers::NONE)],
            );
            done.time = Some(t + 0.04);
            out.extend(run(ctx, v, done));
        }
        out
    }

    fn click_row(
        ctx: &egui::Context,
        v: &mut FilesView,
        row: usize,
        mods: Modifiers,
        t: f64,
    ) -> Vec<Command> {
        let pos = row_at(v, row);
        click_at(ctx, v, pos, mods, t)
    }

    fn chosen(v: &FilesView) -> Vec<&str> {
        v.selected_entries()
            .iter()
            .map(|e| e.name.as_str())
            .collect()
    }

    #[test]
    fn dotdot_is_first_except_at_root() {
        let mut v = mixed_view();
        assert_eq!(
            v.row_names(),
            ["..", "alpha", "Zeta", "a.log", "b.txt", "link"]
        );
        let ctx = settled(&mut v);
        let texts = texts_of(&ctx, &mut v);
        assert!(place_of(&texts, "..").top() < place_of(&texts, "alpha").top());
        assert_eq!(v.last_table.as_ref().expect("table").cells.len() / 4, 6);
        // The root has nothing above it.
        let mut v = FilesView::default();
        v.go("d", "/".into(), &mut vec![]);
        v.set_listing("/", listing(&["sdcard", "data"]));
        assert_eq!(v.row_names(), ["data", "sdcard"]);
        let ctx = settled(&mut v);
        let texts = texts_of(&ctx, &mut v);
        assert!(texts.iter().all(|(t, _)| t != ".."), "no .. at /");
        // A device that lists ".." itself gets no second one.
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", listing(&["..", ".", "a"]));
        assert_eq!(v.row_names(), ["..", "a"]);
    }

    #[test]
    fn dotdot_never_sorted_or_filtered() {
        let mut v = mixed_view();
        for sort in [
            FileSort::Size,
            FileSort::Kind,
            FileSort::Modified,
            FileSort::Name,
        ] {
            v.click_column(sort);
            assert_eq!(v.row_names()[0], "..", "{sort:?}");
            v.click_column(sort);
            assert_eq!(v.row_names()[0], "..", "{sort:?} reversed");
        }
        v.set_filter("zzz");
        assert_eq!(v.row_names(), [".."], "the filter never hides ..");
        // The loop left Name reversed.
        v.set_filter(".");
        assert_eq!(v.row_names(), ["..", "b.txt", "a.log"], "nor matches it");
    }

    #[test]
    fn dotdot_enter_opens_parent() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard/a".into(), &mut vec![]);
        v.set_listing("/sdcard/a", listing(&["b"]));
        let ctx = settled(&mut v);
        v.nav.click(0, Modifiers::NONE);
        let out = pass(&ctx, &mut v, key_with(Key::Enter, Modifiers::NONE));
        assert_eq!(listed(&out), ["/sdcard"]);
        // A double click on it too.
        let mut v = FilesView::default();
        v.go("d", "/sdcard/a".into(), &mut vec![]);
        v.set_listing("/sdcard/a", listing(&["b"]));
        let ctx = settled(&mut v);
        let mut out = click_row(&ctx, &mut v, 0, Modifiers::NONE, 1.0);
        out.extend(click_row(&ctx, &mut v, 0, Modifiers::NONE, 1.1));
        assert_eq!(listed(&out), ["/sdcard"]);
    }

    #[test]
    fn dotdot_cannot_be_renamed_or_deleted() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        click_row(&ctx, &mut v, 0, Modifiers::NONE, 1.0);
        assert!(v.nav.focused && v.nav.is_selected(0));
        assert!(chosen(&v).is_empty(), "never in the selection");
        pass(&ctx, &mut v, key_with(Key::F2, Modifiers::NONE));
        assert!(v.rename.is_none(), "F2");
        let out = pass(&ctx, &mut v, key_with(Key::Delete, Modifiers::NONE));
        assert!(
            v.confirm_delete.is_none() && out.is_empty(),
            "Delete: {out:?}"
        );
        pass(&ctx, &mut v, key_with(Key::Backspace, Modifiers::COMMAND));
        assert!(v.confirm_delete.is_none(), "⌘⌫");
        // A slow second click doesn't rename it either.
        click_row(&ctx, &mut v, 0, Modifiers::NONE, 2.0);
        click_row(&ctx, &mut v, 0, Modifiers::NONE, 2.8);
        assert!(v.rename.is_none(), "slow click");
        // With another item chosen, only that one is asked about.
        click_row(&ctx, &mut v, 4, Modifiers::COMMAND, 4.0);
        assert_eq!(chosen(&v), ["b.txt"]);
        pass(&ctx, &mut v, key_with(Key::Delete, Modifiers::NONE));
        assert_eq!(
            v.confirm_delete,
            Some(vec![("b.txt".to_owned(), FileKind::File)])
        );
    }

    #[test]
    fn header_click_sorts_and_reverses_with_arrow() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let kind = v.last_table.as_ref().expect("table").header[FileSort::Kind.column()];
        click_at(&ctx, &mut v, kind.center(), Modifiers::NONE, 1.0);
        assert_eq!((v.sort, v.descending), (FileSort::Kind, false));
        assert_eq!(
            v.row_names(),
            ["..", "alpha", "Zeta", "link", "a.log", "b.txt"]
        );
        let arrow_in_kind = |v: &FilesView| {
            let arrow = v
                .last_table
                .as_ref()
                .and_then(|t| t.arrow)
                .expect("an arrow");
            kind.contains(arrow.center())
        };
        let texts = texts_of(&ctx, &mut v);
        place_of(&texts, "↑");
        assert!(arrow_in_kind(&v), "the arrow is in Kind's title");
        click_at(&ctx, &mut v, kind.center(), Modifiers::NONE, 2.0);
        assert_eq!((v.sort, v.descending), (FileSort::Kind, true));
        assert_eq!(
            v.row_names(),
            ["..", "alpha", "Zeta", "a.log", "b.txt", "link"],
            "reversed, folders still first (ties by name)"
        );
        let texts = texts_of(&ctx, &mut v);
        place_of(&texts, "↓");
        assert!(arrow_in_kind(&v));
        assert!(texts.iter().all(|(t, _)| t != "↑"));
    }

    #[test]
    fn folders_first_in_both_directions() {
        let mut v = mixed_view();
        for sort in [
            FileSort::Name,
            FileSort::Size,
            FileSort::Kind,
            FileSort::Modified,
        ] {
            for _ in 0..2 {
                v.click_column(sort);
                let rows = v.row_names();
                let mut first: Vec<&str> = rows[1..3].to_vec();
                first.sort_unstable();
                assert_eq!(first, ["Zeta", "alpha"], "{sort:?} {}", v.descending);
            }
        }
        v.sort = FileSort::Name;
        v.descending = true;
        v.set_filter("");
        assert_eq!(
            v.row_names(),
            ["..", "Zeta", "alpha", "link", "b.txt", "a.log"]
        );
    }

    #[test]
    fn optional_columns_from_header_menu_are_kept() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        let titles =
            |v: &FilesView| -> Vec<usize> { v.last_table.as_ref().expect("table").visible.clone() };
        assert_eq!(titles(&v).len(), 4, "Name, Size, Kind, Modified");
        // A right click on a title opens the column menu.
        let name = v.last_table.as_ref().expect("table").header[0];
        let [press, release] = crate::panels::table::testing::right_click_at(name.center());
        pass(&ctx, &mut v, press);
        pass(&ctx, &mut v, release);
        let texts = texts_of(&ctx, &mut v);
        for item in ["Permissions", "Owner", "Group", "SELinux"] {
            place_of(&texts, item);
        }
        click_text(&ctx, &mut v, "Owner");
        assert!(v.column_on(FileSort::Owner) && !v.column_on(FileSort::Mode));
        pass(&ctx, &mut v, key_with(Key::Escape, Modifiers::NONE));
        // A wide panel has room for it (a narrow one leaves it to the line
        // under the bar, as for every column).
        let busy = crate::panels::Busy::default();
        for _ in 0..2 {
            pass_with(&ctx, &mut v, 1100.0, &busy, vec![]);
        }
        let shown: Vec<&str> = titles(&v)
            .iter()
            .map(|&i| super::COLUMNS[v.shown_sorts()[i].column()].title)
            .collect();
        assert_eq!(shown, ["Name", "Size", "Kind", "Modified", "Owner"]);
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![]);
        // The "⋯" button on the header row opens the same menu.
        let more = v.header_more.expect("drawn");
        let table = v.last_table.as_ref().expect("table").header[0];
        assert!(
            (more.center().y - table.center().y).abs() < table.height(),
            "on the header row: {more:?} {table:?}"
        );
        click_at(&ctx, &mut v, more.center(), Modifiers::NONE, 3.0);
        click_text(&ctx, &mut v, "Permissions");
        assert!(v.column_on(FileSort::Mode));
        // Kept by name, and taken back.
        let kept = v.ui_state();
        assert_eq!(
            kept.columns,
            Some(vec!["permissions".to_owned(), "owner".to_owned()])
        );
        let mut again = FilesView::default();
        again.restore_ui(&kept);
        assert!(again.column_on(FileSort::Mode) && again.column_on(FileSort::Owner));
        assert!(!again.column_on(FileSort::Group) && !again.column_on(FileSort::Label));
        // The earlier "all or none" switch still loads.
        let mut old = FilesView::default();
        old.restore_ui(&aemu_core::FilesUi {
            show_columns: Some(true),
            ..Default::default()
        });
        assert!(
            [
                FileSort::Mode,
                FileSort::Owner,
                FileSort::Group,
                FileSort::Label
            ]
            .iter()
            .all(|s| old.column_on(*s))
        );
        // The interim folder menu no longer holds them.
        click_text(&ctx, &mut v, "⋯");
        let texts = texts_of(&ctx, &mut v);
        assert!(texts.iter().all(|(t, _)| t != "Show more columns"));
    }

    #[test]
    fn shift_and_cmd_click_select() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        click_row(&ctx, &mut v, 1, Modifiers::NONE, 1.0);
        assert_eq!(chosen(&v), ["alpha"]);
        click_row(&ctx, &mut v, 3, Modifiers::SHIFT, 2.0);
        assert_eq!(chosen(&v), ["alpha", "Zeta", "a.log"]);
        click_row(&ctx, &mut v, 5, Modifiers::COMMAND, 3.0);
        assert_eq!(chosen(&v), ["alpha", "Zeta", "a.log", "link"]);
        click_row(&ctx, &mut v, 2, Modifiers::COMMAND, 4.0);
        assert_eq!(chosen(&v), ["alpha", "a.log", "link"]);
        // A Shift range over ".." leaves it out.
        click_row(&ctx, &mut v, 2, Modifiers::NONE, 5.0);
        click_row(&ctx, &mut v, 0, Modifiers::SHIFT, 6.0);
        assert_eq!(chosen(&v), ["alpha", "Zeta"]);
        assert_eq!(v.status_parts(DeviceKind::Research)[1], "2 selected");
    }

    #[test]
    fn cmd_a_selects_all_but_dotdot() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        click_row(&ctx, &mut v, 2, Modifiers::NONE, 1.0);
        pass(&ctx, &mut v, key_with(Key::A, Modifiers::COMMAND));
        assert_eq!(chosen(&v), ["alpha", "Zeta", "a.log", "b.txt", "link"]);
        assert!(!v.nav.is_selected(0), ".. stays out");
        // Not without the keyboard.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        pass(&ctx, &mut v, key_with(Key::A, Modifiers::COMMAND));
        assert!(chosen(&v).is_empty());
    }

    #[test]
    fn slow_second_click_renames_in_place() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        click_row(&ctx, &mut v, 4, Modifiers::NONE, 5.0);
        assert!(v.rename.is_none(), "one click selects");
        click_row(&ctx, &mut v, 4, Modifiers::NONE, 5.8);
        assert_eq!(v.rename.as_ref().map(|e| e.name.as_str()), Some("b.txt"));
        // The field is in the row.
        pass(&ctx, &mut v, vec![]);
        let t = v.last_table.as_ref().expect("table");
        let cell = t
            .cells
            .iter()
            .find(|(r, c, _)| *r == 4 && *c == 0)
            .map(|(_, _, rect)| *rect)
            .expect("row 4");
        let texts = texts_of(&ctx, &mut v);
        assert!(
            texts
                .iter()
                .any(|(t, r)| t == "b.txt" && cell.contains(r.center())),
            "the name is edited in its row"
        );
        // Too slow, too fast, or moved: no rename.
        for (second, moved) in [(1.7, 0.0), (0.3, 0.0), (0.8, 30.0)] {
            let mut v = mixed_view();
            let ctx = settled(&mut v);
            let at = row_at(&v, 4);
            click_at(&ctx, &mut v, at, Modifiers::NONE, 10.0);
            let to = at + egui::vec2(moved, 0.0);
            click_at(&ctx, &mut v, to, Modifiers::NONE, 10.0 + second);
            assert!(v.rename.is_none(), "{second} s, moved {moved}");
        }
    }

    fn renames(out: &[Command]) -> Vec<(&str, &str)> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd:
                        aemu_core::ToolCommand::FileOp(aemu_core::FileOpRequest::Rename {
                            path,
                            new_name,
                        }),
                    ..
                } => Some((path.as_str(), new_name.as_str())),
                _ => None,
            })
            .collect()
    }

    /// Names are compared without case (storage may not tell "b" from
    /// "B"), as T1's paste conflicts are.
    #[test]
    fn rename_to_case_variant_of_other_name_refused() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", listing(&["a.txt", "B.txt"]));
        let mut out = vec![];
        v.apply("d", super::RowAction::Rename("a.txt".into()), &mut out);
        v.apply("d", super::RowAction::RenameTo("b.txt".into()), &mut out);
        assert!(renames(&out).is_empty(), "{out:?}");
        let edit = v.rename.as_ref().expect("the field stays open");
        assert_eq!(edit.taken.as_deref(), Some("b.txt"));
        assert_eq!(
            super::name_taken_text("b.txt"),
            "An item named b.txt is already in this folder."
        );
    }

    #[test]
    fn rename_own_case_change_allowed() {
        let mut v = FilesView::default();
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", listing(&["a.txt", "B.txt"]));
        let mut out = vec![];
        v.apply("d", super::RowAction::Rename("a.txt".into()), &mut out);
        v.apply("d", super::RowAction::RenameTo("A.txt".into()), &mut out);
        assert_eq!(renames(&out), [("/sdcard/a.txt", "A.txt")]);
        assert!(v.rename.is_none());
    }

    #[test]
    fn hostile_names_are_drawn_plain_in_the_list() {
        let mut v = FilesView::default();
        let mut l = listing(&["x"]);
        let raw = "a\u{202e}b\u{1b}[31mc.txt";
        l.entries[0].name = raw.into();
        l.entries[0].display_name = aemu_core::sanitize_line(raw, false);
        l.entries[0].kind = FileKind::Symlink;
        l.entries[0].link_target = Some(aemu_core::sanitize_line("/t/\u{202e}x", false));
        v.go("d", "/sdcard".into(), &mut vec![]);
        v.set_listing("/sdcard", l);
        let ctx = settled(&mut v);
        let texts = texts_of(&ctx, &mut v);
        let all: String = texts.iter().map(|(t, _)| t.as_str()).collect();
        assert!(
            !all.contains('\u{202e}') && !all.contains('\u{1b}'),
            "{all:?}"
        );
        assert!(all.contains("ab\u{241b}[31mc.txt"), "{all:?}");
        assert!(all.contains("Link to /t/x"), "{all:?}");
    }
}
