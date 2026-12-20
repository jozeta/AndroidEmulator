//! Drag and drop in the Files list. Files dropped from Finder or Explorer
//! are uploaded (the window's Push, which never replaces anything) into the
//! folder row under the pointer, else into the folder on show; the row is
//! lit while files are dragged over it. Selected rows dragged onto a folder
//! row ask the same Move question as a Paste (`PastePlan` first, then the
//! confirm); nothing moves before the click.

use super::*;
use aemu_core::PasteMode;
use std::path::PathBuf;

/// Said when a drop carried no file paths (a drop from a browser, say).
pub const NO_PATHS: &str = "Drop files from Finder or Explorer";
/// How far (in points) a press must move before it drags rows: egui's own
/// click distance, so a drag is never also a click.
const DRAG_START: f32 = 6.0;

/// The paths of the files dropped; an empty list for no drop, and
/// [`NO_PATHS`] when files came without any path. Files without a path are
/// left out of a drop that has others.
pub fn dropped_paths(files: &[egui::DroppedFileHandle]) -> Result<Vec<PathBuf>, &'static str> {
    let paths: Vec<PathBuf> = files
        .iter()
        .map(|f| f.path())
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .collect();
    if paths.is_empty() && !files.is_empty() {
        Err(NO_PATHS)
    } else {
        Ok(paths)
    }
}

/// Rows pressed on, and dragged once the pointer has moved far enough.
#[derive(Clone)]
pub(super) struct RowDrag {
    /// The row pressed on.
    row: usize,
    /// The names dragged (the selection, or the row pressed alone).
    names: Vec<String>,
    start: egui::Pos2,
    active: bool,
}

impl std::fmt::Debug for RowDrag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowDrag")
            .field("items", &self.names.len())
            .field("active", &self.active)
            .finish()
    }
}

impl FilesView {
    /// Where files dropped at `pos` go: the folder row there, else the
    /// folder on show; none until a folder has arrived.
    pub fn drop_folder_at(&self, pos: Option<egui::Pos2>) -> Option<String> {
        let here = self.push_folder()?;
        let row = pos.and_then(|p| self.folder_rows.iter().find(|(r, _)| r.contains(p)));
        Some(row.map_or(here, |(_, name)| join(&self.shown, name)))
    }

    /// A row that dragged items or files can go into: a folder (or a
    /// link, which opens as one) with a usable name.
    fn folder_row(&self, row: usize) -> Option<&FileEntry> {
        self.entry_of_row(row)
            .filter(|e| matches!(e.kind, FileKind::Dir | FileKind::Symlink) && is_usable(e))
    }

    /// Notes the folder rows drawn this pass (`name_cells`: each row's Name
    /// cell), widened to the whole table.
    pub(super) fn note_folder_rows(&mut self, name_cells: &[(usize, Rect)], table: Rect) {
        self.folder_rows = name_cells
            .iter()
            .filter_map(|&(row, cell)| {
                let name = self.folder_row(row)?.name.clone();
                Some((Rect::from_x_y_ranges(table.x_range(), cell.y_range()), name))
            })
            .collect();
    }

    /// Dragging rows onto a folder, and files from the Mac over one: the
    /// row under the pointer is lit, and dropped rows ask to move there.
    /// `hovered` is the row under the pointer this pass; `on_list` whether
    /// the pointer is on the list (not on a menu above it).
    pub(super) fn drag_ui(
        &mut self,
        ui: &Ui,
        id: &str,
        hovered: Option<usize>,
        on_list: bool,
        out: &mut Vec<Command>,
    ) {
        self.drop_row = None;
        let (pressed, down, released, pos, files) = ui.input(|i| {
            (
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.pointer.primary_released(),
                i.pointer.interact_pos(),
                !i.raw.hovered_files.is_empty(),
            )
        });
        if files {
            // Files from the Mac: where they would go.
            self.drop_row = hovered.filter(|&r| self.folder_row(r).is_some());
        }
        let typing = ui.ctx().text_edit_focused() || self.rename.is_some();
        if pressed && on_list && !self.loading && !typing && self.drag.is_none() {
            if let (Some(row), Some(start)) = (hovered, pos)
                && let Some(entry) = self.entry_of_row(row)
            {
                let names = if self.nav.is_selected(row) {
                    self.selected_entries()
                        .iter()
                        .map(|e| e.name.clone())
                        .collect()
                } else {
                    vec![entry.name.clone()]
                };
                self.drag = Some(RowDrag {
                    row,
                    names,
                    start,
                    active: false,
                });
            }
            return;
        }
        let Some(mut drag) = self.drag.take() else {
            return;
        };
        if !drag.active && down && pos.is_some_and(|p| p.distance(drag.start) > DRAG_START) {
            drag.active = true;
            if !self.nav.is_selected(drag.row) {
                self.nav.click(drag.row, egui::Modifiers::NONE);
            }
            self.nav.focused = true;
        }
        let target = hovered.filter(|_| drag.active && on_list).filter(|&r| {
            self.folder_row(r)
                .is_some_and(|e| !drag.names.contains(&e.name))
        });
        if down {
            if drag.active {
                ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                self.drop_row = target;
            }
            self.drag = Some(drag);
            return;
        }
        // Released this pass (not a drag left over from a pass the list
        // wasn't drawn in): onto a folder, the Move question.
        if !released {
            return;
        }
        if let Some(name) = target
            .and_then(|r| self.folder_row(r))
            .map(|e| e.name.clone())
        {
            let usable = self
                .listing
                .as_ref()
                .map_or(&[][..], |l| &l.entries[..])
                .iter()
                .filter(|e| drag.names.contains(&e.name))
                .all(is_usable);
            if !usable {
                self.list_note = Some(format!("Can't move: {UNUSABLE_NAME}"));
                return;
            }
            let items = drag.names.iter().map(|n| join(&self.shown, n)).collect();
            let dest = join(&self.shown, &name);
            self.ask_paste(id, PasteMode::Move, items, dest, false, out);
        }
    }

    /// Lights the row `drop_row` (its whole width) in the accent colour.
    pub(super) fn paint_drop_row(&self, ui: &Ui, name_cells: &[(usize, Rect)], table: Rect) {
        let Some(row) = self.drop_row else {
            return;
        };
        if let Some((_, cell)) = name_cells.iter().find(|(r, _)| *r == row) {
            let rect = Rect::from_x_y_ranges(table.x_range(), cell.y_range());
            let p = crate::theme::palette_of(ui);
            ui.painter().rect_stroke(
                rect,
                4.0,
                egui::Stroke::new(2.0, p.accent),
                egui::StrokeKind::Inside,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::FilesView;
    use super::super::tests::{mixed_view, pass, settled, tools_of};
    use super::*;
    use aemu_core::{Command, PasteMode, ToolCommand};
    use egui::{Modifiers, Pos2};
    use std::path::PathBuf;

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

    fn pushed(out: &[Command]) -> Vec<(Vec<PathBuf>, String)> {
        tools_of(out)
            .into_iter()
            .filter_map(|c| match c {
                ToolCommand::Push { local, remote_dir } => {
                    Some((local.clone(), remote_dir.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn upload(v: &FilesView, at: Option<Pos2>) -> Vec<(Vec<PathBuf>, String)> {
        let folder = v.drop_folder_at(at);
        pushed(&crate::panels::drop_commands(
            "d",
            crate::panels::DropPlan::Push(vec![PathBuf::from("/tmp/x.txt")]),
            folder,
        ))
    }

    #[test]
    fn drop_on_folder_row_uploads_there() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // alpha is row 1, Zeta row 2, link row 5 (a link opens as a folder).
        let at = row_at(&v, 1);
        assert_eq!(
            upload(&v, Some(at)),
            [(
                vec![PathBuf::from("/tmp/x.txt")],
                "/sdcard/alpha".to_owned()
            )]
        );
        assert_eq!(
            v.drop_folder_at(Some(row_at(&v, 2))).as_deref(),
            Some("/sdcard/Zeta")
        );
        // Anywhere along the row counts, not only on its name.
        let table = v.last_table.as_ref().expect("table").rect;
        let right = egui::pos2(table.right() - 30.0, at.y);
        assert_eq!(
            v.drop_folder_at(Some(right)).as_deref(),
            Some("/sdcard/alpha")
        );
        // A file row and ".." are not targets: the folder on show is.
        assert_eq!(
            v.drop_folder_at(Some(row_at(&v, 4))).as_deref(),
            Some("/sdcard")
        );
        assert_eq!(
            v.drop_folder_at(Some(row_at(&v, 0))).as_deref(),
            Some("/sdcard")
        );
        // Files dragged over a folder row light it up.
        let hover = egui::RawInput {
            hovered_files: vec![egui::HoveredFile {
                path: Some("/tmp/x.txt".into()),
                mime: String::new(),
            }],
            ..crate::panels::table::testing::input(
                (700.0, 600.0),
                vec![egui::Event::PointerMoved(at)],
            )
        };
        let mut out = vec![];
        let mut pick = None;
        let busy = crate::panels::Busy::default();
        let mut output = ctx.run_ui(hover, |ui| {
            v.ui(
                ui,
                "d",
                aemu_core::DeviceKind::Research,
                &busy,
                &mut pick,
                &mut out,
            );
        });
        output.textures_delta.clear();
        assert_eq!(v.drop_row, Some(1));
        pass(&ctx, &mut v, vec![]);
        assert_eq!(v.drop_row, None, "gone with the files");
    }

    #[test]
    fn drop_on_list_uploads_to_folder_on_show() {
        let mut v = mixed_view();
        settled(&mut v);
        let table = v.last_table.as_ref().expect("table").rect;
        let below = egui::pos2(table.center().x, table.bottom() - 20.0);
        assert_eq!(
            upload(&v, Some(below)),
            [(vec![PathBuf::from("/tmp/x.txt")], "/sdcard".to_owned())]
        );
        // Where the pointer is isn't known: the folder on show.
        assert_eq!(v.drop_folder_at(None).as_deref(), Some("/sdcard"));
        // No folder yet: nowhere (the window says so).
        assert_eq!(FilesView::default().drop_folder_at(None), None);
    }

    #[derive(Debug)]
    struct Pathless;

    impl egui::DroppedFile for Pathless {
        fn path(&self) -> &std::path::Path {
            std::path::Path::new("")
        }

        fn bytes(&self) -> Result<Vec<u8>, String> {
            Ok(b"x".to_vec())
        }
    }

    #[test]
    fn drop_without_paths_says_so() {
        assert_eq!(NO_PATHS, "Drop files from Finder or Explorer");
        let none: Vec<egui::DroppedFileHandle> = vec![std::sync::Arc::new(Pathless)];
        assert_eq!(dropped_paths(&none), Err(NO_PATHS));
        let empty: Vec<egui::DroppedFileHandle> = vec![];
        assert_eq!(dropped_paths(&empty), Ok(vec![]), "no drop at all");
    }

    #[test]
    fn drag_rows_to_folder_asks_move() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // b.txt (row 4) onto alpha (row 1).
        let (from, to) = (row_at(&v, 4), row_at(&v, 1));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        pass(
            &ctx,
            &mut v,
            vec![egui::Event::PointerMoved(from), button(from, true)],
        );
        let mid = from + (to - from) / 2.0;
        pass(&ctx, &mut v, vec![egui::Event::PointerMoved(mid)]);
        pass(&ctx, &mut v, vec![egui::Event::PointerMoved(to)]);
        assert_eq!(v.drop_row, Some(1), "the folder lights up");
        let out = pass(&ctx, &mut v, vec![button(to, false)]);
        let plans: Vec<_> = tools_of(&out)
            .into_iter()
            .filter_map(|c| match c {
                ToolCommand::PastePlan { items, dest, mode } => {
                    Some((items.clone(), dest.clone(), *mode))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            plans,
            [(
                vec!["/sdcard/b.txt".to_owned()],
                "/sdcard/alpha".to_owned(),
                PasteMode::Move
            )]
        );
        assert_eq!(v.drop_row, None);
        assert!(v.clipboard.is_none(), "a drag never marks");
        // The same confirm as a Paste.
        v.paste_plan(
            "/sdcard/alpha",
            PasteMode::Move,
            &["/sdcard/b.txt".to_owned()],
            &[],
            None,
        );
        let texts = super::super::tests::texts_of(&ctx, &mut v);
        assert!(
            texts
                .iter()
                .any(|(t, _)| t == "Move 1 item to /sdcard/alpha?"),
            "{texts:?}"
        );
        // Onto a file: nothing is asked.
        v.paste = None;
        let (from, to) = (row_at(&v, 4), row_at(&v, 3));
        pass(
            &ctx,
            &mut v,
            vec![egui::Event::PointerMoved(from), button(from, true)],
        );
        pass(&ctx, &mut v, vec![egui::Event::PointerMoved(to)]);
        assert_eq!(v.drop_row, None);
        let out = pass(&ctx, &mut v, vec![button(to, false)]);
        assert!(
            !tools_of(&out)
                .iter()
                .any(|c| matches!(c, ToolCommand::PastePlan { .. })),
            "{out:?}"
        );
        assert!(v.paste.is_none());
    }
}
