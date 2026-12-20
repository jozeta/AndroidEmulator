//! Keyboard use of a panel list. The device screen owns the keyboard; a list
//! takes it only once one of its rows was clicked (`focused`), and gives it
//! back on Escape, on a click on the device screen, or when the tab changes.
//! While it has it: Up/Down move the selection, PageUp/PageDown/Home/End
//! move further, Enter is the row's main action.
//!
//! Rows are chosen by click: a plain click selects one row, Shift-click the
//! range from the anchor (the last row clicked without Shift), and
//! Cmd-click (macOS) or Ctrl-click (Windows) adds or removes one row. Lists
//! that act on one row only read `selected` (the row clicked or moved to);
//! with one row chosen the highlight is exactly `selected`, so a list that
//! sets `selected` itself keeps working as before.

use egui::{InputState, Key, Modifiers};
use std::collections::BTreeSet;

#[derive(Debug, Default, Clone)]
pub struct ListNav {
    /// The list has the keyboard (a row was clicked).
    pub focused: bool,
    /// The selected row (an index into the rows shown): the row clicked or
    /// moved to last.
    pub selected: Option<usize>,
    /// The rows chosen by clicks (see [`ListNav::click`]).
    selection: BTreeSet<usize>,
    /// Where a Shift-click range starts.
    anchor: Option<usize>,
    /// The row to scroll into view, set when the selection moved by key.
    pub reveal: bool,
    /// The scroll offset and the height of the view the last time it was drawn.
    pub offset: f32,
    pub view: f32,
}

/// What the keys of one pass asked for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NavKeys {
    /// Enter was pressed: the main action of the selected row.
    pub activate: bool,
}

impl ListNav {
    /// A row was clicked with `mods` held: select it (or a range, or add or
    /// remove it) and take the keyboard.
    pub fn click(&mut self, row: usize, mods: Modifiers) {
        self.focused = true;
        // A list that set `selected` itself has that as the only row.
        if self.selection.len() <= 1 {
            self.selection = self.selected.into_iter().collect();
        }
        if mods.shift {
            let from = self.anchor.or(self.selected).unwrap_or(row);
            let range = from.min(row)..=from.max(row);
            self.selection = range.collect();
            self.anchor = Some(from);
            self.selected = Some(row);
        } else if mods.command {
            if self.selection.remove(&row) {
                self.selected = self.selection.iter().next_back().copied();
            } else {
                self.selection.insert(row);
                self.selected = Some(row);
            }
            self.anchor = Some(row);
        } else {
            self.selection = BTreeSet::from([row]);
            self.anchor = Some(row);
            self.selected = Some(row);
        }
    }

    /// The rows chosen by clicks (one row after a plain click).
    pub fn selection(&self) -> &BTreeSet<usize> {
        &self.selection
    }

    /// Whether row `row` shows as selected: one of several rows chosen, or
    /// else the selected row.
    pub fn is_selected(&self, row: usize) -> bool {
        if self.selection.len() > 1 {
            self.selection.contains(&row)
        } else {
            self.selected == Some(row)
        }
    }

    /// Where a Shift-click range starts.
    pub fn anchor(&self) -> Option<usize> {
        self.anchor
    }

    /// Sets the chosen rows, the selected row and the anchor (a list whose
    /// rows move keeps its choice by item and puts it back each pass).
    pub fn restore(
        &mut self,
        selection: BTreeSet<usize>,
        selected: Option<usize>,
        anchor: Option<usize>,
    ) {
        self.selection = selection;
        self.selected = selected;
        self.anchor = anchor;
    }

    /// Chooses every row of `rows` (Select all). The selected row stays
    /// when it is one of them, else the first; the anchor is the first.
    pub fn select_rows(&mut self, rows: std::ops::Range<usize>) {
        if rows.is_empty() {
            return;
        }
        if !self.selected.is_some_and(|r| rows.contains(&r)) {
            self.selected = Some(rows.start);
        }
        self.anchor = Some(rows.start);
        self.selection = rows.collect();
    }

    /// Gives the keyboard back to the device screen.
    pub fn release(&mut self) {
        self.focused = false;
    }

    /// Takes the navigation keys of this pass (only while `focused`) from
    /// `input`, so they reach neither a widget nor the device. `len` rows,
    /// `page` rows per page.
    pub fn take_keys(&mut self, input: &mut InputState, len: usize, page: usize) -> NavKeys {
        let mut keys = NavKeys::default();
        if !self.focused {
            return keys;
        }
        let mut press = |key| input.consume_key(Modifiers::NONE, key);
        if press(Key::Escape) {
            self.release();
            return keys;
        }
        let page = page.max(1);
        let last = len.saturating_sub(1);
        let mut to = self.selected;
        let mut moved = false;
        for (key, step) in [
            (Key::ArrowDown, Step::By(1)),
            (Key::ArrowUp, Step::By(-1)),
            (Key::PageDown, Step::By(page as i64)),
            (Key::PageUp, Step::By(-(page as i64))),
            (Key::Home, Step::To(0)),
            (Key::End, Step::To(last)),
        ] {
            if press(key) && len > 0 {
                moved = true;
                to = Some(match (step, to) {
                    (Step::To(i), _) => i,
                    (Step::By(d), None) if d > 0 => 0,
                    (Step::By(_), None) => last,
                    (Step::By(d), Some(i)) => (i as i64 + d).clamp(0, last as i64) as usize,
                });
            }
        }
        if press(Key::Enter) {
            keys.activate = self.selected.is_some();
        }
        if moved {
            self.selected = to;
            self.selection = to.into_iter().collect();
            self.anchor = to;
            self.reveal = true;
        }
        keys
    }

    /// `area`, scrolled so that a selection moved by key is in view; rows of
    /// `row_height` (with the spacing between them).
    pub fn scroll(&mut self, area: egui::ScrollArea, row_height: f32) -> egui::ScrollArea {
        match self.reveal_offset(row_height, self.offset, self.view) {
            Some(y) => area.vertical_scroll_offset(y),
            None => area,
        }
    }

    /// Notes where the list scrolled to (call with what it returned).
    pub fn seen<R>(&mut self, out: &egui::scroll_area::ScrollAreaOutput<R>) {
        self.offset = out.state.clamped_offset().y;
        self.view = out.inner_rect.height();
    }

    /// The scroll offset that brings the selected row (rows of `row_height`)
    /// into a view of `view_height` that is now at `offset`, if it isn't in
    /// it. Clears the request.
    pub fn reveal_offset(&mut self, row_height: f32, offset: f32, view_height: f32) -> Option<f32> {
        if !std::mem::take(&mut self.reveal) {
            return None;
        }
        let i = self.selected? as f32;
        let (top, bottom) = (i * row_height, (i + 1.0) * row_height);
        if top < offset {
            Some(top)
        } else if bottom > offset + view_height {
            Some(bottom - view_height)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
enum Step {
    By(i64),
    To(usize),
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, RawInput};

    /// Runs `f` on the input state of a pass that got `keys`.
    fn with_keys<R>(keys: &[Key], f: impl FnOnce(&mut InputState) -> R) -> (R, usize) {
        let ctx = egui::Context::default();
        let events = keys
            .iter()
            .map(|k| Event::Key {
                key: *k,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            })
            .collect();
        let mut result = None;
        let mut left = 0;
        let mut f = Some(f);
        let mut output = ctx.run_ui(
            RawInput {
                events,
                ..Default::default()
            },
            |ui| {
                if let Some(f) = f.take() {
                    ui.ctx().input_mut(|i| result = Some(f(i)));
                }
                left = ui.ctx().input(|i| i.events.len());
            },
        );
        output.textures_delta.clear();
        (result.expect("ran"), left)
    }

    fn nav(selected: Option<usize>, focused: bool) -> ListNav {
        ListNav {
            focused,
            selected,
            ..Default::default()
        }
    }

    #[test]
    fn a_list_without_the_keyboard_leaves_every_key_alone() {
        let mut n = nav(Some(1), false);
        let (keys, left) = with_keys(&[Key::ArrowDown, Key::Enter], |i| n.take_keys(i, 5, 3));
        assert_eq!(keys, NavKeys::default());
        assert_eq!((n.selected, left), (Some(1), 2));
    }

    #[test]
    fn arrows_and_pages_move_the_selection_and_stay_inside_the_list() {
        let mut n = nav(None, true);
        let (_, left) = with_keys(&[Key::ArrowDown], |i| n.take_keys(i, 10, 4));
        assert_eq!((n.selected, left), (Some(0), 0), "keys are consumed");
        with_keys(&[Key::PageDown], |i| n.take_keys(i, 10, 4));
        assert_eq!(n.selected, Some(4));
        with_keys(&[Key::End], |i| n.take_keys(i, 10, 4));
        assert_eq!(n.selected, Some(9));
        with_keys(&[Key::ArrowDown], |i| n.take_keys(i, 10, 4));
        assert_eq!(n.selected, Some(9));
        with_keys(&[Key::Home], |i| n.take_keys(i, 10, 4));
        assert_eq!(n.selected, Some(0));
        with_keys(&[Key::ArrowUp], |i| n.take_keys(i, 10, 4));
        assert_eq!(n.selected, Some(0));
        assert!(n.reveal);
    }

    #[test]
    fn up_in_an_unselected_list_starts_at_the_end_and_an_empty_list_stays_empty() {
        let mut n = nav(None, true);
        with_keys(&[Key::ArrowUp], |i| n.take_keys(i, 6, 3));
        assert_eq!(n.selected, Some(5));
        let mut n = nav(None, true);
        with_keys(&[Key::ArrowDown], |i| n.take_keys(i, 0, 3));
        assert_eq!(n.selected, None);
    }

    #[test]
    fn enter_activates_only_a_selected_row_and_escape_gives_the_keyboard_back() {
        let mut n = nav(Some(2), true);
        let (keys, _) = with_keys(&[Key::Enter], |i| n.take_keys(i, 5, 3));
        assert!(keys.activate);
        let mut n = nav(None, true);
        let (keys, _) = with_keys(&[Key::Enter], |i| n.take_keys(i, 5, 3));
        assert!(!keys.activate);
        let (_, left) = with_keys(&[Key::Escape], |i| n.take_keys(i, 5, 3));
        assert!(!n.focused);
        assert_eq!(left, 0, "Escape doesn't reach the device as Back");
    }

    #[test]
    fn the_selected_row_is_scrolled_into_view_only_when_it_is_out_of_it() {
        let mut n = nav(Some(10), true);
        n.reveal = true;
        // Rows of 20: row 10 spans 200..220; the view shows 0..100.
        assert_eq!(n.reveal_offset(20.0, 0.0, 100.0), Some(120.0));
        assert_eq!(n.reveal_offset(20.0, 0.0, 100.0), None, "asked once");
        n.reveal = true;
        assert_eq!(n.reveal_offset(20.0, 180.0, 100.0), None, "already in view");
        n.selected = Some(2);
        n.reveal = true;
        assert_eq!(n.reveal_offset(20.0, 180.0, 100.0), Some(40.0));
    }

    fn set(rows: &[usize]) -> BTreeSet<usize> {
        rows.iter().copied().collect()
    }

    #[test]
    fn click_shift_click_and_cmd_click_select() {
        let shift = Modifiers::SHIFT;
        let mut n = ListNav::default();
        n.click(2, Modifiers::NONE);
        assert_eq!((n.selection(), n.selected), (&set(&[2]), Some(2)));
        assert!(n.focused);
        // Shift-click: the range from the anchor, either way.
        n.click(5, shift);
        assert_eq!((n.selection(), n.selected), (&set(&[2, 3, 4, 5]), Some(5)));
        n.click(0, shift);
        assert_eq!(n.selection(), &set(&[0, 1, 2]), "the anchor stays at 2");
        // Cmd (macOS) or Ctrl (Windows): add or remove one row.
        n.click(7, Modifiers::COMMAND);
        assert_eq!((n.selection(), n.selected), (&set(&[0, 1, 2, 7]), Some(7)));
        n.click(1, Modifiers::COMMAND);
        assert_eq!(n.selection(), &set(&[0, 2, 7]));
        assert!(!n.is_selected(1) && n.is_selected(7) && n.is_selected(0));
        // Cmd-click sets the anchor: Shift-click ranges from there.
        n.click(9, shift);
        assert_eq!(n.selection(), &set(&[1, 2, 3, 4, 5, 6, 7, 8, 9]));
        // A plain click starts over.
        n.click(4, Modifiers::NONE);
        assert_eq!(n.selection(), &set(&[4]));
        // Removing the last row with Cmd leaves nothing selected.
        n.click(4, Modifiers::COMMAND);
        assert!(n.selection().is_empty());
        assert_eq!(n.selected, None);
        // A Shift-click with no anchor yet starts at the row selected.
        let mut n = nav(Some(3), false);
        n.click(1, shift);
        assert_eq!(n.selection(), &set(&[1, 2, 3]));
    }

    #[test]
    fn existing_single_select_tables_unchanged() {
        // A plain click is what the one-row lists (Processes, Files, Apps,
        // Logcat) use; they read and write `selected` only.
        let mut n = ListNav::default();
        n.click(3, Modifiers::NONE);
        assert_eq!(n.selected, Some(3));
        assert!(n.focused);
        assert!(n.is_selected(3));
        // The list moves the selection itself (it follows its item):
        // the highlight follows, nothing else stays lit.
        n.selected = Some(6);
        assert!(n.is_selected(6) && !n.is_selected(3));
        // Keys move one row and the highlight with it.
        with_keys(&[Key::ArrowDown], |i| n.take_keys(i, 10, 4));
        assert_eq!(n.selected, Some(7));
        assert!(n.is_selected(7) && !n.is_selected(6) && !n.is_selected(3));
        assert_eq!(n.selection(), &set(&[7]));
        n.selected = None;
        assert!((0..10).all(|i| !n.is_selected(i)));
    }
}
