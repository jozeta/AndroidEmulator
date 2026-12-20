//! The Files tab's path bar: a breadcrumb, one button per folder of the
//! path; a click on its empty end (or ⌘L / Ctrl+L) turns it into the path
//! field, where Enter opens the folder typed and Escape returns to the
//! breadcrumb. Folder names come from the device: the buttons show their
//! plain form, cut to length, and act on the exact path.

use super::{FilesView, PATH_LIMIT, crumbs, path_id};
use crate::widgets::truncate;
use egui::{Button, Key, Sense, TextEdit, Ui, vec2};

/// Characters of a folder's name on its button.
const CRUMB_LIMIT: usize = 24;
/// The narrowest empty end left to click.
const MIN_END: f32 = 24.0;

/// What the path bar asked for in one pass.
#[derive(Debug, Default)]
pub(super) struct PathBarOut {
    /// The folder to open.
    pub target: Option<String>,
    /// Why the typed path was not taken.
    pub refused: Option<&'static str>,
}

/// A rough width of a crumb's button and the separator after it, for
/// choosing how many of the last crumbs fit.
fn crumb_width(label: &str) -> f32 {
    label.chars().count().min(CRUMB_LIMIT + 1) as f32 * 7.0 + 22.0
}

/// How many crumbs from the start are left out so the rest fit in `width`
/// (the last one always shows).
fn dropped(labels: &[String], width: f32) -> usize {
    let mut used = 0.0;
    let mut kept = 0;
    for label in labels.iter().rev() {
        let w = crumb_width(label);
        if kept > 0 && used + w > width - MIN_END - 30.0 {
            break;
        }
        used += w;
        kept += 1;
    }
    labels.len() - kept
}

impl FilesView {
    /// Turns the path bar into the path field, with the focus and the path
    /// on show selected (⌘L, or a click on the empty end).
    pub fn begin_path_edit(&mut self) {
        let path = self.path.clone();
        self.set_edit(&path);
        self.path_refused = None;
        self.path_editing = true;
        self.focus_path = true;
    }

    /// Whether the path bar shows the path field.
    #[cfg(test)]
    pub fn path_editing(&self) -> bool {
        self.path_editing
    }

    /// Draws the path bar `width` wide.
    pub(super) fn path_bar(&mut self, ui: &mut Ui, id: &str, width: f32) -> PathBarOut {
        let mut out = PathBarOut::default();
        if self.path_editing {
            self.path_field(ui, id, width, &mut out);
        } else {
            self.breadcrumb(ui, width, &mut out);
        }
        out
    }

    fn path_field(&mut self, ui: &mut Ui, id: &str, width: f32, out: &mut PathBarOut) {
        let field_id = path_id(id);
        let field = ui.add(
            TextEdit::singleline(&mut self.edit)
                .id(field_id)
                .hint_text("Folder on the device")
                .char_limit(PATH_LIMIT)
                .desired_width(width),
        );
        if std::mem::take(&mut self.focus_path) {
            field.request_focus();
            if let Some(mut state) = TextEdit::load_state(ui.ctx(), field_id) {
                state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::select_all_str(&self.edit)));
                state.store(ui.ctx(), field_id);
            }
        }
        if field.changed() {
            self.edit_changed();
        }
        if field.lost_focus() {
            if ui.input(|i| i.key_pressed(Key::Enter)) && !self.edit.is_empty() {
                match self.submitted_path() {
                    Ok(path) => {
                        self.path_editing = false;
                        out.target = Some(path);
                    }
                    Err(reason) => {
                        // Stays the field, to fix the path.
                        out.refused = Some(reason);
                        self.focus_path = true;
                    }
                }
            } else {
                // Escape, or a click elsewhere: back to the breadcrumb.
                self.path_editing = false;
                self.path_refused = None;
                let path = self.path.clone();
                self.set_edit(&path);
            }
        }
    }

    fn breadcrumb(&mut self, ui: &mut Ui, width: f32, out: &mut PathBarOut) {
        let crumbs = crumbs(&self.path);
        let labels: Vec<String> = crumbs.iter().map(|(l, _)| l.clone()).collect();
        let skip = dropped(&labels, width);
        let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
        let height = ui.spacing().interact_size.y;
        let frame = egui::Frame::new()
            .stroke(stroke)
            .corner_radius(4.0)
            .inner_margin(egui::Margin::symmetric(2, 0));
        frame.show(ui, |ui| {
            // The frame adds its margin (2 a side) and stroke (1 a side).
            ui.set_width((width - 6.0).max(MIN_END));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if skip > 0
                    && let Some((_, path)) = crumbs.get(skip - 1)
                    && ui.add(Button::new("…").small().frame(false)).clicked()
                {
                    out.target = Some(path.clone());
                }
                for (i, (label, path)) in crumbs.iter().enumerate().skip(skip) {
                    if i > skip || skip > 0 {
                        ui.weak("›");
                    }
                    let button = Button::new(truncate(label, CRUMB_LIMIT))
                        .small()
                        .frame(false);
                    if ui.add(button).clicked() {
                        out.target = Some(path.clone());
                    }
                }
                let rest = ui.available_width().max(MIN_END);
                let (_rect, response) = ui.allocate_exact_size(vec2(rest, height), Sense::click());
                #[cfg(test)]
                {
                    self.path_end = Some(_rect);
                }
                if response.clicked() {
                    self.begin_path_edit();
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_paths_keep_their_last_folders() {
        let labels: Vec<String> = (0..30).map(|i| format!("folder{i:02}")).collect();
        let skip = dropped(&labels, 300.0);
        assert!(skip > 0 && skip < labels.len(), "{skip}");
        assert_eq!(dropped(&labels[..2], 600.0), 0);
        // The last one shows however narrow.
        assert_eq!(dropped(&labels, 10.0), labels.len() - 1);
    }
}
