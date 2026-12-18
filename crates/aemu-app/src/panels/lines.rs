//! Line-by-line output shared by the tabs that show plain device text (the
//! adb tab): rows of untrusted text, drawn as plain single-line labels.

use crate::theme;
use aemu_core::{Command, Highlighter, Mark, ToolCommand};
use egui::{Label, RichText, ScrollArea, Ui};
use std::collections::VecDeque;

/// The longest line that can be typed (the core refuses more).
pub const SHELL_INPUT_MAX: usize = 4_096;

/// Shown when a typed line holds a line break or NUL.
pub const ONE_LINE: &str = "Enter one line; run several commands one after another.";

/// A row of the output: a line you typed (kept apart, so device output
/// can't pass as one) or a line from the device, with its highlight marks
/// (see [`super::adb::AdbView::set_highlighter`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Echo(String),
    Out(String, Option<Box<[Mark]>>),
    /// A line of ours (the adb tab's exit code, where files were saved).
    Note(String),
}

impl Row {
    #[cfg(test)]
    pub fn text(&self) -> &str {
        match self {
            Row::Echo(t) | Row::Out(t, _) | Row::Note(t) => t,
        }
    }
}

/// The output rows: monospace, one line each, scrolling both ways (long lines
/// are read by scrolling sideways) and sticking to the bottom. Only the rows
/// on screen are built; device lines with marks are painted with `hl`.
/// `scroll_x` scrolls sideways to that offset (tests).
pub(super) fn output_ui(
    ui: &mut Ui,
    salt: (&str, &str),
    output: &VecDeque<Row>,
    hl: Option<&Highlighter>,
    height: f32,
    scroll_x: Option<f32>,
) -> egui::scroll_area::ScrollAreaOutput<()> {
    super::list_background(ui, height);
    let p = theme::palette_of(ui);
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    // `show_rows` adds the spacing between rows itself; each row is one
    // monospace label, exactly this tall.
    let row_height = ui.fonts_mut(|f| f.row_height(&font));
    let mut area = ScrollArea::both();
    if let Some(x) = scroll_x {
        area = area.horizontal_scroll_offset(x);
    }
    area.id_salt(salt)
        .max_height(height)
        .auto_shrink([false, false])
        .stick_to_bottom(true)
        .show_rows(ui, row_height, output.len(), |ui, range| {
            for row in output.range(range) {
                let text: egui::WidgetText = match row {
                    Row::Echo(t) => RichText::new(t.as_str())
                        .monospace()
                        .strong()
                        .color(p.accent)
                        .into(),
                    Row::Out(t, Some(marks)) if let Some(hl) = hl => {
                        super::marks::marked_text(ui, t, marks, hl, true)
                    }
                    Row::Out(t, _) => RichText::new(t.as_str()).monospace().into(),
                    Row::Note(t) => RichText::new(t.as_str())
                        .monospace()
                        .italics()
                        .weak()
                        .into(),
                };
                ui.add(Label::new(text).extend());
            }
        })
}

/// Draws a row of a `show_rows` list with `add` (laid out by `layout`),
/// taking exactly `height` (plus the spacing) of the list however tall its
/// contents are: the scroll area counts on it, and a list scrolled to the end
/// ends at the bottom of the view. The row is as wide as its contents, so a
/// list can still scroll sideways.
pub(super) fn fixed_row<R>(
    ui: &mut Ui,
    height: f32,
    layout: egui::Layout,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let rect = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), height));
    let mut row = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(layout));
    let clip = ui.clip_rect();
    row.set_clip_rect(clip.intersect(egui::Rect::from_x_y_ranges(clip.x_range(), rect.y_range())));
    let inner = add(&mut row);
    let width = row.min_rect().width().max(rect.width());
    ui.allocate_rect(
        egui::Rect::from_min_size(rect.min, egui::vec2(width, height)),
        egui::Sense::hover(),
    );
    inner
}

pub(super) fn tool(id: &str, cmd: ToolCommand) -> Command {
    Command::Tool {
        id: id.to_string(),
        cmd,
    }
}

/// Where the first text that `want` accepts was drawn in `shapes`, if one
/// was (tests of the scrolling lists).
#[cfg(test)]
pub(super) fn text_rect(
    shapes: &[egui::epaint::ClippedShape],
    want: impl Fn(&str) -> bool,
) -> Option<egui::Rect> {
    fn walk(shape: &egui::Shape, want: &dyn Fn(&str) -> bool) -> Option<egui::Rect> {
        match shape {
            egui::Shape::Text(t) if want(t.galley.text()) => {
                Some(egui::Rect::from_min_size(t.pos, t.galley.size()))
            }
            egui::Shape::Vec(v) => v.iter().find_map(|s| walk(s, want)),
            _ => None,
        }
    }
    shapes.iter().find_map(|c| walk(&c.shape, &want))
}

/// How far apart the rows of a list are drawn, per row: from the top of the
/// text `texts[0]` (row `rows[0]`) to that of `texts[1]` (row `rows[1]`).
#[cfg(test)]
pub(super) fn row_step(
    shapes: &[egui::epaint::ClippedShape],
    texts: [&str; 2],
    rows: [usize; 2],
) -> f32 {
    let top = |t: &str| {
        text_rect(shapes, |s| s == t)
            .unwrap_or_else(|| panic!("{t:?} is drawn"))
            .top()
    };
    (top(texts[1]) - top(texts[0])) / (rows[1] - rows[0]) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_output_stuck_to_the_bottom_fills_the_view() {
        let output: VecDeque<Row> = (0..500)
            .map(|i| Row::Out(format!("out {i}"), None))
            .collect();
        let ctx = egui::Context::default();
        let height = 300.0;
        let (mut top, mut row) = (0.0, 0.0);
        let mut last = None;
        // A few passes, so sticking to the bottom has settled.
        for _ in 0..4 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 600.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                top = ui.cursor().top();
                row = ui.text_style_height(&egui::TextStyle::Monospace);
                output_ui(ui, ("adb-output", "d"), &output, None, height, None);
            });
            out.textures_delta.clear();
            last = text_rect(&out.shapes, |t| t == "out 499");
        }
        let last = last.expect("the newest line is drawn").bottom();
        let bottom = top + height;
        assert!(
            bottom - last <= row + 4.0,
            "the newest line ends at {last}, the view at {bottom} (a row is {row})"
        );
        assert!(last <= bottom + 1.0, "the newest line ends below the view");
    }

    #[test]
    fn marked_output_rows_are_painted() {
        use aemu_core::{HighlightColor, HighlightWord, PresetColor};
        let words = [HighlightWord {
            pattern: "apple".into(),
            regex: false,
            match_case: false,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }];
        let hl = Highlighter::compile(&words, 1).0;
        let text = "an apple".to_string();
        let marks = hl.marks(&text).into_boxed_slice();
        let output = VecDeque::from([Row::Out(text, Some(marks))]);
        let ctx = egui::Context::default();
        let mut found = None;
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 300.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                output_ui(ui, ("adb-output", "d"), &output, Some(&hl), 200.0, None);
            });
            out.textures_delta.clear();
            fn walk(shape: &egui::Shape, found: &mut Option<Vec<egui::Color32>>) {
                match shape {
                    egui::Shape::Text(t) if t.galley.text() == "an apple" => {
                        *found = Some(
                            t.galley
                                .job
                                .sections
                                .iter()
                                .map(|s| s.format.background)
                                .collect(),
                        );
                    }
                    egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, found)),
                    _ => {}
                }
            }
            for c in &out.shapes {
                walk(&c.shape, &mut found);
            }
        }
        let bg = super::super::marks::background(HighlightColor::Preset(PresetColor::Yellow));
        assert_eq!(found, Some(vec![egui::Color32::TRANSPARENT, bg]));
    }

    #[test]
    fn a_long_line_scrolls_sideways() {
        let output: VecDeque<Row> = VecDeque::from([Row::Out("x".repeat(1_000), None)]);
        let ctx = egui::Context::default();
        let mut content = 0.0;
        let mut offset = 0.0;
        // In a 400 point wide window the first pass scrolls right and the
        // second reads where it is. An area that only scrolls up and down
        // stays at 0.
        for scroll_x in [Some(300.0), None] {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 300.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                let o = output_ui(ui, ("shell-output", "d"), &output, None, 200.0, scroll_x);
                content = o.content_size.x;
                offset = o.state.clamped_offset().x;
            });
            out.textures_delta.clear();
        }
        assert!(content > 1_000.0, "{content}");
        assert!(offset > 0.0, "{offset}");
    }
}
