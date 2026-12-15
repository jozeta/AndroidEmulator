//! Line-by-line output shared by the tabs that show plain device text (the
//! adb tab): rows of untrusted text, drawn as plain single-line labels.

use crate::theme;
use aemu_core::{Command, ToolCommand};
use egui::{Label, RichText, ScrollArea, Ui};
use std::collections::VecDeque;

/// The most lines kept in the input history.
pub const SHELL_HISTORY: usize = 100;
/// The longest line that can be typed (the core refuses more).
pub const SHELL_INPUT_MAX: usize = 4_096;

/// Shown when a typed line holds a line break or NUL.
pub const ONE_LINE: &str = "Enter one line; run several commands one after another.";

/// A row of the output: a line you typed (kept apart, so device output
/// can't pass as one) or a line from the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Echo(String),
    Out(String),
    /// A line of ours (the adb tab's exit code, where files were saved).
    Note(String),
}

impl Row {
    #[cfg(test)]
    pub fn text(&self) -> &str {
        match self {
            Row::Echo(t) | Row::Out(t) | Row::Note(t) => t,
        }
    }
}

/// The output rows: monospace, one line each, scrolling both ways (long lines
/// are read by scrolling sideways) and sticking to the bottom. Only the rows
/// on screen are built. `scroll_x` scrolls sideways to that offset (tests).
pub(super) fn output_ui(
    ui: &mut Ui,
    salt: (&str, &str),
    output: &VecDeque<Row>,
    height: f32,
    scroll_x: Option<f32>,
) -> egui::scroll_area::ScrollAreaOutput<()> {
    super::list_background(ui, height);
    let p = theme::palette_of(ui);
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let row_height = ui.fonts_mut(|f| f.row_height(&font)) + ui.spacing().item_spacing.y;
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
                let text = match row {
                    Row::Echo(t) => RichText::new(t.as_str())
                        .monospace()
                        .strong()
                        .color(p.accent),
                    Row::Out(t) => RichText::new(t.as_str()).monospace(),
                    Row::Note(t) => RichText::new(t.as_str()).monospace().italics().weak(),
                };
                ui.add(Label::new(text).extend());
            }
        })
}

pub(super) fn tool(id: &str, cmd: ToolCommand) -> Command {
    Command::Tool {
        id: id.to_string(),
        cmd,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_line_scrolls_sideways() {
        let output: VecDeque<Row> = VecDeque::from([Row::Out("x".repeat(1_000))]);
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
                let o = output_ui(ui, ("shell-output", "d"), &output, 200.0, scroll_x);
                content = o.content_size.x;
                offset = o.state.clamped_offset().x;
            });
            out.textures_delta.clear();
        }
        assert!(content > 1_000.0, "{content}");
        assert!(offset > 0.0, "{offset}");
    }
}
