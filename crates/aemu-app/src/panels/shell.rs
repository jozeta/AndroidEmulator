//! The Shell tab: a root shell on Research devices, one line at a time.
//! Output is untrusted device text: it is shown as plain single-line
//! labels, control characters (escape sequences included) are replaced by
//! visible placeholders and never interpreted, and the buffer keeps the
//! newest [`SHELL_MAX_LINES`] lines.

use crate::theme;
use crate::widgets::muted;
use aemu_core::{Command, ToolCommand, UserError};
use egui::{Align, Id, Key, Label, Layout, Modifiers, RichText, ScrollArea, TextEdit, Ui};
use std::collections::VecDeque;

/// The most output lines kept.
pub const SHELL_MAX_LINES: usize = 2_000;
/// The most lines kept in the input history.
pub const SHELL_HISTORY: usize = 100;
/// The longest line that can be typed (the core refuses more).
pub const SHELL_INPUT_MAX: usize = 4_096;
/// Characters of an output line kept; the rest is cut.
const LINE_LIMIT: usize = 4_000;

/// Shown under the header.
pub const SHELL_HINT: &str = "Root shell. Each line runs in one session; there's no Ctrl-C, so use Restart shell to stop a command that keeps running.";

/// The id of the input field of device `device`'s Shell tab.
pub fn input_id(device: &str) -> Id {
    Id::unique(("shell-input", device))
}

#[derive(Debug, Default)]
pub struct ShellView {
    pub output: VecDeque<String>,
    pub input: String,
    pub history: Vec<String>,
    /// The history entry the input shows while walking it with the arrows.
    pub history_pos: Option<usize>,
    /// An `OpenShell` was sent and the session hasn't ended.
    pub open: bool,
    /// The session ended (or couldn't start) while the device runs.
    pub ended: bool,
    /// Why the session couldn't start, if it couldn't.
    pub failure: Option<String>,
}

/// A device output line as plain text: control characters (an escape
/// sequence's ESC included) become their visible "control picture", text
/// direction overrides are dropped, and a long line is cut.
fn sanitize(line: String) -> String {
    let plain = line
        .chars()
        .filter(|c| !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .map(|c| match c {
            '\t' => c,
            '\u{7f}' => '\u{2421}',
            c if c.is_control() && (c as u32) < 0x20 => {
                char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}')
            }
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .take(LINE_LIMIT + 1);
    let mut text: String = plain.collect();
    if text.chars().count() > LINE_LIMIT {
        text = text.chars().take(LINE_LIMIT).collect();
        text.push('…');
    }
    text
}

impl ShellView {
    /// Takes the typed line: trailing whitespace is dropped, an empty line
    /// is nothing. The line is echoed into the output and kept in the
    /// history (unless it repeats the last entry); the input is cleared.
    pub fn submit(&mut self) -> Option<String> {
        let line = self.input.trim_end().to_string();
        self.input.clear();
        self.history_pos = None;
        if line.is_empty() {
            return None;
        }
        self.push_output(vec![format!("# {line}")]);
        if self.history.last() != Some(&line) {
            self.history.push(line.clone());
            let over = self.history.len().saturating_sub(SHELL_HISTORY);
            self.history.drain(..over);
        }
        Some(line)
    }

    /// Adds device output, keeping the newest [`SHELL_MAX_LINES`] lines.
    pub fn push_output(&mut self, lines: Vec<String>) {
        self.output.extend(lines.into_iter().map(sanitize));
        let over = self.output.len().saturating_sub(SHELL_MAX_LINES);
        self.output.drain(..over);
    }

    /// Recalls the previous (older) history entry into the input.
    pub fn history_up(&mut self) {
        let Some(last) = self.history.len().checked_sub(1) else {
            return;
        };
        let pos = self.history_pos.map_or(last, |p| p.saturating_sub(1));
        self.history_pos = Some(pos);
        self.input = self.history[pos].clone();
    }

    /// Recalls the next (newer) entry; past the newest, the input is empty.
    pub fn history_down(&mut self) {
        let Some(pos) = self.history_pos else {
            return;
        };
        if pos + 1 < self.history.len() {
            self.history_pos = Some(pos + 1);
            self.input = self.history[pos + 1].clone();
        } else {
            self.history_pos = None;
            self.input.clear();
        }
    }

    /// The session ended on its own.
    pub fn session_ended(&mut self) {
        self.open = false;
        self.ended = true;
    }

    /// `OpenShell` failed: nothing runs, and the tab says why.
    pub fn failed(&mut self, e: &UserError) {
        self.session_ended();
        self.failure = Some(format!("{} {}", e.title, e.next_step).trim().to_string());
    }

    /// The device stopped: a session opens again when the tab shows on a
    /// running device.
    pub fn device_stopped(&mut self) {
        self.open = false;
        self.ended = false;
        self.failure = None;
    }

    /// The panel closed: the session closes (the output is dropped when a
    /// new one opens, see [`start`](Self::start)).
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.open {
            out.push(tool(id, ToolCommand::CloseShell));
        }
        self.device_stopped();
    }

    /// Opens a session with empty output.
    pub fn start(&mut self, id: &str, out: &mut Vec<Command>) {
        self.output.clear();
        self.open = true;
        self.ended = false;
        self.failure = None;
        out.push(tool(id, ToolCommand::OpenShell));
    }

    /// Opens a session if the tab is showing and none runs.
    pub fn ensure_started(&mut self, id: &str, out: &mut Vec<Command>) {
        if !self.open && !self.ended {
            self.start(id, out);
        }
    }

    /// Closes the session and opens a new one.
    pub fn restart(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.open {
            out.push(tool(id, ToolCommand::CloseShell));
        }
        self.start(id, out);
    }

    pub fn ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        self.ensure_started(id, out);
        let p = theme::palette_of(ui);
        ui.label(RichText::new("Root shell").strong().color(p.bad_text));
        muted(ui, SHELL_HINT);
        ui.horizontal(|ui| {
            if ui.button("Restart shell").clicked() {
                self.restart(id, out);
            }
            if ui.button("Clear").clicked() {
                self.output.clear();
            }
        });
        if self.ended {
            ui.horizontal(|ui| {
                ui.label(self.failure.as_deref().unwrap_or("The shell ended."));
                if ui.button("Reopen").clicked() {
                    self.start(id, out);
                }
            });
        }
        ui.add_space(2.0);
        let input_height = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        let list_height = (ui.available_height() - input_height).max(40.0);
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let row_height = ui.fonts_mut(|f| f.row_height(&font)) + ui.spacing().item_spacing.y;
        let output = &self.output;
        ScrollArea::vertical()
            .id_salt(("shell-output", id))
            .max_height(list_height)
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(ui, row_height, output.len(), |ui, range| {
                for line in output.range(range) {
                    ui.add(Label::new(RichText::new(line.as_str()).monospace()).truncate());
                }
            });
        self.input_row(ui, id, out);
    }

    fn input_row(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        ui.add_enabled_ui(self.open, |ui| {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new("root@device #").monospace());
                let field_id = input_id(id);
                // Taken before the field sees the keys, so the arrows don't
                // also move the cursor.
                if ui.memory(|m| m.has_focus(field_id)) {
                    if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
                        self.history_up();
                    }
                    if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                        self.history_down();
                    }
                }
                let field = ui.add(
                    TextEdit::singleline(&mut self.input)
                        .id(field_id)
                        .font(egui::TextStyle::Monospace)
                        .char_limit(SHELL_INPUT_MAX)
                        .desired_width(f32::INFINITY),
                );
                if field.lost_focus()
                    && ui.input(|i| i.key_pressed(Key::Enter))
                    && let Some(line) = self.submit()
                {
                    out.push(tool(id, ToolCommand::ShellLine(line)));
                    // Enter ends the edit; the next line is typed here too.
                    field.request_focus();
                }
            });
        });
    }
}

fn tool(id: &str, cmd: ToolCommand) -> Command {
    Command::Tool {
        id: id.to_string(),
        cmd,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submit_echoes_and_records_history() {
        let mut v = ShellView {
            input: "ls /data ".into(),
            ..Default::default()
        };
        assert_eq!(v.submit().as_deref(), Some("ls /data"));
        assert_eq!(v.output.back().map(String::as_str), Some("# ls /data"));
        assert_eq!(v.history, ["ls /data"]);
        assert!(v.input.is_empty());
        v.input = "ls /data".into();
        assert_eq!(v.submit().as_deref(), Some("ls /data"));
        assert_eq!(v.history.len(), 1, "a repeat isn't added");
        v.input = "  \t".into();
        assert_eq!(v.submit(), None);
        v.input = String::new();
        assert_eq!(v.submit(), None);
        assert_eq!(v.output.len(), 2, "nothing echoed for an empty line");
    }

    #[test]
    fn history_is_capped() {
        let mut v = ShellView::default();
        for i in 0..SHELL_HISTORY + 5 {
            v.input = format!("c{i}");
            v.submit();
        }
        assert_eq!(v.history.len(), SHELL_HISTORY);
        assert_eq!(v.history[0], "c5");
    }

    #[test]
    fn history_walks_up_and_down() {
        let mut v = ShellView {
            history: vec!["a".into(), "b".into()],
            ..Default::default()
        };
        v.history_up();
        assert_eq!(v.input, "b");
        v.history_up();
        assert_eq!(v.input, "a");
        v.history_up();
        assert_eq!(v.input, "a");
        v.history_down();
        assert_eq!(v.input, "b");
        v.history_down();
        assert_eq!(v.input, "");
        assert_eq!(v.history_pos, None);
        v.history_down();
        assert_eq!(v.input, "");
    }

    #[test]
    fn output_is_capped() {
        let mut v = ShellView::default();
        v.push_output((0..2_500).map(|i| format!("l{i}")).collect());
        assert_eq!(v.output.len(), SHELL_MAX_LINES);
        assert_eq!(v.output.front().map(String::as_str), Some("l500"));
    }

    #[test]
    fn output_is_plain_text() {
        let mut v = ShellView::default();
        v.push_output(vec![
            "\u{1b}[31mred\u{1b}[0m\ttab\u{7}\u{202e}x".into(),
            "a".repeat(LINE_LIMIT + 50),
        ]);
        let first = &v.output[0];
        assert!(
            !first.chars().any(|c| c.is_control() && c != '\t'),
            "{first:?}"
        );
        assert!(first.contains("[31mred"), "shown as it is: {first:?}");
        assert!(!first.contains('\u{202e}'));
        assert!(v.output[1].chars().count() <= LINE_LIMIT + 1);
    }

    #[test]
    fn session_lifecycle_commands() {
        let mut v = ShellView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.ensure_started("d", &mut out);
        assert_eq!(out.len(), 1, "opened once: {out:?}");
        v.push_output(vec!["old".into()]);
        v.restart("d", &mut out);
        assert!(v.output.is_empty());
        assert_eq!(out.len(), 3, "close and open: {out:?}");
        let mut out = vec![];
        v.session_ended();
        v.ensure_started("d", &mut out);
        assert!(out.is_empty(), "an ended shell waits for Reopen");
        v.panel_closed("d", &mut out);
        assert!(out.is_empty(), "nothing to close");
        v.ensure_started("d", &mut out);
        out.clear();
        v.panel_closed("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::CloseShell,
                ..
            }]
        ));
        assert!(!v.open && !v.ended);
    }
}
