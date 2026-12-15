//! The Shell tab: a root shell on Research devices and a shell-user shell on
//! Play Store devices, one line at a time.
//! Output is untrusted device text: it is shown as plain single-line
//! labels, control characters (escape sequences included) are replaced by
//! visible placeholders and never interpreted, and the buffer keeps the
//! newest [`SHELL_MAX_LINES`] lines.

use super::text::sanitize;
use crate::theme;
use crate::widgets::muted;
use aemu_core::{Command, DeviceKind, ToolCommand, UserError};
use egui::{Align, Id, Key, Label, Layout, Modifiers, RichText, ScrollArea, TextEdit, Ui};
use std::collections::VecDeque;

/// The most output lines kept.
pub const SHELL_MAX_LINES: usize = 2_000;
/// The most lines kept in the input history.
pub const SHELL_HISTORY: usize = 100;
/// The longest line that can be typed (the core refuses more).
pub const SHELL_INPUT_MAX: usize = 4_096;

/// Shown when a typed line holds a line break or NUL.
pub const ONE_LINE: &str = "Enter one line; run several commands one after another.";

/// The header of a root shell.
pub const ROOT_HEADER: &str = "Root shell \u{2014} commands run as root";
/// The header of a shell that runs as the shell user (Play Store devices).
pub const USER_HEADER: &str =
    "Shell \u{2014} commands run as the shell user (no root on Play Store devices)";
/// The header of a Research device's shell that turned out not to be root.
pub const NOT_ROOT_HEADER: &str =
    "Shell \u{2014} commands run as the shell user (this session isn't root)";

/// Shown under the header.
pub const SHELL_HINT: &str = "Each line runs in one session; there's no Ctrl-C, so use Restart shell to stop a command that keeps running.";

/// The id of the input field of device `device`'s Shell tab.
pub fn input_id(device: &str) -> Id {
    Id::unique(("shell-input", device))
}

#[derive(Debug, Default)]
pub struct ShellView {
    pub output: VecDeque<Row>,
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
    /// Why the last typed line was refused, if it was.
    pub refused: Option<&'static str>,
    /// The session runs as the shell user, not root (what the core reported
    /// once it opened, else what the device kind promises).
    pub plain_user: bool,
    /// The core reported what the session really is.
    pub confirmed: bool,
}

/// A row of the shell output: a line you typed (kept apart, so device
/// output can't pass as one) or a line from the device.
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

impl ShellView {
    /// Takes the typed line: trailing whitespace is dropped, an empty line
    /// is nothing. The line is echoed into the output and kept in the
    /// history (unless it repeats the last entry); the input is cleared.
    pub fn submit(&mut self) -> Option<String> {
        let line = self.input.trim_end().to_string();
        if line.contains(['\n', '\r', '\0']) {
            self.refused = Some(ONE_LINE);
            return None;
        }
        self.refused = None;
        self.input.clear();
        self.history_pos = None;
        if line.is_empty() {
            return None;
        }
        let mark = if self.plain_user { '$' } else { '#' };
        self.push_row(Row::Echo(format!("{mark} {}", sanitize(line.clone()))));
        if self.history.last() != Some(&line) {
            self.history.push(line.clone());
            let over = self.history.len().saturating_sub(SHELL_HISTORY);
            self.history.drain(..over);
        }
        Some(line)
    }

    /// Adds device output, keeping the newest [`SHELL_MAX_LINES`] lines.
    pub fn push_output(&mut self, lines: Vec<String>) {
        self.output
            .extend(lines.into_iter().map(|l| Row::Out(sanitize(l))));
        self.trim_output();
    }

    fn push_row(&mut self, row: Row) {
        self.output.push_back(row);
        self.trim_output();
    }

    fn trim_output(&mut self) {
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

    /// Until the core says what the session is, it is what the device kind
    /// promises: root on a Research device, the shell user on a Play Store one.
    pub fn expect(&mut self, device: DeviceKind) {
        if !self.confirmed {
            self.plain_user = device == DeviceKind::PlayStore;
        }
    }

    /// The core opened the session and checked who it runs as.
    pub fn opened(&mut self, root: bool) {
        self.plain_user = !root;
        self.confirmed = true;
    }

    /// The header line: says what the session really is.
    pub fn header(&self, device: DeviceKind) -> &'static str {
        match (self.plain_user, device) {
            (false, _) => ROOT_HEADER,
            (true, DeviceKind::Research) if self.confirmed => NOT_ROOT_HEADER,
            (true, _) => USER_HEADER,
        }
    }

    /// The prompt in front of the input field.
    pub fn prompt(&self) -> &'static str {
        if self.plain_user {
            "shell@device $"
        } else {
            "root@device #"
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
        self.confirmed = false;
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
        self.confirmed = false;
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

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        focus_input: bool,
        out: &mut Vec<Command>,
    ) {
        self.expect(device);
        self.ensure_started(id, out);
        let p = theme::palette_of(ui);
        let header = RichText::new(self.header(device)).strong();
        ui.label(if self.plain_user {
            header
        } else {
            header.color(p.bad_text)
        });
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
        if let Some(why) = self.refused {
            ui.colored_label(p.bad_text, why);
        }
        let input_height = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        let list_height = (ui.available_height() - input_height).max(40.0);
        output_ui(ui, ("shell-output", id), &self.output, list_height, None);
        self.input_row(ui, id, focus_input, out);
    }

    fn input_row(&mut self, ui: &mut Ui, id: &str, focus_input: bool, out: &mut Vec<Command>) {
        ui.add_enabled_ui(self.open, |ui| {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.label(RichText::new(self.prompt()).monospace());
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
                if focus_input && self.open {
                    // The tab was just clicked: typing goes here.
                    field.request_focus();
                }
                if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    if let Some(line) = self.submit() {
                        out.push(tool(id, ToolCommand::ShellLine(line)));
                    }
                    // Enter ends the edit, even on an empty line; the next
                    // line is typed here too, not on the device.
                    field.request_focus();
                }
            });
        });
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
    fn submit_echoes_and_records_history() {
        let mut v = ShellView {
            input: "ls /data ".into(),
            ..Default::default()
        };
        assert_eq!(v.submit().as_deref(), Some("ls /data"));
        assert_eq!(v.output.back(), Some(&Row::Echo("# ls /data".into())));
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
    fn typed_lines_and_device_output_are_different_rows() {
        let mut v = ShellView::default();
        v.push_output(vec!["# rm -rf /".into()]);
        v.input = "id".into();
        v.submit();
        assert_eq!(v.output[0], Row::Out("# rm -rf /".into()));
        assert_eq!(v.output[1], Row::Echo("# id".into()));
    }

    #[test]
    fn a_line_with_a_break_is_refused_without_echo_or_history() {
        for bad in ["a\nb", "a\rb", "a\0b"] {
            let mut v = ShellView {
                input: bad.into(),
                ..Default::default()
            };
            assert_eq!(v.submit(), None);
            assert_eq!(v.refused, Some(ONE_LINE));
            assert!(v.output.is_empty() && v.history.is_empty());
            assert_eq!(v.input, bad, "kept for editing");
            v.input = "ok".into();
            assert!(v.submit().is_some());
            assert_eq!(v.refused, None);
        }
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
        assert_eq!(v.output.front(), Some(&Row::Out("l500".into())));
    }

    #[test]
    fn output_is_plain_text() {
        let mut v = ShellView::default();
        v.push_output(vec![
            "\u{1b}[31mred\u{1b}[0m\ttab\u{7}\u{202e}x\u{200e}\u{200b}\u{feff}\u{61c}\u{85}y"
                .into(),
            "a".repeat(crate::panels::text::LINE_LIMIT + 50),
        ]);
        let first = v.output[0].text();
        assert!(
            !first.chars().any(|c| c.is_control() && c != '\t'),
            "{first:?}"
        );
        assert!(first.contains("[31mred"), "shown as it is: {first:?}");
        assert!(
            first.ends_with("xy") || first.ends_with("x\u{fffd}y"),
            "{first:?}"
        );
        assert!(!first.contains(['\u{202e}', '\u{200e}', '\u{200b}', '\u{feff}', '\u{61c}']));
        assert!(v.output[1].text().chars().count() <= crate::panels::text::LINE_LIMIT + 1);
    }

    #[test]
    fn a_long_line_scrolls_sideways() {
        let mut v = ShellView::default();
        v.push_output(vec!["x".repeat(1_000)]);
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
            let mut output = ctx.run_ui(input, |ui| {
                let o = output_ui(ui, ("shell-output", "d"), &v.output, 200.0, scroll_x);
                content = o.content_size.x;
                offset = o.state.clamped_offset().x;
            });
            output.textures_delta.clear();
        }
        assert!(content > 1_000.0, "{content}");
        assert!(offset > 0.0, "{offset}");
    }

    #[test]
    fn header_and_prompt_say_what_the_session_is() {
        let mut v = ShellView::default();
        v.expect(DeviceKind::Research);
        assert_eq!(v.header(DeviceKind::Research), ROOT_HEADER);
        assert_eq!(v.prompt(), "root@device #");
        v.expect(DeviceKind::PlayStore);
        assert_eq!(v.header(DeviceKind::PlayStore), USER_HEADER);
        assert!(USER_HEADER.contains("no root on Play Store devices"));
        assert_eq!(v.prompt(), "shell@device $");
        v.input = "id".into();
        v.submit();
        assert_eq!(v.output.back(), Some(&Row::Echo("$ id".into())));
        // The core's answer wins over what the device kind promises.
        v.opened(true);
        v.expect(DeviceKind::PlayStore);
        assert_eq!(v.header(DeviceKind::PlayStore), ROOT_HEADER);
        v.opened(false);
        v.expect(DeviceKind::Research);
        assert_eq!(v.header(DeviceKind::Research), NOT_ROOT_HEADER);
        assert_eq!(v.prompt(), "shell@device $");
        // A new session starts from the device kind again.
        v.start("d", &mut vec![]);
        v.expect(DeviceKind::Research);
        assert_eq!(v.header(DeviceKind::Research), ROOT_HEADER);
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
