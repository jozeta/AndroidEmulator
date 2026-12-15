//! The adb tab: type adb arguments and run them on this device, one command
//! at a time. The core checks and runs the line (never through a host shell);
//! output is untrusted device text, shown as plain single-line labels like the
//! shell's, and the buffer keeps the newest [`ADB_MAX_LINES`] lines.

use super::lines::{ONE_LINE, Row, SHELL_HISTORY, SHELL_INPUT_MAX, output_ui, tool};
use super::text::sanitize;
use crate::theme;
use crate::widgets::muted;
use aemu_core::{AdbExit, Command, ToolCommand, UserError};
use egui::{Align, Id, Key, Layout, Modifiers, RichText, TextEdit, Ui};
use std::collections::VecDeque;
use std::path::PathBuf;

/// The most output lines kept.
pub const ADB_MAX_LINES: usize = 2_000;

/// Shown under the header.
pub const ADB_HINT: &str = "Type adb arguments and press Enter, for example: devices, install app.apk, shell dumpsys battery, forward tcp:8080 tcp:8080. Commands run on this device only. Relative file names start in Downloads/AndroidEmulator, and bug reports are saved there as a zip.";

/// Shown when Enter is pressed while a command runs.
pub const STILL_RUNNING: &str = "A command is still running. Press Stop, or wait for it to end.";

/// The id of the input field of device `device`'s adb tab.
pub fn input_id(device: &str) -> Id {
    Id::unique(("adb-input", device))
}

#[derive(Debug, Default)]
pub struct AdbView {
    pub output: VecDeque<Row>,
    pub input: String,
    pub history: Vec<String>,
    /// The history entry the input shows while walking it with the arrows.
    pub history_pos: Option<usize>,
    /// A command was sent and hasn't ended.
    pub running: bool,
    /// Why the last typed line was refused here, if it was.
    pub refused: Option<&'static str>,
}

impl AdbView {
    /// Takes the typed line: trailing whitespace is dropped, an empty line
    /// is nothing, and nothing is taken while a command runs. The line is
    /// echoed into the output and kept in the history (unless it repeats the
    /// last entry); the input is cleared.
    pub fn submit(&mut self) -> Option<String> {
        let line = self.input.trim_end().to_string();
        if line.contains(['\n', '\r', '\0']) {
            self.refused = Some(ONE_LINE);
            return None;
        }
        self.refused = None;
        if self.running && !line.is_empty() {
            self.refused = Some(STILL_RUNNING);
            return None;
        }
        self.input.clear();
        self.history_pos = None;
        if line.is_empty() {
            return None;
        }
        self.push_row(Row::Echo(format!("adb {}", sanitize(line.clone()))));
        if self.history.last() != Some(&line) {
            self.history.push(line.clone());
            let over = self.history.len().saturating_sub(SHELL_HISTORY);
            self.history.drain(..over);
        }
        self.running = true;
        Some(line)
    }

    /// Adds output of the running command, keeping the newest
    /// [`ADB_MAX_LINES`] lines. Output of a command that was stopped by
    /// closing the panel is dropped.
    pub fn push_output(&mut self, lines: Vec<String>) {
        if !self.running {
            return;
        }
        self.output
            .extend(lines.into_iter().map(|l| Row::Out(sanitize(l))));
        self.trim_output();
    }

    /// The command ended: says how, and where files were saved.
    pub fn done(&mut self, exit: AdbExit, saved: &[PathBuf]) {
        if !self.running {
            return;
        }
        self.running = false;
        self.push_row(Row::Note(exit_text(exit)));
        for dir in saved {
            self.push_row(Row::Note(format!(
                "saved to {}",
                sanitize(dir.display().to_string())
            )));
        }
    }

    /// The command was refused or couldn't start: the output says why.
    pub fn failed(&mut self, e: &UserError) {
        if !self.running {
            return;
        }
        self.running = false;
        let text = format!("{} {}", e.title, e.next_step);
        self.push_row(Row::Note(sanitize(text.trim().to_string())));
    }

    fn push_row(&mut self, row: Row) {
        self.output.push_back(row);
        self.trim_output();
    }

    fn trim_output(&mut self) {
        let over = self.output.len().saturating_sub(ADB_MAX_LINES);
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

    /// Stops the running command.
    pub fn stop(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.running {
            out.push(tool(id, ToolCommand::AdbStop));
        }
    }

    /// The panel closed: a running command is stopped (its end is not shown).
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        self.stop(id, out);
        self.running = false;
    }

    /// The device stopped: nothing runs any more.
    pub fn device_stopped(&mut self) {
        self.running = false;
    }

    pub fn ui(&mut self, ui: &mut Ui, id: &str, focus_input: bool, out: &mut Vec<Command>) {
        ui.label(RichText::new("adb \u{2014} commands run on this device").strong());
        muted(ui, ADB_HINT);
        ui.horizontal(|ui| {
            let stop = ui.add_enabled(self.running, egui::Button::new("Stop"));
            if stop.clicked() {
                self.stop(id, out);
            }
            stop.on_disabled_hover_text("No command is running.");
            if ui.button("Clear").clicked() {
                self.output.clear();
            }
        });
        ui.add_space(2.0);
        if let Some(why) = self.refused {
            let p = theme::palette_of(ui);
            ui.colored_label(p.bad_text, why);
        }
        let input_height = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        let list_height = (ui.available_height() - input_height).max(40.0);
        output_ui(ui, ("adb-output", id), &self.output, list_height, None);
        self.input_row(ui, id, focus_input, out);
    }

    fn input_row(&mut self, ui: &mut Ui, id: &str, focus_input: bool, out: &mut Vec<Command>) {
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            ui.label(RichText::new("adb").monospace());
            let field_id = input_id(id);
            // Taken before the field sees the keys, so the arrows don't also
            // move the cursor.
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
            if focus_input {
                // The tab was just clicked: typing goes here.
                field.request_focus();
            }
            if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                if let Some(line) = self.submit() {
                    out.push(tool(id, ToolCommand::AdbRun(line)));
                }
                // Enter ends the edit, even on an empty line; the next line is
                // typed here too, not on the device.
                field.request_focus();
            }
        });
    }
}

/// How a command ended, as the output says it.
pub fn exit_text(exit: AdbExit) -> String {
    match exit {
        AdbExit::Code(c) => format!("exit {c}"),
        AdbExit::NoCode => "ended without an exit code".into(),
        AdbExit::Stopped => "stopped".into(),
        AdbExit::TimedOut => "stopped after 10 minutes".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(v: &mut AdbView, line: &str) -> Option<String> {
        v.input = line.into();
        v.submit()
    }

    #[test]
    fn a_line_is_echoed_with_adb_in_front_and_marks_the_view_running() {
        let mut v = AdbView::default();
        assert_eq!(
            typed(&mut v, "install a.apk  ").as_deref(),
            Some("install a.apk")
        );
        assert!(v.running && v.input.is_empty());
        assert_eq!(
            v.output.back(),
            Some(&Row::Echo("adb install a.apk".into()))
        );
        assert_eq!(v.history, ["install a.apk"]);
        // An empty line is nothing, running or not.
        assert_eq!(typed(&mut v, "  "), None);
        assert_eq!(v.output.len(), 1);
        assert_eq!(v.refused, None);
    }

    #[test]
    fn one_command_at_a_time_and_the_line_is_kept() {
        let mut v = AdbView::default();
        typed(&mut v, "devices");
        assert_eq!(typed(&mut v, "shell id"), None);
        assert_eq!(v.refused, Some(STILL_RUNNING));
        assert_eq!(v.input, "shell id", "kept for later");
        assert_eq!(v.output.len(), 1, "not echoed");
        v.done(AdbExit::Code(0), &[]);
        assert!(typed(&mut v, "shell id").is_some());
        assert_eq!(v.refused, None);
    }

    #[test]
    fn a_line_with_a_break_is_refused_without_echo_or_history() {
        for bad in ["a\nb", "a\rb", "a\0b"] {
            let mut v = AdbView::default();
            assert_eq!(typed(&mut v, bad), None);
            assert_eq!(v.refused, Some(ONE_LINE));
            assert!(v.output.is_empty() && v.history.is_empty() && !v.running);
            assert_eq!(v.input, bad);
        }
    }

    #[test]
    fn output_and_the_exit_code_show_in_order() {
        let mut v = AdbView::default();
        typed(&mut v, "pull /sdcard/x");
        v.push_output(vec!["1 file pulled".into()]);
        v.done(
            AdbExit::Code(1),
            &[PathBuf::from(
                "/Users/me/Downloads/AndroidEmulator/adb-pull",
            )],
        );
        let rows: Vec<&Row> = v.output.iter().collect();
        assert_eq!(rows[0], &Row::Echo("adb pull /sdcard/x".into()));
        assert_eq!(rows[1], &Row::Out("1 file pulled".into()));
        assert_eq!(rows[2], &Row::Note("exit 1".into()));
        assert_eq!(
            rows[3],
            &Row::Note("saved to /Users/me/Downloads/AndroidEmulator/adb-pull".into())
        );
        assert!(!v.running);
        // Late output and a second end are ignored.
        v.push_output(vec!["late".into()]);
        v.done(AdbExit::Code(0), &[]);
        assert_eq!(v.output.len(), 4);
    }

    #[test]
    fn how_a_command_ended_is_said_in_words() {
        assert_eq!(exit_text(AdbExit::Code(0)), "exit 0");
        assert_eq!(exit_text(AdbExit::Stopped), "stopped");
        assert!(exit_text(AdbExit::TimedOut).contains("10 minutes"));
        assert!(exit_text(AdbExit::NoCode).contains("without an exit code"));
    }

    #[test]
    fn a_refusal_ends_the_command_and_says_why() {
        let mut v = AdbView::default();
        typed(&mut v, "kill-server");
        v.failed(&UserError {
            title: "kill-server isn't allowed here.".into(),
            next_step: String::new(),
            details: String::new(),
        });
        assert!(!v.running);
        assert_eq!(
            v.output.back(),
            Some(&Row::Note("kill-server isn't allowed here.".into()))
        );
        // Nothing runs: a failure now is not ours.
        v.failed(&UserError {
            title: "late".into(),
            next_step: String::new(),
            details: String::new(),
        });
        assert_eq!(v.output.len(), 2);
    }

    #[test]
    fn output_is_plain_text_and_capped() {
        let mut v = AdbView::default();
        typed(&mut v, "shell x");
        v.push_output(vec![
            "\u{1b}[31mred\u{1b}[0m\u{202e}x\u{7}".into(),
            "a".repeat(crate::panels::text::LINE_LIMIT + 50),
        ]);
        let first = v.output[1].text();
        assert!(!first.chars().any(char::is_control), "{first:?}");
        assert!(!first.contains('\u{202e}'));
        assert!(v.output[2].text().chars().count() <= crate::panels::text::LINE_LIMIT + 1);
        v.push_output((0..2_500).map(|i| format!("l{i}")).collect());
        assert_eq!(v.output.len(), ADB_MAX_LINES);
        assert_eq!(v.output.back(), Some(&Row::Out("l2499".into())));
    }

    #[test]
    fn typed_lines_and_device_output_are_different_rows() {
        let mut v = AdbView::default();
        typed(&mut v, "shell id");
        v.push_output(vec!["adb pull /etc".into()]);
        assert!(matches!(v.output[0], Row::Echo(_)));
        assert!(matches!(v.output[1], Row::Out(_)));
    }

    #[test]
    fn history_is_capped_and_walks_up_and_down() {
        let mut v = AdbView::default();
        for i in 0..SHELL_HISTORY + 5 {
            typed(&mut v, &format!("c{i}"));
            v.done(AdbExit::Code(0), &[]);
        }
        assert_eq!(v.history.len(), SHELL_HISTORY);
        assert_eq!(v.history[0], "c5");
        let mut v = AdbView {
            history: vec!["a".into(), "b".into()],
            ..Default::default()
        };
        v.history_up();
        assert_eq!(v.input, "b");
        v.history_up();
        v.history_up();
        assert_eq!(v.input, "a");
        v.history_down();
        assert_eq!(v.input, "b");
        v.history_down();
        assert_eq!((v.input.as_str(), v.history_pos), ("", None));
    }

    #[test]
    fn stop_and_closing_the_panel_stop_a_running_command_once() {
        let mut v = AdbView::default();
        let mut out = vec![];
        v.stop("d", &mut out);
        assert!(out.is_empty(), "nothing runs");
        typed(&mut v, "bugreport");
        v.stop("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AdbStop,
                ..
            }]
        ));
        out.clear();
        v.panel_closed("d", &mut out);
        assert_eq!(out.len(), 1);
        assert!(!v.running);
        v.panel_closed("d", &mut out);
        assert_eq!(out.len(), 1, "closed once");
    }

    #[test]
    fn a_stopped_device_runs_nothing() {
        let mut v = AdbView::default();
        typed(&mut v, "devices");
        v.device_stopped();
        assert!(!v.running);
    }
}
