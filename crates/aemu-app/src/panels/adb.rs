//! The adb tab: type adb arguments and run them on this device, one command
//! at a time. The core checks and runs the line (never through a host shell);
//! output is untrusted device text, shown as plain single-line labels like the
//! shell's, and the buffer keeps the newest [`ADB_MAX_LINES`] lines.

use super::adb_complete::{PRESETS, Preset, common_prefix, complete, fill_preset};
use super::clipboard::ClipboardView;
use super::highlights::{clock_now, list_marks};
use super::lines::{ONE_LINE, Row, SHELL_INPUT_MAX, output_ui, tool};
use super::text::sanitize;
use crate::theme;
use crate::widgets::muted;
use aemu_core::{
    AdbExit, Command, HighlightSource, Highlighter, History, HistoryOp, JumpTarget, Mark,
    MatchList, PackageInfo, ToolCommand, UserError, WordKey,
};
use egui::{Align, Id, Key, Layout, Modifiers, RichText, TextEdit, Ui};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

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

/// The marks of an output line, its matches listed in `matches` but for the
/// words in `except`.
fn mark_output(
    text: &str,
    hl: &Highlighter,
    matches: &mut MatchList,
    time: &str,
    except: &[WordKey],
) -> Option<Box<[Mark]>> {
    // One pass of the matcher serves the row and the list.
    let marks = hl.marks(text);
    if marks.is_empty() {
        return None;
    }
    list_marks(
        matches,
        hl,
        (HighlightSource::Adb, time),
        (text, &marks),
        except,
        || JumpTarget::Adb,
    );
    Some(marks.into_boxed_slice())
}

/// The candidates of the last Tab, so the next Tab can cycle through them.
#[derive(Debug)]
struct Completion {
    /// The line before the word being completed.
    base: String,
    candidates: Vec<String>,
    /// The candidate shown now (none until the cycle starts).
    shown: Option<usize>,
    /// The input as Tab left it: any other input ends the cycle.
    line: String,
}

#[derive(Default)]
pub struct AdbView {
    pub output: VecDeque<Row>,
    pub input: String,
    /// The typed lines, in memory (the core keeps the saved copy, when the
    /// user asked for one; this view never touches a file).
    pub history: History,
    /// The history entry the input shows while walking it with the arrows.
    pub history_pos: Option<usize>,
    /// What was typed before the first Up: Down past the newest brings it back.
    draft: Option<String>,
    completion: Option<Completion>,
    /// The saved history was asked for (once).
    history_requested: bool,
    /// The line of the running command, until it ends.
    pending: Option<String>,
    /// The line of a command that ended, not yet offered to the core.
    to_save: Option<String>,
    /// A command was sent and hasn't ended.
    pub running: bool,
    /// Why the last typed line was refused here, if it was.
    pub refused: Option<&'static str>,
    /// The Clipboard section.
    pub clipboard: ClipboardView,
    /// Clear history was pressed and waits for the answer.
    pub confirm_clear: bool,
    /// The highlight words the output is marked with.
    hl: Option<Arc<Highlighter>>,
    /// The adb matches of the output.
    pub matches: MatchList,
}

// Typed lines and the output may hold secrets: Debug shows sizes only.
impl std::fmt::Debug for AdbView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = |s: &Option<String>| s.as_ref().map(String::len);
        f.debug_struct("AdbView")
            .field("output_lines", &self.output.len())
            .field("input_bytes", &self.input.len())
            .field("history", &self.history)
            .field("history_pos", &self.history_pos)
            .field("draft_bytes", &len(&self.draft))
            .field("completing", &self.completion.is_some())
            .field("history_requested", &self.history_requested)
            .field("pending_bytes", &len(&self.pending))
            .field("to_save_bytes", &len(&self.to_save))
            .field("running", &self.running)
            .field("refused", &self.refused)
            .field("clipboard", &self.clipboard)
            .field("confirm_clear", &self.confirm_clear)
            .finish()
    }
}

/// Asks before the history and its saved file are deleted; returns the
/// answer once one is given.
pub fn clear_history_strip(ui: &mut Ui) -> Option<bool> {
    let mut answer = None;
    ui.horizontal_wrapped(|ui| {
        ui.label("Forget the typed commands and delete the saved history file?");
        if ui.button("Clear history").clicked() {
            answer = Some(true);
        }
        if ui.button("Cancel").clicked() {
            answer = Some(false);
        }
    });
    answer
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
        self.draft = None;
        self.completion = None;
        if line.is_empty() {
            return None;
        }
        self.push_row(Row::Echo(format!("adb {}", sanitize(line.clone()))));
        // Kept in the history once the command has ended (a line the core
        // refuses never gets there).
        self.pending = Some(line.clone());
        self.running = true;
        Some(line)
    }

    /// Offers the line of a command that ended to the core's history (once).
    pub fn flush_history(&mut self, id: &str, out: &mut Vec<Command>) {
        if let Some(line) = self.to_save.take() {
            out.push(tool(
                id,
                ToolCommand::AdbHistory(HistoryOp::Add(line.into())),
            ));
        }
    }

    /// Sends the typed line to the device (and to the core's history, which
    /// keeps it only when the user turned that on).
    fn send_line(&mut self, id: &str, out: &mut Vec<Command>) {
        let line = self.submit();
        self.forward(id, line, out);
    }

    /// Asks the core for the saved history, once.
    pub fn request_history(&mut self, id: &str, out: &mut Vec<Command>) {
        if !std::mem::replace(&mut self.history_requested, true) {
            out.push(tool(id, ToolCommand::AdbHistory(HistoryOp::Load)));
        }
    }

    /// The saved lines arrived: they go before what was typed meanwhile.
    pub fn history_loaded(&mut self, saved: Vec<String>) {
        let typed = self.history.lines().to_vec();
        let mut merged = History::in_memory();
        for l in saved.iter().chain(typed.iter()) {
            merged.add(l);
        }
        self.history = merged;
        self.history_pos = None;
        self.draft = None;
    }

    /// Forgets the history here and in the core's file.
    /// Clear history was pressed: it asks first (the saved file is deleted).
    pub fn clear_history(&mut self) {
        self.confirm_clear = true;
    }

    /// The answer to "Clear history?": yes forgets the lines and deletes
    /// the saved file; no keeps everything.
    pub fn answer_clear_history(&mut self, yes: bool, id: &str, out: &mut Vec<Command>) {
        if std::mem::take(&mut self.confirm_clear) && yes {
            self.history.clear();
            self.history_pos = None;
            self.draft = None;
            out.push(tool(id, ToolCommand::AdbHistory(HistoryOp::Clear)));
        }
    }

    /// The user changed the text: what an arrow key showed is now a draft.
    pub fn edited(&mut self) {
        self.history_pos = None;
        self.draft = None;
    }

    /// Tab: extends the word before the cursor to what all candidates share,
    /// then tries the candidates in turn. Never sends anything.
    pub fn tab(&mut self, packages: &[String]) {
        if let Some(c) = self.completion.as_mut().filter(|c| c.line == self.input) {
            let next = c.shown.map_or(0, |i| (i + 1) % c.candidates.len());
            c.shown = Some(next);
            self.input = format!("{}{}", c.base, c.candidates[next]);
            c.line.clone_from(&self.input);
            return;
        }
        self.completion = None;
        let candidates = complete(&self.input, packages);
        let word_start = self.input.rfind(char::is_whitespace).map_or(0, |i| {
            i + self.input[i..].chars().next().map_or(1, char::len_utf8)
        });
        let word = self.input[word_start..].to_string();
        let base = self.input[..word_start].to_string();
        match candidates.as_slice() {
            [] => {}
            [only] => self.input = format!("{base}{only} "),
            _ => {
                let prefix = common_prefix(&candidates);
                let mut shown = None;
                if prefix.len() > word.len() {
                    self.input = format!("{base}{prefix}");
                } else {
                    shown = Some(0);
                    self.input = format!("{base}{}", candidates[0]);
                }
                self.completion = Some(Completion {
                    base,
                    candidates,
                    shown,
                    line: self.input.clone(),
                });
            }
        }
    }

    /// A choice from the Presets menu: the line goes into the input. A
    /// preset that only reads is sent at once (the core checks it like any
    /// typed line); one that needs finishing, or an app that isn't picked,
    /// is not. Returns the line to send.
    pub fn preset(&mut self, p: &Preset, context: Option<&str>) -> Option<String> {
        if self.running {
            // The line being typed is not replaced while nothing can be sent.
            return None;
        }
        let line = fill_preset(p, context).ok()?;
        self.input = line;
        self.edited();
        self.completion = None;
        if p.runs_immediately {
            self.submit()
        } else {
            None
        }
    }

    /// Adds output of the running command, keeping the newest
    /// [`ADB_MAX_LINES`] lines. Output of a command that was stopped by
    /// closing the panel is dropped.
    pub fn push_output(&mut self, lines: Vec<String>) {
        if !self.running {
            return;
        }
        let time = clock_now();
        for line in lines {
            let text = sanitize(line);
            let marks = match self.hl.as_deref() {
                Some(hl) => mark_output(&text, hl, &mut self.matches, &time, &[]),
                None => None,
            };
            self.output.push_back(Row::Out(text, marks));
        }
        self.trim_output();
    }

    /// The highlight words changed: the output is marked again, and its
    /// matches of the words the old ones didn't have are listed (the time
    /// they show is now's).
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        if self
            .hl
            .as_ref()
            .is_some_and(|old| old.generation() == hl.generation())
        {
            return;
        }
        let old = self
            .hl
            .as_deref()
            .map(Highlighter::keys)
            .unwrap_or_default();
        let time = clock_now();
        for row in &mut self.output {
            if let Row::Out(text, marks) = row {
                *marks = mark_output(text, hl, &mut self.matches, &time, &old);
            }
        }
        self.hl = Some(Arc::clone(hl));
    }

    /// The command ended: says how, and where files were saved.
    pub fn done(&mut self, exit: AdbExit, saved: &[PathBuf]) {
        if !self.running {
            return;
        }
        self.running = false;
        if let Some(line) = self.pending.take() {
            self.history.add(&line);
            self.to_save = Some(line);
        }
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
        self.pending = None;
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
    /// What was typed before is kept as the draft.
    pub fn history_up(&mut self) {
        let lines = self.history.lines();
        let Some(last) = lines.len().checked_sub(1) else {
            return;
        };
        let pos = self.history_pos.map_or(last, |p| p.saturating_sub(1));
        if self.history_pos.is_none() {
            self.draft = Some(std::mem::take(&mut self.input));
        }
        self.input = lines[pos].clone();
        self.history_pos = Some(pos);
        self.completion = None;
    }

    /// Recalls the next (newer) entry; past the newest, the draft comes back.
    pub fn history_down(&mut self) {
        let Some(pos) = self.history_pos else {
            return;
        };
        let lines = self.history.lines();
        if pos + 1 < lines.len() {
            self.input = lines[pos + 1].clone();
            self.history_pos = Some(pos + 1);
        } else {
            self.history_pos = None;
            self.input = self.draft.take().unwrap_or_default();
        }
        self.completion = None;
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
        self.pending = None;
    }

    /// The device stopped: nothing runs any more.
    pub fn device_stopped(&mut self) {
        self.running = false;
        self.pending = None;
        self.clipboard.device_stopped();
    }

    /// `context` is the app the tabs are scoped to (for the presets) and
    /// `apps` the app list (for completing package names).
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        focus_input: bool,
        context: Option<&str>,
        apps: &[PackageInfo],
        out: &mut Vec<Command>,
    ) {
        self.request_history(id, out);
        ui.label(RichText::new("adb \u{2014} commands run on this device").strong());
        muted(ui, ADB_HINT);
        self.buttons_row(ui, id, out);
        if self.confirm_clear
            && let Some(yes) = clear_history_strip(ui)
        {
            self.answer_clear_history(yes, id, out);
        }
        self.flush_history(id, out);
        self.clipboard.ui(ui, id, out);
        ui.add_space(2.0);
        if let Some(why) = self.refused {
            let p = theme::palette_of(ui);
            ui.colored_label(p.bad_text, why);
        }
        if let Some(c) = self.completion.as_ref().filter(|c| c.candidates.len() > 1) {
            let shown: Vec<&str> = c.candidates.iter().take(8).map(String::as_str).collect();
            let more = c.candidates.len().saturating_sub(shown.len());
            let mut text = format!("Tab: {}", shown.join("  "));
            if more > 0 {
                text.push_str(&format!("  \u{2026} {more} more"));
            }
            muted(ui, sanitize(text));
        }
        let input_height = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
        let list_height = (ui.available_height() - input_height).max(40.0);
        output_ui(
            ui,
            ("adb-output", id),
            &self.output,
            self.hl.as_deref(),
            list_height,
            None,
        );
        self.input_row(ui, id, focus_input, context, apps, out);
    }

    /// Stop, Clear and Clear history; returns where they were drawn.
    fn buttons_row(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) -> egui::Rect {
        ui.horizontal_wrapped(|ui| {
            let stop = ui.add_enabled(self.running, egui::Button::new("Stop"));
            if stop.clicked() {
                self.stop(id, out);
            }
            stop.on_disabled_hover_text("No command is running.");
            if ui.button("Clear").clicked() {
                self.output.clear();
            }
            // Always on: a saved file may exist that this window hasn't shown.
            let forget = ui.button("Clear history");
            if forget.clicked() {
                self.clear_history();
            }
            forget.on_hover_text(
                "Forgets the typed commands, and deletes the saved file if there is one.",
            );
        })
        .response
        .rect
    }

    /// The command line with Run and Presets; returns where it was drawn.
    fn input_row(
        &mut self,
        ui: &mut Ui,
        id: &str,
        focus_input: bool,
        context: Option<&str>,
        apps: &[PackageInfo],
        out: &mut Vec<Command>,
    ) -> egui::Rect {
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            ui.label(RichText::new("adb").monospace());
            let field_id = input_id(id);
            // Taken before the field sees the keys, so the arrows don't also
            // move the cursor and Tab doesn't leave the field. Only while
            // the field has the keyboard: otherwise the device owns it.
            let mut moved = false;
            if ui.memory(|m| m.has_focus(field_id)) {
                if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
                    self.history_up();
                    moved = true;
                }
                if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                    self.history_down();
                    moved = true;
                }
                if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Tab)) {
                    let names: Vec<String> = apps.iter().map(|a| a.package.clone()).collect();
                    self.tab(&names);
                    moved = true;
                }
            }
            let reserve = 2.0 * ui.spacing().item_spacing.x + 150.0;
            let before = self.input.clone();
            let field = ui.add(
                TextEdit::singleline(&mut self.input)
                    .id(field_id)
                    .font(egui::TextStyle::Monospace)
                    .char_limit(SHELL_INPUT_MAX)
                    // Tab completes here; it doesn't move the keyboard on.
                    .lock_focus(true)
                    .desired_width((ui.available_width() - reserve).max(80.0)),
            );
            if moved {
                put_cursor_at_end(ui.ctx(), field_id, self.input.chars().count());
            } else if self.input != before {
                // Typed by the user: no longer a recalled entry.
                self.edited();
            }
            if focus_input {
                // The tab was just clicked: typing goes here.
                field.request_focus();
            }
            if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                self.send_line(id, out);
                // Enter ends the edit, even on an empty line; the next line is
                // typed here too, not on the device.
                field.request_focus();
            }
            let can_run = !self.running && !self.input.trim().is_empty();
            let run = ui.add_enabled(can_run, egui::Button::new("Run"));
            if run.clicked() {
                self.send_line(id, out);
            }
            run.on_disabled_hover_text(if self.running {
                STILL_RUNNING
            } else {
                "Type a command first."
            });
            let mut chosen: Option<&Preset> = None;
            ui.menu_button("Presets", |ui| {
                for p in PRESETS {
                    let filled = fill_preset(p, context);
                    let item =
                        ui.add_enabled(filled.is_ok() && !self.running, egui::Button::new(p.label));
                    let item = match &filled {
                        _ if self.running => item.on_disabled_hover_text(STILL_RUNNING),
                        Ok(line) => item.on_hover_text(if p.runs_immediately {
                            format!("Runs: {line}")
                        } else {
                            format!("Fills the line, to finish and send with Enter: {line}")
                        }),
                        Err(why) => item.on_disabled_hover_text(*why),
                    };
                    if item.clicked() {
                        chosen = Some(p);
                        ui.close();
                    }
                }
            });
            if let Some(p) = chosen {
                let line = self.preset(p, context);
                self.forward(id, line, out);
                put_cursor_at_end(ui.ctx(), field_id, self.input.chars().count());
            }
        })
        .response
        .rect
    }

    /// Sends a line `submit` took: to the device, and to the history.
    fn forward(&mut self, id: &str, line: Option<String>, out: &mut Vec<Command>) {
        if let Some(line) = line {
            out.push(tool(id, ToolCommand::AdbRun(line)));
        }
    }
}

/// Puts the text cursor of the field at the end of its `chars` characters
/// (after the app changed the text).
fn put_cursor_at_end(ctx: &egui::Context, field_id: Id, chars: usize) {
    if let Some(mut state) = TextEdit::load_state(ctx, field_id) {
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::one(
                egui::text::CCursor::new(chars),
            )));
        state.store(ctx, field_id);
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

    /// Clear history deletes the saved file: it asks first, and Cancel
    /// keeps everything.
    #[test]
    fn clear_history_asks_first() {
        let mut v = AdbView::default();
        let mut out = vec![];
        v.history.add("devices");
        v.clear_history();
        assert!(out.is_empty(), "nothing before the answer: {out:?}");
        assert_eq!(v.history.lines(), ["devices"]);
        assert!(v.confirm_clear);
        v.answer_clear_history(false, "d", &mut out);
        assert!(out.is_empty() && !v.confirm_clear);
        assert_eq!(v.history.lines(), ["devices"]);
        v.clear_history();
        v.answer_clear_history(true, "d", &mut out);
        assert!(v.history.lines().is_empty() && !v.confirm_clear);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AdbHistory(HistoryOp::Clear),
                ..
            }]
        ));
    }

    #[test]
    fn debug_shows_sizes_not_typed_text() {
        let mut v = AdbView {
            input: "shell echo hunter2".into(),
            pending: Some("shell hunter2".into()),
            to_save: Some("shell hunter2".into()),
            draft: Some("hunter2".into()),
            ..AdbView::default()
        };
        v.history.add("shell cat hunter2");
        let shown = format!("{v:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    /// The command row wraps rather than running past a narrow panel.
    #[test]
    fn the_command_row_fits_a_narrow_panel() {
        for width in [300.0, 420.0] {
            let mut v = AdbView::default();
            let ctx = egui::Context::default();
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 400.0));
            let mut rows = (egui::Rect::NOTHING, egui::Rect::NOTHING);
            for _ in 0..2 {
                let input = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let mut out = vec![];
                let mut output = ctx.run_ui(input, |ui| {
                    let buttons = v.buttons_row(ui, "dev", &mut out);
                    let input = v.input_row(ui, "dev", false, None, &[], &mut out);
                    rows = (buttons, input);
                });
                output.textures_delta.clear();
            }
            assert!(rows.0.right() <= width + 0.5, "{width}: {:?}", rows.0);
            assert!(rows.1.right() <= width + 0.5, "{width}: {:?}", rows.1);
        }
    }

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
        assert!(v.history.lines().is_empty(), "kept once the core took it");
        v.done(AdbExit::Code(0), &[]);
        assert_eq!(v.history.lines(), ["install a.apk"]);
        // An empty line is nothing, running or not.
        assert_eq!(typed(&mut v, "  "), None);
        assert_eq!(v.output.len(), 2, "the echo and the exit note");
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
            assert!(v.output.is_empty() && v.history.lines().is_empty() && !v.running);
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
        assert_eq!(rows[1], &Row::Out("1 file pulled".into(), None));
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
        assert_eq!(v.output.back(), Some(&Row::Out("l2499".into(), None)));
    }

    #[test]
    fn typed_lines_and_device_output_are_different_rows() {
        let mut v = AdbView::default();
        typed(&mut v, "shell id");
        v.push_output(vec!["adb pull /etc".into()]);
        assert!(matches!(v.output[0], Row::Echo(_)));
        assert!(matches!(v.output[1], Row::Out(..)));
    }

    fn hl(words: &[&str], generation: u64) -> Arc<Highlighter> {
        let words: Vec<aemu_core::HighlightWord> = words
            .iter()
            .map(|w| aemu_core::HighlightWord {
                pattern: (*w).into(),
                regex: false,
                match_case: false,
                color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Yellow),
                on: true,
                session_only: false,
            })
            .collect();
        Arc::new(Highlighter::compile(&words, generation).0)
    }

    fn listed(v: &AdbView, h: &Highlighter, word: u16) -> Vec<String> {
        let key = h.key(word).expect("a word");
        v.matches
            .bucket(key, aemu_core::HighlightSource::Adb)
            .map(|b| {
                b.entries
                    .iter()
                    .inspect(|e| assert_eq!(e.target, aemu_core::JumpTarget::Adb))
                    .map(|e| e.snippet.shown(true).text)
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn adb_output_marked_and_listed() {
        let mut v = AdbView::default();
        let h = hl(&["apple"], 1);
        v.set_highlighter(&h);
        typed(&mut v, "shell echo apple");
        v.push_output(vec!["an apple".into(), "pear".into()]);
        // The typed line is ours: never marked.
        assert!(matches!(v.output[0], Row::Echo(_)));
        let marks = |v: &AdbView, i: usize| match &v.output[i] {
            Row::Out(_, m) => m.as_deref().map(<[Mark]>::to_vec),
            _ => panic!("an output row"),
        };
        assert_eq!(
            marks(&v, 1),
            Some(vec![Mark {
                range: 3..8,
                word: 0
            }])
        );
        assert_eq!(marks(&v, 2), None);
        assert_eq!(listed(&v, &h, 0), ["an apple"]);
        // Another word marks what is shown and lists it; the word kept
        // isn't listed twice.
        let h2 = hl(&["pear", "apple"], 2);
        v.set_highlighter(&h2);
        assert_eq!(marks(&v, 2).map(|m| m.len()), Some(1));
        assert_eq!(marks(&v, 1).map(|m| m[0].word), Some(1));
        assert_eq!(listed(&v, &h2, 0), ["pear"]);
        assert_eq!(listed(&v, &h2, 1), ["an apple"]);
        // The same matcher again does nothing.
        v.set_highlighter(&h2);
        assert_eq!(v.matches.added(), 2);
    }

    fn with_history(lines: &[&str]) -> AdbView {
        let mut v = AdbView::default();
        for l in lines {
            v.history.add(l);
        }
        v
    }

    #[test]
    fn history_is_capped_at_500_lines() {
        let mut v = AdbView::default();
        for i in 0..505 {
            typed(&mut v, &format!("c{i}"));
            v.done(AdbExit::Code(0), &[]);
        }
        assert_eq!(v.history.lines().len(), 500);
        assert_eq!(v.history.lines()[0], "c5");
    }

    #[test]
    fn up_and_down_walk_the_history_and_keep_the_draft() {
        let mut v = with_history(&["a", "b"]);
        v.input = "half typed".into();
        v.history_up();
        assert_eq!(v.input, "b");
        v.history_up();
        v.history_up();
        assert_eq!(v.input, "a");
        v.history_down();
        assert_eq!(v.input, "b");
        v.history_down();
        // Past the newest entry the draft comes back, not an empty field.
        assert_eq!((v.input.as_str(), v.history_pos), ("half typed", None));
        v.history_down();
        assert_eq!(v.input, "half typed", "nothing to walk");
        // An empty draft stays empty.
        v.input.clear();
        v.history_up();
        v.history_down();
        assert_eq!(v.input, "");
        // Typing while an entry is shown makes it the new draft.
        v.history_up();
        v.edited();
        v.input = "b -x".into();
        v.history_up();
        assert_eq!(v.input, "b", "walks from the newest again");
        v.history_down();
        assert_eq!(v.input, "b -x");
    }

    #[test]
    fn history_from_the_core_goes_before_what_was_typed_here() {
        let mut v = with_history(&["new"]);
        v.history_loaded(vec!["old1".into(), "old2".into(), "new".into()]);
        assert_eq!(v.history.lines(), ["old1", "old2", "new"]);
        v.history_loaded(vec![]);
        assert_eq!(v.history.lines(), ["old1", "old2", "new"]);
    }

    #[test]
    fn every_sent_line_is_offered_to_the_core_and_clearing_tells_it_too() {
        let mut v = AdbView::default();
        let mut out = vec![];
        v.input = "shell id".into();
        v.send_line("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AdbRun(l),
                ..
            }] if l == "shell id"
        ));
        out.clear();
        v.flush_history("d", &mut out);
        assert!(out.is_empty(), "not before the command ended");
        v.done(AdbExit::Code(0), &[]);
        v.flush_history("d", &mut out);
        v.flush_history("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AdbHistory(HistoryOp::Add(h)),
                ..
            }] if h.as_str() == "shell id"
        ));
        out.clear();
        v.input = "devices".into();
        v.send_line("d", &mut out);
        out.clear();
        v.input = "id".into();
        v.send_line("d", &mut out);
        assert!(out.is_empty(), "refused while running: nothing is sent");
        v.clear_history();
        v.answer_clear_history(true, "d", &mut out);
        assert!(v.history.lines().is_empty() && v.history_pos.is_none());
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AdbHistory(HistoryOp::Clear),
                ..
            }]
        ));
    }

    #[test]
    fn the_saved_history_is_asked_for_once() {
        let mut v = AdbView::default();
        let mut out = vec![];
        v.request_history("d", &mut out);
        v.request_history("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::AdbHistory(HistoryOp::Load),
                ..
            }]
        ));
    }

    fn pk(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn tab_completes_the_common_prefix_then_cycles() {
        let pkgs = pk(&["com.android.chrome", "com.android.settings", "org.x.y"]);
        let mut v = AdbView {
            input: "shell pm path c".into(),
            ..Default::default()
        };
        v.tab(&pkgs);
        assert_eq!(v.input, "shell pm path com.android.");
        // Nothing more in common: the candidates are tried in turn.
        v.tab(&pkgs);
        assert_eq!(v.input, "shell pm path com.android.chrome");
        v.tab(&pkgs);
        assert_eq!(v.input, "shell pm path com.android.settings");
        v.tab(&pkgs);
        assert_eq!(v.input, "shell pm path com.android.chrome", "wraps");
        // Typing something ends the cycle.
        v.input.push('x');
        v.tab(&pkgs);
        assert_eq!(v.input, "shell pm path com.android.chromex");
        // One candidate is completed and ends with a space.
        let mut v = AdbView {
            input: "sh".into(),
            ..Default::default()
        };
        v.tab(&[]);
        assert_eq!(v.input, "shell ");
        // No candidates: the line is left alone.
        v.input = "shell ls /sd".into();
        v.tab(&[]);
        assert_eq!(v.input, "shell ls /sd");
    }

    #[test]
    fn a_preset_that_only_reads_runs_and_am_start_only_fills() {
        use super::super::adb_complete::PRESETS;
        let mut v = AdbView::default();
        let props = PRESETS.iter().find(|p| p.line == "shell getprop").unwrap();
        assert_eq!(v.preset(props, None).as_deref(), Some("shell getprop"));
        assert!(v.running);
        assert_eq!(
            v.output.back(),
            Some(&Row::Echo("adb shell getprop".into()))
        );
        v.done(AdbExit::Code(0), &[]);
        let start = PRESETS
            .iter()
            .find(|p| p.line.contains("am start"))
            .unwrap();
        assert_eq!(v.preset(start, Some("com.example.notes")), None);
        assert_eq!(v.input, "shell am start -n com.example.notes/<activity>");
        assert!(!v.running, "only filled; Enter sends it");
        // A preset that needs an app does nothing without one.
        let info = PRESETS.iter().find(|p| p.needs_package).unwrap();
        v.input.clear();
        assert_eq!(v.preset(info, None), None);
        assert_eq!(v.input, "");
        // While a command runs a preset does nothing: the draft stays.
        v.input = "devices".into();
        v.submit();
        v.input = "my draft".into();
        assert_eq!(v.preset(props, None), None);
        assert_eq!(v.input, "my draft");
    }

    #[test]
    fn a_line_the_core_refused_is_not_added_to_the_history() {
        let mut v = AdbView::default();
        typed(&mut v, "kill-server");
        v.failed(&UserError {
            title: "kill-server isn't allowed here.".into(),
            next_step: String::new(),
            details: String::new(),
        });
        let mut out = vec![];
        v.flush_history("d", &mut out);
        assert!(v.history.lines().is_empty() && out.is_empty());
        typed(&mut v, "devices");
        v.done(AdbExit::Stopped, &[]);
        assert_eq!(v.history.lines(), ["devices"]);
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
