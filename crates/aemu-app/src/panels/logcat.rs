//! The Logcat tab: the device's log with a level and a query (see
//! [`super::logquery_bar`]), process markers, crash grouping, pause, clear and
//! save. The lines are kept by [`super::logbuffer`]; log text is untrusted and
//! shown as single-line plain labels only.

use super::lines::fixed_row;
use super::listnav::ListNav;
use super::logbuffer::{
    GroupKind, Hit, LogBuffer, MARKER_TAG, ROW_LIMIT, RowLook, SecretInfo, Shown,
};
use super::logquery_bar::{ActiveFilter, BarState};
use super::{Busy, focus_ring};
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, LogBufferKind, LogLevel, LogLine, SavedFilter, ToolCommand, UserError,
    format_threadtime,
};
use egui::{Align, Layout, RichText, ScrollArea, Sense, Ui, vec2};
use std::collections::BTreeSet;

/// Most lines drawn while wrapping (rows then differ in height).
const WRAP_ROWS: usize = 500;
/// Most lines of a wrapped message.
const WRAP_LINES: usize = 5;
const HOVER_LIMIT: usize = 4_000;
/// The most lines one copy takes.
pub const COPY_LINES_MAX: usize = 5_000;
/// The log buffers the menu offers (the core allows more, see
/// [`LogBufferKind`]).
const BUFFER_CHOICES: [(LogBufferKind, &str); 4] = [
    (LogBufferKind::Main, "main"),
    (LogBufferKind::System, "system"),
    (LogBufferKind::Crash, "crash"),
    (LogBufferKind::Events, "events"),
];
/// The marker line after a change of buffers.
const BUFFERS_CHANGED: &str = "— buffers changed —";

/// A piece of a message: plain, or a hit of a secret rule (`label` names the
/// rule, never the text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Segment<'a> {
    pub text: &'a str,
    pub label: Option<&'static str>,
}

/// `text` cut at the `hits` (in order, inside `text`) into plain pieces and
/// secret hits; joined they are `text` again. Empty for empty text.
fn segments<'a>(text: &'a str, hits: &[Hit]) -> Vec<Segment<'a>> {
    let mut out = Vec::new();
    let mut at = 0;
    for hit in hits {
        let (Some(plain), Some(secret)) = (text.get(at..hit.start), text.get(hit.start..hit.end))
        else {
            continue;
        };
        if !plain.is_empty() {
            out.push(Segment {
                text: plain,
                label: None,
            });
        }
        out.push(Segment {
            text: secret,
            label: Some(hit.label),
        });
        at = hit.end;
    }
    if let Some(rest) = text.get(at..).filter(|r| !r.is_empty()) {
        out.push(Segment {
            text: rest,
            label: None,
        });
    }
    out
}

/// [`segments`] of `text` scanned now (the rows keep theirs from when the
/// line arrived).
#[cfg(test)]
pub(super) fn row_segments(text: &str) -> Vec<Segment<'_>> {
    segments(text, &super::logbuffer::hits_of(text))
}

#[derive(Debug, Default)]
pub struct LogcatView {
    pub buffer: LogBuffer,
    /// The level and query, compiled.
    pub active: ActiveFilter,
    /// The saved queries (the core's; the window hands them over).
    pub saved: Vec<SavedFilter>,
    /// The app the tabs are scoped to, set by the panel each frame.
    pub context: Option<String>,
    /// What the query bar remembers (name being typed, help, confirmations).
    pub bar: BarState,
    /// A `StartLogcat` was sent and the stream hasn't ended.
    pub running: bool,
    /// The stream ended while the device runs.
    pub ended: bool,
    /// The stream was replaced (new buffers): lines of the old one still on
    /// their way are dropped until the new one says it has started; it goes
    /// on from the newest line, so none are lost.
    replacing: bool,
    /// Why the stream couldn't start, if it couldn't.
    pub failure: Option<String>,
    /// Why Save was refused; the panel shows it as a notice.
    pub save_error: Option<UserError>,
    /// adbd restarted: the end of the stream that comes next is expected.
    reset: bool,
    /// Long messages wrap (up to five lines) instead of scrolling sideways.
    pub wrap: bool,
    /// Clear was pressed: asking whether the device's log goes too.
    pub confirm_clear: bool,
    /// The list's keyboard use and selected line (the anchor of a range).
    pub nav: ListNav,
    /// The log buffers read (empty: main, system and crash).
    pub buffers: Vec<LogBufferKind>,
    /// The selected lines, by number (see [`LogBuffer::seq_at`]), so lines
    /// falling off the buffer never change which ones are selected.
    pub selected: BTreeSet<u64>,
    /// The line a Shift-click extends from.
    anchor: Option<u64>,
    /// What the last copy said.
    pub copied: Option<String>,
    /// "Show traffic before this crash" was picked on this line (its index;
    /// the panel does it).
    pub jump_to_traffic: Option<usize>,
}

impl LogcatView {
    /// The choices kept for the device (see `aemu_core::ui_state`); the
    /// pause and the lines are not choices.
    pub fn ui_state(&self) -> aemu_core::LogcatUi {
        aemu_core::LogcatUi {
            query: Some(self.active.filter.query_text.clone()),
            level: Some(self.active.filter.min_level.as_char().to_string()),
            wrap: Some(self.wrap),
            buffers: Some(
                self.buffers
                    .iter()
                    .map(|b| b.as_arg().to_string())
                    .collect(),
            ),
        }
    }

    /// Takes back the kept choices (the window opens, before Logcat
    /// starts); an unknown level or buffer is left out.
    pub fn restore_ui(&mut self, s: &aemu_core::LogcatUi) {
        if let Some(q) = &s.query {
            self.set_query(q);
        }
        if let Some(level) = s
            .level
            .as_deref()
            .and_then(|l| l.chars().next())
            .and_then(LogLevel::from_char)
        {
            self.active.filter.min_level = level;
        }
        if let Some(w) = s.wrap {
            self.wrap = w;
        }
        if let Some(kept) = &s.buffers {
            let mut buffers: Vec<LogBufferKind> = Vec::new();
            for b in kept.iter().filter_map(|b| LogBufferKind::from_arg(b)) {
                if BUFFER_CHOICES.iter().any(|(k, _)| *k == b) && !buffers.contains(&b) {
                    buffers.push(b);
                }
            }
            self.buffers = buffers;
        }
        self.refresh_filter();
    }

    /// Lines from the device: dropped while an old stream's last ones come in.
    pub fn lines_arrived(&mut self, lines: Vec<LogLine>) {
        if !self.replacing {
            self.buffer.push(lines);
        }
    }

    /// The new stream started: from here on its lines count.
    pub fn stream_started(&mut self, system_pid: Option<u32>) {
        self.replacing = false;
        self.buffer.set_system_pid(system_pid);
    }

    pub fn stream_ended(&mut self) {
        self.replacing = false;
        self.running = false;
        // The device's adbd restarted: its end isn't a stop, the log goes on.
        self.ended = !std::mem::take(&mut self.reset);
    }

    /// `StartLogcat` failed: nothing runs, and the tab says why.
    pub fn failed(&mut self, e: &UserError) {
        self.stream_ended();
        self.failure = Some(format!("{} {}", e.title, e.next_step).trim().to_string());
    }

    /// adbd restarted: the stream ended with it; it starts again, with a marker.
    pub fn reconnect_after_reset(&mut self) {
        if self.running {
            // The end of the old stream follows; it is not to be reported.
            self.reset = true;
        }
        self.replacing = false;
        self.running = false;
        self.ended = false;
        self.failure = None;
        self.buffer.device_reset();
    }

    /// The device stopped: the stream starts again when the panel shows on
    /// a running device.
    pub fn device_stopped(&mut self) {
        self.replacing = false;
        self.running = false;
        self.ended = false;
        self.failure = None;
    }

    /// The panel closed: the stream stops (the log is dropped when it
    /// starts again, see [`start`](Self::start)).
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.running {
            out.push(tool(id, ToolCommand::StopLogcat));
        }
        self.device_stopped();
    }

    /// Starts the stream. A log that has lines goes on from the time of its
    /// newest one, with a marker (the lines before it are kept: Restart, or
    /// the panel closed and opened again, doesn't wipe what the user was
    /// reading); a new log asks for the device's last lines.
    pub fn start(&mut self, id: &str, out: &mut Vec<Command>) {
        self.start_with(id, out, "— reconnected —");
    }

    /// [`start`](Self::start), the marker of a continued log saying `note`.
    fn start_with(&mut self, id: &str, out: &mut Vec<Command>, note: &str) {
        let since = self.buffer.last_time();
        self.buffer.set_paused(false);
        self.replacing = self.running;
        self.running = true;
        self.ended = false;
        self.failure = None;
        let buffers = self.buffers.clone();
        match since {
            Some(since) => {
                self.buffer.reconnecting_with(note);
                out.push(tool(id, ToolCommand::StartLogcatSince { since, buffers }));
            }
            None => out.push(tool(id, ToolCommand::StartLogcat { buffers })),
        }
    }

    /// The buffers read now.
    fn effective_buffers(&self) -> &[LogBufferKind] {
        if self.buffers.is_empty() {
            &LogBufferKind::DEFAULT
        } else {
            &self.buffers
        }
    }

    /// Whether `kind` is one of the buffers read.
    pub fn buffer_on(&self, kind: LogBufferKind) -> bool {
        self.effective_buffers().contains(&kind)
    }

    /// The buffers after `kind` is switched, or `None` if that would leave
    /// none.
    pub fn toggled_buffers(&self, kind: LogBufferKind) -> Option<Vec<LogBufferKind>> {
        let mut next: BTreeSet<LogBufferKind> = self.effective_buffers().iter().copied().collect();
        if !next.remove(&kind) {
            next.insert(kind);
        }
        (!next.is_empty()).then(|| next.into_iter().collect())
    }

    /// Reads these buffers from now on. A stream that runs starts again from
    /// the time of its newest line (the lines stay, a marker says what
    /// happened); otherwise the next start uses them.
    pub fn set_buffers(&mut self, id: &str, buffers: Vec<LogBufferKind>, out: &mut Vec<Command>) {
        let same = |a: &[LogBufferKind], b: &[LogBufferKind]| {
            a.iter().collect::<BTreeSet<_>>() == b.iter().collect::<BTreeSet<_>>()
        };
        let unchanged = same(
            self.effective_buffers(),
            if buffers.is_empty() {
                &LogBufferKind::DEFAULT
            } else {
                &buffers
            },
        );
        if unchanged {
            return;
        }
        self.buffers = buffers;
        if self.running {
            self.start_with(id, out, BUFFERS_CHANGED);
        }
    }

    /// The number of the line in list row `row`.
    fn seq_of_row(&self, row: usize) -> Option<u64> {
        self.buffer.seq_at(self.buffer.shown().get(row)?.index)
    }

    /// The list row that shows the line numbered `seq`.
    fn row_of_seq(&self, seq: u64) -> Option<usize> {
        self.buffer.row_of(self.buffer.index_of_seq(seq)?)
    }

    /// A click on `row`: selects it, or with `extend` everything from the
    /// anchor (the row clicked before) to it.
    pub fn select_click(&mut self, row: usize, extend: bool) {
        let Some(seq) = self.seq_of_row(row) else {
            return;
        };
        self.copied = None;
        match self
            .anchor
            .and_then(|a| self.row_of_seq(a))
            .filter(|_| extend)
        {
            Some(anchor) => {
                let (from, to) = (anchor.min(row), anchor.max(row));
                self.selected = (from..=to).filter_map(|r| self.seq_of_row(r)).collect();
                self.nav.selected = Some(anchor);
                self.nav.focused = true;
            }
            None => {
                self.nav.click(row, egui::Modifiers::NONE);
                self.selected = BTreeSet::from([seq]);
                self.anchor = Some(seq);
            }
        }
    }

    /// Chooses line `seq` and scrolls to it. A query that hides it goes
    /// (the level stays).
    pub fn show_line(&mut self, seq: u64) {
        self.refresh_filter();
        self.buffer.ensure_filtered(&self.active);
        if self.row_of_seq(seq).is_none() && self.buffer.index_of_seq(seq).is_some() {
            self.set_query("");
            self.buffer.ensure_filtered(&self.active);
        }
        match self.row_of_seq(seq) {
            Some(row) => {
                self.select_row(row);
                self.nav.reveal = true;
            }
            None => self.clear_selection(),
        }
    }

    /// Selects only list row `row` (without giving the list the keyboard).
    pub(super) fn select_row(&mut self, row: usize) {
        self.nav.selected = Some(row);
        self.selected = self.seq_of_row(row).into_iter().collect();
        self.anchor = self.seq_of_row(row);
        self.copied = None;
    }

    /// Keeps the selection true to the lines it was made on: lines that fell
    /// off the buffer leave it, and the row of the anchor follows its line.
    fn follow_selection(&mut self) {
        let first = self.buffer.first_seq();
        self.selected.retain(|s| *s >= first);
        if let Some(anchor) = self.anchor {
            match self.row_of_seq(anchor) {
                Some(row) => self.nav.selected = Some(row),
                None => {
                    self.anchor = None;
                    self.nav.selected = None;
                }
            }
        }
    }

    /// Nothing is selected any more.
    pub fn clear_selection(&mut self) {
        self.nav.selected = None;
        self.selected.clear();
        self.anchor = None;
        self.copied = None;
    }

    /// Whether Copy has something to copy: a selected line still in the
    /// buffer (checked each frame, so it stops at the first one).
    fn can_copy(&self) -> bool {
        self.selected
            .iter()
            .any(|seq| self.buffer.index_of_seq(*seq).is_some())
    }

    /// The selected log lines that are still in the buffer, oldest first.
    fn selected_lines(&self) -> Vec<&LogLine> {
        self.selected
            .iter()
            .filter_map(|seq| self.buffer.line(self.buffer.index_of_seq(*seq)?))
            .collect()
    }

    /// The selected log lines as plain `threadtime` text, one per line, at most
    /// [`COPY_LINES_MAX`] (the first ones). Lines that fell off the buffer are
    /// left out, and the tab's own process marker rows are not log lines.
    pub fn copy_selection(&self) -> String {
        let mut text = String::new();
        for l in self.selected_lines().into_iter().take(COPY_LINES_MAX) {
            text.push_str(&aemu_core::sanitize_line(&format_threadtime(l), false));
            text.push('\n');
        }
        text
    }

    /// Copies the selection to the clipboard and says how much.
    fn copy(&mut self, ctx: &egui::Context) {
        let text = self.copy_selection();
        let n = text.lines().count();
        if n == 0 {
            return;
        }
        ctx.copy_text(text);
        let total = self.selected_lines().len();
        self.copied = Some(if total > n {
            format!("Copied the first {n} of {total} selected lines")
        } else if n == 1 {
            "Copied 1 line".into()
        } else {
            format!("Copied {n} lines")
        });
    }

    /// Starts the stream if the panel is showing and none runs.
    pub fn ensure_started(&mut self, id: &str, out: &mut Vec<Command>) {
        if !self.running && !self.ended {
            self.start(id, out);
        }
    }

    pub fn toggle_pause(&mut self) {
        self.buffer.set_paused(!self.buffer.paused());
    }

    /// Whether Save has lines to write.
    pub fn can_save(&mut self) -> bool {
        self.refresh_filter();
        !self.buffer.filtered(&self.active).is_empty()
    }

    /// The app context changed (or was cleared): a selected row is a row of
    /// the old view.
    pub fn context_changed(&mut self) {
        self.clear_selection();
    }

    /// Asks the core to write the filtered lines to a file.
    pub fn save(&mut self, id: &str, out: &mut Vec<Command>) {
        self.save_within(id, out, aemu_core::MAX_SAVED_LOG_BYTES);
    }

    /// [`save`](Self::save) with a size limit of `limit` bytes: a bigger log
    /// is refused (`save_error`) before its text is built.
    fn save_within(&mut self, id: &str, out: &mut Vec<Command>, limit: usize) {
        // What was typed counts, even before the pause that applies it.
        self.settle_now();
        if !self.can_save() {
            return;
        }
        let size = self.buffer.export_len(&self.active);
        if size > limit {
            self.save_error = Some(aemu_core::log_too_big(size));
            return;
        }
        self.save_error = None;
        let text = self.buffer.export_text(&self.active);
        out.push(tool(id, ToolCommand::SaveLog(text)));
    }

    pub fn ui(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        self.refresh_filter();
        self.buffer.ensure_filtered(&self.active);
        self.toolbar(ui, id, busy, out);
        ui.add_space(2.0);
        let header = if self.buffer.paused() {
            format!("Paused · {} new lines", self.buffer.held())
        } else {
            format!(
                "{} of {} lines",
                self.buffer.filtered_indices().len(),
                self.buffer.len()
            )
        };
        let dropped = self.buffer.dropped;
        let header = if dropped > 0 {
            format!("{header} · {dropped} oldest dropped")
        } else {
            header
        };
        muted(
            ui,
            match &self.copied {
                Some(copied) => format!("{header} · {copied}"),
                None => header,
            },
        );
        if self.ended {
            ui.horizontal(|ui| {
                ui.label(self.failure.as_deref().unwrap_or("Logcat stopped."));
                if ui.button("Reconnect").clicked() {
                    self.start(id, out);
                }
            });
        }
        ui.add_space(2.0);
        // The list fills the rest of the panel, also while it has no lines.
        super::list_background(ui, ui.available_height());
        if self.buffer.is_empty() {
            muted(ui, "Waiting for log lines…");
            return;
        }
        self.refresh_filter();
        self.buffer.ensure_filtered(&self.active);
        let total = self.buffer.shown().len();
        if total == 0 {
            muted(ui, "No lines match the filters.");
            return;
        }
        self.follow_selection();
        let before = self.nav.selected;
        ui.input_mut(|i| self.nav.take_keys(i, total, 12));
        if let Some(row) = self.nav.selected.filter(|r| Some(*r) != before) {
            // Moved by key: the selection is the row it moved to.
            self.select_row(row);
        }
        if self.nav.focused
            && !ui.ctx().egui_wants_keyboard_input()
            && ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)))
        {
            let ctx = ui.ctx().clone();
            self.copy(&ctx);
        }
        let list_rect = ui.available_rect_before_wrap();
        if self.wrap {
            self.wrapped_list(ui, total);
        } else {
            self.columns_list(ui, total);
        }
        focus_ring(ui, list_rect, self.nav.focused);
    }

    /// The rows as columns (time, level, tag, message), the message as long as
    /// it is: the list scrolls sideways.
    fn columns_list(&mut self, ui: &mut Ui, total: usize) {
        let p = theme::palette_of(ui);
        let row_height = list_row_height(ui);
        let buffer = &self.buffer;
        let shown = buffer.shown();
        let (selection, keyboard) = (&self.selected, self.nav.focused);
        let mut clicked = None;
        let mut traffic = None;
        let area = self.nav.scroll(
            ScrollArea::both()
                .auto_shrink([false, false])
                .stick_to_bottom(true),
            // The list navigation counts rows with the spacing between them.
            row_height + ui.spacing().item_spacing.y,
        );
        // `show_rows` takes the height without the spacing and adds it itself;
        // every row is drawn exactly that tall, so the rows fill the view.
        let output = area.show_rows(ui, row_height, total, |ui, range| {
            for row in range {
                let Some(s) = shown.get(row) else {
                    continue;
                };
                let hit = fixed_row(ui, row_height, Layout::left_to_right(Align::Min), |ui| {
                    draw_row(
                        ui,
                        buffer,
                        s,
                        &p,
                        picked(buffer, s, selection),
                        keyboard,
                        false,
                    )
                });
                if hit.clicked {
                    clicked = Some(row);
                }
                if hit.traffic {
                    traffic = Some(s.index);
                }
            }
        });
        self.nav.seen(&output);
        if let Some(row) = clicked {
            let extend = ui.input(|i| i.modifiers.shift);
            self.select_click(row, extend);
        }
        if traffic.is_some() {
            self.jump_to_traffic = traffic;
        }
    }

    /// The newest rows with long messages wrapped (rows differ in height, so
    /// only a part of the log is drawn).
    fn wrapped_list(&mut self, ui: &mut Ui, total: usize) {
        let p = theme::palette_of(ui);
        let buffer = &self.buffer;
        let shown = buffer.shown();
        let first = total.saturating_sub(WRAP_ROWS);
        let (selection, keyboard) = (&self.selected, self.nav.focused);
        if first > 0 {
            muted(ui, format!("Wrapping shows the newest {WRAP_ROWS} lines"));
        }
        let mut clicked = None;
        let mut traffic = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for row in first..total {
                    let Some(s) = shown.get(row) else {
                        continue;
                    };
                    let hit = draw_row(
                        ui,
                        buffer,
                        s,
                        &p,
                        picked(buffer, s, selection),
                        keyboard,
                        true,
                    );
                    if hit.clicked {
                        clicked = Some(row);
                    }
                    if hit.traffic {
                        traffic = Some(s.index);
                    }
                }
            });
        if let Some(row) = clicked {
            let extend = ui.input(|i| i.modifiers.shift);
            self.select_click(row, extend);
        }
        if traffic.is_some() {
            self.jump_to_traffic = traffic;
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        self.query_bar(ui, id, out);
        ui.horizontal_wrapped(|ui| {
            let label = if self.buffer.paused() {
                "Resume"
            } else {
                "Pause"
            };
            if ui.button(label).clicked() {
                self.toggle_pause();
            }
            let clearing = busy.is(aemu_core::CLEAR_LOG_KEY);
            if ui
                .add_enabled(!clearing, egui::Button::new("Clear"))
                .clicked()
            {
                self.confirm_clear = true;
            }
            ui.toggle_value(&mut self.wrap, "Wrap")
                .on_hover_text("Wrap long messages instead of scrolling sideways");
            // The filter may have just changed: settle it before asking.
            let any = self.can_save();
            let saving = busy.is(aemu_core::SAVE_LOG_KEY);
            let save = ui
                .add_enabled(any && !saving, egui::Button::new("Save"))
                .on_disabled_hover_text(if saving {
                    "Saving…"
                } else {
                    "There are no lines to save"
                });
            if save.clicked() {
                self.save(id, out);
            }
            if clearing || saving {
                ui.spinner();
            }
            let copy = ui
                .add_enabled(self.can_copy(), egui::Button::new("Copy"))
                .on_hover_text("Copy the selected lines as plain text")
                .on_disabled_hover_text("Select lines first: click, then Shift-click for a range");
            if copy.clicked() {
                let ctx = ui.ctx().clone();
                self.copy(&ctx);
            }
            self.buffers_menu(ui, id, out);
        });
        if self.confirm_clear {
            ui.horizontal_wrapped(|ui| {
                ui.label("Clear the device's log too?");
                if ui.button("Clear both").clicked() {
                    self.clear_view();
                    out.push(tool(id, ToolCommand::ClearLogcat));
                    self.confirm_clear = false;
                }
                if ui.button("Only this view").clicked() {
                    self.clear_view();
                    self.confirm_clear = false;
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_clear = false;
                }
            });
        }
    }
}

impl LogcatView {
    /// The buffers to read. At least one stays on.
    fn buffers_menu(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        ui.menu_button("Buffers", |ui| {
            for (kind, name) in BUFFER_CHOICES {
                let mut on = self.buffer_on(kind);
                let next = self.toggled_buffers(kind);
                let check = ui
                    .add_enabled(next.is_some(), egui::Checkbox::new(&mut on, name))
                    .on_disabled_hover_text("At least one buffer stays on");
                if check.changed()
                    && let Some(next) = next
                {
                    self.set_buffers(id, next, out);
                }
            }
            muted(ui, "events is shown as plain lines");
        })
        .response
        .on_hover_text("Choose the log buffers to read");
    }
}

/// The widths of the columns of a log row at a list `width` wide: the
/// message gets what the time, the level and the tag leave.
pub fn column_widths(width: f32, char_width: f32) -> (f32, f32, f32, f32) {
    let time = char_width * 8.0;
    let level = 18.0;
    let tag = (char_width * 10.0).min(width * 0.25);
    let message = (width - time - level - tag - 16.0).max(0.0);
    (time, level, tag, message)
}

/// The time of day of a log time (`MM-DD HH:MM:SS.mmm`), to the second (the
/// hover text has the whole line).
pub(super) fn clock(time: &str) -> &str {
    let t = time.split_once(' ').map_or(time, |(_, t)| t);
    t.split_once('.').map_or(t, |(secs, _)| secs)
}

/// Whether the line of list row `s` is selected.
fn picked(buffer: &LogBuffer, s: &Shown, selection: &BTreeSet<u64>) -> bool {
    buffer
        .seq_at(s.index)
        .is_some_and(|seq| selection.contains(&seq))
}

/// What a row was used for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RowHit {
    clicked: bool,
    /// "Show traffic before this crash" was picked in its menu.
    traffic: bool,
}

/// The row menu entry of a crash or ANR line.
pub const TRAFFIC_BEFORE: &str = "Show traffic before this crash";

/// Draws list row `s`: a log line, or the marker above a process start or
/// end.
fn draw_row(
    ui: &mut Ui,
    buffer: &LogBuffer,
    s: &Shown,
    p: &theme::Palette,
    selected: bool,
    keyboard: bool,
    wrap: bool,
) -> RowHit {
    if let Some(text) = buffer.marker_text(s) {
        return RowHit {
            clicked: process_row(ui, &text, p, selected, keyboard),
            traffic: false,
        };
    }
    let Some(l) = buffer.line(s.index) else {
        return RowHit::default();
    };
    let secret = buffer.secret_info(s.index);
    let state = RowState {
        selected,
        keyboard,
        wrap,
    };
    let marked = (buffer.marks(s.index), buffer.highlighter());
    log_row(ui, l, buffer.look(s.index), secret, marked, p, state)
}

/// The row that says a process started or ended: text of ours, not the log's.
fn process_row(
    ui: &mut Ui,
    text: &str,
    p: &theme::Palette,
    selected: bool,
    keyboard: bool,
) -> bool {
    let background = ui.painter().add(egui::Shape::Noop);
    let row = ui.horizontal_top(|ui| {
        ui.label(
            RichText::new(truncate(text, ROW_LIMIT))
                .monospace()
                .strong()
                .color(p.accent),
        );
    });
    let mut rect = row.response.rect;
    rect.max.x = rect.max.x.max(ui.clip_rect().max.x);
    let response = ui.interact(rect, row.response.id.with("click"), Sense::click());
    let fill = if selected {
        p.accent.gamma_multiply(if keyboard { 0.35 } else { 0.18 })
    } else {
        p.elevated.gamma_multiply(0.6)
    };
    ui.painter()
        .set(background, egui::Shape::rect_filled(rect, 2.0, fill));
    response.clicked()
}

/// How a log row is drawn beyond its line.
#[derive(Debug, Clone, Copy)]
struct RowState {
    selected: bool,
    /// The list has the keyboard (a stronger selection colour).
    keyboard: bool,
    wrap: bool,
}

/// One log row: time, a coloured level badge, the tag and the message. The
/// hover text has the whole line; a crash or ANR line has a menu.
fn log_row(
    ui: &mut Ui,
    l: &LogLine,
    look: RowLook,
    secret: Option<&SecretInfo>,
    (marks, hl): (&[aemu_core::Mark], Option<&aemu_core::Highlighter>),
    p: &theme::Palette,
    state: RowState,
) -> RowHit {
    let RowState {
        selected,
        keyboard,
        wrap,
    } = state;
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let char_width = ui.fonts_mut(|f| f.glyph_width(&font, 'm'));
    let view = ui.clip_rect().width();
    let (time_w, level_w, tag_w, message_w) = column_widths(view, char_width);
    let background = ui.painter().add(egui::Shape::Noop);
    let marker = l.tag == MARKER_TAG;
    let dim = look.stack || look.unverified;
    let message_color = match l.level {
        _ if dim => p.muted,
        LogLevel::Error | LogLevel::Fatal => p.bad_text,
        LogLevel::Warn => p.warn_text,
        _ => p.text,
    };
    let row = ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if marker {
            ui.label(RichText::new(&l.message).italics().color(p.muted));
            return;
        }
        fixed(ui, time_w, |ui| {
            ui.label(RichText::new(clock(&l.time)).monospace().color(p.muted));
        });
        fixed(ui, level_w, |ui| level_badge(ui, l.level, p));
        fixed(ui, tag_w, |ui| {
            let tag = RichText::new(truncate(&l.tag, 60)).monospace();
            let tag = if dim { tag.color(p.muted) } else { tag };
            ui.add(egui::Label::new(tag).truncate());
        });
        if look.opener
            && let Some(kind) = look.group
        {
            let (name, color) = match kind {
                GroupKind::Crash => ("Crash", p.bad),
                GroupKind::Anr => ("ANR", p.warn),
            };
            ui.label(
                RichText::new(name)
                    .small()
                    .strong()
                    .color(p.on_accent)
                    .background_color(color),
            );
        }
        let message = truncate(&l.message, ROW_LIMIT);
        if wrap || secret.is_some() || !marks.is_empty() {
            let hits = secret.map_or(&[][..], |s| &s.hits);
            let mut job = row_job(&message, hits, marks, hl, &font, message_color, p);
            if wrap {
                job.wrap.max_width = message_w.max(char_width * 8.0);
                job.wrap.max_rows = WRAP_LINES;
                job.wrap.break_anywhere = true;
                ui.add(egui::Label::new(job));
            } else {
                ui.add(egui::Label::new(job).extend());
            }
        } else {
            let text = RichText::new(message).monospace().color(message_color);
            let text = if !dim
                && (l.level == LogLevel::Fatal || l.message.starts_with("FATAL EXCEPTION"))
            {
                text.strong()
            } else {
                text
            };
            // As long as it is: the list scrolls sideways.
            ui.add(egui::Label::new(text).extend());
        }
    });
    let mut rect = row.response.rect;
    rect.max.x = rect.max.x.max(ui.clip_rect().max.x);
    let response = ui.interact(rect, row.response.id.with("click"), Sense::click());
    if selected {
        let alpha = if keyboard { 0.35 } else { 0.18 };
        ui.painter().set(
            background,
            egui::Shape::rect_filled(rect, 2.0, p.accent.gamma_multiply(alpha)),
        );
    } else if marker {
        ui.painter().set(
            background,
            egui::Shape::rect_filled(rect, 2.0, p.elevated.gamma_multiply(0.6)),
        );
    }
    // The bar that ties the lines of one crash or ANR together.
    if let Some(kind) = look.group {
        let color = match kind {
            GroupKind::Crash => p.bad,
            GroupKind::Anr => p.warn,
        };
        let bar = egui::Rect::from_min_max(
            rect.left_top(),
            egui::pos2(rect.left() + 3.0, rect.bottom()),
        );
        ui.painter().rect_filled(bar, 1.0, color);
    }
    let mut traffic = false;
    if look.opener && look.group.is_some() {
        response.context_menu(|ui| {
            if ui.button(TRAFFIC_BEFORE).clicked() {
                traffic = true;
                ui.close();
            }
        });
    }
    // The longer text is only built while the pointer is on the row.
    response.clone().on_hover_ui(|ui| {
        if let Some(info) = secret {
            // The row shows the text; the hover names the rules, never the
            // matched text.
            ui.label(format!("Looks like a secret: {}", info.labels.join(", ")));
        } else {
            ui.label(truncate(&format_threadtime(l), HOVER_LIMIT));
        }
        if look.unverified {
            ui.label(
                RichText::new("Not from system_server, so not counted as a process event")
                    .color(p.muted),
            );
        }
    });
    RowHit {
        clicked: response.clicked(),
        traffic,
    }
}

/// The message as one text, the parts that look like secrets (`hits`, inside
/// `message`) on a warning background.
/// A row's message as a job: the secret look first, then the highlight
/// marks (when there is a matcher), else the plain colour. `marks` lie
/// within the row's text ([`ROW_LIMIT`] characters).
fn row_job(
    message: &str,
    hits: &[Hit],
    marks: &[aemu_core::Mark],
    hl: Option<&aemu_core::Highlighter>,
    font: &egui::FontId,
    color: egui::Color32,
    p: &theme::Palette,
) -> egui::text::LayoutJob {
    match hl {
        Some(hl) if !marks.is_empty() => {
            super::highlight::line_job(message, &[], hits, marks, hl, font, color, p)
        }
        _ => message_job(message, hits, font, color, p),
    }
}

pub(super) fn message_job(
    message: &str,
    hits: &[Hit],
    font: &egui::FontId,
    color: egui::Color32,
    p: &theme::Palette,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let plain = egui::TextFormat {
        font_id: font.clone(),
        color,
        ..Default::default()
    };
    for segment in segments(message, hits) {
        let format = if segment.label.is_some() {
            egui::TextFormat {
                color: p.on_accent,
                background: p.warn,
                ..plain.clone()
            }
        } else {
            plain.clone()
        };
        job.append(segment.text, 0.0, format);
    }
    if job.sections.is_empty() {
        job.append(message, 0.0, plain);
    }
    job
}

/// The height of a row of the columns list, without the spacing between
/// rows: the tallest of its texts and the level badge.
fn list_row_height(ui: &mut Ui) -> f32 {
    let style = ui.style().clone();
    [egui::TextStyle::Monospace, egui::TextStyle::Body]
        .iter()
        .map(|s| {
            let font = s.resolve(&style);
            ui.fonts_mut(|f| f.row_height(&font))
        })
        .fold(BADGE_SIZE, f32::max)
}

/// The side of the level badge.
const BADGE_SIZE: f32 = 16.0;

/// A cell `width` wide (the contents are cut to it).
fn fixed(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui(vec2(width, ui.spacing().interact_size.y.min(18.0)), |ui| {
        ui.set_max_width(width);
        add(ui);
    });
}

/// The level as a small coloured letter in a rounded box.
fn level_badge(ui: &mut Ui, level: LogLevel, p: &theme::Palette) {
    let color = match level {
        LogLevel::Fatal | LogLevel::Error => p.bad,
        LogLevel::Warn => p.warn,
        LogLevel::Info => p.ok,
        LogLevel::Debug | LogLevel::Verbose => p.muted,
    };
    let (rect, response) = ui.allocate_exact_size(vec2(BADGE_SIZE, BADGE_SIZE), Sense::hover());
    ui.painter()
        .rect_filled(rect, 3.0, color.gamma_multiply(0.85));
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        level.as_char().to_string(),
        egui::FontId::monospace(11.0),
        p.on_accent,
    );
    response.on_hover_text(level_name(level));
}

pub(super) fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Verbose => "Verbose",
        LogLevel::Debug => "Debug",
        LogLevel::Info => "Info",
        LogLevel::Warn => "Warn",
        LogLevel::Error => "Error",
        LogLevel::Fatal => "Fatal",
    }
}

pub(super) const LEVELS: [LogLevel; 6] = [
    LogLevel::Verbose,
    LogLevel::Debug,
    LogLevel::Info,
    LogLevel::Warn,
    LogLevel::Error,
    LogLevel::Fatal,
];

fn tool(id: &str, cmd: ToolCommand) -> Command {
    Command::Tool {
        id: id.to_string(),
        cmd,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::logbuffer::{LOG_MAX_LINES, PROCESS_LIMIT, REPLAY_WINDOW};
    use crate::panels::logquery_bar::{QuickFilter, package_token, set_package_token};
    use aemu_core::{LogBufferKind, UserError};
    use std::collections::BTreeSet;

    fn line(n: usize) -> LogLine {
        LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 1,
            tid: 1,
            level: LogLevel::Info,
            tag: "T".into(),
            message: format!("line {n}"),
            process: None,
        }
    }

    fn lines(range: std::ops::Range<usize>) -> Vec<LogLine> {
        range.map(line).collect()
    }

    const NOTES: &str = "\
12-15 10:00:01.123  1234  1250 I NotesApp: Started
12-15 10:00:02.456  1234  1260 W NotesSync: retrying the sync
12-15 10:00:03.789  2000  2000 E AndroidRuntime: FATAL EXCEPTION
12-15 10:00:04.000  2000  2000 F libc: Fatal signal 6 (SIGABRT)
12-15 10:00:05.000   300   300 D Other: unrelated\n";

    /// The lines of [`NOTES`], with `process` set as the core does.
    fn fixture() -> Vec<LogLine> {
        let rows = [
            (
                "10:00:01.123",
                1234,
                1250,
                LogLevel::Info,
                "NotesApp",
                "Started",
            ),
            (
                "10:00:02.456",
                1234,
                1260,
                LogLevel::Warn,
                "NotesSync",
                "retrying the sync",
            ),
            (
                "10:00:03.789",
                2000,
                2000,
                LogLevel::Error,
                "AndroidRuntime",
                "FATAL EXCEPTION",
            ),
            (
                "10:00:04.000",
                2000,
                2000,
                LogLevel::Fatal,
                "libc",
                "Fatal signal 6 (SIGABRT)",
            ),
            (
                "10:00:05.000",
                300,
                300,
                LogLevel::Debug,
                "Other",
                "unrelated",
            ),
        ];
        let procs = [
            Some("com.example.notes"),
            Some("com.example.notes:sync"),
            Some("com.example.notesapp"),
            Some("com.example.notesapp"),
            None,
        ];
        rows.into_iter()
            .zip(procs)
            .map(|((time, pid, tid, level, tag, message), process)| LogLine {
                time: format!("12-15 {time}"),
                pid,
                tid,
                level,
                tag: tag.into(),
                message: message.into(),
                process: process.map(String::from),
            })
            .collect()
    }

    fn af(text: &str) -> ActiveFilter {
        let mut a = ActiveFilter::default();
        a.filter.query_text = text.into();
        a.refresh(None);
        a
    }

    fn af_in(text: &str, context: &str) -> ActiveFilter {
        let mut a = af(text);
        a.refresh(Some(context));
        a
    }

    /// The messages of the lines `a` shows.
    fn shown(b: &mut LogBuffer, a: &ActiveFilter) -> Vec<String> {
        b.filtered(a)
            .to_vec()
            .into_iter()
            .filter_map(|i| b.line(i))
            .map(|l| l.message.clone())
            .collect()
    }

    const SYS: u32 = 1830;

    fn from(pid: u32, tag: &str, message: &str) -> LogLine {
        LogLine {
            time: "12-15 10:00:00.000".into(),
            pid,
            tid: pid,
            level: LogLevel::Error,
            tag: tag.into(),
            message: message.into(),
            process: None,
        }
    }

    fn start_proc(pid: u32, package: &str) -> LogLine {
        from(
            SYS,
            "ActivityManager",
            &format!("Start proc {pid}:{package}/u0a190 for top-activity {{x/y}}"),
        )
    }

    fn died(pid: u32, package: &str) -> LogLine {
        from(
            SYS,
            "ActivityManager",
            &format!("Process {package} (pid {pid}) has died: fg TOP"),
        )
    }

    fn system_buffer() -> LogBuffer {
        let mut b = LogBuffer::default();
        b.set_system_pid(Some(SYS));
        b
    }

    fn crash_lines(pid: u32, tag: &str) -> Vec<LogLine> {
        vec![
            from(
                pid,
                "AndroidRuntime",
                &format!("FATAL EXCEPTION: main {tag}"),
            ),
            from(pid, "AndroidRuntime", &format!("\tat a.B.c({tag})")),
            from(pid, "AndroidRuntime", &format!("\tat d.E.f({tag})")),
        ]
    }

    #[test]
    fn query_text_filters_the_incremental_view() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        assert_eq!(b.filtered(&ActiveFilter::default()).len(), 5);
        let sync = af("tag:notes level:warn");
        assert_eq!(shown(&mut b, &sync), ["retrying the sync"]);
        // Lines that arrive later are filtered as they come.
        b.push(vec![
            from(1, "NotesApp", "late"),
            from(1, "Other", "no"),
            from(1, "NotesSync", "later"),
        ]);
        assert_eq!(shown(&mut b, &sync), ["retrying the sync", "late", "later"]);
        // A new text is a new view; a bare word also looks at the tag.
        assert_eq!(shown(&mut b, &af("sigabrt")), ["Fatal signal 6 (SIGABRT)"]);
        assert_eq!(shown(&mut b, &af("libc")), ["Fatal signal 6 (SIGABRT)"]);
        assert!(shown(&mut b, &af("nomatch")).is_empty());
    }

    #[test]
    fn the_level_combo_and_the_query_both_apply() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        let mut a = af("notes");
        a.filter.min_level = LogLevel::Warn;
        assert_eq!(shown(&mut b, &a), ["retrying the sync"]);
    }

    #[test]
    fn a_bad_token_is_reported_and_the_rest_applies() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        let a = af("level:error tag~:(");
        assert_eq!(a.errors().len(), 1, "{:?}", a.errors());
        assert_eq!(shown(&mut b, &a).len(), 2);
    }

    #[test]
    fn package_mine_follows_pid_after_start_proc() {
        let mut b = system_buffer();
        b.push(vec![
            from(4021, "T", "before"),
            start_proc(4021, "com.example.notes"),
            from(4021, "T", "after"),
            from(5000, "T", "other"),
        ]);
        // The core named none of these lines (process is None): the log's own
        // Start proc line is what ties the pid to the app.
        let ctx = af_in("", "com.example.notes");
        assert_eq!(shown(&mut b, &ctx), ["after"]);
        assert_eq!(shown(&mut b, &af("package:com.example.notes")), ["after"]);
        assert_eq!(
            shown(&mut b, &af_in("package:mine", "com.example.notes")),
            ["after"]
        );
    }

    #[test]
    fn a_line_the_core_named_belongs_to_that_app_until_the_log_says_otherwise() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        let notes = af("package:com.example.notes");
        // The app and its service process; not the lookalike name.
        assert_eq!(shown(&mut b, &notes), ["Started", "retrying the sync"]);
    }

    #[test]
    fn pid_reuse_hides_the_old_package() {
        let mut b = system_buffer();
        b.push(vec![
            start_proc(4021, "com.example.notes"),
            from(4021, "T", "n1"),
            died(4021, "com.example.notes"),
            start_proc(4021, "com.other.app"),
            from(4021, "T", "o1"),
        ]);
        let notes = af("package:com.example.notes");
        assert_eq!(shown(&mut b, &notes), ["n1"]);
        assert_eq!(shown(&mut b, &af("package:com.other.app")), ["o1"]);
        // Filtering again from scratch gives the same answer: a line keeps
        // the app it had when it arrived.
        shown(&mut b, &af("zzz"));
        assert_eq!(shown(&mut b, &notes), ["n1"]);
    }

    #[test]
    fn marker_rows_are_drawn_between_lines() {
        let mut b = system_buffer();
        b.push(vec![
            from(4021, "T", "a"),
            start_proc(4021, "com.example.notes"),
            from(4021, "T", "b"),
            died(4021, "com.example.notes"),
        ]);
        let all = ActiveFilter::default();
        b.ensure_filtered(&all);
        let rows: Vec<String> = b
            .shown()
            .iter()
            .map(|s| match b.marker_text(s) {
                Some(t) => format!("# {t}"),
                None => b
                    .line(s.index)
                    .map(|l| l.message.clone())
                    .unwrap_or_default(),
            })
            .collect();
        assert_eq!(rows.len(), 6, "{rows:?}");
        assert_eq!(rows[0], "a");
        assert_eq!(rows[1], "# PROCESS STARTED com.example.notes (4021)");
        assert!(rows[2].starts_with("Start proc"));
        assert_eq!(rows[3], "b");
        assert_eq!(rows[4], "# PROCESS ENDED com.example.notes (4021)");
        // They are not log text: a saved log has the device's lines only.
        let text = b.export_text(&all);
        assert!(!text.contains("PROCESS STARTED"), "{text}");
        assert_eq!(text.lines().count(), 4);
        // The count of lines is of lines, not rows.
        assert_eq!(b.filtered_indices().len(), 4);
    }

    #[test]
    fn process_lines_not_from_system_server_get_no_marker_and_are_dimmed() {
        let mut b = LogBuffer::default();
        // The pid is not known yet, and nobody forges their way in either.
        b.push(vec![start_proc(4021, "com.example.notes")]);
        let all = ActiveFilter::default();
        b.ensure_filtered(&all);
        assert_eq!(b.shown().len(), 1, "no synthetic row");
        assert!(!b.annotation(0).is_some_and(|a| a.verified));
        let mut b = system_buffer();
        b.push(vec![from(
            4021,
            "ActivityManager",
            "Start proc 9:com.fake/u0 for x",
        )]);
        b.ensure_filtered(&all);
        assert_eq!(b.shown().len(), 1);
        assert!(!b.annotation(0).is_some_and(|a| a.verified));
    }

    #[test]
    fn is_anr_needs_a_verified_line() {
        let mut b = LogBuffer::default();
        b.push(vec![from(
            4021,
            "ActivityManager",
            "ANR in com.example.notes",
        )]);
        assert!(shown(&mut b, &af("is:anr")).is_empty());
        let mut b = system_buffer();
        b.push(vec![from(
            SYS,
            "ActivityManager",
            "ANR in com.example.notes",
        )]);
        assert_eq!(shown(&mut b, &af("is:anr")).len(), 1);
    }

    #[test]
    fn is_crash_shows_whole_stack_groups() {
        let mut b = system_buffer();
        b.push(vec![from(300, "Other", "before")]);
        b.push(crash_lines(4021, "one"));
        b.push(vec![from(300, "Other", "between")]);
        b.push(crash_lines(4022, "two"));
        let crash = shown(&mut b, &af("is:crash"));
        assert_eq!(crash.len(), 6, "{crash:?}");
        assert!(crash[0].starts_with("FATAL") && crash[2].contains("(one)"));
        assert!(crash[3].starts_with("FATAL") && crash[5].contains("(two)"));
        // The stack lines alone.
        assert_eq!(shown(&mut b, &af("is:stacktrace")).len(), 4);
        // Not asking for crashes: groups don't pull their lines in.
        assert_eq!(
            shown(&mut b, &af("tag:AndroidRuntime message:FATAL")).len(),
            2
        );
        // Lines that come later, in the same group, are shown too.
        let view = af("is:crash");
        b.filtered(&view);
        b.push(vec![from(4022, "AndroidRuntime", "\tat g.H.i(two)")]);
        assert_eq!(shown(&mut b, &view).len(), 7);
    }

    #[test]
    fn next_crash_button_jumps_between_groups() {
        let mut b = system_buffer();
        b.push(vec![from(300, "Other", "x")]);
        b.push(crash_lines(4021, "one"));
        b.push(vec![from(300, "Other", "y")]);
        b.push(crash_lines(4022, "two"));
        b.push(vec![from(300, "Other", "z")]);
        b.ensure_filtered(&ActiveFilter::default());
        assert_eq!(b.jump_crash(0, true), Some(1));
        assert_eq!(b.jump_crash(1, true), Some(5));
        assert_eq!(b.jump_crash(5, true), None);
        assert_eq!(b.jump_crash(5, false), Some(1));
        assert_eq!(b.jump_crash(1, false), None);
        assert_eq!(b.jump_crash(3, false), Some(1), "from inside a stack");
        assert_eq!(b.row_of(5), Some(5), "no marker rows before it");
    }

    #[test]
    fn crash_jumps_stay_within_the_filtered_lines() {
        let mut b = system_buffer();
        b.push(crash_lines(4021, "one"));
        b.push(crash_lines(4022, "two"));
        b.ensure_filtered(&af("tag:nothing"));
        assert_eq!(b.jump_crash(0, true), None);
    }

    #[test]
    fn rows_know_which_kind_of_group_they_are_in() {
        let mut b = system_buffer();
        b.push(crash_lines(4021, "one"));
        b.push(vec![
            from(SYS, "ActivityManager", "ANR in com.example.notes"),
            from(SYS, "ActivityManager", "  PID: 4021"),
        ]);
        let kinds: Vec<Option<GroupKind>> = (0..5).map(|i| b.look(i).group).collect();
        assert_eq!(
            kinds,
            [
                Some(GroupKind::Crash),
                Some(GroupKind::Crash),
                Some(GroupKind::Crash),
                Some(GroupKind::Anr),
                Some(GroupKind::Anr)
            ]
        );
    }

    #[test]
    fn age_follows_the_newest_line() {
        let mut b = LogBuffer::default();
        b.push(vec![
            line_at(0, "12-15 10:00:00.000"),
            line_at(1, "12-15 10:07:00.000"),
        ]);
        let a = af("age:5m");
        assert_eq!(shown(&mut b, &a), ["line 1"]);
        b.push(vec![line_at(2, "12-15 10:20:00.000")]);
        assert_eq!(shown(&mut b, &a), ["line 2"]);
    }

    #[test]
    fn context_change_reapplies_the_filter() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        let mut a = ActiveFilter::default();
        assert_eq!(b.filtered(&a).len(), 5);
        a.refresh(Some("com.example.notes"));
        assert_eq!(b.filtered(&a).len(), 2);
        a.refresh(Some("com.example.notesapp"));
        assert_eq!(b.filtered(&a).len(), 2);
        a.refresh(None);
        assert_eq!(b.filtered(&a).len(), 5);
        // An explicit package: in the query wins over the context.
        let both = af_in("package:com.example.notes", "com.example.notesapp");
        assert_eq!(shown(&mut b, &both), ["Started", "retrying the sync"]);
    }

    #[test]
    fn the_query_is_parsed_when_its_text_or_context_changes_only() {
        let mut a = af("tag:x");
        let before = a.parses();
        a.refresh(None);
        a.refresh(None);
        assert_eq!(a.parses(), before);
        a.filter.query_text = "tag:y".into();
        a.refresh(None);
        assert_eq!(a.parses(), before + 1);
        a.refresh(Some("com.a.b"));
        assert_eq!(a.parses(), before + 2);
    }

    /// Copy is on only while a selected line is still there to copy.
    #[test]
    fn copy_is_off_when_the_selected_lines_are_gone() {
        let mut v = LogcatView::default();
        assert!(!v.can_copy());
        v.buffer.push(fixture());
        v.selected = BTreeSet::from([v.buffer.first_seq()]);
        assert!(v.can_copy());
        // A selection that fell off the buffer copies nothing.
        v.selected = BTreeSet::from([u64::MAX]);
        assert!(!v.can_copy());
    }

    #[test]
    fn saved_filter_roundtrip_applies_its_query() {
        let mut v = LogcatView::default();
        v.buffer.push(fixture());
        v.active.filter.query_text = "  tag:Notes level:warn ".into();
        let mut out = vec![];
        assert!(v.save_filter("Warnings", &mut out));
        let [Command::SaveFilter(f)] = out.as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(
            (f.name.as_str(), f.query.as_str()),
            ("Warnings", "tag:Notes level:warn")
        );
        // Applying one (from the Saved menu) sets the field and the view.
        v.apply_saved(&aemu_core::SavedFilter {
            name: "Errors".into(),
            query: "level:error".into(),
        });
        assert_eq!(v.active.filter.query_text, "level:error");
        v.refresh_filter();
        assert_eq!(v.buffer.filtered(&v.active).len(), 2);
        // Nothing to save without a query or a name.
        let mut out = vec![];
        v.active.filter.query_text = "   ".into();
        assert!(!v.save_filter("Empty", &mut out));
        v.active.filter.query_text = "x".into();
        assert!(!v.save_filter("  ", &mut out));
        assert!(out.is_empty());
        v.delete_filter("Warnings", &mut out);
        assert!(matches!(out.as_slice(), [Command::DeleteFilter(n)] if n == "Warnings"));
    }

    #[test]
    fn the_package_picker_edits_the_package_token_of_the_query() {
        assert_eq!(
            set_package_token("tag:x", Some("com.a.b")),
            "tag:x package:com.a.b"
        );
        assert_eq!(
            set_package_token("package:old.name tag:x", Some("com.a.b")),
            "tag:x package:com.a.b"
        );
        assert_eq!(set_package_token("package:old.name tag:x", None), "tag:x");
        assert_eq!(set_package_token("", Some("com.a.b")), "package:com.a.b");
        assert_eq!(
            package_token("tag:x package:com.a.b"),
            Some("com.a.b".to_string())
        );
        assert_eq!(package_token("package:mine"), None);
        assert_eq!(package_token("tag:x"), None);
        assert_eq!(package_token("-package:com.a.b"), None);
    }

    #[test]
    fn the_system_pid_arrives_with_the_stream_start() {
        let mut t = crate::panels::Tools::default();
        t.apply(aemu_core::ToolUpdate::SystemPid(Some(SYS)));
        t.apply(aemu_core::ToolUpdate::Logcat(vec![start_proc(
            4021,
            "com.example.notes",
        )]));
        assert!(t.logcat.buffer.annotation(0).is_some_and(|a| a.verified));
    }

    #[test]
    fn buffer_keeps_the_newest_lines_while_paused() {
        let mut b = LogBuffer::default();
        b.push(lines(0..25_000));
        assert_eq!(b.len(), LOG_MAX_LINES);
        assert_eq!(b.line(0).map(|l| l.message.as_str()), Some("line 5000"));
        assert_eq!(b.dropped, 5_000);
        let all = ActiveFilter::default();
        let before = b.filtered(&all).to_vec();
        b.set_paused(true);
        assert!(b.paused());
        b.push(lines(25_000..25_003));
        assert_eq!(b.held(), 3);
        assert_eq!(b.filtered(&all), before.as_slice());
        b.set_paused(false);
        assert_eq!(b.len(), LOG_MAX_LINES);
        assert_eq!(
            b.line(LOG_MAX_LINES - 1).map(|l| l.message.as_str()),
            Some("line 25002")
        );
        assert_eq!(b.filtered(&all).len(), LOG_MAX_LINES);
        assert_eq!(b.dropped, 5_003);
    }

    #[test]
    fn ring_buffer_drops_annotations_with_lines() {
        let mut b = system_buffer();
        b.push(crash_lines(4021, "old"));
        b.push(lines(0..LOG_MAX_LINES + 5));
        assert_eq!(b.len(), LOG_MAX_LINES);
        // Every line still has its own annotation, and the oldest crash's
        // went with its lines: nothing at the front is left of the group.
        for i in 0..b.len() {
            assert!(b.annotation(i).is_some(), "{i}");
        }
        assert!(b.annotation(b.len()).is_none());
        assert!(b.annotation(0).is_some_and(|a| a.group.is_none()));
        // Also while paused: held lines carry theirs into the live queue.
        b.set_paused(true);
        b.push(crash_lines(4022, "new"));
        b.set_paused(false);
        let last = b.len() - 3;
        assert!(b.annotation(last).is_some_and(|a| a.group.is_some()));
        assert!(b.annotation(last - 1).is_some_and(|a| a.group.is_none()));
    }

    #[test]
    fn a_flood_while_paused_is_bounded_too() {
        let mut b = LogBuffer::default();
        b.set_paused(true);
        b.push(lines(0..30_000));
        assert_eq!((b.held(), b.len(), b.dropped), (LOG_MAX_LINES, 0, 10_000));
    }

    #[test]
    fn filtered_cache_follows_pushes() {
        let mut b = LogBuffer::default();
        let all = ActiveFilter::default();
        b.push(lines(0..2));
        assert_eq!(b.filtered(&all).len(), 2);
        b.push(lines(2..3));
        assert_eq!(b.filtered(&all).len(), 3);
        // The incremental view, kept through drops, equals a fresh filter.
        let only = af("\"line 1\"");
        assert_eq!(b.filtered(&only), [1]);
        b.push(lines(3..LOG_MAX_LINES + 7));
        let kept = b.filtered(&only).to_vec();
        let fresh: Vec<usize> = (0..b.len())
            .filter(|i| b.line(*i).expect("line").message.contains("line 1"))
            .collect();
        assert_eq!(kept, fresh);
        assert!(!kept.is_empty());
    }

    #[test]
    fn export_text_round_trips() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        assert_eq!(b.export_text(&ActiveFilter::default()), NOTES);
        let fatal = af("level:fatal");
        assert_eq!(
            b.export_text(&fatal),
            "12-15 10:00:04.000  2000  2000 F libc: Fatal signal 6 (SIGABRT)\n"
        );
        b.clear();
        assert_eq!((b.len(), b.dropped), (0, 0));
        assert_eq!(b.export_text(&ActiveFilter::default()), "");
    }

    fn kinds(out: &[Command]) -> Vec<&'static str> {
        commands(out)
            .into_iter()
            .map(|c| match c {
                ToolCommand::StartLogcat { .. } => "start",
                ToolCommand::StartLogcatSince { .. } => "start-since",
                ToolCommand::StopLogcat => "stop",
                _ => "other",
            })
            .collect()
    }

    fn commands(out: &[Command]) -> Vec<&ToolCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool { cmd, .. } => Some(cmd),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn query_typing_waits_for_a_pause_but_errors_show_at_once() {
        use std::time::{Duration, Instant};
        let mut v = LogcatView::default();
        let t0 = Instant::now();
        v.edit_query("level:nope", t0);
        assert!(!v.query_errors().is_empty(), "the error is shown at once");
        assert_eq!(
            v.active.filter.query_text, "",
            "the view is not rebuilt yet"
        );
        assert!(!v.settle_query(t0 + Duration::from_millis(100)));
        assert_eq!(v.active.filter.query_text, "");
        // More typing restarts the wait.
        v.edit_query("tag:a", t0 + Duration::from_millis(120));
        assert!(v.query_errors().is_empty());
        assert!(!v.settle_query(t0 + Duration::from_millis(200)));
        assert!(v.settle_query(t0 + Duration::from_millis(270)));
        assert_eq!(v.active.filter.query_text, "tag:a");
        assert!(!v.settle_query(t0 + Duration::from_secs(5)), "nothing left");
    }

    #[test]
    fn a_query_with_errors_cannot_be_saved() {
        let mut v = LogcatView::default();
        v.set_query("level:nope");
        assert!(!v.can_save_query());
        let mut out = vec![];
        assert!(!v.save_filter("Bad", &mut out));
        assert!(out.is_empty());
        v.set_query("level:error");
        assert!(v.can_save_query());
        assert!(v.save_filter("Good", &mut out));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn the_save_name_stays_until_the_core_confirms() {
        let mut v = LogcatView::default();
        v.set_query("level:error");
        v.bar.save_name = "Errors".into();
        let mut out = vec![];
        let name = v.bar.save_name.clone();
        assert!(v.save_filter(&name, &mut out));
        assert_eq!(v.bar.save_name, "Errors", "kept while the save is open");
        v.set_saved_filters(&[]);
        assert_eq!(v.bar.save_name, "Errors", "a refusal leaves it for a retry");
        v.set_saved_filters(&[SavedFilter {
            name: "errors".into(),
            query: "level:error".into(),
        }]);
        assert_eq!(v.bar.save_name, "");
    }

    #[test]
    fn the_selection_is_cleared_when_the_query_changes_and_on_clear() {
        let mut v = LogcatView::default();
        v.buffer.push(lines(0..5));
        v.nav.selected = Some(3);
        v.set_query("line");
        assert_eq!(v.nav.selected, None, "a new query");
        v.nav.selected = Some(2);
        v.apply_saved(&SavedFilter {
            name: "x".into(),
            query: "tag:y".into(),
        });
        assert_eq!(v.nav.selected, None, "a saved query");
        v.nav.selected = Some(2);
        v.clear_view();
        assert_eq!(v.nav.selected, None, "Clear");
        assert!(v.buffer.is_empty());
    }

    #[test]
    fn the_crash_flag_follows_the_view() {
        let mut b = system_buffer();
        b.push(crash_lines(4021, "one"));
        b.ensure_filtered(&ActiveFilter::default());
        assert!(b.has_crash());
        b.ensure_filtered(&af("tag:nothing"));
        assert!(!b.has_crash());
        b.ensure_filtered(&ActiveFilter::default());
        assert!(b.has_crash());
        // The crash falls off the ring.
        b.push(
            (0..LOG_MAX_LINES + 1)
                .map(|n| from(300, "Other", &format!("n{n}")))
                .collect(),
        );
        assert!(!b.has_crash());
    }

    #[test]
    fn a_key_is_compared_without_building_one() {
        let a = af("tag:a");
        let key = a.key(5);
        assert!(a.is_key(&key, 5));
        assert!(!af("tag:b").is_key(&key, 5));
        let mut lower = a.clone();
        lower.filter.min_level = LogLevel::Error;
        assert!(!lower.is_key(&key, 5));
    }

    const JWT_LINE: &str = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl end"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token
    const BEARER_LINE: &str = "Authorization: Bearer abcdef0123456789"; // secret-scan:allow
    const PASSWORD_LINE: &str = "login password=hunter2hunter2 ok"; // secret-scan:allow

    fn secret_buffer() -> LogBuffer {
        let mut b = LogBuffer::default();
        b.push(vec![
            from(300, "Auth", JWT_LINE),
            from(300, "Auth", "all fine"),
            from(300, "Auth", BEARER_LINE),
            from(300, "Auth", PASSWORD_LINE),
        ]);
        b
    }

    #[test]
    fn secret_hit_wins_over_highlight_in_row() {
        use aemu_core::{HighlightColor, HighlightWord, Highlighter, PresetColor};
        let words = [HighlightWord {
            pattern: "hunter2".into(),
            regex: false,
            match_case: true,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }];
        let hl = std::sync::Arc::new(Highlighter::compile(&words, 1).0);
        let mut b = LogBuffer::default();
        b.push(vec![
            from(300, "Auth", PASSWORD_LINE),
            from(300, "Auth", "user hunter2 logged in"),
        ]);
        b.rematch(&hl, 5_000);
        let p = theme::DARK;
        let font = egui::FontId::monospace(12.0);
        let piece = |index: usize, text: &str| {
            let message = &b.line(index).unwrap().message;
            let hits = b.secret_info(index).map_or(&[][..], |s| &s.hits);
            let job = row_job(
                message,
                hits,
                b.marks(index),
                b.highlighter(),
                &font,
                p.text,
                &p,
            );
            assert_eq!(job.text, *message);
            // The section that draws the first character of `text`.
            let at = message.find(text).unwrap();
            let section = job
                .sections
                .iter()
                .find(|s| s.byte_range.start.0 <= at && at < s.byte_range.end.0)
                .unwrap();
            (section.format.background, section.format.color)
        };
        // Inside the secret: the secret look, though the word matches there.
        assert!(!b.marks(0).is_empty());
        assert_eq!(piece(0, "hunter2"), (p.warn, p.on_accent));
        // Elsewhere: the word's colour.
        let bg = super::super::marks::background(HighlightColor::Preset(PresetColor::Yellow));
        assert_eq!(piece(1, "hunter2"), (bg, super::super::marks::text_on(bg)));
        // No marks: the plain message.
        assert_eq!(piece(1, "user ").0, egui::Color32::TRANSPARENT);
    }

    #[test]
    fn badge_counts_lines_without_text() {
        let b = secret_buffer();
        assert_eq!(b.secret_lines(), 3);
        assert_eq!(b.secret_chip_label(), "Secrets 3");
        let hover = b.secret_hover();
        for secret in [
            "eyJhbGciOiJIUzI1NiJ9",
            "c2lnbmF0dXJl",
            "abcdef0123456789",
            "hunter2hunter2",
            "Bearer",
            "password",
        ] {
            assert!(!hover.contains(secret), "{hover:?} leaks {secret:?}");
        }
        assert!(hover.contains('3'));
        let mut one = LogBuffer::default();
        one.push(vec![from(300, "Auth", PASSWORD_LINE)]);
        assert_eq!(one.secret_chip_label(), "Secrets 1");
        assert_eq!(LogBuffer::default().secret_chip_label(), "Secrets");
    }

    #[test]
    fn badge_count_follows_the_ring() {
        let mut b = LogBuffer::default();
        b.push(vec![from(300, "Auth", PASSWORD_LINE)]);
        assert_eq!(b.secret_lines(), 1);
        b.push(
            (0..LOG_MAX_LINES + 1)
                .map(|n| from(300, "Other", &format!("clean {n}")))
                .collect(),
        );
        assert_eq!(b.secret_lines(), 0);
        assert_eq!(b.secret_chip_label(), "Secrets");
        b.push(vec![from(300, "Auth", BEARER_LINE)]);
        assert_eq!(b.secret_lines(), 1);
        b.clear();
        assert_eq!(b.secret_lines(), 0);
    }

    #[test]
    fn is_secret_query_shows_only_those_lines() {
        let mut b = secret_buffer();
        assert_eq!(
            shown(&mut b, &af("is:secret")),
            [JWT_LINE, BEARER_LINE, PASSWORD_LINE]
        );
        assert_eq!(shown(&mut b, &af("-is:secret")), ["all fine"]);
    }

    #[test]
    fn highlight_ranges_cover_exactly_the_hit() {
        let segments = row_segments(JWT_LINE);
        let joined: String = segments.iter().map(|s| s.text).collect();
        assert_eq!(joined, JWT_LINE);
        let secret: Vec<&str> = segments
            .iter()
            .filter(|s| s.label.is_some())
            .map(|s| s.text)
            .collect();
        assert_eq!(
            secret,
            ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl"] // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token -- fake test value
        );
        assert_eq!(segments[0].text, "token ");
        assert_eq!(segments[0].label, None);
        assert_eq!(segments[1].label, Some("JSON Web Token"));
        // Two hits, text between and around, multi-byte text.
        let text = format!("é {BEARER_LINE} ü {PASSWORD_LINE} ✓");
        let segments = row_segments(&text);
        assert_eq!(segments.iter().map(|s| s.text).collect::<String>(), text);
        assert!(segments.iter().filter(|s| s.label.is_some()).count() >= 2);
        // Nothing to find: one plain piece (or none for empty text).
        assert_eq!(row_segments("nothing here").len(), 1);
        assert!(row_segments("").is_empty());
    }

    #[test]
    fn changing_buffers_restarts_and_keeps_lines() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.buffer.push(lines(0..4));
        let mut out = vec![];
        v.set_buffers(
            "d",
            vec![LogBufferKind::Events, LogBufferKind::Main],
            &mut out,
        );
        assert_eq!(kinds(&out), ["start-since"], "{out:?}");
        let [ToolCommand::StartLogcatSince { since, buffers }] = commands(&out).as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(since, "12-15 10:00:00.000");
        assert_eq!(buffers, &[LogBufferKind::Events, LogBufferKind::Main]);
        assert_eq!(v.buffer.len(), 5, "the 4 lines and one marker");
        assert_eq!(
            v.buffer.line(4).map(|l| l.message.as_str()),
            Some("— buffers changed —")
        );
        assert!(v.running);
        // The same choice again changes nothing.
        let mut out = vec![];
        v.set_buffers(
            "d",
            vec![LogBufferKind::Events, LogBufferKind::Main],
            &mut out,
        );
        assert!(out.is_empty());
        assert_eq!(v.buffer.len(), 5);
        // A later restart keeps the choice.
        let mut out = vec![];
        v.start("d", &mut out);
        let [ToolCommand::StartLogcatSince { buffers, .. }] = commands(&out).as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(buffers, &[LogBufferKind::Events, LogBufferKind::Main]);
    }

    #[test]
    fn buffers_chosen_before_the_stream_runs_start_it_with_them() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.set_buffers("d", vec![LogBufferKind::Crash], &mut out);
        assert!(out.is_empty(), "nothing runs yet");
        v.ensure_started("d", &mut out);
        let [ToolCommand::StartLogcat { buffers }] = commands(&out).as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(buffers, &[LogBufferKind::Crash]);
    }

    #[test]
    fn buffer_menu_toggles_keep_at_least_one_buffer() {
        let mut v = LogcatView::default();
        assert!(v.buffer_on(LogBufferKind::Main) && !v.buffer_on(LogBufferKind::Events));
        assert_eq!(
            v.toggled_buffers(LogBufferKind::Events),
            Some(vec![
                LogBufferKind::Main,
                LogBufferKind::System,
                LogBufferKind::Crash,
                LogBufferKind::Events
            ])
        );
        v.buffers = vec![LogBufferKind::Events];
        assert_eq!(
            v.toggled_buffers(LogBufferKind::Events),
            None,
            "the last one"
        );
        assert_eq!(
            v.toggled_buffers(LogBufferKind::Main),
            Some(vec![LogBufferKind::Main, LogBufferKind::Events])
        );
    }

    fn view_with_lines(n: usize) -> LogcatView {
        let mut v = LogcatView::default();
        v.buffer.push(lines(0..n));
        v.refresh_filter();
        v.buffer.ensure_filtered(&v.active);
        v
    }

    #[test]
    fn copy_selection_is_sanitized_plain_text() {
        let mut v = LogcatView::default();
        v.buffer.push(vec![
            from(300, "T", "\u{1b}[31mred\u{1b}[0m"),
            from(300, "T", "next"),
        ]);
        v.refresh_filter();
        v.buffer.ensure_filtered(&v.active);
        v.select_click(0, false);
        let text = v.copy_selection();
        assert!(text.contains("\u{241b}[31mred\u{241b}[0m"), "{text:?}");
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains("next"), "only the selected line");
        assert!(text.ends_with('\n'));
        assert!(text.contains(" E T: "), "threadtime text: {text:?}");
    }

    #[test]
    fn copy_is_capped_at_5000_lines() {
        let mut v = view_with_lines(6000);
        v.select_click(0, false);
        v.select_click(5999, true);
        assert_eq!(v.selected.len(), 6000);
        let text = v.copy_selection();
        assert_eq!(text.lines().count(), COPY_LINES_MAX);
        assert_eq!(COPY_LINES_MAX, 5000);
        assert!(text.contains("line 0\n"), "starts at the first selected");
        assert!(!text.contains("line 5000\n"));
    }

    #[test]
    fn shift_click_selects_a_range() {
        let mut v = view_with_lines(10);
        v.select_click(2, false);
        assert_eq!(v.selected, BTreeSet::from([2]));
        v.select_click(5, true);
        assert_eq!(v.selected, BTreeSet::from([2, 3, 4, 5]));
        assert_eq!(v.nav.selected, Some(2), "the anchor stays");
        v.select_click(0, true);
        assert_eq!(v.selected, BTreeSet::from([0, 1, 2]));
        v.select_click(7, false);
        assert_eq!(v.selected, BTreeSet::from([7]));
        // A new query drops the selection.
        v.set_query("line");
        assert!(v.selected.is_empty());
    }

    #[test]
    fn marker_rows_are_not_copied() {
        let mut v = LogcatView::default();
        v.buffer.push(vec![from(300, "T", "one")]);
        v.buffer.reconnecting();
        v.refresh_filter();
        v.buffer.ensure_filtered(&v.active);
        v.select_click(0, false);
        v.select_click(1, true);
        let text = v.copy_selection();
        assert!(text.contains("one") && text.contains("reconnected"));
        assert_eq!(text.lines().count(), 2);
    }

    /// The bottom of the text `want` drawn in `shapes`, if it was drawn.
    fn text_bottom(shapes: &[egui::epaint::ClippedShape], want: &str) -> Option<f32> {
        fn walk(shape: &egui::Shape, want: &str) -> Option<f32> {
            match shape {
                egui::Shape::Text(t) if t.galley.text() == want => {
                    Some(t.pos.y + t.galley.size().y)
                }
                egui::Shape::Vec(v) => v.iter().find_map(|s| walk(s, want)),
                _ => None,
            }
        }
        shapes.iter().find_map(|c| walk(&c.shape, want))
    }

    #[test]
    fn the_list_stuck_to_the_bottom_fills_the_view() {
        for wrap in [false, true] {
            list_fills_the_view(wrap);
        }
    }

    /// The newest line ends at the bottom of a list stuck to it.
    fn list_fills_the_view(wrap: bool) {
        let ctx = egui::Context::default();
        let mut v = LogcatView::default();
        let n = 2304;
        v.buffer.push(lines(0..n));
        v.refresh_filter();
        v.buffer.ensure_filtered(&v.active);
        let total = v.buffer.shown().len();
        assert_eq!(total, n);
        let (mut bottom, mut row) = (0.0, 0.0);
        let mut last = None;
        // A few passes, so sticking to the bottom has settled.
        for _ in 0..4 {
            let mut o = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(800.0, 600.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    bottom = ui.available_rect_before_wrap().bottom();
                    let font = egui::TextStyle::Monospace.resolve(ui.style());
                    row = ui.fonts_mut(|f| f.row_height(&font));
                    if wrap {
                        v.wrapped_list(ui, total);
                    } else {
                        v.columns_list(ui, total);
                    }
                },
            );
            o.textures_delta.clear();
            last = text_bottom(&o.shapes, &format!("line {}", n - 1));
        }
        let last = last.expect("the newest line is drawn");
        assert!(
            bottom - last <= row + 8.0,
            "wrap {wrap}: the newest line ends at {last}, the view at {bottom} (a row is {row})"
        );
        assert!(
            last <= bottom + 1.0,
            "wrap {wrap}: the newest line ends below the view"
        );
    }

    #[test]
    fn the_tab_draws_secrets_the_badge_and_the_buffers_menu() {
        let ctx = egui::Context::default();
        let mut v = LogcatView::default();
        v.buffer.push(vec![
            from(300, "Auth", JWT_LINE),
            from(300, "Auth", "all fine"),
        ]);
        v.running = true;
        let busy = Busy::default();
        for wrap in [false, true] {
            v.wrap = wrap;
            let mut out = vec![];
            let mut o = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(600.0, 400.0),
                    )),
                    ..Default::default()
                },
                |ui| v.ui(ui, "d", &busy, &mut out),
            );
            o.textures_delta.clear();
            assert!(out.is_empty(), "{out:?}");
        }
        assert_eq!(v.buffer.secret_chip_label(), "Secrets 1");
        assert!(v.buffer.look(0).secret);
        assert!(!v.buffer.look(1).secret);
        let info = v.buffer.secret_info(0).expect("a secret row");
        assert_eq!(&*info.labels, ["JSON Web Token"]);
    }

    #[test]
    fn a_selection_survives_lines_falling_off_the_buffer() {
        let mut v = LogcatView::default();
        v.buffer.push(lines(0..LOG_MAX_LINES));
        v.refresh_filter();
        v.buffer.ensure_filtered(&v.active);
        v.select_click(3, false);
        v.select_click(6, true);
        let before = v.copy_selection();
        assert_eq!(before.lines().count(), 4);
        // Five more lines push lines 0..5 off the front.
        v.buffer.push(lines(LOG_MAX_LINES..LOG_MAX_LINES + 5));
        v.buffer.ensure_filtered(&v.active);
        v.follow_selection();
        let after = v.copy_selection();
        assert_eq!(after.lines().count(), 2, "{after}");
        assert!(after.contains("line 5\n") && after.contains("line 6\n"));
        assert!(!after.contains("line 7\n"), "never other lines");
        // The anchor followed its line (now row 0 is line 5).
        assert_eq!(v.nav.selected, None, "line 3 is gone");
        // A Shift-click after that starts again from the clicked row.
        v.select_click(0, true);
        assert_eq!(v.copy_selection().lines().count(), 1);
    }

    #[test]
    fn the_level_does_not_keep_a_selection() {
        let mut v = view_with_lines(5);
        v.select_click(1, false);
        let before = v.active.filter.min_level;
        v.active.filter.min_level = LogLevel::Error;
        // The bar clears it when the level changes; the same call here.
        v.clear_selection();
        assert!(v.selected.is_empty() && v.nav.selected.is_none());
        v.active.filter.min_level = before;
    }

    #[test]
    fn lines_of_the_old_stream_are_dropped_until_the_new_one_starts() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.stream_started(None);
        v.lines_arrived(lines(0..4));
        v.set_buffers("d", vec![LogBufferKind::Events], &mut out);
        // The old stream's last lines (the new one replays them).
        v.lines_arrived(lines(4..6));
        assert_eq!(v.buffer.len(), 5, "4 lines and the marker");
        v.stream_started(Some(1830));
        v.lines_arrived(lines(4..6));
        assert_eq!(v.buffer.len(), 7);
        // A failed restart doesn't leave the log shut.
        v.set_buffers("d", vec![LogBufferKind::Crash], &mut out);
        v.failed(&UserError {
            title: "x".into(),
            next_step: "y".into(),
            details: String::new(),
        });
        v.lines_arrived(lines(6..7));
        assert_eq!(v.buffer.len(), 9, "plus the marker and the line");
    }

    #[test]
    fn rows_keep_their_highlights_clipped_to_what_is_shown() {
        let mut b = LogBuffer::default();
        let long = format!("{} {}", "x".repeat(ROW_LIMIT + 10), PASSWORD_LINE);
        b.push(vec![from(300, "A", &long), from(300, "A", JWT_LINE)]);
        // The count looks at the whole message; the drawing only at the part
        // shown.
        assert_eq!(b.secret_lines(), 2);
        let far = b.secret_info(0).unwrap();
        assert!(far.hits.is_empty());
        assert!(!far.labels.is_empty());
        let near = b.secret_info(1).unwrap();
        assert_eq!(near.hits.len(), 1);
        assert_eq!(
            &JWT_LINE[near.hits[0].start..near.hits[0].end],
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl" // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token -- fake test value
        );
        assert!(b.secret_info(0).is_some() && b.look(0).secret);
    }

    #[test]
    fn saving_uses_the_query_just_typed() {
        use std::time::Instant;
        let mut v = LogcatView::default();
        v.buffer.push(lines(0..3));
        v.edit_query("line 1", Instant::now());
        let mut out = vec![];
        v.save("d", &mut out);
        let [
            Command::Tool {
                cmd: ToolCommand::SaveLog(text),
                ..
            },
        ] = out.as_slice()
        else {
            panic!("{out:?}");
        };
        assert_eq!(text.lines().count(), 1, "{text}");
    }

    #[test]
    fn pause_resume_and_clear_while_paused() {
        let mut v = LogcatView::default();
        v.buffer.push(lines(0..3));
        v.toggle_pause();
        assert!(v.buffer.paused());
        v.buffer.push(lines(3..8));
        assert_eq!((v.buffer.len(), v.buffer.held()), (3, 5));
        // Clear empties the list and the lines waiting; it stays paused.
        v.buffer.clear();
        assert_eq!((v.buffer.len(), v.buffer.held()), (0, 0));
        assert!(v.buffer.paused());
        v.buffer.push(lines(8..10));
        v.toggle_pause();
        assert_eq!((v.buffer.paused(), v.buffer.len()), (false, 2));
    }

    #[test]
    fn restart_after_the_stream_ended_goes_on_from_the_newest_line_and_keeps_the_log() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.ensure_started("d", &mut out);
        assert_eq!(kinds(&out), ["start"], "once");
        v.buffer.push(lines(0..4));
        v.stream_ended();
        let mut out = vec![];
        // An ended stream isn't restarted by itself, only by Restart.
        v.ensure_started("d", &mut out);
        assert!(out.is_empty());
        v.start("d", &mut out);
        assert_eq!(kinds(&out), ["start-since"]);
        let [ToolCommand::StartLogcatSince { since: time, .. }] = commands(&out).as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(time, "12-15 10:00:00.000");
        assert_eq!(v.buffer.len(), 5, "4 lines and the marker");
        assert_eq!(
            v.buffer.line(4).map(|l| l.message.as_str()),
            Some("— reconnected —")
        );
        assert!(v.running && !v.ended);
    }

    #[test]
    fn lines_that_come_again_after_a_reconnect_are_not_shown_twice() {
        let mut b = LogBuffer::default();
        let mut a = line(0);
        a.time = "12-15 10:00:01.000".into();
        let mut a2 = line(1);
        a2.time = "12-15 10:00:01.000".into();
        b.push(vec![a.clone(), a2.clone()]);
        b.reconnecting();
        // The same two lines again (the device replays from that time), and
        // one older one, then a new one.
        let mut old = line(9);
        old.time = "12-15 10:00:00.500".into();
        let mut fresh = line(2);
        fresh.time = "12-15 10:00:02.000".into();
        b.push(vec![old, a, a2, fresh]);
        let messages: Vec<&str> = (0..b.len())
            .filter_map(|i| b.line(i))
            .map(|l| l.message.as_str())
            .collect();
        assert_eq!(messages, ["line 0", "line 1", "— reconnected —", "line 2"]);
        // After the first newer line, nothing is dropped any more.
        b.push(vec![line(5)]);
        assert_eq!(b.len(), 5);
    }

    #[test]
    fn replay_skipping_is_given_up_after_a_few_seconds() {
        let mut b = LogBuffer::default();
        let mut a = line(0);
        a.time = "12-15 10:00:01.000".into();
        b.push(vec![a]);
        b.reconnecting();
        // A clock that went back: the new lines are older than the skip time.
        let mut back = line(7);
        back.time = "12-15 09:00:00.000".into();
        let later = std::time::Instant::now() + REPLAY_WINDOW;
        let mut lines = vec![back];
        b.drop_replayed_at(&mut lines, later);
        assert_eq!(lines.len(), 1, "kept");
        assert!(b.skip.is_none());
        // Within the window the same line is still dropped.
        b.reconnecting();
        let mut again = vec![line_at(7, "12-15 09:00:00.000")];
        b.drop_replayed_at(&mut again, std::time::Instant::now());
        assert!(again.is_empty());
    }

    fn line_at(n: usize, time: &str) -> LogLine {
        let mut l = line(n);
        l.time = time.into();
        l
    }

    #[test]
    fn a_device_reset_stops_the_replay_skipping_for_the_next_reconnect() {
        let mut b = LogBuffer::default();
        b.push(vec![line_at(0, "12-15 10:00:01.000")]);
        b.device_reset();
        b.reconnecting();
        b.push(vec![line_at(5, "12-15 09:00:00.000")]);
        let messages: Vec<&str> = (0..b.len())
            .filter_map(|i| b.line(i))
            .map(|l| l.message.as_str())
            .collect();
        assert_eq!(messages, ["line 0", "— reconnected —", "line 5"]);
        // Only that one reconnect skips nothing.
        b.reconnecting();
        assert!(b.skip.is_some());
    }

    #[test]
    fn the_process_name_of_a_line_is_made_plain_and_short() {
        let mut b = LogBuffer::default();
        let mut l = line(0);
        l.process = Some(format!("com.evil\x1b[31m{}", "x".repeat(500)));
        b.push(vec![l]);
        let p = b.line(0).and_then(|l| l.process.clone()).unwrap();
        assert!(!p.contains('\x1b'), "{p:?}");
        assert!(
            p.chars().count() <= PROCESS_LIMIT + 1,
            "{}",
            p.chars().count()
        );
        assert!(p.starts_with("com.evil"));
    }

    #[test]
    fn the_marker_shows_whatever_the_filter_says() {
        let mut b = LogBuffer::default();
        b.push(lines(0..1));
        b.reconnecting();
        let mut f = af("no such text");
        f.filter.min_level = LogLevel::Fatal;
        assert_eq!(b.filtered(&f).len(), 1);
    }

    #[test]
    fn the_picker_lists_the_apps_seen_in_the_log_by_package() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        assert_eq!(b.apps_seen(), ["com.example.notes", "com.example.notesapp"]);
    }

    #[test]
    fn the_columns_give_the_message_the_rest_of_the_width() {
        let (time, level, tag, message) = column_widths(400.0, 7.0);
        assert!(time + level + tag + message <= 400.0);
        assert!(message > 200.0, "{message}");
        // A narrow list still has room for the message (it scrolls if more).
        let (_, _, _, message) = column_widths(150.0, 7.0);
        assert!(message >= 0.0);
        assert_eq!(clock("12-15 10:00:01.123"), "10:00:01");
    }

    #[test]
    fn a_reset_device_reconnects_the_log_by_itself() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.buffer.push(lines(0..2));
        v.reconnect_after_reset();
        // The old stream's end arrives after the reset notice.
        v.stream_ended();
        assert!(!v.ended, "not reported as a stop");
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        assert_eq!(kinds(&out), ["start-since"]);
        assert_eq!(v.buffer.len(), 3, "the log and a marker");
    }

    #[test]
    fn a_failed_start_says_why_and_can_restart() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.failed(&UserError {
            title: "Couldn't start logcat".into(),
            next_step: "Try again in a moment.".into(),
            details: String::new(),
        });
        assert!(!v.running && v.ended);
        assert_eq!(
            v.failure.as_deref(),
            Some("Couldn't start logcat Try again in a moment.")
        );
        let mut out = vec![];
        v.start("d", &mut out);
        assert!(v.failure.is_none() && v.running);
    }

    #[test]
    fn the_panel_closing_stops_the_stream_once() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        v.panel_closed("d", &mut out);
        assert!(out.is_empty(), "nothing runs");
        v.ensure_started("d", &mut out);
        let mut out = vec![];
        v.panel_closed("d", &mut out);
        v.panel_closed("d", &mut out);
        assert_eq!(kinds(&out), ["stop"]);
        assert!(!v.running && !v.ended);
    }

    #[test]
    fn device_text_is_made_plain_when_it_arrives() {
        let mut b = LogBuffer::default();
        let mut l = line(0);
        l.tag = "Ta\u{1b}[31mg\u{202e}".into();
        l.message = "\u{1b}[2Jcleared\u{7}\u{200b} me\tnow".into();
        b.push(vec![l]);
        let got = b.line(0).expect("a line");
        for text in [&got.tag, &got.message] {
            assert!(
                !text.chars().any(|c| c.is_control() && c != '\t'),
                "{text:?}"
            );
            assert!(!text.contains(['\u{202e}', '\u{200b}']), "{text:?}");
        }
        assert!(got.message.contains("[2Jcleared"), "{:?}", got.message);
        assert!(got.message.ends_with("me\tnow"), "{:?}", got.message);
        // Lines held while paused are made plain too.
        b.set_paused(true);
        let mut l = line(1);
        l.message = "\u{1b}x".into();
        b.push(vec![l]);
        b.set_paused(false);
        assert_eq!(b.line(1).map(|l| l.message.as_str()), Some("\u{241b}x"));
    }

    #[test]
    fn a_log_too_big_to_save_is_refused_before_it_is_built() {
        let mut v = LogcatView::default();
        v.buffer.push(fixture());
        let size = NOTES.len();
        let mut out = vec![];
        v.save_within("d", &mut out, size - 1);
        assert!(out.is_empty(), "nothing sent: {out:?}");
        let e = v.save_error.take().expect("an error");
        assert_eq!(e.title, aemu_core::log_too_big(size).title);
        assert_eq!(e.details, format!("{size} bytes"));
        // Exactly at the limit is fine.
        v.save_within("d", &mut out, size);
        assert!(v.save_error.is_none());
        assert_eq!(commands(&out).len(), 1);
    }

    #[test]
    fn save_sends_only_the_filtered_lines_and_needs_some() {
        let mut v = LogcatView::default();
        let mut out = vec![];
        assert!(!v.can_save());
        v.save("d", &mut out);
        assert!(out.is_empty(), "nothing to save");
        v.buffer.push(fixture());
        v.active.filter.min_level = LogLevel::Error;
        v.save("d", &mut out);
        let [ToolCommand::SaveLog(text)] = commands(&out).as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.contains("FATAL EXCEPTION") && text.contains("SIGABRT"));
        v.active.filter.query_text = "nomatch".into();
        assert!(!v.can_save());
    }

    /// The owner's bug: after a click on the secrets control the filter
    /// could not be turned off from it, and it replaced the whole query.
    #[test]
    fn clicking_secrets_again_turns_the_filter_off_and_keeps_the_rest() {
        let mut v = LogcatView {
            buffer: secret_buffer(),
            ..Default::default()
        };
        v.set_query("tag:Auth");
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(v.active.filter.query_text, "tag:Auth is:secret");
        assert!(v.quick_on(QuickFilter::Secrets));
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(v.active.filter.query_text, "tag:Auth");
        assert!(!v.quick_on(QuickFilter::Secrets));
    }

    #[test]
    fn the_secrets_chip_stays_usable_while_its_filter_is_on() {
        let mut v = LogcatView {
            buffer: secret_buffer(),
            ..Default::default()
        };
        assert!(v.quick_enabled(QuickFilter::Secrets));
        v.toggle_quick(QuickFilter::Secrets);
        // Clear empties the log: no line holds a secret any more, but the
        // filter is still on and must stay reachable.
        v.clear_view();
        assert!(
            v.quick_enabled(QuickFilter::Secrets),
            "nothing left to turn it off"
        );
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(v.active.filter.query_text, "");
        assert!(
            !v.quick_enabled(QuickFilter::Secrets),
            "off, and nothing to show"
        );
        for q in [
            QuickFilter::Errors,
            QuickFilter::Warnings,
            QuickFilter::Crashes,
        ] {
            assert!(v.quick_enabled(q), "{q:?}");
        }
    }

    #[test]
    fn each_chip_toggles_its_token() {
        for (q, token) in [
            (QuickFilter::Errors, "level:error"),
            (QuickFilter::Warnings, "level:warn"),
            (QuickFilter::Crashes, "is:crash"),
            (QuickFilter::Secrets, "is:secret"),
        ] {
            let mut v = LogcatView::default();
            v.set_query("tag:a");
            v.toggle_quick(q);
            assert_eq!(
                v.active.filter.query_text,
                format!("tag:a {token}"),
                "{q:?}"
            );
            assert!(v.quick_on(q), "{q:?}");
            v.toggle_quick(q);
            assert_eq!(v.active.filter.query_text, "tag:a", "{q:?}");
            assert!(!v.quick_on(q), "{q:?}");
            // From an empty query too.
            v.set_query("");
            v.toggle_quick(q);
            assert_eq!(v.active.filter.query_text, token, "{q:?}");
        }
    }

    #[test]
    fn errors_and_warnings_exclude_each_other() {
        let mut v = LogcatView::default();
        v.set_query("tag:a level:warn is:crash");
        v.toggle_quick(QuickFilter::Errors);
        assert_eq!(v.active.filter.query_text, "tag:a is:crash level:error");
        assert!(v.quick_on(QuickFilter::Errors) && !v.quick_on(QuickFilter::Warnings));
        v.toggle_quick(QuickFilter::Warnings);
        assert_eq!(v.active.filter.query_text, "tag:a is:crash level:warn");
        assert!(!v.quick_on(QuickFilter::Errors) && v.quick_on(QuickFilter::Warnings));
        // Another level typed by hand gives way too; a negated one stays.
        v.set_query("level:info -level:fatal");
        v.toggle_quick(QuickFilter::Errors);
        assert_eq!(v.active.filter.query_text, "-level:fatal level:error");
        // Crashes and Secrets combine with them.
        v.toggle_quick(QuickFilter::Crashes);
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(
            v.active.filter.query_text,
            "-level:fatal level:error is:crash is:secret"
        );
    }

    #[test]
    fn a_chip_lights_up_from_a_typed_token() {
        use std::time::Instant;
        let mut v = LogcatView::default();
        // While typing (before the pause) and once settled.
        v.edit_query("tag:x level:e", Instant::now());
        assert!(v.quick_on(QuickFilter::Errors));
        assert!(!v.quick_on(QuickFilter::Warnings));
        v.settle_now();
        assert!(v.quick_on(QuickFilter::Errors));
        v.set_query("IS:Crash level:Warning");
        assert!(v.quick_on(QuickFilter::Crashes) && v.quick_on(QuickFilter::Warnings));
        // Clicking a chip keeps what is being typed.
        v.edit_query("tag:typed", Instant::now());
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(v.active.filter.query_text, "tag:typed is:secret");
        // A token that only looks alike lights nothing.
        v.set_query("message:\"is:secret\" -is:crash \"level:error\"");
        for q in QuickFilter::ALL {
            assert!(!v.quick_on(q), "{q:?}");
        }
    }

    #[test]
    fn the_secrets_chip_leaves_a_negated_token_and_quotes_alone() {
        let mut v = LogcatView::default();
        v.set_query("-is:secret message:\"slow  query\"");
        assert!(!v.quick_on(QuickFilter::Secrets));
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(
            v.active.filter.query_text,
            "-is:secret message:\"slow  query\" is:secret"
        );
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(
            v.active.filter.query_text,
            "-is:secret message:\"slow  query\""
        );
        // A typed duplicate goes with the chip.
        v.set_query("is:secret tag:a is:SECRET");
        v.toggle_quick(QuickFilter::Secrets);
        assert_eq!(v.active.filter.query_text, "tag:a");
    }

    #[test]
    fn clear_filters_resets_the_query_and_the_level() {
        let mut v = view_with_lines(5);
        assert!(!v.is_filtered(), "nothing to clear");
        v.active.filter.min_level = LogLevel::Warn;
        assert!(v.is_filtered());
        v.active.filter.min_level = LogLevel::Verbose;
        v.set_query("tag:a is:secret");
        assert!(v.is_filtered());
        v.select_click(1, false);
        v.active.filter.min_level = LogLevel::Error;
        v.clear_filters();
        assert_eq!(v.active.filter.query_text, "");
        assert_eq!(v.active.filter.min_level, LogLevel::Verbose);
        assert!(v.nav.selected.is_none() && v.selected.is_empty());
        assert!(!v.is_filtered());
        // A query still being typed counts, and is cleared too.
        v.edit_query("tag:b", std::time::Instant::now());
        assert!(v.is_filtered());
        v.clear_filters();
        assert!(!v.is_filtered());
        assert!(!v.settle_now(), "no draft is left to come back");
        assert_eq!(v.active.filter.query_text, "");
    }

    #[test]
    fn the_secrets_chip_shows_the_count_only() {
        let b = secret_buffer();
        assert_eq!(b.secret_chip_label(), "Secrets 3");
        let mut one = LogBuffer::default();
        one.push(vec![from(300, "Auth", JWT_LINE)]);
        assert_eq!(one.secret_chip_label(), "Secrets 1");
        assert_eq!(LogBuffer::default().secret_chip_label(), "Secrets");
        for label in [b.secret_chip_label(), b.secret_hover()] {
            for secret in ["eyJhbGciOiJIUzI1NiJ9", "abcdef0123456789", "hunter2"] {
                assert!(!label.contains(secret), "{label:?} leaks {secret:?}");
            }
        }
    }

    #[test]
    fn the_quick_filter_row_draws_and_its_chips_follow_the_query() {
        let ctx = egui::Context::default();
        let mut v = LogcatView {
            buffer: secret_buffer(),
            ..Default::default()
        };
        v.set_query("is:secret");
        let busy = Busy::default();
        let mut out = vec![];
        let mut o = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(420.0, 400.0),
                )),
                ..Default::default()
            },
            |ui| v.ui(ui, "d", &busy, &mut out),
        );
        o.textures_delta.clear();
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(
            v.active.filter.query_text, "is:secret",
            "drawing changes nothing"
        );
        // The Clear filters button's × is in egui's own fonts.
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        assert!(view.has_glyphs(&egui::FontId::proportional(13.0), "×"));
    }
}
