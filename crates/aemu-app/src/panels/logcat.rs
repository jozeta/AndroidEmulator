//! The Logcat tab: the device's log with level, package, tag and text
//! filters, pause, clear and save. Log lines are untrusted device text: their
//! tags and messages are made plain when they arrive (see
//! [`super::text::sanitize`]) and shown as single-line labels only. The
//! buffer keeps the newest
//! [`LOG_MAX_LINES`] lines (the core's event channel is unbounded, so this
//! is the bound), and the filtered view is kept up to date incrementally so
//! a full buffer stays cheap to filter.

use super::listnav::ListNav;
use super::text::sanitize;
use super::{Busy, focus_ring};
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{Command, LogLevel, LogLine, ToolCommand, UserError, format_threadtime};
use egui::{ComboBox, RichText, ScrollArea, Sense, TextEdit, Ui, vec2};
use std::collections::{BTreeSet, VecDeque};

/// The tag of the lines the tab adds itself ("reconnected"); they always show.
pub const MARKER_TAG: &str = "·";
/// Most lines drawn while wrapping (rows then differ in height).
const WRAP_ROWS: usize = 500;
/// Most lines of a wrapped message.
const WRAP_LINES: usize = 5;
/// Most app names offered by the picker.
const MAX_SEEN: usize = 200;

/// The most lines kept (live, and again while paused).
pub const LOG_MAX_LINES: usize = 20_000;
/// The longest process name kept (names come from the device).
const PROCESS_LIMIT: usize = 200;
/// How long a reconnected log skips lines it already has: the replay comes in
/// the first moments, so a clock that went back can't hide lines for long.
const REPLAY_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);
/// Characters of a line shown in a row (the hover text shows more).
const ROW_LIMIT: usize = 400;
const HOVER_LIMIT: usize = 4_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFilter {
    pub min_level: LogLevel,
    pub package: String,
    pub tag: String,
    pub text: String,
}

impl Default for LogFilter {
    fn default() -> Self {
        LogFilter {
            min_level: LogLevel::Verbose,
            package: String::new(),
            tag: String::new(),
            text: String::new(),
        }
    }
}

/// Whether `hay` contains `needle`, ignoring case. An empty needle matches.
fn contains_ci(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.is_ascii() {
        let n = needle.as_bytes();
        return hay
            .as_bytes()
            .windows(n.len())
            .any(|w| w.eq_ignore_ascii_case(n));
    }
    hay.to_lowercase().contains(&needle.to_lowercase())
}

impl LogFilter {
    pub fn matches(&self, l: &LogLine) -> bool {
        if l.tag == MARKER_TAG {
            return true;
        }
        l.level >= self.min_level
            && self.package_matches(l)
            && contains_ci(&l.tag, &self.tag)
            && (contains_ci(&l.message, &self.text) || contains_ci(&l.tag, &self.text))
    }

    fn package_matches(&self, l: &LogLine) -> bool {
        if self.package.is_empty() {
            return true;
        }
        l.process
            .as_deref()
            .is_some_and(|p| contains_ci(p, self.package.trim()))
    }
}

/// The log lines of a device: the live queue, the lines held back while
/// paused, and the filtered view of the live queue.
#[derive(Debug, Default)]
pub struct LogBuffer {
    live: VecDeque<LogLine>,
    held: VecDeque<LogLine>,
    paused: bool,
    /// Lines dropped because the buffer was full (live or held), since the
    /// last clear; a line is counted once, when it falls off a queue.
    pub dropped: u64,
    /// The filter the cached indices belong to, and the indices.
    cache: Option<(LogFilter, Vec<usize>)>,
    /// The apps (packages) lines were seen from, for the picker.
    seen: BTreeSet<String>,
    /// After a reconnect: the time the log continues from and the lines of
    /// that very time already in the buffer, so a line that comes again isn't
    /// shown twice; and when the skipping began (it is given up after
    /// [`REPLAY_WINDOW`]).
    skip: Option<(String, Vec<LogLine>, std::time::Instant)>,
    /// The device was reset: the next reconnect skips nothing (its clock may
    /// have gone back, so old times say nothing).
    no_skip_next: bool,
}

/// `l` with its tag and message made plain.
fn plain(mut l: LogLine) -> LogLine {
    l.tag = sanitize(std::mem::take(&mut l.tag));
    l.message = sanitize(std::mem::take(&mut l.message));
    l.process = l
        .process
        .take()
        .map(|p| truncate(&sanitize(p), PROCESS_LIMIT));
    l
}

impl LogBuffer {
    /// Adds lines from the device, made plain once, here.
    pub fn push(&mut self, lines: Vec<LogLine>) {
        let mut lines: Vec<LogLine> = lines.into_iter().map(plain).collect();
        self.drop_replayed(&mut lines);
        for l in &lines {
            if let Some(p) = l.process.as_deref()
                && self.seen.len() < MAX_SEEN
            {
                self.seen
                    .insert(p.split(':').next().unwrap_or(p).to_string());
            }
        }
        if self.paused {
            self.held.extend(lines);
            let over = self.held.len().saturating_sub(LOG_MAX_LINES);
            self.held.drain(..over);
            self.dropped += over as u64;
        } else {
            self.append_live(lines);
        }
    }

    /// The time of the newest line (what a reconnect continues from).
    pub fn last_time(&self) -> Option<String> {
        self.held
            .back()
            .or(self.live.iter().rev().find(|l| l.tag != MARKER_TAG))
            .map(|l| l.time.clone())
    }

    /// The apps lines were seen from, sorted.
    pub fn apps_seen(&self) -> Vec<String> {
        self.seen.iter().cloned().collect()
    }

    /// The log continues from the time of its newest line: lines before it,
    /// and those of that time already shown, are dropped when they arrive
    /// again. Adds a marker line saying so.
    pub fn reconnecting(&mut self) {
        let Some(time) = self.last_time() else {
            return;
        };
        let same: Vec<LogLine> = self
            .live
            .iter()
            .chain(self.held.iter())
            .filter(|l| l.time == time && l.tag != MARKER_TAG)
            .cloned()
            .collect();
        self.skip = if std::mem::take(&mut self.no_skip_next) {
            None
        } else {
            Some((time.clone(), same, std::time::Instant::now()))
        };
        let marker = LogLine {
            time,
            pid: 0,
            tid: 0,
            level: LogLevel::Info,
            tag: MARKER_TAG.into(),
            message: "— reconnected —".into(),
            process: None,
        };
        // Added after the skip is set up, and not counted as a seen line.
        let marker = vec![marker];
        if self.paused {
            self.held.extend(marker);
        } else {
            self.append_live(marker);
        }
    }

    /// The device was reset (a snapshot was loaded): its clock may have gone
    /// back, so nothing is skipped as a replay any more.
    pub fn device_reset(&mut self) {
        self.skip = None;
        self.no_skip_next = true;
    }

    fn drop_replayed(&mut self, lines: &mut Vec<LogLine>) {
        self.drop_replayed_at(lines, std::time::Instant::now());
    }

    fn drop_replayed_at(&mut self, lines: &mut Vec<LogLine>, now: std::time::Instant) {
        let Some((time, same, since)) = &self.skip else {
            return;
        };
        if now.saturating_duration_since(*since) >= REPLAY_WINDOW {
            self.skip = None;
            return;
        }
        // Log times sort as text within a year.
        lines.retain(|l| {
            l.time.as_str() > time.as_str()
                || (l.time == *time
                    && !same
                        .iter()
                        .any(|s| s.pid == l.pid && s.tid == l.tid && s.message == l.message))
        });
        if lines.iter().any(|l| l.time.as_str() > time.as_str()) {
            self.skip = None;
        }
    }

    fn append_live(&mut self, lines: Vec<LogLine>) {
        let before = self.live.len();
        self.live.extend(lines);
        let over = self.live.len().saturating_sub(LOG_MAX_LINES);
        self.live.drain(..over);
        self.dropped += over as u64;
        if let Some((filter, indices)) = &mut self.cache {
            // Indices shift down by what fell off the front; the new lines
            // start where the old ones ended.
            indices.retain(|i| *i >= over);
            for i in indices.iter_mut() {
                *i -= over;
            }
            let from = before.saturating_sub(over);
            let new = self.live.iter().enumerate().skip(from);
            indices.extend(new.filter(|(_, l)| filter.matches(l)).map(|(i, _)| i));
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        if self.paused == paused {
            return;
        }
        self.paused = paused;
        if !paused {
            let held: Vec<LogLine> = self.held.drain(..).collect();
            self.append_live(held);
        }
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Lines collected while paused.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    pub fn line(&self, index: usize) -> Option<&LogLine> {
        self.live.get(index)
    }

    /// Brings the filtered view up to date for `f`: kept while the filter
    /// is the same and extended as lines arrive, so this is cheap to call
    /// every frame.
    pub fn ensure_filtered(&mut self, f: &LogFilter) {
        let stale = self.cache.as_ref().is_none_or(|(cached, _)| cached != f);
        if stale {
            let indices = (0..self.live.len())
                .filter(|i| f.matches(&self.live[*i]))
                .collect();
            self.cache = Some((f.clone(), indices));
        }
    }

    /// The indices into the live queue of the lines the last
    /// [`ensure_filtered`](Self::ensure_filtered) filter matches.
    pub fn filtered_indices(&self) -> &[usize] {
        self.cache.as_ref().map_or(&[], |(_, v)| v.as_slice())
    }

    /// [`ensure_filtered`](Self::ensure_filtered), then the indices.
    pub fn filtered(&mut self, f: &LogFilter) -> &[usize] {
        self.ensure_filtered(f);
        self.filtered_indices()
    }

    /// The size in bytes of [`export_text`](Self::export_text) for `f`,
    /// without building it.
    pub fn export_len(&self, f: &LogFilter) -> usize {
        self.live
            .iter()
            .filter(|l| f.matches(l))
            .map(|l| format_threadtime(l).len() + 1)
            .sum()
    }

    /// The lines matching `f` as `logcat -v threadtime` text.
    pub fn export_text(&self, f: &LogFilter) -> String {
        let mut text = String::new();
        for l in self.live.iter().filter(|l| f.matches(l)) {
            text.push_str(&format_threadtime(l));
            text.push('\n');
        }
        text
    }

    pub fn clear(&mut self) {
        self.live.clear();
        self.held.clear();
        self.dropped = 0;
        self.cache = None;
        self.skip = None;
    }
}

#[derive(Debug, Default)]
pub struct LogcatView {
    pub buffer: LogBuffer,
    pub filter: LogFilter,
    /// A `StartLogcat` was sent and the stream hasn't ended.
    pub running: bool,
    /// The stream ended while the device runs.
    pub ended: bool,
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
    /// The list's keyboard use and selected line.
    pub nav: ListNav,
}

impl LogcatView {
    pub fn stream_ended(&mut self) {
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
        self.running = false;
        self.ended = false;
        self.failure = None;
        self.buffer.device_reset();
    }

    /// The device stopped: the stream starts again when the panel shows on
    /// a running device.
    pub fn device_stopped(&mut self) {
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
        let since = self.buffer.last_time();
        self.buffer.set_paused(false);
        self.running = true;
        self.ended = false;
        self.failure = None;
        match since {
            Some(time) => {
                self.buffer.reconnecting();
                out.push(tool(id, ToolCommand::StartLogcatSince(time)));
            }
            None => out.push(tool(id, ToolCommand::StartLogcat)),
        }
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
        !self.buffer.filtered(&self.filter).is_empty()
    }

    /// Asks the core to write the filtered lines to a file.
    pub fn save(&mut self, id: &str, out: &mut Vec<Command>) {
        self.save_within(id, out, aemu_core::MAX_SAVED_LOG_BYTES);
    }

    /// [`save`](Self::save) with a size limit of `limit` bytes: a bigger log
    /// is refused (`save_error`) before its text is built.
    fn save_within(&mut self, id: &str, out: &mut Vec<Command>, limit: usize) {
        if !self.can_save() {
            return;
        }
        let size = self.buffer.export_len(&self.filter);
        if size > limit {
            self.save_error = Some(aemu_core::log_too_big(size));
            return;
        }
        self.save_error = None;
        let text = self.buffer.export_text(&self.filter);
        out.push(tool(id, ToolCommand::SaveLog(text)));
    }

    pub fn ui(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        self.buffer.ensure_filtered(&self.filter);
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
        muted(
            ui,
            if dropped > 0 {
                format!("{header} · {dropped} oldest dropped")
            } else {
                header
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
        self.buffer.ensure_filtered(&self.filter);
        let total = self.buffer.filtered_indices().len();
        if total == 0 {
            muted(ui, "No lines match the filters.");
            return;
        }
        let keys_before = self.nav.selected;
        ui.input_mut(|i| self.nav.take_keys(i, total, 12));
        let _ = keys_before;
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
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let row_height = ui.fonts_mut(|f| f.row_height(&font)) + ui.spacing().item_spacing.y;
        let buffer = &self.buffer;
        let indices = buffer.filtered_indices();
        let (selected, keyboard) = (self.nav.selected, self.nav.focused);
        let mut clicked = None;
        let area = self.nav.scroll(
            ScrollArea::both()
                .auto_shrink([false, false])
                .stick_to_bottom(true),
            row_height,
        );
        let shown = area.show_rows(ui, row_height, total, |ui, range| {
            for row in range {
                let Some(l) = indices.get(row).and_then(|&i| buffer.line(i)) else {
                    continue;
                };
                if log_row(ui, l, &p, selected == Some(row), keyboard, false) {
                    clicked = Some(row);
                }
            }
        });
        self.nav.seen(&shown);
        if let Some(row) = clicked {
            self.nav.click(row);
        }
    }

    /// The newest rows with long messages wrapped (rows differ in height, so
    /// only a part of the log is drawn).
    fn wrapped_list(&mut self, ui: &mut Ui, total: usize) {
        let p = theme::palette_of(ui);
        let buffer = &self.buffer;
        let indices = buffer.filtered_indices();
        let first = total.saturating_sub(WRAP_ROWS);
        let (selected, keyboard) = (self.nav.selected, self.nav.focused);
        if first > 0 {
            muted(ui, format!("Wrapping shows the newest {WRAP_ROWS} lines"));
        }
        let mut clicked = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for row in first..total {
                    let Some(l) = indices.get(row).and_then(|&i| buffer.line(i)) else {
                        continue;
                    };
                    if log_row(ui, l, &p, selected == Some(row), keyboard, true) {
                        clicked = Some(row);
                    }
                }
            });
        if let Some(row) = clicked {
            self.nav.click(row);
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        ui.horizontal_wrapped(|ui| {
            ComboBox::from_id_salt(("logcat-level", id))
                .width(84.0)
                .selected_text(level_name(self.filter.min_level))
                .show_ui(ui, |ui| {
                    for level in LEVELS {
                        ui.selectable_value(&mut self.filter.min_level, level, level_name(level));
                    }
                })
                .response
                .on_hover_text("Show this level and above");
            field(ui, &mut self.filter.package, "App", 110.0);
            let seen = self.buffer.apps_seen();
            ui.add_enabled_ui(!seen.is_empty(), |ui| {
                ui.menu_button("Apps", |ui| {
                    ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                        for app in &seen {
                            if ui.button(truncate(app, 60)).clicked() {
                                self.filter.package.clone_from(app);
                                ui.close();
                            }
                        }
                    });
                })
                .response
                .on_hover_text("Pick an app that has written to the log")
                .on_disabled_hover_text("No app has written to the log yet");
            });
            field(ui, &mut self.filter.tag, "Tag", 90.0);
            field(ui, &mut self.filter.text, "Text", 110.0);
        });
        ui.horizontal_wrapped(|ui| {
            let label = if self.buffer.paused() {
                "Resume"
            } else {
                "Pause"
            };
            if ui.button(label).clicked() {
                self.toggle_pause();
            }
            let clearing = busy.is("clear-log");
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
            let saving = busy.is("save-log");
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
        });
        if self.confirm_clear {
            ui.horizontal_wrapped(|ui| {
                ui.label("Clear the device's log too?");
                if ui.button("Clear both").clicked() {
                    self.buffer.clear();
                    out.push(tool(id, ToolCommand::ClearLogcat));
                    self.confirm_clear = false;
                }
                if ui.button("Only this view").clicked() {
                    self.buffer.clear();
                    self.confirm_clear = false;
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_clear = false;
                }
            });
        }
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
fn clock(time: &str) -> &str {
    let t = time.split_once(' ').map_or(time, |(_, t)| t);
    t.split_once('.').map_or(t, |(secs, _)| secs)
}

/// One log row: time, a coloured level badge, the tag and the message. True
/// when it was clicked. The hover text has the whole line.
fn log_row(
    ui: &mut Ui,
    l: &LogLine,
    p: &theme::Palette,
    selected: bool,
    keyboard: bool,
    wrap: bool,
) -> bool {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let char_width = ui.fonts_mut(|f| f.glyph_width(&font, 'm'));
    let view = ui.clip_rect().width();
    let (time_w, level_w, tag_w, message_w) = column_widths(view, char_width);
    let background = ui.painter().add(egui::Shape::Noop);
    let marker = l.tag == MARKER_TAG;
    let message_color = match l.level {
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
            ui.add(egui::Label::new(RichText::new(truncate(&l.tag, 60)).monospace()).truncate());
        });
        let text = RichText::new(truncate(&l.message, ROW_LIMIT))
            .monospace()
            .color(message_color);
        let text = if l.level == LogLevel::Fatal || l.message.starts_with("FATAL EXCEPTION") {
            text.strong()
        } else {
            text
        };
        if wrap {
            let mut job = egui::text::LayoutJob::default();
            job.append(
                &truncate(&l.message, ROW_LIMIT),
                0.0,
                egui::TextFormat {
                    font_id: font.clone(),
                    color: message_color,
                    ..Default::default()
                },
            );
            job.wrap.max_width = message_w.max(char_width * 8.0);
            job.wrap.max_rows = WRAP_LINES;
            job.wrap.break_anywhere = true;
            ui.add(egui::Label::new(job));
        } else {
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
    // The longer text is only built while the pointer is on the row.
    response.clone().on_hover_ui(|ui| {
        ui.label(truncate(&format_threadtime(l), HOVER_LIMIT));
    });
    response.clicked()
}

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
    let (rect, response) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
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

fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Verbose => "Verbose",
        LogLevel::Debug => "Debug",
        LogLevel::Info => "Info",
        LogLevel::Warn => "Warn",
        LogLevel::Error => "Error",
        LogLevel::Fatal => "Fatal",
    }
}

const LEVELS: [LogLevel; 6] = [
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

fn field(ui: &mut Ui, text: &mut String, hint: &str, width: f32) {
    ui.add(
        TextEdit::singleline(text)
            .hint_text(hint)
            .char_limit(255)
            .desired_width(width),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::UserError;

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

    fn count(f: &LogFilter) -> usize {
        fixture().iter().filter(|l| f.matches(l)).count()
    }

    #[test]
    fn filter_by_level_package_tag_and_text() {
        let f = |min_level, package: &str, tag: &str, text: &str| LogFilter {
            min_level,
            package: package.into(),
            tag: tag.into(),
            text: text.into(),
        };
        assert_eq!(count(&LogFilter::default()), 5);
        assert_eq!(count(&f(LogLevel::Warn, "", "", "")), 3);
        // Part of the package name, in any case; its processes too.
        let pkg = f(LogLevel::Verbose, "COM.example.NOTES", "", "");
        let hits: Vec<_> = fixture().into_iter().filter(|l| pkg.matches(l)).collect();
        let procs: Vec<_> = hits.iter().filter_map(|l| l.process.as_deref()).collect();
        assert_eq!(
            procs,
            [
                "com.example.notes",
                "com.example.notes:sync",
                "com.example.notesapp",
                "com.example.notesapp"
            ]
        );
        assert_eq!(count(&f(LogLevel::Verbose, "sync", "", "")), 1);
        assert_eq!(count(&f(LogLevel::Verbose, "", "notes", "")), 2);
        assert_eq!(count(&f(LogLevel::Verbose, "", "", "sigabrt")), 1);
        // The text also matches the tag.
        assert_eq!(count(&f(LogLevel::Verbose, "", "", "libc")), 1);
        assert_eq!(count(&f(LogLevel::Verbose, "", "", "nomatch")), 0);
    }

    #[test]
    fn buffer_keeps_the_newest_lines_while_paused() {
        let mut b = LogBuffer::default();
        b.push(lines(0..25_000));
        assert_eq!(b.len(), LOG_MAX_LINES);
        assert_eq!(b.line(0).map(|l| l.message.as_str()), Some("line 5000"));
        assert_eq!(b.dropped, 5_000);
        let all = LogFilter::default();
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
    fn a_flood_while_paused_is_bounded_too() {
        let mut b = LogBuffer::default();
        b.set_paused(true);
        b.push(lines(0..30_000));
        assert_eq!((b.held(), b.len(), b.dropped), (LOG_MAX_LINES, 0, 10_000));
    }

    #[test]
    fn filtered_cache_follows_pushes() {
        let mut b = LogBuffer::default();
        let all = LogFilter::default();
        b.push(lines(0..2));
        assert_eq!(b.filtered(&all).len(), 2);
        b.push(lines(2..3));
        assert_eq!(b.filtered(&all).len(), 3);
        // The incremental view, kept through drops, equals a fresh filter.
        let only = LogFilter {
            text: "line 1".into(),
            ..Default::default()
        };
        assert_eq!(b.filtered(&only), [1]);
        b.push(lines(3..LOG_MAX_LINES + 7));
        let kept = b.filtered(&only).to_vec();
        let fresh: Vec<usize> = (0..b.len())
            .filter(|i| only.matches(b.line(*i).expect("line")))
            .collect();
        assert_eq!(kept, fresh);
        assert!(!kept.is_empty());
    }

    #[test]
    fn export_text_round_trips() {
        let mut b = LogBuffer::default();
        b.push(fixture());
        assert_eq!(b.export_text(&LogFilter::default()), NOTES);
        let fatal = LogFilter {
            min_level: LogLevel::Fatal,
            ..Default::default()
        };
        assert_eq!(
            b.export_text(&fatal),
            "12-15 10:00:04.000  2000  2000 F libc: Fatal signal 6 (SIGABRT)\n"
        );
        b.clear();
        assert_eq!((b.len(), b.dropped), (0, 0));
        assert_eq!(b.export_text(&LogFilter::default()), "");
    }

    fn kinds(out: &[Command]) -> Vec<&'static str> {
        commands(out)
            .into_iter()
            .map(|c| match c {
                ToolCommand::StartLogcat => "start",
                ToolCommand::StartLogcatSince(_) => "start-since",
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
        let [ToolCommand::StartLogcatSince(time)] = commands(&out).as_slice() else {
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
        let f = LogFilter {
            text: "no such text".into(),
            min_level: LogLevel::Fatal,
            ..Default::default()
        };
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
        v.filter.min_level = LogLevel::Error;
        v.save("d", &mut out);
        let [ToolCommand::SaveLog(text)] = commands(&out).as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.contains("FATAL EXCEPTION") && text.contains("SIGABRT"));
        v.filter.text = "nomatch".into();
        assert!(!v.can_save());
    }
}
