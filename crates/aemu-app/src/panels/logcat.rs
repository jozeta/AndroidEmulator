//! The Logcat tab: the device's log with level, package, tag and text
//! filters, pause, clear and save. Log lines are untrusted device text: their
//! tags and messages are made plain when they arrive (see
//! [`super::text::sanitize`]) and shown as single-line labels only. The
//! buffer keeps the newest
//! [`LOG_MAX_LINES`] lines (the core's event channel is unbounded, so this
//! is the bound), and the filtered view is kept up to date incrementally so
//! a full buffer stays cheap to filter.

use super::text::sanitize;
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{Command, LogLevel, LogLine, ToolCommand, UserError, format_threadtime};
use egui::{Color32, ComboBox, Label, RichText, ScrollArea, TextEdit, Ui};
use std::collections::VecDeque;

/// The most lines kept (live, and again while paused).
pub const LOG_MAX_LINES: usize = 20_000;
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
        l.level >= self.min_level
            && self.package_matches(l)
            && contains_ci(&l.tag, &self.tag)
            && (contains_ci(&l.message, &self.text) || contains_ci(&l.tag, &self.text))
    }

    fn package_matches(&self, l: &LogLine) -> bool {
        if self.package.is_empty() {
            return true;
        }
        l.process.as_deref().is_some_and(|p| {
            p == self.package
                || p.strip_prefix(self.package.as_str())
                    .is_some_and(|rest| rest.starts_with(':'))
        })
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
}

/// `l` with its tag and message made plain.
fn plain(mut l: LogLine) -> LogLine {
    l.tag = sanitize(std::mem::take(&mut l.tag));
    l.message = sanitize(std::mem::take(&mut l.message));
    l
}

impl LogBuffer {
    /// Adds lines from the device, made plain once, here.
    pub fn push(&mut self, lines: Vec<LogLine>) {
        let lines: Vec<LogLine> = lines.into_iter().map(plain).collect();
        if self.paused {
            self.held.extend(lines);
            let over = self.held.len().saturating_sub(LOG_MAX_LINES);
            self.held.drain(..over);
            self.dropped += over as u64;
        } else {
            self.append_live(lines);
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
}

impl LogcatView {
    pub fn stream_ended(&mut self) {
        self.running = false;
        self.ended = true;
    }

    /// `StartLogcat` failed: nothing runs, and the tab says why.
    pub fn failed(&mut self, e: &UserError) {
        self.stream_ended();
        self.failure = Some(format!("{} {}", e.title, e.next_step).trim().to_string());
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

    /// Starts the stream with an empty log: logcat replays its backlog, so
    /// older lines would show twice.
    pub fn start(&mut self, id: &str, out: &mut Vec<Command>) {
        self.buffer.clear();
        self.buffer.set_paused(false);
        self.running = true;
        self.ended = false;
        self.failure = None;
        out.push(tool(id, ToolCommand::StartLogcat));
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

    pub fn ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        self.buffer.ensure_filtered(&self.filter);
        self.toolbar(ui, id, out);
        ui.add_space(2.0);
        let header = if self.buffer.paused() {
            format!("Paused · {} new lines", self.buffer.held())
        } else {
            format!("{} lines", self.buffer.len())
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
                if ui.button("Restart").clicked() {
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
        let indices = self.buffer.filtered_indices();
        if indices.is_empty() {
            muted(ui, "No lines match the filters.");
            return;
        }
        let p = theme::palette_of(ui);
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let row_height = ui.fonts_mut(|f| f.row_height(&font)) + ui.spacing().item_spacing.y;
        let buffer = &self.buffer;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(ui, row_height, indices.len(), |ui, range| {
                for &i in &indices[range] {
                    let Some(l) = buffer.line(i) else { continue };
                    let color = match l.level {
                        LogLevel::Error | LogLevel::Fatal => Some(p.bad_text),
                        LogLevel::Warn => Some(p.warn_text),
                        _ => None,
                    };
                    row(ui, l, color);
                }
            });
    }

    fn toolbar(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        ui.horizontal(|ui| {
            ComboBox::from_id_salt(("logcat-level", id))
                .width(48.0)
                .selected_text(self.filter.min_level.as_char().to_string())
                .show_ui(ui, |ui| {
                    for level in LEVELS {
                        ui.selectable_value(
                            &mut self.filter.min_level,
                            level,
                            level.as_char().to_string(),
                        );
                    }
                })
                .response
                .on_hover_text("Show this level and above");
            field(ui, &mut self.filter.package, "Package", 150.0);
            field(ui, &mut self.filter.tag, "Tag", 100.0);
        });
        ui.horizontal(|ui| {
            field(ui, &mut self.filter.text, "Text", 150.0);
            let label = if self.buffer.paused() {
                "Resume"
            } else {
                "Pause"
            };
            if ui.button(label).clicked() {
                self.toggle_pause();
            }
            if ui.button("Clear").clicked() {
                self.buffer.clear();
            }
            // The filter may have just changed: settle it before asking.
            let any = self.can_save();
            let save = ui
                .add_enabled(any, egui::Button::new("Save"))
                .on_disabled_hover_text("There are no lines to save");
            if save.clicked() {
                self.save(id, out);
            }
        });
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

fn row(ui: &mut Ui, l: &LogLine, color: Option<Color32>) {
    let mut text = RichText::new(truncate(&format_threadtime(l), ROW_LIMIT)).monospace();
    if let Some(c) = color {
        text = text.color(c);
    }
    // The longer text is only built while the pointer is on the row.
    ui.add(Label::new(text).truncate()).on_hover_ui(|ui| {
        ui.label(truncate(&format_threadtime(l), HOVER_LIMIT));
    });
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
        // The package and its processes, not a package that starts the same.
        let pkg = f(LogLevel::Verbose, "com.example.notes", "", "");
        let hits: Vec<_> = fixture().into_iter().filter(|l| pkg.matches(l)).collect();
        let procs: Vec<_> = hits.iter().filter_map(|l| l.process.as_deref()).collect();
        assert_eq!(procs, ["com.example.notes", "com.example.notes:sync"]);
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
    fn restart_after_the_stream_ended_starts_with_an_empty_log() {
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
        assert_eq!(kinds(&out), ["start"]);
        assert_eq!(v.buffer.len(), 0);
        assert!(v.running && !v.ended);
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
