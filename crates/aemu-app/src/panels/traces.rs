//! The Frida tab's trace view: the device's recorded API call traces and
//! the open session's ("From <file>", read-only), one table of
//! [`PAGE_ROWS`] calls at a time (time, preset, API, arguments, return), a
//! filter over the API, arguments and return value, and the selected call
//! as plain text.
//!
//! Everything in a trace came from the app under test (or a file): it is
//! shown as plain text only, made plain ([`aemu_core::sanitize_line`]) and
//! cut, never formatted as markup.

use super::listnav::ListNav;
use super::marks::TextMarks;
use super::table::{self, Col, Spec, mono};
use crate::pickers::Pick;
use crate::widgets::{muted, truncate};
use aemu_core::{
    HighlightSource, Highlighter, JumpTarget, MAX_OUTPUT_LINES, MatchList, OutputFilter,
    OutputLine, Preset, RunId, TraceEvent, TraceMeta, TraceStore, WordKey, output_clock,
    output_kind_word, output_matches, output_text, sanitize_line,
};
use egui::{ComboBox, Id, Label, RichText, ScrollArea, TextEdit, Ui, vec2};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Calls in one page of the table.
pub const PAGE_ROWS: usize = 500;
/// Calls read and checked in one frame while filtering (a new filter is
/// checked over several frames, "Filtering…" meanwhile).
const SCAN_CHUNK: usize = 2000;
/// Least time between two reads of a trace that is still growing.
const REFRESH_EVERY: f64 = 0.25;
/// Most characters of a cell.
const CELL_CHARS: usize = 200;
/// Most characters of one value in the detail text.
const DETAIL_CHARS: usize = 4096;
/// Longest filter, in characters.
const FILTER_CHARS: usize = 200;
/// Height of the selected call's text, where there is room.
const DETAIL_HEIGHT: f32 = 140.0;
/// The least height of the selected call's text and of the table.
const DETAIL_MIN: f32 = 56.0;
const TABLE_MIN: f32 = 72.0;
/// The least height the trace view needs: its controls, the pager, a few
/// rows and the selected call (the tab keeps this much for it).
pub const VIEW_MIN: f32 = 320.0;

/// No trace to show yet.
pub const NO_TRACES: &str = "No traces yet. Trace an app to record its API calls here.";
/// A JNI row's link to its function's disassembly (M7 D4.5).
pub const OPEN_IN_WORKBENCH: &str = "Open in workbench";
/// Why that link is off: no workbench session for the trace's app.
pub const OPEN_APP_IN_WORKBENCH_FIRST: &str = "Open the app in the workbench first";

/// A JNI row's "Open in workbench": the app's workbench opens library
/// `lib_file` at runtime `offset`.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeJump {
    pub package: String,
    pub lib_file: String,
    pub offset: u64,
}

impl std::fmt::Debug for NativeJump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "NativeJump(package: {} bytes, lib_file: {} bytes, {:#x})",
            self.package.len(),
            self.lib_file.len(),
            self.offset
        )
    }
}

/// The workbench link of `e`, traced in `package`: `None` when `e` isn't a
/// JNI registration with a library and an offset; the reason when no
/// workbench session of `package` is open (`open`).
pub fn workbench_jump(
    e: &TraceEvent,
    package: &str,
    open: &[String],
) -> Option<Result<NativeJump, &'static str>> {
    let (lib_file, offset) = aemu_core::jni_target(e)?;
    if !open.iter().any(|p| p == package) {
        return Some(Err(OPEN_APP_IN_WORKBENCH_FIRST));
    }
    Some(Ok(NativeJump {
        package: package.to_owned(),
        lib_file,
        offset,
    }))
}

/// Where traces come from (the core's [`TraceStore`]; a fake in tests).
pub trait TraceSource {
    /// The traces recorded on `device`, oldest first.
    fn traces(&self, device: &str) -> Vec<TraceMeta>;
    /// Up to `n` calls of `device`'s trace `name` from index `from`.
    fn page(&self, device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent>;
    /// The open session's traces, in the file's order.
    fn loaded(&self) -> Vec<TraceMeta>;
    /// Up to `n` calls of the open session's trace `name` from `from`.
    fn loaded_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent>;
}

impl TraceSource for TraceStore {
    fn traces(&self, device: &str) -> Vec<TraceMeta> {
        TraceStore::traces(self, device)
    }
    fn page(&self, device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.trace_page(device, name, from, n)
    }
    fn loaded(&self) -> Vec<TraceMeta> {
        self.loaded_traces()
    }
    fn loaded_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.loaded_trace_page(name, from, n)
    }
}

/// The trace source a window shares with the core (its `Debug` names it
/// only).
#[derive(Clone)]
pub struct SharedTraces(pub std::sync::Arc<dyn TraceSource + Send + Sync>);

impl std::fmt::Debug for SharedTraces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedTraces")
    }
}

/// Which trace the view shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceKey {
    /// Recorded on this device.
    Device(String),
    /// From the open session (read-only).
    Loaded(String),
}

/// What the rows on screen were read for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fetched {
    key: TraceKey,
    filter: String,
    page: usize,
    events: u64,
    from_file: Option<String>,
}

/// A filtered trace: which of its calls match. Each call is read and
/// checked once per filter; a trace only grows, so a running one is checked
/// from where the last check ended.
#[derive(Debug)]
struct Scan {
    key: TraceKey,
    from_file: Option<String>,
    /// The filter as typed (trimmed).
    filter: String,
    /// The filter lowercased, once.
    needle: Vec<char>,
    /// Calls checked so far, from the trace's start.
    scanned: usize,
    /// The indices of the calls that match, in order.
    found: Vec<usize>,
    /// The page the rows were collected for.
    page: usize,
}

/// Bytes of call text matched with the highlight words per frame at most
/// (a chunk of long calls ends sooner).
const MATCH_WORK: usize = 1 << 20;
/// Most records of earlier word lists kept per trace (see [`TraceMatcher`]).
const MAX_LISTED: usize = 8;
/// Empty reads in a row before a trace that says it has more calls counts
/// as checked (a busy store gives nothing for a moment).
const MAX_EMPTY_READS: usize = 8;

/// The return value our trace script writes when the call threw: its own
/// word, never the phone's.
const THREW: &str = "threw";

/// Whether a call's return value is the phone's (not our script's `threw`).
fn ret_is_phones(r: &str) -> bool {
    r != THREW
}

/// A call as the highlight words list it: only what the phone sent (and
/// the detail box marks), the arguments, the return value and the thread,
/// one per line, each made plain and cut as the selected call's text shows
/// it (never the API name, which comes from our preset's hook list, nor
/// our `threw`).
pub fn call_text(e: &TraceEvent) -> String {
    let mut lines: Vec<String> = e.args.iter().map(|a| plain(a, DETAIL_CHARS)).collect();
    lines.extend(
        e.ret
            .as_deref()
            .filter(|r| ret_is_phones(r))
            .map(|r| plain(r, DETAIL_CHARS)),
    );
    lines.extend(e.thread.map(|t| t.to_string()));
    lines.join("\n")
}

/// Calls of a trace listed by earlier word lists: those below `end` (and
/// not below an earlier record's) were listed for `words`.
#[derive(Debug)]
struct Listed {
    end: usize,
    words: Vec<WordKey>,
}

/// How far one trace is matched.
#[derive(Debug, Default)]
struct TraceProgress {
    /// Calls matched with the current words, from the trace's start.
    checked: usize,
    /// What earlier word lists listed past `checked`, ascending by `end`.
    listed: Vec<Listed>,
    /// Empty reads in a row (see [`MAX_EMPTY_READS`]).
    empty_reads: usize,
}

/// Lists the highlight words' matches in a device's traces (the Highlights
/// tab's Frida source): each trace from where it was left, at most
/// [`SCAN_CHUNK`] calls and [`MATCH_WORK`] bytes a frame over all of them.
/// A trace only grows, so its new calls are matched as they come. After a
/// word change every call is matched again, but a call listed before isn't
/// listed again for a word it was listed for; a colour or order change
/// matches nothing again.
#[derive(Debug, Default)]
pub struct TraceMatcher {
    /// The generation and words the progress was made with.
    words: Option<(u64, Vec<WordKey>)>,
    traces: HashMap<String, TraceProgress>,
}

impl TraceMatcher {
    /// The words changed (called with the list's own update, so what is
    /// recorded as listed always agrees with the list).
    pub fn set_words(&mut self, hl: &Highlighter) {
        let generation = hl.generation();
        let mut keys = hl.keys();
        keys.sort_unstable();
        let old = match self.words.take() {
            Some((g, old)) if g == generation || old == keys => {
                self.words = Some((generation, keys));
                return;
            }
            Some((_, old)) => old,
            None => Vec::new(),
        };
        for p in self.traces.values_mut() {
            let mut listed = Vec::with_capacity(p.listed.len() + 1);
            if p.checked > 0 {
                listed.push(Listed {
                    end: p.checked,
                    words: old.clone(),
                });
            }
            for l in std::mem::take(&mut p.listed) {
                if l.end > p.checked {
                    listed.push(Listed {
                        end: l.end,
                        words: l.words.into_iter().filter(|w| old.contains(w)).collect(),
                    });
                }
            }
            // The oldest records go first; what they listed is listed again.
            while listed.len() > MAX_LISTED {
                let gone = listed.remove(0);
                if let Some(next) = listed.first_mut() {
                    next.words.retain(|w| gone.words.contains(w));
                }
            }
            p.listed = listed;
            p.checked = 0;
        }
        self.words = Some((generation, keys));
    }

    /// Matches the next calls of `device`'s traces into `list`; returns the
    /// calls checked and in all (for "Traces: N of M calls checked").
    pub fn step(
        &mut self,
        src: &dyn TraceSource,
        device: &str,
        hl: &Highlighter,
        list: &mut MatchList,
    ) -> (usize, usize) {
        self.set_words(hl);
        let metas = src.traces(device);
        self.traces
            .retain(|name, _| metas.iter().any(|m| &m.name == name));
        let (mut calls, mut work) = (SCAN_CHUNK, MATCH_WORK);
        let (mut checked, mut total) = (0, 0);
        for m in &metas {
            let n = scan_total(m);
            total += n;
            if hl.is_empty() {
                checked += n;
                continue;
            }
            let p = self.traces.entry(m.name.clone()).or_default();
            if p.checked < n && calls > 0 && work > 0 {
                let from = p.checked;
                let chunk = src.page(device, &m.name, from, calls.min(n - from));
                if chunk.is_empty() {
                    // Tried again in the next frames; smaller than it says
                    // after that: counts as checked.
                    p.empty_reads += 1;
                    if p.empty_reads >= MAX_EMPTY_READS {
                        p.checked = n;
                    }
                } else {
                    p.empty_reads = 0;
                }
                for (i, e) in chunk.iter().enumerate() {
                    if calls == 0 || work == 0 {
                        break;
                    }
                    let index = from + i;
                    let text = call_text(e);
                    calls -= 1;
                    work = work.saturating_sub(text.len().max(1));
                    let except = p
                        .listed
                        .iter()
                        .find(|l| index < l.end)
                        .map_or(&[][..], |l| l.words.as_slice());
                    let hits = hl.word_hits(&text);
                    list.add_hits(
                        HighlightSource::Frida,
                        &clock(e.at_ms),
                        &text,
                        &hits,
                        except,
                        || JumpTarget::TraceCall {
                            trace: m.name.clone(),
                            index,
                        },
                    );
                    p.checked = index + 1;
                }
                let done = p.checked;
                p.listed.retain(|l| l.end > done);
            }
            checked += p.checked.min(n);
        }
        (checked, total)
    }
}

/// The trace view's state (kept while the panel is closed).
#[derive(Debug, Default)]
pub struct TraceView {
    pub selected: Option<TraceKey>,
    /// The filter as typed (plain substring, any case).
    pub filter: String,
    page: usize,
    /// The calls of the page shown.
    rows: Vec<TraceEvent>,
    /// The calls of the whole trace that pass the filter.
    matches: usize,
    fetched: Option<Fetched>,
    fetched_at: f64,
    /// The filtered trace's matches (`None` without a filter).
    scan: Option<Scan>,
    nav: ListNav,
    /// The highlight words the cells and the selected call are marked with.
    hl: Option<Arc<Highlighter>>,
    marks: TextMarks,
    /// A jump's row on its page, selected once the page is read.
    pending_row: Option<usize>,
    /// The row to scroll to in the next pass.
    scroll_to: Option<usize>,
    /// The apps with a workbench session open on this window's device
    /// (set by the app each pass).
    workbench_apps: Vec<String>,
    /// "Open in workbench" clicks, for the app to send.
    jumps: Vec<NativeJump>,
}

/// A value from the trace as one plain, cut line.
pub fn plain(text: &str, max: usize) -> String {
    sanitize_line(&truncate(text, max), false)
}

/// `HH:MM:SS.mmm` of a device time in ms since the epoch, in this
/// computer's time zone.
pub fn clock(at_ms: i64) -> String {
    let unix = at_ms.div_euclid(1000);
    let local = unix + i64::from(aemu_platform::local_offset_secs(unix));
    let t = local.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t / 3600,
        t % 3600 / 60,
        t % 60,
        at_ms.rem_euclid(1000)
    )
}

/// The preset names, as the UI shows them.
pub fn preset_names(presets: &[Preset]) -> String {
    presets
        .iter()
        .map(|p| p.label())
        .collect::<Vec<_>>()
        .join(", ")
}

fn calls(n: u64) -> String {
    if n == 1 {
        "1 call".to_owned()
    } else {
        format!("{n} calls")
    }
}

/// A trace's line in the list: its name and size.
fn trace_label(m: &TraceMeta) -> String {
    format!("{} · {}", plain(&m.name, 80), calls(m.events))
}

/// The arguments of a call on one line.
fn args_line(e: &TraceEvent, max: usize) -> String {
    plain(&e.args.join(", "), max)
}

/// The call as plain text, one field per line (the detail box's text, as
/// [`detail_marks`] gives it).
#[cfg(test)]
pub fn detail_text(e: &TraceEvent) -> String {
    detail_parts(e).0
}

/// [`detail_text`] with the ranges of what the phone sent (the thread, each
/// argument, the return value); the labels, the time, the preset, "none",
/// the API name (from our preset's hook list) and our script's `threw` are
/// the app's.
fn detail_parts(e: &TraceEvent) -> (String, Vec<std::ops::Range<usize>>) {
    let mut text = String::new();
    let mut parts = Vec::new();
    let mut line = |text: &mut String, label: &str, value: &str, device: bool| {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(label);
        if device && !value.is_empty() {
            parts.push(text.len()..text.len() + value.len());
        }
        text.push_str(value);
    };
    line(&mut text, "Time: ", &clock(e.at_ms), false);
    line(&mut text, "Preset: ", e.preset.label(), false);
    line(&mut text, "API: ", &plain(&e.api, DETAIL_CHARS), false);
    if let Some(t) = e.thread {
        line(&mut text, "Thread: ", &t.to_string(), true);
    }
    if e.args.is_empty() {
        line(&mut text, "Arguments: none", "", false);
    }
    for (i, a) in e.args.iter().enumerate() {
        let label = format!("Argument {}: ", i + 1);
        line(&mut text, &label, &plain(a, DETAIL_CHARS), true);
    }
    match &e.ret {
        Some(r) => line(
            &mut text,
            "Return: ",
            &plain(r, DETAIL_CHARS),
            ret_is_phones(r),
        ),
        None => line(&mut text, "Return: none", "", false),
    }
    (text, parts)
}

/// The detail text of `e` and its highlight marks: only what the device
/// recorded is marked, never the labels around it.
pub fn detail_marks(
    e: &TraceEvent,
    hl: &Highlighter,
    marks: &mut TextMarks,
) -> (String, Vec<aemu_core::Mark>) {
    let (text, parts) = detail_parts(e);
    let found = marks.of_parts(hl, &text, &parts);
    (text, found)
}

const COLUMNS: [Col<'static>; 5] = [
    Col::new("Time", 92.0).priority(2),
    Col::new("Preset", 64.0).priority(3),
    Col::new("API", 200.0).priority(1),
    Col::fill("Arguments"),
    Col::new("Return", 110.0).priority(2),
];

impl TraceView {
    /// The calls of the page on screen (as read, before they are made
    /// plain for display).
    #[cfg(test)]
    pub fn rows(&self) -> &[TraceEvent] {
        &self.rows
    }

    /// The apps with a workbench session open on this device; whether
    /// that changed (the window redraws).
    pub fn set_workbench_apps(&mut self, apps: Vec<String>) -> bool {
        let changed = self.workbench_apps != apps;
        self.workbench_apps = apps;
        changed
    }

    /// The "Open in workbench" clicks since the last call.
    pub fn take_jumps(&mut self) -> Vec<NativeJump> {
        std::mem::take(&mut self.jumps)
    }

    /// The selected call.
    pub fn selected_row(&self) -> Option<&TraceEvent> {
        self.nav.selected.and_then(|i| self.rows.get(i))
    }

    /// The highlight words to mark the cells and the selected call with.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.hl = Some(Arc::clone(hl));
    }

    /// Shows call `index` of the device's trace `name` (a jump): the trace,
    /// its page without a filter (which could hide it), the call selected
    /// once the page is read.
    pub fn show_call(&mut self, name: &str, index: usize) {
        self.selected = Some(TraceKey::Device(name.to_owned()));
        self.filter.clear();
        self.scan = None;
        self.page = index / PAGE_ROWS;
        self.pending_row = Some(index % PAGE_ROWS);
    }

    /// The jump's row, once its page is read.
    fn take_pending_row(&mut self) {
        let Some(row) = self.pending_row.take() else {
            return;
        };
        if row < self.rows.len() {
            self.nav.selected = Some(row);
            self.scroll_to = Some(row);
        }
    }

    /// Picks the trace to show: the one chosen if it still exists, else
    /// the device's newest, else the session's first.
    fn keep_selection(&mut self, device: &[TraceMeta], loaded: &[TraceMeta]) {
        let exists = match &self.selected {
            Some(TraceKey::Device(n)) => device.iter().any(|m| &m.name == n),
            Some(TraceKey::Loaded(n)) => loaded.iter().any(|m| &m.name == n),
            None => false,
        };
        if !exists {
            self.selected = device
                .last()
                .map(|m| TraceKey::Device(m.name.clone()))
                .or_else(|| loaded.first().map(|m| TraceKey::Loaded(m.name.clone())));
        }
    }

    fn meta<'a>(&self, device: &'a [TraceMeta], loaded: &'a [TraceMeta]) -> Option<&'a TraceMeta> {
        match self.selected.as_ref()? {
            TraceKey::Device(n) => device.iter().find(|m| &m.name == n),
            TraceKey::Loaded(n) => loaded.iter().find(|m| &m.name == n),
        }
    }

    /// Brings the rows up to date: reads the page again when the trace, the
    /// filter or the page changed, or (at most every [`REFRESH_EVERY`]) when
    /// the trace grew. With a filter, only calls not checked yet are read,
    /// at most [`SCAN_CHUNK`] a frame. Returns when to look again, if a read
    /// is still due.
    fn refresh(
        &mut self,
        source: &dyn TraceSource,
        device: &str,
        meta: &TraceMeta,
        now: f64,
    ) -> Option<f64> {
        let key = self.selected.clone()?;
        let want = Fetched {
            key: key.clone(),
            filter: self.filter.trim().to_owned(),
            page: self.page,
            events: meta.events,
            from_file: meta.from_file.clone(),
        };
        let total = scan_total(meta);
        let checked = self.scan.as_ref().is_none_or(|s| s.scanned >= total);
        if self.fetched.as_ref() == Some(&want) && checked {
            return None;
        }
        let same_view = self
            .fetched
            .as_ref()
            .is_some_and(|f| f.key == want.key && f.filter == want.filter && f.page == want.page);
        let waited = now - self.fetched_at;
        // A trace that grew is read again now and then, not every frame (calls
        // already there but not checked yet are checked a chunk a frame).
        let grew = self
            .fetched
            .as_ref()
            .is_some_and(|f| f.events != want.events);
        if same_view && grew && waited < REFRESH_EVERY {
            return Some(REFRESH_EVERY - waited);
        }
        let read = |from: usize, n: usize| match &key {
            TraceKey::Device(name) => source.page(device, name, from, n),
            TraceKey::Loaded(name) => source.loaded_page(name, from, n),
        };
        let mut again = None;
        if want.filter.is_empty() {
            self.scan = None;
            self.rows = read(self.page * PAGE_ROWS, PAGE_ROWS);
            self.matches = usize::try_from(meta.events).unwrap_or(usize::MAX);
        } else {
            let fresh = self.scan.as_ref().is_none_or(|s| {
                s.key != want.key || s.filter != want.filter || s.from_file != want.from_file
            });
            if fresh {
                self.scan = Some(Scan {
                    key: key.clone(),
                    from_file: want.from_file.clone(),
                    filter: want.filter.clone(),
                    needle: needle(&want.filter),
                    scanned: 0,
                    found: Vec::new(),
                    page: self.page,
                });
                self.rows.clear();
            }
            let scan = self.scan.as_mut()?;
            if scan.page != self.page {
                scan.page = self.page;
                self.rows = page_of(&read, &scan.found, self.page * PAGE_ROWS);
            }
            if scan.scanned < total {
                let from = scan.scanned;
                let chunk = read(from, SCAN_CHUNK.min(total - from));
                let got = chunk.len();
                let first = self.page * PAGE_ROWS;
                for (i, e) in chunk.into_iter().enumerate() {
                    if matches(&e, &scan.needle) {
                        let n = scan.found.len();
                        if n >= first && self.rows.len() < PAGE_ROWS {
                            self.rows.push(e);
                        }
                        scan.found.push(from + i);
                    }
                }
                // A short read: the trace is gone or smaller than it said, so
                // it counts as checked (no read again every frame).
                scan.scanned = if got == 0 { total } else { from + got };
                if scan.scanned < total {
                    again = Some(0.0);
                }
            }
            self.matches = scan.found.len();
        }
        if !same_view {
            self.nav = ListNav::default();
        }
        if self.nav.selected.is_some_and(|i| i >= self.rows.len()) {
            self.nav.selected = None;
        }
        self.fetched = Some(want);
        self.fetched_at = now;
        // A page past the end (the filter narrowed it): back to the last.
        let pages = self.matches.div_ceil(PAGE_ROWS).max(1);
        if self.page >= pages && again.is_none() {
            self.page = pages - 1;
            return Some(0.0);
        }
        again
    }

    /// The view: the trace choice, the filter, the table, the pages and the
    /// selected call. `device` is the window's device.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, source: &dyn TraceSource, now: f64) {
        let device_traces = source.traces(id);
        let loaded = source.loaded();
        self.keep_selection(&device_traces, &loaded);
        let Some(meta) = self.meta(&device_traces, &loaded).cloned() else {
            self.rows.clear();
            self.fetched = None;
            muted(ui, NO_TRACES);
            return;
        };
        self.chooser(ui, id, &device_traces, &loaded, &meta);
        self.meta_line(ui, &meta);
        ui.horizontal(|ui| {
            let hint = "Filter: API, arguments or return value";
            let edit = TextEdit::singleline(&mut self.filter)
                .hint_text(hint)
                .char_limit(FILTER_CHARS)
                .desired_width(ui.available_width().min(360.0));
            if ui.add(edit).changed() {
                self.page = 0;
            }
        });
        if let Some(after) = self.refresh(source, id, &meta, now) {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs_f64(after));
        }
        self.take_pending_row();
        // The pager above the table and the selected call below it, both in
        // the view's own height: the table takes what is left.
        self.pager(ui, &meta);
        let selected = self.selected_row().cloned();
        let link = selected
            .as_ref()
            .and_then(|e| workbench_jump(e, &meta.package, &self.workbench_apps));
        let rest = ui.available_height();
        let detail = selected
            .as_ref()
            .map_or(0.0, |_| (rest * 0.4).clamp(DETAIL_MIN, DETAIL_HEIGHT));
        // The detail box's frame and the space above it, and a JNI row's
        // link with its reason.
        let framing = if selected.is_some() { 24.0 } else { 0.0 };
        let link_height = if link.is_some() { 48.0 } else { 0.0 };
        self.table(
            ui,
            id,
            (rest - detail - framing - link_height).max(TABLE_MIN),
        );
        if let Some(link) = link {
            self.link_ui(ui, link);
        }
        if let Some(e) = selected {
            ui.add_space(4.0);
            let hl = self
                .hl
                .clone()
                .unwrap_or_else(|| Arc::new(Highlighter::empty()));
            let (text, marks) = detail_marks(&e, &hl, &mut self.marks);
            crate::dialogs::text_box_marked(ui, &text, "frida-trace-detail", detail, (&hl, &marks));
        }
    }

    /// A JNI row's "Open in workbench", off with its reason as text when
    /// the app has no workbench session open.
    fn link_ui(&mut self, ui: &mut Ui, link: Result<NativeJump, &'static str>) {
        ui.add_space(4.0);
        let clicked = ui
            .add_enabled(link.is_ok(), egui::Button::new(OPEN_IN_WORKBENCH))
            .clicked();
        match link {
            Ok(jump) if clicked => {
                self.jumps.push(jump);
                // The main window hands it to the workbench window.
                ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
            }
            Ok(_) => {}
            Err(why) => muted(ui, why),
        }
    }

    /// The list of traces: this device's, newest first, then the open
    /// session's under "From <file>".
    fn chooser(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: &[TraceMeta],
        loaded: &[TraceMeta],
        meta: &TraceMeta,
    ) {
        let mut chosen = None;
        ComboBox::from_id_salt(("frida-trace-choice", id))
            .selected_text(trace_label(meta))
            .width(ui.available_width().min(360.0))
            .show_ui(ui, |ui| {
                for m in device.iter().rev() {
                    let key = TraceKey::Device(m.name.clone());
                    if ui
                        .selectable_label(self.selected.as_ref() == Some(&key), trace_label(m))
                        .clicked()
                    {
                        chosen = Some(key);
                    }
                }
                let mut group: Option<&str> = None;
                for m in loaded {
                    let file = m.from_file.as_deref().unwrap_or("a saved session");
                    if group != Some(file) {
                        if group.is_some() || !device.is_empty() {
                            ui.separator();
                        }
                        ui.label(RichText::new(from_file(file)).strong());
                        group = Some(file);
                    }
                    let key = TraceKey::Loaded(m.name.clone());
                    if ui
                        .selectable_label(self.selected.as_ref() == Some(&key), trace_label(m))
                        .clicked()
                    {
                        chosen = Some(key);
                    }
                }
            });
        if let Some(key) = chosen {
            self.selected = Some(key);
            self.page = 0;
        }
    }

    /// What the chosen trace is: its app and presets, its size, and for a
    /// loaded one the file it came from.
    fn meta_line(&self, ui: &mut Ui, m: &TraceMeta) {
        let mut text = format!(
            "{} · {} · {}",
            plain(&m.package, 120),
            preset_names(&m.presets),
            calls(m.events)
        );
        if m.dropped > 0 {
            text.push_str(&format!(" · {} not kept", m.dropped));
        }
        muted(ui, text);
        if let Some(file) = &m.from_file {
            let mut line = format!("{} (read-only)", from_file(file));
            if let Some(origin) = &m.origin {
                line.push_str(&format!(", saved from {}", plain(origin, 120)));
            }
            ui.add(Label::new(RichText::new(line).strong()).truncate());
        }
    }

    fn table(&mut self, ui: &mut Ui, id: &str, height: f32) {
        let fit = table::fit(ui, &COLUMNS);
        let spec = Spec {
            id: Id::unique(("frida-trace-table", id)),
            columns: &COLUMNS,
            fit: &fit,
            sort: None,
            rows: self.rows.len(),
            keyboard: false,
            scroll_top: false,
            scroll_bottom: false,
            scroll_row: self.scroll_to.take(),
        };
        let rows = &self.rows;
        let hl = self
            .hl
            .clone()
            .unwrap_or_else(|| Arc::new(Highlighter::empty()));
        let marks = &mut self.marks;
        let mut nav = std::mem::take(&mut self.nav);
        let out = ui
            .allocate_ui(vec2(ui.available_width(), height), |ui| {
                table::show_with_hover(
                    ui,
                    &spec,
                    &mut nav,
                    |ui, row, col| {
                        let Some(e) = rows.get(row) else {
                            return;
                        };
                        let text = match col {
                            0 => clock(e.at_ms),
                            1 => e.preset.label().to_owned(),
                            2 => plain(&e.api, CELL_CHARS),
                            3 => args_line(e, CELL_CHARS),
                            _ => e
                                .ret
                                .as_deref()
                                .map(|r| plain(r, CELL_CHARS))
                                .unwrap_or_default(),
                        };
                        // The arguments and return value carry the
                        // highlight words (matched once per text); the API
                        // name (our hook list) and our `threw` never do.
                        let phones = col == 3 || (col == 4 && ret_is_phones(&text));
                        if phones {
                            ui.add(Label::new(marks.text(ui, &hl, &text, true)).truncate());
                        } else {
                            ui.add(Label::new(mono(text)).truncate());
                        }
                    },
                    |row, col| {
                        let e = rows.get(row)?;
                        match col {
                            2 => Some(plain(&e.api, 1000)),
                            3 if !e.args.is_empty() => Some(args_line(e, 2000)),
                            4 => e.ret.as_deref().map(|r| plain(r, 2000)),
                            _ => None,
                        }
                    },
                )
            })
            .inner;
        if let Some((row, _)) = out.clicked {
            nav.selected = Some(row);
        }
        // The device screen keeps the keyboard.
        nav.release();
        self.nav = nav;
    }

    /// Which calls show, and the way to the other pages.
    fn pager(&mut self, ui: &mut Ui, meta: &TraceMeta) {
        let total = self.matches;
        let filtered = !self.filter.trim().is_empty();
        let checking = self
            .scan
            .as_ref()
            .map(|s| s.scanned)
            .filter(|scanned| *scanned < scan_total(meta));
        ui.horizontal(|ui| {
            let text = if let Some(scanned) = checking {
                format!(
                    "Filtering… {scanned} of {} calls checked, {total} match so far",
                    meta.events
                )
            } else if total == 0 {
                if filtered {
                    "No calls match the filter".to_owned()
                } else {
                    "No calls yet".to_owned()
                }
            } else {
                let first = self.page * PAGE_ROWS + 1;
                let last = (first + self.rows.len()).saturating_sub(1).max(first);
                let what = if filtered { "matching calls" } else { "calls" };
                format!("{first}–{last} of {total} {what}")
            };
            muted(ui, text);
            if total > PAGE_ROWS {
                let pages = total.div_ceil(PAGE_ROWS);
                if ui
                    .add_enabled(self.page > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    self.page -= 1;
                }
                if ui
                    .add_enabled(self.page + 1 < pages, egui::Button::new("Next"))
                    .clicked()
                {
                    self.page += 1;
                }
            }
        });
    }
}

/// The calls of one page of a filtered trace: the matches from the
/// `first`th on, read in chunks between the first and the last of them
/// (only when the page changes).
fn page_of(
    read: &dyn Fn(usize, usize) -> Vec<TraceEvent>,
    found: &[usize],
    first: usize,
) -> Vec<TraceEvent> {
    let wanted = found.get(first..).unwrap_or_default();
    let wanted = wanted.get(..PAGE_ROWS).unwrap_or(wanted);
    let (Some(&low), Some(&high)) = (wanted.first(), wanted.last()) else {
        return Vec::new();
    };
    let mut rows = Vec::with_capacity(wanted.len());
    let mut next = wanted.iter().copied().peekable();
    let mut from = low;
    while from <= high {
        let chunk = read(from, SCAN_CHUNK.min(high + 1 - from));
        let got = chunk.len();
        for (i, e) in chunk.into_iter().enumerate() {
            if next.peek() == Some(&(from + i)) {
                rows.push(e);
                next.next();
            }
        }
        if got == 0 {
            break;
        }
        from += got;
    }
    rows
}

/// The calls of a trace a filter checks (its count, within the store's cap).
fn scan_total(meta: &TraceMeta) -> usize {
    usize::try_from(meta.events)
        .unwrap_or(usize::MAX)
        .min(aemu_core::MAX_TRACE_EVENTS)
}

/// A filter as [`matches`] wants it: lowercased once.
fn needle(filter: &str) -> Vec<char> {
    filter.to_lowercase().chars().collect()
}

/// Whether `hay` contains `needle` (lowercased) in any case, without
/// allocating.
fn contains_folded(hay: &str, needle: &[char]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut rest = hay.chars();
    loop {
        let mut folded = rest.clone().flat_map(char::to_lowercase);
        if needle.iter().all(|n| folded.next() == Some(*n)) {
            return true;
        }
        if rest.next().is_none() {
            return false;
        }
    }
}

/// Whether a call passes the filter (as `aemu_core::trace_query` decides,
/// with the filter lowercased once): its API, an argument or its return
/// value contains it, in any case.
fn matches(e: &TraceEvent, needle: &[char]) -> bool {
    contains_folded(&e.api, needle)
        || e.args.iter().any(|a| contains_folded(a, needle))
        || e.ret.as_deref().is_some_and(|r| contains_folded(r, needle))
}

/// "From <file>" for a session's traces.
pub fn from_file(file: &str) -> String {
    format!("From {}", plain(file, 120))
}

/// Where a custom script run's kept output comes from (the core's
/// [`aemu_core::OutputProbe`]; a fake in tests).
pub trait OutputSource {
    /// Run `run`'s kept output on `device`, oldest first.
    fn run_output(&self, device: &str, run: RunId) -> Vec<OutputLine>;
}

impl OutputSource for aemu_core::OutputProbe {
    fn run_output(&self, device: &str, run: RunId) -> Vec<OutputLine> {
        aemu_core::OutputProbe::run_output(self, device, run)
    }
}

/// The output source a window shares with the core (its `Debug` names it
/// only).
#[derive(Clone)]
pub struct SharedOutput(pub Arc<dyn OutputSource + Send + Sync>);

impl std::fmt::Debug for SharedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedOutput")
    }
}

/// The Output panel's labels.
pub const OUTPUT_COPY_LABEL: &str = "Copy all";
pub const SAVE_OUTPUT_LABEL: &str = "Save as text…";
pub const OUTPUT_CLOSE_LABEL: &str = "Back to traces";
/// No output yet.
pub const NO_OUTPUT: &str = "No output yet. What the script prints with console.log or send \
     shows here.";
/// Most characters of one output line shown (the core keeps at most 4 KiB).
const OUTPUT_CHARS: usize = 4096;

/// A custom script run's Output panel, in the trace view's place: the run's
/// kept lines, read from the core once when opened and then added to from
/// each `RunUpdate::Output` batch (at most [`MAX_OUTPUT_LINES`]), a filter
/// over their text, Copy all and Save as text…. The lines came from the
/// app: plain text only, cut, never markup; only their text (never the
/// time or kind, which are ours) is marked with the highlight words. The
/// lines and the filter are never saved with the window, and `Debug` shows
/// counts only.
#[derive(Default)]
pub struct OutputView {
    /// The run shown (`None`: the trace view is shown).
    pub run: Option<RunId>,
    title: String,
    lines: VecDeque<OutputLine>,
    /// The run's kept lines were read once since it was opened.
    pulled: bool,
    /// The time of the last line that read gave, until a batch brings a
    /// later one: a batch still queued when the lines were read holds
    /// lines the read had already, and those are dropped.
    pulled_through: Option<i64>,
    /// The filter as typed (a plain substring, any case).
    pub filter: String,
    hl: Option<Arc<Highlighter>>,
    marks: TextMarks,
}

impl std::fmt::Debug for OutputView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputView")
            .field("run", &self.run)
            .field("lines", &self.lines.len())
            .field("filter_len", &self.filter.len())
            .finish()
    }
}

impl OutputView {
    /// Shows run `run`'s output under `title` (our words and plain names).
    pub fn open(&mut self, run: RunId, title: String) {
        if self.run != Some(run) {
            self.lines.clear();
            self.pulled = false;
            self.pulled_through = None;
        }
        self.run = Some(run);
        self.title = title;
    }

    /// Back to the trace view; the lines are dropped (the core keeps them).
    pub fn close(&mut self) {
        self.run = None;
        self.lines.clear();
        self.pulled = false;
        self.pulled_through = None;
    }

    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.hl = Some(Arc::clone(hl));
    }

    /// A batch of run `run`'s output: kept when its panel is open and its
    /// earlier lines were read.
    pub fn on_output(&mut self, run: RunId, batch: &[OutputLine]) {
        if self.run != Some(run) || !self.pulled {
            return;
        }
        for line in batch {
            if let Some(through) = self.pulled_through {
                if line.at_ms < through || (line.at_ms == through && self.has_last(line)) {
                    continue;
                }
                if line.at_ms > through {
                    self.pulled_through = None;
                }
            }
            if self.lines.len() >= MAX_OUTPUT_LINES {
                self.lines.pop_front();
            }
            self.lines.push_back(line.clone());
        }
    }

    /// Whether `line` is among the kept lines of its millisecond at the end
    /// (the read's last lines).
    fn has_last(&self, line: &OutputLine) -> bool {
        self.lines
            .iter()
            .rev()
            .take_while(|l| l.at_ms == line.at_ms)
            .any(|l| l == line)
    }

    /// The lines that pass the filter, as "Copy all" copies them.
    pub fn copy_text(&self) -> String {
        let lines: Vec<OutputLine> = self.lines.iter().cloned().collect();
        output_text(&lines, &self.filter)
    }

    /// The panel. `device`: the window's device; `source`: where the kept
    /// lines are read from when it opens.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        device: &str,
        source: Option<&dyn OutputSource>,
        pick: &mut Option<Pick>,
    ) {
        let Some(run) = self.run else {
            return;
        };
        if !self.pulled {
            self.pulled = true;
            let got = source
                .map(|s| s.run_output(device, run))
                .unwrap_or_default();
            let skip = got.len().saturating_sub(MAX_OUTPUT_LINES);
            self.lines = got.into_iter().skip(skip).collect();
            self.pulled_through = self.lines.back().map(|l| l.at_ms);
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&self.title).strong());
            muted(ui, format!("{} lines", self.lines.len()));
        });
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .hint_text("Filter the output")
                    .char_limit(FILTER_CHARS)
                    .desired_width(ui.available_width().min(260.0)),
            );
            if ui.button(OUTPUT_COPY_LABEL).clicked() {
                ui.ctx().copy_text(self.copy_text());
            }
            if ui.button(SAVE_OUTPUT_LABEL).clicked() {
                *pick = Some(Pick::SaveFridaOutput {
                    run,
                    filter: OutputFilter(self.filter.clone()),
                });
            }
            if ui.button(OUTPUT_CLOSE_LABEL).clicked() {
                self.close();
            }
        });
        muted(
            ui,
            "Copy all and Save as text take the lines the filter keeps. Output is never saved \
             with a session or workspace.",
        );
        let shown: Vec<usize> = self
            .lines
            .iter()
            .enumerate()
            .filter(|(_, l)| output_matches(l, &self.filter))
            .map(|(i, _)| i)
            .collect();
        if self.lines.is_empty() {
            muted(ui, NO_OUTPUT);
            return;
        }
        if shown.is_empty() {
            muted(ui, "No line holds the filter's text.");
            return;
        }
        let hl = self
            .hl
            .clone()
            .unwrap_or_else(|| Arc::new(Highlighter::empty()));
        let row = ui.text_style_height(&egui::TextStyle::Monospace) + 2.0;
        ScrollArea::both()
            .id_salt(("frida-output", device))
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(ui, row, shown.len(), |ui, range| {
                for i in range {
                    let Some(line) = shown.get(i).and_then(|&n| self.lines.get(n)) else {
                        continue;
                    };
                    let (text, part) = output_row(line);
                    let marks = self.marks.of_parts(&hl, &text, &[part]);
                    let label = super::marks::marked_text(ui, &text, &marks, &hl, true);
                    ui.add(Label::new(label).extend());
                }
            });
    }
}

/// One output row: the time and kind (ours), then the line's text made
/// plain and cut, with the byte range of the text (the phone's part).
fn output_row(line: &OutputLine) -> (String, std::ops::Range<usize>) {
    let mut text = format!(
        "{}  {:<5}  ",
        output_clock(line.at_ms),
        output_kind_word(line.kind)
    );
    let start = text.len();
    text.push_str(&plain(&line.text, OUTPUT_CHARS));
    let end = text.len();
    (text, start..end)
}

#[cfg(test)]
pub mod testing {
    //! A trace source in memory, for the tab's tests.

    use super::TraceSource;
    use aemu_core::{TraceEvent, TraceMeta};
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct FakeTraces {
        /// `(meta, calls)` of the device's traces.
        pub device: Mutex<Vec<(TraceMeta, Vec<TraceEvent>)>>,
        pub loaded: Mutex<Vec<(TraceMeta, Vec<TraceEvent>)>>,
        /// Every page read: where it began and how many calls it gave.
        pub reads: Mutex<Vec<(usize, usize)>>,
    }

    fn page(
        list: &[(TraceMeta, Vec<TraceEvent>)],
        name: &str,
        from: usize,
        n: usize,
    ) -> Vec<TraceEvent> {
        list.iter()
            .find(|(m, _)| m.name == name)
            .map(|(_, e)| e.iter().skip(from).take(n).cloned().collect())
            .unwrap_or_default()
    }

    impl TraceSource for FakeTraces {
        fn traces(&self, device: &str) -> Vec<TraceMeta> {
            self.device
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, _)| m.device == device)
                .map(|(m, _)| m.clone())
                .collect()
        }
        fn page(&self, _device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
            let got = page(&self.device.lock().unwrap(), name, from, n);
            self.reads.lock().unwrap().push((from, got.len()));
            got
        }
        fn loaded(&self) -> Vec<TraceMeta> {
            self.loaded
                .lock()
                .unwrap()
                .iter()
                .map(|(m, _)| m.clone())
                .collect()
        }
        fn loaded_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
            let got = page(&self.loaded.lock().unwrap(), name, from, n);
            self.reads.lock().unwrap().push((from, got.len()));
            got
        }
    }

    pub fn meta(device: &str, name: &str, events: usize, from_file: Option<&str>) -> TraceMeta {
        TraceMeta {
            name: name.into(),
            device: device.into(),
            package: "com.example.app".into(),
            presets: vec![aemu_core::Preset::Crypto, aemu_core::Preset::Network],
            started: aemu_core::OffsetDateTime::UNIX_EPOCH,
            events: events as u64,
            dropped: 0,
            from_file: from_file.map(str::to_owned),
            origin: None,
        }
    }

    pub fn call(api: &str, args: &[&str], ret: Option<&str>) -> TraceEvent {
        TraceEvent {
            at_ms: 1_797_494_887_123,
            preset: aemu_core::Preset::Network,
            api: api.into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            ret: ret.map(str::to_owned),
            thread: Some(7),
        }
    }

    /// A run output source in memory: every run has `lines`; `pulls`
    /// counts the reads.
    #[derive(Default)]
    pub struct FakeOutput {
        pub lines: Mutex<Vec<aemu_core::OutputLine>>,
        pub pulls: Mutex<usize>,
    }

    impl super::OutputSource for FakeOutput {
        fn run_output(&self, _device: &str, _run: aemu_core::RunId) -> Vec<aemu_core::OutputLine> {
            *self.pulls.lock().unwrap() += 1;
            self.lines.lock().unwrap().clone()
        }
    }

    impl FakeTraces {
        pub fn with_device(name: &str, calls: Vec<TraceEvent>) -> FakeTraces {
            let f = FakeTraces::default();
            f.device
                .lock()
                .unwrap()
                .push((meta("d", name, calls.len(), None), calls));
            f
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::testing as input;
    use super::testing::*;
    use super::*;

    fn texts(output: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    fn pass(
        ctx: &egui::Context,
        v: &mut TraceView,
        src: &FakeTraces,
        events: Vec<egui::Event>,
        now: f64,
    ) -> Vec<(String, egui::Rect)> {
        let mut output = ctx.run_ui(input::input((900.0, 900.0), events), |ui| {
            v.ui(ui, "d", src, now);
        });
        output.textures_delta.clear();
        texts(&output)
    }

    fn click(
        ctx: &egui::Context,
        v: &mut TraceView,
        src: &FakeTraces,
        label: &str,
        now: f64,
    ) -> Vec<(String, egui::Rect)> {
        let shown = pass(ctx, v, src, vec![], now);
        let at = shown
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {shown:?}"))
            .1
            .center();
        let [down, up] = input::click_at(at);
        pass(ctx, v, src, down, now);
        pass(ctx, v, src, up, now);
        pass(ctx, v, src, vec![], now)
    }

    #[test]
    fn trace_table_values_are_sanitized() {
        let src = FakeTraces::with_device(
            "t1",
            vec![call(
                "javax.crypto.Cipher.init\u{1b}[2J",
                &["key\u{202e}gpj.exe", "\u{0}nul", "<b>bold</b>"],
                Some("ret\u{1b}]8;;x"),
            )],
        );
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        let all: Vec<&str> = shown.iter().map(|(t, _)| t.as_str()).collect();
        assert!(
            all.iter()
                .any(|t| t.contains("javax.crypto.Cipher.init␛[2J")),
            "{all:?}"
        );
        // Markup stays text.
        assert!(all.iter().any(|t| t.contains("<b>bold</b>")), "{all:?}");
        for t in &all {
            assert!(
                !t.contains('\u{1b}') && !t.contains('\u{202e}') && !t.contains('\u{0}'),
                "{t:?}"
            );
        }
        // The selected call's text is plain too.
        let api = "javax.crypto.Cipher.init␛[2J";
        let shown = click(&ctx, &mut v, &src, api, 1.0);
        assert!(v.selected_row().is_some());
        let detail = detail_text(v.selected_row().unwrap());
        assert!(detail.contains("Argument 1: keygpj.exe"), "{detail}");
        assert!(detail.contains("Return: ret␛]8;;x"), "{detail}");
        assert!(shown.iter().any(|(t, _)| t == &detail), "{shown:?}");
        for (t, _) in &shown {
            assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'), "{t:?}");
        }
    }

    #[test]
    fn trace_filter_matches_args() {
        let src = FakeTraces::with_device(
            "t1",
            vec![
                call("okhttp3.Call.execute", &["https://api.test/LOGIN"], None),
                call("java.io.File.<init>", &["/data/x"], None),
                call(
                    "android.content.Intent.<init>",
                    &["login-activity"],
                    Some("ok"),
                ),
            ],
        );
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(v.rows().len(), 3);
        v.filter = "login".into();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        let apis: Vec<&str> = v.rows().iter().map(|e| e.api.as_str()).collect();
        assert_eq!(
            apis,
            ["okhttp3.Call.execute", "android.content.Intent.<init>"]
        );
        assert!(
            shown.iter().any(|(t, _)| t == "1–2 of 2 matching calls"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|(t, _)| t == "java.io.File.<init>"));
        // The return value counts too; no match says so.
        v.filter = "OK".into();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        let apis: Vec<&str> = v.rows().iter().map(|e| e.api.as_str()).collect();
        assert_eq!(
            apis,
            ["okhttp3.Call.execute", "android.content.Intent.<init>"]
        );
        v.filter = "nothing-like-this".into();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert!(v.rows().is_empty());
        assert!(shown.iter().any(|(t, _)| t == "No calls match the filter"));
    }

    #[test]
    fn loaded_traces_show_under_from_file() {
        let src = FakeTraces::default();
        src.loaded.lock().unwrap().push((
            meta(
                "Other_Phone",
                "com-lab-network-20261217-101010",
                1,
                Some("lab.aemutraffic"),
            ),
            vec![call("okhttp3.Call.execute", &["https://lab.test/"], None)],
        ));
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        // Whatever device the file names, its traces show here.
        pass(&ctx, &mut v, &src, vec![], 1.0);
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(
            v.selected,
            Some(TraceKey::Loaded("com-lab-network-20261217-101010".into()))
        );
        assert!(
            shown
                .iter()
                .any(|(t, _)| t == "From lab.aemutraffic (read-only)"),
            "{shown:?}"
        );
        assert_eq!(v.rows().len(), 1);
        // With a trace of the device too, the list groups them: the
        // device's first, the session's under "From <file>".
        src.device
            .lock()
            .unwrap()
            .push((meta("d", "com-app-crypto-20261217-090000", 0, None), vec![]));
        let label = "com-lab-network-20261217-101010 · 1 call";
        let shown = click(&ctx, &mut v, &src, label, 1.0);
        let at = |text: &str| {
            shown
                .iter()
                .find(|(t, _)| t == text)
                .unwrap_or_else(|| panic!("{text} in {shown:?}"))
                .1
                .center()
                .y
        };
        let heading = at("From lab.aemutraffic");
        assert!(at("com-app-crypto-20261217-090000 · 0 calls") < heading);
        // (The closed list shows the chosen one; the open one lists it again.)
        assert!(
            shown
                .iter()
                .filter(|(t, _)| t == label)
                .any(|(_, r)| r.center().y > heading),
            "{shown:?}"
        );
        // Close session: the loaded traces go, and the device's shows.
        src.loaded.lock().unwrap().clear();
        let ctx = egui::Context::default();
        let shown = pass(&ctx, &mut v, &src, vec![], 2.0);
        assert_eq!(
            v.selected,
            Some(TraceKey::Device("com-app-crypto-20261217-090000".into()))
        );
        assert!(
            !shown.iter().any(|(t, _)| t.starts_with("From ")),
            "{shown:?}"
        );
    }

    #[test]
    fn pages_hold_500_calls_and_a_growing_trace_is_read_again() {
        let calls: Vec<TraceEvent> = (0..1200)
            .map(|i| call(&format!("a.B.m{i}"), &[], None))
            .collect();
        let src = FakeTraces::with_device("t1", calls);
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(v.rows().len(), PAGE_ROWS);
        assert!(
            shown.iter().any(|(t, _)| t == "1–500 of 1200 calls"),
            "{shown:?}"
        );
        let shown = click(&ctx, &mut v, &src, "Next", 1.0);
        assert_eq!(v.rows().first().map(|e| e.api.as_str()), Some("a.B.m500"));
        assert!(
            shown.iter().any(|(t, _)| t == "501–1000 of 1200 calls"),
            "{shown:?}"
        );
        // More calls arrive: read again, but not more often than allowed.
        {
            let mut d = src.device.lock().unwrap();
            d[0].1.push(call("a.B.new", &[], None));
            d[0].0.events += 1;
        }
        let shown = pass(&ctx, &mut v, &src, vec![], 1.1);
        assert!(shown.iter().any(|(t, _)| t == "501–1000 of 1200 calls"));
        let shown = pass(&ctx, &mut v, &src, vec![], 1.5);
        assert!(
            shown.iter().any(|(t, _)| t == "501–1000 of 1201 calls"),
            "{shown:?}"
        );
    }

    /// `n` calls; every `every`th has "Login" in its argument.
    fn calls_with_login(n: usize, every: usize) -> Vec<TraceEvent> {
        (0..n)
            .map(|i| {
                let arg = if i % every == 0 { "user=Login" } else { "x" };
                call(&format!("a.B.m{i}"), &[arg], None)
            })
            .collect()
    }

    fn calls_read(src: &FakeTraces) -> usize {
        src.reads.lock().unwrap().iter().map(|r| r.1).sum()
    }

    #[test]
    fn filter_scans_only_new_events_while_running() {
        let src = FakeTraces::with_device("t1", calls_with_login(3000, 2));
        let ctx = egui::Context::default();
        let mut v = TraceView {
            filter: "login".into(),
            ..TraceView::default()
        };
        for _ in 0..4 {
            pass(&ctx, &mut v, &src, vec![], 1.0);
        }
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert!(
            shown
                .iter()
                .any(|(t, _)| t == "1–500 of 1500 matching calls"),
            "{shown:?}"
        );
        // The run records 10 more calls: only those are read and checked.
        src.reads.lock().unwrap().clear();
        {
            let mut d = src.device.lock().unwrap();
            for i in 0..10 {
                d[0].1.push(call(&format!("a.B.new{i}"), &["LOGIN"], None));
            }
            d[0].0.events += 10;
        }
        let shown = pass(&ctx, &mut v, &src, vec![], 1.5);
        let reads = src.reads.lock().unwrap().clone();
        assert!(
            !reads.is_empty() && reads.iter().all(|(from, _)| *from >= 3000),
            "{reads:?}"
        );
        assert_eq!(calls_read(&src), 10, "{reads:?}");
        assert!(
            shown
                .iter()
                .any(|(t, _)| t == "1–500 of 1510 matching calls"),
            "{shown:?}"
        );
        // The rows on screen are still page one's.
        assert_eq!(v.rows().len(), PAGE_ROWS);
        assert_eq!(v.rows().first().map(|e| e.api.as_str()), Some("a.B.m0"));
    }

    #[test]
    fn filter_change_rescans_once() {
        let src = FakeTraces::with_device("t1", calls_with_login(5000, 10));
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        src.reads.lock().unwrap().clear();
        // A new filter: the trace is checked over a few frames, and says so.
        v.filter = "login".into();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert!(
            shown.iter().any(|(t, _)| t.starts_with("Filtering…")),
            "{shown:?}"
        );
        for _ in 0..5 {
            pass(&ctx, &mut v, &src, vec![], 1.0);
        }
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(calls_read(&src), 5000);
        assert!(
            shown
                .iter()
                .any(|(t, _)| t == "1–500 of 500 matching calls"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|(t, _)| t.starts_with("Filtering…")));
        // Nothing changed: nothing is read again.
        src.reads.lock().unwrap().clear();
        for now in [2.0, 3.0, 4.0] {
            pass(&ctx, &mut v, &src, vec![], now);
        }
        assert!(src.reads.lock().unwrap().is_empty());
        // Another filter: one more scan, once.
        v.filter = "m4999".into();
        for _ in 0..6 {
            pass(&ctx, &mut v, &src, vec![], 5.0);
        }
        assert_eq!(calls_read(&src), 5000);
        assert_eq!(v.rows().len(), 1);
    }

    /// Adds `n` calls to the trace (every third has "LOGIN").
    fn grow(src: &FakeTraces, n: usize) {
        let mut d = src.device.lock().unwrap();
        let at = d[0].1.len();
        for i in at..at + n {
            let arg = if i % 3 == 0 { "LOGIN" } else { "x" };
            d[0].1.push(call(&format!("a.B.n{i}"), &[arg], None));
        }
        d[0].0.events += n as u64;
    }

    /// The calls of the trace the core's filter keeps.
    fn core_count(src: &FakeTraces, filter: &str) -> usize {
        let d = src.device.lock().unwrap();
        d[0].1
            .iter()
            .filter(|e| aemu_core::trace_query(e, filter))
            .count()
    }

    #[test]
    fn burst_over_a_chunk_is_fully_scanned() {
        let src = FakeTraces::with_device("t1", calls_with_login(100, 2));
        let ctx = egui::Context::default();
        let mut v = TraceView {
            filter: "login".into(),
            ..TraceView::default()
        };
        pass(&ctx, &mut v, &src, vec![], 1.0);
        pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(v.matches, 50);
        // 5000 calls at once, then nothing more: the scan goes on until
        // every one was checked, a chunk a frame.
        grow(&src, 5000);
        for _ in 0..10 {
            pass(&ctx, &mut v, &src, vec![], 2.0);
        }
        let shown = pass(&ctx, &mut v, &src, vec![], 2.0);
        let want = core_count(&src, "login");
        assert_eq!(v.matches, want);
        assert!(
            shown
                .iter()
                .any(|(t, _)| *t == format!("1–500 of {want} matching calls")),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|(t, _)| t.starts_with("Filtering…")));
    }

    #[test]
    fn scan_completes_after_the_trace_ends() {
        let src = FakeTraces::with_device("t1", calls_with_login(100, 2));
        let ctx = egui::Context::default();
        let mut v = TraceView {
            filter: "login".into(),
            ..TraceView::default()
        };
        pass(&ctx, &mut v, &src, vec![], 1.0);
        // The run's last bursts, then it ends: the trace stops growing.
        grow(&src, 2500);
        let shown = pass(&ctx, &mut v, &src, vec![], 1.5);
        assert!(
            shown.iter().any(|(t, _)| t.starts_with("Filtering…")),
            "{shown:?}"
        );
        grow(&src, 2100);
        let mut now = 2.0;
        for _ in 0..10 {
            pass(&ctx, &mut v, &src, vec![], now);
            now += 0.1;
        }
        assert_eq!(v.matches, core_count(&src, "login"));
        // Done: nothing is read again.
        src.reads.lock().unwrap().clear();
        let shown = pass(&ctx, &mut v, &src, vec![], now + 1.0);
        assert!(src.reads.lock().unwrap().is_empty());
        assert!(!shown.iter().any(|(t, _)| t.starts_with("Filtering…")));
    }

    #[test]
    fn folded_search_agrees_with_the_core_filter() {
        let e = call("Okhttp3.Call", &["ÅSA=Ü", "x"], Some("RET"));
        for text in ["okhttp", "åsa=ü", "ret", "CALL", "nope", "x", "a=ü"] {
            assert_eq!(
                matches(&e, &needle(text)),
                aemu_core::trace_query(&e, text),
                "{text}"
            );
        }
    }

    fn words(patterns: &[&str], generation: u64) -> Highlighter {
        let words: Vec<aemu_core::HighlightWord> = patterns
            .iter()
            .map(|p| aemu_core::HighlightWord {
                pattern: (*p).to_owned(),
                regex: false,
                match_case: false,
                color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Yellow),
                on: true,
                session_only: false,
            })
            .collect();
        Highlighter::compile(&words, generation).0
    }

    fn listed(list: &MatchList, hl: &Highlighter, word: usize) -> Vec<usize> {
        let key = hl.keys()[word];
        list.bucket(key, HighlightSource::Frida)
            .map(|b| {
                b.entries
                    .iter()
                    .filter_map(|e| match &e.target {
                        JumpTarget::TraceCall { index, .. } => Some(*index),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn trace_matcher_resumes_in_chunks() {
        let calls = (0..5_000)
            .map(|i| {
                // The word is in an argument: the API name is ours.
                let word = if i % 1000 == 0 { "a needle" } else { "x" };
                call("a.B.c", &[&format!("arg{i}"), word], Some("ok"))
            })
            .collect();
        let src = FakeTraces::with_device("t1", calls);
        let hl = words(&["needle"], 1);
        let mut m = TraceMatcher::default();
        let mut list = MatchList::default();
        assert_eq!(m.step(&src, "d", &hl, &mut list), (2_000, 5_000));
        assert_eq!(listed(&list, &hl, 0), [0, 1_000]);
        assert_eq!(m.step(&src, "d", &hl, &mut list), (4_000, 5_000));
        assert_eq!(m.step(&src, "d", &hl, &mut list), (5_000, 5_000));
        assert_eq!(listed(&list, &hl, 0), [0, 1_000, 2_000, 3_000, 4_000]);
        // Done: nothing is read again until the trace grows.
        src.reads.lock().unwrap().clear();
        assert_eq!(m.step(&src, "d", &hl, &mut list), (5_000, 5_000));
        assert!(src.reads.lock().unwrap().is_empty());
        // A colour change matches nothing again.
        let again = words(&["needle"], 2);
        assert_eq!(m.step(&src, "d", &again, &mut list), (5_000, 5_000));
        assert!(src.reads.lock().unwrap().is_empty());
        // A word added: every call is matched again, the old word's calls
        // aren't listed twice.
        let more = words(&["needle", "arg4999"], 3);
        m.set_words(&more);
        while m.step(&src, "d", &more, &mut list).0 < 5_000 {}
        assert_eq!(listed(&list, &more, 0), [0, 1_000, 2_000, 3_000, 4_000]);
        assert_eq!(listed(&list, &more, 1), [4_999]);
        // Long calls end a frame's chunk sooner (the bytes matched count).
        let long = "x".repeat(DETAIL_CHARS);
        let l = long.as_str();
        let calls = (0..2_000).map(|_| call("a.B.c", &[l; 4], None)).collect();
        let src = FakeTraces::with_device("t2", calls);
        let mut m = TraceMatcher::default();
        let (checked, total) = m.step(&src, "d", &hl, &mut MatchList::default());
        assert_eq!(total, 2_000);
        assert!(checked < 2_000 && checked > 0, "{checked}");
    }

    #[test]
    fn trace_matcher_retries_an_empty_read() {
        let calls: Vec<TraceEvent> = (0..10).map(|_| call("a.B.x", &["needle"], None)).collect();
        let src = FakeTraces::with_device("t1", calls.clone());
        let hl = words(&["needle"], 1);
        let mut m = TraceMatcher::default();
        let mut list = MatchList::default();
        // The store gave nothing this time (busy): not counted as checked.
        src.device.lock().unwrap()[0].1.clear();
        assert_eq!(m.step(&src, "d", &hl, &mut list), (0, 10));
        // The calls are there again: matched.
        src.device.lock().unwrap()[0].1 = calls;
        assert_eq!(m.step(&src, "d", &hl, &mut list), (10, 10));
        assert_eq!(listed(&list, &hl, 0).len(), 10);
        // A trace that stays smaller than it says counts as checked after
        // a few tries.
        let src = FakeTraces::with_device("t2", vec![]);
        src.device.lock().unwrap()[0].0.events = 5;
        let mut m = TraceMatcher::default();
        let tries = (0..100)
            .take_while(|_| m.step(&src, "d", &hl, &mut list).0 < 5)
            .count();
        assert_eq!(tries, MAX_EMPTY_READS - 1);
    }

    #[test]
    fn detail_marks_the_call_never_its_labels() {
        let hl = words(
            &[
                "time", "preset", "network", "thread", "argument", "return", "none", "api",
                "needle", "a.b",
            ],
            1,
        );
        let mut marks = TextMarks::default();
        let pieces = |e: &TraceEvent, marks: &mut TextMarks| -> Vec<String> {
            let (text, found) = detail_marks(e, &hl, marks);
            assert_eq!(text, detail_text(e));
            let mut pieces: Vec<String> = found
                .iter()
                .filter_map(|m| text.get(m.range.clone()).map(str::to_owned))
                .collect();
            pieces.sort();
            pieces
        };
        let e = call("a.B.m0", &["a needle"], None);
        assert_eq!(pieces(&e, &mut marks), ["needle"]);
        let e = call("a.B.m0", &[], Some("needle returned"));
        assert_eq!(pieces(&e, &mut marks), ["needle", "return"]);
    }

    #[test]
    fn trace_thread_is_listed_when_marked() {
        // The thread id is the phone's: marked in the detail box, so listed.
        let hl = words(&["7"], 1);
        let e = call("a.B.m0", &["x"], None);
        let (text, found) = detail_marks(&e, &hl, &mut TextMarks::default());
        let pieces: Vec<&str> = found
            .iter()
            .filter_map(|m| text.get(m.range.clone()))
            .collect();
        assert_eq!(pieces, ["7"]);
        assert!(call_text(&e).split('\n').any(|l| l == "7"));
        let src = FakeTraces::with_device("t1", vec![e]);
        let mut list = MatchList::default();
        let mut m = TraceMatcher::default();
        assert_eq!(m.step(&src, "d", &hl, &mut list), (1, 1));
        assert_eq!(listed(&list, &hl, 0), [0]);
    }

    #[test]
    fn trace_api_name_is_never_highlighted_but_its_arguments_are() {
        // The API name comes from our preset's hook list; `threw` is our
        // script's word. The arguments, return value and thread are the
        // phone's.
        let hl = words(&["a.b", "m0", "needle", "threw", "42", "7"], 1);
        let mut marks = TextMarks::default();
        let pieces = |e: &TraceEvent, marks: &mut TextMarks| -> Vec<String> {
            let (text, found) = detail_marks(e, &hl, marks);
            let mut pieces: Vec<String> = found
                .iter()
                .filter_map(|m| text.get(m.range.clone()).map(str::to_owned))
                .collect();
            pieces.sort();
            pieces
        };
        let e = call("a.B.m0", &["a needle"], Some("42"));
        assert_eq!(pieces(&e, &mut marks), ["42", "7", "needle"]);
        let threw = call("a.B.m0", &["x"], Some("threw"));
        assert_eq!(pieces(&threw, &mut marks), ["7"]);
        // The list: only the arguments and the return value, never the API
        // name or `threw`.
        let src = FakeTraces::with_device("t1", vec![e, threw]);
        let mut list = MatchList::default();
        let mut m = TraceMatcher::default();
        assert_eq!(m.step(&src, "d", &hl, &mut list), (2, 2));
        let counts: Vec<usize> = (0..5).map(|w| listed(&list, &hl, w).len()).collect();
        assert_eq!(counts, [0, 0, 1, 0, 1], "a.b, m0, needle, threw, 42");
    }

    fn jni_call() -> TraceEvent {
        TraceEvent {
            preset: aemu_core::Preset::Jni,
            ..call(
                "JNIEnv.RegisterNatives",
                &[
                    "com.example.app.Main",
                    "nativeCall",
                    "()V",
                    "libfoo.so",
                    "0x1f00",
                ],
                None,
            )
        }
    }

    #[test]
    fn open_in_workbench_needs_open_session_reason() {
        let e = jni_call();
        let open = vec!["com.example.app".to_owned()];
        // Not a JNI row: no link.
        assert_eq!(
            workbench_jump(&call("a.B.m", &[], None), "com.example.app", &open),
            None
        );
        // No workbench session for the app: the reason.
        assert_eq!(
            workbench_jump(&e, "com.example.app", &[]),
            Some(Err(OPEN_APP_IN_WORKBENCH_FIRST))
        );
        assert_eq!(
            workbench_jump(&e, "com.other", &open),
            Some(Err(OPEN_APP_IN_WORKBENCH_FIRST))
        );
        let jump = NativeJump {
            package: "com.example.app".into(),
            lib_file: "libfoo.so".into(),
            offset: 0x1f00,
        };
        assert_eq!(
            workbench_jump(&e, "com.example.app", &open),
            Some(Ok(jump.clone()))
        );

        // The view: the reason as text under a disabled button, then the
        // button queues the jump once a session is open.
        let src = FakeTraces::with_device("t1", vec![jni_call()]);
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        let shown = click(&ctx, &mut v, &src, "JNIEnv.RegisterNatives", 1.0);
        assert!(v.selected_row().is_some());
        assert!(
            shown.iter().any(|(t, _)| t == OPEN_APP_IN_WORKBENCH_FIRST),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|(t, _)| t == OPEN_IN_WORKBENCH),
            "{shown:?}"
        );
        click(&ctx, &mut v, &src, OPEN_IN_WORKBENCH, 1.0);
        assert!(v.take_jumps().is_empty(), "disabled");
        v.set_workbench_apps(open);
        let shown = click(&ctx, &mut v, &src, OPEN_IN_WORKBENCH, 1.0);
        assert!(
            !shown.iter().any(|(t, _)| t == OPEN_APP_IN_WORKBENCH_FIRST),
            "{shown:?}"
        );
        assert_eq!(v.take_jumps(), vec![jump]);
        assert!(v.take_jumps().is_empty());
    }
}
