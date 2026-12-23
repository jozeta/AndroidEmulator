//! The Highlights tab: the app-wide word list (edited here, kept by the
//! core) on top, then this window's matches grouped by word, then by
//! source, newest first, each with its time, a snippet and Jump.
//!
//! Snippets are untrusted text, made plain by the core and shown redacted
//! unless the per-window "Show secret text" switch is on (off at every
//! start, never saved). Pattern text and snippets never reach a log:
//! `Debug` shows counts only.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use aemu_core::{
    Command, HighlightColor, HighlightSource, HighlightWord, Highlighter, HighlightsState,
    JumpTarget, MAX_WORDS, MatchEntry, MatchList, PresetColor, WordHit, WordKey, copy_text,
    redact_secrets, sanitize_line, word_problem,
};
use egui::text::{LayoutJob, TextFormat, TextWrapping};
use egui::{Button, Color32, Label, Layout, RichText, TextEdit, TextStyle, Ui, vec2};

use super::marks::{background, text_on};
use crate::widgets::{self, TEXT_POPUP_CLOSE};

pub const TAB: &str = "Highlights";
pub const ADD_WORD: &str = "Add word";
pub const EMPTY: &str = "Add a word to highlight it everywhere in this window.";
pub const NO_MATCHES: &str = "No matches yet.";
pub const SHOW_SECRET: &str = "Show secret text";
pub const COPY_MATCHES: &str = "Copy matches";
pub const THIS_RUN_ONLY: &str = "This run only: looks like a secret";
pub const INSIDE_SECRET: &str = "Match inside a secret";
pub const JUMP: &str = "Jump";
pub const ON: &str = "On";
pub const REGEX: &str = "Regex";
pub const MATCH_CASE: &str = "Match case";
pub const MOVE_UP: &str = "↑";
pub const MOVE_DOWN: &str = "↓";
pub const REMOVE: &str = "Remove";
pub const CUSTOM: &str = "Custom";
pub const HINT: &str = "Word or regex";
/// In place of Jump on a Logcat match whose line is no longer kept.
pub const LINE_GONE: &str = "Gone: the line rotated out of the log";
/// In place of Jump on a Traffic match whose flow the store dropped, or
/// that belongs to a store no longer shown.
pub const FLOW_GONE: &str = "Gone: the flow is no longer stored";
/// A Jump to a flow the Flows view still can't list.
pub const FLOW_NOT_LISTED: &str = "That flow isn't in the Flows list yet";
/// What the status line says of Logcat's matches (decision 6).
pub const LOGCAT_WHEN: &str = "Logcat: matched while the panel is open";
/// What the status line says of the Shell's matches (decision 6).
pub const SHELL_WHEN: &str = "Shell: matched when the output last changed";

/// In place of Jump on a Frida match whose run the tab no longer lists.
pub const RUN_GONE: &str = "Gone: the run is no longer listed";
/// In place of Jump on a trace match whose trace was dropped.
pub const TRACE_GONE: &str = "Gone: the trace was dropped";
/// A Jump to an app's report whose detail view couldn't be opened.
pub const APP_NOT_OPENED: &str = "That app's details couldn't be opened";
/// What the status line says of App analysis's matches (decision 6).
pub const APP_ANALYSIS_WHEN: &str = "App analysis: matched when the report was made";
/// Apps whose App analysis matches are kept, the least recently viewed
/// going first.
pub const MAX_REPORT_APPS: usize = 32;

/// This computer's time of day now, `HH:MM:SS` (the time of a match in
/// output that has none of its own).
pub fn clock_now() -> String {
    clock_at(aemu_core::OffsetDateTime::now_utc().unix_timestamp())
}

/// The time of day `unix` (seconds) is on this computer, `HH:MM:SS`.
pub fn clock_at(unix: i64) -> String {
    let t = (unix + i64::from(aemu_platform::local_offset_secs(unix))).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", t / 3600, t % 3600 / 60, t % 60)
}

/// A source's matches listed again whenever its data changes (a run's
/// texts, an app's report, the findings): one list per part (`K`: a run, a
/// package), each replaced whole. A match listed before (same word and
/// place) keeps its time and doesn't count again for the badge. At most
/// `cap` parts are kept: the one least recently replaced or touched goes.
#[derive(Debug)]
pub struct Relisted<K> {
    lists: HashMap<K, MatchList>,
    /// The parts, least recently replaced or touched first.
    order: VecDeque<K>,
    cap: usize,
    /// Matches new to their list so far, for the badge.
    pub added: u64,
}

impl<K> Default for Relisted<K> {
    fn default() -> Self {
        Relisted::with_cap(usize::MAX)
    }
}

impl<K> Relisted<K> {
    /// Keeps at most `cap` parts (at least one).
    pub fn with_cap(cap: usize) -> Self {
        Relisted {
            lists: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
            added: 0,
        }
    }
}

impl<K: std::hash::Hash + Eq + Clone> Relisted<K> {
    /// `fresh` (matched with `words`, in `source`) becomes part `part`'s
    /// list, the most recent one.
    pub fn replace(
        &mut self,
        part: K,
        source: HighlightSource,
        words: &[WordKey],
        mut fresh: MatchList,
    ) {
        let old = self.lists.remove(&part).unwrap_or_default();
        let mut before: HashMap<(WordKey, JumpTarget), String> = HashMap::new();
        for &w in words {
            if let Some(b) = old.bucket(w, source) {
                for e in &b.entries {
                    before.insert((w, e.target.clone()), e.time.clone());
                }
            }
        }
        let mut new = 0u64;
        for &w in words {
            fresh.retime(w, source, |e| {
                let kept = before.get(&(w, e.target.clone())).cloned();
                if kept.is_none() {
                    new += 1;
                }
                kept
            });
            let more = |l: &MatchList| l.bucket(w, source).map_or(0, |b| b.more);
            new = new.saturating_add(more(&fresh).saturating_sub(more(&old)));
        }
        self.added = self.added.saturating_add(new);
        self.lists.insert(part.clone(), fresh);
        self.touch(&part);
        while self.lists.len() > self.cap {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.lists.remove(&oldest);
        }
    }

    /// Part `part` (if listed) becomes the most recent one.
    pub fn touch(&mut self, part: &K) {
        if !self.lists.contains_key(part) || self.order.back() == Some(part) {
            return;
        }
        self.order.retain(|k| k != part);
        self.order.push_back(part.clone());
    }

    /// Whether part `part` is listed.
    pub fn contains(&self, part: &K) -> bool {
        self.lists.contains_key(part)
    }

    /// Keeps only the words in `keys`.
    pub fn retain_words(&mut self, keys: &[WordKey]) {
        for l in self.lists.values_mut() {
            l.retain_words(keys);
        }
    }

    /// The lists, for the tab.
    pub fn lists(&self) -> impl Iterator<Item = &MatchList> {
        self.lists.values()
    }

    /// Whether any part is listed.
    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    /// The parts listed.
    pub fn len(&self) -> usize {
        self.lists.len()
    }

    /// Drops the part least recently replaced or touched.
    fn pop_oldest(&mut self) {
        if let Some(oldest) = self.order.pop_front() {
            self.lists.remove(&oldest);
        }
    }
}

/// Rows of a refreshed list (Apps, Processes, Files) matched per frame.
pub const ROWS_PER_FRAME: usize = 1_000;
/// In place of Jump on an Apps match whose app the list no longer has.
pub const APP_GONE: &str = "Gone: the app is no longer listed";
/// In place of Jump on a Processes match whose process ended (or whose
/// pid another process has now).
pub const PROCESS_GONE: &str = "Gone: the process ended";
/// In the Files tab when a jump's file isn't in its folder any more (the
/// folder still opens).
pub const FILE_GONE: &str = "Gone: the file is no longer in this folder";
/// A Jump to a listed row that the list still can't show.
pub const ROW_NOT_SHOWN: &str = "That row can't be shown in the list";
/// Characters of a name a jump target keeps (`aemu-core` cuts names to
/// this when a match is listed).
const TARGET_NAME_CHARS: usize = 256;

/// Whether `listed` (a name from the device, whole) is the name a jump
/// target kept: the same, or its first [`TARGET_NAME_CHARS`] characters.
pub fn same_name(listed: &str, kept: &str) -> bool {
    listed.chars().take(TARGET_NAME_CHARS).eq(kept.chars())
}

/// One row of a list to match: its cells as plain text (the first cell a
/// word occurs in gives its snippet) and where Jump goes.
#[derive(Clone)]
pub struct ListedRow {
    pub cells: Vec<String>,
    pub target: JumpTarget,
}

impl fmt::Debug for ListedRow {
    /// Counts only: the cells are device text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListedRow")
            .field("cells", &self.cells.len())
            .finish()
    }
}

/// One list being matched, a frame's share at a time.
struct RowPass<K> {
    part: K,
    rows: Arc<[ListedRow]>,
    at: usize,
    fresh: MatchList,
    /// Entries pushed into `fresh` so far.
    held: usize,
    time: String,
}

/// The matches of a list that is refreshed whole (Apps, Processes, a
/// folder in Files): each refresh replaces its part's entries (a match
/// listed before keeps its time and doesn't count again), its rows are
/// matched a frame's share at a time, and a word change matches the rows of
/// the part refreshed last again. At most `max_parts` parts and about
/// `max_entries` entries are kept: the parts refreshed least recently go
/// first, and a single list stops adding at `max_entries`.
pub struct RowLister<K, S> {
    source: HighlightSource,
    hl: Arc<Highlighter>,
    listed: Relisted<K>,
    passes: VecDeque<RowPass<K>>,
    /// The part refreshed last and its rows.
    current: Option<(K, Arc<[ListedRow]>)>,
    /// This computer's time of the last refresh, `HH:MM:SS`.
    refreshed: Option<String>,
    max_parts: usize,
    max_entries: usize,
    kind: std::marker::PhantomData<S>,
}

/// What a [`RowLister`] lists: its source and caps.
pub trait RowSource {
    const SOURCE: HighlightSource;
    /// Parts (lists) kept.
    const MAX_PARTS: usize = 1;
    /// Entries kept over every part.
    const MAX_ENTRIES: usize = MAX_WORDS * aemu_core::MAX_KEPT;
}

impl<K: std::hash::Hash + Eq + Clone, S: RowSource> Default for RowLister<K, S> {
    fn default() -> Self {
        RowLister::new(S::SOURCE, S::MAX_PARTS, S::MAX_ENTRIES)
    }
}

impl<K, S> fmt::Debug for RowLister<K, S> {
    /// Counts only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RowLister")
            .field("source", &self.source)
            .field("parts", &self.listed.lists.len())
            .field("passes", &self.passes.len())
            .finish()
    }
}

impl<K: std::hash::Hash + Eq + Clone, S> RowLister<K, S> {
    /// A lister of `source` keeping at most `max_parts` parts (at least
    /// one) and `max_entries` entries.
    pub fn new(source: HighlightSource, max_parts: usize, max_entries: usize) -> Self {
        RowLister {
            source,
            hl: Arc::new(Highlighter::empty()),
            listed: Relisted::with_cap(max_parts),
            passes: VecDeque::new(),
            current: None,
            refreshed: None,
            max_parts: max_parts.max(1),
            max_entries,
            kind: std::marker::PhantomData,
        }
    }

    /// The words to match and mark with. A change of words (not only of
    /// colour or order) drops the matches of words gone and matches the
    /// last list again; the other parts keep what they had.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        let same = self.hl.same_words(hl);
        self.hl = Arc::clone(hl);
        if same {
            return;
        }
        self.listed.retain_words(&hl.keys());
        for pass in &mut self.passes {
            pass.at = 0;
            pass.fresh = MatchList::default();
            pass.held = 0;
        }
        if let Some((part, rows)) = self.current.clone()
            && !self.passes.iter().any(|p| p.part == part)
        {
            self.start(part, rows);
        }
    }

    /// The words in use.
    pub fn hl(&self) -> &Arc<Highlighter> {
        &self.hl
    }

    /// A list arrived: part `part` is to be `rows`' matches.
    pub fn refresh(&mut self, part: K, rows: Vec<ListedRow>) {
        self.refreshed = Some(clock_now());
        let rows: Arc<[ListedRow]> = rows.into();
        self.current = Some((part.clone(), Arc::clone(&rows)));
        self.start(part, rows);
    }

    /// The device stopped: what was listed stays (its places show as
    /// gone), but nothing is matched again.
    pub fn device_stopped(&mut self) {
        self.passes.clear();
        self.current = None;
    }

    /// Queues a pass over `rows` for `part` (one waiting for the same part
    /// is replaced; at most `max_parts` wait).
    fn start(&mut self, part: K, rows: Arc<[ListedRow]>) {
        self.passes.retain(|p| p.part != part);
        while self.passes.len() >= self.max_parts {
            self.passes.pop_front();
        }
        self.passes.push_back(RowPass {
            part,
            rows,
            at: 0,
            fresh: MatchList::default(),
            held: 0,
            time: clock_now(),
        });
    }

    /// Matches at most `budget` rows; true while rows are left.
    pub fn step(&mut self, budget: usize) -> bool {
        let mut left = budget;
        while left > 0 {
            let Some(pass) = self.passes.front_mut() else {
                return false;
            };
            while left > 0 && pass.at < pass.rows.len() {
                if pass.held >= self.max_entries {
                    pass.at = pass.rows.len();
                    break;
                }
                if let Some(row) = pass.rows.get(pass.at) {
                    pass.held += list_row(&self.hl, self.source, &pass.time, row, &mut pass.fresh);
                }
                pass.at += 1;
                left -= 1;
            }
            if pass.at < pass.rows.len() {
                break;
            }
            if let Some(done) = self.passes.pop_front() {
                let keys = self.hl.keys();
                self.listed
                    .replace(done.part, self.source, &keys, done.fresh);
                while self.listed.len() > 1 && self.entries() > self.max_entries {
                    self.listed.pop_oldest();
                }
            }
        }
        !self.passes.is_empty()
    }

    /// Entries held over every part.
    pub fn entries(&self) -> usize {
        let keys = self.hl.keys();
        self.listed
            .lists()
            .flat_map(|l| keys.iter().filter_map(|&k| l.bucket(k, self.source)))
            .map(|b| b.entries.len())
            .sum()
    }

    /// Matches new to their list so far (tests: a relist adds nothing new).
    #[cfg(test)]
    pub fn added(&self) -> u64 {
        self.listed.added
    }

    /// The lists, for the tab.
    pub fn lists(&self) -> impl Iterator<Item = &MatchList> {
        self.listed.lists()
    }

    /// What the Highlights tab says of this source, once a list arrived:
    /// "Processes: matched when the list last refreshed at 12:03:10".
    pub fn status(&self) -> Option<String> {
        self.refreshed.as_ref().map(|t| {
            format!(
                "{}: matched when the list last refreshed at {t}",
                self.source.label()
            )
        })
    }
}

/// Lists one row: one entry per word, from the first cell the word occurs
/// in, with the hits of every cell counted (up to the mark cap). Returns
/// the entries pushed.
fn list_row(
    hl: &Highlighter,
    source: HighlightSource,
    time: &str,
    row: &ListedRow,
    out: &mut MatchList,
) -> usize {
    let cap = u32::try_from(aemu_core::MAX_MARKS_PER_WORD).unwrap_or(u32::MAX);
    let mut found: Vec<(usize, WordHit)> = Vec::new();
    for (i, cell) in row.cells.iter().enumerate() {
        for hit in hl.word_hits(cell) {
            match found.iter_mut().find(|(_, h)| h.key == hit.key) {
                Some((_, h)) => {
                    let sum = h.hits.saturating_add(hit.hits);
                    h.capped |= hit.capped || sum > cap;
                    h.hits = sum.min(cap);
                }
                None => found.push((i, hit)),
            }
        }
    }
    let mut pushed = 0;
    for (i, hit) in found {
        let Some(cell) = row.cells.get(i) else {
            continue;
        };
        out.add_hits(source, time, cell, &[hit], &[], || row.target.clone());
        pushed += 1;
    }
    pushed
}
/// The core's word for a repeated word (shown before it answers).
const DUPLICATE: &str = "Already in the list";
/// Under a word whose text was cleared: the word is kept.
pub const REMOVE_HINT: &str = "A word can't be empty. To delete it, use Remove.";

/// Characters of a pattern shown in a group's header.
const HEADER_CHARS: usize = 60;
/// The tallest a source group's rows get before they scroll.
const GROUP_HEIGHT: f32 = 280.0;
/// How long a row's "gone" check holds.
const GONE_EVERY: f64 = 1.0;

/// "At most 32 words", under Add word when the list is full.
pub fn at_most_words() -> String {
    format!("At most {MAX_WORDS} words")
}

/// A preset's name as shown.
pub fn preset_name(p: PresetColor) -> &'static str {
    match p {
        PresetColor::Yellow => "Yellow",
        PresetColor::Orange => "Orange",
        PresetColor::Red => "Red",
        PresetColor::Pink => "Pink",
        PresetColor::Purple => "Purple",
        PresetColor::Blue => "Blue",
        PresetColor::Teal => "Teal",
        PresetColor::Green => "Green",
    }
}

fn color_name(c: HighlightColor) -> &'static str {
    match c {
        HighlightColor::Preset(p) => preset_name(p),
        HighlightColor::Custom(_) => CUSTOM,
    }
}

/// A new word's colour: the presets in turn.
fn next_color(n: usize) -> HighlightColor {
    let presets = PresetColor::ALL;
    HighlightColor::Preset(
        presets
            .get(n % presets.len())
            .copied()
            .unwrap_or(PresetColor::Yellow),
    )
}

/// A new row, not sent until it has text.
#[derive(Clone)]
struct Draft {
    word: HighlightWord,
    problem: Option<String>,
}

/// The text of a sent row while it is being typed in.
#[derive(Clone)]
struct Editing {
    row: usize,
    text: String,
    problem: Option<String>,
}

/// A source group's "gone" answers, held for [`GONE_EVERY`].
#[derive(Default)]
struct GoneCache {
    at: f64,
    /// What the group held when they were taken (entries plus fallen off).
    held: u64,
    rows: HashMap<usize, Option<&'static str>>,
}

/// One window's Highlights tab.
#[derive(Default)]
pub struct HighlightsTab {
    /// The editor's copy of the word list (as last sent or received).
    pub words: Vec<HighlightWord>,
    /// One per word: why it isn't applied.
    pub problems: Vec<Option<String>>,
    /// Show snippets as they are (off at every start, never saved).
    pub reveal: bool,
    /// What the last Copy matches did.
    pub copied: Option<String>,
    /// The core's note about the list (a newer version's table kept).
    warning: Option<String>,
    draft: Option<Draft>,
    /// Put the keyboard in the new row's field on the next pass.
    focus_draft: bool,
    editing: Option<Editing>,
    /// A custom colour picked by dragging: sent once the pointer is up.
    color_pending: bool,
    /// The sent row whose text was cleared and applied: it says how to
    /// delete a word instead.
    cleared: Option<usize>,
    gone: HashMap<(WordKey, HighlightSource), GoneCache>,
}

impl fmt::Debug for HighlightsTab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HighlightsTab")
            .field("words", &self.words.len())
            .field("problems", &self.problems.iter().flatten().count())
            .field("reveal", &self.reveal)
            .field("draft", &self.draft.is_some())
            .finish()
    }
}

/// The pill's text on the tab: the count, "999+" past 999, nothing for none.
pub fn pill_text(n: u64) -> Option<String> {
    match n {
        0 => None,
        1..=999 => Some(n.to_string()),
        _ => Some("999+".to_string()),
    }
}

/// The pill after the Highlights tab: a small rounded pill on the accent
/// colour holding the count, its text the one of the two inks that reads
/// on it. It only shows; the tab itself is the control.
pub fn count_pill(ui: &mut Ui, text: &str) -> egui::Response {
    let p = crate::theme::palette_of(ui);
    let ink = text_on(p.accent);
    let font = TextStyle::Small.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, ink);
    let size = vec2(
        (galley.size().x + 10.0).max(galley.size().y + 4.0),
        galley.size().y + 4.0,
    );
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(u8::MAX), p.accent);
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, ink);
    response
}

/// What a click in a word's row asks for.
#[derive(Clone, Copy, PartialEq)]
enum Act {
    On,
    Regex,
    Case,
    Up,
    Down,
    Remove,
    /// A colour; `done` false while the custom picker is being dragged.
    Color(HighlightColor, bool),
}

/// What one word's row did in a pass.
#[derive(Default)]
struct RowOut {
    act: Option<Act>,
    changed: bool,
    /// The field gave up the keyboard to apply its text (Enter, a click
    /// elsewhere); not on Escape.
    lost_focus: bool,
    /// Escape left the field: its edit is dropped.
    escaped: bool,
}

/// One word's row: the on switch, the colour, the pattern field, the Regex
/// and Match case toggles, up, down and remove.
fn edit_row(
    ui: &mut Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    w: &HighlightWord,
    text: &mut String,
    (can_up, can_down): (bool, bool),
    focus: bool,
) -> RowOut {
    let mut row = RowOut::default();
    // In focus order: the switch, the colour, the field, then its options.
    ui.horizontal(|ui| {
        if widgets::switch(ui, w.on, ON, true).clicked() {
            row.act = Some(Act::On);
        }
        if let Some(act) = color_menu(ui, w.color) {
            row.act = Some(act);
        }
        let field = ui.add(
            TextEdit::singleline(text)
                .id_salt(salt)
                .hint_text(HINT)
                .desired_width(ui.available_width()),
        );
        if focus {
            field.request_focus();
        }
        row.changed = field.changed();
        // egui reports a lost focus for two passes; an Escape counts for
        // both, so the edit it dropped is never applied a pass later.
        let pass = ui.ctx().cumulative_pass_nr();
        let escaped_at = field.id.with("escaped");
        if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            ui.data_mut(|d| d.insert_temp(escaped_at, pass));
        }
        let escaped = ui
            .data(|d| d.get_temp::<u64>(escaped_at))
            .is_some_and(|at| pass <= at + 1);
        row.escaped = field.lost_focus() && escaped;
        row.lost_focus = field.lost_focus() && !escaped;
    });
    ui.horizontal(|ui| {
        ui.add_space(ui.spacing().indent);
        if ui.add(Button::selectable(w.regex, REGEX)).clicked() {
            row.act = Some(Act::Regex);
        }
        if ui
            .add(Button::selectable(w.match_case, MATCH_CASE))
            .clicked()
        {
            row.act = Some(Act::Case);
        }
        // The arrows' names for a screen reader.
        let named = |r: egui::Response, enabled: bool, name: &'static str| {
            r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, name));
            r
        };
        let up = ui.add_enabled(can_up, Button::new(MOVE_UP));
        if named(up, can_up, "Move up").clicked() {
            row.act = Some(Act::Up);
        }
        let down = ui.add_enabled(can_down, Button::new(MOVE_DOWN));
        if named(down, can_down, "Move down").clicked() {
            row.act = Some(Act::Down);
        }
        if ui.button(REMOVE).clicked() {
            row.act = Some(Act::Remove);
        }
    });
    row
}

/// The colour swatch (named, so colour is never the only signal) and its
/// menu: the presets and a custom picker.
fn color_menu(ui: &mut Ui, color: HighlightColor) -> Option<Act> {
    let swatch = |name: &'static str, bg: Color32| {
        Button::new(RichText::new(name).color(text_on(bg))).fill(bg)
    };
    let mut act = None;
    egui::containers::menu::MenuButton::from_button(swatch(color_name(color), background(color)))
        .config(egui::containers::menu::MenuConfig::new().close_behavior(TEXT_POPUP_CLOSE))
        .ui(ui, |ui| {
            for p in PresetColor::ALL {
                let c = HighlightColor::Preset(p);
                let b = swatch(preset_name(p), background(c)).min_size(vec2(120.0, 0.0));
                if ui.add(b).clicked() {
                    act = Some(Act::Color(c, true));
                    ui.close();
                }
            }
            ui.separator();
            ui.label(CUSTOM);
            let mut picked = background(color);
            if egui::color_picker::color_picker_color32(
                ui,
                &mut picked,
                egui::color_picker::Alpha::Opaque,
            ) {
                let c = HighlightColor::Custom([picked.r(), picked.g(), picked.b()]);
                act = Some(Act::Color(c, false));
            }
        });
    act
}

/// A reason or note in small text under what it explains (never hover-only).
fn note(ui: &mut Ui, text: &str, color: Color32) {
    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
}

/// A snippet as one line, its match on the word's colour, cut to the width.
fn snippet_job(
    ui: &Ui,
    text: &str,
    mark: Option<Range<usize>>,
    color: HighlightColor,
) -> LayoutJob {
    let plain = TextFormat {
        font_id: TextStyle::Monospace.resolve(ui.style()),
        color: ui.visuals().text_color(),
        ..Default::default()
    };
    let mut job = LayoutJob::default();
    let mark = mark.filter(|m| text.get(m.clone()).is_some_and(|s| !s.is_empty()));
    match mark {
        Some(m) => {
            let bg = background(color);
            let before = text.get(..m.start).unwrap_or_default();
            let hit = text.get(m.clone()).unwrap_or_default();
            let after = text.get(m.end..).unwrap_or_default();
            if !before.is_empty() {
                job.append(before, 0.0, plain.clone());
            }
            let marked = TextFormat {
                color: text_on(bg),
                background: bg,
                ..plain.clone()
            };
            job.append(hit, 0.0, marked);
            if !after.is_empty() {
                job.append(after, 0.0, plain);
            }
        }
        None => job.append(text, 0.0, plain),
    }
    job.wrap = TextWrapping::truncate_at_width(ui.available_width());
    job
}

/// "Logcat 37", or "Traffic 500 shown, 12 more" when some fell off.
fn source_label(source: HighlightSource, shown: usize, more: u64) -> String {
    if more > 0 {
        format!("{} {shown} shown, {more} more", source.label())
    } else {
        format!("{} {shown}", source.label())
    }
}

/// "Copied 3 matches", or "Copied the first N of M matches".
fn copied_text(copied: usize, total: usize) -> String {
    if copied < total {
        format!("Copied the first {copied} of {total} matches")
    } else if copied == 1 {
        "Copied 1 match".to_string()
    } else {
        format!("Copied {copied} matches")
    }
}

/// A word whose matches are listed, as drawn.
struct Listed {
    key: WordKey,
    label: String,
    color: HighlightColor,
    total: u64,
}

impl HighlightsTab {
    /// The core's list after a change (any window's). A row being typed in
    /// keeps its text while its word is still in the list.
    pub fn set_state(&mut self, state: &HighlightsState) {
        let editing_key = self
            .editing
            .as_ref()
            .and_then(|e| self.words.get(e.row))
            .map(HighlightWord::key);
        self.words = state.words.clone();
        self.problems = state.problems.clone();
        self.problems.resize(self.words.len(), None);
        self.warning = state.warning.clone();
        self.color_pending = false;
        self.cleared = None;
        // "Gone" answers only for the groups that can still show.
        let keys: Vec<WordKey> = self.applied().iter().map(HighlightWord::key).collect();
        self.gone.retain(|(key, _), _| keys.contains(key));
        let row = editing_key.and_then(|k| self.words.iter().position(|w| w.key() == k));
        match (row, &mut self.editing) {
            (Some(row), Some(e)) => e.row = row,
            _ => self.editing = None,
        }
    }

    /// How many matches the tab lists over `lists`: every applied word's
    /// entries and those that fell off, as the groups count them.
    pub fn listed_total(&self, lists: &[&MatchList]) -> u64 {
        let keys: Vec<WordKey> = (0..self.words.len())
            .filter(|i| self.is_applied(*i))
            .filter_map(|i| self.words.get(i))
            .map(HighlightWord::key)
            .collect();
        keys.iter().fold(0u64, |sum, &key| {
            lists
                .iter()
                .fold(sum, |sum, l| sum.saturating_add(l.total(key)))
        })
    }

    fn is_applied(&self, i: usize) -> bool {
        self.words
            .get(i)
            .is_some_and(|w| w.on && !w.pattern.is_empty())
            && self.problems.get(i).is_none_or(Option::is_none)
    }

    /// The words whose matches are listed: on, with text, and valid.
    pub fn applied(&self) -> Vec<HighlightWord> {
        (0..self.words.len())
            .filter(|i| self.is_applied(*i))
            .filter_map(|i| self.words.get(i).cloned())
            .collect()
    }

    fn send(&self, out: &mut Vec<Command>) {
        out.push(Command::SetHighlights(self.words.clone()));
    }

    /// The problem of word `i` as it is now (checked once per change),
    /// and the repeats in the list, as the core will say (a word with an
    /// earlier twin is "Already in the list").
    fn recheck(&mut self, i: usize) {
        if let (Some(w), Some(p)) = (self.words.get(i), self.problems.get_mut(i)) {
            *p = word_problem(w);
        }
        let same = |a: &HighlightWord, b: &HighlightWord| {
            (a.regex, a.match_case, &a.pattern) == (b.regex, b.match_case, &b.pattern)
        };
        for k in 0..self.words.len() {
            let Some(w) = self.words.get(k) else {
                continue;
            };
            let repeat = self.words.iter().take(k).any(|e| same(e, w));
            let problem = self.problems.get(k).cloned().flatten();
            let fresh = if repeat {
                Some(DUPLICATE.to_string())
            } else if problem.as_deref() == Some(DUPLICATE) {
                word_problem(w)
            } else {
                problem
            };
            if let Some(p) = self.problems.get_mut(k) {
                *p = fresh;
            }
        }
    }

    /// Applies a row's click on sent word `i`.
    fn act(&mut self, i: usize, act: Act, out: &mut Vec<Command>) {
        let n = self.words.len();
        if i >= n {
            return;
        }
        self.editing = None;
        self.cleared = None;
        match act {
            Act::Up if i > 0 => {
                self.words.swap(i, i - 1);
                self.problems.swap(i, i - 1);
            }
            Act::Down if i + 1 < n => {
                self.words.swap(i, i + 1);
                self.problems.swap(i, i + 1);
            }
            Act::Up | Act::Down => return,
            Act::Remove => {
                self.words.remove(i);
                if i < self.problems.len() {
                    self.problems.remove(i);
                }
            }
            Act::On | Act::Regex | Act::Case | Act::Color(..) => {
                if let Some(w) = self.words.get_mut(i) {
                    match act {
                        Act::On => w.on = !w.on,
                        Act::Regex => w.regex = !w.regex,
                        Act::Case => w.match_case = !w.match_case,
                        Act::Color(c, _) => w.color = c,
                        _ => {}
                    }
                }
                if matches!(act, Act::Regex | Act::Case) {
                    self.recheck(i);
                }
            }
        }
        if let Act::Color(_, false) = act {
            // Sent when the pointer is up, not on every step of a drag.
            self.color_pending = true;
        } else {
            self.send(out);
        }
    }

    /// Applies a row's click on the new row (nothing is sent: it has no text).
    fn act_draft(&mut self, act: Act) {
        let Some(d) = &mut self.draft else {
            return;
        };
        match act {
            Act::On => d.word.on = !d.word.on,
            Act::Regex => d.word.regex = !d.word.regex,
            Act::Case => d.word.match_case = !d.word.match_case,
            Act::Color(c, _) => d.word.color = c,
            Act::Remove => {
                self.draft = None;
                return;
            }
            Act::Up | Act::Down => {}
        }
        d.problem = draft_problem(&d.word);
    }

    /// The word editor: one row per word, the new row, and Add word.
    fn editor(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let p = crate::theme::palette_of(ui);
        let n = self.words.len();
        let mut acts: Vec<(usize, Act)> = Vec::new();
        for i in 0..n {
            let Some(w) = self.words.get(i).cloned() else {
                continue;
            };
            let mut text = match &self.editing {
                Some(e) if e.row == i => e.text.clone(),
                _ => w.pattern.clone(),
            };
            let row = edit_row(ui, ("hl-word", i), &w, &mut text, (i > 0, i + 1 < n), false);
            if row.changed {
                self.cleared.take_if(|c| *c == i);
                // The inline check runs once per change, not every pass.
                let typed = HighlightWord {
                    pattern: text.clone(),
                    ..w.clone()
                };
                self.editing = Some(Editing {
                    row: i,
                    problem: draft_problem(&typed),
                    text,
                });
            }
            if row.escaped {
                self.editing.take_if(|e| e.row == i);
            }
            if row.lost_focus
                && let Some(e) = self.editing.take_if(|e| e.row == i)
            {
                if e.text.is_empty() {
                    // Kept as it was; the row says how to delete it.
                    self.cleared = Some(i);
                } else if e.text != w.pattern
                    && let Some(word) = self.words.get_mut(i)
                {
                    word.pattern = e.text;
                    self.recheck(i);
                    self.send(out);
                }
            }
            if let Some(act) = row.act {
                acts.push((i, act));
            }
            let problem = match &self.editing {
                Some(e) if e.row == i => e.problem.clone(),
                _ => self.problems.get(i).cloned().flatten(),
            };
            if let Some(problem) = problem {
                note(ui, &problem, p.bad_text);
            }
            if w.session_only {
                note(ui, THIS_RUN_ONLY, p.muted);
            }
            if self.cleared == Some(i) {
                note(ui, REMOVE_HINT, p.muted);
            }
        }
        for (i, act) in acts {
            self.act(i, act, out);
        }
        self.draft_row(ui, out);
        let full = self.words.len() >= MAX_WORDS;
        if ui.add_enabled(!full, Button::new(ADD_WORD)).clicked() {
            if self.draft.is_none() {
                self.draft = Some(Draft {
                    word: HighlightWord {
                        pattern: String::new(),
                        regex: false,
                        match_case: false,
                        color: next_color(self.words.len()),
                        on: true,
                        session_only: false,
                    },
                    problem: None,
                });
            }
            self.focus_draft = true;
        }
        if full {
            note(ui, &at_most_words(), p.muted);
        }
        if self.color_pending && !ui.input(|i| i.pointer.any_down()) {
            self.color_pending = false;
            self.send(out);
        }
    }

    /// The new row: sent (added to the list) on Enter or when it loses
    /// focus with text in it.
    fn draft_row(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let Some(d) = self.draft.clone() else {
            return;
        };
        let p = crate::theme::palette_of(ui);
        let mut text = d.word.pattern.clone();
        let focus = std::mem::take(&mut self.focus_draft);
        let row = edit_row(ui, "hl-draft", &d.word, &mut text, (false, false), focus);
        if let Some(d) = &mut self.draft {
            d.word.pattern = text;
            if row.changed {
                d.problem = draft_problem(&d.word);
            }
        }
        if let Some(act) = row.act {
            self.act_draft(act);
        }
        if row.lost_focus
            && row.act.is_none()
            && let Some(d) = self.draft.take_if(|d| !d.word.pattern.is_empty())
        {
            self.words.push(d.word);
            self.problems.push(d.problem);
            self.send(out);
        }
        if let Some(problem) = self.draft.as_ref().and_then(|d| d.problem.clone()) {
            note(ui, &problem, p.bad_text);
        }
    }

    /// The tab. `lists` are this window's matches (its own sources, its
    /// device's traffic); `status` says what is stale or left out; `gone`
    /// says why a target can't be jumped to. Returns the target of a Jump
    /// clicked.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        lists: &[&MatchList],
        status: &[String],
        gone: &dyn Fn(&JumpTarget) -> Option<&'static str>,
        out: &mut Vec<Command>,
    ) -> Option<JumpTarget> {
        let mut jump = None;
        egui::ScrollArea::vertical()
            .id_salt("highlights-tab")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.editor(ui, out);
                ui.separator();
                jump = self.matches(ui, lists, status, gone);
            });
        jump
    }

    /// The words listed, in list order, with their totals.
    fn listed(&self, lists: &[&MatchList]) -> Vec<Listed> {
        (0..self.words.len())
            .filter(|i| self.is_applied(*i))
            .filter_map(|i| self.words.get(i))
            .filter_map(|w| {
                let key = w.key();
                let total = lists
                    .iter()
                    .fold(0u64, |sum, l| sum.saturating_add(l.total(key)));
                if total == 0 {
                    return None;
                }
                let label = sanitize_line(&w.pattern, false);
                let label = if self.reveal {
                    label
                } else {
                    redact_secrets(&label).into_owned()
                };
                Some(Listed {
                    key,
                    label: widgets::truncate(&label, HEADER_CHARS),
                    color: w.color,
                    total,
                })
            })
            .collect()
    }

    /// The status, Show secret text, Copy matches and the groups.
    fn matches(
        &mut self,
        ui: &mut Ui,
        lists: &[&MatchList],
        status: &[String],
        gone: &dyn Fn(&JumpTarget) -> Option<&'static str>,
    ) -> Option<JumpTarget> {
        let p = crate::theme::palette_of(ui);
        let listed = self.listed(lists);
        for s in self.warning.iter().chain(status) {
            note(ui, s, p.muted);
        }
        ui.horizontal_wrapped(|ui| {
            if widgets::switch(ui, self.reveal, SHOW_SECRET, true).clicked() {
                self.reveal = !self.reveal;
            }
            if ui
                .add_enabled(!listed.is_empty(), Button::new(COPY_MATCHES))
                .clicked()
            {
                let (text, copied, all) = copy_text(lists, &self.applied(), self.reveal);
                ui.ctx().copy_text(text);
                self.copied = Some(copied_text(copied, all));
            }
            if let Some(c) = &self.copied {
                note(ui, c, p.muted);
            }
        });
        if self.words.is_empty() && self.draft.is_none() {
            widgets::muted(ui, EMPTY);
            return None;
        }
        if listed.is_empty() {
            widgets::muted(ui, NO_MATCHES);
            return None;
        }
        let reveal = self.reveal;
        let cache = &mut self.gone;
        let now = ui.input(|i| i.time);
        let mut jump = None;
        for w in &listed {
            egui::CollapsingHeader::new(group_head(ui, w))
                .id_salt(("hl-group", w.key.0))
                .default_open(true)
                .show(ui, |ui| {
                    for source in HighlightSource::ALL {
                        let buckets: Vec<_> = lists
                            .iter()
                            .filter_map(|l| l.bucket(w.key, source))
                            .collect();
                        let shown: usize = buckets.iter().map(|b| b.entries.len()).sum();
                        let more = buckets.iter().fold(0u64, |s, b| s.saturating_add(b.more));
                        if shown == 0 && more == 0 {
                            continue;
                        }
                        // Newest first.
                        let rows: Vec<&MatchEntry> = buckets
                            .iter()
                            .flat_map(|b| b.entries.iter().rev())
                            .collect();
                        let held = (shown as u64).saturating_add(more);
                        let group = (w.key, source);
                        egui::CollapsingHeader::new(source_label(source, shown, more))
                            .id_salt(("hl-source", w.key.0, source.label()))
                            .default_open(true)
                            .show(ui, |ui| {
                                let c = cache.entry(group).or_default();
                                if c.held != held || now - c.at >= GONE_EVERY {
                                    c.rows.clear();
                                    c.at = now;
                                    c.held = held;
                                }
                                let shown = Shown {
                                    color: w.color,
                                    reveal,
                                };
                                if let Some(t) = match_rows(ui, group, &rows, shown, c, gone) {
                                    jump = Some(t);
                                }
                            });
                    }
                });
        }
        jump
    }
}

/// A new or typed row's inline check: none while it is empty.
fn draft_problem(w: &HighlightWord) -> Option<String> {
    (!w.pattern.is_empty()).then(|| word_problem(w)).flatten()
}

/// A word group's header: its pattern on its colour, then its total.
fn group_head(ui: &Ui, w: &Listed) -> LayoutJob {
    let font = TextStyle::Body.resolve(ui.style());
    let bg = background(w.color);
    let mut head = LayoutJob::default();
    head.append(
        &w.label,
        0.0,
        TextFormat {
            font_id: font.clone(),
            color: text_on(bg),
            background: bg,
            ..Default::default()
        },
    );
    head.append(
        &format!("  {}", w.total),
        0.0,
        TextFormat {
            font_id: font,
            color: ui.visuals().text_color(),
            ..Default::default()
        },
    );
    head
}

/// How a group's snippets are drawn.
#[derive(Clone, Copy)]
struct Shown {
    color: HighlightColor,
    reveal: bool,
}

/// The rows of one source group, newest first; only the visible ones are
/// drawn (and checked for a gone target).
fn match_rows(
    ui: &mut Ui,
    (key, source): (WordKey, HighlightSource),
    rows: &[&MatchEntry],
    how: Shown,
    cache: &mut GoneCache,
    gone: &dyn Fn(&JumpTarget) -> Option<&'static str>,
) -> Option<JumpTarget> {
    let p = crate::theme::palette_of(ui);
    let line = ui.spacing().interact_size.y;
    let row_height =
        line + ui.text_style_height(&TextStyle::Monospace) + ui.spacing().item_spacing.y;
    let mut jump = None;
    egui::ScrollArea::vertical()
        .id_salt(("hl-rows", key.0, source.label()))
        .max_height(GROUP_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(ui, row_height, rows.len(), |ui, range| {
            for i in range {
                let Some(e) = rows.get(i) else {
                    continue;
                };
                let shown = e.snippet.shown(how.reveal);
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), row_height),
                    Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_height(row_height);
                        ui.horizontal(|ui| {
                            ui.set_height(line);
                            ui.label(RichText::new(&e.time).small().monospace().color(p.muted));
                            if e.hits > 1 || e.capped {
                                let plus = if e.capped { "+" } else { "" };
                                note(ui, &format!("{}{plus} matches", e.hits), p.muted);
                            }
                            if shown.inside_secret {
                                note(ui, INSIDE_SECRET, p.muted);
                            }
                            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                                let why = *cache.rows.entry(i).or_insert_with(|| gone(&e.target));
                                match why {
                                    Some(why) => note(ui, why, p.muted),
                                    None => {
                                        if ui.button(JUMP).clicked() {
                                            jump = Some(e.target.clone());
                                        }
                                    }
                                }
                            });
                        });
                        let job = snippet_job(ui, &shown.text, shown.mark.clone(), how.color);
                        ui.add(Label::new(job).selectable(false));
                    },
                );
            }
        });
    jump
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use aemu_core::{Highlighter, Snippet};

    fn word(pattern: &str) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: false,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }
    }

    #[test]
    fn listing_from_marks_matches_listing_the_text() {
        let words = [word("pass"), word("e"), word("zz"), word("q")];
        let (hl, _) = Highlighter::compile(&words, 1);
        // `q` matches exactly as often as a word is scanned for: not capped.
        let text = format!(
            "the password=hunter2hunter2 passes {} end {}", // secret-scan:allow
            "e".repeat(300),
            "q ".repeat(aemu_core::MAX_MARKS_PER_WORD)
        );
        let target = || JumpTarget::Adb;
        let mut by_text = MatchList::default();
        by_text.add_text(&hl, HighlightSource::Adb, "t", &text, target);
        let mut by_marks = MatchList::default();
        let (_, hits) = hl.marks_and_hits(&text);
        let at = HighlightSource::Adb;
        by_marks.add_hits(at, "t", &text, &hits, &[], target);
        for w in &words {
            let a = by_text.bucket(w.key(), HighlightSource::Adb);
            let b = by_marks.bucket(w.key(), HighlightSource::Adb);
            let view = |b: Option<&aemu_core::MatchBucket>| {
                b.map(|b| {
                    b.entries
                        .iter()
                        .map(|e| (e.snippet.shown(false), e.hits, e.capped))
                        .collect::<Vec<_>>()
                })
            };
            assert_eq!(view(a), view(b), "{}", w.pattern);
        }
        // A word listed before is left out.
        let mut some = MatchList::default();
        some.add_hits(at, "t", &text, &hits, &[words[1].key()], target);
        assert!(some.bucket(words[1].key(), HighlightSource::Adb).is_none());
        assert!(some.bucket(words[0].key(), HighlightSource::Adb).is_some());
    }

    fn state(words: Vec<HighlightWord>) -> HighlightsState {
        let (matcher, problems) = Highlighter::compile(&words, 1);
        HighlightsState {
            words,
            problems,
            matcher: std::sync::Arc::new(matcher),
            warning: None,
        }
    }

    fn tab(words: Vec<HighlightWord>) -> HighlightsTab {
        let mut t = HighlightsTab::default();
        t.set_state(&state(words));
        t
    }

    fn entry(
        w: &HighlightWord,
        source: HighlightSource,
        time: &str,
        text: &str,
        seq: u64,
    ) -> MatchEntry {
        let at = text.find(&w.pattern).unwrap_or(0);
        MatchEntry {
            word: w.key(),
            source,
            time: time.to_string(),
            snippet: Snippet::of(text, at..at + w.pattern.len()),
            hits: 1,
            capped: false,
            target: JumpTarget::LogLine { seq },
        }
    }

    type Texts = Vec<(String, egui::Rect)>;

    struct Pass {
        out: Vec<Command>,
        texts: Texts,
        jump: Option<JumpTarget>,
        copied: Option<String>,
    }

    fn no_gone(_: &JumpTarget) -> Option<&'static str> {
        None
    }

    fn pass_with(
        ctx: &egui::Context,
        t: &mut HighlightsTab,
        lists: &[&MatchList],
        gone: &dyn Fn(&JumpTarget) -> Option<&'static str>,
        events: Vec<egui::Event>,
    ) -> Pass {
        let mut out = vec![];
        let mut jump = None;
        let input = table::testing::input((440.0, 1600.0), events);
        let mut output = ctx.run_ui(input, |ui| {
            jump = t.ui(ui, lists, &[], gone, &mut out);
        });
        output.textures_delta.clear();
        let mut texts = vec![];
        fn walk(shape: &egui::Shape, texts: &mut Texts) {
            match shape {
                egui::Shape::Text(t) => {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        for c in &output.shapes {
            walk(&c.shape, &mut texts);
        }
        let copied = output
            .platform_output
            .commands
            .iter()
            .find_map(|c| match c {
                egui::OutputCommand::CopyText(s) => Some(s.clone()),
                _ => None,
            });
        Pass {
            out,
            texts,
            jump,
            copied,
        }
    }

    fn pass(
        ctx: &egui::Context,
        t: &mut HighlightsTab,
        lists: &[&MatchList],
        events: Vec<egui::Event>,
    ) -> Pass {
        pass_with(ctx, t, lists, &no_gone, events)
    }

    fn texts(t: &mut HighlightsTab, lists: &[&MatchList]) -> Texts {
        let ctx = egui::Context::default();
        pass(&ctx, t, lists, vec![]);
        pass(&ctx, t, lists, vec![]).texts
    }

    fn has(texts: &Texts, want: &str) -> bool {
        texts.iter().any(|(t, _)| t == want)
    }

    fn at(texts: &Texts, want: &str) -> egui::Rect {
        texts
            .iter()
            .find(|(t, _)| t == want)
            .unwrap_or_else(|| panic!("{want} in {texts:?}"))
            .1
    }

    fn count(texts: &Texts, want: &str) -> usize {
        texts.iter().filter(|(t, _)| t == want).count()
    }

    /// Clicks the `nth` text `label` in `ctx`; every pass's commands, and
    /// the last pass.
    fn click_with(
        ctx: &egui::Context,
        t: &mut HighlightsTab,
        lists: &[&MatchList],
        gone: &dyn Fn(&JumpTarget) -> Option<&'static str>,
        label: &str,
        nth: usize,
    ) -> Pass {
        pass_with(ctx, t, lists, gone, vec![]);
        let shown = pass_with(ctx, t, lists, gone, vec![]).texts;
        let pos = shown
            .iter()
            .filter(|(s, _)| s == label)
            .nth(nth)
            .unwrap_or_else(|| panic!("{label} #{nth} in {shown:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(pos);
        let mut first = pass_with(ctx, t, lists, gone, down);
        let mut last = pass_with(ctx, t, lists, gone, up);
        first.out.append(&mut last.out);
        last.out = first.out;
        last.jump = last.jump.or(first.jump);
        last.copied = last.copied.or(first.copied);
        last
    }

    fn click(
        ctx: &egui::Context,
        t: &mut HighlightsTab,
        lists: &[&MatchList],
        label: &str,
        nth: usize,
    ) -> Pass {
        click_with(ctx, t, lists, &no_gone, label, nth)
    }

    fn sent(out: &[Command]) -> Vec<Vec<HighlightWord>> {
        out.iter()
            .filter_map(|c| match c {
                Command::SetHighlights(w) => Some(w.clone()),
                _ => None,
            })
            .collect()
    }

    fn key(k: egui::Key) -> egui::Event {
        egui::Event::Key {
            key: k,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn add_word_sends_set_highlights_on_enter_not_per_keystroke() {
        let ctx = egui::Context::default();
        let mut t = tab(vec![]);
        assert!(sent(&click(&ctx, &mut t, &[], ADD_WORD, 0).out).is_empty());
        // The new row's field has the keyboard.
        pass(&ctx, &mut t, &[], vec![]);
        assert!(ctx.text_edit_focused(), "the new row's field is focused");
        let mut out = vec![];
        for c in ["t", "o", "k"] {
            out.extend(pass(&ctx, &mut t, &[], vec![egui::Event::Text(c.into())]).out);
        }
        assert!(sent(&out).is_empty(), "nothing per keystroke");
        let out = pass(&ctx, &mut t, &[], vec![key(egui::Key::Enter)]).out;
        let s = sent(&out);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].len(), 1);
        assert_eq!(s[0][0].pattern, "tok");
        assert!(s[0][0].on);
        // An existing word's edit too: on Enter only.
        let mut t = tab(vec![word("abc")]);
        let ctx = egui::Context::default();
        click(&ctx, &mut t, &[], "abc", 0);
        let mut out = vec![];
        out.extend(pass(&ctx, &mut t, &[], vec![key(egui::Key::End)]).out);
        out.extend(pass(&ctx, &mut t, &[], vec![egui::Event::Text("d".into())]).out);
        assert!(sent(&out).is_empty());
        let out = pass(&ctx, &mut t, &[], vec![key(egui::Key::Enter)]).out;
        assert_eq!(sent(&out)[0][0].pattern, "abcd");
    }

    #[test]
    fn toggles_colour_and_reorder_apply_at_once() {
        let ctx = egui::Context::default();
        let mut t = tab(vec![word("a"), word("b")]);
        let s = sent(&click(&ctx, &mut t, &[], REGEX, 0).out);
        assert_eq!(s.len(), 1);
        assert!(s[0][0].regex && !s[0][1].regex);
        let s = sent(&click(&ctx, &mut t, &[], MATCH_CASE, 1).out);
        assert!(s[0][1].match_case);
        let s = sent(&click(&ctx, &mut t, &[], ON, 0).out);
        assert!(!s[0][0].on);
        let s = sent(&click(&ctx, &mut t, &[], MOVE_DOWN, 0).out);
        let names: Vec<&str> = s[0].iter().map(|w| w.pattern.as_str()).collect();
        assert_eq!(names, ["b", "a"]);
        let s = sent(&click(&ctx, &mut t, &[], MOVE_UP, 1).out);
        let names: Vec<&str> = s[0].iter().map(|w| w.pattern.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        // The colour: the swatch opens the presets, a pick sends at once.
        assert!(sent(&click(&ctx, &mut t, &[], "Yellow", 0).out).is_empty());
        let s = sent(&click(&ctx, &mut t, &[], "Red", 0).out);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0][0].color, HighlightColor::Preset(PresetColor::Red));
        assert_eq!(s[0][1].color, HighlightColor::Preset(PresetColor::Yellow));
    }

    #[test]
    fn invalid_regex_shows_inline_error_without_hover() {
        let bad = HighlightWord {
            regex: true,
            ..word("(a")
        };
        let mut t = tab(vec![bad, word("ok")]);
        let shown = texts(&mut t, &[]);
        let error = shown
            .iter()
            .find(|(s, _)| s.starts_with("This regex isn't valid: "))
            .unwrap_or_else(|| panic!("the error in {shown:?}"))
            .1;
        assert!(error.min.y > at(&shown, "(a").max.y, "under its row");
        assert!(error.max.y < at(&shown, "ok").min.y, "over the next row");
        // While typing, the check shows before anything is sent.
        let ctx = egui::Context::default();
        let mut t = tab(vec![HighlightWord {
            regex: true,
            ..word("ok")
        }]);
        click(&ctx, &mut t, &[], "ok", 0);
        let p = pass(&ctx, &mut t, &[], vec![key(egui::Key::End)]);
        assert!(sent(&p.out).is_empty());
        let p = pass(&ctx, &mut t, &[], vec![egui::Event::Text("(".into())]);
        assert!(sent(&p.out).is_empty());
        let shown = pass(&ctx, &mut t, &[], vec![]).texts;
        assert!(
            shown
                .iter()
                .any(|(s, _)| s.starts_with("This regex isn't valid: ")),
            "{shown:?}"
        );
        // An empty-matching pattern says why.
        let mut t = tab(vec![HighlightWord {
            regex: true,
            ..word("a*")
        }]);
        let shown = texts(&mut t, &[]);
        assert!(
            shown
                .iter()
                .any(|(s, _)| s.starts_with("This regex matches empty text")),
            "{shown:?}"
        );
    }

    #[test]
    fn session_only_word_shows_this_run_note() {
        let mut t = tab(vec![
            HighlightWord {
                session_only: true,
                ..word("abc")
            },
            word("def"),
        ]);
        let shown = texts(&mut t, &[]);
        assert_eq!(count(&shown, THIS_RUN_ONLY), 1);
        let note = at(&shown, THIS_RUN_ONLY);
        assert!(note.min.y > at(&shown, "abc").max.y);
        assert!(note.max.y < at(&shown, "def").min.y);
    }

    #[test]
    fn add_disabled_at_32_words_with_reason() {
        let words: Vec<HighlightWord> = (0..MAX_WORDS).map(|i| word(&format!("w{i}"))).collect();
        let mut t = tab(words);
        let ctx = egui::Context::default();
        let shown = pass(&ctx, &mut t, &[], vec![]).texts;
        let shown = if shown.is_empty() {
            pass(&ctx, &mut t, &[], vec![]).texts
        } else {
            shown
        };
        assert!(has(&shown, "At most 32 words"), "{shown:?}");
        click(&ctx, &mut t, &[], ADD_WORD, 0);
        assert!(t.draft.is_none(), "no new row");
        // 31 words: Add works and the reason is gone.
        let mut t = tab((0..31).map(|i| word(&format!("w{i}"))).collect());
        assert!(!has(&texts(&mut t, &[]), "At most 32 words"));
        click(&egui::Context::default(), &mut t, &[], ADD_WORD, 0);
        assert!(t.draft.is_some());
    }

    fn sample() -> (HighlightWord, HighlightWord, MatchList, MatchList) {
        let (a, b) = (word("apple"), word("berry"));
        let mut app = MatchList::default();
        for i in 1..=3 {
            app.push(entry(
                &a,
                HighlightSource::Logcat,
                &format!("10:00:0{i}"),
                &format!("line {i} apple"),
                i,
            ));
        }
        app.push(entry(
            &b,
            HighlightSource::Logcat,
            "10:00:09",
            "a berry here",
            9,
        ));
        let mut traffic = MatchList::default();
        for i in 0..502 {
            traffic.push(entry(
                &a,
                HighlightSource::Traffic,
                "11:00:00",
                "GET /apple",
                100 + i,
            ));
        }
        (a, b, app, traffic)
    }

    #[test]
    fn groups_by_word_then_source_with_counts_and_more() {
        let (a, b, app, traffic) = sample();
        let mut t = tab(vec![a, b]);
        let shown = texts(&mut t, &[&app, &traffic]);
        assert!(has(&shown, "Logcat 3"), "{shown:?}");
        assert!(has(&shown, "Traffic 500 shown, 2 more"), "{shown:?}");
        assert!(has(&shown, "Logcat 1"), "{shown:?}");
        let a_head = at(&shown, "apple  505");
        let b_head = at(&shown, "berry  1");
        assert!(a_head.max.y < b_head.min.y, "list order");
        assert!(at(&shown, "Logcat 3").min.y > a_head.max.y);
        assert!(at(&shown, "Logcat 1").min.y > b_head.max.y);
    }

    #[test]
    fn rows_newest_first_with_time_snippet_and_jump() {
        let (a, _, app, _) = sample();
        let mut t = tab(vec![a]);
        let shown = texts(&mut t, &[&app]);
        let y = |s: &str| at(&shown, s).min.y;
        assert!(
            y("10:00:03") < y("10:00:02") && y("10:00:02") < y("10:00:01"),
            "{shown:?}"
        );
        assert!(has(&shown, "line 3 apple"), "{shown:?}");
        assert_eq!(count(&shown, JUMP), 3);
    }

    #[test]
    fn jump_click_returns_target() {
        let (a, _, app, _) = sample();
        let mut t = tab(vec![a]);
        let p = click(&egui::Context::default(), &mut t, &[&app], JUMP, 0);
        assert_eq!(p.jump, Some(JumpTarget::LogLine { seq: 3 }));
        assert!(p.out.is_empty());
    }

    #[test]
    fn gone_target_shows_reason_instead_of_jump() {
        const GONE: &str = "Gone: the line rotated out of the log";
        let (a, _, app, _) = sample();
        let mut t = tab(vec![a]);
        let gone =
            |target: &JumpTarget| (*target == JumpTarget::LogLine { seq: 1 }).then_some(GONE);
        let ctx = egui::Context::default();
        pass_with(&ctx, &mut t, &[&app], &gone, vec![]);
        let shown = pass_with(&ctx, &mut t, &[&app], &gone, vec![]).texts;
        assert_eq!(count(&shown, JUMP), 2, "{shown:?}");
        assert!((at(&shown, GONE).center().y - at(&shown, "10:00:01").center().y).abs() < 2.0);
    }

    #[test]
    fn removing_word_drops_its_group() {
        let (a, b, app, _) = sample();
        let mut t = tab(vec![a, b]);
        let ctx = egui::Context::default();
        let p = click(&ctx, &mut t, &[&app], REMOVE, 0);
        let s = sent(&p.out);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].len(), 1);
        assert_eq!(s[0][0].pattern, "berry");
        // Gone at once, before the core answers.
        let shown = pass(&ctx, &mut t, &[&app], vec![]).texts;
        assert!(!has(&shown, "Logcat 3"), "{shown:?}");
        assert!(has(&shown, "Logcat 1"));
        // Off drops it too.
        let (a, b, app, _) = sample();
        let mut t = tab(vec![a, b]);
        click(&ctx, &mut t, &[&app], ON, 0);
        let shown = pass(&ctx, &mut t, &[&app], vec![]).texts;
        assert!(!has(&shown, "Logcat 3"));
    }

    #[test]
    fn colour_change_keeps_matches() {
        let (a, b, app, _) = sample();
        let mut t = tab(vec![a.clone(), b]);
        let red = HighlightWord {
            color: HighlightColor::Preset(PresetColor::Red),
            ..a
        };
        t.set_state(&state(vec![red]));
        let shown = texts(&mut t, &[&app]);
        assert!(has(&shown, "Logcat 3"), "{shown:?}");
        assert!(!has(&shown, "Logcat 1"), "berry was removed");
    }

    #[test]
    fn snippets_redacted_until_show_secret_text() {
        const SECRET: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let w = word("needle");
        let mut list = MatchList::default();
        list.push(entry(
            &w,
            HighlightSource::Logcat,
            "10:00:00",
            &format!("key {SECRET} needle"),
            1,
        ));
        let mut t = tab(vec![w]);
        let ctx = egui::Context::default();
        pass(&ctx, &mut t, &[&list], vec![]);
        let shown = pass(&ctx, &mut t, &[&list], vec![]).texts;
        assert!(!shown.iter().any(|(s, _)| s.contains("AKIA")), "{shown:?}");
        assert!(shown.iter().any(|(s, _)| s.contains("[redacted]")));
        click(&ctx, &mut t, &[&list], SHOW_SECRET, 0);
        let shown = pass(&ctx, &mut t, &[&list], vec![]).texts;
        assert!(shown.iter().any(|(s, _)| s.contains(SECRET)), "{shown:?}");
        // A match inside a secret says so.
        let w = word("ABCDEF");
        let mut list = MatchList::default();
        list.push(entry(
            &w,
            HighlightSource::Logcat,
            "10:00:00",
            &format!("key {SECRET}"),
            1,
        ));
        let mut t = tab(vec![w]);
        let shown = texts(&mut t, &[&list]);
        assert!(has(&shown, INSIDE_SECRET), "{shown:?}");
        assert!(!shown.iter().any(|(s, _)| s.contains("AKIA")));
    }

    #[test]
    fn copy_matches_copies_plain_text_and_says_count() {
        let (a, b, app, _) = sample();
        let mut t = tab(vec![a.clone(), b.clone()]);
        let p = click(&egui::Context::default(), &mut t, &[&app], COPY_MATCHES, 0);
        let (want, n, _) = copy_text(&[&app], &[a, b], false);
        assert_eq!(n, 4);
        assert_eq!(p.copied.as_deref(), Some(want.as_str()));
        assert!(
            want.starts_with("apple\tLogcat\t10:00:03\tline 3 apple\n"),
            "{want}"
        );
        assert!(has(&p.texts, "Copied 4 matches"), "{:?}", p.texts);
        assert_eq!(t.copied.as_deref(), Some("Copied 4 matches"));
        // More than fit: "the first N of M".
        let (a, _, _, traffic) = sample();
        let mut t = tab(vec![a]);
        click(
            &egui::Context::default(),
            &mut t,
            &[&traffic],
            COPY_MATCHES,
            0,
        );
        assert_eq!(
            t.copied.as_deref(),
            Some("Copied the first 500 of 502 matches")
        );
    }

    #[test]
    fn pill_text_is_none_for_zero_and_caps_at_999_plus() {
        assert_eq!(pill_text(0), None);
        assert_eq!(pill_text(1).as_deref(), Some("1"));
        assert_eq!(pill_text(999).as_deref(), Some("999"));
        assert_eq!(pill_text(1000).as_deref(), Some("999+"));
        assert_eq!(pill_text(u64::MAX).as_deref(), Some("999+"));
    }

    #[test]
    fn listed_total_counts_applied_words_entries_and_fallen_off_once() {
        let (a, b) = (word("a"), word("b"));
        let mut off = b.clone();
        off.on = false;
        let t = tab(vec![a.clone(), off]);
        let mut one = MatchList::default();
        let mut two = MatchList::default();
        for i in 0..3 {
            one.push(entry(&a, HighlightSource::Adb, "", "a", i));
        }
        for i in 0..2 {
            two.push(entry(&a, HighlightSource::Shell, "", "a", i));
        }
        // A word that is off isn't listed, so it isn't counted.
        one.push(entry(&b, HighlightSource::Adb, "", "b", 9));
        assert_eq!(t.listed_total(&[&one, &two]), 5);
        assert_eq!(t.listed_total(&[]), 0);
        // Entries that fell off the list still count, as the group's head does.
        let mut big = MatchList::default();
        for i in 0..(aemu_core::MAX_KEPT as u64 + 7) {
            big.push(entry(&a, HighlightSource::Adb, "", "a", i));
        }
        assert_eq!(t.listed_total(&[&big]), aemu_core::MAX_KEPT as u64 + 7);
    }

    #[test]
    fn escape_leaves_the_field_without_applying_the_edit() {
        let ctx = egui::Context::default();
        let mut t = tab(vec![word("abc")]);
        click(&ctx, &mut t, &[], "abc", 0);
        pass(&ctx, &mut t, &[], vec![key(egui::Key::End)]);
        pass(&ctx, &mut t, &[], vec![egui::Event::Text("d".into())]);
        let p = pass(&ctx, &mut t, &[], vec![key(egui::Key::Escape)]);
        assert!(sent(&p.out).is_empty(), "nothing applied");
        let shown = pass(&ctx, &mut t, &[], vec![]).texts;
        assert!(has(&shown, "abc"), "the word as it was: {shown:?}");
        // The new row stays unsent too.
        let mut t = tab(vec![]);
        click(&ctx, &mut t, &[], ADD_WORD, 0);
        pass(&ctx, &mut t, &[], vec![]);
        pass(&ctx, &mut t, &[], vec![egui::Event::Text("x".into())]);
        let mut out = pass(&ctx, &mut t, &[], vec![key(egui::Key::Escape)]).out;
        // egui reports the lost focus for two passes: neither adds it.
        for _ in 0..3 {
            out.extend(pass(&ctx, &mut t, &[], vec![]).out);
        }
        assert!(sent(&out).is_empty(), "{:?}", sent(&out));
        assert!(t.words.is_empty());
        assert!(t.draft.is_some(), "the new row stays, unsent");
        // The same for a sent word.
        let mut t = tab(vec![word("abc")]);
        click(&ctx, &mut t, &[], "abc", 0);
        pass(&ctx, &mut t, &[], vec![key(egui::Key::End)]);
        pass(&ctx, &mut t, &[], vec![egui::Event::Text("d".into())]);
        let mut out = pass(&ctx, &mut t, &[], vec![key(egui::Key::Escape)]).out;
        for _ in 0..3 {
            out.extend(pass(&ctx, &mut t, &[], vec![]).out);
        }
        assert!(sent(&out).is_empty());
        assert_eq!(t.words[0].pattern, "abc");
    }

    #[test]
    fn toggle_meanings_are_visible_text() {
        let shown = texts(&mut tab(vec![word("abc")]), &[]);
        assert!(has(&shown, REGEX) && REGEX == "Regex", "{shown:?}");
        assert!(has(&shown, MATCH_CASE) && MATCH_CASE == "Match case");
    }

    #[test]
    fn a_toggle_that_repeats_a_word_says_so_at_once() {
        let (a, mut app) = (
            HighlightWord {
                regex: true,
                ..word("apple")
            },
            MatchList::default(),
        );
        app.push(entry(
            &a,
            HighlightSource::Logcat,
            "10:00:00",
            "an apple",
            1,
        ));
        let mut t = tab(vec![a, word("apple")]);
        let ctx = egui::Context::default();
        click(&ctx, &mut t, &[&app], REGEX, 1);
        let shown = pass(&ctx, &mut t, &[&app], vec![]).texts;
        assert!(has(&shown, "Already in the list"), "{shown:?}");
        assert_eq!(count(&shown, "Logcat 1"), 1, "one group: {shown:?}");
    }

    #[test]
    fn clearing_a_word_says_how_to_remove_it() {
        let ctx = egui::Context::default();
        let mut t = tab(vec![word("abc")]);
        click(&ctx, &mut t, &[], "abc", 0);
        let mut out = vec![];
        let select_all = egui::Event::Key {
            key: egui::Key::A,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        out.extend(pass(&ctx, &mut t, &[], vec![select_all]).out);
        out.extend(pass(&ctx, &mut t, &[], vec![key(egui::Key::Backspace)]).out);
        out.extend(pass(&ctx, &mut t, &[], vec![key(egui::Key::Enter)]).out);
        let shown = pass(&ctx, &mut t, &[], vec![]).texts;
        assert!(sent(&out).is_empty());
        assert!(has(&shown, REMOVE_HINT), "{shown:?}");
        assert!(has(&shown, "abc"), "the word as it was");
    }

    #[test]
    fn set_state_drops_gone_answers_of_words_no_longer_listed() {
        let (a, b, app, _) = sample();
        let mut t = tab(vec![a.clone(), b.clone()]);
        texts(&mut t, &[&app]);
        assert!(t.gone.keys().any(|(k, _)| *k == a.key()));
        t.set_state(&state(vec![b.clone()]));
        assert!(!t.gone.keys().any(|(k, _)| *k == a.key()));
        assert!(t.gone.keys().any(|(k, _)| *k == b.key()));
    }

    #[test]
    fn empty_states() {
        let mut t = tab(vec![]);
        let shown = texts(&mut t, &[]);
        assert!(has(&shown, EMPTY), "{shown:?}");
        assert!(!has(&shown, NO_MATCHES));
        let mut t = tab(vec![word("a")]);
        let shown = texts(&mut t, &[]);
        assert!(has(&shown, NO_MATCHES), "{shown:?}");
        assert!(!has(&shown, EMPTY));
        // Words that are all off have no matches to list either.
        let mut t = tab(vec![HighlightWord {
            on: false,
            ..word("a")
        }]);
        assert!(has(&texts(&mut t, &[]), NO_MATCHES));
    }

    #[test]
    fn debug_shows_counts_only() {
        let t = tab(vec![word("hunter2-unique")]);
        let text = format!("{t:?}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}
