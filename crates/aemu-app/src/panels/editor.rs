//! The text editor the file viewer is built on: egui's multiline
//! `TextEdit` in code-editor mode, with our own layouter, a line-number
//! gutter, Wrap, Go to line, a Find bar with Replace, and our own undo.
//!
//! The text is untrusted file content. It is laid out as plain text only:
//! control characters are drawn as their visible pictures and invisible
//! format characters (direction overrides, zero-width marks) as `�`, one
//! character for one, so the text itself is never changed by drawing it.
//! Where colours meet, the secret look wins (the shared rules, `secrets`),
//! then the owner's Highlights words, then the syntax colours, which cover
//! the first [`MAX_EDITOR_SYNTAX`] bytes ([`COLOURS_STOP`] says so).
//!
//! The layout is cached: it is made again only when the text, the wrap
//! width, the format, the word list or the look changes, never per pass.
//!
//! Undo is ours (plan decision 4): each change is a step of `(at, old,
//! new)` pieces, at most [`MAX_UNDO_STEPS`] steps holding
//! [`MAX_UNDO_BYTES`], the oldest going first. Replace all and
//! [`TextEditor::replace_text`] (Format, Minify) are one step each. The
//! undo keys are taken before the `TextEdit` sees them.
//!
//! Keys (plan decision 6; ⌘ on macOS, Ctrl elsewhere), while the editor or
//! one of its fields has the focus: F Find, Alt+F Replace, G / Shift+G next
//! and previous match, L Go to line, Z / Shift+Z undo and redo (also
//! Ctrl+Y). ⌘L and ⌘S are claimed ([`shortcuts::claim_keys`]) only while
//! the editor has the focus, so elsewhere they stay Library and Screenshot;
//! ⌘S is left for the host (the file viewer's Save). A focused editor is
//! a focused text field, so the device window keeps every key off the
//! device. Nothing here logs; `Debug` shows lengths only.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the file viewer (file viewer Task 16) hosts the editor"
    )
)]

use super::hexbuf::{GROW_REFUSED, MAX_UNDO_BYTES, MAX_UNDO_STEPS};
use super::highlight::{Lang, Span, line_job, spans_capped};
use super::logbuffer::Hit;
use crate::shortcuts;
use crate::theme::{self, Palette};
use crate::widgets::text_menu_button;
use aemu_core::{
    EDIT_CAP, FindError, FindQuery, FindResult, Highlighter, SECRET_RULES, find_all,
    is_invisible_format, scan_all,
};
use egui::text::{CCursor, CCursorRange, CharIndex, LayoutJob};
use egui::text_edit::TextEditState;
use egui::util::undoer::{Settings as UndoSettings, Undoer};
use egui::{
    Align, Align2, Galley, Id, Key, Label, Modifiers, Popup, RichText, ScrollArea, Sense,
    TextBuffer, TextEdit, TextStyle, Ui, vec2,
};
use std::any::TypeId;
use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

/// Bytes of a text that get syntax colours (plan decision 3).
pub const MAX_EDITOR_SYNTAX: usize = 1024 * 1024;
/// The note shown when the syntax colours stopped early.
pub const COLOURS_STOP: &str = "Colours stop after the first 1 MiB";
/// A text with a line longer than this opens with Wrap on.
const LONG_LINE: usize = 10_000;
/// The text is coloured in pieces of about this size (cut at a line break
/// where there is one), so the Highlights matching is bounded per piece and
/// covers the whole text.
const PIECE: usize = 64 * 1024;
/// The most secrets marked in one text; past it a note says so.
pub const MAX_SECRET_MARKS: usize = 10_000;
/// The ⌘ keys the editor keeps while it has the focus: L Go to line, and
/// S, which its host (the file viewer) takes as Save.
const CLAIMED: &[Key] = &[Key::L, Key::S];

/// What a pass of the editor did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EditorOut {
    /// The text changed in this pass (typing, undo, redo, replace).
    pub changed: bool,
    /// The selected bytes, when something is selected.
    pub selection: Option<Range<usize>>,
}

/// The ids of the editor's parts.
#[derive(Clone, Copy)]
struct Ids {
    edit: Id,
    find: Id,
    with: Id,
    goto: Id,
}

impl Ids {
    fn new(id: Id) -> Self {
        Ids {
            edit: edit_id(id),
            find: id.with("find"),
            with: id.with("replace"),
            goto: goto_id(id),
        }
    }

    fn all(&self) -> [Id; 4] {
        [self.edit, self.find, self.with, self.goto]
    }
}

/// The id of the editor's text field (the one that has the focus while
/// typing).
pub fn edit_id(id: Id) -> Id {
    id.with("edit")
}

/// The id of the Go to line field.
pub fn goto_id(id: Id) -> Id {
    id.with("goto")
}

/// One piece of a change: at byte `at`, `old` became `new`.
struct Op {
    at: usize,
    old: String,
    new: String,
}

impl Op {
    fn held(&self) -> usize {
        self.old.len() + self.new.len()
    }
}

/// One undo step: the pieces of one change, in the order they were made.
struct Step {
    ops: Vec<Op>,
}

impl Step {
    fn held(&self) -> usize {
        self.ops.iter().map(Op::held).sum()
    }
}

/// Undo and redo steps, capped (plan decision 4).
struct History {
    undo: Vec<Step>,
    redo: Vec<Step>,
    /// The undo depth at which the text is as opened; `None` once that state
    /// can't be reached by undo or redo.
    clean_at: Option<usize>,
    /// The bytes the steps hold.
    held: usize,
}

impl History {
    fn new() -> Self {
        History {
            undo: Vec::new(),
            redo: Vec::new(),
            clean_at: Some(0),
            held: 0,
        }
    }

    fn push(&mut self, step: Step) {
        if self.clean_at.is_some_and(|c| c > self.undo.len()) {
            self.clean_at = None;
        }
        for s in self.redo.drain(..) {
            self.held -= s.held();
        }
        self.held += step.held();
        self.undo.push(step);
        while self.undo.len() > MAX_UNDO_STEPS
            || (self.held > MAX_UNDO_BYTES && self.undo.len() > 1)
        {
            let oldest = self.undo.remove(0);
            self.held -= oldest.held();
            self.clean_at = self.clean_at.and_then(|c| c.checked_sub(1));
        }
    }

    fn dirty(&self) -> bool {
        self.clean_at != Some(self.undo.len())
    }

    /// The text as it is now was saved: it is the clean state from now on.
    fn mark_clean(&mut self) {
        self.clean_at = Some(self.undo.len());
    }

    /// Whether the text differs from the clean state; `None` when no undo
    /// depth holds it.
    fn dirty_state(&self) -> Option<bool> {
        self.clean_at.map(|c| c != self.undo.len())
    }
}

/// The text as egui's `TextEdit` edits it: every insert and delete is
/// recorded as an [`Op`] and moves the text's version on.
struct Buf<'a> {
    text: &'a mut String,
    mutable: bool,
    ops: &'a mut Vec<Op>,
    version: &'a Cell<u64>,
    /// An insert was refused because the text would pass `EDIT_CAP`.
    refused: &'a Cell<bool>,
}

impl TextBuffer for Buf<'_> {
    fn is_mutable(&self) -> bool {
        self.mutable
    }

    fn as_str(&self) -> &str {
        self.text
    }

    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        if !self.mutable || text.is_empty() {
            return 0;
        }
        if self.text.len() + text.len() > EDIT_CAP {
            self.refused.set(true);
            return 0;
        }
        let at = byte_at(self.text, char_index.0);
        self.text.insert_str(at, text);
        self.ops.push(Op {
            at,
            old: String::new(),
            new: text.to_owned(),
        });
        self.version.set(self.version.get() + 1);
        text.chars().count()
    }

    fn delete_char_range(&mut self, char_range: Range<CharIndex>) {
        if !self.mutable {
            return;
        }
        let a = byte_at(self.text, char_range.start.0);
        let z = byte_at(self.text, char_range.end.0);
        if a >= z {
            return;
        }
        let old: String = self.text.drain(a..z).collect();
        self.ops.push(Op {
            at: a,
            old,
            new: String::new(),
        });
        self.version.set(self.version.get() + 1);
    }

    fn type_id(&self) -> TypeId {
        TypeId::of::<Buf<'static>>()
    }
}

/// The byte where character `chars` starts (the end past the last).
fn byte_at(text: &str, chars: usize) -> usize {
    if text.is_ascii() {
        return chars.min(text.len());
    }
    text.char_indices()
        .nth(chars)
        .map_or(text.len(), |(b, _)| b)
}

/// The characters before byte `byte` (a char boundary, clamped).
fn chars_before(text: &str, byte: usize) -> usize {
    let byte = floor_boundary(text, byte);
    if text.is_ascii() {
        return byte;
    }
    text.get(..byte).map_or(0, |t| t.chars().count())
}

fn floor_boundary(text: &str, byte: usize) -> usize {
    let mut b = byte.min(text.len());
    while !text.is_char_boundary(b) {
        b -= 1;
    }
    b
}

/// What the layout was made for; a pass with the same key reuses it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LayoutKey {
    version: u64,
    width: u32,
    lang: Lang,
    words: u64,
    dark: bool,
    font: u32,
}

/// The last layout, and what the gutter needs from it.
#[derive(Default)]
struct LayoutCache {
    key: Option<LayoutKey>,
    galley: Option<Arc<Galley>>,
    /// Per row of the galley, its line number, or 0 for a wrapped row.
    row_lines: Vec<u32>,
    lines: u32,
    /// What the colours and secret marking left out.
    cut: Cuts,
}

/// The Find bar's state.
#[derive(Default)]
struct FindBar {
    open: bool,
    replace: bool,
    pattern: String,
    with: String,
    case: bool,
    whole_word: bool,
    regex: bool,
    /// What `result` was found for: the text's version and the query.
    key: Option<(u64, FindQuery)>,
    result: Option<Result<FindResult, FindError>>,
    /// The index of the selected match.
    current: Option<usize>,
    /// A Replace or Replace all that failed, or how many were replaced.
    note: Option<String>,
    /// Put the keyboard in the Find field in the next pass.
    focus: bool,
}

impl FindBar {
    fn query(&self) -> FindQuery {
        FindQuery {
            pattern: self.pattern.clone(),
            case: self.case,
            whole_word: self.whole_word,
            regex: self.regex,
        }
    }

    fn ranges(&self) -> &[Range<usize>] {
        match &self.result {
            Some(Ok(r)) => &r.ranges,
            _ => &[],
        }
    }
}

/// A selection (or cursor) to set in the next pass.
struct Pending {
    range: Range<usize>,
    /// Scroll it into view.
    reveal: bool,
    /// Give the editor the keyboard.
    focus: bool,
}

/// A text editor. See the module docs.
pub struct TextEditor {
    text: String,
    lang: Lang,
    read_only: bool,
    history: History,
    /// Moves on at every change of the text.
    version: Cell<u64>,
    wrap: bool,
    cache: LayoutCache,
    /// How many layouts were made (each change of the key makes one).
    layouts: usize,
    find: FindBar,
    pending: Option<Pending>,
    /// The start of the selection (or the cursor) after the last pass.
    cursor_at: usize,
    /// The selection after the last pass (kept here while the text hasn't
    /// the keyboard, where egui drops it).
    selected: Option<Range<usize>>,
    goto_text: String,
    goto_note: Option<String>,
    /// Open the Go to line field in the next pass.
    goto_open: bool,
    /// Typing was refused at the edit cap; cleared by the next change.
    refused: Cell<bool>,
    /// The scroll offset after the last pass.
    scroll_y: f32,
}

impl fmt::Debug for TextEditor {
    /// Lengths only: the text is file content.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextEditor")
            .field("text_len", &self.text.len())
            .field("lang", &self.lang)
            .field("read_only", &self.read_only)
            .field("undo", &self.history.undo.len())
            .field("dirty", &self.history.dirty())
            .finish()
    }
}

/// What stopped early in a job.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cuts {
    /// The syntax colours ([`COLOURS_STOP`]).
    pub colours: bool,
    /// The secret marking, at [`MAX_SECRET_MARKS`].
    pub secrets: bool,
}

/// The colours of `text` as `lang`, as one job of plain text in `font`:
/// the secret look first, then the Highlights marks of `hl`, then the
/// syntax colours over the first [`MAX_EDITOR_SYNTAX`] bytes. [`Cuts`] says
/// what stopped early. The job's text has the same characters as `text`,
/// the hidden ones drawn visible ([`visible`]).
pub fn editor_job(
    text: &str,
    lang: Lang,
    hl: &Highlighter,
    font: &egui::FontId,
    color: egui::Color32,
    p: &Palette,
) -> (LayoutJob, Cuts) {
    let (spans, colours) = spans_capped(text, lang, MAX_EDITOR_SYNTAX);
    let (hits, secrets) = secret_hits(text);
    let cut = Cuts { colours, secrets };
    let mut job = LayoutJob::default();
    let (mut si, mut hi) = (0, 0);
    let mut from = 0;
    while from < text.len() {
        let end = piece_end(text, from);
        let piece = text.get(from..end).unwrap_or("");
        let colors = clip_spans(&spans, &mut si, from, end);
        let piece_hits = clip_hits(&hits, &mut hi, from, end);
        let marks = if hl.is_empty() {
            Vec::new()
        } else {
            hl.marks(piece)
        };
        let part = line_job(piece, &colors, &piece_hits, &marks, hl, font, color, p);
        for s in &part.sections {
            let shown = part
                .text
                .get(s.byte_range.start.0..s.byte_range.end.0)
                .unwrap_or("");
            job.append(&visible(shown), 0.0, s.format.clone());
        }
        from = end;
    }
    (job, cut)
}

/// The end of the piece that starts at `from`: after the last line break
/// within [`PIECE`] bytes, else at [`PIECE`] bytes (a char boundary).
fn piece_end(text: &str, from: usize) -> usize {
    if text.len() - from <= PIECE {
        return text.len();
    }
    let limit = floor_boundary(text, from + PIECE);
    let window = text.as_bytes().get(from..limit).unwrap_or(&[]);
    match window.iter().rposition(|&b| b == b'\n') {
        Some(k) => from + k + 1,
        None if limit > from => limit,
        // A piece always moves on: past the character at `from`.
        None => {
            from + text
                .get(from..)
                .and_then(|t| t.chars().next())
                .map_or(1, char::len_utf8)
        }
    }
}

/// The spans that fall in `from..end`, cut to it and made relative to it.
/// `si` moves on through `spans` (in order) from piece to piece.
fn clip_spans(spans: &[Span], si: &mut usize, from: usize, end: usize) -> Vec<Span> {
    while spans.get(*si).is_some_and(|(r, _)| r.end <= from) {
        *si += 1;
    }
    let mut out = Vec::new();
    for (r, role) in spans.iter().skip(*si) {
        if r.start >= end {
            break;
        }
        let (a, z) = (r.start.max(from), r.end.min(end));
        if z > a {
            out.push((a - from..z - from, *role));
        }
    }
    out
}

/// As [`clip_spans`] for secret hits.
fn clip_hits(hits: &[Hit], hi: &mut usize, from: usize, end: usize) -> Vec<Hit> {
    while hits.get(*hi).is_some_and(|h| h.end <= from) {
        *hi += 1;
    }
    let mut out = Vec::new();
    for h in hits.iter().skip(*hi) {
        if h.start >= end {
            break;
        }
        let (a, z) = (h.start.max(from), h.end.min(end));
        if z > a {
            out.push(Hit {
                start: a - from,
                end: z - from,
                label: h.label,
            });
        }
    }
    out
}

/// Every secret in `text`, in order and not overlapping, at most
/// [`MAX_SECRET_MARKS`]: the shared rules over the whole text in one pass
/// each (`scan_all`; no windows, so none is lost at an edge, and no
/// per-window cap). The flag says the cap cut.
fn secret_hits(text: &str) -> (Vec<Hit>, bool) {
    let (hits, cut) = scan_all(text, MAX_SECRET_MARKS);
    let hits = hits
        .into_iter()
        .map(|h| Hit {
            start: h.start,
            end: h.end,
            label: SECRET_RULES
                .iter()
                .find(|r| r.id == h.rule)
                .map_or("Secret", |r| r.label),
        })
        .collect();
    (hits, cut)
}

/// The note shown when secret marking stopped at [`MAX_SECRET_MARKS`].
fn secrets_cut_note() -> String {
    format!(
        "Secret marking stopped after {}",
        matches_text(MAX_SECRET_MARKS, false)
    )
}

/// `s` with each hidden character replaced by one visible character: C0
/// controls (but line breaks and tabs) by their control pictures, DEL by
/// `␡`, other controls and invisible format characters by `�`.
fn visible(s: &str) -> Cow<'_, str> {
    let hidden = |c: char| (c.is_control() && c != '\n' && c != '\t') || is_invisible_format(c);
    if !s.chars().any(hidden) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .map(|c| match c {
                '\n' | '\t' => c,
                '\u{7f}' => '\u{2421}',
                c if (c as u32) < 0x20 => char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}'),
                c if hidden(c) => '\u{fffd}',
                c => c,
            })
            .collect(),
    )
}

/// The line number of each row of `g` (0 for a wrapped row), and the count
/// of lines.
fn row_lines(g: &Galley) -> (Vec<u32>, u32) {
    let mut line = 1u32;
    let mut starts = true;
    let rows = g
        .rows
        .iter()
        .map(|r| {
            let n = if starts { line } else { 0 };
            starts = r.ends_with_newline;
            if starts {
                line = line.saturating_add(1);
            }
            n
        })
        .collect();
    (rows, line)
}

/// "3 matches", "1 match", "100 000+ matches".
fn matches_text(n: usize, more: bool) -> String {
    let digits = n.to_string();
    let mut grouped = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(' ');
        }
        grouped.push(d);
    }
    match (n, more) {
        (0, _) => "No matches".to_owned(),
        (1, false) => "1 match".to_owned(),
        (_, false) => format!("{grouped} matches"),
        (_, true) => format!("{grouped}+ matches"),
    }
}

/// Small muted text: a meaning or a reason, under what it explains.
fn small_note(ui: &mut Ui, text: &str) {
    let color = theme::palette_of(ui).muted;
    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
}

impl TextEditor {
    /// An editor over `text` coloured as `lang`. A `read_only` one can be
    /// selected, copied and searched, never changed.
    pub fn new(text: String, lang: Lang, read_only: bool) -> TextEditor {
        let wrap = text.split('\n').any(|l| l.len() > LONG_LINE);
        TextEditor {
            text,
            lang,
            read_only,
            history: History::new(),
            version: Cell::new(0),
            wrap,
            cache: LayoutCache::default(),
            layouts: 0,
            find: FindBar::default(),
            pending: None,
            cursor_at: 0,
            selected: None,
            goto_text: String::new(),
            goto_note: None,
            goto_open: false,
            refused: Cell::new(false),
            scroll_y: 0.0,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The text can be selected and copied, never changed.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The text differs from the one opened (or last saved).
    pub fn is_dirty(&self) -> bool {
        self.history.dirty()
    }

    /// The text as it is now was saved: no longer dirty (undo still
    /// reaches the earlier text, which is dirty again).
    pub fn mark_saved(&mut self) {
        self.history.mark_clean();
    }

    /// Something other than the text as it is now was saved (edits were
    /// typed while it saved): no undo depth is clean any more, and
    /// [`dirty_state`](Self::dirty_state) is `None` until the next save.
    pub fn forget_clean(&mut self) {
        self.history.clean_at = None;
    }

    /// Whether the text differs from the one opened or last saved; `None`
    /// when no undo depth holds that text, so only a compare of the bytes
    /// can tell.
    pub fn dirty_state(&self) -> Option<bool> {
        self.history.dirty_state()
    }

    /// Moves on at every change of the text.
    pub fn version(&self) -> u64 {
        self.version.get()
    }

    /// Selects line `line` (1 is the first; 0 counts as 1, past the end is
    /// the last line), scrolls to it and gives the editor the keyboard.
    pub fn go_to_line(&mut self, line: u32) {
        let range = self.line_range(line);
        self.select(range);
    }

    /// Puts the cursor at column `column` (characters, 1 is the first; 0
    /// counts as 1, past the end is the line's end) of line `line` (as
    /// [`go_to_line`](Self::go_to_line) counts it), scrolls to it and gives
    /// the editor the keyboard: an assembler error's place (M7 F19).
    pub fn go_to_line_column(&mut self, line: u32, column: u32) {
        let range = self.line_range(line);
        let text = self.text.get(range.clone()).unwrap_or_default();
        let at = range.start + byte_at(text, column.max(1) as usize - 1);
        self.select(at..at);
    }

    /// The bytes of line `line` (1 is the first; 0 counts as 1, past the
    /// end is the last line), without its line feed.
    fn line_range(&self, line: u32) -> Range<usize> {
        let want = line.max(1) as usize;
        let mut start = 0;
        let mut n = 1;
        while n < want {
            match self.text.get(start..).and_then(|t| t.find('\n')) {
                Some(k) => {
                    start += k + 1;
                    n += 1;
                }
                None => break,
            }
        }
        let end = self
            .text
            .get(start..)
            .and_then(|t| t.find('\n'))
            .map_or(self.text.len(), |k| start + k);
        start..end
    }

    /// Puts the cursor at byte `byte` (clamped, at a character), scrolls to
    /// it and gives the editor the keyboard.
    pub fn go_to_offset(&mut self, byte: usize) {
        let at = floor_boundary(&self.text, byte);
        self.select(at..at);
    }

    fn select(&mut self, range: Range<usize>) {
        self.pending = Some(Pending {
            range,
            reveal: true,
            focus: true,
        });
    }

    /// Colours the text as `lang` from now on.
    pub fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
    }

    /// Replaces the whole text (Format, Minify) as one undo step. Nothing
    /// happens in a read-only editor or past the edit cap.
    pub fn replace_text(&mut self, text: String) {
        if self.read_only {
            return;
        }
        if text.len() > EDIT_CAP && text.len() > self.text.len() {
            // Said under the toolbar until the next change.
            self.refused.set(true);
            return;
        }
        let keep = self.cursor_at.min(text.len());
        if self.set_text(text) {
            let at = floor_boundary(&self.text, keep);
            self.pending = Some(Pending {
                range: at..at,
                reveal: false,
                focus: false,
            });
        }
    }

    /// Makes `new` the text as one undo step of the part that differs
    /// (common prefix and suffix left out). Whether anything changed.
    fn set_text(&mut self, new: String) -> bool {
        let (a, b) = (self.text.as_bytes(), new.as_bytes());
        let mut pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        while !new.is_char_boundary(pre) || !self.text.is_char_boundary(pre) {
            pre -= 1;
        }
        let room = a.len().min(b.len()) - pre;
        let mut suf = a
            .iter()
            .rev()
            .zip(b.iter().rev())
            .take(room)
            .take_while(|(x, y)| x == y)
            .count();
        while !self.text.is_char_boundary(a.len() - suf) || !new.is_char_boundary(b.len() - suf) {
            suf -= 1;
        }
        if pre == a.len() && pre == b.len() {
            return false;
        }
        let old = self.text.get(pre..a.len() - suf).unwrap_or("").to_owned();
        let put = new.get(pre..b.len() - suf).unwrap_or("").to_owned();
        self.text = new;
        self.history.push(Step {
            ops: vec![Op {
                at: pre,
                old,
                new: put,
            }],
        });
        self.bump();
        true
    }

    fn bump(&mut self) {
        self.version.set(self.version.get() + 1);
        self.refused.set(false);
    }

    /// Undoes the newest step; whether there was one.
    fn undo(&mut self) -> bool {
        let Some(step) = self.history.undo.pop() else {
            return false;
        };
        for op in step.ops.iter().rev() {
            self.text
                .replace_range(op.at..op.at + op.new.len(), &op.old);
        }
        let at = step.ops.first().map_or(0, |op| op.at + op.old.len());
        self.history.redo.push(step);
        self.after_history(at);
        true
    }

    /// [`undo`](Self::undo), as Cmd/Ctrl+Z would, for tests.
    #[cfg(test)]
    pub(crate) fn undo_step(&mut self) -> bool {
        self.undo()
    }

    /// Redoes the newest undone step; whether there was one.
    fn redo(&mut self) -> bool {
        let Some(step) = self.history.redo.pop() else {
            return false;
        };
        for op in &step.ops {
            self.text
                .replace_range(op.at..op.at + op.old.len(), &op.new);
        }
        let at = step.ops.last().map_or(0, |op| op.at + op.new.len());
        self.history.undo.push(step);
        self.after_history(at);
        true
    }

    fn after_history(&mut self, at: usize) {
        self.bump();
        let at = floor_boundary(&self.text, at);
        self.pending = Some(Pending {
            range: at..at,
            reveal: true,
            focus: false,
        });
    }

    fn open_find(&mut self, replace: bool) {
        self.find.open = true;
        self.find.replace = replace;
        self.find.focus = true;
    }

    /// Selects the next match (after the last one, the first).
    fn find_next(&mut self) {
        let n = self.find.ranges().len();
        if n == 0 {
            return;
        }
        let i = match self.find.current {
            Some(i) => (i + 1) % n,
            None => self.first_match_from(self.cursor_at),
        };
        self.show_match(i);
    }

    /// Selects the previous match (before the first one, the last).
    fn find_prev(&mut self) {
        let n = self.find.ranges().len();
        if n == 0 {
            return;
        }
        let i = match self.find.current {
            Some(i) => (i + n - 1) % n,
            None => self.first_match_from(self.cursor_at),
        };
        self.show_match(i);
    }

    /// The first match that starts at or after `at` (else the first).
    fn first_match_from(&self, at: usize) -> usize {
        let r = self.find.ranges();
        let i = r.partition_point(|m| m.start < at);
        if i < r.len() { i } else { 0 }
    }

    fn show_match(&mut self, i: usize) {
        if let Some(r) = self.find.ranges().get(i).cloned() {
            self.find.current = Some(i);
            self.pending = Some(Pending {
                range: r,
                reveal: true,
                focus: false,
            });
        }
    }

    /// Finds again when the text or the query changed. A new query selects
    /// its first match from the cursor; a changed text keeps the place.
    fn refresh_find(&mut self) {
        if !self.find.open {
            return;
        }
        let q = self.find.query();
        let version = self.version.get();
        let fresh = match &self.find.key {
            Some((v, old)) if *old == q => *v == version,
            _ => {
                self.find.result = None;
                self.find.current = None;
                false
            }
        };
        if fresh {
            return;
        }
        let new_query = self.find.result.is_none();
        self.find.result = Some(find_all(&self.text, &q));
        self.find.key = Some((version, q));
        let n = self.find.ranges().len();
        if n == 0 {
            self.find.current = None;
        } else if new_query {
            let i = self.first_match_from(self.cursor_at);
            self.show_match(i);
        } else {
            self.find.current = self.find.current.map(|i| i.min(n - 1));
        }
    }

    /// Replaces the selected match and moves to the next.
    fn replace_one(&mut self) {
        if self.read_only {
            return;
        }
        let Some(range) = self
            .find
            .current
            .and_then(|i| self.find.ranges().get(i).cloned())
        else {
            return;
        };
        let q = self.find.query();
        match aemu_core::replace_one(&self.text, range.clone(), &q, &self.find.with) {
            Ok(new) => {
                let grown = new.len() as isize - self.text.len() as isize;
                self.set_text(new);
                self.find.note = None;
                self.cursor_at = (range.end as isize + grown).max(0) as usize;
                // Found again from just after the replaced text.
                self.find.key = None;
            }
            Err(e) => self.find.note = Some(e.to_string()),
        }
    }

    /// Replaces every match as one undo step.
    fn replace_all(&mut self) {
        if self.read_only || !matches!(self.find.result, Some(Ok(_))) {
            return;
        }
        let q = self.find.query();
        match aemu_core::replace_all(&self.text, &q, &self.find.with) {
            Ok((new, count)) => {
                self.set_text(new);
                self.find.note = Some(match count {
                    1 => "Replaced 1".to_owned(),
                    n => format!("Replaced {n}"),
                });
                self.find.key = None;
            }
            Err(e) => self.find.note = Some(e.to_string()),
        }
    }

    /// The cursor's byte (the selection's moving end), from egui's state.
    fn cursor(&self, ctx: &egui::Context, id: Id) -> Option<usize> {
        let state = TextEditState::load(ctx, edit_id(id))?;
        let range = state.cursor.char_range()?;
        Some(byte_at(&self.text, range.primary.index.0))
    }

    /// The editor: toolbar, Find bar and the text with its line numbers.
    pub fn show(&mut self, ui: &mut Ui, id: Id, hl: &Highlighter) -> EditorOut {
        let ids = Ids::new(id);
        let ctx = ui.ctx().clone();
        for part in ids.all() {
            shortcuts::claim_keys(&ctx, part, CLAIMED);
        }
        let focused = ctx.memory(|m| m.focused());
        let mut changed = false;
        if focused.is_some_and(|f| ids.all().contains(&f)) {
            changed |= self.take_keys(ui, focused == Some(ids.edit));
        }
        self.toolbar(ui, ids);
        // Found before the bar shows the count, and again after a typed
        // pattern or a Replace, before the text shows the selection.
        self.refresh_find();
        if self.find.open {
            changed |= self.find_bar(ui, ids);
        }
        self.refresh_find();
        let (edited, selection) = self.text_area(ui, ids, hl);
        changed |= edited;
        EditorOut { changed, selection }
    }

    /// The editor's keys of this pass, consumed (decision 6). Undo and redo
    /// only while the text has the keyboard (a field keeps its own).
    fn take_keys(&mut self, ui: &mut Ui, in_text: bool) -> bool {
        let cmd = Modifiers::COMMAND;
        let shift_cmd = Modifiers::COMMAND | Modifiers::SHIFT;
        let alt_cmd = Modifiers::COMMAND | Modifiers::ALT;
        // The most specific first: an extra Shift or Alt matches a plain
        // pattern too.
        let (replace, find, prev, next, goto) = ui.input_mut(|i| {
            (
                i.consume_key(alt_cmd, Key::F),
                i.consume_key(cmd, Key::F),
                i.consume_key(shift_cmd, Key::G),
                i.consume_key(cmd, Key::G),
                i.consume_key(cmd, Key::L),
            )
        });
        let (redo, undo) = if in_text {
            ui.input_mut(|i| {
                let redo = i.consume_key(shift_cmd, Key::Z)
                    | i.consume_key(Modifiers::CTRL, Key::Y)
                    | i.consume_key(cmd, Key::Y);
                (redo, i.consume_key(cmd, Key::Z))
            })
        } else {
            (false, false)
        };
        if replace || find {
            // Only the text's own selection seeds the pattern; from a field
            // of the bar the keys just go to the Find field.
            if in_text && let Some(sel) = self.selected_text(ui) {
                self.find.pattern = sel;
            }
            self.open_find(replace || (self.find.open && self.find.replace));
        }
        if prev {
            self.find_prev();
        }
        if next {
            self.find_next();
        }
        if goto {
            self.goto_open = true;
        }
        let mut changed = false;
        if !self.read_only {
            if undo {
                changed |= self.undo();
            }
            if redo {
                changed |= self.redo();
            }
        }
        changed
    }

    /// The selected text when it is short and on one line (for Find).
    fn selected_text(&self, ui: &Ui) -> Option<String> {
        let id = ui.memory(|m| m.focused())?;
        let state = TextEditState::load(ui.ctx(), id)?;
        let [a, z] = state.cursor.char_range()?.sorted_cursors();
        let (a, z) = (
            byte_at(&self.text, a.index.0),
            byte_at(&self.text, z.index.0),
        );
        let s = self.text.get(a..z)?;
        (!s.is_empty() && s.len() <= 200 && !s.contains('\n')).then(|| s.to_owned())
    }

    fn toolbar(&mut self, ui: &mut Ui, ids: Ids) {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.wrap, "Wrap");
            let lines = self.cache.lines.max(1);
            let menu = text_menu_button(ui, "Go to line", |ui| {
                ui.label(format!("Line (1–{lines})"));
                let field = ui.add(
                    TextEdit::singleline(&mut self.goto_text)
                        .id(ids.goto)
                        .desired_width(100.0),
                );
                if std::mem::take(&mut self.goto_open) {
                    field.request_focus();
                }
                let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if ui.button("Go").clicked() || enter {
                    match self.goto_text.trim().parse::<u32>() {
                        Ok(n) if n >= 1 && n <= lines => {
                            self.goto_note = None;
                            self.go_to_line(n);
                            ui.close();
                        }
                        _ => {
                            self.goto_note = Some(format!("Type a line number from 1 to {lines}."))
                        }
                    }
                }
                if let Some(note) = &self.goto_note {
                    small_note(ui, note);
                }
            });
            if self.goto_open {
                Popup::open_id(ui.ctx(), Popup::default_response_id(&menu.response));
            }
            if ui.button("Find").clicked() {
                let replace = self.find.replace;
                self.open_find(replace);
            }
        });
        // A text past the cap is known before its layout; a tokenizer that
        // ran out of steps is known after it (the layout asks for a repaint).
        if self.text.len() > MAX_EDITOR_SYNTAX || self.cache.cut.colours {
            small_note(ui, COLOURS_STOP);
        }
        if self.cache.cut.secrets {
            small_note(ui, &secrets_cut_note());
        }
        if self.refused.get() {
            small_note(
                ui,
                &format!("{GROW_REFUSED}: the text is at the 4 MiB edit limit."),
            );
        }
    }

    /// The Find bar; whether the text changed (Replace).
    fn find_bar(&mut self, ui: &mut Ui, ids: Ids) -> bool {
        let before = self.version.get();
        ui.horizontal_wrapped(|ui| {
            let field = ui.add(
                TextEdit::singleline(&mut self.find.pattern)
                    .id(ids.find)
                    .hint_text("Find")
                    .desired_width(180.0),
            );
            if std::mem::take(&mut self.find.focus) {
                field.request_focus();
            }
            if field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                self.find_next();
            }
            ui.checkbox(&mut self.find.case, "Case");
            ui.checkbox(&mut self.find.whole_word, "Whole word");
            ui.checkbox(&mut self.find.regex, "Regex");
            let any = !self.find.ranges().is_empty();
            if ui.add_enabled(any, egui::Button::new("Previous")).clicked() {
                self.find_prev();
            }
            if ui.add_enabled(any, egui::Button::new("Next")).clicked() {
                self.find_next();
            }
            if ui.button("Close").clicked() {
                self.find.open = false;
            }
            if let Some(Ok(r)) = &self.find.result
                && !self.find.pattern.is_empty()
            {
                ui.label(matches_text(r.ranges.len(), r.more));
            }
        });
        if self.find.replace && !self.read_only {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.find.with)
                        .id(ids.with)
                        .hint_text("Replace with")
                        .desired_width(180.0),
                );
                let any = self.find.current.is_some();
                if ui.add_enabled(any, egui::Button::new("Replace")).clicked() {
                    self.replace_one();
                }
                let all = !self.find.ranges().is_empty();
                if ui
                    .add_enabled(all, egui::Button::new("Replace all"))
                    .clicked()
                {
                    self.replace_all();
                }
            });
        }
        if let Some(Err(e)) = &self.find.result {
            small_note(ui, &e.to_string());
        }
        if let Some(note) = &self.find.note {
            small_note(ui, note);
        }
        self.version.get() != before
    }

    /// The text with its line numbers in one scroll area; whether the text
    /// changed, and the selection.
    fn text_area(
        &mut self,
        ui: &mut Ui,
        ids: Ids,
        hl: &Highlighter,
    ) -> (bool, Option<Range<usize>>) {
        let ctx = ui.ctx().clone();
        // egui's TextEdit keeps its own undo copies of the whole text (up to
        // 100). Ours is the only undo, so its undoer may keep none: with
        // `max_undos` 0 every copy it takes is dropped at once. (It still
        // clones the text to compare while the field has the keyboard; that
        // is inside egui's event handling and can't be turned off.)
        let mut state = TextEditState::load(&ctx, ids.edit).unwrap_or_default();
        state.set_undoer(Undoer::with_settings(UndoSettings {
            max_undos: 0,
            ..UndoSettings::default()
        }));
        if let Some(p) = &self.pending {
            let a = CCursor::new(chars_before(&self.text, p.range.start));
            let z = CCursor::new(chars_before(&self.text, p.range.end));
            state.cursor.set_char_range(Some(CCursorRange::two(a, z)));
            self.selected = Some(p.range.clone());
        }
        state.store(&ctx, ids.edit);
        if self.pending.as_ref().is_some_and(|p| p.focus) {
            ctx.memory_mut(|m| m.request_focus(ids.edit));
        }
        let font = TextStyle::Monospace.resolve(ui.style());
        let digit = ui.fonts_mut(|f| f.glyph_width(&font, '0'));
        let digits = self.cache.lines.max(1).to_string().len() as f32;
        let gutter = digits * digit + 12.0;
        let palette = theme::palette_of(ui);
        let text_color = ui.visuals().text_color();
        let view_w = ui.available_width();
        let area = if self.wrap {
            ScrollArea::vertical()
        } else {
            ScrollArea::both()
        };
        let mut ops: Vec<Op> = Vec::new();
        let Self {
            text,
            read_only,
            version,
            wrap,
            cache,
            layouts,
            refused,
            lang,
            pending,
            selected,
            ..
        } = self;
        let (wrap, lang) = (*wrap, *lang);
        let reveal = pending.take().filter(|p| p.reveal).map(|p| p.range.start);
        let scrolled = area
            .id_salt(ids.edit.with("scroll"))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    let (gutter_rect, _) =
                        ui.allocate_exact_size(vec2(gutter, 1.0), Sense::hover());
                    let mut layouter = |ui: &Ui, buf: &dyn TextBuffer, wrap_width: f32| {
                        let width = if wrap { wrap_width } else { f32::INFINITY };
                        let key = LayoutKey {
                            version: version.get(),
                            width: width.to_bits(),
                            lang,
                            words: hl.generation(),
                            dark: ui.visuals().dark_mode,
                            font: font.size.to_bits(),
                        };
                        if cache.key == Some(key)
                            && let Some(g) = &cache.galley
                        {
                            return Arc::clone(g);
                        }
                        let (mut job, cut) =
                            editor_job(buf.as_str(), lang, hl, &font, text_color, &palette);
                        job.wrap.max_width = width;
                        let galley = ui.fonts_mut(|f| f.layout_job(job));
                        let (rows, lines) = row_lines(&galley);
                        if cut != cache.cut || lines != cache.lines {
                            // The note and the gutter's width follow.
                            ui.ctx().request_repaint();
                        }
                        *cache = LayoutCache {
                            key: Some(key),
                            galley: Some(Arc::clone(&galley)),
                            row_lines: rows,
                            lines,
                            cut,
                        };
                        *layouts += 1;
                        galley
                    };
                    let mut buf = Buf {
                        text,
                        mutable: !*read_only,
                        ops: &mut ops,
                        version,
                        refused,
                    };
                    let width = (view_w - gutter - 8.0).max(40.0);
                    let out = TextEdit::multiline(&mut buf)
                        .id(ids.edit)
                        .code_editor()
                        .frame(egui::Frame::NONE)
                        .desired_width(width)
                        .desired_rows(1)
                        .layouter(&mut layouter)
                        .show(ui);
                    if let Some(at) = reveal {
                        let ci = chars_before(buf.text, at);
                        let rect = out
                            .galley
                            .pos_from_cursor(CCursor::new(ci))
                            .translate(out.galley_pos.to_vec2());
                        ui.scroll_to_rect(rect, Some(Align::Center));
                    }
                    paint_gutter(
                        ui,
                        gutter_rect.right(),
                        &out,
                        &cache.row_lines,
                        &font,
                        &palette,
                    );
                    // egui keeps the selection while the text hasn't the
                    // keyboard (a Find field has it) but paints it only with
                    // the keyboard: the found match gets an outline then.
                    // (It even drops it to a cursor then, so the selection is
                    // kept here too.)
                    let has_focus = ui.memory(|m| m.has_focus(ids.edit));
                    let text_now: &str = buf.text;
                    if has_focus {
                        out.cursor_range.map(|r| {
                            let [a, z] = r.sorted_cursors();
                            byte_at(text_now, a.index.0)..byte_at(text_now, z.index.0)
                        })
                    } else {
                        let kept = selected.clone().filter(|r| {
                            r.start <= r.end
                                && text_now.is_char_boundary(r.start)
                                && text_now.is_char_boundary(r.end)
                        });
                        if let Some(r) = kept.clone().filter(|r| !r.is_empty()) {
                            let a = CCursor::new(chars_before(text_now, r.start));
                            let z = CCursor::new(chars_before(text_now, r.end));
                            outline(ui, &out, CCursorRange::two(a, z), &palette);
                        }
                        kept
                    }
                })
                .inner
            });
        self.scroll_y = scrolled.state.clamped_offset().y;
        let selection = scrolled.inner;
        if let Some(r) = &selection {
            self.cursor_at = r.start;
        }
        self.selected = selection.clone();
        let edited = !ops.is_empty();
        if edited {
            self.history.push(Step { ops });
            self.refused.set(false);
        }
        (edited, selection.filter(|r| !r.is_empty()))
    }
}

/// An outline around the selection `r` (its first row's part when it spans
/// rows), for a selection egui doesn't paint.
fn outline(ui: &Ui, out: &egui::text_edit::TextEditOutput, r: CCursorRange, p: &Palette) {
    let [a, z] = r.sorted_cursors();
    let at = out.galley_pos.to_vec2();
    let start = out.galley.pos_from_cursor(a).translate(at);
    let end = out.galley.pos_from_cursor(z).translate(at);
    let right = if (end.min.y - start.min.y).abs() < 0.5 {
        end.max.x
    } else {
        out.galley_pos.x + out.galley.rect.max.x
    };
    let rect = egui::Rect::from_min_max(
        start.min,
        egui::pos2(right.max(start.max.x + 2.0), start.max.y),
    );
    ui.painter().rect_stroke(
        rect.expand(1.0),
        2.0,
        egui::Stroke::new(1.5, p.accent),
        egui::StrokeKind::Outside,
    );
}

/// The line numbers of the rows on screen, right-aligned left of the text.
fn paint_gutter(
    ui: &Ui,
    right: f32,
    out: &egui::text_edit::TextEditOutput,
    row_lines: &[u32],
    font: &egui::FontId,
    p: &Palette,
) {
    let clip = ui.clip_rect();
    let origin = out.galley_pos;
    let rows = &out.galley.rows;
    let first = rows.partition_point(|r| origin.y + r.rect().max.y < clip.min.y);
    let painter = ui.painter();
    for (row, n) in rows.iter().zip(row_lines).skip(first) {
        let top = origin.y + row.rect().min.y;
        if top > clip.max.y {
            break;
        }
        if *n > 0 {
            painter.text(
                egui::pos2(right - 6.0, top),
                Align2::RIGHT_TOP,
                n.to_string(),
                font.clone(),
                p.muted,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::DARK;
    use egui::{Context, Event, Key, Modifiers, Shape};

    fn collect_text(shape: &Shape, out: &mut String) {
        match shape {
            Shape::Text(t) => {
                out.push_str(t.galley.text());
                out.push('\n');
            }
            Shape::Vec(v) => v.iter().for_each(|s| collect_text(s, out)),
            _ => {}
        }
    }

    fn key(k: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key: k,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    const ID: &str = "editor";

    /// One pass of the editor in a 700×400 window: its output and every
    /// text it drew.
    fn pass(
        ctx: &Context,
        ed: &mut TextEditor,
        hl: &Highlighter,
        events: Vec<Event>,
    ) -> (EditorOut, String) {
        let mut input = crate::panels::table::testing::input((700.0, 400.0), events);
        input.focused = true;
        let mut out = EditorOut::default();
        let mut output = ctx.run_ui(input, |ui| {
            out = ed.show(ui, Id::unique(ID), hl);
        });
        output.textures_delta.clear();
        let mut text = String::new();
        for s in &output.shapes {
            collect_text(&s.shape, &mut text);
        }
        (out, text)
    }

    /// The editor drawn, then its text field given the keyboard.
    fn focused(ctx: &Context, ed: &mut TextEditor, hl: &Highlighter) {
        pass(ctx, ed, hl, vec![]);
        ctx.memory_mut(|m| m.request_focus(edit_id(Id::unique(ID))));
        pass(ctx, ed, hl, vec![]);
        assert!(ctx.text_edit_focused());
    }

    #[test]
    fn typing_marks_dirty_and_undo_restores() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("abc".into(), Lang::Plain, false);
        focused(&ctx, &mut ed, &hl);
        assert!(!ed.is_dirty());
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![Event::Text("x".into())]);
        assert!(out.changed);
        assert_eq!(ed.text(), "abcx");
        assert!(ed.is_dirty());
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![key(Key::Z, Modifiers::COMMAND)]);
        assert!(out.changed);
        assert_eq!(ed.text(), "abc");
        assert!(!ed.is_dirty());
        // Shift+Cmd+Z and Ctrl+Y redo.
        let redo = Modifiers::COMMAND | Modifiers::SHIFT;
        pass(&ctx, &mut ed, &hl, vec![key(Key::Z, redo)]);
        assert_eq!(ed.text(), "abcx");
        assert!(ed.is_dirty());
        pass(&ctx, &mut ed, &hl, vec![key(Key::Z, Modifiers::COMMAND)]);
        assert_eq!(ed.text(), "abc");
        pass(&ctx, &mut ed, &hl, vec![key(Key::Y, Modifiers::CTRL)]);
        assert_eq!(ed.text(), "abcx");
    }

    #[test]
    fn replace_all_is_one_undo_step() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a a a".into(), Lang::Plain, false);
        ed.open_find(true);
        ed.find.pattern = "a".into();
        ed.find.with = "bb".into();
        pass(&ctx, &mut ed, &hl, vec![]);
        ed.replace_all();
        assert_eq!(ed.text(), "bb bb bb");
        assert!(ed.is_dirty());
        ed.undo();
        assert_eq!(ed.text(), "a a a");
        assert!(!ed.is_dirty());
    }

    #[test]
    fn format_is_one_undo_step() {
        let mut ed = TextEditor::new("{\"a\":1}".into(), Lang::Json, false);
        ed.replace_text("{\n  \"a\": 1\n}".into());
        assert!(ed.is_dirty());
        ed.undo();
        assert_eq!(ed.text(), "{\"a\":1}");
        assert!(!ed.is_dirty());
    }

    #[test]
    fn find_counts_and_next_selects() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a a a".into(), Lang::Plain, false);
        ed.open_find(false);
        ed.find.pattern = "a".into();
        let (out, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(drawn.contains("3 matches"), "{drawn}");
        assert_eq!(out.selection, Some(0..1));
        ed.find_next();
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, Some(2..3));
        ed.find_next();
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, Some(4..5));
        // Next wraps; Previous goes back.
        ed.find_next();
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, Some(0..1));
        ed.find_prev();
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, Some(4..5));
        // Case.
        ed.find.pattern = "A".into();
        ed.find.case = true;
        let (_, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(drawn.contains("No matches"), "{drawn}");
    }

    #[test]
    fn find_keys_open_the_bar_and_move() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a a a".into(), Lang::Plain, false);
        focused(&ctx, &mut ed, &hl);
        pass(&ctx, &mut ed, &hl, vec![key(Key::F, Modifiers::COMMAND)]);
        assert!(ed.find.open);
        assert!(!ed.find.replace);
        ed.find.pattern = "a".into();
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, Some(0..1));
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![key(Key::G, Modifiers::COMMAND)]);
        assert_eq!(out.selection, Some(2..3));
        let back = Modifiers::COMMAND | Modifiers::SHIFT;
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![key(Key::G, back)]);
        assert_eq!(out.selection, Some(0..1));
        let replace = Modifiers::COMMAND | Modifiers::ALT;
        pass(&ctx, &mut ed, &hl, vec![key(Key::F, replace)]);
        assert!(ed.find.replace);
    }

    #[test]
    fn invalid_regex_shows_reason() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a (b)".into(), Lang::Plain, false);
        ed.open_find(true);
        ed.find.regex = true;
        ed.find.pattern = "(".into();
        let (out, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(drawn.contains("Not a valid pattern"), "{drawn}");
        assert_eq!(out.selection, None);
        ed.replace_all();
        assert_eq!(ed.text(), "a (b)");
        assert!(!ed.is_dirty());
    }

    #[test]
    fn read_only_ignores_typing() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("abc".into(), Lang::Plain, true);
        focused(&ctx, &mut ed, &hl);
        let events = vec![
            Event::Text("x".into()),
            key(Key::Backspace, Modifiers::NONE),
            key(Key::Enter, Modifiers::NONE),
        ];
        let (out, _) = pass(&ctx, &mut ed, &hl, events);
        assert!(!out.changed);
        assert_eq!(ed.text(), "abc");
        assert!(!ed.is_dirty());
        ed.replace_text("other".into());
        assert_eq!(ed.text(), "abc");
        // Nothing is replaced in a read-only text.
        ed.open_find(true);
        ed.find.pattern = "a".into();
        ed.find.with = "z".into();
        pass(&ctx, &mut ed, &hl, vec![]);
        ed.replace_all();
        assert_eq!(ed.text(), "abc");
    }

    const TOKEN: &str = "ghp_0123456789abcdefghijABCDEFGHIJklmnop"; // secret-scan:allow

    #[test]
    fn secret_look_wins_over_syntax() {
        let hl = Highlighter::empty();
        let text = format!("a = 1\ntoken = \"{TOKEN}\"\n");
        let font = egui::FontId::monospace(12.0);
        let (job, cut) = editor_job(&text, Lang::Ini, &hl, &font, DARK.text, &DARK);
        assert_eq!(cut, Cuts::default());
        assert_eq!(job.text, text);
        let at = text.find(TOKEN).unwrap();
        let section = job
            .sections
            .iter()
            .find(|s| s.byte_range.start.0 <= at && at < s.byte_range.end.0)
            .unwrap();
        assert_eq!(section.format.background, DARK.warn);
        assert_eq!(section.format.color, DARK.on_accent);
        // A key outside the secret keeps its syntax colour.
        let key_at = 0;
        let key = job
            .sections
            .iter()
            .find(|s| s.byte_range.start.0 <= key_at && key_at < s.byte_range.end.0)
            .unwrap();
        assert_eq!(key.format.color, DARK.accent);
    }

    #[test]
    fn hidden_characters_are_drawn_visible() {
        let hl = Highlighter::empty();
        let text = "a\u{1b}b\u{202e}c\td\n";
        let font = egui::FontId::monospace(12.0);
        let (job, _) = editor_job(text, Lang::Plain, &hl, &font, DARK.text, &DARK);
        assert_eq!(job.text, "a\u{241b}b\u{fffd}c\td\n");
        assert_eq!(job.text.chars().count(), text.chars().count());
    }

    #[test]
    fn one_line_4_mib_lays_out_once_per_change() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let unit = "{\"key\":\"value\",\"n\":12345},";
        let mut text = String::from("[");
        while text.len() + unit.len() < 4 * 1024 * 1024 - 64 {
            text.push_str(unit);
        }
        text.push_str("{}]");
        let mut ed = TextEditor::new(text.clone(), Lang::Json, false);
        pass(&ctx, &mut ed, &hl, vec![]);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.layouts, 1, "two passes, no change");
        ctx.memory_mut(|m| m.request_focus(edit_id(Id::unique(ID))));
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.layouts, 1, "focus alone changes nothing");
        pass(&ctx, &mut ed, &hl, vec![Event::Text("x".into())]);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.text().len(), text.len() + 1);
        assert_eq!(ed.layouts, 2, "one layout for the change");
        // Wrap is a change of the layout too.
        ed.wrap = !ed.wrap;
        pass(&ctx, &mut ed, &hl, vec![]);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.layouts, 3);
    }

    #[test]
    fn colours_stop_after_1_mib_with_note() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let line = "{\"a\": 1}\n";
        let text = line.repeat(2 * 1024 * 1024 / line.len());
        let font = egui::FontId::monospace(12.0);
        let (job, cut) = editor_job(&text, Lang::Json, &hl, &font, DARK.text, &DARK);
        assert!(cut.colours && !cut.secrets);
        let past: Vec<_> = job
            .sections
            .iter()
            .filter(|s| s.byte_range.start.0 >= MAX_EDITOR_SYNTAX)
            .collect();
        assert!(!past.is_empty());
        assert!(
            past.iter().all(|s| s.format.color == DARK.text),
            "plain past the cap"
        );
        let early = job
            .sections
            .iter()
            .find(|s| s.byte_range.start.0 < 100 && s.format.color == DARK.accent);
        assert!(early.is_some(), "the first part has colours");
        let mut ed = TextEditor::new(text, Lang::Json, false);
        let (_, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(drawn.contains(COLOURS_STOP), "the note is shown");
        let mut small = TextEditor::new(line.into(), Lang::Json, false);
        let (_, drawn) = pass(&ctx, &mut small, &hl, vec![]);
        assert!(!drawn.contains(COLOURS_STOP));
    }

    #[test]
    fn go_to_line_100000() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let text: String = (1..=100_000).map(|i| format!("line {i}\n")).collect();
        let mut ed = TextEditor::new(text.clone(), Lang::Plain, false);
        pass(&ctx, &mut ed, &hl, vec![]);
        ed.go_to_line(100_000);
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        pass(&ctx, &mut ed, &hl, vec![]);
        let sel = out.selection.expect("the line is selected");
        assert_eq!(&text[sel.clone()], "line 100000");
        assert!(
            ed.scroll_y > 1000.0,
            "scrolled to the line: {}",
            ed.scroll_y
        );
        // Past the end is the last (here empty) line; 0 is the first.
        ed.go_to_line(u32::MAX);
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, None);
        assert_eq!(ed.cursor(&ctx, Id::unique(ID)), Some(text.len()));
        ed.go_to_line(0);
        let (out, _) = pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(out.selection, Some(0..6));
        // An offset puts the cursor there.
        ed.go_to_offset(7);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.cursor(&ctx, Id::unique(ID)), Some(7));
    }

    /// An assembler error's place (M7 F19): the cursor at the column
    /// (characters from 1) of the line, clamped to the line's end.
    #[test]
    fn go_to_line_column_puts_the_cursor_at_the_column() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let text = "one\nzwëi drei\nthree\n".to_owned();
        let mut ed = TextEditor::new(text.clone(), Lang::Smali, false);
        pass(&ctx, &mut ed, &hl, vec![]);
        ed.go_to_line_column(2, 6);
        pass(&ctx, &mut ed, &hl, vec![]);
        let at = ed.cursor(&ctx, Id::unique(ID)).unwrap();
        assert_eq!(&text[at..at + 4], "drei");
        // Past the line's end: its end; column 0 counts as 1.
        ed.go_to_line_column(1, 99);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.cursor(&ctx, Id::unique(ID)), Some(3));
        ed.go_to_line_column(3, 0);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.cursor(&ctx, Id::unique(ID)), Some(15));
    }

    #[test]
    fn go_to_line_key_opens_the_field() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a\nb\nc\n".into(), Lang::Plain, false);
        focused(&ctx, &mut ed, &hl);
        assert!(crate::shortcuts::claimed_keys(&ctx).contains(&Key::L));
        pass(&ctx, &mut ed, &hl, vec![key(Key::L, Modifiers::COMMAND)]);
        pass(&ctx, &mut ed, &hl, vec![]);
        let (_, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(drawn.contains("Line (1–4)"), "{drawn}");
        assert_eq!(ctx.memory(|m| m.focused()), Some(goto_id(Id::unique(ID))));
    }

    #[test]
    fn growing_past_the_edit_cap_is_refused_with_a_note() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a".into(), Lang::Plain, false);
        ed.replace_text("x".repeat(EDIT_CAP + 1));
        assert_eq!(ed.text(), "a");
        assert!(!ed.is_dirty());
        let (_, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(drawn.contains(GROW_REFUSED), "{drawn}");
    }

    #[test]
    fn match_counts_read_well_and_say_the_cap() {
        assert_eq!(matches_text(0, false), "No matches");
        assert_eq!(matches_text(1, false), "1 match");
        assert_eq!(matches_text(1234, false), "1 234 matches");
        assert_eq!(matches_text(100_000, true), "100 000+ matches");
    }

    /// Whether every byte of `range` is drawn with the secret look.
    fn all_secret(job: &LayoutJob, range: Range<usize>) -> bool {
        job.sections
            .iter()
            .filter(|s| s.byte_range.start.0 < range.end && s.byte_range.end.0 > range.start)
            .all(|s| s.format.background == DARK.warn)
    }

    #[test]
    fn many_secrets_in_one_window_all_marked() {
        let hl = Highlighter::empty();
        let tokens: Vec<String> = (0..40).map(|i| format!("ghp_{i:036}")).collect(); // secret-scan:allow
        let text = tokens.join(" ");
        assert!(text.len() < 4096, "one 4 KiB window");
        let font = egui::FontId::monospace(12.0);
        let (job, _) = editor_job(&text, Lang::Plain, &hl, &font, DARK.text, &DARK);
        for t in &tokens {
            let at = text.find(t.as_str()).unwrap();
            assert!(all_secret(&job, at..at + t.len()), "token at {at}");
        }
    }

    #[test]
    fn secret_across_window_edge_marked() {
        let hl = Highlighter::empty();
        // A JSON Web Token longer than a 4 KiB window, from inside the first
        // window to past the second.
        let jwt = format!(
            "eyJ{}.{}.{}",
            "a".repeat(5000),
            "b".repeat(20),
            "c".repeat(10)
        ); // secret-scan:allow
        let text = format!("{} {jwt} end", "x".repeat(3990));
        let font = egui::FontId::monospace(12.0);
        let (job, _) = editor_job(&text, Lang::Plain, &hl, &font, DARK.text, &DARK);
        let at = text.find("eyJ").unwrap();
        assert!(all_secret(&job, at..at + jwt.len()));
    }

    #[test]
    fn secret_marking_cap_says_so() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let text: String = (0..10_001).map(|i| format!("ghp_{i:036}\n")).collect(); // secret-scan:allow
        let mut ed = TextEditor::new(text, Lang::Plain, false);
        pass(&ctx, &mut ed, &hl, vec![]);
        let (_, drawn) = pass(&ctx, &mut ed, &hl, vec![]);
        assert!(
            drawn.contains("Secret marking stopped after 10 000 matches"),
            "{drawn}"
        );
    }

    #[test]
    fn egui_undoer_keeps_no_copies() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("abc".into(), Lang::Plain, false);
        focused(&ctx, &mut ed, &hl);
        for c in ["x", "y", "z"] {
            pass(&ctx, &mut ed, &hl, vec![Event::Text(c.into())]);
            pass(&ctx, &mut ed, &hl, vec![]);
        }
        assert_eq!(ed.text(), "abcxyz");
        let state = TextEditState::load(&ctx, edit_id(Id::unique(ID))).unwrap();
        let undoer = format!("{:?}", state.undoer());
        assert!(undoer.contains("undo count: 0"), "{undoer}");
        assert!(undoer.contains("redo count: 0"), "{undoer}");
        // Our own undo still works.
        ed.undo();
        assert_eq!(ed.text(), "abcxy");
    }

    #[test]
    fn find_shortcut_in_find_field_keeps_pattern() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("hello world".into(), Lang::Plain, false);
        ed.open_find(false);
        ed.find.pattern = "zz".into();
        pass(&ctx, &mut ed, &hl, vec![]);
        // The Find field has the keyboard with its own text selected.
        let find = Ids::new(Id::unique(ID)).find;
        ctx.memory_mut(|m| m.request_focus(find));
        let mut state = TextEditState::load(&ctx, find).unwrap_or_default();
        state
            .cursor
            .set_char_range(Some(CCursorRange::two(CCursor::new(0), CCursor::new(2))));
        state.store(&ctx, find);
        pass(&ctx, &mut ed, &hl, vec![key(Key::F, Modifiers::COMMAND)]);
        assert_eq!(ed.find.pattern, "zz");
        let replace = Modifiers::COMMAND | Modifiers::ALT;
        pass(&ctx, &mut ed, &hl, vec![key(Key::F, replace)]);
        assert_eq!(ed.find.pattern, "zz");
        assert!(ed.find.replace);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ctx.memory(|m| m.focused()), Some(find));
        // From the text itself, a short selection seeds the pattern.
        ed.go_to_offset(0);
        pass(&ctx, &mut ed, &hl, vec![]);
        ed.pending = Some(Pending {
            range: 0..5,
            reveal: false,
            focus: true,
        });
        pass(&ctx, &mut ed, &hl, vec![]);
        pass(&ctx, &mut ed, &hl, vec![key(Key::F, Modifiers::COMMAND)]);
        assert_eq!(ed.find.pattern, "hello");
    }

    #[test]
    fn secrets_past_the_first_4_kib_and_across_pieces_are_found() {
        let text = format!("{}\nk = {TOKEN}\n", "x".repeat(200_000));
        let (hits, _) = secret_hits(&text);
        let at = text.find(TOKEN).unwrap();
        assert!(hits.iter().any(|h| h.start <= at && at < h.end), "{hits:?}");
        // One long line: the token is past the first 4 KiB.
        let text = format!("{}{TOKEN}", "y ".repeat(2040));
        let at = text.find(TOKEN).unwrap();
        assert!(
            secret_hits(&text)
                .0
                .iter()
                .any(|h| h.start <= at && h.end >= at + TOKEN.len())
        );
    }

    #[test]
    fn a_new_format_lays_out_again() {
        let ctx = Context::default();
        let hl = Highlighter::empty();
        let mut ed = TextEditor::new("a: 1\n".into(), Lang::Plain, false);
        pass(&ctx, &mut ed, &hl, vec![]);
        ed.set_lang(Lang::Yaml);
        pass(&ctx, &mut ed, &hl, vec![]);
        pass(&ctx, &mut ed, &hl, vec![]);
        assert_eq!(ed.layouts, 2);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let ed = TextEditor::new("secret text".into(), Lang::Plain, false);
        let s = format!("{ed:?}");
        assert!(!s.contains("secret"), "{s}");
    }
}
