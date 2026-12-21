//! The hex view: a file's bytes as rows of 16 (offset, hex and ASCII
//! columns), with Go to, Find (hex bytes with `??`, text or UTF-16), a
//! selection and Copy. One widget for the Files viewer and M6's workbench.
//!
//! A view holds its bytes in memory ([`HexView::in_memory`]) or reads them in
//! pages of [`HEX_PAGE`] bytes through a [`HexSource`] ([`HexView::paged`]):
//! only the rows on screen ask for their page, at most [`MAX_PAGES`] pages are
//! kept (the least recently used goes first), and a byte whose page hasn't
//! arrived shows as `··`. Searches in memory run here with `find_in`; a paged
//! view asks its source and takes the hits it answers.
//!
//! The bytes are hostile input: the ASCII column shows `0x20`–`0x7e` and every
//! other byte as `.`, and nothing here logs. `Debug` shows lengths only.
//!
//! The keyboard: a press on the rows gives the view the keys (like a list's
//! `ListNav`), Escape gives them back. While it has them, arrows, Page
//! Up/Down and Home/End move the cursor (Shift extends the selection) and
//! Cmd/Ctrl+L goes to the Go to field; those keys are consumed, so they reach
//! nothing else. The window that hosts the view keeps its keys off the device
//! while [`HexView::has_keys`].
//!
//! Editing is opt-in: [`HexView::enable_editing`] turns it on for an
//! in-memory view only (a paged view and M6's workbench stay read-only). The
//! bytes then live in a [`HexBuf`] with our own undo. While the view has the
//! keyboard, hex digits (hex column) or characters (ASCII column) overwrite
//! or insert at the cursor, Delete and Backspace remove bytes, Insert switches
//! the mode, Cmd/Ctrl+Z undoes and Shift+Cmd/Ctrl+Z or Ctrl+Y redoes; every
//! one of those keys, and the typed text, is consumed.
//!
//! Under the toolbar: a collapsible Inspector (the values at the cursor) and
//! Strings (ASCII and UTF-16 runs; a click jumps to one).
#![expect(
    dead_code,
    reason = "the viewer (file viewer Task 16) and M6's workbench call the rest"
)]

use super::hexbuf::HexBuf;
use crate::theme;
use aemu_core::{
    CopyForm, HEX_PAGE, HexFile, HexNeedle, MAX_COPY, MAX_HEX_HITS, MAX_STRING_RUNS, StringRun,
    copy_as, find_in, inspect, needle_problem, strings_in,
};
use egui::{
    Align2, Button, CollapsingHeader, Event, FontId, Grid, Id, Key, Label, Modifiers, Pos2, Rect,
    RichText, ScrollArea, Sense, Stroke, TextEdit, TextStyle, Ui, scroll_area::ScrollSource, vec2,
};
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;

/// The most pages a paged view keeps.
pub const MAX_PAGES: usize = 16;
/// Bytes per row.
const ROW: u64 = 16;
/// The rows one scroll area holds; a longer file moves this window as it
/// scrolls, so offsets stay exact in `f32`.
const WINDOW_ROWS: u64 = 1 << 16;
/// A typed needle longer than this isn't parsed (it would be too long anyway).
const MAX_NEEDLE_TEXT: usize = 8 * 1024;

const GOTO_HELP: &str = "Type an offset like 0x1f or 31";
const WHOLE_BYTES: &str = "Use whole bytes like 0a";
const NOT_HEX: &str = "Use hex digits like 0a, or ?? for any byte";
const TOO_LONG: &str = "At most 256 bytes";
const OVER_COPY: &str = "Selection is over 1 MiB";
const NO_SELECTION: &str = "Select bytes to copy them";
const MIN_LEN_HELP: &str = "Type a length from 2 to 64";
const HEX_DIGITS_ONLY: &str = "Type hex digits 0–9 and a–f here";
const ASCII_ONLY: &str = "Type characters from space to ~ here";
/// The strings' minimum length to start with.
const DEFAULT_MIN_LEN: usize = 4;

// Columns, in characters: the offset ("0x" and its digits), a gap, the hex
// bytes in two groups of 8, a gap, the ASCII column.
const GAP: usize = 2;
const HEX_CHARS: usize = 16 * 3;

/// Where a paged view's bytes and search hits come from.
pub trait HexSource {
    /// Read page `page` (`HEX_PAGE` bytes from `page * HEX_PAGE`) and hand it
    /// to [`HexView::page_arrived`], or say why it couldn't to
    /// [`HexView::page_failed`].
    fn request_page(&mut self, file: &HexFile, page: u64);
    /// Search the file from offset `from` and hand the hits, in order, to
    /// [`HexView::search_hits`] (at most `MAX_HEX_HITS`). The view always
    /// searches from 0 for now. Hits carry no search id: after
    /// [`HexSource::cancel_search`] the host must drop every hit of the
    /// cancelled search instead of handing it on, or it joins the next one.
    fn search(&mut self, file: &HexFile, needle: &HexNeedle, from: u64);
    /// Stop the search that runs for `file`.
    fn cancel_search(&mut self, file: &HexFile);
    /// List the strings of `file` (ASCII and UTF-16 LE, at least `min_len`
    /// characters; the Files viewer asks `FileStrings`) and hand them, in
    /// offset order, to [`HexView::strings_arrived`] (or say why it stopped
    /// to [`HexView::strings_failed`]). As with a search, after
    /// [`HexSource::cancel_strings`] the host drops the cancelled list's runs.
    /// Called only when [`HexSource::supports_strings`]; does nothing by
    /// default.
    fn strings(&mut self, _file: &HexFile, _min_len: usize) {}
    /// Stop the strings list that runs for `file`. Does nothing by default.
    fn cancel_strings(&mut self, _file: &HexFile) {}
    /// Whether [`HexSource::strings`] lists a paged file's strings. False by
    /// default: the Strings panel of a paged view then says they aren't
    /// available (an in-memory view lists its own).
    fn supports_strings(&self) -> bool {
        false
    }
}

/// The source of an in-memory view: it never asks for anything.
pub struct NoSource;

impl HexSource for NoSource {
    fn request_page(&mut self, _file: &HexFile, _page: u64) {}
    fn search(&mut self, _file: &HexFile, _needle: &HexNeedle, _from: u64) {}
    fn cancel_search(&mut self, _file: &HexFile) {}
}

/// What the user did in the view this pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexAction {
    /// The selection changed (by mouse, key or a search hit).
    Selected(Range<u64>),
    /// The bytes were edited (or an edit undone or redone).
    Changed,
}

/// The column typing goes to in an editable view: the one last clicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Column {
    #[default]
    Hex,
    Ascii,
}

/// One editing key of a pass, in the order typed.
enum EditKey {
    Text(String),
    Undo,
    Redo,
    Backspace,
    Delete,
    ToggleMode,
}

/// The Strings panel's state.
pub struct StringsState {
    open: bool,
    min_text: String,
    error: Option<&'static str>,
    runs: Vec<StringRun>,
    /// A list was made (or asked for) since the panel last changed.
    listed: bool,
    /// The list was cut at `MAX_STRING_RUNS` (or by the source's cap).
    more: bool,
    /// A paged list still runs.
    running: bool,
    /// The bytes were edited since the list was made.
    stale: bool,
    /// Why a paged list stopped before its end.
    stopped: Option<&'static str>,
    /// Where each string's row was drawn last pass, by offset.
    drawn: Vec<(u64, Rect)>,
}

impl Default for StringsState {
    fn default() -> Self {
        StringsState {
            open: false,
            min_text: DEFAULT_MIN_LEN.to_string(),
            error: None,
            runs: Vec::new(),
            listed: false,
            more: false,
            running: false,
            stale: false,
            stopped: None,
            drawn: Vec::new(),
        }
    }
}

impl fmt::Debug for StringsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StringsState(open: {}, runs: {}, more: {}, running: {})",
            self.open,
            self.runs.len(),
            self.more,
            self.running
        )
    }
}

/// What an event does in an editable view that has the keyboard: `None`
/// when it isn't the view's, `Some(None)` when the view takes it without an
/// edit (a typing key's press, whose text comes as its own event, or a
/// release).
fn edit_key(e: &Event) -> Option<Option<EditKey>> {
    match e {
        Event::Text(t) => Some(Some(EditKey::Text(t.clone()))),
        Event::Key {
            key,
            pressed,
            modifiers: m,
            ..
        } => {
            let command = m.command || m.mac_cmd;
            let edit = match key {
                Key::Z if command && m.shift => EditKey::Redo,
                Key::Z if command => EditKey::Undo,
                Key::Y if (command || m.ctrl) && !m.shift => EditKey::Redo,
                Key::Insert if !command => EditKey::ToggleMode,
                Key::Backspace if !command => EditKey::Backspace,
                Key::Delete if !command => EditKey::Delete,
                k if is_typing_key(*k, *m) => return Some(None),
                _ => return None,
            };
            Some(pressed.then_some(edit))
        }
        _ => None,
    }
}

/// Keys that type a character: with no Cmd, Ctrl or Alt they belong to an
/// editable view that has the keyboard, never to anything behind it.
fn is_typing_key(key: Key, mods: Modifiers) -> bool {
    if mods.command || mods.ctrl || mods.mac_cmd || mods.alt {
        return false;
    }
    key.name().chars().count() == 1
        || matches!(
            key,
            Key::Space
                | Key::Colon
                | Key::Comma
                | Key::Minus
                | Key::Period
                | Key::Plus
                | Key::Equals
                | Key::Semicolon
                | Key::Backslash
                | Key::Slash
                | Key::Pipe
                | Key::Questionmark
                | Key::Exclamationmark
                | Key::OpenBracket
                | Key::CloseBracket
                | Key::OpenCurlyBracket
                | Key::CloseCurlyBracket
                | Key::Backtick
                | Key::Quote
        )
}

/// How Find reads what is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NeedleMode {
    /// Hex bytes, `??` for any byte.
    #[default]
    Hex,
    /// UTF-8 text.
    Text,
    /// UTF-16 little-endian text.
    Utf16,
}

/// How Copy puts the selection on the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyKind {
    /// `de ad be ef`.
    Hex,
    /// The bytes as UTF-8 text (invalid sequences replaced).
    Text,
    /// One of Copy as…'s forms.
    As(CopyForm),
}

/// Copy as…'s entries.
const COPY_FORMS: [(CopyForm, &str); 4] = [
    (CopyForm::Hex, "Hex"),
    (CopyForm::Base64, "Base64"),
    (CopyForm::CArray, "C array"),
    (CopyForm::PythonBytes, "Python bytes"),
];

struct CachedPage {
    index: u64,
    bytes: Vec<u8>,
    used: u64,
}

/// The pages a paged view keeps (at most [`MAX_PAGES`], least recently used
/// out first) and the ones it asked for and still waits for.
#[derive(Default)]
pub struct PageCache {
    pages: Vec<CachedPage>,
    pending: Vec<u64>,
    /// Pages whose read failed, with the reason (at most `MAX_PAGES`); they
    /// are asked for again only by Retry or a Copy.
    failed: Vec<(u64, &'static str)>,
    tick: u64,
}

impl fmt::Debug for PageCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PageCache(pages: {}, pending: {}, failed: {})",
            self.pages.len(),
            self.pending.len(),
            self.failed.len()
        )
    }
}

impl PageCache {
    pub fn len(&self) -> usize {
        self.pages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    pub fn contains(&self, page: u64) -> bool {
        self.pages.iter().any(|p| p.index == page)
    }

    /// The page's bytes, marked as used now.
    fn get(&mut self, page: u64) -> Option<&[u8]> {
        self.tick += 1;
        let tick = self.tick;
        let p = self.pages.iter_mut().find(|p| p.index == page)?;
        p.used = tick;
        Some(&p.bytes)
    }

    fn insert(&mut self, page: u64, bytes: Vec<u8>) {
        self.pending.retain(|p| *p != page);
        self.failed.retain(|(p, _)| *p != page);
        self.tick += 1;
        let used = self.tick;
        if let Some(p) = self.pages.iter_mut().find(|p| p.index == page) {
            p.bytes = bytes;
            p.used = used;
            return;
        }
        if self.pages.len() >= MAX_PAGES
            && let Some(oldest) = (0..self.pages.len()).min_by_key(|&i| self.pages[i].used)
        {
            self.pages.swap_remove(oldest);
        }
        self.pages.push(CachedPage {
            index: page,
            bytes,
            used,
        });
    }

    /// Why `page` couldn't be read, if its last read failed.
    fn failed(&self, page: u64) -> Option<&'static str> {
        self.failed
            .iter()
            .find(|(p, _)| *p == page)
            .map(|(_, r)| *r)
    }

    /// `page` couldn't be read: no longer waited for, not asked again by
    /// itself. The oldest failure is forgotten past `MAX_PAGES`.
    fn fail(&mut self, page: u64, reason: &'static str) {
        self.pending.retain(|p| *p != page);
        self.pages.retain(|p| p.index != page);
        self.failed.retain(|(p, _)| *p != page);
        self.failed.push((page, reason));
        if self.failed.len() > MAX_PAGES {
            self.failed.remove(0);
        }
    }

    /// Forgets that `page` failed, so it can be asked for again.
    fn clear_failed(&mut self, page: u64) {
        self.failed.retain(|(p, _)| *p != page);
    }

    /// Neither kept, asked for nor failed.
    fn wants(&self, page: u64) -> bool {
        !self.contains(page) && !self.pending.contains(&page) && self.failed(page).is_none()
    }

    /// Notes that `page` was asked for; the oldest request is forgotten past
    /// `MAX_PAGES` (asked again if its rows are still shown).
    fn asked(&mut self, page: u64) {
        self.pending.push(page);
        if self.pending.len() > MAX_PAGES {
            self.pending.remove(0);
        }
    }
}

/// Find's state: what is typed, the hits and where Next is.
#[derive(Default)]
pub struct SearchState {
    mode: NeedleMode,
    text: String,
    error: Option<&'static str>,
    needle: Option<HexNeedle>,
    hits: Vec<u64>,
    /// More hits than `MAX_HEX_HITS` were found.
    more: bool,
    /// A paged search still runs.
    running: bool,
    /// Why a paged search stopped before its end.
    stopped: Option<&'static str>,
    /// The hit Next and Previous move from.
    current: Option<usize>,
}

impl fmt::Debug for SearchState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SearchState(mode: {:?}, text: {} bytes, needle: {:?}, hits: {}, more: {}, running: {})",
            self.mode,
            self.text.len(),
            self.needle,
            self.hits.len(),
            self.more,
            self.running
        )
    }
}

impl SearchState {
    /// "No hits", "1 hit", "12 hits", "10 000+ hits" past the cap; "so far"
    /// while a search runs or after it failed. Empty before the first Find.
    fn count_text(&self) -> String {
        if self.needle.is_none() {
            return String::new();
        }
        let n = self.hits.len();
        let text = if self.more {
            format!("{}+ hits", grouped(MAX_HEX_HITS as u64))
        } else {
            match n {
                0 => "No hits".to_string(),
                1 => "1 hit".to_string(),
                n => format!("{} hits", grouped(n as u64)),
            }
        };
        if self.running || self.stopped.is_some() {
            format!("{text} so far")
        } else {
            text
        }
    }
}

/// `n` with a space between groups of three digits.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// A copy of a paged selection waiting for its pages.
struct PendingCopy {
    range: Range<u64>,
    /// The cursor when the copy started: a copy whose selection or cursor
    /// changed since never reaches the clipboard.
    cursor: u64,
    kind: CopyKind,
    /// Each page's part of the selection, by page.
    parts: BTreeMap<u64, Vec<u8>>,
}

#[derive(Default)]
struct CopyState {
    /// What the last Copy did, and whether it is a problem.
    note: Option<(String, bool)>,
    pending: Option<PendingCopy>,
    /// Text ready for the clipboard (a paged copy whose pages came in).
    ready: Option<String>,
    /// The selection and cursor `ready` was made for.
    ready_for: Option<(Range<u64>, u64)>,
}

impl fmt::Debug for CopyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CopyState(pending: {}, ready: {:?})",
            self.pending.is_some(),
            self.ready.as_ref().map(String::len)
        )
    }
}

/// Where the rows were drawn last pass.
#[derive(Default)]
struct Drawn {
    rows: Vec<(u64, Rect)>,
    cw: f32,
    row_h: f32,
    hex_x: usize,
    ascii_x: usize,
    /// The scroll offset and the view's height.
    offset: f32,
    view: f32,
    /// The Retry buttons under the view, by page.
    retry: Vec<(u64, Rect)>,
}

/// The hex view widget. See the module docs.
pub struct HexView {
    file: HexFile,
    total: u64,
    /// The whole file, for an in-memory view.
    memory: Option<Vec<u8>>,
    pages: PageCache,
    cursor: u64,
    /// Where a Shift move or drag extends from.
    anchor: u64,
    selection: Option<Range<u64>>,
    goto_text: String,
    goto_error: Option<&'static str>,
    search: SearchState,
    copy: CopyState,
    /// The view has the keyboard.
    keys: bool,
    /// Scroll the cursor's row into view.
    reveal: bool,
    /// The first row of the scroll area's window.
    base_row: u64,
    /// A scroll offset to set next pass (after the window moved).
    pending_offset: Option<f32>,
    drawn: Drawn,
    /// The bytes being edited (`memory` moves here when editing is on).
    edit: Option<HexBuf>,
    /// Typing inserts instead of overwriting.
    insert_mode: bool,
    /// Where typing goes.
    column: Column,
    /// The cursor's byte has its high nibble typed; the low one is next.
    low_nibble: bool,
    /// Why the last key couldn't edit.
    edit_note: Option<&'static str>,
    inspector_open: bool,
    strings: StringsState,
}

impl fmt::Debug for HexView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HexView")
            .field("file", &self.file)
            .field("total", &self.total)
            .field("memory", &self.memory.as_ref().map(Vec::len))
            .field("pages", &self.pages)
            .field("cursor", &self.cursor)
            .field("selection", &self.selection)
            .field("goto_text", &self.goto_text.len())
            .field("search", &self.search)
            .field("copy", &self.copy)
            .field("keys", &self.keys)
            .field("edit", &self.edit)
            .field("insert_mode", &self.insert_mode)
            .field("strings", &self.strings)
            .finish()
    }
}

/// The Go to field's id in a view shown with `id`.
pub fn goto_field_id(id: Id) -> Id {
    id.with("goto")
}

/// The ASCII column of a row: `0x20`–`0x7e` as themselves, every other byte
/// as `.`, a byte not read yet as `·`.
pub fn ascii_column(bytes: &[Option<u8>]) -> String {
    ascii_column_with(bytes, '·')
}

/// As [`ascii_column`], with `missing` for a byte not read.
fn ascii_column_with(bytes: &[Option<u8>], missing: char) -> String {
    bytes
        .iter()
        .map(|b| match b {
            Some(b @ 0x20..=0x7e) => char::from(*b),
            Some(_) => '.',
            None => missing,
        })
        .collect()
}

/// The hex column of a row: two groups of 8, `missing` for a byte not read
/// (`··` while it loads, `--` when its read failed).
fn hex_column(bytes: &[Option<u8>], missing: &str) -> String {
    let mut out = String::with_capacity(HEX_CHARS);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if i == 8 {
            out.push(' ');
        }
        match b {
            Some(b) => out.push_str(&format!("{b:02x}")),
            None => out.push_str(missing),
        }
    }
    out
}

/// The hex digits an offset in a file of `total` bytes needs (at least 8).
pub fn offset_digits(total: u64) -> usize {
    let last = total.saturating_sub(1);
    let bits = 64 - last.leading_zeros() as usize;
    bits.div_ceil(4).max(8)
}

/// The first char of byte `i` of a row in the hex column.
fn hex_char(i: usize) -> usize {
    i * 3 + usize::from(i >= 8)
}

/// The length in bytes a needle matches.
fn needle_len(n: &HexNeedle) -> u64 {
    match n {
        HexNeedle::Bytes(b) => b.len() as u64,
        HexNeedle::Utf8(s) => s.len() as u64,
        HexNeedle::Utf16le(s) => s.encode_utf16().count() as u64 * 2,
    }
}

/// `bytes` as `kind` for the clipboard.
fn copy_text(bytes: &[u8], kind: CopyKind) -> Result<String, &'static str> {
    if bytes.len() > MAX_COPY {
        return Err(OVER_COPY);
    }
    match kind {
        CopyKind::Hex => copy_as(bytes, CopyForm::Hex).map_err(|_| OVER_COPY),
        CopyKind::Text => Ok(String::from_utf8_lossy(bytes).into_owned()),
        CopyKind::As(form) => copy_as(bytes, form).map_err(|_| OVER_COPY),
    }
}

fn copied_note(len: u64, kind: CopyKind) -> String {
    let what = match kind {
        CopyKind::Hex | CopyKind::As(CopyForm::Hex) => "hex",
        CopyKind::Text => "text",
        CopyKind::As(CopyForm::Base64) => "Base64",
        CopyKind::As(CopyForm::CArray) => "a C array",
        CopyKind::As(CopyForm::PythonBytes) => "Python bytes",
    };
    match len {
        1 => format!("Copied 1 byte as {what}"),
        n => format!("Copied {} bytes as {what}", grouped(n)),
    }
}

/// The part of `range` inside page `page`, whose bytes are `bytes`.
fn page_part(page: u64, bytes: &[u8], range: &Range<u64>) -> Option<Vec<u8>> {
    let start = page.checked_mul(HEX_PAGE)?;
    let end = start.saturating_add(bytes.len() as u64);
    let lo = range.start.max(start);
    let hi = range.end.min(end);
    if lo >= hi {
        return Some(Vec::new());
    }
    let from = usize::try_from(lo - start).ok()?;
    let to = usize::try_from(hi - start).ok()?;
    bytes.get(from..to).map(<[u8]>::to_vec)
}

/// The pages `range` (not empty) touches.
fn pages_of(range: &Range<u64>) -> std::ops::RangeInclusive<u64> {
    range.start / HEX_PAGE..=range.end.saturating_sub(1) / HEX_PAGE
}

impl HexView {
    /// A view that reads `total` bytes of `file` in pages through its source.
    pub fn paged(file: HexFile, total: u64) -> HexView {
        HexView {
            file,
            total,
            memory: None,
            pages: PageCache::default(),
            cursor: 0,
            anchor: 0,
            selection: None,
            goto_text: String::new(),
            goto_error: None,
            search: SearchState::default(),
            copy: CopyState::default(),
            keys: false,
            reveal: false,
            base_row: 0,
            pending_offset: None,
            drawn: Drawn::default(),
            edit: None,
            insert_mode: false,
            column: Column::Hex,
            low_nibble: false,
            edit_note: None,
            inspector_open: false,
            strings: StringsState::default(),
        }
    }

    /// A view of `bytes`, held here; it never asks a source for anything.
    pub fn in_memory(file: HexFile, bytes: Vec<u8>) -> HexView {
        let mut view = HexView::paged(file, bytes.len() as u64);
        view.memory = Some(bytes);
        view
    }

    /// Lets the user edit the bytes. Only an in-memory view can be edited;
    /// for a paged view this does nothing (M6's workbench never calls it).
    pub fn enable_editing(&mut self) {
        if let Some(bytes) = self.memory.take() {
            self.edit = Some(HexBuf::new(bytes));
        }
    }

    /// Editing is on.
    pub fn is_editable(&self) -> bool {
        self.edit.is_some()
    }

    /// The bytes were edited since they were opened or marked saved.
    pub fn is_dirty(&self) -> bool {
        self.edit.as_ref().is_some_and(HexBuf::is_dirty)
    }

    /// The edited bytes, when editing is on.
    pub fn edited_bytes(&self) -> Option<&[u8]> {
        self.edit.as_ref().map(HexBuf::bytes)
    }

    /// The bytes as they are now were saved: no longer dirty.
    pub fn mark_saved(&mut self) {
        if let Some(buf) = &mut self.edit {
            buf.mark_saved();
        }
    }

    /// Something other than the bytes as they are now was saved (see
    /// [`HexBuf::forget_clean`]).
    pub fn forget_clean(&mut self) {
        if let Some(buf) = &mut self.edit {
            buf.forget_clean();
        }
    }

    /// See [`HexBuf::dirty_state`]; a view that isn't editable is clean.
    pub fn dirty_state(&self) -> Option<bool> {
        self.edit.as_ref().map_or(Some(false), HexBuf::dirty_state)
    }

    /// Moves on at every change of the edited bytes.
    pub fn version(&self) -> u64 {
        self.edit.as_ref().map_or(0, HexBuf::version)
    }

    /// The whole file, for an in-memory view (edited or not).
    fn local(&self) -> Option<&[u8]> {
        match &self.edit {
            Some(buf) => Some(buf.bytes()),
            None => self.memory.as_deref(),
        }
    }

    fn is_local(&self) -> bool {
        self.memory.is_some() || self.edit.is_some()
    }

    /// The last place the cursor can stand: the last byte, or just past it
    /// in an editable view (to append). `None` for an empty read-only view.
    fn last_pos(&self) -> Option<u64> {
        if self.is_editable() {
            Some(self.total)
        } else {
            self.total.checked_sub(1)
        }
    }

    /// A page the source read. A page past the end is dropped, and one
    /// longer than a page (or than the file) is cut. One shorter than that
    /// (`HEX_PAGE`, or exactly what is left for the last page) counts as a
    /// failed read ("Short read").
    pub fn page_arrived(&mut self, page: u64, mut bytes: Vec<u8>) {
        if self.is_local() || page >= self.total.div_ceil(HEX_PAGE) {
            return;
        }
        let left = self.total - page * HEX_PAGE;
        let expected = left.min(HEX_PAGE);
        if (bytes.len() as u64) < expected {
            self.page_failed(page, "Short read");
            return;
        }
        bytes.truncate(expected as usize);
        self.feed_copy(page, &bytes);
        self.pages.insert(page, bytes);
    }

    /// The source couldn't read `page`: its rows say so under the view with
    /// a Retry button, and a Copy waiting for it ends with the reason.
    pub fn page_failed(&mut self, page: u64, reason: &'static str) {
        if self.is_local() || page >= self.total.div_ceil(HEX_PAGE) {
            return;
        }
        self.pages.fail(page, reason);
        if self
            .copy
            .pending
            .as_ref()
            .is_some_and(|c| pages_of(&c.range).contains(&page))
        {
            self.copy.pending = None;
            self.copy.note = Some((self.failed_text(page, reason), true));
        }
    }

    /// "Couldn't read bytes at 0x...: <reason>".
    fn failed_text(&self, page: u64, reason: &str) -> String {
        let width = offset_digits(self.total);
        format!(
            "Couldn't read bytes at 0x{:0width$x}: {reason}",
            page.saturating_mul(HEX_PAGE)
        )
    }

    /// The middle of the Retry button for `page`, if it was drawn.
    fn retry_pos(&self, page: u64) -> Option<Pos2> {
        self.drawn
            .retry
            .iter()
            .find(|(p, _)| *p == page)
            .map(|(_, r)| r.center())
    }

    /// A Copy in flight, or one ready, no longer belongs to the selection.
    fn drop_copy(&mut self) {
        if self.copy.pending.take().is_some() || self.copy.ready.take().is_some() {
            self.copy.note = None;
        }
        self.copy.ready_for = None;
    }

    /// The running search couldn't go on: it ends, the hits so far stay,
    /// and the reason shows as small text (the count keeps "so far").
    /// Ignored when no search runs.
    pub fn search_failed(&mut self, reason: &'static str) {
        if self.search.running {
            self.search.running = false;
            self.search.stopped = Some(reason);
        }
    }

    /// The running strings list couldn't go on: it ends, the runs so far
    /// stay, and the reason shows as small text. Ignored when no list runs.
    pub fn strings_failed(&mut self, reason: &'static str) {
        if self.strings.running {
            self.strings.running = false;
            self.strings.stopped = Some(reason);
        }
    }

    /// Hits of the running search, in order; `done` when it ended, `more`
    /// when it found more than `MAX_HEX_HITS`. Ignored when no search runs.
    pub fn search_hits(&mut self, hits: &[u64], done: bool, more: bool) {
        if !self.search.running {
            return;
        }
        let total = self.total;
        self.search
            .hits
            .extend(hits.iter().copied().filter(|h| *h < total));
        self.search.hits.sort_unstable();
        self.search.hits.dedup();
        if self.search.hits.len() > MAX_HEX_HITS {
            self.search.hits.truncate(MAX_HEX_HITS);
            self.search.more = true;
        }
        self.search.more |= more;
        if done {
            self.search.running = false;
        }
    }

    /// Strings of the running list, in offset order; `done` when it ended,
    /// `more` when the source cut it. Ignored when no list runs. At most
    /// `MAX_STRING_RUNS` are kept.
    pub fn strings_arrived(&mut self, runs: Vec<StringRun>, done: bool, more: bool) {
        if !self.strings.running {
            return;
        }
        let total = self.total;
        let room = MAX_STRING_RUNS.saturating_sub(self.strings.runs.len());
        let mut fresh: Vec<StringRun> = runs.into_iter().filter(|r| r.offset < total).collect();
        if fresh.len() > room {
            fresh.truncate(room);
            self.strings.more = true;
        }
        self.strings.runs.append(&mut fresh);
        self.strings.more |= more;
        if done {
            self.strings.running = false;
        }
    }

    /// Lists the strings with the minimum length typed (clamped to 2–64):
    /// here for an in-memory view, through the source for a paged one
    /// (stopping a list that still runs).
    pub fn list_strings(&mut self, src: &mut dyn HexSource) {
        if !self.can_list_strings(src) {
            return;
        }
        let min = match parse_min_len(&self.strings.min_text) {
            Ok(n) => n,
            Err(e) => {
                self.strings.error = Some(e);
                return;
            }
        };
        self.strings.error = None;
        self.strings.min_text = min.to_string();
        self.stop_strings(src);
        self.strings.runs.clear();
        self.strings.more = false;
        self.strings.stale = false;
        self.strings.stopped = None;
        self.strings.listed = true;
        let mut runs = Vec::new();
        let cut = self
            .local()
            .map(|bytes| strings_in(bytes, 0, min, &mut runs, MAX_STRING_RUNS));
        match cut {
            Some(cut) => {
                self.strings.runs = runs;
                self.strings.more = cut;
            }
            None => {
                src.strings(&self.file, min);
                self.strings.running = true;
            }
        }
    }

    /// An in-memory view lists its own strings; a paged one only through
    /// a source that supports it.
    fn can_list_strings(&self, src: &dyn HexSource) -> bool {
        self.is_local() || src.supports_strings()
    }

    fn stop_strings(&mut self, src: &mut dyn HexSource) {
        if self.strings.running {
            src.cancel_strings(&self.file);
            self.strings.running = false;
        }
    }

    /// The middle of the drawn row of the string at `offset`.
    fn string_pos(&self, offset: u64) -> Option<Pos2> {
        self.strings
            .drawn
            .iter()
            .find(|(o, _)| *o == offset)
            .map(|(_, r)| r.center())
    }

    /// Moves the cursor to `offset` (clamped to the file) and selects `len`
    /// bytes from there (none for 0), scrolled into view.
    pub fn jump_to(&mut self, offset: u64, len: u64) {
        self.search.current = None;
        self.select(offset, len);
    }

    /// The view has the keyboard: its host keeps keys off the device.
    pub fn has_keys(&self) -> bool {
        self.keys
    }

    /// Gives the keyboard back (the host's screen was clicked, the tab changed).
    pub fn release_keys(&mut self) {
        self.keys = false;
    }

    fn select(&mut self, offset: u64, len: u64) {
        self.drop_copy();
        self.low_nibble = false;
        let Some(last) = self.last_pos() else {
            self.cursor = 0;
            self.anchor = 0;
            self.selection = None;
            return;
        };
        let at = offset.min(last);
        self.cursor = at;
        self.anchor = at;
        self.selection =
            (len > 0 && at < self.total).then(|| at..at.saturating_add(len).min(self.total));
        self.reveal = true;
    }

    /// Moves the cursor to `to`; `extend` selects from the anchor to it,
    /// otherwise the byte at `to` alone is selected.
    fn move_cursor(&mut self, to: u64, extend: bool) {
        let Some(last) = self.last_pos() else {
            return;
        };
        let to = to.min(last);
        if to != self.cursor || !extend {
            self.drop_copy();
        }
        self.low_nibble = false;
        if !extend {
            self.anchor = to;
        }
        let (lo, hi) = (self.anchor.min(to), self.anchor.max(to));
        // The place after the last byte (editable views) selects nothing.
        let end = hi.saturating_add(1).min(self.total);
        self.selection = (lo < end).then_some(lo..end);
        self.cursor = to;
        self.search.current = None;
    }

    /// Puts the cursor on `at` after an edit (keeping the nibble state),
    /// selecting that byte, scrolled into view.
    fn place(&mut self, at: u64) {
        let at = at.min(self.last_pos().unwrap_or(0));
        self.cursor = at;
        self.anchor = at;
        self.selection = (at < self.total).then(|| at..at + 1);
        self.search.current = None;
        self.reveal = true;
    }

    fn byte_at(&mut self, at: u64) -> Option<u8> {
        if at >= self.total {
            return None;
        }
        if let Some(bytes) = self.local() {
            return bytes.get(usize::try_from(at).ok()?).copied();
        }
        let page = self.pages.get(at / HEX_PAGE)?;
        page.get(usize::try_from(at % HEX_PAGE).ok()?).copied()
    }

    /// The middle of byte `at` in the hex column, if its row was drawn.
    fn byte_pos(&self, at: u64) -> Option<Pos2> {
        let d = &self.drawn;
        let (_, rect) = d.rows.iter().find(|(row, _)| *row == at / ROW)?;
        let i = (at % ROW) as usize;
        let x = rect.left() + (d.hex_x + hex_char(i)) as f32 * d.cw + d.cw;
        Some(Pos2::new(x, rect.center().y))
    }

    /// The byte under `pos`, from the rows drawn last pass (clamped to them),
    /// and its column.
    fn byte_under(&self, pos: Pos2) -> Option<(u64, Column)> {
        let d = &self.drawn;
        let (first, last) = (d.rows.first()?, d.rows.last()?);
        let (row, rect) = d
            .rows
            .iter()
            .find(|(_, r)| pos.y >= r.top() && pos.y < r.bottom())
            .unwrap_or(if pos.y < first.1.top() { first } else { last });
        let col = ((pos.x - rect.left()) / d.cw).max(0.0) as usize;
        let i = if col >= d.ascii_x {
            col - d.ascii_x
        } else if col >= d.hex_x {
            let c = col - d.hex_x;
            if c >= hex_char(8) - 1 {
                (c - 1) / 3
            } else {
                c / 3
            }
        } else {
            0
        };
        let at = row * ROW + (i as u64).min(ROW - 1);
        let column = if col >= d.ascii_x {
            Column::Ascii
        } else {
            Column::Hex
        };
        Some((at.min(self.last_pos().unwrap_or(0)), column))
    }

    /// Runs Find with what is typed: here for an in-memory view, through
    /// the source for a paged one (stopping a search that still runs).
    fn find(&mut self, src: &mut dyn HexSource) {
        let needle = match parse_needle(&self.search.text, self.search.mode) {
            Ok(n) => n,
            Err(e) => {
                self.search.error = Some(e);
                return;
            }
        };
        self.search.error = None;
        if self.search.running {
            src.cancel_search(&self.file);
        }
        self.search.hits.clear();
        self.search.more = false;
        self.search.current = None;
        self.search.stopped = None;
        let local = self
            .local()
            .map(|bytes| find_in(bytes, &needle, MAX_HEX_HITS));
        if let Some((hits, more)) = local {
            self.search.hits = hits;
            self.search.more = more;
            self.search.running = false;
        } else {
            src.search(&self.file, &needle, 0);
            self.search.running = true;
        }
        self.search.needle = Some(needle);
    }

    fn stop_search(&mut self, src: &mut dyn HexSource) {
        if self.search.running {
            src.cancel_search(&self.file);
            self.search.running = false;
        }
    }

    fn show_hit(&mut self, i: usize) {
        let (Some(&hit), Some(needle)) = (self.search.hits.get(i), &self.search.needle) else {
            return;
        };
        let len = needle_len(needle);
        self.select(hit, len);
        self.search.current = Some(i);
    }

    /// The next hit after the current one or the cursor; wraps.
    fn next_hit(&mut self) {
        let n = self.search.hits.len();
        if n == 0 {
            return;
        }
        let i = match self.search.current {
            Some(i) => (i + 1) % n,
            None => {
                let cursor = self.cursor;
                let i = self.search.hits.partition_point(|h| *h < cursor);
                if i == n { 0 } else { i }
            }
        };
        self.show_hit(i);
    }

    /// The hit before the current one or the cursor; wraps.
    fn prev_hit(&mut self) {
        let n = self.search.hits.len();
        if n == 0 {
            return;
        }
        let i = match self.search.current {
            Some(i) => (i + n - 1) % n,
            None => {
                let cursor = self.cursor;
                match self.search.hits.partition_point(|h| *h < cursor) {
                    0 => n - 1,
                    i => i - 1,
                }
            }
        };
        self.show_hit(i);
    }

    /// The selection as `kind`: `Ok(Some)` with the text, `Ok(None)` while a
    /// paged view waits for the selection's pages (the text then comes
    /// through `copy.ready`), or why it can't be copied. Sets the note.
    fn copy_selection(
        &mut self,
        kind: CopyKind,
        src: &mut dyn HexSource,
    ) -> Result<Option<String>, &'static str> {
        self.copy.pending = None;
        let result = self.copy_inner(kind, src);
        self.copy.note = match &result {
            Ok(Some(_)) => {
                let len = self.selection.as_ref().map_or(0, |r| r.end - r.start);
                Some((copied_note(len, kind), false))
            }
            Ok(None) => Some(("Loading the selection…".to_string(), false)),
            Err(e) => Some(((*e).to_string(), true)),
        };
        result
    }

    fn copy_inner(
        &mut self,
        kind: CopyKind,
        src: &mut dyn HexSource,
    ) -> Result<Option<String>, &'static str> {
        let Some(range) = self.selection.clone().filter(|r| r.start < r.end) else {
            return Err(NO_SELECTION);
        };
        if range.end - range.start > MAX_COPY as u64 {
            return Err(OVER_COPY);
        }
        if let Some(bytes) = self.local() {
            let from = usize::try_from(range.start).map_err(|_| OVER_COPY)?;
            let to = usize::try_from(range.end).map_err(|_| OVER_COPY)?;
            let part = bytes.get(from..to).ok_or(NO_SELECTION)?;
            return copy_text(part, kind).map(Some);
        }
        let mut pending = PendingCopy {
            range: range.clone(),
            cursor: self.cursor,
            kind,
            parts: BTreeMap::new(),
        };
        let mut missing = Vec::new();
        for page in pages_of(&range) {
            match self
                .pages
                .get(page)
                .and_then(|b| page_part(page, b, &range))
            {
                Some(part) => {
                    pending.parts.insert(page, part);
                }
                None => missing.push(page),
            }
        }
        if missing.is_empty() {
            return finish_copy(&pending).map(Some);
        }
        for page in missing {
            // A Copy asks again for a page whose read failed.
            self.pages.clear_failed(page);
            if self.pages.wants(page) {
                src.request_page(&self.file, page);
                self.pages.asked(page);
            }
        }
        self.copy.pending = Some(pending);
        Ok(None)
    }

    /// A page came in: take its part of a copy that waits for it.
    fn feed_copy(&mut self, page: u64, bytes: &[u8]) {
        let Some(pending) = &mut self.copy.pending else {
            return;
        };
        if !pages_of(&pending.range).contains(&page) {
            return;
        }
        let Some(part) = page_part(page, bytes, &pending.range) else {
            return;
        };
        pending.parts.insert(page, part);
        if pages_of(&pending.range).all(|p| pending.parts.contains_key(&p)) {
            let kind = pending.kind;
            let len = pending.range.end - pending.range.start;
            self.copy.note = Some(match finish_copy(pending) {
                Ok(text) => {
                    self.copy.ready = Some(text);
                    self.copy.ready_for = Some((pending.range.clone(), pending.cursor));
                    (copied_note(len, kind), false)
                }
                Err(e) => (e.to_string(), true),
            });
            self.copy.pending = None;
        }
    }

    /// Draws the view; `Changed` when the bytes were edited this pass,
    /// otherwise the selection's change, if any.
    pub fn show(&mut self, ui: &mut Ui, id: Id, src: &mut dyn HexSource) -> Option<HexAction> {
        let before = self.selection.clone();
        let version = self.edit.as_ref().map(HexBuf::version);
        let made_for = self.copy.ready_for.take();
        if let Some(text) = self.copy.ready.take()
            && made_for.is_some_and(|(range, cursor)| {
                self.selection.as_ref() == Some(&range) && self.cursor == cursor
            })
        {
            ui.ctx().copy_text(text);
        }
        if ui.ctx().text_edit_focused() {
            self.keys = false;
        }
        if self.keys {
            self.take_keys(ui, id);
        }
        self.toolbar(ui, id, src);
        self.notes(ui);
        self.inspector(ui, id);
        self.strings_panel(ui, id, src);
        self.rows(ui, id, src);
        if self.edit.as_ref().map(HexBuf::version) != version {
            return Some(HexAction::Changed);
        }
        match &self.selection {
            Some(r) if self.selection != before => Some(HexAction::Selected(r.clone())),
            _ => None,
        }
    }

    /// Applies the editing keys of this pass, in order.
    fn apply_edits(&mut self, keys: Vec<EditKey>) {
        for key in keys {
            let Some(buf) = &mut self.edit else {
                return;
            };
            let before = buf.version();
            let result = match key {
                EditKey::Undo => {
                    if let Some(at) = buf.undo() {
                        self.low_nibble = false;
                        self.after_edit(at as u64);
                    }
                    Ok(())
                }
                EditKey::Redo => {
                    if let Some(at) = buf.redo() {
                        self.low_nibble = false;
                        self.after_edit(at as u64);
                    }
                    Ok(())
                }
                EditKey::ToggleMode => {
                    self.insert_mode = !self.insert_mode;
                    self.low_nibble = false;
                    Ok(())
                }
                EditKey::Backspace => {
                    self.delete_key(true);
                    Ok(())
                }
                EditKey::Delete => {
                    self.delete_key(false);
                    Ok(())
                }
                EditKey::Text(text) => text.chars().try_for_each(|c| self.type_char(c)),
            };
            match result {
                Ok(()) => {
                    if self.edit.as_ref().map(HexBuf::version) != Some(before) {
                        self.edit_note = None;
                    }
                }
                Err(e) => self.edit_note = Some(e),
            }
        }
    }

    /// The bytes changed: the size, the old hits and copies, a strings list
    /// made before; the cursor goes to `at`.
    fn after_edit(&mut self, at: u64) {
        if let Some(buf) = &self.edit {
            self.total = buf.bytes().len() as u64;
        }
        self.search.hits.clear();
        self.search.needle = None;
        self.search.more = false;
        self.drop_copy();
        if self.strings.listed {
            self.strings.stale = true;
        }
        self.place(at);
    }

    /// One typed character at the cursor.
    fn type_char(&mut self, c: char) -> Result<(), &'static str> {
        let at = self.cursor;
        let insert = self.insert_mode;
        let low = self.low_nibble;
        let Some(buf) = &mut self.edit else {
            return Ok(());
        };
        let version = buf.version();
        let i = usize::try_from(at).map_err(|_| super::hexbuf::GROW_REFUSED)?;
        match self.column {
            Column::Hex => {
                let Some(d) = c.to_digit(16) else {
                    return Err(HEX_DIGITS_ONLY);
                };
                let d = d as u8;
                if low {
                    buf.overwrite_nibble(i, false, d)?;
                    self.low_nibble = false;
                    self.typed(version, at + 1);
                } else {
                    if insert {
                        buf.insert(i, &[d << 4])?;
                    } else {
                        buf.overwrite_nibble(i, true, d)?;
                    }
                    self.typed(version, at);
                    self.low_nibble = true;
                }
            }
            Column::Ascii => {
                if !(' '..='~').contains(&c) {
                    return Err(ASCII_ONLY);
                }
                if insert {
                    buf.insert(i, &[c as u8])?;
                } else {
                    buf.overwrite_byte(i, c as u8)?;
                }
                self.low_nibble = false;
                self.typed(version, at + 1);
            }
        }
        Ok(())
    }

    /// After a typed character: `after_edit` when the bytes changed since
    /// `version`. When they didn't (a value typed over itself) only the
    /// cursor moves, so hits and copies stay.
    fn typed(&mut self, version: u64, at: u64) {
        if self.edit.as_ref().map(HexBuf::version) == Some(version) {
            self.place(at);
        } else {
            self.after_edit(at);
        }
    }

    /// Delete or Backspace: a selection of more than one byte goes;
    /// otherwise the byte at the cursor (Delete) or before it (Backspace).
    fn delete_key(&mut self, back: bool) {
        let cursor = self.cursor;
        let range = match self.selection.clone() {
            Some(r) if r.end - r.start > 1 => r,
            _ if back => match cursor.checked_sub(1) {
                Some(b) => b..cursor,
                None => return,
            },
            _ => cursor..cursor.saturating_add(1),
        };
        let (Ok(from), Ok(to)) = (usize::try_from(range.start), usize::try_from(range.end)) else {
            return;
        };
        let Some(buf) = &mut self.edit else {
            return;
        };
        let before = buf.version();
        buf.delete(from..to);
        if buf.version() != before {
            self.low_nibble = false;
            self.after_edit(range.start);
        }
    }

    /// Rows per Page Up/Down.
    fn page_rows(&self) -> u64 {
        let d = &self.drawn;
        if d.row_h > 0.0 {
            ((d.view / d.row_h) as u64).saturating_sub(1).max(1)
        } else {
            16
        }
    }

    /// The navigation keys of this pass, consumed.
    fn take_keys(&mut self, ui: &mut Ui, id: Id) {
        #[derive(Clone, Copy)]
        enum Step {
            Back(u64),
            On(u64),
            Start,
            End,
        }
        let page = self.page_rows() * ROW;
        let steps = [
            (Key::ArrowLeft, Step::Back(1)),
            (Key::ArrowRight, Step::On(1)),
            (Key::ArrowUp, Step::Back(ROW)),
            (Key::ArrowDown, Step::On(ROW)),
            (Key::PageUp, Step::Back(page)),
            (Key::PageDown, Step::On(page)),
            (Key::Home, Step::Start),
            (Key::End, Step::End),
        ];
        let mut moves = Vec::new();
        let mut edits = Vec::new();
        let editing = self.is_editable();
        let (goto, escape) = ui.input_mut(|i| {
            let goto = i.consume_key(Modifiers::COMMAND, Key::L);
            let escape = i.consume_key(Modifiers::NONE, Key::Escape);
            for (key, step) in steps {
                // Shift first: a plain pattern also matches a shifted key.
                for (mods, extend) in [(Modifiers::SHIFT, true), (Modifiers::NONE, false)] {
                    let n = i.count_and_consume_key(mods, key);
                    moves.extend(std::iter::repeat_n((step, extend), n));
                }
            }
            if editing {
                i.events.retain(|e| match edit_key(e) {
                    Some(Some(k)) => {
                        edits.push(k);
                        false
                    }
                    Some(None) => false,
                    None => true,
                });
            }
            (goto, escape)
        });
        for (step, extend) in moves {
            let last = self.last_pos().unwrap_or(0);
            let to = match step {
                Step::Back(n) => self.cursor.saturating_sub(n),
                Step::On(n) => self.cursor.saturating_add(n).min(last),
                Step::Start => 0,
                Step::End => last,
            };
            self.move_cursor(to, extend);
            self.reveal = true;
        }
        self.apply_edits(edits);
        if goto {
            ui.memory_mut(|m| m.request_focus(goto_field_id(id)));
        }
        if escape {
            self.keys = false;
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, id: Id, src: &mut dyn HexSource) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Go to");
            let field = ui.add(
                TextEdit::singleline(&mut self.goto_text)
                    .id(goto_field_id(id))
                    .hint_text("0x1f or 31")
                    .desired_width(100.0),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if ui.button("Go").clicked() || enter {
                match parse_goto(&self.goto_text, self.total) {
                    Ok(at) => {
                        self.goto_error = None;
                        self.jump_to(at, 1);
                    }
                    Err(e) => self.goto_error = Some(e),
                }
            }
            ui.separator();
            for (mode, label) in [
                (NeedleMode::Hex, "Hex"),
                (NeedleMode::Text, "Text"),
                (NeedleMode::Utf16, "UTF-16"),
            ] {
                if ui
                    .selectable_label(self.search.mode == mode, label)
                    .clicked()
                {
                    self.search.mode = mode;
                }
            }
            let hint = match self.search.mode {
                NeedleMode::Hex => "de ad ?? ef",
                NeedleMode::Text | NeedleMode::Utf16 => "Text",
            };
            let field = ui.add(
                TextEdit::singleline(&mut self.search.text)
                    .id(id.with("find"))
                    .hint_text(hint)
                    .desired_width(140.0),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if ui.button("Find").clicked() || enter {
                self.find(src);
            }
            let any = !self.search.hits.is_empty();
            if ui.add_enabled(any, Button::new("Previous")).clicked() {
                self.prev_hit();
            }
            if ui.add_enabled(any, Button::new("Next")).clicked() {
                self.next_hit();
            }
            if self.search.running && ui.button("Stop").clicked() {
                self.stop_search(src);
            }
            let count = self.search.count_text();
            if !count.is_empty() {
                ui.label(count);
            }
            ui.separator();
            let can_copy = self.selection.as_ref().is_some_and(|r| r.start < r.end);
            for (kind, label) in [(CopyKind::Hex, "Copy hex"), (CopyKind::Text, "Copy text")] {
                if ui.add_enabled(can_copy, Button::new(label)).clicked()
                    && let Ok(Some(text)) = self.copy_selection(kind, src)
                {
                    ui.ctx().copy_text(text);
                }
            }
            ui.add_enabled_ui(can_copy, |ui| {
                ui.menu_button("Copy as…", |ui| {
                    for (form, label) in COPY_FORMS {
                        if ui.button(label).clicked() {
                            if let Ok(Some(text)) = self.copy_selection(CopyKind::As(form), src) {
                                ui.ctx().copy_text(text);
                            }
                            ui.close();
                        }
                    }
                });
            });
            if self.is_editable() {
                ui.separator();
                for (insert, label) in [(false, "Overwrite"), (true, "Insert")] {
                    if ui
                        .selectable_label(self.insert_mode == insert, label)
                        .clicked()
                    {
                        self.insert_mode = insert;
                        self.low_nibble = false;
                    }
                }
                let (undo, redo) = self
                    .edit
                    .as_ref()
                    .map_or((false, false), |b| (b.can_undo(), b.can_redo()));
                if ui.add_enabled(undo, Button::new("Undo")).clicked() {
                    self.apply_edits(vec![EditKey::Undo]);
                }
                if ui.add_enabled(redo, Button::new("Redo")).clicked() {
                    self.apply_edits(vec![EditKey::Redo]);
                }
            }
        });
    }

    /// The reasons and results under the toolbar, as small text.
    fn notes(&mut self, ui: &mut Ui) {
        let p = theme::palette_of(ui);
        let note = |ui: &mut Ui, text: &str, problem: bool| {
            let color = if problem { p.warn_text } else { p.muted };
            ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
        };
        if let Some(e) = self.goto_error {
            note(ui, e, true);
        }
        if let Some(e) = self.search.error {
            note(ui, e, true);
        }
        if let Some(reason) = self.search.stopped {
            note(ui, &format!("Stopped: {reason}"), true);
        }
        if let Some(e) = self.edit_note {
            note(ui, e, true);
        }
        if self.is_editable() {
            let mode = if self.insert_mode {
                "Insert"
            } else {
                "Overwrite"
            };
            let column = match self.column {
                Column::Hex => "hex digits go to the hex column",
                Column::Ascii => "characters go to the ASCII column",
            };
            note(
                ui,
                &format!("{mode}: {column} (click the other column to switch)"),
                false,
            );
        }
        let can_copy = self.selection.as_ref().is_some_and(|r| r.start < r.end);
        match &self.copy.note {
            Some((text, problem)) => note(ui, text, *problem),
            None if !can_copy => note(ui, NO_SELECTION, false),
            None => {}
        }
        let place = match &self.selection {
            Some(r) if r.end - r.start > 1 => format!(
                "Selected 0x{:x}–0x{:x} ({} bytes)",
                r.start,
                r.end - 1,
                grouped(r.end - r.start)
            ),
            _ => format!(
                "Offset 0x{:x} of {} bytes",
                self.cursor,
                grouped(self.total)
            ),
        };
        note(ui, &place, false);
    }

    /// The collapsible Inspector: the values of the bytes at the cursor.
    fn inspector(&mut self, ui: &mut Ui, id: Id) {
        let muted = theme::palette_of(ui).muted;
        let open = self.inspector_open;
        let out = CollapsingHeader::new("Inspector")
            .id_salt(id.with("inspector"))
            .open(Some(open))
            .show(ui, |ui| {
                let at = self.cursor;
                let bytes: Vec<u8> = (at..at.saturating_add(8))
                    .map_while(|a| self.byte_at(a))
                    .collect();
                let values = inspect(&bytes);
                Grid::new(id.with("inspector-grid"))
                    .num_columns(6)
                    .spacing([12.0, 2.0])
                    .show(ui, |ui| {
                        for (i, (name, value)) in values.rows.iter().enumerate() {
                            ui.label(RichText::new(*name).small().color(muted));
                            ui.label(RichText::new(value).monospace());
                            if i % 3 == 2 {
                                ui.end_row();
                            }
                        }
                    });
                let note = format!(
                    "At 0x{at:x}; LE is little endian, BE big endian; Unix time reads LE; — means too few bytes are there"
                );
                ui.add(Label::new(RichText::new(note).small().color(muted)).wrap());
            });
        if out.header_response.clicked() {
            self.inspector_open = !open;
        }
    }

    /// The collapsible Strings panel: the minimum length, List strings or
    /// Stop, and the runs with their offsets; a click on one selects it.
    fn strings_panel(&mut self, ui: &mut Ui, id: Id, src: &mut dyn HexSource) {
        let p = theme::palette_of(ui);
        let open = self.strings.open;
        let can_list = self.can_list_strings(&*src);
        let mut jump = None;
        let mut drawn = Vec::new();
        let out = CollapsingHeader::new("Strings")
            .id_salt(id.with("strings"))
            .open(Some(open))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Minimum length");
                    let field = ui.add(
                        TextEdit::singleline(&mut self.strings.min_text)
                            .id(id.with("strings-min"))
                            .desired_width(40.0),
                    );
                    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    if self.strings.running {
                        if ui.button("Stop").clicked() {
                            self.stop_strings(src);
                        }
                    } else if ui.add_enabled(can_list, Button::new("List strings")).clicked()
                        || (enter && can_list)
                    {
                        self.list_strings(src);
                    }
                });
                let small = |ui: &mut Ui, text: &str, problem: bool| {
                    let color = if problem { p.warn_text } else { p.muted };
                    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
                };
                small(
                    ui,
                    "ASCII and UTF-16 runs at least this long (2 to 64 characters); click one to select it",
                    false,
                );
                if !can_list {
                    small(ui, "Strings aren't available for this file", false);
                }
                if let Some(e) = self.strings.error {
                    small(ui, e, true);
                }
                if let Some(reason) = self.strings.stopped {
                    small(ui, &format!("Stopped: {reason}"), true);
                }
                if self.strings.listed {
                    let n = self.strings.runs.len() as u64;
                    let mut status = match n {
                        1 => "1 string".to_string(),
                        n => format!("{} strings", grouped(n)),
                    };
                    if self.strings.running || self.strings.stopped.is_some() {
                        status.push_str(" so far");
                    }
                    small(ui, &status, false);
                }
                if self.strings.more {
                    let cut = format!(
                        "Showing the first {} strings; the rest were left out",
                        grouped(MAX_STRING_RUNS as u64)
                    );
                    small(ui, &cut, true);
                }
                if self.strings.stale {
                    small(
                        ui,
                        "The bytes changed since this list was made; list again",
                        true,
                    );
                }
                if self.strings.runs.is_empty() {
                    return;
                }
                let width = offset_digits(self.total);
                let row_h = ui.text_style_height(&TextStyle::Monospace) + 4.0;
                ScrollArea::vertical()
                    .id_salt(id.with("strings-list"))
                    .max_height(150.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, self.strings.runs.len(), |ui, range| {
                        for run in self.strings.runs.get(range).unwrap_or_default() {
                            let kind = if run.utf16 { "UTF-16" } else { "ASCII " };
                            let more = if run.cut { "…" } else { "" };
                            let text = format!(
                                "0x{:0width$x}  {kind}  {}{more}",
                                run.offset, run.text
                            );
                            let resp = ui.add(
                                Label::new(RichText::new(text).monospace())
                                    .truncate()
                                    .sense(Sense::click()),
                            );
                            drawn.push((run.offset, resp.rect));
                            if resp.clicked() {
                                let unit = if run.utf16 { 2 } else { 1 };
                                jump = Some((run.offset, run.text.chars().count() as u64 * unit));
                            }
                        }
                    });
            });
        if out.header_response.clicked() {
            self.strings.open = !open;
        }
        self.strings.drawn = drawn;
        if let Some((offset, len)) = jump {
            self.jump_to(offset, len);
        }
    }

    fn rows(&mut self, ui: &mut Ui, id: Id, src: &mut dyn HexSource) {
        if self.total == 0 && !self.is_editable() {
            let muted = theme::palette_of(ui).muted;
            ui.label(RichText::new("This file is empty.").color(muted));
            return;
        }
        let font: FontId = TextStyle::Monospace.resolve(ui.style());
        let (cw, line_h) = ui.fonts_mut(|f| (f.glyph_width(&font, '0'), f.row_height(&font)));
        let row_h = (line_h + 2.0).round();
        // An editable view has a place after the last byte, to append.
        let slots = self.total + u64::from(self.is_editable());
        let rows_total = slots.div_ceil(ROW);
        let max_base = rows_total.saturating_sub(WINDOW_ROWS);
        self.base_row = self.base_row.min(max_base);
        let mut offset = self.pending_offset.take();
        if std::mem::take(&mut self.reveal) {
            offset = self.reveal_offset(rows_total, max_base, row_h).or(offset);
        }
        let base = self.base_row;
        let window = (rows_total - base).min(WINDOW_ROWS) as usize;
        let off_digits = offset_digits(self.total);
        let hex_x = 2 + off_digits + GAP;
        let ascii_x = hex_x + HEX_CHARS - 1 + GAP;
        let width = (ascii_x + ROW as usize) as f32 * cw;

        let p = theme::palette_of(ui);
        let sel_fill = ui.visuals().selection.bg_fill;
        let thin = Stroke::new(1.0, p.accent);
        let thick = Stroke::new(2.0, p.accent);
        // In an editable view the column typing goes to has the thick
        // cursor, and only the low digit once the high one was typed.
        let (hex_stroke, ascii_stroke) = match (self.is_editable(), self.column) {
            (true, Column::Hex) => (thick, thin),
            (true, Column::Ascii) => (thin, thick),
            (false, _) => (thin, thin),
        };
        let low_nibble = self.low_nibble;
        let mut area = ScrollArea::both()
            .id_salt(id.with("rows"))
            .auto_shrink([false, false])
            .scroll_source(ScrollSource::SCROLL_BAR | ScrollSource::MOUSE_WHEEL);
        if let Some(y) = offset {
            area = area.vertical_scroll_offset(y);
        }
        // Room under the rows for a line per failed page shown last pass.
        let failed_before = self.failed_shown(&self.drawn.rows);
        if !failed_before.is_empty() {
            let line = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
            let room = ui.available_height() - failed_before.len() as f32 * line;
            area = area.max_height(room.max(row_h));
        }
        let mut drawn = Vec::new();
        let mut pressed = false;
        let out = ui
            .scope(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                area.show_rows(ui, row_h, window, |ui, range| {
                    for r in range {
                        let row = base + r as u64;
                        let (rect, _) = ui.allocate_exact_size(vec2(width, row_h), Sense::hover());
                        let resp =
                            ui.interact(rect, id.with(("row", row)), Sense::click_and_drag());
                        pressed |= resp.is_pointer_button_down_on();
                        let start = row * ROW;
                        let end = start.saturating_add(ROW).min(self.total);
                        if !self.is_local() {
                            for page in [start / HEX_PAGE, (end - 1) / HEX_PAGE] {
                                if self.pages.wants(page) {
                                    src.request_page(&self.file, page);
                                    self.pages.asked(page);
                                }
                            }
                        }
                        let bytes: Vec<Option<u8>> =
                            (start..end).map(|at| self.byte_at(at)).collect();
                        // A row lies in one page (`HEX_PAGE` is a multiple of 16).
                        let failed = self.pages.failed(start / HEX_PAGE).is_some();
                        let (hex_missing, ascii_missing) =
                            if failed { ("--", ' ') } else { ("··", '·') };
                        let painter = ui.painter();
                        let cells_end = start.saturating_add(ROW).min(slots);
                        for (i, at) in (start..cells_end).enumerate() {
                            let hx = rect.left() + (hex_x + hex_char(i)) as f32 * cw;
                            let ax = rect.left() + (ascii_x + i) as f32 * cw;
                            let cells = [
                                Rect::from_min_size(
                                    Pos2::new(hx, rect.top()),
                                    vec2(2.0 * cw, row_h),
                                ),
                                Rect::from_min_size(Pos2::new(ax, rect.top()), vec2(cw, row_h)),
                            ];
                            if self.selection.as_ref().is_some_and(|s| s.contains(&at)) {
                                for c in cells {
                                    painter.rect_filled(c, 0.0, sel_fill);
                                }
                            }
                            if at == self.cursor {
                                let [mut hex_cell, ascii_cell] = cells;
                                if low_nibble {
                                    hex_cell.min.x += cw;
                                }
                                for (c, stroke) in
                                    [(hex_cell, hex_stroke), (ascii_cell, ascii_stroke)]
                                {
                                    painter.rect_stroke(c, 0.0, stroke, egui::StrokeKind::Inside);
                                }
                            }
                        }
                        let y = rect.center().y;
                        let at_col = |col: usize| Pos2::new(rect.left() + col as f32 * cw, y);
                        painter.text(
                            at_col(0),
                            Align2::LEFT_CENTER,
                            format!("0x{start:0off_digits$x}"),
                            font.clone(),
                            p.muted,
                        );
                        painter.text(
                            at_col(hex_x),
                            Align2::LEFT_CENTER,
                            hex_column(&bytes, hex_missing),
                            font.clone(),
                            p.text,
                        );
                        painter.text(
                            at_col(ascii_x),
                            Align2::LEFT_CENTER,
                            ascii_column_with(&bytes, ascii_missing),
                            font.clone(),
                            p.text,
                        );
                        drawn.push((row, rect));
                    }
                })
            })
            .inner;
        self.drawn = Drawn {
            rows: drawn,
            cw,
            row_h,
            hex_x,
            ascii_x,
            offset: out.state.clamped_offset().y,
            view: out.inner_rect.height(),
            retry: Vec::new(),
        };
        self.failed_lines(ui, src);
        if pressed {
            self.pointer_select(ui);
        }
        self.move_window(ui, rows_total, max_base);
    }

    /// The failed pages among `rows`, in order, with their reasons.
    fn failed_shown(&self, rows: &[(u64, Rect)]) -> Vec<(u64, &'static str)> {
        let mut out: Vec<(u64, &'static str)> = Vec::new();
        for (row, _) in rows {
            let page = row.saturating_mul(ROW) / HEX_PAGE;
            if let Some(reason) = self.pages.failed(page)
                && out.last().is_none_or(|(p, _)| *p != page)
            {
                out.push((page, reason));
            }
        }
        out
    }

    /// A small line under the rows for each failed page shown, with Retry.
    fn failed_lines(&mut self, ui: &mut Ui, src: &mut dyn HexSource) {
        let warn = theme::palette_of(ui).warn_text;
        for (page, reason) in self.failed_shown(&self.drawn.rows) {
            let text = self.failed_text(page, reason);
            ui.horizontal(|ui| {
                ui.add(Label::new(RichText::new(text).small().color(warn)).wrap());
                let retry = ui.button("Retry");
                self.drawn.retry.push((page, retry.rect));
                if retry.clicked() {
                    self.pages.clear_failed(page);
                    if self.pages.wants(page) {
                        src.request_page(&self.file, page);
                        self.pages.asked(page);
                    }
                }
            });
        }
    }

    /// The scroll offset that shows the cursor's row, moving the window
    /// when the row is outside it.
    fn reveal_offset(&mut self, rows_total: u64, max_base: u64, row_h: f32) -> Option<f32> {
        let row = self.cursor / ROW;
        let base = self.base_row;
        let window = (rows_total - base).min(WINDOW_ROWS);
        if row < base || row >= base + window {
            self.base_row = row.saturating_sub(WINDOW_ROWS / 2).min(max_base);
            return Some((row - self.base_row) as f32 * row_h);
        }
        let top = (row - base) as f32 * row_h;
        let bottom = top + row_h;
        let (offset, view) = (self.drawn.offset, self.drawn.view);
        if top < offset || view <= 0.0 {
            Some(top)
        } else if bottom > offset + view {
            Some(bottom - view)
        } else {
            None
        }
    }

    /// A press or drag on the rows: the press takes the keyboard and puts
    /// the cursor there (Shift extends), a drag extends to the pointer.
    fn pointer_select(&mut self, ui: &Ui) {
        let (pos, pressed, shift) = ui.input(|i| {
            (
                i.pointer.interact_pos(),
                i.pointer.primary_pressed(),
                i.modifiers.shift,
            )
        });
        let Some((at, column)) = pos.and_then(|p| self.byte_under(p)) else {
            return;
        };
        if pressed {
            self.keys = true;
            self.column = column;
            self.move_cursor(at, shift);
        } else {
            self.move_cursor(at, true);
        }
    }

    /// Moves the window of rows when the view nears its edge, keeping what
    /// is shown in place (the new offset applies next pass).
    fn move_window(&mut self, ui: &Ui, rows_total: u64, max_base: u64) {
        let d = &self.drawn;
        if d.row_h <= 0.0 || max_base == 0 {
            return;
        }
        let first = (d.offset / d.row_h) as u64;
        let base = self.base_row;
        let near_top = base > 0 && first < WINDOW_ROWS / 4;
        let near_end = base < max_base && first > WINDOW_ROWS * 3 / 4;
        if !(near_top || near_end) || first >= rows_total {
            return;
        }
        let new_base = (base + first).saturating_sub(WINDOW_ROWS / 2).min(max_base);
        if new_base != base {
            let shift = (base as f64 - new_base as f64) * f64::from(d.row_h);
            self.pending_offset = Some((f64::from(d.offset) + shift) as f32);
            self.base_row = new_base;
            ui.ctx().request_repaint();
        }
    }
}

/// A finished copy's text, from its parts in page order.
fn finish_copy(pending: &PendingCopy) -> Result<String, &'static str> {
    let bytes: Vec<u8> = pending.parts.values().flatten().copied().collect();
    if bytes.len() as u64 != pending.range.end - pending.range.start {
        return Err("Part of the selection couldn't be read");
    }
    copy_text(&bytes, pending.kind)
}

/// The strings' minimum length typed: digits, clamped to 2–64 (so a huge
/// number is 64).
pub fn parse_min_len(text: &str) -> Result<usize, &'static str> {
    let t = text.trim();
    if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit()) {
        return Err(MIN_LEN_HELP);
    }
    Ok(t.parse::<u64>().map_or(64, |n| n.clamp(2, 64) as usize))
}

/// An offset typed into Go to: `0x` and hex digits, or decimal digits;
/// clamped to the last byte.
pub fn parse_goto(text: &str, total: u64) -> Result<u64, &'static str> {
    let t = text.trim();
    let (digits, radix) = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (t, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(GOTO_HELP);
    }
    let last = total.saturating_sub(1);
    // Only an overflow is left to fail: past any end, so the last byte.
    Ok(u64::from_str_radix(digits, radix).map_or(last, |v| v.min(last)))
}

/// What Find looks for. Hex: bytes as pairs of hex digits, spaces between
/// them optional, `??` for any byte. Text and UTF-16 as typed.
pub fn parse_needle(text: &str, mode: NeedleMode) -> Result<HexNeedle, &'static str> {
    if text.len() > MAX_NEEDLE_TEXT {
        return Err(TOO_LONG);
    }
    let needle = match mode {
        NeedleMode::Hex => {
            let mut bytes = Vec::new();
            for token in text.split_whitespace() {
                let chars: Vec<char> = token.chars().collect();
                for pair in chars.chunks(2) {
                    match *pair {
                        ['?', '?'] => bytes.push(None),
                        [hi, lo] => match (hi.to_digit(16), lo.to_digit(16)) {
                            (Some(hi), Some(lo)) => bytes.push(Some((hi * 16 + lo) as u8)),
                            _ => return Err(NOT_HEX),
                        },
                        _ => return Err(WHOLE_BYTES),
                    }
                }
            }
            HexNeedle::Bytes(bytes)
        }
        NeedleMode::Text => HexNeedle::Utf8(text.to_string()),
        NeedleMode::Utf16 => HexNeedle::Utf16le(text.to_string()),
    };
    match needle_problem(&needle) {
        None => Ok(needle),
        Some(problem) if needle_len(&needle) == 0 => Err(problem),
        Some(_) => Err(TOO_LONG),
    }
}

#[cfg(test)]
impl HexView {
    /// Gives the view the keyboard (as a press on its rows does).
    pub fn give_keys(&mut self) {
        self.keys = true;
    }

    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// The pages a paged view keeps now.
    pub fn pages_kept(&self) -> usize {
        self.pages.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table::testing;
    use aemu_core::EDIT_CAP;
    use egui::{Event, Key, Modifiers, epaint::Shape};

    /// A source that records what the view asked for.
    #[derive(Default)]
    struct Recorder {
        pages: Vec<u64>,
        searches: Vec<u64>,
        cancels: usize,
        strings: Vec<usize>,
        strings_cancels: usize,
    }

    impl HexSource for Recorder {
        fn request_page(&mut self, _file: &HexFile, page: u64) {
            self.pages.push(page);
        }
        fn search(&mut self, _file: &HexFile, _needle: &HexNeedle, from: u64) {
            self.searches.push(from);
        }
        fn cancel_search(&mut self, _file: &HexFile) {
            self.cancels += 1;
        }
        fn strings(&mut self, _file: &HexFile, min_len: usize) {
            self.strings.push(min_len);
        }
        fn cancel_strings(&mut self, _file: &HexFile) {
            self.strings_cancels += 1;
        }
        fn supports_strings(&self) -> bool {
            true
        }
    }

    /// A source with only the three methods M6's workbench implements.
    #[derive(Default)]
    struct ThreeMethods {
        pages: Vec<u64>,
    }

    impl HexSource for ThreeMethods {
        fn request_page(&mut self, _file: &HexFile, page: u64) {
            self.pages.push(page);
        }
        fn search(&mut self, _file: &HexFile, _needle: &HexNeedle, _from: u64) {}
        fn cancel_search(&mut self, _file: &HexFile) {}
    }

    impl Recorder {
        fn calls(&self) -> usize {
            self.pages.len()
                + self.searches.len()
                + self.cancels
                + self.strings.len()
                + self.strings_cancels
        }
    }

    fn file() -> HexFile {
        HexFile::Device {
            path: "/data/local/tmp/x.bin".into(),
        }
    }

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

    /// One pass of the view in a 700×400 window: its action and every text
    /// it drew, one shape per line.
    fn pass(
        ctx: &egui::Context,
        view: &mut HexView,
        src: &mut dyn HexSource,
        events: Vec<Event>,
    ) -> (Option<HexAction>, String) {
        let (action, text, _) = pass_full(ctx, view, src, events);
        (action, text)
    }

    /// As `pass`, with the texts put on the clipboard.
    fn pass_full(
        ctx: &egui::Context,
        view: &mut HexView,
        src: &mut dyn HexSource,
        events: Vec<Event>,
    ) -> (Option<HexAction>, String, Vec<String>) {
        let mut action = None;
        let mut input = testing::input((700.0, 400.0), events);
        input.focused = true;
        let mut output = ctx.run_ui(input, |ui| {
            action = view.show(ui, Id::unique("hex"), src);
        });
        output.textures_delta.clear();
        let mut text = String::new();
        for s in &output.shapes {
            collect_text(&s.shape, &mut text);
        }
        let copies = output
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        (action, text, copies)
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

    #[test]
    fn only_visible_pages_requested() {
        let ctx = egui::Context::default();
        let mut src = Recorder::default();
        let mut view = HexView::paged(file(), 10 * 1024 * 1024);
        pass(&ctx, &mut view, &mut src, vec![]);
        assert_eq!(src.pages, vec![0], "the first rows are in page 0");
        pass(&ctx, &mut view, &mut src, vec![]);
        assert_eq!(src.pages, vec![0], "a page asked for isn't asked again");
        view.jump_to(5 * 1024 * 1024, 1);
        pass(&ctx, &mut view, &mut src, vec![]);
        pass(&ctx, &mut view, &mut src, vec![]);
        assert_eq!(src.pages, vec![0, 80], "only the page now shown");
    }

    #[test]
    fn hex_view_keeps_at_most_16_pages() {
        let mut view = HexView::paged(file(), 100 * HEX_PAGE);
        for p in 0..16 {
            view.page_arrived(p, vec![p as u8; HEX_PAGE as usize]);
        }
        assert_eq!(view.pages.len(), 16);
        // Page 0 was used last: page 1 is the one to go.
        assert_eq!(view.byte_at(0), Some(0));
        view.page_arrived(16, vec![16; HEX_PAGE as usize]);
        assert_eq!(view.pages.len(), 16);
        assert!(view.pages.contains(0) && view.pages.contains(16));
        assert!(!view.pages.contains(1));
        for p in 17..40 {
            view.page_arrived(p, vec![0; HEX_PAGE as usize]);
        }
        assert_eq!(view.pages.len(), 16);
        // A page past the end is dropped; one longer than a page is cut.
        view.page_arrived(500, vec![1; 10]);
        assert!(!view.pages.contains(500));
        view.page_arrived(41, vec![1; HEX_PAGE as usize + 10]);
        assert_eq!(view.byte_at(41 * HEX_PAGE), Some(1));
        assert_eq!(view.byte_at(42 * HEX_PAGE), None);
    }

    #[test]
    fn goto_hex_and_decimal_and_clamp() {
        assert_eq!(parse_goto("0x10", 100), Ok(16));
        assert_eq!(parse_goto("20", 100), Ok(20));
        assert_eq!(parse_goto("  0X1f ", 100), Ok(31));
        assert_eq!(parse_goto("0xffffffff", 100), Ok(99));
        assert_eq!(parse_goto("99999999999999999999999", 100), Ok(99));
        assert_eq!(parse_goto("zz", 100), Err("Type an offset like 0x1f or 31"));
        assert_eq!(parse_goto("1f", 100), Err("Type an offset like 0x1f or 31"));
        assert_eq!(parse_goto("", 100), Err("Type an offset like 0x1f or 31"));
        assert_eq!(parse_goto("0x", 100), Err("Type an offset like 0x1f or 31"));
        assert_eq!(parse_goto("5", 0), Ok(0));
    }

    #[test]
    fn needle_parse_with_wildcards_and_errors() {
        assert_eq!(
            parse_needle("de ad ?? ef", NeedleMode::Hex),
            Ok(HexNeedle::Bytes(vec![
                Some(0xde),
                Some(0xad),
                None,
                Some(0xef)
            ]))
        );
        assert_eq!(
            parse_needle("DEAD??", NeedleMode::Hex),
            Ok(HexNeedle::Bytes(vec![Some(0xde), Some(0xad), None]))
        );
        assert_eq!(
            parse_needle("d", NeedleMode::Hex),
            Err("Use whole bytes like 0a")
        );
        assert_eq!(
            parse_needle("de a", NeedleMode::Hex),
            Err("Use whole bytes like 0a")
        );
        assert!(parse_needle("zz", NeedleMode::Hex).is_err());
        assert!(parse_needle("?a", NeedleMode::Hex).is_err());
        let long = "00 ".repeat(257);
        assert_eq!(
            parse_needle(&long, NeedleMode::Hex),
            Err("At most 256 bytes")
        );
        assert_eq!(
            parse_needle(&"a".repeat(257), NeedleMode::Text),
            Err("At most 256 bytes")
        );
        assert_eq!(
            parse_needle("", NeedleMode::Text),
            Err("Type something to search for")
        );
        assert_eq!(
            parse_needle("  ", NeedleMode::Hex),
            Err("Type something to search for")
        );
        assert_eq!(
            parse_needle("a b", NeedleMode::Text),
            Ok(HexNeedle::Utf8("a b".into()))
        );
        assert_eq!(
            parse_needle("ab", NeedleMode::Utf16),
            Ok(HexNeedle::Utf16le("ab".into()))
        );
    }

    #[test]
    fn ascii_column_dots_non_printable() {
        let bytes = b"A\x00\x7f ~\xff\x1b[\x1f\xe2\x80\xaez".to_vec();
        let shown: Vec<Option<u8>> = bytes.iter().map(|b| Some(*b)).collect();
        assert_eq!(ascii_column(&shown), "A.. ~..[....z");
        let ctx = egui::Context::default();
        let mut view = HexView::in_memory(file(), bytes);
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("A.. ~..[....z"), "{drawn}");
        assert!(drawn.contains("0x00000000"), "{drawn}");
        assert!(
            drawn.contains("41 00 7f 20 7e ff 1b 5b  1f e2 80 ae 7a"),
            "{drawn}"
        );
        assert!(!drawn.contains('\x1b') && !drawn.contains('\u{202e}'));
    }

    #[test]
    fn search_next_jumps_to_hit() {
        let mut bytes = vec![0u8; 64];
        bytes[5..8].copy_from_slice(b"abc");
        bytes[40..43].copy_from_slice(b"abc");
        let mut view = HexView::in_memory(file(), bytes);
        let mut src = NoSource;
        view.search.mode = NeedleMode::Text;
        view.search.text = "abc".into();
        view.find(&mut src);
        assert_eq!(view.search.hits, vec![5, 40]);
        view.next_hit();
        assert_eq!((view.cursor, view.selection.clone()), (5, Some(5..8)));
        view.next_hit();
        assert_eq!((view.cursor, view.selection.clone()), (40, Some(40..43)));
        view.next_hit();
        assert_eq!(view.cursor, 5, "Next wraps to the first hit");
        view.prev_hit();
        assert_eq!(view.cursor, 40, "Previous wraps to the last hit");

        // A paged view asks its source and takes the hits it answers.
        let mut rec = Recorder::default();
        let mut paged = HexView::paged(file(), 1 << 20);
        paged.search.mode = NeedleMode::Hex;
        paged.search.text = "de ad".into();
        paged.find(&mut rec);
        assert_eq!(rec.searches, vec![0]);
        paged.search_hits(&[100, 2000], false, false);
        paged.search_hits(&[3000, 1 << 30], true, false);
        assert_eq!(
            paged.search.hits,
            vec![100, 2000, 3000],
            "a hit past the end is dropped"
        );
        paged.next_hit();
        assert_eq!(
            (paged.cursor, paged.selection.clone()),
            (100, Some(100..102))
        );
        // A new Find stops the one still running.
        paged.find(&mut rec);
        paged.find(&mut rec);
        assert_eq!(rec.cancels, 1);
        assert_eq!(rec.searches, vec![0, 0, 0]);
    }

    #[test]
    fn hit_count_says_when_the_cap_cut() {
        let mut view = HexView::paged(file(), 1 << 40);
        view.search.text = "00".into();
        view.find(&mut NoSource);
        let hits: Vec<u64> = (0..MAX_HEX_HITS as u64).collect();
        view.search_hits(&hits, true, true);
        assert_eq!(view.search.count_text(), "10 000+ hits");
        view.find(&mut NoSource);
        view.search_hits(&[1], true, false);
        assert_eq!(view.search.count_text(), "1 hit");
    }

    #[test]
    fn in_memory_search_is_local() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::in_memory(file(), b"xxDEADxxDEAD".to_vec());
        view.search.mode = NeedleMode::Text;
        view.search.text = "DEAD".into();
        view.find(&mut rec);
        view.next_hit();
        view.next_hit();
        pass(&ctx, &mut view, &mut rec, vec![]);
        assert_eq!(view.search.hits, vec![2, 8]);
        assert_eq!(view.cursor, 8);
        assert_eq!(rec.calls(), 0, "an in-memory view never asks a source");
    }

    #[test]
    fn copy_selection_capped() {
        let ctx = egui::Context::default();
        let mut view = HexView::in_memory(file(), vec![0xab; MAX_COPY + 1]);
        view.jump_to(0, MAX_COPY as u64 + 1);
        assert_eq!(
            view.copy_selection(CopyKind::Hex, &mut NoSource),
            Err("Selection is over 1 MiB")
        );
        assert_eq!(
            view.copy_selection(CopyKind::Text, &mut NoSource),
            Err("Selection is over 1 MiB")
        );
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("Selection is over 1 MiB"), "{drawn}");
        view.jump_to(0, 4);
        assert_eq!(
            view.copy_selection(CopyKind::Hex, &mut NoSource),
            Ok(Some("ab ab ab ab".to_string()))
        );
        let mut text = HexView::in_memory(file(), b"hi there".to_vec());
        text.jump_to(3, 5);
        assert_eq!(
            text.copy_selection(CopyKind::Text, &mut NoSource),
            Ok(Some("there".to_string()))
        );

        // A paged view copies once the selection's pages are in, even
        // pages it no longer keeps.
        let mut rec = Recorder::default();
        let mut paged = HexView::paged(file(), 4 * HEX_PAGE);
        paged.jump_to(HEX_PAGE - 2, 4);
        assert_eq!(paged.copy_selection(CopyKind::Hex, &mut rec), Ok(None));
        assert_eq!(rec.pages, vec![0, 1]);
        paged.page_arrived(0, vec![0x11; HEX_PAGE as usize]);
        assert!(paged.copy.ready.is_none());
        paged.page_arrived(1, vec![0x22; HEX_PAGE as usize]);
        assert_eq!(paged.copy.ready.as_deref(), Some("11 11 22 22"));
    }

    #[test]
    fn jump_to_selects_range() {
        let mut view = HexView::paged(file(), 1000);
        view.jump_to(0x20, 4);
        assert_eq!(
            (view.cursor, view.selection.clone()),
            (0x20, Some(0x20..0x24))
        );
        view.jump_to(5000, 4);
        assert_eq!(
            (view.cursor, view.selection.clone()),
            (999, Some(999..1000))
        );
        view.jump_to(10, 0);
        assert_eq!((view.cursor, view.selection.clone()), (10, None));
        let mut empty = HexView::paged(file(), 0);
        empty.jump_to(10, 4);
        assert_eq!((empty.cursor, empty.selection.clone()), (0, None));
    }

    #[test]
    fn missing_page_draws_dots() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 20);
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(drawn.contains("·· ·· ··"), "{drawn}");
        assert_eq!(rec.pages, vec![0]);
        view.page_arrived(0, b"ABCDEFGHIJKLMNOPQRST".to_vec());
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(drawn.contains("41 42 43"), "{drawn}");
        assert!(drawn.contains("ABCDEFGHIJKLMNOP"), "{drawn}");
        assert!(!drawn.contains("··"), "{drawn}");
    }

    #[test]
    fn a_focused_view_moves_extends_and_consumes_its_keys() {
        let ctx = egui::Context::default();
        let mut view = HexView::in_memory(file(), vec![0; 4096]);
        pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(!view.has_keys());
        // A click on the first byte gives the view the keyboard.
        let at = view.byte_pos(0).expect("byte 0 is drawn");
        let [down, up] = testing::click_at(at);
        pass(&ctx, &mut view, &mut NoSource, down);
        pass(&ctx, &mut view, &mut NoSource, up);
        assert!(view.has_keys());
        assert_eq!(view.selection, Some(0..1));
        // Its keys go on to nothing else (the device).
        let mut left = Vec::new();
        let mut input = testing::input((700.0, 400.0), vec![key(Key::ArrowDown, Modifiers::NONE)]);
        input.focused = true;
        let mut output = ctx.run_ui(input, |ui| {
            view.show(ui, Id::unique("hex"), &mut NoSource);
            left = ui.input(|i| i.events.clone());
        });
        output.textures_delta.clear();
        assert!(left.is_empty(), "the arrow was consumed: {left:?}");
        assert_eq!(view.cursor, 16);
        let (action, _) = pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::ArrowRight, Modifiers::SHIFT)],
        );
        assert_eq!(view.selection, Some(16..18));
        assert_eq!(action, Some(HexAction::Selected(16..18)));
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::End, Modifiers::NONE)],
        );
        assert_eq!(view.cursor, 4095);
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Home, Modifiers::NONE)],
        );
        assert_eq!(view.cursor, 0);
        // Cmd/Ctrl+L goes to the Go to field.
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::L, Modifiers::COMMAND)],
        );
        pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(goto_field_id(Id::unique("hex")))
        );
        // Escape gives the keyboard back.
        ctx.memory_mut(|m| m.surrender_focus(goto_field_id(Id::unique("hex"))));
        view.keys = true;
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Escape, Modifiers::NONE)],
        );
        assert!(!view.has_keys());
    }

    #[test]
    fn debug_shows_lengths_only() {
        let mut view = HexView::in_memory(file(), b"secret-bytes".to_vec());
        view.search.text = "secret".into();
        view.goto_text = "secret".into();
        let shown = format!("{view:?}");
        assert!(
            !shown.contains("secret") && !shown.contains("/data/local"),
            "{shown}"
        );
    }

    #[test]
    fn failed_page_shows_reason_and_retry_requests_again() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        pass(&ctx, &mut view, &mut rec, vec![]);
        assert_eq!(rec.pages, vec![0]);
        view.page_failed(0, "Permission denied");
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(
            drawn.contains("Couldn't read bytes at 0x00000000: Permission denied"),
            "{drawn}"
        );
        assert!(drawn.contains("Retry"), "{drawn}");
        assert!(!drawn.contains("··"), "{drawn}");
        pass(&ctx, &mut view, &mut rec, vec![]);
        assert_eq!(
            rec.pages,
            vec![0],
            "a failed page isn't asked again by itself"
        );
        let at = view.retry_pos(0).expect("a Retry button for page 0");
        let [down, up] = testing::click_at(at);
        pass(&ctx, &mut view, &mut rec, down);
        pass(&ctx, &mut view, &mut rec, up);
        assert_eq!(rec.pages, vec![0, 0], "Retry asks for the page again");
        view.page_arrived(0, vec![0x41; HEX_PAGE as usize]);
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(!drawn.contains("Couldn't read"), "{drawn}");
        assert!(drawn.contains("41 41"), "{drawn}");
    }

    #[test]
    fn short_page_counts_as_failed() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        pass(&ctx, &mut view, &mut rec, vec![]);
        view.page_arrived(0, vec![1; 100]);
        assert!(!view.pages.contains(0));
        assert_eq!(view.pages.failed(0), Some("Short read"));
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(
            drawn.contains("Couldn't read bytes at 0x00000000: Short read"),
            "{drawn}"
        );
    }

    #[test]
    fn last_page_may_be_short() {
        let mut view = HexView::paged(file(), HEX_PAGE + 20);
        view.page_arrived(1, vec![7; 20]);
        assert!(view.pages.contains(1));
        assert_eq!(view.byte_at(HEX_PAGE + 19), Some(7));
        let mut short = HexView::paged(file(), HEX_PAGE + 20);
        short.page_arrived(1, vec![7; 19]);
        assert!(!short.pages.contains(1));
        assert_eq!(short.pages.failed(1), Some("Short read"));
    }

    #[test]
    fn copy_waiting_on_failed_page_reports_it() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 4 * HEX_PAGE);
        view.jump_to(HEX_PAGE - 2, 4);
        assert_eq!(view.copy_selection(CopyKind::Hex, &mut rec), Ok(None));
        view.page_arrived(0, vec![0x11; HEX_PAGE as usize]);
        view.page_failed(1, "No such file");
        assert!(view.copy.pending.is_none());
        assert_eq!(
            view.copy.note,
            Some((
                "Couldn't read bytes at 0x00010000: No such file".to_string(),
                true
            ))
        );
        let (_, drawn, copies) = pass_full(&ctx, &mut view, &mut rec, vec![]);
        assert!(drawn.contains("Couldn't read bytes at 0x00010000: No such file"));
        assert!(copies.is_empty());
    }

    #[test]
    fn stale_copy_never_writes_clipboard() {
        let ctx = egui::Context::default();
        let page = |v: &mut HexView| {
            v.page_arrived(0, vec![0x11; HEX_PAGE as usize]);
            v.page_arrived(1, vec![0x22; HEX_PAGE as usize]);
        };
        // The control: an unchanged selection is copied when its pages come.
        let mut view = HexView::paged(file(), 4 * HEX_PAGE);
        view.jump_to(HEX_PAGE - 2, 4);
        assert_eq!(view.copy_selection(CopyKind::Hex, &mut NoSource), Ok(None));
        page(&mut view);
        let (_, _, copies) = pass_full(&ctx, &mut view, &mut NoSource, vec![]);
        assert_eq!(copies, vec!["11 11 22 22".to_string()]);
        // The selection changed while the pages were on their way.
        let mut view = HexView::paged(file(), 4 * HEX_PAGE);
        view.jump_to(HEX_PAGE - 2, 4);
        assert_eq!(view.copy_selection(CopyKind::Hex, &mut NoSource), Ok(None));
        view.jump_to(10, 2);
        page(&mut view);
        let (_, drawn, copies) = pass_full(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(copies.is_empty(), "{copies:?}");
        assert!(!drawn.contains("Copied"), "{drawn}");
        // The cursor moved after the pages came, before the next pass.
        let mut view = HexView::paged(file(), 4 * HEX_PAGE);
        view.jump_to(HEX_PAGE - 2, 4);
        assert_eq!(view.copy_selection(CopyKind::Hex, &mut NoSource), Ok(None));
        page(&mut view);
        view.move_cursor(HEX_PAGE + 1, true);
        let (_, _, copies) = pass_full(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(copies.is_empty(), "{copies:?}");
    }

    #[test]
    fn huge_total_does_not_panic() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), u64::MAX);
        pass(&ctx, &mut view, &mut rec, vec![]);
        view.jump_to(u64::MAX, 1);
        pass(&ctx, &mut view, &mut rec, vec![]);
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert_eq!(view.cursor, u64::MAX - 1);
        assert!(drawn.contains("0xfffffffffffffff0"), "{drawn}");
        let last = (u64::MAX - 1) / HEX_PAGE;
        assert_eq!(rec.pages.last(), Some(&last));
        view.page_arrived(last, vec![9; (u64::MAX - last * HEX_PAGE) as usize]);
        assert_eq!(view.byte_at(u64::MAX - 1), Some(9));
        view.keys = true;
        pass(
            &ctx,
            &mut view,
            &mut rec,
            vec![key(Key::End, Modifiers::NONE)],
        );
        pass(
            &ctx,
            &mut view,
            &mut rec,
            vec![key(Key::Home, Modifiers::NONE)],
        );
        assert_eq!(view.cursor, 0);
    }

    /// The events of typing `text`: a key press (for letters and digits)
    /// and the text, as a platform sends them.
    fn typed(text: &str) -> Vec<Event> {
        let mut out = Vec::new();
        for c in text.chars() {
            if let Some(k) = Key::from_name(&c.to_ascii_uppercase().to_string()) {
                out.push(key(k, Modifiers::NONE));
            }
            out.push(Event::Text(c.to_string()));
        }
        out
    }

    /// An editable in-memory view of `bytes` that has the keyboard, the
    /// cursor on byte 0 of the hex column.
    fn editing(bytes: Vec<u8>) -> HexView {
        let mut view = HexView::in_memory(file(), bytes);
        view.enable_editing();
        view.keys = true;
        view
    }

    fn edited(view: &HexView) -> &[u8] {
        view.edit.as_ref().expect("editing is on").bytes()
    }

    #[test]
    fn paged_view_cannot_edit() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        view.enable_editing();
        assert!(!view.is_editable());
        view.page_arrived(0, vec![0; HEX_PAGE as usize]);
        view.keys = true;
        let (action, drawn) = pass(&ctx, &mut view, &mut rec, typed("a"));
        assert_eq!(action, None);
        assert_eq!(view.byte_at(0), Some(0));
        assert!(!drawn.contains("Overwrite"), "{drawn}");
        // An in-memory view is read-only until editing is turned on.
        let mut view = HexView::in_memory(file(), vec![0; 4]);
        view.keys = true;
        let (action, drawn) = pass(&ctx, &mut view, &mut NoSource, typed("a"));
        assert_eq!(action, None);
        assert_eq!(view.byte_at(0), Some(0));
        assert!(!drawn.contains("Overwrite"), "{drawn}");
    }

    #[test]
    fn edit_marks_changed_action() {
        let ctx = egui::Context::default();
        let mut view = HexView::in_memory(file(), vec![0; 32]);
        view.enable_editing();
        assert!(view.is_editable());
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(
            drawn.contains("Overwrite") && drawn.contains("Insert"),
            "{drawn}"
        );
        let at = view.byte_pos(0).expect("byte 0 is drawn");
        let [down, up] = testing::click_at(at);
        pass(&ctx, &mut view, &mut NoSource, down);
        pass(&ctx, &mut view, &mut NoSource, up);
        assert!(view.has_keys());
        // The typed key and its text go to the view, nowhere else.
        let mut left = Vec::new();
        let mut action = None;
        let mut input = testing::input((700.0, 400.0), typed("a"));
        input.focused = true;
        let mut output = ctx.run_ui(input, |ui| {
            action = view.show(ui, Id::unique("hex"), &mut NoSource);
            left = ui.input(|i| i.events.clone());
        });
        output.textures_delta.clear();
        assert!(left.is_empty(), "the typing was consumed: {left:?}");
        assert_eq!(action, Some(HexAction::Changed));
        assert_eq!(edited(&view)[0], 0xa0);
        assert_eq!(view.cursor, 0, "the low nibble is next");
        let (action, _) = pass(&ctx, &mut view, &mut NoSource, typed("b"));
        assert_eq!(action, Some(HexAction::Changed));
        assert_eq!(edited(&view)[0], 0xab);
        assert_eq!(view.cursor, 1);
        assert!(view.is_dirty());
        // A key that isn't a hex digit changes nothing.
        let (action, _) = pass(&ctx, &mut view, &mut NoSource, typed("g"));
        assert_eq!(action, None);
        // Cmd/Ctrl+Z and Shift+Cmd/Ctrl+Z.
        let (action, _) = pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Z, Modifiers::COMMAND)],
        );
        assert_eq!(action, Some(HexAction::Changed));
        assert_eq!(edited(&view)[0], 0xa0);
        let (action, _) = pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Z, Modifiers::COMMAND | Modifiers::SHIFT)],
        );
        assert_eq!(action, Some(HexAction::Changed));
        assert_eq!(edited(&view)[0], 0xab);
        // The ASCII column takes characters.
        view.column = Column::Ascii;
        view.jump_to(4, 1);
        let (action, _) = pass(&ctx, &mut view, &mut NoSource, typed("Hi"));
        assert_eq!(action, Some(HexAction::Changed));
        assert_eq!(&edited(&view)[4..6], b"Hi");
        assert_eq!(view.cursor, 6);
        // Backspace and Delete remove bytes.
        let (action, _) = pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Backspace, Modifiers::NONE)],
        );
        assert_eq!(action, Some(HexAction::Changed));
        assert_eq!(edited(&view).len(), 31);
        assert_eq!(view.cursor, 5);
        view.jump_to(0, 4);
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Delete, Modifiers::NONE)],
        );
        assert_eq!(edited(&view).len(), 27, "the selection went");
        assert_eq!(view.total, 27);
        assert_eq!(&edited(&view)[0..1], b"H");
    }

    #[test]
    fn insert_mode_shifts_offsets_in_the_view() {
        let ctx = egui::Context::default();
        let mut view = editing(b"abcdef".to_vec());
        view.search.mode = NeedleMode::Text;
        view.search.text = "cd".into();
        view.find(&mut NoSource);
        assert_eq!(view.search.hits, vec![2]);
        view.insert_mode = true;
        view.column = Column::Ascii;
        view.jump_to(2, 1);
        pass(&ctx, &mut view, &mut NoSource, typed("Z"));
        assert_eq!(edited(&view), b"abZcdef");
        assert_eq!((view.cursor, view.total), (3, 7));
        assert!(view.search.hits.is_empty(), "old hits no longer fit");
        // Hex digits in insert mode: a new byte, then its low nibble.
        view.column = Column::Hex;
        pass(&ctx, &mut view, &mut NoSource, typed("4"));
        assert_eq!(edited(&view), b"abZ@cdef");
        pass(&ctx, &mut view, &mut NoSource, typed("1"));
        assert_eq!(edited(&view), b"abZAcdef");
        assert_eq!(view.cursor, 4);
        // The cursor can stand after the last byte, to append.
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::End, Modifiers::NONE)],
        );
        assert_eq!(view.cursor, 8);
        view.column = Column::Ascii;
        pass(&ctx, &mut view, &mut NoSource, typed("!"));
        assert_eq!(edited(&view), b"abZAcdef!");
        // Insert toggles the mode.
        pass(
            &ctx,
            &mut view,
            &mut NoSource,
            vec![key(Key::Insert, Modifiers::NONE)],
        );
        assert!(!view.insert_mode);
    }

    #[test]
    fn growth_past_4_mib_refused_with_note() {
        let ctx = egui::Context::default();
        let mut view = editing(vec![0; EDIT_CAP]);
        view.insert_mode = true;
        let (action, drawn) = pass(&ctx, &mut view, &mut NoSource, typed("a"));
        assert_eq!(action, None);
        assert!(
            drawn.contains("Files over 4 MiB can't grow here"),
            "{drawn}"
        );
        assert_eq!(view.total, EDIT_CAP as u64);
        assert!(!view.is_dirty());
    }

    #[test]
    fn inspector_shows_cursor_values() {
        let ctx = egui::Context::default();
        let mut view = HexView::in_memory(file(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("Inspector"), "{drawn}");
        assert!(!drawn.contains("int16 LE"), "closed at first: {drawn}");
        view.inspector_open = true;
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("int16 LE"), "{drawn}");
        assert!(drawn.contains("513"), "{drawn}");
        assert!(drawn.contains("16909060"), "{drawn}");
        view.jump_to(1, 1);
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("770"), "{drawn}");
        // A paged view with the page not in shows dashes, not old values.
        let mut paged = HexView::paged(file(), 3 * HEX_PAGE);
        paged.inspector_open = true;
        let (_, drawn) = pass(&ctx, &mut paged, &mut Recorder::default(), vec![]);
        assert!(
            drawn.contains("int16 LE") && drawn.contains('\u{2014}'),
            "{drawn}"
        );
    }

    #[test]
    fn copy_as_python() {
        let ctx = egui::Context::default();
        let mut view = HexView::in_memory(file(), b"\x00A\xff".to_vec());
        view.jump_to(0, 3);
        assert_eq!(
            view.copy_selection(CopyKind::As(CopyForm::PythonBytes), &mut NoSource),
            Ok(Some("b'\\x00\\x41\\xff'".to_string()))
        );
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("Copied 3 bytes as Python bytes"), "{drawn}");
        assert!(drawn.contains("Copy as…"), "{drawn}");
        assert_eq!(
            view.copy_selection(CopyKind::As(CopyForm::CArray), &mut NoSource),
            Ok(Some("{ 0x00, 0x41, 0xff }".to_string()))
        );
        assert_eq!(
            view.copy_selection(CopyKind::As(CopyForm::Base64), &mut NoSource),
            Ok(Some("AEH/".to_string()))
        );
        // A paged view copies the form once the pages are in.
        let mut paged = HexView::paged(file(), 2 * HEX_PAGE);
        paged.jump_to(HEX_PAGE - 1, 2);
        assert_eq!(
            paged.copy_selection(CopyKind::As(CopyForm::PythonBytes), &mut NoSource),
            Ok(None)
        );
        paged.page_arrived(0, vec![0x11; HEX_PAGE as usize]);
        paged.page_arrived(1, vec![0x22; HEX_PAGE as usize]);
        assert_eq!(paged.copy.ready.as_deref(), Some("b'\\x11\\x22'"));
    }

    #[test]
    fn strings_jump_on_click() {
        let ctx = egui::Context::default();
        let mut bytes = vec![0u8; 64];
        bytes[0x20..0x2b].copy_from_slice(b"hello world");
        let mut view = HexView::in_memory(file(), bytes);
        view.strings.open = true;
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("List strings"), "{drawn}");
        view.list_strings(&mut NoSource);
        let (_, drawn) = pass(&ctx, &mut view, &mut NoSource, vec![]);
        assert!(drawn.contains("hello world"), "{drawn}");
        assert!(drawn.contains("0x00000020"), "{drawn}");
        let at = view.string_pos(0x20).expect("the string's row is drawn");
        let [down, up] = testing::click_at(at);
        pass(&ctx, &mut view, &mut NoSource, down);
        let (action, _) = pass(&ctx, &mut view, &mut NoSource, up);
        assert_eq!(action, Some(HexAction::Selected(0x20..0x2b)));
        assert_eq!(view.cursor, 0x20);

        // A paged view asks its source and takes the runs it answers.
        let mut rec = Recorder::default();
        let mut paged = HexView::paged(file(), 3 * HEX_PAGE);
        paged.strings.open = true;
        paged.list_strings(&mut rec);
        assert_eq!(rec.strings, vec![4]);
        let run = StringRun {
            offset: HEX_PAGE + 3,
            utf16: true,
            text: "wide".into(),
            cut: false,
        };
        paged.strings_arrived(vec![run], false, false);
        let (_, drawn) = pass(&ctx, &mut paged, &mut rec, vec![]);
        assert!(drawn.contains("wide") && drawn.contains("Stop"), "{drawn}");
        paged.strings_arrived(Vec::new(), true, true);
        let (_, drawn) = pass(&ctx, &mut paged, &mut rec, vec![]);
        assert!(drawn.contains("50 000"), "the cut says so: {drawn}");
        let at = paged.string_pos(HEX_PAGE + 3).expect("drawn");
        let [down, up] = testing::click_at(at);
        pass(&ctx, &mut paged, &mut rec, down);
        pass(&ctx, &mut paged, &mut rec, up);
        assert_eq!(paged.selection, Some(HEX_PAGE + 3..HEX_PAGE + 11));
        // Runs that come when no list was asked for are dropped.
        paged.strings_arrived(
            vec![StringRun {
                offset: 1,
                utf16: false,
                text: "late".into(),
                cut: false,
            }],
            true,
            false,
        );
        assert_eq!(paged.strings.runs.len(), 1);
    }

    #[test]
    fn strings_min_length_bounds() {
        assert_eq!(parse_min_len("1"), Ok(2));
        assert_eq!(parse_min_len("99"), Ok(64));
        assert_eq!(parse_min_len(" 8 "), Ok(8));
        assert_eq!(parse_min_len("99999999999999999999999"), Ok(64));
        assert!(parse_min_len("").is_err());
        assert!(parse_min_len("abc").is_err());
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), HEX_PAGE);
        view.strings.min_text = "1".into();
        view.list_strings(&mut rec);
        view.strings.min_text = "99".into();
        view.list_strings(&mut rec);
        assert_eq!(rec.strings, vec![2, 64]);
        assert_eq!(rec.strings_cancels, 1, "a new list stops the one running");
        assert_eq!(view.strings.min_text, "64");
        view.strings.min_text = "x".into();
        view.list_strings(&mut rec);
        assert_eq!(rec.strings, vec![2, 64]);
        assert!(view.strings.error.is_some());
    }

    #[test]
    fn three_method_source_compiles() {
        let ctx = egui::Context::default();
        let mut src = ThreeMethods::default();
        assert!(!src.supports_strings());
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        pass(&ctx, &mut view, &mut src, vec![]);
        assert_eq!(src.pages, vec![0]);
        // The defaults do nothing.
        src.strings(&file(), 4);
        src.cancel_strings(&file());
    }

    #[test]
    fn strings_need_source_support() {
        let ctx = egui::Context::default();
        let mut src = ThreeMethods::default();
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        view.strings.open = true;
        let (_, drawn) = pass(&ctx, &mut view, &mut src, vec![]);
        assert!(
            drawn.contains("Strings aren't available for this file"),
            "{drawn}"
        );
        view.list_strings(&mut src);
        assert!(!view.strings.running, "nothing was asked for");
        assert!(!view.strings.listed);
        // A source that lists strings, and an in-memory view, have them.
        let mut rec = Recorder::default();
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(!drawn.contains("aren't available"), "{drawn}");
        view.list_strings(&mut rec);
        assert_eq!(rec.strings, vec![4]);
        let mut local = HexView::in_memory(file(), b"hello".to_vec());
        local.strings.open = true;
        let (_, drawn) = pass(&ctx, &mut local, &mut NoSource, vec![]);
        assert!(!drawn.contains("aren't available"), "{drawn}");
        local.list_strings(&mut NoSource);
        assert_eq!(local.strings.runs.len(), 1);
    }

    #[test]
    fn strings_failed_keeps_runs_and_shows_reason() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        view.strings.open = true;
        view.list_strings(&mut rec);
        view.strings_arrived(
            vec![StringRun {
                offset: 10,
                utf16: false,
                text: "first".into(),
                cut: false,
            }],
            false,
            false,
        );
        view.strings_failed("Permission denied");
        assert!(!view.strings.running);
        assert_eq!(view.strings.runs.len(), 1);
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(drawn.contains("Stopped: Permission denied"), "{drawn}");
        assert!(drawn.contains("first"), "{drawn}");
        assert!(drawn.contains("List strings"), "{drawn}");
        // A new list forgets the reason; a failure with no list running is
        // ignored.
        view.list_strings(&mut rec);
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(!drawn.contains("Stopped:"), "{drawn}");
        view.strings_arrived(Vec::new(), true, false);
        view.strings_failed("late");
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(!drawn.contains("Stopped:"), "{drawn}");
    }

    #[test]
    fn search_failed_shows_reason() {
        let ctx = egui::Context::default();
        let mut rec = Recorder::default();
        let mut view = HexView::paged(file(), 3 * HEX_PAGE);
        view.search.text = "de ad".into();
        view.find(&mut rec);
        view.search_hits(&[100], false, false);
        view.search_failed("No such file");
        assert!(!view.search.running);
        assert_eq!(view.search.hits, vec![100]);
        assert_eq!(view.search.count_text(), "1 hit so far");
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(drawn.contains("Stopped: No such file"), "{drawn}");
        assert!(!drawn.contains("Stop\n"), "no Stop button: {drawn}");
        // Hits after the failure are dropped; a new Find forgets the reason.
        view.search_hits(&[200], true, false);
        assert_eq!(view.search.hits, vec![100]);
        view.find(&mut rec);
        view.search_hits(&[5], true, false);
        assert_eq!(view.search.count_text(), "1 hit");
        let (_, drawn) = pass(&ctx, &mut view, &mut rec, vec![]);
        assert!(!drawn.contains("Stopped:"), "{drawn}");
    }

    #[test]
    fn same_nibble_keeps_hits_and_copy() {
        let ctx = egui::Context::default();
        let mut view = editing(b"\xa0bcabc".to_vec());
        view.search.mode = NeedleMode::Text;
        view.search.text = "bc".into();
        view.find(&mut NoSource);
        assert_eq!(view.search.hits, vec![1, 4]);
        view.jump_to(0, 1);
        view.copy_selection(CopyKind::Hex, &mut NoSource).unwrap();
        let (action, drawn) = pass(&ctx, &mut view, &mut NoSource, typed("a"));
        assert_eq!(action, None, "nothing changed");
        assert_eq!(view.search.hits, vec![1, 4]);
        assert!(drawn.contains("Copied 1 byte as hex"), "{drawn}");
        assert!(view.low_nibble, "the cursor still moves to the low nibble");
        // A different digit is an edit.
        pass(&ctx, &mut view, &mut NoSource, typed("1"));
        assert_eq!(edited(&view)[0], 0xa1);
        assert!(view.search.hits.is_empty());
    }
}
