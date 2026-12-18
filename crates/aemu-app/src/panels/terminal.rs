//! The terminal's state: a character grid fed with the shell's output bytes.
//!
//! The output is untrusted. `vt100` does the parsing; this wrapper decides
//! what the device may cause:
//! - clipboard writes and reads (OSC 52), window titles and icons (OSC 0/1/2),
//!   hyperlinks, working-directory reports, DCS/sixel/graphics, resize
//!   requests (`CSI 8 ; r ; c t`) and mouse reporting are ignored;
//! - the only answers sent back are the cursor-position report, the
//!   "terminal OK" status and the primary device attributes, which programs
//!   like `vi` and `less` wait for. They hold numbers from our own state and
//!   fixed text, never anything the device chose, and are capped;
//! - how much is parsed per frame, how much waits, the grid size and the
//!   scrollback are all capped;
//! - control and invisible characters never reach the drawn text.

use aemu_core::Highlighter;
use egui::Color32;
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::ops::Range;
use vt100::{Callbacks, Color, Parser, Screen};

/// The largest grid (see the spec: columns, rows).
pub const MAX_COLS: u16 = 500;
pub const MAX_ROWS: u16 = 200;
/// The smallest grid the panel is laid out for.
pub const MIN_COLS: u16 = 20;
pub const MIN_ROWS: u16 = 4;
/// Lines kept above the screen.
pub const SCROLLBACK: usize = 5_000;
/// The most output bytes parsed in one frame.
pub const FRAME_BYTES: usize = 256 * 1024;
/// The most output bytes waiting to be parsed; more is dropped and counted.
pub const PENDING_MAX: usize = 2 * 1024 * 1024;
/// The most reply bytes kept per parse (answers to the device's queries).
const REPLY_MAX: usize = 256;
/// The most reply bytes sent per second over time, on top of [`REPLY_MAX`].
pub const REPLY_RATE: usize = 1024;

pub const DEFAULT_FG: Color32 = Color32::from_rgb(0xe4, 0xe6, 0xe8);
pub const DEFAULT_BG: Color32 = Color32::from_rgb(0x0f, 0x12, 0x17);

const ANSI: [(u8, u8, u8); 16] = [
    (0x2e, 0x34, 0x36),
    (0xcc, 0x33, 0x33),
    (0x4e, 0x9a, 0x06),
    (0xc4, 0xa0, 0x00),
    (0x34, 0x65, 0xa4),
    (0x75, 0x50, 0x7b),
    (0x06, 0x98, 0x9a),
    (0xd3, 0xd7, 0xcf),
    (0x55, 0x57, 0x53),
    (0xef, 0x29, 0x29),
    (0x8a, 0xe2, 0x34),
    (0xfc, 0xe9, 0x4f),
    (0x72, 0x9f, 0xcf),
    (0xad, 0x7f, 0xa8),
    (0x34, 0xe2, 0xe2),
    (0xee, 0xee, 0xec),
];

/// Collects the answers the device's queries get (see the module docs). Every
/// other callback keeps its default: it does nothing.
pub struct Responder {
    replies: Vec<u8>,
    /// Reply bytes that may still be sent (refilled with time).
    budget: f64,
    seen: Option<std::time::Instant>,
}

impl Default for Responder {
    fn default() -> Self {
        Responder {
            replies: Vec::new(),
            budget: REPLY_RATE as f64,
            seen: None,
        }
    }
}

impl Responder {
    /// Time has come to `now`: the budget refills at [`REPLY_RATE`] bytes a
    /// second, to at most one second's worth.
    fn tick(&mut self, now: std::time::Instant) {
        if let Some(before) = self.seen {
            let secs = now.saturating_duration_since(before).as_secs_f64();
            self.budget = (self.budget + secs * REPLY_RATE as f64).min(REPLY_RATE as f64);
        }
        self.seen = Some(now);
    }

    fn reply(&mut self, bytes: &[u8]) {
        if self.replies.len() + bytes.len() <= REPLY_MAX && bytes.len() as f64 <= self.budget {
            self.budget -= bytes.len() as f64;
            self.replies.extend_from_slice(bytes);
        }
    }
}

impl Callbacks for Responder {
    fn unhandled_csi(
        &mut self,
        screen: &mut Screen,
        i1: Option<u8>,
        _i2: Option<u8>,
        params: &[&[u16]],
        c: char,
    ) {
        let first = params.first().and_then(|p| p.first()).copied().unwrap_or(0);
        match (i1, c) {
            // Device status: "OK", and where the cursor is.
            (None, 'n') if first == 5 => self.reply(b"\x1b[0n"),
            (None, 'n') if first == 6 => {
                let (row, col) = screen.cursor_position();
                self.reply(format!("\x1b[{};{}R", row + 1, col + 1).as_bytes());
            }
            // Primary device attributes: a VT100 with advanced video.
            (None, 'c') if first == 0 => self.reply(b"\x1b[?1;2c"),
            _ => {}
        }
    }
}

/// One stretch of cells in a row that is drawn the same way.
#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub col: u16,
    /// How many cells it covers.
    pub cells: u16,
    pub text: String,
    pub fg: Color32,
    /// `None` is the terminal's own background.
    pub bg: Option<Color32>,
    pub underline: bool,
    pub italic: bool,
}

/// A selection in viewport cells, as (row, column) of its two ends.
pub type Selection = ((u16, u16), (u16, u16));

pub struct Terminal {
    parser: Parser<Responder>,
    pending: VecDeque<Vec<u8>>,
    pending_bytes: usize,
    skipped: usize,
    /// Counts every change of the text (output parsed, a resize, a clear).
    generation: u64,
    pub selection: Option<Selection>,
}

impl std::fmt::Debug for Terminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (rows, cols) = self.size();
        write!(f, "Terminal({rows}x{cols})")
    }
}

impl Default for Terminal {
    fn default() -> Self {
        Self::new(24, 80)
    }
}

fn nz(n: u16, min: u16, max: u16) -> NonZeroU16 {
    NonZeroU16::new(n.clamp(min, max)).unwrap_or(NonZeroU16::MIN)
}

impl Terminal {
    pub fn new(rows: u16, cols: u16) -> Self {
        Terminal {
            parser: Parser::new_with_callbacks(
                nz(rows, MIN_ROWS, MAX_ROWS),
                nz(cols, MIN_COLS, MAX_COLS),
                SCROLLBACK,
                Responder::default(),
            ),
            pending: VecDeque::new(),
            pending_bytes: 0,
            skipped: 0,
            generation: 0,
            selection: None,
        }
    }

    /// (rows, columns).
    pub fn size(&self) -> (u16, u16) {
        let (r, c) = self.parser.screen().size();
        (r.get(), c.get())
    }

    /// The grid that fits `width` x `height` points of cells `cell` big,
    /// within the caps: (rows, columns).
    pub fn fit(width: f32, height: f32, cell: egui::Vec2) -> (u16, u16) {
        let cols = (width / cell.x.max(1.0))
            .floor()
            .clamp(0.0, f32::from(MAX_COLS)) as u16;
        let rows = (height / cell.y.max(1.0))
            .floor()
            .clamp(0.0, f32::from(MAX_ROWS)) as u16;
        (
            rows.clamp(MIN_ROWS, MAX_ROWS),
            cols.clamp(MIN_COLS, MAX_COLS),
        )
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        self.generation += 1;
        self.parser
            .set_size(nz(rows, MIN_ROWS, MAX_ROWS), nz(cols, MIN_COLS, MAX_COLS));
        self.selection = None;
    }

    /// Queues output bytes for [`pump`](Self::pump). Past [`PENDING_MAX`] they
    /// are dropped and counted.
    pub fn feed(&mut self, bytes: Vec<u8>) {
        if self.pending_bytes + bytes.len() > PENDING_MAX {
            self.skipped += bytes.len();
            return;
        }
        self.pending_bytes += bytes.len();
        self.pending.push_back(bytes);
    }

    /// Whether output waits to be parsed.
    #[cfg(test)]
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty() || self.skipped > 0
    }

    /// Parses up to `budget` queued bytes; true if more are waiting.
    pub fn pump(&mut self, budget: usize) -> bool {
        let mut left = budget;
        self.parser.callbacks_mut().tick(std::time::Instant::now());
        if self.skipped > 0 && left > 0 {
            let note = format!(
                "\x18\x1b[0m\r\n[{} bytes skipped, the screen was too slow]\r\n",
                self.skipped
            );
            self.skipped = 0;
            self.parse(note.as_bytes());
        }
        while left > 0 {
            let Some(mut chunk) = self.pending.pop_front() else {
                break;
            };
            self.selection = None;
            if chunk.len() > left {
                let rest = chunk.split_off(left);
                self.pending.push_front(rest);
            }
            left -= chunk.len();
            self.pending_bytes -= chunk.len();
            self.parse(&chunk);
        }
        !self.pending.is_empty()
    }

    /// Parses `bytes` now, past the queue.
    #[cfg(test)]
    pub fn process(&mut self, bytes: &[u8]) {
        self.parse(bytes);
    }

    /// Parses `bytes` now, at time `now` (for the answers' rate budget).
    #[cfg(test)]
    pub fn process_at(&mut self, bytes: &[u8], now: std::time::Instant) {
        self.parser.callbacks_mut().tick(now);
        self.parse(bytes);
    }

    /// The answers to the queries seen since the last call.
    pub fn take_replies(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.parser.callbacks_mut().replies)
    }

    pub fn screen(&self) -> &Screen {
        self.parser.screen()
    }

    /// Whether the program wants arrows as `ESC O A` (application cursor).
    pub fn app_cursor(&self) -> bool {
        self.screen().application_cursor()
    }

    pub fn bracketed_paste(&self) -> bool {
        self.screen().bracketed_paste()
    }

    pub fn alternate_screen(&self) -> bool {
        self.screen().alternate_screen()
    }

    /// Scrolls the view `rows` up (negative: down); 0 follows the output.
    pub fn scroll_by(&mut self, rows: i32) {
        let now = self.screen().scrollback() as i64;
        let to = (now + i64::from(rows)).max(0) as usize;
        self.parser.screen_mut().set_scrollback(to);
        self.selection = None;
    }

    pub fn scroll_to_bottom(&mut self) {
        self.parser.screen_mut().set_scrollback(0);
    }

    pub fn clear_scrollback(&mut self) {
        self.generation += 1;
        self.parser.screen_mut().clear_scrollback();
        self.selection = None;
    }

    /// The text of the selection, rows joined by line breaks.
    pub fn selected_text(&self) -> Option<String> {
        let (a, b) = self.selection?;
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        let text = self
            .screen()
            .contents_between(start.0, start.1, end.0, end.1.saturating_add(1));
        let text = text
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n");
        let text = copyable(&text);
        (!text.is_empty()).then_some(text)
    }

    fn parse(&mut self, bytes: &[u8]) {
        self.generation += 1;
        self.parser.process(bytes);
    }

    /// What the text depends on: when this is unchanged, so are
    /// [`all_lines`](Self::all_lines).
    pub fn content_key(&self) -> ContentKey {
        ContentKey {
            generation: self.generation,
            size: self.size(),
            alternate: self.alternate_screen(),
        }
    }

    /// Bytes waiting to be parsed.
    pub fn pending_len(&self) -> usize {
        self.pending_bytes
    }

    /// Every line, the scrollback's oldest first and the screen's last, as
    /// the device wrote it (not yet sanitised), with the column of each
    /// character. Line `n` is the one [`scroll_to_line`](Self::scroll_to_line)
    /// takes. Read from a copy of the screen, so the live grid (and its
    /// memory) is left as it was.
    pub fn all_lines(&self) -> Vec<Line> {
        self.all_lines_wrapped()
            .into_iter()
            .map(|(line, _)| line)
            .collect()
    }

    /// [`all_lines`](Self::all_lines), each with whether the device
    /// soft-wrapped it into the next.
    fn all_lines_wrapped(&self) -> Vec<(Line, bool)> {
        let mut screen = self.screen().clone();
        let (rows, cols) = self.size();
        let len = screen.scrollback_len();
        let mut out = Vec::with_capacity(len + usize::from(rows));
        // A view `s` rows up shows lines `len - s ..`; step a screen at a time.
        let mut s = len;
        loop {
            screen.set_scrollback(s);
            for r in 0..rows {
                if len - s + usize::from(r) == out.len() {
                    out.push((line_of(&screen, r, cols), screen.row_wrapped(r)));
                }
            }
            if s == 0 {
                break;
            }
            s = s.saturating_sub(usize::from(rows));
        }
        out
    }

    /// A reader of [`all_lines`](Self::all_lines) a few at a time, from a
    /// copy of the screen as it is now (the copy is cheap; reading every
    /// cell is what costs), so a long scrollback can be read over frames.
    pub fn line_reader(&self) -> LineReader {
        let screen = self.screen().clone();
        let (rows, cols) = self.size();
        let len = screen.scrollback_len();
        LineReader {
            screen,
            rows,
            cols,
            len,
            next: 0,
        }
    }

    /// The lines as the device wrote them: rows it soft-wrapped (see
    /// [`all_lines`](Self::all_lines)) joined into one text, trailing blanks
    /// cut, each with its pieces: the number of a row and the bytes of the
    /// text that row holds, in order.
    #[cfg(test)]
    pub fn logical_lines(&self) -> Vec<LogicalLine> {
        join_wrapped(&self.all_lines_wrapped())
    }

    /// The highlight marks of each row of the view, as (columns, word):
    /// matched on the view's lines with soft-wrapped rows joined, so a
    /// match across a wrap is marked on both rows. A line wrapped from
    /// above the view is matched from its first row in view.
    pub fn view_marks(&self, hl: &Highlighter) -> Vec<Vec<(Range<usize>, u16)>> {
        let screen = self.screen();
        let (rows, cols) = self.size();
        let lines: Vec<(Line, bool)> = (0..rows)
            .map(|r| (line_of(screen, r, cols), screen.row_wrapped(r)))
            .collect();
        let mut out = vec![Vec::new(); lines.len()];
        if hl.is_empty() {
            return out;
        }
        for (text, parts) in join_wrapped(&lines) {
            for mark in hl.marks(&text) {
                for (row, bytes) in &parts {
                    let (Some((line, _)), Some(marks)) = (lines.get(*row), out.get_mut(*row))
                    else {
                        continue;
                    };
                    let from = mark.range.start.max(bytes.start);
                    let to = mark.range.end.min(bytes.end);
                    if from >= to {
                        continue;
                    }
                    let chars = |at: usize| {
                        line.text
                            .get(..at - bytes.start)
                            .map_or(0, |s| s.chars().count())
                    };
                    let columns = line.columns(chars(from)..chars(to));
                    if !columns.is_empty() {
                        marks.push((columns, mark.word));
                    }
                }
            }
        }
        for marks in &mut out {
            marks.sort_by_key(|(c, w)| (c.start, *w));
        }
        out
    }

    /// The text of [`all_lines`](Self::all_lines).
    pub fn all_rows(&self) -> Vec<String> {
        self.all_lines().into_iter().map(|l| l.text).collect()
    }

    /// The line number (see [`all_rows`](Self::all_rows)) of the top row of
    /// the view.
    pub fn top_line(&self) -> usize {
        let screen = self.screen();
        screen.scrollback_len() - screen.scrollback()
    }

    /// Scrolls so that line `line` (see [`all_rows`](Self::all_rows)) is in
    /// view, in the middle where the scrollback allows.
    pub fn scroll_to_line(&mut self, line: usize) {
        let (rows, _) = self.size();
        let len = self.screen().scrollback_len();
        let up = (len + usize::from(rows) / 2).saturating_sub(line).min(len);
        // A line on the screen with the output in view needs no scrolling.
        let up = if line >= len && line - len < usize::from(rows) {
            0
        } else {
            up
        };
        self.parser.screen_mut().set_scrollback(up);
        self.selection = None;
    }

    /// The text typed on the cursor's line so far (from the start of the
    /// line, across rows it wrapped from, up to the cursor), sanitised. A
    /// cell drawn in its own background colour (hidden text) is not text
    /// the user can see, so it counts as a placeholder, never as an echo.
    pub fn text_before_cursor(&self) -> String {
        let screen = self.screen();
        let (row, col) = screen.cursor_position();
        let (_, cols) = self.size();
        let mut start = row;
        while start > 0 && screen.row_wrapped(start - 1) {
            start -= 1;
        }
        let mut text = String::new();
        for r in start..=row {
            let end = if r == row { col } else { cols };
            for c in 0..end {
                let Some(cell) = screen.cell(r, c) else {
                    break;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let fg = resolve(cell.fgcolor(), true, cell.bold());
                let bg = resolve(cell.bgcolor(), false, false);
                let contents = cell.contents();
                if contents.is_empty() {
                    text.push(' ');
                } else if fg == bg || (cell.bold() && resolve(cell.fgcolor(), true, false) == bg) {
                    text.push('\u{fffd}');
                } else {
                    text.push_str(contents);
                }
            }
        }
        copyable(&text)
    }

    /// The runs of viewport row `row` (see [`Run`]), left to right.
    pub fn row_runs(&self, row: u16) -> Vec<Run> {
        let screen = self.screen();
        let (_, cols) = self.size();
        let mut runs: Vec<Run> = Vec::new();
        let mut col = 0;
        while col < cols {
            let Some(cell) = screen.cell(row, col) else {
                break;
            };
            if cell.is_wide_continuation() {
                col += 1;
                continue;
            }
            let (mut fg, mut bg) = (
                resolve(cell.fgcolor(), true, cell.bold()),
                resolve(cell.bgcolor(), false, false),
            );
            if cell.inverse() {
                std::mem::swap(&mut fg, &mut bg);
            }
            if cell.dim() {
                fg = fg.gamma_multiply(0.6);
            }
            let bg = (bg != DEFAULT_BG).then_some(bg);
            let wide = cell.is_wide();
            let text = plain_cell(cell.contents());
            let ascii = text.len() == 1 && !wide;
            let cells = if wide { 2 } else { 1 };
            let join = ascii
                && runs.last().is_some_and(|r| {
                    r.col + r.cells == col
                        && r.fg == fg
                        && r.bg == bg
                        && r.underline == cell.underline()
                        && r.italic == cell.italic()
                        && r.text.len() == usize::from(r.cells)
                        && r.text.is_ascii()
                });
            if join && let Some(last) = runs.last_mut() {
                last.text.push_str(&text);
                last.cells += 1;
            } else {
                runs.push(Run {
                    col,
                    cells,
                    text,
                    fg,
                    bg,
                    underline: cell.underline(),
                    italic: cell.italic(),
                });
            }
            col += cells;
        }
        runs
    }
}

/// The most hits a search keeps.
pub const MAX_SEARCH_HITS: usize = 5_000;
/// The longest search text (characters).
pub const MAX_QUERY_CHARS: usize = 256;
/// The most character comparisons one search may make (characters searched
/// times the query's length); past it the search stops and says so.
pub const SEARCH_WORK: usize = 50_000_000;
/// The most bytes of a saved transcript (the oldest lines go first). The
/// scrollback can't hold this much; it is a backstop.
pub const MAX_TRANSCRIPT_BYTES: usize = 16 * 1024 * 1024;

/// See [`Terminal::content_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentKey {
    generation: u64,
    size: (u16, u16),
    alternate: bool,
}

/// One line of the terminal: its text and, for each character, the column
/// it starts at and how many columns its cell covers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    cells: Vec<(u16, u8)>,
}

impl AsRef<str> for Line {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl Line {
    /// The columns the characters `chars` (of [`text`](Self::text)) cover.
    pub fn columns(&self, chars: std::ops::Range<usize>) -> std::ops::Range<usize> {
        let at = |i: usize| self.cells.get(i).copied();
        let start = at(chars.start).map_or(0, |(c, _)| usize::from(c));
        let end = chars
            .clone()
            .filter_map(at)
            .map(|(c, w)| usize::from(c) + usize::from(w))
            .max()
            .unwrap_or(start);
        start..end
    }
}

/// See [`Terminal::line_reader`].
pub struct LineReader {
    screen: Screen,
    rows: u16,
    cols: u16,
    /// Lines in the scrollback of the copy.
    len: usize,
    /// The number of the next line to read.
    next: usize,
}

impl std::fmt::Debug for LineReader {
    /// Sizes only: the screen may hold secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineReader")
            .field("lines", &self.total())
            .field("next", &self.next)
            .finish()
    }
}

impl LineReader {
    /// The lines there are to read.
    pub fn total(&self) -> usize {
        self.len + usize::from(self.rows)
    }

    pub fn is_done(&self) -> bool {
        self.next >= self.total()
    }

    /// The cells one line costs to read.
    pub fn line_cost(&self) -> usize {
        usize::from(self.cols)
    }

    /// The next lines, each with whether it wraps into the next, as many
    /// as `cells` cells pay for (none when it pays for less than a line).
    pub fn read(&mut self, cells: usize) -> Vec<(Line, bool)> {
        let lines =
            (cells / self.line_cost().max(1)).min(self.total() - self.next.min(self.total()));
        let mut out = Vec::with_capacity(lines);
        while out.len() < lines {
            // A view `s` rows up shows lines `len - s ..`.
            let s = self.len.saturating_sub(self.next);
            self.screen.set_scrollback(s);
            let top = self.len - s;
            let Ok(first) = u16::try_from(self.next - top) else {
                break;
            };
            for r in first..self.rows {
                if out.len() >= lines {
                    break;
                }
                out.push((
                    line_of(&self.screen, r, self.cols),
                    self.screen.row_wrapped(r),
                ));
                self.next += 1;
            }
        }
        out
    }
}

/// A line as the device wrote it (see [`Terminal::logical_lines`]): its
/// text, and the rows it is on with the bytes of the text each holds.
pub type LogicalLine = (String, Vec<(usize, Range<usize>)>);

/// `lines` with the rows that wrap into the next joined (see
/// [`Terminal::logical_lines`]); a row number is an index into `lines`.
fn join_wrapped(lines: &[(Line, bool)]) -> Vec<LogicalLine> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut parts = Vec::new();
    for (row, (line, wrapped)) in lines.iter().enumerate() {
        let start = text.len();
        text.push_str(&line.text);
        parts.push((row, start..text.len()));
        if !wrapped {
            out.push(trimmed(
                std::mem::take(&mut text),
                std::mem::take(&mut parts),
            ));
        }
    }
    if !parts.is_empty() {
        out.push(trimmed(text, parts));
    }
    out
}

/// A joined line without its trailing blanks (the cells after the text).
fn trimmed(mut text: String, mut parts: Vec<(usize, Range<usize>)>) -> LogicalLine {
    let len = text.trim_end_matches(' ').len();
    text.truncate(len);
    for (_, bytes) in &mut parts {
        *bytes = bytes.start.min(len)..bytes.end.min(len);
    }
    (text, parts)
}

/// Viewport row `row` of `screen` as a [`Line`]: a blank cell is a space,
/// a wide character covers two columns, combining characters share their
/// base's column.
fn line_of(screen: &Screen, row: u16, cols: u16) -> Line {
    let mut line = Line::default();
    for col in 0..cols {
        let Some(cell) = screen.cell(row, col) else {
            break;
        };
        if cell.is_wide_continuation() {
            continue;
        }
        let width = if cell.is_wide() { 2 } else { 1 };
        let contents = cell.contents();
        if contents.is_empty() {
            line.text.push(' ');
            line.cells.push((col, width));
        } else {
            for c in contents.chars() {
                line.text.push(c);
                line.cells.push((col, width));
            }
        }
    }
    line
}

/// A search in a terminal's scrollback and screen: `hits` are (line, range
/// of columns in that line), oldest line first; `current` is the one shown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchState {
    pub query: String,
    pub hits: Vec<(usize, std::ops::Range<usize>)>,
    pub current: usize,
    /// The search ran out of its budget (see [`SEARCH_WORK`]): older lines
    /// weren't searched.
    pub stopped_early: bool,
}

impl SearchState {
    /// Moves to the next hit (`forward`, down the output) or the one before,
    /// wrapping at either end. The line of the hit, if there is one.
    pub fn step(&mut self, forward: bool) -> Option<usize> {
        let n = self.hits.len();
        if n == 0 {
            return None;
        }
        self.current = if forward {
            (self.current + 1) % n
        } else {
            (self.current + n - 1) % n
        };
        self.hits.get(self.current).map(|h| h.0)
    }

    /// "3 of 12", "No matches", or nothing without a query; "Search
    /// stopped early" is added when the budget ran out.
    pub fn status(&self) -> String {
        let found = match self.hits.len() {
            _ if self.query.is_empty() => return String::new(),
            0 => "No matches".to_string(),
            n if n >= MAX_SEARCH_HITS => format!("{} of {n}+", self.current + 1),
            n => format!("{} of {n}", self.current + 1),
        };
        if self.stopped_early {
            format!("{found} (Search stopped early)")
        } else {
            found
        }
    }
}

/// One character folded for a case-insensitive match (one character in,
/// one out, so positions stay put).
fn fold(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// What [`search_budgeted`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// (row, range of characters), in order.
    pub hits: Vec<(usize, std::ops::Range<usize>)>,
    /// The work budget ran out before the oldest rows were searched.
    pub stopped_early: bool,
}

/// The hits of `query` in `rows`, case-insensitive: (row, range of
/// characters), in order, not overlapping, at most [`MAX_SEARCH_HITS`] (the
/// newest). An empty query finds nothing. The newest rows are searched
/// first, and the search stops before it would make more than
/// [`SEARCH_WORK`] comparisons; ASCII rows are compared byte-wise without
/// folding.
pub fn search_budgeted<S: AsRef<str>>(rows: &[S], query: &str) -> Found {
    let needle: Vec<char> = query.chars().take(MAX_QUERY_CHARS).map(fold).collect();
    let mut found = Found::default();
    if needle.is_empty() {
        return found;
    }
    let ascii_needle: Option<Vec<u8>> = needle
        .iter()
        .all(char::is_ascii)
        .then(|| needle.iter().map(|&c| c as u8).collect());
    let m = needle.len();
    let mut work = 0usize;
    // Newest first; the hits are put in order at the end.
    'rows: for (n, row) in rows.iter().enumerate().rev() {
        let row = row.as_ref();
        let ascii_row = row.is_ascii();
        let len = if ascii_row {
            row.len()
        } else {
            row.chars().count()
        };
        if len < m {
            continue;
        }
        work += (len - m + 1) * m;
        if work > SEARCH_WORK {
            found.stopped_early = true;
            break;
        }
        let mut row_hits = Vec::new();
        match (&ascii_needle, ascii_row) {
            (Some(needle), true) => {
                let hay = row.as_bytes();
                let mut at = 0;
                while at + m <= hay.len() {
                    if hay[at..at + m].eq_ignore_ascii_case(needle) {
                        row_hits.push((n, at..at + m));
                        at += m;
                    } else {
                        at += 1;
                    }
                }
            }
            // A query with non-ASCII letters can't match an ASCII row.
            (None, true) => {}
            _ => {
                let hay: Vec<char> = row.chars().map(fold).collect();
                let mut at = 0;
                while at + m <= hay.len() {
                    if hay[at..at + m] == needle[..] {
                        row_hits.push((n, at..at + m));
                        at += m;
                    } else {
                        at += 1;
                    }
                }
            }
        }
        for h in row_hits.into_iter().rev() {
            found.hits.push(h);
            if found.hits.len() >= MAX_SEARCH_HITS {
                break 'rows;
            }
        }
    }
    found.hits.reverse();
    found
}

/// [`search_budgeted`]'s hits.
#[cfg(test)]
pub fn search_rows(rows: &[String], query: &str) -> Vec<(usize, std::ops::Range<usize>)> {
    search_budgeted(rows, query).hits
}

/// The terminal's scrollback and screen as plain text: one line per row,
/// right-trimmed, sanitised as copied text is (no escape sequences, control
/// or invisible characters), at most [`MAX_TRANSCRIPT_BYTES`] (the newest
/// lines kept). Trailing empty rows are left out. Read from a copy of the
/// screen (see [`Terminal::all_lines`]).
pub fn transcript_text(terminal: &Terminal) -> String {
    let mut lines: Vec<String> = terminal
        .all_rows()
        .iter()
        .map(|r| copyable(r.trim_end()).trim_end().to_string())
        .collect();
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let mut total = 0;
    let mut keep = lines.len();
    for (i, l) in lines.iter().enumerate().rev() {
        total += l.len() + 1;
        if total > MAX_TRANSCRIPT_BYTES {
            break;
        }
        keep = i;
    }
    let mut text = lines[keep..].join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text
}

/// Text as it may reach the clipboard: control and invisible characters
/// (direction overrides, zero-width and tag characters, C1 controls) are
/// dropped; line breaks and tabs stay.
fn copyable(text: &str) -> String {
    let mut buf = [0u8; 4];
    text.chars()
        .filter(|&c| {
            c == '\n' || c == '\t' || {
                let one: &str = c.encode_utf8(&mut buf);
                aemu_core::sanitize_line(one, false) == one
            }
        })
        .collect()
}

/// A cell's text as it may be drawn: a blank cell is a space, control
/// characters show as their pictures, and invisible and direction-changing
/// characters are replaced by a visible placeholder (so a cell never shows
/// nothing, and never changes how its neighbours read).
fn plain_cell(contents: &str) -> String {
    if contents.is_empty() {
        return " ".to_string();
    }
    let mut out = String::with_capacity(contents.len());
    for c in contents.chars() {
        let one = c.to_string();
        let plain = aemu_core::sanitize_line(&one, false);
        out.push_str(&plain);
    }
    // A cell holding only invisible characters still shows something.
    if out.is_empty() {
        out.push('\u{fffd}');
    }
    out
}

fn resolve(c: Color, foreground: bool, bold: bool) -> Color32 {
    match c {
        Color::Default => {
            if foreground {
                DEFAULT_FG
            } else {
                DEFAULT_BG
            }
        }
        Color::Idx(i) => {
            // Bold brightens the eight base colours.
            let i = if bold && foreground && i < 8 {
                i + 8
            } else {
                i
            };
            indexed(i)
        }
        Color::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
    }
}

fn indexed(i: u8) -> Color32 {
    match i {
        0..=15 => {
            let (r, g, b) = ANSI[usize::from(i)];
            Color32::from_rgb(r, g, b)
        }
        16..=231 => {
            let n = i - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
            Color32::from_rgb(level(n / 36), level((n / 6) % 6), level(n % 6))
        }
        232..=255 => {
            let v = 8 + 10 * (i - 232);
            Color32::from_rgb(v, v, v)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(bytes: &[u8]) -> Terminal {
        let mut t = Terminal::new(24, 80);
        t.process(bytes);
        t
    }

    fn row_text(t: &Terminal, row: u16) -> String {
        t.row_runs(row)
            .iter()
            .map(|r| r.text.as_str())
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[test]
    fn text_lands_in_the_grid_and_the_cursor_follows() {
        let t = term(b"hello\r\nworld");
        assert_eq!(row_text(&t, 0), "hello");
        assert_eq!(row_text(&t, 1), "world");
        assert_eq!(t.screen().cursor_position(), (1, 5));
    }

    #[test]
    fn colours_16_256_and_truecolor_and_attributes() {
        let t = term(b"\x1b[31mR\x1b[38;5;21mB\x1b[38;2;1;2;3mT\x1b[0m\x1b[1;32mG\x1b[0m\x1b[4mU\x1b[0m\x1b[7mI\x1b[0m");
        let runs = t.row_runs(0);
        let by = |c: u16| runs.iter().find(|r| r.col == c).unwrap().clone();
        assert_eq!(by(0).fg, indexed(1));
        assert_eq!(by(1).fg, Color32::from_rgb(0, 0, 255), "256-colour cube");
        assert_eq!(by(2).fg, Color32::from_rgb(1, 2, 3));
        assert_eq!(by(3).fg, indexed(10), "bold brightens");
        assert!(by(4).underline);
        // Inverse swaps the defaults.
        assert_eq!(by(5).bg, Some(DEFAULT_FG));
        assert_eq!(by(5).fg, DEFAULT_BG);
        // Same style joins into one run.
        let t = term(b"abc");
        assert_eq!(t.row_runs(0).iter().filter(|r| r.text != " ").count(), 1);
    }

    #[test]
    fn cursor_movement_and_erasing() {
        let t = term(b"abcdef\x1b[3D\x1b[KXY\x1b[2;5Hz");
        assert_eq!(row_text(&t, 0), "abcXY");
        assert_eq!(row_text(&t, 1), "    z");
        let t = term(b"one\r\ntwo\x1b[2J\x1b[Hnew");
        assert_eq!(row_text(&t, 0), "new");
        assert_eq!(row_text(&t, 1), "");
    }

    #[test]
    fn alternate_screen_comes_and_goes() {
        let mut t = term(b"main");
        assert!(!t.alternate_screen());
        t.process(b"\x1b[?1049hvi here");
        assert!(t.alternate_screen());
        assert_eq!(row_text(&t, 0), "vi here");
        t.process(b"\x1b[?1049l");
        assert!(!t.alternate_screen());
        assert_eq!(row_text(&t, 0), "main");
    }

    #[test]
    fn modes_programs_ask_for_are_tracked() {
        let mut t = term(b"");
        assert!(!t.app_cursor() && !t.bracketed_paste());
        t.process(b"\x1b[?1h\x1b[?2004h");
        assert!(t.app_cursor() && t.bracketed_paste());
    }

    #[test]
    fn lines_scroll_into_a_capped_scrollback() {
        let mut t = Terminal::new(10, 40);
        for i in 0..(SCROLLBACK + 50) {
            t.process(format!("line{i}\r\n").as_bytes());
        }
        assert_eq!(t.screen().scrollback_len(), SCROLLBACK);
        t.scroll_by(3);
        assert_eq!(t.screen().scrollback(), 3);
        t.scroll_to_bottom();
        assert_eq!(t.screen().scrollback(), 0);
        t.clear_scrollback();
        assert_eq!(t.screen().scrollback_len(), 0);
    }

    #[test]
    fn the_grid_is_capped() {
        let mut t = Terminal::new(10_000, 10_000);
        assert_eq!(t.size(), (MAX_ROWS, MAX_COLS));
        t.resize(1, 1);
        assert_eq!(t.size(), (MIN_ROWS, MIN_COLS));
        // The device can't ask for a size.
        t.process(b"\x1b[8;100;200t");
        assert_eq!(t.size(), (MIN_ROWS, MIN_COLS));
        assert_eq!(
            Terminal::fit(8.0 * 100.0, 16.0 * 30.0, egui::vec2(8.0, 16.0)),
            (30, 100)
        );
        assert_eq!(
            Terminal::fit(1e6, 1e6, egui::vec2(8.0, 16.0)),
            (MAX_ROWS, MAX_COLS)
        );
    }

    #[test]
    fn only_the_known_queries_are_answered_with_our_own_numbers() {
        let mut t = term(b"\x1b[3;7H");
        t.process(b"\x1b[6n");
        assert_eq!(t.take_replies(), b"\x1b[3;7R");
        t.process(b"\x1b[5n\x1b[c");
        assert_eq!(t.take_replies(), b"\x1b[0n\x1b[?1;2c");
        assert!(t.take_replies().is_empty(), "taken once");
        // Everything else gets no answer: other reports, version and
        // title queries, window reports, secondary attributes.
        t.process(b"\x1b[>c\x1b[=c\x1b[18t\x1b[21t\x1b[?6n\x1b[1x\x1bZ\x1b]4;1;?\x07\x1b]10;?\x07\x1bP$qm\x1b\\");
        assert!(t.take_replies().is_empty());
    }

    #[test]
    fn answers_are_limited_to_a_budget_per_second() {
        use std::time::{Duration, Instant};
        let t0 = Instant::now();
        let mut t = term(b"");
        let mut sent = 0;
        // 100 frames of queries within one instant.
        for _ in 0..100 {
            t.process_at(&b"\x1b[6n".repeat(100), t0);
            sent += t.take_replies().len();
        }
        assert!(sent > 0, "queries are still answered");
        assert!(sent <= REPLY_RATE, "{sent} bytes in one second");
        // A second later there is budget again, but not more than a second's.
        let later = t0 + Duration::from_secs(1);
        let mut more = 0;
        for _ in 0..100 {
            t.process_at(&b"\x1b[6n".repeat(100), later);
            more += t.take_replies().len();
        }
        assert!(more > 0 && more <= REPLY_RATE, "{more}");
        // Quiet time doesn't pile up a bigger budget.
        let much_later = later + Duration::from_secs(3600);
        let mut burst = 0;
        for _ in 0..100 {
            t.process_at(&b"\x1b[6n".repeat(100), much_later);
            burst += t.take_replies().len();
        }
        assert!(burst <= REPLY_RATE, "{burst}");
    }

    #[test]
    fn a_flood_of_queries_cannot_make_a_flood_of_answers() {
        let mut t = term(b"");
        t.process(&b"\x1b[6n".repeat(10_000));
        assert!(t.take_replies().len() <= REPLY_MAX);
    }

    #[test]
    fn clipboard_titles_links_and_other_osc_do_nothing() {
        let mut t = term(b"a");
        t.process(b"\x1b]52;c;aGVsbG8=\x07\x1b]52;c;?\x07\x1b]0;evil title\x07\x1b]2;x\x1b\\\x1b]8;;http://evil.example\x07link\x1b]8;;\x07\x1b]7;file:///etc\x07");
        // Only the link's visible text is drawn; nothing is answered.
        assert_eq!(row_text(&t, 0), "alink");
        assert!(t.take_replies().is_empty());
    }

    #[test]
    fn graphics_strings_draw_nothing() {
        let t = term(b"x\x1bPq#0;2;0;0;0#0~~~~\x1b\\y\x1b_Gf=24;AAAA\x1b\\z");
        assert_eq!(row_text(&t, 0), "xyz");
    }

    #[test]
    fn control_and_direction_characters_never_reach_the_text() {
        let t = term("a\u{202e}b\u{200b}c\u{2066}d\u{85}e\u{7}f".as_bytes());
        let text: String = t.row_runs(0).iter().map(|r| r.text.as_str()).collect();
        assert!(
            !text.contains(['\u{202e}', '\u{200b}', '\u{2066}', '\u{85}', '\u{7}']),
            "{text:?}"
        );
        for r in t.row_runs(0) {
            assert!(!r.text.chars().any(char::is_control), "{:?}", r.text);
        }
        assert_eq!(plain_cell("\u{1b}"), "\u{241b}");
        assert_eq!(plain_cell("\u{202e}"), "\u{fffd}");
        assert_eq!(plain_cell(""), " ");
    }

    #[test]
    fn wide_characters_take_two_cells_and_their_own_run() {
        let t = term("a日b".as_bytes());
        let runs = t.row_runs(0);
        let wide = runs.iter().find(|r| r.text == "日").unwrap();
        assert_eq!((wide.col, wide.cells), (1, 2));
        assert!(runs.iter().any(|r| r.text.starts_with('b') && r.col == 3));
    }

    #[test]
    fn parsing_is_capped_per_frame_and_the_rest_waits() {
        let mut t = Terminal::new(24, 80);
        t.feed(vec![b'x'; FRAME_BYTES * 3]);
        assert!(t.has_pending());
        assert!(t.pump(FRAME_BYTES), "two thirds are left");
        assert!(t.pump(FRAME_BYTES), "one third is left");
        assert!(!t.pump(FRAME_BYTES));
        assert!(!t.has_pending());
    }

    #[test]
    fn what_waits_is_capped_and_the_drop_is_shown() {
        let mut t = Terminal::new(24, 80);
        for _ in 0..(PENDING_MAX / FRAME_BYTES + 4) {
            t.feed(vec![b'x'; FRAME_BYTES]);
        }
        assert!(t.pending_bytes <= PENDING_MAX);
        assert!(t.skipped > 0);
        // The note is the first thing parsed after the drop.
        t.pump(1);
        let text = t.screen().contents();
        assert!(text.contains("bytes skipped"), "{text:?}");
    }

    #[test]
    fn a_selection_copies_its_text() {
        let mut t = term(b"hello world\r\nsecond line");
        t.selection = Some(((0, 6), (1, 5)));
        assert_eq!(t.selected_text().as_deref(), Some("world\nsecond"));
        t.selection = Some(((0, 0), (0, 4)));
        assert_eq!(t.selected_text().as_deref(), Some("hello"));
        t.selection = Some(((0, 4), (0, 0)));
        assert_eq!(
            t.selected_text().as_deref(),
            Some("hello"),
            "either direction"
        );
        t.selection = None;
        assert_eq!(t.selected_text(), None);
    }

    /// A terminal of 10 rows with `n` numbered lines, most in the scrollback.
    fn numbered(n: usize) -> Terminal {
        let mut t = Terminal::new(10, 40);
        for i in 0..n {
            t.process(format!("Line {i} end\r\n").as_bytes());
        }
        t
    }

    #[test]
    fn search_finds_all_hits_case_insensitively_across_scrollback_and_screen() {
        let mut t = numbered(100);
        t.process(b"LINE x line");
        let rows = t.all_rows();
        assert_eq!(rows.len(), t.screen().scrollback_len() + 10);
        assert!(rows[0].starts_with("Line 0 end"), "{:?}", rows[0]);
        let hits = search_rows(&rows, "lInE");
        // 100 numbered lines, and two on the cursor's line (on the screen).
        assert_eq!(hits.len(), 102);
        assert_eq!(hits[0], (0, 0..4));
        let last_row = rows.iter().rposition(|r| r.contains("LINE x")).unwrap();
        assert!(last_row >= t.screen().scrollback_len(), "on the screen");
        assert_eq!(hits[100], (last_row, 0..4));
        assert_eq!(hits[101], (last_row, 7..11));
        // Character positions, also after a wide or non-ASCII character.
        let rows = vec!["é日x Ab".to_string()];
        assert_eq!(search_rows(&rows, "ab"), [(0, 4..6)]);
        assert!(search_rows(&rows, "").is_empty());
        // Reading the scrollback leaves the view where it was.
        t.scroll_by(5);
        t.all_rows();
        assert_eq!(t.screen().scrollback(), 5);
    }

    #[test]
    fn search_is_capped() {
        let rows = vec!["aaaa".repeat(1000); 10];
        assert_eq!(search_rows(&rows, "a").len(), MAX_SEARCH_HITS);
        // An overlong query is cut, not refused.
        let long = "a".repeat(MAX_QUERY_CHARS * 4);
        let rows = vec!["a".repeat(MAX_QUERY_CHARS)];
        assert_eq!(search_rows(&rows, &long).len(), 1);
    }

    #[test]
    fn a_near_miss_search_stops_within_its_budget() {
        // Every position almost matches: the worst case for the search.
        let rows = vec!["a".repeat(500); 5_200];
        let query = format!("{}b", "a".repeat(MAX_QUERY_CHARS - 1));
        let started = std::time::Instant::now();
        let found = search_budgeted(&rows, &query);
        assert!(found.hits.is_empty());
        assert!(found.stopped_early, "the budget ran out");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        // A search within the budget says nothing of the kind.
        let found = search_budgeted(&rows[..10], "b");
        assert!(!found.stopped_early);
        // The newest rows are searched first when the budget runs out.
        let mut rows = vec!["x".repeat(500); 5_200];
        rows[5_199] = format!("{query}!");
        let found = search_budgeted(&rows, &query);
        assert_eq!(found.hits.len(), 1);
        assert_eq!(found.hits[0].0, 5_199);
    }

    #[test]
    fn hits_are_columns_also_after_wide_and_combining_characters() {
        let t = term("日本 e\u{301}x ab".as_bytes());
        let lines = t.all_lines();
        let line = &lines[0];
        let hits = search_rows(std::slice::from_ref(&line.text), "ab");
        assert_eq!(hits.len(), 1);
        // 日 0-1, 本 2-3, space 4, é 5, x 6, space 7, a 8, b 9.
        assert_eq!(line.columns(hits[0].1.clone()), 8..10);
        let wide = search_rows(std::slice::from_ref(&line.text), "本");
        assert_eq!(line.columns(wide[0].1.clone()), 2..4);
        let accent = search_rows(std::slice::from_ref(&line.text), "e\u{301}x");
        assert_eq!(line.columns(accent[0].1.clone()), 5..7);
    }

    fn highlighter(words: &[&str]) -> Highlighter {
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
        Highlighter::compile(&words, 1).0
    }

    #[test]
    fn shell_soft_wrapped_match_is_found_and_split() {
        let mut t = Terminal::new(4, 20);
        t.process(format!("{}apple-tail\r\nnext", "x".repeat(16)).as_bytes());
        let lines = t.logical_lines();
        let (text, parts) = &lines[0];
        assert_eq!(*text, format!("{}apple-tail", "x".repeat(16)));
        assert_eq!(*parts, vec![(0, 0..20), (1, 20..26)]);
        assert_eq!(lines[1], ("next".to_string(), vec![(2, 0..4)]));
        // Rows after the output are empty lines of their own.
        assert_eq!(lines[2], (String::new(), vec![(3, 0..0)]));
        // The match is one, across the wrap, and marked on both rows.
        let hl = highlighter(&["apple", "next"]);
        assert_eq!(hl.marks(text).len(), 1);
        let marks = t.view_marks(&hl);
        assert_eq!(marks.len(), 4);
        assert_eq!(marks[0], vec![(16..20, 0)]);
        assert_eq!(marks[1], vec![(0..1, 0)]);
        assert_eq!(marks[2], vec![(0..4, 1)]);
        assert!(marks[3].is_empty());
    }

    #[test]
    fn marks_are_columns_after_wide_and_combining_characters() {
        let t = term("日本 e\u{301}x apple".as_bytes());
        let hl = highlighter(&["apple", "本"]);
        // 日 0-1, 本 2-3, space 4, é 5, x 6, space 7, apple 8-12.
        assert_eq!(t.view_marks(&hl)[0], vec![(2..4, 1), (8..13, 0)]);
    }

    #[test]
    fn a_reader_reads_the_lines_in_pieces_from_a_copy() {
        let mut t = Terminal::new(10, 30);
        for i in 0..200 {
            t.process(format!("Line {i} {}\r\n", "z".repeat(i % 40)).as_bytes());
        }
        let all = t.all_lines_wrapped();
        let mut r = t.line_reader();
        // Output after the copy changes nothing it reads.
        t.process(b"later\r\n");
        assert!(
            r.read(r.line_cost() - 1).is_empty(),
            "less than a line reads none"
        );
        let mut read = vec![];
        while !r.is_done() {
            let piece = r.read(7 * r.line_cost());
            assert!(!piece.is_empty() && piece.len() <= 7);
            read.extend(piece);
        }
        assert_eq!(read, all);
    }

    #[test]
    fn logical_lines_cover_the_scrollback() {
        let t = numbered(30);
        let lines = t.logical_lines();
        assert_eq!(lines.len(), t.all_rows().len());
        assert_eq!(lines[0].0, "Line 0 end");
        assert_eq!(lines[29].1, vec![(29, 0..11)]);
    }

    #[test]
    fn the_content_key_changes_with_output_size_and_screen() {
        let mut t = term(b"a");
        let k = t.content_key();
        assert_eq!(k, t.content_key());
        t.process(b"b");
        let k2 = t.content_key();
        assert_ne!(k, k2);
        t.resize(30, 90);
        assert_ne!(k2, t.content_key());
        let k3 = t.content_key();
        t.feed(b"c".to_vec());
        t.pump(FRAME_BYTES);
        assert_ne!(k3, t.content_key());
    }

    #[test]
    fn hidden_text_does_not_count_as_echoed() {
        // Black on black, or the same colour both ways, is not an echo.
        let t = term(b"$ \x1b[30;40mhunter2\x1b[0m");
        assert!(!t.text_before_cursor().ends_with("hunter2"));
        let t = term(b"$ \x1b[38;5;9;48;5;9mhunter2\x1b[0m");
        assert!(!t.text_before_cursor().ends_with("hunter2"));
        let t = term(b"$ \x1b[31mls\x1b[0m");
        assert!(t.text_before_cursor().ends_with("ls"));
    }

    #[test]
    fn a_line_scrolls_into_view() {
        let mut t = numbered(100);
        let rows = t.all_rows();
        let line = rows.iter().position(|r| r.starts_with("Line 20 ")).unwrap();
        t.scroll_to_line(line);
        let top = t.top_line();
        assert!(top <= line && line < top + 10, "{top} {line}");
        assert!(row_text(&t, (line - top) as u16).starts_with("Line 20 "));
        // A line on the screen keeps the output in view.
        t.scroll_to_line(rows.len() - 1);
        assert_eq!(t.screen().scrollback(), 0);
    }

    #[test]
    fn transcript_has_no_escape_characters() {
        let mut t = numbered(30);
        t.process(
            "\x1b[31mred\x1b[0m \u{202e}rtl\u{200b} \x1b]0;title\x07bell\x07 \x1b[1mbold   \r\n"
                .as_bytes(),
        );
        let text = transcript_text(&t);
        assert!(text.starts_with("Line 0 end\n"), "{text:?}");
        assert!(text.contains("red rtl bell bold\n"), "{text:?}");
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(!text.contains(['\u{1b}', '\u{202e}', '\u{200b}']));
        assert!(!text.contains("title"));
        assert!(
            text.lines().all(|l| l == l.trim_end()),
            "rows are right-trimmed"
        );
        assert!(text.ends_with("bold\n"), "no trailing empty rows: {text:?}");
    }

    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    /// Counts the bytes alive per thread, so a test can see how much memory
    /// the parser holds on to.
    struct Counting;

    // SAFETY: every call is passed straight to the system allocator.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let _ = LIVE.try_with(|live| {
                live.set(live.get() + l.size());
                let _ = PEAK.try_with(|p| p.set(p.get().max(live.get())));
            });
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(l.size())));
            unsafe { System.dealloc(p, l) }
        }
    }

    #[global_allocator]
    static ALLOC: Counting = Counting;

    #[test]
    fn reading_the_scrollback_leaves_the_live_grid_as_it_was() {
        // Narrow rows in the scrollback, then a wide screen: showing them
        // would grow each to the new width.
        let mut t = Terminal::new(10, 20);
        for i in 0..2_000 {
            t.process(format!("l{i}\r\n").as_bytes());
        }
        t.resize(10, 400);
        let before = LIVE.with(Cell::get);
        let rows = t.all_rows();
        let text = transcript_text(&t);
        assert!(rows.len() > 2_000 && text.contains("l1999"));
        drop((rows, text));
        let grown = LIVE.with(Cell::get).saturating_sub(before);
        assert!(grown < 4096, "the live grid kept +{grown} bytes");
        assert_eq!(t.screen().scrollback(), 0);
    }

    #[test]
    fn an_unterminated_string_cannot_grow_the_parser_without_limit() {
        for opener in [&b"\x1b]0;"[..], b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX"] {
            let mut t = Terminal::new(24, 80);
            let before = LIVE.with(Cell::get);
            PEAK.with(|p| p.set(before));
            let mut chunk = opener.to_vec();
            chunk.resize(64 * 1024, b'a');
            // 50 MB of one string that never ends.
            t.feed(chunk.clone());
            t.pump(usize::MAX);
            for _ in 0..800 {
                t.feed(vec![b'a'; 64 * 1024]);
                t.pump(usize::MAX);
            }
            let grown = PEAK.with(Cell::get).saturating_sub(before);
            assert!(grown < 1024 * 1024, "{opener:?}: peak +{grown} bytes");
            // The terminal is still usable afterwards.
            t.process(b"\x1b[2J\x1b[Hok");
            assert_eq!(row_text(&t, 0), "ok", "{opener:?}");
        }
    }

    #[test]
    fn copied_text_never_holds_control_or_direction_characters() {
        let mut t = term("a\u{202e}b\u{200b}c\u{2066}d\u{85}e\u{7}f\tg".as_bytes());
        t.selection = Some(((0, 0), (0, 40)));
        let text = t.selected_text().unwrap_or_default();
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "{text:?}"
        );
        assert!(
            !text.contains(['\u{202e}', '\u{200b}', '\u{2066}', '\u{85}']),
            "{text:?}"
        );
        assert!(text.starts_with('a') && text.contains('f'), "{text:?}");
    }
}
