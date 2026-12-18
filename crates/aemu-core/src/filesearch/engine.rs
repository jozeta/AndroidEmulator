//! The Search-in-files engine: a tar stream scanned in windows.
//!
//! Each file is read in windows of 4 MiB that overlap by 4 KiB, so memory
//! stays bounded whatever the file's size. A window searches only its own
//! part (from 4 KiB after its start, the first window from 0, to 4 KiB
//! before its end, the last to its end) and sees the overlap as context, so
//! a match of up to 4 KiB that crosses an edge is found once and whole;
//! matches are also deduplicated by where the last one ended. A longer match
//! across an edge may be missed or cut.
//!
//! UTF-8 is matched over the raw bytes (`regex::bytes`); UTF-16 (from even
//! offsets) and Latin-1 are decoded per window and matched as text, with
//! offsets and lines mapped back to the file. Hex needles stream through
//! [`NeedleScan`].
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::io::{self, Read};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};

use aemu_adb::sanitize_line;
use regex::Regex;
use regex::bytes::Regex as BytesRegex;

use super::glob::NameFilter;
use super::tarwalk::{ByteBudget, EntryHead, EntryKind, Pool, WalkError, walk_entries};
use crate::hexdata::{HexNeedle, MAX_HEX_HITS, MAX_NEEDLE, NeedleScan, needle_problem};
use crate::secrets;
use crate::textfind::{ENGINE_LIMIT, FindQuery, MAX_FIND_PATTERN, regex_source};
use crate::tools::MAX_FINDINGS;

/// Bytes of a file searched at once.
const WINDOW: usize = 4 * 1024 * 1024;
/// Bytes two windows share.
const OVERLAP: usize = 4 * 1024;
/// Bytes read from the stream at a time (a cancel is seen between reads).
const READ_CHUNK: usize = 64 * 1024;
/// "Skip binary files": a NUL in this many first bytes.
const BINARY_PROBE: usize = 8 * 1024;
/// The most matches handed on at once.
const BATCH: usize = 200;
/// The longest excerpt, in characters.
const EXCERPT_CHARS: usize = 120;
/// Characters shown before the match when there is more after it.
const EXCERPT_LEAD: usize = 40;
/// Characters read on each side of a match for its excerpt and secret check.
const CONTEXT_CHARS: usize = 120;
/// Characters of the match itself read for the secret check.
const HIT_CHARS: usize = 1024;
/// Bytes shown in a hex excerpt, and before the hit.
const HEX_BYTES: usize = 40;
const HEX_LEAD: usize = 8;
/// Empty matches allowed per window and encoding (each can cost a scan of
/// the rest of the window).
const MAX_EMPTY_MATCHES: usize = 64;
/// Tar entries (folders, links and name headers included) per allowed file.
const ENTRIES_PER_FILE: u64 = 4;

const STOP_CANCELLED: &str = "cancelled";
pub(crate) const STOP_CUT: &str = "the stream ended early";
const STOP_DAMAGED: &str = "the stream is damaged or ended early";
const STOP_ENTRIES: &str = "too many entries";
const STOP_EMPTY: &str = "the pattern matches empty text too often";

fn bytes_note(limit: u64) -> &'static str {
    match limit {
        GIB => "1 GiB read",
        x if x == 16 * GIB => "16 GiB read",
        _ => "the byte limit",
    }
}

fn skip_note(allowance: u64) -> &'static str {
    match allowance {
        SKIP_CEILING => "16 GiB of skipped files read through",
        _ => "the skipped-file limit read through",
    }
}

fn files_note(limit: u64) -> &'static str {
    match limit {
        50_000 => "50 000 files",
        1_000_000 => "1 000 000 files",
        _ => "the file limit",
    }
}

fn matches_note(limit: usize) -> &'static str {
    match limit {
        MAX_FINDINGS => "2 000 matches",
        MAX_HEX_HITS => "10 000 matches",
        _ => "the match limit",
    }
}

/// What a search looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchKind {
    Text,
    Regex,
    Hex,
}

/// How file bytes are read as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SearchEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    Latin1,
}

/// The encodings a new search uses.
pub const DEFAULT_ENCODINGS: [SearchEncoding; 2] = [SearchEncoding::Utf8, SearchEncoding::Utf16Le];

/// Bytes of skipped files a search reads through before it stops.
pub const SKIP_CEILING: u64 = 16 * 1024 * 1024 * 1024;

/// The deepest folder level searched ("unlimited" means this).
pub const MAX_SEARCH_DEPTH: u32 = 64;

/// The caps of one search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchLimits {
    /// Bytes of searched files read. Skipped files (too large, filtered)
    /// are read through against [`SKIP_CEILING`] instead.
    pub max_bytes: u64,
    /// Regular files seen.
    pub max_files: u64,
    pub max_matches: usize,
    pub max_per_file: usize,
    /// Files larger than this are skipped (and counted).
    pub largest_file: u64,
}

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

impl SearchLimits {
    pub const DEFAULT: SearchLimits = SearchLimits {
        max_bytes: GIB,
        max_files: 50_000,
        max_matches: MAX_FINDINGS,
        max_per_file: 50,
        largest_file: 16 * MIB,
    };

    /// The highest value of each limit.
    pub const CEILING: SearchLimits = SearchLimits {
        max_bytes: 16 * GIB,
        max_files: 1_000_000,
        max_matches: MAX_HEX_HITS,
        max_per_file: MAX_HEX_HITS,
        largest_file: 16 * GIB,
    };

    /// Whether every limit is between 1 (0 for the largest file) and its
    /// ceiling, and the per-file limit is at most the match limit.
    pub fn check(&self) -> Result<(), &'static str> {
        let c = Self::CEILING;
        if self.max_bytes == 0 || self.max_bytes > c.max_bytes {
            return Err("The byte limit is 1 byte to 16 GiB");
        }
        if self.max_files == 0 || self.max_files > c.max_files {
            return Err("The file limit is 1 to 1 000 000");
        }
        if self.max_matches == 0 || self.max_matches > c.max_matches {
            return Err("The match limit is 1 to 10 000");
        }
        if self.max_per_file == 0 || self.max_per_file > self.max_matches {
            return Err("The per-file limit is 1 to the match limit");
        }
        if self.largest_file > c.largest_file {
            return Err("The largest-file limit is at most 16 GiB");
        }
        Ok(())
    }
}

/// One search. `Debug` shows the pattern's and the filters' lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct FileSearchSpec {
    /// The device folder (or file) the stream holds.
    pub root: String,
    pub pattern: String,
    pub kind: SearchKind,
    /// Match case.
    pub case: bool,
    pub whole_word: bool,
    pub encodings: Vec<SearchEncoding>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Folder levels below the root; `None` is [`MAX_SEARCH_DEPTH`].
    pub max_depth: Option<u32>,
    /// Skip files with a NUL in their first 8 KiB.
    pub skip_binary: bool,
    pub limits: SearchLimits,
}

impl Default for FileSearchSpec {
    fn default() -> Self {
        Self {
            root: String::new(),
            pattern: String::new(),
            kind: SearchKind::Text,
            case: false,
            whole_word: false,
            encodings: DEFAULT_ENCODINGS.to_vec(),
            include: Vec::new(),
            exclude: Vec::new(),
            max_depth: None,
            skip_binary: false,
            limits: SearchLimits::DEFAULT,
        }
    }
}

impl fmt::Debug for FileSearchSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSearchSpec")
            .field("root_len", &self.root.len())
            .field("pattern_len", &self.pattern.len())
            .field("kind", &self.kind)
            .field("case", &self.case)
            .field("whole_word", &self.whole_word)
            .field("encodings", &self.encodings)
            .field("include", &self.include.len())
            .field("exclude", &self.exclude.len())
            .field("max_depth", &self.max_depth)
            .field("skip_binary", &self.skip_binary)
            .field("limits", &self.limits)
            .finish()
    }
}

/// One match. `Debug` leaves out the excerpt and the path.
#[derive(Clone, PartialEq, Eq)]
pub struct FileMatch {
    pub path: String,
    /// False when the name can't be opened as shown (a control or invisible
    /// character, a name outside the root, not UTF-8).
    pub openable: bool,
    /// The match's first byte in the file.
    pub offset: u64,
    /// 1-based, for text and regex searches.
    pub line: Option<u32>,
    /// The encoding the match was read in. A hex search matches bytes, not
    /// text, and reports `Latin1` (one byte per character): its rows have
    /// `line: None`, which is how a caller tells them apart and hides this.
    pub encoding: SearchEncoding,
    /// At most 120 characters, plain.
    pub excerpt: String,
    /// The match in the excerpt, in characters.
    pub hit: Range<usize>,
    /// The excerpt's line looks like it holds a secret.
    pub secret: bool,
}

impl fmt::Debug for FileMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileMatch")
            .field("path_len", &self.path.len())
            .field("openable", &self.openable)
            .field("offset", &self.offset)
            .field("line", &self.line)
            .field("encoding", &self.encoding)
            .field("excerpt_chars", &self.excerpt.chars().count())
            .field("hit", &self.hit)
            .field("secret", &self.secret)
            .finish()
    }
}

/// What a search did besides its matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchStats {
    /// Regular files seen.
    pub files: u64,
    /// Bytes of searched files read (they count toward `max_bytes`).
    pub bytes: u64,
    /// Bytes of skipped files and other entries read through to get past
    /// them (they count toward [`SKIP_CEILING`], not `max_bytes`).
    pub bytes_skipped: u64,
    /// Files that had more matches than `max_per_file`; only that many of
    /// their matches are listed.
    pub files_capped: u64,
    pub skipped_large: u64,
    pub skipped_binary: u64,
    /// Left out by a name filter or the depth limit.
    pub skipped_filtered: u64,
    /// Links, devices, pipes and other entries that aren't files or folders.
    pub skipped_special: u64,
    /// A file was searched in more than one 4 MiB part.
    pub parts: bool,
    /// Why the search stopped before the stream's end.
    pub stopped: Option<&'static str>,
}

impl FileSearchSpec {
    /// Why this search can't run (the pattern, the filters, the depth or a
    /// limit), or `None`.
    pub fn problem(&self) -> Option<&'static str> {
        Prepared::new(self).err()
    }
}

/// The pattern, ready to match.
enum Matcher {
    Text {
        /// For UTF-8, over the raw bytes.
        bytes: Option<BytesRegex>,
        /// For the decoded encodings.
        text: Option<Regex>,
        encodings: Vec<SearchEncoding>,
    },
    Hex(HexNeedle),
}

/// `de ad ?? ef`: pairs of hex digits or `??`, spaces anywhere.
fn parse_hex(pattern: &str) -> Result<HexNeedle, &'static str> {
    let digits: Vec<char> = pattern.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() {
        return Err("Type something to search for");
    }
    if digits.len() > 2 * MAX_NEEDLE {
        return Err("A search pattern can be at most 256 bytes");
    }
    if !digits.len().is_multiple_of(2) {
        return Err("A hex pattern is pairs of hex digits or ??");
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_chunks::<2>().0 {
        let byte = match pair {
            ['?', '?'] => None,
            [hi, lo] => match (hi.to_digit(16), lo.to_digit(16)) {
                (Some(h), Some(l)) => Some((h * 16 + l) as u8),
                _ => return Err("A hex pattern is pairs of hex digits or ??"),
            },
        };
        out.push(byte);
    }
    let needle = HexNeedle::Bytes(out);
    match needle_problem(&needle) {
        Some(why) => Err(why),
        None => Ok(needle),
    }
}

fn regex_problem(e: &regex::Error) -> &'static str {
    match e {
        regex::Error::CompiledTooBig(_) => "This pattern is too complex",
        _ => "This pattern isn't a valid regex",
    }
}

impl Matcher {
    fn new(spec: &FileSearchSpec) -> Result<Matcher, &'static str> {
        if spec.kind == SearchKind::Hex {
            return parse_hex(&spec.pattern).map(Matcher::Hex);
        }
        if spec.pattern.is_empty() {
            return Err("Type something to search for");
        }
        if spec.pattern.len() > MAX_FIND_PATTERN {
            return Err("A search pattern can be at most 1 024 bytes");
        }
        let mut encodings = spec.encodings.clone();
        encodings.sort_unstable();
        encodings.dedup();
        if encodings.is_empty() {
            return Err("Choose at least one encoding");
        }
        let src = regex_source(&FindQuery {
            pattern: spec.pattern.clone(),
            case: spec.case,
            whole_word: spec.whole_word,
            regex: spec.kind == SearchKind::Regex,
        });
        let bytes = if encodings.contains(&SearchEncoding::Utf8) {
            let re = regex::bytes::RegexBuilder::new(&src)
                .case_insensitive(!spec.case)
                .multi_line(true)
                .crlf(true)
                .size_limit(ENGINE_LIMIT)
                .dfa_size_limit(ENGINE_LIMIT)
                .build()
                .map_err(|e| regex_problem(&e))?;
            if re.is_match(b"") {
                return Err("This pattern matches empty text");
            }
            Some(re)
        } else {
            None
        };
        let text = if encodings.iter().any(|e| *e != SearchEncoding::Utf8) {
            let re = regex::RegexBuilder::new(&src)
                .case_insensitive(!spec.case)
                .multi_line(true)
                .crlf(true)
                .size_limit(ENGINE_LIMIT)
                .dfa_size_limit(ENGINE_LIMIT)
                .build()
                .map_err(|e| regex_problem(&e))?;
            if re.is_match("") {
                return Err("This pattern matches empty text");
            }
            Some(re)
        } else {
            None
        };
        Ok(Matcher::Text {
            bytes,
            text,
            encodings,
        })
    }
}

/// A search, checked and compiled.
struct Prepared {
    matcher: Matcher,
    filter: NameFilter,
    max_depth: u32,
    /// The root without a trailing `/`.
    root: String,
    /// The root's last name: the archive's top entry.
    top: Option<String>,
    limits: SearchLimits,
    skip_binary: bool,
}

/// Where an archive entry is on the device.
struct Located {
    path: String,
    openable: bool,
    /// Folder levels below the root.
    depth: usize,
    /// The file's own name, for the name filters.
    name: String,
}

impl Prepared {
    fn new(spec: &FileSearchSpec) -> Result<Prepared, &'static str> {
        spec.limits.check()?;
        if spec.kind != SearchKind::Hex && spec.limits.max_matches > MAX_FINDINGS {
            return Err("More than 2 000 matches only for a hex search");
        }
        let max_depth = spec.max_depth.unwrap_or(MAX_SEARCH_DEPTH);
        if max_depth > MAX_SEARCH_DEPTH {
            return Err("The depth limit is at most 64");
        }
        let filter = NameFilter::new(&spec.include, &spec.exclude)?;
        let matcher = Matcher::new(spec)?;
        let root = spec.root.trim_end_matches('/').to_owned();
        let top = root
            .rsplit('/')
            .next()
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        Ok(Prepared {
            matcher,
            filter,
            max_depth,
            root,
            top,
            limits: spec.limits,
            skip_binary: spec.skip_binary,
        })
    }

    /// The device path of an archive name: `<root>/<name without ./<top>>`.
    /// A name that isn't UTF-8, isn't plain text (control or invisible
    /// characters), or isn't a plain path below the top is shown plain and
    /// can't be opened.
    fn locate(&self, raw: &[u8]) -> Located {
        let lossy = String::from_utf8_lossy(raw);
        let utf8 = matches!(lossy, std::borrow::Cow::Borrowed(_));
        let plain = sanitize_line(&lossy, false);
        let text = lossy.strip_prefix("./").unwrap_or(&lossy);
        let text = text.strip_suffix('/').unwrap_or(text);
        let parts: Vec<&str> = text.split('/').collect();
        let rel: Option<&[&str]> = match &self.top {
            Some(top) => match parts.split_first() {
                Some((first, rest)) if first == top => Some(rest),
                _ => None,
            },
            None => Some(&parts),
        };
        let shape_ok =
            rel.is_some_and(|r| r.iter().all(|p| !p.is_empty() && *p != "." && *p != ".."));
        let openable = utf8 && plain == lossy && shape_ok;
        let rel_parts: &[&str] = rel.unwrap_or(&parts);
        let depth = rel_parts.len().saturating_sub(1);
        let name = rel_parts
            .last()
            .copied()
            .or(self.top.as_deref())
            .unwrap_or_default()
            .to_owned();
        let path = match rel {
            Some(r) if shape_ok => {
                let joined = r.join("/");
                let full = if joined.is_empty() {
                    self.root.clone()
                } else {
                    format!("{}/{joined}", self.root)
                };
                if openable {
                    full
                } else {
                    sanitize_line(&full, false)
                }
            }
            _ => plain,
        };
        Located {
            path,
            openable,
            depth,
            name,
        }
    }
}

/// What happens to a regular file.
enum Verdict {
    /// Left out by a name filter or the depth limit.
    Filtered,
    /// Larger than the largest-file limit.
    Large,
    Search(Located),
}

impl Prepared {
    fn verdict(&self, head: &EntryHead) -> Verdict {
        let loc = self.locate(&head.name);
        if loc.depth > self.max_depth as usize || !self.filter.allows(&loc.name) {
            Verdict::Filtered
        } else if head.size > self.limits.largest_file {
            Verdict::Large
        } else {
            Verdict::Search(loc)
        }
    }
}

/// A match in one window, before it becomes a [`FileMatch`].
struct Hit {
    offset: u64,
    line: Option<u32>,
    encoding: SearchEncoding,
    excerpt: String,
    hit: Range<usize>,
    secret: bool,
}

/// Per file and encoding: lines before the window, and where the last
/// match ended (for the overlap's duplicates).
#[derive(Clone, Copy, Default)]
struct EncState {
    lines_before: u64,
    last_end: u64,
}

fn line_number(newlines: u64) -> Option<u32> {
    Some(u32::try_from(newlines.saturating_add(1)).unwrap_or(u32::MAX))
}

fn newlines(bytes: &[u8], enc: SearchEncoding) -> u64 {
    let n = match enc {
        SearchEncoding::Utf8 | SearchEncoding::Latin1 => {
            bytes.iter().filter(|b| **b == b'\n').count()
        }
        SearchEncoding::Utf16Le => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|p| **p == [b'\n', 0])
            .count(),
        SearchEncoding::Utf16Be => bytes
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|p| **p == [0, b'\n'])
            .count(),
    };
    n as u64
}

/// The window read as text in a decoded encoding (UTF-16 from its even
/// offsets; a lone surrogate is U+FFFD).
fn decode(buf: &[u8], enc: SearchEncoding) -> String {
    let units = |le: bool| {
        buf.as_chunks::<2>().0.iter().map(move |pair| {
            if le {
                u16::from_le_bytes(*pair)
            } else {
                u16::from_be_bytes(*pair)
            }
        })
    };
    match enc {
        SearchEncoding::Utf16Le => char::decode_utf16(units(true))
            .map(|r| r.unwrap_or('\u{fffd}'))
            .collect(),
        SearchEncoding::Utf16Be => char::decode_utf16(units(false))
            .map(|r| r.unwrap_or('\u{fffd}'))
            .collect(),
        SearchEncoding::Latin1 | SearchEncoding::Utf8 => {
            buf.iter().map(|b| char::from(*b)).collect()
        }
    }
}

/// The bytes one decoded character came from.
fn source_len(c: char, enc: SearchEncoding) -> usize {
    match enc {
        SearchEncoding::Utf16Le | SearchEncoding::Utf16Be => c.len_utf16() * 2,
        SearchEncoding::Latin1 | SearchEncoding::Utf8 => 1,
    }
}

/// A walk through decoded text that keeps the source offset and the lines.
struct Cursor {
    enc: SearchEncoding,
    dec: usize,
    src: usize,
    lines: u64,
}

impl Cursor {
    fn step(&mut self, c: char) {
        self.src += source_len(c, self.enc);
        if c == '\n' {
            self.lines += 1;
        }
    }

    /// Moves to the decoded byte `to` (a char boundary at or after the cursor).
    fn move_to_decoded(&mut self, text: &str, to: usize) {
        if let Some(part) = text.get(self.dec..to) {
            for c in part.chars() {
                self.step(c);
            }
            self.dec = to;
        }
    }

    /// Moves to the first character that starts at or after source byte `to`.
    fn move_to_source(&mut self, text: &str, to: usize) {
        let rest = text.get(self.dec..).unwrap_or_default();
        let mut used = rest.len();
        for (i, c) in rest.char_indices() {
            if self.src >= to {
                used = i;
                break;
            }
            self.step(c);
        }
        self.dec += used;
    }
}

/// The last `n` characters of `s`.
fn last_chars(s: &str, n: usize) -> &str {
    if n == 0 {
        return "";
    }
    let from = s.char_indices().rev().nth(n - 1).map_or(0, |(i, _)| i);
    s.get(from..).unwrap_or_default()
}

/// The first `n` characters of `s`.
fn first_chars(s: &str, n: usize) -> &str {
    let to = s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
    s.get(..to).unwrap_or_default()
}

/// An excerpt of at most [`EXCERPT_CHARS`] plain characters on the match's
/// line, the match's character range in it, and whether that line part
/// looks like it holds a secret.
fn excerpt(before: &str, hit: &str, after: &str) -> (String, Range<usize>, bool) {
    let before = before.rsplit(['\n', '\r']).next().unwrap_or_default();
    let after = after.split(['\n', '\r']).next().unwrap_or_default();
    let secret = secrets::has_secret(&format!("{before}{hit}{after}"));
    let b: Vec<char> = sanitize_line(before, false).chars().collect();
    let h: Vec<char> = sanitize_line(hit, false)
        .chars()
        .take(EXCERPT_CHARS)
        .collect();
    let a: Vec<char> = sanitize_line(after, false).chars().collect();
    let room = EXCERPT_CHARS - h.len();
    let lead = b.len().min(EXCERPT_LEAD).min(room);
    let tail = a.len().min(room - lead);
    let lead = b.len().min(room - tail);
    let mut out = String::new();
    out.extend(b.iter().skip(b.len() - lead));
    out.extend(h.iter());
    out.extend(a.iter().take(tail));
    (out, lead..lead + h.len(), secret)
}

/// The excerpt of a UTF-8 match at `range` of `buf`.
fn utf8_excerpt(buf: &[u8], range: Range<usize>) -> (String, Range<usize>, bool) {
    let mut from = range.start.saturating_sub(CONTEXT_CHARS * 4 + 3);
    while from < range.start && buf.get(from).is_some_and(|b| b & 0xc0 == 0x80) {
        from += 1;
    }
    let before = String::from_utf8_lossy(buf.get(from..range.start).unwrap_or_default());
    let hit_end = range.end.min(range.start.saturating_add(HIT_CHARS * 4));
    let hit = String::from_utf8_lossy(buf.get(range.start..hit_end).unwrap_or_default());
    let after_end = range.end.saturating_add(CONTEXT_CHARS * 4).min(buf.len());
    let after = String::from_utf8_lossy(buf.get(range.end..after_end).unwrap_or_default());
    excerpt(
        last_chars(&before, CONTEXT_CHARS),
        first_chars(&hit, HIT_CHARS),
        first_chars(&after, CONTEXT_CHARS),
    )
}

/// The excerpt of a decoded match at `range` of `text`.
fn text_excerpt(text: &str, range: Range<usize>) -> (String, Range<usize>, bool) {
    excerpt(
        last_chars(text.get(..range.start).unwrap_or_default(), CONTEXT_CHARS),
        first_chars(text.get(range.clone()).unwrap_or_default(), HIT_CHARS),
        first_chars(text.get(range.end..).unwrap_or_default(), CONTEXT_CHARS),
    )
}

/// The bytes around a hex hit as `de ad be ef`, the hit's character range,
/// and whether the bytes read as Latin-1 look like a secret.
fn hex_excerpt(buf: &[u8], start: usize, len: usize) -> (String, Range<usize>, bool) {
    let shown = len.min(HEX_BYTES);
    let lead = HEX_LEAD.min(start).min(HEX_BYTES - shown);
    let tail = if shown < len {
        0
    } else {
        (HEX_BYTES - shown - lead).min(buf.len().saturating_sub(start + len))
    };
    let from = start - lead;
    let bytes = buf
        .get(from..start + shown)
        .unwrap_or_default()
        .iter()
        .chain(
            buf.get(start + len..start + len + tail)
                .unwrap_or_default()
                .iter(),
        );
    let text = bytes
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let hit = lead * 3..(lead + shown) * 3 - 1;
    let ctx_from = start.saturating_sub(CONTEXT_CHARS);
    let ctx_to = (start + len + CONTEXT_CHARS).min(buf.len());
    let ctx: String = buf
        .get(ctx_from..ctx_to)
        .unwrap_or_default()
        .iter()
        .map(|b| char::from(*b))
        .collect();
    (text, hit, secrets::has_secret(&ctx))
}

/// Reads into `buf`, retrying an interrupted read.
fn read_some(rd: &mut dyn Read, buf: &mut [u8]) -> Result<usize, WalkError> {
    loop {
        match rd.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(WalkError::Unreadable(e.to_string())),
        }
    }
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), WalkError> {
    if cancel.load(Ordering::SeqCst) {
        Err(WalkError::Cancelled)
    } else {
        Ok(())
    }
}

/// One window of a file: its bytes, where they start in the file, and the
/// part it searches.
struct Window<'a> {
    buf: &'a [u8],
    base: u64,
    own: Range<usize>,
}

/// UTF-8 matches over the raw bytes of the window's own part.
fn utf8_hits(
    re: &BytesRegex,
    w: &Window<'_>,
    st: &mut EncState,
    cap: usize,
    out: &mut Vec<Hit>,
) -> Result<(), WalkError> {
    let (mut at, mut seen, mut lines, mut empties, mut n) =
        (w.own.start, 0usize, st.lines_before, 0, 0);
    while n < cap && at <= w.buf.len() {
        let Some(m) = re.find_at(w.buf, at) else {
            break;
        };
        if m.start() >= w.own.end {
            break;
        }
        if m.is_empty() {
            empties += 1;
            if empties > MAX_EMPTY_MATCHES {
                return Err(WalkError::Stop(STOP_EMPTY));
            }
            at = m.end() + 1;
            continue;
        }
        at = m.end();
        let offset = w.base + m.start() as u64;
        if offset < st.last_end {
            continue;
        }
        lines += newlines(
            w.buf.get(seen..m.start()).unwrap_or_default(),
            SearchEncoding::Utf8,
        );
        seen = m.start();
        st.last_end = w.base + m.end() as u64;
        let (excerpt, hit, secret) = utf8_excerpt(w.buf, m.range());
        out.push(Hit {
            offset,
            line: line_number(lines),
            encoding: SearchEncoding::Utf8,
            excerpt,
            hit,
            secret,
        });
        n += 1;
    }
    Ok(())
}

/// Matches of the decoded window's own part in `enc`.
fn decoded_hits(
    re: &Regex,
    enc: SearchEncoding,
    w: &Window<'_>,
    st: &mut EncState,
    cap: usize,
    out: &mut Vec<Hit>,
) -> Result<(), WalkError> {
    let text = decode(w.buf, enc);
    let mut cur = Cursor {
        enc,
        dec: 0,
        src: 0,
        lines: st.lines_before,
    };
    cur.move_to_source(&text, w.own.start);
    let (mut at, mut empties, mut n) = (cur.dec, 0, 0);
    while n < cap && at <= text.len() {
        let Some(m) = re.find_at(&text, at) else {
            break;
        };
        if m.is_empty() {
            empties += 1;
            if empties > MAX_EMPTY_MATCHES {
                return Err(WalkError::Stop(STOP_EMPTY));
            }
            match text.get(m.end()..).and_then(|r| r.chars().next()) {
                Some(c) => at = m.end() + c.len_utf8(),
                None => break,
            }
            continue;
        }
        at = m.end();
        cur.move_to_decoded(&text, m.start());
        if cur.src >= w.own.end {
            break;
        }
        let (start, line) = (cur.src, cur.lines);
        cur.move_to_decoded(&text, m.end());
        let offset = w.base + start as u64;
        if offset < st.last_end {
            continue;
        }
        st.last_end = w.base + cur.src as u64;
        let (excerpt, hit, secret) = text_excerpt(&text, m.range());
        out.push(Hit {
            offset,
            line: line_number(line),
            encoding: enc,
            excerpt,
            hit,
            secret,
        });
        n += 1;
    }
    Ok(())
}

/// Hex hits in the window's bytes not fed before.
fn hex_hits(
    scan: &mut NeedleScan,
    len: usize,
    w: &Window<'_>,
    new_from: usize,
    cap: usize,
    out: &mut Vec<Hit>,
) {
    let mut offsets = Vec::new();
    let fresh = w.buf.get(new_from..).unwrap_or_default();
    scan.feed(w.base + new_from as u64, fresh, &mut offsets, cap);
    for o in offsets {
        let Some(start) = o.checked_sub(w.base).and_then(|s| usize::try_from(s).ok()) else {
            continue;
        };
        let (excerpt, hit, secret) = hex_excerpt(w.buf, start, len);
        out.push(Hit {
            offset: o,
            line: None,
            encoding: SearchEncoding::Latin1,
            excerpt,
            hit,
            secret,
        });
    }
}

/// One search over a stream: the counts and the matches not yet handed on.
struct Run<'a, F: FnMut(Vec<FileMatch>)> {
    p: &'a Prepared,
    cancel: &'a AtomicBool,
    stats: SearchStats,
    pending: Vec<FileMatch>,
    total: usize,
    emit: F,
}

impl<F: FnMut(Vec<FileMatch>)> Run<'_, F> {
    fn push(&mut self, m: FileMatch) {
        self.pending.push(m);
        self.total += 1;
        if self.pending.len() >= BATCH {
            (self.emit)(std::mem::take(&mut self.pending));
        }
    }

    fn flush(&mut self) {
        if !self.pending.is_empty() {
            (self.emit)(std::mem::take(&mut self.pending));
        }
    }

    fn entry(&mut self, head: EntryHead, rd: &mut dyn Read) -> Result<(), WalkError> {
        match head.kind {
            EntryKind::Dir => return Ok(()),
            EntryKind::Link | EntryKind::Special => {
                self.stats.skipped_special += 1;
                return Ok(());
            }
            EntryKind::File => {}
        }
        if self.stats.files >= self.p.limits.max_files {
            return Err(WalkError::Stop(files_note(self.p.limits.max_files)));
        }
        self.stats.files += 1;
        match self.p.verdict(&head) {
            Verdict::Filtered => self.stats.skipped_filtered += 1,
            Verdict::Large => self.stats.skipped_large += 1,
            Verdict::Search(loc) => return self.scan_file(rd, head.size, &loc),
        }
        Ok(())
    }

    /// Searches one file in windows; the walk reads whatever is left.
    fn scan_file(&mut self, rd: &mut dyn Read, size: u64, loc: &Located) -> Result<(), WalkError> {
        let limits = self.p.limits;
        let window_cap = usize::try_from(size).unwrap_or(WINDOW).min(WINDOW);
        let mut buf: Vec<u8> = Vec::with_capacity(window_cap);
        let (mut base, mut first, mut found, mut remaining) = (0u64, true, 0usize, size);
        let mut states = [EncState::default(); 4];
        let mut hex = match &self.p.matcher {
            Matcher::Hex(n) => Some((NeedleScan::new(n), hex_len(n))),
            Matcher::Text { .. } => None,
        };
        loop {
            let mut ended = false;
            while buf.len() < WINDOW && remaining > 0 {
                check_cancel(self.cancel)?;
                let want = READ_CHUNK
                    .min(WINDOW - buf.len())
                    .min(usize::try_from(remaining).unwrap_or(READ_CHUNK));
                let old = buf.len();
                buf.resize(old + want, 0);
                let n = read_some(rd, buf.get_mut(old..).unwrap_or_default())?;
                buf.truncate(old + n);
                if n == 0 {
                    ended = true;
                    break;
                }
                remaining -= n as u64;
            }
            let last = remaining == 0 || ended;
            if first
                && self.p.skip_binary
                && buf
                    .get(..BINARY_PROBE.min(buf.len()))
                    .unwrap_or_default()
                    .contains(&0)
            {
                self.stats.skipped_binary += 1;
                return Ok(());
            }
            if !(first && last) {
                self.stats.parts = true;
            }
            let w = Window {
                buf: &buf,
                base,
                own: if first { 0 } else { OVERLAP }..if last {
                    buf.len()
                } else {
                    buf.len() - OVERLAP
                },
            };
            let total_left = limits.max_matches.saturating_sub(self.total);
            let file_left = limits.max_per_file.saturating_sub(found);
            // One more than may be kept, to see that a cap cut.
            let cap = file_left.min(total_left).saturating_add(1);
            let mut hits = Vec::new();
            match (&self.p.matcher, hex.as_mut()) {
                (Matcher::Hex(_), Some((scan, len))) => {
                    let new_from = if first { 0 } else { 2 * OVERLAP };
                    hex_hits(scan, *len, &w, new_from, cap, &mut hits);
                }
                (
                    Matcher::Text {
                        bytes,
                        text,
                        encodings,
                    },
                    _,
                ) => {
                    for (enc, st) in encodings.iter().zip(states.iter_mut()) {
                        match (enc, bytes, text) {
                            (SearchEncoding::Utf8, Some(re), _) => {
                                utf8_hits(re, &w, st, cap, &mut hits)?;
                            }
                            (SearchEncoding::Utf8, None, _) | (_, _, None) => {}
                            (enc, _, Some(re)) => {
                                decoded_hits(re, *enc, &w, st, cap, &mut hits)?;
                            }
                        }
                    }
                }
                (Matcher::Hex(_), None) => {}
            }
            hits.sort_by_key(|h| (h.offset, h.encoding));
            // Matches past the per-file cap are never listed, so they don't
            // count toward the total.
            let over_file = hits.len() > file_left;
            let over = hits.len().min(file_left) > total_left;
            if over_file {
                self.stats.files_capped += 1;
            }
            hits.truncate(file_left.min(total_left));
            found += hits.len();
            for h in hits {
                self.push(FileMatch {
                    path: loc.path.clone(),
                    openable: loc.openable,
                    offset: h.offset,
                    line: h.line,
                    encoding: h.encoding,
                    excerpt: h.excerpt,
                    hit: h.hit,
                    secret: h.secret,
                });
            }
            if over {
                return Err(WalkError::Stop(matches_note(limits.max_matches)));
            }
            if last || over_file {
                return Ok(());
            }
            let drop = buf.len() - 2 * OVERLAP;
            if let (Matcher::Text { encodings, .. }, Some(dropped)) =
                (&self.p.matcher, buf.get(..drop))
            {
                for (enc, st) in encodings.iter().zip(states.iter_mut()) {
                    st.lines_before += newlines(dropped, *enc);
                }
            }
            buf.drain(..drop);
            base += drop as u64;
            first = false;
        }
    }
}

fn hex_len(n: &HexNeedle) -> usize {
    match n {
        HexNeedle::Bytes(b) => b.len(),
        HexNeedle::Utf8(s) => s.len(),
        HexNeedle::Utf16le(s) => s.encode_utf16().count() * 2,
    }
}

/// Scans the tar stream `r` for `spec`, handing matches to `emit` in batches
/// of at most 200, in stream order. Paths are `<root>/<tar name without
/// ./<top>>`, where `<top>` is the root's last name. Stops at the first
/// cap, a cancel or a broken stream, with the reason in
/// [`SearchStats::stopped`]; the matches found before are kept. A spec with
/// a [`FileSearchSpec::problem`] reads nothing.
pub fn scan_tar<R: Read>(
    r: R,
    spec: &FileSearchSpec,
    cancel: &AtomicBool,
    emit: impl FnMut(Vec<FileMatch>),
) -> SearchStats {
    scan_tar_with_skip(r, spec, cancel, emit, SKIP_CEILING)
}

/// [`scan_tar`] with the skipped bytes allowed given (tests use a small one).
pub(crate) fn scan_tar_with_skip<R: Read>(
    r: R,
    spec: &FileSearchSpec,
    cancel: &AtomicBool,
    emit: impl FnMut(Vec<FileMatch>),
    skip_allowance: u64,
) -> SearchStats {
    let p = match Prepared::new(spec) {
        Ok(p) => p,
        Err(why) => {
            return SearchStats {
                stopped: Some(why),
                ..SearchStats::default()
            };
        }
    };
    let mut budget = ByteBudget::new(p.limits.max_bytes, skip_allowance);
    let mut run = Run {
        p: &p,
        cancel,
        stats: SearchStats::default(),
        pending: Vec::new(),
        total: 0,
        emit,
    };
    let max_entries = p.limits.max_files.saturating_mul(ENTRIES_PER_FILE);
    // Only files that will be searched spend the search's byte budget; the
    // rest are read through against the skip allowance.
    let classify = |head: &EntryHead| match p.verdict(head) {
        Verdict::Search(_) => Pool::Search,
        Verdict::Filtered | Verdict::Large => Pool::Skip,
    };
    let walked = walk_entries(r, max_entries, &mut budget, cancel, classify, |head, rd| {
        run.entry(head, rd)
    });
    if let Err(e) = walked {
        run.stats.stopped = Some(match e {
            WalkError::Unreadable(_) => STOP_DAMAGED,
            WalkError::Cut => STOP_CUT,
            WalkError::TooMany => STOP_ENTRIES,
            // Given only once the allowance was read to its end.
            WalkError::Exhausted(Pool::Search) => bytes_note(p.limits.max_bytes),
            WalkError::Exhausted(Pool::Skip) => skip_note(skip_allowance),
            WalkError::Cancelled => STOP_CANCELLED,
            WalkError::Stop(note) => note,
        });
    }
    run.flush();
    run.stats.bytes = budget.read();
    run.stats.bytes_skipped = budget.skipped();
    run.stats
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::atomic::Ordering;

    const ROOT: &str = "/sdcard/top";

    /// One raw ustar entry (the builder refuses hostile names).
    fn raw(name: &[u8], kind: u8, data: &[u8], size: Option<u64>) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..107].copy_from_slice(b"0000644");
        let size = size.unwrap_or(data.len() as u64);
        if size > 0o77_777_777_777 {
            // GNU base-256 size.
            h[124] = 0x80;
            h[128..136].copy_from_slice(&size.to_be_bytes());
        } else {
            h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        }
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut v = h.to_vec();
        v.extend_from_slice(data);
        v.resize(v.len().div_ceil(512) * 512, 0);
        v
    }

    fn raw_file(name: &str, data: &[u8]) -> Vec<u8> {
        raw(name.as_bytes(), b'0', data, None)
    }

    fn end(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
        parts.push(vec![0u8; 1024]);
        parts.concat()
    }

    /// A tar built with the `tar` crate's builder.
    fn built(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn spec(pattern: &str) -> FileSearchSpec {
        FileSearchSpec {
            root: ROOT.to_owned(),
            pattern: pattern.to_owned(),
            ..FileSearchSpec::default()
        }
    }

    fn run_with(
        r: impl Read,
        s: &FileSearchSpec,
        cancel: &AtomicBool,
    ) -> (Vec<FileMatch>, SearchStats) {
        let mut all = Vec::new();
        let stats = scan_tar(r, s, cancel, |batch| {
            assert!(!batch.is_empty() && batch.len() <= 200, "{}", batch.len());
            all.extend(batch);
        });
        (all, stats)
    }

    fn run(tar: &[u8], s: &FileSearchSpec) -> (Vec<FileMatch>, SearchStats) {
        run_with(Cursor::new(tar), s, &AtomicBool::new(false))
    }

    fn hit_text(m: &FileMatch) -> String {
        m.excerpt
            .chars()
            .skip(m.hit.start)
            .take(m.hit.len())
            .collect()
    }

    fn offsets(ms: &[FileMatch]) -> Vec<u64> {
        ms.iter().map(|m| m.offset).collect()
    }

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16be(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    /// Counts the bytes taken from the inner reader.
    struct Counting<R> {
        inner: R,
        n: std::rc::Rc<std::cell::Cell<u64>>,
    }

    impl<R: Read> Read for Counting<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.n.set(self.n.get() + n as u64);
            Ok(n)
        }
    }

    fn counting<R: Read>(inner: R) -> (Counting<R>, std::rc::Rc<std::cell::Cell<u64>>) {
        let n = std::rc::Rc::new(std::cell::Cell::new(0));
        (
            Counting {
                inner,
                n: n.clone(),
            },
            n,
        )
    }

    #[test]
    fn text_case_and_whole_word() {
        let tar = built(&[("top/a.txt", b"Token token tokens\n")]);
        let (m, st) = run(
            &tar,
            &FileSearchSpec {
                encodings: vec![SearchEncoding::Utf8],
                ..spec("token")
            },
        );
        assert_eq!(offsets(&m), [0, 6, 12]);
        assert_eq!(st.files, 1);
        assert_eq!(st.stopped, None);
        let first = &m[0];
        assert_eq!(first.path, "/sdcard/top/a.txt");
        assert!(first.openable);
        assert_eq!(first.line, Some(1));
        assert_eq!(first.encoding, SearchEncoding::Utf8);
        assert_eq!(hit_text(first), "Token");

        let cased = FileSearchSpec {
            case: true,
            encodings: vec![SearchEncoding::Utf8],
            ..spec("token")
        };
        assert_eq!(offsets(&run(&tar, &cased).0), [6, 12]);
        let word = FileSearchSpec {
            whole_word: true,
            ..cased.clone()
        };
        assert_eq!(offsets(&run(&tar, &word).0), [6]);
        // Regex characters in plain text are plain.
        let tar = built(&[("top/b.txt", b"a.b axb")]);
        assert_eq!(offsets(&run(&tar, &spec("a.b")).0), [0]);
    }

    #[test]
    fn regex_over_bytes_utf8() {
        let tar = built(&[("top/c.cfg", b"hello\ntoken=abc\xff\n")]);
        let s = FileSearchSpec {
            kind: SearchKind::Regex,
            ..spec(r"tok[a-z]+=\w+")
        };
        let (m, _) = run(&tar, &s);
        assert_eq!(m.len(), 1, "{m:?}");
        assert_eq!(m[0].offset, 6);
        assert_eq!(m[0].line, Some(2));
        assert_eq!(m[0].encoding, SearchEncoding::Utf8);
        assert_eq!(hit_text(&m[0]), "token=abc");
        // An invalid regex stops before anything is read.
        let bad = FileSearchSpec {
            kind: SearchKind::Regex,
            ..spec("(")
        };
        let (m, st) = run(&tar, &bad);
        assert!(
            m.is_empty() && st.stopped.is_some() && st.files == 0,
            "{st:?}"
        );
        // A pattern that matches empty text is refused.
        let empty = FileSearchSpec {
            kind: SearchKind::Regex,
            ..spec("x*")
        };
        assert!(run(&tar, &empty).1.stopped.is_some());
    }

    #[test]
    fn hex_with_wildcards() {
        let data = [0u8, 1, 0xde, 0xad, 0xbe, 0xef, 2, 0xde, 0x00, 0xbe, 0xef];
        let tar = built(&[("top/blob.bin", &data)]);
        let s = FileSearchSpec {
            kind: SearchKind::Hex,
            ..spec("de ?? BE ef")
        };
        let (m, _) = run(&tar, &s);
        assert_eq!(offsets(&m), [2, 7]);
        assert!(m.iter().all(|m| m.line.is_none()));
        assert_eq!(hit_text(&m[0]), "de ad be ef");
        for bad in ["dz", "d", "", "de ?"] {
            let s = FileSearchSpec {
                kind: SearchKind::Hex,
                ..spec(bad)
            };
            let (m, st) = run(&tar, &s);
            assert!(m.is_empty() && st.stopped.is_some(), "{bad}: {st:?}");
        }
    }

    #[test]
    fn utf16le_and_be_and_latin1_each_once() {
        let all = vec![
            SearchEncoding::Utf8,
            SearchEncoding::Utf16Le,
            SearchEncoding::Utf16Be,
            SearchEncoding::Latin1,
        ];
        let latin1: Vec<u8> = "xx s\u{e9}cret".chars().map(|c| c as u8).collect();
        let tar = built(&[
            ("top/le.txt", &utf16le("xx s\u{e9}cret")),
            ("top/be.txt", &utf16be("xx s\u{e9}cret")),
            ("top/l1.txt", &latin1),
        ]);
        let s = FileSearchSpec {
            encodings: all.clone(),
            ..spec("S\u{e9}CRET")
        };
        let (m, _) = run(&tar, &s);
        let got: Vec<_> = m
            .iter()
            .map(|m| (m.path.as_str(), m.encoding, m.offset))
            .collect();
        assert_eq!(
            got,
            [
                ("/sdcard/top/le.txt", SearchEncoding::Utf16Le, 6),
                ("/sdcard/top/be.txt", SearchEncoding::Utf16Be, 6),
                ("/sdcard/top/l1.txt", SearchEncoding::Latin1, 3),
            ]
        );
        assert!(m.iter().all(|m| hit_text(m) == "s\u{e9}cret"));

        // `secret` in UTF-16 LE is found only with UTF-16 LE chosen.
        let tar = built(&[("top/only.txt", &utf16le("a secret\nline"))]);
        for enc in all {
            let s = FileSearchSpec {
                encodings: vec![enc],
                ..spec("secret")
            };
            let (m, _) = run(&tar, &s);
            if enc == SearchEncoding::Utf16Le {
                assert_eq!(m.len(), 1, "{enc:?}");
                assert_eq!((m[0].offset, m[0].encoding, m[0].line), (4, enc, Some(1)));
            } else {
                assert!(m.is_empty(), "{enc:?}: {m:?}");
            }
        }
    }

    #[test]
    fn default_encodings_are_utf8_and_utf16le() {
        let d = FileSearchSpec::default();
        assert_eq!(d.encodings, [SearchEncoding::Utf8, SearchEncoding::Utf16Le]);
        assert_eq!(d.encodings, DEFAULT_ENCODINGS);
        assert_eq!(d.kind, SearchKind::Text);
        assert!(!d.case && !d.whole_word && !d.skip_binary);
        assert_eq!(d.max_depth, None);
        assert_eq!(d.limits, SearchLimits::DEFAULT);
        let tar = built(&[("top/u8", b"needle"), ("top/u16", &utf16le("needle"))]);
        let (m, _) = run(&tar, &spec("needle"));
        let got: Vec<_> = m.iter().map(|m| m.encoding).collect();
        assert_eq!(got, [SearchEncoding::Utf8, SearchEncoding::Utf16Le]);
    }

    #[test]
    fn glob_include_exclude() {
        let tar = built(&[
            ("top/a.xml", b"needle"),
            ("top/b.so", b"needle"),
            ("top/c.txt", b"needle"),
            ("top/sub/d.xml", b"needle"),
        ]);
        let paths = |s: &FileSearchSpec| {
            let (m, st) = run(&tar, s);
            (m.into_iter().map(|m| m.path).collect::<Vec<_>>(), st)
        };
        let (p, st) = paths(&FileSearchSpec {
            include: vec!["*.xml".into()],
            ..spec("needle")
        });
        assert_eq!(p, ["/sdcard/top/a.xml", "/sdcard/top/sub/d.xml"]);
        assert_eq!(st.skipped_filtered, 2);
        assert_eq!(st.files, 4);
        for s in [
            FileSearchSpec {
                include: vec!["*".into(), "!*.so".into()],
                ..spec("needle")
            },
            FileSearchSpec {
                exclude: vec!["*.so".into()],
                ..spec("needle")
            },
        ] {
            let (p, st) = paths(&s);
            assert_eq!(
                p,
                [
                    "/sdcard/top/a.xml",
                    "/sdcard/top/c.txt",
                    "/sdcard/top/sub/d.xml"
                ]
            );
            assert_eq!(st.skipped_filtered, 1);
        }
        let many = (0..17).map(|i| format!("*.{i}")).collect();
        let (p, st) = paths(&FileSearchSpec {
            include: many,
            ..spec("needle")
        });
        assert!(p.is_empty() && st.stopped.is_some() && st.files == 0);
    }

    #[test]
    fn depth_limit() {
        let tar = built(&[
            ("top/x.txt", b"needle"),
            ("top/a/y.txt", b"needle"),
            ("top/a/b/c.txt", b"needle"),
        ]);
        let with = |d| {
            let (m, st) = run(
                &tar,
                &FileSearchSpec {
                    max_depth: d,
                    ..spec("needle")
                },
            );
            (m.into_iter().map(|m| m.path).collect::<Vec<_>>(), st)
        };
        let (p, st) = with(Some(1));
        assert_eq!(p, ["/sdcard/top/x.txt", "/sdcard/top/a/y.txt"]);
        assert_eq!(st.skipped_filtered, 1);
        assert_eq!(with(Some(0)).0, ["/sdcard/top/x.txt"]);
        assert_eq!(with(None).0.len(), 3);
        let (p, st) = with(Some(MAX_SEARCH_DEPTH + 1));
        assert!(p.is_empty() && st.stopped.is_some());
    }

    #[test]
    fn largest_file_skipped_and_counted() {
        let tar = built(&[("top/small", b"needle"), ("top/big", &[b'n'; 20])]);
        let limits = SearchLimits {
            largest_file: 10,
            ..SearchLimits::DEFAULT
        };
        let (m, st) = run(
            &tar,
            &FileSearchSpec {
                limits,
                ..spec("needle")
            },
        );
        assert_eq!(m.len(), 1);
        assert_eq!(st.skipped_large, 1);
        assert_eq!(st.files, 2);
        // The skipped file was read through, but not as searched bytes.
        assert_eq!(st.bytes, 6);
        assert_eq!(st.bytes_skipped, 20);
    }

    #[test]
    fn skip_binary_off_by_default() {
        let tar = built(&[("top/bin", b"\0\0needle"), ("top/txt", b"needle")]);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(
            m.iter()
                .filter(|m| m.encoding == SearchEncoding::Utf8)
                .count(),
            2
        );
        assert_eq!(st.skipped_binary, 0);
        let (m, st) = run(
            &tar,
            &FileSearchSpec {
                skip_binary: true,
                ..spec("needle")
            },
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].path, "/sdcard/top/txt");
        assert_eq!(st.skipped_binary, 1);
    }

    #[test]
    fn caps() {
        let d = SearchLimits::DEFAULT;
        assert_eq!(
            (
                d.max_bytes,
                d.max_files,
                d.max_matches,
                d.max_per_file,
                d.largest_file
            ),
            (1 << 30, 50_000, 2_000, 50, 16 << 20)
        );
        assert_eq!(d.check(), Ok(()));
        assert_eq!(SearchLimits::CEILING.check(), Ok(()));
        for bad in [
            SearchLimits {
                max_bytes: (16 << 30) + 1,
                ..d
            },
            SearchLimits {
                max_files: 1_000_001,
                ..d
            },
            SearchLimits {
                max_matches: MAX_HEX_HITS + 1,
                ..d
            },
            SearchLimits {
                largest_file: (16 << 30) + 1,
                ..d
            },
            SearchLimits { max_files: 0, ..d },
            SearchLimits {
                max_matches: 0,
                ..d
            },
            SearchLimits {
                max_per_file: 0,
                ..d
            },
            SearchLimits {
                max_per_file: 51,
                max_matches: 50,
                ..d
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }

        // 50 per file.
        let line = "needle ".repeat(60);
        let tar = built(&[("top/a", line.as_bytes())]);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 50);
        assert_eq!(st.stopped, None);
        assert_eq!(st.files_capped, 1);

        // 2 000 in all.
        let names: Vec<String> = (0..41).map(|i| format!("top/f{i}")).collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), line.as_bytes()))
            .collect();
        let tar = built(&files);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 2_000);
        assert_eq!(st.stopped, Some("2 000 matches"));
        // Exactly the cap is no stop.
        let tar = built(&files[..40]);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!((m.len(), st.stopped), (2_000, None));

        // 50 000 files.
        let mut parts: Vec<Vec<u8>> = (0..50_001)
            .map(|i| raw_file(&format!("top/{i}"), b""))
            .collect();
        parts.push(vec![0u8; 1024]);
        let tar = parts.concat();
        let (_, st) = run(&tar, &spec("needle"));
        assert_eq!(st.files, 50_000);
        assert_eq!(st.stopped, Some("50 000 files"));

        // 1 GiB of searched bytes read, checked with a counting reader:
        // files of exactly the largest size are searched.
        let size = d.largest_file;
        let mut stream: Box<dyn Read> = Box::new(std::io::empty());
        for i in 0..70 {
            let mut h = tar::Header::new_gnu();
            h.set_path(format!("top/big{i}")).unwrap();
            h.set_size(size);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            stream = Box::new(
                stream
                    .chain(Cursor::new(h.as_bytes().to_vec()))
                    .chain(std::io::repeat(0).take(size.div_ceil(512) * 512)),
            );
        }
        let (r, n) = counting(stream);
        let s = FileSearchSpec {
            encodings: vec![SearchEncoding::Utf8],
            ..spec("needle")
        };
        let (m, st) = run_with(r, &s, &AtomicBool::new(false));
        assert!(m.is_empty());
        assert_eq!(st.stopped, Some("1 GiB read"));
        assert_eq!(st.bytes, 1 << 30);
        assert_eq!(st.skipped_large, 0);
        assert!(n.get() <= (1 << 30) + 70 * 1024, "{}", n.get());
    }

    /// A file of `len` dots with `needle` at each of `at`.
    fn dotted(len: usize, at: &[usize], needle: &[u8]) -> Vec<u8> {
        let mut v = vec![b'.'; len];
        for a in at {
            v[*a..*a + needle.len()].copy_from_slice(needle);
        }
        v
    }

    #[test]
    fn window_overlap_finds_match_across_4_mib_edge() {
        let w = 4 << 20;
        // Straddling each window's own part's end and each window's start
        // and end (4 MiB windows, 4 KiB overlap).
        let at = [
            w - 8192 - 3,
            w - 4096 - 3,
            w - 3,
            w + 100,
            2 * w - 2 * 8192 - 3,
            2 * w - 3 * 4096 - 3,
            2 * w - 8192 - 3,
        ];
        let data = dotted(2 * w + 4096, &at, b"needle");
        let tar = built(&[("top/big.txt", &data)]);
        let s = FileSearchSpec {
            encodings: vec![SearchEncoding::Utf8],
            limits: SearchLimits {
                largest_file: 64 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let (m, st) = run(&tar, &s);
        let want: Vec<u64> = at.iter().map(|a| *a as u64).collect();
        assert_eq!(offsets(&m), want);
        assert!(
            m.iter()
                .all(|m| hit_text(m) == "needle" && m.line == Some(1))
        );
        assert!(st.parts);

        // The same in UTF-16 LE, with a line count across the edge.
        let mut data = utf16le(&".".repeat(w / 2 + 4096));
        data[1000..1002].copy_from_slice(&utf16le("\n"));
        let n16 = utf16le("needle");
        for a in [w - 6, w + 2000] {
            data[a..a + n16.len()].copy_from_slice(&n16);
        }
        let tar = built(&[("top/big16.txt", &data)]);
        let s = FileSearchSpec {
            encodings: vec![SearchEncoding::Utf16Le],
            limits: SearchLimits {
                largest_file: 64 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let (m, _) = run(&tar, &s);
        assert_eq!(offsets(&m), [(w - 6) as u64, (w + 2000) as u64]);
        assert!(m.iter().all(|m| m.line == Some(2)), "{m:?}");
    }

    #[test]
    fn parts_flag_set() {
        let s = FileSearchSpec {
            limits: SearchLimits {
                largest_file: 64 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let tar = built(&[("top/small", b"needle")]);
        assert!(!run(&tar, &s).1.parts);
        let tar = built(&[("top/big", &dotted(5 << 20, &[10], b"needle"))]);
        let (m, st) = run(&tar, &s);
        assert!(st.parts);
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn cancel_stops_at_once() {
        let tar = built(&[("top/a", b"needle")]);
        let flag = AtomicBool::new(true);
        let (m, st) = run_with(Cursor::new(&tar), &spec("needle"), &flag);
        assert!(m.is_empty());
        assert_eq!(st.stopped, Some("cancelled"));
        assert_eq!(st.files, 0);

        // A cancel while a big file streams stops within one read.
        let big = dotted(32 << 20, &[0, 30 << 20], b"needle");
        let tar = built(&[("top/big", &big)]);
        let flag = AtomicBool::new(false);
        struct Cancelling<'a> {
            inner: Cursor<&'a [u8]>,
            n: u64,
            flag: &'a AtomicBool,
        }
        impl Read for Cancelling<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.inner.read(buf)?;
                self.n += n as u64;
                if self.n >= 1 << 20 {
                    self.flag.store(true, Ordering::SeqCst);
                }
                Ok(n)
            }
        }
        let mut r = Cancelling {
            inner: Cursor::new(&tar),
            n: 0,
            flag: &flag,
        };
        let s = FileSearchSpec {
            limits: SearchLimits {
                largest_file: 64 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let (m, st) = run_with(&mut r, &s, &flag);
        assert_eq!(st.stopped, Some("cancelled"));
        assert!(m.is_empty(), "{m:?}");
        assert!(r.n <= (1 << 20) + (128 << 10), "{}", r.n);
    }

    #[test]
    fn excerpt_120_chars_and_hit_range() {
        let long = format!("{}needle{}\n", "x".repeat(200), "y".repeat(200));
        let short = "first line\nab needle\tz\u{1b}\nnext line";
        let tar = built(&[
            ("top/long", long.as_bytes()),
            ("top/short", short.as_bytes()),
        ]);
        let s = FileSearchSpec {
            encodings: vec![SearchEncoding::Utf8],
            ..spec("needle")
        };
        let (m, _) = run(&tar, &s);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].excerpt.chars().count(), 120);
        assert_eq!(m[0].hit, 40..46);
        assert_eq!(hit_text(&m[0]), "needle");
        // The excerpt stays on the match's line and is plain.
        assert_eq!(m[1].hit, 3..9);
        assert_eq!(hit_text(&m[1]), "needle");
        assert!(m[1].excerpt.starts_with("ab needle"), "{:?}", m[1].excerpt);
        assert!(!m[1].excerpt.contains("next"));
        assert!(!m[1].excerpt.chars().any(char::is_control));
        assert_eq!(m[1].line, Some(2));
        // A match longer than the excerpt is cut to it.
        let tar = built(&[("top/w", "w".repeat(500).as_bytes())]);
        let s = FileSearchSpec {
            kind: SearchKind::Regex,
            ..spec("w+")
        };
        let (m, _) = run(&tar, &s);
        assert_eq!(m[0].hit, 0..120);
        assert_eq!(m[0].excerpt.chars().count(), 120);
    }

    #[test]
    fn secret_excerpt_flagged() {
        let tar = built(&[(
            "top/conf",
            b"config: password=hunter2secret\nplain needle here\n",
        )]);
        let s = FileSearchSpec {
            kind: SearchKind::Regex,
            ..spec("password|needle")
        };
        let (m, _) = run(&tar, &s);
        assert_eq!(m.len(), 2);
        assert!(m[0].secret);
        assert!(!m[1].secret);
        let dbg = format!("{:?}", m[0]);
        assert!(!dbg.contains("hunter2") && !dbg.contains("conf"), "{dbg}");
        let dbg = format!(
            "{:?}",
            FileSearchSpec {
                include: vec!["*.secret".into()],
                ..spec("hunter2")
            }
        );
        assert!(
            !dbg.contains("hunter2") && !dbg.contains("*.secret"),
            "{dbg}"
        );
    }

    #[test]
    fn huge_size_header_is_skipped_by_budget() {
        let tar = [
            raw_file("top/a.txt", b"needle"),
            raw(b"top/big", b'0', b"needle", Some(50_000_000_000)),
        ]
        .concat();
        let (r, n) = counting(Cursor::new(tar));
        let (m, st) = run_with(r, &spec("needle"), &AtomicBool::new(false));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].path, "/sdcard/top/a.txt");
        assert_eq!(st.skipped_large, 1);
        // Skipped, not a budget stop: the stream simply ends inside it.
        assert_eq!(st.stopped, Some("the stream ended early"));
        assert_eq!(st.bytes, 6);
        assert!(st.bytes_skipped < 1024, "{st:?}");
        assert!(n.get() < 1 << 20, "{}", n.get());
    }

    #[test]
    fn per_file_cap_is_counted() {
        let sixty = "needle ".repeat(60);
        let fifty = "needle ".repeat(50);
        let tar = built(&[("top/sixty", sixty.as_bytes())]);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 50);
        assert_eq!(st.files_capped, 1);
        assert_eq!(st.stopped, None);
        let tar = built(&[("top/fifty", fifty.as_bytes())]);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 50);
        assert_eq!(st.files_capped, 0);
        // The 51st match in a later 4 MiB part still counts the file.
        let mut big = "needle ".repeat(50).into_bytes();
        big.resize(5 << 20, b'.');
        big.extend_from_slice(b"needle");
        let tar = built(&[("top/later", &big)]);
        let s = FileSearchSpec {
            limits: SearchLimits {
                largest_file: 64 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let (m, st) = run(&tar, &s);
        assert_eq!((m.len(), st.files_capped), (50, 1));
    }

    #[test]
    fn large_file_is_skipped_not_stopping() {
        let tar = built(&[
            ("top/video.mp4", &vec![b'n'; 2 << 20]),
            ("top/notes.txt", b"a needle"),
        ]);
        let s = FileSearchSpec {
            limits: SearchLimits {
                largest_file: 1 << 20,
                max_bytes: 1 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let (m, st) = run(&tar, &s);
        assert_eq!(m.len(), 1, "{st:?}");
        assert_eq!(m[0].path, "/sdcard/top/notes.txt");
        assert_eq!(st.skipped_large, 1);
        assert_eq!(st.stopped, None);
        assert_eq!(st.bytes, 8);
        assert_eq!(st.bytes_skipped, 2 << 20);
        // Filtered files don't spend the budget either.
        let s = FileSearchSpec {
            exclude: vec!["*.mp4".into()],
            limits: SearchLimits {
                max_bytes: 1 << 20,
                largest_file: 4 << 20,
                ..SearchLimits::DEFAULT
            },
            ..spec("needle")
        };
        let (m, st) = run(&tar, &s);
        assert_eq!((m.len(), st.skipped_filtered, st.stopped), (1, 1, None));
    }

    #[test]
    fn skip_allowance_stop_note_is_true() {
        assert_eq!(
            skip_note(SKIP_CEILING),
            "16 GiB of skipped files read through"
        );
        // A small allowance: two 600-byte skipped files, 1000 bytes allowed.
        let tar = built(&[
            ("top/a.bin", &[0u8; 600]),
            ("top/b.bin", &[0u8; 600]),
            ("top/c.txt", b"needle"),
        ]);
        let s = FileSearchSpec {
            exclude: vec!["*.bin".into()],
            ..spec("needle")
        };
        let mut found = Vec::new();
        let st = scan_tar_with_skip(
            Cursor::new(&tar),
            &s,
            &AtomicBool::new(false),
            |b| found.extend(b),
            1000,
        );
        assert!(found.is_empty());
        assert_eq!(st.stopped, Some(skip_note(1000)));
        // The note is only given once the allowance was really read through.
        assert_eq!(st.bytes_skipped, 1000);
        assert_eq!(st.bytes, 0);
        // The default allowance doesn't stop it.
        let (m, st) = run(&tar, &s);
        assert_eq!((m.len(), st.stopped, st.bytes_skipped), (1, None, 1200));
    }

    #[test]
    fn entry_cap_stops_with_note() {
        let limits = SearchLimits {
            max_files: 10,
            ..SearchLimits::DEFAULT
        };
        let with_dirs = |count: usize| {
            let mut parts: Vec<Vec<u8>> = (0..count)
                .map(|i| raw(format!("top/d{i}/").as_bytes(), b'5', b"", None))
                .collect();
            parts.push(raw_file("top/a", b"needle"));
            end(parts)
        };
        let s = FileSearchSpec {
            limits,
            ..spec("needle")
        };
        let (m, st) = run(&with_dirs(30), &s);
        assert_eq!((m.len(), st.stopped), (1, None));
        let (m, st) = run(&with_dirs(50), &s);
        assert!(m.is_empty());
        assert_eq!(st.stopped, Some("too many entries"));
    }

    #[test]
    fn cut_stream_keeps_matches_so_far() {
        // Cut inside a file's data: what arrived of it is searched too.
        let mut tar = [
            raw_file("top/a", b"needle"),
            raw(b"top/b", b'0', b"needle", Some(1000)),
        ]
        .concat();
        tar.truncate(tar.len() - 200);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(st.stopped, Some("the stream ended early"));
        // Cut inside a header.
        let mut tar = [raw_file("top/a", b"needle"), raw_file("top/b", b"x")].concat();
        tar.truncate(1024 + 100);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 1);
        assert!(st.stopped.is_some(), "{st:?}");
        // A whole stream is no stop.
        let (_, st) = run(&end(vec![raw_file("top/a", b"needle")]), &spec("needle"));
        assert_eq!(st.stopped, None);
    }

    #[test]
    fn special_files_counted_skipped() {
        let tar = end(vec![
            raw(b"top/", b'5', b"", None),
            raw(b"top/fifo", b'6', b"", None),
            raw(b"top/chr", b'3', b"", None),
            raw(b"top/blk", b'4', b"", None),
            raw(b"top/sym", b'2', b"", None),
            raw(b"top/hard", b'1', b"", None),
            raw_file("top/real", b"needle"),
        ]);
        let (m, st) = run(&tar, &spec("needle"));
        assert_eq!(m.len(), 1);
        assert_eq!(st.skipped_special, 5);
        assert_eq!(st.files, 1);
    }

    /// A PAX record `<len> <key>=<value>\n` (the length counts itself).
    fn pax(key: &str, value: &[u8]) -> Vec<u8> {
        let rest_len = 1 + key.len() + 1 + value.len() + 1;
        let mut len = rest_len + 1;
        while format!("{len}").len() + rest_len != len {
            len += 1;
        }
        let mut v = format!("{len} {key}=").into_bytes();
        v.extend_from_slice(value);
        v.push(b'\n');
        v
    }

    #[test]
    fn tar_names_with_control_chars_reported_not_openable() {
        let tar = end(vec![
            raw_file("top/ok.txt", b"needle"),
            raw_file("top/a\nb.txt", b"needle"),
            raw_file("top/\u{202e}txt.exe", b"needle"),
            raw_file("top/../x.txt", b"needle"),
            raw_file("other/y.txt", b"needle"),
            raw(b"top/bad\xff", b'0', b"needle", None),
            raw(b"pax", b'x', &pax("path", b"top/p\x07x"), None),
            raw_file("top/short", b"needle"),
            raw(b"././@LongLink", b'L', b"top/long\x1bname\0", None),
            raw_file("top/short2", b"needle"),
        ]);
        let s = FileSearchSpec {
            encodings: vec![SearchEncoding::Utf8],
            ..spec("needle")
        };
        let (m, st) = run(&tar, &s);
        assert_eq!(m.len(), 8, "{m:?}");
        assert_eq!(st.files, 8);
        assert!(m[0].openable);
        assert_eq!(m[0].path, "/sdcard/top/ok.txt");
        for x in &m[1..] {
            assert!(!x.openable, "{}", x.path);
            assert!(
                !x.path.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{:?}",
                x.path
            );
        }
    }

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn random_streams_never_panic() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let valid = end(vec![
            raw(b"top/", b'5', b"", None),
            raw_file("top/a.txt", b"needle token=abc"),
            raw(b"pax", b'x', &pax("path", b"top/p.txt"), None),
            raw_file("top/short", &utf16le("needle")),
            raw(b"././@LongLink", b'L', b"top/long\0", None),
            raw_file("top/b", b"\xde\xad\xbe\xef needle"),
        ]);
        let specs = [
            spec("needle"),
            FileSearchSpec {
                kind: SearchKind::Regex,
                ..spec(r"\w+=\w+")
            },
            FileSearchSpec {
                kind: SearchKind::Hex,
                ..spec("de ?? be")
            },
            FileSearchSpec {
                encodings: vec![
                    SearchEncoding::Utf8,
                    SearchEncoding::Utf16Le,
                    SearchEncoding::Utf16Be,
                    SearchEncoding::Latin1,
                ],
                whole_word: true,
                ..spec("needle")
            },
        ];
        for round in 0..400 {
            let bytes = if round % 2 == 0 {
                let len = (xorshift(&mut seed) % 4096) as usize;
                (0..len)
                    .map(|_| xorshift(&mut seed) as u8)
                    .collect::<Vec<u8>>()
            } else {
                let mut v = valid.clone();
                for _ in 0..1 + xorshift(&mut seed) % 8 {
                    let i = (xorshift(&mut seed) as usize) % v.len();
                    v[i] = xorshift(&mut seed) as u8;
                }
                let cut = (xorshift(&mut seed) as usize) % (v.len() + 1);
                v.truncate(cut.max(v.len() / 2));
                v
            };
            let s = &specs[round % specs.len()];
            let (m, st) = run(&bytes, s);
            assert!(st.bytes <= bytes.len() as u64);
            assert!(m.len() <= s.limits.max_matches);
        }
    }
}
