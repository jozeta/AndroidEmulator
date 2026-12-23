//! The match list: where each highlight word was found, kept in bounded
//! buckets per word and source, with a plain snippet and a jump target.
//!
//! Matched text is untrusted and may be sensitive: snippets are made plain,
//! shown redacted unless asked, held in memory only, and `Debug` output shows
//! lengths only.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use aemu_proxy::FlowId;

use super::{HighlightWord, Highlighter, MAX_MATCH_TEXT, WordHit, WordKey};
use crate::RunId;
use crate::sanitize_line;
use crate::secrets::{REDACTED, redact_secrets, redaction_ranges};

/// Entries kept per word and source; older ones are only counted.
pub const MAX_KEPT: usize = 500;
/// Characters of text kept around a match.
pub const SNIPPET_CHARS: usize = 120;
/// What "Copy matches" puts on the clipboard, at most.
pub const MAX_COPY_BYTES: usize = 1 << 20;
pub const MAX_COPY_LINES: usize = 5_000;

/// The longest time text kept with an entry.
const MAX_TIME_CHARS: usize = 32;
/// The longest name (package, process, file, trace) kept in a target.
const MAX_NAME_CHARS: usize = 256;
/// The longest path kept in a target.
const MAX_PATH_CHARS: usize = 4_096;
/// Shown where a snippet was cut.
const CUT: char = '…';

/// Where a match was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HighlightSource {
    Logcat,
    Traffic,
    Findings,
    Frida,
    AppAnalysis,
    Apps,
    Processes,
    Files,
    Shell,
    Adb,
}

impl HighlightSource {
    pub const ALL: [HighlightSource; 10] = [
        HighlightSource::Logcat,
        HighlightSource::Traffic,
        HighlightSource::Findings,
        HighlightSource::Frida,
        HighlightSource::AppAnalysis,
        HighlightSource::Apps,
        HighlightSource::Processes,
        HighlightSource::Files,
        HighlightSource::Shell,
        HighlightSource::Adb,
    ];

    pub fn label(self) -> &'static str {
        match self {
            HighlightSource::Logcat => "Logcat",
            HighlightSource::Traffic => "Traffic",
            HighlightSource::Findings => "Findings",
            HighlightSource::Frida => "Frida",
            HighlightSource::AppAnalysis => "App analysis",
            HighlightSource::Apps => "Apps",
            HighlightSource::Processes => "Processes",
            HighlightSource::Files => "Files",
            HighlightSource::Shell => "Shell",
            HighlightSource::Adb => "adb",
        }
    }
}

/// The part of a flow a match is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowPart {
    Url,
    RequestHeaders,
    ResponseHeaders,
    RequestBody,
    ResponseBody,
}

impl FlowPart {
    pub fn label(self) -> &'static str {
        match self {
            FlowPart::Url => "URL",
            FlowPart::RequestHeaders => "Request headers",
            FlowPart::ResponseHeaders => "Response headers",
            FlowPart::RequestBody => "Request body",
            FlowPart::ResponseBody => "Response body",
        }
    }
}

/// The section of an app's report a match is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportSection {
    Manifest,
    Permissions,
    Exported,
    Package,
}

/// Where Jump goes. Strings are cut to their caps when an entry is pushed.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum JumpTarget {
    LogLine {
        seq: u64,
    },
    Flow {
        epoch: u64,
        id: FlowId,
        part: FlowPart,
    },
    Finding {
        epoch: u64,
        flow: FlowId,
    },
    Process {
        pid: u32,
        name: String,
    },
    File {
        dir: String,
        name: String,
    },
    App {
        package: String,
    },
    AppReport {
        package: String,
        section: ReportSection,
    },
    FridaRun {
        run: RunId,
    },
    TraceCall {
        trace: String,
        index: usize,
    },
    Shell,
    Adb,
}

/// A snippet of matched text: plain, cut around the first match, with the
/// match's range in it. Held as it was found; [`Snippet::shown`] redacts.
#[derive(Clone, PartialEq, Eq)]
pub struct Snippet {
    text: String,
    mark: Range<usize>,
    /// Secrets found around the match when the snippet was cut, as ranges of
    /// `text` (clipped to it), so a secret cut by the window is hidden too.
    hidden: Vec<Range<usize>>,
}

/// A snippet as drawn.
#[derive(Clone, PartialEq, Eq)]
pub struct ShownSnippet {
    pub text: String,
    /// The match, `None` when it lies inside a redacted part.
    pub mark: Option<Range<usize>>,
    pub inside_secret: bool,
}

impl fmt::Debug for ShownSnippet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShownSnippet")
            .field("chars", &self.text.chars().count())
            .field("marked", &self.mark.is_some())
            .field("inside_secret", &self.inside_secret)
            .finish()
    }
}

impl Snippet {
    /// The snippet around `first` (a byte range of `text`).
    pub fn of(text: &str, first: Range<usize>) -> Snippet {
        Snippet::of_with(text, first, &text_secrets(text))
    }

    /// As [`Snippet::of`], with the secrets of `text` already found by
    /// [`text_secrets`] (sorted, from one scan), so one scan serves every
    /// match in it and a secret that starts outside the snippet's window is
    /// hidden. Private: only [`Snippet::of`] and [`MatchList::add_text`]
    /// pass the ranges, so they can't be empty or unsorted by mistake.
    fn of_with(text: &str, first: Range<usize>, secrets: &[(usize, usize)]) -> Snippet {
        let mut start = first.start.min(text.len());
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = first.end.min(text.len()).max(start);
        while !text.is_char_boundary(end) {
            end += 1;
        }
        let before = text.get(..start).unwrap_or_default();
        let matched = text.get(start..end).unwrap_or_default();
        let after = text.get(end..).unwrap_or_default();

        // Only the characters that can reach the window are made plain.
        let pre_from = before
            .char_indices()
            .rev()
            .nth(SNIPPET_CHARS - 1)
            .map_or(0, |(i, _)| i);
        let mid_to = matched
            .char_indices()
            .nth(SNIPPET_CHARS)
            .map_or(matched.len(), |(i, _)| i);
        let post_to = after
            .char_indices()
            .nth(SNIPPET_CHARS)
            .map_or(after.len(), |(i, _)| i);
        let match_cut = mid_to < matched.len();
        let pre = plain_chars(before.get(pre_from..).unwrap_or_default(), pre_from);
        let mid = plain_chars(matched.get(..mid_to).unwrap_or_default(), start);
        // After a cut match the text that follows is not next to it.
        let post = if match_cut {
            Vec::new()
        } else {
            plain_chars(after.get(..post_to).unwrap_or_default(), end)
        };

        // What is left of 120 characters goes half before, half after, and
        // what one side can't use goes to the other.
        let room = SNIPPET_CHARS.saturating_sub(mid.len());
        let mut take_before = pre.len().min(room / 2);
        let take_after = post.len().min(room - take_before);
        take_before = pre.len().min(room - take_after);
        let skipped = pre.len() - take_before;
        let cut_start = pre_from > 0 || skipped > 0;
        let cut_end = match_cut || post_to < after.len() || take_after < post.len();

        let bytes = |chars: &[PChar]| chars.iter().map(|p| p.c.len_utf8()).sum::<usize>();
        // The region the secrets are looked for in, and the window's part of it.
        let region: String = pre.iter().chain(&mid).chain(&post).map(|p| p.c).collect();
        let window_from = bytes(pre.get(..skipped).unwrap_or_default());
        let window_to =
            bytes(&pre) + bytes(&mid) + bytes(post.get(..take_after).unwrap_or_default());
        let lead = if cut_start { CUT.len_utf8() } else { 0 };

        let mut text = String::new();
        if cut_start {
            text.push(CUT);
        }
        let window: Vec<&PChar> = pre
            .get(skipped..)
            .unwrap_or_default()
            .iter()
            .chain(&mid)
            .chain(post.get(..take_after).unwrap_or_default())
            .collect();
        // The window's characters inside a secret of the whole text, as
        // ranges of the snippet.
        let mut hidden: Vec<Range<usize>> = Vec::new();
        let mut at = lead;
        for p in &window {
            let i = secrets.partition_point(|r| r.1 <= p.from);
            if secrets.get(i).is_some_and(|r| r.0 < p.to) {
                match hidden.last_mut() {
                    Some(last) if last.end == at => last.end = at + p.c.len_utf8(),
                    _ => hidden.push(at..at + p.c.len_utf8()),
                }
            }
            text.push(p.c);
            at += p.c.len_utf8();
        }
        if cut_end {
            text.push(CUT);
        }
        let mark_start = lead + bytes(&pre) - window_from;
        let mark = mark_start..mark_start + bytes(&mid);
        // Plus the secrets that only show once the text is plain.
        hidden.extend(redaction_ranges(&region).into_iter().filter_map(|(s, e)| {
            let (s, e) = (s.max(window_from), e.min(window_to));
            (s < e).then(|| s - window_from + lead..e - window_from + lead)
        }));
        hidden.sort_by_key(|h| (h.start, h.end));
        let mut merged: Vec<Range<usize>> = Vec::new();
        for h in hidden {
            match merged.last_mut() {
                Some(last) if h.start <= last.end => last.end = last.end.max(h.end),
                _ => merged.push(h),
            }
        }
        Snippet {
            text,
            mark,
            hidden: merged,
        }
    }

    /// The snippet to draw: secrets replaced by `[redacted]` unless `reveal`.
    pub fn shown(&self, reveal: bool) -> ShownSnippet {
        if reveal || self.hidden.is_empty() {
            return ShownSnippet {
                text: self.text.clone(),
                mark: Some(self.mark.clone()),
                inside_secret: false,
            };
        }
        let inside_secret = self
            .hidden
            .iter()
            .any(|h| h.start < self.mark.end && self.mark.start < h.end);
        let mut text = String::with_capacity(self.text.len());
        let mut done = 0;
        for h in &self.hidden {
            text.push_str(self.text.get(done..h.start).unwrap_or_default());
            text.push_str(REDACTED);
            done = h.end;
        }
        text.push_str(self.text.get(done..).unwrap_or_default());
        // Where a position outside every secret lands in the new text.
        let moved = |at: usize| {
            let before = self.hidden.iter().filter(|h| h.end <= at);
            let (cut, put) = before.fold((0, 0), |(cut, put), h| {
                (cut + h.end - h.start, put + REDACTED.len())
            });
            at - cut + put
        };
        ShownSnippet {
            text,
            mark: (!inside_secret).then(|| moved(self.mark.start)..moved(self.mark.end)),
            inside_secret,
        }
    }
}

impl fmt::Debug for Snippet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snippet")
            .field("chars", &self.text.chars().count())
            .finish()
    }
}

/// One match: the first one in one text for one word.
#[derive(Clone)]
pub struct MatchEntry {
    pub word: WordKey,
    pub source: HighlightSource,
    pub time: String,
    pub snippet: Snippet,
    /// Matches in the text, counted up to a cap.
    pub hits: u32,
    /// There were more than `hits`.
    pub capped: bool,
    pub target: JumpTarget,
}

impl fmt::Debug for MatchEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchEntry")
            .field("source", &self.source)
            .field("time_chars", &self.time.chars().count())
            .field("snippet", &self.snippet)
            .field("hits", &self.hits)
            .field("capped", &self.capped)
            .finish()
    }
}

/// The newest entries of one word in one source, oldest first, and how many
/// older ones fell off.
#[derive(Clone, Default)]
pub struct MatchBucket {
    pub entries: VecDeque<MatchEntry>,
    pub more: u64,
}

/// Every word's matches for one window. A clone shares the buckets; a
/// change copies only the bucket it touches (a published snapshot stays
/// cheap to take).
#[derive(Clone, Default)]
pub struct MatchList {
    buckets: HashMap<(WordKey, HighlightSource), Arc<MatchBucket>>,
    added: u64,
}

impl fmt::Debug for MatchList {
    /// Counts only: entries hold untrusted, maybe secret text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchList")
            .field("buckets", &self.buckets.len())
            .field("added", &self.added)
            .finish()
    }
}

impl MatchList {
    pub fn push(&mut self, mut e: MatchEntry) {
        e.time = cut(sanitize_line(&e.time, false), MAX_TIME_CHARS);
        e.target = e.target.bounded();
        let bucket = Arc::make_mut(self.buckets.entry((e.word, e.source)).or_default());
        if bucket.entries.len() >= MAX_KEPT {
            bucket.entries.pop_front();
            bucket.more = bucket.more.saturating_add(1);
        }
        bucket.entries.push_back(e);
        self.added = self.added.saturating_add(1);
    }

    /// One entry per word that occurs in `text`. `target` is asked only for
    /// words that hit.
    pub fn add_text(
        &mut self,
        hl: &Highlighter,
        source: HighlightSource,
        time: &str,
        text: &str,
        target: impl Fn() -> JumpTarget,
    ) {
        self.add_hits(source, time, text, &hl.word_hits(text), &[], target);
    }

    /// As [`add_text`](Self::add_text), from `hits` found in `text` already
    /// ([`Highlighter::marks_and_hits`]), leaving out the words in `except`.
    pub fn add_hits(
        &mut self,
        source: HighlightSource,
        time: &str,
        text: &str,
        hits: &[WordHit],
        except: &[WordKey],
        target: impl Fn() -> JumpTarget,
    ) {
        let mut hits = hits.iter().filter(|h| !except.contains(&h.key)).peekable();
        if hits.peek().is_none() {
            return;
        }
        // One scan for the secrets of the text serves every word's snippet.
        let secrets = text_secrets(text);
        for hit in hits {
            self.push(MatchEntry {
                word: hit.key,
                source,
                time: time.to_string(),
                snippet: Snippet::of_with(text, hit.first.clone(), &secrets),
                hits: hit.hits,
                capped: hit.capped,
                target: target(),
            });
        }
    }

    /// Pushes `other`'s entries after this list's, bucket by bucket (oldest
    /// first), and adds its fallen-off counts.
    pub(crate) fn append(&mut self, other: MatchList) {
        for (key, bucket) in other.buckets {
            let bucket = Arc::unwrap_or_clone(bucket);
            for e in bucket.entries {
                self.push(e);
            }
            if bucket.more > 0 {
                let mine = Arc::make_mut(self.buckets.entry(key).or_default());
                mine.more = mine.more.saturating_add(bucket.more);
                self.added = self.added.saturating_add(bucket.more);
            }
        }
    }

    /// Drops every entry of one source (a refreshed list replaces them).
    pub fn clear_source(&mut self, source: HighlightSource) {
        self.buckets.retain(|(_, s), _| *s != source);
    }

    /// Walks one word's entries of one source oldest first and gives each
    /// the time `time` returns (`None` keeps its own), cleaned as
    /// [`push`](Self::push) cleans it.
    pub fn retime(
        &mut self,
        word: WordKey,
        source: HighlightSource,
        mut time: impl FnMut(&MatchEntry) -> Option<String>,
    ) {
        let Some(bucket) = self.buckets.get_mut(&(word, source)) else {
            return;
        };
        for e in &mut Arc::make_mut(bucket).entries {
            if let Some(t) = time(e) {
                e.time = cut(sanitize_line(&t, false), MAX_TIME_CHARS);
            }
        }
    }

    /// Keeps only the words in `keys`.
    pub fn retain_words(&mut self, keys: &[WordKey]) {
        self.buckets.retain(|(word, _), _| keys.contains(word));
    }

    pub fn bucket(&self, word: WordKey, source: HighlightSource) -> Option<&MatchBucket> {
        self.buckets.get(&(word, source)).map(|b| &**b)
    }

    /// Entries held and fallen off, for one word over every source.
    pub fn total(&self, word: WordKey) -> u64 {
        self.buckets
            .iter()
            .filter(|((w, _), _)| *w == word)
            .fold(0u64, |sum, (_, b)| {
                sum.saturating_add(b.entries.len() as u64)
                    .saturating_add(b.more)
            })
    }

    /// Entries ever pushed (those that fell off too), for the badge.
    pub fn added(&self) -> u64 {
        self.added
    }
}

/// The matches as plain text for the clipboard: one line per entry,
/// `word<TAB>source<TAB>time<TAB>snippet`, words in list order, sources in
/// their fixed order, newest first, redacted unless `reveal`. Returns the
/// text, the lines in it, and how many matches there are (those that fell
/// off included), so the caller can say "the first N of M".
pub fn copy_text(
    lists: &[&MatchList],
    words: &[HighlightWord],
    reveal: bool,
) -> (String, usize, usize) {
    let (mut out, mut copied, mut total, mut full) = (String::new(), 0usize, 0usize, false);
    for w in words {
        let key = w.key();
        let label = sanitize_line(&w.pattern, false);
        let label = if reveal {
            label
        } else {
            redact_secrets(&label).into_owned()
        };
        for source in HighlightSource::ALL {
            for list in lists {
                let Some(bucket) = list.bucket(key, source) else {
                    continue;
                };
                let more = usize::try_from(bucket.more).unwrap_or(usize::MAX);
                total = total.saturating_add(bucket.entries.len().saturating_add(more));
                for e in bucket.entries.iter().rev() {
                    if full || copied >= MAX_COPY_LINES {
                        full = true;
                        break;
                    }
                    let line = format!(
                        "{label}\t{}\t{}\t{}\n",
                        source.label(),
                        e.time,
                        e.snippet.shown(reveal).text
                    );
                    if out.len() + line.len() > MAX_COPY_BYTES {
                        full = true;
                        break;
                    }
                    out.push_str(&line);
                    copied += 1;
                }
            }
        }
    }
    (out, copied, total)
}

/// How far past [`MAX_MATCH_TEXT`] the secrets of a text are looked for. A
/// snippet's window reaches [`SNIPPET_CHARS`] characters (4 bytes at most
/// each) past a match, which ends by the cut, and a secret crossing the cut
/// (a PEM key whose header lies before it) needs room to end past the
/// window, its closing line included: four windows' worth covers both.
const SECRET_SCAN_MARGIN: usize = 4 * SNIPPET_CHARS * 4;

/// The secrets of `text` as sorted byte ranges, found in its first
/// [`MAX_MATCH_TEXT`] bytes (the part matching reads) plus
/// [`SECRET_SCAN_MARGIN`], so a huge text costs at most one bounded scan and
/// a secret crossing the cut is hidden where a window shows it. A snippet's
/// own window is scanned again when it is cut, so a secret inside it is
/// hidden wherever it lies.
///
/// When the text goes on past the scanned range, what lies past it is never
/// shown, nor the run of token characters that reaches it ([`unknown_tail`]):
/// a secret there may need text past the scan to match (a JWT's second dot,
/// however far), so no rule can be trusted to find it.
fn text_secrets(text: &str) -> Vec<(usize, usize)> {
    let mut limit = text.len().min(MAX_MATCH_TEXT + SECRET_SCAN_MARGIN);
    while !text.is_char_boundary(limit) {
        limit -= 1;
    }
    let scanned = text.get(..limit).unwrap_or_default();
    #[cfg(test)]
    tests::record_scan(scanned.len());
    let mut ranges = redaction_ranges(scanned);
    if limit < text.len() {
        let from = unknown_tail(scanned);
        // The tail takes in every range it overlaps; the rest stay sorted.
        let start = ranges
            .iter()
            .filter(|r| r.1 > from)
            .map(|r| r.0)
            .fold(from, usize::min);
        ranges.retain(|r| r.1 <= from);
        ranges.push((start, text.len()));
    }
    ranges
}

/// Where the run of characters a secret's value can be made of (anything
/// but white space, quotes, `,`, `;` and `&`, which end every rule's value)
/// that reaches the end of `scanned` begins.
fn unknown_tail(scanned: &str) -> usize {
    scanned
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&'))
        .map_or(0, |(i, c)| i + c.len_utf8())
}

/// `text` cut to `max` characters.
fn cut(mut text: String, max: usize) -> String {
    if let Some((at, _)) = text.char_indices().nth(max) {
        text.truncate(at);
    }
    text
}

/// The plain characters of `text`: one character at most per input one
/// (control characters as pictures, invisible ones gone), by `sanitize_line`.
fn plain_chars(text: &str, base: usize) -> Vec<PChar> {
    let mut buf = [0u8; 4];
    text.char_indices()
        .filter_map(|(i, c)| {
            let plain = sanitize_line(c.encode_utf8(&mut buf), false)
                .chars()
                .next()?;
            Some(PChar {
                c: plain,
                from: base + i,
                to: base + i + c.len_utf8(),
            })
        })
        .collect()
}

/// A plain character and the bytes of the original text it came from.
struct PChar {
    c: char,
    from: usize,
    to: usize,
}

impl JumpTarget {
    /// The target with its strings cut to their caps.
    fn bounded(self) -> JumpTarget {
        match self {
            JumpTarget::Process { pid, name } => JumpTarget::Process {
                pid,
                name: cut(name, MAX_NAME_CHARS),
            },
            JumpTarget::File { dir, name } => JumpTarget::File {
                dir: cut(dir, MAX_PATH_CHARS),
                name: cut(name, MAX_NAME_CHARS),
            },
            JumpTarget::App { package } => JumpTarget::App {
                package: cut(package, MAX_NAME_CHARS),
            },
            JumpTarget::AppReport { package, section } => JumpTarget::AppReport {
                package: cut(package, MAX_NAME_CHARS),
                section,
            },
            JumpTarget::TraceCall { trace, index } => JumpTarget::TraceCall {
                trace: cut(trace, MAX_NAME_CHARS),
                index,
            },
            other => other,
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::super::{HighlightColor, PresetColor};
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Whole-text secret scans on this thread: (count, longest text).
        static SCANS: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    pub(super) fn record_scan(len: usize) {
        SCANS.with(|s| {
            let (n, longest) = s.get();
            s.set((n + 1, longest.max(len)));
        });
    }

    fn reset_scans() {
        SCANS.with(|s| s.set((0, 0)));
    }

    fn scans() -> (usize, usize) {
        SCANS.with(Cell::get)
    }

    fn word(pattern: &str) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: true,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }
    }

    fn entry(word: &HighlightWord, source: HighlightSource, n: u64) -> MatchEntry {
        let text = format!("line {n}");
        MatchEntry {
            word: word.key(),
            source,
            time: format!("12:00:{n:02}"),
            snippet: Snippet::of(&text, 0..4),
            hits: 1,
            capped: false,
            target: JumpTarget::LogLine { seq: n },
        }
    }

    #[test]
    fn bucket_keeps_newest_500_and_counts_more() {
        let w = word("line");
        let mut list = MatchList::default();
        for n in 0..(MAX_KEPT as u64 + 25) {
            list.push(entry(&w, HighlightSource::Logcat, n));
        }
        let b = list.bucket(w.key(), HighlightSource::Logcat).unwrap();
        assert_eq!(b.entries.len(), MAX_KEPT);
        assert_eq!(b.more, 25);
        assert_eq!(
            b.entries.front().unwrap().target,
            JumpTarget::LogLine { seq: 25 }
        );
        assert_eq!(
            b.entries.back().unwrap().target,
            JumpTarget::LogLine { seq: 524 }
        );
        assert_eq!(list.total(w.key()), 525);
        assert_eq!(list.added(), 525);
    }

    /// A published snapshot shares the list; the next change copies only
    /// the buckets it touches, so a device's other words cost nothing.
    #[test]
    fn clone_shares_untouched_buckets() {
        let (a, b) = (word("aaa"), word("bbb"));
        let mut list = MatchList::default();
        list.push(entry(&a, HighlightSource::Traffic, 1));
        list.push(entry(&b, HighlightSource::Traffic, 2));
        let snapshot = list.clone();
        list.push(entry(&a, HighlightSource::Traffic, 3));
        let key = |w: &HighlightWord| (w.key(), HighlightSource::Traffic);
        assert!(std::sync::Arc::ptr_eq(
            &list.buckets[&key(&b)],
            &snapshot.buckets[&key(&b)]
        ));
        assert!(!std::sync::Arc::ptr_eq(
            &list.buckets[&key(&a)],
            &snapshot.buckets[&key(&a)]
        ));
        let len = |l: &MatchList| {
            l.bucket(a.key(), HighlightSource::Traffic)
                .unwrap()
                .entries
                .len()
        };
        assert_eq!((len(&snapshot), len(&list)), (1, 2));
    }

    #[test]
    fn retain_words_drops_removed_word() {
        let (a, b) = (word("aaa"), word("bbb"));
        let mut list = MatchList::default();
        list.push(entry(&a, HighlightSource::Logcat, 1));
        list.push(entry(&b, HighlightSource::Logcat, 2));
        list.push(entry(&b, HighlightSource::Traffic, 3));
        list.retain_words(&[b.key()]);
        assert!(list.bucket(a.key(), HighlightSource::Logcat).is_none());
        assert_eq!(list.total(a.key()), 0);
        assert_eq!(list.total(b.key()), 2);
        list.retain_words(&[]);
        assert_eq!(list.total(b.key()), 0);
    }

    #[test]
    fn match_list_debug_shows_counts_only() {
        let w = word("hunter2-unique");
        let mut list = MatchList::default();
        list.push(entry(&w, HighlightSource::Logcat, 1));
        let text = format!("{list:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("buckets: 1"), "{text}");
        assert!(text.contains("added: 1"), "{text}");
    }

    #[test]
    fn clear_source_only_touches_that_source() {
        let w = word("line");
        let mut list = MatchList::default();
        list.push(entry(&w, HighlightSource::Logcat, 1));
        list.push(entry(&w, HighlightSource::Processes, 2));
        list.clear_source(HighlightSource::Processes);
        assert!(list.bucket(w.key(), HighlightSource::Processes).is_none());
        assert_eq!(
            list.bucket(w.key(), HighlightSource::Logcat)
                .unwrap()
                .entries
                .len(),
            1
        );
    }

    #[test]
    fn add_text_adds_one_entry_per_word_with_hits() {
        let words = [word("ab"), word("zz"), word("c")];
        let (hl, _) = Highlighter::compile(&words, 1);
        let mut list = MatchList::default();
        list.add_text(&hl, HighlightSource::Adb, "now", "ab ab ab c", || {
            JumpTarget::Adb
        });
        let a = list.bucket(words[0].key(), HighlightSource::Adb).unwrap();
        assert_eq!(a.entries.len(), 1);
        assert_eq!(a.entries[0].hits, 3);
        assert!(!a.entries[0].capped);
        assert_eq!(a.entries[0].time, "now");
        assert_eq!(a.entries[0].target, JumpTarget::Adb);
        assert!(list.bucket(words[1].key(), HighlightSource::Adb).is_none());
        assert_eq!(
            list.bucket(words[2].key(), HighlightSource::Adb)
                .unwrap()
                .entries[0]
                .hits,
            1
        );
        // The target is only built for words that hit.
        let calls = std::cell::Cell::new(0);
        list.add_text(&hl, HighlightSource::Adb, "t", "nothing here", || {
            calls.set(calls.get() + 1);
            JumpTarget::Adb
        });
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn snippet_centres_on_match_and_marks_it() {
        let text = format!("{}NEEDLE{}", "a".repeat(300), "b".repeat(300));
        let s = Snippet::of(&text, 300..306);
        let shown = s.shown(true);
        let mark = shown.mark.unwrap();
        assert_eq!(shown.text.get(mark.clone()), Some("NEEDLE"));
        assert!(shown.text.starts_with(CUT) && shown.text.ends_with(CUT));
        assert_eq!(shown.text.chars().count(), SNIPPET_CHARS + 2);
        let before = shown.text.get(..mark.start).unwrap().chars().count();
        let after = shown.text.get(mark.end..).unwrap().chars().count();
        assert!(before.abs_diff(after) <= 2, "{before} {after}");
        // A short text is kept whole, with no cut marks.
        let s = Snippet::of("short NEEDLE text", 6..12);
        assert_eq!(s.shown(true).text, "short NEEDLE text");
        assert_eq!(s.shown(true).mark, Some(6..12));
        // A match near the start leaves the room to the end.
        let s = Snippet::of(&text, 295..301);
        assert!(s.shown(true).text.chars().count() <= SNIPPET_CHARS + 2);
        let s = Snippet::of(&format!("NEEDLE{}", "b".repeat(300)), 0..6);
        let shown = s.shown(true);
        assert!(!shown.text.starts_with(CUT) && shown.text.ends_with(CUT));
        assert_eq!(shown.text.chars().count(), SNIPPET_CHARS + 1);
        // A match longer than the snippet is cut to it.
        let long = "x".repeat(1000);
        let s = Snippet::of(&long, 0..1000);
        let shown = s.shown(true);
        assert_eq!(shown.mark.clone().map(|m| m.start), Some(0));
        assert!(shown.text.chars().count() <= SNIPPET_CHARS + 2);
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn snippet_on_multibyte_text_never_splits_a_char() {
        let pieces = [
            "a", "é", "Σ", "😀", "\u{301}", "\u{202e}", "\n", "\u{7}", "漢",
        ];
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..400 {
            let n = (rng.next() % 600) as usize;
            let text: String = (0..n)
                .map(|_| pieces[(rng.next() % pieces.len() as u64) as usize])
                .collect();
            let a = (rng.next() % (text.len() as u64 + 3)) as usize;
            let b = (rng.next() % (text.len() as u64 + 3)) as usize;
            // Any range at all, boundaries or not, inside the text or not.
            let s = Snippet::of(&text, a.min(b)..a.max(b));
            for reveal in [true, false] {
                let shown = s.shown(reveal);
                assert!(shown.text.chars().count() <= SNIPPET_CHARS + 2);
                if let Some(m) = shown.mark {
                    assert!(shown.text.is_char_boundary(m.start));
                    assert!(shown.text.is_char_boundary(m.end));
                    assert!(m.start <= m.end);
                }
            }
        }
    }

    #[test]
    fn snippet_is_plain() {
        let text = "a\u{1b}[31mred\u{202e}x\u{200b}\ty\nz\u{7f}";
        let s = Snippet::of(text, 0..text.len());
        let shown = s.shown(true).text;
        assert!(
            shown
                .chars()
                .all(|c| !c.is_control() && !crate::is_invisible_format(c)),
            "{shown:?}"
        );
        assert!(shown.contains('\u{241b}'), "ESC as a picture: {shown:?}");
        assert!(shown.contains("redx"), "{shown:?}");
        // The mark still covers the matched text, moved with the changes.
        let s = Snippet::of(
            "\u{202e}ab\u{200b}cd",
            "\u{202e}a".len().."\u{202e}ab\u{200b}c".len(),
        );
        let shown = s.shown(true);
        assert_eq!(shown.text.get(shown.mark.unwrap()), Some("bc"));
    }

    const SECRET: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value

    #[test]
    fn shown_redacts_unless_revealed() {
        let text = format!("key {SECRET} then NEEDLE");
        let start = text.find("NEEDLE").unwrap();
        let s = Snippet::of(&text, start..start + 6);
        let hidden = s.shown(false);
        assert!(!hidden.text.contains("AKIA"), "{}", hidden.text);
        assert!(hidden.text.contains("[redacted]"));
        assert!(!hidden.inside_secret);
        assert_eq!(hidden.text.get(hidden.mark.unwrap()), Some("NEEDLE"));
        let revealed = s.shown(true);
        assert!(revealed.text.contains("AKIA"));
        assert_eq!(revealed.text.get(revealed.mark.unwrap()), Some("NEEDLE"));
    }

    #[test]
    fn secret_cut_by_the_window_is_still_hidden() {
        // The window ends in the middle of the key.
        let text = format!("NEEDLE{}{SECRET}", "b".repeat(SNIPPET_CHARS - 6 - 16));
        let s = Snippet::of(&text, 0..6);
        let shown = s.shown(false);
        assert!(!shown.text.contains("AKIA"), "{}", shown.text);
        assert!(shown.text.contains("[redacted]"), "{}", shown.text);
        assert_eq!(shown.text.get(shown.mark.unwrap()), Some("NEEDLE"));
    }

    /// The text found for `pattern`, as the list holds it, shown redacted
    /// and copied redacted.
    fn found(pattern: &str, regex: bool, text: &str) -> (ShownSnippet, String) {
        let mut w = word(pattern);
        w.regex = regex;
        let (hl, problems) = Highlighter::compile(std::slice::from_ref(&w), 1);
        assert_eq!(problems, vec![None]);
        let mut list = MatchList::default();
        list.add_text(&hl, HighlightSource::Traffic, "t", text, || {
            JumpTarget::Shell
        });
        let b = list.bucket(w.key(), HighlightSource::Traffic).unwrap();
        let shown = b.entries[0].snippet.shown(false);
        let (copied, n, _) = copy_text(&[&list], std::slice::from_ref(&w), false);
        assert_eq!(n, 1);
        (shown, copied)
    }

    #[test]
    fn pem_block_starting_before_the_window_is_hidden() {
        let body = "MIIEvQIBADANBgkq".repeat(25);
        let text = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{body}NEEDLE{body}\n-----END RSA PRIVATE KEY-----" // secret-scan:allow
        );
        let (shown, copied) = found("NEEDLE", false, &text);
        assert!(!shown.text.contains("MIIE"), "{}", shown.text);
        assert!(!copied.contains("MIIE"), "{copied}");
        assert!(shown.inside_secret);
        assert_eq!(shown.mark, None);
    }

    #[test]
    fn long_jwt_cut_on_both_sides_is_hidden() {
        let jwt = format!(
            "eyJhbGciOiJIUzI1NiJ9.eyJ{}NEEDLE{}.{}",
            "x".repeat(300),
            "y".repeat(300),
            "z".repeat(300)
        );
        let text = format!("auth {jwt} end");
        let (shown, copied) = found("NEEDLE", false, &text);
        for part in ["xxxxxxxxxx", "yyyyyyyyyy"] {
            assert!(!shown.text.contains(part), "{}", shown.text);
            assert!(!copied.contains(part), "{copied}");
        }
        assert!(shown.inside_secret);
        // And one that starts far before a match after it.
        let text = format!("{} NEEDLE", jwt.replace("NEEDLE", "yyyyyy"));
        let (shown, copied) = found("NEEDLE", false, &text);
        assert!(!shown.text.contains("zzzzzzzzzz"), "{}", shown.text);
        assert!(!copied.contains("zzzzzzzzzz"), "{copied}");
        assert!(!shown.inside_secret);
        assert_eq!(shown.text.get(shown.mark.unwrap()), Some("NEEDLE"));
    }

    #[test]
    fn opaque_token_value_starting_before_the_window_is_hidden() {
        let token = "q1w2e3r4".repeat(40);
        let text = format!("{{\"access_token\":\"{token}\",\"session\":1}}");
        let (shown, copied) = found("session", false, &text);
        assert!(!shown.text.contains("q1w2e3r4"), "{}", shown.text);
        assert!(!copied.contains("q1w2e3r4"), "{copied}");
        assert_eq!(shown.text.get(shown.mark.unwrap()), Some("session"));
    }

    #[test]
    fn match_longer_than_the_window_ending_in_a_secret_is_hidden() {
        // The key starts 5 characters before the snippet is cut.
        let text = format!("start{}{SECRET} tail", "a".repeat(110));
        let (shown, copied) = found("start\\S+", true, &text);
        assert!(!shown.text.contains("AKIA"), "{}", shown.text);
        assert!(!copied.contains("AKIA"), "{copied}");
        assert!(shown.inside_secret || shown.mark.is_some());
    }

    #[test]
    fn secrets_are_scanned_once_per_text_not_per_match() {
        let words: Vec<HighlightWord> = (0..8).map(|i| word(&format!("w{i}"))).collect();
        let (hl, _) = Highlighter::compile(&words, 1);
        let text = "w0 w1 w2 w3 w4 w5 w6 w7 ".repeat(40_000);
        let mut list = MatchList::default();
        let t = std::time::Instant::now();
        list.add_text(&hl, HighlightSource::Traffic, "t", &text, || {
            JumpTarget::Shell
        });
        assert_eq!(list.total(words[0].key()), 1);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn match_inside_secret_has_no_mark_and_says_so() {
        let text = format!("key {SECRET} end");
        let start = text.find("BCDEF").unwrap();
        let s = Snippet::of(&text, start..start + 5);
        let hidden = s.shown(false);
        assert_eq!(hidden.mark, None);
        assert!(hidden.inside_secret);
        assert!(!hidden.text.contains("BCDEF"));
        // Revealed, it is an ordinary match.
        let shown = s.shown(true);
        assert!(!shown.inside_secret);
        assert_eq!(shown.text.get(shown.mark.unwrap()), Some("BCDEF"));
        // A match that reaches into a secret counts as inside it.
        let start = text.find("AKIA").unwrap();
        let s = Snippet::of(&text, start - 2..start + 2);
        assert!(s.shown(false).inside_secret);
    }

    #[test]
    fn copy_text_caps_lines_and_bytes_and_counts() {
        let w = word("line");
        let mut list = MatchList::default();
        for n in 0..MAX_KEPT as u64 {
            list.push(entry(&w, HighlightSource::Logcat, n));
        }
        // Few entries: all copied, newest first, one tab-separated line each.
        let mut few = MatchList::default();
        few.push(entry(&w, HighlightSource::Logcat, 1));
        few.push(entry(&w, HighlightSource::Logcat, 2));
        let (text, copied, total) = copy_text(&[&few], std::slice::from_ref(&w), true);
        assert_eq!((copied, total), (2, 2));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "line\tLogcat\t12:00:02\tline 2");
        assert_eq!(lines[1], "line\tLogcat\t12:00:01\tline 1");
        // Entries that fell off count toward the total only.
        let mut flood = MatchList::default();
        for n in 0..(MAX_KEPT as u64 + 7) {
            flood.push(entry(&w, HighlightSource::Logcat, n));
        }
        let (_, copied, total) = copy_text(&[&flood], std::slice::from_ref(&w), true);
        assert_eq!((copied, total), (MAX_KEPT, MAX_KEPT + 7));
        // The byte cap: huge snippets stop at 1 MiB.
        let mut big = MatchList::default();
        let wide = "é".repeat(SNIPPET_CHARS * 10);
        let words: Vec<HighlightWord> = (0..32).map(|i| word(&format!("w{i}"))).collect();
        let snippet = Snippet::of(&wide, 0..2);
        for w in &words {
            for source in HighlightSource::ALL {
                for n in 0..MAX_KEPT as u64 {
                    let mut e = entry(w, source, n);
                    e.snippet = snippet.clone();
                    big.push(e);
                }
            }
        }
        let (text, copied, total) = copy_text(&[&big], &words, true);
        assert!(text.len() <= MAX_COPY_BYTES, "{}", text.len());
        assert!(copied <= MAX_COPY_LINES);
        assert_eq!(copied, text.lines().count());
        assert_eq!(total, 32 * 10 * MAX_KEPT);
        assert!(copied < total);
        // The line cap.
        let many: Vec<&MatchList> = vec![&list; 11];
        let (text, copied, total) = copy_text(&many, std::slice::from_ref(&w), true);
        assert_eq!(copied, MAX_COPY_LINES);
        assert_eq!(text.lines().count(), MAX_COPY_LINES);
        assert_eq!(total, 11 * MAX_KEPT);
    }

    #[test]
    fn copy_text_redacts_unless_revealed() {
        let w = word("NEEDLE");
        let text = format!("key {SECRET} then NEEDLE");
        let start = text.find("NEEDLE").unwrap();
        let mut list = MatchList::default();
        let mut e = entry(&w, HighlightSource::Logcat, 1);
        e.snippet = Snippet::of(&text, start..start + 6);
        list.push(e);
        let (hidden, ..) = copy_text(&[&list], std::slice::from_ref(&w), false);
        assert!(!hidden.contains("AKIA"), "{hidden}");
        assert!(hidden.contains("[redacted]"));
        let (shown, ..) = copy_text(&[&list], std::slice::from_ref(&w), true);
        assert!(shown.contains("AKIA"));
        // A word that is itself a secret is redacted too.
        let secret_word = word(SECRET);
        let mut list = MatchList::default();
        list.push(entry(&secret_word, HighlightSource::Logcat, 1));
        let (hidden, ..) = copy_text(&[&list], std::slice::from_ref(&secret_word), false);
        assert!(!hidden.contains("AKIA"), "{hidden}");
        assert!(hidden.starts_with("[redacted]\t"));
    }

    #[test]
    fn entry_debug_has_no_snippet_text() {
        let w = word("hunter2-unique-text");
        let mut e = entry(&w, HighlightSource::Logcat, 1);
        e.snippet = Snippet::of("xx hunter2-unique-text yy", 3..22);
        let shown = format!("{e:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        let bucket = MatchBucket {
            entries: VecDeque::from([e.clone()]),
            more: 0,
        };
        assert!(!format!("{:?}", bucket.entries).contains("hunter2"));
        assert!(!format!("{:?}", e.snippet).contains("hunter2"));
        for reveal in [true, false] {
            let shown = e.snippet.shown(reveal);
            assert!(!format!("{shown:?}").contains("hunter2"), "{shown:?}");
        }
    }

    #[test]
    fn push_bounds_time_and_target_strings() {
        let w = word("line");
        let mut list = MatchList::default();
        let mut e = entry(&w, HighlightSource::Files, 1);
        e.time = "t".repeat(100);
        e.target = JumpTarget::File {
            dir: "d".repeat(5_000),
            name: "n".repeat(300),
        };
        list.push(e);
        let got = &list
            .bucket(w.key(), HighlightSource::Files)
            .unwrap()
            .entries[0];
        assert_eq!(got.time.chars().count(), 32);
        let JumpTarget::File { dir, name } = &got.target else {
            panic!("{:?}", got.target)
        };
        assert_eq!(dir.chars().count(), 4_096);
        assert_eq!(name.chars().count(), 256);
    }

    #[test]
    fn labels_are_fixed() {
        let labels: Vec<&str> = HighlightSource::ALL.iter().map(|s| s.label()).collect();
        assert_eq!(
            labels,
            [
                "Logcat",
                "Traffic",
                "Findings",
                "Frida",
                "App analysis",
                "Apps",
                "Processes",
                "Files",
                "Shell",
                "adb"
            ]
        );
        assert_eq!(FlowPart::RequestBody.label(), "Request body");
    }

    #[test]
    fn append_keeps_order_and_counts() {
        let w = word("w");
        let mut list = MatchList::default();
        list.push(entry(&w, HighlightSource::Traffic, 1));
        let mut other = MatchList::default();
        for n in 2..=(MAX_KEPT as u64 + 3) {
            other.push(entry(&w, HighlightSource::Traffic, n));
        }
        other.push(entry(&w, HighlightSource::Logcat, 9));
        list.append(other);
        let b = list.bucket(w.key(), HighlightSource::Traffic).unwrap();
        assert_eq!(b.entries.len(), MAX_KEPT);
        assert_eq!(
            b.entries.back().unwrap().target,
            JumpTarget::LogLine {
                seq: MAX_KEPT as u64 + 3
            }
        );
        // The first one fell off here, and two had fallen off there.
        assert_eq!(b.more, 3);
        assert_eq!(list.total(w.key()), MAX_KEPT as u64 + 4);
        assert_eq!(list.added(), MAX_KEPT as u64 + 4);
    }

    #[test]
    fn snippet_of_scans_at_most_max_match_text() {
        // 3 MiB of text, the match and a secret before it in the first MiB.
        let mut text = format!("key {SECRET} then NEEDLE ");
        let start = text.find("NEEDLE").unwrap();
        text.push_str(&"b".repeat(3 * MAX_MATCH_TEXT));
        text.push_str(SECRET);
        reset_scans();
        let s = Snippet::of(&text, start..start + 6);
        let (count, longest) = scans();
        assert_eq!(count, 1, "one whole-text scan");
        assert!(longest <= MAX_MATCH_TEXT + SECRET_SCAN_MARGIN, "{longest}");
        let shown = s.shown(false);
        assert!(!shown.text.contains("AKIA"), "{}", shown.text);
        assert_eq!(shown.text.get(shown.mark.unwrap()), Some("NEEDLE"));
    }

    #[test]
    fn a_private_key_across_the_scan_cut_shows_none_of_its_text() {
        // Final review A M4: a PEM key's header lies far before the match
        // (outside the snippet's own scan), the match sits just before the
        // 1 MiB cut, and the key goes on past it: the characters after the
        // cut that reach the window must be hidden too.
        let header = "-----BEGIN PRIVATE KEY-----\n"; // secret-scan:allow
        let mut text = "a ".repeat((MAX_MATCH_TEXT - 600) / 2);
        text.push_str(header);
        while text.len() < MAX_MATCH_TEXT - 20 {
            text.push('b');
        }
        let start = text.len();
        text.push_str("NEEDLE");
        while text.len() < MAX_MATCH_TEXT {
            text.push('c');
        }
        text.push_str(&"Q".repeat(400));
        text.push_str("\n-----END PRIVATE KEY-----\n");
        let s = Snippet::of(&text, start..start + 6);
        let shown = s.shown(false);
        let rest = shown.text.replace(REDACTED, "");
        assert!(!rest.contains(['b', 'c', 'Q']), "{}", shown.text);
        assert!(shown.inside_secret);
    }

    /// A JWT whose second dot lies past the scanned range: no rule can
    /// match it there, at any length.
    fn long_jwt(payload: usize) -> String {
        format!("eyJhbGciOiJIUzI1NiJ9.eyJ{}.c2ln", "P".repeat(payload))
    }

    #[test]
    fn a_long_jwt_across_the_scan_cut_shows_none_of_its_text() {
        // Re-review: the match sits right before the token, near the cut.
        let mut text = "a ".repeat((MAX_MATCH_TEXT - 100) / 2);
        let start = text.len();
        text.push_str("NEEDLE ");
        text.push_str(&long_jwt(8_000));
        let s = Snippet::of(&text, start..start + 6);
        let rest = s.shown(false).text.replace(REDACTED, "");
        assert!(!rest.contains("eyJ") && !rest.contains('P'), "{rest}");
        assert_eq!(
            s.shown(false).text.get(s.shown(false).mark.unwrap()),
            Some("NEEDLE")
        );
        // The match inside the token, which began long before the cut.
        let mut text = "a ".repeat((MAX_MATCH_TEXT - 3_000) / 2);
        text.push_str(&long_jwt(1 << 16));
        let start = MAX_MATCH_TEXT - 50;
        let s = Snippet::of(&text, start..start + 4);
        let rest = s.shown(false).text.replace(REDACTED, "");
        assert!(!rest.contains('P'), "{rest}");
    }

    #[test]
    fn plain_text_across_the_scan_cut_still_shows() {
        // Not every text that goes on past the cut is hidden: minified
        // JSON breaks into short runs at its quotes and commas.
        let mut text = String::new();
        while text.len() < MAX_MATCH_TEXT - 40 {
            text.push_str("{\"k\":\"v\"},");
        }
        let start = text.len();
        text.push_str("\"NEEDLE\":\"visible\",");
        while text.len() < 2 * MAX_MATCH_TEXT {
            text.push_str("{\"k\":\"v\"},");
        }
        let s = Snippet::of(&text, start + 1..start + 7);
        let shown = s.shown(false);
        assert!(!shown.text.contains(REDACTED), "{}", shown.text);
        assert!(shown.text.contains("visible"), "{}", shown.text);
    }

    #[test]
    fn add_hits_lists_as_add_text_does_with_one_scan_leaving_out_except() {
        let text = format!("{SECRET}{} alpha {} beta", "c".repeat(200), "d".repeat(300));
        let (hl, _) = Highlighter::compile(&[word("alpha"), word("beta")], 1);
        let mut by_text = MatchList::default();
        by_text.add_text(&hl, HighlightSource::Adb, "t", &text, || JumpTarget::Adb);
        let (_, hits) = hl.marks_and_hits(&text);
        let mut by_hits = MatchList::default();
        reset_scans();
        by_hits.add_hits(HighlightSource::Adb, "t", &text, &hits, &[], || {
            JumpTarget::Adb
        });
        assert_eq!(scans().0, 1, "one scan for every word");
        for w in ["alpha", "beta"] {
            let a = &by_text
                .bucket(word(w).key(), HighlightSource::Adb)
                .unwrap()
                .entries[0];
            let b = &by_hits
                .bucket(word(w).key(), HighlightSource::Adb)
                .unwrap()
                .entries[0];
            assert_eq!(
                (&a.snippet, a.hits, a.capped, &a.time),
                (&b.snippet, b.hits, b.capped, &b.time),
                "{w}"
            );
        }
        let mut some = MatchList::default();
        reset_scans();
        some.add_hits(
            HighlightSource::Adb,
            "t",
            &text,
            &hits,
            &[word("alpha").key(), word("beta").key()],
            || JumpTarget::Adb,
        );
        assert_eq!(scans().0, 0, "nothing to list: no scan");
        assert_eq!(some.added(), 0);
        some.add_hits(
            HighlightSource::Adb,
            "t",
            &text,
            &hits,
            &[word("alpha").key()],
            || JumpTarget::Adb,
        );
        assert!(
            some.bucket(word("alpha").key(), HighlightSource::Adb)
                .is_none()
        );
        assert!(
            some.bucket(word("beta").key(), HighlightSource::Adb)
                .is_some()
        );
    }

    #[test]
    fn retime_walks_a_bucket_oldest_first_and_cleans_times() {
        let w = word("line");
        let mut list = MatchList::default();
        for n in 0..3 {
            list.push(entry(&w, HighlightSource::Shell, n));
        }
        let mut seen = Vec::new();
        list.retime(w.key(), HighlightSource::Shell, |e| {
            seen.push(e.time.clone());
            (e.time != "12:00:01").then(|| format!("new\u{7}{}", "9".repeat(200)))
        });
        assert_eq!(seen, ["12:00:00", "12:00:01", "12:00:02"]);
        let b = list.bucket(w.key(), HighlightSource::Shell).unwrap();
        let clean = cut(
            sanitize_line(&format!("new\u{7}{}", "9".repeat(200)), false),
            MAX_TIME_CHARS,
        );
        let times: Vec<&str> = b.entries.iter().map(|e| e.time.as_str()).collect();
        assert_eq!(times, [clean.as_str(), "12:00:01", clean.as_str()]);
        // Another word or source: nothing happens.
        list.retime(word("other").key(), HighlightSource::Shell, |_| {
            panic!("no entries")
        });
        list.retime(w.key(), HighlightSource::Adb, |_| panic!("no entries"));
    }

    #[test]
    fn add_text_snippets_are_snippet_of_with_one_scan() {
        // A secret that starts outside each snippet's window is hidden in both.
        let text = format!("{SECRET}{} alpha {} beta", "c".repeat(200), "d".repeat(300));
        let (hl, _) = Highlighter::compile(&[word("alpha"), word("beta")], 1);
        let mut list = MatchList::default();
        reset_scans();
        list.add_text(&hl, HighlightSource::Traffic, "12:00:00", &text, || {
            JumpTarget::Shell
        });
        assert_eq!(scans().0, 1, "one scan for every word");
        for w in ["alpha", "beta"] {
            let got = &list
                .bucket(word(w).key(), HighlightSource::Traffic)
                .unwrap()
                .entries[0];
            let at = text.find(&format!(" {w}")).unwrap() + 1;
            assert_eq!(got.snippet, Snippet::of(&text, at..at + w.len()), "{w}");
        }
    }
}
