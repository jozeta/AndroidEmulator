//! The bounded matcher: one `RegexSet` per case mode says which words occur
//! in a text, then each word's own `Regex` finds the ranges. The `regex`
//! crate runs in linear time; the size limits bound memory and compile time.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt;
use std::ops::Range;
use std::time::{Duration, Instant};

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use super::{HighlightColor, HighlightWord, MAX_WORDS, WordKey, shape_problem};

/// Texts longer than this are matched only in their first 1 MiB.
pub const MAX_MATCH_TEXT: usize = 1 << 20;
/// At most this many ranges are kept per word and text.
pub const MAX_MARKS_PER_WORD: usize = 256;

const WORD_LIMIT: usize = 1 << 20;
const SET_LIMIT: usize = 8 << 20;

const EMPTY_MATCH: &str = "This regex matches empty text, so it would mark everything";
const TOO_COMPLEX: &str = "This regex is too complex";
const DUPLICATE: &str = "Already in the list";

/// One match: a byte range on character boundaries, and the word's index in
/// the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub range: Range<usize>,
    pub word: u16,
}

/// What one word did in one text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WordHit {
    pub word: u16,
    pub key: WordKey,
    /// The first match.
    pub first: Range<usize>,
    /// Matches counted up to [`MAX_MARKS_PER_WORD`].
    pub hits: u32,
    /// There were more than `hits`.
    pub capped: bool,
}

struct Slot {
    regex: Regex,
    color: HighlightColor,
    key: WordKey,
}

/// Words that share a case mode, because a `RegexSet` has one setting for
/// all its patterns. `set` is `None` when it failed to build: every word of
/// the group is then tried one by one.
struct Group {
    set: Option<RegexSet>,
    words: Vec<u16>,
}

pub struct Highlighter {
    generation: u64,
    slots: Vec<Option<Slot>>,
    groups: Vec<Group>,
}

impl fmt::Debug for Highlighter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Highlighter")
            .field("generation", &self.generation)
            .field("words", &self.slots.iter().flatten().count())
            .finish()
    }
}

fn syntax_problem(e: &regex::Error) -> String {
    match e {
        regex::Error::CompiledTooBig(_) => TOO_COMPLEX.to_string(),
        regex::Error::Syntax(msg) => {
            let last = msg
                .lines()
                .rev()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("invalid pattern");
            let last = last.strip_prefix("error: ").unwrap_or(last);
            format!("This regex isn't valid: {last}")
        }
        _ => "This regex isn't valid: invalid pattern".to_string(),
    }
}

/// The source the word's regex is built from: plain text is escaped.
fn source(w: &HighlightWord) -> Cow<'_, str> {
    if w.regex {
        Cow::Borrowed(w.pattern.as_str())
    } else {
        Cow::Owned(regex::escape(&w.pattern))
    }
}

/// Compiles one word with its own limits. Refuses a pattern that matches
/// empty text.
pub(super) fn build_word(w: &HighlightWord) -> Result<Regex, String> {
    let re = RegexBuilder::new(&source(w))
        .case_insensitive(!w.match_case)
        .size_limit(WORD_LIMIT)
        .dfa_size_limit(WORD_LIMIT)
        .build()
        .map_err(|e| syntax_problem(&e))?;
    if re.is_match("") {
        return Err(EMPTY_MATCH.to_string());
    }
    Ok(re)
}

/// The text cut to [`MAX_MATCH_TEXT`] at a character boundary.
fn bounded(text: &str) -> &str {
    if text.len() <= MAX_MATCH_TEXT {
        return text;
    }
    let mut end = MAX_MATCH_TEXT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or("")
}

/// Matches examined per word and text, empty ones included. Zero-width
/// matches are skipped, but a pattern like `[^\n]*x|\b` can make each one
/// scan the rest of the text, so they must count toward a limit too.
const MAX_STEPS: usize = 4 * MAX_MARKS_PER_WORD;
/// Wall-clock budget for one word on one text, as a last guard.
const SCAN_BUDGET: Duration = Duration::from_millis(150);

/// The non-empty matches of one word, at most [`MAX_MARKS_PER_WORD`], and
/// whether the scan stopped at a limit (more matches, the step limit or the
/// time budget).
fn scan(regex: &Regex, text: &str) -> (Vec<Range<usize>>, bool) {
    let deadline = Instant::now() + SCAN_BUDGET;
    let mut found = Vec::new();
    let mut matches = regex.find_iter(text);
    for _ in 0..MAX_STEPS {
        let Some(m) = matches.next() else {
            return (found, false);
        };
        if !m.is_empty() {
            if found.len() == MAX_MARKS_PER_WORD {
                return (found, true);
            }
            found.push(m.range());
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    (found, true)
}

impl Highlighter {
    pub fn empty() -> Highlighter {
        Highlighter {
            generation: 0,
            slots: Vec::new(),
            groups: Vec::new(),
        }
    }

    /// Compiles the words that are on, valid and not repeated. The problems
    /// are by index; a word that is off has none unless it is invalid.
    pub fn compile(words: &[HighlightWord], generation: u64) -> (Highlighter, Vec<Option<String>>) {
        Self::compile_with_set_limit(words, generation, SET_LIMIT)
    }

    /// [`Highlighter::compile`] with the size limit of each word set given,
    /// so a test can force the word-by-word fallback. The sets are built per
    /// case mode, so the total set budget is twice the limit.
    fn compile_with_set_limit(
        words: &[HighlightWord],
        generation: u64,
        set_limit: usize,
    ) -> (Highlighter, Vec<Option<String>>) {
        let mut problems = Vec::with_capacity(words.len());
        let mut slots: Vec<Option<Slot>> = Vec::with_capacity(words.len());
        // Exact identity, not the hash, so a collision is never a duplicate.
        let mut seen: Vec<(bool, bool, &str)> = Vec::new();
        for (i, w) in words.iter().enumerate() {
            let identity = (w.regex, w.match_case, w.pattern.as_str());
            let built = if i >= MAX_WORDS {
                Err(format!("At most {MAX_WORDS} words"))
            } else if let Some(p) = shape_problem(w) {
                Err(p)
            } else if seen.contains(&identity) {
                Err(DUPLICATE.to_string())
            } else {
                build_word(w)
            };
            let (problem, slot) = match built {
                Err(p) => (Some(p), None),
                Ok(regex) => {
                    seen.push(identity);
                    let slot = (w.on && u16::try_from(i).is_ok()).then(|| Slot {
                        regex,
                        color: w.color,
                        key: w.key(),
                    });
                    (None, slot)
                }
            };
            problems.push(problem);
            slots.push(slot);
        }
        let groups = [false, true]
            .into_iter()
            .filter_map(|match_case| {
                let members: Vec<(u16, &HighlightWord)> = words
                    .iter()
                    .enumerate()
                    .filter(|(i, w)| {
                        w.match_case == match_case && slots.get(*i).is_some_and(Option::is_some)
                    })
                    .filter_map(|(i, w)| Some((u16::try_from(i).ok()?, w)))
                    .collect();
                if members.is_empty() {
                    return None;
                }
                let sources: Vec<Cow<'_, str>> = members.iter().map(|(_, w)| source(w)).collect();
                let set = RegexSetBuilder::new(sources.iter().map(AsRef::as_ref))
                    .case_insensitive(!match_case)
                    .size_limit(set_limit)
                    .dfa_size_limit(set_limit)
                    .build()
                    .ok();
                Some(Group {
                    set,
                    words: members.iter().map(|(i, _)| *i).collect(),
                })
            })
            .collect();
        (
            Highlighter {
                generation,
                slots,
                groups,
            },
            problems,
        )
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn color(&self, word: u16) -> Option<HighlightColor> {
        self.slot(word).map(|s| s.color)
    }

    pub fn key(&self, word: u16) -> Option<WordKey> {
        self.slot(word).map(|s| s.key)
    }

    /// Whether `other` matches exactly the same words (the same keys among
    /// the words in use), whatever their colours, order and generation: its
    /// matches are then this one's.
    pub fn same_words(&self, other: &Highlighter) -> bool {
        self.word_keys() == other.word_keys()
    }

    /// The keys of the words in use, in list order.
    pub fn keys(&self) -> Vec<WordKey> {
        self.slots.iter().flatten().map(|s| s.key).collect()
    }

    fn word_keys(&self) -> Vec<WordKey> {
        let mut keys: Vec<WordKey> = self.slots.iter().flatten().map(|s| s.key).collect();
        keys.sort_unstable();
        keys
    }

    fn slot(&self, word: u16) -> Option<&Slot> {
        self.slots.get(usize::from(word))?.as_ref()
    }

    #[cfg(test)]
    fn set_fallback(&self) -> bool {
        self.groups.iter().any(|g| g.set.is_none())
    }

    /// The words that occur in `text`, in list order.
    fn candidates(&self, text: &str) -> Vec<u16> {
        let mut found: Vec<u16> = Vec::new();
        for g in &self.groups {
            match &g.set {
                Some(set) => {
                    found.extend(
                        set.matches(text)
                            .iter()
                            .filter_map(|i| g.words.get(i).copied()),
                    );
                }
                None => found.extend(g.words.iter().copied()),
            }
        }
        found.sort_unstable();
        found
    }

    /// Every match, sorted by start then word, at most 256 per word.
    /// Zero-width matches are left out.
    pub fn marks(&self, text: &str) -> Vec<Mark> {
        self.marks_and_hits(text).0
    }

    /// One entry per word that occurs in `text`, in list order.
    pub fn word_hits(&self, text: &str) -> Vec<WordHit> {
        self.marks_and_hits(text).1
    }

    /// [`marks`](Self::marks) and [`word_hits`](Self::word_hits) from one
    /// scan of each word, for a text that is both painted and listed.
    pub fn marks_and_hits(&self, text: &str) -> (Vec<Mark>, Vec<WordHit>) {
        let text = bounded(text);
        if self.is_empty() || text.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let mut marks = Vec::new();
        let mut hits = Vec::new();
        for word in self.candidates(text) {
            let Some(slot) = self.slot(word) else {
                continue;
            };
            let (found, capped) = scan(&slot.regex, text);
            let Some(first) = found.first() else { continue };
            hits.push(WordHit {
                word,
                key: slot.key,
                first: first.clone(),
                hits: u32::try_from(found.len()).unwrap_or(u32::MAX),
                capped,
            });
            marks.extend(found.into_iter().map(|range| Mark { range, word }));
        }
        marks.sort_by_key(|m| (m.range.start, m.word));
        (marks, hits)
    }
}

/// Splits `0..len` into runs, each with the word that paints it (the lowest
/// index wins where marks overlap) or `None`. Runs do not overlap or leave
/// gaps; neighbours with the same word are joined.
pub fn paint_runs(len: usize, marks: &[Mark]) -> Vec<(Range<usize>, Option<u16>)> {
    let mut sorted: Vec<(usize, usize, u16)> = marks
        .iter()
        .map(|m| (m.range.start, m.range.end.min(len), m.word))
        .filter(|(s, e, _)| s < e)
        .collect();
    sorted.sort_unstable();
    let mut points: Vec<usize> = vec![0, len];
    for (s, e, _) in &sorted {
        points.push(*s);
        points.push(*e);
    }
    points.sort_unstable();
    points.dedup();

    let mut runs: Vec<(Range<usize>, Option<u16>)> = Vec::new();
    let mut active: BinaryHeap<Reverse<(u16, usize)>> = BinaryHeap::new();
    let mut next = 0;
    for pair in points.windows(2) {
        let (Some(&start), Some(&end)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        while let Some(&(s, e, w)) = sorted.get(next) {
            if s > start {
                break;
            }
            active.push(Reverse((w, e)));
            next += 1;
        }
        while let Some(&Reverse((_, e))) = active.peek() {
            if e > start {
                break;
            }
            active.pop();
        }
        let word = active.peek().map(|Reverse((w, _))| *w);
        match runs.last_mut() {
            Some((r, w)) if *w == word => r.end = end,
            _ => runs.push((start..end, word)),
        }
    }
    runs
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::super::{PresetColor, word_problem};
    use super::MAX_WORDS;
    use super::*;
    use std::time::Instant;

    fn word(pattern: &str, regex: bool, match_case: bool) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex,
            match_case,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }
    }

    fn one(pattern: &str, regex: bool, match_case: bool) -> Highlighter {
        let (h, problems) = Highlighter::compile(&[word(pattern, regex, match_case)], 1);
        assert_eq!(problems, vec![None], "{pattern}");
        h
    }

    fn ranges(h: &Highlighter, text: &str) -> Vec<Range<usize>> {
        h.marks(text).into_iter().map(|m| m.range).collect()
    }

    const EMPTY_TEXT: &str = "This regex matches empty text, so it would mark everything";

    #[test]
    fn keys_are_the_words_in_use_in_list_order() {
        let off = HighlightWord {
            on: false,
            ..word("off", false, false)
        };
        let words = [word("b", false, false), off, word("a", false, false)];
        let (h, _) = Highlighter::compile(&words, 1);
        assert_eq!(h.keys(), vec![words[0].key(), words[2].key()]);
        assert!(Highlighter::empty().keys().is_empty());
    }

    #[test]
    fn same_words_ignores_colour_order_and_generation() {
        let a = word("alpha", false, false);
        let b = word("beta", true, true);
        let (first, _) = Highlighter::compile(&[a.clone(), b.clone()], 1);
        let mut red = a.clone();
        red.color = HighlightColor::Preset(PresetColor::Red);
        let (recoloured, _) = Highlighter::compile(&[b.clone(), red], 2);
        assert!(first.same_words(&recoloured));
        // A word switched off, or one that is invalid, is not matched.
        let mut off = b.clone();
        off.on = false;
        let (fewer, _) = Highlighter::compile(&[a.clone(), off], 3);
        assert!(!first.same_words(&fewer));
        let (invalid, _) = Highlighter::compile(&[a.clone(), b.clone(), word("(", true, false)], 4);
        assert!(first.same_words(&invalid));
        // Case is part of a word.
        let (cased, _) = Highlighter::compile(&[word("alpha", false, true), b], 5);
        assert!(!first.same_words(&cased));
        assert!(Highlighter::empty().same_words(&Highlighter::empty()));
    }

    #[test]
    fn plain_text_is_escaped() {
        let h = one("a.b", false, true);
        assert_eq!(ranges(&h, "a.b axb"), vec![0..3]);
    }

    #[test]
    fn case_insensitive_folds_unicode_simple() {
        assert_eq!(ranges(&one("äpfel", false, false), "ÄPFEL"), vec![0..6]);
        let h = one("Σ", false, false);
        assert_eq!(ranges(&h, "σ ς").len(), 2);
        // Match case on: no folding.
        assert!(ranges(&one("äpfel", false, true), "ÄPFEL").is_empty());
    }

    #[test]
    fn sharp_s_does_not_match_ss() {
        assert!(ranges(&one("straße", false, false), "STRASSE strasse").is_empty());
    }

    #[test]
    fn ranges_are_char_boundaries() {
        let text = "a😀e\u{301}b😀 ß e\u{301}e\u{301}";
        for pat in ["e", "😀", "\u{301}", "b.", "[^a]"] {
            let h = one(pat, true, false);
            for m in h.marks(text) {
                assert!(text.is_char_boundary(m.range.start), "{pat}");
                assert!(text.is_char_boundary(m.range.end), "{pat}");
            }
        }
    }

    #[test]
    fn empty_matching_pattern_is_refused() {
        for pat in ["a*", "^", "x|", "(?:)"] {
            let (h, problems) = Highlighter::compile(&[word(pat, true, false)], 1);
            assert_eq!(problems, vec![Some(EMPTY_TEXT.to_string())], "{pat}");
            assert!(h.is_empty(), "{pat}");
        }
    }

    #[test]
    fn zero_width_matches_are_skipped() {
        // The regex crate has no look-around, so `(?=a)` is a plain
        // syntax error there; it must not loop or mark either.
        let h = one(r"\b", true, false);
        assert!(h.marks("abc def").is_empty());
        assert!(h.word_hits("abc def").is_empty());
        let (h, problems) = Highlighter::compile(&[word("(?=a)", true, false)], 1);
        assert!(
            problems[0]
                .as_deref()
                .unwrap()
                .starts_with("This regex isn't valid: ")
        );
        assert!(h.marks("abc").is_empty());
    }

    #[test]
    fn invalid_regex_message_is_one_line() {
        for pat in ["(", "a{2,1}", "[z-a]", r"\p{Nope}"] {
            let p = word_problem(&word(pat, true, false)).unwrap();
            assert!(p.starts_with("This regex isn't valid: "), "{p}");
            assert!(!p.contains('\n'), "{p}");
        }
    }

    #[test]
    fn huge_repetition_is_too_complex() {
        assert_eq!(
            word_problem(&word("a{1000}{1000}", true, false)).as_deref(),
            Some("This regex is too complex")
        );
    }

    #[test]
    fn set_too_big_falls_back_to_per_word() {
        // Each word stays under the 1 MiB limit; together they pass 8 MiB.
        let words: Vec<HighlightWord> = (0..32)
            .map(|i| word(&format!("[a-z]{{{}}}", 2_000 + i), true, false))
            .collect();
        let (h, problems) = Highlighter::compile(&words, 1);
        assert!(problems.iter().all(Option::is_none), "{problems:?}");
        assert!(h.set_fallback(), "the set should have failed to build");
        let text = "a".repeat(2_100);
        let words_marked: std::collections::BTreeSet<u16> =
            h.marks(&text).into_iter().map(|m| m.word).collect();
        assert_eq!(words_marked.len(), 32);
    }

    #[test]
    fn dot_star_on_one_mib_is_one_mark_and_fast() {
        // `.*` itself matches empty text and is refused, so `.+` stands in.
        let h = one(".+", true, false);
        let text = "a".repeat(MAX_MATCH_TEXT);
        let start = Instant::now();
        let marks = h.marks(&text);
        assert!(start.elapsed().as_secs_f64() < 1.0, "{:?}", start.elapsed());
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].range, 0..MAX_MATCH_TEXT);
    }

    #[test]
    fn text_past_1_mib_is_not_matched() {
        let h = one("needle", false, false);
        let text = format!("{}needle", "a".repeat(MAX_MATCH_TEXT));
        assert!(h.marks(&text).is_empty());
        let inside = format!("needle{}", "a".repeat(MAX_MATCH_TEXT));
        assert_eq!(ranges(&h, &inside), vec![0..6]);
        // The cut falls inside a multi-byte character.
        let cut = format!("{}{}", "a".repeat(MAX_MATCH_TEXT - 1), "é needle");
        assert!(h.marks(&cut).is_empty());
        let h = one("é", false, false);
        assert!(h.marks(&cut).is_empty());
    }

    #[test]
    fn zero_width_floods_are_bounded() {
        // Accepted (no match on empty text), but each empty match from `\b`
        // keeps the first branch alive to the end of the text.
        let text = "a ".repeat(MAX_MATCH_TEXT / 2);
        for pat in [r"[^\n]*x|\b", r"(?s).*x|\b", r"\b|(?s).*z", r"(?m:^.*q|\b)"] {
            let h = one(pat, true, false);
            let start = Instant::now();
            let marks = h.marks(&text);
            let hits = h.word_hits(&text);
            let took = start.elapsed().as_secs_f64();
            assert!(took < 5.0, "{pat}: {took}s");
            assert!(marks.len() <= MAX_MARKS_PER_WORD, "{pat}");
            assert!(
                hits.iter().all(|w| w.hits as usize <= MAX_MARKS_PER_WORD),
                "{pat}"
            );
        }
    }

    #[test]
    fn marks_and_hits_are_marks_and_word_hits_from_one_scan() {
        let h = one("q", false, false);
        let exact = "q ".repeat(MAX_MARKS_PER_WORD);
        let more = "q ".repeat(MAX_MARKS_PER_WORD + 1);
        for text in [exact.as_str(), more.as_str(), "xqx", "none", ""] {
            let (marks, hits) = h.marks_and_hits(text);
            assert_eq!(marks, h.marks(text), "{text}");
            assert_eq!(hits, h.word_hits(text), "{text}");
        }
        let (_, hits) = h.marks_and_hits(&exact);
        assert!(!hits[0].capped);
        let (_, hits) = h.marks_and_hits(&more);
        assert!(hits[0].capped);
    }

    #[test]
    fn marks_capped_per_word() {
        let h = one("e", false, false);
        let text = "e".repeat(10_000);
        assert_eq!(h.marks(&text).len(), MAX_MARKS_PER_WORD);
        let hits = h.word_hits(&text);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].capped);
        assert_eq!(hits[0].hits as usize, MAX_MARKS_PER_WORD);
        assert_eq!(hits[0].first, 0..1);
        let few = h.word_hits("xex");
        assert!(!few[0].capped);
        assert_eq!(few[0].hits, 1);
        assert_eq!(few[0].first, 1..2);
    }

    #[test]
    fn off_invalid_and_duplicate_words_are_skipped() {
        let mut off = word("off", false, false);
        off.on = false;
        let mut other_colour = word("dup", false, false);
        other_colour.color = HighlightColor::Custom([9, 9, 9]);
        let words = vec![
            word("dup", false, false),
            off,
            word("(", true, false),
            other_colour,
            word("ok", false, false),
        ];
        let (h, problems) = Highlighter::compile(&words, 7);
        assert_eq!(h.generation(), 7);
        assert_eq!(problems[0], None);
        assert_eq!(problems[1], None);
        assert!(
            problems[2]
                .as_deref()
                .unwrap()
                .starts_with("This regex isn't valid")
        );
        assert_eq!(problems[3].as_deref(), Some("Already in the list"));
        assert_eq!(problems[4], None);
        let marks = h.marks("dup off ( ok");
        let got: Vec<(u16, Range<usize>)> = marks.into_iter().map(|m| (m.word, m.range)).collect();
        assert_eq!(got, vec![(0, 0..3), (4, 10..12)]);
        assert_eq!(h.key(0), Some(words[0].key()));
        assert_eq!(h.key(1), None);
        assert_eq!(h.key(3), None);
        assert_eq!(
            h.color(0),
            Some(HighlightColor::Preset(PresetColor::Yellow))
        );
        assert_eq!(h.color(9), None);
        assert!(Highlighter::empty().is_empty());
        assert!(Highlighter::empty().marks("x").is_empty());
    }

    #[test]
    fn marks_are_sorted_by_start_then_word() {
        let (h, _) = Highlighter::compile(&[word("bc", false, false), word("b", false, false)], 1);
        let got: Vec<(usize, u16)> = h
            .marks("abc")
            .into_iter()
            .map(|m| (m.range.start, m.word))
            .collect();
        assert_eq!(got, vec![(1, 0), (1, 1)]);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let (h, _) = Highlighter::compile(&[word("secret-unique-text", false, false)], 3);
        let shown = format!("{h:?}");
        assert!(!shown.contains("unique"), "{shown}");
    }

    fn mark(range: Range<usize>, word: u16) -> Mark {
        Mark { range, word }
    }

    #[test]
    fn paint_runs_first_word_wins_on_overlap() {
        let runs = paint_runs(3, &[mark(0..2, 1), mark(1..3, 0)]);
        assert_eq!(runs, vec![(0..1, Some(1)), (1..3, Some(0))]);
    }

    #[test]
    fn paint_runs_cover_the_text_without_gaps() {
        assert_eq!(paint_runs(0, &[]), vec![]);
        assert_eq!(paint_runs(4, &[]), vec![(0..4, None)]);
        let runs = paint_runs(
            10,
            &[mark(2..4, 0), mark(6..8, 1), mark(7..99, 2), mark(5..5, 0)],
        );
        assert_eq!(
            runs,
            vec![
                (0..2, None),
                (2..4, Some(0)),
                (4..6, None),
                (6..8, Some(1)),
                (8..10, Some(2)),
            ]
        );
        let mut at = 0;
        for (r, _) in &runs {
            assert_eq!(r.start, at);
            assert!(r.end > r.start);
            at = r.end;
        }
        assert_eq!(at, 10);
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[(self.next() % items.len() as u64) as usize]
        }
    }

    const PIECES: &[&str] = &[
        "a", "b", "é", "Σ", "ß", "😀", "\u{301}", ".", "*", "+", "?", "|", "(", ")", "[", "]", "^",
        "$", "\\", "\\b", "\\w", "\\d", "{2}", "{1000}", "{3,", "}", "(?i)", "(?s)", "(?-u:",
        "(?:", "(?P<n>", "\\p{L}", "[a-z]", "-", "x",
    ];
    const INPUT_PIECES: &[&str] = &[
        "a", "b", "é", "Σ", "ς", "ß", "😀", "\u{301}", " ", "\n", "\r", "\u{0}", "\u{7}",
        "\u{202e}", "abc", "xx", "123", "e\u{301}",
    ];

    fn random_text(rng: &mut Rng, pieces: usize) -> String {
        (0..pieces).map(|_| rng.pick(INPUT_PIECES)).collect()
    }

    #[test]
    fn random_patterns_never_panic() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let inputs: Vec<String> = (0..20).map(|i| random_text(&mut rng, i * 3)).collect();
        for _ in 0..5_000 {
            let n = 1 + rng.next() % 8;
            let pattern: String = (0..n).map(|_| rng.pick(PIECES)).collect();
            let w = word(
                &pattern,
                rng.next().is_multiple_of(2),
                rng.next().is_multiple_of(2),
            );
            let _ = word_problem(&w);
            let (h, _) = Highlighter::compile(std::slice::from_ref(&w), 1);
            for text in &inputs {
                let _ = h.marks(text);
                let _ = h.word_hits(text);
            }
        }
    }

    #[test]
    fn random_inputs_marks_are_valid() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        let words = vec![
            word("e", false, false),
            word("é", false, false),
            word(r"\w+", true, false),
            word(r"\b", true, false),
            word("[^a]{2,3}", true, true),
            word("😀|ß", true, false),
            word(".+", true, false),
            word("(?s).+", true, true),
            word(r"[^\n]*x|\b", true, false),
        ];
        let (h, problems) = Highlighter::compile(&words, 1);
        assert!(problems.iter().all(Option::is_none), "{problems:?}");
        for _ in 0..2_000 {
            let n = (rng.next() % 40) as usize;
            let text = random_text(&mut rng, n);
            check_marks(&h, &text);
        }
    }

    /// Marks are sorted, non-empty, on boundaries, inside the (bounded)
    /// text, at most 256 per word, and the runs cover the text.
    fn check_marks(h: &Highlighter, text: &str) {
        let marks = h.marks(text);
        let mut last = (0usize, 0u16);
        let mut per_word = std::collections::BTreeMap::<u16, usize>::new();
        for m in &marks {
            assert!(!m.range.is_empty());
            assert!(m.range.end <= text.len().min(MAX_MATCH_TEXT));
            assert!(text.is_char_boundary(m.range.start));
            assert!(text.is_char_boundary(m.range.end));
            assert!((m.range.start, m.word) >= last, "unsorted");
            last = (m.range.start, m.word);
            *per_word.entry(m.word).or_default() += 1;
        }
        assert!(per_word.values().all(|n| *n <= MAX_MARKS_PER_WORD));
        for hit in h.word_hits(text) {
            assert!(hit.hits as usize <= MAX_MARKS_PER_WORD);
            assert!(!hit.first.is_empty());
        }
        let runs = paint_runs(text.len(), &marks);
        assert_eq!(runs.iter().map(|(r, _)| r.len()).sum::<usize>(), text.len());
    }

    #[test]
    fn dot_star_is_refused_not_skipped() {
        for pat in [".*", "(?s).*"] {
            assert_eq!(
                word_problem(&word(pat, true, false)).as_deref(),
                Some(EMPTY_TEXT)
            );
        }
    }

    #[test]
    fn random_large_multibyte_inputs_are_bounded() {
        let mut rng = Rng(0x1234_5678_9ABC_DEF1);
        let words = vec![
            word("e", false, false),
            word(r"\w+", true, false),
            word("[^a]{2,3}", true, true),
            word("😀|ß", true, false),
            word("(?s).+", true, false),
            word(r"\b", true, false),
        ];
        let (h, problems) = Highlighter::compile(&words, 1);
        assert!(problems.iter().all(Option::is_none), "{problems:?}");
        for extra in [0usize, 3] {
            let mut text = String::new();
            while text.len() < MAX_MATCH_TEXT + extra {
                text.push_str(rng.pick(INPUT_PIECES));
            }
            let start = Instant::now();
            check_marks(&h, &text);
            assert!(
                start.elapsed().as_secs_f64() < 10.0,
                "{:?}",
                start.elapsed()
            );
        }
    }

    #[test]
    fn set_path_and_fallback_path_agree() {
        let mut rng = Rng(0xA5A5_5A5A_C3C3_3C3C);
        for _ in 0..200 {
            let words: Vec<HighlightWord> = (0..1 + rng.next() % 8)
                .map(|_| {
                    let n = 1 + rng.next() % 5;
                    let pattern: String = (0..n).map(|_| rng.pick(PIECES)).collect();
                    word(
                        &pattern,
                        rng.next().is_multiple_of(2),
                        rng.next().is_multiple_of(2),
                    )
                })
                .collect();
            let (with_set, p1) = Highlighter::compile(&words, 1);
            let (fallback, p2) = Highlighter::compile_with_set_limit(&words, 1, 1);
            assert_eq!(p1, p2);
            if !with_set.is_empty() {
                assert!(fallback.set_fallback());
                assert!(!with_set.set_fallback());
            }
            for _ in 0..10 {
                let n = (rng.next() % 30) as usize;
                let text = random_text(&mut rng, n);
                assert_eq!(with_set.marks(&text), fallback.marks(&text));
                assert_eq!(with_set.word_hits(&text), fallback.word_hits(&text));
                check_marks(&fallback, &text);
            }
        }
    }

    #[test]
    fn hostile_patterns_give_a_problem_or_work() {
        // 500 characters of nested groups.
        let nested = format!("{}a{}", "(".repeat(249), ")".repeat(249));
        assert_eq!(nested.chars().count(), 499);
        let nested_star = format!("{}a{}*", "(?:".repeat(100), ")".repeat(100));
        let bytes = r"(?-u:\xFF)";
        for pat in [nested.as_str(), nested_star.as_str(), bytes] {
            let start = Instant::now();
            let w = word(pat, true, false);
            match word_problem(&w) {
                Some(p) => {
                    assert!(p.starts_with("This regex ") || p == EMPTY_TEXT, "{p}");
                    assert!(!p.contains('\n'), "{p}");
                }
                None => {
                    let (h, _) = Highlighter::compile(&[w], 1);
                    check_marks(&h, "aaa é 😀 \u{ff}");
                }
            }
            assert!(start.elapsed().as_secs_f64() < 5.0, "{pat}");
        }
        // `(?-u:\xFF)` could match invalid UTF-8, which a `&str` regex refuses.
        assert!(
            word_problem(&word(bytes, true, false))
                .unwrap()
                .starts_with("This regex isn't valid")
        );
    }

    #[test]
    fn words_past_the_limit_are_refused() {
        let words: Vec<HighlightWord> = (0..MAX_WORDS + 2)
            .map(|i| word(&format!("w{i}"), false, false))
            .collect();
        let (h, problems) = Highlighter::compile(&words, 1);
        assert!(problems.iter().take(MAX_WORDS).all(Option::is_none));
        assert_eq!(problems[MAX_WORDS].as_deref(), Some("At most 32 words"));
        assert_eq!(problems[MAX_WORDS + 1].as_deref(), Some("At most 32 words"));
        assert_eq!(h.key(MAX_WORDS as u16), None);
        assert_eq!(h.key(0), Some(words[0].key()));
    }
}
