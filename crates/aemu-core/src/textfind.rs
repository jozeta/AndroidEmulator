//! Find and replace for the viewer's editor: one linear-time engine
//! (`regex`, no look-around) for plain and regex searches, bounded by a
//! pattern length, engine size limits and a match cap, never the clock.
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::ops::Range;

use regex::{Regex, RegexBuilder};

use crate::tools::EDIT_CAP;

/// The longest pattern, in bytes.
pub const MAX_FIND_PATTERN: usize = 1_024;
/// The most matches listed ("100 000+ matches").
pub const MAX_FIND_MATCHES: usize = 100_000;
/// The compiled program's and lazy DFA's size limit.
pub(crate) const ENGINE_LIMIT: usize = 1024 * 1024;

/// What to find. `Debug` shows the pattern's length only.
#[derive(Clone, PartialEq, Eq)]
pub struct FindQuery {
    pub pattern: String,
    /// Match case.
    pub case: bool,
    pub whole_word: bool,
    pub regex: bool,
}

impl fmt::Debug for FindQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FindQuery")
            .field("pattern_len", &self.pattern.len())
            .field("case", &self.case)
            .field("whole_word", &self.whole_word)
            .field("regex", &self.regex)
            .finish()
    }
}

/// The matches (byte ranges), and whether more were left out at the cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindResult {
    pub ranges: Vec<Range<usize>>,
    pub more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindError {
    /// The pattern is over [`MAX_FIND_PATTERN`] bytes.
    TooLong,
    /// The pattern isn't valid (or is too complex); the engine's reason.
    Invalid(String),
    /// The result would pass [`EDIT_CAP`].
    TooBig,
}

impl fmt::Display for FindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "The pattern is over {MAX_FIND_PATTERN} bytes."),
            Self::Invalid(why) => write!(f, "Not a valid pattern: {why}"),
            Self::TooBig => write!(
                f,
                "The result would be over the {EDIT_CAP} byte edit limit."
            ),
        }
    }
}

impl std::error::Error for FindError {}

/// The regex source of a query: plain text escaped, a whole-word search
/// wrapped in `\b`. Shared with Search in files.
pub(crate) fn regex_source(q: &FindQuery) -> String {
    let body = if q.regex {
        q.pattern.clone()
    } else {
        regex::escape(&q.pattern)
    };
    if q.whole_word {
        format!(r"\b(?:{body})\b")
    } else {
        body
    }
}

fn compile(q: &FindQuery) -> Result<Option<Regex>, FindError> {
    if q.pattern.len() > MAX_FIND_PATTERN {
        return Err(FindError::TooLong);
    }
    if q.pattern.is_empty() {
        return Ok(None);
    }
    RegexBuilder::new(&regex_source(q))
        .case_insensitive(!q.case)
        .size_limit(ENGINE_LIMIT)
        .dfa_size_limit(ENGINE_LIMIT)
        .build()
        .map(Some)
        .map_err(|e| FindError::Invalid(e.to_string()))
}

/// Every non-empty match of `q` in `text`, up to [`MAX_FIND_MATCHES`].
pub fn find_all(text: &str, q: &FindQuery) -> Result<FindResult, FindError> {
    let Some(re) = compile(q)? else {
        return Ok(FindResult {
            ranges: Vec::new(),
            more: false,
        });
    };
    let mut ranges = Vec::new();
    let mut more = false;
    for m in re.find_iter(text).filter(|m| !m.is_empty()) {
        if ranges.len() >= MAX_FIND_MATCHES {
            more = true;
            break;
        }
        ranges.push(m.range());
    }
    Ok(FindResult { ranges, more })
}

/// Appends `with` for one match: `$1`-style groups in regex mode, literal
/// text otherwise.
fn push_replacement(out: &mut String, caps: &regex::Captures<'_>, with: &str, q: &FindQuery) {
    if q.regex {
        caps.expand(with, out);
    } else {
        out.push_str(with);
    }
}

/// `text` with every non-empty match replaced, and how many. `TooBig` when
/// the text or the result is over [`EDIT_CAP`].
pub fn replace_all(text: &str, q: &FindQuery, with: &str) -> Result<(String, usize), FindError> {
    if text.len() > EDIT_CAP {
        return Err(FindError::TooBig);
    }
    let Some(re) = compile(q)? else {
        return Ok((text.to_owned(), 0));
    };
    let mut out = String::new();
    let (mut last, mut count) = (0usize, 0usize);
    for caps in re.captures_iter(text) {
        let Some(m) = caps.get(0).filter(|m| !m.is_empty()) else {
            continue;
        };
        out.push_str(text.get(last..m.start()).unwrap_or_default());
        push_replacement(&mut out, &caps, with, q);
        if out.len() > EDIT_CAP {
            return Err(FindError::TooBig);
        }
        last = m.end();
        count += 1;
    }
    out.push_str(text.get(last..).unwrap_or_default());
    if out.len() > EDIT_CAP {
        return Err(FindError::TooBig);
    }
    Ok((out, count))
}

/// `text` with the one match at `at` replaced. Fails with `Invalid` when
/// `q` no longer matches exactly there (the text changed since the find).
pub fn replace_one(
    text: &str,
    at: Range<usize>,
    q: &FindQuery,
    with: &str,
) -> Result<String, FindError> {
    let gone = || FindError::Invalid("the match is gone".to_owned());
    let re = compile(q)?.ok_or_else(gone)?;
    if !text.is_char_boundary(at.start) {
        return Err(gone());
    }
    let caps = re.captures_at(text, at.start).ok_or_else(gone)?;
    let m = caps.get(0).ok_or_else(gone)?;
    if m.range() != at || m.is_empty() {
        return Err(gone());
    }
    let mut out = String::new();
    out.push_str(text.get(..at.start).ok_or_else(gone)?);
    push_replacement(&mut out, &caps, with, q);
    out.push_str(text.get(at.end..).ok_or_else(gone)?);
    if out.len() > EDIT_CAP {
        return Err(FindError::TooBig);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(p: &str) -> FindQuery {
        FindQuery {
            pattern: p.into(),
            case: false,
            whole_word: false,
            regex: false,
        }
    }

    #[test]
    fn plain_is_case_insensitive_by_default() {
        let r = find_all("Ab ab AB", &q("ab")).unwrap();
        assert_eq!(r.ranges, vec![0..2, 3..5, 6..8]);
        assert!(!r.more);
        let cased = FindQuery {
            case: true,
            ..q("ab")
        };
        assert_eq!(find_all("Ab ab AB", &cased).unwrap().ranges, vec![3..5]);
    }

    #[test]
    fn plain_treats_regex_characters_literally() {
        let r = find_all("a.c abc", &q("a.c")).unwrap();
        assert_eq!(r.ranges, vec![0..3]);
    }

    #[test]
    fn whole_word() {
        let wq = FindQuery {
            whole_word: true,
            ..q("cat")
        };
        assert_eq!(find_all("cat concat", &wq).unwrap().ranges, vec![0..3]);
    }

    #[test]
    fn regex_groups_in_replace() {
        let rq = FindQuery {
            regex: true,
            ..q(r"(\w+)=(\w+)")
        };
        assert_eq!(replace_all("a=b", &rq, "$2=$1").unwrap(), ("b=a".into(), 1));
        // Plain mode keeps `$` literal.
        assert_eq!(replace_all("x", &q("x"), "$1").unwrap(), ("$1".into(), 1));
    }

    #[test]
    fn matches_capped_at_100000() {
        let r = find_all(&"a".repeat(100_001), &q("a")).unwrap();
        assert_eq!(r.ranges.len(), 100_000);
        assert!(r.more);
        let r = find_all(&"a".repeat(100_000), &q("a")).unwrap();
        assert!(!r.more);
    }

    #[test]
    fn pattern_over_1_kib_refused() {
        assert_eq!(
            find_all("x", &q(&"a".repeat(1_025))),
            Err(FindError::TooLong)
        );
        assert!(find_all("x", &q(&"a".repeat(1_024))).is_ok());
    }

    #[test]
    fn invalid_and_oversized_patterns_are_errors() {
        let rq = FindQuery {
            regex: true,
            ..q("(")
        };
        assert!(matches!(find_all("x", &rq), Err(FindError::Invalid(_))));
        let big = FindQuery {
            regex: true,
            ..q(r"\w{1000}{1000}")
        };
        assert!(matches!(find_all("x", &big), Err(FindError::Invalid(_))));
    }

    #[test]
    fn replace_all_over_edit_cap_refused() {
        let text = "a".repeat(EDIT_CAP);
        assert_eq!(replace_all(&text, &q("a"), "bb"), Err(FindError::TooBig));
        assert_eq!(
            replace_all(&"a".repeat(EDIT_CAP + 1), &q("zz"), "b"),
            Err(FindError::TooBig)
        );
        assert!(replace_all(&text, &q("a"), "b").is_ok());
    }

    #[test]
    fn empty_matches_skipped() {
        let rq = FindQuery {
            regex: true,
            ..q("x*")
        };
        assert_eq!(find_all("axxb", &rq).unwrap().ranges, vec![1..3]);
        assert_eq!(replace_all("axxb", &rq, "-").unwrap(), ("a-b".into(), 1));
        assert!(find_all("abc", &q("")).unwrap().ranges.is_empty());
    }

    #[test]
    fn replace_one_replaces_only_that_match() {
        let t = "ab ab";
        assert_eq!(replace_one(t, 3..5, &q("ab"), "X").unwrap(), "ab X");
        assert!(matches!(
            replace_one(t, 1..3, &q("ab"), "X"),
            Err(FindError::Invalid(_))
        ));
    }

    #[test]
    fn debug_shows_pattern_length_only() {
        let s = format!("{:?}", q("hunter2"));
        assert!(!s.contains("hunter2"));
        assert!(s.contains('7'));
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn random_input_never_panics() {
        let mut x: u64 = 42;
        let mut next = || {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) as usize
        };
        let alphabet: Vec<char> = "ab.*+?()[]\\$^é€ \n".chars().collect();
        for _ in 0..500 {
            let pat: String = (0..next() % 8)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect();
            let text: String = (0..next() % 40)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect();
            for regex in [false, true] {
                let fq = FindQuery {
                    pattern: pat.clone(),
                    case: next() % 2 == 0,
                    whole_word: next() % 2 == 0,
                    regex,
                };
                if let Ok(r) = find_all(&text, &fq) {
                    for range in r.ranges {
                        let _ = replace_one(&text, range, &fq, "$1");
                    }
                }
                let _ = replace_all(&text, &fq, "$1$x");
            }
        }
    }
}
