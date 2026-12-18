//! Highlight words: text or regex patterns the user wants marked wherever
//! they show up. This module holds the word type and its checks; the
//! bounded matcher is in [`matcher`].
//!
//! Patterns and matched text are untrusted and may be sensitive, so `Debug`
//! output shows lengths only.
#![deny(clippy::indexing_slicing)]

use std::borrow::Cow;
use std::fmt;

mod matcher;

pub use matcher::{Highlighter, MAX_MARKS_PER_WORD, MAX_MATCH_TEXT, Mark, WordHit, paint_runs};

/// At most this many words in the list.
pub const MAX_WORDS: usize = 32;
/// A pattern is 1 to this many characters.
pub const MAX_WORD_CHARS: usize = 500;

/// The eight preset colours; the UI maps each to one background.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresetColor {
    Yellow,
    Orange,
    Red,
    Pink,
    Purple,
    Blue,
    Teal,
    Green,
}

impl PresetColor {
    pub const ALL: [PresetColor; 8] = [
        PresetColor::Yellow,
        PresetColor::Orange,
        PresetColor::Red,
        PresetColor::Pink,
        PresetColor::Purple,
        PresetColor::Blue,
        PresetColor::Teal,
        PresetColor::Green,
    ];

    pub fn id(self) -> &'static str {
        match self {
            PresetColor::Yellow => "yellow",
            PresetColor::Orange => "orange",
            PresetColor::Red => "red",
            PresetColor::Pink => "pink",
            PresetColor::Purple => "purple",
            PresetColor::Blue => "blue",
            PresetColor::Teal => "teal",
            PresetColor::Green => "green",
        }
    }

    pub fn from_id(id: &str) -> Option<PresetColor> {
        PresetColor::ALL.into_iter().find(|c| c.id() == id)
    }
}

/// A preset or a custom opaque sRGB colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HighlightColor {
    Preset(PresetColor),
    Custom([u8; 3]),
}

impl HighlightColor {
    /// A preset's id, or `#rrggbb`.
    pub fn to_text(self) -> String {
        match self {
            HighlightColor::Preset(p) => p.id().to_string(),
            HighlightColor::Custom([r, g, b]) => format!("#{r:02x}{g:02x}{b:02x}"),
        }
    }

    pub fn from_text(text: &str) -> Option<HighlightColor> {
        if let Some(p) = PresetColor::from_id(text) {
            return Some(HighlightColor::Preset(p));
        }
        let hex = text.strip_prefix('#')?;
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let channel = |i: usize| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
        Some(HighlightColor::Custom([
            channel(0)?,
            channel(2)?,
            channel(4)?,
        ]))
    }
}

/// A word's identity: a stable hash of its pattern and its two switches.
/// Not stored; colour, `on` and order are not part of it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct WordKey(pub u64);

#[derive(Clone, PartialEq, Eq)]
pub struct HighlightWord {
    pub pattern: String,
    pub regex: bool,
    pub match_case: bool,
    pub color: HighlightColor,
    pub on: bool,
    /// Looks like a secret: kept in memory, never written.
    pub session_only: bool,
}

impl HighlightWord {
    /// FNV-1a 64 over `[regex, match_case]` and the pattern bytes.
    pub fn key(&self) -> WordKey {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let flags = [u8::from(self.regex), u8::from(self.match_case)];
        let hash = flags
            .iter()
            .chain(self.pattern.as_bytes())
            .fold(OFFSET, |h, b| (h ^ u64::from(*b)).wrapping_mul(PRIME));
        WordKey(hash)
    }
}

impl fmt::Debug for HighlightWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HighlightWord")
            .field("pattern_chars", &self.pattern.chars().count())
            .field("regex", &self.regex)
            .field("match_case", &self.match_case)
            .field("on", &self.on)
            .field("session_only", &self.session_only)
            .finish()
    }
}

/// The cheap checks on a pattern's shape, before compiling it.
fn shape_problem(w: &HighlightWord) -> Option<String> {
    if w.pattern.is_empty() {
        return Some("Enter a word".to_string());
    }
    if w.pattern.chars().count() > MAX_WORD_CHARS {
        return Some(format!("At most {MAX_WORD_CHARS} characters"));
    }
    if w.pattern.chars().any(char::is_control) {
        return Some("One line only".to_string());
    }
    // Bidi and other invisible format characters would hide in the list row.
    if w.pattern.chars().any(crate::is_invisible_format) {
        return Some("No invisible or direction-changing characters".to_string());
    }
    None
}

/// Why a word can't be applied, in one line; `None` when it is fine. It
/// compiles the word with the builder [`Highlighter::compile`] uses.
pub fn word_problem(w: &HighlightWord) -> Option<String> {
    shape_problem(w).or_else(|| matcher::build_word(w).err())
}

/// Does the pattern look like a secret (so it must stay out of the file)?
pub fn looks_secret(pattern: &str) -> bool {
    matches!(crate::secrets::redact_secrets(pattern), Cow::Owned(_))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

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

    #[test]
    fn word_key_ignores_colour_and_on() {
        let a = word("abc", false, false);
        let mut b = a.clone();
        b.color = HighlightColor::Custom([1, 2, 3]);
        b.on = false;
        b.session_only = true;
        assert_eq!(a.key(), b.key());
        assert_ne!(a.key(), word("abc", true, false).key());
        assert_ne!(a.key(), word("abc", false, true).key());
        assert_ne!(a.key(), word("abd", false, false).key());
    }

    #[test]
    fn word_debug_shows_length_only() {
        let w = word("hunter2-unique-text", false, false);
        let shown = format!("{w:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("19"), "{shown}");
    }

    #[test]
    fn looks_secret_matches_redact_rule() {
        assert!(looks_secret("AKIAABCDEFGHIJKLMNOP")); // secret-scan:allow
        assert!(!looks_secret("password"));
    }

    #[test]
    fn colours_round_trip_as_text() {
        for c in PresetColor::ALL {
            assert_eq!(PresetColor::from_id(c.id()), Some(c));
            let h = HighlightColor::Preset(c);
            assert_eq!(HighlightColor::from_text(&h.to_text()), Some(h));
        }
        let c = HighlightColor::Custom([0x0a, 0xbc, 0xff]);
        assert_eq!(c.to_text(), "#0abcff");
        assert_eq!(HighlightColor::from_text("#0ABCFF"), Some(c));
        assert_eq!(HighlightColor::from_text("#abc"), None);
        assert_eq!(HighlightColor::from_text("#gggggg"), None);
        assert_eq!(HighlightColor::from_text("nope"), None);
    }

    #[test]
    fn word_problem_texts() {
        assert_eq!(
            word_problem(&word("", false, false)).as_deref(),
            Some("Enter a word")
        );
        let long = "a".repeat(501);
        assert_eq!(
            word_problem(&word(&long, false, false)).as_deref(),
            Some("At most 500 characters")
        );
        assert!(word_problem(&word(&"a".repeat(500), false, false)).is_none());
        assert_eq!(
            word_problem(&word("a\nb", false, false)).as_deref(),
            Some("One line only")
        );
        assert_eq!(
            word_problem(&word("a\u{7}b", false, false)).as_deref(),
            Some("One line only")
        );
        for hidden in ["a\u{202e}b", "a\u{200b}b", "\u{feff}a"] {
            assert_eq!(
                word_problem(&word(hidden, false, false)).as_deref(),
                Some("No invisible or direction-changing characters"),
                "{hidden:?}"
            );
        }
        assert!(word_problem(&word("a.b(", false, false)).is_none());
        assert!(
            word_problem(&word("(", true, false))
                .unwrap()
                .starts_with("This regex isn't valid: ")
        );
        assert_eq!(
            word_problem(&word("a*", true, false)).as_deref(),
            Some("This regex matches empty text, so it would mark everything")
        );
    }
}
