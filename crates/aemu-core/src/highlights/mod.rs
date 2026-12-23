//! Highlight words: text or regex patterns the user wants marked wherever
//! they show up. This module holds the word type and its checks; the
//! bounded matcher is in [`matcher`].
//!
//! Patterns and matched text are untrusted and may be sensitive, so `Debug`
//! output shows lengths only.
#![deny(clippy::indexing_slicing)]

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::state::{SharedCore, uerr};
use crate::{Event, UserError};

mod matcher;
mod matches;
mod traffic;

pub use traffic::{MAX_DEVICES as MAX_HIGHLIGHT_DEVICES, TrafficHighlights};
pub(crate) use traffic::{TrafficEmit, TrafficMatcher};

pub use matcher::{Highlighter, MAX_MARKS_PER_WORD, MAX_MATCH_TEXT, Mark, WordHit, paint_runs};
pub use matches::{
    FlowPart, HighlightSource, JumpTarget, MAX_COPY_BYTES, MAX_COPY_LINES, MAX_KEPT, MatchBucket,
    MatchEntry, MatchList, ReportSection, SNIPPET_CHARS, ShownSnippet, Snippet, copy_text,
};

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
    /// What makes two words the same word: the exact text and the two
    /// switches (the hash in [`HighlightWord::key`] is only a name for it).
    fn key_parts(&self) -> (bool, bool, &str) {
        (self.regex, self.match_case, self.pattern.as_str())
    }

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

/// "Use as Highlight" on a lab challenge's flag format (M7 D18.2): `words`
/// with the format added as a regex word (case as typed, the first preset
/// colour no word uses yet, on), for `Command::SetHighlights`. A format
/// already in the list leaves it unchanged; a full list, or a format
/// Highlights can't use (see [`word_problem`]), is refused with the reason.
pub fn with_flag_format(
    words: &[HighlightWord],
    format: &str,
) -> Result<Vec<HighlightWord>, String> {
    let used: Vec<HighlightColor> = words.iter().map(|w| w.color).collect();
    let color = PresetColor::ALL
        .into_iter()
        .map(HighlightColor::Preset)
        .find(|c| !used.contains(c))
        .unwrap_or(HighlightColor::Preset(PresetColor::Purple));
    let word = HighlightWord {
        pattern: format.to_owned(),
        regex: true,
        match_case: true,
        color,
        on: true,
        session_only: looks_secret(format),
    };
    if let Some(problem) = word_problem(&word) {
        return Err(problem);
    }
    if words.iter().any(|w| w.key_parts() == word.key_parts()) {
        return Ok(words.to_vec());
    }
    if words.len() >= MAX_WORDS {
        return Err(format!(
            "Highlights holds at most {MAX_WORDS} words; remove one first"
        ));
    }
    let mut out = words.to_vec();
    out.push(word);
    Ok(out)
}

/// Version of the `[highlights]` table this build reads and writes.
pub const HIGHLIGHTS_VERSION: u32 = 1;

/// The saved highlight words. A table from a newer version is kept as it
/// was read (`preserved`), written back unchanged and not shown, until the
/// user edits the list.
#[derive(Clone, Default)]
pub struct HighlightSettings {
    pub words: Vec<HighlightWord>,
    preserved: Option<toml::Value>,
}

impl HighlightSettings {
    /// The list after an edit: nothing from a newer version is kept.
    pub fn with_words(words: Vec<HighlightWord>) -> HighlightSettings {
        HighlightSettings {
            words,
            preserved: None,
        }
    }

    /// The words the file gets: those that look like secrets, fail the shape
    /// check (empty, too long, control characters) or repeat an earlier word
    /// stay out, so the file never holds what a load would drop.
    pub fn words_to_save(&self) -> Vec<&HighlightWord> {
        let mut kept: Vec<&HighlightWord> = Vec::new();
        for w in &self.words {
            // The look is checked again: the flag alone depends on every
            // caller having set it.
            if w.session_only
                || looks_secret(&w.pattern)
                || shape_problem(w).is_some()
                || kept.iter().any(|k| k.key_parts() == w.key_parts())
            {
                continue;
            }
            kept.push(w);
        }
        kept
    }

    /// Is a table from a newer version kept (and not shown)?
    pub fn newer_version_kept(&self) -> bool {
        self.preserved.is_some()
    }

    /// Reads the `[highlights]` table; what can't be used is dropped with a
    /// warning (never the pattern text), not the file.
    pub(crate) fn from_file(
        value: Option<toml::Value>,
        warnings: &mut Vec<String>,
    ) -> HighlightSettings {
        let Some(value) = value else {
            return HighlightSettings::default();
        };
        let Some(table) = value.as_table() else {
            warnings.push("ignored the highlight words: not a table".to_string());
            return HighlightSettings::default();
        };
        match table.get("version") {
            None => {}
            Some(toml::Value::Integer(v)) if *v == i64::from(HIGHLIGHTS_VERSION) => {}
            Some(toml::Value::Integer(v)) if *v > i64::from(HIGHLIGHTS_VERSION) => {
                return HighlightSettings {
                    words: Vec::new(),
                    preserved: Some(value),
                };
            }
            Some(_) => {
                warnings.push("ignored the highlight words: unknown version".to_string());
                return HighlightSettings::default();
            }
        }
        let entries = match table.get("words") {
            None => Vec::new(),
            Some(toml::Value::Array(list)) => list.clone(),
            Some(_) => {
                warnings.push("ignored the highlight words: not a list".to_string());
                Vec::new()
            }
        };
        let mut words: Vec<HighlightWord> = Vec::new();
        let (mut unusable, mut secrets, mut repeated, mut over) = (0, 0, 0, 0);
        let mut bad_colours = 0;
        for entry in entries {
            let Ok(entry) = entry.try_into::<WordInFile>() else {
                unusable += 1;
                continue;
            };
            let color = match entry.color.as_deref().map(HighlightColor::from_text) {
                None => HighlightColor::Preset(PresetColor::Yellow),
                Some(Some(c)) => c,
                Some(None) => {
                    bad_colours += 1;
                    HighlightColor::Preset(PresetColor::Yellow)
                }
            };
            let word = HighlightWord {
                pattern: entry.pattern,
                regex: entry.regex.unwrap_or(false),
                match_case: entry.case.unwrap_or(false),
                color,
                on: entry.on.unwrap_or(true),
                session_only: false,
            };
            if shape_problem(&word).is_some() {
                unusable += 1;
            } else if looks_secret(&word.pattern) {
                // A hand edit can't put a secret in the file's list.
                secrets += 1;
            } else if words.iter().any(|w| w.key_parts() == word.key_parts()) {
                repeated += 1;
            } else if words.len() >= MAX_WORDS {
                over += 1;
            } else {
                words.push(word);
            }
        }
        let mut say = |count: usize, what: &str| {
            if count > 0 {
                warnings.push(format!("ignored {count} highlight word(s): {what}"));
            }
        };
        say(unusable, "not usable");
        say(secrets, "looks like a secret");
        say(repeated, "already in the list");
        say(over, &format!("more than {MAX_WORDS}"));
        say(bad_colours, "unknown colour, yellow is used");
        HighlightSettings {
            words,
            preserved: None,
        }
    }

    /// The table to write, or `None` when there is nothing to write.
    pub(crate) fn to_file(&self) -> Result<Option<toml::Value>, toml::ser::Error> {
        if let Some(kept) = &self.preserved {
            return Ok(Some(kept.clone()));
        }
        let words: Vec<WordOutFile> = self
            .words_to_save()
            .into_iter()
            .map(|w| WordOutFile {
                pattern: &w.pattern,
                regex: w.regex,
                case: w.match_case,
                color: w.color.to_text(),
                on: w.on,
            })
            .collect();
        if words.is_empty() {
            return Ok(None);
        }
        toml::Value::try_from(TableOutFile {
            version: HIGHLIGHTS_VERSION,
            words,
        })
        .map(Some)
    }
}

/// One `[[highlights.words]]` entry as read; unknown keys are ignored and
/// a `session_only` key is never read.
#[derive(Deserialize)]
struct WordInFile {
    pattern: String,
    regex: Option<bool>,
    case: Option<bool>,
    color: Option<String>,
    on: Option<bool>,
}

#[derive(Serialize)]
struct WordOutFile<'a> {
    pattern: &'a str,
    regex: bool,
    case: bool,
    color: String,
    on: bool,
}

#[derive(Serialize)]
struct TableOutFile<'a> {
    version: u32,
    words: Vec<WordOutFile<'a>>,
}

impl PartialEq for HighlightSettings {
    fn eq(&self, other: &Self) -> bool {
        self.words == other.words && self.preserved == other.preserved
    }
}

/// `toml::Value` has no `Eq` only because of NaN; the kept table is only
/// ever compared as a whole.
impl Eq for HighlightSettings {}

impl fmt::Debug for HighlightSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HighlightSettings")
            .field("words", &self.words.len())
            .field("newer_version_kept", &self.preserved.is_some())
            .finish()
    }
}

/// What the app gets after a change, and once at start.
#[derive(Clone)]
pub struct HighlightsState {
    pub words: Vec<HighlightWord>,
    /// One per word: why it isn't applied.
    pub problems: Vec<Option<String>>,
    pub matcher: Arc<Highlighter>,
    pub warning: Option<String>,
}

impl fmt::Debug for HighlightsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HighlightsState")
            .field("words", &self.words.len())
            .field("problems", &self.problems.iter().flatten().count())
            .field("warning", &self.warning.is_some())
            .finish()
    }
}

/// The compiled words in use, and the ticket of the change that made them.
pub(crate) struct Live {
    matcher: Arc<Highlighter>,
    ticket: u64,
    /// The last save failed, so the same list is written again when sent again.
    unsaved: bool,
}

impl Default for Live {
    fn default() -> Self {
        Live {
            matcher: Arc::new(Highlighter::empty()),
            ticket: 0,
            unsaved: false,
        }
    }
}

pub(crate) type CompileHook = Arc<dyn Fn() + Send + Sync>;

/// What a test runs inside the compile (to make it slow); never set in the app.
#[cfg(test)]
fn compile_hook(core: &SharedCore) -> Option<CompileHook> {
    core.highlight_compile_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(not(test))]
fn compile_hook(_core: &SharedCore) -> Option<CompileHook> {
    None
}

/// The matcher in use.
pub(crate) fn current(core: &SharedCore) -> Arc<Highlighter> {
    core.highlights
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .matcher
        .clone()
}

/// Compiles `words` on a blocking worker, never on the command loop.
async fn compile_off_the_loop(
    core: &SharedCore,
    words: Vec<HighlightWord>,
    generation: u64,
) -> Result<(Vec<HighlightWord>, Highlighter, Vec<Option<String>>), UserError> {
    let hook = compile_hook(core);
    tokio::task::spawn_blocking(move || {
        if let Some(hook) = hook {
            hook();
        }
        let (matcher, problems) = Highlighter::compile(&words, generation);
        (words, matcher, problems)
    })
    .await
    .map_err(|e| {
        uerr(
            "Couldn't check the highlight words",
            "Try again.",
            e.to_string(),
        )
    })
}

/// Makes `matcher` the one in use, unless a newer change already did, and
/// tells the UI. Returns whether it was used.
fn publish(
    core: &SharedCore,
    ticket: u64,
    words: Vec<HighlightWord>,
    matcher: Highlighter,
    problems: Vec<Option<String>>,
    warning: Option<String>,
) -> bool {
    let matcher = Arc::new(matcher);
    {
        let mut live = core.highlights.lock().unwrap_or_else(|e| e.into_inner());
        if ticket < live.ticket {
            return false;
        }
        live.ticket = ticket;
        live.matcher = matcher.clone();
    }
    // A new generation: the Traffic worker matches every flow again.
    core.proxy.highlights.set_matcher(matcher.clone());
    core.emit(Event::Highlights(HighlightsState {
        words,
        problems,
        matcher,
        warning,
    }));
    true
}

/// `Command::SetHighlights`: marks the words that look like secrets, checks
/// and compiles them on a worker, saves the list (those that look like
/// secrets stay out of the file) and sends the new state. An invalid word is
/// saved and reported, not applied.
pub(crate) async fn set_highlights(
    core: SharedCore,
    mut words: Vec<HighlightWord>,
) -> Result<(), UserError> {
    if words.len() > MAX_WORDS {
        return Err(uerr(
            format!("At most {MAX_WORDS} words"),
            "Remove a word and try again.",
            format!("{} words were sent", words.len()),
        ));
    }
    // The core decides what counts as a secret, not the sender.
    for w in &mut words {
        w.session_only = looks_secret(&w.pattern);
    }
    let ticket = crate::state::next_epoch();
    let (words, matcher, problems) = compile_off_the_loop(&core, words, ticket).await?;
    // One settings write at a time; the newest change is written last.
    let _writing = core.settings_write.lock().await;
    if ticket
        < core
            .highlights
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ticket
    {
        return Ok(());
    }
    let mut settings = core.settings();
    settings.highlights = HighlightSettings::with_words(words.clone());
    let changed = settings != core.settings()
        || core
            .highlights
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unsaved;
    *core.settings.lock().unwrap_or_else(|e| e.into_inner()) = settings.clone();
    let saved = if changed {
        let path = core.paths.settings_file.clone();
        tokio::task::spawn_blocking(move || settings.save(&path))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
    } else {
        Ok(())
    };
    core.highlights
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .unsaved = saved.is_err();
    publish(&core, ticket, words, matcher, problems, None);
    // The words stay in use for this run; the user is told they weren't kept.
    saved.map_err(|details| {
        uerr(
            "Couldn't save the highlight words",
            "Check that the app's data folder is writable.",
            details,
        )
    })
}

/// Starts the Traffic worker with the matcher in use; every later change
/// reaches it through `publish`. `set_matcher` ignores an older generation,
/// so a change that lands meanwhile is never undone.
pub(crate) fn start_traffic(core: &SharedCore) {
    let weak = Arc::downgrade(core);
    let emit: TrafficEmit = Arc::new(move || {
        if let Some(core) = weak.upgrade() {
            core.emit(Event::HighlightsChanged);
        }
    });
    core.proxy.highlights.set_matcher(current(core));
    core.proxy.highlights.start(core.proxy.shown(), emit);
}

/// The state at start, from the saved words.
pub(crate) async fn publish_initial(core: &SharedCore) {
    let settings = core.settings().highlights;
    let warning = settings
        .newer_version_kept()
        .then(|| NEWER_VERSION_KEPT.to_string());
    let ticket = crate::state::next_epoch();
    match compile_off_the_loop(core, settings.words, ticket).await {
        Ok((words, matcher, problems)) => {
            publish(core, ticket, words, matcher, problems, warning);
        }
        Err(e) => core.error(e),
    }
}

/// Shown when a table from a newer version is kept as it was.
pub const NEWER_VERSION_KEPT: &str = "Highlights from a newer version are kept but not shown";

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
    fn words_to_save_leave_out_a_secret_look_without_the_flag() {
        // Final review A M5: never written, even when a caller built the
        // list without marking the word session-only.
        let secret = word("AKIAABCDEFGHIJKLMNOP", false, false); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        assert!(!secret.session_only);
        let s = HighlightSettings::with_words(vec![secret, word("token", false, false)]);
        let saved: Vec<&str> = s
            .words_to_save()
            .iter()
            .map(|w| w.pattern.as_str())
            .collect();
        assert_eq!(saved, ["token"]);
    }

    #[test]
    fn looks_secret_matches_redact_rule() {
        assert!(looks_secret("AKIAABCDEFGHIJKLMNOP")); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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

    // ---- the core's side: command, state and the settings dialog ----

    use crate::{AppPaths, Command, Settings};
    use std::time::Duration;

    type Events = std::sync::mpsc::Receiver<Event>;

    fn core_with(settings_text: Option<&str>) -> (tempfile::TempDir, SharedCore, Events) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        paths.ensure_dirs().unwrap();
        if let Some(text) = settings_text {
            std::fs::write(&paths.settings_file, text).unwrap();
        }
        let (core, events) = crate::test_core(paths);
        (tmp, core, events)
    }

    /// The first later event `pick` takes, waited for off the async workers.
    async fn next<T: Send + 'static>(
        events: Events,
        pick: impl Fn(Event) -> Option<T> + Send + 'static,
    ) -> (Events, T) {
        tokio::task::spawn_blocking(move || {
            loop {
                let e = events.recv_timeout(Duration::from_secs(10)).unwrap();
                if let Some(t) = pick(e) {
                    return (events, t);
                }
            }
        })
        .await
        .unwrap()
    }

    fn state_of(e: Event) -> Option<HighlightsState> {
        match e {
            Event::Highlights(s) => Some(s),
            _ => None,
        }
    }

    fn saved_text(core: &SharedCore) -> String {
        std::fs::read_to_string(&core.paths.settings_file).unwrap_or_default()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_highlights_marks_session_only_and_emits_state() {
        let (_tmp, core, events) = core_with(None);
        let secret = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let mut stale_flag = word("plain", false, false);
        stale_flag.session_only = true; // the core decides, not the sender
        crate::commands::handle(
            &core,
            Command::SetHighlights(vec![word(secret, false, false), stale_flag]),
        );
        let (_events, state) = next(events, state_of).await;
        assert_eq!(state.words.len(), 2);
        assert!(state.words[0].session_only);
        assert!(!state.words[1].session_only);
        assert_eq!(state.problems, vec![None, None]);
        assert!(!state.matcher.is_empty());
        assert_eq!(current(&core).generation(), state.matcher.generation());
        assert_eq!(core.settings().highlights.words, state.words);
        let text = saved_text(&core);
        assert!(!text.contains("AKIA"), "{text}");
        assert!(text.contains("plain"), "{text}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_highlights_compiles_off_the_command_loop() {
        let (_tmp, core, events) = core_with(None);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        *core.highlight_compile_hook.lock().unwrap() = Some(Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10));
        }));
        crate::commands::handle(&core, Command::SetHighlights(vec![word("a", false, false)]));
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .unwrap();
        // The compile is stuck on its worker; the command loop still answers.
        crate::commands::handle(
            &core,
            Command::SetTrafficPrefs(crate::TrafficPrefs::default()),
        );
        let (events, ()) = next(events, |e| {
            matches!(e, Event::TrafficPrefs(_)).then_some(())
        })
        .await;
        assert!(current(&core).is_empty(), "not applied before it is done");
        release_tx.send(()).unwrap();
        let (_events, state) = next(events, state_of).await;
        assert!(!state.matcher.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalid_word_is_saved_and_reported_not_applied() {
        let (_tmp, core, events) = core_with(None);
        crate::commands::handle(
            &core,
            Command::SetHighlights(vec![word("(", true, false), word("ok", false, false)]),
        );
        let (_events, state) = next(events, state_of).await;
        assert!(
            state.problems[0]
                .as_deref()
                .unwrap()
                .starts_with("This regex isn't valid")
        );
        assert_eq!(state.problems[1], None);
        assert_eq!(state.matcher.marks("x ( ok").len(), 1, "only the valid one");
        assert!(saved_text(&core).contains("pattern = \"(\""));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn over_32_words_refused() {
        let (_tmp, core, events) = core_with(None);
        let many = |n: usize| -> Vec<HighlightWord> {
            (0..n)
                .map(|i| word(&format!("w{i}"), false, false))
                .collect()
        };
        crate::commands::handle(&core, Command::SetHighlights(many(33)));
        let (events, error) = next(events, |e| match e {
            Event::Error(e) => Some(e),
            _ => None,
        })
        .await;
        assert_eq!(error.title, "At most 32 words");
        assert!(core.settings().highlights.words.is_empty());
        assert!(current(&core).is_empty());
        // 32 are fine.
        crate::commands::handle(&core, Command::SetHighlights(many(32)));
        let (_events, state) = next(events, state_of).await;
        assert_eq!(state.words.len(), 32);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn update_settings_keeps_live_highlights() {
        let (_tmp, core, events) = core_with(None);
        crate::commands::handle(
            &core,
            Command::SetHighlights(vec![word("keep", false, false)]),
        );
        let (_events, _) = next(events, state_of).await;
        // The settings dialog sends its own copy, without the words.
        crate::components::update_settings(core.clone(), Settings::default())
            .await
            .unwrap();
        assert_eq!(core.settings().highlights.words.len(), 1);
        assert!(saved_text(&core).contains("keep"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_state_has_the_saved_words_and_a_newer_version_warning() {
        let (_tmp, core, events) = core_with(Some("[[highlights.words]]\npattern = \"saved\"\n"));
        publish_initial(&core).await;
        let (_events, state) = next(events, state_of).await;
        assert_eq!(state.words.len(), 1);
        assert!(!state.matcher.is_empty());
        assert_eq!(state.warning, None);
        let (_tmp, core, events) = core_with(Some("[highlights]\nversion = 9\n"));
        publish_initial(&core).await;
        let (_events, state) = next(events, state_of).await;
        assert!(state.words.is_empty());
        assert_eq!(
            state.warning.as_deref(),
            Some("Highlights from a newer version are kept but not shown")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_highlights_restarts_the_traffic_generation_and_says_so() {
        let (_tmp, core, events) = core_with(None);
        let store = core.proxy.live_store();
        crate::analysis::testing::add_flow(&store, "needle.test", b"", vec![], b"", false);
        start_traffic(&core);
        crate::commands::handle(
            &core,
            Command::SetHighlights(vec![word("needle", false, false)]),
        );
        let (events, state) = next(events, state_of).await;
        let generation = state.matcher.generation();
        let mut events = events;
        let key = word("needle", false, false).key();
        let snap = loop {
            let (rest, ()) = next(events, |e| {
                matches!(e, Event::HighlightsChanged).then_some(())
            })
            .await;
            events = rest;
            let snap = core.proxy.highlights.snapshot();
            if snap.generation == generation && snap.pending == 0 && !snap.by_device.is_empty() {
                break snap;
            }
        };
        let list = &snap.by_device["Phone"];
        assert_eq!(list.total(key), 1, "the URL");
        // Another list is matched again from the start.
        crate::commands::handle(
            &core,
            Command::SetHighlights(vec![word("test", false, false)]),
        );
        let (_events, state) = next(events, state_of).await;
        assert!(state.matcher.generation() > generation);
        let end = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let snap = core.proxy.highlights.snapshot();
            if snap.generation == state.matcher.generation() && !snap.by_device.is_empty() {
                assert_eq!(snap.by_device["Phone"].total(key), 0);
                break;
            }
            assert!(std::time::Instant::now() < end, "{snap:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        core.proxy.highlights.quit().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_list_sent_again_retries_a_failed_save() {
        let (_tmp, core, events) = core_with(None);
        // A folder where the file belongs makes the save fail.
        std::fs::create_dir_all(&core.paths.settings_file).unwrap();
        let list = vec![word("retry-me", false, false)];
        crate::commands::handle(&core, Command::SetHighlights(list.clone()));
        let (events, error) = next(events, |e| match e {
            Event::Error(e) => Some(e),
            _ => None,
        })
        .await;
        assert_eq!(error.title, "Couldn't save the highlight words");
        std::fs::remove_dir_all(&core.paths.settings_file).unwrap();
        crate::commands::handle(&core, Command::SetHighlights(list));
        let (_events, _state) = next(events, state_of).await;
        // The save is done before the state is sent, so the file is there.
        assert!(saved_text(&core).contains("retry-me"), "not saved again");
    }

    #[test]
    fn unusable_and_repeated_words_are_not_written() {
        let good = word("good", false, false);
        let mut dup = good.clone();
        dup.color = HighlightColor::Custom([1, 2, 3]);
        let words = vec![
            good,
            word("", false, false),
            word(&"a".repeat(501), false, false),
            word("a\u{7}b", false, false),
            word("a\u{202e}b", false, false),
            dup,
            word("good", true, false),
        ];
        let table = HighlightSettings::with_words(words)
            .to_file()
            .unwrap()
            .unwrap();
        let written = table.get("words").unwrap().as_array().unwrap();
        let patterns: Vec<(&str, bool)> = written
            .iter()
            .map(|w| {
                (
                    w.get("pattern").unwrap().as_str().unwrap(),
                    w.get("regex").unwrap().as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(patterns, vec![("good", false), ("good", true)]);
    }

    #[test]
    fn state_debug_has_no_pattern_text() {
        let state = HighlightsState {
            words: vec![word("hunter2-unique-text", false, false)],
            problems: vec![Some(
                "This regex isn't valid: hunter2-unique-text".to_string(),
            )],
            matcher: Arc::new(Highlighter::empty()),
            warning: Some("hunter2-unique-text".to_string()),
        };
        let shown = format!("{state:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        let settings = HighlightSettings::with_words(state.words.clone());
        assert!(!format!("{settings:?}").contains("hunter2"));
    }
}
