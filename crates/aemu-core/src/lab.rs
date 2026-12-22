//! Lab mode (M7 F18): lab packs (`.aemulab`), flag checks, progress and the
//! write-up.
//!
//! A pack is one UTF-8 JSON file of at most [`MAX_PACK_BYTES`] (D18.1). It
//! is hostile input: read within its cap, refused whole when any check
//! fails, and refused when it holds a key named `flag` at any depth, so a
//! teacher can't leak a flag by mistake. A pack holds each flag only as
//! `sha256(salt ‖ ":" ‖ id ‖ ":" ‖ flag)` ([`flag_hash`]); a typed flag is
//! hashed, compared in constant time and dropped (D18.2), and never stored,
//! logged or shown: `Debug` of everything here shows lengths and counts
//! only.
//!
//! In a workspace the pack and the progress live in `<workspace>/lab.json`
//! (owner-only, written atomically, never through a link, by the workspace
//! store), which a workspace export carries (D18.3). The author tool
//! ([`build_pack`], [`save_pack`]) hashes flags typed in clear with a fresh
//! random salt and wipes them (D18.4). The write-up ([`write_up`]) goes
//! through the export preview's secret check (D18.5).

use std::fmt;
use std::path::{Path, PathBuf};

use aemu_sdk::UserError;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use crate::assessment::{Pieces, fenced, local_time, md_text, stamp};

/// The largest pack read or written, in bytes.
pub const MAX_PACK_BYTES: usize = 1 << 20;
/// The most challenges in a pack.
pub const MAX_CHALLENGES: usize = 200;
/// The most hints per challenge.
pub const MAX_HINTS: usize = 3;
/// A hint's length, in bytes.
pub const MAX_HINT: usize = 2 * 1024;
/// A description's length (the lab's and each challenge's), in bytes.
pub const MAX_DESCRIPTION: usize = 8 * 1024;
/// The user's notes on one challenge, in bytes (longer notes are cut).
pub const MAX_CHALLENGE_NOTES: usize = 64 * 1024;
/// A title, author or app name, in characters.
pub const MAX_LINE: usize = 200;
/// The most apps a pack names.
pub const MAX_APPS: usize = 20;
/// An app's link, in bytes (shown as text only, never opened).
pub const MAX_LINK: usize = 2 * 1024;
/// A flag format, in characters (as long as a Highlights word may be).
pub const MAX_FLAG_FORMAT: usize = crate::highlights::MAX_WORD_CHARS;
/// A flag the author types, in bytes.
pub const MAX_FLAG: usize = 1024;
/// The salt's length in hex digits: at least this many...
pub const MIN_SALT_HEX: usize = 32;
/// ...and at most this many.
pub const MAX_SALT_HEX: usize = 128;
/// The pack format this version reads and writes.
pub const LAB_FORMAT: u32 = 1;
/// `lab.json`'s own version.
pub const LAB_VERSION: u32 = 1;
/// The lab's file in a workspace folder (and in a bundle).
pub const LAB_FILE: &str = "lab.json";
/// A lab pack's file extension.
pub const LAB_EXT: &str = "aemulab";
/// The largest `lab.json` read or written: the pack and every challenge's
/// notes, escaped.
pub const MAX_LAB_FILE_BYTES: u64 = 32 << 20;
/// A typed flag longer than this is only hashed, never matched against a
/// flag format.
const MAX_FORMAT_INPUT: usize = 64 * 1024;
/// The regex crate's size limits for a flag format (D18.1).
const REGEX_LIMIT: usize = 1 << 20;
/// The text the flag check gives a typed flag that only fits the format.
pub const LOOKS_LIKE_FLAG: &str = "Looks like a flag, but it's not this one";
/// The author dialog's advice (D18.2).
pub const FLAG_ADVICE: &str = "Make each flag long and random: a short flag's hash can be \
     guessed offline.";

/// Why a pack or a lab file was refused. The texts never quote a flag or
/// the pack's own text (only a checked challenge id).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LabError {
    #[error(
        "This lab pack holds a plain flag (a key named \"flag\"), so it wasn't loaded. A pack \
         keeps only each flag's hash."
    )]
    PlaintextFlag,
    #[error("Made for a newer version of the app (lab format {0})")]
    NewerFormat(u64),
    #[error("The {0} is too large")]
    TooLarge(&'static str),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
}

fn bad(text: impl Into<String>) -> LabError {
    LabError::Invalid(text.into())
}

/// An app a lab is about. The link is shown as selectable text with "Copy
/// link"; we never open it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabApp {
    pub name: String,
    #[serde(default)]
    pub link: String,
    #[serde(default)]
    pub note: String,
}

/// One challenge: its flag only as a hash.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// Lower-case hex of [`flag_hash`].
    pub flag_sha256: String,
    /// A regex a flag looks like; it never accepts one (D18.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag_format: Option<String>,
    #[serde(default)]
    pub hints: Vec<String>,
}

/// A lab pack (D18.1).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabPack {
    pub format: u32,
    pub title: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    /// At least [`MIN_SALT_HEX`] hex digits, used as written.
    pub salt: String,
    #[serde(default)]
    pub apps: Vec<LabApp>,
    #[serde(deserialize_with = "capped_challenges")]
    pub challenges: Vec<Challenge>,
}

impl fmt::Debug for LabApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LabApp(name: {} bytes, link: {} bytes, note: {} bytes)",
            self.name.len(),
            self.link.len(),
            self.note.len()
        )
    }
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Challenge")
            .field("id", &self.id.len())
            .field("title", &self.title.len())
            .field("description", &self.description.len())
            .field("flag_format", &self.flag_format.as_ref().map(String::len))
            .field("hints", &self.hints.len())
            .finish()
    }
}

impl fmt::Debug for LabPack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LabPack")
            .field("format", &self.format)
            .field("title", &self.title.len())
            .field("author", &self.author.len())
            .field("description", &self.description.len())
            .field("apps", &self.apps.len())
            .field("challenges", &self.challenges.len())
            .finish()
    }
}

/// Whether the JSON text `bytes` holds a key named `flag` (any case, its
/// name escaped or not) at any depth. One pass over the bytes, building
/// nothing: every string is skipped to its closing quote, and one followed
/// by `:` is a key. A key that could spell `flag` (at most 64 bytes with
/// its escapes) is decoded and compared. On text that isn't JSON it may
/// say yes; such text is refused either way.
fn has_flag_key(bytes: &[u8]) -> bool {
    /// "flag" with every character as `\uXXXX`, quoted, is 26 bytes.
    const MAX_KEY: usize = 64;
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) != Some(&b'"') {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while let Some(b) = bytes.get(i) {
            match b {
                b'\\' => i += 2,
                b'"' => break,
                _ => i += 1,
            }
        }
        // `i` is at the closing quote (or past the end).
        let end = i.min(bytes.len());
        i += 1;
        let mut j = i;
        while bytes
            .get(j)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            j += 1;
        }
        if bytes.get(j) == Some(&b':')
            && end - start < MAX_KEY
            && bytes
                .get(start..=end)
                .and_then(|raw| serde_json::from_slice::<String>(raw).ok())
                .is_some_and(|k| k.eq_ignore_ascii_case("flag"))
        {
            return true;
        }
    }
    false
}

/// The JSON text is an object (a struct could otherwise be read from an
/// array).
fn is_object(bytes: &[u8]) -> bool {
    bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
}

/// A challenge id: `[a-z0-9-]{1,32}`.
pub fn valid_challenge_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn is_hex(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A flag format compiled under the 1 MiB limits; `whole` anchors it so it
/// must match the whole text.
fn compile_format(pattern: &str, whole: bool) -> Result<regex::Regex, regex::Error> {
    let source = match whole {
        true => format!("^(?:{pattern})$"),
        false => pattern.to_owned(),
    };
    regex::RegexBuilder::new(&source)
        .size_limit(REGEX_LIMIT)
        .dfa_size_limit(REGEX_LIMIT)
        .build()
}

fn line_ok(text: &str) -> bool {
    text.chars().count() <= MAX_LINE
}

/// Checks a pack's rules (D18.1) and makes its hashes lower case.
fn check_pack(pack: &mut LabPack) -> Result<(), LabError> {
    if pack.format != LAB_FORMAT {
        return Err(bad("This isn't a lab pack this version reads"));
    }
    if pack.title.trim().is_empty() || !line_ok(&pack.title) {
        return Err(bad(format!(
            "The lab needs a title of 1 to {MAX_LINE} characters"
        )));
    }
    if !line_ok(&pack.author) {
        return Err(bad(format!(
            "The author is longer than {MAX_LINE} characters"
        )));
    }
    if pack.description.len() > MAX_DESCRIPTION {
        return Err(bad("The lab's description is longer than 8 KiB"));
    }
    if !(MIN_SALT_HEX..=MAX_SALT_HEX).contains(&pack.salt.len()) || !is_hex(&pack.salt) {
        return Err(bad(format!(
            "The salt must be {MIN_SALT_HEX} to {MAX_SALT_HEX} hex digits"
        )));
    }
    if pack.apps.len() > MAX_APPS {
        return Err(bad(format!("A lab names at most {MAX_APPS} apps")));
    }
    for (i, app) in pack.apps.iter().enumerate() {
        let n = i + 1;
        if !line_ok(&app.name) || app.link.len() > MAX_LINK || app.note.len() > MAX_HINT {
            return Err(bad(format!("App {n}'s name, link or note is too long")));
        }
    }
    if pack.challenges.is_empty() {
        return Err(bad("The lab has no challenges"));
    }
    if pack.challenges.len() > MAX_CHALLENGES {
        return Err(bad(format!(
            "A lab holds at most {MAX_CHALLENGES} challenges"
        )));
    }
    let mut seen = std::collections::HashSet::new();
    for (i, c) in pack.challenges.iter_mut().enumerate() {
        let n = i + 1;
        if !valid_challenge_id(&c.id) {
            return Err(bad(format!(
                "Challenge {n}'s id must be 1 to 32 of a-z, 0-9 and -"
            )));
        }
        if !seen.insert(c.id.clone()) {
            return Err(bad(format!("Two challenges have the id {}", c.id)));
        }
        let id = &c.id;
        if c.title.trim().is_empty() || !line_ok(&c.title) {
            return Err(bad(format!(
                "Challenge {id} needs a title of 1 to {MAX_LINE} characters"
            )));
        }
        if c.description.len() > MAX_DESCRIPTION {
            return Err(bad(format!(
                "Challenge {id}'s description is longer than 8 KiB"
            )));
        }
        if c.flag_sha256.len() != 64 || !is_hex(&c.flag_sha256) {
            return Err(bad(format!(
                "Challenge {id}'s flag hash isn't 64 hex digits"
            )));
        }
        c.flag_sha256.make_ascii_lowercase();
        if let Some(f) = &c.flag_format {
            let ok = f.chars().count() <= MAX_FLAG_FORMAT
                && compile_format(f, false).is_ok()
                && compile_format(f, true).is_ok();
            if !ok {
                return Err(bad(format!(
                    "Challenge {id}'s flag format isn't a regex this app accepts (at most \
                     {MAX_FLAG_FORMAT} characters, within the size limits)"
                )));
            }
        }
        if c.hints.len() > MAX_HINTS {
            return Err(bad(format!(
                "Challenge {id} has more than {MAX_HINTS} hints"
            )));
        }
        if c.hints.iter().any(|h| h.len() > MAX_HINT) {
            return Err(bad(format!(
                "A hint of challenge {id} is longer than 2 KiB"
            )));
        }
    }
    Ok(())
}

/// A pack's format number, read on its own: every other key is skipped as
/// it is read, nothing kept.
#[derive(Deserialize)]
struct FormatHead {
    format: Option<u64>,
}

/// `lab.json`'s version number, read the same way.
#[derive(Deserialize)]
struct VersionHead {
    version: Option<u64>,
}

/// A format number, checked: a newer one is refused as such.
fn check_format(number: Option<u64>, current: u32) -> Result<(), LabError> {
    match number {
        None | Some(0) => Err(bad("This isn't a lab pack (no format number)")),
        Some(n) if n > u64::from(current) => Err(LabError::NewerFormat(n)),
        Some(_) => Ok(()),
    }
}

/// A JSON list of at most `N` items: reading stops with an error at item
/// `N + 1`, before it is read into anything.
fn capped_list<'de, T, D, const N: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    struct Capped<T, const N: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for Capped<T, N> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a list of at most {N} items")
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Vec<T>, E> {
            Ok(Vec::new())
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while out.len() < N {
                match seq.next_element::<T>()? {
                    Some(item) => out.push(item),
                    None => return Ok(out),
                }
            }
            match seq.next_element::<serde::de::IgnoredAny>()? {
                None => Ok(out),
                Some(_) => Err(serde::de::Error::custom("too many items")),
            }
        }
    }
    d.deserialize_any(Capped::<T, N>(std::marker::PhantomData))
}

fn capped_challenges<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Challenge>, D::Error> {
    capped_list::<Challenge, D, MAX_CHALLENGES>(d)
}

fn capped_progress<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<ChallengeProgress>, D::Error> {
    capped_list::<ChallengeProgress, D, MAX_CHALLENGES>(d)
}

/// Reads a `.aemulab` pack (hostile input): at most [`MAX_PACK_BYTES`],
/// a JSON object, no key named `flag` anywhere, a newer format refused
/// ("Made for a newer version"), every rule of D18.1 checked; unknown keys
/// are skipped as they are read. No untyped tree is built; at most
/// [`MAX_CHALLENGES`] challenges are read.
pub fn parse_pack(bytes: &[u8]) -> Result<LabPack, LabError> {
    if bytes.len() > MAX_PACK_BYTES {
        return Err(LabError::TooLarge("lab pack"));
    }
    if !is_object(bytes) {
        return Err(bad("This isn't a lab pack"));
    }
    if has_flag_key(bytes) {
        return Err(LabError::PlaintextFlag);
    }
    let head: FormatHead = serde_json::from_slice(bytes)
        .map_err(|_| bad("This isn't a lab pack (no format number)"))?;
    check_format(head.format, LAB_FORMAT)?;
    let mut pack: LabPack = serde_json::from_slice(bytes)
        .map_err(|_| bad("This lab pack is damaged, missing a field or too long"))?;
    check_pack(&mut pack)?;
    Ok(pack)
}

/// The pack's bytes as [`save_pack`] writes them.
pub fn pack_to_json(pack: &LabPack) -> Result<Vec<u8>, LabError> {
    let bytes = serde_json::to_vec_pretty(pack).map_err(|e| LabError::Io(e.to_string()))?;
    if bytes.len() > MAX_PACK_BYTES {
        return Err(LabError::TooLarge("lab pack"));
    }
    Ok(bytes)
}

/// Lower-case hex of `sha256(salt ‖ ":" ‖ id ‖ ":" ‖ flag.trim())`, with
/// the salt as its hex text, as the author tool writes it. The buffer that
/// holds the flag is wiped.
pub fn flag_hash(salt: &str, id: &str, flag: &str) -> String {
    let flag = flag.trim();
    let mut input = Zeroizing::new(String::with_capacity(
        salt.len() + id.len() + flag.len() + 2,
    ));
    input.push_str(salt);
    input.push(':');
    input.push_str(id);
    input.push(':');
    input.push_str(flag);
    crate::view::sha256_hex(input.as_bytes())
}

/// What a typed flag is (D18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagCheck {
    Correct,
    /// It fits the challenge's flag format but isn't its flag
    /// ([`LOOKS_LIKE_FLAG`]).
    LooksLikeFlag,
    Wrong,
}

/// Checks `typed` against challenge `id`'s flag: its hash compared in
/// constant time. The flag format never accepts; it only tells
/// [`FlagCheck::LooksLikeFlag`] from [`FlagCheck::Wrong`]. An unknown
/// challenge is `Wrong`.
pub fn check_flag(pack: &LabPack, id: &str, typed: &str) -> FlagCheck {
    let Some(c) = pack.challenges.iter().find(|c| c.id == id) else {
        return FlagCheck::Wrong;
    };
    let got = flag_hash(&pack.salt, id, typed);
    if aws_lc_rs::constant_time::verify_slices_are_equal(got.as_bytes(), c.flag_sha256.as_bytes())
        .is_ok()
    {
        return FlagCheck::Correct;
    }
    let typed = typed.trim();
    let looks = typed.len() <= MAX_FORMAT_INPUT
        && c.flag_format
            .as_deref()
            .and_then(|f| compile_format(f, true).ok())
            .is_some_and(|re| re.is_match(typed));
    match looks {
        true => FlagCheck::LooksLikeFlag,
        false => FlagCheck::Wrong,
    }
}

/// One challenge's progress: never the typed text.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeProgress {
    pub id: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub solved_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub hints_revealed: u8,
    #[serde(default)]
    pub attempts: u32,
    /// The user's notes (autosaved; in the write-up).
    #[serde(default)]
    pub notes: String,
}

impl fmt::Debug for ChallengeProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeProgress")
            .field("id", &self.id.len())
            .field("solved", &self.solved_at.is_some())
            .field("hints_revealed", &self.hints_revealed)
            .field("attempts", &self.attempts)
            .field("notes", &self.notes.len())
            .finish()
    }
}

/// The progress of every challenge, in the pack's order.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LabProgress {
    pub challenges: Vec<ChallengeProgress>,
}

impl fmt::Debug for LabProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(&self.challenges).finish()
    }
}

/// A workspace's lab: the pack and its progress (`lab.json`).
#[derive(Clone, PartialEq, Eq)]
pub struct LabView {
    pub pack: LabPack,
    pub progress: LabProgress,
}

impl fmt::Debug for LabView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LabView")
            .field("pack", &self.pack)
            .field("progress", &self.progress)
            .finish()
    }
}

/// `lab.json` as read: the pack as its raw text (checked by
/// [`parse_pack`]), the progress as a capped typed list.
#[derive(Deserialize)]
struct LabFileIn<'a> {
    #[serde(borrow)]
    pack: &'a serde_json::value::RawValue,
    #[serde(default, deserialize_with = "capped_progress")]
    progress: Vec<ChallengeProgress>,
}

#[derive(Serialize)]
struct LabFileOut<'a> {
    version: u32,
    pack: &'a LabPack,
    progress: &'a [ChallengeProgress],
}

fn no_challenge() -> LabError {
    bad("There is no such challenge in this lab")
}

impl LabView {
    /// A pack with no progress.
    pub fn new(pack: LabPack) -> LabView {
        let challenges = pack
            .challenges
            .iter()
            .map(|c| ChallengeProgress {
                id: c.id.clone(),
                ..ChallengeProgress::default()
            })
            .collect();
        LabView {
            pack,
            progress: LabProgress { challenges },
        }
    }

    /// `pack` with this lab's progress kept for each challenge whose id and
    /// flag hash are unchanged under the same salt (a pack loaded again).
    pub fn with_new_pack(&self, pack: LabPack) -> LabView {
        let mut view = LabView::new(pack);
        if view.pack.salt != self.pack.salt {
            return view;
        }
        for (c, p) in view
            .pack
            .challenges
            .iter()
            .zip(&mut view.progress.challenges)
        {
            let old = self
                .pack
                .challenges
                .iter()
                .zip(&self.progress.challenges)
                .find(|(o, _)| o.id == c.id && o.flag_sha256 == c.flag_sha256);
            if let Some((_, old)) = old {
                *p = old.clone();
                p.hints_revealed = p.hints_revealed.min(hint_count(c));
            }
        }
        view
    }

    fn index(&self, id: &str) -> Result<usize, LabError> {
        self.pack
            .challenges
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(no_challenge)
    }

    /// Checks a typed flag (D18.2), counts the attempt and, when correct,
    /// marks the challenge solved at `now` (the first time). The typed text
    /// goes nowhere.
    pub fn submit(
        &mut self,
        id: &str,
        typed: &str,
        now: OffsetDateTime,
    ) -> Result<FlagCheck, LabError> {
        let i = self.index(id)?;
        let check = check_flag(&self.pack, id, typed);
        let p = self
            .progress
            .challenges
            .get_mut(i)
            .ok_or_else(no_challenge)?;
        p.attempts = p.attempts.saturating_add(1);
        if check == FlagCheck::Correct && p.solved_at.is_none() {
            p.solved_at = Some(now);
        }
        Ok(check)
    }

    /// Reveals challenge `id`'s next hint, in order; its index (from 0).
    pub fn reveal_hint(&mut self, id: &str) -> Result<usize, LabError> {
        let i = self.index(id)?;
        let total = self.pack.challenges.get(i).map_or(0, hint_count);
        let p = self
            .progress
            .challenges
            .get_mut(i)
            .ok_or_else(no_challenge)?;
        if p.hints_revealed >= total {
            return Err(bad("Every hint of this challenge is revealed"));
        }
        let index = usize::from(p.hints_revealed);
        p.hints_revealed += 1;
        Ok(index)
    }

    /// The hints of challenge `id` revealed so far, in order.
    pub fn revealed_hints(&self, id: &str) -> &[String] {
        let Ok(i) = self.index(id) else {
            return &[];
        };
        let n = self
            .progress
            .challenges
            .get(i)
            .map_or(0, |p| usize::from(p.hints_revealed));
        self.pack
            .challenges
            .get(i)
            .and_then(|c| c.hints.get(..n.min(c.hints.len())))
            .unwrap_or(&[])
    }

    /// Sets challenge `id`'s notes, cut at [`MAX_CHALLENGE_NOTES`] on a
    /// character boundary; whether they were cut.
    pub fn set_notes(&mut self, id: &str, text: &str) -> Result<bool, LabError> {
        let i = self.index(id)?;
        let p = self
            .progress
            .challenges
            .get_mut(i)
            .ok_or_else(no_challenge)?;
        let (kept, cut) = cut_at(text, MAX_CHALLENGE_NOTES);
        p.notes = kept.to_owned();
        Ok(cut)
    }

    /// Challenges solved.
    pub fn solved(&self) -> usize {
        self.progress
            .challenges
            .iter()
            .filter(|p| p.solved_at.is_some())
            .count()
    }

    /// Reads `lab.json` (hostile in an import): within
    /// [`MAX_LAB_FILE_BYTES`], no key named `flag`, a newer version
    /// refused, the pack checked as [`parse_pack`] checks it, and every
    /// progress entry checked (a known, unrepeated challenge, no more hints
    /// than it has, notes within their cap); any failure refuses the whole
    /// file. Challenges without an entry start with none.
    pub fn from_json(bytes: &[u8]) -> Result<LabView, LabError> {
        if bytes.len() as u64 > MAX_LAB_FILE_BYTES {
            return Err(LabError::TooLarge("lab file"));
        }
        let damaged = || bad("The lab file is damaged");
        if !is_object(bytes) {
            return Err(damaged());
        }
        if has_flag_key(bytes) {
            return Err(LabError::PlaintextFlag);
        }
        // Typed reads only: unknown keys are skipped as they are read, the
        // pack is kept as its raw text (held to the pack's own cap) and the
        // progress list stops at `MAX_CHALLENGES`.
        let head: VersionHead = serde_json::from_slice(bytes).map_err(|_| damaged())?;
        check_format(head.version, LAB_VERSION)?;
        let file: LabFileIn<'_> = serde_json::from_slice(bytes).map_err(|_| damaged())?;
        let pack = parse_pack(file.pack.get().as_bytes())?;
        let mut view = LabView::new(pack);
        let mut seen = std::collections::HashSet::new();
        for p in file.progress {
            let i = view.index(&p.id).map_err(|_| damaged())?;
            if !seen.insert(i) || p.notes.len() > MAX_CHALLENGE_NOTES {
                return Err(damaged());
            }
            let hints = view.pack.challenges.get(i).map_or(0, hint_count);
            if p.hints_revealed > hints {
                return Err(damaged());
            }
            if let Some(slot) = view.progress.challenges.get_mut(i) {
                *slot = p;
            }
        }
        Ok(view)
    }

    /// `lab.json`'s bytes (refused past [`MAX_LAB_FILE_BYTES`]).
    pub fn to_json(&self) -> Result<Vec<u8>, LabError> {
        let bytes = serde_json::to_vec_pretty(&LabFileOut {
            version: LAB_VERSION,
            pack: &self.pack,
            progress: &self.progress.challenges,
        })
        .map_err(|e| LabError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_LAB_FILE_BYTES {
            return Err(LabError::TooLarge("lab file"));
        }
        Ok(bytes)
    }
}

fn hint_count(c: &Challenge) -> u8 {
    u8::try_from(c.hints.len()).unwrap_or(u8::MAX)
}

/// The longest prefix of `text` of at most `max` bytes on a character
/// boundary, and whether anything was cut.
fn cut_at(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text.get(..end).unwrap_or_default(), true)
}

/// A challenge in the author tool: its flag is in [`PackDraft::flags`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DraftChallenge {
    pub id: String,
    pub title: String,
    pub description: String,
    pub flag_format: Option<String>,
    pub hints: Vec<String>,
}

impl fmt::Debug for DraftChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DraftChallenge")
            .field("id", &self.id.len())
            .field("title", &self.title.len())
            .field("hints", &self.hints.len())
            .finish()
    }
}

/// The author tool's form (D18.4): `flags[i]` is challenge `i`'s flag in
/// clear, wiped on drop and by [`build_pack`].
#[derive(Clone, Default)]
pub struct PackDraft {
    pub title: String,
    pub author: String,
    pub description: String,
    pub apps: Vec<LabApp>,
    pub challenges: Vec<DraftChallenge>,
    pub flags: Vec<Zeroizing<String>>,
}

impl fmt::Debug for PackDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackDraft")
            .field("title", &self.title.len())
            .field("author", &self.author.len())
            .field("description", &self.description.len())
            .field("apps", &self.apps.len())
            .field("challenges", &self.challenges)
            .field("flags", &self.flags.len())
            .finish()
    }
}

/// Hashes the draft's flags with a fresh salt and makes the pack; every
/// flag is wiped and dropped from `draft`, whatever the outcome.
pub(crate) fn hash_draft(draft: &mut PackDraft) -> Result<LabPack, LabError> {
    let result = hash_flags(draft);
    for f in &mut draft.flags {
        f.zeroize();
    }
    draft.flags.clear();
    result
}

fn hash_flags(draft: &PackDraft) -> Result<LabPack, LabError> {
    if draft.flags.len() != draft.challenges.len() {
        return Err(bad("Give each challenge a flag"));
    }
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| LabError::Io("the random number generator failed".into()))?;
    let salt: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut challenges = Vec::with_capacity(draft.challenges.len());
    for (c, flag) in draft.challenges.iter().zip(&draft.flags) {
        let n = challenges.len() + 1;
        let flag = flag.trim();
        if flag.is_empty() || flag.len() > MAX_FLAG {
            return Err(bad(format!(
                "Challenge {n}'s flag must be 1 to {MAX_FLAG} bytes"
            )));
        }
        let fits = c.flag_format.as_deref().map(|f| {
            compile_format(f, true)
                .map(|re| re.is_match(flag))
                .unwrap_or(false)
        });
        if fits == Some(false) {
            return Err(bad(format!(
                "Challenge {n}'s flag doesn't fit its flag format"
            )));
        }
        challenges.push(Challenge {
            id: c.id.clone(),
            title: c.title.clone(),
            description: c.description.clone(),
            flag_sha256: flag_hash(&salt, &c.id, flag),
            flag_format: c.flag_format.clone().filter(|f| !f.is_empty()),
            hints: c.hints.clone(),
        });
    }
    let mut pack = LabPack {
        format: LAB_FORMAT,
        title: draft.title.trim().to_owned(),
        author: draft.author.trim().to_owned(),
        description: draft.description.clone(),
        salt,
        apps: draft.apps.clone(),
        challenges,
    };
    check_pack(&mut pack)?;
    Ok(pack)
}

/// Makes a pack from the author tool's form (D18.4): each flag hashed with
/// a fresh random 16-byte salt (32 hex digits, `aws_lc_rs::rand`), and
/// wiped.
pub fn build_pack(mut draft: PackDraft) -> Result<LabPack, LabError> {
    hash_draft(&mut draft)
}

/// [`build_pack`], then writes the pack to `dest` owner-only (a file there
/// is replaced whole, a link there replaced, never followed). It is read
/// back first, so what is written always loads.
pub fn save_pack(draft: PackDraft, dest: &Path) -> Result<LabPack, LabError> {
    let pack = build_pack(draft)?;
    let bytes = pack_to_json(&pack)?;
    if parse_pack(&bytes)? != pack {
        return Err(LabError::Io("the pack didn't read back as written".into()));
    }
    crate::proxy::write_replacing(dest, |out| {
        std::io::Write::write_all(out, &bytes).map_err(|e| e.to_string())
    })
    .map_err(LabError::Io)?;
    Ok(pack)
}

/// What the write-up would leave out: each secret-looking piece of text by
/// its number and the first secret rule it matches, and what it is in words
/// (`labels`, same order; never the text).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteUpPreview {
    pub secret_looking: Vec<(usize, &'static str)>,
    pub labels: Vec<String>,
}

/// Text from the pack or the user, one line, at most this many characters.
const WRITE_UP_LINE: usize = 400;

fn render_write_up(view: &LabView, pieces: &mut Pieces<'_>) -> String {
    let pack = &view.pack;
    let title = pieces.put(&pack.title, "The lab's title", |t| {
        md_text(t, WRITE_UP_LINE)
    });
    let mut md = format!("# Write-up: {title}\n\n");
    if !pack.author.trim().is_empty() {
        let author = pieces.put(&pack.author, "The lab's author", |t| {
            md_text(t, WRITE_UP_LINE)
        });
        md.push_str(&format!("- Lab by: {author}\n"));
    }
    md.push_str(&format!(
        "- Solved: {} of {}\n",
        view.solved(),
        pack.challenges.len()
    ));
    for (i, (c, p)) in pack
        .challenges
        .iter()
        .zip(&view.progress.challenges)
        .enumerate()
    {
        let n = i + 1;
        let title = pieces.put(&c.title, &format!("Challenge {n}'s title"), |t| {
            md_text(t, WRITE_UP_LINE)
        });
        md.push_str(&format!("\n## {n}. {title}\n\n"));
        match p.solved_at {
            Some(at) => md.push_str(&format!(
                "- Status: Solved\n- Solved: {}\n",
                stamp(local_time(at))
            )),
            None => md.push_str("- Status: Open\n"),
        }
        md.push_str(&format!(
            "- Hints used: {} of {}\n- Attempts: {}\n",
            p.hints_revealed,
            c.hints.len(),
            p.attempts
        ));
        let notes = crate::sanitize_text(p.notes.trim_end());
        if notes.trim().is_empty() {
            md.push_str("\nNo notes.\n");
        } else {
            let block = pieces.put(&notes, &format!("Your notes on challenge {n}"), fenced);
            md.push_str(&format!("\n{block}\n"));
        }
    }
    md
}

/// The write-up's secret check, as the export preview judges notes.
pub fn write_up_preview(view: &LabView) -> WriteUpPreview {
    let mut pieces = Pieces::new(&[]);
    render_write_up(view, &mut pieces);
    WriteUpPreview {
        secret_looking: pieces.secret_looking,
        labels: pieces.labels,
    }
}

/// The write-up (D18.5) as Markdown, in challenge order: each challenge's
/// title, status, solved time (24-hour, with its UTC offset), hints used,
/// attempts and the user's notes as written. Text from the pack is
/// escaped; a piece that looks like a secret is left out unless its number
/// (from [`write_up_preview`]) is in `include`. Never a flag or a hash.
pub fn write_up_with(view: &LabView, include: &[usize]) -> String {
    let mut pieces = Pieces::new(include);
    render_write_up(view, &mut pieces)
}

/// [`write_up_with`] leaving every secret-looking piece out.
pub fn write_up(pack: &LabPack, progress: &LabProgress) -> String {
    let view = LabView {
        pack: pack.clone(),
        progress: progress.clone(),
    };
    write_up_with(&view, &[])
}

/// The assessment report's lab section (D10.3): the lab, how many
/// challenges are solved, and each challenge's status, hints used and
/// attempts. Notes stay in the write-up.
pub(crate) fn report_section(view: &LabView, pieces: &mut Pieces<'_>) -> String {
    let pack = &view.pack;
    let title = pieces.put(&pack.title, "The lab's title", |t| {
        md_text(t, WRITE_UP_LINE)
    });
    let mut md = format!(
        "- Lab: {title}\n- Solved {} of {}\n",
        view.solved(),
        pack.challenges.len()
    );
    for (i, (c, p)) in pack
        .challenges
        .iter()
        .zip(&view.progress.challenges)
        .enumerate()
    {
        let n = i + 1;
        let title = pieces.put(&c.title, &format!("Lab challenge {n}'s title"), |t| {
            md_text(t, WRITE_UP_LINE)
        });
        let status = match p.solved_at {
            Some(at) => format!("Solved {}", stamp(local_time(at))),
            None => "Open".to_owned(),
        };
        md.push_str(&format!(
            "  - {title}: {status} (hints used {} of {}, {} attempts)\n",
            p.hints_revealed,
            c.hints.len(),
            p.attempts
        ));
    }
    md
}

/// A lab answer (`Event::Lab`).
#[derive(Clone, PartialEq)]
pub enum LabUpdate {
    /// The workspace's lab as it is now (after Load lab, a submit, a hint,
    /// a notes save, and with `WorkspaceCommand::Details`).
    Loaded(LabView),
    /// The outcome of `WorkspaceCommand::SubmitFlag` (sent before the
    /// `Loaded` with the new progress).
    Flag(FlagCheck),
    /// Hint `index` (from 0) of `challenge` is revealed.
    Hint {
        challenge: String,
        index: usize,
    },
    /// The write-up or a lab pack was saved at this path.
    Saved(PathBuf),
    Failed(UserError),
}

impl fmt::Debug for LabUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LabUpdate::Loaded(view) => f.debug_tuple("Loaded").field(view).finish(),
            LabUpdate::Flag(check) => f.debug_tuple("Flag").field(check).finish(),
            LabUpdate::Hint { challenge, index } => f
                .debug_struct("Hint")
                .field("challenge", &challenge.len())
                .field("index", index)
                .finish(),
            LabUpdate::Saved(path) => f
                .debug_tuple("Saved")
                .field(&format!("<{} bytes>", path.as_os_str().len()))
                .finish(),
            LabUpdate::Failed(e) => f.debug_tuple("Failed").field(&e.title.len()).finish(),
        }
    }
}

/// The title of a lab that couldn't be loaded.
pub const LAB_LOAD_FAILED: &str = "Couldn't load the lab";
/// The title of a flag that couldn't be checked.
pub const FLAG_CHECK_FAILED: &str = "Couldn't check the flag";
/// The title of a hint that couldn't be revealed.
pub const HINT_FAILED: &str = "Couldn't reveal the hint";
/// The title of lab notes that couldn't be saved.
pub const LAB_NOTES_FAILED: &str = "Couldn't save the lab notes";
/// The title of a write-up that couldn't be saved.
pub const WRITE_UP_FAILED: &str = "Couldn't save the write-up";
/// The title of a lab pack that couldn't be saved.
pub const PACK_SAVE_FAILED: &str = "Couldn't save the lab pack";

#[cfg(test)]
#[path = "lab_tests.rs"]
mod tests;
