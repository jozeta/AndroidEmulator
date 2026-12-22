//! The workbench's Strings search and "Find likely secrets" (decision 14 of
//! the M6 plan) over the session's code index: every DEX string, class and
//! method, every resource string value (T4's `build_code_index`) and every
//! native library's strings (added here), built once per session as its
//! heavy build.
//!
//! - **Queries:** a substring (case-insensitive unless asked), a regular
//!   expression (the `regex` crate: linear time, 1 MiB size limits), each
//!   at most [`MAX_PATTERN_BYTES`] and never one that matches empty text,
//!   or the secret rules (`secrets::scan_all`).
//! - **Results:** at most [`MAX_CODE_HITS`] hits (`more` past it), each
//!   with a plain snippet of at most [`MAX_SNIPPET_CHARS`] characters around
//!   its first match, the match ranges and the secret ranges inside the
//!   snippet (byte ranges of the snippet as returned, after it was made
//!   plain), never a copy of a secret elsewhere. Strings and classes carry
//!   their xref key for Find uses, within [`MAX_HIT_KEY_BYTES`] per answer.
//! - **Renamed names** (M7 D13.2): a class or method the user (or a
//!   mapping) renamed is found by its new name too, as a hit placed
//!   "Renamed (was …)" or "From mapping (was …)" whose key is the real one;
//!   its real name is in the index as before, so both names match. Fields
//!   aren't in the index, so their new names aren't searched.
//! - **Time:** the search checks its 30 s limit as it goes and answers what
//!   it found with a note.
//! - Nothing from the index or the results is logged; `Debug` shows
//!   lengths.
#![deny(clippy::indexing_slicing)]

use super::code::{
    Build, CodeState, ensure, ensure_inline, guarded, on_session, plain, text_bytes,
};
use super::session::Session;
use super::{WorkbenchId, WorkbenchUpdate};
use crate::annotations::Annotations;
use crate::state::{SharedCore, uerr};
use aemu_apk::{
    CodeEntry, CodeKind, Framework, MAX_STR_KEY_TEXT, RenameOrigin, XrefTarget, build_code_index,
    detect_frameworks_in, java_class_name, java_type,
};
use aemu_sdk::UserError;
use regex::{Regex, RegexBuilder};
use std::fmt;
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Most hits one search answers.
pub const MAX_CODE_HITS: usize = 2_000;
/// Longest search text or expression, in bytes.
pub const MAX_PATTERN_BYTES: usize = 1 << 10;
/// Longest snippet, in characters.
pub const MAX_SNIPPET_CHARS: usize = 512;
/// Most bytes of xref keys one answer carries.
pub const MAX_HIT_KEY_BYTES: usize = 16 << 20;
/// How much of a snippet comes before its first match, in characters.
const LEAD_CHARS: usize = 128;
/// Most match (or secret) ranges kept per hit.
const MAX_RANGES: usize = 64;
/// The regex engine's size limits.
const REGEX_LIMIT: usize = 1 << 20;
/// The longest one search runs.
const SEARCH_LIMIT: Duration = Duration::from_secs(30);
/// Entries searched between two looks at the clock.
const TIME_EVERY: usize = 1_024;
/// Most bytes of native strings the index takes, over every library.
const MAX_NATIVE_INDEX_TEXT: usize = 64 << 20;

/// Which kinds of entries a search looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchKinds {
    pub strings: bool,
    pub classes: bool,
    pub methods: bool,
    pub resources: bool,
    pub native: bool,
}

impl SearchKinds {
    pub const ALL: SearchKinds = SearchKinds {
        strings: true,
        classes: true,
        methods: true,
        resources: true,
        native: true,
    };

    fn wants(&self, kind: CodeKind) -> bool {
        match kind {
            CodeKind::String => self.strings,
            CodeKind::Class => self.classes,
            CodeKind::Method => self.methods,
            CodeKind::Resource => self.resources,
            CodeKind::NativeString => self.native,
        }
    }
}

/// What a search looks for.
#[derive(Clone, PartialEq, Eq)]
pub enum CodeQuery {
    Text {
        text: String,
        case_sensitive: bool,
    },
    Regex(String),
    /// The secret rules ("Find likely secrets").
    Secrets,
}

impl fmt::Debug for CodeQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodeQuery::Text {
                text,
                case_sensitive,
            } => write!(
                f,
                "Text({} bytes, case_sensitive: {case_sensitive})",
                text.len()
            ),
            CodeQuery::Regex(p) => write!(f, "Regex({} bytes)", p.len()),
            CodeQuery::Secrets => write!(f, "Secrets"),
        }
    }
}

/// A search: its query and the kinds it looks at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSearch {
    pub query: CodeQuery,
    pub kinds: SearchKinds,
}

/// One hit. `snippet` is plain text; `matches` and `secrets` are byte
/// ranges of it. `start_cut`/`end_cut` say the entry goes on before or
/// after the snippet. `key` is the xref query for Find uses (strings and
/// classes; raw, never shown).
#[derive(Clone, PartialEq, Eq)]
pub struct CodeHit {
    pub kind: CodeKind,
    pub snippet: String,
    pub place: String,
    pub defined: bool,
    pub matches: Vec<Range<usize>>,
    pub secrets: Vec<Range<usize>>,
    pub start_cut: bool,
    pub end_cut: bool,
    pub key: Option<XrefTarget>,
}

impl fmt::Debug for CodeHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CodeHit({:?}, snippet: {} bytes, place: {} bytes, matches: {}, secrets: {}, key: {:?})",
            self.kind,
            self.snippet.len(),
            self.place.len(),
            self.matches.len(),
            self.secrets.len(),
            self.key
        )
    }
}

/// A search's answer: the hits in index order, `more` when there were
/// more than [`MAX_CODE_HITS`] (or the time limit stopped it), and notes
/// (plain) on what the index or the search left out.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CodeResults {
    pub hits: Vec<CodeHit>,
    pub more: bool,
    pub notes: Vec<String>,
}

impl fmt::Debug for CodeResults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CodeResults({} hits, more: {}, {} notes)",
            self.hits.len(),
            self.more,
            self.notes.len()
        )
    }
}

/// The workbench's counts, for its Summary and the App report.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WorkbenchSummary {
    pub dex_files: u32,
    pub classes: u32,
    pub methods: u32,
    pub libs: u32,
    pub jni_exports: u32,
    /// Index entries the secret rules match.
    pub likely_secrets: u32,
    /// DEX entries Android doesn't load (found by their magic, or named
    /// past a gap in `classesN.dex`), as plain `<apk>!/<name>` places.
    /// Searchable and openable, but not in the class list.
    pub not_loaded: Vec<String>,
    /// The frameworks the session's APKs, taken together, were built with
    /// (F3); `framework_note` gives each one's note.
    pub frameworks: Vec<Framework>,
}

impl fmt::Debug for WorkbenchSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkbenchSummary")
            .field("dex_files", &self.dex_files)
            .field("classes", &self.classes)
            .field("methods", &self.methods)
            .field("libs", &self.libs)
            .field("jni_exports", &self.jni_exports)
            .field("likely_secrets", &self.likely_secrets)
            .field("not_loaded", &self.not_loaded.len())
            .field("frameworks", &self.frameworks)
            .finish()
    }
}

/// The session's search index.
pub(crate) struct SearchIndex {
    entries: Vec<CodeEntry>,
    notes: Vec<String>,
    likely_secrets: u32,
}

fn search_index_bytes(index: &SearchIndex) -> u64 {
    (index.entries.capacity() * std::mem::size_of::<CodeEntry>()) as u64
        + text_bytes(
            index
                .entries
                .iter()
                .flat_map(|e| [e.text.as_str(), e.place.as_str()]),
        )
        + text_bytes(index.notes.iter().map(String::as_str))
}

fn search_slot(c: &CodeState) -> &Mutex<Option<Arc<SearchIndex>>> {
    &c.search
}

fn bad(title: &str) -> UserError {
    uerr(title, "Change the search text.", "")
}

/// What a search matches with.
enum Matcher {
    Regex(Regex),
    Secrets,
}

impl Matcher {
    fn new(query: &CodeQuery) -> Result<Matcher, UserError> {
        let (pattern, case_insensitive) = match query {
            CodeQuery::Secrets => return Ok(Matcher::Secrets),
            CodeQuery::Text {
                text,
                case_sensitive,
            } => {
                if text.len() > MAX_PATTERN_BYTES {
                    return Err(bad("The search text is longer than 1 KiB"));
                }
                (regex::escape(text), !case_sensitive)
            }
            CodeQuery::Regex(p) => {
                if p.len() > MAX_PATTERN_BYTES {
                    return Err(bad("The search text is longer than 1 KiB"));
                }
                (p.clone(), false)
            }
        };
        if pattern.is_empty() {
            return Err(bad("Type something to search for"));
        }
        let re = RegexBuilder::new(&pattern)
            .case_insensitive(case_insensitive)
            .size_limit(REGEX_LIMIT)
            .dfa_size_limit(REGEX_LIMIT)
            .build()
            .map_err(|e| {
                // The error text quotes the pattern: say only what is wrong.
                let why = match e {
                    regex::Error::CompiledTooBig(_) => "The expression is too large.",
                    _ => "Check the expression's syntax.",
                };
                uerr("That regular expression isn't valid", why, "")
            })?;
        if re.is_match("") {
            return Err(bad("That expression matches empty text"));
        }
        Ok(Matcher::Regex(re))
    }

    /// The first match in `text`, if any.
    fn first(&self, text: &str) -> Option<Range<usize>> {
        match self {
            Matcher::Regex(re) => re.find(text).map(|m| m.range()),
            Matcher::Secrets => crate::secrets::scan_all(text, 1)
                .0
                .first()
                .map(|h| h.start..h.end),
        }
    }
}

// ---- the index ----

/// Adds each native library's strings to `index` (one library read at a
/// time), within `MAX_NATIVE_INDEX_TEXT`.
fn add_native(s: &Session, index: &mut aemu_apk::CodeIndex, deadline: Instant) {
    let list = match ensure_inline(
        s,
        super::native::native_slot,
        (super::native::LIST_ESTIMATE, super::native::list_bytes),
        || super::native::build_list(s),
    ) {
        Ok(list) => list,
        Err(e) => {
            index.notes.push(format!("Native libraries: {}", e.title));
            return;
        }
    };
    let mut text = 0usize;
    for lib in &list.libs {
        let Ok(info) = &lib.info else { continue };
        if Instant::now() > deadline || text >= MAX_NATIVE_INDEX_TEXT {
            index.notes.push(
                "Native strings: not every library's strings were indexed (size or time limit)."
                    .to_string(),
            );
            return;
        }
        if s.is_closed() {
            return;
        }
        let Ok(_reading) = super::code::reserve(s, super::native::read_estimate(lib)) else {
            index.notes.push(format!(
                "{}!/{}: not indexed (not enough memory)",
                lib.apk, lib.entry
            ));
            continue;
        };
        let Ok(bytes) = super::native::lib_bytes(s, lib) else {
            index.notes.push(format!(
                "{}!/{}: couldn't be read again",
                lib.apk, lib.entry
            ));
            continue;
        };
        let Ok(found) = guarded(|| aemu_apk::native_strings(&bytes, info)) else {
            continue;
        };
        if found.unreadable {
            index.notes.push(format!(
                "{}!/{}: the strings are unreadable",
                lib.apk, lib.entry
            ));
        }
        for (addr, string) in found.strings {
            let place = format!("{}!/{} @{addr:#x}", lib.apk, lib.entry);
            let more = string.len().saturating_add(place.len());
            if text.saturating_add(more) > MAX_NATIVE_INDEX_TEXT {
                break;
            }
            text += more;
            index.entries.push(CodeEntry {
                kind: CodeKind::NativeString,
                text: string,
                place,
                defined: true,
            });
        }
    }
}

fn build_index(s: &Session, deadline: Instant) -> Result<SearchIndex, UserError> {
    let apks = s.apk_files();
    let list: Vec<(String, &Path)> = apks
        .iter()
        .map(|(label, path)| (label.clone(), path.as_path()))
        .collect();
    let mut index = guarded(|| build_code_index(&list))?;
    add_native(s, &mut index, deadline);
    let likely = index
        .entries
        .iter()
        .filter(|e| !crate::secrets::scan_all(&e.text, 1).0.is_empty())
        .count();
    let mut notes = Vec::new();
    if index.truncated {
        notes.push("The index stopped at its size limit; some code isn't searched.".to_string());
    }
    notes.extend(index.notes.iter().map(|n| plain(n)));
    index.entries.shrink_to_fit();
    Ok(SearchIndex {
        entries: index.entries,
        notes,
        likely_secrets: u32::try_from(likely).unwrap_or(u32::MAX),
    })
}

async fn search_index(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
) -> Result<Arc<SearchIndex>, UserError> {
    let build = Build {
        slot: search_slot,
        note: "Indexing the app's code and strings (first time only)",
        estimate: index_estimate(s),
        kept: search_index_bytes,
    };
    ensure(core, s, at, build, build_index).await
}

/// The code index: its text cap (or less for a small app), the native
/// strings' cap, the DEX file the builder holds at once, and overhead.
pub(super) fn index_estimate(s: &Session) -> u64 {
    let dex: u64 = s
        .dex_rows()
        .iter()
        .filter_map(|(row, _, _)| s.row_size(*row))
        .fold(0, u64::saturating_add);
    let largest = s
        .dex_rows()
        .iter()
        .filter_map(|(row, _, _)| s.row_size(*row))
        .max()
        .unwrap_or(0)
        .min(aemu_apk::MAX_DEX_BYTES as u64);
    let text = dex
        .saturating_mul(2)
        .min(aemu_apk::MAX_INDEX_TEXT as u64)
        .max(16 << 20);
    text.saturating_add(MAX_NATIVE_INDEX_TEXT as u64)
        .saturating_add(largest.saturating_mul(4))
}

// ---- hits ----

/// The snippet window around a match starting at `at`: up to
/// `LEAD_CHARS` characters before it, `MAX_SNIPPET_CHARS` in all.
fn window(text: &str, at: usize) -> Range<usize> {
    let before = text.get(..at).unwrap_or_default();
    let start = before
        .char_indices()
        .rev()
        .nth(LEAD_CHARS - 1)
        .map_or(0, |(i, _)| i);
    let rest = text.get(start..).unwrap_or_default();
    let end = rest
        .char_indices()
        .nth(MAX_SNIPPET_CHARS)
        .map_or(text.len(), |(i, _)| start + i);
    start..end
}

/// `raw` made plain one character at a time through `sanitize_line`, with
/// each list of byte ranges of `raw` moved onto the plain text.
fn plain_with_ranges(raw: &str, lists: [&[Range<usize>]; 2]) -> (String, [Vec<Range<usize>>; 2]) {
    let mut out = String::with_capacity(raw.len());
    // (raw offset, plain offset) at each character start, then the end.
    let mut map: Vec<(usize, usize)> = Vec::with_capacity(raw.len().min(4 * MAX_SNIPPET_CHARS));
    let mut buf = [0u8; 4];
    for (i, c) in raw.char_indices() {
        map.push((i, out.len()));
        out.push_str(&aemu_adb::sanitize_line(c.encode_utf8(&mut buf), false));
    }
    map.push((raw.len(), out.len()));
    let at = |off: usize| {
        let i = map.partition_point(|&(r, _)| r < off);
        map.get(i).map_or(out.len(), |&(_, p)| p)
    };
    let moved = lists.map(|list| {
        list.iter()
            .map(|r| at(r.start)..at(r.end))
            .filter(|r| r.start < r.end)
            .collect()
    });
    (out, moved)
}

/// `ranges` of the whole text clipped to `win`, relative to it.
fn clip(ranges: &[Range<usize>], win: &Range<usize>) -> Vec<Range<usize>> {
    ranges
        .iter()
        .filter(|r| r.start < win.end && r.end > win.start)
        .map(|r| r.start.max(win.start) - win.start..r.end.min(win.end) - win.start)
        .collect()
}

/// How far past a snippet's window the secret rules look (longer than any
/// rule's match), so a secret crossing the window's edge is still found.
const SECRET_REACH: usize = 4096;
/// Most secret ranges taken from the text around one snippet.
const MAX_SCANNED_SECRETS: usize = 10_000;

fn floor_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn ceil_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

fn hit(e: &CodeEntry, first: &Range<usize>, matcher: &Matcher, keys: &mut usize) -> CodeHit {
    let win = window(&e.text, first.start);
    let raw = e.text.get(win.clone()).unwrap_or_default();
    // Only the text around the window is scanned (from a whitespace at
    // least `SECRET_REACH` before it, so a long token crossing into the
    // window is read whole), and the cap applies to the window's own
    // ranges: earlier secrets can't use it up.
    let back = floor_boundary(&e.text, win.start.saturating_sub(SECRET_REACH));
    let lo = e
        .text
        .get(..back)
        .and_then(|t| t.rfind(char::is_whitespace))
        .unwrap_or(0);
    let hi = ceil_boundary(&e.text, win.end.saturating_add(SECRET_REACH));
    let around = e.text.get(lo..hi).unwrap_or_default();
    let mut secrets_all: Vec<Range<usize>> = crate::secrets::scan_all(around, MAX_SCANNED_SECRETS)
        .0
        .into_iter()
        .map(|h| h.start + lo..h.end + lo)
        .collect();
    // What the redaction hides over the whole entry, a private key's PEM
    // block included (no `SECRET_RULES` rule covers its body): a window
    // that starts inside the body has no BEGIN line of its own.
    secrets_all.extend(
        crate::secrets::redaction_ranges(&e.text)
            .into_iter()
            .map(|(s, end)| s..end),
    );
    let mut clipped = clip(&secrets_all, &win);
    clipped.sort_unstable_by_key(|r| (r.start, r.end));
    let mut secrets: Vec<Range<usize>> = Vec::new();
    for r in clipped {
        match secrets.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => secrets.push(r),
        }
    }
    secrets.truncate(MAX_RANGES);
    let matches = match matcher {
        Matcher::Regex(re) => {
            let mut found: Vec<Range<usize>> = re
                .find_iter(raw)
                .map(|m| m.range())
                .filter(|r| !r.is_empty())
                .take(MAX_RANGES)
                .collect();
            if found.is_empty() {
                // The match runs past the window: show what of it fits.
                found = clip(std::slice::from_ref(first), &win);
            }
            found
        }
        Matcher::Secrets => secrets.clone(),
    };
    let (snippet, [matches, secrets]) = plain_with_ranges(raw, [&matches, &secrets]);
    let key = match e.kind {
        CodeKind::String if e.text.len() <= MAX_STR_KEY_TEXT => {
            Some(XrefTarget::Str(e.text.clone()))
        }
        CodeKind::Class => Some(XrefTarget::Class(format!("L{};", e.text.replace('.', "/")))),
        _ => None,
    }
    .filter(|k| {
        let len = match k {
            XrefTarget::Str(t) | XrefTarget::Class(t) => t.len(),
            XrefTarget::Method(t) | XrefTarget::Field(t) => t.len(),
        };
        let fits = keys.saturating_add(len) <= MAX_HIT_KEY_BYTES;
        if fits {
            *keys += len;
        }
        fits
    });
    CodeHit {
        kind: e.kind,
        snippet,
        place: plain(&e.place),
        defined: e.defined,
        matches,
        secrets,
        start_cut: win.start > 0,
        end_cut: win.end < e.text.len(),
        key,
    }
}

/// The parameter and return descriptors of `(params)ret`, as Java types.
fn proto_java(proto: &str) -> Option<(Vec<String>, String)> {
    let inner = proto.strip_prefix('(')?;
    let (params, ret) = inner.split_once(')')?;
    let mut out = Vec::new();
    let mut rest = params;
    while !rest.is_empty() {
        let dims = rest.bytes().take_while(|b| *b == b'[').count();
        let after = rest.get(dims..)?;
        let len = match after.as_bytes().first()? {
            b'L' => after.find(';')?.checked_add(1)?,
            _ => 1,
        };
        let end = dims.checked_add(len)?;
        out.push(java_type(rest.get(..end)?));
        rest = rest.get(end..)?;
    }
    Some((out, java_type(ret)))
}

/// A class's Java name: its new one when renamed.
fn class_shown(notes: &Annotations, desc: &str) -> String {
    notes
        .renames
        .class(desc)
        .map(str::to_owned)
        .or_else(|| java_class_name(desc))
        .unwrap_or_else(|| desc.to_owned())
}

/// A renamed method as the index writes methods (`Cls.name(params): ret`)
/// with its new name, and its real `Cls.name`.
fn renamed_method(notes: &Annotations, key: &str, new: &str) -> Option<(String, String)> {
    let (class, rest) = key.split_once("->")?;
    let open = rest.find('(')?;
    let (name, proto) = rest.split_at(open);
    let (params, ret) = proto_java(proto)?;
    let text = format!(
        "{}.{new}({}): {ret}",
        class_shown(notes, class),
        params.join(", ")
    );
    let real = java_class_name(class).unwrap_or_else(|| class.to_owned());
    Some((text, format!("{real}.{name}")))
}

/// The renamed classes and methods whose new names match, first (in key
/// order), each keyed by its real key.
fn rename_hits(
    notes: &Annotations,
    kinds: SearchKinds,
    matcher: &Matcher,
    out: &mut CodeResults,
    keys: &mut usize,
) {
    let mut items: Vec<(CodeKind, &str, String, String, RenameOrigin)> = Vec::new();
    if kinds.classes {
        for (desc, (new, origin)) in &notes.renames.classes {
            let real = java_class_name(desc).unwrap_or_else(|| desc.clone());
            items.push((CodeKind::Class, desc, new.clone(), real, *origin));
        }
    }
    if kinds.methods {
        for (key, (new, origin)) in &notes.renames.methods {
            if let Some((text, real)) = renamed_method(notes, key, new) {
                items.push((CodeKind::Method, key, text, real, *origin));
            }
        }
    }
    items.sort_unstable_by(|a, b| a.1.cmp(b.1));
    for (kind, key, text, real, origin) in items {
        let Some(first) = matcher.first(&text) else {
            continue;
        };
        if out.hits.len() == MAX_CODE_HITS {
            out.more = true;
            return;
        }
        let from = match origin {
            RenameOrigin::User => "Renamed",
            RenameOrigin::Mapping => "From mapping",
        };
        let e = CodeEntry {
            // Built as a method entry so `hit` makes no key of the new name.
            kind: CodeKind::Method,
            text,
            place: format!("{from} (was {real})"),
            defined: true,
        };
        let mut h = hit(&e, &first, matcher, keys);
        h.kind = kind;
        if keys.saturating_add(key.len()) <= MAX_HIT_KEY_BYTES {
            *keys += key.len();
            h.key = Some(match kind {
                CodeKind::Class => XrefTarget::Class(key.to_owned()),
                _ => XrefTarget::Method(key.to_owned()),
            });
        }
        out.hits.push(h);
    }
}

fn find(
    index: &SearchIndex,
    kinds: SearchKinds,
    matcher: &Matcher,
    deadline: Instant,
    notes: Option<&Annotations>,
) -> CodeResults {
    let mut out = CodeResults {
        notes: index.notes.clone(),
        ..CodeResults::default()
    };
    let mut keys = 0usize;
    if let Some(notes) = notes {
        rename_hits(notes, kinds, matcher, &mut out, &mut keys);
        if out.more {
            return out;
        }
    }
    for (i, e) in index.entries.iter().enumerate() {
        if i % TIME_EVERY == 0 && Instant::now() > deadline {
            out.more = true;
            out.notes.insert(
                0,
                format!(
                    "The search stopped after {} seconds; not every entry was searched.",
                    SEARCH_LIMIT.as_secs()
                ),
            );
            break;
        }
        if !kinds.wants(e.kind) {
            continue;
        }
        let Some(first) = matcher.first(&e.text) else {
            continue;
        };
        if out.hits.len() == MAX_CODE_HITS {
            out.more = true;
            break;
        }
        out.hits.push(hit(e, &first, matcher, &mut keys));
    }
    out
}

/// The AI connection's Strings search (M7 D20.6): `pattern` as text,
/// ignoring case, over every kind of entry, in the index the session has
/// built already (never building it), with real names only, for at most
/// `limit`. Blocking.
pub(super) fn mcp_strings(
    s: &Session,
    pattern: &str,
    limit: Duration,
) -> Result<CodeResults, UserError> {
    let matcher = Matcher::new(&CodeQuery::Text {
        text: pattern.to_owned(),
        case_sensitive: false,
    })?;
    let index = super::code::lock(search_slot(&s.code))
        .clone()
        .ok_or_else(|| super::code::not_built("The Strings search"))?;
    let mut out = find(
        &index,
        SearchKinds::ALL,
        &matcher,
        Instant::now() + limit,
        None,
    );
    // `find` names the window's limit; this search had its own.
    if let Some(note) = out
        .notes
        .first_mut()
        .filter(|n| n.starts_with("The search stopped after"))
    {
        *note = format!(
            "The search stopped after {} seconds; not every entry was searched.",
            limit.as_secs()
        );
    }
    Ok(out)
}

/// Answers a `Search`: the query is checked first, then the index built if
/// needed, then searched on a blocking thread.
pub(super) async fn run(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
    search: CodeSearch,
) -> Result<WorkbenchUpdate, UserError> {
    let matcher = Matcher::new(&search.query)?;
    let index = search_index(core, s, at).await?;
    let kinds = search.kinds;
    let store = super::code::notes_store(core);
    on_session(s, move |s| {
        let deadline = Instant::now() + SEARCH_LIMIT - Duration::from_secs(1);
        // Notes that can't be read leave the search to the real names.
        let notes = super::code::notes_of(s, &store).ok();
        Ok(WorkbenchUpdate::SearchResults(find(
            &index,
            kinds,
            &matcher,
            deadline,
            notes.as_deref(),
        )))
    })
    .await
}

/// Answers `Summary`: the code index's counts and the native list's.
pub(super) async fn summary(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
) -> Result<WorkbenchUpdate, UserError> {
    let index = search_index(core, s, at).await?;
    let classes = super::code::class_index(core, s, at).await?;
    let native = super::native::list(core, s, at).await?;
    let libs = u32::try_from(native.libs.len()).unwrap_or(u32::MAX);
    let jni = native
        .libs
        .iter()
        .filter_map(|l| l.info.as_ref().ok())
        .map(|info| info.exports().filter(|s| s.jni.is_some()).count())
        .sum::<usize>();
    // Each copy was opened when the session was built; one that no longer
    // opens adds no evidence.
    let frameworks = on_session(s, |s| {
        let apks: Vec<aemu_apk::Apk> = s
            .apk_files()
            .iter()
            .filter_map(|(_, path)| aemu_apk::open_apk(path).ok())
            .collect();
        Ok(detect_frameworks_in(&apks))
    })
    .await?;
    Ok(WorkbenchUpdate::Summary(WorkbenchSummary {
        // As Android loads them (the search index also reads
        // `classesN.dex` past a gap, so its own counts aren't used).
        dex_files: u32::try_from(classes.dex_files()).unwrap_or(u32::MAX),
        classes: u32::try_from(classes.class_count()).unwrap_or(u32::MAX),
        methods: u32::try_from(classes.method_count()).unwrap_or(u32::MAX),
        libs,
        jni_exports: u32::try_from(jni).unwrap_or(u32::MAX),
        likely_secrets: index.likely_secrets,
        not_loaded: s.unloaded_dex_places().iter().map(|p| plain(p)).collect(),
        frameworks,
    }))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    #[test]
    fn window_and_ranges_follow_characters() {
        let text = format!("{}é{}", "a".repeat(200), "b".repeat(600));
        let w = window(&text, 202);
        assert_eq!(text[w.clone()].chars().count(), MAX_SNIPPET_CHARS);
        assert_eq!(text[w.start..].chars().take(LEAD_CHARS).last(), Some('é'));
        let (out, [m, _]) = plain_with_ranges("x\u{202e}\u{7}é", [&[1..7], &[]]);
        assert_eq!(out, "x\u{2407}é");
        assert_eq!(&out[m[0].clone()], "\u{2407}é");
    }

    #[test]
    fn snippet_secrets_found_past_many_earlier_ones() {
        let token = |i: usize| format!("ghp_{:0>36}", i);
        let mut text: String = (0..100).map(|i| token(i) + " ").collect();
        text.push_str("MARKER");
        let e = CodeEntry {
            kind: CodeKind::String,
            text,
            place: "p".into(),
            defined: true,
        };
        let m = Matcher::new(&CodeQuery::Text {
            text: "MARKER".into(),
            case_sensitive: true,
        })
        .unwrap();
        let first = m.first(&e.text).unwrap();
        let h = hit(&e, &first, &m, &mut 0);
        assert!(
            !h.secrets.is_empty(),
            "the token before the match is marked"
        );
        for r in &h.secrets {
            assert!(h.snippet[r.clone()].starts_with("ghp_") || r.start == 0);
        }
    }

    #[test]
    fn empty_matching_expressions_refused() {
        for p in ["a*", "^", "(x|)"] {
            let e = Matcher::new(&CodeQuery::Regex(p.into())).err().unwrap();
            assert_eq!(e.title, "That expression matches empty text");
        }
    }
}
