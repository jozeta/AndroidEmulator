//! What a file's bytes open as (plan decisions 1 and 2; the spec's calls 6
//! and 9). Made on a build thread, off the thread that draws: up to 4 MiB
//! is decoded, parsed as preferences or decoded from compiled Android XML.
//!
//! - Text when the bytes decode without loss (UTF-8 with or without a BOM,
//!   UTF-16 with a BOM) and the first 8 KiB hold no NUL; the editor edits
//!   it.
//! - Not text: the hex view (editable), and a read-only text view of the
//!   bytes read as UTF-8 with the broken parts replaced, with [`NOT_TEXT`].
//! - Compiled Android XML (AXML): its readable XML, read-only
//!   ([`AXML_NOTE`]); Android's newer binary XML (ABX): hex ([`ABX_NOTE`]).
//! - `shared_prefs` files keep their table; a SQLite file opened as hex
//!   says so (the viewer opens it in the Database view otherwise).
//!
//! The bytes are hostile input: they are only ever made into plain text.

use super::super::highlight::Lang;
use super::super::syntax::detect_lang;
use aemu_core::{
    DB_EDIT_ELSEWHERE, DecodedText, EDIT_CAP, FileType, PrefEntry, ViewKind, decode_text, detect,
    file_type, is_database_file, parse_axml, parse_shared_prefs, parse_shared_prefs_partial,
    render_xml,
};
use std::sync::atomic::{AtomicBool, Ordering};

/// The note of a file that isn't text.
pub const NOT_TEXT: &str = "Not text: shown as hex. Pick Latin-1 to read it as text.";
/// The note of compiled Android XML.
pub const AXML_NOTE: &str = "Compiled Android XML: decoded read-only. Edit its bytes in Hex.";
/// The note of compiled Android XML that didn't decode.
pub const AXML_FAILED: &str = "Compiled Android XML that couldn't be decoded; shown as hex.";
/// The note of Android's newer binary XML.
pub const ABX_NOTE: &str = "Android binary XML (ABX) isn't decoded; shown as hex.";
/// The note of a file over the edit cap.
pub const PAGED_NOTE: &str = "Read-only: files over 4 MiB open in pages";
/// The note of a SQLite file.
pub const SQLITE_NOTE: &str = "A SQLite database, shown as hex.";
/// The note of a rendered XML text cut at the edit cap.
pub const RENDER_CUT: &str = "The decoded XML is cut at 4 MiB.";

/// Bytes looked at for a NUL: one there means the file isn't text.
const SNIFF: usize = 8 * 1024;
/// Bytes of the text looked at to pick its format.
const LANG_HEAD: usize = 8 * 1024;

/// What a file's bytes were made into.
pub struct Built {
    pub bytes: Vec<u8>,
    pub kind: ViewKind,
    pub file_type: FileType,
    /// The text, when it decodes without loss: the editor edits it.
    pub text: Option<DecodedText>,
    /// The read-only text view of a file that isn't text.
    pub lossy: Option<String>,
    /// Compiled Android XML as readable XML, and whether it was cut.
    pub rendered: Option<(String, bool)>,
    pub prefs: Option<Vec<PrefEntry>>,
    /// The preferences file ends early: the table has the entries before.
    pub prefs_cut: bool,
    pub lang: Lang,
    pub note: Option<&'static str>,
}

impl std::fmt::Debug for Built {
    /// Lengths only: the bytes are file content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Built")
            .field("bytes", &self.bytes.len())
            .field("kind", &self.kind)
            .field("text", &self.text.as_ref().map(|t| t.text.len()))
            .finish()
    }
}

impl Built {
    /// The views of `bytes` (the whole file, at most the edit cap), or
    /// `None` once `cancel` is set (checked between the passes).
    pub fn build(path: &str, bytes: Vec<u8>, cancel: &AtomicBool) -> Option<Built> {
        let stop = || cancel.load(Ordering::SeqCst);
        if stop() {
            return None;
        }
        let file_type = file_type(&bytes);
        let kind = detect(path, &bytes);
        let nul = bytes.iter().take(SNIFF).any(|b| *b == 0);
        // A database or its companion is never edited as text or hex here.
        let database = is_database_file(path, &bytes);
        let special =
            database || matches!(file_type, FileType::Axml | FileType::Abx | FileType::Sqlite);
        let text = if special || nul {
            None
        } else {
            decode_text(&bytes)
        };
        if stop() {
            return None;
        }
        let mut rendered = None;
        let note = match file_type {
            _ if database => Some(DB_EDIT_ELSEWHERE),
            FileType::Axml => match parse_axml(&bytes) {
                Ok(root) => {
                    rendered = Some(render_xml(&root, EDIT_CAP));
                    Some(AXML_NOTE)
                }
                Err(_) => Some(AXML_FAILED),
            },
            FileType::Abx => Some(ABX_NOTE),
            FileType::Sqlite => Some(SQLITE_NOTE),
            _ if text.is_none() && database_name(path) => Some(super::db::NOT_PLAIN_NOTE),
            _ if text.is_none() => Some(NOT_TEXT),
            _ => None,
        };
        if stop() {
            return None;
        }
        let lossy = text
            .is_none()
            .then(|| String::from_utf8_lossy(&bytes).into_owned());
        let (prefs, prefs_cut) = match (&text, kind) {
            (Some(t), ViewKind::Prefs) => match parse_shared_prefs(&t.text) {
                Ok(rows) => (Some(rows), false),
                Err(_) => match parse_shared_prefs_partial(&t.text) {
                    Ok((rows, cut)) => (Some(rows), cut),
                    Err(_) => (None, false),
                },
            },
            _ => (None, false),
        };
        if stop() {
            return None;
        }
        let lang = match (&text, &rendered) {
            (_, Some(_)) => Lang::Xml,
            (Some(t), _) => detect_lang(path, head(&t.text, LANG_HEAD)),
            (None, None) => Lang::Plain,
        };
        Some(Built {
            bytes,
            kind,
            file_type,
            text,
            lossy,
            rendered,
            prefs,
            prefs_cut,
            lang,
            note,
        })
    }
}

/// Whether `path` is named like a SQLite database (`.db`, `.sqlite`,
/// `.sqlite3`, any case): one whose bytes aren't SQLite's is likely
/// encrypted.
fn database_name(path: &str) -> bool {
    let name = path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    [".db", ".sqlite", ".sqlite3"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

/// The first `n` bytes of `s`, cut back to a character.
pub fn head(s: &str, n: usize) -> &str {
    let mut end = n.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}
