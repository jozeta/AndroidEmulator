//! Workbench notes per APK (M7 F13, D13.1 to D13.4): the user's renames,
//! comments and bookmarks on an app's code, and the names a `mapping.txt`
//! gave, kept in one owner-only file per APK,
//! `<data>/annotations/a-<sha256>.json`, keyed by the base APK's SHA-256.
//!
//! - **Store:** written atomically through an owner-only temporary file,
//!   never through a link (`filebackup::write_atomic`), read through
//!   `open_plain` (no links, no FIFO) within [`MAX_ANNOTATION_BYTES`]. A
//!   change reads the file, changes it and writes it under one lock, so two
//!   workbench windows on one APK never undo each other.
//! - **Caps:** [`MAX_RENAMES`] renames (the user's and the mapping's
//!   together), [`MAX_COMMENTS`] comments of at most [`MAX_COMMENT_BYTES`],
//!   [`MAX_BOOKMARKS`] bookmarks, keys of at most `MAX_KEY_TEXT`. A file
//!   that would be larger than 16 MiB is not written.
//! - **Hostile file:** a hand-edited or damaged file is read entry by entry;
//!   an entry that breaks a rule (a bad key, a name the rename rules
//!   refuse, a comment over its cap) is dropped and counted (`dropped`),
//!   never trusted. A file from a newer version is refused, so this one
//!   never overwrites it.
//! - **Secrets:** comments and labels are the user's own text, kept as
//!   written in their owner-only file, like workspace notes;
//!   [`Annotations::secret_looking`] counts what a secret rule matches, for
//!   an export to list and leave out unless ticked. Nothing here is
//!   logged; `Debug` shows counts and lengths only.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aemu_apk::{
    CommentMap, MAX_KEY_TEXT, NoteTarget, RenameMap, RenameOrigin, valid_mapped_class,
    valid_mapped_member, valid_rename,
};
use serde::{Deserialize, Serialize};

/// Most renames per APK (the user's and the mapping's together).
pub const MAX_RENAMES: usize = 10_000;
/// Most comments per APK.
pub const MAX_COMMENTS: usize = 10_000;
/// Longest comment, in bytes.
pub const MAX_COMMENT_BYTES: usize = 4 << 10;
/// Most bookmarks per APK.
pub const MAX_BOOKMARKS: usize = 500;
/// Longest bookmark label, in characters.
pub const MAX_BOOKMARK_CHARS: usize = 200;
/// Largest notes file read or written.
pub const MAX_ANNOTATION_BYTES: u64 = 16 << 20;
/// Longest app label a notes file keeps, in characters (as many as the
/// dialog shows).
pub const MAX_APP_LABEL: usize = 120;

/// Whether `label` may be kept as a notes file's app: at most
/// [`MAX_APP_LABEL`] characters, no control or bidi characters, and
/// nothing that looks like a secret (a local file's name may hold one).
fn app_label_ok(label: &str) -> bool {
    label.chars().count() <= MAX_APP_LABEL
        && !crate::secrets::has_secret(label)
        && !label.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

/// `label` as a notes file keeps it: blank when it breaks the rule.
pub fn app_label(label: &str) -> String {
    match app_label_ok(label) {
        true => label.to_owned(),
        false => String::new(),
    }
}
/// The file format's version.
pub const ANNOTATIONS_VERSION: u32 = 1;

/// What a rename names (raw keys, as links carry them).
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum RenameTarget {
    /// A class by descriptor (`La/b;`).
    Class(String),
    /// `Lcls;->name(params)ret`.
    Method(String),
    /// `Lcls;->name:type`.
    Field(String),
}

impl RenameTarget {
    /// The class the target is in (its own descriptor for a class).
    pub fn class(&self) -> &str {
        match self {
            RenameTarget::Class(k) => k,
            RenameTarget::Method(k) | RenameTarget::Field(k) => {
                k.split_once("->").map_or(k.as_str(), |(c, _)| c)
            }
        }
    }
}

impl fmt::Debug for RenameTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, k) = match self {
            RenameTarget::Class(k) => ("Class", k),
            RenameTarget::Method(k) => ("Method", k),
            RenameTarget::Field(k) => ("Field", k),
        };
        write!(f, "{kind}(len {})", k.len())
    }
}

/// A bookmark: a place in the code and the user's label for it.
#[derive(Clone, PartialEq, Eq)]
pub struct Bookmark {
    pub target: NoteTarget,
    pub label: String,
}

impl fmt::Debug for Bookmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Bookmark({:?}, label: {} bytes)",
            self.target,
            self.label.len()
        )
    }
}

/// Why a note couldn't be kept. The texts are the user's.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AnnotationError {
    #[error("Use letters, digits, _ and $, starting with a letter, _ or $ (at most 128)")]
    BadName,
    #[error("That isn't a class, method or field of this app")]
    BadTarget,
    #[error("A comment can be at most 4 KiB")]
    CommentTooLong,
    #[error("A bookmark label can be at most 200 characters")]
    LabelTooLong,
    #[error("This app already has 10,000 renames")]
    TooManyRenames,
    #[error("This app already has 10,000 comments")]
    TooManyComments,
    #[error("This app already has 500 bookmarks")]
    TooManyBookmarks,
    #[error("The workbench notes for this app would be larger than 16 MiB")]
    TooLarge,
    #[error("The workbench notes for this app were saved by a newer version")]
    Newer,
    #[error("{0}")]
    Io(String),
}

/// What a mapping import changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// Renames from the mapping now kept.
    pub added: usize,
    /// Mapping renames left out at [`MAX_RENAMES`].
    pub left_out: usize,
}

/// One APK's notes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Annotations {
    /// The app the notes are of, as the workbench names it (package and
    /// version), so an export can list it; blank when unknown. Plain, at
    /// most [`MAX_APP_LABEL`] characters.
    pub app: String,
    pub renames: RenameMap,
    pub comments: CommentMap,
    pub bookmarks: Vec<Bookmark>,
    /// Entries of the file that broke a rule and were dropped when it was
    /// read (0 for notes made here).
    pub dropped: usize,
}

impl fmt::Debug for Annotations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Annotations")
            .field("app", &self.app.len())
            .field("renames", &self.renames)
            .field("comments", &self.comments)
            .field("bookmarks", &self.bookmarks.len())
            .field("dropped", &self.dropped)
            .finish()
    }
}

/// A key as links carry it: at most `MAX_KEY_TEXT` bytes, no control
/// characters, and the shape of its kind.
fn key_ok(key: &str, kind: KeyKind) -> bool {
    if key.is_empty() || key.len() > MAX_KEY_TEXT || key.chars().any(char::is_control) {
        return false;
    }
    let class_ok = |c: &str| c.len() > 2 && c.starts_with('L') && c.ends_with(';');
    match kind {
        KeyKind::Class => class_ok(key),
        KeyKind::Method | KeyKind::Field => {
            let Some((class, rest)) = key.split_once("->") else {
                return false;
            };
            let end = if kind == KeyKind::Method { '(' } else { ':' };
            class_ok(class) && rest.find(end).is_some_and(|i| i > 0)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Class,
    Method,
    Field,
}

fn note_target_ok(t: &NoteTarget) -> bool {
    match t {
        NoteTarget::Class(k) => key_ok(k, KeyKind::Class),
        NoteTarget::Method(k) | NoteTarget::Insn(k, _) => key_ok(k, KeyKind::Method),
    }
}

/// The Java package of descriptor `L…;` with a dot, or nothing.
fn package_prefix(desc: &str) -> &str {
    let inner = desc
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or_default();
    inner
        .rfind('/')
        .map_or("", |i| inner.get(..=i).unwrap_or_default())
}

/// A user class rename's whole new Java name: the real package, then the
/// new simple name.
fn user_class_name(desc: &str, simple: &str) -> String {
    format!("{}{simple}", package_prefix(desc).replace('/', "."))
}

/// Whether a stored new name keeps the rules of its kind and origin.
fn new_name_ok(kind: KeyKind, name: &str, origin: RenameOrigin) -> bool {
    match (kind, origin) {
        (KeyKind::Class, RenameOrigin::User) => {
            valid_mapped_class(name) && name.rsplit('.').next().is_some_and(valid_rename)
        }
        (KeyKind::Class, RenameOrigin::Mapping) => valid_mapped_class(name),
        (_, RenameOrigin::User) => valid_rename(name),
        (_, RenameOrigin::Mapping) => valid_mapped_member(name),
    }
}

impl Annotations {
    /// Renames `target` to `name` (the user's rule; for a class, its simple
    /// name), or takes its rename off (`None`). A user's rename replaces
    /// one from a mapping.
    pub fn rename(
        &mut self,
        target: &RenameTarget,
        name: Option<&str>,
    ) -> Result<(), AnnotationError> {
        let (key, kind) = match target {
            RenameTarget::Class(k) => (k, KeyKind::Class),
            RenameTarget::Method(k) => (k, KeyKind::Method),
            RenameTarget::Field(k) => (k, KeyKind::Field),
        };
        // Constructors and static initialisers keep their names.
        if !key_ok(key, kind) || key.contains("-><") {
            return Err(AnnotationError::BadTarget);
        }
        let total = self.renames.len();
        let map = kind_map(&mut self.renames, kind);
        let Some(name) = name.filter(|n| !n.is_empty()) else {
            map.remove(key);
            return Ok(());
        };
        if !valid_rename(name) {
            return Err(AnnotationError::BadName);
        }
        if !map.contains_key(key) && total >= MAX_RENAMES {
            return Err(AnnotationError::TooManyRenames);
        }
        let new = match kind {
            KeyKind::Class => user_class_name(key, name),
            KeyKind::Method | KeyKind::Field => name.to_string(),
        };
        map.insert(key.clone(), (new, RenameOrigin::User));
        Ok(())
    }

    /// Sets the comment on `target` (one at most), or takes it off
    /// (`None` or empty).
    pub fn comment(
        &mut self,
        target: NoteTarget,
        text: Option<&str>,
    ) -> Result<(), AnnotationError> {
        if !note_target_ok(&target) {
            return Err(AnnotationError::BadTarget);
        }
        let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
            self.comments.notes.remove(&target);
            return Ok(());
        };
        if text.len() > MAX_COMMENT_BYTES {
            return Err(AnnotationError::CommentTooLong);
        }
        if !self.comments.notes.contains_key(&target) && self.comments.len() >= MAX_COMMENTS {
            return Err(AnnotationError::TooManyComments);
        }
        self.comments.insert(target, text.to_string());
        Ok(())
    }

    /// Adds a bookmark on `target` or relabels it (`Some`), or takes it off
    /// (`None`).
    pub fn bookmark(
        &mut self,
        target: NoteTarget,
        label: Option<&str>,
    ) -> Result<(), AnnotationError> {
        if !note_target_ok(&target) {
            return Err(AnnotationError::BadTarget);
        }
        let at = self.bookmarks.iter().position(|b| b.target == target);
        let Some(label) = label else {
            if let Some(i) = at {
                self.bookmarks.remove(i);
            }
            return Ok(());
        };
        if label.chars().count() > MAX_BOOKMARK_CHARS {
            return Err(AnnotationError::LabelTooLong);
        }
        let full = self.bookmarks.len() >= MAX_BOOKMARKS;
        match at.and_then(|i| self.bookmarks.get_mut(i)) {
            Some(b) => b.label = label.to_string(),
            None if full => return Err(AnnotationError::TooManyBookmarks),
            None => self.bookmarks.push(Bookmark {
                target,
                label: label.to_string(),
            }),
        }
        Ok(())
    }

    /// Puts a mapping's renames in place of the last mapping's. The user's
    /// own renames stay and win over the mapping's. Classes go first, then
    /// methods, then fields (each in key order) until [`MAX_RENAMES`].
    pub fn merge_mapping(&mut self, map: RenameMap) -> MergeReport {
        for m in [
            &mut self.renames.classes,
            &mut self.renames.methods,
            &mut self.renames.fields,
        ] {
            m.retain(|_, (_, origin)| *origin == RenameOrigin::User);
        }
        let mut report = MergeReport::default();
        let RenameMap {
            classes,
            methods,
            fields,
        } = map;
        for (incoming, kind) in [
            (classes, KeyKind::Class),
            (methods, KeyKind::Method),
            (fields, KeyKind::Field),
        ] {
            let mut items: Vec<(String, String)> = incoming
                .into_iter()
                .filter(|(k, (n, _))| {
                    key_ok(k, kind) && new_name_ok(kind, n, RenameOrigin::Mapping)
                })
                .map(|(k, (n, _))| (k, n))
                .collect();
            items.sort_unstable();
            for (key, name) in items {
                let total = self.renames.len();
                let target = kind_map(&mut self.renames, kind);
                if target.contains_key(&key) {
                    continue;
                }
                if total >= MAX_RENAMES {
                    report.left_out += 1;
                    continue;
                }
                target.insert(key, (name, RenameOrigin::Mapping));
                report.added += 1;
            }
        }
        report
    }

    /// Comments, labels and new names a secret rule matches.
    pub fn secret_looking(&self) -> usize {
        let looks = |t: &str| !crate::secrets::rule_ids_in(t).is_empty();
        let renames = [
            &self.renames.classes,
            &self.renames.methods,
            &self.renames.fields,
        ]
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|(n, _)| looks(n))
        .count();
        renames
            + self.comments.notes.values().filter(|t| looks(t)).count()
            + self.bookmarks.iter().filter(|b| looks(&b.label)).count()
    }

    /// Renames the user made and renames from a mapping.
    pub fn rename_counts(&self) -> (usize, usize) {
        let mut counts = (0, 0);
        for (_, origin) in [
            &self.renames.classes,
            &self.renames.methods,
            &self.renames.fields,
        ]
        .into_iter()
        .flat_map(|m| m.values())
        {
            match origin {
                RenameOrigin::User => counts.0 += 1,
                RenameOrigin::Mapping => counts.1 += 1,
            }
        }
        counts
    }

    pub fn is_empty(&self) -> bool {
        self.renames.is_empty() && self.comments.is_empty() && self.bookmarks.is_empty()
    }

    /// Reads a notes file: each entry checked, the bad ones dropped and
    /// counted, the caps kept (entries past them dropped too).
    pub fn from_json(bytes: &[u8]) -> Result<Annotations, AnnotationError> {
        if bytes.len() as u64 > MAX_ANNOTATION_BYTES {
            return Err(AnnotationError::TooLarge);
        }
        let file: FileForm = serde_json::from_slice(bytes)
            .map_err(|_| AnnotationError::Io("The workbench notes file is damaged".into()))?;
        if file.version > ANNOTATIONS_VERSION {
            return Err(AnnotationError::Newer);
        }
        let mut a = Annotations {
            app: app_label(&file.app),
            ..Annotations::default()
        };
        for r in file.renames {
            let kind = match r.kind.as_str() {
                "class" => KeyKind::Class,
                "method" => KeyKind::Method,
                "field" => KeyKind::Field,
                _ => {
                    a.dropped += 1;
                    continue;
                }
            };
            let origin = match r.origin.as_str() {
                "user" => RenameOrigin::User,
                "mapping" => RenameOrigin::Mapping,
                _ => {
                    a.dropped += 1;
                    continue;
                }
            };
            let total = a.renames.len();
            let map = kind_map(&mut a.renames, kind);
            if !key_ok(&r.key, kind)
                || !new_name_ok(kind, &r.name, origin)
                || map.contains_key(&r.key)
                || total >= MAX_RENAMES
            {
                a.dropped += 1;
                continue;
            }
            map.insert(r.key, (r.name, origin));
        }
        for c in file.comments {
            let ok = c.target().filter(note_target_ok).filter(|t| {
                !c.text.trim().is_empty()
                    && c.text.len() <= MAX_COMMENT_BYTES
                    && !a.comments.notes.contains_key(t)
                    && a.comments.len() < MAX_COMMENTS
            });
            match ok {
                Some(t) => a.comments.insert(t, c.text),
                None => a.dropped += 1,
            }
        }
        for b in file.bookmarks {
            // The cap first: past it, each entry costs nothing more.
            let ok = (a.bookmarks.len() < MAX_BOOKMARKS)
                .then(|| b.target())
                .flatten()
                .filter(note_target_ok)
                .filter(|t| {
                    b.text.chars().count() <= MAX_BOOKMARK_CHARS
                        && !a.bookmarks.iter().any(|x| x.target == *t)
                });
            match ok {
                Some(target) => a.bookmarks.push(Bookmark {
                    target,
                    label: b.text,
                }),
                None => a.dropped += 1,
            }
        }
        Ok(a)
    }

    /// The file form (entries in key order), within [`MAX_ANNOTATION_BYTES`].
    pub fn to_json(&self) -> Result<Vec<u8>, AnnotationError> {
        let mut renames: Vec<RenameForm> = Vec::with_capacity(self.renames.len());
        for (kind, map) in [
            ("class", &self.renames.classes),
            ("method", &self.renames.methods),
            ("field", &self.renames.fields),
        ] {
            let mut part: Vec<RenameForm> = map
                .iter()
                .map(|(k, (n, origin))| RenameForm {
                    kind: kind.into(),
                    key: k.clone(),
                    name: n.clone(),
                    origin: match origin {
                        RenameOrigin::User => "user",
                        RenameOrigin::Mapping => "mapping",
                    }
                    .into(),
                })
                .collect();
            part.sort_unstable_by(|a, b| a.key.cmp(&b.key));
            renames.extend(part);
        }
        let mut comments: Vec<(&NoteTarget, &String)> = self.comments.notes.iter().collect();
        comments.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let file = FileForm {
            version: ANNOTATIONS_VERSION,
            app: app_label(&self.app),
            renames,
            comments: comments
                .into_iter()
                .map(|(t, text)| NoteForm::of(t, text))
                .collect(),
            bookmarks: self
                .bookmarks
                .iter()
                .map(|b| NoteForm::of(&b.target, &b.label))
                .collect(),
        };
        let bytes = serde_json::to_vec(&file).map_err(|e| AnnotationError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_ANNOTATION_BYTES {
            return Err(AnnotationError::TooLarge);
        }
        Ok(bytes)
    }
}

type Names = std::collections::HashMap<String, (String, RenameOrigin)>;

/// The renames of one kind.
fn kind_map(r: &mut RenameMap, kind: KeyKind) -> &mut Names {
    match kind {
        KeyKind::Class => &mut r.classes,
        KeyKind::Method => &mut r.methods,
        KeyKind::Field => &mut r.fields,
    }
}

#[derive(Serialize, Deserialize)]
struct FileForm {
    version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    app: String,
    #[serde(default)]
    renames: Vec<RenameForm>,
    #[serde(default)]
    comments: Vec<NoteForm>,
    #[serde(default)]
    bookmarks: Vec<NoteForm>,
}

#[derive(Serialize, Deserialize)]
struct RenameForm {
    kind: String,
    key: String,
    name: String,
    origin: String,
}

/// A comment (its text) or a bookmark (its label) on a target.
#[derive(Serialize, Deserialize)]
struct NoteForm {
    kind: String,
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offset: Option<u32>,
    text: String,
}

impl NoteForm {
    fn of(t: &NoteTarget, text: &str) -> NoteForm {
        let (kind, key, offset) = match t {
            NoteTarget::Class(k) => ("class", k, None),
            NoteTarget::Method(k) => ("method", k, None),
            NoteTarget::Insn(k, at) => ("insn", k, Some(*at)),
        };
        NoteForm {
            kind: kind.into(),
            key: key.clone(),
            offset,
            text: text.to_string(),
        }
    }

    fn target(&self) -> Option<NoteTarget> {
        match (self.kind.as_str(), self.offset) {
            ("class", None) => Some(NoteTarget::Class(self.key.clone())),
            ("method", None) => Some(NoteTarget::Method(self.key.clone())),
            ("insn", Some(at)) => Some(NoteTarget::Insn(self.key.clone(), at)),
            _ => None,
        }
    }
}

/// A base APK's SHA-256 as the store names it: 64 lower-case hex digits.
pub fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// One change at a time to any notes file of this process.
static CHANGE: Mutex<()> = Mutex::new(());

/// The notes files under `<data>/annotations/`.
#[derive(Clone, Debug)]
pub struct AnnotationStore {
    dir: PathBuf,
}

impl AnnotationStore {
    pub fn new(dir: PathBuf) -> AnnotationStore {
        AnnotationStore { dir }
    }

    /// `a-<sha256>.json`; `None` for anything but a SHA-256.
    pub fn path(&self, sha256: &str) -> Option<PathBuf> {
        valid_sha256(sha256).then(|| self.dir.join(format!("a-{sha256}.json")))
    }

    fn io(e: &std::io::Error) -> AnnotationError {
        AnnotationError::Io(format!("Couldn't use the workbench notes file: {e}"))
    }

    /// The notes of the APK with this SHA-256 (none yet: empty ones).
    pub fn load(&self, sha256: &str) -> Result<Annotations, AnnotationError> {
        let path = self.path(sha256).ok_or(AnnotationError::BadTarget)?;
        let file = match crate::filebackup::open_plain(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Annotations::default());
            }
            Err(e) => return Err(Self::io(&e)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_ANNOTATION_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| Self::io(&e))?;
        Annotations::from_json(&bytes)
    }

    /// Writes the notes of the APK with this SHA-256 (the file goes when
    /// they are empty).
    pub fn save(&self, sha256: &str, a: &Annotations) -> Result<(), AnnotationError> {
        let path = self.path(sha256).ok_or(AnnotationError::BadTarget)?;
        aemu_platform::ensure_owner_only_dir(&self.dir).map_err(|e| Self::io(&e))?;
        if a.is_empty() {
            return match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_file() => std::fs::remove_file(&path).map_err(|e| Self::io(&e)),
                Ok(_) => Err(AnnotationError::Io(
                    "The workbench notes file isn't a plain file".into(),
                )),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(Self::io(&e)),
            };
        }
        let bytes = a.to_json()?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(AnnotationError::BadTarget)?;
        crate::filebackup::write_atomic(&self.dir, name, &bytes).map_err(|e| Self::io(&e))
    }

    /// Reads the notes, applies `f` and writes them when it succeeds, all
    /// under one lock. Returns `f`'s answer and the notes as written. A
    /// file this version can't read whole (a newer one) is never written.
    pub fn change<T>(
        &self,
        sha256: &str,
        f: impl FnOnce(&mut Annotations) -> Result<T, AnnotationError>,
    ) -> Result<(T, Annotations), AnnotationError> {
        let _turn = CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let mut a = self.load(sha256)?;
        let answer = f(&mut a)?;
        a.dropped = 0;
        self.save(sha256, &a)?;
        Ok((answer, a))
    }

    /// The folder the files are in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The SHA-256 of each APK with notes (a plain `a-<sha256>.json` file;
    /// links, folders and other names are not), the most recently changed
    /// first, at most `limit` of them, and how many more there are. At
    /// most [`MAX_LISTED_FILES`] folder entries are looked at.
    pub fn list(&self, limit: usize) -> (Vec<String>, usize) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return (Vec::new(), 0);
        };
        let mut found: Vec<(std::time::SystemTime, String)> = Vec::new();
        for e in rd.flatten().take(MAX_LISTED_FILES) {
            let name = e.file_name();
            let Some(sha) = name
                .to_str()
                .and_then(|n| n.strip_prefix("a-"))
                .and_then(|n| n.strip_suffix(".json"))
                .filter(|n| valid_sha256(n))
            else {
                continue;
            };
            // `DirEntry::metadata` doesn't follow a link.
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_file() {
                let at = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                found.push((at, sha.to_owned()));
            }
        }
        found.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let more = found.len().saturating_sub(limit);
        found.truncate(limit);
        (found.into_iter().map(|(_, sha)| sha).collect(), more)
    }

    /// Puts `incoming` (an imported APK's notes) in place: written where
    /// this APK has none; left alone when they are the same; where they
    /// differ, replaced only with `replace` (the user asked), else kept.
    /// All under the change lock.
    pub fn install(
        &self,
        sha256: &str,
        incoming: &Annotations,
        replace: bool,
    ) -> Result<Installed, AnnotationError> {
        self.path(sha256).ok_or(AnnotationError::BadTarget)?;
        let _turn = CHANGE.lock().unwrap_or_else(|e| e.into_inner());
        let here = self.load(sha256)?;
        // The app label alone is no difference.
        let plain = |a: &Annotations| {
            Annotations {
                app: String::new(),
                ..a.clone()
            }
            .to_json()
        };
        if incoming.is_empty() || plain(incoming)? == plain(&here)? {
            return Ok(Installed::Same);
        }
        let done = match (here.is_empty(), replace) {
            (true, _) => Installed::Added,
            (false, true) => Installed::Replaced,
            (false, false) => return Ok(Installed::Kept),
        };
        self.save(sha256, incoming)?;
        Ok(done)
    }
}

/// Folder entries [`AnnotationStore::list`] looks at, at most.
pub const MAX_LISTED_FILES: usize = 100_000;

/// What [`AnnotationStore::install`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    /// This APK had no notes; it has these now.
    Added,
    /// The same notes were here already (or none came).
    Same,
    /// Different notes are here: kept, nothing written.
    Kept,
    /// Different notes were here and were replaced, as asked.
    Replaced,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    /// Final review item 15: a label that looks like a secret is never kept.
    #[test]
    fn secret_looking_app_label_is_blank() {
        // secret-scan:allow (a fake token for the test)
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        assert_eq!(app_label(&format!("{token}.apk")), "");
        assert_eq!(
            app_label("com.example.app 1.2 (12)"),
            "com.example.app 1.2 (12)"
        );
    }

    /// Final review item 15: a label is kept only up to the length shown.
    #[test]
    fn label_capped_to_shown_length() {
        let long = "a".repeat(121);
        assert_eq!(app_label(&long), "");
        assert_eq!(app_label(&long[..120]), long[..120]);
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const CHECK: &str = "La/b;->a(Ljava/lang/String;)Z";

    fn store() -> (tempfile::TempDir, AnnotationStore) {
        let dir = tempfile::tempdir().unwrap();
        let s = AnnotationStore::new(dir.path().join("annotations"));
        (dir, s)
    }

    #[test]
    fn rename_comment_bookmark_round_trip() {
        let (_d, s) = store();
        let (_, a) = s
            .change(SHA, |a| {
                a.rename(&RenameTarget::Class("La/b;".into()), Some("Login"))?;
                a.rename(&RenameTarget::Method(CHECK.into()), Some("check"))?;
                a.rename(
                    &RenameTarget::Field("La/b;->b:Ljava/lang/String;".into()),
                    Some("token"),
                )?;
                a.comment(NoteTarget::Insn(CHECK.into(), 4), Some("the call\nsecond"))?;
                a.bookmark(NoteTarget::Method(CHECK.into()), Some("PIN check"))
            })
            .unwrap();
        assert_eq!(a.renames.class("La/b;"), Some("a.Login"));
        let back = s.load(SHA).unwrap();
        assert_eq!(back, a);
        assert_eq!(back.rename_counts(), (3, 0));
        // Taking each off leaves no file.
        s.change(SHA, |a| {
            a.rename(&RenameTarget::Class("La/b;".into()), None)?;
            a.rename(&RenameTarget::Method(CHECK.into()), Some(""))?;
            a.rename(
                &RenameTarget::Field("La/b;->b:Ljava/lang/String;".into()),
                None,
            )?;
            a.comment(NoteTarget::Insn(CHECK.into(), 4), None)?;
            a.bookmark(NoteTarget::Method(CHECK.into()), None)
        })
        .unwrap();
        assert!(!s.path(SHA).unwrap().exists());
    }

    #[test]
    fn rename_rule_refuses_bad_names_and_targets() {
        let mut a = Annotations::default();
        let m = RenameTarget::Method(CHECK.into());
        for bad in ["2x", "a.b", "a b", "<init>", &"x".repeat(129)] {
            assert_eq!(
                a.rename(&m, Some(bad)),
                Err(AnnotationError::BadName),
                "{bad}"
            );
        }
        for t in [
            RenameTarget::Class("a.b".into()),
            RenameTarget::Method("La/b;->a".into()),
            RenameTarget::Method("La/b;-><init>()V".into()),
            RenameTarget::Field("La/b;->:I".into()),
            RenameTarget::Class(format!("L{};", "x".repeat(MAX_KEY_TEXT))),
            RenameTarget::Class("La/\nb;".into()),
        ] {
            assert_eq!(
                a.rename(&t, Some("ok")),
                Err(AnnotationError::BadTarget),
                "{t:?}"
            );
        }
        assert!(a.is_empty());
    }

    #[test]
    fn store_caps_and_atomic_owner_only() {
        let (_d, s) = store();
        let mut a = Annotations::default();
        for i in 0..MAX_RENAMES {
            a.rename(&RenameTarget::Class(format!("La/C{i};")), Some("N"))
                .unwrap();
        }
        assert_eq!(
            a.rename(&RenameTarget::Class("La/Over;".into()), Some("N")),
            Err(AnnotationError::TooManyRenames)
        );
        // Changing one already renamed is still fine at the cap.
        a.rename(&RenameTarget::Class("La/C0;".into()), Some("M"))
            .unwrap();
        let t = |i: u32| NoteTarget::Insn(CHECK.into(), i);
        assert_eq!(
            a.comment(t(0), Some(&"x".repeat(MAX_COMMENT_BYTES + 1))),
            Err(AnnotationError::CommentTooLong)
        );
        for i in 0..MAX_COMMENTS as u32 {
            a.comment(t(i), Some("n")).unwrap();
        }
        assert_eq!(
            a.comment(t(MAX_COMMENTS as u32), Some("n")),
            Err(AnnotationError::TooManyComments)
        );
        for i in 0..MAX_BOOKMARKS as u32 {
            a.bookmark(t(i), Some("b")).unwrap();
        }
        assert_eq!(
            a.bookmark(t(MAX_BOOKMARKS as u32), Some("b")),
            Err(AnnotationError::TooManyBookmarks)
        );
        assert_eq!(
            a.bookmark(t(0), Some(&"é".repeat(MAX_BOOKMARK_CHARS + 1))),
            Err(AnnotationError::LabelTooLong)
        );
        s.save(SHA, &a).unwrap();
        let path = s.path(SHA).unwrap();
        assert_eq!(s.load(SHA).unwrap(), a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir = std::fs::metadata(s.dir()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir, 0o700);
        }
        // No temporary file is left beside it.
        let names: Vec<String> = std::fs::read_dir(s.dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec![format!("a-{SHA}.json")]);
        // Over 16 MiB is never written.
        let mut big = Annotations::default();
        for i in 0..MAX_COMMENTS as u32 {
            big.comment(t(i), Some(&"y".repeat(MAX_COMMENT_BYTES)))
                .unwrap();
        }
        assert_eq!(s.save(SHA, &big), Err(AnnotationError::TooLarge));
        assert_eq!(s.load(SHA).unwrap(), a);
        // A file over the cap is refused when read.
        std::fs::write(&path, vec![b' '; MAX_ANNOTATION_BYTES as usize + 1]).unwrap();
        assert_eq!(s.load(SHA), Err(AnnotationError::TooLarge));
        // Only a SHA-256 names a file.
        assert!(s.path("../x").is_none());
        assert!(s.path(&SHA.to_uppercase()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn never_through_a_link() {
        let (d, s) = store();
        std::fs::create_dir_all(s.dir()).unwrap();
        let outside = d.path().join("outside.json");
        std::fs::write(&outside, br#"{"version":1}"#).unwrap();
        let path = s.path(SHA).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(matches!(s.load(SHA), Err(AnnotationError::Io(_))));
        let mut a = Annotations::default();
        a.comment(NoteTarget::Class("La/b;".into()), Some("x"))
            .unwrap();
        assert!(s.save(SHA, &a).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), br#"{"version":1}"#);
        assert!(s.change(SHA, |_| Ok(())).is_err());
    }

    #[test]
    fn hostile_file_entries_dropped_and_newer_refused() {
        let json = format!(
            r#"{{"version":1,
            "renames":[
              {{"kind":"class","key":"La/b;","name":"com.app.Login","origin":"mapping"}},
              {{"kind":"class","key":"La/c;","name":"bad name","origin":"user"}},
              {{"kind":"method","key":"{CHECK}","name":"check","origin":"user"}},
              {{"kind":"method","key":"nope","name":"x","origin":"user"}},
              {{"kind":"field","key":"La/b;->b:I","name":"x","origin":"robot"}},
              {{"kind":"thing","key":"La/b;","name":"x","origin":"user"}}],
            "comments":[
              {{"kind":"insn","key":"{CHECK}","offset":2,"text":"ok"}},
              {{"kind":"insn","key":"{CHECK}","text":"no offset"}},
              {{"kind":"class","key":"La/b;","text":"{}"}}],
            "bookmarks":[{{"kind":"method","key":"{CHECK}","text":"mark"}},
              {{"kind":"method","key":"{CHECK}","text":"twice"}}],
            "extra": 1}}"#,
            "z".repeat(MAX_COMMENT_BYTES + 1)
        );
        let a = Annotations::from_json(json.as_bytes()).unwrap();
        assert_eq!(a.renames.len(), 2);
        assert_eq!(a.comments.len(), 1);
        assert_eq!(a.bookmarks.len(), 1);
        assert_eq!(a.dropped, 4 + 2 + 1);
        assert_eq!(
            Annotations::from_json(br#"{"version":2}"#),
            Err(AnnotationError::Newer)
        );
        assert!(Annotations::from_json(b"[1,2").is_err());
        // A newer file is never overwritten by a change.
        let (_d, s) = store();
        std::fs::create_dir_all(s.dir()).unwrap();
        std::fs::write(s.path(SHA).unwrap(), br#"{"version":9}"#).unwrap();
        assert_eq!(
            s.change(SHA, |a| a
                .comment(NoteTarget::Class("La/b;".into()), Some("x"))),
            Err(AnnotationError::Newer)
        );
        assert_eq!(
            std::fs::read(s.path(SHA).unwrap()).unwrap(),
            br#"{"version":9}"#
        );
    }

    #[test]
    fn mapping_merge_replaces_mapping_keeps_user_and_caps() {
        let mut a = Annotations::default();
        a.rename(&RenameTarget::Method(CHECK.into()), Some("mine"))
            .unwrap();
        let mut m = RenameMap::default();
        m.classes.insert(
            "La/b;".into(),
            ("com.app.Login".into(), RenameOrigin::Mapping),
        );
        m.methods
            .insert(CHECK.into(), ("check".into(), RenameOrigin::Mapping));
        m.fields.insert(
            "La/b;->b:I".into(),
            ("bad name".into(), RenameOrigin::Mapping),
        );
        let r = a.merge_mapping(m);
        assert_eq!(
            r,
            MergeReport {
                added: 1,
                left_out: 0
            }
        );
        assert_eq!(a.renames.method(CHECK), Some("mine"));
        assert_eq!(a.renames.class("La/b;"), Some("com.app.Login"));
        // A second import replaces the first one's names.
        let mut m2 = RenameMap::default();
        m2.classes.insert(
            "La/c;".into(),
            ("com.app.Other".into(), RenameOrigin::Mapping),
        );
        a.merge_mapping(m2);
        assert_eq!(a.renames.class("La/b;"), None);
        assert_eq!(a.renames.class("La/c;"), Some("com.app.Other"));
        // At the cap the rest is left out and counted.
        let mut big = RenameMap::default();
        for i in 0..MAX_RENAMES + 5 {
            big.classes
                .insert(format!("Lq/C{i};"), ("x.Y".into(), RenameOrigin::Mapping));
        }
        let r = a.merge_mapping(big);
        assert_eq!(r.added + 1, MAX_RENAMES);
        assert_eq!(r.left_out, 6);
        assert_eq!(a.renames.len(), MAX_RENAMES);
    }

    #[test]
    fn secret_looking_counted_and_debug_shows_lengths() {
        let mut a = Annotations::default();
        let token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"; // secret-scan:allow
        a.comment(
            NoteTarget::Class("La/b;".into()),
            Some(&format!("token {token}")),
        )
        .unwrap();
        a.bookmark(NoteTarget::Class("La/b;".into()), Some("plain"))
            .unwrap();
        assert_eq!(a.secret_looking(), 1);
        let dbg = format!(
            "{a:?} {:?} {:?}",
            a.bookmarks[0],
            RenameTarget::Method(CHECK.into())
        );
        assert!(
            !dbg.contains("ghp_") && !dbg.contains("plain") && !dbg.contains("La/b"),
            "{dbg}"
        );
    }

    // ---- T24: listing and installing (workspace export and import) ----

    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn one_rename(name: &str) -> Annotations {
        let mut a = Annotations::default();
        a.rename(&RenameTarget::Method(CHECK.into()), Some(name))
            .unwrap();
        a
    }

    #[test]
    fn list_names_only_notes_files_newest_first() {
        let (_d, s) = store();
        assert_eq!(s.list(10), (vec![], 0), "no folder yet");
        s.save(SHA, &one_rename("check")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        s.save(OTHER, &one_rename("verify")).unwrap();
        // Not ours: another name, a folder, a link.
        std::fs::write(s.dir().join("notes.json"), b"{}").unwrap();
        std::fs::create_dir(s.dir().join(format!("a-{}.json", "1".repeat(64)))).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            s.path(SHA).unwrap(),
            s.dir().join(format!("a-{}.json", "2".repeat(64))),
        )
        .unwrap();
        assert_eq!(s.list(10), (vec![OTHER.to_owned(), SHA.to_owned()], 0));
        assert_eq!(s.list(1), (vec![OTHER.to_owned()], 1), "the rest counted");
    }

    #[test]
    fn install_adds_keeps_or_replaces() {
        let (_d, s) = store();
        let mine = one_rename("check");
        let theirs = one_rename("verify");
        assert_eq!(s.install(SHA, &mine, false), Ok(Installed::Added));
        assert_eq!(s.install(SHA, &mine, false), Ok(Installed::Same));
        // A different file is never replaced unasked.
        assert_eq!(s.install(SHA, &theirs, false), Ok(Installed::Kept));
        assert_eq!(s.load(SHA).unwrap(), mine);
        assert_eq!(s.install(SHA, &theirs, true), Ok(Installed::Replaced));
        assert_eq!(s.load(SHA).unwrap(), theirs);
        assert_eq!(
            s.install("not-a-sha", &mine, true),
            Err(AnnotationError::BadTarget)
        );
    }

    /// Fix round 1: the notes name their app (package and version, as the
    /// workbench shows it) so an export can list them; a bad label is
    /// blanked, never trusted, and a label alone is no difference.
    #[test]
    fn notes_name_their_app_and_a_bad_label_is_blanked() {
        let (_d, s) = store();
        let mut a = one_rename("check");
        a.app = "com.bank 4.2".into();
        let back = Annotations::from_json(&a.to_json().unwrap()).unwrap();
        assert_eq!(back.app, "com.bank 4.2");
        assert_eq!(back.dropped, 0);
        for bad in [
            // JSON escapes: a bidi override and a line break.
            r"a\u202eb".to_owned(),
            r"a\nb".to_owned(),
            "x".repeat(MAX_APP_LABEL + 1),
        ] {
            let json = format!(r#"{{"version":1,"app":"{bad}"}}"#);
            assert_eq!(Annotations::from_json(json.as_bytes()).unwrap().app, "");
        }
        // An older file without the label reads as before.
        let old = br#"{"version":1,"renames":[]}"#;
        assert_eq!(Annotations::from_json(old).unwrap().app, "");
        s.save(SHA, &a).unwrap();
        let mut same = a.clone();
        same.app = "com.bank 4.3".into();
        assert_eq!(s.install(SHA, &same, false), Ok(Installed::Same));
    }
}
