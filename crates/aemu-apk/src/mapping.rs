//! The user's names for an APK's code (M7 F13): the rename map and the
//! comment map the smali and Java-like printers take, the rename rule, and
//! the R8/ProGuard `mapping.txt` reader.
//!
//! A mapping file comes from the user and is read as hostile input:
//! - at most [`MAX_MAPPING_BYTES`] and [`MAX_MAPPING_LINES`] lines, or it is
//!   refused whole; a line past [`MAX_MAPPING_LINE`] bytes is skipped and
//!   counted without being read;
//! - two flat passes over the lines, no recursion, every name checked
//!   against a plain character set before it is kept, so no name can carry
//!   a line break, a quote, a path separator or a comment mark into the
//!   printed text;
//! - names are only ever map keys and values, never paths;
//! - `Debug` shows counts and lengths only.
//!
//! Grammar (R8's): `orig.Class -> obf.a:` starts a class; indented member
//! lines are `<type> <name> -> <obf>` (a field) or
//! `[a:b:]<ret> [<orig.Class.>]<name>(<types>)[:c[:d]] -> <obf>` (a
//! method); `#` lines (R8's JSON metadata too) are ignored. Of a group of
//! method lines with one line range and one obfuscated name (inlined
//! frames, innermost first), the last names the method; a frame naming
//! another class is an inlined method of that class and names nothing here.

use std::collections::HashMap;
use std::fmt;

/// Largest mapping file read.
pub const MAX_MAPPING_BYTES: u64 = 32 << 20;
/// Most lines a mapping file may have.
pub const MAX_MAPPING_LINES: usize = 2_000_000;
/// Most renames one mapping parse keeps (classes, methods and fields
/// together; ten times what the store keeps, so the store's key-order cut
/// sees a fair choice). The rest are counted in `left_out`.
pub const MAX_MAPPING_ENTRIES: usize = 100_000;
/// Most bytes of keys and names one mapping parse keeps (member types grow
/// short lines into long keys).
pub const MAX_MAPPING_KEPT_BYTES: usize = 32 << 20;
/// Longest line read; longer lines are skipped and counted.
pub const MAX_MAPPING_LINE: usize = 64 * 1024;
/// Longest user rename, in characters.
pub const MAX_RENAME_CHARS: usize = 128;
/// Longest original class name a mapping may give, in bytes.
pub const MAX_MAPPED_CLASS: usize = 1024;
/// Longest original member name a mapping may give, in bytes.
pub const MAX_MAPPED_MEMBER: usize = 256;

/// Where a new name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RenameOrigin {
    /// The user typed it.
    User,
    /// A `mapping.txt` gave it ("from mapping").
    Mapping,
}

/// New names by real key: classes by descriptor (`La/b;`, the new name a
/// Java name such as `com.app.Login`), methods by
/// `Lcls;->name(params)ret` and fields by `Lcls;->name:type` (the new name a
/// simple name). Keys are the xref index's raw forms, so links, hooks and
/// xrefs keep using real names.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RenameMap {
    pub classes: HashMap<String, (String, RenameOrigin)>,
    pub methods: HashMap<String, (String, RenameOrigin)>,
    pub fields: HashMap<String, (String, RenameOrigin)>,
}

impl RenameMap {
    /// Renames of every kind.
    pub fn len(&self) -> usize {
        self.classes
            .len()
            .saturating_add(self.methods.len())
            .saturating_add(self.fields.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The new Java name of class `desc`.
    pub fn class(&self, desc: &str) -> Option<&str> {
        self.classes.get(desc).map(|(n, _)| n.as_str())
    }

    /// The new simple name of method `key`.
    pub fn method(&self, key: &str) -> Option<&str> {
        self.methods.get(key).map(|(n, _)| n.as_str())
    }

    /// The new simple name of field `key`.
    pub fn field(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|(n, _)| n.as_str())
    }
}

impl fmt::Debug for RenameMap {
    // Counts only: names can say what the code hides.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenameMap")
            .field("classes", &self.classes.len())
            .field("methods", &self.methods.len())
            .field("fields", &self.fields.len())
            .finish()
    }
}

/// What a comment or bookmark is attached to (raw keys as in
/// [`RenameMap`]).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NoteTarget {
    Class(String),
    Method(String),
    /// An instruction of a method, by its code offset (16-bit units).
    Insn(String, u32),
}

impl NoteTarget {
    /// The class key, or the method key (an instruction's method).
    pub fn key(&self) -> &str {
        match self {
            NoteTarget::Class(k) | NoteTarget::Method(k) | NoteTarget::Insn(k, _) => k,
        }
    }
}

impl fmt::Debug for NoteTarget {
    // Lengths only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoteTarget::Class(k) => write!(f, "Class(len {})", k.len()),
            NoteTarget::Method(k) => write!(f, "Method(len {})", k.len()),
            NoteTarget::Insn(k, at) => write!(f, "Insn(len {}, {at:#x})", k.len()),
        }
    }
}

/// The user's comments by what they are attached to.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CommentMap {
    pub notes: HashMap<NoteTarget, String>,
}

impl CommentMap {
    pub fn insert(&mut self, target: NoteTarget, text: String) {
        self.notes.insert(target, text);
    }

    pub fn get(&self, target: &NoteTarget) -> Option<&str> {
        self.notes.get(target).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.notes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.notes.is_empty()
    }
}

impl fmt::Debug for CommentMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommentMap({} notes)", self.notes.len())
    }
}

/// A user rename: `[A-Za-z_$][A-Za-z0-9_$]{0,127}`.
pub fn valid_rename(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && s.len() <= MAX_RENAME_CHARS
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn mapped_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'-')
}

/// An original class name a mapping may give: dot-separated non-empty
/// segments of `[A-Za-z0-9_$-]`, at most [`MAX_MAPPED_CLASS`] bytes.
pub fn valid_mapped_class(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_MAPPED_CLASS
        && s.split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(mapped_char))
}

/// An original member name a mapping may give: `[A-Za-z0-9_$-]`, at most
/// [`MAX_MAPPED_MEMBER`] bytes.
pub fn valid_mapped_member(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_MAPPED_MEMBER && s.bytes().all(mapped_char)
}

/// Why a mapping file was refused whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MappingError {
    #[error("The mapping file is larger than 32 MiB")]
    TooLarge,
    #[error("The mapping file has more than 2,000,000 lines (line 2,000,001)")]
    TooManyLines,
}

/// A mapping read: the renames for classes the APK has, the lines skipped
/// (malformed, too long, not UTF-8, or members of a skipped class line)
/// and the class lines naming classes the APK doesn't have.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MappingResult {
    pub map: RenameMap,
    pub skipped: u64,
    pub unknown_classes: u64,
    /// Renames past [`MAX_MAPPING_ENTRIES`] or [`MAX_MAPPING_KEPT_BYTES`].
    pub left_out: u64,
}

impl fmt::Debug for MappingResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MappingResult")
            .field("map", &self.map)
            .field("skipped", &self.skipped)
            .field("unknown_classes", &self.unknown_classes)
            .field("left_out", &self.left_out)
            .finish()
    }
}

/// The class a member line belongs to.
enum Current {
    /// No class line yet, or the last one was skipped: members are skipped
    /// and counted.
    Lost,
    /// A class the APK doesn't have: its members are left out uncounted.
    Unknown,
    /// A class of the APK, by its descriptor.
    Known(String),
}

/// What a parse has kept, against its caps.
#[derive(Default)]
struct Kept {
    entries: usize,
    bytes: usize,
}

/// Adds `key` (if new) within the parse's caps; past them it is counted in
/// `out.left_out`.
fn put(out: &mut MappingResult, kept: &mut Kept, kind: Kind, key: String, orig: &str) {
    let map = match kind {
        Kind::Class => &mut out.map.classes,
        Kind::Method => &mut out.map.methods,
        Kind::Field => &mut out.map.fields,
    };
    if key.len() > crate::MAX_KEY_TEXT || map.contains_key(&key) {
        return;
    }
    let size = key.len().saturating_add(orig.len());
    if kept.entries >= MAX_MAPPING_ENTRIES
        || kept.bytes.saturating_add(size) > MAX_MAPPING_KEPT_BYTES
    {
        out.left_out = out.left_out.saturating_add(1);
        return;
    }
    kept.entries += 1;
    kept.bytes = kept.bytes.saturating_add(size);
    map.insert(key, (orig.to_string(), RenameOrigin::Mapping));
}

#[derive(Clone, Copy)]
enum Kind {
    Class,
    Method,
    Field,
}

/// A method line waiting for the rest of its inline group.
struct Pending {
    range: (u32, u32),
    obf: String,
    key: Option<(String, String)>,
}

/// Reads `bytes` as an R8/ProGuard mapping. `known_class` says whether the
/// APK has a class (by descriptor, `La/b;`); entries naming other classes
/// are counted in `unknown_classes` and left out. Refused whole past
/// [`MAX_MAPPING_BYTES`] or [`MAX_MAPPING_LINES`].
pub fn parse_mapping(
    bytes: &[u8],
    known_class: &dyn Fn(&str) -> bool,
) -> Result<MappingResult, MappingError> {
    if bytes.len() as u64 > MAX_MAPPING_BYTES {
        return Err(MappingError::TooLarge);
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let lines = if bytes.is_empty() {
        0
    } else {
        body.iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_add(1)
    };
    if lines > MAX_MAPPING_LINES {
        return Err(MappingError::TooManyLines);
    }
    let each_line = || {
        (!bytes.is_empty())
            .then(|| body.split(|&b| b == b'\n'))
            .into_iter()
            .flatten()
    };
    // Pass 1: the original name of each class the APK has to its
    // obfuscated one, for member types (at most one entry per class of the
    // APK; others' types can't match it anyway).
    let mut obf_of: HashMap<&str, &str> = HashMap::new();
    for raw in each_line() {
        if raw.len() > MAX_MAPPING_LINE {
            continue;
        }
        let Some(line) = text_of(raw) else { continue };
        if let Some((orig, obf)) = class_line(line)
            && !obf_of.contains_key(orig)
            && known_class(&class_desc(obf))
        {
            obf_of.insert(orig, obf);
        }
    }
    // Pass 2: the renames.
    let mut out = MappingResult::default();
    let mut kept = Kept::default();
    let mut current = Current::Lost;
    let mut pending: Option<Pending> = None;
    for raw in each_line() {
        let indented = matches!(raw.first(), Some(b' ' | b'\t'));
        let line = (raw.len() <= MAX_MAPPING_LINE)
            .then(|| text_of(raw))
            .flatten();
        let Some(line) = line else {
            out.skipped = out.skipped.saturating_add(1);
            if !indented {
                flush(&mut pending, &current, &mut out, &mut kept);
                current = Current::Lost;
            }
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !indented {
            flush(&mut pending, &current, &mut out, &mut kept);
            current = match class_line(line) {
                None => {
                    out.skipped = out.skipped.saturating_add(1);
                    Current::Lost
                }
                Some((orig, obf)) => {
                    let desc = class_desc(obf);
                    if !known_class(&desc) {
                        out.unknown_classes = out.unknown_classes.saturating_add(1);
                        Current::Unknown
                    } else {
                        if orig != obf {
                            put(&mut out, &mut kept, Kind::Class, desc.clone(), orig);
                        }
                        Current::Known(desc)
                    }
                }
            };
            continue;
        }
        let class = match &current {
            Current::Lost => {
                out.skipped = out.skipped.saturating_add(1);
                continue;
            }
            Current::Unknown => continue,
            Current::Known(desc) => desc.as_str(),
        };
        match member_line(trimmed, &obf_of, class.len()) {
            None => out.skipped = out.skipped.saturating_add(1),
            Some(Member::Field { ty, orig, obf }) => {
                flush(&mut pending, &current, &mut out, &mut kept);
                if orig != obf {
                    let key = format!("{class}->{obf}:{ty}");
                    put(&mut out, &mut kept, Kind::Field, key, orig);
                }
            }
            Some(Member::Method {
                range,
                sig,
                orig,
                obf,
            }) => {
                // `None`: a frame of another class's method, or a
                // constructor: it names nothing, but still belongs to its
                // inline group.
                let key = match (orig, sig) {
                    (Some(orig), Some(sig)) if orig != obf => {
                        Some((format!("{class}->{obf}{sig}"), orig.to_string()))
                    }
                    _ => None,
                };
                let grouped = range.is_some_and(|r| {
                    pending
                        .as_ref()
                        .is_some_and(|p| p.range == r && p.obf == obf)
                });
                if !grouped {
                    flush(&mut pending, &current, &mut out, &mut kept);
                }
                match range {
                    Some(range) => {
                        pending = Some(Pending {
                            range,
                            obf: obf.to_string(),
                            key,
                        });
                    }
                    None => put_method(&mut out, &mut kept, key),
                }
            }
        }
    }
    flush(&mut pending, &current, &mut out, &mut kept);
    Ok(out)
}

/// The line as text without its `\r`; `None` when it isn't UTF-8.
fn text_of(raw: &[u8]) -> Option<&str> {
    let line = std::str::from_utf8(raw).ok()?;
    Some(line.strip_suffix('\r').unwrap_or(line))
}

fn put_method(out: &mut MappingResult, kept: &mut Kept, key: Option<(String, String)>) {
    if let Some((key, orig)) = key {
        put(out, kept, Kind::Method, key, &orig);
    }
}

/// Adds the waiting method (its group's last frame).
fn flush(
    pending: &mut Option<Pending>,
    current: &Current,
    out: &mut MappingResult,
    kept: &mut Kept,
) {
    if let Some(p) = pending.take()
        && matches!(current, Current::Known(_))
    {
        put_method(out, kept, p.key);
    }
}

/// `orig.Class -> obf.a:` as `(orig, obf)`, both checked.
fn class_line(line: &str) -> Option<(&str, &str)> {
    if line.starts_with([' ', '\t']) {
        return None;
    }
    let body = line.trim_end().strip_suffix(':')?;
    let (orig, obf) = body.split_once(" -> ")?;
    let (orig, obf) = (orig.trim(), obf.trim());
    (valid_mapped_class(orig) && valid_mapped_class(obf)).then_some((orig, obf))
}

/// `a.b` as `La/b;`.
fn class_desc(java: &str) -> String {
    let mut d = String::with_capacity(java.len().saturating_add(2));
    d.push('L');
    d.extend(java.chars().map(|c| if c == '.' { '/' } else { c }));
    d.push(';');
    d
}

/// A Java type of a mapping (`int`, `java.lang.String[]`) as a descriptor,
/// its class through the mapping's classes.
fn type_desc(java: &str, obf_of: &HashMap<&str, &str>) -> Option<String> {
    let mut base = java;
    let mut dims = 0usize;
    while let Some(b) = base.strip_suffix("[]") {
        base = b;
        dims += 1;
        if dims > 255 {
            return None;
        }
    }
    let prim = match base {
        "void" if dims == 0 => Some('V'),
        "boolean" => Some('Z'),
        "byte" => Some('B'),
        "char" => Some('C'),
        "short" => Some('S'),
        "int" => Some('I'),
        "long" => Some('J'),
        "float" => Some('F'),
        "double" => Some('D'),
        _ => None,
    };
    let mut out = "[".repeat(dims);
    match prim {
        Some(c) => out.push(c),
        None if base != "void" && valid_mapped_class(base) => {
            out.push_str(&class_desc(obf_of.get(base).copied().unwrap_or(base)));
        }
        None => return None,
    }
    Some(out)
}

enum Member<'a> {
    Field {
        ty: String,
        orig: &'a str,
        obf: &'a str,
    },
    Method {
        range: Option<(u32, u32)>,
        /// `(params)ret` as descriptors; `None` for a constructor or a
        /// frame of another class.
        sig: Option<String>,
        orig: Option<&'a str>,
        obf: &'a str,
    },
}

fn line_number(t: &str) -> Option<u32> {
    (!t.is_empty() && t.len() <= 10 && t.bytes().all(|c| c.is_ascii_digit()))
        .then(|| t.parse::<u32>().ok())
        .flatten()
}

/// `a:b:` at the start of a member line.
fn line_range(s: &str) -> Option<((u32, u32), &str)> {
    let (a, rest) = s.split_once(':')?;
    let (b, rest) = rest.split_once(':')?;
    Some(((line_number(a)?, line_number(b)?), rest))
}

/// Nothing, `:c` or `:c:d` after a method's `)`.
fn original_lines(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let Some(t) = s.strip_prefix(':') else {
        return false;
    };
    match t.split_once(':') {
        Some((c, d)) => line_number(c).is_some() && line_number(d).is_some(),
        None => line_number(t).is_some(),
    }
}

/// One trimmed member line, checked. `class_len` is its class descriptor's
/// length: a method whose key would pass `MAX_KEY_TEXT` is refused as soon
/// as its signature does, before more of it is built.
fn member_line<'a>(
    line: &'a str,
    obf_of: &HashMap<&str, &str>,
    class_len: usize,
) -> Option<Member<'a>> {
    let (lhs, obf) = line.rsplit_once(" -> ")?;
    let obf = obf.trim();
    let constructor = matches!(obf, "<init>" | "<clinit>");
    if !constructor && !valid_mapped_member(obf) {
        return None;
    }
    let (range, lhs) = match lhs.as_bytes().first() {
        Some(b) if b.is_ascii_digit() => {
            let (r, rest) = line_range(lhs)?;
            (Some(r), rest)
        }
        _ => (None, lhs),
    };
    let (ty, rest) = lhs.trim().split_once(' ')?;
    let ret = type_desc(ty, obf_of)?;
    let Some(open) = rest.find('(') else {
        // A field: one name, no range, not void.
        if range.is_some() || constructor || ret == "V" || !valid_mapped_member(rest) {
            return None;
        }
        return Some(Member::Field {
            ty: ret,
            orig: rest,
            obf,
        });
    };
    let name = rest.get(..open)?;
    let after = rest.get(open.saturating_add(1)..)?;
    let close = after.find(')')?;
    let params = after.get(..close)?;
    if !original_lines(after.get(close.saturating_add(1)..)?) {
        return None;
    }
    // The key is `<class>-><obf><sig>`.
    let room =
        crate::MAX_KEY_TEXT.checked_sub(class_len.saturating_add(2).saturating_add(obf.len()))?;
    let mut sig = String::from("(");
    if !params.is_empty() {
        for p in params.split(',') {
            sig.push_str(&type_desc(p.trim(), obf_of)?);
            if sig.len() > room {
                return None;
            }
        }
    }
    sig.push(')');
    sig.push_str(&ret);
    if sig.len() > room {
        return None;
    }
    let own = matches!(name, "<init>" | "<clinit>");
    if own != constructor {
        return None;
    }
    let (orig, sig) = if own {
        (None, None)
    } else if let Some((class, simple)) = name.rsplit_once('.') {
        // An inlined frame of another class's method.
        if !valid_mapped_class(class) || !valid_mapped_member(simple) {
            return None;
        }
        (None, None)
    } else if valid_mapped_member(name) {
        (Some(name), Some(sig))
    } else {
        return None;
    };
    Some(Member::Method {
        range,
        sig,
        orig,
        obf,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use super::*;

    fn known(c: &str) -> bool {
        matches!(c, "La/b;" | "La/c;" | "Lz;")
    }

    #[test]
    fn mapping_reads_classes_and_members_skips_comments() {
        let m = parse_mapping(
            b"# {\"id\":\"r8\"}\ncom.app.Login -> a.b:\n    1:3:boolean check(java.lang.String) -> a\n    java.lang.String token -> b\n",
            &|c| c == "La/b;",
        )
        .unwrap();
        assert_eq!(m.map.classes.get("La/b;").unwrap().0, "com.app.Login");
        assert_eq!(m.map.classes.get("La/b;").unwrap().1, RenameOrigin::Mapping);
        assert_eq!(m.skipped, 0);
        assert_eq!(
            m.map
                .methods
                .get("La/b;->a(Ljava/lang/String;)Z")
                .unwrap()
                .0,
            "check"
        );
        assert_eq!(
            m.map.fields.get("La/b;->b:Ljava/lang/String;").unwrap().0,
            "token"
        );
        assert_eq!(m.unknown_classes, 0);
    }

    #[test]
    fn member_types_go_through_the_class_map() {
        let text = "com.app.Login -> a.b:\n\
            \x20   com.app.Session[] sessions -> a\n\
            \x20   com.app.Session open(int,long[],com.app.Login) -> b\n\
            \x20   void <init>() -> <init>\n\
            \x20   1:1:void com.other.Inlined.helper():5:5 -> c\n\
            \x20   1:1:int helper(int):6:6 -> c\n\
            \x20   1:1:void login():10:10 -> c\n\
            \x20   # {\"id\":\"sourceFile\"}\n\
            com.app.Session -> a.c:\n\
            \x20   int count -> count\n\
            Top -> z:\n";
        let m = parse_mapping(text.as_bytes(), &known).unwrap();
        assert_eq!(m.skipped, 0, "{m:?}");
        assert_eq!(m.map.fields.get("La/b;->a:[La/c;").unwrap().0, "sessions");
        assert_eq!(
            m.map.methods.get("La/b;->b(I[JLa/b;)La/c;").unwrap().0,
            "open"
        );
        // The outer frame of an inlined group names the method.
        assert_eq!(m.map.methods.get("La/b;->c()V").unwrap().0, "login");
        assert_eq!(m.map.methods.len(), 2);
        // An unchanged name is no rename.
        assert!(!m.map.fields.contains_key("La/c;->count:I"));
        assert_eq!(m.map.classes.get("Lz;").unwrap().0, "Top");
    }

    #[test]
    fn unknown_classes_counted() {
        let text = "com.app.Login -> a.b:\n    int x -> a\ncom.gone.Thing -> q.r:\n    int y -> a\n    void z() -> b\n";
        let m = parse_mapping(text.as_bytes(), &known).unwrap();
        assert_eq!(m.unknown_classes, 1);
        assert_eq!(m.skipped, 0);
        assert!(!m.map.classes.contains_key("Lq/r;"));
        assert!(!m.map.fields.contains_key("Lq/r;->a:I"));
        assert_eq!(m.map.len(), 2);
    }

    /// Review Focus 2: a line past 64 KiB is skipped and counted, never
    /// read; a skipped class line takes its members with it (counted), so
    /// they can't land on the class before it.
    #[test]
    fn long_lines_skipped_and_counted() {
        let long = "x".repeat(70 * 1024);
        let text = format!(
            "com.app.Login -> a.b:\n    int {long} -> a\n    int ok -> b\ncom.{long} -> a.c:\n    int lost -> a\n    void gone() -> b\n"
        );
        let m = parse_mapping(text.as_bytes(), &known).unwrap();
        assert_eq!(m.skipped, 4);
        assert_eq!(m.map.fields.get("La/b;->b:I").unwrap().0, "ok");
        assert!(!m.map.classes.contains_key("La/c;"));
        assert!(!m.map.fields.contains_key("La/c;->a:I"));
        assert_eq!(m.map.len(), 2);
    }

    #[test]
    fn malformed_lines_skipped_and_counted() {
        let text = "com.app.Login -> a.b:\n\
            \x20   int -> a\n\
            \x20   int x y -> a\n\
            \x20   void f(int -> b\n\
            \x20   void f(bogus type) -> b\n\
            \x20   int has space -> c\n\
            \x20   int ok -> d\n\
            \x20   x:y:void g() -> e\n\
            not a class line\n\
            \x20   int orphan -> f\n\
            \x20   int \u{e9}t\u{e9} -> g\n\
            \u{ff}\n";
        let mut bytes = text.as_bytes().to_vec();
        bytes.extend_from_slice(b"\xff\xfe -> q:\n");
        let m = parse_mapping(&bytes, &known).unwrap();
        assert_eq!(m.map.fields.get("La/b;->d:I").unwrap().0, "ok");
        assert_eq!(m.map.len(), 2);
        assert_eq!(m.skipped, 11, "{m:?}");
    }

    #[test]
    fn crlf_and_last_line_without_newline() {
        let m = parse_mapping(b"com.app.Login -> a.b:\r\n    int ok -> d", &known).unwrap();
        assert_eq!(m.skipped, 0);
        assert_eq!(m.map.fields.get("La/b;->d:I").unwrap().0, "ok");
    }

    #[test]
    fn over_32_mib_refused() {
        let mut bytes = vec![b'#'; MAX_MAPPING_BYTES as usize + 1];
        bytes[0] = b'#';
        assert_eq!(
            parse_mapping(&bytes, &known).unwrap_err(),
            MappingError::TooLarge
        );
        bytes.pop();
        assert!(parse_mapping(&bytes, &known).is_ok());
        assert_eq!(
            MappingError::TooLarge.to_string(),
            "The mapping file is larger than 32 MiB"
        );
    }

    /// The class line of a type whose obfuscated name is about 1 KiB.
    fn long_type_line() -> (String, String) {
        let obf = format!("q.{}", "q".repeat(1000));
        (format!("orig.Q -> {obf}:\n"), class_desc(&obf))
    }

    /// Review fix round 1: short field lines whose type maps to a 1 KiB
    /// name can't grow the map past its byte cap; the rest is counted.
    #[test]
    fn kept_entries_stay_under_the_byte_cap() {
        let (q_line, q_desc) = long_type_line();
        let mut text = q_line;
        text.push_str("orig.K -> a.b:\n");
        let lines = MAX_MAPPING_KEPT_BYTES / 1000 + 2_000;
        for i in 0..lines {
            text.push_str(&format!("    orig.Q f{i} -> g{i}\n"));
        }
        let known = |d: &str| d == "La/b;" || d == q_desc;
        let m = parse_mapping(text.as_bytes(), &known).unwrap();
        let kept: usize = m
            .map
            .fields
            .iter()
            .map(|(k, (v, _))| k.len() + v.len())
            .sum();
        assert!(kept <= MAX_MAPPING_KEPT_BYTES, "{kept}");
        assert!(m.map.len() <= MAX_MAPPING_ENTRIES);
        assert!(m.left_out > 0);
        assert_eq!(m.map.len() as u64 + m.left_out, lines as u64 + 2);
    }

    #[test]
    fn entries_past_the_count_cap_are_counted() {
        let mut text = String::from("orig.K -> a.b:\n");
        let lines = MAX_MAPPING_ENTRIES + 10;
        for i in 0..lines {
            text.push_str(&format!("    int f{i} -> g{i}\n"));
        }
        let m = parse_mapping(text.as_bytes(), &known).unwrap();
        assert_eq!(m.map.len(), MAX_MAPPING_ENTRIES);
        assert_eq!(m.left_out, 11);
    }

    /// A 64 KiB method line of 1 KiB parameter types is refused before its
    /// 32 MB signature is built.
    #[test]
    fn long_method_line_refused_cheaply() {
        let (q_line, q_desc) = long_type_line();
        let mut text = q_line;
        text.push_str("orig.K -> a.b:\n");
        let params = vec!["orig.Q"; (MAX_MAPPING_LINE - 64) / 7].join(",");
        let n = 200;
        for _ in 0..n {
            text.push_str(&format!("    void check({params}) -> a\n"));
        }
        let known = |d: &str| d == "La/b;" || d == q_desc;
        let start = std::time::Instant::now();
        let m = parse_mapping(text.as_bytes(), &known).unwrap();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(m.skipped, n);
        assert!(m.map.methods.is_empty());
    }

    /// Classes the APK lacks don't feed member types (nor memory).
    #[test]
    fn unknown_classes_leave_types_alone() {
        let m = parse_mapping(
            b"orig.Gone -> z.y:\norig.K -> a.b:\n    orig.Gone f -> g\n",
            &known,
        )
        .unwrap();
        assert_eq!(
            m.map.field("La/b;->g:Lorig/Gone;"),
            Some("f"),
            "{:?}",
            m.map.fields.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn two_million_lines_cap() {
        let ok = "#\n".repeat(MAX_MAPPING_LINES);
        assert!(parse_mapping(ok.as_bytes(), &known).is_ok());
        let over = format!("{ok}#");
        let e = parse_mapping(over.as_bytes(), &known).unwrap_err();
        assert_eq!(e, MappingError::TooManyLines);
        assert_eq!(
            e.to_string(),
            "The mapping file has more than 2,000,000 lines (line 2,000,001)"
        );
    }

    #[test]
    fn rename_rule_refuses_bad_names() {
        for good in ["a", "Login", "_x", "$y", "check2", &"a".repeat(128)] {
            assert!(valid_rename(good), "{good}");
        }
        for bad in [
            "",
            "2fast",
            "has space",
            "a.b",
            "a/b",
            "a;b",
            "<init>",
            "é",
            "a-b",
            "line\nbreak",
            &"a".repeat(129),
        ] {
            assert!(!valid_rename(bad), "{bad:?}");
        }
    }

    #[test]
    fn debug_shows_counts_only() {
        let m = parse_mapping(b"com.secret.Token -> a.b:\n    int hunter2 -> a\n", &known).unwrap();
        let mut notes = CommentMap::default();
        notes.insert(NoteTarget::Class("La/b;".into()), "password hunter2".into());
        let dbg = format!("{m:?} {:?} {notes:?}", m.map);
        assert!(!dbg.contains("hunter2") && !dbg.contains("secret"), "{dbg}");
        assert!(!format!("{:?}", NoteTarget::Insn("La/b;->a()V".into(), 3)).contains("La/b"));
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Seeded random bytes, mutations and truncations of a real-looking
    /// mapping never panic, and every result keeps the rename rules.
    #[test]
    fn mapping_mutations_never_panic() {
        let base = b"# compiler: R8\n# {\"id\":\"com.android.tools.r8.mapping\"}\n\
com.app.Login -> a.b:\n    java.lang.String token -> a\n    1:3:boolean check(java.lang.String):10:12 -> a\n\
    1:1:void com.x.Y.z():5:5 -> b\n    1:1:void outer():7 -> b\n    int[][] grid -> c\n\
com.app.Session -> a.c:\n    void <init>(com.app.Login) -> <init>\n    a.b login -> d\n"
            .to_vec();
        let check = |bytes: &[u8]| {
            if let Ok(m) = parse_mapping(bytes, &known) {
                for (k, (v, _)) in &m.map.classes {
                    assert!(k.starts_with('L') && k.ends_with(';'));
                    assert!(valid_mapped_class(v), "{v:?}");
                }
                for (k, (v, _)) in m.map.methods.iter().chain(&m.map.fields) {
                    assert!(k.contains("->"));
                    assert!(valid_mapped_member(v), "{v:?}");
                }
            }
        };
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for _ in 0..3_000 {
            let mut v = base.clone();
            for _ in 0..=rng.below(6) {
                let at = rng.below(v.len());
                match rng.below(4) {
                    0 => v[at] = rng.next() as u8,
                    1 => v.insert(at, b"\n :->().[]#"[rng.below(11)]),
                    2 => {
                        v.remove(at);
                    }
                    _ => v[at] = b' ',
                }
                if v.is_empty() {
                    break;
                }
            }
            check(&v);
        }
        for cut in 0..base.len() {
            check(&base[..cut]);
        }
        for _ in 0..500 {
            let n = rng.below(512);
            let v: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
            check(&v);
        }
    }
}
