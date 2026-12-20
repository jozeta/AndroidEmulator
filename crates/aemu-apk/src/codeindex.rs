//! The code index the workbench's Strings search and "Find likely secrets"
//! run over: every DEX string, every class and method a DEX names (marked
//! defined where the app defines it), and every string value of every
//! resource (every type, plain entries and bag items such as
//! `@array/pins[2]` and `@plurals/songs[one]`, every configuration;
//! decision 15 as amended). Native strings are added by the core (T11).
//! UI-free, and it doesn't search: `aemu-core` does, with `regex`.
//!
//! - **Order:** every APK's resources first, then every APK's DEX files, so
//!   when the text cap stops the index it drops code, never resources.
//! - **Hostile input:** the APKs are read with our own bounded zip reader;
//!   each DEX entry within `MAX_DEX_BYTES`, `resources.arsc` within
//!   `MAX_ARSC_BYTES`, both through their own capped parsers.
//! - **One DEX in memory at a time:** each DEX entry is read, parsed,
//!   indexed and dropped before the next.
//! - **Bounded:** every entry is charged before its text is allocated,
//!   against [`MAX_INDEX_TEXT`] bytes in all (its text, its place and
//!   `ENTRY_OVERHEAD` for its share of the list and the dedup table). Past
//!   it the index stops, `truncated` is set and a note says where.
//!   Signatures are cut at `MAX_SIGNATURE` bytes.
//! - **Deduplicated:** strings, classes and methods are kept once per text
//!   over every DEX file of every APK (the first place they are seen; a
//!   class or method takes the place of the file that defines it).
//!   Resources are kept per APK, id, item and value.
//! - **Notes** name the file they are about (`base.apk!/classes2.dex: …`),
//!   are plain text, and stop at `MAX_INDEX_NOTES` with a count of the rest.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::path::Path;
use std::sync::Arc;

use crate::dex::{
    Dex, MAX_DEX_BYTES, MethodRef, is_dex_name, java_class_name, java_type, parse_dex,
};
use crate::{Apk, MAX_ARSC_BYTES, MAX_RES_STRINGS, open_apk, parse_arsc};

/// Most bytes the code index keeps (texts, places and per-entry room).
pub const MAX_INDEX_TEXT: usize = 256 << 20;
/// Room charged per entry besides its texts: its slot in the list (twice,
/// for the list's growth) and in the dedup table.
const ENTRY_OVERHEAD: usize = 2 * std::mem::size_of::<CodeEntry>() + 32;
/// Longest method signature kept, in bytes; longer ones end in "…".
const MAX_SIGNATURE: usize = 4_096;
/// Most notes kept; the rest are counted in a last note.
const MAX_INDEX_NOTES: usize = 200;
/// "No next entry" in the dedup chains.
const NONE: u32 = u32::MAX;

/// What an index entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeKind {
    /// A DEX string.
    String,
    /// A class a DEX defines or refers to, as a Java name.
    Class,
    /// A method a DEX defines or refers to, as `pkg.Class.name(params): ret`.
    Method,
    /// A string resource value; its place names `@string/<name>`.
    Resource,
    /// A string from a native library (added by the core).
    NativeString,
}

/// One index entry. `text` and `place` come from the APK and are shown as
/// plain text only. `defined` is whether the app defines the class or
/// method (not only refers to it); true for strings and resources.
#[derive(Clone, PartialEq, Eq)]
pub struct CodeEntry {
    pub kind: CodeKind,
    pub text: String,
    pub place: String,
    pub defined: bool,
}

impl fmt::Debug for CodeEntry {
    // Lengths only: texts can be secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeEntry")
            .field("kind", &self.kind)
            .field("text_len", &self.text.len())
            .field("place_len", &self.place.len())
            .field("defined", &self.defined)
            .finish()
    }
}

/// The index over one app's APKs (base and splits).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CodeIndex {
    pub entries: Vec<CodeEntry>,
    /// What couldn't be read or was cut, each naming its file.
    pub notes: Vec<String>,
    /// The index stopped at [`MAX_INDEX_TEXT`].
    pub truncated: bool,
    /// Logical DEX files indexed (each file of a `041` container counts).
    pub dex_files: u32,
    /// Classes and methods the app defines (distinct names).
    pub classes: u32,
    pub methods: u32,
}

impl fmt::Debug for CodeIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeIndex")
            .field("entries", &self.entries.len())
            .field("notes", &self.notes.len())
            .field("truncated", &self.truncated)
            .field("dex_files", &self.dex_files)
            .field("classes", &self.classes)
            .field("methods", &self.methods)
            .finish()
    }
}

/// Indexes the APKs, each given as (its display name, its path): first
/// every APK's resource strings, in order (small, and where secrets most
/// often sit, so the text cap never drops them for code), then every APK's
/// `classes.dex`, `classes2.dex` … (the names Android loads code from). A
/// file that can't be read is a note naming it, and the rest is still
/// indexed.
pub fn build_code_index(apks: &[(String, &Path)]) -> CodeIndex {
    build(apks, MAX_INDEX_TEXT)
}

/// The index full: stop everything.
struct Full;

fn build(apks: &[(String, &Path)], cap: usize) -> CodeIndex {
    let mut b = Builder::new(cap);
    let mut opened = Vec::new();
    for (name, path) in apks {
        let mut apk = match open_apk(path) {
            Ok(apk) => apk,
            Err(e) => {
                b.note(format!("{name}: {e}"));
                continue;
            }
        };
        if apk.entries().iter().any(|e| e.name == "resources.arsc")
            && b.index_resources(&mut apk, name).is_err()
        {
            return b.finish();
        }
        opened.push((name, apk));
    }
    for (name, mut apk) in opened {
        if b.index_code(&mut apk, name).is_err() {
            break;
        }
    }
    b.finish()
}

struct Builder {
    index: CodeIndex,
    cap: usize,
    used: usize,
    hasher: RandomState,
    /// Hash of (kind, text) -> the latest entry with it.
    heads: HashMap<u64, u32>,
    /// Per entry: the previous entry with the same hash, or `NONE`.
    chain: Vec<u32>,
    more_notes: usize,
    resources: usize,
}

impl Builder {
    fn new(cap: usize) -> Builder {
        Builder {
            index: CodeIndex::default(),
            cap,
            used: 0,
            hasher: RandomState::new(),
            heads: HashMap::new(),
            chain: Vec::new(),
            more_notes: 0,
            resources: 0,
        }
    }

    fn note(&mut self, text: String) {
        if self.index.notes.len() < MAX_INDEX_NOTES {
            self.index.notes.push(text);
        } else {
            self.more_notes += 1;
        }
    }

    fn finish(mut self) -> CodeIndex {
        if self.more_notes > 0 {
            let more = self.more_notes;
            self.index.notes.push(format!("… {more} more notes"));
        }
        let defined = |kind| {
            let n = self
                .index
                .entries
                .iter()
                .filter(|e| e.kind == kind && e.defined)
                .count();
            u32::try_from(n).unwrap_or(u32::MAX)
        };
        self.index.classes = defined(CodeKind::Class);
        self.index.methods = defined(CodeKind::Method);
        self.index
    }

    fn hash(&self, kind: CodeKind, text: &str) -> u64 {
        self.hasher.hash_one((kind, text))
    }

    /// The entry of `kind` with `text`, if one is kept.
    fn find(&self, hash: u64, kind: CodeKind, text: &str) -> Option<usize> {
        let mut at = *self.heads.get(&hash)?;
        while at != NONE {
            let i = at as usize;
            let e = self.index.entries.get(i)?;
            if e.kind == kind && e.text == text {
                return Some(i);
            }
            at = *self.chain.get(i)?;
        }
        None
    }

    /// Charges `cost`, or stops the index with a note naming `place`.
    fn charge(&mut self, cost: usize, place: &str) -> Result<(), Full> {
        let used = self.used.saturating_add(cost);
        if used > self.cap {
            self.index.truncated = true;
            self.note(format!(
                "{place}: the code index reached its limit of {} MiB; this file's later entries and the files after it aren't indexed.",
                self.cap >> 20
            ));
            return Err(Full);
        }
        self.used = used;
        Ok(())
    }

    /// Adds an entry, charged before its texts are allocated. With
    /// `dedup`, an entry of the same kind and text is kept once: a defined
    /// one replaces a kept reference's place and mark.
    fn add(
        &mut self,
        kind: CodeKind,
        text: &str,
        place: &str,
        defined: bool,
        dedup: bool,
    ) -> Result<(), Full> {
        let hash = self.hash(kind, text);
        if dedup && let Some(i) = self.find(hash, kind, text) {
            let upgrade = self
                .index
                .entries
                .get(i)
                .is_some_and(|e| defined && !e.defined);
            if upgrade {
                self.charge(place.len(), place)?;
                if let Some(e) = self.index.entries.get_mut(i) {
                    let old = e.place.capacity();
                    e.place = place.to_string();
                    e.defined = true;
                    self.used = self.used.saturating_sub(old);
                }
            }
            return Ok(());
        }
        self.charge(
            text.len()
                .saturating_add(place.len())
                .saturating_add(ENTRY_OVERHEAD),
            place,
        )?;
        let Ok(at) = u32::try_from(self.index.entries.len()) else {
            // Stops through the same path as the cap: flag and note.
            return self.charge(usize::MAX, place);
        };
        self.index.entries.push(CodeEntry {
            kind,
            text: text.to_string(),
            place: place.to_string(),
            defined,
        });
        if dedup {
            let previous = self.heads.insert(hash, at).unwrap_or(NONE);
            self.chain.push(previous);
        } else {
            self.chain.push(NONE);
        }
        Ok(())
    }

    /// Indexes one APK's DEX files, in Android's load order.
    fn index_code(&mut self, apk: &mut Apk, name: &str) -> Result<(), Full> {
        let mut dex_names: Vec<(usize, String)> = apk
            .entries()
            .iter()
            .filter(|e| is_dex_name(&e.name))
            .map(|e| (dex_number(&e.name), e.name.clone()))
            .collect();
        dex_names.sort_unstable();
        for (_, entry) in dex_names {
            let place = format!("{name}!/{entry}");
            let bytes = match apk.read_entry(&entry, MAX_DEX_BYTES) {
                Ok(bytes) => bytes,
                Err(e) => {
                    self.note(format!("{place}: {e}"));
                    continue;
                }
            };
            // `parse_dex` takes an `Arc<[u8]>`, so the entry is copied once
            // and the `Vec` dropped right after: a moment at twice the size.
            let files = match parse_dex(Arc::from(bytes)) {
                Ok(files) => files,
                Err(e) => {
                    self.note(format!("{place}: {e}"));
                    continue;
                }
            };
            let several = files.len() > 1;
            for (i, dex) in files.iter().enumerate() {
                let place = if several {
                    format!("{place} (file {})", i + 1)
                } else {
                    place.clone()
                };
                self.index.dex_files = self.index.dex_files.saturating_add(1);
                self.index_dex(dex, &place)?;
                for n in dex.notes() {
                    self.note(format!("{place}: {n}"));
                }
            }
            // `files` (the only DEX in memory) is dropped here.
        }
        Ok(())
    }

    fn index_dex(&mut self, dex: &Dex, place: &str) -> Result<(), Full> {
        let mut unreadable = 0usize;
        for i in 0..dex.string_count() {
            let Ok(i) = u32::try_from(i) else { break };
            match dex.string(i) {
                Some(s) => self.add(CodeKind::String, &s, place, true, true)?,
                None => unreadable += 1,
            }
        }
        if unreadable > 0 {
            self.note(format!(
                "{place}: {unreadable} strings couldn't be read and aren't indexed."
            ));
        }
        let mut defined_types = HashSet::new();
        let mut defined_methods = HashSet::new();
        for i in 0..dex.class_def_count() {
            let Ok(i) = u32::try_from(i) else { break };
            let Some(class) = dex.class_def(i) else {
                continue;
            };
            defined_types.insert(class.class);
            if let Some(data) = &class.data {
                for m in data.direct_methods.iter().chain(&data.virtual_methods) {
                    defined_methods.insert(m.method);
                }
            }
        }
        for t in 0..dex.type_count() {
            let Ok(t) = u32::try_from(t) else { break };
            let Some(name) = dex.type_descriptor(t).and_then(|d| java_class_name(&d)) else {
                continue;
            };
            let defined = defined_types.contains(&t);
            self.add(CodeKind::Class, &name, place, defined, true)?;
        }
        for m in 0..dex.method_count() {
            let Ok(m) = u32::try_from(m) else { break };
            let Some(method) = dex.method(m) else {
                continue;
            };
            let text = method_text(&method);
            let defined = defined_methods.contains(&m);
            self.add(CodeKind::Method, &text, place, defined, true)?;
        }
        Ok(())
    }

    fn index_resources(&mut self, apk: &mut Apk, name: &str) -> Result<(), Full> {
        let place = format!("{name}!/resources.arsc");
        let table = match apk
            .read_entry("resources.arsc", MAX_ARSC_BYTES)
            .and_then(|bytes| parse_arsc(&bytes))
        {
            Ok(table) => table,
            Err(e) => {
                self.note(format!("{place}: {e}"));
                return Ok(());
            }
        };
        let left = MAX_RES_STRINGS.saturating_sub(self.resources);
        let (list, cut) = table.string_resources(left);
        drop(table);
        if cut {
            self.note(format!(
                "{place}: only the first {} string resources are indexed (limit reached).",
                self.resources.saturating_add(list.len())
            ));
        }
        self.resources = self.resources.saturating_add(list.len());
        for r in list {
            let at = format!("{place} {}", r.label());
            self.add(CodeKind::Resource, &r.value, &at, true, false)?;
        }
        Ok(())
    }
}

/// `classes.dex` is 1, `classes<N>.dex` is N (for Android's load order).
fn dex_number(name: &str) -> usize {
    name.strip_prefix("classes")
        .and_then(|n| n.strip_suffix(".dex"))
        .and_then(|n| n.parse().ok())
        .unwrap_or(1)
}

/// `pkg.Class.name(param, param): ret`, at most `MAX_SIGNATURE` bytes
/// (then ending in "…"); `(?)` when the prototype couldn't be read.
fn method_text(m: &MethodRef) -> String {
    let mut out = String::new();
    let class = java_class_name(&m.class).unwrap_or_else(|| java_type(&m.class));
    let mut ok = push_capped(&mut out, &class)
        && push_capped(&mut out, ".")
        && push_capped(&mut out, &m.name)
        && push_capped(&mut out, "(");
    match &m.proto {
        Some(proto) => {
            for (i, p) in proto.params.iter().enumerate() {
                if !ok {
                    break;
                }
                if i > 0 {
                    ok = push_capped(&mut out, ", ");
                }
                ok = ok && push_capped(&mut out, &java_type(p));
            }
            ok =
                ok && push_capped(&mut out, "): ") && push_capped(&mut out, &java_type(&proto.ret));
        }
        None => ok = ok && push_capped(&mut out, "?)"),
    }
    if !ok {
        out.push('…');
    }
    out.shrink_to_fit();
    out
}

/// Appends as much of `s` as fits in `MAX_SIGNATURE` bytes (on a character
/// boundary); false when it didn't all fit.
fn push_capped(out: &mut String, s: &str) -> bool {
    let room = MAX_SIGNATURE.saturating_sub(out.len());
    if s.len() <= room {
        out.push_str(s);
        return true;
    }
    let mut end = room;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(s.get(..end).unwrap_or_default());
    false
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::io::{Cursor, Write};
    use std::path::PathBuf;

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::arsc::tests::named_string_table;
    use crate::dex::testdex::{ClassSpec, DexSpec, MethodSpec, ProtoSpec};

    fn zip_bytes(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .large_file(false);
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    struct Apks {
        _dir: tempfile::TempDir,
        paths: Vec<(String, PathBuf)>,
    }

    /// An APK's name and its files (name, bytes).
    type ApkSpec<'a> = (&'a str, Vec<(&'a str, Vec<u8>)>);

    impl Apks {
        fn new(apks: &[ApkSpec<'_>]) -> Apks {
            let dir = tempfile::tempdir().unwrap();
            let mut paths = Vec::new();
            for (name, files) in apks {
                let path = dir.path().join(name);
                std::fs::write(&path, zip_bytes(files)).unwrap();
                paths.push((name.to_string(), path));
            }
            Apks { _dir: dir, paths }
        }

        fn list(&self) -> Vec<(String, &Path)> {
            self.paths
                .iter()
                .map(|(n, p)| (n.clone(), p.as_path()))
                .collect()
        }
    }

    /// A DEX defining class `class` (`Lname;`) with a method `run()V`, that
    /// refers to `java.lang.Object.<init>()V` and holds `extra` strings.
    /// Strings are sorted, as the format wants.
    fn dex(class: &str, extra: &[&str]) -> Vec<u8> {
        let desc = format!("L{class};");
        let mut strings: Vec<String> = ["<init>", "Ljava/lang/Object;", "V", "run"]
            .iter()
            .map(|s| s.to_string())
            .chain([desc.clone()])
            .chain(extra.iter().map(|s| s.to_string()))
            .collect();
        strings.sort();
        strings.dedup();
        let at = |s: &str| strings.iter().position(|x| x == s).unwrap() as u32;
        // Types: the class, Object, V.
        let types = vec![at(&desc), at("Ljava/lang/Object;"), at("V")];
        let protos = vec![ProtoSpec {
            shorty: at("V"),
            ret: 2,
            params: vec![],
        }];
        let methods = vec![(0, 0, at("run")), (1, 0, at("<init>"))];
        DexSpec {
            types,
            protos,
            methods,
            classes: vec![ClassSpec {
                class: 0,
                superclass: 1,
                virtual_methods: vec![MethodSpec {
                    method: 0,
                    access: 1,
                    code: None,
                }],
                ..ClassSpec::default()
            }],
            strings,
            ..DexSpec::default()
        }
        .write()
    }

    fn find<'a>(index: &'a CodeIndex, kind: CodeKind, text: &str) -> Vec<&'a CodeEntry> {
        index
            .entries
            .iter()
            .filter(|e| e.kind == kind && e.text == text)
            .collect()
    }

    fn entry(kind: CodeKind, text: &str, place: &str, defined: bool) -> CodeEntry {
        CodeEntry {
            kind,
            text: text.to_string(),
            place: place.to_string(),
            defined,
        }
    }

    #[test]
    fn index_holds_strings_classes_methods_and_resources() {
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                (
                    "classes.dex",
                    dex("com/example/Main", &["https://api.example.com"]),
                ),
                (
                    "resources.arsc",
                    named_string_table(&[("app_name", "Demo"), ("api_key", "sk_live_123")]),
                ),
                ("assets/readme.txt", b"not code".to_vec()),
            ],
        )]);
        let index = build_code_index(&apks.list());
        assert_eq!(index.notes, Vec::<String>::new());
        assert!(!index.truncated);
        assert_eq!((index.dex_files, index.classes, index.methods), (1, 1, 1));
        let dex = "base.apk!/classes.dex";
        assert_eq!(
            find(&index, CodeKind::String, "https://api.example.com"),
            vec![&entry(
                CodeKind::String,
                "https://api.example.com",
                dex,
                true
            )]
        );
        assert_eq!(
            find(&index, CodeKind::Class, "com.example.Main"),
            vec![&entry(CodeKind::Class, "com.example.Main", dex, true)]
        );
        assert_eq!(
            find(&index, CodeKind::Class, "java.lang.Object"),
            vec![&entry(CodeKind::Class, "java.lang.Object", dex, false)]
        );
        assert_eq!(
            find(&index, CodeKind::Method, "com.example.Main.run(): void"),
            vec![&entry(
                CodeKind::Method,
                "com.example.Main.run(): void",
                dex,
                true
            )]
        );
        assert_eq!(
            find(&index, CodeKind::Method, "java.lang.Object.<init>(): void").len(),
            1
        );
        assert!(!find(&index, CodeKind::Method, "java.lang.Object.<init>(): void")[0].defined);
        assert_eq!(
            find(&index, CodeKind::Resource, "sk_live_123"),
            vec![&entry(
                CodeKind::Resource,
                "sk_live_123",
                "base.apk!/resources.arsc @string/api_key",
                true
            )]
        );
        assert_eq!(find(&index, CodeKind::Resource, "Demo").len(), 1);
        // Class descriptors aren't listed as classes twice, and V is no class.
        assert!(find(&index, CodeKind::Class, "V").is_empty());
    }

    #[test]
    fn duplicate_strings_across_dex_kept_once() {
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                ("classes.dex", dex("a/One", &["shared-secret", "only-one"])),
                ("classes2.dex", dex("a/Two", &["shared-secret", "only-two"])),
            ],
        )]);
        let index = build_code_index(&apks.list());
        assert_eq!(index.dex_files, 2);
        assert_eq!(
            find(&index, CodeKind::String, "shared-secret"),
            vec![&entry(
                CodeKind::String,
                "shared-secret",
                "base.apk!/classes.dex",
                true
            )]
        );
        assert_eq!(
            find(&index, CodeKind::String, "only-two")[0].place,
            "base.apk!/classes2.dex"
        );
        // java.lang.Object is referred to by both and listed once.
        assert_eq!(find(&index, CodeKind::Class, "java.lang.Object").len(), 1);
        assert_eq!(
            find(&index, CodeKind::Method, "java.lang.Object.<init>(): void").len(),
            1
        );
        assert_eq!((index.classes, index.methods), (2, 2));
    }

    #[test]
    fn class_defined_in_a_later_dex_is_marked_defined_there() {
        // classes.dex refers to a/Two (as a type), classes2.dex defines it.
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                ("classes.dex", dex("a/One", &["La/Two;"])),
                ("classes2.dex", dex("a/Two", &[])),
            ],
        )]);
        let index = build_code_index(&apks.list());
        let two = find(&index, CodeKind::Class, "a.Two");
        assert_eq!(two.len(), 1);
        assert!(two[0].defined);
        assert_eq!(two[0].place, "base.apk!/classes2.dex");
    }

    #[test]
    fn damaged_dex_is_a_note_naming_it() {
        let apks = Apks::new(&[
            (
                "base.apk",
                vec![
                    ("classes.dex", dex("a/Good", &["still-here"])),
                    ("classes2.dex", b"dex\n035\0this is no dex file".to_vec()),
                ],
            ),
            ("broken.apk", vec![]),
        ]);
        let mut list = apks.list();
        let missing = apks.paths[0].1.with_file_name("missing.apk");
        list.push(("missing.apk".to_string(), missing.as_path()));
        // A file that isn't a zip at all.
        std::fs::write(&apks.paths[1].1, b"plain text").unwrap();
        let index = build_code_index(&list);
        assert_eq!(index.dex_files, 1);
        assert_eq!(find(&index, CodeKind::String, "still-here").len(), 1);
        assert_eq!(index.notes.len(), 3, "{:?}", index.notes);
        // APKs that don't open are noted in the first (resources) pass.
        assert!(index.notes[0].starts_with("broken.apk: "));
        assert!(index.notes[1].starts_with("missing.apk: "));
        assert!(index.notes[2].starts_with("base.apk!/classes2.dex: "));
        assert!(!index.truncated);
    }

    #[test]
    fn split_dex_files_are_indexed() {
        let apks = Apks::new(&[
            (
                "base.apk",
                vec![
                    ("classes2.dex", dex("a/Second", &[])),
                    ("classes.dex", dex("a/First", &[])),
                    // Not a name Android loads code from.
                    ("assets/classes.dex", dex("a/Hidden", &[])),
                ],
            ),
            (
                "split_feature.apk",
                vec![("classes.dex", dex("a/Feature", &["feature-only"]))],
            ),
        ]);
        let index = build_code_index(&apks.list());
        assert_eq!(index.dex_files, 3);
        assert_eq!(index.classes, 3);
        assert!(find(&index, CodeKind::Class, "a.Hidden").is_empty());
        assert_eq!(
            find(&index, CodeKind::String, "feature-only")[0].place,
            "split_feature.apk!/classes.dex"
        );
        // classes.dex comes before classes2.dex, as Android loads them.
        let first = index
            .entries
            .iter()
            .position(|e| e.text == "a.First")
            .unwrap();
        let second = index
            .entries
            .iter()
            .position(|e| e.text == "a.Second")
            .unwrap();
        assert!(first < second);
    }

    #[test]
    fn text_cap_truncates_with_note() {
        let many: Vec<String> = (0..500).map(|i| format!("string number {i:04}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let apks = Apks::new(&[(
            "base.apk",
            vec![
                ("classes.dex", dex("a/Big", &refs)),
                ("resources.arsc", named_string_table(&[("k", "v")])),
            ],
        )]);
        let cap = 16 * 1024;
        let index = build(&apks.list(), cap);
        assert!(index.truncated);
        assert!(index.entries.len() < 500);
        let kept: usize = index
            .entries
            .iter()
            .map(|e| e.text.capacity() + e.place.capacity() + ENTRY_OVERHEAD)
            .sum();
        assert!(kept <= cap, "{kept} > {cap}");
        assert_eq!(
            index.notes.iter().filter(|n| n.contains("limit")).count(),
            1,
            "{:?}",
            index.notes
        );
        // The full index fits the real cap.
        assert!(!build_code_index(&apks.list()).truncated);
    }

    #[test]
    fn resources_survive_text_cap() {
        let many: Vec<String> = (0..500).map(|i| format!("string number {i:04}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        // Two APKs, the split's resources after the base's large DEX: all
        // resources are indexed before any DEX, so the cut drops code only.
        let apks = Apks::new(&[
            (
                "base.apk",
                vec![
                    ("classes.dex", dex("a/Big", &refs)),
                    (
                        "resources.arsc",
                        named_string_table(&[("google_api_key", "AIzaBase")]),
                    ),
                ],
            ),
            (
                "split_config.de.apk",
                vec![(
                    "resources.arsc",
                    named_string_table(&[("api_key", "sk_live_split")]),
                )],
            ),
        ]);
        let index = build(&apks.list(), 16 * 1024);
        assert!(index.truncated);
        assert_eq!(
            find(&index, CodeKind::Resource, "AIzaBase")[0].place,
            "base.apk!/resources.arsc @string/google_api_key"
        );
        assert_eq!(
            find(&index, CodeKind::Resource, "sk_live_split")[0].place,
            "split_config.de.apk!/resources.arsc @string/api_key"
        );
        assert_eq!(index.entries[0].kind, CodeKind::Resource);
        let note = index.notes.iter().find(|n| n.contains("limit")).unwrap();
        assert!(note.starts_with("base.apk!/classes.dex: "), "{note}");
    }

    #[test]
    fn array_and_plurals_strings_are_indexed() {
        let apks = Apks::new(&[(
            "base.apk",
            vec![("resources.arsc", crate::arsc::tests::bag_table())],
        )]);
        let index = build_code_index(&apks.list());
        assert_eq!(index.notes, Vec::<String>::new());
        let places: Vec<(&str, &str)> = index
            .entries
            .iter()
            .filter(|e| e.kind == CodeKind::Resource)
            .map(|e| (e.text.as_str(), e.place.as_str()))
            .collect();
        let at = "base.apk!/resources.arsc ";
        assert_eq!(
            places,
            vec![
                ("plain text", &*format!("{at}@string/plain")),
                ("sha256/AAA=", &*format!("{at}@array/pins[0]")),
                ("sha256/BBB=", &*format!("{at}@array/pins[1]")),
                ("%d song", &*format!("{at}@plurals/songs[one]")),
                ("%d songs", &*format!("{at}@plurals/songs[other]")),
            ]
        );
    }

    #[test]
    fn long_signatures_are_cut() {
        let long = format!("L{};", "a".repeat(3_000));
        let m = MethodRef {
            class: Arc::from(long.as_str()),
            name: Arc::from("go"),
            proto: Some(crate::ProtoRef {
                shorty: Arc::from("VLL"),
                ret: Arc::from("V"),
                params: vec![Arc::from(long.as_str()), Arc::from(long.as_str())].into(),
                params_off: 0,
            }),
        };
        let text = method_text(&m);
        assert!(text.len() <= MAX_SIGNATURE + '…'.len_utf8());
        assert!(text.ends_with('…'));
        let m = MethodRef {
            class: Arc::from("La/B;"),
            name: Arc::from("go"),
            proto: None,
        };
        assert_eq!(method_text(&m), "a.B.go(?)");
    }

    #[test]
    fn mutated_dex_and_arsc_never_panic() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let dex_bytes = dex("a/Fuzz", &["one", "two"]);
        let arsc = named_string_table(&[("k", "v"), ("k2", "v2")]);
        for _ in 0..150 {
            let mut d = dex_bytes.clone();
            let mut a = arsc.clone();
            for _ in 0..1 + next() % 6 {
                let at = (next() as usize) % d.len();
                d[at] = next() as u8;
                let at = (next() as usize) % a.len();
                a[at] = next() as u8;
            }
            let apks = Apks::new(&[("base.apk", vec![("classes.dex", d), ("resources.arsc", a)])]);
            let index = build_code_index(&apks.list());
            assert!(index.dex_files <= 1);
        }
    }
}
