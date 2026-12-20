//! The cross-reference index behind the workbench's "Find uses": who calls
//! a method, and who uses a string, a field (read or written) or a class
//! (decision 17). Built once per session from the instruction decoder over
//! every method of every class definition of every DEX file given; UI-free,
//! and it doesn't search text: a query names one exact key.
//!
//! - **Edges:** `invoke-*` (`/range` and `invoke-polymorphic` included)
//!   gives a call; `const-string` and `/jumbo` a string use; `sget`/`iget`
//!   a field read and `sput`/`iput` a write; `new-instance`, `const-class`,
//!   `check-cast` and `instance-of` a class use. `invoke-custom` (a call
//!   site) and `const-method-handle` name no method id and give none.
//! - **Class uses** (decision 17 as amended in M6 T5's review): a call or a
//!   field access also uses the method's or field's class, and `new-array`,
//!   `filled-new-array` and `/range` use the array's element class
//!   (`[[Lfoo;` uses `Lfoo;`; primitive arrays none): one class edge per
//!   instruction, so "Who uses this class" finds factory calls such as
//!   `Cipher.getInstance` and static field reads.
//! - **Static initial values:** each `String` or `Type` value in a class's
//!   encoded static values is a use whose site is the field itself (its key
//!   `Lcls;->name:type` as the "method", offset 0), so a string R8 moved out
//!   of `<clinit>` still leads to its field, and the field's readers on from
//!   there. Each static values block and each field is read once per file.
//! - **Keys** are canonical across multidex, as smali writes them:
//!   `Lcls;->name(params)ret`, `Lcls;->name:type`, `Lcls;` (any type
//!   descriptor, arrays included), and a string's content. Each key is
//!   interned once (an `Arc<str>` shared by the list and the lookup table);
//!   each DEX file's ids are resolved to a key at most once, through
//!   per-file tables dropped with the file. A key longer than
//!   `MAX_KEY_BYTES` (only a method with a huge prototype can be) is
//!   skipped like a bad index.
//! - **Hostile input:** a method over [`XREF_UNITS_PER_METHOD`] code units
//!   is skipped with a note; one method is decoded at a time and dropped; a
//!   bad index (or an unreadable name or prototype) is skipped and counted;
//!   a method id defined more than once in a file is indexed once (the first
//!   definition whose code can be read and is within the cap). Nothing
//!   recurses and nothing indexes.
//! - **Bounded:** at most [`MAX_XREF_EDGES`] edges, each a `(target key,
//!   site)` pair of `u32`s plus a `u32` site word (offset and kind), and at
//!   most [`MAX_XREF_KEY_TEXT`] bytes of keys (their text plus
//!   `KEY_OVERHEAD` each, about what a key really costs: its `Arc`, its slot
//!   in the list and its hash table bucket). At 8 M edges that is 64 MB of
//!   pairs and 32 MB of site words, plus about 128 MiB of keys (and a
//!   transient copy of the lookup table while it last grows) and one caller
//!   record (12 bytes) per method or field with a use: about 400 MB at the
//!   very worst, reached only by a file built to fill the caps. Past a cap,
//!   or past the deadline (checked before every class and method and every
//!   `TIME_EVERY` instructions), the build stops and says where.
//! - **Sorted once:** the edges are sorted by (target, site) at the end, so
//!   a query is two binary searches; sites are numbered in walk order (file,
//!   class, its static values, then its methods and offsets), so answers come
//!   in that order. The sort (at most 8 M pairs, well under a second) doesn't
//!   check the deadline, and `shrink_to_fit` then copies each list once.
//! - **Untrusted text:** keys, places and notes come from the APK and the
//!   caller; whoever shows them passes them through `sanitize_line`.
//! - **Notes** (`partial`) are plain text, name the file they are about, and
//!   stop at `MAX_XREF_NOTES` with a count of the rest; a stop is always the
//!   first. Any note means an answer may miss uses.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use super::insn::decode_method;
use super::model::{ClassData, ClassDef, CodeItem, Dex, EncodedMethod, EncodedValue};
use super::opcodes::{IndexKind, op_info};
use super::{
    MAX_DEX_FIELDS, MAX_DEX_METHODS, MAX_DEX_STRINGS, MAX_DEX_TYPES, MAX_INSNS_PER_METHOD,
};

/// Most edges (uses) the index keeps.
pub const MAX_XREF_EDGES: usize = 8_000_000;
/// Most code units a method may have to be indexed; a larger one is skipped
/// with a note.
pub const XREF_UNITS_PER_METHOD: usize = 262_144;
/// Most sites one query returns.
pub const MAX_XREF_RESULTS: usize = 2_000;
/// Most bytes of keys the index keeps (their text plus `KEY_OVERHEAD`
/// each).
pub const MAX_XREF_KEY_TEXT: usize = 128 << 20;

/// Room charged per key besides its text: its `Arc` header and rounding,
/// its slot in the list and its bucket in the lookup table (at the table's
/// load).
const KEY_OVERHEAD: usize = 96;
/// Longest key, in bytes. A DEX string is at most 65,536 UTF-16 units, so
/// at most 196,608 bytes: every string fits.
const MAX_KEY_BYTES: usize = 256 << 10;
/// Most notes kept; the rest are counted in a last note.
const MAX_XREF_NOTES: usize = 200;
/// Instructions between deadline checks within one method.
const TIME_EVERY: usize = 4_096;
/// Per-file table slots: not resolved yet, resolved to nothing (a bad
/// reference), and no edge to make (a primitive array's element).
const UNSET: u32 = u32::MAX;
const BAD: u32 = u32::MAX - 1;
const NO_EDGE: u32 = u32::MAX - 2;
/// A site word: the offset in the low 30 bits, the kind in the top two.
const KIND_SHIFT: u32 = 30;
const OFFSET_MASK: u32 = (1 << KIND_SHIFT) - 1;

/// What a query asks about, by its canonical key. Keys are tagged by kind
/// inside the index, so a string never answers for a class of the same text.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum XrefTarget {
    /// `Lcls;->name(params)ret`.
    Method(String),
    /// `Lcls;->name:type`.
    Field(String),
    /// `Lcls;` (or any type descriptor).
    Class(String),
    /// A string's content.
    Str(String),
}

impl XrefTarget {
    fn tagged(&self) -> String {
        let (tag, text) = match self {
            XrefTarget::Method(t) => (Tag::Method, t),
            XrefTarget::Field(t) => (Tag::Field, t),
            XrefTarget::Class(t) => (Tag::Class, t),
            XrefTarget::Str(t) => (Tag::Str, t),
        };
        let mut out = String::with_capacity(text.len().saturating_add(1));
        out.push(tag.char());
        out.push_str(text);
        out
    }
}

impl fmt::Debug for XrefTarget {
    // Lengths only: a string can be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, len) = match self {
            XrefTarget::Method(t) => ("Method", t.len()),
            XrefTarget::Field(t) => ("Field", t.len()),
            XrefTarget::Class(t) => ("Class", t.len()),
            XrefTarget::Str(t) => ("Str", t.len()),
        };
        write!(f, "{kind}(len {len})")
    }
}

/// How a site uses its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XrefUse {
    Call,
    Read,
    Write,
    Uses,
}

impl XrefUse {
    fn bits(self) -> u32 {
        match self {
            XrefUse::Call => 0,
            XrefUse::Read => 1,
            XrefUse::Write => 2,
            XrefUse::Uses => 3,
        }
    }

    fn from_bits(bits: u32) -> XrefUse {
        match bits & 3 {
            0 => XrefUse::Call,
            1 => XrefUse::Read,
            2 => XrefUse::Write,
            _ => XrefUse::Uses,
        }
    }
}

/// One use: the DEX file (its place as given to [`build_xrefs`]), the
/// calling method's key (or, for a static initial value, the field's key
/// with offset 0) and the instruction's offset in code units. The texts come
/// from the APK: show them through `sanitize_line`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrefSite {
    pub dex: String,
    pub method: String,
    pub offset: u32,
    pub kind: XrefUse,
}

/// The kind of a key, as its first character inside the index.
#[derive(Clone, Copy)]
enum Tag {
    Method,
    Field,
    Class,
    Str,
}

/// What a per-file id resolves to: the key it names, or the class key of a
/// method's or field's class, or of an array type's element.
#[derive(Clone, Copy)]
enum Slot {
    Method,
    Field,
    Class,
    Str,
    MethodClass,
    FieldClass,
    ElementClass,
}

/// A resolved id.
enum Resolved {
    Key(u32),
    Bad,
    NoEdge,
}

impl Tag {
    fn char(self) -> char {
        match self {
            Tag::Method => 'M',
            Tag::Field => 'F',
            Tag::Class => 'C',
            Tag::Str => 'S',
        }
    }
}

/// A method with at least one use: its sites run from `first_site` to the
/// next caller's.
#[derive(Clone, Copy)]
struct Caller {
    first_site: u32,
    dex: u32,
    method: u32,
}

/// The index over one app's DEX files.
#[derive(Default)]
pub struct XrefIndex {
    /// Interned keys, tagged by kind.
    keys: Vec<Arc<str>>,
    lookup: HashMap<Arc<str>, u32>,
    /// `(target key, site)`, sorted.
    edges: Vec<(u32, u32)>,
    /// Per site: offset and kind (see `KIND_SHIFT`).
    sites: Vec<u32>,
    callers: Vec<Caller>,
    dex_names: Vec<String>,
    skipped: u64,
    /// Why answers may miss uses: caps, skipped methods and references.
    /// Plain text naming APK-derived places (show through `sanitize_line`);
    /// empty when the index is complete.
    pub partial: Vec<String>,
}

impl fmt::Debug for XrefIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XrefIndex")
            .field("keys", &self.keys.len())
            .field("edges", &self.edges.len())
            .field("callers", &self.callers.len())
            .field("dex_files", &self.dex_names.len())
            .field("skipped", &self.skipped)
            .field("partial", &self.partial.len())
            .finish()
    }
}

impl XrefIndex {
    /// About how many heap bytes the index holds (its tables at their
    /// capacity, the key texts once, and the lookup map's entries), for a
    /// memory budget.
    pub fn heap_bytes(&self) -> u64 {
        use std::mem::size_of;
        let arc_header = 2 * size_of::<usize>();
        let keys: usize = self
            .keys
            .iter()
            .map(|k| k.len() + arc_header + size_of::<Arc<str>>())
            .sum();
        // A hash map entry: the key, the value and about one control byte,
        // at a load factor of about 7/8.
        let map = self.lookup.capacity() * (size_of::<Arc<str>>() + size_of::<u32>() + 1);
        let tables = self.edges.capacity() * size_of::<(u32, u32)>()
            + self.sites.capacity() * size_of::<u32>()
            + self.callers.capacity() * size_of::<Caller>();
        let texts: usize = self
            .dex_names
            .iter()
            .chain(&self.partial)
            .map(|t| t.len() + size_of::<String>())
            .sum();
        (keys + map + tables + texts) as u64
    }

    /// The sites that use `target`, in walk order, at most `max` (and at
    /// most [`MAX_XREF_RESULTS`]), and whether there are more.
    pub fn query(&self, target: &XrefTarget, max: usize) -> (Vec<XrefSite>, bool) {
        let Some(&id) = self.lookup.get(target.tagged().as_str()) else {
            return (Vec::new(), false);
        };
        let lo = self.edges.partition_point(|e| e.0 < id);
        let hi = self.edges.partition_point(|e| e.0 <= id);
        let all = self.edges.get(lo..hi).unwrap_or_default();
        let max = max.min(MAX_XREF_RESULTS);
        let sites = all
            .iter()
            .take(max)
            .filter_map(|&(_, site)| self.site(site))
            .collect();
        (sites, all.len() > max)
    }

    /// Edges (uses) indexed.
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// References skipped for a bad index or an unreadable name.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    fn site(&self, site: u32) -> Option<XrefSite> {
        let word = *self.sites.get(site as usize)?;
        let at = self
            .callers
            .partition_point(|c| c.first_site <= site)
            .checked_sub(1)?;
        let caller = self.callers.get(at)?;
        let key = self.keys.get(caller.method as usize)?;
        Some(XrefSite {
            dex: self.dex_names.get(caller.dex as usize)?.clone(),
            // The tag is one ASCII character.
            method: key.get(1..)?.to_string(),
            offset: word & OFFSET_MASK,
            kind: XrefUse::from_bits(word >> KIND_SHIFT),
        })
    }
}

#[derive(Clone, Copy)]
struct Caps {
    edges: usize,
    key_text: usize,
}

/// Builds the index over `dexes` (each its place, such as
/// `base.apk!/classes2.dex`, and its model), stopping at the caps or at
/// `deadline` with a note.
pub fn build_xrefs(dexes: &[(String, &Dex)], deadline: Instant) -> XrefIndex {
    build_with(
        dexes,
        deadline,
        Caps {
            edges: MAX_XREF_EDGES,
            key_text: MAX_XREF_KEY_TEXT,
        },
    )
}

fn build_with(dexes: &[(String, &Dex)], deadline: Instant, caps: Caps) -> XrefIndex {
    let mut b = Builder {
        caps,
        deadline,
        index: XrefIndex::default(),
        key_text: 0,
        notes: Vec::new(),
        more_notes: 0,
    };
    b.index.dex_names = dexes.iter().map(|(name, _)| name.clone()).collect();
    let mut stop = None;
    for (n, (name, dex)) in (0u32..).zip(dexes) {
        let mut keys = FileKeys::new(dex);
        let mut counts = Counts::default();
        let walked = b.walk_dex(n, dex, &mut keys, &mut counts);
        b.file_notes(name, dex, &counts);
        if let Err(why) = walked {
            stop = Some(why.note(name, caps));
            break;
        }
    }
    b.finish(stop)
}

/// Why the build stopped.
enum Stop {
    Edges,
    Names,
    Time,
}

impl Stop {
    fn note(&self, place: &str, caps: Caps) -> String {
        let what = match self {
            Stop::Edges => format!("its limit of {} uses", commas(caps.edges as u64)),
            Stop::Names => format!(
                "its limit of {} MiB of names",
                commas((caps.key_text >> 20) as u64)
            ),
            Stop::Time => "its time limit".to_string(),
        };
        format!("The index stopped at {what} in {place}; code after that point isn't indexed.")
    }
}

/// Per DEX file: each id's key, resolved once, the method and field ids
/// walked, and the static values blocks read.
struct FileKeys {
    strings: Vec<u32>,
    types: Vec<u32>,
    fields: Vec<u32>,
    methods: Vec<u32>,
    method_classes: Vec<u32>,
    field_classes: Vec<u32>,
    elements: Vec<u32>,
    walked: Vec<bool>,
    fields_walked: Vec<bool>,
    values_read: HashSet<u32>,
}

impl FileKeys {
    fn new(dex: &Dex) -> FileKeys {
        let methods = dex.method_count().min(MAX_DEX_METHODS);
        let fields = dex.field_count().min(MAX_DEX_FIELDS);
        let types = dex.type_count().min(MAX_DEX_TYPES);
        FileKeys {
            strings: vec![UNSET; dex.string_count().min(MAX_DEX_STRINGS)],
            types: vec![UNSET; types],
            fields: vec![UNSET; fields],
            methods: vec![UNSET; methods],
            method_classes: vec![UNSET; methods],
            field_classes: vec![UNSET; fields],
            elements: vec![UNSET; types],
            walked: vec![false; methods],
            fields_walked: vec![false; fields],
            values_read: HashSet::new(),
        }
    }

    fn slots(&mut self, slot: Slot) -> &mut [u32] {
        match slot {
            Slot::Method => &mut self.methods,
            Slot::Field => &mut self.fields,
            Slot::Class => &mut self.types,
            Slot::Str => &mut self.strings,
            Slot::MethodClass => &mut self.method_classes,
            Slot::FieldClass => &mut self.field_classes,
            Slot::ElementClass => &mut self.elements,
        }
    }
}

/// What one file's walk skipped.
#[derive(Default)]
struct Counts {
    huge: u64,
    cut: u64,
    unreadable: u64,
    unnamed: u64,
    repeated: u64,
    skipped: u64,
}

struct Builder {
    caps: Caps,
    deadline: Instant,
    index: XrefIndex,
    key_text: usize,
    notes: Vec<String>,
    more_notes: usize,
}

impl Builder {
    fn walk_dex(
        &mut self,
        n: u32,
        dex: &Dex,
        keys: &mut FileKeys,
        counts: &mut Counts,
    ) -> Result<(), Stop> {
        let classes = u32::try_from(dex.class_def_count()).unwrap_or(u32::MAX);
        for i in 0..classes {
            self.check_time()?;
            let Some(def) = dex.class_def(i) else {
                continue;
            };
            let Some(data) = def.data.clone() else {
                continue;
            };
            self.walk_static_values(n, dex, &def, &data, keys, counts)?;
            for em in data.direct_methods.iter().chain(&data.virtual_methods) {
                if em.code_off == 0 {
                    continue;
                }
                match keys.walked.get(em.method as usize) {
                    None => {
                        counts.skipped += 1;
                        continue;
                    }
                    Some(true) => {
                        counts.repeated += 1;
                        continue;
                    }
                    Some(false) => {}
                }
                self.check_time()?;
                let code = match dex.code_item(em.code_off) {
                    Ok(code) => code,
                    Err(_) => {
                        counts.unreadable += 1;
                        continue;
                    }
                };
                if code.insns.len() / 2 > XREF_UNITS_PER_METHOD {
                    counts.huge += 1;
                    continue;
                }
                // Marked only now, so a later readable definition of the same
                // id is still indexed.
                if let Some(seen) = keys.walked.get_mut(em.method as usize) {
                    *seen = true;
                }
                self.walk_method(n, dex, em, &code, keys, counts)?;
            }
        }
        Ok(())
    }

    /// The class's static initial values: each `String` or `Type` value
    /// paired with its static field, read once per values block and field.
    fn walk_static_values(
        &mut self,
        n: u32,
        dex: &Dex,
        def: &ClassDef,
        data: &ClassData,
        keys: &mut FileKeys,
        counts: &mut Counts,
    ) -> Result<(), Stop> {
        if def.static_values_off == 0
            || data.static_fields.is_empty()
            || !keys.values_read.insert(def.static_values_off)
        {
            return Ok(());
        }
        let values = dex.static_values(def);
        for (field, value) in data.static_fields.iter().zip(&values) {
            let (slot, idx) = match value {
                EncodedValue::String(i) => (Slot::Str, *i),
                EncodedValue::Type(i) => (Slot::Class, *i),
                _ => continue,
            };
            match keys.fields_walked.get_mut(field.field as usize) {
                None => {
                    counts.skipped += 1;
                    continue;
                }
                Some(true) => continue,
                Some(seen) => *seen = true,
            }
            let target = match self.key(dex, keys, slot, idx)? {
                Resolved::Key(id) => id,
                Resolved::NoEdge => continue,
                Resolved::Bad => {
                    counts.skipped += 1;
                    continue;
                }
            };
            let Resolved::Key(site_key) = self.key(dex, keys, Slot::Field, field.field)? else {
                counts.skipped += 1;
                continue;
            };
            self.room()?;
            self.start_caller(n, site_key)?;
            self.push_edge(target, 0, XrefUse::Uses)?;
        }
        Ok(())
    }

    fn start_caller(&mut self, n: u32, key: u32) -> Result<(), Stop> {
        self.index.callers.push(Caller {
            first_site: u32::try_from(self.index.sites.len()).map_err(|_| Stop::Edges)?,
            dex: n,
            method: key,
        });
        Ok(())
    }

    fn walk_method(
        &mut self,
        n: u32,
        dex: &Dex,
        em: &EncodedMethod,
        code: &CodeItem,
        keys: &mut FileKeys,
        counts: &mut Counts,
    ) -> Result<(), Stop> {
        let decoded = decode_method(dex, code, MAX_INSNS_PER_METHOD);
        if decoded.more {
            counts.cut += 1;
        }
        let mut caller_started = false;
        for (k, insn) in decoded.insns.iter().enumerate() {
            if k > 0 && k % TIME_EVERY == 0 {
                self.check_time()?;
            }
            let Some((kind, idx)) = insn.index else {
                continue;
            };
            let Some((slot, how, class_slot)) = classify(insn.op, kind) else {
                continue;
            };
            let target = match self.key(dex, keys, slot, idx)? {
                Resolved::Key(id) => id,
                Resolved::NoEdge => continue,
                Resolved::Bad => {
                    counts.skipped += 1;
                    continue;
                }
            };
            if insn.offset > OFFSET_MASK {
                counts.skipped += 1;
                continue;
            }
            self.room()?;
            if !caller_started {
                let Resolved::Key(caller) = self.key(dex, keys, Slot::Method, em.method)? else {
                    // The caller can't be named, so its uses can't be shown.
                    counts.unnamed += 1;
                    return Ok(());
                };
                self.start_caller(n, caller)?;
                caller_started = true;
            }
            self.push_edge(target, insn.offset, how)?;
            // The class of the method or field named: one class edge for
            // the instruction.
            if let Some(class_slot) = class_slot {
                match self.key(dex, keys, class_slot, idx)? {
                    Resolved::Key(class) => self.push_edge(class, insn.offset, XrefUse::Uses)?,
                    Resolved::NoEdge => {}
                    Resolved::Bad => counts.skipped += 1,
                }
            }
        }
        Ok(())
    }

    fn check_time(&self) -> Result<(), Stop> {
        if Instant::now() >= self.deadline {
            return Err(Stop::Time);
        }
        Ok(())
    }

    /// Fails when one more edge would pass the cap.
    fn room(&self) -> Result<(), Stop> {
        if self.index.edges.len() >= self.caps.edges {
            return Err(Stop::Edges);
        }
        Ok(())
    }

    fn push_edge(&mut self, target: u32, offset: u32, how: XrefUse) -> Result<(), Stop> {
        self.room()?;
        let site = u32::try_from(self.index.sites.len()).map_err(|_| Stop::Edges)?;
        grow(&mut self.index.sites, self.caps.edges);
        grow(&mut self.index.edges, self.caps.edges);
        self.index.sites.push(offset | (how.bits() << KIND_SHIFT));
        self.index.edges.push((target, site));
        Ok(())
    }

    /// Id `idx`'s key in this file for `what`, resolved and interned once;
    /// `Bad` for a bad index, an unreadable name or prototype, or a key over
    /// `MAX_KEY_BYTES`, `NoEdge` for a primitive array's element.
    fn key(
        &mut self,
        dex: &Dex,
        keys: &mut FileKeys,
        what: Slot,
        idx: u32,
    ) -> Result<Resolved, Stop> {
        let Some(slot) = keys.slots(what).get_mut(idx as usize) else {
            return Ok(Resolved::Bad);
        };
        match *slot {
            UNSET => {}
            BAD => return Ok(Resolved::Bad),
            NO_EDGE => return Ok(Resolved::NoEdge),
            id => return Ok(Resolved::Key(id)),
        }
        // A new id may cost a long prototype's walk: the deadline is
        // checked before each one, not only every `TIME_EVERY`
        // instructions.
        self.check_time()?;
        let text = match key_text(dex, what, idx) {
            KeyText::Key(text) => text,
            KeyText::Bad => {
                *slot = BAD;
                return Ok(Resolved::Bad);
            }
            KeyText::NoEdge => {
                *slot = NO_EDGE;
                return Ok(Resolved::NoEdge);
            }
        };
        let id = self.intern(text)?;
        *slot = id;
        Ok(Resolved::Key(id))
    }

    fn intern(&mut self, text: String) -> Result<u32, Stop> {
        if let Some(&id) = self.index.lookup.get(text.as_str()) {
            return Ok(id);
        }
        let cost = text.len().saturating_add(KEY_OVERHEAD);
        let total = self.key_text.saturating_add(cost);
        if total > self.caps.key_text {
            return Err(Stop::Names);
        }
        // Ids stay below the slot markers.
        let id = u32::try_from(self.index.keys.len())
            .ok()
            .filter(|&id| id < NO_EDGE)
            .ok_or(Stop::Names)?;
        let key: Arc<str> = Arc::from(text);
        self.index.keys.push(Arc::clone(&key));
        self.index.lookup.insert(key, id);
        self.key_text = total;
        Ok(id)
    }

    fn file_notes(&mut self, place: &str, dex: &Dex, c: &Counts) {
        if !dex.complete() {
            self.note(format!(
                "{place}: the file was only partly read, so some uses may be missing."
            ));
        }
        if c.huge > 0 {
            self.note(format!(
                "{place}: {} over {} code units {} indexed.",
                plural(c.huge, "method", "methods"),
                commas(XREF_UNITS_PER_METHOD as u64),
                if c.huge == 1 { "wasn't" } else { "weren't" },
            ));
        }
        if c.cut > 0 {
            self.note(format!(
                "{place}: {} indexed only up to {} instructions.",
                plural(c.cut, "method was", "methods were"),
                commas(MAX_INSNS_PER_METHOD as u64),
            ));
        }
        if c.unreadable > 0 {
            self.note(format!(
                "{place}: {} with code that couldn't be read {} indexed.",
                plural(c.unreadable, "method", "methods"),
                if c.unreadable == 1 {
                    "wasn't"
                } else {
                    "weren't"
                },
            ));
        }
        if c.unnamed > 0 {
            self.note(format!(
                "{place}: {} whose name couldn't be read {} indexed.",
                plural(c.unnamed, "method", "methods"),
                if c.unnamed == 1 { "wasn't" } else { "weren't" },
            ));
        }
        if c.skipped > 0 {
            self.index.skipped = self.index.skipped.saturating_add(c.skipped);
            self.note(format!(
                "{place}: {} with a bad index or an unreadable name {} skipped.",
                plural(c.skipped, "reference", "references"),
                if c.skipped == 1 { "was" } else { "were" },
            ));
        }
        if c.repeated > 0 {
            self.note(format!(
                "{place}: {} defined more than once {} indexed once.",
                plural(c.repeated, "method", "methods"),
                if c.repeated == 1 { "was" } else { "were" },
            ));
        }
    }

    fn note(&mut self, text: String) {
        if self.notes.len() < MAX_XREF_NOTES {
            self.notes.push(text);
        } else {
            self.more_notes = self.more_notes.saturating_add(1);
        }
    }

    fn finish(mut self, stop: Option<String>) -> XrefIndex {
        let mut partial: Vec<String> = stop.into_iter().collect();
        partial.append(&mut self.notes);
        if self.more_notes > 0 {
            partial.push(format!("… {} more notes", commas(self.more_notes as u64)));
        }
        let mut index = self.index;
        index.partial = partial;
        // Sites were numbered in walk order, so each target's sites stay in
        // that order.
        index.edges.sort_unstable();
        index.edges.shrink_to_fit();
        index.sites.shrink_to_fit();
        index.callers.shrink_to_fit();
        index
    }
}

/// What an instruction's index gives: the key it names, the use, and the
/// class key it also uses (a method's or field's class).
fn classify(op: u8, kind: IndexKind) -> Option<(Slot, XrefUse, Option<Slot>)> {
    match kind {
        IndexKind::Method | IndexKind::MethodAndProto => {
            Some((Slot::Method, XrefUse::Call, Some(Slot::MethodClass)))
        }
        IndexKind::String => Some((Slot::Str, XrefUse::Uses, None)),
        IndexKind::Field => {
            let name = op_info(op).name;
            let write = name.starts_with("iput") || name.starts_with("sput");
            let how = if write { XrefUse::Write } else { XrefUse::Read };
            Some((Slot::Field, how, Some(Slot::FieldClass)))
        }
        IndexKind::Type => match op_info(op).name {
            "new-instance" | "const-class" | "check-cast" | "instance-of" => {
                Some((Slot::Class, XrefUse::Uses, None))
            }
            "new-array" | "filled-new-array" | "filled-new-array/range" => {
                Some((Slot::ElementClass, XrefUse::Uses, None))
            }
            _ => None,
        },
        IndexKind::None | IndexKind::Proto | IndexKind::CallSite | IndexKind::MethodHandle => None,
    }
}

/// A key's text, or why there is none.
enum KeyText {
    Key(String),
    Bad,
    NoEdge,
}

/// The tagged key of id `idx` for `what`, within `MAX_KEY_BYTES`.
fn key_text(dex: &Dex, what: Slot, idx: u32) -> KeyText {
    if matches!(what, Slot::Method) {
        return method_key_text(dex, idx);
    }
    let Some((tag, parts)) = key_parts(dex, what, idx) else {
        return KeyText::Bad;
    };
    let Some(parts) = parts else {
        return KeyText::NoEdge;
    };
    let len = parts.iter().fold(1usize, |n, p| n.saturating_add(p.len()));
    if len > MAX_KEY_BYTES {
        return KeyText::Bad;
    }
    let mut out = String::with_capacity(len);
    out.push(tag.char());
    for p in &parts {
        out.push_str(p);
    }
    KeyText::Key(out)
}

/// Method `idx`'s tagged key, measured over the shared parameter list
/// (stopping once it is past `MAX_KEY_BYTES`) before it is built.
fn method_key_text(dex: &Dex, idx: u32) -> KeyText {
    let Some(m) = dex.method(idx) else {
        return KeyText::Bad;
    };
    let Some(proto) = m.proto else {
        return KeyText::Bad;
    };
    let head = [&*m.class, "->", &*m.name, "("];
    let tail = [")", &*proto.ret];
    let parts = || {
        head.iter()
            .copied()
            .chain(proto.params.iter().map(|p| &**p))
            .chain(tail.iter().copied())
    };
    let mut len = 1usize;
    for p in parts() {
        len = len.saturating_add(p.len());
        if len > MAX_KEY_BYTES {
            return KeyText::Bad;
        }
    }
    let mut out = String::with_capacity(len);
    out.push(Tag::Method.char());
    for p in parts() {
        out.push_str(p);
    }
    KeyText::Key(out)
}

/// The parts of a key and its tag; `None` for a bad reference, `Some((_,
/// None))` for no edge.
fn key_parts(dex: &Dex, what: Slot, idx: u32) -> Option<(Tag, Option<Vec<Arc<str>>>)> {
    let parts = match what {
        Slot::Str => (Tag::Str, vec![dex.string(idx)?]),
        Slot::Class => (Tag::Class, vec![dex.type_descriptor(idx)?]),
        Slot::MethodClass => (Tag::Class, vec![dex.method_class(idx)?]),
        Slot::FieldClass => (Tag::Class, vec![dex.field(idx)?.class]),
        Slot::ElementClass => {
            let desc = dex.type_descriptor(idx)?;
            let element = desc.trim_start_matches('[');
            // Only an array of a class names one.
            if element.len() == desc.len() || !element.starts_with('L') {
                return Some((Tag::Class, None));
            }
            (Tag::Class, vec![Arc::from(element)])
        }
        Slot::Field => {
            let f = dex.field(idx)?;
            (
                Tag::Field,
                vec![f.class, Arc::from("->"), f.name, Arc::from(":"), f.ty],
            )
        }
        // Built by `method_key_text`, without a part per parameter.
        Slot::Method => return None,
    };
    Some((parts.0, Some(parts.1)))
}

/// Makes room for one more item, growing by doubling (at least 1,024) but
/// never past `cap` items.
fn grow<T>(v: &mut Vec<T>, cap: usize) {
    if v.len() == v.capacity() {
        let want = v
            .capacity()
            .max(1_024)
            .min(cap.saturating_sub(v.len()))
            .max(1);
        v.reserve_exact(want);
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", commas(n), if n == 1 { one } else { many })
}

/// A count with commas between thousands ("262,144").
fn commas(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len().saturating_add(digits.len() / 3));
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::dex::model::tests::{Rng, for_each_random_dex};
    use crate::dex::parse_dex;
    use crate::dex::testdex::{ClassSpec, CodeSpec, DexSpec, MethodSpec, ProtoSpec};

    /// Builds a DEX by name: strings, types, protos, fields and methods are
    /// added on first use (unsorted, which the parser accepts).
    #[derive(Default)]
    struct B {
        spec: DexSpec,
    }

    fn shorty_char(desc: &str) -> char {
        match desc.chars().next().unwrap() {
            '[' => 'L',
            c => c,
        }
    }

    impl B {
        fn s(&mut self, text: &str) -> u32 {
            if let Some(i) = self.spec.strings.iter().position(|x| x == text) {
                return i as u32;
            }
            self.spec.strings.push(text.to_string());
            (self.spec.strings.len() - 1) as u32
        }

        fn t(&mut self, desc: &str) -> u32 {
            let s = self.s(desc);
            if let Some(i) = self.spec.types.iter().position(|x| *x == s) {
                return i as u32;
            }
            self.spec.types.push(s);
            (self.spec.types.len() - 1) as u32
        }

        fn proto(&mut self, ret: &str, params: &[&str]) -> u16 {
            let mut shorty = String::new();
            shorty.push(shorty_char(ret));
            for p in params {
                shorty.push(shorty_char(p));
            }
            let spec = ProtoSpec {
                shorty: self.s(&shorty),
                ret: self.t(ret),
                params: params.iter().map(|p| self.t(p) as u16).collect(),
            };
            self.spec.protos.push(spec);
            (self.spec.protos.len() - 1) as u16
        }

        /// A method id; `sig` is `name(params)ret` with params given apart.
        fn m(&mut self, class: &str, name: &str, ret: &str, params: &[&str]) -> u16 {
            let c = self.t(class) as u16;
            let p = self.proto(ret, params);
            let n = self.s(name);
            self.spec.methods.push((c, p, n));
            (self.spec.methods.len() - 1) as u16
        }

        fn f(&mut self, class: &str, name: &str, ty: &str) -> u16 {
            let c = self.t(class) as u16;
            let t = self.t(ty) as u16;
            let n = self.s(name);
            self.spec.fields.push((c, t, n));
            (self.spec.fields.len() - 1) as u16
        }

        /// A class defining `methods` (method id, instructions), each
        /// ending in `return-void`.
        fn class(&mut self, desc: &str, methods: Vec<(u16, Vec<u16>)>) {
            let class = self.t(desc);
            let mut direct: Vec<MethodSpec> = methods
                .into_iter()
                .map(|(m, mut insns)| {
                    insns.push(0x000e);
                    MethodSpec {
                        method: u32::from(m),
                        access: 1,
                        code: Some(CodeSpec {
                            registers: 4,
                            ins: 0,
                            outs: 4,
                            insns,
                            ..CodeSpec::default()
                        }),
                    }
                })
                .collect();
            direct.sort_by_key(|m| m.method);
            self.spec.classes.push(ClassSpec {
                class,
                direct_methods: direct,
                ..ClassSpec::default()
            });
        }

        fn dex(&self) -> Dex {
            one(self.spec.write())
        }
    }

    fn one(bytes: Vec<u8>) -> Dex {
        let mut all = parse_dex(Arc::from(bytes)).unwrap();
        assert_eq!(all.len(), 1);
        all.pop().unwrap()
    }

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(600)
    }

    fn build(dexes: &[(&str, &Dex)]) -> XrefIndex {
        let list: Vec<(String, &Dex)> = dexes.iter().map(|(n, d)| (n.to_string(), *d)).collect();
        build_xrefs(&list, later())
    }

    fn sites(index: &XrefIndex, target: XrefTarget) -> Vec<(String, String, u32, XrefUse)> {
        let (sites, more) = index.query(&target, MAX_XREF_RESULTS);
        assert!(!more);
        sites
            .into_iter()
            .map(|s| (s.dex, s.method, s.offset, s.kind))
            .collect()
    }

    fn method(key: &str) -> XrefTarget {
        XrefTarget::Method(key.to_string())
    }

    // Instruction encodings.
    fn invoke_static(m: u16) -> Vec<u16> {
        vec![0x0071, m, 0x0000]
    }
    fn const_string(s: u32) -> Vec<u16> {
        vec![0x001a, s as u16]
    }
    fn const_string_jumbo(s: u32) -> Vec<u16> {
        vec![0x001b, s as u16, (s >> 16) as u16]
    }

    #[test]
    fn callers_of_method_across_two_dex_files() {
        let mut a = B::default();
        let target = a.m("Lcom/x/Util;", "check", "Z", &["Ljava/lang/String;", "I"]);
        let caller = a.m("Lcom/x/A;", "go", "V", &[]);
        let mut code = vec![0x0000]; // nop, so the call is at 1
        code.extend(invoke_static(target));
        a.class("Lcom/x/A;", vec![(caller, code)]);
        let a = a.dex();

        // The second file names the same method with other indexes.
        let mut b = B::default();
        b.s("pad");
        b.t("Lpad;");
        let caller = b.m("Lcom/y/B;", "run", "V", &["I"]);
        let target = b.m("Lcom/x/Util;", "check", "Z", &["Ljava/lang/String;", "I"]);
        let other = b.m("Lcom/x/Util;", "check", "Z", &["I"]);
        let mut code = invoke_static(other);
        code.extend(invoke_static(target));
        b.class("Lcom/y/B;", vec![(caller, code)]);
        let b = b.dex();

        let index = build(&[("classes.dex", &a), ("classes2.dex", &b)]);
        assert_eq!(
            sites(&index, method("Lcom/x/Util;->check(Ljava/lang/String;I)Z")),
            vec![
                (
                    "classes.dex".into(),
                    "Lcom/x/A;->go()V".into(),
                    1,
                    XrefUse::Call
                ),
                (
                    "classes2.dex".into(),
                    "Lcom/y/B;->run(I)V".into(),
                    3,
                    XrefUse::Call
                ),
            ]
        );
        assert_eq!(
            sites(&index, method("Lcom/x/Util;->check(I)Z")),
            vec![(
                "classes2.dex".into(),
                "Lcom/y/B;->run(I)V".into(),
                0,
                XrefUse::Call
            )]
        );
        assert!(sites(&index, method("Lcom/x/Util;->check()Z")).is_empty());
        assert!(index.partial.is_empty(), "{:?}", index.partial);
        // The size counts at least every key text and table entry.
        let keys: usize = index.keys.iter().map(|k| k.len()).sum();
        let tables = index.edges.len() * 8 + index.sites.len() * 4;
        assert!(index.heap_bytes() >= (keys + tables) as u64);
        assert!(XrefIndex::default().heap_bytes() < index.heap_bytes());
    }

    #[test]
    fn users_of_string_found_by_content() {
        let mut b = B::default();
        let secret = b.s("supersecurepassword");
        let other = b.s("hello");
        let m1 = b.m("LCreds;", "onCreateView$lambda", "V", &[]);
        let m2 = b.m("LCreds;", "other", "V", &[]);
        let mut code = const_string(other);
        code.extend(const_string_jumbo(secret));
        b.class("LCreds;", vec![(m1, code), (m2, const_string(secret))]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(
            sites(&index, XrefTarget::Str("supersecurepassword".into())),
            vec![
                (
                    "classes.dex".into(),
                    "LCreds;->onCreateView$lambda()V".into(),
                    2,
                    XrefUse::Uses
                ),
                (
                    "classes.dex".into(),
                    "LCreds;->other()V".into(),
                    0,
                    XrefUse::Uses
                ),
            ]
        );
        // A string isn't a class, method or field of the same text.
        assert!(sites(&index, XrefTarget::Class("hello".into())).is_empty());
        assert_eq!(sites(&index, XrefTarget::Str("hello".into())).len(), 1);
    }

    #[test]
    fn field_reads_and_writes_separate() {
        let mut b = B::default();
        let token = b.f("LSession;", "token", "Ljava/lang/String;");
        let count = b.f("LSession;", "count", "I");
        let m = b.m("LSession;", "use", "V", &[]);
        let code = vec![
            0x0062, token, // sget-object v0, token
            0x0069, token, // sput-object v0, token
            0x0052, count, // iget v0, v0, count
            0x0059, count, // iput v0, v0, count
            0x0052, count, // iget again
        ];
        b.class("LSession;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        let key = "LSession;->use()V".to_string();
        assert_eq!(
            sites(
                &index,
                XrefTarget::Field("LSession;->token:Ljava/lang/String;".into())
            ),
            vec![
                ("classes.dex".into(), key.clone(), 0, XrefUse::Read),
                ("classes.dex".into(), key.clone(), 2, XrefUse::Write),
            ]
        );
        assert_eq!(
            sites(&index, XrefTarget::Field("LSession;->count:I".into())),
            vec![
                ("classes.dex".into(), key.clone(), 4, XrefUse::Read),
                ("classes.dex".into(), key.clone(), 6, XrefUse::Write),
                ("classes.dex".into(), key, 8, XrefUse::Read),
            ]
        );
    }

    #[test]
    fn class_uses_from_new_instance_and_casts() {
        let mut b = B::default();
        let pin = b.t("Lokhttp3/CertificatePinner;");
        let arr = b.t("[Lokhttp3/CertificatePinner;");
        let m = b.m("LNet;", "build", "V", &[]);
        let code = vec![
            0x0022, pin as u16, // new-instance
            0x001c, pin as u16, // const-class
            0x001f, pin as u16, // check-cast
            0x0020, pin as u16, // instance-of
            0x0023, pin as u16, // new-array of a non-array type: no element class
            0x001f, arr as u16, // check-cast to the array type
        ];
        b.class("LNet;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        let got = sites(
            &index,
            XrefTarget::Class("Lokhttp3/CertificatePinner;".into()),
        );
        assert_eq!(
            got.iter().map(|s| (s.2, s.3)).collect::<Vec<_>>(),
            vec![
                (0, XrefUse::Uses),
                (2, XrefUse::Uses),
                (4, XrefUse::Uses),
                (6, XrefUse::Uses)
            ]
        );
        assert_eq!(
            sites(
                &index,
                XrefTarget::Class("[Lokhttp3/CertificatePinner;".into())
            )
            .len(),
            1
        );
    }

    #[test]
    fn invoke_range_and_polymorphic_counted() {
        let mut b = B::default();
        let target = b.m("LT;", "big", "V", &["I", "I", "I", "I", "I", "I"]);
        let invoke = b.m(
            "Ljava/lang/invoke/MethodHandle;",
            "invokeExact",
            "Ljava/lang/Object;",
            &["[Ljava/lang/Object;"],
        );
        let proto = b.proto("V", &[]);
        let m = b.m("LT;", "go", "V", &[]);
        let code = vec![
            0x0674, target, 0x0000, // invoke-virtual/range {v0 .. v5}
            0x10fa, invoke, 0x0000, proto, // invoke-polymorphic {v0}
            0x01fb, invoke, 0x0000, proto, // invoke-polymorphic/range {v0}
            0x0077, target, 0x0000, // invoke-static/range {} (empty)
        ];
        b.class("LT;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        let offs = |key: &str| {
            sites(&index, method(key))
                .into_iter()
                .map(|s| s.2)
                .collect::<Vec<_>>()
        };
        assert_eq!(offs("LT;->big(IIIIII)V"), vec![0, 11]);
        assert_eq!(
            offs(
                "Ljava/lang/invoke/MethodHandle;->invokeExact([Ljava/lang/Object;)Ljava/lang/Object;"
            ),
            vec![3, 7]
        );
    }

    #[test]
    fn class_uses_include_static_calls_and_field_access() {
        let mut b = B::default();
        let get = b.m(
            "Ljavax/crypto/Cipher;",
            "getInstance",
            "Ljavax/crypto/Cipher;",
            &["Ljava/lang/String;"],
        );
        let key = b.f("LConstants;", "KEY", "Ljava/lang/String;");
        let flag = b.f("LConstants;", "flag", "Z");
        let m = b.m("LApp;", "go", "V", &[]);
        let mut code = vec![0x1071, get, 0x0000]; // invoke-static {v0}
        code.extend([0x0062, key]); // sget-object at 3
        code.extend([0x005c, flag]); // iput-boolean at 5
        b.class("LApp;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        let at = "LApp;->go()V".to_string();
        assert_eq!(
            sites(&index, XrefTarget::Class("Ljavax/crypto/Cipher;".into())),
            vec![("classes.dex".into(), at.clone(), 0, XrefUse::Uses)]
        );
        assert_eq!(
            sites(&index, XrefTarget::Class("LConstants;".into())),
            vec![
                ("classes.dex".into(), at.clone(), 3, XrefUse::Uses),
                ("classes.dex".into(), at.clone(), 5, XrefUse::Uses),
            ]
        );
        // The method answer is unchanged.
        assert_eq!(
            sites(
                &index,
                method(
                    "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"
                )
            ),
            vec![("classes.dex".into(), at, 0, XrefUse::Call)]
        );
    }

    #[test]
    fn class_uses_include_new_array_element_class() {
        let mut b = B::default();
        let one = b.t("[Lcom/x/Pin;");
        let two = b.t("[[Lcom/x/Pin;");
        let ints = b.t("[I");
        let m = b.m("LApp;", "go", "V", &[]);
        let code = vec![
            0x0023,
            one as u16, // new-array at 0
            0x1024,
            two as u16,
            0x0000, // filled-new-array {v0} at 2
            0x0125,
            one as u16,
            0x0000, // filled-new-array/range {v0} at 5
            0x0023,
            ints as u16, // new-array int[] at 8: no class
        ];
        b.class("LApp;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(
            sites(&index, XrefTarget::Class("Lcom/x/Pin;".into()))
                .iter()
                .map(|s| (s.2, s.3))
                .collect::<Vec<_>>(),
            vec![(0, XrefUse::Uses), (2, XrefUse::Uses), (5, XrefUse::Uses)]
        );
        assert!(sites(&index, XrefTarget::Class("I".into())).is_empty());
        assert!(sites(&index, XrefTarget::Class("[I".into())).is_empty());
        assert_eq!(index.edge_count(), 3);
        assert_eq!(index.skipped(), 0);
        assert!(index.partial.is_empty(), "{:?}", index.partial);
    }

    #[test]
    fn one_class_edge_per_site() {
        let mut b = B::default();
        // A new-instance, a call on the same class and a field read of it:
        // each site gives one class edge, never two.
        let foo = b.t("LFoo;");
        let init = b.m("LFoo;", "<init>", "V", &[]);
        let f = b.f("LFoo;", "x", "I");
        let m = b.m("LFoo;", "go", "V", &[]);
        let code = vec![
            0x0022, foo as u16, // new-instance at 0
            0x1070, init, 0x0000, // invoke-direct {v0} at 2
            0x0052, f, // iget at 5
        ];
        b.class("LFoo;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        let offs: Vec<u32> = sites(&index, XrefTarget::Class("LFoo;".into()))
            .iter()
            .map(|s| s.2)
            .collect();
        assert_eq!(offs, vec![0, 2, 5]);
        assert_eq!(index.edge_count(), 5);
    }

    /// `LCfg;` with static fields `KEY:String` = "s3cr3t-api-key" and
    /// `TYPE:Class` = `Lcom/x/Impl;`, and a method reading `KEY`.
    fn static_values_dex() -> Dex {
        let mut b = B::default();
        let key = b.f("LCfg;", "KEY", "Ljava/lang/String;");
        let ty = b.f("LCfg;", "TYPE", "Ljava/lang/Class;");
        let secret = b.s("s3cr3t-api-key");
        let imp = b.t("Lcom/x/Impl;");
        let m = b.m("LCfg;", "read", "V", &[]);
        b.class("LCfg;", vec![(m, vec![0x0062, key])]);
        let c = b.spec.classes.last_mut().unwrap();
        c.static_fields = vec![(u32::from(key), 0x19), (u32::from(ty), 0x19)];
        // encoded_array: 2 values, String(secret), Type(imp).
        c.static_values = Some(vec![0x02, 0x17, secret as u8, 0x18, imp as u8]);
        b.dex()
    }

    #[test]
    fn string_in_static_initial_value_has_user() {
        let d = static_values_dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(
            sites(&index, XrefTarget::Str("s3cr3t-api-key".into())),
            vec![(
                "classes.dex".into(),
                "LCfg;->KEY:Ljava/lang/String;".into(),
                0,
                XrefUse::Uses
            )]
        );
        // And the field's readers lead on from there.
        assert_eq!(
            sites(
                &index,
                XrefTarget::Field("LCfg;->KEY:Ljava/lang/String;".into())
            ),
            vec![(
                "classes.dex".into(),
                "LCfg;->read()V".into(),
                0,
                XrefUse::Read
            )]
        );
        assert!(index.partial.is_empty(), "{:?}", index.partial);
    }

    #[test]
    fn type_in_static_initial_value_is_class_use() {
        let d = static_values_dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(
            sites(&index, XrefTarget::Class("Lcom/x/Impl;".into())),
            vec![(
                "classes.dex".into(),
                "LCfg;->TYPE:Ljava/lang/Class;".into(),
                0,
                XrefUse::Uses
            )]
        );
    }

    #[test]
    fn huge_first_definition_doesnt_hide_a_later_one() {
        let mut b = B::default();
        let target = b.m("LT;", "t", "V", &[]);
        let m = b.m("LT;", "go", "V", &[]);
        let mut huge = invoke_static(target);
        huge.resize(XREF_UNITS_PER_METHOD, 0x0000);
        // Two classes define the same method id: the huge one first.
        b.class("LT;", vec![(m, huge)]);
        b.class("LT;", vec![(m, invoke_static(target))]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(sites(&index, method("LT;->t()V")).len(), 1);
        assert_eq!(index.partial.len(), 1, "{:?}", index.partial);
    }

    #[test]
    fn huge_method_skipped_with_note() {
        let mut b = B::default();
        let target = b.m("LT;", "t", "V", &[]);
        let huge = b.m("LT;", "huge", "V", &[]);
        let small = b.m("LT;", "small", "V", &[]);
        let mut code = invoke_static(target);
        code.resize(XREF_UNITS_PER_METHOD, 0x0000); // with return-void: one over
        b.class("LT;", vec![(huge, code), (small, invoke_static(target))]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(
            sites(&index, method("LT;->t()V")),
            vec![(
                "classes.dex".into(),
                "LT;->small()V".into(),
                0,
                XrefUse::Call
            )]
        );
        assert_eq!(index.partial.len(), 1, "{:?}", index.partial);
        let note = &index.partial[0];
        assert!(note.starts_with("classes.dex: "), "{note}");
        assert!(note.contains("262,144"), "{note}");
        assert!(note.contains("1 method"), "{note}");
    }

    /// One class with `n` methods, each calling `LT;->t()V` once.
    fn many_calls(n: usize) -> Dex {
        let mut b = B::default();
        let target = b.m("LT;", "t", "V", &[]);
        let mut methods = Vec::new();
        for i in 0..n {
            let m = b.m("LT;", &format!("m{i:04}"), "V", &[]);
            methods.push((m, invoke_static(target)));
        }
        b.class("LT;", methods);
        b.dex()
    }

    #[test]
    fn edge_cap_marks_partial() {
        let d = many_calls(10);
        let caps = Caps {
            edges: 4,
            key_text: MAX_XREF_KEY_TEXT,
        };
        let index = build_with(&[("classes.dex".to_string(), &d)], later(), caps);
        assert_eq!(index.edge_count(), 4);
        // Each call is two edges: the method and its class.
        let (got, more) = index.query(&method("LT;->t()V"), 100);
        assert_eq!(got.len(), 2);
        assert!(!more);
        assert_eq!(index.partial.len(), 1, "{:?}", index.partial);
        assert!(
            index.partial[0].contains("classes.dex"),
            "{:?}",
            index.partial
        );
        assert!(index.partial[0].contains("limit"), "{:?}", index.partial);

        // The names cap stops it the same way.
        let caps = Caps {
            edges: MAX_XREF_EDGES,
            key_text: 200,
        };
        let index = build_with(&[("classes.dex".to_string(), &d)], later(), caps);
        assert!(index.edge_count() < 10);
        assert!(index.partial[0].contains("names"), "{:?}", index.partial);
    }

    #[test]
    fn deadline_marks_partial() {
        let d = many_calls(10);
        let index = build_xrefs(&[("classes.dex".to_string(), &d)], Instant::now());
        assert_eq!(index.edge_count(), 0);
        assert_eq!(index.partial.len(), 1, "{:?}", index.partial);
        assert!(
            index.partial[0].contains("time limit"),
            "{:?}",
            index.partial
        );
        assert!(index.query(&method("LT;->t()V"), 10).0.is_empty());
    }

    #[test]
    fn xref_huge_proto_stops_at_deadline() {
        // 4,000 method ids sharing one prototype of 65,535 empty
        // descriptors, each called once: every new id is resolved without
        // rebuilding the list, and the deadline is checked per new id.
        let mut b = B::default();
        let empty = b.t("");
        let shorty = b.s(&format!("V{}", "L".repeat(65_535)));
        let ret = b.t("V");
        b.spec.protos.push(ProtoSpec {
            shorty,
            ret,
            params: vec![empty as u16; 65_535],
        });
        let proto = (b.spec.protos.len() - 1) as u16;
        let class = b.t("LH;") as u16;
        let mut code = Vec::new();
        for k in 0..4_000 {
            let n = b.s(&format!("m{k}"));
            b.spec.methods.push((class, proto, n));
            let id = (b.spec.methods.len() - 1) as u16;
            code.extend([0x0071, id, 0x0000]);
        }
        let go = b.m("LG;", "go", "V", &[]);
        b.class("LG;", vec![(go, code)]);
        let d = b.dex();
        let started = Instant::now();
        let index = build_xrefs(
            &[("classes.dex".to_string(), &d)],
            started + Duration::from_millis(50),
        );
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        // Either it finished (fast enough) or it says it hit the limit.
        assert!(
            index.partial.is_empty() || index.partial[0].contains("time limit"),
            "{:?}",
            index.partial
        );
    }

    #[test]
    fn bad_indexes_skipped_and_counted() {
        let mut b = B::default();
        let target = b.m("LT;", "t", "V", &[]);
        let f = b.f("LT;", "f", "I");
        let m = b.m("LT;", "go", "V", &[]);
        let code = vec![
            0x0071, 0x7777, 0x0000, // invoke-static: no such method
            0x001a, 0x7777, // const-string: no such string
            0x0062, 0x7777, // sget: no such field
            0x0022, 0x7777, // new-instance: no such type
            0x0071, target, 0x0000, // a good call
            0x0060, f, // a good read
        ];
        b.class("LT;", vec![(m, code)]);
        let d = b.dex();
        let index = build(&[("classes.dex", &d)]);
        assert_eq!(index.skipped(), 4);
        // The call and the read, each with its class use.
        assert_eq!(index.edge_count(), 4);
        assert_eq!(sites(&index, method("LT;->t()V")).len(), 1);
        assert_eq!(sites(&index, XrefTarget::Field("LT;->f:I".into())).len(), 1);
        assert_eq!(index.partial.len(), 1, "{:?}", index.partial);
        assert!(
            index.partial[0].contains("classes.dex: 4 "),
            "{:?}",
            index.partial
        );
    }

    #[test]
    fn results_capped_with_more() {
        let d = many_calls(30);
        let index = build(&[("classes.dex", &d)]);
        let (got, more) = index.query(&method("LT;->t()V"), 10);
        assert_eq!(got.len(), 10);
        assert!(more);
        // In order: the first ten callers.
        assert_eq!(got[0].method, "LT;->m0000()V");
        assert_eq!(got[9].method, "LT;->m0009()V");
        let (got, more) = index.query(&method("LT;->t()V"), 30);
        assert_eq!(got.len(), 30);
        assert!(!more);
        // Never more than MAX_XREF_RESULTS, whatever is asked.
        let d = many_calls(MAX_XREF_RESULTS + 5);
        let index = build(&[("classes.dex", &d)]);
        let (got, more) = index.query(&method("LT;->t()V"), usize::MAX);
        assert_eq!(got.len(), MAX_XREF_RESULTS);
        assert!(more);
    }

    fn exercise(index: &XrefIndex) {
        for t in [
            method("LFoo;-><init>()V"),
            method("Ljava/lang/Object;-><init>()V"),
            XrefTarget::Str("hello".into()),
            XrefTarget::Field("LFoo;->count:I".into()),
            XrefTarget::Class("LFoo;".into()),
        ] {
            let (got, _) = index.query(&t, 50);
            assert!(got.len() <= 50);
        }
    }

    #[test]
    fn random_dex_never_panics() {
        let mut built = 0;
        for_each_random_dex(4_000, |input| {
            if let Ok(all) = parse_dex(Arc::from(input)) {
                let list: Vec<(String, &Dex)> = all
                    .iter()
                    .enumerate()
                    .map(|(i, d)| (format!("classes{i}.dex"), d))
                    .collect();
                exercise(&build_xrefs(&list, later()));
                built += 1;
            }
        });
        assert!(built > 100, "{built}");

        // Mutations of a file full of indexed instructions.
        let mut b = B::default();
        let t = b.m("LT;", "t", "V", &["I"]);
        let f = b.f("LT;", "f", "I");
        let s = b.s("hello");
        let c = b.t("LFoo;");
        let m = b.m("LT;", "go", "V", &[]);
        let proto = b.proto("V", &[]);
        let mut code = vec![0x0174, t, 0x0000, 0x10fa, t, 0x0000, proto];
        code.extend([0x0062, f, 0x0069, f, 0x0022, c as u16, 0x001f, c as u16]);
        code.extend(const_string(s));
        code.extend(const_string_jumbo(s));
        b.class("LT;", vec![(m, code)]);
        let valid = b.spec.write();
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for _ in 0..3_000 {
            let mut v = valid.clone();
            for _ in 0..1 + rng.below(8) {
                let at = rng.below(v.len());
                v[at] = rng.next() as u8;
            }
            if let Ok(all) = parse_dex(Arc::from(v)) {
                let list: Vec<(String, &Dex)> =
                    all.iter().map(|d| ("classes.dex".to_string(), d)).collect();
                exercise(&build_xrefs(&list, later()));
            }
        }
    }
}
