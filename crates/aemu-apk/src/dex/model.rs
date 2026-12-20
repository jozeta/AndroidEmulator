//! The DEX model, read as the DEX format (AOSP "Dalvik executable format")
//! describes it: the header, the string, type, proto, field and method id
//! tables, class definitions with their class data and static values, and
//! on request code items and debug line tables.
//!
//! - **Versions:** `035` to `040` share one layout; `041` is a container of
//!   logical files, walked header by header (`header_offset` must be where
//!   the header is, each file moves on by its `file_size` of at least one
//!   header, inside `container_size`), at most [`MAX_DEX_FILES`]. In a `041`
//!   container every offset is from the container's start.
//! - **Strict:** the header and the id tables. Anything wrong there (an
//!   index past its table, a table past the file) refuses the file, as ART's
//!   verifier does. A table may lie anywhere from its own file's header to
//!   the end of the container (ART's `CheckValidOffsetAndSize`), so files may
//!   share tables. Id tables are not copied: entries are read in place from
//!   the bytes, each table checked once per file, so a shared (or
//!   overlapping) table costs no memory.
//! - **Lenient, and said:** class data, interfaces and static values. A
//!   damaged or over-cap part keeps what was read, the class is marked
//!   incomplete, and the file gets a note, so the rest of the file can still
//!   be browsed.
//! - **Bounded:** table sizes are capped before anything is read; string
//!   bytes scanned and kept are charged against a budget of the file's size;
//!   class items are charged against [`MAX_DEX_ITEMS`] for the whole file or
//!   container (or the input's size, if larger, so distinct data can't
//!   reach it). Interface lists and class data are read once per offset and
//!   shared (`Arc`) by every class and file that points at them, as strings
//!   with the same offset are decoded once (`Arc<str>`). Static values are
//!   checked once per offset and not kept: [`Dex::static_values`] decodes
//!   them on request.
//!   Nothing recurses on input depth.
//! - **Memory:** what the model keeps is charged before it is allocated, by
//!   the capacity it holds (lists grow only as items are read, a memo entry
//!   is charged with its hash table's slack), for the whole file or
//!   container, in two pools. Decoded strings and proto lists get room per
//!   declared entry (at most one entry per input byte) plus the input's size
//!   for text, so a file within the caps is always modelled. Class parts
//!   (class data and interfaces, at most a few bytes kept per input byte)
//!   get [`MODEL_PER_BYTE`] times the input plus [`MODEL_SLACK`] plus memo
//!   room per declared class; past that, classes stay listed by name with
//!   `complete` false and the file gets [`NOTE_MEMORY_CAP`]. A string table
//!   past the container's limit on string ids isn't decoded ahead: its
//!   strings are read on request ([`NOTE_STRINGS_UNCHECKED`]).
//! - **Protos** with more parameters than [`MAX_PROTO_PARAMS`] (or past the
//!   list-reading budget) are unreadable on their own: `proto` answers
//!   `None`, `method` keeps the class and name with no proto, and the file
//!   gets [`NOTE_PROTO_UNREADABLE`]; the 255-word argument limit is ART's
//!   per-method check, not a file check.
//! - Code items and debug lines are read on request, each within its own
//!   bytes and caps.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError};

use super::mutf8::decode_mutf8;
use super::{
    MAX_CATCH_HANDLERS, MAX_CLASS_DEFS, MAX_DEBUG_LINES, MAX_DEX_BYTES, MAX_DEX_FIELDS,
    MAX_DEX_FILES, MAX_DEX_ITEMS, MAX_DEX_METHODS, MAX_DEX_PROTOS, MAX_DEX_STRINGS, MAX_DEX_TYPES,
    MAX_ENCODED_VALUES, MAX_VALUE_DEPTH,
};
use crate::bytes::Reader;
use crate::{ApkError, MAX_STRING_CHARS};

/// "No index" in the DEX tables (`superclass_idx`, `source_file_idx`).
pub const NO_INDEX: u32 = u32::MAX;

/// Classes past the item cap weren't read (or were read in part).
pub const NOTE_ITEM_CAP: &str =
    "Some classes weren't read in full: the limit on class items for this file was reached.";
/// A class's interfaces, fields or methods were damaged.
pub const NOTE_CLASS_DATA_DAMAGED: &str =
    "Some classes' interfaces, fields or methods couldn't be read in full (damaged data).";
/// A class's static values were damaged or over the value caps.
pub const NOTE_STATIC_VALUES: &str =
    "Some classes' static values couldn't be read (damaged, or over the value limits).";
/// A string was cut at `MAX_STRING_CHARS` UTF-16 units.
pub const NOTE_STRING_CUT: &str = "Some strings were cut at 65,536 characters.";
/// The model's memory budget ran out: later classes are listed, unread.
pub const NOTE_MEMORY_CAP: &str =
    "Part of this DEX file wasn't read: the memory limit for its model was reached.";
/// A proto's parameter list was too long (or past the list budget) to read.
pub const NOTE_PROTO_UNREADABLE: &str = "Some method prototypes couldn't be read (too many parameters); their methods' signatures are unknown.";
/// A string table past the container's limit on string ids wasn't checked
/// ahead; its strings are read when shown.
pub const NOTE_STRINGS_UNCHECKED: &str = "Some strings weren't checked ahead (limit on strings for this container); they are read when shown.";
/// The input goes on past the declared end of the file or container.
pub const NOTE_TRAILING_BYTES: &str =
    "Bytes after the DEX file's declared end aren't part of the model; the hex view shows them.";
/// A container header's `container_size` differs from the first header's.
pub const NOTE_CONTAINER_MISMATCH: &str =
    "This file's header gives another container size than the first file's; the first is used.";
/// Model memory for class parts per input byte (see the module doc).
pub const MODEL_PER_BYTE: u64 = 8;
/// Room above [`MODEL_PER_BYTE`] times the input for class parts.
pub const MODEL_SLACK: u64 = 8 << 20;
/// Most parameters read for one proto. ART leaves the 255-word argument
/// limit to each method's check, so longer lists don't refuse the file.
pub const MAX_PROTO_PARAMS: usize = 65_535;

const HEADER: &str = "DEX header";
const STRINGS: &str = "DEX strings";
const TYPES: &str = "DEX types";
const PROTOS: &str = "DEX protos";
const FIELDS: &str = "DEX fields";
const METHODS: &str = "DEX methods";
const CLASSES: &str = "DEX class defs";
const CLASS_DATA: &str = "DEX class data";
const CODE: &str = "DEX code item";
const DEBUG: &str = "DEX debug info";

const ENDIAN_CONSTANT: u32 = 0x1234_5678;
/// Map list item types of the sections only the map list locates.
const MAP_CALL_SITE_IDS: u16 = 0x0007;
const MAP_METHOD_HANDLES: u16 = 0x0008;
/// Most map list entries looked at (a valid list has one per section
/// type, about 20).
const MAX_MAP_ITEMS: u32 = 64;
const HEADER_SIZE: usize = 0x70;
const HEADER_SIZE_V41: usize = 0x78;
const CONTAINER_VERSION: u16 = 41;
const VERSIONS: std::ops::RangeInclusive<u16> = 35..=41;
const UNSUPPORTED_VERSION: &str = "DEX versions other than 035 to 041 aren't read";
/// Most parameter names a method's debug info may list: a method takes at
/// most 255 argument words.
const MAX_PARAMS: usize = 255;
/// `TooLarge` part if the string pool ever ran out (it is granted room for
/// every declared entry, so it shouldn't).
const MODEL: &str = "DEX model";
/// What one memo entry of `size` bytes holds: its slot and control byte,
/// times the hash table's most slack (a power-of-two table at 7/8 load).
const fn memo_entry(size: usize) -> usize {
    (size + 1) * 16 / 7 + 1
}
/// What one new decoded string costs beyond its text: its `Arc` counts and
/// its memo entry.
const STRING_OVERHEAD: usize =
    2 * std::mem::size_of::<usize>() + memo_entry(std::mem::size_of::<(u32, Arc<str>)>());
/// What one parameter list built on request costs beyond its entries: its
/// `Arc` counts and its memo entry.
const LIST_OVERHEAD: usize = 2 * std::mem::size_of::<usize>()
    + memo_entry(std::mem::size_of::<(usize, Option<Arc<[Arc<str>]>>)>());
/// What one memoized proto list costs.
const LIST_MEMO_ENTRY: usize = memo_entry(std::mem::size_of::<(usize, ListInfo)>());
/// What one memoized string table costs.
const TABLE_MEMO_ENTRY: usize = memo_entry(std::mem::size_of::<(TableRef, bool)>());
/// What one memoized class part costs beyond its contents: its memo entry
/// and its `Arc` counts (the largest of the three kinds).
const PART_ENTRY: usize = memo_entry(std::mem::size_of::<(u32, Part<Arc<[EncodedValue]>>)>())
    + 2 * std::mem::size_of::<usize>();
/// Most string ids read across one `041` container (each file is capped at
/// `MAX_DEX_STRINGS`).
const MAX_CONTAINER_STRINGS: usize = 4 * MAX_DEX_STRINGS;
/// Room above the file size for string bytes scanned and kept: one cut
/// string's worth.
const STRING_SLACK: u64 = 4 * MAX_STRING_CHARS as u64;
/// Most debug opcodes walked for one `debug_lines` request.
const MAX_DEBUG_STEPS: usize = 1 << 20;
/// Largest first allocation for a list whose count comes from the file; the
/// list grows only as items are read.
const ALLOC_CHUNK: usize = 1_024;

/// A method prototype, its descriptors shared with the string table and
/// its parameter list built once per file (`Dex::proto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoRef {
    pub shorty: Arc<str>,
    pub ret: Arc<str>,
    pub params: Arc<[Arc<str>]>,
    /// The parameter list's offset (0 for none): protos sharing a list
    /// share it, so it keys any memo of the list.
    pub params_off: u32,
}

/// A field id: its class and type descriptors and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRef {
    pub class: Arc<str>,
    pub name: Arc<str>,
    pub ty: Arc<str>,
}

/// A method id: its class descriptor, name and prototype (`None` when the
/// prototype couldn't be read; see [`NOTE_PROTO_UNREADABLE`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodRef {
    pub class: Arc<str>,
    pub name: Arc<str>,
    pub proto: Option<ProtoRef>,
}

/// A field defined by a class: its field id (not checked against the table;
/// `Dex::field` answers `None` for a bad one) and access flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedField {
    pub field: u32,
    pub access: u32,
}

/// A method defined by a class: its method id (not checked, as for
/// fields), access flags and code item offset (0 for none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedMethod {
    pub method: u32,
    pub access: u32,
    pub code_off: u32,
}

/// A class's fields and methods (`class_data_item`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassData {
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

/// An `encoded_value`. Indices are as written (not checked against their
/// tables). Annotations are skipped and stand as `Annotation`.
#[derive(Debug, Clone, PartialEq)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    MethodType(u32),
    MethodHandle(u32),
    String(u32),
    Type(u32),
    Field(u32),
    Method(u32),
    Enum(u32),
    Array(Vec<EncodedValue>),
    Annotation,
    Null,
    Boolean(bool),
}

/// A class definition. `class`, `superclass` and `source_file` are checked
/// against their tables; interface type indices are as written.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassDef {
    pub class: u32,
    pub access: u32,
    pub superclass: Option<u32>,
    /// Shared with every class whose list is at the same offset.
    pub interfaces: Arc<[u32]>,
    pub source_file: Option<u32>,
    /// `None` when the class has no class data, or when the item or memory
    /// cap was spent before it (then `complete` is false). Damaged class
    /// data keeps what was read before the damage, with `complete` false.
    /// Shared, as the interfaces are.
    pub data: Option<Arc<ClassData>>,
    /// Where the static values are (0 for none), checked when the file was
    /// parsed and decoded on request by [`Dex::static_values`].
    pub static_values_off: u32,
    /// Where the class's annotations directory is (0 for none), as
    /// written; annotations aren't modelled, only noted.
    pub annotations_off: u32,
    /// False when a cap or damage left part of the class unread; the file's
    /// notes say which.
    pub complete: bool,
}

/// A try block: `insn_count` code units from `start_addr`, both within the
/// method, handled by `handlers[handler]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler: usize,
}

/// An `encoded_catch_handler`: `(type index, address)` pairs, then the
/// catch-all address if there is one. Values are as written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatchHandler {
    pub catches: Vec<(u32, u32)>,
    pub catch_all: Option<u32>,
}

/// A method's debug info as the printers use it (see [`Dex::debug_info`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugInfo {
    /// `(address, line)` entries, at most the number asked for.
    pub lines: Vec<(u32, u32)>,
    /// Each parameter's name as a string index (unchecked), `None` for a
    /// parameter without one; `this` isn't listed.
    pub params: Vec<Option<u32>>,
    /// Whether the walk met a local-variable entry (start, end or restart).
    pub locals: bool,
}

/// A `method_handle_item`: its kind (0 to 3 name a field, 4 to 8 a
/// method; others are invalid) and its field or method id, unchecked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodHandleRef {
    pub kind: u16,
    pub member: u32,
}

/// A call site item's values, as [`Dex::call_site_at`] read them.
#[derive(Debug, Clone)]
pub enum CallSiteValues {
    Read(Vec<EncodedValue>),
    /// Damaged, or past a value cap.
    Bad,
    /// More values than the caller allowed.
    OverLimit,
}

/// A method's code item. `insns` is the byte range of its instructions in
/// `Dex::bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeItem {
    pub registers: u16,
    pub ins: u16,
    pub outs: u16,
    pub insns: Range<usize>,
    pub tries: Vec<TryItem>,
    pub handlers: Vec<CatchHandler>,
    pub debug_off: u32,
}

/// A proto parameter list as read once: its entries' byte range and highest
/// type index, or `None` when it wasn't read (too long, or past the list
/// budget).
#[derive(Debug, Clone)]
struct ListInfo {
    read: Option<(Range<usize>, Option<u16>)>,
}

/// A class part read once per container, by offset: what was read, and why
/// it stopped early if it did.
#[derive(Debug, Clone)]
struct Part<T> {
    value: T,
    cut: Option<Cut>,
}

/// What a container's files share, each kept once: decoded strings by data
/// offset, proto lists and class parts by offset.
#[derive(Default)]
struct Shared {
    strings: HashMap<u32, Arc<str>>,
    lists: HashMap<usize, ListInfo>,
    interfaces: HashMap<u32, Part<Arc<[u32]>>>,
    class_data: HashMap<u32, Part<Arc<ClassData>>>,
    /// Static values checked (not kept), by offset.
    static_values: HashMap<u32, Part<()>>,
    /// Strings of tables not decoded ahead, read on request.
    lazy: Mutex<Lazy>,
}

/// Strings read on request, kept by offset, and the bytes such reads may
/// still spend (scanned, kept and their memo entries). Once a read doesn't
/// fit, no more are made.
#[derive(Default)]
struct Lazy {
    strings: HashMap<u32, Arc<str>>,
    /// Prototype parameter lists built on request, by offset (`None` when
    /// a descriptor couldn't be read).
    lists: HashMap<usize, Option<Arc<[Arc<str>]>>>,
    left: u64,
    used: u64,
}

/// What strings read on request may spend in all: one file's strings at
/// their cap, and the input's size each for bytes scanned and text kept.
fn lazy_budget(len: usize) -> u64 {
    let len = len as u64;
    (STRING_OVERHEAD as u64)
        .saturating_mul(len.min(MAX_DEX_STRINGS as u64))
        .saturating_add(len.saturating_mul(2))
        .saturating_add(STRING_SLACK)
}

fn interfaces_memo(s: &mut Shared) -> &mut HashMap<u32, Part<Arc<[u32]>>> {
    &mut s.interfaces
}

fn class_data_memo(s: &mut Shared) -> &mut HashMap<u32, Part<Arc<ClassData>>> {
    &mut s.class_data
}

fn static_values_memo(s: &mut Shared) -> &mut HashMap<u32, Part<()>> {
    &mut s.static_values
}

/// A file's id tables, `(count, offset)` each, read in place from the bytes
/// (each checked when the file was parsed).
#[derive(Debug, Clone, Copy)]
struct Tables {
    strings: TableRef,
    types: TableRef,
    protos: TableRef,
    fields: TableRef,
    methods: TableRef,
    classes: TableRef,
}

/// One DEX file (or one logical file of a `041` container). The bytes are
/// shared, so tables are read in place and code items borrowed as ranges.
pub struct Dex {
    bytes: Arc<[u8]>,
    /// End of the readable bytes: the file size, or the container size.
    limit: usize,
    header_offset: usize,
    version: u16,
    tables: Tables,
    /// Where the map list is (0 for none), read on request for the call
    /// site and method handle sections.
    map_off: u32,
    /// Shared by every file of the container.
    shared: Arc<Shared>,
    notes: Vec<&'static str>,
    work: u64,
    model: u64,
    model_limit: u64,
}

impl fmt::Debug for Dex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dex")
            .field("version", &self.version)
            .field("header_offset", &self.header_offset)
            .field("bytes", &self.bytes.len())
            .field("strings", &self.string_count())
            .field("types", &self.type_count())
            .field("protos", &self.proto_count())
            .field("fields", &self.field_count())
            .field("methods", &self.method_count())
            .field("class_defs", &self.class_def_count())
            .field("notes", &self.notes)
            .finish_non_exhaustive()
    }
}

impl Dex {
    /// The whole file (or container) the model was read from.
    pub fn bytes(&self) -> &Arc<[u8]> {
        &self.bytes
    }

    /// 35 to 41.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Where this file's header is in `bytes` (0 except in a container).
    pub fn header_offset(&self) -> usize {
        self.header_offset
    }

    /// Whether everything was read: no cap cut anything and nothing was
    /// damaged.
    pub fn complete(&self) -> bool {
        self.notes.is_empty()
    }

    /// What was cut or couldn't be read, once each.
    pub fn notes(&self) -> &[&'static str] {
        &self.notes
    }

    /// Units of work charged while parsing (table entries, string bytes and
    /// class items), for the whole container up to this file.
    pub fn work_used(&self) -> u64 {
        self.work
    }

    /// Bytes of model memory charged while parsing, for the whole container
    /// up to this file (at most [`Dex::model_limit`]), plus the container's
    /// strings read on request so far.
    pub fn model_bytes(&self) -> u64 {
        let lazy = self
            .shared
            .lazy
            .lock()
            .map_or_else(|e| e.into_inner().used, |l| l.used);
        self.model.saturating_add(lazy)
    }

    /// The model memory the container was allowed up to this file: the
    /// input's size times a small factor, a small constant, and room for
    /// the entries its files declare (see the module doc).
    pub fn model_limit(&self) -> u64 {
        self.model_limit
    }

    pub fn string_count(&self) -> usize {
        self.tables.strings.0 as usize
    }

    pub fn type_count(&self) -> usize {
        self.tables.types.0 as usize
    }

    pub fn proto_count(&self) -> usize {
        self.tables.protos.0 as usize
    }

    pub fn field_count(&self) -> usize {
        self.tables.fields.0 as usize
    }

    pub fn method_count(&self) -> usize {
        self.tables.methods.0 as usize
    }

    pub fn class_def_count(&self) -> usize {
        self.tables.classes.0 as usize
    }

    /// Entry `i` of a table of `size`-byte entries, read in place.
    fn entry(&self, (count, off): TableRef, i: u32, size: usize) -> Option<Reader<'_>> {
        if i >= count {
            return None;
        }
        let at = (i as usize).checked_mul(size)?.checked_add(off as usize)?;
        if at.checked_add(size)? > self.data().len() {
            return None;
        }
        Reader::new(self.data(), HEADER).at(at).ok()
    }

    /// The decoded string `i`, shared.
    pub fn string(&self, i: u32) -> Option<Arc<str>> {
        let off = self.entry(self.tables.strings, i, 4)?.u32().ok()?;
        if let Some(s) = self.shared.strings.get(&off) {
            return Some(Arc::clone(s));
        }
        // A table past the container's string limit: read on request,
        // once each, within the container's budget for such reads.
        let mut lazy = self
            .shared
            .lazy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = lazy.strings.get(&off) {
            return Some(Arc::clone(s));
        }
        let tail = self.data().get(off as usize..)?;
        let window = tail.get(
            ..tail
                .len()
                .min(usize::try_from(lazy.left).unwrap_or(usize::MAX)),
        )?;
        let mut sr = Reader::new(window, STRINGS);
        sr.uleb128().ok()?;
        let decoded = decode_mutf8(window.get(sr.pos()..)?, MAX_STRING_CHARS);
        let cost = (sr.pos() as u64)
            .saturating_add(decoded.scanned as u64)
            .saturating_add(decoded.text.len() as u64)
            .saturating_add(STRING_OVERHEAD as u64);
        if cost > lazy.left {
            lazy.left = 0;
            return None;
        }
        lazy.left -= cost;
        lazy.used = lazy.used.saturating_add(cost);
        let s: Arc<str> = Arc::from(decoded.text);
        lazy.strings.insert(off, Arc::clone(&s));
        Some(s)
    }

    /// The descriptor of type `i` (such as `Lcom/example/Foo;` or `I`).
    pub fn type_descriptor(&self, i: u32) -> Option<Arc<str>> {
        self.string(self.entry(self.tables.types, i, 4)?.u32().ok()?)
    }

    pub fn proto(&self, i: u32) -> Option<ProtoRef> {
        let mut r = self.entry(self.tables.protos, i, 12)?;
        let shorty = r.u32().ok()?;
        let ret = r.u32().ok()?;
        let params_off = r.u32().ok()?;
        let params = if params_off == 0 {
            Arc::from(Vec::new())
        } else {
            self.param_list(params_off as usize)?
        };
        Some(ProtoRef {
            shorty: self.string(shorty)?,
            ret: self.type_descriptor(ret)?,
            params,
            params_off,
        })
    }

    /// The parameter list at `off`, built on its first request and then
    /// shared (a hostile list of 65,535 entries named by many ids costs
    /// its lookups once). Each list is charged to the on-request budget;
    /// past it a list reads as unreadable, as on-request strings do.
    fn param_list(&self, off: usize) -> Option<Arc<[Arc<str>]>> {
        let (range, _) = self.shared.lists.get(&off)?.read.clone()?;
        let cost = (range.len() / 2)
            .saturating_mul(std::mem::size_of::<Arc<str>>())
            .saturating_add(LIST_OVERHEAD) as u64;
        {
            let lazy = self.lazy();
            if let Some(memo) = lazy.lists.get(&off) {
                return memo.clone();
            }
            if cost > lazy.left {
                return None;
            }
        }
        // Built without the lock: the descriptors' strings may take it.
        let built: Option<Arc<[Arc<str>]>> = self
            .data()
            .get(range)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| self.type_descriptor(u32::from(u16::from_le_bytes(*pair))))
            .collect::<Option<Vec<_>>>()
            .map(Arc::from);
        let mut lazy = self.lazy();
        if let Some(memo) = lazy.lists.get(&off) {
            return memo.clone();
        }
        if cost > lazy.left {
            lazy.left = 0;
            return None;
        }
        lazy.left -= cost;
        lazy.used = lazy.used.saturating_add(cost);
        lazy.lists.insert(off, built.clone());
        built
    }

    fn lazy(&self) -> std::sync::MutexGuard<'_, Lazy> {
        self.shared
            .lazy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn field(&self, i: u32) -> Option<FieldRef> {
        let mut r = self.entry(self.tables.fields, i, 8)?;
        let class = r.u16().ok()?;
        let ty = r.u16().ok()?;
        let name = r.u32().ok()?;
        Some(FieldRef {
            class: self.type_descriptor(u32::from(class))?,
            name: self.string(name)?,
            ty: self.type_descriptor(u32::from(ty))?,
        })
    }

    /// The class descriptor of method id `i`, without reading its
    /// prototype.
    pub fn method_class(&self, i: u32) -> Option<Arc<str>> {
        let mut r = self.entry(self.tables.methods, i, 8)?;
        self.type_descriptor(u32::from(r.u16().ok()?))
    }

    pub fn method(&self, i: u32) -> Option<MethodRef> {
        let mut r = self.entry(self.tables.methods, i, 8)?;
        let class = r.u16().ok()?;
        let proto = r.u16().ok()?;
        let name = r.u32().ok()?;
        Some(MethodRef {
            class: self.type_descriptor(u32::from(class))?,
            name: self.string(name)?,
            proto: self.proto(u32::from(proto)),
        })
    }

    /// Class definition `i`, read in place, with its parts from the shared
    /// memo (`complete` false where a part wasn't read in full).
    pub fn class_def(&self, i: u32) -> Option<ClassDef> {
        let mut r = self.entry(self.tables.classes, i, 32)?;
        let class = r.u32().ok()?;
        let access = r.u32().ok()?;
        let superclass = Some(r.u32().ok()?).filter(|&t| t != NO_INDEX);
        let interfaces_off = r.u32().ok()?;
        let source_file = Some(r.u32().ok()?).filter(|&t| t != NO_INDEX);
        let annotations_off = r.u32().ok()?;
        let class_data_off = r.u32().ok()?;
        let static_values_off = r.u32().ok()?;
        let mut complete = true;
        let interfaces = shared_part(&self.shared.interfaces, interfaces_off, &mut complete)
            .unwrap_or_else(|| Arc::from([]));
        let data = shared_part(&self.shared.class_data, class_data_off, &mut complete);
        shared_part(&self.shared.static_values, static_values_off, &mut complete);
        Some(ClassDef {
            class,
            access,
            superclass,
            interfaces,
            source_file,
            data,
            static_values_off,
            annotations_off,
            complete,
        })
    }

    /// A class's static values, decoded on request within the value caps
    /// (at most [`MAX_ENCODED_VALUES`]); empty for none, or when they are
    /// damaged or over the caps (the class is then incomplete).
    pub fn static_values(&self, class: &ClassDef) -> Vec<EncodedValue> {
        if class.static_values_off == 0 {
            return Vec::new();
        }
        let mut budget = Budget::new(self.data().len());
        read_static_values(self.data(), class.static_values_off, &mut budget, true)
            .unwrap_or_default()
    }

    /// Every class definition, in table order (see [`Dex::class_def`]).
    pub fn class_defs(&self) -> Vec<ClassDef> {
        (0..self.tables.classes.0)
            .filter_map(|i| self.class_def(i))
            .collect()
    }

    /// The code item at `off`. Its instructions must lie in the file; each
    /// try must lie within them and name the start of a handler; the handler
    /// list holds at most `MAX_CATCH_HANDLERS`.
    pub fn code_item(&self, off: u32) -> Result<CodeItem, ApkError> {
        let mut r = Reader::new(self.data(), CODE).at(off as usize)?;
        let registers = r.u16()?;
        let ins = r.u16()?;
        let outs = r.u16()?;
        let tries_size = usize::from(r.u16()?);
        let debug_off = r.u32()?;
        let insns_size = r.u32()?;
        let start = r.pos();
        let len = (insns_size as usize).checked_mul(2).ok_or(r.err(start))?;
        r.slice(len)?;
        let mut code = CodeItem {
            registers,
            ins,
            outs,
            insns: start..r.pos(),
            tries: Vec::new(),
            handlers: Vec::new(),
            debug_off,
        };
        if tries_size == 0 {
            return Ok(code);
        }
        if insns_size % 2 == 1 {
            r.u16()?;
        }
        if tries_size.saturating_mul(8) > r.remaining() {
            return Err(r.err(r.pos()));
        }
        let mut tries = Vec::with_capacity(tries_size);
        for _ in 0..tries_size {
            let at = r.pos();
            let start_addr = r.u32()?;
            let insn_count = r.u16()?;
            let handler_off = r.u16()?;
            if u64::from(start_addr) + u64::from(insn_count) > u64::from(insns_size) {
                return Err(r.err(at));
            }
            tries.push((start_addr, insn_count, handler_off, at));
        }
        let base = r.pos();
        let n = r.uleb128()? as usize;
        if n > MAX_CATCH_HANDLERS {
            return Err(ApkError::TooLarge("catch handlers"));
        }
        // Each handler takes at least two bytes.
        if n > r.remaining() / 2 {
            return Err(r.err(base));
        }
        let mut starts = Vec::with_capacity(n);
        let mut handlers = Vec::with_capacity(n);
        for _ in 0..n {
            let at = r.pos();
            starts.push(at - base);
            let size = r.sleb128()?;
            let pairs = size.unsigned_abs() as usize;
            if pairs > r.remaining() / 2 {
                return Err(r.err(at));
            }
            let mut catches = Vec::with_capacity(pairs.min(ALLOC_CHUNK));
            for _ in 0..pairs {
                let ty = r.uleb128()?;
                let addr = r.uleb128()?;
                catches.push((ty, addr));
            }
            let catch_all = if size <= 0 { Some(r.uleb128()?) } else { None };
            handlers.push(CatchHandler { catches, catch_all });
        }
        for (start_addr, insn_count, handler_off, at) in tries {
            let handler = starts
                .binary_search(&usize::from(handler_off))
                .map_err(|_| r.err(at))?;
            code.tries.push(TryItem {
                start_addr,
                insn_count,
                handler,
            });
        }
        code.handlers = handlers;
        Ok(code)
    }

    /// The `(address, line)` entries of the debug info at `off`: the line
    /// and address registers of its state machine, at most `max` (and at
    /// most `MAX_DEBUG_LINES`). Local-variable entries are read past, not
    /// kept. Damage ends the list where it is; `off` 0 means none.
    pub fn debug_lines(&self, off: u32, max: usize) -> Vec<(u32, u32)> {
        self.debug_info(off, max).lines
    }

    /// The debug info at `off`: its `(address, line)` entries as
    /// [`Dex::debug_lines`] gives them, the parameter names' string indices
    /// (`None` for a parameter without one) and whether it has
    /// local-variable entries (read past, not kept). Damage ends the walk
    /// where it is; `off` 0 means none.
    pub fn debug_info(&self, off: u32, max: usize) -> DebugInfo {
        let mut out = DebugInfo::default();
        let max = max.min(MAX_DEBUG_LINES);
        if off == 0 {
            return out;
        }
        if let Ok(mut r) = Reader::new(self.data(), DEBUG).at(off as usize) {
            // An error only ends the walk early.
            let _ = walk_debug(&mut r, max, &mut out);
        }
        out
    }

    /// The offset of call site `i`'s `call_site_item`; `None` when the file
    /// has no such call site. Found through the map list, read on request.
    /// Several ids may share one item.
    pub fn call_site_offset(&self, i: u32) -> Option<u32> {
        let table = self.map_section(MAP_CALL_SITE_IDS)?;
        self.entry(table, i, 4)?.u32().ok()
    }

    /// The `call_site_item` at `off`: an encoded array (method handle,
    /// name, method type, then any extra arguments) decoded within the
    /// value caps and at most `max_values` values (nested ones counted),
    /// with the values spent reading it (charged whether or not it was
    /// read).
    pub fn call_site_at(&self, off: u32, max_values: usize) -> (CallSiteValues, usize) {
        let mut budget = Budget::new(self.data().len());
        budget.items_left = max_values;
        let read = read_static_values(self.data(), off, &mut budget, true);
        let spent = max_values.saturating_sub(budget.items_left);
        let values = match read {
            Ok(values) => CallSiteValues::Read(values),
            Err(Cut::Items) => CallSiteValues::OverLimit,
            Err(_) => CallSiteValues::Bad,
        };
        (values, spent)
    }

    /// Method handle `i`: its kind and its field or method id (unchecked).
    /// `None` when the file has no such method handle. Found through the
    /// map list, read on request.
    pub fn method_handle(&self, i: u32) -> Option<MethodHandleRef> {
        let table = self.map_section(MAP_METHOD_HANDLES)?;
        let mut r = self.entry(table, i, 8)?;
        let kind = r.u16().ok()?;
        let _unused = r.u16().ok()?;
        let member = r.u16().ok()?;
        Some(MethodHandleRef {
            kind,
            member: u32::from(member),
        })
    }

    /// The `(count, offset)` of the map list's section of type `ty`; at
    /// most `MAX_MAP_ITEMS` entries are looked at.
    fn map_section(&self, ty: u16) -> Option<TableRef> {
        if self.map_off == 0 {
            return None;
        }
        let mut r = Reader::new(self.data(), HEADER)
            .at(self.map_off as usize)
            .ok()?;
        let n = r.u32().ok()?;
        for _ in 0..n.min(MAX_MAP_ITEMS) {
            let t = r.u16().ok()?;
            let _unused = r.u16().ok()?;
            let size = r.u32().ok()?;
            let off = r.u32().ok()?;
            if t == ty {
                return Some((size, off));
            }
        }
        None
    }

    fn data(&self) -> &[u8] {
        self.bytes.get(..self.limit).unwrap_or_default()
    }
}

/// The class part at `off` from the memo: `None` for none (offset 0), or
/// when it wasn't read (then `complete` turns false).
fn shared_part<T: Clone>(memo: &HashMap<u32, Part<T>>, off: u32, complete: &mut bool) -> Option<T> {
    if off == 0 {
        return None;
    }
    match memo.get(&off) {
        Some(part) => {
            *complete &= part.cut.is_none();
            Some(part.value.clone())
        }
        None => {
            *complete = false;
            None
        }
    }
}

fn walk_debug(r: &mut Reader<'_>, max: usize, info: &mut DebugInfo) -> Result<(), ApkError> {
    let out = &mut info.lines;
    let mut line = r.uleb128()?;
    let params = r.uleb128()?;
    if params as usize > MAX_PARAMS {
        return Ok(());
    }
    for _ in 0..params {
        let name = r.uleb128p1()?;
        info.params.push(Some(name).filter(|&n| n != NO_INDEX));
    }
    let mut addr = 0u32;
    for _ in 0..MAX_DEBUG_STEPS {
        match r.u8()? {
            0x00 => return Ok(()),
            0x01 => addr = addr.wrapping_add(r.uleb128()?),
            0x02 => line = line.wrapping_add_signed(r.sleb128()?),
            0x03 => {
                info.locals = true;
                r.uleb128()?;
                r.uleb128p1()?;
                r.uleb128p1()?;
            }
            0x04 => {
                info.locals = true;
                r.uleb128()?;
                r.uleb128p1()?;
                r.uleb128p1()?;
                r.uleb128p1()?;
            }
            0x05 | 0x06 => {
                info.locals = true;
                r.uleb128()?;
            }
            0x07 | 0x08 => {}
            0x09 => {
                r.uleb128p1()?;
            }
            op => {
                let adjusted = u32::from(op - 0x0a);
                line = line.wrapping_add_signed((adjusted % 15) as i32 - 4);
                addr = addr.wrapping_add(adjusted / 15);
                if out.len() < max {
                    out.push((addr, line));
                } else if info.locals {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Why a lenient part stopped early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// The item budget ran out.
    Items,
    /// The memory budget ran out.
    Memory,
    /// The bytes were damaged or over a per-part cap.
    Damaged,
}

impl From<ApkError> for Cut {
    fn from(_: ApkError) -> Cut {
        Cut::Damaged
    }
}

/// Model memory: what may still be kept, and what is.
struct Pool {
    left: u64,
    used: u64,
}

impl Pool {
    fn new(left: u64) -> Pool {
        Pool { left, used: 0 }
    }

    /// Charges `bytes`; false (and nothing charged) when they don't fit.
    fn keep(&mut self, bytes: usize) -> bool {
        let bytes = bytes as u64;
        if bytes > self.left {
            return false;
        }
        self.left -= bytes;
        self.used = self.used.saturating_add(bytes);
        true
    }

    fn limit(&self) -> u64 {
        self.left.saturating_add(self.used)
    }
}

/// Room for `n` more declared entries of `entry` bytes, at most one entry
/// per input byte in all (`done` counts those granted).
fn grant(pool: &mut Pool, done: &mut u64, len: u64, n: usize, entry: usize) {
    let add = (n as u64).min(len.saturating_sub(*done));
    *done += add;
    pool.left = pool.left.saturating_add(add.saturating_mul(entry as u64));
}

/// What one file or container may spend, shared by its logical files.
struct Budget {
    len: u64,
    /// String bytes that may still be scanned.
    scan_left: u64,
    /// Decoded string bytes that may still be kept.
    text_left: u64,
    strings_left: usize,
    items_left: usize,
    /// Proto list bytes that may still be read.
    lists_left: u64,
    /// Strings, string tables and proto lists: room for the text and for
    /// each declared entry, so it doesn't run out.
    ids: Pool,
    /// Class parts.
    parts: Pool,
    /// Declared entries granted room so far: strings, proto lists, class
    /// parts.
    granted: (u64, u64, u64),
    /// Set once a class part didn't fit: no more are read.
    exhausted: bool,
    work: u64,
    shared: Shared,
    /// Class parts whose read kept nothing, by kind and offset, so each is
    /// tried (and charged) once.
    failed: HashMap<(u8, u32), Cut>,
    /// String tables already read, by `(count, offset)`, and whether one of
    /// their strings was cut.
    string_tables: HashMap<TableRef, bool>,
}

impl Budget {
    fn new(len: usize) -> Budget {
        let len = len as u64;
        let room = len.saturating_add(STRING_SLACK);
        Budget {
            len,
            scan_left: room,
            text_left: room,
            strings_left: MAX_CONTAINER_STRINGS,
            // Parts are read once per offset, so distinct data (each item
            // at least a byte) can't reach a cap of the input's size.
            items_left: MAX_DEX_ITEMS.max(len as usize),
            lists_left: room,
            ids: Pool::new(room),
            parts: Pool::new(
                len.saturating_mul(MODEL_PER_BYTE)
                    .saturating_add(MODEL_SLACK),
            ),
            granted: (0, 0, 0),
            exhausted: false,
            work: 0,
            shared: Shared::default(),
            failed: HashMap::new(),
            string_tables: HashMap::new(),
        }
    }

    fn charge(&mut self, n: usize) {
        self.work = self.work.saturating_add(n as u64);
    }

    /// Charges `bytes` of class parts; false (nothing charged, and nothing
    /// more read) when they don't fit.
    fn keep(&mut self, bytes: usize) -> bool {
        let kept = self.parts.keep(bytes);
        self.exhausted |= !kept;
        kept
    }

    /// Charges `bytes` from the string and list pool.
    fn keep_ids(&mut self, bytes: usize) -> Result<(), ApkError> {
        if self.ids.keep(bytes) {
            Ok(())
        } else {
            Err(ApkError::TooLarge(MODEL))
        }
    }

    fn used(&self) -> u64 {
        self.ids.used.saturating_add(self.parts.used)
    }

    fn limit(&self) -> u64 {
        self.ids.limit().saturating_add(self.parts.limit())
    }

    /// One class item (its memory is charged by [`push_kept`]).
    fn take_item(&mut self) -> Result<(), Cut> {
        if self.items_left == 0 {
            return Err(Cut::Items);
        }
        self.items_left -= 1;
        self.charge(1);
        Ok(())
    }
}

/// Pushes `value` onto a list that claims `want` items, charging any room
/// it grows by before it is allocated: the list doubles up to `want`, and
/// what it holds is what was charged.
fn push_kept<T>(out: &mut Vec<T>, value: T, want: usize, budget: &mut Budget) -> Result<(), Cut> {
    if out.len() == out.capacity() {
        let grow = out
            .capacity()
            .max(4)
            .min(want.saturating_sub(out.len()))
            .max(1);
        if !budget.keep(grow.saturating_mul(std::mem::size_of::<T>())) {
            return Err(Cut::Memory);
        }
        out.reserve_exact(grow);
    }
    out.push(value);
    Ok(())
}

fn add_note(notes: &mut Vec<&'static str>, note: &'static str) {
    if !notes.contains(&note) {
        notes.push(note);
    }
}

/// Every logical DEX file in `bytes`: one for `035` to `040`, one per header
/// in a `041` container.
pub fn parse_dex(bytes: Arc<[u8]>) -> Result<Vec<Dex>, ApkError> {
    if bytes.len() > MAX_DEX_BYTES {
        return Err(ApkError::TooLarge("DEX file"));
    }
    let mut budget = Budget::new(bytes.len());
    let mut out = parse_files(&bytes, &mut budget)?;
    let mut shared = std::mem::take(&mut budget.shared);
    shared.lazy = Mutex::new(Lazy {
        strings: HashMap::new(),
        lists: HashMap::new(),
        left: lazy_budget(bytes.len()),
        used: 0,
    });
    let shared = Arc::new(shared);
    for dex in &mut out {
        dex.shared = Arc::clone(&shared);
    }
    Ok(out)
}

fn parse_files(bytes: &Arc<[u8]>, budget: &mut Budget) -> Result<Vec<Dex>, ApkError> {
    let all: &[u8] = bytes;
    let mut header = read_header(all, 0)?;
    if header.version < CONTAINER_VERSION {
        if header.file_size < HEADER_SIZE || header.file_size > all.len() {
            return Err(malformed(HEADER, 0x20));
        }
        let limit = header.file_size;
        let mut dex = Dex::parse_one(bytes, &header, 0, limit, budget)?;
        if limit < all.len() {
            add_note(&mut dex.notes, NOTE_TRAILING_BYTES);
        }
        return Ok(vec![dex]);
    }
    // The first header's container size holds for every file.
    let container = header.container_size;
    if container > all.len() {
        return Err(malformed(HEADER, 0x70));
    }
    let mut out: Vec<Dex> = Vec::new();
    let mut base = 0usize;
    loop {
        if header.header_offset != base {
            return Err(malformed(HEADER, base.saturating_add(0x74)));
        }
        let end = base
            .checked_add(header.file_size)
            .filter(|end| header.file_size >= HEADER_SIZE_V41 && *end <= container)
            .ok_or(malformed(HEADER, base.saturating_add(0x20)))?;
        let mut dex = Dex::parse_one(bytes, &header, base, container, budget)?;
        if header.container_size != container {
            add_note(&mut dex.notes, NOTE_CONTAINER_MISMATCH);
        }
        if base == 0 && container < all.len() {
            add_note(&mut dex.notes, NOTE_TRAILING_BYTES);
        }
        out.push(dex);
        if end == container {
            return Ok(out);
        }
        if out.len() >= MAX_DEX_FILES {
            return Err(ApkError::TooLarge("DEX files in one container"));
        }
        // `file_size` is at least a header, so `base` always moves on.
        base = end;
        header = read_header(all, base)?;
        if header.version != CONTAINER_VERSION {
            return Err(malformed(HEADER, base.saturating_add(4)));
        }
    }
}

fn malformed(part: &'static str, offset: usize) -> ApkError {
    ApkError::Malformed {
        part,
        offset: offset as u64,
    }
}

/// A table's `(size, offset)` from the header.
type TableRef = (u32, u32);

struct Header {
    version: u16,
    file_size: usize,
    strings: TableRef,
    types: TableRef,
    protos: TableRef,
    fields: TableRef,
    methods: TableRef,
    classes: TableRef,
    /// Where the map list is (0 for none); read only on request.
    map_off: u32,
    /// `041` only.
    container_size: usize,
    /// `041` only.
    header_offset: usize,
}

/// The version of the DEX magic at `at`.
fn magic_version(all: &[u8], at: usize) -> Result<u16, ApkError> {
    let magic = at
        .checked_add(8)
        .and_then(|end| all.get(at..end))
        .ok_or(malformed(HEADER, at))?;
    let &[b'd', b'e', b'x', b'\n', a, b, c, 0] = magic else {
        return Err(malformed(HEADER, at));
    };
    if ![a, b, c].iter().all(u8::is_ascii_digit) {
        return Err(malformed(HEADER, at.saturating_add(4)));
    }
    let version = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
    if !VERSIONS.contains(&version) {
        return Err(ApkError::Unsupported(UNSUPPORTED_VERSION));
    }
    Ok(version)
}

fn read_header(all: &[u8], base: usize) -> Result<Header, ApkError> {
    let version = magic_version(all, base)?;
    let at = |off: usize| base.saturating_add(off);
    let mut r = Reader::new(all, HEADER).at(at(0x20))?;
    let file_size = r.u32()? as usize;
    let header_size = r.u32()? as usize;
    if r.u32()? != ENDIAN_CONSTANT {
        return Err(malformed(HEADER, at(0x28)));
    }
    let expected = if version >= CONTAINER_VERSION {
        HEADER_SIZE_V41
    } else {
        HEADER_SIZE
    };
    if header_size != expected {
        return Err(malformed(HEADER, at(0x24)));
    }
    let _link_size = r.u32()?;
    let _link_off = r.u32()?;
    let map_off = r.u32()?;
    let mut table = || -> Result<TableRef, ApkError> { Ok((r.u32()?, r.u32()?)) };
    let strings = table()?;
    let types = table()?;
    let protos = table()?;
    let fields = table()?;
    let methods = table()?;
    let classes = table()?;
    let _data = table()?;
    let (container_size, header_offset) = if version >= CONTAINER_VERSION {
        (r.u32()? as usize, r.u32()? as usize)
    } else {
        (0, 0)
    };
    Ok(Header {
        version,
        file_size,
        map_off,
        strings,
        types,
        protos,
        fields,
        methods,
        classes,
        container_size,
        header_offset,
    })
}

/// Checks a table's size against its cap, then that its entries lie in
/// `ids` (this file's own bytes); returns a reader at its first entry and
/// its size.
fn table<'a>(
    data: &'a [u8],
    ids: &Range<usize>,
    (count, off): TableRef,
    entry: usize,
    cap: usize,
    part: &'static str,
) -> Result<(Reader<'a>, usize), ApkError> {
    let count = count as usize;
    if count > cap {
        return Err(ApkError::TooLarge(part));
    }
    let r = Reader::new(data, part);
    if count == 0 {
        return Ok((r, 0));
    }
    let r = r.at(off as usize)?;
    let end = count
        .checked_mul(entry)
        .and_then(|len| (off as usize).checked_add(len));
    if (off as usize) < ids.start || end.is_none_or(|end| end > ids.end) {
        return Err(r.err(off as usize));
    }
    Ok((r, count))
}

/// An index into a table of `len` entries, or `Malformed` at `at`.
fn index(i: u32, len: usize, part: &'static str, at: usize) -> Result<u32, ApkError> {
    if (i as usize) < len {
        Ok(i)
    } else {
        Err(malformed(part, at))
    }
}

impl Dex {
    fn parse_one(
        bytes: &Arc<[u8]>,
        header: &Header,
        base: usize,
        limit: usize,
        budget: &mut Budget,
    ) -> Result<Dex, ApkError> {
        let data = bytes.get(..limit).ok_or(malformed(HEADER, base))?;
        // ART's window for id tables: from this file's header to the end of
        // the file (035 to 040) or container (041).
        let ids = &(base..limit);
        // Every size against its cap before any table is read.
        for (t, cap, part) in [
            (header.strings, MAX_DEX_STRINGS, STRINGS),
            (header.types, MAX_DEX_TYPES, TYPES),
            (header.protos, MAX_DEX_PROTOS, PROTOS),
            (header.fields, MAX_DEX_FIELDS, FIELDS),
            (header.methods, MAX_DEX_METHODS, METHODS),
            (header.classes, MAX_CLASS_DEFS, CLASSES),
        ] {
            if t.0 as usize > cap {
                return Err(ApkError::TooLarge(part));
            }
        }
        let mut notes = Vec::new();
        let strings = read_strings(data, ids, header.strings, budget, &mut notes)?;
        let types = check_types(data, ids, header.types, strings, budget)?;
        let protos = check_protos(data, ids, header, strings, types, budget, &mut notes)?;
        for (t, cap, part, middle) in [
            (header.fields, MAX_DEX_FIELDS, FIELDS, types),
            (header.methods, MAX_DEX_METHODS, METHODS, protos),
        ] {
            let (mut r, n) = table(data, ids, t, 8, cap, part)?;
            for _ in 0..n {
                let at = r.pos();
                index(u32::from(r.u16()?), types, part, at)?;
                index(u32::from(r.u16()?), middle, part, at)?;
                index(r.u32()?, strings, part, at)?;
            }
            budget.charge(n);
        }
        read_classes(
            data,
            ids,
            header.classes,
            types,
            strings,
            budget,
            &mut notes,
        )?;
        Ok(Dex {
            bytes: Arc::clone(bytes),
            limit,
            header_offset: base,
            version: header.version,
            tables: Tables {
                strings: header.strings,
                types: header.types,
                protos: header.protos,
                fields: header.fields,
                methods: header.methods,
                classes: header.classes,
            },
            map_off: header.map_off,
            shared: Arc::default(),
            notes,
            work: budget.work,
            model: budget.used(),
            model_limit: budget.limit(),
        })
    }
}

/// Checks the string table and decodes its strings into the container's
/// memo; returns its size. A table already read (same size and offset) is
/// not read again.
fn read_strings(
    data: &[u8],
    ids: &Range<usize>,
    t: TableRef,
    budget: &mut Budget,
    notes: &mut Vec<&'static str>,
) -> Result<usize, ApkError> {
    let (mut r, n) = table(data, ids, t, 4, MAX_DEX_STRINGS, STRINGS)?;
    budget.charge(1);
    if let Some(&cut) = budget.string_tables.get(&t) {
        if cut {
            add_note(notes, NOTE_STRING_CUT);
        }
        return Ok(n);
    }
    if n > budget.strings_left {
        // Past the container's limit on string ids: the table lies in its
        // window; its strings are read when shown.
        add_note(notes, NOTE_STRINGS_UNCHECKED);
        return Ok(n);
    }
    budget.strings_left -= n;
    let len = budget.len;
    grant(
        &mut budget.ids,
        &mut budget.granted.0,
        len,
        n,
        STRING_OVERHEAD,
    );
    let mut cut = false;
    for _ in 0..n {
        let at = r.pos();
        let off = r.u32()?;
        budget.charge(1);
        if budget.shared.strings.contains_key(&off) {
            continue;
        }
        let tail = data
            .get(off as usize..)
            .filter(|tail| !tail.is_empty())
            .ok_or(malformed(STRINGS, at))?;
        let mut sr = Reader::new(tail, STRINGS);
        // The UTF-16 length; the text is read up to its 0 byte instead.
        sr.uleb128().map_err(|_| malformed(STRINGS, off as usize))?;
        let decoded = decode_mutf8(tail.get(sr.pos()..).unwrap_or_default(), MAX_STRING_CHARS);
        let scanned = (sr.pos() as u64).saturating_add(decoded.scanned as u64);
        budget.charge(scanned as usize);
        budget.scan_left = budget
            .scan_left
            .checked_sub(scanned)
            .ok_or(ApkError::TooLarge("DEX string text"))?;
        budget.text_left = budget
            .text_left
            .checked_sub(decoded.text.len() as u64)
            .ok_or(ApkError::TooLarge("DEX string text"))?;
        cut |= decoded.cut;
        budget.keep_ids(decoded.text.len().saturating_add(STRING_OVERHEAD))?;
        budget.shared.strings.insert(off, Arc::from(decoded.text));
    }
    if cut {
        add_note(notes, NOTE_STRING_CUT);
    }
    budget.ids.left = budget.ids.left.saturating_add(TABLE_MEMO_ENTRY as u64);
    budget.keep_ids(TABLE_MEMO_ENTRY)?;
    budget.string_tables.insert(t, cut);
    Ok(n)
}

/// Checks the type table; returns its size.
fn check_types(
    data: &[u8],
    ids: &Range<usize>,
    t: TableRef,
    strings: usize,
    budget: &mut Budget,
) -> Result<usize, ApkError> {
    let (mut r, n) = table(data, ids, t, 4, MAX_DEX_TYPES, TYPES)?;
    for _ in 0..n {
        let at = r.pos();
        index(r.u32()?, strings, TYPES, at)?;
    }
    budget.charge(n);
    Ok(n)
}

/// Checks the proto table, reading each parameter list once per container;
/// returns its size.
fn check_protos(
    data: &[u8],
    ids: &Range<usize>,
    header: &Header,
    strings: usize,
    types: usize,
    budget: &mut Budget,
    notes: &mut Vec<&'static str>,
) -> Result<usize, ApkError> {
    let (mut r, n) = table(data, ids, header.protos, 12, MAX_DEX_PROTOS, PROTOS)?;
    let len = budget.len;
    grant(
        &mut budget.ids,
        &mut budget.granted.1,
        len,
        n,
        LIST_MEMO_ENTRY,
    );
    for _ in 0..n {
        let at = r.pos();
        index(r.u32()?, strings, PROTOS, at)?;
        index(r.u32()?, types, PROTOS, at)?;
        let params_off = r.u32()? as usize;
        if params_off == 0 {
            continue;
        }
        let read = match budget.shared.lists.get(&params_off) {
            Some(seen) => seen.read.clone(),
            None => {
                let info = read_type_list(data, params_off, budget)?;
                budget.keep_ids(LIST_MEMO_ENTRY)?;
                let read = info.read.clone();
                budget.shared.lists.insert(params_off, info);
                read
            }
        };
        match read {
            Some((range, highest)) => {
                if highest.is_some_and(|t| usize::from(t) >= types) {
                    return Err(malformed(PROTOS, range.start));
                }
            }
            None => add_note(notes, NOTE_PROTO_UNREADABLE),
        }
    }
    budget.charge(n);
    Ok(n)
}

/// A proto's parameter type list at `off`: its entries' byte range and the
/// highest type index in it (checked against each file's type table by the
/// caller), so a list shared by many protos, or files, is read once. A list
/// must lie in the bytes, as ART checks; one longer than
/// `MAX_PROTO_PARAMS`, or past the list budget, is left unread.
fn read_type_list(data: &[u8], off: usize, budget: &mut Budget) -> Result<ListInfo, ApkError> {
    let mut r = Reader::new(data, PROTOS).at(off)?;
    let size = r.u32()? as usize;
    let start = r.pos();
    let len = size.checked_mul(2).ok_or(r.err(off))?;
    if len > r.remaining() {
        return Err(r.err(off));
    }
    if size > MAX_PROTO_PARAMS || len as u64 > budget.lists_left {
        return Ok(ListInfo { read: None });
    }
    budget.lists_left -= len as u64;
    budget.charge(size);
    let list = r.slice(len)?;
    let highest = list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .max();
    Ok(ListInfo {
        read: Some((start..r.pos(), highest)),
    })
}

/// Checks the class table and reads each class's parts, once per container
/// each (see [`read_part`]).
fn read_classes(
    data: &[u8],
    ids: &Range<usize>,
    t: TableRef,
    types: usize,
    strings: usize,
    budget: &mut Budget,
    notes: &mut Vec<&'static str>,
) -> Result<(), ApkError> {
    let (mut r, n) = table(data, ids, t, 32, MAX_CLASS_DEFS, CLASSES)?;
    let len = budget.len;
    grant(
        &mut budget.parts,
        &mut budget.granted.2,
        len,
        n.saturating_mul(3),
        PART_ENTRY,
    );
    for _ in 0..n {
        let at = r.pos();
        index(r.u32()?, types, CLASSES, at)?;
        let _access = r.u32()?;
        let superclass = r.u32()?;
        if superclass != NO_INDEX {
            index(superclass, types, CLASSES, at)?;
        }
        let interfaces_off = r.u32()?;
        let source_file = r.u32()?;
        if source_file != NO_INDEX {
            index(source_file, strings, CLASSES, at)?;
        }
        let _annotations_off = r.u32()?;
        let class_data_off = r.u32()?;
        let static_values_off = r.u32()?;
        budget.charge(1);
        if interfaces_off != 0 {
            let cut = read_part(budget, interfaces_memo, 0, data, interfaces_off, |b| {
                read_interfaces(data, interfaces_off, b)
            });
            note_cut(notes, cut, NOTE_CLASS_DATA_DAMAGED);
        }
        if class_data_off != 0 {
            let cut = read_part(budget, class_data_memo, 1, data, class_data_off, |b| {
                if b.items_left == 0 {
                    return Err(Cut::Items);
                }
                if !b.keep(std::mem::size_of::<ClassData>()) {
                    return Err(Cut::Memory);
                }
                let mut cd = ClassData::default();
                let cut = read_class_data(data, class_data_off, &mut cd, b).err();
                Ok(Part {
                    value: Arc::new(cd),
                    cut,
                })
            });
            note_cut(notes, cut, NOTE_CLASS_DATA_DAMAGED);
        }
        if static_values_off != 0 {
            let cut = read_part(
                budget,
                static_values_memo,
                2,
                data,
                static_values_off,
                // Checked once, not kept: they are decoded on request.
                |b| {
                    Ok(Part {
                        value: (),
                        cut: read_static_values(data, static_values_off, b, false).err(),
                    })
                },
            );
            note_cut(notes, cut, NOTE_STATIC_VALUES);
        }
    }
    Ok(())
}

/// Adds the note for a part cut by `cut`, if it was.
fn note_cut(notes: &mut Vec<&'static str>, cut: Option<Cut>, damaged: &'static str) {
    if let Some(why) = cut {
        add_note(
            notes,
            match why {
                Cut::Items => NOTE_ITEM_CAP,
                Cut::Memory => NOTE_MEMORY_CAP,
                Cut::Damaged => damaged,
            },
        );
    }
}

/// The class part at `off`, read once per container: a part already read
/// is shared and answers its cut again; past the memory budget nothing more
/// is read. `read` answers `Err` when it kept nothing: that is memoized too
/// (by kind and offset), and classes pointing there are incomplete. An
/// offset past the bytes is refused before anything is charged.
fn read_part<T>(
    budget: &mut Budget,
    memo: fn(&mut Shared) -> &mut HashMap<u32, Part<T>>,
    kind: u8,
    data: &[u8],
    off: u32,
    read: impl FnOnce(&mut Budget) -> Result<Part<T>, Cut>,
) -> Option<Cut> {
    if let Some(part) = memo(&mut budget.shared).get(&off) {
        return part.cut;
    }
    let key = (kind, off);
    if let Some(&why) = budget.failed.get(&key) {
        return Some(why);
    }
    if off as usize >= data.len() {
        return Some(Cut::Damaged);
    }
    if budget.exhausted || !budget.keep(PART_ENTRY) {
        return Some(Cut::Memory);
    }
    match read(budget) {
        Ok(part) => {
            let cut = part.cut;
            memo(&mut budget.shared).insert(off, part);
            cut
        }
        // Its memo entry is smaller than the `PART_ENTRY` just charged.
        Err(why) => {
            budget.failed.insert(key, why);
            Some(why)
        }
    }
}

fn read_interfaces(data: &[u8], off: u32, budget: &mut Budget) -> Result<Part<Arc<[u32]>>, Cut> {
    let mut r = Reader::new(data, CLASS_DATA).at(off as usize)?;
    let n = r.u32()? as usize;
    if n > r.remaining() / 2 {
        return Err(Cut::Damaged);
    }
    let mut out = Vec::new();
    let cut = fill_interfaces(&mut r, n, &mut out, budget).err();
    Ok(Part {
        value: Arc::from(out),
        cut,
    })
}

fn fill_interfaces(
    r: &mut Reader<'_>,
    n: usize,
    out: &mut Vec<u32>,
    budget: &mut Budget,
) -> Result<(), Cut> {
    for _ in 0..n {
        budget.take_item()?;
        let ty = u32::from(r.u16()?);
        push_kept(out, ty, n, budget)?;
    }
    Ok(())
}

fn read_class_data(
    data: &[u8],
    off: u32,
    cd: &mut ClassData,
    budget: &mut Budget,
) -> Result<(), Cut> {
    let mut r = Reader::new(data, CLASS_DATA).at(off as usize)?;
    let static_fields = r.uleb128()?;
    let instance_fields = r.uleb128()?;
    let direct_methods = r.uleb128()?;
    let virtual_methods = r.uleb128()?;
    read_fields(&mut r, static_fields, &mut cd.static_fields, budget)?;
    read_fields(&mut r, instance_fields, &mut cd.instance_fields, budget)?;
    read_methods(&mut r, direct_methods, &mut cd.direct_methods, budget)?;
    read_methods(&mut r, virtual_methods, &mut cd.virtual_methods, budget)
}

/// The next id of a list whose ids are written as differences from the
/// one before (the first in full).
fn next_id(k: usize, prev: u32, diff: u32) -> Result<u32, Cut> {
    if k == 0 {
        Ok(diff)
    } else {
        prev.checked_add(diff).ok_or(Cut::Damaged)
    }
}

fn read_fields(
    r: &mut Reader<'_>,
    n: u32,
    out: &mut Vec<EncodedField>,
    budget: &mut Budget,
) -> Result<(), Cut> {
    let n = n as usize;
    // Each encoded field takes at least two bytes.
    if n > r.remaining() / 2 {
        return Err(Cut::Damaged);
    }
    let mut field = 0;
    for k in 0..n {
        budget.take_item()?;
        field = next_id(k, field, r.uleb128()?)?;
        let access = r.uleb128()?;
        push_kept(out, EncodedField { field, access }, n, budget)?;
    }
    Ok(())
}

fn read_methods(
    r: &mut Reader<'_>,
    n: u32,
    out: &mut Vec<EncodedMethod>,
    budget: &mut Budget,
) -> Result<(), Cut> {
    let n = n as usize;
    // Each encoded method takes at least three bytes.
    if n > r.remaining() / 3 {
        return Err(Cut::Damaged);
    }
    let mut method = 0;
    for k in 0..n {
        budget.take_item()?;
        method = next_id(k, method, r.uleb128()?)?;
        let access = r.uleb128()?;
        let code_off = r.uleb128()?;
        let item = EncodedMethod {
            method,
            access,
            code_off,
        };
        push_kept(out, item, n, budget)?;
    }
    Ok(())
}

/// One open encoded array or annotation while decoding: the values kept
/// (`None` inside an annotation, whose values are skipped), how many are
/// left, and whether each is preceded by an element name.
struct Frame {
    items: Option<Vec<EncodedValue>>,
    /// How many values the array claims.
    want: usize,
    left: u32,
    annotation: bool,
}

/// The `encoded_array_item` at `off`, decoded with an explicit stack: at
/// most `MAX_VALUE_DEPTH` levels and `MAX_ENCODED_VALUES` values, each value
/// (kept or skipped) charged as a class item. Without `keep` it is only
/// checked (and answers an empty list).
fn read_static_values(
    data: &[u8],
    off: u32,
    budget: &mut Budget,
    keep: bool,
) -> Result<Vec<EncodedValue>, Cut> {
    let mut r = Reader::new(data, CLASS_DATA).at(off as usize)?;
    let n = r.uleb128()?;
    // Each value takes at least one byte.
    if n as usize > r.remaining() {
        return Err(Cut::Damaged);
    }
    let mut stack = vec![Frame {
        items: keep.then(Vec::new),
        want: n as usize,
        left: n,
        annotation: false,
    }];
    let mut seen = 0usize;
    loop {
        let Some(top) = stack.last_mut() else {
            return Err(Cut::Damaged);
        };
        if top.left == 0 {
            let done = stack.pop().and_then(|f| f.items);
            match (done, stack.last_mut()) {
                (Some(items), None) => return Ok(items),
                (Some(items), Some(parent)) => {
                    if let Some(kept) = parent.items.as_mut() {
                        push_kept(kept, EncodedValue::Array(items), parent.want, budget)?;
                    }
                }
                (None, None) => return Ok(Vec::new()),
                (None, Some(_)) => {}
            }
            continue;
        }
        top.left -= 1;
        let keep = top.items.is_some();
        if top.annotation {
            r.uleb128()?;
        }
        seen += 1;
        if seen > MAX_ENCODED_VALUES {
            return Err(Cut::Damaged);
        }
        budget.take_item()?;
        let head = r.u8()?;
        let arg = usize::from(head >> 5);
        let value = match head & 0x1f {
            0x00 if arg == 0 => EncodedValue::Byte(r.u8()? as i8),
            0x02 => EncodedValue::Short(signed(&mut r, arg, 2)? as i16),
            0x03 => EncodedValue::Char(unsigned(&mut r, arg, 2)? as u16),
            0x04 => EncodedValue::Int(signed(&mut r, arg, 4)? as i32),
            0x06 => EncodedValue::Long(signed(&mut r, arg, 8)?),
            0x10 => EncodedValue::Float(f32::from_bits(right(&mut r, arg, 4)? as u32)),
            0x11 => EncodedValue::Double(f64::from_bits(right(&mut r, arg, 8)?)),
            0x15 => EncodedValue::MethodType(unsigned(&mut r, arg, 4)? as u32),
            0x16 => EncodedValue::MethodHandle(unsigned(&mut r, arg, 4)? as u32),
            0x17 => EncodedValue::String(unsigned(&mut r, arg, 4)? as u32),
            0x18 => EncodedValue::Type(unsigned(&mut r, arg, 4)? as u32),
            0x19 => EncodedValue::Field(unsigned(&mut r, arg, 4)? as u32),
            0x1a => EncodedValue::Method(unsigned(&mut r, arg, 4)? as u32),
            0x1b => EncodedValue::Enum(unsigned(&mut r, arg, 4)? as u32),
            kind @ (0x1c | 0x1d) if arg == 0 => {
                if stack.len() >= MAX_VALUE_DEPTH {
                    return Err(Cut::Damaged);
                }
                let annotation = kind == 0x1d;
                if annotation {
                    let _type = r.uleb128()?;
                }
                let n = r.uleb128()?;
                // An array value takes at least a byte, an annotation
                // element at least two.
                let min = if annotation { 2 } else { 1 };
                if n as usize > r.remaining() / min {
                    return Err(Cut::Damaged);
                }
                if let Some(Frame {
                    items: Some(kept),
                    want,
                    ..
                }) = stack.last_mut()
                    && annotation
                {
                    push_kept(kept, EncodedValue::Annotation, *want, budget)?;
                }
                let items = (keep && !annotation).then(Vec::new);
                stack.push(Frame {
                    items,
                    want: n as usize,
                    left: n,
                    annotation,
                });
                continue;
            }
            0x1e if arg == 0 => EncodedValue::Null,
            0x1f if arg <= 1 => EncodedValue::Boolean(arg == 1),
            _ => return Err(Cut::Damaged),
        };
        if let Some(Frame {
            items: Some(kept),
            want,
            ..
        }) = stack.last_mut()
        {
            push_kept(kept, value, *want, budget)?;
        }
    }
}

/// `arg + 1` little-endian bytes, at most `width`.
fn value_bytes(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<(u64, usize), Cut> {
    let len = arg + 1;
    if len > width {
        return Err(Cut::Damaged);
    }
    let mut v = 0u64;
    for (i, b) in r.slice(len)?.iter().enumerate() {
        v |= u64::from(*b) << (8 * i);
    }
    Ok((v, len))
}

/// A sign-extended value.
fn signed(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<i64, Cut> {
    let (v, len) = value_bytes(r, arg, width)?;
    let shift = 64 - 8 * len as u32;
    Ok(((v << shift) as i64) >> shift)
}

/// A zero-extended value.
fn unsigned(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<u64, Cut> {
    Ok(value_bytes(r, arg, width)?.0)
}

/// A value zero-extended to the right (floats keep their high bytes).
fn right(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<u64, Cut> {
    let (v, len) = value_bytes(r, arg, width)?;
    Ok(v << (8 * (width - len)))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use crate::bytes::Reader;
    use crate::dex::mutf8::decode_mutf8;
    use crate::dex::testdex::{
        ClassSpec, CodeSpec, DexSpec, HandlerSpec, MethodSpec, ProtoSpec, TrySpec, container, sleb,
        uleb,
    };
    use crate::dex::{
        MAX_CATCH_HANDLERS, MAX_DEBUG_LINES, MAX_DEX_FILES, MAX_DEX_STRINGS, MAX_DEX_TYPES,
        MAX_VALUE_DEPTH, java_class_name, java_type,
    };
    use crate::{ApkError, MAX_STRING_CHARS};

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// `run`'s debug info: line 10 at 0, line 11 at 1.
    fn run_debug() -> Vec<u8> {
        let mut d = uleb(10); // line_start
        d.extend(uleb(1)); // parameters_size
        d.extend(uleb(10)); // name: string 9 ("count"), uleb128p1
        d.push(0x0e); // special: addr +0, line +0
        d.push(0x1e); // special: addr +1, line +1
        d.push(0x00); // DBG_END_SEQUENCE
        d
    }

    /// class Foo extends Object implements Runnable, in Foo.java, with a
    /// static int `count` = 7, `<init>()V` and `run(I)V` (a try with a
    /// typed catch and a catch-all, and debug lines).
    fn sample_spec() -> DexSpec {
        DexSpec {
            strings: strings(&[
                "<init>",
                "Foo.java",
                "I",
                "LFoo;",
                "Ljava/lang/Exception;",
                "Ljava/lang/Object;",
                "Ljava/lang/Runnable;",
                "V",
                "VI",
                "count",
                "hello",
                "run",
            ]),
            types: vec![2, 3, 4, 5, 6, 7],
            protos: vec![
                ProtoSpec {
                    shorty: 7,
                    ret: 5,
                    params: vec![],
                },
                ProtoSpec {
                    shorty: 8,
                    ret: 5,
                    params: vec![0],
                },
            ],
            fields: vec![(1, 0, 9)],
            methods: vec![(1, 0, 0), (1, 1, 11), (3, 0, 0)],
            classes: vec![ClassSpec {
                class: 1,
                access: 1,
                superclass: 3,
                interfaces: vec![4],
                source_file: 1,
                static_fields: vec![(0, 9)],
                direct_methods: vec![MethodSpec {
                    method: 0,
                    access: 0x1_0001,
                    code: Some(CodeSpec {
                        registers: 1,
                        ins: 1,
                        outs: 1,
                        insns: vec![0x1070, 0x0002, 0x0000, 0x000e],
                        ..CodeSpec::default()
                    }),
                }],
                virtual_methods: vec![MethodSpec {
                    method: 1,
                    access: 1,
                    code: Some(CodeSpec {
                        registers: 3,
                        ins: 2,
                        outs: 0,
                        insns: vec![0x0000, 0x0000, 0x000e],
                        tries: vec![TrySpec {
                            start: 0,
                            count: 2,
                            handler: 0,
                        }],
                        handlers: vec![HandlerSpec {
                            catches: vec![(2, 2)],
                            catch_all: Some(2),
                        }],
                        debug: Some(run_debug()),
                        ..CodeSpec::default()
                    }),
                }],
                // [Int(7)]
                static_values: Some(vec![0x01, 0x04, 0x07]),
                ..ClassSpec::default()
            }],
            ..DexSpec::default()
        }
    }

    fn parse(bytes: Vec<u8>) -> Result<Vec<Dex>, ApkError> {
        parse_dex(Arc::from(bytes))
    }

    fn one(bytes: Vec<u8>) -> Dex {
        let mut all = parse(bytes).unwrap();
        assert_eq!(all.len(), 1);
        all.pop().unwrap()
    }

    fn put32(v: &mut [u8], at: usize, x: u32) {
        v[at..at + 4].copy_from_slice(&x.to_le_bytes());
    }

    fn get32(v: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(v[at..at + 4].try_into().unwrap())
    }

    fn s(text: &str) -> Arc<str> {
        Arc::from(text)
    }

    /// The code offset of the sample's `run`.
    fn run_off(d: &Dex) -> u32 {
        d.class_defs()[0].data.as_ref().unwrap().virtual_methods[0].code_off
    }

    /// A class `Lc<i>;` per index, each with an empty class body.
    fn many_classes(n: usize) -> DexSpec {
        let mut spec = DexSpec::default();
        for i in 0..n {
            spec.strings.push(format!("Lc{i:06};"));
            spec.types.push(i as u32);
            spec.classes.push(ClassSpec {
                class: i as u32,
                ..ClassSpec::default()
            });
        }
        spec
    }

    #[test]
    fn parses_tables_classes_and_code_items() {
        let bytes = sample_spec().write();
        let d = one(bytes.clone());
        assert_eq!(d.version(), 35);
        assert_eq!(d.header_offset(), 0);
        assert!(d.complete(), "{:?}", d.notes());
        assert!(d.notes().is_empty());
        assert_eq!(d.string_count(), 12);
        assert_eq!(d.type_count(), 6);
        assert_eq!(d.proto_count(), 2);
        assert_eq!(d.field_count(), 1);
        assert_eq!(d.method_count(), 3);
        assert_eq!(d.string(3), Some(s("LFoo;")));
        assert_eq!(d.string(12), None);
        assert_eq!(d.string(u32::MAX), None);
        assert_eq!(d.type_descriptor(1), Some(s("LFoo;")));
        assert_eq!(d.type_descriptor(6), None);
        let run_proto = ProtoRef {
            shorty: s("VI"),
            ret: s("V"),
            params: vec![s("I")].into(),
            params_off: d.proto(1).unwrap().params_off,
        };
        assert_ne!(run_proto.params_off, 0);
        assert_eq!(d.proto(1), Some(run_proto.clone()));
        assert_eq!(d.proto(2), None);
        assert_eq!(
            d.field(0),
            Some(FieldRef {
                class: s("LFoo;"),
                name: s("count"),
                ty: s("I"),
            })
        );
        assert_eq!(d.field(1), None);
        assert_eq!(
            d.method(1),
            Some(MethodRef {
                class: s("LFoo;"),
                name: s("run"),
                proto: Some(run_proto),
            })
        );
        assert_eq!(d.method(3), None);
        // Strings are shared, not copied, between lookups.
        assert!(Arc::ptr_eq(
            &d.type_descriptor(1).unwrap(),
            &d.method(0).unwrap().class
        ));

        let defs = d.class_defs();
        let [c] = defs.as_slice() else {
            panic!("one class")
        };
        assert_eq!(c.class, 1);
        assert_eq!(c.access, 1);
        assert_eq!(c.superclass, Some(3));
        assert_eq!(*c.interfaces, [4]);
        assert_eq!(c.source_file, Some(1));
        assert_eq!(d.static_values(c), [EncodedValue::Int(7)]);
        assert!(c.complete);
        let data = c.data.as_ref().unwrap();
        assert_eq!(
            data.static_fields,
            vec![EncodedField {
                field: 0,
                access: 9
            }]
        );
        assert!(data.instance_fields.is_empty());
        assert_eq!(data.direct_methods.len(), 1);
        assert_eq!(data.direct_methods[0].method, 0);
        assert_eq!(data.direct_methods[0].access, 0x1_0001);
        assert_eq!(data.virtual_methods[0].method, 1);

        let init = d.code_item(data.direct_methods[0].code_off).unwrap();
        assert_eq!((init.registers, init.ins, init.outs), (1, 1, 1));
        assert_eq!(init.insns.len(), 8);
        assert_eq!(
            &bytes[init.insns.clone()],
            &[0x70, 0x10, 0x02, 0x00, 0x00, 0x00, 0x0e, 0x00]
        );
        assert!(init.tries.is_empty() && init.handlers.is_empty());
        assert_eq!(init.debug_off, 0);
        assert!(d.debug_lines(init.debug_off, 100).is_empty());

        let code = d.code_item(run_off(&d)).unwrap();
        assert_eq!((code.registers, code.ins, code.outs), (3, 2, 0));
        assert_eq!(code.insns.len(), 6);
        assert_eq!(
            code.tries,
            vec![TryItem {
                start_addr: 0,
                insn_count: 2,
                handler: 0
            }]
        );
        assert_eq!(
            code.handlers,
            vec![CatchHandler {
                catches: vec![(2, 2)],
                catch_all: Some(2)
            }]
        );
        assert_ne!(code.debug_off, 0);
        assert_eq!(d.debug_lines(code.debug_off, 100), vec![(0, 10), (1, 11)]);
        assert_eq!(d.debug_lines(code.debug_off, 1), vec![(0, 10)]);
    }

    #[test]
    fn versions_035_to_040_accepted() {
        for v in 35..=40 {
            let mut spec = sample_spec();
            spec.version = v;
            let d = one(spec.write());
            assert_eq!(d.version(), v);
            assert_eq!(d.class_defs().len(), 1);
        }
        for v in [34u16, 42, 99] {
            let mut bytes = sample_spec().write();
            bytes[4..7].copy_from_slice(format!("{v:03}").as_bytes());
            assert!(matches!(parse(bytes), Err(ApkError::Unsupported(_))), "{v}");
        }
        // Not a DEX at all.
        assert!(matches!(
            parse(b"PK\x03\x04 not a dex file at all, just text...".to_vec()),
            Err(ApkError::Malformed { .. })
        ));
        assert!(matches!(parse(Vec::new()), Err(ApkError::Malformed { .. })));
    }

    #[test]
    fn container_041_yields_each_dex() {
        let first = sample_spec();
        let mut second = sample_spec();
        second.strings[3] = "LBar;".into();
        let bytes = container(&[first, second]);
        let all = parse(bytes.clone()).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].version(), 41);
        assert_eq!(all[0].header_offset(), 0);
        let second_at = get32(&bytes, 0x20) as usize;
        assert_eq!(all[1].header_offset(), second_at);
        assert_eq!(all[0].type_descriptor(1), Some(s("LFoo;")));
        assert_eq!(all[1].type_descriptor(1), Some(s("LBar;")));
        // Offsets are from the container's start, so the second file's code
        // items are read where they are.
        for d in &all {
            let run = d.code_item(run_off(d)).unwrap();
            assert_eq!(run.insns.len(), 6);
            assert_eq!(d.debug_lines(run.debug_off, 10), vec![(0, 10), (1, 11)]);
        }
        // A single 041 file is a container of one.
        let alone = parse(container(&[sample_spec()])).unwrap();
        assert_eq!(alone.len(), 1);
    }

    #[test]
    fn container_header_loop_stops() {
        let pair = container(&[sample_spec(), sample_spec()]);
        let second_at = get32(&pair, 0x20) as usize;

        // The second header says it starts at the first: refused, not looped.
        let mut v = pair.clone();
        put32(&mut v, second_at + 0x74, 0);
        assert!(matches!(parse(v), Err(ApkError::Malformed { .. })));

        // A file size of 0 (or less than a header) would never move on.
        for size in [0u32, 0x77] {
            let mut v = pair.clone();
            put32(&mut v, 0x20, size);
            assert!(
                matches!(parse(v), Err(ApkError::Malformed { .. })),
                "{size}"
            );
        }

        // A file size that runs past the container.
        let mut v = pair.clone();
        put32(&mut v, second_at + 0x20, pair.len() as u32);
        assert!(matches!(parse(v), Err(ApkError::Malformed { .. })));

        // A container size larger than the bytes.
        let mut v = pair.clone();
        put32(&mut v, 0x70, pair.len() as u32 + 4);
        assert!(matches!(parse(v), Err(ApkError::Malformed { .. })));

        // At most MAX_DEX_FILES files; one more is refused.
        let tiny = DexSpec::default();
        let max = container(&vec![tiny.clone(); MAX_DEX_FILES]);
        assert_eq!(parse(max).unwrap().len(), MAX_DEX_FILES);
        let over = container(&vec![tiny; MAX_DEX_FILES + 1]);
        assert!(matches!(parse(over), Err(ApkError::TooLarge(_))));
    }

    #[test]
    fn wrong_endian_tag_is_malformed() {
        for tag in [0x7856_3412u32, 0, 0xFFFF_FFFF] {
            let mut v = sample_spec().write();
            put32(&mut v, 0x28, tag);
            assert_eq!(
                parse(v).err(),
                Some(ApkError::Malformed {
                    part: "DEX header",
                    offset: 0x28
                })
            );
        }
    }

    #[test]
    fn huge_counts_refused_before_allocating() {
        let base = sample_spec().write();
        // Table sizes over their caps.
        for (at, n) in [
            (0x38, MAX_DEX_STRINGS as u32 + 1),
            (0x38, u32::MAX),
            (0x40, MAX_DEX_TYPES as u32 + 1),
            (0x48, u32::MAX),
            (0x50, u32::MAX),
            (0x58, u32::MAX),
            (0x60, u32::MAX),
        ] {
            let mut v = base.clone();
            put32(&mut v, at, n);
            assert!(matches!(parse(v), Err(ApkError::TooLarge(_))), "{at:#x}");
        }
        // Sizes under the caps whose tables don't fit in the file.
        for (at, n) in [
            (0x38, MAX_DEX_STRINGS as u32),
            (0x40, 65_536),
            (0x60, 65_536),
        ] {
            let mut v = base.clone();
            put32(&mut v, at, n);
            assert!(
                matches!(parse(v), Err(ApkError::Malformed { .. })),
                "{at:#x}"
            );
        }
        // A table offset that overflows.
        let mut v = base.clone();
        put32(&mut v, 0x3C, u32::MAX - 2);
        assert!(matches!(parse(v), Err(ApkError::Malformed { .. })));

        // A proto's parameter list claiming 2^32 - 1 entries.
        let mut v = base.clone();
        let protos = get32(&v, 0x4C) as usize;
        let params = get32(&v, protos + 12 + 8) as usize;
        put32(&mut v, params, u32::MAX);
        assert!(matches!(parse(v), Err(ApkError::Malformed { .. })));

        // class_data counts of 2^32 - 1: the class is marked incomplete and
        // nothing that size is allocated.
        let mut spec = sample_spec();
        let mut raw = Vec::new();
        for _ in 0..4 {
            raw.extend([0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
        }
        raw.extend([0, 0]);
        spec.classes[0].raw_class_data = Some(raw);
        let d = one(spec.write());
        let c = &d.class_defs()[0];
        assert!(!c.complete);
        assert!(!d.complete());
        assert!(d.notes().contains(&NOTE_CLASS_DATA_DAMAGED));
        assert!(
            c.data
                .as_ref()
                .is_none_or(|data| data.static_fields.is_empty())
        );
    }

    #[test]
    fn string_offset_past_end_is_malformed() {
        let mut v = sample_spec().write();
        let table = get32(&v, 0x3C) as usize;
        let len = v.len() as u32;
        for off in [len, len + 100, u32::MAX] {
            put32(&mut v, table + 4, off);
            assert_eq!(
                parse(v.clone()).err(),
                Some(ApkError::Malformed {
                    part: "DEX strings",
                    offset: (table + 4) as u64
                }),
                "{off}"
            );
        }
        // A type naming a string past the table.
        let mut v = sample_spec().write();
        let types = get32(&v, 0x44) as usize;
        put32(&mut v, types, 12);
        assert!(matches!(
            parse(v),
            Err(ApkError::Malformed {
                part: "DEX types",
                ..
            })
        ));
    }

    #[test]
    fn long_uleb128_is_malformed() {
        let ok = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
        assert_eq!(Reader::new(&ok, "t").uleb128(), Ok(u32::MAX));
        assert_eq!(Reader::new(&[0x7F], "t").uleb128(), Ok(0x7F));
        assert_eq!(Reader::new(&[0x80, 0x01], "t").uleb128(), Ok(0x80));
        let long = [0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
        assert_eq!(
            Reader::new(&long, "t").uleb128(),
            Err(ApkError::Malformed {
                part: "t",
                offset: 0
            })
        );
        assert!(Reader::new(&[0x80, 0x80], "t").uleb128().is_err());
        assert!(Reader::new(&[], "t").uleb128().is_err());
        assert_eq!(Reader::new(&[0x7F], "t").sleb128(), Ok(-1));
        assert_eq!(Reader::new(&[0x80, 0x7F], "t").sleb128(), Ok(-128));
        assert_eq!(Reader::new(&[0x3F], "t").sleb128(), Ok(63));
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x80, 0x78], "t").sleb128(),
            Ok(i32::MIN)
        );
        assert!(Reader::new(&long, "t").sleb128().is_err());
        assert_eq!(Reader::new(&[0x00], "t").uleb128p1(), Ok(u32::MAX));
        assert_eq!(Reader::new(&[0x05], "t").uleb128p1(), Ok(4));
        // Inside class data: the class is marked incomplete, the file is
        // still read.
        let mut spec = sample_spec();
        spec.classes[0].raw_class_data = Some(long.to_vec());
        let d = one(spec.write());
        assert!(!d.class_defs()[0].complete);
        assert!(d.notes().contains(&NOTE_CLASS_DATA_DAMAGED));
    }

    #[test]
    fn mutf8_nul_and_surrogate_pairs_decode() {
        // "A", NUL as C0 80, "B", U+1F600 as two 3-byte surrogates, é, end.
        let bytes = [
            0x41, 0xC0, 0x80, 0x42, 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80, 0xC3, 0xA9, 0x00, 0x41,
        ];
        let d = decode_mutf8(&bytes, MAX_STRING_CHARS);
        assert_eq!(d.text, "A\0B\u{1F600}é");
        assert_eq!(d.scanned, 13);
        assert!(!d.cut);
        // Through a parsed file.
        let mut spec = sample_spec();
        spec.strings[10] = "a\0b\u{1F600}\u{20AC}".into();
        let d = one(spec.write());
        assert_eq!(d.string(10), Some(s("a\0b\u{1F600}\u{20AC}")));
    }

    #[test]
    fn mutf8_garbage_becomes_replacement() {
        let r = '\u{FFFD}';
        // A lone continuation, a 4-byte lead, a lead without its
        // continuation, a lone high surrogate.
        let bytes = [0x80, 0xF0, 0xC3, 0x28, 0xED, 0xA0, 0x80, 0x78, 0x00];
        let d = decode_mutf8(&bytes, MAX_STRING_CHARS);
        assert_eq!(d.text, format!("{r}{r}{r}({r}x"));
        // A lone low surrogate, and a 3-byte lead cut by the end of the
        // bytes (no NUL).
        let d = decode_mutf8(&[0xED, 0xB0, 0x80, 0xE2, 0x82], MAX_STRING_CHARS);
        assert_eq!(d.text, format!("{r}{r}{r}"));
        assert_eq!(d.scanned, 5);
        // Cut at the limit; a surrogate pair split by the cut ends in U+FFFD.
        let mut long = vec![b'a'; 10];
        long.extend([0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80, 0x00]);
        let d = decode_mutf8(&long, 11);
        assert!(d.cut);
        assert_eq!(d.text, format!("aaaaaaaaaa{r}"));
        // In a parsed file a cut string is noted.
        let mut spec = sample_spec();
        spec.strings[10] = "z".repeat(MAX_STRING_CHARS + 5);
        let d = one(spec.write());
        assert_eq!(d.string(10).unwrap().len(), MAX_STRING_CHARS);
        assert!(d.notes().contains(&NOTE_STRING_CUT));
    }

    #[test]
    fn code_item_past_file_is_malformed() {
        let bytes = sample_spec().write();
        let d = one(bytes.clone());
        let len = bytes.len() as u32;
        for off in [len, len - 8, len - 1, u32::MAX] {
            assert!(
                matches!(
                    d.code_item(off),
                    Err(ApkError::Malformed {
                        part: "DEX code item",
                        ..
                    })
                ),
                "{off}"
            );
        }
        // insns_size of 0xFFFF_FFFF.
        let run = run_off(&d);
        let mut v = bytes.clone();
        put32(&mut v, run as usize + 12, u32::MAX);
        let d = one(v);
        assert!(matches!(
            d.code_item(run),
            Err(ApkError::Malformed {
                part: "DEX code item",
                ..
            })
        ));
    }

    #[test]
    fn try_past_insns_is_malformed() {
        let t = |start, count, handler| TrySpec {
            start,
            count,
            handler,
        };
        let code = |tries: Vec<TrySpec>| {
            let mut spec = sample_spec();
            let m = &mut spec.classes[0].virtual_methods[0];
            m.code.as_mut().unwrap().tries = tries;
            let d = one(spec.write());
            d.code_item(run_off(&d))
        };
        assert!(code(vec![t(0, 3, 0)]).is_ok());
        for bad in [t(0, 4, 0), t(3, 1, 0), t(u32::MAX, 2, 0)] {
            assert!(
                matches!(
                    code(vec![bad.clone()]),
                    Err(ApkError::Malformed {
                        part: "DEX code item",
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
        // A handler offset that isn't the start of a handler.
        let mut spec = sample_spec();
        let c = spec.classes[0].virtual_methods[0].code.as_mut().unwrap();
        c.raw_handlers = Some(vec![1, 0x00, 0x00]); // one handler: catch-all at 0
        c.tries = vec![t(0, 1, 2)];
        let d = one(spec.write());
        assert!(d.code_item(run_off(&d)).is_err());
        let c = spec.classes[0].virtual_methods[0].code.as_mut().unwrap();
        c.tries = vec![t(0, 1, 1)];
        let d = one(spec.write());
        assert_eq!(
            d.code_item(run_off(&d)).unwrap().handlers,
            vec![CatchHandler {
                catches: vec![],
                catch_all: Some(0)
            }]
        );
    }

    #[test]
    fn handler_list_bounded() {
        let with_handlers = |raw: Vec<u8>, handler: usize| {
            let mut spec = sample_spec();
            let c = spec.classes[0].virtual_methods[0].code.as_mut().unwrap();
            c.raw_handlers = Some(raw);
            c.tries = vec![TrySpec {
                start: 0,
                count: 1,
                handler,
            }];
            let d = one(spec.write());
            d.code_item(run_off(&d))
        };
        // A list size of 2^32 - 1 with a few bytes behind it.
        let mut raw = vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
        raw.extend([0x00, 0x00]);
        assert!(with_handlers(raw, 5).is_err());
        // One more than the cap, with enough bytes for every handler.
        let n = MAX_CATCH_HANDLERS + 1;
        let mut raw = uleb(n as u32);
        let first = raw.len();
        raw.extend(std::iter::repeat_n([0x00, 0x00], n).flatten()); // catch-all at 0
        assert!(matches!(
            with_handlers(raw, first),
            Err(ApkError::TooLarge(_))
        ));
        // Exactly the cap is read.
        let n = MAX_CATCH_HANDLERS;
        let mut raw = uleb(n as u32);
        let first = raw.len();
        raw.extend(std::iter::repeat_n([0x00, 0x00], n).flatten());
        let code = with_handlers(raw, first).unwrap();
        assert_eq!(code.handlers.len(), MAX_CATCH_HANDLERS);
        assert_eq!(code.tries[0].handler, 0);
        // A handler claiming 2^31 typed catches, and i32::MIN.
        for size in [i32::MAX, i32::MIN] {
            let mut raw = uleb(1);
            raw.extend(sleb(size));
            raw.extend([0x00, 0x00, 0x00]);
            assert!(with_handlers(raw, 1).is_err(), "{size}");
        }
    }

    /// `depth` arrays nested in each other (the outer one included), the
    /// innermost holding `Int(1)`.
    fn nested_arrays(depth: usize) -> Vec<u8> {
        let mut v = uleb(1);
        for _ in 1..depth {
            v.push(0x1c);
            v.extend(uleb(1));
        }
        v.extend([0x04, 0x01]);
        v
    }

    #[test]
    fn static_values_decode_nested_arrays_to_depth_16() {
        let with_values = |raw: Vec<u8>| {
            let mut spec = sample_spec();
            spec.classes[0].static_values = Some(raw);
            one(spec.write())
        };
        let d = with_values(nested_arrays(MAX_VALUE_DEPTH));
        let defs = d.class_defs();
        let values = d.static_values(&defs[0]);
        let mut v: &[EncodedValue] = &values;
        for _ in 1..MAX_VALUE_DEPTH {
            let [EncodedValue::Array(inner)] = v else {
                panic!("{v:?}")
            };
            v = inner;
        }
        assert_eq!(v, [EncodedValue::Int(1)]);
        assert!(d.complete());

        let d = with_values(nested_arrays(MAX_VALUE_DEPTH + 1));
        let c = &d.class_defs()[0];
        assert!(!c.complete);
        assert!(d.static_values(c).is_empty());
        assert!(d.notes().contains(&NOTE_STATIC_VALUES));
        // The rest of the class is still read.
        assert!(c.data.is_some());

        // Every kind of value, with sign and zero extension.
        let mut raw = uleb(17);
        raw.extend([0x00, 0xFF]); // byte -1
        raw.extend([0x22, 0x00, 0x80]); // short, 2 bytes: -32768
        raw.extend([0x23, 0xFF, 0xFF]); // char 0xFFFF
        raw.extend([0x04, 0x80]); // int, 1 byte: -128
        raw.extend([0x46, 0x01, 0x02, 0x83]); // long, 3 bytes: sign-extended
        raw.extend([0x30, 0x80, 0x3F]); // float, 2 bytes: high bytes of 1.0
        raw.extend([0x31, 0xF0, 0x3F]); // double, 2 bytes: 1.0
        raw.extend([0x15, 0x03]); // method type 3
        raw.extend([0x16, 0x04]); // method handle 4
        raw.extend([0x57, 0x01, 0x00, 0x01]); // string 0x10001, 3 bytes
        raw.extend([0x18, 0x02]); // type 2
        raw.extend([0x19, 0x00]); // field 0
        raw.extend([0x1a, 0x01]); // method 1
        raw.extend([0x1b, 0x00]); // enum 0
        // An annotation (type 3, one element holding an array): skipped.
        raw.extend([0x1d, 0x03, 0x01, 0x09, 0x1c, 0x01, 0x04, 0x05]);
        raw.extend([0x1e]); // null
        raw.extend([0x3f]); // boolean true
        let d = with_values(raw);
        use EncodedValue::*;
        assert_eq!(
            d.static_values(&d.class_defs()[0]),
            vec![
                Byte(-1),
                Short(-32768),
                Char(0xFFFF),
                Int(-128),
                Long(-0x7C_FDFF),
                Float(1.0),
                Double(1.0),
                MethodType(3),
                MethodHandle(4),
                String(0x1_0001),
                Type(2),
                Field(0),
                Method(1),
                Enum(0),
                Annotation,
                Null,
                Boolean(true),
            ]
        );
        assert!(d.complete());
        // Sizes past a kind's width, and unknown kinds, are damaged.
        for bad in [
            vec![0x01, 0x20, 0x00, 0x00],       // byte with 2 bytes
            vec![0x01, 0xA4, 0, 0, 0, 0, 0, 0], // int with 6 bytes
            vec![0x01, 0x05],                   // unknown kind
            vec![0x01, 0x3e],                   // null with an argument
            vec![0x01, 0x1c, 0xFF, 0xFF, 0x03], // array longer than the bytes
        ] {
            let d = with_values(bad.clone());
            assert!(!d.class_defs()[0].complete, "{bad:?}");
            assert!(d.static_values(&d.class_defs()[0]).is_empty());
        }
    }

    #[test]
    fn debug_lines_decode_and_cap() {
        let with_debug = |d: Vec<u8>| {
            let mut spec = sample_spec();
            let c = spec.classes[0].virtual_methods[0].code.as_mut().unwrap();
            c.debug = Some(d);
            let dex = one(spec.write());
            let code = dex.code_item(run_off(&dex)).unwrap();
            (dex, code.debug_off)
        };
        // line_start 100, two parameters (named, unnamed), then every
        // opcode once.
        let mut d = uleb(100);
        d.extend(uleb(2));
        d.extend(uleb(1));
        d.extend(uleb(0));
        d.push(0x0e); // (0, 100)
        d.push(0x01); // ADVANCE_PC 5
        d.extend(uleb(5));
        d.push(0x02); // ADVANCE_LINE -3
        d.extend(sleb(-3));
        d.push(0x03); // START_LOCAL v1 name 0 type 0
        d.extend([0x01, 0x01, 0x01]);
        d.push(0x04); // START_LOCAL_EXTENDED v2 name type sig
        d.extend([0x02, 0x00, 0x00, 0x00]);
        d.extend([0x05, 0x01]); // END_LOCAL v1
        d.extend([0x06, 0x01]); // RESTART_LOCAL v1
        d.push(0x07); // PROLOGUE_END
        d.push(0x08); // EPILOGUE_BEGIN
        d.extend([0x09, 0x00]); // SET_FILE none
        d.push(0x1e); // (6, 98)
        d.push(0x0a); // adjusted 0: addr +0, line -4 → (6, 94)
        d.push(0xff); // adjusted 245: addr +16, line -4+5 → (22, 95)
        d.push(0x00);
        d.push(0x1e); // after the end: not read
        let (dex, off) = with_debug(d);
        assert_eq!(
            dex.debug_lines(off, 100),
            vec![(0, 100), (6, 98), (6, 94), (22, 95)]
        );
        assert_eq!(dex.debug_lines(off, 2), vec![(0, 100), (6, 98)]);
        assert!(dex.debug_lines(off, 0).is_empty());
        assert!(dex.debug_lines(u32::MAX, 100).is_empty());
        assert!(dex.debug_lines(0, 100).len() <= 100);

        // A long stream is cut at MAX_DEBUG_LINES whatever `max` asks.
        let mut d = uleb(1);
        d.extend(uleb(0));
        d.extend(std::iter::repeat_n(0x1e, MAX_DEBUG_LINES + 50));
        d.push(0x00);
        let (dex, off) = with_debug(d);
        let lines = dex.debug_lines(off, usize::MAX);
        assert_eq!(lines.len(), MAX_DEBUG_LINES);
        assert_eq!(lines[1], (2, 3));

        // A huge parameter count, or a stream with no end: bounded, no panic.
        let mut d = uleb(1);
        d.extend([0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
        d.extend([0x0e; 8]);
        let (dex, off) = with_debug(d);
        assert!(dex.debug_lines(off, 100).len() <= 8);
    }

    #[test]
    fn bidi_and_control_in_names_are_kept_sanitized_at_display() {
        let name = "Lcom/\u{202E}gpj/\u{7}X\u{200F};";
        let mut spec = sample_spec();
        spec.strings[3] = name.into();
        let d = one(spec.write());
        // The model keeps the name as written.
        assert_eq!(d.type_descriptor(1), Some(s(name)));
        let java = java_class_name(&d.type_descriptor(1).unwrap()).unwrap();
        assert_eq!(java, "com.\u{202E}gpj.\u{7}X\u{200F}");
        // Display cleans it: `aemu-core` `apkscan` tests
        // `dex_names_are_cleaned_for_display`.
    }

    #[test]
    fn java_type_rules() {
        for (d, j) in [
            ("I", "int"),
            ("V", "void"),
            ("Z", "boolean"),
            ("B", "byte"),
            ("S", "short"),
            ("C", "char"),
            ("J", "long"),
            ("F", "float"),
            ("D", "double"),
            ("Ljava/lang/String;", "java.lang.String"),
            ("[Ljava/lang/String;", "java.lang.String[]"),
            ("[[J", "long[][]"),
            ("La/b$C;", "a.b$C"),
            // Not well formed: returned as they are.
            ("", ""),
            ("Lfoo", "Lfoo"),
            ("[", "["),
            ("Q", "Q"),
            ("II", "II"),
            ("L;", "L;"),
            ("[V", "[V"),
        ] {
            assert_eq!(java_type(d), j, "{d}");
        }
        assert_eq!(
            java_class_name("Lcom/example/Foo;").as_deref(),
            Some("com.example.Foo")
        );
        assert_eq!(java_class_name("[Lcom/Foo;"), None);
        assert_eq!(java_class_name("I"), None);
        assert_eq!(java_class_name("Lfoo"), None);
        assert_eq!(java_class_name("L;"), None);
        // More than 255 dimensions isn't a type.
        let deep = format!("{}I", "[".repeat(256));
        assert_eq!(java_type(&deep), deep);
        let ok = format!("{}I", "[".repeat(255));
        assert_eq!(java_type(&ok), format!("int{}", "[]".repeat(255)));
    }

    /// Every accessor on every index a parsed file may answer for.
    fn exercise(d: &Dex) {
        for i in 0..d.string_count() as u32 + 2 {
            let _ = d.string(i);
        }
        for i in 0..d.type_count() as u32 + 2 {
            let _ = d.type_descriptor(i);
        }
        for i in 0..d.proto_count() as u32 + 2 {
            let _ = d.proto(i);
        }
        for i in 0..d.field_count() as u32 + 2 {
            let _ = d.field(i);
        }
        for i in 0..d.method_count() as u32 + 2 {
            let _ = d.method(i);
        }
        for c in d.class_defs() {
            let Some(data) = &c.data else { continue };
            for m in data.direct_methods.iter().chain(&data.virtual_methods) {
                let _ = d.method(m.method);
                if let Ok(code) = d.code_item(m.code_off) {
                    assert!(code.insns.end <= d.bytes().len());
                    assert!(d.debug_lines(code.debug_off, 1000).len() <= 1000);
                }
            }
        }
    }

    fn container_sample() -> Vec<u8> {
        container(&[sample_spec(), sample_spec()])
    }

    #[test]
    fn truncated_at_every_offset_never_panics() {
        for valid in [sample_spec().write(), container_sample()] {
            for cut in 0..valid.len() {
                let mut v = valid[..cut].to_vec();
                if let Ok(all) = parse(v.clone()) {
                    all.iter().for_each(exercise);
                }
                // With the sizes fixed up, so the cut reaches past the
                // header checks.
                if v.len() >= 0x78 {
                    let n = v.len() as u32;
                    put32(&mut v, 0x20, n);
                    put32(&mut v, 0x70, n);
                    if let Ok(all) = parse(v) {
                        all.iter().for_each(exercise);
                    }
                }
            }
        }
    }

    /// xorshift64, so the inputs are the same on every run.
    pub(crate) struct Rng(pub(crate) u64);

    impl Rng {
        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        pub(crate) fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// The fuzz corpus: `n` seeded inputs (pure noise, noise behind a valid
    /// header, and the sample file and a `041` container of two with a few
    /// bytes changed and sometimes cut), each handed to `f`.
    pub(crate) fn for_each_random_dex(n: usize, mut f: impl FnMut(Vec<u8>)) {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let valid = sample_spec().write();
        let valid41 = container_sample();
        for i in 0..n {
            f(random_input(&mut rng, i, &valid, &valid41));
        }
    }

    fn random_input(rng: &mut Rng, i: usize, valid: &[u8], valid41: &[u8]) -> Vec<u8> {
        match i % 4 {
            // Pure noise.
            0 => (0..rng.below(4097)).map(|_| rng.next() as u8).collect(),
            // Noise behind a valid header.
            1 => {
                let mut v = valid[..0x70].to_vec();
                v.extend((0..rng.below(4097)).map(|_| rng.next() as u8));
                let n = v.len() as u32;
                put32(&mut v, 0x20, n);
                v
            }
            // A valid file with some bytes changed.
            _ => {
                let mut v = if i % 4 == 2 {
                    valid.to_vec()
                } else {
                    valid41.to_vec()
                };
                for _ in 0..1 + rng.below(8) {
                    let at = rng.below(v.len());
                    v[at] = match rng.below(4) {
                        0 => 0xFF,
                        1 => 0x00,
                        2 => 0x80,
                        _ => rng.next() as u8,
                    };
                }
                if rng.below(4) == 0 {
                    v.truncate(rng.below(v.len() + 1));
                }
                v
            }
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut parsed = 0;
        for_each_random_dex(20_000, |input| {
            if let Ok(all) = parse(input) {
                parsed += 1;
                all.iter().for_each(exercise);
            }
        });
        // The mutations reach the parser's inner parts, not only the header.
        assert!(parsed > 1_000, "{parsed}");
    }

    #[test]
    fn shared_class_data_is_read_once() {
        // 2 048 classes share one class_data of 4 096 methods: 8 M items
        // if each were read, one class data's worth when shared.
        let n_classes = 2_048;
        let n_methods = 4_096u32;
        let mut spec = many_classes(n_classes);
        spec.strings.push("V".into());
        spec.strings.push("m".into());
        spec.types.push(n_classes as u32);
        spec.protos.push(ProtoSpec {
            shorty: n_classes as u32,
            ret: n_classes as u32,
            params: vec![],
        });
        for _ in 0..n_methods {
            spec.methods.push((0, 0, n_classes as u32 + 1));
        }
        spec.classes[0].direct_methods = (0..n_methods)
            .map(|m| MethodSpec {
                method: m,
                access: 1,
                code: None,
            })
            .collect();
        for c in spec.classes.iter_mut().skip(1) {
            c.share_class_data_of = Some(0);
        }
        let d = one(spec.write());
        assert!(d.complete(), "{:?}", d.notes());
        let defs = d.class_defs();
        let first = defs[0].data.as_ref().unwrap();
        assert_eq!(first.direct_methods.len(), n_methods as usize);
        assert!(defs.iter().all(|c| c.complete
            && c.data.as_ref().is_some_and(|data| Arc::ptr_eq(data, first))));
        assert!(d.model_bytes() < 2 << 20, "{}", d.model_bytes());
        assert!(d.work_used() < 200_000, "{}", d.work_used());
    }

    #[test]
    fn strings_read_on_request_are_bounded() {
        // A table not decoded ahead (as past the container's limit) with
        // 20 000 ids pointing inside one 60 000-character string: 1.2 G
        // characters if each request decoded in full.
        let mut spec = DexSpec::default();
        spec.strings.push("q".repeat(60_000));
        let mut v = spec.write();
        let table = get32(&v, 0x3C);
        let first = get32(&v, table as usize);
        let n = 20_000u32;
        let new_table = v.len() as u32;
        for i in 0..n {
            v.extend((first + 3 + i).to_le_bytes());
        }
        let len = v.len() as u32;
        put32(&mut v, 0x20, len);
        let file = v.len();
        let mut d = one(v);
        d.tables.strings = (n, new_table);
        Arc::get_mut(&mut d.shared).unwrap().strings.clear();
        let before = d.model_bytes();
        let total: usize = (0..n).filter_map(|i| d.string(i)).map(|s| s.len()).sum();
        assert!(total < 32 << 20, "{total}");
        // What was read on request counts in the model's size.
        assert!(d.model_bytes() > before + total as u64);
        assert!(d.model_bytes() <= before + lazy_budget(file));
        // A string read on request is kept and shared.
        let again = d.string(0).unwrap();
        assert!(Arc::ptr_eq(&again, &d.string(0).unwrap()));
    }

    #[test]
    fn a_bad_part_offset_is_charged_once() {
        // 20 000 classes point their interfaces at one damaged list (its
        // count past the file); the class after them keeps its methods.
        let bad = 20_000;
        let mut spec = many_classes(bad + 1);
        spec.strings.push("V".into());
        spec.strings.push("m".into());
        let v_str = spec.strings.len() as u32 - 2;
        spec.types.push(v_str);
        spec.protos.push(ProtoSpec {
            shorty: v_str,
            ret: spec.types.len() as u32 - 1,
            params: vec![],
        });
        spec.methods.push((bad as _, 0, v_str + 1));
        spec.classes[bad].direct_methods = vec![MethodSpec {
            method: 0,
            access: 1,
            code: None,
        }];
        let mut v = spec.write();
        let list = v.len() as u32;
        v.extend(u32::MAX.to_le_bytes());
        let len = v.len() as u32;
        put32(&mut v, 0x20, len);
        let classes = get32(&v, 0x64) as usize;
        for i in 0..bad {
            put32(&mut v, classes + 32 * i + 12, list);
        }
        let bytes: Arc<[u8]> = v.into();
        let header = read_header(&bytes, 0).unwrap();
        let mut budget = Budget::new(bytes.len());
        // No room granted per class: 1 MiB for every part.
        budget.granted.2 = budget.len;
        budget.parts.left = 1 << 20;
        let mut d = Dex::parse_one(&bytes, &header, 0, header.file_size, &mut budget).unwrap();
        d.shared = Arc::new(std::mem::take(&mut budget.shared));
        assert!(budget.parts.used < 4_096, "{}", budget.parts.used);
        assert_eq!(d.notes(), [NOTE_CLASS_DATA_DAMAGED]);
        let defs = d.class_defs();
        assert!(defs[..bad].iter().all(|c| !c.complete));
        assert!(defs[bad].complete);
        assert_eq!(defs[bad].data.as_ref().unwrap().direct_methods.len(), 1);
    }

    /// `decoys` classes, then one real class with a direct method.
    fn decoys_then_real(decoys: usize) -> DexSpec {
        let mut spec = many_classes(decoys + 1);
        spec.strings.push("V".into());
        spec.strings.push("m".into());
        let v_str = spec.strings.len() as u32 - 2;
        spec.types.push(v_str);
        spec.protos.push(ProtoSpec {
            shorty: v_str,
            ret: spec.types.len() as u32 - 1,
            params: vec![],
        });
        spec.methods.push((decoys as _, 0, v_str + 1));
        spec.classes[decoys].direct_methods = vec![MethodSpec {
            method: 0,
            access: 1,
            code: None,
        }];
        spec
    }

    /// The real class after the decoys is read in full.
    fn assert_real_kept(d: &Dex, decoys: usize) {
        let last = d.class_def(decoys as u32).unwrap();
        assert!(last.complete, "{:?}", d.notes());
        assert_eq!(last.data.as_ref().unwrap().direct_methods.len(), 1);
        assert!(d.complete(), "{:?}", d.notes());
    }

    #[test]
    fn distinct_interface_lists_dont_spend_the_item_cap() {
        // 65 decoys each list 65 000 distinct interfaces of their own
        // (about 8.5 MB, 4.2 M items in all, past the fixed cap).
        let decoys = 65;
        let mut spec = decoys_then_real(decoys);
        for (k, c) in spec.classes.iter_mut().take(decoys).enumerate() {
            c.interfaces = (0..65_000u32)
                .map(|i| ((i + k as u32) % 65_000) as u16)
                .collect();
        }
        let d = one(spec.write());
        assert_real_kept(&d, decoys);
        assert_eq!(d.class_def(64).unwrap().interfaces.len(), 65_000);
    }

    #[test]
    fn distinct_null_arrays_dont_spend_the_parts_pool() {
        // 64 decoys each hold their own array of 65 536 nulls (one byte
        // each, 24 bytes each if kept): half of an input padded with
        // unused bytes, past eight bytes kept per input byte.
        let decoys = 64;
        let mut spec = decoys_then_real(decoys);
        let mut raw = uleb(65_536);
        raw.extend(std::iter::repeat_n(0x1e, 65_536));
        for c in spec.classes.iter_mut().take(decoys) {
            c.static_values = Some(raw.clone());
        }
        let mut v = spec.write();
        v.extend(std::iter::repeat_n(0u8, decoys * raw.len()));
        let len = v.len() as u32;
        put32(&mut v, 0x20, len);
        let d = one(v);
        assert_real_kept(&d, decoys);
        // Decoded on request, not kept.
        assert_eq!(d.static_values(&d.class_def(0).unwrap()).len(), 65_536);
        assert!(
            d.model_bytes() < d.bytes().len() as u64,
            "{}",
            d.model_bytes()
        );
    }

    #[test]
    fn lazy_string_budget_covers_scan_and_text() {
        // Bytes scanned and text kept are each up to the input's size.
        let len = 1_000u64;
        assert!(lazy_budget(len as usize) >= 2 * len + len * STRING_OVERHEAD as u64 + STRING_SLACK);
    }

    #[test]
    fn overlapping_strings_are_charged() {
        // 20 000 string ids each pointing inside one 60 000-character
        // string: 1.2 G characters if each were decoded in full.
        let mut spec = DexSpec::default();
        spec.strings.push("q".repeat(60_000));
        let mut v = spec.write();
        let table = get32(&v, 0x3C);
        let first = get32(&v, table as usize);
        // A new, bigger table after the file.
        let n = 20_000u32;
        let new_table = v.len() as u32;
        for i in 0..n {
            v.extend((first + 3 + i).to_le_bytes());
        }
        put32(&mut v, 0x38, n);
        put32(&mut v, 0x3C, new_table);
        let len = v.len() as u32;
        put32(&mut v, 0x20, len);
        assert_eq!(parse(v).err(), Some(ApkError::TooLarge("DEX string text")));
    }

    /// The header fields `(size, offset)` of the six id tables.
    const TABLE_FIELDS: [(usize, usize); 6] = [
        (0x38, 0x3C),
        (0x40, 0x44),
        (0x48, 0x4C),
        (0x50, 0x54),
        (0x58, 0x5C),
        (0x60, 0x64),
    ];

    #[test]
    fn container_tables_follow_arts_window() {
        // ART's `CheckValidOffsetAndSize`: a table starts at or after its
        // own file's header and ends within the container.
        let pair = container_sample();
        let second_at = get32(&pair, 0x20) as usize;
        // The first file's tables pointed at the second file's (later
        // bytes): accepted, and read from there.
        let mut v = pair.clone();
        for (size_at, off_at) in TABLE_FIELDS {
            put32(&mut v, size_at, get32(&pair, second_at + size_at));
            put32(&mut v, off_at, get32(&pair, second_at + off_at));
        }
        let all = parse(v).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].type_descriptor(1), Some(s("LFoo;")));
        assert_eq!(all[0].class_defs().len(), 1);
        // The second file's tables pointed at the first file's (earlier
        // bytes, before its own header): refused.
        for (size_at, off_at) in TABLE_FIELDS {
            let mut v = pair.clone();
            put32(&mut v, second_at + off_at, get32(&pair, off_at));
            assert!(
                matches!(parse(v), Err(ApkError::Malformed { .. })),
                "{size_at:#x}"
            );
        }
        // A standalone file's tables may be anywhere in it.
        assert!(parse(sample_spec().write()).is_ok());
    }

    #[test]
    fn container_files_share_tables() {
        // 63 small files whose id tables all point at the last file's
        // 65 536 classes (allowed: later bytes). Copied per file, that is
        // 64 x 65 536 class definitions from about 3.5 MB; read in place,
        // the tables cost nothing more per file.
        let big = many_classes(65_536);
        let mut files = vec![DexSpec::default(); 63];
        files.push(big);
        let mut v = container(&files);
        let len = v.len() as u64;
        let mut big_at = 0usize;
        for _ in 0..63 {
            big_at += get32(&v, big_at + 0x20) as usize;
        }
        let mut at = 0usize;
        for _ in 0..63 {
            for (size_at, off_at) in TABLE_FIELDS {
                let size = get32(&v, big_at + size_at);
                let off = get32(&v, big_at + off_at);
                put32(&mut v, at + size_at, size);
                put32(&mut v, at + off_at, off);
            }
            at += get32(&v, at + 0x20) as usize;
        }
        let all = parse(v).unwrap();
        assert_eq!(all.len(), 64);
        let last = all.last().unwrap();
        assert!(last.model_bytes() <= last.model_limit());
        // The strings once, not 64 times.
        assert!(
            last.model_bytes() < 2 * len,
            "{} >= {}",
            last.model_bytes(),
            2 * len
        );
        for d in &all {
            assert!(d.complete(), "{:?}", d.notes());
            assert_eq!(d.class_def_count(), 65_536);
        }
        assert_eq!(all[0].type_descriptor(65_535), Some(s("Lc065535;")));
        let defs = all[0].class_defs();
        assert_eq!(defs.len(), 65_536);
        assert!(defs.iter().all(|c| c.complete));
    }

    #[test]
    fn small_file_budget_follows_its_counts() {
        // The budget is the input's size times a small factor plus a small
        // constant, and grows with the declared counts, not their caps.
        let small = one(sample_spec().write());
        let len = small.bytes().len() as u64;
        let fixed = MODEL_SLACK + STRING_SLACK;
        assert!(small.model_limit() <= (MODEL_PER_BYTE + 1) * len + fixed + (64 << 10));
        assert!(small.model_limit() < 16 << 20);
        let mut spec = sample_spec();
        spec.strings.extend((0..1_000).map(|i| format!("~{i}")));
        let more = one(spec.write());
        let grown = more.model_limit() - small.model_limit();
        let dlen = more.bytes().len() as u64 - len;
        assert!(grown >= 1_000 * STRING_OVERHEAD as u64, "{grown}");
        assert!(
            grown <= (MODEL_PER_BYTE + 1) * dlen + 1_000 * STRING_OVERHEAD as u64,
            "{grown}"
        );
    }

    #[test]
    fn shared_static_array_is_read_once() {
        // 64 classes share one array of 65 536 values (about 64 KiB of
        // input): read once and kept once, not 4 M values.
        let n = 64;
        let mut spec = many_classes(n);
        let mut raw = uleb(65_536);
        raw.extend(std::iter::repeat_n(0x1e, 65_536));
        spec.classes[0].static_values = Some(raw);
        let mut v = spec.write();
        let classes = get32(&v, 0x64) as usize;
        let shared = get32(&v, classes + 28);
        for i in 1..n {
            put32(&mut v, classes + 32 * i + 28, shared);
        }
        let len = v.len() as u64;
        let d = one(v);
        assert!(d.complete(), "{:?}", d.notes());
        let defs = d.class_defs();
        assert_eq!(defs.len(), n);
        assert!(
            defs.iter()
                .all(|c| c.complete && c.static_values_off == defs[0].static_values_off)
        );
        assert_eq!(d.static_values(&defs[0]).len(), 65_536);
        // One array's worth of memory and work, not 64.
        let one_array = 65_536 * std::mem::size_of::<EncodedValue>() as u64;
        assert!(
            d.model_bytes() < one_array + 4 * len + (1 << 20),
            "{}",
            d.model_bytes()
        );
        assert!(d.work_used() < 200_000, "{}", d.work_used());
    }

    #[test]
    fn decoy_files_sharing_an_id_table_hide_nothing() {
        // Ten decoy files point their string ids at the real file's table
        // of 1 M strings (ART's window allows later bytes). The real file
        // comes last and is listed in full.
        let mut real = sample_spec();
        let added = MAX_DEX_STRINGS - real.strings.len();
        real.strings.extend((0..added).map(|i| format!("~{i:x}")));
        let decoys = 10;
        let mut files = vec![DexSpec::default(); decoys];
        files.push(real);
        let mut v = container(&files);
        let mut real_at = 0usize;
        for _ in 0..decoys {
            real_at += get32(&v, real_at + 0x20) as usize;
        }
        let (size, off) = (get32(&v, real_at + 0x38), get32(&v, real_at + 0x3C));
        let mut at = 0usize;
        for _ in 0..decoys {
            put32(&mut v, at + 0x38, size);
            put32(&mut v, at + 0x3C, off);
            at += get32(&v, at + 0x20) as usize;
        }
        let all = parse(v).unwrap();
        assert_eq!(all.len(), decoys + 1);
        for decoy in &all[..decoys] {
            assert_eq!(decoy.string_count(), MAX_DEX_STRINGS);
        }
        let d = all.last().unwrap();
        assert!(d.complete(), "{:?}", d.notes());
        let defs = d.class_defs();
        assert_eq!(defs.len(), 1);
        assert!(defs[0].complete);
        assert_eq!(d.type_descriptor(defs[0].class), Some(s("LFoo;")));
        let data = defs[0].data.as_ref().unwrap();
        assert_eq!(
            (data.direct_methods.len(), data.virtual_methods.len()),
            (1, 1)
        );
    }

    #[test]
    fn overlapping_string_tables_stay_readable() {
        // Five decoys point at the real file's string table, each shifted
        // by one entry: no two are the same table, so the container's
        // limit on string ids runs out. The tables past it, the real one's
        // included, are read when shown.
        let mut real = sample_spec();
        let added = MAX_DEX_STRINGS - real.strings.len();
        real.strings.extend((0..added).map(|i| format!("~{i:x}")));
        let decoys = 5;
        let mut files = vec![DexSpec::default(); decoys];
        files.push(real);
        let mut v = container(&files);
        let mut real_at = 0usize;
        for _ in 0..decoys {
            real_at += get32(&v, real_at + 0x20) as usize;
        }
        let off = get32(&v, real_at + 0x3C);
        let mut at = 0usize;
        for k in 0..decoys as u32 {
            put32(&mut v, at + 0x38, MAX_DEX_STRINGS as u32 - 8);
            put32(&mut v, at + 0x3C, off + 4 * k);
            at += get32(&v, at + 0x20) as usize;
        }
        let all = parse(v).unwrap();
        assert_eq!(all.len(), decoys + 1);
        assert!(all[3].complete(), "{:?}", all[3].notes());
        assert!(all[4].notes().contains(&NOTE_STRINGS_UNCHECKED));
        // Shifted by four entries: its first string is the real file's
        // fifth.
        assert_eq!(all[4].string(0), Some(s("Ljava/lang/Exception;")));
        let d = all.last().unwrap();
        assert_eq!(d.notes(), [NOTE_STRINGS_UNCHECKED]);
        let defs = d.class_defs();
        assert_eq!(d.type_descriptor(defs[0].class), Some(s("LFoo;")));
        assert!(defs[0].complete);
        assert_eq!(d.method(1).unwrap().name, s("run"));
        let last = format!("~{:x}", added - 1);
        assert_eq!(d.string(MAX_DEX_STRINGS as u32 - 1), Some(s(&last)));
    }

    #[test]
    fn shared_interface_list_is_read_once() {
        // 70 decoy classes share one list of 60 000 interfaces (4.2 M
        // items if each were read); the class after them keeps its methods.
        let decoys = 70;
        let mut spec = many_classes(decoys + 1);
        spec.classes[0].interfaces = vec![0; 60_000];
        spec.strings.push("V".into());
        spec.strings.push("m".into());
        let v_str = spec.strings.len() as u32 - 2;
        spec.types.push(v_str);
        spec.protos.push(ProtoSpec {
            shorty: v_str,
            ret: spec.types.len() as u32 - 1,
            params: vec![],
        });
        spec.methods.push((decoys as _, 0, v_str + 1));
        spec.classes[decoys].direct_methods = vec![MethodSpec {
            method: 0,
            access: 1,
            code: None,
        }];
        let mut v = spec.write();
        let classes = get32(&v, 0x64) as usize;
        let shared = get32(&v, classes + 12);
        for i in 1..decoys {
            put32(&mut v, classes + 32 * i + 12, shared);
        }
        let d = one(v);
        assert!(d.complete(), "{:?}", d.notes());
        let defs = d.class_defs();
        assert!(defs[..decoys].iter().all(|c| c.interfaces.len() == 60_000));
        let last = &defs[decoys];
        assert!(last.complete);
        assert_eq!(last.data.as_ref().unwrap().direct_methods.len(), 1);
    }

    #[test]
    fn shared_damaged_class_data_is_read_once() {
        // 65 536 classes share one class data that claims 1 000 direct
        // methods and is damaged at the first (a 6-byte ULEB128).
        let mut spec = many_classes(65_536);
        let mut raw = vec![0x00, 0x00];
        raw.extend(uleb(1_000));
        raw.push(0x00);
        raw.extend([0x80, 0x80, 0x80, 0x80, 0x80, 0x01]);
        raw.extend([0u8; 3_000]);
        spec.classes[0].raw_class_data = Some(raw);
        for c in spec.classes.iter_mut().skip(1) {
            c.share_class_data_of = Some(0);
        }
        let d = one(spec.write());
        assert!(d.notes().contains(&NOTE_CLASS_DATA_DAMAGED));
        let defs = d.class_defs();
        assert_eq!(defs.len(), 65_536);
        let first = defs[0].data.as_ref().unwrap();
        assert!(
            defs.iter().all(
                |c| !c.complete && c.data.as_ref().is_some_and(|data| Arc::ptr_eq(data, first))
            )
        );
        // One class data and the string memo, not 65 536 class data.
        assert!(
            d.model_bytes() < d.bytes().len() as u64 * 4,
            "{}",
            d.model_bytes()
        );
    }

    #[test]
    fn million_short_strings_parse() {
        // A valid file at the string cap with short, distinct strings is
        // modelled in full: the budget's floor covers one file's tables.
        let mut spec = sample_spec();
        let added = MAX_DEX_STRINGS - spec.strings.len();
        spec.strings.extend((0..added).map(|i| format!("~{i:x}")));
        let d = one(spec.write());
        assert_eq!(d.string_count(), MAX_DEX_STRINGS);
        assert!(d.complete(), "{:?}", d.notes());
        assert_eq!(d.class_defs().len(), 1);
        let last = format!("~{:x}", added - 1);
        assert_eq!(d.string(MAX_DEX_STRINGS as u32 - 1), Some(s(&last)));
    }

    /// `decoys` classes, each with its own class data of 65 536 static
    /// fields, then 16 real classes with static values.
    fn decoy_spec(decoys: usize) -> DexSpec {
        let mut spec = many_classes(decoys + 16);
        let mut raw = uleb(65_536);
        raw.extend([0, 0, 0]);
        raw.extend(std::iter::repeat_n(0, 2 * 65_536));
        for c in spec.classes.iter_mut().take(decoys) {
            c.raw_class_data = Some(raw.clone());
        }
        for c in spec.classes.iter_mut().skip(decoys) {
            c.static_values = Some(vec![0x01, 0x04, 0x07]);
        }
        spec
    }

    /// Every class is listed with its name, and those from `decoys` on are
    /// incomplete.
    fn assert_listed(d: &Dex, decoys: usize) {
        let defs = d.class_defs();
        assert_eq!(defs.len(), decoys + 16);
        for (i, c) in defs.iter().enumerate() {
            assert_eq!(c.class as usize, i);
            assert_eq!(d.type_descriptor(c.class), Some(s(&format!("Lc{i:06};"))));
        }
        assert!(defs[decoys..].iter().all(|c| !c.complete));
        assert!(!d.complete());
    }

    #[test]
    fn classes_past_the_item_cap_stay_listed() {
        // 128 decoys point their interfaces two bytes apart into one run of
        // `01 00` bytes: each reads a list of 65 537 entries, 8.4 M items in
        // all from about 2 MB (padded so memory isn't what runs out).
        let decoys = 128;
        let mut spec = many_classes(decoys + 16);
        for c in spec.classes.iter_mut().skip(decoys) {
            c.static_values = Some(vec![0x01, 0x04, 0x07]);
        }
        let mut v = spec.write();
        let run = v.len() as u32;
        for _ in 0..65_537 + decoys {
            v.extend([0x01, 0x00]);
        }
        v.extend(std::iter::repeat_n(0u8, 2 << 20));
        let len = v.len() as u32;
        put32(&mut v, 0x20, len);
        let classes = get32(&v, 0x64) as usize;
        for k in 0..decoys {
            put32(&mut v, classes + 32 * k + 12, run + 2 * k as u32);
        }
        let d = one(v);
        assert_listed(&d, decoys);
        assert!(d.notes().contains(&NOTE_ITEM_CAP), "{:?}", d.notes());
        assert!(d.class_defs()[0].complete);
    }

    #[test]
    fn classes_past_the_memory_cap_stay_listed() {
        // The decoys spend a small memory budget; the real classes past it
        // stay listed by name, unread.
        let bytes: Arc<[u8]> = decoy_spec(16).write().into();
        let header = read_header(&bytes, 0).unwrap();
        let mut budget = Budget::new(bytes.len());
        budget.parts.left = 4 << 20;
        let mut d = Dex::parse_one(&bytes, &header, 0, header.file_size, &mut budget).unwrap();
        d.shared = Arc::new(std::mem::take(&mut budget.shared));
        assert_listed(&d, 16);
        assert!(d.notes().contains(&NOTE_MEMORY_CAP));
        assert!(!d.notes().contains(&NOTE_ITEM_CAP));
        assert!(d.model_bytes() <= d.model_limit());
        // Some decoys were read before the budget ran out, the rest not.
        let defs = d.class_defs();
        assert!(defs[0].complete);
        assert!(defs[..16].iter().any(|c| c.data.is_none()));
    }

    #[test]
    fn valid_files_fit_the_memory_budget() {
        let bytes = sample_spec().write();
        let d = one(bytes.clone());
        assert!(d.complete());
        assert!(d.model_bytes() > 0);
        assert!(d.model_bytes() <= d.model_limit());
        // Many classes with their methods: no cut.
        let d = one(many_classes(20_000).write());
        assert!(d.complete(), "{:?}", d.notes());
    }

    #[test]
    fn long_proto_marks_only_that_proto() {
        // ART checks the 255-word argument limit per method, not per file:
        // a proto with 1 000 parameters, and one with more than we read,
        // leave the rest of the file readable.
        let mut spec = sample_spec();
        spec.protos.push(ProtoSpec {
            shorty: 8,
            ret: 5,
            params: vec![0; 1_000],
        });
        spec.protos.push(ProtoSpec {
            shorty: 8,
            ret: 5,
            params: vec![0; 70_000],
        });
        spec.methods.push((1, 2, 11)); // method 3: run with 1 000 params
        spec.methods.push((1, 3, 11)); // method 4: run with 70 000 params
        let d = one(spec.write());
        assert_eq!(d.class_defs().len(), 1);
        assert_eq!(d.proto(2).unwrap().params.len(), 1_000);
        assert_eq!(d.method(3).unwrap().proto.unwrap().params.len(), 1_000);
        // The list is built once and shared by every later read.
        assert!(Arc::ptr_eq(
            &d.proto(2).unwrap().params,
            &d.method(3).unwrap().proto.unwrap().params
        ));
        assert_eq!(d.method_class(3), Some(s("LFoo;")));
        assert_eq!(d.method_class(4), Some(s("LFoo;")));
        assert_eq!(d.method_class(99), None);
        assert_eq!(d.proto(3), None);
        // The method keeps its class and name; only its signature is
        // unknown.
        let m = d.method(4).unwrap();
        assert_eq!((m.class, m.name, m.proto), (s("LFoo;"), s("run"), None));
        assert!(d.notes().contains(&NOTE_PROTO_UNREADABLE));
        assert_eq!(d.method(1).unwrap().name, s("run"));
        let run = d.code_item(run_off(&d)).unwrap();
        assert_eq!(run.insns.len(), 6);
    }

    #[test]
    fn trailing_bytes_and_disagreeing_headers_are_noted() {
        // Bytes after a 035 file's declared end.
        let mut v = sample_spec().write();
        v.extend([0xAA; 64]);
        let d = one(v);
        assert!(d.notes().contains(&NOTE_TRAILING_BYTES));
        assert_eq!(d.class_defs().len(), 1);
        // Bytes after a container's declared end.
        let mut v = container_sample();
        v.extend([0xAA; 64]);
        let all = parse(v).unwrap();
        assert!(all[0].notes().contains(&NOTE_TRAILING_BYTES));
        // A second header whose container size differs from the first's.
        let mut v = container_sample();
        let second_at = get32(&v, 0x20) as usize;
        let size = get32(&v, 0x70);
        put32(&mut v, second_at + 0x70, size - 4);
        let all = parse(v).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[1].notes().contains(&NOTE_CONTAINER_MISMATCH));
        // A clean file has neither note.
        let all = parse(container_sample()).unwrap();
        assert!(all.iter().all(Dex::complete));
    }

    #[test]
    fn shared_proto_lists_are_read_once() {
        // 60 000 protos share one list of 255 parameters: 15 M type checks
        // if each were read again.
        let n = 60_000usize;
        let mut spec = DexSpec {
            strings: strings(&["I", "V"]),
            types: vec![0, 1],
            protos: vec![
                ProtoSpec {
                    shorty: 1,
                    ret: 1,
                    params: vec![],
                };
                n
            ],
            ..DexSpec::default()
        };
        spec.protos[0].params = vec![0; 255];
        let mut v = spec.write();
        let protos = get32(&v, 0x4C) as usize;
        let shared = get32(&v, protos + 8);
        for i in 1..n {
            put32(&mut v, protos + 12 * i + 8, shared);
        }
        let d = one(v);
        assert_eq!(d.proto(n as u32 - 1).unwrap().params.len(), 255);
        assert!(d.work_used() < 4 * n as u64, "{}", d.work_used());
        // A shared list is still checked against each file's own types: a
        // second file with one type can't use a list naming type 1.
        let one_type = DexSpec {
            strings: strings(&["I", "V"]),
            types: vec![0],
            protos: vec![ProtoSpec {
                shorty: 1,
                ret: 0,
                params: vec![0],
            }],
            ..DexSpec::default()
        };
        let mut two_types = one_type.clone();
        two_types.types = vec![0, 1];
        two_types.protos[0].params = vec![1];
        let mut v = container(&[two_types, one_type]);
        assert!(parse(v.clone()).is_ok());
        // The second file's proto pointed at the first file's list.
        let first_protos = get32(&v, 0x4C) as usize;
        let list = get32(&v, first_protos + 8);
        let second_at = get32(&v, 0x20) as usize;
        let second_protos = get32(&v, second_at + 0x4C) as usize;
        put32(&mut v, second_protos + 8, list);
        assert!(matches!(
            parse(v),
            Err(ApkError::Malformed {
                part: "DEX protos",
                ..
            })
        ));
    }
}
