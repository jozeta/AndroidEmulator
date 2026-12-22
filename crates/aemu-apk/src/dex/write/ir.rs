//! The DEX IR (D19.4): one DEX file read fully into owned values, every
//! part the writer must carry over (annotations, debug info with its local
//! entries, call sites and method handles included), with references as
//! indexes into the IR's own tables and pools.
//!
//! - **Hostile input:** the file is first read by [`parse_dex`], and any
//!   note (a cap, damage, trailing bytes) refuses it as
//!   [`WriteError::Incomplete`]. Then each part is read here, from the
//!   offsets that name it (the header, class defs, class data, code items,
//!   directories and the map list's call site and method handle sections),
//!   each count checked against the bytes left before anything is
//!   allocated, each element charged against [`MAX_IR_ITEMS`], and string
//!   and code units against the input's size.
//! - **Shared parts** (a type list, class data, a code item, debug info, an
//!   encoded array or an annotation part at one offset) are read once and
//!   kept once in their pool, so a file whose classes all name one large
//!   part costs that part once.
//! - **Nested values** (arrays and annotations in encoded values) are kept
//!   flat, in the order their bytes come ([`Val`]), and read with an
//!   explicit stack at most `MAX_VALUE_DEPTH` deep: nothing recurses.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::bytes::Reader;
use crate::dex::{
    MAX_DEX_BYTES, MAX_ENCODED_VALUES, MAX_VALUE_DEPTH, OPCODES, has_dex_magic, is_unused,
    parse_dex,
};
use crate::smali::{CodeIr, HandlerIr, TryIr};

use super::WriteError;

/// "No index" (`NO_INDEX`, and a `uleb128p1` of 0).
pub const NONE: u32 = u32::MAX;

/// Most elements (values, debug opcodes, list entries, class members,
/// tries, catches and annotation entries) one IR may hold. A real app's
/// largest DEX needs a few million; past this the file is
/// [`WriteError::TooLarge`].
pub const MAX_IR_ITEMS: usize = 1 << 24;

/// Most call sites read: `invoke-custom` names one in 16 bits.
pub(crate) const MAX_CALL_SITES: u32 = 1 << 16;

/// Most method handles read: they are named in 16 bits.
pub(crate) const MAX_METHOD_HANDLES: u32 = (1 << 16) - 1;

/// Most parameters of a proto: Dalvik passes at most 255 argument words,
/// so no runtime method takes more.
pub(crate) const MAX_PROTO_PARAMS: usize = 255;

const PART: &str = "DEX";
const MAP_CALL_SITE_IDS: u16 = 0x0007;
const MAP_METHOD_HANDLES: u16 = 0x0008;
const MAP_HIDDENAPI: u16 = 0xF000;
/// Most map list entries read (a valid list has one per section type).
const MAX_MAP_ITEMS: u32 = 64;
const CONTAINER_VERSION: u16 = 41;

/// One `encoded_value` token. Arrays and annotations are flat: `Array(n)`
/// is followed by its `n` values, `Annotation` by `count` pairs of a
/// `Name` and its value, in the order the bytes hold them. Floating-point
/// values are kept as their bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Val {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(u32),
    Double(u64),
    MethodType(u32),
    MethodHandle(u32),
    String(u32),
    Type(u32),
    Field(u32),
    Method(u32),
    Enum(u32),
    Array(u32),
    Annotation {
        ty: u32,
        count: u32,
    },
    /// An annotation element's name (a string index).
    Name(u32),
    Null,
    Boolean(bool),
}

impl fmt::Debug for Val {
    // The kind only: a value can be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Val::Byte(_) => "Byte",
            Val::Short(_) => "Short",
            Val::Char(_) => "Char",
            Val::Int(_) => "Int",
            Val::Long(_) => "Long",
            Val::Float(_) => "Float",
            Val::Double(_) => "Double",
            Val::MethodType(_) => "MethodType",
            Val::MethodHandle(_) => "MethodHandle",
            Val::String(_) => "String",
            Val::Type(_) => "Type",
            Val::Field(_) => "Field",
            Val::Method(_) => "Method",
            Val::Enum(_) => "Enum",
            Val::Array(_) => "Array",
            Val::Annotation { .. } => "Annotation",
            Val::Name(_) => "Name",
            Val::Null => "Null",
            Val::Boolean(_) => "Boolean",
        };
        f.write_str(kind)
    }
}

/// A `proto_id_item`: its shorty (a string index), return type and
/// parameter list (a `type_lists` index, `None` for no parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoIr {
    pub shorty: u32,
    pub ret: u32,
    pub params: Option<u32>,
}

/// A `field_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldIdIr {
    pub class: u32,
    pub ty: u32,
    pub name: u32,
}

/// A `method_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodIdIr {
    pub class: u32,
    pub proto: u32,
    pub name: u32,
}

/// A `class_def_item`, its parts as pool indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassDefIr {
    pub class: u32,
    pub access: u32,
    pub superclass: Option<u32>,
    /// A `type_lists` index.
    pub interfaces: Option<u32>,
    pub source_file: Option<u32>,
    /// A `directories` index.
    pub annotations: Option<u32>,
    /// A `class_data` index.
    pub data: Option<u32>,
    /// An `arrays` index.
    pub static_values: Option<u32>,
}

/// An `encoded_field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDefIr {
    pub field: u32,
    pub access: u32,
}

/// An `encoded_method`; `code` is a `codes` index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodDefIr {
    pub method: u32,
    pub access: u32,
    pub code: Option<u32>,
}

/// A `class_data_item`, each list in the file's order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassDataIr {
    pub static_fields: Vec<FieldDefIr>,
    pub instance_fields: Vec<FieldDefIr>,
    pub direct_methods: Vec<MethodDefIr>,
    pub virtual_methods: Vec<MethodDefIr>,
}

/// A `code_item`: its values as the assembler gives them (`lines` and
/// `params` stay empty: the debug info is its own part) and its debug info
/// (a `debug_infos` index).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeItemIr {
    pub code: CodeIr,
    pub debug: Option<u32>,
}

/// One debug opcode after the header. Name, type and signature indexes
/// are as `uleb128p1` reads them ([`NONE`] for none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DebugOp {
    AdvancePc(u32),
    AdvanceLine(i32),
    StartLocal {
        reg: u32,
        name: u32,
        ty: u32,
    },
    StartLocalExtended {
        reg: u32,
        name: u32,
        ty: u32,
        sig: u32,
    },
    EndLocal(u32),
    RestartLocal(u32),
    PrologueEnd,
    EpilogueBegin,
    SetFile(u32),
    /// A special opcode (`0x0a` to `0xff`).
    Special(u8),
}

/// A `debug_info_item`, decoded: the start line, each parameter's name
/// (a string index or [`NONE`]) and the opcodes before `END_SEQUENCE`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugInfoIr {
    pub line_start: u32,
    pub params: Vec<u32>,
    pub ops: Vec<DebugOp>,
}

impl DebugInfoIr {
    /// The `(address, line)` entries the state machine emits, as the model
    /// reads them (wrapping arithmetic).
    pub fn lines(&self) -> Vec<(u32, u32)> {
        super::work::add(self.ops.len());
        let mut out = Vec::new();
        let (mut addr, mut line) = (0u32, self.line_start);
        for op in &self.ops {
            match *op {
                DebugOp::AdvancePc(d) => addr = addr.wrapping_add(d),
                DebugOp::AdvanceLine(d) => line = line.wrapping_add_signed(d),
                DebugOp::Special(op) => {
                    let adjusted = u32::from(op.saturating_sub(0x0a));
                    line = line.wrapping_add_signed((adjusted % 15) as i32 - 4);
                    addr = addr.wrapping_add(adjusted / 15);
                    out.push((addr, line));
                }
                _ => {}
            }
        }
        out
    }
}

/// An `annotation_item`: its visibility and its `encoded_annotation`,
/// whose first token is the [`Val::Annotation`] head.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AnnotationIr {
    pub visibility: u8,
    pub value: Vec<Val>,
}

/// An `annotations_directory_item`: the class's set, then
/// `(field or method index, pool index)` entries: field and method
/// entries name an `annotation_sets` index, parameter entries an
/// `annotation_ref_lists` index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryIr {
    pub class: Option<u32>,
    pub fields: Vec<(u32, u32)>,
    pub methods: Vec<(u32, u32)>,
    pub params: Vec<(u32, u32)>,
}

/// A `method_handle_item`: its kind (0 to 3 name a field, 4 to 8 a
/// method) and member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MethodHandleIr {
    pub kind: u16,
    pub member: u32,
}

impl MethodHandleIr {
    /// Whether the member is a field id (else a method id).
    pub fn names_field(&self) -> bool {
        self.kind <= 3
    }
}

/// One DEX file as owned values. Id tables are in the file's order (the
/// writer sorts them); parts are pools that references index.
#[derive(Clone, Default, PartialEq)]
pub struct DexIr {
    /// 35 to 40.
    pub version: u16,
    /// Each string as UTF-16 code units (a lone surrogate kept as it is).
    pub strings: Vec<Vec<u16>>,
    /// Each type's descriptor string index.
    pub types: Vec<u32>,
    pub protos: Vec<ProtoIr>,
    pub fields: Vec<FieldIdIr>,
    pub methods: Vec<MethodIdIr>,
    pub classes: Vec<ClassDefIr>,
    /// Each call site's `arrays` index.
    pub call_sites: Vec<u32>,
    pub method_handles: Vec<MethodHandleIr>,
    /// Type index lists (proto parameters, interfaces).
    pub type_lists: Vec<Vec<u32>>,
    pub class_data: Vec<ClassDataIr>,
    pub codes: Vec<CodeItemIr>,
    pub debug_infos: Vec<DebugInfoIr>,
    /// Encoded arrays (static values, call sites), each led by its
    /// [`Val::Array`] head.
    pub arrays: Vec<Vec<Val>>,
    pub annotations: Vec<AnnotationIr>,
    /// Annotation sets: `annotations` indexes.
    pub annotation_sets: Vec<Vec<u32>>,
    /// Set ref lists: `annotation_sets` indexes, `None` for none.
    pub annotation_ref_lists: Vec<Vec<Option<u32>>>,
    pub directories: Vec<DirectoryIr>,
}

impl fmt::Debug for DexIr {
    // Counts only: the tables hold the app's names and strings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DexIr")
            .field("version", &self.version)
            .field("strings", &self.strings.len())
            .field("types", &self.types.len())
            .field("protos", &self.protos.len())
            .field("fields", &self.fields.len())
            .field("methods", &self.methods.len())
            .field("classes", &self.classes.len())
            .field("call_sites", &self.call_sites.len())
            .field("method_handles", &self.method_handles.len())
            .field("codes", &self.codes.len())
            .field("annotations", &self.annotations.len())
            .finish_non_exhaustive()
    }
}

impl DexIr {
    /// A string's text (lossy), for names and messages.
    pub fn string_text(&self, i: u32) -> Option<String> {
        let units = self.strings.get(i as usize)?;
        Some(
            char::decode_utf16(units.iter().copied())
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect(),
        )
    }

    /// A type's descriptor (lossy).
    pub fn type_text(&self, i: u32) -> Option<String> {
        self.string_text(*self.types.get(i as usize)?)
    }
}

/// Reads one DEX file into its IR. Refused: an input over
/// `MAX_DEX_BYTES` (before anything is read), a `041` container, a file
/// with hidden-API data, and any file the model or this reader can't read
/// whole.
pub fn read_ir(bytes: &[u8]) -> Result<DexIr, WriteError> {
    if bytes.len() > MAX_DEX_BYTES {
        return Err(WriteError::TooLarge);
    }
    if !has_dex_magic(bytes) {
        return Err(WriteError::Incomplete);
    }
    let version = version_of(bytes)?;
    if version == CONTAINER_VERSION {
        return Err(WriteError::Container);
    }
    if !(35..=40).contains(&version) {
        return Err(WriteError::Incomplete);
    }
    let map = read_map(bytes)?;
    if map.iter().any(|e| e.0 == MAP_HIDDENAPI) {
        return Err(WriteError::HiddenApi);
    }
    // The model reads the header, id tables and class parts with its own
    // checks; anything it notes refuses the file.
    let model = parse_dex(Arc::from(bytes)).map_err(|_| WriteError::Incomplete)?;
    let [dex] = model.as_slice() else {
        return Err(WriteError::Incomplete);
    };
    if !dex.complete() || dex.class_defs().iter().any(|c| !c.complete) {
        return Err(WriteError::Incomplete);
    }
    drop(model);
    let mut rd = Rd {
        bytes,
        left: MAX_IR_ITEMS,
        raw_left: bytes.len(),
        ir: DexIr {
            version,
            ..DexIr::default()
        },
        memo: Memo::default(),
    };
    rd.read_all(&map)?;
    Ok(rd.ir)
}

fn version_of(bytes: &[u8]) -> Result<u16, WriteError> {
    let digits = bytes.get(4..7).ok_or(WriteError::Incomplete)?;
    let mut v = 0u16;
    for d in digits {
        v = v * 10 + u16::from(d.wrapping_sub(b'0'));
    }
    Ok(v)
}

/// The map list's `(type, size, offset)` entries; none when `map_off` is 0.
pub(crate) fn read_map(bytes: &[u8]) -> Result<Vec<(u16, u32, u32)>, WriteError> {
    let r = Reader::new(bytes, PART);
    let map_off = r.at(0x34).and_then(|mut r| r.u32()).map_err(bad)?;
    if map_off == 0 {
        return Ok(Vec::new());
    }
    let mut r = r.at(map_off as usize).map_err(bad)?;
    let n = r.u32().map_err(bad)?;
    if n > MAX_MAP_ITEMS {
        return Err(WriteError::Incomplete);
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let ty = r.u16().map_err(bad)?;
        let _unused = r.u16().map_err(bad)?;
        let size = r.u32().map_err(bad)?;
        let off = r.u32().map_err(bad)?;
        out.push((ty, size, off));
    }
    Ok(out)
}

fn bad<E>(_: E) -> WriteError {
    WriteError::Incomplete
}

/// Pool indexes by file offset, so each part is read once.
#[derive(Default)]
struct Memo {
    type_lists: HashMap<u32, u32>,
    class_data: HashMap<u32, u32>,
    codes: HashMap<u32, u32>,
    debug: HashMap<u32, u32>,
    arrays: HashMap<u32, u32>,
    annotations: HashMap<u32, u32>,
    sets: HashMap<u32, u32>,
    ref_lists: HashMap<u32, u32>,
    directories: HashMap<u32, u32>,
}

struct Rd<'a> {
    bytes: &'a [u8],
    /// Elements left in the budget.
    left: usize,
    /// String and code units left: at most one per input byte (a code
    /// unit counts two), so ids or code items that share or overlap
    /// their bytes can't make the IR outgrow the file.
    raw_left: usize,
    ir: DexIr,
    memo: Memo,
}

/// A pool's next index.
fn next_index<T>(pool: &[T]) -> Result<u32, WriteError> {
    u32::try_from(pool.len()).map_err(|_| WriteError::TooLarge)
}

impl<'a> Rd<'a> {
    fn at(&self, off: usize) -> Result<Reader<'a>, WriteError> {
        Reader::new(self.bytes, PART).at(off).map_err(bad)
    }

    /// Charges `n` elements against the budget.
    fn charge(&mut self, n: usize) -> Result<(), WriteError> {
        super::work::add(n);
        self.left = self.left.checked_sub(n).ok_or(WriteError::TooLarge)?;
        Ok(())
    }

    /// Charges `n` bytes of string or code units.
    fn charge_raw(&mut self, n: usize) -> Result<(), WriteError> {
        self.raw_left = self.raw_left.checked_sub(n).ok_or(WriteError::TooLarge)?;
        Ok(())
    }

    /// A `(count, offset)` header pair at `at`.
    fn table(&self, at: usize) -> Result<(u32, u32), WriteError> {
        let mut r = self.at(at)?;
        Ok((r.u32().map_err(bad)?, r.u32().map_err(bad)?))
    }

    /// A reader at a table's first entry, its entries checked to fit.
    fn entries(&self, (n, off): (u32, u32), size: usize) -> Result<Reader<'a>, WriteError> {
        let r = self.at(off as usize)?;
        if (n as usize).saturating_mul(size) > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        Ok(r)
    }

    fn read_all(&mut self, map: &[(u16, u32, u32)]) -> Result<(), WriteError> {
        let link_size = self.at(0x2C)?.u32().map_err(bad)?;
        if link_size != 0 {
            return Err(WriteError::Incomplete);
        }
        self.read_strings()?;
        self.read_ids()?;
        self.read_classes()?;
        for &(ty, n, off) in map {
            match ty {
                MAP_CALL_SITE_IDS => self.read_call_sites(n, off)?,
                MAP_METHOD_HANDLES => self.read_method_handles(n, off)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn read_strings(&mut self) -> Result<(), WriteError> {
        let t = self.table(0x38)?;
        let mut r = self.entries(t, 4)?;
        let mut out = Vec::with_capacity(t.0 as usize);
        for _ in 0..t.0 {
            let off = r.u32().map_err(bad)?;
            let mut s = self.at(off as usize)?;
            let len = s.uleb128().map_err(bad)? as usize;
            // Each unit takes at least one byte.
            if len > s.remaining() {
                return Err(WriteError::Incomplete);
            }
            self.charge_raw(len.max(1))?;
            out.push(read_mutf8(&mut s, len)?);
        }
        self.ir.strings = out;
        Ok(())
    }

    fn read_ids(&mut self) -> Result<(), WriteError> {
        let t = self.table(0x40)?;
        let mut r = self.entries(t, 4)?;
        let mut types = Vec::with_capacity(t.0 as usize);
        for _ in 0..t.0 {
            types.push(r.u32().map_err(bad)?);
        }
        self.ir.types = types;

        let t = self.table(0x48)?;
        let mut r = self.entries(t, 12)?;
        let mut protos = Vec::with_capacity(t.0 as usize);
        for _ in 0..t.0 {
            let shorty = r.u32().map_err(bad)?;
            let ret = r.u32().map_err(bad)?;
            let off = r.u32().map_err(bad)?;
            let params = self.type_list(off)?;
            let count = params
                .and_then(|l| self.ir.type_lists.get(l as usize))
                .map_or(0, Vec::len);
            if count > MAX_PROTO_PARAMS {
                return Err(WriteError::TooLarge);
            }
            protos.push(ProtoIr {
                shorty,
                ret,
                params,
            });
        }
        self.ir.protos = protos;

        let t = self.table(0x50)?;
        let mut r = self.entries(t, 8)?;
        let mut fields = Vec::with_capacity(t.0 as usize);
        for _ in 0..t.0 {
            let class = u32::from(r.u16().map_err(bad)?);
            let ty = u32::from(r.u16().map_err(bad)?);
            let name = r.u32().map_err(bad)?;
            fields.push(FieldIdIr { class, ty, name });
        }
        self.ir.fields = fields;

        let t = self.table(0x58)?;
        let mut r = self.entries(t, 8)?;
        let mut methods = Vec::with_capacity(t.0 as usize);
        for _ in 0..t.0 {
            let class = u32::from(r.u16().map_err(bad)?);
            let proto = u32::from(r.u16().map_err(bad)?);
            let name = r.u32().map_err(bad)?;
            methods.push(MethodIdIr { class, proto, name });
        }
        self.ir.methods = methods;
        Ok(())
    }

    fn read_classes(&mut self) -> Result<(), WriteError> {
        let t = self.table(0x60)?;
        let mut r = self.entries(t, 32)?;
        let mut classes = Vec::with_capacity(t.0 as usize);
        let opt = |v: u32| (v != NONE).then_some(v);
        for _ in 0..t.0 {
            let class = r.u32().map_err(bad)?;
            let access = r.u32().map_err(bad)?;
            let superclass = opt(r.u32().map_err(bad)?);
            let interfaces = self.type_list(r.u32().map_err(bad)?)?;
            let source_file = opt(r.u32().map_err(bad)?);
            let annotations = self.directory(r.u32().map_err(bad)?)?;
            let data = self.class_data(r.u32().map_err(bad)?)?;
            let static_values = self.array(r.u32().map_err(bad)?)?;
            classes.push(ClassDefIr {
                class,
                access,
                superclass,
                interfaces,
                source_file,
                annotations,
                data,
                static_values,
            });
        }
        self.ir.classes = classes;
        Ok(())
    }

    fn read_call_sites(&mut self, n: u32, off: u32) -> Result<(), WriteError> {
        if n > MAX_CALL_SITES {
            return Err(WriteError::Full);
        }
        let mut r = self.entries((n, off), 4)?;
        self.charge(n as usize)?;
        let mut out = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let at = r.u32().map_err(bad)?;
            let a = self.array(at)?.ok_or(WriteError::Incomplete)?;
            // Each call site is written with its own array, so an array
            // shared by several ids is charged once per id.
            let len = self.ir.arrays.get(a as usize).map_or(0, Vec::len);
            self.charge(len)?;
            out.push(a);
        }
        self.ir.call_sites = out;
        Ok(())
    }

    fn read_method_handles(&mut self, n: u32, off: u32) -> Result<(), WriteError> {
        if n > MAX_METHOD_HANDLES {
            return Err(WriteError::Full);
        }
        let mut r = self.entries((n, off), 8)?;
        self.charge(n as usize)?;
        let mut out = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let kind = r.u16().map_err(bad)?;
            let _unused = r.u16().map_err(bad)?;
            let member = u32::from(r.u16().map_err(bad)?);
            let _unused = r.u16().map_err(bad)?;
            if kind > 8 {
                return Err(WriteError::Incomplete);
            }
            out.push(MethodHandleIr { kind, member });
        }
        self.ir.method_handles = out;
        Ok(())
    }

    /// The type list at `off` (0: none).
    fn type_list(&mut self, off: u32) -> Result<Option<u32>, WriteError> {
        if off == 0 {
            return Ok(None);
        }
        if let Some(&i) = self.memo.type_lists.get(&off) {
            return Ok(Some(i));
        }
        let mut r = self.at(off as usize)?;
        let n = r.u32().map_err(bad)? as usize;
        if n.saturating_mul(2) > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        self.charge(n)?;
        let mut list = Vec::with_capacity(n);
        for _ in 0..n {
            list.push(u32::from(r.u16().map_err(bad)?));
        }
        let i = next_index(&self.ir.type_lists)?;
        self.ir.type_lists.push(list);
        self.memo.type_lists.insert(off, i);
        Ok(Some(i))
    }

    fn class_data(&mut self, off: u32) -> Result<Option<u32>, WriteError> {
        if off == 0 {
            return Ok(None);
        }
        if let Some(&i) = self.memo.class_data.get(&off) {
            return Ok(Some(i));
        }
        let mut r = self.at(off as usize)?;
        let mut sizes = [0usize; 4];
        for s in &mut sizes {
            *s = r.uleb128().map_err(bad)? as usize;
        }
        let [ns, ni, nd, nv] = sizes;
        // A field takes at least two bytes, a method three.
        let need = (ns.saturating_add(ni))
            .saturating_mul(2)
            .saturating_add(nd.saturating_add(nv).saturating_mul(3));
        if need > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        self.charge(ns + ni + nd + nv)?;
        let mut data = ClassDataIr {
            static_fields: read_field_defs(&mut r, ns)?,
            instance_fields: read_field_defs(&mut r, ni)?,
            ..ClassDataIr::default()
        };
        let direct = read_method_defs(&mut r, nd)?;
        let virtuals = read_method_defs(&mut r, nv)?;
        data.direct_methods = self.method_codes(direct)?;
        data.virtual_methods = self.method_codes(virtuals)?;
        let i = next_index(&self.ir.class_data)?;
        self.ir.class_data.push(data);
        self.memo.class_data.insert(off, i);
        Ok(Some(i))
    }

    /// Reads each method's code item; `code` comes in as the offset.
    fn method_codes(&mut self, list: Vec<MethodDefIr>) -> Result<Vec<MethodDefIr>, WriteError> {
        let mut out = Vec::with_capacity(list.len());
        for m in list {
            let code = match m.code {
                Some(off) => Some(self.code(off)?),
                None => None,
            };
            out.push(MethodDefIr { code, ..m });
        }
        Ok(out)
    }

    fn code(&mut self, off: u32) -> Result<u32, WriteError> {
        if let Some(&i) = self.memo.codes.get(&off) {
            return Ok(i);
        }
        let mut r = self.at(off as usize)?;
        let registers = r.u16().map_err(bad)?;
        let ins = r.u16().map_err(bad)?;
        let outs = r.u16().map_err(bad)?;
        let tries_size = usize::from(r.u16().map_err(bad)?);
        let debug_off = r.u32().map_err(bad)?;
        let n = r.u32().map_err(bad)? as usize;
        if n.saturating_mul(2) > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        self.charge_raw(n.saturating_mul(2).max(1))?;
        let mut insns = Vec::with_capacity(n);
        for _ in 0..n {
            insns.push(r.u16().map_err(bad)?);
        }
        for_each_insn(&insns, |_, _| Ok(()))?;
        let mut code = CodeIr {
            registers,
            ins,
            outs,
            insns,
            ..CodeIr::default()
        };
        if tries_size > 0 {
            if n % 2 == 1 {
                r.u16().map_err(bad)?;
            }
            if tries_size.saturating_mul(8) > r.remaining() {
                return Err(WriteError::Incomplete);
            }
            self.charge(tries_size)?;
            let mut tries = Vec::with_capacity(tries_size);
            for _ in 0..tries_size {
                let start = r.u32().map_err(bad)?;
                let count = r.u16().map_err(bad)?;
                let handler_off = r.u16().map_err(bad)?;
                tries.push((start, count, usize::from(handler_off)));
            }
            let base = r.pos();
            let nh = r.uleb128().map_err(bad)? as usize;
            if nh > r.remaining() / 2 {
                return Err(WriteError::Incomplete);
            }
            self.charge(nh)?;
            let mut starts = Vec::with_capacity(nh);
            let mut handlers = Vec::with_capacity(nh);
            for _ in 0..nh {
                starts.push(r.pos().saturating_sub(base));
                let size = r.sleb128().map_err(bad)?;
                let pairs = size.unsigned_abs() as usize;
                if pairs > r.remaining() / 2 {
                    return Err(WriteError::Incomplete);
                }
                self.charge(pairs)?;
                let mut catches = Vec::with_capacity(pairs);
                for _ in 0..pairs {
                    let ty = r.uleb128().map_err(bad)?;
                    let addr = r.uleb128().map_err(bad)?;
                    catches.push((ty, addr));
                }
                let catch_all = if size <= 0 {
                    Some(r.uleb128().map_err(bad)?)
                } else {
                    None
                };
                handlers.push(HandlerIr { catches, catch_all });
            }
            for (start, count, handler_off) in tries {
                let handler = starts.binary_search(&handler_off).map_err(bad)?;
                code.tries.push(TryIr {
                    start,
                    count,
                    handler,
                });
            }
            code.handlers = handlers;
        }
        let debug = self.debug(debug_off)?;
        let i = next_index(&self.ir.codes)?;
        self.ir.codes.push(CodeItemIr { code, debug });
        self.memo.codes.insert(off, i);
        Ok(i)
    }

    fn debug(&mut self, off: u32) -> Result<Option<u32>, WriteError> {
        if off == 0 {
            return Ok(None);
        }
        if let Some(&i) = self.memo.debug.get(&off) {
            return Ok(Some(i));
        }
        let mut r = self.at(off as usize)?;
        let (info, _) = read_debug(&mut r, &mut self.left)?;
        let i = next_index(&self.ir.debug_infos)?;
        self.ir.debug_infos.push(info);
        self.memo.debug.insert(off, i);
        Ok(Some(i))
    }

    fn array(&mut self, off: u32) -> Result<Option<u32>, WriteError> {
        if off == 0 {
            return Ok(None);
        }
        if let Some(&i) = self.memo.arrays.get(&off) {
            return Ok(Some(i));
        }
        let mut r = self.at(off as usize)?;
        let vals = read_values(&mut r, false, &mut self.left)?;
        let i = next_index(&self.ir.arrays)?;
        self.ir.arrays.push(vals);
        self.memo.arrays.insert(off, i);
        Ok(Some(i))
    }

    fn directory(&mut self, off: u32) -> Result<Option<u32>, WriteError> {
        if off == 0 {
            return Ok(None);
        }
        if let Some(&i) = self.memo.directories.get(&off) {
            return Ok(Some(i));
        }
        let mut r = self.at(off as usize)?;
        let class_off = r.u32().map_err(bad)?;
        let nf = r.u32().map_err(bad)? as usize;
        let nm = r.u32().map_err(bad)? as usize;
        let np = r.u32().map_err(bad)? as usize;
        let n = nf.saturating_add(nm).saturating_add(np);
        if n.saturating_mul(8) > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        self.charge(n)?;
        let mut dir = DirectoryIr {
            class: match class_off {
                0 => None,
                o => Some(self.set(o)?),
            },
            ..DirectoryIr::default()
        };
        for _ in 0..nf {
            let idx = r.u32().map_err(bad)?;
            let set = self.set(r.u32().map_err(bad)?)?;
            dir.fields.push((idx, set));
        }
        for _ in 0..nm {
            let idx = r.u32().map_err(bad)?;
            let set = self.set(r.u32().map_err(bad)?)?;
            dir.methods.push((idx, set));
        }
        for _ in 0..np {
            let idx = r.u32().map_err(bad)?;
            let list = self.ref_list(r.u32().map_err(bad)?)?;
            dir.params.push((idx, list));
        }
        let i = next_index(&self.ir.directories)?;
        self.ir.directories.push(dir);
        self.memo.directories.insert(off, i);
        Ok(Some(i))
    }

    fn ref_list(&mut self, off: u32) -> Result<u32, WriteError> {
        if off == 0 {
            return Err(WriteError::Incomplete);
        }
        if let Some(&i) = self.memo.ref_lists.get(&off) {
            return Ok(i);
        }
        let mut r = self.at(off as usize)?;
        let n = r.u32().map_err(bad)? as usize;
        if n.saturating_mul(4) > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        self.charge(n)?;
        let mut list = Vec::with_capacity(n);
        for _ in 0..n {
            list.push(match r.u32().map_err(bad)? {
                0 => None,
                o => Some(self.set(o)?),
            });
        }
        let i = next_index(&self.ir.annotation_ref_lists)?;
        self.ir.annotation_ref_lists.push(list);
        self.memo.ref_lists.insert(off, i);
        Ok(i)
    }

    fn set(&mut self, off: u32) -> Result<u32, WriteError> {
        if off == 0 {
            return Err(WriteError::Incomplete);
        }
        if let Some(&i) = self.memo.sets.get(&off) {
            return Ok(i);
        }
        let mut r = self.at(off as usize)?;
        let n = r.u32().map_err(bad)? as usize;
        if n.saturating_mul(4) > r.remaining() {
            return Err(WriteError::Incomplete);
        }
        self.charge(n)?;
        let mut set = Vec::with_capacity(n);
        for _ in 0..n {
            set.push(self.annotation(r.u32().map_err(bad)?)?);
        }
        let i = next_index(&self.ir.annotation_sets)?;
        self.ir.annotation_sets.push(set);
        self.memo.sets.insert(off, i);
        Ok(i)
    }

    fn annotation(&mut self, off: u32) -> Result<u32, WriteError> {
        if off == 0 {
            return Err(WriteError::Incomplete);
        }
        if let Some(&i) = self.memo.annotations.get(&off) {
            return Ok(i);
        }
        let mut r = self.at(off as usize)?;
        let visibility = r.u8().map_err(bad)?;
        if visibility > 2 {
            return Err(WriteError::Incomplete);
        }
        let value = read_values(&mut r, true, &mut self.left)?;
        let i = next_index(&self.ir.annotations)?;
        self.ir.annotations.push(AnnotationIr { visibility, value });
        self.memo.annotations.insert(off, i);
        Ok(i)
    }
}

fn read_field_defs(r: &mut Reader<'_>, n: usize) -> Result<Vec<FieldDefIr>, WriteError> {
    let mut out = Vec::with_capacity(n);
    let mut prev = 0u32;
    for k in 0..n {
        let diff = r.uleb128().map_err(bad)?;
        let field = if k == 0 {
            diff
        } else {
            prev.checked_add(diff).ok_or(WriteError::Incomplete)?
        };
        let access = r.uleb128().map_err(bad)?;
        out.push(FieldDefIr { field, access });
        prev = field;
    }
    Ok(out)
}

/// Methods with `code` holding the code item's offset (0 read as none).
fn read_method_defs(r: &mut Reader<'_>, n: usize) -> Result<Vec<MethodDefIr>, WriteError> {
    let mut out = Vec::with_capacity(n);
    let mut prev = 0u32;
    for k in 0..n {
        let diff = r.uleb128().map_err(bad)?;
        let method = if k == 0 {
            diff
        } else {
            prev.checked_add(diff).ok_or(WriteError::Incomplete)?
        };
        let access = r.uleb128().map_err(bad)?;
        let off = r.uleb128().map_err(bad)?;
        out.push(MethodDefIr {
            method,
            access,
            code: (off != 0).then_some(off),
        });
        prev = method;
    }
    Ok(out)
}

/// `len` UTF-16 units of MUTF-8 and the closing 0. Units are kept as they
/// are (a lone surrogate stays one, as written); a byte sequence that
/// isn't MUTF-8, or a count that doesn't match, refuses the file.
fn read_mutf8(r: &mut Reader<'_>, len: usize) -> Result<Vec<u16>, WriteError> {
    let mut out = Vec::with_capacity(len);
    loop {
        let b0 = r.u8().map_err(bad)?;
        if b0 == 0 {
            break;
        }
        if out.len() >= len {
            return Err(WriteError::Incomplete);
        }
        let mut cont = || -> Result<u16, WriteError> {
            let b = r.u8().map_err(bad)?;
            if b & 0xC0 != 0x80 {
                return Err(WriteError::Incomplete);
            }
            Ok(u16::from(b & 0x3F))
        };
        let unit = match b0 {
            0x01..=0x7F => u16::from(b0),
            0xC0..=0xDF => (u16::from(b0 & 0x1F) << 6) | cont()?,
            0xE0..=0xEF => {
                let b1 = cont()?;
                let b2 = cont()?;
                (u16::from(b0 & 0x0F) << 12) | (b1 << 6) | b2
            }
            _ => return Err(WriteError::Incomplete),
        };
        out.push(unit);
    }
    if out.len() != len {
        return Err(WriteError::Incomplete);
    }
    Ok(out)
}

/// A debug info item and the bytes it took, every opcode charged against
/// `left`.
pub(crate) fn read_debug(
    r: &mut Reader<'_>,
    left: &mut usize,
) -> Result<(DebugInfoIr, usize), WriteError> {
    let start = r.pos();
    let mut charge = |n: usize| -> Result<(), WriteError> {
        *left = left.checked_sub(n).ok_or(WriteError::TooLarge)?;
        Ok(())
    };
    let line_start = r.uleb128().map_err(bad)?;
    let n = r.uleb128().map_err(bad)? as usize;
    if n > r.remaining() {
        return Err(WriteError::Incomplete);
    }
    charge(n)?;
    let mut params = Vec::with_capacity(n);
    for _ in 0..n {
        params.push(r.uleb128p1().map_err(bad)?);
    }
    let mut ops = Vec::new();
    loop {
        let op = r.u8().map_err(bad)?;
        charge(1)?;
        let op = match op {
            0x00 => break,
            0x01 => DebugOp::AdvancePc(r.uleb128().map_err(bad)?),
            0x02 => DebugOp::AdvanceLine(r.sleb128().map_err(bad)?),
            0x03 => DebugOp::StartLocal {
                reg: r.uleb128().map_err(bad)?,
                name: r.uleb128p1().map_err(bad)?,
                ty: r.uleb128p1().map_err(bad)?,
            },
            0x04 => DebugOp::StartLocalExtended {
                reg: r.uleb128().map_err(bad)?,
                name: r.uleb128p1().map_err(bad)?,
                ty: r.uleb128p1().map_err(bad)?,
                sig: r.uleb128p1().map_err(bad)?,
            },
            0x05 => DebugOp::EndLocal(r.uleb128().map_err(bad)?),
            0x06 => DebugOp::RestartLocal(r.uleb128().map_err(bad)?),
            0x07 => DebugOp::PrologueEnd,
            0x08 => DebugOp::EpilogueBegin,
            0x09 => DebugOp::SetFile(r.uleb128p1().map_err(bad)?),
            op => DebugOp::Special(op),
        };
        ops.push(op);
    }
    Ok((
        DebugInfoIr {
            line_start,
            params,
            ops,
        },
        r.pos().saturating_sub(start),
    ))
}

/// An encoded array (`annotation` false) or an `encoded_annotation`, as
/// flat tokens led by its head, every value charged against `left`; at
/// most `MAX_ENCODED_VALUES` values and `MAX_VALUE_DEPTH` levels.
pub(crate) fn read_values(
    r: &mut Reader<'_>,
    annotation: bool,
    left: &mut usize,
) -> Result<Vec<Val>, WriteError> {
    let mut out = Vec::new();
    // Each level: the values left and whether they are annotation elements.
    let mut stack: Vec<(u32, bool)> = Vec::new();
    let head = if annotation {
        let ty = r.uleb128().map_err(bad)?;
        let count = r.uleb128().map_err(bad)?;
        Val::Annotation { ty, count }
    } else {
        Val::Array(r.uleb128().map_err(bad)?)
    };
    push_level(r, &mut out, &mut stack, head)?;
    let mut seen = 0usize;
    while let Some(top) = stack.last_mut() {
        if top.0 == 0 {
            stack.pop();
            continue;
        }
        top.0 -= 1;
        let named = top.1;
        if named {
            out.push(Val::Name(r.uleb128().map_err(bad)?));
        }
        seen += 1;
        if seen > MAX_ENCODED_VALUES {
            return Err(WriteError::Incomplete);
        }
        *left = left.checked_sub(1).ok_or(WriteError::TooLarge)?;
        let head = r.u8().map_err(bad)?;
        let arg = usize::from(head >> 5);
        let v = match head & 0x1f {
            0x00 if arg == 0 => Val::Byte(r.u8().map_err(bad)? as i8),
            0x02 => Val::Short(signed(r, arg, 2)? as i16),
            0x03 => Val::Char(unsigned(r, arg, 2)? as u16),
            0x04 => Val::Int(signed(r, arg, 4)? as i32),
            0x06 => Val::Long(signed(r, arg, 8)?),
            0x10 => Val::Float(right(r, arg, 4)? as u32),
            0x11 => Val::Double(right(r, arg, 8)?),
            0x15 => Val::MethodType(unsigned(r, arg, 4)? as u32),
            0x16 => Val::MethodHandle(unsigned(r, arg, 4)? as u32),
            0x17 => Val::String(unsigned(r, arg, 4)? as u32),
            0x18 => Val::Type(unsigned(r, arg, 4)? as u32),
            0x19 => Val::Field(unsigned(r, arg, 4)? as u32),
            0x1a => Val::Method(unsigned(r, arg, 4)? as u32),
            0x1b => Val::Enum(unsigned(r, arg, 4)? as u32),
            0x1c if arg == 0 => {
                let n = r.uleb128().map_err(bad)?;
                push_level(r, &mut out, &mut stack, Val::Array(n))?;
                continue;
            }
            0x1d if arg == 0 => {
                let ty = r.uleb128().map_err(bad)?;
                let count = r.uleb128().map_err(bad)?;
                push_level(r, &mut out, &mut stack, Val::Annotation { ty, count })?;
                continue;
            }
            0x1e if arg == 0 => Val::Null,
            0x1f if arg <= 1 => Val::Boolean(arg == 1),
            _ => return Err(WriteError::Incomplete),
        };
        out.push(v);
    }
    Ok(out)
}

/// Opens an array or annotation level, its count checked against the
/// bytes left (an array value takes a byte at least, an element two).
fn push_level(
    r: &Reader<'_>,
    out: &mut Vec<Val>,
    stack: &mut Vec<(u32, bool)>,
    head: Val,
) -> Result<(), WriteError> {
    if stack.len() >= MAX_VALUE_DEPTH {
        return Err(WriteError::Incomplete);
    }
    let (n, named) = match head {
        Val::Array(n) => (n, false),
        Val::Annotation { count, .. } => (count, true),
        _ => return Err(WriteError::Incomplete),
    };
    let min = if named { 2 } else { 1 };
    if (n as usize).saturating_mul(min) > r.remaining() {
        return Err(WriteError::Incomplete);
    }
    out.push(head);
    stack.push((n, named));
    Ok(())
}

fn value_bytes(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<(u64, usize), WriteError> {
    let len = arg + 1;
    if len > width {
        return Err(WriteError::Incomplete);
    }
    let mut v = 0u64;
    for (i, b) in r.slice(len).map_err(bad)?.iter().enumerate() {
        v |= u64::from(*b) << (8 * i);
    }
    Ok((v, len))
}

fn signed(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<i64, WriteError> {
    let (v, len) = value_bytes(r, arg, width)?;
    let shift = 64 - 8 * len as u32;
    Ok(((v << shift) as i64) >> shift)
}

fn unsigned(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<u64, WriteError> {
    Ok(value_bytes(r, arg, width)?.0)
}

fn right(r: &mut Reader<'_>, arg: usize, width: usize) -> Result<u64, WriteError> {
    let (v, len) = value_bytes(r, arg, width)?;
    Ok(v << (8 * (width - len)))
}

/// Walks a method's instructions as ART's verifier does: a `nop` whose high
/// byte is 1, 2 or 3 is a payload (packed switch, sparse switch, array
/// data) and is skipped whole. `f` gets each instruction's position and
/// opcode. An unused opcode or one that runs past the end refuses the
/// code.
pub(crate) fn for_each_insn(
    units: &[u16],
    mut f: impl FnMut(usize, u8) -> Result<(), WriteError>,
) -> Result<(), WriteError> {
    let mut pc = 0usize;
    while let Some(&w) = units.get(pc) {
        let op = (w & 0xff) as u8;
        let unit = |k: usize| units.get(pc.saturating_add(k)).copied().map(usize::from);
        let size = if op == 0 && matches!(w >> 8, 1..=3) {
            let n = unit(1).ok_or(WriteError::Incomplete)?;
            match w >> 8 {
                1 => n.saturating_mul(2).saturating_add(4),
                2 => n.saturating_mul(4).saturating_add(2),
                _ => {
                    let width = n;
                    let lo = unit(2).ok_or(WriteError::Incomplete)?;
                    let hi = unit(3).ok_or(WriteError::Incomplete)?;
                    let count = lo | (hi << 16);
                    let bytes = width.saturating_mul(count);
                    bytes.div_ceil(2).saturating_add(4)
                }
            }
        } else {
            if is_unused(op) {
                return Err(WriteError::Incomplete);
            }
            let info = OPCODES.get(usize::from(op)).ok_or(WriteError::Incomplete)?;
            f(pc, op)?;
            info.format.units()
        };
        let end = pc.saturating_add(size);
        if end > units.len() {
            return Err(WriteError::Incomplete);
        }
        pc = end;
    }
    Ok(())
}
