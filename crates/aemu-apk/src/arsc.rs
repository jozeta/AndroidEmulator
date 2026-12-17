//! `resources.arsc` (`ResTable` in AOSP `ResourceTypes.h`, read the way
//! `LoadedArsc` in `libs/androidfw/LoadedArsc.cpp` reads it), only as far as
//! needed to turn a resource id into a string:
//! - The table's first string pool is the global pool that `TYPE_STRING`
//!   values index; later pools are ignored, as AOSP does.
//! - Packages hold type-spec and type chunks; a type chunk must come after
//!   its type spec. A type chunk is one configuration of one type, with a
//!   dense (`u32` offsets), `FLAG_OFFSET16` (`u16` offsets / 4) or
//!   `FLAG_SPARSE` (sorted index and offset pairs) entry table.
//! - Without a device configuration to match, the default configuration
//!   (a `ResTable_config` that is all zero after its size field) that has
//!   the entry is used, and only when none has it, the first configuration
//!   in file order. This is the value a device falls back to; file order
//!   alone would let a hand-ordered table put a never-matching decoy
//!   configuration first. `string_values_disagree` tells when other
//!   configurations hold another value. `TYPE_REFERENCE` values are
//!   followed at most `MAX_REF_HOPS` times, which also stops cycles.
//!
//! Parsing only indexes the type chunks (checked headers and entry tables);
//! entries are read when looked up. A lookup costs one probe per
//! configuration of the type, and configurations are capped, so no input
//! makes lookups quadratic.

use std::collections::{HashMap, HashSet};

use crate::AttrValue;
use crate::bytes::Reader;
use crate::strings::StringPool;
use crate::{ApkError, MAX_ARSC_BYTES};

// Chunk types (AOSP `ResourceTypes.h`).
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;

const CHUNK_HEADER: usize = 8;
/// `ResTable_header`: chunk header + package count.
const TABLE_HEADER: usize = 12;
/// `ResTable_package` without `typeIdOffset` (AOSP `kMinPackageSize`).
const PACKAGE_MIN_HEADER: usize = 284;
const TYPE_ID_OFFSET_AT: usize = 284;
/// `ResTable_typeSpec`: chunk header, id, two reserved fields, entry count.
const TYPE_SPEC_HEADER: usize = 16;
/// `ResTable_type` up to and including `config.size` (AOSP
/// `kResTableTypeMinSize`).
const TYPE_MIN_HEADER: usize = 24;
/// `ResTable_type` without its `ResTable_config`.
const TYPE_FIXED_HEADER: usize = 20;

const FLAG_SPARSE: u8 = 0x01;
const FLAG_OFFSET16: u8 = 0x02;
const NO_ENTRY: u32 = 0xFFFF_FFFF;
const NO_ENTRY16: u16 = 0xFFFF;

// `ResTable_entry` flags.
const FLAG_COMPLEX: u16 = 0x0001;
const FLAG_COMPACT: u16 = 0x0008;
/// `ResTable_entry` (full or compact) and `Res_value` are both 8 bytes.
const ENTRY_HEADER: usize = 8;
const VALUE_SIZE: usize = 8;

// `Res_value` data types.
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

/// Most references followed from one id.
/// Most references followed from one id: AOSP `AssetManager2::ResolveReference`
/// (`kMaxIterations` 20, so 21 lookups).
pub(crate) const MAX_REF_HOPS: usize = 20;
/// Most distinct values kept per entry by `entry_info`; past it the entry
/// is `truncated`, which readers treat as incomplete (never a silent drop).
pub(crate) const MAX_ENTRY_VALUES: usize = 64;
/// Most distinct raw (type, data) pairs compared per entry: a crafted table
/// can give one string many pool indexes; past this the entry is
/// `truncated` instead of comparing every one by text.
const MAX_ENTRY_RAW: usize = 4 * MAX_ENTRY_VALUES;

/// What `ResourceTable::entry_info` found for one id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EntryInfo {
    /// The default configuration's simple value, else the first
    /// configuration's (as `value` picks it). `None` when that entry is
    /// damaged or a map, or no configuration has the entry.
    pub default: Option<(u8, u32)>,
    /// Every distinct simple value over all configurations.
    pub all: Vec<(u8, u32)>,
    /// Configurations that have the entry.
    pub configs: u32,
    /// More distinct values than `MAX_ENTRY_VALUES`: `all` is incomplete.
    pub truncated: bool,
    /// No default (all-zero) configuration has the entry, so a device
    /// whose configuration matches none of the others doesn't find it
    /// (`AssetManager2::FindEntry` fails, and `ResolveReference` leaves the
    /// value as the reference to it). Also true when no configuration has
    /// it.
    pub may_be_missing: bool,
    /// Some configuration's entry is a map (`GetResource` with
    /// `may_be_bag` gives a reference to the entry itself,
    /// AssetManager2.cpp:1183-1191) or is damaged: a device in that
    /// configuration keeps the reference.
    pub unreadable: bool,
    /// The table has no type of the id's package (a framework `@android:`
    /// resource, a shared library): the device has values this table
    /// doesn't, so nothing about the id is known here.
    pub foreign: bool,
    /// The configuration bits of the entry's type-spec flags
    /// (`ResTable_typeSpec` entry flags, which `AssetManager2::FindEntry`
    /// ORs into the value's changing configurations; only the bits
    /// `ActivityInfo.activityInfoConfigNativeToJava` maps, so not
    /// `SPEC_PUBLIC` or `SPEC_STAGED_API`).
    pub spec_config: u32,
    /// More than one package chunk has the id's package id. Every chunk's
    /// configurations and type-spec flags are read, but `LoadedArsc`'s
    /// handling of such tables isn't confirmed here, so the read is
    /// incomplete.
    pub shared_package: bool,
}

/// The native configuration bits `ActivityInfo.CONFIG_NATIVE_BITS` maps
/// (18 of them); the high spec bits are not configurations.
const SPEC_CONFIG_MASK: u32 = 0x0003_FFFF;
/// Most type chunks (configurations of all types) in one table. Real apps
/// have a few thousand; the cap bounds what one lookup can cost.
const MAX_TYPE_CHUNKS: usize = 65_536;
/// Most entries in one type chunk (AOSP refuses more).
const MAX_TYPE_ENTRIES: u32 = 0xFFFF;
/// Most type specs kept per type (over every package chunk with its id).
const MAX_SPECS_PER_TYPE: usize = 64;

/// A resource table, indexed for string lookups.
pub struct ResourceTable {
    bytes: Vec<u8>,
    strings: StringPool,
    /// (package id << 8 | type id) -> its configurations, in file order.
    types: HashMap<u16, Vec<TypeChunk>>,
    /// (package id << 8 | type id) -> every type spec's entry flags, over
    /// every package chunk with that id: (position, count). At most
    /// `MAX_SPECS_PER_TYPE`; past it the type is in `spec_overflow`.
    specs: HashMap<u16, Vec<(usize, u32)>>,
    /// Types with more type specs than `MAX_SPECS_PER_TYPE`: every entry
    /// counts as changing with the configuration.
    spec_overflow: HashSet<u16>,
    /// Package ids that more than one package chunk has.
    shared_packages: HashSet<u8>,
}

impl std::fmt::Debug for ResourceTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceTable")
            .field("bytes", &self.bytes.len())
            .field("types", &self.types.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    Dense,
    Offset16,
    Sparse,
}

/// One checked type chunk; positions are in the table's bytes. The entry
/// table at `offsets` holds `count` items and ends before `entries`, which
/// is inside the chunk.
#[derive(Debug, Clone, Copy)]
struct TypeChunk {
    end: usize,
    offsets: usize,
    count: u32,
    entries: usize,
    layout: Layout,
    /// The configuration is all zero after its size field.
    is_default: bool,
}

/// A chunk header, checked against the bytes from `pos` to `end`.
struct Chunk {
    kind: u16,
    header: usize,
    len: usize,
}

fn chunk_at(r: &Reader<'_>, pos: usize, end: usize) -> Result<Chunk, ApkError> {
    let mut h = r.at(pos)?;
    let kind = h.u16()?;
    let header = usize::from(h.u16()?);
    let len = h.u32()? as usize;
    // AOSP `ChunkIterator`: aligned, header at least 8, size at least the
    // header and inside what is left.
    if pos & 3 != 0 || header < CHUNK_HEADER || len < header || len > end - pos {
        return Err(r.err(pos));
    }
    Ok(Chunk { kind, header, len })
}

/// Parses `resources.arsc` (at most `MAX_ARSC_BYTES`).
pub fn parse_arsc(bytes: &[u8]) -> Result<ResourceTable, ApkError> {
    if bytes.len() > MAX_ARSC_BYTES {
        return Err(ApkError::TooLarge("resources.arsc"));
    }
    let file = Reader::new(bytes, "resource table header");
    let mut h = file;
    let kind = h.u16()?;
    let header = usize::from(h.u16()?);
    let size = h.u32()? as usize;
    let package_count = h.u32()?;
    if kind != RES_TABLE_TYPE || header < TABLE_HEADER || size < header {
        return Err(file.err(0));
    }
    let table = bytes.get(..size).ok_or(file.err(4))?;
    let r = Reader::new(table, "resource table");
    let mut strings: Option<StringPool> = None;
    let mut types: HashMap<u16, Vec<TypeChunk>> = HashMap::new();
    let mut specs: HashMap<u16, Vec<(usize, u32)>> = HashMap::new();
    let mut spec_overflow = HashSet::new();
    let mut package_ids = HashSet::new();
    let mut shared_packages = HashSet::new();
    let mut type_chunks = 0usize;
    let mut packages = 0u32;
    let mut pos = header;
    while pos < size {
        let c = chunk_at(&r, pos, size)?;
        let body = table.get(pos..pos + c.len).ok_or(r.err(pos))?;
        match c.kind {
            RES_STRING_POOL_TYPE if strings.is_none() => {
                strings = Some(StringPool::parse(body).map_err(|e| e.shifted(pos))?);
            }
            RES_TABLE_PACKAGE_TYPE => {
                packages += 1;
                if packages > package_count {
                    return Err(ApkError::Malformed {
                        part: "resource table (more packages than declared)",
                        offset: pos as u64,
                    });
                }
                let id = parse_package(
                    table,
                    pos,
                    &c,
                    &mut types,
                    &mut specs,
                    &mut spec_overflow,
                    &mut type_chunks,
                )?;
                if !package_ids.insert(id) {
                    shared_packages.insert(id);
                }
            }
            _ => {} // Later string pools and unknown chunks are skipped.
        }
        pos += c.len;
    }
    Ok(ResourceTable {
        bytes: table.to_vec(),
        strings: strings.unwrap_or_default(),
        types,
        specs,
        spec_overflow,
        shared_packages,
    })
}

/// Indexes the type chunks of the package chunk at `pos`; returns its
/// package id. Several package chunks with one id are all kept, as
/// `AssetManager2` puts every package of that id into one package group
/// (AssetManager2.cpp:207-235) and ORs every package's type-spec flags
/// (`FindEntryInternal`, 944-948). Every type spec is kept, so no flag of
/// any chunk is ignored.
fn parse_package(
    table: &[u8],
    pos: usize,
    c: &Chunk,
    types: &mut HashMap<u16, Vec<TypeChunk>>,
    specs: &mut HashMap<u16, Vec<(usize, u32)>>,
    spec_overflow: &mut HashSet<u16>,
    type_chunks: &mut usize,
) -> Result<u8, ApkError> {
    let r = Reader::new(table, "resource package");
    if c.header < PACKAGE_MIN_HEADER {
        return Err(r.err(pos));
    }
    let id = r.at(pos + CHUNK_HEADER)?.u32()?;
    let type_id_offset = if c.header >= TYPE_ID_OFFSET_AT + 4 {
        r.at(pos + TYPE_ID_OFFSET_AT)?.u32()?
    } else {
        0
    };
    let package = u8::try_from(id).map_err(|_| r.err(pos + CHUNK_HEADER))?;
    if type_id_offset > 255 {
        return Err(r.err(pos + TYPE_ID_OFFSET_AT));
    }
    let end = pos + c.len;
    let mut has_spec = [false; 256];
    let mut at = pos + c.header;
    while at < end {
        let child = chunk_at(&r, at, end)?;
        match child.kind {
            RES_TABLE_TYPE_SPEC_TYPE => {
                let (id, count) = type_spec(&r, at, &child, type_id_offset)?;
                if let Some(seen) = has_spec.get_mut(usize::from(id)) {
                    *seen = true;
                }
                let key = (u16::from(package) << 8) | u16::from(id);
                let list = specs.entry(key).or_default();
                if list.len() < MAX_SPECS_PER_TYPE {
                    list.push((at + child.header, count));
                } else {
                    spec_overflow.insert(key);
                }
            }
            RES_TABLE_TYPE_TYPE => {
                let (id, chunk) = type_chunk(&r, at, &child, type_id_offset)?;
                if !has_spec.get(usize::from(id)).copied().unwrap_or(false) {
                    return Err(ApkError::Malformed {
                        part: "resource type (no type spec before it)",
                        offset: at as u64,
                    });
                }
                *type_chunks += 1;
                if *type_chunks > MAX_TYPE_CHUNKS {
                    return Err(ApkError::TooLarge("resource configurations"));
                }
                let key = (u16::from(package) << 8) | u16::from(id);
                types.entry(key).or_default().push(chunk);
            }
            _ => {} // Type and key string pools, libraries, overlays: unused.
        }
        at += child.len;
    }
    Ok(package)
}

/// The resource type id (1..=255) of a chunk's own id plus the package's
/// type id offset.
fn type_id(r: &Reader<'_>, at: usize, own: u8, offset: u32) -> Result<u8, ApkError> {
    if own == 0 {
        return Err(r.err(at + CHUNK_HEADER));
    }
    u8::try_from(u32::from(own) + offset).map_err(|_| r.err(at + CHUNK_HEADER))
}

/// Checks a type spec chunk; returns its type id and entry count (the
/// flags follow its header).
fn type_spec(r: &Reader<'_>, at: usize, c: &Chunk, offset: u32) -> Result<(u8, u32), ApkError> {
    if c.header < TYPE_SPEC_HEADER {
        return Err(r.err(at));
    }
    let mut h = r.at(at + CHUNK_HEADER)?;
    let own = h.u8()?;
    let _res0 = h.u8()?;
    let _res1 = h.u16()?;
    let count = h.u32()?;
    if (count as usize).saturating_mul(4) > c.len - c.header {
        return Err(r.err(at + 12));
    }
    Ok((type_id(r, at, own, offset)?, count))
}

/// Checks a type chunk's header and entry table (AOSP `VerifyResTableType`).
fn type_chunk(
    r: &Reader<'_>,
    at: usize,
    c: &Chunk,
    offset: u32,
) -> Result<(u8, TypeChunk), ApkError> {
    if c.header < TYPE_MIN_HEADER {
        return Err(r.err(at));
    }
    let mut h = r.at(at + CHUNK_HEADER)?;
    let own = h.u8()?;
    let flags = h.u8()?;
    let _reserved = h.u16()?;
    let count = h.u32()?;
    let entries_start = h.u32()? as usize;
    let config_size = h.u32()? as usize;
    let id = type_id(r, at, own, offset)?;
    if config_size < 4 || TYPE_FIXED_HEADER.saturating_add(config_size) > c.header {
        return Err(r.err(at + TYPE_FIXED_HEADER));
    }
    let is_default = r
        .at(at + TYPE_MIN_HEADER)?
        .slice(config_size - 4)?
        .iter()
        .all(|b| *b == 0);
    if count > MAX_TYPE_ENTRIES {
        return Err(r.err(at + 12));
    }
    let (layout, width) = if flags & FLAG_SPARSE != 0 {
        (Layout::Sparse, 4)
    } else if flags & FLAG_OFFSET16 != 0 {
        (Layout::Offset16, 2)
    } else {
        (Layout::Dense, 4)
    };
    let table_len = count as usize * width;
    if entries_start & 3 != 0
        || entries_start > c.len
        || entries_start < c.header
        || entries_start - c.header < table_len
    {
        return Err(r.err(at + 16));
    }
    Ok((
        id,
        TypeChunk {
            end: at + c.len,
            offsets: at + c.header,
            count,
            entries: at + entries_start,
            layout,
            is_default,
        },
    ))
}

impl ResourceTable {
    /// The string a resource id names, following references at most
    /// `MAX_REF_HOPS` times. `None` when the id is missing, is not a string
    /// (or a reference to one), its entry is damaged, or the hops run out.
    pub fn string_value(&self, id: u32) -> Option<&str> {
        let mut id = id;
        for _ in 0..=MAX_REF_HOPS {
            let (kind, data) = self.value(id)?;
            match kind {
                TYPE_STRING => return self.strings.get(data),
                TYPE_REFERENCE => id = data,
                _ => return None,
            }
        }
        None
    }

    /// True when two configurations hold different values for `id`, or for
    /// an id its value refers to (the chain `string_value` follows). Strings
    /// are compared by text, other values by type and data; damaged and map
    /// entries are skipped. Costs one pass over the configurations per hop.
    pub fn string_values_disagree(&self, id: u32) -> bool {
        let mut id = id;
        for _ in 0..=MAX_REF_HOPS {
            let mut first: Option<(u8, u32)> = None;
            for v in self.values(id) {
                match first {
                    None => first = Some(v),
                    Some(f) if !self.same_value(f, v) => return true,
                    Some(_) => {}
                }
            }
            match self.value(id) {
                Some((TYPE_REFERENCE, next)) => id = next,
                _ => return false,
            }
        }
        false
    }

    /// One pass over the configurations of `id`'s type: the value a device
    /// with no special configuration gets (as `value`), every distinct value
    /// (at most `MAX_ENTRY_VALUES`), and how many configurations have the
    /// entry (more than one means `TypedArray` sees it as changing with the
    /// configuration). Used by `resolve::Resolver`, which memoizes it.
    pub(crate) fn entry_info(&self, id: u32) -> EntryInfo {
        let (chunks, index, r) = self.configs(id);
        let mut info = EntryInfo::default();
        let package = (id >> 24) as u8;
        if !self.types.keys().any(|k| (k >> 8) as u8 == package) {
            info.foreign = true;
            return info;
        }
        // (first default configuration's value, first configuration's value)
        let mut default = None;
        let mut first = None;
        let mut raw = HashSet::new();
        for c in chunks {
            let Some(at) = entry_offset(&r, c, index) else {
                continue;
            };
            info.configs = info.configs.saturating_add(1);
            let v = entry_value(&r, c, at);
            if first.is_none() {
                first = Some(v);
            }
            if c.is_default && default.is_none() {
                default = Some(v);
            }
            let Some(v) = v else {
                info.unreadable = true;
                continue;
            };
            if info.truncated || !raw.insert(v) {
                continue;
            }
            if raw.len() > MAX_ENTRY_RAW {
                info.truncated = true;
            } else if !info.all.iter().any(|w| self.same_value(*w, v)) {
                if info.all.len() < MAX_ENTRY_VALUES {
                    info.all.push(v);
                } else {
                    info.truncated = true;
                }
            }
        }
        info.may_be_missing = default.is_none();
        info.default = default.or(first).flatten();
        info.spec_config = self.spec_flags(id) & SPEC_CONFIG_MASK;
        info.shared_package = self.shared_packages.contains(&package);
        info
    }

    /// The type-spec flags of `id`'s entry, ORed over every type spec of
    /// its type in every package chunk with its id (0 without a spec
    /// entry; every bit past `MAX_SPECS_PER_TYPE`).
    fn spec_flags(&self, id: u32) -> u32 {
        let key = (id >> 16) as u16;
        if self.spec_overflow.contains(&key) {
            return u32::MAX;
        }
        let index = id & 0xFFFF;
        let r = Reader::new(&self.bytes, "resource type spec");
        self.specs
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|&&(_, count)| index < count)
            .map(|&(at, _)| {
                r.at(at + 4 * index as usize)
                    .and_then(|mut h| h.u32())
                    .unwrap_or(0)
            })
            .fold(0, |a, f| a | f)
    }

    /// Package ids that more than one package chunk has, ascending.
    pub(crate) fn shared_packages(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.shared_packages.iter().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// A simple value as the typed attribute value it stands for (a
    /// reference stays `Ref`).
    pub(crate) fn typed(&self, (kind, data): (u8, u32)) -> AttrValue {
        match kind {
            TYPE_REFERENCE => AttrValue::Ref(data),
            TYPE_STRING => match self.strings.get(data) {
                Some(s) => AttrValue::Str(s.to_string()),
                None => AttrValue::Other { kind, data },
            },
            TYPE_INT_DEC => AttrValue::Int(i64::from(data as i32)),
            TYPE_INT_HEX => AttrValue::Int(i64::from(data)),
            // aapt writes false as 0 and true as 0xffffffff; any other data
            // stays as it is, since getInt returns the data itself.
            TYPE_INT_BOOLEAN if data == 0 || data == u32::MAX => AttrValue::Bool(data != 0),
            kind => AttrValue::Other { kind, data },
        }
    }

    fn same_value(&self, a: (u8, u32), b: (u8, u32)) -> bool {
        match (a, b) {
            ((TYPE_STRING, x), (TYPE_STRING, y)) => self.strings.get(x) == self.strings.get(y),
            _ => a == b,
        }
    }

    /// The configurations of `id`'s type, with the entry index and a reader.
    fn configs(&self, id: u32) -> (&[TypeChunk], u16, Reader<'_>) {
        let key = (id >> 16) as u16;
        let chunks = self.types.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        let r = Reader::new(&self.bytes, "resource entry");
        (chunks, (id & 0xFFFF) as u16, r)
    }

    /// Every configuration's simple value for `id`, in file order.
    fn values(&self, id: u32) -> impl Iterator<Item = (u8, u32)> + '_ {
        let (chunks, index, r) = self.configs(id);
        chunks.iter().filter_map(move |c| {
            let at = entry_offset(&r, c, index)?;
            entry_value(&r, c, at)
        })
    }

    /// The (data type, data) of `id`'s entry in the first default
    /// configuration that has one, else in the first configuration that has
    /// one. A damaged or map entry there is `None`.
    fn value(&self, id: u32) -> Option<(u8, u32)> {
        let (chunks, index, r) = self.configs(id);
        let mut fallback = None;
        for c in chunks {
            let Some(at) = entry_offset(&r, c, index) else {
                continue;
            };
            if c.is_default {
                return entry_value(&r, c, at);
            }
            if fallback.is_none() {
                fallback = Some((c, at));
            }
        }
        let (c, at) = fallback?;
        entry_value(&r, c, at)
    }
}

/// Where entry `index` starts in `c`, when the configuration has it.
fn entry_offset(r: &Reader<'_>, c: &TypeChunk, index: u16) -> Option<usize> {
    let rel = match c.layout {
        Layout::Dense => {
            if u32::from(index) >= c.count {
                return None;
            }
            let off = r.at(c.offsets + usize::from(index) * 4).ok()?.u32().ok()?;
            if off == NO_ENTRY {
                return None;
            }
            off as usize
        }
        Layout::Offset16 => {
            if u32::from(index) >= c.count {
                return None;
            }
            let off = r.at(c.offsets + usize::from(index) * 2).ok()?.u16().ok()?;
            if off == NO_ENTRY16 {
                return None;
            }
            usize::from(off) * 4
        }
        Layout::Sparse => sparse_offset(r, c, index)? * 4,
    };
    c.entries.checked_add(rel)
}

/// Binary search of a sparse table's (index, offset / 4) pairs, which AOSP
/// requires sorted by index. An unsorted table just misses.
fn sparse_offset(r: &Reader<'_>, c: &TypeChunk, index: u16) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, c.count as usize);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let mut p = r.at(c.offsets + mid * 4).ok()?;
        let idx = p.u16().ok()?;
        let off = p.u16().ok()?;
        match idx.cmp(&index) {
            std::cmp::Ordering::Equal => return Some(usize::from(off)),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    None
}

/// The simple value of the entry at `at` (AOSP `VerifyResTableEntry`): a
/// compact entry holds it inline (type in the flags' high byte); a full
/// entry is followed by a `Res_value`; a map entry has none.
fn entry_value(r: &Reader<'_>, c: &TypeChunk, at: usize) -> Option<(u8, u32)> {
    if at & 3 != 0 || at.checked_add(ENTRY_HEADER)? > c.end {
        return None;
    }
    let mut e = r.at(at).ok()?;
    let size = usize::from(e.u16().ok()?);
    let flags = e.u16().ok()?;
    if flags & FLAG_COMPACT != 0 {
        let data = e.u32().ok()?;
        return Some(((flags >> 8) as u8, data));
    }
    if flags & FLAG_COMPLEX != 0 || size < ENTRY_HEADER {
        return None;
    }
    let value_at = at.checked_add(size)?;
    if value_at.checked_add(VALUE_SIZE)? > c.end {
        return None;
    }
    let mut v = r.at(value_at).ok()?;
    let value_size = usize::from(v.u16().ok()?);
    let _res0 = v.u8().ok()?;
    let kind = v.u8().ok()?;
    let data = v.u32().ok()?;
    (value_size >= VALUE_SIZE).then_some((kind, data))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::MAX_ARSC_BYTES;
    use crate::testxml::pool_chunk;

    #[derive(Debug, Clone, Copy)]
    enum Val {
        /// A full entry with a `Res_value` (type, data).
        Simple(u8, u32),
        /// A compact entry (Android 14) holding (type, data).
        Compact(u8, u32),
        /// A map entry (style, plural), no simple value.
        Complex,
    }

    const STR: u8 = 0x03;
    const REF: u8 = 0x01;
    const INT: u8 = 0x10;

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Layout {
        Dense,
        Offset16,
        Sparse,
    }

    /// One configuration of a type: its layout and the value of each entry
    /// index (`None` = no entry).
    type Config = (Layout, Vec<Option<Val>>);

    fn entry_bytes(v: Val) -> Vec<u8> {
        let mut out = Vec::new();
        match v {
            Val::Simple(t, d) => {
                out.extend_from_slice(&8u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // key
                out.extend_from_slice(&8u16.to_le_bytes());
                out.push(0);
                out.push(t);
                out.extend_from_slice(&d.to_le_bytes());
            }
            Val::Compact(t, d) => {
                out.extend_from_slice(&0u16.to_le_bytes()); // key
                out.extend_from_slice(&(0x0008u16 | (u16::from(t) << 8)).to_le_bytes());
                out.extend_from_slice(&d.to_le_bytes());
            }
            Val::Complex => {
                out.extend_from_slice(&16u16.to_le_bytes());
                out.extend_from_slice(&1u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // key
                out.extend_from_slice(&0u32.to_le_bytes()); // parent
                out.extend_from_slice(&0u32.to_le_bytes()); // count
            }
        }
        out
    }

    fn chunk(kind: u16, header: &[u8], body: &[u8]) -> Vec<u8> {
        let header_size = 8 + header.len();
        let mut out = kind.to_le_bytes().to_vec();
        out.extend_from_slice(&(header_size as u16).to_le_bytes());
        out.extend_from_slice(&((header_size + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(body);
        out
    }

    fn type_chunk(id: u8, config: &Config) -> Vec<u8> {
        type_chunk_mcc(id, config, 0)
    }

    /// A type chunk whose configuration has mobile country code `mcc` (0 is
    /// the default configuration).
    fn type_chunk_mcc(id: u8, config: &Config, mcc: u16) -> Vec<u8> {
        type_chunk_cfg(id, config, mcc, 0)
    }

    /// A type chunk whose configuration has mobile country code `mcc` and
    /// platform version `sdk` (`values-v<sdk>`); both 0 is the default.
    fn type_chunk_cfg(id: u8, config: &Config, mcc: u16, sdk: u16) -> Vec<u8> {
        let (layout, values) = config;
        let mut entries = Vec::new();
        let mut offsets = Vec::new();
        let mut count = 0u32;
        for (i, v) in values.iter().enumerate() {
            let at = v.map(|v| {
                let at = entries.len();
                entries.extend(entry_bytes(v));
                at
            });
            match (layout, at) {
                (Layout::Dense, at) => {
                    offsets.extend_from_slice(&at.map_or(u32::MAX, |a| a as u32).to_le_bytes());
                    count += 1;
                }
                (Layout::Offset16, at) => {
                    offsets.extend_from_slice(&at.map_or(0xFFFF, |a| (a / 4) as u16).to_le_bytes());
                    count += 1;
                }
                (Layout::Sparse, Some(a)) => {
                    offsets.extend_from_slice(&(i as u16).to_le_bytes());
                    offsets.extend_from_slice(&((a / 4) as u16).to_le_bytes());
                    count += 1;
                }
                (Layout::Sparse, None) => {}
            }
        }
        while offsets.len() % 4 != 0 {
            offsets.push(0);
        }
        let flags: u8 = match layout {
            Layout::Dense => 0,
            Layout::Sparse => 0x01,
            Layout::Offset16 => 0x02,
        };
        let config_size = 64usize;
        let header_size = 20 + config_size;
        let mut header = vec![id, flags, 0, 0];
        header.extend_from_slice(&count.to_le_bytes());
        header.extend_from_slice(&((header_size + offsets.len()) as u32).to_le_bytes());
        header.extend_from_slice(&(config_size as u32).to_le_bytes());
        header.extend_from_slice(&mcc.to_le_bytes());
        header.resize(header_size - 8, 0);
        // ResTable_config.sdkVersion is at byte 24 of the configuration,
        // which starts 20 bytes into the header (12 after the chunk header).
        header[12 + 24..12 + 26].copy_from_slice(&sdk.to_le_bytes());
        let mut body = offsets;
        body.extend(entries);
        chunk(0x0201, &header, &body)
    }

    fn spec_chunk(id: u8, count: usize) -> Vec<u8> {
        spec_chunk_flags(id, count, 0)
    }

    /// A type spec whose every entry has `flags`.
    fn spec_chunk_flags(id: u8, count: usize, flags: u32) -> Vec<u8> {
        let mut header = vec![id, 0, 0, 0];
        header.extend_from_slice(&(count as u32).to_le_bytes());
        let body: Vec<u8> = (0..count).flat_map(|_| flags.to_le_bytes()).collect();
        chunk(0x0202, &header, &body)
    }

    fn package(id: u32, types: &[(u8, Vec<Config>)]) -> Vec<u8> {
        let with_mcc: Vec<(u8, Vec<(Config, u16)>)> = types
            .iter()
            .map(|(t, cs)| (*t, cs.iter().map(|c| (c.clone(), 0)).collect()))
            .collect();
        package_mcc(id, &with_mcc)
    }

    fn package_mcc(id: u32, types: &[(u8, Vec<(Config, u16)>)]) -> Vec<u8> {
        let mut header = id.to_le_bytes().to_vec();
        let mut name = [0u8; 256];
        name[..6].copy_from_slice(&[b'a', 0, b'p', 0, b'p', 0]);
        header.extend_from_slice(&name);
        header.extend_from_slice(&[0u8; 20]); // type/key strings, last public, offset
        let mut body = Vec::new();
        for (tid, configs) in types {
            let n = configs.iter().map(|(c, _)| c.1.len()).max().unwrap_or(0);
            body.extend(spec_chunk(*tid, n));
            for (c, mcc) in configs {
                body.extend(type_chunk_mcc(*tid, c, *mcc));
            }
        }
        chunk(0x0200, &header, &body)
    }

    fn table(strings: &[&str], packages: &[Vec<u8>]) -> Vec<u8> {
        let list: Vec<String> = strings.iter().map(|s| s.to_string()).collect();
        let mut body = pool_chunk(&list, true);
        for p in packages {
            body.extend_from_slice(p);
        }
        chunk(0x0002, &(packages.len() as u32).to_le_bytes(), &body)
    }

    /// A table of one package (0x7f) with one type `type_id` whose
    /// configurations (mcc, entries) hold strings; mcc 0 is the default.
    /// Other modules' tests use it.
    pub(crate) fn string_table(type_id: u8, configs: &[(u16, Vec<Option<&str>>)]) -> Vec<u8> {
        let mut strings: Vec<&str> = Vec::new();
        let mut typed = Vec::new();
        for (mcc, entries) in configs {
            let vals = entries
                .iter()
                .map(|e| {
                    e.map(|text| {
                        let i = strings.iter().position(|x| *x == text).unwrap_or_else(|| {
                            strings.push(text);
                            strings.len() - 1
                        });
                        Val::Simple(STR, i as u32)
                    })
                })
                .collect();
            typed.push(((Layout::Dense, vals), *mcc));
        }
        table(&strings, &[package_mcc(0x7f, &[(type_id, typed)])])
    }

    /// A table of one package (0x7f) with one type `type_id` whose
    /// configurations are (sdkVersion, entries as (data type, data)); sdk 0
    /// is the default configuration.
    /// One configuration (its sdkVersion) and its entries' typed values.
    pub(crate) type SdkConfig = (u16, Vec<Option<(u8, u32)>>);

    pub(crate) fn config_table(type_id: u8, configs: &[SdkConfig]) -> Vec<u8> {
        config_table_flags(type_id, &[], configs, 0)
    }

    /// `config_table` with a string pool and every entry's type-spec flags
    /// set to `flags`.
    pub(crate) fn config_table_flags(
        type_id: u8,
        strings: &[&str],
        configs: &[SdkConfig],
        flags: u32,
    ) -> Vec<u8> {
        let n = configs.iter().map(|c| c.1.len()).max().unwrap_or(0);
        let mut body = spec_chunk_flags(type_id, n, flags);
        for (sdk, entries) in configs {
            let vals = entries
                .iter()
                .map(|e| e.map(|(t, d)| Val::Simple(t, d)))
                .collect();
            body.extend(type_chunk_cfg(type_id, &(Layout::Dense, vals), 0, *sdk));
        }
        let mut header = 0x7fu32.to_le_bytes().to_vec();
        header.extend_from_slice(&[0u8; 256]);
        header.extend_from_slice(&[0u8; 20]);
        table(strings, &[chunk(0x0200, &header, &body)])
    }

    /// `config_table_flags` with per-entry type-spec flags (`flags[i]` for
    /// entry i).
    pub(crate) fn config_table_entry_flags(
        type_id: u8,
        strings: &[&str],
        configs: &[SdkConfig],
        flags: &[u32],
    ) -> Vec<u8> {
        let mut header = vec![type_id, 0, 0, 0];
        header.extend_from_slice(&(flags.len() as u32).to_le_bytes());
        let sbody: Vec<u8> = flags.iter().flat_map(|f| f.to_le_bytes()).collect();
        let mut body = chunk(0x0202, &header, &sbody);
        for (sdk, entries) in configs {
            let vals = entries
                .iter()
                .map(|e| e.map(|(t, d)| Val::Simple(t, d)))
                .collect();
            body.extend(type_chunk_cfg(type_id, &(Layout::Dense, vals), 0, *sdk));
        }
        let mut header = 0x7fu32.to_le_bytes().to_vec();
        header.extend_from_slice(&[0u8; 256]);
        header.extend_from_slice(&[0u8; 20]);
        table(strings, &[chunk(0x0200, &header, &body)])
    }

    /// Two package chunks with the same id 0x7f in one table (AssetManager2
    /// puts both in one package group). Each package is (spec flags of
    /// entry 0, its configurations).
    pub(crate) fn two_package_table(
        type_id: u8,
        strings: &[&str],
        packages: &[(u32, Vec<SdkConfig>)],
    ) -> Vec<u8> {
        let mut chunks = Vec::new();
        for (flags, configs) in packages {
            let mut body = spec_chunk_flags(type_id, 1, *flags);
            for (sdk, entries) in configs {
                let vals = entries
                    .iter()
                    .map(|e| e.map(|(t, d)| Val::Simple(t, d)))
                    .collect();
                body.extend(type_chunk_cfg(type_id, &(Layout::Dense, vals), 0, *sdk));
            }
            let mut header = 0x7fu32.to_le_bytes().to_vec();
            header.extend_from_slice(&[0u8; 256]);
            header.extend_from_slice(&[0u8; 20]);
            chunks.push(chunk(0x0200, &header, &body));
        }
        table(strings, &chunks)
    }

    /// A table of one package (0x7f) with one type `type_id` in the default
    /// configuration, entries given as (data type, data) over `strings`.
    pub(crate) fn typed_table(type_id: u8, strings: &[&str], entries: &[(u8, u32)]) -> Vec<u8> {
        let vals = entries
            .iter()
            .map(|(t, d)| Some(Val::Simple(*t, *d)))
            .collect();
        table(
            strings,
            &[package(0x7f, &[(type_id, vec![(Layout::Dense, vals)])])],
        )
    }

    #[test]
    fn entry_info_reads_every_configuration_once() {
        let t = parse_arsc(&sample()).unwrap();
        let info = t.entry_info(0x7f0c_0001);
        // Two default configurations: the first wins.
        assert_eq!(info.configs, 2);
        assert_eq!(info.default, Some((STR, 0)));
        assert_eq!(info.all, vec![(STR, 0), (STR, 1)]);
        assert_eq!(t.typed((STR, 1)), AttrValue::Str("Mon appli".into()));
        assert_eq!(t.typed((REF, 7)), AttrValue::Ref(7));
        assert_eq!(t.typed((0x12, u32::MAX)), AttrValue::Bool(true));
        // Other boolean data stays as it is (getInt returns it).
        assert_eq!(
            t.typed((0x12, 1)),
            AttrValue::Other {
                kind: 0x12,
                data: 1
            }
        );
        assert_eq!(t.typed((0x11, 0xffff_ffff)), AttrValue::Int(0xffff_ffff));
        assert_eq!(
            t.typed((STR, 99)),
            AttrValue::Other {
                kind: STR,
                data: 99
            }
        );
        // No configuration has it: a device doesn't find it.
        let missing = t.entry_info(0x7f0c_0009);
        assert!(missing.all.is_empty() && missing.may_be_missing && !missing.foreign);
        // A map entry has no simple value, and the device keeps the
        // reference.
        let map = t.entry_info(0x7f0c_0004);
        assert_eq!(map.default, None);
        assert!(map.unreadable);
        assert!(!info.may_be_missing && !info.unreadable);
        // Another package's id: nothing is known.
        assert!(t.entry_info(0x0101_0000).foreign);
        // Two package chunks with one id: both specs' flags count.
        let two = parse_arsc(&two_package_table(
            0x02,
            &[],
            &[
                (0, vec![(0, vec![Some((0x12, 0))])]),
                (0x0400, vec![(23, vec![Some((0x12, 0))])]),
            ],
        ))
        .unwrap();
        let e = two.entry_info(0x7f02_0000);
        assert_eq!(e.spec_config, 0x0400);
        assert!(e.shared_package);
        assert_eq!(two.shared_packages(), vec![0x7f]);
        assert!(!t.entry_info(0x7f0c_0001).shared_package);
    }

    fn sample() -> Vec<u8> {
        table(
            &["My app", "Mon appli", "unused"],
            &[package(
                0x7f,
                &[
                    (
                        0x0c,
                        vec![
                            (
                                Layout::Dense,
                                vec![
                                    None,
                                    Some(Val::Simple(STR, 0)),
                                    Some(Val::Simple(REF, 0x7f0c_0001)),
                                    Some(Val::Simple(INT, 5)),
                                    Some(Val::Complex),
                                ],
                            ),
                            (Layout::Dense, vec![None, Some(Val::Simple(STR, 1))]),
                        ],
                    ),
                    (
                        0x02,
                        vec![(Layout::Dense, vec![Some(Val::Simple(STR, 99))])],
                    ),
                ],
            )],
        )
    }

    #[test]
    fn arsc_resolves_string_reference() {
        let t = parse_arsc(&sample()).unwrap();
        // The first configuration that has the entry wins.
        assert_eq!(t.string_value(0x7f0c_0001), Some("My app"));
        // A reference to it resolves through one hop.
        assert_eq!(t.string_value(0x7f0c_0002), Some("My app"));
        // Not strings, or not there.
        assert_eq!(t.string_value(0x7f0c_0000), None);
        assert_eq!(t.string_value(0x7f0c_0003), None);
        assert_eq!(t.string_value(0x7f0c_0004), None);
        assert_eq!(t.string_value(0x7f0c_0005), None);
        assert_eq!(t.string_value(0x7f0c_ffff), None);
        assert_eq!(t.string_value(0x7f0d_0001), None);
        assert_eq!(t.string_value(0x7e0c_0001), None);
        assert_eq!(t.string_value(0x0101_0001), None);
        assert_eq!(t.string_value(0), None);
        // A string index outside the pool.
        assert_eq!(t.string_value(0x7f02_0000), None);
    }

    #[test]
    fn default_configuration_wins_over_earlier_ones() {
        // A decoy configuration (mcc 999, matched by no device) comes first;
        // the default one after it holds what devices show.
        let bytes = table(
            &["safe decoy", "real value", "only decoy"],
            &[package_mcc(
                0x7f,
                &[(
                    0x01,
                    vec![
                        (
                            (
                                Layout::Dense,
                                vec![Some(Val::Simple(STR, 0)), Some(Val::Simple(STR, 2))],
                            ),
                            999,
                        ),
                        ((Layout::Dense, vec![Some(Val::Simple(STR, 1)), None]), 0),
                    ],
                )],
            )],
        );
        let t = parse_arsc(&bytes).unwrap();
        assert_eq!(t.string_value(0x7f01_0000), Some("real value"));
        // No default configuration has entry 1: the first one that has it.
        assert_eq!(t.string_value(0x7f01_0001), Some("only decoy"));
    }

    #[test]
    fn disagreeing_configurations_are_flagged() {
        let cfg = |vals: Vec<Option<Val>>, mcc| ((Layout::Dense, vals), mcc);
        let s = |i: u32| Some(Val::Simple(STR, i));
        let r = |e: u32| Some(Val::Simple(REF, 0x7f01_0000 | e));
        let bytes = table(
            &["a", "b", "a"],
            &[package_mcc(
                0x7f,
                &[(
                    0x01,
                    vec![
                        // 0: "a" / "b" differ; 1: "a" / "a" (same text at
                        // another index); 2: a reference to 0 everywhere;
                        // 3: one configuration only.
                        cfg(vec![s(0), s(0), r(0), s(1)], 0),
                        cfg(vec![s(1), s(2), r(0), None], 310),
                    ],
                )],
            )],
        );
        let t = parse_arsc(&bytes).unwrap();
        assert!(t.string_values_disagree(0x7f01_0000));
        assert!(!t.string_values_disagree(0x7f01_0001));
        // The reference agrees, but what it points at doesn't.
        assert!(t.string_values_disagree(0x7f01_0002));
        assert!(!t.string_values_disagree(0x7f01_0003));
        assert!(!t.string_values_disagree(0x7f01_0009));
        assert!(!t.string_values_disagree(0x7f02_0000));
    }

    #[test]
    fn arsc_sparse_and_offset16_tables() {
        let mut values = vec![None; 300];
        values[7] = Some(Val::Simple(STR, 0));
        values[200] = Some(Val::Compact(STR, 1));
        values[299] = Some(Val::Simple(REF, 0x7f01_0007));
        let bytes = table(
            &["seven", "two hundred"],
            &[package(
                0x7f,
                &[
                    (0x01, vec![(Layout::Sparse, values.clone())]),
                    (0x02, vec![(Layout::Offset16, values.clone())]),
                    (0x03, vec![(Layout::Dense, values)]),
                ],
            )],
        );
        let t = parse_arsc(&bytes).unwrap();
        for ty in [1u32, 2, 3] {
            let id = |e: u32| 0x7f00_0000 | (ty << 16) | e;
            assert_eq!(t.string_value(id(7)), Some("seven"), "type {ty}");
            assert_eq!(t.string_value(id(200)), Some("two hundred"), "type {ty}");
            assert_eq!(t.string_value(id(299)), Some("seven"), "type {ty}");
            assert_eq!(t.string_value(id(8)), None, "type {ty}");
            assert_eq!(t.string_value(id(0)), None, "type {ty}");
            assert_eq!(t.string_value(id(300)), None, "type {ty}");
        }
    }

    #[test]
    fn reference_cycle_stops_after_20_hops() {
        // 1 -> 2 -> 1 (a cycle), an entry pointing at itself, and chains
        // of 20 and 21 references to a string (AOSP kMaxIterations 20).
        let r = |e: u32| Some(Val::Simple(REF, 0x7f01_0000 | e));
        let mut values = vec![
            Some(Val::Simple(STR, 0)), // 0: the string
            r(2),                      // 1 -> 2
            r(1),                      // 2 -> 1
            r(3),                      // 3: points at itself
            r(0),                      // 4: 1 reference
        ];
        // 5..=23: each points at the one before, so entry 4 + k holds k + 1
        // references.
        for e in 5..=24 {
            values.push(r(e - 1));
        }
        let bytes = table(
            &["end"],
            &[package(0x7f, &[(0x01, vec![(Layout::Dense, values)])])],
        );
        let t = parse_arsc(&bytes).unwrap();
        assert_eq!(t.string_value(0x7f01_0001), None);
        assert_eq!(t.string_value(0x7f01_0003), None);
        assert_eq!(t.string_value(0x7f01_0004), Some("end"));
        assert_eq!(t.string_value(0x7f01_0017), Some("end")); // 20 references
        assert_eq!(t.string_value(0x7f01_0018), None); // 21
    }

    #[test]
    fn arsc_follows_aosp_chunk_rules() {
        // The first global string pool wins; a later one is ignored.
        let mut bytes = sample();
        let extra = pool_chunk(&["later".to_string()], true);
        let pool_len = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        let at = 12 + pool_len;
        bytes.splice(at..at, extra.iter().copied());
        let size = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        let t = parse_arsc(&bytes).unwrap();
        assert_eq!(t.string_value(0x7f0c_0001), Some("My app"));

        // A type chunk without its spec before it is damaged.
        let mut body = type_chunk(1, &(Layout::Dense, vec![Some(Val::Simple(STR, 0))]));
        body.extend(spec_chunk(1, 1));
        let mut header = 0x7fu32.to_le_bytes().to_vec();
        header.extend_from_slice(&[0u8; 276]);
        let pkg = chunk(0x0200, &header, &body);
        assert!(matches!(
            parse_arsc(&table(&["a"], &[pkg])),
            Err(ApkError::Malformed { .. })
        ));

        // More packages than the header declares.
        let p = package(0x7f, &[]);
        let mut bytes = table(&["a"], &[p.clone(), p]);
        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            parse_arsc(&bytes),
            Err(ApkError::Malformed { .. })
        ));

        // Not a table.
        assert!(matches!(
            parse_arsc(b"PK\x03\x04"),
            Err(ApkError::Malformed { .. })
        ));
        assert!(matches!(parse_arsc(&[]), Err(ApkError::Malformed { .. })));
    }

    #[test]
    fn arsc_over_64_mib_is_refused() {
        let big = vec![0u8; MAX_ARSC_BYTES + 1];
        assert_eq!(
            parse_arsc(&big).unwrap_err(),
            ApkError::TooLarge("resources.arsc")
        );
    }

    /// Many configurations of one type, none holding the entries looked up:
    /// the worst case for "the first configuration that has the entry".
    fn config_flood(configs: usize) -> Vec<u8> {
        let mut last = vec![None; 4];
        last[3] = Some(Val::Simple(REF, 0x7f01_0002));
        last[2] = Some(Val::Simple(REF, 0x7f01_0001));
        last[1] = Some(Val::Simple(REF, 0x7f01_0000));
        last[0] = Some(Val::Simple(STR, 0));
        let mut list: Vec<Config> = (0..configs - 1)
            .map(|_| (Layout::Dense, vec![None; 4]))
            .collect();
        list.push((Layout::Dense, last));
        table(&["deep"], &[package(0x7f, &[(0x01, list)])])
    }

    #[test]
    fn crafted_config_flood_resolves_quickly() {
        let bytes = config_flood(MAX_TYPE_CHUNKS);
        let start = Instant::now();
        let t = parse_arsc(&bytes).unwrap();
        for i in 0..50u32 {
            // Three hops through every configuration each.
            assert_eq!(t.string_value(0x7f01_0003), Some("deep"));
            assert_eq!(t.string_value(0x7f01_0004 + i), None);
        }
        let took = start.elapsed();
        assert!(
            took < Duration::from_secs(5),
            "{took:?} for {} bytes",
            bytes.len()
        );
        // One more configuration is over the cap.
        assert_eq!(
            parse_arsc(&config_flood(MAX_TYPE_CHUNKS + 1)).unwrap_err(),
            ApkError::TooLarge("resource configurations")
        );
    }

    #[test]
    fn crafted_chunk_flood_parses_quickly() {
        // 8 MiB of the smallest unknown chunks inside a package.
        let n = (8 << 20) / 8;
        let mut body = Vec::with_capacity(n * 8);
        for _ in 0..n {
            body.extend_from_slice(&0x0299u16.to_le_bytes());
            body.extend_from_slice(&8u16.to_le_bytes());
            body.extend_from_slice(&8u32.to_le_bytes());
        }
        let mut header = 0x7fu32.to_le_bytes().to_vec();
        header.extend_from_slice(&[0u8; 276]);
        let pkg = chunk(0x0200, &header, &body);
        let bytes = table(&["a"], &[pkg]);
        let start = Instant::now();
        let t = parse_arsc(&bytes).unwrap();
        assert_eq!(t.string_value(0x7f01_0000), None);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn arsc_truncated_at_every_offset_never_panics() {
        let bytes = sample();
        for len in 0..bytes.len() {
            let mut cut = bytes[..len].to_vec();
            let _ = parse_arsc(&cut);
            if cut.len() >= 8 {
                let l = cut.len() as u32;
                cut[4..8].copy_from_slice(&l.to_le_bytes());
                if let Ok(t) = parse_arsc(&cut) {
                    for e in 0..6 {
                        let _ = t.string_value(0x7f0c_0000 | e);
                    }
                }
            }
        }
    }

    /// xorshift64, so the inputs are the same on every run.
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

    #[test]
    fn arsc_random_bytes_never_panic() {
        let start = Instant::now();
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut values = vec![None; 40];
        values[3] = Some(Val::Simple(STR, 0));
        values[9] = Some(Val::Compact(REF, 0x7f01_0003));
        values[30] = Some(Val::Simple(REF, 0x7f02_0009));
        let valid = table(
            &["a", "b"],
            &[package(
                0x7f,
                &[
                    (0x01, vec![(Layout::Sparse, values.clone())]),
                    (0x02, vec![(Layout::Offset16, values.clone())]),
                    (0x03, vec![(Layout::Dense, values)]),
                ],
            )],
        );
        for i in 0..20_000 {
            let input: Vec<u8> = match i % 3 {
                0 => (0..rng.below(4097)).map(|_| rng.next() as u8).collect(),
                1 => {
                    let n = rng.below(4085);
                    let mut v = vec![0x02, 0x00, 0x0C, 0x00];
                    v.extend_from_slice(&((n + 12) as u32).to_le_bytes());
                    v.extend_from_slice(&1u32.to_le_bytes());
                    v.extend((0..n).map(|_| rng.next() as u8));
                    v
                }
                _ => {
                    let mut v = valid.clone();
                    for _ in 0..1 + rng.below(8) {
                        let at = rng.below(v.len());
                        v[at] = match rng.below(4) {
                            0 => 0xFF,
                            1 => 0x00,
                            2 => 0x80,
                            _ => rng.next() as u8,
                        };
                    }
                    v
                }
            };
            if let Ok(t) = parse_arsc(&input) {
                for _ in 0..8 {
                    let id = 0x7f00_0000 | ((1 + rng.below(3) as u32) << 16) | rng.below(48) as u32;
                    let _ = t.string_value(id);
                }
            }
        }
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
