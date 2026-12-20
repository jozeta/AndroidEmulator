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
//!
//! Names (P-2): each package header's `typeStrings` (offset 268) and
//! `keyStrings` (276) point at its type and key string pools; only where
//! they are are kept at parse time, and a bad pool just leaves names
//! unknown. `string_resources` and `named_values` decode them on request
//! and walk every type chunk's entry table once (no lookups), reading each
//! entry's key (a full entry's `u32` at offset 4, a compact entry's `u16`),
//! within a count, a text cap and a work limit. `string_resources` also
//! reads bag (map) entries' items (`ResTable_map`: a name and a
//! `Res_value`), each checked against the chunk's end, at most
//! `MAX_BAG_ITEMS` per bag.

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
/// `ResTable_package.typeStrings` and `keyStrings`: offsets from the package
/// chunk's start to its type and key string pools.
const TYPE_STRINGS_AT: usize = 268;
const KEY_STRINGS_AT: usize = 276;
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
    /// Each package chunk's type and key pools, in file order; a type
    /// chunk's `package` indexes it. Decoded only when names are asked for.
    packages: Vec<PackageNames>,
}

/// Where a package chunk's type and key string pools are in the table's
/// bytes, as (position, length); `None` when the package has none or its
/// offset doesn't point at a string pool chunk inside the package.
#[derive(Debug, Clone, Copy, Default)]
struct PackageNames {
    types: Option<(usize, usize)>,
    keys: Option<(usize, usize)>,
}

/// A package's decoded name pools (a pool that doesn't parse is `None`).
struct NamePools {
    types: Option<StringPool>,
    keys: Option<StringPool>,
}

impl NamePools {
    /// The name of the type whose own id (before the package's type id
    /// offset) is `own`: entry `own - 1` of the type pool, as `LoadedArsc`
    /// reads it.
    fn type_name(&self, own: u8) -> Option<&str> {
        self.types.as_ref()?.get(u32::from(own).checked_sub(1)?)
    }

    fn key_name(&self, key: u32) -> Option<&str> {
        self.keys.as_ref()?.get(key)
    }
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
    /// The package chunk it is in (an index into `ResourceTable::packages`).
    package: usize,
    /// The chunk's own type id, before the package's type id offset.
    own: u8,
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
    let mut ix = PackageIndex::default();
    let mut package_ids = HashSet::new();
    let mut shared_packages = HashSet::new();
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
                let id = parse_package(table, pos, &c, &mut ix)?;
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
        types: ix.types,
        specs: ix.specs,
        spec_overflow: ix.spec_overflow,
        shared_packages,
        packages: ix.names,
    })
}

/// What `parse_package` fills in, over every package chunk.
#[derive(Default)]
struct PackageIndex {
    types: HashMap<u16, Vec<TypeChunk>>,
    specs: HashMap<u16, Vec<(usize, u32)>>,
    spec_overflow: HashSet<u16>,
    /// Type chunks so far, against `MAX_TYPE_CHUNKS`.
    type_chunks: usize,
    names: Vec<PackageNames>,
}

/// The string pool chunk a package header's `typeStrings` or `keyStrings`
/// offset (from the package chunk's start) points at, as (position,
/// length) in the table, when it is a whole string pool chunk inside the
/// package. Anything else is `None`: names are optional, so a bad pool
/// never refuses the table.
fn name_pool(r: &Reader<'_>, pos: usize, c: &Chunk, field: usize) -> Option<(usize, usize)> {
    let off = r.at(pos.checked_add(field)?).ok()?.u32().ok()? as usize;
    if off < c.header || off >= c.len {
        return None;
    }
    let at = pos.checked_add(off)?;
    let pool = chunk_at(r, at, pos.checked_add(c.len)?).ok()?;
    (pool.kind == RES_STRING_POOL_TYPE).then_some((at, pool.len))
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
    ix: &mut PackageIndex,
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
    let names_at = ix.names.len();
    ix.names.push(PackageNames {
        types: name_pool(&r, pos, c, TYPE_STRINGS_AT),
        keys: name_pool(&r, pos, c, KEY_STRINGS_AT),
    });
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
                let list = ix.specs.entry(key).or_default();
                if list.len() < MAX_SPECS_PER_TYPE {
                    list.push((at + child.header, count));
                } else {
                    ix.spec_overflow.insert(key);
                }
            }
            RES_TABLE_TYPE_TYPE => {
                let (id, mut chunk) = type_chunk(&r, at, &child, type_id_offset)?;
                chunk.package = names_at;
                if !has_spec.get(usize::from(id)).copied().unwrap_or(false) {
                    return Err(ApkError::Malformed {
                        part: "resource type (no type spec before it)",
                        offset: at as u64,
                    });
                }
                ix.type_chunks += 1;
                if ix.type_chunks > MAX_TYPE_CHUNKS {
                    return Err(ApkError::TooLarge("resource configurations"));
                }
                let key = (u16::from(package) << 8) | u16::from(id);
                ix.types.entry(key).or_default().push(chunk);
            }
            // Type and key string pools (found through the header above),
            // libraries, overlays.
            _ => {}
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
            // Set by `parse_package`.
            package: 0,
            own,
        },
    ))
}

/// Most string resources (id and value pairs) the code index takes from one
/// app (decision 15).
pub const MAX_RES_STRINGS: usize = 200_000;
/// Most bytes of text (values and names) one `string_resources` or
/// `named_values` call keeps; past it the list is cut.
const MAX_RES_TEXT: usize = 64 << 20;
/// Work allowed per `string_resources` or `named_values` call, on top of
/// `RES_WORK_PER_BYTE` per table byte: one unit per entry slot visited and
/// per byte of text compared, so a table that points many entries at one
/// long string can't make the listing slow.
const RES_WORK_BASE: u64 = 256 << 20;
const RES_WORK_PER_BYTE: u64 = 8;

// More `Res_value` data types, for the raw value text.
const TYPE_NULL: u8 = 0x00;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_FRACTION: u8 = 0x06;
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
const TYPE_FIRST_COLOR: u8 = 0x1c;
const TYPE_LAST_COLOR: u8 = 0x1f;
/// `Res_value::DATA_NULL_EMPTY`: `@empty`.
const DATA_NULL_EMPTY: u32 = 1;

/// One string value of a resource in some configuration (decision 15 as
/// amended: every type, plain entries and bag items alike). `type_name` is
/// the type pool's name (`string`, `array`, `plurals`, `style` …) and
/// `name` the entry's key from the key pool, each `None` when it can't be
/// read; `item` is a bag item's name (`2` for an array index, `one` for a
/// plural quantity, the attribute id in hex for a style item), `None` for a
/// plain entry. The texts come from the APK: display cleans them.
#[derive(Clone, PartialEq, Eq)]
pub struct ResString {
    pub id: u32,
    pub type_name: Option<String>,
    pub name: Option<String>,
    pub item: Option<String>,
    pub value: String,
}

/// Most items read from one bag (map) entry; past it the listing is marked
/// cut.
pub const MAX_BAG_ITEMS: usize = 65_536;

impl std::fmt::Debug for ResString {
    // Lengths only: values can be secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResString")
            .field("id", &format_args!("{:#010x}", self.id))
            .field("type_len", &self.type_name.as_ref().map(String::len))
            .field("name_len", &self.name.as_ref().map(String::len))
            .field("item_len", &self.item.as_ref().map(String::len))
            .field("value_len", &self.value.len())
            .finish()
    }
}

impl ResString {
    /// `@<type>/<name>`, or `@0x7f0c0001` when either name is unknown,
    /// then `[<item>]` for a bag item: `@string/app_name`,
    /// `@array/pins[2]`, `@plurals/songs[one]`.
    pub fn label(&self) -> String {
        let mut out = match (&self.type_name, &self.name) {
            (Some(t), Some(name)) => format!("@{t}/{name}"),
            _ => format!("@{:#010x}", self.id),
        };
        if let Some(item) = &self.item {
            out.push('[');
            out.push_str(item);
            out.push(']');
        }
        out
    }
}

/// The id and names of the entry being listed.
struct Named<'p> {
    id: u32,
    type_name: Option<&'p str>,
    name: Option<&'p str>,
}

/// `string_resources`' state: what is kept, the dedup set, the caps.
struct Listing<'t> {
    table: &'t ResourceTable,
    work: Work,
    /// (id, bag item name or none, value text) already listed.
    seen: HashSet<(u32, Option<u32>, &'t str)>,
    out: Vec<ResString>,
    kept: usize,
    max: usize,
}

impl Listing<'_> {
    /// Lists global-pool string `data` as `entry`'s value (or its bag item
    /// `item`), once per (id, item, text). False when a cap or the work
    /// limit stops the listing.
    fn add(&mut self, entry: &Named<'_>, item: Option<u32>, data: u32) -> bool {
        let Some(value) = self.table.strings.get(data) else {
            return true;
        };
        if !self.work.charge(value.len()) {
            return false;
        }
        if self.seen.contains(&(entry.id, item, value)) {
            return true;
        }
        let item_text = item.map(item_label);
        let cost = value
            .len()
            .saturating_add(entry.name.map_or(0, str::len))
            .saturating_add(entry.type_name.map_or(0, str::len))
            .saturating_add(item_text.as_ref().map_or(0, String::len));
        if self.out.len() >= self.max || self.kept.saturating_add(cost) > MAX_RES_TEXT {
            return false;
        }
        self.kept += cost;
        self.seen.insert((entry.id, item, value));
        self.out.push(ResString {
            id: entry.id,
            type_name: entry.type_name.map(str::to_string),
            name: entry.name.map(str::to_string),
            item: item_text,
            value: value.to_string(),
        });
        true
    }
}

/// A bag item's name as `ResString::item` shows it: an array index
/// (`Res_MAKEARRAY`), a plural quantity (`ResTable_map::ATTR_OTHER` …
/// `ATTR_MANY`), else the attribute id in hex (style items).
fn item_label(name: u32) -> String {
    const ARRAY: u32 = 0x0200_0000;
    match name {
        0x0100_0004 => "other".to_string(),
        0x0100_0005 => "zero".to_string(),
        0x0100_0006 => "one".to_string(),
        0x0100_0007 => "two".to_string(),
        0x0100_0008 => "few".to_string(),
        0x0100_0009 => "many".to_string(),
        n if n & 0xFFFF_0000 == ARRAY => (n & 0xFFFF).to_string(),
        n => format!("{n:#010x}"),
    }
}

/// The work spent by one listing, against its limit.
struct Work {
    used: u64,
    limit: u64,
}

impl Work {
    /// Charges `n` units; false once the limit is passed.
    fn charge(&mut self, n: usize) -> bool {
        self.used = self.used.saturating_add(n as u64);
        self.used <= self.limit
    }
}

impl ResourceTable {
    /// Every string value of every resource, in every type (decision 15 as
    /// amended in fix round 1; not only `@string`): a plain entry whose
    /// value is a string, and every string item of a bag (`string-array`,
    /// `plurals`, `array`, `style` …), at most `MAX_BAG_ITEMS` items per
    /// bag. Each distinct (id, item, text) once, ordered by id, then by
    /// configuration in file order, then by item. References aren't listed
    /// (their target is). At most `max`. The flag is true when the list was
    /// cut: by `max`, a bag past `MAX_BAG_ITEMS`, the text cap or the work
    /// limit.
    pub fn string_resources(&self, max: usize) -> (Vec<ResString>, bool) {
        let pools = self.name_pools();
        let r = Reader::new(&self.bytes, "resource entry");
        let mut list = Listing {
            table: self,
            work: self.work(),
            seen: HashSet::new(),
            out: Vec::new(),
            kept: 0,
            max,
        };
        let mut cut = false;
        for (key, c) in self.chunks_in_order() {
            let names = pools.get(c.package);
            let type_name = names.and_then(|n| n.type_name(c.own));
            for (index, at) in slots(r, c) {
                if !list.work.charge(1) {
                    return (sorted(list.out), true);
                }
                let id = (u32::from(key) << 16) | u32::from(index);
                let entry = Named {
                    id,
                    type_name,
                    name: entry_key(&r, c, at).and_then(|k| names?.key_name(k)),
                };
                if let Some((kind, data)) = entry_value(&r, c, at) {
                    if kind == TYPE_STRING && !list.add(&entry, None, data) {
                        return (sorted(list.out), true);
                    }
                    continue;
                }
                let Some((first, count)) = bag_items(&r, c, at) else {
                    continue;
                };
                if count as usize > MAX_BAG_ITEMS {
                    cut = true;
                }
                for i in 0..(count as usize).min(MAX_BAG_ITEMS) {
                    if !list.work.charge(1) {
                        return (sorted(list.out), true);
                    }
                    let Some((name, kind, data)) = bag_item(&r, c, first, i) else {
                        // Past the chunk: the rest of a lying count.
                        break;
                    };
                    if kind == TYPE_STRING && !list.add(&entry, Some(name), data) {
                        return (sorted(list.out), true);
                    }
                }
            }
        }
        (sorted(list.out), cut)
    }

    /// Every entry of every type, for the Resources tab: (id, `type/key`
    /// when both names can be read, the raw value as text). Each distinct
    /// value of an id is listed once, ordered by id and then by
    /// configuration in file order. Strings are their text, references
    /// `@0x7f…`, attributes `?0x7f…`, colors `#aarrggbb`, maps `(map)`, and
    /// an entry that can't be read `(unreadable)`. At most `max` items, the
    /// text cap and the work limit; a cut list is shorter than the table.
    pub fn named_values(&self, max: usize) -> Vec<(u32, Option<String>, String)> {
        let pools = self.name_pools();
        let r = Reader::new(&self.bytes, "resource entry");
        let mut work = self.work();
        let mut seen: HashSet<(u32, std::borrow::Cow<'_, str>)> = HashSet::new();
        let mut out = Vec::new();
        let mut kept = 0usize;
        'all: for (key, c) in self.chunks_in_order() {
            let names = pools.get(c.package);
            let type_name = names.and_then(|n| n.type_name(c.own));
            for (index, at) in slots(r, c) {
                if !work.charge(1) {
                    break 'all;
                }
                let id = (u32::from(key) << 16) | u32::from(index);
                let text = self.raw_text(&r, c, at);
                if !work.charge(text.len()) {
                    break 'all;
                }
                // A clone of a borrowed text is a pointer; owned texts
                // (numbers, references) are short.
                if seen.contains(&(id, text.clone())) {
                    continue;
                }
                let name = type_name
                    .zip(entry_key(&r, c, at).and_then(|k| names.and_then(|n| n.key_name(k))));
                let cost = text
                    .len()
                    .saturating_add(name.map_or(0, |(t, k)| t.len() + 1 + k.len()));
                if out.len() >= max || kept.saturating_add(cost) > MAX_RES_TEXT {
                    break 'all;
                }
                kept += cost;
                out.push((id, name.map(|(t, k)| format!("{t}/{k}")), text.to_string()));
                seen.insert((id, text));
            }
        }
        out.sort_by_key(|v| v.0);
        out
    }

    /// The raw value of the entry at `at` as text (see `named_values`).
    fn raw_text(&self, r: &Reader<'_>, c: &TypeChunk, at: usize) -> std::borrow::Cow<'_, str> {
        use std::borrow::Cow;
        let Some((kind, data)) = entry_value(r, c, at) else {
            return Cow::Borrowed(if entry_is_map(r, c, at) {
                "(map)"
            } else {
                "(unreadable)"
            });
        };
        Cow::Owned(match kind {
            TYPE_STRING => match self.strings.get(data) {
                Some(s) => return Cow::Borrowed(s),
                None => format!("(string {data} missing)"),
            },
            TYPE_NULL if data == DATA_NULL_EMPTY => "@empty".to_string(),
            TYPE_NULL => "@null".to_string(),
            TYPE_REFERENCE if data == 0 => "@null".to_string(),
            TYPE_REFERENCE => format!("@{data:#010x}"),
            TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => format!("?{data:#010x}"),
            TYPE_DYNAMIC_REFERENCE => format!("@{data:#010x}"),
            TYPE_FLOAT => f32::from_bits(data).to_string(),
            TYPE_INT_DEC => (data as i32).to_string(),
            TYPE_INT_HEX => format!("{data:#x}"),
            TYPE_INT_BOOLEAN => (data != 0).to_string(),
            TYPE_FIRST_COLOR..=TYPE_LAST_COLOR => format!("#{data:08x}"),
            TYPE_DIMENSION => format!("(dimension {data:#010x})"),
            TYPE_FRACTION => format!("(fraction {data:#010x})"),
            kind => format!("(type {kind:#04x}) {data:#010x}"),
        })
    }

    fn work(&self) -> Work {
        Work {
            used: 0,
            limit: RES_WORK_BASE
                .saturating_add(RES_WORK_PER_BYTE.saturating_mul(self.bytes.len() as u64)),
        }
    }

    /// Every package chunk's name pools, decoded (each within the string
    /// pool's own caps).
    fn name_pools(&self) -> Vec<NamePools> {
        let parse = |p: Option<(usize, usize)>| {
            let (at, len) = p?;
            StringPool::parse(self.bytes.get(at..at.checked_add(len)?)?).ok()
        };
        self.packages
            .iter()
            .map(|p| NamePools {
                types: parse(p.types),
                keys: parse(p.keys),
            })
            .collect()
    }

    /// Every type chunk with its (package id << 8 | type id), by that key
    /// and then in file order.
    fn chunks_in_order(&self) -> impl Iterator<Item = (u16, &TypeChunk)> + '_ {
        let mut keys: Vec<u16> = self.types.keys().copied().collect();
        keys.sort_unstable();
        keys.into_iter().flat_map(move |k| {
            self.types
                .get(&k)
                .into_iter()
                .flatten()
                .map(move |c| (k, c))
        })
    }
}

/// Sorts by id, keeping the file order of one id's configurations.
fn sorted(mut list: Vec<ResString>) -> Vec<ResString> {
    list.sort_by_key(|r| r.id);
    list
}

/// Every entry a type chunk has: (entry index, where the entry starts),
/// read straight from its entry table (no lookups).
fn slots<'a>(r: Reader<'a>, c: &'a TypeChunk) -> impl Iterator<Item = (u16, usize)> + 'a {
    (0..c.count).filter_map(move |i| {
        let i = i as usize;
        let (index, rel) = match c.layout {
            Layout::Dense => {
                let off = r.at(c.offsets.checked_add(i * 4)?).ok()?.u32().ok()?;
                if off == NO_ENTRY {
                    return None;
                }
                (u16::try_from(i).ok()?, off as usize)
            }
            Layout::Offset16 => {
                let off = r.at(c.offsets.checked_add(i * 2)?).ok()?.u16().ok()?;
                if off == NO_ENTRY16 {
                    return None;
                }
                (u16::try_from(i).ok()?, usize::from(off) * 4)
            }
            Layout::Sparse => {
                let mut p = r.at(c.offsets.checked_add(i * 4)?).ok()?;
                let index = p.u16().ok()?;
                let off = p.u16().ok()?;
                (index, usize::from(off) * 4)
            }
        };
        Some((index, c.entries.checked_add(rel)?))
    })
}

/// The key (an index into the package's key pool) of the entry at `at`: a
/// full entry's `key` (`u32` at offset 4), a compact entry's `u16` at
/// offset 0.
fn entry_key(r: &Reader<'_>, c: &TypeChunk, at: usize) -> Option<u32> {
    if at & 3 != 0 || at.checked_add(ENTRY_HEADER)? > c.end {
        return None;
    }
    let mut e = r.at(at).ok()?;
    let size_or_key = e.u16().ok()?;
    let flags = e.u16().ok()?;
    if flags & FLAG_COMPACT != 0 {
        return Some(u32::from(size_or_key));
    }
    if usize::from(size_or_key) < ENTRY_HEADER {
        return None;
    }
    e.u32().ok()
}

/// `ResTable_map_entry` (the entry header plus `parent` and `count`) and
/// one `ResTable_map` (`name`, then a `Res_value`).
const MAP_ENTRY_HEADER: usize = 16;
const MAP_ITEM: usize = 12;

/// A map entry's items: where the first starts (after the entry's `size`
/// bytes) and how many it claims. The claim is not trusted: `bag_item`
/// checks each item against the chunk's end.
fn bag_items(r: &Reader<'_>, c: &TypeChunk, at: usize) -> Option<(usize, u32)> {
    if !entry_is_map(r, c, at) || at.checked_add(MAP_ENTRY_HEADER)? > c.end {
        return None;
    }
    let mut e = r.at(at).ok()?;
    let size = usize::from(e.u16().ok()?);
    if size < MAP_ENTRY_HEADER {
        return None;
    }
    let count = r.at(at.checked_add(12)?).ok()?.u32().ok()?;
    Some((at.checked_add(size)?, count))
}

/// Item `i` of the bag whose items start at `first`: (name, data type,
/// data); `None` past the chunk. An item whose `Res_value` size is too
/// small reads as type 0 (never a string).
fn bag_item(r: &Reader<'_>, c: &TypeChunk, first: usize, i: usize) -> Option<(u32, u8, u32)> {
    let at = first.checked_add(i.checked_mul(MAP_ITEM)?)?;
    if at.checked_add(MAP_ITEM)? > c.end {
        return None;
    }
    let mut m = r.at(at).ok()?;
    let name = m.u32().ok()?;
    let size = usize::from(m.u16().ok()?);
    let _res0 = m.u8().ok()?;
    let kind = m.u8().ok()?;
    let data = m.u32().ok()?;
    Some((
        name,
        if size >= VALUE_SIZE { kind } else { TYPE_NULL },
        data,
    ))
}

/// Whether the entry at `at` is a whole map entry (style, plural, array).
fn entry_is_map(r: &Reader<'_>, c: &TypeChunk, at: usize) -> bool {
    if at & 3 != 0 || at.checked_add(ENTRY_HEADER).is_none_or(|e| e > c.end) {
        return false;
    }
    let Ok(mut e) = r.at(at) else {
        return false;
    };
    let size = e.u16().map(usize::from).unwrap_or(0);
    let flags = e.u16().unwrap_or(0);
    flags & FLAG_COMPACT == 0 && flags & FLAG_COMPLEX != 0 && size >= ENTRY_HEADER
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
        /// A full entry with key-pool index `key` and (type, data).
        Keyed(u8, u32, u32),
        /// A compact entry with key-pool index `key` and (type, data).
        CompactKeyed(u8, u32, u16),
        /// A map entry with key-pool index `key`.
        ComplexKeyed(u32),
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
            Val::Complex => out = entry_bytes(Val::ComplexKeyed(0)),
            Val::Keyed(t, d, key) => {
                out.extend_from_slice(&8u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&key.to_le_bytes());
                out.extend_from_slice(&8u16.to_le_bytes());
                out.push(0);
                out.push(t);
                out.extend_from_slice(&d.to_le_bytes());
            }
            Val::CompactKeyed(t, d, key) => {
                out.extend_from_slice(&key.to_le_bytes());
                out.extend_from_slice(&(0x0008u16 | (u16::from(t) << 8)).to_le_bytes());
                out.extend_from_slice(&d.to_le_bytes());
            }
            Val::ComplexKeyed(key) => out = bag_bytes(key, 0, &[]),
        }
        out
    }

    /// A map entry (`ResTable_map_entry`) with key `key` that claims
    /// `count` items and holds `items` as (name, data type, data).
    fn bag_bytes(key: u32, count: u32, items: &[(u32, u8, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&16u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // parent
        out.extend_from_slice(&count.to_le_bytes());
        for (name, t, d) in items {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.push(0);
            out.push(*t);
            out.extend_from_slice(&d.to_le_bytes());
        }
        out
    }

    /// One type of a table whose entries are raw bytes (`None` = no entry),
    /// in the default configuration.
    fn raw_type_chunk(id: u8, entries: &[Option<Vec<u8>>]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for e in entries {
            match e {
                Some(bytes) => {
                    offsets.extend_from_slice(&(data.len() as u32).to_le_bytes());
                    data.extend_from_slice(bytes);
                    while data.len() % 4 != 0 {
                        data.push(0);
                    }
                }
                None => offsets.extend_from_slice(&u32::MAX.to_le_bytes()),
            }
        }
        let config_size = 64usize;
        let header_size = 20 + config_size;
        let mut header = vec![id, 0, 0, 0];
        header.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        header.extend_from_slice(&((header_size + offsets.len()) as u32).to_le_bytes());
        header.extend_from_slice(&(config_size as u32).to_le_bytes());
        header.resize(header_size - 8, 0);
        let mut body = offsets;
        body.extend(data);
        chunk(0x0201, &header, &body)
    }

    /// A table (package 0x7f, with name pools) whose types are given as
    /// raw entries: (type id, entries).
    pub(crate) fn raw_named_table(
        strings: &[&str],
        type_names: &[&str],
        key_names: &[&str],
        types: &[(u8, Vec<Option<Vec<u8>>>)],
    ) -> Vec<u8> {
        let tpool = pool_chunk(
            &type_names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            false,
        );
        let kpool = pool_chunk(
            &key_names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            true,
        );
        let header_size = 288u32;
        let mut header = 0x7fu32.to_le_bytes().to_vec();
        header.extend_from_slice(&[0u8; 256]);
        header.extend_from_slice(&header_size.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&(header_size + tpool.len() as u32).to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        let mut body = tpool;
        body.extend(kpool);
        for (tid, entries) in types {
            body.extend(spec_chunk(*tid, entries.len()));
            body.extend(raw_type_chunk(*tid, entries));
        }
        table(strings, &[chunk(0x0200, &header, &body)])
    }

    /// `ResTable_map` names: array index `i`, and the plural quantities.
    pub(crate) const fn array_item(i: u32) -> u32 {
        0x0200_0000 | i
    }
    pub(crate) const PLURAL_OTHER: u32 = 0x0100_0004;
    pub(crate) const PLURAL_ONE: u32 = 0x0100_0006;

    /// A table with a `string-array` (`@array/pins`: two strings and an
    /// int), a `plurals` (`@plurals/songs`: one, other) and a plain string
    /// (`@string/plain`). Other modules' tests use it.
    pub(crate) fn bag_table() -> Vec<u8> {
        raw_named_table(
            &[
                "sha256/AAA=",
                "sha256/BBB=",
                "%d song",
                "%d songs",
                "plain text",
            ],
            &["string", "array", "plurals"],
            &["pins", "songs", "plain"],
            &[
                (0x01, vec![Some(entry_bytes(Val::Keyed(STR, 4, 2)))]),
                (
                    0x02,
                    vec![Some(bag_bytes(
                        0,
                        3,
                        &[
                            (array_item(0), STR, 0),
                            (array_item(1), STR, 1),
                            (array_item(2), INT, 5),
                        ],
                    ))],
                ),
                (
                    0x03,
                    vec![Some(bag_bytes(
                        1,
                        2,
                        &[(PLURAL_ONE, STR, 2), (PLURAL_OTHER, STR, 3)],
                    ))],
                ),
            ],
        )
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

    // ---- names from the type and key pools ----

    /// One type of a named table: its id and configurations (layout,
    /// entries, mcc; mcc 0 is the default configuration).
    type NamedType = (u8, Vec<(Layout, Vec<Option<Val>>, u16)>);

    /// A package chunk (0x7f) with a type pool and a key pool after its
    /// header, as aapt2 writes them (`typeStrings` at 268, `keyStrings` at
    /// 276, offsets from the package chunk's start).
    fn named_package(type_names: &[&str], key_names: &[&str], types: &[NamedType]) -> Vec<u8> {
        let tpool = pool_chunk(
            &type_names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            false,
        );
        let kpool = pool_chunk(
            &key_names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            true,
        );
        let header_size = 288u32;
        let mut header = 0x7fu32.to_le_bytes().to_vec();
        header.extend_from_slice(&[0u8; 256]);
        header.extend_from_slice(&header_size.to_le_bytes()); // typeStrings
        header.extend_from_slice(&(type_names.len() as u32).to_le_bytes());
        header.extend_from_slice(&(header_size + tpool.len() as u32).to_le_bytes());
        header.extend_from_slice(&(key_names.len() as u32).to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes()); // typeIdOffset
        let mut body = tpool;
        body.extend(kpool);
        for (tid, configs) in types {
            let n = configs.iter().map(|c| c.1.len()).max().unwrap_or(0);
            body.extend(spec_chunk(*tid, n));
            for (layout, vals, mcc) in configs {
                body.extend(type_chunk_mcc(*tid, &(*layout, vals.clone()), *mcc));
            }
        }
        chunk(0x0200, &header, &body)
    }

    fn named_table(
        strings: &[&str],
        type_names: &[&str],
        key_names: &[&str],
        types: &[NamedType],
    ) -> Vec<u8> {
        table(strings, &[named_package(type_names, key_names, types)])
    }

    /// A table whose `string` type (id 2) holds `entries` as (key name,
    /// value) in the default configuration. Other modules' tests use it.
    pub(crate) fn named_string_table(entries: &[(&str, &str)]) -> Vec<u8> {
        let values: Vec<&str> = entries.iter().map(|e| e.1).collect();
        let keys: Vec<&str> = entries.iter().map(|e| e.0).collect();
        let vals = (0..entries.len())
            .map(|i| Some(Val::Keyed(STR, i as u32, i as u32)))
            .collect();
        named_table(
            &values,
            &["attr", "string"],
            &keys,
            &[(0x02, vec![(Layout::Dense, vals, 0)])],
        )
    }

    /// A plain value of the `string` type.
    fn res(id: u32, name: Option<&str>, value: &str) -> ResString {
        res_of(id, Some("string"), name, None, value)
    }

    fn res_of(
        id: u32,
        type_name: Option<&str>,
        name: Option<&str>,
        item: Option<&str>,
        value: &str,
    ) -> ResString {
        ResString {
            id,
            type_name: type_name.map(str::to_string),
            name: name.map(str::to_string),
            item: item.map(str::to_string),
            value: value.to_string(),
        }
    }

    #[test]
    fn string_resources_named_from_key_pool() {
        let bytes = named_table(
            &["My app", "sk_live_123", "attr text"],
            &["attr", "string"],
            &["app_name", "api_key", "an_attr"],
            &[
                // A string value of another type is listed too.
                (
                    0x01,
                    vec![(Layout::Dense, vec![Some(Val::Keyed(STR, 2, 2))], 0)],
                ),
                (
                    0x02,
                    vec![(
                        Layout::Sparse,
                        vec![
                            Some(Val::Keyed(STR, 0, 0)),
                            None,
                            Some(Val::Keyed(STR, 1, 1)),
                            // A reference isn't listed: its target is.
                            Some(Val::Keyed(REF, 0x7f02_0000, 0)),
                        ],
                        0,
                    )],
                ),
            ],
        );
        let t = parse_arsc(&bytes).unwrap();
        let (list, truncated) = t.string_resources(100);
        assert!(!truncated);
        assert_eq!(
            list,
            vec![
                res_of(
                    0x7f01_0000,
                    Some("attr"),
                    Some("an_attr"),
                    None,
                    "attr text"
                ),
                res(0x7f02_0000, Some("app_name"), "My app"),
                res(0x7f02_0002, Some("api_key"), "sk_live_123"),
            ]
        );
        assert_eq!(list[0].label(), "@attr/an_attr");
        assert_eq!(list[1].label(), "@string/app_name");
        // The lookups the manifest uses still work.
        assert_eq!(t.string_value(0x7f02_0002), Some("sk_live_123"));
        // The Resources tab sees every type, with type and key names.
        let all = t.named_values(100);
        assert!(all.contains(&(
            0x7f01_0000,
            Some("attr/an_attr".to_string()),
            "attr text".to_string()
        )));
        assert!(all.contains(&(
            0x7f02_0003,
            Some("string/app_name".to_string()),
            "@0x7f020000".to_string()
        )));
    }

    #[test]
    fn every_configuration_value_listed_once() {
        let bytes = named_table(
            // "Hi" twice in the pool, at two indexes.
            &["Hi", "Hej", "Hi"],
            &["string"],
            &["greeting"],
            &[(
                0x01,
                vec![
                    (Layout::Dense, vec![Some(Val::Keyed(STR, 0, 0))], 0),
                    (Layout::Dense, vec![Some(Val::Keyed(STR, 1, 0))], 240),
                    (Layout::Offset16, vec![Some(Val::Keyed(STR, 2, 0))], 310),
                    (Layout::Dense, vec![Some(Val::Keyed(STR, 1, 0))], 311),
                ],
            )],
        );
        let t = parse_arsc(&bytes).unwrap();
        let (list, truncated) = t.string_resources(100);
        assert!(!truncated);
        assert_eq!(
            list,
            vec![
                res(0x7f01_0000, Some("greeting"), "Hi"),
                res(0x7f01_0000, Some("greeting"), "Hej"),
            ]
        );
        let (list, truncated) = t.string_resources(1);
        assert_eq!(list, vec![res(0x7f01_0000, Some("greeting"), "Hi")]);
        assert!(truncated);
        assert_eq!(t.named_values(100).len(), 2);
        assert_eq!(t.named_values(1).len(), 1);
    }

    #[test]
    fn key_index_past_pool_shows_id() {
        let bytes = named_table(
            &["secret"],
            &["string"],
            &["only_key"],
            &[(
                0x01,
                vec![(
                    Layout::Dense,
                    vec![
                        Some(Val::Keyed(STR, 0, 99)),
                        Some(Val::CompactKeyed(STR, 0, 7)),
                    ],
                    0,
                )],
            )],
        );
        let t = parse_arsc(&bytes).unwrap();
        let (list, _) = t.string_resources(100);
        assert_eq!(
            list,
            vec![
                res(0x7f01_0000, None, "secret"),
                res(0x7f01_0001, None, "secret")
            ]
        );
        assert_eq!(list[0].label(), "@0x7f010000");
        assert_eq!(
            t.named_values(10).first(),
            Some(&(0x7f01_0000, None, "secret".to_string()))
        );
        // A table without name pools still lists its strings, unnamed (a
        // string index past the pool is skipped); so does the Resources tab.
        let plain = parse_arsc(&sample()).unwrap();
        assert_eq!(
            plain.string_resources(100),
            (
                vec![
                    res_of(0x7f0c_0001, None, None, None, "My app"),
                    res_of(0x7f0c_0001, None, None, None, "Mon appli"),
                ],
                false
            )
        );
        assert_eq!(plain.string_resources(1).0[0].label(), "@0x7f0c0001");
        let all = plain.named_values(100);
        assert!(!all.is_empty());
        assert!(all.iter().all(|(_, name, _)| name.is_none()));
    }

    #[test]
    fn compact_entries_read_their_key() {
        let bytes = named_table(
            &["a", "b"],
            &["string"],
            &["first", "second"],
            &[(
                0x01,
                vec![(
                    Layout::Sparse,
                    vec![
                        Some(Val::CompactKeyed(STR, 1, 1)),
                        Some(Val::CompactKeyed(STR, 0, 0)),
                    ],
                    0,
                )],
            )],
        );
        let t = parse_arsc(&bytes).unwrap();
        let (list, _) = t.string_resources(10);
        assert_eq!(
            list,
            vec![
                res(0x7f01_0000, Some("second"), "b"),
                res(0x7f01_0001, Some("first"), "a"),
            ]
        );
    }

    #[test]
    fn named_values_render_raw_values() {
        let bytes = named_table(
            &[],
            &["integer", "bool", "color", "style"],
            &["n", "neg", "flag", "tint", "theme", "hex"],
            &[
                (
                    0x01,
                    vec![(
                        Layout::Dense,
                        vec![
                            Some(Val::Keyed(INT, 42, 0)),
                            Some(Val::Keyed(INT, (-3i32) as u32, 1)),
                            Some(Val::Keyed(0x11, 0xff, 5)),
                        ],
                        0,
                    )],
                ),
                (
                    0x02,
                    vec![(Layout::Dense, vec![Some(Val::Keyed(0x12, u32::MAX, 2))], 0)],
                ),
                (
                    0x03,
                    vec![(
                        Layout::Dense,
                        vec![Some(Val::Keyed(0x1c, 0xff11_2233, 3))],
                        0,
                    )],
                ),
                (
                    0x04,
                    vec![(Layout::Dense, vec![Some(Val::ComplexKeyed(4))], 0)],
                ),
            ],
        );
        let t = parse_arsc(&bytes).unwrap();
        let all = t.named_values(100);
        let text = |id: u32| {
            all.iter()
                .find(|v| v.0 == id)
                .map(|v| (v.1.clone().unwrap_or_default(), v.2.clone()))
                .unwrap()
        };
        assert_eq!(text(0x7f01_0000), ("integer/n".into(), "42".into()));
        assert_eq!(text(0x7f01_0001), ("integer/neg".into(), "-3".into()));
        assert_eq!(text(0x7f01_0002), ("integer/hex".into(), "0xff".into()));
        assert_eq!(text(0x7f02_0000), ("bool/flag".into(), "true".into()));
        assert_eq!(text(0x7f03_0000), ("color/tint".into(), "#ff112233".into()));
        assert_eq!(text(0x7f04_0000), ("style/theme".into(), "(map)".into()));
    }

    #[test]
    fn arsc_names_random_bytes_never_panic() {
        let start = Instant::now();
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let valid = named_table(
            &["x", "y", "z"],
            &["string", "color"],
            &["k0", "k1", "k2"],
            &[
                (
                    0x01,
                    vec![
                        (
                            Layout::Sparse,
                            vec![
                                Some(Val::Keyed(STR, 0, 0)),
                                Some(Val::CompactKeyed(STR, 1, 1)),
                            ],
                            0,
                        ),
                        (
                            Layout::Offset16,
                            vec![None, Some(Val::Keyed(STR, 2, 2))],
                            240,
                        ),
                    ],
                ),
                (
                    0x02,
                    vec![(
                        Layout::Dense,
                        vec![Some(Val::Keyed(0x1c, 1, 0)), Some(Val::ComplexKeyed(1))],
                        0,
                    )],
                ),
            ],
        );
        assert_eq!(parse_arsc(&valid).unwrap().string_resources(10).0.len(), 3);
        for len in 0..valid.len() {
            let mut cut = valid[..len].to_vec();
            if cut.len() >= 8 {
                let l = cut.len() as u32;
                cut[4..8].copy_from_slice(&l.to_le_bytes());
            }
            if let Ok(t) = parse_arsc(&cut) {
                let _ = t.string_resources(10);
                let _ = t.named_values(10);
            }
        }
        for _ in 0..20_000 {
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
            if let Ok(t) = parse_arsc(&v) {
                let (list, _) = t.string_resources(10);
                assert!(list.len() <= 10);
                assert!(t.named_values(10).len() <= 10);
            }
        }
        // Bags: mutated at random, never a panic.
        let bags = bag_table();
        for _ in 0..20_000 {
            let mut v = bags.clone();
            for _ in 0..1 + rng.below(8) {
                let at = rng.below(v.len());
                v[at] = match rng.below(4) {
                    0 => 0xFF,
                    1 => 0x00,
                    2 => 0x80,
                    _ => rng.next() as u8,
                };
            }
            if let Ok(t) = parse_arsc(&v) {
                assert!(t.string_resources(10).0.len() <= 10);
            }
        }
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn style_string_values_indexed() {
        let bytes = raw_named_table(
            &["Roboto", "sk_test_42", "res/layout/main.xml"],
            &["style", "bool", "layout"],
            &["Theme.App", "flag", "main"],
            &[
                (
                    0x01,
                    vec![Some(bag_bytes(
                        0,
                        3,
                        &[
                            (0x0101_0095, STR, 0),
                            // A reference item isn't a string.
                            (0x0101_0098, REF, 0x7f01_0000),
                            (0x7f04_0001, STR, 1),
                        ],
                    ))],
                ),
                // `<item type="bool" format="string">`.
                (0x02, vec![Some(entry_bytes(Val::Keyed(STR, 1, 1)))]),
                // A file resource's path is a string value too.
                (0x03, vec![Some(entry_bytes(Val::Keyed(STR, 2, 2)))]),
            ],
        );
        let t = parse_arsc(&bytes).unwrap();
        let (list, cut) = t.string_resources(100);
        assert!(!cut);
        let labels: Vec<(String, &str)> =
            list.iter().map(|r| (r.label(), r.value.as_str())).collect();
        assert_eq!(
            labels,
            vec![
                ("@style/Theme.App[0x01010095]".to_string(), "Roboto"),
                ("@style/Theme.App[0x7f040001]".to_string(), "sk_test_42"),
                ("@bool/flag".to_string(), "sk_test_42"),
                ("@layout/main".to_string(), "res/layout/main.xml"),
            ]
        );
        assert_eq!(list[0].item.as_deref(), Some("0x01010095"));
        assert_eq!(list[0].name.as_deref(), Some("Theme.App"));
    }

    #[test]
    fn bag_item_cap_holds() {
        // A bag claiming a million items holds three: the three are read
        // and the rest is past the chunk.
        let liar = bag_bytes(
            0,
            1_000_000,
            &[
                (array_item(0), STR, 0),
                (array_item(1), STR, 0),
                (array_item(2), STR, 0),
            ],
        );
        // A bag with one item more than the cap: the cap holds and the list
        // says it was cut.
        let n = MAX_BAG_ITEMS as u32 + 1;
        let items: Vec<(u32, u8, u32)> = (0..n).map(|i| (array_item(i), STR, 0)).collect();
        let big = bag_bytes(1, n, &items);
        let start = Instant::now();
        // The liar comes last, so past its items is the chunk's end.
        let t = parse_arsc(&raw_named_table(
            &["x"],
            &["array"],
            &["liar", "big"],
            &[(0x01, vec![Some(big), Some(liar)])],
        ))
        .unwrap();
        let (list, cut) = t.string_resources(MAX_RES_STRINGS);
        assert!(cut);
        let big_items = list.iter().filter(|r| r.id == 0x7f01_0000).count();
        let liar_items = list.iter().filter(|r| r.id == 0x7f01_0001).count();
        assert_eq!(big_items, MAX_BAG_ITEMS);
        assert_eq!(liar_items, 3);
        assert_eq!(list[MAX_BAG_ITEMS + 2].label(), "@array/liar[2]");
        // `max` still holds over bag items.
        let (list, cut) = t.string_resources(5);
        assert_eq!(list.len(), 5);
        assert!(cut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
