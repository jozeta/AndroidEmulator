//! ELF shared libraries (`lib/<abi>/*.so`), read as hostile input (plan
//! decision 22). Little-endian ELF32 and ELF64 only; big-endian is
//! `Unsupported`.
//!
//! - **Sections** come from the section headers, named through
//!   `e_shstrndx` (extended numbering through section 0 is followed).
//! - **The loader's view is authoritative** (decision 22 as amended in fix
//!   round 1): the dynamic symbols, `needed` and the PLT slots come from
//!   `PT_DYNAMIC` (`DT_SYMTAB`, `DT_STRTAB`, `DT_STRSZ`, the count from
//!   `DT_HASH`'s `nchain` or a `DT_GNU_HASH` walk of at most
//!   `MAX_SYMBOLS + 1` steps, `DT_JMPREL`), with addresses mapped to file
//!   bytes through `PT_LOAD`, because that is what Android's linker reads.
//!   A `.dynsym` section that matches it gives `source = SectionHeaders`; one
//!   that disagrees or is damaged is noted and not used. The `.dynsym`
//!   section stands in only when the dynamic segment can't be read (noted).
//! - **Section headers only add:** the section list and `.symtab` symbols
//!   (`from_symtab`); strings come from the `PT_LOAD` bytes (section names
//!   decide nothing; see `native_strings`). A damaged `.symtab` or PLT
//!   section header drops only that table, with a note; too many section
//!   headers, a wrong `e_shentsize` or a header table past the file drops the
//!   section list (`sections_unreadable`). Dynamic symbols that can't be read
//!   at all set `symbols_unreadable`, and PLT relocations that can't be read
//!   set `plt_unreadable`: unknown, not empty.
//! - **Exports** are defined, global or weak, visible dynamic functions and
//!   objects; **imports** are undefined dynamic symbols, plus `DT_NEEDED`.
//! - **PLT slots** are the `.rela.plt`/`.rel.plt` (or `DT_JMPREL`) entries in
//!   order, each with its symbol's name; a slot whose symbol can't be named
//!   is left out, never guessed.
//!
//! Bounds: every table is checked against the file before it is read, so a
//! count can't exceed the bytes that hold it; names are read once per
//! string-table offset (memoised) and cut at `MAX_SYMBOL_NAME` bytes while
//! they are built, with control and invisible characters made U+FFFD; the
//! model (sections, symbols, PLT slots, library names) is charged at twice
//! each item's size plus its text against `MAX_ELF_MODEL_BYTES`; the GNU hash
//! walk takes at most `MAX_SYMBOLS + 1` steps. What can't be read is said in
//! `notes` (plain text) and, where it hides content, sets `truncated`.

use std::collections::HashMap;

use crate::ApkError;
use crate::bytes::Reader;

/// Largest library read.
pub const MAX_SO_BYTES: usize = 128 << 20;
/// Most libraries listed across one app's APKs.
pub const MAX_LIBS: usize = 256;
/// Most symbols kept per library (`.dynsym` and `.symtab` together).
pub const MAX_SYMBOLS: usize = 100_000;
/// Longest symbol or section name kept, in bytes.
pub const MAX_SYMBOL_NAME: usize = 1_024;
/// Most section (and program) headers read.
pub const MAX_SECTIONS: usize = 4_096;
/// Most strings `native_strings` returns.
pub const MAX_NATIVE_STRINGS: usize = 50_000;
/// Most bytes of text `native_strings` returns.
pub const MAX_NATIVE_STRING_BYTES: usize = 2 << 20;
/// Most bytes the model of one library may take (see the module notes).
pub const MAX_ELF_MODEL_BYTES: usize = 32 << 20;
/// Most `DT_NEEDED` libraries listed.
pub const MAX_NEEDED: usize = 1_024;
/// Most notes on one library.
pub const MAX_ELF_NOTES: usize = 32;
/// Longest string `native_strings` keeps; a longer run is cut.
pub const MAX_NATIVE_STRING_LEN: usize = 4_096;
/// Shortest printable run `native_strings` reports.
const MIN_STRING: usize = 4;
/// The sections `native_strings` reads.
const STRING_SECTIONS: [&str; 3] = [".rodata", ".data.rel.ro", ".data"];

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHN_UNDEF: u16 = 0;
const SHN_XINDEX: u16 = 0xffff;
const PN_XNUM: u16 = 0xffff;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_REL: u64 = 17;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_GNU_IFUNC: u8 = 10;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;
const STV_INTERNAL: u8 = 1;
const STV_HIDDEN: u8 = 2;

const PART_HEADER: &str = "ELF header";
const PART_SECTIONS: &str = "ELF section headers";
const PART_SEGMENTS: &str = "ELF program headers";
const PART_SYMBOLS: &str = "ELF symbol table";
const PART_RELOCS: &str = "ELF PLT relocations";

const NOTE_MEMORY: &str = "The library's model was cut at the memory limit";
const NOTE_SHENTSIZE: &str = "Section headers were ignored: their entry size is wrong; \
     the library was read through PT_DYNAMIC";
const NOTE_TOO_MANY_SECTIONS: &str = "Section headers were ignored: there are more than 4096; \
     the library was read through PT_DYNAMIC";
const NOTE_SECTIONS_PAST_FILE: &str = "Section headers were ignored: their table runs past \
     the end of the file; the library was read through PT_DYNAMIC";
const NOTE_DYNSYM_MALFORMED: &str =
    "The .dynsym section header is malformed; the dynamic symbols were read through PT_DYNAMIC";
const NOTE_DYNSYM_MALFORMED_ONLY: &str = "The .dynsym section header is malformed";
const NOTE_DYNSYM_DECOY: &str = "The .dynsym section header and DT_SYMTAB disagree; \
     what the loader reads (DT_SYMTAB) was read";
const NOTE_SECTION_ONLY: &str = "The dynamic symbols were read from the .dynsym section, \
     which the loader doesn't use";
const NOTE_SYMTAB_MALFORMED: &str =
    "The .symtab section header is malformed; its symbols weren't read";
const NOTE_SECTION_NAMES: &str = "Section names are unreadable";
const NOTE_NO_DYNSYM: &str = "No .dynsym section: the dynamic symbols were read through PT_DYNAMIC";
const NOTE_NO_DYNAMIC: &str = "No dynamic symbol table was found";
const NOTE_NO_HASH: &str =
    "The dynamic segment has no hash table, so its symbols can't be counted and weren't read";
const NOTE_HASH_UNREADABLE: &str = "The dynamic segment's hash table is unreadable";
const NOTE_HASH_PAST_FILE: &str =
    "The hash table counts more symbols than the file holds; the rest weren't read";
const NOTE_GNU_CHAIN: &str =
    "The GNU hash chain has no end within the limit; symbols past it weren't read";
const NOTE_DYNSTR: &str = "The dynamic string table is unreadable";
const NOTE_SYMENT: &str = "DT_SYMENT gives the wrong symbol size; the dynamic segment's symbols \
     weren't read";
const NOTE_DYNSYM_PAST: &str = "The dynamic symbol table lies outside the file";
const NOTE_PLT_KIND: &str = "The PLT relocation kind is unknown; PLT slots weren't read";
const NOTE_PLT_UNREADABLE: &str = "The PLT relocations lie outside the file";
const NOTE_PLT_NO_SYMBOLS: &str =
    "The PLT slots can't be named: the dynamic symbols are unreadable";
const NOTE_NEEDED_UNREADABLE: &str = "The needed libraries' names are unreadable";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymKind {
    Func,
    IFunc,
    Object,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JniName {
    pub class: String,
    pub method: String,
    /// The argument descriptors in parentheses (`(Ljava/lang/String;I)`)
    /// for an overloaded (`__`) name. Only the arguments: a JNI name never
    /// holds the return type, so this is not a full method descriptor.
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub kind: SymKind,
    pub global: bool,
    pub defined: bool,
    pub from_symtab: bool,
    pub jni: Option<JniName>,
    /// The name was cut: longer than `MAX_SYMBOL_NAME`, or no NUL before
    /// its string table's end. Not the name the linker resolves.
    pub name_cut: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub vaddr: u64,
    pub offset: u64,
    pub filesz: u64,
    pub exec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PltSlot {
    pub index: u32,
    pub symbol: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolSource {
    SectionHeaders,
    DynamicSegment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub class: ElfClass,
    pub machine: u16,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    pub symbols: Vec<Symbol>,
    pub needed: Vec<String>,
    pub plt: Vec<PltSlot>,
    pub source: SymbolSource,
    pub notes: Vec<String>,
    pub truncated: bool,
    /// The section headers exist but couldn't be used (too many, a wrong
    /// entry size): `sections` is unreadable, not empty.
    pub sections_unreadable: bool,
    /// The dynamic symbols couldn't be read: exports and imports are
    /// unreadable, not empty.
    pub symbols_unreadable: bool,
    /// The library has PLT relocations (`DT_JMPREL` or a PLT section) that
    /// couldn't be read: `plt` is unreadable, not "no PLT".
    pub plt_unreadable: bool,
}

/// What `native_strings` found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeStrings {
    /// Each string with its virtual address.
    pub strings: Vec<(u64, String)>,
    /// Something was left out (a cap, a cut run, an area past the file).
    pub truncated: bool,
    /// Read from the `PT_LOAD` segments (the normal case); false when no
    /// segment could be read and the named string sections were used.
    pub from_segments: bool,
    /// Neither a segment nor a named string section could be read: the
    /// strings are unreadable, not empty.
    pub unreadable: bool,
}

impl ElfInfo {
    /// Defined, visible global or weak dynamic functions and objects.
    pub fn exports(&self) -> impl Iterator<Item = &Symbol> + '_ {
        self.symbols.iter().filter(|s| {
            !s.from_symtab
                && s.defined
                && s.global
                && matches!(s.kind, SymKind::Func | SymKind::IFunc | SymKind::Object)
        })
    }

    /// Undefined dynamic symbols.
    pub fn imports(&self) -> impl Iterator<Item = &Symbol> + '_ {
        self.symbols.iter().filter(|s| !s.from_symtab && !s.defined)
    }

    /// Whether `JNI_OnLoad` is exported.
    pub fn has_jni_onload(&self) -> bool {
        self.exports().any(|s| s.name == "JNI_OnLoad")
    }
}

/// Reads one library's sections, segments, symbols, needed libraries and
/// PLT slots (see the module notes).
pub fn parse_elf(bytes: &[u8]) -> Result<ElfInfo, ApkError> {
    parse_with(bytes, MAX_ELF_MODEL_BYTES).0
}

/// `parse_elf` with the model limited to `limit` bytes; also gives the bytes
/// the model took, so several libraries can share one budget.
pub(crate) fn parse_with(bytes: &[u8], limit: usize) -> (Result<ElfInfo, ApkError>, usize) {
    let mut out = Out {
        symbols: Vec::new(),
        plt: Vec::new(),
        needed: Vec::new(),
        notes: Vec::new(),
        truncated: false,
        symbols_unreadable: false,
        plt_unreadable: false,
        left: limit,
        used: 0,
    };
    let result = parse_into(bytes, &mut out);
    (result, out.used)
}

/// Item sizes charged to the model: twice the item (a growing `Vec` may
/// hold up to twice its length) plus its text's capacity.
const SYMBOL_COST: usize = 2 * std::mem::size_of::<Symbol>();
const SECTION_COST: usize = 2 * std::mem::size_of::<Section>();
const PLT_COST: usize = 2 * std::mem::size_of::<PltSlot>();
/// One memo entry (a name offset or symbol index to a position), with the
/// hash table's overhead.
const MEMO_COST: usize = 4 * std::mem::size_of::<(u32, usize)>();
const STRING_COST: usize = 2 * std::mem::size_of::<String>();

/// What is being built, and the model budget.
struct Out {
    symbols: Vec<Symbol>,
    plt: Vec<PltSlot>,
    needed: Vec<String>,
    notes: Vec<String>,
    truncated: bool,
    symbols_unreadable: bool,
    plt_unreadable: bool,
    left: usize,
    used: usize,
}

impl Out {
    /// Charges `n` bytes; false (and nothing more is charged) once full.
    fn take(&mut self, n: usize) -> bool {
        if n > self.left {
            self.left = 0;
            return false;
        }
        self.left -= n;
        self.used += n;
        true
    }

    fn note(&mut self, text: impl Into<String>) {
        let text = text.into();
        if self.notes.len() < MAX_ELF_NOTES && !self.notes.contains(&text) {
            self.notes.push(text);
        }
    }

    /// A note about content left out.
    fn cut(&mut self, text: impl Into<String>) {
        self.truncated = true;
        self.note(text);
    }
}

#[derive(Debug, Clone, Copy)]
struct Layout {
    class64: bool,
}

impl Layout {
    fn word(self, r: &mut Reader<'_>) -> Result<u64, ApkError> {
        if self.class64 {
            u64_of(r)
        } else {
            r.u32().map(u64::from)
        }
    }
    fn shdr(self) -> usize {
        if self.class64 { 64 } else { 40 }
    }
    fn phdr(self) -> usize {
        if self.class64 { 56 } else { 32 }
    }
    fn sym(self) -> usize {
        if self.class64 { 24 } else { 16 }
    }
    fn dyn_entry(self) -> usize {
        if self.class64 { 16 } else { 8 }
    }
    fn reloc(self, rela: bool) -> usize {
        match (self.class64, rela) {
            (true, true) => 24,
            (true, false) => 16,
            (false, true) => 12,
            (false, false) => 8,
        }
    }
}

fn u64_of(r: &mut Reader<'_>) -> Result<u64, ApkError> {
    let lo = r.u32()?;
    let hi = r.u32()?;
    Ok(u64::from(lo) | (u64::from(hi) << 32))
}

fn bad(part: &'static str, offset: u64) -> ApkError {
    ApkError::Malformed { part, offset }
}

struct Header {
    layout: Layout,
    machine: u16,
    phoff: u64,
    shoff: u64,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

fn read_header(bytes: &[u8]) -> Result<Header, ApkError> {
    let mut r = Reader::new(bytes, PART_HEADER);
    if r.slice(4)? != b"\x7fELF" {
        return Err(r.err(0));
    }
    let class64 = match r.u8()? {
        1 => false,
        2 => true,
        _ => return Err(r.err(4)),
    };
    match r.u8()? {
        1 => {}
        2 => return Err(ApkError::Unsupported("big-endian ELF files aren't read")),
        _ => return Err(r.err(5)),
    }
    let layout = Layout { class64 };
    let mut r = r.at(16)?;
    let _kind = r.u16()?;
    let machine = r.u16()?;
    let _version = r.u32()?;
    let _entry = layout.word(&mut r)?;
    let phoff = layout.word(&mut r)?;
    let shoff = layout.word(&mut r)?;
    let _flags = r.u32()?;
    let _ehsize = r.u16()?;
    Ok(Header {
        layout,
        machine,
        phoff,
        shoff,
        phentsize: r.u16()?,
        phnum: r.u16()?,
        shentsize: r.u16()?,
        shnum: r.u16()?,
        shstrndx: r.u16()?,
    })
}

/// `count` entries of `size` bytes at `offset`, when all of them are in
/// `bytes`.
fn table(bytes: &[u8], offset: u64, count: u64, size: usize) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(count).ok()?.checked_mul(size)?;
    bytes.get(start..start.checked_add(len)?)
}

/// `size` bytes at `offset`, when all of them are in `bytes`.
fn span(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    table(bytes, offset, size, 1)
}

#[derive(Debug, Clone, Copy)]
struct RawSection {
    name: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    entsize: u64,
}

fn raw_section(l: Layout, r: &mut Reader<'_>) -> Result<RawSection, ApkError> {
    let name = r.u32()?;
    let kind = r.u32()?;
    let flags = l.word(r)?;
    let addr = l.word(r)?;
    let offset = l.word(r)?;
    let size = l.word(r)?;
    let link = r.u32()?;
    let info = r.u32()?;
    let _align = l.word(r)?;
    let entsize = l.word(r)?;
    Ok(RawSection {
        name,
        kind,
        flags,
        addr,
        offset,
        size,
        link,
        info,
        entsize,
    })
}

/// The section headers, index 0 included.
#[derive(Default)]
struct SectionTable {
    secs: Vec<RawSection>,
    /// `e_shstrndx`, or section 0's link under extended numbering.
    strndx: usize,
    /// The program header count from section 0 when `e_phnum` is `PN_XNUM`.
    phnum: Option<u64>,
    /// Why the headers were ignored (the library is then read through
    /// `PT_DYNAMIC` alone).
    ignored: Option<&'static str>,
}

/// The section headers. Too many of them, a wrong `e_shentsize`, or a table
/// that runs past the file makes them ignored (the loader doesn't need
/// them), with the reason.
fn read_sections(bytes: &[u8], h: &Header) -> Result<SectionTable, ApkError> {
    if h.shoff == 0 {
        return Ok(SectionTable::default());
    }
    let ignored = |why| {
        Ok(SectionTable {
            ignored: Some(why),
            ..SectionTable::default()
        })
    };
    let l = h.layout;
    if usize::from(h.shentsize) != l.shdr() {
        return ignored(NOTE_SHENTSIZE);
    }
    let Some(first) = table(bytes, h.shoff, 1, l.shdr()) else {
        return ignored(NOTE_SECTIONS_PAST_FILE);
    };
    let first = raw_section(l, &mut Reader::new(first, PART_SECTIONS))?;
    let count = if h.shnum == 0 {
        first.size
    } else {
        u64::from(h.shnum)
    };
    let strndx = if h.shstrndx == SHN_XINDEX {
        first.link as usize
    } else {
        usize::from(h.shstrndx)
    };
    let phnum = (h.phnum == PN_XNUM).then_some(u64::from(first.info));
    if count > MAX_SECTIONS as u64 {
        return Ok(SectionTable {
            phnum,
            ignored: Some(NOTE_TOO_MANY_SECTIONS),
            ..SectionTable::default()
        });
    }
    let Some(all) = table(bytes, h.shoff, count, l.shdr()) else {
        return Ok(SectionTable {
            phnum,
            ignored: Some(NOTE_SECTIONS_PAST_FILE),
            ..SectionTable::default()
        });
    };
    let mut r = Reader::new(all, PART_SECTIONS);
    let mut secs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        secs.push(raw_section(l, &mut r).map_err(|e| e.shifted(h.shoff as usize))?);
    }
    Ok(SectionTable {
        secs,
        strndx,
        phnum,
        ignored: None,
    })
}

#[derive(Debug, Clone, Copy)]
struct RawSegment {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

/// The `PT_LOAD` and `PT_DYNAMIC` program headers.
fn read_segments(bytes: &[u8], h: &Header, xnum: Option<u64>) -> Result<Vec<RawSegment>, ApkError> {
    let l = h.layout;
    let count = xnum.unwrap_or(u64::from(h.phnum));
    if count == 0 {
        return Ok(Vec::new());
    }
    if usize::from(h.phentsize) != l.phdr() {
        return Err(bad(PART_SEGMENTS, h.phoff));
    }
    if count > MAX_SECTIONS as u64 {
        return Err(ApkError::TooLarge("ELF program headers"));
    }
    let all = table(bytes, h.phoff, count, l.phdr()).ok_or(bad(PART_SEGMENTS, h.phoff))?;
    let mut r = Reader::new(all, PART_SEGMENTS);
    let mut segs = Vec::new();
    for _ in 0..count {
        let kind = r.u32()?;
        let seg = if l.class64 {
            let flags = r.u32()?;
            let offset = u64_of(&mut r)?;
            let vaddr = u64_of(&mut r)?;
            let _paddr = u64_of(&mut r)?;
            let filesz = u64_of(&mut r)?;
            let _memsz = u64_of(&mut r)?;
            let _align = u64_of(&mut r)?;
            RawSegment {
                kind,
                flags,
                offset,
                vaddr,
                filesz,
            }
        } else {
            let offset = u64::from(r.u32()?);
            let vaddr = u64::from(r.u32()?);
            let _paddr = r.u32()?;
            let filesz = u64::from(r.u32()?);
            let _memsz = r.u32()?;
            let flags = r.u32()?;
            let _align = r.u32()?;
            RawSegment {
                kind,
                flags,
                offset,
                vaddr,
                filesz,
            }
        };
        if matches!(seg.kind, PT_LOAD | PT_DYNAMIC) {
            segs.push(seg);
        }
    }
    Ok(segs)
}

/// Virtual addresses to file bytes, through `PT_LOAD`.
struct Map<'a> {
    bytes: &'a [u8],
    loads: Vec<RawSegment>,
}

impl<'a> Map<'a> {
    /// The file bytes from `addr` to the end of its segment's file part
    /// (and of the file): `None` when no `PT_LOAD` maps it.
    fn at(&self, addr: u64) -> Option<&'a [u8]> {
        self.at_offset(addr).map(|(_, b)| b)
    }

    /// `at`, with the file offset the bytes start at.
    fn at_offset(&self, addr: u64) -> Option<(usize, &'a [u8])> {
        let s = self
            .loads
            .iter()
            .find(|s| addr >= s.vaddr && addr - s.vaddr < s.filesz)?;
        let start = usize::try_from(s.offset.checked_add(addr - s.vaddr)?).ok()?;
        let end = s
            .offset
            .checked_add(s.filesz)
            .and_then(|e| usize::try_from(e).ok())
            .unwrap_or(usize::MAX)
            .min(self.bytes.len());
        Some((start, self.bytes.get(start..end)?))
    }

    /// At most `len` bytes from `addr`.
    fn at_most(&self, addr: u64, len: Option<u64>) -> Option<&'a [u8]> {
        let b = self.at(addr)?;
        Some(match len.and_then(|n| usize::try_from(n).ok()) {
            Some(n) => b.get(..n).unwrap_or(b),
            None => b,
        })
    }
}

/// The text of `raw`, decoded lossily, with control and invisible
/// characters made U+FFFD, at most `MAX_SYMBOL_NAME` bytes: bounded while it
/// is built.
fn plain(raw: &[u8]) -> String {
    let raw = raw.get(..MAX_SYMBOL_NAME).unwrap_or(raw);
    let mut out = String::with_capacity(raw.len());
    for c in String::from_utf8_lossy(raw).chars() {
        let c = if c.is_control() || crate::axml::is_invisible(c) {
            char::REPLACEMENT_CHARACTER
        } else {
            c
        };
        if out.len() + c.len_utf8() > MAX_SYMBOL_NAME {
            break;
        }
        out.push(c);
    }
    out
}

/// The NUL-terminated name at `off` in `strtab`: `None` when `off` is past
/// the table; otherwise the plain text and whether it was cut (longer than
/// `MAX_SYMBOL_NAME` or unterminated). At most `MAX_SYMBOL_NAME + 1` bytes
/// are looked at.
fn c_name(strtab: &[u8], off: u32) -> Option<(String, bool)> {
    let off = off as usize;
    if off >= strtab.len() {
        return None;
    }
    let rest = strtab.get(off..)?;
    let window = rest.get(..=MAX_SYMBOL_NAME).unwrap_or(rest);
    match window.iter().position(|&b| b == 0) {
        Some(n) => Some((plain(window.get(..n).unwrap_or(window)), false)),
        None => Some((plain(window), true)),
    }
}

/// One symbol table and its string table.
#[derive(Clone, Copy)]
struct SymTable<'a> {
    entries: &'a [u8],
    count: usize,
    strtab: &'a [u8],
    from_symtab: bool,
    /// File offsets of the entries and the string table, to compare the
    /// section headers' view with the loader's.
    offset: usize,
    str_offset: usize,
}

impl SymTable<'_> {
    /// The same table, as far as a reader can tell.
    fn same_as(&self, other: &SymTable<'_>) -> bool {
        (self.offset, self.count, self.str_offset) == (other.offset, other.count, other.str_offset)
    }
}

struct RawSym {
    name: u32,
    info: u8,
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

impl SymTable<'_> {
    fn raw(&self, l: Layout, i: usize) -> Option<RawSym> {
        if i >= self.count {
            return None;
        }
        let mut r = Reader::new(self.entries, PART_SYMBOLS)
            .at(i.checked_mul(l.sym())?)
            .ok()?;
        let name = r.u32().ok()?;
        if l.class64 {
            Some(RawSym {
                name,
                info: r.u8().ok()?,
                other: r.u8().ok()?,
                shndx: r.u16().ok()?,
                value: u64_of(&mut r).ok()?,
                size: u64_of(&mut r).ok()?,
            })
        } else {
            let value = u64::from(r.u32().ok()?);
            let size = u64::from(r.u32().ok()?);
            Some(RawSym {
                name,
                value,
                size,
                info: r.u8().ok()?,
                other: r.u8().ok()?,
                shndx: r.u16().ok()?,
            })
        }
    }
}

/// The symbol table in section `index`, checked: its entry size, its bytes
/// in the file, and a string table link that is another `SHT_STRTAB`
/// section within the file.
fn section_symtab<'a>(
    bytes: &'a [u8],
    l: Layout,
    secs: &[RawSection],
    index: usize,
) -> Result<SymTable<'a>, ApkError> {
    let s = secs.get(index).ok_or(bad(PART_SYMBOLS, 0))?;
    let fail = bad(PART_SYMBOLS, s.offset);
    if s.entsize != l.sym() as u64 || s.kind == SHT_NOBITS {
        return Err(fail);
    }
    let count = s.size / l.sym() as u64;
    let entries = table(bytes, s.offset, count, l.sym()).ok_or(fail.clone())?;
    let link = s.link as usize;
    if link == 0 || link == index {
        return Err(fail);
    }
    let strs = secs.get(link).ok_or(fail.clone())?;
    if strs.kind != SHT_STRTAB {
        return Err(fail);
    }
    let strtab = span(bytes, strs.offset, strs.size).ok_or(fail)?;
    Ok(SymTable {
        entries,
        count: usize::try_from(count).unwrap_or(0),
        strtab,
        from_symtab: s.kind == SHT_SYMTAB,
        // Both fit: their bytes were found in the file.
        offset: usize::try_from(s.offset).unwrap_or(usize::MAX),
        str_offset: usize::try_from(strs.offset).unwrap_or(usize::MAX),
    })
}

fn sym_kind(info: u8) -> SymKind {
    match info & 0xf {
        STT_FUNC => SymKind::Func,
        STT_GNU_IFUNC => SymKind::IFunc,
        STT_OBJECT => SymKind::Object,
        _ => SymKind::Other,
    }
}

fn jni_len(jni: &Option<JniName>) -> usize {
    jni.as_ref().map_or(0, |j| {
        j.class.capacity() + j.method.capacity() + j.signature.as_ref().map_or(0, String::capacity)
    })
}

/// Adds the named symbols of `t` (entry 0 and unnamed ones skipped), each
/// name read once per string-table offset.
fn read_symbols(l: Layout, t: &SymTable<'_>, out: &mut Out) {
    let mut memo: HashMap<u32, usize> = HashMap::new();
    let mut past = 0usize;
    for i in 1..t.count {
        if out.symbols.len() >= MAX_SYMBOLS {
            out.cut(format!("Symbols were cut at {MAX_SYMBOLS}"));
            break;
        }
        let Some(raw) = t.raw(l, i) else { break };
        if raw.name == 0 {
            continue;
        }
        let (name, jni, name_cut) = match memo.get(&raw.name).and_then(|&at| out.symbols.get(at)) {
            Some(s) => (s.name.clone(), s.jni.clone(), s.name_cut),
            None => {
                let Some((name, cut)) = c_name(t.strtab, raw.name) else {
                    past += 1;
                    continue;
                };
                let jni = if cut { None } else { decode_jni(&name) };
                (name, jni, cut)
            }
        };
        if name.is_empty() {
            continue;
        }
        if !out.take(SYMBOL_COST + MEMO_COST + name.capacity() + jni_len(&jni)) {
            out.cut(NOTE_MEMORY);
            break;
        }
        memo.entry(raw.name).or_insert(out.symbols.len());
        let bind = raw.info >> 4;
        let hidden = matches!(raw.other & 3, STV_INTERNAL | STV_HIDDEN);
        out.symbols.push(Symbol {
            name,
            value: raw.value,
            size: raw.size,
            kind: sym_kind(raw.info),
            global: matches!(bind, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE) && !hidden,
            defined: raw.shndx != SHN_UNDEF,
            from_symtab: t.from_symtab,
            jni,
            name_cut,
        });
    }
    if past > 0 {
        out.cut(format!(
            "{past} symbols name text past their string table and were skipped"
        ));
    }
}

/// The PLT slots of `relocs` in order, each named through `t`; slots whose
/// symbol can't be named are left out.
fn read_plt(l: Layout, relocs: &[u8], rela: bool, t: &SymTable<'_>, out: &mut Out) {
    let size = l.reloc(rela);
    // Symbol index -> a slot already named with it.
    let mut named: HashMap<u32, usize> = HashMap::new();
    let mut unnamed = 0usize;
    for (slot, entry) in relocs.chunks_exact(size).enumerate() {
        if slot >= MAX_SYMBOLS {
            out.cut(format!("PLT slots were cut at {MAX_SYMBOLS}"));
            break;
        }
        let mut r = Reader::new(entry, PART_RELOCS);
        let Ok(info) = l.word(&mut r).and_then(|_| l.word(&mut r)) else {
            break;
        };
        let sym = (if l.class64 { info >> 32 } else { info >> 8 }) as u32;
        if sym == 0 {
            continue;
        }
        let name = match named.get(&sym).and_then(|&at| out.plt.get(at)) {
            Some(p) => Some(p.symbol.clone()),
            None => t
                .raw(l, sym as usize)
                .and_then(|raw| c_name(t.strtab, raw.name))
                .map(|(n, _)| n)
                .filter(|n| !n.is_empty()),
        };
        let Some(symbol) = name else {
            unnamed += 1;
            continue;
        };
        if !out.take(PLT_COST + MEMO_COST + symbol.capacity()) {
            out.cut(NOTE_MEMORY);
            break;
        }
        named.entry(sym).or_insert(out.plt.len());
        out.plt.push(PltSlot {
            index: u32::try_from(slot).unwrap_or(u32::MAX),
            symbol,
        });
    }
    if unnamed > 0 {
        out.cut(format!("{unnamed} PLT slots name no readable symbol"));
    }
}

/// The dynamic table's entries that matter here.
#[derive(Default)]
struct Dynamic {
    needed: Vec<u64>,
    more_needed: usize,
    strtab: Option<u64>,
    strsz: Option<u64>,
    symtab: Option<u64>,
    syment: Option<u64>,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
    jmprel: Option<u64>,
    pltrelsz: Option<u64>,
    pltrel: Option<u64>,
}

/// Entries up to `DT_NULL` or the end of `data`.
fn read_dynamic(l: Layout, data: &[u8]) -> Dynamic {
    let mut d = Dynamic::default();
    for entry in data.chunks_exact(l.dyn_entry()) {
        let mut r = Reader::new(entry, "ELF dynamic table");
        let (Ok(tag), Ok(val)) = (l.word(&mut r), l.word(&mut r)) else {
            break;
        };
        match tag {
            DT_NULL => break,
            DT_NEEDED if d.needed.len() < MAX_NEEDED => d.needed.push(val),
            DT_NEEDED => d.more_needed += 1,
            DT_STRTAB => d.strtab = Some(val),
            DT_STRSZ => d.strsz = Some(val),
            DT_SYMTAB => d.symtab = Some(val),
            DT_SYMENT => d.syment = Some(val),
            DT_HASH => d.hash = Some(val),
            DT_GNU_HASH => d.gnu_hash = Some(val),
            DT_JMPREL => d.jmprel = Some(val),
            DT_PLTRELSZ => d.pltrelsz = Some(val),
            DT_PLTREL => d.pltrel = Some(val),
            _ => {}
        }
    }
    d
}

/// How many symbols a `DT_GNU_HASH` table at the start of `h` covers:
/// the highest bucket's chain walked to its end bit, at most
/// `MAX_SYMBOLS + 1` steps. `Err` when the table is unreadable; the flag is
/// true when the walk stopped at its limit.
fn gnu_hash_count(l: Layout, h: &[u8]) -> Result<(usize, bool), ()> {
    let mut r = Reader::new(h, "ELF GNU hash");
    let nbuckets = r.u32().map_err(drop)? as usize;
    let symoffset = r.u32().map_err(drop)? as usize;
    let bloom = r.u32().map_err(drop)? as usize;
    let _shift = r.u32().map_err(drop)?;
    let word = if l.class64 { 8 } else { 4 };
    r.slice(bloom.checked_mul(word).ok_or(())?).map_err(drop)?;
    if nbuckets.checked_mul(4).ok_or(())? > r.remaining() {
        return Err(());
    }
    let mut max = 0usize;
    for _ in 0..nbuckets {
        max = max.max(r.u32().map_err(drop)? as usize);
    }
    if max == 0 {
        return Ok((symoffset, false));
    }
    if max < symoffset {
        return Err(());
    }
    let chains = r;
    let mut idx = max;
    for _ in 0..=MAX_SYMBOLS {
        let at = (idx - symoffset).checked_mul(4).ok_or(())?;
        let v = chains
            .at(chains.pos().checked_add(at).ok_or(())?)
            .and_then(|mut c| c.u32())
            .map_err(drop)?;
        idx += 1;
        if v & 1 != 0 {
            return Ok((idx, false));
        }
    }
    Ok((idx, true))
}

/// The dynamic symbol table through `PT_DYNAMIC` (see the module notes).
/// The loader's table, with notes about what it left out; or why it can't
/// be read.
type DynamicView<'a> = Result<(SymTable<'a>, Vec<&'static str>), &'static str>;

fn dynamic_symtab<'a>(l: Layout, map: &Map<'a>, d: &Dynamic) -> DynamicView<'a> {
    let symtab = d.symtab.ok_or(NOTE_NO_DYNAMIC)?;
    if d.syment.is_some_and(|e| e != l.sym() as u64) {
        return Err(NOTE_SYMENT);
    }
    let (offset, entries) = map.at_offset(symtab).ok_or(NOTE_DYNSYM_PAST)?;
    let mut cuts = Vec::new();
    let count = if let Some(hash) = d.hash {
        let nchain = map.at(hash).and_then(|h| {
            Reader::new(h, "ELF hash")
                .at(4)
                .and_then(|mut r| r.u32())
                .ok()
        });
        nchain.ok_or(NOTE_HASH_UNREADABLE)? as usize
    } else if let Some(gnu) = d.gnu_hash {
        let (n, capped) = map
            .at(gnu)
            .ok_or(())
            .and_then(|h| gnu_hash_count(l, h))
            .map_err(|()| NOTE_HASH_UNREADABLE)?;
        if capped {
            cuts.push(NOTE_GNU_CHAIN);
        }
        n
    } else {
        return Err(NOTE_NO_HASH);
    };
    let held = entries.len() / l.sym();
    let count = if count > held {
        cuts.push(NOTE_HASH_PAST_FILE);
        held
    } else {
        count
    };
    let strtab = d.strtab.ok_or(NOTE_DYNSTR)?;
    let (str_offset, strtab) = map.at_offset(strtab).ok_or(NOTE_DYNSTR)?;
    let strtab = match d.strsz.and_then(|n| usize::try_from(n).ok()) {
        Some(n) => strtab.get(..n).unwrap_or(strtab),
        None => strtab,
    };
    Ok((
        SymTable {
            entries,
            count,
            strtab,
            from_symtab: false,
            offset,
            str_offset,
        },
        cuts,
    ))
}

fn parse_into(bytes: &[u8], out: &mut Out) -> Result<ElfInfo, ApkError> {
    let h = read_header(bytes)?;
    let l = h.layout;
    let SectionTable {
        secs,
        strndx,
        phnum: xnum,
        ignored,
    } = read_sections(bytes, &h)?;
    if let Some(why) = ignored {
        out.cut(why);
    }
    let raw_segs = read_segments(bytes, &h, xnum)?;
    let map = Map {
        bytes,
        loads: raw_segs
            .iter()
            .copied()
            .filter(|s| s.kind == PT_LOAD)
            .collect(),
    };

    // Sections, named.
    let names = secs
        .get(strndx)
        .filter(|s| s.kind == SHT_STRTAB)
        .and_then(|s| span(bytes, s.offset, s.size));
    if secs.len() > 1 && names.is_none() {
        out.note(NOTE_SECTION_NAMES);
    }
    let mut sections = Vec::new();
    for s in secs.iter().skip(1) {
        let name = names
            .and_then(|t| c_name(t, s.name))
            .map_or_else(|| "?".to_string(), |(n, _)| n);
        if !out.take(SECTION_COST + name.capacity()) {
            out.cut(NOTE_MEMORY);
            break;
        }
        sections.push(Section {
            name,
            kind: s.kind,
            flags: s.flags,
            addr: s.addr,
            offset: s.offset,
            size: s.size,
        });
    }
    let segments: Vec<Segment> = map
        .loads
        .iter()
        .map(|s| Segment {
            vaddr: s.vaddr,
            offset: s.offset,
            filesz: s.filesz,
            exec: s.flags & PF_X != 0,
        })
        .collect();

    // The dynamic table: PT_DYNAMIC, else the SHT_DYNAMIC section.
    let dyn_section = secs.iter().find(|s| s.kind == SHT_DYNAMIC);
    let dyn_bytes = raw_segs
        .iter()
        .find(|s| s.kind == PT_DYNAMIC)
        .and_then(|s| {
            let start = usize::try_from(s.offset).ok()?;
            let rest = bytes.get(start..)?;
            Some(
                usize::try_from(s.filesz)
                    .ok()
                    .and_then(|n| rest.get(..n))
                    .unwrap_or(rest),
            )
        })
        .or_else(|| dyn_section.and_then(|s| span(bytes, s.offset, s.size)));
    let d = dyn_bytes.map(|b| read_dynamic(l, b));

    // Dynamic symbols: the loader's table (DT_SYMTAB) is authoritative; a
    // `.dynsym` section only confirms it, or stands in when there is none.
    let dyn_view = d.as_ref().map(|d| dynamic_symtab(l, &map, d));
    let sec_view = secs
        .iter()
        .position(|s| s.kind == SHT_DYNSYM)
        .map(|i| section_symtab(bytes, l, &secs, i));
    let (source, dyn_table) = match (dyn_view, sec_view) {
        (Some(Ok((t, cuts))), sec) => {
            for c in cuts {
                out.cut(c);
            }
            let source = match sec {
                Some(Ok(s)) if s.same_as(&t) => SymbolSource::SectionHeaders,
                Some(Ok(_)) => {
                    out.note(NOTE_DYNSYM_DECOY);
                    SymbolSource::DynamicSegment
                }
                Some(Err(_)) => {
                    out.note(NOTE_DYNSYM_MALFORMED);
                    SymbolSource::DynamicSegment
                }
                None => {
                    if !secs.is_empty() {
                        out.note(NOTE_NO_DYNSYM);
                    }
                    SymbolSource::DynamicSegment
                }
            };
            (source, Some(t))
        }
        (dyn_view, Some(Ok(s))) => {
            // No usable loader view: the section, said so.
            if let Some(Err(why)) = dyn_view {
                out.cut(why);
                out.cut(NOTE_SECTION_ONLY);
            }
            (SymbolSource::SectionHeaders, Some(s))
        }
        (dyn_view, sec) => {
            out.cut(match dyn_view {
                Some(Err(why)) => why,
                _ => NOTE_NO_DYNAMIC,
            });
            if matches!(sec, Some(Err(_))) {
                out.note(NOTE_DYNSYM_MALFORMED_ONLY);
            }
            out.symbols_unreadable = true;
            let source = if secs.is_empty() {
                SymbolSource::DynamicSegment
            } else {
                SymbolSource::SectionHeaders
            };
            (source, None)
        }
    };
    if let Some(t) = &dyn_table {
        read_symbols(l, t, out);
    }
    if let Some(i) = secs.iter().position(|s| s.kind == SHT_SYMTAB) {
        match section_symtab(bytes, l, &secs, i) {
            Ok(t) => read_symbols(l, &t, out),
            Err(_) => out.cut(NOTE_SYMTAB_MALFORMED),
        }
    }

    // PLT slots: DT_JMPREL (what the loader uses), else the
    // .rela.plt/.rel.plt section. A damaged section header is noted.
    // `sections` lists `secs` from index 1 on, in order, so the zip pairs
    // each header with its name (decoded once).
    let plt_section = secs
        .iter()
        .skip(1)
        .zip(&sections)
        .find_map(|(s, named)| {
            let want = match s.kind {
                SHT_RELA => ".rela.plt",
                SHT_REL => ".rel.plt",
                _ => return None,
            };
            (named.name == want).then_some((s, want))
        })
        .map(|(s, name)| (plt_from_section(bytes, l, &secs, s), name));
    if let Some((Err(()), name)) = &plt_section {
        out.note(format!(
            "The {name} section header is malformed; it wasn't read"
        ));
    }
    // PLT relocations that exist but can't be read set `plt_unreadable`, so
    // they never look like "no PLT".
    if let Some(d) = &d
        && let Some(jmprel) = d.jmprel
    {
        let rela = match d.pltrel {
            Some(DT_RELA) => Some(true),
            Some(DT_REL) => Some(false),
            _ => None,
        };
        let failed = match (rela, map.at_most(jmprel, d.pltrelsz), &dyn_table) {
            (None, _, _) => Some(NOTE_PLT_KIND),
            (_, None, _) => Some(NOTE_PLT_UNREADABLE),
            (_, _, None) => Some(NOTE_PLT_NO_SYMBOLS),
            (Some(rela), Some(relocs), Some(t)) => {
                read_plt(l, relocs, rela, t, out);
                None
            }
        };
        if let Some(why) = failed {
            out.cut(why);
            out.plt_unreadable = true;
        }
    } else {
        match plt_section {
            Some((Ok((relocs, rela, t)), _)) => read_plt(l, relocs, rela, &t, out),
            Some((Err(()), _)) => {
                out.truncated = true;
                out.plt_unreadable = true;
            }
            None => {}
        }
    }

    // Needed libraries, named through DT_STRTAB or the dynamic section's link.
    if let Some(d) = &d
        && !d.needed.is_empty()
    {
        let strtab = d.strtab.and_then(|s| map.at_most(s, d.strsz)).or_else(|| {
            let s = secs.get(dyn_section?.link as usize)?;
            (s.kind == SHT_STRTAB).then(|| span(bytes, s.offset, s.size))?
        });
        match strtab {
            None => out.cut(NOTE_NEEDED_UNREADABLE),
            Some(strtab) => {
                let mut unreadable = 0usize;
                for &off in &d.needed {
                    let name = u32::try_from(off)
                        .ok()
                        .and_then(|off| c_name(strtab, off))
                        .map(|(n, _)| n);
                    let Some(name) = name else {
                        unreadable += 1;
                        continue;
                    };
                    if !out.take(STRING_COST + name.capacity()) {
                        out.cut(NOTE_MEMORY);
                        break;
                    }
                    out.needed.push(name);
                }
                if unreadable > 0 {
                    out.cut(format!("{unreadable} needed library names are unreadable"));
                }
            }
        }
        if d.more_needed > 0 {
            out.cut(format!(
                "{} more needed libraries weren't listed",
                d.more_needed
            ));
        }
    }

    Ok(ElfInfo {
        class: if l.class64 {
            ElfClass::Elf64
        } else {
            ElfClass::Elf32
        },
        machine: h.machine,
        sections,
        segments,
        symbols: std::mem::take(&mut out.symbols),
        needed: std::mem::take(&mut out.needed),
        plt: std::mem::take(&mut out.plt),
        source,
        notes: std::mem::take(&mut out.notes),
        truncated: out.truncated,
        sections_unreadable: ignored.is_some(),
        symbols_unreadable: out.symbols_unreadable,
        plt_unreadable: out.plt_unreadable,
    })
}

/// A PLT relocation section, checked: its entry size, its bytes in the
/// file, and a link to a readable symbol table.
fn plt_from_section<'a>(
    bytes: &'a [u8],
    l: Layout,
    secs: &[RawSection],
    s: &RawSection,
) -> Result<(&'a [u8], bool, SymTable<'a>), ()> {
    let rela = s.kind == SHT_RELA;
    if s.entsize != l.reloc(rela) as u64 {
        return Err(());
    }
    let relocs = span(bytes, s.offset, s.size).ok_or(())?;
    let link = s.link as usize;
    if !secs
        .get(link)
        .is_some_and(|t| matches!(t.kind, SHT_DYNSYM | SHT_SYMTAB))
    {
        return Err(());
    }
    let t = section_symtab(bytes, l, secs, link).map_err(drop)?;
    Ok((relocs, rela, t))
}

/// Printable ASCII runs of at least 4 bytes in the file bytes of every
/// `PT_LOAD` segment, executable ones included (`from_segments`), each with
/// its virtual address from its segment. Section names decide nothing, so
/// renaming sections or moving `.rodata` into an executable segment hides
/// nothing. The non-executable segments are read first and the executable
/// ones after, so reaching a cap costs code runs rather than data strings.
/// File ranges are read once: a range several segments share is read for
/// the first data segment holding it, else the first code segment (by file
/// offset). Only when no `PT_LOAD` starts in the
/// file are the sections named `.rodata`, `.data.rel.ro` and `.data` read
/// instead; when those can't be read either, the result is `unreadable`,
/// never a silent empty list. At most `MAX_NATIVE_STRINGS` strings and
/// `MAX_NATIVE_STRING_BYTES` of text; a run is cut at
/// `MAX_NATIVE_STRING_LEN`; at most the file's length is scanned in all.
pub fn native_strings(bytes: &[u8], info: &ElfInfo) -> NativeStrings {
    let starts_in_file = |offset: u64| usize::try_from(offset).is_ok_and(|o| o < bytes.len());
    let readable = |exec: bool| -> Vec<(u64, u64, u64)> {
        info.segments
            .iter()
            .filter(|s| s.exec == exec && s.filesz > 0 && starts_in_file(s.offset))
            .map(|s| (s.vaddr, s.offset, s.filesz))
            .collect()
    };
    // Data first, then code minus the bytes data already covers, so the
    // caps cost code runs rather than data strings.
    let data = once_each(readable(false));
    let code = without(once_each(readable(true)), &data);
    let segs: Vec<(u64, u64, u64)> = data.into_iter().chain(code).collect();
    let (areas, from_segments) = if segs.is_empty() {
        let named = info
            .sections
            .iter()
            .filter(|s| {
                s.kind != SHT_NOBITS
                    && STRING_SECTIONS.contains(&s.name.as_str())
                    && starts_in_file(s.offset)
            })
            .map(|s| (s.addr, s.offset, s.size))
            .collect();
        (once_each(named), false)
    } else {
        (segs, true)
    };
    if areas.is_empty() {
        return NativeStrings {
            unreadable: true,
            ..NativeStrings::default()
        };
    }
    let (strings, truncated) = scan_strings(bytes, areas);
    NativeStrings {
        strings,
        truncated,
        from_segments,
        unreadable: false,
    }
}

/// `areas` (vaddr, offset, size) in file order with every file byte in at
/// most one of them: each is cut to start past the bytes the ones before it
/// cover (its vaddr moved with it); one wholly covered is dropped.
fn once_each(mut areas: Vec<(u64, u64, u64)>) -> Vec<(u64, u64, u64)> {
    areas.sort_by_key(|&(_, offset, _)| offset);
    let mut covered = 0u64;
    let mut out = Vec::with_capacity(areas.len());
    for (vaddr, offset, size) in areas {
        let end = offset.saturating_add(size);
        let start = offset.max(covered);
        if start >= end {
            continue;
        }
        out.push((vaddr.wrapping_add(start - offset), start, end - start));
        covered = end;
    }
    out
}

/// `areas` minus the file bytes `taken` covers. Both are sorted by offset
/// and disjoint (as `once_each` gives them), so one pass over each does it.
fn without(areas: Vec<(u64, u64, u64)>, taken: &[(u64, u64, u64)]) -> Vec<(u64, u64, u64)> {
    let mut out = Vec::with_capacity(areas.len());
    let mut t = taken.iter().peekable();
    for (vaddr, offset, size) in areas {
        let end = offset.saturating_add(size);
        let mut start = offset;
        // Skip the taken ranges that end before this area.
        while t
            .peek()
            .is_some_and(|&&(_, o, s)| o.saturating_add(s) <= start)
        {
            t.next();
        }
        let mut rest = t.clone();
        while start < end {
            match rest.peek() {
                Some(&&(_, o, s)) if o < end => {
                    if o > start {
                        out.push((vaddr.wrapping_add(start - offset), start, o - start));
                    }
                    start = start.max(o.saturating_add(s));
                    rest.next();
                }
                _ => {
                    out.push((vaddr.wrapping_add(start - offset), start, end - start));
                    start = end;
                }
            }
        }
    }
    out
}

/// The strings of `areas` (vaddr, offset, size) with the caps.
fn scan_strings(bytes: &[u8], areas: Vec<(u64, u64, u64)>) -> (Vec<(u64, String)>, bool) {
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    let mut scan_left = bytes.len();
    for (vaddr, offset, size) in areas {
        let Some(start) = usize::try_from(offset).ok().filter(|&s| s <= bytes.len()) else {
            truncated = true;
            continue;
        };
        let want = usize::try_from(size).unwrap_or(usize::MAX);
        let mut len = want.min(bytes.len() - start);
        if len < want {
            truncated = true;
        }
        if len > scan_left {
            len = scan_left;
            truncated = true;
        }
        scan_left -= len;
        let Some(area) = bytes.get(start..start + len) else {
            continue;
        };
        let mut run: Option<usize> = None;
        for (i, b) in area.iter().map(Some).chain([None]).enumerate() {
            if b.is_some_and(|b| (b' '..=b'~').contains(b)) {
                run.get_or_insert(i);
                continue;
            }
            let Some(from) = run.take() else { continue };
            if i - from < MIN_STRING {
                continue;
            }
            let keep = (i - from).min(MAX_NATIVE_STRING_LEN);
            if keep < i - from {
                truncated = true;
            }
            if out.len() >= MAX_NATIVE_STRINGS || used + keep > MAX_NATIVE_STRING_BYTES {
                return (out, true);
            }
            let text = area.get(from..from + keep).unwrap_or_default();
            used += keep;
            out.push((
                vaddr.wrapping_add(from as u64),
                String::from_utf8_lossy(text).into_owned(),
            ));
        }
    }
    (out, truncated)
}

/// Decodes a JNI function name as the JNI specification mangles it:
/// `Java_` + class + `_` + method, and for overloads `__` + the argument
/// descriptors. `_` separates parts (`/` in the class, `.` here), `_1` is
/// `_`, `_2` is `;`, `_3` is `[`, `_0xxxx` is a UTF-16 unit. The signature
/// comes back in parentheses (`(Ljava/lang/String;I)`). `None` for anything
/// else, and for names over `MAX_SYMBOL_NAME` bytes, so the output is
/// bounded by the input; control and invisible characters come out as
/// U+FFFD.
pub fn decode_jni(name: &str) -> Option<JniName> {
    if name.len() > MAX_SYMBOL_NAME {
        return None;
    }
    let rest = name.strip_prefix("Java_")?.as_bytes();
    let (parts, sig) = demangle(rest, true)?;
    let signature = match sig {
        Some(sig) => {
            let (parts, _) = demangle(sig, false)?;
            Some(format!("({})", parts.join("/")))
        }
        None => None,
    };
    let (method, class) = parts.split_last()?;
    if class.is_empty() || parts.iter().any(String::is_empty) {
        return None;
    }
    Some(JniName {
        class: class.join("."),
        method: method.clone(),
        signature,
    })
}

/// Splits mangled text at its `_` separators, decoding escapes. With
/// `allow_sig`, `__` ends the parts and the rest is returned as the
/// signature. An empty part, a part starting with a raw digit, a bad escape
/// or a character other than ASCII letters and digits is `None`. The
/// signature's own parts may be empty only when it is empty itself.
fn demangle(b: &[u8], allow_sig: bool) -> Option<(Vec<String>, Option<&[u8]>)> {
    let mut parts = Vec::new();
    let mut cur = Units::default();
    let mut i = 0;
    let mut sig = None;
    while let Some(&c) = b.get(i) {
        if c != b'_' {
            if !c.is_ascii_alphanumeric() || (cur.is_empty() && c.is_ascii_digit()) {
                return None;
            }
            cur.push(char::from(c));
            i += 1;
            continue;
        }
        match b.get(i + 1) {
            Some(b'1') => cur.push('_'),
            Some(b'2') => cur.push(';'),
            Some(b'3') => cur.push('['),
            Some(b'0') => {
                let hex = std::str::from_utf8(b.get(i + 2..i + 6)?).ok()?;
                if !hex.bytes().all(|h| h.is_ascii_hexdigit()) {
                    return None;
                }
                cur.unit(u16::from_str_radix(hex, 16).ok()?);
                i += 6;
                continue;
            }
            Some(b'_') if allow_sig => {
                sig = Some(b.get(i + 2..)?);
                break;
            }
            Some(n) if n.is_ascii_digit() || *n == b'_' => return None,
            _ => {
                parts.push(cur.finish());
                cur = Units::default();
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    let last = cur.finish();
    if parts.is_empty() && last.is_empty() && !allow_sig {
        // An empty signature: no arguments.
        return Some((Vec::new(), None));
    }
    parts.push(last);
    if parts.iter().any(String::is_empty) {
        return None;
    }
    Some((parts, sig))
}

/// Decoded text: characters and UTF-16 units, surrogates paired, a lone one
/// U+FFFD, control and invisible characters U+FFFD.
#[derive(Default)]
struct Units {
    text: String,
    high: Option<u16>,
}

impl Units {
    fn is_empty(&self) -> bool {
        self.text.is_empty() && self.high.is_none()
    }

    fn push(&mut self, c: char) {
        if self.high.take().is_some() {
            self.text.push(char::REPLACEMENT_CHARACTER);
        }
        let c = if c.is_control() || crate::axml::is_invisible(c) {
            char::REPLACEMENT_CHARACTER
        } else {
            c
        };
        self.text.push(c);
    }

    fn unit(&mut self, u: u16) {
        match (self.high.take(), u) {
            (Some(hi), 0xDC00..=0xDFFF) => {
                let c = 0x10000 + ((u32::from(hi) - 0xD800) << 10) + (u32::from(u) - 0xDC00);
                self.push(char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            (prev, 0xD800..=0xDBFF) => {
                if prev.is_some() {
                    self.text.push(char::REPLACEMENT_CHARACTER);
                }
                self.high = Some(u);
            }
            (prev, _) => {
                if prev.is_some() {
                    self.text.push(char::REPLACEMENT_CHARACTER);
                }
                self.push(char::from_u32(u32::from(u)).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
        }
    }

    fn finish(mut self) -> String {
        if self.high.take().is_some() {
            self.text.push(char::REPLACEMENT_CHARACTER);
        }
        self.text
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::testelf::{BASE, Built, Hash, Spec, TSym, build};

    fn names<'a>(it: impl Iterator<Item = &'a Symbol>) -> Vec<&'a str> {
        let mut v: Vec<&str> = it.map(|s| s.name.as_str()).collect();
        v.sort_unstable();
        v
    }

    fn basic(class64: bool) -> Spec {
        Spec {
            class64,
            machine: if class64 { 183 } else { 40 },
            dynsyms: vec![
                TSym::func("foo", 0x100, 16),
                TSym::object("bar", 0x200, 8),
                TSym::import("puts"),
                TSym::local("inner", 0x300),
            ],
            needed: vec!["liblog.so".to_string(), "libc.so".to_string()],
            rodata: b"abc\0hello\0\x01world!\0".to_vec(),
            data: b"secret1\0".to_vec(),
            plt: vec![3],
            ..Spec::default()
        }
    }

    #[test]
    fn elf64_and_elf32_sections_and_symbols() {
        for class64 in [true, false] {
            let built = build(&basic(class64));
            let info = parse_elf(&built.bytes).unwrap();
            let want = if class64 {
                ElfClass::Elf64
            } else {
                ElfClass::Elf32
            };
            assert_eq!(info.class, want);
            assert_eq!(info.machine, if class64 { 183 } else { 40 });
            assert_eq!(info.source, SymbolSource::SectionHeaders);
            let secs: Vec<&str> = info.sections.iter().map(|s| s.name.as_str()).collect();
            for want in [
                ".dynsym",
                ".dynstr",
                ".rodata",
                ".data",
                ".dynamic",
                ".shstrtab",
            ] {
                assert!(secs.contains(&want), "{want} in {secs:?}");
            }
            let dynsym = info.sections.iter().find(|s| s.name == ".dynsym").unwrap();
            let (off, size) = built.blob(".dynsym");
            assert_eq!(dynsym.kind, 11);
            assert_eq!(dynsym.offset, off as u64);
            assert_eq!(dynsym.size, size as u64);
            assert_eq!(dynsym.addr, BASE + off as u64);
            assert_eq!(info.segments.len(), 2);
            assert!(info.segments[0].exec && !info.segments[1].exec);
            let mapped: u64 = info.segments.iter().map(|s| s.filesz).sum();
            assert_eq!(mapped, built.bytes.len() as u64);
            let foo = info.symbols.iter().find(|s| s.name == "foo").unwrap();
            assert_eq!((foo.value, foo.size, foo.kind), (0x100, 16, SymKind::Func));
            assert!(foo.global && foo.defined && !foo.from_symtab);
            let bar = info.symbols.iter().find(|s| s.name == "bar").unwrap();
            assert_eq!(bar.kind, SymKind::Object);
            assert_eq!(info.symbols.len(), 4);
            assert!(!info.truncated, "{:?}", info.notes);
        }
    }

    #[test]
    fn unterminated_name_is_marked_cut() {
        let spec = Spec {
            dynsyms: vec![TSym::func("foo", 0x100, 16), TSym::func("zap", 0x200, 16)],
            ..Spec::default()
        };
        let mut built = build(&spec);
        let info = parse_elf(&built.bytes).unwrap();
        assert!(info.symbols.iter().all(|s| !s.name_cut));
        let dynstr = info
            .sections
            .iter()
            .find(|s| s.name == ".dynstr")
            .expect("a .dynstr");
        // The last name's NUL is the table's last byte: overwrite it.
        let last = (dynstr.offset + dynstr.size - 1) as usize;
        assert_eq!(built.bytes[last], 0);
        built.bytes[last] = b'q';
        let info = parse_elf(&built.bytes).unwrap();
        let cut = info
            .symbols
            .iter()
            .find(|s| s.name == "zapq")
            .expect("read up to the table's end");
        assert!(cut.name_cut, "no NUL before the end: cut");
        assert!(cut.jni.is_none());
        let foo = info.symbols.iter().find(|s| s.name == "foo").expect("foo");
        assert!(!foo.name_cut);
    }

    #[test]
    fn exports_and_imports_split() {
        let info = parse_elf(&build(&basic(true)).bytes).unwrap();
        assert_eq!(names(info.exports()), ["bar", "foo"]);
        assert_eq!(names(info.imports()), ["puts"]);
        assert!(!info.has_jni_onload());
        let mut spec = basic(true);
        spec.dynsyms.push(TSym::func("JNI_OnLoad", 0x400, 8));
        let info = parse_elf(&build(&spec).bytes).unwrap();
        assert!(info.has_jni_onload());
    }

    #[test]
    fn needed_libraries_listed() {
        for class64 in [true, false] {
            let info = parse_elf(&build(&basic(class64)).bytes).unwrap();
            assert_eq!(info.needed, ["liblog.so", "libc.so"]);
        }
    }

    #[test]
    fn symtab_symbols_marked() {
        let mut spec = basic(true);
        spec.symtab = Some(vec![
            TSym::local("helper", 0x500),
            TSym::func("foo", 0x100, 16),
        ]);
        let info = parse_elf(&build(&spec).bytes).unwrap();
        let helper = info.symbols.iter().find(|s| s.name == "helper").unwrap();
        assert!(helper.from_symtab && !helper.global && helper.defined);
        assert_eq!(info.symbols.iter().filter(|s| s.from_symtab).count(), 2);
        // Exports are the dynamic ones only, each once.
        assert_eq!(names(info.exports()), ["bar", "foo"]);
    }

    #[test]
    fn stripped_symtab_uses_dynsym() {
        let info = parse_elf(&build(&basic(true)).bytes).unwrap();
        assert_eq!(info.source, SymbolSource::SectionHeaders);
        assert!(info.symbols.iter().all(|s| !s.from_symtab));
        assert_eq!(names(info.exports()), ["bar", "foo"]);
    }

    #[test]
    fn no_section_headers_falls_back_to_dynamic() {
        for class64 in [true, false] {
            for hash in [Hash::Sysv, Hash::Gnu] {
                let mut spec = basic(class64);
                spec.section_headers = false;
                spec.hash = hash;
                let built = build(&spec);
                let info = parse_elf(&built.bytes).unwrap();
                assert_eq!(info.source, SymbolSource::DynamicSegment);
                assert!(info.sections.is_empty());
                assert_eq!(names(info.exports()), ["bar", "foo"], "{hash:?}");
                assert_eq!(names(info.imports()), ["puts"]);
                assert_eq!(info.needed, ["liblog.so", "libc.so"]);
                assert_eq!(
                    info.plt,
                    [PltSlot {
                        index: 0,
                        symbol: "puts".to_string()
                    }]
                );
                assert!(!info.truncated, "{:?}", info.notes);
                // Strings come from the segments then.
                let strings = native_strings(&built.bytes, &info);
                assert!(strings.from_segments && !strings.unreadable);
                assert!(strings.strings.iter().any(|(_, s)| s == "hello"));
            }
        }
    }

    #[test]
    fn dt_hash_count_used() {
        let mut spec = basic(true);
        spec.section_headers = false;
        let mut built = build(&spec);
        // nchain = 2: the null symbol and "foo".
        let (off, _) = built.blob(".hash");
        built.put_u32(off + 4, 2);
        let info = parse_elf(&built.bytes).unwrap();
        assert_eq!(names(info.symbols.iter()), ["foo"]);
        // nchain past the file is bounded by the file.
        built.put_u32(off + 4, u32::MAX);
        let info = parse_elf(&built.bytes).unwrap();
        assert!(info.truncated);
        assert!(info.symbols.len() < 1000);
        assert!(!info.notes.is_empty());
    }

    #[test]
    fn no_hash_table_is_said_not_shown_empty() {
        let mut spec = basic(true);
        spec.section_headers = false;
        spec.hash = Hash::None;
        let info = parse_elf(&build(&spec).bytes).unwrap();
        assert!(info.symbols.is_empty() && info.symbols_unreadable);
        assert!(info.truncated);
        assert!(
            info.notes.iter().any(|n| n.contains("hash")),
            "{:?}",
            info.notes
        );
        // The rest is still read.
        assert_eq!(info.needed, ["liblog.so", "libc.so"]);
    }

    #[test]
    fn gnu_hash_walk_is_bounded() {
        let mut spec = basic(true);
        spec.section_headers = false;
        spec.hash = Hash::Gnu;
        // Zero words after the chain: no end bit for a long way.
        spec.rodata = vec![0u8; 1_200_000];
        spec.plt.clear();
        let mut built = build(&spec);
        let (off, size) = built.blob(".gnu.hash");
        // Clear the last chain word's end bit.
        built.put_u32(off + size - 4, 0);
        let start = Instant::now();
        let info = parse_elf(&built.bytes).unwrap();
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(info.truncated);
        assert!(info.symbols.len() <= MAX_SYMBOLS);
        assert!(
            info.notes.iter().any(|n| n.contains("hash")),
            "{:?}",
            info.notes
        );
        // A bucket past the file: no symbols counted, said so.
        let mut built = build(&{
            let mut s = basic(true);
            s.section_headers = false;
            s.hash = Hash::Gnu;
            s
        });
        let (off, _) = built.blob(".gnu.hash");
        built.put_u32(off + 16 + 8, 0x7fff_ffff);
        let info = parse_elf(&built.bytes).unwrap();
        assert!(info.truncated);
        assert!(info.symbols.len() <= MAX_SYMBOLS);
        assert!(!info.notes.is_empty());
    }

    #[test]
    fn plt_slots_from_rela_plt() {
        for class64 in [true, false] {
            let mut spec = basic(class64);
            spec.dynsyms.push(TSym::import("strlen"));
            spec.plt = vec![5, 3, 0, 5];
            let info = parse_elf(&build(&spec).bytes).unwrap();
            let slots: Vec<(u32, &str)> = info
                .plt
                .iter()
                .map(|p| (p.index, p.symbol.as_str()))
                .collect();
            assert_eq!(slots, [(0, "strlen"), (1, "puts"), (3, "strlen")]);
        }
    }

    #[test]
    fn zero_size_symbol_runs_to_next() {
        let mut spec = basic(true);
        spec.dynsyms.push(TSym::func("nosize", 0x600, 0));
        let info = parse_elf(&build(&spec).bytes).unwrap();
        let s = info.symbols.iter().find(|s| s.name == "nosize").unwrap();
        assert_eq!(s.size, 0);
    }

    #[test]
    fn native_strings_from_rodata_min_4_and_capped() {
        let built = build(&basic(true));
        let info = parse_elf(&built.bytes).unwrap();
        let NativeStrings {
            strings,
            truncated,
            from_segments,
            unreadable,
        } = native_strings(&built.bytes, &info);
        // Every PT_LOAD's bytes are read, so the dynamic string table's
        // names are there too; only the runs of 4 or more.
        assert!(!truncated && from_segments && !unreadable);
        let (ro, _) = built.blob(".rodata");
        let (data, _) = built.blob(".data");
        let ro = BASE + ro as u64;
        let data = BASE + data as u64;
        for want in [
            (ro + 4, "hello".to_string()),
            (ro + 11, "world!".to_string()),
            (data, "secret1".to_string()),
        ] {
            assert!(strings.contains(&want), "{want:?} in {strings:?}");
        }
        assert!(strings.iter().any(|(_, s)| s == "liblog.so"));
        assert!(strings.iter().all(|(_, s)| s.len() >= 4 && s != "abc"));
        // Each file byte is read once: no string twice at one address.
        let mut at: Vec<u64> = strings.iter().map(|(a, _)| *a).collect();
        at.sort_unstable();
        at.dedup();
        assert_eq!(at.len(), strings.len());
        // Overlapping PT_LOADs are read once too: the first now covers the
        // whole file.
        let mut doubled = build(&basic(true));
        let at = doubled.pfilesz_at(0);
        let len = doubled.bytes.len() as u64;
        doubled.put_word(at, len);
        let info = parse_elf(&doubled.bytes).unwrap();
        let again = native_strings(&doubled.bytes, &info);
        let hellos = again.strings.iter().filter(|(_, s)| s == "hello").count();
        assert_eq!(hellos, 1, "{:?}", again.strings);
        // The count cap.
        let mut spec = basic(true);
        spec.rodata = b"abcd\0".repeat(MAX_NATIVE_STRINGS + 10);
        let built = build(&spec);
        let info = parse_elf(&built.bytes).unwrap();
        let NativeStrings {
            strings, truncated, ..
        } = native_strings(&built.bytes, &info);
        assert!(truncated);
        assert_eq!(strings.len(), MAX_NATIVE_STRINGS);
        // The byte cap.
        let mut spec = basic(true);
        spec.rodata = [vec![b'A'; 1000], vec![0]].concat().repeat(3000);
        let built = build(&spec);
        let info = parse_elf(&built.bytes).unwrap();
        let NativeStrings {
            strings, truncated, ..
        } = native_strings(&built.bytes, &info);
        assert!(truncated);
        let total: usize = strings.iter().map(|(_, s)| s.len()).sum();
        assert!(total <= MAX_NATIVE_STRING_BYTES);
        assert!(total > MAX_NATIVE_STRING_BYTES - 1000);
    }

    #[test]
    fn big_endian_is_unsupported() {
        let mut built = build(&basic(true));
        built.bytes[5] = 2;
        assert!(matches!(
            parse_elf(&built.bytes),
            Err(ApkError::Unsupported(_))
        ));
    }

    /// A library whose `.dynsym` header is damaged: the table is reported
    /// malformed, the loader's view (`PT_DYNAMIC`) still gives the symbols,
    /// and the sections stay listed.
    fn dynsym_reported_malformed(bytes: &[u8]) {
        let info = parse_elf(bytes).unwrap();
        assert!(
            info.notes
                .iter()
                .any(|n| n.contains(".dynsym") && n.contains("malformed")),
            "{:?}",
            info.notes
        );
        assert_eq!(info.source, SymbolSource::DynamicSegment);
        assert_eq!(names(info.exports()), ["bar", "foo"]);
        assert_eq!(names(info.imports()), ["puts"]);
        assert!(info.sections.iter().any(|s| s.name == ".rodata"));
        assert!(!info.symbols_unreadable && !info.sections_unreadable);
    }

    #[test]
    fn zero_entsize_is_malformed() {
        for class64 in [true, false] {
            let mut built = build(&basic(class64));
            let at = built.entsize_at(".dynsym");
            built.put_word(at, 0);
            dynsym_reported_malformed(&built.bytes);
        }
    }

    #[test]
    fn dynsym_linking_to_itself_is_malformed() {
        let mut built = build(&basic(true));
        let at = built.link_at(".dynsym");
        built.put_u32(at, 1);
        dynsym_reported_malformed(&built.bytes);
        // Linking past the section list too.
        built.put_u32(at, 999);
        dynsym_reported_malformed(&built.bytes);
    }

    #[test]
    fn damaged_dynsym_header_keeps_exports_via_dynamic() {
        for class64 in [true, false] {
            let mut built = build(&basic(class64));
            let at = built.offset_at(".dynsym");
            built.put_word(at, 0x7fff_0000);
            dynsym_reported_malformed(&built.bytes);
            let mut built = build(&basic(class64));
            let at = built.entsize_at(".dynsym");
            built.put_word(at, 7);
            dynsym_reported_malformed(&built.bytes);
        }
    }

    #[test]
    fn damaged_symtab_keeps_dynamic_symbols() {
        let mut spec = basic(true);
        spec.symtab = Some(vec![
            TSym::local("helper", 0x500),
            TSym::func("foo", 0x100, 16),
        ]);
        for damage in 0..3 {
            let mut built = build(&spec);
            match damage {
                0 => {
                    let at = built.link_at(".symtab");
                    built.put_u32(at, 0);
                }
                1 => {
                    let at = built.entsize_at(".symtab");
                    built.put_word(at, 0);
                }
                _ => {
                    let at = built.size_at(".symtab");
                    built.put_word(at, 0x7fff_ffff);
                }
            }
            let info = parse_elf(&built.bytes).unwrap();
            assert_eq!(names(info.exports()), ["bar", "foo"]);
            assert!(info.symbols.iter().all(|s| !s.from_symtab));
            assert!(info.truncated);
            assert!(
                info.notes.iter().any(|n| n.contains(".symtab")),
                "{:?}",
                info.notes
            );
        }
    }

    #[test]
    fn bad_rela_plt_header_keeps_symbols() {
        for class64 in [true, false] {
            let name = if class64 { ".rela.plt" } else { ".rel.plt" };
            for damage in 0..2 {
                let mut built = build(&basic(class64));
                if damage == 0 {
                    let at = built.entsize_at(name);
                    built.put_word(at, 0);
                } else {
                    let at = built.link_at(name);
                    built.put_u32(at, 2);
                }
                let info = parse_elf(&built.bytes).unwrap();
                assert_eq!(names(info.exports()), ["bar", "foo"]);
                // The loader's DT_JMPREL still names the slots.
                assert_eq!(
                    info.plt,
                    [PltSlot {
                        index: 0,
                        symbol: "puts".to_string()
                    }]
                );
                assert!(
                    info.notes.iter().any(|n| n.contains(name)),
                    "{:?}",
                    info.notes
                );
            }
        }
    }

    /// Section headers ignored: no sections (shown as unreadable), symbols
    /// through `PT_DYNAMIC`, strings from the segments.
    fn sections_ignored(bytes: &[u8]) {
        let info = parse_elf(bytes).unwrap();
        assert!(info.sections.is_empty());
        assert!(info.sections_unreadable && info.truncated);
        assert!(
            info.notes.iter().any(|n| n.contains("Section headers")),
            "{:?}",
            info.notes
        );
        assert_eq!(info.source, SymbolSource::DynamicSegment);
        assert_eq!(names(info.exports()), ["bar", "foo"]);
        assert_eq!(info.needed, ["liblog.so", "libc.so"]);
        assert_eq!(info.plt.len(), 1);
        let strings = native_strings(bytes, &info);
        assert!(strings.from_segments);
        assert!(strings.strings.iter().any(|(_, s)| s == "secret1"));
    }

    #[test]
    fn too_many_sections_falls_back_to_dynamic() {
        for class64 in [true, false] {
            let mut built = build(&basic(class64));
            let at = built.shnum_at();
            built.put_u16(at, (MAX_SECTIONS + 1) as u16);
            sections_ignored(&built.bytes);
        }
    }

    #[test]
    fn bad_shentsize_falls_back_to_dynamic() {
        for class64 in [true, false] {
            let mut built = build(&basic(class64));
            let at = built.shentsize_at();
            built.put_u16(at, 63);
            sections_ignored(&built.bytes);
        }
    }

    #[test]
    fn strings_from_segments_when_sections_unnamed() {
        let mut built = build(&basic(true));
        // e_shstrndx names .dynsym, not a string table: every name is "?".
        let at = built.shstrndx_at();
        built.put_u16(at, 1);
        let info = parse_elf(&built.bytes).unwrap();
        assert!(info.notes.iter().any(|n| n.contains("Section names")));
        let strings = native_strings(&built.bytes, &info);
        assert!(strings.from_segments && !strings.unreadable);
        let (ro, _) = built.blob(".rodata");
        assert!(
            strings
                .strings
                .contains(&(BASE + ro as u64 + 4, "hello".to_string()))
        );
        // Renamed string sections: the same.
        let mut built = build(&basic(true));
        let (off, size) = built.blob(".shstrtab");
        for b in &mut built.bytes[off..off + size] {
            if *b == b'.' {
                *b = b'_';
            }
        }
        let info = parse_elf(&built.bytes).unwrap();
        let strings = native_strings(&built.bytes, &info);
        assert!(strings.from_segments);
        assert!(strings.strings.iter().any(|(_, s)| s == "hello"));
    }

    #[test]
    fn strings_unreadable_is_flagged() {
        // No section headers and no PT_LOAD in the file.
        let mut spec = basic(true);
        spec.section_headers = false;
        let mut built = build(&spec);
        for i in 0..2 {
            let at = built.poffset_at(i);
            built.put_word(at, 0x7fff_0000);
        }
        let info = parse_elf(&built.bytes).unwrap();
        let strings = native_strings(&built.bytes, &info);
        assert!(strings.unreadable);
        assert!(strings.strings.is_empty());
        // String sections past the file too.
        let mut built = build(&basic(true));
        for name in [".rodata", ".data.rel.ro", ".data"] {
            let at = built.offset_at(name);
            built.put_word(at, 0x7fff_0000);
        }
        for i in 0..2 {
            let at = built.poffset_at(i);
            built.put_word(at, 0x7fff_0000);
        }
        let info = parse_elf(&built.bytes).unwrap();
        let strings = native_strings(&built.bytes, &info);
        assert!(strings.unreadable);
    }

    #[test]
    fn strings_from_sections_when_no_readable_load() {
        let mut built = build(&basic(true));
        for i in 0..2 {
            let at = built.poffset_at(i);
            built.put_word(at, 0x7fff_0000);
        }
        let info = parse_elf(&built.bytes).unwrap();
        let strings = native_strings(&built.bytes, &info);
        assert!(!strings.unreadable && !strings.from_segments);
        let (ro, _) = built.blob(".rodata");
        assert!(
            strings
                .strings
                .contains(&(BASE + ro as u64 + 4, "hello".to_string()))
        );
    }

    #[test]
    fn renamed_rodata_strings_still_found() {
        let mut built = build(&basic(true));
        // ".rodata" -> ".xodata", and the string sections' names elsewhere.
        let (off, size) = built.blob(".shstrtab");
        for b in &mut built.bytes[off..off + size] {
            if *b == b'r' || *b == b'a' {
                *b = b'x';
            }
        }
        let info = parse_elf(&built.bytes).unwrap();
        assert!(!info.sections.iter().any(|s| s.name == ".rodata"));
        let strings = native_strings(&built.bytes, &info);
        assert!(!strings.unreadable);
        let (ro, _) = built.blob(".rodata");
        let (data, _) = built.blob(".data");
        assert!(
            strings
                .strings
                .contains(&(BASE + ro as u64 + 4, "hello".to_string()))
        );
        assert!(
            strings
                .strings
                .contains(&(BASE + data as u64, "secret1".to_string()))
        );
    }

    #[test]
    fn data_segments_scanned_before_code() {
        // More names in the R+X segment (.dynstr) than the string cap, ahead
        // of the data in file order: the cap costs code runs, not data.
        let mut spec = basic(true);
        spec.dynsyms = (0..MAX_NATIVE_STRINGS + 100)
            .map(|i| TSym::func(&format!("sym{i:06}"), i as u64, 4))
            .collect();
        spec.plt.clear();
        let built = build(&spec);
        let info = parse_elf(&built.bytes).unwrap();
        let strings = native_strings(&built.bytes, &info);
        assert!(strings.truncated);
        let (ro, _) = built.blob(".rodata");
        let (data, _) = built.blob(".data");
        assert!(
            strings
                .strings
                .contains(&(BASE + ro as u64 + 4, "hello".to_string()))
        );
        assert!(
            strings
                .strings
                .contains(&(BASE + data as u64, "secret1".to_string()))
        );
        // A code segment overlapping the data one doesn't take its bytes:
        // the data is still scanned first and once.
        let mut built = build(&spec);
        let at = built.pfilesz_at(0);
        let len = built.bytes.len() as u64;
        built.put_word(at, len);
        let info = parse_elf(&built.bytes).unwrap();
        let strings = native_strings(&built.bytes, &info);
        let secrets = strings
            .strings
            .iter()
            .filter(|(_, s)| s == "secret1")
            .count();
        assert_eq!(secrets, 1);
    }

    #[test]
    fn rodata_in_exec_segment_strings_found() {
        for class64 in [true, false] {
            let mut built = build(&basic(class64));
            // Both PT_LOADs executable: .rodata sits in an exec segment.
            let at = built.pflags_at(1);
            built.put_u32(at, 5);
            let info = parse_elf(&built.bytes).unwrap();
            assert!(info.segments.iter().all(|s| s.exec));
            let strings = native_strings(&built.bytes, &info);
            assert!(!strings.unreadable);
            let (ro, _) = built.blob(".rodata");
            assert!(
                strings
                    .strings
                    .contains(&(BASE + ro as u64 + 11, "world!".to_string()))
            );
            // Renamed sections as well: the segment bytes still give them.
            let (off, size) = built.blob(".shstrtab");
            for b in &mut built.bytes[off..off + size] {
                if *b == b'.' {
                    *b = b'_';
                }
            }
            let info = parse_elf(&built.bytes).unwrap();
            let strings = native_strings(&built.bytes, &info);
            assert!(!strings.unreadable);
            assert!(
                strings
                    .strings
                    .contains(&(BASE + ro as u64 + 11, "world!".to_string()))
            );
        }
    }

    #[test]
    fn unreadable_plt_is_flagged() {
        for class64 in [true, false] {
            let word = if class64 { 8 } else { 4 };
            let find = |built: &Built, tag: u64| {
                let (off, size) = built.blob(".dynamic");
                (off..off + size).step_by(2 * word).find(|&at| {
                    let mut v = [0u8; 8];
                    v[..word].copy_from_slice(&built.bytes[at..at + word]);
                    u64::from_le_bytes(v) == tag
                })
            };
            // An unknown DT_PLTREL.
            let mut built = build(&basic(class64));
            let at = find(&built, 20).unwrap();
            built.put_word(at + word, 99);
            let info = parse_elf(&built.bytes).unwrap();
            assert!(info.plt.is_empty() && info.plt_unreadable && info.truncated);
            // DT_JMPREL mapped by no PT_LOAD.
            let mut built = build(&basic(class64));
            let at = find(&built, 23).unwrap();
            built.put_word(at + word, 0x10);
            let info = parse_elf(&built.bytes).unwrap();
            assert!(info.plt.is_empty() && info.plt_unreadable);
            assert!(!info.notes.is_empty());
            // A damaged PLT section and no DT_JMPREL to fall back to.
            let mut built = build(&basic(class64));
            let at = find(&built, 23).unwrap();
            built.put_word(at, 0x7000_0000);
            let name = if class64 { ".rela.plt" } else { ".rel.plt" };
            let at = built.entsize_at(name);
            built.put_word(at, 0);
            let info = parse_elf(&built.bytes).unwrap();
            assert!(info.plt.is_empty() && info.plt_unreadable);
            // A library with no PLT at all is not unreadable.
            let mut spec = basic(class64);
            spec.plt.clear();
            let info = parse_elf(&build(&spec).bytes).unwrap();
            assert!(info.plt.is_empty() && !info.plt_unreadable);
        }
    }

    #[test]
    fn decoy_dynsym_section_loses_to_dt_symtab() {
        // A short .dynsym: only "foo" in the section's view.
        let mut built = build(&basic(true));
        let at = built.size_at(".dynsym");
        built.put_word(at, 48);
        let info = parse_elf(&built.bytes).unwrap();
        assert_eq!(info.source, SymbolSource::DynamicSegment);
        assert_eq!(names(info.exports()), ["bar", "foo"]);
        assert!(
            info.notes.iter().any(|n| n.contains("disagree")),
            "{:?}",
            info.notes
        );
        // A .dynsym pointing at a decoy table (here .symtab's).
        let mut spec = basic(true);
        spec.symtab = Some(vec![TSym::func("decoy", 0x500, 4)]);
        let mut built = build(&spec);
        let (off, size) = built.blob(".symtab");
        let link = built.link_at(".symtab");
        let strtab = u32::from_le_bytes(built.bytes[link..link + 4].try_into().unwrap());
        let at = built.offset_at(".dynsym");
        built.put_word(at, off as u64);
        let at = built.size_at(".dynsym");
        built.put_word(at, size as u64);
        let at = built.link_at(".dynsym");
        built.put_u32(at, strtab);
        let info = parse_elf(&built.bytes).unwrap();
        assert_eq!(info.source, SymbolSource::DynamicSegment);
        assert_eq!(names(info.exports()), ["bar", "foo"]);
        assert!(info.notes.iter().any(|n| n.contains("disagree")));
    }

    #[test]
    fn bad_dt_syment_is_said_not_an_error() {
        let mut built = build(&basic(true));
        let (off, size) = built.blob(".dynamic");
        for at in (off..off + size).step_by(16) {
            let tag = u64::from_le_bytes(built.bytes[at..at + 8].try_into().unwrap());
            if tag == 11 {
                built.put_word(at + 8, 0);
            }
        }
        let info = parse_elf(&built.bytes).unwrap();
        assert!(info.sections.iter().any(|s| s.name == ".rodata"));
        assert!(
            info.notes.iter().any(|n| n.contains("DT_SYMENT")),
            "{:?}",
            info.notes
        );
        assert!(info.truncated);
        // Without section headers there is nothing else: unreadable.
        let mut spec = basic(true);
        spec.section_headers = false;
        let mut built = build(&spec);
        let (off, size) = built.blob(".dynamic");
        for at in (off..off + size).step_by(16) {
            let tag = u64::from_le_bytes(built.bytes[at..at + 8].try_into().unwrap());
            if tag == 11 {
                built.put_word(at + 8, 0);
            }
        }
        let info = parse_elf(&built.bytes).unwrap();
        assert!(info.symbols_unreadable && info.symbols.is_empty());
    }

    #[test]
    fn name_past_strtab_is_skipped() {
        let mut built = build(&basic(true));
        let (off, _) = built.blob(".dynsym");
        // The first real symbol ("foo") names text past `.dynstr`.
        built.put_u32(off + 24, 0x00ff_ffff);
        let info = parse_elf(&built.bytes).unwrap();
        assert_eq!(names(info.symbols.iter()), ["bar", "inner", "puts"]);
        assert!(
            info.notes.iter().any(|n| n.contains("string table")),
            "{:?}",
            info.notes
        );
    }

    #[test]
    fn shnum_over_file_falls_back_to_dynamic() {
        for class64 in [true, false] {
            let mut built = build(&basic(class64));
            let at = built.shnum_at();
            built.put_u16(at, 4000);
            sections_ignored(&built.bytes);
            // A section header table starting past the file: the same.
            let mut built = build(&basic(class64));
            let at = if class64 { 40 } else { 32 };
            built.put_word(at, 0x7fff_0000);
            sections_ignored(&built.bytes);
        }
    }

    #[test]
    fn symbols_over_cap_truncate() {
        let mut spec = basic(true);
        spec.dynsyms = (0..MAX_SYMBOLS + 5)
            .map(|i| TSym::func(if i % 2 == 0 { "even" } else { "odd" }, i as u64, 4))
            .collect();
        spec.plt.clear();
        let start = Instant::now();
        let info = parse_elf(&build(&spec).bytes).unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(info.symbols.len(), MAX_SYMBOLS);
        assert!(info.truncated);
        assert!(!info.notes.is_empty());
    }

    #[test]
    fn long_names_are_cut_and_plain() {
        let long = "x".repeat(5000);
        let mut spec = basic(true);
        spec.dynsyms.push(TSym::func(&long, 0x700, 4));
        spec.dynsyms
            .push(TSym::func("bad\u{202e}\u{1}name", 0x710, 4));
        let info = parse_elf(&build(&spec).bytes).unwrap();
        assert!(info.symbols.iter().any(|s| s.name.len() == MAX_SYMBOL_NAME));
        assert!(info.symbols.iter().all(|s| s.name.len() <= MAX_SYMBOL_NAME));
        assert!(
            info.symbols
                .iter()
                .any(|s| s.name == "bad\u{fffd}\u{fffd}name")
        );
    }

    #[test]
    fn jni_name_of_allsafe_export_decodes() {
        let name = "Java_infosecadventures_allsafe_challenges_NativeLibrary_checkPassword";
        assert_eq!(
            decode_jni(name),
            Some(JniName {
                class: "infosecadventures.allsafe.challenges.NativeLibrary".to_string(),
                method: "checkPassword".to_string(),
                signature: None,
            })
        );
        let mut spec = basic(true);
        spec.dynsyms.push(TSym::func(name, 0x800, 32));
        let info = parse_elf(&build(&spec).bytes).unwrap();
        let s = info.exports().find(|s| s.name == name).unwrap();
        assert_eq!(s.jni.as_ref().unwrap().method, "checkPassword");
        assert!(
            info.symbols
                .iter()
                .filter(|s| s.name != name)
                .all(|s| s.jni.is_none())
        );
    }

    #[test]
    fn jni_escapes_decode() {
        let j = decode_jni("Java_com_ex_1ample_My_00024Inner_run__Ljava_lang_String_2_3I").unwrap();
        assert_eq!(j.class, "com.ex_ample.My$Inner");
        assert_eq!(j.method, "run");
        assert_eq!(j.signature.as_deref(), Some("(Ljava/lang/String;[I)"));
        let j = decode_jni("Java_a_B_m_0263a").unwrap();
        assert_eq!((j.class.as_str(), j.method.as_str()), ("a.B", "m\u{263a}"));
        // A surrogate pair, and a lone one.
        let j = decode_jni("Java_B_m_0d83d_0de00x").unwrap();
        assert_eq!(j.method, "m\u{1f600}x");
        let j = decode_jni("Java_B_m_0d83dx").unwrap();
        assert_eq!(j.method, "m\u{fffd}x");
        // An empty signature (no arguments).
        let j = decode_jni("Java_B_m__").unwrap();
        assert_eq!(j.signature.as_deref(), Some("()"));
        // A control character comes out plain.
        let j = decode_jni("Java_B_m_00001").unwrap();
        assert_eq!(j.method, "m\u{fffd}");
    }

    #[test]
    fn non_jni_names_are_none() {
        for name in [
            "foo",
            "JNI_OnLoad",
            "Java_",
            "Java_Foo",
            "Java_a__b",
            "Java_a_b_",
            "Java__a_b",
            "Java_a__b_c",
            "Java_a_0zzzz_b",
            "Java_a_00",
            "Java_a$b_c",
            "Java_a_4b_c",
            "Java_a_b__L_9",
        ] {
            assert_eq!(decode_jni(name), None, "{name}");
        }
        let long = format!("Java_a_{}", "b".repeat(MAX_SYMBOL_NAME));
        assert_eq!(decode_jni(&long), None);
    }

    fn full(class64: bool, headers: bool) -> Built {
        let mut spec = basic(class64);
        spec.symtab = Some(vec![
            TSym::local("helper", 0x500),
            TSym::func("foo", 0x100, 16),
        ]);
        spec.dynsyms.push(TSym::func("Java_a_B_c", 0x900, 8));
        spec.section_headers = headers;
        spec.hash = if class64 { Hash::Gnu } else { Hash::Sysv };
        build(&spec)
    }

    fn exercise(bytes: &[u8]) {
        if let Ok(info) = parse_elf(bytes) {
            let _ = native_strings(bytes, &info);
            let _ = info.exports().count();
            let _ = info.imports().count();
            let _ = info.has_jni_onload();
            assert!(info.symbols.len() <= MAX_SYMBOLS);
            assert!(info.symbols.iter().all(|s| s.name.len() <= MAX_SYMBOL_NAME));
        }
    }

    #[test]
    fn truncated_at_every_offset_never_panics() {
        for class64 in [true, false] {
            for headers in [true, false] {
                let built = full(class64, headers);
                for len in 0..=built.bytes.len() {
                    exercise(&built.bytes[..len]);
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
    fn random_bytes_never_panic() {
        let start = Instant::now();
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        // Random bodies behind a valid identification.
        for i in 0..2000 {
            let len = rng.below(600);
            let mut v: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let ident = [0x7f, b'E', b'L', b'F', 1 + (i % 2) as u8, 1];
            for (d, s) in v.iter_mut().zip(ident) {
                *d = s;
            }
            exercise(&v);
        }
        // Mutations of real libraries: small values are the interesting ones.
        let bases: Vec<Built> = [(true, true), (false, true), (true, false), (false, false)]
            .into_iter()
            .map(|(c, h)| full(c, h))
            .collect();
        for i in 0..6000 {
            let mut v = bases[i % bases.len()].bytes.clone();
            for _ in 0..1 + rng.below(8) {
                let at = rng.below(v.len());
                v[at] = match rng.below(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => rng.below(16) as u8,
                    _ => rng.next() as u8,
                };
            }
            exercise(&v);
        }
        assert!(start.elapsed() < Duration::from_secs(30));
    }
}
