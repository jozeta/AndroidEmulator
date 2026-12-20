//! A small ELF writer for tests only: a little-endian shared library of
//! either class with `.dynsym`/`.dynstr`, a SysV or GNU hash table, a PLT
//! relocation table, `.rodata`, `.data.rel.ro`, `.data`, `.dynamic`, an
//! optional `.symtab`/`.strtab`, and optional section headers. Two `PT_LOAD`s
//! map the file at `BASE` (so addresses are file offsets plus `BASE`): R+X up
//! to `.rodata`, R+W from there on; a `PT_DYNAMIC` points at `.dynamic`. `Built` names where each section
//! header sits so a test can damage it.

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use std::collections::HashMap;

/// The virtual address of file offset 0.
pub(crate) const BASE: u64 = 0x4000;

pub(crate) const STT_OBJECT: u8 = 1;
pub(crate) const STT_FUNC: u8 = 2;
pub(crate) const STB_LOCAL: u8 = 0;
pub(crate) const STB_GLOBAL: u8 = 1;

#[derive(Clone, Debug)]
pub(crate) struct TSym {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub kind: u8,
    pub bind: u8,
    pub shndx: u16,
}

impl TSym {
    /// A defined global function.
    pub(crate) fn func(name: &str, value: u64, size: u64) -> TSym {
        TSym {
            name: name.to_string(),
            value,
            size,
            kind: STT_FUNC,
            bind: STB_GLOBAL,
            shndx: 7,
        }
    }

    /// A defined global object.
    pub(crate) fn object(name: &str, value: u64, size: u64) -> TSym {
        TSym {
            kind: STT_OBJECT,
            ..TSym::func(name, value, size)
        }
    }

    /// An undefined global function.
    pub(crate) fn import(name: &str) -> TSym {
        TSym {
            shndx: 0,
            ..TSym::func(name, 0, 0)
        }
    }

    /// A defined local function.
    pub(crate) fn local(name: &str, value: u64) -> TSym {
        TSym {
            bind: STB_LOCAL,
            ..TSym::func(name, value, 4)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sysv,
    Gnu,
    None,
}

#[derive(Clone, Debug)]
pub(crate) struct Spec {
    pub class64: bool,
    pub machine: u16,
    pub dynsyms: Vec<TSym>,
    pub symtab: Option<Vec<TSym>>,
    pub needed: Vec<String>,
    pub rodata: Vec<u8>,
    pub data_rel_ro: Vec<u8>,
    pub data: Vec<u8>,
    /// PLT relocations: each names a `.dynsym` index (1 is the first
    /// symbol in `dynsyms`).
    pub plt: Vec<u32>,
    pub section_headers: bool,
    pub hash: Hash,
}

impl Default for Spec {
    fn default() -> Spec {
        Spec {
            class64: true,
            machine: 183,
            dynsyms: Vec::new(),
            symtab: None,
            needed: Vec::new(),
            rodata: Vec::new(),
            data_rel_ro: Vec::new(),
            data: Vec::new(),
            plt: Vec::new(),
            section_headers: true,
            hash: Hash::Sysv,
        }
    }
}

pub(crate) struct Built {
    pub bytes: Vec<u8>,
    /// Section name -> offset of its header (empty without section headers).
    pub headers: HashMap<String, usize>,
    /// Section name -> (file offset, size) of its contents.
    pub blobs: HashMap<String, (usize, usize)>,
    pub class64: bool,
}

impl Built {
    pub(crate) fn put_u16(&mut self, at: usize, v: u16) {
        self.bytes[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn put_u32(&mut self, at: usize, v: u32) {
        self.bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn put_word(&mut self, at: usize, v: u64) {
        if self.class64 {
            self.bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
        } else {
            self.put_u32(at, v as u32);
        }
    }

    /// The header offset of section `name`.
    pub(crate) fn header(&self, name: &str) -> usize {
        self.headers[name]
    }

    /// Where `sh_link` sits in section `name`'s header.
    pub(crate) fn link_at(&self, name: &str) -> usize {
        self.header(name) + if self.class64 { 40 } else { 24 }
    }

    /// Where `sh_entsize` sits in section `name`'s header.
    pub(crate) fn entsize_at(&self, name: &str) -> usize {
        self.header(name) + if self.class64 { 56 } else { 36 }
    }

    /// Where `sh_offset` sits in section `name`'s header.
    pub(crate) fn offset_at(&self, name: &str) -> usize {
        self.header(name) + if self.class64 { 24 } else { 16 }
    }

    /// Where `sh_size` sits in section `name`'s header.
    pub(crate) fn size_at(&self, name: &str) -> usize {
        self.header(name) + if self.class64 { 32 } else { 20 }
    }

    /// Where `p_offset` sits in program header `i` (0 and 1 are the two
    /// `PT_LOAD`s, 2 is `PT_DYNAMIC`).
    pub(crate) fn poffset_at(&self, i: usize) -> usize {
        if self.class64 {
            64 + 56 * i + 8
        } else {
            52 + 32 * i + 4
        }
    }

    /// Where `p_filesz` sits in program header `i`.
    pub(crate) fn pfilesz_at(&self, i: usize) -> usize {
        if self.class64 {
            64 + 56 * i + 32
        } else {
            52 + 32 * i + 16
        }
    }

    /// Where `p_flags` sits in program header `i`.
    pub(crate) fn pflags_at(&self, i: usize) -> usize {
        if self.class64 {
            64 + 56 * i + 4
        } else {
            52 + 32 * i + 24
        }
    }

    /// Where `e_shentsize` sits.
    pub(crate) fn shentsize_at(&self) -> usize {
        if self.class64 { 58 } else { 46 }
    }

    /// Where `e_shstrndx` sits.
    pub(crate) fn shstrndx_at(&self) -> usize {
        if self.class64 { 62 } else { 50 }
    }

    /// Where `e_shnum` sits.
    pub(crate) fn shnum_at(&self) -> usize {
        if self.class64 { 60 } else { 48 }
    }

    /// The contents of section `name`: (file offset, size).
    pub(crate) fn blob(&self, name: &str) -> (usize, usize) {
        self.blobs[name]
    }
}

struct W {
    out: Vec<u8>,
    class64: bool,
}

impl W {
    fn u8(&mut self, v: u8) {
        self.out.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn word(&mut self, v: u64) {
        if self.class64 {
            self.u64(v);
        } else {
            self.u32(v as u32);
        }
    }
    fn align(&mut self) {
        while !self.out.len().is_multiple_of(8) {
            self.out.push(0);
        }
    }
}

/// A string table: "\0" then each distinct name once.
#[derive(Default)]
struct Strtab {
    bytes: Vec<u8>,
    at: HashMap<String, u32>,
}

impl Strtab {
    fn new() -> Strtab {
        Strtab {
            bytes: vec![0],
            at: HashMap::new(),
        }
    }
    fn add(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        if let Some(at) = self.at.get(s) {
            return *at;
        }
        let at = self.bytes.len() as u32;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        self.at.insert(s.to_string(), at);
        at
    }
}

fn symbols(w: &mut W, syms: &[TSym], strtab: &mut Strtab) {
    let entries = std::iter::once(None).chain(syms.iter().map(Some));
    for s in entries {
        let (name, value, size, info, shndx) = match s {
            None => (0, 0, 0, 0, 0),
            Some(s) => (
                strtab.add(&s.name),
                s.value,
                s.size,
                (s.bind << 4) | s.kind,
                s.shndx,
            ),
        };
        if w.class64 {
            w.u32(name);
            w.u8(info);
            w.u8(0);
            w.u16(shndx);
            w.u64(value);
            w.u64(size);
        } else {
            w.u32(name);
            w.u32(value as u32);
            w.u32(size as u32);
            w.u8(info);
            w.u8(0);
            w.u16(shndx);
        }
    }
}

struct Sec {
    name: &'static str,
    kind: u32,
    flags: u64,
    off: usize,
    size: usize,
    link: u32,
    entsize: u64,
}

pub(crate) fn build(spec: &Spec) -> Built {
    let class64 = spec.class64;
    let mut w = W {
        out: Vec::new(),
        class64,
    };
    let ehsize = if class64 { 64 } else { 52 };
    let phentsize = if class64 { 56 } else { 32 };
    let shentsize = if class64 { 64 } else { 40 };
    let symsize = if class64 { 24 } else { 16 };
    let word = if class64 { 8 } else { 4 };
    // Header, patched at the end.
    w.out.resize(ehsize + 3 * phentsize, 0);
    w.align();

    let mut dynstr = Strtab::new();
    let mut secs: Vec<Sec> = Vec::new();
    // .dynsym (1), .dynstr (2), hash (3), plt relocs (4), .rodata (5),
    // .data.rel.ro (6), .data (7), .dynamic (8), [.symtab (9), .strtab (10)],
    // .shstrtab (last).
    let dynsym_off = w.out.len();
    symbols(&mut w, &spec.dynsyms, &mut dynstr);
    let dynsym_size = w.out.len() - dynsym_off;
    w.align();
    let needed: Vec<u32> = spec.needed.iter().map(|n| dynstr.add(n)).collect();
    let dynstr_off = w.out.len();
    w.out.extend_from_slice(&dynstr.bytes);
    let dynstr_size = dynstr.bytes.len();
    w.align();
    let nsyms = spec.dynsyms.len() as u32 + 1;
    let hash_off = w.out.len();
    let (hash_name, hash_kind) = match spec.hash {
        Hash::Sysv | Hash::None => {
            w.u32(1);
            w.u32(nsyms);
            w.u32(0);
            for _ in 0..nsyms {
                w.u32(0);
            }
            (".hash", 5)
        }
        Hash::Gnu => {
            w.u32(1); // nbuckets
            w.u32(1); // symoffset
            w.u32(1); // bloom size
            w.u32(6); // bloom shift
            w.word(u64::MAX);
            w.u32(if nsyms > 1 { 1 } else { 0 });
            for i in 1..nsyms {
                w.u32(if i + 1 == nsyms { 1 } else { 2 });
            }
            (".gnu.hash", 0x6fff_fff6)
        }
    };
    let hash_size = w.out.len() - hash_off;
    w.align();
    let rel_off = w.out.len();
    for (i, sym) in spec.plt.iter().enumerate() {
        if class64 {
            w.u64(0x1000 + 8 * i as u64);
            w.u64((u64::from(*sym) << 32) | 1026);
            w.u64(0);
        } else {
            w.u32(0x1000 + 4 * i as u32);
            w.u32((*sym << 8) | 7);
        }
    }
    let rel_size = w.out.len() - rel_off;
    w.align();
    let blob = |w: &mut W, bytes: &[u8]| {
        let off = w.out.len();
        w.out.extend_from_slice(bytes);
        w.align();
        (off, bytes.len())
    };
    let rodata = blob(&mut w, &spec.rodata);
    let data_rel_ro = blob(&mut w, &spec.data_rel_ro);
    let data = blob(&mut w, &spec.data);
    let dynamic_off = w.out.len();
    let addr = |off: usize| BASE + off as u64;
    for n in &needed {
        w.word(1);
        w.word(u64::from(*n));
    }
    match spec.hash {
        Hash::Sysv => {
            w.word(4);
            w.word(addr(hash_off));
        }
        Hash::Gnu => {
            w.word(0x6fff_fef5);
            w.word(addr(hash_off));
        }
        Hash::None => {}
    }
    for (tag, val) in [
        (5, addr(dynstr_off)),
        (6, addr(dynsym_off)),
        (10, dynstr_size as u64),
        (11, symsize as u64),
    ] {
        w.word(tag);
        w.word(val);
    }
    if !spec.plt.is_empty() {
        for (tag, val) in [
            (23, addr(rel_off)),
            (2, rel_size as u64),
            (20, if class64 { 7 } else { 17 }),
        ] {
            w.word(tag);
            w.word(val);
        }
    }
    w.word(0);
    w.word(0);
    let dynamic_size = w.out.len() - dynamic_off;
    w.align();

    let (relname, relkind, relent) = if class64 {
        (".rela.plt", 4, 24)
    } else {
        (".rel.plt", 9, 8)
    };
    secs.push(Sec {
        name: ".dynsym",
        kind: 11,
        flags: 2,
        off: dynsym_off,
        size: dynsym_size,
        link: 2,
        entsize: symsize as u64,
    });
    secs.push(Sec {
        name: ".dynstr",
        kind: 3,
        flags: 2,
        off: dynstr_off,
        size: dynstr_size,
        link: 0,
        entsize: 0,
    });
    secs.push(Sec {
        name: hash_name,
        kind: hash_kind,
        flags: 2,
        off: hash_off,
        size: hash_size,
        link: 1,
        entsize: 4,
    });
    secs.push(Sec {
        name: relname,
        kind: relkind,
        flags: 2,
        off: rel_off,
        size: rel_size,
        link: 1,
        entsize: relent,
    });
    for (name, (off, size), flags) in [
        (".rodata", rodata, 2),
        (".data.rel.ro", data_rel_ro, 3),
        (".data", data, 3),
    ] {
        secs.push(Sec {
            name,
            kind: 1,
            flags,
            off,
            size,
            link: 0,
            entsize: 0,
        });
    }
    secs.push(Sec {
        name: ".dynamic",
        kind: 6,
        flags: 3,
        off: dynamic_off,
        size: dynamic_size,
        link: 2,
        entsize: 2 * word as u64,
    });
    if let Some(syms) = &spec.symtab {
        let mut strtab = Strtab::new();
        let off = w.out.len();
        symbols(&mut w, syms, &mut strtab);
        let size = w.out.len() - off;
        w.align();
        let str_off = w.out.len();
        w.out.extend_from_slice(&strtab.bytes);
        w.align();
        let index = secs.len() as u32 + 2;
        secs.push(Sec {
            name: ".symtab",
            kind: 2,
            flags: 0,
            off,
            size,
            link: index,
            entsize: symsize as u64,
        });
        secs.push(Sec {
            name: ".strtab",
            kind: 3,
            flags: 0,
            off: str_off,
            size: strtab.bytes.len(),
            link: 0,
            entsize: 0,
        });
    }
    let mut shstr = Strtab::new();
    let shstr_off;
    let shstr_size;
    {
        for s in &secs {
            shstr.add(s.name);
        }
        shstr.add(".shstrtab");
        shstr_off = w.out.len();
        w.out.extend_from_slice(&shstr.bytes);
        shstr_size = shstr.bytes.len();
        w.align();
    }
    let mut blobs: HashMap<String, (usize, usize)> = secs
        .iter()
        .map(|s| (s.name.to_string(), (s.off, s.size)))
        .collect();
    blobs.insert(".shstrtab".to_string(), (shstr_off, shstr_size));
    let mut headers = HashMap::new();
    let (shoff, shnum, shstrndx) = if spec.section_headers {
        let shoff = w.out.len();
        let shstrndx = secs.len() as u16 + 1;
        // The null section.
        w.out.resize(w.out.len() + shentsize, 0);
        let all = secs
            .iter()
            .map(|s| (s.name, s.kind, s.flags, s.off, s.size, s.link, s.entsize));
        let all: Vec<_> = all
            .chain(std::iter::once((
                ".shstrtab",
                3,
                0,
                shstr_off,
                shstr_size,
                0,
                0,
            )))
            .collect();
        for (name, kind, flags, off, size, link, entsize) in all {
            headers.insert(name.to_string(), w.out.len());
            w.u32(shstr.add(name));
            w.u32(kind);
            w.word(flags);
            w.word(addr(off));
            w.word(off as u64);
            w.word(size as u64);
            w.u32(link);
            w.u32(0);
            w.word(8);
            w.word(entsize);
        }
        (shoff, shstrndx + 1, shstrndx)
    } else {
        (0, 0, 0)
    };
    let file_len = w.out.len() as u64;

    // The ELF header and program headers.
    let mut h = W {
        out: Vec::new(),
        class64,
    };
    h.out.extend_from_slice(b"\x7fELF");
    h.u8(if class64 { 2 } else { 1 });
    h.u8(1);
    h.u8(1);
    h.out.resize(16, 0);
    h.u16(3); // ET_DYN
    h.u16(spec.machine);
    h.u32(1);
    h.word(0); // entry
    h.word(ehsize as u64); // phoff
    h.word(shoff as u64);
    h.u32(0);
    h.u16(ehsize as u16);
    h.u16(phentsize as u16);
    h.u16(3);
    h.u16(shentsize as u16);
    h.u16(shnum);
    h.u16(shstrndx);
    // PT_LOAD R+X up to .rodata, PT_LOAD R+W from there to the end, then
    // PT_DYNAMIC.
    let split = rodata.0;
    for (kind, flags, off, size) in [
        (1u32, 5u32, 0usize, split),
        (1, 6, split, file_len as usize - split),
        (2, 6, dynamic_off, dynamic_size),
    ] {
        if class64 {
            h.u32(kind);
            h.u32(flags);
            h.u64(off as u64);
            h.u64(addr(off));
            h.u64(addr(off));
            h.u64(size as u64);
            h.u64(size as u64);
            h.u64(0x1000);
        } else {
            h.u32(kind);
            h.u32(off as u32);
            h.u32(addr(off) as u32);
            h.u32(addr(off) as u32);
            h.u32(size as u32);
            h.u32(size as u32);
            h.u32(flags);
            h.u32(0x1000);
        }
    }
    w.out[..h.out.len()].copy_from_slice(&h.out);
    Built {
        bytes: w.out,
        headers,
        blobs,
        class64,
    }
}
