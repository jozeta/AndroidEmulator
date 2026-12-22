//! A small DEX writer for tests only: the tables, classes, class data, code
//! items (tries, handlers), debug info and static values a test asks for,
//! laid out as the DEX format describes. Raw overrides let a test write bytes
//! a real compiler never would.

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

pub const NO_INDEX: u32 = u32::MAX;

#[derive(Clone, Debug, Default)]
pub struct ProtoSpec {
    pub shorty: u32,
    pub ret: u32,
    pub params: Vec<u16>,
}

#[derive(Clone, Debug, Default)]
pub struct TrySpec {
    pub start: u32,
    pub count: u16,
    /// Index into `CodeSpec::handlers`.
    pub handler: usize,
}

#[derive(Clone, Debug, Default)]
pub struct HandlerSpec {
    pub catches: Vec<(u32, u32)>,
    pub catch_all: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct CodeSpec {
    pub registers: u16,
    pub ins: u16,
    pub outs: u16,
    pub insns: Vec<u16>,
    pub tries: Vec<TrySpec>,
    pub handlers: Vec<HandlerSpec>,
    /// Raw `encoded_catch_handler_list` bytes written instead of `handlers`
    /// (each try's `handler_off` is then its `handler` value as a byte
    /// offset).
    pub raw_handlers: Option<Vec<u8>>,
    pub debug: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub struct MethodSpec {
    pub method: u32,
    pub access: u32,
    pub code: Option<CodeSpec>,
}

#[derive(Clone, Debug)]
pub struct ClassSpec {
    pub class: u32,
    pub access: u32,
    pub superclass: u32,
    pub interfaces: Vec<u16>,
    pub source_file: u32,
    pub static_fields: Vec<(u32, u32)>,
    pub instance_fields: Vec<(u32, u32)>,
    pub direct_methods: Vec<MethodSpec>,
    pub virtual_methods: Vec<MethodSpec>,
    /// Raw `encoded_array` bytes for `static_values_off`.
    pub static_values: Option<Vec<u8>>,
    /// Raw `class_data_item` bytes written instead of the lists above.
    pub raw_class_data: Option<Vec<u8>>,
    /// Points `class_data_off` at this earlier class's class data.
    pub share_class_data_of: Option<usize>,
    /// Written as the class's `annotations_off`, as is (nothing is written
    /// there).
    pub annotations_off: u32,
}

impl Default for ClassSpec {
    fn default() -> ClassSpec {
        ClassSpec {
            class: 0,
            access: 1,
            superclass: NO_INDEX,
            interfaces: Vec::new(),
            source_file: NO_INDEX,
            static_fields: Vec::new(),
            instance_fields: Vec::new(),
            direct_methods: Vec::new(),
            virtual_methods: Vec::new(),
            static_values: None,
            raw_class_data: None,
            share_class_data_of: None,
            annotations_off: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DexSpec {
    /// 35 to 41 (written as `035` …).
    pub version: u16,
    pub strings: Vec<String>,
    /// Descriptor string index of each type.
    pub types: Vec<u32>,
    pub protos: Vec<ProtoSpec>,
    /// `(class, type, name)`.
    pub fields: Vec<(u16, u16, u32)>,
    /// `(class, proto, name)`.
    pub methods: Vec<(u16, u16, u32)>,
    pub classes: Vec<ClassSpec>,
    /// Raw `encoded_array` bytes of each call site item.
    pub call_sites: Vec<Vec<u8>>,
    /// The item each call site id points to (by `call_sites` index); empty
    /// for one id per item.
    pub call_site_ids: Vec<usize>,
    /// `(kind, field or method id)` of each method handle.
    pub method_handles: Vec<(u16, u16)>,
}

impl Default for DexSpec {
    fn default() -> DexSpec {
        DexSpec {
            version: 35,
            strings: Vec::new(),
            types: Vec::new(),
            protos: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            classes: Vec::new(),
            call_sites: Vec::new(),
            call_site_ids: Vec::new(),
            method_handles: Vec::new(),
        }
    }
}

pub fn uleb(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

pub fn sleb(mut v: i32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        if done {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// MUTF-8: NUL as `C0 80`, supplementary characters as two 3-byte
/// surrogates.
pub fn mutf8(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        match u {
            0 => out.extend_from_slice(&[0xC0, 0x80]),
            1..=0x7f => out.push(u as u8),
            0x80..=0x7ff => {
                out.push(0xC0 | (u >> 6) as u8);
                out.push(0x80 | (u & 0x3f) as u8);
            }
            _ => {
                out.push(0xE0 | (u >> 12) as u8);
                out.push(0x80 | ((u >> 6) & 0x3f) as u8);
                out.push(0x80 | (u & 0x3f) as u8);
            }
        }
    }
    out
}

fn align4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

fn put32(v: &mut [u8], at: usize, x: u32) {
    v[at..at + 4].copy_from_slice(&x.to_le_bytes());
}

fn put16(v: &mut [u8], at: usize, x: u16) {
    v[at..at + 2].copy_from_slice(&x.to_le_bytes());
}

impl DexSpec {
    /// The file, standing alone (035 to 040) or as the first file of a
    /// one-file container (041).
    pub fn write(&self) -> Vec<u8> {
        let mut v = self.write_at(0);
        if self.version >= 41 {
            let n = v.len() as u32;
            put32(&mut v, 0x70, n);
        }
        v
    }

    /// One logical file whose header starts at `base` in its container;
    /// every offset is from the container's start. `container_size` is left
    /// 0 for `container` to fill in.
    pub fn write_at(&self, base: u32) -> Vec<u8> {
        let header = if self.version >= 41 { 0x78 } else { 0x70 };
        let ns = self.strings.len();
        let nt = self.types.len();
        let np = self.protos.len();
        let nf = self.fields.len();
        let nm = self.methods.len();
        let nc = self.classes.len();
        let strings_off = header;
        let types_off = strings_off + 4 * ns;
        let protos_off = types_off + 4 * nt;
        let fields_off = protos_off + 12 * np;
        let methods_off = fields_off + 8 * nf;
        let classes_off = methods_off + 8 * nm;
        let data_off = classes_off + 32 * nc;
        let mut v = vec![0u8; data_off];
        let at = |v: &Vec<u8>| base + v.len() as u32;

        let mut string_offs = Vec::new();
        for s in &self.strings {
            string_offs.push(at(&v));
            v.extend(uleb(s.encode_utf16().count() as u32));
            v.extend(mutf8(s));
            v.push(0);
        }
        let mut proto_params = Vec::new();
        for p in &self.protos {
            if p.params.is_empty() {
                proto_params.push(0);
                continue;
            }
            align4(&mut v);
            proto_params.push(at(&v));
            v.extend((p.params.len() as u32).to_le_bytes());
            for t in &p.params {
                v.extend(t.to_le_bytes());
            }
        }
        let mut iface_offs = Vec::new();
        for c in &self.classes {
            if c.interfaces.is_empty() {
                iface_offs.push(0);
                continue;
            }
            align4(&mut v);
            iface_offs.push(at(&v));
            v.extend((c.interfaces.len() as u32).to_le_bytes());
            for t in &c.interfaces {
                v.extend(t.to_le_bytes());
            }
        }
        // Code items (each after its debug info), per class and method.
        let mut code_offs: Vec<Vec<u32>> = Vec::new();
        for c in &self.classes {
            let mut offs = Vec::new();
            for m in c.direct_methods.iter().chain(&c.virtual_methods) {
                let Some(code) = &m.code else {
                    offs.push(0);
                    continue;
                };
                let debug_off = match &code.debug {
                    Some(d) => {
                        let o = at(&v);
                        v.extend(d);
                        o
                    }
                    None => 0,
                };
                align4(&mut v);
                offs.push(at(&v));
                v.extend(code.registers.to_le_bytes());
                v.extend(code.ins.to_le_bytes());
                v.extend(code.outs.to_le_bytes());
                v.extend((code.tries.len() as u16).to_le_bytes());
                v.extend(debug_off.to_le_bytes());
                v.extend((code.insns.len() as u32).to_le_bytes());
                for u in &code.insns {
                    v.extend(u.to_le_bytes());
                }
                if code.tries.is_empty() {
                    continue;
                }
                if code.insns.len() % 2 == 1 {
                    v.extend([0, 0]);
                }
                let (list, handler_offs) = match &code.raw_handlers {
                    Some(raw) => (raw.clone(), Vec::new()),
                    None => {
                        let mut list = uleb(code.handlers.len() as u32);
                        let mut offs = Vec::new();
                        for h in &code.handlers {
                            offs.push(list.len() as u16);
                            let n = h.catches.len() as i32;
                            list.extend(sleb(if h.catch_all.is_some() { -n } else { n }));
                            for (t, a) in &h.catches {
                                list.extend(uleb(*t));
                                list.extend(uleb(*a));
                            }
                            if let Some(a) = h.catch_all {
                                list.extend(uleb(a));
                            }
                        }
                        (list, offs)
                    }
                };
                for t in &code.tries {
                    v.extend(t.start.to_le_bytes());
                    v.extend(t.count.to_le_bytes());
                    let off = handler_offs
                        .get(t.handler)
                        .copied()
                        .unwrap_or(t.handler as u16);
                    v.extend(off.to_le_bytes());
                }
                v.extend(list);
            }
            code_offs.push(offs);
        }
        let mut class_data_offs: Vec<u32> = Vec::new();
        for (i, c) in self.classes.iter().enumerate() {
            if let Some(j) = c.share_class_data_of {
                let o = class_data_offs[j];
                class_data_offs.push(o);
                continue;
            }
            if let Some(raw) = &c.raw_class_data {
                class_data_offs.push(at(&v));
                v.extend(raw);
                continue;
            }
            let empty = c.static_fields.is_empty()
                && c.instance_fields.is_empty()
                && c.direct_methods.is_empty()
                && c.virtual_methods.is_empty();
            if empty {
                class_data_offs.push(0);
                continue;
            }
            class_data_offs.push(at(&v));
            v.extend(uleb(c.static_fields.len() as u32));
            v.extend(uleb(c.instance_fields.len() as u32));
            v.extend(uleb(c.direct_methods.len() as u32));
            v.extend(uleb(c.virtual_methods.len() as u32));
            for list in [&c.static_fields, &c.instance_fields] {
                let mut prev = 0u32;
                for (k, (idx, access)) in list.iter().enumerate() {
                    v.extend(uleb(if k == 0 { *idx } else { idx - prev }));
                    v.extend(uleb(*access));
                    prev = *idx;
                }
            }
            let mut code = code_offs[i].iter();
            for list in [&c.direct_methods, &c.virtual_methods] {
                let mut prev = 0u32;
                for (k, m) in list.iter().enumerate() {
                    v.extend(uleb(if k == 0 { m.method } else { m.method - prev }));
                    v.extend(uleb(m.access));
                    v.extend(uleb(*code.next().unwrap()));
                    prev = m.method;
                }
            }
        }
        let mut static_offs = Vec::new();
        for c in &self.classes {
            match &c.static_values {
                Some(raw) => {
                    static_offs.push(at(&v));
                    v.extend(raw);
                }
                None => static_offs.push(0),
            }
        }
        // Call sites and method handles, found only through the map list,
        // which lists only them.
        let mut map_off = 0;
        if !self.call_sites.is_empty() || !self.method_handles.is_empty() {
            let mut item_offs = Vec::new();
            for item in &self.call_sites {
                item_offs.push(at(&v));
                v.extend(item);
            }
            align4(&mut v);
            let ids_off = at(&v);
            let ids: Vec<usize> = if self.call_site_ids.is_empty() {
                (0..item_offs.len()).collect()
            } else {
                self.call_site_ids.clone()
            };
            for &k in &ids {
                v.extend(item_offs[k].to_le_bytes());
            }
            let handles_off = at(&v);
            for (kind, member) in &self.method_handles {
                v.extend(kind.to_le_bytes());
                v.extend([0, 0]);
                v.extend(member.to_le_bytes());
                v.extend([0, 0]);
            }
            map_off = at(&v);
            v.extend(2u32.to_le_bytes());
            for (ty, n, off) in [
                (7u16, ids.len(), ids_off),
                (8u16, self.method_handles.len(), handles_off),
            ] {
                v.extend(ty.to_le_bytes());
                v.extend([0, 0]);
                v.extend((n as u32).to_le_bytes());
                v.extend(off.to_le_bytes());
            }
        }
        align4(&mut v);

        // Header.
        v[0..8].copy_from_slice(format!("dex\n{:03}\0", self.version).as_bytes());
        let total = v.len() as u32;
        put32(&mut v, 0x20, total);
        put32(&mut v, 0x24, header as u32);
        put32(&mut v, 0x28, 0x1234_5678);
        put32(&mut v, 0x34, map_off);
        let table = |v: &mut Vec<u8>, at: usize, n: usize, off: usize| {
            put32(v, at, n as u32);
            put32(v, at + 4, if n == 0 { 0 } else { base + off as u32 });
        };
        table(&mut v, 0x38, ns, strings_off);
        table(&mut v, 0x40, nt, types_off);
        table(&mut v, 0x48, np, protos_off);
        table(&mut v, 0x50, nf, fields_off);
        table(&mut v, 0x58, nm, methods_off);
        table(&mut v, 0x60, nc, classes_off);
        put32(&mut v, 0x68, total - data_off as u32);
        put32(&mut v, 0x6C, base + data_off as u32);
        if self.version >= 41 {
            put32(&mut v, 0x74, base);
        }

        // Tables.
        for (i, o) in string_offs.iter().enumerate() {
            put32(&mut v, strings_off + 4 * i, *o);
        }
        for (i, t) in self.types.iter().enumerate() {
            put32(&mut v, types_off + 4 * i, *t);
        }
        for (i, p) in self.protos.iter().enumerate() {
            let at = protos_off + 12 * i;
            put32(&mut v, at, p.shorty);
            put32(&mut v, at + 4, p.ret);
            put32(&mut v, at + 8, proto_params[i]);
        }
        for (i, (c, t, n)) in self.fields.iter().enumerate() {
            let at = fields_off + 8 * i;
            put16(&mut v, at, *c);
            put16(&mut v, at + 2, *t);
            put32(&mut v, at + 4, *n);
        }
        for (i, (c, p, n)) in self.methods.iter().enumerate() {
            let at = methods_off + 8 * i;
            put16(&mut v, at, *c);
            put16(&mut v, at + 2, *p);
            put32(&mut v, at + 4, *n);
        }
        for (i, c) in self.classes.iter().enumerate() {
            let at = classes_off + 32 * i;
            put32(&mut v, at, c.class);
            put32(&mut v, at + 4, c.access);
            put32(&mut v, at + 8, c.superclass);
            put32(&mut v, at + 12, iface_offs[i]);
            put32(&mut v, at + 16, c.source_file);
            put32(&mut v, at + 20, c.annotations_off);
            put32(&mut v, at + 24, class_data_offs[i]);
            put32(&mut v, at + 28, static_offs[i]);
        }
        v
    }
}

/// A `041` container of these files, each header's `header_offset` and
/// `container_size` set.
pub fn container(specs: &[DexSpec]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in specs {
        let mut s = s.clone();
        s.version = 41;
        let base = out.len() as u32;
        out.extend(s.write_at(base));
    }
    let total = out.len() as u32;
    let mut at = 0usize;
    while at < out.len() {
        put32(&mut out, at + 0x70, total);
        let size = u32::from_le_bytes(out[at + 0x20..at + 0x24].try_into().unwrap());
        at += size as usize;
    }
    out
}

// ---- Fixtures for the smali assembler's round trip (M7 T33) ----

use std::sync::Arc;

use super::insn::{Decoded, decode_bytes};
use super::model::{Dex, parse_dex};
use super::opcodes::{Format, IndexKind, OPCODES, is_unused};
use super::smali::MethodPos;

/// A seeded xorshift generator.
pub struct Rng(pub u64);

impl Rng {
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// A number in `0..n` (0 when `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        (self.next() % n as u64) as usize
    }

    /// A number in `lo..=hi`.
    pub fn range(&mut self, lo: i64, hi: i64) -> i64 {
        let span = (hi as i128 - lo as i128 + 1) as u128;
        (lo as i128 + (u128::from(self.next()) % span) as i128) as i64
    }
}

/// Builds a DEX by name: strings and types are added on first use, protos
/// and members each time asked.
#[derive(Default)]
pub struct Names {
    pub spec: DexSpec,
}

fn shorty_char(desc: &str) -> char {
    match desc.chars().next().unwrap() {
        '[' => 'L',
        c => c,
    }
}

impl Names {
    pub fn s(&mut self, text: &str) -> u32 {
        if let Some(i) = self.spec.strings.iter().position(|x| x == text) {
            return i as u32;
        }
        self.spec.strings.push(text.to_string());
        (self.spec.strings.len() - 1) as u32
    }

    pub fn t(&mut self, desc: &str) -> u32 {
        let s = self.s(desc);
        if let Some(i) = self.spec.types.iter().position(|x| *x == s) {
            return i as u32;
        }
        self.spec.types.push(s);
        (self.spec.types.len() - 1) as u32
    }

    pub fn proto(&mut self, ret: &str, params: &[&str]) -> u32 {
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
        (self.spec.protos.len() - 1) as u32
    }

    pub fn m(&mut self, class: &str, name: &str, ret: &str, params: &[&str]) -> u32 {
        let c = self.t(class) as u16;
        let p = self.proto(ret, params) as u16;
        let n = self.s(name);
        self.spec.methods.push((c, p, n));
        (self.spec.methods.len() - 1) as u32
    }

    pub fn f(&mut self, class: &str, name: &str, ty: &str) -> u32 {
        let c = self.t(class) as u16;
        let t = self.t(ty) as u16;
        let n = self.s(name);
        self.spec.fields.push((c, t, n));
        (self.spec.fields.len() - 1) as u32
    }

    /// The parsed file.
    pub fn dex(&self) -> Dex {
        let mut all = parse_dex(Arc::from(self.spec.write())).unwrap();
        all.pop().unwrap()
    }
}

/// `debug_info_item` bytes: the parameter names (string indices) and
/// `(address, line)` entries in address order.
pub fn debug_info(params: &[Option<u32>], lines: &[(u32, u32)]) -> Vec<u8> {
    let mut v = uleb(1);
    v.extend(uleb(params.len() as u32));
    for p in params {
        v.extend(uleb(p.map_or(0, |s| s + 1)));
    }
    let (mut addr, mut line) = (0u32, 1i64);
    for &(a, l) in lines {
        if a > addr {
            v.push(0x01);
            v.extend(uleb(a - addr));
            addr = a;
        }
        let d = i64::from(l) - line;
        if d != 0 {
            v.push(0x02);
            v.extend(sleb(d as i32));
            line = i64::from(l);
        }
        // A special opcode that adds nothing: it emits the entry.
        v.push(0x0e);
    }
    v.push(0x00);
    v
}

/// Decodes code units as the printer's decoder does; fill-array data
/// ranges point into the returned little-endian bytes.
pub fn decode_units(units: &[u16]) -> (Vec<u8>, Decoded) {
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let d = decode_bytes(&bytes, 0..bytes.len(), usize::MAX);
    (bytes, d)
}

/// What a generated method may name.
struct Pool {
    strings: Vec<u32>,
    types: Vec<u32>,
    array_types: Vec<u32>,
    exceptions: Vec<u32>,
    fields: Vec<u32>,
    wide_fields: Vec<u32>,
    methods: Vec<u32>,
    poly: u32,
    protos: Vec<u32>,
    names: Vec<u32>,
    handles: usize,
}

const GEN_CLASS: &str = "Lcom/gen/Main;";

fn pool(b: &mut Names) -> Pool {
    b.spec.version = 39;
    let strings = [
        "hello",
        "a,b {c}",
        "quote\"s 'x' \\ # not a comment",
        "caf\u{e9} \u{1F600}",
        "",
        "tab\tnew\nline",
    ]
    .iter()
    .map(|s| b.s(s))
    .collect();
    let types = [
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        GEN_CLASS,
        "Lcom/gen/Sp ace;",
        "Lcom/gen/Caf\u{e9};",
        "[I",
        "[Ljava/lang/Object;",
    ]
    .iter()
    .map(|t| b.t(t))
    .collect();
    let array_types = ["[I", "[J", "[Ljava/lang/Object;"]
        .iter()
        .map(|t| b.t(t))
        .collect();
    let exceptions = [
        "Ljava/lang/Exception;",
        "Ljava/lang/RuntimeException;",
        "Ljava/lang/Error;",
    ]
    .iter()
    .map(|t| b.t(t))
    .collect();
    let fields = vec![
        b.f(GEN_CLASS, "count", "I"),
        b.f(GEN_CLASS, "obj", "Ljava/lang/Object;"),
        b.f(GEN_CLASS, "we ird", "I"),
        b.f("Lcom/gen/Other;", "s", "Ljava/lang/String;"),
    ];
    let wide_fields = vec![b.f(GEN_CLASS, "big", "J"), b.f(GEN_CLASS, "dbl", "D")];
    let bs = b.m(
        "Lcom/gen/Boot;",
        "bs",
        "Ljava/lang/invoke/CallSite;",
        &[
            "Ljava/lang/invoke/MethodHandles$Lookup;",
            "Ljava/lang/String;",
            "Ljava/lang/invoke/MethodType;",
            "I",
        ],
    );
    let methods = vec![
        b.m("Lcom/gen/Other;", "run", "V", &[]),
        b.m("Lcom/gen/Other;", "add", "I", &["I", "I"]),
        b.m("Lcom/gen/Other;", "wide", "J", &["J", "D", "I"]),
        b.m("Lcom/gen/Other;", "<init>", "V", &[]),
        b.m("[I", "clone", "Ljava/lang/Object;", &[]),
    ];
    let poly = b.m(
        "Ljava/lang/invoke/MethodHandle;",
        "invoke",
        "Ljava/lang/Object;",
        &["[Ljava/lang/Object;"],
    );
    let p_iv = b.proto("V", &["I"]);
    let protos = vec![p_iv, b.proto("Ljava/lang/String;", &["J", "[I"])];
    let names = ["x", "y z", "\u{e9}t\u{e9}"]
        .iter()
        .map(|s| b.s(s))
        .collect();
    let apply = b.s("apply");
    b.spec.method_handles = vec![
        (4, bs as u16),
        (4, methods[1] as u16),
        (1, fields[0] as u16),
    ];
    b.spec.call_sites = vec![vec![
        4,
        0x16,
        0x00,
        0x17,
        apply as u8,
        0x15,
        p_iv as u8,
        0x04,
        0x07,
    ]];
    Pool {
        strings,
        types,
        array_types,
        exceptions,
        fields,
        wide_fields,
        methods,
        poly,
        protos,
        names,
        handles: 3,
    }
}

/// A generated instruction before layout.
#[derive(Clone, Debug)]
struct GInsn {
    op: u8,
    regs: Vec<u16>,
    /// `3rc`/`4rcc`: the first register and the count.
    range: (u16, u16),
    lit: i64,
    index: u32,
    index2: u32,
    /// A branch's target instruction, or a `31t`'s payload.
    target: usize,
}

#[derive(Clone, Debug)]
enum GPayload {
    Packed { first_key: i32, targets: Vec<usize> },
    Sparse { keys: Vec<i32>, targets: Vec<usize> },
    Array { width: u16, data: Vec<u8> },
}

/// The opcodes a DEX may hold.
fn valid_ops() -> Vec<u8> {
    (0u8..=255).filter(|&op| !is_unused(op)).collect()
}

fn is_invoke(op: u8) -> bool {
    matches!(op, 0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfd)
}

/// Whether register operand `k` of `op` starts a wide pair (registers are
/// picked to leave room for the pair).
fn gen_wide(op: u8, k: usize) -> bool {
    match op {
        0x04..=0x06 => k <= 1,
        0x0b | 0x10 | 0x16..=0x19 => k == 0,
        0x45 | 0x4c | 0x53 | 0x5a | 0x61 | 0x68 => k == 0,
        0x2f..=0x31 => k >= 1,
        0x7d | 0x7e | 0x80 | 0x86 | 0x8b => k <= 1,
        0x81 | 0x83 | 0x88 | 0x89 => k == 0,
        0x84 | 0x85 | 0x8a | 0x8c => k == 1,
        0x9b..=0xa2 | 0xab..=0xaf => k <= 2,
        0xa3..=0xa5 | 0xbb..=0xc2 | 0xcb..=0xcf => k <= 1,
        0xc3..=0xc5 => k == 0,
        _ => false,
    }
}

fn reg_bits(format: Format) -> &'static [u32] {
    use Format::*;
    match format {
        F11n => &[4],
        F12x | F22t | F22s | F22c => &[4, 4],
        F22x => &[8, 16],
        F32x => &[16, 16],
        F11x | F21t | F21s | F21h | F21c | F31i | F31t | F31c | F51l => &[8],
        F23x => &[8, 8, 8],
        F22b => &[8, 8],
        _ => &[],
    }
}

/// One random instruction of `op` (its target is set by the layout).
fn gen_insn(
    rng: &mut Rng,
    op: u8,
    registers: u16,
    p: &Pool,
    payloads: &mut Vec<GPayload>,
) -> GInsn {
    let info = OPCODES[op as usize];
    let mut g = GInsn {
        op,
        regs: Vec::new(),
        range: (0, 0),
        lit: 0,
        index: 0,
        index2: 0,
        target: 0,
    };
    for (k, &bits) in reg_bits(info.format).iter().enumerate() {
        let room = u32::from(registers) - u32::from(gen_wide(op, k));
        let max = room.min(1 << bits);
        g.regs.push(rng.below(max as usize) as u16);
    }
    use Format::*;
    match info.format {
        F35c | F45cc => {
            let n = rng.below(6);
            let max = u32::from(registers).min(16) as usize;
            g.regs = (0..n).map(|_| rng.below(max) as u16).collect();
        }
        F3rc | F4rcc => {
            let count = rng.below(usize::from(registers).min(6) + 1) as u16;
            let first = rng.below(usize::from(registers - count) + 1) as u16;
            g.range = (first, count);
        }
        _ => {}
    }
    g.lit = match info.format {
        F11n => rng.range(-8, 7),
        F21s | F22s => rng.range(-32768, 32767),
        F22b => rng.range(-128, 127),
        F21h if op == 0x19 => rng.range(-32768, 32767) << 48,
        F21h => rng.range(-32768, 32767) << 16,
        F31i => rng.range(i32::MIN.into(), i32::MAX.into()),
        F51l => rng.next() as i64,
        _ => 0,
    };
    let pick = |rng: &mut Rng, v: &[u32]| v[rng.below(v.len())];
    g.index = match info.index {
        IndexKind::String => pick(rng, &p.strings),
        IndexKind::Type if matches!(op, 0x23..=0x25) => pick(rng, &p.array_types),
        IndexKind::Type => pick(rng, &p.types),
        IndexKind::Field if matches!(op, 0x53 | 0x5a | 0x61 | 0x68) => pick(rng, &p.wide_fields),
        IndexKind::Field => pick(rng, &p.fields),
        IndexKind::Method => pick(rng, &p.methods),
        IndexKind::MethodAndProto => p.poly,
        IndexKind::Proto => pick(rng, &p.protos),
        IndexKind::CallSite => 0,
        IndexKind::MethodHandle => rng.below(p.handles) as u32,
        IndexKind::None => 0,
    };
    if info.index == IndexKind::MethodAndProto {
        g.index2 = pick(rng, &p.protos);
    }
    if info.format == F31t {
        g.target = payloads.len();
        payloads.push(match op {
            0x26 => {
                let width = [1u16, 2, 4, 8][rng.below(4)];
                let count = rng.below(6);
                let data = (0..count * usize::from(width))
                    .map(|_| rng.next() as u8)
                    .collect();
                GPayload::Array { width, data }
            }
            0x2b => GPayload::Packed {
                first_key: rng.next() as i32 >> rng.below(31),
                targets: vec![0; rng.below(5)],
            },
            _ => {
                let mut keys: Vec<i32> = (0..rng.below(5))
                    .map(|_| rng.next() as i32 >> rng.below(31))
                    .collect();
                keys.sort_unstable();
                keys.dedup();
                GPayload::Sparse {
                    targets: vec![0; keys.len()],
                    keys,
                }
            }
        });
    }
    g
}

/// The units of one instruction, with its branch or payload offset `rel`.
fn encode_ginsn(g: &GInsn, rel: i32, out: &mut Vec<u16>) {
    let op = u16::from(g.op);
    let r = |k: usize| g.regs.get(k).copied().unwrap_or(0);
    let lit = g.lit;
    let lo = |v: u32| (v & 0xffff) as u16;
    let hi = |v: u32| (v >> 16) as u16;
    use Format::*;
    match OPCODES[g.op as usize].format {
        F10x => out.push(op),
        F12x => out.push(op | r(0) << 8 | r(1) << 12),
        F11n => out.push(op | r(0) << 8 | ((lit as u16) & 0xf) << 12),
        F11x => out.push(op | r(0) << 8),
        F10t => out.push(op | u16::from(rel as i8 as u8) << 8),
        F20t => out.extend([op, rel as i16 as u16]),
        F22x => out.extend([op | r(0) << 8, r(1)]),
        F21t => out.extend([op | r(0) << 8, rel as i16 as u16]),
        F21s => out.extend([op | r(0) << 8, lit as i16 as u16]),
        F21h => out.extend([
            op | r(0) << 8,
            (lit >> if g.op == 0x19 { 48 } else { 16 }) as u16,
        ]),
        F21c => out.extend([op | r(0) << 8, g.index as u16]),
        F23x => out.extend([op | r(0) << 8, r(1) | r(2) << 8]),
        F22b => out.extend([op | r(0) << 8, r(1) | u16::from(lit as i8 as u8) << 8]),
        F22t => out.extend([op | r(0) << 8 | r(1) << 12, rel as i16 as u16]),
        F22s => out.extend([op | r(0) << 8 | r(1) << 12, lit as i16 as u16]),
        F22c => out.extend([op | r(0) << 8 | r(1) << 12, g.index as u16]),
        F30t => out.extend([op, lo(rel as u32), hi(rel as u32)]),
        F32x => out.extend([op, r(0), r(1)]),
        F31i => out.extend([op | r(0) << 8, lo(lit as u32), hi(lit as u32)]),
        F31t => out.extend([op | r(0) << 8, lo(rel as u32), hi(rel as u32)]),
        F31c => out.extend([op | r(0) << 8, lo(g.index), hi(g.index)]),
        F35c | F45cc => {
            out.extend([
                op | r(4) << 8 | (g.regs.len() as u16) << 12,
                g.index as u16,
                r(0) | r(1) << 4 | r(2) << 8 | r(3) << 12,
            ]);
            if OPCODES[g.op as usize].format == F45cc {
                out.push(g.index2 as u16);
            }
        }
        F3rc | F4rcc => {
            out.extend([op | g.range.1 << 8, g.index as u16, g.range.0]);
            if OPCODES[g.op as usize].format == F4rcc {
                out.push(g.index2 as u16);
            }
        }
        F51l => {
            let v = lit as u64;
            out.extend([
                op | r(0) << 8,
                v as u16,
                (v >> 16) as u16,
                (v >> 32) as u16,
                (v >> 48) as u16,
            ]);
        }
        _ => unreachable!("odex format"),
    }
}

fn push32(units: &mut Vec<u16>, v: i32) {
    units.extend([v as u32 as u16, ((v as u32) >> 16) as u16]);
}

/// One random valid method of `GEN_CLASS` named `g<idx>`, starting with
/// `force` when given. Payloads sit at the end, or (one in four) right
/// after a random instruction.
fn gen_method(rng: &mut Rng, b: &mut Names, p: &Pool, idx: usize, force: Option<u8>) -> MethodSpec {
    let kinds = ["I", "J", "Ljava/lang/Object;", "D"];
    let params: Vec<&str> = (0..rng.below(4)).map(|_| kinds[rng.below(4)]).collect();
    let is_static = rng.below(2) == 0;
    let method = b.m(GEN_CLASS, &format!("g{idx}"), "V", &params);
    let words: u16 = params
        .iter()
        .map(|p| if matches!(*p, "J" | "D") { 2 } else { 1 })
        .sum();
    let ins = words + u16::from(!is_static);
    let extra = match rng.below(3) {
        0 => rng.range(2, 6),
        1 => rng.range(16, 40),
        _ => rng.range(250, 300),
    } as u16;
    let registers = ins + extra;
    let ops = valid_ops();
    let mut insns: Vec<GInsn> = Vec::new();
    let mut payloads: Vec<GPayload> = Vec::new();
    let n = 1 + rng.below(30);
    for k in 0..n {
        let op = match (k, force) {
            (0, Some(op)) => op,
            _ => loop {
                let op = ops[rng.below(ops.len())];
                if !matches!(op, 0x0a..=0x0c) {
                    break op;
                }
            },
        };
        if matches!(op, 0x0a..=0x0c) {
            insns.push(gen_insn(rng, 0x71, registers, p, &mut payloads));
        }
        insns.push(gen_insn(rng, op, registers, p, &mut payloads));
        if (is_invoke(op) || matches!(op, 0x24 | 0x25)) && rng.below(2) == 0 {
            let mr = if is_invoke(op) {
                [0x0a, 0x0b, 0x0c][rng.below(3)]
            } else {
                [0x0a, 0x0c][rng.below(2)]
            };
            insns.push(gen_insn(rng, mr, registers, p, &mut payloads));
        }
    }
    insns.push(gen_insn(rng, 0x0e, registers, p, &mut payloads));
    let count = insns.len();
    let place: Vec<usize> = payloads
        .iter()
        .map(|_| {
            let k = rng.below(count);
            // Never between a call and its move-result.
            let before_result = insns
                .get(k + 1)
                .is_some_and(|g| matches!(g.op, 0x0a..=0x0c));
            if rng.below(4) == 0 && !before_result {
                k
            } else {
                count - 1
            }
        })
        .collect();
    let size = |g: &GInsn| OPCODES[g.op as usize].format.units() as u32;
    let payload_size = |pl: &GPayload| -> u32 {
        match pl {
            GPayload::Packed { targets, .. } => 4 + 2 * targets.len() as u32,
            GPayload::Sparse { keys, .. } => 2 + 4 * keys.len() as u32,
            GPayload::Array { data, .. } => 4 + (data.len() as u32).div_ceil(2),
        }
    };
    let mut ioff = vec![0u32; count];
    let mut poff = vec![0u32; payloads.len()];
    let mut at = 0u32;
    for k in 0..count {
        ioff[k] = at;
        at += size(&insns[k]);
        for (q, &after) in place.iter().enumerate() {
            if after == k {
                at += at % 2;
                poff[q] = at;
                at += payload_size(&payloads[q]);
            }
        }
    }
    let end_of_insns = ioff[count - 1] + size(&insns[count - 1]);
    // Branch targets in reach of each format, never the branch itself.
    for k in 0..count {
        let reach: i64 = match OPCODES[insns[k].op as usize].format {
            Format::F10t => 127,
            Format::F20t | Format::F21t | Format::F22t => 32767,
            Format::F30t => i64::from(i32::MAX),
            _ => continue,
        };
        let ok = |t: usize| {
            let d = i64::from(ioff[t]) - i64::from(ioff[k]);
            t != k && d.abs() <= reach
        };
        let mut t = rng.below(count);
        for _ in 0..20 {
            if ok(t) {
                break;
            }
            t = rng.below(count);
        }
        if !ok(t) {
            t = if k + 1 < count { k + 1 } else { k - 1 };
        }
        insns[k].target = t;
    }
    for pl in payloads.iter_mut() {
        match pl {
            GPayload::Packed { targets, .. } | GPayload::Sparse { targets, .. } => {
                for t in targets.iter_mut() {
                    *t = rng.below(count);
                }
            }
            GPayload::Array { .. } => {}
        }
    }
    let mut units: Vec<u16> = Vec::new();
    for k in 0..count {
        let g = &insns[k];
        let rel = match OPCODES[g.op as usize].format {
            Format::F31t => i64::from(poff[g.target]) - i64::from(ioff[k]),
            Format::F10t | Format::F20t | Format::F30t | Format::F21t | Format::F22t => {
                i64::from(ioff[g.target]) - i64::from(ioff[k])
            }
            _ => 0,
        };
        encode_ginsn(g, rel as i32, &mut units);
        for (q, &after) in place.iter().enumerate() {
            if after != k {
                continue;
            }
            while units.len() < poff[q] as usize {
                units.push(0);
            }
            let switch_at = insns
                .iter()
                .enumerate()
                .find(|(_, g)| OPCODES[g.op as usize].format == Format::F31t && g.target == q)
                .map(|(s, _)| ioff[s])
                .unwrap();
            match &payloads[q] {
                GPayload::Packed { first_key, targets } => {
                    units.extend([0x0100, targets.len() as u16]);
                    push32(&mut units, *first_key);
                    for &t in targets {
                        push32(
                            &mut units,
                            (i64::from(ioff[t]) - i64::from(switch_at)) as i32,
                        );
                    }
                }
                GPayload::Sparse { keys, targets } => {
                    units.extend([0x0200, keys.len() as u16]);
                    for &key in keys {
                        push32(&mut units, key);
                    }
                    for &t in targets {
                        push32(
                            &mut units,
                            (i64::from(ioff[t]) - i64::from(switch_at)) as i32,
                        );
                    }
                }
                GPayload::Array { width, data } => {
                    units.extend([0x0300, *width]);
                    push32(&mut units, (data.len() / usize::from(*width)) as i32);
                    for pair in data.chunks(2) {
                        units.push(u16::from_le_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
                    }
                }
            }
        }
    }
    // Tries over instruction ranges, in order and apart.
    let mut tries = Vec::new();
    let mut handlers = Vec::new();
    let mut from = 0usize;
    for _ in 0..rng.below(4) {
        if from >= count {
            break;
        }
        let a = from + rng.below(count - from);
        let b = a + 1 + rng.below(count - a);
        let start = ioff[a];
        let end = if b >= count { end_of_insns } else { ioff[b] };
        let mut catches = Vec::new();
        for &e in &p.exceptions {
            if rng.below(2) == 0 {
                catches.push((e, ioff[rng.below(count)]));
            }
        }
        let catch_all = (catches.is_empty() || rng.below(2) == 0).then(|| ioff[rng.below(count)]);
        handlers.push(HandlerSpec { catches, catch_all });
        tries.push(TrySpec {
            start,
            count: (end - start) as u16,
            handler: handlers.len() - 1,
        });
        from = b + rng.below(2);
    }
    let mut lines = Vec::new();
    for &off in &ioff {
        if rng.below(3) == 0 {
            lines.push((off, rng.range(1, 5000) as u32));
        }
    }
    let names: Vec<Option<u32>> = params
        .iter()
        .map(|_| (rng.below(2) == 0).then(|| p.names[rng.below(p.names.len())]))
        .collect();
    MethodSpec {
        method,
        access: if is_static { 0x9 } else { 0x2 },
        code: Some(CodeSpec {
            registers,
            ins,
            outs: 5,
            insns: units,
            tries,
            handlers,
            raw_handlers: None,
            debug: Some(debug_info(&names, &lines)),
        }),
    }
}

/// A DEX of one class (`Lcom/gen/Main;`) with `n` random valid methods.
pub fn random_valid_dex(seed: u64, n: usize) -> Dex {
    let mut rng = Rng(seed | 1);
    let mut b = Names::default();
    let p = pool(&mut b);
    let class = b.t(GEN_CLASS);
    let methods = (0..n)
        .map(|k| gen_method(&mut rng, &mut b, &p, k, None))
        .collect();
    b.spec.classes.push(ClassSpec {
        class,
        direct_methods: methods,
        ..ClassSpec::default()
    });
    b.dex()
}

/// A DEX whose class has one method per opcode a DEX may hold, each
/// method starting with its opcode.
pub fn every_opcode_dex() -> Dex {
    let mut rng = Rng(0x5EED_0000_0033);
    let mut b = Names::default();
    let p = pool(&mut b);
    let class = b.t(GEN_CLASS);
    let methods = valid_ops()
        .into_iter()
        .enumerate()
        .map(|(k, op)| gen_method(&mut rng, &mut b, &p, k, Some(op)))
        .collect();
    b.spec.classes.push(ClassSpec {
        class,
        direct_methods: methods,
        ..ClassSpec::default()
    });
    b.dex()
}

fn plain_code(registers: u16, ins: u16, insns: Vec<u16>) -> CodeSpec {
    CodeSpec {
        registers,
        ins,
        outs: registers,
        insns,
        ..CodeSpec::default()
    }
}

/// A DEX holding method `method`'s class with that one method.
fn one_class(mut b: Names, method: u32, access: u32, spec: CodeSpec, is_virtual: bool) -> Dex {
    let id = b.spec.methods[method as usize].0;
    let desc = b.spec.strings[b.spec.types[id as usize] as usize].clone();
    let class = b.t(&desc);
    let m = MethodSpec {
        method,
        access,
        code: Some(spec),
    };
    let (direct, virtuals) = if is_virtual {
        (vec![], vec![m])
    } else {
        (vec![m], vec![])
    };
    b.spec.classes.push(ClassSpec {
        class,
        direct_methods: direct,
        virtual_methods: virtuals,
        ..ClassSpec::default()
    });
    b.dex()
}

/// The printer's golden fixtures (`fixtures/*.smali`) as DEX files, and a
/// constructor with debug lines and a parameter name.
pub fn golden_fixture_dexes() -> Vec<(Dex, MethodPos)> {
    let mut out = Vec::new();
    // try_catch.smali
    {
        let mut b = Names::default();
        let t = "Lcom/example/T;";
        let a = b.m(t, "a", "V", &[]);
        let work = b.m(t, "work", "I", &["I"]);
        let exc = b.t("Ljava/lang/Exception;");
        let rte = b.t("Ljava/lang/RuntimeException;");
        let insns = vec![
            0x0338, 0x0009, 0x106e, a as u16, 0x0002, 0x1012, 0x0428, 0x010d, 0x0127, 0x0012,
            0x000f,
        ];
        let spec = CodeSpec {
            tries: vec![
                TrySpec {
                    start: 2,
                    count: 3,
                    handler: 0,
                },
                TrySpec {
                    start: 5,
                    count: 2,
                    handler: 1,
                },
            ],
            handlers: vec![
                HandlerSpec {
                    catches: vec![(exc, 7)],
                    catch_all: Some(9),
                },
                HandlerSpec {
                    catches: vec![(rte, 7)],
                    catch_all: None,
                },
            ],
            ..plain_code(4, 2, insns)
        };
        out.push((one_class(b, work, 1, spec, true), MethodPos::Virtual(0)));
    }
    // switches.smali
    {
        let mut b = Names::default();
        let sw = b.m("Lcom/example/S;", "sw", "I", &["I"]);
        let insns = vec![
            0x012b, 8, 0, 0x012c, 13, 0, 0x0012, 0x000f, 0x0100, 2, 1, 0, 6, 0, 7, 0, 0x0200, 2,
            0xffff, 0xffff, 100, 0, 3, 0, 4, 0,
        ];
        out.push((
            one_class(b, sw, 9, plain_code(2, 1, insns), false),
            MethodPos::Direct(0),
        ));
    }
    // fill_array.smali
    {
        let mut b = Names::default();
        let arr = b.m("Lcom/example/A;", "arr", "V", &[]);
        let ti = b.t("[I") as u16;
        let tb = b.t("[B") as u16;
        let insns = vec![
            0x3012, 0x0023, ti, 0x0026, 11, 0, 0x2112, 0x1123, tb, 0x0126, 15, 0, 0x000e, 0x0000,
            0x0300, 4, 3, 0, 1, 0, 0, 0x3fc0, 0xffff, 0xffff, 0x0300, 1, 2, 0, 0x05ff,
        ];
        out.push((
            one_class(b, arr, 9, plain_code(2, 0, insns), false),
            MethodPos::Direct(0),
        ));
    }
    // invokes.smali
    {
        let mut b = Names::default();
        b.spec.version = 39;
        let three = b.m("Lcom/example/C;", "three", "V", &["I", "I", "I"]);
        let bs = b.m(
            "Lcom/example/Boot;",
            "bs",
            "Ljava/lang/invoke/CallSite;",
            &[
                "Ljava/lang/invoke/MethodHandles$Lookup;",
                "Ljava/lang/String;",
                "Ljava/lang/invoke/MethodType;",
                "I",
            ],
        );
        let invoke = b.m(
            "Ljava/lang/invoke/MethodHandle;",
            "invoke",
            "Ljava/lang/Object;",
            &["[Ljava/lang/Object;"],
        );
        let p_iv = b.proto("V", &["I"]);
        let calls = b.m(
            "Lcom/example/X;",
            "calls",
            "V",
            &["Ljava/lang/invoke/MethodHandle;"],
        );
        let apply = b.s("apply");
        b.spec.method_handles = vec![(4, bs as u16), (4, three as u16)];
        b.spec.call_sites = vec![vec![
            4,
            0x16,
            0x00,
            0x17,
            apply as u8,
            0x15,
            p_iv as u8,
            0x04,
            0x07,
        ]];
        let insns = vec![
            0x0377,
            three as u16,
            0x0000,
            0x10fc,
            0,
            0x0000,
            0x20fa,
            invoke as u16,
            0x0005,
            p_iv as u16,
            0x01fb,
            invoke as u16,
            0x0005,
            p_iv as u16,
            0x02fd,
            0,
            0x0001,
            0x00fe,
            1,
            0x00ff,
            p_iv as u16,
            0x000e,
        ];
        out.push((
            one_class(b, calls, 9, plain_code(6, 1, insns), false),
            MethodPos::Direct(0),
        ));
    }
    // A constructor with debug lines and a parameter name.
    {
        let mut b = Names::default();
        let demo = "Lcom/example/Demo;";
        let init = b.m(demo, "<init>", "V", &["I"]);
        let obj_init = b.m("Ljava/lang/Object;", "<init>", "V", &[]);
        let n = b.s("count");
        let spec = CodeSpec {
            debug: Some(debug_info(&[Some(n)], &[(0, 12), (3, 13)])),
            ..plain_code(2, 2, vec![0x1070, obj_init as u16, 0x0000, 0x000e])
        };
        out.push((
            one_class(b, init, 0x1_0001, spec, false),
            MethodPos::Direct(0),
        ));
    }
    out
}

/// Every fixture method for the assembler's round trip: the printer's
/// golden fixtures, then one method per opcode a DEX may hold, each as
/// `(dex, class index, method)`.
pub fn all_fixture_methods() -> Vec<(Arc<Dex>, usize, MethodPos)> {
    let mut out: Vec<(Arc<Dex>, usize, MethodPos)> = golden_fixture_dexes()
        .into_iter()
        .map(|(d, m)| (Arc::new(d), 0, m))
        .collect();
    let every = Arc::new(every_opcode_dex());
    let n = every
        .class_def(0)
        .unwrap()
        .data
        .unwrap()
        .direct_methods
        .len();
    for k in 0..n {
        out.push((Arc::clone(&every), 0, MethodPos::Direct(k)));
    }
    out
}
