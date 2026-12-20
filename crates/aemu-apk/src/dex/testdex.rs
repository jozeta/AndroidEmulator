//! A small DEX writer for tests only: the tables, classes, class data, code
//! items (tries, handlers), debug info and static values a test asks for,
//! laid out as the DEX format describes. Raw overrides let a test write bytes
//! a real compiler never would.

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

pub(crate) const NO_INDEX: u32 = u32::MAX;

#[derive(Clone, Debug, Default)]
pub(crate) struct ProtoSpec {
    pub shorty: u32,
    pub ret: u32,
    pub params: Vec<u16>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TrySpec {
    pub start: u32,
    pub count: u16,
    /// Index into `CodeSpec::handlers`.
    pub handler: usize,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HandlerSpec {
    pub catches: Vec<(u32, u32)>,
    pub catch_all: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CodeSpec {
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
pub(crate) struct MethodSpec {
    pub method: u32,
    pub access: u32,
    pub code: Option<CodeSpec>,
}

#[derive(Clone, Debug)]
pub(crate) struct ClassSpec {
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
pub(crate) struct DexSpec {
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

pub(crate) fn uleb(mut v: u32) -> Vec<u8> {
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

pub(crate) fn sleb(mut v: i32) -> Vec<u8> {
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
pub(crate) fn mutf8(s: &str) -> Vec<u8> {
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
    pub(crate) fn write(&self) -> Vec<u8> {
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
    pub(crate) fn write_at(&self, base: u32) -> Vec<u8> {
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
pub(crate) fn container(specs: &[DexSpec]) -> Vec<u8> {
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
