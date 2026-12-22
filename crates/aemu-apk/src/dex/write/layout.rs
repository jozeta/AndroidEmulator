//! Layout (D19.4): only the parts the file still uses are written (an
//! orphaned class data, code item or directory of the replaced class is
//! left out), equal type lists, annotations, annotation sets, set ref
//! lists and static value arrays are written once, and the sections go in
//! map order:
//!
//! header, string_ids, type_ids, proto_ids, field_ids, method_ids,
//! class_defs, call_site_ids, method_handles, then the data: type lists
//! (4-aligned), annotation set ref lists (4), annotation sets (4), code
//! items (4), string data, debug info, annotations, encoded arrays,
//! annotation directories (4), class data and the map list (4).
//!
//! The same writer runs twice: first into a counter, which gives every
//! offset and the total size (checked against [`MAX_OUT_DEX`] before
//! anything is allocated), then into the output, where each offset must
//! come out the same. Last, the SHA-1 signature of `bytes[32..]` goes into
//! `header[12..32]`, then the Adler-32 checksum of `bytes[12..]` into
//! `header[8..12]`.

use std::collections::HashMap;

use aws_lc_rs::digest;

use crate::dex::MAX_DEX_BYTES;

use super::ir::{CodeItemIr, DebugInfoIr, DebugOp, DexIr, NONE, Val};
use super::{MAX_OUT_DEX, WriteError};

const HEADER_SIZE: u32 = 0x70;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;

// Map list item types.
const T_HEADER: u16 = 0x0000;
const T_STRING_IDS: u16 = 0x0001;
const T_TYPE_IDS: u16 = 0x0002;
const T_PROTO_IDS: u16 = 0x0003;
const T_FIELD_IDS: u16 = 0x0004;
const T_METHOD_IDS: u16 = 0x0005;
const T_CLASS_DEFS: u16 = 0x0006;
const T_CALL_SITE_IDS: u16 = 0x0007;
const T_METHOD_HANDLES: u16 = 0x0008;
const T_MAP_LIST: u16 = 0x1000;
const T_TYPE_LIST: u16 = 0x1001;
const T_SET_REF_LIST: u16 = 0x1002;
const T_SET: u16 = 0x1003;
const T_CLASS_DATA: u16 = 0x2000;
const T_CODE: u16 = 0x2001;
const T_STRING_DATA: u16 = 0x2002;
const T_DEBUG: u16 = 0x2003;
const T_ANNOTATION: u16 = 0x2004;
const T_ARRAY: u16 = 0x2005;
const T_DIRECTORY: u16 = 0x2006;

/// The largest output written: `MAX_OUT_DEX`, and no more than our own
/// model reads back for the self-check (`MAX_DEX_BYTES`).
pub(crate) fn check_total(total: u64) -> Result<(), WriteError> {
    if total > MAX_OUT_DEX || total > MAX_DEX_BYTES as u64 {
        return Err(WriteError::TooLarge);
    }
    Ok(())
}

/// Where written bytes go: a counter (first pass) or the output.
pub(crate) trait Sink {
    fn put(&mut self, b: &[u8]);
    fn pos(&self) -> u64;
}

struct Count(u64);

impl Sink for Count {
    fn put(&mut self, b: &[u8]) {
        self.0 = self.0.saturating_add(b.len() as u64);
    }
    fn pos(&self) -> u64 {
        self.0
    }
}

impl Sink for Vec<u8> {
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
    fn pos(&self) -> u64 {
        self.len() as u64
    }
}

fn u16_<S: Sink>(s: &mut S, v: u16) {
    s.put(&v.to_le_bytes());
}

fn u32_<S: Sink>(s: &mut S, v: u32) {
    s.put(&v.to_le_bytes());
}

pub(crate) fn uleb<S: Sink + ?Sized>(s: &mut S, mut v: u32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            s.put(&[b]);
            return;
        }
        s.put(&[b | 0x80]);
    }
}

fn sleb<S: Sink>(s: &mut S, mut v: i32) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
        if done {
            s.put(&[b]);
            return;
        }
        s.put(&[b | 0x80]);
    }
}

fn align<S: Sink>(s: &mut S, to: u64) {
    while !s.pos().is_multiple_of(to) {
        s.put(&[0]);
    }
}

/// MUTF-8 of UTF-16 units: NUL as `C0 80`, each surrogate (paired or
/// not) as its own 3-byte form, as `parse_dex` reads them back.
fn mutf8<S: Sink>(s: &mut S, units: &[u16]) {
    for &u in units {
        match u {
            0 => s.put(&[0xC0, 0x80]),
            1..=0x7f => s.put(&[u as u8]),
            0x80..=0x7ff => s.put(&[0xC0 | (u >> 6) as u8, 0x80 | (u & 0x3f) as u8]),
            _ => s.put(&[
                0xE0 | (u >> 12) as u8,
                0x80 | ((u >> 6) & 0x3f) as u8,
                0x80 | (u & 0x3f) as u8,
            ]),
        }
    }
}

/// The fewest bytes that sign-extend back to `v`.
fn signed_len(v: i64, width: usize) -> usize {
    for n in 1..width {
        let shift = 64 - 8 * n as u32;
        if (v << shift) >> shift == v {
            return n;
        }
    }
    width
}

/// The fewest bytes that zero-extend back to `v`.
fn unsigned_len(v: u64) -> usize {
    (((64 - v.leading_zeros()) as usize).div_ceil(8)).max(1)
}

fn value_head<S: Sink>(s: &mut S, kind: u8, bytes: &[u8]) {
    let arg = (bytes.len().saturating_sub(1) as u8) << 5;
    s.put(&[arg | kind]);
    s.put(bytes);
}

fn signed_value<S: Sink>(s: &mut S, kind: u8, v: i64, width: usize) {
    let n = signed_len(v, width);
    let b = v.to_le_bytes();
    value_head(s, kind, b.get(..n).unwrap_or_default());
}

fn unsigned_value<S: Sink>(s: &mut S, kind: u8, v: u64) {
    let n = unsigned_len(v);
    let b = v.to_le_bytes();
    value_head(s, kind, b.get(..n).unwrap_or_default());
}

/// A float's bytes with the low zero bytes dropped (at least one kept).
fn right_value<S: Sink>(s: &mut S, kind: u8, v: u64, width: usize) {
    let b = v.to_le_bytes();
    let b = b.get(..width).unwrap_or_default();
    let zeros = b.iter().take_while(|x| **x == 0).count().min(width - 1);
    value_head(s, kind, b.get(zeros..).unwrap_or_default());
}

/// Value tokens in byte order; the first one (the array's or annotation's
/// head) without its value header byte.
fn vals<S: Sink>(s: &mut S, toks: &[Val]) {
    super::work::add(toks.len());
    for (k, t) in toks.iter().enumerate() {
        match *t {
            Val::Array(n) if k == 0 => uleb(s, n),
            Val::Annotation { ty, count } if k == 0 => {
                uleb(s, ty);
                uleb(s, count);
            }
            Val::Byte(b) => s.put(&[0x00, b as u8]),
            Val::Short(v) => signed_value(s, 0x02, i64::from(v), 2),
            Val::Char(v) => unsigned_value(s, 0x03, u64::from(v)),
            Val::Int(v) => signed_value(s, 0x04, i64::from(v), 4),
            Val::Long(v) => signed_value(s, 0x06, v, 8),
            Val::Float(v) => right_value(s, 0x10, u64::from(v), 4),
            Val::Double(v) => right_value(s, 0x11, v, 8),
            Val::MethodType(i) => unsigned_value(s, 0x15, u64::from(i)),
            Val::MethodHandle(i) => unsigned_value(s, 0x16, u64::from(i)),
            Val::String(i) => unsigned_value(s, 0x17, u64::from(i)),
            Val::Type(i) => unsigned_value(s, 0x18, u64::from(i)),
            Val::Field(i) => unsigned_value(s, 0x19, u64::from(i)),
            Val::Method(i) => unsigned_value(s, 0x1a, u64::from(i)),
            Val::Enum(i) => unsigned_value(s, 0x1b, u64::from(i)),
            Val::Array(n) => {
                s.put(&[0x1c]);
                uleb(s, n);
            }
            Val::Annotation { ty, count } => {
                s.put(&[0x1d]);
                uleb(s, ty);
                uleb(s, count);
            }
            Val::Name(i) => uleb(s, i),
            Val::Null => s.put(&[0x1e]),
            Val::Boolean(b) => s.put(&[0x1f | (u8::from(b) << 5)]),
        }
    }
}

/// A debug info item.
fn debug<S: Sink>(s: &mut S, d: &DebugInfoIr) {
    uleb(s, d.line_start);
    uleb(s, d.params.len() as u32);
    let p1 = |v: u32| v.wrapping_add(1);
    for &p in &d.params {
        uleb(s, p1(p));
    }
    for op in &d.ops {
        match *op {
            DebugOp::AdvancePc(v) => {
                s.put(&[0x01]);
                uleb(s, v);
            }
            DebugOp::AdvanceLine(v) => {
                s.put(&[0x02]);
                sleb(s, v);
            }
            DebugOp::StartLocal { reg, name, ty } => {
                s.put(&[0x03]);
                uleb(s, reg);
                uleb(s, p1(name));
                uleb(s, p1(ty));
            }
            DebugOp::StartLocalExtended { reg, name, ty, sig } => {
                s.put(&[0x04]);
                uleb(s, reg);
                uleb(s, p1(name));
                uleb(s, p1(ty));
                uleb(s, p1(sig));
            }
            DebugOp::EndLocal(r) => {
                s.put(&[0x05]);
                uleb(s, r);
            }
            DebugOp::RestartLocal(r) => {
                s.put(&[0x06]);
                uleb(s, r);
            }
            DebugOp::PrologueEnd => s.put(&[0x07]),
            DebugOp::EpilogueBegin => s.put(&[0x08]),
            DebugOp::SetFile(n) => {
                s.put(&[0x09]);
                uleb(s, p1(n));
            }
            DebugOp::Special(op) => s.put(&[op]),
        }
    }
    s.put(&[0x00]);
}

/// Pool index to output index ([`NONE`] when the part isn't written), and
/// the output's parts in order as pool indexes.
#[derive(Default)]
struct Order {
    out: Vec<u32>,
    of: Vec<u32>,
}

impl Order {
    fn new(n: usize) -> Order {
        Order {
            out: Vec::new(),
            of: vec![NONE; n],
        }
    }

    fn get(&self, pool: u32) -> Option<u32> {
        self.of.get(pool as usize).copied().filter(|&v| v != NONE)
    }

    /// Adds pool part `pool` as a new output part.
    fn add(&mut self, pool: u32) -> u32 {
        let k = self.out.len() as u32;
        self.out.push(pool);
        if let Some(slot) = self.of.get_mut(pool as usize) {
            *slot = k;
        }
        k
    }

    /// Points pool part `pool` at output part `k`.
    fn alias(&mut self, pool: u32, k: u32) {
        if let Some(slot) = self.of.get_mut(pool as usize) {
            *slot = k;
        }
    }
}

/// Marks which pool parts are used.
fn live(n: usize) -> Vec<bool> {
    vec![false; n]
}

fn set(v: &mut [bool], i: Option<u32>) {
    if let Some(slot) = i.and_then(|i| v.get_mut(i as usize)) {
        *slot = true;
    }
}

fn is(v: &[bool], i: usize) -> bool {
    v.get(i).copied().unwrap_or(false)
}

/// What is written, in which order.
struct Plan<'a> {
    ir: &'a DexIr,
    type_lists: Order,
    ref_lists: Order,
    sets: Order,
    codes: Order,
    debug: Order,
    annotations: Order,
    /// Static value arrays; call sites' arrays are listed first, one per
    /// call site.
    arrays: Order,
    sites: Vec<u32>,
    directories: Order,
    class_data: Order,
}

impl<'a> Plan<'a> {
    fn new(ir: &'a DexIr, overflow: &[bool]) -> Result<Plan<'a>, WriteError> {
        // What is used, from the class defs, protos and call sites down.
        let mut l_tl = live(ir.type_lists.len());
        let mut l_dir = live(ir.directories.len());
        let mut l_cd = live(ir.class_data.len());
        let mut l_arr = live(ir.arrays.len());
        for p in &ir.protos {
            set(&mut l_tl, p.params);
        }
        for c in &ir.classes {
            set(&mut l_tl, c.interfaces);
            set(&mut l_dir, c.annotations);
            set(&mut l_cd, c.data);
            set(&mut l_arr, c.static_values);
        }
        let mut l_code = live(ir.codes.len());
        for (k, d) in ir.class_data.iter().enumerate() {
            if !is(&l_cd, k) {
                continue;
            }
            for m in d.direct_methods.iter().chain(&d.virtual_methods) {
                set(&mut l_code, m.code);
            }
        }
        let mut l_dbg = live(ir.debug_infos.len());
        for (k, c) in ir.codes.iter().enumerate() {
            if is(&l_code, k) {
                if overflow.get(k).copied().unwrap_or(false) {
                    return Err(WriteError::StringsFull);
                }
                set(&mut l_dbg, c.debug);
            }
        }
        let mut l_set = live(ir.annotation_sets.len());
        let mut l_refl = live(ir.annotation_ref_lists.len());
        for (k, d) in ir.directories.iter().enumerate() {
            if !is(&l_dir, k) {
                continue;
            }
            set(&mut l_set, d.class);
            for &(_, s) in d.fields.iter().chain(&d.methods) {
                set(&mut l_set, Some(s));
            }
            for &(_, r) in &d.params {
                set(&mut l_refl, Some(r));
            }
        }
        for (k, r) in ir.annotation_ref_lists.iter().enumerate() {
            if is(&l_refl, k) {
                for s in r {
                    set(&mut l_set, *s);
                }
            }
        }
        let mut l_ann = live(ir.annotations.len());
        for (k, s) in ir.annotation_sets.iter().enumerate() {
            if is(&l_set, k) {
                for &a in s {
                    set(&mut l_ann, Some(a));
                }
            }
        }

        // Output order, equal parts written once where that is safe.
        let mut type_lists = Order::new(ir.type_lists.len());
        let mut seen: HashMap<&[u32], u32> = HashMap::new();
        for (k, list) in ir.type_lists.iter().enumerate() {
            if !is(&l_tl, k) {
                continue;
            }
            match seen.get(list.as_slice()) {
                Some(&o) => type_lists.alias(k as u32, o),
                None => {
                    let o = type_lists.add(k as u32);
                    seen.insert(list, o);
                }
            }
        }
        let mut annotations = Order::new(ir.annotations.len());
        let mut seen = HashMap::new();
        for (k, a) in ir.annotations.iter().enumerate() {
            if !is(&l_ann, k) {
                continue;
            }
            match seen.get(a) {
                Some(&o) => annotations.alias(k as u32, o),
                None => {
                    let o = annotations.add(k as u32);
                    seen.insert(a, o);
                }
            }
        }
        let mut sets = Order::new(ir.annotation_sets.len());
        let mut seen: HashMap<Vec<u32>, u32> = HashMap::new();
        for (k, s) in ir.annotation_sets.iter().enumerate() {
            if !is(&l_set, k) {
                continue;
            }
            let key: Vec<u32> = s
                .iter()
                .map(|&a| annotations.get(a).unwrap_or(NONE))
                .collect();
            match seen.get(&key) {
                Some(&o) => sets.alias(k as u32, o),
                None => {
                    let o = sets.add(k as u32);
                    seen.insert(key, o);
                }
            }
        }
        let mut ref_lists = Order::new(ir.annotation_ref_lists.len());
        let mut seen: HashMap<Vec<Option<u32>>, u32> = HashMap::new();
        for (k, r) in ir.annotation_ref_lists.iter().enumerate() {
            if !is(&l_refl, k) {
                continue;
            }
            let key: Vec<Option<u32>> = r.iter().map(|s| s.and_then(|s| sets.get(s))).collect();
            match seen.get(&key) {
                Some(&o) => ref_lists.alias(k as u32, o),
                None => {
                    let o = ref_lists.add(k as u32);
                    seen.insert(key, o);
                }
            }
        }
        // Call sites first, each its own array, so their offsets rise with
        // their ids; then the static values, equal ones written once.
        let mut arrays = Order::new(ir.arrays.len());
        let mut sites = Vec::with_capacity(ir.call_sites.len());
        for &a in &ir.call_sites {
            if ir.arrays.get(a as usize).is_none() {
                return Err(WriteError::Incomplete);
            }
            let k = arrays.out.len() as u32;
            arrays.out.push(a);
            sites.push(k);
        }
        let mut seen: HashMap<&[Val], u32> = HashMap::new();
        for (k, a) in ir.arrays.iter().enumerate() {
            if !is(&l_arr, k) {
                continue;
            }
            match seen.get(a.as_slice()) {
                Some(&o) => arrays.alias(k as u32, o),
                None => {
                    let o = arrays.add(k as u32);
                    seen.insert(a, o);
                }
            }
        }
        let only_live = |l: &[bool]| {
            let mut o = Order::new(l.len());
            for k in 0..l.len() {
                if is(l, k) {
                    o.add(k as u32);
                }
            }
            o
        };
        Ok(Plan {
            ir,
            type_lists,
            ref_lists,
            sets,
            codes: only_live(&l_code),
            debug: only_live(&l_dbg),
            annotations,
            arrays,
            sites,
            directories: only_live(&l_dir),
            class_data: only_live(&l_cd),
        })
    }
}

/// Every offset the writer gives out, by output index.
#[derive(Default)]
struct Offs {
    strings: Vec<u32>,
    type_lists: Vec<u32>,
    ref_lists: Vec<u32>,
    sets: Vec<u32>,
    codes: Vec<u32>,
    debug: Vec<u32>,
    annotations: Vec<u32>,
    arrays: Vec<u32>,
    directories: Vec<u32>,
    class_data: Vec<u32>,
    /// Each non-empty section's `(type, count, offset)`, in order.
    map: Vec<(u16, u32, u32)>,
    map_off: u32,
    data_off: u32,
    total: u32,
    /// Second pass: offsets must come out as the first pass gave them.
    check: bool,
    mismatch: bool,
}

/// The position, as every item takes it: past the output cap the pass
/// stops at once, so the counting pass never walks a huge plan through.
fn pos32<S: Sink>(s: &S) -> Result<u32, WriteError> {
    super::work::add(1);
    check_total(s.pos())?;
    u32::try_from(s.pos()).map_err(|_| WriteError::TooLarge)
}

impl Offs {
    fn sized(p: &Plan<'_>) -> Offs {
        Offs {
            strings: vec![0; p.ir.strings.len()],
            type_lists: vec![0; p.type_lists.out.len()],
            ref_lists: vec![0; p.ref_lists.out.len()],
            sets: vec![0; p.sets.out.len()],
            codes: vec![0; p.codes.out.len()],
            debug: vec![0; p.debug.out.len()],
            annotations: vec![0; p.annotations.out.len()],
            arrays: vec![0; p.arrays.out.len()],
            directories: vec![0; p.directories.out.len()],
            class_data: vec![0; p.class_data.out.len()],
            ..Offs::default()
        }
    }

    /// Records (first pass) or checks (second pass) one offset.
    fn mark(check: bool, mismatch: &mut bool, slot: Option<&mut u32>, at: u32) {
        if let Some(slot) = slot {
            if check {
                if *slot != at {
                    *mismatch = true;
                }
            } else {
                *slot = at;
            }
        }
    }
}

/// An offset by output index, 0 when none.
fn off(offs: &[u32], k: Option<u32>) -> u32 {
    k.and_then(|k| offs.get(k as usize)).copied().unwrap_or(0)
}

impl Plan<'_> {
    fn section<S: Sink>(
        &self,
        s: &mut S,
        o: &mut Offs,
        ty: u16,
        count: usize,
        align_to: u64,
    ) -> Result<(), WriteError> {
        if count == 0 {
            return Ok(());
        }
        align(s, align_to);
        let at = pos32(s)?;
        let count = u32::try_from(count).map_err(|_| WriteError::TooLarge)?;
        if !o.check {
            o.map.push((ty, count, at));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn emit<S: Sink>(&self, s: &mut S, o: &mut Offs) -> Result<(), WriteError> {
        let ir = self.ir;
        let check = o.check;
        let n = |v: usize| u32::try_from(v).map_err(|_| WriteError::TooLarge);
        let ns = n(ir.strings.len())?;
        let nt = n(ir.types.len())?;
        let np = n(ir.protos.len())?;
        let nf = n(ir.fields.len())?;
        let nm = n(ir.methods.len())?;
        let nc = n(ir.classes.len())?;
        // Header.
        let version = format!("{:03}", ir.version.min(999));
        s.put(b"dex\n");
        s.put(version.as_bytes());
        s.put(&[0]);
        u32_(s, 0);
        s.put(&[0u8; 20]);
        u32_(s, o.total);
        u32_(s, HEADER_SIZE);
        u32_(s, ENDIAN_CONSTANT);
        u32_(s, 0);
        u32_(s, 0);
        u32_(s, o.map_off);
        let ids = HEADER_SIZE;
        let after = |at: u32, n: u32, size: u32| at.saturating_add(n.saturating_mul(size));
        let at_types = after(ids, ns, 4);
        let at_protos = after(at_types, nt, 4);
        let at_fields = after(at_protos, np, 12);
        let at_methods = after(at_fields, nf, 8);
        let at_classes = after(at_methods, nm, 8);
        for (count, at) in [
            (ns, ids),
            (nt, at_types),
            (np, at_protos),
            (nf, at_fields),
            (nm, at_methods),
            (nc, at_classes),
        ] {
            u32_(s, count);
            u32_(s, if count == 0 { 0 } else { at });
        }
        u32_(s, o.total.saturating_sub(o.data_off));
        u32_(s, o.data_off);
        if !check {
            o.map.push((T_HEADER, 1, 0));
        }

        // Id sections.
        self.section(s, o, T_STRING_IDS, ir.strings.len(), 4)?;
        for k in 0..ir.strings.len() {
            u32_(s, o.strings.get(k).copied().unwrap_or(0));
        }
        self.section(s, o, T_TYPE_IDS, ir.types.len(), 4)?;
        for &t in &ir.types {
            u32_(s, t);
        }
        self.section(s, o, T_PROTO_IDS, ir.protos.len(), 4)?;
        for p in &ir.protos {
            u32_(s, p.shorty);
            u32_(s, p.ret);
            let list = p.params.and_then(|l| self.type_lists.get(l));
            u32_(s, off(&o.type_lists, list));
        }
        let small = |v: u32| u16::try_from(v).map_err(|_| WriteError::Full);
        self.section(s, o, T_FIELD_IDS, ir.fields.len(), 4)?;
        for f in &ir.fields {
            u16_(s, small(f.class)?);
            u16_(s, small(f.ty)?);
            u32_(s, f.name);
        }
        self.section(s, o, T_METHOD_IDS, ir.methods.len(), 4)?;
        for m in &ir.methods {
            u16_(s, small(m.class)?);
            u16_(s, small(m.proto)?);
            u32_(s, m.name);
        }
        self.section(s, o, T_CLASS_DEFS, ir.classes.len(), 4)?;
        for c in &ir.classes {
            u32_(s, c.class);
            u32_(s, c.access);
            u32_(s, c.superclass.unwrap_or(NONE));
            let list = c.interfaces.and_then(|l| self.type_lists.get(l));
            u32_(s, off(&o.type_lists, list));
            u32_(s, c.source_file.unwrap_or(NONE));
            let dir = c.annotations.and_then(|d| self.directories.get(d));
            u32_(s, off(&o.directories, dir));
            let data = c.data.and_then(|d| self.class_data.get(d));
            u32_(s, off(&o.class_data, data));
            let array = c.static_values.and_then(|a| self.arrays.get(a));
            u32_(s, off(&o.arrays, array));
        }
        self.section(s, o, T_CALL_SITE_IDS, self.sites.len(), 4)?;
        for &k in &self.sites {
            u32_(s, off(&o.arrays, Some(k)));
        }
        self.section(s, o, T_METHOD_HANDLES, ir.method_handles.len(), 4)?;
        for h in &ir.method_handles {
            u16_(s, h.kind);
            u16_(s, 0);
            u16_(s, small(h.member)?);
            u16_(s, 0);
        }
        let data_off = pos32(s)?;
        Offs::mark(check, &mut o.mismatch, Some(&mut o.data_off), data_off);

        // Data.
        self.section(s, o, T_TYPE_LIST, self.type_lists.out.len(), 4)?;
        for (k, &pool) in self.type_lists.out.iter().enumerate() {
            align(s, 4);
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.type_lists.get_mut(k), at);
            let list = ir
                .type_lists
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            u32_(s, n(list.len())?);
            for &t in list {
                u16_(s, small(t)?);
            }
        }
        self.section(s, o, T_SET_REF_LIST, self.ref_lists.out.len(), 4)?;
        for (k, &pool) in self.ref_lists.out.iter().enumerate() {
            align(s, 4);
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.ref_lists.get_mut(k), at);
            let list = ir
                .annotation_ref_lists
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            u32_(s, n(list.len())?);
            for e in list {
                u32_(s, off(&o.sets, e.and_then(|e| self.sets.get(e))));
            }
        }
        self.section(s, o, T_SET, self.sets.out.len(), 4)?;
        for (k, &pool) in self.sets.out.iter().enumerate() {
            align(s, 4);
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.sets.get_mut(k), at);
            let set = ir
                .annotation_sets
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            u32_(s, n(set.len())?);
            for &a in set {
                u32_(s, off(&o.annotations, self.annotations.get(a)));
            }
        }
        self.section(s, o, T_CODE, self.codes.out.len(), 4)?;
        for (k, &pool) in self.codes.out.iter().enumerate() {
            align(s, 4);
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.codes.get_mut(k), at);
            let c = ir.codes.get(pool as usize).ok_or(WriteError::Incomplete)?;
            let dbg = off(&o.debug, c.debug.and_then(|d| self.debug.get(d)));
            code_item(s, c, dbg)?;
        }
        self.section(s, o, T_STRING_DATA, ir.strings.len(), 1)?;
        for (k, units) in ir.strings.iter().enumerate() {
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.strings.get_mut(k), at);
            uleb(s, n(units.len())?);
            mutf8(s, units);
            s.put(&[0]);
        }
        self.section(s, o, T_DEBUG, self.debug.out.len(), 1)?;
        for (k, &pool) in self.debug.out.iter().enumerate() {
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.debug.get_mut(k), at);
            let d = ir
                .debug_infos
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            debug(s, d);
        }
        self.section(s, o, T_ANNOTATION, self.annotations.out.len(), 1)?;
        for (k, &pool) in self.annotations.out.iter().enumerate() {
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.annotations.get_mut(k), at);
            let a = ir
                .annotations
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            s.put(&[a.visibility]);
            vals(s, &a.value);
        }
        self.section(s, o, T_ARRAY, self.arrays.out.len(), 1)?;
        for (k, &pool) in self.arrays.out.iter().enumerate() {
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.arrays.get_mut(k), at);
            let a = ir.arrays.get(pool as usize).ok_or(WriteError::Incomplete)?;
            vals(s, a);
        }
        self.section(s, o, T_DIRECTORY, self.directories.out.len(), 4)?;
        for (k, &pool) in self.directories.out.iter().enumerate() {
            align(s, 4);
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.directories.get_mut(k), at);
            let d = ir
                .directories
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            u32_(s, off(&o.sets, d.class.and_then(|c| self.sets.get(c))));
            u32_(s, n(d.fields.len())?);
            u32_(s, n(d.methods.len())?);
            u32_(s, n(d.params.len())?);
            for &(f, set) in d.fields.iter().chain(&d.methods) {
                u32_(s, f);
                u32_(s, off(&o.sets, self.sets.get(set)));
            }
            for &(m, list) in &d.params {
                u32_(s, m);
                u32_(s, off(&o.ref_lists, self.ref_lists.get(list)));
            }
        }
        self.section(s, o, T_CLASS_DATA, self.class_data.out.len(), 1)?;
        for (k, &pool) in self.class_data.out.iter().enumerate() {
            let at = pos32(s)?;
            Offs::mark(check, &mut o.mismatch, o.class_data.get_mut(k), at);
            let d = ir
                .class_data
                .get(pool as usize)
                .ok_or(WriteError::Incomplete)?;
            uleb(s, n(d.static_fields.len())?);
            uleb(s, n(d.instance_fields.len())?);
            uleb(s, n(d.direct_methods.len())?);
            uleb(s, n(d.virtual_methods.len())?);
            for list in [&d.static_fields, &d.instance_fields] {
                let mut prev = 0u32;
                for (i, f) in list.iter().enumerate() {
                    uleb(
                        s,
                        if i == 0 {
                            f.field
                        } else {
                            f.field.wrapping_sub(prev)
                        },
                    );
                    uleb(s, f.access);
                    prev = f.field;
                }
            }
            for list in [&d.direct_methods, &d.virtual_methods] {
                let mut prev = 0u32;
                for (i, m) in list.iter().enumerate() {
                    uleb(
                        s,
                        if i == 0 {
                            m.method
                        } else {
                            m.method.wrapping_sub(prev)
                        },
                    );
                    uleb(s, m.access);
                    uleb(s, off(&o.codes, m.code.and_then(|c| self.codes.get(c))));
                    prev = m.method;
                }
            }
        }
        align(s, 4);
        let map_off = pos32(s)?;
        Offs::mark(check, &mut o.mismatch, Some(&mut o.map_off), map_off);
        if !check {
            o.map.push((T_MAP_LIST, 1, map_off));
        }
        u32_(s, n(o.map.len())?);
        for &(ty, count, at) in &o.map {
            u16_(s, ty);
            u16_(s, 0);
            u32_(s, count);
            u32_(s, at);
        }
        let total = pos32(s)?;
        Offs::mark(check, &mut o.mismatch, Some(&mut o.total), total);
        Ok(())
    }
}

/// A code item, its handler list laid out here.
fn code_item<S: Sink>(s: &mut S, c: &CodeItemIr, debug_off: u32) -> Result<(), WriteError> {
    let code = &c.code;
    let tries = u16::try_from(code.tries.len()).map_err(|_| WriteError::TooLarge)?;
    let n = u32::try_from(code.insns.len()).map_err(|_| WriteError::TooLarge)?;
    u16_(s, code.registers);
    u16_(s, code.ins);
    u16_(s, code.outs);
    u16_(s, tries);
    u32_(s, debug_off);
    u32_(s, n);
    for &u in &code.insns {
        u16_(s, u);
    }
    if tries == 0 {
        return Ok(());
    }
    if n % 2 == 1 {
        u16_(s, 0);
    }
    let mut list: Vec<u8> = Vec::new();
    uleb(&mut list, code.handlers.len() as u32);
    let mut starts = Vec::with_capacity(code.handlers.len());
    for h in &code.handlers {
        starts.push(u16::try_from(list.len()).map_err(|_| WriteError::TooLarge)?);
        let pairs = i32::try_from(h.catches.len()).map_err(|_| WriteError::TooLarge)?;
        sleb(
            &mut list,
            if h.catch_all.is_some() { -pairs } else { pairs },
        );
        for &(ty, addr) in &h.catches {
            uleb(&mut list, ty);
            uleb(&mut list, addr);
        }
        if let Some(a) = h.catch_all {
            uleb(&mut list, a);
        }
    }
    for t in &code.tries {
        u32_(s, t.start);
        u16_(s, t.count);
        u16_(
            s,
            starts
                .get(t.handler)
                .copied()
                .ok_or(WriteError::Incomplete)?,
        );
    }
    s.put(&list);
    Ok(())
}

/// Adler-32, as the DEX header's checksum.
pub(crate) fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in bytes.chunks(5_552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// SHA-1, as the DEX header's signature.
pub(crate) fn sha1(bytes: &[u8]) -> [u8; 20] {
    let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, bytes);
    let mut out = [0u8; 20];
    for (o, b) in out.iter_mut().zip(d.as_ref()) {
        *o = *b;
    }
    out
}

/// Writes the IR as a DEX file. `overflow` marks the code items a
/// non-jumbo `const-string` can't be written in; one still in use refuses
/// the file.
pub(crate) fn write_dex(ir: &DexIr, overflow: &[bool]) -> Result<Vec<u8>, WriteError> {
    let plan = Plan::new(ir, overflow)?;
    let mut offs = Offs::sized(&plan);
    let mut count = Count(0);
    plan.emit(&mut count, &mut offs)?;
    check_total(count.0)?;
    let total = usize::try_from(count.0).map_err(|_| WriteError::TooLarge)?;
    let mut out: Vec<u8> = Vec::with_capacity(total);
    offs.check = true;
    plan.emit(&mut out, &mut offs)?;
    if offs.mismatch || out.len() != total {
        return Err(WriteError::Incomplete);
    }
    let sig = sha1(out.get(32..).unwrap_or_default());
    if let Some(slot) = out.get_mut(12..32) {
        slot.copy_from_slice(&sig);
    }
    let sum = adler32(out.get(12..).unwrap_or_default());
    if let Some(slot) = out.get_mut(8..12) {
        slot.copy_from_slice(&sum.to_le_bytes());
    }
    Ok(out)
}
