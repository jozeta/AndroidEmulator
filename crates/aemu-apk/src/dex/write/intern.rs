//! Interning (D19.4): every string, type, proto, field and method of the
//! old file and of the new class goes into one sorted, duplicate-free
//! table per kind, sorted as the DEX format requires:
//!
//! - strings by their UTF-16 code units;
//! - types by their descriptor's string index;
//! - protos by return type, then parameter list (shorter first on a tie);
//! - fields by class, name, type; methods by class, name, proto.
//!
//! The result is an old-to-new index map per table, and the new ids of the
//! class's symbolic references, which [`Resolver`] gives the assembler.
//! A type, proto, field or method table over 65,535 entries is
//! [`WriteError::Full`]; a string table over `MAX_DEX_STRINGS` is
//! [`WriteError::StringsFull`].

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::dex::MAX_DEX_STRINGS;
use crate::smali::{
    CallSiteAst, ClassAst, CodeItemAst, FieldKey, HandleMember, IdResolver, MethodHandleAst,
    MethodKey, ProtoKey, RefAst, ValueAst,
};

use super::WriteError;
use super::ir::{DexIr, FieldIdIr, MAX_PROTO_PARAMS, MethodIdIr, ProtoIr, Val};

/// Most entries a type, proto, field or method table (and the method
/// handles) may have: their indexes are 16-bit in code.
pub(crate) const MAX_ID_TABLE: usize = 65_535;

/// What the new class names, symbolically.
#[derive(Default)]
pub(crate) struct Needs {
    pub strings: HashSet<String>,
    pub types: HashSet<String>,
    pub protos: HashSet<ProtoKey>,
    pub fields: HashSet<FieldKey>,
    pub methods: HashSet<MethodKey>,
    /// Method handles in first-use order (a call site's linker included).
    pub handles: Vec<MethodHandleAst>,
    handles_seen: HashSet<MethodHandleAst>,
    /// Call sites in use order (repeats are merged when they get ids).
    pub call_sites: Vec<CallSiteAst>,
}

/// A prototype's shorty: the return type, then each parameter, with every
/// reference type as `L`.
pub(crate) fn shorty(p: &ProtoKey) -> String {
    let one = |d: &str| match d.chars().next() {
        Some('[') | None => 'L',
        Some(c) => c,
    };
    let mut s = String::with_capacity(p.params.len() + 1);
    s.push(one(&p.ret));
    for t in &p.params {
        s.push(one(t));
    }
    s
}

impl Needs {
    fn ty(&mut self, d: &str) {
        if !self.types.contains(d) {
            self.strings.insert(d.to_string());
            self.types.insert(d.to_string());
        }
    }

    fn proto(&mut self, p: &ProtoKey) {
        if self.protos.contains(p) {
            return;
        }
        self.ty(&p.ret);
        for t in &p.params {
            self.ty(t);
        }
        self.strings.insert(shorty(p));
        self.protos.insert(p.clone());
    }

    fn field(&mut self, f: &FieldKey) {
        if self.fields.contains(f) {
            return;
        }
        self.ty(&f.class);
        self.ty(&f.ty);
        self.strings.insert(f.name.clone());
        self.fields.insert(f.clone());
    }

    fn method(&mut self, m: &MethodKey) {
        if self.methods.contains(m) {
            return;
        }
        self.ty(&m.class);
        self.strings.insert(m.name.clone());
        self.proto(&m.proto);
        self.methods.insert(m.clone());
    }

    fn handle(&mut self, h: &MethodHandleAst) {
        match &h.member {
            HandleMember::Field(f) => self.field(f),
            HandleMember::Method(m) => self.method(m),
        }
        if self.handles_seen.insert(h.clone()) {
            self.handles.push(h.clone());
        }
    }

    /// A value and everything nested in it, with an explicit stack.
    fn value(&mut self, v: &ValueAst) {
        let mut stack = vec![v];
        while let Some(v) = stack.pop() {
            match v {
                ValueAst::MethodType(p) => self.proto(p),
                ValueAst::MethodHandle(h) => self.handle(h),
                ValueAst::String(s) => {
                    self.strings.insert(s.clone());
                }
                ValueAst::Type(t) => self.ty(t),
                ValueAst::Field(f) | ValueAst::Enum(f) => self.field(f),
                ValueAst::Method(m) => self.method(m),
                ValueAst::Array(items) => stack.extend(items.iter()),
                _ => {}
            }
        }
    }

    fn call_site(&mut self, c: &CallSiteAst) {
        self.strings.insert(c.name.clone());
        self.proto(&c.proto);
        for v in &c.extras {
            self.value(v);
        }
        self.handle(&linker_handle(c));
        self.call_sites.push(c.clone());
    }
}

/// A call site's bootstrap method as a handle (`invoke-static`).
pub(crate) fn linker_handle(c: &CallSiteAst) -> MethodHandleAst {
    MethodHandleAst {
        kind: 4,
        member: HandleMember::Method(c.linker.clone()),
    }
}

/// Everything the class names.
pub(crate) fn collect(class: &ClassAst) -> Needs {
    let mut n = Needs::default();
    n.ty(&class.descriptor);
    if let Some(s) = &class.superclass {
        n.ty(s);
    }
    for i in &class.interfaces {
        n.ty(i);
    }
    if let Some(s) = &class.source {
        n.strings.insert(s.clone());
    }
    for f in &class.fields {
        n.field(&FieldKey {
            class: class.descriptor.clone(),
            name: f.name.clone(),
            ty: f.ty.clone(),
        });
        if let Some(v) = &f.value {
            n.value(v);
        }
    }
    for m in &class.methods {
        n.method(&MethodKey {
            class: class.descriptor.clone(),
            name: m.name.clone(),
            proto: m.proto.clone(),
        });
        for cl in &m.items {
            match &cl.item {
                CodeItemAst::Insn(i) => {
                    if let Some(r) = &i.reference {
                        match &**r {
                            RefAst::String(s) => {
                                n.strings.insert(s.clone());
                            }
                            RefAst::Type(t) => n.ty(t),
                            RefAst::Field(f) => n.field(f),
                            RefAst::Method(m) => n.method(m),
                            RefAst::Proto(p) => n.proto(p),
                            RefAst::CallSite(c) => n.call_site(c),
                            RefAst::MethodHandle(h) => n.handle(h),
                        }
                    }
                    if let Some(p) = &i.proto {
                        n.proto(p);
                    }
                }
                CodeItemAst::Catch { ty: Some(t), .. } => n.ty(t),
                CodeItemAst::Param { name: Some(s), .. } => {
                    n.strings.insert(s.clone());
                }
                _ => {}
            }
        }
    }
    n
}

/// The interned tables: old-to-new maps and the new class's ids.
#[derive(Default)]
pub(crate) struct Interned {
    pub strings: Vec<u32>,
    pub types: Vec<u32>,
    pub protos: Vec<u32>,
    pub fields: Vec<u32>,
    pub methods: Vec<u32>,
    pub str_ids: HashMap<String, u32>,
    pub type_ids: HashMap<String, u32>,
    /// By `ProtoKey::key()`.
    pub proto_ids: HashMap<String, u32>,
    /// By `FieldKey::key()`.
    pub field_ids: HashMap<String, u32>,
    /// By `MethodKey::key()`.
    pub method_ids: HashMap<String, u32>,
    /// Entries each table gained: strings, types, protos, fields, methods.
    pub ids_added: [u32; 5],
}

/// Sorts `keys` and drops duplicates; returns the table (each kept key's
/// first index in `keys`) and each key's new index.
fn sorted_unique(n: usize, cmp: impl Fn(usize, usize) -> Ordering) -> (Vec<usize>, Vec<u32>) {
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| cmp(a, b).then(a.cmp(&b)));
    let mut table: Vec<usize> = Vec::new();
    let mut new_of = vec![0u32; n];
    for &i in &order {
        let same = table
            .last()
            .is_some_and(|&last| cmp(last, i) == Ordering::Equal);
        if !same {
            table.push(i);
        }
        if let Some(slot) = new_of.get_mut(i) {
            *slot = table.len().saturating_sub(1) as u32;
        }
    }
    (table, new_of)
}

fn added(new: usize, old: usize) -> u32 {
    u32::try_from(new.saturating_sub(old)).unwrap_or(u32::MAX)
}

/// An old index through its map; one past the table refuses the file.
pub(crate) fn map(table: &[u32], i: u32) -> Result<u32, WriteError> {
    table.get(i as usize).copied().ok_or(WriteError::Incomplete)
}

/// Sorts and merges `ir`'s id tables with what `needs` names, in place;
/// type lists are remapped too (new protos add theirs). Every other part
/// of `ir` still holds old indexes: `encode::remap` moves them.
/// The rank of each type list in `used` (by pool index): equal lists
/// share a rank, and ranks rise with the lists' order; an empty list ranks
/// 0, as no list does. Each distinct pool index is compared only while
/// sorting the distinct ones.
fn list_ranks(lists: &[Vec<u32>], used: impl Iterator<Item = u32>) -> HashMap<u32, u32> {
    let mut idx: Vec<u32> = used.collect();
    idx.sort_unstable();
    idx.dedup();
    let list = |i: u32| lists.get(i as usize).map(Vec::as_slice).unwrap_or_default();
    idx.sort_by(|&a, &b| {
        let (la, lb) = (list(a), list(b));
        super::work::add(la.len().min(lb.len()));
        la.cmp(lb)
    });
    let mut ranks = HashMap::with_capacity(idx.len());
    let (mut rank, mut prev): (u32, &[u32]) = (0, &[]);
    for i in idx {
        let l = list(i);
        if l != prev {
            rank = rank.saturating_add(1);
            prev = l;
        }
        ranks.insert(i, rank);
    }
    ranks
}

pub(crate) fn intern(ir: &mut DexIr, needs: &Needs) -> Result<Interned, WriteError> {
    let mut out = Interned::default();

    // Strings, the new ones sorted for a stable order.
    let old_strings = ir.strings.len();
    let mut new_strings: Vec<&String> = needs.strings.iter().collect();
    new_strings.sort();
    let mut all: Vec<Vec<u16>> = std::mem::take(&mut ir.strings);
    all.extend(new_strings.iter().map(|s| s.encode_utf16().collect()));
    let (table, new_of) = sorted_unique(all.len(), |a, b| all.get(a).cmp(&all.get(b)));
    if table.len() > MAX_DEX_STRINGS {
        return Err(WriteError::StringsFull);
    }
    let mut strings = Vec::with_capacity(table.len());
    for &i in &table {
        strings.push(all.get_mut(i).map(std::mem::take).unwrap_or_default());
    }
    drop(all);
    ir.strings = strings;
    out.strings = new_of.get(..old_strings).unwrap_or_default().to_vec();
    for (k, s) in new_strings.iter().enumerate() {
        let id = map(&new_of, (old_strings + k) as u32)?;
        out.str_ids.insert((*s).clone(), id);
    }
    out.ids_added[0] = added(ir.strings.len(), old_strings);
    let string =
        |out: &Interned, s: &str| out.str_ids.get(s).copied().ok_or(WriteError::Incomplete);

    // Types: each a descriptor's new string index.
    let old_types = ir.types.len();
    let mut keys = Vec::with_capacity(old_types + needs.types.len());
    for &s in &ir.types {
        keys.push(map(&out.strings, s)?);
    }
    let mut new_types: Vec<&String> = needs.types.iter().collect();
    new_types.sort();
    for d in &new_types {
        keys.push(string(&out, d)?);
    }
    let (table, new_of) = sorted_unique(keys.len(), |a, b| keys.get(a).cmp(&keys.get(b)));
    if table.len() > MAX_ID_TABLE {
        return Err(WriteError::Full);
    }
    ir.types = table
        .iter()
        .map(|&i| keys.get(i).copied().unwrap_or(0))
        .collect();
    out.types = new_of.get(..old_types).unwrap_or_default().to_vec();
    for (k, d) in new_types.iter().enumerate() {
        out.type_ids
            .insert((*d).clone(), map(&new_of, (old_types + k) as u32)?);
    }
    out.ids_added[1] = added(ir.types.len(), old_types);
    let ty = |out: &Interned, d: &str| out.type_ids.get(d).copied().ok_or(WriteError::Incomplete);

    // Type lists hold type indexes.
    for list in &mut ir.type_lists {
        for t in list.iter_mut() {
            *t = map(&out.types, *t)?;
        }
    }

    // Protos.
    let old_protos = ir.protos.len();
    let mut protos = Vec::with_capacity(old_protos + needs.protos.len());
    for p in &ir.protos {
        protos.push(ProtoIr {
            shorty: map(&out.strings, p.shorty)?,
            ret: map(&out.types, p.ret)?,
            params: p.params,
        });
    }
    let mut new_protos: Vec<&ProtoKey> = needs.protos.iter().collect();
    new_protos.sort_by_key(|p| p.key());
    for p in &new_protos {
        if p.params.len() > MAX_PROTO_PARAMS {
            return Err(WriteError::TooLarge);
        }
        let params = if p.params.is_empty() {
            None
        } else {
            let mut list = Vec::with_capacity(p.params.len());
            for t in &p.params {
                list.push(ty(&out, t)?);
            }
            let i = u32::try_from(ir.type_lists.len()).map_err(|_| WriteError::TooLarge)?;
            ir.type_lists.push(list);
            Some(i)
        };
        protos.push(ProtoIr {
            shorty: string(&out, &shorty(p))?,
            ret: ty(&out, &p.ret)?,
            params,
        });
    }
    // Each distinct parameter list gets a rank once, in list order (no
    // parameters ranks 0), so the sort compares two numbers: protos that
    // share one long list never walk it again.
    let rank = list_ranks(&ir.type_lists, protos.iter().filter_map(|p| p.params));
    let rank_of = |p: Option<&ProtoIr>| {
        p.and_then(|p| p.params)
            .and_then(|l| rank.get(&l).copied())
            .unwrap_or(0)
    };
    let (table, new_of) = sorted_unique(protos.len(), |a, b| {
        let (pa, pb) = (protos.get(a), protos.get(b));
        super::work::add(1);
        pa.map(|p| p.ret)
            .cmp(&pb.map(|p| p.ret))
            .then_with(|| rank_of(pa).cmp(&rank_of(pb)))
    });
    if table.len() > MAX_ID_TABLE {
        return Err(WriteError::Full);
    }
    let new_table: Vec<ProtoIr> = table
        .iter()
        .filter_map(|&i| protos.get(i).copied())
        .collect();
    ir.protos = new_table;
    out.protos = new_of.get(..old_protos).unwrap_or_default().to_vec();
    for (k, p) in new_protos.iter().enumerate() {
        out.proto_ids
            .insert(p.key(), map(&new_of, (old_protos + k) as u32)?);
    }
    out.ids_added[2] = added(ir.protos.len(), old_protos);

    // Fields: (class, name, type).
    let old_fields = ir.fields.len();
    let mut fields = Vec::with_capacity(old_fields + needs.fields.len());
    for f in &ir.fields {
        fields.push(FieldIdIr {
            class: map(&out.types, f.class)?,
            ty: map(&out.types, f.ty)?,
            name: map(&out.strings, f.name)?,
        });
    }
    let mut new_fields: Vec<&FieldKey> = needs.fields.iter().collect();
    new_fields.sort_by_key(|f| f.key());
    for f in &new_fields {
        fields.push(FieldIdIr {
            class: ty(&out, &f.class)?,
            ty: ty(&out, &f.ty)?,
            name: string(&out, &f.name)?,
        });
    }
    let key = |f: Option<&FieldIdIr>| f.map(|f| (f.class, f.name, f.ty));
    let (table, new_of) = sorted_unique(fields.len(), |a, b| {
        key(fields.get(a)).cmp(&key(fields.get(b)))
    });
    if table.len() > MAX_ID_TABLE {
        return Err(WriteError::Full);
    }
    ir.fields = table
        .iter()
        .filter_map(|&i| fields.get(i).copied())
        .collect();
    out.fields = new_of.get(..old_fields).unwrap_or_default().to_vec();
    for (k, f) in new_fields.iter().enumerate() {
        out.field_ids
            .insert(f.key(), map(&new_of, (old_fields + k) as u32)?);
    }
    out.ids_added[3] = added(ir.fields.len(), old_fields);

    // Methods: (class, name, proto).
    let old_methods = ir.methods.len();
    let mut methods = Vec::with_capacity(old_methods + needs.methods.len());
    for m in &ir.methods {
        methods.push(MethodIdIr {
            class: map(&out.types, m.class)?,
            proto: map(&out.protos, m.proto)?,
            name: map(&out.strings, m.name)?,
        });
    }
    let mut new_methods: Vec<&MethodKey> = needs.methods.iter().collect();
    new_methods.sort_by_key(|m| m.key());
    for m in &new_methods {
        let proto = out
            .proto_ids
            .get(&m.proto.key())
            .copied()
            .ok_or(WriteError::Incomplete)?;
        methods.push(MethodIdIr {
            class: ty(&out, &m.class)?,
            proto,
            name: string(&out, &m.name)?,
        });
    }
    let key = |m: Option<&MethodIdIr>| m.map(|m| (m.class, m.name, m.proto));
    let (table, new_of) = sorted_unique(methods.len(), |a, b| {
        key(methods.get(a)).cmp(&key(methods.get(b)))
    });
    if table.len() > MAX_ID_TABLE {
        return Err(WriteError::Full);
    }
    ir.methods = table
        .iter()
        .filter_map(|&i| methods.get(i).copied())
        .collect();
    out.methods = new_of.get(..old_methods).unwrap_or_default().to_vec();
    for (k, m) in new_methods.iter().enumerate() {
        out.method_ids
            .insert(m.key(), map(&new_of, (old_methods + k) as u32)?);
    }
    out.ids_added[4] = added(ir.methods.len(), old_methods);
    Ok(out)
}

/// Gives the assembler the new class's final ids.
pub(crate) struct Resolver<'a> {
    pub ids: &'a Interned,
    /// `(kind, member)` to method handle id.
    pub handles: &'a HashMap<(u16, u32), u32>,
    /// A call site's encoded array to its id.
    pub sites: &'a HashMap<Vec<Val>, u32>,
}

impl Resolver<'_> {
    /// A handle's `(kind, member id)`.
    pub(crate) fn handle_key(&self, h: &MethodHandleAst) -> Option<(u16, u32)> {
        let member = match &h.member {
            HandleMember::Field(f) => self.ids.field_ids.get(&f.key())?,
            HandleMember::Method(m) => self.ids.method_ids.get(&m.key())?,
        };
        Some((h.kind, *member))
    }

    /// A value's tokens appended to `out`, nested values in byte order
    /// (an explicit stack, no recursion).
    pub(crate) fn value_tokens(&self, v: &ValueAst, out: &mut Vec<Val>) -> Option<()> {
        let mut stack = vec![v];
        while let Some(v) = stack.pop() {
            let t = match v {
                ValueAst::Byte(b) => Val::Byte(*b),
                ValueAst::Short(s) => Val::Short(*s),
                ValueAst::Char(c) => Val::Char(*c),
                ValueAst::Int(i) => Val::Int(*i),
                ValueAst::Long(l) => Val::Long(*l),
                ValueAst::Float(f) => Val::Float(f.to_bits()),
                ValueAst::Double(d) => Val::Double(d.to_bits()),
                ValueAst::MethodType(p) => Val::MethodType(*self.ids.proto_ids.get(&p.key())?),
                ValueAst::MethodHandle(h) => {
                    Val::MethodHandle(*self.handles.get(&self.handle_key(h)?)?)
                }
                ValueAst::String(s) => Val::String(*self.ids.str_ids.get(s)?),
                ValueAst::Type(t) => Val::Type(*self.ids.type_ids.get(t)?),
                ValueAst::Field(f) => Val::Field(*self.ids.field_ids.get(&f.key())?),
                ValueAst::Method(m) => Val::Method(*self.ids.method_ids.get(&m.key())?),
                ValueAst::Enum(f) => Val::Enum(*self.ids.field_ids.get(&f.key())?),
                ValueAst::Array(items) => {
                    stack.extend(items.iter().rev());
                    Val::Array(u32::try_from(items.len()).ok()?)
                }
                ValueAst::Null => Val::Null,
                ValueAst::Boolean(b) => Val::Boolean(*b),
            };
            out.push(t);
        }
        Some(())
    }

    /// A call site's encoded array: its linker handle, name, method type,
    /// then its extra arguments.
    pub(crate) fn site_tokens(&self, c: &CallSiteAst) -> Option<Vec<Val>> {
        let n = u32::try_from(c.extras.len()).ok()?.checked_add(3)?;
        let mut out = vec![
            Val::Array(n),
            Val::MethodHandle(*self.handles.get(&self.handle_key(&linker_handle(c))?)?),
            Val::String(*self.ids.str_ids.get(&c.name)?),
            Val::MethodType(*self.ids.proto_ids.get(&c.proto.key())?),
        ];
        for v in &c.extras {
            self.value_tokens(v, &mut out)?;
        }
        Some(out)
    }
}

impl IdResolver for Resolver<'_> {
    fn string(&self, s: &str) -> Option<u32> {
        self.ids.str_ids.get(s).copied()
    }
    fn type_(&self, d: &str) -> Option<u32> {
        self.ids.type_ids.get(d).copied()
    }
    fn field(&self, key: &str) -> Option<u32> {
        self.ids.field_ids.get(key).copied()
    }
    fn method(&self, key: &str) -> Option<u32> {
        self.ids.method_ids.get(key).copied()
    }
    fn proto(&self, p: &str) -> Option<u32> {
        self.ids.proto_ids.get(p).copied()
    }
    fn call_site(&self, site: &CallSiteAst) -> Option<u32> {
        self.sites.get(&self.site_tokens(site)?).copied()
    }
    fn method_handle(&self, handle: &MethodHandleAst) -> Option<u32> {
        self.handles.get(&self.handle_key(handle)?).copied()
    }
}
