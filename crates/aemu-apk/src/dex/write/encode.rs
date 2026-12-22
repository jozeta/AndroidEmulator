//! Remapping and encoding (D19.3, D19.4): every old index in the IR is
//! moved to its interned table's new index (code units by the opcode
//! table's `IndexKind`, encoded values, annotations, debug info, method
//! handles and class defs), then the replaced class is built from its
//! assembled methods with the final ids.
//!
//! - **Unchanged methods** (the same code values once remapped, the same
//!   `.line` entries and parameter names) keep their code item and debug
//!   info as values, so their debug info is written byte for byte when no
//!   index moved. Changed methods get debug info built from `.line` and
//!   `.param`.
//! - **Annotations** of the class and of members still present (same
//!   name and descriptor, so the same id) are kept; those of removed
//!   members are dropped and named; new members get none.
//! - **Index overflow:** an unchanged non-jumbo `const-string` whose
//!   string moves past 65,535 can't be written without moving other
//!   methods' code, so the build is refused (plan call 10). It is marked
//!   here and refused only if the code item is still written.

use std::collections::{HashMap, HashSet};

use crate::dex::{Format, IndexKind, op_info};
use crate::smali::{ClassAst, CodeIr, FieldKey, IdResolver, MethodKey, ValueAst, encode_method};

use super::WriteError;
use super::intern::{Interned, MAX_ID_TABLE, Needs, Resolver, map};
use super::ir::{
    ClassDataIr, ClassDefIr, CodeItemIr, DebugInfoIr, DebugOp, DexIr, DirectoryIr, FieldDefIr,
    MethodDefIr, MethodHandleIr, NONE, Val, for_each_insn,
};

const ACC_PRIVATE: u32 = 0x2;
const ACC_STATIC: u32 = 0x8;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;
const OP_CONST_STRING: u8 = 0x1a;

/// Moves every index in `ir` (other than the id tables, which `intern`
/// rebuilt) to its new value. Returns, per code item, whether a non-jumbo
/// `const-string` in it can no longer reach its string.
pub(crate) fn remap(ir: &mut DexIr, t: &Interned) -> Result<Vec<bool>, WriteError> {
    let opt = |table: &[u32], v: Option<u32>| v.map(|v| map(table, v)).transpose();
    for c in &mut ir.classes {
        c.class = map(&t.types, c.class)?;
        c.superclass = opt(&t.types, c.superclass)?;
        c.source_file = opt(&t.strings, c.source_file)?;
    }
    // Class data lists must rise by id. A valid input's tables are sorted,
    // so remapping keeps their order; a file whose tables weren't is put
    // in order, except static fields with values, whose order the values
    // follow.
    let mut with_values = vec![false; ir.class_data.len()];
    for c in &ir.classes {
        if let (Some(d), Some(_)) = (c.data, c.static_values)
            && let Some(slot) = with_values.get_mut(d as usize)
        {
            *slot = true;
        }
    }
    for (k, d) in ir.class_data.iter_mut().enumerate() {
        for f in d
            .static_fields
            .iter_mut()
            .chain(d.instance_fields.iter_mut())
        {
            f.field = map(&t.fields, f.field)?;
        }
        for m in d
            .direct_methods
            .iter_mut()
            .chain(d.virtual_methods.iter_mut())
        {
            m.method = map(&t.methods, m.method)?;
        }
        let sorted = d.static_fields.is_sorted_by_key(|f| f.field);
        if !sorted && with_values.get(k).copied().unwrap_or(true) {
            return Err(WriteError::Incomplete);
        }
        d.static_fields.sort_by_key(|f| f.field);
        d.instance_fields.sort_by_key(|f| f.field);
        d.direct_methods.sort_by_key(|m| m.method);
        d.virtual_methods.sort_by_key(|m| m.method);
    }
    let mut overflow = Vec::with_capacity(ir.codes.len());
    for c in &mut ir.codes {
        overflow.push(remap_code(&mut c.code, t)?);
    }
    for d in &mut ir.debug_infos {
        remap_debug(d, t)?;
    }
    for a in &mut ir.arrays {
        remap_vals(a, t)?;
    }
    for a in &mut ir.annotations {
        remap_vals(&mut a.value, t)?;
    }
    for d in &mut ir.directories {
        for (f, _) in &mut d.fields {
            *f = map(&t.fields, *f)?;
        }
        for (m, _) in d.methods.iter_mut().chain(d.params.iter_mut()) {
            *m = map(&t.methods, *m)?;
        }
        d.fields.sort_by_key(|e| e.0);
        d.methods.sort_by_key(|e| e.0);
        d.params.sort_by_key(|e| e.0);
    }
    // A set's annotations rise by type.
    let annotations = &ir.annotations;
    let type_of = |a: &u32| match annotations.get(*a as usize).and_then(|a| a.value.first()) {
        Some(Val::Annotation { ty, .. }) => *ty,
        _ => NONE,
    };
    for s in &mut ir.annotation_sets {
        s.sort_by_key(type_of);
    }
    for h in &mut ir.method_handles {
        let table = if h.names_field() {
            &t.fields
        } else {
            &t.methods
        };
        h.member = map(table, h.member)?;
    }
    Ok(overflow)
}

/// A 16-bit index in a code unit.
fn put16(units: &mut [u16], at: usize, v: u32) -> Result<(), WriteError> {
    let v = u16::try_from(v).map_err(|_| WriteError::Full)?;
    *units.get_mut(at).ok_or(WriteError::Incomplete)? = v;
    Ok(())
}

fn get16(units: &[u16], at: usize) -> Result<u32, WriteError> {
    units
        .get(at)
        .copied()
        .map(u32::from)
        .ok_or(WriteError::Incomplete)
}

fn remap_code(code: &mut CodeIr, t: &Interned) -> Result<bool, WriteError> {
    let mut sites: Vec<(usize, u8)> = Vec::new();
    for_each_insn(&code.insns, |pc, op| {
        if op_info(op).index != IndexKind::None {
            sites.push((pc, op));
        }
        Ok(())
    })?;
    let mut overflow = false;
    let units = &mut code.insns;
    for (pc, op) in sites {
        let info = op_info(op);
        let at = pc.saturating_add(1);
        if info.format == Format::F31c {
            let old = get16(units, at)? | (get16(units, at.saturating_add(1))? << 16);
            let new = map(&t.strings, old)?;
            put16(units, at, new & 0xffff)?;
            put16(units, at.saturating_add(1), new >> 16)?;
            continue;
        }
        let old = get16(units, at)?;
        let table: Option<&[u32]> = match info.index {
            IndexKind::String => Some(&t.strings),
            IndexKind::Type => Some(&t.types),
            IndexKind::Field => Some(&t.fields),
            IndexKind::Method | IndexKind::MethodAndProto => Some(&t.methods),
            IndexKind::Proto => Some(&t.protos),
            // Call sites and method handles keep their ids.
            IndexKind::CallSite | IndexKind::MethodHandle | IndexKind::None => None,
        };
        if let Some(table) = table {
            let new = map(table, old)?;
            if op == OP_CONST_STRING && new > 0xffff {
                overflow = true;
            } else {
                put16(units, at, new)?;
            }
        }
        if info.index == IndexKind::MethodAndProto {
            let at = pc.saturating_add(3);
            let new = map(&t.protos, get16(units, at)?)?;
            put16(units, at, new)?;
        }
    }
    for h in &mut code.handlers {
        for (ty, _) in &mut h.catches {
            *ty = map(&t.types, *ty)?;
        }
    }
    Ok(overflow)
}

/// A `uleb128p1` index: [`NONE`] stays none.
fn map_p1(table: &[u32], v: u32) -> Result<u32, WriteError> {
    if v == NONE { Ok(NONE) } else { map(table, v) }
}

fn remap_debug(d: &mut DebugInfoIr, t: &Interned) -> Result<(), WriteError> {
    for p in &mut d.params {
        *p = map_p1(&t.strings, *p)?;
    }
    for op in &mut d.ops {
        match op {
            DebugOp::StartLocal { name, ty, .. } => {
                *name = map_p1(&t.strings, *name)?;
                *ty = map_p1(&t.types, *ty)?;
            }
            DebugOp::StartLocalExtended { name, ty, sig, .. } => {
                *name = map_p1(&t.strings, *name)?;
                *ty = map_p1(&t.types, *ty)?;
                *sig = map_p1(&t.strings, *sig)?;
            }
            DebugOp::SetFile(name) => *name = map_p1(&t.strings, *name)?,
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn remap_vals(vals: &mut [Val], t: &Interned) -> Result<(), WriteError> {
    for v in vals {
        match v {
            Val::MethodType(i) => *i = map(&t.protos, *i)?,
            Val::String(i) | Val::Name(i) => *i = map(&t.strings, *i)?,
            Val::Type(i) => *i = map(&t.types, *i)?,
            Val::Field(i) | Val::Enum(i) => *i = map(&t.fields, *i)?,
            Val::Method(i) => *i = map(&t.methods, *i)?,
            Val::Annotation { ty, .. } => *ty = map(&t.types, *ty)?,
            _ => {}
        }
    }
    Ok(())
}

/// Gives each method handle and call site the new class names an id,
/// adding the ones the file doesn't have yet. Returns the lookups the
/// resolver uses.
#[allow(clippy::type_complexity)]
pub(crate) fn link_handles_and_sites(
    ir: &mut DexIr,
    needs: &Needs,
    ids: &Interned,
) -> Result<(HashMap<(u16, u32), u32>, HashMap<Vec<Val>, u32>), WriteError> {
    let mut handles: HashMap<(u16, u32), u32> = HashMap::new();
    for (k, h) in ir.method_handles.iter().enumerate() {
        handles.entry((h.kind, h.member)).or_insert(k as u32);
    }
    let empty = HashMap::new();
    for h in &needs.handles {
        let key = Resolver {
            ids,
            handles: &handles,
            sites: &empty,
        }
        .handle_key(h)
        .ok_or(WriteError::Incomplete)?;
        if let std::collections::hash_map::Entry::Vacant(slot) = handles.entry(key) {
            let id = u32::try_from(ir.method_handles.len()).map_err(|_| WriteError::Full)?;
            ir.method_handles.push(MethodHandleIr {
                kind: key.0,
                member: key.1,
            });
            slot.insert(id);
        }
    }
    if ir.method_handles.len() > MAX_ID_TABLE {
        return Err(WriteError::Full);
    }
    // The new class's call sites, as tokens: only these are looked up.
    let mut wanted: Vec<Vec<Val>> = Vec::with_capacity(needs.call_sites.len());
    for c in &needs.call_sites {
        let vals = Resolver {
            ids,
            handles: &handles,
            sites: &empty,
        }
        .site_tokens(c)
        .ok_or(WriteError::Incomplete)?;
        wanted.push(vals);
    }
    // Each distinct array is hashed once, by its pool index: call site ids
    // that share an array cost one step each, never a copy of it.
    let mut found: HashMap<usize, u32> = HashMap::new();
    {
        // The first of equal wanted sites; later ones reuse its id below.
        let mut by_tokens: HashMap<&[Val], usize> = HashMap::new();
        for (k, v) in wanted.iter().enumerate() {
            by_tokens.entry(v.as_slice()).or_insert(k);
        }
        let mut seen_arrays: HashSet<u32> = HashSet::new();
        for (id, a) in ir.call_sites.iter().enumerate() {
            super::work::add(1);
            if !seen_arrays.insert(*a) {
                continue;
            }
            let Some(vals) = ir.arrays.get(*a as usize) else {
                continue;
            };
            super::work::add(vals.len());
            if let Some(&k) = by_tokens.get(vals.as_slice()) {
                found.entry(k).or_insert(id as u32);
            }
        }
    }
    let mut sites: HashMap<Vec<Val>, u32> = HashMap::new();
    for (k, vals) in wanted.into_iter().enumerate() {
        if sites.contains_key(&vals) {
            continue;
        }
        let id = match found.get(&k) {
            Some(&id) => id,
            None => {
                let id = u32::try_from(ir.call_sites.len()).map_err(|_| WriteError::Full)?;
                let array = u32::try_from(ir.arrays.len()).map_err(|_| WriteError::TooLarge)?;
                ir.arrays.push(vals.clone());
                ir.call_sites.push(array);
                id
            }
        };
        sites.insert(vals, id);
    }
    // `invoke-custom` names a call site in 16 bits.
    if ir.call_sites.len() > MAX_ID_TABLE + 1 {
        return Err(WriteError::Full);
    }
    Ok((handles, sites))
}

/// What replacing the class did.
#[derive(Default)]
pub(crate) struct Outcome {
    pub changed: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub dropped: Vec<String>,
    /// Each method's id and the code its code item must hold.
    pub expected: Vec<(u32, Option<CodeIr>)>,
}

/// Whether type `ty` is defined by a class def after `ci`.
fn defined_after(ir: &DexIr, ty: u32, ci: usize) -> bool {
    ir.classes
        .iter()
        .position(|c| c.class == ty)
        .is_some_and(|j| j > ci)
}

/// A member's text for the summary: `name(params)ret` or `name:type`.
fn method_text(ir: &DexIr, id: u32) -> String {
    let Some(m) = ir.methods.get(id as usize) else {
        return String::new();
    };
    let mut s = ir.string_text(m.name).unwrap_or_default();
    s.push('(');
    if let Some(p) = ir.protos.get(m.proto as usize) {
        if let Some(list) = p.params.and_then(|l| ir.type_lists.get(l as usize)) {
            for t in list {
                s.push_str(&ir.type_text(*t).unwrap_or_default());
            }
        }
        s.push(')');
        s.push_str(&ir.type_text(p.ret).unwrap_or_default());
    }
    s
}

fn field_text(ir: &DexIr, id: u32) -> String {
    let Some(f) = ir.fields.get(id as usize) else {
        return String::new();
    };
    format!(
        "{}:{}",
        ir.string_text(f.name).unwrap_or_default(),
        ir.type_text(f.ty).unwrap_or_default()
    )
}

/// A field type's zero value, for static values before a set one.
fn default_val(ty: &str) -> Val {
    match ty {
        "Z" => Val::Boolean(false),
        "B" => Val::Byte(0),
        "S" => Val::Short(0),
        "C" => Val::Char(0),
        "I" => Val::Int(0),
        "J" => Val::Long(0),
        "F" => Val::Float(0),
        "D" => Val::Double(0),
        _ => Val::Null,
    }
}

/// Tries as `(start, count, handler)` values, whatever their layout.
fn tries_of(c: &CodeIr) -> Vec<(u32, u16, Option<&crate::smali::HandlerIr>)> {
    c.tries
        .iter()
        .map(|t| (t.start, t.count, c.handlers.get(t.handler)))
        .collect()
}

/// Whether two code items hold the same values (layout aside).
pub(crate) fn same_code(a: &CodeIr, b: &CodeIr) -> bool {
    a.registers == b.registers
        && a.ins == b.ins
        && a.outs == b.outs
        && a.insns == b.insns
        && tries_of(a) == tries_of(b)
}

/// One old debug info, read once per rebuild however many methods share
/// it: its `.line` entries and how many leading parameter slots it uses
/// (the last named one's index plus one).
struct OldDebug {
    lines: Vec<(u32, u32)>,
    named: usize,
}

/// Old debug infos by pool index, each read once ([`OldDebug`]).
#[derive(Default)]
struct DebugMemo(HashMap<u32, OldDebug>);

impl DebugMemo {
    fn get(&mut self, ir: &DexIr, d: u32) -> Option<&OldDebug> {
        let info = ir.debug_infos.get(d as usize)?;
        Some(self.0.entry(d).or_insert_with(|| {
            OldDebug {
                lines: info.lines(),
                named: info
                    .params
                    .iter()
                    .rposition(|&p| p != NONE)
                    .map_or(0, |k| k + 1),
            }
        }))
    }
}

/// Whether the old debug info gives the new method's `.line` entries and
/// parameter names. The work is the new method's size: the old info's
/// lines come from `memo`, and its names past the new ones are known to be
/// unnamed from `named`.
fn same_debug(
    ir: &DexIr,
    memo: &mut DebugMemo,
    old: Option<u32>,
    new: &CodeIr,
    res: &Resolver<'_>,
) -> bool {
    let (lines, named, params) = match old {
        Some(d) => match (memo.get(ir, d), ir.debug_infos.get(d as usize)) {
            (Some(m), Some(info)) => (m.lines.as_slice(), m.named, info.params.as_slice()),
            _ => return false,
        },
        None => (&[][..], 0, &[][..]),
    };
    if lines != new.lines.as_slice() || named > new.params.len() {
        return false;
    }
    new.params.iter().enumerate().all(|(k, new)| {
        let old = params.get(k).copied().filter(|&p| p != NONE);
        let new = new.clone().and_then(|s| res.string(&s));
        old == new
    })
}

/// Debug info from `.line` and `.param` (none when there is neither).
fn build_debug(code: &CodeIr, res: &Resolver<'_>) -> Option<DebugInfoIr> {
    if code.lines.is_empty() && code.params.iter().all(Option::is_none) {
        return None;
    }
    let line_start = code.lines.first().map_or(0, |l| l.1);
    let params = code
        .params
        .iter()
        .map(|p| p.as_ref().and_then(|s| res.string(s)).unwrap_or(NONE))
        .collect();
    let mut ops = Vec::with_capacity(code.lines.len());
    let (mut addr, mut line) = (0u32, line_start);
    for &(a, l) in &code.lines {
        let Some(mut da) = a.checked_sub(addr) else {
            continue;
        };
        let mut dl = l.wrapping_sub(line) as i32;
        if !(-4..=10).contains(&dl) {
            ops.push(DebugOp::AdvanceLine(dl));
            dl = 0;
        }
        // `(dl + 4) + da * 15 + 0x0a` must be at most 0xff.
        let special = |da: u32| -> Option<u8> {
            let base = u32::try_from(dl + 4).ok()?.checked_add(0x0a)?;
            u8::try_from(da.checked_mul(15)?.checked_add(base)?).ok()
        };
        if special(da).is_none() {
            ops.push(DebugOp::AdvancePc(da));
            da = 0;
        }
        ops.push(DebugOp::Special(special(da).unwrap_or(0x0e)));
        addr = a;
        line = l;
    }
    Some(DebugInfoIr {
        line_start,
        params,
        ops,
    })
}

fn push<T>(pool: &mut Vec<T>, v: T) -> Result<u32, WriteError> {
    let i = u32::try_from(pool.len()).map_err(|_| WriteError::TooLarge)?;
    pool.push(v);
    Ok(i)
}

/// The version a method's code needs: `invoke-polymorphic` and
/// `invoke-custom` need 038, `const-method-handle` and
/// `const-method-type` 039.
fn version_for(code: &CodeIr) -> u16 {
    let mut v = 0u16;
    let _ = for_each_insn(&code.insns, |_, op| {
        match op {
            0xfa..=0xfd => v = v.max(38),
            0xfe | 0xff => v = v.max(39),
            _ => {}
        }
        Ok(())
    });
    v
}

/// Replaces class def `ci` with `class`, built with the final ids.
pub(crate) fn build_class(
    ir: &mut DexIr,
    ci: usize,
    class: &ClassAst,
    res: &Resolver<'_>,
    overflow: &[bool],
) -> Result<Outcome, WriteError> {
    let desc = &class.descriptor;
    let check = || WriteError::SelfCheck(desc.clone());
    let old = *ir.classes.get(ci).ok_or(WriteError::Incomplete)?;
    let ty = |d: &str| res.type_(d).ok_or(WriteError::Incomplete);
    let mut out = Outcome::default();
    let mut debug_memo = DebugMemo::default();

    // Class order is never reshuffled: a new superclass or interface
    // defined later in this file is refused.
    let superclass = class.superclass.as_deref().map(ty).transpose()?;
    if superclass != old.superclass && superclass.is_some_and(|s| defined_after(ir, s, ci)) {
        return Err(WriteError::SuperLater);
    }
    let old_ifaces: Vec<u32> = old
        .interfaces
        .and_then(|l| ir.type_lists.get(l as usize))
        .cloned()
        .unwrap_or_default();
    let mut ifaces = Vec::with_capacity(class.interfaces.len());
    for i in &class.interfaces {
        let id = ty(i)?;
        if !old_ifaces.contains(&id) && defined_after(ir, id, ci) {
            return Err(WriteError::SuperLater);
        }
        ifaces.push(id);
    }

    // Fields, each list sorted by id; static values follow their order.
    let mut statics: Vec<(u32, u32, Option<&ValueAst>, &str)> = Vec::new();
    let mut instances: Vec<FieldDefIr> = Vec::new();
    for f in &class.fields {
        let key = FieldKey {
            class: desc.clone(),
            name: f.name.clone(),
            ty: f.ty.clone(),
        };
        let id = res.field(&key.key()).ok_or(WriteError::Incomplete)?;
        if f.access & ACC_STATIC != 0 {
            statics.push((id, f.access, f.value.as_ref(), &f.ty));
        } else {
            instances.push(FieldDefIr {
                field: id,
                access: f.access,
            });
        }
    }
    statics.sort_by_key(|s| s.0);
    instances.sort_by_key(|f| f.field);
    let static_values = match statics.iter().rposition(|s| s.2.is_some()) {
        None => None,
        Some(last) => {
            let n = u32::try_from(last + 1).map_err(|_| check())?;
            let mut vals = vec![Val::Array(n)];
            for (_, _, v, ty) in statics.iter().take(last + 1) {
                match v {
                    Some(v) => res.value_tokens(v, &mut vals).ok_or_else(check)?,
                    None => vals.push(default_val(ty)),
                }
            }
            Some(push(&mut ir.arrays, vals)?)
        }
    };

    // Methods.
    let old_data = old
        .data
        .and_then(|d| ir.class_data.get(d as usize))
        .cloned()
        .unwrap_or_default();
    let old_methods: HashMap<u32, MethodDefIr> = old_data
        .direct_methods
        .iter()
        .chain(&old_data.virtual_methods)
        .map(|m| (m.method, *m))
        .collect();
    let mut direct = Vec::new();
    let mut virtuals = Vec::new();
    let mut new_ids = HashSet::new();
    let mut version = ir.version;
    for m in &class.methods {
        let key = MethodKey {
            class: desc.clone(),
            name: m.name.clone(),
            proto: m.proto.clone(),
        };
        let id = res.method(&key.key()).ok_or(WriteError::Incomplete)?;
        new_ids.insert(id);
        let prev = old_methods.get(&id);
        let code = match m.regs {
            None => None,
            Some(_) => {
                let new = encode_method(m, res).map_err(|_| check())?;
                version = version.max(version_for(&new));
                let reuse = prev.and_then(|p| p.code).filter(|&c| {
                    !overflow.get(c as usize).copied().unwrap_or(true)
                        && ir
                            .codes
                            .get(c as usize)
                            .is_some_and(|old| same_code(&old.code, &new))
                });
                Some(match reuse {
                    Some(c) => {
                        let old_debug = ir.codes.get(c as usize).and_then(|o| o.debug);
                        if same_debug(ir, &mut debug_memo, old_debug, &new, res) {
                            c
                        } else {
                            let debug = match build_debug(&new, res) {
                                Some(d) => Some(push(&mut ir.debug_infos, d)?),
                                None => None,
                            };
                            let code = ir.codes.get(c as usize).ok_or_else(check)?.code.clone();
                            push(&mut ir.codes, CodeItemIr { code, debug })?
                        }
                    }
                    None => {
                        let debug = match build_debug(&new, res) {
                            Some(d) => Some(push(&mut ir.debug_infos, d)?),
                            None => None,
                        };
                        let code = CodeIr {
                            lines: Vec::new(),
                            params: Vec::new(),
                            ..new
                        };
                        push(&mut ir.codes, CodeItemIr { code, debug })?
                    }
                })
            }
        };
        match prev {
            None => out.added.push(m.key()),
            Some(p) if p.code != code || p.access != m.access => out.changed.push(m.key()),
            Some(_) => {}
        }
        let expected = code
            .and_then(|c| ir.codes.get(c as usize))
            .map(|c| c.code.clone());
        out.expected.push((id, expected));
        let def = MethodDefIr {
            method: id,
            access: m.access,
            code,
        };
        if m.access & (ACC_STATIC | ACC_PRIVATE | ACC_CONSTRUCTOR) != 0 {
            direct.push(def);
        } else {
            virtuals.push(def);
        }
    }
    direct.sort_by_key(|m| m.method);
    virtuals.sort_by_key(|m| m.method);
    let mut removed: Vec<u32> = old_methods
        .keys()
        .copied()
        .filter(|id| !new_ids.contains(id))
        .collect();
    removed.sort_unstable();
    out.removed = removed.iter().map(|&id| method_text(ir, id)).collect();
    if !ir.call_sites.is_empty() || !ir.method_handles.is_empty() {
        version = version.max(38);
    }
    ir.version = version;

    // Annotations: the class's own, and those of members still present.
    let field_ids: HashSet<u32> = statics
        .iter()
        .map(|s| s.0)
        .chain(instances.iter().map(|f| f.field))
        .collect();
    let annotations = match old.annotations.and_then(|d| ir.directories.get(d as usize)) {
        None => None,
        Some(dir) => {
            let mut kept = DirectoryIr {
                class: dir.class,
                ..DirectoryIr::default()
            };
            for &(f, set) in &dir.fields {
                if field_ids.contains(&f) {
                    kept.fields.push((f, set));
                } else {
                    out.dropped.push(format!("field {}", field_text(ir, f)));
                }
            }
            for &(m, set) in &dir.methods {
                if new_ids.contains(&m) {
                    kept.methods.push((m, set));
                } else {
                    out.dropped.push(format!("method {}", method_text(ir, m)));
                }
            }
            for &(m, list) in &dir.params {
                if new_ids.contains(&m) {
                    kept.params.push((m, list));
                } else {
                    out.dropped
                        .push(format!("parameters of method {}", method_text(ir, m)));
                }
            }
            let empty = kept.class.is_none()
                && kept.fields.is_empty()
                && kept.methods.is_empty()
                && kept.params.is_empty();
            if empty {
                None
            } else {
                Some(push(&mut ir.directories, kept)?)
            }
        }
    };

    let data = ClassDataIr {
        static_fields: statics
            .iter()
            .map(|s| FieldDefIr {
                field: s.0,
                access: s.1,
            })
            .collect(),
        instance_fields: instances,
        direct_methods: direct,
        virtual_methods: virtuals,
    };
    let empty = data.static_fields.is_empty()
        && data.instance_fields.is_empty()
        && data.direct_methods.is_empty()
        && data.virtual_methods.is_empty();
    let data = if empty {
        None
    } else {
        Some(push(&mut ir.class_data, data)?)
    };
    let interfaces = if ifaces.is_empty() {
        None
    } else {
        Some(push(&mut ir.type_lists, ifaces)?)
    };
    let source_file = match &class.source {
        Some(s) => Some(res.string(s).ok_or(WriteError::Incomplete)?),
        None => None,
    };
    let def = ClassDefIr {
        class: old.class,
        access: class.access,
        superclass,
        interfaces,
        source_file,
        annotations,
        data,
        static_values,
    };
    *ir.classes.get_mut(ci).ok_or(WriteError::Incomplete)? = def;
    Ok(out)
}
