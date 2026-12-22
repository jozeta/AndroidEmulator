//! The DEX writer (M7 F19, D19.4): one DEX file is read fully into an
//! owned IR ([`read_ir`]), one class is replaced by the assembler's
//! [`ClassAst`], new strings, types, protos, fields, methods, method
//! handles and call sites are merged, every id table is sorted as the
//! format requires, every index is remapped, all sections are laid out in
//! map order, and the Adler-32 checksum and SHA-1 signature are
//! recomputed ([`rebuild_with_class`]).
//!
//! - **Refused:** `041` containers, hidden-API data, an input over
//!   `MAX_DEX_BYTES`, an output over [`MAX_OUT_DEX`], any part the model
//!   reads as incomplete, tables past their 16-bit indexes, an unchanged
//!   `const-string` its string would move out of reach of, and a new
//!   superclass or interface defined later in the file (class order is
//!   never reshuffled).
//! - **Self-check:** the output is read back with our own `parse_dex`,
//!   and every method of the changed class must hold the code it was
//!   given and decode without notes; otherwise the build fails naming the
//!   class, and no bytes are returned.
//! - **Hostile input:** the DEX and the class text are untrusted. Reads
//!   are bounds-checked and counted before allocating, nested values use
//!   explicit stacks, and nothing indexes unchecked or panics.

mod encode;
mod intern;
mod ir;
mod layout;

/// Steps of work, counted in tests so a test bounds what a crafted input
/// costs without timing it; a no-op outside tests.
pub(crate) mod work {
    #[cfg(test)]
    use std::cell::Cell;

    #[cfg(test)]
    thread_local! {
        static STEPS: Cell<u64> = const { Cell::new(0) };
        static LIMIT: Cell<u64> = const { Cell::new(u64::MAX) };
    }

    /// Counts `n` steps; in tests, panics past the limit `start` set.
    #[inline]
    pub(crate) fn add(n: usize) {
        #[cfg(test)]
        {
            let v = STEPS.get().saturating_add(n as u64);
            STEPS.set(v);
            assert!(v <= LIMIT.get(), "work limit passed: {v}");
        }
        #[cfg(not(test))]
        let _ = n;
    }

    /// Starts counting from zero with `limit` steps allowed.
    #[cfg(test)]
    pub(crate) fn start(limit: u64) {
        STEPS.set(0);
        LIMIT.set(limit);
    }

    /// The steps counted since `start`.
    #[cfg(test)]
    pub(crate) fn steps() -> u64 {
        STEPS.get()
    }
}

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::dex::{EncodedMethod, decode_method, parse_dex};
use crate::smali::{ClassAst, CodeIr};

pub use ir::{
    AnnotationIr, ClassDataIr, ClassDefIr, CodeItemIr, DebugInfoIr, DebugOp, DexIr, DirectoryIr,
    FieldDefIr, FieldIdIr, MAX_IR_ITEMS, MethodDefIr, MethodHandleIr, MethodIdIr, ProtoIr, Val,
    read_ir,
};

/// Largest DEX file written.
pub const MAX_OUT_DEX: u64 = 512 << 20;

/// Why a DEX couldn't be rebuilt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriteError {
    #[error("Editing a DEX container isn't supported yet")]
    Container,
    #[error("This DEX has hidden-API data, which editing doesn't support yet")]
    HiddenApi,
    #[error("This DEX is full")]
    Full,
    #[error("This DEX has too many strings to add more")]
    StringsFull,
    #[error("The new superclass must be defined before this class")]
    SuperLater,
    #[error("Part of this DEX couldn't be read")]
    Incomplete,
    #[error("Too large to edit")]
    TooLarge,
    /// The class the text defines isn't in this DEX.
    #[error("This class isn't in this DEX")]
    NoClass,
    /// The output didn't read back as built; names the class.
    #[error("The rebuilt DEX didn't pass its check for {0}")]
    SelfCheck(String),
}

/// What a rebuild changed, for the diff view.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ReplaceSummary {
    /// Methods (`name(params)ret`) whose code, debug lines or flags changed.
    pub changed: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Entries each id table gained: strings, types, protos, fields,
    /// methods.
    pub ids_added: [u32; 5],
    /// Annotations of removed members, which were dropped.
    pub dropped_annotations: Vec<String>,
    pub size_before: u64,
    pub size_after: u64,
}

impl fmt::Debug for ReplaceSummary {
    // Counts only: the names are the app's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplaceSummary")
            .field("changed", &self.changed.len())
            .field("added", &self.added.len())
            .field("removed", &self.removed.len())
            .field("ids_added", &self.ids_added)
            .field("dropped_annotations", &self.dropped_annotations.len())
            .field("size_before", &self.size_before)
            .field("size_after", &self.size_after)
            .finish()
    }
}

/// Rebuilds `dex` with its class `class.descriptor` replaced by `class`.
/// Returns the new file and what changed; nothing on any refusal or a
/// failed self-check.
pub fn rebuild_with_class(
    dex: &[u8],
    class: ClassAst,
) -> Result<(Vec<u8>, ReplaceSummary), WriteError> {
    rebuild(dex, &class, |_| {})
}

/// [`rebuild_with_class`], with `tamper` run on the bytes before the
/// self-check (tests use it to make the check fail).
fn rebuild(
    dex: &[u8],
    class: &ClassAst,
    tamper: impl FnOnce(&mut Vec<u8>),
) -> Result<(Vec<u8>, ReplaceSummary), WriteError> {
    let mut ir = read_ir(dex)?;
    let wanted: Vec<u16> = class.descriptor.encode_utf16().collect();
    let ci = ir
        .classes
        .iter()
        .position(|c| {
            ir.types
                .get(c.class as usize)
                .and_then(|&s| ir.strings.get(s as usize))
                == Some(&wanted)
        })
        .ok_or(WriteError::NoClass)?;
    let needs = intern::collect(class);
    let ids = intern::intern(&mut ir, &needs)?;
    let overflow = encode::remap(&mut ir, &ids)?;
    let (handles, sites) = encode::link_handles_and_sites(&mut ir, &needs, &ids)?;
    let res = intern::Resolver {
        ids: &ids,
        handles: &handles,
        sites: &sites,
    };
    let outcome = encode::build_class(&mut ir, ci, class, &res, &overflow)?;
    let mut out = layout::write_dex(&ir, &overflow)?;
    tamper(&mut out);
    self_check(&out, &class.descriptor, &outcome.expected)?;
    let summary = ReplaceSummary {
        changed: outcome.changed,
        added: outcome.added,
        removed: outcome.removed,
        ids_added: ids.ids_added,
        dropped_annotations: outcome.dropped,
        size_before: dex.len() as u64,
        size_after: out.len() as u64,
    };
    Ok((out, summary))
}

/// Writes an IR as it is (tables sorted, indexes remapped), with the
/// same read-back check of the whole file.
#[cfg(test)]
pub(crate) fn write_ir(ir: &DexIr) -> Result<Vec<u8>, WriteError> {
    let mut ir = ir.clone();
    let needs = intern::Needs::default();
    let ids = intern::intern(&mut ir, &needs)?;
    let overflow = encode::remap(&mut ir, &ids)?;
    let out = layout::write_dex(&ir, &overflow)?;
    let all = parse_dex(Arc::from(out.as_slice())).map_err(|_| WriteError::Incomplete)?;
    if !all.iter().all(|d| d.complete()) {
        return Err(WriteError::Incomplete);
    }
    Ok(out)
}

/// Reads the output back with our own model: it must be one complete
/// file, and the class's methods must be the ones given, each holding the
/// code it was given and decoding without notes.
fn self_check(
    out: &[u8],
    desc: &str,
    expected: &[(u32, Option<CodeIr>)],
) -> Result<(), WriteError> {
    let fail = || WriteError::SelfCheck(desc.to_string());
    let all = parse_dex(Arc::from(out)).map_err(|_| fail())?;
    let [dex] = all.as_slice() else {
        return Err(fail());
    };
    if !dex.complete() {
        return Err(fail());
    }
    let def = dex
        .class_defs()
        .into_iter()
        .find(|d| dex.type_descriptor(d.class).as_deref() == Some(desc))
        .ok_or_else(fail)?;
    if !def.complete {
        return Err(fail());
    }
    let methods: HashMap<u32, EncodedMethod> = def
        .data
        .iter()
        .flat_map(|d| d.direct_methods.iter().chain(&d.virtual_methods))
        .map(|m| (m.method, *m))
        .collect();
    if methods.len() != expected.len() {
        return Err(fail());
    }
    for (id, want) in expected {
        let m = methods.get(id).ok_or_else(fail)?;
        match (m.code_off, want) {
            (0, None) => {}
            (off, Some(want)) if off != 0 => {
                let item = dex.code_item(off).map_err(|_| fail())?;
                let units: Vec<u16> = dex
                    .bytes()
                    .get(item.insns.clone())
                    .unwrap_or_default()
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                let tries: Vec<_> = item
                    .tries
                    .iter()
                    .map(|t| {
                        let h = item.handlers.get(t.handler);
                        (
                            t.start_addr,
                            t.insn_count,
                            h.map(|h| (&h.catches, h.catch_all)),
                        )
                    })
                    .collect();
                let want_tries: Vec<_> = want
                    .tries
                    .iter()
                    .map(|t| {
                        let h = want.handlers.get(t.handler);
                        (t.start, t.count, h.map(|h| (&h.catches, h.catch_all)))
                    })
                    .collect();
                let same = item.registers == want.registers
                    && item.ins == want.ins
                    && item.outs == want.outs
                    && units == want.insns
                    && tries == want_tries;
                if !same {
                    return Err(fail());
                }
                let decoded = decode_method(dex, &item, usize::MAX);
                if !decoded.notes.is_empty() {
                    return Err(fail());
                }
            }
            _ => return Err(fail()),
        }
    }
    let ir = read_ir(out).map_err(|_| fail())?;
    let map = ir::read_map(out).map_err(|_| fail())?;
    if !tables_in_order(&ir, &map) {
        return Err(fail());
    }
    Ok(())
}

/// The format's own rules on the whole file, which the model doesn't
/// check: each id table sorted and unique, each shorty its proto's, each
/// class's interfaces unique, and the map list in offset order with each
/// type once. All linear in the file (plus the sorts' log).
fn tables_in_order(ir: &DexIr, map: &[(u16, u32, u32)]) -> bool {
    fn rising<T: Ord>(v: impl IntoIterator<Item = T>) -> bool {
        let mut prev: Option<T> = None;
        for x in v {
            if prev.as_ref().is_some_and(|p| *p >= x) {
                return false;
            }
            prev = Some(x);
        }
        true
    }
    let list = |l: Option<u32>| {
        l.and_then(|l| ir.type_lists.get(l as usize))
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    // A type's shorty letter: its descriptor's first unit, `L` for arrays.
    let letter = |t: u32| {
        let first = ir
            .types
            .get(t as usize)
            .and_then(|&s| ir.strings.get(s as usize))
            .and_then(|u| u.first().copied());
        match first {
            Some(0x5b) => Some(u16::from(b'L')),
            other => other,
        }
    };
    let shorty_ok = |p: &ProtoIr| {
        let want: Option<Vec<u16>> = std::iter::once(p.ret)
            .chain(list(p.params).iter().copied())
            .map(letter)
            .collect();
        want.as_deref() == ir.strings.get(p.shorty as usize).map(Vec::as_slice)
    };
    // Interface lists are shared parts: each distinct one is checked once,
    // however many classes name it.
    let mut checked = vec![false; ir.type_lists.len()];
    let interfaces_ok = ir.classes.iter().all(|c| {
        let Some(slot) = c.interfaces.and_then(|l| checked.get_mut(l as usize)) else {
            return true;
        };
        if std::mem::replace(slot, true) {
            return true;
        }
        let l = list(c.interfaces);
        work::add(l.len());
        let mut seen = std::collections::HashSet::with_capacity(l.len());
        l.iter().all(|t| seen.insert(*t))
    });
    // Per proto, the walks below are at most `MAX_PROTO_PARAMS` long, so
    // a shared parameter list costs at most 255 steps a proto.
    let mut types_seen = std::collections::HashSet::new();
    interfaces_ok
        && rising(&ir.strings)
        && rising(&ir.types)
        && rising(ir.protos.iter().map(|p| {
            let l = list(p.params);
            work::add(l.len());
            (p.ret, l)
        }))
        && ir.protos.iter().all(shorty_ok)
        && rising(ir.fields.iter().map(|f| (f.class, f.name, f.ty)))
        && rising(ir.methods.iter().map(|m| (m.class, m.name, m.proto)))
        && rising(map.iter().map(|e| e.2))
        && map.iter().all(|e| types_seen.insert(e.0))
}

#[cfg(test)]
mod tests;
