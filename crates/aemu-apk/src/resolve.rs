//! Reference resolution for manifest attributes, as AOSP does it when
//! `Resources.obtainAttributes` fills a `TypedArray`
//! (`AttributeResolution.cpp` `RetrieveAttributes` and
//! `AssetManager2::ResolveReference`, android-16.0.0_r1):
//! - `@null` (a reference to 0) becomes `TYPE_NULL`: no value at all.
//! - A reference is followed while the value is a reference, at most 20
//!   times (`kMaxIterations`), stopping at a reference to 0 (then null) or
//!   to itself. When the chain breaks (a missing entry, the hops run out),
//!   the value stays the last reference.
//! - The device picks one configuration per entry. Without the device's
//!   configuration, `resolve` reads the default one (as `string_value`
//!   does), and `candidates` gives every value any configuration can give,
//!   so a flag that differs by configuration can be shown at its most
//!   exposed.
//!
//! Caps never hide an outcome: when an entry has more distinct values than
//! `MAX_ENTRY_VALUES`, a graph has more outcomes than `MAX_FINALS`, or the
//! id budget is spent, `candidates` adds `Unknown` (both readings) and sets
//! `capped`, so callers show the more exposed value and say why.
//!
//! Every entry is read once (`ResourceTable::entry_info`, one pass over its
//! type's configurations) and memoized; at most `MAX_IDS` distinct ids are
//! read per manifest, so a crafted `resources.arsc` with tens of thousands
//! of configurations per type costs at most `MAX_IDS` passes. Ids beyond
//! that, and references when there is no table, are `Unknown`.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::arsc::{EntryInfo, MAX_REF_HOPS};
use crate::{AttrValue, ResourceTable};

/// Most distinct resource ids read per manifest.
pub(crate) const MAX_IDS: usize = 1_024;
/// Most distinct final values `candidates` returns.
const MAX_FINALS: usize = 16;

const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;

/// Where an attribute value ends up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Final {
    /// `TYPE_NULL` (`@null`, or a null resource): no value.
    Null,
    /// A value that is not a reference.
    Value(AttrValue),
    /// A reference the device can't follow (missing entry, a cycle, or the
    /// hops ran out); the value stays this reference.
    Unresolved(u32),
    /// Unknowable here: no resource table, or the id budget is spent.
    Unknown(u32),
}

/// `candidates`' outcomes for one id, and whether a cap left some out.
type Finals = (Vec<Final>, bool);

pub(crate) struct Resolver<'a> {
    table: Option<&'a ResourceTable>,
    memo: RefCell<HashMap<u32, Rc<EntryInfo>>>,
    /// `candidates` per starting id (only ids already in `memo`, so bounded
    /// by `MAX_IDS`): many attributes naming one crafted resource walk its
    /// graph once.
    finals: RefCell<HashMap<u32, Rc<Finals>>>,
    /// Set once an id couldn't be read because the budget was spent.
    pub(crate) over_budget: Cell<bool>,
    /// Set when a cap or the budget left an outcome unknown since the last
    /// `take_capped`.
    capped: Cell<bool>,
}

impl<'a> Resolver<'a> {
    pub(crate) fn new(table: Option<&'a ResourceTable>) -> Resolver<'a> {
        Resolver {
            table,
            memo: RefCell::new(HashMap::new()),
            finals: RefCell::new(HashMap::new()),
            over_budget: Cell::new(false),
            capped: Cell::new(false),
        }
    }

    /// Whether a cap or the id budget made an outcome unknown since the
    /// last call (with a table; no table is plainly unknown).
    pub(crate) fn take_capped(&self) -> bool {
        self.capped.replace(false)
    }

    fn entry(&self, id: u32) -> Option<Rc<EntryInfo>> {
        let table = self.table?;
        if let Some(e) = self.memo.borrow().get(&id) {
            return Some(Rc::clone(e));
        }
        if self.memo.borrow().len() >= MAX_IDS {
            self.over_budget.set(true);
            self.capped.set(true);
            return None;
        }
        let e = Rc::new(table.entry_info(id));
        self.memo.borrow_mut().insert(id, Rc::clone(&e));
        Some(e)
    }

    fn typed(&self, v: (u8, u32)) -> AttrValue {
        match self.table {
            Some(t) => t.typed(v),
            None => AttrValue::Other {
                kind: v.0,
                data: v.1,
            },
        }
    }

    /// `v` as the default configuration resolves it.
    pub(crate) fn resolve(&self, v: &AttrValue) -> Final {
        let mut id = match v {
            AttrValue::Ref(0) => return Final::Null,
            AttrValue::Ref(id) => *id,
            AttrValue::Other {
                kind: TYPE_NULL, ..
            } => return Final::Null,
            v => return Final::Value(v.clone()),
        };
        for _ in 0..=MAX_REF_HOPS {
            let Some(e) = self.entry(id) else {
                return Final::Unknown(id);
            };
            let Some((kind, data)) = e.default else {
                return Final::Unresolved(id);
            };
            match kind {
                TYPE_REFERENCE if data == 0 => return Final::Null,
                TYPE_REFERENCE if data == id => return Final::Unresolved(id),
                TYPE_REFERENCE => id = data,
                TYPE_NULL => return Final::Null,
                _ => return Final::Value(self.typed((kind, data))),
            }
        }
        Final::Unresolved(id)
    }

    /// `TypedArray`'s changing configurations for `v` are non-zero: an entry
    /// on its chain (through the default configuration) has configuration
    /// bits in its type-spec flags (`AssetManager2::FindEntry` ORs them in
    /// while `ResolveReference` follows the chain). Then
    /// `getNonConfigurationString` gives null. How many configurations
    /// define the entry doesn't matter.
    pub(crate) fn varies(&self, v: &AttrValue) -> bool {
        let AttrValue::Ref(start) = v else {
            return false;
        };
        let mut id = *start;
        for _ in 0..=MAX_REF_HOPS {
            let Some(e) = self.entry(id) else {
                return false;
            };
            if e.spec_config != 0 {
                return true;
            }
            match e.default {
                Some((TYPE_REFERENCE, next)) if next != 0 && next != id => id = next,
                _ => return false,
            }
        }
        false
    }

    /// Every final value `v` can have on some device configuration (the
    /// default configuration's first), at most `MAX_FINALS`. Walks the
    /// reference graph breadth-first with a visited set, `MAX_REF_HOPS`
    /// levels deep.
    pub(crate) fn candidates(&self, v: &AttrValue) -> Vec<Final> {
        let first = self.resolve(v);
        let mut out = vec![first.clone()];
        let AttrValue::Ref(start) = v else {
            return out;
        };
        if matches!(first, Final::Unknown(_)) || *start == 0 {
            return out;
        }
        if let Some(known) = self.finals.borrow().get(start) {
            if known.1 {
                self.capped.set(true);
            }
            return known.0.clone();
        }
        let mut capped = false;
        let full = Cell::new(false);
        let push = |f: Final, out: &mut Vec<Final>| {
            if out.contains(&f) {
                return;
            }
            if out.len() < MAX_FINALS {
                out.push(f);
            } else {
                full.set(true);
            }
        };
        let mut seen = HashSet::from([*start]);
        let mut level = vec![*start];
        for depth in 0..=MAX_REF_HOPS {
            let mut next = Vec::new();
            for id in level {
                let Some(e) = self.entry(id) else {
                    // The id budget is spent (there is a table here).
                    push(Final::Unknown(id), &mut out);
                    capped = true;
                    continue;
                };
                if e.truncated {
                    push(Final::Unknown(id), &mut out);
                    capped = true;
                }
                for &(kind, data) in &e.all {
                    match kind {
                        TYPE_REFERENCE if data == 0 => push(Final::Null, &mut out),
                        TYPE_REFERENCE if depth == MAX_REF_HOPS || data == id => {
                            push(Final::Unresolved(data), &mut out);
                        }
                        TYPE_REFERENCE => {
                            if seen.insert(data) {
                                next.push(data);
                            }
                        }
                        TYPE_NULL => push(Final::Null, &mut out),
                        _ => push(Final::Value(self.typed((kind, data))), &mut out),
                    }
                }
            }
            if next.is_empty() || full.get() {
                break;
            }
            level = next;
        }
        capped |= full.get();
        if capped {
            // Outcomes were left out: both readings stay possible.
            self.capped.set(true);
            if !out.iter().any(|f| matches!(f, Final::Unknown(_))) {
                out.pop();
                out.push(Final::Unknown(*start));
            }
        }
        self.finals
            .borrow_mut()
            .insert(*start, Rc::new((out.clone(), capped)));
        out
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::arsc::tests::{config_table, config_table_flags, typed_table};
    use crate::parse_arsc;

    const REF: u8 = 0x01;
    const BOOL: u8 = 0x12;

    #[test]
    fn follows_twenty_references_and_null() {
        // 0: true; k (1..=21): a reference to k - 1; 22: @null; 23: a
        // reference to @null; 24: itself; 25: a missing entry.
        let mut entries = vec![(BOOL, u32::MAX)];
        for k in 1..=21u32 {
            entries.push((REF, 0x7f01_0000 | (k - 1)));
        }
        entries.push((REF, 0));
        entries.push((REF, 0x7f01_0016));
        entries.push((REF, 0x7f01_0018));
        entries.push((REF, 0x7f01_0063));
        let t = parse_arsc(&typed_table(0x01, &[], &entries)).unwrap();
        let r = Resolver::new(Some(&t));
        let at = |e: u32| r.resolve(&AttrValue::Ref(0x7f01_0000 | e));
        assert_eq!(at(20), Final::Value(AttrValue::Bool(true)));
        assert!(matches!(at(21), Final::Unresolved(_)));
        assert_eq!(at(22), Final::Null);
        assert_eq!(at(23), Final::Null);
        assert_eq!(r.resolve(&AttrValue::Ref(0)), Final::Null);
        assert!(matches!(at(24), Final::Unresolved(_)));
        assert_eq!(at(25), Final::Unresolved(0x7f01_0063));
        assert_eq!(
            Resolver::new(None).resolve(&AttrValue::Ref(0x7f01_0000)),
            Final::Unknown(0x7f01_0000)
        );
        assert_eq!(
            r.resolve(&AttrValue::Int(3)),
            Final::Value(AttrValue::Int(3))
        );
    }

    #[test]
    fn candidates_cover_every_configuration() {
        // Entry 0: false by default, true in values-v23 (sdk 23 config).
        let t = parse_arsc(&config_table(
            0x02,
            &[
                (0, vec![Some((BOOL, 0))]),
                (23, vec![Some((BOOL, u32::MAX))]),
            ],
        ))
        .unwrap();
        let r = Resolver::new(Some(&t));
        let v = AttrValue::Ref(0x7f02_0000);
        assert_eq!(r.resolve(&v), Final::Value(AttrValue::Bool(false)));
        let c = r.candidates(&v);
        assert!(c.contains(&Final::Value(AttrValue::Bool(true))));
        assert!(c.contains(&Final::Value(AttrValue::Bool(false))));
        // Changing configurations come from the type-spec flags, not from
        // how many configurations define the entry.
        assert!(!r.varies(&v));
        let configs = [(0, vec![Some((BOOL, 0))]), (23, vec![Some((BOOL, 0))])];
        for (flags, varies) in [(0x0400, true), (0x4000_0000, false), (0, false)] {
            let t = parse_arsc(&config_table_flags(0x02, &[], &configs, flags)).unwrap();
            assert_eq!(Resolver::new(Some(&t)).varies(&v), varies, "{flags:#x}");
        }
    }

    #[test]
    fn id_budget_bounds_the_work() {
        let entries: Vec<(u8, u32)> = (0..2_000).map(|_| (BOOL, u32::MAX)).collect();
        let t = parse_arsc(&typed_table(0x01, &[], &entries)).unwrap();
        let r = Resolver::new(Some(&t));
        for e in 0..MAX_IDS as u32 {
            assert_eq!(
                r.resolve(&AttrValue::Ref(0x7f01_0000 | e)),
                Final::Value(AttrValue::Bool(true))
            );
        }
        assert!(!r.over_budget.get());
        assert!(matches!(
            r.resolve(&AttrValue::Ref(0x7f01_0000 | 1_500)),
            Final::Unknown(_)
        ));
        assert!(r.over_budget.get());
        // Memoized ids still resolve.
        assert_eq!(
            r.resolve(&AttrValue::Ref(0x7f01_0000)),
            Final::Value(AttrValue::Bool(true))
        );
    }
}
