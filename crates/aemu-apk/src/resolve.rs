//! Reference resolution for manifest attributes, as AOSP does it when
//! `Resources.obtainAttributes` fills a `TypedArray`
//! (`AttributeResolution.cpp` `RetrieveAttributes` and
//! `AssetManager2::ResolveReference`, android-16.0.0_r1):
//! - `@null` (a reference to 0) becomes `TYPE_NULL`: no value at all
//!   (AttributeResolution.cpp:394-399).
//! - A reference is followed while the value is a reference, with at most
//!   21 lookups (`kMaxIterations` 20, AssetManager2.cpp:1223-1252),
//!   stopping at a reference to 0 (then null) or to itself. When the chain
//!   breaks (an entry the device doesn't find, a map entry, the lookups run
//!   out), the value stays the last reference.
//! - The device picks one configuration per entry, at every lookup.
//!
//! **Complete by construction.** The device's configuration isn't known
//! here, so `outcomes` gives the union, over every configuration at every
//! lookup, of where the value can end up: a value, `Null` (unset: the
//! consumer applies the device's default), or a reference the device can't
//! follow. An entry that no default configuration defines also leads to
//! "not found". Every outcome any device can have is in the set unless
//! `complete` is false, and `complete` is false for every reason a value
//! can't be known: no table, a framework or other foreign package, a
//! package id that several package chunks share, a
//! dynamic reference, `MAX_ENTRY_VALUES`, `MAX_FINALS`, the id budget
//! `MAX_IDS`, or the work budgets `MAX_READ_WORK` and `MAX_TOTAL_WORK`.
//! Nothing is dropped silently. Consumers pick the exposed outcome, and the
//! exposed reading when the set is incomplete.
//!
//! `changing` over-approximates `STYLE_CHANGING_CONFIGURATIONS != 0`: AOSP
//! ORs the type-spec flags of the last two lookups of the chain the device
//! follows (`ResolveReference` keeps `result->flags | combined_flags`;
//! `FindEntryInternal` ORs in `GetFlagsForEntryIndex`, AssetManager2.cpp:944);
//! here any entry with configuration flags on any chain counts.
//!
//! The walk is memoized per (id, lookup index): an entry's outcomes depend
//! only on it and how many lookups are left, so a manifest has at most
//! `MAX_IDS * 21` states, each computed once. Every entry is read once
//! (`ResourceTable::entry_info`, one pass over its type's configurations).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::arsc::{EntryInfo, MAX_REF_HOPS};
use crate::{AttrValue, ResourceTable};

/// Most distinct resource ids read per manifest.
pub(crate) const MAX_IDS: usize = 1_024;
/// Most distinct outcomes one read (or one memoized state) keeps.
pub(crate) const MAX_FINALS: usize = 64;
/// Work (values read and outcomes merged) one `outcomes` call may spend.
const MAX_READ_WORK: usize = 20_000;
/// Work the whole manifest may spend.
const MAX_TOTAL_WORK: usize = 1_000_000;
/// Most bytes of resolved string values handed out over one manifest
/// (memo hits included) and copied out of `resources.arsc` while filling
/// states. A reference costs the XML four bytes however long its string
/// is, so without this the copies (names, permissions, `<data>` values)
/// and the comparisons over them could grow without bound.
pub(crate) const MAX_RESOLVED_TEXT: usize = 16 << 20;

const TYPE_NULL: u8 = 0x00;
const TYPE_REFERENCE: u8 = 0x01;
/// Converted by `DynamicRefTable::lookupResourceValue`
/// (ResourceTypes.cpp:7303-7331) with the package's runtime id table,
/// which isn't known here.
const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;

/// Where an attribute value ends up on some device.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Final {
    /// `TYPE_NULL` (`@null`, or a null resource): no value, unset.
    Null,
    /// A value that is not a reference (never a string read from the
    /// table: that is `Text`).
    Value(AttrValue),
    /// A string from the table, shared: the states that merge it hold the
    /// same text, so a copy is a count bump; only `Reader::read` copies it
    /// out, after `outcomes` charged it.
    Text(Rc<str>),
    /// A reference the device can't follow (an entry it doesn't find, a
    /// map entry, a cycle, or the lookups ran out); the value stays this
    /// reference.
    Unresolved(u32),
}

/// Every outcome of one attribute value over all device configurations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcomes {
    /// The default configuration's outcome first (when it can be read),
    /// then the others, each once.
    pub finals: Vec<Final>,
    /// `finals` holds every outcome a device can have.
    pub complete: bool,
    /// Some entry on some chain has configuration bits in its type-spec
    /// flags: `getNonConfigurationString` may give null.
    pub changing: bool,
}

impl Outcomes {
    fn sure(f: Final) -> Outcomes {
        Outcomes {
            finals: vec![f],
            complete: true,
            changing: false,
        }
    }

    fn unknown() -> Outcomes {
        Outcomes {
            finals: Vec::new(),
            complete: false,
            changing: false,
        }
    }
}

/// The outcomes of looking one entry up as one lookup of the chain.
#[derive(Debug, Default)]
struct State {
    finals: Vec<Final>,
    /// `finals` as a set, so a push doesn't compare with every final.
    seen: HashSet<Final>,
    complete: bool,
    changing: bool,
    /// A cap or a budget (not plain unknowability) made it incomplete.
    capped: bool,
}

impl State {
    fn push(&mut self, f: Final) {
        if self.seen.contains(&f) {
            return;
        }
        if self.finals.len() < MAX_FINALS {
            self.seen.insert(f.clone());
            self.finals.push(f);
        } else {
            self.cut();
        }
    }

    fn cut(&mut self) {
        self.complete = false;
        self.capped = true;
    }
}

pub(crate) struct Resolver<'a> {
    table: Option<&'a ResourceTable>,
    memo: RefCell<HashMap<u32, Rc<EntryInfo>>>,
    /// Outcomes per (id, lookup index), at most `MAX_IDS * 21`.
    states: RefCell<HashMap<(u32, usize), Rc<State>>>,
    /// Work spent so far, against `MAX_TOTAL_WORK`.
    work: Cell<usize>,
    /// Bytes of string text handed out or copied (`MAX_RESOLVED_TEXT`).
    text: Cell<usize>,
    /// Set once a value couldn't be read because a budget was spent.
    pub(crate) over_budget: Cell<bool>,
    /// The manifest-wide work or text budget is spent: every later
    /// reference reads as unknown, without being resolved.
    pub(crate) spent: Cell<bool>,
    /// Set when a cap or a budget left an outcome out since the last
    /// `take_capped`.
    capped: Cell<bool>,
}

impl<'a> Resolver<'a> {
    pub(crate) fn new(table: Option<&'a ResourceTable>) -> Resolver<'a> {
        Resolver {
            table,
            memo: RefCell::new(HashMap::new()),
            states: RefCell::new(HashMap::new()),
            work: Cell::new(0),
            text: Cell::new(0),
            over_budget: Cell::new(false),
            spent: Cell::new(false),
            capped: Cell::new(false),
        }
    }

    /// Whether a cap or a budget left an outcome out since the last call
    /// (with a table; no table is plainly unknown).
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

    /// Spends `n` work units; false (and remembered) past a budget.
    fn charge(&self, n: usize, limit: usize) -> bool {
        let w = self.work.get().saturating_add(n);
        self.work.set(w);
        if w > limit || w > MAX_TOTAL_WORK {
            self.over_budget.set(true);
            if w > MAX_TOTAL_WORK {
                self.spent.set(true);
            }
            return false;
        }
        true
    }

    /// Charges `n` bytes of string text; false (and spent) past
    /// `MAX_RESOLVED_TEXT`.
    fn charge_text(&self, n: usize) -> bool {
        let t = self.text.get().saturating_add(n);
        self.text.set(t);
        if t > MAX_RESOLVED_TEXT {
            self.over_budget.set(true);
            self.spent.set(true);
            return false;
        }
        true
    }

    /// String bytes in a final.
    fn text_of(f: &Final) -> usize {
        match f {
            Final::Value(AttrValue::Str(s)) => s.len(),
            Final::Text(s) => s.len(),
            _ => 0,
        }
    }

    /// A typed table value as a final; strings become shared `Text`.
    fn final_of(v: AttrValue) -> Final {
        match v {
            AttrValue::Str(s) => Final::Text(Rc::from(s)),
            v => Final::Value(v),
        }
    }

    /// Every outcome `v` (an attribute value from the XML) can have on some
    /// device. Manifest code resolves values only through this.
    pub(crate) fn outcomes(&self, v: &AttrValue) -> Outcomes {
        let start = match v {
            AttrValue::Ref(0) => return Outcomes::sure(Final::Null),
            AttrValue::Ref(id) => *id,
            AttrValue::Other {
                kind: TYPE_NULL, ..
            } => return Outcomes::sure(Final::Null),
            AttrValue::Other {
                kind: TYPE_DYNAMIC_REFERENCE | TYPE_DYNAMIC_ATTRIBUTE,
                ..
            } => return Outcomes::unknown(),
            v => return Outcomes::sure(Final::Value(v.clone())),
        };
        if self.table.is_none() || self.spent.get() {
            return Outcomes::unknown();
        }
        let limit = self.work.get().saturating_add(MAX_READ_WORK);
        let state = self.state(start, 0, limit);
        if state.capped {
            self.capped.set(true);
        }
        let (default, hops) = self.default_final(start);
        let mut seen: HashSet<&Final> = HashSet::new();
        let unique: Vec<&Final> = default
            .iter()
            .chain(state.finals.iter())
            .filter(|f| seen.insert(*f))
            .collect();
        // Every call is charged, memo hits included: the finals it hands
        // out (work) and their text, before anything is copied.
        let n = unique.len() + hops;
        let text: usize = unique.iter().map(|f| Self::text_of(f)).sum();
        let total = self.work.get();
        if !self.charge(n, total.saturating_add(n)) || !self.charge_text(text) {
            return Outcomes::unknown();
        }
        let finals: Vec<Final> = unique.into_iter().cloned().collect();
        Outcomes {
            finals,
            complete: state.complete,
            changing: state.changing,
        }
    }

    /// The outcomes of looking `id` up as lookup `hop` (0-based) of
    /// `ResolveReference`, over every configuration.
    fn state(&self, id: u32, hop: usize, limit: usize) -> Rc<State> {
        if let Some(s) = self.states.borrow().get(&(id, hop)) {
            return Rc::clone(s);
        }
        let mut s = State {
            complete: true,
            ..State::default()
        };
        match self.entry(id) {
            // The id budget is spent (there is a table here).
            None => s.cut(),
            Some(e) if e.foreign => s.complete = false,
            Some(e) => self.fill(&mut s, &e, id, hop, limit),
        }
        let s = Rc::new(s);
        self.states.borrow_mut().insert((id, hop), Rc::clone(&s));
        s
    }

    fn fill(&self, s: &mut State, e: &EntryInfo, id: u32, hop: usize, limit: usize) {
        if e.truncated {
            s.cut();
        }
        // Several package chunks with this id: every one's values and flags
        // are read, but not which one the device prefers.
        if e.shared_package {
            s.complete = false;
        }
        s.changing = e.spec_config != 0;
        if e.may_be_missing || e.unreadable {
            s.push(Final::Unresolved(id));
        }
        for &(kind, data) in &e.all {
            if !self.charge(1, limit) {
                s.cut();
                return;
            }
            match kind {
                TYPE_REFERENCE if data == 0 => s.push(Final::Null),
                TYPE_REFERENCE if data == id => s.push(Final::Unresolved(id)),
                // The last lookup gave a reference: it stays.
                TYPE_REFERENCE if hop == MAX_REF_HOPS => s.push(Final::Unresolved(data)),
                TYPE_REFERENCE => {
                    let next = self.state(data, hop + 1, limit);
                    if !self.charge(next.finals.len(), limit) {
                        s.cut();
                        return;
                    }
                    s.complete &= next.complete;
                    s.capped |= next.capped;
                    s.changing |= next.changing;
                    // Shared text: the clone is a count bump, but each
                    // merge is charged, so the states' text (and the
                    // hashing in `push`) stays within the budget.
                    for f in &next.finals {
                        if !self.charge_text(Self::text_of(f)) {
                            s.cut();
                            return;
                        }
                        s.push(f.clone());
                    }
                }
                TYPE_NULL => s.push(Final::Null),
                TYPE_DYNAMIC_REFERENCE | TYPE_DYNAMIC_ATTRIBUTE => s.complete = false,
                _ => {
                    let v = Self::final_of(self.typed((kind, data)));
                    if !self.charge_text(Self::text_of(&v)) {
                        s.cut();
                        return;
                    }
                    s.push(v);
                }
            }
        }
    }

    /// The outcome on a device that matches only default configurations
    /// (each entry's default value, else its first), which display values
    /// show first; `None` when it can't be known. Also the lookups it made,
    /// which `outcomes` charges as work.
    fn default_final(&self, start: u32) -> (Option<Final>, usize) {
        let mut id = start;
        for hop in 0..=MAX_REF_HOPS {
            let lookups = hop + 1;
            let Some(e) = self.entry(id) else {
                return (None, lookups);
            };
            if e.foreign {
                return (None, lookups);
            }
            let Some((kind, data)) = e.default else {
                return (Some(Final::Unresolved(id)), lookups);
            };
            let f = match kind {
                TYPE_REFERENCE if data == 0 => Final::Null,
                TYPE_REFERENCE if data == id => Final::Unresolved(id),
                TYPE_REFERENCE if hop == MAX_REF_HOPS => Final::Unresolved(data),
                TYPE_REFERENCE => {
                    id = data;
                    continue;
                }
                TYPE_NULL => Final::Null,
                TYPE_DYNAMIC_REFERENCE | TYPE_DYNAMIC_ATTRIBUTE => return (None, lookups),
                _ => Self::final_of(self.typed((kind, data))),
            };
            return (Some(f), lookups);
        }
        (None, MAX_REF_HOPS + 1)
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

    fn single(r: &Resolver<'_>, v: &AttrValue) -> Final {
        let o = r.outcomes(v);
        assert!(o.complete, "{o:?}");
        assert_eq!(o.finals.len(), 1, "{o:?}");
        o.finals[0].clone()
    }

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
        let at = |e: u32| single(&r, &AttrValue::Ref(0x7f01_0000 | e));
        assert_eq!(at(20), Final::Value(AttrValue::Bool(true)));
        // 21 lookups: the last one gives a reference to entry 0.
        assert_eq!(at(21), Final::Unresolved(0x7f01_0000));
        assert_eq!(at(22), Final::Null);
        assert_eq!(at(23), Final::Null);
        assert_eq!(single(&r, &AttrValue::Ref(0)), Final::Null);
        assert_eq!(at(24), Final::Unresolved(0x7f01_0018));
        assert_eq!(at(25), Final::Unresolved(0x7f01_0063));
        let none = Resolver::new(None).outcomes(&AttrValue::Ref(0x7f01_0000));
        assert!(!none.complete && none.finals.is_empty());
        assert_eq!(
            single(&r, &AttrValue::Int(3)),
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
        let o = r.outcomes(&v);
        assert!(o.complete);
        assert_eq!(
            o.finals,
            vec![
                Final::Value(AttrValue::Bool(false)),
                Final::Value(AttrValue::Bool(true))
            ]
        );
        // Changing configurations come from the type-spec flags, not from
        // how many configurations define the entry.
        assert!(!o.changing);
        let configs = [(0, vec![Some((BOOL, 0))]), (23, vec![Some((BOOL, 0))])];
        for (flags, changing) in [(0x0400, true), (0x4000_0000, false), (0, false)] {
            let t = parse_arsc(&config_table_flags(0x02, &[], &configs, flags)).unwrap();
            let o = Resolver::new(Some(&t)).outcomes(&v);
            assert_eq!(o.changing, changing, "{flags:#x}");
        }
    }

    #[test]
    fn a_cycle_in_another_configuration_is_an_outcome() {
        // 0: false by default, @1 in v23; 1: @0 everywhere. A v23 device
        // goes 0, 1, 0, 1, ... until the lookups run out: a reference.
        let t = parse_arsc(&config_table(
            0x02,
            &[
                (0, vec![Some((BOOL, 0)), Some((REF, 0x7f02_0000))]),
                (23, vec![Some((REF, 0x7f02_0001)), None]),
            ],
        ))
        .unwrap();
        let o = Resolver::new(Some(&t)).outcomes(&AttrValue::Ref(0x7f02_0000));
        assert!(o.complete);
        assert_eq!(o.finals[0], Final::Value(AttrValue::Bool(false)));
        assert!(
            o.finals.iter().any(|f| matches!(f, Final::Unresolved(_))),
            "{o:?}"
        );
    }

    #[test]
    fn an_entry_without_a_default_configuration_may_be_missing() {
        // Entry 0 only in values-v23: a device below 23 doesn't find it.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![None]), (23, vec![Some((BOOL, u32::MAX))])],
        ))
        .unwrap();
        let o = Resolver::new(Some(&t)).outcomes(&AttrValue::Ref(0x7f02_0000));
        assert!(o.complete);
        assert!(o.finals.contains(&Final::Unresolved(0x7f02_0000)));
        assert!(o.finals.contains(&Final::Value(AttrValue::Bool(true))));
    }

    #[test]
    fn foreign_and_dynamic_references_are_unknown() {
        let t = parse_arsc(&config_table(0x02, &[(0, vec![Some((BOOL, 0))])])).unwrap();
        let r = Resolver::new(Some(&t));
        // A framework resource (@android:bool/...): its value is the
        // device's.
        assert!(!r.outcomes(&AttrValue::Ref(0x0101_0000)).complete);
        // A dynamic reference (or one in the table) is converted with a
        // runtime table.
        let dynamic = AttrValue::Other {
            kind: 0x07,
            data: 0x7f02_0000,
        };
        assert!(!r.outcomes(&dynamic).complete);
        let t = parse_arsc(&config_table(0x02, &[(0, vec![Some((0x07, 0x7f02_0000))])])).unwrap();
        assert!(
            !Resolver::new(Some(&t))
                .outcomes(&AttrValue::Ref(0x7f02_0000))
                .complete
        );
    }

    #[test]
    fn caps_make_the_read_incomplete() {
        // More distinct values than MAX_FINALS over a chain of references.
        let configs: Vec<_> = (0..70u16)
            .map(|i| (i, vec![Some((0x10, u32::from(i)))]))
            .collect();
        let t = parse_arsc(&config_table(0x02, &configs)).unwrap();
        let r = Resolver::new(Some(&t));
        let o = r.outcomes(&AttrValue::Ref(0x7f02_0000));
        assert!(!o.complete);
        assert!(r.take_capped());
        assert!(!r.take_capped());
    }

    #[test]
    fn id_budget_bounds_the_work() {
        let entries: Vec<(u8, u32)> = (0..2_000).map(|_| (BOOL, u32::MAX)).collect();
        let t = parse_arsc(&typed_table(0x01, &[], &entries)).unwrap();
        let r = Resolver::new(Some(&t));
        for e in 0..MAX_IDS as u32 {
            assert_eq!(
                single(&r, &AttrValue::Ref(0x7f01_0000 | e)),
                Final::Value(AttrValue::Bool(true))
            );
        }
        assert!(!r.over_budget.get());
        assert!(!r.outcomes(&AttrValue::Ref(0x7f01_0000 | 1_500)).complete);
        assert!(r.over_budget.get());
        // Memoized ids still resolve.
        assert_eq!(
            single(&r, &AttrValue::Ref(0x7f01_0000)),
            Final::Value(AttrValue::Bool(true))
        );
    }

    /// Bytes of string text the memoized states hold, every occurrence
    /// counted (what they would cost if each final were its own copy).
    fn held_text(r: &Resolver<'_>) -> usize {
        r.states
            .borrow()
            .values()
            .map(|s| s.finals.iter().map(Resolver::text_of).sum::<usize>())
            .sum()
    }

    const STR: u8 = 0x03;
    const LEAF_BYTES: usize = 8_192;

    /// A "fan" entry (0) of 64 long strings, one per configuration; 300
    /// intermediates (1..=300), one configuration each, referencing the
    /// fan; 5 mids (301..=305) of 60 configurations referencing them; and
    /// a root (306) referencing the mids. One read of the root reaches
    /// every intermediate.
    fn fan_table() -> ResourceTable {
        let strings: Vec<String> = (0..64)
            .map(|i| format!("{i:02}{}", "s".repeat(LEAF_BYTES)))
            .collect();
        let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
        let configs: Vec<crate::arsc::tests::SdkConfig> = (0..64u16)
            .map(|row| {
                let mut entries: Vec<Option<(u8, u32)>> = vec![None; 307];
                entries[0] = Some((STR, u32::from(row)));
                if row == 0 {
                    for e in entries.iter_mut().take(301).skip(1) {
                        *e = Some((REF, 0x7f02_0000));
                    }
                }
                if row < 60 {
                    for k in 0..5u32 {
                        let target = 1 + k * 60 + u32::from(row);
                        entries[301 + k as usize] = Some((REF, 0x7f02_0000 | target));
                    }
                }
                if row < 5 {
                    entries[306] = Some((REF, 0x7f02_0000 | (301 + u32::from(row))));
                }
                (row, entries)
            })
            .collect();
        parse_arsc(&config_table_flags(0x02, &refs, &configs, 0)).unwrap()
    }

    #[test]
    fn merged_finals_in_memoized_states_are_charged_and_bounded() {
        // N-1: every intermediate state merges the fan's 64 strings; the
        // copies held in the memo stay within the text budget.
        let t = fan_table();
        let r = Resolver::new(Some(&t));
        let o = r.outcomes(&AttrValue::Ref(0x7f02_0000 | 306));
        let slack = 64 * (LEAF_BYTES + 2);
        let held = held_text(&r);
        assert!(held <= MAX_RESOLVED_TEXT + slack, "{held}");
        assert!(
            r.text.get() <= MAX_RESOLVED_TEXT + slack,
            "{}",
            r.text.get()
        );
        assert!(r.work.get() <= MAX_READ_WORK + slack, "{}", r.work.get());
        assert!(!o.complete);
        assert!(r.spent.get());
        // Spent: a later read resolves nothing and costs nothing.
        let (work, text) = (r.work.get(), r.text.get());
        assert!(!r.outcomes(&AttrValue::Ref(0x7f02_0000 | 5)).complete);
        assert_eq!((r.work.get(), r.text.get()), (work, text));
    }

    #[test]
    fn memo_hits_are_charged_until_the_budget_is_spent() {
        // N-3: the work and text counters, not the clock, bound repeated
        // reads of one memoized entry of 64 long strings.
        let t = fan_table();
        let r = Resolver::new(Some(&t));
        let fan = AttrValue::Ref(0x7f02_0000);
        let one = r.outcomes(&fan);
        assert_eq!(one.finals.len(), 64);
        // The first read also pays for filling the state; a memo hit pays
        // for what it hands out.
        let first = r.text.get();
        assert_eq!(r.outcomes(&fan).finals.len(), 64);
        let per_read = r.text.get() - first;
        assert!(per_read >= 64 * LEAF_BYTES);
        let mut reads = 2;
        while !r.spent.get() {
            r.outcomes(&fan);
            reads += 1;
            assert!(reads < 1_000, "never spent");
        }
        // Spent after about MAX_RESOLVED_TEXT / per_read reads.
        assert!(reads <= MAX_RESOLVED_TEXT / per_read + 2, "{reads}");
        let (work, text) = (r.work.get(), r.text.get());
        for _ in 0..1_000 {
            assert!(r.outcomes(&fan).finals.is_empty());
        }
        assert_eq!((r.work.get(), r.text.get()), (work, text));
    }
}
