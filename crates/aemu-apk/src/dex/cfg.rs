//! Basic blocks of a decoded method, for the Java-like view.

use std::ops::Range;

use super::insn::Decoded;
use super::model::CodeItem;

/// Most basic blocks one method is split into; past it the Java-like view
/// shows the whole method as smali comments.
pub const MAX_BLOCKS_PER_METHOD: usize = 4_096;

/// How a block ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Term {
    /// Falls through to the next block.
    Fall,
    /// `return*` or `throw`: no successor in the method.
    End,
    /// `goto` to a block.
    Goto(usize),
    /// A conditional branch to a block; otherwise falls through.
    If(usize),
    /// A `*-switch`.
    Switch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Block {
    /// The first instruction's offset, in code units.
    pub start: u32,
    /// Indices into `Decoded::insns`.
    pub insns: Range<usize>,
    pub term: Term,
    /// True when the block would fall through to something that isn't an
    /// instruction (the end of the method, a payload or a gap).
    pub falls_off: bool,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Cfg {
    /// In offset order.
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CfgError {
    /// More than [`MAX_BLOCKS_PER_METHOD`] blocks.
    TooManyBlocks,
    /// A branch, switch or handler at this offset names a place that isn't
    /// the start of a decoded instruction.
    BadTarget(u32),
    /// The switches name more targets, together, than the method's budget
    /// ([`MAX_SWITCH_TARGETS`] plus its code units).
    TooManyTargets,
}

/// Switch targets one method's switches may name together, besides one per
/// code unit (switches sharing a payload each count its targets).
pub(crate) const MAX_SWITCH_TARGETS: usize = super::insn::MAX_PAYLOAD_ENTRIES;

/// What an instruction does to control flow.
enum Flow {
    Next,
    End,
    Goto(u32),
    If(u32),
    Switch(Vec<u32>),
}

/// The method's basic blocks, in offset order: a block starts at the first
/// instruction, at every branch, switch and handler target, after every
/// branch, switch, return and throw, and at each try's start and end.
/// Exception edges aren't modelled (the Java-like view shows a method with
/// tries as smali). Work is linear in the instructions and in the switch
/// targets expanded (one binary search each), which are capped at one per
/// code unit plus [`MAX_SWITCH_TARGETS`] however many switches share a
/// payload ([`CfgError::TooManyTargets`] past it); the block count is
/// checked against [`MAX_BLOCKS_PER_METHOD`] before any block is built.
pub(crate) fn blocks(d: &Decoded, code: &CodeItem) -> Result<Cfg, CfgError> {
    let insns = &d.insns;
    let n = insns.len();
    if n == 0 {
        return Ok(Cfg::default());
    }
    let units = code.insns.len() / 2;
    let mut targets_left = units.saturating_add(MAX_SWITCH_TARGETS);
    // The instruction starting at `at`, by index.
    let index_of = |at: u32| -> Option<usize> {
        let k = insns.partition_point(|i| i.offset < at);
        insns.get(k).filter(|i| i.offset == at).map(|_| k)
    };
    let target = |from: u32, rel: i32| -> Option<usize> {
        let t = i64::from(from).checked_add(i64::from(rel))?;
        index_of(u32::try_from(t).ok()?)
    };
    // Each instruction's flow, with targets as instruction indices.
    let mut flows: Vec<Flow> = Vec::with_capacity(n);
    for insn in insns {
        let bad = CfgError::BadTarget(insn.offset);
        let flow = match insn.op {
            0x0e..=0x11 | 0x27 => Flow::End,
            0x28..=0x2a | 0x32..=0x3d => {
                let rel = insn.target.ok_or(bad)?;
                let t = target(insn.offset, rel).ok_or(bad)?;
                let t = u32::try_from(t).map_err(|_| bad)?;
                if insn.op <= 0x2a {
                    Flow::Goto(t)
                } else {
                    Flow::If(t)
                }
            }
            0x2b | 0x2c => {
                let rel = insn.target.ok_or(bad)?;
                let at = i64::from(insn.offset).checked_add(i64::from(rel));
                let payload = at
                    .and_then(|at| u32::try_from(at).ok())
                    .and_then(|at| d.payloads.get(&at))
                    .ok_or(bad)?;
                let rels = match payload {
                    super::insn::Payload::PackedSwitch { targets, .. }
                    | super::insn::Payload::SparseSwitch { targets, .. } => targets,
                    super::insn::Payload::FillArray { .. } => return Err(bad),
                };
                // Switches sharing a payload each expand it: charge every
                // expansion before making it.
                targets_left = targets_left
                    .checked_sub(rels.len())
                    .ok_or(CfgError::TooManyTargets)?;
                let mut ts = Vec::with_capacity(rels.len().min(1_024));
                for &rel in rels {
                    let t = target(insn.offset, rel).ok_or(bad)?;
                    ts.push(u32::try_from(t).map_err(|_| bad)?);
                }
                Flow::Switch(ts)
            }
            _ => Flow::Next,
        };
        flows.push(flow);
    }
    let mut leader = vec![false; n];
    if let Some(first) = leader.first_mut() {
        *first = true;
    }
    let mut mark = |k: usize| {
        if let Some(l) = leader.get_mut(k) {
            *l = true;
        }
    };
    for (k, flow) in flows.iter().enumerate() {
        match flow {
            Flow::Next => {}
            Flow::End => mark(k.saturating_add(1)),
            Flow::Goto(t) | Flow::If(t) => {
                mark(*t as usize);
                mark(k.saturating_add(1));
            }
            Flow::Switch(ts) => {
                for &t in ts {
                    mark(t as usize);
                }
                mark(k.saturating_add(1));
            }
        }
    }
    for item in &code.tries {
        let start = item.start_addr;
        let end = start.saturating_add(u32::from(item.insn_count));
        mark(insns.partition_point(|i| i.offset < start));
        mark(insns.partition_point(|i| i.offset < end));
    }
    for handler in &code.handlers {
        let addrs = handler.catches.iter().map(|&(_, a)| a);
        for at in addrs.chain(handler.catch_all) {
            let k = index_of(at).ok_or(CfgError::BadTarget(at))?;
            mark(k);
        }
    }
    let count = leader.iter().filter(|&&l| l).count();
    if count > MAX_BLOCKS_PER_METHOD {
        return Err(CfgError::TooManyBlocks);
    }
    // Blocks, and each instruction's block.
    let mut block_of = vec![0usize; n];
    let mut out: Vec<Block> = Vec::with_capacity(count);
    for (k, &is_leader) in leader.iter().enumerate() {
        if is_leader || out.is_empty() {
            let start = insns.get(k).map_or(0, |i| i.offset);
            out.push(Block {
                start,
                insns: k..k,
                term: Term::Fall,
                falls_off: false,
                succs: Vec::new(),
                preds: Vec::new(),
            });
        }
        let b = out.len().saturating_sub(1);
        if let Some(slot) = block_of.get_mut(k) {
            *slot = b;
        }
        if let Some(block) = out.last_mut() {
            block.insns.end = k.saturating_add(1);
        }
    }
    let block_at = |k: u32| block_of.get(k as usize).copied().unwrap_or(0);
    for block in &mut out {
        let last = block.insns.end.saturating_sub(1);
        let (Some(insn), Some(flow)) = (insns.get(last), flows.get(last)) else {
            continue;
        };
        // The instruction after the last one, when it follows directly.
        let units = super::opcodes::op_info(insn.op).format.units();
        let next_at = u64::from(insn.offset).saturating_add(units as u64);
        let next = insns
            .get(last.saturating_add(1))
            .filter(|i| u64::from(i.offset) == next_at)
            .map(|_| block_of.get(last.saturating_add(1)).copied().unwrap_or(0));
        let fall = |block: &mut Block| match next {
            Some(b) => block.succs.push(b),
            None => block.falls_off = true,
        };
        match flow {
            Flow::Next => {
                block.term = Term::Fall;
                fall(block);
            }
            Flow::End => block.term = Term::End,
            Flow::Goto(t) => {
                block.term = Term::Goto(block_at(*t));
                block.succs.push(block_at(*t));
            }
            Flow::If(t) => {
                block.term = Term::If(block_at(*t));
                fall(block);
                block.succs.push(block_at(*t));
            }
            Flow::Switch(ts) => {
                block.term = Term::Switch;
                fall(block);
                block.succs.extend(ts.iter().map(|&t| block_at(t)));
            }
        }
        block.succs.sort_unstable();
        block.succs.dedup();
    }
    let edges: Vec<(usize, usize)> = out
        .iter()
        .enumerate()
        .flat_map(|(b, block)| block.succs.iter().map(move |&s| (b, s)))
        .collect();
    for (from, to) in edges {
        if let Some(block) = out.get_mut(to) {
            block.preds.push(from);
        }
    }
    Ok(Cfg { blocks: out })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use super::*;
    use crate::dex::insn::{MAX_INSNS_PER_METHOD, decode_method};
    use crate::dex::model::Dex;
    use crate::dex::smali::tests::{B, code, method};
    use crate::dex::testdex::{CodeSpec, HandlerSpec, TrySpec};

    fn decoded(spec: CodeSpec) -> (Dex, CodeItem, Decoded) {
        let mut b = B::default();
        let m = b.m("Lcom/example/C;", "f", "V", &[]);
        b.class("Lcom/example/C;", vec![method(m, 9, Some(spec))], vec![]);
        let dex = b.dex();
        let def = dex.class_def(0).unwrap();
        let em = def.data.as_ref().unwrap().direct_methods[0];
        let code = dex.code_item(em.code_off).unwrap();
        let d = decode_method(&dex, &code, MAX_INSNS_PER_METHOD);
        (dex, code, d)
    }

    #[test]
    fn straight_line_is_one_block() {
        let (_, c, d) = decoded(code(1, 0, vec![0x0012, 0x0000, 0x000e]));
        let cfg = blocks(&d, &c).unwrap();
        assert_eq!(cfg.blocks.len(), 1);
        let b = &cfg.blocks[0];
        assert_eq!((b.start, b.insns.clone(), b.term), (0, 0..3, Term::End));
        assert!(b.succs.is_empty() && b.preds.is_empty() && !b.falls_off);
    }

    #[test]
    fn if_and_goto_split_into_blocks_with_edges() {
        // 0: if-eqz v0, +4; 2: const/4 v0, 1; 3: goto +2; 4: nop; 5: return-void
        let (_, c, d) = decoded(code(1, 0, vec![0x0038, 4, 0x1012, 0x0228, 0x0000, 0x000e]));
        let cfg = blocks(&d, &c).unwrap();
        let starts: Vec<u32> = cfg.blocks.iter().map(|b| b.start).collect();
        assert_eq!(starts, vec![0, 2, 4, 5]);
        let terms: Vec<Term> = cfg.blocks.iter().map(|b| b.term).collect();
        assert_eq!(
            terms,
            vec![Term::If(2), Term::Goto(3), Term::Fall, Term::End]
        );
        assert_eq!(cfg.blocks[0].succs, vec![1, 2]);
        assert_eq!(cfg.blocks[1].succs, vec![3]);
        assert_eq!(cfg.blocks[2].succs, vec![3]);
        assert_eq!(cfg.blocks[3].preds, vec![1, 2]);
        assert_eq!(cfg.blocks[2].preds, vec![0]);
    }

    #[test]
    fn bad_targets_and_falling_off_are_reported() {
        // A goto into the middle of a two-unit instruction.
        let (_, c, d) = decoded(code(1, 0, vec![0x0228, 0x0013, 0x0005, 0x000e]));
        assert_eq!(blocks(&d, &c), Err(CfgError::BadTarget(0)));
        // A goto past the end.
        let (_, c, d) = decoded(code(1, 0, vec![0x0928, 0x000e]));
        assert_eq!(blocks(&d, &c), Err(CfgError::BadTarget(0)));
        // The last instruction falls through to nothing.
        let (_, c, d) = decoded(code(1, 0, vec![0x0012]));
        let cfg = blocks(&d, &c).unwrap();
        assert!(cfg.blocks[0].falls_off);
    }

    #[test]
    fn try_bounds_and_handlers_start_blocks() {
        let spec = CodeSpec {
            tries: vec![TrySpec {
                start: 1,
                count: 1,
                handler: 0,
            }],
            handlers: vec![HandlerSpec {
                catches: vec![],
                catch_all: Some(3),
            }],
            // 0: nop; 1: nop; 2: return-void; 3: move-exception v0; 4: throw v0
            ..code(1, 0, vec![0x0000, 0x0000, 0x000e, 0x000d, 0x0027])
        };
        let (_, c, d) = decoded(spec);
        let cfg = blocks(&d, &c).unwrap();
        let starts: Vec<u32> = cfg.blocks.iter().map(|b| b.start).collect();
        assert_eq!(starts, vec![0, 1, 2, 3]);
    }

    #[test]
    fn switches_sharing_one_large_payload_are_budgeted() {
        // 1,000 switches naming one payload of 60,000 targets: 60 million
        // targets if each switch expanded it. Refused within the budget.
        let n = 1_000u32;
        let payload_at = 3 * n + 2;
        let mut insns = Vec::new();
        for k in 0..n {
            let rel = payload_at - 3 * k;
            insns.extend([0x002b, rel as u16, (rel >> 16) as u16]);
        }
        insns.extend([0x000e, 0x0000]);
        let entries = 60_000u16;
        insns.extend([0x0100, entries, 0, 0]);
        for _ in 0..entries {
            insns.extend([3, 0]);
        }
        let (_, c, d) = decoded(code(1, 0, insns));
        let started = std::time::Instant::now();
        assert_eq!(blocks(&d, &c), Err(CfgError::TooManyTargets));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // One switch with the same payload is within it.
        let mut insns = vec![0x002b, 4, 0, 0x000e];
        insns.extend([0x0100, 2, 0, 0, 3, 0, 3, 0]);
        let (_, c, d) = decoded(code(1, 0, insns));
        let cfg = blocks(&d, &c).unwrap();
        assert_eq!(cfg.blocks[0].term, Term::Switch);
    }

    #[test]
    fn too_many_blocks_is_refused() {
        // Each `if-eqz v0, +3; nop` pair makes two blocks.
        let mut insns = Vec::new();
        for _ in 0..(MAX_BLOCKS_PER_METHOD / 2 + 1) {
            insns.extend([0x0038, 3, 0x0000]);
        }
        insns.push(0x000e);
        let (_, c, d) = decoded(code(1, 0, insns));
        assert_eq!(blocks(&d, &c), Err(CfgError::TooManyBlocks));
    }
}
