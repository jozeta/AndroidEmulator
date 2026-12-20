//! The Dalvik instruction decoder: a linear sweep over a method's 16-bit
//! code units into [`Insn`]s and the switch and array payloads they name.
//! Every unit comes from an untrusted DEX: reads go through `get`, payload
//! sizes are checked against the units left before allocating, the work is
//! capped per method, and nothing recurses. Indices are not checked here;
//! the printers check them.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::model::{CodeItem, Dex};
use super::opcodes::{Format, IndexKind, OpInfo, is_unused, op_info};

/// Most instructions decoded for one method; past it decoding stops with
/// `Decoded::more` set.
pub const MAX_INSNS_PER_METHOD: usize = 65_536;
/// Most entries in one switch payload. A switch size is a `u16`, so no
/// payload exceeds it today; the check stays as a defence, and the
/// per-method entry budget (the units plus this) is what bounds the work.
pub const MAX_PAYLOAD_ENTRIES: usize = 65_536;
/// Most notes kept for one method; the rest are counted in a last note.
pub const MAX_DECODE_NOTES: usize = 64;

/// An instruction's register operands, in the order smali writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Regs {
    None,
    /// At most five registers.
    List(Vec<u16>),
    /// `{vFIRST .. vFIRST+COUNT-1}` (`3rc`, `3rms`, `3rmi`, `4rcc`), as
    /// read: the last register may pass `u16::MAX` (compute it in `u32`),
    /// and `count` 0 is an empty range (smali `{}`).
    Range {
        first: u16,
        count: u16,
    },
}

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    /// Position in the method, in 16-bit code units.
    pub offset: u32,
    pub op: u8,
    pub regs: Regs,
    /// The literal, sign-extended (`21h` already shifted into place). For
    /// `20bc` the verification error kind.
    pub literal: Option<i64>,
    /// A relative branch or payload target, in code units.
    pub target: Option<i32>,
    /// The index and what it names; unchecked.
    pub index: Option<(IndexKind, u32)>,
    /// The proto index of `45cc` and `4rcc`.
    pub index2: Option<u32>,
}

/// A payload pseudo-instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// Targets are relative to the switch instruction.
    PackedSwitch { first_key: i32, targets: Vec<i32> },
    /// Targets are relative to the switch instruction.
    SparseSwitch { keys: Vec<i32>, targets: Vec<i32> },
    /// `data` is the elements' byte range in `Dex::bytes`.
    FillArray { width: u16, data: Range<usize> },
}

/// A decoded method.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decoded {
    pub insns: Vec<Insn>,
    /// Payloads by their offset in code units.
    pub payloads: BTreeMap<u32, Payload>,
    /// Plain-text notes on what couldn't be decoded.
    pub notes: Vec<String>,
    /// True when a cap stopped the sweep before the end: the instruction cap,
    /// or the same number of other steps (unused opcodes, payloads, bad
    /// register counts), so fewer instructions than the cap may be decoded.
    pub more: bool,
}

/// Decodes a method's instructions, at most `max` (and at most
/// [`MAX_INSNS_PER_METHOD`]).
pub fn decode_method(dex: &Dex, code: &CodeItem, max: usize) -> Decoded {
    decode_bytes(dex.bytes(), code.insns.clone(), max)
}

/// Decodes the instructions at byte range `insns` of `bytes`.
///
/// A linear sweep: a payload ident reached by the sweep is decoded as a
/// payload, an unused opcode is noted and one unit skipped, a truncated
/// instruction is noted and ends the sweep. Then each `*-switch` and
/// `fill-array-data` target is checked: inside the method, at an even unit,
/// a payload of the right kind; one overlapping decoded instructions is
/// noted. A payload is decoded once however many instructions name it.
pub(crate) fn decode_bytes(bytes: &[u8], insns: Range<usize>, max: usize) -> Decoded {
    decode_with_budget(bytes, insns, max, None)
}

/// [`decode_bytes`] with the payload entry budget set (`None`: the units
/// plus [`MAX_PAYLOAD_ENTRIES`]); a test sets it to reach the budget error.
fn decode_with_budget(
    bytes: &[u8],
    insns: Range<usize>,
    max: usize,
    budget: Option<usize>,
) -> Decoded {
    let mut notes = Notes::default();
    let Some(code) = bytes.get(insns.clone()) else {
        notes.push("The instructions lie outside the file".to_string());
        return Decoded {
            notes: notes.finish(),
            ..Decoded::default()
        };
    };
    if code.len() % 2 == 1 {
        notes.push("The instructions end in an odd byte, which was left out".to_string());
    }
    let u = Units { bytes: code };
    let base = insns.start;
    let len = u.len();
    let cap = max.min(MAX_INSNS_PER_METHOD);
    // Entries every payload decode may spend together: a method whose
    // payloads don't overlap needs fewer than its units.
    let mut budget = budget.unwrap_or(len.saturating_add(MAX_PAYLOAD_ENTRIES));
    let mut out = Decoded::default();
    // Payloads already found bad, so each is noted once.
    let mut bad: BTreeSet<usize> = BTreeSet::new();
    // Sweep steps spent on anything but an instruction (unused opcodes,
    // payloads, bad register counts); capped like instructions.
    let mut other = 0usize;
    let mut pos = 0usize;
    while pos < len {
        if out.insns.len() >= cap || other >= cap {
            out.more = true;
            break;
        }
        let Some(w) = u.get(pos) else { break };
        let op = (w & 0xff) as u8;
        if op == 0 && matches!(w >> 8, 1..=3) {
            other += 1;
            match decode_payload(&u, pos, base, &mut budget) {
                Ok((payload, n)) => {
                    insert_payload(&mut out.payloads, pos, payload);
                    pos = pos.saturating_add(n);
                }
                Err(e) => {
                    notes.push(format!("Payload at {}: {}", hex(pos), e.text()));
                    bad.insert(pos);
                    if e == PayloadError::PastEnd {
                        // Everything after belongs to the payload it
                        // claims (ART rejects the method).
                        break;
                    }
                    // The contents are bad but the extent is known (ART's
                    // size, which ignores them): skip it and go on, so a
                    // dead payload can't hide the code after it. An extent
                    // that can't be known skips one unit.
                    pos = pos.saturating_add(payload_extent(&u, pos).unwrap_or(1));
                }
            }
            continue;
        }
        let info = op_info(op);
        if is_unused(op) {
            notes.push(format!("Unused opcode {op:#04x} at {}", hex(pos)));
            other += 1;
            pos += 1;
            continue;
        }
        match decode_insn(&u, pos, op, info) {
            Ok(insn) => out.insns.push(insn),
            Err(Bad::Truncated) => {
                notes.push(format!("Truncated instruction at {}", hex(pos)));
                break;
            }
            Err(Bad::RegCount(a)) => {
                notes.push(format!("Bad register count {a} at {}", hex(pos)));
                other += 1;
            }
        }
        pos = pos.saturating_add(info.format.units());
    }
    check_targets(&u, base, &mut out, &mut bad, &mut budget, &mut notes);
    out.notes = notes.finish();
    out
}

/// Checks the payload each `*-switch` and `fill-array-data` names, and
/// decodes the ones the sweep didn't reach.
fn check_targets(
    u: &Units,
    base: usize,
    out: &mut Decoded,
    bad: &mut BTreeSet<usize>,
    budget: &mut usize,
    notes: &mut Notes,
) {
    let len = u.len();
    // Payloads found here, kept apart until the loop over `out.insns` ends.
    let mut found: BTreeMap<u32, Payload> = BTreeMap::new();
    for insn in &out.insns {
        let want = match insn.op {
            0x26 => Kind::FillArray,
            0x2b => Kind::Packed,
            0x2c => Kind::Sparse,
            _ => continue,
        };
        let Some(rel) = insn.target else { continue };
        let at = hex(insn.offset as usize);
        let t = i64::from(insn.offset) + i64::from(rel);
        let Some(t) = usize::try_from(t).ok().filter(|t| *t < len) else {
            notes.push(format!(
                "The payload of the instruction at {at} is past the end of the method"
            ));
            continue;
        };
        if bad.contains(&t) {
            continue;
        }
        if t % 2 == 1 {
            notes.push(format!(
                "The payload at {} of the instruction at {at} is misaligned",
                hex(t)
            ));
            bad.insert(t);
            continue;
        }
        // `t` is below the unit count, which fits a `u32` (`insns_size`).
        let Ok(key) = u32::try_from(t) else { continue };
        let existing = out.payloads.get(&key).or_else(|| found.get(&key));
        let kind = match existing {
            Some(p) => Kind::of(p),
            None => match decode_payload(u, t, base, budget) {
                Ok((payload, n)) => {
                    if overlaps(&out.insns, t, n) {
                        notes.push(format!("Payload at {} overlaps instructions", hex(t)));
                    }
                    let kind = Kind::of(&payload);
                    found.insert(key, payload);
                    kind
                }
                Err(e) => {
                    notes.push(format!(
                        "The payload at {} of the instruction at {at}: {}",
                        hex(t),
                        e.text()
                    ));
                    bad.insert(t);
                    continue;
                }
            },
        };
        if kind != want {
            notes.push(format!(
                "Payload at {} isn't a {} payload (instruction at {at})",
                hex(t),
                want.name()
            ));
        }
    }
    for (key, payload) in found {
        out.payloads.entry(key).or_insert(payload);
    }
}

fn insert_payload(map: &mut BTreeMap<u32, Payload>, pos: usize, payload: Payload) {
    // `pos` is below the unit count, which fits a `u32` (`insns_size`).
    if let Ok(key) = u32::try_from(pos) {
        map.entry(key).or_insert(payload);
    }
}

/// Whether units `[t, t + n)` overlap a decoded instruction (`insns` is
/// sorted by offset).
fn overlaps(insns: &[Insn], t: usize, n: usize) -> bool {
    let end = t.saturating_add(n);
    let i = insns.partition_point(|x| (x.offset as usize) < t);
    let next = insns.get(i).is_some_and(|x| (x.offset as usize) < end);
    let prev = i
        .checked_sub(1)
        .and_then(|j| insns.get(j))
        .is_some_and(|x| (x.offset as usize).saturating_add(op_info(x.op).format.units()) > t);
    next || prev
}

/// A unit offset as smali writes it: `0x0010`.
fn hex(pos: usize) -> String {
    format!("{pos:#06x}")
}

/// Notes up to [`MAX_DECODE_NOTES`], then a count of the rest.
#[derive(Default)]
struct Notes {
    kept: Vec<String>,
    more: usize,
}

impl Notes {
    fn push(&mut self, note: String) {
        if self.kept.len() < MAX_DECODE_NOTES {
            self.kept.push(note);
        } else {
            self.more = self.more.saturating_add(1);
        }
    }

    fn finish(mut self) -> Vec<String> {
        if self.more > 0 {
            self.kept.push(format!("… and {} more notes", self.more));
        }
        self.kept
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Packed,
    Sparse,
    FillArray,
}

impl Kind {
    fn of(p: &Payload) -> Kind {
        match p {
            Payload::PackedSwitch { .. } => Kind::Packed,
            Payload::SparseSwitch { .. } => Kind::Sparse,
            Payload::FillArray { .. } => Kind::FillArray,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Packed => "packed-switch",
            Kind::Sparse => "sparse-switch",
            Kind::FillArray => "fill-array-data",
        }
    }
}

/// Why a payload couldn't be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PayloadError {
    NotAPayload,
    PastEnd,
    Width(u16),
    TooMany,
    Budget,
}

impl PayloadError {
    fn text(self) -> String {
        match self {
            PayloadError::NotAPayload => "no payload there".to_string(),
            PayloadError::PastEnd => "runs past the end of the method".to_string(),
            PayloadError::Width(w) => format!("bad element width {w}"),
            PayloadError::TooMany => "too many entries".to_string(),
            PayloadError::Budget => "the payload budget for this method is used up".to_string(),
        }
    }
}

/// Decodes the payload at unit `pos`: the payload and its size in units.
/// Its size is checked against the units left, and its entries charged to
/// `budget`, before anything is allocated.
fn decode_payload(
    u: &Units,
    pos: usize,
    base: usize,
    budget: &mut usize,
) -> Result<(Payload, usize), PayloadError> {
    let left = u.len().saturating_sub(pos);
    let ident = u.get(pos).ok_or(PayloadError::PastEnd)?;
    let size_unit = u.get(pos.saturating_add(1)).ok_or(PayloadError::PastEnd)?;
    let i32_at = |k: usize| -> Result<i32, PayloadError> {
        let lo = u.get(k).ok_or(PayloadError::PastEnd)?;
        let hi = u.get(k.saturating_add(1)).ok_or(PayloadError::PastEnd)?;
        Ok(join32(lo, hi) as i32)
    };
    match ident {
        0x0100 | 0x0200 => {
            let size = usize::from(size_unit);
            let (head, per) = if ident == 0x0100 { (4, 2) } else { (2, 4) };
            let total = head + per * size;
            if total > left {
                return Err(PayloadError::PastEnd);
            }
            if size > MAX_PAYLOAD_ENTRIES {
                return Err(PayloadError::TooMany);
            }
            let charge = size.max(1);
            if charge > *budget {
                return Err(PayloadError::Budget);
            }
            *budget -= charge;
            // Every unit read below lies in `[pos, pos + total)`, checked
            // above; `get` checks again.
            if ident == 0x0100 {
                let first_key = i32_at(pos + 2)?;
                let mut targets = Vec::with_capacity(size);
                for k in 0..size {
                    targets.push(i32_at(pos + 4 + 2 * k)?);
                }
                Ok((Payload::PackedSwitch { first_key, targets }, total))
            } else {
                let mut keys = Vec::with_capacity(size);
                let mut targets = Vec::with_capacity(size);
                for k in 0..size {
                    keys.push(i32_at(pos + 2 + 2 * k)?);
                }
                for k in 0..size {
                    targets.push(i32_at(pos + 2 + 2 * size + 2 * k)?);
                }
                Ok((Payload::SparseSwitch { keys, targets }, total))
            }
        }
        0x0300 => {
            let width = size_unit;
            let lo = u.get(pos.saturating_add(2)).ok_or(PayloadError::PastEnd)?;
            let hi = u.get(pos.saturating_add(3)).ok_or(PayloadError::PastEnd)?;
            let count = u64::from(join32(lo, hi));
            // At most (2^32 - 1) * (2^16 - 1): no overflow.
            let data_bytes = count * u64::from(width);
            let total = 4 + data_bytes.div_ceil(2);
            if total > left as u64 {
                return Err(PayloadError::PastEnd);
            }
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err(PayloadError::Width(width));
            }
            if *budget == 0 {
                return Err(PayloadError::Budget);
            }
            *budget -= 1;
            // Both fit a `usize`: `total` is at most the units left.
            let data_bytes = data_bytes as usize;
            let start = base + (pos + 4) * 2;
            Ok((
                Payload::FillArray {
                    width,
                    data: start..start + data_bytes,
                },
                total as usize,
            ))
        }
        _ => Err(PayloadError::NotAPayload),
    }
}

/// The size in units of the payload at `pos` as ART computes it (from the
/// ident, size and width only, never the contents), when it fits in the
/// units left; `None` otherwise.
fn payload_extent(u: &Units, pos: usize) -> Option<usize> {
    let size = u64::from(u.get(pos.checked_add(1)?)?);
    let total = match u.get(pos)? {
        0x0100 => 4 + 2 * size,
        0x0200 => 2 + 4 * size,
        0x0300 => {
            let count = u64::from(join32(
                u.get(pos.checked_add(2)?)?,
                u.get(pos.checked_add(3)?)?,
            ));
            // At most (2^32 - 1) * (2^16 - 1): no overflow.
            4 + (count * size).div_ceil(2)
        }
        _ => return None,
    };
    let total = usize::try_from(total).ok()?;
    (total <= u.len().saturating_sub(pos)).then_some(total)
}

fn join32(lo: u16, hi: u16) -> u32 {
    u32::from(lo) | (u32::from(hi) << 16)
}

/// Why one instruction couldn't be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bad {
    Truncated,
    RegCount(u8),
}

/// The method's code units, read on request.
struct Units<'a> {
    bytes: &'a [u8],
}

impl Units<'_> {
    fn len(&self) -> usize {
        self.bytes.len() / 2
    }

    fn get(&self, i: usize) -> Option<u16> {
        let at = i.checked_mul(2)?;
        let pair = self.bytes.get(at..at.checked_add(2)?)?;
        let pair: [u8; 2] = pair.try_into().ok()?;
        Some(u16::from_le_bytes(pair))
    }
}

/// Decodes the instruction at unit `pos` as `info` says.
fn decode_insn(u: &Units, pos: usize, op: u8, info: &OpInfo) -> Result<Insn, Bad> {
    let n = info.format.units();
    if pos.checked_add(n).is_none_or(|end| end > u.len()) {
        return Err(Bad::Truncated);
    }
    let w = |k: usize| u.get(pos.saturating_add(k)).ok_or(Bad::Truncated);
    let w0 = w(0)?;
    let aa = w0 >> 8;
    let a = aa & 0xf;
    let b = aa >> 4;
    let offset = u32::try_from(pos).map_err(|_| Bad::Truncated)?;
    let mut insn = Insn {
        offset,
        op,
        regs: Regs::None,
        literal: None,
        target: None,
        index: None,
        index2: None,
    };
    let list = |r: &[u16]| Regs::List(r.to_vec());
    let idx = |v: u32| Some((info.index, v));
    use Format::*;
    match info.format {
        F10x => {}
        F12x => insn.regs = list(&[a, b]),
        F11n => {
            insn.regs = list(&[a]);
            // The high nibble, sign-extended.
            insn.literal = Some(i64::from((aa as u8 as i8) >> 4));
        }
        F11x => insn.regs = list(&[aa]),
        F10t => insn.target = Some(i32::from(aa as u8 as i8)),
        F20t => insn.target = Some(i32::from(w(1)? as i16)),
        F20bc => {
            insn.literal = Some(i64::from(aa));
            insn.index = idx(u32::from(w(1)?));
        }
        F22x => insn.regs = list(&[aa, w(1)?]),
        F21t => {
            insn.regs = list(&[aa]);
            insn.target = Some(i32::from(w(1)? as i16));
        }
        F21s => {
            insn.regs = list(&[aa]);
            insn.literal = Some(i64::from(w(1)? as i16));
        }
        F21h => {
            insn.regs = list(&[aa]);
            let high = i64::from(w(1)? as i16);
            // const-wide/high16 fills the top 16 bits of a long, the others
            // the top 16 bits of an int.
            insn.literal = Some(if op == 0x19 { high << 48 } else { high << 16 });
        }
        F21c => {
            insn.regs = list(&[aa]);
            insn.index = idx(u32::from(w(1)?));
        }
        F23x => {
            let cb = w(1)?;
            insn.regs = list(&[aa, cb & 0xff, cb >> 8]);
        }
        F22b => {
            let cb = w(1)?;
            insn.regs = list(&[aa, cb & 0xff]);
            insn.literal = Some(i64::from((cb >> 8) as u8 as i8));
        }
        F22t => {
            insn.regs = list(&[a, b]);
            insn.target = Some(i32::from(w(1)? as i16));
        }
        F22s => {
            insn.regs = list(&[a, b]);
            insn.literal = Some(i64::from(w(1)? as i16));
        }
        F22c | F22cs => {
            insn.regs = list(&[a, b]);
            insn.index = idx(u32::from(w(1)?));
        }
        F30t => insn.target = Some(join32(w(1)?, w(2)?) as i32),
        F32x => insn.regs = list(&[w(1)?, w(2)?]),
        F31i => {
            insn.regs = list(&[aa]);
            insn.literal = Some(i64::from(join32(w(1)?, w(2)?) as i32));
        }
        F31t => {
            insn.regs = list(&[aa]);
            insn.target = Some(join32(w(1)?, w(2)?) as i32);
        }
        F31c => {
            insn.regs = list(&[aa]);
            insn.index = idx(join32(w(1)?, w(2)?));
        }
        F35c | F35ms | F35mi | F45cc => {
            // A|G|op BBBB F|E|D|C: A registers, vC first and vG fifth.
            let count = b;
            if count > 5 {
                return Err(Bad::RegCount(count as u8));
            }
            let fedc = w(2)?;
            let all = [
                fedc & 0xf,
                (fedc >> 4) & 0xf,
                (fedc >> 8) & 0xf,
                fedc >> 12,
                a,
            ];
            insn.regs = list(all.get(..usize::from(count)).unwrap_or_default());
            insn.index = idx(u32::from(w(1)?));
            if info.format == F45cc {
                insn.index2 = Some(u32::from(w(3)?));
            }
        }
        F3rc | F3rms | F3rmi | F4rcc => {
            // AA|op BBBB CCCC: AA registers from vCCCC.
            insn.regs = Regs::Range {
                first: w(2)?,
                count: aa,
            };
            insn.index = idx(u32::from(w(1)?));
            if info.format == F4rcc {
                insn.index2 = Some(u32::from(w(3)?));
            }
        }
        F51l => {
            insn.regs = list(&[aa]);
            let lo = u64::from(join32(w(1)?, w(2)?));
            let hi = u64::from(join32(w(3)?, w(4)?));
            insn.literal = Some((lo | (hi << 32)) as i64);
        }
    }
    Ok(insn)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use super::super::opcodes::{OPCODES, UNUSED_NAME, is_unused};
    use super::super::testdex::{ClassSpec, CodeSpec, DexSpec, MethodSpec, ProtoSpec};
    use super::*;
    use std::sync::Arc;

    fn bytes_of(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn dec(units: &[u16]) -> Decoded {
        let b = bytes_of(units);
        decode_bytes(&b, 0..b.len(), usize::MAX)
    }

    /// The single instruction `units` decode to, with no notes.
    fn one_op(units: &[u16]) -> Insn {
        let d = dec(units);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(d.insns.len(), 1, "{:?}", d.insns);
        d.insns[0].clone()
    }

    /// One instruction of `format` (with no index kind), as an odex-only
    /// format must be tested: no DEX opcode uses it.
    fn one_fmt(units: &[u16], format: Format) -> Insn {
        let b = bytes_of(units);
        let info = OpInfo {
            name: "test",
            format,
            index: IndexKind::None,
        };
        decode_insn(&Units { bytes: &b }, 0, units[0] as u8, &info).unwrap()
    }

    fn insn(offset: u32, op: u8) -> Insn {
        Insn {
            offset,
            op,
            regs: Regs::None,
            literal: None,
            target: None,
            index: None,
            index2: None,
        }
    }

    fn regs(r: &[u16]) -> Regs {
        Regs::List(r.to_vec())
    }

    fn has_note(d: &Decoded, part: &str) -> bool {
        d.notes.iter().any(|n| n.contains(part))
    }

    #[test]
    fn opcode_table_has_every_named_op() {
        use Format::*;
        // From AOSP "Dalvik bytecode", "Summary of bytecode set".
        let groups: &[(u8, Format, &[&str])] = &[
            (0x00, F10x, &["nop"]),
            (0x01, F12x, &["move"]),
            (0x02, F22x, &["move/from16"]),
            (0x03, F32x, &["move/16"]),
            (0x04, F12x, &["move-wide"]),
            (0x05, F22x, &["move-wide/from16"]),
            (0x06, F32x, &["move-wide/16"]),
            (0x07, F12x, &["move-object"]),
            (0x08, F22x, &["move-object/from16"]),
            (0x09, F32x, &["move-object/16"]),
            (
                0x0a,
                F11x,
                &[
                    "move-result",
                    "move-result-wide",
                    "move-result-object",
                    "move-exception",
                ],
            ),
            (0x0e, F10x, &["return-void"]),
            (0x0f, F11x, &["return", "return-wide", "return-object"]),
            (0x12, F11n, &["const/4"]),
            (0x13, F21s, &["const/16"]),
            (0x14, F31i, &["const"]),
            (0x15, F21h, &["const/high16"]),
            (0x16, F21s, &["const-wide/16"]),
            (0x17, F31i, &["const-wide/32"]),
            (0x18, F51l, &["const-wide"]),
            (0x19, F21h, &["const-wide/high16"]),
            (0x1a, F21c, &["const-string"]),
            (0x1b, F31c, &["const-string/jumbo"]),
            (0x1c, F21c, &["const-class"]),
            (0x1d, F11x, &["monitor-enter", "monitor-exit"]),
            (0x1f, F21c, &["check-cast"]),
            (0x20, F22c, &["instance-of"]),
            (0x21, F12x, &["array-length"]),
            (0x22, F21c, &["new-instance"]),
            (0x23, F22c, &["new-array"]),
            (0x24, F35c, &["filled-new-array"]),
            (0x25, F3rc, &["filled-new-array/range"]),
            (0x26, F31t, &["fill-array-data"]),
            (0x27, F11x, &["throw"]),
            (0x28, F10t, &["goto"]),
            (0x29, F20t, &["goto/16"]),
            (0x2a, F30t, &["goto/32"]),
            (0x2b, F31t, &["packed-switch", "sparse-switch"]),
            (
                0x2d,
                F23x,
                &[
                    "cmpl-float",
                    "cmpg-float",
                    "cmpl-double",
                    "cmpg-double",
                    "cmp-long",
                ],
            ),
            (
                0x32,
                F22t,
                &["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"],
            ),
            (
                0x38,
                F21t,
                &["if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"],
            ),
            (
                0x44,
                F23x,
                &[
                    "aget",
                    "aget-wide",
                    "aget-object",
                    "aget-boolean",
                    "aget-byte",
                    "aget-char",
                    "aget-short",
                    "aput",
                    "aput-wide",
                    "aput-object",
                    "aput-boolean",
                    "aput-byte",
                    "aput-char",
                    "aput-short",
                ],
            ),
            (
                0x52,
                F22c,
                &[
                    "iget",
                    "iget-wide",
                    "iget-object",
                    "iget-boolean",
                    "iget-byte",
                    "iget-char",
                    "iget-short",
                    "iput",
                    "iput-wide",
                    "iput-object",
                    "iput-boolean",
                    "iput-byte",
                    "iput-char",
                    "iput-short",
                ],
            ),
            (
                0x60,
                F21c,
                &[
                    "sget",
                    "sget-wide",
                    "sget-object",
                    "sget-boolean",
                    "sget-byte",
                    "sget-char",
                    "sget-short",
                    "sput",
                    "sput-wide",
                    "sput-object",
                    "sput-boolean",
                    "sput-byte",
                    "sput-char",
                    "sput-short",
                ],
            ),
            (
                0x6e,
                F35c,
                &[
                    "invoke-virtual",
                    "invoke-super",
                    "invoke-direct",
                    "invoke-static",
                    "invoke-interface",
                ],
            ),
            (
                0x74,
                F3rc,
                &[
                    "invoke-virtual/range",
                    "invoke-super/range",
                    "invoke-direct/range",
                    "invoke-static/range",
                    "invoke-interface/range",
                ],
            ),
            (
                0x7b,
                F12x,
                &[
                    "neg-int",
                    "not-int",
                    "neg-long",
                    "not-long",
                    "neg-float",
                    "neg-double",
                    "int-to-long",
                    "int-to-float",
                    "int-to-double",
                    "long-to-int",
                    "long-to-float",
                    "long-to-double",
                    "float-to-int",
                    "float-to-long",
                    "float-to-double",
                    "double-to-int",
                    "double-to-long",
                    "double-to-float",
                    "int-to-byte",
                    "int-to-char",
                    "int-to-short",
                ],
            ),
            (
                0x90,
                F23x,
                &[
                    "add-int",
                    "sub-int",
                    "mul-int",
                    "div-int",
                    "rem-int",
                    "and-int",
                    "or-int",
                    "xor-int",
                    "shl-int",
                    "shr-int",
                    "ushr-int",
                    "add-long",
                    "sub-long",
                    "mul-long",
                    "div-long",
                    "rem-long",
                    "and-long",
                    "or-long",
                    "xor-long",
                    "shl-long",
                    "shr-long",
                    "ushr-long",
                    "add-float",
                    "sub-float",
                    "mul-float",
                    "div-float",
                    "rem-float",
                    "add-double",
                    "sub-double",
                    "mul-double",
                    "div-double",
                    "rem-double",
                ],
            ),
            (
                0xb0,
                F12x,
                &[
                    "add-int/2addr",
                    "sub-int/2addr",
                    "mul-int/2addr",
                    "div-int/2addr",
                    "rem-int/2addr",
                    "and-int/2addr",
                    "or-int/2addr",
                    "xor-int/2addr",
                    "shl-int/2addr",
                    "shr-int/2addr",
                    "ushr-int/2addr",
                    "add-long/2addr",
                    "sub-long/2addr",
                    "mul-long/2addr",
                    "div-long/2addr",
                    "rem-long/2addr",
                    "and-long/2addr",
                    "or-long/2addr",
                    "xor-long/2addr",
                    "shl-long/2addr",
                    "shr-long/2addr",
                    "ushr-long/2addr",
                    "add-float/2addr",
                    "sub-float/2addr",
                    "mul-float/2addr",
                    "div-float/2addr",
                    "rem-float/2addr",
                    "add-double/2addr",
                    "sub-double/2addr",
                    "mul-double/2addr",
                    "div-double/2addr",
                    "rem-double/2addr",
                ],
            ),
            (
                0xd0,
                F22s,
                &[
                    "add-int/lit16",
                    "rsub-int",
                    "mul-int/lit16",
                    "div-int/lit16",
                    "rem-int/lit16",
                    "and-int/lit16",
                    "or-int/lit16",
                    "xor-int/lit16",
                ],
            ),
            (
                0xd8,
                F22b,
                &[
                    "add-int/lit8",
                    "rsub-int/lit8",
                    "mul-int/lit8",
                    "div-int/lit8",
                    "rem-int/lit8",
                    "and-int/lit8",
                    "or-int/lit8",
                    "xor-int/lit8",
                    "shl-int/lit8",
                    "shr-int/lit8",
                    "ushr-int/lit8",
                ],
            ),
            (0xfa, F45cc, &["invoke-polymorphic"]),
            (0xfb, F4rcc, &["invoke-polymorphic/range"]),
            (0xfc, F35c, &["invoke-custom"]),
            (0xfd, F3rc, &["invoke-custom/range"]),
            (0xfe, F21c, &["const-method-handle", "const-method-type"]),
        ];
        // Unused in a DEX file: 3e..43, 73, 79..7a, e3..f9 (all `10x`).
        let mut expected: Vec<(u8, &str, Format)> =
            (0..=255u8).map(|op| (op, UNUSED_NAME, F10x)).collect();
        let mut named = 0;
        for (start, format, names) in groups {
            for (i, name) in names.iter().enumerate() {
                let op = start + i as u8;
                assert_eq!(expected[op as usize].1, UNUSED_NAME, "{op:#04x} twice");
                expected[op as usize] = (op, name, *format);
                named += 1;
            }
        }
        assert_eq!(named, 256 - 6 - 1 - 2 - 23);
        for (op, name, format) in expected {
            let info = &OPCODES[op as usize];
            assert_eq!((info.name, info.format), (name, format), "{op:#04x}");
            assert_eq!(is_unused(op), name == UNUSED_NAME, "{op:#04x}");
        }
        // The index each kind of instruction names.
        let idx = |op: u8| OPCODES[op as usize].index;
        assert_eq!(idx(0x1a), IndexKind::String);
        assert_eq!(idx(0x1b), IndexKind::String);
        for op in [0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25] {
            assert_eq!(idx(op), IndexKind::Type, "{op:#04x}");
        }
        for op in 0x52..=0x6d {
            assert_eq!(idx(op), IndexKind::Field, "{op:#04x}");
        }
        for op in (0x6e..=0x72).chain(0x74..=0x78) {
            assert_eq!(idx(op), IndexKind::Method, "{op:#04x}");
        }
        assert_eq!(idx(0xfa), IndexKind::MethodAndProto);
        assert_eq!(idx(0xfb), IndexKind::MethodAndProto);
        assert_eq!(idx(0xfc), IndexKind::CallSite);
        assert_eq!(idx(0xfd), IndexKind::CallSite);
        assert_eq!(idx(0xfe), IndexKind::MethodHandle);
        assert_eq!(idx(0xff), IndexKind::Proto);
        assert_eq!(idx(0x00), IndexKind::None);
    }

    #[test]
    fn decodes_format_10x() {
        assert_eq!(one_op(&[0x000e]), insn(0, 0x0e));
    }

    #[test]
    fn decodes_format_12x() {
        // move v1, v2
        let i = one_op(&[0x2101]);
        assert_eq!((i.op, i.regs), (0x01, regs(&[1, 2])));
    }

    #[test]
    fn decodes_format_11n() {
        // const/4 v3, #-2
        let i = one_op(&[0xe312]);
        assert_eq!((i.regs, i.literal), (regs(&[3]), Some(-2)));
        assert_eq!(one_op(&[0x7012]).literal, Some(7));
    }

    #[test]
    fn decodes_format_11x() {
        // move-result v200
        assert_eq!(one_op(&[0xc80a]).regs, regs(&[200]));
    }

    #[test]
    fn decodes_format_10t() {
        // goto -3
        let i = one_op(&[0xfd28]);
        assert_eq!((i.regs, i.target), (Regs::None, Some(-3)));
    }

    #[test]
    fn decodes_format_20t() {
        assert_eq!(one_op(&[0x0029, 0x1234]).target, Some(0x1234));
        assert_eq!(one_op(&[0x0029, 0x8000]).target, Some(-32768));
    }

    #[test]
    fn decodes_format_20bc() {
        let i = one_fmt(&[0x05ed, 0x0007], Format::F20bc);
        assert_eq!(i.literal, Some(5));
        assert_eq!(i.index, Some((IndexKind::None, 7)));
        assert_eq!(i.regs, Regs::None);
    }

    #[test]
    fn decodes_format_22x() {
        // move/from16 v1, v300
        assert_eq!(one_op(&[0x0102, 300]).regs, regs(&[1, 300]));
    }

    #[test]
    fn decodes_format_21t() {
        // if-eqz v4, -2
        let i = one_op(&[0x0438, 0xfffe]);
        assert_eq!((i.regs, i.target), (regs(&[4]), Some(-2)));
    }

    #[test]
    fn decodes_format_21s() {
        // const/16 v1, #-1
        let i = one_op(&[0x0113, 0xffff]);
        assert_eq!((i.regs, i.literal), (regs(&[1]), Some(-1)));
    }

    #[test]
    fn decodes_format_21h() {
        // const/high16 v0, #0x12340000
        let i = one_op(&[0x0015, 0x1234]);
        assert_eq!((i.regs, i.literal), (regs(&[0]), Some(0x1234_0000)));
    }

    #[test]
    fn decodes_format_21c() {
        // const-string v0, string@0x1234
        let i = one_op(&[0x001a, 0x1234]);
        assert_eq!(i.regs, regs(&[0]));
        assert_eq!(i.index, Some((IndexKind::String, 0x1234)));
        // sget-object v2, field@9
        assert_eq!(one_op(&[0x0262, 9]).index, Some((IndexKind::Field, 9)));
    }

    #[test]
    fn decodes_format_23x() {
        // add-int v1, v2, v3
        assert_eq!(one_op(&[0x0190, 0x0302]).regs, regs(&[1, 2, 3]));
    }

    #[test]
    fn decodes_format_22b() {
        // add-int/lit8 v1, v2, #-1
        let i = one_op(&[0x01d8, 0xff02]);
        assert_eq!((i.regs, i.literal), (regs(&[1, 2]), Some(-1)));
    }

    #[test]
    fn decodes_format_22t() {
        // if-eq v1, v2, +5
        let i = one_op(&[0x2132, 0x0005]);
        assert_eq!((i.regs, i.target), (regs(&[1, 2]), Some(5)));
    }

    #[test]
    fn decodes_format_22s() {
        // add-int/lit16 v1, v2, #-2
        let i = one_op(&[0x21d0, 0xfffe]);
        assert_eq!((i.regs, i.literal), (regs(&[1, 2]), Some(-2)));
    }

    #[test]
    fn decodes_format_22c() {
        // iget v1, v2, field@7
        let i = one_op(&[0x2152, 0x0007]);
        assert_eq!(i.regs, regs(&[1, 2]));
        assert_eq!(i.index, Some((IndexKind::Field, 7)));
    }

    #[test]
    fn decodes_format_22cs() {
        let i = one_fmt(&[0x21e3, 0x0007], Format::F22cs);
        assert_eq!(i.regs, regs(&[1, 2]));
        assert_eq!(i.index, Some((IndexKind::None, 7)));
    }

    #[test]
    fn decodes_format_30t() {
        assert_eq!(one_op(&[0x002a, 0x0000, 0x8000]).target, Some(i32::MIN));
        assert_eq!(one_op(&[0x002a, 0x5678, 0x1234]).target, Some(0x1234_5678));
    }

    #[test]
    fn decodes_format_32x() {
        assert_eq!(
            one_op(&[0x0003, 0x0102, 0x0304]).regs,
            regs(&[0x102, 0x304])
        );
    }

    #[test]
    fn decodes_format_31i() {
        let i = one_op(&[0x0114, 0x5678, 0x1234]);
        assert_eq!((i.regs, i.literal), (regs(&[1]), Some(0x1234_5678)));
    }

    #[test]
    fn decodes_format_31t() {
        // packed-switch v1, +4; nop; an empty packed-switch payload.
        let d = dec(&[0x012b, 0x0004, 0x0000, 0x0000, 0x0100, 0, 0, 0]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(d.insns.len(), 2);
        assert_eq!(
            (d.insns[0].regs.clone(), d.insns[0].target),
            (regs(&[1]), Some(4))
        );
        assert_eq!(d.insns[1], insn(3, 0x00));
        assert_eq!(
            d.payloads.get(&4),
            Some(&Payload::PackedSwitch {
                first_key: 0,
                targets: vec![]
            })
        );
    }

    #[test]
    fn decodes_format_31c() {
        let i = one_op(&[0x021b, 0x2345, 0x0001]);
        assert_eq!(i.regs, regs(&[2]));
        assert_eq!(i.index, Some((IndexKind::String, 0x1_2345)));
    }

    #[test]
    fn decodes_format_35c() {
        // invoke-virtual {v1, v2, v3, v4, v5}, method@0x10
        let i = one_op(&[0x556e, 0x0010, 0x4321]);
        assert_eq!(i.regs, regs(&[1, 2, 3, 4, 5]));
        assert_eq!(i.index, Some((IndexKind::Method, 0x10)));
        assert_eq!(i.index2, None);
        // invoke-static {v1, v2}: unused nibbles ignored.
        assert_eq!(one_op(&[0x2f71, 0x0010, 0xff21]).regs, regs(&[1, 2]));
        // invoke-static {}
        assert_eq!(one_op(&[0x0071, 0x0010, 0x0000]).regs, regs(&[]));
        // filled-new-array {v0}, type@3
        assert_eq!(
            one_op(&[0x1024, 0x0003, 0x0000]).index,
            Some((IndexKind::Type, 3))
        );
        // A count over five is noted, not decoded.
        let d = dec(&[0x606e, 0x0010, 0x4321, 0x000e]);
        assert_eq!(d.insns, vec![insn(3, 0x0e)]);
        assert!(has_note(&d, "register count 6 at 0x0000"), "{:?}", d.notes);
    }

    #[test]
    fn decodes_format_35ms() {
        let i = one_fmt(&[0x31e9, 0x0004, 0x0321], Format::F35ms);
        assert_eq!(i.regs, regs(&[1, 2, 3]));
        assert_eq!(i.index, Some((IndexKind::None, 4)));
    }

    #[test]
    fn decodes_format_35mi() {
        let i = one_fmt(&[0x10ee, 0x0004, 0x0009], Format::F35mi);
        assert_eq!(i.regs, regs(&[9]));
        assert_eq!(i.index, Some((IndexKind::None, 4)));
    }

    #[test]
    fn decodes_format_3rc() {
        // invoke-static/range {v10 .. v12}, method@3
        let i = one_op(&[0x0377, 0x0003, 0x000a]);
        assert_eq!(
            i.regs,
            Regs::Range {
                first: 10,
                count: 3
            }
        );
        assert_eq!(i.index, Some((IndexKind::Method, 3)));
    }

    #[test]
    fn decodes_format_3rms() {
        let i = one_fmt(&[0x02f8, 0x0005, 0x0001], Format::F3rms);
        assert_eq!(i.regs, Regs::Range { first: 1, count: 2 });
        assert_eq!(i.index, Some((IndexKind::None, 5)));
    }

    #[test]
    fn decodes_format_3rmi() {
        let i = one_fmt(&[0x00ef, 0x0005, 0x0001], Format::F3rmi);
        assert_eq!(i.regs, Regs::Range { first: 1, count: 0 });
        assert_eq!(i.index, Some((IndexKind::None, 5)));
    }

    #[test]
    fn decodes_format_45cc() {
        // invoke-polymorphic {v1, v2}, meth@4, proto@5
        let i = one_op(&[0x20fa, 0x0004, 0x0021, 0x0005]);
        assert_eq!(i.regs, regs(&[1, 2]));
        assert_eq!(i.index, Some((IndexKind::MethodAndProto, 4)));
        assert_eq!(i.index2, Some(5));
    }

    #[test]
    fn decodes_format_4rcc() {
        let i = one_op(&[0x03fb, 0x0004, 0x000a, 0x0005]);
        assert_eq!(
            i.regs,
            Regs::Range {
                first: 10,
                count: 3
            }
        );
        assert_eq!(i.index, Some((IndexKind::MethodAndProto, 4)));
        assert_eq!(i.index2, Some(5));
    }

    #[test]
    fn decodes_format_51l() {
        let i = one_op(&[0x0118, 0x0001, 0x0000, 0x0000, 0x8000]);
        assert_eq!(i.regs, regs(&[1]));
        assert_eq!(i.literal, Some(0x8000_0000_0000_0001_u64 as i64));
    }

    #[test]
    fn packed_switch_payload_decodes() {
        // packed-switch v0, +4; nop; payload { first_key -2, targets 5, -6 }
        let d = dec(&[
            0x002b, 0x0004, 0x0000, 0x0000, 0x0100, 2, 0xfffe, 0xffff, 5, 0, 0xfffa, 0xffff,
        ]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(d.insns.len(), 2);
        assert_eq!(
            d.payloads,
            BTreeMap::from([(
                4,
                Payload::PackedSwitch {
                    first_key: -2,
                    targets: vec![5, -6]
                }
            )])
        );
    }

    #[test]
    fn sparse_switch_payload_decodes() {
        let d = dec(&[
            0x002c, 0x0004, 0x0000, 0x0000, 0x0200, 2, 1, 0, 0, 1, 7, 0, 0xffff, 0xffff,
        ]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(
            d.payloads,
            BTreeMap::from([(
                4,
                Payload::SparseSwitch {
                    keys: vec![1, 0x1_0000],
                    targets: vec![7, -1]
                }
            )])
        );
    }

    #[test]
    fn fill_array_payload_decodes() {
        // fill-array-data v0, +4; nop; width 2, three elements.
        let d = dec(&[
            0x0026, 0x0004, 0x0000, 0x0000, 0x0300, 2, 3, 0, 0x1111, 0x2222, 0x3333,
        ]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(
            d.payloads,
            BTreeMap::from([(
                4,
                Payload::FillArray {
                    width: 2,
                    data: 16..22
                }
            )])
        );
        // An odd byte count is padded to a whole unit.
        let d = dec(&[
            0x0026, 0x0004, 0x0000, 0x0000, 0x0300, 1, 3, 0, 0x0201, 0x0003,
        ]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(
            d.payloads.get(&4),
            Some(&Payload::FillArray {
                width: 1,
                data: 16..19
            })
        );
        // The range is in the file's bytes, past the code item's start.
        let mut file = vec![0xaa; 10];
        file.extend(bytes_of(&[
            0x0026, 0x0004, 0x0000, 0x0000, 0x0300, 1, 1, 0, 0x0007,
        ]));
        let d = decode_bytes(&file, 10..file.len(), usize::MAX);
        assert_eq!(
            d.payloads.get(&4),
            Some(&Payload::FillArray {
                width: 1,
                data: 26..27
            })
        );
        assert_eq!(file[26], 7);
    }

    #[test]
    fn payload_overlapping_instructions_noted() {
        // const/16 at 3 covers unit 4, where the switch's payload starts.
        let d = dec(&[
            0x002b, 0x0004, 0x0000, // packed-switch v0, +4
            0x0013, 0x0100, // const/16 v0, #0x100
            0x0001, // move v0, v0 (the payload's size, 1)
            0x0000, 0x0000, // first_key 0
            0x000e, 0x0000, // target 14
        ]);
        assert!(
            has_note(&d, "Payload at 0x0004 overlaps instructions"),
            "{:?}",
            d.notes
        );
        assert_eq!(d.notes.len(), 1, "{:?}", d.notes);
        assert_eq!(
            d.payloads,
            BTreeMap::from([(
                4,
                Payload::PackedSwitch {
                    first_key: 0,
                    targets: vec![14]
                }
            )])
        );
        // The sweep's instructions stay as they were.
        assert_eq!(d.insns.len(), 7);
    }

    #[test]
    fn shared_payload_decoded_once() {
        let d = dec(&[
            0x002b, 0x0006, 0x0000, // packed-switch v0, +6
            0x012b, 0x0003, 0x0000, // packed-switch v1, +3
            0x0100, 1, 0, 0, 2, 0,
        ]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(d.insns.len(), 2);
        assert_eq!(d.payloads.len(), 1);
        // Both switches overlapping one payload: one note.
        let d = dec(&[
            0x002b, 0x0004, 0x0000, 0x0013, 0x0100, 0x0001, 0, 0, 0x000e, 0, // as above
            0x002b, 0xfffa, 0xffff, // packed-switch v0, -6 (to 4)
        ]);
        assert_eq!(d.payloads.len(), 1);
        assert_eq!(d.notes.len(), 1, "{:?}", d.notes);
        // A switch naming a payload of another kind is noted.
        let d = dec(&[0x002c, 0x0004, 0x0000, 0x0000, 0x0100, 0, 0, 0]);
        assert!(
            has_note(&d, "isn't a sparse-switch payload"),
            "{:?}",
            d.notes
        );
    }

    #[test]
    fn misaligned_payload_is_malformed() {
        let d = dec(&[0x002b, 0x0003, 0x0000, 0x0100, 0, 0, 0, 0x000e]);
        assert!(has_note(&d, "misaligned"), "{:?}", d.notes);
        assert!(has_note(&d, "0x0003"), "{:?}", d.notes);
    }

    #[test]
    fn payload_past_end_is_malformed() {
        let d = dec(&[0x002b, 0x0010, 0x0000, 0x000e]);
        assert!(has_note(&d, "past the end"), "{:?}", d.notes);
        assert!(d.payloads.is_empty());
        // Backwards past the start too.
        let d = dec(&[0x000e, 0x002b, 0xfff0, 0xffff]);
        assert!(has_note(&d, "past the end"), "{:?}", d.notes);
        // And i32::MIN, which no offset can reach.
        let d = dec(&[0x0026, 0x0000, 0x8000]);
        assert!(has_note(&d, "past the end"), "{:?}", d.notes);
    }

    #[test]
    fn switch_size_over_units_left_is_malformed() {
        for ident in [0x0100, 0x0200, 0x0300] {
            let op = match ident {
                0x0100 => 0x2b,
                0x0200 => 0x2c,
                _ => 0x26,
            };
            // Size 16 (packed: 36 units, sparse: 66, fill width 16: 132),
            // with four units left.
            let d = dec(&[op, 0x0004, 0x0000, 0x0000, ident, 0x0010, 0x0010, 0]);
            assert!(has_note(&d, "past the end"), "{ident:#x} {:?}", d.notes);
            assert!(d.payloads.is_empty(), "{ident:#x}");
            assert!(d.notes.len() <= 2, "{:?}", d.notes);
        }
        // A fill-array-data payload of 2^32-1 elements of width 0xffff.
        let d = dec(&[
            0x0026, 0x0004, 0x0000, 0x0000, 0x0300, 0xffff, 0xffff, 0xffff,
        ]);
        assert!(has_note(&d, "past the end"), "{:?}", d.notes);
        // An element width other than 1, 2, 4 or 8.
        let d = dec(&[0x0026, 0x0004, 0x0000, 0x0000, 0x0300, 3, 1, 0, 0, 0]);
        assert!(has_note(&d, "element width 3"), "{:?}", d.notes);
        assert!(d.payloads.is_empty());
    }

    #[test]
    fn unused_opcodes_become_notes() {
        let d = dec(&[0x003e, 0x000e, 0x00e3]);
        assert_eq!(d.insns, vec![insn(1, 0x0e)]);
        assert_eq!(
            d.notes,
            vec![
                "Unused opcode 0x3e at 0x0000".to_string(),
                "Unused opcode 0xe3 at 0x0002".to_string()
            ]
        );
        for op in (0..=255u8).filter(|op| is_unused(*op)) {
            let d = dec(&[u16::from(op) | 0xff00, 0x000e]);
            assert_eq!(d.insns, vec![insn(1, 0x0e)], "{op:#04x}");
            assert_eq!(d.notes, vec![format!("Unused opcode {op:#04x} at 0x0000")]);
        }
        // Notes past the cap are counted, not kept.
        let d = dec(&vec![0x003e; 1000]);
        assert_eq!(d.notes.len(), MAX_DECODE_NOTES + 1);
        assert_eq!(
            d.notes.last().unwrap(),
            &format!("… and {} more notes", 1000 - MAX_DECODE_NOTES)
        );
    }

    #[test]
    fn truncated_last_insn_noted() {
        let d = dec(&[0x000e, 0x0013]);
        assert_eq!(d.insns, vec![insn(0, 0x0e)]);
        assert_eq!(d.notes, vec!["Truncated instruction at 0x0001".to_string()]);
        let d = dec(&[0x0018, 0, 0, 0]);
        assert!(d.insns.is_empty());
        assert_eq!(d.notes, vec!["Truncated instruction at 0x0000".to_string()]);
        // An odd byte at the end is not a unit.
        let mut b = bytes_of(&[0x000e]);
        b.push(0x12);
        let d = decode_bytes(&b, 0..b.len(), usize::MAX);
        assert_eq!(d.insns, vec![insn(0, 0x0e)]);
        assert!(has_note(&d, "odd"), "{:?}", d.notes);
        // A range outside the bytes decodes nothing, with a note.
        let d = decode_bytes(&b, 2..10, usize::MAX);
        assert!(d.insns.is_empty() && !d.notes.is_empty());
    }

    #[test]
    fn insns_size_over_cap_decodes_first_65536() {
        let d = dec(&vec![0x000e; 70_000]);
        assert_eq!(d.insns.len(), MAX_INSNS_PER_METHOD);
        assert!(d.more);
        assert_eq!(d.insns.last().unwrap().offset, 65_535);
        let d = dec(&vec![0x000e; 65_536]);
        assert_eq!(d.insns.len(), MAX_INSNS_PER_METHOD);
        assert!(!d.more);
        let b = bytes_of(&[0x000e; 20]);
        let d = decode_bytes(&b, 0..b.len(), 10);
        assert_eq!(d.insns.len(), 10);
        assert!(d.more);
        // Unused opcodes count against the cap as well.
        let d = dec(&vec![0x003e; 70_000]);
        assert!(d.more);
    }

    #[test]
    fn wide_literals_sign_extend() {
        // const-wide/high16 v0, #0x8000000000000000
        assert_eq!(one_op(&[0x0019, 0x8000]).literal, Some(i64::MIN));
        assert_eq!(
            one_op(&[0x0019, 0x4000]).literal,
            Some(0x4000_0000_0000_0000)
        );
        // const/high16 v0, #0x80000000 (an int)
        assert_eq!(one_op(&[0x0015, 0x8000]).literal, Some(i64::from(i32::MIN)));
        // const/16 and const-wide/16 (21s)
        assert_eq!(one_op(&[0x0013, 0x8000]).literal, Some(-32768));
        assert_eq!(one_op(&[0x0016, 0xfffe]).literal, Some(-2));
        // const-wide/32 (31i)
        assert_eq!(one_op(&[0x0017, 0xffff, 0xffff]).literal, Some(-1));
        // const-wide (51l)
        assert_eq!(
            one_op(&[0x0018, 0xffff, 0xffff, 0xffff, 0xffff]).literal,
            Some(-1)
        );
        assert_eq!(
            one_op(&[0x0018, 0x3210, 0x7654, 0xba98, 0x7edc]).literal,
            Some(0x7edc_ba98_7654_3210)
        );
    }

    #[test]
    fn allsafe_like_method_roundtrip() {
        let units = vec![
            0x001a, 0x0001, // const-string v0, string@1
            0x206e, 0x0000, 0x0002, // invoke-virtual {v2, v0}, method@0
            0x010c, // move-result-object v1
            0x0138, 0x0003, // if-eqz v1, +3
            0x0228, // goto +2
            0x000e, // return-void
            0x000e, // return-void
        ];
        let spec = DexSpec {
            strings: ["LA;", "V", "check", "s3cr3t"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            types: vec![0, 1],
            protos: vec![ProtoSpec {
                shorty: 1,
                ret: 1,
                params: vec![],
            }],
            methods: vec![(0, 0, 2)],
            classes: vec![ClassSpec {
                class: 0,
                direct_methods: vec![MethodSpec {
                    method: 0,
                    access: 1,
                    code: Some(CodeSpec {
                        registers: 3,
                        ins: 1,
                        outs: 2,
                        insns: units,
                        ..CodeSpec::default()
                    }),
                }],
                ..ClassSpec::default()
            }],
            ..DexSpec::default()
        };
        let bytes: Arc<[u8]> = spec.write().into();
        let dexes = super::super::parse_dex(bytes).unwrap();
        let d = &dexes[0];
        let class = d.class_def(0).unwrap();
        let off = class.data.as_ref().unwrap().direct_methods[0].code_off;
        let code = d.code_item(off).unwrap();
        let got = decode_method(d, &code, usize::MAX);
        let mut want = vec![
            Insn {
                regs: regs(&[0]),
                index: Some((IndexKind::String, 1)),
                ..insn(0, 0x1a)
            },
            Insn {
                regs: regs(&[2, 0]),
                index: Some((IndexKind::Method, 0)),
                ..insn(2, 0x6e)
            },
            Insn {
                regs: regs(&[1]),
                ..insn(5, 0x0c)
            },
            Insn {
                regs: regs(&[1]),
                target: Some(3),
                ..insn(6, 0x38)
            },
            Insn {
                target: Some(2),
                ..insn(8, 0x28)
            },
        ];
        want.push(insn(9, 0x0e));
        want.push(insn(10, 0x0e));
        assert_eq!(
            got,
            Decoded {
                insns: want,
                ..Decoded::default()
            }
        );
        let names: Vec<&str> = got
            .insns
            .iter()
            .map(|i| OPCODES[i.op as usize].name)
            .collect();
        assert_eq!(
            names,
            [
                "const-string",
                "invoke-virtual",
                "move-result-object",
                "if-eqz",
                "goto",
                "return-void",
                "return-void"
            ]
        );
    }

    #[test]
    fn dead_bad_width_payload_does_not_hide_later_code() {
        // goto +5 over a fill-array payload of width 3 and no elements (ART
        // sizes it as 4 units and never checks the width of a payload
        // nothing names), then return-void.
        let d = dec(&[0x0528, 0x0300, 3, 0, 0, 0x000e]);
        assert_eq!(
            d.insns,
            vec![
                Insn {
                    target: Some(5),
                    ..insn(0, 0x28)
                },
                insn(5, 0x0e)
            ]
        );
        assert_eq!(
            d.notes,
            vec!["Payload at 0x0001: bad element width 3".to_string()]
        );
        assert!(d.payloads.is_empty());
        // With an element: 4 + ceil(3 / 2) = 6 units.
        let d = dec(&[0x0728, 0x0300, 3, 1, 0, 0xaaaa, 0xbbbb, 0x000e]);
        assert_eq!(d.insns.last(), Some(&insn(7, 0x0e)));
        assert_eq!(d.insns.len(), 2);
        assert_eq!(d.notes.len(), 1, "{:?}", d.notes);
        // Width 0: an extent of 4 units.
        let d = dec(&[0x0300, 0, 9, 0, 0x000e]);
        assert_eq!(d.insns, vec![insn(4, 0x0e)]);
        assert!(has_note(&d, "element width 0"), "{:?}", d.notes);
        // An extent past the end still ends the sweep: what follows is the
        // payload's, and ART rejects the method.
        let d = dec(&[0x0300, 1, 100, 0, 0x000e]);
        assert!(d.insns.is_empty());
        assert!(has_note(&d, "past the end"), "{:?}", d.notes);
    }

    #[test]
    fn sweep_budget_error_does_not_hide_later_code() {
        // A packed-switch payload (6 units) and a fill-array one (5 units)
        // with no budget left: each is noted and skipped whole.
        let b = bytes_of(&[
            0x0100, 1, 0, 0, 5, 0, 0x000e, 0x0300, 1, 1, 0, 0x0007, 0x000e,
        ]);
        let d = decode_with_budget(&b, 0..b.len(), usize::MAX, Some(0));
        assert_eq!(d.insns, vec![insn(6, 0x0e), insn(12, 0x0e)]);
        assert_eq!(d.notes.len(), 2, "{:?}", d.notes);
        assert!(
            d.notes.iter().all(|n| n.contains("budget")),
            "{:?}",
            d.notes
        );
        assert!(d.payloads.is_empty());
    }

    #[test]
    fn sweep_resumes_after_a_payload() {
        // An empty packed-switch payload, then const/16 v0, #5; return-void.
        let d = dec(&[0x0100, 0, 0, 0, 0x0013, 0x0005, 0x000e]);
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        assert_eq!(d.payloads.len(), 1);
        assert_eq!(
            d.insns,
            vec![
                Insn {
                    regs: regs(&[0]),
                    literal: Some(5),
                    ..insn(4, 0x13)
                },
                insn(6, 0x0e)
            ]
        );
    }

    #[test]
    fn overlapping_payloads_stay_within_the_budget() {
        // 20 000 sparse-switches, each naming another even unit inside a
        // run of back-to-back 512-entry sparse payloads: decoding each one
        // would be 10 M entries; the budget stops it.
        let switches = 20_000usize;
        let region = 41_000usize;
        let start = switches * 3;
        let mut units = Vec::with_capacity(start + region);
        for k in 0..switches {
            let at = k * 3;
            let t = (start + 2 + 2 * k) as i64 - at as i64;
            units.extend([0x002c, t as u16, (t >> 16) as u16]);
        }
        units.extend(std::iter::repeat_n(0x0200u16, region));
        let d = dec(&units);
        let entries: usize = d
            .payloads
            .values()
            .map(|p| match p {
                Payload::SparseSwitch { keys, .. } => keys.len(),
                _ => 0,
            })
            .sum();
        assert!(entries <= units.len() + MAX_PAYLOAD_ENTRIES, "{entries}");
        assert!(
            has_note(&d, "budget"),
            "{:?}",
            &d.notes[..d.notes.len().min(3)]
        );
    }

    /// xorshift64, so the inputs are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn random_units_never_panic() {
        let mut rng = Rng(0x05ee_dda1_u64);
        for _ in 0..50_000 {
            let len = rng.below(513);
            let mut units = Vec::with_capacity(len);
            while units.len() < len {
                match rng.below(8) {
                    // A switch or fill-array-data with a target near the
                    // method's units (often a payload, often not).
                    0 => {
                        let op = [0x26u16, 0x2b, 0x2c][rng.below(3)];
                        let t = rng.below(2 * len + 8) as i64 - len as i64 - 4;
                        units.extend([
                            op | ((rng.below(256) as u16) << 8),
                            t as u16,
                            (t >> 16) as u16,
                        ]);
                    }
                    // A payload header with a small or huge size.
                    1 => {
                        units.push([0x0100u16, 0x0200, 0x0300][rng.below(3)]);
                        let size = if rng.below(2) == 0 {
                            rng.below(8) as u16
                        } else {
                            rng.next() as u16
                        };
                        units.push(size);
                    }
                    _ => units.push(rng.next() as u16),
                }
            }
            units.truncate(len);
            let b = bytes_of(&units);
            let max = if rng.below(4) == 0 {
                rng.below(64)
            } else {
                usize::MAX
            };
            let d = decode_bytes(&b, 0..b.len(), max);
            assert!(d.insns.len() <= max.min(MAX_INSNS_PER_METHOD));
            assert!(d.notes.len() <= MAX_DECODE_NOTES + 1);
            assert!(d.insns.windows(2).all(|w| w[0].offset < w[1].offset));
            for i in &d.insns {
                assert!((i.offset as usize) < len);
                if let Regs::List(r) = &i.regs {
                    assert!(r.len() <= 5);
                }
            }
            for n in &d.notes {
                assert!(!n.chars().any(char::is_control), "{n:?}");
            }
            for (at, p) in &d.payloads {
                assert!((*at as usize) < len);
                if let Payload::FillArray { data, .. } = p {
                    assert!(data.end <= b.len());
                }
            }
        }
    }
}
