//! The encoder: one [`MethodAst`] into code units, tries, handlers and
//! debug lines. Instructions are sized from their formats (`const-string`
//! by its final string index), payloads go after the last instruction in
//! the order they are written (each 4-byte aligned with a `nop`), labels
//! are resolved to unit offsets, and every check of D19.2 is made here, so
//! an AST built by hand is checked as one read from text. Branches are
//! never widened: the user picks `goto/16` or `goto/32`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{
    CallSiteAst, CodeIr, CodeItemAst, CodeLine, Errors, HandlerIr, IdResolver, InsnAst,
    MAX_ASM_REGISTERS, MAX_ASM_UNITS, MAX_LABELS, MethodAst, MethodHandleAst, RefAst, Reg,
    RegCount, RegsAst, SmaliError, TryIr, excerpt,
};
use crate::dex::{Format, IndexKind, op_info};

/// Most work (catch entries visited over every range piece) one method's
/// tries may cost, so overlapping `.catch` lines can't make it slow.
const MAX_TRY_WORK: usize = 1 << 22;
/// Most try blocks a code item holds (`tries_size` is 16 bits).
const MAX_TRIES: usize = 65_535;

/// An id resolver that answers 0 for everything: `parse_class` checks a
/// method's layout with it before the DEX writer has made the ids.
pub(super) struct PlaceholderIds;

impl IdResolver for PlaceholderIds {
    fn string(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn type_(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn field(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn method(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn proto(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn call_site(&self, _: &CallSiteAst) -> Option<u32> {
        Some(0)
    }
    fn method_handle(&self, _: &MethodHandleAst) -> Option<u32> {
        Some(0)
    }
}

/// Where a label is: the instruction after it (its ordinal; the count of
/// instructions for none), and the payload it stands before, if any.
#[derive(Clone, Copy)]
struct Place {
    next: usize,
    payload: Option<usize>,
}

/// An instruction being encoded.
struct Item<'a> {
    ast: &'a InsnAst,
    line: u32,
    col: u32,
    op: u8,
    offset: u32,
    index: Option<u32>,
    index2: Option<u32>,
}

/// A payload being encoded.
struct PayloadItem<'a> {
    item: &'a CodeItemAst,
    line: u32,
    col: u32,
    offset: u32,
    users: Vec<usize>,
}

fn reg_text(r: Reg) -> String {
    match r {
        Reg::V(n) => format!("v{n}"),
        Reg::P(n) => format!("p{n}"),
    }
}

/// Assembles one method. Runs after the DEX writer has interned every id,
/// so `const-string` sizing knows the final index. Errors name their line
/// and column; at most `MAX_ERRORS` are returned.
pub fn encode_method(m: &MethodAst, ids: &dyn IdResolver) -> Result<CodeIr, Vec<SmaliError>> {
    let mut errs = Errors::default();
    let Some(regs) = m.regs else {
        errs.push(
            m.line,
            None,
            "This method has no code (no .registers or .locals line)",
        );
        return Err(errs.list);
    };
    let this = u32::from(!m.is_static());
    let ins = m.proto.param_words().saturating_add(this);
    let registers = match regs {
        RegCount::Registers(n) => n,
        RegCount::Locals(n) => n.saturating_add(ins),
    };
    if registers > MAX_ASM_REGISTERS {
        errs.push(
            m.line,
            None,
            format!("This method needs {registers} registers; at most 65,535 fit"),
        );
        return Err(errs.list);
    }
    if ins > registers {
        errs.push(
            m.line,
            None,
            format!(".registers {registers} is fewer than the parameters' {ins} registers"),
        );
        return Err(errs.list);
    }
    let base = registers - ins;
    let mut enc = Encoder {
        errs,
        ids,
        registers,
        ins,
        base,
    };
    match enc.run(m) {
        Some(code) if enc.errs.is_empty() => Ok(code),
        _ => {
            if enc.errs.is_empty() {
                enc.errs
                    .push(m.line, None, "This method couldn't be assembled");
            }
            Err(enc.errs.list)
        }
    }
}

struct Encoder<'r> {
    errs: Errors,
    ids: &'r dyn IdResolver,
    registers: u32,
    ins: u32,
    base: u32,
}

impl Encoder<'_> {
    fn run(&mut self, m: &MethodAst) -> Option<CodeIr> {
        // Pass 1: instructions, payloads, labels.
        let mut insns: Vec<Item<'_>> = Vec::new();
        let mut payloads: Vec<PayloadItem<'_>> = Vec::new();
        let mut labels: HashMap<&str, Place> = HashMap::new();
        let mut pending: Vec<&str> = Vec::new();
        let mut lines: Vec<(usize, u32)> = Vec::new();
        let mut catches: Vec<&CodeLine> = Vec::new();
        let mut params: Vec<&CodeLine> = Vec::new();
        for cl in &m.items {
            if self.errs.full() {
                return None;
            }
            match &cl.item {
                CodeItemAst::Label(name) => {
                    if labels.len() >= MAX_LABELS {
                        self.errs.push(
                            cl.line,
                            Some(cl.col),
                            "This method has more than 65,536 labels",
                        );
                        return None;
                    }
                    if labels.contains_key(name.as_str()) {
                        self.errs.push(
                            cl.line,
                            Some(cl.col),
                            format!("The label :{} is defined twice", excerpt(name)),
                        );
                        continue;
                    }
                    labels.insert(
                        name.as_str(),
                        Place {
                            next: insns.len(),
                            payload: None,
                        },
                    );
                    pending.push(name.as_str());
                }
                CodeItemAst::Line(n) => lines.push((insns.len(), *n)),
                CodeItemAst::Param { .. } => params.push(cl),
                CodeItemAst::Catch { .. } => catches.push(cl),
                CodeItemAst::Insn(ast) => {
                    pending.clear();
                    insns.push(Item {
                        ast,
                        line: cl.line,
                        col: cl.col,
                        op: ast.op,
                        offset: 0,
                        index: None,
                        index2: None,
                    });
                }
                CodeItemAst::PackedSwitch { .. }
                | CodeItemAst::SparseSwitch { .. }
                | CodeItemAst::ArrayData { .. } => {
                    for name in pending.drain(..) {
                        if let Some(p) = labels.get_mut(name) {
                            p.payload = Some(payloads.len());
                        }
                    }
                    payloads.push(PayloadItem {
                        item: &cl.item,
                        line: cl.line,
                        col: cl.col,
                        offset: 0,
                        users: Vec::new(),
                    });
                }
            }
        }

        // Pass 2: references, final opcodes, sizes and offsets.
        let mut at: u64 = 0;
        for it in insns.iter_mut() {
            self.resolve(it);
            it.offset = u32::try_from(at).unwrap_or(u32::MAX);
            at = at.saturating_add(op_info(it.op).format.units() as u64);
            if at > MAX_ASM_UNITS as u64 {
                self.errs.push(
                    it.line,
                    Some(it.col),
                    "This method is over 262,144 code units",
                );
                return None;
            }
        }
        let end = u32::try_from(at).unwrap_or(u32::MAX);
        let count = insns.len();
        let offset_of =
            |next: usize, insns: &[Item<'_>]| -> u32 { insns.get(next).map_or(end, |i| i.offset) };

        // Pass 3: checks and branch targets.
        let mut outs = 0u32;
        let mut targets: Vec<Option<i64>> = Vec::with_capacity(count);
        for k in 0..count {
            let Some(it) = insns.get(k) else { break };
            let prev = k.checked_sub(1).and_then(|p| insns.get(p)).map(|p| p.op);
            let regs = self.check_insn(it, prev);
            if let Some(words) = invoke_words(it.op, &regs) {
                outs = outs.max(words);
            }
            let info = op_info(it.op);
            let target = match (info.format, it.ast.target.as_deref()) {
                (
                    Format::F10t | Format::F20t | Format::F30t | Format::F21t | Format::F22t,
                    Some(l),
                ) => self.branch(it, l, &labels, count, |n| offset_of(n, &insns)),
                (Format::F31t, Some(l)) => match self.payload_label(it, l, &labels, &payloads) {
                    Some(p) => {
                        if let Some(pi) = payloads.get_mut(p) {
                            pi.users.push(k);
                        }
                        Some(i64::from(p as u32))
                    }
                    None => None,
                },
                (
                    Format::F10t
                    | Format::F20t
                    | Format::F30t
                    | Format::F21t
                    | Format::F22t
                    | Format::F31t,
                    None,
                ) => {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{} needs a label", info.name),
                    );
                    None
                }
                (_, Some(_)) => {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{} takes no label", info.name),
                    );
                    None
                }
                (_, None) => None,
            };
            targets.push(target);
        }

        // Payload checks and layout after the last instruction.
        let mut pos = u64::from(end);
        let mut kept: Vec<usize> = Vec::new();
        for (p, pi) in payloads.iter_mut().enumerate() {
            let (size, switch) = match pi.item {
                CodeItemAst::PackedSwitch { targets, .. } => (4 + 2 * targets.len() as u64, true),
                CodeItemAst::SparseSwitch { entries } => {
                    let sorted = entries.windows(2).all(|w| match w {
                        [a, b] => a.0 < b.0,
                        _ => true,
                    });
                    if !sorted {
                        self.errs.push(
                            pi.line,
                            Some(pi.col),
                            "Sparse-switch keys must go up, each once",
                        );
                    }
                    (2 + 4 * entries.len() as u64, true)
                }
                CodeItemAst::ArrayData { width, data } => {
                    if !matches!(width, 1 | 2 | 4 | 8)
                        || data.len() % usize::from(*width).max(1) != 0
                    {
                        self.errs.push(
                            pi.line,
                            Some(pi.col),
                            "This array's data doesn't match its width",
                        );
                    }
                    (4 + (data.len() as u64).div_ceil(2), false)
                }
                _ => continue,
            };
            if size > MAX_ASM_UNITS as u64 || payload_len(pi.item) > 0xffff && switch {
                self.errs
                    .push(pi.line, Some(pi.col), "This table is too large");
                continue;
            }
            if switch && pi.users.is_empty() {
                self.errs
                    .push(pi.line, Some(pi.col), "No switch uses this table");
                continue;
            }
            if switch && pi.users.len() > 1 {
                self.errs.push(
                    pi.line,
                    Some(pi.col),
                    "Each switch needs its own table; this one is used by more than one",
                );
                continue;
            }
            if pi.users.is_empty() {
                // An array nothing fills: dead data, left out.
                continue;
            }
            if pos % 2 == 1 {
                pos += 1;
            }
            pi.offset = u32::try_from(pos).unwrap_or(u32::MAX);
            pos = pos.saturating_add(size);
            if pos > MAX_ASM_UNITS as u64 {
                self.errs.push(
                    pi.line,
                    Some(pi.col),
                    "This method is over 262,144 code units",
                );
                return None;
            }
            kept.push(p);
        }

        // Switch targets.
        let mut switch_rel: HashMap<usize, Vec<i32>> = HashMap::new();
        for &p in &kept {
            let Some(pi) = payloads.get(p) else { continue };
            let Some(&user) = pi.users.first() else {
                continue;
            };
            let Some(base) = insns.get(user).map(|u| u.offset) else {
                continue;
            };
            let names: Vec<&str> = match pi.item {
                CodeItemAst::PackedSwitch { targets, .. } => {
                    targets.iter().map(String::as_str).collect()
                }
                CodeItemAst::SparseSwitch { entries } => {
                    entries.iter().map(|e| e.1.as_str()).collect()
                }
                _ => continue,
            };
            let mut rel = Vec::with_capacity(names.len());
            for name in names {
                match self.insn_label(name, &labels, count, pi.line, pi.col, "A switch target") {
                    Some(next) => {
                        let t = i64::from(offset_of(next, &insns)) - i64::from(base);
                        rel.push(t as i32);
                    }
                    None => rel.push(0),
                }
            }
            switch_rel.insert(p, rel);
        }
        if !self.errs.is_empty() {
            return None;
        }

        // Emit.
        let total = usize::try_from(pos).unwrap_or(usize::MAX);
        let mut units: Vec<u16> = Vec::with_capacity(total);
        for (it, target) in insns.iter().zip(&targets) {
            let rel = match (op_info(it.op).format, target) {
                (Format::F31t, Some(p)) => payloads
                    .get(*p as usize)
                    .map(|pi| i64::from(pi.offset) - i64::from(it.offset))
                    .unwrap_or_default(),
                (_, Some(t)) => *t,
                (_, None) => 0,
            };
            if !self.emit(it, rel, &mut units) {
                return None;
            }
        }
        for &p in &kept {
            let Some(pi) = payloads.get(p) else { continue };
            while units.len() < pi.offset as usize {
                units.push(0);
            }
            let rel = switch_rel.get(&p).cloned().unwrap_or_default();
            emit_payload(pi.item, &rel, &mut units);
        }

        let (tries, handlers) = self.tries(&catches, &labels, count, |n| offset_of(n, &insns))?;
        let lines = lines
            .into_iter()
            .map(|(next, line)| (offset_of(next, &insns), line))
            .collect();
        let params = self.params(m, &params)?;
        if !self.errs.is_empty() {
            return None;
        }
        Some(CodeIr {
            registers: u16::try_from(self.registers).unwrap_or(u16::MAX),
            ins: u16::try_from(self.ins).unwrap_or(u16::MAX),
            outs: u16::try_from(outs).unwrap_or(u16::MAX),
            insns: units,
            tries,
            handlers,
            lines,
            params,
        })
    }

    /// Resolves an instruction's references and settles its opcode.
    fn resolve(&mut self, it: &mut Item<'_>) {
        let info = op_info(it.op);
        let want = match info.format {
            Format::F45cc | Format::F4rcc => IndexKind::Method,
            _ => info.index,
        };
        let name = info.name;
        match (it.ast.reference.as_deref(), want) {
            (None, IndexKind::None) => {}
            (Some(_), IndexKind::None) => {
                self.errs
                    .push(it.line, Some(it.col), format!("{name} takes no reference"));
            }
            (None, _) => {
                self.errs
                    .push(it.line, Some(it.col), format!("{name} needs a reference"));
            }
            (Some(r), want) => {
                let found = match (r, want) {
                    (RefAst::String(s), IndexKind::String) => Some(("string", self.ids.string(s))),
                    (RefAst::Type(t), IndexKind::Type) => Some(("type", self.ids.type_(t))),
                    (RefAst::Field(f), IndexKind::Field) => {
                        Some(("field", self.ids.field(&f.key())))
                    }
                    (RefAst::Method(mk), IndexKind::Method) => {
                        Some(("method", self.ids.method(&mk.key())))
                    }
                    (RefAst::Proto(p), IndexKind::Proto) => {
                        Some(("prototype", self.ids.proto(&p.key())))
                    }
                    (RefAst::CallSite(c), IndexKind::CallSite) => {
                        Some(("call site", self.ids.call_site(c)))
                    }
                    (RefAst::MethodHandle(h), IndexKind::MethodHandle) => {
                        Some(("method handle", self.ids.method_handle(h)))
                    }
                    _ => None,
                };
                match found {
                    None => self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{name} needs a {} reference", kind_name(want)),
                    ),
                    Some((kind, None)) => {
                        self.errs
                            .push(it.line, Some(it.col), format!("Unknown {kind} in {name}"))
                    }
                    Some((_, Some(idx))) => it.index = Some(idx),
                }
            }
        }
        if matches!(info.format, Format::F45cc | Format::F4rcc) {
            match it.ast.proto.as_deref() {
                Some(p) => match self.ids.proto(&p.key()) {
                    Some(idx) => it.index2 = Some(idx),
                    None => self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("Unknown prototype in {name}"),
                    ),
                },
                None => self
                    .errs
                    .push(it.line, Some(it.col), format!("{name} needs a prototype")),
            }
        } else if it.ast.proto.is_some() {
            self.errs
                .push(it.line, Some(it.col), format!("{name} takes no prototype"));
        }
        // const-string grows to /jumbo when its index needs 32 bits.
        if it.op == 0x1a && it.index.is_some_and(|i| i > 0xffff) {
            it.op = 0x1b;
        }
        let fmt = op_info(it.op).format;
        let wide16 = matches!(
            fmt,
            Format::F21c
                | Format::F22c
                | Format::F35c
                | Format::F3rc
                | Format::F45cc
                | Format::F4rcc
        );
        if wide16 {
            for i in [it.index, it.index2].into_iter().flatten() {
                if i > 0xffff {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!(
                            "The index {i} doesn't fit {} (at most 65535)",
                            op_info(it.op).name
                        ),
                    );
                }
            }
        }
    }

    /// A register's number, checked against the frame.
    fn number(&mut self, r: Reg, it: &Item<'_>) -> Option<u32> {
        let n = match r {
            Reg::V(n) => n,
            Reg::P(n) => {
                if n >= self.ins {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!(
                            "p{n} isn't a parameter register: this method has {}",
                            self.ins
                        ),
                    );
                    return None;
                }
                self.base + n
            }
        };
        if n >= self.registers {
            self.errs.push(
                it.line,
                Some(it.col),
                format!(
                    "{} is past the last register of this method ({})",
                    reg_text(r),
                    self.registers
                        .checked_sub(1)
                        .map_or("none".to_string(), |l| format!("v{l}"))
                ),
            );
            return None;
        }
        Some(n)
    }

    /// Checks registers, wide pairs, `move-result` placement and the
    /// literal; returns the register numbers (a range as `[first, count]`).
    fn check_insn(&mut self, it: &Item<'_>, prev: Option<u8>) -> Vec<u32> {
        let info = op_info(it.op);
        let name = info.name;
        use Format::*;
        let widths: &[u32] = match info.format {
            F10x | F10t | F20t | F30t => &[],
            F11n => &[4],
            F12x | F22t | F22s | F22c => &[4, 4],
            F22x => &[8, 16],
            F32x => &[16, 16],
            F11x | F21t | F21s | F21h | F21c | F31i | F31t | F31c | F51l => &[8],
            F23x => &[8, 8, 8],
            F22b => &[8, 8],
            _ => &[],
        };
        let mut out = Vec::new();
        match info.format {
            F35c | F45cc => {
                match &it.ast.regs {
                    RegsAst::List(list) if list.len() <= 5 => {
                        for &r in list {
                            if let Some(n) = self.number(r, it) {
                                if n > 15 {
                                    self.errs.push(
                                    it.line,
                                    Some(it.col),
                                    format!("{} doesn't fit {name} (at most v15); use the /range form", reg_text(r)),
                                );
                                }
                                out.push(n);
                            }
                        }
                    }
                    RegsAst::List(_) => self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{name} takes at most five registers"),
                    ),
                    RegsAst::Range(..) => self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{name} takes a {{v0, v1}} list"),
                    ),
                }
            }
            F3rc | F4rcc => match &it.ast.regs {
                RegsAst::List(list) if list.is_empty() => out.extend([0, 0]),
                RegsAst::List(_) => self.errs.push(
                    it.line,
                    Some(it.col),
                    format!("{name} takes a {{v0 .. v1}} range"),
                ),
                RegsAst::Range(a, b) => {
                    if let (Some(first), Some(last)) = (self.number(*a, it), self.number(*b, it)) {
                        if last < first {
                            self.errs
                                .push(it.line, Some(it.col), "A register range must go up");
                        } else if last - first >= 255 {
                            self.errs.push(
                                it.line,
                                Some(it.col),
                                format!("{name} takes at most 255 registers"),
                            );
                        } else {
                            out.extend([first, last - first + 1]);
                        }
                    }
                }
            },
            _ => match &it.ast.regs {
                RegsAst::List(list) if list.len() == widths.len() => {
                    for (&r, &bits) in list.iter().zip(widths) {
                        if let Some(n) = self.number(r, it) {
                            if n >= 1 << bits {
                                self.errs.push(
                                    it.line,
                                    Some(it.col),
                                    format!(
                                        "{} doesn't fit {name} (at most v{})",
                                        reg_text(r),
                                        (1u32 << bits) - 1
                                    ),
                                );
                            }
                            out.push(n);
                        }
                    }
                }
                _ => self.errs.push(
                    it.line,
                    Some(it.col),
                    format!(
                        "{name} takes {} register{}",
                        widths.len(),
                        if widths.len() == 1 { "" } else { "s" }
                    ),
                ),
            },
        }
        // Wide register pairs.
        if out.len() == widths.len() {
            for (k, &n) in out.iter().enumerate() {
                if wide_operand(it.op, k) && n.saturating_add(1) >= self.registers {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!(
                            "The register pair v{n}, v{} of {name} runs past the last register (v{})",
                            n.saturating_add(1),
                            self.registers.saturating_sub(1)
                        ),
                    );
                }
            }
        }
        // move-result right after a call.
        if matches!(it.op, 0x0a..=0x0c) {
            let ok = match prev {
                Some(p) => is_invoke(p) || (it.op != 0x0b && matches!(p, 0x24 | 0x25)),
                None => false,
            };
            if !ok {
                self.errs.push(
                    it.line,
                    Some(it.col),
                    format!(
                        "{name} must come right after an invoke{}",
                        if it.op == 0x0b {
                            ""
                        } else {
                            " or filled-new-array"
                        }
                    ),
                );
            }
        }
        self.check_literal(it);
        out
    }

    fn check_literal(&mut self, it: &Item<'_>) {
        let info = op_info(it.op);
        let name = info.name;
        use Format::*;
        let range: Option<(i64, i64)> = match info.format {
            F11n => Some((-8, 7)),
            F21s | F22s => Some((i16::MIN.into(), i16::MAX.into())),
            F22b => Some((i8::MIN.into(), i8::MAX.into())),
            F31i => Some((i32::MIN.into(), i32::MAX.into())),
            F21h if it.op == 0x15 => Some((i32::MIN.into(), i32::MAX.into())),
            F21h | F51l => Some((i64::MIN, i64::MAX)),
            _ => None,
        };
        match (range, it.ast.literal) {
            (None, None) => {}
            (None, Some(_)) => {
                self.errs
                    .push(it.line, Some(it.col), format!("{name} takes no number"))
            }
            (Some(_), None) => {
                self.errs
                    .push(it.line, Some(it.col), format!("{name} needs a number"))
            }
            (Some((lo, hi)), Some(v)) => {
                if v < lo || v > hi {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!(
                            "{} doesn't fit {name} (from {} to {})",
                            hex(v),
                            hex(lo),
                            hex(hi)
                        ),
                    );
                } else if it.op == 0x15 && v & 0xffff != 0 {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{name} keeps only the top 16 bits: the low 16 must be 0"),
                    );
                } else if it.op == 0x19 && v & 0xffff_ffff_ffff != 0 {
                    self.errs.push(
                        it.line,
                        Some(it.col),
                        format!("{name} keeps only the top 16 bits: the low 48 must be 0"),
                    );
                }
            }
        }
    }

    /// A branch's relative offset, checked against its format.
    fn branch(
        &mut self,
        it: &Item<'_>,
        label: &str,
        labels: &HashMap<&str, Place>,
        count: usize,
        offset_of: impl Fn(usize) -> u32,
    ) -> Option<i64> {
        let name = op_info(it.op).name;
        let next = self.insn_label(label, labels, count, it.line, it.col, "A branch")?;
        let rel = i64::from(offset_of(next)) - i64::from(it.offset);
        let (lo, hi) = match op_info(it.op).format {
            Format::F10t => (i64::from(i8::MIN), i64::from(i8::MAX)),
            Format::F20t | Format::F21t | Format::F22t => {
                (i64::from(i16::MIN), i64::from(i16::MAX))
            }
            _ => (i64::from(i32::MIN), i64::from(i32::MAX)),
        };
        if rel == 0 && op_info(it.op).format != Format::F30t {
            self.errs.push(
                it.line,
                Some(it.col),
                format!(
                    "Branch to :{} jumps to itself; only goto/32 may",
                    excerpt(label)
                ),
            );
            return None;
        }
        if rel < lo || rel > hi {
            self.errs.push(
                it.line,
                Some(it.col),
                format!("Branch to :{} is too far for {name}", excerpt(label)),
            );
            return None;
        }
        Some(rel)
    }

    /// The instruction a label used as a branch, switch or handler target
    /// stands before.
    fn insn_label(
        &mut self,
        label: &str,
        labels: &HashMap<&str, Place>,
        count: usize,
        line: u32,
        col: u32,
        what: &str,
    ) -> Option<usize> {
        let Some(place) = labels.get(label) else {
            self.errs.push(
                line,
                Some(col),
                format!("There is no label :{}", excerpt(label)),
            );
            return None;
        };
        if place.payload.is_some() {
            self.errs.push(
                line,
                Some(col),
                format!(
                    "{what} to :{} points at a data table, not an instruction",
                    excerpt(label)
                ),
            );
            return None;
        }
        if place.next >= count {
            self.errs.push(
                line,
                Some(col),
                format!(
                    "{what} to :{} points past the last instruction",
                    excerpt(label)
                ),
            );
            return None;
        }
        Some(place.next)
    }

    /// The payload a `31t` instruction's label names, of the right kind.
    fn payload_label(
        &mut self,
        it: &Item<'_>,
        label: &str,
        labels: &HashMap<&str, Place>,
        payloads: &[PayloadItem<'_>],
    ) -> Option<usize> {
        let name = op_info(it.op).name;
        let Some(place) = labels.get(label) else {
            self.errs.push(
                it.line,
                Some(it.col),
                format!("There is no label :{}", excerpt(label)),
            );
            return None;
        };
        let (want, ok) = match place.payload.and_then(|p| payloads.get(p)).map(|p| p.item) {
            Some(CodeItemAst::PackedSwitch { .. }) => (".packed-switch", it.op == 0x2b),
            Some(CodeItemAst::SparseSwitch { .. }) => (".sparse-switch", it.op == 0x2c),
            Some(CodeItemAst::ArrayData { .. }) => (".array-data", it.op == 0x26),
            _ => ("", false),
        };
        if !ok {
            let needs = match it.op {
                0x2b => ".packed-switch",
                0x2c => ".sparse-switch",
                _ => ".array-data",
            };
            let found = if want.is_empty() {
                "an instruction".to_string()
            } else {
                format!("a {want}")
            };
            self.errs.push(
                it.line,
                Some(it.col),
                format!(
                    "{name} needs a {needs} table, but :{} is at {found}",
                    excerpt(label)
                ),
            );
            return None;
        }
        place.payload
    }

    /// Writes one instruction's units.
    fn emit(&mut self, it: &Item<'_>, rel: i64, units: &mut Vec<u16>) -> bool {
        let info = op_info(it.op);
        let op = u16::from(it.op);
        let base = self.base;
        let reg = |k: usize| -> u32 {
            match &it.ast.regs {
                RegsAst::List(list) => list.get(k).map_or(0, |r| match *r {
                    Reg::V(n) => n,
                    Reg::P(n) => base + n,
                }),
                RegsAst::Range(..) => 0,
            }
        };
        let r = |k: usize| reg(k) as u16;
        let lit = it.ast.literal.unwrap_or_default();
        let idx = it.index.unwrap_or_default();
        let lo16 = |v: u32| (v & 0xffff) as u16;
        let hi16 = |v: u32| (v >> 16) as u16;
        use Format::*;
        match info.format {
            F10x => units.push(op),
            F12x => units.push(op | (r(0) & 0xf) << 8 | (r(1) & 0xf) << 12),
            F11n => units.push(op | (r(0) & 0xf) << 8 | ((lit as u16) & 0xf) << 12),
            F11x => units.push(op | (r(0) & 0xff) << 8),
            F10t => units.push(op | ((rel as i8 as u8) as u16) << 8),
            F20t => units.extend([op, rel as i16 as u16]),
            F22x => units.extend([op | (r(0) & 0xff) << 8, r(1)]),
            F21t => units.extend([op | (r(0) & 0xff) << 8, rel as i16 as u16]),
            F21s => units.extend([op | (r(0) & 0xff) << 8, lit as i16 as u16]),
            F21h => {
                let shift = if it.op == 0x19 { 48 } else { 16 };
                units.extend([op | (r(0) & 0xff) << 8, (lit >> shift) as u16]);
            }
            F21c => units.extend([op | (r(0) & 0xff) << 8, lo16(idx)]),
            F23x => units.extend([op | (r(0) & 0xff) << 8, (r(1) & 0xff) | (r(2) & 0xff) << 8]),
            F22b => units.extend([
                op | (r(0) & 0xff) << 8,
                (r(1) & 0xff) | ((lit as i8 as u8) as u16) << 8,
            ]),
            F22t => units.extend([
                op | (r(0) & 0xf) << 8 | (r(1) & 0xf) << 12,
                rel as i16 as u16,
            ]),
            F22s => units.extend([
                op | (r(0) & 0xf) << 8 | (r(1) & 0xf) << 12,
                lit as i16 as u16,
            ]),
            F22c => units.extend([op | (r(0) & 0xf) << 8 | (r(1) & 0xf) << 12, lo16(idx)]),
            F30t => {
                let v = rel as i32 as u32;
                units.extend([op, lo16(v), hi16(v)]);
            }
            F32x => units.extend([op, r(0), r(1)]),
            F31i => {
                let v = lit as i32 as u32;
                units.extend([op | (r(0) & 0xff) << 8, lo16(v), hi16(v)]);
            }
            F31t => {
                let v = rel as i32 as u32;
                units.extend([op | (r(0) & 0xff) << 8, lo16(v), hi16(v)]);
            }
            F31c => units.extend([op | (r(0) & 0xff) << 8, lo16(idx), hi16(idx)]),
            F35c | F45cc => {
                let list: Vec<u16> = match &it.ast.regs {
                    RegsAst::List(l) => (0..l.len()).map(|k| r(k) & 0xf).collect(),
                    RegsAst::Range(..) => Vec::new(),
                };
                let at = |k: usize| list.get(k).copied().unwrap_or(0);
                let count = list.len() as u16;
                units.extend([
                    op | at(4) << 8 | count << 12,
                    lo16(idx),
                    at(0) | at(1) << 4 | at(2) << 8 | at(3) << 12,
                ]);
                if info.format == F45cc {
                    units.push(lo16(it.index2.unwrap_or_default()));
                }
            }
            F3rc | F4rcc => {
                let (first, count) = match &it.ast.regs {
                    RegsAst::Range(a, b) => {
                        let n = |x: Reg| match x {
                            Reg::V(n) => n,
                            Reg::P(n) => base + n,
                        };
                        (n(*a), n(*b).saturating_sub(n(*a)).saturating_add(1))
                    }
                    RegsAst::List(_) => (0, 0),
                };
                units.extend([op | ((count & 0xff) as u16) << 8, lo16(idx), first as u16]);
                if info.format == F4rcc {
                    units.push(lo16(it.index2.unwrap_or_default()));
                }
            }
            F51l => {
                let v = lit as u64;
                units.extend([
                    op | (r(0) & 0xff) << 8,
                    v as u16,
                    (v >> 16) as u16,
                    (v >> 32) as u16,
                    (v >> 48) as u16,
                ]);
            }
            F20bc | F22cs | F35ms | F35mi | F3rms | F3rmi => {
                self.errs
                    .push(it.line, Some(it.col), "Odex-only formats aren't supported");
                return false;
            }
        }
        true
    }

    /// The tries and handlers of the `.catch` lines: their ranges cut into
    /// pieces that don't overlap, each piece's catches in the order written
    /// (a type once, the first catch-all), equal neighbours joined, and
    /// equal lists sharing one handler. No recursion; the work is capped.
    fn tries(
        &mut self,
        catches: &[&CodeLine],
        labels: &HashMap<&str, Place>,
        count: usize,
        offset_of: impl Fn(usize) -> u32,
    ) -> Option<(Vec<TryIr>, Vec<HandlerIr>)> {
        struct Entry {
            start: u32,
            end: u32,
            ty: Option<u32>,
            handler: u32,
        }
        let mut entries: Vec<Entry> = Vec::new();
        for cl in catches {
            let CodeItemAst::Catch {
                ty,
                start,
                end,
                handler,
            } = &cl.item
            else {
                continue;
            };
            let (line, col) = (cl.line, cl.col);
            let s = match labels.get(start.as_str()) {
                Some(p) if p.payload.is_none() && p.next < count => offset_of(p.next),
                Some(_) => {
                    self.errs.push(
                        line,
                        Some(col),
                        format!(
                            "The try range must start at an instruction, but :{} doesn't",
                            excerpt(start)
                        ),
                    );
                    continue;
                }
                None => {
                    self.errs.push(
                        line,
                        Some(col),
                        format!("There is no label :{}", excerpt(start)),
                    );
                    continue;
                }
            };
            let e = match labels.get(end.as_str()) {
                Some(p) => offset_of(p.next),
                None => {
                    self.errs.push(
                        line,
                        Some(col),
                        format!("There is no label :{}", excerpt(end)),
                    );
                    continue;
                }
            };
            if e <= s {
                self.errs.push(
                    line,
                    Some(col),
                    format!(
                        "The try range :{} .. :{} is empty or backwards",
                        excerpt(start),
                        excerpt(end)
                    ),
                );
                continue;
            }
            let Some(h) = self.insn_label(handler, labels, count, line, col, "A handler") else {
                continue;
            };
            let ty = match ty {
                Some(t) => match self.ids.type_(t) {
                    Some(i) => Some(i),
                    None => {
                        self.errs.push(line, Some(col), "Unknown type in .catch");
                        continue;
                    }
                },
                None => None,
            };
            entries.push(Entry {
                start: s,
                end: e,
                ty,
                handler: offset_of(h),
            });
        }
        if !self.errs.is_empty() {
            return None;
        }
        // Sweep the range ends in order; the active entries in text order.
        let bounds: BTreeSet<u32> = entries.iter().flat_map(|e| [e.start, e.end]).collect();
        let bounds: Vec<u32> = bounds.into_iter().collect();
        let mut by_start: Vec<usize> = (0..entries.len()).collect();
        by_start.sort_by_key(|&k| entries.get(k).map_or(0, |e| e.start));
        let mut by_end: Vec<usize> = (0..entries.len()).collect();
        by_end.sort_by_key(|&k| entries.get(k).map_or(0, |e| e.end));
        let (mut si, mut ei) = (0usize, 0usize);
        let mut active: BTreeMap<usize, (Option<u32>, u32)> = BTreeMap::new();
        let mut pieces: Vec<(u32, u32, HandlerIr)> = Vec::new();
        let mut work = 0usize;
        for w in bounds.windows(2) {
            let [lo, hi] = w else { continue };
            while let Some(&k) = by_end.get(ei) {
                match entries.get(k) {
                    Some(e) if e.end <= *lo => {
                        active.remove(&k);
                        ei += 1;
                    }
                    _ => break,
                }
            }
            while let Some(&k) = by_start.get(si) {
                match entries.get(k) {
                    Some(e) if e.start <= *lo => {
                        if e.end > *lo {
                            active.insert(k, (e.ty, e.handler));
                        }
                        si += 1;
                    }
                    _ => break,
                }
            }
            if active.is_empty() {
                continue;
            }
            work = work.saturating_add(active.len());
            if work > MAX_TRY_WORK {
                let line = catches.first().map_or(0, |c| c.line);
                self.errs
                    .push(line, None, "Too many overlapping .catch ranges");
                return None;
            }
            let mut h = HandlerIr::default();
            let mut seen = BTreeSet::new();
            for &(ty, addr) in active.values() {
                match ty {
                    Some(t) => {
                        if seen.insert(t) {
                            h.catches.push((t, addr));
                        }
                    }
                    None => {
                        if h.catch_all.is_none() {
                            h.catch_all = Some(addr);
                        }
                    }
                }
            }
            match pieces.last_mut() {
                Some(last) if last.1 == *lo && last.2 == h => last.1 = *hi,
                _ => pieces.push((*lo, *hi, h)),
            }
        }
        let mut tries = Vec::new();
        let mut handlers: Vec<HandlerIr> = Vec::new();
        let mut shared: HashMap<HandlerIr, usize> = HashMap::new();
        for (lo, hi, h) in pieces {
            let k = match shared.get(&h) {
                Some(&k) => k,
                None => {
                    handlers.push(h.clone());
                    shared.insert(h, handlers.len() - 1);
                    handlers.len() - 1
                }
            };
            let mut at = lo;
            while at < hi {
                let n = (hi - at).min(0xffff);
                if tries.len() >= MAX_TRIES {
                    let line = catches.first().map_or(0, |c| c.line);
                    self.errs
                        .push(line, None, "This method has more than 65,535 try blocks");
                    return None;
                }
                tries.push(TryIr {
                    start: at,
                    count: n as u16,
                    handler: k,
                });
                at += n;
            }
        }
        Some((tries, handlers))
    }

    /// Each parameter's name from `.param`, by parameter.
    fn params(&mut self, m: &MethodAst, lines: &[&CodeLine]) -> Option<Vec<Option<String>>> {
        let mut out: Vec<Option<String>> = vec![None; m.proto.params.len()];
        // The register each parameter starts at.
        let this = u32::from(!m.is_static());
        let mut starts: HashMap<u32, usize> = HashMap::new();
        let mut at = self.base + this;
        for (k, p) in m.proto.params.iter().enumerate() {
            starts.insert(at, k);
            at += if matches!(p.as_str(), "J" | "D") {
                2
            } else {
                1
            };
        }
        for cl in lines {
            let CodeItemAst::Param { reg, name } = &cl.item else {
                continue;
            };
            let n = match *reg {
                Reg::V(n) => n,
                Reg::P(n) => self.base.saturating_add(n),
            };
            match starts.get(&n).and_then(|&k| out.get_mut(k)) {
                Some(slot) => {
                    if slot.is_some() {
                        self.errs.push(
                            cl.line,
                            Some(cl.col),
                            format!("{} is named twice", reg_text(*reg)),
                        );
                    }
                    *slot = name.clone();
                }
                None => self.errs.push(
                    cl.line,
                    Some(cl.col),
                    format!("{} doesn't start a parameter", reg_text(*reg)),
                ),
            }
        }
        Some(out)
    }
}

/// Writes a payload's units (switch targets relative to their switch).
fn emit_payload(item: &CodeItemAst, rel: &[i32], units: &mut Vec<u16>) {
    let push32 = |units: &mut Vec<u16>, v: i32| {
        let v = v as u32;
        units.extend([(v & 0xffff) as u16, (v >> 16) as u16]);
    };
    match item {
        CodeItemAst::PackedSwitch { first_key, targets } => {
            units.extend([0x0100, targets.len() as u16]);
            push32(units, *first_key);
            for k in 0..targets.len() {
                push32(units, rel.get(k).copied().unwrap_or_default());
            }
        }
        CodeItemAst::SparseSwitch { entries } => {
            units.extend([0x0200, entries.len() as u16]);
            for (key, _) in entries {
                push32(units, *key);
            }
            for k in 0..entries.len() {
                push32(units, rel.get(k).copied().unwrap_or_default());
            }
        }
        CodeItemAst::ArrayData { width, data } => {
            let count = data.len() / usize::from(*width).max(1);
            units.push(0x0300);
            units.push(*width);
            push32(units, count as i32);
            for pair in data.chunks(2) {
                let lo = pair.first().copied().unwrap_or(0);
                let hi = pair.get(1).copied().unwrap_or(0);
                units.push(u16::from_le_bytes([lo, hi]));
            }
        }
        _ => {}
    }
}

/// A switch table's target count.
fn payload_len(item: &CodeItemAst) -> usize {
    match item {
        CodeItemAst::PackedSwitch { targets, .. } => targets.len(),
        CodeItemAst::SparseSwitch { entries } => entries.len(),
        _ => 0,
    }
}

/// The invoke opcodes (whose argument words set `outs`).
fn is_invoke(op: u8) -> bool {
    matches!(op, 0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfd)
}

/// The argument words of an invoke: a list's length or a range's count.
fn invoke_words(op: u8, regs: &[u32]) -> Option<u32> {
    if !is_invoke(op) {
        return None;
    }
    match op_info(op).format {
        Format::F3rc | Format::F4rcc => regs.get(1).copied(),
        _ => Some(regs.len() as u32),
    }
}

/// Whether register operand `k` of `op` is the first of a wide pair.
fn wide_operand(op: u8, k: usize) -> bool {
    match op {
        // move-wide*, both.
        0x04..=0x06 => k <= 1,
        // move-result-wide, return-wide, const-wide*.
        0x0b | 0x10 | 0x16..=0x19 => k == 0,
        // aget-wide, aput-wide, iget-wide, iput-wide, sget-wide, sput-wide.
        0x45 | 0x4c | 0x53 | 0x5a | 0x61 | 0x68 => k == 0,
        // cmpl-double, cmpg-double, cmp-long: the sources.
        0x2f..=0x31 => k >= 1,
        // neg-long, not-long, neg-double, long-to-double, double-to-long.
        0x7d | 0x7e | 0x80 | 0x86 | 0x8b => k <= 1,
        // int-to-long, int-to-double, float-to-long, float-to-double: the result.
        0x81 | 0x83 | 0x88 | 0x89 => k == 0,
        // long-to-int, long-to-float, double-to-int, double-to-float: the source.
        0x84 | 0x85 | 0x8a | 0x8c => k == 1,
        // add-long .. xor-long; the shifts take an int count.
        0x9b..=0xa2 => k <= 2,
        0xa3..=0xa5 => k <= 1,
        // add-double .. rem-double.
        0xab..=0xaf => k <= 2,
        // long/2addr; the shifts take an int count.
        0xbb..=0xc2 => k <= 1,
        0xc3..=0xc5 => k == 0,
        // double/2addr.
        0xcb..=0xcf => k <= 1,
        _ => false,
    }
}

fn kind_name(kind: IndexKind) -> &'static str {
    match kind {
        IndexKind::None => "no",
        IndexKind::String => "string",
        IndexKind::Type => "type",
        IndexKind::Field => "field",
        IndexKind::Method | IndexKind::MethodAndProto => "method",
        IndexKind::Proto => "prototype",
        IndexKind::CallSite => "call site",
        IndexKind::MethodHandle => "method handle",
    }
}

fn hex(v: i64) -> String {
    if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    }
}
