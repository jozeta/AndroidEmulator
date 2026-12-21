//! One native function's disassembly (plan decision 23), from a library
//! already read by `parse_elf` (the loader's view: `PT_LOAD` segments map
//! addresses to file bytes; section headers only add the `.plt` location).
//!
//! - **Architectures:** AArch64 through `yaxpeax-arm` (`armv8::a64`, its
//!   `Display`), x86_64 and x86 through `iced-x86` (Intel syntax). ARM32 is
//!   refused (`ARM32_REFUSED`), and so is an AArch64 address with the Thumb
//!   bit set or off a 4-byte boundary.
//! - **Range:** a symbol's `st_value`/`st_size`; size 0 runs to the next
//!   symbol, and never past the executable `PT_LOAD` segment holding the
//!   start. A typed address must lie in an executable segment and runs to
//!   the end of the sized symbol holding it, else to the next symbol. At most
//!   `MAX_DISASM_BYTES` and `MAX_DISASM_INSNS`; `cut` says something was left
//!   out, and `notes` say what.
//! - **Undecodable bytes** print as `.byte 0x..` and decoding goes on (4-byte
//!   steps on AArch64, 1 byte on x86).
//! - **Names, never guessed:** a branch or call target gets the nearest
//!   symbol (`<sym+0x10>`) only when the symbol covers it (its size, or for a
//!   size-0 symbol the same segment before the next symbol). A target in
//!   `.plt` gets `<name@plt>` only when the PLT has the layout lld writes
//!   (AArch64: PLT0 32 bytes, entries 16; x86_64: PLT0 16, entries 16, each
//!   entry's bytes checked) and `.rela.plt` names that slot; otherwise
//!   nothing, not even a nearby symbol. A PC-relative data reference
//!   (`adrp`+`add`, `adr`, a literal load, x86_64 `[rip+…]`) gets the
//!   covering symbol; failing that, and only outside executable segments,
//!   the string run `native_strings` found there (code bytes are never shown
//!   as a string). What couldn't be read or was cut (symbols, PLT, strings)
//!   is said in `notes`.
//! - **Strings** are read once per call when a data reference needs them,
//!   or once per library with `DisasmStrings` and `disassemble_with`.
//!
//! Lookups are binary searches over lists built once per call; instruction
//! text and notes are plain (control characters become U+FFFD) and capped.

use std::fmt::Write as _;

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, OpKind};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Opcode, Operand, SizeCode};

use crate::elf::{ElfClass, ElfInfo, NativeStrings, Segment, SymKind, native_strings};

/// Most bytes of one function disassembled per request.
pub const MAX_DISASM_BYTES: usize = 64 << 10;
/// Most instructions (lines) per request.
pub const MAX_DISASM_INSNS: usize = 16_384;
/// Why an ARM32 library isn't disassembled.
pub const ARM32_REFUSED: &str = "ARM32 isn't disassembled";

/// Longest instruction text kept, in bytes.
const MAX_TEXT: usize = 256;
/// Longest note kept, in bytes (plus the quotes or brackets around it).
const MAX_NOTE: usize = 256;
/// Longest typed name echoed in an error, in bytes.
const MAX_ECHO: usize = 200;

const EM_386: u16 = 3;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const SHT_NOBITS: u32 = 8;

/// AArch64 PLT0's first instruction as lld writes it: `stp x16, x30, [sp, #-16]!`.
const A64_PLT0: u32 = 0xa9bf_7bf0;
/// `br x17`, the last instruction of an AArch64 PLT entry.
const A64_BR_X17: u32 = 0xd61f_0220;

const NOTE_SYMBOLS: &str =
    "The library's dynamic symbols are unreadable, so some targets may go unnamed";
const NOTE_PLT_UNREADABLE: &str =
    "The PLT relocations are unreadable, so calls into the PLT aren't named";
const NOTE_PLT_LAYOUT: &str =
    "The PLT doesn't have the expected layout, so calls into it aren't named";
const NOTE_PLT_NO_SECTION: &str =
    "The PLT can't be found without its section header, so calls into it aren't named";
const NOTE_PLT_X86: &str = "Calls into the PLT aren't named on 32-bit x86";
const NOTE_STRINGS: &str = "The library's strings are unreadable, so loads aren't annotated";
const NOTE_STRINGS_CUT: &str =
    "The library has more strings than are kept, so some loads aren't annotated";
const NOTE_PAST_SEGMENT: &str = "The function runs past its segment; the rest isn't shown";
const NOTE_PAST_FILE: &str = "The segment ends past the file; the rest isn't shown";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Arm64,
    X86_64,
    X86,
}

/// Where a disassembly starts: a defined symbol's name, or an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisasmStart {
    Symbol(String),
    Address(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisasmLine {
    pub addr: u64,
    /// The instruction's bytes in file order, as space-separated hex.
    pub bytes: String,
    pub text: String,
    /// `<sym+0x10>`, `<name@plt>` or a quoted string.
    pub note: Option<String>,
    /// A branch or call target (a link), never a data address.
    pub target: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disasm {
    pub arch: Arch,
    pub start: u64,
    pub lines: Vec<DisasmLine>,
    /// Something of the function was left out (a cap, the segment's or the
    /// file's end); `notes` say what.
    pub cut: bool,
    pub notes: Vec<String>,
    /// Started from a symbol whose name was cut (`Symbol::name_cut`).
    pub symbol_cut: bool,
}

/// The library's architecture, or why it isn't disassembled.
pub fn arch_of(info: &ElfInfo) -> Result<Arch, &'static str> {
    match (info.machine, info.class) {
        (EM_AARCH64, ElfClass::Elf64) => Ok(Arch::Arm64),
        (EM_AARCH64, ElfClass::Elf32) => Err("AArch64 ILP32 isn't disassembled"),
        (EM_X86_64, _) => Ok(Arch::X86_64),
        (EM_386, _) => Ok(Arch::X86),
        (EM_ARM, _) => Err(ARM32_REFUSED),
        _ => Err("This architecture isn't disassembled"),
    }
}

/// One function's disassembly (see the module notes). `bytes` is the whole
/// library file `info` was read from.
pub fn disassemble(bytes: &[u8], info: &ElfInfo, start: DisasmStart) -> Result<Disasm, String> {
    disassemble_cached(bytes, info, start, None)
}

/// `disassemble` with the library's strings built once beforehand
/// (`DisasmStrings`), so repeated calls on one library don't rescan it.
pub fn disassemble_with(
    bytes: &[u8],
    info: &ElfInfo,
    start: DisasmStart,
    strings: &DisasmStrings,
) -> Result<Disasm, String> {
    disassemble_cached(bytes, info, start, Some(strings))
}

/// `cached`: the strings, or `None` to read them when a data reference
/// first needs them.
fn disassemble_cached(
    bytes: &[u8],
    info: &ElfInfo,
    start: DisasmStart,
    cached: Option<&DisasmStrings>,
) -> Result<Disasm, String> {
    let arch = arch_of(info).map_err(str::to_string)?;
    let names = Names::new(arch, bytes, info);
    let mut notes: Vec<String> = Vec::new();
    let mut symbol_cut = false;
    // `sized`: `want` is a symbol's own end, so stopping short of it cuts.
    let (from, want, seg, sized) = match &start {
        DisasmStart::Symbol(name) => {
            let s = find_symbol(info, name)
                .ok_or_else(|| format!("No defined symbol is named {}", echo(name)))?;
            symbol_cut = s.name_cut;
            check_aligned(arch, s.value)?;
            let seg = exec_segment(info, s.value)
                .ok_or_else(|| format!("{} isn't in an executable segment", echo(name)))?;
            let want = if s.size > 0 {
                s.value.saturating_add(s.size)
            } else {
                notes.push(format!(
                    "{} has no size, so it's shown up to the next symbol",
                    echo(name)
                ));
                names.next_start(s.value).unwrap_or(u64::MAX)
            };
            (s.value, want, seg, s.size > 0)
        }
        DisasmStart::Address(a) => {
            check_aligned(arch, *a)?;
            let seg = exec_segment(info, *a)
                .ok_or_else(|| format!("{a:#x} isn't in an executable segment"))?;
            let end = names.containing_end(*a);
            let want = end.or_else(|| names.next_start(*a)).unwrap_or(u64::MAX);
            (*a, want, seg, end.is_some())
        }
    };
    let mut cut = false;
    // `exec_segment` guarantees vaddr <= from < vaddr + filesz.
    let seg_end = seg.vaddr.saturating_add(seg.filesz);
    let mut len = want.min(seg_end).saturating_sub(from);
    if sized && want > seg_end {
        cut = true;
        notes.push(NOTE_PAST_SEGMENT.to_string());
    }
    if len > MAX_DISASM_BYTES as u64 {
        len = MAX_DISASM_BYTES as u64;
        cut = true;
        notes.push("Cut at 64 KiB".to_string());
    }
    let code = file_bytes(bytes, &seg, from, len);
    if (code.len() as u64) < len {
        cut = true;
        notes.push(NOTE_PAST_FILE.to_string());
    }
    let (raws, insn_cut) = match arch {
        Arch::Arm64 => decode_arm64(code, from),
        Arch::X86_64 => decode_x86(code, from, 64),
        Arch::X86 => decode_x86(code, from, 32),
    };
    if insn_cut {
        cut = true;
        notes.push(format!("Cut at {MAX_DISASM_INSNS} instructions"));
    }
    notes.extend(names.notes.iter().map(|n| n.to_string()));

    let mut owned: Option<DisasmStrings> = None;
    let mut strings_noted = false;
    let mut lines = Vec::with_capacity(raws.len());
    for raw in raws {
        let note = match (raw.branch, raw.data) {
            (Some(t), _) => names.code_name(t),
            // A symbol always wins; a string only outside executable
            // segments (decision 23's `.rodata` strings), so code bytes are
            // never shown as text.
            (None, Some(d)) => names.nearest(d).or_else(|| {
                if in_exec(info, d) {
                    return None;
                }
                let strings = match cached {
                    Some(s) => s,
                    None => owned.get_or_insert_with(|| DisasmStrings::new(bytes, info)),
                };
                if !strings_noted {
                    strings_noted = true;
                    notes.extend(strings.notes());
                }
                strings.at(d)
            }),
            (None, None) => None,
        };
        lines.push(DisasmLine {
            addr: raw.addr,
            bytes: raw.bytes,
            text: plain(&raw.text, MAX_TEXT),
            note,
            target: raw.branch,
        });
    }
    Ok(Disasm {
        arch,
        start: from,
        lines,
        cut,
        notes,
        symbol_cut,
    })
}

/// A typed name for an error message: plain and cut.
fn echo(name: &str) -> String {
    plain(name, MAX_ECHO)
}

/// `text` with control characters as U+FFFD, cut on a character boundary
/// to at most `max` bytes (with `…` when cut, still within `max`).
fn plain(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for c in text.chars() {
        let c = if c.is_control() { '\u{fffd}' } else { c };
        if out.len() + c.len_utf8() > max {
            while out.len() + '…'.len_utf8() > max {
                out.pop();
            }
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

/// The defined symbol named `name` with a nonzero value, functions first,
/// dynamic symbols before `.symtab` ones.
fn find_symbol<'a>(info: &'a ElfInfo, name: &str) -> Option<&'a crate::elf::Symbol> {
    info.symbols
        .iter()
        .filter(|s| s.defined && s.value != 0 && s.name == name)
        .min_by_key(|s| {
            (
                !matches!(s.kind, SymKind::Func | SymKind::IFunc),
                s.from_symtab,
            )
        })
}

fn check_aligned(arch: Arch, addr: u64) -> Result<(), String> {
    if arch != Arch::Arm64 {
        return Ok(());
    }
    if addr & 1 != 0 {
        return Err(format!(
            "{addr:#x} has the Thumb bit set; that is ARM32 code, which isn't disassembled"
        ));
    }
    if addr & 3 != 0 {
        return Err(format!(
            "{addr:#x} isn't on a 4-byte boundary, where AArch64 instructions start"
        ));
    }
    Ok(())
}

/// Whether an executable segment's file bytes cover `addr`.
fn in_exec(info: &ElfInfo, addr: u64) -> bool {
    exec_segment(info, addr).is_some()
}

/// Whether a non-executable segment's file bytes cover `addr`.
fn in_data(info: &ElfInfo, addr: u64) -> bool {
    info.segments
        .iter()
        .any(|s| !s.exec && addr >= s.vaddr && addr - s.vaddr < s.filesz)
}

/// The first executable `PT_LOAD` segment whose file bytes cover `addr`.
fn exec_segment(info: &ElfInfo, addr: u64) -> Option<Segment> {
    info.segments
        .iter()
        .find(|s| s.exec && addr >= s.vaddr && addr - s.vaddr < s.filesz)
        .copied()
}

/// The file bytes of `[addr, addr + len)` in `seg` (which covers `addr`),
/// cut at the file's end.
fn file_bytes<'a>(bytes: &'a [u8], seg: &Segment, addr: u64, len: u64) -> &'a [u8] {
    let Some(offset) = seg.offset.checked_add(addr.wrapping_sub(seg.vaddr)) else {
        return &[];
    };
    let (Ok(offset), Ok(len)) = (usize::try_from(offset), usize::try_from(len)) else {
        return &[];
    };
    let rest = bytes.get(offset..).unwrap_or_default();
    rest.get(..len).unwrap_or(rest)
}

/// The file bytes of `[addr, addr + len)` from any segment covering all of
/// it, or `None`.
fn read_at<'a>(bytes: &'a [u8], info: &ElfInfo, addr: u64, len: u64) -> Option<&'a [u8]> {
    let seg = info.segments.iter().find(|s| {
        addr >= s.vaddr
            && (addr - s.vaddr)
                .checked_add(len)
                .is_some_and(|end| end <= s.filesz)
    })?;
    let got = file_bytes(bytes, seg, addr, len);
    (got.len() as u64 == len).then_some(got)
}

fn hex_bytes(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for (i, b) in raw.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// One decoded line before naming.
struct Raw {
    addr: u64,
    bytes: String,
    text: String,
    branch: Option<u64>,
    data: Option<u64>,
}

impl Raw {
    /// Bytes that don't decode: `.byte 0x.., 0x..`.
    fn undecoded(addr: u64, raw: &[u8]) -> Raw {
        let mut text = String::from(".byte ");
        for (i, b) in raw.iter().enumerate() {
            if i > 0 {
                text.push_str(", ");
            }
            let _ = write!(text, "{b:#04x}");
        }
        Raw {
            addr,
            bytes: hex_bytes(raw),
            text,
            branch: None,
            data: None,
        }
    }
}

/// AArch64, 4 bytes at a time; also whether `MAX_DISASM_INSNS` cut it.
fn decode_arm64(code: &[u8], start: u64) -> (Vec<Raw>, bool) {
    let decoder = InstDecoder::default();
    // The page each register got from an `adrp`, until anything touches it.
    let mut pages: [Option<u64>; 31] = [None; 31];
    let mut out = Vec::with_capacity((code.len() / 4 + 1).min(MAX_DISASM_INSNS));
    let mut pc = start;
    for word in code.chunks(4) {
        if out.len() >= MAX_DISASM_INSNS {
            return (out, true);
        }
        let decoded = if word.len() == 4 {
            decoder.decode(&mut U8Reader::new(word)).ok()
        } else {
            None
        };
        match decoded {
            Some(insn) => out.push(arm64_line(&insn, pc, word, &mut pages)),
            None => {
                pages = [None; 31];
                out.push(Raw::undecoded(pc, word));
            }
        }
        pc = pc.wrapping_add(4);
    }
    (out, false)
}

fn arm64_line(
    insn: &yaxpeax_arm::armv8::a64::Instruction,
    pc: u64,
    word: &[u8],
    pages: &mut [Option<u64>; 31],
) -> Raw {
    let mut text = String::new();
    let _ = write!(text, "{insn}");
    let mut branch = None;
    let mut data = None;
    let mut page = None;
    let pc_offset = insn.operands.iter().find_map(|o| match o {
        Operand::PCOffset(off) => Some(*off),
        _ => None,
    });
    if let Some(off) = pc_offset {
        let base = if insn.opcode == Opcode::ADRP {
            pc & !0xfff
        } else {
            pc
        };
        let abs = base.wrapping_add(off as u64);
        // yaxpeax prints the offset as `$+0x..`/`$-0x..`; show the address.
        let token = if off < 0 {
            format!("$-{:#x}", off.wrapping_neg())
        } else {
            format!("$+{off:#x}")
        };
        text = text.replacen(&token, &format!("{abs:#x}"), 1);
        match insn.opcode {
            Opcode::B
            | Opcode::BL
            | Opcode::CBZ
            | Opcode::CBNZ
            | Opcode::TBZ
            | Opcode::TBNZ
            | Opcode::Bcc(_)
            | Opcode::BCcc(_) => branch = Some(abs),
            Opcode::ADRP => page = Some(abs),
            Opcode::ADR | Opcode::LDR | Opcode::LDRSW | Opcode::PRFM => data = Some(abs),
            _ => {}
        }
    }
    // `add xd, xn, #imm` after `adrp xn` is the full address.
    if insn.opcode == Opcode::ADD
        && let [
            Operand::RegisterOrSP(SizeCode::X, _),
            Operand::RegisterOrSP(SizeCode::X, n),
            imm,
            _,
        ] = insn.operands
        && let Some(Some(base)) = pages.get(usize::from(n))
    {
        let imm = match imm {
            Operand::Immediate(i) => Some(u64::from(i)),
            Operand::ImmShift(i, 12) => Some(u64::from(i) << 12),
            _ => None,
        };
        data = imm.map(|i| base.wrapping_add(i));
    }
    // Anything that names a register may change it: forget its page. A
    // branch (or an indirect one) leaves the straight line: forget all.
    if branch.is_some()
        || matches!(
            insn.opcode,
            Opcode::BR
                | Opcode::BLR
                | Opcode::RET
                | Opcode::RETAA
                | Opcode::RETAB
                | Opcode::BRAA
                | Opcode::BRAAZ
                | Opcode::BRAB
                | Opcode::BRABZ
                | Opcode::BLRAA
                | Opcode::BLRAAZ
                | Opcode::BLRAB
                | Opcode::BLRABZ
                | Opcode::ERET
                | Opcode::ERETAA
                | Opcode::ERETAB
                | Opcode::DRPS
                | Opcode::SVC
                | Opcode::HVC
                | Opcode::SMC
        )
    {
        *pages = [None; 31];
    } else {
        for o in &insn.operands {
            for r in operand_regs(o).into_iter().flatten() {
                if let Some(p) = pages.get_mut(usize::from(r)) {
                    *p = None;
                }
            }
        }
    }
    if let (Some(page), Some(Operand::Register(SizeCode::X, rd))) = (page, insn.operands.first())
        && let Some(p) = pages.get_mut(usize::from(*rd))
    {
        *p = Some(page);
    }
    Raw {
        addr: pc,
        bytes: hex_bytes(word),
        text,
        branch,
        data,
    }
}

/// The general-purpose registers an operand names.
fn operand_regs(o: &Operand) -> [Option<u16>; 2] {
    match *o {
        Operand::Register(_, r)
        | Operand::RegisterOrSP(_, r)
        | Operand::RegShift(_, _, _, r)
        | Operand::RegPreIndex(r, _, _)
        | Operand::RegPostIndex(r, _) => [Some(r), None],
        Operand::RegisterPair(_, r) => [Some(r), r.checked_add(1)],
        Operand::RegRegOffset(a, b, ..) | Operand::RegPostIndexReg(a, b) => [Some(a), Some(b)],
        _ => [None, None],
    }
}

/// x86 or x86_64 (`bitness` 32 or 64), Intel syntax; one byte at a time
/// over what doesn't decode. Also whether `MAX_DISASM_INSNS` cut it.
fn decode_x86(code: &[u8], start: u64, bitness: u32) -> (Vec<Raw>, bool) {
    let mut out = Vec::with_capacity(code.len().min(MAX_DISASM_INSNS));
    let Ok(mut decoder) = Decoder::try_with_ip(bitness, code, start, DecoderOptions::NONE) else {
        return (out, false);
    };
    let mut formatter = IntelFormatter::new();
    let options = formatter.options_mut();
    options.set_hex_prefix("0x");
    options.set_hex_suffix("");
    options.set_uppercase_hex(false);
    options.set_branch_leading_zeros(false);
    options.set_space_after_operand_separator(true);
    let mut insn = Instruction::default();
    while decoder.can_decode() {
        if out.len() >= MAX_DISASM_INSNS {
            return (out, true);
        }
        let pos = decoder.position();
        let ip = decoder.ip();
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            let byte = code.get(pos..pos.saturating_add(1)).unwrap_or_default();
            out.push(Raw::undecoded(ip, byte));
            if decoder.set_position(pos.saturating_add(1)).is_err() {
                break;
            }
            decoder.set_ip(ip.wrapping_add(1));
            continue;
        }
        let raw = code
            .get(pos..pos.saturating_add(insn.len()))
            .unwrap_or_default();
        let mut text = String::new();
        formatter.format(&insn, &mut text);
        let branch = insn
            .op_kinds()
            .any(|k| {
                matches!(
                    k,
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                )
            })
            .then(|| insn.near_branch_target());
        let data = insn
            .is_ip_rel_memory_operand()
            .then(|| insn.ip_rel_memory_address());
        out.push(Raw {
            addr: ip,
            bytes: hex_bytes(raw),
            text,
            branch,
            data,
        });
    }
    (out, false)
}

/// The symbols, PLT and segments targets are named from, built once per
/// call.
struct Names<'a> {
    /// (value, size, name) sorted by value, one per value (sized, dynamic,
    /// global ones preferred).
    syms: Vec<(u64, u64, &'a str)>,
    segments: &'a [Segment],
    /// `.plt`'s address range, where only `plt` names anything.
    plt_range: Option<(u64, u64)>,
    plt: Option<Plt<'a>>,
    notes: Vec<&'static str>,
}

/// A PLT whose layout matched: entry `i` at `first + 16 * i`.
struct Plt<'a> {
    arch: Arch,
    bytes: &'a [u8],
    info: &'a ElfInfo,
    first: u64,
    count: u64,
    /// (relocation index, name) sorted by index.
    slots: Vec<(u32, &'a str)>,
}

impl<'a> Names<'a> {
    fn new(arch: Arch, bytes: &'a [u8], info: &'a ElfInfo) -> Names<'a> {
        let mut syms: Vec<(&'a crate::elf::Symbol, u64)> = info
            .symbols
            .iter()
            .filter(|s| s.defined && s.value != 0 && !s.name.is_empty() && s.kind != SymKind::Other)
            .map(|s| (s, s.value))
            .collect();
        syms.sort_by_key(|&(s, v)| (v, s.size == 0, s.from_symtab, !s.global));
        syms.dedup_by_key(|&mut (_, v)| v);
        let syms = syms
            .into_iter()
            .map(|(s, v)| (v, s.size, s.name.as_str()))
            .collect();
        let mut notes = Vec::new();
        if info.symbols_unreadable {
            notes.push(NOTE_SYMBOLS);
        }
        let mut plt_sections = info
            .sections
            .iter()
            .filter(|s| s.name == ".plt" && s.kind != SHT_NOBITS);
        let section = match (plt_sections.next(), plt_sections.next()) {
            (Some(s), None) => Some(s),
            _ => None,
        };
        let plt_range = section.map(|s| (s.addr, s.addr.saturating_add(s.size)));
        let plt = if info.plt_unreadable {
            notes.push(NOTE_PLT_UNREADABLE);
            None
        } else if info.plt.is_empty() {
            None
        } else if arch == Arch::X86 {
            notes.push(NOTE_PLT_X86);
            None
        } else if let Some(section) = section {
            let plt = Plt::new(arch, bytes, info, section.addr, section.size);
            if plt.is_none() {
                notes.push(NOTE_PLT_LAYOUT);
            }
            plt
        } else {
            notes.push(NOTE_PLT_NO_SECTION);
            None
        };
        Names {
            syms,
            segments: &info.segments,
            plt_range,
            plt,
            notes,
        }
    }

    /// The first symbol value past `addr`.
    fn next_start(&self, addr: u64) -> Option<u64> {
        let idx = self.syms.partition_point(|s| s.0 <= addr);
        self.syms.get(idx).map(|s| s.0)
    }

    /// The end of the sized symbol that covers `addr`.
    fn containing_end(&self, addr: u64) -> Option<u64> {
        let idx = self.syms.partition_point(|s| s.0 <= addr).checked_sub(1)?;
        let &(value, size, _) = self.syms.get(idx)?;
        (size > 0 && addr - value < size).then(|| value.saturating_add(size))
    }

    /// The name for a branch or call target.
    fn code_name(&self, target: u64) -> Option<String> {
        if self
            .plt_range
            .is_some_and(|(start, end)| target >= start && target < end)
        {
            return self.plt.as_ref().and_then(|p| p.name(target));
        }
        self.nearest(target)
    }

    /// `<sym+0x..>` for the symbol covering `addr`: within its size, or for
    /// a size-0 symbol, in its segment before the next symbol.
    fn nearest(&self, addr: u64) -> Option<String> {
        let idx = self.syms.partition_point(|s| s.0 <= addr).checked_sub(1)?;
        let &(value, size, name) = self.syms.get(idx)?;
        let off = addr - value;
        let covers = if size > 0 {
            off < size
        } else {
            self.segments
                .iter()
                .any(|s| value >= s.vaddr && addr - s.vaddr < s.filesz)
        };
        if !covers {
            return None;
        }
        let name = plain(name, MAX_NOTE - 24);
        Some(if off == 0 {
            format!("<{name}>")
        } else {
            format!("<{name}+{off:#x}>")
        })
    }
}

impl<'a> Plt<'a> {
    /// The PLT at `addr` (`size` bytes) when its layout is lld's for `arch`
    /// and every relocation index has an entry; else `None`.
    fn new(arch: Arch, bytes: &'a [u8], info: &'a ElfInfo, addr: u64, size: u64) -> Option<Self> {
        let header = match arch {
            Arch::Arm64 => 32,
            Arch::X86_64 => 16,
            Arch::X86 => return None,
        };
        let body = size.checked_sub(header)?;
        if body % 16 != 0 {
            return None;
        }
        let count = body / 16;
        let max_index = info.plt.iter().map(|p| p.index).max()?;
        if u64::from(max_index) >= count {
            return None;
        }
        let plt0 = read_at(bytes, info, addr, header)?;
        let plt0_ok = match arch {
            Arch::Arm64 => plt0.get(..4) == Some(&A64_PLT0.to_le_bytes()[..]),
            _ => {
                plt0.get(..2) == Some(&[0xff, 0x35][..])
                    && plt0.get(6..8) == Some(&[0xff, 0x25][..])
            }
        };
        if !plt0_ok {
            return None;
        }
        let mut slots: Vec<(u32, &'a str)> = info
            .plt
            .iter()
            .map(|p| (p.index, p.symbol.as_str()))
            .collect();
        slots.sort_by_key(|s| s.0);
        Some(Plt {
            arch,
            bytes,
            info,
            first: addr.checked_add(header)?,
            count,
            slots,
        })
    }

    /// `<name@plt>` when `target` is the start of an entry whose bytes are
    /// a PLT entry for its slot, and `.rela.plt` names that slot.
    fn name(&self, target: u64) -> Option<String> {
        let off = target.checked_sub(self.first)?;
        if off % 16 != 0 || off / 16 >= self.count {
            return None;
        }
        let index = u32::try_from(off / 16).ok()?;
        let entry = read_at(self.bytes, self.info, target, 16)?;
        let word = |at: usize| -> Option<u32> {
            let b = entry.get(at..at + 4)?;
            Some(u32::from_le_bytes([
                *b.first()?,
                *b.get(1)?,
                *b.get(2)?,
                *b.get(3)?,
            ]))
        };
        let ok = match self.arch {
            // adrp x16, …; ldr x17, [x16, #…]; add x16, x16, #…; br x17
            Arch::Arm64 => {
                word(0)? & 0x9f00_001f == 0x9000_0010
                    && word(4)? & 0xffc0_03ff == 0xf940_0211
                    && word(8)? & 0xffc0_03ff == 0x9100_0210
                    && word(12)? == A64_BR_X17
            }
            // jmp [rip+…]; push <index>; jmp PLT0
            _ => {
                entry.get(..2) == Some(&[0xff, 0x25][..])
                    && entry.get(6) == Some(&0x68)
                    && word(7)? == index
                    && entry.get(11) == Some(&0xe9)
            }
        };
        if !ok {
            return None;
        }
        let at = self.slots.binary_search_by_key(&index, |s| s.0).ok()?;
        let &(_, name) = self.slots.get(at)?;
        Some(format!("<{}@plt>", plain(name, MAX_NOTE - 24)))
    }
}

/// The strings data references are annotated with, sorted by address. Build
/// it once per library (`new`, or `from_native` over the list the Strings
/// view already has) and pass it to `disassemble_with`, so a call doesn't
/// scan the library again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisasmStrings {
    /// (address, text) sorted by address.
    list: Vec<(u64, String)>,
    unreadable: bool,
    truncated: bool,
}

impl DisasmStrings {
    /// Scans the library with `native_strings`.
    pub fn new(bytes: &[u8], info: &ElfInfo) -> DisasmStrings {
        DisasmStrings::from_native(native_strings(bytes, info), info)
    }

    /// From a `native_strings` result for the same library.
    /// Only runs in a non-executable segment (and in none that is
    /// executable) are kept: the Strings view keeps code runs, notes don't.
    pub fn from_native(found: NativeStrings, info: &ElfInfo) -> DisasmStrings {
        let mut list: Vec<(u64, String)> = found
            .strings
            .into_iter()
            .filter(|(addr, _)| !in_exec(info, *addr) && in_data(info, *addr))
            .collect();
        list.sort_by_key(|s| s.0);
        DisasmStrings {
            list,
            unreadable: found.unreadable,
            truncated: found.truncated,
        }
    }

    /// What the notes say about these strings.
    fn notes(&self) -> impl Iterator<Item = String> {
        let unreadable = self.unreadable.then(|| NOTE_STRINGS.to_string());
        let truncated = self.truncated.then(|| NOTE_STRINGS_CUT.to_string());
        unreadable.into_iter().chain(truncated)
    }

    /// The quoted rest of the run `addr` lies in.
    fn at(&self, addr: u64) -> Option<String> {
        let idx = self.list.partition_point(|s| s.0 <= addr).checked_sub(1)?;
        let (start, text) = self.list.get(idx)?;
        let off = usize::try_from(addr - start).ok()?;
        let rest = text.get(off..).filter(|r| !r.is_empty())?;
        Some(format!("\"{}\"", plain(rest, MAX_NOTE)))
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::elf::{ElfClass, PltSlot, Section, Segment, SymKind, Symbol, SymbolSource};

    const CODE: u64 = 0x10000;
    const DATA: u64 = 0x20000;
    const EM_386: u16 = 3;
    const EM_ARM: u16 = 40;
    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;

    fn sym(name: &str, value: u64, size: u64) -> Symbol {
        Symbol {
            name: name.to_string(),
            value,
            size,
            kind: SymKind::Func,
            global: true,
            defined: true,
            from_symtab: false,
            jni: None,
            name_cut: false,
        }
    }

    /// A library whose file is `code` (mapped executable at `CODE`) followed
    /// by `data` (mapped read-only at `DATA`).
    fn lib(machine: u16, code: &[u8], data: &[u8], symbols: Vec<Symbol>) -> (Vec<u8>, ElfInfo) {
        let mut bytes = code.to_vec();
        bytes.extend_from_slice(data);
        let class = if machine == EM_386 || machine == EM_ARM {
            ElfClass::Elf32
        } else {
            ElfClass::Elf64
        };
        let info = ElfInfo {
            class,
            machine,
            sections: Vec::new(),
            segments: vec![
                Segment {
                    vaddr: CODE,
                    offset: 0,
                    filesz: code.len() as u64,
                    exec: true,
                },
                Segment {
                    vaddr: DATA,
                    offset: code.len() as u64,
                    filesz: data.len() as u64,
                    exec: false,
                },
            ],
            symbols,
            needed: Vec::new(),
            plt: Vec::new(),
            source: SymbolSource::DynamicSegment,
            notes: Vec::new(),
            truncated: false,
            sections_unreadable: false,
            symbols_unreadable: false,
            plt_unreadable: false,
        };
        (bytes, info)
    }

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn at(name: &str) -> DisasmStart {
        DisasmStart::Symbol(name.to_string())
    }

    #[test]
    fn arm64_known_bytes_disassemble() {
        let code = words(&[0xd503201f, 0x910003fd, 0x94000002, 0xd503201f, 0xd65f03c0]);
        let (bytes, info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![sym("f", CODE, 16), sym("g", CODE + 16, 4)],
        );
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.arch, Arch::Arm64);
        assert_eq!(d.start, CODE);
        assert!(!d.cut);
        assert_eq!(d.lines.len(), 4);
        assert_eq!(d.lines[0].text, "nop");
        assert_eq!(d.lines[0].addr, CODE);
        assert_eq!(d.lines[0].bytes, "1f 20 03 d5");
        assert_eq!(d.lines[1].text, "mov x29, sp");
        let bl = &d.lines[2];
        assert_eq!(bl.addr, CODE + 8);
        assert_eq!(bl.text, "bl 0x10010");
        assert_eq!(bl.target, Some(CODE + 16));
        assert_eq!(bl.note.as_deref(), Some("<g>"));
        assert_eq!(d.lines[0].target, None);
    }

    #[test]
    fn x86_64_known_bytes_disassemble() {
        let code = [0x55, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3];
        let (bytes, info) = lib(
            EM_X86_64,
            &code,
            &[],
            vec![sym("f", CODE, 6), sym("g", CODE + 6, 1)],
        );
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.arch, Arch::X86_64);
        assert_eq!(d.lines.len(), 2);
        assert_eq!(d.lines[0].text, "push rbp");
        assert_eq!(d.lines[0].bytes, "55");
        let call = &d.lines[1];
        assert_eq!(call.addr, CODE + 1);
        assert_eq!(call.bytes, "e8 00 00 00 00");
        assert_eq!(call.text, "call 0x10006");
        assert_eq!(call.target, Some(CODE + 6));
        assert_eq!(call.note.as_deref(), Some("<g>"));
    }

    #[test]
    fn x86_32_and_64_disassemble() {
        let code = [0x48, 0x89, 0xe5];
        let (bytes, info) = lib(EM_386, &code, &[], vec![sym("f", CODE, 3)]);
        assert_eq!(arch_of(&info), Ok(Arch::X86));
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.arch, Arch::X86);
        let texts: Vec<&str> = d.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, ["dec eax", "mov ebp, esp"]);

        let (bytes, info) = lib(EM_X86_64, &code, &[], vec![sym("f", CODE, 3)]);
        assert_eq!(arch_of(&info), Ok(Arch::X86_64));
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        let texts: Vec<&str> = d.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, ["mov rbp, rsp"]);
    }

    #[test]
    fn arm32_is_refused_with_reason() {
        let (bytes, info) = lib(EM_ARM, &[0; 8], &[], vec![sym("f", CODE, 8)]);
        assert_eq!(arch_of(&info), Err(ARM32_REFUSED));
        assert_eq!(arch_of(&info), Err("ARM32 isn't disassembled"));
        let err = disassemble(&bytes, &info, at("f")).unwrap_err();
        assert_eq!(err, ARM32_REFUSED);
        let err = disassemble(&bytes, &info, DisasmStart::Address(CODE)).unwrap_err();
        assert_eq!(err, ARM32_REFUSED);
        let (_, mut other) = lib(EM_AARCH64, &[], &[], vec![]);
        other.machine = 8; // MIPS
        assert!(arch_of(&other).is_err());
    }

    #[test]
    fn thumb_bit_is_refused() {
        let code = words(&[0xd503201f; 4]);
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("t", CODE + 1, 8)]);
        let err = disassemble(&bytes, &info, DisasmStart::Address(CODE + 1)).unwrap_err();
        assert!(err.contains("Thumb bit"), "{err}");
        let err = disassemble(&bytes, &info, at("t")).unwrap_err();
        assert!(err.contains("Thumb bit"), "{err}");
        // Not 4-aligned is refused too, without blaming Thumb.
        let err = disassemble(&bytes, &info, DisasmStart::Address(CODE + 2)).unwrap_err();
        assert!(err.contains("4-byte"), "{err}");
        // An odd address is fine on x86.
        let (bytes, info) = lib(EM_X86_64, &[0x90; 4], &[], vec![]);
        assert!(disassemble(&bytes, &info, DisasmStart::Address(CODE + 1)).is_ok());
    }

    #[test]
    fn function_capped_at_64_kib() {
        let code = words(&vec![0xd503201f; (80 << 10) / 4]);
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("big", CODE, 80 << 10)]);
        let d = disassemble(&bytes, &info, at("big")).unwrap();
        assert!(d.cut);
        assert_eq!(d.lines.len(), MAX_DISASM_BYTES / 4);
        assert_eq!(
            d.lines.last().unwrap().addr,
            CODE + MAX_DISASM_BYTES as u64 - 4
        );
        assert!(
            d.notes.iter().any(|n| n.contains("64 KiB")),
            "{:?}",
            d.notes
        );

        // One-byte instructions stop at the instruction cap first.
        let code = vec![0x90; 70 << 10];
        let (bytes, info) = lib(EM_X86_64, &code, &[], vec![sym("big", CODE, 70 << 10)]);
        let d = disassemble(&bytes, &info, at("big")).unwrap();
        assert!(d.cut);
        assert_eq!(d.lines.len(), MAX_DISASM_INSNS);
        assert!(d.notes.iter().any(|n| n.contains("16384")), "{:?}", d.notes);

        // A size within the cap isn't cut.
        let (bytes, info) = lib(EM_X86_64, &code, &[], vec![sym("small", CODE, 16)]);
        let d = disassemble(&bytes, &info, at("small")).unwrap();
        assert!(!d.cut);
        assert_eq!(d.lines.len(), 16);
    }

    #[test]
    fn undecodable_bytes_continue() {
        // 0x06 (push es) doesn't exist in 64-bit mode.
        let (bytes, info) = lib(EM_X86_64, &[0x06, 0x90], &[], vec![sym("f", CODE, 2)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        let texts: Vec<&str> = d.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, [".byte 0x06", "nop"]);
        assert_eq!(d.lines[1].addr, CODE + 1);

        // A truncated instruction at the end is shown byte by byte.
        let (bytes, info) = lib(EM_X86_64, &[0x90, 0xe8, 0x00], &[], vec![sym("f", CODE, 3)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        let texts: Vec<&str> = d.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, ["nop", ".byte 0xe8", ".byte 0x00"]);

        // AArch64 steps 4 bytes over an unallocated word; a short tail is
        // shown as bytes.
        let mut code = words(&[0xffff_ffff, 0xd503201f]);
        code.extend_from_slice(&[0xaa, 0xbb]);
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("f", CODE, 10)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        let texts: Vec<&str> = d.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts,
            [".byte 0xff, 0xff, 0xff, 0xff", "nop", ".byte 0xaa, 0xbb"]
        );
        assert_eq!(d.lines[1].addr, CODE + 4);
    }

    /// An AArch64 library with a lld-style `.plt` at `CODE + 0x100`: PLT0
    /// (32 bytes) and `slots` 16-byte entries; a `bl` at `CODE` calls entry 1.
    fn arm64_plt(slots: u32) -> (Vec<u8>, ElfInfo) {
        let plt_at = 0x100u64;
        let entry = |_i: u32| [0x90000010u32, 0xf9400211, 0x91000210, 0xd61f0220];
        let mut ws = vec![0x94000000 | ((plt_at + 32 + 16) / 4) as u32, 0xd65f03c0];
        ws.resize(plt_at as usize / 4, 0xd503201f);
        ws.extend([
            0xa9bf7bf0, 0x90000010, 0xf9400211, 0x91000210, 0xd61f0220, 0xd503201f, 0xd503201f,
            0xd503201f,
        ]);
        for i in 0..slots {
            ws.extend(entry(i));
        }
        let code = words(&ws);
        let (bytes, mut info) = lib(EM_AARCH64, &code, &[], vec![sym("f", CODE, 8)]);
        info.sections.push(Section {
            name: ".plt".to_string(),
            kind: 1,
            flags: 6,
            addr: CODE + plt_at,
            offset: plt_at,
            size: 32 + 16 * u64::from(slots),
        });
        info.plt = vec![
            PltSlot {
                index: 0,
                symbol: "puts".to_string(),
            },
            PltSlot {
                index: 1,
                symbol: "strlen".to_string(),
            },
        ];
        (bytes, info)
    }

    /// The same for x86_64: PLT0 16 bytes, entries 16 bytes
    /// (`jmp [rip+x]; push <index>; jmp PLT0`); a `call` at `CODE` calls
    /// entry 1.
    fn x86_64_plt(slots: u32) -> (Vec<u8>, ElfInfo) {
        let plt_at = 0x100usize;
        let mut code = vec![0xe8];
        code.extend(((plt_at + 16 + 16 - 5) as u32).to_le_bytes());
        code.push(0xc3);
        code.resize(plt_at, 0x90);
        code.extend([
            0xff, 0x35, 0, 0, 0, 0, 0xff, 0x25, 0, 0, 0, 0, 0x0f, 0x1f, 0x40, 0x00,
        ]);
        for i in 0..slots {
            code.extend([0xff, 0x25, 0, 0, 0, 0, 0x68]);
            code.extend(i.to_le_bytes());
            code.extend([0xe9, 0, 0, 0, 0]);
        }
        let (bytes, mut info) = lib(EM_X86_64, &code, &[], vec![sym("f", CODE, 6)]);
        info.sections.push(Section {
            name: ".plt".to_string(),
            kind: 1,
            flags: 6,
            addr: CODE + plt_at as u64,
            offset: plt_at as u64,
            size: 16 + 16 * u64::from(slots),
        });
        info.plt = vec![
            PltSlot {
                index: 0,
                symbol: "puts".to_string(),
            },
            PltSlot {
                index: 1,
                symbol: "strlen".to_string(),
            },
        ];
        (bytes, info)
    }

    #[test]
    fn call_into_plt_named_from_rela_plt() {
        let (bytes, info) = arm64_plt(2);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].target, Some(CODE + 0x100 + 32 + 16));
        assert_eq!(d.lines[0].note.as_deref(), Some("<strlen@plt>"));

        let (bytes, info) = x86_64_plt(2);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].target, Some(CODE + 0x100 + 16 + 16));
        assert_eq!(d.lines[0].note.as_deref(), Some("<strlen@plt>"));
    }

    #[test]
    fn plt_layout_mismatch_gives_no_name() {
        // A `.plt` size that isn't PLT0 plus whole entries.
        let (bytes, mut info) = arm64_plt(2);
        info.sections[0].size += 8;
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].target, Some(CODE + 0x100 + 48));
        assert_eq!(d.lines[0].note, None);
        assert!(d.notes.iter().any(|n| n.contains("PLT")), "{:?}", d.notes);

        // Fewer entries than the relocations name.
        let (bytes, mut info) = x86_64_plt(2);
        info.sections[0].size = 16 + 16;
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);

        // An entry whose bytes aren't a PLT entry (here: the push names
        // another index).
        let (mut bytes, info) = x86_64_plt(2);
        bytes[0x100 + 16 + 16 + 7] = 5;
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);

        // PLT0 isn't the expected one.
        let (mut bytes, info) = arm64_plt(2);
        bytes[0x100] = 0;
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);

        // Unreadable PLT relocations: no name, and the notes say why.
        let (bytes, mut info) = arm64_plt(2);
        info.plt.clear();
        info.plt_unreadable = true;
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);
        assert!(d.notes.iter().any(|n| n.contains("PLT")), "{:?}", d.notes);

        // No section headers: the PLT can't be found, so nothing is named.
        let (bytes, mut info) = x86_64_plt(2);
        info.sections.clear();
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);
        assert!(d.notes.iter().any(|n| n.contains("PLT")), "{:?}", d.notes);
    }

    #[test]
    fn target_annotated_with_nearest_symbol() {
        // bl +0x18 from CODE -> CODE + 0x18 = g + 0x10; b -> past every symbol.
        let mut ws = vec![0x94000006, 0x14000400];
        ws.resize(16, 0xd503201f);
        let code = words(&ws);
        let (bytes, info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![sym("f", CODE, 8), sym("g", CODE + 8, 32)],
        );
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].target, Some(CODE + 0x18));
        assert_eq!(d.lines[0].note.as_deref(), Some("<g+0x10>"));
        assert_eq!(d.lines[1].target, Some(CODE + 4 + 0x1000));
        assert_eq!(d.lines[1].note, None);

        // A size-0 symbol names targets up to the next symbol in its segment.
        let (bytes, info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![
                sym("f", CODE, 8),
                sym("h", CODE + 8, 0),
                sym("k", CODE + 0x20, 4),
            ],
        );
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note.as_deref(), Some("<h+0x10>"));

        // Unreadable symbols: nothing is named, and the notes say why.
        let (bytes, mut info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![sym("f", CODE, 8), sym("g", CODE + 8, 32)],
        );
        info.symbols.retain(|s| s.name == "f");
        info.symbols_unreadable = true;
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);
        assert!(
            d.notes.iter().any(|n| n.contains("symbols")),
            "{:?}",
            d.notes
        );
    }

    #[test]
    fn size_zero_symbol_runs_to_the_next_symbol() {
        let code = words(&[0xd503201f; 8]);
        let (bytes, info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![sym("f", CODE, 0), sym("g", CODE + 12, 4)],
        );
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines.len(), 3);
        assert!(!d.cut);
        // With no later symbol it runs to the end of the segment.
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("f", CODE + 8, 0)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines.len(), 6);
    }

    #[test]
    fn address_start_runs_to_its_function_end() {
        let code = words(&[0xd503201f; 8]);
        let (bytes, info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![sym("f", CODE, 16), sym("g", CODE + 16, 16)],
        );
        let d = disassemble(&bytes, &info, DisasmStart::Address(CODE + 4)).unwrap();
        assert_eq!(d.start, CODE + 4);
        assert_eq!(d.lines.len(), 3);
    }

    #[test]
    fn disassembly_from_a_cut_name_says_so() {
        let code = words(&[0xd503201f, 0xd65f03c0]);
        let cut = Symbol {
            name_cut: true,
            ..sym("f", CODE, 8)
        };
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![cut]);
        assert!(disassemble(&bytes, &info, at("f")).unwrap().symbol_cut);
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("f", CODE, 8)]);
        assert!(!disassemble(&bytes, &info, at("f")).unwrap().symbol_cut);
        let d = disassemble(&bytes, &info, DisasmStart::Address(CODE)).unwrap();
        assert!(!d.symbol_cut, "an address names no symbol");
    }

    #[test]
    fn missing_symbol_is_refused() {
        let (bytes, mut info) = lib(EM_AARCH64, &words(&[0xd503201f]), &[], vec![]);
        info.symbols.push(Symbol {
            defined: false,
            ..sym("imp", 0, 0)
        });
        let err = disassemble(&bytes, &info, at("nope")).unwrap_err();
        assert!(err.contains("nope"), "{err}");
        assert!(disassemble(&bytes, &info, at("imp")).is_err());
        // A long name is cut in the error.
        let long = "x".repeat(5_000);
        let err = disassemble(&bytes, &info, DisasmStart::Symbol(long)).unwrap_err();
        assert!(err.len() < 600, "{}", err.len());
    }

    #[test]
    fn string_load_annotated() {
        let data = b"\0Hello, world\0";
        // adrp x0, 0x20000; add x0, x0, #1; ret
        let code = words(&[0x90000080, 0x91000400, 0xd65f03c0]);
        let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 12)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].text, "adrp x0, 0x20000");
        assert_eq!(d.lines[0].note, None);
        assert_eq!(d.lines[1].note.as_deref(), Some("\"Hello, world\""));
        assert_eq!(d.lines[1].target, None);

        // A register overwritten between adrp and add isn't followed.
        // adrp x0; mov x0, x1 (orr x0, xzr, x1); add x0, x0, #1
        let code = words(&[0x90000080, 0xaa0103e0, 0x91000400]);
        let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 12)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[2].note, None);

        // Into the middle of a run: the rest of it. Outside any run: nothing.
        let code = words(&[0x90000080, 0x91002000, 0x90000080, 0x91003800]);
        let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 16)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[1].note.as_deref(), Some("\"world\""));
        assert_eq!(d.lines[3].note, None);

        // x86_64: lea rdi, [rip+0xfffa] -> 0x20001.
        let code = [0x48, 0x8d, 0x3d, 0xfa, 0xff, 0x00, 0x00, 0xc3];
        let (bytes, info) = lib(EM_X86_64, &code, data, vec![sym("f", CODE, 8)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].text, "lea rdi, [0x20001]");
        assert_eq!(d.lines[0].note.as_deref(), Some("\"Hello, world\""));
        assert_eq!(d.lines[0].target, None);
    }

    #[test]
    fn address_outside_exec_segment_refused() {
        let (bytes, info) = lib(EM_AARCH64, &words(&[0xd503201f; 4]), b"data", vec![]);
        for addr in [DATA, DATA + 4, 0, CODE + 16, u64::MAX - 3] {
            let err = disassemble(&bytes, &info, DisasmStart::Address(addr)).unwrap_err();
            assert!(err.contains("executable"), "{err}");
        }
        // A symbol in a data segment is refused too.
        let (bytes, info) = lib(
            EM_AARCH64,
            &words(&[0xd503201f]),
            b"data",
            vec![sym("d", DATA, 4)],
        );
        let err = disassemble(&bytes, &info, at("d")).unwrap_err();
        assert!(err.contains("executable"), "{err}");
        // A segment whose bytes lie past the file gives no lines, not a panic.
        let (bytes, mut info) = lib(EM_AARCH64, &words(&[0xd503201f]), &[], vec![]);
        info.segments[0].filesz = 1 << 20;
        let d = disassemble(&bytes, &info, DisasmStart::Address(CODE)).unwrap();
        assert_eq!(d.lines.len(), 1);
        assert!(d.cut);
    }

    #[test]
    fn lea_to_function_named_by_symbol_not_string() {
        // caller: lea rdi, [rip+9] (-> CODE + 0x10); ret; nops.
        // thread_fn: push r15; push r14; push r13; push r12; push rbx;
        // sub rsp, 8; ret -- its bytes read "AWAVAUATSH".
        let mut code = vec![0x48, 0x8d, 0x3d, 0x09, 0x00, 0x00, 0x00, 0xc3];
        code.resize(0x10, 0x90);
        code.extend([
            0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x08, 0xc3,
        ]);
        let (bytes, info) = lib(
            EM_X86_64,
            &code,
            &[],
            vec![sym("caller", CODE, 8), sym("thread_fn", CODE + 0x10, 14)],
        );
        let d = disassemble(&bytes, &info, at("caller")).unwrap();
        assert_eq!(d.lines[0].text, "lea rdi, [0x10010]");
        assert_eq!(d.lines[0].note.as_deref(), Some("<thread_fn>"));
        // With no symbol over it, code gets no note, never its bytes as text.
        let (bytes, info) = lib(EM_X86_64, &code, &[], vec![sym("caller", CODE, 8)]);
        let d = disassemble(&bytes, &info, at("caller")).unwrap();
        assert_eq!(d.lines[0].note, None);

        // AArch64: adr x0, #8 to a function whose words are printable.
        let code = words(&[0x10000040, 0xd65f03c0, 0x41424344, 0x45464748]);
        let (bytes, info) = lib(
            EM_AARCH64,
            &code,
            &[],
            vec![sym("f", CODE, 8), sym("g", CODE + 8, 8)],
        );
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].text, "adr x0, 0x10008");
        assert_eq!(d.lines[0].note.as_deref(), Some("<g>"));
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("f", CODE, 8)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].note, None);
    }

    #[test]
    fn string_note_only_from_data_segment() {
        let data = b"\0Hello, world\0";
        // adrp x0, 0x20000; add x0, x0, #1
        let code = words(&[0x90000080, 0x91000400]);
        // A symbol over the string wins over it.
        let mut msg = sym("msg", DATA + 1, 12);
        msg.kind = SymKind::Object;
        let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 8), msg]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[1].note.as_deref(), Some("<msg>"));

        // A string run inside an executable segment is never a note:
        // adr x0, #8 into "Hello, world" placed in the code.
        let mut code = words(&[0x10000040, 0xd65f03c0]);
        code.extend_from_slice(b"Hello, world\0\0\0\0");
        let (bytes, info) = lib(EM_AARCH64, &code, &[], vec![sym("f", CODE, 8)]);
        let d = disassemble(&bytes, &info, at("f")).unwrap();
        assert_eq!(d.lines[0].target, None);
        assert_eq!(d.lines[0].note, None);

        // The cached form gives the same notes as the plain call.
        let code = words(&[0x90000080, 0x91000400]);
        let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 8)]);
        let strings = DisasmStrings::new(&bytes, &info);
        let cached = disassemble_with(&bytes, &info, at("f"), &strings).unwrap();
        assert_eq!(cached, disassemble(&bytes, &info, at("f")).unwrap());
        assert_eq!(cached.lines[1].note.as_deref(), Some("\"Hello, world\""));
        let from_view =
            DisasmStrings::from_native(crate::elf::native_strings(&bytes, &info), &info);
        assert_eq!(
            disassemble_with(&bytes, &info, at("f"), &from_view).unwrap(),
            cached
        );
    }

    #[test]
    fn truncated_strings_are_noted() {
        let data = b"\0Hello, world\0";
        let code = words(&[0x90000080, 0x91000400]);
        let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 8)]);
        let mut found = crate::elf::native_strings(&bytes, &info);
        found.truncated = true;
        let strings = DisasmStrings::from_native(found, &info);
        let d = disassemble_with(&bytes, &info, at("f"), &strings).unwrap();
        assert!(
            d.notes.iter().any(|n| n.contains("more strings")),
            "{:?}",
            d.notes
        );
    }

    #[test]
    fn pac_returns_and_supervisor_calls_forget_pages() {
        // adrp x0, 0x20000; retaa; add x0, x0, #1
        // adrp x0, 0x20000; svc #0; add x0, x0, #1
        let data = b"\0Hello, world\0";
        for mid in [0xd65f0bff, 0xd4000001] {
            let code = words(&[0x90000080, mid, 0x91000400]);
            let (bytes, info) = lib(EM_AARCH64, &code, data, vec![sym("f", CODE, 12)]);
            let d = disassemble(&bytes, &info, at("f")).unwrap();
            assert_eq!(d.lines[2].note, None, "{:#x} {:?}", mid, d.lines[1].text);
        }
    }

    /// A small seeded generator (xorshift64*).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
        fn addr(&mut self) -> u64 {
            match self.below(4) {
                0 => CODE + self.below(0x2000),
                1 => self.next(),
                2 => u64::MAX - self.below(0x100),
                _ => DATA + self.below(0x100),
            }
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..600 {
            let machine = [EM_AARCH64, EM_X86_64, EM_386][round % 3];
            let len = rng.below(4096) as usize;
            let code: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let data: Vec<u8> = (0..rng.below(256))
                .map(|_| 0x20 + rng.below(0x60) as u8)
                .collect();
            let mut symbols = Vec::new();
            for i in 0..rng.below(12) {
                let mut s = sym(
                    &format!("s{i}"),
                    rng.addr(),
                    rng.next() % 0x3000 * rng.below(3),
                );
                s.defined = rng.below(5) != 0;
                symbols.push(s);
            }
            let (bytes, mut info) = lib(machine, &code, &data, symbols);
            if rng.below(3) == 0 {
                info.segments[0].vaddr = rng.addr();
                info.segments[0].filesz = rng.next() % 0x10_0000;
            }
            if rng.below(4) == 0 {
                info.segments[0].offset = rng.next();
            }
            if rng.below(2) == 0 {
                let addr = rng.addr();
                info.sections.push(Section {
                    name: ".plt".to_string(),
                    kind: 1,
                    flags: 6,
                    addr,
                    offset: rng.next(),
                    size: rng.next() % 0x400 * rng.below(3),
                });
                for i in 0..rng.below(6) {
                    info.plt.push(PltSlot {
                        index: (rng.below(40) as u32).wrapping_add(if i == 0 {
                            u32::MAX - 2
                        } else {
                            0
                        }),
                        symbol: format!("p{i}"),
                    });
                }
            }
            info.symbols_unreadable = rng.below(4) == 0;
            info.plt_unreadable = rng.below(4) == 0;
            let start = if rng.below(2) == 0 && !info.symbols.is_empty() {
                DisasmStart::Symbol(format!("s{}", rng.below(info.symbols.len() as u64)))
            } else {
                DisasmStart::Address(rng.addr())
            };
            if let Ok(d) = disassemble(&bytes, &info, start) {
                assert!(d.lines.len() <= MAX_DISASM_INSNS);
                for l in &d.lines {
                    assert!(l.text.len() <= 256 && !l.text.chars().any(char::is_control));
                    if let Some(n) = &l.note {
                        assert!(n.len() <= 300 && !n.chars().any(char::is_control));
                    }
                }
            }
        }
        // Every arch over a run of random words, decoded straight through.
        for machine in [EM_AARCH64, EM_X86_64, EM_386] {
            let code: Vec<u8> = (0..MAX_DISASM_BYTES).map(|_| rng.next() as u8).collect();
            for _ in 0..8 {
                let mut chunk = code.clone();
                chunk.rotate_left(rng.below(code.len() as u64) as usize);
                let (bytes, info) = lib(
                    machine,
                    &chunk,
                    b"\0some string\0",
                    vec![
                        sym("f", CODE, chunk.len() as u64),
                        sym("g", CODE + 0x100, 0),
                    ],
                );
                let d = disassemble(&bytes, &info, at("f")).unwrap();
                assert!(!d.lines.is_empty());
            }
        }
    }
}
