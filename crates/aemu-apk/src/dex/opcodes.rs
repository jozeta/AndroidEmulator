//! The Dalvik opcode table: each of the 256 opcode slots with its smali
//! name, instruction format and the kind of index it carries, as AOSP's
//! "Dalvik bytecode" and "Dalvik executable instruction formats" pages list
//! them. The odex-only formats (`20bc`, `22cs`, `35ms`, `35mi`, `3rms`,
//! `3rmi`) are named here for completeness, but no slot uses them: their
//! opcodes are unused in a DEX file.

/// An instruction format, named as AOSP names it: the digits are the size in
/// 16-bit units and the register count, the letters the kind of extra data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F20bc,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F22cs,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F35ms,
    F35mi,
    F3rc,
    F3rms,
    F3rmi,
    F45cc,
    F4rcc,
    F51l,
}

impl Format {
    /// The instruction's size in 16-bit code units.
    pub fn units(self) -> usize {
        use Format::*;
        match self {
            F10x | F12x | F11n | F11x | F10t => 1,
            F20t | F20bc | F22x | F21t | F21s | F21h | F21c | F23x | F22b | F22t | F22s | F22c
            | F22cs => 2,
            F30t | F32x | F31i | F31t | F31c | F35c | F35ms | F35mi | F3rc | F3rms | F3rmi => 3,
            F45cc | F4rcc => 4,
            F51l => 5,
        }
    }
}

/// What an instruction's index names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexKind {
    None,
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    MethodHandle,
    /// `invoke-polymorphic`: a method index, and a proto index in
    /// `Insn::index2`.
    MethodAndProto,
}

/// One opcode slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpInfo {
    /// The smali name; [`UNUSED_NAME`] for an unused slot.
    pub name: &'static str,
    pub format: Format,
    pub index: IndexKind,
}

/// The name of an unused opcode slot (its format is `10x`).
pub const UNUSED_NAME: &str = "unused";

/// Whether an opcode slot is unused in a DEX file.
pub fn is_unused(op: u8) -> bool {
    matches!(op, 0x3e..=0x43 | 0x73 | 0x79..=0x7a | 0xe3..=0xf9)
}

/// The table entry of an opcode.
pub fn op_info(op: u8) -> &'static OpInfo {
    OPCODES.get(usize::from(op)).unwrap_or(&UNUSED)
}

const fn op(name: &'static str, format: Format, index: IndexKind) -> OpInfo {
    OpInfo {
        name,
        format,
        index,
    }
}

const UNUSED: OpInfo = op(UNUSED_NAME, Format::F10x, IndexKind::None);

use Format as F;
use IndexKind as I;

/// Every opcode slot, `0x00` to `0xff`.
pub static OPCODES: [OpInfo; 256] = [
    // 0x00
    op("nop", F::F10x, I::None),
    op("move", F::F12x, I::None),
    op("move/from16", F::F22x, I::None),
    op("move/16", F::F32x, I::None),
    op("move-wide", F::F12x, I::None),
    op("move-wide/from16", F::F22x, I::None),
    op("move-wide/16", F::F32x, I::None),
    op("move-object", F::F12x, I::None),
    op("move-object/from16", F::F22x, I::None),
    op("move-object/16", F::F32x, I::None),
    op("move-result", F::F11x, I::None),
    op("move-result-wide", F::F11x, I::None),
    op("move-result-object", F::F11x, I::None),
    op("move-exception", F::F11x, I::None),
    op("return-void", F::F10x, I::None),
    op("return", F::F11x, I::None),
    // 0x10
    op("return-wide", F::F11x, I::None),
    op("return-object", F::F11x, I::None),
    op("const/4", F::F11n, I::None),
    op("const/16", F::F21s, I::None),
    op("const", F::F31i, I::None),
    op("const/high16", F::F21h, I::None),
    op("const-wide/16", F::F21s, I::None),
    op("const-wide/32", F::F31i, I::None),
    op("const-wide", F::F51l, I::None),
    op("const-wide/high16", F::F21h, I::None),
    op("const-string", F::F21c, I::String),
    op("const-string/jumbo", F::F31c, I::String),
    op("const-class", F::F21c, I::Type),
    op("monitor-enter", F::F11x, I::None),
    op("monitor-exit", F::F11x, I::None),
    op("check-cast", F::F21c, I::Type),
    // 0x20
    op("instance-of", F::F22c, I::Type),
    op("array-length", F::F12x, I::None),
    op("new-instance", F::F21c, I::Type),
    op("new-array", F::F22c, I::Type),
    op("filled-new-array", F::F35c, I::Type),
    op("filled-new-array/range", F::F3rc, I::Type),
    op("fill-array-data", F::F31t, I::None),
    op("throw", F::F11x, I::None),
    op("goto", F::F10t, I::None),
    op("goto/16", F::F20t, I::None),
    op("goto/32", F::F30t, I::None),
    op("packed-switch", F::F31t, I::None),
    op("sparse-switch", F::F31t, I::None),
    op("cmpl-float", F::F23x, I::None),
    op("cmpg-float", F::F23x, I::None),
    op("cmpl-double", F::F23x, I::None),
    // 0x30
    op("cmpg-double", F::F23x, I::None),
    op("cmp-long", F::F23x, I::None),
    op("if-eq", F::F22t, I::None),
    op("if-ne", F::F22t, I::None),
    op("if-lt", F::F22t, I::None),
    op("if-ge", F::F22t, I::None),
    op("if-gt", F::F22t, I::None),
    op("if-le", F::F22t, I::None),
    op("if-eqz", F::F21t, I::None),
    op("if-nez", F::F21t, I::None),
    op("if-ltz", F::F21t, I::None),
    op("if-gez", F::F21t, I::None),
    op("if-gtz", F::F21t, I::None),
    op("if-lez", F::F21t, I::None),
    UNUSED,
    UNUSED,
    // 0x40
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    op("aget", F::F23x, I::None),
    op("aget-wide", F::F23x, I::None),
    op("aget-object", F::F23x, I::None),
    op("aget-boolean", F::F23x, I::None),
    op("aget-byte", F::F23x, I::None),
    op("aget-char", F::F23x, I::None),
    op("aget-short", F::F23x, I::None),
    op("aput", F::F23x, I::None),
    op("aput-wide", F::F23x, I::None),
    op("aput-object", F::F23x, I::None),
    op("aput-boolean", F::F23x, I::None),
    op("aput-byte", F::F23x, I::None),
    // 0x50
    op("aput-char", F::F23x, I::None),
    op("aput-short", F::F23x, I::None),
    op("iget", F::F22c, I::Field),
    op("iget-wide", F::F22c, I::Field),
    op("iget-object", F::F22c, I::Field),
    op("iget-boolean", F::F22c, I::Field),
    op("iget-byte", F::F22c, I::Field),
    op("iget-char", F::F22c, I::Field),
    op("iget-short", F::F22c, I::Field),
    op("iput", F::F22c, I::Field),
    op("iput-wide", F::F22c, I::Field),
    op("iput-object", F::F22c, I::Field),
    op("iput-boolean", F::F22c, I::Field),
    op("iput-byte", F::F22c, I::Field),
    op("iput-char", F::F22c, I::Field),
    op("iput-short", F::F22c, I::Field),
    // 0x60
    op("sget", F::F21c, I::Field),
    op("sget-wide", F::F21c, I::Field),
    op("sget-object", F::F21c, I::Field),
    op("sget-boolean", F::F21c, I::Field),
    op("sget-byte", F::F21c, I::Field),
    op("sget-char", F::F21c, I::Field),
    op("sget-short", F::F21c, I::Field),
    op("sput", F::F21c, I::Field),
    op("sput-wide", F::F21c, I::Field),
    op("sput-object", F::F21c, I::Field),
    op("sput-boolean", F::F21c, I::Field),
    op("sput-byte", F::F21c, I::Field),
    op("sput-char", F::F21c, I::Field),
    op("sput-short", F::F21c, I::Field),
    op("invoke-virtual", F::F35c, I::Method),
    op("invoke-super", F::F35c, I::Method),
    // 0x70
    op("invoke-direct", F::F35c, I::Method),
    op("invoke-static", F::F35c, I::Method),
    op("invoke-interface", F::F35c, I::Method),
    UNUSED,
    op("invoke-virtual/range", F::F3rc, I::Method),
    op("invoke-super/range", F::F3rc, I::Method),
    op("invoke-direct/range", F::F3rc, I::Method),
    op("invoke-static/range", F::F3rc, I::Method),
    op("invoke-interface/range", F::F3rc, I::Method),
    UNUSED,
    UNUSED,
    op("neg-int", F::F12x, I::None),
    op("not-int", F::F12x, I::None),
    op("neg-long", F::F12x, I::None),
    op("not-long", F::F12x, I::None),
    op("neg-float", F::F12x, I::None),
    // 0x80
    op("neg-double", F::F12x, I::None),
    op("int-to-long", F::F12x, I::None),
    op("int-to-float", F::F12x, I::None),
    op("int-to-double", F::F12x, I::None),
    op("long-to-int", F::F12x, I::None),
    op("long-to-float", F::F12x, I::None),
    op("long-to-double", F::F12x, I::None),
    op("float-to-int", F::F12x, I::None),
    op("float-to-long", F::F12x, I::None),
    op("float-to-double", F::F12x, I::None),
    op("double-to-int", F::F12x, I::None),
    op("double-to-long", F::F12x, I::None),
    op("double-to-float", F::F12x, I::None),
    op("int-to-byte", F::F12x, I::None),
    op("int-to-char", F::F12x, I::None),
    op("int-to-short", F::F12x, I::None),
    // 0x90
    op("add-int", F::F23x, I::None),
    op("sub-int", F::F23x, I::None),
    op("mul-int", F::F23x, I::None),
    op("div-int", F::F23x, I::None),
    op("rem-int", F::F23x, I::None),
    op("and-int", F::F23x, I::None),
    op("or-int", F::F23x, I::None),
    op("xor-int", F::F23x, I::None),
    op("shl-int", F::F23x, I::None),
    op("shr-int", F::F23x, I::None),
    op("ushr-int", F::F23x, I::None),
    op("add-long", F::F23x, I::None),
    op("sub-long", F::F23x, I::None),
    op("mul-long", F::F23x, I::None),
    op("div-long", F::F23x, I::None),
    op("rem-long", F::F23x, I::None),
    // 0xa0
    op("and-long", F::F23x, I::None),
    op("or-long", F::F23x, I::None),
    op("xor-long", F::F23x, I::None),
    op("shl-long", F::F23x, I::None),
    op("shr-long", F::F23x, I::None),
    op("ushr-long", F::F23x, I::None),
    op("add-float", F::F23x, I::None),
    op("sub-float", F::F23x, I::None),
    op("mul-float", F::F23x, I::None),
    op("div-float", F::F23x, I::None),
    op("rem-float", F::F23x, I::None),
    op("add-double", F::F23x, I::None),
    op("sub-double", F::F23x, I::None),
    op("mul-double", F::F23x, I::None),
    op("div-double", F::F23x, I::None),
    op("rem-double", F::F23x, I::None),
    // 0xb0
    op("add-int/2addr", F::F12x, I::None),
    op("sub-int/2addr", F::F12x, I::None),
    op("mul-int/2addr", F::F12x, I::None),
    op("div-int/2addr", F::F12x, I::None),
    op("rem-int/2addr", F::F12x, I::None),
    op("and-int/2addr", F::F12x, I::None),
    op("or-int/2addr", F::F12x, I::None),
    op("xor-int/2addr", F::F12x, I::None),
    op("shl-int/2addr", F::F12x, I::None),
    op("shr-int/2addr", F::F12x, I::None),
    op("ushr-int/2addr", F::F12x, I::None),
    op("add-long/2addr", F::F12x, I::None),
    op("sub-long/2addr", F::F12x, I::None),
    op("mul-long/2addr", F::F12x, I::None),
    op("div-long/2addr", F::F12x, I::None),
    op("rem-long/2addr", F::F12x, I::None),
    // 0xc0
    op("and-long/2addr", F::F12x, I::None),
    op("or-long/2addr", F::F12x, I::None),
    op("xor-long/2addr", F::F12x, I::None),
    op("shl-long/2addr", F::F12x, I::None),
    op("shr-long/2addr", F::F12x, I::None),
    op("ushr-long/2addr", F::F12x, I::None),
    op("add-float/2addr", F::F12x, I::None),
    op("sub-float/2addr", F::F12x, I::None),
    op("mul-float/2addr", F::F12x, I::None),
    op("div-float/2addr", F::F12x, I::None),
    op("rem-float/2addr", F::F12x, I::None),
    op("add-double/2addr", F::F12x, I::None),
    op("sub-double/2addr", F::F12x, I::None),
    op("mul-double/2addr", F::F12x, I::None),
    op("div-double/2addr", F::F12x, I::None),
    op("rem-double/2addr", F::F12x, I::None),
    // 0xd0
    op("add-int/lit16", F::F22s, I::None),
    op("rsub-int", F::F22s, I::None),
    op("mul-int/lit16", F::F22s, I::None),
    op("div-int/lit16", F::F22s, I::None),
    op("rem-int/lit16", F::F22s, I::None),
    op("and-int/lit16", F::F22s, I::None),
    op("or-int/lit16", F::F22s, I::None),
    op("xor-int/lit16", F::F22s, I::None),
    op("add-int/lit8", F::F22b, I::None),
    op("rsub-int/lit8", F::F22b, I::None),
    op("mul-int/lit8", F::F22b, I::None),
    op("div-int/lit8", F::F22b, I::None),
    op("rem-int/lit8", F::F22b, I::None),
    op("and-int/lit8", F::F22b, I::None),
    op("or-int/lit8", F::F22b, I::None),
    op("xor-int/lit8", F::F22b, I::None),
    // 0xe0
    op("shl-int/lit8", F::F22b, I::None),
    op("shr-int/lit8", F::F22b, I::None),
    op("ushr-int/lit8", F::F22b, I::None),
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    // 0xf0
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    UNUSED,
    op("invoke-polymorphic", F::F45cc, I::MethodAndProto),
    op("invoke-polymorphic/range", F::F4rcc, I::MethodAndProto),
    op("invoke-custom", F::F35c, I::CallSite),
    op("invoke-custom/range", F::F3rc, I::CallSite),
    op("const-method-handle", F::F21c, I::MethodHandle),
    op("const-method-type", F::F21c, I::Proto),
];
