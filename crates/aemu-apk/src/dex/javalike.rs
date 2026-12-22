//! The Java-like view (decision 21): a reading aid next to smali, never
//! claimed compilable. Its first line is always [`JAVALIKE_HEADER`].
//!
//! - **Reconstructed:** class, field and method signatures with Java
//!   modifiers and types (`java.lang` classes by their simple name, every
//!   other class by its full name); `const*` literals and strings, `move*`,
//!   `return*`, field reads and writes, `invoke-*` as `obj.m(args)`,
//!   `Cls.m(args)`, `super.m(args)` or (in a constructor) `super(args)` and
//!   `this(args)`, a `move-result*` folded into the call before it,
//!   `new-instance` with its `<init>` call as `new Cls(args)`, the `binop`,
//!   `binop/2addr` and `binop/lit` arithmetic, `check-cast`, `instance-of`,
//!   `array-length`, `aget` and `aput`; `if`, `if/else` and `while` over the
//!   method's basic blocks (`cfg.rs`).
//! - **Not reconstructed:** any other instruction is its smali line as a
//!   `// smali:` comment in place; a method with a switch or try/catch, more
//!   than [`MAX_BLOCKS_PER_METHOD`] blocks, a branch that isn't to an
//!   instruction, or control flow the three shapes don't cover (irreducible
//!   flow, `break`, a second loop exit) is shown whole as smali comments
//!   after a note saying why. Either way every instruction is on a line
//!   whose `LineInfo` names its offset (a folded `move-result*` or `<init>`
//!   call is on its call's or `new-instance`'s line).
//! - **Names:** registers stay `vN`/`pN` (smali's numbering); a parameter's
//!   debug name replaces its `pN` only when it is a plain Java identifier
//!   that can't be mistaken for a register or keyword. Types are only what
//!   an instruction names (no inference: `if (v0 == 0)` for an object too).
//! - **Bounded:** every line is built with T6's capped `Text` within the
//!   request's [`MAX_SMALI_BYTES`](super::MAX_SMALI_BYTES), names and
//!   strings escaped as smali escapes them, link keys as smali makes them
//!   (the same `Memo`). A call's arguments are matched to its prototype
//!   walking at most one parameter more than the call has registers.
//!   Structuring is one pass over the blocks with an explicit stack (no
//!   recursion, no dominator sets): linear in blocks and edges.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::Arc;

use super::cfg::{Cfg, CfgError, MAX_BLOCKS_PER_METHOD, Term, blocks};
use super::insn::{Decoded, Insn, MAX_INSNS_PER_METHOD, Regs, decode_method};
use super::model::{ClassDef, Dex, EncodedMethod, EncodedValue, MethodRef, ProtoRef};
use super::opcodes::IndexKind;
use super::smali::{
    Body, INDENT, LineInfo, LinkTarget, MAX_KEY_TEXT, MAX_METHODS_PER_REQUEST, MAX_STR_KEY_TEXT,
    Memo, MethodPos, Out, PrintOptions, SmaliText, Text, annotate, char_literal, class_def,
    comment_with, escape_name, field_key, flat_value, java_double, java_float, key, method_key,
    quoted, simple_name, str_link,
};

/// The first line of every Java-like text.
pub const JAVALIKE_HEADER: &str =
    "// Java-like view: not compilable; registers are shown as variables. Smali is exact.";
/// The last line of a Java-like text cut at the request's byte cap.
pub const JAVALIKE_CUT_LINE: &str = "// … cut";
/// How a Java-like line cut while it was built ends.
pub const JAVALIKE_CUT_MARK: &str = "…    // cut";
/// How each smali line shown in the Java-like view starts.
pub const SMALI_LEAD: &str = "// smali: ";

/// Deepest nesting indented; deeper blocks stay at this indent.
const MAX_NESTING: usize = 32;
/// Most instructions between a `new-instance` and its `<init>` call for the
/// two to be shown as one `new Cls(args)`.
const NEW_LOOKAHEAD: usize = 64;
/// Longest debug name shown in place of a `pN` register.
const MAX_DEBUG_NAME: usize = 255;

const ACC_STATIC: u32 = 0x8;
const ACC_INTERFACE: u32 = 0x200;
const ACC_ABSTRACT: u32 = 0x400;
const ACC_ANNOTATION: u32 = 0x2000;
const ACC_ENUM: u32 = 0x4000;

const _: () = assert!(
    MAX_BLOCKS_PER_METHOD == 4_096,
    "the fallback note says 4,096"
);

/// Class `class` of `dex` as Java-like text: the header line, the class
/// signature, its fields and its methods in `methods` (positions in the
/// class's order, direct then virtual), at most
/// [`MAX_METHODS_PER_REQUEST`] of them. The closing `}` is written only when
/// no method follows the last one printed (`more_methods` false).
pub fn class_javalike(dex: &Dex, class: usize, methods: Range<usize>) -> SmaliText {
    let mut out = start();
    let Some(def) = class_def(dex, class) else {
        out.line(
            0,
            &format!("// bad class index {class:#x}"),
            LineInfo::default(),
        );
        return out.finish(false);
    };
    let names = ClassNames::of(dex, &def);
    write_class_head(&mut out, dex, &def);
    write_fields(&mut out, dex, &def);
    let (direct, virtuals) = match def.data.as_deref() {
        Some(data) => (
            data.direct_methods.as_slice(),
            data.virtual_methods.as_slice(),
        ),
        None => (&[][..], &[][..]),
    };
    let total = direct.len().saturating_add(virtuals.len());
    let start_at = methods.start.min(total);
    let end = methods
        .end
        .min(total)
        .min(start_at.saturating_add(MAX_METHODS_PER_REQUEST))
        .max(start_at);
    for pos in start_at..end {
        if out.cut {
            break;
        }
        let em = if pos < direct.len() {
            direct.get(pos)
        } else {
            virtuals.get(pos.saturating_sub(direct.len()))
        };
        let Some(em) = em else { break };
        out.blank();
        write_method(&mut out, dex, &names, pos, em, INDENT);
    }
    let more = end < total;
    if !more {
        out.line(0, "}", LineInfo::default());
    }
    out.finish(more)
}

/// One method of class `class` as Java-like text: the header line, then
/// the method without its class.
pub fn method_javalike(dex: &Dex, class: usize, method: MethodPos) -> SmaliText {
    let mut out = start();
    let Some(def) = class_def(dex, class) else {
        out.line(
            0,
            &format!("// bad class index {class:#x}"),
            LineInfo::default(),
        );
        return out.finish(false);
    };
    let found = def.data.as_deref().and_then(|data| match method {
        MethodPos::Direct(i) => data.direct_methods.get(i).map(|m| (i, m)),
        MethodPos::Virtual(i) => data
            .virtual_methods
            .get(i)
            .map(|m| (data.direct_methods.len().saturating_add(i), m)),
    });
    match found {
        Some((pos, em)) => {
            let names = ClassNames::of(dex, &def);
            write_method(&mut out, dex, &names, pos, em, 0);
        }
        None => {
            out.line(0, "// no method at this position", LineInfo::default());
        }
    }
    out.finish(false)
}

/// [`class_javalike`] with the user's renames and comments.
pub fn class_javalike_with(
    dex: &Dex,
    class: usize,
    methods: Range<usize>,
    opts: &PrintOptions<'_>,
) -> SmaliText {
    let printed = class_javalike(dex, class, methods);
    annotate(
        dex,
        class,
        printed,
        opts,
        Out::with_cut(JAVALIKE_CUT_LINE, JAVALIKE_CUT_MARK),
    )
}

/// [`method_javalike`] with the user's renames and comments.
pub fn method_javalike_with(
    dex: &Dex,
    class: usize,
    method: MethodPos,
    opts: &PrintOptions<'_>,
) -> SmaliText {
    let printed = method_javalike(dex, class, method);
    annotate(
        dex,
        class,
        printed,
        opts,
        Out::with_cut(JAVALIKE_CUT_LINE, JAVALIKE_CUT_MARK),
    )
}

fn start() -> Out {
    let mut out = Out::with_cut(JAVALIKE_CUT_LINE, JAVALIKE_CUT_MARK);
    out.line(0, JAVALIKE_HEADER, LineInfo::default());
    out
}

/// The class's own and super descriptors (for `this(…)` and `super(…)`).
struct ClassNames {
    this: Option<Arc<str>>,
    sup: Option<Arc<str>>,
}

impl ClassNames {
    fn of(dex: &Dex, def: &ClassDef) -> ClassNames {
        ClassNames {
            this: dex.type_descriptor(def.class),
            sup: def.superclass.and_then(|s| dex.type_descriptor(s)),
        }
    }
}

// ---- Names and types ----

/// A bad index, as a Java comment.
fn bad(kind: &str, i: u32) -> String {
    format!("/* bad {kind} index {i:#x} */")
}

/// Our own note as a `//` comment: printable ASCII and `…` kept, the rest
/// escaped.
fn note(text: &str) -> String {
    comment_with("// ", text)
}

/// A type descriptor as Java writes the type: primitives by keyword,
/// `java.lang` classes by their simple name, other classes by their full
/// name, then `[]` per dimension. Each name segment is escaped as smali
/// escapes names; a descriptor that isn't well formed is written escaped
/// as it is. Built within the text's limit.
fn java_type_text(t: &mut Text, desc: &str) {
    let dims = desc.bytes().take_while(|b| *b == b'[').count();
    if dims > 255 {
        escape_name(t, desc);
        return;
    }
    // `[` is one byte, so `dims` is a character boundary.
    let base = desc.get(dims..).unwrap_or_default();
    let primitive = match base {
        "V" if dims == 0 => Some("void"),
        "Z" => Some("boolean"),
        "B" => Some("byte"),
        "S" => Some("short"),
        "C" => Some("char"),
        "I" => Some("int"),
        "J" => Some("long"),
        "F" => Some("float"),
        "D" => Some("double"),
        _ => None,
    };
    match primitive {
        Some(p) => t.push_str(p),
        None => {
            let Some(inner) = base
                .strip_prefix('L')
                .and_then(|b| b.strip_suffix(';'))
                .filter(|i| !i.is_empty())
            else {
                escape_name(t, desc);
                return;
            };
            let inner = match inner.strip_prefix("java/lang/") {
                Some(rest) if !rest.contains('/') => rest,
                _ => inner,
            };
            for (k, segment) in inner.split('/').enumerate() {
                if t.cut {
                    return;
                }
                if k > 0 {
                    t.push('.');
                }
                simple_name(t, segment);
            }
        }
    }
    for _ in 0..dims {
        if t.cut {
            return;
        }
        t.push_str("[]");
    }
}

/// A type index as Java, with its link; a bad one as a comment.
fn java_type_or_bad(t: &mut Text, dex: &Dex, idx: u32) -> Option<LinkTarget> {
    match dex.type_descriptor(idx) {
        Some(d) => {
            java_type_text(t, &d);
            key([&*d]).map(LinkTarget::Class)
        }
        None => {
            t.push_str(&bad("type", idx));
            None
        }
    }
}

/// A class's simple name, as its constructor is named: the last package
/// segment, after its last `$` when something follows it.
fn simple_class_name(t: &mut Text, desc: &str) {
    let inner = desc
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .unwrap_or(desc);
    let last = inner.rsplit('/').next().unwrap_or(inner);
    let last = match last.rsplit_once('$') {
        Some((_, after)) if !after.is_empty() => after,
        _ => last,
    };
    simple_name(t, last);
}

fn is_wide(desc: &str) -> bool {
    matches!(desc, "J" | "D")
}

/// Words a debug name may not take: Java's keywords and literals.
const RESERVED: &[&str] = &[
    "abstract",
    "assert",
    "boolean",
    "break",
    "byte",
    "case",
    "catch",
    "char",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extends",
    "false",
    "final",
    "finally",
    "float",
    "for",
    "goto",
    "if",
    "implements",
    "import",
    "instanceof",
    "int",
    "interface",
    "long",
    "native",
    "new",
    "null",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "short",
    "static",
    "strictfp",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "transient",
    "true",
    "try",
    "void",
    "volatile",
    "while",
];

/// Whether a debug name may stand for its register: a plain ASCII Java
/// identifier of at most [`MAX_DEBUG_NAME`] bytes, not a keyword, and not
/// `vN` or `pN` (which would read as another register).
fn usable_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let ident = s.len() <= MAX_DEBUG_NAME
        && (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    let register =
        matches!(first, 'v' | 'p') && s.len() > 1 && s.bytes().skip(1).all(|b| b.is_ascii_digit());
    ident && !register && !RESERVED.contains(&s)
}

/// How a method's registers are written: `vN`, `pN` (from the first
/// parameter register, as smali numbers them) or a parameter's debug name.
struct RegNames {
    base: Option<u32>,
    /// Names by `p` number.
    names: HashMap<u32, String>,
}

impl RegNames {
    fn write(&self, t: &mut Text, r: u32) {
        match self.base {
            Some(b) if r >= b => {
                let p = r - b;
                match self.names.get(&p) {
                    Some(name) => t.push_str(name),
                    None => {
                        let _ = write!(t, "p{p}");
                    }
                }
            }
            _ => {
                let _ = write!(t, "v{r}");
            }
        }
    }
}

// ---- Class and fields ----

/// Modifier bits and their words, in Java's order.
const CLASS_WORDS: &[(u32, &str)] = &[
    (0x1, "public"),
    (0x4, "protected"),
    (0x2, "private"),
    (ACC_ABSTRACT, "abstract"),
    (0x8, "static"),
    (0x10, "final"),
];
const FIELD_WORDS: &[(u32, &str)] = &[
    (0x1, "public"),
    (0x4, "protected"),
    (0x2, "private"),
    (0x8, "static"),
    (0x10, "final"),
    (0x80, "transient"),
    (0x40, "volatile"),
];
const METHOD_WORDS: &[(u32, &str)] = &[
    (0x1, "public"),
    (0x4, "protected"),
    (0x2, "private"),
    (ACC_ABSTRACT, "abstract"),
    (0x8, "static"),
    (0x10, "final"),
    (0x2_0020, "synchronized"),
    (0x100, "native"),
    (0x800, "strictfp"),
];

/// Flags Java has no word for, as comments.
const FIELD_NOTES: &[(u32, &str)] = &[(0x1000, "synthetic"), (ACC_ENUM, "enum")];
const METHOD_NOTES: &[(u32, &str)] = &[(0x1000, "synthetic"), (0x40, "bridge"), (0x80, "varargs")];

/// The flags set in `access` as `/* note */ ` comments then words, each
/// followed by a space.
fn modifiers(t: &mut Text, notes: &[(u32, &str)], words: &[(u32, &str)], access: u32) {
    for (bit, name) in notes {
        if access & bit != 0 {
            let _ = write!(t, "/* {name} */ ");
        }
    }
    for (bit, name) in words {
        if access & bit != 0 {
            t.push_str(name);
            t.push(' ');
        }
    }
}

fn write_class_head(out: &mut Out, dex: &Dex, def: &ClassDef) {
    if let Some(src) = def.source_file {
        let mut t = out.text(0);
        t.push_str("// source: ");
        match dex.string(src) {
            Some(s) => quoted(&mut t, &s),
            None => t.push_str(&bad("string", src)),
        }
        out.put(0, t, LineInfo::default());
    }
    let access = def.access;
    let interface = access & ACC_INTERFACE != 0;
    let mut t = out.text(0);
    // An interface's `abstract` goes without saying.
    let shown = if interface {
        access & !ACC_ABSTRACT
    } else {
        access
    };
    modifiers(&mut t, &[(0x1000, "synthetic")], CLASS_WORDS, shown);
    t.push_str(if access & ACC_ANNOTATION != 0 {
        "@interface "
    } else if interface {
        "interface "
    } else if access & ACC_ENUM != 0 {
        "enum "
    } else {
        "class "
    });
    let link = java_type_or_bad(&mut t, dex, def.class);
    if let Some(sup) = def.superclass
        && !interface
    {
        let named = dex.type_descriptor(sup);
        if named.as_deref() != Some("Ljava/lang/Object;") {
            t.push_str(" extends ");
            java_type_or_bad(&mut t, dex, sup);
        }
    }
    if !def.interfaces.is_empty() {
        t.push_str(if interface {
            " extends "
        } else {
            " implements "
        });
        for (k, &ty) in def.interfaces.iter().enumerate() {
            if t.cut {
                break;
            }
            if k > 0 {
                t.push_str(", ");
            }
            java_type_or_bad(&mut t, dex, ty);
        }
    }
    t.push_str(" {");
    out.put(0, t, info_link(link));
    if !def.complete {
        out.line(
            INDENT,
            "// Part of this class couldn't be read; the file's notes say why.",
            LineInfo::default(),
        );
    }
    if def.annotations_off != 0 {
        out.line(INDENT, "// annotations not shown", LineInfo::default());
    }
}

fn info_link(link: Option<LinkTarget>) -> LineInfo {
    LineInfo {
        link,
        ..LineInfo::default()
    }
}

fn write_fields(out: &mut Out, dex: &Dex, def: &ClassDef) {
    let Some(data) = def.data.as_deref() else {
        return;
    };
    let values = if data.static_fields.is_empty() {
        Vec::new()
    } else {
        dex.static_values(def)
    };
    let mut first = true;
    for (list, with_values) in [(&data.static_fields, true), (&data.instance_fields, false)] {
        if list.is_empty() {
            continue;
        }
        if !first {
            out.blank();
        }
        first = false;
        for (k, field) in list.iter().enumerate() {
            if out.cut {
                return;
            }
            let mut t = out.text(INDENT);
            modifiers(&mut t, FIELD_NOTES, FIELD_WORDS, field.access);
            let link = match dex.field(field.field) {
                Some(f) => {
                    java_type_text(&mut t, &f.ty);
                    t.push(' ');
                    simple_name(&mut t, &f.name);
                    field_key(&f)
                }
                None => {
                    t.push_str(&bad("field", field.field));
                    None
                }
            };
            match values.get(k).filter(|_| with_values) {
                Some(v) => field_value(&mut t, dex, &mut out.memo, v),
                None => t.push(';'),
            }
            out.put(INDENT, t, info_link(link));
        }
    }
}

/// ` = literal;` for a value Java writes as a literal; otherwise `;` and
/// the smali value as a comment.
fn field_value(t: &mut Text, dex: &Dex, memo: &mut Memo, v: &EncodedValue) {
    let literal = match v {
        EncodedValue::Byte(b) => Some(b.to_string()),
        EncodedValue::Short(s) => Some(s.to_string()),
        EncodedValue::Int(i) => Some(i.to_string()),
        EncodedValue::Long(l) => Some(format!("{l}L")),
        EncodedValue::Char(c) => Some(char_literal(*c)),
        EncodedValue::Boolean(b) => Some(b.to_string()),
        EncodedValue::Null => Some("null".to_string()),
        EncodedValue::Float(f) => Some(float_literal(*f)),
        EncodedValue::Double(d) => Some(double_literal(*d)),
        _ => None,
    };
    if let Some(literal) = literal {
        let _ = write!(t, " = {literal};");
        return;
    }
    match v {
        EncodedValue::String(s) => match dex.string(*s) {
            Some(s) => {
                t.push_str(" = ");
                quoted(t, &s);
                t.push(';');
            }
            None => {
                let _ = write!(t, "; {}", bad("string", *s));
            }
        },
        EncodedValue::Type(ty) => {
            t.push_str(" = ");
            java_type_or_bad(t, dex, *ty);
            t.push_str(".class;");
        }
        other => {
            t.push_str("; // smali value: ");
            flat_value(t, dex, memo, other);
        }
    }
}

fn float_literal(f: f32) -> String {
    if f.is_nan() {
        "Float.NaN".to_string()
    } else if f.is_infinite() {
        if f < 0.0 {
            "Float.NEGATIVE_INFINITY"
        } else {
            "Float.POSITIVE_INFINITY"
        }
        .to_string()
    } else {
        format!("{}f", java_float(f))
    }
}

fn double_literal(d: f64) -> String {
    if d.is_nan() {
        "Double.NaN".to_string()
    } else if d.is_infinite() {
        if d < 0.0 {
            "Double.NEGATIVE_INFINITY"
        } else {
            "Double.POSITIVE_INFINITY"
        }
        .to_string()
    } else {
        java_double(d)
    }
}

// ---- Methods ----

/// The method's signature line (ending in ` {` when it has code, `;`
/// otherwise), its body and its closing `}`, at indent `at`.
fn write_method(
    out: &mut Out,
    dex: &Dex,
    names: &ClassNames,
    pos: usize,
    em: &EncodedMethod,
    at: usize,
) {
    let info = |offset: Option<u32>, link: Option<LinkTarget>| LineInfo {
        method: Some(pos),
        offset,
        link,
        also: None,
    };
    let is_static = em.access & ACC_STATIC != 0;
    let mref = dex.method(em.method);
    let code = (em.code_off != 0).then(|| dex.code_item(em.code_off));
    let debug = match &code {
        Some(Ok(c)) => dex.debug_info(c.debug_off, super::MAX_DEBUG_LINES),
        _ => Default::default(),
    };
    // Parameter names by `p` number: debug names that are plain
    // identifiers.
    let mut param_names: HashMap<u32, String> = HashMap::new();
    let mut t = out.text(at);
    let mut link = None;
    match mref.as_ref().and_then(|m| Some((m, m.proto.as_ref()?))) {
        Some((m, proto)) => {
            write_signature(&mut t, dex, m, proto, em, &debug.params, &mut param_names);
            link = method_key(&mut out.memo, m, proto);
        }
        None if mref.is_some() => t.push_str("/* method prototype couldn't be read */"),
        None => t.push_str(&bad("method", em.method)),
    }
    let code = match code {
        None => {
            t.push(';');
            out.put(at, t, info(None, link));
            return;
        }
        Some(code) => code,
    };
    t.push_str(" {");
    if !out.put(at, t, info(None, link)) {
        return;
    }
    let inner = at.saturating_add(INDENT);
    let code = match code {
        Ok(code) => code,
        Err(e) => {
            out.line(
                inner,
                &note(&format!("Couldn't read this method's code: {e}")),
                info(None, None),
            );
            out.line(at, "}", info(None, None));
            return;
        }
    };
    if debug.locals {
        out.line(inner, "// local variable names not shown", info(None, None));
    }
    // One method decoded at a time, dropped at the end of this call.
    let decoded = decode_method(dex, &code, MAX_INSNS_PER_METHOD);
    for n in &decoded.notes {
        out.line(inner, &note(n), info(None, None));
    }
    let base = (code.ins <= code.registers).then(|| u32::from(code.registers - code.ins));
    if base.is_none() {
        out.line(
            inner,
            "// More parameter registers than registers: every register is shown as vN.",
            info(None, None),
        );
    }
    let body = Body::new(dex, &code, &decoded, base, &debug.lines);
    let this_reg = base.filter(|_| !is_static);
    let in_ctor = mref.as_ref().is_some_and(|m| &*m.name == "<init>");
    let printer = Printer {
        dex,
        d: &decoded,
        body: &body,
        regs: RegNames {
            base,
            names: param_names,
        },
        pos,
        names,
        this_reg,
        in_ctor,
    };
    let planned = match whole_reason(&decoded, &code) {
        Some(reason) => Err(reason),
        None => match blocks(&decoded, &code) {
            Err(CfgError::TooManyBlocks) => Err("more than 4,096 blocks"),
            Err(CfgError::BadTarget(_)) => Err("a branch to a place that isn't an instruction"),
            Err(CfgError::TooManyTargets) => Err("too many switch targets"),
            Ok(cfg) => match plan(&cfg) {
                Some(evs) => Ok((cfg, evs)),
                None => Err("control flow this view doesn't structure"),
            },
        },
    };
    match planned {
        Ok((cfg, evs)) => printer.write_plan(out, &cfg, &evs, inner),
        Err(reason) => {
            out.line(
                inner,
                &format!("// Not reconstructed ({reason}); the smali follows as comments."),
                info(None, None),
            );
            out.lead = Some((inner, SMALI_LEAD));
            body.write(out, pos);
            out.lead = None;
        }
    }
    if decoded.more {
        out.line(
            inner,
            "// … more instructions not shown (at most 65,536 are decoded)",
            info(None, None),
        );
    }
    out.line(at, "}", info(None, None));
}

/// `modifiers ret name(type p1, …)`, a constructor by its class's simple
/// name, `<clinit>` as `static`. Collects the parameters' usable debug
/// names by `p` number.
fn write_signature(
    t: &mut Text,
    dex: &Dex,
    m: &MethodRef,
    proto: &ProtoRef,
    em: &EncodedMethod,
    debug_params: &[Option<u32>],
    names: &mut HashMap<u32, String>,
) {
    if &*m.name == "<clinit>" {
        t.push_str("static");
        return;
    }
    modifiers(t, METHOD_NOTES, METHOD_WORDS, em.access);
    if &*m.name == "<init>" {
        simple_class_name(t, &m.class);
    } else {
        java_type_text(t, &proto.ret);
        t.push(' ');
        simple_name(t, &m.name);
    }
    t.push('(');
    let mut reg: u32 = if em.access & ACC_STATIC != 0 { 0 } else { 1 };
    for (k, ty) in proto.params.iter().enumerate() {
        if t.cut {
            return;
        }
        if k > 0 {
            t.push_str(", ");
        }
        java_type_text(t, ty);
        t.push(' ');
        let name = debug_params
            .get(k)
            .copied()
            .flatten()
            .and_then(|s| dex.string(s))
            // A name an earlier parameter took would read as that one.
            .filter(|s| usable_name(s) && !names.values().any(|n| n == &**s));
        match name {
            Some(name) => {
                t.push_str(&name);
                names.insert(reg, name.to_string());
            }
            None => {
                let _ = write!(t, "p{reg}");
            }
        }
        reg = reg.saturating_add(if is_wide(ty) { 2 } else { 1 });
    }
    t.push(')');
}

/// Why a whole method is shown as smali before its blocks are built.
fn whole_reason(d: &Decoded, code: &super::model::CodeItem) -> Option<&'static str> {
    if d.more {
        Some("more instructions than are decoded")
    } else if !code.tries.is_empty() {
        Some("try/catch")
    } else if d.insns.iter().any(|i| matches!(i.op, 0x2b | 0x2c)) {
        Some("a switch")
    } else {
        None
    }
}

// ---- Structure ----

/// One step of a structured method, in output order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ev {
    /// A block's statements (its ending branch left out).
    Block(usize),
    /// `if (…) {` for the branch instruction at this index.
    If(usize),
    /// `while (…) {` for the header's branch instruction.
    While(usize),
    /// `} else {`, standing for the `goto` that ended the then part.
    Else(Option<usize>),
    /// `}`, standing for the `goto` that ended the part, if one did.
    Close(Option<usize>),
    /// A `goto` to the next block, as its smali line.
    Smali(usize),
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Top,
    /// A then part, and the else part `(lo, hi, exit)` that follows it.
    Then(Option<(usize, usize, usize)>),
    Else,
    Loop,
}

/// A region being structured: blocks `lo..hi`, entered at `lo` from `head`
/// (or from inside), left only for `exit`.
struct Frame {
    kind: Kind,
    head: usize,
    lo: usize,
    hi: usize,
    exit: usize,
    /// The `goto exit` that ends the region, when one does.
    goto: Option<usize>,
}

/// The method's blocks as `if`, `if/else` and `while` (decision 21), in one
/// pass over the blocks in offset order with a stack of open regions. Each
/// region is a run of blocks entered only at its first block (from the
/// branch that opens it) and left only for one block, its exit: an `if`'s
/// join, an `if/else`'s join (past the else part, ended by the then part's
/// `goto`), a loop's header (by the body's last `goto`). A `while` is a
/// header holding only a conditional branch out of the loop, whose body
/// ends with a `goto` back to it. Anything else (irreducible flow, a jump
/// out of a region to another place, a loop with a second exit) gives
/// `None`. Each block and each edge is looked at once: linear work.
fn plan(cfg: &Cfg) -> Option<Vec<Ev>> {
    let blocks = &cfg.blocks;
    let n = blocks.len();
    let mut evs = Vec::with_capacity(n.saturating_mul(2));
    let mut stack = vec![Frame {
        kind: Kind::Top,
        head: usize::MAX,
        lo: 0,
        hi: n,
        exit: n,
        goto: None,
    }];
    let mut k = 0usize;
    loop {
        while stack.len() > 1 && stack.last().is_some_and(|f| f.hi == k) {
            let f = stack.pop()?;
            match f.kind {
                Kind::Then(Some((lo, hi, exit))) => {
                    evs.push(Ev::Else(f.goto));
                    stack.push(Frame {
                        kind: Kind::Else,
                        head: f.head,
                        lo,
                        hi,
                        exit,
                        goto: None,
                    });
                }
                _ => evs.push(Ev::Close(f.goto)),
            }
        }
        if k >= n {
            break;
        }
        let f = stack.last_mut()?;
        if k < f.lo || k >= f.hi {
            return None;
        }
        let block = blocks.get(k)?;
        // Entered only from inside the region, or at its start from its
        // head.
        for &p in &block.preds {
            let inside = p >= f.lo && p < f.hi;
            if !inside && !(k == f.lo && p == f.head) {
                return None;
            }
        }
        evs.push(Ev::Block(k));
        // A block that falls off into a payload or the end is refused,
        // unless nothing reaches it: the alignment `nop` a compiler puts
        // after the last `return` before a payload.
        let padding =
            block.falls_off && k > 0 && block.preds.is_empty() && block.term == Term::Fall;
        if block.falls_off && !padding {
            return None;
        }
        let last = block.insns.end.checked_sub(1)?;
        let next = k.saturating_add(1);
        // Whether control may reach `to` from the region's last block or
        // through its exit.
        let leaves_ok = |to: usize, f: &Frame| to < f.hi || (to == f.hi && to == f.exit);
        match block.term {
            Term::End => {}
            Term::Switch => return None,
            Term::Fall if padding => {}
            Term::Fall => {
                if !leaves_ok(next, f) {
                    return None;
                }
            }
            Term::Goto(x) => {
                if next == f.hi && x == f.exit {
                    f.goto = Some(last);
                } else if x == next && next < f.hi {
                    evs.push(Ev::Smali(last));
                } else {
                    return None;
                }
            }
            Term::If(t) => {
                let is_loop = block.insns.len() == 1
                    && t > next
                    && blocks
                        .get(t.saturating_sub(1))
                        .is_some_and(|b| b.term == Term::Goto(k))
                    && leaves_ok(t, f);
                let frame = if is_loop {
                    evs.push(Ev::While(last));
                    Frame {
                        kind: Kind::Loop,
                        head: k,
                        lo: next,
                        hi: t,
                        exit: k,
                        goto: None,
                    }
                } else if t > k && leaves_ok(t, f) {
                    // The then part ends with `goto j` past the target:
                    // an else part from the target to `j` (or to the
                    // region's end when `j` is its exit).
                    let mut else_part = None;
                    if t > next
                        && let Some(Term::Goto(j)) = blocks.get(t.saturating_sub(1)).map(|b| b.term)
                        && j > t
                    {
                        if j < f.hi {
                            else_part = Some((t, j, j));
                        } else if j == f.exit {
                            else_part = Some((t, f.hi, f.exit));
                        }
                    }
                    evs.push(Ev::If(last));
                    Frame {
                        kind: Kind::Then(else_part),
                        head: k,
                        lo: next,
                        hi: t,
                        exit: else_part.map_or(t, |(_, _, exit)| exit),
                        goto: None,
                    }
                } else if t == f.exit && (next < f.hi || f.hi == f.exit) {
                    // A branch straight to the region's exit: the rest of
                    // the region runs when it isn't taken.
                    evs.push(Ev::If(last));
                    Frame {
                        kind: Kind::Then(None),
                        head: k,
                        lo: next,
                        hi: f.hi,
                        exit: f.exit,
                        goto: None,
                    }
                } else {
                    return None;
                };
                stack.push(frame);
            }
        }
        k = next;
    }
    (stack.len() == 1).then_some(evs)
}

// ---- Statements ----

/// What a method's statements are written with.
struct Printer<'a> {
    dex: &'a Dex,
    d: &'a Decoded,
    body: &'a Body<'a>,
    regs: RegNames,
    pos: usize,
    names: &'a ClassNames,
    /// `p0` of an instance method.
    this_reg: Option<u32>,
    in_ctor: bool,
}

/// The i-th register of a fixed list.
fn reg_at(insn: &Insn, i: usize) -> Option<u32> {
    match &insn.regs {
        Regs::List(list) => list.get(i).map(|&r| u32::from(r)),
        _ => None,
    }
}

/// Whether an opcode may name a wide register pair by its first register
/// (a superset: every opcode with a `long` or `double` operand).
fn wide_op(op: u8) -> bool {
    matches!(
        op,
        0x04..=0x06
            | 0x0b
            | 0x10
            | 0x16..=0x19
            | 0x2f..=0x31
            | 0x45
            | 0x4c
            | 0x53
            | 0x5a
            | 0x61
            | 0x68
            | 0x7d..=0x8c
            | 0x9b..=0xa5
            | 0xab..=0xaf
            | 0xbb..=0xc5
            | 0xcb..=0xcf
    )
}

/// Whether an instruction names register `r` (or a wide pair holding it).
fn touches(insn: &Insn, r: u32) -> bool {
    let wide = wide_op(insn.op);
    match &insn.regs {
        Regs::None => false,
        Regs::List(list) => list.iter().any(|&x| {
            let x = u32::from(x);
            x == r || (wide && x.saturating_add(1) == r)
        }),
        Regs::Range { first, count } => {
            let first = u32::from(*first);
            r >= first && r < first.saturating_add(u32::from(*count))
        }
    }
}

/// The negated test of a conditional branch (the then part runs when the
/// branch isn't taken).
fn negated(op: u8) -> Option<&'static str> {
    Some(match op {
        0x32 | 0x38 => "!=",
        0x33 | 0x39 => "==",
        0x34 | 0x3a => ">=",
        0x35 | 0x3b => "<",
        0x36 | 0x3c => "<=",
        0x37 | 0x3d => ">",
        _ => return None,
    })
}

const INT_OPS: [&str; 11] = ["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", ">>>"];

/// A `binop` opcode's operator (`0x90..=0xaf`).
fn binop(op: u8) -> Option<&'static str> {
    let k = usize::from(op.checked_sub(0x90)?);
    match k {
        0..=10 => INT_OPS.get(k).copied(),
        11..=21 => INT_OPS.get(k - 11).copied(),
        22..=26 => INT_OPS.get(k - 22).copied(),
        27..=31 => INT_OPS.get(k - 27).copied(),
        _ => None,
    }
}

/// A literal: decimal when small, hex otherwise; `L` for a wide one.
fn literal(v: i64, wide: bool) -> String {
    let mut s = if (-0x8000..=0xffff).contains(&v) {
        v.to_string()
    } else if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    };
    if wide {
        s.push('L');
    }
    s
}

/// The call's receiver and argument registers, matched to the prototype
/// (a wide parameter takes two registers, the first shown); `None` when
/// they don't match. Walks at most one parameter more than the call has
/// registers.
fn call_args(insn: &Insn, proto: &ProtoRef, receiver: bool) -> Option<(Option<u32>, Vec<u32>)> {
    let regs: Box<dyn Iterator<Item = u32>> = match &insn.regs {
        Regs::List(list) => Box::new(list.iter().map(|&r| u32::from(r))),
        Regs::Range { first, count } => {
            let first = u32::from(*first);
            Box::new(first..first.saturating_add(u32::from(*count)))
        }
        Regs::None => Box::new(std::iter::empty()),
    };
    let mut regs = regs.peekable();
    let recv = if receiver { Some(regs.next()?) } else { None };
    let mut args = Vec::new();
    for p in proto.params.iter() {
        args.push(regs.next()?);
        if is_wide(p) {
            regs.next()?;
        }
    }
    regs.peek().is_none().then_some((recv, args))
}

impl Printer<'_> {
    fn at(&self, insn: &Insn, link: Option<LinkTarget>) -> LineInfo {
        LineInfo {
            method: Some(self.pos),
            offset: Some(insn.offset),
            link,
            also: None,
        }
    }

    fn reg(&self, t: &mut Text, r: u32) {
        self.regs.write(t, r);
    }

    fn write_plan(&self, out: &mut Out, cfg: &Cfg, evs: &[Ev], inner: usize) {
        let indent = |depth: usize| inner.saturating_add(INDENT * depth.min(MAX_NESTING));
        let mut depth = 0usize;
        let goto_info = |g: Option<usize>| LineInfo {
            method: Some(self.pos),
            offset: g.and_then(|g| self.d.insns.get(g)).map(|i| i.offset),
            link: None,
            also: None,
        };
        for ev in evs {
            if out.cut {
                return;
            }
            match *ev {
                Ev::Block(b) => {
                    let Some(block) = cfg.blocks.get(b) else {
                        continue;
                    };
                    let mut range = block.insns.clone();
                    if matches!(block.term, Term::Goto(_) | Term::If(_)) {
                        range.end = range.end.saturating_sub(1);
                    }
                    self.statements(out, range, indent(depth));
                }
                Ev::If(i) | Ev::While(i) => {
                    let Some(insn) = self.d.insns.get(i) else {
                        continue;
                    };
                    let mut t = out.text(indent(depth));
                    t.push_str(if matches!(ev, Ev::If(_)) {
                        "if ("
                    } else {
                        "while ("
                    });
                    self.condition(&mut t, insn);
                    t.push_str(") {");
                    out.put(indent(depth), t, self.at(insn, None));
                    depth = depth.saturating_add(1);
                }
                Ev::Else(g) => {
                    out.line(indent(depth.saturating_sub(1)), "} else {", goto_info(g));
                }
                Ev::Close(g) => {
                    depth = depth.saturating_sub(1);
                    out.line(indent(depth), "}", goto_info(g));
                }
                Ev::Smali(i) => self.smali(out, i, indent(depth)),
            }
        }
    }

    fn condition(&self, t: &mut Text, insn: &Insn) {
        let op = negated(insn.op).unwrap_or("?");
        if let Some(a) = reg_at(insn, 0) {
            self.reg(t, a);
        }
        let _ = write!(t, " {op} ");
        match reg_at(insn, 1).filter(|_| insn.op <= 0x37) {
            Some(b) => self.reg(t, b),
            None => t.push('0'),
        }
    }

    /// The instruction at index `k` as its smali line, in place.
    fn smali(&self, out: &mut Out, k: usize, indent: usize) {
        let Some(insn) = self.d.insns.get(k) else {
            return;
        };
        out.lead = Some((indent, SMALI_LEAD));
        self.body.write_insn(out, insn, |link| self.at(insn, link));
        if insn.op == 0x26 {
            // The array's values, so the line's label link lands here.
            self.body.write_array(out, insn, self.pos);
        }
        out.lead = None;
    }

    /// Statements for the instructions `range` of one block.
    fn statements(&self, out: &mut Out, range: Range<usize>, indent: usize) {
        // `<init>` calls to fold into their `new-instance`, by index.
        let mut folds: HashMap<usize, usize> = HashMap::new();
        let mut skip = None;
        for k in range.clone() {
            if out.cut {
                return;
            }
            if skip == Some(k) {
                continue;
            }
            let Some(insn) = self.d.insns.get(k) else {
                return;
            };
            let done = match insn.op {
                0x22 => match self.find_init(range.clone(), k) {
                    Some(j) => {
                        folds.insert(j, k);
                        true
                    }
                    None => false,
                },
                0x70 | 0x76 if folds.contains_key(&k) => {
                    let n = folds.get(&k).copied().unwrap_or(k);
                    let folded = self
                        .d
                        .insns
                        .get(n)
                        .is_some_and(|new| self.new_stmt(out, new, insn, indent));
                    if !folded {
                        // Never expected (`find_init` checked the call):
                        // both instructions as smali.
                        self.smali(out, n, indent);
                    }
                    folded
                }
                0x6e..=0x72 | 0x74..=0x78 => {
                    let result = self
                        .d
                        .insns
                        .get(k.saturating_add(1))
                        .filter(|_| k.saturating_add(1) < range.end)
                        .filter(|r| matches!(r.op, 0x0a..=0x0c))
                        .and_then(|r| Some((reg_at(r, 0)?, r.offset)));
                    match self.call_stmt(out, insn, result, indent) {
                        Some(used) => {
                            if used {
                                skip = Some(k.saturating_add(1));
                            }
                            true
                        }
                        None => false,
                    }
                }
                _ => self.simple_stmt(out, insn, indent),
            };
            if !done {
                self.smali(out, k, indent);
            }
        }
    }

    /// The `<init>` call (by index) a `new-instance` at `k` can be folded
    /// with: within [`NEW_LOOKAHEAD`] instructions of the same block, on
    /// the same register, of the same class, its arguments matching, and
    /// nothing in between naming the register.
    fn find_init(&self, range: Range<usize>, k: usize) -> Option<usize> {
        let new = self.d.insns.get(k)?;
        let a = reg_at(new, 0)?;
        let (IndexKind::Type, ty) = new.index? else {
            return None;
        };
        let desc = self.dex.type_descriptor(ty)?;
        let end = range
            .end
            .min(k.saturating_add(1).saturating_add(NEW_LOOKAHEAD));
        for j in k.saturating_add(1)..end {
            let insn = self.d.insns.get(j)?;
            if matches!(insn.op, 0x70 | 0x76) && call_first(insn) == Some(a) {
                let (IndexKind::Method, idx) = insn.index? else {
                    return None;
                };
                let m = self.dex.method(idx)?;
                let proto = m.proto.as_ref()?;
                let fits = &*m.name == "<init>"
                    && m.class == desc
                    && call_args(insn, proto, true).is_some();
                return fits.then_some(j);
            }
            if touches(insn, a) {
                return None;
            }
        }
        None
    }

    /// `vA = new Cls(args);` on the `new-instance`'s line.
    fn new_stmt(&self, out: &mut Out, new: &Insn, init: &Insn, indent: usize) -> bool {
        let (Some(a), Some((IndexKind::Type, ty)), Some((IndexKind::Method, idx))) =
            (reg_at(new, 0), new.index, init.index)
        else {
            return false;
        };
        let (Some(desc), Some(m)) = (self.dex.type_descriptor(ty), self.dex.method(idx)) else {
            return false;
        };
        let Some((_, args)) = m.proto.as_ref().and_then(|p| call_args(init, p, true)) else {
            return false;
        };
        let mut t = out.text(indent);
        self.reg(&mut t, a);
        t.push_str(" = new ");
        java_type_text(&mut t, &desc);
        self.args(&mut t, &args);
        t.push(';');
        let link = key([&*desc]).map(LinkTarget::Class);
        let info = LineInfo {
            also: Some(init.offset),
            ..self.at(new, link)
        };
        out.put(indent, t, info);
        true
    }

    fn args(&self, t: &mut Text, args: &[u32]) {
        t.push('(');
        for (k, &r) in args.iter().enumerate() {
            if t.cut {
                return;
            }
            if k > 0 {
                t.push_str(", ");
            }
            self.reg(t, r);
        }
        t.push(')');
    }

    /// A call as a statement, `result = ` before it when a `move-result*`
    /// follows and the method returns a value. `None` when it can't be
    /// written as Java (it is then its smali line); otherwise whether the
    /// result was used.
    fn call_stmt(
        &self,
        out: &mut Out,
        insn: &Insn,
        result: Option<(u32, u32)>,
        indent: usize,
    ) -> Option<bool> {
        let (IndexKind::Method, idx) = insn.index? else {
            return None;
        };
        let m = self.dex.method(idx)?;
        let proto = m.proto.as_ref()?;
        let is_static = matches!(insn.op, 0x71 | 0x77);
        let (recv, args) = call_args(insn, proto, !is_static)?;
        let special = m.name.starts_with('<');
        // What goes before the arguments.
        enum Callee {
            Static,
            Super,
            On(u32),
            Ctor(&'static str),
        }
        let callee = match insn.op {
            0x71 | 0x77 if !special => Callee::Static,
            0x6f | 0x75 if !special && recv.is_some() && recv == self.this_reg => Callee::Super,
            0x70 | 0x76 if &*m.name == "<init>" => {
                if !(self.in_ctor && recv.is_some() && recv == self.this_reg) {
                    return None;
                }
                if self.names.sup.as_deref() == Some(&*m.class) {
                    Callee::Ctor("super")
                } else if self.names.this.as_deref() == Some(&*m.class) {
                    Callee::Ctor("this")
                } else {
                    return None;
                }
            }
            0x6e | 0x70 | 0x72 | 0x74 | 0x76 | 0x78 if !special => Callee::On(recv?),
            _ => return None,
        };
        let result = result.filter(|_| &*proto.ret != "V");
        let mut t = out.text(indent);
        if let Some((r, _)) = result {
            self.reg(&mut t, r);
            t.push_str(" = ");
        }
        match callee {
            Callee::Static => {
                java_type_text(&mut t, &m.class);
                t.push('.');
                simple_name(&mut t, &m.name);
            }
            Callee::Super => {
                t.push_str("super.");
                simple_name(&mut t, &m.name);
            }
            Callee::On(r) => {
                self.reg(&mut t, r);
                t.push('.');
                simple_name(&mut t, &m.name);
            }
            Callee::Ctor(word) => t.push_str(word),
        }
        self.args(&mut t, &args);
        t.push(';');
        let link = method_key(&mut out.memo, &m, proto);
        let info = LineInfo {
            also: result.map(|(_, at)| at),
            ..self.at(insn, link)
        };
        out.put(indent, t, info);
        Some(result.is_some())
    }

    /// Every other instruction decision 21 reconstructs; false for the
    /// rest (and for a bad index, which the smali line shows).
    fn simple_stmt(&self, out: &mut Out, insn: &Insn, indent: usize) -> bool {
        let op = insn.op;
        let a = reg_at(insn, 0);
        let b = reg_at(insn, 1);
        let c = reg_at(insn, 2);
        let lit = insn.literal.unwrap_or_default();
        let index = insn.index.map(|(_, i)| i);
        let dex = self.dex;
        // A string's link is its whole content: reserve its length.
        let string = match (op, index) {
            (0x1a | 0x1b, Some(i)) => match dex.string(i) {
                Some(s) => Some(s),
                None => return false,
            },
            _ => None,
        };
        let room = string.as_ref().map_or(MAX_KEY_TEXT, |s| {
            s.len().clamp(MAX_KEY_TEXT, MAX_STR_KEY_TEXT)
        });
        let mut t = out.text_for(indent, room);
        let mut link = None;
        let ok = match op {
            0x01..=0x09 => match (a, b) {
                (Some(a), Some(b)) => {
                    self.assign(&mut t, a);
                    self.reg(&mut t, b);
                    true
                }
                _ => false,
            },
            0x0e => {
                t.push_str("return");
                true
            }
            0x0f..=0x11 => match a {
                Some(a) => {
                    t.push_str("return ");
                    self.reg(&mut t, a);
                    true
                }
                None => false,
            },
            0x12..=0x19 => match a {
                Some(a) => {
                    self.assign(&mut t, a);
                    t.push_str(&literal(lit, op >= 0x16));
                    true
                }
                None => false,
            },
            0x1a | 0x1b => match (a, &string) {
                (Some(a), Some(s)) => {
                    self.assign(&mut t, a);
                    quoted(&mut t, s);
                    link = str_link(s);
                    true
                }
                _ => false,
            },
            0x1c | 0x1f | 0x20 => {
                let desc = index.and_then(|i| dex.type_descriptor(i));
                match (desc, a) {
                    (Some(desc), Some(a)) => {
                        self.assign(&mut t, a);
                        match op {
                            0x1c => {
                                java_type_text(&mut t, &desc);
                                t.push_str(".class");
                            }
                            0x1f => {
                                t.push('(');
                                java_type_text(&mut t, &desc);
                                t.push_str(") ");
                                self.reg(&mut t, a);
                            }
                            _ => {
                                if let Some(b) = b {
                                    self.reg(&mut t, b);
                                }
                                t.push_str(" instanceof ");
                                java_type_text(&mut t, &desc);
                            }
                        }
                        link = key([&*desc]).map(LinkTarget::Class);
                        op != 0x20 || b.is_some()
                    }
                    _ => false,
                }
            }
            0x21 => match (a, b) {
                (Some(a), Some(b)) => {
                    self.assign(&mut t, a);
                    self.reg(&mut t, b);
                    t.push_str(".length");
                    true
                }
                _ => false,
            },
            0x44..=0x51 => match (a, b, c) {
                (Some(a), Some(b), Some(c)) => {
                    let element = |t: &mut Text| {
                        self.reg(t, b);
                        t.push('[');
                        self.reg(t, c);
                        t.push(']');
                    };
                    if op <= 0x4a {
                        self.assign(&mut t, a);
                        element(&mut t);
                    } else {
                        element(&mut t);
                        t.push_str(" = ");
                        self.reg(&mut t, a);
                    }
                    true
                }
                _ => false,
            },
            0x52..=0x6d => {
                let Some(f) = index.and_then(|i| dex.field(i)) else {
                    return false;
                };
                let instance = op <= 0x5f;
                let read = if instance { op <= 0x58 } else { op <= 0x66 };
                let place = |t: &mut Text| {
                    match (instance, b) {
                        (true, Some(b)) => self.reg(t, b),
                        _ => java_type_text(t, &f.class),
                    }
                    t.push('.');
                    simple_name(t, &f.name);
                };
                link = field_key(&f);
                match a {
                    Some(a) if !instance || b.is_some() => {
                        if read {
                            self.assign(&mut t, a);
                            place(&mut t);
                        } else {
                            place(&mut t);
                            t.push_str(" = ");
                            self.reg(&mut t, a);
                        }
                        true
                    }
                    _ => false,
                }
            }
            0x90..=0xaf => match (a, b, c, binop(op)) {
                (Some(a), Some(b), Some(c), Some(sym)) => {
                    self.assign(&mut t, a);
                    self.reg(&mut t, b);
                    let _ = write!(t, " {sym} ");
                    self.reg(&mut t, c);
                    true
                }
                _ => false,
            },
            0xb0..=0xcf => match (a, b, binop(op.wrapping_sub(0x20))) {
                (Some(a), Some(b), Some(sym)) => {
                    self.assign(&mut t, a);
                    self.reg(&mut t, a);
                    let _ = write!(t, " {sym} ");
                    self.reg(&mut t, b);
                    true
                }
                _ => false,
            },
            0xd0..=0xe2 => {
                let k = usize::from(if op >= 0xd8 { op - 0xd8 } else { op - 0xd0 });
                match (a, b, INT_OPS.get(k)) {
                    (Some(a), Some(b), Some(sym)) => {
                        self.assign(&mut t, a);
                        if k == 1 {
                            // rsub: the literal minus the register.
                            let _ = write!(t, "{} - ", literal(lit, false));
                            self.reg(&mut t, b);
                        } else {
                            self.reg(&mut t, b);
                            let _ = write!(t, " {sym} {}", literal(lit, false));
                        }
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        };
        if !ok {
            return false;
        }
        t.push(';');
        out.put(indent, t, self.at(insn, link));
        true
    }

    /// `reg = `.
    fn assign(&self, t: &mut Text, r: u32) {
        self.reg(t, r);
        t.push_str(" = ");
    }
}

/// The receiver register of a call (its first register).
fn call_first(insn: &Insn) -> Option<u32> {
    match &insn.regs {
        Regs::List(list) => list.first().map(|&r| u32::from(r)),
        Regs::Range { first, count } if *count > 0 => Some(u32::from(*first)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::dex::MAX_BLOCKS_PER_METHOD;
    use crate::dex::cfg::{Cfg, Term, blocks};
    use crate::dex::insn::{MAX_INSNS_PER_METHOD, decode_method};
    use crate::dex::model::tests::{Rng, for_each_random_dex};
    use crate::dex::model::{EncodedMethod, parse_dex};
    use crate::dex::smali::tests::{B, check, code, method};
    use crate::dex::smali::{LinkTarget, MAX_KEY_TEXT, MAX_METHODS_PER_REQUEST, PARAM_STEPS};
    use crate::dex::testdex::{
        ClassSpec, CodeSpec, HandlerSpec, MethodSpec, ProtoSpec, TrySpec, uleb,
    };

    fn golden(out: &SmaliText, expected: &str) {
        check(out);
        if out.text != expected {
            panic!(
                "Java-like text differs from the golden file\n--- got ---\n{}\n--- expected ---\n{}",
                out.text, expected
            );
        }
    }

    /// The method's class descriptor, from the builder.
    fn class_of(b: &B, m: u32) -> String {
        let id = b.spec.methods[m as usize].0;
        b.spec.strings[b.spec.types[id as usize] as usize].clone()
    }

    /// One class holding one direct method; the dex and the method's view.
    fn one_method(mut b: B, m: MethodSpec) -> (Dex, SmaliText) {
        let desc = class_of(&b, m.method);
        b.class(&desc, vec![m], vec![]);
        let dex = b.dex();
        let out = method_javalike(&dex, 0, MethodPos::Direct(0));
        check(&out);
        (dex, out)
    }

    fn encoded(dex: &Dex, class: usize, pos: MethodPos) -> EncodedMethod {
        let def = dex.class_def(class as u32).unwrap();
        let data = def.data.as_ref().unwrap();
        match pos {
            MethodPos::Direct(i) => data.direct_methods[i],
            MethodPos::Virtual(i) => data.virtual_methods[i],
        }
    }

    /// Every decoded instruction's offset is on some line: as the line's
    /// `offset` (an expression or a `// smali:` line), or as its `also` (a
    /// `move-result*` or `<init>` call folded into that line). Every label
    /// link names some line's offset.
    fn assert_accounted(dex: &Dex, class: usize, pos: MethodPos, out: &SmaliText) {
        let em = encoded(dex, class, pos);
        if em.code_off == 0 {
            return;
        }
        let code = dex.code_item(em.code_off).unwrap();
        let d = decode_method(dex, &code, MAX_INSNS_PER_METHOD);
        let lines: HashSet<u32> = out.lines.iter().filter_map(|l| l.offset).collect();
        let folded: HashSet<u32> = out.lines.iter().filter_map(|l| l.also).collect();
        for insn in &d.insns {
            assert!(
                lines.contains(&insn.offset) || folded.contains(&insn.offset),
                "instruction at {:#x} (op {:#04x}) not accounted for in\n{}",
                insn.offset,
                insn.op,
                out.text
            );
        }
        if out.text.ends_with(&format!("{JAVALIKE_CUT_LINE}\n")) {
            return;
        }
        for (line, info) in out.text.lines().zip(&out.lines) {
            if let Some(LinkTarget::Label(at)) = info.link {
                assert!(
                    lines.contains(&at),
                    "the link of {line:?} names {at:#x}, which no line holds, in\n{}",
                    out.text
                );
            }
        }
    }

    #[test]
    fn fill_array_payload_shown_in_structured_method() {
        let mut b = B::default();
        let ti = b.t("[I");
        let m = b.m("Lcom/example/A;", "arr", "V", &[]);
        let insns = vec![
            0x3012, // 0: const/4 v0, 3
            0x0023, ti as u16, // 1: new-array v0, v0, [I
            0x0026, 5, 0,      // 3: fill-array-data v0, +5
            0x000e, // 6: return-void
            0x0000, // 7: nop
            0x0300, 4, 3, 0, 1, 0, 2, 0, 0xffff, 0xffff, // 8: payload, width 4: 1, 2, -1
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(1, 0, insns))));
        assert!(!out.text.contains("Not reconstructed"), "{}", out.text);
        assert!(
            out.text.contains(
                "    // smali: fill-array-data v0, :array_0\n    // smali: :array_0\n    // smali: .array-data 4\n    // smali:     0x1\n    // smali:     0x2\n    // smali:     -0x1\n    // smali: .end array-data\n    return;\n"
            ),
            "{}",
            out.text
        );
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
    }

    #[test]
    fn javalike_notes_use_smali_escaping() {
        for text in ["plain note at 0x1f", "caf\u{e9} \u{1} \u{1f600} … \\u00e9"] {
            let smali = crate::dex::smali::comment(text);
            assert_eq!(note(text), format!("//{}", &smali[1..]));
        }
    }

    #[test]
    fn folded_instructions_are_on_their_lines() {
        let mut b = B::default();
        let sb = "Ljava/lang/StringBuilder;";
        let t_sb = b.t(sb);
        let init = b.m(sb, "<init>", "V", &[]);
        let to_string = b.m(sb, "toString", "Ljava/lang/String;", &[]);
        let m = b.m("Lcom/example/F;", "f", "Ljava/lang/String;", &[]);
        let insns = vec![
            0x0022,
            t_sb as u16, // 0: new-instance v0
            0x1070,
            init as u16,
            0x0000, // 2: invoke-direct {v0}, <init>
            0x106e,
            to_string as u16,
            0x0000, // 5: invoke-virtual {v0}, toString
            0x000c, // 8: move-result-object v0
            0x0011, // 9: return-object v0
        ];
        let (_, out) = one_method(b, method(m, 9, Some(code(1, 0, insns))));
        let line = |text: &str| {
            let i = out.text.lines().position(|l| l == text).unwrap();
            out.lines[i].clone()
        };
        let new = line("    v0 = new StringBuilder();");
        assert_eq!((new.offset, new.also), (Some(0), Some(2)));
        let call = line("    v0 = v0.toString();");
        assert_eq!((call.offset, call.also), (Some(5), Some(8)));
        let ret = line("    return v0;");
        assert_eq!((ret.offset, ret.also), (Some(9), None));
    }

    #[test]
    fn header_line_always_first() {
        let mut b = B::default();
        let m = b.m("Lcom/example/H;", "f", "V", &[]);
        b.class(
            "Lcom/example/H;",
            vec![method(m, 9, Some(code(1, 0, vec![0x000e])))],
            vec![],
        );
        let dex = b.dex();
        for out in [
            class_javalike(&dex, 0, 0..MAX_METHODS_PER_REQUEST),
            class_javalike(&dex, 9, 0..1),
            method_javalike(&dex, 0, MethodPos::Direct(0)),
            method_javalike(&dex, 0, MethodPos::Virtual(4)),
            method_javalike(&dex, 3, MethodPos::Direct(0)),
        ] {
            check(&out);
            assert!(
                out.text.starts_with(&format!("{JAVALIKE_HEADER}\n")),
                "{}",
                out.text
            );
            assert_eq!(out.lines[0], crate::dex::LineInfo::default());
        }
    }

    #[test]
    fn signature_with_modifiers_and_java_types() {
        let mut b = B::default();
        let demo = "Lcom/example/Demo;";
        let class = b.t(demo);
        let base = b.t("Lcom/example/Base;");
        let runnable = b.t("Ljava/lang/Runnable;");
        let ser = b.t("Ljava/io/Serializable;");
        let src = b.s("Demo.java");
        let a = b.f(demo, "A", "I");
        let names = b.f(demo, "NAMES", "[Ljava/lang/String;");
        let name = b.f(demo, "name", "Ljava/lang/String;");
        let grid = b.f(demo, "grid", "[[J");
        let init = b.m(demo, "<init>", "V", &["I", "Ljava/lang/String;"]);
        let base_init = b.m("Lcom/example/Base;", "<init>", "V", &[]);
        let clinit = b.m(demo, "<clinit>", "V", &[]);
        let run = b.m(demo, "run", "V", &[]);
        let compute = b.m(
            demo,
            "compute",
            "Ljava/lang/Object;",
            &["J", "[I", "Ljava/util/List;"],
        );
        let mut values = uleb(1);
        values.extend([0x04, 0x07]); // Int 7
        let init_code = code(
            3,
            3,
            vec![
                0x1070,
                base_init as u16,
                0x0000, // invoke-direct {p0}, Base-><init>()V
                0x025b,
                name as u16, // iput-object p2, p0, name
                0x000e,
            ],
        );
        let clinit_code = code(
            1,
            0,
            vec![
                0x7012, // const/4 v0, 7
                0x0067, a as u16, // sput v0, A
                0x000e,
            ],
        );
        b.spec.classes.push(ClassSpec {
            class,
            access: 0x11,
            superclass: base,
            interfaces: vec![runnable as u16, ser as u16],
            source_file: src,
            static_fields: vec![(a, 0x19), (names, 0xa)],
            instance_fields: vec![(name, 0x2), (grid, 0x84)],
            direct_methods: vec![
                method(init, 0x1_0001, Some(init_code)),
                method(clinit, 0x1_0008, Some(clinit_code)),
            ],
            virtual_methods: vec![method(run, 0x101, None), method(compute, 0x404, None)],
            static_values: Some(values),
            ..ClassSpec::default()
        });
        let dex = b.dex();
        let out = class_javalike(&dex, 0, 0..MAX_METHODS_PER_REQUEST);
        golden(&out, include_str!("fixtures/signature.javalike"));
        assert!(!out.more_methods);
        let link_of = |line: &str| {
            let i = out.text.lines().position(|l| l == line).unwrap();
            out.lines[i].link.clone()
        };
        assert_eq!(
            link_of("    private String name;"),
            Some(LinkTarget::Field(
                "Lcom/example/Demo;->name:Ljava/lang/String;".into()
            ))
        );
        assert_eq!(
            link_of("    public native void run();"),
            Some(LinkTarget::Method("Lcom/example/Demo;->run()V".into()))
        );
        assert_eq!(
            link_of("        super();"),
            Some(LinkTarget::Method("Lcom/example/Base;-><init>()V".into()))
        );
        // Lines of a method carry its position in the class.
        let i = out
            .text
            .lines()
            .position(|l| l == "        p0.name = p2;")
            .unwrap();
        assert_eq!(out.lines[i].method, Some(0));
        assert_eq!(out.lines[i].offset, Some(3));
        for k in 0..2 {
            assert_accounted(&dex, 0, MethodPos::Direct(k), &out);
        }
    }

    #[test]
    fn straight_line_invoke_and_new() {
        let mut b = B::default();
        let sb = "Ljava/lang/StringBuilder;";
        let t_sb = b.t(sb);
        let t_file = b.t("Ljava/io/File;");
        let sb_init = b.m(sb, "<init>", "V", &[]);
        let append = b.m(sb, "append", sb, &["Ljava/lang/String;"]);
        let to_string = b.m(sb, "toString", "Ljava/lang/String;", &[]);
        let file_init = b.m("Ljava/io/File;", "<init>", "V", &["Ljava/lang/String;"]);
        let log_d = b.m(
            "Landroid/util/Log;",
            "d",
            "I",
            &["Ljava/lang/String;", "Ljava/lang/String;"],
        );
        let tag = b.f("Lcom/example/G;", "TAG", "Ljava/lang/String;");
        let hello = b.s("Hello, ");
        let tmp = b.s("/tmp");
        let greet = b.m(
            "Lcom/example/G;",
            "greet",
            "Ljava/lang/String;",
            &["Ljava/lang/String;"],
        );
        let insns = vec![
            0x0022,
            t_sb as u16, // 0: new-instance v0, StringBuilder
            0x1070,
            sb_init as u16,
            0x0000, // 2: invoke-direct {v0}, <init>()V
            0x011a,
            hello as u16, // 5: const-string v1, "Hello, "
            0x206e,
            append as u16,
            0x0010, // 7: invoke-virtual {v0, v1}, append
            0x206e,
            append as u16,
            0x0030, // 10: invoke-virtual {v0, p0}, append
            0x000c, // 13: move-result-object v0
            0x106e,
            to_string as u16,
            0x0000, // 14: invoke-virtual {v0}, toString
            0x000c, // 17: move-result-object v0
            0x0162,
            tag as u16, // 18: sget-object v1, TAG
            0x2071,
            log_d as u16,
            0x0001, // 20: invoke-static {v1, v0}, Log.d
            0x0222,
            t_file as u16, // 23: new-instance v2, File
            0x011a,
            tmp as u16, // 25: const-string v1, "/tmp"
            0x2070,
            file_init as u16,
            0x0012, // 27: invoke-direct {v2, v1}, File-><init>(String)V
            0x0011, // 30: return-object v0
        ];
        let (dex, out) = one_method(b, method(greet, 9, Some(code(4, 1, insns))));
        golden(&out, include_str!("fixtures/straight_line.javalike"));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        let line = |text: &str| {
            let i = out.text.lines().position(|l| l == text).unwrap();
            out.lines[i].clone()
        };
        let new_sb = line("    v0 = new StringBuilder();");
        assert_eq!(new_sb.offset, Some(0));
        assert_eq!(new_sb.link, Some(LinkTarget::Class(sb.into())));
        let new_file = line("    v2 = new java.io.File(v1);");
        assert_eq!(new_file.offset, Some(23));
        let call = line("    v0 = v0.append(p0);");
        assert_eq!(call.offset, Some(10));
        assert_eq!(
            call.link,
            Some(LinkTarget::Method(
                "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;"
                    .into()
            ))
        );
        assert_eq!(
            line("    v1 = com.example.G.TAG;").link,
            Some(LinkTarget::Field(
                "Lcom/example/G;->TAG:Ljava/lang/String;".into()
            ))
        );
    }

    #[test]
    fn const_string_shown_as_literal() {
        let mut b = B::default();
        let s = b.s("hi\n\"it's\"\u{e9}");
        let m = b.m("Lcom/example/S;", "f", "V", &[]);
        let insns = vec![0x001a, s as u16, 0x000e];
        let (_, out) = one_method(b, method(m, 9, Some(code(1, 0, insns))));
        let i = out
            .text
            .lines()
            .position(|l| l.starts_with("    v0 = "))
            .unwrap();
        assert_eq!(
            out.text.lines().nth(i).unwrap(),
            "    v0 = \"hi\\n\\\"it\\'s\\\"\\u00e9\";"
        );
        assert_eq!(
            out.lines[i].link,
            Some(LinkTarget::Str("hi\n\"it's\"\u{e9}".into()))
        );
        assert_eq!(out.lines[i].offset, Some(0));
    }

    #[test]
    fn literals_and_expressions() {
        let mut b = B::default();
        let obj = b.t("Ljava/lang/String;");
        let arr = b.t("[I");
        let fld = b.f("Lcom/example/E;", "count", "I");
        let m = b.m("Lcom/example/E;", "f", "V", &["Ljava/lang/Object;"]);
        let insns = vec![
            0xf012, // const/4 v0, -1
            0x0114, 0x0000, 0x7f0b, // const v1, 0x7f0b0000
            0x0216, 0x0005, // const-wide/16 v2, 5
            0x0019, 0x4024, // const-wide/high16 v0, 0x4024 << 48
            0x5201, 0x031c, arr as u16, // const-class v3, int[]
            0x051f, obj as u16, // check-cast p0, String
            0x5320, obj as u16, // instance-of v3, p0, String
            0x5321,     // array-length v3, v5
            0x0044, 0x0201, // aget v0, v1, v2
            0x004b, 0x0201, // aput v0, v1, v2
            0x0352, fld as u16, // iget v3, v0, count
            0x0359, fld as u16, // iput v3, v0, count
            0x0090, 0x0201, // add-int v0, v1, v2
            0x10b4, // rem-int/2addr v0, v1
            0x00d1, 0x0003, // rsub-int v0, v0, 3
            0x00e2, 0x0202, // ushr-int/lit8 v0, v2, 2
            0x0001, // move v1? no: move v0, v0
            0x000e,
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(6, 1, insns))));
        for line in [
            "    v0 = -1;\n",
            "    v1 = 0x7f0b0000;\n",
            "    v2 = 5L;\n",
            "    v0 = 0x4024000000000000L;\n",
            "    v2 = p0;\n",
            "    v3 = int[].class;\n",
            "    p0 = (String) p0;\n",
            "    v3 = p0 instanceof String;\n",
            "    v3 = p0.length;\n",
            "    v0 = v1[v2];\n",
            "    v1[v2] = v0;\n",
            "    v3 = v0.count;\n",
            "    v0.count = v3;\n",
            "    v0 = v1 + v2;\n",
            "    v0 = v0 % v1;\n",
            "    v0 = 3 - v0;\n",
            "    v0 = v2 >>> 2;\n",
            "    v0 = v0;\n",
            "    return;\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
    }

    #[test]
    fn simple_if() {
        let mut b = B::default();
        let m = b.m("Lcom/example/M;", "abs", "I", &["I"]);
        let insns = vec![
            0x003b, 4, // 0: if-gez p0, +4
            0x00da, 0xff00, // 2: mul-int/lit8 p0, p0, -1
            0x000f, // 4: return p0
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(1, 1, insns))));
        golden(&out, include_str!("fixtures/simple_if.javalike"));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        let i = out
            .text
            .lines()
            .position(|l| l.starts_with("    if ("))
            .unwrap();
        assert_eq!(out.lines[i].offset, Some(0));
    }

    #[test]
    fn if_else_diamond() {
        let mut b = B::default();
        let m = b.m("Lcom/example/M;", "sign", "I", &["I"]);
        let insns = vec![
            0x013d, 4,      // 0: if-lez p0, +4
            0x1012, // 2: const/4 v0, 1
            0x0328, // 3: goto +3
            0x0013, 0xffff, // 4: const/16 v0, -1
            0x000f, // 6: return v0
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(2, 1, insns))));
        golden(&out, include_str!("fixtures/if_else.javalike"));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        // The goto is the `} else {` line.
        let i = out.text.lines().position(|l| l == "    } else {").unwrap();
        assert_eq!(out.lines[i].offset, Some(3));
    }

    #[test]
    fn while_loop() {
        let mut b = B::default();
        let m = b.m("Lcom/example/M;", "sum", "I", &["I"]);
        let insns = vec![
            0x0012, // 0: const/4 v0, 0
            0x0112, // 1: const/4 v1, 0
            0x2135, 6,      // 2: if-ge v1, p0, +6
            0x10b0, // 4: add-int/2addr v0, v1
            0x01d8, 0x0101, // 5: add-int/lit8 v1, v1, 1
            0xfb28, // 7: goto -5
            0x000f, // 8: return v0
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(3, 1, insns))));
        golden(&out, include_str!("fixtures/while_loop.javalike"));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
    }

    #[test]
    fn nested_if_with_shared_join() {
        // if (a) { if (b) { x } } else { y }, where the inner branch jumps
        // straight to the outer join.
        let mut b = B::default();
        let m = b.m("Lcom/example/M;", "f", "I", &["I", "I"]);
        let insns = vec![
            0x0138, 6, // 0: if-eqz p0, +6 (else at 6)
            0x0238, 6,      // 2: if-eqz p1, +6 (join at 8)
            0x1012, // 4: const/4 v0, 1
            0x0328, // 5: goto +3 (join at 8)
            0x2012, // 6: const/4 v0, 2
            0x0000, // 7: nop
            0x000f, // 8: return v0
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(3, 2, insns))));
        assert!(!out.text.contains("Not reconstructed"), "{}", out.text);
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        assert!(
            out.text.contains(
                "    if (p0 != 0) {\n        if (p1 != 0) {\n            v0 = 1;\n        }\n    } else {\n        v0 = 2;\n        // smali: nop\n    }\n    return v0;\n"
            ),
            "{}",
            out.text
        );
    }

    #[test]
    fn switch_falls_back_to_smali_comments() {
        let mut b = B::default();
        let sw = b.m("Lcom/example/S;", "sw", "I", &["I"]);
        let insns = vec![
            0x012b, 8, 0, // packed-switch p0, +8
            0x012c, 13, 0,      // sparse-switch p0, +13
            0x0012, // const/4 v0, 0
            0x000f, // return v0
            0x0100, 2, 1, 0, 6, 0, 7, 0, // packed payload at 8
            0x0200, 2, 0xffff, 0xffff, 100, 0, 3, 0, 4, 0, // sparse payload at 16
        ];
        let (dex, out) = one_method(b, method(sw, 9, Some(code(2, 1, insns))));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        for line in [
            "public static int sw(int p0) {\n",
            "    // Not reconstructed (a switch); the smali follows as comments.\n",
            "    // smali: packed-switch p0, :pswitch_data_0\n",
            "    // smali: :pswitch_0\n",
            "    // smali: const/4 v0, 0x0\n",
            "    // smali: .packed-switch 0x1\n",
            "    // smali:     :pswitch_0\n",
            "    // smali: .end sparse-switch\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
        assert!(out.text.ends_with("\n}\n"), "{}", out.text);
        // The smali lines keep their links.
        let i = out
            .text
            .lines()
            .position(|l| l.ends_with("packed-switch p0, :pswitch_data_0"))
            .unwrap();
        assert_eq!(out.lines[i].link, Some(LinkTarget::Label(8)));
        assert_eq!(out.lines[i].offset, Some(0));
    }

    #[test]
    fn try_catch_falls_back_to_smali_comments() {
        let mut b = B::default();
        let t = "Lcom/example/T;";
        let a = b.m(t, "a", "V", &[]);
        let work = b.m(t, "work", "I", &["I"]);
        let exc = b.t("Ljava/lang/Exception;");
        let insns = vec![
            0x106e, a as u16, 0x0003, // 0: invoke-virtual {p0}
            0x1012, // 3: const/4 v0, 1
            0x000f, // 4: return v0
            0x010d, // 5: move-exception v1
            0x0012, // 6: const/4 v0, 0
            0x000f, // 7: return v0
        ];
        let spec = CodeSpec {
            tries: vec![TrySpec {
                start: 0,
                count: 3,
                handler: 0,
            }],
            handlers: vec![HandlerSpec {
                catches: vec![(exc, 5)],
                catch_all: None,
            }],
            ..code(5, 2, insns)
        };
        let mut b2 = b;
        b2.class(t, vec![], vec![method(work, 1, Some(spec))]);
        let dex = b2.dex();
        let out = method_javalike(&dex, 0, MethodPos::Virtual(0));
        check(&out);
        assert_accounted(&dex, 0, MethodPos::Virtual(0), &out);
        for line in [
            "public int work(int p1) {\n",
            "    // Not reconstructed (try/catch); the smali follows as comments.\n",
            "    // smali: :try_start_0\n",
            "    // smali: invoke-virtual {p0}, Lcom/example/T;->a()V\n",
            "    // smali: .catch Ljava/lang/Exception; {:try_start_0 .. :try_end_0} :catch_0\n",
            "    // smali: move-exception v1\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
    }

    #[test]
    fn irreducible_flow_falls_back() {
        let mut b = B::default();
        let m = b.m("Lcom/example/I;", "f", "V", &["I"]);
        let insns = vec![
            0x0038, 3,      // 0: if-eqz p0, +3 (into the cycle's second block)
            0x0000, // 2: nop (the cycle's first block)
            0x0000, // 3: nop
            0x0039, 0xfffe, // 4: if-nez p0, -2 (back to 2)
            0x000e, // 6: return-void
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(1, 1, insns))));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        assert!(
            out.text.contains(
                "    // Not reconstructed (control flow this view doesn't structure); the smali follows as comments.\n"
            ),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("    // smali: if-nez p0, :cond_0\n"),
            "{}",
            out.text
        );
        // A loop with a second exit (a `break`) isn't structured either.
        let mut b = B::default();
        let m = b.m("Lcom/example/I;", "g", "V", &["I"]);
        let insns = vec![
            0x0038, 5, // 0: if-eqz p0, +5 (loop exit at 5)
            0x0039, 3,      // 2: if-nez p0, +3 (a break to 5)
            0xfc28, // 4: goto -4
            0x000e, // 5: return-void
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(1, 1, insns))));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        assert!(out.text.contains("Not reconstructed"), "{}", out.text);
    }

    #[test]
    fn unsupported_instructions_are_smali_lines_in_place() {
        let mut b = B::default();
        let ti = b.t("[I");
        let m = b.m("Lcom/example/U;", "f", "V", &["Ljava/lang/Object;"]);
        let insns = vec![
            0x011d, // 0: monitor-enter p0
            0x3012, // 1: const/4 v0, 3
            0x0023, ti as u16, // 2: new-array v0, v0, [I
            0x011e,    // 4: monitor-exit p0
            0x0027,    // 5: throw v0
        ];
        let (dex, out) = one_method(b, method(m, 9, Some(code(2, 1, insns))));
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
        assert!(!out.text.contains("Not reconstructed"), "{}", out.text);
        for line in [
            "    // smali: monitor-enter p0\n",
            "    v0 = 3;\n",
            "    // smali: new-array v0, v0, [I\n",
            "    // smali: monitor-exit p0\n",
            "    // smali: throw v0\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
    }

    #[test]
    fn debug_names_used_when_present() {
        let mut b = B::default();
        let fld = b.f("Lcom/example/D;", "total", "I");
        let m = b.m("Lcom/example/D;", "f", "V", &["I", "I"]);
        let count = b.s("count");
        let odd = b.s("not a name");
        let mut debug = uleb(10);
        debug.extend(uleb(2));
        debug.extend(uleb(count + 1));
        debug.extend(uleb(odd + 1));
        debug.extend([0x00]);
        let spec = CodeSpec {
            debug: Some(debug),
            ..code(4, 3, vec![0x1259, fld as u16, 0x1359, fld as u16, 0x000e])
        };
        let (_, out) = one_method(b, method(m, 1, Some(spec)));
        for line in [
            "public void f(int count, int p2) {\n",
            "    p0.total = count;\n",
            "    p0.total = p2;\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
        // A name an earlier parameter already took stays a register.
        let mut b = B::default();
        let fld = b.f("Lcom/example/D;", "total", "I");
        let m = b.m("Lcom/example/D;", "f", "V", &["I", "I"]);
        let key = b.s("key");
        let mut debug = uleb(10);
        debug.extend(uleb(2));
        debug.extend(uleb(key + 1));
        debug.extend(uleb(key + 1));
        debug.extend([0x00]);
        let spec = CodeSpec {
            debug: Some(debug),
            ..code(4, 3, vec![0x1259, fld as u16, 0x1359, fld as u16, 0x000e])
        };
        let (_, out) = one_method(b, method(m, 1, Some(spec)));
        for line in [
            "public void f(int key, int p2) {\n",
            "    p0.total = key;\n",
            "    p0.total = p2;\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
    }

    #[test]
    fn blocks_cap_falls_back() {
        let mut b = B::default();
        let m = b.m("Lcom/example/C;", "f", "V", &["I"]);
        let mut insns = Vec::new();
        for _ in 0..(MAX_BLOCKS_PER_METHOD / 2 + 1) {
            insns.extend([0x0038, 3, 0x0000]);
        }
        insns.push(0x000e);
        let (dex, out) = one_method(b, method(m, 9, Some(code(1, 1, insns))));
        assert!(
            out.text
                .contains("    // Not reconstructed (more than 4,096 blocks); the smali follows as comments.\n"),
            "{}",
            &out.text[..400]
        );
        assert_accounted(&dex, 0, MethodPos::Direct(0), &out);
    }

    #[test]
    fn huge_proto_text_is_bounded() {
        let mut b = B::default();
        let huge = b.t(&format!("L{};", "\u{1}".repeat(65_533)));
        let shorty = b.s(&format!("V{}", "L".repeat(65_535)));
        let ret = b.t("V");
        b.spec.protos.push(ProtoSpec {
            shorty,
            ret,
            params: vec![huge as u16; 65_535],
        });
        let proto = (b.spec.protos.len() - 1) as u16;
        let class = b.t("Lcom/example/H;") as u16;
        let name = b.s("h");
        b.spec.methods.push((class, proto, name));
        let big = (b.spec.methods.len() - 1) as u32;
        let run = b.m("Lcom/example/H;", "run", "V", &[]);
        let insns = vec![0x0071, big as u16, 0x0000, 0x000e];
        b.class(
            "Lcom/example/H;",
            vec![
                method(big, 0x109, None),
                method(run, 9, Some(code(1, 0, insns))),
            ],
            vec![],
        );
        let dex = b.dex();
        let started = Instant::now();
        let class_view = class_javalike(&dex, 0, 0..MAX_METHODS_PER_REQUEST);
        let method_view = method_javalike(&dex, 0, MethodPos::Direct(1));
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
        check(&class_view);
        check(&method_view);
        let header = class_view
            .text
            .lines()
            .find(|l| l.contains("native void h("))
            .unwrap();
        assert!(header.ends_with(JAVALIKE_CUT_MARK), "{}", &header[..80]);
        assert!(class_view.text.ends_with(&format!("{JAVALIKE_CUT_LINE}\n")));
        // The call can't be matched to 65,535 parameters: it is a smali
        // line, cut while built.
        let call = method_view
            .text
            .lines()
            .find(|l| l.contains("invoke-static"))
            .unwrap();
        assert!(call.starts_with("    // smali: "), "{}", &call[..40]);
        assert!(call.ends_with(JAVALIKE_CUT_MARK));
        for out in [&class_view, &method_view] {
            assert!(
                out.lines
                    .iter()
                    .all(|l| l.link.as_ref().is_none_or(|k| k.len() <= MAX_KEY_TEXT))
            );
        }
    }

    #[test]
    fn repeated_references_to_huge_proto_are_cheap() {
        let mut b = B::default();
        let empty = b.t("");
        let shorty = b.s(&format!("V{}", "L".repeat(65_535)));
        let ret = b.t("V");
        b.spec.protos.push(ProtoSpec {
            shorty,
            ret,
            params: vec![empty as u16; 65_535],
        });
        let proto = (b.spec.protos.len() - 1) as u16;
        let class = b.t("Lcom/example/H;") as u16;
        let mut callees = Vec::new();
        for name in ["f", "g"] {
            let n = b.s(name);
            b.spec.methods.push((class, proto, n));
            callees.push((b.spec.methods.len() - 1) as u16);
        }
        let run = b.m("Lcom/example/H;", "run", "V", &[]);
        let mut insns = Vec::new();
        for k in 0..2_000 {
            insns.extend([0x0071, callees[k % 2], 0x0000]);
        }
        insns.push(0x000e);
        PARAM_STEPS.with(|n| n.set(0));
        let started = Instant::now();
        let (_, out) = one_method(b, method(run, 9, Some(code(1, 0, insns))));
        let elapsed = started.elapsed();
        let steps = PARAM_STEPS.with(|n| n.get());
        assert!(steps <= 4 * 65_535, "{steps} parameter steps");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        let links = out
            .lines
            .iter()
            .filter(|l| matches!(l.link, Some(LinkTarget::Method(_))) && l.offset.is_some())
            .count();
        assert_eq!(links, 2_000);
    }

    #[test]
    fn class_methods_page_with_more() {
        let mut b = B::default();
        let methods: Vec<MethodSpec> = (0..70)
            .map(|i| {
                let m = b.m("Lcom/example/Many;", &format!("m{i:02}"), "V", &[]);
                method(m, 0x401, None)
            })
            .collect();
        b.class("Lcom/example/Many;", vec![], methods);
        let dex = b.dex();
        let first = class_javalike(&dex, 0, 0..1000);
        check(&first);
        assert!(first.more_methods);
        assert_eq!(first.text.matches("abstract void m").count(), 64);
        assert!(!first.text.ends_with("}\n"), "a paged class isn't closed");
        let second = class_javalike(&dex, 0, 64..128);
        check(&second);
        assert!(!second.more_methods);
        assert!(second.text.contains("m69()") && second.text.ends_with("\n}\n"));
        let i = second
            .text
            .lines()
            .position(|l| l.contains("m65()"))
            .unwrap();
        assert_eq!(second.lines[i].method, Some(65));
    }

    /// One random valid method body: straight-line instructions, forward
    /// and backward branches to instruction starts, and a final
    /// `return-void`. Registers v0..v2 and p0 (v3); `call` is a static
    /// `()I` method, `obj_init` `Ljava/lang/Object;-><init>()V`.
    fn random_body(rng: &mut Rng, obj: u16, call: u16, obj_init: u16, s: u16) -> Vec<u16> {
        // Each item: its units with a target slot to patch, if any.
        enum Item {
            Plain(Vec<u16>),
            Branch { op: u16, to: usize },
        }
        let n = 1 + rng.below(24);
        let mut items = Vec::new();
        for _ in 0..n {
            let a = rng.below(4) as u16;
            let c = rng.below(4) as u16;
            let item = match rng.below(16) {
                0 => Item::Plain(vec![(c << 12) | (a << 8) | 0x12]),
                1 => Item::Plain(vec![(c << 12) | (a << 8) | 0x01]),
                2 => Item::Plain(vec![(c << 12) | (a << 8) | 0xb0]),
                3 => Item::Plain(vec![(a << 8) | 0xd8, (3 << 8) | c]),
                4 | 5 => Item::Branch {
                    op: (a << 8) | 0x38,
                    to: rng.below(n + 1),
                },
                6 => Item::Branch {
                    op: (c << 12) | (a << 8) | 0x34,
                    to: rng.below(n + 1),
                },
                7 | 8 => Item::Branch {
                    op: 0x0029,
                    to: rng.below(n + 1),
                },
                9 => Item::Plain(vec![0x0071, call, 0x0000, (a << 8) | 0x0a]),
                10 => Item::Plain(vec![0x0022, obj, 0x1070, obj_init, 0x0000]),
                11 => Item::Plain(vec![0x0000]),
                12 => Item::Plain(vec![0x000e]),
                13 => Item::Plain(vec![(a << 8) | 0x1a, s]),
                14 => Item::Plain(vec![(a << 8) | 0x1d]),
                _ => Item::Plain(vec![(a << 8) | 0x27]),
            };
            items.push(item);
        }
        items.push(Item::Plain(vec![0x000e]));
        let mut at = Vec::new();
        let mut off = 0usize;
        for item in &items {
            at.push(off);
            off += match item {
                Item::Plain(u) => u.len(),
                Item::Branch { .. } => 2,
            };
        }
        let mut out = Vec::new();
        for (k, item) in items.iter().enumerate() {
            match item {
                Item::Plain(u) => out.extend(u),
                Item::Branch { op, to } => {
                    let rel = at[*to] as i32 - at[k] as i32;
                    out.extend([*op, rel as i16 as u16]);
                }
            }
        }
        out
    }

    /// A random body built from nested `if`, `if/else` and `while` shapes
    /// (as a compiler lays them out), with plain statements and an early
    /// `return-void` here and there, ending in `return-void`.
    fn shaped_body(rng: &mut Rng) -> Vec<u16> {
        enum Item {
            Plain(Vec<u16>),
            /// A branch opcode word (`goto/16` or `if-eqz`) to a label.
            Branch(u16, usize),
            Label(usize),
        }
        fn shapes(rng: &mut Rng, depth: usize, items: &mut Vec<Item>, labels: &mut usize) {
            for _ in 0..1 + rng.below(3) {
                let a = rng.below(3) as u16;
                let mut label = || {
                    *labels += 1;
                    *labels - 1
                };
                let kind = if depth >= 3 { 0 } else { rng.below(5) };
                match kind {
                    0 | 1 => items.push(Item::Plain(if rng.below(12) == 0 {
                        vec![0x000e]
                    } else {
                        vec![(1 << 12) | (a << 8) | 0x12]
                    })),
                    2 => {
                        let end = label();
                        items.push(Item::Branch((a << 8) | 0x38, end));
                        shapes(rng, depth + 1, items, labels);
                        items.push(Item::Label(end));
                    }
                    3 => {
                        let (els, end) = (label(), label());
                        items.push(Item::Branch((a << 8) | 0x38, els));
                        shapes(rng, depth + 1, items, labels);
                        items.push(Item::Branch(0x0029, end));
                        items.push(Item::Label(els));
                        shapes(rng, depth + 1, items, labels);
                        items.push(Item::Label(end));
                    }
                    _ => {
                        let (head, end) = (label(), label());
                        items.push(Item::Label(head));
                        items.push(Item::Branch((a << 8) | 0x38, end));
                        shapes(rng, depth + 1, items, labels);
                        items.push(Item::Branch(0x0029, head));
                        items.push(Item::Label(end));
                    }
                }
            }
        }
        let mut items = Vec::new();
        let mut labels = 0;
        shapes(rng, 0, &mut items, &mut labels);
        items.push(Item::Plain(vec![0x000e]));
        let mut at = vec![0usize; labels];
        let mut off = 0;
        for item in &items {
            match item {
                Item::Plain(u) => off += u.len(),
                Item::Branch(..) => off += 2,
                Item::Label(l) => at[*l] = off,
            }
        }
        let mut out = Vec::new();
        for item in &items {
            match item {
                Item::Plain(u) => out.extend(u),
                Item::Branch(op, l) => {
                    let rel = at[*l] as i32 - out.len() as i32;
                    out.extend([*op, rel as i16 as u16]);
                }
                Item::Label(_) => {}
            }
        }
        out
    }

    #[test]
    fn every_instruction_accounted_for() {
        let mut rng = Rng(0x0123_4567_89AB_CDEF);
        let mut b = B::default();
        let obj = b.t("Ljava/lang/Object;") as u16;
        let call = b.m("Lcom/example/R;", "next", "I", &[]) as u16;
        let obj_init = b.m("Ljava/lang/Object;", "<init>", "V", &[]) as u16;
        let s = b.s("text") as u16;
        let mut classes = Vec::new();
        for c in 0..40 {
            let desc = format!("Lcom/example/R{c};");
            let mut methods = Vec::new();
            for k in 0..50 {
                let m = b.m(&desc, &format!("m{k}"), "V", &["I"]);
                let body = if k % 4 == 3 {
                    shaped_body(&mut rng)
                } else {
                    random_body(&mut rng, obj, call, obj_init, s)
                };
                methods.push(method(m, 9, Some(code(4, 1, body))));
            }
            classes.push((desc, methods));
        }
        for (desc, methods) in classes {
            b.class(&desc, methods, vec![]);
        }
        let dex = b.dex();
        let mut structured = 0;
        for class in 0..40 {
            for k in 0..50 {
                let out = method_javalike(&dex, class, MethodPos::Direct(k));
                check(&out);
                assert_accounted(&dex, class, MethodPos::Direct(k), &out);
                if !out.text.contains("Not reconstructed") {
                    structured += 1;
                    // Braces balance: every opened block is closed.
                    let mut depth = 0i64;
                    for line in out.text.lines() {
                        let l = line.trim_start();
                        if l.starts_with("//") {
                            continue;
                        }
                        if l.starts_with('}') {
                            depth -= 1;
                        }
                        assert!(depth >= 0, "{}", out.text);
                        if l.ends_with('{') {
                            depth += 1;
                        }
                    }
                    assert_eq!(depth, 0, "{}", out.text);
                }
            }
        }
        // Random branches make mostly flow the three shapes don't cover
        // (do-while loops, gotos over dead code); this seed structures 327.
        assert!(structured >= 300, "only {structured} of 2,000 structured");
        // The golden fixtures' methods are checked in their own tests.
    }

    /// A structured plan as a tree, for `structure_matches_the_cfg`.
    enum Node {
        Block(usize),
        If {
            then: Vec<Node>,
            els: Option<Vec<Node>>,
        },
        While {
            header: usize,
            body: Vec<Node>,
        },
    }

    fn tree(evs: &[Ev]) -> Vec<Node> {
        fn nodes(evs: &[Ev], at: &mut usize) -> Vec<Node> {
            let mut out = Vec::new();
            while let Some(ev) = evs.get(*at) {
                *at += 1;
                match *ev {
                    Ev::Block(b) => out.push(Node::Block(b)),
                    Ev::If(_) => {
                        let then = nodes(evs, at);
                        let els =
                            matches!(evs.get(*at - 1), Some(Ev::Else(_))).then(|| nodes(evs, at));
                        out.push(Node::If { then, els });
                    }
                    Ev::While(_) => {
                        let Some(Node::Block(header)) = out.last() else {
                            panic!("a while without its header block");
                        };
                        let header = *header;
                        let body = nodes(evs, at);
                        out.push(Node::While { header, body });
                    }
                    Ev::Else(_) | Ev::Close(_) => return out,
                    Ev::Smali(_) => {}
                }
            }
            out
        }
        nodes(evs, &mut 0)
    }

    /// The blocks a run visits, each branch decided by `taken`, up to
    /// `limit` visits.
    fn run_cfg(cfg: &Cfg, taken: &mut impl FnMut() -> bool, limit: usize) -> Vec<usize> {
        let mut seen = Vec::new();
        let mut k = 0;
        while seen.len() < limit {
            seen.push(k);
            k = match cfg.blocks[k].term {
                Term::End | Term::Switch => break,
                Term::Fall => k + 1,
                Term::Goto(x) => x,
                Term::If(t) => {
                    if taken() {
                        t
                    } else {
                        k + 1
                    }
                }
            };
        }
        seen
    }

    /// The same for the tree; false when the run has ended.
    fn run_tree(
        nodes: &[Node],
        cfg: &Cfg,
        taken: &mut impl FnMut() -> bool,
        seen: &mut Vec<usize>,
        limit: usize,
    ) -> bool {
        for node in nodes {
            if seen.len() >= limit {
                return false;
            }
            match node {
                Node::Block(b) => {
                    seen.push(*b);
                    if matches!(cfg.blocks[*b].term, Term::End) {
                        return false;
                    }
                }
                Node::If { then, els } => {
                    let go = if taken() {
                        els.as_deref()
                    } else {
                        Some(&then[..])
                    };
                    if let Some(part) = go
                        && !run_tree(part, cfg, taken, seen, limit)
                    {
                        return false;
                    }
                }
                Node::While { header, body } => loop {
                    if taken() {
                        break;
                    }
                    if !run_tree(body, cfg, taken, seen, limit) || seen.len() >= limit {
                        return false;
                    }
                    seen.push(*header);
                },
            }
        }
        true
    }

    #[test]
    fn structure_matches_the_cfg() {
        let mut rng = Rng(0x05EE_D0FC_0DE5);
        let mut b = B::default();
        let obj = b.t("Ljava/lang/Object;") as u16;
        let call = b.m("Lcom/example/R;", "next", "I", &[]) as u16;
        let obj_init = b.m("Ljava/lang/Object;", "<init>", "V", &[]) as u16;
        let s = b.s("text") as u16;
        let mut methods = Vec::new();
        for k in 0..3_000 {
            let m = b.m("Lcom/example/R;", &format!("m{k}"), "V", &["I"]);
            let body = if k % 2 == 1 {
                shaped_body(&mut rng)
            } else {
                random_body(&mut rng, obj, call, obj_init, s)
            };
            methods.push(method(m, 9, Some(code(4, 1, body))));
        }
        b.class("Lcom/example/R;", methods, vec![]);
        let dex = b.dex();
        let data = dex.class_def(0).unwrap().data.unwrap();
        let mut compared = 0;
        let mut shapes = [0usize; 3];
        for em in &data.direct_methods {
            let code = dex.code_item(em.code_off).unwrap();
            let d = decode_method(&dex, &code, MAX_INSNS_PER_METHOD);
            let Ok(cfg) = blocks(&d, &code) else { continue };
            let Some(evs) = plan(&cfg) else { continue };
            let nodes = tree(&evs);
            for seed in 1..=8u64 {
                let mut a = Rng(seed * 0x9E37_79B9);
                let mut b = Rng(seed * 0x9E37_79B9);
                let expected = run_cfg(&cfg, &mut || a.below(2) == 0, 300);
                let mut got = Vec::new();
                run_tree(&nodes, &cfg, &mut || b.below(2) == 0, &mut got, 300);
                assert_eq!(got, expected, "{evs:?}");
            }
            compared += 1;
            // The shapes the compared plans hold.
            let mut depth = 0usize;
            for ev in &evs {
                match ev {
                    Ev::If(_) | Ev::While(_) => {
                        depth += 1;
                        if depth >= 2 {
                            shapes[2] += 1;
                        }
                    }
                    Ev::Close(_) => depth -= 1,
                    _ => {}
                }
                match ev {
                    Ev::While(_) => shapes[0] += 1,
                    Ev::Else(_) => shapes[1] += 1,
                    _ => {}
                }
            }
        }
        assert!(compared >= 400, "{compared}");
        // Loops, else parts and nesting are all compared.
        let [loops, elses, nested] = shapes;
        assert!(
            loops >= 20 && elses >= 20 && nested >= 20,
            "while {loops}, else {elses}, nested {nested}"
        );
    }

    #[test]
    fn dropping_an_else_part_is_caught_by_the_comparison() {
        // `if (c) { A } else { B }; C`, planned without its else part: the
        // comparison must tell the two apart.
        let mut b = B::default();
        let m = b.m("Lcom/example/M;", "sign", "I", &["I"]);
        let insns = vec![0x013d, 4, 0x1012, 0x0328, 0x0013, 0xffff, 0x000f];
        b.class(
            "Lcom/example/M;",
            vec![method(m, 9, Some(code(2, 1, insns)))],
            vec![],
        );
        let dex = b.dex();
        let em = encoded(&dex, 0, MethodPos::Direct(0));
        let code = dex.code_item(em.code_off).unwrap();
        let d = decode_method(&dex, &code, MAX_INSNS_PER_METHOD);
        let cfg = blocks(&d, &code).unwrap();
        let evs = plan(&cfg).unwrap();
        assert!(evs.iter().any(|e| matches!(e, Ev::Else(_))));
        let wrong: Vec<Ev> = evs
            .iter()
            .map(|e| match e {
                Ev::Else(g) => Ev::Close(*g),
                other => *other,
            })
            .collect();
        let differs = |evs: &[Ev]| {
            let nodes = tree(evs);
            (0..2).any(|first| {
                let mut a = Rng(7 + first);
                let mut b = Rng(7 + first);
                let expected = run_cfg(&cfg, &mut || a.below(2) == 0, 50);
                let mut got = Vec::new();
                run_tree(&nodes, &cfg, &mut || b.below(2) == 0, &mut got, 50);
                got != expected
            })
        };
        assert!(!differs(&evs));
        assert!(differs(&wrong));
    }

    #[test]
    fn random_dex_never_panics() {
        let mut printed = 0usize;
        for_each_random_dex(6_000, |input| {
            let Ok(all) = parse_dex(Arc::from(input)) else {
                return;
            };
            for dex in &all {
                for class in 0..dex.class_def_count().min(8) {
                    let out = class_javalike(dex, class, 0..MAX_METHODS_PER_REQUEST);
                    check(&out);
                    assert!(out.text.starts_with(JAVALIKE_HEADER));
                    printed += 1;
                    for i in 0..4 {
                        check(&method_javalike(dex, class, MethodPos::Direct(i)));
                        check(&method_javalike(dex, class, MethodPos::Virtual(i)));
                    }
                }
            }
        });
        assert!(printed > 500, "{printed}");
    }
}
