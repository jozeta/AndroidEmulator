//! The smali parser: the text, line by line, into a [`ClassAst`]. A state
//! machine with an explicit stack for nested values; no recursion on input
//! depth. Each bad line gives one error and is skipped, so one run reports
//! as many problems as it can (at most `MAX_ERRORS`).

use std::collections::{HashMap, HashSet};

use super::asm::{PlaceholderIds, encode_method};
use super::lexer::{
    self, Num, Piece, field_ref, find_top, method_ref, method_sig, proto, split_operands,
    split_words, string_literal, type_desc,
};
use super::{
    CallSiteAst, ClassAst, CodeItemAst, CodeLine, Errors, FieldAst, HandleMember, InsnAst,
    MAX_ASM_UNITS, MAX_CLASS_METHODS, MAX_LABELS, MAX_SMALI_LINE, MAX_SMALI_TEXT, MethodAst,
    MethodHandleAst, RefAst, RegCount, RegsAst, SmaliError, ValueAst, excerpt,
};
use crate::dex::{Format, IndexKind, MAX_ENCODED_VALUES, MAX_VALUE_DEPTH, OPCODES, is_unused};

/// Reads one class's smali. `expect_descriptor` is the class being edited:
/// a `.class` line naming another is refused ("Renaming the class isn't
/// supported"). Besides the syntax, every method is checked as
/// [`encode_method`] checks it (registers, branches, payloads, tries),
/// with `const-string` sized as the short form; the index-dependent checks
/// run again when the DEX writer encodes the method.
pub fn parse_class(text: &str, expect_descriptor: &str) -> Result<ClassAst, Vec<SmaliError>> {
    let mut errs = Errors::default();
    if text.len() > MAX_SMALI_TEXT {
        errs.push(1, None, "The text is larger than 4 MiB");
        return Err(errs.list);
    }
    let mut p = Parser::new(expect_descriptor);
    for (k, raw) in text.split('\n').enumerate() {
        if errs.full() {
            break;
        }
        let no = u32::try_from(k).map_or(u32::MAX, |k| k.saturating_add(1));
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.len() > MAX_SMALI_LINE {
            errs.push(no, None, "This line is longer than 64 KiB");
            continue;
        }
        p.line(no, raw, &mut errs);
    }
    let class = p.finish(&mut errs);
    if !errs.is_empty() {
        return Err(errs.list);
    }
    let Some(class) = class else {
        errs.push(1, None, "There is no .class line");
        return Err(errs.list);
    };
    for m in &class.methods {
        if errs.full() {
            break;
        }
        if m.regs.is_some()
            && let Err(e) = encode_method(m, &PlaceholderIds)
        {
            errs.extend(e);
        }
    }
    if errs.is_empty() {
        Ok(class)
    } else {
        Err(errs.list)
    }
}

const CLASS_FLAGS: &[(&str, u32)] = &[
    ("public", 0x1),
    ("private", 0x2),
    ("protected", 0x4),
    ("static", 0x8),
    ("final", 0x10),
    ("interface", 0x200),
    ("abstract", 0x400),
    ("synthetic", 0x1000),
    ("annotation", 0x2000),
    ("enum", 0x4000),
];

const FIELD_FLAGS: &[(&str, u32)] = &[
    ("public", 0x1),
    ("private", 0x2),
    ("protected", 0x4),
    ("static", 0x8),
    ("final", 0x10),
    ("volatile", 0x40),
    ("transient", 0x80),
    ("synthetic", 0x1000),
    ("enum", 0x4000),
];

const METHOD_FLAGS: &[(&str, u32)] = &[
    ("public", 0x1),
    ("private", 0x2),
    ("protected", 0x4),
    ("static", 0x8),
    ("final", 0x10),
    ("synchronized", 0x20),
    ("bridge", 0x40),
    ("varargs", 0x80),
    ("native", 0x100),
    ("abstract", 0x400),
    ("strictfp", 0x800),
    ("synthetic", 0x1000),
    ("constructor", 0x1_0000),
    ("declared-synchronized", 0x2_0000),
];

/// The method handle kinds, in the DEX format's order.
pub(super) const HANDLE_KINDS: [&str; 9] = [
    "static-put",
    "static-get",
    "instance-put",
    "instance-get",
    "invoke-static",
    "invoke-instance",
    "invoke-constructor",
    "invoke-direct",
    "invoke-interface",
];

/// The 1-based column of byte `at` of `line`.
fn col(line: &str, at: usize) -> u32 {
    let n = line.get(..at).map_or(at, |s| s.chars().count());
    u32::try_from(n).unwrap_or(u32::MAX).saturating_add(1)
}

/// A payload block being read.
enum Block {
    Packed {
        line: u32,
        col: u32,
        first_key: i32,
        targets: Vec<String>,
    },
    Sparse {
        line: u32,
        col: u32,
        entries: Vec<(i32, String)>,
    },
    Array {
        line: u32,
        col: u32,
        width: u16,
        data: Vec<u8>,
    },
}

impl Block {
    fn end_name(&self) -> &'static str {
        match self {
            Block::Packed { .. } => ".end packed-switch",
            Block::Sparse { .. } => ".end sparse-switch",
            Block::Array { .. } => ".end array-data",
        }
    }
}

/// A method being read.
struct MethodState {
    ast: MethodAst,
    block: Option<Block>,
    labels: usize,
    labels_full: bool,
    /// Lines to skip until this directive (an annotation block).
    skip: Option<&'static str>,
}

/// A field whose value spans lines.
struct FieldValue {
    field: FieldAst,
    buf: String,
    /// `(byte in buf, line, byte in its line)` of each added line.
    map: Vec<(usize, u32, usize, String)>,
    depth: i64,
}

enum Mode {
    Class,
    Method(Box<MethodState>),
    Field(Box<FieldValue>),
}

struct Parser<'a> {
    expect: &'a str,
    head: Option<(String, u32)>,
    superclass: Option<String>,
    source: Option<String>,
    interfaces: Vec<String>,
    fields: Vec<FieldAst>,
    methods: Vec<MethodAst>,
    field_keys: HashSet<String>,
    method_keys: HashSet<String>,
    methods_full: bool,
    /// Body items of the methods read so far, and whether the cap was met.
    items: usize,
    items_full: bool,
    mode: Mode,
    skip: Option<&'static str>,
    ops: HashMap<&'static str, u8>,
}

impl<'a> Parser<'a> {
    fn new(expect: &'a str) -> Parser<'a> {
        let mut ops = HashMap::new();
        for (k, info) in OPCODES.iter().enumerate() {
            let Ok(op) = u8::try_from(k) else { continue };
            if !is_unused(op) {
                ops.insert(info.name, op);
            }
        }
        Parser {
            expect,
            head: None,
            superclass: None,
            source: None,
            interfaces: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            field_keys: HashSet::new(),
            method_keys: HashSet::new(),
            methods_full: false,
            items: 0,
            items_full: false,
            mode: Mode::Class,
            skip: None,
            ops,
        }
    }

    fn line(&mut self, no: u32, raw: &str, errs: &mut Errors) {
        let text = lexer::strip_comment(raw);
        match std::mem::replace(&mut self.mode, Mode::Class) {
            Mode::Class => self.class_line(no, raw, text, errs),
            Mode::Method(mut m) => {
                let done = self.method_line(&mut m, no, raw, text, errs);
                if !done {
                    self.mode = Mode::Method(m);
                }
            }
            Mode::Field(mut f) => {
                if self.field_more(&mut f, no, raw, text, errs) {
                    self.mode = Mode::Field(f);
                }
            }
        }
    }

    fn finish(mut self, errs: &mut Errors) -> Option<ClassAst> {
        match std::mem::replace(&mut self.mode, Mode::Class) {
            Mode::Class => {}
            Mode::Method(m) => errs.push(m.ast.line, None, "This method has no .end method"),
            Mode::Field(f) => errs.push(f.field.line, None, "This field's value has no closing }"),
        }
        let (descriptor, access) = self.head?;
        Some(ClassAst {
            descriptor,
            access,
            superclass: self.superclass,
            source: self.source,
            interfaces: self.interfaces,
            fields: self.fields,
            methods: self.methods,
        })
    }

    // ---- Class level ----

    fn class_line(&mut self, no: u32, raw: &str, text: &str, errs: &mut Errors) {
        let trimmed = text.trim_start();
        if trimmed.is_empty() {
            return;
        }
        let at = text.len() - trimmed.len();
        let c = col(raw, at);
        let (word, rest) = split_first(trimmed);
        let rest_at = at + (trimmed.len() - rest.len());
        if let Some(end) = self.skip {
            if trimmed == end {
                self.skip = None;
            }
            return;
        }
        if word != ".class" && self.head.is_none() {
            errs.push(no, Some(c), "The text must start with a .class line");
            return;
        }
        match word {
            ".class" => {
                if self.head.is_some() {
                    errs.push(no, Some(c), "There is a second .class line");
                    return;
                }
                let words = split_words(rest, rest_at);
                let Some(((d_at, desc), flags)) = words.split_last() else {
                    errs.push(no, Some(c), ".class needs the class's type");
                    return;
                };
                let Some(access) = read_flags(flags, CLASS_FLAGS, no, raw, errs) else {
                    return;
                };
                match type_desc(desc, false) {
                    Ok(d) if d.starts_with('L') => {
                        if d != self.expect {
                            errs.push(
                                no,
                                Some(col(raw, *d_at)),
                                "Renaming the class isn't supported",
                            );
                        }
                        self.head = Some((d, access));
                    }
                    Ok(_) => errs.push(no, Some(col(raw, *d_at)), "A class's type starts with L"),
                    Err(e) => errs.push(no, Some(col(raw, *d_at)), e),
                }
            }
            ".super" => {
                if self.superclass.is_some() {
                    errs.push(no, Some(c), "There is a second .super line");
                    return;
                }
                match type_desc(rest.trim(), false) {
                    Ok(d) => self.superclass = Some(d),
                    Err(e) => errs.push(no, Some(col(raw, rest_at)), e),
                }
            }
            ".source" => match string_literal(rest.trim()) {
                Ok(s) => self.source = Some(s),
                Err(e) => errs.push(no, Some(col(raw, rest_at)), e),
            },
            ".implements" => match type_desc(rest.trim(), false) {
                Ok(d) => {
                    if self.interfaces.contains(&d) {
                        errs.push(no, Some(c), "This interface is listed twice");
                    } else if self.interfaces.len() >= 65_535 {
                        errs.push(no, Some(c), "Too many interfaces");
                    } else {
                        self.interfaces.push(d);
                    }
                }
                Err(e) => errs.push(no, Some(col(raw, rest_at)), e),
            },
            ".field" => self.field_line(no, raw, rest, rest_at, errs),
            ".end" if rest.trim() == "field" => {}
            ".method" => self.method_start(no, raw, rest, rest_at, errs),
            ".annotation" => {
                errs.push(
                    no,
                    Some(c),
                    "Annotations can't be edited here; remove this block (the class keeps its own)",
                );
                self.skip = Some(".end annotation");
            }
            ".end" if rest.trim() == "method" => {
                errs.push(no, Some(c), ".end method without a .method");
            }
            _ if word.starts_with('.') => {
                errs.push(no, Some(c), format!("Unknown directive {}", excerpt(word)));
            }
            _ => errs.push(
                no,
                Some(c),
                format!("Unexpected text: {}", excerpt(trimmed)),
            ),
        }
    }

    fn field_line(&mut self, no: u32, raw: &str, rest: &str, rest_at: usize, errs: &mut Errors) {
        let (head, value) = match find_top(rest, " = ") {
            Some(eq) => (
                rest.get(..eq).unwrap_or_default(),
                Some((rest_at + eq + 3, rest.get(eq + 3..).unwrap_or_default())),
            ),
            None => (rest, None),
        };
        let words = split_words(head, rest_at);
        let Some(((sig_at, sig), flags)) = words.split_last() else {
            errs.push(no, Some(col(raw, rest_at)), ".field needs a name and type");
            return;
        };
        let Some(access) = read_flags(flags, FIELD_FLAGS, no, raw, errs) else {
            return;
        };
        let (name, ty) = match lexer::field_sig(sig) {
            Ok(v) => v,
            Err(e) => {
                errs.push(no, Some(col(raw, *sig_at)), e);
                return;
            }
        };
        let field = FieldAst {
            access,
            name,
            ty,
            value: None,
            line: no,
        };
        let Some((v_at, v)) = value else {
            self.add_field(field, no, raw, *sig_at, errs);
            return;
        };
        if access & super::ACC_STATIC == 0 {
            errs.push(
                no,
                Some(col(raw, v_at)),
                "Only static fields can have an initial value",
            );
            return;
        }
        let depth = lexer_brace_balance(v);
        let mut fv = FieldValue {
            field,
            buf: v.to_string(),
            map: vec![(0, no, v_at, raw.to_string())],
            depth,
        };
        if depth > 0 {
            self.mode = Mode::Field(Box::new(fv));
            return;
        }
        self.field_done(&mut fv, errs);
    }

    fn field_more(
        &mut self,
        f: &mut FieldValue,
        no: u32,
        raw: &str,
        text: &str,
        errs: &mut Errors,
    ) -> bool {
        if f.buf.len().saturating_add(text.len()) > MAX_SMALI_TEXT {
            errs.push(f.field.line, None, "This field's value is too large");
            return false;
        }
        f.buf.push('\n');
        f.map.push((f.buf.len(), no, 0, raw.to_string()));
        f.buf.push_str(text);
        f.depth = f.depth.saturating_add(lexer_brace_balance(text));
        if f.depth > 0 {
            return true;
        }
        self.field_done(f, errs);
        false
    }

    fn field_done(&mut self, f: &mut FieldValue, errs: &mut Errors) {
        match parse_value(&f.buf) {
            Ok(v) => {
                let mut field = f.field.clone();
                field.value = Some(v);
                let line = field.line;
                let raw = f.map.first().map(|m| m.3.clone()).unwrap_or_default();
                self.add_field(field, line, &raw, 0, errs);
            }
            Err((at, msg)) => {
                // The line the error is on.
                let k = f.map.partition_point(|m| m.0 <= at).saturating_sub(1);
                match f.map.get(k) {
                    Some((start, line, base, raw)) => {
                        let in_line = base.saturating_add(at.saturating_sub(*start));
                        errs.push(*line, Some(col(raw, in_line)), msg);
                    }
                    None => errs.push(f.field.line, None, msg),
                }
            }
        }
    }

    fn add_field(&mut self, field: FieldAst, no: u32, raw: &str, at: usize, errs: &mut Errors) {
        if !self.field_keys.insert(field.key()) {
            errs.push(no, Some(col(raw, at)), "This field is defined twice");
            return;
        }
        if self.fields.len() >= 65_535 {
            errs.push(no, None, "Too many fields");
            return;
        }
        self.fields.push(field);
    }

    fn method_start(&mut self, no: u32, raw: &str, rest: &str, rest_at: usize, errs: &mut Errors) {
        let words = split_words(rest, rest_at);
        let Some(((sig_at, sig), flags)) = words.split_last() else {
            errs.push(
                no,
                Some(col(raw, rest_at)),
                ".method needs a name and prototype",
            );
            return;
        };
        let access = read_flags(flags, METHOD_FLAGS, no, raw, errs).unwrap_or(0);
        let (name, proto) = match method_sig(sig) {
            Ok(v) => v,
            Err(e) => {
                errs.push(no, Some(col(raw, *sig_at)), e);
                (String::new(), super::ProtoKey::default())
            }
        };
        let ast = MethodAst {
            access,
            name,
            proto,
            regs: None,
            items: Vec::new(),
            line: no,
        };
        // Read the body even after a bad head, so its errors are found.
        self.mode = Mode::Method(Box::new(MethodState {
            ast,
            block: None,
            labels: 0,
            labels_full: false,
            skip: None,
        }));
    }

    // ---- Method level ----

    /// One line of a method body; true when the method ended.
    fn method_line(
        &mut self,
        m: &mut MethodState,
        no: u32,
        raw: &str,
        text: &str,
        errs: &mut Errors,
    ) -> bool {
        let trimmed = text.trim_start();
        if trimmed.is_empty() {
            return false;
        }
        let at = text.len() - trimmed.len();
        let c = col(raw, at);
        let (word, rest) = split_first(trimmed);
        let rest_at = at + (trimmed.len() - rest.len());
        if let Some(end) = m.skip {
            if trimmed == end {
                m.skip = None;
            }
            return false;
        }
        if self.items.saturating_add(m.ast.items.len()) >= super::MAX_CLASS_ITEMS
            && !(word == ".end" && rest.trim() == "method")
        {
            if !self.items_full {
                errs.push(
                    no,
                    Some(c),
                    "This class has more than 524,288 lines of code",
                );
                self.items_full = true;
            }
            return false;
        }
        if let Some(block) = m.block.as_mut() {
            if word == ".end" {
                let end = block.end_name();
                if trimmed != end {
                    errs.push(no, Some(c), format!("Expected {end}"));
                    return false;
                }
                if let Some(block) = m.block.take() {
                    push_block(m, block);
                }
                return false;
            }
            block_line(block, no, raw, trimmed, at, errs);
            return false;
        }
        let push = |m: &mut MethodState, item: CodeItemAst| {
            m.ast.items.push(CodeLine {
                line: no,
                col: c,
                item,
            });
        };
        if word.starts_with(':') {
            for (w_at, w) in split_words(trimmed, at) {
                match lexer::label(w) {
                    Ok(l) => {
                        if m.labels >= MAX_LABELS {
                            if !m.labels_full {
                                errs.push(
                                    no,
                                    Some(col(raw, w_at)),
                                    "This method has more than 65,536 labels",
                                );
                                m.labels_full = true;
                            }
                            continue;
                        }
                        m.labels += 1;
                        m.ast.items.push(CodeLine {
                            line: no,
                            col: col(raw, w_at),
                            item: CodeItemAst::Label(l),
                        });
                    }
                    Err(e) => errs.push(no, Some(col(raw, w_at)), e),
                }
            }
            return false;
        }
        match word {
            ".end" => {
                if rest.trim() == "method" {
                    self.method_end(m, errs);
                    return true;
                }
                if rest.trim() == "param" {
                    return false;
                }
                errs.push(no, Some(c), format!("Unexpected {}", excerpt(trimmed)));
            }
            ".registers" | ".locals" => {
                if m.ast.regs.is_some() {
                    errs.push(no, Some(c), "The registers are already given");
                    return false;
                }
                match small_number(rest.trim()) {
                    Some(n) if n <= super::MAX_ASM_REGISTERS => {
                        m.ast.regs = Some(if word == ".locals" {
                            RegCount::Locals(n)
                        } else {
                            RegCount::Registers(n)
                        });
                    }
                    _ => errs.push(
                        no,
                        Some(col(raw, rest_at)),
                        format!("{word} needs a number from 0 to 65535"),
                    ),
                }
            }
            ".line" => match small_number(rest.trim()) {
                Some(n) => push(m, CodeItemAst::Line(n)),
                None => errs.push(no, Some(col(raw, rest_at)), ".line needs a line number"),
            },
            ".param" => match split_operands(rest, rest_at) {
                Ok(ops) => match ops.as_slice() {
                    [(r_at, r)] | [(r_at, r), _] => {
                        let reg = match lexer::reg(r) {
                            Ok(reg) => reg,
                            Err(e) => {
                                errs.push(no, Some(col(raw, *r_at)), e);
                                return false;
                            }
                        };
                        let name = match ops.get(1) {
                            Some((n_at, n)) => match string_literal(n) {
                                Ok(s) => Some(s),
                                Err(e) => {
                                    errs.push(no, Some(col(raw, *n_at)), e);
                                    return false;
                                }
                            },
                            None => None,
                        };
                        push(m, CodeItemAst::Param { reg, name });
                    }
                    _ => errs.push(no, Some(c), ".param takes a register and a name"),
                },
                Err((e_at, e)) => errs.push(no, Some(col(raw, e_at)), e),
            },
            ".catch" | ".catchall" => match catch_line(word == ".catchall", rest) {
                Ok(item) => push(m, item),
                Err(e) => errs.push(no, Some(col(raw, rest_at)), e),
            },
            ".packed-switch" => match lexer::number(rest.trim()) {
                Ok(Num::Int(v, _)) if i32::try_from(v).is_ok() || u32::try_from(v).is_ok() => {
                    m.block = Some(Block::Packed {
                        line: no,
                        col: c,
                        first_key: wrap_i32(v),
                        targets: Vec::new(),
                    });
                }
                _ => errs.push(
                    no,
                    Some(col(raw, rest_at)),
                    ".packed-switch needs its first key, an int",
                ),
            },
            ".sparse-switch" => {
                if !rest.trim().is_empty() {
                    errs.push(
                        no,
                        Some(col(raw, rest_at)),
                        "Unexpected text after .sparse-switch",
                    );
                }
                m.block = Some(Block::Sparse {
                    line: no,
                    col: c,
                    entries: Vec::new(),
                });
            }
            ".array-data" => match small_number(rest.trim()) {
                Some(w @ (1 | 2 | 4 | 8)) => {
                    m.block = Some(Block::Array {
                        line: no,
                        col: c,
                        width: w as u16,
                        data: Vec::new(),
                    });
                }
                _ => errs.push(
                    no,
                    Some(col(raw, rest_at)),
                    ".array-data needs a width of 1, 2, 4 or 8",
                ),
            },
            ".annotation" => {
                errs.push(
                    no,
                    Some(c),
                    "Annotations can't be edited here; remove this block (the method keeps its own)",
                );
                m.skip = Some(".end annotation");
            }
            ".local" | ".restart" | ".prologue" | ".epilogue" => {
                errs.push(
                    no,
                    Some(c),
                    "Local variable and prologue entries aren't supported",
                );
            }
            ".method" => {
                errs.push(
                    no,
                    Some(c),
                    "A .method inside a method (is .end method missing?)",
                );
            }
            _ if word.starts_with('.') => {
                errs.push(no, Some(c), format!("Unknown directive {}", excerpt(word)));
            }
            _ => match self.insn(word, at, rest, rest_at) {
                Ok(insn) => push(m, CodeItemAst::Insn(insn)),
                Err((e_at, e)) => errs.push(no, Some(col(raw, e_at)), e),
            },
        }
        false
    }

    fn method_end(&mut self, m: &mut MethodState, errs: &mut Errors) {
        self.items = self.items.saturating_add(m.ast.items.len());
        if self.methods.len() >= MAX_CLASS_METHODS {
            if !self.methods_full {
                errs.push(m.ast.line, None, "This class has more than 10,000 methods");
                self.methods_full = true;
            }
            return;
        }
        let has_code = m
            .ast
            .items
            .iter()
            .any(|i| !matches!(i.item, CodeItemAst::Param { .. }));
        if m.ast.regs.is_none() && has_code {
            errs.push(
                m.ast.line,
                None,
                "This method has code but no .registers or .locals line",
            );
            return;
        }
        if !self.method_keys.insert(m.ast.key()) {
            errs.push(m.ast.line, None, "This method is defined twice");
            return;
        }
        let ast = std::mem::replace(
            &mut m.ast,
            MethodAst {
                access: 0,
                name: String::new(),
                proto: super::ProtoKey::default(),
                regs: None,
                items: Vec::new(),
                line: 0,
            },
        );
        self.methods.push(ast);
    }

    /// One instruction line: the opcode named `word`, its operands in
    /// `rest` (at byte `rest_at` of the line).
    fn insn(
        &self,
        word: &str,
        start: usize,
        rest: &str,
        rest_at: usize,
    ) -> Result<InsnAst, (usize, String)> {
        if is_odex_name(word) {
            return Err((
                start,
                format!(
                    "{} is an odex-only instruction, which isn't supported",
                    excerpt(word)
                ),
            ));
        }
        let Some(&op) = self.ops.get(word) else {
            return Err((start, format!("Unknown instruction {}", excerpt(word))));
        };
        let info = super::super::dex::op_info(op);
        let ops = split_operands(rest, rest_at)?;
        use Format::*;
        let shape: &[Operand] = match info.format {
            F10x => &[],
            F12x | F22x | F32x => &[Operand::Reg, Operand::Reg],
            F11n | F21s | F21h | F31i | F51l => &[Operand::Reg, Operand::Lit],
            F11x => &[Operand::Reg],
            F10t | F20t | F30t => &[Operand::Label],
            F21t | F31t => &[Operand::Reg, Operand::Label],
            F22t => &[Operand::Reg, Operand::Reg, Operand::Label],
            F21c | F31c => &[Operand::Reg, Operand::Ref],
            F22b | F22s => &[Operand::Reg, Operand::Reg, Operand::Lit],
            F22c => &[Operand::Reg, Operand::Reg, Operand::Ref],
            F23x => &[Operand::Reg, Operand::Reg, Operand::Reg],
            F35c | F3rc => &[Operand::Group, Operand::Ref],
            F45cc | F4rcc => &[Operand::Group, Operand::Ref, Operand::Proto],
            F20bc | F22cs | F35ms | F35mi | F3rms | F3rmi => {
                return Err((start, "Odex-only formats aren't supported".to_string()));
            }
        };
        if ops.len() != shape.len() {
            return Err((
                start,
                format!(
                    "{} takes {} operand{} (found {})",
                    info.name,
                    shape.len(),
                    if shape.len() == 1 { "" } else { "s" },
                    ops.len()
                ),
            ));
        }
        let mut insn = InsnAst {
            op,
            regs: RegsAst::List(Vec::new()),
            literal: None,
            target: None,
            reference: None,
            proto: None,
        };
        let mut list = Vec::new();
        let wide = matches!(op, 0x16..=0x19);
        for (&(at, text), kind) in ops.iter().zip(shape) {
            let fail = |e: String| (at, e);
            match kind {
                Operand::Reg => list.push(lexer::reg(text).map_err(fail)?),
                Operand::Lit => insn.literal = Some(literal(text, wide).map_err(fail)?),
                Operand::Label => insn.target = Some(lexer::label(text).map_err(fail)?),
                Operand::Group => insn.regs = group(text).map_err(fail)?,
                Operand::Ref => {
                    let kind = if info.format == F45cc || info.format == F4rcc {
                        IndexKind::Method
                    } else {
                        info.index
                    };
                    insn.reference = Some(Box::new(reference(kind, text).map_err(fail)?));
                }
                Operand::Proto => insn.proto = Some(Box::new(proto(text).map_err(fail)?)),
            }
        }
        if !matches!(info.format, F35c | F3rc | F45cc | F4rcc) {
            insn.regs = RegsAst::List(list);
        }
        Ok(insn)
    }
}

#[derive(Clone, Copy)]
enum Operand {
    Reg,
    Lit,
    Label,
    Group,
    Ref,
    Proto,
}

/// The names smali gives odex-only instructions.
fn is_odex_name(word: &str) -> bool {
    word.contains("-quick")
        || word.starts_with("execute-inline")
        || word.starts_with("invoke-object-init")
        || word == "throw-verification-error"
        || word.starts_with("return-void-")
        || word.ends_with("-volatile")
}

/// The first word of `s` and the rest (from the whitespace after it).
fn split_first(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(i) => (
            s.get(..i).unwrap_or_default(),
            s.get(i..).unwrap_or_default(),
        ),
        None => (s, ""),
    }
}

/// A decimal number from 0 to `u32::MAX`, nothing else.
fn small_number(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn wrap_i32(v: i128) -> i32 {
    (v as i64) as i32
}

fn read_flags(
    words: &[Piece<'_>],
    table: &[(&str, u32)],
    no: u32,
    raw: &str,
    errs: &mut Errors,
) -> Option<u32> {
    let mut access = 0u32;
    let mut ok = true;
    for (at, w) in words {
        match table.iter().find(|(name, _)| name == w) {
            Some((_, bit)) => access |= bit,
            None => {
                errs.push(
                    no,
                    Some(col(raw, *at)),
                    format!("Unknown flag {}", excerpt(w)),
                );
                ok = false;
            }
        }
    }
    ok.then_some(access)
}

/// `{` minus `}` in `s`, outside quotes and backticks.
fn lexer_brace_balance(s: &str) -> i64 {
    // Split at the top level: a balanced text gives one piece or more; an
    // open brace makes `split_operands` fail with "A } is missing". Count
    // by hand, quote-aware, instead.
    let mut depth = 0i64;
    let mut q: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for c in s.chars() {
        match q {
            None => match c {
                '"' | '\''
                    if prev.is_none_or(|p| {
                        p.is_whitespace() || matches!(p, ',' | '{' | '(' | '=')
                    }) =>
                {
                    q = Some(c);
                }
                '`' => q = Some('`'),
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            },
            Some('`') => {
                if c == '`' {
                    q = None;
                }
            }
            Some(open) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == open {
                    q = None;
                }
            }
        }
        prev = Some(c);
    }
    depth
}

/// An instruction's literal: an integer, a char, or a float (`f`) where 32
/// bits are written, a double where 64 are (`wide`).
fn literal(s: &str, wide: bool) -> Result<i64, String> {
    if s.starts_with('\'') {
        return lexer::char_literal(s).map(i64::from);
    }
    match lexer::number(s)? {
        Num::Int(v, _) => i64::try_from(v)
            .or_else(|_| u64::try_from(v).map(|u| u as i64))
            .map_err(|_| format!("{} is too large", excerpt(s))),
        Num::Float(f) if !wide => Ok(i64::from(f.to_bits() as i32)),
        Num::Float(_) => Err("Use a double (no f) for a wide constant".to_string()),
        Num::Double(d) if wide => Ok(d.to_bits() as i64),
        Num::Double(_) => Err("Use a float (ending in f) here, or an int".to_string()),
    }
}

/// `{v0, v1}` or `{v0 .. v3}` or `{}`.
fn group(s: &str) -> Result<RegsAst, String> {
    let inner = s
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .ok_or_else(|| format!("{} isn't a register list (write {{v0, v1}})", excerpt(s)))?
        .trim();
    if inner.is_empty() {
        return Ok(RegsAst::List(Vec::new()));
    }
    if let Some((a, b)) = inner.split_once("..") {
        return Ok(RegsAst::Range(lexer::reg(a.trim())?, lexer::reg(b.trim())?));
    }
    let mut regs = Vec::new();
    for part in inner.split(',') {
        if regs.len() >= 5 {
            return Err("At most five registers fit a {…} list; use the /range form".to_string());
        }
        regs.push(lexer::reg(part.trim())?);
    }
    Ok(RegsAst::List(regs))
}

/// An instruction's reference of `kind`.
fn reference(kind: IndexKind, s: &str) -> Result<RefAst, String> {
    if s.contains("vtable@") || s.contains("inline@") || s.starts_with("field@") {
        return Err("Odex-only references aren't supported".to_string());
    }
    Ok(match kind {
        IndexKind::String => RefAst::String(string_literal(s)?),
        IndexKind::Type => RefAst::Type(type_desc(s, false)?),
        IndexKind::Field => RefAst::Field(field_ref(s)?),
        IndexKind::Method | IndexKind::MethodAndProto => RefAst::Method(method_ref(s)?),
        IndexKind::Proto => RefAst::Proto(proto(s)?),
        IndexKind::CallSite => RefAst::CallSite(Box::new(call_site(s)?)),
        IndexKind::MethodHandle => RefAst::MethodHandle(
            method_handle(s)?
                .ok_or_else(|| format!("{} isn't a method handle (kind@member)", excerpt(s)))?,
        ),
        IndexKind::None => return Err("This instruction takes no reference".to_string()),
    })
}

/// `kind@member`; `None` when `s` doesn't start with a handle kind.
fn method_handle(s: &str) -> Result<Option<MethodHandleAst>, String> {
    let Some((kind, member)) = s.split_once('@') else {
        return Ok(None);
    };
    let Some(k) = HANDLE_KINDS.iter().position(|n| *n == kind) else {
        return Ok(None);
    };
    let member = if k <= 3 {
        HandleMember::Field(field_ref(member)?)
    } else {
        HandleMember::Method(method_ref(member)?)
    };
    Ok(Some(MethodHandleAst {
        kind: k as u16,
        member,
    }))
}

/// `call_site_N("name", (proto)ret, extra…)@Lcls;->linker(…)ret`.
fn call_site(s: &str) -> Result<CallSiteAst, String> {
    let bad = || format!("{} isn't a call site", excerpt(s));
    let open = s.find('(').ok_or_else(bad)?;
    let label = s.get(..open).unwrap_or_default();
    let digits = label.strip_prefix("call_site_").ok_or_else(bad)?;
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let close = find_top(s, ")@").ok_or_else(bad)?;
    if close < open {
        return Err(bad());
    }
    let args = s.get(open + 1..close).unwrap_or_default();
    let linker = method_ref(s.get(close + 2..).unwrap_or_default())?;
    let parts = split_operands(args, 0).map_err(|(_, e)| e)?;
    let (name, proto_text, extras) = match parts.as_slice() {
        [(_, n), (_, p), extras @ ..] => (n, p, extras),
        _ => return Err("A call site needs a name and a prototype".to_string()),
    };
    let mut values = Vec::new();
    for (_, e) in extras {
        values.push(parse_value(e).map_err(|(_, m)| m)?);
    }
    Ok(CallSiteAst {
        label: label.to_string(),
        name: string_literal(name)?,
        proto: proto(proto_text)?,
        extras: values,
        linker,
    })
}

/// A `.catch`/`.catchall` line's operands.
fn catch_line(all: bool, rest: &str) -> Result<CodeItemAst, String> {
    let open = rest.find('{').ok_or("A .catch needs {:start .. :end}")?;
    let close = rest.find('}').ok_or("A .catch needs {:start .. :end}")?;
    if close < open {
        return Err("A .catch needs {:start .. :end}".to_string());
    }
    let ty_text = rest.get(..open).unwrap_or_default().trim();
    let range = rest.get(open + 1..close).unwrap_or_default();
    let handler = rest.get(close + 1..).unwrap_or_default().trim();
    let ty = if all {
        if !ty_text.is_empty() {
            return Err(".catchall takes no type".to_string());
        }
        None
    } else {
        Some(type_desc(ty_text, false)?)
    };
    let (a, b) = range
        .split_once("..")
        .ok_or("A .catch range is written {:start .. :end}")?;
    Ok(CodeItemAst::Catch {
        ty,
        start: lexer::label(a.trim())?,
        end: lexer::label(b.trim())?,
        handler: lexer::label(handler)?,
    })
}

/// One line inside a payload block.
fn block_line(block: &mut Block, no: u32, raw: &str, text: &str, at: usize, errs: &mut Errors) {
    match block {
        Block::Packed { targets, .. } => match lexer::label(text) {
            Ok(l) if targets.len() < 65_535 => targets.push(l),
            Ok(_) => errs.push(
                no,
                Some(col(raw, at)),
                "A switch has at most 65,535 targets",
            ),
            Err(e) => errs.push(no, Some(col(raw, at)), e),
        },
        Block::Sparse { entries, .. } => {
            let Some((k, l)) = text.split_once("->") else {
                errs.push(
                    no,
                    Some(col(raw, at)),
                    "A sparse-switch line is written key -> :label",
                );
                return;
            };
            let key = match lexer::number(k.trim()) {
                Ok(Num::Int(v, _)) if i32::try_from(v).is_ok() || u32::try_from(v).is_ok() => {
                    wrap_i32(v)
                }
                _ => {
                    errs.push(no, Some(col(raw, at)), "A sparse-switch key is an int");
                    return;
                }
            };
            match lexer::label(l.trim()) {
                Ok(l) if entries.len() < 65_535 => entries.push((key, l)),
                Ok(_) => errs.push(
                    no,
                    Some(col(raw, at)),
                    "A switch has at most 65,535 targets",
                ),
                Err(e) => errs.push(no, Some(col(raw, at)), e),
            }
        }
        Block::Array { width, data, .. } => {
            for (w_at, w) in split_words(text, at) {
                if data.len() >= MAX_ASM_UNITS.saturating_mul(2) {
                    errs.push(no, Some(col(raw, w_at)), "This array is too large");
                    return;
                }
                match element(w, *width) {
                    Ok(bytes) => {
                        data.extend_from_slice(bytes.get(..usize::from(*width)).unwrap_or_default())
                    }
                    Err(e) => errs.push(no, Some(col(raw, w_at)), e),
                }
            }
        }
    }
}

/// An array element of `width` bytes, little-endian, in an 8-byte buffer.
fn element(s: &str, width: u16) -> Result<[u8; 8], String> {
    let range = |v: i128| -> Result<[u8; 8], String> {
        let (lo, hi) = match width {
            1 => (-128i128, 255i128),
            2 => (-32_768, 65_535),
            4 => (i128::from(i32::MIN), i128::from(u32::MAX)),
            _ => (i128::from(i64::MIN), i128::from(u64::MAX)),
        };
        if v < lo || v > hi {
            return Err(format!(
                "{} doesn't fit {width} byte{}",
                excerpt(s),
                if width == 1 { "" } else { "s" }
            ));
        }
        Ok((v as i64).to_le_bytes())
    };
    if s.starts_with('\'') {
        return range(i128::from(lexer::char_literal(s)?));
    }
    match lexer::number(s)? {
        Num::Int(v, _) => range(v),
        Num::Float(f) if width == 4 => Ok(u64::from(f.to_bits()).to_le_bytes()),
        Num::Double(d) if width == 8 => Ok(d.to_bits().to_le_bytes()),
        _ => Err(format!("{} doesn't fit this array's width", excerpt(s))),
    }
}

fn push_block(m: &mut MethodState, block: Block) {
    let (line, col, item) = match block {
        Block::Packed {
            line,
            col,
            first_key,
            targets,
        } => (line, col, CodeItemAst::PackedSwitch { first_key, targets }),
        Block::Sparse { line, col, entries } => (line, col, CodeItemAst::SparseSwitch { entries }),
        Block::Array {
            line,
            col,
            width,
            data,
        } => (line, col, CodeItemAst::ArrayData { width, data }),
    };
    m.ast.items.push(CodeLine { line, col, item });
}

// ---- Values ----

/// A value (an array over any number of lines), with an explicit stack.
/// Errors carry the byte of `text` they are at.
pub(super) fn parse_value(text: &str) -> Result<ValueAst, (usize, String)> {
    let mut stack: Vec<Vec<ValueAst>> = Vec::new();
    let mut result: Option<ValueAst> = None;
    let mut expect_value = true;
    let mut count = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    loop {
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        let Some(&b) = bytes.get(i) else { break };
        if result.is_some() {
            return Err((i, "Unexpected text after the value".to_string()));
        }
        count += 1;
        if count > MAX_ENCODED_VALUES.saturating_mul(2) {
            return Err((i, "This value has too many elements".to_string()));
        }
        let mut done: Option<ValueAst> = None;
        match b {
            b'{' if expect_value => {
                if stack.len() >= MAX_VALUE_DEPTH {
                    return Err((i, "Arrays are nested too deeply".to_string()));
                }
                stack.push(Vec::new());
                i += 1;
            }
            b'}' => {
                let Some(top) = stack.pop() else {
                    return Err((i, "Unexpected }".to_string()));
                };
                if expect_value && !top.is_empty() {
                    return Err((i, "A value is missing before }".to_string()));
                }
                done = Some(ValueAst::Array(top));
                i += 1;
            }
            b',' if !expect_value && !stack.is_empty() => {
                expect_value = true;
                i += 1;
            }
            _ if expect_value => {
                let end = scalar_end(text, i);
                let piece = text.get(i..end).unwrap_or_default().trim();
                done = Some(scalar(piece).map_err(|e| (i, e))?);
                i = end;
            }
            _ => return Err((i, "A , is missing".to_string())),
        }
        if let Some(v) = done {
            expect_value = false;
            match stack.last_mut() {
                Some(top) => top.push(v),
                None => result = Some(v),
            }
        }
    }
    if !stack.is_empty() {
        return Err((text.len(), "A } is missing".to_string()));
    }
    result.ok_or((text.len(), "A value is missing".to_string()))
}

/// Where the scalar starting at `from` ends: the next `,`, `{` or `}`
/// outside quotes, backticks and parentheses, or the end.
fn scalar_end(text: &str, from: usize) -> usize {
    let mut q: Option<char> = None;
    let mut escaped = false;
    let mut parens = 0usize;
    let mut first = true;
    for (k, c) in text.get(from..).unwrap_or_default().char_indices() {
        match q {
            None => match c {
                '"' | '\'' if first => q = Some(c),
                '`' => q = Some('`'),
                '(' => parens += 1,
                ')' => parens = parens.saturating_sub(1),
                ',' | '{' | '}' if parens == 0 => return from + k,
                _ => {}
            },
            Some('`') => {
                if c == '`' {
                    q = None;
                }
            }
            Some(open) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == open {
                    q = None;
                }
            }
        }
        first = false;
    }
    text.len()
}

/// A value that isn't an array.
fn scalar(s: &str) -> Result<ValueAst, String> {
    if s.is_empty() {
        return Err("A value is missing".to_string());
    }
    if s.starts_with('"') {
        return string_literal(s).map(ValueAst::String);
    }
    if s.starts_with('\'') {
        return lexer::char_literal(s).map(ValueAst::Char);
    }
    match s {
        "null" => return Ok(ValueAst::Null),
        "true" => return Ok(ValueAst::Boolean(true)),
        "false" => return Ok(ValueAst::Boolean(false)),
        _ => {}
    }
    if let Some(f) = s.strip_prefix(".enum ") {
        return field_ref(f.trim()).map(ValueAst::Enum);
    }
    if s.starts_with('(') {
        return proto(s).map(ValueAst::MethodType);
    }
    if let Some(h) = method_handle(s)? {
        return Ok(ValueAst::MethodHandle(h));
    }
    if find_top(s, "->").is_some() {
        let arrow = find_top(s, "->").unwrap_or_default();
        let after = s.get(arrow..).unwrap_or_default();
        let paren = after.find('(');
        let colon = after.find(':');
        let is_method = match (paren, colon) {
            (Some(p), Some(c)) => p < c,
            (Some(_), None) => true,
            _ => false,
        };
        return if is_method {
            method_ref(s).map(ValueAst::Method)
        } else {
            field_ref(s).map(ValueAst::Field)
        };
    }
    match lexer::number(s) {
        Ok(Num::Int(v, suffix)) => {
            let too_big = || format!("{} doesn't fit its type", excerpt(s));
            Ok(match suffix {
                Some('t') => ValueAst::Byte(i8::try_from(v).map_err(|_| too_big())?),
                Some('s') => ValueAst::Short(i16::try_from(v).map_err(|_| too_big())?),
                Some(_) => ValueAst::Long(i64::try_from(v).map_err(|_| too_big())?),
                None => ValueAst::Int(i32::try_from(v).map_err(|_| too_big())?),
            })
        }
        Ok(Num::Float(f)) => Ok(ValueAst::Float(f)),
        Ok(Num::Double(d)) => Ok(ValueAst::Double(d)),
        Err(num_err) => match type_desc(s, true) {
            Ok(t) => Ok(ValueAst::Type(t)),
            Err(_) => Err(num_err),
        },
    }
}
