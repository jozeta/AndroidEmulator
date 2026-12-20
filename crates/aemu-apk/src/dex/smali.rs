//! The smali printer (decision 20): a class, or one method of it, as
//! baksmali writes it with apktool's choices (`.locals`, `p` registers,
//! labels numbered per kind in method order, as `--sequential-labels`
//! does). The formats follow JesusFreke/smali at 2771eae (baksmali's
//! `ClassDefinition`, `FieldDefinition`, `MethodDefinition`,
//! `InstructionMethodItem`, the label, catch, switch and array items,
//! `BaksmaliWriter`, `DexFormattedWriter` and dexlib2's `NumberUtils`).
//!
//! - **Hostile input:** every index is checked against its table, and a bad
//!   one prints `# bad <kind> index 0x…` where the reference would be;
//!   methods are decoded one at a time and dropped; nothing recurses and
//!   nothing indexes.
//! - **Plain text:** every name, type and string is escaped (baksmali's
//!   string escapes; names and types keep printable ASCII, double `\` and
//!   escape the rest as `\uXXXX`, where baksmali writes them raw), so the
//!   text is printable ASCII and newlines only, plus the `…` of our own
//!   notes.
//! - **Links** carry raw keys in the xref index's forms (`Lcls;`,
//!   `Lcls;->name(params)ret`, `Lcls;->name:type`, a string's content), so
//!   a link can be passed straight to an xref query; a key longer than
//!   [`MAX_KEY_TEXT`] ([`MAX_STR_KEY_TEXT`] for a string, T5's limit)
//!   gives no link (measured before it is built). Each prototype's
//!   parameter list is walked once per request (`Memo`), however many
//!   references name it.
//! - **Caps:** at most [`MAX_METHODS_PER_REQUEST`] methods and
//!   [`MAX_SMALI_BYTES`] of text and link keys per request; past the bytes
//!   the text ends with [`CUT_LINE`]. Every line is built within the room
//!   left (a hostile prototype of 65,535 huge types costs no more than the
//!   room), and one that runs out ends with [`CUT_MARK`]. Call site arrays
//!   are read once per item per request, within one value budget for the
//!   request ([`CALL_SITE_LIMIT`] past it).
//! - **Not shown:** annotations and local-variable debug entries (one
//!   [`ANNOTATIONS_NOT_SHOWN`] line stands for them: in the class header
//!   when the class has an annotations directory, in a method when its
//!   debug info has local entries), hidden-API flags, and baksmali's
//!   comments for duplicate members and static finals set in `<clinit>`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fmt::Write as _;
use std::ops::Range;
use std::rc::Rc;

use super::insn::{Decoded, Insn, MAX_INSNS_PER_METHOD, Payload, Regs, decode_method};
use super::model::{
    CallSiteValues, ClassDef, CodeItem, Dex, EncodedMethod, EncodedValue, FieldRef, MethodRef,
    ProtoRef,
};
use super::opcodes::{Format, IndexKind, op_info};

/// Most methods one request prints; a class view pages its methods.
pub const MAX_METHODS_PER_REQUEST: usize = 64;
/// Most bytes one request returns, counting its text, its link keys and
/// its per-line records; past it the text ends with [`CUT_LINE`].
pub const MAX_SMALI_BYTES: usize = 4 << 20;
/// The last line of a text cut at [`MAX_SMALI_BYTES`].
pub const CUT_LINE: &str = "# … cut";
/// The one line that stands for annotations and local-variable entries.
pub const ANNOTATIONS_NOT_SHOWN: &str = "# annotations not shown";

/// What each line's record is charged against [`MAX_SMALI_BYTES`].
const LINE_RECORD: usize = std::mem::size_of::<LineInfo>();
/// Longest link key: a reference whose key is longer gets no link. 4 KiB
/// is far past any real class, member or prototype, and keeps a request's
/// keys small next to its text.
pub const MAX_KEY_TEXT: usize = 4 << 10;
/// Longest string link: T5's string key limit (its 256 KiB counts a tag
/// byte), so Find uses works for every string the index holds.
pub const MAX_STR_KEY_TEXT: usize = (256 << 10) - 1;
/// How a line cut while it was built ends.
pub const CUT_MARK: &str = "…    # cut";
/// What an `invoke-custom` shows once the request's budget for call site
/// values is spent.
pub const CALL_SITE_LIMIT: &str = "# call site not decoded (limit)";

/// Most bytes of one flat value (a call site's arguments); past it `…`.
const MAX_FLAT_VALUE: usize = 64 << 10;
/// Spaces per indent step, as baksmali indents.
pub(super) const INDENT: usize = 4;

#[cfg(test)]
thread_local! {
    /// Call site arrays decoded on this thread (tests count them).
    static CALL_SITE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Prototype parameters walked on this thread (tests count them).
    pub(crate) static PARAM_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A method of a class: its position in the direct or the virtual list.
/// In a class's order (and in `LineInfo::method`), the direct methods come
/// first, then the virtual ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodPos {
    Direct(usize),
    Virtual(usize),
}

/// Where a line's link leads. Keys are raw (not escaped) and in the xref
/// index's forms; `Label` is a code offset in the line's method.
#[derive(Clone, PartialEq, Eq)]
pub enum LinkTarget {
    /// `Lcls;` (or any type descriptor).
    Class(String),
    /// `Lcls;->name(params)ret`.
    Method(String),
    /// `Lcls;->name:type`.
    Field(String),
    /// A string's content.
    Str(String),
    /// A code offset in the same method, in 16-bit units.
    Label(u32),
}

impl LinkTarget {
    pub(super) fn len(&self) -> usize {
        match self {
            LinkTarget::Class(t)
            | LinkTarget::Method(t)
            | LinkTarget::Field(t)
            | LinkTarget::Str(t) => t.len(),
            LinkTarget::Label(_) => 0,
        }
    }
}

impl fmt::Debug for LinkTarget {
    // Lengths only: a string can be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, len) = match self {
            LinkTarget::Class(t) => ("Class", t.len()),
            LinkTarget::Method(t) => ("Method", t.len()),
            LinkTarget::Field(t) => ("Field", t.len()),
            LinkTarget::Str(t) => ("Str", t.len()),
            LinkTarget::Label(at) => return write!(f, "Label({at:#x})"),
        };
        write!(f, "{kind}(len {len})")
    }
}

/// What one line of the text is about, for navigation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineInfo {
    /// The method the line belongs to, by its position in the class (see
    /// [`MethodPos`]); `None` for class lines.
    pub method: Option<usize>,
    /// The code offset the line is at, for lines in a method's body.
    pub offset: Option<u32>,
    /// Where the line's reference leads, if it has one.
    pub link: Option<LinkTarget>,
    /// Another instruction the line also stands for: in the Java-like view,
    /// a `move-result*` folded into its call's line, or an `<init>` call
    /// folded into its `new-instance` line. Smali lines leave it `None`.
    pub also: Option<u32>,
}

/// Printed smali: the text, one [`LineInfo`] per line, and whether the
/// class has methods past the ones printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SmaliText {
    pub text: String,
    pub lines: Vec<LineInfo>,
    pub more_methods: bool,
}

impl fmt::Debug for SmaliText {
    // Lengths only: the text holds the app's strings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmaliText")
            .field("text", &self.text.len())
            .field("lines", &self.lines.len())
            .field("more_methods", &self.more_methods)
            .finish()
    }
}

/// Class `class` of `dex` as smali: its header, its fields (with static
/// initial values) and its methods in `methods` (positions in the class's
/// order, direct then virtual), at most [`MAX_METHODS_PER_REQUEST`] of
/// them. `more_methods` is set when the class has methods past the last
/// one asked for and printed.
pub fn class_smali(dex: &Dex, class: usize, methods: Range<usize>) -> SmaliText {
    let mut out = Out::default();
    let Some(def) = class_def(dex, class) else {
        out.line(
            0,
            &format!("# bad class index {class:#x}"),
            LineInfo::default(),
        );
        return out.finish(false);
    };
    write_class_header(&mut out, dex, &def);
    write_fields(&mut out, dex, &def);
    let (direct, virtuals) = match def.data.as_deref() {
        Some(data) => (
            data.direct_methods.as_slice(),
            data.virtual_methods.as_slice(),
        ),
        None => (&[][..], &[][..]),
    };
    let total = direct.len().saturating_add(virtuals.len());
    let start = methods.start.min(total);
    let end = methods
        .end
        .min(total)
        .min(start.saturating_add(MAX_METHODS_PER_REQUEST))
        .max(start);
    for pos in start..end {
        if out.cut {
            break;
        }
        let (em, header) = if pos < direct.len() {
            (direct.get(pos), "# direct methods")
        } else {
            (
                virtuals.get(pos.saturating_sub(direct.len())),
                "# virtual methods",
            )
        };
        let Some(em) = em else { break };
        if pos == start || pos == direct.len() {
            out.blank();
            out.blank();
            out.line(0, header, LineInfo::default());
        } else {
            out.blank();
        }
        write_method(&mut out, dex, pos, em);
    }
    out.finish(end < total)
}

/// One method of class `class` as smali, without the class header.
pub fn method_smali(dex: &Dex, class: usize, method: MethodPos) -> SmaliText {
    let mut out = Out::default();
    let Some(def) = class_def(dex, class) else {
        out.line(
            0,
            &format!("# bad class index {class:#x}"),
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
        Some((pos, em)) => write_method(&mut out, dex, pos, em),
        None => {
            out.line(0, "# no method at this position", LineInfo::default());
        }
    }
    out.finish(false)
}

pub(super) fn class_def(dex: &Dex, class: usize) -> Option<ClassDef> {
    dex.class_def(u32::try_from(class).ok()?)
}

/// The text being built, within [`MAX_SMALI_BYTES`]. The Java-like view
/// builds its text with this too, with its own cut line and mark.
pub(super) struct Out {
    text: String,
    lines: Vec<LineInfo>,
    /// Bytes charged: the text, the link keys and the line records.
    spent: usize,
    pub(super) cut: bool,
    pub(super) memo: Memo,
    /// The last line of a cut text, and how a line cut while built ends.
    pub(super) cut_line: &'static str,
    pub(super) cut_mark: &'static str,
    /// While set to `(at, lead)`, each non-empty line is written as `at`
    /// spaces, `lead`, then its text indented by what its indent has past
    /// one step ([`INDENT`]); empty lines are left out. The Java-like view
    /// writes smali as `// smali:` comments this way.
    pub(super) lead: Option<(usize, &'static str)>,
}

impl Default for Out {
    fn default() -> Out {
        Out {
            text: String::new(),
            lines: Vec::new(),
            spent: 0,
            cut: false,
            memo: Memo::default(),
            cut_line: CUT_LINE,
            cut_mark: CUT_MARK,
            lead: None,
        }
    }
}

impl Out {
    /// An empty text that ends with this cut line and cut mark.
    pub(super) fn with_cut(cut_line: &'static str, cut_mark: &'static str) -> Out {
        Out {
            cut_line,
            cut_mark,
            ..Out::default()
        }
    }

    /// Adds one line (`s` holds no newline), indented unless empty. Past
    /// the cap the cut line is added instead and nothing more is; returns
    /// whether the line was added.
    pub(super) fn line(&mut self, indent: usize, s: &str, info: LineInfo) -> bool {
        if self.cut {
            return false;
        }
        let (pre, lead, inner) = match self.lead {
            Some(_) if s.is_empty() => return true,
            Some((at, lead)) => (at, lead, indent.saturating_sub(INDENT)),
            None if s.is_empty() => (0, "", 0),
            None => (indent, "", 0),
        };
        let link = info.link.as_ref().map_or(0, LinkTarget::len);
        let need = pre
            .saturating_add(lead.len())
            .saturating_add(inner)
            .saturating_add(s.len())
            .saturating_add(1)
            .saturating_add(link)
            .saturating_add(LINE_RECORD);
        let room = MAX_SMALI_BYTES.saturating_sub(self.cut_line.len().saturating_add(1));
        if self.spent.saturating_add(need) > room {
            self.end();
            return false;
        }
        self.text.extend(std::iter::repeat_n(' ', pre));
        self.text.push_str(lead);
        self.text.extend(std::iter::repeat_n(' ', inner));
        self.text.push_str(s);
        self.text.push('\n');
        self.lines.push(info);
        self.spent = self.spent.saturating_add(need);
        true
    }

    /// The cut line; nothing more is added.
    pub(super) fn end(&mut self) {
        self.text.push_str(self.cut_line);
        self.text.push('\n');
        self.lines.push(LineInfo::default());
        self.cut = true;
    }

    /// An empty line to build within the room left: what a line at
    /// `indent` may still hold besides its cut mark, a link of at most
    /// [`MAX_KEY_TEXT`] (a string's, at most its own length), its record
    /// and the cut line.
    pub(super) fn text(&self, indent: usize) -> Text {
        self.text_for(indent, MAX_KEY_TEXT)
    }

    /// As [`Out::text`], for a line whose link may be up to `link` bytes.
    pub(super) fn text_for(&self, indent: usize, link: usize) -> Text {
        let lead = self
            .lead
            .map_or(0, |(at, lead)| at.saturating_add(lead.len()));
        let reserve = indent
            .saturating_add(lead)
            .saturating_add(1)
            .saturating_add(LINE_RECORD)
            .saturating_add(link)
            .saturating_add(self.cut_mark.len())
            .saturating_add(self.cut_line.len())
            .saturating_add(1);
        let room = MAX_SMALI_BYTES
            .saturating_sub(self.spent)
            .saturating_sub(reserve);
        Text::new(if self.cut { 0 } else { room })
    }

    /// Adds a built line. One cut while it was built (the room ran out)
    /// ends with [`CUT_MARK`], and ends the request.
    pub(super) fn put(&mut self, indent: usize, t: Text, info: LineInfo) -> bool {
        let Text { mut s, cut, .. } = t;
        if !cut {
            return self.line(indent, &s, info);
        }
        s.push_str(self.cut_mark);
        self.line(indent, &s, info);
        if !self.cut {
            self.end();
        }
        false
    }

    pub(super) fn blank(&mut self) {
        self.line(0, "", LineInfo::default());
    }

    pub(super) fn finish(self, more_methods: bool) -> SmaliText {
        SmaliText {
            text: self.text,
            lines: self.lines,
            more_methods,
        }
    }
}

// ---- Class, fields ----

const CLASS_FLAGS: &[(u32, &str)] = &[
    (0x1, "public"),
    (0x2, "private"),
    (0x4, "protected"),
    (0x8, "static"),
    (0x10, "final"),
    (0x200, "interface"),
    (0x400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
];

const FIELD_FLAGS: &[(u32, &str)] = &[
    (0x1, "public"),
    (0x2, "private"),
    (0x4, "protected"),
    (0x8, "static"),
    (0x10, "final"),
    (0x40, "volatile"),
    (0x80, "transient"),
    (0x1000, "synthetic"),
    (0x4000, "enum"),
];

const METHOD_FLAGS: &[(u32, &str)] = &[
    (0x1, "public"),
    (0x2, "private"),
    (0x4, "protected"),
    (0x8, "static"),
    (0x10, "final"),
    (0x20, "synchronized"),
    (0x40, "bridge"),
    (0x80, "varargs"),
    (0x100, "native"),
    (0x400, "abstract"),
    (0x800, "strictfp"),
    (0x1000, "synthetic"),
    (0x1_0000, "constructor"),
    (0x2_0000, "declared-synchronized"),
];

const ACC_STATIC: u32 = 0x8;

/// The flags set in `access`, each followed by a space (AccessFlags order).
fn flags(table: &[(u32, &str)], access: u32) -> String {
    let mut out = String::new();
    for (bit, name) in table {
        if access & bit != 0 {
            out.push_str(name);
            out.push(' ');
        }
    }
    out
}

pub(super) fn bad(kind: &str, i: u32) -> String {
    format!("# bad {kind} index {i:#x}")
}

fn info_link(link: Option<LinkTarget>) -> LineInfo {
    LineInfo {
        link,
        ..LineInfo::default()
    }
}

fn write_class_header(out: &mut Out, dex: &Dex, def: &ClassDef) {
    let mut t = out.text(0);
    t.push_str(".class ");
    t.push_str(&flags(CLASS_FLAGS, def.access));
    let link = type_or_bad(&mut t, dex, def.class);
    out.put(0, t, info_link(link));
    if let Some(sup) = def.superclass {
        let mut t = out.text(0);
        t.push_str(".super ");
        let link = type_or_bad(&mut t, dex, sup);
        out.put(0, t, info_link(link));
    }
    if let Some(src) = def.source_file {
        let mut t = out.text(0);
        t.push_str(".source ");
        match dex.string(src) {
            Some(s) => quoted(&mut t, &s),
            None => t.push_str(&bad("string", src)),
        }
        out.put(0, t, LineInfo::default());
    }
    if !def.complete {
        out.line(
            0,
            "# Part of this class couldn't be read; the file's notes say why.",
            LineInfo::default(),
        );
    }
    if !def.interfaces.is_empty() {
        out.blank();
        out.line(0, "# interfaces", LineInfo::default());
        for &ty in def.interfaces.iter() {
            if out.cut {
                return;
            }
            let mut t = out.text(0);
            t.push_str(".implements ");
            let link = type_or_bad(&mut t, dex, ty);
            out.put(0, t, info_link(link));
        }
    }
    if def.annotations_off != 0 {
        out.blank();
        out.blank();
        out.line(0, ANNOTATIONS_NOT_SHOWN, LineInfo::default());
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
    for (list, header, with_values) in [
        (&data.static_fields, "# static fields", true),
        (&data.instance_fields, "# instance fields", false),
    ] {
        if list.is_empty() {
            continue;
        }
        out.blank();
        out.blank();
        out.line(0, header, LineInfo::default());
        for (k, field) in list.iter().enumerate() {
            if out.cut {
                return;
            }
            if k > 0 {
                out.blank();
            }
            let value = if with_values { values.get(k) } else { None };
            let mut head = out.text(0);
            head.push_str(".field ");
            head.push_str(&flags(FIELD_FLAGS, field.access));
            let link = match dex.field(field.field) {
                Some(f) => {
                    simple_name(&mut head, &f.name);
                    head.push(':');
                    type_text(&mut head, &f.ty);
                    field_key(&f)
                }
                None => {
                    head.push_str(&bad("field", field.field));
                    None
                }
            };
            match value {
                Some(v) => write_field_value(out, dex, head, v, info_link(link)),
                None => {
                    out.put(0, head, info_link(link));
                }
            }
        }
    }
}

/// `head = value`, an array over several lines as baksmali writes it
/// (`{`, one element per line indented by four, `,` between, `}`), without
/// recursion.
fn write_field_value(out: &mut Out, dex: &Dex, head: Text, value: &EncodedValue, info: LineInfo) {
    struct Frame<'a> {
        items: std::slice::Iter<'a, EncodedValue>,
        indent: usize,
        first: bool,
    }
    let mut info = Some(info);
    let mut take_info = || info.take().unwrap_or_default();
    // The line being built and its indent.
    let mut pending = (0usize, head);
    pending.1.push_str(" = ");
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut next = Some((value, 0usize));
    loop {
        if out.cut {
            return;
        }
        if let Some((v, indent)) = next.take() {
            match v {
                EncodedValue::Array(items) if !items.is_empty() => {
                    pending.1.push('{');
                    let (at, line) = std::mem::replace(&mut pending, (indent, Text::new(0)));
                    out.put(at, line, take_info());
                    pending = (indent, out.text(indent));
                    stack.push(Frame {
                        items: items.iter(),
                        indent: indent.saturating_add(INDENT),
                        first: true,
                    });
                }
                EncodedValue::Array(_) => pending.1.push_str("{}"),
                other => scalar_value(&mut pending.1, dex, &mut out.memo, other),
            }
            continue;
        }
        let Some(top) = stack.last_mut() else { break };
        match top.items.next() {
            Some(item) => {
                let indent = top.indent;
                if !top.first {
                    pending.1.push(',');
                    let (at, line) = std::mem::replace(&mut pending, (indent, Text::new(0)));
                    out.put(at, line, take_info());
                }
                top.first = false;
                pending = (indent, out.text(indent));
                next = Some((item, indent));
            }
            None => {
                let indent = top.indent.saturating_sub(INDENT);
                stack.pop();
                let (at, line) = std::mem::replace(&mut pending, (indent, Text::new(0)));
                out.put(at, line, take_info());
                pending = (indent, out.text(indent));
                pending.1.push('}');
            }
        }
    }
    let (at, line) = pending;
    out.put(at, line, take_info());
}

// ---- Methods ----

/// The method's text up to its name and prototype, and its key.
fn method_head(
    out: &mut Out,
    dex: &Dex,
    em: &EncodedMethod,
) -> (Text, Option<LinkTarget>, Option<MethodRef>) {
    let mut t = out.text(0);
    t.push_str(".method ");
    t.push_str(&flags(METHOD_FLAGS, em.access));
    match dex.method(em.method) {
        Some(m) if m.proto.is_some() => {
            let key = m.proto.as_ref().and_then(|proto| {
                method_desc(&mut t, &mut out.memo, &m, proto, false);
                method_key(&mut out.memo, &m, proto)
            });
            (t, key, Some(m))
        }
        _ => {
            t.push_str(&bad("method", em.method));
            (t, None, None)
        }
    }
}

fn write_method(out: &mut Out, dex: &Dex, pos: usize, em: &EncodedMethod) {
    let at = |offset: Option<u32>, link: Option<LinkTarget>| LineInfo {
        method: Some(pos),
        offset,
        link,
        also: None,
    };
    let (head, key, mref) = method_head(out, dex, em);
    out.put(0, head, at(None, key));
    if em.code_off == 0 {
        out.line(0, ".end method", at(None, None));
        return;
    }
    let code = match dex.code_item(em.code_off) {
        Ok(code) => code,
        Err(e) => {
            out.line(
                INDENT,
                &comment(&format!("Couldn't read this method's code: {e}")),
                at(None, None),
            );
            out.line(0, ".end method", at(None, None));
            return;
        }
    };
    let base = (code.ins <= code.registers).then(|| u32::from(code.registers - code.ins));
    match base {
        Some(locals) => out.line(INDENT, &format!(".locals {locals}"), at(None, None)),
        None => out.line(
            INDENT,
            &format!(".registers {}", code.registers),
            at(None, None),
        ),
    };
    let debug = dex.debug_info(code.debug_off, super::MAX_DEBUG_LINES);
    if let Some(proto) = mref.as_ref().and_then(|m| m.proto.as_ref()) {
        let mut reg: u32 = if em.access & ACC_STATIC != 0 { 0 } else { 1 };
        for (k, ty) in proto.params.iter().enumerate() {
            let name = debug
                .params
                .get(k)
                .copied()
                .flatten()
                .and_then(|s| dex.string(s));
            if let Some(name) = name {
                let mut t = out.text(INDENT);
                let _ = write!(t, ".param p{reg}, ");
                quoted(&mut t, &name);
                t.push_str("    # ");
                type_text(&mut t, ty);
                out.put(INDENT, t, at(None, None));
            }
            reg = reg.saturating_add(if matches!(&**ty, "J" | "D") { 2 } else { 1 });
        }
    }
    if debug.locals {
        out.line(INDENT, ANNOTATIONS_NOT_SHOWN, at(None, None));
    }
    out.blank();
    if out.cut {
        return;
    }
    // One method decoded at a time, dropped at the end of this call.
    let decoded = decode_method(dex, &code, MAX_INSNS_PER_METHOD);
    for note in &decoded.notes {
        out.line(INDENT, &comment(note), at(None, None));
    }
    let body = Body::new(dex, &code, &decoded, base, &debug.lines);
    body.write(out, pos);
    if decoded.more && !out.cut {
        out.line(
            INDENT,
            "# … more instructions not shown (at most 65,536 are decoded)",
            at(None, None),
        );
    }
    out.line(0, ".end method", at(None, None));
}

/// One item of a method's body, sorted as baksmali sorts its method items:
/// by address, then debug lines (-2), labels (0), the instruction (100),
/// the end-of-try label (101), `.catch` (102) and the blank line after.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    addr: u32,
    order: i32,
    /// A label's prefix (labels at one place sort by it); empty otherwise.
    prefix: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum Item {
    Line(u32),
    Label,
    Insn(usize),
    Payload(u32),
    /// A `.catch` (type index) or `.catchall` (`None`) of try `t`.
    Catch {
        t: usize,
        ty: Option<u32>,
        handler: u32,
    },
    Blank,
}

const LINE_ORDER: i32 = -2;
const LABEL_ORDER: i32 = 0;
const INSN_ORDER: i32 = 100;
const TRY_END_ORDER: i32 = 101;
const CATCH_ORDER: i32 = 102;
const BLANK_ORDER: i32 = i32::MAX;

/// A try block's label places: start, and the last covered instruction
/// (where its end label and `.catch` lines go).
struct TryPlace {
    start: u32,
    last: u32,
}

pub(super) struct Body<'a> {
    dex: &'a Dex,
    decoded: &'a Decoded,
    /// The first `p` register (registers − ins), when ins fit.
    base: Option<u32>,
    units: u32,
    items: Vec<(Key, Item)>,
    /// Labels by place, with their number.
    labels: BTreeMap<Key, u32>,
    tries: Vec<TryPlace>,
    /// Each switch payload's base: the first switch that names it.
    switch_base: BTreeMap<u32, u32>,
}

impl<'a> Body<'a> {
    pub(super) fn new(
        dex: &'a Dex,
        code: &CodeItem,
        decoded: &'a Decoded,
        base: Option<u32>,
        lines: &[(u32, u32)],
    ) -> Body<'a> {
        let units = u32::try_from(code.insns.len() / 2).unwrap_or(u32::MAX);
        let mut b = Body {
            dex,
            decoded,
            base,
            units,
            items: Vec::new(),
            labels: BTreeMap::new(),
            tries: Vec::new(),
            switch_base: BTreeMap::new(),
        };
        // Every instruction and payload, and the blank line after each
        // but the last.
        let mut addrs: Vec<u32> = decoded.insns.iter().map(|i| i.offset).collect();
        addrs.extend(decoded.payloads.keys().copied());
        let last = addrs.iter().copied().max();
        for (k, insn) in decoded.insns.iter().enumerate() {
            b.push(insn.offset, INSN_ORDER, Item::Insn(k));
            b.target_label(insn);
        }
        for &at in decoded.payloads.keys() {
            b.push(at, INSN_ORDER, Item::Payload(at));
        }
        for &at in &addrs {
            if Some(at) != last {
                b.push(at, BLANK_ORDER, Item::Blank);
            }
        }
        // Switch targets, from each payload's base.
        for (&at, payload) in &decoded.payloads {
            let Some(&base) = b.switch_base.get(&at) else {
                continue;
            };
            let (targets, prefix) = match payload {
                Payload::PackedSwitch { targets, .. } => (targets, "pswitch_"),
                Payload::SparseSwitch { targets, .. } => (targets, "sswitch_"),
                Payload::FillArray { .. } => continue,
            };
            for &rel in targets {
                if let Some(t) = b.in_method(base, rel) {
                    b.label(t, LABEL_ORDER, prefix);
                }
            }
        }
        // Tries: start and end labels, and a `.catch` line per handler
        // entry after the last covered instruction.
        let mut sorted = addrs;
        sorted.sort_unstable();
        for (t, item) in code.tries.iter().enumerate() {
            let start = item.start_addr;
            let end = start.saturating_add(u32::from(item.insn_count));
            let k = sorted.partition_point(|&a| a < end);
            let last = k
                .checked_sub(1)
                .and_then(|k| sorted.get(k))
                .copied()
                .unwrap_or(start);
            b.tries.push(TryPlace { start, last });
            let Some(handler) = code.handlers.get(item.handler) else {
                continue;
            };
            b.label(start, LABEL_ORDER, "try_start_");
            b.label(last, TRY_END_ORDER, "try_end_");
            for &(ty, addr) in &handler.catches {
                b.label(addr, LABEL_ORDER, "catch_");
                b.push(
                    last,
                    CATCH_ORDER,
                    Item::Catch {
                        t,
                        ty: Some(ty),
                        handler: addr,
                    },
                );
            }
            if let Some(addr) = handler.catch_all {
                b.label(addr, LABEL_ORDER, "catchall_");
                b.push(
                    last,
                    CATCH_ORDER,
                    Item::Catch {
                        t,
                        ty: None,
                        handler: addr,
                    },
                );
            }
        }
        for &(addr, line) in lines {
            b.push(addr, LINE_ORDER, Item::Line(line));
        }
        // Labels: numbered per prefix in method order, then placed.
        let mut next: BTreeMap<&'static str, u32> = BTreeMap::new();
        for (key, seq) in b.labels.iter_mut() {
            let n = next.entry(key.prefix).or_insert(0);
            *seq = *n;
            *n = n.saturating_add(1);
        }
        let label_keys: Vec<Key> = b.labels.keys().copied().collect();
        for key in label_keys {
            b.items.push((key, Item::Label));
        }
        // Stable: `.catch` lines keep their try and handler order.
        b.items.sort_by_key(|(key, _)| *key);
        b
    }

    fn push(&mut self, addr: u32, order: i32, item: Item) {
        self.items.push((
            Key {
                addr,
                order,
                prefix: "",
            },
            item,
        ));
    }

    fn label(&mut self, addr: u32, order: i32, prefix: &'static str) {
        self.labels.insert(
            Key {
                addr,
                order,
                prefix,
            },
            0,
        );
    }

    /// `from + rel`, when it lies in the method.
    fn in_method(&self, from: u32, rel: i32) -> Option<u32> {
        let t = i64::from(from).checked_add(i64::from(rel))?;
        u32::try_from(t).ok().filter(|&t| t < self.units)
    }

    /// The label a branch, switch or `fill-array-data` names, when its
    /// target is valid.
    fn target_label(&mut self, insn: &Insn) {
        let Some((t, prefix)) = self.target_of(insn) else {
            return;
        };
        if matches!(insn.op, 0x2b | 0x2c) {
            self.switch_base.entry(t).or_insert(insn.offset);
        }
        self.label(t, LABEL_ORDER, prefix);
    }

    /// A target instruction's place and label prefix; `None` when it lies
    /// outside the method or (for `31t`) names no payload of its kind.
    fn target_of(&self, insn: &Insn) -> Option<(u32, &'static str)> {
        let rel = insn.target?;
        let t = self.in_method(insn.offset, rel)?;
        let prefix = match op_info(insn.op).format {
            Format::F10t | Format::F20t | Format::F30t => "goto_",
            Format::F21t | Format::F22t => "cond_",
            Format::F31t => {
                let payload = self.decoded.payloads.get(&t)?;
                match (insn.op, payload) {
                    (0x26, Payload::FillArray { .. }) => "array_",
                    (0x2b, Payload::PackedSwitch { .. }) => "pswitch_data_",
                    (0x2c, Payload::SparseSwitch { .. }) => "sswitch_data_",
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some((t, prefix))
    }

    fn label_text(&self, addr: u32, order: i32, prefix: &'static str) -> String {
        let seq = self
            .labels
            .get(&Key {
                addr,
                order,
                prefix,
            })
            .copied()
            .unwrap_or_default();
        format!(":{prefix}{seq:x}")
    }

    fn reg(&self, r: u32) -> String {
        match self.base {
            Some(b) if r >= b => format!("p{}", r - b),
            _ => format!("v{r}"),
        }
    }

    fn regs(&self, regs: &Regs) -> String {
        match regs {
            Regs::None => String::new(),
            Regs::List(list) => {
                let mut s = String::from("{");
                for (k, &r) in list.iter().enumerate() {
                    if k > 0 {
                        s.push_str(", ");
                    }
                    s.push_str(&self.reg(u32::from(r)));
                }
                s.push('}');
                s
            }
            Regs::Range { first, count } => {
                if *count == 0 {
                    return "{}".to_string();
                }
                let first = u32::from(*first);
                let last = first.saturating_add(u32::from(*count)).saturating_sub(1);
                match self.base {
                    Some(b) if first >= b => format!("{{p{} .. p{}}}", first - b, last - b),
                    _ => format!("{{v{first} .. v{last}}}"),
                }
            }
        }
    }

    /// The i-th register of a fixed list.
    fn nth(&self, insn: &Insn, i: usize) -> String {
        match &insn.regs {
            Regs::List(list) => list
                .get(i)
                .map(|&r| self.reg(u32::from(r)))
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    pub(super) fn write(&self, out: &mut Out, pos: usize) {
        for (key, item) in &self.items {
            if out.cut {
                return;
            }
            let at = |link: Option<LinkTarget>| LineInfo {
                method: Some(pos),
                offset: Some(key.addr),
                link,
                also: None,
            };
            match *item {
                Item::Line(line) => {
                    out.line(INDENT, &format!(".line {line}"), at(None));
                }
                Item::Label => {
                    out.line(
                        INDENT,
                        &self.label_text(key.addr, key.order, key.prefix),
                        at(None),
                    );
                }
                Item::Blank => out.blank(),
                Item::Catch { t, ty, handler } => {
                    let Some(place) = self.tries.get(t) else {
                        continue;
                    };
                    let range = format!(
                        "{{{} .. {}}}",
                        self.label_text(place.start, LABEL_ORDER, "try_start_"),
                        self.label_text(place.last, TRY_END_ORDER, "try_end_")
                    );
                    let mut text = out.text(INDENT);
                    match ty {
                        None => {
                            let label = self.label_text(handler, LABEL_ORDER, "catchall_");
                            let _ = write!(text, ".catchall {range} {label}");
                        }
                        Some(ty) => {
                            let label = self.label_text(handler, LABEL_ORDER, "catch_");
                            match self.dex.type_descriptor(ty) {
                                Some(d) => {
                                    text.push_str(".catch ");
                                    type_text(&mut text, &d);
                                    let _ = write!(text, " {range} {label}");
                                }
                                None => {
                                    let _ = write!(
                                        text,
                                        ".catch {range} {label}    {}",
                                        bad("type", ty)
                                    );
                                }
                            }
                        }
                    }
                    out.put(INDENT, text, at(Some(LinkTarget::Label(handler))));
                }
                Item::Insn(k) => {
                    if let Some(insn) = self.decoded.insns.get(k) {
                        self.write_insn(out, insn, at);
                    }
                }
                Item::Payload(addr) => {
                    if let Some(p) = self.decoded.payloads.get(&addr) {
                        self.write_payload(out, addr, p, pos);
                    }
                }
            }
        }
    }

    /// An instruction's line (two when a `31t` names no valid payload: a
    /// note, then the instruction commented out with its offset).
    pub(super) fn write_insn(
        &self,
        out: &mut Out,
        insn: &Insn,
        at: impl Fn(Option<LinkTarget>) -> LineInfo,
    ) {
        let info = op_info(insn.op);
        let name = info.name;
        let mut link = None;
        let lit = insn.literal.unwrap_or_default();
        let a = self.nth(insn, 0);
        let b = self.nth(insn, 1);
        // A string's link is its whole content: reserve its length.
        let link_room = match insn.index {
            Some((IndexKind::String, idx)) => self
                .dex
                .string(idx)
                .map_or(0, |s| s.len())
                .clamp(MAX_KEY_TEXT, MAX_STR_KEY_TEXT),
            _ => MAX_KEY_TEXT,
        };
        let mut t = out.text_for(INDENT, link_room);
        // The instruction's reference (and its link, the first one's).
        let mut reference = |t: &mut Text, kind: IndexKind, idx: Option<u32>, out: &mut Out| {
            if let Some(idx) = idx {
                let l = self.reference(t, &mut out.memo, insn.op, kind, idx);
                if link.is_none() {
                    link = l;
                }
            }
        };
        let index = insn.index.map(|(_, i)| i);
        let kind = insn.index.map_or(IndexKind::None, |(k, _)| k);
        match info.format {
            Format::F10x => t.push_str(name),
            Format::F12x | Format::F22x | Format::F32x => {
                let _ = write!(t, "{name} {a}, {b}");
            }
            Format::F11n => {
                let _ = write!(t, "{name} {a}, {}", signed_int_or_long(lit));
            }
            Format::F11x => {
                let _ = write!(t, "{name} {a}");
            }
            Format::F10t | Format::F20t | Format::F30t => {
                let target = self.target(insn, &mut link);
                let _ = write!(t, "{name} {target}");
            }
            Format::F20bc => {
                let _ = write!(t, "{name} {lit}, ");
                reference(&mut t, kind, index, out);
            }
            Format::F21t | Format::F22t | Format::F31t => {
                let regs = if info.format == Format::F22t {
                    format!("{a}, {b}")
                } else {
                    a.clone()
                };
                if info.format == Format::F31t && self.target_of(insn).is_none() {
                    let rel = insn.target.unwrap_or_default();
                    out.line(INDENT, "# invalid payload reference", at(None));
                    out.line(
                        INDENT,
                        &format!("#{name} {regs}, {}", offset_text(rel)),
                        at(None),
                    );
                    return;
                }
                let target = self.target(insn, &mut link);
                let _ = write!(t, "{name} {regs}, {target}");
            }
            Format::F21s | Format::F21h | Format::F31i | Format::F51l => {
                let _ = write!(t, "{name} {a}, {}", signed_int_or_long(lit));
                if matches!(insn.op, 0x16..=0x19) {
                    t.push_str(&double_comment(lit));
                } else {
                    t.push_str(&float_comment(lit as i32));
                }
            }
            Format::F21c | Format::F31c => {
                let _ = write!(t, "{name} {a}, ");
                reference(&mut t, kind, index, out);
            }
            Format::F22b | Format::F22s => {
                let _ = write!(t, "{name} {a}, {b}, {}", signed_int_or_long(lit));
            }
            Format::F22c => {
                let _ = write!(t, "{name} {a}, {b}, ");
                reference(&mut t, kind, index, out);
            }
            Format::F22cs => {
                let _ = write!(t, "{name} {a}, {b}, field@{:#x}", index.unwrap_or_default());
            }
            Format::F23x => {
                let _ = write!(t, "{name} {a}, {b}, {}", self.nth(insn, 2));
            }
            Format::F35c | Format::F3rc => {
                let _ = write!(t, "{name} {}, ", self.regs(&insn.regs));
                reference(&mut t, kind, index, out);
            }
            Format::F35ms | Format::F3rms => {
                let i = index.unwrap_or_default();
                let _ = write!(t, "{name} {}, vtable@{i}", self.regs(&insn.regs));
            }
            Format::F35mi | Format::F3rmi => {
                let i = index.unwrap_or_default();
                let _ = write!(t, "{name} {}, inline@{i}", self.regs(&insn.regs));
            }
            Format::F45cc | Format::F4rcc => {
                let _ = write!(t, "{name} {}, ", self.regs(&insn.regs));
                reference(&mut t, IndexKind::Method, index, out);
                t.push_str(", ");
                reference(&mut t, IndexKind::Proto, insn.index2, out);
            }
        }
        out.put(INDENT, t, at(link));
    }

    /// A branch's label (and its link), or its offset when the target lies
    /// outside the method.
    fn target(&self, insn: &Insn, link: &mut Option<LinkTarget>) -> String {
        match self.target_of(insn) {
            Some((t, prefix)) => {
                *link = Some(LinkTarget::Label(t));
                self.label_text(t, LABEL_ORDER, prefix)
            }
            None => format!(
                "{}    # branch target outside the method",
                offset_text(insn.target.unwrap_or_default())
            ),
        }
    }

    /// A reference as smali writes it, and its link; a bad index as a
    /// comment. `op` is the instruction's: the array-making ones link
    /// their element class, as the xref index keys them.
    fn reference(
        &self,
        t: &mut Text,
        memo: &mut Memo,
        op: u8,
        kind: IndexKind,
        idx: u32,
    ) -> Option<LinkTarget> {
        let dex = self.dex;
        match kind {
            IndexKind::String => {
                if let Some(s) = dex.string(idx) {
                    quoted(t, &s);
                    return str_link(&s);
                }
            }
            IndexKind::Type => {
                if let Some(d) = dex.type_descriptor(idx) {
                    type_text(t, &d);
                    return if matches!(op, 0x23..=0x25) {
                        element_class(&d)
                    } else {
                        key([&*d]).map(LinkTarget::Class)
                    };
                }
            }
            IndexKind::Field => {
                if let Some(f) = dex.field(idx) {
                    field_desc(t, &f);
                    return field_key(&f);
                }
            }
            IndexKind::Method | IndexKind::MethodAndProto => {
                if let Some(m) = dex.method(idx)
                    && let Some(proto) = m.proto.as_ref()
                {
                    method_desc(t, memo, &m, proto, true);
                    return method_key(memo, &m, proto);
                }
            }
            IndexKind::Proto => {
                if let Some(p) = dex.proto(idx) {
                    proto_text(t, memo, &p);
                    return None;
                }
            }
            IndexKind::CallSite => {
                call_site_text(t, dex, idx, memo);
                return None;
            }
            IndexKind::MethodHandle => {
                if method_handle_text(t, dex, memo, idx).is_some() {
                    return None;
                }
            }
            IndexKind::None => {}
        }
        t.push_str(&bad(kind_name(kind), idx));
        None
    }

    /// The `:array_N` label and `.array-data` block a `fill-array-data`
    /// names, as [`Body::write`] prints them; nothing for another
    /// instruction or an invalid payload reference.
    pub(super) fn write_array(&self, out: &mut Out, insn: &Insn, pos: usize) {
        let Some((at, "array_")) = self.target_of(insn) else {
            return;
        };
        let Some(payload) = self.decoded.payloads.get(&at) else {
            return;
        };
        let label = self.label_text(at, LABEL_ORDER, "array_");
        let info = LineInfo {
            method: Some(pos),
            offset: Some(at),
            link: None,
            also: None,
        };
        out.line(INDENT, &label, info);
        self.write_payload(out, at, payload, pos);
    }

    fn write_payload(&self, out: &mut Out, addr: u32, payload: &Payload, pos: usize) {
        let at = || LineInfo {
            method: Some(pos),
            offset: Some(addr),
            link: None,
            also: None,
        };
        let base = self.switch_base.get(&addr).copied();
        // A switch payload no switch names is commented out, its targets
        // as offsets (as baksmali does).
        let hash = if base.is_none() && !matches!(payload, Payload::FillArray { .. }) {
            "#"
        } else {
            ""
        };
        let switch_target = |rel: i32, prefix: &'static str| -> (String, Option<LinkTarget>) {
            match base.and_then(|b| self.in_method(b, rel)) {
                Some(t) => (
                    self.label_text(t, LABEL_ORDER, prefix),
                    Some(LinkTarget::Label(t)),
                ),
                None => (offset_text(rel), None),
            }
        };
        let deeper = INDENT.saturating_add(INDENT);
        match payload {
            Payload::PackedSwitch { first_key, targets } => {
                out.line(
                    INDENT,
                    &format!(
                        "{hash}.packed-switch {}",
                        integral(i64::from(*first_key), None)
                    ),
                    at(),
                );
                for &rel in targets {
                    if out.cut {
                        return;
                    }
                    let (t, link) = switch_target(rel, "pswitch_");
                    out.line(deeper, &format!("{hash}{t}"), LineInfo { link, ..at() });
                }
                out.line(INDENT, &format!("{hash}.end packed-switch"), at());
            }
            Payload::SparseSwitch { keys, targets } => {
                out.line(INDENT, &format!("{hash}.sparse-switch"), at());
                for (&key, &rel) in keys.iter().zip(targets) {
                    if out.cut {
                        return;
                    }
                    let (t, link) = switch_target(rel, "sswitch_");
                    out.line(
                        deeper,
                        &format!("{hash}{} -> {t}", integral(i64::from(key), None)),
                        LineInfo { link, ..at() },
                    );
                }
                out.line(INDENT, &format!("{hash}.end sparse-switch"), at());
            }
            Payload::FillArray { width, data } => {
                out.line(INDENT, &format!(".array-data {width}"), at());
                let bytes = self.dex.bytes().get(data.clone()).unwrap_or_default();
                let w = usize::from(*width).max(1);
                for chunk in bytes.chunks_exact(w) {
                    if out.cut {
                        return;
                    }
                    let v = element(chunk);
                    let mut s = signed_int_or_long(v);
                    match width {
                        1 => s.push('t'),
                        2 => s.push('s'),
                        4 => s.push_str(&float_comment(v as i32)),
                        8 => s.push_str(&double_comment(v)),
                        _ => {}
                    }
                    out.line(deeper, &s, at());
                }
                out.line(INDENT, ".end array-data", at());
            }
        }
    }
}

/// A little-endian array element, sign-extended.
fn element(chunk: &[u8]) -> i64 {
    match chunk {
        [a] => i64::from(*a as i8),
        [a, b] => i64::from(i16::from_le_bytes([*a, *b])),
        [a, b, c, d] => i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
        [a, b, c, d, e, f, g, h] => i64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
        _ => 0,
    }
}

fn kind_name(kind: IndexKind) -> &'static str {
    match kind {
        IndexKind::None => "unknown",
        IndexKind::String => "string",
        IndexKind::Type => "type",
        IndexKind::Field => "field",
        IndexKind::Method | IndexKind::MethodAndProto => "method",
        IndexKind::Proto => "proto",
        IndexKind::CallSite => "call site",
        IndexKind::MethodHandle => "method handle",
    }
}

/// The link of an array type's element class (as the xref index keys
/// `new-array` and `filled-new-array`); none for a primitive array.
fn element_class(desc: &str) -> Option<LinkTarget> {
    let element = desc.trim_start_matches('[');
    if element.len() == desc.len() || !element.starts_with('L') {
        return None;
    }
    key([element]).map(LinkTarget::Class)
}

/// A relative offset as baksmali writes one without a label: `+8`, `-3`.
fn offset_text(rel: i32) -> String {
    if rel >= 0 {
        format!("+{rel}")
    } else {
        rel.to_string()
    }
}

/// Our own note as a smali comment: printable ASCII and `…` kept, the
/// rest escaped.
pub(super) fn comment(note: &str) -> String {
    comment_with("# ", note)
}

/// Our own note after `prefix` (`# ` in smali, `// ` in the Java-like
/// view), escaped as [`comment`] escapes it.
pub(super) fn comment_with(prefix: &str, note: &str) -> String {
    let mut s = String::from(prefix);
    for c in note.chars() {
        if c == '…' || (' '..='~').contains(&c) {
            s.push(c);
        } else {
            push_unit_escapes(&mut s, c);
        }
    }
    s
}

// ---- Names, types, references ----

/// Text built within a byte limit (the room left in the request): past it
/// nothing more is added and the text is marked cut, so no builder makes
/// more than the request can hold, whatever the input's sizes.
pub(super) struct Text {
    pub(super) s: String,
    limit: usize,
    pub(super) cut: bool,
}

impl Text {
    pub(super) fn new(limit: usize) -> Text {
        Text {
            s: String::new(),
            limit,
            cut: false,
        }
    }

    pub(super) fn push_str(&mut self, part: &str) {
        if self.cut {
            return;
        }
        let room = self.limit.saturating_sub(self.s.len());
        if part.len() <= room {
            self.s.push_str(part);
            return;
        }
        let mut end = room;
        while end > 0 && !part.is_char_boundary(end) {
            end -= 1;
        }
        self.s.push_str(part.get(..end).unwrap_or_default());
        self.cut = true;
    }

    pub(super) fn push(&mut self, c: char) {
        self.push_str(c.encode_utf8(&mut [0; 4]));
    }

    /// Runs `f` with at most `max` more bytes; past them `…` is added and
    /// the text goes on (a flat value's own cap).
    pub(super) fn within(&mut self, max: usize, f: impl FnOnce(&mut Text)) {
        if self.cut {
            return;
        }
        let outer = self.limit;
        let inner = outer.min(self.s.len().saturating_add(max));
        self.limit = inner;
        f(self);
        self.limit = outer;
        if self.cut && inner < outer {
            self.cut = false;
            self.push('…');
        }
    }
}

impl fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

/// `\uXXXX` for each UTF-16 unit of `c`, lowercase hex.
pub(super) fn push_unit_escapes(out: &mut impl fmt::Write, c: char) {
    let mut buf = [0u16; 2];
    for u in c.encode_utf16(&mut buf) {
        let _ = write!(out, "\\u{u:04x}");
    }
}

/// A name or type part: printable ASCII as is (`\` doubled, so an escape
/// can't be faked), the rest as `\uXXXX`.
pub(super) fn escape_name(t: &mut Text, s: &str) {
    for c in s.chars() {
        if t.cut {
            return;
        }
        match c {
            '\\' => t.push_str("\\\\"),
            ' '..='~' => t.push(c),
            _ => push_unit_escapes(t, c),
        }
    }
}

/// Unicode's space separators (`Character.SPACE_SEPARATOR`), which make
/// baksmali quote a simple name in backticks.
fn is_space_separator(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// A member or class name segment, in backticks when it has a space
/// (BaksmaliWriter.writeSimpleName).
pub(super) fn simple_name(t: &mut Text, s: &str) {
    let quote = s.chars().any(is_space_separator);
    if quote {
        t.push('`');
    }
    escape_name(t, s);
    if quote {
        t.push('`');
    }
}

/// A type descriptor as smali writes it: array marks, then a class with
/// each segment a simple name, or a primitive. Anything else is escaped
/// as is.
fn type_text(t: &mut Text, desc: &str) {
    let dims = desc.bytes().take_while(|b| *b == b'[').count();
    // `[` is one byte, so `dims` is a character boundary.
    let base = desc.get(dims..).unwrap_or_default();
    t.push_str(desc.get(..dims).unwrap_or_default());
    match base.strip_prefix('L').and_then(|b| b.strip_suffix(';')) {
        Some(inner) => {
            t.push('L');
            for (k, segment) in inner.split('/').enumerate() {
                if t.cut {
                    return;
                }
                if k > 0 {
                    t.push('/');
                }
                simple_name(t, segment);
            }
            t.push(';');
        }
        None => escape_name(t, base),
    }
}

/// A type index as text, with its link; a bad one as a comment.
fn type_or_bad(t: &mut Text, dex: &Dex, idx: u32) -> Option<LinkTarget> {
    match dex.type_descriptor(idx) {
        Some(d) => {
            type_text(t, &d);
            key([&*d]).map(LinkTarget::Class)
        }
        None => {
            t.push_str(&bad("type", idx));
            None
        }
    }
}

/// What one request has made already: the call sites it read, and each
/// prototype parameter list's text, so a list named by many references
/// (or many ids sharing it) is walked once per request.
#[derive(Default)]
pub(super) struct Memo {
    sites: CallSites,
    /// Lists as printed, by list offset; kept only when made whole, so
    /// they hold no more than the text they were printed into.
    shown: HashMap<u32, String>,
    /// Lists as raw key text, by list offset; `None` past
    /// [`MAX_KEY_TEXT`].
    keys: HashMap<u32, Option<String>>,
}

impl Memo {
    /// Writes the parameters of `proto` (without the parentheses).
    fn params(&mut self, t: &mut Text, proto: &ProtoRef) {
        if proto.params_off == 0 {
            return;
        }
        if let Some(s) = self.shown.get(&proto.params_off) {
            t.push_str(s);
            return;
        }
        let start = t.s.len();
        for p in proto.params.iter() {
            if t.cut {
                return;
            }
            #[cfg(test)]
            PARAM_STEPS.with(|n| n.set(n.get() + 1));
            type_text(t, p);
        }
        if !t.cut {
            let made = t.s.get(start..).unwrap_or_default().to_string();
            self.shown.insert(proto.params_off, made);
        }
    }

    /// The parameters of `proto` as raw key text; `None` past
    /// [`MAX_KEY_TEXT`].
    fn params_key(&mut self, proto: &ProtoRef) -> Option<&str> {
        let made = self.keys.entry(proto.params_off).or_insert_with(|| {
            let mut len = 0usize;
            for p in proto.params.iter() {
                #[cfg(test)]
                PARAM_STEPS.with(|n| n.set(n.get() + 1));
                len = len.saturating_add(p.len());
                if len > MAX_KEY_TEXT {
                    return None;
                }
            }
            Some(proto.params.concat())
        });
        made.as_deref()
    }
}

fn proto_text(t: &mut Text, memo: &mut Memo, proto: &ProtoRef) {
    t.push('(');
    memo.params(t, proto);
    t.push(')');
    type_text(t, &proto.ret);
}

/// `Lcls;->name(params)ret`, or `name(params)ret` without the class.
fn method_desc(t: &mut Text, memo: &mut Memo, m: &MethodRef, proto: &ProtoRef, with_class: bool) {
    if with_class {
        type_text(t, &m.class);
        t.push_str("->");
    }
    simple_name(t, &m.name);
    proto_text(t, memo, proto);
}

/// A key's parts joined, or `None` when it would be longer than `max`
/// (measured before anything is built).
fn key_within<'a>(
    max: usize,
    parts: impl IntoIterator<Item = &'a str, IntoIter: Clone>,
) -> Option<String> {
    let parts = parts.into_iter();
    let mut len = 0usize;
    for p in parts.clone() {
        len = len.saturating_add(p.len());
        if len > max {
            return None;
        }
    }
    let mut s = String::with_capacity(len);
    for p in parts {
        s.push_str(p);
    }
    Some(s)
}

/// A class, member or prototype key, within [`MAX_KEY_TEXT`].
pub(super) fn key<'a>(parts: impl IntoIterator<Item = &'a str, IntoIter: Clone>) -> Option<String> {
    key_within(MAX_KEY_TEXT, parts)
}

/// A string's link, within [`MAX_STR_KEY_TEXT`].
pub(super) fn str_link(s: &str) -> Option<LinkTarget> {
    key_within(MAX_STR_KEY_TEXT, [s]).map(LinkTarget::Str)
}

/// The xref index's method key: raw `Lcls;->name(params)ret`.
pub(super) fn method_key(memo: &mut Memo, m: &MethodRef, proto: &ProtoRef) -> Option<LinkTarget> {
    let params = memo.params_key(proto)?;
    key([&*m.class, "->", &*m.name, "(", params, ")", &*proto.ret]).map(LinkTarget::Method)
}

fn field_desc(t: &mut Text, f: &FieldRef) {
    type_text(t, &f.class);
    t.push_str("->");
    simple_name(t, &f.name);
    t.push(':');
    type_text(t, &f.ty);
}

/// The xref index's field key: raw `Lcls;->name:type`.
pub(super) fn field_key(f: &FieldRef) -> Option<LinkTarget> {
    key([&*f.class, "->", &*f.name, ":", &*f.ty]).map(LinkTarget::Field)
}

const HANDLE_KINDS: [&str; 9] = [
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

/// Method handle `i` as `kind@member`; `None` (nothing written) when it
/// is bad.
fn method_handle_text(t: &mut Text, dex: &Dex, memo: &mut Memo, i: u32) -> Option<()> {
    let h = dex.method_handle(i)?;
    let kind = HANDLE_KINDS.get(usize::from(h.kind))?;
    if h.kind <= 3 {
        let f = dex.field(h.member)?;
        t.push_str(kind);
        t.push('@');
        field_desc(t, &f);
    } else {
        let m = dex.method(h.member)?;
        let proto = m.proto.as_ref()?;
        t.push_str(kind);
        t.push('@');
        method_desc(t, memo, &m, proto, true);
    }
    Some(())
}

/// Most call site values one request decodes, summed over every call site
/// it reads (nested values counted).
const MAX_CALL_SITE_VALUES: usize = super::MAX_ENCODED_VALUES;

/// The call sites one request has read, by item offset (ids that share an
/// item are read once), and the values it may still spend on new ones.
struct CallSites {
    read: HashMap<u32, Rc<CallSiteValues>>,
    values_left: usize,
}

impl Default for CallSites {
    fn default() -> CallSites {
        CallSites {
            read: HashMap::new(),
            values_left: MAX_CALL_SITE_VALUES,
        }
    }
}

impl CallSites {
    /// The values of the call site item at `off`, read once per request.
    fn get(&mut self, dex: &Dex, off: u32) -> Rc<CallSiteValues> {
        let left = &mut self.values_left;
        let values = self.read.entry(off).or_insert_with(|| {
            if *left == 0 {
                return Rc::new(CallSiteValues::OverLimit);
            }
            #[cfg(test)]
            CALL_SITE_READS.with(|n| n.set(n.get() + 1));
            let (values, spent) = dex.call_site_at(off, *left);
            *left = left.saturating_sub(spent);
            Rc::new(values)
        });
        Rc::clone(values)
    }
}

/// Call site `i` as baksmali writes it:
/// `call_site_N("name", (proto)ret, extra…)@Lcls;->linker(…)…`. A bad one
/// (fewer than three values, wrong kinds, or a linker that isn't an
/// `invoke-static` method handle) prints as a bad index, one past the
/// request's value budget as [`CALL_SITE_LIMIT`].
fn call_site_text(t: &mut Text, dex: &Dex, i: u32, memo: &mut Memo) {
    let values = match dex.call_site_offset(i) {
        Some(off) => memo.sites.get(dex, off),
        None => Rc::new(CallSiteValues::Bad),
    };
    let values = match &*values {
        CallSiteValues::Read(values) => values,
        CallSiteValues::OverLimit => return t.push_str(CALL_SITE_LIMIT),
        CallSiteValues::Bad => return t.push_str(&bad("call site", i)),
    };
    let parts = || {
        let (
            [
                EncodedValue::MethodHandle(h),
                EncodedValue::String(name),
                EncodedValue::MethodType(p),
            ],
            extras,
        ) = values.split_first_chunk::<3>()?
        else {
            return None;
        };
        let handle = dex.method_handle(*h).filter(|h| h.kind == 4)?;
        let linker = dex.method(handle.member)?;
        linker.proto.as_ref()?;
        Some((dex.string(*name)?, dex.proto(*p)?, extras, linker))
    };
    let Some((name, proto, extras, linker)) = parts() else {
        return t.push_str(&bad("call site", i));
    };
    let _ = write!(t, "call_site_{i}(");
    quoted(t, &name);
    t.push_str(", ");
    proto_text(t, memo, &proto);
    t.within(MAX_FLAT_VALUE, |t| {
        for v in extras {
            if t.cut {
                return;
            }
            t.push_str(", ");
            flat_value(t, dex, memo, v);
        }
    });
    t.push_str(")@");
    if let Some(proto) = linker.proto.as_ref() {
        method_desc(t, memo, &linker, proto, true);
    }
}

// ---- Values ----

/// A value that isn't an array, as BaksmaliWriter.writeEncodedValue
/// writes it.
fn scalar_value(t: &mut Text, dex: &Dex, memo: &mut Memo, v: &EncodedValue) {
    match v {
        EncodedValue::Byte(b) => t.push_str(&integral(i64::from(*b), Some('t'))),
        EncodedValue::Short(s) => t.push_str(&integral(i64::from(*s), Some('s'))),
        EncodedValue::Char(c) => t.push_str(&char_literal(*c)),
        EncodedValue::Int(i) => t.push_str(&integral(i64::from(*i), None)),
        EncodedValue::Long(l) => t.push_str(&integral(*l, Some('L'))),
        EncodedValue::Float(f) => {
            let _ = write!(t, "{}f", java_float(*f));
        }
        EncodedValue::Double(d) => t.push_str(&java_double(*d)),
        EncodedValue::MethodType(p) => match dex.proto(*p) {
            Some(p) => proto_text(t, memo, &p),
            None => t.push_str(&bad("proto", *p)),
        },
        EncodedValue::MethodHandle(h) => {
            if method_handle_text(t, dex, memo, *h).is_none() {
                t.push_str(&bad("method handle", *h));
            }
        }
        EncodedValue::String(s) => match dex.string(*s) {
            Some(s) => quoted(t, &s),
            None => t.push_str(&bad("string", *s)),
        },
        EncodedValue::Type(ty) => {
            type_or_bad(t, dex, *ty);
        }
        EncodedValue::Field(f) => match dex.field(*f) {
            Some(f) => field_desc(t, &f),
            None => t.push_str(&bad("field", *f)),
        },
        EncodedValue::Method(m) => {
            if let Some(mref) = dex.method(*m)
                && let Some(proto) = mref.proto.as_ref()
            {
                method_desc(t, memo, &mref, proto, true);
            } else {
                t.push_str(&bad("method", *m));
            }
        }
        EncodedValue::Enum(f) => match dex.field(*f) {
            Some(f) => {
                t.push_str(".enum ");
                field_desc(t, &f);
            }
            None => t.push_str(&bad("field", *f)),
        },
        EncodedValue::Array(_) => t.push_str("{…}"),
        EncodedValue::Annotation => t.push_str("# annotation not shown"),
        EncodedValue::Null => t.push_str("null"),
        EncodedValue::Boolean(b) => t.push_str(if *b { "true" } else { "false" }),
    }
}

/// A value on one line, arrays as `{a, b}`, without recursion, within the
/// text's limit.
pub(super) fn flat_value(t: &mut Text, dex: &Dex, memo: &mut Memo, v: &EncodedValue) {
    let mut stack: Vec<(std::slice::Iter<'_, EncodedValue>, bool)> = Vec::new();
    let mut next = Some(v);
    while !t.cut {
        if let Some(v) = next.take() {
            match v {
                EncodedValue::Array(items) => {
                    t.push('{');
                    stack.push((items.iter(), true));
                }
                other => scalar_value(t, dex, memo, other),
            }
            continue;
        }
        let Some((items, first)) = stack.last_mut() else {
            return;
        };
        match items.next() {
            Some(item) => {
                if !*first {
                    t.push_str(", ");
                }
                *first = false;
                next = Some(item);
            }
            None => {
                t.push('}');
                stack.pop();
            }
        }
    }
}

/// baksmali's escapes inside quotes: printable ASCII as is with `\'`,
/// `\"` and `\\`; `\n`, `\r`, `\t`; every other UTF-16 unit as `\uXXXX`.
fn escape_into(out: &mut impl fmt::Write, c: char) {
    let _ = match c {
        '\'' | '"' | '\\' => out.write_char('\\').and_then(|()| out.write_char(c)),
        ' '..='~' => out.write_char(c),
        '\n' => out.write_str("\\n"),
        '\r' => out.write_str("\\r"),
        '\t' => out.write_str("\\t"),
        _ => {
            push_unit_escapes(out, c);
            Ok(())
        }
    };
}

/// A string literal as baksmali writes it (writeQuotedString).
pub(super) fn quoted(t: &mut Text, s: &str) {
    t.push('"');
    for c in s.chars() {
        if t.cut {
            return;
        }
        escape_into(t, c);
    }
    t.push('"');
}

/// A char value as baksmali writes it (writeCharEncodedValue).
pub(super) fn char_literal(c: u16) -> String {
    let mut out = String::from("'");
    match char::from_u32(u32::from(c)) {
        Some(ch) => escape_into(&mut out, ch),
        // A lone surrogate.
        None => {
            let _ = write!(out, "\\u{c:04x}");
        }
    }
    out.push('\'');
    out
}

/// `0x1f`, `-0x1`, with a suffix (writeIntegralValue).
fn integral(v: i64, suffix: Option<char>) -> String {
    let mut s = if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    };
    if let Some(c) = suffix {
        s.push(c);
    }
    s
}

/// A literal as baksmali writes it (writeSignedIntOrLongTo): hex, with `L`
/// only past the int range.
fn signed_int_or_long(v: i64) -> String {
    let wide = v < i64::from(i32::MIN) || v > i64::from(i32::MAX);
    integral(v, wide.then_some('L'))
}

/// `    # 1.5f` when the int looks like a float (writeCommentIfLikelyFloat).
fn float_comment(v: i32) -> String {
    if !is_likely_float(v) {
        return String::new();
    }
    let f = f32::from_bits(v as u32);
    let text = if f == f32::INFINITY {
        "Float.POSITIVE_INFINITY".to_string()
    } else if f == f32::NEG_INFINITY {
        "Float.NEGATIVE_INFINITY".to_string()
    } else if f.is_nan() {
        "Float.NaN".to_string()
    } else if f == f32::MAX {
        "Float.MAX_VALUE".to_string()
    } else if f == std::f32::consts::PI {
        "(float)Math.PI".to_string()
    } else if f == std::f32::consts::E {
        "(float)Math.E".to_string()
    } else {
        format!("{}f", java_float(f))
    };
    format!("    # {text}")
}

/// `    # 2.5` when the long looks like a double
/// (writeCommentIfLikelyDouble).
fn double_comment(v: i64) -> String {
    if !is_likely_double(v) {
        return String::new();
    }
    let d = f64::from_bits(v as u64);
    let text = if d == f64::INFINITY {
        "Double.POSITIVE_INFINITY".to_string()
    } else if d == f64::NEG_INFINITY {
        "Double.NEGATIVE_INFINITY".to_string()
    } else if d.is_nan() {
        "Double.NaN".to_string()
    } else if d == f64::MAX {
        "Double.MAX_VALUE".to_string()
    } else if d == std::f64::consts::PI {
        "Math.PI".to_string()
    } else if d == std::f64::consts::E {
        "Math.E".to_string()
    } else {
        java_double(d)
    };
    format!("    # {text}")
}

/// dexlib2's NumberUtils.isLikelyFloat.
fn is_likely_float(v: i32) -> bool {
    const NAMED: [u32; 4] = [0x7fc0_0000, 0x7f7f_ffff, 0x4049_0fdb, 0x402d_f854];
    if NAMED.contains(&(v as u32)) {
        return true;
    }
    if v == i32::MAX || v == i32::MIN {
        return false;
    }
    let package = v >> 24;
    let ty = (v >> 16) & 0xff;
    let id = v & 0xffff;
    if (package == 0x7f || package == 1) && ty < 0x1f && id < 0xfff {
        return false;
    }
    let f = f32::from_bits(v as u32);
    if f.is_nan() {
        return false;
    }
    shorter_as_float(&int_sci(i64::from(v)), &fp_sci(f64::from(f)))
}

/// dexlib2's NumberUtils.isLikelyDouble.
fn is_likely_double(v: i64) -> bool {
    const NAMED: [u64; 4] = [
        0x7ff8_0000_0000_0000,
        0x7fef_ffff_ffff_ffff,
        0x4009_21fb_5444_2d18,
        0x4005_bf0a_8b14_5769,
    ];
    if NAMED.contains(&(v as u64)) {
        return true;
    }
    if v == i64::MAX || v == i64::MIN {
        return false;
    }
    let d = f64::from_bits(v as u64);
    if d.is_nan() {
        return false;
    }
    shorter_as_float(&int_sci(v), &fp_sci(d))
}

/// Whether the float form, with small imprecision near the end of its
/// mantissa stripped, is shorter than the integer form (the integer wins a
/// tie).
fn shorter_as_float(as_int: &str, as_float: &str) -> bool {
    let find = |s: &str, pat: &str| s.find(pat).map_or(-1, |i| i as i64);
    let point = find(as_float, ".");
    let exp = find(as_float, "E");
    let cut = |at: i64| -> Option<String> {
        let at = usize::try_from(at).ok()?;
        let e = usize::try_from(exp).ok()?;
        Some(format!("{}{}", as_float.get(..at)?, as_float.get(e..)?))
    };
    let zeros = find(as_float, "000");
    let stripped = if zeros > point && zeros < exp {
        cut(zeros)
    } else {
        let nines = find(as_float, "999");
        if nines > point && nines < exp {
            cut(nines)
        } else {
            None
        }
    };
    let len = stripped.map_or(as_float.chars().count(), |s| s.chars().count());
    len < as_int.chars().count()
}

/// Java's `DecimalFormat("0.####################E0")` of an integer.
fn int_sci(v: i64) -> String {
    let digits = v.unsigned_abs().to_string();
    sci_text(v < 0, &digits, digits.len() as i64 - 1)
}

/// Java's `DecimalFormat("0.####################E0")` of a double
/// (shortest digits; `∞` for an infinity, as Java writes it).
fn fp_sci(d: f64) -> String {
    if d.is_infinite() {
        return if d < 0.0 { "-\u{221e}" } else { "\u{221e}" }.to_string();
    }
    if d == 0.0 {
        return if d.is_sign_negative() { "-0E0" } else { "0E0" }.to_string();
    }
    let (digits, exp) = shortest(&format!("{:e}", d.abs()));
    sci_text(d < 0.0, &digits, exp)
}

/// `d.dddEn` from significant digits and the exponent of the first.
fn sci_text(negative: bool, digits: &str, exp: i64) -> String {
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let mut s = String::new();
    if negative {
        s.push('-');
    }
    let mut chars = digits.chars();
    if let Some(first) = chars.next() {
        s.push(first);
    }
    let rest = chars.as_str();
    if !rest.is_empty() {
        s.push('.');
        s.push_str(rest);
    }
    let _ = write!(s, "E{exp}");
    s
}

/// The significant digits and exponent of Rust's `{:e}` text
/// (`3.1415927e0`).
fn shortest(sci: &str) -> (String, i64) {
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci, "0"));
    let digits = mantissa.chars().filter(char::is_ascii_digit).collect();
    (digits, exp.parse().unwrap_or(0))
}

/// Java's `Float.toString`.
pub(super) fn java_float(f: f32) -> String {
    java_fp(f64::from(f), || format!("{:e}", f.abs()))
}

/// Java's `Double.toString`.
pub(super) fn java_double(d: f64) -> String {
    java_fp(d, || format!("{:e}", d.abs()))
}

/// Java's floating-point text: `NaN`, `Infinity`, plain decimal from 10⁻³
/// up to 10⁷ (at least one fraction digit), scientific (`1.0E7`)
/// otherwise; `sci` gives the shortest digits of the absolute value.
fn java_fp(v: f64, sci: impl FnOnce() -> String) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v < 0.0 { "-Infinity" } else { "Infinity" }.to_string();
    }
    let sign = if v.is_sign_negative() { "-" } else { "" };
    if v == 0.0 {
        return format!("{sign}0.0");
    }
    let (digits, exp) = shortest(&sci());
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    if (-3..7).contains(&exp) {
        if exp >= 0 {
            let int_len = usize::try_from(exp).unwrap_or(0).saturating_add(1);
            let int: String = digits
                .chars()
                .chain(std::iter::repeat('0'))
                .take(int_len)
                .collect();
            let frac = digits
                .get(int_len..)
                .filter(|f| !f.is_empty())
                .unwrap_or("0");
            format!("{sign}{int}.{frac}")
        } else {
            let zeros = usize::try_from(-exp - 1).unwrap_or(0);
            format!("{sign}0.{}{digits}", "0".repeat(zeros))
        }
    } else {
        let mut chars = digits.chars();
        let first = chars.next().unwrap_or('0');
        let rest = chars.as_str();
        let rest = if rest.is_empty() { "0" } else { rest };
        format!("{sign}{first}.{rest}E{exp}")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::dex::model::tests::for_each_random_dex;
    use crate::dex::testdex::{
        ClassSpec, CodeSpec, DexSpec, HandlerSpec, MethodSpec, ProtoSpec, TrySpec, uleb,
    };
    use crate::dex::{MAX_XREF_RESULTS, XrefTarget, build_xrefs, parse_dex};

    /// Builds a DEX by name, as the xref tests do: strings, types, protos,
    /// fields and methods are added on first use.
    #[derive(Default)]
    pub(crate) struct B {
        pub(crate) spec: DexSpec,
    }

    fn shorty_char(desc: &str) -> char {
        match desc.chars().next().unwrap() {
            '[' => 'L',
            c => c,
        }
    }

    impl B {
        pub(crate) fn s(&mut self, text: &str) -> u32 {
            if let Some(i) = self.spec.strings.iter().position(|x| x == text) {
                return i as u32;
            }
            self.spec.strings.push(text.to_string());
            (self.spec.strings.len() - 1) as u32
        }

        pub(crate) fn t(&mut self, desc: &str) -> u32 {
            let s = self.s(desc);
            if let Some(i) = self.spec.types.iter().position(|x| *x == s) {
                return i as u32;
            }
            self.spec.types.push(s);
            (self.spec.types.len() - 1) as u32
        }

        pub(crate) fn proto(&mut self, ret: &str, params: &[&str]) -> u32 {
            let mut shorty = String::new();
            shorty.push(shorty_char(ret));
            for p in params {
                shorty.push(shorty_char(p));
            }
            let spec = ProtoSpec {
                shorty: self.s(&shorty),
                ret: self.t(ret),
                params: params.iter().map(|p| self.t(p) as u16).collect(),
            };
            self.spec.protos.push(spec);
            (self.spec.protos.len() - 1) as u32
        }

        pub(crate) fn m(&mut self, class: &str, name: &str, ret: &str, params: &[&str]) -> u32 {
            let c = self.t(class) as u16;
            let p = self.proto(ret, params) as u16;
            let n = self.s(name);
            self.spec.methods.push((c, p, n));
            (self.spec.methods.len() - 1) as u32
        }

        pub(crate) fn f(&mut self, class: &str, name: &str, ty: &str) -> u32 {
            let c = self.t(class) as u16;
            let t = self.t(ty) as u16;
            let n = self.s(name);
            self.spec.fields.push((c, t, n));
            (self.spec.fields.len() - 1) as u32
        }

        /// A class `desc` with these methods.
        pub(crate) fn class(
            &mut self,
            desc: &str,
            direct: Vec<MethodSpec>,
            virtuals: Vec<MethodSpec>,
        ) {
            let class = self.t(desc);
            self.spec.classes.push(ClassSpec {
                class,
                direct_methods: direct,
                virtual_methods: virtuals,
                ..ClassSpec::default()
            });
        }

        pub(crate) fn dex(&self) -> Dex {
            let mut all = parse_dex(Arc::from(self.spec.write())).unwrap();
            assert_eq!(all.len(), 1);
            all.pop().unwrap()
        }
    }

    pub(crate) fn code(registers: u16, ins: u16, insns: Vec<u16>) -> CodeSpec {
        CodeSpec {
            registers,
            ins,
            outs: registers,
            insns,
            ..CodeSpec::default()
        }
    }

    pub(crate) fn method(m: u32, access: u32, code: Option<CodeSpec>) -> MethodSpec {
        MethodSpec {
            method: m,
            access,
            code,
        }
    }

    /// Checks what every result must hold: one `LineInfo` per line, plain
    /// printable ASCII (and the cut line's `…`) only, within the cap.
    pub(crate) fn check(out: &SmaliText) {
        assert_eq!(out.lines.len(), out.text.lines().count(), "line infos");
        assert!(out.text.is_empty() || out.text.ends_with('\n'));
        for c in out.text.chars() {
            assert!(
                c == '\n' || (' '..='~').contains(&c) || c == '…',
                "raw character {:?} in the text",
                c
            );
        }
        assert!(out.text.len() <= MAX_SMALI_BYTES);
    }

    fn golden(out: &SmaliText, expected: &str) {
        check(out);
        if out.text != expected {
            panic!(
                "smali differs from the golden file\n--- got ---\n{}\n--- expected ---\n{}",
                out.text, expected
            );
        }
    }

    /// One class holding one method; the method printed.
    fn one_method_smali(mut b: B, m: MethodSpec, is_virtual: bool) -> SmaliText {
        let class_desc = {
            let id = b.spec.methods[m.method as usize].0;
            b.spec.strings[b.spec.types[id as usize] as usize].clone()
        };
        let (d, v) = if is_virtual {
            (vec![], vec![m])
        } else {
            (vec![m], vec![])
        };
        b.class(&class_desc, d, v);
        let dex = b.dex();
        let pos = if is_virtual {
            MethodPos::Virtual(0)
        } else {
            MethodPos::Direct(0)
        };
        let out = method_smali(&dex, 0, pos);
        check(&out);
        out
    }

    #[test]
    fn class_header_fields_and_static_values() {
        let mut b = B::default();
        let demo = "Lcom/example/Demo;";
        let class = b.t(demo);
        let obj = b.t("Ljava/lang/Object;");
        let runnable = b.t("Ljava/lang/Runnable;");
        let ser = b.t("Ljava/io/Serializable;");
        let src = b.s("Demo.java");
        let text = b.s("hi\n\"it's\"");
        let mut statics = Vec::new();
        for (name, ty, access) in [
            ("A", "I", 0x19),
            ("B", "J", 0xa),
            ("C", "Ljava/lang/String;", 0x8),
            ("D", "B", 0x8),
            ("E", "S", 0x8),
            ("F", "C", 0x8),
            ("G", "Z", 0x8),
            ("H", "F", 0x8),
            ("I", "D", 0x8),
            ("J", "[I", 0x8),
            ("K", "Ljava/lang/Class;", 0x8),
            ("L", "Ljava/lang/Object;", 0x8),
            ("M", "I", 0x8),
        ] {
            statics.push((b.f(demo, name, ty), access));
        }
        let x = b.f(demo, "x", "I");
        let y = b.f(demo, "y", "Ljava/lang/String;");
        let init = b.m(demo, "<init>", "V", &[]);
        let obj_init = b.m("Ljava/lang/Object;", "<init>", "V", &[]);
        let run = b.m(demo, "run", "V", &[]);
        let mut values = uleb(12);
        values.extend([0x04, 0x07]); // Int 7
        values.extend([0x06, 0xfe]); // Long -2
        values.extend([0x17, text as u8]); // String
        values.extend([0x00, 0xff]); // Byte -1
        values.extend([0x22, 0x00, 0x01]); // Short 0x100
        values.extend([0x03, 0x61]); // Char 'a'
        values.extend([0x3f]); // Boolean true
        values.extend([0x70, 0x00, 0x00, 0xc0, 0x3f]); // Float 1.5
        values.extend([0xf1, 0, 0, 0, 0, 0, 0, 0x04, 0x40]); // Double 2.5
        values.extend([0x1c, 0x02, 0x04, 0x01, 0x04, 0x02]); // Array {1, 2}
        values.extend([0x18, obj as u8]); // Type
        values.extend([0x1e]); // Null
        b.spec.classes.push(ClassSpec {
            class,
            access: 0x11,
            superclass: obj,
            interfaces: vec![runnable as u16, ser as u16],
            source_file: src,
            static_fields: statics,
            instance_fields: vec![(x, 0x2), (y, 0x44)],
            direct_methods: vec![method(
                init,
                0x1_0001,
                Some(code(1, 1, vec![0x1070, obj_init as u16, 0x0000, 0x000e])),
            )],
            virtual_methods: vec![method(run, 0x101, None)],
            static_values: Some(values),
            ..ClassSpec::default()
        });
        let dex = b.dex();
        let out = class_smali(&dex, 0, 0..MAX_METHODS_PER_REQUEST);
        golden(&out, include_str!("fixtures/class_header.smali"));
        assert!(!out.more_methods);
        // Header lines link to their classes, fields to their keys.
        let link_of = |line: &str| {
            let i = out.text.lines().position(|l| l == line).unwrap();
            out.lines[i].link.clone()
        };
        assert_eq!(
            link_of(".super Ljava/lang/Object;"),
            Some(LinkTarget::Class("Ljava/lang/Object;".into()))
        );
        assert_eq!(
            link_of(".field private x:I"),
            Some(LinkTarget::Field("Lcom/example/Demo;->x:I".into()))
        );
        assert_eq!(
            link_of(".method public native run()V"),
            Some(LinkTarget::Method("Lcom/example/Demo;->run()V".into()))
        );
    }

    #[test]
    fn method_with_try_catch_labels() {
        let mut b = B::default();
        let t = "Lcom/example/T;";
        let a = b.m(t, "a", "V", &[]);
        let work = b.m(t, "work", "I", &["I"]);
        let exc = b.t("Ljava/lang/Exception;");
        let rte = b.t("Ljava/lang/RuntimeException;");
        let insns = vec![
            0x0338, 0x0009, // if-eqz p1, +9
            0x106e, a as u16, 0x0002, // invoke-virtual {p0}
            0x1012, // const/4 v0, 1
            0x0428, // goto +4
            0x010d, // move-exception v1
            0x0127, // throw v1
            0x0012, // const/4 v0, 0
            0x000f, // return v0
        ];
        let spec = CodeSpec {
            tries: vec![
                TrySpec {
                    start: 2,
                    count: 3,
                    handler: 0,
                },
                TrySpec {
                    start: 5,
                    count: 2,
                    handler: 1,
                },
            ],
            handlers: vec![
                HandlerSpec {
                    catches: vec![(exc, 7)],
                    catch_all: Some(9),
                },
                HandlerSpec {
                    catches: vec![(rte, 7)],
                    catch_all: None,
                },
            ],
            ..code(4, 2, insns)
        };
        let out = one_method_smali(b, method(work, 1, Some(spec)), true);
        golden(&out, include_str!("fixtures/try_catch.smali"));
        // A branch links to its label's offset.
        let i = out
            .text
            .lines()
            .position(|l| l == "    goto :goto_0")
            .unwrap();
        assert_eq!(out.lines[i].link, Some(LinkTarget::Label(10)));
        assert_eq!(out.lines[i].offset, Some(6));
        assert_eq!(out.lines[i].method, Some(0));
    }

    #[test]
    fn packed_and_sparse_switch_labels() {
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
        let out = one_method_smali(b, method(sw, 9, Some(code(2, 1, insns))), false);
        golden(&out, include_str!("fixtures/switches.smali"));
    }

    #[test]
    fn fill_array_data() {
        let mut b = B::default();
        let arr = b.m("Lcom/example/A;", "arr", "V", &[]);
        let ti = b.t("[I") as u16;
        let tb = b.t("[B") as u16;
        let insns = vec![
            0x3012, // const/4 v0, 3
            0x0023, ti, // new-array v0, v0, [I
            0x0026, 11, 0,      // fill-array-data v0, +11
            0x2112, // const/4 v1, 2
            0x1123, tb, // new-array v1, v1, [B
            0x0126, 15, 0,      // fill-array-data v1, +15
            0x000e, // return-void
            0x0000, // nop
            0x0300, 4, 3, 0, 1, 0, 0, 0x3fc0, 0xffff, 0xffff, // int payload at 14
            0x0300, 1, 2, 0, 0x05ff, // byte payload at 24
        ];
        let out = one_method_smali(b, method(arr, 9, Some(code(2, 0, insns))), false);
        golden(&out, include_str!("fixtures/fill_array.smali"));
    }

    #[test]
    fn invoke_range_and_custom_and_polymorphic() {
        let mut b = B::default();
        b.spec.version = 39;
        let three = b.m("Lcom/example/C;", "three", "V", &["I", "I", "I"]);
        let bs = b.m(
            "Lcom/example/Boot;",
            "bs",
            "Ljava/lang/invoke/CallSite;",
            &[
                "Ljava/lang/invoke/MethodHandles$Lookup;",
                "Ljava/lang/String;",
                "Ljava/lang/invoke/MethodType;",
                "I",
            ],
        );
        let invoke = b.m(
            "Ljava/lang/invoke/MethodHandle;",
            "invoke",
            "Ljava/lang/Object;",
            &["[Ljava/lang/Object;"],
        );
        let p_iv = b.proto("V", &["I"]);
        let calls = b.m(
            "Lcom/example/X;",
            "calls",
            "V",
            &["Ljava/lang/invoke/MethodHandle;"],
        );
        let apply = b.s("apply");
        b.spec.method_handles = vec![(4, bs as u16), (4, three as u16)];
        b.spec.call_sites = vec![vec![
            4,
            0x16,
            0x00, // MethodHandle 0
            0x17,
            apply as u8, // String "apply"
            0x15,
            p_iv as u8, // MethodType (I)V
            0x04,
            0x07, // Int 7
        ]];
        let insns = vec![
            0x0377,
            three as u16,
            0x0000, // invoke-static/range {v0 .. v2}
            0x10fc,
            0,
            0x0000, // invoke-custom {v0}, call_site_0
            0x20fa,
            invoke as u16,
            0x0005,
            p_iv as u16, // invoke-polymorphic {p0, v0}
            0x01fb,
            invoke as u16,
            0x0005,
            p_iv as u16, // invoke-polymorphic/range {p0 .. p0}
            0x02fd,
            0,
            0x0001, // invoke-custom/range {v1 .. v2}
            0x00fe,
            1, // const-method-handle v0, 1
            0x00ff,
            p_iv as u16, // const-method-type v0, (I)V
            0x000e,      // return-void
        ];
        let out = one_method_smali(b, method(calls, 9, Some(code(6, 1, insns))), false);
        golden(&out, include_str!("fixtures/invokes.smali"));
    }

    fn quoted_text(s: &str) -> String {
        let mut t = Text::new(usize::MAX);
        quoted(&mut t, s);
        t.s
    }

    #[test]
    fn names_double_a_backslash() {
        // `é` typed in a name must not read like an escaped `é`.
        let mut t = Text::new(usize::MAX);
        type_text(&mut t, "Lcom/x/A\\u00e9;");
        assert_eq!(t.s, "Lcom/x/A\\\\u00e9;");
        let mut t = Text::new(usize::MAX);
        type_text(&mut t, "Lcom/x/A\u{e9};");
        assert_eq!(t.s, "Lcom/x/A\\u00e9;");
    }

    #[test]
    fn string_escapes_match_baksmali() {
        // StringUtils/DexFormattedWriter.writeQuotedString: printable ASCII
        // as is with \' \" \\ escaped, \n \r \t, everything else (controls,
        // bidi marks, non-ASCII, each UTF-16 unit of a surrogate pair) as
        // \uXXXX in lowercase hex.
        assert_eq!(
            quoted_text("a\n\t\r\"'\\é\u{202e}\u{1F600}\u{0}\u{7f}~"),
            "\"a\\n\\t\\r\\\"\\'\\\\\\u00e9\\u202e\\ud83d\\ude00\\u0000\\u007f~\""
        );
        // Through a method: a const-string, a name and a type with
        // characters outside printable ASCII.
        let mut b = B::default();
        let s = b.s("x\u{202e}y\n");
        let m = b.m("Lcom/ex\u{e4}mple/T;", "f\u{0}n", "V", &["Lmy class;"]);
        let insns = vec![0x001a, s as u16, 0x000e];
        let out = one_method_smali(b, method(m, 9, Some(code(2, 1, insns))), false);
        assert!(
            out.text
                .starts_with(".method public static f\\u0000n(L`my class`;)V\n"),
            "{}",
            out.text
        );
        assert!(
            out.text.contains("    const-string v0, \"x\\u202ey\\n\"\n"),
            "{}",
            out.text
        );
        // The link keeps the raw string, for the xref query.
        let i = out
            .text
            .lines()
            .position(|l| l.contains("const-string"))
            .unwrap();
        assert_eq!(
            out.lines[i].link,
            Some(LinkTarget::Str("x\u{202e}y\n".into()))
        );
        // A method key keeps its raw name too.
        assert_eq!(
            out.lines[0].link,
            Some(LinkTarget::Method(
                "Lcom/ex\u{e4}mple/T;->f\u{0}n(Lmy class;)V".into()
            ))
        );
    }

    #[test]
    fn float_and_wide_literal_forms() {
        // Java's Float.toString and Double.toString.
        assert_eq!(java_float(1.5), "1.5");
        assert_eq!(java_float(100.0), "100.0");
        assert_eq!(java_float(0.001), "0.001");
        assert_eq!(java_float(1.0e7), "1.0E7");
        assert_eq!(java_float(1.0e-4), "1.0E-4");
        assert_eq!(java_float(-2.5e-10), "-2.5E-10");
        assert_eq!(java_float(std::f32::consts::PI), "3.1415927");
        assert_eq!(java_float(0.0), "0.0");
        assert_eq!(java_float(-0.0), "-0.0");
        assert_eq!(java_double(1.234e10), "1.234E10");
        assert_eq!(java_double(123456.789), "123456.789");
        assert_eq!(java_double(0.1), "0.1");

        let mut b = B::default();
        let m = b.m("Lcom/example/F;", "lits", "V", &[]);
        let insns = vec![
            0x0015, 0x3fc0, // const/high16 v0, 0x3fc00000 (1.5f)
            0x0014, 0x0fdb, 0x4049, // const v0, (float)Math.PI
            0x0013, 0x0064, // const/16 v0, 100
            0x0014, 0x0001, 0x7f01, // const v0, 0x7f010001 (a resource id)
            0x8012, // const/4 v0, -8
            0x0019, 0x4004, // const-wide/high16 v0, 2.5
            0x0018, 0x2d18, 0x5444, 0x21fb, 0x4009, // const-wide v0, Math.PI
            0x0016, 0xffff, // const-wide/16 v0, -1
            0x0017, 0x0000, 0x8000, // const-wide/32 v0, Integer.MIN_VALUE
            0x0018, 0, 0, 0, 0x8000, // const-wide v0, Long.MIN_VALUE
            0x000e,
        ];
        let out = one_method_smali(b, method(m, 9, Some(code(2, 0, insns))), false);
        for line in [
            "    const/high16 v0, 0x3fc00000    # 1.5f\n",
            // baksmali names the float nearest pi (InstructionMethodItem
            // .writeCommentIfLikelyFloat).
            "    const v0, 0x40490fdb    # (float)Math.PI\n",
            "    const/16 v0, 0x64\n",
            "    const v0, 0x7f010001\n",
            "    const/4 v0, -0x8\n",
            "    const-wide/high16 v0, 0x4004000000000000L    # 2.5\n",
            "    const-wide v0, 0x400921fb54442d18L    # Math.PI\n",
            "    const-wide/16 v0, -0x1\n",
            "    const-wide/32 v0, -0x80000000\n",
            "    const-wide v0, -0x8000000000000000L\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
    }

    #[test]
    fn p_registers_from_ins() {
        let mut b = B::default();
        let m = b.m("Lcom/example/P;", "f", "V", &["I", "I"]);
        let callee = b.m("Lcom/example/P;", "g", "V", &["I", "I"]);
        let insns = vec![
            0x3201, // move v2, v3
            0x0277,
            callee as u16,
            0x0003, // invoke-static/range {v3 .. v4}
            0x0277,
            callee as u16,
            0x0002, // invoke-static/range {v2 .. v3}
            0x000e,
        ];
        let out = one_method_smali(b, method(m, 9, Some(code(5, 2, insns))), false);
        for line in [
            "    .locals 3\n",
            "    move v2, p0\n",
            "    invoke-static/range {p0 .. p1}, Lcom/example/P;->g(II)V\n",
            "    invoke-static/range {v2 .. v3}, Lcom/example/P;->g(II)V\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
        // More ins than registers: no p-registers, and `.registers`.
        let mut b = B::default();
        let m = b.m("Lcom/example/P;", "f", "V", &["I", "I"]);
        let out = one_method_smali(
            b,
            method(m, 9, Some(code(2, 3, vec![0x1001, 0x000e]))),
            false,
        );
        assert!(out.text.contains("    .registers 2\n"), "{}", out.text);
        assert!(out.text.contains("    move v0, v1\n"), "{}", out.text);
    }

    #[test]
    fn line_directives_from_debug_info() {
        let mut b = B::default();
        let m = b.m("Lcom/example/L;", "f", "V", &["I"]);
        let name = b.s("count");
        let mut debug = uleb(10);
        debug.extend(uleb(1));
        debug.extend(uleb(name + 1));
        debug.extend([0x0e, 0x2e, 0x00]);
        let spec = CodeSpec {
            debug: Some(debug),
            ..code(2, 2, vec![0x0000, 0x0000, 0x000e])
        };
        let out = one_method_smali(b, method(m, 1, Some(spec)), true);
        assert_eq!(
            out.text,
            ".method public f(I)V\n    .locals 0\n    .param p1, \"count\"    # I\n\n    .line 10\n    nop\n\n    nop\n\n    .line 12\n    return-void\n.end method\n"
        );
    }

    #[test]
    fn annotations_comment_present() {
        let mut b = B::default();
        let m = b.m("Lcom/example/N;", "f", "V", &[]);
        let name = b.s("tmp");
        let ty = b.t("I");
        // A start-local entry: register 0, its name and type.
        let mut debug = uleb(1);
        debug.extend(uleb(0));
        debug.push(0x03);
        debug.extend(uleb(0));
        debug.extend(uleb(name + 1));
        debug.extend(uleb(ty + 1));
        debug.push(0x00);
        let spec = CodeSpec {
            debug: Some(debug),
            ..code(1, 0, vec![0x000e])
        };
        let class = b.t("Lcom/example/N;");
        b.spec.classes.push(ClassSpec {
            class,
            annotations_off: 0x10,
            direct_methods: vec![method(m, 9, Some(spec))],
            ..ClassSpec::default()
        });
        let dex = b.dex();
        let class_text = class_smali(&dex, 0, 0..1);
        check(&class_text);
        assert!(
            class_text
                .text
                .contains(".class public Lcom/example/N;\n\n\n# annotations not shown\n"),
            "{}",
            class_text.text
        );
        let method_text = method_smali(&dex, 0, MethodPos::Direct(0));
        check(&method_text);
        assert!(
            method_text.text.starts_with(
                ".method public static f()V\n    .locals 1\n    # annotations not shown\n\n"
            ),
            "{}",
            method_text.text
        );
        // No annotations and no locals: no comment.
        let mut b = B::default();
        let m = b.m("Lcom/example/N;", "f", "V", &[]);
        let out = one_method_smali(b, method(m, 9, Some(code(1, 0, vec![0x000e]))), false);
        assert!(!out.text.contains(ANNOTATIONS_NOT_SHOWN), "{}", out.text);
    }

    #[test]
    fn bad_index_in_smali_is_a_comment() {
        let mut b = B::default();
        b.spec.version = 38;
        let m = b.m("Lcom/example/Bad;", "f", "V", &[]);
        let insns = vec![
            0x001a, 0x0999, // const-string v0, string 0x999
            0x0071, 0x0777, 0x0000, // invoke-static {}, method 0x777
            0x0060, 0x0555, // sget v0, field 0x555
            0x0022, 0x0444, // new-instance v0, type 0x444
            0x00fc, 0x0003, 0x0000, // invoke-custom {}, call site 3
            0x00fe, 0x0002, // const-method-handle v0, 2
            0x000e,
        ];
        let out = one_method_smali(b, method(m, 9, Some(code(1, 0, insns))), false);
        for line in [
            "    const-string v0, # bad string index 0x999\n",
            "    invoke-static {}, # bad method index 0x777\n",
            "    sget v0, # bad field index 0x555\n",
            "    new-instance v0, # bad type index 0x444\n",
            "    invoke-custom {}, # bad call site index 0x3\n",
            "    const-method-handle v0, # bad method handle index 0x2\n",
            "    return-void\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
        // Bad lines have no link.
        for (line, info) in out.text.lines().zip(&out.lines) {
            if line.contains("# bad") {
                assert_eq!(info.link, None, "{line}");
            }
        }
        // A class index or a method position past the table.
        let dex = {
            let mut b = B::default();
            b.class("Lcom/example/Bad;", vec![], vec![]);
            b.dex()
        };
        let out = class_smali(&dex, 7, 0..1);
        check(&out);
        assert_eq!(out.text, "# bad class index 0x7\n");
        let out = method_smali(&dex, 0, MethodPos::Virtual(3));
        check(&out);
        assert_eq!(out.text, "# no method at this position\n");
    }

    #[test]
    fn invalid_targets_print_offsets() {
        let mut b = B::default();
        let m = b.m("Lcom/example/J;", "f", "V", &[]);
        let insns = vec![
            0x002b, 100, 0,      // packed-switch v0, +100: past the end
            0x3228, // goto +50: past the end
            0x000e, // return-void
            0x0000, // nop (pads the dead payload to an even unit)
            0x0100, 1, 0, 0, 1, 0, // a packed payload no switch names
        ];
        let out = one_method_smali(b, method(m, 9, Some(code(1, 0, insns))), false);
        for line in [
            "    # invalid payload reference\n",
            "    #packed-switch v0, +100\n",
            "    goto +50    # branch target outside the method\n",
            "    #.packed-switch 0x0\n",
            "        #+1\n",
            "    #.end packed-switch\n",
        ] {
            assert!(out.text.contains(line), "missing {line:?} in\n{}", out.text);
        }
    }

    #[test]
    fn method_range_pages_with_more() {
        let mut b = B::default();
        let methods: Vec<MethodSpec> = (0..70)
            .map(|i| {
                let m = b.m("Lcom/example/Many;", &format!("m{i:02}"), "V", &[]);
                method(m, 0x401, None)
            })
            .collect();
        b.class("Lcom/example/Many;", vec![], methods);
        let dex = b.dex();
        let first = class_smali(&dex, 0, 0..1000);
        check(&first);
        assert!(first.more_methods);
        assert_eq!(
            first.text.matches(".method ").count(),
            MAX_METHODS_PER_REQUEST
        );
        assert!(first.text.contains("m63()V") && !first.text.contains("m64()V"));
        let second = class_smali(&dex, 0, 64..128);
        check(&second);
        assert!(!second.more_methods);
        assert_eq!(second.text.matches(".method ").count(), 6);
        assert!(second.text.contains("m64()V") && second.text.contains("m69()V"));
        // A range past the end prints the header and no method.
        let none = class_smali(&dex, 0, 500..600);
        check(&none);
        assert!(!none.more_methods);
        assert_eq!(none.text.matches(".method ").count(), 0);
        assert!(none.text.starts_with(".class public Lcom/example/Many;\n"));
        // Lines of a method carry its position in the class.
        let i = second
            .text
            .lines()
            .position(|l| l.contains("m65()V"))
            .unwrap();
        assert_eq!(second.lines[i].method, Some(65));
    }

    #[test]
    fn output_cut_at_4_mib() {
        let mut b = B::default();
        let big: String = std::iter::repeat_n('\u{e9}', 65_000).collect();
        let s = b.s(&big);
        let m = b.m("Lcom/example/Big;", "f", "V", &[]);
        let mut insns = Vec::new();
        for _ in 0..12 {
            insns.extend([0x001a, s as u16]);
        }
        insns.push(0x000e);
        let out = one_method_smali(b, method(m, 9, Some(code(1, 0, insns))), false);
        assert!(out.text.ends_with(&format!("{CUT_LINE}\n")), "no cut line");
        // Each line is 390,002 bytes of escapes plus its 130,000-byte
        // string key (string links go up to T5's string limit): eight fit,
        // the ninth has no room left, then the cut line.
        let links: Vec<usize> = out
            .lines
            .iter()
            .filter_map(|l| match &l.link {
                Some(LinkTarget::Str(k)) => Some(k.len()),
                _ => None,
            })
            .collect();
        assert_eq!(links, vec![130_000; 8]);
        let total = out.text.len() + links.iter().sum::<usize>();
        assert!(total <= MAX_SMALI_BYTES);
        assert!(total > MAX_SMALI_BYTES - 530_000);
        assert_eq!(out.text.matches("const-string").count(), 8);
        assert!(!out.text.contains(".end method"));
    }

    #[test]
    fn long_string_still_links() {
        // The longest string a DEX holds (65,536 UTF-16 units, three bytes
        // each in UTF-8) is within T5's string key limit: it links.
        let mut b = B::default();
        let long: String = std::iter::repeat_n('\u{4e2d}', 65_536).collect();
        let s = b.s(&long);
        let m = b.m("Lcom/example/L;", "f", "V", &[]);
        let insns = vec![0x001a, s as u16, 0x000e];
        let out = one_method_smali(b, method(m, 9, Some(code(1, 0, insns))), false);
        let i = out
            .text
            .lines()
            .position(|l| l.contains("const-string"))
            .unwrap();
        assert_eq!(out.lines[i].link, Some(LinkTarget::Str(long.clone())));
        assert!(long.len() <= MAX_STR_KEY_TEXT);
        // Other keys keep the 4 KiB cap (`cut_key_gives_no_link`).
        const { assert!(MAX_KEY_TEXT < MAX_STR_KEY_TEXT) };
    }

    #[test]
    fn repeated_references_to_huge_proto_are_cheap() {
        // 65,535 parameters of an empty descriptor: each prints nothing, so
        // the output cap can't pay for walking them on every reference.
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
        let out = one_method_smali(b, method(run, 9, Some(code(1, 0, insns))), false);
        let elapsed = started.elapsed();
        assert_eq!(
            out.text
                .matches("invoke-static {}, Lcom/example/H;->")
                .count(),
            2_000
        );
        // Each parameter list is walked a bounded number of times per
        // request, not once per reference.
        let steps = PARAM_STEPS.with(|n| n.get());
        assert!(steps <= 4 * 65_535, "{steps} parameter steps");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        // Every invoke links its method.
        let links = out
            .lines
            .iter()
            .filter(|l| matches!(l.link, Some(LinkTarget::Method(_))) && l.offset.is_some())
            .count();
        assert_eq!(links, 2_000);
    }

    #[test]
    fn link_targets_recorded_for_invokes() {
        let mut b = B::default();
        let target = b.m("Lcom/example/Svc;", "call", "I", &["Ljava/lang/String;"]);
        let fld = b.f("Lcom/example/Svc;", "token", "Ljava/lang/String;");
        let svc = b.t("Lcom/example/Svc;");
        let s = b.s("hello");
        let m = b.m("Lcom/example/Svc;", "run", "V", &[]);
        let insns = vec![
            0x0022,
            svc as u16, // new-instance v0, Lcom/example/Svc;
            0x011a,
            s as u16, // const-string v1, "hello"
            0x2070,
            target as u16,
            0x0010, // invoke-direct {v0, v1}
            0x0154,
            fld as u16, // iget-object v1, v0, token
            0x000e,
        ];
        let out = one_method_smali(b, method(m, 1, Some(code(2, 0, insns))), true);
        let links: Vec<(u32, LinkTarget)> = out
            .lines
            .iter()
            .filter_map(|l| Some((l.offset?, l.link.clone()?)))
            .collect();
        assert_eq!(
            links,
            vec![
                (0, LinkTarget::Class("Lcom/example/Svc;".into())),
                (2, LinkTarget::Str("hello".into())),
                (
                    4,
                    LinkTarget::Method("Lcom/example/Svc;->call(Ljava/lang/String;)I".into())
                ),
                (
                    7,
                    LinkTarget::Field("Lcom/example/Svc;->token:Ljava/lang/String;".into())
                ),
            ]
        );
        // Debug output shows lengths only.
        let dbg = format!("{:?} {:?}", links[1].1, out);
        assert!(!dbg.contains("hello"), "{dbg}");
    }

    #[test]
    fn link_targets_match_xref_keys() {
        let mut b = B::default();
        let callee = b.m("Lcom/example/K;", "callee", "V", &["[I", "J"]);
        let fld = b.f("Lcom/example/K;", "count", "I");
        let elems = b.t("[[Lcom/example/E;");
        let ints = b.t("[I");
        let m = b.m("Lcom/example/K;", "caller", "V", &[]);
        let insns = vec![
            0x0071,
            callee as u16,
            0x0000, // invoke-static {}, callee
            0x0060,
            fld as u16, // sget v0, count
            0x1023,
            elems as u16, // new-array v0, v1, [[Lcom/example/E;
            0x1023,
            ints as u16, // new-array v0, v1, [I
            0x000e,
        ];
        b.class(
            "Lcom/example/K;",
            vec![method(m, 9, Some(code(2, 0, insns)))],
            vec![],
        );
        let dex = b.dex();
        let out = method_smali(&dex, 0, MethodPos::Direct(0));
        check(&out);
        let index = build_xrefs(
            &[("classes.dex".to_string(), &dex)],
            Instant::now() + Duration::from_secs(600),
        );
        let mut asked = 0;
        for info in &out.lines {
            let target = match &info.link {
                Some(LinkTarget::Method(k)) if info.offset.is_some() => {
                    XrefTarget::Method(k.clone())
                }
                Some(LinkTarget::Field(k)) => XrefTarget::Field(k.clone()),
                Some(LinkTarget::Class(k)) => XrefTarget::Class(k.clone()),
                _ => continue,
            };
            let (sites, _) = index.query(&target, MAX_XREF_RESULTS);
            assert_eq!(sites.len(), 1, "{target:?}");
            assert_eq!(sites[0].method, "Lcom/example/K;->caller()V");
            assert_eq!(Some(sites[0].offset), info.offset);
            asked += 1;
        }
        // The callee, the field and the class array's element class (the
        // primitive array has no key, so no link).
        assert_eq!(asked, 3);
        let element = out.lines.iter().find(|l| l.offset == Some(5)).unwrap();
        assert_eq!(
            element.link,
            Some(LinkTarget::Class("Lcom/example/E;".into()))
        );
        let primitive = out.lines.iter().find(|l| l.offset == Some(7)).unwrap();
        assert_eq!(primitive.link, None);
        // The method header's own key answers "Who calls this".
        assert_eq!(
            out.lines[0].link,
            Some(LinkTarget::Method("Lcom/example/K;->caller()V".into()))
        );
    }

    #[test]
    fn huge_proto_text_is_bounded() {
        let mut b = B::default();
        // One type of 65,533 control characters (six bytes each once
        // escaped), named by each of 65,535 parameters: about 25 GB of
        // text if it were built whole.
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
        let class_view = class_smali(&dex, 0, 0..MAX_METHODS_PER_REQUEST);
        let method_view = method_smali(&dex, 0, MethodPos::Direct(1));
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
        check(&class_view);
        check(&method_view);
        // The header is cut while it is built, then the request ends.
        let header = class_view
            .text
            .lines()
            .find(|l| l.starts_with(".method"))
            .unwrap();
        assert!(header.ends_with(CUT_MARK), "{}", &header[..80]);
        assert!(class_view.text.ends_with(&format!("{CUT_LINE}\n")));
        // The invoke naming it is cut too.
        let invoke = method_view
            .text
            .lines()
            .find(|l| l.contains("invoke-static"))
            .unwrap();
        assert!(invoke.ends_with(CUT_MARK));
        // Its key is far past `MAX_KEY_TEXT`: no link.
        for out in [&class_view, &method_view] {
            assert!(
                out.lines
                    .iter()
                    .all(|l| l.link.as_ref().is_none_or(|k| k.len() <= MAX_KEY_TEXT))
            );
        }
    }

    #[test]
    fn cut_key_gives_no_link() {
        let mut b = B::default();
        let long_class = format!("Lcom/example/{};", "a".repeat(MAX_KEY_TEXT));
        let callee = b.m(&long_class, "f", "V", &[]);
        let fld = b.f(&long_class, "g", "I");
        let s = b.s(&"s".repeat(MAX_KEY_TEXT + 1));
        let ty = b.t(&long_class);
        let ok = b.m("Lcom/example/K;", "ok", "V", &[]);
        let m = b.m("Lcom/example/K;", "run", "V", &[]);
        let insns = vec![
            0x0071,
            callee as u16,
            0x0000, // invoke-static {}, callee
            0x0060,
            fld as u16, // sget v0, g
            0x001a,
            s as u16, // const-string v0, "sss…"
            0x0022,
            ty as u16, // new-instance v0, long class
            0x0071,
            ok as u16,
            0x0000, // invoke-static {}, ok
            0x000e,
        ];
        let out = one_method_smali(b, method(m, 9, Some(code(1, 0, insns))), false);
        // The long names fit the request: printed whole, but their keys are
        // past `MAX_KEY_TEXT`, so only `ok` (and the header) link. The
        // string links: string keys go up to `MAX_STR_KEY_TEXT`.
        assert!(!out.text.contains(CUT_MARK));
        assert_eq!(out.text.matches(&long_class).count(), 3);
        let long_string = LinkTarget::Str("s".repeat(MAX_KEY_TEXT + 1));
        let links: Vec<(Option<u32>, &LinkTarget)> = out
            .lines
            .iter()
            .filter_map(|l| l.link.as_ref().map(|k| (l.offset, k)))
            .collect();
        assert_eq!(
            links,
            vec![
                (None, &LinkTarget::Method("Lcom/example/K;->run()V".into())),
                (Some(5), &long_string),
                (
                    Some(9),
                    &LinkTarget::Method("Lcom/example/K;->ok()V".into())
                ),
            ]
        );
    }

    /// A call site array of `n` values: a method handle, then ints.
    fn call_site_array(n: u32) -> Vec<u8> {
        let mut v = uleb(n);
        v.extend([0x16, 0x00]);
        for _ in 1..n {
            v.extend([0x04, 0x07]);
        }
        v
    }

    /// A method of `ids` `invoke-custom {}` instructions, naming call
    /// sites 0 to `ids - 1`.
    fn invoke_custom_method(b: &mut B, ids: u16) -> MethodSpec {
        let m = b.m("Lcom/example/C;", "run", "V", &[]);
        let mut insns = Vec::new();
        for k in 0..ids {
            insns.extend([0x00fc, k, 0x0000]);
        }
        insns.push(0x000e);
        method(m, 9, Some(code(1, 0, insns)))
    }

    #[test]
    fn many_invoke_custom_on_one_call_site_decoded_once() {
        let mut b = B::default();
        b.spec.version = 39;
        let three = b.m("Lcom/example/C;", "three", "V", &["I"]);
        // A linker that isn't invoke-static: bad only once read whole.
        b.spec.method_handles = vec![(5, three as u16)];
        b.spec.call_sites = vec![call_site_array(60_000)];
        b.spec.call_site_ids = vec![0; 300];
        let m = invoke_custom_method(&mut b, 300);
        CALL_SITE_READS.with(|n| n.set(0));
        let started = Instant::now();
        let out = one_method_smali(b, m, false);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(CALL_SITE_READS.with(|n| n.get()), 1);
        assert_eq!(out.text.matches("# bad call site index").count(), 300);
    }

    #[test]
    fn call_site_values_have_a_request_budget() {
        let mut b = B::default();
        b.spec.version = 39;
        let three = b.m("Lcom/example/C;", "three", "V", &["I"]);
        b.spec.method_handles = vec![(5, three as u16)];
        // Two arrays of 40,000 values: the second is past the budget.
        b.spec.call_sites = vec![call_site_array(40_000), call_site_array(40_000)];
        b.spec.call_site_ids = vec![0, 1, 1, 0];
        let m = invoke_custom_method(&mut b, 4);
        CALL_SITE_READS.with(|n| n.set(0));
        let out = one_method_smali(b, m, false);
        assert_eq!(CALL_SITE_READS.with(|n| n.get()), 2);
        let lines: Vec<&str> = out
            .text
            .lines()
            .filter(|l| l.contains("invoke-custom"))
            .collect();
        assert_eq!(lines.len(), 4);
        assert!(
            lines[0].ends_with("# bad call site index 0x0"),
            "{}",
            lines[0]
        );
        assert!(lines[1].ends_with(CALL_SITE_LIMIT), "{}", lines[1]);
        assert!(lines[2].ends_with(CALL_SITE_LIMIT));
        assert!(lines[3].ends_with("# bad call site index 0x3"));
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
                    let out = class_smali(dex, class, 0..MAX_METHODS_PER_REQUEST);
                    check(&out);
                    printed += 1;
                    for i in 0..4 {
                        check(&method_smali(dex, class, MethodPos::Direct(i)));
                        check(&method_smali(dex, class, MethodPos::Virtual(i)));
                    }
                }
            }
        });
        assert!(printed > 500, "{printed}");
    }
}
