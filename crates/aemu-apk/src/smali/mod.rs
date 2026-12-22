//! The smali assembler (M7 F19, D19.2): our own reader of the syntax our
//! printer writes (baksmali/apktool style), the reverse of `dex::smali`.
//! [`parse_class`] reads one class's text into a [`ClassAst`] whose
//! references are symbolic (descriptors, member keys, string contents);
//! [`encode_method`] turns one method into code units, tries, handlers and
//! debug lines once the DEX writer has given every reference its final
//! index through an [`IdResolver`].
//!
//! - **Hostile input:** the text may be pasted from anywhere. It is read
//!   line by line with an explicit stack for nested values (no recursion on
//!   input depth), every count is capped (the `MAX_*` constants), nothing
//!   indexes unchecked and nothing panics.
//! - **Errors** name their line, and the column in their text; their text is
//!   plain (any piece of the input they quote is escaped to printable ASCII
//!   and cut). At most [`MAX_ERRORS`] are returned.
//! - **Checks** (D19.2): register ranges per format, branch offsets in
//!   range (never widened: the user picks `goto/16` or `goto/32`), payload
//!   alignment, `move-result` placement, wide register pairs, try ranges on
//!   instructions, and the class's name unchanged. `const-string` becomes
//!   `const-string/jumbo` when its string index needs it.
//! - **Not read:** annotations (the rebuild keeps the class's own, D19.3),
//!   local-variable entries and the odex-only formats (`*ms`, `*mi`, `*cs`).

mod asm;
mod lexer;
mod parser;

use std::fmt;

pub use asm::encode_method;
pub use parser::parse_class;

use crate::dex::XREF_UNITS_PER_METHOD;

/// Largest text read.
pub const MAX_SMALI_TEXT: usize = 4 << 20;
/// Longest line read, in bytes.
pub const MAX_SMALI_LINE: usize = 64 * 1024;
/// Most code units one method may assemble to, payloads included.
pub const MAX_ASM_UNITS: usize = XREF_UNITS_PER_METHOD;
/// Most registers one method may have.
pub const MAX_ASM_REGISTERS: u32 = 65_535;
/// Most labels one method may define.
pub const MAX_LABELS: usize = 65_536;
/// Longest string literal, in bytes of its text.
pub const MAX_STRING_LITERAL: usize = 64 * 1024;
/// Most methods one class may define.
pub const MAX_CLASS_METHODS: usize = 10_000;
/// Most errors returned; reading stops there.
pub const MAX_ERRORS: usize = 200;
/// Most method body items (instructions, labels, `.line`, `.catch`, …)
/// one class may hold, which bounds the memory a pasted text can take.
pub const MAX_CLASS_ITEMS: usize = 1 << 19;

/// Why a text couldn't be read or assembled: the line (counted from 1) and
/// a plain message, which ends with the column when one is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmaliError {
    pub line: u32,
    pub message: String,
}

impl fmt::Display for SmaliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Line {}: {}", self.line, self.message)
    }
}

/// A class as written: its header, fields and methods. References are
/// symbolic; the DEX writer interns them.
#[derive(Clone, PartialEq)]
pub struct ClassAst {
    pub descriptor: String,
    pub access: u32,
    pub superclass: Option<String>,
    pub source: Option<String>,
    pub interfaces: Vec<String>,
    pub fields: Vec<FieldAst>,
    pub methods: Vec<MethodAst>,
}

impl fmt::Debug for ClassAst {
    // Lengths only: the text holds the app's names and strings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClassAst")
            .field("descriptor", &self.descriptor.len())
            .field("access", &self.access)
            .field("interfaces", &self.interfaces.len())
            .field("fields", &self.fields.len())
            .field("methods", &self.methods.len())
            .finish()
    }
}

/// A field: its flags, name, type and initial value (static fields only,
/// `None` for none), and the line it is on.
#[derive(Clone, PartialEq)]
pub struct FieldAst {
    pub access: u32,
    pub name: String,
    pub ty: String,
    pub value: Option<ValueAst>,
    pub line: u32,
}

impl FieldAst {
    /// `name:type`, raw.
    pub fn key(&self) -> String {
        format!("{}:{}", self.name, self.ty)
    }
}

impl fmt::Debug for FieldAst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldAst")
            .field("access", &self.access)
            .field("name", &self.name.len())
            .field("value", &self.value.is_some())
            .field("line", &self.line)
            .finish()
    }
}

/// An initial value or call site argument, as an `encoded_value` with its
/// references still symbolic. Arrays nest at most `MAX_VALUE_DEPTH` deep.
#[derive(Clone, PartialEq)]
pub enum ValueAst {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    MethodType(ProtoKey),
    MethodHandle(MethodHandleAst),
    String(String),
    Type(String),
    Field(FieldKey),
    Method(MethodKey),
    Enum(FieldKey),
    Array(Vec<ValueAst>),
    Null,
    Boolean(bool),
}

impl fmt::Debug for ValueAst {
    // The kind only: a value can be a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            ValueAst::Byte(_) => "Byte",
            ValueAst::Short(_) => "Short",
            ValueAst::Char(_) => "Char",
            ValueAst::Int(_) => "Int",
            ValueAst::Long(_) => "Long",
            ValueAst::Float(_) => "Float",
            ValueAst::Double(_) => "Double",
            ValueAst::MethodType(_) => "MethodType",
            ValueAst::MethodHandle(_) => "MethodHandle",
            ValueAst::String(s) => return write!(f, "String(len {})", s.len()),
            ValueAst::Type(_) => "Type",
            ValueAst::Field(_) => "Field",
            ValueAst::Method(_) => "Method",
            ValueAst::Enum(_) => "Enum",
            ValueAst::Array(items) => return write!(f, "Array(len {})", items.len()),
            ValueAst::Null => "Null",
            ValueAst::Boolean(_) => "Boolean",
        };
        f.write_str(kind)
    }
}

/// A prototype: parameter descriptors and the return descriptor.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ProtoKey {
    pub params: Vec<String>,
    pub ret: String,
}

impl ProtoKey {
    /// `(params)ret`, raw, as `IdResolver::proto` takes it.
    pub fn key(&self) -> String {
        let mut s = String::from("(");
        for p in &self.params {
            s.push_str(p);
        }
        s.push(')');
        s.push_str(&self.ret);
        s
    }

    /// The registers the parameters take (`J` and `D` take two).
    pub fn param_words(&self) -> u32 {
        self.params
            .iter()
            .map(|p| {
                if matches!(p.as_str(), "J" | "D") {
                    2u32
                } else {
                    1
                }
            })
            .fold(0u32, u32::saturating_add)
    }
}

impl fmt::Debug for ProtoKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProtoKey(params {})", self.params.len())
    }
}

/// A field reference.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FieldKey {
    pub class: String,
    pub name: String,
    pub ty: String,
}

impl FieldKey {
    /// `Lcls;->name:type`, raw, as `IdResolver::field` takes it.
    pub fn key(&self) -> String {
        format!("{}->{}:{}", self.class, self.name, self.ty)
    }
}

impl fmt::Debug for FieldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FieldKey(len {})", self.key().len())
    }
}

/// A method reference.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MethodKey {
    pub class: String,
    pub name: String,
    pub proto: ProtoKey,
}

impl MethodKey {
    /// `Lcls;->name(params)ret`, raw, as `IdResolver::method` takes it.
    pub fn key(&self) -> String {
        format!("{}->{}{}", self.class, self.name, self.proto.key())
    }
}

impl fmt::Debug for MethodKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MethodKey(len {})", self.key().len())
    }
}

/// A method handle: its kind (0 to 3 name a field, 4 to 8 a method, in
/// the DEX format's order) and its member.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MethodHandleAst {
    pub kind: u16,
    pub member: HandleMember,
}

impl fmt::Debug for MethodHandleAst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MethodHandleAst(kind {})", self.kind)
    }
}

/// A method handle's member.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum HandleMember {
    Field(FieldKey),
    Method(MethodKey),
}

/// A call site as the printer writes it:
/// `call_site_N("name", (proto)ret, extra…)@linker`.
#[derive(Clone, PartialEq)]
pub struct CallSiteAst {
    /// `call_site_N` as written (N is the original call site id).
    pub label: String,
    pub name: String,
    pub proto: ProtoKey,
    pub extras: Vec<ValueAst>,
    pub linker: MethodKey,
}

impl fmt::Debug for CallSiteAst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallSiteAst")
            .field("label", &self.label.len())
            .field("extras", &self.extras.len())
            .finish()
    }
}

/// A method: flags, name, prototype, its register count (`None` for a
/// method without code) and its body as written.
#[derive(Clone, PartialEq)]
pub struct MethodAst {
    pub access: u32,
    pub name: String,
    pub proto: ProtoKey,
    pub regs: Option<RegCount>,
    pub items: Vec<CodeLine>,
    /// The `.method` line.
    pub line: u32,
}

impl MethodAst {
    /// `name(params)ret`, raw.
    pub fn key(&self) -> String {
        format!("{}{}", self.name, self.proto.key())
    }

    /// Whether the method is `static`.
    pub fn is_static(&self) -> bool {
        self.access & ACC_STATIC != 0
    }
}

impl fmt::Debug for MethodAst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MethodAst")
            .field("access", &self.access)
            .field("name", &self.name.len())
            .field("regs", &self.regs)
            .field("items", &self.items.len())
            .field("line", &self.line)
            .finish()
    }
}

pub(crate) const ACC_STATIC: u32 = 0x8;

/// `.registers N` (the whole frame) or `.locals N` (the frame less the
/// parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegCount {
    Registers(u32),
    Locals(u32),
}

/// One item of a method body and where it is.
#[derive(Clone, PartialEq, Debug)]
pub struct CodeLine {
    pub line: u32,
    /// The column the item starts at, from 1.
    pub col: u32,
    pub item: CodeItemAst,
}

/// A register as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reg {
    V(u32),
    P(u32),
}

/// An instruction's registers as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegsAst {
    /// Fixed operands, or a `{…}` list (at most five).
    List(Vec<Reg>),
    /// `{first .. last}`.
    Range(Reg, Reg),
}

/// What an instruction names.
#[derive(Clone, PartialEq)]
pub enum RefAst {
    String(String),
    Type(String),
    Field(FieldKey),
    Method(MethodKey),
    Proto(ProtoKey),
    CallSite(Box<CallSiteAst>),
    MethodHandle(MethodHandleAst),
}

impl fmt::Debug for RefAst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            RefAst::String(_) => "String",
            RefAst::Type(_) => "Type",
            RefAst::Field(_) => "Field",
            RefAst::Method(_) => "Method",
            RefAst::Proto(_) => "Proto",
            RefAst::CallSite(_) => "CallSite",
            RefAst::MethodHandle(_) => "MethodHandle",
        };
        f.write_str(kind)
    }
}

/// An instruction with symbolic references and labels.
#[derive(Clone, PartialEq, Debug)]
pub struct InsnAst {
    /// The opcode as written (`const-string` may become `/jumbo`).
    pub op: u8,
    pub regs: RegsAst,
    pub literal: Option<i64>,
    /// A branch's or payload's label, without the `:`.
    pub target: Option<String>,
    /// Boxed: most instructions have none, and a body may hold many.
    pub reference: Option<Box<RefAst>>,
    /// The prototype of `invoke-polymorphic` (`45cc`, `4rcc`).
    pub proto: Option<Box<ProtoKey>>,
}

/// One item of a method body.
#[derive(Clone, PartialEq)]
pub enum CodeItemAst {
    /// `:name`, without the `:`.
    Label(String),
    /// `.line N`.
    Line(u32),
    /// `.param pN, "name"` (a name only; `None` without one).
    Param {
        reg: Reg,
        name: Option<String>,
    },
    Insn(InsnAst),
    /// `.catch Type {:start .. :end} :handler`, or `.catchall` (`ty` `None`).
    Catch {
        ty: Option<String>,
        start: String,
        end: String,
        handler: String,
    },
    PackedSwitch {
        first_key: i32,
        targets: Vec<String>,
    },
    SparseSwitch {
        entries: Vec<(i32, String)>,
    },
    /// `.array-data W`: the elements' little-endian bytes.
    ArrayData {
        width: u16,
        data: Vec<u8>,
    },
}

impl fmt::Debug for CodeItemAst {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodeItemAst::Label(l) => write!(f, "Label(len {})", l.len()),
            CodeItemAst::Line(n) => write!(f, "Line({n})"),
            CodeItemAst::Param { reg, name } => {
                write!(
                    f,
                    "Param({reg:?}, {})",
                    name.as_ref().map_or(0, |n| n.len())
                )
            }
            CodeItemAst::Insn(i) => write!(f, "Insn({:#04x})", i.op),
            CodeItemAst::Catch { ty, .. } => write!(f, "Catch(all: {})", ty.is_none()),
            CodeItemAst::PackedSwitch { targets, .. } => {
                write!(f, "PackedSwitch({})", targets.len())
            }
            CodeItemAst::SparseSwitch { entries } => write!(f, "SparseSwitch({})", entries.len()),
            CodeItemAst::ArrayData { width, data } => {
                write!(f, "ArrayData({width}, {})", data.len())
            }
        }
    }
}

/// Gives each reference its index in the DEX being written. Keys are raw
/// (unescaped): a string's content, a type descriptor, `Lcls;->name:type`,
/// `Lcls;->name(params)ret` and `(params)ret`.
pub trait IdResolver {
    fn string(&self, s: &str) -> Option<u32>;
    fn type_(&self, d: &str) -> Option<u32>;
    fn field(&self, key: &str) -> Option<u32>;
    fn method(&self, key: &str) -> Option<u32>;
    fn proto(&self, p: &str) -> Option<u32>;
    /// A call site's id. None by default: new call sites can't be made.
    fn call_site(&self, _site: &CallSiteAst) -> Option<u32> {
        None
    }
    /// A method handle's id. None by default: new handles can't be made.
    fn method_handle(&self, _handle: &MethodHandleAst) -> Option<u32> {
        None
    }
}

/// An assembled method: the code item's values.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct CodeIr {
    pub registers: u16,
    pub ins: u16,
    pub outs: u16,
    pub insns: Vec<u16>,
    pub tries: Vec<TryIr>,
    pub handlers: Vec<HandlerIr>,
    /// `(address, line)` from `.line`, in order.
    pub lines: Vec<(u32, u32)>,
    /// Each parameter's name (`this` not listed), from `.param`.
    pub params: Vec<Option<String>>,
}

impl fmt::Debug for CodeIr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeIr")
            .field("registers", &self.registers)
            .field("ins", &self.ins)
            .field("outs", &self.outs)
            .field("insns", &self.insns.len())
            .field("tries", &self.tries.len())
            .field("handlers", &self.handlers.len())
            .field("lines", &self.lines.len())
            .field("params", &self.params.len())
            .finish()
    }
}

/// A try block: its first unit, its length in units and its handler (an
/// index into `CodeIr::handlers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TryIr {
    pub start: u32,
    pub count: u16,
    pub handler: usize,
}

/// A catch handler: `(type index, address)` pairs, then the catch-all
/// address. Tries with the same list share one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct HandlerIr {
    pub catches: Vec<(u32, u32)>,
    pub catch_all: Option<u32>,
}

/// The errors of one run, at most [`MAX_ERRORS`].
#[derive(Default)]
pub(crate) struct Errors {
    pub(crate) list: Vec<SmaliError>,
}

impl Errors {
    pub(crate) fn push(&mut self, line: u32, col: Option<u32>, message: impl Into<String>) {
        if self.full() {
            return;
        }
        let mut message = message.into();
        if let Some(col) = col {
            message.push_str(&format!(" (column {col})"));
        }
        self.list.push(SmaliError { line, message });
    }

    pub(crate) fn full(&self) -> bool {
        self.list.len() >= MAX_ERRORS
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub(crate) fn extend(&mut self, other: Vec<SmaliError>) {
        for e in other {
            if self.full() {
                return;
            }
            self.list.push(e);
        }
    }
}

/// A piece of the input for an error message: printable ASCII, the rest
/// escaped, cut at 40 characters.
pub(crate) fn excerpt(s: &str) -> String {
    let mut out = String::new();
    for (k, c) in s.chars().enumerate() {
        if k >= 40 {
            out.push_str("...");
            break;
        }
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut buf = [0u16; 2];
            for u in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
