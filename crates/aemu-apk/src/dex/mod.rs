//! DEX files (`classes*.dex`, and entries with the DEX magic): the model of
//! their tables, classes, code items and debug lines. Every byte is hostile
//! input: reads are bounds-checked, counts are checked against the bytes
//! left and a cap before allocating, and the work spent on one file is
//! charged against a budget. Not modelled: annotations, local-variable debug
//! entries and hidden-API flags. The writer (`write`, M7 F19) reads one
//! file whole into its own IR, those parts included, to rebuild it.

mod cfg;
mod insn;
mod javalike;
mod model;
mod mutf8;
mod opcodes;
mod smali;
#[cfg(any(test, feature = "test-writers"))]
#[doc(hidden)]
pub mod testdex;
mod write;
mod xref;

pub use cfg::MAX_BLOCKS_PER_METHOD;
pub use insn::{
    Decoded, Insn, MAX_DECODE_NOTES, MAX_INSNS_PER_METHOD, MAX_PAYLOAD_ENTRIES, Payload, Regs,
    decode_method,
};
pub use javalike::{
    JAVALIKE_CUT_LINE, JAVALIKE_CUT_MARK, JAVALIKE_HEADER, SMALI_LEAD, class_javalike,
    class_javalike_with, method_javalike, method_javalike_with,
};
pub use model::{
    CallSiteValues, CatchHandler, ClassData, ClassDef, CodeItem, DebugInfo, Dex, EncodedField,
    EncodedMethod, EncodedValue, FieldRef, MAX_PROTO_PARAMS, MODEL_PER_BYTE, MODEL_SLACK,
    MethodHandleRef, MethodRef, NO_INDEX, NOTE_CLASS_DATA_DAMAGED, NOTE_CONTAINER_MISMATCH,
    NOTE_ITEM_CAP, NOTE_MEMORY_CAP, NOTE_PROTO_UNREADABLE, NOTE_STATIC_VALUES, NOTE_STRING_CUT,
    NOTE_STRINGS_UNCHECKED, NOTE_TRAILING_BYTES, ProtoRef, TryItem, parse_dex,
};
pub use opcodes::{Format, IndexKind, OPCODES, OpInfo, UNUSED_NAME, is_unused, op_info};
pub use smali::{
    ANNOTATE_WORK, ANNOTATIONS_NOT_SHOWN, CALL_SITE_LIMIT, CUT_LINE, CUT_MARK, LineInfo, LineMark,
    LinkTarget, MAX_KEY_TEXT, MAX_METHODS_PER_REQUEST, MAX_SMALI_BYTES, MAX_STR_KEY_TEXT,
    MethodPos, NOTE_LEAD, PrintOptions, RENAMES_STOPPED, SmaliText, class_smali, class_smali_with,
    method_smali, method_smali_with,
};
pub use write::{
    AnnotationIr, ClassDataIr, ClassDefIr, CodeItemIr, DebugInfoIr, DebugOp, DexIr, DirectoryIr,
    FieldDefIr, FieldIdIr, MAX_IR_ITEMS, MAX_OUT_DEX, MethodDefIr, MethodHandleIr, MethodIdIr,
    ProtoIr, ReplaceSummary, Val, WriteError, read_ir, rebuild_with_class,
};
pub use xref::{
    MAX_XREF_EDGES, MAX_XREF_KEY_TEXT, MAX_XREF_RESULTS, XREF_UNITS_PER_METHOD, XrefIndex,
    XrefSite, XrefTarget, XrefUse, build_xrefs,
};

/// Most DEX files one APK, or one `041` container, is read for.
pub const MAX_DEX_FILES: usize = 64;
/// Largest DEX file (or `041` container) read.
pub const MAX_DEX_BYTES: usize = 128 << 20;
/// Most entries in a DEX file's string table.
pub const MAX_DEX_STRINGS: usize = 1_000_000;
/// Most entries in a DEX file's type table.
pub const MAX_DEX_TYPES: usize = 65_536;
/// Most entries in a DEX file's proto table.
pub const MAX_DEX_PROTOS: usize = 65_536;
/// Most entries in a DEX file's field table.
pub const MAX_DEX_FIELDS: usize = 65_536;
/// Most entries in a DEX file's method table.
pub const MAX_DEX_METHODS: usize = 65_536;
/// Most class definitions in one DEX file.
pub const MAX_CLASS_DEFS: usize = 65_536;
/// Most class items (interfaces, encoded fields and methods, static values,
/// nested and skipped ones included) read for one file or `041` container.
/// A valid file needs far fewer (each field and method is defined once, and
/// one file has at most 65,536 of each), and real apps' containers fit; a
/// full container (64 files at every cap) is cut here (parts shared by many
/// classes are read once), and the classes past the cut are marked
/// incomplete with [`NOTE_ITEM_CAP`]. The cap is raised to the input's size
/// when that is larger, so distinct data (each item at least a byte) never
/// reaches it; only parts read at overlapping offsets can.
pub const MAX_DEX_ITEMS: usize = 1 << 22;
/// Deepest nesting of encoded arrays and annotations in one encoded array,
/// the outer array included.
pub const MAX_VALUE_DEPTH: usize = 16;
/// Most encoded values (nested ones included) decoded for one encoded array.
pub const MAX_ENCODED_VALUES: usize = 65_536;
/// Most catch handlers in one code item.
pub const MAX_CATCH_HANDLERS: usize = 65_536;
/// Most `(address, line)` entries `Dex::debug_lines` returns.
pub const MAX_DEBUG_LINES: usize = 65_536;

/// Most array dimensions a type descriptor may have.
const MAX_DIMENSIONS: usize = 255;

/// Whether an APK entry name is one Android loads as code: `classes.dex`,
/// then `classes2.dex` … `classes64.dex`, at the top level.
pub fn is_dex_name(name: &str) -> bool {
    if name == "classes.dex" {
        return true;
    }
    let Some(n) = name
        .strip_prefix("classes")
        .and_then(|rest| rest.strip_suffix(".dex"))
    else {
        return false;
    };
    !n.starts_with('0')
        && n.len() <= 2
        && n.bytes().all(|b| b.is_ascii_digit())
        && n.parse::<usize>()
            .is_ok_and(|v| (2..=MAX_DEX_FILES).contains(&v))
}

/// Whether bytes start with a DEX magic (`dex\n`, three digits, NUL), of any
/// version. Packers hide DEX files under other names; this finds them.
pub fn has_dex_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..8),
        Some([b'd', b'e', b'x', b'\n', a, b, c, 0])
            if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit()
    )
}

/// A class descriptor (`Lcom/example/Foo;`) as a Java class name
/// (`com.example.Foo`); `None` for anything else. The text is kept as it is
/// (bidi and control characters included); display cleans it.
pub fn java_class_name(descriptor: &str) -> Option<String> {
    let inner = descriptor.strip_prefix('L')?.strip_suffix(';')?;
    if inner.is_empty() {
        return None;
    }
    Some(inner.replace('/', "."))
}

/// A type descriptor as Java writes the type: `I` is `int`,
/// `[Ljava/lang/String;` is `java.lang.String[]`. A descriptor that isn't
/// well formed (`[V`, `Lfoo`, more than 255 dimensions) is returned as it is.
pub fn java_type(descriptor: &str) -> String {
    let dims = descriptor.bytes().take_while(|b| *b == b'[').count();
    if dims > MAX_DIMENSIONS {
        return descriptor.to_string();
    }
    // `[` is one byte, so `dims` is a character boundary.
    let base = descriptor.get(dims..).unwrap_or_default();
    let name = match base {
        "V" if dims == 0 => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        _ => match java_class_name(base) {
            Some(name) => name,
            None => return descriptor.to_string(),
        },
    };
    let mut out = String::with_capacity(name.len().saturating_add(2 * dims));
    out.push_str(&name);
    for _ in 0..dims {
        out.push_str("[]");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dex_names_and_magic() {
        for name in [
            "classes.dex",
            "classes2.dex",
            "classes10.dex",
            "classes64.dex",
        ] {
            assert!(is_dex_name(name), "{name}");
        }
        for name in [
            "classes1.dex",
            "classes0.dex",
            "classes02.dex",
            "classes65.dex",
            "classes100.dex",
            "classes.dex.bak",
            "assets/classes.dex",
            "classesx.dex",
            "Classes.dex",
        ] {
            assert!(!is_dex_name(name), "{name}");
        }
        assert!(has_dex_magic(b"dex\n035\0rest"));
        assert!(has_dex_magic(b"dex\n099\0"));
        assert!(!has_dex_magic(b"dex\n03x\0"));
        assert!(!has_dex_magic(b"dex\n035"));
        assert!(!has_dex_magic(b"cdex001\0"));
    }
}
