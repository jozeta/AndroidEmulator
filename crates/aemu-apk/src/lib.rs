//! APK analysis: the binary XML (AXML) of `AndroidManifest.xml` and its
//! string pool, `resources.arsc`, the manifest model, the network
//! security config, permission classes (with the vendored AOSP platform
//! permission table), the app report and the DEX model. UI-free. Every byte
//! comes from an untrusted APK: reads go through the bounds-checked
//! `Reader`, every count is checked against the
//! bytes left (and a cap) before allocating, the element tree is built with an
//! explicit stack, strings are cut and decoded lossily, and nothing here logs.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod apk;
mod arsc;
mod attrs;
mod axml;
mod bytes;
mod codeindex;
mod dex;
mod disasm;
mod elf;
mod frameworks;
mod manifest;
mod mapping;
mod native;
mod nsc;
mod permissions;
mod permtable;
mod report;
mod resolve;
mod sign;
mod smali;
mod strings;
#[cfg(any(test, feature = "test-writers"))]
#[doc(hidden)]
pub mod testelf;
#[cfg(any(test, feature = "test-writers"))]
#[doc(hidden)]
pub mod testxml;
mod zipwrite;

pub use apk::{Apk, ApkEntry, PackageFacts, SigningSchemes, open_apk, package_facts};
pub use arsc::{MAX_BAG_ITEMS, MAX_RES_STRINGS, ResString, ResourceTable, parse_arsc};
pub use axml::{AttrValue, XmlAttr, XmlElement, parse_axml, render_xml};
pub use codeindex::{CodeEntry, CodeIndex, CodeKind, MAX_INDEX_TEXT, build_code_index};
/// The test DEX writer (tests and the `test-writers` feature only).
#[cfg(any(test, feature = "test-writers"))]
#[doc(hidden)]
pub use dex::testdex;
pub use dex::{
    ANNOTATE_WORK, ANNOTATIONS_NOT_SHOWN, CALL_SITE_LIMIT, CUT_LINE, CUT_MARK, CallSiteValues,
    DebugInfo, LineInfo, LineMark, LinkTarget, MAX_KEY_TEXT, MAX_METHODS_PER_REQUEST,
    MAX_SMALI_BYTES, MAX_STR_KEY_TEXT, MethodHandleRef, MethodPos, NOTE_LEAD, PrintOptions,
    RENAMES_STOPPED, SmaliText, class_smali, class_smali_with, method_smali, method_smali_with,
};
pub use dex::{
    AnnotationIr, ClassDataIr, ClassDefIr, CodeItemIr, DebugInfoIr, DebugOp, DexIr, DirectoryIr,
    FieldDefIr, FieldIdIr, MAX_IR_ITEMS, MAX_OUT_DEX, MethodDefIr, MethodHandleIr, MethodIdIr,
    ProtoIr, ReplaceSummary, Val, WriteError, read_ir, rebuild_with_class,
};
pub use dex::{
    CatchHandler, ClassData, ClassDef, CodeItem, Decoded, Dex, EncodedField, EncodedMethod,
    EncodedValue, FieldRef, Format, IndexKind, Insn, MAX_CATCH_HANDLERS, MAX_CLASS_DEFS,
    MAX_DEBUG_LINES, MAX_DECODE_NOTES, MAX_DEX_BYTES, MAX_DEX_FIELDS, MAX_DEX_FILES, MAX_DEX_ITEMS,
    MAX_DEX_METHODS, MAX_DEX_PROTOS, MAX_DEX_STRINGS, MAX_DEX_TYPES, MAX_ENCODED_VALUES,
    MAX_INSNS_PER_METHOD, MAX_PAYLOAD_ENTRIES, MAX_PROTO_PARAMS, MAX_VALUE_DEPTH, MODEL_PER_BYTE,
    MODEL_SLACK, MethodRef, NO_INDEX, NOTE_CLASS_DATA_DAMAGED, NOTE_CONTAINER_MISMATCH,
    NOTE_ITEM_CAP, NOTE_MEMORY_CAP, NOTE_PROTO_UNREADABLE, NOTE_STATIC_VALUES, NOTE_STRING_CUT,
    NOTE_STRINGS_UNCHECKED, NOTE_TRAILING_BYTES, OPCODES, OpInfo, Payload, ProtoRef, Regs, TryItem,
    UNUSED_NAME, decode_method, has_dex_magic, is_dex_name, is_unused, java_class_name, java_type,
    op_info, parse_dex,
};
pub use dex::{
    JAVALIKE_CUT_LINE, JAVALIKE_CUT_MARK, JAVALIKE_HEADER, MAX_BLOCKS_PER_METHOD, SMALI_LEAD,
    class_javalike, class_javalike_with, method_javalike, method_javalike_with,
};
pub use dex::{
    MAX_XREF_EDGES, MAX_XREF_KEY_TEXT, MAX_XREF_RESULTS, XREF_UNITS_PER_METHOD, XrefIndex,
    XrefSite, XrefTarget, XrefUse, build_xrefs,
};
pub use disasm::{
    ARM32_REFUSED, Arch, Disasm, DisasmLine, DisasmStart, DisasmStrings, MAX_DISASM_BYTES,
    MAX_DISASM_INSNS, arch_of, disassemble, disassemble_with,
};
pub use elf::{
    ElfClass, ElfInfo, JniName, MAX_ELF_MODEL_BYTES, MAX_ELF_NOTES, MAX_LIBS,
    MAX_NATIVE_STRING_BYTES, MAX_NATIVE_STRING_LEN, MAX_NATIVE_STRINGS, MAX_NEEDED, MAX_SECTIONS,
    MAX_SO_BYTES, MAX_SYMBOL_NAME, MAX_SYMBOLS, NativeStrings, PltSlot, Section, Segment, SymKind,
    Symbol, SymbolSource, decode_jni, native_strings, parse_elf,
};
pub use frameworks::{
    FRAMEWORK_HEAD_BYTES, Framework, HERMES_MAGIC, detect_frameworks, detect_frameworks_in,
    framework_note,
};
pub use manifest::{
    AppFlags, Component, ComponentKind, DataSpec, DefinedPermission, Exported, IntentFilterInfo,
    MAX_ACTIONS, MAX_COMPONENTS, MAX_DEFINED_PERMISSIONS, MAX_FILTER_CATEGORIES, MAX_FILTER_DATA,
    MAX_FILTERS_KEPT, MAX_INTENT_FILTERS, MAX_LINK_EXAMPLES, MAX_NOTES, MAX_PATH_PERMISSIONS,
    MAX_USES_PERMISSIONS, Manifest, NOTE_CAPPED, NOTE_CONFIG, NOTE_CONFIG_LOWER, NOTE_FLAG,
    NOTE_NO_ID, NOTE_NSC_INCOMPLETE, NOTE_ORDER, PathKind, PathPermission, PathSpec, Protection,
    ProtectionBase, UsesPermission, link_examples, manifest_from_xml,
};
pub use mapping::{
    CommentMap, MAX_MAPPED_CLASS, MAX_MAPPED_MEMBER, MAX_MAPPING_BYTES, MAX_MAPPING_ENTRIES,
    MAX_MAPPING_KEPT_BYTES, MAX_MAPPING_LINE, MAX_MAPPING_LINES, MAX_RENAME_CHARS, MappingError,
    MappingResult, NoteTarget, RenameMap, RenameOrigin, parse_mapping, valid_mapped_class,
    valid_mapped_member, valid_rename,
};
pub use native::{MAX_NATIVE_MODEL_BYTES, NativeLib, native_libs};
pub use nsc::{
    DomainConfig, DomainRules, MAX_DOMAIN_CONFIGS, MAX_DOMAINS_PER_CONFIG, MAX_HOST_LEN,
    NetworkSecurityConfig, PinSet, parse_nsc,
};
pub use permissions::{
    ClassifiedPermission, FLAG_PRIVILEGED, PermissionClass, classify, classify_permissions,
    platform_protection,
};
pub use report::{
    ALL_NOTES, AppReport, EffectiveDomain, EffectiveNsc, EffectiveRules, ExportedComponent,
    MAX_EFFECTIVE_DOMAINS, MAX_MANIFEST_TEXT, MAX_NSC_CANDIDATES, MAX_SPLITS, NOTE_BACKUP,
    NOTE_BOTH_OPEN, NOTE_CLEARTEXT, NOTE_CLEARTEXT_SOME, NOTE_DEBUGGABLE, NOTE_INCOMPLETE,
    NOTE_NSC_DIFFERS, NOTE_NSC_UNREADABLE, NOTE_READS_OPEN, NOTE_SPLIT_RESOURCES,
    NOTE_UNKNOWN_PERMISSION, NOTE_USER_TRUST, NOTE_WRITES_OPEN, Note, NoteLevel, analyze_apks,
};
pub use sign::{
    CHUNK, MAX_LIST_ITEMS, MAX_SIGNERS, SIG_RSA_PKCS1_SHA256, STRIPPING_PROTECTION,
    STRIPPING_PROTECTION_V3, SignError, V2_BLOCK_ID, V3_BLOCK_ID, V3_MAX_SDK, V3_MIN_SDK,
    V31_BLOCK_ID, Verified, VerifyError, sign_apk, verify_apk,
};
pub use smali::{
    CallSiteAst, ClassAst, CodeIr, CodeItemAst, CodeLine, FieldAst, FieldKey, HandleMember,
    HandlerIr, IdResolver, InsnAst, MAX_ASM_REGISTERS, MAX_ASM_UNITS, MAX_CLASS_ITEMS,
    MAX_CLASS_METHODS, MAX_ERRORS, MAX_LABELS, MAX_SMALI_LINE, MAX_SMALI_TEXT, MAX_STRING_LITERAL,
    MethodAst, MethodHandleAst, MethodKey, ProtoKey, RefAst, Reg, RegCount, RegsAst, SmaliError,
    TryIr, ValueAst, encode_method, parse_class,
};
pub use zipwrite::{
    ALIGN_NATIVE, ALIGN_STORED, ALIGNMENT_EXTRA_ID, MAX_REPACK_BYTES, MAX_REPACK_ENTRIES,
    RepackSummary, ZipWriteError, repack,
};

/// Most strings one string pool may hold.
pub const MAX_STRINGS: usize = 500_000;
/// Longest string kept; longer ones are cut. Counted in characters for UTF-8
/// pools and in UTF-16 code units for UTF-16 pools (a surrogate pair split
/// by the cut ends in U+FFFD), so a kept string has at most this many
/// characters.
pub const MAX_STRING_CHARS: usize = 65_536;
/// Most elements one binary XML document may hold.
pub const MAX_ELEMENTS: usize = 200_000;
/// Deepest element nesting accepted.
pub const MAX_DEPTH: usize = 64;
/// Most bytes of text (CDATA) kept on one element; longer text is cut.
pub const MAX_ELEMENT_TEXT: usize = 4_096;
/// Most attributes on one element.
pub const MAX_ATTRS: usize = 256;
/// Largest APK file opened.
pub const MAX_APK_BYTES: u64 = 1 << 30;
/// Largest `AndroidManifest.xml` read from an APK.
pub const MAX_MANIFEST_BYTES: usize = 8 << 20;
/// Largest `resources.arsc` read and parsed.
pub const MAX_ARSC_BYTES: usize = 64 << 20;
/// Largest other binary XML resource (such as a network security config).
pub const MAX_XML_RES_BYTES: usize = 1 << 20;
/// Most entries in one APK's zip directory.
pub const MAX_ZIP_ENTRIES: usize = 100_000;

/// Why an APK or one of its parts couldn't be read. The texts name the part,
/// so the user sees which one failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApkError {
    #[error("not an APK (no zip archive found)")]
    NotAnApk,
    #[error("{0} over the limit")]
    TooLarge(&'static str),
    #[error("damaged {part} at byte {offset}")]
    Malformed { part: &'static str, offset: u64 },
    #[error("{0} is missing")]
    MissingEntry(&'static str),
    #[error("zip archive: {0}")]
    Zip(String),
    #[error("{0}")]
    Io(String),
    /// A well-formed file in a form we don't read (such as a DEX version
    /// past the ones we know).
    #[error("{0}")]
    Unsupported(&'static str),
    /// A zip64 archive, which we don't read; `offset` is where the zip64
    /// marker was seen.
    #[error("Zip64 APKs aren't supported")]
    Zip64 { offset: u64 },
}

impl ApkError {
    /// Moves a `Malformed` offset by `base`, for errors found in a sub-slice.
    pub(crate) fn shifted(self, base: usize) -> ApkError {
        match self {
            ApkError::Malformed { part, offset } => ApkError::Malformed {
                part,
                offset: offset.saturating_add(base as u64),
            },
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_texts_name_the_part() {
        let e = ApkError::Malformed {
            part: "string pool",
            offset: 812,
        };
        assert_eq!(e.to_string(), "damaged string pool at byte 812");
        assert_eq!(
            ApkError::TooLarge("strings").to_string(),
            "strings over the limit"
        );
    }
}
