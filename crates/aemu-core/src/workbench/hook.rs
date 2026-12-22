//! "Hook this" on a method of the DEX browser (M6 decision 2): the method's
//! key (`Lcls;->name(params)ret`, hostile text from the APK) as the *Java
//! method hook* template for that exact overload, and a script name to
//! suggest. "Hook this" on a native symbol (M6 T19) makes the *Native
//! export hook* of that library and symbol, only when both names are
//! exactly the ones in the APK. Everything from the key goes into the template as JSON string
//! literals (`java_hook_template`); nothing here logs, and `Debug` shows
//! lengths only. "Call this…" (M7 D5.2) makes the *Call on a live
//! instance* template of a method the same way. Method keys are read by
//! `aemu_frida`'s one descriptor parser (`parse_overload`, `java_params`).
//!
//! "Hook this" on a native function (M7 D4.2) hooks it by offset, exported
//! or not: [`native_address_hook`] takes the function's address from a
//! symbol row or the disassembly (never typed), checks it lies in an
//! executable `PT_LOAD` of the library, and writes the *Native hook* with
//! the library's file name, its ABI, the offset from the load base
//! ([`hook_offset`]) and the function's first 8 bytes from the file
//! ([`function_bytes`]), which the script checks on the device before it
//! attaches.

use aemu_apk::{ARM32_REFUSED, Arch, ElfInfo};
use aemu_frida::{
    MAX_SCRIPT_NAME, MAX_TEMPLATE_INPUT, Overload, ScriptError, call_instance_template, frida_arch,
    java_hook_template, native_offset_template, parse_overload, valid_script_name,
};
use std::fmt;

/// A filled hook template and the script name it suggests (a valid
/// `[a-z0-9-]` name).
#[derive(Clone, PartialEq, Eq)]
pub struct HookTemplate {
    pub name_hint: String,
    pub text: String,
}

impl fmt::Debug for HookTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HookTemplate(name_hint: {} bytes, text: {} bytes)",
            self.name_hint.len(),
            self.text.len()
        )
    }
}

/// Why a method key makes no hook template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookRefusal {
    /// Not a method key at all.
    Malformed,
    /// A name holds characters that make the key read as another method.
    Ambiguous,
    /// A name is longer than the template takes whole.
    TooLong,
    /// A static initializer (`<clinit>`): it runs once, before a hook can be
    /// placed, and `Java.use` has no overload for it, so its template would
    /// always fail.
    StaticInitializer,
    /// A constructor (`<init>`): "Call this…" doesn't call one on its own.
    Constructor,
    /// A 32-bit ARM library: not disassembled, so not hooked by offset.
    Arm32,
    /// An ABI Frida names no architecture for.
    UnknownAbi,
    /// The library's code is for another architecture than its ABI folder
    /// says, so the template's ABI check would test the wrong thing.
    AbiMismatch,
    /// The address isn't 8 bytes of code in an executable `PT_LOAD` (or its
    /// offset doesn't fit a JavaScript number exactly).
    OutsideCode,
}

/// The Java method hook of method `key` (`Lcls;->name(params)ret`) for that
/// exact overload (Frida's names: `int`, `java.lang.String`, `[B`,
/// `[Ljava.lang.String;`). The key is built from raw DEX names, so it is
/// read strictly: one `->`, names without `(`, `)`, `;`, `/`, `.`, `[`,
/// `<` or `>` (`<init>` and `<clinit>` aside), parameters that parse
/// whole, one return descriptor
/// that ends the key; a well-formed `<clinit>` is then refused
/// ([`HookRefusal::StaticInitializer`]). A name the template would cut (over
/// `MAX_TEMPLATE_INPUT` characters) is refused too: the template must name
/// exactly the method shown, or not be made.
pub fn java_method_hook(key: &str) -> Result<HookTemplate, HookRefusal> {
    let o = whole_overload(key)?;
    Ok(HookTemplate {
        name_hint: name_hint("hook", &o.class, &o.method),
        text: java_hook_template(&o.class, &o.method, Some(&o.params)),
    })
}

/// Method `key` read by the one descriptor parser (`aemu_frida`
/// `parse_overload`, which `java_params` serves), then refused when it is
/// a static initializer or a name the templates would cut.
fn whole_overload(key: &str) -> Result<Overload, HookRefusal> {
    let o = parse_overload(key).map_err(|e| match e {
        ScriptError::AmbiguousKey => HookRefusal::Ambiguous,
        ScriptError::TooManyParams => HookRefusal::TooLong,
        _ => HookRefusal::Malformed,
    })?;
    if o.method == "<clinit>" {
        return Err(HookRefusal::StaticInitializer);
    }
    let too_long = |t: &str| t.chars().count() > MAX_TEMPLATE_INPUT;
    if too_long(&o.class) || too_long(&o.method) || o.params.iter().any(|p| too_long(p)) {
        return Err(HookRefusal::TooLong);
    }
    Ok(o)
}

/// The JSON value a parameter of `type_name` starts at in "Call this…":
/// 0, false, an empty string, a one-character string for `char`, else
/// null (the user types the real values).
fn default_arg(type_name: &str) -> &'static str {
    match type_name {
        "byte" | "short" | "int" | "long" | "float" | "double" => "0",
        "boolean" => "false",
        "char" => "\"a\"",
        "java.lang.String" => "\"\"",
        _ => "null",
    }
}

/// "Call this…" on method `key` (D5.2): the *Call on a live instance*
/// template for that exact overload, prefilled with a placeholder value
/// per parameter, on the first live instance. The key carries no access
/// flags, so the template checks the kind at run time and calls a static
/// method once on its class. Read as [`java_method_hook`] reads it; a
/// constructor is refused too.
pub fn call_this(key: &str) -> Result<HookTemplate, HookRefusal> {
    let o = whole_overload(key)?;
    if o.method == "<init>" {
        return Err(HookRefusal::Constructor);
    }
    let args: Vec<&str> = o.params.iter().map(|p| default_arg(p)).collect();
    let text = call_instance_template(&o, &format!("[{}]", args.join(", ")), 1)
        .map_err(|_| HookRefusal::TooLong)?;
    Ok(HookTemplate {
        name_hint: name_hint("call", &o.class, &o.method),
        text,
    })
}

/// Whether `name` is text exactly as the APK holds it: nothing the readers
/// replaced (U+FFFD), and no control or invisible character, which the
/// readers replace or the views leave out.
fn exact_text(name: &str) -> bool {
    !name.chars().any(|c| {
        c == char::REPLACEMENT_CHARACTER || c.is_control() || aemu_adb::is_invisible_format(c)
    })
}

/// The file name of library `lib_key` (`<apk>/lib/<abi>/<file>`): what
/// Frida names the module, so it must be exact and whole.
fn lib_file(lib_key: &str) -> Result<&str, HookRefusal> {
    let (_, entry) = super::split_entry_key(lib_key).ok_or(HookRefusal::Malformed)?;
    let file = entry.rsplit('/').next().unwrap_or(entry);
    if file.is_empty() {
        return Err(HookRefusal::Malformed);
    }
    if !exact_text(file) {
        return Err(HookRefusal::Ambiguous);
    }
    if file.chars().count() > MAX_TEMPLATE_INPUT {
        return Err(HookRefusal::TooLong);
    }
    Ok(file)
}

/// The page every load bias is aligned down to.
const PAGE: u64 = 4096;
/// The largest integer a JavaScript number holds exactly: a larger offset
/// would be rounded in the script.
const MAX_JS_SAFE: u64 = (1 << 53) - 1;

/// The load bias Frida's `module.base` reflects: the lowest `PT_LOAD`
/// `p_vaddr`, page-aligned down. `None` without a load.
fn load_bias(info: &ElfInfo) -> Option<u64> {
    info.segments
        .iter()
        .map(|s| s.vaddr)
        .min()
        .map(|v| v & !(PAGE - 1))
}

/// The runtime offset of `vaddr` from the library's base (D4.2):
/// `vaddr` − the page-aligned lowest `PT_LOAD` `p_vaddr`. Pure: whether
/// `vaddr` is code is [`native_address_hook`]'s check.
pub fn hook_offset(info: &ElfInfo, vaddr: u64) -> Option<u64> {
    vaddr.checked_sub(load_bias(info)?)
}

/// The address of runtime `offset` in the library's model: the inverse
/// of [`hook_offset`] (a JNI registration's offset to the disassembly).
pub fn vaddr_of_offset(info: &ElfInfo, offset: u64) -> Option<u64> {
    offset.checked_add(load_bias(info)?)
}

/// The executable `PT_LOAD` holding 8 bytes from `vaddr`, if any.
fn in_exec_load(info: &ElfInfo, vaddr: u64) -> bool {
    info.segments.iter().any(|s| {
        s.exec
            && vaddr >= s.vaddr
            && (vaddr - s.vaddr)
                .checked_add(8)
                .is_some_and(|end| end <= s.filesz)
    })
}

/// The first 8 bytes of the function at `vaddr`, read from `bytes` (the
/// library file) through the `PT_LOAD` that maps them, or `None` when no
/// load maps all 8 or the file is shorter than the load claims.
pub fn function_bytes(bytes: &[u8], info: &ElfInfo, vaddr: u64) -> Option<[u8; 8]> {
    let seg = info.segments.iter().find(|s| {
        vaddr >= s.vaddr
            && (vaddr - s.vaddr)
                .checked_add(8)
                .is_some_and(|end| end <= s.filesz)
    })?;
    let start = usize::try_from(seg.offset.checked_add(vaddr - seg.vaddr)?).ok()?;
    let got = bytes.get(start..start.checked_add(8)?)?;
    got.try_into().ok()
}

/// The architecture Android ABI `abi` runs.
fn abi_arch(abi: &str) -> Option<Arch> {
    match abi {
        "arm64-v8a" => Some(Arch::Arm64),
        "x86_64" => Some(Arch::X86_64),
        "x86" => Some(Arch::X86),
        _ => None,
    }
}

/// "Hook this" on the function at `vaddr` of library `lib_key`
/// (`<apk>/lib/<abi>/<file>`, built for `abi`), whose model is `info` and
/// whose file is `bytes`: the *Native hook* by offset (D4.2), named
/// `label` in its output. Refused for an ARM32 library, an ABI Frida
/// doesn't name, code for another architecture, a file name the template
/// can't hold exactly, and an address that isn't 8 bytes of an executable
/// `PT_LOAD` (or whose offset a JavaScript number can't hold exactly).
pub fn native_address_hook(
    lib_key: &str,
    abi: &str,
    vaddr: u64,
    label: &str,
    info: &ElfInfo,
    bytes: &[u8],
) -> Result<HookTemplate, HookRefusal> {
    let file = lib_file(lib_key)?;
    let elf_arch = aemu_apk::arch_of(info);
    if abi.starts_with("armeabi") || elf_arch == Err(ARM32_REFUSED) {
        return Err(HookRefusal::Arm32);
    }
    let want = abi_arch(abi)
        .filter(|_| frida_arch(abi).is_some())
        .ok_or(HookRefusal::UnknownAbi)?;
    if elf_arch != Ok(want) {
        return Err(HookRefusal::AbiMismatch);
    }
    if !in_exec_load(info, vaddr) {
        return Err(HookRefusal::OutsideCode);
    }
    let offset = hook_offset(info, vaddr)
        .filter(|o| *o <= MAX_JS_SAFE)
        .ok_or(HookRefusal::OutsideCode)?;
    let expect = function_bytes(bytes, info, vaddr).ok_or(HookRefusal::OutsideCode)?;
    Ok(HookTemplate {
        name_hint: name_hint("hook", "", label),
        text: native_offset_template(file, abi, offset, expect, label),
    })
}

/// `<prefix>-<class>-<method>` in lower case, only `[a-z0-9-]`, at most
/// `MAX_SCRIPT_NAME` characters (`<prefix>-method` when the names give
/// nothing usable).
fn name_hint(prefix: &str, class: &str, method: &str) -> String {
    let simple = class.rsplit(['.', '$']).next().unwrap_or(class);
    let mut out = String::from(prefix);
    for word in [simple, method] {
        let mut part = String::new();
        for c in word.chars() {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                part.push(c);
            } else if !part.is_empty() && !part.ends_with('-') {
                part.push('-');
            }
        }
        let part = part.trim_matches('-');
        if !part.is_empty() {
            out.push('-');
            out.push_str(part);
        }
    }
    let mut cut: String = out.chars().take(MAX_SCRIPT_NAME).collect();
    while cut.ends_with('-') {
        cut.pop();
    }
    if cut == prefix || !valid_script_name(&cut) {
        format!("{prefix}-method")
    } else {
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_overload_from_the_key() {
        let t =
            java_method_hook("Lcom/ex/Login;->check(Ljava/lang/String;I[B[[Ljava/lang/Object;J)Z")
                .expect("a well-formed key");
        assert!(
            t.text.contains(r#"const CLASS_NAME = "com.ex.Login";"#),
            "{}",
            t.text
        );
        assert!(
            t.text.contains(r#"const METHOD_NAME = "check";"#),
            "{}",
            t.text
        );
        assert!(
            t.text.contains(
                r#"const PARAMS = ["java.lang.String","int","[B","[[Ljava.lang.Object;","long"];"#
            ),
            "{}",
            t.text
        );
        assert_eq!(t.name_hint, "hook-login-check");
        // No parameters: an empty overload, not every overload.
        let t = java_method_hook("La/B$Inner;-><init>()V").expect("a constructor");
        assert!(t.text.contains("const PARAMS = [];"), "{}", t.text);
        assert!(t.text.contains(r#""$init""#), "{}", t.text);
        assert_eq!(t.name_hint, "hook-inner-init");
    }

    #[test]
    fn malformed_keys_make_no_template() {
        for key in [
            "",
            "Lcom/ex/A;",
            "Lcom/ex/A;->(I)V",
            "Lcom/ex/A;->m(I",
            "Lcom/ex/A;->m(I)",
            "Lcom/ex/A;->m(Q)V",
            "Lcom/ex/A;->m(Ljava/lang/String)V",
            "Lcom/ex/A;->m([)V",
            "com/ex/A->m()V",
        ] {
            assert!(java_method_hook(key).is_err(), "{key:?}");
        }
        let many = format!(
            "La;->m({})V",
            "I".repeat(aemu_frida::MAX_TEMPLATE_PARAMS + 1)
        );
        assert!(java_method_hook(&many).is_err());
    }

    #[test]
    fn hostile_names_stay_literals_and_the_name_hint_is_valid() {
        let key = "Lcom/ex/\u{202e}Evil\"+alert`1`+x;->m\u{0007}é()V";
        let t = java_method_hook(key).expect("still a key");
        assert!(!t.text.contains("Evil\"+alert"), "{}", t.text);
        assert!(t.text.contains("Evil\\\"+alert"), "escaped: {}", t.text);
        assert!(valid_script_name(&t.name_hint), "{}", t.name_hint);
        let long = format!("Lcom/{};->{}()V", "a".repeat(200), "b".repeat(200));
        let t = java_method_hook(&long).expect("a long key");
        assert!(valid_script_name(&t.name_hint), "{}", t.name_hint);
        assert!(!format!("{t:?}").contains("aaa"));
    }

    #[test]
    fn hook_refuses_ambiguous_method_key() {
        // The review's probes: a name holding `(…)` or `->` reads as
        // another method, so no template is made.
        for key in [
            "Lc;->a(I)V(J)V",
            "La;->x(I)V;->m(J)V",
            "La;->m(I)VV",
            "La;->m(I)Ljava/lang/String;X",
            "La;->m(I)[",
            "La;->m(I)Ljava/lang/String",
            "La;->m)(I)V",
            "La;->m;x(I)V",
            "La;->m/x(I)V",
            "La;->m.x(I)V",
            "La.b/C;->m()V",
            "La//C;->m()V",
            "L/C;->m()V",
            "La;x;->m()V",
            "La;->m(Lb(;)V",
            "La;->m(Lb.c;)V",
        ] {
            assert_eq!(
                java_method_hook(key),
                Err(HookRefusal::Ambiguous),
                "{key:?}"
            );
        }
        // The plain forms still make a template.
        for key in [
            "Lc;->a(J)V",
            "La;->m(J)V",
            "La/b/C$D;-><init>()V",
            "La;->m(I)[Ljava/lang/String;",
        ] {
            assert!(java_method_hook(key).is_ok(), "{key:?}");
        }
    }

    /// A static initializer runs once, before a hook can be placed, and
    /// `Java.use` has no overload for it: no template that always fails.
    #[test]
    fn a_static_initializer_makes_no_template() {
        for key in ["La/b/C$D;-><clinit>()V", "La;-><clinit>()V"] {
            assert_eq!(
                java_method_hook(key),
                Err(HookRefusal::StaticInitializer),
                "{key:?}"
            );
        }
        // Still read strictly first: a malformed key stays malformed.
        assert_eq!(
            java_method_hook("La;-><clinit>"),
            Err(HookRefusal::Malformed)
        );
    }

    #[test]
    fn hook_refuses_cut_long_name() {
        let n = aemu_frida::MAX_TEMPLATE_INPUT;
        // A class, method or parameter class that the template would cut.
        let class = format!("La{}X;->m()V", "a".repeat(n));
        let method = format!("La;->{}()V", "m".repeat(n + 1));
        let param = format!("La;->m(Lp/{};)V", "q".repeat(2_000));
        for key in [class, method, param] {
            assert_eq!(
                java_method_hook(&key),
                Err(HookRefusal::TooLong),
                "{} bytes",
                key.len()
            );
        }
        // Exactly at the cap is whole.
        let at_cap = format!("L{};->m()V", "a".repeat(n));
        let t = java_method_hook(&at_cap).expect("fits");
        assert!(t.text.contains(&format!("\"{}\"", "a".repeat(n))));
    }

    // ---- M7 T3: one descriptor parser, and "Call this…" ----

    /// `java_method_hook` reads keys through `aemu_frida::parse_overload`
    /// and still gives today's texts: the exact `java_hook_template` of the
    /// parsed overload.
    #[test]
    fn hook_rs_uses_the_shared_params_parser() {
        let key = "Lcom/ex/Login;->check(Ljava/lang/String;I[B[[Ljava/lang/Object;J)Z";
        let o = parse_overload(key).expect("parses");
        assert_eq!(
            o.params,
            aemu_frida::java_params("Ljava/lang/String;I[B[[Ljava/lang/Object;J").expect("list")
        );
        let t = java_method_hook(key).expect("hook");
        assert_eq!(
            t.text,
            java_hook_template("com.ex.Login", "check", Some(&o.params))
        );
        assert_eq!(t.name_hint, "hook-login-check");
    }

    #[test]
    fn call_this_static_and_instance() {
        let t = call_this("Lcom/a/Pin;->check(ILjava/lang/String;Z[BLjava/util/List;CD)Z")
            .expect("callable");
        assert_eq!(t.name_hint, "call-pin-check");
        assert!(
            t.text
                .contains(r#"const ARGS_JSON = "[0, \"\", false, null, null, \"a\", 0]";"#),
            "{}",
            t.text
        );
        assert!(t.text.contains(r#"const CLASS_NAME = "com.a.Pin";"#));
        // The instance template on the first instance; a static method is
        // called once on its class (the kind is checked at run time).
        assert!(t.text.contains(r#"const MODE = "instance";"#), "{}", t.text);
        assert!(t.text.contains("const FIRST_N = 1;"));
        assert!(t.text.contains("ov.type === STATIC_METHOD"));
        let t = call_this("La/B;->m()V").expect("no parameters");
        assert!(t.text.contains(r#"const ARGS_JSON = "[]";"#), "{}", t.text);
        // Read as "Hook this" reads it; constructors are refused too.
        assert_eq!(call_this("La;-><init>()V"), Err(HookRefusal::Constructor));
        assert_eq!(
            call_this("La;-><clinit>()V"),
            Err(HookRefusal::StaticInitializer)
        );
        assert_eq!(call_this("La;->m(I)VV"), Err(HookRefusal::Ambiguous));
        assert_eq!(call_this("La;->m(Q)V"), Err(HookRefusal::Malformed));
        let long = format!("La;->{}()V", "m".repeat(MAX_TEMPLATE_INPUT + 1));
        assert_eq!(call_this(&long), Err(HookRefusal::TooLong));
        assert!(!format!("{:?}", call_this("La/Secret;->m()V")).contains("Secret"));
    }

    // ---- M7 T9: native offset hooks that wait and check (F4 D4.1-D4.4) ----

    const LIB: &str = "base.apk/lib/arm64-v8a/libnative.so";
    const EM_AARCH64: u16 = 183;
    const EM_ARM: u16 = 40;
    const EM_X86_64: u16 = 62;

    /// An AArch64 library model with these `(p_vaddr, filesz)` loads, each
    /// executable and mapped at the file offset equal to its address.
    fn elf_with_loads(loads: &[(u64, u64)]) -> ElfInfo {
        elf_on(EM_AARCH64, loads)
    }

    fn elf_on(machine: u16, loads: &[(u64, u64)]) -> ElfInfo {
        ElfInfo {
            class: aemu_apk::ElfClass::Elf64,
            machine,
            sections: vec![],
            segments: loads
                .iter()
                .map(|&(vaddr, filesz)| aemu_apk::Segment {
                    vaddr,
                    offset: vaddr,
                    filesz,
                    exec: true,
                })
                .collect(),
            symbols: vec![],
            needed: vec![],
            plt: vec![],
            source: aemu_apk::SymbolSource::SectionHeaders,
            notes: vec![],
            truncated: false,
            sections_unreadable: false,
            symbols_unreadable: false,
            plt_unreadable: false,
        }
    }

    /// A file of `len` bytes with `code` at `at`.
    fn file_with(len: usize, at: usize, code: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        if let Some(slot) = bytes.get_mut(at..at + code.len()) {
            slot.copy_from_slice(code);
        }
        bytes
    }

    const PROLOGUE: [u8; 8] = [0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91];

    #[test]
    fn offset_is_vaddr_minus_page_aligned_lowest_load() {
        // (p_vaddr, filesz); the address lies inside the first load (pre-flight #35)
        let info = elf_with_loads(&[(0x1234, 0x8000), (0x20000, 0x8000)]);
        assert_eq!(hook_offset(&info, 0x5678), Some(0x5678 - 0x1000));
        // The lowest load counts, whatever the order of the headers.
        let info = elf_with_loads(&[(0x20000, 0x8000), (0x1234, 0x8000)]);
        assert_eq!(hook_offset(&info, 0x20010), Some(0x1f010));
        // A library linked at 0 has offset == vaddr.
        let info = elf_with_loads(&[(0, 0x8000)]);
        assert_eq!(hook_offset(&info, 0x1a2b), Some(0x1a2b));
        // No load: no offset; below the bias: none either (pure, no panic).
        assert_eq!(hook_offset(&elf_with_loads(&[]), 0x10), None);
        assert_eq!(hook_offset(&elf_with_loads(&[(0x5000, 0x10)]), 0x10), None);
    }

    #[test]
    fn vaddr_of_offset_inverts_hook_offset() {
        let info = elf_with_loads(&[(0x1234, 0x8000), (0x20000, 0x8000)]);
        for vaddr in [0x1000u64, 0x1234, 0x5678, 0x20000, 0x27fff] {
            let offset = hook_offset(&info, vaddr).expect("an offset");
            assert_eq!(vaddr_of_offset(&info, offset), Some(vaddr));
        }
        assert_eq!(vaddr_of_offset(&info, 0x10), Some(0x1010));
        assert_eq!(vaddr_of_offset(&elf_with_loads(&[]), 0x10), None);
        assert_eq!(
            vaddr_of_offset(&elf_with_loads(&[(0x1000, 0x10)]), u64::MAX),
            None
        );
    }

    #[test]
    fn function_bytes_read_through_pt_load() {
        // A load whose file offset differs from its address.
        let mut info = elf_with_loads(&[(0x4000, 0x100)]);
        if let Some(seg) = info.segments.first_mut() {
            seg.offset = 0x80;
        }
        let bytes = file_with(0x200, 0x90, &PROLOGUE);
        assert_eq!(function_bytes(&bytes, &info, 0x4010), Some(PROLOGUE));
        // Fewer than 8 bytes left in the load, or outside it: none.
        assert_eq!(function_bytes(&bytes, &info, 0x40f9), None);
        assert_eq!(function_bytes(&bytes, &info, 0x3ff0), None);
        assert_eq!(function_bytes(&bytes, &info, u64::MAX), None);
        // A load that claims more than the file holds.
        assert_eq!(
            function_bytes(bytes.get(..0x94).unwrap_or_default(), &info, 0x4010),
            None
        );
    }

    #[test]
    fn unexported_function_from_disassembly_hookable() {
        // No symbols at all: the address from the disassembly is enough.
        let info = elf_with_loads(&[(0, 0x8000)]);
        let bytes = file_with(0x8000, 0x1a2b, &PROLOGUE);
        let t = native_address_hook(LIB, "arm64-v8a", 0x1a2b, "sub_1a2b", &info, &bytes)
            .expect("hookable");
        assert!(
            t.text.contains(r#"const LIB = "libnative.so";"#),
            "{}",
            t.text
        );
        assert!(t.text.contains(r#"const ABI = "arm64-v8a";"#), "{}", t.text);
        assert!(t.text.contains("const OFFSET = 0x1a2b;"), "{}", t.text);
        assert!(
            t.text.contains(r#"const EXPECT = "fd7bbfa9fd030091";"#),
            "{}",
            t.text
        );
        assert!(
            t.text.contains(r#"const LABEL = "sub_1a2b";"#),
            "{}",
            t.text
        );
        assert_eq!(t.name_hint, "hook-sub-1a2b");
        assert!(valid_script_name(&t.name_hint));
        // A library linked above 0: OFFSET is the rebased one.
        let info = elf_with_loads(&[(0x10000, 0x8000)]);
        let bytes = file_with(0x18000, 0x10400, &PROLOGUE);
        let t =
            native_address_hook(LIB, "arm64-v8a", 0x10400, "f", &info, &bytes).expect("hookable");
        assert!(t.text.contains("const OFFSET = 0x400;"), "{}", t.text);
        // A hostile label stays a literal and Debug shows lengths only.
        let t = native_address_hook(LIB, "arm64-v8a", 0x10400, "x\"+alert(1)+\"", &info, &bytes)
            .expect("hookable");
        assert!(
            t.text.contains(r#"const LABEL = "x\"+alert(1)+\"";"#),
            "{}",
            t.text
        );
        assert!(!format!("{t:?}").contains("alert"));
    }

    #[test]
    fn address_outside_any_load_refused() {
        let mut info = elf_with_loads(&[(0x1234, 0x1000), (0x20000, 0x100)]);
        let bytes = file_with(0x21000, 0, &[]);
        for vaddr in [0x0u64, 0x5678, 0x2234, 0x1fff0, 0x20100, 0x200f9, u64::MAX] {
            assert_eq!(
                native_address_hook(LIB, "arm64-v8a", vaddr, "f", &info, &bytes),
                Err(HookRefusal::OutsideCode),
                "{vaddr:#x}"
            );
        }
        assert!(native_address_hook(LIB, "arm64-v8a", 0x20000, "f", &info, &bytes).is_ok());
        // Data (a load that isn't executable) is no function either.
        if let Some(seg) = info.segments.get_mut(1) {
            seg.exec = false;
        }
        assert_eq!(
            native_address_hook(LIB, "arm64-v8a", 0x20000, "f", &info, &bytes),
            Err(HookRefusal::OutsideCode)
        );
        // An offset a JavaScript number can't hold exactly is refused.
        let info = elf_with_loads(&[(1u64 << 60, 0x100)]);
        assert_eq!(
            native_address_hook(
                LIB,
                "arm64-v8a",
                (1u64 << 60) + (1u64 << 54),
                "f",
                &info,
                &bytes
            ),
            Err(HookRefusal::OutsideCode)
        );
    }

    #[test]
    fn arm32_lib_refused_with_reason() {
        let info = elf_on(EM_ARM, &[(0, 0x1000)]);
        let bytes = file_with(0x1000, 0, &[]);
        let v7 = "base.apk/lib/armeabi-v7a/libold.so";
        assert_eq!(
            native_address_hook(v7, "armeabi-v7a", 0x100, "f", &info, &bytes),
            Err(HookRefusal::Arm32)
        );
        // ARM32 code in another ABI's folder is refused as ARM32 too.
        assert_eq!(
            native_address_hook(LIB, "arm64-v8a", 0x100, "f", &info, &bytes),
            Err(HookRefusal::Arm32)
        );
        // An ABI Frida has no name for, and code for another ABI.
        let arm = elf_with_loads(&[(0, 0x1000)]);
        assert_eq!(
            native_address_hook(LIB, "mips", 0x100, "f", &arm, &bytes),
            Err(HookRefusal::UnknownAbi)
        );
        let x64 = elf_on(EM_X86_64, &[(0, 0x1000)]);
        assert_eq!(
            native_address_hook(LIB, "arm64-v8a", 0x100, "f", &x64, &bytes),
            Err(HookRefusal::AbiMismatch)
        );
        let x86_lib = "base.apk/lib/x86_64/libnative.so";
        assert!(native_address_hook(x86_lib, "x86_64", 0x100, "f", &x64, &bytes).is_ok());
    }

    #[test]
    fn native_address_hook_needs_the_exact_file_name() {
        let info = elf_with_loads(&[(0, 0x1000)]);
        let bytes = file_with(0x1000, 0, &[]);
        assert_eq!(
            native_address_hook(
                "base.apk/lib/arm64-v8a/lib\u{fffd}.so",
                "arm64-v8a",
                0x10,
                "f",
                &info,
                &bytes
            ),
            Err(HookRefusal::Ambiguous)
        );
        for lib in ["base.apk", "base.apk/lib/arm64-v8a/"] {
            assert_eq!(
                native_address_hook(lib, "arm64-v8a", 0x10, "f", &info, &bytes),
                Err(HookRefusal::Malformed),
                "{lib:?}"
            );
        }
        // An odd label is fine: it only names the hook in the output.
        assert!(native_address_hook(LIB, "arm64-v8a", 0x10, "a\u{fffd}b", &info, &bytes).is_ok());
        let t = native_address_hook(LIB, "arm64-v8a", 0x10, "", &info, &bytes).expect("ok");
        assert_eq!(t.name_hint, "hook-method");
    }
}
