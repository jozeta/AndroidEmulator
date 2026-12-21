//! "Hook this" on a method of the DEX browser (M6 decision 2): the method's
//! key (`Lcls;->name(params)ret`, hostile text from the APK) as the *Java
//! method hook* template for that exact overload, and a script name to
//! suggest. "Hook this" on a native symbol (M6 T19) makes the *Native
//! export hook* of that library and symbol, only when both names are
//! exactly the ones in the APK. Everything from the key goes into the template as JSON string
//! literals (`java_hook_template`); nothing here logs, and `Debug` shows
//! lengths only.

use aemu_frida::{
    MAX_SCRIPT_NAME, MAX_TEMPLATE_INPUT, MAX_TEMPLATE_PARAMS, java_hook_template,
    native_hook_template, valid_script_name,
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
    /// The reader cut the name (no NUL before its table's end), so it isn't
    /// the name the library resolves.
    Cut,
    /// A static initializer (`<clinit>`): it runs once, before a hook can be
    /// placed, and `Java.use` has no overload for it, so its template would
    /// always fail.
    StaticInitializer,
}

/// The name suggested when the method's names give nothing usable.
const FALLBACK_NAME: &str = "hook-method";

/// Characters a DEX name never holds that would change how a key, or the
/// Java name made from it, reads: a name holding one is refused rather
/// than read as some other method.
const NAME_BREAKERS: &[char] = &['(', ')', ';', '/', '.', '[', '<', '>'];

/// The Java method hook of method `key` (`Lcls;->name(params)ret`) for that
/// exact overload (Frida's names: `int`, `java.lang.String`, `[B`,
/// `[Ljava.lang.String;`). The key is built from raw DEX names, so it is
/// read strictly: one `->`, names without [`NAME_BREAKERS`] (`<init>` and
/// `<clinit>` aside), parameters that parse whole, one return descriptor
/// that ends the key; a well-formed `<clinit>` is then refused
/// ([`HookRefusal::StaticInitializer`]). A name the template would cut (over
/// `MAX_TEMPLATE_INPUT` characters) is refused too: the template must name
/// exactly the method shown, or not be made.
pub fn java_method_hook(key: &str) -> Result<HookTemplate, HookRefusal> {
    let (class_desc, rest) = key.split_once("->").ok_or(HookRefusal::Malformed)?;
    if rest.contains("->") {
        return Err(HookRefusal::Ambiguous);
    }
    let class = class_name(class_desc)?;
    let (name, sig) = rest.split_once('(').ok_or(HookRefusal::Malformed)?;
    if name.is_empty() {
        return Err(HookRefusal::Malformed);
    }
    if !matches!(name, "<init>" | "<clinit>") && name.contains(NAME_BREAKERS) {
        return Err(HookRefusal::Ambiguous);
    }
    let (params, ret) = sig.split_once(')').ok_or(HookRefusal::Malformed)?;
    let params = frida_params(params)?;
    match descriptor(ret, true) {
        Ok((_, len)) if len == ret.len() => {}
        Ok(_) | Err(_) => return Err(HookRefusal::Ambiguous),
    }
    if name == "<clinit>" {
        return Err(HookRefusal::StaticInitializer);
    }
    let too_long = |t: &str| t.chars().count() > MAX_TEMPLATE_INPUT;
    if too_long(&class) || too_long(name) || params.iter().any(|p| too_long(p)) {
        return Err(HookRefusal::TooLong);
    }
    Ok(HookTemplate {
        name_hint: name_hint(&class, name),
        text: java_hook_template(&class, name, Some(&params)),
    })
}

/// The longest symbol name a native hook takes: the ELF reader keeps at
/// most `MAX_SYMBOL_NAME` bytes and stops before a character that would
/// pass it, so a name within 3 bytes of that cap may have been cut.
pub const NATIVE_NAME_CAP: usize = aemu_apk::MAX_SYMBOL_NAME - 4;

/// Whether `name` is text exactly as the APK holds it: nothing the readers
/// replaced (U+FFFD), and no control or invisible character, which the
/// readers replace or the views leave out.
fn exact_text(name: &str) -> bool {
    !name.chars().any(|c| {
        c == char::REPLACEMENT_CHARACTER || c.is_control() || aemu_adb::is_invisible_format(c)
    })
}

/// The file name of library `lib_key` (`<apk>/lib/<abi>/<file>`).
fn lib_file(lib_key: &str) -> Result<&str, HookRefusal> {
    let (_, entry) = super::split_entry_key(lib_key).ok_or(HookRefusal::Malformed)?;
    Ok(entry.rsplit('/').next().unwrap_or(entry))
}

/// Why [`native_export_hook`] would refuse, without making the template
/// (the views ask this for every row they show).
pub fn native_hook_refusal(lib_key: &str, symbol: &str, name_cut: bool) -> Option<HookRefusal> {
    let file = match lib_file(lib_key) {
        Ok(f) => f,
        Err(r) => return Some(r),
    };
    if file.is_empty() || symbol.is_empty() {
        return Some(HookRefusal::Malformed);
    }
    if name_cut {
        return Some(HookRefusal::Cut);
    }
    if !exact_text(file) || !exact_text(symbol) {
        return Some(HookRefusal::Ambiguous);
    }
    if symbol.len() > NATIVE_NAME_CAP || file.chars().count() > MAX_TEMPLATE_INPUT {
        return Some(HookRefusal::TooLong);
    }
    None
}

/// The Native export hook of `symbol` in the library whose entry key is
/// `lib_key` (`<apk>/lib/<abi>/<file>`): Frida finds a module by its file
/// name, so the template names the key's last part. Both names must be
/// exact (see [`exact_text`]) and whole: a symbol the ELF reader marked
/// cut (`name_cut`), one that may have been cut at its length cap
/// ([`NATIVE_NAME_CAP`]) or a file name the template would cut is refused,
/// never shortened.
pub fn native_export_hook(
    lib_key: &str,
    symbol: &str,
    name_cut: bool,
) -> Result<HookTemplate, HookRefusal> {
    if let Some(r) = native_hook_refusal(lib_key, symbol, name_cut) {
        return Err(r);
    }
    let file = lib_file(lib_key)?;
    Ok(HookTemplate {
        name_hint: name_hint("", symbol),
        text: native_hook_template(file, symbol),
    })
}

/// Class descriptor `Lpkg/Cls;` as its Java name: each `/` part is
/// non-empty and holds no [`NAME_BREAKERS`].
fn class_name(desc: &str) -> Result<String, HookRefusal> {
    let inner = desc
        .strip_prefix('L')
        .and_then(|d| d.strip_suffix(';'))
        .ok_or(HookRefusal::Malformed)?;
    if inner.is_empty() {
        return Err(HookRefusal::Malformed);
    }
    if inner
        .split('/')
        .any(|part| part.is_empty() || part.contains(NAME_BREAKERS))
    {
        return Err(HookRefusal::Ambiguous);
    }
    Ok(inner.replace('/', "."))
}

/// The descriptor at the start of `s` as Frida names it, and its length;
/// `V` only where `void_ok`.
fn descriptor(s: &str, void_ok: bool) -> Result<(String, usize), HookRefusal> {
    let dims = s.bytes().take_while(|b| *b == b'[').count();
    if dims > 255 {
        return Err(HookRefusal::Malformed);
    }
    // `[` is one byte, so `dims` is a character boundary.
    let base = s.get(dims..).ok_or(HookRefusal::Malformed)?;
    let len = match base.bytes().next().ok_or(HookRefusal::Malformed)? {
        b'V' if void_ok && dims == 0 => 1,
        b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => 1,
        b'L' => {
            let end = base.find(';').ok_or(HookRefusal::Malformed)?;
            let class = base.get(..=end).ok_or(HookRefusal::Malformed)?;
            class_name(class)?;
            end + 1
        }
        _ => return Err(HookRefusal::Malformed),
    };
    let end = dims + len;
    let desc = s.get(..end).ok_or(HookRefusal::Malformed)?;
    let name = if dims > 0 {
        desc.replace('/', ".")
    } else {
        aemu_apk::java_type(desc)
    };
    Ok((name, end))
}

/// The parameter descriptors as Frida's `overload(…)` names them: a
/// primitive or class by its Java name, an array as its descriptor with
/// dots. The whole list must parse; more than Frida takes is too long.
fn frida_params(mut list: &str) -> Result<Vec<String>, HookRefusal> {
    let mut out = Vec::new();
    while !list.is_empty() {
        if out.len() >= MAX_TEMPLATE_PARAMS {
            return Err(HookRefusal::TooLong);
        }
        let (name, len) = descriptor(list, false)?;
        out.push(name);
        list = list.get(len..).ok_or(HookRefusal::Malformed)?;
    }
    Ok(out)
}

/// `hook-<class>-<method>` in lower case, only `[a-z0-9-]`, at most
/// `MAX_SCRIPT_NAME` characters.
fn name_hint(class: &str, method: &str) -> String {
    let simple = class.rsplit(['.', '$']).next().unwrap_or(class);
    let mut out = String::from("hook");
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
    if cut == "hook" || !valid_script_name(&cut) {
        FALLBACK_NAME.to_owned()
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
        let many = format!("La;->m({})V", "I".repeat(MAX_TEMPLATE_PARAMS + 1));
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

    // ---- M6 T19: the native export hook ----

    const LIB: &str = "base.apk/lib/arm64-v8a/libnative.so";

    #[test]
    fn native_hook_names_library_and_symbol_exactly() {
        let t = native_export_hook(LIB, "Java_com_ex_Native_check", false).expect("plain names");
        assert!(
            t.text.contains(r#"const LIB = "libnative.so";"#),
            "{}",
            t.text
        );
        assert!(
            t.text
                .contains(r#"const SYMBOL = "Java_com_ex_Native_check";"#),
            "{}",
            t.text
        );
        assert_eq!(t.name_hint, "hook-java-com-ex-native-check");
        assert!(valid_script_name(&t.name_hint));
        // Hostile but exact text stays a literal.
        let t = native_export_hook(LIB, "x\"+alert(1)+\"", false).expect("exact");
        assert!(
            t.text.contains(r#"const SYMBOL = "x\"+alert(1)+\"";"#),
            "{}",
            t.text
        );
        assert!(!format!("{t:?}").contains("alert"));
    }

    #[test]
    fn native_hook_refuses_a_cut_name() {
        assert_eq!(native_export_hook(LIB, "zapq", true), Err(HookRefusal::Cut));
        assert_eq!(
            native_hook_refusal(LIB, "zapq", true),
            Some(HookRefusal::Cut)
        );
        assert_eq!(native_hook_refusal(LIB, "zapq", false), None);
        assert_eq!(
            native_hook_refusal(LIB, "a\u{fffd}", false),
            Some(HookRefusal::Ambiguous)
        );
    }

    #[test]
    fn native_hook_refuses_what_it_cant_name_exactly() {
        for symbol in ["a\u{fffd}b", "a\u{202e}b", "a\u{7}b", "a\nb"] {
            assert_eq!(
                native_export_hook(LIB, symbol, false),
                Err(HookRefusal::Ambiguous),
                "{symbol:?}"
            );
        }
        assert_eq!(
            native_export_hook("base.apk/lib/arm64-v8a/lib\u{fffd}.so", "f", false),
            Err(HookRefusal::Ambiguous)
        );
        // A name the ELF reader may have cut at its cap.
        let long = "a".repeat(aemu_apk::MAX_SYMBOL_NAME);
        assert_eq!(
            native_export_hook(LIB, &long, false),
            Err(HookRefusal::TooLong)
        );
        let fits = "a".repeat(NATIVE_NAME_CAP);
        assert!(native_export_hook(LIB, &fits, false).is_ok());
        assert_eq!(
            native_export_hook(LIB, &"a".repeat(NATIVE_NAME_CAP + 1), false),
            Err(HookRefusal::TooLong)
        );
        for (lib, symbol) in [
            ("base.apk", "f"),
            ("base.apk/lib/arm64-v8a/", "f"),
            (LIB, ""),
        ] {
            assert_eq!(
                native_export_hook(lib, symbol, false),
                Err(HookRefusal::Malformed),
                "{lib:?} {symbol:?}"
            );
        }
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
}
