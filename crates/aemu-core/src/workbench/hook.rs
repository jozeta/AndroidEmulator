//! "Hook this" on a method of the DEX browser (M6 decision 2): the method's
//! key (`Lcls;->name(params)ret`, hostile text from the APK) as the *Java
//! method hook* template for that exact overload, and a script name to
//! suggest. Everything from the key goes into the template as JSON string
//! literals (`java_hook_template`); nothing here logs, and `Debug` shows
//! lengths only.

use aemu_frida::{MAX_SCRIPT_NAME, MAX_TEMPLATE_PARAMS, java_hook_template, valid_script_name};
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

/// The name suggested when the method's names give nothing usable.
const FALLBACK_NAME: &str = "hook-method";

/// The Java method hook of method `key` with its exact parameter types
/// (Frida's names: `int`, `java.lang.String`, `[B`, `[Ljava.lang.String;`);
/// `None` when the key isn't a well-formed method key.
pub fn java_method_hook(key: &str) -> Option<HookTemplate> {
    let (class_desc, rest) = key.split_once("->")?;
    let class = aemu_apk::java_class_name(class_desc)?;
    let (name, sig) = rest.split_once('(')?;
    if name.is_empty() {
        return None;
    }
    let (params, ret) = sig.split_once(')')?;
    if ret.is_empty() {
        return None;
    }
    let params = frida_params(params)?;
    Some(HookTemplate {
        name_hint: name_hint(&class, name),
        text: java_hook_template(&class, name, Some(&params)),
    })
}

/// The parameter descriptors as Frida's `overload(…)` names them: a
/// primitive or class by its Java name, an array as its descriptor with
/// dots. `None` for a malformed list or more than Frida takes.
fn frida_params(mut list: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    while !list.is_empty() {
        if out.len() >= MAX_TEMPLATE_PARAMS {
            return None;
        }
        let dims = list.bytes().take_while(|b| *b == b'[').count();
        // `[` is one byte, so `dims` is a character boundary.
        let base = list.get(dims..)?;
        let len = match base.bytes().next()? {
            b'L' => base.find(';')?.checked_add(1)?,
            b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => 1,
            _ => return None,
        };
        let end = dims.checked_add(len)?;
        let desc = list.get(..end)?;
        out.push(if dims > 0 {
            desc.replace('/', ".")
        } else {
            aemu_apk::java_type(desc)
        });
        list = list.get(end..)?;
    }
    Some(out)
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
            assert_eq!(java_method_hook(key), None, "{key:?}");
        }
        let many = format!("La;->m({})V", "I".repeat(MAX_TEMPLATE_PARAMS + 1));
        assert_eq!(java_method_hook(&many), None);
    }

    #[test]
    fn hostile_names_stay_literals_and_the_name_hint_is_valid() {
        let key = "Lcom/ex/\u{202e}Evil\";alert(1);//;->m\u{0007}é()V";
        let t = java_method_hook(key).expect("still a key");
        assert!(!t.text.contains("Evil\";alert"), "{}", t.text);
        assert!(t.text.contains("Evil\\\";alert"), "escaped: {}", t.text);
        assert!(valid_script_name(&t.name_hint), "{}", t.name_hint);
        let long = format!("Lcom/{};->{}()V", "a".repeat(200), "b".repeat(200));
        let t = java_method_hook(&long).expect("a long key");
        assert!(valid_script_name(&t.name_hint), "{}", t.name_hint);
        assert!(!format!("{t:?}").contains("aaa"));
    }
}
