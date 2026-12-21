use super::*;

fn test_nonce() -> crate::RunNonce {
    match crate::RunNonce::new_random() {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn names_valid_and_invalid() {
    assert_eq!(MAX_SCRIPT_NAME, 48);
    assert_eq!(MAX_SCRIPT_BYTES, 256 * 1024);
    assert_eq!(MAX_BUNDLE_BYTES, 1024 * 1024);
    let longest = "x".repeat(MAX_SCRIPT_NAME);
    for good in ["a", "0", "my-script-2", "-", longest.as_str()] {
        assert!(valid_script_name(good), "{good:?}");
    }
    let too_long = "x".repeat(MAX_SCRIPT_NAME + 1);
    for bad in [
        "",
        too_long.as_str(),
        "A",
        "My-script",
        "../x",
        "a/b",
        "a\\b",
        "a.b",
        "a.js",
        "a b",
        "a_b",
        "é",
        "a\n",
        "a\0",
        "a\u{202e}",
    ] {
        assert!(!valid_script_name(bad), "{bad:?}");
    }
}

#[test]
fn java_template_uses_exact_overload_when_params_known() {
    let params = vec!["java.lang.String".to_owned(), "int".to_owned()];
    let exact = java_hook_template("com.example.Login", "check", Some(&params));
    assert!(
        exact.contains("const CLASS_NAME = \"com.example.Login\";"),
        "{exact}"
    );
    assert!(exact.contains("const METHOD_NAME = \"check\";"), "{exact}");
    assert!(
        exact.contains("const PARAMS = [\"java.lang.String\",\"int\"];"),
        "{exact}"
    );
    assert!(exact.contains(".overload(...PARAMS)"), "{exact}");
    assert!(exact.contains("Java.perform("), "{exact}");
    assert!(exact.contains("Java.use(CLASS_NAME)"), "{exact}");

    // Without parameter types: every overload.
    let every = java_hook_template("com.example.Login", "check", None);
    assert!(every.contains("const PARAMS = null;"), "{every}");
    assert!(every.contains(".overloads"), "{every}");

    // No parameters at all is still an exact overload (the empty one).
    let none = java_hook_template("a.B", "c", Some(&[]));
    assert!(none.contains("const PARAMS = [];"), "{none}");

    // A constructor is the bridge's `$init`.
    let init = java_hook_template("a.B", "<init>", None);
    assert!(init.contains("const METHOD_NAME = \"$init\";"), "{init}");

    // The empty template is a script the packer accepts, and says what
    // the global scope offers.
    assert!(!EMPTY_TEMPLATE.trim().is_empty());
    assert!(EMPTY_TEMPLATE.contains("Java"));
    assert!(EMPTY_TEMPLATE.contains("registerClass"));
    for t in [EMPTY_TEMPLATE, exact.as_str(), every.as_str()] {
        assert!(crate::script_bundle("t", t, &[], &test_nonce()).is_ok());
        assert!(!t.contains("Script.evaluate"));
    }
}

/// Lines of `t` that hold no input: everything but the `const … = …;`
/// lines the inputs go into.
fn fixed_lines(t: &str) -> Vec<&str> {
    t.lines()
        .filter(|l| {
            !(l.starts_with("const CLASS_NAME = ")
                || l.starts_with("const METHOD_NAME = ")
                || l.starts_with("const PARAMS = ")
                || l.starts_with("const LIB = ")
                || l.starts_with("const SYMBOL = "))
        })
        .collect()
}

#[test]
fn templates_escape_their_inputs() {
    const HOSTILE: [&str; 6] = [
        "a\"; Java.perform = null; \"",
        "x\n}); send('owned'); //",
        "\\\"",
        "*/ /* `${x}` </script>",
        "a\u{2028}b\u{2029}c",
        "\u{0}\u{1b}[31m\u{202e}",
    ];
    let java_plain = java_hook_template("a.B", "c", Some(&["int".to_owned()]));
    let native_plain = native_hook_template("libx.so", "f");
    for h in HOSTILE {
        let params = vec![h.to_owned(), "int".to_owned()];
        for t in [
            java_hook_template(h, h, Some(&params)),
            java_hook_template(h, "c", None),
        ] {
            let lit = serde_json::to_string(h).unwrap_or_default();
            assert!(!t.contains(h) || lit.contains(h), "raw input in {t}");
            assert!(!t.contains('\u{2028}') && !t.contains('\u{2029}'), "{t:?}");
            assert!(!t.chars().any(|c| c.is_control() && c != '\n'), "{t:?}");
            assert!(!t.chars().any(aemu_adb::is_invisible_format), "{t:?}");
            // The structure never changes with the input.
            assert_eq!(fixed_lines(&t), fixed_lines(&java_plain), "{t}");
        }
        let n = native_hook_template(h, h);
        assert!(!n.contains('\u{2028}') && !n.contains('\u{2029}'), "{n:?}");
        assert!(!n.chars().any(|c| c.is_control() && c != '\n'), "{n:?}");
        assert!(!n.chars().any(aemu_adb::is_invisible_format), "{n:?}");
        assert_eq!(fixed_lines(&n), fixed_lines(&native_plain), "{n}");
        // Each input reads back as itself from its literal.
        let lib_line = n
            .lines()
            .find(|l| l.starts_with("const LIB = "))
            .unwrap_or_default();
        let lit = lib_line
            .strip_prefix("const LIB = ")
            .and_then(|l| l.strip_suffix(';'))
            .unwrap_or_default();
        assert_eq!(serde_json::from_str::<String>(lit).ok().as_deref(), Some(h));
    }
    // Inputs are capped.
    let huge = "a".repeat(100_000);
    let many: Vec<String> = (0..1000).map(|i| format!("p{i}")).collect();
    assert!(java_hook_template(&huge, &huge, Some(&many)).len() < 64 * 1024);
    assert!(native_hook_template(&huge, &huge).len() < 64 * 1024);
}

#[test]
fn native_template_uses_frida_17_api() {
    let t = native_hook_template("libnative-lib.so", "Java_com_x_Check_isRooted");
    assert!(t.contains("const LIB = \"libnative-lib.so\";"), "{t}");
    assert!(
        t.contains("const SYMBOL = \"Java_com_x_Check_isRooted\";"),
        "{t}"
    );
    assert!(t.contains("Process.findModuleByName(LIB)"), "{t}");
    assert!(t.contains("module.findExportByName(SYMBOL)"), "{t}");
    assert!(t.contains("Interceptor.attach("), "{t}");
    assert!(t.contains("// retval.replace(1);"), "{t}");
    assert!(t.contains("const WAIT_MS = 30000;"), "{t}");
    for removed in [
        "Module.findExportByName(",
        "Module.getExportByName(",
        "Module.findBaseAddress(",
        "Module.getBaseAddress(",
        "Module.enumerateExports",
        "Module.ensureInitialized(",
    ] {
        assert!(!t.contains(removed), "uses Frida 16's {removed}");
    }
    assert!(crate::script_bundle("n", &t, &[], &test_nonce()).is_ok());
}
