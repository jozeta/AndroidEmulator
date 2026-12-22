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
                || l.starts_with("const ABI = ")
                || l.starts_with("const ARCH = ")
                || l.starts_with("const LABEL = "))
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
    let native_plain = native_offset_template("libx.so", "arm64-v8a", 0x10, [0; 8], "f");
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
        let n = native_offset_template(h, "arm64-v8a", 0x10, [0; 8], h);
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
    assert!(native_offset_template(&huge, &huge, 1, [0; 8], &huge).len() < 64 * 1024);
}

#[test]
fn native_template_uses_frida_17_api() {
    let t = native_offset_template(
        "libnative-lib.so",
        "x86_64",
        0x2040,
        [0x55, 0x48, 0x89, 0xe5, 0, 0, 0, 0],
        "Java_com_x_Check_isRooted",
    );
    assert!(t.contains("const LIB = \"libnative-lib.so\";"), "{t}");
    assert!(
        t.contains("const LABEL = \"Java_com_x_Check_isRooted\";"),
        "{t}"
    );
    assert!(t.contains("Process.findModuleByName(LIB)"), "{t}");
    assert!(
        t.contains("Module.findGlobalExportByName('android_dlopen_ext')"),
        "{t}"
    );
    assert!(t.contains("Interceptor.attach("), "{t}");
    assert!(t.contains("// retval.replace(1);"), "{t}");
    for removed in [
        "Module.findExportByName(",
        "Module.getExportByName(",
        "Module.findBaseAddress(",
        "Module.getBaseAddress(",
        "Module.enumerateExports",
        "Module.ensureInitialized(",
        "setTimeout(attach",
    ] {
        assert!(!t.contains(removed), "uses Frida 16's {removed}");
    }
    assert!(crate::script_bundle("n", &t, &[], &test_nonce()).is_ok());
}

// ---- M7 T9: native offset hooks that wait and check (F4 D4.1-D4.4) ----

#[test]
fn template_checks_abi_and_bytes_and_has_no_timeout() {
    let js = native_offset_template(
        "libnative.so",
        "arm64-v8a",
        0x1a2b,
        [0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91],
        "sub_1a2b",
    );
    assert!(js.contains("const ABI = \"arm64-v8a\";") && js.contains("const OFFSET = 0x1a2b;"));
    assert!(js.contains("const EXPECT = \"fd7bbfa9fd030091\";"));
    assert!(js.contains("Process.attachModuleObserver") && js.contains("android_dlopen_ext"));
    assert!(
        js.contains("This library is for ")
            && js.contains("The code at this offset differs from the analysed file")
    );
    assert!(!js.contains("WAIT_MS"));
    assert!(!js.contains("setTimeout(attach"), "no polling: {js}");
    // OFFSET is a number from our own u64, and the template says so.
    assert!(js.contains("formatted from a 64-bit number"), "{js}");
}

#[test]
fn abi_map_arm64_x64_ia32() {
    assert_eq!(frida_arch("arm64-v8a"), Some("arm64"));
    assert_eq!(frida_arch("x86_64"), Some("x64"));
    assert_eq!(frida_arch("x86"), Some("ia32"));
    for other in ["armeabi-v7a", "armeabi", "mips", "riscv64", "", "ARM64-V8A"] {
        assert_eq!(frida_arch(other), None, "{other:?}");
    }
    let t = native_offset_template("l.so", "x86", 0, [0; 8], "f");
    assert!(t.contains("const ARCH = \"ia32\";"), "{t}");
    // An ABI Frida has no name for never matches Process.arch.
    let t = native_offset_template("l.so", "mips", 0, [0; 8], "f");
    assert!(t.contains("const ARCH = null;"), "{t}");
    assert!(t.contains("Process.arch !== ARCH"), "{t}");
}

#[test]
fn already_loaded_module_handled_first() {
    let t = native_offset_template("libx.so", "arm64-v8a", 0x40, [1; 8], "f");
    let first = t.find("const loaded = Process.findModuleByName(LIB);");
    let observer = t.find("Process.attachModuleObserver({");
    let dlopen = t.find("Module.findGlobalExportByName('android_dlopen_ext')");
    assert!(
        first.is_some() && observer.is_some() && dlopen.is_some(),
        "{t}"
    );
    assert!(first < observer && observer < dlopen, "{t}");
    // One hook at most, however many times the library is seen.
    assert!(t.contains("if (done) {"), "{t}");
    // The arch and the bytes are checked before anything is attached.
    let arch = t.find("Process.arch !== ARCH");
    let bytes = t.find("found !== EXPECT");
    let attach = t.find("Interceptor.attach(target");
    assert!(arch.is_some() && bytes.is_some() && attach.is_some(), "{t}");
    assert!(arch < bytes && bytes < attach, "{t}");
}

#[test]
fn offset_and_expect_are_formatted_from_numbers() {
    let t = native_offset_template("l.so", "x86_64", u64::MAX, [0xab; 8], "f");
    assert!(t.contains("const OFFSET = 0xffffffffffffffff;"), "{t}");
    assert!(t.contains("const EXPECT = \"abababababababab\";"), "{t}");
}

// ---- M7 T3: method caller and try-every-value templates (F5) ----

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
    }
}

fn pin() -> Overload {
    match parse_overload("Lcom/a/Pin;->check(I)Z") {
        Ok(o) => o,
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn range_over_one_million_values_refused() {
    let o = pin();
    // 1 000 001 values.
    assert!(
        try_every_template(
            &o,
            &TryValues::Range {
                from: 0,
                to: 1_000_000,
                step: 1
            },
            &StopWhen::NoThrow
        )
        .is_err()
    );
    let (_, f) = try_every_template(
        &o,
        &TryValues::Range {
            from: 0,
            to: 9_999,
            step: 1,
        },
        &StopWhen::Returns("true".into()),
    )
    .expect("10 000 values");
    assert_eq!(f.calls, 10_000);
    assert_eq!(f.target, "com.a.Pin.check");
    assert!(f.per_second > 0);
    // Exactly 1 000 000 is allowed; a step that leads away or is 0 is not.
    assert!(
        try_every_template(
            &o,
            &TryValues::Range {
                from: 1,
                to: 1_000_000,
                step: 1
            },
            &StopWhen::NoThrow
        )
        .is_ok()
    );
    for (from, to, step) in [(0, 10, 0), (0, 10, -1), (10, 0, 1)] {
        assert_eq!(
            try_every_template(&o, &TryValues::Range { from, to, step }, &StopWhen::NoThrow)
                .map(|_| ()),
            Err(ScriptError::BadRange),
            "{from} {to} {step}"
        );
    }
    let (_, f) = try_every_template(
        &o,
        &TryValues::Range {
            from: 10,
            to: 0,
            step: -3,
        },
        &StopWhen::NoThrow,
    )
    .expect("downwards");
    assert_eq!(f.calls, 4);
    // Beyond what a JS number holds exactly.
    assert_eq!(
        try_every_template(
            &o,
            &TryValues::Range {
                from: i64::MAX - 5,
                to: i64::MAX,
                step: 1
            },
            &StopWhen::NoThrow
        )
        .map(|_| ()),
        Err(ScriptError::BadRange)
    );
}

#[test]
fn every_input_is_a_json_string_literal() {
    let o = parse_overload("Lcom/a/X;->m(Ljava/lang/String;)V").expect("key");
    let js = call_static_template(&o, r#"["');alert(1)//"]"#).expect("template");
    assert!(
        js.contains(r#"const ARGS_JSON = "[\"');alert(1)//\"]";"#),
        "{js}"
    );
    assert!(js.contains(r#"const CLASS_NAME = "com.a.X";"#), "{js}");
    assert!(js.contains(r#"const METHOD_NAME = "m";"#), "{js}");
    assert!(
        js.contains(r#"const PARAMS = ["java.lang.String"];"#),
        "{js}"
    );
    // A list line and a stop value stay literals too.
    let (js, _) = try_every_template(
        &pin(),
        &TryValues::List(vec!["\"+alert(1)+\"\u{2028}".into()]),
        &StopWhen::Returns(r#""</script>\"x""#.into()),
    )
    .expect("template");
    assert!(!js.contains("\"+alert(1)+\""), "{js}");
    assert!(!js.contains('\u{2028}'), "{js}");
    assert!(js.contains("const STOP_JSON = \""), "{js}");
    assert!(crate::script_bundle("n", &js, &[], &test_nonce()).is_ok());
}

#[test]
fn call_arguments_are_checked_against_the_overload() {
    let o = parse_overload("Lcom/a/X;->m(IJ)V").expect("key");
    assert!(call_static_template(&o, "[1, 2]").is_ok());
    for bad in ["[1]", "[1,2,3]", "{}", "1", "not json", ""] {
        assert_eq!(
            call_static_template(&o, bad).map(|_| ()),
            Err(ScriptError::BadArguments),
            "{bad:?}"
        );
    }
    let long = format!("[\"{}\", 1]", "a".repeat(MAX_TEMPLATE_INPUT));
    assert_eq!(
        call_static_template(&o, &long).map(|_| ()),
        Err(ScriptError::InputTooLong)
    );
    let none = parse_overload("La;->m()V").expect("key");
    assert!(call_static_template(&none, "[]").is_ok());
    // Constructors and static initializers aren't called by a template.
    for key in ["La;-><init>()V", "La;-><clinit>()V"] {
        let o = parse_overload(key).expect("parses");
        assert_eq!(
            call_static_template(&o, "[]").map(|_| ()),
            Err(ScriptError::NotCallable)
        );
    }
}

#[test]
fn templates_check_the_kind_at_run_time() {
    let o = pin();
    let js = call_static_template(&o, "[1]").expect("static");
    assert!(js.contains(r#"const MODE = "static";"#), "{js}");
    assert!(js.contains("ov.type === STATIC_METHOD"), "{js}");
    let js = call_instance_template(&o, "[1]", 3).expect("instance");
    assert!(js.contains(r#"const MODE = "instance";"#), "{js}");
    assert!(js.contains("const FIRST_N = 3;"), "{js}");
    assert!(js.contains("Java.choose(CLASS_NAME"), "{js}");
    assert!(crate::script_bundle("n", &js, &[], &test_nonce()).is_ok());
}

#[test]
fn instance_first_n_1_to_100() {
    let o = pin();
    for n in [1, 50, 100] {
        assert!(call_instance_template(&o, "[1]", n).is_ok(), "{n}");
    }
    for n in [0, 101, u32::MAX] {
        assert_eq!(
            call_instance_template(&o, "[1]", n).map(|_| ()),
            Err(ScriptError::BadInstanceCount),
            "{n}"
        );
    }
}

#[test]
fn list_over_10_000_lines_refused() {
    let o = pin();
    let lines: Vec<String> = (0..10_000).map(|i| i.to_string()).collect();
    let (_, f) =
        try_every_template(&o, &TryValues::List(lines.clone()), &StopWhen::NoThrow).expect("fits");
    assert_eq!(f.calls, 10_000);
    let mut more = lines;
    more.push("x".into());
    assert_eq!(
        try_every_template(&o, &TryValues::List(more), &StopWhen::NoThrow).map(|_| ()),
        Err(ScriptError::TooManyValues)
    );
    assert_eq!(
        try_every_template(&o, &TryValues::List(Vec::new()), &StopWhen::NoThrow).map(|_| ()),
        Err(ScriptError::NoValues)
    );
}

#[test]
fn list_line_over_1_kib_refused() {
    let o = pin();
    let at_cap = "a".repeat(MAX_TEMPLATE_INPUT);
    assert!(try_every_template(&o, &TryValues::List(vec![at_cap]), &StopWhen::NoThrow).is_ok());
    let over = "a".repeat(MAX_TEMPLATE_INPUT + 1);
    assert_eq!(
        try_every_template(&o, &TryValues::List(vec![over]), &StopWhen::NoThrow).map(|_| ()),
        Err(ScriptError::InputTooLong)
    );
    // The stop value has the same cap, and must be one JSON value.
    let one = || TryValues::List(vec!["1".into()]);
    let long_stop = format!("\"{}\"", "a".repeat(MAX_TEMPLATE_INPUT));
    assert_eq!(
        try_every_template(&o, &one(), &StopWhen::Returns(long_stop)).map(|_| ()),
        Err(ScriptError::InputTooLong)
    );
    for bad in ["", "tru", "1 2", "[1,"] {
        assert_eq!(
            try_every_template(&o, &one(), &StopWhen::Returns(bad.into())).map(|_| ()),
            Err(ScriptError::BadStopValue),
            "{bad:?}"
        );
    }
}

#[test]
fn list_script_over_256_kib_refused() {
    let o = pin();
    // 10 000 lines of 30 bytes: within the line count, over the script cap.
    let lines: Vec<String> = (0..10_000).map(|i| format!("{i:030}")).collect();
    assert_eq!(
        try_every_template(&o, &TryValues::List(lines), &StopWhen::NoThrow).map(|_| ()),
        Err(ScriptError::TooLarge)
    );
}

#[test]
fn try_every_needs_one_parameter() {
    for key in ["La;->m()Z", "La;->m(II)Z"] {
        let o = parse_overload(key).expect("key");
        assert_eq!(
            try_every_template(&o, &TryValues::List(vec!["1".into()]), &StopWhen::NoThrow)
                .map(|_| ()),
            Err(ScriptError::NeedsOneParameter),
            "{key}"
        );
    }
}

#[test]
fn progress_once_a_second_and_yield_every_1000() {
    let (js, _) = try_every_template(
        &pin(),
        &TryValues::Range {
            from: 0,
            to: 9,
            step: 1,
        },
        &StopWhen::NoThrow,
    )
    .expect("template");
    assert!(js.contains("const PROGRESS_MS = 1000;"), "{js}");
    assert!(js.contains("const YIELD_EVERY = 1000;"), "{js}");
    assert!(js.contains("setTimeout(step, 0)"), "{js}");
    assert!(js.contains(r#"const STOP_WHEN = "no-throw";"#), "{js}");
    assert!(js.contains("const TOTAL = 10;"), "{js}");
    assert!(crate::script_bundle("n", &js, &[], &test_nonce()).is_ok());
}

#[test]
fn overload_parser_rejects_malformed() {
    let o = parse_overload("Lcom/ex/Login;->check(Ljava/lang/String;I[B[[Ljava/lang/Object;J)Z")
        .expect("well-formed");
    assert_eq!(o.class, "com.ex.Login");
    assert_eq!(o.method, "check");
    assert_eq!(
        o.params,
        [
            "java.lang.String",
            "int",
            "[B",
            "[[Ljava.lang.Object;",
            "long"
        ]
    );
    assert!(!o.is_static, "a key carries no access flags");
    assert!(!format!("{o:?}").contains("Login"));
    for key in [
        "",
        "Lcom/ex/A;",
        "Lcom/ex/A;->(I)V",
        "Lcom/ex/A;->m(I",
        "Lcom/ex/A;->m(I)",
        "Lcom/ex/A;->m(Q)V",
        "Lcom/ex/A;->m([)V",
        "com/ex/A->m()V",
    ] {
        assert!(
            matches!(
                parse_overload(key),
                Err(ScriptError::MalformedKey | ScriptError::AmbiguousKey)
            ),
            "{key:?}"
        );
    }
    for key in [
        "La;->x(I)V;->m(J)V",
        "La;->m(I)VV",
        "La;->m;x(I)V",
        "La.b/C;->m()V",
        "La;->m(Lb.c;)V",
    ] {
        assert_eq!(
            parse_overload(key).map(|_| ()),
            Err(ScriptError::AmbiguousKey),
            "{key:?}"
        );
    }
    let many = format!("La;->m({})V", "I".repeat(MAX_TEMPLATE_PARAMS + 1));
    assert_eq!(
        parse_overload(&many).map(|_| ()),
        Err(ScriptError::TooManyParams)
    );
    assert_eq!(
        java_params("ILjava/lang/String;[J"),
        Ok(vec!["int".into(), "java.lang.String".into(), "[J".into()])
    );
    assert_eq!(java_params(""), Ok(Vec::new()));
}

#[test]
fn overload_parser_mutations_never_panic() {
    const SEEDS: [&str; 4] = [
        "Lcom/a/Pin;->check(I)Z",
        "Lcom/ex/Login;->check(Ljava/lang/String;I[B[[Ljava/lang/Object;J)Z",
        "La/b/C$D;-><init>()V",
        "La;->m(I)[Ljava/lang/String;",
    ];
    const BYTES: &[u8] = b"L;->()[/.$<>IJZVQ\xc3\xa9";
    let mut rng = Rng(0x5EED_007A_5C00_0003);
    for i in 0..10_000 {
        let seed = SEEDS.get(rng.below(SEEDS.len())).copied().unwrap_or("");
        let mut b = seed.as_bytes().to_vec();
        match i % 3 {
            // Truncation.
            0 => b.truncate(rng.below(b.len() + 1)),
            // Byte changes.
            1 => {
                for _ in 0..=rng.below(4) {
                    let at = rng.below(b.len());
                    let with = BYTES.get(rng.below(BYTES.len())).copied().unwrap_or(b'L');
                    if let Some(byte) = b.get_mut(at) {
                        *byte = with;
                    }
                }
            }
            // Random bytes inserted.
            _ => {
                for _ in 0..=rng.below(6) {
                    let at = rng.below(b.len() + 1);
                    b.insert(at, u8::try_from(rng.below(256)).unwrap_or(0));
                }
            }
        }
        let key = String::from_utf8_lossy(&b);
        if let Ok(o) = parse_overload(&key) {
            let _ = call_static_template(&o, "[]");
            let _ = call_instance_template(&o, "[]", 1);
            let _ = try_every_template(&o, &TryValues::List(vec!["1".into()]), &StopWhen::NoThrow);
        }
    }
}

#[test]
fn template_values_debug_shows_lengths_only() {
    let v = TryValues::List(vec!["SECRETPIN".into()]);
    assert!(!format!("{v:?}").contains("SECRETPIN"));
    let s = StopWhen::Returns("\"SECRETPIN\"".into());
    assert!(!format!("{s:?}").contains("SECRETPIN"));
    let (_, f) = try_every_template(&pin(), &v, &s).expect("template");
    assert!(!format!("{f:?}").contains("Pin"));
}
