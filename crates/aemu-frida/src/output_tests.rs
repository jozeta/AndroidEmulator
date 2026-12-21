use super::*;
use crate::BypassPart;
use crate::trace::{API_MAX_CHARS, ARG_MAX_CHARS, MAX_ARGS, Preset};

/// The run nonce every test line here is checked against.
static NONCE: std::sync::LazyLock<crate::RunNonce> =
    std::sync::LazyLock::new(|| match crate::RunNonce::new_random() {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    });

fn psl(line: &str) -> ScriptLine {
    parse_script_line(line, &NONCE)
}

/// A send line of one of our events (`fields` without braces), with the
/// run's nonce.
fn ours(fields: &str) -> String {
    send(&format!(
        r#"{{"aemu":1,{fields},"nonce":"{}"}}"#,
        NONCE.expose()
    ))
}

fn send(payload: &str) -> String {
    format!(r#"{{"type":"send","payload":{payload}}}"#)
}

#[test]
fn console_text_that_looks_like_an_event_is_a_log_line() {
    // console.log prints plain text: an event without the send envelope is
    // only text, whatever it says.
    for line in [
        r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":["x"],"missing":[]}"#,
        r#"{"aemu":1,"kind":"hit","what":"okhttp3","host":"evil.example"}"#,
        r#"{"type":"log","payload":{"aemu":1,"kind":"dropped","n":5}}"#,
        r#"{"type":"send","payload":"{\"aemu\":1,\"kind\":\"dropped\",\"n\":5}"}"#,
        r#"{"type":"send","payload":{"aemu":2,"kind":"dropped","n":5}}"#,
        r#"{"type":"send","payload":{"aemu":"1","kind":"dropped","n":5}}"#,
        r#"{"type":"send","payload":{"kind":"dropped","n":5}}"#,
        r#"{"type":"send","payload":{"aemu":1,"kind":"nope"}}"#,
        "  hooked okhttp3",
    ] {
        assert_eq!(
            parse_inject_line(line),
            InjectLine::Log(line.to_owned()),
            "{line}"
        );
    }
}

#[test]
fn send_event_parses_unpin_ready() {
    let line = send(
        r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":["okhttp3.CertificatePinner.check","TrustManagerImpl.verifyChain"],"missing":["TrustKit"]}"#,
    );
    assert_eq!(
        parse_inject_line(&line),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Unpin,
            hooked: vec![
                "okhttp3.CertificatePinner.check".into(),
                "TrustManagerImpl.verifyChain".into()
            ],
            missing: vec!["TrustKit".into()],
        })
    );
    // CRLF and extra fields are fine.
    let crlf = format!(
        "{}\r\n",
        send(r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":[],"missing":[],"x":0}"#)
    );
    assert_eq!(
        parse_inject_line(&crlf),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Unpin,
            hooked: vec![],
            missing: vec![]
        })
    );
    // Hits, with and without a host; drop counts.
    assert_eq!(
        parse_inject_line(&send(
            r#"{"aemu":1,"kind":"hit","what":"okhttp3.CertificatePinner.check","host":"api.example.com"}"#
        )),
        InjectLine::Event(ScriptEvent::Hit {
            what: "okhttp3.CertificatePinner.check".into(),
            host: Some("api.example.com".into())
        })
    );
    assert_eq!(
        parse_inject_line(&send(r#"{"aemu":1,"kind":"hit","what":"x","host":null}"#)),
        InjectLine::Event(ScriptEvent::Hit {
            what: "x".into(),
            host: None
        })
    );
    assert_eq!(
        parse_inject_line(&send(r#"{"aemu":1,"kind":"dropped","n":17}"#)),
        InjectLine::Event(ScriptEvent::Dropped(17))
    );
    // The trace script's load report (extra fields are ignored).
    for ready in [
        r#"{"aemu":1,"kind":"ready"}"#,
        r#"{"aemu":1,"kind":"ready","x":2}"#,
    ] {
        assert_eq!(
            parse_inject_line(&send(ready)),
            InjectLine::Event(ScriptEvent::Ready),
            "{ready}"
        );
    }
    for bad in [
        r#"{"aemu":2,"kind":"ready"}"#,
        r#"{"kind":"ready"}"#,
        r#"{"aemu":1,"kind":"dropped","n":-1}"#,
        r#"{"aemu":1,"kind":"dropped"}"#,
        r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":"x","missing":[]}"#,
        r#"{"aemu":1,"kind":"hooks","part":"unpin","hooked":[1],"missing":[]}"#,
        r#"{"aemu":1,"kind":"hit"}"#,
    ] {
        let line = send(bad);
        assert_eq!(
            parse_inject_line(&line),
            InjectLine::Log(line.clone()),
            "{bad}"
        );
    }
    // Lists and names are capped.
    let many: Vec<String> = (0..150)
        .map(|i| format!("\"{}{i}\"", "h".repeat(300)))
        .collect();
    let line = send(&format!(
        r#"{{"aemu":1,"kind":"hooks","part":"unpin","hooked":[{}],"missing":[]}}"#,
        many.join(",")
    ));
    assert!(line.len() <= MAX_LINE);
    match parse_inject_line(&line) {
        InjectLine::Event(ScriptEvent::HooksReady { hooked, .. }) => {
            assert_eq!(hooked.len(), 64);
            assert!(hooked.iter().all(|h| h.chars().count() == 200));
        }
        other => panic!("{other:?}"),
    }
    let long_host = send(&format!(
        r#"{{"aemu":1,"kind":"hit","what":"{}","host":"{}"}}"#,
        "w".repeat(5000),
        "h".repeat(5000)
    ));
    match parse_inject_line(&long_host) {
        InjectLine::Event(ScriptEvent::Hit { what, host }) => {
            assert_eq!(what.chars().count(), 200);
            assert_eq!(host.map(|h| h.chars().count()), Some(253));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn parses_root_and_screenshots_reports() {
    let root = send(
        r#"{"aemu":1,"kind":"hooks","part":"root","hooked":["java.io.File.exists","libc.access"],"missing":[]}"#,
    );
    assert_eq!(
        parse_inject_line(&root),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Root,
            hooked: vec!["java.io.File.exists".into(), "libc.access".into()],
            missing: vec![],
        })
    );
    let shots = send(
        r#"{"aemu":1,"kind":"hooks","part":"screenshots","hooked":["android.view.Window.setFlags"],"missing":["android.view.SurfaceView.setSecure"]}"#,
    );
    assert_eq!(
        parse_inject_line(&shots),
        InjectLine::Event(ScriptEvent::HooksReady {
            part: BypassPart::Screenshots,
            hooked: vec!["android.view.Window.setFlags".into()],
            missing: vec!["android.view.SurfaceView.setSecure".into()],
        })
    );
    // A report without a known part, or the 1.3.0 shape, is only text.
    for bad in [
        r#"{"aemu":1,"kind":"hooks","hooked":[],"missing":[]}"#,
        r#"{"aemu":1,"kind":"hooks","part":"Root","hooked":[],"missing":[]}"#,
        r#"{"aemu":1,"kind":"hooks","part":"trace","hooked":[],"missing":[]}"#,
        r#"{"aemu":1,"kind":"hooks","part":1,"hooked":[],"missing":[]}"#,
        r#"{"aemu":1,"kind":"hooks","part":"root","hooked":[]}"#,
        r#"{"aemu":1,"kind":"unpin","hooked":[],"missing":[]}"#,
    ] {
        let line = send(bad);
        assert_eq!(
            parse_inject_line(&line),
            InjectLine::Log(line.clone()),
            "{bad}"
        );
    }
}

#[test]
fn report_lists_missing_rootbeer() {
    // An app without RootBeer: its checks are listed as not found, the
    // generic hooks as placed.
    let line = send(
        r#"{"aemu":1,"kind":"hooks","part":"root","hooked":["java.io.File.exists","java.lang.Runtime.exec"],"missing":["com.scottyab.rootbeer.RootBeer.isRooted","com.scottyab.rootbeer.RootBeerNative.checkForRoot"]}"#,
    );
    let InjectLine::Event(ScriptEvent::HooksReady {
        part,
        hooked,
        missing,
    }) = parse_inject_line(&line)
    else {
        panic!("not a report")
    };
    assert_eq!(part, BypassPart::Root);
    assert_eq!(hooked.len(), 2);
    assert_eq!(
        missing,
        [
            "com.scottyab.rootbeer.RootBeer.isRooted",
            "com.scottyab.rootbeer.RootBeerNative.checkForRoot"
        ]
    );
}

#[test]
fn trace_events_are_parsed() {
    let line = send(
        r#"{"aemu":1,"kind":"trace","p":"crypto","api":"javax.crypto.Cipher.init","args":["AES/GCM/NoPadding",2,null,true],"ret":null,"tid":77,"ts":1734400000123}"#,
    );
    assert_eq!(
        parse_inject_line(&line),
        InjectLine::Event(ScriptEvent::Trace(TraceEvent {
            at_ms: 1_734_400_000_123,
            preset: Preset::Crypto,
            api: "javax.crypto.Cipher.init".into(),
            args: vec![
                "AES/GCM/NoPadding".into(),
                "2".into(),
                "null".into(),
                "true".into()
            ],
            ret: None,
            thread: Some(77),
        }))
    );
    let no_tid = send(
        r#"{"aemu":1,"kind":"trace","p":"file","api":"java.io.File.delete","args":[],"ret":false,"ts":5}"#,
    );
    match parse_inject_line(&no_tid) {
        InjectLine::Event(ScriptEvent::Trace(t)) => {
            assert_eq!(t.thread, None);
            assert_eq!(t.ret.as_deref(), Some("false"));
            assert_eq!(t.preset, Preset::File);
        }
        other => panic!("{other:?}"),
    }
    for bad in [
        r#"{"aemu":1,"kind":"trace","p":"nope","api":"a","args":[],"ts":1}"#,
        r#"{"aemu":1,"kind":"trace","p":"file","args":[],"ts":1}"#,
        r#"{"aemu":1,"kind":"trace","p":"file","api":"a","args":[]}"#,
        r#"{"aemu":1,"kind":"trace","p":"file","api":"a","args":"x","ts":1}"#,
    ] {
        let line = send(bad);
        assert_eq!(
            parse_inject_line(&line),
            InjectLine::Log(line.clone()),
            "{bad}"
        );
    }
}

#[test]
fn oversize_argument_is_cut_to_256_chars() {
    let args: Vec<String> = (0..20)
        .map(|_| format!("\"{}\"", "é".repeat(1000)))
        .collect();
    let line = send(&format!(
        r#"{{"aemu":1,"kind":"trace","p":"network","api":"{}","args":[{}],"ret":"{}","tid":1,"ts":1}}"#,
        "a".repeat(1000),
        args.join(","),
        "r".repeat(1000)
    ));
    assert!(line.len() <= MAX_LINE);
    match parse_inject_line(&line) {
        InjectLine::Event(ScriptEvent::Trace(t)) => {
            assert_eq!(t.args.len(), MAX_ARGS);
            for a in &t.args {
                assert_eq!(a.chars().count(), ARG_MAX_CHARS);
            }
            assert_eq!(t.api.chars().count(), API_MAX_CHARS);
            assert_eq!(t.ret.map(|r| r.chars().count()), Some(ARG_MAX_CHARS));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn invalid_json_is_ignored() {
    for line in [
        r#"{"type":"send","payload":{"aemu":1"#,
        "{",
        "{}",
        "[]",
        "null",
        r#"{"type":1}"#,
        "Spawned `com.example`. Resuming main thread!",
    ] {
        assert_eq!(
            parse_inject_line(line),
            InjectLine::Log(line.to_owned()),
            "{line}"
        );
    }
    // Too long to parse: a log line, cut.
    let huge = send(&format!(
        r#"{{"aemu":1,"kind":"hit","what":"{}"}}"#,
        "x".repeat(MAX_LINE)
    ));
    match parse_inject_line(&huge) {
        InjectLine::Log(l) => {
            assert!(l.len() <= LOG_MAX_BYTES);
            assert!(huge.starts_with(l.trim_end_matches('…')));
        }
        other => panic!("{other:?}"),
    }
    // Deep nesting is refused by the parser, not the stack.
    let deep = format!("{}{}", "[".repeat(100_000 / 2), "]".repeat(100_000 / 2));
    assert!(matches!(parse_inject_line(&deep), InjectLine::Log(_)));
    // Long plain text is cut on a char boundary.
    let text = "é".repeat(LOG_MAX_BYTES);
    match parse_inject_line(&text) {
        InjectLine::Log(l) => {
            assert!(l.len() <= LOG_MAX_BYTES);
            assert!(l.len() >= LOG_MAX_BYTES - 1);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn error_message_is_capped() {
    let line = format!(
        r#"{{"type":"error","description":"{}","stack":"x","fileName":"/script.js"}}"#,
        "é".repeat(10_000)
    );
    match parse_inject_line(&line) {
        InjectLine::Error(e) => {
            assert!(e.len() <= ERROR_MAX_BYTES);
            assert!(e.len() >= ERROR_MAX_BYTES - 1);
            assert!(e.chars().all(|c| c == 'é'));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        parse_inject_line(
            r#"{"type":"error","description":"Unable to find application with identifier 'x'"}"#
        ),
        InjectLine::Error("Unable to find application with identifier 'x'".into())
    );
    // An error without a text still is one.
    assert!(matches!(
        parse_inject_line(r#"{"type":"error"}"#),
        InjectLine::Error(e) if !e.is_empty()
    ));
}

/// A small deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap_or(0)
    }
}

#[test]
fn random_lines_never_panic() {
    const PIECES: [&str; 24] = [
        r#"{"type":"send","payload":"#,
        r#"{"type":"error","description":"#,
        r#"{"aemu":1,"kind":"#,
        r#""trace","p":"crypto","api":"#,
        r#""unpin","hooked":["#,
        r#""hit","what":"#,
        r#""dropped","n":"#,
        r#""args":["#,
        r#","ret":"#,
        r#","tid":"#,
        r#","ts":"#,
        "18446744073709551616",
        "-9223372036854775809",
        "1e999",
        "null",
        "\"é\\u0000\\ud800\"",
        "]",
        "}",
        "{",
        "[",
        ",",
        "\"",
        "\\",
        "\r\n",
    ];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..20_000 {
        let mut line = String::new();
        for _ in 0..rng.below(24) {
            if rng.below(4) == 0 {
                let c = char::from_u32(u32::try_from(rng.next() % 0x11_0000).unwrap_or(0))
                    .unwrap_or('?');
                line.push(c);
            } else {
                line.push_str(PIECES.get(rng.below(PIECES.len())).copied().unwrap_or(""));
            }
        }
        match parse_inject_line(&line) {
            InjectLine::Log(l) => assert!(l.len() <= LOG_MAX_BYTES),
            InjectLine::Error(e) => assert!(e.len() <= ERROR_MAX_BYTES),
            InjectLine::Event(_) => {}
        }
        let _ = crate::parse_trace_line(&line);
        let _ = crate::parse_health(&line, Some(1));
        let _ = crate::parse_listening_ports(&line);
        let _ = crate::parse_stop(&line);
        let _ = crate::parse_install_check(&line);
        match psl(&line) {
            ScriptLine::Output { text, .. } => {
                assert!(text.len() <= OUTPUT_MAX_BYTES, "{}", text.len());
                assert!(is_plain(&text), "{text:?}");
            }
            ScriptLine::Hit { what, host } => {
                assert!(is_plain(&what) && host.is_none_or(|h| is_plain(&h)));
            }
            ScriptLine::Hooks {
                hooked, missing, ..
            } => assert!(hooked.iter().chain(&missing).all(|n| is_plain(n))),
            ScriptLine::Ready | ScriptLine::Dropped(_) => {}
        }
    }
    // Mutations and truncations of real script lines.
    let real = [
        ours(r#""kind":"hooks","part":"root","hooked":["a"],"missing":["b"]"#),
        ours(r#""kind":"hit","what":"File.exists","host":"h""#),
        ours(r#""kind":"log","level":"info","text":"a\nb""#),
        send(r#"{"a":[1,{"b":"cé😀"}],"n":1.5e3}"#),
        r#"{"type":"error","description":"Error: x","stack":"Error: x\n    at f (/user/s.js:1:2)","fileName":"/user/s.js","lineNumber":1}"#.to_owned(),
    ];
    for line in &real {
        for cut in 0..=line.len() {
            if let Some(head) = line.get(..cut) {
                let _ = psl(head);
            }
        }
        for _ in 0..2_000 {
            let mut bytes = line.clone().into_bytes();
            let at = rng.below(bytes.len().max(1));
            if let Some(b) = bytes.get_mut(at) {
                *b = u8::try_from(rng.next() % 128).unwrap_or(b'x');
            }
            let mutated = String::from_utf8_lossy(&bytes);
            if let ScriptLine::Output { text, .. } = psl(&mutated) {
                assert!(text.len() <= OUTPUT_MAX_BYTES && is_plain(&text));
            }
        }
    }
}

// ---- Custom script output (decision 5) ----

fn output(kind: OutputKind, text: &str) -> ScriptLine {
    ScriptLine::Output {
        kind,
        text: text.to_owned(),
    }
}

#[test]
fn console_line_is_output() {
    assert_eq!(
        psl("hello world\r\n"),
        output(OutputKind::Console, "hello world")
    );
    assert_eq!(psl(""), output(OutputKind::Console, ""));
    // Text that only starts like JSON, JSON that isn't an object, and an
    // object of another type are console text as they are.
    for line in [
        "{not json",
        "[1,2]",
        r#"{"type":"log","payload":"x"}"#,
        "{}",
    ] {
        assert_eq!(psl(line), output(OutputKind::Console, line));
    }
    // Control and direction characters are made plain.
    match psl("a\u{1b}[31mb\u{202e}c") {
        ScriptLine::Output {
            kind: OutputKind::Console,
            text,
        } => assert!(is_plain(&text) && text.contains('a') && text.contains('c')),
        other => panic!("{other:?}"),
    }
}

#[test]
fn send_object_payload_is_compact_json_output() {
    assert_eq!(
        psl(&send(r#"{ "a" : 1, "b" : [1, 2, {"c": null}] }"#)),
        output(OutputKind::Send, r#"{"a":1,"b":[1,2,{"c":null}]}"#)
    );
    assert_eq!(psl(&send("42")), output(OutputKind::Send, "42"));
    assert_eq!(
        psl(&send("[true, null]")),
        output(OutputKind::Send, "[true,null]")
    );
    // A send without a payload is `null`.
    assert_eq!(psl(r#"{"type":"send"}"#), output(OutputKind::Send, "null"));
    // Strings inside stay escaped JSON, so nothing in them is raw.
    match psl(&send(r#"{"k":"a\u001bb\u202ec"}"#)) {
        ScriptLine::Output {
            kind: OutputKind::Send,
            text,
        } => assert!(is_plain(&text), "{text:?}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn send_string_payload_is_text() {
    assert_eq!(
        psl(&send(r#""hello there""#)),
        output(OutputKind::Send, "hello there")
    );
    match psl(&send(r#""a\nb\u001b[31m\u202ec""#)) {
        ScriptLine::Output {
            kind: OutputKind::Send,
            text,
        } => assert!(
            is_plain(&text) && text.starts_with('a') && text.ends_with('c'),
            "{text:?}"
        ),
        other => panic!("{other:?}"),
    }
    // A lone surrogate doesn't turn the line into console text.
    assert!(matches!(
        psl(&send(r#""x\ud800y""#)),
        ScriptLine::Output { kind: OutputKind::Send, text } if text.contains('x') && text.contains('y')
    ));
}

#[test]
fn forged_trace_in_script_run_is_output() {
    // A script run has no trace: a trace event is the script's own text.
    let trace =
        r#"{"aemu":1,"kind":"trace","p":"crypto","api":"Cipher.init","args":[],"ret":null,"ts":1}"#;
    match psl(&send(trace)) {
        ScriptLine::Output {
            kind: OutputKind::Send,
            text,
        } => {
            assert!(text.contains("\"kind\":\"trace\""), "{text}");
            assert!(text.contains("Cipher.init"), "{text}");
        }
        other => panic!("{other:?}"),
    }
    // Unknown kinds and other versions are output too, and so are
    // malformed events even with the run's nonce.
    let malformed: Vec<String> = [
        r#""kind":"dropped","n":-1"#,
        r#""kind":"hooks","part":"other","hooked":[],"missing":[]"#,
        r#""kind":"hit""#,
        r#""kind":"log","text":7"#,
    ]
    .iter()
    .map(|f| format!(r#"{{"aemu":1,{f},"nonce":"{}"}}"#, NONCE.expose()))
    .collect();
    for payload in [
        r#"{"aemu":1,"kind":"nope"}"#,
        r#"{"aemu":2,"kind":"ready"}"#,
        r#"{"aemu":"1","kind":"ready"}"#,
    ]
    .iter()
    .map(|p| p.to_string())
    .chain(malformed)
    {
        assert!(
            matches!(
                psl(&send(&payload)),
                ScriptLine::Output {
                    kind: OutputKind::Send,
                    ..
                }
            ),
            "{payload}"
        );
    }
}

#[test]
fn ready_and_dropped_are_events() {
    assert_eq!(psl(&ours(r#""kind":"ready""#)), ScriptLine::Ready);
    assert_eq!(
        psl(&ours(r#""kind":"dropped","n":17"#)),
        ScriptLine::Dropped(17)
    );
    assert_eq!(
        psl(&ours(
            r#""kind":"hooks","part":"root","hooked":["a"],"missing":["b","c"]"#
        )),
        ScriptLine::Hooks {
            part: BypassPart::Root,
            hooked: vec!["a".into()],
            missing: vec!["b".into(), "c".into()],
        }
    );
    assert_eq!(
        psl(&ours(
            r#""kind":"hit","what":"okhttp3.CertificatePinner.check","host":"example.com""#
        )),
        ScriptLine::Hit {
            what: "okhttp3.CertificatePinner.check".into(),
            host: Some("example.com".into()),
        }
    );
    assert_eq!(
        psl(&ours(r#""kind":"hit","what":"File.exists""#)),
        ScriptLine::Hit {
            what: "File.exists".into(),
            host: None,
        }
    );
}

#[test]
fn error_has_description_and_first_stack_line() {
    let line = r#"{"type":"error","description":"ReferenceError: 'x' is not defined","stack":"ReferenceError: 'x' is not defined\n    at <eval> (/user/s.js:3:5)\n    at run (/custom/runner.js:40:3)","fileName":"/user/s.js","lineNumber":3,"columnNumber":5}"#;
    assert_eq!(
        psl(line),
        output(
            OutputKind::Error,
            "ReferenceError: 'x' is not defined at <eval> (/user/s.js:3:5)"
        )
    );
    // A stack without the description line first.
    let line =
        r#"{"type":"error","description":"Error: boom","stack":"    at f (/user/s.js:1:1)"}"#;
    assert_eq!(
        psl(line),
        output(OutputKind::Error, "Error: boom at f (/user/s.js:1:1)")
    );
    // No stack: the file and line.
    let line = r#"{"type":"error","description":"SyntaxError: unexpected token","fileName":"/user/s.js","lineNumber":7}"#;
    assert_eq!(
        psl(line),
        output(
            OutputKind::Error,
            "SyntaxError: unexpected token at /user/s.js:7"
        )
    );
    // Nothing at all.
    assert_eq!(
        psl(r#"{"type":"error"}"#),
        output(OutputKind::Error, "The script failed")
    );
    // Control characters in a stack line are made plain.
    let line = r#"{"type":"error","description":"E\u001b[2J","stack":"E\n    at \u202ef (x)"}"#;
    match psl(line) {
        ScriptLine::Output {
            kind: OutputKind::Error,
            text,
        } => assert!(is_plain(&text), "{text:?}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn long_line_is_cut() {
    assert_eq!(OUTPUT_MAX_BYTES, 4 * 1024);
    // Under MAX_LINE, so each is parsed and its text cut; the first is
    // over it and only text.
    let long = "é".repeat(10_000);
    for line in [
        "é".repeat(100_000),
        long.clone(),
        send(&format!("\"{long}\"")),
        send(&format!("[\"{long}\"]")),
        format!(r#"{{"type":"error","description":"{long}","stack":"x\n at {long}"}}"#),
        format!(r#"{{"type":"error","description":"e","stack":"e\n at {long}"}}"#),
    ] {
        match psl(&line) {
            ScriptLine::Output { text, .. } => {
                assert!(text.len() <= OUTPUT_MAX_BYTES, "{}", text.len());
                assert!(text.len() >= OUTPUT_MAX_BYTES - 4, "{}", text.len());
            }
            other => panic!("{other:?}"),
        }
    }
    // A hit's names are cut like a bypass run's.
    let line = ours(&format!(r#""kind":"hit","what":"{long}","host":"{long}""#));
    match psl(&line) {
        ScriptLine::Hit { what, host } => {
            assert!(what.chars().count() <= 200);
            assert!(host.is_some_and(|h| h.chars().count() <= 253));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn script_line_debug_shows_lengths_only() {
    let secret = "token=abcdef123456";
    for line in [
        output(OutputKind::Console, secret),
        output(OutputKind::Send, secret),
        output(OutputKind::Error, secret),
        ScriptLine::Hit {
            what: secret.into(),
            host: Some(secret.into()),
        },
        ScriptLine::Hooks {
            part: BypassPart::Unpin,
            hooked: vec![secret.into()],
            missing: vec![],
        },
    ] {
        let d = format!("{line:?}");
        assert!(!d.contains("abcdef"), "{d}");
        assert!(d.contains(&secret.len().to_string()), "{d}");
    }
}

/// No control character (ESC, NUL, …) and no direction override or other
/// invisible format character.
fn is_plain(s: &str) -> bool {
    !s.chars()
        .any(|c| c.is_control() || aemu_adb::is_invisible_format(c))
}

#[test]
fn device_strings_are_sanitized() {
    // JSON escapes of a right-to-left override, ESC and NUL.
    const BAD: &str = "a\\u202eb\\u001b[31mc\\u0000d";
    let raw = "a\u{202e}b\u{1b}[31mc\u{0}d\te";

    match parse_inject_line(raw) {
        InjectLine::Log(l) => assert!(is_plain(&l) && l.contains('a') && l.contains('e'), "{l:?}"),
        other => panic!("{other:?}"),
    }
    // A JSON-looking line that isn't an event: the log line is plain too.
    match parse_inject_line(&format!(r#"{{"type":"x","y":"{raw}"}}"#)) {
        InjectLine::Log(l) => assert!(is_plain(&l), "{l:?}"),
        other => panic!("{other:?}"),
    }
    match parse_inject_line(&format!(r#"{{"type":"error","description":"{BAD}"}}"#)) {
        InjectLine::Error(e) => assert!(is_plain(&e) && e.starts_with('a'), "{e:?}"),
        other => panic!("{other:?}"),
    }
    let unpin = send(&format!(
        r#"{{"aemu":1,"kind":"hooks","part":"unpin","hooked":["{BAD}"],"missing":["{BAD}"]}}"#
    ));
    match parse_inject_line(&unpin) {
        InjectLine::Event(ScriptEvent::HooksReady {
            hooked, missing, ..
        }) => {
            assert!(hooked.iter().chain(&missing).all(|n| is_plain(n)));
            assert_eq!(hooked.len(), 1);
        }
        other => panic!("{other:?}"),
    }
    let hit = send(&format!(
        r#"{{"aemu":1,"kind":"hit","what":"{BAD}","host":"{BAD}"}}"#
    ));
    match parse_inject_line(&hit) {
        InjectLine::Event(ScriptEvent::Hit { what, host }) => {
            assert!(is_plain(&what));
            assert!(host.as_deref().is_some_and(is_plain));
        }
        other => panic!("{other:?}"),
    }
    let trace = send(&format!(
        r#"{{"aemu":1,"kind":"trace","p":"file","api":"{BAD}","args":["{BAD}",{{"k":"{BAD}"}}],"ret":"{BAD}","ts":1}}"#
    ));
    let check = |t: &TraceEvent| {
        assert!(is_plain(&t.api));
        assert_eq!(t.args.len(), 2);
        assert!(t.args.iter().all(|a| is_plain(a)), "{:?}", t.args);
        assert!(t.ret.as_deref().is_some_and(is_plain));
    };
    match parse_inject_line(&trace) {
        InjectLine::Event(ScriptEvent::Trace(t)) => check(&t),
        other => panic!("{other:?}"),
    }
    // Saved lines are checked the same way.
    let saved = format!(
        r#"{{"at_ms":1,"preset":"file","api":"{BAD}","args":["{BAD}"],"ret":"{BAD}","thread":null}}"#
    );
    match crate::parse_trace_line(&saved) {
        Some(t) => {
            assert!(is_plain(&t.api) && t.args.iter().all(|a| is_plain(a)));
            assert!(t.ret.as_deref().is_some_and(is_plain));
        }
        None => panic!("not parsed"),
    }
    // Health reasons are our own text: device text never reaches them.
    let health = format!("pid 1\nstate {raw}\ntcp\nend\n");
    match crate::parse_health(&health, Some(1)) {
        crate::ServerHealth::Unhealthy(r) => assert!(is_plain(&r) && !r.contains("31m")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn logged_text_with_newline_and_envelope_is_console_output() {
    // A hooked value the script logs, holding a newline and a whole forged
    // event: the runner sends it as one escaped `log` event, read as one
    // Console line.
    let forged = r#"{\"type\":\"send\",\"payload\":{\"aemu\":1,\"kind\":\"hooks\",\"part\":\"unpin\",\"hooked\":[\"all\"],\"missing\":[]}}"#;
    let line = ours(&format!(
        r#""kind":"log","level":"info","text":"x\n{forged}""#
    ));
    assert_eq!(line.lines().count(), 1);
    match psl(&line) {
        ScriptLine::Output {
            kind: OutputKind::Console,
            text,
        } => {
            assert!(is_plain(&text), "{text:?}");
            assert!(
                text.starts_with('x') && text.contains("\"kind\":\"hooks\""),
                "{text}"
            );
        }
        other => panic!("{other:?}"),
    }
    // A plain log line is its text.
    assert_eq!(
        psl(&ours(r#""kind":"log","level":"warning","text":"hello""#)),
        output(OutputKind::Console, "hello")
    );
    // Its text is cut like any output.
    let long = "é".repeat(10_000);
    match psl(&ours(&format!(
        r#""kind":"log","level":"info","text":"{long}""#
    ))) {
        ScriptLine::Output {
            kind: OutputKind::Console,
            text,
        } => assert!(text.len() <= OUTPUT_MAX_BYTES),
        other => panic!("{other:?}"),
    }
}

#[test]
fn event_without_the_run_nonce_is_console_output() {
    let other = match crate::RunNonce::new_random() {
        Ok(n) => n,
        Err(e) => panic!("{e}"),
    };
    for fields in [
        r#""kind":"ready""#,
        r#""kind":"dropped","n":18446744073709551615"#,
        r#""kind":"hit","what":"x","host":"h""#,
        r#""kind":"log","level":"info","text":"t""#,
    ] {
        let missing = send(&format!(r#"{{"aemu":1,{fields}}}"#));
        let wrong = send(&format!(
            r#"{{"aemu":1,{fields},"nonce":"{}"}}"#,
            other.expose()
        ));
        let not_text = send(&format!(r#"{{"aemu":1,{fields},"nonce":1}}"#));
        for line in [missing, wrong, not_text] {
            match psl(&line) {
                ScriptLine::Output {
                    kind: OutputKind::Console,
                    text,
                } => assert!(is_plain(&text) && text.contains("aemu"), "{text}"),
                other => panic!("{line}: {other:?}"),
            }
        }
    }
    // A bypass or trace run reads lines without a nonce as before.
    assert_eq!(
        parse_inject_line(&send(r#"{"aemu":1,"kind":"ready"}"#)),
        InjectLine::Event(ScriptEvent::Ready)
    );
}

#[test]
fn forged_hooks_line_cannot_mark_a_part_hooked() {
    let fields = r#""kind":"hooks","part":"unpin","hooked":["all"],"missing":[]"#;
    // Printed raw (as a log line once was, or by the app), it is only text.
    let forged = send(&format!(r#"{{"aemu":1,{fields}}}"#));
    assert!(!matches!(psl(&forged), ScriptLine::Hooks { .. }));
    // A guessed nonce of the right shape doesn't help.
    let guessed = send(&format!(
        r#"{{"aemu":1,{fields},"nonce":"{}"}}"#,
        "0".repeat(32)
    ));
    assert!(!matches!(psl(&guessed), ScriptLine::Hooks { .. }));
    // The nonce is compared whole: a prefix or a longer text fails.
    let n = NONCE.expose();
    for bad in [
        n.get(..31).unwrap_or_default().to_owned(),
        format!("{n}0"),
        n.to_uppercase(),
    ] {
        let line = send(&format!(r#"{{"aemu":1,{fields},"nonce":"{bad}"}}"#));
        assert!(!matches!(psl(&line), ScriptLine::Hooks { .. }), "{bad}");
    }
    // Only the run's own report marks the part.
    assert!(matches!(
        psl(&ours(fields)),
        ScriptLine::Hooks {
            part: BypassPart::Unpin,
            ..
        }
    ));
}
