#![allow(clippy::indexing_slicing)] // tests index their own fixtures

use super::super::highlight::{Lang, Out, Role, Span, spans, spans_capped};
use super::{Steps, tokenize};

/// The spans are in order, touch, and cover the whole text.
fn covers(text: &str, s: &[Span]) {
    let mut at = 0;
    for (r, _) in s {
        assert_eq!(r.start, at, "{s:?}");
        assert!(r.end > r.start, "{s:?}");
        assert!(text.is_char_boundary(r.end), "{s:?}");
        at = r.end;
    }
    assert_eq!(at, text.len(), "{s:?}");
}

/// The coloured pieces of `text` (Plain left out).
fn roles(text: &str, lang: Lang) -> Vec<(&str, Role)> {
    let (s, _) = spans_capped(text, lang, usize::MAX);
    covers(text, &s);
    s.into_iter()
        .filter(|(_, r)| *r != Role::Plain)
        .map(|(range, r)| (&text[range], r))
        .collect()
}

#[test]
fn javascript_keywords_strings_and_comments() {
    assert_eq!(
        roles("const a = \"x\"; // c", Lang::JavaScript),
        [
            ("const", Role::Keyword),
            ("=", Role::Punct),
            ("\"x\"", Role::Str),
            (";", Role::Punct),
            ("// c", Role::Comment),
        ]
    );
}

#[test]
fn javascript_template_literal_keeps_substitutions_plain() {
    assert_eq!(
        roles("`a${b}c` 42", Lang::JavaScript),
        [("`a", Role::Str), ("c`", Role::Str), ("42", Role::Number)]
    );
}

#[test]
fn typescript_types_and_block_comments() {
    assert_eq!(
        roles("let n: number /* hi */", Lang::TypeScript),
        [
            ("let", Role::Keyword),
            (":", Role::Punct),
            ("number", Role::Type),
            ("/* hi */", Role::Comment),
        ]
    );
}

#[test]
fn kotlin_raw_string_spans_lines() {
    assert_eq!(
        roles("val s = \"\"\"a\n\"b\"\nc\"\"\" // d", Lang::Kotlin),
        [
            ("val", Role::Keyword),
            ("=", Role::Punct),
            ("\"\"\"a\n\"b\"\nc\"\"\"", Role::Str),
            ("// d", Role::Comment),
        ]
    );
}

#[test]
fn java_annotations_types_and_unterminated_string() {
    assert_eq!(
        roles("@Override\nint x;\n\"abc\nnew", Lang::Java),
        [
            ("@Override", Role::Type),
            ("int", Role::Type),
            (";", Role::Punct),
            ("\"abc", Role::Str),
            ("new", Role::Keyword),
        ]
    );
}

#[test]
fn css_selectors_properties_values_and_comments() {
    assert_eq!(
        roles("a { color: #fff; } /* c */", Lang::Css),
        [
            ("a", Role::Tag),
            ("{", Role::Punct),
            ("color", Role::AttrName),
            (":", Role::Punct),
            ("#fff", Role::Number),
            (";", Role::Punct),
            ("}", Role::Punct),
            ("/* c */", Role::Comment),
        ]
    );
}

#[test]
fn css_at_rules_nested_selectors_and_important() {
    let got = roles("@media print { p { margin: 0 !important } }", Lang::Css);
    assert!(got.contains(&("@media", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("p", Role::Tag)), "{got:?}");
    assert!(got.contains(&("margin", Role::AttrName)), "{got:?}");
    assert!(got.contains(&("0", Role::Number)), "{got:?}");
    assert!(got.contains(&("!important", Role::Keyword)), "{got:?}");
}

#[test]
fn sql_keywords_are_case_insensitive() {
    assert_eq!(
        roles("select 'a' -- c", Lang::Sql),
        [
            ("select", Role::Keyword),
            ("'a'", Role::Str),
            ("-- c", Role::Comment),
        ]
    );
    let got = roles("SeLeCt 'it''s' /* x */ from t", Lang::Sql);
    assert!(got.contains(&("SeLeCt", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("'it''s'", Role::Str)), "{got:?}");
    assert!(got.contains(&("from", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("/* x */", Role::Comment)), "{got:?}");
}

#[test]
fn shell_comments_strings_and_variables() {
    // A variable inside double quotes stays part of the string.
    assert_eq!(
        roles("echo \"$HOME\"", Lang::Shell),
        [("\"$HOME\"", Role::Str)]
    );
    assert_eq!(
        roles("if [ -n ${X} ]; then echo $1 # c", Lang::Shell),
        [
            ("if", Role::Keyword),
            ("[", Role::Punct),
            ("${X}", Role::Type),
            ("];", Role::Punct),
            ("then", Role::Keyword),
            ("$1", Role::Type),
            ("# c", Role::Comment),
        ]
    );
    // A hash inside a word is no comment; single quotes take `$` as is.
    assert_eq!(roles("echo a#b '$x'", Lang::Shell), [("'$x'", Role::Str)]);
}

#[test]
fn yaml_keys_values_and_comments() {
    assert_eq!(
        roles("name: \"x\" # c\n- a: true\n", Lang::Yaml),
        [
            ("name", Role::Key),
            (":", Role::Punct),
            ("\"x\"", Role::Str),
            ("# c", Role::Comment),
            ("-", Role::Punct),
            ("a", Role::Key),
            (":", Role::Punct),
            ("true", Role::Literal),
        ]
    );
}

#[test]
fn ini_sections_keys_values_and_comments() {
    assert_eq!(
        roles("[core]\nname = \"x\"\n; c\nn=12\n", Lang::Ini),
        [
            ("[core]", Role::Tag),
            ("name", Role::Key),
            ("=", Role::Punct),
            ("\"x\"", Role::Str),
            ("; c", Role::Comment),
            ("n", Role::Key),
            ("=", Role::Punct),
            ("12", Role::Number),
        ]
    );
}

#[test]
fn smali_directives_instructions_types_and_strings() {
    let got = roles(
        ".method public foo()V\n    const-string v0, \"hi\" # c\n    invoke-virtual {v0}, Ljava/lang/String;->length()I\n    :goto_0\n",
        Lang::Smali,
    );
    assert!(got.contains(&(".method", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("const-string", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("\"hi\"", Role::Str)), "{got:?}");
    assert!(got.contains(&("# c", Role::Comment)), "{got:?}");
    assert!(got.contains(&("invoke-virtual", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("Ljava/lang/String;", Role::Type)), "{got:?}");
    assert!(got.contains(&(":goto_0", Role::Special)), "{got:?}");
}

#[test]
fn markdown_headings_fences_and_inline_code() {
    let got = roles(
        "# Title\n```\ncode\n```\nuse `x` ok\n> q\n- item",
        Lang::Markdown,
    );
    assert!(got.contains(&("# Title", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("code", Role::Str)), "{got:?}");
    assert!(got.contains(&("`x`", Role::Str)), "{got:?}");
    assert!(got.contains(&(">", Role::Punct)), "{got:?}");
    assert!(got.contains(&("-", Role::Punct)), "{got:?}");
}

#[test]
fn plain_has_no_colours() {
    assert!(roles("const a = 1; // x", Lang::Plain).is_empty());
}

#[test]
fn unterminated_block_comment_runs_to_end() {
    for lang in [
        Lang::JavaScript,
        Lang::Kotlin,
        Lang::Java,
        Lang::Css,
        Lang::Sql,
    ] {
        let got = roles("x /* abc\ndef", lang);
        assert_eq!(
            got.last(),
            Some(&("/* abc\ndef", Role::Comment)),
            "{lang:?}"
        );
    }
}

#[test]
fn spans_cover_text_in_order() {
    let text = "const é = \"x\\\"y\" // c\n/* d */ 12.5e3 `t${u}` @Foo $a ${b} # e\n[s]\nk: v\n.method LFoo;->bar()V\n```\n";
    for lang in Lang::ALL {
        covers(text, &spans(text, lang));
    }
}

#[test]
fn step_budget_cuts_to_plain() {
    let text = "const a = 1; const b = 2; const c = 3; const d = 4;";
    for lang in [
        Lang::JavaScript,
        Lang::Css,
        Lang::Sql,
        Lang::Shell,
        Lang::Yaml,
        Lang::Smali,
    ] {
        let mut out = Out::default();
        let mut steps = Steps::with_limit(12);
        tokenize(text, lang, &mut out, &mut steps);
        assert!(steps.exhausted(), "{lang:?}");
        let s = out.into_spans();
        covers(text, &s);
        let last = s.last().unwrap();
        assert_eq!(last.1, Role::Plain, "{lang:?}");
        assert_eq!(last.0.end, text.len());
        assert!(last.0.len() > text.len() / 2, "{lang:?} {s:?}");
    }
}

#[test]
fn cap_reports_cut() {
    let text = "let a = 1;\n".repeat(100);
    let (s, cut) = spans_capped(&text, Lang::JavaScript, 100);
    assert!(cut);
    covers(&text, &s);
    assert_eq!(s.last().unwrap().1, Role::Plain);
    assert!(s.last().unwrap().0.start <= 100);
    let (s, cut) = spans_capped(&text, Lang::JavaScript, text.len());
    assert!(!cut);
    covers(&text, &s);
    // The cap falls inside a character: the cut backs up to its start.
    let (s, cut) = spans_capped("ééé", Lang::JavaScript, 3);
    assert!(cut);
    covers("ééé", &s);
}

#[test]
fn random_text_never_panics() {
    let alphabet: Vec<&str> = vec![
        "a", "Z", "0", "9", "_", "$", " ", "\t", "\n", "\r", "\"", "'", "`", "\\", "/", "*", "#",
        "-", ">", "<", "{", "}", "(", ")", "[", "]", ";", ":", ",", ".", "=", "@", "!", "&", "|",
        "é", "日", "😀", "\u{0}", "const", "select", "--", "/*", "*/", "${", "\"\"\"", "```", "->",
        "L", ".method", "true", "0x1F",
    ];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..400 {
        let len = (next() % 60) as usize;
        let text: String = (0..len)
            .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
            .collect();
        for lang in Lang::ALL {
            let (s, _) = spans_capped(&text, lang, usize::MAX);
            covers(&text, &s);
            // A cap that lands anywhere gives the same cover.
            let cap = (next() % (text.len() as u64 + 1)) as usize;
            covers(&text, &spans_capped(&text, lang, cap).0);
        }
    }
}

/// `spans_capped` over `text` at a 1 MiB cap: covers the text and finishes
/// well under a second.
fn linear(text: &str, lang: Lang) {
    let started = std::time::Instant::now();
    let (s, _) = spans_capped(text, lang, 1 << 20);
    let took = started.elapsed();
    covers(text, &s);
    assert!(took.as_secs_f64() < 1.0, "{lang:?} took {took:?}");
}

#[test]
fn large_markdown_backticks_linear() {
    linear(&"a`\n".repeat(170_000), Lang::Markdown);
    linear(&"a\n".repeat(260_000), Lang::Markdown);
    linear(
        &("a\n".repeat(130_000) + &"a`\n".repeat(85_000)),
        Lang::Markdown,
    );
}

#[test]
fn large_ini_lines_linear() {
    linear(&"abc\n".repeat(130_000), Lang::Ini);
    linear(&"[abc\n".repeat(104_000), Lang::Ini);
}

#[test]
fn large_yaml_spaceless_linear() {
    linear(&"abcdefgh\n".repeat(58_000), Lang::Yaml);
    linear(&"&abcdefg\n".repeat(58_000), Lang::Yaml);
    linear(&"- abcdef\n".repeat(58_000), Lang::Yaml);
}

#[test]
fn repeated_shell_brace_linear() {
    linear(&"${a\n".repeat(130_000), Lang::Shell);
    linear(&"${a ".repeat(130_000), Lang::Shell);
}

#[test]
fn large_input_stays_linear_in_every_language() {
    let pieces = [
        "/*", "\"", "'", "`", "${", "\"\"\"", "--", "#", "{", "[", "a ", "\n", "L", ".m ", ":",
    ];
    for lang in Lang::ALL {
        for piece in pieces {
            linear(&piece.repeat(1 << 18), lang);
        }
    }
}

#[test]
fn budget_trips_on_lookahead_heavy_input() {
    // Each line costs 3 steps to consume; looking ahead is paid too, so a
    // budget of exactly the consumed bytes runs out and the rest is plain.
    let text = "a`\n".repeat(1000);
    let mut out = Out::default();
    let mut steps = Steps::with_limit(text.len());
    tokenize(&text, Lang::Markdown, &mut out, &mut steps);
    assert!(steps.exhausted());
    let s = out.into_spans();
    covers(&text, &s);
    assert_eq!(s.last().unwrap().1, Role::Plain);
    // The real budget (4 per byte) is enough for the same text.
    let (_, cut) = spans_capped(&text, Lang::Markdown, usize::MAX);
    assert!(!cut);
}

#[test]
fn realistic_text_is_not_cut_by_the_budget() {
    let samples = [
        (
            Lang::JavaScript,
            "const a = `x${b}y`; // c\nfunction f(x) { return \"s\" + 1.5; }\n",
        ),
        (
            Lang::Java,
            "@Override public int f() { /* c */ return 'a'; }\n",
        ),
        (
            Lang::Css,
            "a, b > c { color: #fff; margin: 0 10px !important }\n@media print { p { x: \"y\" } }\n",
        ),
        (Lang::Sql, "SELECT a, 'it''s' FROM t WHERE x = 1 -- c\n"),
        (Lang::Shell, "if [ -n \"$X\" ]; then echo ${Y} $1 # c\nfi\n"),
        (
            Lang::Yaml,
            "name: \"x\" # c\n- a: [1, 2, true]\n  b: &anc 'q'\n",
        ),
        (
            Lang::Ini,
            "[core]\nname = \"x\"\n; c\nn=12\nkey: value here\n",
        ),
        (
            Lang::Markdown,
            "# Title\nuse `x` and `y` here\n> quote\n- item\n```\ncode\n```\n",
        ),
        (
            Lang::Smali,
            ".method public foo()V\n    const-string v0, \"hi\" # c\n    invoke-virtual {v0}, Ljava/lang/String;->length()I\n",
        ),
    ];
    for (lang, sample) in samples {
        let text = sample.repeat(500);
        let (s, cut) = spans_capped(&text, lang, usize::MAX);
        covers(&text, &s);
        assert!(!cut, "{lang:?}");
    }
}

#[test]
fn yaml_anchors_aliases_tags_and_document_markers() {
    let got = roles("---\nbase: &b {x: 1}\nuse: *b\nt: !!str 5\n", Lang::Yaml);
    assert!(got.contains(&("---", Role::Special)), "{got:?}");
    assert!(got.contains(&("base", Role::Key)), "{got:?}");
    assert!(got.contains(&("&b", Role::Special)), "{got:?}");
    assert!(got.contains(&("*b", Role::Special)), "{got:?}");
    assert!(got.contains(&("!!str", Role::Special)), "{got:?}");
    assert!(got.contains(&("1", Role::Number)), "{got:?}");
}

#[test]
fn ini_properties_colons_and_bang_comments() {
    assert_eq!(
        roles("! c\nkey: v\n# h\na.b=true\n", Lang::Ini),
        [
            ("! c", Role::Comment),
            ("key", Role::Key),
            (":", Role::Punct),
            ("# h", Role::Comment),
            ("a.b", Role::Key),
            ("=", Role::Punct),
            ("true", Role::Literal),
        ]
    );
}

#[test]
fn smali_registers_and_labels() {
    let got = roles(
        "    if-eqz p1, :cond_0\n    move v10, p0\n    :cond_0\n    .end method\n",
        Lang::Smali,
    );
    assert!(got.contains(&("if-eqz", Role::Keyword)), "{got:?}");
    assert!(got.contains(&("p1", Role::AttrName)), "{got:?}");
    assert!(got.contains(&("v10", Role::AttrName)), "{got:?}");
    assert!(got.contains(&("p0", Role::AttrName)), "{got:?}");
    assert_eq!(
        got.iter()
            .filter(|p| **p == (":cond_0", Role::Special))
            .count(),
        2,
        "{got:?}"
    );
    assert!(got.contains(&(".end", Role::Keyword)), "{got:?}");
    // A word that only starts like a register is not one.
    let got = roles("    const v0x, vx\n", Lang::Smali);
    assert!(!got.iter().any(|p| p.1 == Role::AttrName), "{got:?}");
}

#[test]
fn markdown_emphasis_markers_and_links_as_text() {
    let got = roles(
        "a **b** _c_ [site](http://x) ~~d~~ snake_case_word ![i](p.png)",
        Lang::Markdown,
    );
    assert_eq!(
        got,
        [
            ("**", Role::Type),
            ("**", Role::Type),
            ("_", Role::Type),
            ("_", Role::Type),
            ("[site]", Role::Key),
            ("(http://x)", Role::Str),
            ("~~", Role::Type),
            ("~~", Role::Type),
            ("![i]", Role::Key),
            ("(p.png)", Role::Str),
        ]
    );
    // A bracket with nothing after it, or never closed, is text.
    assert!(
        roles("[a] b [c", Lang::Markdown)
            .iter()
            .all(|p| p.1 != Role::Str)
    );
}

#[test]
fn markdown_links_and_emphasis_stay_linear() {
    for piece in ["[", "[]", "[a](", "](", "*", "_a", "~~", "![", "`*", "[a]("] {
        linear(&piece.repeat(1 << 18), Lang::Markdown);
    }
}

#[test]
fn smali_long_words_stay_linear() {
    linear(&"v".repeat(1 << 20), Lang::Smali);
    linear(&"a-".repeat(1 << 19), Lang::Smali);
    linear(&"v1-".repeat(1 << 18), Lang::Smali);
}
