#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use std::time::{Duration, Instant};

use super::asm::PlaceholderIds;
use super::*;
use crate::dex::testdex::{self, Rng};
use crate::dex::{
    Decoded, Dex, EncodedMethod, IndexKind, MAX_INSNS_PER_METHOD, MethodPos, Payload, Regs,
    class_smali, decode_method, op_info,
};

// ---- Helpers ----

fn encoded(dex: &Dex, class: usize, m: MethodPos) -> EncodedMethod {
    let def = dex.class_def(class as u32).unwrap();
    let data = def.data.unwrap();
    match m {
        MethodPos::Direct(i) => data.direct_methods[i],
        MethodPos::Virtual(i) => data.virtual_methods[i],
    }
}

fn order(dex: &Dex, class: usize, m: MethodPos) -> usize {
    match m {
        MethodPos::Direct(i) => i,
        MethodPos::Virtual(i) => {
            let def = dex.class_def(class as u32).unwrap();
            def.data.unwrap().direct_methods.len() + i
        }
    }
}

/// The class's header and fields with only `m` of its methods.
fn class_with_one_method_smali(dex: &Dex, class: usize, m: MethodPos) -> String {
    let pos = order(dex, class, m);
    class_smali(dex, class, pos..pos + 1).text
}

fn descriptor(dex: &Dex, class: usize) -> String {
    let def = dex.class_def(class as u32).unwrap();
    dex.type_descriptor(def.class).unwrap().to_string()
}

fn proto_key(dex: &Dex, i: u32) -> Option<String> {
    let p = dex.proto(i)?;
    Some(format!("({}){}", p.params.concat(), p.ret))
}

fn method_key(dex: &Dex, i: u32) -> Option<String> {
    let m = dex.method(i)?;
    let p = m.proto?;
    Some(format!(
        "{}->{}({}){}",
        m.class,
        m.name,
        p.params.concat(),
        p.ret
    ))
}

fn field_key(dex: &Dex, i: u32) -> Option<String> {
    let f = dex.field(i)?;
    Some(format!("{}->{}:{}", f.class, f.name, f.ty))
}

/// Resolves references to the indices the original file gives them (the
/// first one, where a file repeats an id).
struct OriginalIds<'a>(&'a Dex);

impl IdResolver for OriginalIds<'_> {
    fn string(&self, s: &str) -> Option<u32> {
        (0..self.0.string_count() as u32).find(|&i| self.0.string(i).as_deref() == Some(s))
    }
    fn type_(&self, d: &str) -> Option<u32> {
        (0..self.0.type_count() as u32).find(|&i| self.0.type_descriptor(i).as_deref() == Some(d))
    }
    fn field(&self, key: &str) -> Option<u32> {
        (0..self.0.field_count() as u32).find(|&i| field_key(self.0, i).as_deref() == Some(key))
    }
    fn method(&self, key: &str) -> Option<u32> {
        (0..self.0.method_count() as u32).find(|&i| method_key(self.0, i).as_deref() == Some(key))
    }
    fn proto(&self, p: &str) -> Option<u32> {
        (0..self.0.proto_count() as u32).find(|&i| proto_key(self.0, i).as_deref() == Some(p))
    }
    fn call_site(&self, site: &CallSiteAst) -> Option<u32> {
        let n: u32 = site.label.strip_prefix("call_site_")?.parse().ok()?;
        self.0.call_site_offset(n).map(|_| n)
    }
    fn method_handle(&self, h: &MethodHandleAst) -> Option<u32> {
        let want = match &h.member {
            HandleMember::Field(f) => f.key(),
            HandleMember::Method(m) => m.key(),
        };
        (0..1024u32).find(|&i| {
            self.0.method_handle(i).is_some_and(|mh| {
                let key = if mh.kind <= 3 {
                    field_key(self.0, mh.member)
                } else {
                    method_key(self.0, mh.member)
                };
                mh.kind == h.kind && key.as_deref() == Some(want.as_str())
            })
        })
    }
}

/// Every reference with a big string index, the rest as the file has them.
struct BigStrings<'a>(&'a Dex);

impl IdResolver for BigStrings<'_> {
    fn string(&self, _: &str) -> Option<u32> {
        Some(70_000)
    }
    fn type_(&self, d: &str) -> Option<u32> {
        OriginalIds(self.0).type_(d)
    }
    fn field(&self, k: &str) -> Option<u32> {
        OriginalIds(self.0).field(k)
    }
    fn method(&self, k: &str) -> Option<u32> {
        OriginalIds(self.0).method(k)
    }
    fn proto(&self, p: &str) -> Option<u32> {
        OriginalIds(self.0).proto(p)
    }
}

/// A branch target as an instruction position, layout aside.
#[derive(Debug, PartialEq)]
enum Nt {
    Insn(usize),
    End,
    Bad(i64),
}

#[derive(Debug, PartialEq)]
enum Np {
    Packed(i32, Vec<Nt>),
    Sparse(Vec<i32>, Vec<Nt>),
    Array(u16, Vec<u8>),
    Missing,
}

/// An instruction as values: offsets turned into positions and indices
/// into the keys they name.
#[derive(Debug, PartialEq)]
struct Ni {
    op: u8,
    regs: Regs,
    literal: Option<i64>,
    branch: Option<Nt>,
    payload: Option<Np>,
    index: Option<String>,
    index2: Option<String>,
}

struct Norm {
    insns: Vec<Ni>,
    offsets: Vec<u32>,
    end: u32,
}

impl Norm {
    fn at(&self, t: i64) -> Nt {
        match u32::try_from(t)
            .ok()
            .and_then(|t| self.offsets.binary_search(&t).ok())
        {
            Some(k) => Nt::Insn(k),
            None if t >= i64::from(self.end) => Nt::End,
            None => Nt::Bad(t),
        }
    }
}

fn index_key(dex: &Dex, kind: IndexKind, i: u32) -> String {
    match kind {
        IndexKind::String => format!("s:{}", dex.string(i).unwrap()),
        IndexKind::Type => format!("t:{}", dex.type_descriptor(i).unwrap()),
        IndexKind::Field => format!("f:{}", field_key(dex, i).unwrap()),
        IndexKind::Method | IndexKind::MethodAndProto => {
            format!("m:{}", method_key(dex, i).unwrap())
        }
        IndexKind::Proto => format!("p:{}", proto_key(dex, i).unwrap()),
        IndexKind::CallSite => format!("cs:{i}"),
        IndexKind::MethodHandle => format!("mh:{i}"),
        IndexKind::None => "?".to_string(),
    }
}

/// The decoded method as values. Trailing `nop`s (alignment before the
/// payloads, which may move) are left out; a target there is `End`.
fn normalize(dex: &Dex, bytes: &[u8], d: &Decoded) -> Norm {
    let keep = d.insns.iter().rposition(|i| i.op != 0).map_or(0, |k| k + 1);
    let kept = &d.insns[..keep];
    let offsets: Vec<u32> = kept.iter().map(|i| i.offset).collect();
    let end = kept
        .last()
        .map_or(0, |i| i.offset + op_info(i.op).format.units() as u32);
    let mut norm = Norm {
        insns: Vec::new(),
        offsets,
        end,
    };
    let mut out = Vec::new();
    for insn in kept {
        let info = op_info(insn.op);
        let (mut branch, mut payload) = (None, None);
        if let Some(rel) = insn.target {
            let t = i64::from(insn.offset) + i64::from(rel);
            if info.format == crate::dex::Format::F31t {
                let rel_to = |r: &i32| norm.at(i64::from(insn.offset) + i64::from(*r));
                payload = Some(match d.payloads.get(&(t as u32)) {
                    Some(Payload::PackedSwitch { first_key, targets }) => {
                        Np::Packed(*first_key, targets.iter().map(rel_to).collect())
                    }
                    Some(Payload::SparseSwitch { keys, targets }) => {
                        Np::Sparse(keys.clone(), targets.iter().map(rel_to).collect())
                    }
                    Some(Payload::FillArray { width, data }) => {
                        Np::Array(*width, bytes[data.clone()].to_vec())
                    }
                    None => Np::Missing,
                });
            } else {
                branch = Some(norm.at(t));
            }
        }
        // `{}` prints no first register: an empty range's is no value.
        let regs = match insn.regs {
            Regs::Range { count: 0, .. } => Regs::Range { first: 0, count: 0 },
            ref r => r.clone(),
        };
        out.push(Ni {
            op: insn.op,
            regs,
            literal: insn.literal,
            branch,
            payload,
            index: insn.index.map(|(k, i)| index_key(dex, k, i)),
            index2: insn.index2.map(|i| index_key(dex, IndexKind::Proto, i)),
        });
    }
    norm.insns = out;
    norm
}

type TryView = Vec<Option<(Vec<(String, Nt)>, Option<Nt>)>>;
/// A try as `(start, units, catches, catch-all)`.
type RawTry = (u32, u32, Vec<(u32, u32)>, Option<u32>);

/// Each kept instruction's handler, as values.
fn try_view(dex: &Dex, norm: &Norm, tries: &[RawTry]) -> TryView {
    norm.offsets
        .iter()
        .map(|&off| {
            tries
                .iter()
                .find(|(s, n, _, _)| off >= *s && off < s + n)
                .map(|(_, _, catches, all)| {
                    (
                        catches
                            .iter()
                            .map(|&(t, a)| {
                                (
                                    dex.type_descriptor(t).unwrap().to_string(),
                                    norm.at(i64::from(a)),
                                )
                            })
                            .collect(),
                        all.map(|a| norm.at(i64::from(a))),
                    )
                })
        })
        .collect()
}

struct Original {
    norm: Norm,
    tries: TryView,
    lines: Vec<(Nt, u32)>,
    params: Vec<Option<String>>,
}

fn original(dex: &Dex, class: usize, m: MethodPos) -> Original {
    let em = encoded(dex, class, m);
    let code = dex.code_item(em.code_off).unwrap();
    let d = decode_method(dex, &code, MAX_INSNS_PER_METHOD);
    assert!(d.notes.is_empty(), "{:?}", d.notes);
    let norm = normalize(dex, dex.bytes(), &d);
    let tries: Vec<_> = code
        .tries
        .iter()
        .map(|t| {
            let h = &code.handlers[t.handler];
            (
                t.start_addr,
                u32::from(t.insn_count),
                h.catches.clone(),
                h.catch_all,
            )
        })
        .collect();
    let tries = try_view(dex, &norm, &tries);
    let debug = dex.debug_info(code.debug_off, 65_536);
    let lines = debug
        .lines
        .iter()
        .map(|&(a, l)| (norm.at(i64::from(a)), l))
        .collect();
    let proto = dex.method(em.method).unwrap().proto.unwrap();
    let params = (0..proto.params.len())
        .map(|k| {
            debug
                .params
                .get(k)
                .copied()
                .flatten()
                .and_then(|s| dex.string(s))
                .map(|s| s.to_string())
        })
        .collect();
    Original {
        norm,
        tries,
        lines,
        params,
    }
}

fn assembled(dex: &Dex, code: &CodeIr) -> Original {
    let (bytes, d) = testdex::decode_units(&code.insns);
    assert!(d.notes.is_empty(), "{:?}", d.notes);
    let norm = normalize(dex, &bytes, &d);
    let tries: Vec<_> = code
        .tries
        .iter()
        .map(|t| {
            let h = &code.handlers[t.handler];
            (t.start, u32::from(t.count), h.catches.clone(), h.catch_all)
        })
        .collect();
    let tries = try_view(dex, &norm, &tries);
    let lines = code
        .lines
        .iter()
        .map(|&(a, l)| (norm.at(i64::from(a)), l))
        .collect();
    Original {
        norm,
        tries,
        lines,
        params: code.params.clone(),
    }
}

/// Prints, assembles and compares one method; panics with the text on a
/// difference.
fn round_trip(dex: &Dex, class: usize, m: MethodPos) {
    let text = class_with_one_method_smali(dex, class, m);
    let ast = match parse_class(&text, &descriptor(dex, class)) {
        Ok(ast) => ast,
        Err(e) => panic!("{e:?}\n{text}"),
    };
    assert_eq!(ast.methods.len(), 1, "{text}");
    let code = match encode_method(&ast.methods[0], &OriginalIds(dex)) {
        Ok(code) => code,
        Err(e) => panic!("{e:?}\n{text}"),
    };
    let want = original(dex, class, m);
    let got = assembled(dex, &code);
    for (k, (g, w)) in got.norm.insns.iter().zip(&want.norm.insns).enumerate() {
        assert_eq!(g, w, "instruction {k}\n{text}");
    }
    assert_eq!(got.norm.insns.len(), want.norm.insns.len(), "{text}");
    assert_eq!(got.tries, want.tries, "{text}");
    assert_eq!(got.lines, want.lines, "{text}");
    assert_eq!(got.params, want.params, "{text}");
    let em = encoded(dex, class, m);
    let orig = dex.code_item(em.code_off).unwrap();
    assert_eq!(code.registers, orig.registers, "{text}");
    assert_eq!(code.ins, orig.ins, "{text}");
}

/// A class `La;` around one static method's body.
fn method_text(body: &str) -> String {
    format!(
        ".class public La;\n.super Ljava/lang/Object;\n\n.method public static m()V\n{body}\n.end method\n"
    )
}

fn errors_of(text: &str) -> Vec<SmaliError> {
    parse_class(text, "La;").unwrap_err()
}

fn has_error(errs: &[SmaliError], part: &str) -> bool {
    errs.iter().any(|e| e.message.contains(part))
}

fn encode_text(text: &str) -> Result<CodeIr, Vec<SmaliError>> {
    let ast = parse_class(text, "La;")?;
    encode_method(&ast.methods[0], &PlaceholderIds)
}

// ---- Round trip ----

#[test]
fn round_trip_all_fixture_methods() {
    let all = testdex::all_fixture_methods();
    assert!(
        all.len() > 200,
        "one method per opcode and the golden fixtures"
    );
    for (dex, class, method) in all {
        round_trip(&dex, class, method);
    }
}

#[test]
fn round_trip_random_valid_methods() {
    let mut n = 0;
    for seed in 0..20u64 {
        let dex = testdex::random_valid_dex(0xA55E_4B1E_0000 + seed * 7919, 100);
        for k in 0..100 {
            round_trip(&dex, 0, MethodPos::Direct(k));
            n += 1;
        }
    }
    assert_eq!(n, 2000);
}

#[test]
fn golden_smali_files_parse() {
    let files = [
        (
            include_str!("../dex/fixtures/class_header.smali"),
            "Lcom/example/Demo;",
        ),
        (include_str!("../dex/fixtures/try_catch.smali"), ""),
        (include_str!("../dex/fixtures/switches.smali"), ""),
        (include_str!("../dex/fixtures/fill_array.smali"), ""),
        (include_str!("../dex/fixtures/invokes.smali"), ""),
    ];
    for (text, class) in files {
        let text = if class.is_empty() {
            format!(".class public La;\n{text}")
        } else {
            text.to_string()
        };
        let class = if class.is_empty() { "La;" } else { class };
        let ast = parse_class(&text, class).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(!ast.methods.is_empty());
    }
}

#[test]
fn field_values_read_as_printed() {
    let ast = parse_class(
        include_str!("../dex/fixtures/class_header.smali"),
        "Lcom/example/Demo;",
    )
    .unwrap();
    assert_eq!(ast.access, 0x11);
    assert_eq!(ast.superclass.as_deref(), Some("Ljava/lang/Object;"));
    assert_eq!(ast.source.as_deref(), Some("Demo.java"));
    assert_eq!(
        ast.interfaces,
        vec!["Ljava/lang/Runnable;", "Ljava/io/Serializable;"]
    );
    let v = |name: &str| {
        ast.fields
            .iter()
            .find(|f| f.name == name)
            .unwrap()
            .value
            .clone()
    };
    assert_eq!(v("A"), Some(ValueAst::Int(7)));
    assert_eq!(v("B"), Some(ValueAst::Long(-2)));
    assert_eq!(v("C"), Some(ValueAst::String("hi\n\"it's\"".into())));
    assert_eq!(v("D"), Some(ValueAst::Byte(-1)));
    assert_eq!(v("E"), Some(ValueAst::Short(0x100)));
    assert_eq!(v("F"), Some(ValueAst::Char(u16::from(b'a'))));
    assert_eq!(v("G"), Some(ValueAst::Boolean(true)));
    assert_eq!(v("H"), Some(ValueAst::Float(1.5)));
    assert_eq!(v("I"), Some(ValueAst::Double(2.5)));
    assert_eq!(
        v("J"),
        Some(ValueAst::Array(vec![ValueAst::Int(1), ValueAst::Int(2)]))
    );
    assert_eq!(v("K"), Some(ValueAst::Type("Ljava/lang/Object;".into())));
    assert_eq!(v("L"), Some(ValueAst::Null));
    assert_eq!(v("M"), None);
    let y = ast.fields.iter().find(|f| f.name == "y").unwrap();
    assert_eq!(y.access, 0x44);
    let run = ast.methods.iter().find(|m| m.name == "run").unwrap();
    assert_eq!(run.access, 0x101);
    assert!(run.regs.is_none());
    let init = ast.methods.iter().find(|m| m.name == "<init>").unwrap();
    assert_eq!(init.access, 0x1_0001);
    // Nested arrays and member values.
    let text = ".class La;\n.field static x:[[Ljava/lang/Object; = {\n    {},\n    {\n        .enum La;->E:La;,\n        La;->m(I)V,\n        La;->f:I,\n        (I)V,\n        invoke-static@La;->m(I)V\n    }\n}\n";
    let ast = parse_class(text, "La;").unwrap();
    let ValueAst::Array(outer) = ast.fields[0].value.clone().unwrap() else {
        panic!()
    };
    assert_eq!(outer[0], ValueAst::Array(vec![]));
    let ValueAst::Array(inner) = &outer[1] else {
        panic!()
    };
    assert!(matches!(&inner[0], ValueAst::Enum(f) if f.key() == "La;->E:La;"));
    assert!(matches!(&inner[1], ValueAst::Method(m) if m.key() == "La;->m(I)V"));
    assert!(matches!(&inner[2], ValueAst::Field(f) if f.key() == "La;->f:I"));
    assert!(matches!(&inner[3], ValueAst::MethodType(p) if p.key() == "(I)V"));
    assert!(matches!(&inner[4], ValueAst::MethodHandle(h) if h.kind == 4));
}

// ---- Caps ----

#[test]
fn text_over_4_mib_refused() {
    let e = parse_class(&"#".repeat((4 << 20) + 1), "La;").unwrap_err();
    assert_eq!(e.len(), 1);
    assert!(has_error(&e, "larger than 4 MiB"), "{e:?}");
    // Exactly the cap is read (and has no class).
    let e = parse_class(&"#\n".repeat(2 << 20), "La;").unwrap_err();
    assert!(has_error(&e, "no .class line"), "{e:?}");
}

fn bad_lines(n: usize) -> String {
    let mut s = String::from(".class public La;\n");
    for _ in 0..n {
        s.push_str("bogus line\n");
    }
    s
}

#[test]
fn errors_stop_at_200() {
    let e = parse_class(&bad_lines(500), "La;").unwrap_err();
    assert_eq!(e.len(), 200);
    assert_eq!(e[0].line, 2);
    assert_eq!(e[199].line, 201);
}

#[test]
fn errors_name_line_and_column() {
    let e = errors_of(&method_text("    .locals 1\n    add-int v0, v0, frog"));
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0].line, 6);
    assert!(e[0].message.contains("frog isn't a register"), "{e:?}");
    assert!(e[0].message.ends_with("(column 21)"), "{e:?}");
    // Hostile text in a message is escaped and cut.
    let e = errors_of(&method_text(
        "    .locals 1\n    \u{202e}evil\u{0}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    ));
    let m = &e[0].message;
    assert!(m.chars().all(|c| (' '..='~').contains(&c)), "{m}");
    assert!(m.contains("\\u202e") && m.contains("..."), "{m}");
    assert_eq!(e[0].to_string(), format!("Line 6: {m}"));
}

#[test]
fn labels_cap() {
    let mut body = String::from("    .locals 0\n");
    for k in 0..=MAX_LABELS {
        body.push_str(&format!(":l{k}\n"));
    }
    body.push_str("    return-void");
    let e = errors_of(&method_text(&body));
    assert!(
        has_error(&e, "more than 65,536 labels"),
        "{:?}",
        &e[..e.len().min(3)]
    );
    // At the cap it reads.
    let mut body = String::from("    .locals 0\n");
    for k in 0..MAX_LABELS {
        body.push_str(&format!(":l{k}\n"));
    }
    body.push_str("    return-void");
    assert!(parse_class(&method_text(&body), "La;").is_ok());
}

#[test]
fn lines_over_64_kib_refused() {
    let long = format!("# {}", "x".repeat(MAX_SMALI_LINE));
    let e = errors_of(&format!(".class La;\n{long}\n"));
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].line, 2);
    assert!(e[0].message.contains("longer than 64 KiB"));
    let ok = format!("# {}", "x".repeat(MAX_SMALI_LINE - 2));
    assert!(parse_class(&format!(".class La;\n{ok}\n"), "La;").is_ok());
}

#[test]
fn string_literal_over_64_kib_refused() {
    // A literal over the cap can't fit a line either; both refuse it.
    let lit = "a".repeat(MAX_STRING_LITERAL + 1);
    let e = errors_of(&method_text(&format!(
        "    .locals 1\n    const-string v0, \"{lit}\""
    )));
    assert_eq!(e[0].line, 6);
    // The literal's own cap, below the line's.
    assert!(
        lexer::string_literal(&format!("\"{lit}\""))
            .unwrap_err()
            .contains("64 KiB")
    );
    let lit = "a".repeat(60_000);
    assert!(
        encode_text(&method_text(&format!(
            "    .locals 1\n    const-string v0, \"{lit}\"\n    return-void"
        )))
        .is_ok()
    );
}

#[test]
fn ten_thousand_and_one_methods_refused() {
    let mut s = String::from(".class La;\n");
    for k in 0..=MAX_CLASS_METHODS {
        s.push_str(&format!(".method static m{k}()V\n.end method\n"));
    }
    let e = parse_class(&s, "La;").unwrap_err();
    assert!(has_error(&e, "more than 10,000 methods"), "{e:?}");
    let mut s = String::from(".class La;\n");
    for k in 0..MAX_CLASS_METHODS {
        s.push_str(&format!(".method static m{k}()V\n.end method\n"));
    }
    assert_eq!(
        parse_class(&s, "La;").unwrap().methods.len(),
        MAX_CLASS_METHODS
    );
}

#[test]
fn deep_catch_chains_no_recursion() {
    let run = || {
        // Nested ranges: every piece is covered by many catches, past the
        // work cap.
        let n = 20_000;
        let mut body = String::from("    .locals 0\n");
        for k in 0..n {
            body.push_str(&format!(":l{k}\nnop\n"));
        }
        body.push_str(":end\n:h\nreturn-void\n");
        for k in 0..n / 2 {
            body.push_str(&format!(
                ".catch Ljava/lang/Exception; {{:l{k} .. :l{}}} :h\n",
                n - 1 - k
            ));
        }
        let started = Instant::now();
        let e = encode_text(&method_text(&body)).unwrap_err();
        assert!(has_error(&e, "Too many overlapping .catch ranges"), "{e:?}");
        assert!(started.elapsed() < Duration::from_secs(20));
        // One range with a long chain of catches: one try, one handler.
        let mut body = String::from("    .locals 0\n:a\nnop\n:b\n:h\nreturn-void\n");
        let line = ".catch Ljava/lang/Exception; {:a .. :b} :h\n";
        while body.len() + line.len() < (4 << 20) - 200 {
            body.push_str(line);
        }
        let code = encode_text(&method_text(&body)).unwrap();
        assert_eq!(code.tries.len(), 1);
        assert_eq!(code.handlers.len(), 1);
        assert_eq!(code.handlers[0].catches.len(), 1);
        // Arrays nested past the depth cap, and deep brackets in operands.
        let deep = format!(
            ".class La;\n.field static x:I = {}{}\n",
            "{\n".repeat(100_000),
            "}\n".repeat(100_000)
        );
        assert!(has_error(&errors_of(&deep), "nested too deeply"));
        let deep = method_text(&format!(
            "    .locals 1\n    const v0, {}",
            "(".repeat(60_000)
        ));
        assert!(parse_class(&deep, "La;").is_err());
    };
    // A small stack: any recursion on input depth would overflow it.
    std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

// ---- Checks ----

#[test]
fn class_rename_refused() {
    let e = parse_class(".class public Lb;\n", "La;").unwrap_err();
    assert_eq!(e[0].line, 1);
    assert!(
        e[0].message
            .starts_with("Renaming the class isn't supported"),
        "{e:?}"
    );
    assert!(parse_class(".class public La;\n", "La;").is_ok());
    let e = parse_class(".super La;\n.class La;\n", "La;").unwrap_err();
    assert!(has_error(&e, "must start with a .class"));
}

#[test]
fn odex_formats_refused() {
    for line in [
        "iget-quick v0, v1, field@0x8",
        "invoke-virtual-quick {v0}, vtable@0x3",
        "invoke-super-quick/range {v0 .. v1}, vtable@0x3",
        "execute-inline {v0}, inline@0x1",
        "execute-inline/range {v0 .. v1}, inline@0x1",
        "throw-verification-error 0x1, Ljava/lang/Object;",
        "return-void-no-barrier",
    ] {
        let e = errors_of(&method_text(&format!(
            "    .locals 2\n    {line}\n    return-void"
        )));
        assert!(has_error(&e, "odex"), "{line}: {e:?}");
    }
}

#[test]
fn register_ranges_per_format() {
    let body =
        |line: &str| method_text(&format!("    .registers 400\n    {line}\n    return-void"));
    // 4-bit, 8-bit and 16-bit fields.
    let e = errors_of(&body("move v16, v0"));
    assert!(has_error(&e, "v16 doesn't fit move (at most v15)"), "{e:?}");
    assert!(encode_text(&body("move v15, v0")).is_ok());
    let e = errors_of(&body("move/from16 v256, v0"));
    assert!(
        has_error(&e, "v256 doesn't fit move/from16 (at most v255)"),
        "{e:?}"
    );
    assert!(encode_text(&body("move/from16 v255, v399")).is_ok());
    assert!(encode_text(&body("move/16 v399, v300")).is_ok());
    let e = errors_of(&body("add-int/lit8 v0, v256, 0x1"));
    assert!(has_error(&e, "v256 doesn't fit add-int/lit8"), "{e:?}");
    let e = errors_of(&body("invoke-static {v16}, La;->m()V"));
    assert!(has_error(&e, "/range"), "{e:?}");
    assert!(encode_text(&body("invoke-static/range {v300 .. v399}, La;->m()V")).is_ok());
    let e = errors_of(&body("invoke-static/range {v0 .. v255}, La;->m()V"));
    assert!(has_error(&e, "at most 255 registers"), "{e:?}");
    let e = errors_of(&body("const/4 v0, 0x8"));
    assert!(has_error(&e, "0x8 doesn't fit const/4"), "{e:?}");
    // Past the frame, and p registers past the parameters.
    let e = errors_of(&method_text(
        "    .locals 2\n    move v2, v0\n    return-void",
    ));
    assert!(
        has_error(&e, "v2 is past the last register of this method (v1)"),
        "{e:?}"
    );
    let e = errors_of(&method_text(
        "    .locals 2\n    move p0, v0\n    return-void",
    ));
    assert!(has_error(&e, "p0 isn't a parameter register"), "{e:?}");
    let bad = ".class La;\n.method static m(IJ)V\n    .locals 1\n    move-wide v0, p2\n    return-void\n.end method\n";
    let e = parse_class(bad, "La;").unwrap_err();
    assert!(has_error(&e, "pair"), "{e:?}");
    let ok = ".class La;\n.method static m(IJ)V\n    .locals 2\n    move-wide v0, p1\n    move p0, v1\n    return-void\n.end method\n";
    let ast = parse_class(ok, "La;").unwrap();
    let code = encode_method(&ast.methods[0], &PlaceholderIds).unwrap();
    assert_eq!((code.registers, code.ins), (5, 3));
    // move-wide v0, p1 is v0, v3: 0x04 | 0 << 8 | 3 << 12.
    assert_eq!(code.insns[0], 0x3004);
}

#[test]
fn wide_pair_overlap_refused() {
    let e = errors_of(&method_text(
        "    .registers 2\n    const-wide v1, 0x1L\n    return-void",
    ));
    assert!(
        has_error(
            &e,
            "The register pair v1, v2 of const-wide runs past the last register (v1)"
        ),
        "{e:?}"
    );
    assert!(
        encode_text(&method_text(
            "    .registers 2\n    const-wide v0, 0x1L\n    return-void"
        ))
        .is_ok()
    );
    let e = errors_of(&method_text(
        "    .registers 3\n    add-long v0, v0, v2\n    return-void",
    ));
    assert!(has_error(&e, "pair v2, v3"), "{e:?}");
    // The shift count of a long shift is an int.
    assert!(
        encode_text(&method_text(
            "    .registers 3\n    shl-long v0, v0, v2\n    return-void"
        ))
        .is_ok()
    );
    // move-wide may move a pair onto a neighbouring one.
    assert!(
        encode_text(&method_text(
            "    .registers 3\n    move-wide v0, v1\n    return-void"
        ))
        .is_ok()
    );
}

#[test]
fn move_result_must_follow_invoke() {
    let ok = method_text(
        "    .locals 2\n    invoke-static {}, La;->f()I\n\n    :l\n    move-result v0\n    filled-new-array {v0}, [I\n    move-result-object v1\n    return-void",
    );
    assert!(encode_text(&ok).is_ok());
    let e = errors_of(&method_text(
        "    .locals 1\n    nop\n    move-result v0\n    return-void",
    ));
    assert!(
        has_error(&e, "move-result must come right after an invoke"),
        "{e:?}"
    );
    let e = errors_of(&method_text(
        "    .locals 1\n    move-result-object v0\n    return-void",
    ));
    assert!(
        has_error(&e, "move-result-object must come right after"),
        "{e:?}"
    );
    let e = errors_of(&method_text(
        "    .locals 2\n    filled-new-array {v0}, [J\n    move-result-wide v0\n    return-void",
    ));
    assert!(
        has_error(&e, "move-result-wide must come right after an invoke"),
        "{e:?}"
    );
}

#[test]
fn branch_out_of_range_names_label() {
    let mut body = String::from("    .locals 0\n    goto :far\n");
    for _ in 0..200 {
        body.push_str("    nop\n");
    }
    body.push_str("    :far\n    return-void");
    let e = errors_of(&method_text(&body));
    assert!(has_error(&e, "Branch to :far is too far for goto"), "{e:?}");
    assert_eq!(e[0].line, 6);
    let code = encode_text(&method_text(&body.replace("goto :far", "goto/16 :far"))).unwrap();
    assert_eq!(code.insns[0..2], [0x0029, 202]);
    // 127 units forward is the last a goto reaches.
    let mut body = String::from("    .locals 0\n    goto :far\n");
    for _ in 0..126 {
        body.push_str("    nop\n");
    }
    body.push_str("    :far\n    return-void");
    assert_eq!(encode_text(&method_text(&body)).unwrap().insns[0], 0x7f28);
    // Missing and self-targeting labels.
    let e = errors_of(&method_text("    .locals 0\n    goto :nowhere"));
    assert!(has_error(&e, "There is no label :nowhere"), "{e:?}");
    let e = errors_of(&method_text("    .locals 0\n    :x\n    goto :x"));
    assert!(has_error(&e, "jumps to itself"), "{e:?}");
    assert!(encode_text(&method_text("    .locals 0\n    :x\n    goto/32 :x")).is_ok());
    let e = errors_of(&method_text("    .locals 0\n    goto :end\n    :end"));
    assert!(has_error(&e, "past the last instruction"), "{e:?}");
}

#[test]
fn payload_alignment_inserts_nop() {
    let text = method_text(
        "    .locals 1\n    const/4 v0, 0x1\n    fill-array-data v0, :a\n    return-void\n    :a\n    .array-data 1\n        0x1t\n        0x2t\n        0x3t\n    .end array-data",
    );
    let code = encode_text(&text).unwrap();
    // 1 + 3 + 1 units of code, a nop at 5, the payload at 6.
    assert_eq!(code.insns[5], 0x0000);
    assert_eq!(code.insns[6..12], [0x0300, 1, 3, 0, 0x0201, 0x0003]);
    assert_eq!(code.insns[1..4], [0x0026, 5, 0]);
    // Even: no nop.
    let text = text.replace("    return-void\n", "    nop\n    return-void\n");
    let code = encode_text(&text).unwrap();
    assert_eq!(code.insns[6], 0x0300);
    // Two payloads: the second is aligned after an odd-sized first.
    let text = method_text(
        "    .locals 1\n    fill-array-data v0, :a\n    fill-array-data v0, :b\n    return-void\n    :a\n    .array-data 1\n        0x1t\n    .end array-data\n    :b\n    .array-data 2\n        0x7s\n    .end array-data",
    );
    let code = encode_text(&text).unwrap();
    // Code 7 units, nop, :a at 8 (5 units), nop at 13, :b at 14.
    assert_eq!(code.insns[7], 0);
    assert_eq!(code.insns[8], 0x0300);
    assert_eq!(code.insns[13], 0);
    assert_eq!(code.insns[14..19], [0x0300, 2, 1, 0, 7]);
    assert_eq!(code.insns[3..6], [0x0026, 11, 0]);
    // A switch whose table is used twice, or by none, is refused.
    let e = errors_of(&method_text(
        "    .locals 1\n    packed-switch v0, :t\n    packed-switch v0, :t\n    :c\n    return-void\n    :t\n    .packed-switch 0x0\n        :c\n    .end packed-switch",
    ));
    assert!(has_error(&e, "Each switch needs its own table"), "{e:?}");
    let e = errors_of(&method_text(
        "    .locals 1\n    return-void\n    .sparse-switch\n    .end sparse-switch",
    ));
    assert!(has_error(&e, "No switch uses this table"), "{e:?}");
    let e = errors_of(&method_text(
        "    .locals 1\n    :c\n    packed-switch v0, :c\n    return-void",
    ));
    assert!(has_error(&e, "needs a .packed-switch table"), "{e:?}");
    let e = errors_of(&method_text(
        "    .locals 1\n    sparse-switch v0, :t\n    :c\n    return-void\n    :t\n    .sparse-switch\n        0x2 -> :c\n        0x1 -> :c\n    .end sparse-switch",
    ));
    assert!(has_error(&e, "keys must go up"), "{e:?}");
}

#[test]
fn try_bounds_on_instruction_boundaries() {
    let base = "    .locals 1\n    :s\n    nop\n    :e\n    :h\n    return-void\n    fill-array-data v0, :arr\n    :arr\n    .array-data 1\n        0x1t\n    .end array-data\n    :after\n";
    let code = encode_text(&method_text(&format!(
        "{base}    .catchall {{:s .. :e}} :h"
    )))
    .unwrap();
    assert_eq!(
        code.tries,
        vec![TryIr {
            start: 0,
            count: 1,
            handler: 0
        }]
    );
    assert_eq!(code.handlers[0].catch_all, Some(1));
    // A range may end after the last instruction (past its payloads).
    let code = encode_text(&method_text(&format!(
        "{base}    .catchall {{:s .. :after}} :h"
    )))
    .unwrap();
    assert_eq!(code.tries[0].count, 5);
    let e = errors_of(&method_text(&format!(
        "{base}    .catchall {{:arr .. :after}} :h"
    )));
    assert!(has_error(&e, "must start at an instruction"), "{e:?}");
    let e = errors_of(&method_text(&format!(
        "{base}    .catchall {{:s .. :e}} :arr"
    )));
    assert!(
        has_error(&e, "A handler to :arr points at a data table"),
        "{e:?}"
    );
    let e = errors_of(&method_text(&format!(
        "{base}    .catchall {{:e .. :s}} :h"
    )));
    assert!(has_error(&e, "empty or backwards"), "{e:?}");
    let e = errors_of(&method_text(&format!(
        "{base}    .catchall {{:s .. :nope}} :h"
    )));
    assert!(has_error(&e, "There is no label :nope"), "{e:?}");
    // Overlapping ranges are cut into pieces; equal lists share a handler.
    let text = method_text(
        "    .locals 0\n    :a\n    nop\n    :b\n    nop\n    :c\n    nop\n    :d\n    :h\n    return-void\n    .catch La; {:a .. :c} :h\n    .catch Lb; {:b .. :d} :h\n    .catch La; {:c .. :d} :h",
    );
    let ast = parse_class(&text, "La;").unwrap();
    struct Ids;
    impl IdResolver for Ids {
        fn string(&self, _: &str) -> Option<u32> {
            Some(0)
        }
        fn type_(&self, d: &str) -> Option<u32> {
            Some(if d == "La;" { 1 } else { 2 })
        }
        fn field(&self, _: &str) -> Option<u32> {
            Some(0)
        }
        fn method(&self, _: &str) -> Option<u32> {
            Some(0)
        }
        fn proto(&self, _: &str) -> Option<u32> {
            Some(0)
        }
    }
    let code = encode_method(&ast.methods[0], &Ids).unwrap();
    // Each piece's catches keep the order they are written in.
    assert_eq!(
        code.tries,
        vec![
            TryIr {
                start: 0,
                count: 1,
                handler: 0
            },
            TryIr {
                start: 1,
                count: 1,
                handler: 1
            },
            TryIr {
                start: 2,
                count: 1,
                handler: 2
            },
        ]
    );
    assert_eq!(code.handlers[0].catches, vec![(1, 3)]);
    assert_eq!(code.handlers[1].catches, vec![(1, 3), (2, 3)]);
    assert_eq!(code.handlers[2].catches, vec![(2, 3), (1, 3)]);
    // Neighbouring pieces with the same list are one try.
    let text = method_text(
        "    .locals 0\n    :a\n    nop\n    :b\n    nop\n    :c\n    :h\n    return-void\n    .catch La; {:a .. :b} :h\n    .catch La; {:b .. :c} :h",
    );
    let code = encode_method(&parse_class(&text, "La;").unwrap().methods[0], &Ids).unwrap();
    assert_eq!(
        code.tries,
        vec![TryIr {
            start: 0,
            count: 2,
            handler: 0
        }]
    );
}

#[test]
fn const_string_becomes_jumbo_past_65535() {
    let dex = testdex::golden_fixture_dexes().pop().unwrap().0;
    let text = ".class La;\n.method static m()V\n    .locals 1\n    goto :x\n    const-string v0, \"far\"\n    :x\n    return-void\n.end method\n";
    let ast = parse_class(text, "La;").unwrap();
    let code = encode_method(&ast.methods[0], &BigStrings(&dex)).unwrap();
    assert_eq!(
        code.insns,
        vec![
            0x0428,
            0x001b,
            70_000u32 as u16,
            (70_000u32 >> 16) as u16,
            0x000e
        ]
    );
    let code = encode_method(&ast.methods[0], &OriginalIds(&dex)).unwrap_err();
    assert!(
        has_error(&code, "Unknown string in const-string"),
        "{code:?}"
    );
    let code = encode_method(&ast.methods[0], &PlaceholderIds).unwrap();
    assert_eq!(code.insns, vec![0x0328, 0x001a, 0, 0x000e]);
    // Another 16-bit index past 65535 is an error naming the instruction.
    struct Big;
    impl IdResolver for Big {
        fn string(&self, _: &str) -> Option<u32> {
            Some(0)
        }
        fn type_(&self, _: &str) -> Option<u32> {
            Some(70_000)
        }
        fn field(&self, _: &str) -> Option<u32> {
            Some(0)
        }
        fn method(&self, _: &str) -> Option<u32> {
            Some(0)
        }
        fn proto(&self, _: &str) -> Option<u32> {
            Some(0)
        }
    }
    let ast = parse_class(
        &method_text("    .locals 1\n    new-instance v0, La;\n    return-void"),
        "La;",
    )
    .unwrap();
    let e = encode_method(&ast.methods[0], &Big).unwrap_err();
    assert!(has_error(&e, "doesn't fit new-instance"), "{e:?}");
}

#[test]
fn methods_without_code_and_params() {
    let text = ".class La;\n.method public abstract m(IJLjava/lang/String;)V\n.end method\n.method static n(IJLjava/lang/String;)V\n    .locals 0\n    .param p0, \"a\"\n    .param p1, \"b\"    # J\n    .param p3, \"c\"\n    return-void\n.end method\n";
    let ast = parse_class(text, "La;").unwrap();
    assert!(encode_method(&ast.methods[0], &PlaceholderIds).is_err());
    let code = encode_method(&ast.methods[1], &PlaceholderIds).unwrap();
    assert_eq!(
        code.params,
        vec![Some("a".into()), Some("b".into()), Some("c".into())]
    );
    assert_eq!((code.registers, code.ins, code.outs), (4, 4, 0));
    let e = errors_of(&text.replace("p3", "p2"));
    assert!(has_error(&e, "p2 doesn't start a parameter"), "{e:?}");
    let e = errors_of(".class La;\n.method static m()V\n    return-void\n.end method\n");
    assert!(has_error(&e, "no .registers or .locals"), "{e:?}");
    let e = errors_of(".class La;\n.method static m()V\n    .locals 0\n    return-void\n");
    assert!(has_error(&e, "no .end method"), "{e:?}");
    let e = errors_of(
        ".class La;\n.method static m()V\n.end method\n.method static m()V\n.end method\n",
    );
    assert!(has_error(&e, "defined twice"), "{e:?}");
    let e = errors_of(
        ".class La;\n.annotation runtime La;\n    value = .subannotation La;\n    .end subannotation\n.end annotation\n",
    );
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(has_error(&e, "Annotations can't be edited"));
}

#[test]
fn outs_counts_call_arguments() {
    let code = encode_text(&method_text(
        "    .locals 6\n    invoke-static {v0, v1, v2}, La;->m(III)V\n    invoke-static/range {v0 .. v5}, La;->m(IIIIII)V\n    filled-new-array {v0, v1, v2, v3, v4}, [I\n    return-void",
    ))
    .unwrap();
    assert_eq!(code.outs, 6);
}

// ---- Hostile text ----

/// Pieces of smali to build random text from.
const PIECES: &[&str] = &[
    ".class",
    ".super",
    ".source",
    ".field",
    ".method",
    ".end method",
    ".end",
    ".registers",
    ".locals",
    ".param",
    ".line",
    ".catch",
    ".catchall",
    ".packed-switch",
    ".end packed-switch",
    ".sparse-switch",
    ".end sparse-switch",
    ".array-data",
    ".end array-data",
    ".annotation",
    ":l",
    ":try_start_0",
    "{",
    "}",
    "(",
    ")",
    ",",
    "..",
    "->",
    "@",
    "=",
    "\"",
    "'",
    "`",
    "\\",
    "\\u",
    "#",
    " ",
    "  ",
    "\n",
    "\n",
    "\t",
    "v0",
    "v15",
    "v16",
    "p0",
    "p9",
    "0x7f",
    "-0x80000000",
    "1.5f",
    "NaN",
    "Infinity",
    "La;",
    "[I",
    "I",
    "J",
    "V",
    "Ljava/lang/Object;",
    "public",
    "static",
    "goto",
    "goto/32",
    "const-string",
    "invoke-static",
    "invoke-custom",
    "call_site_0",
    "move-result",
    "fill-array-data",
    "packed-switch",
    "const-wide",
    "invoke-polymorphic",
    "const-method-handle",
    "invoke-static@",
    ".enum",
    "null",
    "true",
    "\u{e9}",
    "\u{202e}",
    "\u{0}",
    "\r",
    "65535",
    "4294967296",
    ":",
    "->m()V",
    ":I",
];

fn random_text(rng: &mut Rng) -> String {
    let mut s = String::from(".class La;\n");
    for _ in 0..rng.below(80) {
        s.push_str(PIECES[rng.below(PIECES.len())]);
        if rng.below(3) == 0 {
            s.push(' ');
        }
    }
    s
}

/// Parses `text`, and encodes every method it reads, which must not panic.
fn exercise(text: &str) {
    if let Ok(ast) = parse_class(text, "La;") {
        for m in &ast.methods {
            let _ = encode_method(m, &PlaceholderIds);
        }
    }
}

#[test]
fn random_text_never_panics() {
    let mut rng = Rng(0x5EED_5A11_0001);
    for _ in 0..10_000 {
        exercise(&random_text(&mut rng));
    }
    for _ in 0..2_000 {
        let s: String = (0..rng.below(300))
            .map(|_| char::from_u32(rng.below(0x3000) as u32).unwrap_or('?'))
            .collect();
        exercise(&s);
        exercise(&format!(
            ".class La;\n.method static m()V\n.locals 3\n{s}\n.end method\n"
        ));
    }
}

/// Printed classes to mutate: the golden fixtures and random methods.
fn printed_samples() -> Vec<String> {
    let mut out = Vec::new();
    for (dex, _) in testdex::golden_fixture_dexes() {
        out.push(
            class_smali(&dex, 0, 0..64)
                .text
                .replace(&descriptor(&dex, 0), "La;"),
        );
    }
    let dex = testdex::random_valid_dex(0xBADC_0FFE, 30);
    for k in 0..30 {
        out.push(
            class_with_one_method_smali(&dex, 0, MethodPos::Direct(k))
                .replace("Lcom/gen/Main;", "La;"),
        );
    }
    out
}

fn mutate(rng: &mut Rng, text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(chars.len() + 1);
        match rng.below(6) {
            0 if !chars.is_empty() => {
                let n = rng.below(8).min(chars.len() - at.min(chars.len()));
                chars.drain(at.min(chars.len())..at.min(chars.len()) + n);
            }
            1 => {
                let piece = PIECES[rng.below(PIECES.len())];
                for (k, c) in piece.chars().enumerate() {
                    chars.insert(at + k, c);
                }
            }
            2 if at < chars.len() => {
                chars[at] = char::from_u32(rng.below(0x80) as u32).unwrap_or('x')
            }
            3 => {
                // Duplicate a line.
                let s: String = chars.iter().collect();
                let lines: Vec<&str> = s.lines().collect();
                if !lines.is_empty() {
                    let l = lines[rng.below(lines.len())].to_string();
                    let mut v: Vec<String> = lines.iter().map(|x| x.to_string()).collect();
                    v.insert(rng.below(v.len() + 1), l);
                    chars = v.join("\n").chars().collect();
                }
            }
            4 => {
                // Swap two lines.
                let s: String = chars.iter().collect();
                let mut v: Vec<String> = s.lines().map(str::to_string).collect();
                if v.len() > 1 {
                    let (a, b) = (rng.below(v.len()), rng.below(v.len()));
                    v.swap(a, b);
                    chars = v.join("\n").chars().collect();
                }
            }
            _ if at < chars.len() && chars[at].is_ascii_digit() => {
                chars[at] = char::from(b'0' + rng.below(10) as u8);
            }
            _ => {}
        }
    }
    chars.into_iter().collect()
}

#[test]
fn mutated_printed_fixtures_never_panic() {
    let samples = printed_samples();
    for s in &samples {
        assert!(parse_class(s, "La;").is_ok(), "{s}");
    }
    let mut rng = Rng(0x5EED_3A7E_0033);
    for _ in 0..20_000 {
        let s = &samples[rng.below(samples.len())];
        exercise(&mutate(&mut rng, s));
    }
}

#[test]
fn truncated_printed_fixtures_never_panic() {
    for s in printed_samples().iter().take(8) {
        for (k, _) in s.char_indices() {
            exercise(&s[..k]);
        }
    }
}

#[test]
fn class_items_capped() {
    // 4 MiB of one-unit lines over a few methods: refused at the item cap,
    // the units cap per method aside.
    let mut s = String::from(".class La;\n");
    let per = 150_000;
    for k in 0..4 {
        s.push_str(&format!(".method static m{k}()V\n.locals 0\n"));
        s.push_str(&"nop\n".repeat(per));
        s.push_str("return-void\n.end method\n");
    }
    let e = parse_class(&s, "La;").unwrap_err();
    assert!(has_error(&e, "more than 524,288 lines of code"), "{e:?}");
    assert!(
        std::mem::size_of::<CodeLine>() <= 128,
        "{}",
        std::mem::size_of::<CodeLine>()
    );
}

#[test]
fn debug_shows_lengths_only() {
    let text = method_text("    .locals 1\n    const-string v0, \"SECRET-TOKEN\"\n    return-void");
    let ast = parse_class(&text, "La;").unwrap();
    let all = format!("{ast:?} {:?} {:?}", ast.methods[0], ast.methods[0].items);
    assert!(!all.contains("SECRET"), "{all}");
    let code = encode_method(&ast.methods[0], &PlaceholderIds).unwrap();
    assert!(!format!("{code:?}").contains("SECRET"));
    let v = ValueAst::String("SECRET".into());
    assert!(!format!("{v:?}").contains("SECRET"));
}
