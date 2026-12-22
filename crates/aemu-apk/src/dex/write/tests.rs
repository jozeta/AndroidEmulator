#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use std::sync::Arc;

use super::layout::{adler32, check_total, sha1};
use super::*;
use crate::dex::testdex::{
    self, ClassSpec, CodeSpec, DexSpec, HandlerSpec, MethodSpec, Names, Rng, TrySpec, debug_info,
    uleb,
};
use crate::dex::{Dex, MAX_DEX_BYTES, MAX_METHODS_PER_REQUEST, class_smali, parse_dex};
use crate::smali::{FieldAst, parse_class};

// ---- Helpers ----

fn one(bytes: &[u8]) -> Dex {
    parse_dex(Arc::from(bytes)).unwrap().pop().unwrap()
}

fn class_index(dex: &Dex, desc: &str) -> usize {
    (0..dex.class_def_count())
        .find(|&i| {
            let d = dex.class_def(i as u32).unwrap();
            dex.type_descriptor(d.class).as_deref() == Some(desc)
        })
        .unwrap()
}

/// A class's whole smali: the printer gives at most
/// `MAX_METHODS_PER_REQUEST` methods a request, so later ones are added
/// from further requests (their header lines left out).
fn smali_of(bytes: &[u8], desc: &str) -> String {
    let dex = one(bytes);
    whole_smali(&dex, class_index(&dex, desc))
}

fn whole_smali(dex: &Dex, class: usize) -> String {
    let first = class_smali(dex, class, 0..MAX_METHODS_PER_REQUEST);
    let mut text = first.text;
    let mut more = first.more_methods;
    let mut at = MAX_METHODS_PER_REQUEST;
    while more {
        let part = class_smali(dex, class, at..at + MAX_METHODS_PER_REQUEST);
        let start = part.text.find("\n.method ").unwrap();
        text.push_str(&part.text[start..]);
        more = part.more_methods;
        at += MAX_METHODS_PER_REQUEST;
    }
    text
}

fn reparsed_class(bytes: &[u8], desc: &str) -> ClassAst {
    parse_class(&smali_of(bytes, desc), desc).unwrap()
}

fn edited(bytes: &[u8], desc: &str, from: &str, to: &str) -> ClassAst {
    let text = smali_of(bytes, desc);
    assert!(text.contains(from), "no {from:?} in:\n{text}");
    parse_class(&text.replacen(from, to, 1), desc).unwrap()
}

/// A value token as text, its references resolved.
fn sym(ir: &DexIr, v: &Val) -> String {
    let s = |i: u32| ir.string_text(i).unwrap_or_default();
    let t = |i: u32| ir.type_text(i).unwrap_or_default();
    match *v {
        Val::String(i) => format!("\"{}\"", s(i)),
        Val::Name(i) => format!("{}=", s(i)),
        Val::Type(i) => t(i),
        Val::Annotation { ty, count } => format!("@{}({count})", t(ty)),
        Val::Field(i) | Val::Enum(i) => {
            let f = ir.fields[i as usize];
            format!("{}->{}:{}", t(f.class), s(f.name), t(f.ty))
        }
        Val::Method(i) => {
            let m = ir.methods[i as usize];
            format!("{}->{}", t(m.class), s(m.name))
        }
        other => format!("{other:?}"),
    }
}

fn set_text(ir: &DexIr, set: u32) -> String {
    let mut out = String::new();
    for &a in &ir.annotation_sets[set as usize] {
        let a = &ir.annotations[a as usize];
        out.push_str(&format!("v{} ", a.visibility));
        for v in &a.value {
            out.push_str(&sym(ir, v));
            out.push(' ');
        }
        out.push(';');
    }
    out
}

fn member_text(ir: &DexIr, method: bool, i: u32) -> String {
    if method {
        sym(ir, &Val::Method(i))
    } else {
        sym(ir, &Val::Field(i))
    }
}

/// Each class's annotations, references resolved.
fn annotations_text(bytes: &[u8]) -> String {
    let ir = read_ir(bytes).unwrap();
    let mut out = String::new();
    for c in &ir.classes {
        out.push_str(&format!("class {}\n", ir.type_text(c.class).unwrap()));
        let Some(d) = c.annotations else { continue };
        let d = &ir.directories[d as usize];
        if let Some(s) = d.class {
            out.push_str(&format!("  class: {}\n", set_text(&ir, s)));
        }
        for &(f, s) in &d.fields {
            let m = member_text(&ir, false, f);
            out.push_str(&format!("  field {m}: {}\n", set_text(&ir, s)));
        }
        for &(m, s) in &d.methods {
            let m = member_text(&ir, true, m);
            out.push_str(&format!("  method {m}: {}\n", set_text(&ir, s)));
        }
        for &(m, r) in &d.params {
            let m = member_text(&ir, true, m);
            out.push_str(&format!("  params {m}:"));
            for s in &ir.annotation_ref_lists[r as usize] {
                match s {
                    Some(s) => out.push_str(&set_text(&ir, *s)),
                    None => out.push_str("none"),
                }
                out.push('|');
            }
            out.push('\n');
        }
    }
    out
}

/// Everything the model and printer show of a file, and its annotations.
fn model_of(bytes: &[u8]) -> String {
    let dex = one(bytes);
    assert!(dex.complete(), "{:?}", dex.notes());
    let mut out = String::new();
    for i in 0..dex.class_def_count() {
        out.push_str(&whole_smali(&dex, i));
    }
    out.push_str(&annotations_text(bytes));
    out
}

const MAIN: &str = "Lcom/a/Main;";
const OTHER: &str = "Lcom/a/Other;";
const OBJECT: &str = "Ljava/lang/Object;";
const STRING: &str = "Ljava/lang/String;";

/// A class `Lcom/a/Main;` with static and instance fields, static values,
/// direct and virtual methods with debug info (a local entry included), a
/// try block, an interface, a source file, and annotations on the class,
/// a field, two methods and one method's parameters; and `Lcom/a/Other;`
/// with a `const-string`. Read from the test writer, annotations added in
/// the IR.
fn rich_ir() -> DexIr {
    let mut b = Names::default();
    let obj_init = b.m(OBJECT, "<init>", "V", &[]);
    let init = b.m(MAIN, "<init>", "V", &[]);
    let m1 = b.m(MAIN, "m1", "I", &["I"]);
    let m2 = b.m(MAIN, "m2", "V", &[STRING]);
    let s = b.m(MAIN, "s", STRING, &[]);
    let len = b.m(STRING, "length", "I", &[]);
    let t = b.m(OTHER, "t", "V", &[]);
    let f_count = b.f(MAIN, "COUNT", "I");
    let f_name = b.f(MAIN, "NAME", STRING);
    let f1 = b.f(MAIN, "f1", "I");
    let f2 = b.f(MAIN, "f2", "J");
    let hello = b.s("hello");
    let hi = b.s("hi");
    let zzz = b.s("zzz");
    let x = b.s("x");
    let local = b.s("v");
    let exc = b.t("Ljava/lang/Exception;");
    let runnable = b.t("Ljava/lang/Runnable;");
    let source = b.s("Main.java");
    let ann = b.t("Lcom/a/Ann;");
    let value = b.s("value");
    let cls = b.s("cls");
    let main_t = b.t(MAIN);
    let other_t = b.t(OTHER);
    let obj_t = b.t(OBJECT);
    let string_t = b.t(STRING);
    let code = |registers, ins, outs, insns: Vec<u16>| CodeSpec {
        registers,
        ins,
        outs,
        insns,
        ..CodeSpec::default()
    };
    // `s` has a local-variable entry: start_local v0 "v" String.
    let mut s_debug = uleb(20);
    s_debug.extend(uleb(0));
    s_debug.push(0x03);
    s_debug.extend(uleb(0));
    s_debug.extend(uleb(local + 1));
    s_debug.extend(uleb(string_t + 1));
    s_debug.extend([0x0e, 0x00]);
    b.spec.classes.push(ClassSpec {
        class: main_t,
        access: 1,
        superclass: obj_t,
        interfaces: vec![runnable as u16],
        source_file: source,
        static_fields: vec![(f_count, 0x19), (f_name, 0x19)],
        instance_fields: vec![(f1, 1), (f2, 2)],
        static_values: Some(vec![2, 0x04, 7, 0x17, hi as u8]),
        direct_methods: vec![
            MethodSpec {
                method: init,
                access: 0x1_0001,
                code: Some(CodeSpec {
                    debug: Some(debug_info(&[], &[(0, 5)])),
                    ..code(1, 1, 1, vec![0x1070, obj_init as u16, 0x0000, 0x000e])
                }),
            },
            MethodSpec {
                method: s,
                access: 9,
                code: Some(CodeSpec {
                    debug: Some(s_debug),
                    ..code(1, 0, 0, vec![0x001a, hello as u16, 0x0011])
                }),
            },
        ],
        virtual_methods: vec![
            MethodSpec {
                method: m1,
                access: 1,
                code: Some(CodeSpec {
                    debug: Some(debug_info(&[Some(x)], &[(0, 10), (1, 11)])),
                    ..code(3, 2, 0, vec![0x1012, 0x20b0, 0x000f])
                }),
            },
            MethodSpec {
                method: m2,
                access: 1,
                code: Some(CodeSpec {
                    tries: vec![TrySpec {
                        start: 0,
                        count: 3,
                        handler: 0,
                    }],
                    handlers: vec![HandlerSpec {
                        catches: vec![(exc, 4)],
                        catch_all: None,
                    }],
                    ..code(2, 2, 1, vec![0x106e, len as u16, 0x0001, 0x000e, 0x000e])
                }),
            },
        ],
        ..ClassSpec::default()
    });
    b.spec.classes.push(ClassSpec {
        class: other_t,
        superclass: obj_t,
        direct_methods: vec![MethodSpec {
            method: t,
            access: 9,
            code: Some(code(1, 0, 0, vec![0x001a, zzz as u16, 0x000e])),
        }],
        ..ClassSpec::default()
    });
    let mut ir = read_ir(&b.spec.write()).unwrap();
    let annotation = |v: u32| AnnotationIr {
        visibility: 1,
        value: vec![
            Val::Annotation { ty: ann, count: 1 },
            Val::Name(value),
            Val::String(v),
        ],
    };
    ir.annotations = vec![
        annotation(cls),
        annotation(hi),
        annotation(hello),
        annotation(zzz),
        annotation(x),
    ];
    ir.annotation_sets = vec![vec![0], vec![1], vec![2], vec![3], vec![4]];
    ir.annotation_ref_lists = vec![vec![Some(4)]];
    ir.directories = vec![DirectoryIr {
        class: Some(0),
        fields: vec![(f1, 1)],
        methods: vec![(m1, 2), (m2, 3)],
        params: vec![(m2, 0)],
    }];
    ir.classes[0].annotations = Some(0);
    ir
}

fn rich() -> Vec<u8> {
    write_ir(&rich_ir()).unwrap()
}

/// The bytes of a debug info item, up to its `END_SEQUENCE`.
fn debug_bytes(dex: &Dex, off: u32) -> Vec<u8> {
    let bytes = dex.bytes();
    let mut r = crate::bytes::Reader::new(bytes, "test")
        .at(off as usize)
        .unwrap();
    let mut left = usize::MAX;
    let (_, len) = ir::read_debug(&mut r, &mut left).unwrap();
    bytes[off as usize..off as usize + len].to_vec()
}

/// Each method's name and debug info bytes, for one class.
fn debug_of(bytes: &[u8], desc: &str) -> Vec<(String, Vec<u8>)> {
    let dex = one(bytes);
    let def = dex.class_def(class_index(&dex, desc) as u32).unwrap();
    let data = def.data.unwrap();
    let mut out = Vec::new();
    for m in data.direct_methods.iter().chain(&data.virtual_methods) {
        let name = dex.method(m.method).unwrap().name.to_string();
        if m.code_off == 0 {
            continue;
        }
        let code = dex.code_item(m.code_off).unwrap();
        let dbg = if code.debug_off == 0 {
            Vec::new()
        } else {
            debug_bytes(&dex, code.debug_off)
        };
        out.push((name, dbg));
    }
    out
}

/// Every fixture file the M6 and T33 tests use, as bytes.
fn corpus() -> Vec<Vec<u8>> {
    let mut out = vec![rich()];
    for (dex, _) in testdex::golden_fixture_dexes() {
        out.push(dex.bytes().to_vec());
    }
    out.push(testdex::random_valid_dex(0x5EED_0034, 12).bytes().to_vec());
    out.push(testdex::every_opcode_dex().bytes().to_vec());
    out
}

fn first_class(bytes: &[u8]) -> String {
    let dex = one(bytes);
    let d = dex.class_def(0).unwrap();
    dex.type_descriptor(d.class).unwrap().to_string()
}

// ---- Tests ----

#[test]
fn unchanged_roundtrip_model_equal() {
    let src = rich();
    let (out, summary) = rebuild_with_class(&src, reparsed_class(&src, MAIN)).unwrap();
    assert_eq!(model_of(&out), model_of(&src));
    assert!(summary.changed.is_empty(), "{:?}", summary.changed);
    assert!(summary.added.is_empty() && summary.removed.is_empty());
    assert!(summary.dropped_annotations.is_empty());
    assert_eq!(summary.ids_added, [0; 5]);
    assert_eq!(summary.size_before, src.len() as u64);
    assert_eq!(summary.size_after, out.len() as u64);
}

#[test]
fn unchanged_roundtrip_of_every_fixture() {
    for raw in corpus() {
        // The test writer's tables aren't sorted; written once by ours,
        // the file is (methods then list by their sorted ids).
        let src = write_ir(&read_ir(&raw).unwrap()).unwrap();
        let desc = first_class(&src);
        assert_eq!(
            read_ir(&src).unwrap().classes.len(),
            one(&raw).class_def_count()
        );
        let (out, summary) = rebuild_with_class(&src, reparsed_class(&src, &desc)).unwrap();
        assert!(
            summary.added.is_empty() && summary.removed.is_empty(),
            "{desc}: {:?} {:?}",
            summary.added,
            summary.removed
        );
        // A method the assembler lays out otherwise (payloads go after the
        // code) or whose fixture gives other `outs` is reported changed;
        // the rest print the same.
        let strip = |text: String| {
            summary.changed.iter().fold(text, |t, m| {
                without_method(&t, m.split('(').next().unwrap())
            })
        };
        assert_eq!(strip(model_of(&out)), strip(model_of(&src)), "{desc}");
        // Rebuilt once, every method is as the assembler lays it out: a
        // second rebuild changes nothing and prints the same.
        let (again, summary) = rebuild_with_class(&out, reparsed_class(&out, &desc)).unwrap();
        assert!(summary.changed.is_empty(), "{desc}: {:?}", summary.changed);
        assert_eq!(model_of(&again), model_of(&out), "{desc}");
    }
}

#[test]
fn checksum_and_signature_recomputed() {
    let src = rich();
    let class = edited(&src, MAIN, "const/4 v0, 0x1", "const/4 v0, 0x2");
    let (out, _) = rebuild_with_class(&src, class).unwrap();
    assert_eq!(&out[8..12], &adler32(&out[12..]).to_le_bytes());
    assert_eq!(&out[12..32], sha1(&out[32..]).as_slice());
    assert_ne!(&out[12..32], &src[12..32]);
    // Known answers for the two sums.
    assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    assert_eq!(
        sha1(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
        ]
    );
}

#[test]
fn string_index_overflow_refused() {
    // 65,536 strings; `Other.t` loads the one sorting last (index 65,535)
    // with a non-jumbo const-string. Adding any string that sorts lower
    // moves it to 65,536, out of the instruction's reach.
    let mut b = Names::default();
    let obj = b.t(OBJECT);
    let main = b.t(MAIN);
    let other = b.t(OTHER);
    let t = b.m(OTHER, "t", "V", &[]);
    let top = b.s("zzzz");
    let have = b.spec.strings.len();
    for k in 0..(65_536 - have) {
        b.spec.strings.push(format!("f{k:05}"));
    }
    b.spec.classes.push(ClassSpec {
        class: main,
        superclass: obj,
        ..ClassSpec::default()
    });
    b.spec.classes.push(ClassSpec {
        class: other,
        superclass: obj,
        direct_methods: vec![MethodSpec {
            method: t,
            access: 9,
            code: Some(CodeSpec {
                registers: 1,
                insns: vec![0x001a, top as u16, 0x000e],
                ..CodeSpec::default()
            }),
        }],
        ..ClassSpec::default()
    });
    let src = b.spec.write();
    // Sorted, "zzzz" is the last of 65,536 strings.
    let ir = read_ir(&write_ir(&read_ir(&src).unwrap()).unwrap()).unwrap();
    assert_eq!(ir.strings.len(), 65_536);
    assert_eq!(ir.string_text(65_535).unwrap(), "zzzz");
    // An edit that adds a string sorting lower ("aaa").
    let mut class = reparsed_class(&src, MAIN);
    class.fields.push(FieldAst {
        access: 1,
        name: "aaa".to_string(),
        ty: "I".to_string(),
        value: None,
        line: 1,
    });
    assert_eq!(
        rebuild_with_class(&src, class).unwrap_err(),
        WriteError::StringsFull
    );
    // An edit that adds nothing still builds.
    assert!(rebuild_with_class(&src, reparsed_class(&src, MAIN)).is_ok());
}

#[test]
fn unchanged_debug_info_byte_equal_when_no_index_moved() {
    let src = rich();
    let (out, _) = rebuild_with_class(&src, reparsed_class(&src, MAIN)).unwrap();
    let before = debug_of(&src, MAIN);
    assert!(before.iter().filter(|(_, d)| !d.is_empty()).count() >= 3);
    assert_eq!(debug_of(&out, MAIN), before);
    // The local-variable entry of `s` is still there.
    let s = before.iter().find(|(n, _)| n == "s").unwrap();
    assert!(s.1.contains(&0x03));
}

#[test]
fn changed_method_gets_debug_lines_from_line_directives() {
    let src = rich();
    let class = edited(&src, MAIN, "const/4 v0, 0x1", "const/4 v0, 0x3");
    let (out, summary) = rebuild_with_class(&src, class.clone()).unwrap();
    assert_eq!(summary.changed, vec!["m1(I)I".to_string()]);
    let dex = one(&out);
    let def = dex.class_def(class_index(&dex, MAIN) as u32).unwrap();
    let m = def.data.unwrap().virtual_methods[0];
    let code = dex.code_item(m.code_off).unwrap();
    let info = dex.debug_info(code.debug_off, 100);
    assert_eq!(info.lines, vec![(0, 10), (1, 11)]);
    assert_eq!(dex.string(info.params[0].unwrap()).as_deref(), Some("x"));
}

#[test]
fn one_changed_method_changes_only_that_class() {
    let src = rich();
    let class = edited(&src, MAIN, "const/4 v0, 0x1", "const/4 v0, 0x2");
    let (out, summary) = rebuild_with_class(&src, class).unwrap();
    assert_eq!(summary.changed, vec!["m1(I)I".to_string()]);
    assert!(summary.added.is_empty() && summary.removed.is_empty());
    assert_eq!(smali_of(&out, OTHER), smali_of(&src, OTHER));
    let (a, b) = (smali_of(&src, MAIN), smali_of(&out, MAIN));
    let diff: Vec<(&str, &str)> = a.lines().zip(b.lines()).filter(|(x, y)| x != y).collect();
    assert_eq!(a.lines().count(), b.lines().count());
    assert_eq!(diff.len(), 1, "{diff:?}");
    assert!(diff[0].1.contains("0x2"));
    assert_eq!(annotations_text(&out), annotations_text(&src));
}

#[test]
fn new_string_and_reference_resolve() {
    let src = rich();
    let class = edited(
        &src,
        MAIN,
        "const-string v0, \"hello\"",
        "const-string v0, \"A brand new string\"",
    );
    let (out, summary) = rebuild_with_class(&src, class).unwrap();
    assert_eq!(summary.ids_added[0], 1);
    assert_eq!(summary.changed, vec!["s()Ljava/lang/String;".to_string()]);
    assert!(smali_of(&out, MAIN).contains("\"A brand new string\""));
    // `hello` is still there (annotations use it).
    assert!(smali_of(&out, MAIN).contains("return-object v0"));
}

#[test]
fn id_tables_sorted_as_required() {
    let src = rich();
    let text = smali_of(&src, MAIN).replacen(
        "const-string v0, \"hello\"",
        "const-string v0, \"\u{e9}t\u{e9} \u{1F600}\"\n    sget-object v0, Lzz/New;->F:Laa/T;\n    invoke-static {}, La/B;->c()[I",
        1,
    );
    let class = parse_class(&text, MAIN).unwrap();
    let (out, summary) = rebuild_with_class(&src, class).unwrap();
    assert!(
        summary.ids_added.iter().all(|&n| n > 0),
        "{:?}",
        summary.ids_added
    );
    let ir = read_ir(&out).unwrap();
    assert!(ir.strings.windows(2).all(|w| w[0] < w[1]));
    assert!(ir.types.windows(2).all(|w| w[0] < w[1]));
    let params = |p: &ProtoIr| -> Vec<u32> {
        p.params
            .map(|l| ir.type_lists[l as usize].clone())
            .unwrap_or_default()
    };
    assert!(
        ir.protos
            .windows(2)
            .all(|w| (w[0].ret, params(&w[0])) < (w[1].ret, params(&w[1])))
    );
    assert!(
        ir.fields
            .windows(2)
            .all(|w| (w[0].class, w[0].name, w[0].ty) < (w[1].class, w[1].name, w[1].ty))
    );
    assert!(
        ir.methods
            .windows(2)
            .all(|w| (w[0].class, w[0].name, w[0].proto) < (w[1].class, w[1].name, w[1].proto))
    );
    // Each proto's shorty matches it.
    for p in &ir.protos {
        let mut want = String::new();
        for t in std::iter::once(p.ret).chain(params(p)) {
            let d = ir.type_text(t).unwrap();
            want.push(if d.starts_with('[') {
                'L'
            } else {
                d.chars().next().unwrap()
            });
        }
        assert_eq!(ir.string_text(p.shorty).unwrap(), want);
    }
}

#[test]
fn hiddenapi_refused() {
    let mut v = rich();
    let map_off = u32::from_le_bytes(v[0x34..0x38].try_into().unwrap()) as usize;
    let n = u32::from_le_bytes(v[map_off..map_off + 4].try_into().unwrap());
    // The map list is the file's last part: one more entry goes at the end.
    assert_eq!(v.len(), map_off + 4 + 12 * n as usize);
    v[map_off..map_off + 4].copy_from_slice(&(n + 1).to_le_bytes());
    v.extend(0xF000u16.to_le_bytes());
    v.extend([0, 0]);
    v.extend(1u32.to_le_bytes());
    v.extend((map_off as u32).to_le_bytes());
    let size = v.len() as u32;
    v[0x20..0x24].copy_from_slice(&size.to_le_bytes());
    let data = u32::from_le_bytes(v[0x68..0x6C].try_into().unwrap());
    v[0x68..0x6C].copy_from_slice(&(data + 12).to_le_bytes());
    assert_eq!(read_ir(&v).unwrap_err(), WriteError::HiddenApi);
    let class = reparsed_class(&rich(), MAIN);
    assert_eq!(
        rebuild_with_class(&v, class).unwrap_err(),
        WriteError::HiddenApi
    );
}

#[test]
fn container_refused() {
    let mut b = Names::default();
    let c = b.t(MAIN);
    b.spec.classes.push(ClassSpec {
        class: c,
        ..ClassSpec::default()
    });
    let v = testdex::container(&[b.spec.clone()]);
    assert_eq!(read_ir(&v).unwrap_err(), WriteError::Container);
    let mut spec = b.spec;
    spec.version = 41;
    assert_eq!(read_ir(&spec.write()).unwrap_err(), WriteError::Container);
}

#[test]
fn table_over_65535_refused() {
    // 65,535 types (the most that fit); the edit adds one more.
    let mut spec = DexSpec::default();
    spec.strings.push(MAIN.to_string());
    spec.strings.push(OBJECT.to_string());
    for k in 0..65_533 {
        spec.strings.push(format!("Lt/T{k};"));
    }
    spec.types = (0..spec.strings.len() as u32).collect();
    spec.classes.push(ClassSpec {
        class: 0,
        superclass: 1,
        ..ClassSpec::default()
    });
    let src = spec.write();
    assert_eq!(read_ir(&src).unwrap().types.len(), 65_535);
    let mut class = reparsed_class(&src, MAIN);
    class.fields.push(FieldAst {
        access: 1,
        name: "x".to_string(),
        ty: "Lnew/Type;".to_string(),
        value: None,
        line: 1,
    });
    assert_eq!(
        rebuild_with_class(&src, class).unwrap_err(),
        WriteError::Full
    );
    // A field of a type the file has fits.
    let mut class = reparsed_class(&src, MAIN);
    class.fields.push(FieldAst {
        access: 1,
        name: "x".to_string(),
        ty: "Lt/T7;".to_string(),
        value: None,
        line: 1,
    });
    assert!(rebuild_with_class(&src, class).is_ok());
}

/// Classes in this order, each extending `Object`.
fn classes_in_order(names: &[&str]) -> Vec<u8> {
    let mut b = Names::default();
    let obj = b.t(OBJECT);
    for n in names {
        let c = b.t(n);
        b.spec.classes.push(ClassSpec {
            class: c,
            superclass: obj,
            ..ClassSpec::default()
        });
    }
    b.spec.write()
}

#[test]
fn superclass_defined_later_refused() {
    let src = classes_in_order(&[MAIN, "Lcom/a/Base;", "Lcom/a/Iface;"]);
    let class = edited(
        &src,
        MAIN,
        &format!(".super {OBJECT}"),
        ".super Lcom/a/Base;",
    );
    assert_eq!(
        rebuild_with_class(&src, class).unwrap_err(),
        WriteError::SuperLater
    );
    let mut class = reparsed_class(&src, MAIN);
    class.interfaces.push("Lcom/a/Iface;".to_string());
    assert_eq!(
        rebuild_with_class(&src, class).unwrap_err(),
        WriteError::SuperLater
    );
    // Defined before the class: fine, and the new superclass is written.
    let src = classes_in_order(&["Lcom/a/Base;", MAIN]);
    let class = edited(
        &src,
        MAIN,
        &format!(".super {OBJECT}"),
        ".super Lcom/a/Base;",
    );
    let (out, _) = rebuild_with_class(&src, class).unwrap();
    assert!(smali_of(&out, MAIN).contains(".super Lcom/a/Base;"));
    // A type no class here defines is fine too.
    let class = edited(&src, MAIN, &format!(".super {OBJECT}"), ".super Lx/Lib;");
    assert!(rebuild_with_class(&src, class).is_ok());
}

/// Removes method `name` (its `.method` to `.end method`) from smali text.
fn without_method(text: &str, name: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in text.lines() {
        if line.starts_with(".method") && line.contains(&format!(" {name}(")) {
            skip = true;
        }
        if !skip {
            out.push_str(line);
            out.push('\n');
        }
        if skip && line.starts_with(".end method") {
            skip = false;
        }
    }
    out
}

#[test]
fn annotations_kept_for_present_members_dropped_for_removed_with_note() {
    let src = rich();
    let text = without_method(&smali_of(&src, MAIN), "m2");
    let text = text.replacen(".field public f1:I\n", "", 1);
    assert!(!text.contains(" m2(") && !text.contains("f1:I"), "{text}");
    let (out, summary) = rebuild_with_class(&src, parse_class(&text, MAIN).unwrap()).unwrap();
    assert_eq!(summary.removed, vec!["m2(Ljava/lang/String;)V".to_string()]);
    let mut dropped = summary.dropped_annotations.clone();
    dropped.sort();
    assert_eq!(
        dropped,
        vec![
            "field f1:I".to_string(),
            "method m2(Ljava/lang/String;)V".to_string(),
            "parameters of method m2(Ljava/lang/String;)V".to_string(),
        ]
    );
    let text = annotations_text(&out);
    assert!(
        text.contains("  class: v1 @Lcom/a/Ann;(1) value= \"cls\" ;"),
        "{text}"
    );
    assert!(text.contains("  method Lcom/a/Main;->m1: v1 @Lcom/a/Ann;(1) value= \"hello\" ;"));
    assert!(
        !text.contains("f1") && !text.contains("m2") && !text.contains("params"),
        "{text}"
    );
    // The source's own annotations were all there.
    let before = annotations_text(&src);
    assert!(
        before.contains("field Lcom/a/Main;->f1:I") && before.contains("params Lcom/a/Main;->m2")
    );
}

#[test]
fn new_members_without_annotations() {
    let src = rich();
    let text = smali_of(&src, MAIN).replacen(
        ".method public m1(I)I",
        ".method public m3()V\n    .registers 1\n    return-void\n.end method\n\n.method public m1(I)I",
        1,
    );
    let text = text.replacen(
        ".field public f1:I\n",
        ".field public f1:I\n\n.field public f3:Z\n",
        1,
    );
    let (out, summary) = rebuild_with_class(&src, parse_class(&text, MAIN).unwrap()).unwrap();
    assert_eq!(summary.added, vec!["m3()V".to_string()]);
    let text = annotations_text(&out);
    assert!(!text.contains("m3") && !text.contains("f3"), "{text}");
    assert_eq!(text, annotations_text(&src));
    let ir = read_ir(&out).unwrap();
    let dir = &ir.directories[ir.classes[0].annotations.unwrap() as usize];
    assert_eq!(
        (dir.fields.len(), dir.methods.len(), dir.params.len()),
        (1, 2, 1)
    );
}

#[test]
fn self_check_failure_returns_error_and_no_bytes() {
    let src = rich();
    let class = edited(&src, MAIN, "const/4 v0, 0x1", "const/4 v0, 0x2");
    // Change the rebuilt `m1`'s first instruction (const/4 v0, 2 ->
    // const/4 v0, 3) after the layout.
    let r = rebuild(&src, &class, |out| {
        let at = out
            .windows(6)
            .position(|w| w == [0x12, 0x20, 0xb0, 0x20, 0x0f, 0x00])
            .unwrap();
        out[at + 1] = 0x30;
    });
    assert_eq!(r.unwrap_err(), WriteError::SelfCheck(MAIN.to_string()));
    // A damaged file fails it too.
    let r = rebuild(&src, &class, |out| out.truncate(out.len() - 1));
    assert_eq!(r.unwrap_err(), WriteError::SelfCheck(MAIN.to_string()));
    assert!(
        WriteError::SelfCheck(MAIN.to_string())
            .to_string()
            .contains(MAIN)
    );
}

#[test]
fn output_over_512_mib_refused() {
    assert_eq!(MAX_OUT_DEX, 512 << 20);
    assert_eq!(check_total(MAX_OUT_DEX + 1), Err(WriteError::TooLarge));
    assert_eq!(check_total(u64::MAX), Err(WriteError::TooLarge));
    // Our own model reads no more than `MAX_DEX_BYTES` back.
    assert_eq!(
        check_total(MAX_DEX_BYTES as u64 + 1),
        Err(WriteError::TooLarge)
    );
    assert_eq!(check_total(MAX_DEX_BYTES as u64), Ok(()));
    assert_eq!(check_total(0x70), Ok(()));
}

#[test]
fn input_over_max_dex_bytes_refused() {
    // Not a DEX at all: refused for its size before anything is read.
    let v = vec![0u8; MAX_DEX_BYTES + 1];
    assert_eq!(read_ir(&v).unwrap_err(), WriteError::TooLarge);
    let class = reparsed_class(&rich(), MAIN);
    assert_eq!(
        rebuild_with_class(&v, class).unwrap_err(),
        WriteError::TooLarge
    );
}

#[test]
fn alignment_of_each_section() {
    let src = rich();
    let class = edited(&src, MAIN, "const/4 v0, 0x1", "const/4 v0, 0x2");
    let (out, _) = rebuild_with_class(&src, class).unwrap();
    assert_eq!(out.len() % 4, 0);
    let map_off = u32::from_le_bytes(out[0x34..0x38].try_into().unwrap()) as usize;
    assert_eq!(map_off % 4, 0);
    let n = u32::from_le_bytes(out[map_off..map_off + 4].try_into().unwrap()) as usize;
    let mut prev = 0u32;
    let mut seen = Vec::new();
    for k in 0..n {
        let e = &out[map_off + 4 + 12 * k..map_off + 16 + 12 * k];
        let ty = u16::from_le_bytes([e[0], e[1]]);
        let off = u32::from_le_bytes(e[8..12].try_into().unwrap());
        assert!(off >= prev, "map entries rise");
        prev = off;
        seen.push(ty);
        let four = matches!(
            ty,
            0x0001..=0x0008 | 0x1000 | 0x1001 | 0x1002 | 0x1003 | 0x2001 | 0x2006
        );
        if four {
            assert_eq!(off % 4, 0, "section {ty:#06x} at {off:#x}");
        }
    }
    for ty in [
        0x0000, 0x0001, 0x1000, 0x1001, 0x1002, 0x1003, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
        0x2005, 0x2006,
    ] {
        assert!(seen.contains(&ty), "{ty:#06x}");
    }
    // Every item of a 4-aligned kind.
    let dex = one(&out);
    for d in dex.class_defs() {
        assert_eq!(d.annotations_off % 4, 0);
        for m in d
            .data
            .iter()
            .flat_map(|d| d.direct_methods.iter().chain(&d.virtual_methods))
        {
            assert_eq!(m.code_off % 4, 0);
        }
    }
    for i in 0..dex.proto_count() as u32 {
        assert_eq!(dex.proto(i).unwrap().params_off % 4, 0);
    }
    let ir = read_ir(&out).unwrap();
    assert_eq!(ir.annotation_ref_lists.len(), 1);
}

#[test]
fn static_values_and_flags_carried() {
    let src = rich();
    let text = smali_of(&src, MAIN);
    assert!(
        text.contains(".field public static final COUNT:I = 0x7"),
        "{text}"
    );
    // A new value past the old ones: the fields between get their zero.
    let text = text.replacen(
        ".field public static final NAME:Ljava/lang/String; = \"hi\"",
        ".field public static final NAME:Ljava/lang/String; = \"hi\"\n\n.field public static final ZED:J = 0x5L",
        1,
    );
    let (out, _) = rebuild_with_class(&src, parse_class(&text, MAIN).unwrap()).unwrap();
    let printed = smali_of(&out, MAIN);
    assert!(printed.contains("COUNT:I = 0x7"), "{printed}");
    assert!(printed.contains("ZED:J = 0x5L"), "{printed}");
}

#[test]
fn call_sites_and_handles_carried_and_added() {
    let golden = testdex::golden_fixture_dexes();
    let (dex, _) = &golden[3];
    let src = dex.bytes().to_vec();
    let desc = first_class(&src);
    let text = smali_of(&src, &desc);
    assert!(text.contains("invoke-custom"), "{text}");
    let (out, _) = rebuild_with_class(&src, reparsed_class(&src, &desc)).unwrap();
    assert_eq!(model_of(&out), model_of(&src));
    // A second call site with another name is added.
    let line = text.lines().find(|l| l.contains("invoke-custom ")).unwrap();
    let changed = line.replacen("\"apply\"", "\"other\"", 1);
    assert_ne!(line, changed);
    let text = text.replacen(line, &format!("{line}\n{changed}"), 1);
    let (out, _) = rebuild_with_class(&src, parse_class(&text, &desc).unwrap()).unwrap();
    let ir = read_ir(&out).unwrap();
    assert_eq!(ir.call_sites.len(), 2);
    assert!(smali_of(&out, &desc).contains("\"other\""));
}

#[test]
fn not_a_class_of_this_dex() {
    let src = rich();
    let mut class = reparsed_class(&src, MAIN);
    class.descriptor = "Lno/Such;".to_string();
    assert_eq!(
        rebuild_with_class(&src, class).unwrap_err(),
        WriteError::NoClass
    );
}

#[test]
fn incomplete_parts_refused() {
    // Trailing bytes are a model note.
    let mut v = rich();
    v.extend([0, 0, 0, 0]);
    assert_eq!(read_ir(&v).unwrap_err(), WriteError::Incomplete);
    assert_eq!(read_ir(b"not a dex").unwrap_err(), WriteError::Incomplete);
    let mut v = rich();
    v[4..7].copy_from_slice(b"034");
    assert_eq!(read_ir(&v).unwrap_err(), WriteError::Incomplete);
}

#[test]
fn debug_shows_counts_only() {
    let ir = read_ir(&rich()).unwrap();
    let s = format!("{ir:?}");
    assert!(!s.contains("hello") && !s.contains("Main"), "{s}");
    let summary = ReplaceSummary {
        changed: vec!["secretMethod()V".to_string()],
        ..ReplaceSummary::default()
    };
    assert!(!format!("{summary:?}").contains("secret"));
    assert_eq!(format!("{:?}", Val::String(3)), "String");
}

fn mutate(rng: &mut Rng, v: &mut [u8]) {
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(v.len());
        v[at] = match rng.below(4) {
            0 => rng.next() as u8,
            1 => v[at].wrapping_add(1),
            2 => 0xff,
            _ => 0,
        };
    }
}

/// Read, write back and rebuild; any result but a panic is fine.
fn exercise(bytes: &[u8], class: &ClassAst) {
    if let Ok(ir) = read_ir(bytes) {
        let _ = write_ir(&ir);
    }
    let _ = rebuild_with_class(bytes, class.clone());
}

#[test]
fn random_and_truncated_dex_never_panics() {
    for src in corpus() {
        let class = reparsed_class(&src, &first_class(&src));
        let step = (src.len() / 97).max(1);
        for len in (0..src.len()).step_by(step) {
            exercise(&src[..len], &class);
        }
        let mut rng = Rng(0x7E57_0034 ^ src.len() as u64);
        for _ in 0..150 {
            let mut v = src.clone();
            mutate(&mut rng, &mut v);
            exercise(&v, &class);
        }
    }
    // Random bytes behind a valid magic.
    let mut rng = Rng(0x0BAD_5EED);
    for _ in 0..300 {
        let mut v = b"dex\n035\0".to_vec();
        for _ in 0..rng.below(400) {
            v.push(rng.next() as u8);
        }
        assert!(read_ir(&v).is_err());
    }
}

#[test]
fn read_ir_mutations_never_panic() {
    // Mutations in the parts only this reader reads: annotations, debug
    // info and encoded values (after the id tables).
    let src = rich();
    let data_off = u32::from_le_bytes(src[0x6C..0x70].try_into().unwrap()) as usize;
    let mut rng = Rng(0xA770_0034);
    let mut read = 0;
    for _ in 0..600 {
        let mut v = src.clone();
        for _ in 0..1 + rng.below(3) {
            let at = data_off + rng.below(src.len() - data_off);
            v[at] = rng.next() as u8;
        }
        if let Ok(ir) = read_ir(&v) {
            read += 1;
            let _ = write_ir(&ir);
        }
    }
    assert!(read > 0);
}

#[test]
fn lone_surrogate_kept_as_written() {
    // A string with a lone surrogate (as MUTF-8 may hold) round-trips its
    // units exactly, and the model reads it as U+FFFD both times.
    let mut ir = rich_ir();
    ir.strings.push(vec![0x61, 0xD800, 0x62]);
    let out = write_ir(&ir).unwrap();
    let back = read_ir(&out).unwrap();
    assert!(back.strings.contains(&vec![0x61, 0xD800, 0x62]));
    let dex = one(&out);
    let found =
        (0..dex.string_count() as u32).any(|i| dex.string(i).as_deref() == Some("a\u{FFFD}b"));
    assert!(found);
}

#[test]
fn shared_string_and_code_bytes_are_charged() {
    // 20,000 string ids at one offset: each would be decoded on its own,
    // so their units are charged against the file's size and refused.
    let mut spec = DexSpec::default();
    spec.strings.push("x".repeat(60_000));
    let mut v = spec.write();
    let at = u32::from_le_bytes(v[0x3C..0x40].try_into().unwrap()) as usize;
    let off = u32::from_le_bytes(v[at..at + 4].try_into().unwrap());
    assert!(read_ir(&v).is_ok());
    // Grow the string id table in place: the file is rebuilt with 20,000
    // ids, all naming the first string's data.
    let n = 20_000u32;
    let mut ids = Vec::new();
    for _ in 0..n {
        ids.extend(off.to_le_bytes());
    }
    let tail = v.split_off(at + 4);
    let grow = ids.len() - 4;
    v.truncate(at);
    v.extend(&ids);
    v.extend(tail);
    // Every offset past the table moves by `grow`.
    let moved = off + grow as u32;
    for k in 0..n as usize {
        v[at + 4 * k..at + 4 * k + 4].copy_from_slice(&moved.to_le_bytes());
    }
    v[0x38..0x3C].copy_from_slice(&n.to_le_bytes());
    let size = v.len() as u32;
    v[0x20..0x24].copy_from_slice(&size.to_le_bytes());
    let data = u32::from_le_bytes(v[0x6C..0x70].try_into().unwrap()) + grow as u32;
    v[0x6C..0x70].copy_from_slice(&data.to_le_bytes());
    v[0x68..0x6C].copy_from_slice(&(size - data).to_le_bytes());
    // The model reads it whole (it decodes one offset once); this reader
    // refuses it rather than decode 1.2 billion units.
    assert!(one(&v).complete());
    assert_eq!(read_ir(&v).unwrap_err(), WriteError::TooLarge);
}

// ---- Fix round 1: work bounds on crafted input, and the self-check ----

/// A DEX whose `ids` call site ids all point at one array of `len` NULLs.
fn aliased_sites(ids: usize, len: u32) -> Vec<u8> {
    let mut b = Names::default();
    b.t(OBJECT);
    let mut item = uleb(len);
    item.extend(std::iter::repeat_n(0x1e, len as usize));
    b.spec.version = 38;
    b.spec.call_sites = vec![item];
    b.spec.call_site_ids = vec![0; ids];
    b.spec.write()
}

#[test]
fn call_sites_over_65536_refused_before_reading_them() {
    let src = aliased_sites(1 << 20, 65_536);
    work::start(1 << 22);
    assert_eq!(read_ir(&src).unwrap_err(), WriteError::Full);
    assert!(work::steps() < 70_000, "{}", work::steps());
}

#[test]
fn method_handles_over_65535_refused() {
    let mut b = Names::default();
    let f = b.f(MAIN, "x", "I") as u16;
    b.spec.version = 38;
    b.spec.method_handles = vec![(0, f); 65_536];
    let src = b.spec.write();
    work::start(1 << 22);
    assert_eq!(read_ir(&src).unwrap_err(), WriteError::Full);
    assert!(work::steps() < 1_000, "{}", work::steps());
}

#[test]
fn aliased_call_site_arrays_charged_for_each_id() {
    // 65 536 ids on one array of 300 values: about 19.7 M values to write.
    let src = aliased_sites(65_536, 300);
    work::start(1 << 26);
    assert_eq!(read_ir(&src).unwrap_err(), WriteError::TooLarge);
    assert!(work::steps() <= MAX_IR_ITEMS as u64 + 70_000);
}

#[test]
fn shared_call_site_array_hashed_once() {
    let src = aliased_sites(2_000, 2_000);
    let mut ir = read_ir(&src).unwrap();
    let needs = intern::Needs::default();
    let ids = intern::intern(&mut ir, &needs).unwrap();
    work::start(1 << 26);
    encode::link_handles_and_sites(&mut ir, &needs, &ids).unwrap();
    assert!(work::steps() <= 2 * 2_000 + 2_000, "{}", work::steps());
}

#[test]
fn layout_count_stops_at_the_output_cap() {
    let src = aliased_sites(1, 1);
    let mut ir = read_ir(&src).unwrap();
    let ids = intern::intern(&mut ir, &intern::Needs::default()).unwrap();
    let overflow = encode::remap(&mut ir, &ids).unwrap();
    // One array of 2^20 longs (9 bytes each) behind 65 536 call sites:
    // about 600 GB to count without a stop.
    let mut big = vec![Val::Array(1 << 20)];
    big.extend(std::iter::repeat_n(Val::Long(i64::MIN), 1 << 20));
    let a = ir.call_sites[0];
    ir.arrays[a as usize] = big;
    ir.call_sites = vec![a; 65_536];
    work::start(1 << 26);
    assert_eq!(
        layout::write_dex(&ir, &overflow).unwrap_err(),
        WriteError::TooLarge
    );
    assert!(work::steps() < 20 << 20, "{}", work::steps());
}

#[test]
fn shared_debug_info_lines_read_once() {
    let src = rich();
    let mut text = smali_of(&src, MAIN);
    for k in 0..2_000 {
        text.push_str(&format!(
            "\n.method public static z{k}()V\n    .registers 0\n\n    return-void\n.end method\n"
        ));
    }
    let class = parse_class(&text, MAIN).unwrap();
    let (out, _) = rebuild_with_class(&src, class.clone()).unwrap();
    // Every code item without inputs then shares one debug info of
    // 100 000 lines.
    let mut ir = read_ir(&out).unwrap();
    let shared = ir.debug_infos.len() as u32;
    ir.debug_infos.push(DebugInfoIr {
        line_start: 1,
        params: Vec::new(),
        ops: vec![DebugOp::Special(0x0f); 100_000],
    });
    let mut sharing = 0;
    for c in &mut ir.codes {
        if c.code.ins == 0 {
            c.debug = Some(shared);
            sharing += 1;
        }
    }
    assert!(sharing >= 2_000);
    let crafted = write_ir(&ir).unwrap();
    work::start(20 << 20);
    let (_, summary) = rebuild_with_class(&crafted, class).unwrap();
    assert!(work::steps() < 3_000_000, "{}", work::steps());
    assert!(!summary.changed.is_empty());
}

#[test]
fn proto_over_255_parameters_refused() {
    let mut b = Names::default();
    b.proto("V", &["I"; 255]);
    assert!(read_ir(&b.spec.write()).is_ok());
    let mut b = Names::default();
    b.proto("V", &["I"; 256]);
    work::start(1 << 20);
    assert_eq!(read_ir(&b.spec.write()).unwrap_err(), WriteError::TooLarge);
    assert!(work::steps() < 1_000, "{}", work::steps());
    // A new one never comes from the class text: the assembler refuses it
    // first (`intern` refuses it again as `TooLarge`).
    let src = rich();
    let params = "I".repeat(256);
    let text = smali_of(&src, MAIN).replacen(
        "const/4 v0, 0x1",
        &format!("invoke-static {{}}, Lcom/a/Main;->w({params})V\n    const/4 v0, 0x1"),
        1,
    );
    assert!(parse_class(&text, MAIN).is_err());
}

#[test]
fn protos_sharing_a_parameter_list_compare_by_rank() {
    let mut b = Names::default();
    b.proto("V", &["I"; 255]);
    let mut ir = read_ir(&b.spec.write()).unwrap();
    let p = ir.protos[0];
    ir.protos.extend(std::iter::repeat_n(p, 20_000));
    work::start(1 << 26);
    intern::intern(&mut ir, &intern::Needs::default()).unwrap();
    assert_eq!(ir.protos.len(), 1);
    assert!(work::steps() < 100_000, "{}", work::steps());
}

fn u32_at(v: &[u8], at: usize) -> usize {
    u32::from_le_bytes(v[at..at + 4].try_into().unwrap()) as usize
}

#[test]
fn self_check_refuses_unsorted_ids_wrong_shorty_and_map_order() {
    let src = rich();
    let class = edited(&src, MAIN, "const/4 v0, 0x1", "const/4 v0, 0x2");
    assert!(rebuild(&src, &class, |_| {}).is_ok());
    let err = WriteError::SelfCheck(MAIN.to_string());
    // The first two type ids swapped (primitive types Main's code doesn't
    // name).
    let r = rebuild(&src, &class, |out| {
        let at = u32_at(out, 0x44);
        for k in 0..4 {
            out.swap(at + k, at + 4 + k);
        }
    });
    assert_eq!(r.unwrap_err(), err);
    // The last string id repeating the one before it.
    let r = rebuild(&src, &class, |out| {
        let at = u32_at(out, 0x3C);
        let last = (u32_at(out, 0x38) - 1) * 4;
        let before: Vec<u8> = out[at + last - 4..at + last].to_vec();
        out[at + last..at + last + 4].copy_from_slice(&before);
    });
    assert_eq!(r.unwrap_err(), err);
    // A proto's shorty swapped for another proto's.
    let r = rebuild(&src, &class, |out| {
        let (n, at) = (u32_at(out, 0x48), u32_at(out, 0x4C));
        let first = u32_at(out, at);
        let other = (1..n)
            .map(|k| u32_at(out, at + 12 * k))
            .find(|&s| s != first)
            .unwrap();
        out[at..at + 4].copy_from_slice(&(other as u32).to_le_bytes());
    });
    assert_eq!(r.unwrap_err(), err);
    // The last two map entries swapped.
    let r = rebuild(&src, &class, |out| {
        let map = u32_at(out, 0x34);
        let n = u32_at(out, map);
        let (a, b) = (map + 4 + 12 * (n - 2), map + 4 + 12 * (n - 1));
        for k in 0..12 {
            out.swap(a + k, b + k);
        }
    });
    assert_eq!(r.unwrap_err(), err);
}

// ---- Fix round 2: the self-check's work on shared parts ----

#[test]
fn self_check_reads_a_shared_interface_list_once() {
    let src = rich();
    let mut ir = read_ir(&src).unwrap();
    let map = ir::read_map(&src).unwrap();
    // 2 000 classes share one list of 60 000 distinct entries.
    let list = u32::try_from(ir.type_lists.len()).unwrap();
    ir.type_lists.push((0..60_000).collect());
    let mut class = ir.classes[0];
    class.interfaces = Some(list);
    ir.classes.extend(std::iter::repeat_n(class, 2_000));
    work::start(10 << 20);
    assert!(tables_in_order(&ir, &map));
    assert!(work::steps() < 200_000, "{}", work::steps());
    // A repeat in the shared list is still found.
    ir.type_lists[list as usize][59_999] = 0;
    assert!(!tables_in_order(&ir, &map));
}
