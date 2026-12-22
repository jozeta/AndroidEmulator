//! Workbench code, strings, xrefs and native requests (M6 T11).
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::*;
use crate::Event;
use crate::state::SharedCore;
use aemu_apk::testdex::{ClassSpec, CodeSpec, DexSpec, MethodSpec, ProtoSpec};
use aemu_apk::testelf;
use aemu_platform::AppPaths;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

/// A fake AWS key id (the AWS docs' example form). secret-scan:allow
const FAKE_KEY: &str = "AKIAIOSFODNN7EXAMPLE"; // secret-scan:allow

struct Env {
    dir: tempfile::TempDir,
    core: SharedCore,
    rx: Receiver<Event>,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    paths.ensure_dirs().unwrap();
    let (core, rx) = crate::test_core(paths);
    Env { dir, core, rx }
}

// ---- a DEX built by name (as the xref tests build theirs) ----

#[derive(Default)]
struct B {
    spec: DexSpec,
}

fn shorty_char(desc: &str) -> char {
    match desc.chars().next().unwrap() {
        '[' => 'L',
        c => c,
    }
}

impl B {
    fn s(&mut self, text: &str) -> u32 {
        if let Some(i) = self.spec.strings.iter().position(|x| x == text) {
            return i as u32;
        }
        self.spec.strings.push(text.to_string());
        (self.spec.strings.len() - 1) as u32
    }

    fn t(&mut self, desc: &str) -> u32 {
        let s = self.s(desc);
        if let Some(i) = self.spec.types.iter().position(|x| *x == s) {
            return i as u32;
        }
        self.spec.types.push(s);
        (self.spec.types.len() - 1) as u32
    }

    fn proto(&mut self, ret: &str, params: &[&str]) -> u16 {
        let mut shorty = String::new();
        shorty.push(shorty_char(ret));
        for p in params {
            shorty.push(shorty_char(p));
        }
        let spec = ProtoSpec {
            shorty: self.s(&shorty),
            ret: self.t(ret),
            params: params.iter().map(|p| self.t(p) as u16).collect(),
        };
        self.spec.protos.push(spec);
        (self.spec.protos.len() - 1) as u16
    }

    fn m(&mut self, class: &str, name: &str, ret: &str, params: &[&str]) -> u16 {
        let c = self.t(class) as u16;
        let p = self.proto(ret, params);
        let n = self.s(name);
        self.spec.methods.push((c, p, n));
        (self.spec.methods.len() - 1) as u16
    }

    fn f(&mut self, class: &str, name: &str, ty: &str) -> u16 {
        let c = self.t(class) as u16;
        let t = self.t(ty) as u16;
        let n = self.s(name);
        self.spec.fields.push((c, t, n));
        (self.spec.fields.len() - 1) as u16
    }

    /// A class defining `methods` (method id, instructions), each ending
    /// in `return-void`.
    fn class(&mut self, desc: &str, methods: Vec<(u16, Vec<u16>)>) -> usize {
        let class = self.t(desc);
        let mut direct: Vec<MethodSpec> = methods
            .into_iter()
            .map(|(m, mut insns)| {
                insns.push(0x000e);
                MethodSpec {
                    method: u32::from(m),
                    access: 1,
                    code: Some(CodeSpec {
                        registers: 4,
                        ins: 0,
                        outs: 4,
                        insns,
                        ..CodeSpec::default()
                    }),
                }
            })
            .collect();
        direct.sort_by_key(|m| m.method);
        self.spec.classes.push(ClassSpec {
            class,
            direct_methods: direct,
            ..ClassSpec::default()
        });
        self.spec.classes.len() - 1
    }

    fn bytes(&self) -> Vec<u8> {
        self.spec.write()
    }
}

fn invoke_static(m: u16) -> Vec<u16> {
    vec![0x0071, m, 0x0000]
}

fn const_string(s: u32) -> Vec<u16> {
    vec![0x001a, s as u16]
}

const VERIFY: &str = "Lcom/example/app/Util;->verify(Ljava/lang/String;)Z";

/// `classes.dex`: `com.example.app.Main` (run, check, third), `Util`
/// (verify) and `com.example.net.Client` (send, plus a static field set to
/// a string), and many strings.
fn main_dex(extra: &[String]) -> Vec<u8> {
    let mut b = B::default();
    let hello = b.s("hello world");
    let key = b.s(&format!("aws {FAKE_KEY}"));
    let verify = b.m(
        "Lcom/example/app/Util;",
        "verify",
        "Z",
        &["Ljava/lang/String;"],
    );
    let run = b.m("Lcom/example/app/Main;", "run", "V", &[]);
    let check = b.m("Lcom/example/app/Main;", "check", "Z", &[]);
    let third = b.m("Lcom/example/app/Main;", "third", "V", &[]);
    let send = b.m("Lcom/example/net/Client;", "send", "V", &[]);
    let mut run_code = vec![0x0000];
    run_code.extend(const_string(hello));
    run_code.extend(const_string(key));
    b.class(
        "Lcom/example/app/Main;",
        vec![
            (run, run_code),
            (check, invoke_static(verify)),
            (third, vec![]),
        ],
    );
    b.class("Lcom/example/app/Util;", vec![(verify, vec![])]);
    let field = b.f("Lcom/example/net/Client;", "URL", "Ljava/lang/String;");
    let url = b.s("https://static.example");
    let c = b.class("Lcom/example/net/Client;", vec![(send, vec![])]);
    b.spec.classes[c].static_fields = vec![(u32::from(field), 0x19)];
    b.spec.classes[c].static_values = Some(vec![0x01, 0x17, url as u8]);
    for s in extra {
        b.s(s);
    }
    b.bytes()
}

/// `classes2.dex`: `com.other.Two` with `go`.
fn second_dex() -> Vec<u8> {
    let mut b = B::default();
    let from = b.s("from two");
    let go = b.m("Lcom/other/Two;", "go", "V", &[]);
    b.class("Lcom/other/Two;", vec![(go, const_string(from))]);
    b.bytes()
}

const LIB_BASE: u64 = testelf::BASE;

/// An AArch64 library with three exports (one a JNI method) and strings.
fn lib_so() -> Vec<u8> {
    let spec = testelf::Spec {
        dynsyms: vec![
            testelf::TSym::func("fn_a", LIB_BASE + 0x100, 16),
            testelf::TSym::func("Java_com_example_app_Main_nativeCall", LIB_BASE + 0x110, 8),
            testelf::TSym::object("table", LIB_BASE + 0x118, 8),
            testelf::TSym::import("strlen"),
        ],
        rodata: b"zzz native text\0second native\0".to_vec(),
        ..testelf::Spec::default()
    };
    testelf::build(&spec).bytes
}

fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in files {
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .large_file(false);
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn app_apk(extra: &[String]) -> Vec<u8> {
    zip_bytes(&[
        ("classes.dex", &main_dex(extra)),
        ("classes2.dex", &second_dex()),
        ("lib/arm64-v8a/libfoo.so", &lib_so()),
    ])
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

/// The next workbench update for `request`, within 30 s.
fn next_for(rx: &Receiver<Event>, request: u64) -> WorkbenchUpdate {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Workbench {
                request: r, update, ..
            }) if r == request => return update,
            Ok(_) => {}
            Err(e) => panic!("no workbench update for request {request}: {e}"),
        }
    }
}

/// The answer to `request` and how many `Progress` notes came first.
fn answer_counting(rx: &Receiver<Event>, request: u64) -> (WorkbenchUpdate, usize) {
    let mut progress = 0;
    loop {
        match next_for(rx, request) {
            WorkbenchUpdate::Progress(_) => progress += 1,
            other => return (other, progress),
        }
    }
}

fn answer(rx: &Receiver<Event>, request: u64) -> WorkbenchUpdate {
    answer_counting(rx, request).0
}

/// Opens `bytes` as a local APK: the session and its APK label.
async fn open(env: &Env, bytes: &[u8], request: u64) -> (WorkbenchId, String) {
    let path = write_file(env.dir.path(), &format!("in-{request}.apk"), bytes);
    run(
        &env.core,
        WorkbenchCommand::Open {
            source: WorkbenchSource::File(path),
            request,
        },
    )
    .await;
    loop {
        let (id, update) = match env.rx.recv_timeout(Duration::from_secs(30)).unwrap() {
            Event::Workbench {
                id,
                request: r,
                update,
            } if r == request => (id, update),
            _ => continue,
        };
        match update {
            WorkbenchUpdate::Progress(_) => {}
            WorkbenchUpdate::Opened { apks, .. } => return (id, apks[0].clone()),
            other => panic!("not opened: {other:?}"),
        }
    }
}

async fn ask(env: &Env, cmd: WorkbenchCommand, request: u64) -> WorkbenchUpdate {
    run(&env.core, cmd).await;
    answer(&env.rx, request)
}

fn failed_title(u: &WorkbenchUpdate) -> String {
    match u {
        WorkbenchUpdate::Failed(e) => e.title.clone(),
        other => panic!("not failed: {other:?}"),
    }
}

fn text_search(text: &str, case_sensitive: bool) -> CodeSearch {
    CodeSearch {
        query: CodeQuery::Text {
            text: text.into(),
            case_sensitive,
        },
        kinds: SearchKinds::ALL,
    }
}

async fn search(env: &Env, id: WorkbenchId, search: CodeSearch, request: u64) -> WorkbenchUpdate {
    ask(
        env,
        WorkbenchCommand::Search {
            id,
            search,
            request,
        },
        request,
    )
    .await
}

fn results(u: WorkbenchUpdate) -> CodeResults {
    match u {
        WorkbenchUpdate::SearchResults(r) => r,
        other => panic!("not results: {other:?}"),
    }
}

async fn code(env: &Env, cmd: WorkbenchCommand, request: u64) -> SmaliText {
    match ask(env, cmd, request).await {
        WorkbenchUpdate::Code(t) => t,
        other => panic!("not code: {other:?}"),
    }
}

fn class_view(id: WorkbenchId, class: &str, view: CodeView, request: u64) -> WorkbenchCommand {
    WorkbenchCommand::ClassView {
        id,
        class: class.into(),
        view,
        methods: 0..64,
        notes: false,
        request,
    }
}

// ---- code views ----

#[tokio::test]
async fn packages_and_classes_paged() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let packages = match ask(&env, WorkbenchCommand::Packages { id, request: 2 }, 2).await {
        WorkbenchUpdate::Packages { packages, notes } => {
            assert!(notes.is_empty(), "{notes:?}");
            packages
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        packages,
        vec![
            ("com.example.app".to_string(), 2),
            ("com.example.net".to_string(), 1),
            ("com.other".to_string(), 1),
        ]
    );
    let page = |from, n, request| WorkbenchCommand::Classes {
        id,
        package: "com.example.app".into(),
        from,
        n,
        request,
    };
    let rows = match ask(&env, page(0, 1, 3), 3).await {
        WorkbenchUpdate::Classes(rows) => rows,
        other => panic!("{other:?}"),
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "com.example.app.Main");
    assert_eq!(rows[0].key, "Lcom/example/app/Main;");
    assert_eq!(rows[0].methods, 3);
    assert!(rows[0].dex.ends_with("classes.dex"), "{}", rows[0].dex);
    let rows = match ask(&env, page(1, 10, 4), 4).await {
        WorkbenchUpdate::Classes(rows) => rows,
        other => panic!("{other:?}"),
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "com.example.app.Util");
    let rows = match ask(&env, page(2, 10, 5), 5).await {
        WorkbenchUpdate::Classes(rows) => rows,
        other => panic!("{other:?}"),
    };
    assert!(rows.is_empty());
}

#[tokio::test]
async fn class_smali_pages_methods() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let cmd = WorkbenchCommand::ClassView {
        id,
        class: "Lcom/example/app/Main;".into(),
        view: CodeView::Smali,
        methods: 0..1,
        notes: false,
        request: 2,
    };
    let t = code(&env, cmd, 2).await;
    assert!(t.text.starts_with(".class"), "{}", t.text);
    assert_eq!(t.text.matches(".method").count(), 1);
    assert!(t.more_methods);
    assert_eq!(t.lines.len(), t.text.lines().count());
    let cmd = WorkbenchCommand::ClassView {
        id,
        class: "Lcom/example/app/Main;".into(),
        view: CodeView::Smali,
        methods: 1..3,
        notes: false,
        request: 3,
    };
    let t = code(&env, cmd, 3).await;
    assert_eq!(t.text.matches(".method").count(), 2);
    assert!(!t.more_methods);
    let missing = ask(&env, class_view(id, "Lnope;", CodeView::Smali, 4), 4).await;
    assert_eq!(failed_title(&missing), "That class isn't in this app");
}

#[tokio::test]
async fn method_javalike_has_header() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let cmd = |view, request| WorkbenchCommand::MethodView {
        id,
        method: "Lcom/example/app/Main;->check()Z".into(),
        view,
        notes: false,
        request,
    };
    let t = code(&env, cmd(CodeView::JavaLike, 2), 2).await;
    assert!(t.text.starts_with(aemu_apk::JAVALIKE_HEADER), "{}", t.text);
    assert!(t.text.contains("check"), "{}", t.text);
    let t = code(&env, cmd(CodeView::Smali, 3), 3).await;
    assert!(t.text.contains(".method public check()Z"), "{}", t.text);
    assert!(t.text.contains("invoke-static"), "{}", t.text);
    let bad = WorkbenchCommand::MethodView {
        id,
        method: "Lcom/example/app/Main;->nope()V".into(),
        view: CodeView::Smali,
        notes: false,
        request: 4,
    };
    assert_eq!(
        failed_title(&ask(&env, bad, 4).await),
        "That method isn't in this app"
    );
}

#[tokio::test]
async fn code_hex_view_points_at_code_item() {
    let env = env();
    let dex = main_dex(&[]);
    let apk = zip_bytes(&[("classes.dex", &dex)]);
    let (id, label) = open(&env, &apk, 1).await;
    let cmd = WorkbenchCommand::MethodView {
        id,
        method: "Lcom/example/app/Main;->check()Z".into(),
        view: CodeView::Hex,
        notes: false,
        request: 2,
    };
    let (file, offset, len) = match ask(&env, cmd, 2).await {
        WorkbenchUpdate::CodeAt { file, offset, len } => (file, offset, len),
        other => panic!("{other:?}"),
    };
    assert_eq!(file, HexFile::Entry(entry_key(&label, "classes.dex")));
    let at = offset as usize;
    // registers 4, ins 0, outs 4, no tries; insns_size 4 (invoke + return).
    assert_eq!(&dex[at..at + 2], &4u16.to_le_bytes());
    let insns = u32::from_le_bytes(dex[at + 12..at + 16].try_into().unwrap());
    assert_eq!(insns, 4);
    assert_eq!(len, 16 + 2 * u64::from(insns));
    assert_eq!(dex[at + 16], 0x71, "invoke-static starts the code");
}

// ---- search ----

#[tokio::test]
async fn search_kinds_and_modes() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let r = results(search(&env, id, text_search("HELLO", false), 2).await);
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].kind, CodeKind::String);
    assert_eq!(r.hits[0].snippet, "hello world");
    assert_eq!(r.hits[0].matches, vec![0..5]);
    assert!(matches!(&r.hits[0].key, Some(aemu_apk::XrefTarget::Str(s)) if s == "hello world"));
    let r = results(search(&env, id, text_search("HELLO", true), 3).await);
    assert!(r.hits.is_empty());
    let r = results(search(&env, id, text_search("Util", false), 4).await);
    let kinds: Vec<CodeKind> = r.hits.iter().map(|h| h.kind).collect();
    assert!(kinds.contains(&CodeKind::Class), "{kinds:?}");
    assert!(kinds.contains(&CodeKind::Method), "{kinds:?}");
    let only_classes = CodeSearch {
        query: CodeQuery::Text {
            text: "Util".into(),
            case_sensitive: false,
        },
        kinds: SearchKinds {
            strings: false,
            classes: true,
            methods: false,
            resources: false,
            native: false,
        },
    };
    let r = results(search(&env, id, only_classes, 5).await);
    assert!(r.hits.iter().all(|h| h.kind == CodeKind::Class));
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].snippet, "com.example.app.Util");
    let regex = CodeSearch {
        query: CodeQuery::Regex("fro[m] t.o".into()),
        kinds: SearchKinds::ALL,
    };
    let r = results(search(&env, id, regex, 6).await);
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].snippet, "from two");
    let native = CodeSearch {
        query: CodeQuery::Text {
            text: "second native".into(),
            case_sensitive: true,
        },
        kinds: SearchKinds::ALL,
    };
    let r = results(search(&env, id, native, 7).await);
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].kind, CodeKind::NativeString);
    assert!(r.hits[0].place.contains("libfoo.so"), "{}", r.hits[0].place);
}

#[tokio::test]
async fn bad_regex_message() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let bad = CodeSearch {
        query: CodeQuery::Regex("(unclosed".into()),
        kinds: SearchKinds::ALL,
    };
    let u = search(&env, id, bad, 2).await;
    assert_eq!(failed_title(&u), "That regular expression isn't valid");
    let empty = search(&env, id, text_search("", false), 3).await;
    assert_eq!(failed_title(&empty), "Type something to search for");
}

#[tokio::test]
async fn pattern_over_1_kib_refused() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let long = "a".repeat(MAX_PATTERN_BYTES + 1);
    let u = search(&env, id, text_search(&long, false), 2).await;
    assert_eq!(failed_title(&u), "The search text is longer than 1 KiB");
    let u = search(
        &env,
        id,
        CodeSearch {
            query: CodeQuery::Regex(long),
            kinds: SearchKinds::ALL,
        },
        3,
    )
    .await;
    assert_eq!(failed_title(&u), "The search text is longer than 1 KiB");
    let ok = "a".repeat(MAX_PATTERN_BYTES);
    results(search(&env, id, text_search(&ok, false), 4).await);
}

#[tokio::test]
async fn secrets_query_keeps_only_matches() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let q = CodeSearch {
        query: CodeQuery::Secrets,
        kinds: SearchKinds::ALL,
    };
    let r = results(search(&env, id, q, 2).await);
    assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
    let hit = &r.hits[0];
    assert_eq!(hit.kind, CodeKind::String);
    let key_at = hit.snippet.find(FAKE_KEY).unwrap();
    assert_eq!(hit.secrets, vec![key_at..key_at + FAKE_KEY.len()]);
    assert_eq!(hit.matches, hit.secrets);
}

#[tokio::test]
async fn hits_cap_with_more() {
    let env = env();
    let extra: Vec<String> = (0..MAX_CODE_HITS + 50)
        .map(|i| format!("item-{i:05}"))
        .collect();
    let (id, _) = open(&env, &app_apk(&extra), 1).await;
    let r = results(search(&env, id, text_search("item-", false), 2).await);
    assert_eq!(r.hits.len(), MAX_CODE_HITS);
    assert!(r.more);
    let r = results(search(&env, id, text_search("item-0000", false), 3).await);
    assert_eq!(r.hits.len(), 10);
    assert!(!r.more);
}

#[tokio::test]
async fn snippet_and_secret_ranges() {
    let env = env();
    let long = format!("{}{FAKE_KEY} \u{1b}[0m{}", "x".repeat(600), "y".repeat(600));
    let control = "a\u{202e}b\tneedle".to_string();
    let (id, _) = open(&env, &app_apk(&[long, control]), 1).await;
    let r = results(search(&env, id, text_search("akia", false), 2).await);
    let hit = r
        .hits
        .iter()
        .find(|h| h.snippet.contains("xxx"))
        .expect("the long string");
    assert!(hit.snippet.chars().count() <= MAX_SNIPPET_CHARS);
    assert!(hit.start_cut);
    assert!(hit.end_cut);
    let at = hit.snippet.find(FAKE_KEY).unwrap();
    assert_eq!(hit.matches, vec![at..at + 4]);
    assert_eq!(hit.secrets, vec![at..at + FAKE_KEY.len()]);
    // The escape after the key shows as its picture, never raw.
    assert!(!hit.snippet.contains('\u{1b}'));
    assert!(hit.snippet.contains('\u{241b}'));

    let r = results(search(&env, id, text_search("needle", false), 3).await);
    assert_eq!(r.hits.len(), 1);
    let hit = &r.hits[0];
    // The override is dropped and the tab shown as its picture; the range
    // still covers the word in the cleaned text.
    assert_eq!(hit.snippet, "ab\u{2409}needle");
    let m = hit.matches[0].clone();
    assert_eq!(&hit.snippet[m], "needle");
}

// ---- xrefs ----

#[tokio::test]
async fn xrefs_built_once_with_progress() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let ask_xrefs = |request| WorkbenchCommand::Xrefs {
        id,
        target: aemu_apk::XrefTarget::Method(VERIFY.into()),
        request,
    };
    run(&env.core, ask_xrefs(2)).await;
    let (u, progress) = answer_counting(&env.rx, 2);
    assert!(progress >= 1);
    let WorkbenchUpdate::Xrefs {
        sites,
        more,
        partial,
    } = u
    else {
        panic!("{u:?}")
    };
    assert!(!more);
    assert!(partial.is_empty(), "{partial:?}");
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].site, "Lcom/example/app/Main;->check()Z");
    assert!(!sites[0].on_field);
    assert_eq!(sites[0].offset, 0);
    assert_eq!(sites[0].kind, aemu_apk::XrefUse::Call);
    run(&env.core, ask_xrefs(3)).await;
    let (u, progress) = answer_counting(&env.rx, 3);
    assert_eq!(progress, 0);
    assert!(matches!(u, WorkbenchUpdate::Xrefs { .. }));
    let s = session(&env.core, id).unwrap();
    assert_eq!(code::xref_builds(&s), 1);
}

#[tokio::test]
async fn smali_link_query_round_trip_and_field_sites() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let t = code(
        &env,
        class_view(id, "Lcom/example/app/Main;", CodeView::Smali, 2),
        2,
    )
    .await;
    let (line, target) = t
        .lines
        .iter()
        .enumerate()
        .find_map(|(i, l)| match &l.link {
            Some(link @ aemu_apk::LinkTarget::Str(s)) if s == "hello world" => {
                Some((i, xref_target(link).unwrap()))
            }
            _ => None,
        })
        .expect("a string link");
    let u = ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target,
            request: 3,
        },
        3,
    )
    .await;
    let WorkbenchUpdate::Xrefs { sites, .. } = u else {
        panic!("{u:?}")
    };
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].site, "Lcom/example/app/Main;->run()V");
    assert_eq!(Some(sites[0].offset), t.lines[line].offset);

    // A static initial value's site is its field, and says so.
    let u = ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target: aemu_apk::XrefTarget::Str("https://static.example".into()),
            request: 4,
        },
        4,
    )
    .await;
    let WorkbenchUpdate::Xrefs { sites, .. } = u else {
        panic!("{u:?}")
    };
    assert_eq!(sites.len(), 1);
    assert!(sites[0].on_field);
    assert_eq!(
        sites[0].site,
        "Lcom/example/net/Client;->URL:Ljava/lang/String;"
    );
}

#[tokio::test]
async fn xref_partial_notes_forwarded() {
    let env = env();
    let mut b = B::default();
    let m = b.m("Lbad/A;", "go", "V", &[]);
    // A string index far past the table.
    b.class("Lbad/A;", vec![(m, vec![0x001a, 0x7fff])]);
    let apk = zip_bytes(&[("classes.dex", &b.bytes())]);
    let (id, _) = open(&env, &apk, 1).await;
    let u = ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target: aemu_apk::XrefTarget::Class("Lbad/A;".into()),
            request: 2,
        },
        2,
    )
    .await;
    let WorkbenchUpdate::Xrefs { partial, .. } = u else {
        panic!("{u:?}")
    };
    assert!(
        partial.iter().any(|p| p.contains("bad index")),
        "{partial:?}"
    );
}

// ---- native ----

async fn native_rows(
    env: &Env,
    id: WorkbenchId,
    lib: &str,
    view: NativeViewKind,
    from: usize,
    n: usize,
    request: u64,
) -> NativeRows {
    let cmd = WorkbenchCommand::NativeView {
        id,
        lib: lib.into(),
        view,
        from,
        n,
        request,
    };
    match ask(env, cmd, request).await {
        WorkbenchUpdate::NativeRows(rows) => rows,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn native_views_paged() {
    let env = env();
    let (id, label) = open(&env, &app_apk(&[]), 1).await;
    let (libs, notes) = match ask(&env, WorkbenchCommand::NativeLibs { id, request: 2 }, 2).await {
        WorkbenchUpdate::Native { libs, notes } => (libs, notes),
        other => panic!("{other:?}"),
    };
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(libs.len(), 1);
    let lib = &libs[0];
    assert_eq!(lib.key, entry_key(&label, "lib/arm64-v8a/libfoo.so"));
    assert_eq!(lib.abi, "arm64-v8a");
    assert_eq!(lib.exports, 3);
    assert_eq!(lib.jni, 1);
    assert!(lib.error.is_none());

    let rows = native_rows(&env, id, &lib.key, NativeViewKind::Exports, 0, 2, 3).await;
    assert_eq!(rows.total, 3);
    assert_eq!(rows.rows.len(), 2);
    assert!(!rows.unreadable);
    let rest = native_rows(&env, id, &lib.key, NativeViewKind::Exports, 2, 10, 4).await;
    assert_eq!(rest.rows.len(), 1);
    let jni = rows
        .rows
        .iter()
        .chain(rest.rows.iter())
        .find(|r| r.name.starts_with("Java_"))
        .unwrap();
    assert!(
        jni.detail.contains("com.example.app.Main"),
        "{}",
        jni.detail
    );

    let imports = native_rows(&env, id, &lib.key, NativeViewKind::Imports, 0, 10, 5).await;
    assert!(imports.rows.iter().any(|r| r.name == "strlen"));

    let strings = native_rows(&env, id, &lib.key, NativeViewKind::Strings, 0, 100, 6).await;
    let addrs: Vec<u64> = strings.rows.iter().map(|r| r.addr).collect();
    let mut sorted = addrs.clone();
    sorted.sort_unstable();
    assert_eq!(addrs, sorted, "strings in address order");
    assert!(strings.rows.iter().any(|r| r.name == "second native"));

    let sections = native_rows(&env, id, &lib.key, NativeViewKind::Sections, 0, 100, 7).await;
    assert!(sections.rows.iter().any(|r| r.name == ".rodata"));

    let missing = ask(
        &env,
        WorkbenchCommand::NativeView {
            id,
            lib: "nope".into(),
            view: NativeViewKind::Symbols,
            from: 0,
            n: 1,
            request: 8,
        },
        8,
    )
    .await;
    assert_eq!(failed_title(&missing), "That library isn't in this app");
}

#[tokio::test]
async fn disassemble_by_symbol_and_address() {
    let env = env();
    let (id, label) = open(&env, &app_apk(&[]), 1).await;
    let lib = entry_key(&label, "lib/arm64-v8a/libfoo.so");
    let dis = |start, request| WorkbenchCommand::Disassemble {
        id,
        lib: lib.clone(),
        start,
        request,
    };
    let by_symbol = match ask(&env, dis(DisasmStart::Symbol("fn_a".into()), 2), 2).await {
        WorkbenchUpdate::Disasm(d) => d,
        other => panic!("{other:?}"),
    };
    assert_eq!(by_symbol.start, LIB_BASE + 0x100);
    assert_eq!(by_symbol.lines.len(), 4);
    let by_address = match ask(&env, dis(DisasmStart::Address(LIB_BASE + 0x100), 3), 3).await {
        WorkbenchUpdate::Disasm(d) => d,
        other => panic!("{other:?}"),
    };
    assert_eq!(by_address.start, by_symbol.start);
    assert_eq!(by_address.lines, by_symbol.lines);
    let bad = ask(&env, dis(DisasmStart::Symbol("nope".into()), 4), 4).await;
    assert!(matches!(bad, WorkbenchUpdate::Failed(_)), "{bad:?}");
}

/// M7 T9: "Hook this" by address answers the offset template from the
/// session's own copy of the library, or the refusal.
#[tokio::test]
async fn native_hook_answers_offset_template_from_the_session() {
    let env = env();
    let (id, label) = open(&env, &app_apk(&[]), 1).await;
    let lib = entry_key(&label, "lib/arm64-v8a/libfoo.so");
    let hook = |vaddr, request| WorkbenchCommand::NativeHook {
        id,
        lib: lib.clone(),
        vaddr,
        label: "fn_a".into(),
        request,
    };
    let WorkbenchUpdate::NativeHook { template, abi } =
        ask(&env, hook(LIB_BASE + 0x100, 2), 2).await
    else {
        panic!("not a hook answer");
    };
    assert_eq!(abi, "arm64-v8a");
    let t = template.expect("hookable");
    let offset = LIB_BASE + 0x100 - (LIB_BASE & !0xfff);
    assert!(
        t.text.contains(&format!("const OFFSET = {offset:#x};")),
        "{}",
        t.text
    );
    assert!(t.text.contains(r#"const LIB = "libfoo.so";"#), "{}", t.text);
    assert!(t.text.contains("const EXPECT = \""), "{}", t.text);
    // Far outside every load: refused, not failed.
    let WorkbenchUpdate::NativeHook { template, .. } = ask(&env, hook(0x10, 3), 3).await else {
        panic!("not a hook answer");
    };
    assert_eq!(template, Err(HookRefusal::OutsideCode));
    let missing = ask(
        &env,
        WorkbenchCommand::NativeHook {
            id,
            lib: "nope".into(),
            vaddr: 0,
            label: String::new(),
            request: 4,
        },
        4,
    )
    .await;
    assert_eq!(failed_title(&missing), "That library isn't in this app");
}

/// M7 T10: a JNI row's runtime offset (address − `module.base`) opens the
/// library's disassembly at the vaddr, through the load bias of a library
/// whose lowest `PT_LOAD` isn't at 0 (pre-flight #30).
#[tokio::test]
async fn open_native_at_maps_offset_to_vaddr() {
    let env = env();
    let (id, label) = open(&env, &app_apk(&[]), 1).await;
    assert_ne!(LIB_BASE & !0xfff, 0, "the test library must load above 0");
    let at = |lib_file: &str, offset, request| WorkbenchCommand::OpenNativeAt {
        id,
        lib_file: lib_file.into(),
        offset,
        request,
    };
    let offset = LIB_BASE + 0x100 - (LIB_BASE & !0xfff);
    let WorkbenchUpdate::NativeAt { lib, vaddr } = ask(&env, at("libfoo.so", offset, 2), 2).await
    else {
        panic!("not a NativeAt answer");
    };
    assert_eq!(lib, entry_key(&label, "lib/arm64-v8a/libfoo.so"));
    assert_eq!(vaddr, LIB_BASE + 0x100);
    // The answer's place disassembles fn_a.
    let d = match ask(
        &env,
        WorkbenchCommand::Disassemble {
            id,
            lib,
            start: DisasmStart::Address(vaddr),
            request: 3,
        },
        3,
    )
    .await
    {
        WorkbenchUpdate::Disasm(d) => d,
        other => panic!("{other:?}"),
    };
    assert_eq!(d.start, LIB_BASE + 0x100);
    // An offset outside the library's code, one that overflows, a library
    // the app doesn't have and a name that is a path: refused.
    let outside = ask(&env, at("libfoo.so", 0x10_0000, 4), 4).await;
    assert_eq!(
        failed_title(&outside),
        "That offset isn't in this library's code"
    );
    let overflow = ask(&env, at("libfoo.so", u64::MAX, 5), 5).await;
    assert_eq!(
        failed_title(&overflow),
        "That offset isn't in this library's code"
    );
    let missing = ask(&env, at("libbar.so", offset, 6), 6).await;
    assert_eq!(failed_title(&missing), "That library isn't in this app");
    let path = ask(&env, at("lib/arm64-v8a/libfoo.so", offset, 7), 7).await;
    assert_eq!(failed_title(&path), "That library isn't in this app");
}

// ---- caches, summary, limits ----

#[tokio::test]
async fn resident_dex_bytes_capped_and_reloaded() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let s = session(&env.core, id).unwrap();
    // Room for one DEX file at a time, never two.
    let weights = code::dex_weights(&s);
    assert_eq!(weights.len(), 2);
    let one = weights.iter().copied().max().unwrap();
    let least = weights.iter().copied().min().unwrap();
    let cap = one + least / 2;
    assert!(weights.iter().sum::<u64>() > cap);
    code::set_resident_cap(&s, cap);
    let main = |request| class_view(id, "Lcom/example/app/Main;", CodeView::Smali, request);
    let two = |request| class_view(id, "Lcom/other/Two;", CodeView::Smali, request);
    code(&env, main(2), 2).await;
    assert!(code::resident_bytes(&s) <= cap);
    let before = code::dex_loads(&s);
    code(&env, two(3), 3).await;
    assert!(code::resident_bytes(&s) <= cap);
    code(&env, main(4), 4).await;
    assert!(code::resident_bytes(&s) <= cap);
    assert_eq!(code::dex_loads(&s), before + 2, "each switch re-reads");
    // Within the cap, a second view is served from memory.
    code(&env, main(5), 5).await;
    assert_eq!(code::dex_loads(&s), before + 2);
}

#[tokio::test]
async fn summary_counts() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let u = ask(&env, WorkbenchCommand::Summary { id, request: 2 }, 2).await;
    let WorkbenchUpdate::Summary(sum) = u else {
        panic!("{u:?}")
    };
    assert_eq!(sum.dex_files, 2);
    assert_eq!(sum.classes, 4);
    assert_eq!(sum.methods, 6);
    assert_eq!(sum.libs, 1);
    assert_eq!(sum.jni_exports, 1);
    assert_eq!(sum.likely_secrets, 1);
}

#[tokio::test]
async fn report_and_summary_carry_frameworks() {
    use aemu_apk::testxml::{TestEl, axml, s};
    let env = env();
    let mut hermes = aemu_apk::HERMES_MAGIC.to_le_bytes().to_vec();
    hermes.extend_from_slice(&96u32.to_le_bytes());
    let manifest = axml(&TestEl::new("manifest").attr("package", s("com.example.app")));
    let apk = zip_bytes(&[
        ("AndroidManifest.xml", &manifest),
        ("classes.dex", &main_dex(&[])),
        ("lib/arm64-v8a/libflutter.so", &lib_so()),
        ("lib/arm64-v8a/libapp.so", &lib_so()),
        ("assets/index.android.bundle", &hermes),
    ]);
    let want = vec![
        aemu_apk::Framework::Flutter,
        aemu_apk::Framework::ReactNativeHermes { version: 96 },
    ];
    let (id, _) = open(&env, &apk, 1).await;
    let sum = summary_of(&env, id, 2).await;
    assert_eq!(sum.frameworks, want);
    let path = write_file(env.dir.path(), "report.apk", &apk);
    let report = aemu_apk::analyze_apks(&path, &[]).unwrap();
    assert_eq!(report.frameworks, want);
    for f in &want {
        let note = aemu_apk::framework_note(f);
        assert!(report.notes.iter().any(|n| n.text == note), "{note}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn busy_build_answers_busy() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(std::sync::Barrier::new(2));
    let hook_gate = Arc::clone(&gate);
    let entered_tx = Mutex::new(entered_tx);
    set_build_hook(
        &env.core,
        Some(Arc::new(move |_: &str| {
            let _ = entered_tx.lock().unwrap().send(());
            hook_gate.wait();
        })),
    );
    let core = env.core.clone();
    let xrefs = tokio::spawn(async move {
        run(
            &core,
            WorkbenchCommand::Xrefs {
                id,
                target: aemu_apk::XrefTarget::Method(VERIFY.into()),
                request: 2,
            },
        )
        .await;
    });
    entered_rx.recv_timeout(Duration::from_secs(20)).unwrap();
    let u = search(&env, id, text_search("hello", false), 3).await;
    assert_eq!(failed_title(&u), "Still building; try again in a moment");
    set_build_hook(&env.core, None);
    gate.wait();
    xrefs.await.unwrap();
    assert!(matches!(answer(&env.rx, 2), WorkbenchUpdate::Xrefs { .. }));
    // Free again: the next build runs.
    results(search(&env, id, text_search("hello", false), 4).await);
}

#[tokio::test]
async fn closed_session_answers_failed() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    run(&env.core, WorkbenchCommand::Close(id)).await;
    for (request, cmd) in [
        (2, WorkbenchCommand::Packages { id, request: 2 }),
        (3, WorkbenchCommand::Summary { id, request: 3 }),
        (4, WorkbenchCommand::NativeLibs { id, request: 4 }),
        (5, WorkbenchCommand::Manifest { id, request: 5 }),
    ] {
        let u = ask(&env, cmd, request).await;
        assert_eq!(failed_title(&u), "This workbench is closed");
    }
}

// ---- nothing from results reaches the log ----

/// The one process-wide capture (the requests run on blocking threads, so
/// it must be global), shared with every test that needs the log.
fn captured_log() -> Arc<Mutex<String>> {
    crate::test_log::all()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_logged_from_results() {
    let log = captured_log();
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let secrets = CodeSearch {
        query: CodeQuery::Secrets,
        kinds: SearchKinds::ALL,
    };
    let r = results(search(&env, id, secrets, 2).await);
    assert_eq!(r.hits.len(), 1);
    results(search(&env, id, text_search("AKIA", true), 3).await);
    code(
        &env,
        class_view(id, "Lcom/example/app/Main;", CodeView::JavaLike, 4),
        4,
    )
    .await;
    ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target: aemu_apk::XrefTarget::Str(format!("aws {FAKE_KEY}")),
            request: 5,
        },
        5,
    )
    .await;
    ask(&env, WorkbenchCommand::Summary { id, request: 6 }, 6).await;
    // Debug output of results shows lengths only.
    let shown = format!("{r:?} {:?}", r.hits[0]);
    assert!(!shown.contains("AKIA"), "{shown}");
    let logged = log.lock().unwrap().clone();
    assert!(!logged.contains("AKIA"), "{logged}");
    assert!(!logged.contains("EXAMPLE"), "{logged}");
}

#[tokio::test]
async fn manifest_and_resources_answer_without_those_files() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let u = ask(&env, WorkbenchCommand::Manifest { id, request: 2 }, 2).await;
    assert_eq!(failed_title(&u), "Couldn't read the manifest");
    let u = ask(
        &env,
        WorkbenchCommand::Resources {
            id,
            from: 0,
            n: 10,
            request: 3,
        },
        3,
    )
    .await;
    assert!(
        matches!(u, WorkbenchUpdate::Resources { rows, total: 0, cut: false, .. } if rows.is_empty())
    );
}

// ---- fix round 1: load order ----

/// A DEX defining `Lcom/evil/Payload;` with one method named `method`.
fn payload_dex(method: &str) -> Vec<u8> {
    let mut b = B::default();
    let m = b.m("Lcom/evil/Payload;", method, "V", &[]);
    b.class("Lcom/evil/Payload;", vec![(m, vec![])]);
    b.bytes()
}

fn one_class_dex(desc: &str) -> Vec<u8> {
    let mut b = B::default();
    let m = b.m(desc, "go", "V", &[]);
    b.class(desc, vec![(m, vec![])]);
    b.bytes()
}

async fn packages_of(env: &Env, id: WorkbenchId, request: u64) -> Vec<String> {
    match ask(env, WorkbenchCommand::Packages { id, request }, request).await {
        WorkbenchUpdate::Packages { packages, .. } => packages.into_iter().map(|p| p.0).collect(),
        other => panic!("{other:?}"),
    }
}

async fn summary_of(env: &Env, id: WorkbenchId, request: u64) -> WorkbenchSummary {
    match ask(env, WorkbenchCommand::Summary { id, request }, request).await {
        WorkbenchUpdate::Summary(s) => s,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn decoy_dex_earlier_in_zip_does_not_win() {
    let env = env();
    // Central-directory order puts both decoys first.
    let apk = zip_bytes(&[
        ("assets/decoy.dex", &payload_dex("fromAssets")),
        ("classes2.dex", &payload_dex("fromSecond")),
        ("classes.dex", &payload_dex("fromFirst")),
    ]);
    let (id, _) = open(&env, &apk, 1).await;
    let t = code(
        &env,
        class_view(id, "Lcom/evil/Payload;", CodeView::Smali, 2),
        2,
    )
    .await;
    assert!(t.text.contains("fromFirst"), "{}", t.text);
    assert!(!t.text.contains("fromSecond"));
    assert!(!t.text.contains("fromAssets"));
    let rows = match ask(
        &env,
        WorkbenchCommand::Classes {
            id,
            package: "com.evil".into(),
            from: 0,
            n: 10,
            request: 3,
        },
        3,
    )
    .await
    {
        WorkbenchUpdate::Classes(rows) => rows,
        other => panic!("{other:?}"),
    };
    // One row per definition; the loaded one is first.
    assert!(rows[0].dex.ends_with("!/classes.dex"), "{}", rows[0].dex);
    assert!(rows.iter().all(|r| !r.dex.contains("assets/")));
}

#[tokio::test]
async fn assets_dex_not_in_class_index() {
    let env = env();
    let apk = zip_bytes(&[
        ("assets/hidden.dex", &one_class_dex("Lcom/hidden/X;")),
        ("classes.dex", &one_class_dex("Lcom/shown/Y;")),
    ]);
    let (id, label) = open(&env, &apk, 1).await;
    assert_eq!(
        packages_of(&env, id, 2).await,
        vec!["com.shown".to_string()]
    );
    let u = ask(
        &env,
        class_view(id, "Lcom/hidden/X;", CodeView::Smali, 3),
        3,
    )
    .await;
    assert_eq!(failed_title(&u), "That class isn't in this app");
    let sum = summary_of(&env, id, 4).await;
    assert_eq!(sum.dex_files, 1);
    assert_eq!(sum.classes, 1);
    assert_eq!(sum.not_loaded, vec![format!("{label}!/assets/hidden.dex")]);
    // Still openable as an entry.
    let u = ask(
        &env,
        WorkbenchCommand::HexOpen {
            id,
            entry: entry_key(&label, "assets/hidden.dex"),
            request: 5,
        },
        5,
    )
    .await;
    assert!(matches!(u, WorkbenchUpdate::EntryReady { .. }), "{u:?}");
}

#[tokio::test]
async fn classes_numbering_stops_at_gap() {
    let env = env();
    let apk = zip_bytes(&[
        ("classes.dex", &one_class_dex("Lcom/one/A;")),
        ("classes3.dex", &one_class_dex("Lcom/three/C;")),
    ]);
    let (id, label) = open(&env, &apk, 1).await;
    assert_eq!(packages_of(&env, id, 2).await, vec!["com.one".to_string()]);
    let sum = summary_of(&env, id, 3).await;
    assert_eq!(sum.dex_files, 1);
    assert_eq!(sum.not_loaded, vec![format!("{label}!/classes3.dex")]);
}

// ---- fix round 1: memory ----

#[tokio::test]
async fn budget_shared_across_workbenches() {
    let env = env();
    let apk = app_apk(&[]);
    let (a, _) = open(&env, &apk, 1).await;
    let (b, _) = open(&env, &apk, 2).await;
    let sa = session(&env.core, a).unwrap();
    let sb = session(&env.core, b).unwrap();
    code::dex_weights(&sa);
    code::dex_weights(&sb);
    let (ra, rb) = (code::resident_bytes(&sa), code::resident_bytes(&sb));
    assert!(ra > 0 && rb > 0);
    // Both sessions' models count against the one budget.
    let used = budget_used(&env.core);
    assert!(used >= ra + rb, "{used} < {ra} + {rb}");
    // Full: a new reservation evicts the least recently used model first,
    // which is the other workbench's.
    set_budget_cap(&env.core, used);
    let held = code::reserve(&sb, 1).unwrap();
    assert!(code::resident_bytes(&sa) < ra);
    assert_eq!(code::resident_bytes(&sb), rb);
    drop(held);
    // Past everything: refused.
    let e = code::reserve(&sb, used * 10).err().unwrap();
    assert_eq!(
        e.title,
        "Not enough memory for this: close another workbench and try again."
    );
    set_budget_cap(&env.core, 1 << 10);
    let u = search(&env, a, text_search("hello", false), 3).await;
    assert_eq!(
        failed_title(&u),
        "Not enough memory for this: close another workbench and try again."
    );
}

#[tokio::test]
async fn xref_refused_over_256_mib_input() {
    assert_eq!(MAX_XREF_INPUT, 256 << 20);
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let s = session(&env.core, id).unwrap();
    // The app's DEX files state more than the (lowered) cap.
    code::set_xref_input_cap(&s, 64);
    let u = ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target: aemu_apk::XrefTarget::Method(VERIFY.into()),
            request: 2,
        },
        2,
    )
    .await;
    assert_eq!(
        failed_title(&u),
        "This app's code is too large for Find uses"
    );
    assert_eq!(code::dex_loads(&s), 0, "refused before reading any DEX");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_during_build_keeps_reservation_until_it_ends() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let base = budget_used(&env.core);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(std::sync::Barrier::new(2));
    let hook_gate = Arc::clone(&gate);
    let entered_tx = Mutex::new(entered_tx);
    set_build_hook(
        &env.core,
        Some(Arc::new(move |_: &str| {
            let _ = entered_tx.lock().unwrap().send(());
            hook_gate.wait();
        })),
    );
    let core = env.core.clone();
    let build = tokio::spawn(async move {
        run(
            &core,
            WorkbenchCommand::Search {
                id,
                search: text_search("hello", false),
                request: 2,
            },
        )
        .await;
    });
    entered_rx.recv_timeout(Duration::from_secs(20)).unwrap();
    let during = budget_used(&env.core);
    assert!(during > base, "the build reserved its estimate");
    run(&env.core, WorkbenchCommand::Close(id)).await;
    // Closed, but the build still runs: its reservation stays.
    assert!(budget_used(&env.core) >= during - base);
    set_build_hook(&env.core, None);
    gate.wait();
    let _ = build.await;
    // The build ended: everything it and the session held is free.
    let deadline = Instant::now() + Duration::from_secs(20);
    while budget_used(&env.core) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(budget_used(&env.core), 0);
}

#[tokio::test]
async fn imports_show_needed_libraries_when_symbols_unreadable() {
    let env = env();
    let spec = testelf::Spec {
        dynsyms: vec![testelf::TSym::import("strlen")],
        needed: vec!["libc.so".into()],
        section_headers: false,
        hash: testelf::Hash::None,
        ..testelf::Spec::default()
    };
    let so = testelf::build(&spec).bytes;
    let apk = zip_bytes(&[
        ("classes.dex", &main_dex(&[])),
        ("lib/arm64-v8a/libbar.so", &so),
    ]);
    let (id, label) = open(&env, &apk, 1).await;
    let key = entry_key(&label, "lib/arm64-v8a/libbar.so");
    let rows = native_rows(&env, id, &key, NativeViewKind::Imports, 0, 10, 2).await;
    assert!(rows.unreadable, "the symbols are said to be unreadable");
    assert!(rows.rows.iter().any(|r| r.name == "libc.so"), "{rows:?}");
}

// ---- fix round 2 ----

/// A test app scaled down from about 150 MiB of DEX: Search's and Find
/// uses' build estimates each fit the budget alone, but not together, as
/// they don't for such an app in 1.5 GiB. Each kept index must hold only
/// what it really keeps, so both features work in one window.
#[tokio::test]
async fn large_app_search_and_xrefs_both_fit() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let s = session(&env.core, id).unwrap();
    let (search_peak, xref_est) = (code::search_peak(&s), code::xref_estimate_of(&s));
    let base = budget_used(&env.core);
    let cap = base + search_peak + (1 << 20);
    assert!(
        base + search_peak + xref_est > cap,
        "the old kept estimates wouldn't fit"
    );
    set_budget_cap(&env.core, cap);
    let u = search(&env, id, text_search("hello", false), 2).await;
    assert!(matches!(u, WorkbenchUpdate::SearchResults(_)), "{u:?}");
    let u = ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target: aemu_apk::XrefTarget::Method(VERIFY.into()),
            request: 3,
        },
        3,
    )
    .await;
    assert!(matches!(u, WorkbenchUpdate::Xrefs { .. }), "{u:?}");
}

#[tokio::test]
async fn reservation_shrinks_after_build() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let s = session(&env.core, id).unwrap();
    let est = code::xref_estimate_of(&s);
    let u = ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target: aemu_apk::XrefTarget::Method(VERIFY.into()),
            request: 2,
        },
        2,
    )
    .await;
    assert!(matches!(u, WorkbenchUpdate::Xrefs { .. }), "{u:?}");
    let kept = code::kept_bytes(&s);
    assert!(kept > 0, "the kept index is still counted");
    assert!(kept < est / 4, "kept {kept} of an estimate of {est}");
}

#[tokio::test]
async fn evicted_model_in_use_stays_counted() {
    let env = env();
    let (id, _) = open(&env, &app_apk(&[]), 1).await;
    let s = session(&env.core, id).unwrap();
    code::dex_weights(&s);
    let hold = code::hold_dex(&s);
    let w = hold.weight();
    let used = budget_used(&env.core);
    set_budget_cap(&env.core, used);
    // Nothing can make room for this much: every model is evicted.
    assert!(code::reserve(&s, used).is_err());
    assert_eq!(code::resident_bytes(&s), 0);
    assert!(budget_used(&env.core) >= w, "the model in use still counts");
    drop(hold);
    assert_eq!(budget_used(&env.core), 0);
}

#[tokio::test]
async fn strings_reservation_lives_with_last_user() {
    let env = env();
    let (id, label) = open(&env, &app_apk(&[]), 1).await;
    let s = session(&env.core, id).unwrap();
    let key = entry_key(&label, "lib/arm64-v8a/libfoo.so");
    native_rows(&env, id, &key, NativeViewKind::Strings, 0, 10, 2).await;
    let held = native::cached_strings(&s, &key).unwrap();
    let used = budget_used(&env.core);
    native::clear_strings(&s);
    assert_eq!(budget_used(&env.core), used, "still in use");
    drop(held);
    assert!(budget_used(&env.core) < used);
}

#[test]
fn strings_reservation_capped() {
    let cap = 2 * aemu_apk::MAX_NATIVE_STRING_BYTES as u64;
    assert_eq!(native::strings_estimate(100 << 20), cap);
    assert_eq!(native::strings_estimate(1 << 10), 3 << 10);
}

#[tokio::test]
async fn summary_methods_from_loaded_dex_only() {
    let env = env();
    let apk = zip_bytes(&[
        ("classes.dex", &one_class_dex("Lcom/one/A;")),
        ("classes3.dex", &one_class_dex("Lcom/three/C;")),
    ]);
    let (id, _) = open(&env, &apk, 1).await;
    let sum = summary_of(&env, id, 2).await;
    assert_eq!(sum.methods, 1);
}

// ---- dumped DEX files (M7 D6.4) ----

const DUMP_PKG: &str = "com.example.app";

fn dumped(files: Vec<PathBuf>) -> WorkbenchSource {
    WorkbenchSource::Dumped {
        device: "emu-77".into(),
        package: DUMP_PKG.into(),
        files,
    }
}

/// A DEX dump run's host folder, `<data>/tmp/dexdump-<hex>/` (made once):
/// the only place a dump opens from.
fn dumps(env: &Env) -> PathBuf {
    let dir = env.core.paths.tmp.join("dexdump-00ff00ff");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Final review item 20: a dump opens only from a DEX dump run's own
/// folder, never from any other host path (a link into one included).
#[tokio::test]
async fn open_dumped_refuses_outside_dump_dir() {
    let env = env();
    let dex = main_dex(&[]);
    let inside = write_file(&dumps(&env), "d-0.dex", &dex);
    std::fs::create_dir_all(env.core.paths.tmp.join("dexdump-xyz")).unwrap();
    let (_, update) = open_dumped(&env, vec![inside.clone()], 1).await;
    opened_apks(update);
    for (n, outside) in [
        write_file(env.dir.path(), "d-1.dex", &dex),
        write_file(&env.core.paths.tmp, "d-2.dex", &dex),
        write_file(&env.core.paths.tmp.join("dexdump-xyz"), "d-3.dex", &dex),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, update) = open_dumped(&env, vec![outside.clone()], 10 + n as u64).await;
        assert_eq!(failed_title(&update), DUMP_NOT_OURS, "{outside:?}");
    }
    #[cfg(unix)]
    {
        let link = dumps(&env).join("d-4.dex");
        std::os::unix::fs::symlink(env.dir.path().join("d-1.dex"), &link).unwrap();
        let (_, update) = open_dumped(&env, vec![link], 20).await;
        assert_eq!(failed_title(&update), DUMP_NOT_OURS);
    }
    // One outside file refuses the whole open.
    let (_, update) = open_dumped(&env, vec![inside, env.dir.path().join("d-1.dex")], 21).await;
    assert_eq!(failed_title(&update), DUMP_NOT_OURS);
}

/// Opens `files` as one dump session: its id and its first answer that
/// isn't `Progress`.
async fn open_dumped(
    env: &Env,
    files: Vec<PathBuf>,
    request: u64,
) -> (WorkbenchId, WorkbenchUpdate) {
    run(
        &env.core,
        WorkbenchCommand::Open {
            source: dumped(files),
            request,
        },
    )
    .await;
    loop {
        if let Event::Workbench {
            id,
            request: r,
            update,
        } = env.rx.recv_timeout(Duration::from_secs(30)).unwrap()
            && r == request
        {
            match update {
                WorkbenchUpdate::Progress(_) => {}
                other => return (id, other),
            }
        }
    }
}

fn opened_apks(u: WorkbenchUpdate) -> (String, Vec<String>) {
    match u {
        WorkbenchUpdate::Opened { title, apks, .. } => (title, apks),
        other => panic!("not opened: {other:?}"),
    }
}

async fn tree_of(env: &Env, id: WorkbenchId, request: u64) -> Vec<TreeRow> {
    let cmd = WorkbenchCommand::Tree {
        id,
        from: 0,
        n: 100,
        request,
    };
    match ask(env, cmd, request).await {
        WorkbenchUpdate::Tree(rows) => rows,
        other => panic!("{other:?}"),
    }
}

/// Opens entry `key` in hex and reads its first page.
async fn entry_bytes(env: &Env, id: WorkbenchId, key: &str, request: u64) -> (u64, Vec<u8>) {
    let open = WorkbenchCommand::HexOpen {
        id,
        entry: key.to_owned(),
        request,
    };
    let size = match ask(env, open, request).await {
        WorkbenchUpdate::EntryReady { size, .. } => size,
        other => panic!("{other:?}"),
    };
    let page = WorkbenchCommand::HexPage {
        id,
        file: HexFile::Entry(key.to_owned()),
        page: 0,
        request: request + 1,
    };
    match ask(env, page, request + 1).await {
        WorkbenchUpdate::Page { bytes, .. } => (size, bytes),
        other => panic!("{other:?}"),
    }
}

async fn dump_packages(env: &Env, id: WorkbenchId, request: u64) -> Vec<(String, u32)> {
    match ask(env, WorkbenchCommand::Packages { id, request }, request).await {
        WorkbenchUpdate::Packages { packages, .. } => packages,
        other => panic!("{other:?}"),
    }
}

/// Every file and folder under `root`, `root` too.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(p) = todo.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p).unwrap().flatten() {
                todo.push(e.path());
            }
        }
        out.push(p);
    }
    out
}

#[tokio::test]
async fn dumped_session_copies_files_owner_only() {
    let env = env();
    let dex = main_dex(&[]);
    let src = write_file(&dumps(&env), "d-0.dex", &dex);
    assert_eq!(check_dump(&src), Ok(DumpKind::Dex));
    let (id, update) = open_dumped(&env, vec![src.clone()], 1).await;
    let (title, apks) = opened_apks(update);
    assert_eq!(apks, vec!["d-0.dex".to_string()]);
    assert!(title.contains(DUMP_PKG), "{title}");
    // The dump itself is untouched; the session works on its own copy.
    assert_eq!(std::fs::read(&src).unwrap(), dex);
    let s = session(&env.core, id).unwrap();
    assert!(!s.root.starts_with(dumps(&env).join("d-0.dex")));
    // A raw DEX opens directly: its classes are listed and its bytes are
    // paged exactly as they were dumped.
    let packages = dump_packages(&env, id, 2).await;
    assert!(
        packages.contains(&("com.example.app".to_string(), 2)),
        "{packages:?}"
    );
    let rows = tree_of(&env, id, 3).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].name, "classes.dex");
    assert!(rows[0].dex);
    let (size, bytes) = entry_bytes(&env, id, &rows[0].key, 4).await;
    assert_eq!(size, dex.len() as u64);
    assert_eq!(bytes, dex);
    // Everything in the session's folder is owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let all = walk(&s.root);
        assert!(all.len() >= 4, "{all:?}");
        for p in all {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            let want = if p.is_dir() { 0o700 } else { 0o600 };
            assert_eq!(mode, want, "{}", p.display());
        }
    }
    // Close removes the copies, never the dump.
    let root = s.root.clone();
    drop(s);
    run(&env.core, WorkbenchCommand::Close(id)).await;
    assert!(!root.exists());
    assert!(src.exists());
    // At most 16 files a session; none is dropped silently.
    let many: Vec<PathBuf> = (0..=MAX_DUMPED_FILES).map(|_| src.clone()).collect();
    let (_, update) = open_dumped(&env, many, 6).await;
    assert!(failed_title(&update).contains("16"), "{update:?}");
    let (_, update) = open_dumped(&env, vec![], 7).await;
    assert!(matches!(update, WorkbenchUpdate::Failed(_)), "{update:?}");
    // Debug shows lengths only.
    let shown = format!("{:?}", dumped(vec![src.clone()]));
    assert!(!shown.contains(DUMP_PKG) && !shown.contains("d-0") && !shown.contains("emu-77"));
}

#[tokio::test]
async fn unreadable_dump_says_not_a_dex_we_can_read() {
    let env = env();
    let prefix = format!("{NOT_A_DEX}: ");
    assert_eq!(NOT_A_DEX, "Not a DEX we can read");
    // The DEX magic, then a cut file.
    let mut cut = main_dex(&[]);
    cut.truncate(0x40);
    let cut = write_file(&dumps(&env), "d-0.dex", &cut);
    let why = check_dump(&cut).unwrap_err();
    assert!(
        why.starts_with(&prefix) && why.len() > prefix.len(),
        "{why}"
    );
    // Neither a DEX nor an archive.
    let junk_bytes = b"hello, not a dex file".to_vec();
    let junk = write_file(&dumps(&env), "d-1.dex", &junk_bytes);
    assert_eq!(
        check_dump(&junk).unwrap_err(),
        format!("{prefix}it starts with neither the DEX magic nor a ZIP header")
    );
    let empty = write_file(&dumps(&env), "d-2.dex", b"");
    assert_eq!(
        check_dump(&empty).unwrap_err(),
        format!("{prefix}it is empty")
    );
    let folder = dumps(&env).join("d-3.dex");
    std::fs::create_dir(&folder).unwrap();
    assert!(check_dump(&folder).unwrap_err().starts_with(&prefix));
    let gone = dumps(&env).join("d-4.dex");
    assert!(check_dump(&gone).unwrap_err().starts_with(&prefix));
    // Its hex stays available: the session opens it as one plain entry.
    let (id, update) = open_dumped(&env, vec![junk.clone()], 1).await;
    let (_, apks) = opened_apks(update);
    assert_eq!(apks, vec!["d-1.dex".to_string()]);
    let rows = tree_of(&env, id, 2).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].name, DUMP_ENTRY);
    assert!(!rows[0].dex);
    let (size, bytes) = entry_bytes(&env, id, &rows[0].key, 3).await;
    assert_eq!(size, junk_bytes.len() as u64);
    assert_eq!(bytes, junk_bytes);
    // No code is read from it.
    assert!(dump_packages(&env, id, 5).await.is_empty());
}

#[tokio::test]
async fn jar_zip_apk_dump_opens_like_apk() {
    let env = env();
    let archive = zip_bytes(&[
        ("classes.dex", &main_dex(&[])),
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
    ]);
    for ext in ["jar", "zip", "apk"] {
        let p = write_file(&dumps(&env), &format!("d-0.{ext}"), &archive);
        assert_eq!(check_dump(&p), Ok(DumpKind::Archive), "{ext}");
    }
    let prefix = format!("{NOT_A_DEX}: ");
    let no_dex = write_file(
        &dumps(&env),
        "d-5.jar",
        &zip_bytes(&[("a.txt", b"x".as_slice())]),
    );
    assert_eq!(
        check_dump(&no_dex).unwrap_err(),
        format!("{prefix}its archive holds no classes.dex")
    );
    let bad_dex = write_file(
        &dumps(&env),
        "d-6.jar",
        &zip_bytes(&[("classes.dex", b"dex\n035\0 and then nothing".as_slice())]),
    );
    let why = check_dump(&bad_dex).unwrap_err();
    assert!(
        why.starts_with(&format!("{prefix}its classes.dex: ")),
        "{why}"
    );
    let mut broken = archive.clone();
    broken.truncate(archive.len() / 2);
    let broken = write_file(&dumps(&env), "d-7.zip", &broken);
    assert!(check_dump(&broken).unwrap_err().starts_with(&prefix));
    // A jar and a raw DEX in one session: the jar's entries as an APK's,
    // and the classes of both.
    let jar = dumps(&env).join("d-0.jar");
    let raw = write_file(&dumps(&env), "d-1.dex", &second_dex());
    let (id, update) = open_dumped(&env, vec![jar, raw], 1).await;
    let (_, apks) = opened_apks(update);
    assert_eq!(apks, vec!["d-0.jar".to_string(), "d-1.dex".to_string()]);
    let rows = tree_of(&env, id, 2).await;
    let names: Vec<(&str, &str)> = rows
        .iter()
        .map(|r| (r.apk.as_str(), r.name.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("d-0.jar", "classes.dex"),
            ("d-0.jar", "META-INF/MANIFEST.MF"),
            ("d-1.dex", "classes.dex"),
        ]
    );
    let packages = dump_packages(&env, id, 3).await;
    assert!(
        packages.contains(&("com.example.app".to_string(), 2)),
        "{packages:?}"
    );
    assert!(
        packages.contains(&("com.other".to_string(), 1)),
        "{packages:?}"
    );
}

// ---- the user's notes (M7 F13) ----

const LOGIN_KEY: &str = "La/b;->a(Ljava/lang/String;)Z";
const LOGIN_RUN: &str = "La/b;->run()V";

/// `La/b;` (an obfuscated login class): `a(String)Z`, field `b`, and
/// `run()` calling `a`.
fn login_apk() -> Vec<u8> {
    let mut b = B::default();
    let x = b.s("x");
    let a = b.m("La/b;", "a", "Z", &["Ljava/lang/String;"]);
    let run = b.m("La/b;", "run", "V", &[]);
    let fld = b.f("La/b;", "b", "Ljava/lang/String;");
    let mut run_code = const_string(x);
    run_code.extend([0x1071, a, 0x0000]);
    let c = b.class("La/b;", vec![(a, vec![]), (run, run_code)]);
    b.spec.classes[c].instance_fields = vec![(u32::from(fld), 1)];
    zip_bytes(&[("classes.dex", &b.bytes())])
}

const LOGIN_MAPPING: &str = "# compiler: R8\n\
com.app.Login -> a.b:\n\
\x20   java.lang.String token -> b\n\
\x20   1:2:boolean check(java.lang.String):10:11 -> a\n\
com.gone.Thing -> z.z:\n\
\x20   int x -> a\n\
not a mapping line\n";

fn view(
    id: WorkbenchId,
    class: &str,
    view: CodeView,
    notes: bool,
    request: u64,
) -> WorkbenchCommand {
    WorkbenchCommand::ClassView {
        id,
        class: class.into(),
        view,
        methods: 0..64,
        notes,
        request,
    }
}

fn line_with<'a>(t: &'a SmaliText, needle: &str) -> (&'a str, &'a LineInfo) {
    t.text
        .lines()
        .zip(&t.lines)
        .find(|(l, _)| l.contains(needle))
        .unwrap_or_else(|| panic!("no {needle:?} in\n{}", t.text))
}

async fn import(env: &Env, id: WorkbenchId, text: &str, request: u64) -> WorkbenchUpdate {
    let path = write_file(
        env.dir.path(),
        &format!("mapping-{request}.txt"),
        text.as_bytes(),
    );
    ask(
        env,
        WorkbenchCommand::ImportMapping { id, path, request },
        request,
    )
    .await
}

/// D13.2: with a rename map loaded, Hook this, Copy as smali (the plain
/// smali of the method) and xref keys use the real names; only the view
/// asked with notes shows the new ones.
#[tokio::test]
async fn hook_copy_and_xref_use_real_names() {
    let env = env();
    let (id, _) = open(&env, &login_apk(), 1).await;
    match import(&env, id, LOGIN_MAPPING, 2).await {
        WorkbenchUpdate::MappingImported(m) => assert_eq!(
            m,
            MappingSummary {
                added: 3,
                left_out: 0,
                skipped: 1,
                unknown_classes: 1
            }
        ),
        other => panic!("{other:?}"),
    }
    // The view with notes shows the new names, its link the real key.
    let shown = code(&env, view(id, "La/b;", CodeView::Smali, true, 3), 3).await;
    let (line, info) = line_with(&shown, "invoke-static");
    assert_eq!(
        line,
        "    invoke-static {v0}, Lcom/app/Login;->check(Ljava/lang/String;)Z    # was a, La/b;"
    );
    let link = info.link.clone().unwrap();
    assert_eq!(link, LinkTarget::Method(LOGIN_KEY.into()));
    assert!(
        shown
            .text
            .contains(".field public token:Ljava/lang/String;    # was b")
    );
    // Hook this names the real class and method.
    let LinkTarget::Method(key) = &link else {
        unreachable!()
    };
    let hook = java_method_hook(key).unwrap();
    assert!(
        hook.text.contains(r#"const CLASS_NAME = "a.b";"#),
        "{}",
        hook.text
    );
    assert!(
        hook.text.contains(r#"const METHOD_NAME = "a";"#),
        "{}",
        hook.text
    );
    assert!(!hook.text.contains("check") && !hook.text.contains("Login"));
    // Copy as smali (the plain print of the method) holds the real key.
    let copy = WorkbenchCommand::MethodView {
        id,
        method: LOGIN_RUN.into(),
        view: CodeView::Smali,
        notes: false,
        request: 4,
    };
    let copied = code(&env, copy, 4).await;
    assert!(
        copied
            .text
            .contains(&format!("invoke-static {{v0}}, {LOGIN_KEY}")),
        "{}",
        copied.text
    );
    let plain = code(&env, view(id, "La/b;", CodeView::JavaLike, false, 5), 5).await;
    for t in [&copied, &plain] {
        assert!(!t.text.contains("check") && !t.text.contains("was") && t.marks.is_empty());
    }
    // Xrefs: the link's query is the real key, and its sites are real.
    let target = xref_target(&link).unwrap();
    assert_eq!(target, XrefTarget::Method(LOGIN_KEY.into()));
    match ask(
        &env,
        WorkbenchCommand::Xrefs {
            id,
            target,
            request: 6,
        },
        6,
    )
    .await
    {
        WorkbenchUpdate::Xrefs { sites, .. } => {
            assert_eq!(sites.len(), 1);
            assert_eq!(sites[0].site, LOGIN_RUN);
            assert!(!sites[0].shown.contains("check"));
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn search_matches_both_names() {
    let env = env();
    let (id, _) = open(&env, &login_apk(), 1).await;
    let shown = code(&env, view(id, "La/b;", CodeView::Smali, true, 2), 2).await;
    let (_, info) = line_with(&shown, "invoke-static");
    let target = code::rename_target(info.link.as_ref().unwrap()).unwrap();
    let rename = |target, name: &str, request| WorkbenchCommand::Rename {
        id,
        target,
        name: Some(name.into()),
        request,
    };
    match ask(&env, rename(target, "checkPin", 3), 3).await {
        WorkbenchUpdate::Annotations(a) => {
            assert_eq!((a.user_renames, a.mapped_renames), (1, 0))
        }
        other => panic!("{other:?}"),
    }
    ask(
        &env,
        rename(RenameTarget::Class("La/b;".into()), "Login", 4),
        4,
    )
    .await;
    // The new name finds the method, keyed by its real key.
    let r = results(search(&env, id, text_search("checkpin", false), 5).await);
    assert_eq!(r.hits.len(), 1, "{r:?}");
    assert_eq!(r.hits[0].kind, CodeKind::Method);
    assert_eq!(
        r.hits[0].snippet,
        "a.Login.checkPin(java.lang.String): boolean"
    );
    assert_eq!(r.hits[0].place, "Renamed (was a.b.a)");
    assert_eq!(r.hits[0].key, Some(XrefTarget::Method(LOGIN_KEY.into())));
    // The real name still finds it, from the index.
    let r = results(search(&env, id, text_search("a.b.a(", true), 6).await);
    assert!(
        r.hits
            .iter()
            .any(|h| h.kind == CodeKind::Method && h.place.ends_with("classes.dex")),
        "{r:?}"
    );
    // The class by either name.
    let r = results(search(&env, id, text_search("a.Login", true), 7).await);
    let class: Vec<&CodeHit> = r
        .hits
        .iter()
        .filter(|h| h.kind == CodeKind::Class)
        .collect();
    assert_eq!(class.len(), 1, "{r:?}");
    assert_eq!(class[0].key, Some(XrefTarget::Class("La/b;".into())));
    let r = results(search(&env, id, text_search("a.b", true), 8).await);
    assert!(
        r.hits
            .iter()
            .any(|h| h.kind == CodeKind::Class && h.snippet == "a.b")
    );
}

#[tokio::test]
async fn annotations_kept_per_apk_and_refused_off_the_app() {
    let env = env();
    let (id, _) = open(&env, &login_apk(), 1).await;
    let comment = WorkbenchCommand::Comment {
        id,
        target: NoteTarget::Insn(LOGIN_RUN.into(), 2),
        text: Some("calls the check".into()),
        request: 2,
    };
    ask(&env, comment, 2).await;
    let mark = WorkbenchCommand::Bookmark {
        id,
        target: NoteTarget::Method(LOGIN_RUN.into()),
        label: Some("entry\u{7}".into()),
        request: 3,
    };
    match ask(&env, mark, 3).await {
        WorkbenchUpdate::Annotations(a) => {
            assert_eq!(a.comments, 1);
            assert_eq!(a.bookmarks.len(), 1);
            assert_eq!(a.bookmarks[0].label, "entry\u{2407}");
        }
        other => panic!("{other:?}"),
    }
    // Off the app: refused, nothing written.
    let off = WorkbenchCommand::Rename {
        id,
        target: RenameTarget::Class("Lnot/here;".into()),
        name: Some("X".into()),
        request: 4,
    };
    assert_eq!(
        failed_title(&ask(&env, off, 4).await),
        "That isn't a class, method or field of this app"
    );
    // A member the class doesn't define: refused too (fix round 1).
    let missing = [
        WorkbenchCommand::Rename {
            id,
            target: RenameTarget::Method("La/b;->nope()V".into()),
            name: Some("X".into()),
            request: 41,
        },
        WorkbenchCommand::Rename {
            id,
            target: RenameTarget::Field("La/b;->b:I".into()),
            name: Some("X".into()),
            request: 42,
        },
        WorkbenchCommand::Comment {
            id,
            target: NoteTarget::Insn("La/b;->nope()V".into(), 0),
            text: Some("x".into()),
            request: 43,
        },
        WorkbenchCommand::Bookmark {
            id,
            target: NoteTarget::Method("La/b;->run()Z".into()),
            label: Some("x".into()),
            request: 44,
        },
    ];
    for (cmd, request) in missing.into_iter().zip(41..) {
        assert_eq!(
            failed_title(&ask(&env, cmd, request).await),
            "That isn't a class, method or field of this app"
        );
    }
    // The real field is accepted.
    let field = WorkbenchCommand::Rename {
        id,
        target: RenameTarget::Field("La/b;->b:Ljava/lang/String;".into()),
        name: Some("token".into()),
        request: 45,
    };
    match ask(&env, field, 45).await {
        WorkbenchUpdate::Annotations(a) => assert_eq!(a.user_renames, 1),
        other => panic!("{other:?}"),
    }
    let bad = WorkbenchCommand::Rename {
        id,
        target: RenameTarget::Class("La/b;".into()),
        name: Some("not ok".into()),
        request: 5,
    };
    assert!(failed_title(&ask(&env, bad, 5).await).starts_with("Use letters"));
    // A second window on the same APK sees the notes (one file per APK).
    let (id2, _) = open(&env, &login_apk(), 6).await;
    let shown = code(&env, view(id2, "La/b;", CodeView::JavaLike, true, 7), 7).await;
    assert!(
        shown.text.contains("// note: calls the check"),
        "{}",
        shown.text
    );
    match ask(
        &env,
        WorkbenchCommand::Annotations {
            id: id2,
            request: 8,
        },
        8,
    )
    .await
    {
        WorkbenchUpdate::Annotations(a) => {
            assert_eq!((a.comments, a.bookmarks.len()), (1, 1))
        }
        other => panic!("{other:?}"),
    }
    let files: Vec<String> = std::fs::read_dir(&env.core.paths.annotations)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(files[0].starts_with("a-") && files[0].ends_with(".json") && files[0].len() == 71);
    // The file names its app as the workbench's title does (fix round 1),
    // so an export can list it.
    let sha = &files[0][2..66];
    let kept = crate::AnnotationStore::new(env.core.paths.annotations.clone())
        .load(sha)
        .unwrap();
    assert!(!kept.app.is_empty(), "{:?}", kept.app);
    assert!(!kept.app.chars().any(char::is_control));
    // A mapping over 32 MiB is refused.
    let big = env.dir.path().join("big.txt");
    std::fs::write(&big, vec![b'#'; aemu_apk::MAX_MAPPING_BYTES as usize + 1]).unwrap();
    let cmd = WorkbenchCommand::ImportMapping {
        id,
        path: big,
        request: 9,
    };
    assert_eq!(
        failed_title(&ask(&env, cmd, 9).await),
        "The mapping file is larger than 32 MiB"
    );
}

/// A multi-line PEM key in a DEX string: a Strings hit whose window holds
/// the key's last lines and END line, but not its BEGIN line, still shows
/// none of the key (the real search, the real MCP tool).
#[tokio::test]
async fn mcp_strings_never_show_a_pem_body_cut_from_its_begin_line() {
    use crate::mcp_tools::{CoreMcp, CoreReader};
    use aemu_mcp::McpHandler;
    const TAIL: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamts";
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n"); // fake fixture, secret-scan:allow
    for _ in 0..10 {
        pem.push_str("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n");
    }
    pem.push_str(TAIL);
    pem.push_str("\n-----END PRIVATE KEY----- foundme");
    let env = env();
    let (id, _) = open(&env, &app_apk(&[pem]), 1).await;
    // The window's own search builds the Strings index.
    results(search(&env, id, text_search("hello", false), 2).await);
    let mcp = CoreMcp::new(std::sync::Arc::new(CoreReader::new(
        std::sync::Arc::downgrade(&env.core),
    )));
    let r = mcp
        .call(
            "workbench_strings",
            serde_json::json!({"session": id.0, "pattern": "foundme"}),
        )
        .await;
    assert!(!r.is_error, "{}", r.text);
    let all = format!("{}{}", r.text, r.structured.unwrap());
    assert!(all.contains("foundme"), "{all}");
    assert!(!all.contains(&TAIL[..20]), "{all}");
    assert!(!all.contains("MIIEvQ"), "{all}");
}

/// The AI connection's reads (D20.6): only built indexes, never a build;
/// a method printed with its real names, never the user's renames.
#[tokio::test]
async fn mcp_reads_use_built_indexes_and_real_names() {
    let env = env();
    let (id, _) = open(&env, &login_apk(), 1).await;
    let core = env.core.clone();
    // Nothing is built yet: the reads say so and build nothing.
    let e = super::read_classes(&core, id.0, "", 0, 10).unwrap_err();
    assert!(e.title.contains("isn't loaded"), "{e:?}");
    let e = super::read_xrefs(&core, id.0, &XrefTarget::Method(LOGIN_KEY.into())).unwrap_err();
    assert!(e.title.contains("isn't loaded"), "{e:?}");
    assert!(super::read_classes(&core, id.0, "", 0, 10).is_err());
    // The window's own view builds the class list; then a rename.
    let shown = code(&env, view(id, "La/b;", CodeView::Smali, true, 2), 2).await;
    let (_, info) = line_with(&shown, "invoke-static");
    let target = code::rename_target(info.link.as_ref().unwrap()).unwrap();
    ask(
        &env,
        WorkbenchCommand::Rename {
            id,
            target,
            name: Some("checkPin".into()),
            request: 3,
        },
        3,
    )
    .await;
    let (classes, total) = super::read_classes(&core, id.0, "a.", 0, 10).unwrap();
    assert!(total >= 1);
    assert!(
        classes.iter().any(|(j, d)| j == "a.b" && d == "La/b;"),
        "{classes:?}"
    );
    let core2 = core.clone();
    let smali = tokio::task::spawn_blocking(move || {
        super::read_method(&core2, id.0, LOGIN_KEY, CodeView::Smali)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(smali.contains(".method"), "{smali}");
    assert!(smali.contains("a(Ljava/lang/String;)Z"), "{smali}");
    assert!(!smali.contains("checkPin"), "{smali}");
    // An unknown session is an error.
    assert!(super::read_method(&core, 999, LOGIN_KEY, CodeView::Smali).is_err());
}
