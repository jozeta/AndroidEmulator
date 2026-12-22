//! The patch flow (M7 T36): build, create, the patched folder and install.
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::*;
use crate::workbench::{WorkbenchCommand, WorkbenchSource, WorkbenchUpdate};
use aemu_apk::testxml::{TestEl, TestVal, axml, s};
use aemu_platform::{AppPaths, MemoryKeyStore};
use std::io::{Cursor, Write};
use std::sync::mpsc::Receiver;
use std::time::Instant;
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

const CLASS: &str = "Lcom/example/T;";
const FROM: &str = "const/4 v0, 0x1";
const TO: &str = "const/4 v0, 0x2";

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

fn manifest(package: &str, version: i32, split: Option<&str>) -> Vec<u8> {
    let mut el = TestEl::new("manifest").attr("package", s(package));
    if let Some(name) = split {
        el = el.attr("split", s(name));
    }
    axml(&el.android("versionCode", 0x0101_021b, TestVal::Int(version)))
}

/// The golden try/catch class (`Lcom/example/T;`, `work(I)I`).
fn fixture_dex() -> Vec<u8> {
    aemu_apk::testdex::golden_fixture_dexes()
        .into_iter()
        .next()
        .unwrap()
        .0
        .bytes()
        .to_vec()
}

fn base_apk() -> Vec<u8> {
    zip_bytes(&[
        ("AndroidManifest.xml", &manifest("com.a", 7, None)),
        ("classes.dex", &fixture_dex()),
        ("res/raw/x.txt", b"unchanged"),
    ])
}

fn split_apk(name: &str) -> Vec<u8> {
    zip_bytes(&[
        ("AndroidManifest.xml", &manifest("com.a", 7, Some(name))),
        ("lib/arm64-v8a/libx.so", b"\x7fELF split bytes"),
    ])
}

fn sha(path: &Path) -> String {
    crate::view::sha256_hex(&std::fs::read(path).unwrap())
}

/// Every `(name, bytes)` of the zip at `path`, `META-INF/` left out.
fn entries(path: &Path) -> Vec<(String, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
    let mut out = Vec::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i).unwrap();
        let name = f.name().unwrap().into_owned();
        if name.starts_with("META-INF/") {
            continue;
        }
        let mut b = Vec::new();
        f.read_to_end(&mut b).unwrap();
        out.push((name, b));
    }
    out.sort();
    out
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The next patch answer to `request`, within 60 s.
fn patch_answer(rx: &Receiver<Event>, request: u64) -> PatchUpdate {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Patch { request: r, update }) if r == request => return update,
            Ok(_) => {}
            Err(e) => panic!("no patch answer for request {request}: {e}"),
        }
    }
}

async fn ask(env: &Env, cmd: PatchCommand, request: u64) -> PatchUpdate {
    run(&env.core, cmd).await;
    patch_answer(&env.rx, request)
}

fn failed_title(u: &PatchUpdate) -> String {
    match u {
        PatchUpdate::Failed(e) => e.title.clone(),
        other => panic!("not failed: {other:?}"),
    }
}

/// Opens `bytes` as a local APK in a workbench.
async fn open(env: &Env, bytes: &[u8], request: u64) -> WorkbenchId {
    let path = env.dir.path().join(format!("in-{request}.apk"));
    std::fs::write(&path, bytes).unwrap();
    crate::workbench::run(
        &env.core,
        WorkbenchCommand::Open {
            source: WorkbenchSource::File(path),
            request,
        },
    )
    .await;
    loop {
        match env.rx.recv_timeout(Duration::from_secs(30)).unwrap() {
            Event::Workbench {
                id,
                request: r,
                update,
            } if r == request => match update {
                WorkbenchUpdate::Progress(_) => {}
                WorkbenchUpdate::Opened { .. } => return id,
                other => panic!("not opened: {other:?}"),
            },
            _ => {}
        }
    }
}

fn old_smali() -> String {
    let bytes: Arc<[u8]> = Arc::from(fixture_dex().as_slice());
    let dex = aemu_apk::parse_dex(bytes).unwrap().pop().unwrap();
    crate::workbench::whole_class_smali(&dex, 0)
}

async fn build_ok(env: &Env, id: WorkbenchId, request: u64) -> BuildPreview {
    let smali = old_smali().replacen(FROM, TO, 1);
    let u = ask(
        env,
        PatchCommand::Build {
            id,
            class: CLASS.into(),
            smali,
            request,
        },
        request,
    )
    .await;
    match u {
        PatchUpdate::Built(Ok(p)) => p,
        other => panic!("not built: {other:?}"),
    }
}

fn test_key(dir: &Path) -> SigningKey {
    let store = MemoryKeyStore::default();
    let cert = dir.join("signing").join(CERT_FILE);
    create_signing_key(&store, &cert).unwrap();
    signkey::load_signing_key(&store, &cert).unwrap()
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

// ---- build ----

#[tokio::test]
async fn build_shows_the_diff_and_smali_errors_with_lines() {
    let env = env();
    let id = open(&env, &base_apk(), 1).await;
    let old = old_smali();
    assert!(old.contains(FROM), "{old}");
    let p = build_ok(&env, id, 2).await;
    assert!(!p.too_different);
    assert_eq!(p.old, old);
    assert!(p.new.contains(TO), "{}", p.new);
    let removed: Vec<_> = p
        .diff
        .iter()
        .filter(|l| {
            l.op == crate::diff::DiffOp::Removed
                && p.old.lines().nth(l.a.unwrap()).unwrap().contains(FROM)
        })
        .collect();
    let added: Vec<_> = p
        .diff
        .iter()
        .filter(|l| {
            l.op == crate::diff::DiffOp::Added
                && p.new.lines().nth(l.b.unwrap()).unwrap().contains(TO)
        })
        .collect();
    assert_eq!((removed.len(), added.len()), (1, 1), "{:?}", p.diff);
    // An assembler error comes back with its line, and keeps the last
    // good build.
    let bad = old.replacen(FROM, "const/4 v0, nonsense", 1);
    let line = bad.lines().position(|l| l.contains("nonsense")).unwrap() + 1;
    match ask(
        &env,
        PatchCommand::Build {
            id,
            class: CLASS.into(),
            smali: bad,
            request: 3,
        },
        3,
    )
    .await
    {
        PatchUpdate::Built(Err(errs)) => {
            assert!(!errs.is_empty());
            assert!(
                errs.iter().any(|e| e.line as usize == line),
                "{errs:?} line {line}"
            );
        }
        other => panic!("not refused: {other:?}"),
    }
    // A class that isn't in the app.
    let u = ask(
        &env,
        PatchCommand::Build {
            id,
            class: "Lcom/example/Missing;".into(),
            smali: old.replace(CLASS, "Lcom/example/Missing;"),
            request: 4,
        },
        4,
    )
    .await;
    assert!(matches!(u, PatchUpdate::Failed(_)), "{u:?}");
}

#[tokio::test]
async fn create_needs_a_build_first() {
    let env = env();
    let id = open(&env, &base_apk(), 1).await;
    let _ = ask(&env, PatchCommand::CreateKey, 0).await;
    let u = ask(&env, PatchCommand::Create { id, request: 2 }, 2).await;
    assert_eq!(failed_title(&u), BUILD_FIRST);
    assert!(names(&env.core.paths.patched).is_empty());
}

/// The editor's text (T37): the whole plain class with real names, even
/// after a rename of the class and a method, with the app's package, its
/// versionCode and the patched folder for the Create confirm.
#[tokio::test]
async fn source_is_the_whole_plain_class_with_real_names() {
    let env = env();
    let id = open(&env, &base_apk(), 1).await;
    for (target, request) in [
        (crate::workbench::RenameTarget::Class(CLASS.into()), 2),
        (
            crate::workbench::RenameTarget::Method(format!("{CLASS}->work(I)I")),
            3,
        ),
    ] {
        crate::workbench::run(
            &env.core,
            WorkbenchCommand::Rename {
                id,
                target,
                name: Some("Renamed".into()),
                request,
            },
        )
        .await;
    }
    let u = ask(
        &env,
        PatchCommand::Source {
            id,
            class: CLASS.into(),
            request: 4,
        },
        4,
    )
    .await;
    let s = match u {
        PatchUpdate::Source(s) => s,
        other => panic!("not a source: {other:?}"),
    };
    assert_eq!(s.class, CLASS);
    assert_eq!(s.smali, old_smali());
    assert!(!s.smali.contains("Renamed"), "{}", s.smali);
    assert!(!s.smali.contains("# was"), "{}", s.smali);
    assert_eq!((s.package.as_str(), s.version_code), ("com.a", 7));
    assert_eq!(s.folder, env.core.paths.patched);
    // Debug shows lengths only.
    let shown = format!("{:?}", PatchUpdate::Source(s));
    assert!(
        !shown.contains("com.a") && !shown.contains("work"),
        "{shown}"
    );
    // A class that isn't there.
    let u = ask(
        &env,
        PatchCommand::Source {
            id,
            class: "Lnope/X;".into(),
            request: 5,
        },
        5,
    )
    .await;
    assert!(matches!(u, PatchUpdate::Failed(_)), "{u:?}");
}

/// "Save a copy…" writes the chosen patched file where the user picked,
/// and takes only a file of the patched folder.
#[tokio::test]
async fn save_copy_writes_the_file_and_stays_in_the_folder() {
    let env = env();
    let d = env.core.paths.patched.clone();
    std::fs::write(d.join("a.apk"), b"patched bytes").unwrap();
    let dest = env.dir.path().join("copy.apk");
    let u = ask(
        &env,
        PatchCommand::SaveCopy {
            apk: d.join("a.apk"),
            dest: dest.clone(),
        },
        0,
    )
    .await;
    assert!(matches!(&u, PatchUpdate::Saved(p) if *p == dest), "{u:?}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"patched bytes");
    let outside = env.dir.path().join("x.apk");
    std::fs::write(&outside, b"x").unwrap();
    let u = ask(
        &env,
        PatchCommand::SaveCopy {
            apk: outside,
            dest: env.dir.path().join("copy2.apk"),
        },
        0,
    )
    .await;
    assert_eq!(failed_title(&u), "That isn't a patched APK");
    assert!(!env.dir.path().join("copy2.apk").exists());
}

/// A realistic DEX: `fixtures/Sample.java` through javac and d8 in debug
/// mode (switches, try/catch/finally, a fill-array, loops, locals).
const D8_DEX: &[u8] = include_bytes!("fixtures/sample-d8.dex");
const D8_CLASS: &str = "Lcom/example/Sample;";

/// Each method's `(name, debug info)` of class `class` in `bytes`.
#[allow(clippy::type_complexity)]
fn debug_of(bytes: &[u8], class: &str) -> Vec<(String, aemu_apk::DebugInfo, (Vec<u8>, usize))> {
    let dex = aemu_apk::parse_dex(Arc::from(bytes))
        .unwrap()
        .pop()
        .unwrap();
    let def = dex
        .class_defs()
        .into_iter()
        .find(|c| dex.type_descriptor(c.class).as_deref() == Some(class))
        .unwrap();
    let data = def.data.clone().unwrap();
    let mut out = Vec::new();
    for m in data.direct_methods.iter().chain(&data.virtual_methods) {
        let name = dex.method(m.method).unwrap().name.to_string();
        if m.code_off == 0 {
            continue;
        }
        let code = dex.code_item(m.code_off).unwrap();
        let raw = raw_debug_info(bytes, code.debug_off);
        out.push((name, dex.debug_info(code.debug_off, usize::MAX), raw));
    }
    out
}

/// The raw `debug_info_item` at `off` (empty for none), walked as the
/// format defines it (test input, so indexing panics are fine), and how
/// many local-variable entries (start, start extended, end, restart) it
/// has.
fn raw_debug_info(bytes: &[u8], off: u32) -> (Vec<u8>, usize) {
    if off == 0 {
        return (Vec::new(), 0);
    }
    let start = off as usize;
    let mut at = start;
    let uleb = |at: &mut usize| {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = bytes[*at];
            *at += 1;
            v |= u64::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return v;
            }
        }
    };
    uleb(&mut at); // line_start
    let params = uleb(&mut at);
    for _ in 0..params {
        uleb(&mut at);
    }
    let mut locals = 0;
    loop {
        let op = bytes[at];
        at += 1;
        match op {
            0x00 => break,
            0x01 | 0x02 | 0x09 => {
                uleb(&mut at);
            }
            0x03 => {
                (0..3).for_each(|_| {
                    uleb(&mut at);
                });
                locals += 1;
            }
            0x04 => {
                (0..4).for_each(|_| {
                    uleb(&mut at);
                });
                locals += 1;
            }
            0x05 | 0x06 => {
                uleb(&mut at);
                locals += 1;
            }
            _ => {}
        }
    }
    (bytes[start..at].to_vec(), locals)
}

/// Carried from T34: an unedited class of a real d8 DEX, as the editor
/// shows it, builds with nothing changed, and every method keeps its debug
/// info (lines, parameter names and local-variable entries).
#[test]
fn unedited_d8_class_reports_nothing_changed_and_keeps_debug_info() {
    let dex = aemu_apk::parse_dex(Arc::from(D8_DEX))
        .unwrap()
        .pop()
        .unwrap();
    let index = (0..dex.class_def_count())
        .find(|&i| {
            dex.class_def(i as u32)
                .and_then(|c| dex.type_descriptor(c.class))
                .as_deref()
                == Some(D8_CLASS)
        })
        .unwrap();
    let smali = crate::workbench::whole_class_smali(&dex, index);
    assert!(smali.contains(".packed-switch"), "{smali}");
    assert!(smali.contains(".sparse-switch"), "{smali}");
    assert!(smali.contains(".catch"), "{smali}");
    assert!(smali.contains(".array-data"), "{smali}");
    let src = crate::workbench::PatchSource {
        apk: 0,
        entry: "classes.dex".into(),
        dex: D8_DEX.to_vec(),
        old_smali: smali.clone(),
    };
    let (preview, rebuilt) = match build_job(D8_CLASS, &smali, src).unwrap() {
        Built::Ok { preview, dex } => (preview, dex),
        Built::Smali(errs) => panic!("{errs:?}"),
    };
    let s = &preview.summary;
    assert!(s.changed.is_empty(), "changed: {:?}", s.changed);
    assert!(s.added.is_empty() && s.removed.is_empty(), "{s:?}");
    assert_eq!(s.ids_added, [0; 5]);
    assert!(s.dropped_annotations.is_empty());
    assert!(!preview.too_different);
    assert!(
        preview
            .diff
            .iter()
            .all(|l| l.op == crate::diff::DiffOp::Same),
        "{:?}",
        preview.diff
    );
    assert_eq!(preview.new, smali);
    let before = debug_of(D8_DEX, D8_CLASS);
    let after = debug_of(&rebuilt, D8_CLASS);
    assert!(
        before.iter().any(|(_, d, _)| d.locals),
        "the fixture has local-variable entries"
    );
    let local_entries: usize = before.iter().map(|(_, _, (_, n))| n).sum();
    assert!(
        local_entries >= 10,
        "{local_entries} local-variable entries"
    );
    assert!(
        before
            .iter()
            .any(|(_, d, _)| d.params.iter().any(Option::is_some))
    );
    // Each unedited method's debug_info_item, byte for byte (no id was
    // added, so every string and type index in it is the same).
    assert_eq!(before.len(), after.len());
    for ((name, d0, raw0), (name1, d1, raw1)) in before.iter().zip(&after) {
        assert_eq!(name, name1);
        assert_eq!(d0, d1, "{name}");
        assert!(!raw0.0.is_empty(), "{name} has debug info");
        assert_eq!(raw0, raw1, "{name}: the raw debug info differs");
    }
}

// ---- create ----

#[tokio::test]
async fn key_created_only_after_confirm() {
    let env = env();
    let id = open(&env, &base_apk(), 1).await;
    build_ok(&env, id, 2).await;
    // No key and no confirm: Create is refused and makes no key.
    let u = ask(&env, PatchCommand::Create { id, request: 3 }, 3).await;
    assert_eq!(failed_title(&u), NO_KEY);
    assert!(env.core.keys.get(APK_SIGNING_ACCOUNT).unwrap().is_none());
    assert!(names(&env.core.paths.patched).is_empty());
    // CreateKey is the confirm's answer.
    let u = ask(&env, PatchCommand::CreateKey, 0).await;
    assert!(matches!(u, PatchUpdate::Key { present: true }), "{u:?}");
    assert!(env.core.keys.get(APK_SIGNING_ACCOUNT).unwrap().is_some());
    let u = ask(&env, PatchCommand::Create { id, request: 4 }, 4).await;
    let PatchUpdate::Created(path) = u else {
        panic!("not created: {u:?}")
    };
    assert_eq!(path.parent().unwrap(), env.core.paths.patched);
    let name = path.file_name().unwrap().to_str().unwrap().to_owned();
    assert!(
        name.starts_with("com.a-7-") && name.ends_with(".apk"),
        "{name}"
    );
    let v = aemu_apk::verify_apk(&path).unwrap();
    let cert = signing_cert_der(&env.core.paths.signing.join(CERT_FILE)).unwrap();
    assert_eq!(v.cert_sha256, crate::view::sha256_hex(&cert));
    // The patched DEX carries the edit; everything else is unchanged.
    let out = entries(&path);
    let input = entries(&env.dir.path().join("in-1.apk"));
    assert_eq!(out.len(), input.len());
    for ((n1, b1), (n2, b2)) in out.iter().zip(&input) {
        assert_eq!(n1, n2);
        if n1 == "classes.dex" {
            assert_ne!(b1, b2);
        } else {
            assert_eq!(b1, b2, "{n1}");
        }
    }
    // A second CreateKey keeps the first key.
    let u = ask(&env, PatchCommand::CreateKey, 0).await;
    assert!(matches!(u, PatchUpdate::Failed(_)), "{u:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn patched_folder_0700_file_0600() {
    let env = env();
    assert_eq!(mode(&env.core.paths.patched), 0o700);
    assert_eq!(mode(&env.core.paths.signing), 0o700);
    let id = open(&env, &base_apk(), 1).await;
    build_ok(&env, id, 2).await;
    let _ = ask(&env, PatchCommand::CreateKey, 0).await;
    let PatchUpdate::Created(path) = ask(&env, PatchCommand::Create { id, request: 3 }, 3).await
    else {
        panic!("not created")
    };
    assert_eq!(mode(&env.core.paths.patched), 0o700);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&env.core.paths.signing.join(CERT_FILE)), 0o600);
    // No work folder is left in <data>/tmp.
    let tmp = crate::tools::copies_dir(&env.core.paths.root);
    assert!(
        !names(&tmp).iter().any(|n| n.starts_with(WORK_PREFIX)),
        "{:?}",
        names(&tmp)
    );
}

#[tokio::test]
async fn session_copy_never_changed() {
    let env = env();
    let id = open(&env, &base_apk(), 1).await;
    let ps = crate::workbench::patch_session(&env.core, id).unwrap();
    let copies = ps.apk_paths();
    let before: Vec<String> = copies.iter().map(|p| sha(p)).collect();
    let input = env.dir.path().join("in-1.apk");
    let input_sha = sha(&input);
    build_ok(&env, id, 2).await;
    let _ = ask(&env, PatchCommand::CreateKey, 0).await;
    let u = ask(&env, PatchCommand::Create { id, request: 3 }, 3).await;
    assert!(matches!(u, PatchUpdate::Created(_)), "{u:?}");
    let after: Vec<String> = copies.iter().map(|p| sha(p)).collect();
    assert_eq!(before, after);
    assert_eq!(sha(&input), input_sha);
}

#[test]
fn splits_resigned_unchanged_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_key(dir.path());
    let (patched, work) = (dir.path().join("patched"), dir.path().join("tmp"));
    let base = dir.path().join("base.apk");
    let (s1, s2) = (dir.path().join("s1.apk"), dir.path().join("s2.apk"));
    std::fs::write(&base, base_apk()).unwrap();
    std::fs::write(&s1, split_apk("config.arm64_v8a")).unwrap();
    std::fs::write(&s2, split_apk("config.en")).unwrap();
    let new_dex = b"new dex bytes".to_vec();
    let finals = write_patched(
        &patched,
        &work,
        "com.a-7-20261221T090507",
        &key,
        vec![
            (base.clone(), vec![("classes.dex".into(), new_dex.clone())]),
            (s1.clone(), vec![]),
            (s2.clone(), vec![]),
        ],
        &aemu_apk::verify_apk,
    )
    .unwrap();
    assert_eq!(
        names(&patched),
        [
            "com.a-7-20261221T090507-split1.apk",
            "com.a-7-20261221T090507-split2.apk",
            "com.a-7-20261221T090507.apk",
        ]
    );
    assert_eq!(finals[0], patched.join("com.a-7-20261221T090507.apk"));
    let certs: Vec<String> = finals
        .iter()
        .map(|p| aemu_apk::verify_apk(p).unwrap().cert_sha256)
        .collect();
    assert!(
        certs
            .iter()
            .all(|c| *c == crate::view::sha256_hex(&key.cert))
    );
    assert_eq!(entries(&finals[1]), entries(&s1));
    assert_eq!(entries(&finals[2]), entries(&s2));
    let b = entries(&finals[0]);
    assert!(b.contains(&("classes.dex".to_owned(), new_dex)));
    // The inputs are untouched, and the work folder is gone.
    assert_eq!(std::fs::read(&s1).unwrap(), split_apk("config.arm64_v8a"));
    assert!(names(&work).is_empty(), "{:?}", names(&work));
}

/// `bytes` with its central directory's first record's sizes set to the
/// ZIP64 marker.
fn as_zip64(mut bytes: Vec<u8>) -> Vec<u8> {
    let at = bytes
        .windows(4)
        .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
        .unwrap();
    for b in &mut bytes[at + 20..at + 28] {
        *b = 0xff;
    }
    bytes
}

#[test]
fn zip64_split_refuses_whole_patch_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_key(dir.path());
    let (patched, work) = (dir.path().join("patched"), dir.path().join("tmp"));
    let base = dir.path().join("base.apk");
    let s1 = dir.path().join("s1.apk");
    std::fs::write(&base, base_apk()).unwrap();
    std::fs::write(&s1, as_zip64(split_apk("config.en"))).unwrap();
    let e = write_patched(
        &patched,
        &work,
        "com.a-7-20261221T090507",
        &key,
        vec![
            (base, vec![("classes.dex".into(), b"x".to_vec())]),
            (s1, vec![]),
        ],
        &aemu_apk::verify_apk,
    )
    .unwrap_err();
    assert_eq!(e.title, "Too large to repack", "{e:?}");
    assert!(e.details.contains("ZIP64"), "{e:?}");
    assert!(names(&patched).is_empty(), "{:?}", names(&patched));
    assert!(names(&work).is_empty(), "{:?}", names(&work));
}

#[test]
fn sign_writes_tmp_and_renames_only_after_verify() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_key(dir.path());
    let (patched, work) = (dir.path().join("patched"), dir.path().join("tmp"));
    std::fs::create_dir_all(&patched).unwrap();
    let base = dir.path().join("base.apk");
    std::fs::write(&base, base_apk()).unwrap();
    let stem = "com.a-7-20261221T090507";
    // A stale `.tmp` from a crash is replaced (`sign_apk` never
    // overwrites).
    let stale = patched.join(format!("{stem}.apk.tmp"));
    std::fs::write(&stale, b"stale").unwrap();
    let seen = std::sync::Mutex::new(Vec::new());
    let checked = |p: &Path| {
        assert!(p.to_str().unwrap().ends_with(".apk.tmp"), "{p:?}");
        assert!(!patched.join(format!("{stem}.apk")).exists());
        seen.lock().unwrap().push(p.to_path_buf());
        aemu_apk::verify_apk(p)
    };
    let inputs = || vec![(base.clone(), vec![("classes.dex".into(), b"x".to_vec())])];
    let finals = write_patched(&patched, &work, stem, &key, inputs(), &checked).unwrap();
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&stale));
    assert_eq!(names(&patched), [format!("{stem}.apk")]);
    assert!(aemu_apk::verify_apk(&finals[0]).is_ok());
    // A failed check writes nothing.
    let stem2 = "com.a-7-20261221T090508";
    let refuse = |_: &Path| Err(VerifyError::NotSigned);
    let e = write_patched(&patched, &work, stem2, &key, inputs(), &refuse).unwrap_err();
    assert_eq!(e.title, "The patched APK didn't pass its signature check");
    assert_eq!(names(&patched), [format!("{stem}.apk")]);
    // A file whose signer isn't our certificate is refused too.
    let e = write_patched(&patched, &work, stem2, &key, inputs(), &|p: &Path| {
        let mut v = aemu_apk::verify_apk(p)?;
        v.cert_sha256 = "00".repeat(32);
        Ok(v)
    })
    .unwrap_err();
    assert!(e.next_step.contains("Nothing was written"), "{e:?}");
    assert_eq!(names(&patched), [format!("{stem}.apk")]);
    // A final name already taken is never overwritten.
    let e =
        write_patched(&patched, &work, stem, &key, inputs(), &aemu_apk::verify_apk).unwrap_err();
    assert!(e.title.contains("exists already"), "{e:?}");
}

#[test]
fn names_and_confirms() {
    assert_eq!(
        patched_name(
            "com.a",
            42,
            time::macros::datetime!(2026-12-21 10:05:07 +01:00)
        ),
        "com.a-42-20261221T090507.apk"
    );
    assert_eq!(
        create_confirm(
            "com.a",
            Path::new("/d/patched/com.a-42-20261221T090507.apk")
        ),
        "Write a patched copy of `com.a` signed with your local debug key to `/d/patched/com.a-42-20261221T090507.apk`? The original is kept."
    );
}

// ---- the folder ----

#[test]
fn never_cleaned_automatically() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    paths.ensure_dirs().unwrap();
    let d = &paths.patched;
    for n in [
        "com.a-1-20200101T000000.apk",
        "com.a-1-20200101T000000.apk.tmp",
        "notes.txt.tmp",
        "other.tmp",
    ] {
        std::fs::write(d.join(n), b"x").unwrap();
    }
    let later = SystemTime::now() + Duration::from_secs(365 * 24 * 3600);
    // Fresh `.tmp`s may be a signing in progress.
    sweep_patched_at(d, SystemTime::now());
    assert_eq!(names(d).len(), 4);
    sweep_patched_at(d, later);
    assert_eq!(
        names(d),
        ["com.a-1-20200101T000000.apk", "notes.txt.tmp", "other.tmp"]
    );
    // The start-up sweep of <data>/tmp never reaches <data>/patched.
    assert!(swept_prefix_is_ours());
    assert!(!d.starts_with(crate::tools::copies_dir(&paths.root)));
}

fn swept_prefix_is_ours() -> bool {
    crate::sweep::swept_prefixes().contains(&WORK_PREFIX)
}

#[tokio::test]
async fn list_delete_and_reveal_stay_in_the_folder() {
    let env = env();
    let d = env.core.paths.patched.clone();
    std::fs::write(d.join("b.apk"), b"12345").unwrap();
    std::fs::write(d.join("a.apk"), b"12").unwrap();
    std::fs::write(d.join("a.apk.tmp"), b"x").unwrap();
    std::fs::write(d.join(".hidden.apk"), b"x").unwrap();
    let outside = env.dir.path().join("c.apk");
    std::fs::write(&outside, b"x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, d.join("link.apk")).unwrap();
    let list = |u: PatchUpdate| match u {
        PatchUpdate::List { files, total } => (files, total),
        other => panic!("not a list: {other:?}"),
    };
    let (files, total) = list(ask(&env, PatchCommand::List, 0).await);
    assert_eq!(files, [(d.join("a.apk"), 2), (d.join("b.apk"), 5)]);
    assert_eq!(total, 7);
    // Outside the folder, a link, a hidden or temporary file: refused.
    for p in [
        outside.clone(),
        d.join("link.apk"),
        d.join(".hidden.apk"),
        d.join("a.apk.tmp"),
        d.join("sub/../a.apk.tmp"),
    ] {
        let u = ask(&env, PatchCommand::Delete(p.clone()), 0).await;
        assert_eq!(failed_title(&u), "That isn't a patched APK", "{p:?}");
    }
    assert!(outside.exists());
    let (files, _) = list(ask(&env, PatchCommand::Delete(d.join("a.apk")), 0).await);
    assert_eq!(files, [(d.join("b.apk"), 5)]);
    let u = ask(&env, PatchCommand::Reveal(outside), 0).await;
    assert_eq!(failed_title(&u), "That isn't a patched APK");
}

#[test]
fn install_finds_splits_beside_base() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for n in [
        "com.a-7-20261221T090507.apk",
        "com.a-7-20261221T090507-split1.apk",
        "com.a-7-20261221T090507-split2.apk",
        "com.a-7-20261221T090507-split4.apk",
        "com.a-7-20261221T090508-split1.apk",
    ] {
        std::fs::write(d.join(n), b"x").unwrap();
    }
    let set = patched_set(d, &d.join("com.a-7-20261221T090507.apk")).unwrap();
    assert_eq!(
        set,
        [
            d.join("com.a-7-20261221T090507.apk"),
            d.join("com.a-7-20261221T090507-split1.apk"),
            d.join("com.a-7-20261221T090507-split2.apk"),
        ]
    );
    // A split is not a base.
    assert!(patched_set(d, &d.join("com.a-7-20261221T090507-split1.apk")).is_err());
    // A split link is never followed.
    #[cfg(unix)]
    {
        std::fs::remove_file(d.join("com.a-7-20261221T090507-split2.apk")).unwrap();
        std::os::unix::fs::symlink(
            d.join("com.a-7-20261221T090508-split1.apk"),
            d.join("com.a-7-20261221T090507-split2.apk"),
        )
        .unwrap();
        let set = patched_set(d, &d.join("com.a-7-20261221T090507.apk")).unwrap();
        assert_eq!(set.len(), 2);
    }
}

#[tokio::test]
async fn delete_of_a_base_removes_its_splits() {
    let env = env();
    let d = env.core.paths.patched.clone();
    let stem = "com.a-7-20261221T090507";
    for n in [
        format!("{stem}.apk"),
        format!("{stem}-split1.apk"),
        format!("{stem}-split2.apk"),
        "com.a-7-20261221T090508.apk".to_owned(),
    ] {
        std::fs::write(d.join(n), b"x").unwrap();
    }
    let u = ask(&env, PatchCommand::Delete(d.join(format!("{stem}.apk"))), 0).await;
    let PatchUpdate::List { files, .. } = u else {
        panic!("not a list: {u:?}")
    };
    assert_eq!(files, [(d.join("com.a-7-20261221T090508.apk"), 1)]);
}

#[test]
fn install_set_must_be_signed_with_the_local_key() {
    let dir = tempfile::tempdir().unwrap();
    let key = test_key(dir.path());
    let other = test_key(&dir.path().join("other"));
    let (patched, work) = (dir.path().join("patched"), dir.path().join("tmp"));
    let base = dir.path().join("base.apk");
    std::fs::write(&base, base_apk()).unwrap();
    let finals = write_patched(
        &patched,
        &work,
        "com.a-7-20261221T090507",
        &other,
        vec![(base, vec![])],
        &aemu_apk::verify_apk,
    )
    .unwrap();
    let local = crate::view::sha256_hex(&key.cert);
    let e = read_set(&patched, &finals[0], &local).unwrap_err();
    assert_eq!(e.title, NOT_LOCAL_KEY, "{e:?}");
    let ours = crate::view::sha256_hex(&other.cert);
    let (set, package, version) = read_set(&patched, &finals[0], &ours).unwrap();
    assert_eq!((set.len(), package.as_str(), version), (1, "com.a", 7));
}

// ---- install ----

fn fresh_dir(parent: &Path, name: &str) -> PathBuf {
    let d = parent.join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A device's adb calls, each split back into its words, `-P <port>`
/// dropped.
fn calls(log: &Path) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let words = aemu_testkit::scripts::argv_words(log);
    let mut i = 0;
    while i < words.len() {
        if words[i] == "-P" {
            out.push(Vec::new());
            i += 2;
            continue;
        }
        if let Some(c) = out.last_mut() {
            let w = &words[i];
            let bare = w
                .strip_prefix('\'')
                .and_then(|w| w.strip_suffix('\''))
                .unwrap_or(w);
            c.push(bare.to_owned());
        }
        i += 1;
    }
    out
}

#[cfg(unix)]
#[tokio::test]
async fn install_commands_exact_no_r_no_d() {
    use aemu_testkit::scripts::{AdbRule, DUMPSYS_PACKAGE_API34, scripted_adb};
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = scripted_adb(
        dir.path(),
        &[
            AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", DUMPSYS_PACKAGE_API34),
            AdbRule::ok("*\"'pm' 'uninstall' 'com.a'\"*", "Success\n"),
            AdbRule::ok("*install*", "Performing Streamed Install\nSuccess\n"),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    let base = PathBuf::from("/p/com.a-7-20261221T090507.apk");
    install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        7,
        std::slice::from_ref(&base),
        Some(&installed(7)),
        false,
    )
    .await
    .unwrap();
    let c = calls(&log);
    assert_eq!(c.len(), 3, "{c:?}");
    assert_eq!(
        c[0],
        [
            "-s",
            "emulator-5554",
            "exec-out",
            "dumpsys",
            "package",
            "com.a"
        ]
    );
    assert_eq!(
        c[1],
        ["-s", "emulator-5554", "shell", "pm", "uninstall", "com.a"]
    );
    assert_eq!(
        c[2],
        [
            "-s",
            "emulator-5554",
            "install",
            "-t",
            "/p/com.a-7-20261221T090507.apk"
        ]
    );
    for call in &c {
        assert!(!call.iter().any(|w| w == "-r" || w == "-d"), "{call:?}");
    }
    // With splits: install-multiple, base first.
    std::fs::write(&log, "").unwrap();
    let split = PathBuf::from("/p/com.a-7-20261221T090507-split1.apk");
    install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        7,
        &[base.clone(), split],
        Some(&installed(7)),
        false,
    )
    .await
    .unwrap();
    let c = calls(&log);
    assert_eq!(c.len(), 3, "{c:?}");
    assert_eq!(
        c[2],
        [
            "-s",
            "emulator-5554",
            "install-multiple",
            "-t",
            "/p/com.a-7-20261221T090507.apk",
            "/p/com.a-7-20261221T090507-split1.apk"
        ]
    );
    // Not installed: no uninstall.
    let (bin, log) = scripted_adb(
        &fresh_dir(dir.path(), "none"),
        &[
            AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", "Packages:\n"),
            AdbRule::ok("*install*", "Success\n"),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        7,
        std::slice::from_ref(&base),
        None,
        false,
    )
    .await
    .unwrap();
    let c = calls(&log);
    assert_eq!(c.len(), 2, "{c:?}");
    assert!(!c.iter().flatten().any(|w| w == "uninstall"));
    // An installed newer version needs the tick; nothing runs without it.
    let (bin, log) = scripted_adb(
        &fresh_dir(dir.path(), "newer"),
        &[
            AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", DUMPSYS_PACKAGE_API34),
            AdbRule::ok("*\"'pm' 'uninstall' 'com.a'\"*", "Success\n"),
            AdbRule::ok("*install*", "Success\n"),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    let e = install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        6,
        std::slice::from_ref(&base),
        Some(&installed(7)),
        false,
    )
    .await
    .unwrap_err();
    assert!(e.title.starts_with(INSTALLED_NEWER), "{e:?}");
    assert_eq!(calls(&log).len(), 1);
    install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        6,
        &[base],
        Some(&installed(7)),
        true,
    )
    .await
    .unwrap();
    assert_eq!(calls(&log).len(), 4);
}

#[cfg(unix)]
#[tokio::test]
async fn install_errors_mapped_as_install_apk() {
    use aemu_testkit::scripts::{AdbRule, scripted_adb};
    let dir = tempfile::tempdir().unwrap();
    let (bin, _log) = scripted_adb(
        dir.path(),
        &[
            AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", "Packages:\n"),
            AdbRule::ok(
                "*install*",
                "Failure [INSTALL_FAILED_OLDER_SDK: Requires newer sdk version #36]\n",
            )
            .exit(1),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    let base = PathBuf::from("/p/com.a-7-20261221T090507.apk");
    let e = install::install_on(&adb, "emulator-5554", "com.a", 7, &[base], None, false)
        .await
        .unwrap_err();
    let want =
        crate::tools::install_error("com.a-7-20261221T090507.apk", "INSTALL_FAILED_OLDER_SDK");
    assert_eq!(e, want);
    // A failed uninstall stops before the install.
    let (bin, log) = scripted_adb(
        &fresh_dir(dir.path(), "u"),
        &[
            AdbRule::ok(
                "*\"'dumpsys' 'package' 'com.a'\"*",
                aemu_testkit::scripts::DUMPSYS_PACKAGE_API34,
            ),
            AdbRule::ok(
                "*\"'pm' 'uninstall' 'com.a'\"*",
                "Failure [DELETE_FAILED_INTERNAL_ERROR]\n",
            ),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    let e = install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        7,
        &[PathBuf::from("/p/x.apk")],
        Some(&installed(7)),
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(e.title, "Couldn't uninstall com.a");
    assert!(e.details.contains("DELETE_FAILED_INTERNAL_ERROR"), "{e:?}");
    assert!(
        !calls(&log)
            .iter()
            .flatten()
            .any(|w| w.starts_with("install"))
    );
}

/// Fix round 1: the uninstall runs only when the confirm named it, and
/// the device still shows what the confirm showed.
#[cfg(unix)]
#[tokio::test]
async fn install_refused_when_app_changed_since_confirm() {
    use aemu_testkit::scripts::{AdbRule, DUMPSYS_PACKAGE_API34, scripted_adb};
    let dir = tempfile::tempdir().unwrap();
    let base = PathBuf::from("/p/com.a-7-20261221T090507.apk");
    let installed_v7 = [
        AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", DUMPSYS_PACKAGE_API34),
        AdbRule::ok("*\"'pm' 'uninstall' 'com.a'\"*", "Success\n"),
        AdbRule::ok("*install*", "Success\n"),
    ];
    // Confirmed as not installed (no data-loss sentence), installed now.
    for (name, rules, confirmed) in [
        ("was-none", installed_v7.to_vec(), None),
        ("other-version", installed_v7.to_vec(), Some(installed(5))),
        (
            "gone-now",
            vec![
                AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", "Packages:\n"),
                AdbRule::ok("*install*", "Success\n"),
            ],
            Some(installed(7)),
        ),
    ] {
        let (bin, log) = scripted_adb(&fresh_dir(dir.path(), name), &rules);
        let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
        let e = install::install_on(
            &adb,
            "emulator-5554",
            "com.a",
            7,
            std::slice::from_ref(&base),
            confirmed.as_ref(),
            true,
        )
        .await
        .unwrap_err();
        assert_eq!(e.title, install::APP_CHANGED, "{name}: {e:?}");
        let c = calls(&log);
        assert_eq!(c.len(), 1, "{name}: only the dumpsys read ran: {c:?}");
        assert!(!c.iter().flatten().any(|w| w == "uninstall"), "{name}");
    }
}

/// Final review item 6: the same version with other signers than the
/// confirm showed is refused before the uninstall.
#[cfg(unix)]
#[tokio::test]
async fn install_refused_when_signers_changed_since_confirm() {
    use aemu_testkit::scripts::{AdbRule, DUMPSYS_PACKAGE_API34, scripted_adb};
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = scripted_adb(
        dir.path(),
        &[
            AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", DUMPSYS_PACKAGE_API34),
            AdbRule::ok("*\"'pm' 'uninstall' 'com.a'\"*", "Success\n"),
            AdbRule::ok("*install*", "Success\n"),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    let mut confirmed = installed(7);
    confirmed.signers = vec!["0badc0de".into()];
    let e = install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        7,
        &[PathBuf::from("/p/com.a-7-20261221T090507.apk")],
        Some(&confirmed),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(e.title, install::APP_CHANGED);
    let c = calls(&log);
    assert!(!c.iter().flatten().any(|w| w == "uninstall"), "{c:?}");
}

/// Final review item 6: a confirm made for another package or patched
/// version than the set Install reads now is refused.
#[test]
fn install_refused_when_the_set_differs_from_the_confirm() {
    assert!(install::set_matches_confirm("com.a", 7, "com.a", 7).is_ok());
    for (pkg, v) in [("com.b", 7), ("com.a", 8)] {
        let e = install::set_matches_confirm(pkg, v, "com.a", 7).unwrap_err();
        assert_eq!(e.title, install::SET_CHANGED, "{pkg} {v}");
    }
}

/// The app as `DUMPSYS_PACKAGE_API34` shows it, with `version`.
fn installed(version: u64) -> install::Installed {
    let mut i = install::parse_installed(aemu_testkit::scripts::DUMPSYS_PACKAGE_API34).unwrap();
    i.version_code = version;
    i
}

/// Fix round 1: a failed install after the uninstall says the app and its
/// data are gone.
#[cfg(unix)]
#[tokio::test]
async fn failed_install_after_uninstall_says_the_app_is_gone() {
    use aemu_testkit::scripts::{AdbRule, DUMPSYS_PACKAGE_API34, scripted_adb};
    let dir = tempfile::tempdir().unwrap();
    let (bin, _log) = scripted_adb(
        dir.path(),
        &[
            AdbRule::ok("*\"'dumpsys' 'package' 'com.a'\"*", DUMPSYS_PACKAGE_API34),
            AdbRule::ok("*\"'pm' 'uninstall' 'com.a'\"*", "Success\n"),
            AdbRule::ok("*install*", "Failure [INSTALL_FAILED_OLDER_SDK]\n").exit(1),
        ],
    );
    let adb = aemu_adb::Adb::new(bin, 5137, vec![]);
    let e = install::install_on(
        &adb,
        "emulator-5554",
        "com.a",
        7,
        &[PathBuf::from("/p/com.a-7-20261221T090507.apk")],
        Some(&installed(7)),
        false,
    )
    .await
    .unwrap_err();
    assert_eq!(e.title, "Couldn't install com.a-7-20261221T090507.apk");
    assert!(e.next_step.starts_with(install::UNINSTALLED_NOTE), "{e:?}");
    assert!(e.next_step.contains("newer Android version"), "{e:?}");
}

fn avd(env: &Env, api: &str) -> String {
    let profile = aemu_avd::builtin_profiles()
        .into_iter()
        .find(|p| p.id == "pixel_9")
        .unwrap();
    let spec = aemu_avd::AvdSpec {
        display_name: "Phone".into(),
        kind: aemu_avd::DeviceKind::Research,
        api_level: api.into(),
        abi: "arm64-v8a".into(),
        ram_mb: profile.ram_mb,
        storage_gb: profile.storage_gb,
        cores: profile.cores,
        profile,
    };
    aemu_avd::create_avd(&env.core.paths.avd_home, &spec)
        .unwrap()
        .id
}

#[tokio::test]
async fn install_refused_below_api_24() {
    let env = env();
    let id = avd(&env, "23");
    let apk = env.core.paths.patched.join("com.a-7-20261221T090507.apk");
    for cmd in [
        PatchCommand::InstallFacts {
            device: id.clone(),
            apk: apk.clone(),
        },
        PatchCommand::Install {
            device: id.clone(),
            apk: apk.clone(),
            package: "com.a".into(),
            patched: 7,
            confirmed_installed: None,
            accept_older: true,
        },
    ] {
        let u = ask(&env, cmd, 0).await;
        assert_eq!(failed_title(&u), NEEDS_ANDROID_7);
    }
}

#[tokio::test]
async fn install_refused_when_device_stopped_between_confirm_and_run() {
    let env = env();
    let id = avd(&env, "34");
    let apk = env.core.paths.patched.join("com.a-7-20261221T090507.apk");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    std::mem::forget(rx);
    let mut live = crate::state::Live::new(crate::RunState::Running, "Phone".into(), tx);
    live.console_port = Some(5554);
    env.core.live().insert(id.clone(), live);
    // Running: the facts get past the device check (this test core has no
    // adb, which is the next step).
    let u = ask(
        &env,
        PatchCommand::InstallFacts {
            device: id.clone(),
            apk: apk.clone(),
        },
        0,
    )
    .await;
    assert_eq!(failed_title(&u), "adb isn't available");
    // Stopped after the confirm: Install checks again and refuses.
    env.core.live().remove(&id);
    let u = ask(
        &env,
        PatchCommand::Install {
            device: id.clone(),
            apk,
            package: "com.a".into(),
            patched: 7,
            confirmed_installed: None,
            accept_older: false,
        },
        0,
    )
    .await;
    assert_eq!(failed_title(&u), format!("{id} isn't running"));
}

// ---- the key stays out of everything shared ----

/// The text of `src` before its tests.
fn non_test(src: &str) -> &str {
    src.split("#[cfg(test)]").next().unwrap_or(src)
}

#[test]
fn key_in_no_workspace_export_or_mcp() {
    let sources = [
        ("workspace/mod.rs", include_str!("../workspace/mod.rs")),
        ("workspace/model.rs", include_str!("../workspace/model.rs")),
        ("workspace/store.rs", include_str!("../workspace/store.rs")),
        ("workspace/parts.rs", include_str!("../workspace/parts.rs")),
        (
            "workspace/bundle.rs",
            include_str!("../workspace/bundle.rs"),
        ),
        ("workspace/plan.rs", include_str!("../workspace/plan.rs")),
        (
            "workspace/reopen.rs",
            include_str!("../workspace/reopen.rs"),
        ),
        (
            "workspace/import.rs",
            include_str!("../workspace/import.rs"),
        ),
        ("ui_state.rs", include_str!("../ui_state.rs")),
        ("settings.rs", include_str!("../settings.rs")),
    ];
    for (name, src) in sources {
        let text = non_test(src);
        for needle in [
            APK_SIGNING_ACCOUNT,
            "APK_SIGNING_ACCOUNT",
            "signkey",
            "load_signing_key",
            "paths.signing",
            "patch::",
        ] {
            assert!(!text.contains(needle), "{name} mentions {needle}");
        }
    }
    // Only signkey.rs names the key's account.
    assert!(!non_test(include_str!("mod.rs")).contains("store.get("));
    assert!(!non_test(include_str!("install.rs")).contains("APK_SIGNING_ACCOUNT"));
}

// ---- Debug ----

#[test]
fn debug_shows_lengths_only() {
    let cmd = PatchCommand::Build {
        id: WorkbenchId(3),
        class: "Lsecret/Name;".into(),
        smali: "const-string v0, \"hunter2\"".into(),
        request: 9,
    };
    let text = format!("{cmd:?}");
    assert!(
        !text.contains("secret") && !text.contains("hunter2"),
        "{text}"
    );
    let up = PatchUpdate::Created(PathBuf::from("/private/place.apk"));
    assert!(!format!("{up:?}").contains("place"));
    let preview = BuildPreview {
        diff: vec![DiffLine {
            op: crate::diff::DiffOp::Added,
            a: None,
            b: Some(0),
        }],
        summary: ReplaceSummary::default(),
        old: "hunter2".into(),
        new: "hunter2".into(),
        too_different: false,
    };
    assert!(!format!("{preview:?}").contains("hunter2"));
    let facts = PatchUpdate::InstallFacts(InstallFacts {
        device: "dev".into(),
        apk: PathBuf::from("/x/hidden.apk"),
        package: "com.hidden".into(),
        patched: 7,
        splits: 0,
        installed: None,
        confirm: "hidden".into(),
        needs_tick: false,
    });
    assert!(!format!("{facts:?}").contains("hidden"));
}

#[tokio::test]
async fn export_certificate_writes_the_public_der() {
    let env = env();
    let dest = env.dir.path().join("cert.der");
    let u = ask(
        &env,
        PatchCommand::ExportCertificate { dest: dest.clone() },
        0,
    )
    .await;
    assert_eq!(failed_title(&u), NO_KEY);
    let _ = ask(&env, PatchCommand::CreateKey, 0).await;
    let u = ask(
        &env,
        PatchCommand::ExportCertificate { dest: dest.clone() },
        0,
    )
    .await;
    assert!(
        matches!(u, PatchUpdate::Exported(ref p) if *p == dest),
        "{u:?}"
    );
    let der = std::fs::read(&dest).unwrap();
    assert_eq!(
        der,
        signing_cert_der(&env.core.paths.signing.join(CERT_FILE)).unwrap()
    );
    assert!(!der.windows(11).any(|w| w == b"PRIVATE KEY"));
    // Replace makes a new certificate.
    let u = ask(&env, PatchCommand::ReplaceKey, 0).await;
    assert!(matches!(u, PatchUpdate::Key { present: true }), "{u:?}");
    assert_ne!(
        signing_cert_der(&env.core.paths.signing.join(CERT_FILE)).unwrap(),
        der
    );
}
