use super::*;
use crate::frida::runs::{self, RunKind};
use aemu_platform::{AppPaths, ensure_private_dir};
use aemu_testkit::scripts::{AdbRule, argv_words, scripted_adb};
use serde_json::json;

const DEV: &str = "dev_1";
const PKG: &str = "com.a";
const DIR: &str = "aemu-dex-ab12";

fn core_with_device() -> (tempfile::TempDir, SharedCore) {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    ensure_private_dir(&paths.tmp).unwrap();
    let (core, _events) = crate::test_core(paths);
    core.frida.devices().entry(DEV.to_owned()).or_default();
    (dir, core)
}

fn collector() -> DumpCollector {
    DumpCollector::new(PKG.into(), DIR.into())
}

fn file_dump(path: &str) -> Value {
    json!({ "d": "f", "p": path, "l": "dalvik.system.PathClassLoader", "s": ["a.B.c(B.java:1)"] })
}

fn memory_dump(n: u32, size: u64) -> Value {
    json!({ "d": "m", "n": n, "u": 0, "z": size, "l": "dalvik.system.InMemoryDexClassLoader", "s": [] })
}

/// A Target on a scripted adb answering `rules` (Research, root).
fn target(dir: &Path, rules: &[AdbRule]) -> (Target, PathBuf) {
    let (bin, log) = scripted_adb(dir, rules);
    (
        Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: aemu_avd::DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        },
        log,
    )
}

/// A pull rule: the device prints `body`, then the script argument
/// `offset` places after the script text (1 path, 2 package, 3 max, 4 ok,
/// 5 refused, 6 too big).
fn pull_rule(body: &str, marker: Option<usize>) -> AdbRule {
    let print = marker
        .map(|m| format!("eval \"m=\\${{$((_k + {}))}}\"; printf %s \"$m\"", m + 4))
        .unwrap_or_default();
    AdbRule::ok("*exec-out*aemu_inside*", "").then(&format!("{body}{print}"))
}

fn job(dir: &Path, limit: u64) -> PullJob {
    PullJob {
        index: 0,
        remote: "/data/data/com.a/files/x.dex".into(),
        package: PKG.into(),
        limit,
        dest: dir.join("d-0.dex"),
    }
}

fn plenty(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

#[test]
fn pull_only_inside_app_folders() {
    assert!(pullable_path("/data/data/com.a/files/x.dex", "com.a"));
    assert!(pullable_path(
        "/data/user/10/com.a/code_cache/y.jar",
        "com.a"
    ));
    assert!(!pullable_path("/data/data/com.b/x.dex", "com.a"));
    assert!(!pullable_path("/data/data/com.a/../com.b/x.dex", "com.a"));
    assert!(!pullable_path("/sdcard/x.dex", "com.a"));
    // The other places D6.2 names, and what stays out.
    assert!(pullable_path("/data/app/~~x==/com.a-1/base.apk", "com.a"));
    assert!(pullable_path("/data/local/tmp/p.dex", "com.a"));
    for refused in [
        "/data/data/com.a",
        "/data/data/com.a/",
        "/data/data/com.ab/x",
        "/data/data/com.a//x",
        "/data/data/com.a/./x",
        "/data/user/x/com.a/f",
        "/data/user//com.a/f",
        "/data/user/0/com.b/files/com.a/x",
        "/data/local/tmp/aemu-frida/17.32.1/aemu-fs",
        "/data/local/tmp/",
        "data/data/com.a/x",
        "/data/data/com.a/x\n",
        "/data/system/x",
    ] {
        assert!(!pullable_path(refused, "com.a"), "{refused}");
    }
    assert!(!pullable_path("/data/data/x;y/z", "x;y"));
}

#[test]
fn memory_dump_names_from_nonce_and_counter_only() {
    assert_eq!(
        memory_dump_path("/data/user/0/com.a", "ab12", 3),
        "/data/user/0/com.a/cache/aemu-dex-ab12/d-3.dex"
    );
    assert!(!is_memory_dump_path(
        "/data/user/0/com.a/cache/aemu-dex-ab12/../x",
        "/data/user/0/com.a",
        "ab12"
    ));
    assert!(is_memory_dump_path(
        "/data/user/0/com.a/cache/aemu-dex-ab12/d-3.dex",
        "/data/user/0/com.a",
        "ab12"
    ));
    for odd in [
        "/data/user/0/com.a/cache/aemu-dex-ab12/d-03.dex",
        "/data/user/0/com.a/cache/aemu-dex-ab12/d-+3.dex",
        "/data/user/0/com.a/cache/aemu-dex-ab12/d-3.dex/x",
        "/data/user/0/com.a/cache/aemu-dex-ab13/d-3.dex",
        "/data/user/0/com.a/cache/aemu-dex-ab12/d-99999999999.dex",
    ] {
        assert!(
            !is_memory_dump_path(odd, "/data/user/0/com.a", "ab12"),
            "{odd}"
        );
    }
    let nonce = RunNonce::new_random().unwrap();
    assert_eq!(
        dump_dir_name(&nonce),
        format!("aemu-dex-{}", nonce.expose())
    );
    assert!(aemu_adb::is_dex_dir_name(&dump_dir_name(&nonce)));
}

#[test]
fn rows_take_their_state_from_where_the_file_is() {
    let mut c = collector();
    c.payload(file_dump("/data/data/com.a/files/x.dex"));
    c.payload(file_dump("/system/framework/x.jar"));
    c.payload(file_dump("/data/data/com.a/files/\u{1b}[31m.dex"));
    c.payload(json!({ "d": "f", "long": 1, "l": "L" }));
    c.payload(memory_dump(0, 100));
    c.payload(json!({ "d": "m", "n": 1, "u": 0, "z": 5, "l": "L", "s": [], "e": "space" }));
    let b = c.take();
    let states: Vec<_> = b.rows.iter().map(|r| r.state.clone()).collect();
    assert_eq!(
        states,
        [
            DumpState::Pulling,
            DumpState::Outside,
            DumpState::Failed(PATH_NOT_PLAIN.into()),
            DumpState::Failed(PATH_UNREADABLE.into()),
            DumpState::Pulling,
            DumpState::Failed(DEVICE_SPACE.into()),
        ]
    );
    // Plain text only, the path as shown.
    match &b.rows[2].source {
        DumpSource::File { path, .. } => {
            assert_eq!(aemu_adb::sanitize_line(path, false), *path);
            assert!(!path.contains('\u{1b}'));
        }
        DumpSource::Memory { .. } => panic!("a file"),
    }
    assert_eq!(b.rows[4].source, DumpSource::Memory { n: 0 });
    assert_eq!(b.rows[4].size, 100);
    assert_eq!(b.user, Some(0));
    assert_eq!(b.lost, 0);
}

#[test]
fn seventeenth_dump_refused() {
    let mut c = collector();
    for i in 0..17 {
        c.payload(file_dump(&format!("/data/data/com.a/files/{i}.dex")));
    }
    c.payload(json!({ "refused": 3 }));
    let b = c.take();
    assert_eq!(b.rows.len(), MAX_DUMPS_PER_RUN);
    assert_eq!(MAX_DUMPS_PER_RUN, 16);
    assert_eq!(b.refused, 4, "the 17th here and 3 the script refused");
    // The store never lists more either, and says Partial.
    let mut store = DumpStore::default();
    let run = RunId(7);
    store.add(run, PKG, DIR, b);
    let mut more = collector();
    more.payload(file_dump("/data/data/com.a/files/x.dex"));
    store.add(run, PKG, DIR, more.take());
    assert_eq!(store.rows(run).len(), 16);
    assert_eq!(store.meta(run).refused, 5);
    assert!(store.meta(run).partial());
}

#[test]
fn over_512_mib_refused() {
    assert_eq!(MAX_DUMP_BYTES_PER_RUN, 512 << 20);
    let mut c = collector();
    for n in 0..4 {
        c.payload(memory_dump(n, 128 << 20));
    }
    c.payload(memory_dump(4, 1));
    c.payload(memory_dump(5, (128 << 20) + 1));
    let states: Vec<_> = c.take().rows.into_iter().map(|r| r.state).collect();
    assert!(states[..4].iter().all(|s| *s == DumpState::Pulling));
    assert_eq!(states[4], DumpState::Failed(DUMP_OVER_RUN.into()));
    assert_eq!(states[5], DumpState::Failed(DUMP_TOO_BIG.into()));
    // A file's copy gets what is left of the run's 512 MiB.
    assert_eq!(pull_limit(500 << 20), 12 << 20);
    assert_eq!(pull_limit(512 << 20), 0);
    assert_eq!(pull_limit(u64::MAX), 0);
    let mut r = run_dumps(vec![row_pulled(512 << 20, "aa"), row_waiting()]);
    r.host = None;
    let (_dir, core) = core_with_device();
    core.frida
        .devices()
        .get_mut(DEV)
        .unwrap()
        .dumps
        .runs
        .insert(RunId(1), r);
    assert!(matches!(next_job(&core, DEV, RunId(1)), Some(Err(()))));
    assert_eq!(
        dumps(&core, DEV, RunId(1))[1].state,
        DumpState::Failed(DUMP_OVER_RUN.into())
    );
}

#[test]
fn pull_capped_at_128_mib() {
    assert_eq!(aemu_apk::MAX_DEX_BYTES, 128 << 20);
    assert_eq!(pull_limit(0), 128 << 20);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    // The device sends more than the cap: nothing is kept.
    let (t, _log) = target(
        dir.path(),
        &[pull_rule("head -c 5000 /dev/zero; ", Some(1))],
    );
    let j = job(dir.path(), 1000);
    let r = rt.block_on(pull_one(&t, &j, &plenty));
    assert_eq!(r, Err(DUMP_TOO_BIG.to_owned()));
    assert!(!j.dest.exists());
    // The device's own size check said it is over.
    let (t, log) = target(dir.path(), &[pull_rule("", Some(6))]);
    let r = rt.block_on(pull_one(&t, &j, &plenty));
    assert_eq!(r, Err(DUMP_TOO_BIG.to_owned()));
    assert!(!j.dest.exists());
    // The cap goes to the device script as its third argument.
    let words = argv_words(&log);
    let at = words
        .iter()
        .position(|w| w == "'/data/data/com.a/files/x.dex'")
        .unwrap();
    assert_eq!(words[at + 2], "'1000'");
}

#[test]
fn a_whole_copy_is_kept_owner_only_with_its_hash() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (t, _) = target(dir.path(), &[pull_rule("printf 'dex\\n035'; ", Some(4))]);
    let j = job(dir.path(), 1000);
    let (size, sha) = rt.block_on(pull_one(&t, &j, &plenty)).unwrap();
    assert_eq!(size, 7);
    assert_eq!(std::fs::read(&j.dest).unwrap(), b"dex\n035");
    assert_eq!(sha.len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&j.dest).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Refused on the device, or no success marker: nothing is kept.
    std::fs::remove_file(&j.dest).unwrap();
    let (t, _) = target(dir.path(), &[pull_rule("", Some(5))]);
    assert_eq!(
        rt.block_on(pull_one(&t, &j, &plenty)),
        Err(REFUSED.to_owned())
    );
    assert!(!j.dest.exists());
    let (t, _) = target(dir.path(), &[pull_rule("printf 'sh: error'; ", None)]);
    assert_eq!(
        rt.block_on(pull_one(&t, &j, &plenty)),
        Err(COPY_FAILED.to_owned())
    );
    assert!(!j.dest.exists());
    // Never without root.
    let (mut t, log) = target(dir.path(), &[pull_rule("", Some(4))]);
    std::fs::write(&log, "").unwrap();
    t.root = false;
    assert_eq!(
        rt.block_on(pull_one(&t, &j, &plenty)),
        Err(NEEDS_ROOT.to_owned())
    );
    assert!(argv_words(&log).is_empty());
}

#[test]
fn free_space_checked_both_sides() {
    // This computer: before anything is asked of the device.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (t, log) = target(dir.path(), &[pull_rule("", Some(4))]);
    let j = job(dir.path(), 1000);
    let low = |_: &Path| -> std::io::Result<u64> { Ok(aemu_platform::MIN_FREE_DISK) };
    assert_eq!(
        rt.block_on(pull_one(&t, &j, &low)),
        Err(HOST_SPACE.to_owned())
    );
    let unknown = |_: &Path| -> std::io::Result<u64> { Err(std::io::Error::other("x")) };
    assert_eq!(
        rt.block_on(pull_one(&t, &j, &unknown)),
        Err(HOST_SPACE.to_owned())
    );
    assert!(argv_words(&log).is_empty());
    assert!(!j.dest.exists());
    // The device: the script checks its free space before it writes a
    // buffer, and the row says so.
    let js = include_str!("../../../../aemu-frida/js/inspect/dexdump.js");
    let check = js
        .find("use('android.os.StatFs').$new(where.dir).getAvailableBytes()")
        .unwrap();
    let write = js.find("Os.open(where.dir + '/d-' + n + '.dex'").unwrap();
    assert!(check < write);
    assert!(js.contains("if (free < size + SPARE) {\n    return 'space';"));
    let mut c = collector();
    c.payload(json!({ "d": "m", "n": 0, "u": 0, "z": 9, "l": "L", "e": "space" }));
    assert_eq!(
        c.take().rows[0].state,
        DumpState::Failed(DEVICE_SPACE.into())
    );
}

fn row_waiting() -> DumpRow {
    DumpRow {
        source: DumpSource::File {
            path: "/data/data/com.a/files/x.dex".into(),
            loader: "L".into(),
        },
        size: 0,
        sha256: String::new(),
        at_ms: 0,
        stack: vec![],
        state: DumpState::Pulling,
        checked: None,
    }
}

fn row_pulled(size: u64, sha: &str) -> DumpRow {
    DumpRow {
        size,
        sha256: sha.into(),
        state: DumpState::Pulled(PathBuf::from("/nowhere/d-0.dex")),
        ..row_waiting()
    }
}

fn run_dumps(rows: Vec<DumpRow>) -> RunDumps {
    RunDumps {
        package: PKG.into(),
        dir: DIR.into(),
        user: Some(0),
        rows,
        meta: DumpMeta::default(),
        worker: false,
        host: None,
    }
}

#[test]
fn duplicates_by_sha256_listed_once() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("d-0.dex");
    let second = dir.path().join("d-1.dex");
    std::fs::write(&first, b"dex").unwrap();
    std::fs::write(&second, b"dex").unwrap();
    let mut r = run_dumps(vec![row_waiting(), row_waiting(), row_waiting()]);
    apply_pull(&mut r, 0, &first, Ok((3, "ab".into())));
    apply_pull(&mut r, 1, &second, Ok((3, "ab".into())));
    apply_pull(&mut r, 2, &dir.path().join("d-2.dex"), Ok((3, "cd".into())));
    assert_eq!(r.rows[0].state, DumpState::Pulled(first.clone()));
    assert_eq!(r.rows[1].state, DumpState::Duplicate);
    assert!(first.exists() && !second.exists(), "one copy of each file");
    let pulled: Vec<_> = r
        .rows
        .iter()
        .filter(|row| matches!(row.state, DumpState::Pulled(_)))
        .map(|row| row.sha256.as_str())
        .collect();
    assert_eq!(pulled, ["ab", "cd"]);
    assert_eq!(r.meta.bytes, 6);
}

#[test]
fn pulled_copies_are_checked_with_the_dex_model() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("d-0.dex");
    std::fs::write(&good, aemu_apk::testdex::DexSpec::default().write()).unwrap();
    let bad = dir.path().join("d-1.dex");
    std::fs::write(&bad, b"dex\n035\0cut short").unwrap();
    let mut r = run_dumps(vec![row_waiting(), row_waiting(), row_waiting()]);
    apply_pull(&mut r, 0, &good, Ok((9, "aa".into())));
    apply_pull(&mut r, 1, &bad, Ok((9, "bb".into())));
    // Copied but not checked yet.
    assert_eq!(r.rows[0].checked, None);
    assert_eq!(r.rows[1].checked, None);
    apply_check(&mut r, 0, &good, crate::workbench::check_dump(&good));
    apply_check(&mut r, 1, &bad, crate::workbench::check_dump(&bad));
    assert_eq!(r.rows[0].checked, Some(Ok(crate::workbench::DumpKind::Dex)));
    assert!(
        matches!(&r.rows[1].checked, Some(Err(why)) if why.starts_with("Not a DEX we can read: ")),
        "{:?}",
        r.rows[1].checked
    );
    // A check of a file the row doesn't hold (any more) is dropped.
    apply_check(&mut r, 2, &good, Ok(crate::workbench::DumpKind::Dex));
    assert_eq!(r.rows[2].checked, None);
    apply_check(&mut r, 0, &bad, Err("Not a DEX we can read: x".into()));
    assert_eq!(r.rows[0].checked, Some(Ok(crate::workbench::DumpKind::Dex)));
    // The reason stays out of Debug.
    let shown = format!("{:?}", r.rows[1]);
    assert!(!shown.contains("Not a DEX"), "{shown}");
}

#[tokio::test]
async fn folder_removed_at_run_end_and_swept_at_device_up() {
    let (dir, core) = core_with_device();
    let (t, log) = target(
        dir.path(),
        &[
            // (A rule's glob is a `case` pattern: `?` for each space.)
            AdbRule::ok("*aemu-frida?run?list*", "end\n"),
            AdbRule::ok("*Stops?the?frida-server*", "pid none\nend\n"),
            AdbRule::ok("*aemu-dex-*", "ok\n"),
        ],
    );
    // The run's end: its folder, by the app and the folder name only.
    let (run, _rx, _) =
        runs::reserve(&core, DEV, PKG, RunKind::DexDump { also: vec![] }, false).unwrap();
    run_ended(&core, DEV, run, &t, PKG, DIR).await;
    let words = argv_words(&log);
    let at = words
        .iter()
        .position(|w| w.contains("for d in /data/user/*/"))
        .expect("the remove script ran");
    assert_eq!(&words[at + 2..at + 4], ["'com.a'", "'aemu-dex-ab12'"]);
    assert!(words[at].starts_with("'case $1 in"));
    // The device-up clean-up sweeps what earlier runs left.
    std::fs::write(&log, "").unwrap();
    core.frida.devices().get_mut(DEV).unwrap().cleanup_due = true;
    crate::frida::cleanup_if_due(&core, DEV, &t).await.unwrap();
    let words = argv_words(&log);
    assert!(
        words
            .iter()
            .any(|w| w.contains("find /data/user/*/*/cache -maxdepth 1 -name")),
        "{words:?}"
    );
}

#[test]
fn stack_capped_at_16_frames() {
    let mut c = collector();
    let frames: Vec<String> = (0..40)
        .map(|i| format!("a.B.m{i}({})", "x".repeat(900)))
        .collect();
    c.payload(json!({ "d": "f", "p": "/data/data/com.a/x.dex", "l": "L", "s": frames }));
    c.payload(
        json!({ "d": "f", "p": "/data/data/com.a/y.dex", "l": "L", "s": ["a", "b"], "sm": 14 }),
    );
    let rows = c.take().rows;
    assert_eq!(rows[0].stack.len(), DUMP_STACK_FRAMES);
    assert_eq!(DUMP_STACK_FRAMES, 16);
    assert!(rows[0].stack.iter().all(|f| f.chars().count() <= 512));
    assert_eq!(rows[0].stack.last().unwrap(), "… 25 more frames");
    // Frames the script left out for the line's size are said.
    assert_eq!(rows[1].stack, ["a", "b", "… 14 more frames"]);
}

/// The top-level test module's start (as T14's scan, pre-flight #6 as
/// amended in its fix round).
const TEST_MODULE: &str = "\n#[cfg(test)]\nmod tests {";

fn before_test_module(text: &str) -> Option<&str> {
    text.find(TEST_MODULE).and_then(|at| text.get(..at))
}

#[test]
fn dump_list_memory_only() {
    let core_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![
        core_src.join("ui_state.rs"),
        core_src.join("traces.rs"),
        core_src.join("../../aemu-proxy/src/session.rs"),
    ];
    let mut ws: Vec<_> = std::fs::read_dir(core_src.join("workspace"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .collect();
    ws.sort();
    assert!(ws.len() >= 8, "{ws:?}");
    files.extend(ws);
    // The AI connection's tools (D20.7): dump lists are never answered.
    let mcp = core_src.join("mcp_tools.rs");
    assert!(mcp.exists(), "{} is missing", mcp.display());
    files.push(mcp);
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let scanned = before_test_module(&text)
            .unwrap_or_else(|| panic!("{} has no test module to cut at", file.display()));
        assert!(scanned.len() > 1000, "{} is too short", file.display());
        for banned in [
            "DumpRow",
            "DumpSource",
            "DumpState",
            "DumpMeta",
            "dump_meta",
        ] {
            assert!(
                !scanned.contains(banned),
                "{} names {banned}",
                file.display()
            );
        }
    }
    // Nothing of a dump is in a log line or a Debug.
    let row = DumpRow {
        stack: vec!["secret.Frame".into()],
        ..row_pulled(3, "abcd")
    };
    let shown = format!("{row:?} {:?}", DumpState::Failed("why".into()));
    assert!(!shown.contains("secret") && !shown.contains("nowhere") && !shown.contains("why"));
    assert!(!shown.contains("com.a") && !shown.contains("abcd"));
}

#[tokio::test]
async fn dump_list_goes_with_window_close_device_stop_and_quit() {
    let (dir, core) = core_with_device();
    let host = dir.path().join("host");
    std::fs::create_dir_all(&host).unwrap();
    // A run of the device (active) with one copied dump in `host`.
    let listed = |core: &SharedCore| {
        std::fs::create_dir_all(&host).unwrap();
        core.frida.devices().entry(DEV.to_owned()).or_default();
        let (run, _rx, _) =
            runs::reserve(core, DEV, PKG, RunKind::DexDump { also: vec![] }, false).unwrap();
        let mut r = run_dumps(vec![row_pulled(3, "ab")]);
        r.host = Some(HostDir(host.clone()));
        core.frida
            .devices()
            .get_mut(DEV)
            .unwrap()
            .dumps
            .runs
            .insert(run, r);
        assert_eq!(dumps(core, DEV, run).len(), 1);
        run
    };
    let gone = |core: &SharedCore, run: RunId| {
        let (core, host) = (core.clone(), host.clone());
        async move {
            for _ in 0..400 {
                if dumps(&core, DEV, run).is_empty() && !host.exists() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    };
    let run = listed(&core);
    crate::frida::window_closed(&core, DEV);
    assert!(gone(&core, run).await, "kept after the window closed");
    let run = listed(&core);
    crate::frida::off_bounded(&core, DEV).await;
    assert!(gone(&core, run).await, "kept after the device stopped");
    let run = listed(&core);
    crate::frida::device_gone(&core, DEV);
    assert!(gone(&core, run).await, "kept after the device exited");
    let run = listed(&core);
    crate::frida::quit(&core).await;
    assert!(gone(&core, run).await, "kept after quit");
}

#[test]
fn cut_and_over_cap_lines_mark_partial() {
    let (_dir, core) = core_with_device();
    let (run, _rx, _) =
        runs::reserve(&core, DEV, PKG, RunKind::DexDump { also: vec![] }, false).unwrap();
    let nonce = RunNonce::new_random().unwrap();
    let mode = InspectMode::for_run(&RunKind::DexDump { also: vec![] }, nonce.clone())
        .and_then(|m| m.with_handler(Handler::DexDump(Box::new(collector()))))
        .unwrap();
    let mut pump = runs::Pump::inspect(mode);
    let ours = |body: &str| {
        format!(
            r#"{{"type":"send","payload":{{"aemu":1,"kind":"payload","data":{body},"nonce":"{}"}}}}"#,
            nonce.expose()
        )
    };
    let whole = ours(&file_dump("/data/data/com.a/x.dex").to_string());
    assert!(pump.line(&core, DEV, run, &whole).is_none());
    let long = ours(&file_dump(&format!("/data/data/com.a/{}", "x".repeat(5000))).to_string());
    let cut = format!("{}…", &long[..aemu_adb::MAX_LINE_BYTES]);
    assert!(pump.line(&core, DEV, run, &cut).is_none());
    let huge = ours(&file_dump(&"x".repeat(aemu_frida::MAX_LINE)).to_string());
    assert!(pump.line(&core, DEV, run, &huge).is_none());
    // An unreadable payload counts too.
    assert!(pump.line(&core, DEV, run, &ours(r#"{"d":"q"}"#)).is_none());
    pump.flush(&core, DEV, run);
    assert_eq!(dumps(&core, DEV, run).len(), 1);
    let meta = dump_meta(&core, DEV, run);
    assert_eq!(meta.lost, 3);
    assert!(meta.partial());
    // The clean-up at the run's end knows the app and the folder.
    assert_eq!(pump.dump_folder(), Some((PKG.to_owned(), DIR.to_owned())));
}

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

#[test]
fn dump_payload_mutations_never_panic() {
    let seeds = [
        file_dump("/data/data/com.a/files/x.dex").to_string(),
        memory_dump(3, 1024).to_string(),
        json!({ "d": "m", "n": 1, "u": 0, "z": 5, "l": "L", "s": ["f"], "e": "big" }).to_string(),
        json!({ "d": "f", "long": 1, "l": "L", "s": vec!["f"; 20], "sm": 4 }).to_string(),
        json!({ "hooks": { "hooked": [0, 1], "missing": [2, 3] } }).to_string(),
        json!({ "refused": 18_446_744_073_709_551_615u64 }).to_string(),
        json!({ "dropped": 2 }).to_string(),
        json!({ "d": "f", "p": "/data/user/0/com.a/\u{202e}\u{1b}x", "l": "\u{d7ff}", "s": [] })
            .to_string(),
    ];
    const BYTES: &[u8] = b"0123456789{}[]\",:\\/adefhlmnpsuz \xc3\xa9\x00";
    let mut rng = Rng(0x5EED_0016_D3D0_0016);
    let mut store = DumpStore::default();
    let mut c = collector();
    for i in 0..20_000u64 {
        let seed = seeds
            .get(rng.below(seeds.len()))
            .cloned()
            .unwrap_or_default();
        let mut b = seed.into_bytes();
        match i % 4 {
            0 => b.truncate(rng.below(b.len() + 1)),
            1 => {
                for _ in 0..=rng.below(4) {
                    let at = rng.below(b.len());
                    let with = BYTES.get(rng.below(BYTES.len())).copied().unwrap_or(b'0');
                    if let Some(byte) = b.get_mut(at) {
                        *byte = with;
                    }
                }
            }
            2 => {
                for _ in 0..=rng.below(6) {
                    let at = rng.below(b.len() + 1);
                    b.insert(at, u8::try_from(rng.below(256)).unwrap_or(0));
                }
            }
            _ => {
                let mut r = vec![0u8; rng.below(200)];
                for byte in &mut r {
                    *byte = u8::try_from(rng.below(256)).unwrap_or(0);
                }
                b = r;
            }
        }
        if let Ok(v) = serde_json::from_slice::<Value>(&b) {
            c.payload(v);
        }
        if i % 7 == 0 {
            c.lost(rng.below(3) as u64);
        }
        if i % 500 == 0 {
            let batch = c.take();
            for row in &batch.rows {
                assert!(row.stack.len() <= DUMP_STACK_FRAMES);
                for f in &row.stack {
                    assert_eq!(aemu_adb::sanitize_line(f, false), *f);
                    assert!(f.chars().count() <= 512);
                }
                if let DumpSource::File { path, loader } = &row.source {
                    assert_eq!(aemu_adb::sanitize_line(path, false), *path);
                    assert_eq!(aemu_adb::sanitize_line(loader, false), *loader);
                    if row.state == DumpState::Pulling {
                        assert!(pullable_path(path, PKG));
                    }
                }
            }
            store.add(RunId(1), PKG, DIR, batch);
            assert!(store.rows(RunId(1)).len() <= MAX_DUMPS_PER_RUN);
        }
    }
}
