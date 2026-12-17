//! App analysis through the core against a scripted fake adb: the APK is
//! pulled into a private temporary folder, analysed, cached and removed.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES;
use aemu_testkit::scripts::{AdbRule, argv_words as argv};
use common::Harness;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PKG: &str = "com.example.notes";

fn tool(h: &Harness, id: &str, cmd: ToolCommand) {
    h.send(Command::Tool {
        id: id.to_string(),
        cmd,
    });
}

fn any_update(u: &ToolUpdate) -> bool {
    !matches!(
        u,
        ToolUpdate::ActionEnded(_) | ToolUpdate::Progress { .. } | ToolUpdate::DeviceReset
    )
}

/// A binary XML `<manifest package="..."/>`.
fn axml(package: &str) -> Vec<u8> {
    let strings = ["manifest", "package", package];
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for t in strings {
        offsets.push(data.len() as u32);
        let units: Vec<u16> = t.encode_utf16().collect();
        data.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&0u16.to_le_bytes());
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let start = 28 + 4 * strings.len();
    let mut pool = Vec::new();
    pool.extend_from_slice(&1u16.to_le_bytes());
    pool.extend_from_slice(&28u16.to_le_bytes());
    pool.extend_from_slice(&((start + data.len()) as u32).to_le_bytes());
    pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&(start as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        pool.extend_from_slice(&o.to_le_bytes());
    }
    pool.extend(data);
    let node = |kind: u16, ext: &[u8]| {
        let mut n = Vec::new();
        n.extend_from_slice(&kind.to_le_bytes());
        n.extend_from_slice(&16u16.to_le_bytes());
        n.extend_from_slice(&((16 + ext.len()) as u32).to_le_bytes());
        n.extend_from_slice(&1u32.to_le_bytes());
        n.extend_from_slice(&u32::MAX.to_le_bytes());
        n.extend_from_slice(ext);
        n
    };
    let mut start_ext = Vec::new();
    for v in [u32::MAX, 0] {
        start_ext.extend_from_slice(&v.to_le_bytes());
    }
    for v in [20u16, 20, 1, 0, 0, 0] {
        start_ext.extend_from_slice(&v.to_le_bytes());
    }
    for v in [u32::MAX, 1, 2] {
        start_ext.extend_from_slice(&v.to_le_bytes());
    }
    start_ext.extend_from_slice(&8u16.to_le_bytes());
    start_ext.extend_from_slice(&[0, 3]);
    start_ext.extend_from_slice(&2u32.to_le_bytes());
    let mut end_ext = Vec::new();
    for v in [u32::MAX, 0] {
        end_ext.extend_from_slice(&v.to_le_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(&3u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(pool);
    out.extend(node(0x0102, &start_ext));
    out.extend(node(0x0103, &end_ext));
    let len = out.len() as u32;
    out[4..8].copy_from_slice(&len.to_le_bytes());
    out
}

fn apk_with_manifest(manifest: &[u8]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    w.start_file("AndroidManifest.xml", opts).unwrap();
    w.write_all(manifest).unwrap();
    w.finish().unwrap().into_inner()
}

fn write_apk(dir: &Path, name: &str, manifest: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, apk_with_manifest(manifest)).unwrap();
    p
}

/// Rules for an installed app whose version code is read from the returned
/// `ver` file, and whose APK on the device is `apk`.
fn rules(h: &Harness, apk: &Path, version: u32) -> (Vec<AdbRule>, PathBuf) {
    let ver = h.tmp.path().join("ver");
    std::fs::write(&ver, version.to_string()).unwrap();
    let dump = h.tmp.path().join("dump");
    std::fs::write(&dump, DUMPSYS_PACKAGE_NOTES).unwrap();
    let upd = h.tmp.path().join("upd");
    std::fs::write(&upd, "2026-12-15 10:14:40").unwrap();
    let rules = vec![
        AdbRule::ok("*exec-out*\"'dumpsys' 'package'\"*", "").then(&format!(
            "sed -e \"s/versionCode=42 /versionCode=$(cat '{}') /\" -e \"s/lastUpdateTime=2026-12-15 10:14:40/lastUpdateTime=$(cat '{}')/\" '{}'",
            ver.display(),
            upd.display(),
            dump.display()
        )),
        AdbRule::ok(
            "*\"'pm' 'path'\"*",
            "package:/data/app/x/com.example.notes/base.apk\n",
        ),
        AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(&format!(
            "for a; do :; done; cat '{}'; printf %s \"$a\"",
            apk.display()
        )),
    ];
    (rules, ver)
}

fn pulls(h: &Harness) -> usize {
    argv(&h.adb_log)
        .iter()
        .filter(|l| l.contains("cat --"))
        .count()
}

fn report(u: ToolUpdate) -> (Option<String>, Arc<AppReport>) {
    match u {
        ToolUpdate::AppReport {
            package, report, ..
        } => (package, report),
        other => panic!("expected an app report, got {other:?}"),
    }
}

fn failed(u: ToolUpdate) -> UserError {
    match u {
        ToolUpdate::AppReportFailed { reason, .. } => reason,
        other => panic!("expected a failure, got {other:?}"),
    }
}

fn apk_folders(h: &Harness) -> Vec<String> {
    std::fs::read_dir(h.paths.root.join("tmp"))
        .map(|r| {
            r.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("apk-"))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn analyze_app_pulls_and_reports() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (r, _) = rules(&h, &apk, 42);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (package, rep) = report(h.wait_tool(&id, any_update));
    assert_eq!(package.as_deref(), Some(PKG));
    assert_eq!(rep.manifest.package, "com.example.notes");
    assert_eq!(pulls(&h), 1);
    h.quit(true);
}

#[test]
fn second_analyze_uses_the_cache() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (r, _) = rules(&h, &apk, 42);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, first) = report(h.wait_tool(&id, any_update));
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, second) = report(h.wait_tool(&id, any_update));
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(pulls(&h), 1);
    h.quit(true);
}

#[test]
fn new_version_code_misses_the_cache() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (r, ver) = rules(&h, &apk, 42);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, first) = report(h.wait_tool(&id, any_update));
    std::fs::write(&ver, "43").unwrap();
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, second) = report(h.wait_tool(&id, any_update));
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(pulls(&h), 2);
    h.quit(true);
}

#[test]
fn temporary_folder_removed_after_success_and_failure() {
    let mut h = Harness::new();
    let good = write_apk(h.tmp.path(), "good.apk", &axml("com.example.notes"));
    let (r, _) = rules(&h, &good, 42);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    report(h.wait_tool(&id, any_update));
    assert_eq!(apk_folders(&h), Vec::<String>::new());
    h.quit(true);

    let mut h = Harness::new();
    let bad = write_apk(h.tmp.path(), "bad.apk", b"not binary xml at all");
    let (r, _) = rules(&h, &bad, 42);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    failed(h.wait_tool(&id, any_update));
    assert_eq!(apk_folders(&h), Vec::<String>::new());
    h.quit(true);
}

#[test]
fn temporary_folder_removed_after_a_partial_pull() {
    let mut h = Harness::new();
    let good = write_apk(h.tmp.path(), "good.apk", &axml("com.example.notes"));
    let (mut r, _) = rules(&h, &good, 42);
    r[1] = AdbRule::ok(
        "*\"'pm' 'path'\"*",
        "package:/data/app/x/base.apk\npackage:/data/app/x/split_a.apk\n",
    );
    // The base copies; the split's pull fails partway.
    r[2] = AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(&format!(
        "case \"$*\" in *split_a.apk*) printf 'PK'; exit 1;; esac; for a; do :; done; cat '{}'; printf %s \"$a\"",
        good.display()
    ));
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    failed(h.wait_tool(&id, any_update));
    assert_eq!(pulls(&h), 2);
    assert_eq!(apk_folders(&h), Vec::<String>::new());
    h.quit(true);
}

#[test]
fn bad_package_name_is_refused() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp("--help; rm".into(), 1));
    let e = failed(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "That isn't a package name");
    assert_eq!(pulls(&h), 0);
    h.quit(true);
}

#[test]
fn missing_app_says_so() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::AnalyzeApp("com.example.gone".into(), 1),
    );
    let e = failed(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "That app isn't installed");
    h.quit(true);
}

#[test]
fn hostile_device_paths_are_refused_before_a_pull() {
    for path in [
        "package:relative/base.apk\n",
        "package:/data/app/../../etc/x.apk\n",
        "package:/sdcard/base.apk\n",
        "package:/data/app/x/base.txt\n",
    ] {
        let mut h = Harness::new();
        let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
        let (mut r, _) = rules(&h, &apk, 42);
        r[1] = AdbRule::ok("*\"'pm' 'path'\"*", path);
        h.with_adb(&r);
        let id = h.running(DeviceKind::Research);
        tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
        failed(h.wait_tool(&id, any_update));
        assert_eq!(pulls(&h), 0, "{path}");
        h.quit(true);
    }
}

#[test]
fn more_than_32_splits_are_refused() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (mut r, _) = rules(&h, &apk, 42);
    let many: String = (0..33)
        .map(|n| format!("package:/data/app/x/split_{n}.apk\n"))
        .collect();
    r[1] = AdbRule::ok("*\"'pm' 'path'\"*", &many);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    failed(h.wait_tool(&id, any_update));
    assert_eq!(pulls(&h), 0);
    h.quit(true);
}

#[test]
fn local_file_is_analysed_without_a_package() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let apk = write_apk(h.tmp.path(), "local.apk", &axml("com.example.local"));
    tool(&h, &id, ToolCommand::AnalyzeApkFile(apk, 77));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(&u, ToolUpdate::AppReport { id: 77, .. }), "{u:?}");
    let (package, rep) = report(u);
    assert_eq!(package, None);
    assert_eq!(rep.manifest.package, "com.example.local");
    h.quit(true);
}

#[test]
fn local_file_over_1_gib_is_refused() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let big = h.tmp.path().join("big.apk");
    let f = std::fs::File::create(&big).unwrap();
    f.set_len((1u64 << 30) + 1).unwrap();
    tool(&h, &id, ToolCommand::AnalyzeApkFile(big, 1));
    let e = failed(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "The APK is larger than 1 GiB");
    h.quit(true);
}

#[test]
fn local_folder_is_refused() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let dir = h.tmp.path().join("folder.apk");
    std::fs::create_dir(&dir).unwrap();
    tool(&h, &id, ToolCommand::AnalyzeApkFile(dir, 5));
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::AppReportFailed { id: 5, .. }),
        "{u:?}"
    );
    h.quit(true);
}

#[test]
fn damaged_manifest_error_names_the_part() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let mut bad = axml("com.example.local");
    // Cut inside the string pool.
    bad.truncate(40);
    let apk = write_apk(h.tmp.path(), "bad.apk", &bad);
    tool(&h, &id, ToolCommand::AnalyzeApkFile(apk, 1));
    let e = failed(h.wait_tool(&id, any_update));
    assert!(
        e.title.starts_with("Couldn't read AndroidManifest.xml: "),
        "{}",
        e.title
    );
    assert!(e.title.len() > "Couldn't read AndroidManifest.xml: ".len());
    h.quit(true);
}

#[test]
fn sizes_over_1_gib_in_total_are_refused_before_a_pull() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (mut r, _) = rules(&h, &apk, 42);
    r[1] = AdbRule::ok(
        "*\"'pm' 'path'\"*",
        "package:/data/app/x/base.apk\npackage:/data/app/x/split_a.apk\n",
    );
    r.insert(
        0,
        AdbRule::ok("*\"'stat' '-L' '-c'\"*", "800000000\n800000000\n"),
    );
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let e = failed(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "The APK is larger than 1 GiB");
    assert_eq!(pulls(&h), 0);
    h.quit(true);
}

#[test]
fn reinstall_with_same_version_code_misses_the_cache() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (r, _) = rules(&h, &apk, 42);
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, first) = report(h.wait_tool(&id, any_update));
    std::fs::write(h.tmp.path().join("upd"), "2026-12-16 08:00:00").unwrap();
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, second) = report(h.wait_tool(&id, any_update));
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(pulls(&h), 2);
    h.quit(true);
}

#[test]
fn missing_update_time_skips_the_cache() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (mut r, _) = rules(&h, &apk, 42);
    let dump = h.tmp.path().join("dump");
    r[0] = AdbRule::ok("*exec-out*\"'dumpsys' 'package'\"*", "")
        .then(&format!("sed -e '/lastUpdateTime/d' '{}'", dump.display()));
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, first) = report(h.wait_tool(&id, any_update));
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    let (_, second) = report(h.wait_tool(&id, any_update));
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(pulls(&h), 2);
    h.quit(true);
}

#[test]
fn system_ext_app_is_allowed() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (mut r, _) = rules(&h, &apk, 42);
    r[1] = AdbRule::ok(
        "*\"'pm' 'path'\"*",
        "package:/system_ext/priv-app/SystemUI/SystemUI.apk\n",
    );
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AnalyzeApp(PKG.into(), 1));
    report(h.wait_tool(&id, any_update));
    assert_eq!(pulls(&h), 1);
    h.quit(true);
}

#[test]
fn third_analysis_waits_for_a_slot() {
    let mut h = Harness::new();
    let apk = write_apk(h.tmp.path(), "dev.apk", &axml("com.example.notes"));
    let (mut r, _) = rules(&h, &apk, 42);
    let dump = h.tmp.path().join("dump");
    // The dump names whichever package was asked for; the first two pulls
    // stall and then fail, the third copies the APK.
    r[0] = AdbRule::ok("*exec-out*\"'dumpsys' 'package'\"*", "").then(&format!(
        "for a; do :; done; sed \"s/com.example.notes/$a/g\" '{}'",
        dump.display()
    ));
    let gate = h.tmp.path().join("gate");
    r[2] = AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(&format!(
        "if mkdir '{g}1' 2>/dev/null || mkdir '{g}2' 2>/dev/null; then sleep 3; exit 1; fi; for a; do :; done; cat '{apk}'; printf %s \"$a\"",
        g = gate.display(),
        apk = apk.display()
    ));
    h.with_adb(&r);
    let id = h.running(DeviceKind::Research);
    for (n, pkg) in ["com.example.notes", "com.example.notes2"]
        .iter()
        .enumerate()
    {
        tool(
            &h,
            &id,
            ToolCommand::AnalyzeApp((*pkg).into(), 11 + n as u64),
        );
    }
    // Both hold their place once their pulls have started.
    for _ in 0..100 {
        if pulls(&h) >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(pulls(&h), 2);
    tool(
        &h,
        &id,
        ToolCommand::AnalyzeApp("com.example.notes3".into(), 13),
    );
    // The third isn't refused: it waits until a slot frees, then runs.
    let u = h.wait_tool(&id, |u| {
        matches!(
            u,
            ToolUpdate::AppReport { id: 13, .. } | ToolUpdate::AppReportFailed { id: 13, .. }
        )
    });
    let (package, _) = report(u);
    assert_eq!(package.as_deref(), Some("com.example.notes3"));
    assert_eq!(pulls(&h), 3);
    assert_eq!(apk_folders(&h), Vec::<String>::new());
    h.quit(true);
}
