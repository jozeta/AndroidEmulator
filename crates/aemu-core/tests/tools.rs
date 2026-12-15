//! Developer tools through the core against a scripted fake adb: APK install,
//! app control, adb root, exports and files. Nothing here touches a real emulator or SDK.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fixtures::{
    INSTALL_NO_ABIS, INSTALL_SUCCESS, LS_LA_SDCARD, PM_LIST_PACKAGES_F, PM_PATH_SPLIT,
};
use aemu_testkit::scripts::{AdbRule, argv};
use common::Harness;
use std::path::{Path, PathBuf};

fn write_apk(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    let mut bytes = b"PK\x03\x04".to_vec();
    bytes.extend([0u8; 100]);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn done_or_failed(u: &ToolUpdate) -> bool {
    matches!(u, ToolUpdate::Done(_) | ToolUpdate::Failed(_))
}

fn any_update(_: &ToolUpdate) -> bool {
    true
}

fn tool(h: &Harness, id: &str, cmd: ToolCommand) {
    h.send(Command::Tool {
        id: id.to_string(),
        cmd,
    });
}

fn log_text(h: &Harness) -> String {
    argv(&h.adb_log).join(" ")
}

#[test]
fn install_apk_runs_adb_install_with_the_file() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\" install \"*", INSTALL_SUCCESS)]);
    let id = h.running(DeviceKind::Research);
    let console = h.console_ports()[0];
    let apk = write_apk(h.tmp.path(), "app.apk");
    tool(&h, &id, ToolCommand::InstallApk(apk.clone()));
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Installed { file_name } if file_name == "app.apk"),
        "{u:?}"
    );
    let lines = argv(&h.adb_log);
    let want = [
        "-s".to_string(),
        format!("emulator-{console}"),
        "install".to_string(),
        "-r".to_string(),
        "-t".to_string(),
        apk.display().to_string(),
    ];
    assert!(lines.windows(6).any(|w| w == want), "{lines:?}");
    h.quit(true);
}

#[test]
fn install_failure_reason_reaches_the_window() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\" install \"*", INSTALL_NO_ABIS).exit(1)]);
    let id = h.running(DeviceKind::Research);
    let apk = write_apk(h.tmp.path(), "app.apk");
    tool(&h, &id, ToolCommand::InstallApk(apk));
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::Failed(e) = u else {
        panic!("expected a failure, got {u:?}");
    };
    assert_eq!(e.title, "Couldn't install app.apk");
    assert!(e.next_step.contains("CPU"), "{e:?}");
    assert_eq!(e.details, "INSTALL_FAILED_NO_MATCHING_ABIS");
    assert!(
        !h.seen
            .iter()
            .any(|e| matches!(e, Event::Error(u) if u.title.contains("install"))),
        "{:?}",
        h.seen
    );
    h.quit(true);
}

#[test]
fn install_refuses_non_apk_files() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let dir = h.tmp.path().to_path_buf();
    std::fs::write(dir.join("notes.txt"), b"PK\x03\x04 but not named apk").unwrap();
    std::fs::write(dir.join("fake.apk"), b"hello").unwrap();
    std::fs::create_dir(dir.join("dir.apk")).unwrap();
    std::fs::write(dir.join("bundle.apks"), b"PK\x03\x04zip").unwrap();
    for name in [
        "notes.txt",
        "fake.apk",
        "dir.apk",
        "bundle.apks",
        "missing.apk",
    ] {
        tool(&h, &id, ToolCommand::InstallApk(dir.join(name)));
        let u = h.wait_tool(&id, any_update);
        let ToolUpdate::Failed(e) = u else {
            panic!("{name}: expected a failure, got {u:?}");
        };
        assert_eq!(e.title, "That file isn't an APK", "{name}");
        assert!(e.next_step.contains("Split bundles"), "{name}");
    }
    assert!(
        !argv(&h.adb_log).iter().any(|a| a == "install"),
        "{:?}",
        argv(&h.adb_log)
    );
    h.quit(true);
}

#[test]
fn apps_are_listed() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'pm' 'list'\"*", PM_LIST_PACKAGES_F)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::Apps(apps) = u else {
        panic!("expected apps, got {u:?}");
    };
    assert_eq!(apps.len(), 3);
    assert!(apps.iter().any(|a| a.package == "com.example.notes"));
    assert!(argv(&h.adb_log).iter().any(|a| a.contains("'-3'")));
    // With system apps the filter is gone: only the second request's own
    // `pm list` line is checked.
    let before = argv(&h.adb_log).len();
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: true,
        },
    );
    h.wait_tool(&id, any_update);
    let lines = argv(&h.adb_log);
    let second = lines[before..].join(" ");
    assert_eq!(second.matches("'pm' 'list'").count(), 1, "{second}");
    assert!(!second.contains("'-3'"), "{second}");
    h.quit(true);
}

#[test]
fn launch_stop_restart_send_the_right_commands() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'monkey'\"*", "Events injected: 1\n")]);
    let id = h.running(DeviceKind::Research);
    let pkg = "com.example.notes".to_string();
    let monkey = "'monkey' '-p' 'com.example.notes' '-c' 'android.intent.category.LAUNCHER' '1'";
    let stop = "'am' 'force-stop' 'com.example.notes'";

    tool(
        &h,
        &id,
        ToolCommand::App {
            package: pkg.clone(),
            action: AppAction::Launch,
        },
    );
    let u = h.wait_tool(&id, done_or_failed);
    assert!(matches!(u, ToolUpdate::Done(_)), "{u:?}");
    let text = log_text(&h);
    assert!(text.contains(monkey), "{text}");
    assert!(!text.contains(stop), "{text}");

    tool(
        &h,
        &id,
        ToolCommand::App {
            package: pkg.clone(),
            action: AppAction::Stop,
        },
    );
    let u = h.wait_tool(&id, done_or_failed);
    assert!(matches!(u, ToolUpdate::Done(_)), "{u:?}");
    let text = log_text(&h);
    assert!(text.contains(stop), "{text}");

    let before = log_text(&h).len();
    tool(
        &h,
        &id,
        ToolCommand::App {
            package: pkg,
            action: AppAction::Restart,
        },
    );
    let u = h.wait_tool(&id, done_or_failed);
    assert!(matches!(u, ToolUpdate::Done(_)), "{u:?}");
    let text = log_text(&h);
    let tail = &text[before..];
    let (s, m) = (tail.find(stop), tail.find(monkey));
    assert!(s.is_some() && m.is_some() && s < m, "{tail}");
    h.quit(true);
}

#[test]
fn invalid_package_names_never_reach_adb() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for bad in ["com.x; reboot", "-p", "", "com..x"] {
        tool(
            &h,
            &id,
            ToolCommand::App {
                package: bad.into(),
                action: AppAction::Stop,
            },
        );
        let u = h.wait_tool(&id, any_update);
        assert!(matches!(u, ToolUpdate::Failed(_)), "{bad}: {u:?}");
    }
    let text = log_text(&h);
    assert!(
        !text.contains("force-stop") && !text.contains("reboot"),
        "{text}"
    );
    h.quit(true);
}

#[test]
fn root_is_requested_once_before_the_first_tool_command() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'pm' 'list'\"*", PM_LIST_PACKAGES_F)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Apps(_)));
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Apps(_)));
    let lines = argv(&h.adb_log);
    let roots: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, a)| *a == "root")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(roots.len(), 1, "{lines:?}");
    let first_pm = lines
        .iter()
        .position(|a| a == "'pm'" || a.starts_with("'pm'"));
    assert!(first_pm.is_some_and(|p| roots[0] < p), "{lines:?}");
    assert_eq!(lines.iter().filter(|a| *a == "wait-for-device").count(), 1);
    h.quit(true);
}

#[test]
fn play_store_device_never_runs_adb_root() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'pm' 'list'\"*", PM_LIST_PACKAGES_F)]);
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Apps(_)), "{u:?}");
    let lines = argv(&h.adb_log);
    assert!(!lines.iter().any(|a| a == "root"), "{lines:?}");
    h.quit(true);
}

#[test]
fn tool_commands_need_a_running_device() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::Failed(e) = u else {
        panic!("expected a failure, got {u:?}");
    };
    assert!(e.title.contains("isn't running"), "{e:?}");
    h.quit(true);
}

const PULL_WRITES_PK: &str = r#"for last; do :; done; printf 'PK\003\004' > "$last""#;

fn saved(u: ToolUpdate, what: &str) -> PathBuf {
    match u {
        ToolUpdate::Saved { what: w, path } if w == what => path,
        other => panic!("expected Saved {what}, got {other:?}"),
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[test]
fn export_apk_pulls_every_split() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok("*\"'pm' 'path'\"*", PM_PATH_SPLIT),
        AdbRule::ok("*\" pull \"*", "").then(PULL_WRITES_PK),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ExportApk("com.example.notes".into()));
    let dir = saved(h.wait_tool(&id, any_update), "APK");
    assert!(dir.is_dir(), "{dir:?}");
    assert_eq!(
        dir.parent(),
        Some(h.exports().join("AndroidEmulator").as_path())
    );
    assert_eq!(names(&dir), ["base.apk", "split_config.arm64_v8a.apk"]);

    // A single path gives one file.
    h.quit(true);
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*\"'pm' 'path'\"*",
            "package:/data/app/x/com.example.notes/base.apk\n",
        ),
        AdbRule::ok("*\" pull \"*", "").then(PULL_WRITES_PK),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ExportApk("com.example.notes".into()));
    let file = saved(h.wait_tool(&id, any_update), "APK");
    assert!(file.is_file(), "{file:?}");
    assert_eq!(file.extension().and_then(|e| e.to_str()), Some("apk"));
    assert_eq!(
        file.parent(),
        Some(h.exports().join("AndroidEmulator").as_path())
    );
    h.quit(true);
}

#[test]
fn export_apk_of_a_missing_app_says_so() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ExportApk("com.example.gone".into()));
    let ToolUpdate::Failed(e) = h.wait_tool(&id, any_update) else {
        panic!("expected a failure");
    };
    assert_eq!(e.title, "That app isn't installed");
    h.quit(true);
}

#[test]
fn export_app_data_on_research_streams_a_tar() {
    let mut h = Harness::new();
    let src = h.tmp.path().join("fixture");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("prefs.xml"), "<map/>").unwrap();
    h.with_adb(&[
        AdbRule::ok("*exec-out*", "").then(&format!("tar -cf - -C '{}' .", src.display()))
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ExportAppData("com.example.notes".into()),
    );
    let file = saved(h.wait_tool(&id, any_update), "App data");
    assert_eq!(file.extension().and_then(|e| e.to_str()), Some("tar"));
    assert!(aemu_adb::is_tar(&file), "{file:?}");
    assert!(
        log_text(&h).contains("exec-out 'tar' '-cf' '-' '-C' '/data/data' 'com.example.notes'"),
        "{}",
        log_text(&h)
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    h.quit(true);
}

#[test]
fn export_app_data_of_non_debuggable_app_on_play_store_explains_why() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok(
        "*exec-out*",
        "run-as: package not debuggable: com.example.notes\n",
    )]);
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::ExportAppData("com.example.notes".into()),
    );
    let ToolUpdate::Failed(e) = h.wait_tool(&id, any_update) else {
        panic!("expected a failure");
    };
    assert_eq!(e.title, "Couldn't export the app's data");
    assert!(e.next_step.contains("debuggable"), "{e:?}");
    assert!(e.details.contains("not debuggable"), "{e:?}");
    assert!(
        !names(&h.exports().join("AndroidEmulator"))
            .iter()
            .any(|n| n.ends_with(".tar"))
    );
    let text = log_text(&h);
    assert!(
        text.contains("'run-as' 'com.example.notes' 'tar'"),
        "{text}"
    );
    assert!(!argv(&h.adb_log).iter().any(|a| a == "root"), "{text}");
    h.quit(true);
}

#[test]
fn files_are_listed() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'ls'\"*", LS_LA_SDCARD)]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ListFiles("/sdcard".into()));
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::Files { path, listing } = u else {
        panic!("expected files, got {u:?}");
    };
    assert_eq!(path, "/sdcard");
    assert_eq!(listing.entries.len(), 6);
    assert!(listing.entries.iter().any(|e| e.name == "My Documents"));
    h.quit(true);
}

#[test]
fn a_refused_listing_explains_what_to_do() {
    for (kind, part) in [
        (DeviceKind::PlayStore, "Use a Research device"),
        (DeviceKind::Research, "See Details"),
    ] {
        let mut h = Harness::new();
        h.with_adb(&[AdbRule::ok("*\"'ls'\"*", "").exit(1)]);
        let id = h.running(kind);
        tool(&h, &id, ToolCommand::ListFiles("/data".into()));
        let ToolUpdate::Failed(e) = h.wait_tool(&id, any_update) else {
            panic!("expected a failure");
        };
        assert_eq!(e.title, "Couldn't open /data");
        assert!(e.next_step.contains(part), "{e:?}");
        h.quit(true);
    }
}

#[test]
fn pull_saves_hostile_names_inside_the_exports_dir() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\" pull \"*", "").then(PULL_WRITES_PK)]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/.hidden;rm -rf".into()));
    let p = saved(h.wait_tool(&id, any_update), "File");
    assert_eq!(
        p.parent(),
        Some(h.exports().join("AndroidEmulator").as_path())
    );
    assert_eq!(
        p.file_name().and_then(|n| n.to_str()),
        Some("hidden_rm -rf")
    );
    tool(&h, &id, ToolCommand::Pull("/sdcard/a/..".into()));
    let p = saved(h.wait_tool(&id, any_update), "File");
    assert_eq!(
        p.parent(),
        Some(h.exports().join("AndroidEmulator").as_path())
    );
    assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("file"));
    // A second pull of the same name never overwrites.
    tool(&h, &id, ToolCommand::Pull("/sdcard/a/..".into()));
    let p2 = saved(h.wait_tool(&id, any_update), "File");
    assert_ne!(p, p2);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&p).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Nothing else is left in the folder (no temporary pull folders).
    assert_eq!(
        names(&h.exports().join("AndroidEmulator")).len(),
        3,
        "{:?}",
        names(&h.exports().join("AndroidEmulator"))
    );
    h.quit(true);
}

#[test]
fn push_copies_files_into_the_folder_and_relists() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'ls'\"*", LS_LA_SDCARD)]);
    let id = h.running(DeviceKind::Research);
    let local = h.tmp.path().join("hello.txt");
    std::fs::write(&local, "hi").unwrap();
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![local.clone()],
            remote_dir: "/sdcard/".into(),
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m == "Copied 1 item(s) to /sdcard/"),
        "{u:?}"
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Files { path, .. } if path == "/sdcard/"),
        "{u:?}"
    );
    let lines = argv(&h.adb_log);
    let want = [
        "push".to_string(),
        local.display().to_string(),
        "/sdcard/".into(),
    ];
    assert!(lines.windows(3).any(|w| w == want), "{lines:?}");

    // A missing local path is refused before anything is pushed.
    let before = argv(&h.adb_log).len();
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![h.tmp.path().join("missing")],
            remote_dir: "/sdcard/".into(),
        },
    );
    assert!(matches!(
        h.wait_tool(&id, any_update),
        ToolUpdate::Failed(_)
    ));
    assert!(!argv(&h.adb_log)[before..].iter().any(|a| a == "push"));
    h.quit(true);
}

#[test]
fn remote_paths_must_be_absolute_and_single_line() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for cmd in [
        ToolCommand::ListFiles("sdcard".into()),
        ToolCommand::Pull("/a\nb".into()),
        ToolCommand::Pull("relative/x".into()),
        ToolCommand::Push {
            local: vec![h.tmp.path().to_path_buf()],
            remote_dir: "sdcard/".into(),
        },
    ] {
        tool(&h, &id, cmd);
        let u = h.wait_tool(&id, any_update);
        assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    }
    let lines = argv(&h.adb_log);
    assert!(
        !lines
            .iter()
            .any(|a| a == "pull" || a == "push" || a.contains("'ls'")),
        "{lines:?}"
    );
    h.quit(true);
}

#[test]
fn concurrent_pulls_of_one_name_never_overwrite_each_other() {
    let mut h = Harness::new();
    // The slow fake pull writes its own argv, so each file says where it came from.
    h.with_adb(&[AdbRule::ok("*\" pull \"*", "")
        .then(r#"for last; do :; done; sleep 0.3; printf '%s' "$*" > "$last""#)]);
    let id = h.running(DeviceKind::Research);
    // Both names sanitise to `a_b`.
    tool(&h, &id, ToolCommand::Pull("/sdcard/a?b".into()));
    tool(&h, &id, ToolCommand::Pull("/sdcard/a*b".into()));
    let one = saved(h.wait_tool(&id, any_update), "File");
    let two = saved(h.wait_tool(&id, any_update), "File");
    assert_ne!(one, two);
    let mut texts: Vec<String> = [&one, &two]
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect();
    texts.sort();
    assert!(texts[0].contains("/sdcard/a*b"), "{texts:?}");
    assert!(texts[1].contains("/sdcard/a?b"), "{texts:?}");
    h.quit(true);
}

#[test]
fn split_apks_with_the_same_name_are_both_kept() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*\"'pm' 'path'\"*",
            "package:/data/app/x/base.apk\npackage:/data/app/y/base.apk\n",
        ),
        AdbRule::ok("*\" pull \"*", "").then(PULL_WRITES_PK),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ExportApk("com.example.notes".into()));
    let dir = saved(h.wait_tool(&id, any_update), "APK");
    assert_eq!(names(&dir), ["base-2.apk", "base.apk"]);
    h.quit(true);
}
