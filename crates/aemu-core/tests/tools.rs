//! Developer tools through the core against a scripted fake adb: APK install,
//! app control, adb root, exports and files. Nothing here touches a real emulator or SDK.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fixtures::{
    INSTALL_NO_ABIS, INSTALL_SUCCESS, LOGCAT_THREADTIME, LS_LA_SDCARD, PM_LIST_PACKAGES_F,
    PM_PATH_SPLIT, PS_A,
};
use aemu_testkit::scripts::{AdbRule, argv_words as argv, scripted_adb};
use common::{Attached, Harness};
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

/// Any answer of a command (not the bookkeeping that follows it).
fn any_update(u: &ToolUpdate) -> bool {
    !matches!(
        u,
        ToolUpdate::ActionEnded(_) | ToolUpdate::Progress { .. } | ToolUpdate::DeviceReset
    )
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

fn root_count(h: &Harness) -> usize {
    argv(&h.adb_log).iter().filter(|a| *a == "root").count()
}

fn list_apps(h: &mut Harness, id: &str) {
    tool(
        h,
        id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    let u = h.wait_tool(id, any_update);
    assert!(matches!(u, ToolUpdate::Apps(_)), "{u:?}");
}

#[test]
fn loading_a_snapshot_asks_for_root_again_and_ends_the_shell() {
    let dir = tempfile::tempdir().unwrap();
    let shell_pid = dir.path().join("shell.pid");
    let mut a = Attached::new(&[
        AdbRule::ok("*\"'pm' 'list'\"*", PM_LIST_PACKAGES_F),
        shell_rule(&shell_pid),
    ]);
    let id = a.id.clone();
    list_apps(&mut a.h, &id);
    assert_eq!(root_count(&a.h), 1);
    tool(
        &a.h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    let pid: i32 = wait_for_file(&shell_pid).trim().parse().unwrap();
    // The first sync after attaching, then the one after the load (portrait
    // both times): the load is done once the second one has run.
    a.android(3);
    a.fake.snapshots.lock().unwrap().push("before-root".into());
    a.h.send(Command::LoadSnapshot {
        id: id.clone(),
        name: "before-root".into(),
    });
    // The snapshot's adbd isn't root: its shell is gone and says so.
    a.h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellEnded { .. }));
    wait_until_dead(&[pid]);
    a.android(6);
    list_apps(&mut a.h, &id);
    assert_eq!(root_count(&a.h), 2, "{:?}", argv(&a.h.adb_log));
    a.end();
}

#[test]
fn a_shell_or_logcat_that_got_root_before_a_snapshot_load_is_not_opened() {
    let dir = tempfile::tempdir().unwrap();
    let shell_pid = dir.path().join("shell.pid");
    let logcat_pid = dir.path().join("logcat.pid");
    // Getting root takes 2 s: a snapshot is loaded meanwhile, so the
    // shell and logcat would reach the snapshot's adbd, which isn't root.
    let mut a = Attached::new(&[
        AdbRule::ok("*wait-for-device*", "").then("sleep 2"),
        AdbRule::ok("*\"'ps' '-A'\"*", PS_A),
        shell_rule(&shell_pid),
        logcat_rule(&logcat_pid),
    ]);
    let id = a.id.clone();
    a.android(3);
    tool(
        &a.h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    tool(&a.h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !log_text(&a.h).contains("wait-for-device") {
        assert!(std::time::Instant::now() < deadline, "adb root never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    a.fake.snapshots.lock().unwrap().push("before-root".into());
    a.h.send(Command::LoadSnapshot {
        id: id.clone(),
        name: "before-root".into(),
    });
    // Both are refused, in either order, and neither starts.
    let (mut shell, mut logcat) = (false, false);
    while !(shell && logcat) {
        let u = a.h.wait_tool(&id, |u| {
            matches!(
                u,
                ToolUpdate::ShellFailed { .. }
                    | ToolUpdate::LogcatFailed(_)
                    | ToolUpdate::Logcat(_)
            )
        });
        let e = match &u {
            ToolUpdate::ShellFailed { error: e, .. } => {
                shell = true;
                e
            }
            ToolUpdate::LogcatFailed(e) => {
                logcat = true;
                e
            }
            _ => panic!("expected a failed start, got {u:?}"),
        };
        assert_eq!(e.title, "The device was reset", "{e:?}");
    }
    // Any adb child that was started went with the refused start.
    let pids: Vec<i32> = [&shell_pid, &logcat_pid]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .filter_map(|t| t.trim().parse().ok())
        .collect();
    wait_until_dead(&pids);
    a.end();
}

#[test]
fn root_from_an_earlier_run_does_not_count_for_the_next() {
    let mut h = Harness::new();
    // `adb root` takes 2 s: the device stops and starts again meanwhile.
    scripted_adb(
        &h.bin(),
        &[
            AdbRule::ok("*\" root\"*", "restarting adbd as root\n").then("sleep 2"),
            AdbRule::ok("*\"'id' '-u'\"*", "0\n"),
            AdbRule::ok("*\"'pm' 'list'\"*", PM_LIST_PACKAGES_F),
        ],
    );
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ListApps {
            include_system: false,
        },
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while root_count(&h) == 0 {
        assert!(std::time::Instant::now() < deadline, "adb root never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    h.send(Command::StopDevice(id.clone()));
    h.wait_state(&id, |s| *s == RunState::Stopped);
    h.send(Command::StartDevice {
        id: id.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&id, |s| *s == RunState::Running);
    // The first list answers (whatever it says); the new run then needs root
    // of its own.
    h.wait_tool(&id, any_update);
    list_apps(&mut h, &id);
    assert_eq!(root_count(&h), 2, "{:?}", argv(&h.adb_log));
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
    // A failed app list is tagged, so the Apps tab knows its list won't come.
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::AppsFailed(e) = u else {
        panic!("expected a failed app list, got {u:?}");
    };
    assert!(e.title.contains("isn't running"), "{e:?}");
    // Other commands still answer with a plain failure.
    tool(
        &h,
        &id,
        ToolCommand::App {
            package: "com.example.notes".into(),
            action: AppAction::Stop,
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    // The process and file lists are tagged too, so their tabs stop waiting.
    tool(&h, &id, ToolCommand::ListProcesses);
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::ProcessesFailed(_)), "{u:?}");
    tool(&h, &id, ToolCommand::ListFiles("/sdcard".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FilesFailed { path, .. } if path == "/sdcard"),
        "{u:?}"
    );
    h.quit(true);
}

/// The fake device answers the file read (`sh -c 'cat -- "$1" && printf %s "$2"' sh ...`)
/// with the start of an APK, then the marker it was given (the last argument).
fn cat_pk() -> AdbRule {
    AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "PK\u{3}\u{4}")
        .then(r#"for a; do :; done; eval "printf %s $a""#)
}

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
    h.with_adb(&[AdbRule::ok("*\"'pm' 'path'\"*", PM_PATH_SPLIT), cat_pk()]);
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
        cat_pk(),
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
fn app_detail_reads_the_info_card_from_dumpsys() {
    let mut h = Harness::new();
    h.with_adb(&permission_rules(AdbRule::ok("*\"'never'\"*", "")));
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AppDetail("com.example.notes".into()));
    let ToolUpdate::AppDetail(detail) = h.wait_tool(&id, any_update) else {
        panic!("expected the detail");
    };
    assert_eq!(detail.info.version_name, "1.4.2");
    assert!(detail.info.debuggable && !detail.info.tampered);
    assert_eq!(detail.debuggable, Some(true));
    assert!(log_text(&h).contains("'run-as' 'com.example.notes' 'true'"));
    assert_eq!(detail.permissions.len(), 4);
    assert_eq!(detail.ops.len(), 3);
    assert!(!detail.cut);
    assert!(log_text(&h).contains("'dumpsys' 'package' 'com.example.notes'"));
    h.quit(true);
}

#[test]
fn an_app_report_over_its_cap_makes_a_partial_card() {
    let mut h = Harness::new();
    let fixture = aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES;
    let script = format!("cat <<'EOF'\n{fixture}EOF\nyes x | head -c 3145728");
    h.with_adb(&permission_rules(
        AdbRule::ok("*exec-out*\"'dumpsys' 'package'\"*", "").then(&script),
    ));
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AppDetail("com.example.notes".into()));
    let ToolUpdate::AppDetail(detail) = h.wait_tool(&id, any_update) else {
        panic!("expected the detail");
    };
    assert_eq!(detail.info.version_name, "1.4.2");
    assert!(detail.cut);
    h.quit(true);
}

fn permission_rules(extra: AdbRule) -> Vec<AdbRule> {
    vec![
        extra,
        AdbRule::ok(
            "*exec-out*\"'cmd' 'appops' 'get'\"*",
            aemu_testkit::fixtures::APPOPS_GET_NOTES,
        ),
        AdbRule::ok(
            "*exec-out*\"'dumpsys' 'package'\"*",
            aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES,
        ),
    ]
}

#[test]
fn set_permission_refreshes_the_detail() {
    let mut h = Harness::new();
    h.with_adb(&permission_rules(AdbRule::ok("*\"'pm' 'grant'\"*", "")));
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::SetPermission {
            package: "com.example.notes".into(),
            permission: "android.permission.READ_CONTACTS".into(),
            grant: true,
        },
    );
    let ToolUpdate::AppDetail(detail) = h.wait_tool(&id, any_update) else {
        panic!("expected a fresh detail");
    };
    assert_eq!(detail.info.package, "com.example.notes");
    assert!(
        log_text(&h)
            .contains("'pm' 'grant' 'com.example.notes' 'android.permission.READ_CONTACTS'")
    );
    h.quit(true);
}

#[test]
fn set_app_op_refreshes_the_detail() {
    let mut h = Harness::new();
    h.with_adb(&permission_rules(AdbRule::ok("*\"'appops' 'set'\"*", "")));
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::SetAppOp {
            package: "com.example.notes".into(),
            op: "COARSE_LOCATION".into(),
            mode: AppOpMode::Deny,
        },
    );
    let ToolUpdate::AppDetail(detail) = h.wait_tool(&id, any_update) else {
        panic!("expected a fresh detail");
    };
    assert_eq!(detail.ops[1].name, "COARSE_LOCATION");
    assert!(
        log_text(&h).contains("'cmd' 'appops' 'set' 'com.example.notes' 'COARSE_LOCATION' 'deny'")
    );
    h.quit(true);
}

#[test]
fn failed_grant_shows_the_devices_reason() {
    let mut h = Harness::new();
    let refusal = AdbRule::ok(
        "*\"'pm' 'grant'\"*",
        "Exception occurred while executing 'grant':\njava.lang.SecurityException: Permission android.permission.INTERNET requested by com.example.notes is not a changeable permission type\n",
    )
    .exit(255);
    h.with_adb(&permission_rules(refusal));
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::SetPermission {
            package: "com.example.notes".into(),
            permission: "android.permission.INTERNET".into(),
            grant: true,
        },
    );
    let ToolUpdate::Failed(e) = h.wait_tool(&id, any_update) else {
        panic!("expected a failure");
    };
    assert!(
        e.details.contains("not a changeable permission type"),
        "{e:?}"
    );
    h.quit(true);
}

#[test]
fn bad_permission_and_op_names_never_reach_adb() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for (permission, op) in [
        ("CAMERA;reboot", "CAMERA"),
        ("android.permission.CAMERA", "camera"),
    ] {
        let cmd = if op == "CAMERA" {
            ToolCommand::SetPermission {
                package: "com.example.notes".into(),
                permission: permission.into(),
                grant: true,
            }
        } else {
            ToolCommand::SetAppOp {
                package: "com.example.notes".into(),
                op: op.into(),
                mode: AppOpMode::Allow,
            }
        };
        tool(&h, &id, cmd);
        let u = h.wait_tool(&id, any_update);
        assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    }
    let log = log_text(&h);
    assert!(!log.contains("'pm' 'grant'") && !log.contains("'appops' 'set'"));
    h.quit(true);
}

#[test]
fn a_forged_debuggable_flag_does_not_decide_debuggable() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok("*run-as*", "")
            .then("echo 'run-as: package not debuggable' >&2")
            .exit(1),
        AdbRule::ok(
            "*exec-out*\"'dumpsys' 'package'\"*",
            aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES,
        ),
    ]);
    let id = h.running(DeviceKind::PlayStore);
    tool(&h, &id, ToolCommand::AppDetail("com.example.notes".into()));
    let ToolUpdate::AppDetail(detail) = h.wait_tool(&id, any_update) else {
        panic!("expected the detail");
    };
    assert!(detail.info.debuggable, "the dump says so");
    assert_eq!(detail.debuggable, Some(false));
    h.quit(true);
}

#[test]
fn app_detail_failures_name_the_package_and_a_bad_name_never_reaches_adb() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok(
        "*exec-out*",
        "Unable to find package: com.example.gone\n",
    )]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AppDetail("com.example.gone".into()));
    let u = h.wait_tool(&id, |u| {
        matches!(
            u,
            ToolUpdate::AppDetail(_) | ToolUpdate::AppDetailFailed { .. }
        )
    });
    assert!(
        matches!(&u, ToolUpdate::AppDetailFailed { package, .. } if package == "com.example.gone"),
        "{u:?}"
    );
    let before = argv(&h.adb_log).len();
    tool(&h, &id, ToolCommand::AppDetail("a b; reboot".into()));
    let u = h.wait_tool(&id, |u| {
        matches!(
            u,
            ToolUpdate::AppDetail(_) | ToolUpdate::AppDetailFailed { .. }
        )
    });
    assert!(matches!(u, ToolUpdate::AppDetailFailed { .. }), "{u:?}");
    // The bad name never reaches adb. (The first AppDetail's late adb
    // calls may land after `before`, so a plain `dumpsys` is no proof.)
    let extra = argv(&h.adb_log)[before..].join(" ");
    assert!(
        !extra.contains("reboot") && !extra.contains("a b"),
        "{extra}"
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
        let ToolUpdate::FilesFailed { path, error: e } = h.wait_tool(&id, any_update) else {
            panic!("expected a failed listing");
        };
        assert_eq!(path, "/data");
        assert_eq!(e.title, "Couldn't open /data");
        assert!(e.next_step.contains(part), "{e:?}");
        h.quit(true);
    }
}

#[test]
fn pull_saves_hostile_names_inside_the_exports_dir() {
    let mut h = Harness::new();
    h.with_adb(&[cat_pk()]);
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
fn a_file_pull_never_uses_adb_pull() {
    let mut h = Harness::new();
    // A hostile device answering `adb pull` with a whole tree of its own names.
    let evil = h.tmp.path().join("evil");
    h.with_adb(&[
        AdbRule::ok("*\" pull \"*", "").then(&format!(
            "mkdir -p '{0}/x'; echo no > '{0}/x/../escape'; echo no > '{0}/x/inner'",
            evil.display()
        )),
        cat_pk(),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/link-to-dir".into()));
    let p = saved(h.wait_tool(&id, any_update), "File");
    assert!(p.is_file(), "{p:?}");
    assert_eq!(std::fs::read(&p).unwrap(), b"PK\x03\x04");
    assert!(!argv(&h.adb_log).iter().any(|a| a == "pull"));
    assert!(!evil.exists());
    assert_eq!(names(&h.exports().join("AndroidEmulator")).len(), 1);
    h.quit(true);
}

#[test]
fn pulling_a_folder_as_a_file_fails_and_leaves_nothing() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*'cat'*", "cat: /sdcard/DCIM: Is a directory\n").exit(1)]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/DCIM".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    assert!(names(&h.exports().join("AndroidEmulator")).is_empty());
    h.quit(true);
}

#[test]
fn a_cat_error_without_the_marker_is_not_saved_as_the_file() {
    let mut h = Harness::new();
    // exec-out has no exit status: the error text arrives as plain output.
    h.with_adb(&[AdbRule::ok(
        "*exec-out*\"'sh' '-c' 'cat --\"*",
        "cat: /sdcard/DCIM: Is a directory\n",
    )]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/DCIM".into()));
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => assert!(
            e.next_step.contains("The device couldn't read that file"),
            "{e:?}"
        ),
        other => panic!("expected a failure, got {other:?}"),
    }
    assert!(names(&h.exports().join("AndroidEmulator")).is_empty());
    h.quit(true);
}

#[test]
fn pull_neutralises_autorun_names() {
    let mut h = Harness::new();
    h.with_adb(&[cat_pk()]);
    let id = h.running(DeviceKind::Research);
    for (remote, want) in [
        ("/sdcard/Report.scf", "Report.scf.txt"),
        ("/sdcard/x.library-ms", "x.library-ms.txt"),
        ("/sdcard/x.terminal", "x.terminal.txt"),
        ("/sdcard/Desktop.ini", "Desktop.ini.txt"),
        ("/sdcard/a.bin", "a.bin"),
    ] {
        tool(&h, &id, ToolCommand::Pull(remote.into()));
        let p = saved(h.wait_tool(&id, any_update), "File");
        assert_eq!(p.file_name().and_then(|n| n.to_str()), Some(want));
    }
    h.quit(true);
}

#[test]
fn export_apk_split_names_neutralise_autorun_names() {
    // The split names come from the device's `pm path` answer: untrusted.
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*\"'pm' 'path'\"*",
            "package:/data/app/x/base.apk\npackage:/data/app/x/evil.url\n",
        ),
        cat_pk(),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ExportApk("com.example.notes".into()));
    let dir = saved(h.wait_tool(&id, any_update), "APK");
    assert_eq!(names(&dir), ["base.apk", "evil.url.txt"]);
    h.quit(true);
}

#[test]
fn a_file_pull_uses_a_fresh_marker_each_time_and_strips_it() {
    let mut h = Harness::new();
    h.with_adb(&[cat_pk()]);
    let id = h.running(DeviceKind::Research);
    for _ in 0..2 {
        tool(&h, &id, ToolCommand::Pull("/sdcard/a.bin".into()));
        let p = saved(h.wait_tool(&id, any_update), "File");
        assert_eq!(std::fs::read(&p).unwrap(), b"PK\x03\x04");
    }
    // The marker is the last argument of each read: 16 hex digits, quoted.
    let lines = argv(&h.adb_log);
    let markers: Vec<String> = lines
        .iter()
        .filter_map(|l| l.strip_prefix('\'')?.strip_suffix('\''))
        .filter(|m| m.len() == 16 && m.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect();
    assert_eq!(markers.len(), 2, "{markers:?}");
    assert_ne!(markers[0], markers[1]);
    h.quit(true);
}

#[test]
fn a_path_that_could_be_an_option_is_refused_before_adb_runs() {
    let mut h = Harness::new();
    h.with_adb(&[cat_pk()]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("-x".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    assert!(!log_text(&h).contains("exec-out"));
    h.quit(true);
}

#[test]
fn pull_folder_extracts_with_our_own_code_and_skips_links() {
    let mut h = Harness::new();
    let src = h.tmp.path().join("fixture");
    std::fs::create_dir_all(src.join("Pics/sub")).unwrap();
    std::fs::write(src.join("Pics/a.txt"), "hello").unwrap();
    std::fs::write(src.join("Pics/sub/b.txt"), "deep").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", src.join("Pics/link")).unwrap();
    h.with_adb(&[
        AdbRule::ok("*exec-out*", "").then(&format!("tar -cf - -C '{}' Pics", src.display()))
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullFolder("/sdcard/Pics/".into()));
    let dir = saved(h.wait_tool(&id, any_update), "Folder");
    assert_eq!(dir.file_name().and_then(|n| n.to_str()), Some("Pics"));
    assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "hello");
    assert_eq!(
        std::fs::read_to_string(dir.join("sub/b.txt")).unwrap(),
        "deep"
    );
    assert!(std::fs::symlink_metadata(dir.join("link")).is_err());
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Done(m) => assert!(m.contains("1 links skipped"), "{m}"),
        other => panic!("expected the skipped note, got {other:?}"),
    }
    assert!(
        log_text(&h).contains(
            "exec-out 'sh' '-c' 'tar -cf - -C \"$1\" -- \"$2\" 2>/dev/null' 'sh' '/sdcard' './Pics'"
        ),
        "{}",
        log_text(&h)
    );
    // Only the folder is left in the exports folder (no temporary folders).
    assert_eq!(names(&h.exports().join("AndroidEmulator")), ["Pics"]);
    h.quit(true);
}

#[test]
fn a_folder_named_like_a_tar_option_is_passed_as_a_plain_operand() {
    let mut h = Harness::new();
    let src = h.tmp.path().join("fixture");
    let name = "--checkpoint-action=exec=x";
    std::fs::create_dir_all(src.join(name)).unwrap();
    std::fs::write(src.join(name).join("a.txt"), "hi").unwrap();
    h.with_adb(&[AdbRule::ok("*exec-out*", "")
        .then(&format!("tar -cf - -C '{}' -- './{name}'", src.display()))]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullFolder(format!("/sdcard/{name}")));
    let dir = saved(h.wait_tool(&id, any_update), "Folder");
    assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "hi");
    let log = log_text(&h);
    assert!(
        log.contains(&format!("'/sdcard' './{name}'")),
        "the name is only ever an operand after `--`: {log}"
    );
    h.quit(true);
}

#[test]
fn a_folder_stream_that_stops_early_keeps_what_arrived() {
    let mut h = Harness::new();
    let src = h.tmp.path().join("fixture");
    std::fs::create_dir_all(src.join("Pics")).unwrap();
    std::fs::write(src.join("Pics/a.txt"), "hello").unwrap();
    std::fs::write(src.join("Pics/b.bin"), vec![7u8; 5000]).unwrap();
    h.with_adb(&[AdbRule::ok("*exec-out*", "").then(&format!(
        "COPYFILE_DISABLE=1 tar -cf - -C '{}' Pics/a.txt Pics/b.bin | head -c 2560",
        src.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullFolder("/sdcard/Pics".into()));
    let dir = saved(h.wait_tool(&id, any_update), "Folder");
    assert_eq!(names(&dir), ["a.txt"]);
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Done(m) => assert!(
            m.contains("The copy stopped early; 1 files were saved"),
            "{m}"
        ),
        other => panic!("expected the early-stop note, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn an_unreadable_folder_is_not_published_as_saved() {
    let mut h = Harness::new();
    // `tar` fails with its errors sent to /dev/null: the stream is empty.
    h.with_adb(&[AdbRule::ok("*exec-out*", "")]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullFolder("/data/secret".into()));
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => assert!(e.next_step.contains("Nothing came"), "{e:?}"),
        other => panic!("expected a failure, got {other:?}"),
    }
    assert!(names(&h.exports().join("AndroidEmulator")).is_empty());
    h.quit(true);
}

#[test]
fn pull_folder_of_garbage_fails_and_leaves_nothing() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*", "").then("head -c 4096 /dev/zero | tr '\\0' x")]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullFolder("/sdcard/Pics".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    assert!(names(&h.exports().join("AndroidEmulator")).is_empty());
    h.quit(true);
}

/// A transfer for a device that isn't running is refused, and its action ends
/// (so the UI's busy state doesn't stay on).
#[test]
fn a_transfer_for_a_stopped_device_fails_and_ends_its_action() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let _running = h.running(DeviceKind::Research);
    let stopped = h.create("Stopped");
    tool(&h, &stopped, ToolCommand::Pull("/sdcard/a.bin".into()));
    match h.wait_tool(&stopped, any_update) {
        ToolUpdate::Failed(e) => assert!(e.title.contains("isn't running"), "{e:?}"),
        other => panic!("expected a failure, got {other:?}"),
    }
    let ended = h.wait_tool(&stopped, |u| matches!(u, ToolUpdate::ActionEnded(_)));
    assert!(
        matches!(&ended, ToolUpdate::ActionEnded(k) if k == "pull:/sdcard/a.bin"),
        "{ended:?}"
    );
    h.quit(true);
}

#[test]
fn a_cancelled_push_shows_no_more_progress_while_it_cleans_up() {
    let mut h = Harness::new();
    h.with_adb(&[
        // Upload's free-name script: the name is free.
        AdbRule::ok("*aemu_upload*", "")
            .then(r#"for a; do p=$m; m=$a; done; printf '%s:1:7' "$p""#),
        AdbRule::ok("*\" push \"*", "").then("sleep 5"),
        // Removing the partial file takes a while.
        AdbRule::ok("*rmdir*", "").then("sleep 2"),
    ]);
    let id = h.running(DeviceKind::Research);
    let local = h.tmp.path().join("big.bin");
    std::fs::write(&local, "data").unwrap();
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![local],
            remote_dir: "/sdcard/".into(),
        },
    );
    // It ticks while it runs.
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Progress { .. }));
    tool(&h, &id, ToolCommand::CancelTransfer);
    let note = h.wait_tool(&id, |u| matches!(u, ToolUpdate::Done(_)));
    assert!(
        matches!(&note, ToolUpdate::Done(m) if m == "Cancelled"),
        "{note:?}"
    );
    let next = h.wait_tool(&id, |u| {
        matches!(u, ToolUpdate::Progress { .. } | ToolUpdate::Done(_))
    });
    assert!(
        matches!(&next, ToolUpdate::Done(m) if m.starts_with("Cancelled. ")),
        "{next:?}"
    );
    h.quit(true);
}

#[test]
fn push_copies_files_into_the_folder_and_relists() {
    let mut h = Harness::new();
    h.with_adb(&[
        // Upload's free-name script: the name is free.
        AdbRule::ok("*aemu_upload*", "")
            .then(r#"for a; do p=$m; m=$a; done; printf '%s:1:7' "$p""#),
        // On a Research device the file goes to a new staging folder, is
        // handed to the shell user, who fills the claimed name: each step
        // prints its marker, the last argument.
        AdbRule::ok("*mkdir*aemu-upload-*", "").then(r#"for a; do m=$a; done; printf %s "$m""#),
        AdbRule::ok("*\"chown -hR\"*", "").then(r#"for a; do m=$a; done; printf %s "$m""#),
        AdbRule::ok("*\"cat < \"*", "").then(r#"for a; do m=$a; done; printf %s "$m""#),
        AdbRule::ok("*\"'ls'\"*", LS_LA_SDCARD),
    ]);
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
        matches!(&u, ToolUpdate::Done(m) if m == "Uploaded hello.txt to /sdcard/"),
        "{u:?}"
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Files { path, .. } if path == "/sdcard/"),
        "{u:?}"
    );
    let lines = argv(&h.adb_log);
    // Pushed into staging as root, then copied into the claimed name as
    // the shell user (never pushed straight into shared storage).
    assert!(
        lines.windows(3).any(|w| w[0] == "push"
            && w[1] == local.display().to_string()
            && w[2].starts_with("/data/local/tmp/aemu-upload-")
            && w[2].ends_with("/f")),
        "{lines:?}"
    );
    // The move into place, after the push, as the shell user.
    let text = lines.join(" ");
    let place = text.find("aemu-place:").unwrap_or_else(|| panic!("{text}"));
    let pushed = text.find(" push ").expect("pushed");
    let su = text[..place]
        .rfind("'su' '2000'")
        .expect("as the shell user");
    assert!(pushed < su, "{text}");
    assert!(
        text[place..].contains("'/sdcard' 'hello.txt' '/data/local/tmp/aemu-upload-"),
        "{text}"
    );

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
        let is_listing = matches!(cmd, ToolCommand::ListFiles(_));
        tool(&h, &id, cmd);
        let u = h.wait_tool(&id, any_update);
        if is_listing {
            assert!(matches!(u, ToolUpdate::FilesFailed { .. }), "{u:?}");
        } else {
            assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
        }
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
    h.with_adb(&[AdbRule::ok("*exec-out*", "")
        .then(r#"sleep 0.3; printf '%s' "$*"; for a; do :; done; eval "printf %s $a""#)]);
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
        cat_pk(),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ExportApk("com.example.notes".into()));
    let dir = saved(h.wait_tool(&id, any_update), "APK");
    assert_eq!(names(&dir), ["base-2.apk", "base.apk"]);
    h.quit(true);
}

const PS_RULE: &str = "*\"'ps' '-A'\"*";

/// Collects `Logcat` batches until `total` lines arrived (or the wait ends).
fn collect_logcat(h: &mut Harness, id: &str, total: usize) -> Vec<Vec<LogLine>> {
    let mut batches: Vec<Vec<LogLine>> = vec![];
    while batches.iter().map(Vec::len).sum::<usize>() < total {
        match h.wait_tool(id, |u| matches!(u, ToolUpdate::Logcat(_))) {
            ToolUpdate::Logcat(b) => batches.push(b),
            _ => unreachable!(),
        }
    }
    batches
}

fn failed_text(u: &ToolUpdate) -> String {
    let ToolUpdate::Failed(e) = u else {
        panic!("expected a failure, got {u:?}");
    };
    format!("{} {} {}", e.title, e.next_step, e.details)
}

fn pid_alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

fn wait_for_file_within(path: &Path, limit: std::time::Duration) -> String {
    let end = std::time::Instant::now() + limit;
    loop {
        if let Ok(t) = std::fs::read_to_string(path)
            && t.ends_with('\n')
        {
            return t;
        }
        assert!(
            std::time::Instant::now() < end,
            "{} never came",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn wait_for_file(path: &Path) -> String {
    for _ in 0..200 {
        if let Ok(t) = std::fs::read_to_string(path)
            && t.ends_with('\n')
        {
            return t;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{} was never written", path.display());
}

fn wait_until_dead(pids: &[i32]) {
    for _ in 0..100 {
        if pids.iter().all(|p| !pid_alive(*p)) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the stream processes {pids:?} are still running");
}

#[test]
fn processes_are_listed() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok(PS_RULE, PS_A)]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ListProcesses);
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::Processes(list) = u else {
        panic!("expected processes, got {u:?}");
    };
    assert_eq!(list.len(), 6);
    assert!(
        list.iter()
            .any(|p| p.pid == 4021 && p.name == "com.example.notes")
    );
    h.quit(true);
}

#[test]
fn process_detail_is_one_script_with_the_pid_and_a_marker_as_arguments() {
    use aemu_testkit::fixtures::proc_detail_sh;
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*\"'sh' '-c'\"*", "").then(&proc_detail_sh("ok"))]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ProcessDetail(4021));
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::ProcessDetail(d) = u else {
        panic!("expected a detail, got {u:?}");
    };
    assert_eq!(d.pid, 4021);
    assert!(d.cmdline.starts_with("com.example.notes:sync"), "{d:?}");
    assert!(d.cmdline.contains("---status"), "a forged line stays text");
    assert_eq!(d.uid, Some(10190));
    assert_eq!(d.package.as_deref(), Some("com.example.notes"));
    assert_eq!(d.uid_packages, ["com.example.notes"]);
    assert_eq!(d.parent, Some((300, "zygote64".to_owned())));
    assert_eq!(d.ports.len(), 1, "{d:?}");
    assert_eq!(d.ports[0].port, 8080);
    assert_eq!(d.files, vec!["/dev/null".to_owned()]);
    assert_eq!(d.root_only_note, None);
    let log = log_text(&h);
    assert!(log.contains("exec-out 'sh' '-c'"), "{log}");
    assert!(log.contains("'4021'"), "{log}");
    assert_eq!(log.matches("exec-out").count(), 1, "{log}");
    h.quit(true);
}

#[test]
fn process_detail_without_fd_access_says_so_and_a_bad_pid_is_refused() {
    use aemu_testkit::fixtures::proc_detail_sh;
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*\"'sh' '-c'\"*", "").then(&proc_detail_sh("denied"))]);
    let id = h.running(DeviceKind::PlayStore);
    tool(&h, &id, ToolCommand::ProcessDetail(4021));
    let ToolUpdate::ProcessDetail(d) = h.wait_tool(&id, any_update) else {
        panic!("expected a detail");
    };
    assert!(d.ports.is_empty() && d.files.is_empty());
    assert!(d.root_only_note.is_some());
    assert_eq!(d.uid, Some(10190));
    for pid in [0, 4_194_305] {
        tool(&h, &id, ToolCommand::ProcessDetail(pid));
        let u = h.wait_tool(&id, any_update);
        assert!(
            matches!(&u, ToolUpdate::ProcessDetailFailed { pid: p, .. } if *p == pid),
            "{u:?}"
        );
    }
    assert_eq!(log_text(&h).matches("exec-out").count(), 1);
    h.quit(true);
}

#[test]
fn process_properties_are_one_script_and_a_bad_pid_is_refused() {
    use aemu_testkit::fixtures::proc_props_sh;
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*\"'sh' '-c'\"*", "").then(&proc_props_sh())]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ProcessProperties(4021));
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::ProcessProperties(p) = u else {
        panic!("expected properties, got {u:?}");
    };
    assert_eq!(p.pid, 4021);
    assert_eq!(p.user.as_deref(), Some("u0_a190"));
    assert_eq!(p.threads, Some(12));
    assert_eq!(
        p.exe.as_ref().and_then(|e| e.exact.as_deref()),
        Some("/system/bin/app_process64")
    );
    assert_eq!(p.fds, Some(42));
    let log = log_text(&h);
    assert!(log.contains("exec-out 'sh' '-c'"), "{log}");
    assert!(log.contains("'4021'"), "{log}");
    for pid in [0, 4_194_305] {
        tool(&h, &id, ToolCommand::ProcessProperties(pid));
        let u = h.wait_tool(&id, any_update);
        assert!(
            matches!(&u, ToolUpdate::ProcessPropertiesFailed { pid: p, .. } if *p == pid),
            "{u:?}"
        );
    }
    assert_eq!(log_text(&h).matches("exec-out").count(), 1);
    h.quit(true);
}

#[test]
fn kill_process_needs_a_research_device() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok(PS_RULE, PS_A)]);
    let id = h.running(DeviceKind::PlayStore);
    tool(&h, &id, ToolCommand::KillProcess(4021));
    let u = h.wait_tool(&id, any_update);
    assert!(failed_text(&u).contains("Play Store"), "{u:?}");
    assert!(!log_text(&h).contains("'kill'"), "{}", log_text(&h));
    h.quit(true);

    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok("*\"'kill' '-0' '4021'\"*", "")
            .then("echo 'kill: 4021: No such process' >&2")
            .exit(1),
        AdbRule::ok(PS_RULE, PS_A),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::KillProcess(1));
    let u = h.wait_tool(&id, any_update);
    assert!(
        failed_text(&u).contains("That process can't be stopped"),
        "{u:?}"
    );
    assert!(!log_text(&h).contains("'kill'"), "{}", log_text(&h));
    tool(&h, &id, ToolCommand::KillProcess(4021));
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m == "Stopped process 4021"),
        "{u:?}"
    );
    assert!(log_text(&h).contains("'kill' '4021'"), "{}", log_text(&h));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Processes(_)), "{u:?}");
    h.quit(true);
}

#[test]
fn a_process_that_will_not_die_is_reported_not_called_stopped() {
    let mut h = Harness::new();
    // `kill -0` always succeeds: the process never goes away.
    h.with_adb(&[AdbRule::ok(PS_RULE, PS_A)]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::KillProcess(4021));
    let u = h.wait_tool(&id, any_update);
    assert!(
        failed_text(&u).contains("Process 4021 didn't stop"),
        "{u:?}"
    );
    let log = log_text(&h);
    assert!(
        log.contains("'kill' '4021'") && log.contains("'kill' '-9' '4021'"),
        "{log}"
    );
    h.quit(true);
}

#[test]
fn logcat_lines_arrive_parsed_and_tagged_with_process() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*logcat*", LOGCAT_THREADTIME).then("exec sleep 600"),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    let lines: Vec<LogLine> = collect_logcat(&mut h, &id, 5)
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(lines.len(), 5, "{lines:?}");
    let notes = lines
        .iter()
        .find(|l| l.tag == "NotesApp")
        .expect("a NotesApp line");
    assert_eq!(notes.process.as_deref(), Some("com.example.notes"));
    assert!(lines.iter().all(|l| !l.message.contains("beginning of")));
    tool(&h, &id, ToolCommand::StopLogcat);
    h.quit(true);
}

/// The log ring is fed by the Logcat tab's own stream (no second logcat),
/// the `logcat` tool answers from it, and once the stream stops it says
/// there are no lines (D20.9).
#[test]
fn the_logcat_tool_reads_the_ring_of_the_running_stream() {
    use aemu_core::McpHandler;
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*logcat*", LOGCAT_THREADTIME).then("exec sleep 600"),
    ]);
    let id = h.running(DeviceKind::Research);
    let mcp = h.handle().mcp();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ask = |query: &str| {
        let r = rt.block_on(mcp.call("logcat", serde_json::json!({"device": id, "query": query})));
        assert!(!r.is_error, "{}", r.text);
        r.structured.unwrap()
    };
    assert_eq!(ask("")["status"], aemu_core::NO_LOG_LINES);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    collect_logcat(&mut h, &id, 5);
    let all = ask("");
    assert_eq!(all["total"], 5, "{all}");
    let notes = ask("tag:NotesApp");
    assert_eq!(notes["total"], 2, "{notes}");
    assert_eq!(notes["lines"][0]["process"], "com.example.notes");
    // The stop goes through the command loop: wait (bounded) for it.
    tool(&h, &id, ToolCommand::StopLogcat);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut stopped = ask("");
    while stopped["status"] != aemu_core::NO_LOG_LINES && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
        stopped = ask("");
    }
    assert_eq!(stopped["status"], aemu_core::NO_LOG_LINES, "{stopped}");
    let logcats = argv(&h.adb_log)
        .iter()
        .filter(|a| a.contains("logcat") && !a.contains("pidof"))
        .count();
    assert_eq!(logcats, 1, "{:?}", argv(&h.adb_log));
    h.quit(true);
}

#[test]
fn the_system_server_pid_is_asked_of_the_device_before_the_first_log_line() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*pidof*", "1830\n"),
        AdbRule::ok("*logcat*", LOGCAT_THREADTIME).then("exec sleep 600"),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    let first = h.wait_tool(&id, |u| {
        matches!(u, ToolUpdate::SystemPid(_) | ToolUpdate::Logcat(_))
    });
    assert!(
        matches!(first, ToolUpdate::SystemPid(Some(1830))),
        "{first:?}"
    );
    tool(&h, &id, ToolCommand::StopLogcat);
    h.quit(true);
}

#[test]
fn logcat_batches_are_bounded() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*logcat*", "").then(
            "i=0; while [ $i -lt 3000 ]; do echo \"12-15 10:00:00.000  4021  4021 I T: m$i\"; i=$((i+1)); done; exec sleep 600",
        ),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    let batches = collect_logcat(&mut h, &id, 3000);
    assert!(
        batches.iter().all(|b| b.len() <= 500),
        "a batch was too big"
    );
    let messages: Vec<String> = batches.into_iter().flatten().map(|l| l.message).collect();
    let want: Vec<String> = (0..3000).map(|i| format!("m{i}")).collect();
    assert_eq!(messages, want);
    h.quit(true);
}

#[test]
fn a_failed_logcat_start_is_reported_as_such() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::LogcatFailed(e) = u else {
        panic!("expected a failed logcat start, got {u:?}");
    };
    assert!(e.title.contains("isn't running"), "{e:?}");
    h.quit(true);
}

#[test]
fn logcat_end_is_reported_when_adb_exits() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*logcat*", LOGCAT_THREADTIME),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::LogcatEnded));
    h.quit(true);
}

#[test]
fn stopping_the_device_ends_its_streams() {
    let mut h = Harness::new();
    let logcat_pid = h.tmp.path().join("logcat.pid");
    let shell_pid = h.tmp.path().join("shell.pid");
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*logcat*", "").then(&format!(
            "echo $$ > '{}'; exec sleep 600",
            logcat_pid.display()
        )),
        AdbRule::ok("*\"shell -t -t\"*", "").then(&format!(
            "echo $$ > '{}'; exec sleep 600",
            shell_pid.display()
        )),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    let pids: Vec<i32> = [&logcat_pid, &shell_pid]
        .iter()
        .map(|p| wait_for_file(p).trim().parse().unwrap())
        .collect();
    assert!(pids.iter().all(|p| pid_alive(*p)));
    h.send(Command::StopDevice(id.clone()));
    wait_until_dead(&pids);
    h.quit(true);
}

#[test]
fn close_all_ends_the_streams_without_an_ended_update() {
    let mut h = Harness::new();
    let logcat_pid = h.tmp.path().join("logcat.pid");
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        AdbRule::ok("*logcat*", "").then(&format!(
            "echo $$ > '{}'; exec sleep 600",
            logcat_pid.display()
        )),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    let pid: i32 = wait_for_file(&logcat_pid).trim().parse().unwrap();
    tool(&h, &id, ToolCommand::CloseAll);
    wait_until_dead(&[pid]);
    assert!(!h.seen.iter().any(|e| matches!(
        e,
        Event::Tool {
            update: ToolUpdate::LogcatEnded,
            ..
        }
    )));
    h.quit(true);
}

#[test]
fn quitting_the_app_ends_streams_of_devices_left_running() {
    let mut h = Harness::new();
    let shell_pid = h.tmp.path().join("shell.pid");
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(&format!(
        "echo $$ > '{}'; exec sleep 600",
        shell_pid.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    let pid: i32 = wait_for_file(&shell_pid).trim().parse().unwrap();
    h.quit(false);
    wait_until_dead(&[pid]);
}

/// Reads shell data updates until `text` has shown up in the output.
fn read_until(h: &mut Harness, id: &str, text: &str) -> String {
    let mut got = Vec::new();
    while !String::from_utf8_lossy(&got).contains(text) {
        match h.wait_tool(id, |u| matches!(u, ToolUpdate::ShellData { .. })) {
            ToolUpdate::ShellData { bytes, .. } => got.extend(bytes.into_inner()),
            _ => unreachable!(),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

const ECHO_LOOP: &str = r#"stty raw -echo; while read -r l; do echo "out:$l"; done"#;

#[test]
fn shell_session_takes_bytes_and_streams_output() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(ECHO_LOOP)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: b"id\n".to_vec().into(),
        },
    );
    read_until(&mut h, &id, "out:id");
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn the_session_starts_at_the_asked_size_and_follows_resizes() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(
        "trap 'echo size=$(stty size)' WINCH; echo first=$(stty size); while :; do sleep 0.05; done",
    )]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 30,
            cols: 100,
            request: 1,
        },
    );
    read_until(&mut h, &id, "first=30 100");
    tool(
        &h,
        &id,
        ToolCommand::ShellResize {
            session: S0,
            rows: 41,
            cols: 133,
        },
    );
    read_until(&mut h, &id, "size=41 133");
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn too_much_input_at_once_is_refused() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then("sleep 600")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: vec![b'x'; 64 * 1024 + 1].into(),
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Failed(_)));
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

/// Counts the bytes of the shell updates waiting in the event channel, then
/// drops them (which hands back their credit).
fn drain_shell(h: &Harness, id: &str) -> Vec<u8> {
    let mut got = vec![];
    while let Ok(e) = h.handle().events.try_recv() {
        if let Event::Tool {
            id: i,
            update: ToolUpdate::ShellData { bytes: b, .. },
            ..
        } = e
            && i == id
        {
            got.extend(b.into_inner());
        }
    }
    got
}

#[test]
fn a_shell_flood_nobody_reads_is_bounded_and_the_drop_is_reported() {
    const TOTAL: usize = 24_000_000;
    let mut h = Harness::new();
    // The fake notes when the whole flood has been written.
    let flooded = h.tmp.path().join("flooded");
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(&format!(
        r#"stty raw -echo; head -c {TOTAL} /dev/zero | tr '\0' q; echo done > '{}'; read -r l; echo "got:$l""#,
        flooded.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    // Nobody reads the events while the flood goes by (however long that
    // takes on a busy machine); then the core gets a moment for the tail.
    wait_for_file_within(&flooded, std::time::Duration::from_secs(60));
    std::thread::sleep(std::time::Duration::from_millis(300));
    let first = drain_shell(&h, &id);
    assert!(!first.is_empty());
    assert!(first.len() < TOTAL, "{} bytes were queued", first.len());
    assert!(
        first.len() <= 4 * 1024 * 1024 + 64 * 1024,
        "{} bytes",
        first.len()
    );
    // The UI has caught up (the events are gone): the next output carries
    // the marker for what was dropped.
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: b"x\n".to_vec().into(),
        },
    );
    let mut rest = String::new();
    let mut seen_q = first.iter().filter(|b| **b == b'q').count();
    while !rest.contains("got:x") {
        match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellData { .. })) {
            ToolUpdate::ShellData { bytes: b, .. } => {
                seen_q += b.iter().filter(|c| **c == b'q').count();
                rest.push_str(&String::from_utf8_lossy(&b));
            }
            _ => unreachable!(),
        }
    }
    // The marker may already be in `first`: if the core was still sending
    // the tail when it was drained, the credit handed back let the marker
    // out then.
    let all = String::from_utf8_lossy(&first).into_owned() + &rest;
    let end = all.find(" bytes dropped]").expect("a dropped-bytes marker");
    let start = all[..end].rfind('[').unwrap() + 1;
    let dropped: usize = all[start..end].parse().unwrap();
    assert!(dropped > 0);
    assert_eq!(
        seen_q + dropped,
        TOTAL,
        "every byte is either shown or counted"
    );
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn a_logcat_flood_nobody_reads_is_bounded() {
    const TOTAL: usize = 150_000;
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*logcat*", "").then(&format!(
        r#"seq 1 {TOTAL} | while read -r n; do echo "12-15 10:00:00.000  100  100 I Tag: m$n"; done; sleep 30"#
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    std::thread::sleep(std::time::Duration::from_secs(8));
    let mut seen = 0;
    while let Ok(e) = h.handle().events.try_recv() {
        if let Event::Tool {
            update: ToolUpdate::Logcat(l),
            ..
        } = e
        {
            seen += l.len();
        }
    }
    assert!(seen > 0);
    assert!(seen <= 20_000 + 500, "{seen} lines were queued");
    tool(&h, &id, ToolCommand::StopLogcat);
    h.quit(true);
}

/// Waits for the update that says the shell is open, and returns whether it
/// runs as root.
fn shell_opened_as(h: &mut Harness, id: &str) -> bool {
    match h.wait_tool(id, |u| matches!(u, ToolUpdate::ShellOpened { .. })) {
        ToolUpdate::ShellOpened { root, .. } => root,
        _ => unreachable!(),
    }
}

#[test]
fn a_play_store_device_gets_a_shell_without_root() {
    let mut h = Harness::new();
    scripted_adb(
        &h.bin(),
        &[
            AdbRule::ok("*\"'id' '-u'\"*", "2000\n"),
            AdbRule::ok("*\"shell -t -t\"*", "").then(ECHO_LOOP),
        ],
    );
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: b"id\n".to_vec().into(),
        },
    );
    assert!(!shell_opened_as(&mut h, &id), "the shell user is not root");
    read_until(&mut h, &id, "out:id");
    // Root was never asked for.
    assert_eq!(root_count(&h), 0, "{:?}", argv(&h.adb_log));
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn a_research_shell_says_whether_it_really_runs_as_root() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then("sleep 600")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    assert!(shell_opened_as(&mut h, &id));
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn a_research_shell_that_is_not_root_says_so() {
    let mut h = Harness::new();
    // The first `id -u` (getting root) says 0, every later one 2000.
    let counter = h.tmp.path().join("id-count");
    let answer = format!(
        "n=$(cat '{c}' 2>/dev/null || echo 0); echo $((n+1)) > '{c}'; if [ \"$n\" = 0 ]; then echo 0; else echo 2000; fi",
        c = counter.display()
    );
    scripted_adb(
        &h.bin(),
        &[
            AdbRule::ok("*\" root\"*", "restarting adbd as root\n"),
            AdbRule::ok("*\"'id' '-u'\"*", "").then(&answer),
            AdbRule::ok("*\"shell -t -t\"*", "").then("sleep 600"),
        ],
    );
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    assert!(!shell_opened_as(&mut h, &id));
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn shell_input_is_capped_per_write_and_needs_an_open_shell() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "")
        .then(r#"stty raw -echo; echo ready; echo "out:$(head -c 65536 | wc -c | tr -d ' ')""#)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: b"id".to_vec().into(),
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(failed_text(&u).contains("The shell isn't open"), "{u:?}");
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: vec![b'a'; 64 * 1024 + 1].into(),
        },
    );
    let u = h.wait_tool(&id, |u| matches!(u, ToolUpdate::Failed(_)));
    assert!(failed_text(&u).contains("too much"), "{u:?}");
    read_until(&mut h, &id, "ready");
    // A write at the limit is sent, and it is what the fake counts.
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: vec![b'a'; 64 * 1024].into(),
        },
    );
    read_until(&mut h, &id, "out:65536");
    h.quit(true);
}

#[test]
fn save_log_writes_a_text_file() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::SaveLog("a\nb\n".into()));
    let p = saved(h.wait_tool(&id, any_update), "Logcat");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "a\nb\n");
    assert_eq!(p.parent().unwrap(), h.exports().join("AndroidEmulator"));
    assert!(p.extension().is_some_and(|e| e == "txt"));
    // Works for a stopped device too, and never reuses a name.
    h.send(Command::StopDevice(id.clone()));
    h.wait_state(&id, |s| *s == RunState::Stopped);
    tool(&h, &id, ToolCommand::SaveLog("later".into()));
    let q = saved(h.wait_tool(&id, any_update), "Logcat");
    assert_ne!(p, q);
    h.quit(true);
}

/// After a start that was overtaken by a stop: whatever adb child the start
/// spawned (it writes its pid to `pid_file`) must be gone, and a started one
/// must not be reported.
fn assert_no_stream_left(pid_file: &Path) {
    std::thread::sleep(std::time::Duration::from_millis(1500));
    if let Ok(t) = std::fs::read_to_string(pid_file)
        && let Ok(pid) = t.trim().parse::<i32>()
    {
        wait_until_dead(&[pid]);
    }
}

fn logcat_rule(pid_file: &Path) -> AdbRule {
    AdbRule::ok("*logcat*", "").then(&format!(
        "echo $$ > '{}'; exec sleep 600",
        pid_file.display()
    ))
}

fn shell_rule(pid_file: &Path) -> AdbRule {
    AdbRule::ok("*\"shell -t -t\"*", "").then(&format!(
        "echo $$ > '{}'; exec sleep 600",
        pid_file.display()
    ))
}

#[test]
fn a_stop_right_after_start_logcat_leaves_no_process() {
    for stop in [ToolCommand::CloseAll, ToolCommand::StopLogcat] {
        let mut h = Harness::new();
        let pid_file = h.tmp.path().join("logcat.pid");
        h.with_adb(&[AdbRule::ok(PS_RULE, PS_A), logcat_rule(&pid_file)]);
        let id = h.running(DeviceKind::Research);
        tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
        tool(&h, &id, stop);
        assert_no_stream_left(&pid_file);
        h.quit(true);
    }
}

#[test]
fn a_close_right_after_open_shell_leaves_no_process() {
    for stop in [
        ToolCommand::CloseShell { session: S0 },
        ToolCommand::CloseAll,
    ] {
        let mut h = Harness::new();
        let pid_file = h.tmp.path().join("shell.pid");
        h.with_adb(&[shell_rule(&pid_file)]);
        let id = h.running(DeviceKind::Research);
        tool(
            &h,
            &id,
            ToolCommand::OpenShell {
                session: S0,
                rows: 24,
                cols: 80,
                request: 1,
            },
        );
        tool(&h, &id, stop);
        assert_no_stream_left(&pid_file);
        tool(
            &h,
            &id,
            ToolCommand::ShellInput {
                session: S0,
                bytes: b"id\n".to_vec().into(),
            },
        );
        let u = h.wait_tool(&id, any_update);
        assert!(failed_text(&u).contains("The shell isn't open"), "{u:?}");
        h.quit(true);
    }
}

#[test]
fn stop_logcat_and_close_shell_end_their_processes() {
    let mut h = Harness::new();
    let logcat_pid = h.tmp.path().join("logcat.pid");
    let shell_pid = h.tmp.path().join("shell.pid");
    h.with_adb(&[
        AdbRule::ok(PS_RULE, PS_A),
        logcat_rule(&logcat_pid),
        shell_rule(&shell_pid),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    let logcat: i32 = wait_for_file(&logcat_pid).trim().parse().unwrap();
    let shell: i32 = wait_for_file(&shell_pid).trim().parse().unwrap();
    tool(&h, &id, ToolCommand::StopLogcat);
    wait_until_dead(&[logcat]);
    assert!(pid_alive(shell));
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    wait_until_dead(&[shell]);
    h.quit(true);
}

#[test]
fn shell_input_typed_right_after_open_arrives_in_order() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(ECHO_LOOP)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    for l in ["a\n", "b\n", "c\n"] {
        tool(
            &h,
            &id,
            ToolCommand::ShellInput {
                session: S0,
                bytes: l.as_bytes().to_vec().into(),
            },
        );
    }
    let got = read_until(&mut h, &id, "out:c");
    let at = |m: &str| got.find(m).unwrap_or(usize::MAX);
    assert!(
        at("out:a") < at("out:b") && at("out:b") < at("out:c"),
        "{got:?}"
    );
    h.quit(true);
}

#[test]
fn shell_output_names_the_session_it_came_from() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(ECHO_LOOP)]);
    let id = h.running(DeviceKind::Research);
    let mut epochs = vec![];
    for request in [41, 42] {
        tool(
            &h,
            &id,
            ToolCommand::OpenShell {
                session: S0,
                rows: 24,
                cols: 80,
                request,
            },
        );
        let opened = match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellOpened { .. })) {
            ToolUpdate::ShellOpened {
                epoch, request: r, ..
            } => {
                assert_eq!(r, request, "the open's own number comes back");
                epoch
            }
            _ => unreachable!(),
        };
        tool(
            &h,
            &id,
            ToolCommand::ShellInput {
                session: S0,
                bytes: b"x\n".to_vec().into(),
            },
        );
        match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellData { .. })) {
            ToolUpdate::ShellData { epoch, .. } => {
                assert_eq!(epoch, opened, "output carries its session's epoch");
            }
            _ => unreachable!(),
        }
        epochs.push(opened);
        tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    }
    assert!(epochs[1] > epochs[0], "{epochs:?}");
    assert!(epochs[0] > 0);
    h.quit(true);
}

#[test]
fn a_shell_that_stops_reading_input_is_reported_and_the_session_stays() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok("*\"shell -t -t\"*", "").then("stty raw -echo; echo ready; exec sleep 600")
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    read_until(&mut h, &id, "ready");
    // Nobody reads: the terminal's input buffer fills and a write stalls.
    for _ in 0..60 {
        tool(
            &h,
            &id,
            ToolCommand::ShellInput {
                session: S0,
                bytes: vec![b'x'; 64 * 1024].into(),
            },
        );
    }
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellStalled { .. }));
    assert!(
        !h.seen.iter().any(|e| matches!(
            e,
            Event::Tool {
                update: ToolUpdate::ShellEnded { .. },
                ..
            }
        )),
        "the session lives on"
    );
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    h.quit(true);
}

#[test]
fn quitting_ends_a_shell_client_that_ignores_the_hangup_before_it_returns() {
    let mut h = Harness::new();
    let shell_pid = h.tmp.path().join("shell.pid");
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(&format!(
        "trap '' HUP; echo $$ > '{}'; i=0; while [ $i -lt 60 ] && kill -0 $PPID 2>/dev/null; do sleep 1; i=$((i+1)); done",
        shell_pid.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    let pid: i32 = wait_for_file(&shell_pid).trim().parse().unwrap();
    h.quit(false);
    // No waiting: quit gave the client its final signal before it returned.
    assert!(!pid_alive(pid), "the adb client outlived the quit");
}

/// Whether `pid` runs (a zombie waiting to be reaped doesn't count).
fn pid_running(pid: i32) -> bool {
    std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .is_ok_and(|o| {
            let stat = String::from_utf8_lossy(&o.stdout);
            !stat.trim().is_empty() && !stat.trim().starts_with('Z')
        })
}

#[test]
fn quitting_stops_a_running_transfer_before_it_returns() {
    let mut h = Harness::new();
    let pid_file = h.tmp.path().join("pull.pid");
    let seen = h.tmp.path().join("at-kill-server");
    // `kill-server` comes late in the quit: it notes whether the transfer's
    // adb client still runs then.
    h.with_adb(&[
        AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(&format!(
            "echo $$ > '{}'; sleep 30",
            pid_file.display()
        )),
        AdbRule::ok("*kill-server*", "").then(&format!(
            "s=$(ps -o stat= -p \"$(cat '{}')\"); case \"$s\" in ''|Z*) echo gone;; *) echo running;; esac > '{}'",
            pid_file.display(),
            seen.display()
        )),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/a.bin".into()));
    let pid: i32 = wait_for_file(&pid_file).trim().parse().unwrap();
    assert!(pid_running(pid));
    // The device is left running, so nothing stops the transfer but the quit.
    h.quit(false);
    assert_eq!(
        wait_for_file(&seen),
        "gone\n",
        "the transfer outlived the quit"
    );
}

#[test]
fn shell_end_is_reported_when_adb_exits() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "bye\n")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    let opened = match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellOpened { .. })) {
        ToolUpdate::ShellOpened { epoch, .. } => epoch,
        _ => unreachable!(),
    };
    match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellEnded { .. })) {
        ToolUpdate::ShellEnded { epoch, .. } => {
            assert_eq!(epoch, opened, "the end names its session")
        }
        _ => unreachable!(),
    }
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: b"id\n".to_vec().into(),
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(failed_text(&u).contains("The shell isn't open"), "{u:?}");
    h.quit(true);
}

const S0: ShellId = ShellId(0);
const S1: ShellId = ShellId(1);

fn open_shell(h: &Harness, id: &str, session: ShellId) {
    tool(
        h,
        id,
        ToolCommand::OpenShell {
            session,
            rows: 24,
            cols: 80,
            request: u64::from(session.0) + 1,
        },
    );
}

/// A shell rule whose every adb child writes its pid to `<dir>/<pid>.pid`.
fn shells_rule(dir: &Path) -> AdbRule {
    AdbRule::ok("*\"shell -t -t\"*", "").then(&format!(
        "echo $$ > '{}'/$$.pid; exec sleep 600",
        dir.display()
    ))
}

/// Waits until `n` shell children have written their pids to `dir`; returns
/// the ones not in `known`.
fn new_shell_pids(dir: &Path, n: usize, known: &[i32]) -> Vec<i32> {
    for _ in 0..200 {
        let pids: Vec<i32> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .filter(|t| t.ends_with('\n'))
            .filter_map(|t| t.trim().parse().ok())
            .collect();
        if pids.len() >= n {
            return pids.into_iter().filter(|p| !known.contains(p)).collect();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{n} shells never started");
}

#[test]
fn shell_ids_stop_at_the_session_limit() {
    assert_eq!(MAX_SHELLS, 4);
    assert_eq!(ShellId::new(0), Some(ShellId(0)));
    assert_eq!(ShellId::new(3), Some(ShellId(3)));
    assert_eq!(ShellId::new(4), None);
}

#[test]
fn fifth_session_is_refused() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(ECHO_LOOP)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: ShellId(4),
            rows: 24,
            cols: 80,
            request: 9,
        },
    );
    match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellFailed { .. })) {
        ToolUpdate::ShellFailed {
            session,
            request,
            error,
        } => {
            assert_eq!((session, request), (ShellId(4), 9));
            assert_eq!(error.title, "Close a session first");
        }
        _ => unreachable!(),
    }
    assert!(!log_text(&h).contains("shell -t -t"), "no adb child for it");
    h.quit(true);
}

#[test]
fn sessions_are_independent() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then(ECHO_LOOP)]);
    let id = h.running(DeviceKind::Research);
    open_shell(&h, &id, S0);
    open_shell(&h, &id, S1);
    let mut epochs = std::collections::HashMap::new();
    while epochs.len() < 2 {
        if let ToolUpdate::ShellOpened {
            session,
            epoch,
            request,
            ..
        } = h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellOpened { .. }))
        {
            assert_eq!(request, u64::from(session.0) + 1, "its own open's answer");
            epochs.insert(session, epoch);
        }
    }
    assert_ne!(epochs[&S0], epochs[&S1], "epochs are per session");
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S1,
            bytes: b"one\n".to_vec().into(),
        },
    );
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S0,
            bytes: b"zero\n".to_vec().into(),
        },
    );
    let mut got: std::collections::HashMap<ShellId, String> = Default::default();
    while !(got.get(&S0).is_some_and(|t| t.contains("out:zero"))
        && got.get(&S1).is_some_and(|t| t.contains("out:one")))
    {
        if let ToolUpdate::ShellData {
            session,
            epoch,
            bytes,
        } = h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellData { .. }))
        {
            assert_eq!(epoch, epochs[&session], "data names its session's epoch");
            got.entry(session)
                .or_default()
                .push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(!got[&S0].contains("out:one"), "{:?}", got[&S0]);
    assert!(!got[&S1].contains("out:zero"), "{:?}", got[&S1]);
    // A resize of one session is not an error for the other.
    tool(
        &h,
        &id,
        ToolCommand::ShellResize {
            session: S1,
            rows: 30,
            cols: 90,
        },
    );
    h.quit(true);
}

#[test]
fn closing_a_session_stops_only_its_adb_child() {
    let mut h = Harness::new();
    let dir = h.tmp.path().join("shells");
    std::fs::create_dir_all(&dir).unwrap();
    h.with_adb(&[shells_rule(&dir)]);
    let id = h.running(DeviceKind::Research);
    open_shell(&h, &id, S0);
    let zero = new_shell_pids(&dir, 1, &[]);
    open_shell(&h, &id, S1);
    let one = new_shell_pids(&dir, 2, &zero);
    assert_eq!((zero.len(), one.len()), (1, 1));
    tool(&h, &id, ToolCommand::CloseShell { session: S1 });
    wait_until_dead(&one);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(pid_alive(zero[0]), "session 0's child lives on");
    // Session 1 takes no input now.
    tool(
        &h,
        &id,
        ToolCommand::ShellInput {
            session: S1,
            bytes: b"x\n".to_vec().into(),
        },
    );
    let u = h.wait_tool(&id, |u| matches!(u, ToolUpdate::Failed(_)));
    assert!(failed_text(&u).contains("The shell isn't open"), "{u:?}");
    assert!(!h.seen.iter().any(|e| matches!(
        e,
        Event::Tool {
            update: ToolUpdate::ShellEnded { session: S0, .. },
            ..
        }
    )));
    tool(&h, &id, ToolCommand::CloseShell { session: S0 });
    wait_until_dead(&zero);
    h.quit(true);
}

#[test]
fn device_stop_ends_all_sessions() {
    let mut h = Harness::new();
    let dir = h.tmp.path().join("shells");
    std::fs::create_dir_all(&dir).unwrap();
    h.with_adb(&[shells_rule(&dir)]);
    let id = h.running(DeviceKind::Research);
    for n in 0..4 {
        open_shell(&h, &id, ShellId(n));
    }
    let pids = new_shell_pids(&dir, 4, &[]);
    assert_eq!(pids.len(), 4);
    h.send(Command::StopDevice(id.clone()));
    wait_until_dead(&pids);
    h.quit(true);
}

/// Runs one line of the adb tab and collects what it answers with, up to the
/// end (`AdbDone` or `AdbFailed`).
fn adb_line(h: &mut Harness, id: &str, line: &str) -> (Vec<String>, ToolUpdate) {
    tool(h, id, ToolCommand::AdbRun(line.into()));
    adb_answer(h, id)
}

fn adb_answer(h: &mut Harness, id: &str) -> (Vec<String>, ToolUpdate) {
    let mut out = vec![];
    loop {
        let u = h.wait_tool(id, |u| {
            matches!(
                u,
                ToolUpdate::AdbOutput(_) | ToolUpdate::AdbDone { .. } | ToolUpdate::AdbFailed(_)
            )
        });
        match u {
            ToolUpdate::AdbOutput(l) => out.extend(l.into_inner()),
            end => return (out, end),
        }
    }
}

#[test]
fn the_adb_tab_runs_the_typed_command_on_this_device_only() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\" install \"*", INSTALL_SUCCESS)]);
    let id = h.running(DeviceKind::Research);
    let console = h.console_ports()[0];
    let (out, end) = adb_line(&mut h, &id, "install -r app.apk");
    assert!(out.iter().any(|l| l.contains("Success")), "{out:?}");
    assert!(
        matches!(end, ToolUpdate::AdbDone { exit: AdbExit::Code(0), ref saved } if saved.is_empty()),
        "{end:?}"
    );
    let want = [
        "-s".to_string(),
        format!("emulator-{console}"),
        "install".to_string(),
        "-r".to_string(),
        h.exports()
            .join("AndroidEmulator")
            .join("app.apk")
            .display()
            .to_string(),
    ];
    let lines = argv(&h.adb_log);
    let at = lines.iter().position(|l| l == "install").unwrap() - 2;
    assert_eq!(lines[at..at + 5], want, "{lines:?}");
    assert_eq!(lines[at - 2], "-P");
    // Root was never asked for by the adb tab.
    assert_eq!(root_count(&h), 0);
    h.quit(true);
}

#[test]
fn the_adb_tab_refuses_what_leaves_this_device_without_running_adb() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for line in [
        "-s other shell id",
        "kill-server",
        "connect 10.0.0.1",
        "shell",
        "logcat",
        "pull /sdcard/x /tmp/out",
        "sync",
        "shell \"echo",
    ] {
        let (_, end) = adb_line(&mut h, &id, line);
        assert!(matches!(end, ToolUpdate::AdbFailed(_)), "{line}: {end:?}");
    }
    let text = log_text(&h);
    for never in [
        "kill-server",
        "connect",
        "other",
        "logcat",
        "/tmp/out",
        "pull",
        "sync",
    ] {
        assert!(!text.contains(never), "{never}: {text}");
    }
    h.quit(true);
}

#[test]
fn the_adb_tab_shows_the_exit_code_and_the_error_output() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*boom*", "")
        .then("echo 'adb: nope' >&2")
        .exit(1)]);
    let id = h.running(DeviceKind::PlayStore);
    let (out, end) = adb_line(&mut h, &id, "boom");
    assert_eq!(out, ["adb: nope"]);
    assert!(
        matches!(
            end,
            ToolUpdate::AdbDone {
                exit: AdbExit::Code(1),
                ..
            }
        ),
        "{end:?}"
    );
    h.quit(true);
}

#[test]
fn stop_kills_the_adb_command_and_a_second_one_waits_for_it() {
    let mut h = Harness::new();
    let pidfile = h.tmp.path().join("adb.pid");
    h.with_adb(&[AdbRule::ok("*sleepy*", "").then(&format!(
        "echo $$ > '{}'; echo started; exec sleep 600",
        pidfile.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AdbRun("shell sleepy".into()));
    let pid: i32 = wait_for_file(&pidfile).trim().parse().unwrap();
    // Wait until the app has the command's first output: it is running.
    h.wait_tool(
        &id,
        |u| matches!(u, ToolUpdate::AdbOutput(l) if l.iter().any(|l| l == "started")),
    );
    // One at a time.
    let (_, busy) = adb_line(&mut h, &id, "devices");
    let ToolUpdate::AdbFailed(e) = &busy else {
        panic!("{busy:?}");
    };
    assert!(e.title.contains("still running"), "{e:?}");
    tool(&h, &id, ToolCommand::AdbStop);
    let (_, end) = adb_answer(&mut h, &id);
    assert!(
        matches!(
            end,
            ToolUpdate::AdbDone {
                exit: AdbExit::Stopped,
                ..
            }
        ),
        "{end:?}"
    );
    wait_until_dead(&[pid]);
    // The slot is free again.
    let (_, end) = adb_line(&mut h, &id, "devices");
    assert!(
        matches!(
            end,
            ToolUpdate::AdbDone {
                exit: AdbExit::Code(0),
                ..
            }
        ),
        "{end:?}"
    );
    h.quit(true);
}

#[test]
fn closing_the_tools_ends_the_adb_command_silently() {
    let mut h = Harness::new();
    let pidfile = h.tmp.path().join("adb.pid");
    h.with_adb(&[AdbRule::ok("*sleepy*", "").then(&format!(
        "echo $$ > '{}'; exec sleep 600",
        pidfile.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::AdbRun("shell sleepy".into()));
    let pid: i32 = wait_for_file(&pidfile).trim().parse().unwrap();
    tool(&h, &id, ToolCommand::CloseAll);
    wait_until_dead(&[pid]);
    h.quit(true);
}

/// A fake device whose `bugreportz -s` streams a (tiny) zip.
fn bugreportz_zip() -> AdbRule {
    AdbRule::ok("*exec-out*\"'bugreportz' '-s'\"*", "PK\u{3}\u{4}report")
}

#[test]
fn a_bugreport_is_streamed_by_us_into_a_private_zip_and_adbs_bugreport_never_runs() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = Harness::new();
    // adb's own `bugreport` would let a hostile device name the files it
    // writes; this one drops a file outside to prove it never runs.
    let evil = h.tmp.path().join("evil");
    h.with_adb(&[
        bugreportz_zip(),
        AdbRule::ok("*bugreport*", "").then(&format!("echo no > '{}'", evil.display())),
    ]);
    let id = h.running(DeviceKind::Research);
    // With and without a typed destination the same thing happens.
    for line in ["bugreport", "bugreport mine"] {
        let (_, end) = adb_line(&mut h, &id, line);
        let ToolUpdate::AdbDone {
            exit: AdbExit::Code(0),
            saved,
        } = end
        else {
            panic!("{end:?}");
        };
        assert_eq!(saved.len(), 1, "{saved:?}");
        let name = saved[0].file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.starts_with("bugreport-") && name.ends_with(".zip"),
            "{name}"
        );
        assert_eq!(
            saved[0].parent().unwrap(),
            h.exports().join("AndroidEmulator")
        );
        assert_eq!(std::fs::read(&saved[0]).unwrap(), b"PK\x03\x04report");
        let mode = std::fs::metadata(&saved[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!evil.exists());
    assert!(!argv(&h.adb_log).iter().any(|a| a == "bugreport"));
    h.quit(true);
}

#[test]
fn a_device_that_cannot_stream_a_bugreport_gets_a_clear_message_and_no_fallback() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*exec-out*\"'bugreportz' '-s'\"*",
            "usage: bugreportz [-h | -v]\n",
        ),
        AdbRule::ok("*bugreport*", ""),
    ]);
    let id = h.running(DeviceKind::Research);
    let (_, end) = adb_line(&mut h, &id, "bugreport");
    let ToolUpdate::AdbFailed(e) = end else {
        panic!("{end:?}");
    };
    assert!(e.next_step.contains("doesn't support"), "{e:?}");
    assert!(names(&h.exports().join("AndroidEmulator")).is_empty());
    assert!(!argv(&h.adb_log).iter().any(|a| a == "bugreport"));
    h.quit(true);
}

#[test]
fn root_in_the_adb_tab_ends_the_shell_because_adbd_restarted() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"shell -t -t\"*", "").then("sleep 600")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::OpenShell {
            session: S0,
            rows: 24,
            cols: 80,
            request: 1,
        },
    );
    shell_opened_as(&mut h, &id);
    let (_, end) = adb_line(&mut h, &id, "root");
    assert!(
        matches!(
            end,
            ToolUpdate::AdbDone {
                exit: AdbExit::Code(0),
                ..
            }
        ),
        "{end:?}"
    );
    // The shell's end came before the command's answer, which the wait above passed.
    assert!(h.seen.iter().any(|e| matches!(
        e,
        Event::Tool {
            update: ToolUpdate::ShellEnded { .. },
            ..
        }
    )));
    h.quit(true);
}

/// A device whose `readlink -f` answers `path` for itself.
fn resolves(path: &str) -> AdbRule {
    AdbRule::ok(
        &format!("*\"'readlink' '-f' '--' '{path}'\"*"),
        &format!("{path}\n"),
    )
}

/// The four arguments of the last device-side change script (parent, name,
/// operation, new name), as the fake adb logged them. They end where the
/// next adb call starts (`-P <port>`): the screen poll may run meanwhile.
fn script_args(h: &Harness) -> Vec<String> {
    let a = argv(&h.adb_log);
    let at = a.iter().rposition(|x| x == "'sh'").expect("a script ran");
    a[at + 1..]
        .iter()
        .take_while(|x| *x != "-P")
        .cloned()
        .collect()
}

fn file_op_failure(u: ToolUpdate) -> UserError {
    match u {
        ToolUpdate::Failed(e) => e,
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[test]
fn delete_runs_rm_with_the_path_as_one_argument_and_names_the_folder_to_reload() {
    let mut h = Harness::new();
    h.with_adb(&[resolves("/sdcard/Download")]);
    let id = h.running(DeviceKind::Research);
    let path = "/sdcard/Download/a b'; reboot ;'";
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Delete(path.into())),
    );
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::FileOpDone { parent, summary } = u else {
        panic!("expected FileOpDone, got {u:?}");
    };
    assert_eq!(parent, "/sdcard/Download");
    assert!(summary.starts_with("Deleted a b"), "{summary}");
    assert_eq!(
        script_args(&h),
        [
            "'/sdcard/Download'",
            "'a b'\\''; reboot ;'\\'''",
            "'delete'",
            "''"
        ]
    );
    h.quit(true);
}

#[test]
fn protected_paths_are_refused_before_adb() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for p in [
        "/",
        "/data",
        "/sdcard",
        "/sdcard/",
        "/data/data",
        "/system/bin/sh",
    ] {
        tool(
            &h,
            &id,
            ToolCommand::FileOp(FileOpRequest::Delete(p.into())),
        );
        let e = file_op_failure(h.wait_tool(&id, any_update));
        assert_eq!(e.title, "That item is outside app and user storage", "{p}");
    }
    let text = log_text(&h);
    assert!(!text.contains("'delete'"), "{text}");
    h.quit(true);
}

#[test]
fn rename_checks_the_name_and_never_overwrites() {
    let mut h = Harness::new();
    // `test -e` succeeds only for the name that exists.
    h.with_adb(&[AdbRule::ok("*\"'rename' 'taken'\"*", "").exit(68)]);
    let id = h.running(DeviceKind::Research);
    let long = "n".repeat(256);
    for bad in ["../x", "a/b", "a\nb", ".", "..", "", long.as_str()] {
        tool(
            &h,
            &id,
            ToolCommand::FileOp(FileOpRequest::Rename {
                path: "/sdcard/a".into(),
                new_name: bad.to_owned(),
            }),
        );
        let e = file_op_failure(h.wait_tool(&id, any_update));
        assert_eq!(e.title, "That name can't be used", "{bad:?}");
    }
    assert!(!log_text(&h).contains("'mv'"));
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Rename {
            path: "/sdcard/a".into(),
            new_name: "taken".into(),
        }),
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert!(e.details.contains("already exists"), "{e:?}");
    assert!(!log_text(&h).contains("'mv'"));
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Rename {
            path: "/sdcard/a".into(),
            new_name: "-b c".into(),
        }),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, summary } if parent == "/sdcard" && summary == "Renamed a to -b c"),
        "{u:?}"
    );
    assert_eq!(script_args(&h), ["'/sdcard'", "'a'", "'rename'", "'-b c'"]);
    h.quit(true);
}

#[test]
fn new_folder_name_is_validated() {
    let mut h = Harness::new();
    h.with_adb(&[resolves("/sdcard")]);
    let id = h.running(DeviceKind::Research);
    for bad in ["a/b", "..", "", "x\ry"] {
        tool(
            &h,
            &id,
            ToolCommand::FileOp(FileOpRequest::NewFolder {
                parent: "/sdcard".into(),
                name: bad.into(),
            }),
        );
        let e = file_op_failure(h.wait_tool(&id, any_update));
        assert_eq!(e.title, "That name can't be used", "{bad:?}");
    }
    assert!(!log_text(&h).contains("'mkdir'"));
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::NewFolder {
            parent: "/sdcard/".into(),
            name: "New folder".into(),
        }),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, .. } if parent == "/sdcard/"),
        "{u:?}"
    );
    assert_eq!(
        script_args(&h),
        ["'/sdcard'", "'New folder'", "'mkdir'", "''"]
    );
    h.quit(true);
}

#[test]
fn delete_goes_through_run_as_for_a_debuggable_app_on_play_store() {
    let mut h = Harness::new();
    h.with_adb(&[resolves("/data/data/com.x/files"), resolves("/sdcard")]);
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Delete("/data/data/com.x/files/a".into())),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::FileOpDone { .. }), "{u:?}");
    assert!(
        log_text(&h).contains("'run-as' 'com.x' 'sh' '-c'"),
        "{}",
        log_text(&h)
    );
    assert_eq!(
        script_args(&h),
        ["'/data/data/com.x/files'", "'a'", "'delete'", "''"]
    );
    // Outside an app's data the plain shell does it.
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Delete("/sdcard/a".into())),
    );
    h.wait_tool(&id, any_update);
    assert_eq!(script_args(&h), ["'/sdcard'", "'a'", "'delete'", "''"]);
    assert_eq!(
        log_text(&h).matches("'run-as'").count(),
        1,
        "only the app's folder goes through run-as"
    );
    h.quit(true);
}

#[test]
fn a_failed_delete_is_a_notice_and_ends_the_busy_state() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'sh' '-c'\"*", "")
        .exit(1)
        .then("echo 'rm: /sdcard/a: Read-only file system' >&2")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Delete("/sdcard/a".into())),
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "Couldn't delete a");
    assert!(e.details.contains("Read-only"), "{e:?}");
    let ended = h.wait_tool(
        &id,
        |u| matches!(u, ToolUpdate::ActionEnded(k) if k == "file-op:/sdcard/a"),
    );
    assert!(matches!(ended, ToolUpdate::ActionEnded(_)));
    h.quit(true);
}

#[test]
fn files_of_an_app_are_listed_through_run_as_with_their_context() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok(
        "*\"'ls'\"*",
        aemu_testkit::fixtures::LS_LABZ_APPDATA,
    )]);
    let id = h.running(DeviceKind::PlayStore);
    tool(&h, &id, ToolCommand::ListFiles("/data/data/com.x".into()));
    let u = h.wait_tool(&id, any_update);
    let ToolUpdate::Files { listing, .. } = u else {
        panic!("expected files, got {u:?}");
    };
    assert!(listing.entries.iter().any(|e| e.context.is_some()));
    assert!(log_text(&h).contains("'run-as' 'com.x' 'ls' '-labZ' '/data/data/com.x/'"));
    h.quit(true);
}

#[test]
fn a_link_out_of_user_storage_is_refused_and_resolve_item_says_where_an_item_is() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok("*\"'sh' '-c'\"*\"'/sdcard/evil'\"*", "").exit(67),
        AdbRule::ok(
            "*\"'readlink' '-f' '--' '/sdcard/real'\"*",
            "/storage/emulated/0/Real\n",
        ),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::Delete("/sdcard/evil/packages.xml".into())),
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "That item is outside app and user storage");
    tool(&h, &id, ToolCommand::ResolveItem("/sdcard/real/a".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::ItemResolved { path, resolved } if path == "/sdcard/real/a" && resolved == "/storage/emulated/0/Real/a"),
        "{u:?}"
    );
    h.quit(true);
}

/// The facts of a 5-byte regular file, NUL-separated as the device script
/// prints them; the marker follows (see [`PRINT_MARKER`]).
fn facts_rule() -> AdbRule {
    AdbRule::ok(
        "*exec-out*\"'sh' '-c' 'f=\"*",
        "5/regular file/660/u0_a123/u0_a123/1700000000\0u:object_r:app_data_file:s0:c123\0\0",
    )
    .then(PRINT_MARKER)
}

/// The viewer's head read (guarded by `[ -f ]` on the device).
fn head_script_rule(out: &str) -> AdbRule {
    AdbRule::ok("*exec-out*\"not a regular file\"*\"head -c\"*", out)
}

/// How the viewer's head read starts in the adb log.
const HEAD_READ: &str = "'sh' '-c' '[ -f \"$1\" ] || { echo \"not a regular file\"";

/// Prints the marker (the last argument) like the real device script.
const PRINT_MARKER: &str = r#"for a; do :; done; eval "printf %s $a""#;

#[test]
fn read_file_strips_the_marker_and_flags_truncation() {
    let mut h = Harness::new();
    // A file longer than the cap: the device's `head` stops at 4 MiB + 1.
    let big = "x".repeat(4 * 1024 * 1024 + 1);
    h.with_adb(&[facts_rule(), head_script_rule(&big).then(PRINT_MARKER)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/sdcard/big.txt".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileContent {
            path,
            bytes,
            truncated,
            sha256,
            ..
        } => {
            assert_eq!(path, "/sdcard/big.txt");
            assert_eq!(bytes.len(), 4 * 1024 * 1024);
            assert!(bytes.iter().all(|b| *b == b'x'), "no marker left in it");
            assert!(truncated);
            assert_eq!(sha256, None, "not the whole file");
        }
        other => panic!("expected FileContent, got {other:?}"),
    }
    assert!(log_text(&h).contains("4194305"), "{}", log_text(&h));
    h.quit(true);
}

#[test]
fn read_file_of_a_small_file_is_whole_and_uses_run_as_on_play_store() {
    let mut h = Harness::new();
    h.with_adb(&[facts_rule(), head_script_rule("hello").then(PRINT_MARKER)]);
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/data/data/com.x/files/a.txt".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileContent {
            bytes,
            truncated,
            facts,
            sha256,
            ..
        } => {
            assert_eq!(bytes.as_slice(), b"hello");
            assert!(!truncated);
            assert_eq!(sha256.as_deref(), Some(sha256_hex(b"hello").as_str()));
            assert_eq!(facts.size, 5);
            assert_eq!(facts.owner, "u0_a123");
            assert_eq!(
                facts.label.as_deref(),
                Some("u:object_r:app_data_file:s0:c123")
            );
            assert_eq!(facts.file_type, FileType::Text);
        }
        other => panic!("expected FileContent, got {other:?}"),
    }
    let log = log_text(&h);
    assert!(
        log.contains("exec-out 'run-as' 'com.x' 'sh' '-c' 'f=$(stat"),
        "{log}"
    );
    assert!(
        log.contains(&format!("exec-out 'run-as' 'com.x' {HEAD_READ}")),
        "{log}"
    );
    // The facts come first.
    assert!(log.find("'f=$(stat").unwrap() < log.find(HEAD_READ).unwrap());
    h.quit(true);
}

#[test]
fn read_file_fails_when_the_facts_cannot_be_read() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*exec-out*\"'sh' '-c' 'f=\"*",
            "stat: /sdcard/x: No such file or directory\n",
        ),
        head_script_rule("hello").then(PRINT_MARKER),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/sdcard/x".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileReadFailed { path, error } => {
            assert_eq!(path, "/sdcard/x");
            assert!(error.details.contains("No such file"), "{error:?}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    assert!(
        !log_text(&h).contains("head -c"),
        "no read after failed facts"
    );
    h.quit(true);
}

/// The reason a pipe, socket or device isn't opened.
const ONLY_REGULAR: &str = "Only regular files can be opened";

#[test]
fn read_file_refuses_a_fifo_without_reading_it() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*exec-out*\"'sh' '-c' 'f=\"*",
            "0/fifo/644/root/root/1700000000\0u:object_r:x:s0\0\0",
        )
        .then(PRINT_MARKER),
        AdbRule::ok("*exec-out*\"head -c\"*", "hello").then(PRINT_MARKER),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/data/local/tmp/p".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileReadFailed { path, error } => {
            assert_eq!(path, "/data/local/tmp/p");
            assert_eq!(error.title, "Couldn't open p");
            assert!(error.next_step.contains(ONLY_REGULAR), "{error:?}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!log_text(&h).contains("head -c"), "{}", log_text(&h));
    h.quit(true);
}

#[test]
fn read_file_of_a_link_to_a_fifo_says_why() {
    let mut h = Harness::new();
    // The facts see a link; the device's guard refuses its target in band.
    h.with_adb(&[
        AdbRule::ok(
            "*exec-out*\"'sh' '-c' 'f=\"*",
            "9/symbolic link/777/root/root/1700000000\0u:object_r:x:s0\0/data/local/tmp/p\0",
        )
        .then(PRINT_MARKER),
        AdbRule::ok("*exec-out*\"head -c\"*", "not a regular file\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/sdcard/l".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileReadFailed { error, .. } => {
            assert!(error.next_step.contains(ONLY_REGULAR), "{error:?}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let log = log_text(&h);
    assert!(
        log.contains(r#"[ -f "$1" ] ||"#),
        "the head read is guarded: {log}"
    );
    h.quit(true);
}

#[test]
fn read_pages_of_a_fifo_says_why() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*\"dd if=\"*", "not a regular file\n")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadPages {
            path: "/sdcard/l".into(),
            first: 0,
            count: 1,
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileReadFailed { error, .. } => {
            assert!(error.next_step.contains(ONLY_REGULAR), "{error:?}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    h.quit(true);
}

fn pages_script_rule(out: &[u8]) -> AdbRule {
    AdbRule::ok(
        "*exec-out*\"'sh' '-c' 's=\"*",
        std::str::from_utf8(out).unwrap(),
    )
}

#[test]
fn read_pages_answers_the_pages_and_the_size() {
    let mut h = Harness::new();
    let mut out = b"5000000\n".to_vec();
    out.extend(vec![b'p'; 2 * 64 * 1024]);
    h.with_adb(&[pages_script_rule(&out).then(PRINT_MARKER)]);
    let id = h.running(DeviceKind::PlayStore);
    tool(
        &h,
        &id,
        ToolCommand::ReadPages {
            path: "/data/data/com.x/files/big.bin".into(),
            first: 3,
            count: 2,
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FilePages {
            path,
            first,
            bytes,
            total,
        } => {
            assert_eq!(path, "/data/data/com.x/files/big.bin");
            assert_eq!(first, 3);
            assert_eq!(total, 5_000_000);
            assert_eq!(bytes.len(), 2 * 64 * 1024);
            assert!(bytes.iter().all(|b| *b == b'p'));
        }
        other => panic!("expected FilePages, got {other:?}"),
    }
    let log = log_text(&h);
    assert!(
        log.contains("exec-out 'run-as' 'com.x' 'sh' '-c' 's=$(stat"),
        "{log}"
    );
    assert!(
        log.contains("'/data/data/com.x/files/big.bin' '3' '2' '"),
        "{log}"
    );
    h.quit(true);
}

#[test]
fn read_pages_refusals_answer_by_path() {
    let mut h = Harness::new();
    h.with_adb(&[pages_script_rule(b"no such file\n")]);
    let id = h.running(DeviceKind::Research);
    for (path, count) in [("/sdcard/a", 17), ("/sdcard/a", 0), ("-x", 1)] {
        tool(
            &h,
            &id,
            ToolCommand::ReadPages {
                path: path.into(),
                first: 0,
                count,
            },
        );
        assert!(matches!(
            h.wait_tool(&id, any_update),
            ToolUpdate::FileReadFailed { path: p, .. } if p == path
        ));
    }
    assert!(!log_text(&h).contains("exec-out"), "refused before adb");
    // A device error (no marker) is a failure, not pages.
    tool(
        &h,
        &id,
        ToolCommand::ReadPages {
            path: "/sdcard/gone".into(),
            first: 0,
            count: 1,
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileReadFailed { path, error } => {
            assert_eq!(path, "/sdcard/gone");
            assert!(error.details.contains("no such file"), "{error:?}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn new_file_runs_the_change_script_and_names_the_folder() {
    let mut h = Harness::new();
    h.with_adb(&[resolves("/sdcard")]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::NewFile {
            parent: "/sdcard".into(),
            name: "x\ry".into(),
        }),
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "That name can't be used");
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::NewFile {
            parent: "/sdcard".into(),
            name: "notes.txt".into(),
        }),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, summary } if parent == "/sdcard" && summary == "Created the file notes.txt"),
        "{u:?}"
    );
    assert_eq!(
        script_args(&h),
        ["'/sdcard'", "'notes.txt'", "'newfile'", "''"]
    );
    h.quit(true);
}

#[test]
fn read_file_error_text_is_not_content() {
    let mut h = Harness::new();
    // No marker at the end: what came is the device's error message.
    h.with_adb(&[
        facts_rule(),
        head_script_rule("head: /sdcard/x: No such file or directory\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/sdcard/x".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileReadFailed { path, error: e } => {
            assert_eq!(path, "/sdcard/x");
            assert!(
                e.next_step.contains("The device couldn't read that file"),
                "{e:?}"
            );
            assert!(e.details.contains("No such file"), "{e:?}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn read_file_refuses_a_path_that_could_be_an_option() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ReadFile { path: "-x".into() });
    assert!(matches!(
        h.wait_tool(&id, any_update),
        ToolUpdate::FileReadFailed { path, .. } if path == "-x"
    ));
    assert!(!log_text(&h).contains("exec-out"));
    h.quit(true);
}

#[test]
fn read_file_on_a_device_that_is_not_running_ends_the_viewer() {
    // Refused before adb runs: still an answer for the viewer, by path.
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        "no-such-device",
        ToolCommand::ReadFile {
            path: "/sdcard/a.txt".into(),
        },
    );
    assert!(matches!(
        h.wait_tool("no-such-device", any_update),
        ToolUpdate::FileReadFailed { path, .. } if path == "/sdcard/a.txt"
    ));
    let _ = id;
    h.quit(true);
}

#[test]
fn a_refused_search_or_strings_list_still_ends_its_request() {
    // A refusal before the stream starts answers the request it belongs
    // to, so the viewer's search or strings list never waits forever.
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::FileStrings {
            path: "-x".into(),
            min_len: 4,
            request: 41,
        },
    );
    assert!(matches!(
        h.wait_tool(&id, |u| matches!(u, ToolUpdate::FileStrings { .. })),
        ToolUpdate::FileStrings {
            request: 41,
            done: true,
            stopped: Some(_),
            ..
        }
    ));
    tool(
        &h,
        &id,
        ToolCommand::SearchFiles {
            spec: aemu_core::FileSearchSpec {
                root: "/sdcard/a.bin".into(),
                ..aemu_core::FileSearchSpec::default()
            },
            request: 42,
        },
    );
    match h.wait_tool(&id, |u| matches!(u, ToolUpdate::FileSearch { .. })) {
        ToolUpdate::FileSearch {
            request: 42,
            matches,
            done: Some(stats),
        } => {
            assert!(matches.is_empty());
            assert!(stats.stopped.is_some(), "{stats:?}");
        }
        other => panic!("expected the search's end, got {other:?}"),
    }
    h.quit(true);
}

/// Each Search in files has its own stop: stopping one answers it with
/// its end ("Stopped"), and the other keeps running until its own stop.
#[test]
fn cancelled_search_answers_stopped() {
    let mut h = Harness::new();
    // The resolve step waits, so both searches are still running.
    h.with_adb(&[AdbRule::ok("*exec-out*", "").then("sleep 3")]);
    let id = h.running(DeviceKind::Research);
    for request in [51, 52] {
        tool(
            &h,
            &id,
            ToolCommand::SearchFiles {
                spec: FileSearchSpec {
                    root: "/sdcard".into(),
                    pattern: "needle".into(),
                    ..FileSearchSpec::default()
                },
                request,
            },
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(400));
    tool(
        &h,
        &id,
        ToolCommand::CancelAction(keys::search_files_for(51)),
    );
    let stopped = |request: u64| move |u: &ToolUpdate| matches!(u, ToolUpdate::FileSearch { request: r, .. } if *r == request);
    match h.wait_tool(&id, stopped(51)) {
        ToolUpdate::FileSearch {
            done: Some(stats),
            matches,
            ..
        } => {
            assert!(matches.is_empty());
            assert_eq!(stats.stopped, Some(SEARCH_STOPPED));
        }
        other => panic!("expected the stopped search's end, got {other:?}"),
    }
    // Only 51's action ended; 52 still runs: the next answer is a probe's.
    match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ActionEnded(_))) {
        ToolUpdate::ActionEnded(key) => assert_eq!(key, keys::search_files_for(51)),
        other => panic!("{other:?}"),
    }
    tool(&h, &id, ToolCommand::ReadFile { path: "-x".into() });
    let next = h.wait_tool(&id, any_update);
    assert!(
        matches!(next, ToolUpdate::FileReadFailed { .. }),
        "{next:?}"
    );
    tool(
        &h,
        &id,
        ToolCommand::CancelAction(keys::search_files_for(52)),
    );
    match h.wait_tool(&id, stopped(52)) {
        ToolUpdate::FileSearch {
            done: Some(stats), ..
        } => assert_eq!(stats.stopped, Some(SEARCH_STOPPED)),
        other => panic!("expected the second search's end, got {other:?}"),
    }
    h.quit(true);
}

// ---- Files: recently modified, and the secret search ----

/// The answer of a search of `dir`: the script's first frame names the
/// resolved folder, then come the files' frames.
fn grep_rule_in(dir: &str, out: &str) -> AdbRule {
    grep_rule(&format!("\0{dir}\0{out}"))
}

fn grep_rule(out: &str) -> AdbRule {
    AdbRule::ok("*exec-out*\"-type f\"*", out)
}

/// Prints the marker (the argument after the folder `dir`) and then `status`
/// like the device script does.
fn marker_and_status(dir: &str, status: &str) -> String {
    format!(
        "prev=''; for a; do if [ \"$prev\" = '{dir}' ]; then m=$a; fi; prev=$a; done; printf %s \"$m\"; printf %s {status}"
    )
}

fn search(h: &Harness, id: &str, dir: &str) {
    tool(h, id, ToolCommand::SearchSecrets { dir: dir.into() });
}

#[test]
fn search_confirms_hits_on_the_host_and_names_the_folder() {
    use aemu_testkit::fixtures::GREP_SECRET_OUT;
    let mut h = Harness::new();
    h.with_adb(&[grep_rule_in("/sdcard/Download", GREP_SECRET_OUT)
        .then(&marker_and_status("/sdcard/Download", "0"))]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard/Download");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::SecretFindings {
            dir,
            findings,
            truncated,
        } => {
            assert_eq!(dir, "/sdcard/Download");
            // The device's lower-case AWS-looking line is not a finding.
            assert_eq!(findings.len(), 3, "{findings:?}");
            assert!(!truncated);
        }
        other => panic!("expected findings, got {other:?}"),
    }
    let log = log_text(&h);
    assert!(log.contains("exec-out 'sh' '-c'"), "{log}");
    assert!(log.contains("'/sdcard/Download'"), "{log}");
    assert!(!log.contains("run-as"), "{log}");
    h.quit(true);
}

#[test]
fn empty_output_means_no_findings_not_an_error() {
    let mut h = Harness::new();
    // grep exits 1 when nothing matched; the script still prints the marker.
    h.with_adb(&[grep_rule_in("/sdcard", "").then(&marker_and_status("/sdcard", "0"))]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::SecretFindings {
            findings,
            truncated,
            ..
        } => assert!(findings.is_empty() && !truncated),
        other => panic!("expected findings, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn unreadable_files_make_a_note_but_not_a_failure() {
    let mut h = Harness::new();
    h.with_adb(&[grep_rule_in("/sdcard", "").then(&marker_and_status("/sdcard", "1"))]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard");
    assert!(matches!(
        h.wait_tool(&id, any_update),
        ToolUpdate::SecretFindings { .. }
    ));
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Done(text) => assert!(text.contains("couldn't be read"), "{text}"),
        other => panic!("expected a note, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn search_uses_run_as_on_play_store() {
    let mut h = Harness::new();
    h.with_adb(&[grep_rule_in("/data/data/com.x/files", "")
        .then(&marker_and_status("/data/data/com.x/files", "1"))]);
    let id = h.running(DeviceKind::PlayStore);
    search(&h, &id, "/data/data/com.x/files");
    assert!(matches!(
        h.wait_tool(&id, any_update),
        ToolUpdate::SecretFindings { .. }
    ));
    assert!(
        log_text(&h).contains("exec-out 'run-as' 'com.x' 'sh' '-c'"),
        "{}",
        log_text(&h)
    );
    h.quit(true);
}

#[test]
fn search_errors_do_not_echo_matches() {
    let mut h = Harness::new();
    // No marker: the script never ran to its end. The output holds a hit
    // line (a secret) and then the device's error.
    h.with_adb(&[grep_rule(
        "\0/sdcard/a\n.txt\x001:password=hunter2hunter2\ngrep: /sdcard/b: Permission denied\n",
    )]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => {
            // Fixed text only: nothing of the device's output is shown.
            assert_eq!(e.details.trim(), "The search stopped before it finished.");
            let all = format!("{e:?}");
            assert!(!all.contains("hunter2"), "{all}");
            assert!(!all.contains("Permission denied"), "{all}");
            assert!(!all.contains("a\\n.txt"), "{all}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn a_grep_that_failed_to_run_reports_its_status_and_not_the_hits() {
    let mut h = Harness::new();
    h.with_adb(&[grep_rule(
        "\0/sdcard/a.txt\x001:password=hunter2hunter2\nsh: grep: inaccessible or not found\n",
    )
    .then(&marker_and_status("/sdcard", "127"))]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => {
            assert!(e.details.contains("127"), "{e:?}");
            assert!(!e.details.contains("inaccessible"), "{e:?}");
            assert!(!format!("{e:?}").contains("hunter2"), "{e:?}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn search_in_a_non_debuggable_app_says_so() {
    let mut h = Harness::new();
    h.with_adb(&[grep_rule("run-as: package not debuggable: com.x\n")]);
    let id = h.running(DeviceKind::PlayStore);
    search(&h, &id, "/data/data/com.x");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => {
            assert!(e.next_step.contains("Only debuggable apps"), "{e:?}");
            assert!(!e.details.contains("run-as"), "{e:?}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn search_refuses_a_path_that_is_not_absolute_before_adb() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "-r");
    assert!(matches!(
        h.wait_tool(&id, any_update),
        ToolUpdate::Failed(_)
    ));
    assert!(!log_text(&h).contains("exec-out"));
    h.quit(true);
}

#[test]
fn recent_files_come_with_full_paths_and_the_age_is_one_argument() {
    use aemu_testkit::fixtures::FIND_RECENT_LS;
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'find'\"*", FIND_RECENT_LS)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::RecentFiles {
            dir: "/sdcard".into(),
            minutes: 60,
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Recent {
            dir,
            minutes,
            listing,
        } => {
            assert_eq!((dir.as_str(), minutes), ("/sdcard", 60));
            assert_eq!(listing.entries.len(), 4);
            assert!(
                listing
                    .entries
                    .iter()
                    .any(|e| e.path == "/sdcard/My Documents/to do.txt")
            );
        }
        other => panic!("expected recent files, got {other:?}"),
    }
    assert!(log_text(&h).contains("'-mmin' '-60' '-exec' 'ls'"));
    // Outside 1..=10080 nothing runs.
    let before = argv(&h.adb_log).len();
    for minutes in [0, 10_081] {
        tool(
            &h,
            &id,
            ToolCommand::RecentFiles {
                dir: "/sdcard".into(),
                minutes,
            },
        );
        assert!(matches!(
            h.wait_tool(&id, any_update),
            ToolUpdate::Failed(_)
        ));
    }
    assert_eq!(argv(&h.adb_log).len(), before);
    h.quit(true);
}

#[test]
fn a_file_of_exactly_the_cap_is_not_flagged_truncated() {
    let mut h = Harness::new();
    let exact = "y".repeat(4 * 1024 * 1024);
    h.with_adb(&[facts_rule(), head_script_rule(&exact).then(PRINT_MARKER)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::ReadFile {
            path: "/sdcard/exact".into(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileContent {
            bytes, truncated, ..
        } => {
            assert_eq!(bytes.len(), 4 * 1024 * 1024);
            assert!(!truncated);
        }
        other => panic!("expected FileContent, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn system_roots_are_not_searched() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for dir in ["/", "/proc", "/proc/1/fd", "/sys", "/dev/block"] {
        search(&h, &id, dir);
        match h.wait_tool(&id, any_update) {
            ToolUpdate::Failed(e) => {
                assert_eq!(e.title, "Pick a folder with app or user files", "{dir}")
            }
            other => panic!("expected a failure for {dir}, got {other:?}"),
        }
    }
    assert!(!log_text(&h).contains("exec-out"));
    h.quit(true);
}

#[test]
fn system_roots_are_not_searched_for_recent_files() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for dir in ["/", "/proc", "/sys/kernel", "/dev"] {
        tool(
            &h,
            &id,
            ToolCommand::RecentFiles {
                dir: dir.into(),
                minutes: 5,
            },
        );
        match h.wait_tool(&id, any_update) {
            ToolUpdate::Failed(e) => {
                assert_eq!(e.title, "Pick a folder with app or user files", "{dir}")
            }
            other => panic!("expected a failure for {dir}, got {other:?}"),
        }
    }
    assert!(!log_text(&h).contains("'find'"));
    h.quit(true);
}

#[test]
fn the_device_script_refusing_a_root_is_a_plain_message() {
    let mut h = Harness::new();
    // A link led to /proc: the script answers status 98.
    h.with_adb(&[grep_rule("").then(&marker_and_status("/sdcard/link", "98"))]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard/link");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => assert_eq!(e.title, "Pick a folder with app or user files"),
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

/// A search that takes a second to answer (the fake sleeps before printing).
fn slow_search(h: &mut Harness) -> String {
    h.with_adb(&[grep_rule_in("/sdcard", "")
        .then(&format!("sleep 1; {}", marker_and_status("/sdcard", "0")))]);
    h.running(DeviceKind::Research)
}

#[test]
fn cancel_action_stops_only_the_search() {
    let mut h = Harness::new();
    let id = slow_search(&mut h);
    search(&h, &id, "/sdcard");
    std::thread::sleep(std::time::Duration::from_millis(400));
    tool(&h, &id, ToolCommand::CancelAction("find-secrets".into()));
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Done(text) => assert!(text.contains("stopped"), "{text}"),
        other => panic!("expected the stop note, got {other:?}"),
    }
    // No result follows a stopped search: the next answer is the next
    // command's (a refused path fails at once).
    std::thread::sleep(std::time::Duration::from_millis(1500));
    tool(&h, &id, ToolCommand::ReadFile { path: "-x".into() });
    let next = h.wait_tool(&id, any_update);
    assert!(
        matches!(next, ToolUpdate::FileReadFailed { .. }),
        "{next:?}"
    );
    h.quit(true);
}

/// Closing the window's tools (`CloseAll`) stops a running search too: it
/// never answers afterwards.
#[test]
fn close_all_stops_a_running_search() {
    let mut h = Harness::new();
    let id = slow_search(&mut h);
    search(&h, &id, "/sdcard");
    std::thread::sleep(std::time::Duration::from_millis(400));
    tool(&h, &id, ToolCommand::CloseAll);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    tool(&h, &id, ToolCommand::ReadFile { path: "-x".into() });
    let next = h.wait_tool(&id, |u| !matches!(u, ToolUpdate::Progress { .. }));
    assert!(
        matches!(next, ToolUpdate::FileReadFailed { .. }),
        "{next:?}"
    );
    h.quit(true);
}

#[test]
fn the_transfer_cancel_does_not_stop_a_search() {
    let mut h = Harness::new();
    let id = slow_search(&mut h);
    search(&h, &id, "/sdcard");
    std::thread::sleep(std::time::Duration::from_millis(400));
    tool(&h, &id, ToolCommand::CancelTransfer);
    match h.wait_tool(&id, any_update) {
        ToolUpdate::SecretFindings { .. } => {}
        other => panic!("the search should finish, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn a_shell_without_the_self_test_frame_is_not_trusted_with_no_findings() {
    let mut h = Harness::new();
    // The search "worked" (marker, status 0) but never printed its first
    // frame: an unsupported shell must not read as "nothing found".
    h.with_adb(&[grep_rule("").then(&marker_and_status("/sdcard", "0"))]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => {
            assert_eq!(
                e.title, "This device's shell isn't supported for the secret search",
                "{e:?}"
            );
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn findings_outside_the_resolved_folder_are_dropped() {
    let mut h = Harness::new();
    // The folder resolved to /sdcard/Download; a frame for another place
    // (a forged one) is not a finding.
    let out = "\0/sdcard/Download/a.txt\x001:password=abcdefgh\n\0/sdcard/Downloads/b.txt\x001:password=abcdefgh\n\0/data/c.txt\x001:password=abcdefgh\n";
    h.with_adb(&[
        grep_rule_in("/sdcard/Download", out).then(&marker_and_status("/sdcard/Download", "0"))
    ]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard/Download");
    match h.wait_tool(&id, any_update) {
        ToolUpdate::SecretFindings { findings, .. } => {
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].path, "/sdcard/Download/a.txt");
        }
        other => panic!("expected findings, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn an_adb_failure_in_a_search_shows_fixed_text() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*\"-type f\"*", "").exit(1)]);
    let id = h.running(DeviceKind::Research);
    search(&h, &id, "/sdcard");
    // The fake's exit code doesn't fail exec-out; the missing marker does.
    match h.wait_tool(&id, any_update) {
        ToolUpdate::Failed(e) => assert!(!e.details.contains("exit code"), "{e:?}"),
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

// ---- Files: the database copy and saved text ----

/// The database file's read: `out` is what `cat` printed; follow it with
/// [`DB_MAIN_OK`] for a read that succeeded.
fn db_main_rule(out: &str) -> AdbRule {
    AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -f\"*", out)
}

/// Prints the main read's success marker (the next to last argument).
const DB_MAIN_OK: &str = r#"n=$(($# - 1)); eval "a=\${$n}"; eval "printf %s $a""#;

/// The `-wal`'s read when there is none: its last marker.
fn db_no_wal() -> AdbRule {
    AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -L\"*", "").then(PRINT_MARKER)
}

const SQLITE_HEAD: &str = "SQLite format 3\0rest of the file";

fn copy_folders(h: &Harness) -> Vec<PathBuf> {
    // Only database copies: the proxy's flow store has its own folder there.
    std::fs::read_dir(h.paths.root.join("tmp"))
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("db-"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn pull_db(h: &mut Harness, id: &str, remote: &str) -> ToolUpdate {
    tool(h, id, ToolCommand::PullDatabase(remote.into()));
    h.wait_tool(id, any_update)
}

#[test]
fn pull_database_makes_a_private_copy_inside_the_data_dir() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = Harness::new();
    h.with_adb(&[db_no_wal(), db_main_rule(SQLITE_HEAD).then(DB_MAIN_OK)]);
    let id = h.running(DeviceKind::Research);
    let update = pull_db(&mut h, &id, "/data/data/com.x/databases/notes.db");
    let ToolUpdate::DatabaseCopy { remote, local } = update else {
        panic!("expected a copy, got {update:?}");
    };
    assert_eq!(remote, "/data/data/com.x/databases/notes.db");
    let dir = local.parent().unwrap();
    assert_eq!(dir.parent().unwrap(), h.paths.root.join("tmp"));
    assert!(
        dir.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("db-"),
        "{local:?}"
    );
    assert_eq!(local.file_name().unwrap(), "notes.db");
    assert_eq!(std::fs::read(&local).unwrap(), SQLITE_HEAD.as_bytes());
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir), 0o700);
    assert_eq!(mode(&local), 0o600);
    // No -wal on the device: none here, and never a -shm.
    assert!(!local.with_file_name("notes.db-wal").exists());
    let text = log_text(&h);
    assert!(!text.contains("-shm"), "{text}");
    h.quit(true);
}

/// The rules of an app that stays stopped, for `EditDatabase`.
fn edit_db_rules() -> Vec<AdbRule> {
    vec![
        AdbRule::ok(
            "*exec-out*\"'dumpsys' 'package' 'com.x'\"*",
            "  Package [com.x] (a):\n    userId=10100\n",
        ),
        AdbRule::ok("*\"'am' 'force-stop'\"*", ""),
        AdbRule::ok("*exec-out*\"'sh' '-c' 'set -f;\"*", "")
            .then(&format!("printf 'stopped\\n'; {PRINT_MARKER}")),
        AdbRule::ok("*exec-out*\"'sh' '-c' 'cd -P\"*", "").then(&format!(
            "printf 'D\\n10100\\n/data/user/0/com.x/databases'; {PRINT_MARKER}"
        )),
        // The pinned reads: no -wal or -journal (the `missing` marker, 1
        // from the end), and the main file (`ok`, 3 from the end).
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if cd -P\"*\"'a.db-\"*", "")
            .then(r#"n=$(($# - 1)); eval "a=\${$n}"; eval "printf %s $a""#),
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if cd -P\"*", SQLITE_HEAD)
            .then(r#"n=$(($# - 3)); eval "a=\${$n}"; eval "printf %s $a""#),
    ]
}

#[test]
fn edit_database_answers_with_its_request_and_close_removes_the_whole_copy() {
    let mut h = Harness::new();
    h.with_adb(&edit_db_rules());
    let id = h.running(DeviceKind::Research);
    let remote = "/data/data/com.x/databases/a.db";
    tool(
        &h,
        &id,
        ToolCommand::EditDatabase {
            path: remote.into(),
            request: 41,
        },
    );
    let update = h.wait_tool(&id, any_update);
    let ToolUpdate::DatabaseEditCopy(edit) = update else {
        panic!("expected an edit copy, got {update:?}");
    };
    assert_eq!(edit.request, 41);
    assert_eq!(edit.remote, remote);
    assert_eq!(edit.owner.package, "com.x");
    let dir = edit.paths.work.parent().unwrap().parent().unwrap();
    assert_eq!(dir.parent().unwrap(), h.paths.root.join("tmp"));
    assert_eq!(
        std::fs::read(&edit.paths.baseline).unwrap(),
        SQLITE_HEAD.as_bytes()
    );
    assert_eq!(copy_folders(&h).len(), 1);
    // Refused paths answer with their request too.
    tool(
        &h,
        &id,
        ToolCommand::EditDatabase {
            path: "/sdcard/a.db".into(),
            request: 42,
        },
    );
    let update = h.wait_tool(&id, any_update);
    let ToolUpdate::DatabaseEditFailed {
        path,
        request,
        error,
    } = update
    else {
        panic!("expected a refusal, got {update:?}");
    };
    assert_eq!((path.as_str(), request), ("/sdcard/a.db", 42));
    assert_eq!(error.next_step, NO_OWNER);
    tool(&h, &id, ToolCommand::CloseDatabase(edit.paths.work.clone()));
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "x".into(),
            ext: "txt".into(),
            text: String::new(),
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Saved { .. }));
    assert!(!dir.exists(), "work, base and values all go");
    assert_eq!(copy_folders(&h), Vec::<PathBuf>::new());
    h.quit(true);
}

#[test]
fn pull_database_uses_run_as_inside_app_data_on_play_store() {
    let mut h = Harness::new();
    h.with_adb(&[db_no_wal(), db_main_rule(SQLITE_HEAD).then(DB_MAIN_OK)]);
    let id = h.running(DeviceKind::PlayStore);
    let update = pull_db(&mut h, &id, "/data/data/com.x/databases/a.db");
    assert!(
        matches!(update, ToolUpdate::DatabaseCopy { .. }),
        "{update:?}"
    );
    let text = log_text(&h);
    assert!(
        text.contains("exec-out 'run-as' 'com.x' 'sh' '-c' 'if [ -L"),
        "{text}"
    );
    assert!(
        text.contains("exec-out 'run-as' 'com.x' 'sh' '-c' 'if [ -f"),
        "{text}"
    );
    h.quit(true);
}

#[test]
fn copy_failure_text_is_not_a_database() {
    let mut h = Harness::new();
    // No marker at the end: what came is the device's error message.
    h.with_adb(&[
        db_no_wal(),
        db_main_rule("cat: /sdcard/a.db: Permission denied\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    let update = pull_db(&mut h, &id, "/sdcard/a.db");
    let ToolUpdate::Failed(e) = update else {
        panic!("expected a failure, got {update:?}");
    };
    assert!(e.title.contains("a.db"), "{e:?}");
    assert!(e.details.contains("Permission denied"), "{e:?}");
    assert_eq!(copy_folders(&h), Vec::<PathBuf>::new(), "nothing is kept");
    h.quit(true);
}

#[test]
fn pull_database_refuses_a_path_that_could_be_an_option() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let update = pull_db(&mut h, &id, "-x");
    assert!(matches!(update, ToolUpdate::Failed(_)), "{update:?}");
    assert!(!log_text(&h).contains("exec-out"));
    h.quit(true);
}

#[test]
fn copies_are_deleted_when_the_device_stops() {
    let mut h = Harness::new();
    h.with_adb(&[db_no_wal(), db_main_rule(SQLITE_HEAD).then(DB_MAIN_OK)]);
    let id = h.running(DeviceKind::Research);
    let ToolUpdate::DatabaseCopy { local, .. } = pull_db(&mut h, &id, "/sdcard/a.db") else {
        panic!("expected a copy");
    };
    assert!(local.exists());
    h.send(Command::StopDevice(id.clone()));
    h.wait_state(&id, |s| *s == RunState::Stopped);
    assert!(!local.exists());
    assert_eq!(copy_folders(&h), Vec::<PathBuf>::new());
    h.quit(true);
}

#[test]
fn closing_a_database_or_the_window_deletes_its_copy_only() {
    let mut h = Harness::new();
    h.with_adb(&[db_no_wal(), db_main_rule(SQLITE_HEAD).then(DB_MAIN_OK)]);
    let id = h.running(DeviceKind::Research);
    let ToolUpdate::DatabaseCopy { local: a, .. } = pull_db(&mut h, &id, "/sdcard/a.db") else {
        panic!("expected a copy");
    };
    let ToolUpdate::DatabaseCopy { local: b, .. } = pull_db(&mut h, &id, "/sdcard/b.db") else {
        panic!("expected a copy");
    };
    // A path the core didn't make is never deleted.
    let other = h.tmp.path().join("mine.db");
    std::fs::write(&other, b"x").unwrap();
    tool(&h, &id, ToolCommand::CloseDatabase(other.clone()));
    tool(&h, &id, ToolCommand::CloseDatabase(a.clone()));
    // Commands are handled in order: once this answers, the closes are done.
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "x".into(),
            ext: "txt".into(),
            text: String::new(),
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Saved { .. }));
    assert!(other.exists());
    assert!(!a.exists());
    assert!(b.exists());
    tool(&h, &id, ToolCommand::CloseAll);
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "x".into(),
            ext: "txt".into(),
            text: String::new(),
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Saved { .. }));
    assert!(!b.exists());
    h.quit(true);
}

#[test]
fn save_text_names_are_sanitised() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "../Q u/e;ry\n".into(),
            ext: "C$V/..".into(),
            text: "a,b\r\n".into(),
        },
    );
    let update = h.wait_tool(&id, any_update);
    let ToolUpdate::Saved { path, what } = update else {
        panic!("expected Saved, got {update:?}");
    };
    let exports = path.parent().unwrap().to_path_buf();
    assert!(exports.starts_with(h.exports()), "{path:?}");
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        name.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-._".contains(c)),
        "{name}"
    );
    assert!(name.contains("-q-u-e-ry-"), "{name}");
    assert!(name.ends_with(".c-v"), "{name}");
    assert!(!what.is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), b"a,b\r\n");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // An empty stem and extension get plain names.
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "///".into(),
            ext: String::new(),
            text: "x".into(),
        },
    );
    let ToolUpdate::Saved { path, .. } = h.wait_tool(&id, any_update) else {
        panic!("expected Saved");
    };
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.contains("-text-") && name.ends_with(".txt"), "{name}");
    // Over 64 MiB is refused and nothing is written.
    let before = std::fs::read_dir(&exports).unwrap().count();
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "query".into(),
            ext: "csv".into(),
            text: "x".repeat(MAX_SAVED_TEXT_BYTES + 1),
        },
    );
    let ToolUpdate::Failed(e) = h.wait_tool(&id, any_update) else {
        panic!("expected a refusal");
    };
    assert!(e.next_step.contains("64 MiB"), "{e:?}");
    assert_eq!(std::fs::read_dir(&exports).unwrap().count(), before);
    h.quit(true);
}

#[test]
fn closing_the_window_cancels_a_database_copy_in_progress() {
    let mut h = Harness::new();
    h.with_adb(&[
        db_no_wal(),
        db_main_rule(SQLITE_HEAD).then(&format!("sleep 2; {DB_MAIN_OK}")),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullDatabase("/sdcard/a.db".into()));
    // Wait until the copy has started (its folder exists).
    let start = std::time::Instant::now();
    while copy_folders(&h).is_empty() {
        assert!(start.elapsed().as_secs() < 10, "the copy never started");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    tool(&h, &id, ToolCommand::CloseAll);
    let start = std::time::Instant::now();
    while !copy_folders(&h).is_empty() {
        assert!(start.elapsed().as_secs() < 2, "the copy wasn't stopped");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Past the time the copy would have taken: it never comes back.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "x".into(),
            ext: "txt".into(),
            text: String::new(),
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Saved { .. }));
    assert_eq!(copy_folders(&h), Vec::<PathBuf>::new());
    assert!(
        !h.seen.iter().any(|e| matches!(
            e,
            Event::Tool {
                update: ToolUpdate::DatabaseCopy { .. },
                ..
            }
        )),
        "no copy is announced"
    );
    h.quit(true);
}

fn history_lines(h: &mut Harness, id: &str) -> Vec<String> {
    tool(h, id, ToolCommand::AdbHistory(HistoryOp::Load));
    match h.wait_tool(id, |u| matches!(u, ToolUpdate::AdbHistory(_))) {
        ToolUpdate::AdbHistory(lines) => lines.into_inner(),
        _ => unreachable!(),
    }
}

#[test]
fn history_stays_in_memory_unless_the_setting_is_on() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    tool(
        &h,
        &id,
        ToolCommand::AdbHistory(HistoryOp::Add("devices".into())),
    );
    assert!(history_lines(&mut h, &id).is_empty());
    assert!(!h.paths.root.join("history").exists(), "nothing written");
    h.quit(true);
}

#[test]
fn remembered_history_loads_adds_and_clears() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    h.send(Command::UpdateSettings(Settings {
        adb_port: h.adb_port,
        remember_history: true,
        ..Settings::default()
    }));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if settings.remember_history),
    );
    tool(
        &h,
        &id,
        ToolCommand::AdbHistory(HistoryOp::Add("devices".into())),
    );
    tool(
        &h,
        &id,
        ToolCommand::AdbHistory(HistoryOp::Add("shell setprop x password=hunter2".into())),
    );
    tool(
        &h,
        &id,
        ToolCommand::AdbHistory(HistoryOp::Add("shell id".into())),
    );
    assert_eq!(history_lines(&mut h, &id), ["devices", "shell id"]);
    let file = h.paths.root.join("history").join("adb.txt");
    assert!(!std::fs::read_to_string(&file).unwrap().contains("hunter2"));
    tool(&h, &id, ToolCommand::AdbHistory(HistoryOp::Clear));
    assert!(history_lines(&mut h, &id).is_empty());
    assert!(!file.exists());
    h.quit(true);
}

#[test]
fn turning_remembering_off_deletes_the_saved_history() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    let on = Settings {
        adb_port: h.adb_port,
        remember_history: true,
        ..Settings::default()
    };
    h.send(Command::UpdateSettings(on.clone()));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if settings.remember_history),
    );
    tool(
        &h,
        &id,
        ToolCommand::AdbHistory(HistoryOp::Add("devices".into())),
    );
    assert_eq!(history_lines(&mut h, &id), ["devices"]);
    let file = h.paths.root.join("history").join("adb.txt");
    assert!(file.exists());
    h.send(Command::UpdateSettings(Settings {
        remember_history: false,
        ..on
    }));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if !settings.remember_history),
    );
    assert!(!file.exists(), "opting out deletes the file");
    h.quit(true);
}

#[test]
fn a_line_queued_before_opting_out_never_comes_back_as_a_file() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    let on = Settings {
        adb_port: h.adb_port,
        remember_history: true,
        ..Settings::default()
    };
    h.send(Command::UpdateSettings(on.clone()));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if settings.remember_history),
    );
    for i in 0..20 {
        tool(
            &h,
            &id,
            ToolCommand::AdbHistory(HistoryOp::Add(format!("shell id {i}").into())),
        );
    }
    h.send(Command::UpdateSettings(Settings {
        remember_history: false,
        ..on
    }));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if !settings.remember_history),
    );
    // Everything queued has run once a Load is answered.
    assert!(history_lines(&mut h, &id).is_empty());
    assert!(
        !h.paths.root.join("history").join("adb.txt").exists(),
        "no write after the opt-out"
    );
    h.quit(true);
}

#[test]
fn remembered_shell_history_has_its_own_file_and_opting_out_deletes_it() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    let on = Settings {
        adb_port: h.adb_port,
        remember_history: true,
        ..Settings::default()
    };
    h.send(Command::UpdateSettings(on.clone()));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if settings.remember_history),
    );
    for line in ["ls /sdcard", "setprop x password=hunter2", "id"] {
        tool(
            &h,
            &id,
            ToolCommand::ShellHistory(HistoryOp::Add(line.into())),
        );
    }
    tool(&h, &id, ToolCommand::ShellHistory(HistoryOp::Load));
    match h.wait_tool(&id, |u| matches!(u, ToolUpdate::ShellHistory(_))) {
        ToolUpdate::ShellHistory(lines) => assert_eq!(*lines, ["ls /sdcard", "id"]),
        _ => unreachable!(),
    }
    let file = h.paths.root.join("history").join("shell.txt");
    assert!(file.exists());
    assert!(!h.paths.root.join("history").join("adb.txt").exists());
    h.send(Command::UpdateSettings(Settings {
        remember_history: false,
        ..on
    }));
    h.wait_for(
        "settings",
        |e| matches!(e, Event::Settings { settings, .. } if !settings.remember_history),
    );
    assert!(!file.exists(), "opting out deletes the shell history too");
    h.quit(true);
}

/// The facts of `path` (a regular file of 5 bytes, or a folder).
fn path_facts_rule(path: &str, folder: bool) -> AdbRule {
    let stat = if folder {
        "4096/directory/771/system/system/1700000000"
    } else {
        "5/regular file/660/u0_a123/u0_a123/1700000000"
    };
    AdbRule::ok(
        &format!("*exec-out*\"'sh' '-c' 'f=\"*\"'{path}' '\"*"),
        &format!("{stat}\0u:object_r:app_data_file:s0\0\0"),
    )
    .then(PRINT_MARKER)
}

fn script_rule(start: &str, out: &str) -> AdbRule {
    AdbRule::ok(&format!("*exec-out*\"'sh' '-c' '{start}\"*"), out).then(PRINT_MARKER)
}

fn hash_rule(tool: &str, path: &str, out: &str) -> AdbRule {
    AdbRule::ok(&format!("*\"'{tool}' '{path}' '\"*"), out).then(PRINT_MARKER)
}

fn properties(h: &mut Harness, id: &str, path: &str, hashes: bool, totals: bool) -> ToolUpdate {
    tool(
        h,
        id,
        ToolCommand::FileProperties {
            request: PROPS_REQUEST,
            path: path.into(),
            hashes,
            totals,
        },
    );
    h.wait_tool(id, any_update)
}

/// The request id the properties helper sends; every answer echoes it.
const PROPS_REQUEST: u64 = 42;

fn the_properties(u: ToolUpdate) -> FileProperties {
    match u {
        ToolUpdate::FileProperties { request, props } => {
            assert_eq!(request, PROPS_REQUEST, "the request is echoed");
            *props
        }
        other => panic!("expected FileProperties, got {other:?}"),
    }
}

#[test]
fn file_properties_have_facts_type_and_hashes() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/a", false),
        props_head_rule("PK\x03\x04rest").then(PRINT_MARKER),
        hash_rule(
            "md5sum",
            "/sdcard/a",
            "d41d8cd98f00b204e9800998ecf8427e  /sdcard/a\n",
        ),
        hash_rule(
            "sha1sum",
            "/sdcard/a",
            &format!("{}  /sdcard/a\n", "1".repeat(40)),
        ),
        hash_rule(
            "sha256sum",
            "/sdcard/a",
            &format!("{}  /sdcard/a\n", "2".repeat(64)),
        ),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/a", true, true));
    assert_eq!(p.path, "/sdcard/a");
    assert_eq!(p.facts.size, 5);
    assert_eq!(p.head_type, FileType::Zip);
    assert_eq!(p.facts.file_type, FileType::Zip);
    assert_eq!(p.access, AccessKind::Root);
    let hs = p.hashes.expect("hashes");
    assert_eq!(hs.md5, "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hs.sha1, "1".repeat(40));
    assert_eq!(hs.sha256, "2".repeat(64));
    assert_eq!(p.hashes_error, None);
    assert_eq!(p.totals, None, "a file has no totals");
    assert!(!log_text(&h).contains("find"), "{}", log_text(&h));
    h.quit(true);
}

#[test]
fn file_properties_hashes_error_names_the_tool() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/a", false),
        props_head_rule("x").then(PRINT_MARKER),
        // 31 digits.
        hash_rule(
            "md5sum",
            "/sdcard/a",
            "d41d8cd98f00b204e9800998ecf8427  /sdcard/a\n",
        ),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/a", true, false));
    assert_eq!(p.hashes, None);
    assert_eq!(p.hashes_error.as_deref(), Some("md5sum gave no hash"));
    assert_eq!(p.head_type, FileType::Text, "the rest still came");
    h.quit(true);
}

#[test]
fn folder_has_no_hashes() {
    let mut h = Harness::new();
    h.with_adb(&[path_facts_rule("/sdcard/d", true)]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", true, false));
    assert_eq!(p.hashes, None);
    assert!(p.hashes_error.is_some());
    assert_eq!(p.head_type, FileType::Unknown);
    let log = log_text(&h);
    assert!(!log.contains("md5sum") && !log.contains("head -c"), "{log}");
    h.quit(true);
}

#[test]
fn totals_capped_at_one_million() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/d", true),
        script_rule("[ -L", "0 1000001"),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", false, true));
    let t = p.totals.expect("totals");
    assert_eq!((t.items, t.items_capped, t.kib), (1_000_000, true, None));
    assert_eq!(p.totals_error, None);
    assert!(!log_text(&h).contains("du -sk"), "no du over the cap");
    h.quit(true);
}

#[test]
fn totals_run_du_below_cap() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/d", true),
        script_rule("[ -L", "0 42"),
        script_rule("d=", "0 128\t.\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", false, true));
    let t = p.totals.expect("totals");
    assert_eq!((t.items, t.items_capped, t.kib), (42, false, Some(128)));
    assert_eq!(p.totals_error, None);
    assert!(log_text(&h).contains("du -sk"));
    h.quit(true);
}

#[test]
fn totals_keep_the_count_when_du_gives_nothing() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/d", true),
        script_rule("[ -L", "0 7"),
        script_rule("d=", "du: bad\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", false, true));
    let t = p.totals.expect("totals");
    assert_eq!((t.items, t.kib), (7, None));
    assert_eq!(p.totals_error.as_deref(), Some("du gave no size"));
    h.quit(true);
}

#[test]
fn properties_of_hostile_names() {
    let mut h = Harness::new();
    h.with_adb(&[facts_rule()]);
    let id = h.running(DeviceKind::Research);
    for bad in ["-x", "a\nb", "/sdcard/a\nb"] {
        match properties(&mut h, &id, bad, true, true) {
            ToolUpdate::FilePropertiesFailed { request, path, .. } => {
                assert_eq!((request, path.as_str()), (PROPS_REQUEST, bad));
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
    assert!(!log_text(&h).contains("exec-out"), "refused before adb");
    let p = the_properties(properties(&mut h, &id, "/sdcard/it's", false, false));
    assert_eq!(p.path, "/sdcard/it's");
    // One argument: adb's own quoting of the quote.
    assert!(
        log_text(&h).contains("'/sdcard/it'\\''s'"),
        "{}",
        log_text(&h)
    );
    h.quit(true);
}

#[test]
fn play_store_app_data_uses_run_as() {
    let mut h = Harness::new();
    let path = "/data/data/com.x/files/a";
    h.with_adb(&[
        path_facts_rule(path, false),
        props_head_rule("hi").then(PRINT_MARKER),
        hash_rule("md5sum", path, &format!("{}  x\n", "3".repeat(32))),
        hash_rule("sha1sum", path, &format!("{}  x\n", "3".repeat(40))),
        hash_rule("sha256sum", path, &format!("{}  x\n", "3".repeat(64))),
    ]);
    let id = h.running(DeviceKind::PlayStore);
    let p = the_properties(properties(&mut h, &id, path, true, false));
    assert_eq!(p.access, AccessKind::RunAs("com.x".into()));
    assert!(p.hashes.is_some(), "{:?}", p.hashes_error);
    let log = log_text(&h);
    assert!(
        log.contains("exec-out 'run-as' 'com.x' 'sh' '-c' '[ -f"),
        "{log}"
    );
    assert!(
        log.contains("exec-out 'run-as' 'com.x' 'sh' '-c' 'f=$(stat"),
        "{log}"
    );
    h.quit(true);
}

#[test]
fn properties_fail_when_the_item_is_missing() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok(
        "*exec-out*\"'sh' '-c' 'f=\"*",
        "stat: /sdcard/x: No such file or directory\n",
    )]);
    let id = h.running(DeviceKind::Research);
    match properties(&mut h, &id, "/sdcard/x", true, true) {
        ToolUpdate::FilePropertiesFailed {
            request,
            path,
            error,
        } => {
            assert_eq!(request, PROPS_REQUEST, "the request is echoed");
            assert_eq!(path, "/sdcard/x");
            assert!(error.details.contains("No such file"), "{error:?}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
    h.quit(true);
}

/// The head read of Properties (guarded by `[ -f ]` on the device).
fn props_head_rule(out: &str) -> AdbRule {
    AdbRule::ok("*\"&& head -c\"*", out)
}

#[test]
fn head_type_skips_non_regular() {
    let mut h = Harness::new();
    // A link whose target is a pipe: the device's `[ -f ]` guard fails, so
    // the script prints nothing and no marker.
    h.with_adb(&[
        AdbRule::ok(
            "*exec-out*\"'sh' '-c' 'f=\"*",
            "0/symbolic link/777/root/root/1700000000\0u:object_r:x:s0\0/dev/fifo\0",
        )
        .then(PRINT_MARKER),
        props_head_rule(""),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/link", false, false));
    assert_eq!(p.head_type, FileType::Unknown);
    assert_eq!(p.facts.file_type, FileType::Unknown);
    // The only head call is the guarded script, never a bare `head`.
    let log = log_text(&h);
    assert!(log.contains("'[ -f \"$1\" ] && head -c"), "{log}");
    assert!(!log.contains("'head -c"), "{log}");
    h.quit(true);
}

#[test]
fn totals_partial_walk_is_marked() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/d", true),
        // find said something on stderr: flag 1, count 17.
        script_rule("[ -L", "1 17"),
        script_rule("d=", "1 96\t.\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", false, true));
    let t = p.totals.expect("totals");
    assert_eq!((t.items, t.items_capped, t.kib), (17, false, Some(96)));
    let e = p.totals_error.expect("a partial walk is said");
    assert!(e.contains("lower bound"), "{e}");
    assert!(e.contains("count") && e.contains("size"), "both said: {e}");
    h.quit(true);
}

#[test]
fn totals_unreadable_folder_is_an_error_not_zero() {
    let mut h = Harness::new();
    h.with_adb(&[
        path_facts_rule("/sdcard/d", true),
        // `cd` failed: the script prints its message and no marker.
        AdbRule::ok("*exec-out*\"'sh' '-c' '[ -L\"*", "can't read the folder\n"),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", false, true));
    assert_eq!(p.totals, None, "not 0 items");
    let e = p.totals_error.expect("an error");
    assert!(e.contains("can't read the folder"), "{e}");
    assert!(!log_text(&h).contains("du -sk"));
    h.quit(true);
}

const LINK_NOTE: &str = "This is a link; totals count only real folders";

#[test]
fn totals_skip_links() {
    let mut h = Harness::new();
    h.with_adb(&[
        AdbRule::ok(
            "*exec-out*\"'sh' '-c' 'f=\"*",
            "4096/symbolic link/777/root/root/1700000000\0u:object_r:x:s0\0/sdcard/real\0",
        )
        .then(PRINT_MARKER),
        script_rule("[ -L", "0 9"),
    ]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/link", false, true));
    assert_eq!(p.totals, None);
    assert_eq!(p.totals_error.as_deref(), Some(LINK_NOTE));
    assert!(!log_text(&h).contains("find ."), "no count of a link");
    h.quit(true);
}

#[test]
fn totals_skip_a_link_the_device_finds() {
    let mut h = Harness::new();
    // The facts said folder; by the time of the count it is a link (the
    // device script answers `L` before its marker).
    h.with_adb(&[path_facts_rule("/sdcard/d", true), script_rule("[ -L", "L")]);
    let id = h.running(DeviceKind::Research);
    let p = the_properties(properties(&mut h, &id, "/sdcard/d", false, true));
    assert_eq!(p.totals, None);
    assert_eq!(p.totals_error.as_deref(), Some(LINK_NOTE));
    assert!(!log_text(&h).contains("du -sk"));
    h.quit(true);
}

/// The viewer's Save through the core: answered with `FileSaved`, its
/// action ends, the backup lands in the data folder's backups under the
/// device's id, and the first save of the run sweeps leftover staging
/// folders before anything else; the second doesn't.
#[test]
fn save_file_runs_through_the_core_with_a_backup_and_one_sweep() {
    let mut h = Harness::new();
    let state = h.bin().join("device-state");
    std::fs::create_dir(&state).unwrap();
    let s = state.display().to_string();
    let old: &[u8] = b"a=1\n";
    let new: &[u8] = b"a=2\n";
    let (old_sha, new_sha) = (sha256_hex(old), sha256_hex(new));
    std::fs::write(state.join("current"), old).unwrap();
    std::fs::write(state.join("new"), new).unwrap();
    let last = r#"eval "m=\${$#}""#;
    h.with_adb(&[
        AdbRule::ok("*exec-in*", "").then(&format!("cat > '{s}/staged'")),
        AdbRule::ok("*r=70*", "").then(&format!(
            r#"{last}; cp '{s}/staged' '{s}/current'; printf '0 %s' "$m""#
        )),
        AdbRule::ok("*readlink*", "").then(&format!(
            r#"{last}; printf '%s\0%s\0%s\0%s' '4/regular file/660/u/g/1700000000' '' '' "$m""#
        )),
        AdbRule::ok("*sha256sum*", "").then(&format!(
            r#"{last}; eval "p=\${{$(($# - 1))}}"
case "$p" in *aemu-edit-*) f='{s}/staged';; *) f='{s}/current';; esac
if cmp -s "$f" '{s}/new'; then h={new_sha}; else h={old_sha}; fi
printf '%s  %s\n%s' "$h" "$p" "$m""#
        )),
        AdbRule::ok("*\"head -c\"*", "")
            .then(&format!(r#"cat '{s}/current'; {last}; printf %s "$m""#)),
        AdbRule::ok("*\"rm -rf\"*", "").then(&format!(r#"{last}; printf %s "$m""#)),
        AdbRule::ok("*mkdir*", "").then(&format!(r#"{last}; printf %s "$m""#)),
    ]);
    let id = h.running(DeviceKind::Research);
    let save = |h: &Harness, opened: &str, backup: bool, request: u64| {
        tool(
            h,
            &id,
            ToolCommand::SaveFile(SaveRequest {
                path: "/sdcard/a.conf".into(),
                bytes: new.to_vec().into(),
                opened_sha256: opened.to_owned(),
                overwrite_changed: false,
                backup,
                pinned: vec!["/sdcard/a.conf".into()],
                request,
            }),
        );
    };
    save(&h, &old_sha, true, 1);
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileSaved {
            path,
            request,
            sha256,
            backup,
            ..
        } => {
            assert_eq!(path, "/sdcard/a.conf");
            assert_eq!(request, 1);
            assert_eq!(sha256, new_sha);
            assert_eq!(backup.expect("backed up").sha256, old_sha);
        }
        other => panic!("expected FileSaved, got {other:?}"),
    }
    let ended = h.wait_tool(&id, |u| matches!(u, ToolUpdate::ActionEnded(_)));
    assert!(
        matches!(&ended, ToolUpdate::ActionEnded(k) if *k == keys::save("/sdcard/a.conf")),
        "{ended:?}"
    );
    assert_eq!(std::fs::read(state.join("current")).unwrap(), new);
    let backups = h.paths.backups.join("files").join(&id);
    let baks = std::fs::read_dir(&backups)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".bak"))
        .count();
    assert_eq!(baks, 1);
    // The list and the bytes of that backup.
    tool(
        &h,
        &id,
        ToolCommand::ListBackups {
            path: "/sdcard/a.conf".into(),
        },
    );
    let list = match h.wait_tool(&id, any_update) {
        ToolUpdate::Backups { path, list } => {
            assert_eq!(path, "/sdcard/a.conf");
            list
        }
        other => panic!("expected Backups, got {other:?}"),
    };
    assert_eq!(list.len(), 1);
    tool(
        &h,
        &id,
        ToolCommand::ReadBackup {
            path: "/sdcard/a.conf".into(),
            id: list[0].id.clone(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::BackupContent { bytes, .. } => assert_eq!(bytes.as_slice(), old),
        other => panic!("expected BackupContent, got {other:?}"),
    }
    // A second save: no backup asked, no second sweep.
    save(&h, &new_sha, false, 2);
    match h.wait_tool(&id, any_update) {
        ToolUpdate::FileSaved {
            request, backup, ..
        } => {
            assert_eq!(request, 2);
            assert!(backup.is_none());
        }
        other => panic!("expected FileSaved, got {other:?}"),
    }
    let log = std::fs::read_to_string(&h.adb_log).unwrap();
    assert_eq!(
        log.matches("/data/local/tmp/aemu-edit-*").count(),
        1,
        "{log}"
    );
    let sweep = log.find("/data/local/tmp/aemu-edit-*").unwrap();
    let facts = log.find("readlink").unwrap();
    assert!(
        sweep < facts,
        "the sweep runs before the first save's steps"
    );
    // A backup that isn't one of that file's fails with its own update,
    // which carries the path and id (Compare says why).
    tool(
        &h,
        &id,
        ToolCommand::ReadBackup {
            path: "/sdcard/other.conf".into(),
            id: list[0].id.clone(),
        },
    );
    match h.wait_tool(&id, any_update) {
        ToolUpdate::BackupReadFailed { path, id: b, .. } => {
            assert_eq!(path, "/sdcard/other.conf");
            assert_eq!(b, list[0].id);
        }
        other => panic!("expected BackupReadFailed, got {other:?}"),
    }
    h.quit(true);
}

fn paste_plan(
    h: &mut Harness,
    id: &str,
    items: &[&str],
    dest: &str,
) -> (Vec<String>, Option<String>) {
    tool(
        h,
        id,
        ToolCommand::PastePlan {
            items: items.iter().map(|s| (*s).to_owned()).collect(),
            dest: dest.into(),
            mode: PasteMode::Copy,
        },
    );
    let u = h.wait_tool(id, any_update);
    let ToolUpdate::PastePlan {
        dest: d,
        mode,
        items: i,
        existing,
        refusal,
    } = u
    else {
        panic!("expected PastePlan, got {u:?}");
    };
    assert_eq!(d, dest);
    assert_eq!(mode, PasteMode::Copy);
    assert_eq!(i.len(), items.len());
    (existing, refusal)
}

fn paste_cmd(items: &[&str], dest: &str, mode: PasteMode) -> ToolCommand {
    ToolCommand::Paste {
        items: items.iter().map(|s| (*s).to_owned()).collect(),
        dest: dest.into(),
        mode,
        replace: Vec::new(),
    }
}

#[test]
fn plan_lists_existing_names() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'sh' '/sdcard/b' 'a' 'c'\"*", "c\u{0}")]);
    let id = h.running(DeviceKind::Research);
    let (existing, refusal) = paste_plan(&mut h, &id, &["/sdcard/x/a", "/sdcard/x/c"], "/sdcard/b");
    assert_eq!(existing, ["c"]);
    assert_eq!(refusal, None);
    h.quit(true);
}

#[test]
fn plan_refuses_into_itself() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let (existing, refusal) = paste_plan(&mut h, &id, &["/sdcard/a"], "/sdcard/a/sub");
    assert!(existing.is_empty());
    assert_eq!(
        refusal.as_deref(),
        Some("You can't paste a folder into itself")
    );
    h.quit(true);
}

#[test]
fn plan_refuses_same_folder() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for dest in ["/sdcard/a", "/storage/emulated/0/a"] {
        let (_, refusal) = paste_plan(&mut h, &id, &["/sdcard/a/x"], dest);
        assert_eq!(
            refusal.as_deref(),
            Some("Paste into another folder"),
            "{dest}"
        );
    }
    h.quit(true);
}

#[test]
fn plan_refuses_two_apps() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::PlayStore);
    for (item, dest) in [
        ("/data/data/com.a/files/x", "/data/data/com.b/files"),
        ("/sdcard/x", "/data/data/com.b/files"),
        ("/data/data/com.a/files/x", "/sdcard/d"),
    ] {
        let (_, refusal) = paste_plan(&mut h, &id, &[item], dest);
        assert_eq!(
            refusal.as_deref(),
            Some("Copying between two apps' folders needs root"),
            "{item} {dest}"
        );
    }
    assert!(!log_text(&h).contains("'run-as' 'com.b'"));
    h.quit(true);
}

/// A check the device couldn't answer comes back on the plan itself (a
/// refusal the question shows), never as a generic failure another tool's
/// question could mistake for its own.
#[test]
fn plan_check_failure_answers_as_refusal() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'sh' '/sdcard/b' 'a'\"*", "").exit(1)]);
    let id = h.running(DeviceKind::Research);
    let (existing, refusal) = paste_plan(&mut h, &id, &["/sdcard/x/a"], "/sdcard/b");
    assert!(existing.is_empty());
    assert_eq!(
        refusal.as_deref(),
        Some("Couldn't check the folder. Try again in a moment.")
    );
    h.quit(true);
}

#[test]
fn plan_refuses_too_many_items() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    let many: Vec<String> = (0..1001).map(|n| format!("/sdcard/a/f{n}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let (_, refusal) = paste_plan(&mut h, &id, &refs, "/sdcard/b");
    assert!(refusal.is_some_and(|r| r.contains("1000")));
    h.quit(true);
}

#[test]
fn paste_copy_then_refresh_dest() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        paste_cmd(
            &["/sdcard/a/one", "/sdcard/a/two"],
            "/sdcard/b",
            PasteMode::Copy,
        ),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, summary }
            if parent == "/sdcard/b" && summary == "Copied 2 items to b"),
        "{u:?}"
    );
    let text = log_text(&h);
    assert!(
        text.contains("'sh' '/sdcard/a' 'one' '/sdcard/b' 'copy' '0'"),
        "{text}"
    );
    assert!(
        text.contains("'sh' '/sdcard/a' 'two' '/sdcard/b' 'copy' '0'"),
        "{text}"
    );
    h.quit(true);
}

#[test]
fn paste_move_refreshes_both() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        paste_cmd(&["/sdcard/a/one"], "/sdcard/b", PasteMode::Move),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, summary }
            if parent == "/sdcard/b" && summary == "Moved 1 item to b"),
        "{u:?}"
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, .. } if parent == "/sdcard/a"),
        "{u:?}"
    );
    h.quit(true);
}

#[test]
fn paste_stops_at_first_failure_and_names_it() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'sh' '/sdcard/a' 'two' '/sdcard/b'\"*", "").exit(72)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        paste_cmd(
            &["/sdcard/a/one", "/sdcard/a/two", "/sdcard/a/three"],
            "/sdcard/b",
            PasteMode::Copy,
        ),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, .. } if parent == "/sdcard/b"),
        "the done item is shown: {u:?}"
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "Couldn't paste two");
    assert!(e.next_step.contains("1 of 3"), "{e:?}");
    assert!(!log_text(&h).contains("'sh' '/sdcard/a' 'three'"));
    h.quit(true);
}

#[test]
fn a_paste_that_fails_first_says_none_were_done() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'sh' '/sdcard/a' 'one' '/sdcard/b'\"*", "").exit(72)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        paste_cmd(&["/sdcard/a/one"], "/sdcard/b", PasteMode::Move),
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert_eq!(e.title, "Couldn't paste one");
    assert!(e.next_step.contains("0 of 1"), "{e:?}");
    h.quit(true);
}

#[test]
fn new_file_answers_file_op_done() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*\"'taken' 'newfile'\"*", "").exit(68)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::NewFile {
            parent: "/sdcard".into(),
            name: "n.txt".into(),
        }),
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::FileOpDone { parent, summary }
            if parent == "/sdcard" && summary == "Created the file n.txt"),
        "{u:?}"
    );
    assert_eq!(script_args(&h), ["'/sdcard'", "'n.txt'", "'newfile'", "''"]);
    tool(
        &h,
        &id,
        ToolCommand::FileOp(FileOpRequest::NewFile {
            parent: "/sdcard".into(),
            name: "taken".into(),
        }),
    );
    let e = file_op_failure(h.wait_tool(&id, any_update));
    assert!(e.details.contains("already exists"), "{e:?}");
    h.quit(true);
}

#[test]
fn protected_destination_refused() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    for dest in ["/system/bin", "/data/data", "/data/local"] {
        tool(&h, &id, paste_cmd(&["/sdcard/a/x"], dest, PasteMode::Copy));
        let e = file_op_failure(h.wait_tool(&id, any_update));
        assert_eq!(
            e.title, "That item is outside app and user storage",
            "{dest}"
        );
    }
    assert!(!log_text(&h).contains("'copy'"));
    h.quit(true);
}

/// A Close (or a Discard, which closes first) while the copy is being saved
/// is refused, and the copy stays until the save ends.
#[test]
fn close_during_save_is_refused() {
    let mut h = Harness::new();
    // The save's hash check answers after 2 s, and without its marker.
    let mut rules = vec![AdbRule::ok("*\"for s in main wal journal\"*", "").then("sleep 2")];
    rules.extend(edit_db_rules());
    h.with_adb(&rules);
    let id = h.running(DeviceKind::Research);
    let remote = "/data/data/com.x/databases/a.db";
    tool(
        &h,
        &id,
        ToolCommand::EditDatabase {
            path: remote.into(),
            request: 1,
        },
    );
    let update = h.wait_tool(&id, any_update);
    let ToolUpdate::DatabaseEditCopy(edit) = update else {
        panic!("expected an edit copy, got {update:?}");
    };
    tool(
        &h,
        &id,
        ToolCommand::SaveDatabase(DbSaveRequest {
            path: remote.into(),
            local: edit.paths.work.clone(),
            baseline: DbHashes {
                main: "0".repeat(64),
                wal: None,
                journal: None,
            },
            checked_sha: "0".repeat(64),
            overwrite_changed: false,
            pinned: vec![],
            request: 2,
        }),
    );
    std::thread::sleep(std::time::Duration::from_millis(700));
    tool(&h, &id, ToolCommand::CloseDatabase(edit.paths.work.clone()));
    let update = h.wait_tool(&id, |u| {
        matches!(
            u,
            ToolUpdate::DatabaseCloseRefused { .. } | ToolUpdate::DatabaseSaveFailed { .. }
        )
    });
    let ToolUpdate::DatabaseCloseRefused { local, error } = update else {
        panic!("expected the close refused, got {update:?}");
    };
    assert_eq!(local, edit.paths.work);
    assert_eq!(error.next_step, "Wait for the save to finish.");
    assert_eq!(copy_folders(&h).len(), 1, "the copy stays");
    let update = h.wait_tool(&id, |u| matches!(u, ToolUpdate::DatabaseSaveFailed { .. }));
    let ToolUpdate::DatabaseSaveFailed { outcome, .. } = update else {
        unreachable!()
    };
    assert_eq!(outcome, DbSaveOutcome::Untouched);
    // Once the save ended, Close deletes the copy.
    tool(&h, &id, ToolCommand::CloseDatabase(edit.paths.work.clone()));
    tool(
        &h,
        &id,
        ToolCommand::SaveText {
            stem: "x".into(),
            ext: "txt".into(),
            text: String::new(),
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Saved { .. }));
    assert_eq!(copy_folders(&h), Vec::<PathBuf>::new());
    h.quit(true);
}
