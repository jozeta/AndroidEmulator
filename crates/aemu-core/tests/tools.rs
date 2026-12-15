//! Developer tools through the core against a scripted fake adb: APK install,
//! app control and adb root. Nothing here touches a real emulator or SDK.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fixtures::{INSTALL_NO_ABIS, INSTALL_SUCCESS, PM_LIST_PACKAGES_F};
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
