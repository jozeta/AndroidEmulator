//! Process supervision against a fake emulator (a shell script).
#![cfg(unix)]

use aemu_emulator::{EmuError, EmulatorProcess, LaunchOptions, emulator_env};
use aemu_platform::AppPaths;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn opts() -> LaunchOptions {
    LaunchOptions {
        avd_id: "Fake".into(),
        console_port: 5554,
        grpc_port: 8554,
        cold_boot: false,
        snapshot: None,
        http_proxy: None,
        tcpdump: None,
        writable_system: false,
        wipe_data: false,
    }
}

fn script(dir: &Path, body: &str) -> PathBuf {
    let p = dir.join("fake-emulator");
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[tokio::test]
async fn early_exit_reports_stderr_tail() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = script(
        tmp.path(),
        "echo 'ERROR | x86_64 emulation currently requires hardware acceleration!' >&2\nexit 1",
    );
    let paths = AppPaths::from_root(tmp.path().join("root"));
    let mut p = EmulatorProcess::spawn(&bin, &opts(), &emulator_env(&paths, 5137)).unwrap();
    let err = p
        .wait_ready(&[tmp.path().join("run")], Duration::from_secs(10))
        .await
        .unwrap_err();
    match err {
        EmuError::ExitedEarly { code, stderr_tail } => {
            assert_eq!(code, Some(1));
            assert!(
                stderr_tail.contains("requires hardware acceleration"),
                "{stderr_tail}"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn wait_ready_finds_discovery_file_and_kill_stops_it() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("root"));
    let avd = paths.avd_home.join("Fake.avd");
    std::fs::create_dir_all(&avd).unwrap();
    let run = tmp.path().join("run");
    std::fs::create_dir_all(&run).unwrap();
    let bin = script(
        tmp.path(),
        &format!(
            "printf 'avd.id=Fake\\navd.dir=%s\\ngrpc.port=8554\\ngrpc.token=tok\\nport.serial=5554\\nport.adb=5555\\n' '{}' > '{}'/pid_$$.ini\nexec sleep 60",
            avd.display(),
            run.display()
        ),
    );
    let mut p = EmulatorProcess::spawn(&bin, &opts(), &emulator_env(&paths, 5137)).unwrap();
    let info = p.wait_ready(&[run], Duration::from_secs(10)).await.unwrap();
    assert_eq!(Some(info.pid), p.pid());
    assert_eq!(info.grpc_port, Some(8554));
    assert_eq!(info.avd_id.as_deref(), Some("Fake"));
    assert!(p.has_exited().is_none());
    p.kill().await;
    assert!(p.has_exited().is_some());
}

#[tokio::test]
async fn wait_ready_times_out() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(tmp.path().join("root"));
    let bin = script(tmp.path(), "exec sleep 60");
    let mut p = EmulatorProcess::spawn(&bin, &opts(), &emulator_env(&paths, 5137)).unwrap();
    let err = p
        .wait_ready(&[tmp.path().join("run")], Duration::from_millis(400))
        .await
        .unwrap_err();
    assert!(matches!(err, EmuError::Timeout));
    p.kill().await;
}
