//! Action bookkeeping of the developer tools through the core against a
//! scripted fake adb: the end of each action, transfer progress and cancel,
//! clearing the device log and continuing a log from a time.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fixtures::LOGCAT_THREADTIME;
use aemu_testkit::scripts::{AdbRule, argv_words as argv};
use common::Harness;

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

fn ended(key: &'static str) -> impl Fn(&ToolUpdate) -> bool {
    move |u| matches!(u, ToolUpdate::ActionEnded(k) if k == key)
}

fn cat_pk() -> AdbRule {
    AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "PK\u{3}\u{4}")
        .then(r#"for a; do :; done; eval "printf %s $a""#)
}

#[test]
fn an_action_ends_with_its_key_after_its_answer_and_after_a_failure() {
    let mut h = Harness::new();
    h.with_adb(&[cat_pk()]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/a.txt".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Saved { .. }), "{u:?}");
    h.wait_tool(&id, ended("pull:/sdcard/a.txt"));
    // A refused path ends the action too.
    tool(&h, &id, ToolCommand::Pull("relative".into()));
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    h.wait_tool(&id, ended("pull:relative"));
    h.quit(true);
}

#[test]
fn a_transfer_reports_its_bytes_and_can_be_cancelled() {
    let mut h = Harness::new();
    // 5000 bytes, then the device stalls.
    h.with_adb(&[AdbRule::ok("*exec-out*", &"x".repeat(5000)).then("sleep 30")]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::Pull("/sdcard/big.bin".into()));
    let u = h.wait_tool(&id, |u| {
        matches!(u, ToolUpdate::Progress { key, bytes }
            if key == "pull:/sdcard/big.bin" && *bytes >= 5000)
    });
    assert!(matches!(u, ToolUpdate::Progress { .. }));
    tool(&h, &id, ToolCommand::CancelTransfer);
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m == "Cancelled"),
        "{u:?}"
    );
    h.wait_tool(&id, ended("pull:/sdcard/big.bin"));
    // Nothing is left in the exports folder.
    let dir = h.exports().join("AndroidEmulator");
    // (the aborted task drops its temporary folder a moment later)
    let count = || std::fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
    for _ in 0..40 {
        if count() == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(count(), 0, "{dir:?}");
    h.quit(true);
}

#[test]
fn clearing_the_log_runs_logcat_c_on_the_device() {
    let mut h = Harness::new();
    h.with_adb(&[]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::ClearLogcat);
    let u = h.wait_tool(&id, any_update);
    assert!(matches!(u, ToolUpdate::Done(_)), "{u:?}");
    assert!(log_text(&h).contains("logcat -c"), "{}", log_text(&h));
    h.wait_tool(&id, ended("clear-log"));
    h.quit(true);
}

#[test]
fn logcat_can_continue_from_a_time() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*logcat*", LOGCAT_THREADTIME)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::StartLogcatSince {
            since: "12-15 10:00:01.123".into(),
            buffers: vec![],
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Logcat(_)));
    assert!(
        log_text(&h).contains(
            "shell 'logcat' '-b' 'main,system,crash' '-v' 'threadtime' '-T' '12-15 10:00:01.123'"
        ),
        "{}",
        log_text(&h)
    );
    tool(
        &h,
        &id,
        ToolCommand::StartLogcatSince {
            since: "--help".into(),
            buffers: vec![],
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::LogcatFailed(_)));
    h.quit(true);
}

#[test]
fn start_logcat_passes_the_buffers() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*logcat*", LOGCAT_THREADTIME)]);
    let id = h.running(DeviceKind::Research);
    tool(
        &h,
        &id,
        ToolCommand::StartLogcat {
            buffers: vec![LogBufferKind::Events, LogBufferKind::Main],
        },
    );
    h.wait_tool(&id, |u| matches!(u, ToolUpdate::Logcat(_)));
    assert!(
        log_text(&h).contains("shell 'logcat' '-b' 'events,main' '-v' 'threadtime' '-T' '2000'"),
        "{}",
        log_text(&h)
    );
    tool(
        &h,
        &id,
        ToolCommand::StartLogcatSince {
            since: "12-15 10:00:01.123".into(),
            buffers: vec![LogBufferKind::Crash],
        },
    );
    wait_for_log(
        &h,
        "'logcat' '-b' 'crash' '-v' 'threadtime' '-T' '12-15 10:00:01.123'",
    );
    h.quit(true);
}

#[test]
fn a_replaced_logcat_stream_stays_silent() {
    let mut h = Harness::new();
    // The first stream prints a line only after a while; by then it has been
    // replaced by a stream of other buffers, which prints nothing.
    h.with_adb(&[
        AdbRule::ok("*logcat*events*", "").then("exec sleep 600"),
        AdbRule::ok("*logcat*", "").then(
            "sleep 2; echo '12-15 10:00:01.123  1234  1250 I NotesApp: late'; exec sleep 600",
        ),
    ]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::StartLogcat { buffers: vec![] });
    wait_for_log(&h, "'logcat' '-b' 'main,system,crash'");
    tool(
        &h,
        &id,
        ToolCommand::StartLogcat {
            buffers: vec![LogBufferKind::Events],
        },
    );
    wait_for_log(&h, "'logcat' '-b' 'events'");
    let end = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while let Some(left) = end.checked_duration_since(std::time::Instant::now()) {
        if let Ok(e) = h.handle().events.recv_timeout(left) {
            h.seen.push(e);
        }
    }
    assert!(
        !h.seen.iter().any(|e| matches!(
            e,
            Event::Tool {
                update: ToolUpdate::Logcat(_),
                ..
            }
        )),
        "the old stream spoke after it was replaced: {:#?}",
        h.seen
    );
    h.quit(true);
}

/// Waits until the fake adb has been asked to run something with `word` in it.
fn wait_for_log(h: &Harness, word: &str) {
    for _ in 0..100 {
        if log_text(h).contains(word) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("adb never ran {word}: {}", log_text(h));
}

#[test]
fn cancelling_a_folder_pull_leaves_no_temporary_folder() {
    let mut h = Harness::new();
    h.with_adb(&[AdbRule::ok("*exec-out*", "x").then("sleep 30")]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::PullFolder("/sdcard/Pics".into()));
    wait_for_log(&h, "exec-out");
    tool(&h, &id, ToolCommand::CancelTransfer);
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m == "Cancelled"),
        "{u:?}"
    );
    h.wait_tool(&id, ended("pull:/sdcard/Pics"));
    let dir = h.exports().join("AndroidEmulator");
    let count = || std::fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
    for _ in 0..40 {
        if count() == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(count(), 0, "{dir:?}");
    h.quit(true);
}

#[test]
fn cancelling_a_push_removes_the_partial_file_on_the_device() {
    let mut h = Harness::new();
    h.with_adb(&[
        // Upload's free-name script: the name is free.
        AdbRule::ok("*aemu_upload*", "")
            .then(r#"for a; do p=$m; m=$a; done; printf '%s:1:7' "$p""#),
        // On a Research device the item goes to a new staging folder
        // first (the shell user copies it into shared storage after).
        AdbRule::ok("*mkdir*aemu-upload-*", "").then(r#"for a; do m=$a; done; printf %s "$m""#),
        AdbRule::ok("*\" push \"*", "").then("sleep 30"),
        // The undo of what the upload made prints its marker.
        AdbRule::ok("*rmdir*", "").then(r#"for a; do m=$a; done; printf %s "$m""#),
    ]);
    let id = h.running(DeviceKind::Research);
    let local = h.tmp.path().join("big.bin");
    std::fs::write(&local, "x").unwrap();
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![local],
            remote_dir: "/sdcard/".into(),
        },
    );
    wait_for_log(&h, " push ");
    assert!(
        log_text(&h).contains("/data/local/tmp/aemu-upload-"),
        "pushed to staging: {}",
        log_text(&h)
    );
    tool(&h, &id, ToolCommand::CancelTransfer);
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m == "Cancelled"),
        "{u:?}"
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m.contains("Removed the partly uploaded /sdcard/big.bin")),
        "{u:?}"
    );
    // The claim is removed in the checked folder, only while it is still
    // the claim (its id).
    assert!(
        log_text(&h).contains("'/sdcard' 'big.bin' '7'"),
        "{}",
        log_text(&h)
    );
    h.quit(true);
}
