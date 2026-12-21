//! Upload (`ToolCommand::Push`) never replaces anything on the device: each
//! item gets a free name (`name`, `name (2).ext`, … up to `name (99).ext`),
//! claimed on the device first, is pushed into a staging folder and moved
//! into its claim in one checked step, and a cancel removes only what this
//! upload created. The fake adb runs the device scripts for real against a
//! host folder that stands in for the device's `/data/local/tmp`.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::scripts::{AdbRule, argv_words as argv, scripted_adb_real_exec_out};
use common::Harness;
use std::path::{Path, PathBuf};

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

/// The device folder the uploads go to.
const REMOTE: &str = "/data/local/tmp/up";

/// The host folder that plays the device's `/data/local/tmp`.
fn device_tmp(h: &Harness) -> PathBuf {
    let d = h.tmp.path().join("devtmp");
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

/// A shell line that rewrites `/data/local/tmp` to the host folder in each
/// of the device's words (after adb's own), then runs them, or (with `then`)
/// runs `then` on them.
fn mapped(h: &Harness, then: &str) -> String {
    let host = device_tmp(h);
    format!(
        r#"shift $_k; n=$#; for a; do b=$(printf '%sx' "$a" | sed "s#/data/local/tmp#{}#g"); set -- "$@" "${{b%x}}"; done; shift $n; {then}"#,
        host.display()
    )
}

/// The fake adb: the claim, the staging folder, the move into place and
/// the undo run for real on the host, `push` runs `push_then` (its words
/// mapped too).
fn adb(h: &Harness, push_then: &str) {
    let run = mapped(h, r#""$@""#);
    let all = vec![
        AdbRule::ok("*\" root\"", "restarting adbd as root\n"),
        AdbRule::ok("*\"'id' '-u'\"*", "0\n"),
        // First: a push's words name the staging folder too.
        AdbRule::ok("*\" push \"*", "").then(&mapped(h, push_then)),
        AdbRule::ok("*aemu_upload*", "").then(&run),
        AdbRule::ok("*aemu-upload-*", "").then(&run),
    ];
    scripted_adb_real_exec_out(&h.bin(), &all);
}

/// The host folder that plays the device folder [`REMOTE`], with
/// `existing` files in it (each holding "old").
fn device_dir(h: &Harness, existing: &[String]) -> PathBuf {
    let d = device_tmp(h).join("up");
    std::fs::create_dir_all(&d).unwrap();
    for n in existing {
        std::fs::write(d.join(n), "old").unwrap();
    }
    d
}

fn local_file(h: &Harness, name: &str) -> PathBuf {
    let p = h.tmp.path().join("local").join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, "new").unwrap();
    p
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Writes "pushed" into the last argument (the device path).
const PUSH_WRITES: &str = r#"for a; do t=$a; done; printf pushed > "$t""#;

#[test]
fn upload_never_overwrites_picks_numbered_name() {
    let mut h = Harness::new();
    adb(&h, PUSH_WRITES);
    let id = h.running(DeviceKind::Research);
    let dir = device_dir(&h, &["hello.txt".into(), "hello (2).txt".into()]);
    let remote = REMOTE.to_owned();
    let local = local_file(&h, "hello.txt");
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![local.clone()],
            remote_dir: remote.clone(),
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if *m == format!("Uploaded hello (3).txt to {remote}")),
        "{u:?}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("hello.txt")).unwrap(),
        "old"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("hello (2).txt")).unwrap(),
        "old"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("hello (3).txt")).unwrap(),
        "pushed"
    );
    // Pushed into a staging folder, never into the folder itself; the
    // staging folder and the temporary copy are gone.
    let lines = argv(&h.adb_log);
    assert!(
        lines.windows(3).any(|w| w[0] == "push"
            && w[1] == local.display().to_string()
            && w[2].starts_with("/data/local/tmp/aemu-upload-")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|w| w.starts_with(&format!("{remote}/hello")))
    );
    assert_eq!(names(&dir), ["hello (2).txt", "hello (3).txt", "hello.txt"]);
    for _ in 0..100 {
        if names(&device_tmp(&h)) == ["up"] {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        names(&device_tmp(&h)),
        ["up"],
        "the staging folder is removed"
    );
    h.quit(true);
}

#[test]
fn upload_cancel_removes_only_created_file() {
    let mut h = Harness::new();
    adb(&h, "sleep 30");
    let id = h.running(DeviceKind::Research);
    let dir = device_dir(&h, &["big.bin".into()]);
    let remote = REMOTE.to_owned();
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![local_file(&h, "big.bin")],
            remote_dir: remote.clone(),
        },
    );
    for _ in 0..100 {
        if log_text(&h).contains(" push ") || argv(&h.adb_log).iter().any(|w| w == "push") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    tool(&h, &id, ToolCommand::CancelTransfer);
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m) if m == "Cancelled"),
        "{u:?}"
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Done(m)
            if *m == format!("Cancelled. Removed the partly uploaded {remote}/big (2).bin")),
        "{u:?}"
    );
    // The file that was there before is untouched; only ours went.
    assert_eq!(names(&dir), ["big.bin"]);
    assert_eq!(std::fs::read_to_string(dir.join("big.bin")).unwrap(), "old");
    h.quit(true);
}

#[test]
fn upload_99_taken_refuses_item() {
    let mut h = Harness::new();
    adb(&h, PUSH_WRITES);
    let id = h.running(DeviceKind::Research);
    let mut taken = vec!["notes.txt".to_string()];
    taken.extend((2..=99).map(|i| format!("notes ({i}).txt")));
    let dir = device_dir(&h, &taken);
    let remote = REMOTE.to_owned();
    tool(
        &h,
        &id,
        ToolCommand::Push {
            local: vec![local_file(&h, "notes.txt")],
            remote_dir: remote,
        },
    );
    let u = h.wait_tool(&id, any_update);
    assert!(
        matches!(&u, ToolUpdate::Failed(e) if e.title == "Couldn't upload notes.txt"
            && e.next_step.contains("notes (99).txt")),
        "{u:?}"
    );
    assert!(
        !argv(&h.adb_log).iter().any(|w| w == "push"),
        "nothing pushed"
    );
    let mut want = taken.clone();
    want.sort();
    assert_eq!(names(&dir), want, "nothing added or changed");
    assert!(
        taken
            .iter()
            .all(|n| std::fs::read_to_string(dir.join(n)).unwrap() == "old")
    );
    h.quit(true);
}
