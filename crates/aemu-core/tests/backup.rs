//! Backup extraction through the core against a scripted fake adb: the
//! stream `bu backup` would send goes through our own header reader, the
//! capped inflation and the validating extractor. No real device is needed.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fixtures::{BACKUP_PACKAGE, backup_fixture, backup_of, tar_entry, tar_of};
use aemu_testkit::scripts::{AdbRule, argv_words as argv};
use common::Harness;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The fake adb's answer to `exec-out bu backup ...`.
fn bu_rule(then: &str) -> AdbRule {
    AdbRule::ok("*exec-out*\"'bu' 'backup'\"*", "").then(then)
}

/// A rule that sends `bytes` (written to a file first: rules print text).
fn bu_sends(h: &Harness, name: &str, bytes: &[u8]) -> AdbRule {
    let file = h.tmp.path().join(name);
    std::fs::write(&file, bytes).unwrap();
    bu_rule(&format!("cat '{}'", file.display()))
}

fn tool(h: &Harness, id: &str, cmd: ToolCommand) {
    h.send(Command::Tool {
        id: id.to_string(),
        cmd,
    });
}

fn backup(h: &Harness, id: &str) {
    tool(h, id, ToolCommand::BackupApp(BACKUP_PACKAGE.into()));
}

/// Any answer of a command (not the bookkeeping that follows it).
fn answer(u: &ToolUpdate) -> bool {
    !matches!(
        u,
        ToolUpdate::ActionEnded(_)
            | ToolUpdate::Progress { .. }
            | ToolUpdate::DeviceReset
            | ToolUpdate::BackupWaiting { .. }
    )
}

fn exports(h: &Harness) -> PathBuf {
    h.exports().join("AndroidEmulator")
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

/// Every path below `root`, relative to it, sorted.
fn tree(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, v: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            v.push(p.strip_prefix(root).unwrap().display().to_string());
            if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                walk(&p, root, v);
            }
        }
    }
    let mut v = Vec::new();
    walk(root, root, &mut v);
    v.sort();
    v
}

/// The folder of a `Saved` backup and the `what` it was announced with.
fn saved(u: ToolUpdate) -> (PathBuf, String) {
    match u {
        ToolUpdate::Saved { what, path } if what.starts_with("Backup") => (path, what),
        other => panic!("expected a saved backup, got {other:?}"),
    }
}

fn failed(u: ToolUpdate) -> UserError {
    match u {
        ToolUpdate::Failed(e) => e,
        other => panic!("expected a failure, got {other:?}"),
    }
}

fn run_backup(h: &mut Harness, rule: AdbRule) -> (String, ToolUpdate) {
    h.with_adb(&[rule]);
    let id = h.running(DeviceKind::Research);
    backup(h, &id);
    let u = h.wait_tool(&id, answer);
    (id, u)
}

#[test]
fn roundtrip_extracts_files_below_the_package_folder() {
    let mut h = Harness::new();
    let rule = bu_sends(&h, "b.ab", &backup_fixture(true));
    let (id, u) = run_backup(&mut h, rule);
    let (dir, what) = saved(u);
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("backup-com.example.notes-"), "{name}");
    assert_eq!(what, "Backup (3 files)");
    assert_eq!(
        tree(&dir),
        [
            "com.example.notes",
            "com.example.notes/_manifest",
            "com.example.notes/db",
            "com.example.notes/db/notes.db",
            "com.example.notes/sp",
            "com.example.notes/sp/prefs.xml",
        ]
    );
    assert_eq!(
        std::fs::read(dir.join("com.example.notes/db/notes.db")).unwrap(),
        b"SQLite format 3\0notes"
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("com.example.notes/sp/prefs.xml")), 0o600);
    }
    // The exact device command: no `adb backup` client, nothing else.
    let log = argv(&h.adb_log).join(" ");
    assert!(
        log.contains("exec-out 'bu' 'backup' '-noapk' 'com.example.notes'"),
        "{log}"
    );
    assert!(
        !argv(&h.adb_log)
            .iter()
            .any(|a| a == "backup" || a == "restore")
    );
    h.quit(true);
    let _ = id;
}

#[test]
fn uncompressed_backup_unpacks_too() {
    let mut h = Harness::new();
    let rule = bu_sends(&h, "b.ab", &backup_fixture(false));
    let (_, u) = run_backup(&mut h, rule);
    let (dir, _) = saved(u);
    assert_eq!(
        std::fs::read_to_string(dir.join("com.example.notes/sp/prefs.xml")).unwrap(),
        "<map><string name=\"theme\">dark</string></map>"
    );
    h.quit(true);
}

#[test]
fn waiting_is_announced_before_the_stream() {
    let mut h = Harness::new();
    let rule = bu_sends(&h, "b.ab", &backup_fixture(true));
    h.with_adb(&[rule]);
    let id = h.running(DeviceKind::Research);
    backup(&h, &id);
    let u = h.wait_tool(&id, |u| {
        answer(u) || matches!(u, ToolUpdate::BackupWaiting { .. })
    });
    assert!(
        matches!(&u, ToolUpdate::BackupWaiting { package } if package == BACKUP_PACKAGE),
        "{u:?}"
    );
    saved(h.wait_tool(&id, answer));
    let ended = h.wait_tool(&id, |u| matches!(u, ToolUpdate::ActionEnded(_)));
    assert!(
        matches!(&ended, ToolUpdate::ActionEnded(k) if *k == backup_key(BACKUP_PACKAGE)),
        "{ended:?}"
    );
    h.quit(true);
}

#[test]
fn traversal_names_are_skipped() {
    let mut h = Harness::new();
    let tar = tar_of(&[
        tar_entry("apps/com.example.notes/_manifest", b'0', b"m"),
        tar_entry("apps/../../evil", b'0', b"x"),
        tar_entry("/abs", b'0', b"x"),
        tar_entry("apps/x/../../y", b'0', b"x"),
        tar_entry("apps/com.example.notes/f/link", b'2', b""),
        tar_entry("apps/com.example.notes/f/ok.txt", b'0', b"fine"),
    ]);
    let rule = bu_sends(&h, "b.ab", &backup_of(&tar, true));
    let (_, u) = run_backup(&mut h, rule);
    let (dir, what) = saved(u);
    assert_eq!(what, "Backup (2 files, 4 skipped)");
    assert_eq!(
        tree(&dir),
        [
            "com.example.notes",
            "com.example.notes/_manifest",
            "com.example.notes/f",
            "com.example.notes/f/ok.txt",
        ]
    );
    // Nothing escaped the new folder.
    for p in [
        h.tmp.path().join("evil"),
        PathBuf::from("/abs"),
        h.exports().join("y"),
    ] {
        assert!(!p.exists(), "{}", p.display());
    }
    assert_eq!(names(&exports(&h)).len(), 1, "{:?}", names(&exports(&h)));
    h.quit(true);
}

#[test]
fn truncated_stream_keeps_what_was_read_and_says_so() {
    let mut h = Harness::new();
    let big = vec![9u8; 200 * 1024];
    let tar = tar_of(&[
        tar_entry("apps/com.example.notes/_manifest", b'0', b"m"),
        tar_entry("apps/com.example.notes/a.txt", b'0', b"first"),
        tar_entry("apps/com.example.notes/big.bin", b'0', &big),
    ]);
    // The uncompressed stream is cut inside the big file.
    let mut stream = backup_of(&tar, false);
    stream.truncate(stream.len() - 150 * 1024);
    let rule = bu_sends(&h, "b.ab", &stream);
    let (_, u) = run_backup(&mut h, rule);
    let (dir, what) = saved(u);
    assert!(what.contains("ended early"), "{what}");
    assert!(what.contains("2 files"), "{what}");
    assert_eq!(
        std::fs::read_to_string(dir.join("com.example.notes/a.txt")).unwrap(),
        "first"
    );
    assert!(!dir.join("com.example.notes/big.bin").exists());
    h.quit(true);
}

#[test]
fn a_backup_with_only_the_manifest_says_the_data_is_not_included() {
    let mut h = Harness::new();
    let tar = tar_of(&[tar_entry("apps/com.example.notes/_manifest", b'0', b"m")]);
    let rule = bu_sends(&h, "b.ab", &backup_of(&tar, true));
    let (id, u) = run_backup(&mut h, rule);
    saved(u);
    match h.wait_tool(&id, answer) {
        ToolUpdate::Done(text) => assert_eq!(text, NOT_INCLUDED),
        other => panic!("expected the note, got {other:?}"),
    }
    h.quit(true);
}

#[test]
fn encrypted_and_foreign_streams_are_refused_and_leave_nothing() {
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "enc",
            b"ANDROID BACKUP\n5\n1\nAES-256\nsalt\n".to_vec(),
            "encrypted",
        ),
        (
            "err",
            b"Unable to open service 'bu'\n".to_vec(),
            "didn't send a backup",
        ),
        ("v99", b"ANDROID BACKUP\n99\n1\nnone\n".to_vec(), "version"),
        ("none", Vec::new(), "No backup came"),
    ];
    for (name, bytes, want) in cases {
        let mut h = Harness::new();
        let rule = bu_sends(&h, "b.ab", &bytes);
        let (_, u) = run_backup(&mut h, rule);
        let e = failed(u);
        let text = format!("{} {}", e.title, e.next_step);
        assert!(text.contains(want), "{name}: {e:?}");
        assert!(
            names(&exports(&h)).is_empty(),
            "{name}: {:?}",
            names(&exports(&h))
        );
        h.quit(true);
    }
}

#[test]
fn temp_files_are_removed_on_success_and_failure() {
    // Success: only the published folder is left.
    let mut h = Harness::new();
    let rule = bu_sends(&h, "b.ab", &backup_fixture(true));
    let (_, u) = run_backup(&mut h, rule);
    let (dir, _) = saved(u);
    assert_eq!(
        names(&exports(&h)),
        [dir.file_name().unwrap().to_string_lossy().into_owned()]
    );
    h.quit(true);
    // A failure in the extraction (a stream of junk after a good header).
    let mut h = Harness::new();
    let mut junk = b"ANDROID BACKUP\n5\n0\nnone\n".to_vec();
    junk.extend(std::iter::repeat_n(b'x', 4096));
    let rule = bu_sends(&h, "b.ab", &junk);
    let (_, u) = run_backup(&mut h, rule);
    failed(u);
    assert!(names(&exports(&h)).is_empty(), "{:?}", names(&exports(&h)));
    h.quit(true);
}

#[test]
fn a_bad_package_is_refused_before_adb() {
    let mut h = Harness::new();
    h.with_adb(&[bu_rule("")]);
    let id = h.running(DeviceKind::Research);
    tool(&h, &id, ToolCommand::BackupApp("com.x;reboot".into()));
    failed(h.wait_tool(&id, answer));
    assert!(!argv(&h.adb_log).iter().any(|a| a == "exec-out"));
    h.quit(true);
}

/// A device that shows its question and never answers: the fake adb
/// becomes `sleep` and leaves its pid in `pid_file`.
fn waiting_device(h: &mut Harness) -> (String, PathBuf) {
    let pid_file = h.tmp.path().join("bu.pid");
    h.with_adb(&[bu_rule(&format!(
        "echo $$ > '{}'; exec sleep 30",
        pid_file.display()
    ))]);
    let id = h.running(DeviceKind::Research);
    (id, pid_file)
}

fn wait_for_pid(file: &Path) -> String {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(t) = std::fs::read_to_string(file)
            && !t.trim().is_empty()
        {
            return t.trim().to_owned();
        }
        assert!(Instant::now() < end, "the fake bu never started");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn alive(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn gone_soon(pid: &str) -> bool {
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if !alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn stop_backup_kills_the_adb_child() {
    let mut h = Harness::new();
    let (id, pid_file) = waiting_device(&mut h);
    backup(&h, &id);
    let u = h.wait_tool(&id, |u| matches!(u, ToolUpdate::BackupWaiting { .. }));
    assert!(matches!(u, ToolUpdate::BackupWaiting { .. }));
    let pid = wait_for_pid(&pid_file);
    assert!(alive(&pid));
    // The transfers' Cancel leaves a backup alone: it has its own Stop.
    tool(&h, &id, ToolCommand::CancelTransfer);
    std::thread::sleep(Duration::from_millis(300));
    assert!(alive(&pid), "CancelTransfer must not stop the backup");
    tool(
        &h,
        &id,
        ToolCommand::CancelAction(backup_key(BACKUP_PACKAGE)),
    );
    match h.wait_tool(&id, answer) {
        ToolUpdate::Done(text) => assert_eq!(text, "Backup stopped"),
        other => panic!("expected the stop note, got {other:?}"),
    }
    assert!(gone_soon(&pid), "the adb child is killed");
    let ended = h.wait_tool(&id, |u| matches!(u, ToolUpdate::ActionEnded(_)));
    assert!(matches!(ended, ToolUpdate::ActionEnded(k) if k == backup_key(BACKUP_PACKAGE)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(names(&exports(&h)).is_empty(), "{:?}", names(&exports(&h)));
    h.quit(true);
}

/// A backup stopped before it got going never says it waits for the user.
#[test]
fn a_backup_stopped_at_once_never_says_it_is_waiting() {
    let mut h = Harness::new();
    let (id, _) = waiting_device(&mut h);
    backup(&h, &id);
    tool(
        &h,
        &id,
        ToolCommand::CancelAction(backup_key(BACKUP_PACKAGE)),
    );
    let stop = h.wait_tool(&id, |u| {
        matches!(u, ToolUpdate::Done(_) | ToolUpdate::BackupWaiting { .. })
    });
    match stop {
        ToolUpdate::Done(text) => assert_eq!(text, "Backup stopped"),
        other => panic!("expected the stop note first, got {other:?}"),
    }
    // Whatever comes next, a waiting note isn't it: a probe answers first.
    std::thread::sleep(Duration::from_millis(500));
    tool(&h, &id, ToolCommand::ReadFile { path: "-x".into() });
    let next = h.wait_tool(&id, |u| {
        matches!(
            u,
            ToolUpdate::BackupWaiting { .. } | ToolUpdate::FileReadFailed { .. }
        )
    });
    assert!(
        matches!(next, ToolUpdate::FileReadFailed { .. }),
        "{next:?}"
    );
    h.quit(true);
}

#[test]
fn close_all_stops_a_running_backup() {
    let mut h = Harness::new();
    let (id, pid_file) = waiting_device(&mut h);
    backup(&h, &id);
    let pid = wait_for_pid(&pid_file);
    tool(&h, &id, ToolCommand::CloseAll);
    assert!(gone_soon(&pid), "the adb child is killed");
    h.quit(true);
}

#[test]
fn second_backup_while_one_runs_is_refused() {
    let mut h = Harness::new();
    let (id, pid_file) = waiting_device(&mut h);
    backup(&h, &id);
    let pid = wait_for_pid(&pid_file);
    tool(&h, &id, ToolCommand::BackupApp("com.other.app".into()));
    let e = failed(h.wait_tool(&id, answer));
    assert_eq!(e.title, "A backup is already running");
    // The second one never reached the device.
    let bu_calls = argv(&h.adb_log).iter().filter(|a| *a == "'bu'").count();
    assert_eq!(bu_calls, 1);
    assert!(alive(&pid), "the first backup goes on");
    tool(
        &h,
        &id,
        ToolCommand::CancelAction(backup_key(BACKUP_PACKAGE)),
    );
    assert!(gone_soon(&pid));
    h.quit(true);
}
