//! Download to a place the user picks, through the core against a scripted
//! fake adb that behaves like the real one for `exec-out` (no exit status).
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

/// A file the device reads with `cat`: its text, then the marker (the last
/// word the script is given).
fn file_rule(path: &str, text: &str) -> AdbRule {
    AdbRule::ok(&format!("*exec-out*\"cat -- \"*\"'{path}'\"*"), text)
        .then(r#"for a; do m=$a; done; printf %s "$m""#)
}

fn adb(h: &Harness, rules: &[AdbRule]) {
    let mut all = vec![
        AdbRule::ok("*\" root\"", "restarting adbd as root\n"),
        AdbRule::ok("*\"'id' '-u'\"*", "0\n"),
    ];
    all.extend(rules.iter().cloned());
    scripted_adb_real_exec_out(&h.bin(), &all);
}

fn dest(h: &Harness) -> PathBuf {
    let d = h.tmp.path().join("dest");
    std::fs::create_dir_all(&d).unwrap();
    d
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

fn item(path: &str, folder: bool) -> DownloadItem {
    DownloadItem {
        path: path.into(),
        folder,
    }
}

fn saved(h: &mut Harness, id: &str) -> (String, PathBuf) {
    match h.wait_tool(id, |u| matches!(u, ToolUpdate::Saved { .. })) {
        ToolUpdate::Saved { what, path } => (what, path),
        _ => unreachable!(),
    }
}

fn done(h: &mut Harness, id: &str, starts: &str) -> String {
    match h.wait_tool(
        id,
        |u| matches!(u, ToolUpdate::Done(m) if m.starts_with(starts)),
    ) {
        ToolUpdate::Done(m) => m,
        _ => unreachable!(),
    }
}

#[test]
fn download_one_file_to_chosen_name() {
    let mut h = Harness::new();
    adb(&h, &[file_rule("/sdcard/a.txt", "hello")]);
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: vec![item("/sdcard/a.txt", false)],
            dest: DownloadDest::File(d.join("notes.txt")),
        },
    );
    let (what, path) = saved(&mut h, &id);
    assert_eq!(what, "File");
    assert_eq!(path, d.join("notes.txt"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello");
    let m = done(&mut h, &id, "Downloaded");
    assert_eq!(m, format!("Downloaded 1 items to {}", d.display()));
    assert_eq!(names(&d), ["notes.txt"]);
    h.quit(true);
}

#[test]
fn download_never_overwrites() {
    let mut h = Harness::new();
    adb(&h, &[file_rule("/sdcard/a.txt", "new")]);
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    std::fs::write(d.join("notes.txt"), "old").unwrap();
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: vec![item("/sdcard/a.txt", false)],
            dest: DownloadDest::File(d.join("notes.txt")),
        },
    );
    let (_, path) = saved(&mut h, &id);
    assert_eq!(path, d.join("notes (2).txt"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    assert_eq!(std::fs::read_to_string(d.join("notes.txt")).unwrap(), "old");
    h.quit(true);
}

#[test]
fn download_several_into_folder() {
    let mut h = Harness::new();
    adb(
        &h,
        &[
            file_rule("/sdcard/a.txt", "AA"),
            file_rule("/sdcard/b.txt", "BB"),
        ],
    );
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: vec![item("/sdcard/a.txt", false), item("/sdcard/b.txt", false)],
            dest: DownloadDest::Folder(d.clone()),
        },
    );
    assert_eq!(saved(&mut h, &id).1, d.join("a.txt"));
    assert_eq!(saved(&mut h, &id).1, d.join("b.txt"));
    done(&mut h, &id, "Downloaded 2 items to");
    assert_eq!(std::fs::read_to_string(d.join("b.txt")).unwrap(), "BB");
    assert_eq!(names(&d), ["a.txt", "b.txt"]);
    h.quit(true);
}

#[test]
fn single_download_neutralises_autorun_names() {
    // A device-named file that the host acts on by itself (an icon path,
    // commands run when opened) gets `.txt`, as a folder download's
    // entries do; the other names are kept.
    let files = [
        ("/sdcard/Download/Report.scf", "Report.scf.txt"),
        ("/sdcard/Download/x.url", "x.url.txt"),
        ("/sdcard/Download/x.library-ms", "x.library-ms.txt"),
        (
            "/sdcard/Download/x.searchConnector-ms",
            "x.searchConnector-ms.txt",
        ),
        ("/sdcard/Download/x.terminal", "x.terminal.txt"),
        ("/sdcard/Download/desktop.ini", "desktop.ini.txt"),
        ("/sdcard/Download/plain.txt", "plain.txt"),
    ];
    let mut h = Harness::new();
    let rules: Vec<AdbRule> = files.iter().map(|(p, _)| file_rule(p, "x")).collect();
    adb(&h, &rules);
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: files.iter().map(|(p, _)| item(p, false)).collect(),
            dest: DownloadDest::Folder(d.clone()),
        },
    );
    for (_, want) in files {
        assert_eq!(saved(&mut h, &id).1, d.join(want));
    }
    done(&mut h, &id, "Downloaded 7 items to");
    let mut want: Vec<&str> = files.iter().map(|(_, w)| *w).collect();
    want.sort_unstable();
    assert_eq!(names(&d), want);
    h.quit(true);
}

#[test]
fn download_folder_uses_untar() {
    let mut h = Harness::new();
    let src = h.tmp.path().join("fixture");
    std::fs::create_dir_all(src.join("Pics/sub")).unwrap();
    std::fs::write(src.join("Pics/a.txt"), "hello").unwrap();
    std::fs::write(src.join("Pics/sub/b.txt"), "deep").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", src.join("Pics/link")).unwrap();
    adb(
        &h,
        &[AdbRule::ok("*exec-out*", "").then(&format!("tar -cf - -C '{}' Pics", src.display()))],
    );
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: vec![item("/sdcard/Pics/", true)],
            dest: DownloadDest::Folder(d.clone()),
        },
    );
    let (what, dir) = saved(&mut h, &id);
    assert_eq!(what, "Folder");
    assert_eq!(dir, d.join("Pics"));
    assert_eq!(std::fs::read_to_string(dir.join("a.txt")).unwrap(), "hello");
    assert_eq!(
        std::fs::read_to_string(dir.join("sub/b.txt")).unwrap(),
        "deep"
    );
    assert!(std::fs::symlink_metadata(dir.join("link")).is_err());
    let note = done(&mut h, &id, "1 links skipped");
    assert!(note.contains("1 links skipped"));
    done(&mut h, &id, "Downloaded 1 items to");
    assert_eq!(names(&d), ["Pics"], "no temporary folder is left");
    assert!(argv(&h.adb_log).join(" ").contains("tar -cf -"));
    h.quit(true);
}

#[test]
fn failed_item_reported_rest_go_on() {
    let mut h = Harness::new();
    // The device's `cat` fails: adb carries no exit status, so only the
    // missing marker tells; what came is the error text.
    adb(
        &h,
        &[
            AdbRule::ok(
                "*exec-out*\"cat -- \"*\"'/sdcard/missing'\"*",
                "cat: /sdcard/missing: No such file or directory\n",
            ),
            file_rule("/sdcard/a.txt", "hello"),
        ],
    );
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: vec![item("/sdcard/missing", false), item("/sdcard/a.txt", false)],
            dest: DownloadDest::Folder(d.clone()),
        },
    );
    match h.wait_tool(&id, |u| matches!(u, ToolUpdate::Failed(_))) {
        ToolUpdate::Failed(e) => assert!(e.title.contains("missing"), "{e:?}"),
        _ => unreachable!(),
    }
    assert_eq!(saved(&mut h, &id).1, d.join("a.txt"));
    done(&mut h, &id, "Downloaded 1 items to");
    assert_eq!(names(&d), ["a.txt"], "the failed item left nothing");
    h.quit(true);
}

#[test]
fn cancel_removes_partial_files() {
    let mut h = Harness::new();
    adb(&h, &[AdbRule::ok("*exec-out*", "partial").then("sleep 30")]);
    let id = h.running(DeviceKind::Research);
    let d = dest(&h);
    tool(
        &h,
        &id,
        ToolCommand::Download {
            items: vec![item("/sdcard/a.bin", false)],
            dest: DownloadDest::Folder(d.clone()),
        },
    );
    for _ in 0..100 {
        if argv(&h.adb_log).join(" ").contains("exec-out") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    tool(&h, &id, ToolCommand::CancelTransfer);
    h.wait_tool(
        &id,
        |u| matches!(u, ToolUpdate::Done(m) if m == "Cancelled"),
    );
    h.wait_tool(
        &id,
        |u| matches!(u, ToolUpdate::ActionEnded(k) if k == "download"),
    );
    for _ in 0..40 {
        if names(&d).is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(names(&d).is_empty(), "{:?}", names(&d));
    h.quit(true);
}

#[test]
fn destination_link_refused() {
    let mut h = Harness::new();
    adb(&h, &[file_rule("/sdcard/a.txt", "hello")]);
    let id = h.running(DeviceKind::Research);
    let real = dest(&h);
    let link = h.tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    for dest in [
        DownloadDest::Folder(link.clone()),
        DownloadDest::File(link.join("x.txt")),
        DownloadDest::Folder(h.tmp.path().join("missing")),
    ] {
        tool(
            &h,
            &id,
            ToolCommand::Download {
                items: vec![item("/sdcard/a.txt", false)],
                dest,
            },
        );
        let u = h.wait_tool(&id, any_update);
        assert!(matches!(u, ToolUpdate::Failed(_)), "{u:?}");
    }
    assert!(names(&real).is_empty());
    assert!(!argv(&h.adb_log).join(" ").contains("exec-out"));
    h.quit(true);
}
