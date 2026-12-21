//! Compare in the viewer (file viewer Task 18).

use super::diffview::{COMPARE_PATH, CompareTarget, NEWEST_BACKUP, READING_OTHER};
use super::*;
use crate::workspaces::testing::{click, texts};
use aemu_core::{BackupId, BackupInfo, FileFacts, MAX_DIFF_LINES, OffsetDateTime};
use egui::Context;

const ID: &str = "d";
const PATH: &str = "/sdcard/notes/a.txt";
const OTHER: &str = "/sdcard/notes/b.txt";

fn viewer(bytes: &[u8]) -> Viewer {
    let mut out = Vec::new();
    let mut v = Viewer::open(
        ID,
        PATH.into(),
        OpenAs::Auto,
        None,
        &BuildSlot::default(),
        &mut out,
    );
    v.set_device("Pixel 9", DeviceKind::Research);
    v.content(parts(PATH, bytes, false));
    v.settle();
    v
}

fn parts(path: &str, bytes: &[u8], truncated: bool) -> FileContentParts {
    FileContentParts {
        path: path.into(),
        facts: FileFacts::default(),
        bytes: bytes.to_vec(),
        truncated,
        sha256: None,
    }
}

fn draw(ui: &mut egui::Ui, v: &mut Viewer, out: &mut Vec<Command>) -> ViewerOut {
    v.ui(ui, ID, DeviceKind::Research, &Highlighter::empty(), out)
}

/// The texts drawn (the second pass: a modal shows from its second).
fn shown(ctx: &Context, v: &mut Viewer) -> Vec<String> {
    texts(ctx, |ui| {
        draw(ui, v, &mut vec![]);
    });
    texts(ctx, |ui| {
        draw(ui, v, &mut vec![]);
    })
}

fn has(t: &[String], s: &str) -> bool {
    t.iter().any(|x| x == s)
}

fn has_part(t: &[String], s: &str) -> bool {
    t.iter().any(|x| x.contains(s))
}

fn click_text(ctx: &Context, v: &mut Viewer, text: &str) -> Vec<Command> {
    let mut out = Vec::new();
    click(ctx, text, |ui| {
        draw(ui, v, &mut out);
    });
    out
}

fn tool_cmds(out: &[Command]) -> Vec<&ToolCommand> {
    out.iter()
        .filter_map(|c| match c {
            Command::Tool { cmd, .. } => Some(cmd),
            _ => None,
        })
        .collect()
}

fn reads(out: &[Command]) -> Vec<String> {
    tool_cmds(out)
        .into_iter()
        .filter_map(|c| match c {
            ToolCommand::ReadFile { path } => Some(path.clone()),
            _ => None,
        })
        .collect()
}

fn backup(stamp: &str, unix: i64, size: u64) -> BackupInfo {
    BackupInfo {
        id: BackupId::new(&format!("{stamp}-_sdcard_notes_a.txt-0123abcd")).expect("id"),
        path: PATH.into(),
        size,
        sha256: "0".repeat(64),
        made: OffsetDateTime::from_unix_timestamp(unix).expect("time"),
        parts: Vec::new(),
    }
}

#[test]
fn compare_with_backup_reads_backup() {
    let ctx = Context::default();
    let mut v = viewer(b"one\ntwo\n");
    let mut out = Vec::new();
    v.open_compare(&mut out);
    assert!(
        tool_cmds(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::ListBackups { path } if path == PATH)),
        "{out:?}"
    );
    let older = backup("20261217T090000000Z", 1_797_498_000, 8);
    let newer = backup("20261218T103000000Z", 1_797_589_800, 8);
    v.backups(PATH, vec![older.clone(), newer.clone()]);
    shown(&ctx, &mut v);
    let out = click_text(&ctx, &mut v, NEWEST_BACKUP);
    assert!(
        tool_cmds(&out).iter().any(
            |c| matches!(c, ToolCommand::ReadBackup { path, id } if path == PATH && *id == newer.id)
        ),
        "{out:?}"
    );
    // An answer for another backup or another file changes nothing.
    v.backup_content(PATH, &older.id, b"zzz\n".to_vec());
    v.backup_content("/sdcard/other", &newer.id, b"zzz\n".to_vec());
    let t = shown(&ctx, &mut v);
    assert!(has(&t, READING_OTHER), "{t:?}");
    v.backup_content(PATH, &newer.id, b"one\nTWO\n".to_vec());
    let t = shown(&ctx, &mut v);
    assert!(!has(&t, READING_OTHER), "{t:?}");
    assert!(has_part(&t, "− two"), "{t:?}");
    assert!(has_part(&t, "+ TWO"), "{t:?}");
}

#[test]
fn compare_with_typed_path_reads_device_file() {
    let ctx = Context::default();
    let mut v = viewer(b"one\ntwo\n");
    v.open_compare(&mut Vec::new());
    v.set_compare_path(OTHER);
    shown(&ctx, &mut v);
    let out = click_text(&ctx, &mut v, COMPARE_PATH);
    assert_eq!(reads(&out), vec![OTHER.to_owned()], "{out:?}");
    // Content of another file changes nothing; so does the open file's own.
    v.content(parts("/sdcard/notes/c.txt", b"x\n", false));
    v.content(parts(PATH, b"x\n", false));
    let t = shown(&ctx, &mut v);
    assert!(has(&t, READING_OTHER), "{t:?}");
    v.content(parts(OTHER, b"one\nthree\n", false));
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "− two"), "{t:?}");
    assert!(has_part(&t, "+ three"), "{t:?}");
    // The open file itself is not taken.
    let mut v = viewer(b"one\n");
    v.open_compare(&mut Vec::new());
    v.set_compare_path(PATH);
    shown(&ctx, &mut v);
    let out = click_text(&ctx, &mut v, COMPARE_PATH);
    assert!(reads(&out).is_empty(), "{out:?}");
    assert!(has_part(&shown(&ctx, &mut v), "open file"));
}

#[test]
fn text_diff_shows_changed_lines() {
    let ctx = Context::default();
    let mut v = viewer(b"a\nb\nc\n");
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, b"a\nB\nc\n", false));
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "− b"), "{t:?}");
    assert!(has_part(&t, "+ B"), "{t:?}");
    // Equal files say so; lines equal but bytes not say that instead.
    let mut v = viewer(b"a\nb\n");
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, b"a\nb\n", false));
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "identical"), "{t:?}");
    let mut v = viewer(b"a\nb\n");
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, b"a\r\nb\r\n", false));
    let t = shown(&ctx, &mut v);
    assert!(!has_part(&t, "identical"), "{t:?}");
    assert!(has_part(&t, "line endings"), "{t:?}");
    // Past the line limit the existing message shows.
    let many = "x\n".repeat(MAX_DIFF_LINES + 1);
    let mut v = viewer(many.as_bytes());
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, b"y\n", false));
    let t = shown(&ctx, &mut v);
    assert!(
        has_part(&t, "Too different to compare line by line"),
        "{t:?}"
    );
}

#[test]
fn binary_diff_lists_ranges_and_jumps() {
    let ctx = Context::default();
    let mut v = viewer(&[0, 1, 2, 3, 4, 5, 6, 7]);
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, &[0, 1, 9, 9, 4, 5, 6, 8], false));
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "2 ranges differ; lengths 8 and 8"), "{t:?}");
    let first = t
        .iter()
        .find(|s| s.contains("0x00000002"))
        .expect("range row")
        .clone();
    click_text(&ctx, &mut v, &first);
    assert_eq!(v.mode(), Some(Mode::Hex));
    assert_eq!(v.hex().expect("hex").cursor(), 2);
    // The jump left Compare: the hex view shows, not the ranges.
    let t = shown(&ctx, &mut v);
    assert!(!has_part(&t, "ranges differ"), "{t:?}");
}

#[test]
fn other_side_over_4_mib_says_so() {
    let ctx = Context::default();
    let mut v = viewer(b"one\n");
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, b"one\n", true));
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "over 4 MiB"), "{t:?}");
    assert!(!has_part(&t, "identical"), "{t:?}");
    // A refused or failed read shows its reason, never "identical".
    let mut v = viewer(b"one\n");
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.read_failed("/sdcard/notes/c.txt", "No way");
    assert!(has(&shown(&ctx, &mut v), READING_OTHER));
    v.read_failed(OTHER, "Permission denied");
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "Permission denied"), "{t:?}");
    assert!(!has_part(&t, "identical"), "{t:?}");
}

#[test]
fn compare_from_files_menu_sets_left_and_right() {
    let mut out = Vec::new();
    let mut v = Viewer::open_comparing(
        ID,
        PATH.into(),
        OTHER.into(),
        &BuildSlot::default(),
        &mut out,
    );
    assert_eq!(reads(&out), vec![PATH.to_owned(), OTHER.to_owned()]);
    // The right side may come first; the diff waits for the left.
    v.content(parts(OTHER, b"b\n", false));
    v.content(parts(PATH, b"a\n", false));
    v.settle();
    let t = shown(&Context::default(), &mut v);
    assert!(has_part(&t, "− a"), "{t:?}");
    assert!(has_part(&t, "+ b"), "{t:?}");
}

#[test]
fn files_menu_compare_with_large_left_says_why() {
    let ctx = Context::default();
    let mut out = Vec::new();
    let mut v = Viewer::open_comparing(
        ID,
        PATH.into(),
        OTHER.into(),
        &BuildSlot::default(),
        &mut out,
    );
    let mut big = parts(PATH, b"a\n", true);
    big.facts.size = 5 * 1024 * 1024;
    v.content(big);
    let t = shown(&ctx, &mut v);
    assert!(
        has_part(&t, "Compare needs both files under 4 MiB; a.txt is "),
        "{t:?}"
    );
    assert!(!has_part(&t, "identical"), "{t:?}");
    // The right side's answer, if it still comes, changes nothing.
    v.content(parts(OTHER, b"b\n", false));
    let t = shown(&ctx, &mut v);
    assert!(!has_part(&t, "+ b"), "{t:?}");
    assert!(has_part(&t, "Compare needs both files"), "{t:?}");
    assert!(v.mode().is_some(), "the paged view stays usable");
}

#[test]
fn a_range_click_without_hex_says_why() {
    let ctx = Context::default();
    let mut v = viewer(&[0, 1, 2, 3, 4, 5, 6, 7]);
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, &[0, 1, 9, 9, 4, 5, 6, 8], false));
    v.remove_mode(Mode::Hex);
    let t = shown(&ctx, &mut v);
    let first = t
        .iter()
        .find(|s| s.contains("0x00000002"))
        .expect("row")
        .clone();
    click_text(&ctx, &mut v, &first);
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "no hex view"), "{t:?}");
}

#[test]
fn the_header_says_unsaved_edits_are_compared() {
    let ctx = Context::default();
    let mut v = viewer(b"one\n");
    v.set_text("mine\n");
    v.compare_to(CompareTarget::Device(OTHER.into()), &mut Vec::new());
    v.content(parts(OTHER, b"one\n", false));
    let t = shown(&ctx, &mut v);
    assert!(has_part(&t, "(with unsaved edits)"), "{t:?}");
}
