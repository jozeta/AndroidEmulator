//! Save, conflict, failure and Restore backup in the viewer (file viewer
//! Task 17).

use super::save::{
    BACKUP_FIRST, OVERWRITE_ANYWAY, READ_ONLY, RELOAD, RELOAD_QUESTION, RESTORE_BACKUP,
    RESTORE_CONFIRM, ROOT_ONLY,
};
use super::*;
use crate::workspaces::testing::{click, texts};
use aemu_core::{
    BackupId, BackupInfo, CHANGED_ON_DEVICE, DB_EDIT_ELSEWHERE, FileFacts, OffsetDateTime,
    SaveRequest, UserError, sha256_hex,
};
use egui::Context;

const ID: &str = "d";
const PATH: &str = "/sdcard/notes/a.txt";

/// A viewer of `bytes` at `path` on "Pixel 9", the whole file read.
fn viewer_with(path: &str, bytes: &[u8], facts: FileFacts) -> Viewer {
    let mut out = Vec::new();
    let mut v = Viewer::open(
        ID,
        path.into(),
        OpenAs::Auto,
        None,
        &BuildSlot::default(),
        &mut out,
    );
    v.set_device("Pixel 9", DeviceKind::Research);
    v.content(FileContentParts {
        path: path.into(),
        facts,
        bytes: bytes.to_vec(),
        truncated: false,
        sha256: Some(sha256_hex(bytes)),
    });
    v.settle();
    v
}

fn viewer(bytes: &[u8]) -> Viewer {
    viewer_with(PATH, bytes, FileFacts::default())
}

/// One pass of `v` on a device of `kind`: what it asked of the tab.
fn draw(ui: &mut egui::Ui, v: &mut Viewer, kind: DeviceKind, out: &mut Vec<Command>) -> ViewerOut {
    v.ui(ui, ID, kind, &Highlighter::empty(), out)
}

/// The texts drawn (the second pass: a modal shows from its second).
fn shown(ctx: &Context, v: &mut Viewer, kind: DeviceKind) -> Vec<String> {
    texts(ctx, |ui| {
        draw(ui, v, kind, &mut vec![]);
    });
    texts(ctx, |ui| {
        draw(ui, v, kind, &mut vec![]);
    })
}

fn has(t: &[String], s: &str) -> bool {
    t.iter().any(|x| x == s)
}

fn saves(out: &[Command]) -> Vec<&SaveRequest> {
    out.iter()
        .filter_map(|c| match c {
            Command::Tool {
                cmd: ToolCommand::SaveFile(r),
                ..
            } => Some(r),
            _ => None,
        })
        .collect()
}

/// Clicks `text` in the viewer; returns the commands and whether a reload
/// was asked for.
fn click_text(ctx: &Context, v: &mut Viewer, text: &str) -> (Vec<Command>, bool) {
    let mut out = Vec::new();
    let mut reload = false;
    click(ctx, text, |ui| {
        reload |= draw(ui, v, DeviceKind::Research, &mut out).reload;
    });
    (out, reload)
}

/// Asks to save and confirms: the request sent.
fn confirmed(ctx: &Context, v: &mut Viewer) -> SaveRequest {
    v.ask_save();
    let (out, _) = click_text(ctx, v, "Save");
    let s = saves(&out);
    assert_eq!(s.len(), 1, "{out:?}");
    s[0].clone()
}

fn err(title: &str) -> UserError {
    UserError {
        title: title.into(),
        next_step: "Free some space on the device.".into(),
        details: String::new(),
    }
}

#[test]
fn save_confirm_names_file_and_device() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    v.ask_save();
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, "Save a.txt on Pixel 9?"), "{t:?}");
    assert!(has(&t, PATH), "the full path: {t:?}");
    assert!(has(&t, "Save") && has(&t, "Cancel"), "{t:?}");
    // Cancel sends nothing and closes it.
    let (out, _) = click_text(&ctx, &mut v, "Cancel");
    assert!(saves(&out).is_empty());
    assert!(!v.is_asking_save());
}

#[test]
fn first_save_mentions_backup_later_not() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    v.ask_save();
    assert!(has(
        &shown(&ctx, &mut v, DeviceKind::Research),
        BACKUP_FIRST
    ));
    v.cancel_save();
    let first = confirmed(&ctx, &mut v);
    assert!(first.backup);
    assert!(v.saved(PATH, first.request, &sha256_hex(b"hello\n")));
    v.ask_save();
    assert!(!has(
        &shown(&ctx, &mut v, DeviceKind::Research),
        BACKUP_FIRST
    ));
    v.cancel_save();
    let second = confirmed(&ctx, &mut v);
    assert!(!second.backup, "only the first write keeps a backup");
    assert_ne!(first.request, second.request);
}

#[test]
fn save_sends_request_with_opened_hash_and_bytes() {
    let ctx = Context::default();
    // Mixed line endings and a BOM: no edits writes the same bytes.
    let bytes = b"\xEF\xBB\xBFa\r\nb\nc\r\n";
    let mut v = viewer(bytes);
    let r = confirmed(&ctx, &mut v);
    assert_eq!(r.path, PATH);
    assert_eq!(r.bytes.as_slice(), bytes);
    assert_eq!(r.opened_sha256, sha256_hex(bytes));
    assert!(!r.overwrite_changed);
    assert_eq!(r.pinned, vec![PATH.to_owned()]);
    // The edits are what is written.
    let mut v = viewer(b"hello\n");
    v.set_text("hello world\n");
    let r = confirmed(&ctx, &mut v);
    assert_eq!(r.bytes.as_slice(), b"hello world\n");
    assert_eq!(r.opened_sha256, sha256_hex(b"hello\n"));
    // Saved: the hash of the next save is the new one, and the edits are
    // no longer edits.
    assert!(v.saved(PATH, r.request, &sha256_hex(b"hello world\n")));
    assert!(!v.is_dirty());
    let r2 = confirmed(&ctx, &mut v);
    assert_eq!(r2.opened_sha256, sha256_hex(b"hello world\n"));
}

#[test]
fn save_disabled_reasons_are_visible_text() {
    let ctx = Context::default();
    // A link.
    let facts = FileFacts {
        link_target: Some("/data/x/real.txt".into()),
        ..FileFacts::default()
    };
    let mut v = viewer_with("/sdcard/link.txt", b"x", facts);
    let reason = "This is a link to /data/x/real.txt; open the target to edit it";
    assert!(
        has(&shown(&ctx, &mut v, DeviceKind::Research), reason),
        "under the Save button"
    );
    v.ask_save();
    assert!(has(&shown(&ctx, &mut v, DeviceKind::Research), reason));
    let (out, _) = click_text(&ctx, &mut v, "Save");
    assert!(saves(&out).is_empty(), "disabled");
    // A Play Store system path; the same path on a Research device saves.
    let mut v = viewer_with(
        "/system/etc/hosts",
        b"127.0.0.1 localhost\n",
        FileFacts::default(),
    );
    assert!(has(&shown(&ctx, &mut v, DeviceKind::PlayStore), ROOT_ONLY));
    assert!(!has(&shown(&ctx, &mut v, DeviceKind::Research), ROOT_ONLY));
    // An app's data on a Play Store device goes through run-as.
    let mut v = viewer_with(
        "/data/data/com.x/shared_prefs/a.xml",
        b"<map/>",
        FileFacts::default(),
    );
    assert!(!has(&shown(&ctx, &mut v, DeviceKind::PlayStore), ROOT_ONLY));
    // A file over 4 MiB is read-only.
    let mut out = Vec::new();
    let mut v = Viewer::open(
        ID,
        "/sdcard/big.bin".into(),
        OpenAs::Auto,
        None,
        &BuildSlot::default(),
        &mut out,
    );
    v.set_device("Pixel 9", DeviceKind::Research);
    v.content(FileContentParts {
        path: "/sdcard/big.bin".into(),
        facts: FileFacts::default(),
        bytes: vec![0; 16],
        truncated: true,
        sha256: None,
    });
    assert!(has(&shown(&ctx, &mut v, DeviceKind::Research), READ_ONLY));
    // Latin-1 text with a character above U+00FF: T4's error, with its line.
    let mut v = viewer(b"caf\xE9\n");
    v.reopen_latin1();
    v.set_text("caf\u{e9}\n\u{3a9}\n");
    v.ask_save();
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    let want = "Line 2: The character at byte 6 can't be written as Latin-1.";
    assert!(has(&t, want), "{t:?}");
    let (out, _) = click_text(&ctx, &mut v, "Save");
    assert!(saves(&out).is_empty(), "disabled");
}

#[test]
fn conflict_offers_three_choices() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    v.set_text("mine\n");
    let r = confirmed(&ctx, &mut v);
    v.conflict(PATH, r.request);
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, CHANGED_ON_DEVICE), "{t:?}");
    for choice in [OVERWRITE_ANYWAY, RELOAD, "Cancel"] {
        assert!(has(&t, choice), "{choice}: {t:?}");
    }
    // An answer for another request or file changes nothing.
    let mut w = viewer(b"x");
    w.conflict(PATH, r.request + 100);
    w.conflict("/sdcard/other", r.request);
    assert!(!has(
        &shown(&ctx, &mut w, DeviceKind::Research),
        CHANGED_ON_DEVICE
    ));
    // Overwrite anyway writes the edits over the device's version.
    let (out, _) = click_text(&ctx, &mut v, OVERWRITE_ANYWAY);
    let s = saves(&out);
    assert_eq!(s.len(), 1, "{out:?}");
    assert!(s[0].overwrite_changed);
    assert_eq!(s[0].bytes.as_slice(), b"mine\n");
    // Cancel keeps the edits and writes nothing.
    v.conflict(PATH, s[0].request);
    let (out, _) = click_text(&ctx, &mut v, "Cancel");
    assert!(saves(&out).is_empty());
    assert!(v.is_dirty());
}

#[test]
fn reload_needs_its_own_confirm() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    v.set_text("mine\n");
    let r = confirmed(&ctx, &mut v);
    v.conflict(PATH, r.request);
    let (_, reload) = click_text(&ctx, &mut v, RELOAD);
    assert!(!reload, "asked first");
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, RELOAD_QUESTION), "{t:?}");
    assert!(!has(&t, CHANGED_ON_DEVICE));
    // Cancel keeps the edits.
    click_text(&ctx, &mut v, "Cancel");
    assert!(v.is_dirty());
    assert!(!has(
        &shown(&ctx, &mut v, DeviceKind::Research),
        RELOAD_QUESTION
    ));
    // Reload after the confirm.
    let r = confirmed(&ctx, &mut v);
    v.conflict(PATH, r.request);
    click_text(&ctx, &mut v, RELOAD);
    let (_, reload) = click_text(&ctx, &mut v, RELOAD);
    assert!(reload);
}

#[test]
fn failure_keeps_edits_and_offers_restore() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    v.set_text("mine\n");
    let r = confirmed(&ctx, &mut v);
    v.save_failed(PATH, r.request, &err("Couldn't save a.txt"), true);
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, "Couldn't save a.txt"), "{t:?}");
    assert!(has(&t, "Free some space on the device."), "{t:?}");
    assert!(has(&t, RESTORE_BACKUP), "touched: {t:?}");
    assert!(v.is_dirty(), "the edits stay open");
    assert_eq!(v.editor().map(TextEditor::text), Some("mine\n"));
    let (out, _) = click_text(&ctx, &mut v, RESTORE_BACKUP);
    assert!(
        out.iter().any(|c| matches!(c,
            Command::Tool { cmd: ToolCommand::ListBackups { path }, .. } if path == PATH)),
        "{out:?}"
    );
    // Untouched: no Restore offered.
    let mut v = viewer(b"hello\n");
    let r = confirmed(&ctx, &mut v);
    v.save_failed(PATH, r.request, &err("Couldn't save a.txt"), false);
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, "Couldn't save a.txt"));
    assert!(!has(&t, RESTORE_BACKUP), "{t:?}");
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
fn restore_lists_newest_first_and_confirms() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    let mut out = Vec::new();
    v.open_restore(&mut out);
    assert!(
        out.iter().any(|c| matches!(c,
            Command::Tool { cmd: ToolCommand::ListBackups { path }, .. } if path == PATH)),
        "{out:?}"
    );
    // 2026-12-17 09:00:00 and 2026-12-18 10:30:00 UTC, oldest given first.
    let older = backup("20261217T090000000Z", 1_797_498_000, 1536);
    let newer = backup("20261218T103000000Z", 1_797_589_800, 12);
    v.backups(PATH, vec![older.clone(), newer.clone()]);
    v.backups("/sdcard/other", vec![]);
    shown(&ctx, &mut v, DeviceKind::Research);
    let at = crate::workspaces::testing::pass(&ctx, vec![], |ui| {
        draw(ui, &mut v, DeviceKind::Research, &mut vec![]);
    });
    let y = |s: &str| {
        at.iter()
            .find(|(t, _)| t.contains(s))
            .unwrap_or_else(|| panic!("{s} drawn: {at:?}"))
            .1
            .top()
    };
    // In local time, newest first, and the note says so.
    assert!(!at.iter().any(|(t, _)| t.contains("UTC")), "{at:?}");
    assert!(
        at.iter()
            .any(|(t, _)| t == "Newest first. Times are this computer's local time."),
        "{at:?}"
    );
    let made = super::save::made_text;
    assert!(y(&made(newer.made)) < y(&made(older.made)));
    assert!(at.iter().any(|(t, _)| t.contains("1.5 KB")));
    // Restore… asks first, naming the file and the device.
    let (out, _) = click_text(&ctx, &mut v, "Restore…");
    assert!(out.is_empty(), "{out:?}");
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, "Write this backup over a.txt on Pixel 9?"), "{t:?}");
    assert!(has(&t, PATH), "{t:?}");
    let (out, _) = click_text(&ctx, &mut v, RESTORE_CONFIRM);
    let restore = out.iter().find_map(|c| match c {
        Command::Tool {
            cmd:
                ToolCommand::RestoreBackup {
                    path,
                    id,
                    pinned,
                    request,
                },
            ..
        } => Some((path.clone(), id.clone(), pinned.clone(), *request)),
        _ => None,
    });
    let (path, id, pinned, request) = restore.expect("RestoreBackup sent");
    assert_eq!(path, PATH);
    assert_eq!(id, newer.id, "the newest, listed first");
    assert_eq!(pinned, vec![PATH.to_owned()]);
    // Restored: the viewer loads the device's file again.
    assert!(v.saved(PATH, request, &"1".repeat(64)));
    let mut reload = false;
    crate::workspaces::testing::pass(&ctx, vec![], |ui| {
        reload |= draw(ui, &mut v, DeviceKind::Research, &mut vec![]).reload;
    });
    assert!(reload);
    // No backups: said so.
    let mut v = viewer(b"hello\n");
    v.open_restore(&mut vec![]);
    v.backups(PATH, vec![]);
    let t = shown(&ctx, &mut v, DeviceKind::Research);
    assert!(has(&t, super::save::NO_BACKUPS), "{t:?}");
}

#[test]
fn save_prompt_texts_of_the_edits_prompt() {
    // The unsaved-edit prompt names the full path and the device, like the
    // Save confirm, since its Save writes.
    let ctx = Context::default();
    let p = super::save::EditsPrompt::new(
        "a.txt".into(),
        PATH.into(),
        "Pixel 9".into(),
        super::save::AfterEdits::CloseFile,
        None,
        true,
    );
    let mut choice = None;
    let t = texts(&ctx, |ui| {
        choice = super::save::edits_prompt_body(ui, &p);
    });
    assert!(has(&t, "Save your edits to a.txt?"), "{t:?}");
    assert!(has(&t, PATH), "{t:?}");
    assert!(t.iter().any(|s| s.contains("Pixel 9")), "{t:?}");
    assert!(has(&t, BACKUP_FIRST));
    for b in ["Save", "Discard", "Cancel"] {
        assert!(has(&t, b), "{b}: {t:?}");
    }
    assert_eq!(choice, None);
}

#[test]
fn edit_during_save_stays_dirty() {
    let ctx = Context::default();
    let mut v = viewer(b"hello\n");
    v.set_text("edited\n");
    let r = confirmed(&ctx, &mut v);
    // Typed while the save runs: not part of what was written.
    v.set_text("edited more\n");
    assert!(v.saved(PATH, r.request, &sha256_hex(b"edited\n")));
    assert!(v.is_dirty(), "the later edits are still unsaved");
    assert!(v.unsaved_name().is_some());
    // The next save writes them over what was saved, without a backup.
    let r2 = confirmed(&ctx, &mut v);
    assert_eq!(r2.bytes.as_slice(), b"edited more\n");
    assert_eq!(r2.opened_sha256, sha256_hex(b"edited\n"));
    assert!(!r2.backup);
    assert!(v.saved(PATH, r2.request, &sha256_hex(b"edited more\n")));
    assert!(!v.is_dirty());
}

#[test]
fn backup_time_uses_local_offset() {
    use super::save::{made_text, made_text_with};
    // 2026-12-18 10:30:00 UTC.
    let t = OffsetDateTime::from_unix_timestamp(1_797_589_800).expect("time");
    assert_eq!(made_text_with(t, |_| 7200), "2026-12-18 12:30:00");
    assert_eq!(made_text_with(t, |_| -11 * 3600), "2026-12-17 23:30:00");
    assert_eq!(
        made_text(t),
        made_text_with(t, aemu_platform::local_offset_secs),
        "the computer's own offset"
    );
    assert!(!made_text(t).contains("UTC"));
}

/// `hello\n` opened, `edited\n` saved while `edited more\n` was typed, and
/// the save answered.
fn saved_with_later_edits(ctx: &Context) -> Viewer {
    let mut v = viewer(b"hello\n");
    v.set_text("edited\n");
    let r = confirmed(ctx, &mut v);
    v.set_text("edited more\n");
    assert!(v.saved(PATH, r.request, &sha256_hex(b"edited\n")));
    assert!(v.is_dirty(), "the later edits are unsaved");
    v
}

fn now_bytes(v: &Viewer) -> Vec<u8> {
    v.current_bytes().and_then(Result::ok).expect("bytes")
}

#[test]
fn undo_to_opened_text_after_save_with_later_edits_is_dirty() {
    let ctx = Context::default();
    let mut v = saved_with_later_edits(&ctx);
    v.undo_text();
    v.undo_text();
    assert_eq!(now_bytes(&v), b"hello\n");
    assert!(v.is_dirty(), "the device has edited, not hello");
    assert!(v.unsaved_name().is_some(), "the close prompts ask");
}

#[test]
fn undo_to_saved_text_after_save_with_later_edits_is_clean() {
    let ctx = Context::default();
    let mut v = saved_with_later_edits(&ctx);
    v.undo_text();
    assert_eq!(now_bytes(&v), b"edited\n");
    assert!(!v.is_dirty(), "the device has exactly this");
    assert!(v.unsaved_name().is_none());
    // Typing it again away and back the same way reads the same.
    v.set_text("other\n");
    assert!(v.is_dirty());
    v.set_text("edited\n");
    assert!(!v.is_dirty());
}

/// One pass of `v` with the hex view holding the keyboard.
fn hex_keys(ctx: &Context, v: &mut Viewer, events: Vec<egui::Event>) {
    v.give_hex_keys();
    let mut input = crate::panels::table::testing::input((900.0, 600.0), events);
    input.focused = true;
    let mut output = ctx.run_ui(input, |ui| {
        draw(ui, v, DeviceKind::Research, &mut vec![]);
    });
    output.textures_delta.clear();
}

fn undo_key() -> egui::Event {
    egui::Event::Key {
        key: egui::Key::Z,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    }
}

/// A binary file (hex view) with `a` typed and saved, then `b` typed while
/// it saved: the bytes go `00` (opened), `a0` (saved), `ab` (now).
fn hex_saved_with_later_edits(ctx: &Context) -> Viewer {
    let mut v = viewer(b"\x00\x01\x02\x03");
    assert_eq!(v.mode(), Some(Mode::Hex));
    hex_keys(ctx, &mut v, vec![egui::Event::Text("a".into())]);
    assert_eq!(now_bytes(&v), b"\xa0\x01\x02\x03");
    let r = confirmed(ctx, &mut v);
    hex_keys(ctx, &mut v, vec![egui::Event::Text("b".into())]);
    assert_eq!(now_bytes(&v), b"\xab\x01\x02\x03");
    assert!(v.saved(PATH, r.request, &sha256_hex(b"\xa0\x01\x02\x03")));
    assert!(v.is_dirty());
    v
}

#[test]
fn hex_undo_to_opened_bytes_after_save_with_later_edits_is_dirty() {
    let ctx = Context::default();
    let mut v = hex_saved_with_later_edits(&ctx);
    hex_keys(&ctx, &mut v, vec![undo_key()]);
    hex_keys(&ctx, &mut v, vec![undo_key()]);
    assert_eq!(now_bytes(&v), b"\x00\x01\x02\x03");
    assert!(v.is_dirty());
    assert!(v.unsaved_name().is_some());
}

#[test]
fn hex_undo_to_saved_bytes_after_save_with_later_edits_is_clean() {
    let ctx = Context::default();
    let mut v = hex_saved_with_later_edits(&ctx);
    hex_keys(&ctx, &mut v, vec![undo_key()]);
    assert_eq!(now_bytes(&v), b"\xa0\x01\x02\x03");
    assert!(!v.is_dirty());
    assert!(v.unsaved_name().is_none());
}

#[test]
fn save_is_off_for_database_files_with_the_reason() {
    let ctx = Context::default();
    for (path, bytes) in [
        (
            "/data/data/com.x/databases/a.db",
            &b"SQLite format 3\0abc"[..],
        ),
        (
            "/data/data/com.x/databases/a.db-wal",
            &b"\x37\x7f\x06\x82"[..],
        ),
        ("/data/data/com.x/databases/a.db-journal", &b""[..]),
    ] {
        let mut v = viewer_with(path, bytes, FileFacts::default());
        // A database opens in the Database view; its hex has no Save.
        v.open_as_hex();
        v.settle();
        assert_eq!(
            v.save_blocked().as_deref(),
            Some(DB_EDIT_ELSEWHERE),
            "{path}"
        );
        assert!(
            has(
                &shown(&ctx, &mut v, DeviceKind::Research),
                DB_EDIT_ELSEWHERE
            ),
            "under the Save button: {path}"
        );
        v.ask_save();
        assert!(has(
            &shown(&ctx, &mut v, DeviceKind::Research),
            DB_EDIT_ELSEWHERE
        ));
        let (out, _) = click_text(&ctx, &mut v, "Save");
        assert!(saves(&out).is_empty(), "disabled: {path}");
    }
}
