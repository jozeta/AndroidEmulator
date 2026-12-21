use super::open::{ABX_NOTE, AXML_NOTE};
use super::*;
use crate::panels::editor::edit_id;
use crate::panels::hexview::HexSource;
use crate::panels::table::testing;
use aemu_core::{
    DB_EDIT_ELSEWHERE, DecodeKind, DownloadItem, FileFacts, FileMatch, FileProperties, FileType,
    Hashes, LineEnding, SearchEncoding, SearchStats, StringRun, TextEncoding, ToolUpdate,
};
use egui::{Context, Event, Key, Modifiers, Shape};

const ID: &str = "d";

fn parts(path: &str, bytes: &[u8], truncated: bool) -> FileContentParts {
    FileContentParts {
        path: path.into(),
        facts: FileFacts::default(),
        bytes: bytes.to_vec(),
        truncated,
        sha256: None,
    }
}

fn opened_at(path: &str, how: OpenAs, at: Option<GoTo>) -> (Viewer, Vec<Command>) {
    let mut out = Vec::new();
    let v = Viewer::open(ID, path.into(), how, at, &BuildSlot::default(), &mut out);
    (v, out)
}

fn opened(path: &str) -> (Viewer, Vec<Command>) {
    opened_at(path, OpenAs::Auto, None)
}

/// A viewer of `bytes` (all of the file), its views built.
fn loaded(path: &str, bytes: &[u8]) -> Viewer {
    let (mut v, _) = opened(path);
    v.content(parts(path, bytes, false));
    v.settle();
    v
}

fn collect_text(shape: &Shape, out: &mut String) {
    match shape {
        Shape::Text(t) => {
            out.push_str(t.galley.text());
            out.push('\n');
        }
        Shape::Vec(v) => v.iter().for_each(|s| collect_text(s, out)),
        _ => {}
    }
}

fn key(k: Key, modifiers: Modifiers) -> Event {
    Event::Key {
        key: k,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    }
}

/// One pass of the viewer in a 900×600 window: what it asked for, every
/// text it drew, and the commands it sent.
fn pass(ctx: &Context, v: &mut Viewer, events: Vec<Event>) -> (ViewerOut, String, Vec<Command>) {
    let hl = Highlighter::empty();
    let mut input = testing::input((900.0, 600.0), events);
    input.focused = true;
    let mut vo = ViewerOut::default();
    let mut out = Vec::new();
    let mut output = ctx.run_ui(input, |ui| {
        vo = v.ui(ui, ID, DeviceKind::Research, &hl, &mut out);
    });
    output.textures_delta.clear();
    let mut text = String::new();
    for s in &output.shapes {
        collect_text(&s.shape, &mut text);
    }
    (vo, text, out)
}

/// The viewer drawn, then its editor given the keyboard.
fn focus_editor(ctx: &Context, v: &mut Viewer) {
    pass(ctx, v, vec![]);
    ctx.memory_mut(|m| m.request_focus(edit_id(editor_id(ID))));
    pass(ctx, v, vec![]);
    assert!(ctx.text_edit_focused());
}

fn tools(out: &[Command]) -> Vec<&ToolCommand> {
    out.iter()
        .filter_map(|c| match c {
            Command::Tool { cmd, .. } => Some(cmd),
            _ => None,
        })
        .collect()
}

/// A compiled Android XML file holding `<manifest/>`.
fn axml_bytes() -> Vec<u8> {
    let mut pool = Vec::new();
    let name: Vec<u16> = "manifest".encode_utf16().collect();
    let mut data = Vec::new();
    data.extend_from_slice(&(name.len() as u16).to_le_bytes());
    for u in &name {
        data.extend_from_slice(&u.to_le_bytes());
    }
    data.extend_from_slice(&0u16.to_le_bytes());
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let strings_start = 28 + 4u32;
    pool.extend_from_slice(&0x0001u16.to_le_bytes());
    pool.extend_from_slice(&28u16.to_le_bytes());
    pool.extend_from_slice(&(strings_start + data.len() as u32).to_le_bytes());
    pool.extend_from_slice(&1u32.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&strings_start.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend(data);
    let node = |kind: u16, ext: &[u8]| {
        let mut n = Vec::new();
        n.extend_from_slice(&kind.to_le_bytes());
        n.extend_from_slice(&16u16.to_le_bytes());
        n.extend_from_slice(&((16 + ext.len()) as u32).to_le_bytes());
        n.extend_from_slice(&1u32.to_le_bytes());
        n.extend_from_slice(&u32::MAX.to_le_bytes());
        n.extend_from_slice(ext);
        n
    };
    let mut start = Vec::new();
    start.extend_from_slice(&u32::MAX.to_le_bytes());
    start.extend_from_slice(&0u32.to_le_bytes());
    for v in [20u16, 20, 0, 0, 0, 0] {
        start.extend_from_slice(&v.to_le_bytes());
    }
    let mut end = Vec::new();
    end.extend_from_slice(&u32::MAX.to_le_bytes());
    end.extend_from_slice(&0u32.to_le_bytes());
    let mut out = Vec::new();
    out.extend_from_slice(&0x0003u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend(pool);
    out.extend(node(0x0102, &start));
    out.extend(node(0x0103, &end));
    let len = out.len() as u32;
    out[4..8].copy_from_slice(&len.to_le_bytes());
    out
}

// ---- Task 16 ----

#[test]
fn utf8_opens_in_editor_with_encoding_shown() {
    let ctx = Context::default();
    let mut v = loaded("/sdcard/a.txt", "héllo\nwörld\n".as_bytes());
    assert_eq!(v.mode(), Some(Mode::Text));
    assert_eq!(v.modes(), [Mode::Text, Mode::Hex]);
    let ed = v.editor().expect("an editor");
    assert_eq!(ed.text(), "héllo\nwörld\n");
    assert!(!ed.is_read_only());
    assert_eq!(v.encoding(), Some((TextEncoding::Utf8, LineEnding::Lf)));
    assert!(v.note().is_none());
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("UTF-8"), "{text}");
    assert!(text.contains("LF"), "{text}");
    assert!(
        !text.contains("Reopen as Latin-1"),
        "only for files that aren't text"
    );
}

#[test]
fn crlf_shown_and_kept() {
    let ctx = Context::default();
    let bytes = b"one\r\ntwo\r\n";
    let mut v = loaded("/x/a.ini", bytes);
    assert_eq!(v.editor().expect("editor").text(), "one\ntwo\n");
    assert_eq!(v.encoding(), Some((TextEncoding::Utf8, LineEnding::CrLf)));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("CRLF"), "{text}");
    assert_eq!(
        v.current_bytes(),
        Some(Ok(bytes.to_vec())),
        "kept as opened"
    );
    assert!(!v.is_dirty());
}

#[test]
fn binary_opens_editable_hex_with_note() {
    let ctx = Context::default();
    let bytes = [0u8, 1, 2, 0xff, 0xfe, 0x80, 0x00, 0x41];
    let mut v = loaded("/x/a.bin", &bytes);
    assert_eq!(v.mode(), Some(Mode::Hex));
    assert_eq!(v.modes(), [Mode::Hex, Mode::Text]);
    assert!(v.hex().expect("hex").is_editable());
    assert_eq!(
        NOT_TEXT,
        "Not text: shown as hex. Pick Latin-1 to read it as text."
    );
    assert_eq!(v.note(), Some(NOT_TEXT));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains(NOT_TEXT), "{text}");
    assert!(text.contains("Reopen as Latin-1"), "offered: {text}");
    v.set_mode(Mode::Text);
    assert!(v.editor().expect("text view").is_read_only());
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains(NOT_TEXT), "the text view says why: {text}");
    assert_eq!(v.current_bytes(), Some(Ok(bytes.to_vec())));
}

#[test]
fn latin1_reopen_shows_text() {
    let ctx = Context::default();
    let bytes = b"caf\xe9 au lait";
    let mut v = loaded("/x/menu.txt", bytes);
    assert_eq!(v.mode(), Some(Mode::Hex));
    v.reopen_latin1();
    assert_eq!(v.mode(), Some(Mode::Text));
    let ed = v.editor().expect("editor");
    assert_eq!(ed.text(), "café au lait");
    assert!(!ed.is_read_only());
    assert_eq!(v.encoding().map(|e| e.0), Some(TextEncoding::Latin1));
    assert!(v.note().is_none());
    assert!(!v.hex().expect("hex").is_editable(), "one editable form");
    assert_eq!(v.current_bytes(), Some(Ok(bytes.to_vec())));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("Latin-1"), "{text}");
}

#[test]
fn axml_opens_rendered_read_only() {
    let ctx = Context::default();
    let mut v = loaded("/x/AndroidManifest.xml", &axml_bytes());
    assert_eq!(v.mode(), Some(Mode::Rendered));
    assert_eq!(v.modes(), [Mode::Rendered, Mode::Hex]);
    let ed = v.editor().expect("rendered");
    assert!(ed.is_read_only());
    assert!(ed.text().contains("<manifest"), "{}", ed.text());
    assert_eq!(
        AXML_NOTE,
        "Compiled Android XML: decoded read-only. Edit its bytes in Hex."
    );
    assert_eq!(v.note(), Some(AXML_NOTE));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains(AXML_NOTE), "{text}");
    v.set_mode(Mode::Hex);
    assert!(v.hex().expect("hex").is_editable());
}

#[test]
fn abx_opens_hex_with_note() {
    let ctx = Context::default();
    let mut v = loaded("/data/system/packages.xml", b"ABX\0\x00\x01\x02\x03");
    assert_eq!(v.mode(), Some(Mode::Hex));
    assert!(!v.modes().contains(&Mode::Rendered));
    assert_eq!(
        ABX_NOTE,
        "Android binary XML (ABX) isn't decoded; shown as hex."
    );
    assert_eq!(v.note(), Some(ABX_NOTE));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains(ABX_NOTE), "{text}");
}

#[test]
fn over_4_mib_is_paged_read_only() {
    let ctx = Context::default();
    let (mut v, _) = opened("/x/big.log");
    v.content(parts("/x/big.log", &vec![b'a'; EDIT_CAP], true));
    let (_, _, out) = pass(&ctx, &mut v, vec![]);
    assert!(
        matches!(
            tools(&out)[..],
            [ToolCommand::ReadPages { path, first: 0, count: 16 }] if path == "/x/big.log"
        ),
        "{out:?}"
    );
    let (_, _, again) = pass(&ctx, &mut v, vec![]);
    assert!(tools(&again).is_empty(), "asked once: {again:?}");
    let total = 3 * EDIT_CAP as u64;
    v.pages(0, vec![b'a'; 16 * HEX_PAGE as usize], total);
    assert_eq!(v.mode(), Some(Mode::Hex));
    assert_eq!(PAGED_NOTE, "Read-only: files over 4 MiB open in pages");
    assert_eq!(v.note(), Some(PAGED_NOTE));
    let hex = v.hex().expect("hex");
    assert!(!hex.is_editable());
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains(PAGED_NOTE), "{text}");
    v.give_hex_keys();
    pass(&ctx, &mut v, vec![Event::Text("ff".into())]);
    assert!(!v.is_dirty(), "typing changes nothing");
    assert!(v.current_bytes().is_none(), "nothing to write");
    // The text view of the pages is read-only too.
    v.set_mode(Mode::Text);
    pass(&ctx, &mut v, vec![]);
    assert!(v.editor().expect("page text").is_read_only());
}

#[test]
fn prefs_table_kept() {
    let ctx = Context::default();
    let src = br#"<?xml version='1.0'?><map><int name="a" value="1"/></map>"#;
    let mut v = loaded("/data/data/p/shared_prefs/p.xml", src);
    assert_eq!(v.kind(), Some(ViewKind::Prefs));
    assert_eq!(v.mode(), Some(Mode::Table));
    assert_eq!(v.modes(), [Mode::Table, Mode::Text, Mode::Hex]);
    assert_eq!(v.copy_text().as_deref(), Some("a\tint\t1"));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("int"), "{text}");
    v.set_mode(Mode::Text);
    assert!(!v.editor().expect("editor").is_read_only());
}

#[test]
fn sqlite_asks_for_a_copy_and_hex_says_it_is_a_database() {
    let ctx = Context::default();
    // Opened as it fits: no views are built, the copy is asked for.
    let mut v = loaded("/x/a.db", b"SQLite format 3\0abc");
    assert_eq!(v.kind(), None);
    let (_, text, out) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("Copying the database"), "{text}");
    assert!(out.iter().any(|c| matches!(
        c,
        Command::Tool { cmd: ToolCommand::PullDatabase(p), .. } if p == "/x/a.db"
    )));
    // A database over 4 MiB (and under the copy cap) asks for a copy too.
    let (mut big, _) = opened("/x/big.db");
    let mut head = b"SQLite format 3\0".to_vec();
    head.resize(EDIT_CAP, 0);
    big.content(parts("/x/big.db", &head, true));
    let (_, _, out) = pass(&ctx, &mut big, vec![]);
    assert!(out.iter().any(|c| matches!(
        c,
        Command::Tool { cmd: ToolCommand::PullDatabase(p), .. } if p == "/x/big.db"
    )));
    // Opened as hex, it says what it is.
    let (mut h, _) = opened_at("/x/a.db", OpenAs::Hex, None);
    h.content(parts("/x/a.db", b"SQLite format 3\0abc", false));
    h.settle();
    assert_eq!(h.kind(), Some(ViewKind::Sqlite));
    let (_, text, out) = pass(&ctx, &mut h, vec![]);
    assert!(!text.contains("Open in Database browser"), "{text}");
    assert!(
        !out.iter().any(|c| matches!(
            c,
            Command::Tool {
                cmd: ToolCommand::PullDatabase(_),
                ..
            }
        )),
        "no copy for hex"
    );
}

#[test]
fn format_and_minify_json_undoable() {
    let ctx = Context::default();
    let src = r#"{"a":[1,2]}"#;
    let mut v = loaded("/x/a.json", src.as_bytes());
    assert!(v.can_format());
    v.format();
    let pretty = v.editor().expect("editor").text().to_owned();
    assert!(pretty.contains('\n') && pretty != src, "{pretty}");
    assert!(v.is_dirty());
    v.minify();
    assert_eq!(v.editor().expect("editor").text(), src);
    focus_editor(&ctx, &mut v);
    pass(&ctx, &mut v, vec![key(Key::Z, Modifiers::COMMAND)]);
    assert_eq!(v.editor().expect("editor").text(), pretty, "minify undone");
    pass(&ctx, &mut v, vec![key(Key::Z, Modifiers::COMMAND)]);
    assert_eq!(v.editor().expect("editor").text(), src, "format undone");
    assert!(!v.is_dirty());
}

#[test]
fn decode_panel_shows_base64_text() {
    let ctx = Context::default();
    let mut v = loaded("/x/a.txt", b"token=aGVsbG8gd29ybGQ= end");
    v.select_text(6..22);
    v.decode_with(DecodeKind::Base64);
    assert_eq!(v.decoded_text().as_deref(), Some("hello world"));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("hello world"), "{text}");
    // Not Base64: the reason, not a panic.
    v.select_text(0..5);
    v.decode_with(DecodeKind::Gzip);
    assert!(v.decoded_text().is_none());
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("gzip") || text.contains("Couldn't"), "{text}");
}

#[test]
fn goto_line_from_search_result() {
    let ctx = Context::default();
    let (mut v, _) = opened_at("/x/a.txt", OpenAs::Auto, Some(GoTo::Line(3)));
    v.content(parts("/x/a.txt", b"one\ntwo\nthree\nfour\n", false));
    v.settle();
    pass(&ctx, &mut v, vec![]);
    pass(&ctx, &mut v, vec![]);
    assert_eq!(v.mode(), Some(Mode::Text));
    assert_eq!(v.text_selection(), Some(8..13), "line 3 selected");
}

#[test]
fn goto_offset_opens_hex_at_offset() {
    let ctx = Context::default();
    let (mut v, _) = opened_at("/x/a.txt", OpenAs::Auto, Some(GoTo::Offset(0x20)));
    v.content(parts("/x/a.txt", &[b'a'; 100], false));
    v.settle();
    pass(&ctx, &mut v, vec![]);
    assert_eq!(v.mode(), Some(Mode::Hex));
    assert_eq!(v.hex().expect("hex").cursor(), 0x20);
    // Open as hex lands in hex too.
    let (mut h, _) = opened_at("/x/b.txt", OpenAs::Hex, None);
    h.content(parts("/x/b.txt", b"text", false));
    h.settle();
    assert_eq!(h.mode(), Some(Mode::Hex));
}

#[test]
fn download_from_menu_opens_file_picker() {
    let ctx = Context::default();
    let mut v = loaded("/sdcard/a.txt", b"hi");
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains('⋯'), "the menu button: {text}");
    v.download();
    let (vo, _, _) = pass(&ctx, &mut v, vec![]);
    assert_eq!(
        vo.pick,
        Some(Pick::Download {
            items: vec![DownloadItem {
                path: "/sdcard/a.txt".into(),
                folder: false,
            }],
            single: true,
        })
    );
    let (vo, _, _) = pass(&ctx, &mut v, vec![]);
    assert!(vo.pick.is_none(), "asked once");
}

#[test]
fn hostile_text_is_drawn_plain() {
    let ctx = Context::default();
    let path = "/x/\u{202e}txt.exe";
    let mut v = loaded(path, "a\u{202e}b\u{1b}[31mc\n".as_bytes());
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(!text.contains('\u{202e}'), "{text:?}");
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(text.contains("a\u{fffd}b\u{241b}[31mc"), "{text:?}");
    // The decode panel draws its text plain too.
    let mut d = loaded("/x/b.txt", b"G1szMW0=");
    d.select_text(0..8);
    d.decode_with(DecodeKind::Base64);
    let (_, text, _) = pass(&ctx, &mut d, vec![]);
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(text.contains("\u{241b}[31m"), "{text:?}");
}

#[test]
fn answers_for_another_file_change_nothing() {
    let mut t = crate::panels::Tools::default();
    let mut out = Vec::new();
    t.files.open_found("d", "/x/a.txt", &mut out);
    let other = |p: &str| ToolUpdate::FileContent {
        path: p.into(),
        facts: FileFacts::default(),
        bytes: b"other".to_vec().into(),
        truncated: false,
        sha256: None,
    };
    t.apply(other("/x/b.txt"));
    t.apply(ToolUpdate::FilePages {
        path: "/x/b.txt".into(),
        first: 0,
        bytes: vec![1u8; 10].into(),
        total: 10,
    });
    t.apply(ToolUpdate::FileProperties {
        request: 0,
        props: Box::new(FileProperties {
            path: "/x/b.txt".into(),
            facts: FileFacts::default(),
            head_type: FileType::Text,
            hashes: Some(Hashes {
                md5: "m".into(),
                sha1: "s".into(),
                sha256: "h".into(),
            }),
            hashes_error: None,
            totals: None,
            totals_error: None,
            access: aemu_core::AccessKind::Root,
        }),
    });
    t.apply(ToolUpdate::FileSearch {
        request: 987_654,
        matches: vec![FileMatch {
            path: "/x/b.txt".into(),
            openable: true,
            offset: 3,
            line: None,
            encoding: SearchEncoding::Latin1,
            excerpt: String::new(),
            hit: 0..0,
            secret: false,
        }]
        .into(),
        done: Some(SearchStats::default()),
    });
    t.apply(ToolUpdate::FileStrings {
        request: 987_655,
        runs: vec![StringRun {
            offset: 0,
            utf16: false,
            text: "xx".into(),
            cut: false,
        }]
        .into(),
        done: true,
        more: false,
        stopped: None,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    v.settle();
    assert!(v.kind().is_none(), "still waiting for its own file");
    assert!(v.hashes().is_none());
    t.apply(ToolUpdate::FileContent {
        path: "/x/a.txt".into(),
        facts: FileFacts::default(),
        bytes: b"mine".to_vec().into(),
        truncated: false,
        sha256: None,
    });
    t.files.viewer.as_mut().expect("viewer").settle();
    // A second answer for the same file (a stale read) changes nothing.
    t.apply(ToolUpdate::FileContent {
        path: "/x/a.txt".into(),
        facts: FileFacts::default(),
        bytes: b"stale".to_vec().into(),
        truncated: false,
        sha256: None,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    v.settle();
    assert_eq!(v.editor().expect("editor").text(), "mine");
}

#[test]
fn hashes_only_on_request_and_shown() {
    let ctx = Context::default();
    let mut v = loaded("/x/a.txt", b"hi");
    let (_, _, out) = pass(&ctx, &mut v, vec![]);
    assert!(
        !tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::FileProperties { .. })),
        "{out:?}"
    );
    v.ask_hashes();
    let (_, _, out) = pass(&ctx, &mut v, vec![]);
    assert!(
        matches!(
            tools(&out)[..],
            [ToolCommand::FileProperties { path, hashes: true, totals: false, .. }] if path == "/x/a.txt"
        ),
        "{out:?}"
    );
    v.properties(&FileProperties {
        path: "/x/a.txt".into(),
        facts: FileFacts::default(),
        head_type: FileType::Text,
        hashes: Some(Hashes {
            md5: "md5md5".into(),
            sha1: "sha1sha1".into(),
            sha256: "sha256sha256".into(),
        }),
        hashes_error: None,
        totals: None,
        totals_error: None,
        access: aemu_core::AccessKind::Root,
    });
    assert!(v.hashes().is_some());
    // Open at once, without the opening animation.
    ctx.all_styles_mut(|s| s.animation_time = 0.0);
    v.open_facts();
    pass(&ctx, &mut v, vec![]);
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("sha256sha256"), "{text}");
}

#[test]
fn facts_strip_modified_is_local_24_hour_time() {
    // 2026-12-18 10:30:00 UTC.
    let at = 1_797_589_800;
    assert_eq!(super::local_time_text(None), "—");
    let t = aemu_core::OffsetDateTime::from_unix_timestamp(at).expect("time");
    assert_eq!(
        super::local_time_text(Some(at)),
        super::save::made_text(t),
        "the computer's local time, like the backups"
    );
    // A time `time` can't hold is unknown too, never a panic.
    assert_eq!(super::local_time_text(Some(i64::MAX)), "—");
    let ctx = Context::default();
    ctx.all_styles_mut(|s| s.animation_time = 0.0);
    for (unix, want) in [
        (Some(at), super::save::made_text(t)),
        (None, "—".to_owned()),
    ] {
        let (mut v, _) = opened("/x/a.txt");
        v.content(FileContentParts {
            facts: FileFacts {
                modified_unix: unix,
                owner: "u0_a1".into(),
                ..FileFacts::default()
            },
            ..parts("/x/a.txt", b"hello\n", false)
        });
        v.settle();
        v.open_facts();
        pass(&ctx, &mut v, vec![]);
        let (_, text, _) = pass(&ctx, &mut v, vec![]);
        assert!(text.contains(&format!("Modified\n{want}\n")), "{text}");
        assert!(!text.contains("UTC"), "{text}");
    }
}

#[test]
fn a_failed_page_read_reaches_the_hex_view() {
    let ctx = Context::default();
    let mut t = crate::panels::Tools::default();
    let mut out = Vec::new();
    t.files.open_found("d", "/x/big", &mut out);
    t.apply(ToolUpdate::FileContent {
        path: "/x/big".into(),
        facts: FileFacts::default(),
        bytes: vec![0u8; 16].into(),
        truncated: true,
        sha256: None,
    });
    t.apply(ToolUpdate::FilePages {
        path: "/x/big".into(),
        first: 0,
        bytes: vec![0u8; 16 * HEX_PAGE as usize].into(),
        total: 64 * HEX_PAGE,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    v.jump_hex(40 * HEX_PAGE);
    let (_, _, out) = pass(&ctx, v, vec![]);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::ReadPages { first: 32, .. })),
        "{out:?}"
    );
    t.apply(ToolUpdate::FileReadFailed {
        path: "/x/big".into(),
        error: aemu_core::UserError {
            title: "Couldn't read".into(),
            next_step: String::new(),
            details: String::new(),
        },
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(
        text.contains("Retry"),
        "the failure shows, not a wait: {text}"
    );
}

#[test]
fn a_failed_search_ends_and_late_hits_of_a_cancelled_one_are_dropped() {
    let mut src = DeviceHexSource::new("/x/big".into());
    let file = src.file();
    let needle = aemu_core::HexNeedle::Bytes(vec![Some(0xde), None]);
    src.search(&file, &needle, 0);
    let first = src.search_request().expect("asked");
    let cmds = src.take_commands();
    assert!(
        matches!(&cmds[..], [ToolCommand::SearchFiles { spec, request }]
            if *request == first && spec.pattern == "de ??" && spec.root == "/x/big"
                && spec.limits.max_matches == aemu_core::MAX_HEX_HITS),
        "{cmds:?}"
    );
    src.cancel_search(&file);
    assert!(src.search_request().is_none());
    assert!(matches!(
        &src.take_commands()[..],
        [ToolCommand::CancelAction(k)] if *k == aemu_core::keys::search_files_for(first)
    ));
    assert!(src.search_answer(first, &[], None).is_none(), "cancelled");
    src.search(&file, &needle, 0);
    let second = src.search_request().expect("asked");
    assert_ne!(first, second);
    let stats = SearchStats {
        stopped: Some("The device stopped the search"),
        ..SearchStats::default()
    };
    assert!(matches!(
        src.search_answer(second, &[], Some(&stats)),
        Some(SearchAnswer::Failed {
            reason: "The device stopped the search",
            ..
        })
    ));
    assert!(src.search_request().is_none());
}

/// A viewer hex search and a Search in files search, both running: their
/// request numbers and stop keys.
fn both_searching() -> (
    DeviceHexSource,
    crate::panels::files::search::SearchView,
    u64,
    u64,
) {
    let mut src = DeviceHexSource::new("/x/big".into());
    let file = src.file();
    src.search(&file, &aemu_core::HexNeedle::Bytes(vec![Some(0xde)]), 0);
    let viewer = src.search_request().expect("asked");
    src.take_commands();
    let mut panel = crate::panels::files::search::SearchView::default();
    panel.open("/sdcard".into(), false);
    panel.form.pattern = "needle".into();
    assert!(panel.start("d", &mut vec![]));
    let own = panel.results.as_ref().map(|r| r.request).expect("running");
    (src, panel, viewer, own)
}

fn a_hit() -> aemu_core::FileMatch {
    aemu_core::FileMatch {
        path: "/sdcard/a".into(),
        openable: true,
        offset: 0,
        line: Some(1),
        encoding: aemu_core::SearchEncoding::Utf8,
        excerpt: "needle".into(),
        hit: 0..6,
        secret: false,
    }
}

#[test]
fn panel_stop_leaves_viewer_search_running() {
    let (mut src, mut panel, viewer, own) = both_searching();
    let mut out = vec![];
    panel.stop("d", &crate::panels::Busy::default(), &mut out);
    let keys: Vec<&String> = out
        .iter()
        .filter_map(|c| match c {
            aemu_core::Command::Tool {
                cmd: ToolCommand::CancelAction(k),
                ..
            } => Some(k),
            _ => None,
        })
        .collect();
    assert_eq!(keys, [&aemu_core::keys::search_files_for(own)]);
    assert_ne!(keys[0], &aemu_core::keys::search_files_for(viewer));
    // The viewer's search still runs and takes its answers.
    assert_eq!(src.search_request(), Some(viewer));
    let stats = SearchStats::default();
    assert!(src.search_answer(viewer, &[], Some(&stats)).is_some());
}

#[test]
fn viewer_stop_leaves_panel_search_running() {
    let (mut src, mut panel, viewer, own) = both_searching();
    let file = src.file();
    src.cancel_search(&file);
    assert!(matches!(
        &src.take_commands()[..],
        [ToolCommand::CancelAction(k)]
            if *k == aemu_core::keys::search_files_for(viewer)
                && *k != aemu_core::keys::search_files_for(own)
    ));
    // The core answers the stopped one with its end: the panel ignores it.
    let stopped = SearchStats {
        stopped: Some(aemu_core::SEARCH_STOPPED),
        ..SearchStats::default()
    };
    panel.update(viewer, &[], Some(&stopped));
    assert!(panel.results.as_ref().is_some_and(|r| r.running));
    panel.update(own, &[a_hit()], None);
    assert_eq!(panel.results.as_ref().map(|r| r.matches.len()), Some(1));
}

// ---- Moved from the viewer of before ----

#[test]
fn opening_five_files_quickly_runs_one_build_at_a_time() {
    let slot = BuildSlot::default();
    // Big enough that a build takes a while: a 4 MiB JSON file.
    let json = format!("[{}0]", "1,".repeat(2 * 1024 * 1024 - 2)).into_bytes();
    let mut viewer = None;
    for n in 0..5 {
        let path = format!("/x/{n}.json");
        let mut v = Viewer::open(ID, path.clone(), OpenAs::Auto, None, &slot, &mut Vec::new());
        v.content(parts(&path, &json, false));
        // The one before is replaced: its build is told to stop.
        viewer = Some(v);
        assert!(slot.running() <= 1, "{} builds run", slot.running());
    }
    let mut v = viewer.expect("opened");
    let start = std::time::Instant::now();
    while v.poll() {
        assert!(slot.running() <= 1);
        assert!(start.elapsed().as_secs() < 30, "the last file never came");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(v.kind(), Some(ViewKind::Json), "the last file opens");
    drop(v);
    let start = std::time::Instant::now();
    while slot.running() > 0 {
        assert!(start.elapsed().as_secs() < 10, "the slot stays taken");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(slot.peak(), 1, "never two builds at once");
}

#[test]
fn a_cancelled_build_makes_nothing() {
    let stop = AtomicBool::new(true);
    assert!(Built::build("/x/a.txt", b"hi".to_vec(), &stop).is_none());
    let go = AtomicBool::new(false);
    assert!(Built::build("/x/a.txt", b"hi".to_vec(), &go).is_some());
}

#[test]
fn opening_asks_the_device_for_the_file() {
    let (v, out) = opened("/sdcard/a.txt");
    assert_eq!(v.path(), "/sdcard/a.txt");
    assert!(matches!(
        out.as_slice(),
        [Command::Tool { id, cmd: ToolCommand::ReadFile { path } }]
            if id == "d" && path == "/sdcard/a.txt"
    ));
    assert!(v.kind().is_none());
}

#[test]
fn text_is_shown_as_text_and_can_switch_to_hex() {
    let ctx = Context::default();
    let mut v = loaded("/sdcard/a.txt", b"one\ntwo\x1b[0m\n");
    assert_eq!(v.kind(), Some(ViewKind::Text));
    assert_eq!(v.mode(), Some(Mode::Text));
    assert_eq!(v.modes(), [Mode::Text, Mode::Hex]);
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains("two\u{241b}[0m"), "{text}");
    v.set_mode(Mode::Hex);
    assert_eq!(v.mode(), Some(Mode::Hex));
    v.set_mode(Mode::Table);
    assert_eq!(v.mode(), Some(Mode::Hex), "a mode the file has none of");
}

#[test]
fn json_opens_as_text_and_format_needs_well_formed_json() {
    let v = loaded("/x/a.json", br#"{"a":[1,2]}"#);
    assert_eq!(v.modes(), [Mode::Text, Mode::Hex]);
    assert_eq!(v.mode(), Some(Mode::Text));
    assert!(v.can_format());
    // Cut in the middle: Format can't indent it.
    let v = loaded("/x/b.json", br#"{"a":[1,"#);
    assert_eq!(v.mode(), Some(Mode::Text));
    assert!(!v.can_format());
}

#[test]
fn shared_prefs_open_as_a_table() {
    let src = br#"<?xml version='1.0'?><map><int name="a" value="1"/></map>"#;
    let v = loaded("/data/data/p/shared_prefs/p.xml", src);
    assert_eq!(v.kind(), Some(ViewKind::Prefs));
    assert_eq!(v.mode(), Some(Mode::Table));
    assert_eq!(v.copy_text().as_deref(), Some("a\tint\t1"));
}

#[test]
fn binary_files_open_as_hex_and_a_database_can_open_as_hex() {
    let mut v = loaded("/x/a.db", b"SQLite format 3\0abc");
    assert_eq!(v.kind(), None, "a database view first");
    v.open_as_hex();
    v.settle();
    assert_eq!(v.kind(), Some(ViewKind::Sqlite));
    assert_eq!(v.modes(), [Mode::Hex, Mode::Text]);
    assert_eq!(v.mode(), Some(Mode::Hex));
}

#[test]
fn hex_copy_is_a_dump_of_the_first_bytes() {
    let mut v = loaded("/x/a.bin", &vec![0u8; COPY_HEX_BYTES * 2]);
    assert_eq!(v.mode(), Some(Mode::Hex));
    let copied = v.copy_text().expect("copy");
    assert_eq!(copied.lines().count(), COPY_HEX_BYTES / HEX_WIDTH);
    v.set_mode(Mode::Text);
    assert!(v.copy_text().is_some());
}

#[test]
fn long_text_is_kept_whole_in_the_editor() {
    let text = "a\n".repeat(150_000);
    let v = loaded("/x/a.txt", text.as_bytes());
    assert_eq!(v.editor().expect("editor").text(), text);
}

#[test]
fn answers_for_another_file_or_after_a_failure_change_nothing() {
    let (mut v, _) = opened("/x/a.txt");
    v.content(parts("/x/other.txt", b"no", false));
    v.settle();
    assert!(v.kind().is_none());
    v.failed("/x/a.txt");
    assert!(v.has_failed());
    v.content(parts("/x/a.txt", b"late", false));
    v.settle();
    assert!(v.kind().is_none());
}

/// The table's rows are drawn as far apart as `show_rows` counts them (its
/// row height plus the spacing), so a list scrolled to the end ends at the
/// bottom of the view.
#[test]
fn rows_are_drawn_as_tall_as_the_list_counts_them() {
    let prefs: String = (0..100)
        .map(|i| format!("<string name=\"k{i}\">v</string>"))
        .collect();
    let built = Built::build(
        "/x/p.xml",
        format!("<map>{prefs}</map>").into_bytes(),
        &AtomicBool::new(false),
    )
    .expect("built");
    let rows = built.prefs.expect("a table");
    let ctx = Context::default();
    let mut want = 0.0;
    let mut out = ctx.run_ui(testing::input((900.0, 400.0), vec![]), |ui| {
        want = ui.text_style_height(&egui::TextStyle::Monospace) + ui.spacing().item_spacing.y;
        draw_table(ui, &rows);
    });
    out.textures_delta.clear();
    let texts = [
        format!("{:<28} {:<8} {}", "k0", "string", "v"),
        format!("{:<28} {:<8} {}", "k5", "string", "v"),
    ];
    let step = super::super::lines::row_step(&out.shapes, [&texts[0], &texts[1]], [0, 5]);
    assert!(
        (step - want).abs() < 0.5,
        "rows {step} apart, counted {want}"
    );
}

#[test]
fn every_state_draws() {
    let ctx = Context::default();
    let (mut v, _) = opened("/x/a.txt");
    pass(&ctx, &mut v, vec![]);
    v.content(parts("/x/a.txt", b"hello\n", false));
    v.settle();
    for m in [Mode::Text, Mode::Hex] {
        v.set_mode(m);
        pass(&ctx, &mut v, vec![]);
    }
    let mut p = loaded("/x/p.xml", b"<map><int name='a' value='1'/></map>");
    pass(&ctx, &mut p, vec![]);
    let (mut f, _) = opened("/x/f");
    f.failed("/x/f");
    let (_, text, _) = pass(&ctx, &mut f, vec![]);
    assert!(text.contains("couldn't be opened"), "{text}");
    let (mut g, _) = opened("/x/g");
    g.content(parts("/x/g", &[0u8; 8], true));
    pass(&ctx, &mut g, vec![]);
    g.set_mode(Mode::Text);
    pass(&ctx, &mut g, vec![]);
}

#[test]
fn a_failure_of_another_file_or_a_late_one_changes_nothing() {
    let (mut v, _) = opened("/x/a.txt");
    v.failed("/x/earlier.txt");
    assert!(!v.has_failed());
    v.content(parts("/x/a.txt", b"hi", false));
    v.settle();
    v.failed("/x/a.txt");
    assert_eq!(v.kind(), Some(ViewKind::Text));
    let (mut w, _) = opened("/x/a.txt");
    w.failed("/x/a.txt");
    assert!(w.has_failed());
}

#[test]
fn the_views_are_built_off_the_calling_thread() {
    let (mut v, _) = opened("/x/a.txt");
    v.content(parts("/x/a.txt", b"hi", false));
    assert!(v.is_building(), "not built inline");
    v.settle();
    assert!(!v.is_building());
    assert!(v.editor().is_some());
}

#[test]
fn the_label_is_plain() {
    // Controls in the path never reach the label.
    let label = sanitize_line(&truncate("/x/a\u{202e}\u{1b}b", 80), false);
    assert_eq!(label, "/x/a\u{241b}b");
}

#[test]
fn a_cut_prefs_file_shows_a_partial_table() {
    let src = b"<map><int name=\"a\" value=\"1\"/><string name=\"b\">tw";
    let v = loaded("/x/p.xml", src);
    assert_eq!(v.mode(), Some(Mode::Table));
    assert!(v.prefs_cut());
    assert_eq!(v.copy_text().as_deref(), Some("a\tint\t1"));
}

/// A paged viewer of a 64-page file, routed through the Files tab, its
/// first 16 pages read, showing the text of page 40.
fn paged_text_on_page_40(ctx: &Context) -> crate::panels::Tools {
    let mut t = crate::panels::Tools::default();
    t.files.open_found("d", "/x/big", &mut Vec::new());
    t.apply(ToolUpdate::FileContent {
        path: "/x/big".into(),
        facts: FileFacts::default(),
        bytes: vec![b'a'; 16].into(),
        truncated: true,
        sha256: None,
    });
    t.apply(ToolUpdate::FilePages {
        path: "/x/big".into(),
        first: 0,
        bytes: vec![b'a'; 16 * HEX_PAGE as usize].into(),
        total: 64 * HEX_PAGE,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    v.set_mode(Mode::Text);
    v.set_text_page(40);
    let (_, _, out) = pass(ctx, v, vec![]);
    let asks = tools(&out)
        .into_iter()
        .filter(|c| matches!(c, ToolCommand::ReadPages { first: 32, .. }))
        .count();
    assert_eq!(asks, 1, "{out:?}");
    t
}

fn read_failed(t: &mut crate::panels::Tools, path: &str) {
    t.apply(ToolUpdate::FileReadFailed {
        path: path.into(),
        error: aemu_core::UserError {
            title: "Permission denied".into(),
            next_step: String::new(),
            details: String::new(),
        },
    });
}

fn read_pages(out: &[Command]) -> usize {
    tools(out)
        .iter()
        .filter(|c| matches!(c, ToolCommand::ReadPages { .. }))
        .count()
}

#[test]
fn paged_text_failed_page_stops_and_shows_reason() {
    let ctx = Context::default();
    let mut t = paged_text_on_page_40(&ctx);
    // A failure for another file changes nothing: still waiting.
    read_failed(&mut t, "/x/other");
    t.notice = None;
    let v = t.files.viewer.as_mut().expect("viewer");
    let (_, text, out) = pass(&ctx, v, vec![]);
    assert!(text.contains("Reading the page"), "{text}");
    assert_eq!(read_pages(&out), 0, "{out:?}");
    // Pages of another group (a stale answer) change nothing either.
    t.apply(ToolUpdate::FilePages {
        path: "/x/big".into(),
        first: 16,
        bytes: vec![b'a'; 16 * HEX_PAGE as usize].into(),
        total: 64 * HEX_PAGE,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    let (_, text, out) = pass(&ctx, v, vec![]);
    assert!(text.contains("Reading the page"), "{text}");
    assert_eq!(read_pages(&out), 0, "{out:?}");
    // The read fails: the reason shows, with Retry, and nothing is asked
    // again on its own, frame after frame.
    read_failed(&mut t, "/x/big");
    assert!(t.notice.is_some(), "one notice for the failure");
    t.notice = None;
    for _ in 0..5 {
        let v = t.files.viewer.as_mut().expect("viewer");
        let (_, text, out) = pass(&ctx, v, vec![]);
        assert!(
            text.contains("Couldn't read bytes at 0x00280000: Permission denied"),
            "{text}"
        );
        assert!(text.contains("Retry"), "{text}");
        assert!(!text.contains("Reading the page"), "{text}");
        assert_eq!(read_pages(&out), 0, "{out:?}");
    }
    assert!(t.notice.is_none(), "no notice per frame");
}

#[test]
fn paged_text_retry_requests_once() {
    let ctx = Context::default();
    let mut t = paged_text_on_page_40(&ctx);
    read_failed(&mut t, "/x/big");
    let v = t.files.viewer.as_mut().expect("viewer");
    pass(&ctx, v, vec![]);
    v.retry_text();
    let (_, text, out) = pass(&ctx, v, vec![]);
    assert_eq!(read_pages(&out), 1, "{out:?}");
    assert!(text.contains("Reading the page"), "{text}");
    let (_, _, out) = pass(&ctx, v, vec![]);
    assert_eq!(read_pages(&out), 0, "asked once: {out:?}");
    // It comes this time: the text shows.
    t.apply(ToolUpdate::FilePages {
        path: "/x/big".into(),
        first: 32,
        bytes: vec![b'z'; 16 * HEX_PAGE as usize].into(),
        total: 64 * HEX_PAGE,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("zzzz"), "{text}");
    assert!(!text.contains("Couldn't read bytes"), "{text}");
}

#[test]
fn format_over_cap_refused_text_unchanged() {
    let ctx = Context::default();
    // Minified JSON under the cap whose indented form is far over it.
    let mut src = String::from("[1");
    while src.len() < 3 * 1024 * 1024 {
        src.push_str(",1");
    }
    src.push(']');
    let mut v = loaded("/x/a.json", src.as_bytes());
    v.format();
    assert_eq!(v.editor().expect("editor").text(), src, "unchanged");
    assert!(!v.is_dirty(), "no undo step, nothing changed");
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(
        text.contains("Formatted text would be over 4 MiB"),
        "{text}"
    );
    focus_editor(&ctx, &mut v);
    pass(&ctx, &mut v, vec![key(Key::Z, Modifiers::COMMAND)]);
    assert_eq!(v.editor().expect("editor").text(), src, "nothing to undo");
}

#[test]
fn late_pages_for_another_file_ignored() {
    let ctx = Context::default();
    let mut t = paged_text_on_page_40(&ctx);
    t.apply(ToolUpdate::FilePages {
        path: "/x/other".into(),
        first: 32,
        bytes: vec![b'q'; 16 * HEX_PAGE as usize].into(),
        total: 64 * HEX_PAGE,
    });
    let v = t.files.viewer.as_mut().expect("viewer");
    let (_, text, out) = pass(&ctx, v, vec![]);
    assert!(text.contains("Reading the page"), "{text}");
    assert!(!text.contains("qqqq"), "{text}");
    assert_eq!(read_pages(&out), 0, "{out:?}");
}

#[test]
fn hex_search_in_large_file_uses_search_files_with_10000_cap() {
    let mut src = DeviceHexSource::new("/x/big".into());
    let file = src.file();
    src.search(&file, &aemu_core::HexNeedle::Utf8("Ab".into()), 0);
    let request = src.search_request().expect("asked");
    let cmds = src.take_commands();
    let [ToolCommand::SearchFiles { spec, request: r }] = &cmds[..] else {
        panic!("{cmds:?}");
    };
    assert_eq!(*r, request);
    assert_eq!(spec.root, "/x/big");
    assert_eq!(spec.pattern, "41 62");
    assert_eq!(spec.kind, aemu_core::SearchKind::Hex);
    assert_eq!(spec.limits.max_matches, 10_000);
    assert_eq!(spec.limits.max_per_file, 10_000);
    src.cancel_search(&file);
    assert!(matches!(
        &src.take_commands()[..],
        [ToolCommand::CancelAction(k)] if *k == aemu_core::keys::search_files_for(request)
    ));
}

#[test]
fn strings_of_large_file_use_file_strings() {
    let mut src = DeviceHexSource::new("/x/big".into());
    let file = src.file();
    assert!(src.supports_strings());
    src.strings(&file, 6);
    assert!(matches!(
        &src.take_commands()[..],
        [ToolCommand::FileStrings { path, min_len: 6, .. }] if path == "/x/big"
    ));
    src.cancel_strings(&file);
    assert!(matches!(
        &src.take_commands()[..],
        [ToolCommand::CancelAction(k)] if *k == aemu_core::keys::file_strings()
    ));
}

#[test]
fn pages_asked_in_groups_once() {
    let mut s = DeviceHexSource::new("/x/big".into());
    let f = s.file();
    s.start();
    for p in [3, 4, 15] {
        s.request_page(&f, p);
    }
    let cmds = s.take_commands();
    assert!(
        matches!(
            &cmds[..],
            [ToolCommand::ReadPages {
                first: 0,
                count: 16,
                ..
            }]
        ),
        "{cmds:?}"
    );
    s.request_page(&f, 20);
    s.request_page(&f, 21);
    assert_eq!(s.take_commands().len(), 1, "one read for the second group");
}

#[test]
fn paged_text_moves_by_page() {
    let ctx = Context::default();
    let mut t = paged_text_on_page_40(&ctx);
    let v = t.files.viewer.as_mut().expect("viewer");
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 41 of 64"), "{text}");
    assert!(text.contains("Previous") && text.contains("Next"), "{text}");
    v.step_text_page(1);
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 42 of 64"), "{text}");
    v.step_text_page(-2);
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 40 of 64"), "{text}");
    v.step_text_page(-100);
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 1 of 64"), "{text}");
    v.step_text_page(1000);
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 64 of 64"), "{text}");
}

/// Clicks the drawn button `text` of `v`.
fn click_button(ctx: &Context, v: &mut Viewer, text: &str) {
    let hl = Highlighter::empty();
    crate::workspaces::testing::click(ctx, text, |ui| {
        v.ui(ui, ID, DeviceKind::Research, &hl, &mut Vec::new());
    });
}

#[test]
fn paged_text_previous_and_next_buttons_step_inside_the_file() {
    let ctx = Context::default();
    let mut t = paged_text_on_page_40(&ctx);
    let v = t.files.viewer.as_mut().expect("viewer");
    click_button(&ctx, v, "Next");
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 42 of 64"), "{text}");
    click_button(&ctx, v, "Previous");
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 41 of 64"), "{text}");
    // A page past a shrunk file's end: Previous lands on the last page.
    v.set_text_page(99);
    click_button(&ctx, v, "Previous");
    let (_, text, _) = pass(&ctx, v, vec![]);
    assert!(text.contains("Page 64 of 64"), "{text}");
}

#[test]
fn hex_of_a_database_is_read_only_with_the_reason() {
    let ctx = Context::default();
    let (mut v, _) = opened_at("/x/a.db", OpenAs::Hex, None);
    v.content(parts("/x/a.db", b"SQLite format 3\0abc", false));
    v.settle();
    assert_eq!(v.mode(), Some(Mode::Hex));
    assert!(!v.hex().expect("hex").is_editable());
    assert_eq!(v.note(), Some(DB_EDIT_ELSEWHERE));
    let (_, text, _) = pass(&ctx, &mut v, vec![]);
    assert!(text.contains(DB_EDIT_ELSEWHERE), "small text: {text}");
    // The text view of it can't be edited either.
    v.set_mode(Mode::Text);
    assert!(v.editor().expect("editor").is_read_only());
}

#[test]
fn hex_of_a_wal_is_read_only() {
    for name in ["a.db-wal", "a.db-shm", "a.db-journal"] {
        let path = format!("/x/{name}");
        let (mut v, _) = opened_at(&path, OpenAs::Hex, None);
        v.content(parts(&path, &[0x37, 0x7f, 0x06, 0x82, 0, 0, 0, 1], false));
        v.settle();
        assert!(!v.hex().expect("hex").is_editable(), "{name}");
        assert_eq!(v.note(), Some(DB_EDIT_ELSEWHERE), "{name}");
        assert!(v.editor().is_none_or(|e| e.is_read_only()), "{name}");
    }
    // An empty journal decodes as text but still isn't edited as text.
    let v = loaded("/x/a.db-journal", b"");
    assert_eq!(v.note(), Some(DB_EDIT_ELSEWHERE));
    assert!(v.editor().is_none_or(|e| e.is_read_only()));
}
