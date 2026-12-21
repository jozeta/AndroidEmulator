//! The Database view: the pane on its own (a real worker on a fixture
//! copy) and inside the viewer and the Files tab. The fixture `sample.db`
//! has the tables `notes` (250 rows) and `tags` (3), the view `recent`, the
//! index `tags_by_note` and the trigger `notes_touch`; `hostile.db` has one
//! table named `a`, U+202E, `b`.

use super::rows::{FORMULA_NOTE, NO_RESULT, cell_text, csv_save_command, op_label};
use super::*;
use crate::panels::table::testing::{click_at, input};
use crate::panels::viewer::{BuildSlot, FileContentParts, OpenAs, Viewer, ViewerOut};
use aemu_core::sqlite::{
    Cell, ColumnFilter, DbReply, DbRequest, DbResponse, FilterOp, ObjectKind, QueryResult,
    READ_ONLY_VIEW, RowsPage, SqlError, to_csv,
};
use aemu_core::{
    Command, DeviceKind, FileFacts, Highlighter, MAX_SAVED_TEXT_BYTES, ToolCommand, ToolUpdate,
};
use egui::{Context, Event, Shape};
use std::path::PathBuf;

const SAMPLE: &[u8] = include_bytes!("../../testdata/sample.db");
const HOSTILE: &[u8] = include_bytes!("../../testdata/hostile.db");

/// `bytes` as `name` in a folder of its own (the copy folder).
fn copy_of(bytes: &[u8], name: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    (dir, path)
}

fn sample() -> (tempfile::TempDir, PathBuf) {
    copy_of(SAMPLE, "sample.db")
}

/// The sample opened as a small file (every table counted), settled.
fn opened() -> (tempfile::TempDir, DbPane) {
    let (dir, path) = sample();
    let mut db = DbPane::open(
        "/data/data/com.x/databases/sample.db".into(),
        path,
        SAMPLE.len() as u64,
        true,
    );
    db.settle();
    (dir, db)
}

fn index_of(db: &DbPane, name: &str) -> usize {
    db.schema()
        .iter()
        .position(|o| o.name == name)
        .unwrap_or_else(|| panic!("{name} listed"))
}

fn column(db: &DbPane, name: &str) -> Vec<String> {
    let r = db.shown().expect("a result");
    let i = r.columns.iter().position(|c| c == name).expect("column");
    r.rows.iter().map(|row| cell_text(&row[i])).collect()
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

/// One pass of the pane in a 900×600 window: every text drawn, and the
/// commands sent.
fn pass(ctx: &Context, db: &mut DbPane, events: Vec<Event>) -> (String, Vec<Command>) {
    let mut out = vec![];
    let mut output = ctx.run_ui(input((900.0, 600.0), events), |ui| {
        db.ui(ui, "d", &mut out);
    });
    output.textures_delta.clear();
    let mut text = String::new();
    for s in &output.shapes {
        collect_text(&s.shape, &mut text);
    }
    (text, out)
}

/// A few passes, so the layout settles; the last one's text.
fn drawn(db: &mut DbPane) -> String {
    let ctx = Context::default();
    let mut text = String::new();
    for _ in 0..3 {
        text = pass(&ctx, db, vec![]).0;
    }
    text
}

/// The last request of the kind `pick` takes that the pane sent.
fn last_sent<T>(db: &DbPane, pick: impl Fn(&DbRequest) -> Option<T>) -> Option<T> {
    db.sent.iter().rev().find_map(pick)
}

fn last_rows(db: &DbPane) -> Option<aemu_core::sqlite::RowsQuery> {
    last_sent(db, |r| match r {
        DbRequest::Rows { query, .. } => Some(query.clone()),
        _ => None,
    })
}

// ---- The viewer and the Files tab ----

fn parts(path: &str, bytes: &[u8], truncated: bool, size: u64) -> FileContentParts {
    FileContentParts {
        path: path.into(),
        facts: FileFacts {
            size,
            ..FileFacts::default()
        },
        bytes: bytes.to_vec(),
        truncated,
        sha256: None,
    }
}

fn tools(out: &[Command]) -> Vec<&ToolCommand> {
    out.iter()
        .filter_map(|c| match c {
            Command::Tool { cmd, .. } => Some(cmd),
            _ => None,
        })
        .collect()
}

fn viewer_pass(
    ctx: &Context,
    v: &mut Viewer,
    events: Vec<Event>,
) -> (ViewerOut, String, Vec<Command>) {
    let hl = Highlighter::empty();
    let mut vo = ViewerOut::default();
    let mut out = vec![];
    let mut output = ctx.run_ui(input((900.0, 600.0), events), |ui| {
        vo = v.ui(ui, "d", DeviceKind::Research, &hl, &mut out);
    });
    output.textures_delta.clear();
    let mut text = String::new();
    for s in &output.shapes {
        collect_text(&s.shape, &mut text);
    }
    (vo, text, out)
}

/// Where the viewer draws `text` (panics when it doesn't).
fn viewer_place(ctx: &Context, v: &mut Viewer, text: &str) -> egui::Rect {
    let hl = Highlighter::empty();
    let mut output = ctx.run_ui(input((900.0, 600.0), vec![]), |ui| {
        v.ui(ui, "d", DeviceKind::Research, &hl, &mut vec![]);
    });
    output.textures_delta.clear();
    fn walk(shape: &Shape, texts: &mut Vec<(String, egui::Rect)>) {
        match shape {
            Shape::Text(t) => texts.push((
                t.galley.text().to_owned(),
                egui::Rect::from_min_size(t.pos, t.galley.size()),
            )),
            Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
            _ => {}
        }
    }
    let mut texts = vec![];
    for s in &output.shapes {
        walk(&s.shape, &mut texts);
    }
    texts
        .iter()
        .find(|(t, _)| t == text)
        .map(|(_, r)| *r)
        .unwrap_or_else(|| panic!("{text:?} is drawn: {texts:?}"))
}

fn viewer_of(path: &str, content: FileContentParts) -> Viewer {
    let mut out = vec![];
    let mut v = Viewer::open(
        "d",
        path.into(),
        OpenAs::Auto,
        None,
        &BuildSlot::default(),
        &mut out,
    );
    v.content(content);
    v.settle();
    v
}

#[test]
fn a_sqlite_file_opens_as_a_database_not_hex() {
    let ctx = Context::default();
    let mut v = viewer_of(
        "/x/a.db",
        parts("/x/a.db", SAMPLE, false, SAMPLE.len() as u64),
    );
    let (_, text, out) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::PullDatabase(p) if p == "/x/a.db")),
        "{out:?}"
    );
    assert!(text.contains("Copying the database"), "{text}");
    assert!(v.hex().is_none(), "not hex");
    let (_dir, local) = sample();
    assert!(v.database_copied("/x/a.db", local.clone()));
    // Another file's copy isn't taken.
    assert!(!v.database_copied("/x/other.db", local.clone()));
    let db = v.database_mut().expect("the Database view");
    db.settle();
    assert_eq!(db.local(), local.as_path());
    let kinds = |k: &[ObjectKind]| db.schema().iter().filter(|o| k.contains(&o.kind)).count();
    assert_eq!(kinds(&[ObjectKind::Table, ObjectKind::WithoutRowid]), 2);
    assert_eq!(kinds(&[ObjectKind::View]), 1);
    assert_eq!(kinds(&[ObjectKind::Index]), 1);
    assert_eq!(kinds(&[ObjectKind::Trigger]), 1);
    let mut text = String::new();
    for _ in 0..3 {
        text = viewer_pass(&ctx, &mut v, vec![]).1;
    }
    for group in ["Tables", "Views", "Indexes", "Triggers"] {
        assert!(text.contains(group), "{group}: {text}");
    }
    for name in ["notes", "tags", "recent", "tags_by_note", "notes_touch"] {
        assert!(text.contains(name), "{name}: {text}");
    }
}

#[test]
fn a_database_over_256_mib_opens_as_hex_with_the_reason() {
    let ctx = Context::default();
    let mut head = SAMPLE.to_vec();
    head.resize(aemu_core::EDIT_CAP, 0);
    let size = aemu_core::DB_COPY_CAP + 1;
    let mut v = viewer_of("/x/big.db", parts("/x/big.db", &head, true, size));
    let (_, text, out) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(
        !tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::PullDatabase(_))),
        "{out:?}"
    );
    assert!(text.contains(OVER_CAP_NOTE), "{text}");
    assert_eq!(OVER_CAP_NOTE, "Databases over 256 MiB open as hex only.");
    assert!(v.database_mut().is_none());
    // Up to the cap (over the 4 MiB read): a database.
    let mut v = viewer_of(
        "/x/mid.db",
        parts("/x/mid.db", &head, true, aemu_core::DB_COPY_CAP),
    );
    let (_, _, out) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::PullDatabase(p) if p == "/x/mid.db"))
    );
}

#[test]
fn an_encrypted_looking_db_is_hex_with_the_note() {
    let ctx = Context::default();
    let noise: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for name in ["/x/a.db", "/x/a.sqlite", "/x/a.SQLITE3"] {
        let mut v = viewer_of(name, parts(name, &noise, false, noise.len() as u64));
        let (_, text, out) = viewer_pass(&ctx, &mut v, vec![]);
        assert!(
            !tools(&out)
                .iter()
                .any(|c| matches!(c, ToolCommand::PullDatabase(_))),
            "{name}"
        );
        assert!(text.contains(NOT_PLAIN_NOTE), "{name}: {text}");
        assert!(v.hex().is_some(), "{name}: hex");
    }
    assert_eq!(
        NOT_PLAIN_NOTE,
        "Not a plain SQLite database (it may be encrypted); shown as hex."
    );
    // Other names keep the usual note.
    let mut v = viewer_of("/x/a.bin", parts("/x/a.bin", &noise, false, 4096));
    let (_, text, _) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(!text.contains(NOT_PLAIN_NOTE), "{text}");
}

#[test]
fn the_menu_has_open_as_hex_and_no_database_browser() {
    let ctx = Context::default();
    let mut v = viewer_of(
        "/x/a.db",
        parts("/x/a.db", SAMPLE, false, SAMPLE.len() as u64),
    );
    let (_dir, local) = sample();
    assert!(v.database_copied("/x/a.db", local));
    v.database_mut().unwrap().settle();
    let (_, text, _) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(!text.contains("Open in Database browser"), "{text}");
    let menu = viewer_place(&ctx, &mut v, "⋯");
    let [press, release] = click_at(menu.center());
    viewer_pass(&ctx, &mut v, press);
    viewer_pass(&ctx, &mut v, release);
    let (_, text, _) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(text.contains("Open as hex"), "{text}");
    assert!(!text.contains("Open in Database browser"), "{text}");
    // Open as hex closes the copy and shows the bytes.
    v.open_as_hex();
    let (_, _, out) = viewer_pass(&ctx, &mut v, vec![]);
    v.settle();
    assert!(v.database_mut().is_none());
    assert!(v.hex().is_some());
    let _ = out;
}

#[test]
fn a_copy_that_fails_to_open_shows_the_error_and_open_as_hex() {
    let ctx = Context::default();
    let mut v = viewer_of(
        "/x/a.db",
        parts("/x/a.db", SAMPLE, false, SAMPLE.len() as u64),
    );
    // A "copy" that isn't a database.
    let (_dir, local) = copy_of(b"SQLite format 3\0 but broken after the header", "a.db");
    assert!(v.database_copied("/x/a.db", local));
    v.database_mut().unwrap().settle();
    let mut text = String::new();
    for _ in 0..3 {
        text = viewer_pass(&ctx, &mut v, vec![]).1;
    }
    assert!(v.database_mut().unwrap().open_error().is_some(), "{text}");
    assert!(text.contains("Open as hex"), "{text}");
}

#[test]
fn a_copy_that_ends_without_arriving_offers_hex() {
    let ctx = Context::default();
    let mut v = viewer_of(
        "/x/a.db",
        parts("/x/a.db", SAMPLE, false, SAMPLE.len() as u64),
    );
    // The pass that sends PullDatabase; the copy's action then runs.
    viewer_pass(&ctx, &mut v, vec![]);
    v.set_db_copying(true);
    let (_, text, _) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(text.contains("Copying the database"), "{text}");
    // The copy failed or was cancelled: its action ended.
    v.set_db_copying(false);
    let (_, text, _) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(text.contains(COPY_FAILED), "{text}");
    assert!(text.contains("Open as hex"), "{text}");
    // A copy that comes after that isn't taken.
    let (_dir, local) = sample();
    assert!(!v.database_copied("/x/a.db", local));
}

#[test]
fn closing_the_viewer_drops_the_worker_and_closes_the_copy() {
    let (_dir, local) = sample();
    let mut t = crate::panels::Tools::default();
    let mut out = vec![];
    t.files.open_found("d", "/sdcard/sample.db", &mut out);
    t.files.viewer_content(parts(
        "/sdcard/sample.db",
        SAMPLE,
        false,
        SAMPLE.len() as u64,
    ));
    t.files.viewer.as_mut().unwrap().settle();
    let ctx = Context::default();
    let mut pick = None;
    let mut draw = |t: &mut crate::panels::Tools| {
        let mut out = vec![];
        let busy = t.busy.clone();
        let mut output = ctx.run_ui(input((900.0, 600.0), vec![]), |ui| {
            t.files
                .ui(ui, "d", DeviceKind::Research, &busy, &mut pick, &mut out);
        });
        output.textures_delta.clear();
        out
    };
    let out = draw(&mut t);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::PullDatabase(p) if p == "/sdcard/sample.db"))
    );
    let key = ToolCommand::PullDatabase("/sdcard/sample.db".into())
        .action_key()
        .unwrap();
    t.busy.start(key.clone());
    draw(&mut t);
    t.apply(ToolUpdate::DatabaseCopy {
        remote: "/sdcard/sample.db".into(),
        local: local.clone(),
    });
    t.apply(ToolUpdate::ActionEnded(key));
    let viewer = t.files.viewer.as_mut().unwrap();
    viewer.database_mut().expect("the Database view").settle();
    draw(&mut t);
    // Back: the viewer goes, and with it the worker and the copy.
    t.files.close_viewer();
    assert!(t.files.viewer.is_none());
    let out = draw(&mut t);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::CloseDatabase(p) if *p == local)),
        "{out:?}"
    );
    // A copy nobody waits for is closed again.
    t.apply(ToolUpdate::DatabaseCopy {
        remote: "/sdcard/other.db".into(),
        local: PathBuf::from("/tmp/x/other.db"),
    });
    let out = draw(&mut t);
    assert!(tools(&out).iter().any(
        |c| matches!(c, ToolCommand::CloseDatabase(p) if p.as_path() == std::path::Path::new("/tmp/x/other.db"))
    ));
}

// ---- The pane ----

#[test]
fn small_files_count_every_table_and_large_ones_offer_count() {
    let (_dir, db) = opened();
    assert!(db.sent.iter().any(|r| matches!(
        r,
        DbRequest::Schema {
            count_rows: true,
            ..
        }
    )));
    let notes = &db.schema()[index_of(&db, "notes")];
    assert_eq!(notes.count, Some(250));
    assert_eq!(db.count_text(index_of(&db, "tags")).0, "3");
    // Large: no count at open; each table has a Count button, and the
    // selected table is counted when it opens.
    let (_dir2, path) = sample();
    let mut big = DbPane::open("/x/big.db".into(), path, AUTO_COUNT_MAX + 1, true);
    big.settle();
    assert!(big.sent.iter().any(|r| matches!(
        r,
        DbRequest::Schema {
            count_rows: false,
            ..
        }
    )));
    let text = drawn(&mut big);
    assert!(text.contains("Count"), "{text}");
    let first = big.selected().expect("the first table is selected");
    let raw = big.schema()[first].raw.clone();
    assert!(
        big.sent
            .iter()
            .any(|r| matches!(r, DbRequest::Count { table, .. } if *table == raw))
    );
    big.settle();
    assert!(!big.count_text(first).0.is_empty(), "counted");
    let tags = index_of(&big, "tags");
    if big.count_text(tags).0.is_empty() {
        big.count(tags);
        big.settle();
        assert_eq!(big.count_text(tags).0, "3");
    }
}

#[test]
fn the_first_table_opens_with_its_rows() {
    let (_dir, db) = opened();
    let first = db.selected().expect("a table is selected");
    assert_eq!(db.schema()[first].name, "notes");
    assert_eq!(db.tab(), DbTab::Rows);
    let r = db.shown().expect("its first page");
    assert_eq!(r.rows.len(), 100);
    assert_eq!(db.rows_text().as_deref(), Some("Rows 1–100 of 250"));
    // Rows name the table by its exact name.
    assert_eq!(last_rows(&db).unwrap().table, db.schema()[first].raw);
}

#[test]
fn pages_move_through_the_table() {
    let (_dir, mut db) = opened();
    assert_eq!(column(&db, "id").first().map(String::as_str), Some("1"));
    db.next_page();
    db.settle();
    assert_eq!(db.page(), 1);
    assert_eq!(column(&db, "id").first().map(String::as_str), Some("101"));
    assert_eq!(db.rows_text().as_deref(), Some("Rows 101–200 of 250"));
    db.next_page();
    db.settle();
    assert_eq!(db.shown().unwrap().rows.len(), 50);
    db.next_page();
    assert_eq!(db.page(), 2, "no page after the last");
    db.prev_page();
    db.settle();
    assert_eq!(db.page(), 1);
}

#[test]
fn the_page_line_says_plus_when_uncounted() {
    let (_dir, path) = sample();
    let mut big = DbPane::open("/x/big.db".into(), path, AUTO_COUNT_MAX + 1, true);
    big.settle();
    big.forget_counts();
    big.next_page();
    big.settle();
    assert_eq!(big.rows_text().as_deref(), Some("Rows 101–200 of 200+"));
    // Grouped digits once counted.
    assert_eq!(
        page_line(100, 100, Some(1234), true),
        "Rows 101–200 of 1 234"
    );
}

#[test]
fn header_clicks_cycle_sort_asc_desc_off() {
    let (_dir, mut db) = opened();
    let title = db
        .shown()
        .unwrap()
        .columns
        .iter()
        .position(|c| c == "title")
        .unwrap();
    db.next_page();
    db.settle();
    let ctx = Context::default();
    for _ in 0..3 {
        pass(&ctx, &mut db, vec![]);
    }
    // The grid's first column is the row number: the title is one further.
    let header = db.last_table.as_ref().expect("the grid").header[title + 1];
    assert!(header.is_positive(), "the title column is drawn");
    let [press, release] = click_at(header.center());
    pass(&ctx, &mut db, press);
    pass(&ctx, &mut db, release);
    assert_eq!(db.sort(), Some((title, false)));
    assert_eq!(db.page(), 0, "a new sort starts at the first page");
    assert_eq!(last_rows(&db).unwrap().order, Some(("title".into(), false)));
    db.settle();
    assert_eq!(column(&db, "title")[0], "=HYPERLINK(\"x\")");
    db.click_column(title);
    assert_eq!(db.sort(), Some((title, true)));
    assert_eq!(last_rows(&db).unwrap().order, Some(("title".into(), true)));
    db.settle();
    assert_eq!(column(&db, "title")[0], "note 250");
    db.click_column(title);
    assert_eq!(db.sort(), None);
    assert_eq!(last_rows(&db).unwrap().order, None);
}

#[test]
fn row_numbers_follow_the_page() {
    let (_dir, mut db) = opened();
    let id = 0;
    db.click_column(id);
    db.click_column(id);
    db.settle();
    db.next_page();
    db.settle();
    // Sorted by id descending: page 2 starts at id 150, row 101.
    assert_eq!(column(&db, "id")[0], "150");
    assert_eq!(db.row_number(0), 101);
    let text = drawn(&mut db);
    assert!(text.contains("101"), "{text}");
}

#[test]
fn filter_row_sends_parameterised_filters() {
    let (_dir, mut db) = opened();
    let tags = index_of(&db, "tags");
    db.select(tags);
    db.settle();
    // A forged page whose first column's exact name is "a".
    let page = RowsPage {
        result: QueryResult {
            columns: vec!["a".into()],
            rows: vec![vec![Cell::Int(7)]],
            truncated: false,
        },
        raw_columns: vec!["a".into()],
        keys: vec![None],
    };
    db.show_page(page);
    db.next_page_for_test(2);
    db.set_filter(0, FilterOp::Eq, "");
    db.set_filter(0, FilterOp::Eq, "7");
    let q = last_rows(&db).unwrap();
    assert_eq!(
        q.filters,
        [ColumnFilter {
            column: "a".into(),
            op: FilterOp::Eq,
            value: "7".into(),
        }]
    );
    assert_eq!(q.offset, 0);
    // An empty value filters nothing; IS NULL needs none.
    db.set_filter(0, FilterOp::Contains, "");
    assert!(last_rows(&db).unwrap().filters.is_empty());
    db.set_filter(0, FilterOp::IsNull, "");
    assert_eq!(last_rows(&db).unwrap().filters[0].op, FilterOp::IsNull);
    // Every operator is offered by name.
    for op in [
        FilterOp::Contains,
        FilterOp::Eq,
        FilterOp::Lt,
        FilterOp::Gt,
        FilterOp::IsNull,
        FilterOp::NotNull,
    ] {
        assert!(!op_label(op).is_empty());
    }
    assert_eq!(op_label(FilterOp::IsNull), "IS NULL");
    assert_eq!(op_label(FilterOp::NotNull), "IS NOT NULL");
}

#[test]
fn null_and_blob_cells_are_labelled() {
    assert_eq!(cell_text(&Cell::Null), "NULL");
    assert_eq!(
        cell_text(&Cell::Blob {
            len: 1234,
            preview: "616263".into()
        }),
        "BLOB (1 234 bytes)"
    );
    assert_eq!(cell_text(&Cell::Int(-3)), "-3");
    assert_eq!(cell_text(&Cell::Real(1.5)), "1.5");
    let t = cell_text(&Cell::Text("a\nb\u{1b}[31m".into()));
    assert!(!t.chars().any(|c| c.is_control()), "{t:?}");
    let (_dir, mut db) = opened();
    db.show_page(RowsPage {
        result: QueryResult {
            columns: vec!["n".into(), "b".into()],
            rows: vec![vec![
                Cell::Null,
                Cell::Blob {
                    len: 3,
                    preview: "616263".into(),
                },
            ]],
            truncated: false,
        },
        raw_columns: vec!["n".into(), "b".into()],
        keys: vec![None],
    });
    let text = drawn(&mut db);
    assert!(text.contains("NULL"), "{text}");
    assert!(text.contains("BLOB (3 bytes)"), "{text}");
}

#[test]
fn structure_and_info_tabs_show_their_facts() {
    let (_dir, mut db) = opened();
    db.set_tab(DbTab::Structure);
    db.settle();
    let text = drawn(&mut db);
    for want in [
        "Columns",
        "id",
        "INTEGER",
        "title",
        "CREATE TABLE notes",
        "notes_touch",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    db.set_tab(DbTab::Info);
    db.settle();
    let text = drawn(&mut db);
    for want in [
        "Page size",
        "1 024",
        "UTF-8",
        "Run quick check",
        "user_version",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert!(
        text.contains(&format!("{} bytes", group_digits(SAMPLE.len() as u64))),
        "{text}"
    );
    db.quick_check();
    db.settle();
    let text = drawn(&mut db);
    assert!(text.contains("ok"), "{text}");
    // An index shows its table's structure.
    db.select(index_of(&db, "tags_by_note"));
    db.settle();
    assert_eq!(db.tab(), DbTab::Structure);
    let text = drawn(&mut db);
    assert!(text.contains("note_id"), "{text}");
}

#[test]
fn read_only_reason_shows_as_small_text_not_hover() {
    let (_dir, mut db) = opened();
    db.select(index_of(&db, "recent"));
    db.settle();
    let text = drawn(&mut db);
    assert!(text.contains(READ_ONLY_VIEW), "{text}");
    // A browsed table says it is a copy.
    db.select(index_of(&db, "notes"));
    db.settle();
    let text = drawn(&mut db);
    assert!(text.contains(aemu_core::sqlite::BROWSE_ONLY), "{text}");
}

#[test]
fn hostile_names_draw_plain() {
    let (_dir, path) = copy_of(HOSTILE, "hostile.db");
    let mut db = DbPane::open("/x/h.db".into(), path, HOSTILE.len() as u64, true);
    db.settle();
    let obj = &db.schema()[0];
    assert_eq!(obj.raw, "a\u{202e}b");
    // The rows were asked by the exact name, and arrived.
    assert_eq!(last_rows(&db).unwrap().table, "a\u{202e}b");
    assert_eq!(db.shown().unwrap().rows.len(), 1);
    let text = drawn(&mut db);
    assert!(!text.contains('\u{202e}'), "{text:?}");
    // The override is shown, written out, so it can't pass for `ab`.
    let line = text
        .lines()
        .find(|l| *l == "a\\u{202e}b")
        .unwrap_or_else(|| panic!("one escaped line: {text:?}"));
    assert!(!line.chars().any(char::is_control), "{line:?}");
}

#[test]
fn sql_runs_read_only_and_its_result_shows() {
    let (_dir, mut db) = opened();
    db.set_tab(DbTab::Sql);
    db.sql_text = "SELECT tag FROM tags ORDER BY tag".into();
    db.run_sql();
    assert!(db.query_running());
    db.settle();
    assert_eq!(column(&db, "tag"), ["home", "work", "zeta"]);
    let text = drawn(&mut db);
    assert!(text.contains(READ_ONLY_NOTE), "{text}");
    assert_eq!(READ_ONLY_NOTE, "Read-only: runs on a copy.");
    // Writes are refused, and the error is plain.
    db.sql_text = "DELETE FROM notes".into();
    db.run_sql();
    db.settle();
    assert!(db.error.is_some());
    db.sql_text = "SELECT * FROM \"a\u{1b}[31m\nb\"".into();
    db.run_sql();
    db.settle();
    let e = db.error.clone().expect("an error");
    assert!(!e.chars().any(char::is_control), "{e:?}");
    // Queries only: no Execute in browse mode.
    assert!(
        !db.sent
            .iter()
            .any(|r| matches!(r, DbRequest::Execute { .. }))
    );
}

#[test]
fn a_stale_ticket_response_is_ignored() {
    let (_dir, mut db) = opened();
    let before = db.shown().cloned();
    db.apply(DbResponse {
        ticket: 999_999,
        reply: DbReply::RowsPage(Ok(RowsPage {
            result: QueryResult {
                columns: vec!["forged".into()],
                rows: vec![],
                truncated: false,
            },
            raw_columns: vec!["forged".into()],
            keys: vec![],
        })),
    });
    assert_eq!(db.shown().cloned(), before);
}

#[test]
fn export_database_sends_a_snapshot_then_publishes() {
    let (dir, mut db) = opened();
    db.export_database();
    let dest = last_sent(&db, |r| match r {
        DbRequest::Snapshot { dest, .. } => Some(dest.clone()),
        _ => None,
    })
    .expect("a snapshot");
    assert_eq!(dest, dir.path().join("export-1.db"));
    assert!(db.take_pick().is_none(), "not before it is written");
    db.settle();
    let pick = db.take_pick().expect("the save picker");
    let chosen = PathBuf::from("/tmp/out/mine.db");
    let cmds = crate::pickers::commands_for("d", &pick, vec![chosen.clone()]);
    assert!(
        matches!(
            tools(&cmds).as_slice(),
            [ToolCommand::ExportDatabaseFile { local, dest }] if *local == dest_of(&pick) && *dest == chosen
        ),
        "{cmds:?}"
    );
    assert!(dest.exists());
    // A second export gets a new name.
    db.export_database();
    let again = last_sent(&db, |r| match r {
        DbRequest::Snapshot { dest, .. } => Some(dest.clone()),
        _ => None,
    })
    .unwrap();
    assert_eq!(again, dir.path().join("export-2.db"));
    // An edit copy's snapshot goes into its copy folder, not `work/`.
    assert_eq!(
        snapshot_dir(&PathBuf::from("/d/db-1/work/a.db")),
        PathBuf::from("/d/db-1")
    );
    assert_eq!(
        snapshot_dir(&PathBuf::from("/d/db-1/a.db")),
        PathBuf::from("/d/db-1")
    );
}

fn dest_of(pick: &crate::pickers::Pick) -> PathBuf {
    match pick {
        crate::pickers::Pick::ExportDatabase { local, .. } => local.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn export_is_enabled_only_with_a_result_and_states_the_formula_note() {
    let (_dir, path) = sample();
    let mut db = DbPane::open("/x/sample.db".into(), path, SAMPLE.len() as u64, true);
    assert_eq!(db.export_command().err(), Some(NO_RESULT));
    db.settle();
    db.set_tab(DbTab::Sql);
    db.sql_text = "SELECT title FROM notes WHERE id IN (6, 7) ORDER BY id".into();
    db.run_sql();
    db.settle();
    let Ok(ToolCommand::SaveText { stem, ext, text }) = db.export_command() else {
        panic!("expected SaveText");
    };
    assert_eq!((stem.as_str(), ext.as_str()), ("query", "csv"));
    assert_eq!(text, "title\r\nnote 006\r\n\"'=HYPERLINK(\"\"x\"\")\"\r\n");
    for s in [
        "=",
        "+",
        "-",
        "@",
        "tab",
        "carriage return",
        "semicolon",
        "comma",
    ] {
        assert!(FORMULA_NOTE.contains(s), "{s}: {FORMULA_NOTE}");
    }
    // Said as small text, not on hover only.
    let text = drawn(&mut db);
    assert!(text.contains("Export CSV"), "{text}");
    assert!(text.contains("leading '"), "{text}");
    db.sql_text = "nonsense".into();
    db.run_sql();
    db.settle();
    assert!(db.export_command().is_err());
    assert!(db.export_ready().is_err());
}

#[test]
fn the_export_size_is_measured_once_when_a_result_arrives() {
    let (_dir, path) = sample();
    let mut db = DbPane::open("/x/sample.db".into(), path, SAMPLE.len() as u64, true);
    assert_eq!(db.csv_bytes(), None, "nothing has arrived yet");
    db.settle();
    assert_eq!(db.csv_bytes(), Some(to_csv(db.shown().unwrap()).len()));
    db.set_tab(DbTab::Sql);
    db.sql_text = "SELECT * FROM notes".into();
    db.run_sql();
    db.settle();
    let result = db.shown().cloned().expect("a result");
    assert_eq!(db.csv_bytes(), Some(to_csv(&result).len()));
    assert_eq!(db.export_ready(), Ok(()));
    assert!(matches!(
        csv_save_command(&result),
        ToolCommand::SaveText { .. }
    ));
    db.set_csv_bytes(Some(MAX_SAVED_TEXT_BYTES + 1));
    assert!(db.export_ready().is_err());
    assert!(db.export_command().is_err());
}

#[test]
fn a_count_that_fails_says_so_beside_the_table() {
    let (_dir, mut db) = opened();
    let tags = index_of(&db, "tags");
    db.count_failed_for_test(tags, SqlError::Timeout);
    let (text, why) = db.count_text(tags);
    assert_eq!(text, "?");
    assert!(why.is_some_and(|w| w.contains("took too long")));
    let drawn_text = drawn(&mut db);
    assert!(
        drawn_text.contains("took too long"),
        "small text: {drawn_text}"
    );
}

#[test]
fn debug_shows_no_paths() {
    let (_dir, db) = opened();
    let d = format!("{db:?}");
    assert!(!d.contains("com.x"), "{d}");
    assert!(!d.contains("sample.db"), "{d}");
}

// ---- Fix round 1 ----

/// `lookalike.db`: the tables `ab` (one row, `plain`) and `a`, U+202E, `b`
/// (one row, `hidden`), which read the same once made plain, and the index
/// `second_idx` on the second.
const LOOKALIKE: &[u8] = include_bytes!("../../testdata/lookalike.db");

/// Every text the pane draws in one 900×600 pass, with where.
fn places(ctx: &Context, db: &mut DbPane, size: (f32, f32)) -> Vec<(String, egui::Rect)> {
    let mut output = ctx.run_ui(input(size, vec![]), |ui| {
        db.ui(ui, "d", &mut vec![]);
    });
    output.textures_delta.clear();
    fn walk(shape: &Shape, texts: &mut Vec<(String, egui::Rect)>) {
        match shape {
            Shape::Text(t) => texts.push((
                t.galley.text().to_owned(),
                egui::Rect::from_min_size(t.pos, t.galley.size()),
            )),
            Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
            _ => {}
        }
    }
    let mut texts = vec![];
    for s in &output.shapes {
        walk(&s.shape, &mut texts);
    }
    texts
}

/// Clicks the text `label` the pane draws.
fn click_text(ctx: &Context, db: &mut DbPane, label: &str) {
    let all = places(ctx, db, (900.0, 600.0));
    let at = all
        .iter()
        .find(|(t, _)| t == label)
        .map(|(_, r)| r.center())
        .unwrap_or_else(|| panic!("{label:?} is drawn: {all:?}"));
    let [press, release] = click_at(at);
    pass(ctx, db, press);
    pass(ctx, db, release);
}

#[test]
fn index_of_a_look_alike_table_opens_the_right_table() {
    let (_dir, path) = copy_of(LOOKALIKE, "l.db");
    let mut db = DbPane::open("/x/l.db".into(), path, LOOKALIKE.len() as u64, true);
    db.settle();
    let idx = index_of(&db, "second_idx");
    assert_eq!(db.schema()[idx].table_raw, "a\u{202e}b");
    db.select(idx);
    db.settle();
    assert_eq!(db.tab(), DbTab::Structure);
    // The index's own table, by its exact name: never the look-alike `ab`.
    assert_eq!(last_rows(&db).unwrap().table, "a\u{202e}b");
    let structure = last_sent(&db, |r| match r {
        DbRequest::Structure { table, .. } => Some(table.clone()),
        _ => None,
    });
    assert_eq!(structure.as_deref(), Some("a\u{202e}b"));
    db.set_tab(DbTab::Rows);
    db.settle();
    assert_eq!(column(&db, "y"), ["hidden"]);
}

#[test]
fn failed_rows_request_keeps_controls_and_offers_clear() {
    let (_dir, mut db) = opened();
    let title = db
        .shown()
        .unwrap()
        .columns
        .iter()
        .position(|c| c == "title")
        .unwrap();
    db.click_column(title);
    db.set_filter(0, FilterOp::Gt, "3");
    let fail = |db: &mut DbPane| {
        let ticket = db.rows.wait.expect("a rows request");
        db.apply(DbResponse {
            ticket,
            reply: DbReply::RowsPage(Err(SqlError::Other(
                "This sort needs Android's LOCALIZED collation".into(),
            ))),
        });
    };
    fail(&mut db);
    let text = drawn(&mut db);
    assert!(text.contains("LOCALIZED"), "the error: {text}");
    // The headers, the filter row and the pager stay.
    assert!(text.contains("title"), "headers: {text}");
    assert!(text.contains("Previous") && text.contains("Next"), "{text}");
    assert!(text.contains("Clear filter"), "{text}");
    assert!(text.contains("Clear sort"), "{text}");
    // Clear sort: the same filters, no order.
    let ctx = Context::default();
    for _ in 0..2 {
        pass(&ctx, &mut db, vec![]);
    }
    click_text(&ctx, &mut db, "Clear sort");
    let q = last_rows(&db).unwrap();
    assert_eq!(q.order, None);
    assert_eq!(q.filters.len(), 1);
    assert_eq!(db.sort(), None);
    fail(&mut db);
    for _ in 0..2 {
        pass(&ctx, &mut db, vec![]);
    }
    click_text(&ctx, &mut db, "Clear filter");
    assert!(last_rows(&db).unwrap().filters.is_empty());
    db.settle();
    assert_eq!(db.rows_text().as_deref(), Some("Rows 1–100 of 250"));
    assert!(drawn(&mut db).contains("Rows 1–100 of 250"));
}

#[test]
fn the_filter_row_sits_under_the_column_headers() {
    let (_dir, mut db) = opened();
    let title = db
        .shown()
        .unwrap()
        .columns
        .iter()
        .position(|c| c == "title")
        .unwrap();
    let ctx = Context::default();
    for _ in 0..3 {
        pass(&ctx, &mut db, vec![]);
    }
    let texts = places(&ctx, &mut db, (900.0, 600.0));
    let table = db.last_table.as_ref().expect("the grid");
    let header = table.header[title + 1];
    let first_cell = table
        .cells
        .iter()
        .map(|(_, _, r)| r.min.y)
        .fold(f32::INFINITY, f32::min);
    // The title column's value field: under its title, inside its column,
    // above the first row.
    let field = texts
        .iter()
        .filter(|(t, _)| t == "value")
        .map(|(_, r)| *r)
        .find(|r| r.center().x > header.min.x && r.center().x < header.max.x)
        .unwrap_or_else(|| panic!("a value field under the title: {texts:?}"));
    assert!(field.min.y >= header.max.y - 1.0, "{field:?} {header:?}");
    assert!(field.max.y <= first_cell + 1.0, "{field:?} {first_cell}");
    // No separate strip that repeats the names: the title is drawn once.
    assert_eq!(texts.iter().filter(|(t, _)| t == "title").count(), 1);
    // Typing there filters by that column, and doesn't sort.
    let [press, release] = click_at(field.center());
    pass(&ctx, &mut db, press);
    pass(&ctx, &mut db, release);
    pass(&ctx, &mut db, vec![Event::Text("note 7".into())]);
    let q = last_rows(&db).unwrap();
    assert_eq!(
        q.filters,
        [ColumnFilter {
            column: "title".into(),
            op: FilterOp::Contains,
            value: "note 7".into(),
        }]
    );
    assert_eq!(db.sort(), None);
}

#[test]
fn the_grid_fits_a_narrow_panel_and_scrolls_sideways() {
    let (_dir, mut db) = opened();
    let ctx = Context::default();
    let width = 330.0;
    for _ in 0..3 {
        places(&ctx, &mut db, (width, 600.0));
    }
    let grid = db.last_table.as_ref().expect("the grid");
    // Every column is there (the row number and each data column, none
    // left out), the first one right of the sidebar and inside the panel;
    // the rest scroll sideways.
    assert_eq!(grid.visible.len(), db.shown().unwrap().columns.len() + 1);
    let first = grid.header[0];
    assert!(first.min.x >= 120.0 && first.min.x < width, "{first:?}");
    assert!(
        grid.cells
            .iter()
            .all(|(_, _, r)| r.min.y >= first.max.y - 1.0)
    );
}

#[test]
fn resting_on_a_long_cell_shows_its_text() {
    let (_dir, mut db) = opened();
    let long = format!("{}\u{202e}end", "word ".repeat(100));
    let (row, col) = (0, 1);
    db.rows.data.as_mut().unwrap().result.rows[row][col] = Cell::Text(long);
    let ctx = Context::default();
    for _ in 0..3 {
        pass(&ctx, &mut db, vec![]);
    }
    // The grid's column 0 is the row number.
    let rect = db
        .last_table
        .as_ref()
        .unwrap()
        .cells
        .iter()
        .find(|(r, c, _)| (*r, *c) == (row, col + 1))
        .map(|(_, _, rect)| *rect)
        .expect("the cell is drawn");
    pass(&ctx, &mut db, vec![Event::PointerMoved(rect.center())]);
    pass(&ctx, &mut db, vec![]);
    let tip = db
        .last_table
        .as_ref()
        .unwrap()
        .tip
        .clone()
        .expect("a hover");
    assert!(tip.chars().count() > rows::CELL_CHARS, "the whole value");
    assert!(!tip.contains('\u{202e}'), "plain text: {tip:?}");
    assert!(tip.ends_with("end"));
}

#[test]
fn sql_errors_show_as_plain_text() {
    let (_dir, mut db) = opened();
    db.sql_text = "SELEC 1".into();
    db.run_sql();
    db.settle();
    let e = db.error.clone().expect("an error");
    assert!(e.contains("syntax error"), "{e}");
    assert!(db.shown().is_none(), "no result to export");
    // A name with control characters comes back plain.
    db.sql_text = "SELECT * FROM \"a\u{1b}[31m\nb\"".into();
    db.run_sql();
    db.settle();
    let e = db.error.clone().expect("an error");
    assert!(e.contains("no such table"), "{e}");
    assert!(!e.chars().any(char::is_control), "{e:?}");
    let text = drawn(&mut db);
    assert!(text.contains("no such table"), "{text}");
    // The SQL error is the SQL tab's: the Rows tab doesn't show it.
    db.set_tab(DbTab::Rows);
    let text = drawn(&mut db);
    assert!(!text.contains("no such table"), "{text}");
}

#[test]
fn the_export_note_names_this_systems_file_manager() {
    let (_dir, mut db) = opened();
    let text = drawn(&mut db);
    assert!(text.contains(crate::widgets::REVEAL_LABEL), "{text}");
    assert!(text.contains(FORMULA_NOTE), "{text}");
}

#[test]
fn virtual_tables_are_never_counted() {
    let (_dir, mut db) = opened();
    let tags = index_of(&db, "tags");
    if let Some(s) = db.schema.as_mut() {
        s[tags].kind = ObjectKind::Virtual;
        s[tags].count = None;
    }
    db.size = AUTO_COUNT_MAX + 1;
    db.select(tags);
    assert!(
        !db.sent.iter().any(|r| matches!(r, DbRequest::Count { .. })),
        "no count on select"
    );
    let text = drawn(&mut db);
    assert!(!text.contains("Count"), "no Count button: {text}");
}

#[test]
fn the_pager_says_why_it_is_off() {
    let (_dir, mut db) = opened();
    let tags = index_of(&db, "tags");
    db.select(tags);
    db.settle();
    let text = drawn(&mut db);
    assert!(text.contains("On the first page"), "{text}");
    assert!(text.contains("On the last page"), "{text}");
}
