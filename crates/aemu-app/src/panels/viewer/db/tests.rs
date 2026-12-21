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
pub(super) fn opened() -> (tempfile::TempDir, DbPane) {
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

pub(super) fn index_of(db: &DbPane, name: &str) -> usize {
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
pub(super) fn pass(ctx: &Context, db: &mut DbPane, events: Vec<Event>) -> (String, Vec<Command>) {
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
pub(super) fn drawn(db: &mut DbPane) -> String {
    let ctx = Context::default();
    let mut text = String::new();
    for _ in 0..3 {
        text = pass(&ctx, db, vec![]).0;
    }
    text
}

/// The last request of the kind `pick` takes that the pane sent.
pub(super) fn last_sent<T>(db: &DbPane, pick: impl Fn(&DbRequest) -> Option<T>) -> Option<T> {
    db.sent.iter().rev().find_map(pick)
}

pub(super) fn last_rows(db: &DbPane) -> Option<aemu_core::sqlite::RowsQuery> {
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
    // A write asks to edit first (T11); one the first word doesn't show
    // is refused by the read-only copy, and the error is plain.
    db.sql_text = "DELETE FROM notes".into();
    db.run_sql();
    assert_eq!(*db.edit_state(), super::editgate::EditState::Asking);
    db.answer_edit(false);
    db.sql_text = "WITH x AS (SELECT 1) DELETE FROM notes WHERE id IN (SELECT * FROM x)".into();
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
pub(super) fn places(
    ctx: &Context,
    db: &mut DbPane,
    size: (f32, f32),
) -> Vec<(String, egui::Rect)> {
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
pub(super) fn click_text(ctx: &Context, db: &mut DbPane, label: &str) {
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
    // Read once typing rests (`FILTER_DEBOUNCE`).
    assert!(
        db.send_due_filter(std::time::Instant::now() + FILTER_DEBOUNCE)
            .is_none()
    );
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

// ---- Edit mode, cell detail and the cell editor (T11) ----

use super::cell::{
    CellInput, CopyAs, InputKind, NOT_HEX, NOT_UTF8, NOT_WHOLE, READING_WHOLE, copy_value,
    delete_question, too_large_text,
};
use super::editgate::{EditState, edit_question};
use aemu_core::sqlite::{EditPaths, EditValue, Editable, FullValue, GridEdit, RowKey, SqlValue};
use aemu_core::{DbEditCopy, DbHashes, NO_OWNER};

const APP_DB: &str = "/data/data/com.x/databases/a.db";

/// The sample as the copy of the device file `remote`, settled.
fn opened_at(remote: &str, root: bool) -> (tempfile::TempDir, DbPane) {
    let (dir, path) = sample();
    let mut db = DbPane::open(remote.into(), path, SAMPLE.len() as u64, root);
    db.settle();
    (dir, db)
}

/// An edit copy of the sample for `request`, as the core answers it.
fn edit_copy_of(request: u64, remote: &str) -> (tempfile::TempDir, DbEditCopy) {
    let dir = tempfile::tempdir().unwrap();
    for part in ["work", "base", "values"] {
        std::fs::create_dir(dir.path().join(part)).unwrap();
    }
    let work = dir.path().join("work").join("a.db");
    let baseline = dir.path().join("base").join("a.db");
    std::fs::write(&work, SAMPLE).unwrap();
    std::fs::write(&baseline, SAMPLE).unwrap();
    let copy = DbEditCopy {
        request,
        remote: remote.into(),
        resolved: remote.into(),
        owner: aemu_core::db_owner(remote).unwrap(),
        paths: EditPaths {
            work,
            baseline,
            values: dir.path().join("values"),
        },
        baseline: DbHashes {
            main: String::new(),
            wal: None,
            journal: None,
        },
        note: None,
    };
    (dir, copy)
}

/// The sample of `APP_DB` in edit mode (asked, answered Yes, the copy
/// arrived), settled; and the browse copy the swap gave back to close.
fn editing() -> (Vec<tempfile::TempDir>, DbPane, PathBuf) {
    let (browse, mut db) = opened_at(APP_DB, true);
    db.edit_cell(0, 1);
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!("copying: {:?}", db.edit_state());
    };
    let (work, copy) = edit_copy_of(request, APP_DB);
    let closed = db.edit_copy(Box::new(copy));
    db.settle();
    (vec![browse, work], db, closed)
}

/// A few passes (the first lays out); the commands of all, the text of
/// the last.
fn settled_pass(ctx: &Context, db: &mut DbPane) -> (String, Vec<Command>) {
    let mut all = vec![];
    let mut text = String::new();
    for _ in 0..3 {
        let (t, out) = pass(ctx, db, vec![]);
        text = t;
        all.extend(out);
    }
    (text, all)
}

fn last_edit(db: &DbPane) -> Option<GridEdit> {
    last_sent(db, |r| match r {
        DbRequest::Apply { edit, .. } => Some(edit.clone()),
        _ => None,
    })
}

#[test]
fn first_edit_asks_to_stop_and_copy() {
    let ctx = Context::default();
    let (_dir, mut db) = opened_at(APP_DB, true);
    db.edit_cell(0, 1);
    assert_eq!(*db.edit_state(), EditState::Asking);
    let (text, out) = settled_pass(&ctx, &mut db);
    assert!(text.contains(&edit_question("com.x")), "{text}");
    assert_eq!(
        edit_question("com.x"),
        "Editing needs a copy taken while com.x is stopped. Stop com.x and copy again?"
    );
    assert!(tools(&out).is_empty(), "nothing sent while asking");
    // No: nothing is sent, and the view keeps browsing.
    db.answer_edit(false);
    assert_eq!(*db.edit_state(), EditState::Browse { block: None });
    let (_, out) = settled_pass(&ctx, &mut db);
    assert!(tools(&out).is_empty());
    // Yes: the edit copy is asked for.
    db.edit_cell(0, 1);
    db.answer_edit(true);
    assert!(matches!(db.edit_state(), EditState::Copying { .. }));
    let (text, out) = pass(&ctx, &mut db, vec![]);
    assert!(
        matches!(&tools(&out)[..], [ToolCommand::EditDatabase { path, .. }] if path == APP_DB),
        "{out:?}"
    );
    assert!(
        text.contains("Copying the database with com.x stopped…"),
        "{text}"
    );
}

#[test]
fn the_question_s_button_asks_for_the_copy() {
    let ctx = Context::default();
    let (_dir, mut db) = opened_at(APP_DB, true);
    db.start_edit();
    settled_pass(&ctx, &mut db);
    click_text(&ctx, &mut db, "Stop and copy");
    assert!(matches!(db.edit_state(), EditState::Copying { .. }));
}

#[test]
fn every_edit_in_browse_asks() {
    let (_dir, mut db) = opened_at(APP_DB, true);
    db.add_row();
    assert_eq!(*db.edit_state(), EditState::Asking);
    db.answer_edit(false);
    db.ask_delete();
    assert_eq!(*db.edit_state(), EditState::Asking);
    db.answer_edit(false);
    db.sql_text = "DELETE FROM notes".into();
    db.run_sql();
    assert_eq!(*db.edit_state(), EditState::Asking);
    assert!(
        last_sent(&db, |r| matches!(r, DbRequest::Query { .. }).then_some(())).is_none(),
        "a write isn't sent to the read-only copy"
    );
    db.answer_edit(false);
    db.start_edit();
    assert_eq!(*db.edit_state(), EditState::Asking);
}

#[test]
fn browse_only_paths_say_why() {
    let (_dir, mut db) = opened_at("/sdcard/a.db", true);
    assert_eq!(
        *db.edit_state(),
        EditState::Browse {
            block: Some(NO_OWNER)
        }
    );
    let text = drawn(&mut db);
    assert!(text.contains("Edit…"), "{text}");
    assert!(text.contains(NO_OWNER), "{text}");
    // A double-click doesn't ask.
    db.edit_cell(0, 1);
    assert_eq!(
        *db.edit_state(),
        EditState::Browse {
            block: Some(NO_OWNER)
        }
    );
}

#[test]
fn a_failed_or_cancelled_copy_stays_in_browse() {
    let (_dir, mut db) = opened_at(APP_DB, true);
    db.start_edit();
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!()
    };
    let error = aemu_core::UserError {
        title: "a.db can't be edited".into(),
        next_step: "com.x is persistent.".into(),
        details: String::new(),
    };
    assert!(!db.edit_failed(request + 1, &error), "another request's");
    assert!(db.edit_failed(request, &error));
    assert_eq!(*db.edit_state(), EditState::Browse { block: None });
    let text = drawn(&mut db);
    assert!(text.contains("com.x is persistent."), "{text}");
    // Cancelled: the action ends without an answer.
    db.start_edit();
    db.answer_edit(true);
    db.edit_ended(&aemu_core::keys::db_edit(
        "/data/data/com.x/databases/other.db",
    ));
    assert!(matches!(db.edit_state(), EditState::Copying { .. }));
    db.edit_ended(&aemu_core::keys::db_edit(APP_DB));
    assert_eq!(*db.edit_state(), EditState::Browse { block: None });
}

#[test]
fn edit_copy_swaps_the_worker_to_edit_mode() {
    let (dirs, db, closed) = editing();
    assert_eq!(
        closed,
        dirs[0].path().join("sample.db"),
        "the browse copy goes"
    );
    assert!(matches!(db.edit_state(), EditState::Editing(_)));
    let notes = &db.schema()[index_of(&db, "notes")];
    assert_eq!(notes.edit, Editable::Rowid { alias: "rowid" });
    assert_eq!(db.local(), dirs[1].path().join("work").join("a.db"));
    // The table on show is open again.
    assert_eq!(db.shown().map(|r| r.rows.len()), Some(PAGE_ROWS as usize));
}

#[test]
fn a_stale_edit_copy_is_closed_not_taken() {
    let (_dir, mut db) = opened_at(APP_DB, true);
    let (work, copy) = edit_copy_of(42, APP_DB);
    let closed = db.edit_copy(Box::new(copy));
    assert_eq!(closed, work.path().join("work").join("a.db"));
    assert_eq!(*db.edit_state(), EditState::Browse { block: None });
}

#[test]
fn editing_waits_for_the_full_value() {
    let (_dirs, mut db, _) = editing();
    db.edit_cell(0, 2);
    assert!(
        last_sent(&db, |r| matches!(r, DbRequest::Cell { .. }).then_some(())).is_some(),
        "the whole value is read"
    );
    assert_eq!(db.editor_ready(), Err(READING_WHOLE.to_owned()));
    // The answer is held back: the reason shows.
    db.hold_cell_answer();
    let text = drawn(&mut db);
    assert!(text.contains(READING_WHOLE), "{text}");
    db.fake_cell_value(FullValue::Text(b"body 1".to_vec()));
    assert_eq!(db.editor_ready(), Ok(()));
    let text = drawn(&mut db);
    assert!(!text.contains(READING_WHOLE), "{text}");
    assert!(text.contains("Apply"), "{text}");
}

#[test]
fn applying_a_cell_sends_set_by_key_and_reads_again() {
    let (_dirs, mut db, _) = editing();
    db.edit_cell(0, 1);
    db.settle();
    db.editor_input(CellInput::Text("changed".into()));
    db.apply_editor();
    assert_eq!(
        last_edit(&db),
        Some(GridEdit::Set {
            table: "notes".into(),
            key: RowKey::Rowid(1),
            column: "title".into(),
            value: EditValue::Value(SqlValue::Text("changed".into())),
        })
    );
    db.settle();
    assert_eq!(db.change_count(), 1);
    assert_eq!(column(&db, "title")[0], "changed");
}

#[test]
fn a_large_cell_offers_only_file_and_null() {
    let (_dirs, mut db, _) = editing();
    db.edit_cell(0, 2);
    db.fake_cell_value(FullValue::TooLarge {
        len: 5_000_000,
        text: false,
    });
    let on: Vec<InputKind> = db
        .editor_kinds()
        .iter()
        .filter(|(_, ok)| ok.is_ok())
        .map(|(k, _)| *k)
        .collect();
    assert_eq!(on, [InputKind::Null, InputKind::File]);
    let text = drawn(&mut db);
    assert_eq!(
        too_large_text(5_000_000, false),
        "BLOB (5 000 000 bytes): too large to show here. Save cell to file… writes it whole."
    );
    assert!(text.contains(&too_large_text(5_000_000, false)), "{text}");
    assert!(text.contains("From file… (up to 64 MiB)"), "{text}");
}

#[test]
fn invalid_utf8_text_cannot_be_edited_as_text() {
    let (_dirs, mut db, _) = editing();
    db.edit_cell(0, 2);
    db.fake_cell_value(FullValue::Text(vec![b'a', 0xff]));
    let kinds = db.editor_kinds();
    let text_kind = kinds.iter().find(|(k, _)| *k == InputKind::Text).unwrap();
    assert_eq!(text_kind.1, Err(NOT_UTF8));
    assert_ne!(db.editor_kind(), Some(InputKind::Text));
    let text = drawn(&mut db);
    assert!(text.contains(NOT_UTF8), "{text}");
}

#[test]
fn cell_input_parsing() {
    let v = |i: CellInput| i.to_edit_value();
    assert_eq!(
        v(CellInput::Integer("12".into())),
        Ok(EditValue::Value(SqlValue::Int(12)))
    );
    assert_eq!(v(CellInput::Integer("1.5".into())), Err(NOT_WHOLE.into()));
    assert_eq!(
        v(CellInput::Real("1e3".into())),
        Ok(EditValue::Value(SqlValue::Real(1000.0)))
    );
    assert_eq!(
        v(CellInput::Hex("0aff".into())),
        Ok(EditValue::Value(SqlValue::Blob(vec![10, 255])))
    );
    assert_eq!(
        v(CellInput::Hex("68 69".into())),
        Ok(EditValue::Value(SqlValue::Blob(b"hi".to_vec())))
    );
    assert_eq!(v(CellInput::Hex("0g".into())), Err(NOT_HEX.into()));
    assert_eq!(v(CellInput::Hex("abc".into())), Err(NOT_HEX.into()));
    assert_eq!(NOT_HEX, "Not hex: use pairs of 0\u{2013}9 and a\u{2013}f");
    assert_eq!(
        v(CellInput::Text("x".into())),
        Ok(EditValue::Value(SqlValue::Text("x".into())))
    );
    assert_eq!(v(CellInput::Null), Ok(EditValue::Value(SqlValue::Null)));
    assert_eq!(
        v(CellInput::File("/tmp/f".into())),
        Ok(EditValue::FromFile("/tmp/f".into()))
    );
}

#[test]
fn json_is_pretty_with_a_raw_switch() {
    let (_dir, mut db) = opened();
    db.select_cell(0, 2);
    db.fake_cell_value(FullValue::Text(br#"{"a":[1,2]}"#.to_vec()));
    let pretty = aemu_core::pretty_json(r#"{"a":[1,2]}"#).unwrap();
    assert_eq!(
        db.cell().unwrap().shown_text().as_deref(),
        Some(pretty.as_str())
    );
    let text = drawn(&mut db);
    assert!(text.contains("Raw"), "{text}");
    db.cell_mut().unwrap().set_raw(true);
    assert_eq!(
        db.cell().unwrap().shown_text().as_deref(),
        Some(r#"{"a":[1,2]}"#)
    );
}

#[test]
fn blob_shows_in_the_hex_view_read_only() {
    let (_dir, mut db) = opened();
    db.select_cell(0, 2);
    db.fake_cell_value(FullValue::Blob(b"hi\x00".to_vec()));
    let text = drawn(&mut db);
    assert_eq!(db.cell().unwrap().hex_editable(), Some(false));
    assert!(text.contains("68 69 00"), "{text}");
}

#[test]
fn control_characters_in_a_cell_draw_visibly() {
    let (_dir, mut db) = opened();
    db.select_cell(0, 2);
    db.fake_cell_value(FullValue::Text("a\u{202e}b\u{1b}c".as_bytes().to_vec()));
    let text = drawn(&mut db);
    assert!(
        !text.contains('\u{202e}') && !text.contains('\u{1b}'),
        "{text}"
    );
}

#[test]
fn copy_forms_text_hex_base64() {
    let hi = FullValue::Text(b"hi".to_vec());
    assert_eq!(copy_value(&hi, CopyAs::Text), Ok("hi".into()));
    assert_eq!(copy_value(&hi, CopyAs::Hex), Ok("68 69".into()));
    assert_eq!(copy_value(&hi, CopyAs::Base64), Ok("aGk=".into()));
    let blob = FullValue::Blob(vec![0, 255, 1, 2]);
    assert_eq!(copy_value(&blob, CopyAs::Base64), Ok("AP8BAg==".into()));
    assert_eq!(copy_value(&FullValue::Int(7), CopyAs::Text), Ok("7".into()));
    let large = FullValue::TooLarge { len: 9, text: true };
    assert!(copy_value(&large, CopyAs::Text).is_err());
}

#[test]
fn delete_rows_names_the_count_and_table() {
    assert_eq!(delete_question(2, "notes"), "Delete 2 rows from notes?");
    assert_eq!(delete_question(1, "notes"), "Delete 1 row from notes?");
    let (_dirs, mut db, _) = editing();
    db.nav.select_rows(0..2);
    db.ask_delete();
    let text = drawn(&mut db);
    assert!(text.contains("Delete 2 rows from notes?"), "{text}");
    db.answer_delete(true);
    assert_eq!(
        last_edit(&db),
        Some(GridEdit::Delete {
            table: "notes".into(),
            keys: vec![RowKey::Rowid(1), RowKey::Rowid(2)],
        })
    );
    db.settle();
    assert_eq!(db.change_count(), 1);
}

#[test]
fn add_row_leaves_blank_fields_to_their_default() {
    let (_dirs, mut db, _) = editing();
    db.add_row();
    db.set_add_field(1, "new title");
    db.answer_add(true);
    assert_eq!(
        last_edit(&db),
        Some(GridEdit::Insert {
            table: "notes".into(),
            values: vec![(
                "title".into(),
                EditValue::Value(SqlValue::Text("new title".into()))
            )],
        })
    );
}

#[test]
fn the_sql_box_writes_through_execute_in_edit_mode() {
    let (_dirs, mut db, _) = editing();
    db.sql_text = "UPDATE notes SET score = 0 WHERE id = 1".into();
    db.run_sql();
    assert!(
        last_sent(&db, |r| matches!(r, DbRequest::Execute { .. })
            .then_some(()))
        .is_some()
    );
    db.settle();
    assert_eq!(db.change_count(), 1);
}

#[test]
fn an_abandoned_change_leaves_the_copy_unknown_and_offers_discard() {
    let (_dirs, mut db, _) = editing();
    db.apply(DbResponse {
        ticket: 999,
        reply: DbReply::Changed(Err(SqlError::Other(
            aemu_core::sqlite::ABANDONED_MESSAGE.into(),
        ))),
    });
    let reason = db.edit_allowed().unwrap_err();
    assert!(reason.contains("Discard changes"), "{reason}");
    let text = drawn(&mut db);
    assert!(text.contains("Discard changes"), "{text}");
    db.edit_cell(0, 1);
    db.settle();
    assert!(db.editor_ready().is_err());
}

#[test]
fn changes_past_the_cap_are_refused_with_the_reason() {
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(aemu_core::sqlite::MAX_CHANGES);
    assert_eq!(
        db.edit_allowed(),
        Err("Save or discard your changes before making more.".to_owned())
    );
    db.edit_cell(0, 1);
    db.settle();
    db.apply_editor();
    assert!(
        last_sent(&db, |r| matches!(r, DbRequest::Apply { .. }).then_some(())).is_none(),
        "nothing past the cap is sent"
    );
}

#[test]
fn schema_object_debug_shows_lengths_only() {
    let (_dir, db) = opened();
    let shown = format!("{:?}", db.schema());
    assert!(
        !shown.contains("notes") && !shown.contains("tags"),
        "{shown}"
    );
}

#[test]
fn the_files_tab_routes_the_edit_copy_and_closes_the_one_replaced() {
    let (_dir, local) = sample();
    let mut t = crate::panels::Tools::default();
    let mut out = vec![];
    t.files.open_found("d", APP_DB, &mut out);
    t.files
        .viewer_content(parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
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
    draw(&mut t);
    t.apply(ToolUpdate::DatabaseCopy {
        remote: APP_DB.into(),
        local: local.clone(),
    });
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.start_edit();
    db.answer_edit(true);
    let out = draw(&mut t);
    let request = tools(&out)
        .iter()
        .find_map(|c| match c {
            ToolCommand::EditDatabase { path, request } if path == APP_DB => Some(*request),
            _ => None,
        })
        .expect("EditDatabase sent");
    // A failure of another request is said as a notice; the view waits on.
    let error = aemu_core::UserError {
        title: "x".into(),
        next_step: String::new(),
        details: String::new(),
    };
    t.apply(ToolUpdate::DatabaseEditFailed {
        path: APP_DB.into(),
        request: request + 100,
        error,
    });
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    assert!(matches!(db.edit_state(), EditState::Copying { .. }));
    // The copy arrives: the view swaps, and the browse copy is closed.
    let (_work, copy) = edit_copy_of(request, APP_DB);
    t.apply(ToolUpdate::DatabaseEditCopy(Box::new(copy)));
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    assert!(db.edit_state().is_editing());
    db.settle();
    let out = draw(&mut t);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::CloseDatabase(p) if *p == local)),
        "{out:?}"
    );
    // One nobody asked for is closed again.
    let (stale, copy) = edit_copy_of(999, APP_DB);
    t.apply(ToolUpdate::DatabaseEditCopy(Box::new(copy)));
    let out = draw(&mut t);
    let work = stale.path().join("work").join("a.db");
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::CloseDatabase(p) if *p == work)),
        "{out:?}"
    );
}

// ---- Fix round 1 ----

/// Clicks the text `label` the pane draws; the commands of the release.
fn click_text_out(ctx: &Context, db: &mut DbPane, label: &str) -> Vec<Command> {
    let all = places(ctx, db, (900.0, 600.0));
    let at = all
        .iter()
        .find(|(t, _)| t == label)
        .map(|(_, r)| r.center())
        .unwrap_or_else(|| panic!("{label:?} is drawn: {all:?}"));
    let [press, release] = click_at(at);
    pass(ctx, db, press);
    pass(ctx, db, release).1
}

#[test]
fn cancelling_the_edit_copy_leaves_other_transfers_running() {
    let ctx = Context::default();
    let (_dir, mut db) = opened_at(APP_DB, true);
    db.start_edit();
    db.answer_edit(true);
    settled_pass(&ctx, &mut db);
    let out = click_text_out(&ctx, &mut db, "Cancel");
    let sent = tools(&out);
    assert!(
        matches!(&sent[..], [ToolCommand::CancelAction(k)] if *k == aemu_core::keys::db_edit(APP_DB)),
        "only this copy is cancelled: {out:?}"
    );
    assert!(
        !sent
            .iter()
            .any(|c| matches!(c, ToolCommand::CancelTransfer))
    );
}

#[test]
fn the_cell_panel_encodes_and_parses_once_not_every_frame() {
    let (_dir, mut db) = opened();
    db.select_cell(0, 2);
    let big = format!("[{}]", vec!["1"; 100_000].join(","));
    db.fake_cell_value(FullValue::Text(big.into_bytes()));
    super::cell::reset_work_counts();
    let ctx = Context::default();
    for _ in 0..5 {
        pass(&ctx, &mut db, vec![]);
    }
    let (encodes, parses) = super::cell::work_counts();
    assert_eq!(encodes, 0, "nothing is encoded until Copy is clicked");
    assert_eq!(
        parses, 0,
        "the JSON verdict is kept from when the value came"
    );
    // Copy is still offered, with no encoding to decide it.
    let text = drawn(&mut db);
    assert!(text.contains("Copy hex") && text.contains("Raw"), "{text}");
}

#[test]
fn unknown_copy_blocks_edits_while_discard_is_pending() {
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(1);
    db.discard();
    assert_eq!(*db.edit_state(), EditState::Asking);
    // A change given up on answers while the question is open.
    db.apply(DbResponse {
        ticket: 999,
        reply: DbReply::Changed(Err(SqlError::Other(
            aemu_core::sqlite::ABANDONED_MESSAGE.into(),
        ))),
    });
    db.answer_edit(false);
    assert!(db.edit_state().is_editing());
    assert_eq!(
        db.edit_allowed(),
        Err(super::editgate::COPY_UNKNOWN.to_owned())
    );
    // And during the copy, which then fails.
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(1);
    db.discard();
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!()
    };
    db.apply(DbResponse {
        ticket: 998,
        reply: DbReply::Executed(Err(SqlError::Other(
            aemu_core::sqlite::ABANDONED_MESSAGE.into(),
        ))),
    });
    let error = aemu_core::UserError {
        title: "x".into(),
        next_step: String::new(),
        details: String::new(),
    };
    assert!(db.edit_failed(request, &error));
    assert_eq!(
        db.edit_allowed(),
        Err(super::editgate::COPY_UNKNOWN.to_owned())
    );
}

#[test]
fn discard_is_off_while_a_change_runs() {
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(1);
    db.edit_cell(0, 1);
    db.settle();
    db.editor_input(CellInput::Text("x".into()));
    db.apply_editor();
    assert!(db.change_wait.is_some());
    db.change_wait = Some(u64::MAX);
    db.discard();
    assert!(db.edit_state().is_editing(), "Discard waits for the change");
    let text = drawn(&mut db);
    assert!(text.contains(super::editgate::CHANGE_RUNNING), "{text}");
}

#[test]
fn file_for_debug_shows_no_names() {
    let f = super::cell::FileFor::SaveCell {
        table: "secret_table".into(),
        key: RowKey::Rowid(5),
        column: "secret_col".into(),
    };
    let shown = format!("{f:?}");
    assert!(!shown.contains("secret"), "{shown}");
}

#[test]
fn discarding_with_no_recorded_change_says_so() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    db.copy_unknown = Some(super::editgate::COPY_UNKNOWN.into());
    db.discard();
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(!text.contains("Discard 0 changes"), "{text}");
    assert!(text.contains("Discard this copy"), "{text}");
}

#[test]
fn switching_tabs_forgets_the_rows_chosen() {
    let (_dir, mut db) = opened();
    db.nav.select_rows(0..2);
    db.set_tab(DbTab::Sql);
    db.set_tab(DbTab::Rows);
    assert!(db.nav.selection().is_empty());
}

// ---- Fix round 2 ----

#[test]
fn clicking_raw_shows_the_stored_text_then_the_indented_text() {
    let ctx = Context::default();
    let (_dir, mut db) = opened();
    db.select_cell(0, 2);
    db.fake_cell_value(FullValue::Text(br#"{"a":[1,2]}"#.to_vec()));
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains(r#""a": ["#), "indented at first: {text}");
    click_text(&ctx, &mut db, "Raw");
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains(r#"{"a":[1,2]}"#), "raw after a click: {text}");
    click_text(&ctx, &mut db, "Raw");
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains(r#""a": ["#), "indented again: {text}");
    assert!(!text.contains(r#"{"a":[1,2]}"#), "{text}");
}

// ---- Task 12: Changes, Undo, the Save dialog and Restore ----

use super::savedlg::{failure_text, stopped_text};
use aemu_core::sqlite::{CANT_UNDO, CheckResult, FkViolation, RebuildOutcome, SavePrep};
use aemu_core::{BackupId, BackupInfo, BackupPart, DbPart, DbSaveOutcome, OffsetDateTime};

/// Runs `sql` in the SQL box of an editing pane and waits for it.
fn run(db: &mut DbPane, sql: &str) {
    db.sql_text = sql.into();
    db.run_sql();
    db.settle();
}

/// The score of note `id` in the copy, as text.
fn score_of(db: &mut DbPane, id: u32) -> String {
    run(db, &format!("SELECT score FROM notes WHERE id = {id}"));
    column(db, "score")[0].clone()
}

/// A preparation that passes every check.
fn clean_prep() -> SavePrep {
    SavePrep {
        integrity: CheckResult {
            ok: true,
            problems: vec![],
            unchecked: vec![],
        },
        fk: vec![],
        fk_more: false,
        size: 12_288,
        sha256: "ab".repeat(32),
    }
}

/// The `SaveDatabase` requests among `out`.
fn save_requests(out: &[Command]) -> Vec<aemu_core::DbSaveRequest> {
    tools(out)
        .into_iter()
        .filter_map(|c| match c {
            ToolCommand::SaveDatabase(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

/// An editing pane with `n` made-up changes on "Pixel 9", Save asked and
/// its preparation answered with `prep` (the worker's own answer comes
/// late and is dropped).
fn ready_with(n: usize, prep: SavePrep) -> (Vec<tempfile::TempDir>, DbPane) {
    let (dirs, mut db, _) = editing();
    db.fill_changes_for_test(n);
    db.set_device("Pixel 9", false);
    db.ask_save();
    let ticket = last_sent(&db, |r| match r {
        DbRequest::PrepareSave { ticket } => Some(*ticket),
        _ => None,
    })
    .expect("PrepareSave sent first");
    db.apply(DbResponse {
        ticket,
        reply: DbReply::Prepared(Ok(prep)),
    });
    (dirs, db)
}

/// The pane after a confirmed save: the request sent.
fn sent_save(ctx: &Context, db: &mut DbPane) -> aemu_core::DbSaveRequest {
    settled_pass(ctx, db);
    let out = click_text_out(ctx, db, "Save");
    let mut sent = save_requests(&out);
    assert_eq!(sent.len(), 1, "{out:?}");
    sent.remove(0)
}

/// A database record of `APP_DB` made at `unix`, with `parts`.
fn db_backup(unix: i64, parts: &[DbPart]) -> BackupInfo {
    let made = OffsetDateTime::from_unix_timestamp(unix).expect("time");
    BackupInfo {
        id: BackupId::new(&format!(
            "20261218T140500000Z-_data_data_com.x_databases_a.db-{unix:08x}"
        ))
        .expect("id"),
        path: APP_DB.into(),
        size: 4096 * parts.len() as u64,
        sha256: "0".repeat(64),
        made,
        parts: parts
            .iter()
            .map(|p| BackupPart {
                part: *p,
                size: 4096,
                sha256: "0".repeat(64),
            })
            .collect(),
    }
}

#[test]
fn every_change_is_listed_in_order_with_its_values() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    db.edit_cell(0, 1);
    db.settle();
    db.editor_input(CellInput::Text("hidden\u{202e}gnp.exe".into()));
    db.apply_editor();
    db.settle();
    run(&mut db, "DELETE FROM tags WHERE tag = 'zeta'");
    assert_eq!(db.change_count(), 2);
    let lines = db.changes.lines();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("1. UPDATE"), "{lines:?}");
    assert!(
        lines[0].contains("'hidden"),
        "the value in place: {lines:?}"
    );
    // The override is written out, never drawn (see
    // `changes_list_shows_hidden_characters_escaped`).
    assert!(
        !lines[0].contains('\u{202e}'),
        "no override reaches the list: {lines:?}"
    );
    let mut sneaky = aemu_core::sqlite::Change {
        sql: "UPDATE t SET a = 1".into(),
        params: vec![],
        rows: 1,
        inserted: None,
        fk: false,
        source: aemu_core::sqlite::ChangeSource::Sql,
    };
    sneaky.sql.push('\u{1b}');
    let shown = super::changes::shown_change(&sneaky);
    assert!(
        !shown.contains('\u{1b}'),
        "control drawn visibly: {shown:?}"
    );
    assert_eq!(lines[1], "2. DELETE FROM tags WHERE tag = 'zeta'");
    db.show_changes = true;
    let (text, _) = settled_pass(&ctx, &mut db);
    let first = text.find("1. UPDATE").expect("the first change drawn");
    let second = text.find("2. DELETE").expect("the second change drawn");
    assert!(first < second, "{text}");
    assert!(text.contains("Show changes (2)"), "{text}");
}

#[test]
fn undo_sends_all_but_the_last_change() {
    let (_dirs, mut db, _) = editing();
    let before = score_of(&mut db, 3);
    run(&mut db, "UPDATE notes SET score = 101 WHERE id = 1");
    run(&mut db, "UPDATE notes SET score = 102 WHERE id = 2");
    run(&mut db, "UPDATE notes SET score = 103 WHERE id = 3");
    assert_eq!(db.change_count(), 3);
    let kept = db.changes.undo_request().expect("something to undo");
    db.undo();
    let sent = last_sent(&db, |r| match r {
        DbRequest::Rebuild { changes, .. } => Some(changes.clone()),
        _ => None,
    })
    .expect("Rebuild sent");
    assert_eq!(sent, kept);
    let sqls: Vec<&str> = sent.iter().map(|c| c.sql.as_str()).collect();
    assert_eq!(
        sqls,
        [
            "UPDATE notes SET score = 101 WHERE id = 1",
            "UPDATE notes SET score = 102 WHERE id = 2"
        ]
    );
    db.settle();
    assert_eq!(db.change_count(), 2);
    assert_eq!(score_of(&mut db, 3), before, "the last change is undone");
    assert_eq!(score_of(&mut db, 2), "102");
    // Nothing left to undo after the last one goes too.
    let mut log = ChangeLog::default();
    assert!(log.undo_request().is_none());
    log.push(sent[0].clone());
    assert_eq!(log.undo_request(), Some(vec![]));
    log.applied_undo();
    assert_eq!(log.len(), 0);
}

#[test]
fn undo_that_cannot_replay_offers_discard() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(2);
    db.undo();
    let ticket = last_sent(&db, |r| match r {
        DbRequest::Rebuild { ticket, .. } => Some(*ticket),
        _ => None,
    })
    .expect("Rebuild sent");
    db.apply(DbResponse {
        ticket,
        reply: DbReply::Rebuilt(Ok(RebuildOutcome::Stopped {
            at: 1,
            reason: "change 2 changed 0 rows, not 1".into(),
        })),
    });
    assert_eq!(db.change_count(), 2, "the list is unchanged");
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains(CANT_UNDO), "{text}");
    assert!(text.contains("change 2 changed 0 rows"), "{text}");
    assert!(text.contains("Cancel"), "{text}");
    // "Discard changes" goes to Discard's own question.
    db.undo_choice(true);
    assert_eq!(*db.edit_state(), EditState::Asking);
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(!text.contains(CANT_UNDO), "{text}");
}

#[test]
fn discard_names_the_count_and_stops_the_app_again() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(2);
    db.discard();
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(
        text.contains(
            "Discard 2 changes? A fresh copy is taken from the device, which stops com.x again."
        ),
        "{text}"
    );
    db.answer_edit(true);
    let (_, out) = settled_pass(&ctx, &mut db);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::EditDatabase { path, .. } if path == APP_DB)),
        "{out:?}"
    );
    assert_eq!(
        super::changes::discard_question(1, "com.y"),
        "Discard 1 change? A fresh copy is taken from the device, which stops com.y again."
    );
}

#[test]
fn foreign_key_switch_starts_off_and_sends_its_state() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    assert!(!db.foreign_keys());
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains("Enforce foreign keys"), "{text}");
    db.set_foreign_keys(true);
    assert_eq!(
        last_sent(&db, |r| match r {
            DbRequest::SetForeignKeys { on, .. } => Some(*on),
            _ => None,
        }),
        Some(true)
    );
    db.settle();
    assert!(db.foreign_keys());
    db.set_foreign_keys(false);
    db.settle();
    assert_eq!(
        last_sent(&db, |r| match r {
            DbRequest::SetForeignKeys { on, .. } => Some(*on),
            _ => None,
        }),
        Some(false)
    );
    // Off again at the next edit copy.
    db.set_foreign_keys(true);
    db.settle();
    db.fill_changes_for_test(1);
    db.discard();
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!("copying: {:?}", db.edit_state());
    };
    let (_work, copy) = edit_copy_of(request, APP_DB);
    db.edit_copy(Box::new(copy));
    db.settle();
    assert!(!db.foreign_keys(), "off at each edit start");
}

#[test]
fn save_prepares_first_then_shows_the_dialog() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    // Off with its reason until there is a change.
    assert_eq!(db.save_ready(), Err(super::savedlg::NO_CHANGES.to_owned()));
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains(super::savedlg::NO_CHANGES), "{text}");
    run(&mut db, "UPDATE notes SET score = 1 WHERE id = 1");
    run(&mut db, "UPDATE notes SET score = 2 WHERE id = 2");
    run(&mut db, "UPDATE notes SET score = 3 WHERE id = 3");
    db.set_device("Pixel 9", false);
    db.ask_save();
    assert!(matches!(db.save_stage(), Some(SaveStage::Preparing)));
    assert!(
        last_sent(&db, |r| matches!(r, DbRequest::PrepareSave { .. })
            .then_some(()))
        .is_some()
    );
    db.settle();
    let Some(SaveStage::Ready(prep)) = db.save_stage().cloned() else {
        panic!("ready: {:?}", db.save_stage());
    };
    assert!(prep.integrity.ok, "{prep:?}");
    let (text, _) = settled_pass(&ctx, &mut db);
    for want in [
        APP_DB,
        "3 changes",
        "com.x",
        "Pixel 9",
        &stopped_text("com.x"),
        "1. UPDATE notes SET score = 1 WHERE id = 1",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert_eq!(
        stopped_text("com.x"),
        "com.x will be stopped so it can't write to the database while it's replaced. Its current file is kept as a backup."
    );
    let req = sent_save(&ctx, &mut db);
    assert_eq!(req.path, APP_DB);
    assert_eq!(req.checked_sha, prep.sha256, "the bytes the check saw");
    assert!(!req.overwrite_changed);
    assert_eq!(req.pinned, vec![APP_DB.to_owned()]);
    let EditState::Editing(copy) = db.edit_state() else {
        panic!()
    };
    assert_eq!(req.local, copy.paths.work);
    assert_eq!(req.baseline, copy.baseline);
    assert!(matches!(db.save_stage(), Some(SaveStage::Saving)));
    // While it saves: Discard and the edits are off, with the reason.
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains("Wait for the save to finish"), "{text}");
    db.discard();
    assert!(db.edit_state().is_editing(), "Discard waits for the save");
    assert_eq!(
        db.edit_allowed(),
        Err("Wait for the save to finish.".to_owned())
    );
    db.close_save();
    assert!(matches!(db.save_stage(), Some(SaveStage::Saving)));
    // A browsing view and a stopped device say why Save is off.
    let (_dir, browse) = opened_at(APP_DB, true);
    assert_eq!(
        browse.save_ready(),
        Err(super::savedlg::NOT_EDITING.to_owned())
    );
    let (_dirs, mut db, _) = editing();
    db.fill_changes_for_test(1);
    db.set_device("Pixel 9", true);
    assert_eq!(db.save_ready(), Err(super::savedlg::DEVICE_DOWN.to_owned()));
}

#[test]
fn integrity_problems_block_save_with_the_first_one() {
    let ctx = Context::default();
    let mut prep = clean_prep();
    prep.integrity = CheckResult {
        ok: false,
        problems: vec![
            "unknown function: phone_digits()".into(),
            "row 3 missing from index tags_by_note".into(),
            "wrong # of entries in index tags_by_note".into(),
        ],
        unchecked: vec![],
    };
    let (_dirs, mut db) = ready_with(1, prep);
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(
        text.contains("The copy fails its integrity check: row 3 missing from index tags_by_note"),
        "{text}"
    );
    db.confirm_save(false);
    let (_, out) = settled_pass(&ctx, &mut db);
    assert!(save_requests(&out).is_empty(), "{out:?}");
    // Only a missing Android function: a warning, and Save goes on.
    let mut prep = clean_prep();
    prep.integrity = CheckResult {
        ok: false,
        problems: vec!["unknown function: phone_digits()".into()],
        unchecked: vec!["contacts".into()],
    };
    let (_dirs, mut db) = ready_with(1, prep);
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(
        text.contains("This database uses functions only Android has: phone_digits"),
        "{text}"
    );
    assert!(
        text.contains("Not checked here: uses Android-only collations: contacts"),
        "{text}"
    );
    assert!(!text.contains("fails its integrity check"), "{text}");
    assert_eq!(sent_save(&ctx, &mut db).path, APP_DB);
}

#[test]
fn foreign_key_violations_warn_but_allow_save() {
    let ctx = Context::default();
    let violation = |rowid| FkViolation {
        table: "tags".into(),
        rowid: Some(rowid),
        parent: "notes".into(),
        warning: None,
    };
    let mut prep = clean_prep();
    prep.fk = vec![violation(4), violation(5)];
    let (_dirs, mut db) = ready_with(1, prep);
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(
        text.contains("2 rows break foreign keys; the save isn't blocked."),
        "{text}"
    );
    assert!(text.contains("tags row 4"), "{text}");
    assert!(!text.contains("and more"), "{text}");
    assert_eq!(sent_save(&ctx, &mut db).path, APP_DB);
    // Past the list's cap: "and more".
    let mut prep = clean_prep();
    prep.fk = (0..100).map(violation).collect();
    prep.fk_more = true;
    let (_dirs, mut db) = ready_with(1, prep);
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains("break foreign keys"), "{text}");
    assert!(text.contains("and more"), "{text}");
}

#[test]
fn a_conflict_offers_overwrite_anyway_naming_the_wal() {
    let ctx = Context::default();
    let prep = clean_prep();
    let (_dirs, mut db) = ready_with(1, prep.clone());
    let req = sent_save(&ctx, &mut db);
    // Another request's answer isn't this view's.
    let other = ToolUpdate::DatabaseConflict {
        path: APP_DB.into(),
        request: req.request + 1000,
        changed: vec![DbPart::Main],
    };
    assert!(!db.save_update(&other));
    assert!(db.save_update(&ToolUpdate::DatabaseConflict {
        path: APP_DB.into(),
        request: req.request,
        changed: vec![DbPart::Wal],
    }));
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains("the -wal file changed on Pixel 9"), "{text}");
    assert!(text.contains("Overwrite anyway"), "{text}");
    let out = click_text_out(&ctx, &mut db, "Overwrite anyway");
    let sent = save_requests(&out);
    assert_eq!(sent.len(), 1, "{out:?}");
    assert!(sent[0].overwrite_changed);
    assert_eq!(sent[0].checked_sha, prep.sha256);
    assert_ne!(sent[0].request, req.request, "a new request");
}

#[test]
fn saved_says_not_restarted_and_offers_open_the_app() {
    let ctx = Context::default();
    let (_dirs, mut db) = ready_with(3, clean_prep());
    let req = sent_save(&ctx, &mut db);
    let backup = db_backup(1_797_589_800, &[DbPart::Main, DbPart::Wal]);
    let baseline = aemu_core::DbHashes {
        main: "cd".repeat(32),
        wal: None,
        journal: None,
    };
    assert!(db.save_update(&ToolUpdate::DatabaseSaved {
        path: APP_DB.into(),
        request: req.request,
        baseline: baseline.clone(),
        backup: backup.clone(),
        pruned: 0,
        baseline_kept: true,
    }));
    assert_eq!(db.change_count(), 0, "the Changes list is empty");
    let EditState::Editing(copy) = db.edit_state() else {
        panic!()
    };
    assert_eq!(copy.baseline, baseline, "the new baseline");
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains("Saved. com.x was not restarted."), "{text}");
    let time = crate::panels::viewer::save::made_text(backup.made);
    assert!(text.contains(&time), "the backup's local time: {text}");
    let out = click_text_out(&ctx, &mut db, "Open the app");
    assert!(
        tools(&out).iter().any(|c| matches!(c,
            ToolCommand::App { package, action: aemu_core::AppAction::Launch } if package == "com.x")),
        "{out:?}"
    );
    assert!(db.save_stage().is_none());
    // A baseline that couldn't be kept opens the database again.
    let (_dirs, mut db) = ready_with(1, clean_prep());
    let req = sent_save(&ctx, &mut db);
    db.save_update(&ToolUpdate::DatabaseSaved {
        path: APP_DB.into(),
        request: req.request,
        baseline,
        backup,
        pruned: 0,
        baseline_kept: false,
    });
    let (note, launch) = db.take_reopen().expect("opened again");
    assert_eq!(launch.as_deref(), Some("com.x"), "Open the app goes along");
    assert!(note.contains("was not restarted"), "{note}");
}

#[test]
fn each_failure_outcome_has_its_text() {
    let ctx = Context::default();
    let error = |next: &str| aemu_core::UserError {
        title: "Couldn't save a.db".into(),
        next_step: next.into(),
        details: String::new(),
    };
    for (outcome, want) in [
        (
            DbSaveOutcome::Restored { verified: true },
            aemu_core::RESTORED_CHECKED,
        ),
        (
            DbSaveOutcome::Restored { verified: false },
            aemu_core::RESTORED_UNCHECKED,
        ),
        (DbSaveOutcome::RestoreFailed, aemu_core::RESTORE_FAILED),
        (
            DbSaveOutcome::RestoreUncertain,
            aemu_core::RESTORE_UNCERTAIN,
        ),
    ] {
        let (_dirs, mut db) = ready_with(1, clean_prep());
        let req = sent_save(&ctx, &mut db);
        // The core's own words; here it said none, so the outcome's.
        assert!(db.save_update(&ToolUpdate::DatabaseSaveFailed {
            path: APP_DB.into(),
            request: req.request,
            error: error(""),
            outcome,
        }));
        let Some(SaveStage::Failed {
            text, outcome: o, ..
        }) = db.save_stage().cloned()
        else {
            panic!("failed: {:?}", db.save_stage());
        };
        assert_eq!(o, outcome);
        assert!(text.contains(want), "{outcome:?}: {text}");
        let (drawn, _) = settled_pass(&ctx, &mut db);
        assert!(drawn.contains(want), "{outcome:?}: {drawn}");
        assert_eq!(db.change_count(), 1, "the changes stay");
    }
    // "Restored and checked" only when the core says so.
    assert!(
        !failure_text(&error(""), DbSaveOutcome::Restored { verified: false })
            .contains("and checked")
    );
    // A gone backup never suggests Restore….
    let text = failure_text(&error(aemu_core::BACKUP_GONE), DbSaveOutcome::RestoreFailed);
    assert!(text.contains(aemu_core::BACKUP_GONE), "{text}");
    assert!(!text.contains("Restore…"), "{text}");
}

#[test]
fn restore_lists_only_database_backups_in_24_hour_time() {
    let ctx = Context::default();
    let mut v = viewer_of(APP_DB, parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
    v.set_device("Pixel 9", DeviceKind::Research);
    viewer_pass(&ctx, &mut v, vec![]);
    let (_dir, local) = sample();
    assert!(v.database_copied(APP_DB, local.clone()));
    v.database_mut().unwrap().settle();
    let mut out = vec![];
    v.open_restore(&mut out);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::ListBackups { path } if path == APP_DB)),
        "{out:?}"
    );
    // 2026-12-18 14:05:00 on this computer's clock.
    let utc = 1_797_602_700_i64;
    let unix = utc - i64::from(aemu_platform::local_offset_secs(utc));
    let record = db_backup(unix, &[DbPart::Main, DbPart::Wal]);
    // A text backup of the same path, an hour earlier, isn't listed.
    let text_backup = db_backup(unix - 3600, &[]);
    v.backups(APP_DB, vec![text_backup, record.clone()]);
    let mut text = String::new();
    for _ in 0..3 {
        text = viewer_pass(&ctx, &mut v, vec![]).1;
    }
    assert!(text.contains("2026-12-18 14:05:00"), "{text}");
    assert!(text.contains("main file, -wal"), "{text}");
    assert!(!text.contains("13:05"), "no text backup: {text}");
    // Restore… asks, naming the time, the file, the device and the app.
    let at = viewer_place(&ctx, &mut v, "Restore…");
    let [press, release] = click_at(at.center());
    viewer_pass(&ctx, &mut v, press);
    viewer_pass(&ctx, &mut v, release);
    for _ in 0..2 {
        text = viewer_pass(&ctx, &mut v, vec![]).1;
    }
    assert!(
        text.contains(
            "Restore the backup from 2026-12-18 14:05:00 to a.db on Pixel 9? com.x will be stopped; what is there now is backed up first."
        ),
        "{text}"
    );
    let at = viewer_place(&ctx, &mut v, "Restore");
    let [press, release] = click_at(at.center());
    viewer_pass(&ctx, &mut v, press);
    let (_, _, out) = viewer_pass(&ctx, &mut v, release);
    let request = tools(&out)
        .iter()
        .find_map(|c| match c {
            ToolCommand::RestoreDatabase {
                path,
                id,
                pinned,
                request,
            } if path == APP_DB && *id == record.id && *pinned == [APP_DB.to_owned()] => {
                Some(*request)
            }
            _ => None,
        })
        .expect("RestoreDatabase sent");
    // Restored: the view opens again on a fresh browse copy.
    assert!(v.database_save_update(&ToolUpdate::DatabaseSaved {
        path: APP_DB.into(),
        request,
        baseline: aemu_core::DbHashes {
            main: "cd".repeat(32),
            wal: Some("ef".repeat(32)),
            journal: None,
        },
        backup: db_backup(unix + 60, &[DbPart::Main]),
        pruned: 0,
        baseline_kept: false,
    }));
    assert!(v.database_mut().is_none(), "the old view went");
    let (_, text, out) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::PullDatabase(p) if p == APP_DB)),
        "{out:?}"
    );
    assert!(
        text.contains("Restored the backup from 2026-12-18 14:05:00 and checked it."),
        "{text}"
    );
}

#[test]
fn the_tools_route_database_saves_to_the_view() {
    let (_dir, local) = sample();
    let mut t = crate::panels::Tools::default();
    let mut out = vec![];
    t.files.open_found("d", APP_DB, &mut out);
    t.files
        .viewer_content(parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
    t.files.viewer.as_mut().unwrap().settle();
    t.apply(ToolUpdate::DatabaseCopy {
        remote: APP_DB.into(),
        local,
    });
    // Nobody waits for this failure: it is said as a notice.
    t.apply(ToolUpdate::DatabaseSaveFailed {
        path: APP_DB.into(),
        request: 424_242,
        error: aemu_core::UserError {
            title: "Couldn't save a.db".into(),
            next_step: String::new(),
            details: String::new(),
        },
        outcome: DbSaveOutcome::Untouched,
    });
    assert!(
        t.notice
            .as_ref()
            .is_some_and(|n| n.title.contains("Couldn't save a.db"))
    );
    // This view's own save takes its answer.
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.start_edit();
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!()
    };
    let (_work, copy) = edit_copy_of(request, APP_DB);
    t.apply(ToolUpdate::DatabaseEditCopy(Box::new(copy)));
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.fill_changes_for_test(1);
    db.ask_save();
    db.settle();
    db.confirm_save(false);
    let ctx = Context::default();
    let (_, out) = settled_pass(&ctx, db);
    let req = save_requests(&out).pop().expect("SaveDatabase sent");
    t.notice = None;
    t.apply(ToolUpdate::DatabaseConflict {
        path: APP_DB.into(),
        request: req.request,
        changed: vec![DbPart::Main],
    });
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    assert!(matches!(db.save_stage(), Some(SaveStage::Conflict(_))));
}

#[test]
fn save_debug_shows_lengths_only() {
    let stage = SaveStage::Failed {
        text: "secret_table".into(),
        outcome: DbSaveOutcome::Untouched,
        details: "secret_column".into(),
    };
    let shown = format!("{stage:?}");
    assert!(!shown.contains("secret"), "{shown}");
    let shown = format!("{:?}", SaveStage::Refused("secret".into()));
    assert!(!shown.contains("secret"), "{shown}");
    let mut log = ChangeLog::default();
    log.push(aemu_core::sqlite::Change {
        sql: "UPDATE secret SET x = 1".into(),
        params: vec![],
        rows: 1,
        inserted: None,
        fk: false,
        source: aemu_core::sqlite::ChangeSource::Sql,
    });
    let shown = format!("{log:?}");
    assert!(!shown.contains("secret"), "{shown}");
}

#[test]
fn changes_list_shows_hidden_characters_escaped() {
    let ctx = Context::default();
    let (_dirs, mut db, _) = editing();
    db.edit_cell(0, 1);
    db.settle();
    db.editor_input(CellInput::Text("hidden\u{202e}gnp.exe\u{200b}".into()));
    db.apply_editor();
    db.settle();
    let lines = db.changes.lines();
    assert!(
        lines[0].contains(r"'hidden\u{202e}gnp.exe\u{200b}'"),
        "each hidden character written out where it is: {lines:?}"
    );
    assert!(!lines[0].contains('\u{202e}') && !lines[0].contains('\u{200b}'));
    // The list on show says the same.
    db.show_changes = true;
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(text.contains(r"hidden\u{202e}gnp.exe"), "{text}");
}

/// The Files tab of device "d" with `APP_DB` open on "Pixel 9" in edit
/// mode and a save of one change sent: the folders kept, the tab and the
/// save's request.
fn saving_tools(
    ctx: &Context,
) -> (
    Vec<tempfile::TempDir>,
    crate::panels::Tools,
    aemu_core::DbSaveRequest,
) {
    let (dir, local) = sample();
    let mut t = crate::panels::Tools::default();
    let mut out = vec![];
    t.files.open_found("d", APP_DB, &mut out);
    t.files
        .viewer_content(parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
    let v = t.files.viewer.as_mut().unwrap();
    v.settle();
    v.set_device("Pixel 9", DeviceKind::Research);
    t.apply(ToolUpdate::DatabaseCopy {
        remote: APP_DB.into(),
        local,
    });
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.start_edit();
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!()
    };
    let (work, copy) = edit_copy_of(request, APP_DB);
    t.apply(ToolUpdate::DatabaseEditCopy(Box::new(copy)));
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.fill_changes_for_test(1);
    db.ask_save();
    db.settle();
    db.confirm_save(false);
    let (_, out) = settled_pass(ctx, db);
    let req = save_requests(&out).pop().expect("SaveDatabase sent");
    (vec![dir, work], t, req)
}

/// `APP_DB`'s save `request` was written (`kept`: the copy is the new
/// starting point).
fn db_saved(request: u64, kept: bool) -> ToolUpdate {
    ToolUpdate::DatabaseSaved {
        path: APP_DB.into(),
        request,
        baseline: aemu_core::DbHashes {
            main: "cd".repeat(32),
            wal: None,
            journal: None,
        },
        backup: db_backup(1_797_589_800, &[DbPart::Main]),
        pruned: 0,
        baseline_kept: kept,
    }
}

#[test]
fn back_is_off_during_a_database_save() {
    use crate::panels::viewer::save::{AfterEdits, EditSave, EditsState};
    let ctx = Context::default();
    let (_dirs, mut t, req) = saving_tools(&ctx);
    let v = t.files.viewer.as_mut().unwrap();
    assert!(v.is_saving(), "the save counts as the viewer's");
    assert_eq!(v.edit_save(), EditSave::Saving, "the quit waits for it");
    // Back is off, with the reason as small text.
    let at = viewer_place(&ctx, v, "Back");
    let [press, release] = click_at(at.center());
    viewer_pass(&ctx, v, press);
    let (vo, text, _) = viewer_pass(&ctx, v, release);
    assert!(!vo.back, "Back is off");
    assert!(text.contains(aemu_core::SAVE_RUNNING), "{text}");
    t.files.close_viewer();
    assert!(t.files.viewer.is_some(), "a close by keys is refused too");
    // The window's close waits for the write, and says so.
    assert!(t.files.ask_edits(AfterEdits::CloseWindow));
    let p = t.files.edits_prompt.clone().expect("the close waits");
    assert_eq!(p.state, EditsState::Saving(req.request));
    let shown = crate::workspaces::testing::texts(&ctx, |ui| {
        crate::panels::viewer::save::edits_prompt_body(ui, &p);
    });
    assert!(
        shown
            .iter()
            .any(|s| s.contains("a.db is being saved on Pixel 9")),
        "{shown:?}"
    );
    assert!(
        !shown.iter().any(|s| s == "Discard"),
        "nothing to discard while it writes: {shown:?}"
    );
    // A device stop keeps the view, so its answer is still taken.
    t.files.device_stopped();
    assert!(t.files.viewer.is_some());
    assert!(t.files.edits_prompt.is_some());
    // The answer ends the wait: the close goes on.
    t.apply(db_saved(req.request, true));
    let mut out = vec![];
    assert_eq!(
        t.files.take_edits_done("d", &mut out),
        Some(AfterEdits::CloseWindow)
    );
    // A save that wrote nothing calls the close off; the view says why.
    let (_dirs, mut t, req) = saving_tools(&ctx);
    assert!(t.files.ask_edits(AfterEdits::CloseWindow));
    t.apply(ToolUpdate::DatabaseConflict {
        path: APP_DB.into(),
        request: req.request,
        changed: vec![DbPart::Main],
    });
    assert!(t.files.edits_prompt.is_none(), "the close is called off");
    assert!(t.files.viewer.is_some());
    // Leaving the Files tab doesn't wait: the view stays and takes it.
    let (_dirs, mut t, _req) = saving_tools(&ctx);
    assert!(
        !t.files
            .ask_edits(AfterEdits::LeaveTab(crate::panels::PanelKind::Logcat))
    );
}

#[test]
fn save_answer_after_the_view_closed_is_shown() {
    let ctx = Context::default();
    let (_dirs, mut t, req) = saving_tools(&ctx);
    t.files.viewer = None;
    t.notice = None;
    t.apply(ToolUpdate::DatabaseConflict {
        path: APP_DB.into(),
        request: req.request,
        changed: vec![DbPart::Main, DbPart::Wal],
    });
    let n = t.notice.as_ref().expect("a conflict is never silent");
    let said = format!("{} {} {}", n.title, n.next_step, n.details);
    assert!(said.contains("Nothing was written to a.db"), "{said}");
    assert!(said.contains(APP_DB), "{said}");
    assert!(said.contains("the main file and the -wal file"), "{said}");
    let (_dirs, mut t, req) = saving_tools(&ctx);
    t.files.viewer = None;
    t.notice = None;
    t.apply(db_saved(req.request, true));
    let n = t.notice.as_ref().expect("a save is said too");
    let said = format!("{} {} {}", n.title, n.next_step, n.details);
    assert!(said.contains("a.db was written on the device"), "{said}");
    assert!(said.contains("com.x was not restarted"), "{said}");
    let time = crate::panels::viewer::save::made_text(
        aemu_core::OffsetDateTime::from_unix_timestamp(1_797_589_800).unwrap(),
    );
    assert!(said.contains(&time), "the backup's local time: {said}");
}

#[test]
fn open_the_app_is_offered_after_save_and_restore() {
    let ctx = Context::default();
    let launched = |out: &[Command]| {
        tools(out).iter().any(|c| {
            matches!(c, ToolCommand::App { package, action: aemu_core::AppAction::Launch }
                if package == "com.x")
        })
    };
    // A save whose copy couldn't be kept: the view opens again, with the
    // result and "Open the app".
    let (_dirs, mut t, req) = saving_tools(&ctx);
    t.apply(db_saved(req.request, false));
    let v = t.files.viewer.as_mut().unwrap();
    viewer_pass(&ctx, v, vec![]);
    assert!(v.database_mut().is_none(), "opened again from the device");
    let (_, text, _) = viewer_pass(&ctx, v, vec![]);
    assert!(text.contains("was not restarted"), "{text}");
    let at = viewer_place(&ctx, v, "Open the app");
    let [press, release] = click_at(at.center());
    viewer_pass(&ctx, v, press);
    let (_, _, out) = viewer_pass(&ctx, v, release);
    assert!(launched(&out), "{out:?}");
    let (_, text, _) = viewer_pass(&ctx, v, vec![]);
    assert!(!text.contains("Open the app"), "offered once: {text}");
    // A restore: the same.
    let mut v = viewer_of(APP_DB, parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
    v.set_device("Pixel 9", DeviceKind::Research);
    viewer_pass(&ctx, &mut v, vec![]);
    let (_dir, local) = sample();
    assert!(v.database_copied(APP_DB, local));
    v.database_mut().unwrap().settle();
    let record = db_backup(1_797_589_800, &[DbPart::Main]);
    let mut out = vec![];
    v.restore_now(&record, &mut out);
    let request = tools(&out)
        .iter()
        .find_map(|c| match c {
            ToolCommand::RestoreDatabase { request, .. } => Some(*request),
            _ => None,
        })
        .expect("RestoreDatabase sent");
    assert!(v.database_save_update(&db_saved(request, false)));
    let (_, text, _) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(text.contains("was not restarted"), "{text}");
    let at = viewer_place(&ctx, &mut v, "Open the app");
    let [press, release] = click_at(at.center());
    viewer_pass(&ctx, &mut v, press);
    let (_, _, out) = viewer_pass(&ctx, &mut v, release);
    assert!(launched(&out), "{out:?}");
}

#[test]
fn save_failure_shows_its_details_and_the_open_dialog_holds_the_copy() {
    let ctx = Context::default();
    let (_dirs, mut db) = ready_with(2, clean_prep());
    // While the dialog shows, Undo, Discard and the switch leave the
    // copy alone (the check is of the copy as it is).
    assert_eq!(
        db.undo_ready(),
        Err(super::savedlg::CLOSE_SAVE_DIALOG.to_owned())
    );
    db.set_foreign_keys(true);
    assert!(!db.foreign_keys(), "the switch waits");
    db.discard();
    assert!(db.edit_state().is_editing(), "nothing discarded");
    // A failure shows the core's cause too, as small plain text.
    let req = sent_save(&ctx, &mut db);
    db.save_update(&ToolUpdate::DatabaseSaveFailed {
        path: APP_DB.into(),
        request: req.request,
        error: aemu_core::UserError {
            title: "Couldn't save a.db".into(),
            next_step: String::new(),
            details: "The database couldn't be checked after the write: disk I/O\u{1b}[31m".into(),
        },
        outcome: DbSaveOutcome::Untouched,
    });
    let (text, _) = settled_pass(&ctx, &mut db);
    assert!(
        text.contains("The database couldn't be checked after the write: disk I/O"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text}");
    // A failed restore lists the backups again (the state from before
    // is the newest one now).
    let mut v = viewer_of(APP_DB, parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
    v.set_device("Pixel 9", DeviceKind::Research);
    viewer_pass(&ctx, &mut v, vec![]);
    let (_dir, local) = sample();
    assert!(v.database_copied(APP_DB, local));
    v.database_mut().unwrap().settle();
    let mut out = vec![];
    v.open_restore(&mut out);
    v.restore_now(&db_backup(1_797_589_800, &[DbPart::Main]), &mut out);
    let request = tools(&out)
        .iter()
        .find_map(|c| match c {
            ToolCommand::RestoreDatabase { request, .. } => Some(*request),
            _ => None,
        })
        .expect("RestoreDatabase sent");
    assert!(v.database_save_update(&ToolUpdate::DatabaseSaveFailed {
        path: APP_DB.into(),
        request,
        error: aemu_core::UserError {
            title: "Couldn't restore a.db".into(),
            next_step: aemu_core::RESTORE_NOT_UNDONE.into(),
            details: String::new(),
        },
        outcome: DbSaveOutcome::RestoreFailed,
    }));
    let (_, _, out) = viewer_pass(&ctx, &mut v, vec![]);
    assert!(
        tools(&out)
            .iter()
            .any(|c| matches!(c, ToolCommand::ListBackups { path } if path == APP_DB)),
        "{out:?}"
    );
}

#[test]
fn hiding_the_saving_dialog_keeps_the_save_gated() {
    use crate::panels::viewer::save::{AfterEdits, EditSave, EditsState};
    let ctx = Context::default();
    let (_dirs, mut t, req) = saving_tools(&ctx);
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    let (text, _) = settled_pass(&ctx, db);
    assert!(
        text.contains("is stopped while the database is written"),
        "{text}"
    );
    // Hide closes the dialog only.
    click_text_out(&ctx, db, "Hide");
    let (text, _) = settled_pass(&ctx, db);
    assert!(
        !text.contains("is stopped while the database is written"),
        "the dialog is hidden: {text}"
    );
    assert!(
        text.contains("Saving… (the answer will show here)"),
        "{text}"
    );
    assert!(db.is_saving());
    assert_eq!(db.writing_request(), Some(req.request));
    assert!(db.undo_ready().is_err(), "the copy stays as it is");
    // Every gate still sees the save.
    let v = t.files.viewer.as_mut().unwrap();
    assert!(v.back_blocked(), "Back stays off");
    assert_eq!(v.edit_save(), EditSave::Saving, "the quit waits");
    assert!(v.db_writing());
    t.files.close_viewer();
    assert!(t.files.viewer.is_some());
    assert!(t.files.ask_edits(AfterEdits::CloseWindow));
    assert_eq!(
        t.files.edits_prompt.as_ref().map(|p| p.state.clone()),
        Some(EditsState::Saving(req.request)),
        "the close waits"
    );
    t.files.edits_prompt = None;
    // The answer is said as a notice, and the view shows it too.
    t.notice = None;
    t.apply(db_saved(req.request, true));
    let n = t.notice.as_ref().expect("a notice");
    assert!(
        n.title.contains("a.db was written on the device"),
        "{}",
        n.title
    );
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    assert!(matches!(db.save_stage(), Some(SaveStage::Done(_))));
    let (text, _) = settled_pass(&ctx, db);
    assert!(text.contains("was not restarted"), "{text}");
    assert!(!text.contains("the answer will show here"), "{text}");
}

#[test]
fn filter_typing_waits_before_reading() {
    let (_dir, mut db) = opened();
    db.select(index_of(&db, "notes"));
    db.settle();
    let rows_sent = |db: &DbPane| {
        db.sent
            .iter()
            .filter(|r| matches!(r, DbRequest::Rows { .. }))
            .count()
    };
    let before = rows_sent(&db);
    let t0 = std::time::Instant::now();
    // Three keystrokes in quick succession: nothing is read yet.
    for (i, at) in [0u64, 100, 200].into_iter().enumerate() {
        db.rows.filters[1] = (FilterOp::Contains, "note"[..=i].to_owned());
        let now = t0 + Duration::from_millis(at);
        db.filter_edited(now);
        assert!(db.send_due_filter(now).is_some(), "still waiting");
    }
    assert_eq!(rows_sent(&db), before);
    // Once typing rests, one read with the last text.
    let later = t0 + Duration::from_millis(200) + FILTER_DEBOUNCE;
    assert!(db.send_due_filter(later).is_none());
    assert_eq!(rows_sent(&db), before + 1);
    let q = last_rows(&db).unwrap();
    assert_eq!(q.filters[0].value, "not");
    assert_eq!(q.offset, 0);
    assert!(db.send_due_filter(later).is_none());
    assert_eq!(rows_sent(&db), before + 1, "sent once");
}

#[test]
fn a_pager_click_during_the_filter_pause_starts_at_the_first_page() {
    let (_dir, mut db) = opened();
    db.select(index_of(&db, "notes"));
    db.settle();
    db.next_page();
    db.settle();
    assert_eq!(db.page(), 1);
    db.rows.filters[1] = (FilterOp::Contains, "note".into());
    db.filter_edited(std::time::Instant::now());
    // Next within the pause reads the new filter's first page.
    db.next_page();
    let q = last_rows(&db).unwrap();
    assert_eq!(q.offset, 0);
    assert_eq!(q.filters[0].value, "note");
}

/// The Files tab of device "d" with `APP_DB` open on "Pixel 9" in edit
/// mode with `changes` unsaved changes: the folders kept and the tab.
fn editing_tools(changes: usize) -> (Vec<tempfile::TempDir>, crate::panels::Tools) {
    let (dir, local) = sample();
    let mut t = crate::panels::Tools::default();
    let mut out = vec![];
    t.files.open_found("d", APP_DB, &mut out);
    t.files
        .viewer_content(parts(APP_DB, SAMPLE, false, SAMPLE.len() as u64));
    let v = t.files.viewer.as_mut().unwrap();
    v.settle();
    v.set_device("Pixel 9", DeviceKind::Research);
    t.apply(ToolUpdate::DatabaseCopy {
        remote: APP_DB.into(),
        local,
    });
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.start_edit();
    db.answer_edit(true);
    let EditState::Copying { request } = *db.edit_state() else {
        panic!()
    };
    let (work, copy) = edit_copy_of(request, APP_DB);
    t.apply(ToolUpdate::DatabaseEditCopy(Box::new(copy)));
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    db.settle();
    db.fill_changes_for_test(changes);
    (vec![dir, work], t)
}

/// A device that stops by itself keeps a Database view's unsaved changes,
/// as the text editor keeps its edits (owner decision 2026-12-21): the
/// edit copy and its Changes list stay, Save is off with its reason as
/// small text, and Save works again once the device runs.
#[test]
fn a_device_stop_keeps_unsaved_database_changes_with_save_off() {
    let ctx = Context::default();
    assert_eq!(
        super::savedlg::DEVICE_DOWN,
        "The device stopped. Start it again to save."
    );
    let (_dirs, mut t) = editing_tools(2);
    let work = {
        let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
        let EditState::Editing(copy) = db.edit_state() else {
            panic!()
        };
        copy.paths.work.clone()
    };
    // Every frame the device stays down.
    t.files.device_stopped();
    t.files.device_stopped();
    let v = t.files.viewer.as_mut().expect("the view stays");
    assert!(v.is_device_down());
    let (_, text, out) = viewer_pass(&ctx, v, vec![]);
    assert!(text.contains(super::savedlg::DEVICE_DOWN), "{text}");
    assert!(
        !out.iter().any(|c| matches!(
            c,
            Command::Tool {
                cmd: ToolCommand::CloseDatabase(_),
                ..
            }
        )),
        "the edit copy stays: {out:?}"
    );
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    assert_eq!(db.unsaved_changes(), 2, "the Changes list stays");
    assert!(db.edit_state().is_editing());
    assert_eq!(db.save_ready(), Err(super::savedlg::DEVICE_DOWN.to_owned()));
    // Running again: Save is back (the core checks the owner, the uid and
    // the hash again when it saves).
    t.files.device_running();
    let v = t.files.viewer.as_mut().unwrap();
    let (_, text, _) = viewer_pass(&ctx, v, vec![]);
    assert!(!text.contains(super::savedlg::DEVICE_DOWN), "{text}");
    let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
    assert_eq!(db.save_ready(), Ok(()));
    let EditState::Editing(copy) = db.edit_state() else {
        panic!()
    };
    assert_eq!(copy.paths.work, work, "the same edit copy");
    // Without unsaved changes the view goes with the device, as before.
    let (_dirs, mut t) = editing_tools(0);
    t.files.device_stopped();
    assert!(t.files.viewer.is_none());
}

mod close_prompts {
    use super::*;
    use crate::panels::viewer::save::AfterEdits;
    use crate::panels::workspace::PromptChoice;

    /// Fix round 1, I-2 (owner: "closing still asks"): Back asks before a
    /// Database view's unsaved edit-copy changes are dropped, with the text
    /// editor's prompt; Discard drops them, Cancel keeps them.
    #[test]
    fn back_asks_before_dropping_unsaved_database_changes() {
        let (_dirs, mut t) = editing_tools(2);
        t.files.close_viewer();
        assert!(t.files.viewer.is_some(), "the view stays while asked");
        let p = t.files.edits_prompt.as_ref().expect("asked");
        assert_eq!(p.then, AfterEdits::CloseFile);
        assert!(p.database);
        assert_eq!(p.blocked, None, "Save can be used while the device runs");
        let mut out = vec![];
        assert_eq!(
            t.files.edits_choice("d", PromptChoice::Cancel, &mut out),
            None
        );
        assert!(t.files.viewer.is_some());
        assert_eq!(
            t.files
                .viewer
                .as_mut()
                .unwrap()
                .database_mut()
                .unwrap()
                .unsaved_changes(),
            2
        );
        t.files.close_viewer();
        t.files.edits_choice("d", PromptChoice::Discard, &mut out);
        assert!(t.files.viewer.is_none(), "Discard drops them");
    }

    /// Opening another file asks first, and opens it after Discard.
    #[test]
    fn opening_another_file_asks_about_unsaved_database_changes() {
        let (_dirs, mut t) = editing_tools(1);
        let mut out = vec![];
        t.files.open_found("d", "/sdcard/b.txt", &mut out);
        let p = t.files.edits_prompt.as_ref().expect("asked");
        assert_eq!(p.then, AfterEdits::Open("/sdcard/b.txt".into()));
        assert!(t.files.viewer.as_ref().unwrap().db_unsaved());
        t.files.edits_choice("d", PromptChoice::Discard, &mut out);
        assert_eq!(t.files.viewer.as_ref().unwrap().path(), "/sdcard/b.txt");
    }

    /// The window's close and the quit see the changes too: the window asks
    /// (CloseWindow), the quit's list names the file, and the quit's wait
    /// counts them as not saved until they are.
    #[test]
    fn window_close_and_quit_see_unsaved_database_changes() {
        let (_dirs, mut t) = editing_tools(3);
        assert_eq!(t.files.unsaved_edit().as_deref(), Some("a.db"));
        assert!(t.files.ask_edits(AfterEdits::CloseWindow));
        assert_eq!(
            t.files.edits_prompt.as_ref().unwrap().then,
            AfterEdits::CloseWindow
        );
        assert_eq!(
            t.files.viewer.as_ref().unwrap().edit_save(),
            crate::panels::viewer::save::EditSave::Failed,
            "the quit doesn't go on by itself"
        );
    }

    /// While the device is down the prompt's Save is off with the stop's
    /// reason as small text; once it runs, Save opens the database's own Save
    /// flow (the copy is prepared, then its confirm shows) and the prompt
    /// closes (close again once it is saved).
    #[test]
    fn the_prompt_s_save_is_off_while_the_device_is_down() {
        let (_dirs, mut t) = editing_tools(2);
        t.files.device_stopped();
        t.files.close_viewer();
        let p = t.files.edits_prompt.clone().expect("asked");
        assert_eq!(p.blocked.as_deref(), Some(super::savedlg::DEVICE_DOWN));
        let mut out = vec![];
        assert_eq!(
            t.files.edits_choice("d", PromptChoice::Save, &mut out),
            None
        );
        assert!(t.files.edits_prompt.is_some(), "nothing saved while down");
        assert!(!t.files.viewer.as_ref().unwrap().is_saving());
        t.files.edits_choice("d", PromptChoice::Cancel, &mut out);
        t.files.device_running();
        t.files.close_viewer();
        assert_eq!(t.files.edits_prompt.as_ref().unwrap().blocked, None);
        t.files.edits_choice("d", PromptChoice::Save, &mut out);
        assert!(t.files.edits_prompt.is_none(), "the prompt hands over");
        let v = t.files.viewer.as_ref().expect("the view stays");
        assert!(v.is_saving(), "the database's Save flow started");
        assert!(v.db_unsaved());
    }

    /// Fix round 2, item 4: the quit's Save of a Database view, as the
    /// window runs it (`DeviceWindow::save_edit_now`: the prompt asked with
    /// nothing waiting, then its Save). The database's own Save flow starts
    /// and the quit waits while the copy is made ready; once the confirm
    /// shows (the user's click, never the quit's), the quit hears "not
    /// saved" and stops with its note (`QuitGate::feed_edits`), and the
    /// changes stay.
    #[test]
    fn the_quit_s_save_hands_a_database_view_to_its_save_dialog() {
        use crate::panels::viewer::save::EditSave;
        let (_dirs, mut t) = editing_tools(2);
        assert_eq!(t.files.unsaved_edit().as_deref(), Some("a.db"));
        let mut out = vec![];
        assert!(t.files.ask_edits(AfterEdits::Nothing));
        t.files.edits_choice("d", PromptChoice::Save, &mut out);
        assert!(t.files.edits_prompt.is_none(), "handed over");
        let v = t.files.viewer.as_mut().unwrap();
        assert_eq!(v.edit_save(), EditSave::Saving, "the quit waits");
        let db = v.database_mut().unwrap();
        db.prepared(Ok(clean_prep()));
        assert!(
            matches!(db.save_stage(), Some(SaveStage::Ready(_))),
            "the confirm shows"
        );
        let v = t.files.viewer.as_ref().unwrap();
        assert_eq!(
            v.edit_save(),
            EditSave::Failed,
            "the quit stops and says why"
        );
        assert!(v.db_unsaved(), "nothing dropped");
    }

    /// Fix round 3: Save in the prompt before a library Stop (Restart,
    /// Delete, or a close) hands over to the database's Save flow and keeps
    /// what was asked for: it goes on once the changes are saved, and is
    /// dropped when the Save is cancelled (nothing runs by surprise later).
    #[test]
    fn a_held_action_goes_on_after_the_database_save() {
        use crate::panels::viewer::save::DeviceAction;
        let stop = AfterEdits::Device(DeviceAction::Stop);
        let (_dirs, mut t) = editing_tools(2);
        let mut out = vec![];
        assert!(t.files.ask_edits(stop.clone()));
        t.files.edits_choice("d", PromptChoice::Save, &mut out);
        assert!(t.files.edits_prompt.is_none(), "handed over");
        assert_eq!(t.files.take_edits_done("d", &mut out), None, "still saving");
        let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
        db.prepared(Ok(clean_prep()));
        assert_eq!(
            t.files.take_edits_done("d", &mut out),
            None,
            "the confirm waits"
        );
        // Saved: the Stop goes on.
        let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
        db.saved_for_test();
        assert_eq!(t.files.take_edits_done("d", &mut out), Some(stop.clone()));
        assert_eq!(t.files.take_edits_done("d", &mut out), None, "once");
        // The Save dialog closed without saving: the Stop is dropped.
        let (_dirs, mut t) = editing_tools(2);
        assert!(t.files.ask_edits(stop));
        t.files.edits_choice("d", PromptChoice::Save, &mut out);
        let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
        db.prepared(Ok(clean_prep()));
        db.close_save();
        assert_eq!(t.files.take_edits_done("d", &mut out), None);
        let db = t.files.viewer.as_mut().unwrap().database_mut().unwrap();
        db.saved_for_test();
        assert_eq!(t.files.take_edits_done("d", &mut out), None, "never later");
    }
}
