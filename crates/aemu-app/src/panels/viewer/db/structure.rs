//! The Structure tab: the selected table's columns, indexes, foreign keys
//! and triggers as four small tables, and its `CREATE` statement read-only
//! in the editor widget (control and direction characters drawn visibly).
//! Every name and default is plain text from `aemu-sqlite`, drawn as one
//! line each.

use super::{DbPane, small};
use crate::panels::editor::TextEditor;
use crate::panels::highlight::Lang;
use crate::widgets::{muted, truncate};
use aemu_core::sqlite::TableStructure;
use aemu_core::{Highlighter, sanitize_line};
use egui::{Grid, Id, Label, RichText, ScrollArea, Ui, vec2};

/// Characters of a name or default in a cell.
const CELL_CHARS: usize = 80;
/// The height the CREATE statement's editor gets.
const CREATE_HEIGHT: f32 = 220.0;

fn plain(text: &str) -> String {
    sanitize_line(&truncate(text, CELL_CHARS), false)
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "" }
}

/// One small table: a bold header row, then the rows, each cell one line.
fn small_table(ui: &mut Ui, id: Id, title: &str, header: &[&str], rows: &[Vec<String>]) {
    ui.label(RichText::new(title).strong());
    if rows.is_empty() {
        small(ui, "None");
        return;
    }
    Grid::new(id)
        .striped(true)
        .num_columns(header.len())
        .show(ui, |ui| {
            for h in header {
                ui.label(RichText::new(*h).small().strong());
            }
            ui.end_row();
            for row in rows {
                for cell in row {
                    ui.add(Label::new(cell.as_str()).truncate());
                }
                ui.end_row();
            }
        });
    ui.add_space(6.0);
}

pub(super) fn show(db: &mut DbPane, ui: &mut Ui, id: &str) {
    let Some(target) = db.target_raw() else {
        muted(ui, "Pick a table or view.");
        return;
    };
    let shown = match &db.structure {
        Some((raw, answer)) if *raw == target => answer,
        _ => {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Reading the structure…");
            });
            return;
        }
    };
    let s = match shown {
        Ok(s) => s,
        Err(e) => {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.add(Label::new(RichText::new(sanitize_line(e, false)).color(color)).wrap());
            return;
        }
    };
    ScrollArea::vertical()
        .id_salt(("db-structure", id))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            tables(ui, id, s);
            ui.label(RichText::new("CREATE statement").strong());
            let editor = match &mut db.create_view {
                Some((text, ed)) if *text == s.create_sql => ed,
                slot => {
                    let ed = TextEditor::new(s.create_sql.clone(), Lang::Sql, true);
                    &mut slot.insert((s.create_sql.clone(), ed)).1
                }
            };
            let width = ui.available_width();
            ui.allocate_ui(vec2(width, CREATE_HEIGHT), |ui| {
                editor.show(ui, Id::unique(("db-create", id)), &Highlighter::empty());
            });
        });
}

fn tables(ui: &mut Ui, id: &str, s: &TableStructure) {
    let columns: Vec<Vec<String>> = s
        .columns
        .iter()
        .map(|c| {
            vec![
                plain(&c.name),
                plain(&c.decl_type),
                yes(c.not_null).into(),
                c.default.as_deref().map(plain).unwrap_or_default(),
                if c.pk > 0 {
                    c.pk.to_string()
                } else {
                    String::new()
                },
            ]
        })
        .collect();
    small_table(
        ui,
        Id::unique(("db-st-columns", id)),
        "Columns",
        &["Name", "Type", "Not null", "Default", "Primary key"],
        &columns,
    );
    let indexes: Vec<Vec<String>> = s
        .indexes
        .iter()
        .map(|i| {
            vec![
                plain(&i.name),
                yes(i.unique).into(),
                plain(&i.columns.join(", ")),
            ]
        })
        .collect();
    small_table(
        ui,
        Id::unique(("db-st-indexes", id)),
        "Indexes",
        &["Name", "Unique", "Columns"],
        &indexes,
    );
    let keys: Vec<Vec<String>> = s
        .foreign_keys
        .iter()
        .map(|k| {
            vec![
                plain(&k.from),
                plain(&k.table),
                plain(&k.to),
                plain(&k.on_update),
                plain(&k.on_delete),
            ]
        })
        .collect();
    small_table(
        ui,
        Id::unique(("db-st-keys", id)),
        "Foreign keys",
        &["From", "Table", "To", "On update", "On delete"],
        &keys,
    );
    let triggers: Vec<Vec<String>> = s.triggers.iter().map(|t| vec![plain(t)]).collect();
    small_table(
        ui,
        Id::unique(("db-st-triggers", id)),
        "Triggers",
        &["Name"],
        &triggers,
    );
}
