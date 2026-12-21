//! The SQL tab: one statement, Run and Stop; while browsing it only reads
//! ([`READ_ONLY_NOTE`]: the worker refuses writes). The result shows in
//! the grid, with Export CSV.

use super::rows::Grid;
use super::{DbPane, READ_ONLY_NOTE, small};
use crate::widgets::muted;
use aemu_core::Command;
use aemu_core::sqlite::{MAX_QUERY_ROWS, MAX_SQL_LEN};
use egui::{Button, Key, Rect, Sense, TextEdit, Ui, UiBuilder, pos2};

/// Said in the SQL tab while editing.
pub const EDIT_NOTE: &str = "Runs on the edit copy, one statement at a time. A statement that writes is a change: it shows in the change count and is written to the device only when you save.";

/// "3 rows", or the cap that stopped it.
fn rows_line(shown: usize, truncated: bool) -> String {
    match (shown, truncated) {
        (n, true) => {
            format!("{n} rows (stopped at a limit: at most {MAX_QUERY_ROWS} rows and 32 MiB)")
        }
        (1, false) => "1 row".into(),
        (n, false) => format!("{n} rows"),
    }
}

pub(super) fn show(db: &mut DbPane, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
    let running = db.query_running();
    let mut run = false;
    let mut stop = false;
    ui.horizontal(|ui| {
        let width = (ui.available_width() - 120.0).max(80.0);
        let edit = ui.add(
            TextEdit::singleline(&mut db.sql_text)
                .hint_text("SELECT * FROM …")
                .char_limit(MAX_SQL_LEN)
                .desired_width(width),
        );
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        let can_run = !db.sql_text.trim().is_empty();
        run = ui
            .add_enabled(can_run && !running, Button::new("Run"))
            .clicked()
            || (enter && can_run && !running);
        stop = ui.add_enabled(running, Button::new("Stop")).clicked();
    });
    let editing = db.edit.is_editing();
    if running && db.search.waiting().is_some() {
        // Stop doesn't interrupt: the running statement may be the search.
        small(ui, super::search::SQL_STOP_WAITS);
    } else if running {
        small(ui, "A statement is running.");
    } else if db.sql_text.trim().is_empty() && editing {
        small(ui, "Type a statement to run it.");
    } else if db.sql_text.trim().is_empty() {
        small(ui, "Type a SELECT statement to run it.");
    }
    small(ui, if editing { EDIT_NOTE } else { READ_ONLY_NOTE });
    if let Some(note) = &db.sql_note {
        muted(ui, note);
    }
    if run {
        db.run_sql();
    }
    if stop {
        db.stop();
    }
    if let Some(e) = &db.error {
        super::error_line(ui, e);
    }
    let Some(result) = db.sql_result.as_ref() else {
        if db.sql_wait.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Running the query…");
            });
        }
        return;
    };
    if result.columns.is_empty() {
        muted(ui, "No columns");
        return;
    }
    let bar = ui.spacing().interact_size.y * 3.0 + 12.0;
    let full = ui.available_rect_before_wrap();
    let grid_rect = Rect::from_min_max(
        full.min,
        pos2(full.max.x, (full.max.y - bar).max(full.min.y + 40.0)),
    );
    let bar_rect = Rect::from_min_max(pos2(full.min.x, grid_rect.max.y + 4.0), full.max);
    let mut grid_ui = ui.new_child(UiBuilder::new().max_rect(grid_rect));
    let grid = Grid {
        id,
        salt: format!("query-{}", result.columns.len()),
        result,
        first_row: None,
        sort: None,
        scroll_top: std::mem::take(&mut db.scroll_top),
        raw_columns: None,
        filters: None,
    };
    let shown = grid.show(&mut grid_ui, &mut db.nav);
    #[cfg(test)]
    {
        db.last_table = Some(shown.table);
    }
    #[cfg(not(test))]
    let _ = shown;
    let line = rows_line(result.rows.len(), result.truncated);
    let mut bar_ui = ui.new_child(UiBuilder::new().max_rect(bar_rect));
    muted(&mut bar_ui, line);
    db.export_csv(&mut bar_ui, id, out);
    ui.allocate_rect(full, Sense::hover());
}
