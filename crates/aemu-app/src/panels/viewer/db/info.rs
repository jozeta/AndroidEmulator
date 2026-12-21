//! The Info tab: the database header's facts and the copy's size, and
//! "Run quick check" with its answer (`ok`, or the problems as plain
//! lines).

use super::{DbPane, group_digits, small};
use crate::widgets::muted;
use aemu_core::sanitize_line;
use aemu_core::sqlite::DbInfo;
use egui::{Button, Grid, Label, RichText, ScrollArea, Ui};

/// `bytes` as "12 288 bytes (0.01 MiB)".
pub fn size_text(bytes: u64) -> String {
    format!(
        "{} bytes ({:.2} MiB)",
        group_digits(bytes),
        bytes as f64 / (1024.0 * 1024.0)
    )
}

fn facts(info: &DbInfo) -> [(&'static str, String); 7] {
    [
        (
            "Page size",
            format!("{} bytes", group_digits(info.page_size)),
        ),
        ("Page count", group_digits(info.page_count)),
        ("File size", size_text(info.file_size)),
        ("Encoding", sanitize_line(&info.encoding, false)),
        ("user_version", info.user_version.to_string()),
        ("application_id", info.application_id.to_string()),
        ("Journal mode", sanitize_line(&info.journal_mode, false)),
    ]
}

pub(super) fn show(db: &mut DbPane, ui: &mut Ui) {
    let mut check = false;
    ScrollArea::vertical()
        .id_salt("db-info")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            match &db.info {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        muted(ui, "Reading the database's facts…");
                    });
                }
                Some(Err(e)) => {
                    let color = crate::theme::palette_of(ui).bad_text;
                    ui.add(Label::new(RichText::new(sanitize_line(e, false)).color(color)).wrap());
                }
                Some(Ok(info)) => {
                    Grid::new("db-info-grid").striped(true).show(ui, |ui| {
                        for (name, value) in facts(info) {
                            ui.label(RichText::new(name).strong());
                            ui.label(value);
                            ui.end_row();
                        }
                    });
                    small(
                        ui,
                        "Read from the private copy; the file size is its main file's.",
                    );
                }
            }
            ui.add_space(8.0);
            let running = db.check_wait.is_some();
            ui.horizontal(|ui| {
                check = ui
                    .add_enabled(!running, Button::new("Run quick check"))
                    .clicked();
                if running {
                    ui.spinner();
                }
            });
            if running {
                small(ui, "Checking the copy (up to two minutes)…");
            }
            match &db.check {
                None => {}
                Some(Err(e)) => small(ui, &sanitize_line(e, false)),
                Some(Ok(c)) if c.ok => {
                    ui.label("ok");
                }
                Some(Ok(c)) => {
                    let color = crate::theme::palette_of(ui).bad_text;
                    for p in &c.problems {
                        ui.add(
                            Label::new(RichText::new(sanitize_line(p, false)).color(color)).wrap(),
                        );
                    }
                    for t in &c.unchecked {
                        small(
                            ui,
                            &format!("Not checked here: {}", sanitize_line(t, false)),
                        );
                    }
                }
            }
        });
    if check {
        db.quick_check();
    }
}
