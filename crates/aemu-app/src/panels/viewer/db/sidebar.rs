//! The sidebar: Tables, Views, Indexes and Triggers, each item one plain
//! line (its exact name, with direction overrides and other invisible
//! characters written out as `\u{202e}`); a stored table's row count beside it (or a Count button for a large
//! file, decision 14); under the selected item, why it can't be edited, as
//! small text. A count that failed says why under its table.

use super::{DbPane, small};
use crate::widgets::muted;
use aemu_core::sqlite::{Editable, ObjectKind};
use aemu_core::{escape_invisible, sanitize_line};
use egui::{Button, RichText, ScrollArea, Ui, vec2};

/// Characters of a name shown in the sidebar.
const NAME_CHARS: usize = 60;

/// The groups, in order, with the kinds each holds.
const GROUPS: [(&str, &[ObjectKind]); 4] = [
    (
        "Tables",
        &[
            ObjectKind::Table,
            ObjectKind::WithoutRowid,
            ObjectKind::Virtual,
        ],
    ),
    ("Views", &[ObjectKind::View]),
    ("Indexes", &[ObjectKind::Index]),
    ("Triggers", &[ObjectKind::Trigger]),
];

/// What a click in the sidebar asks for.
enum Clicked {
    Select(usize),
    Count(usize),
}

pub(super) fn show(db: &mut DbPane, ui: &mut Ui, id: &str) {
    let Some(schema) = db.schema.as_ref() else {
        ui.horizontal(|ui| {
            ui.spinner();
            muted(ui, "Reading the tables…");
        });
        return;
    };
    if schema.is_empty() {
        muted(ui, "No tables");
        return;
    }
    let width = ui.available_width();
    let row_height = ui.spacing().interact_size.y;
    let mut clicked = None;
    ScrollArea::vertical()
        .id_salt(("db-sidebar", id))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for (title, kinds) in GROUPS {
                let items: Vec<usize> = schema
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| kinds.contains(&o.kind))
                    .map(|(i, _)| i)
                    .collect();
                if items.is_empty() {
                    continue;
                }
                ui.label(RichText::new(title).strong());
                for i in items {
                    let Some(obj) = schema.get(i) else { continue };
                    let selected = db.selected == Some(i);
                    // The exact name, with any invisible character written
                    // out: two names never look the same here.
                    let mut name = sanitize_line(&escape_invisible(&obj.raw, NAME_CHARS), false);
                    if obj.raw.chars().nth(NAME_CHARS).is_some() {
                        name.push('…');
                    }
                    let is_table = super::counts_rows(obj.kind);
                    let (count, why) = if is_table {
                        db.count_text(i)
                    } else {
                        (String::new(), None)
                    };
                    let offer_count = is_table
                        && count.is_empty()
                        && !db.count_wait.values().any(|r| *r == obj.raw);
                    ui.horizontal(|ui| {
                        let room = if offer_count { width - 60.0 } else { width };
                        let button = Button::selectable(selected, name)
                            .right_text(RichText::new(count).weak())
                            .truncate()
                            .min_size(vec2(room.max(40.0), row_height));
                        if ui.add(button).clicked() {
                            clicked = Some(Clicked::Select(i));
                        }
                        if offer_count && ui.small_button("Count").clicked() {
                            clicked = Some(Clicked::Count(i));
                        }
                    });
                    if let Some(why) = why {
                        small(ui, &why);
                    }
                    if selected && let Editable::ReadOnly(reason) = &obj.edit {
                        small(ui, &sanitize_line(reason, false));
                    }
                }
                ui.add_space(4.0);
            }
        });
    match clicked {
        Some(Clicked::Select(i)) => db.select(i),
        Some(Clicked::Count(i)) => db.count(i),
        None => {}
    }
}
