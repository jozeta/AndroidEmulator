//! The Files tab's status bar: how many items the folder shows, what is
//! selected (with the size of the selected files) and how the device reads
//! the folder (root, the shell user, or an app through `run-as`).

use crate::model::format_bytes;
use aemu_core::{AccessKind, DeviceKind, FileEntry, FileKind, access_kind};

/// "N items" for the rows shown; "N of T items" while the name filter
/// hides some of the folder's `total`.
pub fn items_text(shown: usize, total: usize) -> String {
    let noun = |n: usize| if n == 1 { "item" } else { "items" };
    if shown == total {
        format!("{shown} {}", noun(shown))
    } else {
        format!("{shown} of {total} {}", noun(total))
    }
}

/// "M selected, X MB" for the selected entries: the size counts files only,
/// and with no file of a known size it is "M selected" alone. Nothing for
/// no selection.
pub fn selection_text(selected: &[&FileEntry]) -> Option<String> {
    if selected.is_empty() {
        return None;
    }
    let sizes: Vec<u64> = selected
        .iter()
        .filter(|e| e.kind == FileKind::File)
        .filter_map(|e| e.size)
        .collect();
    let n = selected.len();
    Some(if sizes.is_empty() {
        format!("{n} selected")
    } else {
        let total = sizes.iter().fold(0u64, |a, b| a.saturating_add(*b));
        format!("{n} selected, {}", format_bytes(total))
    })
}

/// How the device reads `folder`: root on a Research device, else the app
/// through `run-as` inside an app's data folder, else the shell user. The
/// package is plain text.
pub fn access_text(device: DeviceKind, folder: &str) -> String {
    match access_kind(device == DeviceKind::Research, folder) {
        AccessKind::Root => "Read as root".to_owned(),
        AccessKind::Shell => "Read as the shell user".to_owned(),
        AccessKind::RunAs(package) => format!(
            "Read as {} (run-as)",
            aemu_core::sanitize_line(&package, false)
        ),
    }
}

/// The status bar's parts in order: items, the selection (if any) and the
/// access.
pub fn parts(
    shown: usize,
    total: usize,
    selected: &[&FileEntry],
    device: DeviceKind,
    folder: &str,
) -> Vec<String> {
    let mut out = vec![items_text(shown, total)];
    out.extend(selection_text(selected));
    out.push(access_text(device, folder));
    out
}

/// Draws the status bar: one line of small muted text, cut at the edge.
pub fn bar(ui: &mut egui::Ui, parts: &[String]) {
    let color = crate::theme::palette_of(ui).muted;
    ui.add(
        egui::Label::new(
            egui::RichText::new(parts.join("  ·  "))
                .small()
                .color(color),
        )
        .truncate(),
    );
}
