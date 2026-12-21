//! The third-party license notices that ship inside the app, shown from
//! About → "Third-party licenses…". The text is `THIRD_PARTY_NOTICES.txt` at
//! the repository root, generated from `docs/third-party-crates.txt` and the
//! crates' own license files (see `generate.rs`); it is embedded so it travels
//! inside the binary.

use std::sync::OnceLock;

/// The whole notices file.
pub const NOTICES: &str = include_str!("../../../THIRD_PARTY_NOTICES.txt");

/// Longest line shown; longer ones continue on the next row.
const SHOWN_WIDTH: usize = 100;

/// The notices as rows of at most [`SHOWN_WIDTH`] characters, broken at a
/// space where there is one. Made once; the text is about 1 MiB, so the
/// view draws only the rows in sight.
fn rows() -> &'static [&'static str] {
    static ROWS: OnceLock<Vec<&'static str>> = OnceLock::new();
    ROWS.get_or_init(|| NOTICES.lines().flat_map(split_row).collect())
}

/// One line cut into rows of at most [`SHOWN_WIDTH`] characters.
fn split_row(mut line: &str) -> Vec<&str> {
    let mut rows = Vec::new();
    loop {
        let Some((cut, _)) = line.char_indices().nth(SHOWN_WIDTH) else {
            rows.push(line);
            return rows;
        };
        let at = line[..cut]
            .rfind(' ')
            .filter(|&i| i > 0)
            .map_or(cut, |i| i + 1);
        rows.push(&line[..at]);
        line = &line[at..];
    }
}

/// The notices in a scrolling, selectable, monospace view `height` high.
pub fn show(ui: &mut egui::Ui, height: f32) {
    let p = crate::theme::palette_of(ui);
    egui::Frame::new()
        .fill(p.code)
        .corner_radius(egui::CornerRadius::same(9))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            let rows = rows();
            let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
            // Rows touch, so the row height `show_rows` counts is exact.
            ui.spacing_mut().item_spacing.y = 0.0;
            egui::ScrollArea::both()
                .id_salt("third-party-notices")
                .max_height(height)
                .auto_shrink([false, false])
                .show_rows(ui, row_height, rows.len(), |ui, range| {
                    for row in &rows[range] {
                        // An empty row still takes its height.
                        let text = if row.is_empty() { " " } else { row };
                        ui.add(
                            egui::Label::new(egui::RichText::new(text).monospace())
                                .selectable(true)
                                .extend(),
                        );
                    }
                });
        });
}

#[cfg(test)]
mod generate;

#[cfg(test)]
mod tests {
    use super::*;

    /// The crate list the notices are made from.
    const CRATE_LIST: &str = include_str!("../../../docs/third-party-crates.txt");

    /// Each listed crate as "name vX.Y.Z".
    fn listed_crates() -> Vec<String> {
        CRATE_LIST
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let head = l.split(" | ").next().unwrap_or(l);
                head.trim_end_matches(" (proc-macro)").trim().to_string()
            })
            .collect()
    }

    /// Long lines become rows of at most the shown width, cut after a space
    /// where there is one, and nothing is lost.
    #[test]
    fn long_lines_are_cut_into_rows_without_losing_text() {
        let line = format!("{} {}", "a".repeat(80), "b".repeat(150));
        let cut = split_row(&line);
        assert_eq!(cut.concat(), line);
        assert_eq!(cut[0], format!("{} ", "a".repeat(80)));
        assert!(cut.iter().all(|r| r.chars().count() <= SHOWN_WIDTH));
        assert_eq!(split_row(""), [""]);
        let wide = "é".repeat(250);
        assert_eq!(split_row(&wide).concat(), wide);
        assert!(rows().len() >= NOTICES.lines().count());
    }

    /// The notices name every crate of the list in their index, so a new
    /// crate can't ship without its license text.
    #[test]
    fn notices_name_every_listed_crate() {
        let crates = listed_crates();
        assert!(crates.len() > 500, "{} crates listed", crates.len());
        let missing: Vec<&String> = crates
            .iter()
            .filter(|c| {
                let key = format!("{c}  ");
                !NOTICES.lines().any(|l| l.trim_start().starts_with(&key))
            })
            .collect();
        assert!(
            missing.is_empty(),
            "THIRD_PARTY_NOTICES.txt doesn't name {} of {} crates (first: {:?}); \
             regenerate it: cargo test -p aemu-app regenerate_third_party_notices -- --ignored",
            missing.len(),
            crates.len(),
            missing.first()
        );
        let count = format!("Rust crates: {}", crates.len());
        assert!(
            NOTICES.lines().any(|l| l.trim() == count),
            "the notices' crate count differs from the list's ({count})"
        );
    }
}
