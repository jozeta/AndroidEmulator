//! The "Find" section of the Files tab: files changed in the last minutes,
//! and a search of the folder on show for secrets. Both work on the folder
//! shown. Paths and excerpts come from the device: plain labels only, cut to
//! length. An excerpt is the secret in its context and is drawn only in the
//! findings list: never in a notice, a hover text or a file.

use super::Busy;
use super::lines::fixed_row;
use crate::model::format_bytes;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, DeviceKind, LIKELY_RULE, MAX_FINDINGS, MAX_RECENT_MINUTES, RecentListing, SEARCH_KEY,
    SECRET_RULES, SecretFinding, ToolCommand, sanitize_line,
};
use egui::{Button, Label, RichText, ScrollArea, TextEdit, TextStyle, Ui};

/// The quick choices of "Modified in the last": label and minutes.
pub const PRESETS: [(&str, u32); 3] = [("5 min", 5), ("1 h", 60), ("1 day", 1440)];
/// Characters of a path shown in a row.
const PATH_LIMIT: usize = 120;
/// Most rows shown at a time before the list scrolls.
const LIST_HEIGHT: f32 = 260.0;
/// Shown for a finding the host rules can't confirm.
const LIKELY_LABEL: &str = "Likely secret (start of a long line)";
/// Shown on Play Store devices where nothing of `/data` is readable as a whole.
const PLAY_STORE_DATA: &str = "Play Store devices can't read this folder: open one app's folder (a debuggable app) or use a Research device.";
/// Shown when the app that owns the folder isn't debuggable.
const NOT_DEBUGGABLE: &str =
    "Play Store devices can read an app's data only if the app is debuggable.";

/// The minutes typed in the free field: 1 minute to 1 week.
pub fn custom_minutes(text: &str) -> Option<u32> {
    let n: u32 = text.trim().parse().ok()?;
    (1..=MAX_RECENT_MINUTES).contains(&n).then_some(n)
}

/// The package whose private data `folder` is in, for the two places an app's
/// data folder is reached.
fn app_data_package(folder: &str) -> Option<&str> {
    let rest = folder.strip_prefix("/data/")?;
    let after = match rest.strip_prefix("data/") {
        Some(r) => r,
        None => rest.strip_prefix("user/")?.strip_prefix("0/")?,
    };
    after.split('/').next().filter(|p| !p.is_empty())
}

/// Whether a search of `folder` can work on this device, or why not.
/// `context` is the app the tabs are scoped to and `debuggable` what its info
/// card said (`None`: not known yet; the device decides).
pub fn find_access(
    device: DeviceKind,
    folder: &str,
    context: Option<&str>,
    debuggable: Option<bool>,
) -> Result<(), &'static str> {
    if device == DeviceKind::Research {
        return Ok(());
    }
    let trimmed = folder.trim_end_matches('/');
    if matches!(
        trimmed,
        "/data" | "/data/data" | "/data/user" | "/data/user/0"
    ) {
        return Err(PLAY_STORE_DATA);
    }
    match (app_data_package(folder), context, debuggable) {
        (Some(pkg), Some(ctx), Some(false)) if pkg == ctx => Err(NOT_DEBUGGABLE),
        _ => Ok(()),
    }
}

/// The label of a finding's rule.
fn rule_label(rule: &str) -> &'static str {
    if rule == LIKELY_RULE {
        return LIKELY_LABEL;
    }
    SECRET_RULES
        .iter()
        .find(|r| r.id == rule)
        .map_or("Possible secret", |r| r.label)
}

#[derive(Debug)]
struct RecentResult {
    dir: String,
    minutes: u32,
    listing: RecentListing,
}

#[derive(Debug)]
struct SecretResult {
    dir: String,
    findings: Vec<SecretFinding>,
    truncated: bool,
}

/// The state of the Find section.
#[derive(Debug)]
pub struct FindView {
    /// The free field's text (minutes).
    custom: String,
    recent: Option<RecentResult>,
    secrets: Option<SecretResult>,
    /// The section shows above the list (the folder menu's "Find in this
    /// folder" opens it, and results that arrive do).
    pub open: bool,
}

impl Default for FindView {
    fn default() -> Self {
        Self {
            custom: "30".to_owned(),
            recent: None,
            secrets: None,
            open: false,
        }
    }
}

/// What the section asks the Files tab to do.
#[derive(Debug, PartialEq, Eq)]
pub enum FindAction {
    /// Open this device file in the viewer.
    Open(String),
}

impl FindView {
    /// The files changed lately arrived.
    pub fn set_recent(&mut self, dir: String, minutes: u32, listing: RecentListing) {
        self.open = true;
        self.recent = Some(RecentResult {
            dir,
            minutes,
            listing,
        });
    }

    /// The search's findings arrived.
    pub fn set_secrets(&mut self, dir: String, findings: Vec<SecretFinding>, truncated: bool) {
        self.open = true;
        self.secrets = Some(SecretResult {
            dir,
            findings,
            truncated,
        });
    }

    /// Whether any result is held (they live in memory only).
    #[cfg(test)]
    pub fn has_results(&self) -> bool {
        self.recent.is_some() || self.secrets.is_some()
    }

    /// Draws the section for `folder` (the folder on show; `None` before one
    /// has arrived). `access` is the verdict of [`find_access`].
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        folder: Option<&str>,
        access: Result<(), &'static str>,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) -> Option<FindAction> {
        let mut close = false;
        ui.horizontal(|ui| {
            ui.strong("Find in this folder");
            close = ui.small_button("Close").clicked();
        });
        if close {
            // Results stay until Clear or the device stops.
            self.open = false;
            return None;
        }
        ui.push_id(("find", id), |ui| {
                let mut action = None;
                let reason = match (folder, access) {
                    (None, _) => Some("Open a folder first."),
                    (Some(_), Err(why)) => Some(why),
                    (Some(_), Ok(())) => None,
                };
                if let Some(why) = reason {
                    // Said here, not only on hover.
                    muted(ui, why);
                }
                let looking = busy.is(aemu_core::FIND_RECENT_KEY);
                let searching = busy.is(aemu_core::SEARCH_KEY);
                let ask = |cmd: ToolCommand, out: &mut Vec<Command>| {
                    out.push(Command::Tool {
                        id: id.to_string(),
                        cmd,
                    });
                };
                ui.horizontal_wrapped(|ui| {
                    ui.label("Modified in the last");
                    for (label, minutes) in PRESETS {
                        let b = ui.add_enabled(
                            reason.is_none() && !looking,
                            Button::new(label).small(),
                        );
                        match (reason, folder) {
                            (Some(why), _) => {
                                b.on_disabled_hover_text(why);
                            }
                            (None, Some(dir)) if b.clicked() => ask(
                                ToolCommand::RecentFiles {
                                    dir: dir.to_owned(),
                                    minutes,
                                },
                                out,
                            ),
                            _ => {}
                        }
                    }
                    ui.add(
                        TextEdit::singleline(&mut self.custom)
                            .char_limit(5)
                            .desired_width(48.0)
                            .hint_text("min"),
                    );
                    let minutes = custom_minutes(&self.custom);
                    let go = ui.add_enabled(
                        reason.is_none() && !looking && minutes.is_some(),
                        Button::new("Minutes").small(),
                    );
                    match (reason, minutes, folder) {
                        (Some(why), _, _) => {
                            go.on_disabled_hover_text(why);
                        }
                        (None, None, _) => {
                            go.on_disabled_hover_text("Enter 1 to 10 080 minutes.");
                        }
                        (None, Some(minutes), Some(dir)) if go.clicked() => ask(
                            ToolCommand::RecentFiles {
                                dir: dir.to_owned(),
                                minutes,
                            },
                            out,
                        ),
                        _ => {}
                    }
                    if looking {
                        ui.spinner();
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    let b = ui.add_enabled(
                        reason.is_none() && !searching,
                        Button::new("Search for secrets").small(),
                    );
                    match (reason, folder) {
                        (Some(why), _) => {
                            b.on_disabled_hover_text(why);
                        }
                        (None, Some(dir)) if b.on_hover_text(
                            "Looks through the folder on show with the shared secret rules. It stops after 60 seconds.",
                        ).clicked() => ask(ToolCommand::SearchSecrets { dir: dir.to_owned() }, out),
                        _ => {}
                    }
                    if searching {
                        ui.spinner();
                        if ui.small_button("Stop").clicked() {
                            ask(ToolCommand::CancelAction(SEARCH_KEY.to_owned()), out);
                        }
                    }
                });
                let mut clear = false;
                if let Some(r) = &self.recent {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        muted(ui, recent_summary(r));
                        if ui.small_button("Clear").clicked() {
                            clear = true;
                        }
                    });
                    action = action.or(recent_list(ui, id, r));
                }
                if let Some(s) = &self.secrets {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        muted(ui, secrets_summary(s));
                        if ui.small_button("Clear results").clicked() {
                            clear = true;
                        }
                    });
                    action = action.or(secret_list(ui, id, s));
                }
                if clear {
                    self.recent = None;
                    self.secrets = None;
                }
                action
            })
            .inner
    }
}

fn recent_summary(r: &RecentResult) -> String {
    let n = r.listing.entries.len();
    let more = if r.listing.truncated { " or more" } else { "" };
    let hidden = if r.listing.hidden > 0 {
        format!("; {} rows couldn't be read", r.listing.hidden)
    } else {
        String::new()
    };
    format!(
        "{n}{more} files changed in the last {} under {}{hidden}",
        minutes_text(r.minutes),
        truncate(&sanitize_line(&r.dir, false), 60),
    )
}

fn minutes_text(minutes: u32) -> String {
    match minutes {
        m if m % 1440 == 0 => format!("{} d", m / 1440),
        m if m % 60 == 0 => format!("{} h", m / 60),
        m => format!("{m} min"),
    }
}

fn secrets_summary(s: &SecretResult) -> String {
    let n = s.findings.len();
    let cut = if s.truncated {
        format!(" (stopped at a limit of {MAX_FINDINGS} findings or the output size)")
    } else {
        String::new()
    };
    match n {
        0 => format!(
            "No secrets found under {}{cut}",
            truncate(&sanitize_line(&s.dir, false), 60)
        ),
        _ => format!(
            "{n} possible secret{} under {}{cut}",
            if n == 1 { "" } else { "s" },
            truncate(&sanitize_line(&s.dir, false), 60)
        ),
    }
}

/// The height of a recent file's row, without the spacing between rows.
fn recent_row_height(ui: &Ui) -> f32 {
    ui.spacing().interact_size.y
}

/// The height of a finding's row, without the spacing between rows: the
/// path as a button, then the excerpt in small text.
fn secret_row_height(ui: &Ui) -> f32 {
    let s = ui.spacing();
    s.interact_size.y + s.item_spacing.y + ui.text_style_height(&TextStyle::Small)
}

/// The rows of the recent files: time, size and path; a click opens the file
/// when its path is certain.
fn recent_list(ui: &mut Ui, id: &str, r: &RecentResult) -> Option<FindAction> {
    let mut action = None;
    let row_height = recent_row_height(ui);
    ScrollArea::vertical()
        .id_salt(("recent", id))
        .max_height(LIST_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(ui, row_height, r.listing.entries.len(), |ui, range| {
            for e in &r.listing.entries[range] {
                let usable = e.entry.exact;
                let row = recent_row(ui, e);
                if !usable {
                    row.on_disabled_hover_text(
                        "The device printed this name in a form that can't be read for sure.",
                    );
                } else if row
                    .on_hover_text(format!(
                        "Open {} in the viewer",
                        truncate(&sanitize_line(&e.path, false), PATH_LIMIT)
                    ))
                    .clicked()
                {
                    action = Some(FindAction::Open(e.path.clone()));
                }
            }
        });
    action
}

/// One recent file: time, size and path, as a frameless button.
fn recent_row(ui: &mut Ui, e: &aemu_core::RecentEntry) -> egui::Response {
    let text = format!(
        "{}  {}  {}",
        e.entry.modified,
        format_bytes(e.entry.size.unwrap_or(0)),
        truncate(&sanitize_line(&e.path, false), PATH_LIMIT)
    );
    ui.add_enabled(e.entry.exact, Button::new(text).frame(false).truncate())
}

/// The rows of the findings: rule, path and line, and the excerpt below.
fn secret_list(ui: &mut Ui, id: &str, s: &SecretResult) -> Option<FindAction> {
    let mut action = None;
    let row_height = secret_row_height(ui);
    ScrollArea::vertical()
        .id_salt(("secrets", id))
        .max_height(LIST_HEIGHT)
        .auto_shrink([false, true])
        .show_rows(ui, row_height, s.findings.len(), |ui, range| {
            for f in &s.findings[range] {
                let top_down = egui::Layout::top_down(egui::Align::Min);
                if fixed_row(ui, row_height, top_down, |ui| secret_row(ui, f)) {
                    action = Some(FindAction::Open(f.path.clone()));
                }
            }
        });
    action
}

/// One finding: rule, path and line (a button that opens the file), and the
/// excerpt below. True when it was clicked.
fn secret_row(ui: &mut Ui, f: &SecretFinding) -> bool {
    let head = format!(
        "{} · {}:{}",
        rule_label(f.rule),
        truncate(&sanitize_line(&f.path, false), PATH_LIMIT),
        f.line
    );
    // No hover text: the path is the only thing a row says twice, and the
    // excerpt must not be copied anywhere else.
    let row = ui.add_enabled(f.openable, Button::new(head).frame(false).truncate());
    ui.add(Label::new(RichText::new(&f.excerpt).monospace().small()).truncate());
    if !f.openable {
        row.on_disabled_hover_text(
            "This file's name has characters that can't be shown or opened safely.",
        );
        return false;
    }
    row.clicked()
}

#[cfg(test)]
mod tests {
    use super::super::files::FilesView;
    use super::*;
    use aemu_core::{Command, DeviceKind, SecretFinding, ToolCommand};

    #[test]
    fn recent_view_has_presets_5_60_1440_minutes() {
        let minutes: Vec<u32> = PRESETS.iter().map(|p| p.1).collect();
        assert_eq!(minutes, [5, 60, 1440]);
        let labels: Vec<&str> = PRESETS.iter().map(|p| p.0).collect();
        assert_eq!(labels, ["5 min", "1 h", "1 day"]);
        // The free field takes 1 minute to 1 week.
        assert_eq!(custom_minutes("30"), Some(30));
        assert_eq!(custom_minutes(" 10080 "), Some(10_080));
        for bad in ["", "0", "10081", "-5", "abc", "1.5", "99999999999"] {
            assert_eq!(custom_minutes(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn finding_row_opens_the_file_in_the_viewer() {
        let mut v = FilesView::default();
        let mut out = vec![];
        v.go("d", "/sdcard".into(), &mut out);
        out.clear();
        v.open_found("d", "/sdcard/Download/config.json", &mut out);
        assert!(v.viewer.is_some());
        assert!(
            matches!(&out[..], [Command::Tool { id, cmd: ToolCommand::ReadFile { path } }]
                if id == "d" && path == "/sdcard/Download/config.json"),
            "{out:?}"
        );
    }

    #[test]
    fn search_button_is_disabled_without_access_with_the_reason() {
        let play = DeviceKind::PlayStore;
        // A Play Store app whose info card says it isn't debuggable.
        let why = find_access(play, "/data/data/com.x/files", Some("com.x"), Some(false))
            .expect_err("not debuggable");
        assert!(why.contains("debuggable"), "{why}");
        // Debuggable, or not known yet (the device decides): allowed.
        assert!(find_access(play, "/data/data/com.x", Some("com.x"), Some(true)).is_ok());
        assert!(find_access(play, "/data/data/com.x", Some("com.x"), None).is_ok());
        assert!(find_access(play, "/data/data/com.y", Some("com.x"), Some(false)).is_ok());
        // Nothing of /data is readable as a whole on Play Store.
        for root in ["/data", "/data/data", "/data/user/0"] {
            assert!(find_access(play, root, None, None).is_err(), "{root}");
        }
        assert!(find_access(play, "/sdcard", None, None).is_ok());
        assert!(find_access(DeviceKind::Research, "/data/data", None, None).is_ok());
    }

    /// A long path is cut with an ellipsis at the panel's edge: the row
    /// stays one line (the list's rows have a fixed height).
    #[test]
    fn long_recent_paths_fit_a_narrow_panel() {
        let path = format!("/sdcard/{}/notes.txt", "deep/".repeat(22));
        let r = RecentResult {
            dir: "/sdcard".into(),
            minutes: 60,
            listing: RecentListing {
                entries: vec![aemu_core::RecentEntry {
                    path,
                    entry: aemu_core::FileEntry {
                        name: "notes.txt".into(),
                        display_name: "notes.txt".into(),
                        kind: aemu_core::FileKind::File,
                        size: Some(10),
                        mode: "-rw-r--r--".into(),
                        owner: "u0_a1".into(),
                        group: "u0_a1".into(),
                        context: None,
                        modified: "2026-12-15 10:00".into(),
                        link_target: None,
                        exact: true,
                    },
                }],
                truncated: false,
                hidden: 0,
            },
        };
        let ctx = egui::Context::default();
        let width = 300.0;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 400.0));
        let mut drawn = egui::Rect::NOTHING;
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                drawn = recent_row(ui, &r.listing.entries[0]).rect;
            });
            output.textures_delta.clear();
        }
        assert!(drawn.right() <= width + 0.5, "{drawn:?}");
        // One line, as high as the list's rows (it doesn't wrap over the next).
        assert!(drawn.height() <= 20.5, "{drawn:?}");
    }

    /// The recent files and the secret findings are drawn as far apart as
    /// `show_rows` counts them, so the lists end at the bottom when scrolled
    /// to the end.
    #[test]
    fn rows_are_drawn_as_tall_as_the_lists_count_them() {
        let entry = |i: usize| aemu_core::RecentEntry {
            path: format!("/sdcard/f{i}.txt"),
            entry: aemu_core::FileEntry {
                name: format!("f{i}.txt"),
                display_name: format!("f{i}.txt"),
                kind: aemu_core::FileKind::File,
                size: Some(10),
                mode: "-rw-r--r--".into(),
                owner: "u0_a1".into(),
                group: "u0_a1".into(),
                context: None,
                modified: "2026-12-15 10:00".into(),
                link_target: None,
                exact: true,
            },
        };
        let recent = RecentResult {
            dir: "/sdcard".into(),
            minutes: 60,
            listing: RecentListing {
                entries: (0..40).map(entry).collect(),
                truncated: false,
                hidden: 0,
            },
        };
        let secrets = SecretResult {
            dir: "/sdcard".into(),
            findings: (0..40)
                .map(|i| SecretFinding {
                    path: format!("/sdcard/s{i}.txt"),
                    openable: true,
                    line: 1,
                    rule: LIKELY_RULE,
                    excerpt: format!("password=x{i}"),
                })
                .collect(),
            truncated: false,
        };
        let ctx = egui::Context::default();
        for list in ["recent", "secrets"] {
            let (mut recent_h, mut secret_h, mut spacing) = (0.0, 0.0, 0.0);
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(700.0, 600.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                spacing = ui.spacing().item_spacing.y;
                recent_h = recent_row_height(ui);
                secret_h = secret_row_height(ui);
                if list == "recent" {
                    recent_list(ui, "d", &recent);
                } else {
                    secret_list(ui, "d", &secrets);
                }
            });
            out.textures_delta.clear();
            let (texts, want) = if list == "recent" {
                let row = |i: usize| {
                    let e = &recent.listing.entries[i];
                    format!("{}  {}  {}", e.entry.modified, format_bytes(10), e.path)
                };
                ([row(0), row(5)], recent_h + spacing)
            } else {
                let row = |i: usize| format!("{} · /sdcard/s{i}.txt:1", rule_label(LIKELY_RULE));
                ([row(0), row(5)], secret_h + spacing)
            };
            let step = super::super::lines::row_step(&out.shapes, [&texts[0], &texts[1]], [0, 5]);
            assert!(
                (step - want).abs() < 0.5,
                "{list}: rows {step} apart, counted {want}"
            );
        }
    }

    #[test]
    fn the_section_draws_with_results_and_asks_for_nothing_by_itself() {
        let ctx = egui::Context::default();
        let mut v = FindView::default();
        v.set_secrets(
            "/sdcard".into(),
            vec![SecretFinding {
                path: "/sdcard/a\u{1b}.txt".into(),
                openable: false,
                line: 3,
                rule: LIKELY_RULE,
                excerpt: "password=abcdefgh".into(),
            }],
            true,
        );
        let busy = Busy::default();
        let mut out = vec![];
        let mut action = None;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            action = v.ui(ui, "d", Some("/sdcard"), Ok(()), &busy, &mut out);
        });
        output.textures_delta.clear();
        assert!(out.is_empty() && action.is_none(), "{out:?}");
    }

    #[test]
    fn results_stay_in_memory_only_until_the_device_stops() {
        let mut v = FilesView::default();
        v.find.set_secrets(
            "/sdcard".into(),
            vec![SecretFinding {
                path: "/sdcard/a.txt".into(),
                openable: true,
                line: 1,
                rule: "password",
                excerpt: "password=abcdefgh".into(),
            }],
            false,
        );
        assert!(v.find.has_results());
        v.device_stopped();
        assert!(!v.find.has_results());
    }
}
