//! The App report's Deep links section (F17, spec D17): the catalogue of the
//! app's exported link forms with "Try" (prefills the launcher's Open link),
//! and the App Links verification state with "Check verification" and
//! "Re-verify…" (a note first: the device contacts each domain).
//!
//! The rows are the APK's text and the states the device's: both hostile,
//! shown as plain, capped text through `clean`, never as HTML.

use super::app_report::clean;
use super::launcher::LauncherForm;
use super::menu::small_note;
use crate::theme::palette_of;
use crate::widgets::muted;
use aemu_core::{
    AppLinkState, AppReport, Command, ComponentKind, D17_REVERIFY_NOTE, DeepLinkRow,
    MAX_DEEP_LINKS, PATTERN_NOTE, ToolCommand, catalogue, catalogue_complete, path_kind_name,
    try_link,
};
use egui::{Button, Label, RichText, ScrollArea, Ui};

/// Why a file's report can't check App Links.
pub const NO_DEVICE_LINKS: &str = "Install the app on a device to check its App Links";
/// Said while the device answers.
pub const CHECKING: &str = "Asking the device… (at most 20 s)";
/// Characters of a link, name or state shown.
const NAME_LIMIT: usize = 200;
/// Characters of a refusal shown.
const NOTE_LIMIT: usize = 400;
/// Height of the rows' list.
const LIST_HEIGHT: f32 = 260.0;

/// The App Links state on show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinksState {
    /// Not asked yet.
    Idle,
    /// Asked; `reverify` says which button.
    Asking {
        reverify: bool,
    },
    Done(Vec<(String, AppLinkState)>),
    /// The reason, as the core gave it (such as "Needs Android 12").
    Failed(String),
}

/// The catalogue, made once per report.
#[derive(Debug)]
struct Catalogue {
    rows: Vec<DeepLinkRow>,
    cut: bool,
    complete: bool,
}

/// One report's Deep links section.
#[derive(Debug)]
pub struct DeepLinksPane {
    catalogue: Option<Catalogue>,
    pub links: LinksState,
    /// "Re-verify…" was clicked: the note and Re-verify/Cancel show.
    pub confirm_reverify: bool,
}

impl Default for DeepLinksPane {
    fn default() -> Self {
        DeepLinksPane {
            catalogue: None,
            links: LinksState::Idle,
            confirm_reverify: false,
        }
    }
}

impl DeepLinksPane {
    /// The catalogue of `report` (made the first time).
    fn catalogue(&mut self, report: &AppReport) -> &Catalogue {
        self.catalogue.get_or_insert_with(|| {
            let (rows, cut) = catalogue(report);
            Catalogue {
                rows,
                cut,
                complete: catalogue_complete(report),
            }
        })
    }

    /// How many rows the catalogue has (for the header).
    pub fn count(&mut self, report: &AppReport) -> usize {
        self.catalogue(report).rows.len()
    }

    /// The catalogue's rows.
    #[cfg(test)]
    pub fn rows(&mut self, report: &AppReport) -> &[DeepLinkRow] {
        &self.catalogue(report).rows
    }

    /// Asks for `package`'s states on `device` (one command); nothing while
    /// an answer is awaited.
    pub fn check(&mut self, device: &str, package: &str, out: &mut Vec<Command>) {
        self.send(
            device,
            ToolCommand::AppLinks(package.to_owned()),
            false,
            out,
        );
    }

    /// "Re-verify…": shows the note; nothing is sent yet.
    pub fn ask_reverify(&mut self) {
        self.confirm_reverify = true;
    }

    /// The note's Re-verify: one `ReverifyAppLinks` command.
    pub fn reverify(&mut self, device: &str, package: &str, out: &mut Vec<Command>) {
        if !self.confirm_reverify {
            return;
        }
        self.confirm_reverify = false;
        self.send(
            device,
            ToolCommand::ReverifyAppLinks(package.to_owned()),
            true,
            out,
        );
    }

    fn send(&mut self, device: &str, cmd: ToolCommand, reverify: bool, out: &mut Vec<Command>) {
        if self.asking() {
            return;
        }
        out.push(Command::Tool {
            id: device.to_owned(),
            cmd,
        });
        self.links = LinksState::Asking { reverify };
    }

    /// An answer is awaited.
    pub fn asking(&self) -> bool {
        matches!(self.links, LinksState::Asking { .. })
    }

    /// Takes an `AppLinks` answer while one is awaited.
    pub fn take_answer(&mut self, result: &Result<Vec<(String, AppLinkState)>, String>) -> bool {
        if !self.asking() {
            return false;
        }
        self.links = match result {
            Ok(states) => LinksState::Done(states.clone()),
            Err(why) => LinksState::Failed(why.clone()),
        };
        true
    }
}

/// The launcher form "Try" opens for `row`: Open link on its activity with
/// [`try_link`]'s link and note. `None` when the report has no such
/// exported activity.
pub fn try_form(report: &AppReport, row: &DeepLinkRow) -> Option<LauncherForm> {
    let c = report.exported.iter().find(|e| {
        e.component.name == row.activity
            && matches!(
                e.component.kind,
                ComponentKind::Activity | ComponentKind::ActivityAlias
            )
    })?;
    let (link, note) = try_link(row);
    Some(LauncherForm::with_link(c, &link, note))
}

/// A row's detail line: its activity, path form and App Link mark.
pub fn row_detail(row: &DeepLinkRow) -> String {
    let mut parts = vec![clean(&row.activity, NAME_LIMIT)];
    if let Some(p) = &row.path {
        parts.push(path_kind_name(p.kind).to_owned());
    }
    if try_link(row).1.is_some() {
        parts.push("pattern".to_owned());
    }
    if row.auto_verify {
        parts.push("autoVerify".to_owned());
    }
    parts.join(" · ")
}

/// The section. `check` is the device and package App Links are checked
/// for (`None` for a file's report). Returns the row whose "Try" was
/// clicked.
pub fn show_deep_links(
    ui: &mut Ui,
    pane: &mut DeepLinksPane,
    report: &AppReport,
    check: Option<(&str, &str)>,
    out: &mut Vec<Command>,
) -> Option<DeepLinkRow> {
    let cat = pane.catalogue(report);
    let mut tried = None;
    if cat.rows.is_empty() {
        muted(
            ui,
            "No exported activity opens links (no browsable VIEW filter).",
        );
    } else {
        let rows = &cat.rows;
        let h = ui.text_style_height(&egui::TextStyle::Body)
            + ui.text_style_height(&egui::TextStyle::Small)
            + 6.0;
        ScrollArea::vertical()
            .id_salt("report-deeplinks")
            .max_height(LIST_HEIGHT)
            .auto_shrink([false, true])
            .show_rows(ui, h, rows.len(), |ui, range| {
                for i in range {
                    let Some(row) = rows.get(i) else { continue };
                    ui.horizontal(|ui| {
                        if ui.add(Button::new("Try")).clicked() {
                            tried = Some(row.clone());
                        }
                        ui.vertical(|ui| {
                            let (link, _) = try_link(row);
                            ui.add(
                                Label::new(RichText::new(clean(&link, NAME_LIMIT)).monospace())
                                    .truncate(),
                            );
                            small_note(ui, &row_detail(row));
                        });
                    });
                }
            });
    }
    if cat.cut {
        small_note(
            ui,
            &format!("Only the first {MAX_DEEP_LINKS} link forms are listed."),
        );
    }
    if !cat.complete {
        small_note(
            ui,
            "Some intent-filters weren't read whole: the app may open more links than listed.",
        );
    }
    if cat.rows.iter().any(|r| try_link(r).1.is_some()) {
        small_note(
            ui,
            &format!("Rows marked “pattern” are filled in as written. {PATTERN_NOTE}."),
        );
    }
    small_note(
        ui,
        "Try fills in the launcher's Open link for that activity.",
    );
    ui.add_space(6.0);
    app_links_ui(ui, pane, check, out);
    tried
}

fn app_links_ui(
    ui: &mut Ui,
    pane: &mut DeepLinksPane,
    check: Option<(&str, &str)>,
    out: &mut Vec<Command>,
) {
    ui.strong("App Links verification");
    let Some((device, package)) = check else {
        small_note(ui, NO_DEVICE_LINKS);
        return;
    };
    small_note(
        ui,
        "Whether Android opens the app's verified links directly (Android 12 and later).",
    );
    let asking = pane.asking();
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!asking, Button::new("Check verification"))
            .clicked()
        {
            pane.check(device, package, out);
        }
        if ui
            .add_enabled(!asking && !pane.confirm_reverify, Button::new("Re-verify…"))
            .clicked()
        {
            pane.ask_reverify();
        }
        if asking {
            ui.spinner();
        }
    });
    if pane.confirm_reverify {
        let warn = palette_of(ui).warn_text;
        ui.add(Label::new(RichText::new(D17_REVERIFY_NOTE).color(warn)).wrap());
        ui.horizontal(|ui| {
            if ui.button("Re-verify").clicked() {
                pane.reverify(device, package, out);
            }
            if ui.button("Cancel").clicked() {
                pane.confirm_reverify = false;
            }
        });
    }
    match &pane.links {
        LinksState::Idle => {}
        LinksState::Asking { .. } => small_note(ui, CHECKING),
        LinksState::Failed(why) => {
            let warn = palette_of(ui).warn_text;
            ui.add(Label::new(RichText::new(clean(why, NOTE_LIMIT)).color(warn)).wrap());
        }
        LinksState::Done(states) if states.is_empty() => {
            muted(ui, "The device lists no domains for this app.");
        }
        LinksState::Done(states) => {
            egui::Grid::new(("report-applinks", package))
                .num_columns(2)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    for (domain, state) in states {
                        ui.add(
                            Label::new(RichText::new(clean(domain, NAME_LIMIT)).monospace())
                                .truncate(),
                        );
                        ui.vertical(|ui| {
                            ui.label(clean(&state.label(), NAME_LIMIT));
                            small_note(ui, &state.explain());
                        });
                        ui.end_row();
                    }
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::app_report::tests::report;
    use aemu_core::{
        DataSpec, IntentFilterInfo, LaunchAction, NEEDS_ANDROID_12, PathKind, PathSpec,
    };

    const VIEW: &str = "android.intent.action.VIEW";
    const BROWSABLE: &str = "android.intent.category.BROWSABLE";

    /// The test report with Allsafe's deep link and a pattern on its
    /// activity.
    fn link_report() -> AppReport {
        let mut r = report();
        let spec = |kind, value: &str| DataSpec {
            scheme: Some("allsafe".into()),
            host: Some("infosecadventures".into()),
            port: None,
            path: Some(PathSpec {
                kind,
                value: value.into(),
            }),
            mime_type: None,
        };
        r.exported[0].component.filters = vec![IntentFilterInfo {
            actions: vec![VIEW.into()],
            categories: vec![BROWSABLE.into()],
            data: vec![
                spec(PathKind::Prefix, "/congrats"),
                spec(PathKind::Pattern, "/a.*"),
            ],
            complete: true,
            auto_verify: true,
        }];
        r
    }

    fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    fn draw(
        pane: &mut DeepLinksPane,
        r: &AppReport,
        check: Option<(&str, &str)>,
        out: &mut Vec<Command>,
    ) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut shown = vec![];
        for _ in 0..2 {
            let mut o = ctx.run_ui(Default::default(), |ui| {
                show_deep_links(ui, pane, r, check, out);
            });
            o.textures_delta.clear();
            shown = texts_in(&o.shapes);
        }
        shown
    }

    #[test]
    fn rows_listed_with_detail_and_pattern_note() {
        let r = link_report();
        let mut pane = DeepLinksPane::default();
        assert_eq!(pane.count(&r), 2);
        let shown = draw(&mut pane, &r, Some(("d", "com.example.app")), &mut vec![]);
        assert!(
            shown
                .iter()
                .any(|t| t == "allsafe://infosecadventures/congrats"),
            "{shown:?}"
        );
        assert!(
            shown
                .iter()
                .any(|t| t == "com.example.app.Main · pathPrefix · autoVerify"),
            "{shown:?}"
        );
        assert!(
            shown
                .iter()
                .any(|t| t == "com.example.app.Main · pathPattern · pattern · autoVerify"),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t.contains(PATTERN_NOTE)), "{shown:?}");
        // A file's report says why it can't check, without hover.
        let shown = draw(&mut DeepLinksPane::default(), &r, None, &mut vec![]);
        assert!(shown.iter().any(|t| t == NO_DEVICE_LINKS), "{shown:?}");
    }

    #[test]
    fn try_prefills_open_link_with_note_for_patterns() {
        let r = link_report();
        let mut pane = DeepLinksPane::default();
        let rows = pane.rows(&r).to_vec();
        let form = try_form(&r, &rows[0]).expect("a form");
        assert_eq!(form.action, LaunchAction::OpenLink);
        assert_eq!(form.component, "com.example.app.Main");
        assert_eq!(form.data, "allsafe://infosecadventures/congrats");
        assert_eq!(form.link_note(), None);
        // The prefilled link is the one Run would send.
        assert!(
            form.preview(&r)
                .unwrap()
                .contains("allsafe://infosecadventures/congrats")
        );
        let mut form = try_form(&r, &rows[1]).expect("a form");
        assert_eq!(form.data, "allsafe://infosecadventures/a.*");
        assert_eq!(form.link_note(), Some(PATTERN_NOTE));
        // Edited: the note goes.
        form.data = "allsafe://infosecadventures/abc".into();
        assert_eq!(form.link_note(), None);
        // A row whose activity isn't exported gets no form.
        let mut gone = rows[0].clone();
        gone.activity = "com.example.app.Other".into();
        assert!(try_form(&r, &gone).is_none());
    }

    #[test]
    fn check_sends_one_command_and_takes_its_answer() {
        let mut pane = DeepLinksPane::default();
        let mut out = vec![];
        pane.check("d", "com.example.app", &mut out);
        pane.check("d", "com.example.app", &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Tool { id, cmd: ToolCommand::AppLinks(p) }]
                    if id == "d" && p == "com.example.app"
            ),
            "{out:?}"
        );
        assert!(pane.take_answer(&Err(NEEDS_ANDROID_12.to_owned())));
        // Not asked: an answer is dropped.
        assert!(!pane.take_answer(&Ok(vec![])));
        let r = link_report();
        let shown = draw(&mut pane, &r, Some(("d", "com.example.app")), &mut vec![]);
        assert!(shown.iter().any(|t| t == NEEDS_ANDROID_12), "{shown:?}");
        // States show with their meaning.
        pane.check("d", "com.example.app", &mut out);
        assert!(pane.take_answer(&Ok(vec![("a.example".to_owned(), AppLinkState::Verified)])));
        let shown = draw(&mut pane, &r, Some(("d", "com.example.app")), &mut vec![]);
        assert!(shown.iter().any(|t| t == "a.example"), "{shown:?}");
        assert!(shown.iter().any(|t| t == "verified"), "{shown:?}");
        assert!(
            shown.contains(&AppLinkState::Verified.explain()),
            "{shown:?}"
        );
    }

    #[test]
    fn reverify_shows_the_note_before_running() {
        let r = link_report();
        let mut pane = DeepLinksPane::default();
        let mut out = vec![];
        // Without the note's confirm, nothing is sent.
        pane.reverify("d", "com.example.app", &mut out);
        assert!(out.is_empty());
        pane.ask_reverify();
        assert!(out.is_empty());
        let shown = draw(&mut pane, &r, Some(("d", "com.example.app")), &mut out);
        assert!(shown.iter().any(|t| t == D17_REVERIFY_NOTE), "{shown:?}");
        assert!(out.is_empty());
        pane.reverify("d", "com.example.app", &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Tool { cmd: ToolCommand::ReverifyAppLinks(p), .. }]
                    if p == "com.example.app"
            ),
            "{out:?}"
        );
        assert!(!pane.confirm_reverify);
        assert_eq!(pane.links, LinksState::Asking { reverify: true });
    }

    #[test]
    fn hostile_rows_and_states_are_plain() {
        let mut r = link_report();
        r.exported[0].component.filters[0].data[0].host = Some("evil\u{202e}\u{1b}[2J".into());
        let mut pane = DeepLinksPane {
            links: LinksState::Done(vec![(
                "a.example".into(),
                AppLinkState::Unknown("x\u{7}".into()),
            )]),
            ..DeepLinksPane::default()
        };
        let shown = draw(&mut pane, &r, Some(("d", "com.example.app")), &mut vec![]);
        for t in &shown {
            assert!(
                !t.contains('\u{202e}') && !t.contains('\u{1b}') && !t.contains('\u{7}'),
                "{t:?}"
            );
        }
    }
}
