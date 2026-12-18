//! The library's Workspaces section: one card per workspace, and the New
//! workspace and Rename dialogs. An imported workspace's name, device name
//! and counts come from someone else's file, so every such string is drawn
//! through [`plain`] (cut, no control or bidi characters) as plain text.

use crate::app::{Action, Dialog};
use crate::model::{Availability, format_bytes};
use crate::theme;
use crate::widgets::{
    REVEAL_LABEL, action_button, card, menu_item, muted, primary_button, truncate,
};
use aemu_core::{
    Command, DeviceSummary, MAX_WORKSPACE_NAME, WorkspaceCommand, WorkspaceSummary,
    check_workspace_name, sanitize_line,
};
use egui::{Layout, RichText, ScrollArea, TextEdit, Ui};

/// Characters of a device name shown.
const DEVICE_CHARS: usize = 60;

pub const EMPTY_TEXT: &str = "No workspaces yet. A workspace keeps a device's start snapshot, \
     certificate, proxy and rules, traffic, captures, traces and notes together.";
pub const NEW_WORKSPACE: &str = "New workspace";
pub const IMPORT: &str = "Import…";
pub const DEVICE_MISSING: &str = "Device missing";
pub const IMPORTED: &str = "Imported";
pub const DAMAGED: &str = "Damaged";
pub const NO_DEVICE: &str = "No device";
pub const NORMAL_BOOT: &str = "None: normal boot";
/// The device card's "⋯" entry.
pub const NEW_FROM_DEVICE: &str = "New workspace from this device…";
/// A card's button that opens the reopen dialog.
pub const OPEN: &str = "Open…";
const RENAME: &str = "Rename…";
const EXPORT: &str = "Export…";
const DELETE: &str = "Delete…";
const DELETE_WHILE_OPEN: &str = "Close it on its device first";
const DAMAGED_TITLE: &str = "Damaged workspace";

/// Untrusted text as one plain line: cut to `max` characters, control
/// characters made visible, bidi and other invisible characters removed.
pub fn plain(text: &str, max: usize) -> String {
    sanitize_line(&truncate(text, max), false)
}

/// What the New workspace dialog edits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewWorkspaceDraft {
    pub name: String,
    /// The device's AVD id (none: a workspace without a device).
    pub device: Option<String>,
    /// The device's start snapshot (none: a normal boot).
    pub snapshot: Option<String>,
    /// Made from a device's own menu: opened on the chosen device straight
    /// away when its window is open.
    pub from_device: bool,
}

impl NewWorkspaceDraft {
    /// A draft for device `id` (its ⋯ menu).
    pub fn for_device(id: &str) -> NewWorkspaceDraft {
        NewWorkspaceDraft {
            device: Some(id.to_owned()),
            from_device: true,
            ..NewWorkspaceDraft::default()
        }
    }

    /// The create command, or why the name is refused.
    pub fn command(&self) -> Result<Command, String> {
        let name = check_workspace_name(&self.name).map_err(|e| e.to_string())?;
        Ok(Command::Workspace(WorkspaceCommand::Create {
            name,
            device: self.device.clone(),
            snapshot: self.device.as_ref().and(self.snapshot.clone()),
            open: self.from_device && self.device.is_some(),
        }))
    }
}

/// The name check shown under a name field: nothing while it is empty (the
/// button is off), else the core's reason.
fn name_problem(name: &str) -> Option<String> {
    if name.trim().is_empty() {
        return None;
    }
    check_workspace_name(name).err().map(|e| e.to_string())
}

/// `Pixel 9 (Research)`.
fn device_label(name: &str, kind: aemu_core::DeviceKind) -> String {
    format!("{} ({})", plain(name, DEVICE_CHARS), kind.label())
}

/// `2 h ago`, from Unix seconds.
pub fn format_ago(then_unix: i64, now_unix: i64) -> String {
    let secs = now_unix.saturating_sub(then_unix).max(0);
    match secs {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", secs / 60),
        3600..86_400 => format!("{} h ago", secs / 3600),
        _ => format!("{} d ago", secs / 86_400),
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The card's title: the name, or [`DAMAGED_TITLE`].
fn title(w: &WorkspaceSummary) -> String {
    if w.damaged || w.name.trim().is_empty() {
        DAMAGED_TITLE.into()
    } else {
        plain(&w.name, MAX_WORKSPACE_NAME)
    }
}

/// The marks shown next to the name, as text.
pub fn marks(w: &WorkspaceSummary) -> Vec<&'static str> {
    if w.damaged {
        return vec![DAMAGED];
    }
    let mut out = vec![];
    if w.device.is_some() && !w.device_present {
        out.push(DEVICE_MISSING);
    }
    if w.imported {
        out.push(IMPORTED);
    }
    out
}

/// "Pixel 9 (Research) · 3 recordings · 2 captures · 1.2 GB · updated 2 h ago".
pub fn detail_line(w: &WorkspaceSummary, now_unix: i64) -> String {
    if w.damaged {
        return format!("Its files can't be read · {}", format_bytes(w.bytes));
    }
    let mut parts = vec![match &w.device {
        Some(d) => device_label(&d.display_name, d.kind),
        None => NO_DEVICE.into(),
    }];
    parts.push(count(w.traffic_parts, "recording", "recordings"));
    parts.push(count(w.captures, "capture", "captures"));
    parts.push(format_bytes(w.bytes));
    if let Some(t) = w.updated {
        parts.push(format!(
            "updated {}",
            format_ago(t.unix_timestamp(), now_unix)
        ));
    }
    if w.missing_parts > 0 {
        parts.push(format!(
            "{} taken off the list",
            count(w.missing_parts, "missing file", "missing files")
        ));
    }
    parts.join(" · ")
}

/// "Open on Pixel 9" while the workspace is open on a device.
pub fn open_line(w: &WorkspaceSummary) -> Option<String> {
    let on = w.open_on.as_ref()?;
    let name = match &w.device {
        Some(d) if &d.avd_id == on => &d.display_name,
        _ => on,
    };
    Some(format!("Open on {}", plain(name, DEVICE_CHARS)))
}

/// The library's Workspaces section, below the device cards.
pub fn show_workspaces(
    ui: &mut Ui,
    list: &[WorkspaceSummary],
    now_unix: i64,
    actions: &mut Vec<Action>,
) {
    ui.add_space(16.0);
    ui.horizontal(|ui| {
        ui.heading("Workspaces");
        if !list.is_empty() {
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                // Right to left: Import… ends up last.
                import_button(ui, actions);
                new_button(ui, actions);
            });
        }
    });
    if list.is_empty() {
        card(ui, |ui| {
            ui.add(egui::Label::new(EMPTY_TEXT).wrap());
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                new_button(ui, actions);
                import_button(ui, actions);
            });
        });
    }
    for w in list {
        ui.push_id(&w.id, |ui| workspace_card(ui, w, now_unix, actions));
    }
}

fn new_button(ui: &mut Ui, actions: &mut Vec<Action>) {
    if ui.button(NEW_WORKSPACE).clicked() {
        actions.push(Action::dialog(Dialog::NewWorkspace(
            NewWorkspaceDraft::default(),
        )));
    }
}

fn import_button(ui: &mut Ui, actions: &mut Vec<Action>) {
    if ui.button(IMPORT).clicked() {
        actions.push(Action::ImportWorkspace);
    }
}

fn workspace_card(ui: &mut Ui, w: &WorkspaceSummary, now_unix: i64, actions: &mut Vec<Action>) {
    let p = theme::palette_of(ui);
    card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(title(w)).strong().size(16.0));
            for mark in marks(w) {
                let color = if mark == IMPORTED {
                    p.muted
                } else {
                    p.warn_text
                };
                ui.label(RichText::new(format!("· {mark}")).color(color));
            }
        });
        ui.add(egui::Label::new(RichText::new(detail_line(w, now_unix)).color(p.muted)).wrap());
        if let Some(line) = open_line(w) {
            ui.label(RichText::new(line).color(p.ok));
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if w.damaged {
                if action_button(ui, DELETE, delete_availability(w)) {
                    actions.push(delete_dialog(w));
                }
            } else {
                // The reopen dialog, once the core says what it would do.
                if ui.button(OPEN).clicked() {
                    actions.push(Action::ReopenWorkspace(w.id.clone()));
                }
                ui.menu_button("⋯", |ui| card_menu(ui, w, actions))
                    .response
                    .on_hover_text("More actions");
            }
        });
    });
}

fn delete_availability(w: &WorkspaceSummary) -> Availability {
    if w.open_on.is_some() {
        Err(DELETE_WHILE_OPEN)
    } else {
        Ok(())
    }
}

/// Delete asks first.
fn delete_dialog(w: &WorkspaceSummary) -> Action {
    let name = if w.damaged || w.name.trim().is_empty() {
        "this damaged workspace".to_owned()
    } else {
        plain(&w.name, MAX_WORKSPACE_NAME)
    };
    Action::dialog(Dialog::Confirm {
        title: "Delete workspace?".into(),
        message: format!(
            "Delete {name}? Its traffic, captures and notes are deleted. The device and its \
             snapshots stay."
        ),
        confirm: "Delete".into(),
        command: Box::new(Command::Workspace(WorkspaceCommand::Delete(w.id.clone()))),
    })
}

/// A workspace card's "⋯" menu (not for a damaged one).
fn card_menu(ui: &mut Ui, w: &WorkspaceSummary, actions: &mut Vec<Action>) {
    ui.set_min_width(200.0);
    if menu_item(ui, RENAME, Ok(())) {
        actions.push(Action::dialog(Dialog::RenameWorkspace {
            id: w.id.clone(),
            name: plain(&w.name, MAX_WORKSPACE_NAME),
        }));
    }
    if menu_item(ui, EXPORT, Ok(())) {
        actions.push(Action::ExportWorkspace(w.id.clone()));
    }
    if menu_item(ui, REVEAL_LABEL, Ok(())) {
        actions.push(Action::RevealWorkspace(w.id.clone()));
    }
    let delete = delete_availability(w);
    if menu_item(ui, DELETE, delete) {
        actions.push(delete_dialog(w));
    }
    if let Err(reason) = delete {
        muted(ui, reason);
    }
}

/// The New workspace dialog. Returns true when it should close.
pub fn new_workspace_dialog(
    ui: &mut Ui,
    draft: &mut NewWorkspaceDraft,
    devices: &[DeviceSummary],
    actions: &mut Vec<Action>,
) -> bool {
    // A device deleted while the dialog is open is no longer a choice.
    if let Some(id) = &draft.device
        && !devices.iter().any(|d| &d.id == id)
    {
        draft.device = None;
        draft.snapshot = None;
    }
    ui.heading("New workspace");
    ui.add_space(4.0);
    ui.label("Name");
    ui.add(
        TextEdit::singleline(&mut draft.name)
            .hint_text("Assessment name")
            .desired_width(f32::INFINITY),
    );
    name_error(ui, &draft.name);
    ui.add_space(8.0);
    ui.label(RichText::new("Device").strong());
    let before = draft.device.clone();
    ScrollArea::vertical()
        .id_salt("ws-devices")
        .max_height(180.0)
        .show(ui, |ui| {
            ui.radio_value(&mut draft.device, None, NO_DEVICE);
            for d in devices {
                ui.radio_value(
                    &mut draft.device,
                    Some(d.id.clone()),
                    device_label(&d.display_name, d.kind),
                );
            }
        });
    if draft.device != before {
        draft.snapshot = None;
    }
    match draft
        .device
        .as_ref()
        .and_then(|id| devices.iter().find(|d| &d.id == id))
    {
        Some(d) => {
            ui.add_space(8.0);
            ui.label(RichText::new("Start snapshot").strong());
            ScrollArea::vertical()
                .id_salt("ws-snapshots")
                .max_height(140.0)
                .show(ui, |ui| {
                    ui.radio_value(&mut draft.snapshot, None, NORMAL_BOOT);
                    for s in &d.snapshots {
                        ui.radio_value(
                            &mut draft.snapshot,
                            Some(s.name.clone()),
                            plain(&s.name, DEVICE_CHARS),
                        );
                    }
                });
            muted(
                ui,
                "The workspace names the snapshot; the snapshot itself stays with the device.",
            );
        }
        None => muted(
            ui,
            "Without a device, the workspace keeps traffic, captures and notes only.",
        ),
    }
    ui.add_space(8.0);
    let command = draft.command();
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, command.is_ok(), "Create").clicked()
            && let Ok(command) = command
        {
            actions.push(Action::Send(command));
            close = true;
        }
        if ui.button("Cancel").clicked() {
            close = true;
        }
    });
    close
}

/// The Rename dialog. Returns true when it should close.
pub fn rename_dialog(ui: &mut Ui, id: &str, name: &mut String, actions: &mut Vec<Action>) -> bool {
    ui.heading("Rename workspace");
    ui.add_space(4.0);
    ui.label("Name");
    ui.add(TextEdit::singleline(name).desired_width(f32::INFINITY));
    name_error(ui, name);
    ui.add_space(8.0);
    let checked = check_workspace_name(name);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, checked.is_ok(), "Rename").clicked()
            && let Ok(name) = checked
        {
            actions.push(Action::Send(Command::Workspace(WorkspaceCommand::Rename {
                id: id.to_owned(),
                name,
            })));
            close = true;
        }
        if ui.button("Cancel").clicked() {
            close = true;
        }
    });
    close
}

fn name_error(ui: &mut Ui, name: &str) {
    if let Some(problem) = name_problem(name) {
        let color = theme::palette_of(ui).bad_text;
        ui.add(egui::Label::new(RichText::new(problem).color(color)).wrap());
    }
}

#[cfg(test)]
pub mod testing {
    //! Headless passes that collect the texts drawn and click on one.

    use crate::panels::table::testing::{click_at, input};
    use egui::{Rect, Shape, Ui};

    fn find(shape: &Shape, out: &mut Vec<(String, Rect)>) {
        match shape {
            Shape::Text(t) => out.push((t.galley.text().to_owned(), t.visual_bounding_rect())),
            Shape::Vec(v) => v.iter().for_each(|s| find(s, out)),
            _ => {}
        }
    }

    /// The texts of one pass, with where each was drawn.
    pub fn pass(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        mut f: impl FnMut(&mut Ui),
    ) -> Vec<(String, Rect)> {
        let mut output = ctx.run_ui(input((600.0, 1200.0), events), |ui| f(ui));
        output.textures_delta.clear();
        let mut out = vec![];
        for c in &output.shapes {
            find(&c.shape, &mut out);
        }
        out
    }

    pub fn texts(ctx: &egui::Context, f: impl FnMut(&mut Ui)) -> Vec<String> {
        pass(ctx, vec![], f).into_iter().map(|(t, _)| t).collect()
    }

    /// Clicks the text `text` (drawn by `f`); runs the two passes.
    pub fn click(ctx: &egui::Context, text: &str, mut f: impl FnMut(&mut Ui)) {
        pass(ctx, vec![], &mut f);
        let at = pass(ctx, vec![], &mut f)
            .into_iter()
            .find(|(t, _)| t == text)
            .unwrap_or_else(|| panic!("{text:?} is drawn"))
            .1
            .center();
        let [down, up] = click_at(at);
        pass(ctx, down, &mut f);
        pass(ctx, up, &mut f);
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{click, texts};
    use super::*;
    use aemu_core::{DeviceKind, DeviceRef, FormFactor, RunState, SnapshotInfo};

    fn summary(id: &str, name: &str) -> WorkspaceSummary {
        WorkspaceSummary {
            id: id.into(),
            name: name.into(),
            device: Some(DeviceRef {
                avd_id: "Pixel_9".into(),
                display_name: "Pixel 9".into(),
                kind: DeviceKind::Research,
                api_level: "36".into(),
                abi: "arm64-v8a".into(),
                profile_id: "pixel_9".into(),
            }),
            device_present: true,
            open_on: None,
            traffic_parts: 3,
            captures: 2,
            bytes: 1_288_490_189,
            updated: None,
            imported: false,
            damaged: false,
            missing_parts: 0,
        }
    }

    fn device(id: &str, name: &str, kind: DeviceKind, snaps: &[&str]) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            display_name: name.into(),
            kind,
            form_factor: FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2424),
            state: RunState::Stopped,
            last_used: None,
            disk_bytes: 0,
            snapshots: snaps
                .iter()
                .map(|s| SnapshotInfo {
                    name: (*s).into(),
                    created: None,
                    size: 0,
                })
                .collect(),
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        }
    }

    fn section(list: &[WorkspaceSummary]) -> (Vec<String>, Vec<Action>) {
        let ctx = egui::Context::default();
        let mut actions = vec![];
        let t = texts(&ctx, |ui| show_workspaces(ui, list, 0, &mut actions));
        (t, actions)
    }

    #[test]
    fn workspaces_section_lists_cards() {
        let list = [summary("a", "Bank app"), summary("b", "Shop app")];
        let (t, _) = section(&list);
        assert!(t.iter().any(|s| s == "Workspaces"));
        assert!(t.iter().any(|s| s == "Bank app"));
        assert!(t.iter().any(|s| s == "Shop app"));
        assert!(t.iter().any(|s| s == NEW_WORKSPACE) && t.iter().any(|s| s == IMPORT));
        assert!(!t.iter().any(|s| s == EMPTY_TEXT));
        assert_eq!(
            detail_line(&list[0], 0),
            "Pixel 9 (Research) · 3 recordings · 2 captures · 1.2 GB"
        );
        assert!(t.contains(&detail_line(&list[0], 0)));
        assert_eq!(format_ago(0, 7200), "2 h ago");
        assert_eq!(format_ago(0, 30), "just now");
        assert_eq!(format_ago(0, 600), "10 min ago");
        assert_eq!(format_ago(0, 3 * 86_400), "3 d ago");
        assert_eq!(format_ago(100, 0), "just now", "a clock that went back");
        let one = WorkspaceSummary {
            traffic_parts: 1,
            captures: 1,
            device: None,
            ..summary("c", "c")
        };
        assert_eq!(
            detail_line(&one, 0),
            "No device · 1 recording · 1 capture · 1.2 GB"
        );
        // Linked: said as text.
        let open = WorkspaceSummary {
            open_on: Some("Pixel_9".into()),
            ..summary("d", "d")
        };
        assert_eq!(open_line(&open).as_deref(), Some("Open on Pixel 9"));
        assert!(section(&[open]).0.iter().any(|s| s == "Open on Pixel 9"));
    }

    #[test]
    fn empty_state_offers_new_and_import() {
        let ctx = egui::Context::default();
        let mut actions = vec![];
        let t = texts(&ctx, |ui| show_workspaces(ui, &[], 0, &mut actions));
        assert!(t.iter().any(|s| s == EMPTY_TEXT));
        click(&ctx, NEW_WORKSPACE, |ui| {
            show_workspaces(ui, &[], 0, &mut actions)
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Dialog(d)] if matches!(&**d, Dialog::NewWorkspace(draft) if *draft == NewWorkspaceDraft::default())
        ));
        actions.clear();
        click(&ctx, IMPORT, |ui| show_workspaces(ui, &[], 0, &mut actions));
        assert!(matches!(actions.as_slice(), [Action::ImportWorkspace]));
    }

    #[test]
    fn new_dialog_lists_devices_and_their_snapshots() {
        let devices = [
            device(
                "a",
                "Pixel 9",
                DeviceKind::Research,
                &["clean", "logged-in"],
            ),
            device("b", "Pixel 8", DeviceKind::PlayStore, &[]),
        ];
        let ctx = egui::Context::default();
        let mut draft = NewWorkspaceDraft::default();
        let mut actions = vec![];
        let t = texts(&ctx, |ui| {
            new_workspace_dialog(ui, &mut draft, &devices, &mut actions);
        });
        for want in [NO_DEVICE, "Pixel 9 (Research)", "Pixel 8 (Play Store)"] {
            assert!(t.iter().any(|s| s == want), "{want}");
        }
        assert!(!t.iter().any(|s| s == NORMAL_BOOT), "no device chosen");
        click(&ctx, "Pixel 9 (Research)", |ui| {
            new_workspace_dialog(ui, &mut draft, &devices, &mut actions);
        });
        assert_eq!(draft.device.as_deref(), Some("a"));
        let t = texts(&ctx, |ui| {
            new_workspace_dialog(ui, &mut draft, &devices, &mut actions);
        });
        for want in [NORMAL_BOOT, "clean", "logged-in"] {
            assert!(t.iter().any(|s| s == want), "{want}");
        }
        click(&ctx, "logged-in", |ui| {
            new_workspace_dialog(ui, &mut draft, &devices, &mut actions);
        });
        assert_eq!(draft.snapshot.as_deref(), Some("logged-in"));
        // Another device: its own snapshots, none chosen.
        click(&ctx, "Pixel 8 (Play Store)", |ui| {
            new_workspace_dialog(ui, &mut draft, &devices, &mut actions);
        });
        assert_eq!(
            (draft.device.as_deref(), draft.snapshot.as_deref()),
            (Some("b"), None)
        );
        // Create sends the choices.
        draft.name = "  Bank app ".into();
        draft.device = Some("a".into());
        draft.snapshot = Some("clean".into());
        click(&ctx, "Create", |ui| {
            new_workspace_dialog(ui, &mut draft, &devices, &mut actions);
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Send(Command::Workspace(WorkspaceCommand::Create { name, device, snapshot, open: false }))]
                if name == "Bank app" && device.as_deref() == Some("a") && snapshot.as_deref() == Some("clean")
        ));
    }

    #[test]
    fn a_draft_from_a_device_asks_to_open_it_there() {
        let mut draft = NewWorkspaceDraft::for_device("a");
        draft.name = "Bank app".into();
        assert!(matches!(
            draft.command(),
            Ok(Command::Workspace(WorkspaceCommand::Create { device, open: true, .. }))
                if device.as_deref() == Some("a")
        ));
        // Without a device there is nothing to open it on.
        draft.device = None;
        assert!(matches!(
            draft.command(),
            Ok(Command::Workspace(WorkspaceCommand::Create {
                open: false,
                ..
            }))
        ));
    }

    #[test]
    fn new_dialog_refuses_bad_name_inline() {
        let ctx = egui::Context::default();
        let mut actions = vec![];
        for bad in ["a\u{202e}b", &"x".repeat(81), "AKIAIOSFODNN7EXAMPLE"] {
            let mut draft = NewWorkspaceDraft {
                name: bad.into(),
                ..NewWorkspaceDraft::default()
            };
            let problem = name_problem(bad).expect("refused");
            let t = texts(&ctx, |ui| {
                new_workspace_dialog(ui, &mut draft, &[], &mut actions);
            });
            assert!(t.contains(&problem), "{problem}");
            click(&ctx, "Create", |ui| {
                new_workspace_dialog(ui, &mut draft, &[], &mut actions);
            });
            assert!(actions.is_empty(), "Create is off");
        }
        // An empty name: Create is off, without a message.
        assert_eq!(name_problem("  "), None);
        assert!(NewWorkspaceDraft::default().command().is_err());
        // Rename checks the same way.
        let mut name = "a\u{202e}b".to_owned();
        let problem = name_problem(&name).unwrap();
        let t = texts(&ctx, |ui| {
            rename_dialog(ui, "0123456789abcdef", &mut name, &mut actions);
        });
        assert!(t.contains(&problem));
        let mut name = "New name".to_owned();
        click(&ctx, "Rename", |ui| {
            rename_dialog(ui, "0123456789abcdef", &mut name, &mut actions);
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Send(Command::Workspace(WorkspaceCommand::Rename { id, name }))]
                if id == "0123456789abcdef" && name == "New name"
        ));
    }

    #[test]
    fn card_says_which_parts_were_missing() {
        let w = WorkspaceSummary {
            missing_parts: 2,
            ..summary("a", "Bank app")
        };
        assert_eq!(
            detail_line(&w, 0),
            "Pixel 9 (Research) · 3 recordings · 2 captures · 1.2 GB · \
             2 missing files taken off the list"
        );
        let one = WorkspaceSummary {
            missing_parts: 1,
            ..summary("a", "Bank app")
        };
        assert!(detail_line(&one, 0).ends_with("1 missing file taken off the list"));
    }

    #[test]
    fn damaged_card_offers_only_delete() {
        let damaged = WorkspaceSummary {
            name: String::new(),
            device: None,
            damaged: true,
            ..summary("0123456789abcdef", "")
        };
        let (t, _) = section(std::slice::from_ref(&damaged));
        assert!(t.iter().any(|s| s == DAMAGED_TITLE));
        assert!(t.iter().any(|s| s == "· Damaged"));
        assert!(t.iter().any(|s| s == DELETE));
        for absent in ["⋯", OPEN, RENAME, EXPORT, REVEAL_LABEL] {
            assert!(!t.iter().any(|s| s == absent), "{absent}");
        }
        let ctx = egui::Context::default();
        let mut actions = vec![];
        click(&ctx, DELETE, |ui| {
            show_workspaces(ui, std::slice::from_ref(&damaged), 0, &mut actions)
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Dialog(d)] if matches!(&**d, Dialog::Confirm { command, .. }
                if matches!(&**command, Command::Workspace(WorkspaceCommand::Delete(id)) if id == "0123456789abcdef"))
        ));
    }

    #[test]
    fn open_asks_for_the_reopen_plan() {
        let w = summary("0123456789abcdef", "Bank app");
        let ctx = egui::Context::default();
        let mut actions = vec![];
        click(&ctx, OPEN, |ui| {
            show_workspaces(ui, std::slice::from_ref(&w), 0, &mut actions)
        });
        assert!(
            matches!(actions.as_slice(), [Action::ReopenWorkspace(id)] if id == "0123456789abcdef")
        );
    }

    #[test]
    fn missing_device_is_marked_without_hover() {
        let missing = WorkspaceSummary {
            device_present: false,
            imported: true,
            ..summary("a", "Bank app")
        };
        assert_eq!(marks(&missing), [DEVICE_MISSING, IMPORTED]);
        // Drawn as text on the card, no pointer anywhere.
        let (t, _) = section(&[missing]);
        assert!(t.iter().any(|s| s == "· Device missing"));
        assert!(t.iter().any(|s| s == "· Imported"));
        // No device recorded: nothing is missing.
        let none = WorkspaceSummary {
            device: None,
            device_present: false,
            ..summary("b", "b")
        };
        assert!(marks(&none).is_empty());
    }

    #[test]
    fn delete_asks_first() {
        let w = summary("0123456789abcdef", "Bank app");
        let ctx = egui::Context::default();
        let mut actions = vec![];
        click(&ctx, DELETE, |ui| card_menu(ui, &w, &mut actions));
        let [Action::Dialog(d)] = actions.as_slice() else {
            panic!("a dialog");
        };
        let Dialog::Confirm {
            message, command, ..
        } = &**d
        else {
            panic!("a confirmation");
        };
        assert_eq!(
            message,
            "Delete Bank app? Its traffic, captures and notes are deleted. The device and its \
             snapshots stay."
        );
        assert!(
            matches!(&**command, Command::Workspace(WorkspaceCommand::Delete(id)) if id == "0123456789abcdef")
        );
        // While open on a device, Delete is off and says why as text.
        let open = WorkspaceSummary {
            open_on: Some("Pixel_9".into()),
            ..w.clone()
        };
        let mut actions = vec![];
        let t = texts(&ctx, |ui| card_menu(ui, &open, &mut actions));
        assert!(t.iter().any(|s| s == DELETE_WHILE_OPEN));
        click(&ctx, DELETE, |ui| card_menu(ui, &open, &mut actions));
        assert!(actions.is_empty());
        // The other entries.
        let mut actions = vec![];
        click(&ctx, EXPORT, |ui| card_menu(ui, &w, &mut actions));
        click(&ctx, REVEAL_LABEL, |ui| card_menu(ui, &w, &mut actions));
        click(&ctx, RENAME, |ui| card_menu(ui, &w, &mut actions));
        assert!(matches!(
            actions.as_slice(),
            [
                Action::ExportWorkspace(a),
                Action::RevealWorkspace(b),
                Action::Dialog(d),
            ] if a == &w.id && b == &w.id
                && matches!(&**d, Dialog::RenameWorkspace { id, name } if id == &w.id && name == "Bank app")
        ));
    }

    #[test]
    fn names_are_sanitized() {
        let hostile = format!(
            "evil\u{202e}gpj.exe\nsecond line\u{0007}{}",
            "x".repeat(10_000)
        );
        let w = WorkspaceSummary {
            imported: true,
            device: Some(DeviceRef {
                display_name: format!("dev\u{2066}ice\r\n{}", "y".repeat(10_000)),
                ..summary("a", "").device.unwrap()
            }),
            open_on: Some("Pixel_9".into()),
            ..summary("a", &hostile)
        };
        let clean = |s: &str| {
            !s.chars().any(|c| {
                c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
        };
        let (t, _) = section(std::slice::from_ref(&w));
        assert!(!t.is_empty());
        for s in &t {
            assert!(clean(s), "{s:?}");
            assert!(s.chars().count() <= 400, "{} characters", s.chars().count());
        }
        assert!(t.iter().any(|s| s.starts_with("evilgpj.exe␊second line␇")));
        assert!(clean(&title(&w)) && title(&w).chars().count() <= MAX_WORKSPACE_NAME + 1);
        assert!(clean(&detail_line(&w, 0)));
        assert!(clean(&open_line(&w).unwrap()));
        // The menu and the dialogs it opens carry the clean name too.
        let ctx = egui::Context::default();
        let mut actions = vec![];
        click(&ctx, DELETE, |ui| card_menu(ui, &w, &mut actions));
        click(&ctx, RENAME, |ui| card_menu(ui, &w, &mut actions));
        for a in &actions {
            let Action::Dialog(d) = a else { panic!() };
            let text = match &**d {
                Dialog::Confirm { message, .. } => message,
                Dialog::RenameWorkspace { name, .. } => name,
                _ => panic!(),
            };
            assert!(clean(text), "{text:?}");
            assert!(text.chars().count() < 300);
        }
    }
}
