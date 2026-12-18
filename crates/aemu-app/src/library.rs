//! The device library: one card per device, with its actions.

use crate::app::{Action, Dialog};
use crate::first_run;
use crate::model::{
    Actions, Availability, action_availability, android_label, format_bytes, format_last_used,
    state_text, valid_snapshot_name,
};
use crate::theme;
use crate::view_state::AccelState;
use crate::widgets::{
    action_button, card, menu_item, muted, primary_button, state_color, status_dot,
    text_menu_button, truncate,
};
use crate::workspaces::{self, NEW_FROM_DEVICE, NewWorkspaceDraft};
use aemu_core::{
    AccelStatus, Command, DeviceKind, DeviceSummary, FormFactor, RunState, WorkspaceSummary,
};
use egui::{Layout, RichText, ScrollArea, TextEdit, Ui};
use std::collections::BTreeMap;

const EDIT_UNREADABLE: &str = "This device's hardware settings can't be read";
const NAME_LIMIT: usize = 60;

/// The Library's and a stopped device window's "start with `-tcpdump`".
pub const START_WITH_CAPTURE: &str = "Start with capture";
/// The "⋯" menu's switch for Chrome's command line without Vulkan.
const CHROME_FIX_LABEL: &str = "Chrome graphics fix (turn off Vulkan in Chrome)";
const CHROME_FIX_HOVER: &str = "Chrome draws corrupted blocks with Vulkan on some emulators. \
     Applied after every start; restart Chrome after a change.";

/// Whether the Chrome graphics fix can be switched for `d` (it needs root).
fn chrome_fix_availability(d: &DeviceSummary) -> Availability {
    match d.kind {
        DeviceKind::Research => Ok(()),
        DeviceKind::PlayStore => Err(aemu_core::CHROME_FIX_NEEDS_ROOT),
    }
}

/// Whether a device in `state` can be started with capture: only at launch
/// (the emulator takes `-tcpdump` then and only then).
pub fn start_with_capture_availability(state: &RunState) -> crate::model::Availability {
    match state {
        RunState::Stopped | RunState::Failed(_) => Ok(()),
        RunState::Running => Err("Capture starts with the device: stop it first"),
        _ => Err("Wait until the device has settled"),
    }
}

/// Starts device `id`, with or without a raw capture from boot.
pub fn start_command(id: &str, capture: bool) -> Command {
    Command::StartDevice {
        id: id.to_string(),
        cold_boot: false,
        snapshot: None,
        capture,
    }
}

pub struct LibraryView<'a> {
    pub devices: &'a [DeviceSummary],
    pub devices_loaded: bool,
    pub accel: &'a AccelState,
    pub emulator_installed: bool,
    pub now_unix: i64,
    pub snapshot_names: &'a mut BTreeMap<String, String>,
    pub workspaces: &'a [WorkspaceSummary],
}

pub fn show(ui: &mut Ui, v: LibraryView, actions: &mut Vec<Action>) {
    let LibraryView {
        devices,
        devices_loaded,
        accel,
        emulator_installed,
        now_unix,
        snapshot_names,
        workspaces,
    } = v;
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.heading("Devices");
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if !devices.is_empty() {
                        new_device_button(ui, actions);
                    }
                });
            });
            if let AccelState::Known(
                AccelStatus::NeedsSetup { .. }
                | AccelStatus::Unsupported { .. }
                | AccelStatus::Unknown { .. },
            )
            | AccelState::Checking = accel
            {
                card(ui, |ui| {
                    ui.label(RichText::new("Hardware acceleration").strong());
                    first_run::acceleration(ui, accel, emulator_installed, actions);
                });
            }
            if !devices_loaded {
                ui.add_space(24.0);
                ui.vertical_centered(|ui| ui.spinner());
            } else if devices.is_empty() {
                empty_state(ui, actions);
            }
            for d in devices {
                ui.push_id(&d.id, |ui| {
                    let names = snapshot_names.entry(d.id.clone()).or_default();
                    row(ui, d, now_unix, names, actions);
                });
            }
            if devices_loaded {
                workspaces::show_workspaces(ui, workspaces, now_unix, actions);
            }
            ui.add_space(8.0);
        });
}

fn new_device_button(ui: &mut Ui, actions: &mut Vec<Action>) {
    if primary_button(ui, true, "New device").clicked() {
        actions.push(Action::OpenWizard);
    }
}

fn empty_state(ui: &mut Ui, actions: &mut Vec<Action>) {
    ui.add_space(48.0);
    ui.vertical_centered(|ui| {
        ui.heading("No devices yet");
        muted(ui, "Create a virtual Android device to get started.");
        ui.add_space(8.0);
        new_device_button(ui, actions);
    });
}

fn kind_label(kind: DeviceKind) -> &'static str {
    kind.label()
}

fn form_label(form: FormFactor) -> &'static str {
    match form {
        FormFactor::Phone => "Phone",
        FormFactor::Tablet => "Tablet",
    }
}

fn row(
    ui: &mut Ui,
    d: &DeviceSummary,
    now_unix: i64,
    snapshot_name: &mut String,
    actions: &mut Vec<Action>,
) {
    let p = theme::palette_of(ui);
    let a = action_availability(&d.state);
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(truncate(&d.display_name, NAME_LIMIT))
                    .strong()
                    .size(16.0),
            );
            muted(ui, format!("· {}", kind_label(d.kind)));
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(state_text(d)).color(state_color(&p, &d.state)));
                status_dot(ui, state_color(&p, &d.state));
            });
        });
        muted(
            ui,
            format!(
                "{} · {} · {} · {}×{}",
                form_label(d.form_factor),
                android_label(&d.android_version, &d.api_level),
                truncate(&d.abi, 30),
                d.resolution.0,
                d.resolution.1
            ),
        );
        muted(ui, activity_line(d, now_unix));
        if let RunState::Failed(msg) = &d.state {
            ui.label(RichText::new(format!("Failed: {}", truncate(msg, 300))).color(p.bad_text));
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| buttons(ui, d, &a, snapshot_name, actions));
    });
}

/// The card's "Last used … · Disk use …" line.
fn activity_line(d: &DeviceSummary, now_unix: i64) -> String {
    format!(
        "Last used: {} · Disk use: {}",
        format_last_used(
            d.last_used.as_deref(),
            now_unix,
            aemu_platform::local_offset_secs
        ),
        format_bytes(d.disk_bytes)
    )
}

fn buttons(
    ui: &mut Ui,
    d: &DeviceSummary,
    a: &Actions,
    snapshot_name: &mut String,
    actions: &mut Vec<Action>,
) {
    let id = &d.id;
    let running = d.state == RunState::Running;
    if running {
        if action_button(ui, "Open", a.start) {
            actions.push(Action::OpenDevice(id.clone()));
        }
    } else if action_button(ui, "Start", a.start) {
        actions.push(Action::Send(start_command(id, false)));
    }
    if action_button(ui, "Stop", a.stop) {
        actions.push(Action::Send(Command::StopDevice(id.clone())));
    }
    if action_button(ui, "Restart", a.restart) {
        actions.push(Action::Send(Command::RestartDevice(id.clone())));
    }
    text_menu_button(ui, "Snapshots ▾", |ui| {
        snapshots_menu(ui, d, a, snapshot_name, actions)
    });
    ui.menu_button("⋯", |ui| more_menu(ui, d, a, actions))
        .response
        .on_hover_text("More actions");
}

fn snapshots_menu(
    ui: &mut Ui,
    d: &DeviceSummary,
    a: &Actions,
    snapshot_name: &mut String,
    actions: &mut Vec<Action>,
) {
    ui.set_min_width(280.0);
    ui.horizontal(|ui| {
        ui.add_enabled(
            a.save_snapshot.is_ok(),
            TextEdit::singleline(snapshot_name)
                .hint_text("Snapshot name")
                .desired_width(150.0),
        );
        let valid = valid_snapshot_name(snapshot_name);
        let name_check = if valid {
            Ok(())
        } else {
            Err("Use 1 to 40 letters, digits, - or _")
        };
        let allowed = a.save_snapshot.and(name_check);
        if action_button(ui, "Save", allowed) {
            actions.push(Action::Send(Command::SaveSnapshot {
                id: d.id.clone(),
                name: std::mem::take(snapshot_name),
            }));
            ui.close();
        }
    });
    if let Err(reason) = a.save_snapshot {
        muted(ui, reason);
    }
    ui.separator();
    if d.snapshots.is_empty() {
        muted(ui, "No snapshots yet");
    }
    for s in &d.snapshots {
        ui.horizontal(|ui| {
            ui.label(truncate(&s.name, NAME_LIMIT));
            muted(ui, format_bytes(s.size));
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                let can_delete = match d.state {
                    RunState::Starting | RunState::Booting | RunState::Stopping => {
                        Err("Wait until the device has settled")
                    }
                    _ => Ok(()),
                };
                if action_button(ui, "Delete", can_delete) {
                    actions.push(Action::dialog(Dialog::Confirm {
                        title: "Delete snapshot?".into(),
                        message: format!(
                            "The snapshot \"{}\" of {} will be deleted.",
                            truncate(&s.name, NAME_LIMIT),
                            truncate(&d.display_name, NAME_LIMIT)
                        ),
                        confirm: "Delete".into(),
                        command: Box::new(Command::DeleteSnapshot {
                            id: d.id.clone(),
                            name: s.name.clone(),
                        }),
                    }));
                    ui.close();
                }
                if action_button(ui, "Restore", a.restore_snapshot) {
                    let command = if d.state == RunState::Running {
                        Command::LoadSnapshot {
                            id: d.id.clone(),
                            name: s.name.clone(),
                        }
                    } else {
                        Command::StartDevice {
                            id: d.id.clone(),
                            cold_boot: false,
                            snapshot: Some(s.name.clone()),
                            capture: false,
                        }
                    };
                    actions.push(Action::Send(command));
                    ui.close();
                }
            });
        });
    }
}

fn more_menu(ui: &mut Ui, d: &DeviceSummary, a: &Actions, actions: &mut Vec<Action>) {
    ui.set_min_width(200.0);
    if menu_item(
        ui,
        START_WITH_CAPTURE,
        start_with_capture_availability(&d.state),
    ) {
        actions.push(Action::Send(start_command(&d.id, true)));
    }
    if menu_item(ui, NEW_FROM_DEVICE, Ok(())) {
        actions.push(Action::dialog(Dialog::NewWorkspace(
            NewWorkspaceDraft::for_device(&d.id),
        )));
    }
    if menu_item(ui, "Open device settings", a.open_settings) {
        actions.push(Action::Send(Command::OpenAndroidSettings(d.id.clone())));
    }
    let fix = chrome_fix_availability(d);
    let mut on = d.chrome_fix;
    let response = ui.add_enabled(fix.is_ok(), egui::Checkbox::new(&mut on, CHROME_FIX_LABEL));
    if response.changed() {
        actions.push(Action::Send(Command::SetChromeFix {
            id: d.id.clone(),
            on,
        }));
    }
    match fix {
        Ok(()) => response.on_hover_text(CHROME_FIX_HOVER),
        Err(reason) => response.on_disabled_hover_text(reason),
    };
    let edit = a.edit.and(match (d.ram_mb, d.cores, d.storage_gb) {
        (Some(_), Some(_), Some(_)) => Ok(()),
        _ => Err(EDIT_UNREADABLE),
    });
    if menu_item(ui, "Edit…", edit) {
        actions.push(Action::dialog(Dialog::Edit {
            id: d.id.clone(),
            name: d.display_name.clone(),
            ram_mb: d.ram_mb.unwrap_or(2048),
            cores: d.cores.unwrap_or(2),
            storage_gb: d.storage_gb.unwrap_or(8),
        }));
    }
    if menu_item(ui, "Clone…", a.clone) {
        actions.push(Action::dialog(Dialog::Clone {
            id: d.id.clone(),
            name: format!("{} copy", d.display_name),
            disk_bytes: d.disk_bytes,
        }));
    }
    if menu_item(ui, "Delete…", a.delete) {
        actions.push(Action::dialog(Dialog::Confirm {
            title: "Delete device?".into(),
            message: format!(
                "{} and all its data will be deleted. This can't be undone.",
                truncate(&d.display_name, NAME_LIMIT)
            ),
            confirm: "Delete".into(),
            command: Box::new(Command::DeleteDevice(d.id.clone())),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_use_is_always_shown() {
        let d = DeviceSummary {
            id: "d".into(),
            display_name: "d".into(),
            kind: DeviceKind::Research,
            form_factor: FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2424),
            state: RunState::Stopped,
            last_used: None,
            disk_bytes: 3 * 1024 * 1024 * 1024,
            snapshots: vec![],
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        };
        let line = activity_line(&d, 0);
        assert!(line.contains("Disk use: 3"), "{line}");
    }

    fn device(state: RunState) -> DeviceSummary {
        DeviceSummary {
            id: "d".into(),
            display_name: "d".into(),
            kind: DeviceKind::Research,
            form_factor: FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2424),
            state,
            last_used: None,
            disk_bytes: 0,
            snapshots: vec![],
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        }
    }

    /// One pass of the "⋯" menu's contents for `d`; returns its actions and
    /// where "Start with capture" was drawn.
    fn menu_pass(
        ctx: &egui::Context,
        d: &DeviceSummary,
        events: Vec<egui::Event>,
    ) -> (Vec<Action>, Option<egui::Rect>) {
        let a = action_availability(&d.state);
        let mut actions = vec![];
        let input = crate::panels::table::testing::input((400.0, 400.0), events);
        let mut output = ctx.run_ui(input, |ui| more_menu(ui, d, &a, &mut actions));
        output.textures_delta.clear();
        let rect = output.shapes.iter().find_map(|c| match &c.shape {
            egui::Shape::Text(t) if t.galley.text() == START_WITH_CAPTURE => {
                Some(t.visual_bounding_rect())
            }
            _ => None,
        });
        (actions, rect)
    }

    fn sends_capture_start(actions: &[Action]) -> bool {
        actions.iter().any(|a| {
            matches!(
                a,
                Action::Send(Command::StartDevice {
                    capture: true,
                    cold_boot: false,
                    snapshot: None,
                    id,
                }) if id == "d"
            )
        })
    }

    #[test]
    fn start_with_capture_menu_item_sends_the_command() {
        let ctx = egui::Context::default();
        let d = device(RunState::Stopped);
        let (_, rect) = menu_pass(&ctx, &d, vec![]);
        let at = rect.expect("the menu item is drawn").center();
        let [down, up] = crate::panels::table::testing::click_at(at);
        let (mut actions, _) = menu_pass(&ctx, &d, down);
        actions.extend(menu_pass(&ctx, &d, up).0);
        assert!(sends_capture_start(&actions));

        // A running device can't start a capture: the item is off.
        let ctx = egui::Context::default();
        let d = device(RunState::Running);
        let (_, rect) = menu_pass(&ctx, &d, vec![]);
        let [down, up] = crate::panels::table::testing::click_at(rect.unwrap().center());
        let (mut actions, _) = menu_pass(&ctx, &d, down);
        actions.extend(menu_pass(&ctx, &d, up).0);
        assert!(!sends_capture_start(&actions));
        assert!(start_with_capture_availability(&d.state).is_err());
    }

    /// Clicks the "⋯" menu entry drawn as `text` for `d`; its actions.
    fn click_menu_text(d: &DeviceSummary, text: &str) -> Vec<Action> {
        let ctx = egui::Context::default();
        let find = |output: &egui::FullOutput| {
            output.shapes.iter().find_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text() == text => Some(t.visual_bounding_rect()),
                _ => None,
            })
        };
        let pass = |events: Vec<egui::Event>| {
            let a = action_availability(&d.state);
            let mut actions = vec![];
            let input = crate::panels::table::testing::input((400.0, 400.0), events);
            let mut output = ctx.run_ui(input, |ui| more_menu(ui, d, &a, &mut actions));
            output.textures_delta.clear();
            (actions, find(&output))
        };
        let at = pass(vec![]).1.expect("the entry is drawn").center();
        let [down, up] = crate::panels::table::testing::click_at(at);
        let mut actions = pass(down).0;
        actions.extend(pass(up).0);
        actions
    }

    #[test]
    fn device_menu_offers_new_workspace() {
        for state in [RunState::Stopped, RunState::Running] {
            let actions = click_menu_text(&device(state), crate::workspaces::NEW_FROM_DEVICE);
            assert!(
                matches!(
                    actions.as_slice(),
                    [Action::Dialog(d)] if matches!(&**d, Dialog::NewWorkspace(draft)
                        if draft.device.as_deref() == Some("d")
                            && draft.snapshot.is_none()
                            && draft.name.is_empty())
                ),
                "{} actions",
                actions.len()
            );
        }
    }

    #[test]
    fn the_chrome_fix_entry_switches_it_and_is_off_for_play_store_devices() {
        let d = DeviceSummary {
            chrome_fix: true,
            ..device(RunState::Running)
        };
        let actions = click_menu_text(&d, CHROME_FIX_LABEL);
        assert!(
            matches!(
                actions.as_slice(),
                [Action::Send(Command::SetChromeFix { id, on: false })] if id == "d"
            ),
            "{} actions",
            actions.len()
        );
        let play = DeviceSummary {
            kind: DeviceKind::PlayStore,
            ..device(RunState::Stopped)
        };
        assert!(click_menu_text(&play, CHROME_FIX_LABEL).is_empty());
        assert_eq!(
            chrome_fix_availability(&play),
            Err(aemu_core::CHROME_FIX_NEEDS_ROOT)
        );
        assert_eq!(chrome_fix_availability(&d), Ok(()));
    }
}
