//! Modal dialogs: settings, about, clone, confirm and the components list.

use crate::app::{Action, Dialog};
use crate::components_view::{self, ComponentsDialogView};
use crate::model::{format_bytes, valid_adb_port};
use crate::theme;
use crate::widgets::{muted, primary_button};
use aemu_core::{Channel, Command, Settings};
use egui::{ComboBox, DragValue, Id, Modal, RichText, TextEdit, Ui};

/// What Settings edits before Save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsDraft {
    pub adb_port: u16,
    pub channel: Channel,
    pub stop_devices_on_quit: bool,
}

impl SettingsDraft {
    pub fn from_settings(s: &Settings) -> SettingsDraft {
        SettingsDraft {
            adb_port: s.adb_port,
            channel: s.channel,
            stop_devices_on_quit: s.stop_devices_on_quit,
        }
    }

    pub fn to_settings(&self) -> Settings {
        Settings {
            adb_port: self.adb_port,
            channel: self.channel,
            stop_devices_on_quit: self.stop_devices_on_quit,
        }
    }
}

/// Shows the open dialog. Returns true when it should close.
pub fn show(
    ctx: &egui::Context,
    dialog: &mut Dialog,
    components: &ComponentsDialogView,
    actions: &mut Vec<Action>,
) -> bool {
    let response = Modal::new(Id::unique("dialog")).show(ctx, |ui| {
        ui.set_width(440.0);
        match dialog {
            Dialog::Settings(draft) => settings(ui, draft, actions),
            Dialog::About => about(ui),
            Dialog::Components => components_view::show(ui, components, actions),
            Dialog::Clone {
                id,
                name,
                disk_bytes,
            } => clone_dialog(ui, id, name, *disk_bytes, actions),
            Dialog::Confirm {
                title,
                message,
                confirm,
                command,
            } => confirm_dialog(ui, title, message, confirm, command, actions),
        }
    });
    response.inner || response.should_close()
}

fn settings(ui: &mut Ui, draft: &mut SettingsDraft, actions: &mut Vec<Action>) -> bool {
    ui.heading("Settings");
    ui.add_space(4.0);
    egui::Grid::new("settings-grid")
        .num_columns(2)
        .spacing([16.0, 10.0])
        .show(ui, |ui| {
            ui.label("Component channel");
            ComboBox::from_id_salt("channel")
                .selected_text(channel_name(draft.channel))
                .show_ui(ui, |ui| {
                    for c in [
                        Channel::Stable,
                        Channel::Beta,
                        Channel::Dev,
                        Channel::Canary,
                    ] {
                        ui.selectable_value(&mut draft.channel, c, channel_name(c));
                    }
                });
            ui.end_row();
            ui.label("adb port");
            ui.add(DragValue::new(&mut draft.adb_port).range(1..=65535));
            ui.end_row();
        });
    let port = valid_adb_port(draft.adb_port);
    if let Err(reason) = port {
        let p = theme::palette_of(ui);
        ui.label(RichText::new(reason).color(p.bad_text));
    }
    ui.checkbox(
        &mut draft.stop_devices_on_quit,
        "Stop devices when the app quits",
    );
    muted(
        ui,
        "Stable is the default. The channel and the adb port apply the next time the app starts.",
    );
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, port.is_ok(), "Save").clicked() {
            actions.push(Action::SaveSettings(draft.to_settings()));
            close = true;
        }
        if ui.button("Cancel").clicked() {
            close = true;
        }
    });
    close
}

fn channel_name(c: Channel) -> &'static str {
    match c {
        Channel::Stable => "Stable",
        Channel::Beta => "Beta",
        Channel::Dev => "Dev",
        Channel::Canary => "Canary",
    }
}

fn about(ui: &mut Ui) -> bool {
    ui.heading("AndroidEmulator");
    muted(ui, format!("Version {}", aemu_platform::app_version()));
    ui.add_space(8.0);
    ui.label("A small desktop app that runs Google's Android Emulator, with tools for developers and security researchers.");
    ui.add_space(4.0);
    ui.label(
        "The emulator, platform-tools and system images are Google's software. They are \
         downloaded from Google when you first run the app and are covered by the Android \
         Software Development Kit License, which you accept before the download. They are not \
         part of this app. Android is a trademark of Google LLC.",
    );
    ui.add_space(8.0);
    ui.button("Close").clicked()
}

fn clone_dialog(
    ui: &mut Ui,
    id: &str,
    name: &mut String,
    disk_bytes: u64,
    actions: &mut Vec<Action>,
) -> bool {
    ui.heading("Clone device");
    ui.add_space(4.0);
    ui.label("Name of the copy");
    ui.add(TextEdit::singleline(name).desired_width(f32::INFINITY));
    muted(
        ui,
        format!(
            "The copy needs about {} of free disk space.",
            format_bytes(disk_bytes)
        ),
    );
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, !name.trim().is_empty(), "Clone").clicked() {
            actions.push(Action::Send(Command::CloneDevice {
                id: id.to_string(),
                new_name: name.trim().to_string(),
            }));
            close = true;
        }
        if ui.button("Cancel").clicked() {
            close = true;
        }
    });
    close
}

fn confirm_dialog(
    ui: &mut Ui,
    title: &str,
    message: &str,
    confirm: &str,
    command: &Command,
    actions: &mut Vec<Action>,
) -> bool {
    ui.heading(title);
    ui.add_space(4.0);
    ui.label(message);
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        // The destructive choice is not the accent button.
        if ui.button(confirm).clicked() {
            actions.push(Action::Send(command.clone()));
            close = true;
        }
        if primary_button(ui, true, "Cancel").clicked() {
            close = true;
        }
    });
    close
}
