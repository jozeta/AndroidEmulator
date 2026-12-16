//! Modal dialogs: settings, about, clone, confirm and the components list.

use crate::app::{Action, Dialog};
use crate::components_view::{self, ComponentsDialogView};
use crate::model::format_bytes;
use crate::theme;
use crate::widgets::{muted, primary_button};
use aemu_core::{Channel, Command, ProxySettings, SavedFilter, Settings};
use egui::{ComboBox, DragValue, Id, Modal, RichText, TextEdit, Ui};

/// What Settings edits before Save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsDraft {
    pub adb_port: u16,
    pub channel: Channel,
    pub stop_devices_on_quit: bool,
    /// Not edited here; carried so a save keeps it (as do the saved filters).
    pub panel_width: u16,
    pub saved_filters: Vec<SavedFilter>,
    pub remember_history: bool,
    /// Not edited here (the core keeps its own anyway); carried so the
    /// draft is the whole settings.
    pub default_identity: Option<String>,
    pub device_identities: std::collections::BTreeMap<String, String>,
    /// Not edited here yet (Settings → Proxy comes with the Traffic tab);
    /// carried so a save keeps it.
    pub proxy: ProxySettings,
}

impl SettingsDraft {
    pub fn from_settings(s: &Settings) -> SettingsDraft {
        SettingsDraft {
            adb_port: s.adb_port,
            channel: s.channel,
            stop_devices_on_quit: s.stop_devices_on_quit,
            panel_width: s.panel_width,
            saved_filters: s.saved_filters.clone(),
            remember_history: s.remember_history,
            default_identity: s.default_identity.clone(),
            device_identities: s.device_identities.clone(),
            proxy: s.proxy.clone(),
        }
    }

    pub fn to_settings(&self) -> Settings {
        Settings {
            adb_port: self.adb_port,
            channel: self.channel,
            stop_devices_on_quit: self.stop_devices_on_quit,
            panel_width: self.panel_width,
            saved_filters: self.saved_filters.clone(),
            remember_history: self.remember_history,
            default_identity: self.default_identity.clone(),
            device_identities: self.device_identities.clone(),
            proxy: self.proxy.clone(),
        }
    }
}

/// Shows the open dialog. Returns true when it should close.
pub fn show(
    ctx: &egui::Context,
    dialog: &mut Dialog,
    components: &ComponentsDialogView,
    restart_required: bool,
    actions: &mut Vec<Action>,
) -> bool {
    let response = Modal::new(Id::unique("dialog")).show(ctx, |ui| {
        ui.set_width(440.0);
        match dialog {
            Dialog::Settings(draft) => settings(ui, draft, restart_required, actions),
            Dialog::About => about(ui),
            Dialog::Components => components_view::show(ui, components, actions),
            Dialog::Clone {
                id,
                name,
                disk_bytes,
            } => clone_dialog(ui, id, name, *disk_bytes, actions),
            Dialog::Edit {
                id,
                name,
                ram_mb,
                cores,
                storage_gb,
            } => edit_dialog(ui, id, name, [ram_mb, cores, storage_gb], actions),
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

fn settings(
    ui: &mut Ui,
    draft: &mut SettingsDraft,
    restart_required: bool,
    actions: &mut Vec<Action>,
) -> bool {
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
            ui.add(
                DragValue::new(&mut draft.adb_port)
                    .range(0..=65535)
                    .custom_formatter(|n, _| {
                        if n == 0.0 {
                            "automatic".to_owned()
                        } else {
                            format!("{n}")
                        }
                    })
                    .custom_parser(|t| {
                        let t = t.trim();
                        if t.eq_ignore_ascii_case("automatic") {
                            Some(0.0)
                        } else {
                            t.parse().ok()
                        }
                    }),
            );
            ui.end_row();
        });
    let check = draft.to_settings().validate();
    if let Err(reason) = &check {
        let p = theme::palette_of(ui);
        ui.label(RichText::new(reason).color(p.bad_text));
    }
    if restart_required {
        muted(
            ui,
            "A saved adb port is waiting for the next start of the app.",
        );
    }
    ui.checkbox(
        &mut draft.stop_devices_on_quit,
        "Stop devices when the app quits",
    );
    ui.checkbox(
        &mut draft.remember_history,
        "Remember command history (adb and Shell tabs)",
    );
    muted(
        ui,
        "Off: the adb and Shell tabs' histories live in memory only. On: they are kept in private files in the app's data folder; lines that look like secrets are never written, risky commands are cut to the command name, and a Shell line is only kept when the screen echoed it (a password typed with echo off never is). Turning this off deletes the saved files; Clear history in either tab deletes its own.",
    );
    muted(
        ui,
        "Stable is the default. The channel applies at once; the adb port applies the next time the app starts.",
    );
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, check.is_ok(), "Save").clicked() {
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

fn edit_dialog(
    ui: &mut Ui,
    id: &str,
    name: &mut String,
    [ram_mb, cores, storage_gb]: [&mut u32; 3],
    actions: &mut Vec<Action>,
) -> bool {
    ui.heading("Edit device");
    ui.add_space(4.0);
    ui.label("Name");
    ui.add(TextEdit::singleline(name).desired_width(f32::INFINITY));
    egui::Grid::new("edit-grid")
        .num_columns(2)
        .spacing([16.0, 10.0])
        .show(ui, |ui| {
            ui.label("Memory (MB)");
            ui.add(DragValue::new(ram_mb).range(512..=32_768).speed(64));
            ui.end_row();
            ui.label("CPU cores");
            ui.add(DragValue::new(cores).range(1..=16));
            ui.end_row();
            ui.label("Storage (GB)");
            ui.add(DragValue::new(storage_gb).range(1..=512));
            ui.end_row();
        });
    muted(ui, "Changes apply the next time the device starts.");
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, !name.trim().is_empty(), "Save").clicked() {
            actions.push(Action::Send(Command::EditDevice {
                id: id.to_string(),
                display_name: name.trim().to_string(),
                ram_mb: *ram_mb,
                cores: *cores,
                storage_gb: *storage_gb,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saving_the_dialog_keeps_the_fields_it_does_not_edit() {
        let mut s = Settings {
            panel_width: 700,
            ..Settings::default()
        };
        s.add_saved_filter("Errors", "level:error").unwrap();
        s.default_identity = Some("0123456789abcdef".into());
        s.device_identities
            .insert("Pixel_9".into(), "fedcba9876543210".into());
        s.proxy.upstream_host = Some("127.0.0.1".into());
        s.proxy.upstream_port = Some(8080);
        s.proxy.block_quic = false;
        let mut draft = SettingsDraft::from_settings(&s);
        draft.stop_devices_on_quit = false;
        let saved = draft.to_settings();
        assert_eq!(saved.saved_filters, s.saved_filters);
        assert_eq!(saved.default_identity, s.default_identity);
        assert_eq!(saved.device_identities, s.device_identities);
        assert_eq!(saved.proxy, s.proxy);
        assert_eq!(saved.panel_width, 700);
        assert!(!saved.stop_devices_on_quit);
    }
}
