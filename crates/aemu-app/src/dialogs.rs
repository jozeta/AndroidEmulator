//! Modal dialogs: settings, certificates, about, clone, confirm, the
//! components list and the workspace dialogs, and the license text box the
//! license screens share.

use crate::app::{Action, Dialog};
use crate::certs_settings::{self, CertsData};
use crate::components_view::{self, ComponentsDialogView};
use crate::model::format_bytes;
use crate::theme;
use crate::widgets::{muted, primary_button};
use aemu_core::{Channel, Command, DeviceSummary, ProxySettings, SavedFilter, Settings};
use egui::{ComboBox, DragValue, Id, Modal, RichText, TextEdit, Ui};

/// Shown under the upstream proxy when it isn't on this computer.
pub const NON_LOOPBACK: &str = "Traffic will go to another computer";
/// Settings' row of the backups the file viewer keeps before a save.
pub const BACKUPS_TITLE: &str = "Backups of edited files";
/// Delete all…'s confirm.
pub const DELETE_BACKUPS_QUESTION: &str =
    "Delete every backup of edited files? This can't be undone.";

/// The upstream proxy presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamPreset {
    None,
    Burp,
    Mitmproxy,
    HttpToolkit,
    Custom,
}

impl UpstreamPreset {
    pub const ALL: [UpstreamPreset; 5] = [
        UpstreamPreset::None,
        UpstreamPreset::Burp,
        UpstreamPreset::Mitmproxy,
        UpstreamPreset::HttpToolkit,
        UpstreamPreset::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            UpstreamPreset::None => "None (connect directly)",
            UpstreamPreset::Burp => "Burp Suite (127.0.0.1:8080)",
            UpstreamPreset::Mitmproxy => "mitmproxy (127.0.0.1:8080)",
            UpstreamPreset::HttpToolkit => "HTTP Toolkit (127.0.0.1:8000)",
            UpstreamPreset::Custom => "Custom",
        }
    }

    /// The host and port a preset fills in.
    fn address(self) -> Option<(&'static str, u16)> {
        match self {
            UpstreamPreset::Burp | UpstreamPreset::Mitmproxy => Some(("127.0.0.1", 8080)),
            UpstreamPreset::HttpToolkit => Some(("127.0.0.1", 8000)),
            UpstreamPreset::None | UpstreamPreset::Custom => None,
        }
    }
}

/// What Settings → Proxy edits before Save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySettingsDraft {
    pub preset: UpstreamPreset,
    pub host: String,
    pub port: String,
    /// The upstream CA file's path (empty: none).
    pub ca: String,
    pub accept_invalid: bool,
    pub block_quic: bool,
    /// "Accept invalid upstream certificates" was switched on and waits for
    /// the confirmation.
    pub confirm_accept_invalid: bool,
}

/// Shown while "Accept invalid upstream certificates" waits for its
/// confirmation, and under it while on.
pub const ACCEPT_INVALID_WARNING: &str = "The proxy will accept any server certificate, so anyone between this computer and a server can read and change the traffic. Use it only for a test server you trust.";

impl ProxySettingsDraft {
    pub fn from_settings(p: &ProxySettings) -> ProxySettingsDraft {
        let host = p.upstream_host.clone().unwrap_or_default();
        let port = p.upstream_port.map(|n| n.to_string()).unwrap_or_default();
        // Burp and mitmproxy share an address; it shows as the first.
        let preset = match (p.upstream_host.as_deref(), p.upstream_port) {
            (None, None) => UpstreamPreset::None,
            (Some(h), Some(n)) => UpstreamPreset::ALL
                .into_iter()
                .find(|preset| preset.address() == Some((h, n)))
                .unwrap_or(UpstreamPreset::Custom),
            _ => UpstreamPreset::Custom,
        };
        ProxySettingsDraft {
            preset,
            host,
            port,
            ca: p
                .upstream_ca
                .as_ref()
                .map(|c| c.display().to_string())
                .unwrap_or_default(),
            accept_invalid: p.accept_invalid_upstream,
            block_quic: p.block_quic,
            confirm_accept_invalid: false,
        }
    }

    /// The port field's number; `Err` when it isn't one.
    fn port_number(&self) -> Result<Option<u16>, String> {
        let t = self.port.trim();
        if t.is_empty() {
            return Ok(None);
        }
        t.parse::<u16>()
            .map(Some)
            .map_err(|_| "The upstream proxy port must be 1 to 65535".to_string())
    }

    pub fn to_settings(&self) -> ProxySettings {
        let host = self.host.trim();
        let ca = self.ca.trim();
        ProxySettings {
            upstream_host: (!host.is_empty()).then(|| host.to_string()),
            // A port that isn't a number is refused by `problem` first.
            upstream_port: self.port_number().ok().flatten(),
            upstream_ca: (!ca.is_empty()).then(|| std::path::PathBuf::from(ca)),
            accept_invalid_upstream: self.accept_invalid,
            block_quic: self.block_quic,
        }
    }

    /// What the core can't tell from the settings: a port that isn't a
    /// number.
    fn problem(&self) -> Option<String> {
        self.port_number().err()
    }

    pub fn set_preset(&mut self, preset: UpstreamPreset) {
        self.preset = preset;
        match preset.address() {
            Some((host, port)) => {
                self.host = host.to_string();
                self.port = port.to_string();
            }
            None if preset == UpstreamPreset::None => {
                self.host.clear();
                self.port.clear();
            }
            None => {}
        }
    }

    /// Switching "Accept invalid upstream certificates" on asks first; off
    /// is at once.
    pub fn set_accept_invalid(&mut self, on: bool) {
        if on && !self.accept_invalid {
            self.confirm_accept_invalid = true;
        } else if !on {
            self.accept_invalid = false;
            self.confirm_accept_invalid = false;
        }
    }

    pub fn confirm_accept_invalid(&mut self, yes: bool) {
        if self.confirm_accept_invalid {
            self.accept_invalid = yes;
        }
        self.confirm_accept_invalid = false;
    }

    /// [`NON_LOOPBACK`] when the upstream proxy is on another computer.
    pub fn warning(&self) -> Option<&'static str> {
        let host = self.host.trim();
        if host.is_empty() {
            return None;
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let local = bare.eq_ignore_ascii_case("localhost")
            || bare
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        (!local).then_some(NON_LOOPBACK)
    }
}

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
    pub proxy: ProxySettingsDraft,
    /// Not edited here (changed from the Traffic tab); carried so the
    /// draft is the whole settings.
    pub traffic: aemu_core::TrafficPrefs,
    /// Not edited here either (the Traffic tab's Intercept view); carried
    /// so the draft is the whole settings.
    pub intercept: aemu_core::InterceptSettings,
    /// Not edited here either (the Traffic tab's Match & Replace); carried
    /// so the draft is the whole settings.
    pub match_replace: aemu_core::MatchReplaceSettings,
    /// Not edited here either (the AI connection section sends its own
    /// commands; the core keeps the live port); carried so the draft is
    /// the whole settings.
    pub mcp: aemu_core::McpSettings,
    /// The AI connection section's own state (not a setting).
    pub mcp_ui: crate::mcp_settings::McpDraft,
    /// The settings last checked and the answer (checking reads the
    /// upstream CA file, so it runs only when the draft changed).
    checked: Option<(Settings, Result<(), String>)>,
    /// The backups row's Delete all… asks (not a setting).
    confirm_delete_backups: bool,
    /// How many checks ran (tests).
    #[cfg(test)]
    checks: usize,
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
            proxy: ProxySettingsDraft::from_settings(&s.proxy),
            traffic: s.traffic.clone(),
            intercept: s.intercept.clone(),
            match_replace: s.match_replace.clone(),
            mcp: s.mcp.clone(),
            mcp_ui: crate::mcp_settings::McpDraft::default(),
            checked: None,
            confirm_delete_backups: false,
            #[cfg(test)]
            checks: 0,
        }
    }

    /// Whether the draft can be saved, or why not (the core's
    /// `Settings::validate` message). Checking reads the upstream CA file,
    /// so the answer is kept until the draft changes.
    pub fn check(&mut self) -> Result<(), String> {
        if let Some(problem) = self.proxy.problem() {
            return Err(problem);
        }
        let settings = self.to_settings();
        if let Some((checked, answer)) = &self.checked
            && *checked == settings
        {
            return answer.clone();
        }
        let answer = settings.validate();
        #[cfg(test)]
        {
            self.checks += 1;
        }
        self.checked = Some((settings, answer.clone()));
        answer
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
            proxy: self.proxy.to_settings(),
            traffic: self.traffic.clone(),
            intercept: self.intercept.clone(),
            match_replace: self.match_replace.clone(),
            // Not edited here: the core keeps the live list.
            highlights: aemu_core::HighlightSettings::default(),
            mcp: self.mcp.clone(),
        }
    }
}

/// What follows a dialog that closed: Settings again (with its unsaved
/// edits) after Certificates opened from it. The identity choices come from
/// `settings` as they are now, since Certificates may have changed them.
pub fn after_close(dialog: Dialog, settings: Option<&Settings>) -> Option<Dialog> {
    let Dialog::Certificates(mut certs) = dialog else {
        return None;
    };
    let mut draft = certs.back.take()?;
    if let Some(s) = settings {
        draft.default_identity = s.default_identity.clone();
        draft.device_identities = s.device_identities.clone();
    }
    Some(Dialog::Settings(draft))
}

/// Shows the open dialog. Returns true when it should close.
#[allow(clippy::too_many_arguments)]
pub fn show(
    ctx: &egui::Context,
    dialog: &mut Dialog,
    components: &ComponentsDialogView,
    certs: &CertsData,
    restart_required: bool,
    backups: Option<(u64, u64)>,
    mcp: &crate::mcp_settings::McpView,
    devices: &[DeviceSummary],
    actions: &mut Vec<Action>,
) -> bool {
    let response = Modal::new(Id::unique("dialog")).show(ctx, |ui| {
        // The identities table needs the room.
        let width = match dialog {
            Dialog::Certificates(_) => 640.0,
            // A license line is up to 100 monospace characters.
            Dialog::Licenses => (ctx.content_rect().width() - 80.0).clamp(400.0, 820.0),
            _ => 440.0,
        };
        ui.set_width(width);
        match dialog {
            Dialog::Certificates(s) => certs_settings::show(ui, s, certs, actions),
            Dialog::Settings(draft) => settings(ui, draft, restart_required, backups, mcp, actions),
            Dialog::About => about(ui, actions),
            Dialog::Licenses => licenses(ui, actions),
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
            Dialog::NewWorkspace(draft) => {
                crate::workspaces::new_workspace_dialog(ui, draft, devices, actions)
            }
            Dialog::RenameWorkspace { id, name } => {
                crate::workspaces::rename_dialog(ui, id, name, actions)
            }
        }
    });
    response.inner || response.should_close()
}

fn settings(
    ui: &mut Ui,
    draft: &mut SettingsDraft,
    restart_required: bool,
    backups: Option<(u64, u64)>,
    mcp: &crate::mcp_settings::McpView,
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
    ui.label(RichText::new("Certificates").strong());
    muted(
        ui,
        "The proxy signs with a certificate identity whose private key stays in the system's key store.",
    );
    let mut manage = false;
    if ui
        .button("Manage certificates…")
        .on_hover_text(
            "Your changes here are kept: Settings comes back when you close Certificates",
        )
        .clicked()
    {
        actions.push(Action::OpenCertificates(Some(Box::new(draft.clone()))));
        manage = true;
    }
    ui.add_space(8.0);
    backups_section(ui, draft, backups, actions);
    ui.add_space(8.0);
    proxy_section(ui, &mut draft.proxy);
    ui.add_space(8.0);
    crate::mcp_settings::section(ui, &mut draft.mcp_ui, mcp, actions);
    let check = draft.check();
    if let Err(reason) = &check {
        let p = theme::palette_of(ui);
        ui.add(egui::Label::new(RichText::new(reason).color(p.bad_text)).wrap());
    }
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
    close || manage
}

/// Settings → Backups of edited files: their total size and count (asked
/// when Settings opens) and Delete all…, which asks first.
fn backups_section(
    ui: &mut Ui,
    draft: &mut SettingsDraft,
    backups: Option<(u64, u64)>,
    actions: &mut Vec<Action>,
) {
    ui.label(RichText::new(BACKUPS_TITLE).strong());
    muted(
        ui,
        "Before the first save of an edited device file, the file viewer keeps its original \
         here, in owner-only files in the app's data folder (at most 200 files and 1 GiB per \
         device; the oldest go first). They are never part of a workspace export.",
    );
    let any = match backups {
        None => {
            ui.label("Counting…");
            false
        }
        Some((_, 0)) => {
            ui.label("No backups");
            false
        }
        Some((bytes, 1)) => {
            ui.label(format!("{} in 1 file", format_bytes(bytes)));
            true
        }
        Some((bytes, files)) => {
            ui.label(format!("{} in {files} files", format_bytes(bytes)));
            true
        }
    };
    if draft.confirm_delete_backups {
        ui.label(DELETE_BACKUPS_QUESTION);
        ui.horizontal(|ui| {
            // The destructive choice is not the accent button.
            if ui.button("Delete all").clicked() {
                actions.push(Action::Send(Command::FileBackups(
                    aemu_core::BackupsCommand::DeleteAll,
                )));
                draft.confirm_delete_backups = false;
            }
            if primary_button(ui, true, "Cancel").clicked() {
                draft.confirm_delete_backups = false;
            }
        });
    } else if ui
        .add_enabled(any, egui::Button::new("Delete all…"))
        .clicked()
    {
        draft.confirm_delete_backups = true;
    }
}

/// Settings → Proxy: the upstream proxy (a preset or host and port), an
/// extra CA file, accepting invalid upstream certificates (asked first) and
/// the QUIC default.
fn proxy_section(ui: &mut Ui, p: &mut ProxySettingsDraft) {
    ui.label(RichText::new("Proxy").strong());
    egui::Grid::new("proxy-grid")
        .num_columns(2)
        .spacing([16.0, 10.0])
        .show(ui, |ui| {
            ui.label("Upstream proxy");
            let mut preset = p.preset;
            ComboBox::from_id_salt("upstream-preset")
                .width(240.0)
                .selected_text(preset.label())
                .show_ui(ui, |ui| {
                    for choice in UpstreamPreset::ALL {
                        ui.selectable_value(&mut preset, choice, choice.label());
                    }
                });
            if preset != p.preset {
                p.set_preset(preset);
            }
            ui.end_row();
            if p.preset != UpstreamPreset::None {
                ui.label("Host and port");
                ui.horizontal(|ui| {
                    let host = ui.add(
                        TextEdit::singleline(&mut p.host)
                            .hint_text("127.0.0.1")
                            .char_limit(253)
                            .desired_width(170.0),
                    );
                    let port = ui.add(
                        TextEdit::singleline(&mut p.port)
                            .hint_text("8080")
                            .char_limit(5)
                            .desired_width(60.0),
                    );
                    if host.changed() || port.changed() {
                        p.preset = UpstreamPreset::Custom;
                    }
                });
                ui.end_row();
            }
            ui.label("Upstream CA file");
            ui.add(
                TextEdit::singleline(&mut p.ca)
                    .hint_text("Path to a PEM file (optional)")
                    .char_limit(4096)
                    .desired_width(240.0),
            )
            .on_hover_text(
                "Extra CA certificates the proxy trusts for servers (PEM, at most 1 MiB)",
            );
            ui.end_row();
        });
    if let Some(warning) = p.warning() {
        let color = theme::palette_of(ui).warn_text;
        ui.label(RichText::new(warning).color(color));
    }
    let mut accept = p.accept_invalid || p.confirm_accept_invalid;
    if ui
        .checkbox(&mut accept, "Accept invalid upstream certificates")
        .changed()
    {
        p.set_accept_invalid(accept);
    }
    if p.confirm_accept_invalid || p.accept_invalid {
        let color = theme::palette_of(ui).warn_text;
        ui.add(egui::Label::new(RichText::new(ACCEPT_INVALID_WARNING).color(color)).wrap());
    }
    if p.confirm_accept_invalid {
        ui.horizontal(|ui| {
            // The risky choice is not the accent button.
            if ui.button("Accept invalid certificates").clicked() {
                p.confirm_accept_invalid(true);
            }
            if primary_button(ui, true, "Cancel").clicked() {
                p.confirm_accept_invalid(false);
            }
        });
    }
    ui.checkbox(&mut p.block_quic, "Block QUIC when the proxy goes on")
        .on_hover_text("Research devices only (needs root)");
    muted(
        ui,
        "Research devices only: blocking UDP 443 makes apps use HTTPS, which the proxy sees. Each device's Traffic tab can switch it too.",
    );
}

fn channel_name(c: Channel) -> &'static str {
    match c {
        Channel::Stable => "Stable",
        Channel::Beta => "Beta",
        Channel::Dev => "Dev",
        Channel::Canary => "Canary",
    }
}

/// About's button that opens the third-party license notices.
pub const THIRD_PARTY_BUTTON: &str = "Third-party licenses…";

fn about(ui: &mut Ui, actions: &mut Vec<Action>) -> bool {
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
    ui.add_space(4.0);
    ui.label(
        "AndroidEmulator is open-source software under the MIT License and contains \
         open-source components under their own licenses.",
    );
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if ui.button(THIRD_PARTY_BUTTON).clicked() {
            actions.push(Action::dialog(Dialog::Licenses));
        }
        close = ui.button("Close").clicked();
    });
    close
}

/// The third-party license notices, from About.
fn licenses(ui: &mut Ui, actions: &mut Vec<Action>) -> bool {
    ui.heading("Third-party licenses");
    muted(
        ui,
        "The licenses of the open-source software inside AndroidEmulator. Select text to copy it.",
    );
    ui.add_space(6.0);
    let height = (ui.ctx().content_rect().height() - 260.0).clamp(160.0, 520.0);
    crate::notices::show(ui, height);
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if ui.button("Back").clicked() {
            actions.push(Action::dialog(Dialog::About));
        }
        if ui.button("Copy all").clicked() {
            ui.ctx().copy_text(crate::notices::NOTICES.to_string());
        }
        close = ui.button("Close").clicked();
    });
    close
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

/// Plain text (a license, a trace call) in a fixed-height box that scrolls:
/// read-only, never markup (`salt` keeps its scroll place apart).
pub fn text_box(ui: &mut Ui, text: &str, salt: &str, height: f32) {
    text_box_marked(
        ui,
        text,
        salt,
        height,
        (&aemu_core::Highlighter::empty(), &[]),
    );
}

/// As [`text_box`], with the highlight words' `marks` (ranges of `text`)
/// on their colours.
pub fn text_box_marked(
    ui: &mut Ui,
    text: &str,
    salt: &str,
    height: f32,
    (hl, marks): (&aemu_core::Highlighter, &[aemu_core::Mark]),
) {
    let p = theme::palette_of(ui);
    egui::Frame::new()
        .fill(p.code)
        .corner_radius(egui::CornerRadius::same(9))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt(salt)
                .max_height(height)
                .show(ui, |ui| {
                    let mut text: &str = text;
                    let edit = TextEdit::multiline(&mut text)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .frame(egui::Frame::NONE);
                    if marks.is_empty() {
                        ui.add(edit);
                        return;
                    }
                    // The text never changes (read-only), so the marks
                    // always fit it.
                    let mut layouter = |ui: &Ui, buf: &dyn egui::TextBuffer, wrap: f32| {
                        let font = egui::TextStyle::Monospace.resolve(ui.style());
                        let color = ui.visuals().text_color();
                        let mut job =
                            crate::panels::marks::marked_job(buf.as_str(), marks, hl, &font, color);
                        job.wrap.max_width = wrap;
                        ui.fonts_mut(|f| f.layout_job(job))
                    };
                    ui.add(edit.layouter(&mut layouter));
                });
        });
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

    /// "Manage certificates…" keeps the Settings draft: Certificates opens
    /// with it, and closing Certificates brings Settings back with the
    /// edits, its identity choices taken from the settings as they are now
    /// (Certificates may have changed them).
    #[test]
    fn manage_certificates_keeps_the_settings_draft() {
        use crate::panels::table::testing::{click_at, input};
        let mut draft = SettingsDraft::from_settings(&Settings::default());
        draft.stop_devices_on_quit = false;
        draft.proxy.host = "typed.example".into();
        let ctx = egui::Context::default();
        let mut pass = |events: Vec<egui::Event>| {
            let mut actions = vec![];
            let mut close = false;
            let mut output = ctx.run_ui(input((600.0, 1600.0), events), |ui| {
                close = settings(
                    ui,
                    &mut draft,
                    false,
                    None,
                    &Default::default(),
                    &mut actions,
                );
            });
            output.textures_delta.clear();
            let at = output.shapes.iter().find_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text() == "Manage certificates…" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            });
            (actions, close, at)
        };
        pass(vec![]);
        let (_, _, at) = pass(vec![]);
        let [down, up] = click_at(at.expect("the button"));
        let (mut actions, _, _) = pass(down);
        let (more, close, _) = pass(up);
        actions.extend(more);
        assert!(close, "Settings makes way for Certificates");
        let back = actions
            .into_iter()
            .find_map(|a| match a {
                Action::OpenCertificates(back) => Some(back),
                _ => None,
            })
            .expect("opens Certificates")
            .expect("with the draft");
        assert!(!back.stop_devices_on_quit);
        assert_eq!(back.proxy.host, "typed.example");
        // Certificates closes: Settings is back, with the identities of now.
        let mut certs = crate::certs_settings::CertsSettings::new(0);
        certs.back = Some(back);
        let now = Settings {
            default_identity: Some("0123456789abcdef".into()),
            ..Settings::default()
        };
        let Some(Dialog::Settings(d)) =
            after_close(Dialog::Certificates(Box::new(certs)), Some(&now))
        else {
            panic!("Settings again");
        };
        assert!(!d.stop_devices_on_quit);
        assert_eq!(d.proxy.host, "typed.example");
        assert_eq!(d.default_identity, now.default_identity);
        // Opened from the library footer: nothing comes back.
        let plain = Dialog::Certificates(Box::new(crate::certs_settings::CertsSettings::new(0)));
        assert!(after_close(plain, Some(&now)).is_none());
        assert!(after_close(Dialog::About, Some(&now)).is_none());
    }

    /// The texts one pass of the Settings dialog draws.
    fn settings_texts(draft: &mut SettingsDraft) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            let mut actions = vec![];
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                settings(ui, draft, false, None, &Default::default(), &mut actions);
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
        }
        texts
    }

    #[test]
    fn settings_shows_backup_usage_and_delete_all_confirms() {
        use crate::workspaces::testing::{click, texts};
        let ctx = egui::Context::default();
        let mut draft = SettingsDraft::from_settings(&Settings::default());
        // Asked when Settings opens: waiting for the answer.
        let t = texts(&ctx, |ui| {
            settings(
                ui,
                &mut draft,
                false,
                None,
                &Default::default(),
                &mut vec![],
            );
        });
        assert!(t.iter().any(|s| s == BACKUPS_TITLE), "{t:?}");
        assert!(t.iter().any(|s| s == "Counting…"), "{t:?}");
        let usage = Some((3 * 1024 * 1024, 4));
        let t = texts(&ctx, |ui| {
            settings(
                ui,
                &mut draft,
                false,
                usage,
                &Default::default(),
                &mut vec![],
            );
        });
        assert!(t.iter().any(|s| s == "3.0 MB in 4 files"), "{t:?}");
        // Delete all… asks first.
        let mut actions = vec![];
        click(&ctx, "Delete all…", |ui| {
            settings(
                ui,
                &mut draft,
                false,
                usage,
                &Default::default(),
                &mut actions,
            );
        });
        assert!(actions.is_empty());
        let t = texts(&ctx, |ui| {
            settings(
                ui,
                &mut draft,
                false,
                usage,
                &Default::default(),
                &mut vec![],
            );
        });
        assert!(t.iter().any(|s| s == DELETE_BACKUPS_QUESTION), "{t:?}");
        click(&ctx, "Delete all", |ui| {
            settings(
                ui,
                &mut draft,
                false,
                usage,
                &Default::default(),
                &mut actions,
            );
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Send(Command::FileBackups(
                aemu_core::BackupsCommand::DeleteAll
            ))]
        ));
        // No backups: nothing to delete.
        let t = texts(&ctx, |ui| {
            settings(
                ui,
                &mut draft,
                false,
                Some((0, 0)),
                &Default::default(),
                &mut vec![],
            );
        });
        assert!(t.iter().any(|s| s == "No backups"), "{t:?}");
    }

    #[test]
    fn settings_proxy_section_shows_core_validation_and_non_loopback_warning() {
        let mut draft = SettingsDraft::from_settings(&Settings::default());
        assert_eq!(draft.proxy.preset, UpstreamPreset::None);
        assert_eq!(draft.check(), Ok(()));
        // A bad host: the core's own message, shown in the dialog.
        draft.proxy.preset = UpstreamPreset::Custom;
        draft.proxy.host = "bad host".into();
        draft.proxy.port = "8080".into();
        let core = draft.to_settings().validate().expect_err("core refuses");
        assert_eq!(draft.check(), Err(core.clone()));
        assert!(settings_texts(&mut draft).contains(&core));
        // A port that isn't a number is named too.
        draft.proxy.host = "127.0.0.1".into();
        draft.proxy.port = "80x".into();
        assert!(draft.check().is_err());
        // Another computer: allowed, with the warning.
        draft.proxy.host = "192.168.1.20".into();
        draft.proxy.port = "8080".into();
        assert_eq!(draft.check(), Ok(()));
        assert_eq!(draft.proxy.warning(), Some(NON_LOOPBACK));
        assert!(settings_texts(&mut draft).iter().any(|t| t == NON_LOOPBACK));
        // The presets are on this computer.
        for (preset, port) in [
            (UpstreamPreset::Burp, 8080),
            (UpstreamPreset::Mitmproxy, 8080),
            (UpstreamPreset::HttpToolkit, 8000),
        ] {
            draft.proxy.set_preset(preset);
            let p = draft.to_settings().proxy;
            assert_eq!(
                (p.upstream_host.as_deref(), p.upstream_port),
                (Some("127.0.0.1"), Some(port))
            );
            assert_eq!(draft.proxy.warning(), None);
        }
        draft.proxy.set_preset(UpstreamPreset::None);
        let p = draft.to_settings().proxy;
        assert_eq!((p.upstream_host, p.upstream_port), (None, None));
        // The check reads the CA file: it runs only when the draft changed.
        let dir = tempfile::tempdir().expect("dir");
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "not a certificate").expect("write");
        draft.proxy.ca = ca.display().to_string();
        let before = draft.checks;
        let refused = draft.check();
        assert!(refused.is_err(), "{refused:?}");
        for _ in 0..5 {
            assert_eq!(draft.check(), refused);
        }
        assert_eq!(draft.checks, before + 1);
        draft.proxy.ca.clear();
        assert_eq!(draft.check(), Ok(()));
        assert_eq!(draft.checks, before + 2);
        // Accepting invalid upstream certificates asks first; off is at once.
        draft.proxy.set_accept_invalid(true);
        assert!(!draft.proxy.accept_invalid && draft.proxy.confirm_accept_invalid);
        draft.proxy.confirm_accept_invalid(false);
        assert!(!draft.proxy.accept_invalid && !draft.proxy.confirm_accept_invalid);
        draft.proxy.set_accept_invalid(true);
        draft.proxy.confirm_accept_invalid(true);
        assert!(draft.proxy.accept_invalid && !draft.proxy.confirm_accept_invalid);
        assert!(draft.to_settings().proxy.accept_invalid_upstream);
        draft.proxy.set_accept_invalid(false);
        assert!(!draft.proxy.accept_invalid);
        // Block QUIC is kept.
        draft.proxy.block_quic = false;
        assert!(!draft.to_settings().proxy.block_quic);
    }

    /// Clicks the button labelled `label` that `draw` shows; the actions
    /// and the close flag of the passes.
    fn click_button(
        label: &str,
        mut draw: impl FnMut(&mut Ui, &mut Vec<Action>) -> bool,
    ) -> (Vec<Action>, bool) {
        use crate::panels::table::testing::{click_at, input};
        let ctx = egui::Context::default();
        let mut pass = |events: Vec<egui::Event>| {
            let mut actions = vec![];
            let mut close = false;
            let mut output = ctx.run_ui(input((800.0, 900.0), events), |ui| {
                close = draw(ui, &mut actions);
            });
            output.textures_delta.clear();
            let at = output.shapes.iter().find_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text() == label => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            });
            (actions, close, at)
        };
        pass(vec![]);
        let (_, _, at) = pass(vec![]);
        let [down, up] = click_at(at.unwrap_or_else(|| panic!("no {label:?} button")));
        let (mut actions, mut close, _) = pass(down);
        let (more, closed, _) = pass(up);
        actions.extend(more);
        close |= closed;
        (actions, close)
    }

    /// About's "Third-party licenses…" opens the notices in their own
    /// dialog, and its Back returns to About.
    #[test]
    fn about_opens_the_third_party_licenses() {
        let (actions, _) = click_button(THIRD_PARTY_BUTTON, about);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::Dialog(d) if matches!(**d, Dialog::Licenses))),
            "opens the licenses"
        );
        let (actions, _) = click_button("Back", licenses);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, Action::Dialog(d) if matches!(**d, Dialog::About))),
            "back to About"
        );
        let (_, close) = click_button("Close", licenses);
        assert!(close);
    }

    /// The licenses dialog shows the embedded notices as text.
    #[test]
    fn licenses_dialog_shows_the_notices() {
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                licenses(ui, &mut vec![]);
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>();
        }
        let first = crate::notices::NOTICES
            .lines()
            .next()
            .expect("a first line");
        assert!(texts.iter().any(|t| t == first), "{texts:?}");
    }
}
