//! First run: license, hardware acceleration status, then the base download.

use crate::app::Action;
use crate::model::{component_title, format_bytes, fraction};
use crate::theme;
use crate::view_state::{AccelState, Refresh};
use crate::widgets::{card, muted, primary_button, truncate};
use aemu_core::{AccelStatus, Command, ComponentsView, Phase};
use egui::{ProgressBar, RichText, ScrollArea, TextEdit, TextStyle, Ui};
use std::collections::{BTreeMap, BTreeSet};

/// Progress of one component's install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub phase: Phase,
    pub done: u64,
    pub total: u64,
}

pub struct FirstRunView<'a> {
    pub view: &'a ComponentsView,
    pub refresh: Refresh,
    /// The license on screen has been visible long enough to accept.
    pub license_armed: bool,
    pub accel: &'a AccelState,
    /// The acceleration check needs the emulator.
    pub emulator_installed: bool,
    pub progress: &'a BTreeMap<String, Progress>,
    pub installing: &'a BTreeSet<String>,
    /// The last install attempt failed or was cancelled.
    pub install_failed: bool,
}

pub fn show(ui: &mut Ui, v: &FirstRunView, actions: &mut Vec<Action>) {
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let width = ui.available_width().min(640.0);
            let pad = (ui.available_width() - width) / 2.0;
            ui.horizontal_top(|ui| {
                ui.add_space(pad);
                ui.vertical(|ui| {
                    ui.set_width(width);
                    ui.add_space(24.0);
                    ui.heading("Welcome to AndroidEmulator");
                    muted(ui, "A few things to set up first. This happens once.");
                    ui.add_space(8.0);
                    body(ui, v, actions);
                    ui.add_space(16.0);
                });
            });
        });
}

/// License first; once accepted, acceleration status and the download.
fn body(ui: &mut Ui, v: &FirstRunView, actions: &mut Vec<Action>) {
    match v.refresh {
        Refresh::Loading => card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Checking what needs to be installed…");
            });
        }),
        Refresh::Failed => card(ui, |ui| {
            ui.label(RichText::new("Couldn't reach Google's component list").strong());
            muted(ui, "Check your internet connection, then try again.");
            if primary_button(ui, true, "Try again").clicked() {
                actions.push(Action::RefreshComponents);
            }
        }),
        Refresh::Done => match v.view.licenses_pending.first() {
            Some(license) => {
                ui.push_id(&license.id, |ui| {
                    license_step(
                        ui,
                        "Step 1: License",
                        v.view.licenses_pending.len(),
                        license,
                        v.license_armed,
                        Some(("Decline and quit", Action::Quit)),
                        actions,
                    )
                })
                .inner
            }
            None => {
                card(ui, |ui| {
                    ui.label(RichText::new("Step 2: Hardware acceleration").strong());
                    acceleration(ui, v.accel, v.emulator_installed, actions);
                });
                ui.add_space(8.0);
                download(ui, v, actions);
            }
        },
    }
}

/// The license text with an Accept button that is only enabled once `armed`.
/// `decline` is an optional second button with the action it triggers.
pub fn license_step(
    ui: &mut Ui,
    title: &str,
    pending: usize,
    license: &aemu_core::License,
    armed: bool,
    decline: Option<(&str, Action)>,
    actions: &mut Vec<Action>,
) {
    card(ui, |ui| {
        ui.label(RichText::new(title).strong());
        let more = if pending > 1 {
            format!(" ({} more after this one)", pending - 1)
        } else {
            String::new()
        };
        muted(
            ui,
            format!(
                "The Android Emulator and its parts are Google's software, downloaded from \
                 Google. Read and accept their license to continue.{more}"
            ),
        );
        ui.add_space(4.0);
        ui.label(format!("License: {}", truncate(&license.id, 80)));
        let p = theme::palette_of(ui);
        egui::Frame::new()
            .fill(p.code)
            .corner_radius(egui::CornerRadius::same(9))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("license-text")
                    .max_height(280.0)
                    .show(ui, |ui| {
                        // Untrusted text: read-only plain text, never markup.
                        // (Its size is already bounded by the core.)
                        let mut text: &str = &license.text;
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .font(TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .frame(egui::Frame::NONE),
                        );
                    });
            });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let accept = primary_button(ui, armed, "Accept");
            if !armed {
                accept.on_disabled_hover_text("Read the license first");
            } else if accept.clicked() {
                actions.push(Action::Send(Command::AcceptLicense(license.id.clone())));
            }
            if let Some((label, action)) = decline
                && ui.button(label).clicked()
            {
                actions.push(action);
            }
        });
    });
}

fn download(ui: &mut Ui, v: &FirstRunView, actions: &mut Vec<Action>) {
    card(ui, |ui| {
        ui.label(RichText::new("Step 3: Download").strong());
        muted(
            ui,
            "These come straight from Google and are checked before they are installed.",
        );
        ui.add_space(4.0);
        for path in &v.view.missing_base {
            ui.label(component_title(path));
            match v.progress.get(path) {
                Some(p) => {
                    ui.add(
                        ProgressBar::new(fraction(p.done, p.total))
                            .desired_width(ui.available_width())
                            .text(progress_text(p)),
                    );
                }
                None if v.installing.contains(path) => muted(ui, "Waiting…"),
                None => {}
            }
            ui.add_space(4.0);
        }
        if v.installing.is_empty() {
            let label = if v.install_failed {
                "Try again"
            } else {
                "Download and install"
            };
            if primary_button(ui, true, label).clicked() {
                actions.push(Action::StartInstall);
            }
        } else if ui.button("Cancel").clicked() {
            actions.push(Action::CancelInstalls);
        }
    });
}

pub fn progress_text(p: &Progress) -> String {
    match p.phase {
        Phase::Downloading if p.total > 0 => {
            format!(
                "Downloading {} of {}",
                format_bytes(p.done),
                format_bytes(p.total)
            )
        }
        Phase::Downloading => "Downloading…".into(),
        Phase::Verifying => "Checking…".into(),
        Phase::Unpacking => "Unpacking…".into(),
        Phase::Finalizing => "Finishing…".into(),
    }
}

/// The acceleration status with, where it helps, a "Check again" button.
/// The check needs the emulator, so before the download there is nothing to
/// show but a note.
pub fn acceleration(
    ui: &mut Ui,
    accel: &AccelState,
    emulator_installed: bool,
    actions: &mut Vec<Action>,
) {
    let p = theme::palette_of(ui);
    match accel {
        AccelState::Checking => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Checking…");
            });
        }
        AccelState::Unknown => {
            if emulator_installed {
                if ui.button("Check").clicked() {
                    actions.push(Action::CheckAccel);
                }
            } else {
                muted(ui, "Checked automatically once the emulator is installed.");
            }
        }
        AccelState::Known(AccelStatus::Ready { detail }) => {
            ui.label(RichText::new("Ready").color(p.ok_text));
            if !detail.is_empty() {
                muted(ui, truncate(detail, 300));
            }
        }
        AccelState::Known(AccelStatus::NeedsSetup { reason, help }) => {
            ui.label(RichText::new("Needs setup").color(p.warn_text));
            ui.label(truncate(reason, 300));
            ui.label(*help);
            if ui.button("Check again").clicked() {
                actions.push(Action::CheckAccel);
            }
        }
        AccelState::Known(AccelStatus::Unsupported { reason }) => {
            ui.label(RichText::new("Not available").color(p.bad_text));
            ui.label(truncate(reason, 300));
            if ui.button("Check again").clicked() {
                actions.push(Action::CheckAccel);
            }
        }
        AccelState::Known(AccelStatus::Unknown { raw }) => {
            ui.label(RichText::new("Unknown").color(p.warn_text));
            ui.label("The emulator's answer couldn't be read. Devices may still start.");
            if !raw.trim().is_empty() {
                muted(ui, truncate(raw.trim(), 300));
            }
            if ui.button("Check again").clicked() {
                actions.push(Action::CheckAccel);
            }
        }
    }
}
