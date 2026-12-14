//! First run: licenses, hardware acceleration status and the base download.

use crate::app::Action;
use crate::model::{component_title, format_bytes, fraction};
use crate::theme;
use crate::widgets::{card, muted, primary_button, truncate};
use aemu_core::{AccelStatus, Command, ComponentsView, Phase};
use egui::{ProgressBar, RichText, ScrollArea, TextEdit, TextStyle, Ui};
use std::collections::{BTreeMap, BTreeSet};

/// Whether the component list from Google has arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    Loading,
    Done,
    Failed,
}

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
    pub accel: Option<&'a AccelStatus>,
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
                    ui.add_space(8.0);
                    acceleration(ui, v.accel);
                    ui.add_space(16.0);
                });
            });
        });
}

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
            Some(license) => license_step(ui, v.view.licenses_pending.len(), license, actions),
            None => download(ui, v, actions),
        },
    }
}

fn license_step(
    ui: &mut Ui,
    pending: usize,
    license: &aemu_core::License,
    actions: &mut Vec<Action>,
) {
    card(ui, |ui| {
        ui.label(RichText::new("Step 1: License").strong());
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
            if primary_button(ui, true, "Accept").clicked() {
                actions.push(Action::Send(Command::AcceptLicense(license.id.clone())));
            }
            if ui.button("Decline and quit").clicked() {
                actions.push(Action::Quit);
            }
        });
    });
}

fn download(ui: &mut Ui, v: &FirstRunView, actions: &mut Vec<Action>) {
    card(ui, |ui| {
        ui.label(RichText::new("Step 2: Download").strong());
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

/// The acceleration line. The check needs the emulator, so on a first run
/// it appears only after the download (and the next app start).
pub fn acceleration(ui: &mut Ui, accel: Option<&AccelStatus>) {
    let p = theme::palette_of(ui);
    card(ui, |ui| {
        ui.label(RichText::new("Hardware acceleration").strong());
        match accel {
            None => muted(
                ui,
                "Checked once the emulator is installed, when the app starts.",
            ),
            Some(AccelStatus::Ready { detail }) => {
                ui.label(RichText::new("Ready").color(p.ok_text));
                if !detail.is_empty() {
                    muted(ui, truncate(detail, 300));
                }
            }
            Some(AccelStatus::NeedsSetup { reason, help }) => {
                ui.label(RichText::new("Needs setup").color(p.warn_text));
                ui.label(truncate(reason, 300));
                ui.label(*help);
                muted(ui, "Restart the app after changing this to check again.");
            }
            Some(AccelStatus::Unsupported { reason }) => {
                ui.label(RichText::new("Not available").color(p.bad_text));
                ui.label(truncate(reason, 300));
            }
        }
    });
}
