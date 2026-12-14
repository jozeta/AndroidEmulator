//! The Components dialog: what is installed, updates, and a refresh.

use crate::app::Action;
use crate::first_run::{Progress, progress_text};
use crate::model::{component_title, fraction};
use crate::widgets::{muted, primary_button};
use aemu_core::{Command, ComponentsView};
use egui::{ProgressBar, RichText, ScrollArea, Ui};
use std::collections::{BTreeMap, BTreeSet};

pub struct ComponentsDialogView<'a> {
    pub view: &'a ComponentsView,
    pub progress: &'a BTreeMap<String, Progress>,
    pub installing: &'a BTreeSet<String>,
    /// A device is running: components in use are not replaced.
    pub devices_active: bool,
}

/// Returns true when the dialog should close.
pub fn show(ui: &mut Ui, v: &ComponentsDialogView, actions: &mut Vec<Action>) -> bool {
    ui.heading("Components");
    muted(
        ui,
        "Google's emulator, tools and system images live in the app's own folder.",
    );
    ui.add_space(4.0);
    ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
        if v.view.installed.is_empty() {
            muted(ui, "Nothing is installed yet.");
        }
        for c in &v.view.installed {
            ui.horizontal(|ui| {
                ui.label(component_title(&c.path));
                muted(ui, c.revision.to_string());
            });
        }
        if !v.view.updates.is_empty() {
            ui.separator();
            ui.label(RichText::new("Updates available").strong());
        }
        for (path, installed, newest) in &v.view.updates {
            ui.horizontal(|ui| {
                ui.label(component_title(path));
                muted(ui, format!("{installed} → {newest}"));
                let busy = v.installing.contains(path);
                let allowed = !v.devices_active && !busy;
                let response = ui.add_enabled(allowed, egui::Button::new("Update"));
                if v.devices_active {
                    response.on_disabled_hover_text("Stop all devices to update components");
                } else if response.clicked() {
                    actions.push(Action::Send(Command::InstallComponent(path.clone())));
                }
            });
            if let Some(p) = v.progress.get(path) {
                ui.add(ProgressBar::new(fraction(p.done, p.total)).text(progress_text(p)));
            }
        }
    });
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, true, "Check for updates").clicked() {
            actions.push(Action::RefreshComponents);
        }
        if ui.button("Close").clicked() {
            close = true;
        }
    });
    close
}
