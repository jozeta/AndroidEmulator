//! The Files tab's places: the quick links and the app's folder links, as a
//! sidebar beside the list (or a row above it in a narrow panel). A place
//! that can't be opened says why in small text under it, and a note that
//! goes with one (a Play Store app's data folder) shows the same way:
//! nothing is said on hover only.

use super::QUICK_LINKS;
use crate::widgets::{muted, truncate};
use aemu_core::DeviceKind;
use egui::{Button, Label, RichText, Ui};

/// Why a place that needs root is off on a Play Store device.
pub const NEEDS_ROOT: &str = "Needs root: use a Research device.";
/// Characters of a place's label shown.
const LABEL_LIMIT: usize = 28;

/// One place: a folder to jump to, and why it can't be opened (or what to
/// know about it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub label: &'static str,
    pub path: String,
    pub enabled: bool,
    /// The reason it is off, or a note about it, as small text.
    pub note: Option<&'static str>,
}

/// The places on `device`: the quick links, then the app context's folders
/// when an app is chosen.
pub fn places(device: DeviceKind, app: Option<&str>, debuggable: Option<bool>) -> Vec<Place> {
    let mut out: Vec<Place> = QUICK_LINKS
        .iter()
        .map(|&(label, path, needs_root)| {
            let enabled = !needs_root || device == DeviceKind::Research;
            Place {
                label,
                path: path.to_owned(),
                enabled,
                note: (!enabled).then_some(NEEDS_ROOT),
            }
        })
        .collect();
    if let Some(package) = app {
        out.extend(
            super::super::context::context_links(package, device, debuggable)
                .into_iter()
                .map(|l| Place {
                    label: l.label,
                    path: l.path,
                    enabled: l.enabled,
                    note: l.note,
                }),
        );
    }
    out
}

/// Whether `place` is the folder on show (or holds it), for the highlight.
fn holds(place: &str, shown: &str) -> bool {
    let place = place.trim_end_matches('/');
    let shown = shown.trim_end_matches('/');
    shown == place
}

/// The places as a vertical list (the sidebar); returns the folder clicked.
pub fn sidebar(ui: &mut Ui, places: &[Place], shown: &str) -> Option<String> {
    let mut target = None;
    muted(ui, "Places");
    ui.add_space(2.0);
    for place in places {
        let label = truncate(place.label, LABEL_LIMIT);
        let current = place.enabled && holds(&place.path, shown);
        let button = Button::selectable(current, label).min_size(egui::vec2(
            ui.available_width(),
            ui.spacing().interact_size.y,
        ));
        if ui.add_enabled(place.enabled, button).clicked() {
            target = Some(place.path.clone());
        }
        if let Some(note) = place.note {
            small(ui, note);
        }
    }
    target
}

/// The places as a wrapped row of small buttons (a narrow panel), each
/// note under the row, named.
pub fn row(ui: &mut Ui, places: &[Place], shown: &str) -> Option<String> {
    let mut target = None;
    ui.horizontal_wrapped(|ui| {
        for place in places {
            let current = place.enabled && holds(&place.path, shown);
            let button = Button::selectable(current, truncate(place.label, LABEL_LIMIT)).small();
            if ui.add_enabled(place.enabled, button).clicked() {
                target = Some(place.path.clone());
            }
        }
    });
    for place in places {
        if let Some(note) = place.note {
            small(ui, &format!("{}: {note}", place.label));
        }
    }
    target
}

/// Small muted text that wraps.
fn small(ui: &mut Ui, text: &str) {
    let color = crate::theme::palette_of(ui).muted;
    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
}
