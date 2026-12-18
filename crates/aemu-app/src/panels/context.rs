//! The app context: one app the Logcat, Files and Processes tabs scope
//! themselves to, set once (from the Apps tab) and shown as a chip in the
//! panel header. It belongs to one device window and goes when the device
//! stops. Package names come from the device: validated before use, shown as
//! plain text only.

use super::Tools;
use crate::widgets::{TEXT_POPUP_CLOSE, truncate};
use aemu_core::{DeviceKind, valid_package_name};
use egui::{Button, ComboBox, Id, ScrollArea, TextEdit, Ui};

/// Characters of the package name shown in the chip.
const CHIP_LIMIT: usize = 40;
/// Rows the picker shows at most; the search narrows the rest.
const PICKER_ROWS: usize = 200;
/// What the picker shows when no app is chosen.
const ANY_APP: &str = "All apps";

/// The app the tabs are scoped to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppContext {
    pub package: String,
}

impl Tools {
    /// Scopes the tabs to `package`. Returns whether the context changed;
    /// a name that isn't a valid package name is ignored.
    pub fn set_context(&mut self, package: &str) -> bool {
        if !valid_package_name(package) || self.context_package() == Some(package) {
            return false;
        }
        self.context = Some(AppContext {
            package: package.to_owned(),
        });
        self.context_changed = true;
        true
    }

    /// Removes the context; the tabs show everything again.
    pub fn clear_context(&mut self) {
        if self.context.take().is_some() {
            self.context_changed = true;
        }
    }

    /// Whether the context changed since the last call; the panel drains this
    /// once per frame and tells the tabs.
    pub fn take_context_change(&mut self) -> bool {
        std::mem::take(&mut self.context_changed)
    }

    /// The package of the context, when one is set.
    pub fn context_package(&self) -> Option<&str> {
        self.context.as_ref().map(|c| c.package.as_str())
    }

    /// Opens the folder a tab asked for in the Files tab: the app detail
    /// view's (with the app as the context, so its quick links are at
    /// hand), or a process's from the Processes tab's Go to (with the
    /// executable selected).
    pub(super) fn apply_requested_folder(&mut self, id: &str, out: &mut Vec<aemu_core::Command>) {
        if let Some(path) = self.apps.open_in_files.take() {
            if let Some(package) = self.apps.detail.as_ref().map(|d| d.package.clone()) {
                self.set_context(&package);
            }
            self.open(super::PanelKind::Files);
            self.files.go(id, path, out);
        }
        if let Some(jump) = self.processes.open_in_files.take() {
            self.open(super::PanelKind::Files);
            match jump.select {
                Some(name) => self.files.go_select(id, jump.folder, name, out),
                None => self.files.go(id, jump.folder, out),
            }
        }
    }

    /// Shows what the Processes tab has to tell (a Go to that couldn't go).
    pub(super) fn take_processes_notice(&mut self) {
        if let Some(error) = self.processes.notice.take() {
            self.set_notice(crate::widgets::Message::error(error));
        }
    }

    /// Takes the app the Apps tab asked to use as context.
    pub(super) fn apply_requested_context(&mut self) {
        if let Some(package) = self.apps.use_as_context.take() {
            self.set_context(&package);
        }
    }
}

/// The header chip: the context's package, an x to clear it. Draws nothing
/// without a context.
pub fn context_chip(ui: &mut Ui, tools: &mut Tools) {
    let Some(package) = tools.context_package().map(str::to_owned) else {
        return;
    };
    let shown = truncate(&package, CHIP_LIMIT);
    let mut clear = false;
    ui.horizontal(|ui| {
        ui.label(shown)
            .on_hover_text(format!("{package}\nScopes Logcat, Files and Processes"));
        if ui
            .add(Button::new("x").small())
            .on_hover_text("Clear the app context")
            .clicked()
        {
            clear = true;
        }
    });
    if clear {
        tools.clear_context();
    }
}

/// The packages whose name contains `query` (case-insensitive); all of them
/// for an empty query. Names come from the device: one that isn't a valid
/// package name is left out.
pub fn filter_packages<'a>(packages: &'a [String], query: &str) -> Vec<&'a String> {
    let query = query.trim().to_lowercase();
    packages
        .iter()
        .filter(|p| valid_package_name(p))
        .filter(|p| query.is_empty() || p.to_lowercase().contains(&query))
        .collect()
}

/// A searchable choice of one package; `None` is "All apps". Returns whether
/// the choice changed.
pub fn package_picker(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    packages: &[String],
    current: &mut Option<String>,
) -> bool {
    let id = Id::unique(id_salt);
    let search_id = id.with("search");
    let selected = current
        .as_deref()
        .map(|p| truncate(p, CHIP_LIMIT))
        .unwrap_or_else(|| ANY_APP.to_owned());
    let mut changed = false;
    let combo = ComboBox::from_id_salt(id)
        .selected_text(selected)
        .close_behavior(TEXT_POPUP_CLOSE)
        .show_ui(ui, |ui| {
            let mut query: String = ui.data_mut(|d| d.get_temp(search_id).unwrap_or_default());
            ui.add(
                TextEdit::singleline(&mut query)
                    .id(search_id.with("field"))
                    .hint_text("Search apps"),
            );
            ui.data_mut(|d| d.insert_temp(search_id, query.clone()));
            // The popup stays open for clicks in the search field, so each
            // choice closes it (see `TEXT_POPUP_CLOSE`).
            if query.trim().is_empty() && ui.selectable_label(current.is_none(), ANY_APP).clicked()
            {
                if current.is_some() {
                    *current = None;
                    changed = true;
                }
                ui.close();
            }
            ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                for p in filter_packages(packages, &query)
                    .into_iter()
                    .take(PICKER_ROWS)
                {
                    let on = current.as_deref() == Some(p.as_str());
                    if ui.selectable_label(on, truncate(p, CHIP_LIMIT)).clicked() {
                        if !on {
                            *current = Some(p.clone());
                            changed = true;
                        }
                        ui.close();
                    }
                }
            });
        });
    // A closed picker starts the next time with an empty search.
    if combo.inner.is_none() {
        ui.data_mut(|d| d.remove_temp::<String>(search_id));
    }
    changed
}

/// A Files quick link an app adds: label, folder, a note for the hover text,
/// and whether it can be used (a disabled link's note says why).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextLink {
    pub label: &'static str,
    pub path: String,
    pub note: Option<&'static str>,
    pub enabled: bool,
}

/// Shown on the data link of a Play Store device for an app that isn't
/// debuggable.
pub const DATA_NOT_DEBUGGABLE: &str =
    "Not a debuggable app: Play Store devices can't open its data folder.";

/// The Files quick links an app's folders give. The data folder needs root or
/// a debuggable app. Play Store devices have no root: while the app's
/// `debuggable` flag is unknown (`None`) the link is offered with a note; once
/// known to be false it is disabled with the reason.
pub fn context_links(
    package: &str,
    device: DeviceKind,
    debuggable: Option<bool>,
) -> Vec<ContextLink> {
    let play = device == DeviceKind::PlayStore;
    let (note, enabled) = match (play, debuggable) {
        (false, _) | (true, Some(true)) => (None, true),
        (true, None) => (
            Some("Works only for debuggable apps on Play Store devices"),
            true,
        ),
        (true, Some(false)) => (Some(DATA_NOT_DEBUGGABLE), false),
    };
    vec![
        ContextLink {
            label: "This app's data",
            path: format!("/data/data/{package}"),
            note,
            enabled,
        },
        ContextLink {
            label: "This app's storage",
            path: format!("/sdcard/Android/data/{package}"),
            note: None,
            enabled: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&String]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn set_context_rejects_invalid_names() {
        let mut t = Tools::default();
        for bad in ["", "nodots", "a b.c", "a.b;rm", "../x.y", "a..b", ".a.b"] {
            assert!(!t.set_context(bad), "{bad:?}");
            assert!(t.context.is_none());
        }
        assert!(!t.context_changed);
        assert!(t.set_context("com.example.app"));
        assert_eq!(t.context_package(), Some("com.example.app"));
    }

    #[test]
    fn setting_the_same_package_twice_does_not_report_a_change() {
        let mut t = Tools::default();
        assert!(t.set_context("com.example.app"));
        assert!(t.take_context_change());
        assert!(!t.set_context("com.example.app"));
        assert!(!t.take_context_change());
        assert!(t.set_context("org.other.app"));
        assert!(t.take_context_change());
    }

    #[test]
    fn clearing_resets_and_flags_a_change() {
        let mut t = Tools::default();
        t.clear_context();
        assert!(!t.take_context_change(), "nothing to clear");
        t.set_context("com.example.app");
        t.take_context_change();
        t.clear_context();
        assert!(t.context.is_none());
        assert!(t.take_context_change());
    }

    #[test]
    fn context_is_per_window() {
        let mut a = Tools::default();
        let b = Tools::default();
        a.set_context("com.example.app");
        assert!(b.context.is_none());
    }

    #[test]
    fn picker_filters_by_contains_case_insensitively() {
        let all = vec![
            "com.example.Notes".to_string(),
            "com.android.settings".to_string(),
            "org.mozilla.firefox".to_string(),
        ];
        assert_eq!(filter_packages(&all, "").len(), 3);
        assert_eq!(
            names(&filter_packages(&all, "NOTES")),
            ["com.example.Notes"]
        );
        assert_eq!(filter_packages(&all, " com. ").len(), 2);
        assert!(filter_packages(&all, "zzz").is_empty());
    }

    #[test]
    fn using_an_app_from_the_apps_menu_sets_the_context() {
        let mut t = Tools::default();
        t.apps.use_as_context = Some("com.example.app".into());
        t.apply_requested_context();
        assert_eq!(t.context_package(), Some("com.example.app"));
        assert!(t.apps.use_as_context.is_none());
        t.take_context_change();
        // A hostile name from the device is ignored.
        t.apps.use_as_context = Some("a b;c".into());
        t.apply_requested_context();
        assert_eq!(t.context_package(), Some("com.example.app"));
        assert!(!t.take_context_change());
    }

    #[test]
    fn device_stopped_clears_the_context() {
        let mut t = Tools::default();
        t.set_context("com.example.app");
        t.device_stopped();
        assert!(t.context.is_none());
        assert!(t.take_context_change());
    }

    #[test]
    fn context_links_point_at_the_apps_folders() {
        let links = context_links("com.example.app", DeviceKind::Research, None);
        assert_eq!(links[0].path, "/data/data/com.example.app");
        assert_eq!(links[1].path, "/sdcard/Android/data/com.example.app");
        assert!(links.iter().all(|l| l.note.is_none() && l.enabled));
        let play = context_links("com.example.app", DeviceKind::PlayStore, None);
        assert!(play[0].note.is_some() && play[0].enabled && play[1].note.is_none());
    }

    #[test]
    fn the_data_link_is_disabled_for_a_known_non_debuggable_app_on_play_store() {
        let off = context_links("com.example.app", DeviceKind::PlayStore, Some(false));
        assert!(!off[0].enabled && off[0].note == Some(DATA_NOT_DEBUGGABLE));
        assert!(off[1].enabled, "the storage folder stays open");
        let on = context_links("com.example.app", DeviceKind::PlayStore, Some(true));
        assert!(on[0].enabled && on[0].note.is_none());
        // A Research device has root: the flag doesn't matter.
        let research = context_links("com.example.app", DeviceKind::Research, Some(false));
        assert!(research[0].enabled && research[0].note.is_none());
    }

    #[test]
    fn picker_leaves_out_names_that_are_not_package_names() {
        let all = vec![
            "com.example.notes".to_string(),
            "evil name;rm".to_string(),
            "nodots".to_string(),
        ];
        assert_eq!(names(&filter_packages(&all, "")), ["com.example.notes"]);
        assert!(filter_packages(&all, "evil").is_empty());
    }

    #[test]
    fn a_closed_picker_forgets_its_search() {
        let ctx = egui::Context::default();
        let search_id = Id::unique(("picker-test", 1)).with("search");
        ctx.data_mut(|d| d.insert_temp(search_id, "not".to_string()));
        let packages = vec!["com.example.notes".to_string()];
        let mut current = None;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            package_picker(ui, ("picker-test", 1), &packages, &mut current);
        });
        output.textures_delta.clear();
        assert_eq!(ctx.data_mut(|d| d.get_temp::<String>(search_id)), None);
    }

    #[test]
    fn a_device_reset_clears_the_context() {
        let mut t = Tools::default();
        t.set_context("com.example.app");
        t.take_context_change();
        t.device_reset();
        assert!(t.context.is_none());
        assert!(t.take_context_change());
    }
}
