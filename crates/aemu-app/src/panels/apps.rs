//! The Apps tab: installed apps with Launch, Stop and Restart, and exports
//! of an app's APK and data. Package names come from the device: shown as
//! plain, truncated labels only.

use crate::widgets::{muted, truncate};
use aemu_core::{AppAction, Command, DeviceKind, PackageInfo, ToolCommand};
use egui::{Align, Id, Label, Layout, ScrollArea, TextEdit, Ui};

/// The id of the filter field of device `device`'s Apps tab.
pub fn filter_id(device: &str) -> Id {
    Id::unique(("apps-filter", device))
}

/// Characters of a package name shown in a row.
const PACKAGE_LIMIT: usize = 80;
/// The label of a row's menu (an ellipsis: egui's own fonts have no "⋯").
const MORE: &str = "…";
/// Hover text of Export data on Play Store devices.
pub const EXPORT_DATA_PLAY_STORE: &str = "Works only for debuggable apps on Play Store devices";

#[derive(Debug, Default)]
pub struct AppsView {
    pub apps: Vec<PackageInfo>,
    pub include_system: bool,
    pub filter: String,
    /// A list has arrived (or the request failed) since the tab first showed.
    pub loaded: bool,
    /// Something was installed since the list arrived.
    pub stale: bool,
    /// A `ListApps` is on its way; no second one is sent meanwhile.
    pub loading: bool,
}

impl AppsView {
    /// The apps whose package contains the filter (case-insensitive).
    pub fn visible(&self) -> Vec<&PackageInfo> {
        let filter = self.filter.trim().to_lowercase();
        self.apps
            .iter()
            .filter(|a| filter.is_empty() || a.package.to_lowercase().contains(&filter))
            .collect()
    }

    /// Whether showing the tab must ask for the list.
    pub fn wants_list(&self) -> bool {
        (!self.loaded || self.stale) && !self.loading
    }

    pub fn set_apps(&mut self, apps: Vec<PackageInfo>) {
        self.apps = apps;
        self.loaded = true;
        self.stale = false;
        self.loading = false;
    }

    /// The list failed (`ToolUpdate::AppsFailed`): stop waiting for it; the
    /// Refresh button asks again.
    pub fn failed(&mut self) {
        self.loading = false;
        self.loaded = true;
    }

    /// The device stopped: the list is asked for again once it runs, and an
    /// answer still on its way no longer counts as pending.
    pub fn device_stopped(&mut self) {
        self.stale |= self.loaded;
        self.loading = false;
    }

    pub(crate) fn request(&mut self, id: &str, out: &mut Vec<Command>) {
        self.loading = true;
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ListApps {
                include_system: self.include_system,
            },
        });
    }

    pub fn ui(&mut self, ui: &mut Ui, id: &str, device: DeviceKind, out: &mut Vec<Command>) {
        if self.wants_list() {
            self.request(id, out);
        }
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .id(filter_id(id))
                    .hint_text("Filter by package")
                    .char_limit(255)
                    .desired_width(170.0),
            );
            if ui
                .checkbox(&mut self.include_system, "Show system apps")
                .changed()
            {
                self.request(id, out);
            }
            if ui.button("Refresh").clicked() {
                self.request(id, out);
            }
        });
        ui.add_space(4.0);
        let tool = |cmd| Command::Tool {
            id: id.to_string(),
            cmd,
        };
        let visible = self.visible();
        if visible.is_empty() {
            if self.loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, "Loading apps…");
                });
            } else if self.apps.is_empty() {
                muted(ui, "No apps.");
            } else {
                muted(ui, "No apps match the filter.");
            }
            return;
        }
        let row_height = ui.spacing().interact_size.y;
        let mut commands = vec![];
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show_rows(ui, row_height, visible.len(), |ui, range| {
                for app in &visible[range] {
                    app_row(ui, app, device, &mut commands);
                }
            });
        out.extend(commands.into_iter().map(tool));
    }
}

fn app_row(ui: &mut Ui, app: &PackageInfo, device: DeviceKind, out: &mut Vec<ToolCommand>) {
    let package = &app.package;
    let control = |action| ToolCommand::App {
        package: package.clone(),
        action,
    };
    ui.push_id(package, |ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.menu_button(MORE, |ui| {
                if ui.button("Export APK").clicked() {
                    out.push(ToolCommand::ExportApk(package.clone()));
                }
                let mut data = ui.button("Export data");
                if device == DeviceKind::PlayStore {
                    data = data.on_hover_text(EXPORT_DATA_PLAY_STORE);
                }
                if data.clicked() {
                    out.push(ToolCommand::ExportAppData(package.clone()));
                }
            })
            .response
            .on_hover_text("Export the APK or the app's data to Downloads/AndroidEmulator");
            if ui.small_button("Restart").clicked() {
                out.push(control(AppAction::Restart));
            }
            if ui.small_button("Stop").clicked() {
                out.push(control(AppAction::Stop));
            }
            if ui.small_button("Launch").clicked() {
                out.push(control(AppAction::Launch));
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let name = truncate(package, PACKAGE_LIMIT);
                ui.add(Label::new(name.clone()).truncate())
                    .on_hover_text(name);
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(package: &str) -> PackageInfo {
        PackageInfo {
            package: package.into(),
            apk_path: format!("/data/app/{package}/base.apk"),
        }
    }

    fn fixture() -> AppsView {
        AppsView {
            apps: vec![
                app("com.example.notes"),
                app("com.android.settings"),
                app("org.mozilla.firefox"),
            ],
            loaded: true,
            ..Default::default()
        }
    }

    #[test]
    fn apps_view_filters() {
        let mut v = fixture();
        assert_eq!(v.visible().len(), 3);
        v.filter = "NOTES".into();
        let visible: Vec<&str> = v.visible().iter().map(|a| a.package.as_str()).collect();
        assert_eq!(visible, ["com.example.notes"]);
        v.filter = "com.".into();
        assert_eq!(v.visible().len(), 2);
        v.filter = "nothing".into();
        assert!(v.visible().is_empty());
    }

    #[test]
    fn the_list_is_asked_for_once_and_again_when_stale() {
        let mut v = AppsView::default();
        assert!(v.wants_list());
        let mut out = vec![];
        v.request("d", &mut out);
        assert!(!v.wants_list(), "one request at a time");
        v.set_apps(vec![app("a.b")]);
        assert!(!v.wants_list());
        v.stale = true;
        assert!(v.wants_list());
        // A failed list doesn't make the tab ask again and again.
        v.request("d", &mut out);
        v.failed();
        v.stale = false;
        assert!(!v.wants_list());
    }

    #[test]
    fn the_more_glyph_renders_in_the_default_fonts() {
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        assert!(view.has_glyphs(&egui::FontId::proportional(13.0), MORE));
    }
}
