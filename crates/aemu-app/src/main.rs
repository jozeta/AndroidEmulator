#![cfg_attr(not(test), deny(clippy::unwrap_used))]
// No console window behind the app on Windows (release builds).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! AndroidEmulator desktop app: the egui/eframe shell, first run and the
//! device library. All work happens in `aemu-core`; this crate only draws.

mod app;
mod certs_settings;
mod components_view;
mod device_window;
mod dialogs;
mod export_dialog;
mod first_run;
mod icon;
mod library;
mod logging;
mod mcp_settings;
mod model;
mod notices;
mod panels;
mod pickers;
mod reopen_dialog;
mod shortcuts;
mod theme;
mod toolbar;
mod view_state;
mod widgets;
mod wizard;
mod workbench;
mod workspaces;

use aemu_core::AppPaths;

fn main() -> eframe::Result {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("AndroidEmulator {}", aemu_platform::app_version());
        return Ok(());
    }
    // The proxy's connections need more than macOS's default 256 files.
    aemu_platform::raise_open_file_limit();
    let paths = match AppPaths::resolve() {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("AndroidEmulator can't find its data folder: {e}");
            std::process::exit(1);
        }
    };
    // One instance at a time: two would share the SDK, devices and adb port.
    // Held until the app exits.
    let _instance = match aemu_platform::acquire_instance_lock(&paths.root) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => return already_running(),
        Err(e) => {
            // The core reports an unusable data folder; don't block on it here.
            eprintln!("AndroidEmulator couldn't check for another instance: {e}");
            None
        }
    };
    if let Err(e) = logging::init(&paths.logs) {
        eprintln!("AndroidEmulator couldn't open its log file: {e}");
    }
    tracing::info!("AndroidEmulator {} starting", aemu_platform::app_version());
    // Temporary key files a crash left behind (they may hold a key): only
    // while this instance holds the lock, before any key is written.
    if _instance.is_some() {
        let swept = aemu_platform::FileKeyStore::new(paths.keys.clone()).sweep_leftovers();
        if swept > 0 {
            tracing::warn!("removed {swept} temporary key files left by an earlier run");
        }
    }
    let options = eframe::NativeOptions {
        viewport: icon::with_app_icon(egui::ViewportBuilder::default())
            .with_title("AndroidEmulator")
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([720.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "AndroidEmulator",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc, paths)))),
    )
}

/// Tells the user that the app already runs, in a small window (on Windows
/// there is no console to print to).
fn already_running() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: icon::with_app_icon(egui::ViewportBuilder::default())
            .with_title("AndroidEmulator")
            .with_inner_size([360.0, 130.0])
            .with_resizable(false),
        ..Default::default()
    };
    // Its own name, so it never touches the main window's saved state.
    eframe::run_ui_native(
        "AndroidEmulator (already running)",
        options,
        |ui, _frame| {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.heading("AndroidEmulator is already running");
                ui.label("Switch to its window instead.");
                ui.add_space(8.0);
                if ui.button("OK").clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        },
    )
}

#[cfg(test)]
mod tests {
    /// The version lives in `VERSION`, `[workspace.package]`, the packager
    /// settings and the README; they must agree.
    #[test]
    fn versions_agree() {
        let version = aemu_platform::app_version();
        assert_eq!(env!("CARGO_PKG_VERSION"), version);
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest.contains(&format!("\nversion = \"{version}\"\n")),
            "the packager version in crates/aemu-app/Cargo.toml is not {version}"
        );
        let readme = include_str!("../../../README.md");
        assert!(
            readme.contains(&format!("**Version:** {version}")),
            "README.md does not show version {version}"
        );
        let changelog = include_str!("../../../CHANGELOG.md");
        assert!(
            changelog.contains(&format!("\n## {version} (")),
            "CHANGELOG.md has no section for version {version}"
        );
    }
}
