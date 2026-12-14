#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! AndroidEmulator desktop app: the egui/eframe shell, first run and the
//! device library. All work happens in `aemu-core`; this crate only draws.

mod app;
mod components_view;
mod device_window;
mod dialogs;
mod first_run;
mod library;
mod model;
mod theme;
mod toolbar;
mod view_state;
mod widgets;
mod wizard;

use aemu_core::AppPaths;

fn main() -> eframe::Result {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!("AndroidEmulator {}", aemu_platform::app_version());
        return Ok(());
    }
    let paths = match AppPaths::resolve() {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("AndroidEmulator can't find its data folder: {e}");
            std::process::exit(1);
        }
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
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
