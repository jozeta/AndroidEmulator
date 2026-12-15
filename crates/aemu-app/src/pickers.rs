//! Native file pickers (rfd). A picker blocks until the user chooses, so it
//! runs in the device window's callback after the window's lock is released.

use aemu_core::{Command, ToolCommand};
use std::path::PathBuf;

/// A file picker a device window asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// APKs to install.
    Apks,
}

/// Shows the picker; returns the chosen files (none if cancelled). Not
/// unit-tested: it opens a native dialog.
pub fn run_pick(pick: &Pick) -> Vec<PathBuf> {
    let dialog = rfd::FileDialog::new();
    let chosen = match pick {
        Pick::Apks => dialog
            .set_title("Install APK")
            .add_filter("Android app (APK)", &["apk"])
            .pick_files(),
    };
    chosen.unwrap_or_default()
}

/// The commands for the files chosen in `pick` on device `id`.
pub fn commands_for(id: &str, pick: &Pick, paths: Vec<PathBuf>) -> Vec<Command> {
    match pick {
        Pick::Apks => paths
            .into_iter()
            .map(|p| Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::InstallApk(p),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_picked_apk_is_installed() {
        let out = commands_for(
            "d",
            &Pick::Apks,
            vec![PathBuf::from("a.apk"), PathBuf::from("b.apk")],
        );
        assert!(matches!(
            out.as_slice(),
            [
                Command::Tool { id, cmd: ToolCommand::InstallApk(a) },
                Command::Tool { cmd: ToolCommand::InstallApk(b), .. },
            ] if id == "d" && a == &PathBuf::from("a.apk") && b == &PathBuf::from("b.apk")
        ));
        assert!(
            commands_for("d", &Pick::Apks, vec![]).is_empty(),
            "cancelled"
        );
    }
}
