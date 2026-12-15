//! App settings, stored as TOML at `AppPaths::settings_file`.

use aemu_sdk::Channel;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

/// Default port setting of the private adb server: 0, a free port picked
/// whenever the app starts it.
pub const DEFAULT_ADB_PORT: u16 = 0;
/// The port earlier versions stored as the default; read as automatic (0).
const LEGACY_DEFAULT_ADB_PORT: u16 = 5137;
/// The user's normal adb server (Android Studio's); never ours.
const USER_ADB_PORT: u16 = 5037;
/// The developer panel's width (points) when nothing else was chosen.
pub const DEFAULT_PANEL_WIDTH: u16 = 440;
/// The least and the most the developer panel can be dragged to.
pub const MIN_PANEL_WIDTH: u16 = 320;
pub const MAX_PANEL_WIDTH: u16 = 1000;

/// `width` within the panel's limits.
pub fn clamp_panel_width(width: u16) -> u16 {
    width.clamp(MIN_PANEL_WIDTH, MAX_PANEL_WIDTH)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Preferred port of the private adb server (default 0: a free port is
    /// picked at every start; otherwise 1024 or higher, never 5037). A port
    /// that already answers is never used; another is picked.
    pub adb_port: u16,
    /// Newest release channel offered for components (default stable).
    pub channel: Channel,
    /// Whether quitting stops all running devices of this app, also those
    /// found running at startup (default true).
    pub stop_devices_on_quit: bool,
    /// The developer panel's width in points, the same for every device
    /// (default 440). Set by dragging the window's edge, not in the dialog.
    pub panel_width: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            adb_port: DEFAULT_ADB_PORT,
            channel: Channel::Stable,
            stop_devices_on_quit: true,
            panel_width: DEFAULT_PANEL_WIDTH,
        }
    }
}

/// On-disk form. Every key is optional and unknown keys are ignored, so files
/// from older or newer versions still load.
#[derive(Serialize, Deserialize, Default)]
struct SettingsFile {
    adb_port: Option<u16>,
    channel: Option<String>,
    stop_devices_on_quit: Option<bool>,
    panel_width: Option<u16>,
}

fn channel_name(c: Channel) -> &'static str {
    match c {
        Channel::Stable => "stable",
        Channel::Beta => "beta",
        Channel::Dev => "dev",
        Channel::Canary => "canary",
    }
}

fn channel_from(name: &str) -> Option<Channel> {
    match name {
        "stable" => Some(Channel::Stable),
        "beta" => Some(Channel::Beta),
        "dev" => Some(Channel::Dev),
        "canary" => Some(Channel::Canary),
        _ => None,
    }
}

/// Why `port` can't be the private adb server's port, if it can't.
pub fn adb_port_problem(port: u16) -> Option<String> {
    if port == 0 {
        None
    } else if port == USER_ADB_PORT {
        Some(format!(
            "adb_port {port} is the normal adb server's port; use another"
        ))
    } else if port < 1024 {
        Some(format!(
            "adb_port {port} is a reserved port; use 1024 or higher"
        ))
    } else {
        None
    }
}

impl Settings {
    /// Whether these values may be saved.
    pub fn validate(&self) -> Result<(), String> {
        adb_port_problem(self.adb_port).map_or(Ok(()), Err)
    }

    /// Reads the settings. A missing file gives the defaults; an unreadable or
    /// invalid file gives the defaults plus a warning for the user.
    pub fn load(path: &Path) -> (Settings, Option<String>) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return (Settings::default(), None),
            Err(e) => {
                return (
                    Settings::default(),
                    Some(format!("{}: {e}", path.display())),
                );
            }
        };
        let file: SettingsFile = match toml::from_str(&text) {
            Ok(f) => f,
            Err(e) => {
                return (
                    Settings::default(),
                    Some(format!("{}: {e}", path.display())),
                );
            }
        };
        let defaults = Settings::default();
        let mut warnings: Vec<String> = vec![];
        let channel = match file.channel.as_deref() {
            None => defaults.channel,
            Some(name) => channel_from(name).unwrap_or_else(|| {
                warnings.push(format!("unknown channel {name:?}; using stable"));
                defaults.channel
            }),
        };
        let adb_port = match file.adb_port {
            // The fixed default of earlier versions: now picked automatically.
            Some(LEGACY_DEFAULT_ADB_PORT) => defaults.adb_port,
            Some(p) => match adb_port_problem(p) {
                Some(problem) => {
                    warnings.push(format!("{problem}; using a free port"));
                    defaults.adb_port
                }
                None => p,
            },
            None => defaults.adb_port,
        };
        let settings = Settings {
            adb_port,
            channel,
            stop_devices_on_quit: file
                .stop_devices_on_quit
                .unwrap_or(defaults.stop_devices_on_quit),
            panel_width: file
                .panel_width
                .map_or(defaults.panel_width, clamp_panel_width),
        };
        let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
        (settings, warning)
    }

    /// Writes the settings atomically (temporary file, then rename),
    /// creating the parent folder.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let file = SettingsFile {
            adb_port: Some(self.adb_port),
            channel: Some(channel_name(self.channel).to_string()),
            stop_devices_on_quit: Some(self.stop_devices_on_quit),
            panel_width: Some(clamp_panel_width(self.panel_width)),
        };
        let text = toml::to_string(&file).map_err(io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_text(text: &str) -> (Settings, Option<String>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, text).unwrap();
        Settings::load(&path)
    }

    #[test]
    fn the_old_fixed_port_means_automatic() {
        // 5137 was the default before the port was picked at every start.
        let (s, warning) = load_text("adb_port = 5137\n");
        assert_eq!(s.adb_port, 0);
        assert_eq!(warning, None);
        // Any other chosen port is kept.
        assert_eq!(load_text("adb_port = 5138\n").0.adb_port, 5138);
        assert_eq!(load_text("adb_port = 0\n").0.adb_port, 0);
    }

    #[test]
    fn the_panel_width_is_saved_and_clamped_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        assert_eq!(Settings::load(&path).0.panel_width, 440);
        let s = Settings {
            panel_width: 612,
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path).0.panel_width, 612);
        for (stored, want) in [
            (5, 320),
            (319, 320),
            (1001, 1000),
            (65_535, 1000),
            (320, 320),
        ] {
            std::fs::write(&path, format!("panel_width = {stored}\n")).unwrap();
            assert_eq!(Settings::load(&path).0.panel_width, want, "{stored}");
        }
        // A value out of range for the type is a broken file, not a crash.
        std::fs::write(&path, "panel_width = -3\n").unwrap();
        let (s, warning) = Settings::load(&path);
        assert_eq!(s.panel_width, 440);
        assert!(warning.is_some());
    }
}
