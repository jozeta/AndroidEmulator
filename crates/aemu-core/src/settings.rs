//! App settings, stored as TOML at `AppPaths::settings_file`.

use crate::logquery::MAX_QUERY_CHARS;
use aemu_sdk::{Channel, UserError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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

/// The most saved log filters.
pub const MAX_SAVED_FILTERS: usize = 50;
/// The longest saved filter name, in characters.
const MAX_FILTER_NAME_CHARS: usize = 40;

/// The most per-device identity choices kept.
const MAX_DEVICE_IDENTITIES: usize = 1000;
/// The longest device id kept in `device_identities`.
const MAX_DEVICE_ID_CHARS: usize = 128;

/// A named log query the user saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFilter {
    pub name: String,
    pub query: String,
}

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
    /// Named log queries (default none; at most 50). Edited from the log
    /// panel, not in the settings dialog, which must carry them through.
    pub saved_filters: Vec<SavedFilter>,
    /// Keep the adb and Shell tabs' command histories in files between runs
    /// (default off: they live in memory only). Lines that look like secrets
    /// are never written.
    pub remember_history: bool,
    /// The certificate identity devices use unless they have their own
    /// (default none; an identity id). Changed only through
    /// `CertCommand::SetDefault` (and kept from the live settings by
    /// `UpdateSettings`).
    pub default_identity: Option<String>,
    /// Per-device identity choices: AVD id to identity id (default none).
    /// Changed only through `CertCommand::AssignDevice`.
    pub device_identities: BTreeMap<String, String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            adb_port: DEFAULT_ADB_PORT,
            channel: Channel::Stable,
            stop_devices_on_quit: true,
            panel_width: DEFAULT_PANEL_WIDTH,
            saved_filters: vec![],
            remember_history: false,
            default_identity: None,
            device_identities: BTreeMap::new(),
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
    saved_filters: Option<Vec<SavedFilter>>,
    remember_history: Option<bool>,
    default_identity: Option<String>,
    device_identities: Option<BTreeMap<String, String>>,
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

    /// Adds a saved log filter. Name and query are trimmed; empty or
    /// duplicate (ignoring case) names, control characters, an overlong name
    /// or query and a 51st filter are refused.
    pub fn add_saved_filter(&mut self, name: &str, query: &str) -> Result<(), UserError> {
        let (name, query) = (name.trim(), query.trim());
        let refuse = |why: &str| UserError {
            title: "Can't save this filter".into(),
            next_step: why.into(),
            details: String::new(),
        };
        if name.is_empty() || query.is_empty() {
            return Err(refuse("Give the filter a name and a query."));
        }
        if name.chars().count() > MAX_FILTER_NAME_CHARS {
            return Err(refuse(&format!(
                "Use a name of at most {MAX_FILTER_NAME_CHARS} characters."
            )));
        }
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(refuse(&format!(
                "Use a query of at most {MAX_QUERY_CHARS} characters."
            )));
        }
        if name.chars().chain(query.chars()).any(char::is_control) {
            return Err(refuse("Remove line breaks and control characters."));
        }
        if self
            .saved_filters
            .iter()
            .any(|f| f.name.to_lowercase() == name.to_lowercase())
        {
            return Err(refuse("A filter with that name exists; pick another name."));
        }
        if self.saved_filters.len() >= MAX_SAVED_FILTERS {
            return Err(refuse(&format!(
                "At most {MAX_SAVED_FILTERS} filters can be saved; delete one first."
            )));
        }
        self.saved_filters.push(SavedFilter {
            name: name.into(),
            query: query.into(),
        });
        Ok(())
    }

    /// Removes the saved filter called `name` (ignoring case); whether there
    /// was one.
    pub fn remove_saved_filter(&mut self, name: &str) -> bool {
        let before = self.saved_filters.len();
        self.saved_filters
            .retain(|f| f.name.to_lowercase() != name.trim().to_lowercase());
        self.saved_filters.len() != before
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
        let mut settings = Settings {
            adb_port,
            channel,
            stop_devices_on_quit: file
                .stop_devices_on_quit
                .unwrap_or(defaults.stop_devices_on_quit),
            panel_width: file
                .panel_width
                .map_or(defaults.panel_width, clamp_panel_width),
            saved_filters: vec![],
            remember_history: file.remember_history.unwrap_or(defaults.remember_history),
            default_identity: None,
            device_identities: BTreeMap::new(),
        };
        // A damaged or hand-edited identity choice is dropped, not a broken
        // file: the device then uses the default (or none).
        match file.default_identity {
            Some(id) if valid_identity_id(&id) => settings.default_identity = Some(id),
            Some(_) => warnings.push("ignored an invalid default identity".into()),
            None => {}
        }
        for (device, id) in file.device_identities.unwrap_or_default() {
            if valid_device_id(&device)
                && valid_identity_id(&id)
                && settings.device_identities.len() < MAX_DEVICE_IDENTITIES
            {
                settings.device_identities.insert(device, id);
            } else {
                warnings.push("ignored an invalid device identity".into());
            }
        }
        for f in file.saved_filters.unwrap_or_default() {
            // A hand-edited or damaged entry is dropped, not a broken file.
            if settings.add_saved_filter(&f.name, &f.query).is_err() {
                warnings.push(format!("ignored saved filter {:?}", f.name));
            }
        }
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
            saved_filters: Some(self.saved_filters.clone()),
            remember_history: Some(self.remember_history),
            default_identity: self.default_identity.clone(),
            device_identities: Some(self.device_identities.clone()),
        };
        let text = toml::to_string(&file).map_err(io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        // A leftover (or a planted link) under the temporary name goes first:
        // the file is made anew, never written through a link.
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        // Saved queries can hold what the user is hunting for: only the user
        // reads the file (owner-only before it gets its final name).
        write_private_new(&tmp, text.as_bytes())
            .and_then(|()| crate::tools::make_private(&tmp))
            .and_then(|()| std::fs::rename(&tmp, path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
    }
}

/// An identity id as the certificate store makes them (16 lower-hex digits).
fn valid_identity_id(id: &str) -> bool {
    aemu_certs::IdentityId::parse(id).is_some()
}

/// A device id worth keeping: 1 to 128 characters, no control characters.
pub(crate) fn valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= MAX_DEVICE_ID_CHARS && !id.chars().any(char::is_control)
}

/// Creates `path`, which must not exist yet (a link or a file planted under
/// the name is an error, not followed), readable by the owner only from the
/// start (no window where it is world-readable), then writes `bytes`.
pub(crate) fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link (or a leftover file) under the temporary name is never written
    /// through: it is removed and the file made anew.
    #[cfg(unix)]
    #[test]
    fn save_never_writes_through_a_planted_temporary_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("settings.toml.tmp")).unwrap();
        Settings::default().save(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(Settings::load(&path).0, Settings::default());
        // A leftover plain file is no obstacle either.
        std::fs::write(dir.path().join("settings.toml.tmp"), "old").unwrap();
        Settings::default().save(&path).unwrap();
        assert!(!dir.path().join("settings.toml.tmp").exists());
    }

    fn load_text(text: &str) -> (Settings, Option<String>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(&path, text).unwrap();
        Settings::load(&path)
    }

    #[test]
    fn remembering_history_is_off_by_default_and_roundtrips() {
        assert!(!Settings::default().remember_history);
        assert!(!load_text("").0.remember_history);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            remember_history: true,
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert!(Settings::load(&path).0.remember_history);
    }

    #[cfg(unix)]
    #[test]
    fn the_temporary_file_is_owner_only_from_creation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.tmp");
        write_private_new(&path, b"a = 1\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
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

    #[test]
    fn saved_filters_are_validated_and_roundtrip_through_the_settings_file() {
        let mut s = Settings::default();
        assert!(s.saved_filters.is_empty());
        s.add_saved_filter("  Errors  ", "  level:error  ").unwrap();
        assert_eq!(
            s.saved_filters,
            vec![SavedFilter {
                name: "Errors".into(),
                query: "level:error".into()
            }]
        );
        assert!(s.add_saved_filter("", "x").is_err());
        assert!(s.add_saved_filter("   ", "x").is_err());
        assert!(s.add_saved_filter("errors", "x").is_err(), "duplicate");
        assert!(s.add_saved_filter("Long", &"a".repeat(501)).is_err());
        assert!(s.add_saved_filter(&"n".repeat(41), "x").is_err());
        assert!(s.add_saved_filter("Bad\nname", "x").is_err());
        assert!(s.add_saved_filter("Empty query", "  ").is_err());
        s.add_saved_filter(&"n".repeat(40), &"a".repeat(500))
            .unwrap();
        for i in 0..MAX_SAVED_FILTERS - 2 {
            s.add_saved_filter(&format!("f{i}"), "x").unwrap();
        }
        assert_eq!(s.saved_filters.len(), MAX_SAVED_FILTERS);
        assert!(s.add_saved_filter("one more", "x").is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        s.save(&path).unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back, s);

        // A damaged entry is dropped with a warning; the rest loads.
        std::fs::write(
            &path,
            "[[saved_filters]]\nname = \"\"\nquery = \"x\"\n[[saved_filters]]\nname = \"ok\"\nquery = \"y\"\n",
        )
        .unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(back.saved_filters.len(), 1);
        assert!(warning.is_some());
    }

    #[test]
    fn a_saved_filter_is_removed_by_name_ignoring_case() {
        let mut s = Settings::default();
        s.add_saved_filter("Errors", "level:error").unwrap();
        s.add_saved_filter("Crashes", "is:crash").unwrap();
        assert!(!s.remove_saved_filter("nothing"));
        assert!(s.remove_saved_filter("errors"));
        assert_eq!(s.saved_filters.len(), 1);
        assert_eq!(s.saved_filters[0].name, "Crashes");
    }

    #[test]
    fn settings_roundtrip_default_and_device_identities() {
        let defaults = Settings::default();
        assert_eq!(defaults.default_identity, None);
        assert!(defaults.device_identities.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let mut s = Settings {
            default_identity: Some("0123456789abcdef".into()),
            ..Settings::default()
        };
        s.device_identities
            .insert("Pixel_9_API_36".into(), "fedcba9876543210".into());
        s.save(&path).unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(back, s);

        // Damaged entries are dropped with a warning; the rest loads.
        std::fs::write(
            &path,
            "default_identity = \"not-an-id\"\n[device_identities]\nok = \"fedcba9876543210\"\nbad = \"x\"\n",
        )
        .unwrap();
        let (back, warning) = Settings::load(&path);
        assert_eq!(back.default_identity, None);
        assert_eq!(
            back.device_identities.into_iter().collect::<Vec<_>>(),
            vec![("ok".to_owned(), "fedcba9876543210".to_owned())]
        );
        assert!(warning.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn the_settings_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let mut s = Settings::default();
        s.add_saved_filter("Tokens", "message:secret").unwrap();
        s.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Saved again over the old file: still private.
        s.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
