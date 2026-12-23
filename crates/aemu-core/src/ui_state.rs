//! Each device window's view settings (the open tab, the Traffic query and
//! columns, sorts, filters, the Files path, ...), kept across restarts in one
//! JSON file per device: `<data>/ui/<avd id>.json`.
//!
//! The file holds plain values only; the app maps them back to its views and
//! quietly drops what no longer applies (a column or tab that is gone, a
//! view name it doesn't know). A missing field takes its default and an
//! unknown one is ignored, so older and newer files both load. A damaged or
//! oversize file loads as the defaults, is logged (without its contents)
//! and is kept beside as `<id>.json.bad`.
//!
//! Never saved here, by owner decision (binding): the Intercept switch and
//! the Match & Replace master switch (both start off every run), Remove HSTS
//! (per device, never saved), the Repeater tabs (memory only), and anything
//! secret: no flow data, no bodies, no device output. Command history has
//! its own strict store (`history.rs`). None of these has a field here, so
//! no file can bring them back. A free text (a filter, a find text, a query,
//! a folder) that holds a secret (a pasted token) is dropped on save and on
//! load; the rest of the view is kept.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The format written (`"version"`).
pub const UI_STATE_VERSION: u32 = 1;
/// The largest file read; a bigger one loads as the defaults.
pub const MAX_UI_STATE_BYTES: u64 = 256 * 1024;
/// How long a change waits before it is written (at most one write a
/// second); closing the window or quitting writes at once.
pub const UI_SAVE_DELAY: Duration = Duration::from_secs(1);
/// The longest text kept (a query, a filter, a path), in bytes.
const MAX_TEXT: usize = 4096;
/// The longest name kept (a tab, a column, a sort), in bytes.
const MAX_NAME: usize = 64;
/// The most names kept in one list (columns, buffers).
const MAX_LIST: usize = 64;

fn version_one() -> u32 {
    UI_STATE_VERSION
}

/// One device window's view settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceUiState {
    #[serde(default = "version_one")]
    pub version: u32,
    pub window: WindowUi,
    pub traffic: TrafficUi,
    pub logcat: LogcatUi,
    pub apps: AppsUi,
    pub processes: ProcessesUi,
    pub files: FilesUi,
    pub frida: FridaUi,
    pub device: DeviceTabUi,
}

impl Default for DeviceUiState {
    fn default() -> Self {
        DeviceUiState {
            version: UI_STATE_VERSION,
            window: WindowUi::default(),
            traffic: TrafficUi::default(),
            logcat: LogcatUi::default(),
            apps: AppsUi::default(),
            processes: ProcessesUi::default(),
            files: FilesUi::default(),
            frida: FridaUi::default(),
            device: DeviceTabUi::default(),
        }
    }
}

/// The window: the developer panel's tab.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowUi {
    /// The tab the panel opens with (its label, e.g. `"Traffic"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
}

/// The Traffic tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficUi {
    /// The view (`"Flows"`, `"Findings"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    /// The filter text (`None`: the tab's default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// The "Filters and tools" section is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filters_open: Option<bool>,
    /// The columns turned off, by name (`None`: the settings' choice).
    /// Hidden ones are kept rather than shown ones, so a column a later
    /// version adds shows for a device saved earlier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden_columns: Option<Vec<String>>,
    /// The sort column's name, and whether from the biggest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_descending: Option<bool>,
    /// "All devices" is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_devices: Option<bool>,
    /// The list's share of the height above the inspector.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split: Option<f32>,
    /// The inspector's tab and side (`"Request"`, `"Response"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspector_tab: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inspector_side: Option<String>,
    /// Findings: the Technologies table sorted by category.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_by_category: Option<bool>,
    /// Map: the "Find a path" text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_find: Option<String>,
    /// Map: the "Group by" choice, stored as its fixed name
    /// ([`MapGrouping::name`](crate::endpoints::MapGrouping::name)); a name
    /// this version doesn't know loads as none.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "grouping_name"
    )]
    pub map_grouping: Option<crate::endpoints::MapGrouping>,
    /// Timeline: the app picked (a package name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline_app: Option<String>,
    /// Flows: "Auto scroll" is checked (saved as `follow_newest` or
    /// `follow` before it was renamed; both still load).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "follow_newest",
        alias = "follow"
    )]
    pub auto_scroll: Option<bool>,
}

/// The Map grouping as its fixed name: written as the name, read back only
/// when it is one of the names (anything else, of any type, is none).
mod grouping_name {
    use crate::endpoints::MapGrouping;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(g: &Option<MapGrouping>, s: S) -> Result<S::Ok, S::Error> {
        match g {
            Some(g) => s.serialize_str(g.name()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<MapGrouping>, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        Ok(v.as_str().and_then(MapGrouping::from_name))
    }
}

/// The Logcat tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LogcatUi {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// The lowest level shown (`"V"`, `"D"`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrap: Option<bool>,
    /// The log buffers read (`"main"`, `"crash"`, ...; empty: the default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buffers: Option<Vec<String>>,
}

/// The Apps tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppsUi {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_system: Option<bool>,
}

/// The Processes tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessesUi {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub this_app_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_root: Option<bool>,
}

/// The Files tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilesUi {
    /// The folder shown (checked again by the tab before it is used).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show_columns: Option<bool>,
    /// The last Search in files query (its pattern and filters are dropped
    /// when they hold a secret).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<FilesSearchUi>,
    /// The optional columns shown, by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
}

/// The Files tab's last Search in files query, as plain values (the tab
/// maps them back to a search and drops what it doesn't know).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilesSearchUi {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// The kind's name (`"text"`, `"regex"`, `"hex"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Match case.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub whole_word: Option<bool>,
    /// The encodings' names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encodings: Option<Vec<String>>,
    /// The include and exclude globs as typed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    /// In bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub largest_file: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_binary: Option<bool>,
}

/// The Frida tab's choices (never a token or anything from the device).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FridaUi {
    /// The trace view's filter text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_filter: Option<String>,
    /// The trace presets chosen (their ids, `Preset::id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presets: Option<Vec<String>>,
    /// Trace by starting the app (true) or by attaching to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spawn: Option<bool>,
    /// The Scripts section's selected script: its name only, never its
    /// text (dropped unless it is a valid script name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

/// The most saved points per device (D1.3).
pub const MAX_SAVED_POINTS: usize = 50;
/// The longest name of a saved point, in characters.
pub const MAX_POINT_NAME: usize = 60;
/// The most SMS senders kept for reuse (D1.6).
pub const MAX_SENDERS: usize = 10;

/// The Device tab's choices: its saved points, the last SMS senders (never
/// an SMS text) and which groups are open.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceTabUi {
    /// Saved locations, at most [`MAX_SAVED_POINTS`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub points: Vec<SavedPoint>,
    /// The last SMS senders, newest first, at most [`MAX_SENDERS`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub senders: Vec<String>,
    /// The open groups, by id (`"location"`, `"phone"`, ...). Location only
    /// until the user changes it.
    pub open: Vec<String>,
}

impl Default for DeviceTabUi {
    fn default() -> Self {
        DeviceTabUi {
            points: Vec::new(),
            senders: Vec::new(),
            open: vec!["location".to_owned()],
        }
    }
}

/// One saved location: a name of 1 to [`MAX_POINT_NAME`] characters,
/// decimal degrees and metres.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedPoint {
    pub name: String,
    pub lat: f64,
    pub lon: f64,
    #[serde(default)]
    pub alt_m: f64,
}

impl SavedPoint {
    /// A name of 1 to 60 characters and a location `check_location` takes.
    pub fn is_valid(&self) -> bool {
        (1..=MAX_POINT_NAME).contains(&self.name.chars().count())
            && crate::sim::check_location(self.lat, self.lon, self.alt_m).is_ok()
    }
}

/// Whether `t` holds a secret (a match of any secret rule).
fn looks_secret(t: &str) -> bool {
    matches!(crate::secrets::redact_secrets(t), Cow::Owned(_))
}

/// `s` cut to at most `max` bytes on a character boundary.
fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut at = max;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
    }
}

fn cut_opt(s: &mut Option<String>, max: usize) {
    if let Some(t) = s {
        cut(t, max);
    }
}

fn cut_list(list: &mut Vec<String>) {
    list.truncate(MAX_LIST);
    list.iter_mut().for_each(|s| cut(s, MAX_NAME));
}

/// A share kept only when it is a real number.
fn finite(v: &mut Option<f32>) {
    if v.is_some_and(|x| !x.is_finite()) {
        *v = None;
    }
}

/// Drops a text that holds a secret (a match of any secret rule, or a PEM
/// private key): a filter with a pasted token just isn't remembered.
fn without_secret(s: &mut Option<String>) {
    if s.as_deref().is_some_and(looks_secret) {
        *s = None;
    }
}

impl DeviceUiState {
    /// Caps every text and list (a hand-edited file can't make a view hold
    /// more than it would itself), and drops every free text that holds a
    /// secret, on save and on load.
    fn bounded(mut self) -> DeviceUiState {
        self.version = UI_STATE_VERSION;
        for text in [
            &mut self.traffic.query,
            &mut self.traffic.map_find,
            &mut self.traffic.timeline_app,
            &mut self.logcat.query,
            &mut self.apps.filter,
            &mut self.processes.filter,
            &mut self.files.path,
            &mut self.frida.trace_filter,
        ] {
            without_secret(text);
        }
        cut_opt(&mut self.window.tab, MAX_NAME);
        let t = &mut self.traffic;
        cut_opt(&mut t.view, MAX_NAME);
        cut_opt(&mut t.query, MAX_TEXT);
        if let Some(c) = &mut t.hidden_columns {
            cut_list(c);
        }
        cut_opt(&mut t.sort, MAX_NAME);
        finite(&mut t.split);
        cut_opt(&mut t.inspector_tab, MAX_NAME);
        cut_opt(&mut t.inspector_side, MAX_NAME);
        cut_opt(&mut t.map_find, MAX_TEXT);
        cut_opt(&mut t.timeline_app, MAX_NAME * 4);
        let l = &mut self.logcat;
        cut_opt(&mut l.query, MAX_TEXT);
        cut_opt(&mut l.level, MAX_NAME);
        if let Some(b) = &mut l.buffers {
            cut_list(b);
        }
        cut_opt(&mut self.apps.filter, MAX_TEXT);
        cut_opt(&mut self.processes.filter, MAX_TEXT);
        cut_opt(&mut self.processes.sort, MAX_NAME);
        cut_opt(&mut self.files.path, MAX_TEXT);
        cut_opt(&mut self.files.sort, MAX_NAME);
        if let Some(s) = &mut self.files.search {
            for text in [&mut s.pattern, &mut s.include, &mut s.exclude] {
                without_secret(text);
                cut_opt(text, MAX_TEXT);
            }
            cut_opt(&mut s.kind, MAX_NAME);
            if let Some(e) = &mut s.encodings {
                cut_list(e);
            }
        }
        if let Some(c) = &mut self.files.columns {
            cut_list(c);
        }
        cut_opt(&mut self.frida.trace_filter, MAX_TEXT);
        if let Some(p) = &mut self.frida.presets {
            cut_list(p);
        }
        if !self
            .frida
            .script
            .as_deref()
            .is_some_and(crate::valid_store_name)
        {
            self.frida.script = None;
        }
        let d = &mut self.device;
        d.points.retain(|p| p.is_valid() && !looks_secret(&p.name));
        d.points.truncate(MAX_SAVED_POINTS);
        d.senders
            .retain(|s| crate::sim::check_sms_sender(s).is_ok() && !looks_secret(s));
        d.senders.truncate(MAX_SENDERS);
        cut_list(&mut d.open);
        self
    }
}

/// Why a device's file can't be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiStateError {
    BadName,
}

impl std::fmt::Display for UiStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UiStateError::BadName => f.write_str("not a safe device name"),
        }
    }
}

impl std::error::Error for UiStateError {}

/// The `<data>/ui` folder of per-device files.
#[derive(Debug, Clone)]
pub struct UiStateStore {
    dir: PathBuf,
}

impl UiStateStore {
    /// The store under the data folder `root`.
    pub fn new(root: &Path) -> UiStateStore {
        UiStateStore {
            dir: root.join("ui"),
        }
    }

    /// The file of device `id`, if `id` is a safe AVD id (the rule of
    /// `aemu_avd::is_safe_id`: no separators, no `..`, no device names).
    pub fn path_for(&self, id: &str) -> Result<PathBuf, UiStateError> {
        if !aemu_avd::is_safe_id(id) {
            return Err(UiStateError::BadName);
        }
        Ok(self.dir.join(format!("{id}.json")))
    }

    /// Device `id`'s settings; the defaults when there is no file, and for
    /// a bad name, a link, a damaged or an oversize file (that one is moved
    /// aside to `<id>.json.bad`, and the cause is logged).
    pub fn load(&self, id: &str) -> DeviceUiState {
        let Ok(path) = self.path_for(id) else {
            tracing::warn!("ignored view settings for an unsafe device name");
            return DeviceUiState::default();
        };
        match read_file(&path) {
            Ok(None) => DeviceUiState::default(),
            Ok(Some(bytes)) => match serde_json::from_slice::<DeviceUiState>(&bytes) {
                Ok(state) => state.bounded(),
                Err(e) => {
                    tracing::warn!(
                        "the view settings of {id} are damaged (line {}); using the defaults",
                        e.line()
                    );
                    keep_bad(&path);
                    DeviceUiState::default()
                }
            },
            Err(Refused::TooBig) => {
                tracing::warn!(
                    "the view settings of {id} are larger than {MAX_UI_STATE_BYTES} bytes; \
                     using the defaults"
                );
                keep_bad(&path);
                DeviceUiState::default()
            }
            Err(Refused::Io(e)) => {
                tracing::warn!(
                    "couldn't read the view settings of {id}: {}; using the defaults",
                    e.kind()
                );
                DeviceUiState::default()
            }
        }
    }

    /// Writes device `id`'s settings atomically (a private temporary file,
    /// then a rename), owner-only, never through a link.
    pub fn save(&self, id: &str, state: &DeviceUiState) -> std::io::Result<()> {
        let path = self
            .path_for(id)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut state = state.clone().bounded();
        state.version = UI_STATE_VERSION;
        let text = serde_json::to_vec_pretty(&state).map_err(std::io::Error::other)?;
        if text.len() as u64 > MAX_UI_STATE_BYTES {
            return Err(std::io::Error::other("the view settings are too large"));
        }
        self.prepare_dir()?;
        match std::fs::symlink_metadata(&path) {
            Ok(m) if !m.is_file() => {
                return Err(std::io::Error::other(
                    "the view settings path is not a file",
                ));
            }
            _ => {}
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(
            ".{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let tmp = PathBuf::from(tmp);
        crate::settings::write_private_new(&tmp, &text)
            .and_then(|()| crate::tools::make_private(&tmp))
            // On disk before the rename, so a power loss can't leave an
            // empty file under the name.
            .and_then(|()| std::fs::File::open(&tmp)?.sync_all())
            .and_then(|()| std::fs::rename(&tmp, &path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
    }

    /// Removes device `id`'s file, its `.bad` copy and leftover temporary
    /// files (a deleted device). Nothing there is fine.
    pub fn remove(&self, id: &str) -> std::io::Result<()> {
        let path = self
            .path_for(id)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        match std::fs::symlink_metadata(&self.dir) {
            Ok(m) if !m.is_dir() => {
                return Err(std::io::Error::other(
                    "the view settings path is not a folder",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            _ => {}
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            return Ok(());
        };
        let mut first: Option<std::io::Error> = None;
        for entry in std::fs::read_dir(&self.dir)?.flatten() {
            let f = entry.file_name();
            let f = f.to_string_lossy();
            let ours = *f == *name || *f == format!("{name}.bad") || is_tmp_of(&name, &f);
            if ours
                && let Err(e) = std::fs::remove_file(entry.path())
                && e.kind() != std::io::ErrorKind::NotFound
                && first.is_none()
            {
                first = Some(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Gives device `to` the settings of device `from` (a clone). The copy
    /// is read and written again, so it is checked like any load; nothing
    /// is written when `from` has no file.
    pub fn copy(&self, from: &str, to: &str) -> std::io::Result<()> {
        let src = self
            .path_for(from)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.path_for(to)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if !std::fs::symlink_metadata(&src).is_ok_and(|m| m.is_file()) {
            return Ok(());
        }
        let state = self.load(from);
        self.save(to, &state)
    }

    /// Removes temporary files a crash left in the folder (at start; no
    /// window writes then). A failure is ignored.
    pub fn sweep(&self) {
        if !std::fs::symlink_metadata(&self.dir).is_ok_and(|m| m.is_dir()) {
            return;
        }
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for e in entries.flatten() {
            let f = e.file_name();
            let f = f.to_string_lossy();
            let stem = f
                .strip_suffix(".tmp")
                .and_then(|r| r.rsplit_once('.'))
                .map(|(stem, _)| stem)
                .filter(|stem| stem.ends_with(".json"));
            if let Some(stem) = stem
                && is_tmp_of(stem, &f)
                && e.file_type().is_ok_and(|t| t.is_file())
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// The folder, created owner-only; never a link.
    fn prepare_dir(&self) -> std::io::Result<()> {
        match std::fs::symlink_metadata(&self.dir) {
            Ok(m) if !m.is_dir() => {
                return Err(std::io::Error::other(
                    "the view settings path is not a folder",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = self.dir.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                match crate::tools::create_private_dir(&self.dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

/// Whether `f` is a temporary file of `name` (`<name>.<pid>-<n>.tmp`).
fn is_tmp_of(name: &str, f: &str) -> bool {
    let Some(mid) = f
        .strip_prefix(name)
        .and_then(|r| r.strip_prefix('.'))
        .and_then(|r| r.strip_suffix(".tmp"))
    else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    mid.split_once('-')
        .is_some_and(|(pid, n)| digits(pid) && digits(n))
}

enum Refused {
    TooBig,
    Io(std::io::Error),
}

/// The file's bytes (`None`: no file), at most [`MAX_UI_STATE_BYTES`];
/// anything but a plain file is refused.
fn read_file(path: &Path) -> Result<Option<Vec<u8>>, Refused> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Refused::Io(e)),
        Ok(m) if !m.is_file() => {
            return Err(Refused::Io(std::io::Error::other("not a file")));
        }
        Ok(m) if m.len() > MAX_UI_STATE_BYTES => return Err(Refused::TooBig),
        Ok(_) => {}
    }
    let file = std::fs::File::open(path).map_err(Refused::Io)?;
    let mut bytes = Vec::new();
    file.take(MAX_UI_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(Refused::Io)?;
    if bytes.len() as u64 > MAX_UI_STATE_BYTES {
        return Err(Refused::TooBig);
    }
    Ok(Some(bytes))
}

/// Moves a refused file aside to `<file>.bad` (replacing an older one), so
/// the next save starts fresh and the bad one can still be looked at.
fn keep_bad(path: &Path) {
    let mut bad = path.as_os_str().to_owned();
    bad.push(".bad");
    if let Err(e) = std::fs::rename(path, PathBuf::from(bad)) {
        tracing::warn!("couldn't keep a copy of bad view settings: {}", e.kind());
    }
}

/// Saves what the user changed in one device's window, a while after the
/// change: a change waits [`UI_SAVE_DELAY`] (more changes meanwhile go
/// with it), so the file is written at most once a second;
/// [`UiStateSaver::flush`] writes at once (the window closes, the app
/// quits).
///
/// The file holds only the device's own choices: a value is saved when it
/// differs from what the window showed when it opened (its baseline), or
/// when the file already held it. Opening a window, and restoring it,
/// therefore writes nothing; everything left unset follows the shared
/// settings or the tab's default.
#[derive(Debug)]
pub struct UiStateSaver {
    store: UiStateStore,
    id: String,
    /// What the file holds (the device's own choices).
    saved: DeviceUiState,
    /// What the window showed after it was restored; `None` until the
    /// first [`UiStateSaver::update`].
    baseline: Option<serde_json::Value>,
    /// A newer state waiting, and since when.
    pending: Option<(DeviceUiState, Instant)>,
    /// A failed save was logged (the next ones aren't, until one works).
    warned: bool,
}

/// The device's choices: every value of `cur` that differs from `base` or
/// that `saved` holds (a leaf is any non-object value).
fn merge(
    base: &serde_json::Value,
    cur: &serde_json::Value,
    saved: &serde_json::Value,
) -> serde_json::Value {
    use serde_json::{Map, Value};
    if !(base.is_object() || cur.is_object() || saved.is_object()) {
        // Changed here, or kept before (then what is shown now, so going
        // back to the default is kept too).
        return if cur != base || !saved.is_null() {
            cur.clone()
        } else {
            Value::Null
        };
    }
    let empty = Map::new();
    let (b, c, s) = (
        base.as_object().unwrap_or(&empty),
        cur.as_object().unwrap_or(&empty),
        saved.as_object().unwrap_or(&empty),
    );
    let mut keys: Vec<&String> = b.keys().chain(c.keys()).chain(s.keys()).collect();
    keys.sort();
    keys.dedup();
    let null = Value::Null;
    let mut out = Map::new();
    for k in keys {
        let v = merge(
            b.get(k).unwrap_or(&null),
            c.get(k).unwrap_or(&null),
            s.get(k).unwrap_or(&null),
        );
        if !v.is_null() {
            out.insert(k.clone(), v);
        }
    }
    Value::Object(out)
}

impl UiStateSaver {
    /// Loads device `id`'s choices; returns the saver and what to restore.
    pub fn open(store: UiStateStore, id: &str) -> (UiStateSaver, DeviceUiState) {
        let state = store.load(id);
        let saver = UiStateSaver {
            store,
            id: id.to_string(),
            saved: state.clone(),
            baseline: None,
            pending: None,
            warned: false,
        };
        (saver, state)
    }

    /// Notes what the window shows once restored (before any change): only
    /// what differs from it later is the device's own. Without this the
    /// first [`UiStateSaver::update`] takes it.
    pub fn start(&mut self, shown: &DeviceUiState) {
        self.baseline = serde_json::to_value(shown).ok();
    }

    /// What the window shows now, as the device's choices (see the type).
    fn choices(&mut self, shown: &DeviceUiState) -> DeviceUiState {
        let cur = serde_json::to_value(shown).unwrap_or_default();
        let base = self.baseline.get_or_insert_with(|| cur.clone());
        let saved = serde_json::to_value(&self.saved).unwrap_or_default();
        let mut out: DeviceUiState =
            serde_json::from_value(merge(base, &cur, &saved)).unwrap_or_default();
        out.version = UI_STATE_VERSION;
        out
    }

    /// Takes what the window shows at `now`, and writes the device's
    /// choices when a change has waited long enough. The first call only
    /// notes what the window showed. Returns how long until the next write
    /// is due (the window wakes up then), or `None` when nothing waits.
    pub fn update(&mut self, shown: &DeviceUiState, now: Instant) -> Option<Duration> {
        let state = self.choices(shown);
        if state == self.saved {
            self.pending = None;
            return None;
        }
        match &mut self.pending {
            Some((s, _)) if *s == state => {}
            Some((s, _)) => *s = state,
            None => self.pending = Some((state, now)),
        }
        let since = self.pending.as_ref().map_or(now, |(_, t)| *t);
        let waited = now.saturating_duration_since(since);
        if waited >= UI_SAVE_DELAY {
            self.write(now);
            return self.pending.as_ref().map(|_| UI_SAVE_DELAY);
        }
        Some(UI_SAVE_DELAY - waited)
    }

    /// Forgets the device's choices ("Reset this device's view"): the
    /// file goes now, and `shown` (the window after its reset) is the new
    /// baseline.
    pub fn reset(&mut self, shown: &DeviceUiState) {
        self.baseline = serde_json::to_value(shown).ok();
        self.pending = Some((DeviceUiState::default(), Instant::now()));
        self.write(Instant::now());
    }

    /// Writes a waiting change now.
    pub fn flush(&mut self) {
        self.write(Instant::now());
    }

    /// Whether a change waits to be written.
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    fn write(&mut self, now: Instant) {
        let Some((state, _)) = self.pending.take() else {
            return;
        };
        // No choices left: no file.
        let result = if state == DeviceUiState::default() {
            self.store.remove(&self.id)
        } else {
            self.store.save(&self.id, &state)
        };
        match result {
            Ok(()) => {
                self.saved = state;
                self.warned = false;
            }
            Err(e) => {
                if !std::mem::replace(&mut self.warned, true) {
                    tracing::warn!(
                        "couldn't save the view settings of {}: {}",
                        self.id,
                        e.kind()
                    );
                }
                // Tried again a second later (quietly).
                self.pending = Some((state, now));
            }
        }
    }
}

/// The names `state` stores, flattened (for tests that a key never
/// appears).
#[cfg(test)]
fn keys_of(state: &DeviceUiState) -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        if let serde_json::Value::Object(m) = v {
            for (k, v) in m {
                out.push(k.clone());
                walk(v, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::to_value(state).unwrap(), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_grouping_is_kept_as_its_fixed_name() {
        use crate::endpoints::MapGrouping;
        for g in MapGrouping::ALL {
            let t = TrafficUi {
                map_grouping: Some(g),
                ..TrafficUi::default()
            };
            let saved = serde_json::to_string(&t).unwrap();
            assert_eq!(saved, format!(r#"{{"map_grouping":"{}"}}"#, g.name()));
            let back: TrafficUi = serde_json::from_str(&saved).unwrap();
            assert_eq!(back.map_grouping, Some(g));
        }
        // Not set: not written, loads as none (the view's default).
        assert_eq!(serde_json::to_string(&TrafficUi::default()).unwrap(), "{}");
        // A name this version doesn't know, or not a name at all, is just
        // not taken; the rest of the file still loads.
        for odd in [r#""domain""#, "7", "null", r#"{"a":1}"#, r#""""#] {
            let json = format!(r#"{{"map_grouping": {odd}, "query": "host:a"}}"#);
            let t: TrafficUi = serde_json::from_str(&json).expect(odd);
            assert_eq!(t.map_grouping, None, "{odd}");
            assert_eq!(t.query.as_deref(), Some("host:a"), "{odd}");
        }
        // Through the store, with the rest of the view.
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let mut s = sample();
        s.traffic.map_grouping = Some(MapGrouping::SiteApp);
        store.save("Pixel_9", &s).unwrap();
        assert_eq!(store.load("Pixel_9"), s);
    }

    #[test]
    fn device_tab_opens_location_by_default() {
        assert_eq!(DeviceUiState::default().device.open, vec!["location"]);
        let loaded: DeviceUiState = serde_json::from_str("{}").unwrap();
        assert_eq!(loaded.device.open, vec!["location"]);
        let loaded: DeviceUiState = serde_json::from_str(r#"{"device": {"points": []}}"#).unwrap();
        assert_eq!(loaded.device.open, vec!["location"]);
        // Every group closed is kept as such.
        let loaded: DeviceUiState = serde_json::from_str(r#"{"device": {"open": []}}"#).unwrap();
        assert!(loaded.device.open.is_empty());
    }

    fn point(name: &str, lat: f64) -> SavedPoint {
        SavedPoint {
            name: name.into(),
            lat,
            lon: 18.0,
            alt_m: 0.0,
        }
    }

    #[test]
    fn device_tab_points_and_senders_are_bounded() {
        let mut s = DeviceUiState::default();
        s.device.points = (0..60).map(|i| point(&format!("P{i}"), 59.0)).collect();
        s.device.senders = (0..15).map(|i| format!("BANK{i}")).collect();
        let b = s.bounded();
        assert_eq!(b.device.points.len(), MAX_SAVED_POINTS);
        assert_eq!(b.device.points[0].name, "P0");
        assert_eq!(b.device.senders.len(), MAX_SENDERS);
        assert_eq!(b.device.senders[0], "BANK0");

        let mut s = DeviceUiState::default();
        s.device.points = vec![
            point("", 1.0),
            point(&"x".repeat(61), 1.0),
            point(&"é".repeat(60), 1.0),
            point("Far north", 91.0),
            point("Not a number", f64::NAN),
            point(&format!("key {FAKE_KEY}"), 1.0),
            SavedPoint {
                alt_m: 9_001.0,
                ..point("Too high", 1.0)
            },
            point("Office", -33.5),
        ];
        s.device.senders = vec![
            "BANK OTP".into(),
            "x;y".into(),
            String::new(),
            "a".repeat(21),
            FAKE_KEY.into(),
            "+46701234567".into(),
        ];
        let b = s.bounded();
        let names: Vec<&str> = b.device.points.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["é".repeat(60).as_str(), "Office"]);
        assert_eq!(b.device.senders, ["BANK OTP", "+46701234567"]);
    }

    #[test]
    fn device_tab_round_trips_through_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let mut s = sample();
        s.device.points = vec![point("Office", 59.33)];
        s.device.senders = vec!["BANK OTP".into()];
        s.device.open = vec!["location".into(), "network".into()];
        store.save("Pixel_9", &s).unwrap();
        assert_eq!(store.load("Pixel_9"), s);
    }

    #[test]
    fn old_follow_key_still_loads() {
        for old in ["follow_newest", "follow"] {
            let json = format!(r#"{{"{old}": false}}"#);
            let t: TrafficUi = serde_json::from_str(&json).expect(old);
            assert_eq!(t.auto_scroll, Some(false), "{old}");
        }
        let t: TrafficUi = serde_json::from_str(r#"{"auto_scroll": true}"#).unwrap();
        assert_eq!(t.auto_scroll, Some(true));
        let saved = serde_json::to_string(&t).unwrap();
        assert!(saved.contains("\"auto_scroll\":true"), "{saved}");
        let none: TrafficUi = serde_json::from_str("{}").unwrap();
        assert_eq!(none.auto_scroll, None);
    }

    fn sample() -> DeviceUiState {
        let mut s = DeviceUiState::default();
        s.window.tab = Some("Traffic".into());
        s.traffic.view = Some("Findings".into());
        s.traffic.query = Some("host:a.test -method:connect".into());
        s.traffic.hidden_columns = Some(vec!["device".into(), "duration".into()]);
        s.traffic.sort = Some("size".into());
        s.traffic.sort_descending = Some(true);
        s.traffic.all_devices = Some(true);
        s.traffic.split = Some(0.4);
        s.logcat.query = Some("tag:Foo".into());
        s.logcat.level = Some("W".into());
        s.apps.include_system = Some(true);
        s.processes.sort = Some("cpu".into());
        s.files.path = Some("/sdcard/Download".into());
        s
    }

    /// A fake AWS key: matches a secret rule.
    const FAKE_KEY: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value

    #[test]
    fn filter_with_secret_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let mut s = sample();
        s.traffic.query = Some(format!("body:\"{FAKE_KEY}\""));
        store.save("Pixel_9", &s).unwrap();
        let text = std::fs::read_to_string(dir.path().join("ui").join("Pixel_9.json")).unwrap();
        assert!(!text.contains(FAKE_KEY), "{text}");
        // The filter just isn't remembered; the rest of the view is.
        let loaded = store.load("Pixel_9");
        assert_eq!(loaded.traffic.query, None);
        let mut want = sample();
        want.traffic.query = None;
        assert_eq!(loaded, want);
    }

    fn search_sample() -> FilesSearchUi {
        FilesSearchUi {
            pattern: Some("needle".into()),
            kind: Some("regex".into()),
            case: Some(true),
            whole_word: Some(false),
            encodings: Some(vec!["utf8".into(), "utf16be".into()]),
            include: Some("*.xml, *.json".into()),
            exclude: Some("!*.so".into()),
            max_depth: Some(3),
            largest_file: Some(1024),
            skip_binary: Some(true),
        }
    }

    #[test]
    fn ui_state_search_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let mut s = sample();
        s.files.search = Some(search_sample());
        s.files.columns = Some(vec!["size".into(), "modified".into()]);
        store.save("Pixel_9", &s).unwrap();
        assert_eq!(store.load("Pixel_9"), s);
        // Not set: not written.
        let text = serde_json::to_string(&FilesUi::default()).unwrap();
        assert_eq!(text, "{}");
        // Long texts and lists are cut.
        let mut s = sample();
        let mut search = search_sample();
        search.pattern = Some("p".repeat(MAX_TEXT + 10));
        search.include = Some("i".repeat(MAX_TEXT + 10));
        search.exclude = Some("e".repeat(MAX_TEXT + 10));
        search.encodings = Some(vec!["utf8".into(); MAX_LIST + 3]);
        s.files.search = Some(search);
        s.files.columns = Some(vec!["c".repeat(MAX_NAME + 5); MAX_LIST + 3]);
        store.save("Pixel_9", &s).unwrap();
        let back = store.load("Pixel_9");
        let search = back.files.search.unwrap();
        assert_eq!(search.pattern.map(|p| p.len()), Some(MAX_TEXT));
        assert_eq!(search.include.map(|p| p.len()), Some(MAX_TEXT));
        assert_eq!(search.exclude.map(|p| p.len()), Some(MAX_TEXT));
        assert_eq!(search.encodings.map(|e| e.len()), Some(MAX_LIST));
        let columns = back.files.columns.unwrap();
        assert_eq!(columns.len(), MAX_LIST);
        assert!(columns.iter().all(|c| c.len() == MAX_NAME));
    }

    #[test]
    fn ui_state_search_drops_secret_pattern() {
        let token = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"); // secret-scan:allow
        assert_eq!(token.len(), 40);
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        for field in ["pattern", "include", "exclude"] {
            let mut s = sample();
            let mut search = search_sample();
            match field {
                "pattern" => search.pattern = Some(token.clone()),
                "include" => search.include = Some(format!("*.txt, {token}")),
                _ => search.exclude = Some(token.clone()),
            }
            s.files.search = Some(search);
            // On save.
            store.save("Pixel_9", &s).unwrap();
            let path = dir.path().join("ui").join("Pixel_9.json");
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!text.contains(&token), "{field}: {text}");
            let loaded = store.load("Pixel_9").files.search.unwrap();
            let mut want = search_sample();
            match field {
                "pattern" => want.pattern = None,
                "include" => want.include = None,
                _ => want.exclude = None,
            }
            assert_eq!(loaded, want, "{field}");
            // On load: a hand-edited file with the token.
            let json =
                format!(r#"{{"files": {{"search": {{"{field}": "{token}", "case": true}}}}}}"#);
            std::fs::write(&path, json).unwrap();
            let loaded = store.load("Pixel_9").files.search.unwrap();
            assert_eq!(
                loaded,
                FilesSearchUi {
                    case: Some(true),
                    ..FilesSearchUi::default()
                },
                "{field}"
            );
        }
    }

    #[test]
    fn every_saved_text_with_a_secret_is_dropped() {
        let secret = format!("x {FAKE_KEY}");
        type Field = fn(&mut DeviceUiState) -> &mut Option<String>;
        let fields: [(&str, Field); 7] = [
            ("flows filter", |s| &mut s.traffic.query),
            ("map find", |s| &mut s.traffic.map_find),
            ("logcat query", |s| &mut s.logcat.query),
            ("apps filter", |s| &mut s.apps.filter),
            ("processes filter", |s| &mut s.processes.filter),
            ("files path", |s| &mut s.files.path),
            ("trace filter", |s| &mut s.frida.trace_filter),
        ];
        for (name, field) in fields {
            let mut s = sample();
            *field(&mut s) = Some(secret.clone());
            let mut b = s.clone().bounded();
            assert_eq!(*field(&mut b), None, "{name}");
            // The other fields stay.
            *field(&mut s) = None;
            assert_eq!(b, s.bounded(), "{name}");
            // Text without a secret stays as it is.
            let mut s = sample();
            *field(&mut s) = Some("host:api.example.com".into());
            assert_eq!(
                field(&mut s.clone().bounded()).as_deref(),
                Some("host:api.example.com"),
                "{name}"
            );
        }
        // A file that holds one (written by hand, or by an older version)
        // loads without it.
        let dir = tempfile::tempdir().unwrap();
        let ui = dir.path().join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        std::fs::write(
            ui.join("Pixel_9.json"),
            format!(r#"{{"logcat": {{"query": "{FAKE_KEY}", "level": "W"}}}}"#),
        )
        .unwrap();
        let loaded = UiStateStore::new(dir.path()).load("Pixel_9");
        assert_eq!(loaded.logcat.query, None);
        assert_eq!(loaded.logcat.level.as_deref(), Some("W"));
    }

    #[test]
    fn ui_state_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let s = sample();
        store.save("Pixel_9", &s).unwrap();
        assert_eq!(store.load("Pixel_9"), s);
        let text = std::fs::read_to_string(dir.path().join("ui").join("Pixel_9.json")).unwrap();
        assert!(text.contains("\"version\": 1"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir.path().join("ui")), 0o700);
            assert_eq!(mode(&dir.path().join("ui").join("Pixel_9.json")), 0o600);
        }
        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path().join("ui"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // A device without a file gets the defaults.
        assert_eq!(store.load("Other"), DeviceUiState::default());
    }

    #[test]
    fn frida_choices_roundtrip_and_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let mut s = DeviceUiState::default();
        s.frida.trace_filter = Some("getInstance".into());
        s.frida.presets = Some(vec!["crypto".into(), "network".into()]);
        s.frida.spawn = Some(false);
        store.save("Pixel_9", &s).unwrap();
        assert_eq!(store.load("Pixel_9"), s);
        // A file of an older version has no Frida choices: the defaults.
        let ui = dir.path().join("ui");
        std::fs::write(ui.join("Old.json"), "{\"version\":1}").unwrap();
        assert_eq!(store.load("Old").frida, FridaUi::default());
        // A hand-edited file can't make the tab hold more than it would.
        let long = format!(
            "{{\"version\":1,\"frida\":{{\"trace_filter\":\"{}\",\"presets\":[{}]}}}}",
            "x".repeat(MAX_TEXT + 10),
            vec!["\"crypto\""; MAX_LIST + 5].join(",")
        );
        std::fs::write(ui.join("Long.json"), long).unwrap();
        let f = store.load("Long").frida;
        assert_eq!(f.trace_filter.map(|t| t.len()), Some(MAX_TEXT));
        assert_eq!(f.presets.map(|p| p.len()), Some(MAX_LIST));
    }

    #[test]
    fn frida_script_name_is_kept_only_when_valid() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let mut s = DeviceUiState::default();
        s.frida.script = Some("hook-login".into());
        store.save("Pixel_9", &s).unwrap();
        assert_eq!(
            store.load("Pixel_9").frida.script.as_deref(),
            Some("hook-login")
        );
        // A hand-edited name that isn't a script's is dropped.
        for bad in ["../x", "Hook", "--", "a b", ""] {
            s.frida.script = Some(bad.into());
            store.save("Pixel_9", &s).unwrap();
            assert_eq!(store.load("Pixel_9").frida.script, None, "{bad}");
        }
    }

    #[test]
    fn corrupt_file_loads_defaults_and_keeps_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let ui = dir.path().join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        std::fs::write(ui.join("Phone.json"), "{\"version\":1, \"traffic\": [").unwrap();
        assert_eq!(store.load("Phone"), DeviceUiState::default());
        assert!(!ui.join("Phone.json").exists());
        assert_eq!(
            std::fs::read_to_string(ui.join("Phone.json.bad")).unwrap(),
            "{\"version\":1, \"traffic\": ["
        );
        // A wrong type is damage too.
        std::fs::write(ui.join("Phone.json"), "{\"traffic\": {\"all_devices\": 3}}").unwrap();
        assert_eq!(store.load("Phone"), DeviceUiState::default());
        // The next save starts fresh.
        store.save("Phone", &sample()).unwrap();
        assert_eq!(store.load("Phone"), sample());
    }

    #[test]
    fn oversize_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let ui = dir.path().join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        let big = format!(
            "{{\"logcat\": {{\"query\": \"{}\"}}}}",
            "a".repeat(MAX_UI_STATE_BYTES as usize)
        );
        std::fs::write(ui.join("Phone.json"), big).unwrap();
        assert_eq!(store.load("Phone"), DeviceUiState::default());
        assert!(ui.join("Phone.json.bad").exists());
        // Long texts in a file under the cap are cut, not refused.
        let long = format!("{{\"logcat\": {{\"query\": \"{}\"}}}}", "é".repeat(5000));
        std::fs::write(ui.join("Phone.json"), long).unwrap();
        let s = store.load("Phone");
        let q = s.logcat.query.unwrap_or_default();
        assert!(q.len() <= MAX_TEXT && !q.is_empty());
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let ui = dir.path().join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        std::fs::write(
            ui.join("Phone.json"),
            r#"{"version": 7, "future": {"x": 1}, "traffic": {"query": "host:a", "new_thing": true},
                "apps": {"include_system": true}}"#,
        )
        .unwrap();
        let s = store.load("Phone");
        assert_eq!(s.traffic.query.as_deref(), Some("host:a"));
        assert_eq!(s.apps.include_system, Some(true));
        // Missing ones take their defaults.
        assert_eq!(s.logcat, LogcatUi::default());
        assert_eq!(s.version, UI_STATE_VERSION);
        assert!(!ui.join("Phone.json.bad").exists());
    }

    #[test]
    fn bad_avd_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        for bad in [
            "", ".", "..", "../x", "a/b", "a\\b", "CON", "nul", "a b", "x\0", "é",
        ] {
            assert_eq!(store.path_for(bad), Err(UiStateError::BadName), "{bad:?}");
            assert!(store.save(bad, &sample()).is_err(), "{bad:?}");
            assert_eq!(store.load(bad), DeviceUiState::default());
            assert!(store.remove(bad).is_err());
            assert!(store.copy("Phone", bad).is_err());
        }
        assert!(store.path_for(&"a".repeat(129)).is_err());
        assert!(store.path_for("Pixel_9.Pro-2").is_ok());
        // Nothing was written outside the folder.
        assert!(!dir.path().join("x.json").exists());
    }

    #[test]
    fn writes_are_debounced_and_flushed_on_close() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let file = dir.path().join("ui").join("Phone.json");
        let (mut saver, restored) = UiStateSaver::open(store.clone(), "Phone");
        assert_eq!(restored, DeviceUiState::default());
        let t0 = Instant::now();
        // Nothing changed: nothing to write.
        assert_eq!(saver.update(&restored, t0), None);
        let mut s = restored.clone();
        s.apps.filter = Some("a".into());
        assert_eq!(saver.update(&s, t0), Some(UI_SAVE_DELAY));
        s.apps.filter = Some("ab".into());
        let due = saver.update(&s, t0 + Duration::from_millis(400));
        assert_eq!(due, Some(Duration::from_millis(600)));
        assert!(!file.exists(), "written before a second passed");
        s.apps.filter = Some("abc".into());
        assert_eq!(saver.update(&s, t0 + Duration::from_millis(1000)), None);
        assert_eq!(store.load("Phone").apps.filter.as_deref(), Some("abc"));
        // Back to what was saved: nothing waits.
        s.apps.filter = Some("abcd".into());
        saver.update(&s, t0 + Duration::from_millis(1100));
        assert!(saver.is_pending());
        s.apps.filter = Some("abc".into());
        assert_eq!(saver.update(&s, t0 + Duration::from_millis(1200)), None);
        assert!(!saver.is_pending());
        // A change just made is written at once on close.
        s.apps.filter = Some("last".into());
        saver.update(&s, t0 + Duration::from_millis(1300));
        assert_eq!(store.load("Phone").apps.filter.as_deref(), Some("abc"));
        saver.flush();
        assert!(!saver.is_pending());
        assert_eq!(store.load("Phone").apps.filter.as_deref(), Some("last"));
    }

    #[test]
    fn intercept_and_rules_switch_are_never_restored() {
        // The format has no place for them (nor for HSTS, Repeater tabs or
        // flow data): a file that names them brings nothing back.
        let keys = keys_of(&sample());
        for never in [
            "intercept",
            "rules",
            "match_replace",
            "hsts",
            "repeater",
            "history",
            "body",
            "flows",
        ] {
            assert!(
                !keys.iter().any(|k| k.contains(never)),
                "{never} in {keys:?}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let ui = dir.path().join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        std::fs::write(
            ui.join("Phone.json"),
            r#"{"traffic": {"intercept": true, "rules_on": true, "hsts": true,
                "repeater": [{"url": "https://a.test"}]}}"#,
        )
        .unwrap();
        let s = store.load("Phone");
        assert_eq!(s, DeviceUiState::default());
        store.save("Phone", &s).unwrap();
        let text = std::fs::read_to_string(ui.join("Phone.json")).unwrap();
        assert!(
            !text.contains("intercept") && !text.contains("repeater"),
            "{text}"
        );
    }

    #[test]
    fn remove_and_copy_follow_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        // Nothing to remove or copy is fine.
        store.remove("Phone").unwrap();
        store.copy("Phone", "Copy").unwrap();
        assert!(!dir.path().join("ui").join("Copy.json").exists());
        store.save("Phone", &sample()).unwrap();
        std::fs::write(dir.path().join("ui").join("Phone.json.bad"), "x").unwrap();
        std::fs::write(dir.path().join("ui").join("Phone.json.1-2.tmp"), "x").unwrap();
        store.save("Phone_2", &DeviceUiState::default()).unwrap();
        store.copy("Phone", "Copy").unwrap();
        assert_eq!(store.load("Copy"), sample());
        store.remove("Phone").unwrap();
        let mut left: Vec<String> = std::fs::read_dir(dir.path().join("ui"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["Copy.json", "Phone_2.json"]);
    }

    #[test]
    fn only_changed_values_are_saved_and_reset_removes_them() {
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        let file = store.path_for("Phone").unwrap();
        // What a window shows: every value, set or not by the user.
        let mut shown = DeviceUiState::default();
        shown.apps.filter = Some(String::new());
        shown.apps.include_system = Some(false);
        shown.window.tab = Some("Apps".into());
        let (mut saver, _) = UiStateSaver::open(store.clone(), "Phone");
        let t0 = Instant::now();
        // Opening: nothing is written, nothing waits.
        assert_eq!(saver.update(&shown, t0), None);
        saver.flush();
        assert!(!file.exists());
        // One change: only it is saved.
        shown.apps.include_system = Some(true);
        saver.update(&shown, t0);
        saver.flush();
        let saved = store.load("Phone");
        let mut want = DeviceUiState::default();
        want.apps.include_system = Some(true);
        assert_eq!(saved, want);
        // Next run: restored, then unchanged: nothing is written again,
        // and the choice stays.
        let (mut saver, restored) = UiStateSaver::open(store.clone(), "Phone");
        assert_eq!(restored, want);
        saver.update(&shown, t0);
        shown.window.tab = Some("Logcat".into());
        saver.update(&shown, t0);
        saver.flush();
        want.window.tab = Some("Logcat".into());
        assert_eq!(store.load("Phone"), want);
        // Reset: the file goes.
        saver.reset(&shown);
        assert!(!file.exists());
        assert!(!saver.is_pending());
        saver.update(&shown, t0);
        saver.flush();
        assert!(!file.exists());
    }

    #[test]
    fn temporary_files_are_swept_and_matched_exactly() {
        assert!(is_tmp_of("Phone.json", "Phone.json.12-3.tmp"));
        assert!(!is_tmp_of("Phone.json", "Phone.json.json.12-3.tmp"));
        assert!(!is_tmp_of("Phone.json", "Phone.json.x-3.tmp"));
        let dir = tempfile::tempdir().unwrap();
        let store = UiStateStore::new(dir.path());
        store.save("Phone", &sample()).unwrap();
        let ui = dir.path().join("ui");
        std::fs::write(ui.join("Phone.json.12-3.tmp"), "x").unwrap();
        std::fs::write(ui.join("Phone.json.json.1-2.tmp"), "x").unwrap();
        std::fs::write(ui.join("notes.tmp"), "x").unwrap();
        store.sweep();
        let mut left: Vec<String> = std::fs::read_dir(&ui)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["Phone.json", "notes.tmp"]);
        // Remove takes only this device's own temporary files.
        std::fs::write(ui.join("Phone.json.json.1-2.tmp"), "x").unwrap();
        store.remove("Phone").unwrap();
        assert!(ui.join("Phone.json.json.1-2.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn never_writes_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("ui")).unwrap();
        let store = UiStateStore::new(dir.path());
        assert!(store.save("Phone", &sample()).is_err());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }
}
