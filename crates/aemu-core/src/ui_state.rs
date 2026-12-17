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
//! no file can bring them back.

use serde::{Deserialize, Serialize};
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
        }
    }
}

/// The window: the developer panel's tab.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowUi {
    /// The tab the panel opens with (its label, e.g. `"Traffic"`).
    pub tab: Option<String>,
}

/// The Traffic tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficUi {
    /// The view (`"Flows"`, `"Findings"`, ...).
    pub view: Option<String>,
    /// The filter text (`None`: the tab's default).
    pub query: Option<String>,
    /// The "Filters and tools" section is open.
    pub filters_open: Option<bool>,
    /// The columns turned off, by name (`None`: the settings' choice).
    /// Hidden ones are kept rather than shown ones, so a column a later
    /// version adds shows for a device saved earlier.
    pub hidden_columns: Option<Vec<String>>,
    /// The sort column's name, and whether from the biggest.
    pub sort: Option<String>,
    pub sort_descending: bool,
    /// "All devices" is on.
    pub all_devices: bool,
    /// The list's share of the height above the inspector.
    pub split: Option<f32>,
    /// The inspector's tab and side (`"Request"`, `"Response"`).
    pub inspector_tab: Option<String>,
    pub inspector_side: Option<String>,
    /// Findings: the Technologies table sorted by category.
    pub findings_by_category: bool,
    /// Map: the "Find a path" text.
    pub map_find: String,
    /// Timeline: the app picked (a package name).
    pub timeline_app: Option<String>,
}

/// The Logcat tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LogcatUi {
    pub query: String,
    /// The lowest level shown (`"V"`, `"D"`, ...).
    pub level: Option<String>,
    pub wrap: bool,
    /// The log buffers read (`"main"`, `"crash"`, ...; empty: the default).
    pub buffers: Vec<String>,
}

/// The Apps tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppsUi {
    pub filter: String,
    pub include_system: bool,
}

/// The Processes tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessesUi {
    pub filter: String,
    pub sort: Option<String>,
    pub descending: bool,
    pub tree: bool,
    pub this_app_only: bool,
}

/// The Files tab's choices.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FilesUi {
    /// The folder shown (checked again by the tab before it is used).
    pub path: Option<String>,
    pub sort: Option<String>,
    pub descending: bool,
    pub show_columns: bool,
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

impl DeviceUiState {
    /// Caps every text and list (a hand-edited file can't make a view hold
    /// more than it would itself).
    fn bounded(mut self) -> DeviceUiState {
        self.version = UI_STATE_VERSION;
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
        cut(&mut t.map_find, MAX_TEXT);
        cut_opt(&mut t.timeline_app, MAX_NAME * 4);
        let l = &mut self.logcat;
        cut(&mut l.query, MAX_TEXT);
        cut_opt(&mut l.level, MAX_NAME);
        cut_list(&mut l.buffers);
        cut(&mut self.apps.filter, MAX_TEXT);
        cut(&mut self.processes.filter, MAX_TEXT);
        cut_opt(&mut self.processes.sort, MAX_NAME);
        cut_opt(&mut self.files.path, MAX_TEXT);
        cut_opt(&mut self.files.sort, MAX_NAME);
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
            let ours = *f == *name
                || *f == format!("{name}.bad")
                || (f.starts_with(&format!("{name}.")) && f.ends_with(".tmp"));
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

/// Saves one device's settings a while after they change: a change waits
/// [`UI_SAVE_DELAY`] (more changes meanwhile go with it), so the file is
/// written at most once a second; [`UiStateSaver::flush`] writes at once
/// (the window closes, the app quits).
#[derive(Debug)]
pub struct UiStateSaver {
    store: UiStateStore,
    id: String,
    /// What the file holds.
    saved: DeviceUiState,
    /// A newer state waiting, and since when.
    pending: Option<(DeviceUiState, Instant)>,
}

impl UiStateSaver {
    /// Loads device `id`'s settings; returns the saver and what to restore.
    pub fn open(store: UiStateStore, id: &str) -> (UiStateSaver, DeviceUiState) {
        let state = store.load(id);
        let saver = UiStateSaver {
            store,
            id: id.to_string(),
            saved: state.clone(),
            pending: None,
        };
        (saver, state)
    }

    /// Takes the window's current settings at `now`, and writes them when
    /// a change has waited long enough. Returns how long until the next
    /// write is due (the window wakes up then), or `None` when nothing waits.
    pub fn update(&mut self, state: &DeviceUiState, now: Instant) -> Option<Duration> {
        if *state == self.saved {
            self.pending = None;
            return None;
        }
        match &mut self.pending {
            Some((s, _)) if s == state => {}
            Some((s, _)) => *s = state.clone(),
            None => self.pending = Some((state.clone(), now)),
        }
        let since = self.pending.as_ref().map_or(now, |(_, t)| *t);
        let waited = now.saturating_duration_since(since);
        if waited >= UI_SAVE_DELAY {
            self.write(now);
            return self.pending.as_ref().map(|_| UI_SAVE_DELAY);
        }
        Some(UI_SAVE_DELAY - waited)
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
        match self.store.save(&self.id, &state) {
            Ok(()) => self.saved = state,
            Err(e) => {
                tracing::warn!(
                    "couldn't save the view settings of {}: {}",
                    self.id,
                    e.kind()
                );
                // Tried again a second later.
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

    fn sample() -> DeviceUiState {
        let mut s = DeviceUiState::default();
        s.window.tab = Some("Traffic".into());
        s.traffic.view = Some("Findings".into());
        s.traffic.query = Some("host:a.test -method:connect".into());
        s.traffic.hidden_columns = Some(vec!["device".into(), "duration".into()]);
        s.traffic.sort = Some("size".into());
        s.traffic.sort_descending = true;
        s.traffic.all_devices = true;
        s.traffic.split = Some(0.4);
        s.logcat.query = "tag:Foo".into();
        s.logcat.level = Some("W".into());
        s.apps.include_system = true;
        s.processes.sort = Some("cpu".into());
        s.files.path = Some("/sdcard/Download".into());
        s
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
        assert!(s.logcat.query.len() <= MAX_TEXT && !s.logcat.query.is_empty());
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
        assert!(s.apps.include_system);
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
        s.apps.filter = "a".into();
        assert_eq!(saver.update(&s, t0), Some(UI_SAVE_DELAY));
        s.apps.filter = "ab".into();
        let due = saver.update(&s, t0 + Duration::from_millis(400));
        assert_eq!(due, Some(Duration::from_millis(600)));
        assert!(!file.exists(), "written before a second passed");
        s.apps.filter = "abc".into();
        assert_eq!(saver.update(&s, t0 + Duration::from_millis(1000)), None);
        assert_eq!(store.load("Phone").apps.filter, "abc");
        // Back to what was saved: nothing waits.
        s.apps.filter = "abcd".into();
        saver.update(&s, t0 + Duration::from_millis(1100));
        assert!(saver.is_pending());
        s.apps.filter = "abc".into();
        assert_eq!(saver.update(&s, t0 + Duration::from_millis(1200)), None);
        assert!(!saver.is_pending());
        // A change just made is written at once on close.
        s.apps.filter = "last".into();
        saver.update(&s, t0 + Duration::from_millis(1300));
        assert_eq!(store.load("Phone").apps.filter, "abc");
        saver.flush();
        assert!(!saver.is_pending());
        assert_eq!(store.load("Phone").apps.filter, "last");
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
