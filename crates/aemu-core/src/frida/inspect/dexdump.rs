//! DEX dump runs (M7 F6 D6.1–D6.3): `js/inspect/dexdump.js` hooks the
//! class loaders and `DexFile` in the app and reports every DEX it loads;
//! the core copies each to this computer (read as the app's own uid in its
//! folders, as root only under `/data/app/`).
//!
//! - A file loader's path is copied only when it lies in the app's folders
//!   ([`pullable_path`]); any other is listed as [`DUMP_OUTSIDE`]. The
//!   copy is `aemu-adb`'s fixed [`DEX_PULL_SCRIPT`](aemu_adb::DEX_PULL_SCRIPT)
//!   with the checked path as an argument, streamed into an owner-only file
//!   under `<data>/tmp/dexdump-<hex>/`, at most `MAX_DEX_BYTES` (128 MiB)
//!   and what is left of the run's 512 MiB.
//! - An in-memory buffer is written by the script to
//!   [`memory_dump_path`]; the core never takes that path from the device:
//!   it is built here from the run's folder name and the dump's counter.
//!   The folder is removed when the run ends ([`run_ended`]) and at the
//!   next device-up ([`sweep_device`]).
//! - At most [`MAX_DUMPS_PER_RUN`] dumps a run; the rest are refused and
//!   counted, as is every payload that was lost or unreadable: either
//!   makes the run Partial ([`DumpMeta::partial`]). Nothing is dropped
//!   silently.
//!
//! The dump list is the app's data: **memory only** (§8.1), dropped with
//! its run's leaving the run list, the window's close, the device's stop or
//! exit and quit, and so are the copies on this computer. It is never
//! logged, saved, exported, put in a workspace or answered over MCP;
//! [`DumpRow`]'s `Debug` shows lengths only.

use super::super::runs::{self, AttachFor, Packed, RunKind};
use super::{Handler, InspectMode, InspectUpdate};
use crate::state::{SharedCore, uerr};
use crate::tools::Target;
use crate::workbench::DumpKind;
use aemu_adb::{AdbError, TransferLimits};
use aemu_frida::{BypassPart, InspectKind, RunId, RunNonce};
pub use aemu_frida::{DUMP_STACK_FRAMES, MAX_DUMP_BYTES_PER_RUN, MAX_DUMPS_PER_RUN};
use aemu_sdk::UserError;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::OffsetDateTime;

/// Shown for a loaded file outside the app's folders (not copied, D6.2).
pub const DUMP_OUTSIDE: &str = "Outside the app's folders";
/// A dump whose copy is over 128 MiB.
pub const DUMP_TOO_BIG: &str = "Over 128 MiB, so it wasn't copied";
/// A dump past the run's 512 MiB.
pub const DUMP_OVER_RUN: &str = "Over the run's 512 MiB, so it wasn't copied";
/// The path couldn't be sent (too long) or read.
const PATH_UNREADABLE: &str = "Its path was too long or couldn't be read";
/// The path holds characters no copy may name.
const PATH_NOT_PLAIN: &str = "Its path has characters that can't be copied";
const DEVICE_SPACE: &str = "Not enough free space on the device";
const BUFFER_UNWRITTEN: &str = "The app's buffer couldn't be written on the device";
const OTHER_USER: &str = "It was written for another user";
const REFUSED: &str = "Not a regular file in the app's folders";
const HOST_SPACE: &str = "Not enough free space on this computer";
const COPY_FAILED: &str = "Couldn't copy it from the device";
const NEEDS_ROOT: &str = "Needs a Research device";
const NO_FOLDER: &str = "Couldn't make a folder for it on this computer";

/// The hooks the script reports by index (its `HOOKS` comment).
pub const DUMP_HOOKS: [&str; 4] = [
    "BaseDexClassLoader",
    "InMemoryDexClassLoader",
    "DexFile.loadDex",
    "DexFile",
];

/// Longest path the script sends, in bytes (PATH_MAX).
const MAX_PATH_BYTES: usize = 4096;
/// Longest loader class name, in chars.
const LOADER_CHARS: usize = 200;
/// Longest stack frame, in chars.
const FRAME_CHARS: usize = 512;
/// Highest Android user number taken from the script.
const MAX_USER: u64 = 99_999;
/// A copy that gets no data for this long is given up.
const PULL_IDLE: Duration = Duration::from_secs(30);
/// How long a run's end waits for its copies before the device folder
/// goes.
const END_WAIT: Duration = Duration::from_secs(600);
/// The host folders of the copies: `<data>/tmp/dexdump-<hex>`.
pub(crate) const HOST_DIR_PREFIX: &str = "dexdump-";

/// Where a dump came from (D6.2, D6.3).
#[derive(Clone, PartialEq, Eq)]
pub enum DumpSource {
    /// A file a loader opened: its path (plain) and the loader's class.
    File { path: String, loader: String },
    /// An in-memory buffer, written on the device as `d-<n>.dex`.
    Memory { n: u32 },
}

impl std::fmt::Debug for DumpSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DumpSource::File { path, loader } => f
                .debug_struct("File")
                .field("path_len", &path.len())
                .field("loader_len", &loader.len())
                .finish(),
            DumpSource::Memory { n } => f.debug_struct("Memory").field("n", n).finish(),
        }
    }
}

/// Where a dump's copy stands.
#[derive(Clone, PartialEq, Eq)]
pub enum DumpState {
    /// Being copied (or waiting for its turn).
    Pulling,
    /// Copied to this owner-only file (memory only: removed with the list).
    Pulled(PathBuf),
    /// Not copied: [`DUMP_OUTSIDE`].
    Outside,
    /// Not copied, and why (our own text).
    Failed(String),
    /// The same bytes (SHA-256) as an earlier dump of the run, which holds
    /// the copy: each file is listed once.
    Duplicate,
}

impl std::fmt::Debug for DumpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DumpState::Pulling => f.write_str("Pulling"),
            DumpState::Pulled(_) => f.write_str("Pulled"),
            DumpState::Outside => f.write_str("Outside"),
            DumpState::Failed(why) => write!(f, "Failed({} bytes)", why.len()),
            DumpState::Duplicate => f.write_str("Duplicate"),
        }
    }
}

/// One dump of a run (D6.4's list: path or "in memory", size, SHA-256,
/// time, stack as text). Memory only; `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct DumpRow {
    pub source: DumpSource,
    /// Bytes copied (a memory dump's size as the script said, until then).
    pub size: u64,
    /// Lower-hex SHA-256 of the copy (empty until it is copied).
    pub sha256: String,
    /// When the host got it (Unix ms).
    pub at_ms: i64,
    /// Up to 16 frames of the loading thread, plain.
    pub stack: Vec<String>,
    pub state: DumpState,
    /// A copy's check with the DEX model (D6.4): `None` until it is done
    /// (the workbench isn't offered until then), then its kind or
    /// "Not a DEX we can read: <reason>" (plain).
    pub checked: Option<Result<DumpKind, String>>,
}

impl std::fmt::Debug for DumpRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let checked = match &self.checked {
            None => "pending".to_owned(),
            Some(Ok(kind)) => format!("{kind:?}"),
            Some(Err(why)) => format!("failed ({} bytes)", why.len()),
        };
        f.debug_struct("DumpRow")
            .field("source", &self.source)
            .field("size", &self.size)
            .field("sha256_len", &self.sha256.len())
            .field("stack", &self.stack.len())
            .field("state", &self.state)
            .field("checked", &checked)
            .finish()
    }
}

/// A run's counts besides its rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DumpMeta {
    /// Dumps past [`MAX_DUMPS_PER_RUN`], refused by the script or here.
    pub refused: u64,
    /// Payloads lost (cut, over the cap, over a rate, unreadable).
    pub lost: u64,
    /// Bytes copied so far (and memory dumps' sizes claimed).
    pub bytes: u64,
    /// The hooks placed and missing ([`DUMP_HOOKS`] names).
    pub hooked: Vec<String>,
    pub missing: Vec<String>,
}

impl DumpMeta {
    /// The list says "Partial: …": something was refused or lost.
    pub fn partial(&self) -> bool {
        self.refused > 0 || self.lost > 0
    }
}

/// Whether the core copies a loaded file at `path` of `package` (D6.2):
/// under `/data/data/<pkg>/`, `/data/user/<n>/<pkg>/`, `/data/app/` or
/// `/data/local/tmp/` (never our own `aemu-*` folders there), and only an
/// absolute plain path without `//`, `.` or `..`.
pub fn pullable_path(path: &str, package: &str) -> bool {
    let plain = path.starts_with('/')
        && path.len() <= MAX_PATH_BYTES
        && !path.contains("//")
        && !path.split('/').any(|s| s == "." || s == "..")
        && !path.chars().any(|c| c.is_control() || c == '\u{7f}');
    if !plain || !aemu_adb::valid_package_name(package) {
        return false;
    }
    let below = |rest: Option<&str>| rest.is_some_and(|r| !r.is_empty());
    let in_app = |rest: &str| below(rest.strip_prefix(package).and_then(|r| r.strip_prefix('/')));
    if let Some(r) = path.strip_prefix("/data/local/tmp/") {
        return !r.is_empty() && !r.starts_with("aemu-");
    }
    if below(path.strip_prefix("/data/app/")) {
        return true;
    }
    if let Some(r) = path.strip_prefix("/data/data/") {
        return in_app(r);
    }
    if let Some((user, rest)) = path
        .strip_prefix("/data/user/")
        .and_then(|r| r.split_once('/'))
    {
        return !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit()) && in_app(rest);
    }
    false
}

/// The device folder of a run with `nonce` (D6.3): `aemu-dex-<nonce>`.
pub(crate) fn dump_dir_name(nonce: &RunNonce) -> String {
    format!("aemu-dex-{}", nonce.expose())
}

/// Where the script writes in-memory dump `n` of the run with `nonce`
/// (D6.3): `<app data dir>/cache/aemu-dex-<nonce>/d-<n>.dex`. Its name
/// comes from the nonce and the counter only, never from the app.
pub fn memory_dump_path(app_data: &str, nonce: &str, n: u32) -> String {
    format!("{app_data}/cache/aemu-dex-{nonce}/d-{n}.dex")
}

/// Whether `p` is exactly one of the run's in-memory dump paths
/// ([`memory_dump_path`] of some counter).
pub fn is_memory_dump_path(p: &str, app_data: &str, nonce: &str) -> bool {
    let n = p
        .strip_prefix(app_data)
        .and_then(|r| r.strip_prefix("/cache/aemu-dex-"))
        .and_then(|r| r.strip_prefix(nonce))
        .and_then(|r| r.strip_prefix("/d-"))
        .and_then(|r| r.strip_suffix(".dex"));
    match n.and_then(|n| n.parse::<u32>().ok().filter(|v| v.to_string() == n)) {
        Some(v) => p == memory_dump_path(app_data, nonce, v),
        None => false,
    }
}

/// The app's data folder of Android user `user`.
fn app_data(user: u32, package: &str) -> String {
    format!("/data/user/{user}/{package}")
}

/// Most bytes the next copy may take when the run has copied `used`
/// (128 MiB, less near the run's 512 MiB).
pub(crate) fn pull_limit(used: u64) -> u64 {
    (aemu_apk::MAX_DEX_BYTES as u64).min(MAX_DUMP_BYTES_PER_RUN.saturating_sub(used))
}

/// `s` cut to `max` chars and made plain.
fn plain_cut(s: &str, max: usize) -> String {
    let cut: String = s.chars().take(max).collect();
    aemu_adb::sanitize_line(&cut, false)
}

fn now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// What a run's payloads brought since the last flush.
#[derive(Default)]
pub(crate) struct DumpBatch {
    pub(crate) rows: Vec<DumpRow>,
    pub(crate) refused: u64,
    pub(crate) lost: u64,
    /// Bytes the new memory dumps claim.
    pub(crate) claimed: u64,
    pub(crate) hooks: Option<(Vec<String>, Vec<String>)>,
    /// The Android user the script writes for.
    pub(crate) user: Option<u32>,
}

impl std::fmt::Debug for DumpBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DumpBatch")
            .field("rows", &self.rows.len())
            .field("refused", &self.refused)
            .field("lost", &self.lost)
            .finish()
    }
}

/// Reads a DEX dump run's payloads (strictly: anything else counts as
/// lost) into rows, within the run's caps.
pub(crate) struct DumpCollector {
    package: String,
    /// The run's device folder name (`aemu-dex-<nonce>`).
    dir: String,
    /// Dumps listed so far (at most [`MAX_DUMPS_PER_RUN`]).
    listed: usize,
    /// Bytes the memory dumps listed so far claim.
    claimed: u64,
    user: Option<u32>,
    batch: DumpBatch,
}

impl DumpCollector {
    pub(crate) fn new(package: String, dir: String) -> DumpCollector {
        DumpCollector {
            package,
            dir,
            listed: 0,
            claimed: 0,
            user: None,
            batch: DumpBatch::default(),
        }
    }

    /// The app and the run's device folder (for the clean-up at its end).
    pub(crate) fn device_folder(&self) -> (&str, &str) {
        (&self.package, &self.dir)
    }

    /// Dumps listed so far.
    pub(crate) fn dumps(&self) -> u64 {
        self.listed as u64
    }

    pub(crate) fn take(&mut self) -> DumpBatch {
        let mut batch = std::mem::take(&mut self.batch);
        batch.user = self.user;
        batch
    }

    /// `n` payloads never arrived or couldn't be read.
    pub(crate) fn lost(&mut self, n: u64) {
        self.batch.lost = self.batch.lost.saturating_add(n);
    }

    /// One payload (the app's raw JSON): a dump, a count or the hooks.
    pub(crate) fn payload(&mut self, value: Value) {
        let Some(map) = value.as_object() else {
            self.lost(1);
            return;
        };
        if map.len() == 1 {
            if let Some(n) = map.get("refused").and_then(Value::as_u64) {
                self.batch.refused = self.batch.refused.saturating_add(n);
                return;
            }
            if let Some(n) = map.get("dropped").and_then(Value::as_u64) {
                self.lost(n);
                return;
            }
            if let Some(h) = map.get("hooks").and_then(Value::as_object) {
                match (hook_names(h.get("hooked")), hook_names(h.get("missing"))) {
                    (Some(hooked), Some(missing)) => self.batch.hooks = Some((hooked, missing)),
                    _ => self.lost(1),
                }
                return;
            }
        }
        match map.get("d").and_then(Value::as_str) {
            Some("f") | Some("m") => {}
            _ => {
                self.lost(1);
                return;
            }
        }
        if self.listed >= MAX_DUMPS_PER_RUN {
            self.batch.refused = self.batch.refused.saturating_add(1);
            return;
        }
        let Some(row) = self.row(map) else {
            self.lost(1);
            return;
        };
        self.listed += 1;
        self.batch.rows.push(row);
    }

    /// A dump's row, its state decided from what the script said.
    fn row(&mut self, map: &Map<String, Value>) -> Option<DumpRow> {
        let stack = stack_of(map)?;
        let loader = match map.get("l") {
            Some(Value::String(l)) => plain_cut(l, LOADER_CHARS),
            None => String::new(),
            Some(_) => return None,
        };
        let at_ms = now_ms();
        if map.get("d").and_then(Value::as_str) == Some("f") {
            let (path, state) = match (map.get("p"), map.get("long")) {
                (Some(Value::String(p)), None) if p.len() <= MAX_PATH_BYTES => {
                    let shown = aemu_adb::sanitize_line(p, false);
                    let state = if shown != *p {
                        DumpState::Failed(PATH_NOT_PLAIN.into())
                    } else if pullable_path(p, &self.package) {
                        DumpState::Pulling
                    } else {
                        DumpState::Outside
                    };
                    (shown, state)
                }
                (None, Some(Value::Number(_))) => {
                    (String::new(), DumpState::Failed(PATH_UNREADABLE.into()))
                }
                _ => return None,
            };
            return Some(DumpRow {
                source: DumpSource::File { path, loader },
                size: 0,
                sha256: String::new(),
                at_ms,
                stack,
                state,
                checked: None,
            });
        }
        let n = u32::try_from(map.get("n")?.as_u64()?).ok()?;
        let size = map.get("z")?.as_u64()?;
        let user = map.get("u")?.as_i64()?;
        let state = match map.get("e") {
            Some(Value::String(e)) => DumpState::Failed(
                match e.as_str() {
                    "big" => DUMP_TOO_BIG,
                    "total" => DUMP_OVER_RUN,
                    "space" => DEVICE_SPACE,
                    "write" => BUFFER_UNWRITTEN,
                    _ => return None,
                }
                .into(),
            ),
            Some(_) => return None,
            None => self.memory_state(user, size),
        };
        Some(DumpRow {
            source: DumpSource::Memory { n },
            size,
            sha256: String::new(),
            at_ms,
            stack,
            state,
            checked: None,
        })
    }

    /// A written memory dump's state: copied unless it breaks a cap here
    /// too, or names another user than the run's first dump.
    fn memory_state(&mut self, user: i64, size: u64) -> DumpState {
        let Some(user) = u64::try_from(user)
            .ok()
            .filter(|u| *u <= MAX_USER)
            .and_then(|u| u32::try_from(u).ok())
        else {
            return DumpState::Failed(BUFFER_UNWRITTEN.into());
        };
        if *self.user.get_or_insert(user) != user {
            return DumpState::Failed(OTHER_USER.into());
        }
        if size > aemu_apk::MAX_DEX_BYTES as u64 {
            return DumpState::Failed(DUMP_TOO_BIG.into());
        }
        if self.claimed.saturating_add(size) > MAX_DUMP_BYTES_PER_RUN {
            return DumpState::Failed(DUMP_OVER_RUN.into());
        }
        self.claimed += size;
        self.batch.claimed = self.batch.claimed.saturating_add(size);
        DumpState::Pulling
    }
}

/// A dump's stack: at most [`DUMP_STACK_FRAMES`] plain frames of at most
/// 512 chars; frames the script left out for the line's size are said in
/// the last kept place.
fn stack_of(map: &Map<String, Value>) -> Option<Vec<String>> {
    let frames = match map.get("s") {
        Some(Value::Array(a)) => a,
        None => return Some(Vec::new()),
        Some(_) => return None,
    };
    let mut out = Vec::new();
    for f in frames.iter().take(DUMP_STACK_FRAMES) {
        out.push(plain_cut(f.as_str()?, FRAME_CHARS));
    }
    let mut more = map
        .get("sm")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .saturating_add(frames.len().saturating_sub(DUMP_STACK_FRAMES) as u64);
    if more > 0 {
        // The note takes the last place when all are used.
        if out.len() >= DUMP_STACK_FRAMES {
            out.pop();
            more = more.saturating_add(1);
        }
        out.push(format!("… {more} more frames"));
    }
    Some(out)
}

/// Hook names from the script's indices (`None` for anything else).
fn hook_names(v: Option<&Value>) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for i in v?.as_array()?.iter().take(DUMP_HOOKS.len()) {
        let i = usize::try_from(i.as_u64()?).ok()?;
        out.push((*DUMP_HOOKS.get(i)?).to_owned());
    }
    Some(out)
}

/// The owner-only host folder of a run's copies, removed with what it
/// holds when dropped.
struct HostDir(PathBuf);

impl Drop for HostDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One run's dumps.
struct RunDumps {
    package: String,
    dir: String,
    user: Option<u32>,
    rows: Vec<DumpRow>,
    meta: DumpMeta,
    /// A copy task runs for this run.
    worker: bool,
    host: Option<HostDir>,
}

/// The dump lists of a device's runs (memory only).
#[derive(Default)]
pub(crate) struct DumpStore {
    runs: HashMap<RunId, RunDumps>,
}

impl DumpStore {
    /// Adds `batch` to run `run`'s list; whether a copy task must start.
    fn add(&mut self, run: RunId, package: &str, dir: &str, batch: DumpBatch) -> bool {
        let r = self.runs.entry(run).or_insert_with(|| RunDumps {
            package: package.to_owned(),
            dir: dir.to_owned(),
            user: None,
            rows: Vec::new(),
            meta: DumpMeta::default(),
            worker: false,
            host: None,
        });
        r.user = r.user.or(batch.user);
        r.meta.refused = r.meta.refused.saturating_add(batch.refused);
        r.meta.lost = r.meta.lost.saturating_add(batch.lost);
        if let Some((hooked, missing)) = batch.hooks {
            r.meta.hooked = hooked;
            r.meta.missing = missing;
        }
        let room = MAX_DUMPS_PER_RUN.saturating_sub(r.rows.len());
        let over = batch.rows.len().saturating_sub(room);
        r.meta.refused = r.meta.refused.saturating_add(over as u64);
        r.rows.extend(batch.rows.into_iter().take(room));
        let start = !r.worker && r.rows.iter().any(|row| row.state == DumpState::Pulling);
        if start {
            r.worker = true;
        }
        start
    }

    fn rows(&self, run: RunId) -> Vec<DumpRow> {
        self.runs
            .get(&run)
            .map(|r| r.rows.clone())
            .unwrap_or_default()
    }

    fn meta(&self, run: RunId) -> DumpMeta {
        self.runs
            .get(&run)
            .map(|r| r.meta.clone())
            .unwrap_or_default()
    }

    /// Run `run` left the run list: its list and copies go.
    pub(crate) fn remove_run(&mut self, run: RunId) {
        self.runs.remove(&run);
    }

    fn update(&self, run: RunId) -> Option<InspectUpdate> {
        let r = self.runs.get(&run)?;
        let count = |f: &dyn Fn(&DumpState) -> bool| {
            u32::try_from(r.rows.iter().filter(|row| f(&row.state)).count()).unwrap_or(u32::MAX)
        };
        Some(InspectUpdate::Dumped {
            rows: count(&|_| true),
            pulling: count(&|s| *s == DumpState::Pulling),
            partial: r.meta.partial(),
        })
    }
}

/// Keeps `batch` as DEX dump run `run`'s on `device`, only while the run is
/// active there, and starts its copies; what changed, for the view.
pub(crate) fn store_batch(
    core: &SharedCore,
    device: &str,
    run: RunId,
    c: &mut DumpCollector,
) -> Option<InspectUpdate> {
    let batch = c.take();
    if batch.rows.is_empty() && batch.refused == 0 && batch.lost == 0 && batch.hooks.is_none() {
        return None;
    }
    let (package, dir) = c.device_folder();
    let mut devices = core.frida.devices();
    let d = devices.get_mut(device)?;
    if !d.runs.iter().any(|r| r.view.run == run && r.active()) {
        return None;
    }
    if d.dumps.add(run, package, dir, batch) {
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                let (core, device) = (core.clone(), device.to_owned());
                rt.spawn(async move { pull_worker(core, device, run).await });
            }
            // No runtime (a unit test): the rows wait.
            Err(_) => {
                if let Some(r) = d.dumps.runs.get_mut(&run) {
                    r.worker = false;
                }
            }
        }
    }
    d.dumps.update(run)
}

/// Run `run`'s dumps on `device` (memory only; empty once the run left the
/// run list, its window closed or the device stopped).
pub(crate) fn dumps(core: &SharedCore, device: &str, run: RunId) -> Vec<DumpRow> {
    core.frida
        .devices()
        .get(device)
        .map(|d| d.dumps.rows(run))
        .unwrap_or_default()
}

/// Run `run`'s counts on `device`.
pub(crate) fn dump_meta(core: &SharedCore, device: &str, run: RunId) -> DumpMeta {
    core.frida
        .devices()
        .get(device)
        .map(|d| d.dumps.meta(run))
        .unwrap_or_default()
}

/// What the next copy of a run needs.
struct PullJob {
    index: usize,
    remote: String,
    package: String,
    limit: u64,
    dest: PathBuf,
}

/// The next waiting row of run `run`, made ready to copy; a row that can't
/// be is settled here. `None`: nothing waits (the task ends).
fn next_job(core: &SharedCore, device: &str, run: RunId) -> Option<Result<PullJob, ()>> {
    let mut devices = core.frida.devices();
    let r = devices.get_mut(device)?.dumps.runs.get_mut(&run)?;
    let Some(index) = r
        .rows
        .iter()
        .position(|row| row.state == DumpState::Pulling)
    else {
        r.worker = false;
        return None;
    };
    let fail = |r: &mut RunDumps, why: &str| {
        if let Some(row) = r.rows.get_mut(index) {
            row.state = DumpState::Failed(why.to_owned());
        }
        Some(Err(()))
    };
    let source = r.rows.get(index).map(|row| row.source.clone())?;
    let (remote, ext) = match &source {
        DumpSource::File { path, .. } => (path.clone(), file_ext(path)),
        DumpSource::Memory { n } => {
            let nonce = r.dir.strip_prefix("aemu-dex-").unwrap_or_default();
            let Some(user) = r.user else {
                return fail(r, BUFFER_UNWRITTEN);
            };
            let path = memory_dump_path(&app_data(user, &r.package), nonce, *n);
            if !is_memory_dump_path(&path, &app_data(user, &r.package), nonce) {
                return fail(r, BUFFER_UNWRITTEN);
            }
            (path, "dex")
        }
    };
    if !pullable_path(&remote, &r.package) {
        return fail(r, DUMP_OUTSIDE);
    }
    let copied: u64 = r
        .rows
        .iter()
        .filter(|row| matches!(row.state, DumpState::Pulled(_)))
        .map(|row| row.size)
        .sum();
    let limit = pull_limit(copied);
    if limit == 0 {
        return fail(r, DUMP_OVER_RUN);
    }
    if r.host.is_none() {
        let stem = format!("{HOST_DIR_PREFIX}{}", crate::tools::fresh_marker());
        match crate::tools::new_private_dir(&core.paths.tmp, &stem) {
            Ok(p) => r.host = Some(HostDir(p)),
            Err(_) => return fail(r, NO_FOLDER),
        }
    }
    let dest = r.host.as_ref()?.0.join(format!("d-{index}.{ext}"));
    Some(Ok(PullJob {
        index,
        remote,
        package: r.package.clone(),
        limit,
        dest,
    }))
}

/// The host file's extension: an archive's own (it opens like an APK),
/// else `dex`.
fn file_ext(path: &str) -> &'static str {
    let lower = path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if lower.ends_with(".jar") {
        "jar"
    } else if lower.ends_with(".zip") {
        "zip"
    } else if lower.ends_with(".apk") {
        "apk"
    } else {
        "dex"
    }
}

/// Copies run `run`'s waiting rows one at a time, while the run's list is
/// still there.
async fn pull_worker(core: SharedCore, device: String, run: RunId) {
    loop {
        let job = match next_job(&core, &device, run) {
            None => return,
            Some(Err(())) => {
                emit(&core, &device, run);
                continue;
            }
            Some(Ok(job)) => job,
        };
        let result = match crate::tools::target(&core, &device).await {
            Ok(t) => pull_one(&t, &job, &aemu_platform::free_space).await,
            Err(_) => Err(COPY_FAILED.to_owned()),
        };
        let index = job.index;
        if let Some(copy) = settle(&core, &device, run, job, result) {
            // Shown as copied and being checked; the workbench waits for
            // the check (D6.4).
            emit(&core, &device, run);
            let file = copy.clone();
            let checked = tokio::task::spawn_blocking(move || crate::workbench::check_dump(&file))
                .await
                .unwrap_or_else(|_| {
                    Err(format!(
                        "{}: the check stopped",
                        crate::workbench::NOT_A_DEX
                    ))
                });
            record_check(&core, &device, run, index, &copy, checked);
        }
        emit(&core, &device, run);
    }
}

/// Records copy `copy`'s check on row `index` of run `run`, while the list
/// is still there.
fn record_check(
    core: &SharedCore,
    device: &str,
    run: RunId,
    index: usize,
    copy: &Path,
    checked: Result<DumpKind, String>,
) {
    let mut devices = core.frida.devices();
    if let Some(r) = devices
        .get_mut(device)
        .and_then(|d| d.dumps.runs.get_mut(&run))
    {
        apply_check(r, index, copy, checked);
    }
}

/// [`record_check`] on one run's list: kept only on the row that holds
/// exactly that copy.
fn apply_check(r: &mut RunDumps, index: usize, copy: &Path, checked: Result<DumpKind, String>) {
    if let Some(row) = r.rows.get_mut(index)
        && matches!(&row.state, DumpState::Pulled(p) if p == copy)
    {
        row.checked = Some(checked);
    }
}

fn emit(core: &SharedCore, device: &str, run: RunId) {
    let update = core
        .frida
        .devices()
        .get(device)
        .and_then(|d| d.dumps.update(run));
    if let Some(update) = update {
        runs::emit_update(core, device, run, runs::RunUpdate::Inspect(update));
    }
}

/// Records how `job`'s copy went: a copy with the bytes of an earlier one
/// of the run is a [`DumpState::Duplicate`] and its file goes. A list that
/// went meanwhile takes the file with it. The copy kept, if any, to check.
fn settle(
    core: &SharedCore,
    device: &str,
    run: RunId,
    job: PullJob,
    result: Result<(u64, String), String>,
) -> Option<PathBuf> {
    let mut devices = core.frida.devices();
    let Some(r) = devices
        .get_mut(device)
        .and_then(|d| d.dumps.runs.get_mut(&run))
    else {
        let _ = std::fs::remove_file(&job.dest);
        return None;
    };
    apply_pull(r, job.index, &job.dest, result);
    match &r.rows.get(job.index)?.state {
        DumpState::Pulled(p) => Some(p.clone()),
        _ => None,
    }
}

/// [`settle`] on one run's list.
fn apply_pull(r: &mut RunDumps, index: usize, dest: &Path, result: Result<(u64, String), String>) {
    let seen = |sha: &str| {
        r.rows.iter().enumerate().any(|(i, row)| {
            i != index && row.sha256 == sha && matches!(row.state, DumpState::Pulled(_))
        })
    };
    let state = match &result {
        Ok((_, sha)) if seen(sha) => {
            let _ = std::fs::remove_file(dest);
            DumpState::Duplicate
        }
        Ok(_) => DumpState::Pulled(dest.to_owned()),
        Err(why) => DumpState::Failed(why.clone()),
    };
    if let Some(row) = r.rows.get_mut(index) {
        if let Ok((size, sha)) = result {
            row.size = size;
            row.sha256 = sha;
            if matches!(state, DumpState::Pulled(_)) {
                r.meta.bytes = r.meta.bytes.saturating_add(size);
            }
        }
        row.state = state;
    }
}

/// Copies `job.remote` (read as the uid `DEX_PULL_SCRIPT` picks) into the
/// new owner-only file `job.dest`
/// (at most `job.limit` bytes, with this computer's free space checked
/// first through `free` and during the copy); its size and SHA-256, or
/// why not (our own text). The device's answer is read by markers: the
/// success marker must end the stream, or nothing is kept.
async fn pull_one(
    t: &Target,
    job: &PullJob,
    free: &(dyn Fn(&Path) -> std::io::Result<u64> + Sync),
) -> Result<(u64, String), String> {
    if !t.root {
        return Err(NEEDS_ROOT.to_owned());
    }
    let folder = job.dest.parent().unwrap_or(Path::new("."));
    let room = free(folder).map_err(|_| HOST_SPACE.to_owned())?;
    if room < job.limit.saturating_add(aemu_platform::MIN_FREE_DISK) {
        return Err(HOST_SPACE.to_owned());
    }
    let (ok, refused, too_big) = (
        crate::tools::fresh_marker(),
        crate::tools::fresh_marker(),
        crate::tools::fresh_marker(),
    );
    let args = aemu_adb::dex_pull_args(
        &job.remote,
        &job.package,
        job.limit,
        &ok,
        &refused,
        &too_big,
    )
    .ok_or_else(|| PATH_NOT_PLAIN.to_owned())?;
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let file =
        aemu_platform::create_owner_only_file(&job.dest).map_err(|_| NO_FOLDER.to_owned())?;
    let limits = TransferLimits {
        max_bytes: job.limit.saturating_add(ok.len() as u64),
        min_free: aemu_platform::MIN_FREE_DISK,
        idle: Some(PULL_IDLE),
    };
    let written = t
        .adb
        .exec_out_into_file(&t.serial, &argv, file, &job.dest, limits, &t.progress)
        .await
        .map_err(|e| {
            match e {
                AdbError::TooLarge { .. } => DUMP_TOO_BIG,
                AdbError::DiskLow { .. } | AdbError::FreeSpaceUnknown => HOST_SPACE,
                _ => COPY_FAILED,
            }
            .to_owned()
        })?;
    let only = |marker: &str| {
        written == marker.len() as u64
            && std::fs::read(&job.dest).is_ok_and(|b| b == marker.as_bytes())
    };
    let answer = if only(&refused) {
        Some(REFUSED)
    } else if only(&too_big) {
        Some(DUMP_TOO_BIG)
    } else {
        None
    };
    if let Some(why) = answer {
        let _ = std::fs::remove_file(&job.dest);
        return Err(why.to_owned());
    }
    if strip_marker(&job.dest, &ok).is_err() {
        let _ = std::fs::remove_file(&job.dest);
        return Err(COPY_FAILED.to_owned());
    }
    let size = written.saturating_sub(ok.len() as u64);
    match super::super::host_sha256(job.dest.clone()).await {
        Ok(sha) => Ok((size, sha)),
        Err(_) => {
            let _ = std::fs::remove_file(&job.dest);
            Err(COPY_FAILED.to_owned())
        }
    }
}

/// Removes the trailing `marker` of the file at `path`; an error when it
/// doesn't end with it.
fn strip_marker(path: &Path, marker: &str) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let len = f.metadata()?.len();
    let n = marker.len() as u64;
    let mut tail = vec![0u8; marker.len()];
    if len < n {
        return Err(std::io::Error::other("short"));
    }
    f.seek(SeekFrom::Start(len - n))?;
    f.read_exact(&mut tail)?;
    if tail != marker.as_bytes() {
        return Err(std::io::Error::other("no marker"));
    }
    f.set_len(len - n)
}

/// A DEX dump run ended (any way): once its copies are done (at most
/// [`END_WAIT`]), its device folder is removed (D6.3). The list itself
/// stays until the run leaves the run list.
pub(crate) async fn run_ended(
    core: &SharedCore,
    device: &str,
    run: RunId,
    t: &Target,
    package: &str,
    dir: &str,
) {
    let deadline = tokio::time::Instant::now() + END_WAIT;
    while tokio::time::Instant::now() < deadline {
        let copying = core
            .frida
            .devices()
            .get(device)
            .and_then(|d| d.dumps.runs.get(&run))
            .is_some_and(|r| r.worker);
        if !copying {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    remove_device_folder(t, device, package, dir).await;
}

/// Removes one run's device folder; a failure is logged (the next
/// device-up's sweep tries again).
pub(crate) async fn remove_device_folder(t: &Target, device: &str, package: &str, dir: &str) {
    let Some(args) = aemu_adb::dex_dir_remove_args(package, dir) else {
        return;
    };
    match super::super::script(t, &args, None, super::super::SCRIPT_TIMEOUT).await {
        Ok(out) if out.trim() == "ok" => {}
        Ok(_) => tracing::info!(device, "a DEX dump folder wasn't removed"),
        Err(e) => {
            tracing::info!(device, details = %e.details, "a DEX dump folder wasn't removed");
        }
    }
}

/// The device-up sweep (D6.3): every `aemu-dex-*` folder an earlier run
/// left in an app's cache goes. Root only; a failure is logged.
pub(crate) async fn sweep_device(t: &Target, device: &str) {
    if !t.root {
        return;
    }
    match super::super::script(
        t,
        &aemu_adb::dex_dir_sweep_args(),
        None,
        super::super::SCRIPT_TIMEOUT,
    )
    .await
    {
        Ok(out) if out.trim() == "ok" => {}
        Ok(_) => tracing::info!(device, "old DEX dump folders weren't swept"),
        Err(e) => {
            tracing::info!(device, details = %e.details, "old DEX dump folders weren't swept")
        }
    }
}

/// "Record loaded code" (D6.1), after the user's consent (`consent_text`):
/// a long run in `package`, spawned by default or attached, with the
/// bypass parts `also`. One per app, one of the device's 4 runs; Research
/// devices only.
pub(crate) async fn dexdump(
    core: &SharedCore,
    device: &str,
    package: String,
    spawn: bool,
    also: Vec<BypassPart>,
) -> Result<RunId, UserError> {
    super::super::supported(core, device)?;
    runs::check_package(&package)?;
    // One nonce per run: a failure refuses the run, never runs without one.
    let nonce = RunNonce::new_random()
        .map_err(|_| uerr("Couldn't prepare the recording", "Try again.", ""))?;
    let dir = dump_dir_name(&nonce);
    let config = json!({ "package": package, "dir": dir }).to_string();
    let also: Vec<BypassPart> = BypassPart::ALL
        .into_iter()
        .filter(|p| also.contains(p))
        .collect();
    let js = aemu_frida::inspect_bundle(InspectKind::DexDump, &config, &also, &nonce)
        .map_err(|e| uerr("Couldn't prepare the recording", e.to_string(), ""))?;
    let kind = RunKind::DexDump { also };
    let collector = DumpCollector::new(package.clone(), dir);
    let mode = InspectMode::for_run(&kind, nonce)
        .and_then(|m| m.with_handler(Handler::DexDump(Box::new(collector))))
        .ok_or_else(|| uerr("Couldn't prepare the recording", "Try again.", ""))?;
    runs::start_long(
        core,
        device,
        package,
        kind,
        Packed::inspect(js, mode),
        spawn,
        AttachFor::DexDump,
    )
    .await
}

#[cfg(test)]
#[path = "dexdump_tests.rs"]
mod tests;
