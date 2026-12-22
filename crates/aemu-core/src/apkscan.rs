//! App analysis in the core: an app's APKs (the base and its splits) are
//! pulled from the device into a private temporary folder, or one local APK
//! file is taken; `aemu_apk::analyze_apks` runs on a blocking worker with a
//! time limit; the reports are cached by device, package, version code,
//! install time and code path.
//!
//! Everything from the device and the file is hostile: the `pm path` output
//! is checked path by path before a pull, the pulls are capped in number and
//! in total size (before and while they run), and the temporary folder is
//! removed on every exit path.

use crate::state::{SharedCore, uerr};
use crate::tools::{
    RemoveOnDrop, ToolUpdate, copies_dir, new_private_dir, pull_error, pull_private_with, target,
};
use aemu_adb::{AdbError, TransferLimits, parse_dumpsys_package, valid_package_name};
use aemu_apk::{ApkError, AppReport, MAX_APK_BYTES};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Prefix of a run's temporary folder (`apk-<hex>`) in `<data>/tmp`.
pub(crate) const APK_DIR_PREFIX: &str = "apk-";
/// The folder in a run's folder that holds the pulled APK files.
pub(crate) const PULLED_APK_DIR: &str = "apk";
/// The most reports kept.
const CACHE_MAX: usize = 32;
/// The most APK files (the base and its splits) pulled for one app.
const MAX_PULLED_FILES: usize = 32;
/// The most bytes pulled for one app, over all its files.
const MAX_PULLED_BYTES: u64 = MAX_APK_BYTES;
/// The longest an analysis runs.
const ANALYZE_LIMIT: Duration = Duration::from_secs(120);
/// The marker `pull_private_with` asks the device to print after a file.
const MARKER_SLACK: u64 = 16;
/// The most analyses running at once, counting those that timed out but
/// whose thread hasn't ended yet.
const MAX_RUNNING: usize = 2;
/// The longest a new analysis waits for a slot.
const SLOT_WAIT: Duration = Duration::from_secs(60);
/// Where an app's own APK files can be on a device: the user's apps, the
/// partitions Android scans for apps (`system`, `system_ext`, `product`,
/// `vendor`, `odm`, `oem`: the partitions page of source.android.com lists
/// the first five; `oem` and the two below are from AOSP's package manager,
/// not checked online), mainline modules (`/apex/<module>/app|priv-app`) and
/// adopted storage (`/mnt/expand/<uuid>/app`).
const DEVICE_APK_ROOTS: [&str; 10] = [
    "/data/app/",
    "/system/",
    "/system_ext/",
    "/product/",
    "/vendor/",
    "/odm/",
    "/oem/",
    "/apex/",
    "/mnt/expand/",
    "/data/apex/",
];
const MANIFEST_TITLE: &str = "Couldn't read AndroidManifest.xml: ";

/// Device, package, version code, last update time and code path: a reinstall
/// with the same version code (a debug build) is a different key.
type Key = (String, String, u64, String, String);

/// The key for what `dumpsys` says, or `None` when the cache must not be
/// used: the dump looks forged, or the install time or the path is missing.
fn cache_key(device: &str, info: &aemu_adb::AppInfo) -> Option<Key> {
    (!info.tampered && !info.last_update.is_empty() && !info.code_path.is_empty()).then(|| {
        (
            device.to_owned(),
            info.package.clone(),
            info.version_code,
            info.last_update.clone(),
            info.code_path.clone(),
        )
    })
}

/// The analysis slots: at most [`MAX_RUNNING`] analyses at once.
pub(crate) type RunSlots = Arc<Semaphore>;

/// New slots for [`MAX_RUNNING`] analyses.
pub(crate) fn run_slots() -> RunSlots {
    Arc::new(Semaphore::new(MAX_RUNNING))
}

/// One of the at most [`MAX_RUNNING`] analyses; released when dropped (the
/// blocking thread drops it, so a timed-out analysis still counts).
pub(crate) struct RunSlot {
    _permit: OwnedSemaphorePermit,
}

impl RunSlot {
    /// Waits for a free slot, at most `wait`: a caller queues behind the
    /// running analyses instead of being refused, and is told the analyses
    /// are busy only when none ended in time.
    async fn take_within(slots: &RunSlots, wait: Duration) -> Result<RunSlot, UserError> {
        match tokio::time::timeout(wait, Arc::clone(slots).acquire_owned()).await {
            Ok(Ok(permit)) => Ok(RunSlot { _permit: permit }),
            // Waited too long (the semaphore is never closed).
            _ => Err(uerr(
                "An analysis is still finishing",
                "Try again in a moment.",
                "",
            )),
        }
    }
}

/// The reports made so far, least recently used out first.
#[derive(Default)]
pub(crate) struct ApkCache {
    map: HashMap<Key, (u64, Arc<AppReport>)>,
    tick: u64,
}

impl ApkCache {
    pub(crate) fn get(&mut self, key: &Key) -> Option<Arc<AppReport>> {
        self.tick += 1;
        let tick = self.tick;
        let entry = self.map.get_mut(key)?;
        entry.0 = tick;
        Some(Arc::clone(&entry.1))
    }

    pub(crate) fn put(&mut self, key: Key, report: Arc<AppReport>) {
        self.tick += 1;
        self.map.insert(key, (self.tick, report));
        while self.map.len() > CACHE_MAX {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.map.remove(&k),
                None => break,
            };
        }
    }

    /// The report of `package` on `device` used most recently, with its
    /// version code, without asking the device anything (the AI
    /// connection's `app_report`: it may predate an update) and without
    /// marking it used.
    pub(crate) fn latest(&self, device: &str, package: &str) -> Option<(u64, Arc<AppReport>)> {
        self.map
            .iter()
            .filter(|(k, _)| k.0 == device && k.1 == package)
            .max_by_key(|(_, (used, _))| *used)
            .map(|(k, (_, r))| (k.2, Arc::clone(r)))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// The cached report of `package` on `device` (see [`ApkCache::latest`]).
pub(crate) fn cached_report(
    core: &crate::state::Core,
    device: &str,
    package: &str,
) -> Option<(u64, Arc<AppReport>)> {
    core.apk_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .latest(device, package)
}

fn not_installed() -> UserError {
    uerr(
        "That app isn't installed",
        "Choose an app from the list.",
        "",
    )
}

fn too_big() -> UserError {
    uerr(
        "The APK is larger than 1 GiB",
        "Pull it and look at it with another tool.",
        "",
    )
}

fn bad_package() -> UserError {
    uerr(
        "That isn't a package name",
        "Choose an app from the list.",
        "",
    )
}

fn untrusted_paths(why: &str) -> UserError {
    uerr(
        "Couldn't read the app's files",
        "The device named files that can't be trusted, so nothing was copied.",
        why,
    )
}

/// Whether `path`, as `pm path` printed it, is a place an app's APK can be:
/// absolute, under the app folders or the system ones, a `.apk` file, no
/// `..`, no control characters.
fn valid_device_apk_path(path: &str) -> bool {
    path.len() <= 4096
        && path.ends_with(".apk")
        && DEVICE_APK_ROOTS.iter().any(|r| path.starts_with(r))
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| part == "..")
}

/// A user-facing error for what `aemu_apk` couldn't read; the text names the
/// part.
fn apk_error(e: &ApkError) -> UserError {
    let next = "The APK may be damaged. Pull it and look at it with another tool.";
    match e {
        ApkError::Malformed { part, .. } => {
            uerr(format!("{MANIFEST_TITLE}{part}"), next, e.to_string())
        }
        ApkError::MissingEntry(name) => uerr(
            format!("{MANIFEST_TITLE}{name} is missing"),
            next,
            e.to_string(),
        ),
        ApkError::TooLarge("APK") => too_big(),
        ApkError::TooLarge(what) => uerr(
            format!("{MANIFEST_TITLE}{what} over the limit"),
            next,
            e.to_string(),
        ),
        ApkError::NotAnApk => uerr("That file isn't an APK", "Choose an APK file.", ""),
        ApkError::Zip(_) | ApkError::Io(_) => uerr("Couldn't open the APK", next, e.to_string()),
        ApkError::Unsupported(what) => uerr(
            "Couldn't read a part of the APK",
            "It uses a format this app doesn't read.",
            *what,
        ),
        ApkError::Zip64 { .. } => uerr(
            "Couldn't open the APK",
            "It uses a format this app doesn't read.",
            e.to_string(),
        ),
    }
}

/// Runs `job` on a blocking thread and waits at most `limit` for it. A job
/// that outlives the limit is left to end on its own (it can't be stopped),
/// but its answer is dropped.
async fn blocking_with_limit<T: Send + 'static>(
    limit: Duration,
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<T, UserError> {
    let handle = tokio::task::spawn_blocking(job);
    match tokio::time::timeout(limit, handle).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(uerr(
            "The app analysis stopped",
            "Try again.",
            e.to_string(),
        )),
        Err(_) => Err(uerr(
            "The analysis took too long",
            "Try a smaller app.",
            format!("more than {} seconds", limit.as_secs()),
        )),
    }
}

/// Analyses the APK at `base` with its `splits`. `folder` (the pulled files'
/// private folder) is removed when the analysis ends, even when it ends
/// after the time limit.
async fn analyze(
    base: PathBuf,
    splits: Vec<PathBuf>,
    folder: Option<RemoveOnDrop>,
    slot: RunSlot,
    limit: Duration,
) -> Result<Arc<AppReport>, UserError> {
    analyze_with(
        move || aemu_apk::analyze_apks(&base, &splits),
        folder,
        slot,
        limit,
    )
    .await
}

/// [`analyze`] with the analysis itself as `job`.
async fn analyze_with(
    job: impl FnOnce() -> Result<AppReport, ApkError> + Send + 'static,
    folder: Option<RemoveOnDrop>,
    slot: RunSlot,
    limit: Duration,
) -> Result<Arc<AppReport>, UserError> {
    let result = blocking_with_limit(limit, move || {
        let result = job();
        drop(folder);
        drop(slot);
        result
    })
    .await?;
    result.map(Arc::new).map_err(|e| apk_error(&e))
}

/// The report of the local APK file `path` (no device, no cache).
pub(crate) async fn analyze_file(
    core: &SharedCore,
    path: PathBuf,
    request: u64,
) -> Result<ToolUpdate, UserError> {
    let meta = std::fs::metadata(&path).map_err(|e| {
        uerr(
            "Couldn't read that file",
            "Check that it still exists.",
            e.to_string(),
        )
    })?;
    if !meta.is_file() {
        return Err(uerr("That isn't a file", "Choose an APK file.", ""));
    }
    if meta.len() > MAX_APK_BYTES {
        return Err(too_big());
    }
    let slot = RunSlot::take_within(&core.apk_running, SLOT_WAIT).await?;
    let report = analyze(path, Vec::new(), None, slot, ANALYZE_LIMIT).await?;
    Ok(ToolUpdate::AppReport {
        id: request,
        package: None,
        report,
    })
}

/// `AnalyzeApp`: the report of an installed app, from the cache or made now.
pub(crate) async fn analyze_app(
    core: &SharedCore,
    device: &str,
    package: &str,
    request: u64,
) -> Result<ToolUpdate, UserError> {
    let report = report_for(core, device, package).await?;
    Ok(ToolUpdate::AppReport {
        id: request,
        package: Some(package.to_owned()),
        report,
    })
}

/// `RejectionFacts`: `package`'s report (cached or made now) read for each
/// host the live traffic shows it rejecting on `device`.
pub(crate) async fn rejection_facts(
    core: &SharedCore,
    device: &str,
    package: &str,
) -> Result<ToolUpdate, UserError> {
    let report = report_for(core, device, package).await?;
    let hosts = crate::tlsreject::rejected_hosts(&core.proxy.live_store(), device, package);
    Ok(ToolUpdate::RejectionFacts {
        package: package.to_owned(),
        target_sdk: Some(report.manifest.exposure_target_sdk),
        rules: facts_rules(&report, hosts),
    })
}

/// `(host, trusts_user, has_pins)` for each of `hosts`.
fn facts_rules(report: &AppReport, hosts: Vec<String>) -> Vec<(String, bool, bool)> {
    hosts
        .into_iter()
        .map(|h| {
            let (trusts_user, has_pins) = crate::tlsreject::report_host_rules(report, &h);
            (h, trusts_user, has_pins)
        })
        .collect()
}

/// The report of installed app `package` on `device`: the cache first (keyed
/// by the version code `dumpsys` names, so a hit needs no pull); otherwise
/// the APK files are pulled into `<data>/tmp/apk-<run>/` (removed when this
/// ends) and analysed.
pub(crate) async fn report_for(
    core: &SharedCore,
    device: &str,
    package: &str,
) -> Result<Arc<AppReport>, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    let t = target(core, device).await?;
    let dump = t.adb.app_dump(&t.serial, package).await.map_err(|e| {
        uerr(
            format!("Couldn't read {package}"),
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let info = parse_dumpsys_package(&dump.text, package).ok_or_else(not_installed)?;
    // Workbenches of an earlier install of this app go (decision 16).
    crate::workbench::app_refreshed(
        core,
        device,
        package,
        crate::workbench::install_of(&info).as_ref(),
    );
    let key = cache_key(device, &info);
    if let Some(hit) = key.as_ref().and_then(|k| cache(core).get(k)) {
        return Ok(hit);
    }
    let slot = RunSlot::take_within(&core.apk_running, SLOT_WAIT).await?;
    let pulled = pull_app(core, &t, package).await?;
    let mut files = pulled.files.into_iter().map(|f| f.local);
    let base = files.next().ok_or_else(not_installed)?;
    let splits = files.collect();
    let report = analyze(base, splits, Some(pulled.folder), slot, ANALYZE_LIMIT).await?;
    if let Some(key) = key {
        cache(core).put(key, Arc::clone(&report));
    }
    Ok(report)
}

/// One APK file of an app, pulled.
pub(crate) struct PulledFile {
    /// Where it is on the device (checked by `valid_device_apk_path`).
    pub(crate) remote: String,
    /// The private copy, `<run>/apk/<n>.apk`.
    pub(crate) local: PathBuf,
}

/// An app's APK files pulled into a private run folder.
pub(crate) struct PulledApp {
    /// `<data>/tmp/apk-<hex>/`, removed when this is dropped.
    pub(crate) folder: RemoveOnDrop,
    /// The folder's path.
    pub(crate) run: PathBuf,
    /// The base APK first (`base.apk`, or the first file without one), then
    /// the splits in `pm path` order.
    pub(crate) files: Vec<PulledFile>,
}

/// Pulls installed app `package`'s APK files from `t` into a new private
/// folder `<data>/tmp/apk-<hex>/apk/<n>.apk`: `pm path` is checked path by
/// path, and the pulls are capped in number and in total size (before and
/// while they run). The folder goes when the answer is dropped, and on
/// every error.
pub(crate) async fn pull_app(
    core: &SharedCore,
    t: &crate::tools::Target,
    package: &str,
) -> Result<PulledApp, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    let remote = t.adb.apk_paths(&t.serial, package).await.map_err(|e| {
        uerr(
            format!("Couldn't read {package}"),
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    if remote.is_empty() {
        return Err(not_installed());
    }
    if remote.len() > MAX_PULLED_FILES {
        return Err(uerr(
            "This app has too many APK files",
            format!("At most {MAX_PULLED_FILES} can be checked."),
            format!("{} files", remote.len()),
        ));
    }
    if let Some(bad) = remote.iter().find(|p| !valid_device_apk_path(p)) {
        return Err(untrusted_paths(bad));
    }
    if sizes_total(t, &remote)
        .await
        .is_some_and(|n| n > MAX_PULLED_BYTES)
    {
        return Err(too_big());
    }

    let root = copies_dir(&core.paths.root);
    std::fs::create_dir_all(&root).map_err(|e| temp_error(&e))?;
    let run = new_private_dir(
        &root,
        &format!("{APK_DIR_PREFIX}{}", crate::tools::fresh_marker()),
    )
    .map_err(|e| temp_error(&e))?;
    let folder = RemoveOnDrop::new(&run);
    let apk_dir = run.join(PULLED_APK_DIR);
    crate::tools::create_private_dir(&apk_dir).map_err(|e| temp_error(&e))?;

    let mut files = pull_all(t, &remote, &apk_dir, MAX_PULLED_BYTES).await?;
    // `pm path` gives no order. The base APK is named `base.apk`; without
    // one, it is the first whose manifest has no `split` attribute, and
    // without that the first file.
    let named = files
        .iter()
        .position(|(remote, _)| remote.rsplit('/').next() == Some("base.apk"));
    let at = match named {
        Some(at) => at,
        None => {
            let locals: Vec<PathBuf> = files.iter().map(|(_, l)| l.clone()).collect();
            tokio::task::spawn_blocking(move || locals.iter().position(|p| is_base_apk(p)))
                .await
                .ok()
                .flatten()
                .unwrap_or(0)
        }
    };
    if at > 0 {
        let base = files.remove(at);
        files.insert(0, base);
    }
    let files = files
        .into_iter()
        .map(|(remote, local)| PulledFile {
            remote: remote.to_owned(),
            local,
        })
        .collect();
    Ok(PulledApp { folder, run, files })
}

/// Whether the APK at `path` is a base APK: its manifest reads and its
/// `<manifest>` has no `split` attribute (a split names itself there).
fn is_base_apk(path: &Path) -> bool {
    let read = || -> Option<bool> {
        let mut apk = aemu_apk::open_apk(path).ok()?;
        let bytes = apk
            .read_entry("AndroidManifest.xml", aemu_apk::MAX_MANIFEST_BYTES)
            .ok()?;
        let root = aemu_apk::parse_axml(&bytes).ok()?;
        Some(
            root.name == "manifest"
                && !root
                    .attrs
                    .iter()
                    .any(|a| a.namespace.is_none() && a.local() == "split"),
        )
    };
    std::panic::catch_unwind(read)
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// Pulls each of `remote` into `run` (as `<n>.apk`), at most
/// `max_total` bytes over all of them: each pull is capped at what is left,
/// and the total is checked again after each file. Returns each remote path
/// with its local copy.
async fn pull_all<'a>(
    t: &crate::tools::Target,
    remote: &'a [String],
    run: &std::path::Path,
    max_total: u64,
) -> Result<Vec<(&'a str, PathBuf)>, UserError> {
    let mut files = Vec::new();
    let mut total = 0u64;
    for (n, path) in remote.iter().enumerate() {
        let left = max_total.saturating_sub(total);
        let limits = TransferLimits {
            max_bytes: left.saturating_add(MARKER_SLACK),
            ..TransferLimits::DEFAULT
        };
        let name = format!("{n}.apk");
        let local = pull_private_with(t, path, run, &name, limits, &|e| match e {
            AdbError::TooLarge { .. } => too_big(),
            other => pull_error("the app", other),
        })
        .await?;
        let size = std::fs::metadata(&local).map_err(|e| temp_error(&e))?.len();
        total = total.saturating_add(size);
        if total > max_total {
            return Err(too_big());
        }
        files.push((path.as_str(), local));
    }
    Ok(files)
}

fn cache(core: &SharedCore) -> std::sync::MutexGuard<'_, ApkCache> {
    core.apk_cache.lock().unwrap_or_else(|e| e.into_inner())
}

fn temp_error(e: &std::io::Error) -> UserError {
    uerr(
        "Couldn't make a temporary folder",
        "Check that the disk has free space and try again.",
        e.to_string(),
    )
}

/// The size of all `paths` on the device in bytes, when the device says (one
/// number per file); `None` when it doesn't, which leaves the size to the
/// check made while pulling.
async fn sizes_total(t: &crate::tools::Target, paths: &[String]) -> Option<u64> {
    // `-L`: the size of the file a link points to, not of the link.
    let mut args = vec!["stat", "-L", "-c", "%s", "--"];
    args.extend(paths.iter().map(String::as_str));
    let out = t.adb.shell(&t.serial, &args).await.ok()?;
    let sizes: Vec<u64> = out
        .lines()
        .map(|l| l.trim().parse::<u64>().ok())
        .collect::<Option<_>>()?;
    (sizes.len() == paths.len()).then(|| sizes.iter().fold(0u64, |a, n| a.saturating_add(*n)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn key(n: u64) -> Key {
        key_of("dev", "com.example", n)
    }

    fn key_of(device: &str, package: &str, n: u64) -> Key {
        (
            device.into(),
            package.into(),
            n,
            "2026-12-15 10:14:40".into(),
            "/data/app/x".into(),
        )
    }

    /// A report for the cache tests (only its identity matters there).
    fn report() -> Arc<AppReport> {
        Arc::new(sample())
    }

    fn sample() -> AppReport {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.apk");
        let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        w.start_file(
            "AndroidManifest.xml",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        w.write_all(&minimal_axml()).unwrap();
        w.finish().unwrap();
        aemu_apk::analyze_apks(&path, &[]).unwrap()
    }

    fn minimal_axml() -> Vec<u8> {
        // <manifest package="a.b"/>
        let strings = ["manifest", "package", "a.b"];
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for t in strings {
            offsets.push(data.len() as u32);
            let units: Vec<u16> = t.encode_utf16().collect();
            data.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&0u16.to_le_bytes());
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let start = 28 + 4 * strings.len();
        let mut pool = Vec::new();
        for v in [1u16, 28] {
            pool.extend_from_slice(&v.to_le_bytes());
        }
        pool.extend_from_slice(&((start + data.len()) as u32).to_le_bytes());
        for v in [strings.len() as u32, 0, 0, start as u32, 0] {
            pool.extend_from_slice(&v.to_le_bytes());
        }
        for o in offsets {
            pool.extend_from_slice(&o.to_le_bytes());
        }
        pool.extend(data);
        let node = |kind: u16, ext: &[u8]| {
            let mut n = Vec::new();
            n.extend_from_slice(&kind.to_le_bytes());
            n.extend_from_slice(&16u16.to_le_bytes());
            n.extend_from_slice(&((16 + ext.len()) as u32).to_le_bytes());
            n.extend_from_slice(&1u32.to_le_bytes());
            n.extend_from_slice(&u32::MAX.to_le_bytes());
            n.extend_from_slice(ext);
            n
        };
        let mut s = Vec::new();
        for v in [u32::MAX, 0] {
            s.extend_from_slice(&v.to_le_bytes());
        }
        for v in [20u16, 20, 1, 0, 0, 0] {
            s.extend_from_slice(&v.to_le_bytes());
        }
        for v in [u32::MAX, 1, 2] {
            s.extend_from_slice(&v.to_le_bytes());
        }
        s.extend_from_slice(&8u16.to_le_bytes());
        s.extend_from_slice(&[0, 3]);
        s.extend_from_slice(&2u32.to_le_bytes());
        let mut e = Vec::new();
        for v in [u32::MAX, 0] {
            e.extend_from_slice(&v.to_le_bytes());
        }
        let mut out = Vec::new();
        for v in [3u16, 8] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend(pool);
        out.extend(node(0x0102, &s));
        out.extend(node(0x0103, &e));
        let len = out.len() as u32;
        out[4..8].copy_from_slice(&len.to_le_bytes());
        out
    }

    #[test]
    fn rejection_rules_of_an_incomplete_report_are_most_permissive() {
        let mut r = sample();
        r.manifest.exposure_target_sdk = 30;
        r.nsc_effective = aemu_apk::EffectiveNsc {
            base: aemu_apk::EffectiveRules {
                cleartext: false,
                trusts_user: false,
            },
            domains: vec![aemu_apk::EffectiveDomain {
                domain: "pinned.test".into(),
                include_subdomains: true,
                rules: aemu_apk::EffectiveRules {
                    cleartext: false,
                    trusts_user: false,
                },
                pinned: true,
            }],
            candidates: 1,
            complete: true,
        };
        let hosts = || vec!["api.pinned.test".to_string(), "other.test".to_string()];
        assert_eq!(
            facts_rules(&r, hosts()),
            [
                ("api.pinned.test".to_string(), false, true),
                ("other.test".to_string(), false, false)
            ]
        );
        let open = [
            ("api.pinned.test".to_string(), true, false),
            ("other.test".to_string(), true, false),
        ];
        for incomplete in [
            |r: &mut AppReport| r.complete = false,
            |r: &mut AppReport| r.manifest.complete = false,
            |r: &mut AppReport| r.manifest.app.nsc_complete = false,
            |r: &mut AppReport| r.nsc_effective.complete = false,
        ] {
            let mut r = r.clone();
            incomplete(&mut r);
            assert_eq!(facts_rules(&r, hosts()), open);
        }
    }

    #[test]
    fn cache_keeps_at_most_32_and_drops_the_least_recently_used() {
        let r = report();
        let mut c = ApkCache::default();
        for n in 0..32 {
            c.put(key(n), Arc::clone(&r));
        }
        // Using entry 0 makes entry 1 the oldest.
        assert!(c.get(&key(0)).is_some());
        c.put(key(100), Arc::clone(&r));
        assert_eq!(c.len(), 32);
        assert!(c.get(&key(1)).is_none());
        assert!(c.get(&key(0)).is_some());
        assert!(c.get(&key(100)).is_some());
    }

    #[test]
    fn latest_is_the_most_recently_used_report_of_the_app_on_the_device() {
        let r = report();
        let mut c = ApkCache::default();
        assert!(c.latest("dev", "com.example").is_none());
        c.put(key(3), Arc::clone(&r));
        c.put(key(5), Arc::clone(&r));
        c.put(key_of("other", "com.example", 9), Arc::clone(&r));
        assert_eq!(c.latest("dev", "com.example").map(|l| l.0), Some(5));
        assert!(c.get(&key(3)).is_some());
        assert_eq!(c.latest("dev", "com.example").map(|l| l.0), Some(3));
        assert!(c.latest("dev", "com.other").is_none());
        assert_eq!(c.latest("other", "com.example").map(|l| l.0), Some(9));
    }

    #[test]
    fn cache_key_includes_device_package_and_version() {
        let r = report();
        let mut c = ApkCache::default();
        c.put(key(1), r);
        assert!(c.get(&key(2)).is_none());
        assert!(c.get(&key_of("other", "com.example", 1)).is_none());
        assert!(c.get(&key_of("dev", "com.other", 1)).is_none());
        let mut later = key(1);
        later.3 = "2026-12-16 09:00:00".into();
        assert!(c.get(&later).is_none());
        let mut moved = key(1);
        moved.4 = "/data/app/y".into();
        assert!(c.get(&moved).is_none());
    }

    #[test]
    fn device_paths_are_checked() {
        for ok in [
            "/data/app/~~x/com.a-1/base.apk",
            "/system/app/Foo/Foo.apk",
            "/product/app/Foo/Foo.apk",
            "/vendor/app/Foo.apk",
            "/system_ext/priv-app/SystemUI/SystemUI.apk",
            "/odm/app/Foo/Foo.apk",
            "/apex/com.android.permission/priv-app/PermissionController/PermissionController.apk",
            "/mnt/expand/0123-4567/app/x/base.apk",
        ] {
            assert!(valid_device_apk_path(ok), "{ok}");
        }
        for bad in [
            "base.apk",
            "/sdcard/base.apk",
            "/data/data/x/base.apk",
            "/data/app/../x/base.apk",
            "/data/app/x/base.txt",
            "/data/app/x/ba\nse.apk",
            "/data/appx/base.apk",
            "",
        ] {
            assert!(!valid_device_apk_path(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_job_over_the_limit_is_given_up_on() {
        let r = blocking_with_limit(Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_millis(400));
            1
        })
        .await;
        let e = r.unwrap_err();
        assert_eq!(e.title, "The analysis took too long");
    }

    #[tokio::test]
    async fn run_slots_wait_capped_and_are_released() {
        let s = run_slots();
        let long = Duration::from_secs(10);
        let a = RunSlot::take_within(&s, long).await.unwrap();
        let b = RunSlot::take_within(&s, long).await.unwrap();
        // A third waits for a slot instead of being refused...
        let waiting = tokio::spawn({
            let s = Arc::clone(&s);
            async move { RunSlot::take_within(&s, long).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        drop(a);
        let c = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // ...but only for a bounded time.
        assert_eq!(
            RunSlot::take_within(&s, Duration::from_millis(20))
                .await
                .err()
                .map(|e| e.title),
            Some("An analysis is still finishing".to_string())
        );
        drop((b, c));
        assert_eq!(s.available_permits(), MAX_RUNNING);
    }

    #[tokio::test]
    async fn a_timed_out_analysis_still_removes_its_folder_and_frees_its_slot() {
        let dir = tempfile::tempdir().unwrap();
        let run = new_private_dir(dir.path(), "apk-test").unwrap();
        std::fs::write(run.join("part-0.apk"), b"PK").unwrap();
        let s = run_slots();
        let slot = RunSlot::take_within(&s, Duration::from_secs(1))
            .await
            .unwrap();
        let e = analyze_with(
            || {
                std::thread::sleep(Duration::from_millis(300));
                Err(ApkError::NotAnApk)
            },
            Some(RemoveOnDrop::new(&run)),
            slot,
            Duration::from_millis(20),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(e.title, "The analysis took too long");
        // The slot still counts until the job ends; then both go.
        assert_eq!(s.available_permits(), MAX_RUNNING - 1);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while (run.exists() || s.available_permits() < MAX_RUNNING)
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!run.exists());
        assert_eq!(s.available_permits(), MAX_RUNNING);
    }

    #[tokio::test]
    async fn the_byte_cap_holds_during_the_pulls() {
        let dir = tempfile::tempdir().unwrap();
        let apk = dir.path().join("big.apk");
        std::fs::write(&apk, vec![b'x'; 600]).unwrap();
        let (bin, _log) = aemu_testkit::scripts::scripted_adb(
            dir.path(),
            &[
                aemu_testkit::scripts::AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(
                    &format!(
                        "for a; do :; done; cat '{}'; printf %s \"$a\"",
                        apk.display()
                    ),
                ),
            ],
        );
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: aemu_avd::DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        };
        let run = new_private_dir(dir.path(), "apk-cap").unwrap();
        let remote = vec![
            "/data/app/x/base.apk".to_string(),
            "/data/app/x/split_a.apk".to_string(),
        ];
        // Each file fits alone, the two together don't.
        let e = pull_all(&t, &remote, &run, 1000).await.err().unwrap();
        assert_eq!(e.title, too_big().title);
        let ok = pull_all(&t, &remote[..1], &run, 1000).await.unwrap();
        assert_eq!(ok.len(), 1);
    }

    fn info(update: &str, path: &str, tampered: bool) -> aemu_adb::AppInfo {
        let mut i = aemu_adb::parse_dumpsys_package(
            aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES,
            "com.example.notes",
        )
        .unwrap();
        i.last_update = update.into();
        i.code_path = path.into();
        i.tampered = tampered;
        i
    }

    #[test]
    fn the_cache_is_skipped_without_install_time_or_path_or_when_forged() {
        assert!(cache_key("d", &info("t", "/p", false)).is_some());
        assert!(cache_key("d", &info("", "/p", false)).is_none());
        assert!(cache_key("d", &info("t", "", false)).is_none());
        assert!(cache_key("d", &info("t", "/p", true)).is_none());
    }

    #[test]
    fn apk_errors_name_the_part() {
        let e = apk_error(&ApkError::Malformed {
            part: "string pool",
            offset: 9,
        });
        assert_eq!(e.title, "Couldn't read AndroidManifest.xml: string pool");
        assert_eq!(apk_error(&ApkError::TooLarge("APK")).title, too_big().title);
    }

    #[test]
    fn dex_names_are_cleaned_for_display() {
        // The DEX model keeps names as written (bidi marks and controls
        // included); the display's sanitizer cleans them.
        let java = aemu_apk::java_class_name("Lcom/\u{202E}gpj/\u{7}X\u{200F};").unwrap();
        assert_eq!(java, "com.\u{202E}gpj.\u{7}X\u{200F}");
        assert_eq!(aemu_adb::sanitize_line(&java, false), "com.gpj.\u{2407}X");
    }

    #[test]
    fn sweeper_removes_old_apk_folders() {
        let dir = tempfile::tempdir().unwrap();
        let old = new_private_dir(
            dir.path(),
            &format!("{APK_DIR_PREFIX}{}", crate::tools::fresh_marker()),
        )
        .unwrap();
        std::fs::write(old.join("part-0.apk"), b"PK").unwrap();
        let other = dir.path().join("keep-me");
        std::fs::create_dir(&other).unwrap();
        let later = SystemTime::now() + Duration::from_secs(25 * 3600);
        crate::sweep::sweep_stale_at(
            dir.path(),
            &crate::sweep::swept_prefixes(),
            crate::tools::STALE_DB_AGE,
            later,
        );
        assert!(!old.exists());
        assert!(other.exists());
    }
}
