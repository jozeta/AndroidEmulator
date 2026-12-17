//! App analysis in the core: an app's APKs (the base and its splits) are
//! pulled from the device into a private temporary folder, or one local APK
//! file is taken; `aemu_apk::analyze_apks` runs on a blocking worker with a
//! time limit; the reports are cached by device, package and version code.
//!
//! Everything from the device and the file is hostile: the `pm path` output
//! is checked path by path before a pull, the pulls are capped in number and
//! in total size (before and while they run), and the temporary folder is
//! removed on every exit path.

use crate::state::{SharedCore, uerr};
use crate::tools::{
    DB_COPY_PREFIX, RemoveOnDrop, ToolUpdate, copies_dir, new_private_dir, pull_error,
    pull_private_with, target,
};
use aemu_adb::{AdbError, TransferLimits, parse_dumpsys_package, valid_package_name};
use aemu_apk::{ApkError, AppReport, MAX_APK_BYTES};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Prefix of a run's temporary folder (`apk-<hex>`) in `<data>/tmp`.
pub(crate) const APK_DIR_PREFIX: &str = "apk-";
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
/// Where an app's own APK files can be on a device.
const DEVICE_APK_ROOTS: [&str; 4] = ["/data/app/", "/system/", "/product/", "/vendor/"];
const MANIFEST_TITLE: &str = "Couldn't read AndroidManifest.xml: ";

/// The folder prefixes the start-up sweeper removes old leftovers of.
pub(crate) fn swept_prefixes() -> [&'static str; 4] {
    [
        DB_COPY_PREFIX,
        "flows-",
        crate::proxy::SESSION_PREFIX,
        APK_DIR_PREFIX,
    ]
}

type Key = (String, String, u64);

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

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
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
    limit: Duration,
) -> Result<Arc<AppReport>, UserError> {
    let result = blocking_with_limit(limit, move || {
        let result = aemu_apk::analyze_apks(&base, &splits);
        drop(folder);
        result
    })
    .await?;
    result.map(Arc::new).map_err(|e| apk_error(&e))
}

/// The report of the local APK file `path` (no device, no cache).
pub(crate) async fn analyze_file(path: PathBuf) -> Result<ToolUpdate, UserError> {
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
    let report = analyze(path, Vec::new(), None, ANALYZE_LIMIT).await?;
    Ok(ToolUpdate::AppReport {
        package: None,
        report,
    })
}

/// `AnalyzeApp`: the report of an installed app, from the cache or made now.
pub(crate) async fn analyze_app(
    core: &SharedCore,
    device: &str,
    package: &str,
) -> Result<ToolUpdate, UserError> {
    let report = report_for(core, device, package).await?;
    Ok(ToolUpdate::AppReport {
        package: Some(package.to_owned()),
        report,
    })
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
    let key: Key = (device.to_owned(), package.to_owned(), info.version_code);
    if let Some(hit) = cache(core).get(&key) {
        return Ok(hit);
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
    if sizes_total(&t, &remote)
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

    let mut files = Vec::new();
    let mut total = 0u64;
    for (n, path) in remote.iter().enumerate() {
        let left = MAX_PULLED_BYTES.saturating_sub(total);
        let limits = TransferLimits {
            max_bytes: left.saturating_add(MARKER_SLACK),
            ..TransferLimits::DEFAULT
        };
        let name = format!("part-{n}.apk");
        let local = pull_private_with(&t, path, &run, &name, limits, &|e| match e {
            AdbError::TooLarge { .. } => too_big(),
            other => pull_error("the app", other),
        })
        .await?;
        total = total.saturating_add(std::fs::metadata(&local).map_or(0, |m| m.len()));
        if total > MAX_PULLED_BYTES {
            return Err(too_big());
        }
        files.push((path.as_str(), local));
    }
    // The base APK is named `base.apk`; without one, the first file is it.
    let at = files
        .iter()
        .position(|(remote, _)| remote.rsplit('/').next() == Some("base.apk"))
        .unwrap_or(0);
    let (_, base) = files.remove(at);
    let splits = files.into_iter().map(|(_, local)| local).collect();

    let report = analyze(base, splits, Some(folder), ANALYZE_LIMIT).await?;
    cache(core).put(key, Arc::clone(&report));
    Ok(report)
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
    let mut args = vec!["stat", "-c", "%s", "--"];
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
        ("dev".into(), "com.example".into(), n)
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
    fn cache_key_includes_device_package_and_version() {
        let r = report();
        let mut c = ApkCache::default();
        c.put(key(1), r);
        assert!(c.get(&key(2)).is_none());
        assert!(c.get(&("other".into(), "com.example".into(), 1)).is_none());
        assert!(c.get(&("dev".into(), "com.other".into(), 1)).is_none());
    }

    #[test]
    fn device_paths_are_checked() {
        for ok in [
            "/data/app/~~x/com.a-1/base.apk",
            "/system/app/Foo/Foo.apk",
            "/product/app/Foo/Foo.apk",
            "/vendor/app/Foo.apk",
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
            &swept_prefixes(),
            crate::tools::STALE_DB_AGE,
            later,
        );
        assert!(!old.exists());
        assert!(other.exists());
    }
}
