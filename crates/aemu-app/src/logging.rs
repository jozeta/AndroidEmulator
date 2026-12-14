//! The app's log file `<data>/logs/app.log`: INFO and above from the app's
//! own crates, WARN and above from dependencies. Each start begins a new
//! file; the previous ones are kept as `app.1.log` (newest) to `app.4.log`.
//!
//! Secrets never reach the log: tokens are wrapped in redacting types
//! (`Secret`, `DiscoveryInfo`'s `Debug`). A redaction layer for tracing is
//! planned for M3a.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Older log files kept next to the current one.
const KEEP_OLD: u32 = 4;
/// The app's crates, logged from INFO.
const OWN_CRATES: [&str; 8] = [
    "aemu_app",
    "aemu_core",
    "aemu_sdk",
    "aemu_avd",
    "aemu_emulator",
    "aemu_adb",
    "aemu_platform",
    "aemu_testkit",
];

fn log_file(dir: &Path, n: u32) -> PathBuf {
    if n == 0 {
        dir.join("app.log")
    } else {
        dir.join(format!("app.{n}.log"))
    }
}

/// Shifts `app.log` to `app.1.log`, `app.1.log` to `app.2.log`, ... and
/// drops the oldest, so a new `app.log` can start.
fn rotate(dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(log_file(dir, KEEP_OLD)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    for n in (0..KEEP_OLD).rev() {
        let from = log_file(dir, n);
        if from.exists() {
            std::fs::rename(&from, log_file(dir, n + 1))?;
        }
    }
    Ok(())
}

/// Rotates and creates a fresh, private `app.log` in `dir`.
fn open_fresh(dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    rotate(dir)?;
    let mut open = OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    open.open(log_file(dir, 0))
}

/// Starts logging to `<dir>/app.log`. Logging is a help, not a must: on
/// failure the app runs without it.
pub fn init(dir: &Path) -> io::Result<()> {
    let file = open_fresh(dir)?;
    let targets = OWN_CRATES
        .iter()
        .fold(Targets::new().with_default(LevelFilter::WARN), |t, c| {
            t.with_target(*c, LevelFilter::INFO)
        });
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(Mutex::new(file)),
        )
        .with(targets)
        .try_init()
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn each_start_keeps_the_four_previous_logs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("logs");
        for start in 1..=7 {
            let mut f = open_fresh(&dir).unwrap();
            io::Write::write_all(&mut f, format!("start {start}").as_bytes()).unwrap();
        }
        assert_eq!(read(log_file(&dir, 0)), "start 7");
        assert_eq!(read(log_file(&dir, 1)), "start 6");
        assert_eq!(read(log_file(&dir, 4)), "start 3");
        assert!(!log_file(&dir, 5).exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 5);
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        open_fresh(tmp.path()).unwrap();
        let mode = std::fs::metadata(log_file(tmp.path(), 0))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
