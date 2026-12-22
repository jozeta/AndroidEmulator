//! The app's log file `<data>/logs/app.log`: INFO and above from the app's
//! own crates, WARN and above from dependencies. Each start begins a new
//! file; the previous ones are kept as `app.1.log` (newest) to `app.4.log`.
//!
//! Secrets never reach the log: tokens are wrapped in redacting types
//! (`Secret`, `DiscoveryInfo`'s `Debug`), and every event goes through
//! [`RedactingMakeWriter`], which buffers the whole event (up to 1 MiB),
//! replaces whatever the secret rules match, whole PEM private-key blocks
//! included, by `[redacted]`, and only then cuts it to 64 KiB.
//!
//! The redaction is pattern-based and a second line of defence only: key
//! material without its PEM header (raw DER, bare base64, hex) matches no
//! rule. Key and certificate types must keep that out of events themselves:
//! they use redacting newtypes and never derive `Debug` over raw key bytes.
//!
//! The emulator's own `logs/emulator-*.log` files are written by its process
//! directly (aemu-emulator), not through this writer, and are not redacted.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

mod redact;
pub use redact::{Locked, RedactingMakeWriter};

/// Older log files kept next to the current one.
const KEEP_OLD: u32 = 4;
/// The app's crates, logged from INFO.
const OWN_CRATES: [&str; 13] = [
    "aemu_app",
    "aemu_core",
    "aemu_sdk",
    "aemu_avd",
    "aemu_emulator",
    "aemu_adb",
    "aemu_platform",
    "aemu_testkit",
    "aemu_sqlite",
    "aemu_certs",
    "aemu_proxy",
    "aemu_capture",
    "aemu_mcp",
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
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(RedactingMakeWriter(Locked(Mutex::new(file)))),
        )
        .with(targets())
        .try_init()
        .map_err(io::Error::other)
}

/// INFO for our crates, WARN for dependencies, nothing from hudsucker: its
/// events and spans carry full request URIs (queries hold tokens).
fn targets() -> Targets {
    OWN_CRATES
        .iter()
        .fold(Targets::new().with_default(LevelFilter::WARN), |t, c| {
            t.with_target(*c, LevelFilter::INFO)
        })
        .with_target("hudsucker", LevelFilter::OFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn own_crates_lists_aemu_mcp() {
        // The AI connection's refusals (by class) are INFO lines: they reach
        // the log only when the crate is one of ours (pre-flight #15).
        assert!(OWN_CRATES.contains(&"aemu_mcp"));
        assert!(targets().would_enable("aemu_mcp::http", &tracing::Level::INFO));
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

    #[test]
    fn hudsucker_is_never_logged() {
        use tracing::Level;
        let t = targets();
        for level in [Level::ERROR, Level::WARN, Level::INFO, Level::DEBUG] {
            assert!(!t.would_enable("hudsucker", &level), "{level}");
            assert!(
                !t.would_enable("hudsucker::proxy::internal", &level),
                "{level}"
            );
        }
        assert!(t.would_enable("aemu_proxy", &Level::INFO));
        assert!(t.would_enable("hyper", &Level::WARN));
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
