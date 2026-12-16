//! The app's log file `<data>/logs/app.log`: INFO and above from the app's
//! own crates, WARN and above from dependencies. Each start begins a new
//! file; the previous ones are kept as `app.1.log` (newest) to `app.4.log`.
//!
//! Secrets never reach the log: tokens are wrapped in redacting types
//! (`Secret`, `DiscoveryInfo`'s `Debug`), and every event goes through
//! [`RedactingMakeWriter`], which buffers the whole event (up to 64 KiB, the
//! rest is cut) and replaces whatever the secret rules match, whole PEM
//! private-key blocks included, by `[redacted]` before it reaches the file.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Older log files kept next to the current one.
const KEEP_OLD: u32 = 4;
/// The app's crates, logged from INFO.
const OWN_CRATES: [&str; 12] = [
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

/// One event is buffered up to this many bytes; the rest is cut.
const EVENT_LIMIT: usize = 64 * 1024;

/// What follows an event that was longer than [`EVENT_LIMIT`].
const CUT_MARK: &str = "…[cut]\n";

/// Wraps a [`MakeWriter`] so every event is redacted before it is written:
/// the `fmt` layer asks for one writer per event, and that writer keeps the
/// whole event (so a key over several lines is seen as one block).
pub struct RedactingMakeWriter<M>(pub M);

impl<'a, M: MakeWriter<'a>> MakeWriter<'a> for RedactingMakeWriter<M> {
    type Writer = RedactingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(self.0.make_writer())
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        RedactingWriter::new(self.0.make_writer_for(meta))
    }
}

/// Buffers one event (at most [`EVENT_LIMIT`] bytes, the rest is dropped and
/// marked), then redacts it and writes it to the inner writer when dropped.
pub struct RedactingWriter<W: io::Write> {
    inner: W,
    buf: Vec<u8>,
    cut: bool,
}

impl<W: io::Write> RedactingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            cut: false,
        }
    }
}

impl<W: io::Write> io::Write for RedactingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = EVENT_LIMIT.saturating_sub(self.buf.len());
        if data.len() > room {
            self.cut = true;
        }
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        Ok(data.len())
    }

    /// Nothing reaches the inner writer before the event is complete.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: io::Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.buf);
        let mut out = aemu_core::redact_secrets(&text).into_owned();
        if self.cut {
            out.push_str(CUT_MARK);
        }
        // A log that can't be written is not worth a panic.
        let _ = self.inner.write_all(out.as_bytes());
        let _ = self.inner.flush();
    }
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
                .with_writer(RedactingMakeWriter(Mutex::new(file))),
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

    /// A shared in-memory log; each `write` call is recorded separately.
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<Mutex<Vec<Vec<u8>>>>);

    impl io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Sink {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().concat()).unwrap()
        }
    }

    /// Runs `f` under a subscriber that logs through the redacting writer
    /// into memory, and returns what was written.
    fn logged(f: impl FnOnce()) -> String {
        let sink = Sink::default();
        let make = {
            let sink = sink.clone();
            move || sink.clone()
        };
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(RedactingMakeWriter(make)),
        );
        tracing::subscriber::with_default(subscriber, f);
        sink.text()
    }

    /// A fake 3-line PKCS#8 key body (not a real key).
    const FAKE_PEM_LINES: [&str; 3] = [
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", // secret-scan:allow
        "ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFr", // secret-scan:allow
        "bm90LWEta2V5",                                         // secret-scan:allow
    ];

    #[test]
    fn pem_private_key_in_an_event_is_redacted() {
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----", // secret-scan:allow
            FAKE_PEM_LINES.join("\n")
        );
        let out = logged(|| tracing::info!("loaded identity\n{pem}\ndone"));
        for line in FAKE_PEM_LINES {
            assert!(!out.contains(line), "{out}");
        }
        assert!(!out.contains("PRIVATE KEY"), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
        assert!(
            out.contains("loaded identity") && out.contains("done"),
            "{out}"
        );
    }

    #[test]
    fn bearer_token_is_redacted_in_the_log() {
        let out = logged(|| {
            tracing::info!(header = "Bearer abcdef0123456789", "request sent") // secret-scan:allow
        });
        assert!(!out.contains("abcdef0123456789"), "{out}");
        assert!(
            out.contains("[redacted]") && out.contains("request sent"),
            "{out}"
        );
    }

    #[test]
    fn each_event_is_written_once_and_whole() {
        let sink = Sink::default();
        let make = {
            let sink = sink.clone();
            move || sink.clone()
        };
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(RedactingMakeWriter(make)),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("first");
            tracing::info!("second");
        });
        let writes = sink.0.lock().unwrap();
        assert_eq!(writes.len(), 2);
        assert!(String::from_utf8_lossy(&writes[1]).contains("second"));
    }

    #[test]
    fn event_over_64_kib_is_cut_and_still_redacted() {
        let early = "password=hunter2xyz"; // secret-scan:allow
        let filler = "x ".repeat(40 * 1024);
        let late = "Bearer zyxwvu9876543210"; // secret-scan:allow
        let out = logged(|| tracing::info!("{early} {filler} {late}"));
        assert!(out.len() <= EVENT_LIMIT + 64, "{}", out.len());
        assert!(!out.contains("hunter2xyz"));
        assert!(!out.contains("zyxwvu9876543210"));
        assert!(out.contains("[redacted]"));
        assert!(
            out.trim_end().ends_with("…[cut]"),
            "{}",
            &out[out.len() - 40..]
        );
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
