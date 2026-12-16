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

/// Hard cap on one buffered event, before redaction. Past it the buffer
/// backs up to its last whitespace, so no cut-off secret is kept.
const HARD_LIMIT: usize = 1 << 20;

/// Wraps a [`MakeWriter`] so every event is redacted before it is written:
/// the `fmt` layer asks for one writer per event, and that writer keeps the
/// whole event (so a key over several lines is seen as one block). The inner
/// writer (and its lock) is taken only once the event is redacted.
pub struct RedactingMakeWriter<M>(pub M);

impl<'a, M: MakeWriter<'a> + 'a> MakeWriter<'a> for RedactingMakeWriter<M> {
    type Writer = RedactingWriter<'a, M>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            make: &self.0,
            buf: Vec::new(),
            cut: false,
        }
    }
}

/// Buffers one event (at most [`HARD_LIMIT`] bytes), then, when dropped,
/// redacts all of it and writes at most [`EVENT_LIMIT`] bytes of the
/// redacted text to the inner writer, marking a cut. Redacting before
/// cutting means a cut can't leave the start of a secret that no longer
/// matches its rule.
pub struct RedactingWriter<'a, M: MakeWriter<'a> + 'a> {
    make: &'a M,
    buf: Vec<u8>,
    cut: bool,
}

impl<'a, M: MakeWriter<'a> + 'a> io::Write for RedactingWriter<'a, M> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.cut {
            return Ok(data.len());
        }
        let room = HARD_LIMIT - self.buf.len();
        if data.len() <= room {
            self.buf.extend_from_slice(data);
            return Ok(data.len());
        }
        self.buf.extend_from_slice(&data[..room]);
        self.cut = true;
        if let Some(ws) = self.buf.iter().rposition(|b| b.is_ascii_whitespace()) {
            self.buf.truncate(ws + 1);
        }
        Ok(data.len())
    }

    /// Nothing reaches the inner writer before the event is complete.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `text` cut to at most `max` bytes at a character boundary.
fn cut_at(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

impl<'a, M: MakeWriter<'a> + 'a> Drop for RedactingWriter<'a, M> {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.buf);
        let redacted = aemu_core::redact_secrets(&text);
        let kept = cut_at(&redacted, EVENT_LIMIT);
        let cut = self.cut || kept.len() < redacted.len();
        let mut inner = self.make.make_writer();
        // A log that can't be written is not worth a panic.
        let _ = io::Write::write_all(&mut inner, kept.as_bytes());
        if cut {
            let _ = io::Write::write_all(&mut inner, CUT_MARK.as_bytes());
        }
        let _ = io::Write::flush(&mut inner);
    }
}

/// A writer behind a lock that keeps logging after a panic poisoned it
/// (`Mutex`'s own `MakeWriter` would panic on every later event).
pub struct Locked<W>(pub Mutex<W>);

/// The locked writer, held only while one event is written.
pub struct LockedGuard<'a, W>(std::sync::MutexGuard<'a, W>);

impl<'a, W: io::Write + 'a> MakeWriter<'a> for Locked<W> {
    type Writer = LockedGuard<'a, W>;

    fn make_writer(&'a self) -> Self::Writer {
        LockedGuard(
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl<W: io::Write> io::Write for LockedGuard<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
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
                .with_writer(RedactingMakeWriter(Locked(Mutex::new(file)))),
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

    /// Writes `text` as one event through a redacting writer into memory.
    fn write_event(text: &str) -> String {
        let sink = Sink::default();
        let make = RedactingMakeWriter({
            let sink = sink.clone();
            move || sink.clone()
        });
        {
            let mut w = make.make_writer();
            io::Write::write_all(&mut w, text.as_bytes()).unwrap();
        }
        sink.text()
    }

    #[test]
    fn secrets_straddling_the_cut_leave_no_prefix() {
        for secret in [
            "password=abcdefghijklmnop",     // secret-scan:allow
            "AKIAABCDEFGHIJKLMNOP",          // secret-scan:allow
            "Bearer abcdef0123456789abcdef", // secret-scan:allow
        ] {
            for inside in [1, 4, 8, 12, 18] {
                let pad = EVENT_LIMIT - inside;
                let text = format!("{} {secret} tail\n", "a".repeat(pad - 1));
                let out = write_event(&text);
                // Cut only when the redacted text is still too long.
                assert_eq!(
                    out.ends_with(CUT_MARK),
                    inside < "[redacted] tail\n".len(),
                    "{secret} {inside}"
                );
                let tail = &out[pad..];
                assert!(
                    !tail.contains(&secret[..inside]),
                    "{secret} {inside}: {tail}"
                );
            }
        }
    }

    #[test]
    fn event_past_the_hard_cap_backs_up_to_whitespace() {
        // A long key block shrinks to `[redacted]`, so what came after it
        // near the 1 MiB cap lands inside the 64 KiB that are written.
        let begin = "-----BEGIN PRIVATE KEY-----\n"; // secret-scan:allow
        let end = "\n-----END PRIVATE KEY-----\n"; // secret-scan:allow
        let body = "Q".repeat(HARD_LIMIT - 10 - begin.len() - end.len());
        let text = format!("{begin}{body}{end}Bearer abcdef0123456789abcdef\n"); // secret-scan:allow
        assert_eq!(text.find("Bearer").unwrap(), HARD_LIMIT - 10);
        let out = write_event(&text);
        assert!(!out.contains("Bearer abc"), "{out}");
        assert!(!out.contains("QQQQ"));
        assert!(out.starts_with("[redacted]"), "{out}");
        assert!(out.ends_with(CUT_MARK), "{out}");
    }

    #[test]
    fn the_inner_writer_is_taken_only_after_the_event() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let make = RedactingMakeWriter({
            let calls = calls.clone();
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Sink::default()
            }
        });
        let mut w = make.make_writer();
        io::Write::write_all(&mut w, b"an event\n").unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(w);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_poisoned_log_lock_keeps_logging() {
        let make = RedactingMakeWriter(Locked(Mutex::new(Vec::<u8>::new())));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = make.0.0.lock().unwrap();
            panic!("poison the lock");
        }));
        assert!(make.0.0.is_poisoned());
        {
            let mut w = make.make_writer();
            io::Write::write_all(&mut w, b"after the panic\n").unwrap();
        }
        let written = match make.0.0.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        assert_eq!(written, b"after the panic\n");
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
