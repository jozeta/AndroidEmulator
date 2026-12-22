//! The core's log ring (M7 D20.9): the newest logcat lines of one device,
//! kept so the AI connection's `logcat` tool can read them without a
//! second `logcat` process.
//!
//! It is fed where the Logcat stream's lines are batched for the window
//! (`tools/logcat.rs`, the same feed point as the window's), holds at most
//! [`RING_LINES`] lines or [`RING_BYTES`] bytes, whichever is smaller (the
//! oldest go first), and lives in the device's runtime entry: emptied when
//! the stream stops or a new one starts, and dropped with the entry
//! (device stop, window close, delete, quit). Memory only: never written,
//! never logged, never exported. The lines are the device's (hostile);
//! whoever shows them makes them plain. `Debug` shows counts only.

use std::collections::VecDeque;
use std::fmt;

use aemu_adb::LogLine;

/// The most lines a ring holds.
pub const RING_LINES: usize = 5_000;
/// The most bytes a ring holds (its lines' texts plus a fixed overhead each).
pub const RING_BYTES: usize = 4 << 20;
/// What one line costs beyond its texts.
const LINE_OVERHEAD: usize = 64;

/// One device's newest log lines, oldest first.
#[derive(Default)]
pub struct LogRing {
    lines: VecDeque<LogLine>,
    bytes: usize,
    /// The pid of `system_server` as asked of the device when the stream
    /// started (never read from the log).
    system_pid: Option<u32>,
}

fn weight(line: &LogLine) -> usize {
    LINE_OVERHEAD
        + line.time.len()
        + line.tag.len()
        + line.message.len()
        + line.process.as_ref().map_or(0, String::len)
}

impl LogRing {
    /// An empty ring for a stream whose `system_server` pid is `system_pid`.
    pub fn new(system_pid: Option<u32>) -> LogRing {
        LogRing {
            system_pid,
            ..LogRing::default()
        }
    }

    /// Adds `line` as the newest, dropping the oldest past the caps.
    pub fn push(&mut self, line: LogLine) {
        self.bytes += weight(&line);
        self.lines.push_back(line);
        while self.lines.len() > RING_LINES || self.bytes > RING_BYTES {
            let Some(old) = self.lines.pop_front() else {
                break;
            };
            self.bytes -= weight(&old);
        }
    }

    /// Adds `lines`, oldest first.
    pub fn extend<'a>(&mut self, lines: impl IntoIterator<Item = &'a LogLine>) {
        for line in lines {
            self.push(line.clone());
        }
    }

    /// Forgets every line.
    pub fn clear(&mut self) {
        self.lines.clear();
        self.bytes = 0;
    }

    /// The lines held, oldest first.
    pub fn lines(&self) -> impl Iterator<Item = &LogLine> {
        self.lines.iter()
    }

    /// How many lines are held.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Whether no line is held.
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// What the held lines weigh against [`RING_BYTES`].
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The stream's `system_server` pid.
    pub fn system_pid(&self) -> Option<u32> {
        self.system_pid
    }
}

impl fmt::Debug for LogRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogRing")
            .field("lines", &self.lines.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_adb::LogLevel;

    fn line(n: usize, message: String) -> LogLine {
        LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 4021,
            tid: 4021,
            level: LogLevel::Info,
            tag: "T".into(),
            message: format!("m{n} {message}"),
            process: Some("com.example".into()),
        }
    }

    #[test]
    fn ring_keeps_newest_5000_or_4_mib() {
        let mut ring = LogRing::new(Some(1830));
        for n in 0..6_000 {
            ring.push(line(n, String::new()));
        }
        assert_eq!(ring.len(), RING_LINES);
        assert_eq!(ring.lines().next().unwrap().message, "m1000 ");
        assert_eq!(ring.lines().last().unwrap().message, "m5999 ");
        assert_eq!(ring.system_pid(), Some(1830));

        let mut ring = LogRing::new(None);
        let big = "x".repeat(4 << 10);
        for n in 0..2_000 {
            ring.push(line(n, big.clone()));
        }
        assert!(ring.bytes() <= RING_BYTES, "{}", ring.bytes());
        assert!(ring.len() < 2_000 && ring.len() > 900, "{}", ring.len());
        let held: usize = ring.lines().map(weight).sum();
        assert_eq!(held, ring.bytes());
        assert!(ring.lines().last().unwrap().message.starts_with("m1999 "));

        ring.clear();
        assert!(ring.is_empty());
        assert_eq!(ring.bytes(), 0);
    }

    #[test]
    fn one_line_over_the_byte_cap_is_not_kept() {
        let mut ring = LogRing::new(None);
        ring.push(line(0, "a".into()));
        ring.push(line(1, "y".repeat(RING_BYTES)));
        assert!(ring.is_empty());
        assert_eq!(ring.bytes(), 0);
    }

    #[test]
    fn debug_shows_counts_only() {
        let mut ring = LogRing::new(None);
        ring.push(line(0, "secret-text".into()));
        let shown = format!("{ring:?}");
        assert!(!shown.contains("secret-text"), "{shown}");
        assert!(shown.contains("lines: 1"), "{shown}");
    }
}
