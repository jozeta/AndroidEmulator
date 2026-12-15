//! Back-pressure for streamed device output (logcat, shell).
//!
//! The channel from the core to the UI is unbounded, and a hostile or buggy
//! app can print faster than the UI draws. Every streamed update carries a
//! [`Credit`] for its lines; the lines count as "in flight" until the UI has
//! taken the event and dropped it. While too many lines are in flight the
//! core drops new lines, and the next update that fits starts with one marker
//! line saying how many were dropped.

use super::ToolUpdate;
use crate::state::SharedCore;
use crate::{Event, LogLevel, LogLine};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Lines of one stream that may wait for the UI at the same time.
pub(crate) const MAX_IN_FLIGHT: usize = 20_000;
/// Terminal output bytes that may wait for the UI at the same time.
pub(crate) const MAX_BYTES_IN_FLIGHT: usize = 4 * 1024 * 1024;

struct Release {
    counter: Arc<AtomicUsize>,
    lines: usize,
}

impl Drop for Release {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.lines, Ordering::Relaxed);
    }
}

/// Keeps an update's lines counted as in flight until the last clone of the
/// event holding it is dropped.
#[derive(Clone, Default)]
pub struct Credit {
    _release: Option<Arc<Release>>,
}

impl std::fmt::Debug for Credit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credit")
    }
}

/// The in-flight accounting of one stream.
pub(crate) struct Flow {
    in_flight: Arc<AtomicUsize>,
    max: usize,
    dropped: usize,
}

impl Flow {
    pub(crate) fn new() -> Self {
        Self::with_max(MAX_IN_FLIGHT)
    }

    /// The accounting of the terminal's byte stream (counted in bytes).
    pub(crate) fn new_bytes() -> Self {
        Self::with_max(MAX_BYTES_IN_FLIGHT)
    }

    fn with_max(max: usize) -> Self {
        Flow {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max,
            dropped: 0,
        }
    }

    /// The lines to send now, with their credit: all of `lines`, preceded by
    /// the marker if lines were dropped before. `None` when too many lines
    /// are in flight; the lines are then dropped and counted. `force` sends
    /// regardless (the last update of a stream).
    fn admit<T>(
        &mut self,
        mut lines: Vec<T>,
        force: bool,
        marker: impl FnOnce(usize) -> T,
    ) -> Option<(Vec<T>, Credit)> {
        if lines.is_empty() && self.dropped == 0 {
            return None;
        }
        if !force && self.in_flight.load(Ordering::Relaxed) + lines.len() > self.max {
            self.dropped += lines.len();
            return None;
        }
        if self.dropped > 0 {
            lines.insert(0, marker(std::mem::take(&mut self.dropped)));
        }
        let n = lines.len();
        self.in_flight.fetch_add(n, Ordering::Relaxed);
        let credit = Credit {
            _release: Some(Arc::new(Release {
                counter: Arc::clone(&self.in_flight),
                lines: n,
            })),
        };
        Some((lines, credit))
    }

    fn send<T>(
        &mut self,
        core: &SharedCore,
        id: &str,
        lines: Vec<T>,
        force: bool,
        marker: impl FnOnce(usize) -> T,
        make: impl FnOnce(Vec<T>) -> ToolUpdate,
    ) {
        if let Some((lines, credit)) = self.admit(lines, force, marker) {
            core.emit(Event::Tool {
                id: id.to_owned(),
                update: make(lines),
                credit,
            });
        }
    }

    /// Sends terminal output bytes (see the module docs; the unit is a byte).
    pub(crate) fn shell_bytes(
        &mut self,
        core: &SharedCore,
        id: &str,
        session: crate::ShellId,
        epoch: u64,
        bytes: Vec<u8>,
        last: bool,
    ) {
        if let Some((bytes, credit)) = self.admit_bytes(bytes, last) {
            core.emit(Event::Tool {
                id: id.to_owned(),
                update: ToolUpdate::ShellData {
                    session,
                    epoch,
                    bytes: bytes.into(),
                },
                credit,
            });
        }
    }

    /// Like `admit`, for bytes: what was dropped before is announced by a
    /// line of ours in front (a CAN ends any escape sequence the drop cut
    /// short, and the colours are reset).
    fn admit_bytes(&mut self, mut bytes: Vec<u8>, force: bool) -> Option<(Vec<u8>, Credit)> {
        if bytes.is_empty() && self.dropped == 0 {
            return None;
        }
        if !force && self.in_flight.load(Ordering::Relaxed) + bytes.len() > self.max {
            self.dropped += bytes.len();
            return None;
        }
        if self.dropped > 0 {
            let note = format!("\x18\x1b[0m\r\n[{} bytes dropped]\r\n", self.dropped);
            self.dropped = 0;
            bytes.splice(0..0, note.into_bytes());
        }
        let n = bytes.len();
        self.in_flight.fetch_add(n, Ordering::Relaxed);
        let credit = Credit {
            _release: Some(Arc::new(Release {
                counter: Arc::clone(&self.in_flight),
                lines: n,
            })),
        };
        Some((bytes, credit))
    }

    /// Sends the output lines of an adb tab command (see the module docs).
    pub(crate) fn adb(&mut self, core: &SharedCore, id: &str, lines: Vec<String>, last: bool) {
        self.send(core, id, lines, last, shell_marker, |l| {
            ToolUpdate::AdbOutput(l.into())
        });
    }

    /// Sends logcat lines (see the module docs).
    pub(crate) fn logcat(&mut self, core: &SharedCore, id: &str, lines: Vec<LogLine>, last: bool) {
        self.send(core, id, lines, last, logcat_marker, ToolUpdate::Logcat);
    }
}

fn shell_marker(n: usize) -> String {
    format!("[{n} lines dropped]")
}

fn logcat_marker(n: usize) -> LogLine {
    LogLine {
        time: String::new(),
        pid: 0,
        tid: 0,
        level: LogLevel::Warn,
        tag: "AndroidEmulator".into(),
        message: format!("{n} lines dropped"),
        process: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(n: usize) -> Vec<String> {
        (0..n).map(|i| i.to_string()).collect()
    }

    #[test]
    fn lines_over_the_limit_are_dropped_and_counted_once() {
        let mut f = Flow::with_max(10);
        let (first, credit) = f.admit(lines(8), false, shell_marker).unwrap();
        assert_eq!(first.len(), 8);
        // 8 in flight: 5 more don't fit, nor do 3 more after them.
        assert!(f.admit(lines(5), false, shell_marker).is_none());
        let (small, small_credit) = f.admit(lines(2), false, shell_marker).unwrap();
        assert_eq!(small[0], "[5 lines dropped]");
        assert_eq!(small.len(), 3, "the marker comes with the lines that fit");
        drop((credit, small_credit));
        assert_eq!(f.in_flight.load(Ordering::Relaxed), 0);
        // No marker twice.
        let (again, _c) = f.admit(lines(1), false, shell_marker).unwrap();
        assert_eq!(again, ["0"]);
    }

    #[test]
    fn the_credit_is_released_when_the_last_clone_is_dropped() {
        let mut f = Flow::with_max(10);
        let (_, credit) = f.admit(lines(6), false, shell_marker).unwrap();
        let copy = credit.clone();
        drop(credit);
        assert_eq!(f.in_flight.load(Ordering::Relaxed), 6);
        assert!(f.admit(lines(6), false, shell_marker).is_none());
        drop(copy);
        assert_eq!(f.in_flight.load(Ordering::Relaxed), 0);
        assert!(f.admit(lines(6), false, shell_marker).is_some());
    }

    #[test]
    fn the_last_update_is_sent_even_when_full_and_carries_the_marker() {
        let mut f = Flow::with_max(2);
        let (_, _held) = f.admit(lines(2), false, shell_marker).unwrap();
        assert!(f.admit(lines(3), false, shell_marker).is_none());
        let (last, _c) = f.admit(Vec::new(), true, shell_marker).unwrap();
        assert_eq!(last, ["[3 lines dropped]"]);
        assert!(f.admit(Vec::new(), true, shell_marker).is_none());
    }

    #[test]
    fn terminal_bytes_over_the_limit_are_dropped_and_counted_once() {
        let mut f = Flow::with_max(100);
        let (first, credit) = f.admit_bytes(vec![b'a'; 80], false).unwrap();
        assert_eq!(first.len(), 80);
        assert!(f.admit_bytes(vec![b'b'; 50], false).is_none());
        drop(credit);
        let (next, _c) = f.admit_bytes(vec![b'c'; 10], false).unwrap();
        let text = String::from_utf8_lossy(&next).into_owned();
        assert!(
            text.starts_with("\x18\x1b[0m\r\n[50 bytes dropped]\r\n"),
            "{text:?}"
        );
        assert!(text.ends_with("cccccccccc"));
        let (again, _c2) = f.admit_bytes(vec![b'd'], false).unwrap();
        assert_eq!(again, b"d", "no marker twice");
    }

    #[test]
    fn the_last_terminal_update_is_sent_even_when_full() {
        let mut f = Flow::with_max(4);
        let (_, _held) = f.admit_bytes(vec![0; 4], false).unwrap();
        assert!(f.admit_bytes(vec![0; 9], false).is_none());
        let (last, _c) = f.admit_bytes(Vec::new(), true).unwrap();
        assert!(String::from_utf8_lossy(&last).contains("[9 bytes dropped]"));
        assert!(f.admit_bytes(Vec::new(), true).is_none());
    }

    #[test]
    fn logcat_marker_is_a_plain_warning_line() {
        let m = logcat_marker(7);
        assert_eq!(m.message, "7 lines dropped");
        assert_eq!(m.level, LogLevel::Warn);
    }
}
