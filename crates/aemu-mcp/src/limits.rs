//! The AI connection's limits (D20.4) and the per-session rate window.

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

/// The protocol versions we speak, newest first (D20.4).
pub const PROTOCOL_VERSIONS: [&str; 2] = ["2025-11-25", "2025-06-18"];
/// A request body's cap (413 past it).
pub const MAX_BODY: usize = 64 * 1024;
/// The request head's cap, start line included (431 past it).
pub const MAX_HEADERS: usize = 16 * 1024;
/// Open sessions at once.
pub const MAX_SESSIONS: usize = 8;
/// A session unused this long is closed.
pub const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
/// Requests a second per session (429 past it).
pub const RATE_PER_SECOND: u32 = 10;
/// Requests being handled at once per session (429 past it).
pub const MAX_IN_FLIGHT: usize = 4;
/// Every tool call ends within this (a timeout error past it).
pub const CALL_LIMIT: Duration = Duration::from_secs(10);
/// An answer's cap in bytes of JSON; the tools cut their own answers to
/// fit and say `truncated`, and an answer still over it becomes an error.
pub const MAX_RESPONSE: usize = 256 * 1024;

/// Connections open at once; more are closed at once (resource exhaustion
/// before any check, §8.5 point 5).
pub(crate) const MAX_CONNECTIONS: usize = 32;
/// Header fields in one request.
pub(crate) const MAX_HEADER_COUNT: usize = 64;
/// A request head must arrive within this.
pub(crate) const HEADER_READ_LIMIT: Duration = Duration::from_secs(10);
/// A request body must arrive within this (408 past it).
pub(crate) const BODY_READ_LIMIT: Duration = Duration::from_secs(10);
/// JSON nesting allowed in a message (checked before parsing).
pub(crate) const MAX_JSON_DEPTH: usize = 32;
/// How long `stop` waits for connections to finish their answers.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(2);

/// The last second's requests of one session (a sliding window).
#[derive(Debug, Default)]
pub(crate) struct RateWindow {
    seen: VecDeque<Instant>,
}

impl RateWindow {
    /// Counts a request at `now`; false when it is over the rate.
    pub(crate) fn admit(&mut self, now: Instant) -> bool {
        while self
            .seen
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(1))
        {
            self.seen.pop_front();
        }
        if self.seen.len() >= RATE_PER_SECOND as usize {
            return false;
        }
        self.seen.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn rate_window_admits_ten_a_second() {
        let mut w = RateWindow::default();
        let start = Instant::now();
        for _ in 0..RATE_PER_SECOND {
            assert!(w.admit(start));
        }
        assert!(!w.admit(start));
        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(!w.admit(Instant::now()));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(w.admit(Instant::now()));
        // A refusal isn't counted.
        assert_eq!(w.seen.len(), 1);
    }
}
