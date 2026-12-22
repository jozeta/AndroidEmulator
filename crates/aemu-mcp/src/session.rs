//! MCP sessions (D20.4): ids of 128 random bits, at most `MAX_SESSIONS`,
//! each closed after `SESSION_IDLE` unused, each with its own rate window
//! and in-flight count. Ending a session wakes its calls in flight, which
//! are then answered with an error.

use std::collections::HashMap;
use std::fmt;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::limits::{MAX_IN_FLIGHT, MAX_SESSIONS, RateWindow, SESSION_IDLE};

/// Why a request in a session can't go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// No such session (or it ended): 404.
    Unknown,
    /// The protocol version differs from the negotiated one: 400.
    Version,
    /// Over the rate or the in-flight cap: 429.
    Busy,
}

/// One open session.
struct Session {
    protocol: &'static str,
    last_used: Instant,
    rate: RateWindow,
    in_flight: usize,
    /// Set to true when the session ends.
    ended: watch::Sender<bool>,
}

/// What an admitted request holds: its session and that session's end
/// signal.
pub(crate) struct Admitted {
    pub(crate) id: String,
    pub(crate) ended: watch::Receiver<bool>,
}

/// The open sessions. Ids are secrets of a kind: `Debug` shows a count.
#[derive(Default)]
pub(crate) struct SessionTable {
    map: HashMap<String, Session>,
}

impl fmt::Debug for SessionTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionTable({} open)", self.map.len())
    }
}

/// 128 random bits as lowercase hex.
fn new_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    Some(hex::encode(bytes))
}

impl SessionTable {
    /// Closes the sessions idle for `SESSION_IDLE` or longer at `now`.
    pub(crate) fn sweep(&mut self, now: Instant) {
        self.map.retain(|_, s| {
            let keep = now.saturating_duration_since(s.last_used) < SESSION_IDLE;
            if !keep {
                s.ended.send_replace(true);
            }
            keep
        });
    }

    /// A new session with the negotiated version; `None` when
    /// `MAX_SESSIONS` are open (after the idle ones are closed) or no
    /// random id could be made.
    pub(crate) fn create(&mut self, protocol: &'static str, now: Instant) -> Option<String> {
        self.sweep(now);
        if self.map.len() >= MAX_SESSIONS {
            return None;
        }
        let id = loop {
            let id = new_id()?;
            if !self.map.contains_key(&id) {
                break id;
            }
        };
        let (ended, _) = watch::channel(false);
        self.map.insert(
            id.clone(),
            Session {
                protocol,
                last_used: now,
                rate: RateWindow::default(),
                in_flight: 0,
                ended,
            },
        );
        Some(id)
    }

    /// Whether `id` names an open session at `now`.
    #[cfg(test)]
    pub(crate) fn contains(&mut self, id: &str, now: Instant) -> bool {
        self.sweep(now);
        self.map.contains_key(id)
    }

    /// Checks a request in session `id` (D20.4 steps 5 to 7: the
    /// negotiated version, then the rate, then the in-flight cap) and
    /// counts it in flight; [`SessionTable::release`] ends that.
    pub(crate) fn admit(
        &mut self,
        id: &str,
        version: Option<&str>,
        now: Instant,
    ) -> Result<Admitted, Refused> {
        self.sweep(now);
        let s = self.map.get_mut(id).ok_or(Refused::Unknown)?;
        if version.is_some_and(|v| v != s.protocol) {
            return Err(Refused::Version);
        }
        s.last_used = now;
        if !s.rate.admit(now) || s.in_flight >= MAX_IN_FLIGHT {
            return Err(Refused::Busy);
        }
        s.in_flight += 1;
        Ok(Admitted {
            id: id.to_owned(),
            ended: s.ended.subscribe(),
        })
    }

    /// A request admitted in `id` has been answered.
    pub(crate) fn release(&mut self, id: &str) {
        if let Some(s) = self.map.get_mut(id) {
            s.in_flight = s.in_flight.saturating_sub(1);
        }
    }

    /// Ends session `id` (DELETE); false when it wasn't open.
    pub(crate) fn remove(&mut self, id: &str) -> bool {
        match self.map.remove(id) {
            Some(s) => {
                s.ended.send_replace(true);
                true
            }
            None => false,
        }
    }

    /// Ends every session (a new token, or the server stopping).
    pub(crate) fn clear(&mut self) {
        for (_, s) in self.map.drain() {
            s.ended.send_replace(true);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_session_closed_after_30_min() {
        let mut t = SessionTable::default();
        let a = t.create("2025-11-25", Instant::now()).unwrap();
        let b = t.create("2025-11-25", Instant::now()).unwrap();
        let ended_a = t.admit(&a, None, Instant::now()).unwrap().ended;
        t.release(&a);
        tokio::time::advance(SESSION_IDLE - Duration::from_secs(1)).await;
        // `b` is used just before its time; `a` is not.
        assert!(t.admit(&b, None, Instant::now()).is_ok());
        t.release(&b);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!t.contains(&a, Instant::now()));
        assert!(*ended_a.borrow(), "the closed session's calls are woken");
        assert!(t.contains(&b, Instant::now()));
        assert_eq!(
            t.admit(&a, None, Instant::now()).err(),
            Some(Refused::Unknown)
        );
        tokio::time::advance(SESSION_IDLE).await;
        assert!(!t.contains(&b, Instant::now()));
        assert_eq!(t.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_capped_and_ids_are_128_bit_hex() {
        let mut t = SessionTable::default();
        let mut ids = Vec::new();
        for _ in 0..MAX_SESSIONS {
            ids.push(t.create("2025-06-18", Instant::now()).unwrap());
        }
        assert!(t.create("2025-06-18", Instant::now()).is_none());
        for id in &ids {
            assert_eq!(id.len(), 32);
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        // An idle one makes room.
        tokio::time::advance(SESSION_IDLE).await;
        assert!(t.create("2025-06-18", Instant::now()).is_some());
        assert_eq!(t.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn admit_checks_version_then_rate_then_in_flight() {
        let mut t = SessionTable::default();
        let id = t.create("2025-11-25", Instant::now()).unwrap();
        assert_eq!(
            t.admit(&id, Some("2025-06-18"), Instant::now()).err(),
            Some(Refused::Version)
        );
        for _ in 0..MAX_IN_FLIGHT {
            assert!(t.admit(&id, Some("2025-11-25"), Instant::now()).is_ok());
        }
        assert_eq!(
            t.admit(&id, None, Instant::now()).err(),
            Some(Refused::Busy)
        );
        t.release(&id);
        assert!(t.admit(&id, None, Instant::now()).is_ok());
        // Ten counted this second (refusals included past the rate check):
        // the rate refuses even with room in flight.
        for _ in 0..MAX_IN_FLIGHT {
            t.release(&id);
        }
        let mut refused = 0;
        for _ in 0..10 {
            match t.admit(&id, None, Instant::now()) {
                Ok(_) => t.release(&id),
                Err(Refused::Busy) => refused += 1,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!(refused > 0);
    }

    #[tokio::test]
    async fn remove_and_clear_wake_calls_in_flight() {
        let mut t = SessionTable::default();
        let a = t.create("2025-11-25", Instant::now()).unwrap();
        let b = t.create("2025-11-25", Instant::now()).unwrap();
        let ea = t.admit(&a, None, Instant::now()).unwrap().ended;
        let eb = t.admit(&b, None, Instant::now()).unwrap().ended;
        assert!(t.remove(&a));
        assert!(!t.remove(&a));
        assert!(*ea.borrow());
        assert!(!*eb.borrow());
        t.clear();
        assert!(*eb.borrow());
        assert_eq!(t.len(), 0);
        assert!(format!("{t:?}").contains("0 open"));
    }
}
