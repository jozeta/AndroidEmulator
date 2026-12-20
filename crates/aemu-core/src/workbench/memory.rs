//! One memory budget for every workbench of the process (owner ruling, M6
//! T11 fix round 1): [`WORKBENCH_MEMORY_BUDGET`] covers the resident DEX
//! models of every session, the indexes kept (class, code, xref), the
//! native list and strings caches, and the builds and reads in flight.
//!
//! - **DEX models** are counted live (their weights grow as strings are
//!   read) and are the only thing evicted: least recently used first,
//!   across sessions (one clock for all).
//! - **Everything else reserves** its estimate before it starts. A
//!   reservation that doesn't fit evicts DEX models; if it still doesn't
//!   fit, it is refused with "Not enough memory for this: close another
//!   workbench and try again." A reservation is released when it is
//!   dropped: a build's goes with the build's job (so a build still running
//!   after Close keeps it until it really ends), a kept index's with its
//!   session.
//! - **Locks:** the budget's lock is taken before a session's DEX cache
//!   lock, never after; sessions looked at are held as `Arc`s until the
//!   budget's lock is released, so a session that ends there drops (and
//!   releases its reservations) outside it.
#![deny(clippy::indexing_slicing)]

use super::session::Session;
use crate::state::uerr;
use aemu_sdk::UserError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// The memory every workbench of the process shares: 1.5 GiB.
pub const WORKBENCH_MEMORY_BUDGET: u64 = 3 << 29;

/// The shared budget.
pub(crate) struct Budget {
    cap: AtomicU64,
    reserved: Mutex<u64>,
    sessions: Mutex<Vec<Weak<Session>>>,
    clock: AtomicU64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            cap: AtomicU64::new(WORKBENCH_MEMORY_BUDGET),
            reserved: Mutex::new(0),
            sessions: Mutex::default(),
            clock: AtomicU64::new(0),
        }
    }
}

/// Memory held against the budget until dropped.
pub(crate) struct Reservation {
    budget: Arc<Budget>,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut r = self
            .budget
            .reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *r = r.saturating_sub(self.bytes);
    }
}

pub(crate) fn no_memory() -> UserError {
    uerr(
        "Not enough memory for this: close another workbench and try again.",
        "",
        "",
    )
}

impl Budget {
    /// Counts `s`'s DEX models against this budget from now on.
    pub(crate) fn attach(&self, s: &Arc<Session>) {
        let mut list = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(s));
    }

    /// The next tick of the one clock every DEX cache uses.
    pub(crate) fn tick(&self) -> u64 {
        self.clock.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn live(&self) -> Vec<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    fn models(live: &[Arc<Session>]) -> u64 {
        live.iter().map(|s| super::code::resident_of(s)).sum()
    }

    /// Drops the least recently used DEX model of any session: false when
    /// none is left.
    fn evict_one(live: &[Arc<Session>]) -> bool {
        let oldest = live
            .iter()
            .filter_map(|s| super::code::oldest_of(s).map(|(row, used)| (s, row, used)))
            .min_by_key(|(_, _, used)| *used);
        match oldest {
            Some((s, row, _)) => {
                super::code::evict(s, row);
                true
            }
            None => false,
        }
    }

    /// Reserves `bytes`, evicting DEX models as needed.
    pub(crate) fn reserve(self: &Arc<Self>, bytes: u64) -> Result<Reservation, UserError> {
        let live = self.live();
        let mut r = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        let cap = self.cap.load(Ordering::Relaxed);
        loop {
            let total = r.saturating_add(Self::models(&live));
            if total.saturating_add(bytes) <= cap {
                *r = r.saturating_add(bytes);
                return Ok(Reservation {
                    budget: Arc::clone(self),
                    bytes,
                });
            }
            if !Self::evict_one(&live) {
                return Err(no_memory());
            }
        }
    }

    /// Evicts DEX models until everything fits the budget again.
    pub(crate) fn settle(&self) {
        let live = self.live();
        let r = self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        let cap = self.cap.load(Ordering::Relaxed);
        while r.saturating_add(Self::models(&live)) > cap {
            if !Self::evict_one(&live) {
                break;
            }
        }
    }

    /// What the budget holds now: reservations plus resident models.
    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        let live = self.live();
        let r = *self.reserved.lock().unwrap_or_else(|e| e.into_inner());
        r.saturating_add(Self::models(&live))
    }

    #[cfg(test)]
    pub(crate) fn set_cap(&self, cap: u64) {
        self.cap.store(cap, Ordering::Relaxed);
    }
}
