//! One memory budget for every workbench of the process (owner ruling, M6
//! T11 fix round 1): [`WORKBENCH_MEMORY_BUDGET`] covers the resident DEX
//! models of every session, the indexes kept (class, code, xref), the
//! native list and strings caches, and the builds and reads in flight.
//!
//! - **DEX models** are counted live (their weights grow as strings are
//!   read) and are the only thing evicted: least recently used first,
//!   across sessions (one clock for all). A model evicted while a request
//!   still uses it stays counted (as a reservation it carries) until the
//!   last user drops it.
//! - **Everything else reserves** its estimate before it starts. A
//!   reservation that doesn't fit evicts DEX models; if it still doesn't
//!   fit, it is refused with "Not enough memory for this: close another
//!   workbench and try again." A reservation is released when it is
//!   dropped: a build's goes with the build's job (so a build still running
//!   after Close keeps it until it really ends). A build that succeeds
//!   shrinks its reservation to what its result keeps, which then goes with
//!   the session (fix round 2).
//! - **Locks:** the budget's lock is taken before a session's DEX cache
//!   lock, never after; sessions looked at, and models evicted, are held as
//!   `Arc`s until the budget's lock is released, so whatever ends there
//!   drops (and releases its reservations) outside it.
#![deny(clippy::indexing_slicing)]

use super::code::DexFile;
use super::session::Session;
use crate::state::uerr;
use aemu_sdk::UserError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// Models evicted under the budget's lock, with any reservation a pin
/// refused: dropped only after the lock is released.
type Gone = Vec<(Arc<DexFile>, Option<Reservation>)>;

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

impl Reservation {
    /// The bytes held.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Gives back all but `bytes` (never grows).
    pub(crate) fn shrink_to(&mut self, bytes: u64) {
        if bytes >= self.bytes {
            return;
        }
        let mut r = self.budget.lock();
        *r = r.saturating_sub(self.bytes - bytes);
        self.bytes = bytes;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut r = self.budget.lock();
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
    fn lock(&self) -> MutexGuard<'_, u64> {
        self.reserved.lock().unwrap_or_else(|e| e.into_inner())
    }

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

    /// Drops the least recently used DEX model of any session from its
    /// cache: false when none is left. A model a request still uses is
    /// moved into `reserved` (`r`) and carries that reservation until its
    /// last user drops it; `gone` keeps it alive until the lock is
    /// released.
    fn evict_one(self: &Arc<Self>, live: &[Arc<Session>], r: &mut u64, gone: &mut Gone) -> bool {
        let oldest = live
            .iter()
            .filter_map(|s| super::code::oldest_of(s).map(|(row, used)| (s, row, used)))
            .min_by_key(|(_, _, used)| *used);
        let Some((s, row, _)) = oldest else {
            return false;
        };
        if let Some(file) = super::code::take_resident(s, row) {
            // Ours (taken from the cache) is one; any other is a request's.
            let refused = (Arc::strong_count(&file) > 1)
                .then(|| {
                    let bytes = file.weight();
                    *r = r.saturating_add(bytes);
                    file.pin(Reservation {
                        budget: Arc::clone(self),
                        bytes,
                    })
                    .err()
                })
                .flatten();
            gone.push((file, refused));
        }
        true
    }

    /// Keeps `file`, just taken out of a cache, counted while a request
    /// still uses it (`file` itself is one user).
    pub(super) fn pin_if_used(self: &Arc<Self>, file: &Arc<DexFile>) {
        if Arc::strong_count(file) <= 1 {
            return;
        }
        let bytes = file.weight();
        let held = {
            let mut r = self.lock();
            *r = r.saturating_add(bytes);
            Reservation {
                budget: Arc::clone(self),
                bytes,
            }
        };
        // Dropped (if the file already had one) outside the lock.
        drop(file.pin(held));
    }

    /// Reserves `bytes`, evicting DEX models as needed.
    pub(crate) fn reserve(self: &Arc<Self>, bytes: u64) -> Result<Reservation, UserError> {
        let live = self.live();
        let mut gone = Vec::new();
        let mut r = self.lock();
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
            if !self.evict_one(&live, &mut r, &mut gone) {
                return Err(no_memory());
            }
        }
    }

    /// Evicts DEX models until everything fits the budget again.
    pub(crate) fn settle(self: &Arc<Self>) {
        let live = self.live();
        let mut gone = Vec::new();
        let mut r = self.lock();
        let cap = self.cap.load(Ordering::Relaxed);
        while r.saturating_add(Self::models(&live)) > cap {
            if !self.evict_one(&live, &mut r, &mut gone) {
                break;
            }
        }
    }

    /// What the budget holds now: reservations plus resident models.
    #[cfg(test)]
    pub(crate) fn used(&self) -> u64 {
        let live = self.live();
        let r = *self.lock();
        r.saturating_add(Self::models(&live))
    }

    #[cfg(test)]
    pub(crate) fn set_cap(&self, cap: u64) {
        self.cap.store(cap, Ordering::Relaxed);
    }
}
