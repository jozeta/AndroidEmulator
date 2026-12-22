//! Which app opened a proxied connection, on a Research device (root). The
//! answer is inferred, never certain: every package it sets is a best-effort
//! label.
//!
//! A redirected app's connections (M7 F21) never come here: they reach its
//! uid's own transparent listener, whose internal connection to the
//! device's listener the engine knows by its local port and never reports
//! as an accept. The engine names their app with certainty
//! (`AppSource::Redirect`), and the store never lets an inferred label
//! replace that one.
//!
//! The proxy only sees the emulator's side of a connection (slirp makes a
//! new one to the host's loopback), so the device's own socket is found by
//! time. When the proxy accepts a connection on a listener port, the
//! device's TCP tables are read (as root, at most [`READS_PER_SECOND`] times
//! a second per device). The sockets to that port, at any address, are
//! noted with the time the read completed. An accept is decided once
//! [`WINDOW`] has passed after it, so every accept near it is known. The
//! window of an accept is everything on its port within [`WINDOW`] of it.
//! In that window, pairing is one-to-one:
//! - A socket seen without an owner (`TIME_WAIT`, `CLOSE`) blocks it,
//!   because that connection's app is unknown.
//! - A socket to the port at an address other than the host alias
//!   (`10.0.2.2`, also IPv4-mapped, and `fec0::2`) blocks it: slirp may send
//!   other addresses of its network to the host's loopback, or not, so it
//!   can't be placed. It never accounts for an accept, and the proof
//!   counts it as one more uid.
//! - More accepts than sockets block it, because a connection closed before
//!   the read could otherwise take another app's socket.
//! - Sockets not given out yet that belong to more than one uid block it.
//! - A blind span overlapping the window blocks it. The view is blind while
//!   it is incomplete:
//!   - a connection the engine closed over its budget or couldn't report,
//!     or an accept the core's queue dropped: each marks the device's
//!     `aemu_proxy::BlindSince` slot at once, which is taken right before
//!     every round of decisions (after the reads);
//!   - an accept over [`MAX_PENDING`];
//!   - a read that was skipped, failed or cut;
//!   - sockets that couldn't be noted;
//!   - the first read of the mapper or of a new run.
//!
//!   It stays blind until the next complete read.
//! - An accept decided more than [`SETTLE_SLACK`] after its window gets
//!   nothing from these rules (reads may have come and gone unseen); the
//!   proof below can still name it, since each read's clues are kept with
//!   when that read completed.
//! - A device app whose real server's port equals the listener's port
//!   (its connection to that server is a row to the port at another
//!   address) blocks its neighbours' windows the same way: it fails toward
//!   `unknown`, never toward a wrong app.
//!
//! What a waiting accept may need (two windows before the oldest) is kept.
//!
//! Otherwise the accept gets the uid of the oldest socket not given out yet.
//!
//! The ownerless rule blocks a whole burst for one short connection, so an
//! open connection can also be proven without it. When it is decided, the proxy
//! is asked whether the device's side of it is still open with nothing from
//! it waiting (`ProxyEngine::device_side_open`: no byte, FIN or reset has
//! reached the proxy's socket). If so, the device sent no FIN and no reset
//! before [`CLOSE_LAG`] ago (the emulator passes them on within it), so at
//! every complete read that started after the accept and completed by then,
//! its socket was there: owned (its app still had it), in a state before its
//! own close (not `TIME_WAIT`), first seen at most [`WINDOW`] before the
//! accept. When every such socket in such a read has one uid (and no row
//! left out as older has another: a key can pass to a new socket between
//! reads), the socket's uid is that one. All of this holds only for an
//! accept that came from this device's guest. A host process or another
//! emulator can use the listener too, so each accept is tied to the device
//! when it is taken: the connection's other end (`client` to `local`) is
//! looked up among the sockets of the device's emulator process
//! (`aemu_platform::net::loopback_peer_owned_by`; slirp's host side belongs
//! to that process, and the guest has no other way to the host's
//! loopback). Found: the accept is the guest's, and the proof stands on its
//! own. Not found while the proxy's side is still open (so the connection
//! was there for the whole look): it came from somewhere else, and it is
//! `unknown` whatever the rules say. When that can't be told (no pid, an
//! error, or a connection that ended first), the proof also needs the
//! window's count and no blind span: every accept in the window must have
//! a device socket there. Ownerless sockets don't block it. A read of a new
//! run (a snapshot load or a reboot) proves nothing for an accept from an
//! earlier run, neither the first read of that run nor any later one: each
//! accept keeps the run it was taken in (the device's generation as the
//! accept arrived, even when no read has succeeded yet). The generation
//! moves only once the snapshot load has returned, so an accept or a read
//! in the moment between the restore and that bump still carries the old
//! run; that gap is not closed here. Reads that disagree (or
//! show no such socket) make it `unknown`, as does a window rule naming
//! another uid. A connection that ended first is never proven: a socket
//! already closed shows no owner, and another app's short connection looks
//! the same.
//!
//! Sockets are known by their ports and peer; a row with another inode on
//! the same ports is a new socket (first seen then), while an owned socket
//! that goes to `TIME_WAIT` (inode 0) stays the one first seen.
//!
//! Anything blocked is `unknown`; it is never a guess between apps. The uid
//! names a package from `pm list packages -U`, cached per device and read
//! again on a miss at most every [`TABLE_EVERY`].
//!
//! Play Store devices (no root) are never read: their connections are
//! `unknown` at once. Package names are device output: stored as plain text,
//! cut by the store.

use aemu_adb::GuestSocket;
use aemu_proxy::{AcceptEvent, FlowStore};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How far apart an accept and the first sight of its device socket may be;
/// also how long an accept waits before it is decided.
pub const WINDOW: Duration = Duration::from_secs(2);
/// Reads of the device's TCP tables per device and second, at most.
pub const READS_PER_SECOND: usize = 4;
/// The package table is read again on a miss at most this often.
pub const TABLE_EVERY: Duration = Duration::from_secs(5);
/// The label of a connection whose app isn't known.
pub const UNKNOWN: &str = "unknown";
/// The most device sockets, and the most accepts, remembered.
const MAX_SEEN: usize = 10_000;
/// The most accepts waiting to be decided (more are `unknown` at once).
const MAX_PENDING: usize = 4096;
/// An accept decided later than this after its window is `unknown`.
const SETTLE_SLACK: Duration = Duration::from_secs(1);
/// How long the device's close or reset of a connection may take to reach
/// the proxy's side of it (through the emulator's network). An assumption,
/// not a measurement: slirp normally passes it on within milliseconds, and
/// it runs in the emulator's main loop, which also serves the adb reads, so
/// a stall there delays the reads' completion too. The live run should log
/// the lag seen.
pub const CLOSE_LAG: Duration = Duration::from_secs(1);
/// The most reads remembered for one waiting accept (see [`Clue`]).
const MAX_CLUES: usize = 8;

/// The app of one accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assignment {
    Uid(u32),
    Unknown,
}

/// A device socket to a listener port, as first seen.
#[derive(Debug, Clone)]
struct Seen {
    /// `None`: first seen without an owner (time-wait, close).
    owner: Option<u32>,
    first: Instant,
    used: bool,
    /// In the latest read.
    present: bool,
    /// The socket's inode as first seen with one (0: not yet).
    inode: u64,
    /// To the host alias (`10.0.2.2`, `fec0::2`). A row to the listener
    /// port at another address may reach the proxy too (slirp sends
    /// other addresses of its network to the host), or not: it blocks
    /// every rule, and never accounts for an accept.
    host: bool,
}

/// Pairs the accepts of one device's listener with the device sockets to it.
#[derive(Debug, Clone)]
pub struct UidCorrelator {
    ports: Vec<u16>,
    /// By local port and peer (a socket keeps its key through its states).
    seen: HashMap<(u16, SocketAddr), Seen>,
    /// Recent accepts: port and time.
    accepts: VecDeque<(u16, Instant)>,
    /// Spans in which the view was incomplete (a connection not reported,
    /// a read that failed or was cut, sockets that couldn't be noted or
    /// dated): every accept whose window overlaps one is `unknown`.
    blind: Vec<(Instant, Instant)>,
    /// A blind span that has begun and not ended yet.
    blind_open: Option<Instant>,
}

/// The most blind spans kept (the oldest are merged beyond it).
const MAX_BLIND: usize = 64;

/// The host's loopback as the guest sees it (slirp's IPv4 and IPv6 alias).
fn is_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(10, 0, 2, 2),
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 2),
    }
}

/// Kernel TCP states without the owner's uid: `TIME_WAIT`, `CLOSE`.
fn has_owner(state: u8) -> bool {
    !matches!(state, 0x06 | 0x07)
}

/// `LISTEN` is not a connection.
const LISTEN: u8 = 0x0A;

/// States a device socket can be in before its own side sent a FIN or a
/// reset: `ESTABLISHED`, `SYN_SENT`, `SYN_RECV`, `CLOSE_WAIT`. Every other
/// state (the `FIN_WAIT`s, `TIME_WAIT`, `CLOSE`, `LAST_ACK`, `CLOSING`)
/// comes only after it closed.
fn before_own_close(state: u8) -> bool {
    matches!(state, 0x01..=0x03 | 0x08)
}

/// What one complete read says about a waiting accept's own device
/// socket: the uid of every socket it can be, if they agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clue {
    /// Every socket it can be has this uid.
    One(u32),
    /// The sockets it can be have different uids.
    Several,
    /// No socket it can be (the read contradicts the proof's premises).
    Missing,
}

/// `a` and `b` at most `span` apart.
fn within(a: Instant, b: Instant, span: Duration) -> bool {
    a.max(b).duration_since(a.min(b)) <= span
}

impl UidCorrelator {
    pub fn new(listener_port: u16) -> Self {
        UidCorrelator {
            ports: vec![listener_port],
            seen: HashMap::new(),
            accepts: VecDeque::new(),
            blind: Vec::new(),
            blind_open: None,
        }
    }

    /// The listener's ports now (two while it moves to a new port). Sockets
    /// to a port no longer in the list are forgotten.
    pub fn set_ports(&mut self, ports: &[u16]) {
        if self.ports == ports {
            return;
        }
        self.ports = ports.to_vec();
        let ports = &self.ports;
        self.seen
            .retain(|(_, remote), _| ports.contains(&remote.port()));
    }

    /// One reading of the device's sockets, completed at `now`: new sockets
    /// to a listener port are noted (gone ones are forgotten by
    /// [`prune`](Self::prune)). `false` when some couldn't be noted (full).
    pub fn observe(&mut self, sockets: &[GuestSocket], now: Instant) -> bool {
        let mut present = HashSet::new();
        let mut fit = true;
        for s in sockets {
            if s.state == LISTEN || !self.ports.contains(&s.remote.port()) {
                continue;
            }
            let key = (s.local_port, s.remote);
            present.insert(key);
            let new = Seen {
                owner: has_owner(s.state).then_some(s.uid),
                first: now,
                used: false,
                present: true,
                inode: s.inode,
                host: is_host(s.remote.ip()),
            };
            if let Some(old) = self.seen.get_mut(&key) {
                // A socket keeps what it was first seen as (an owned one
                // that goes to time-wait, inode 0, is still that known
                // connection); another inode on the same ports is another
                // socket, which ended and was replaced between two reads.
                if s.inode != 0 && old.inode != s.inode {
                    *old = new;
                }
                continue;
            }
            if self.seen.len() >= MAX_SEEN {
                fit = false;
                continue;
            }
            self.seen.insert(key, new);
        }
        for (k, s) in &mut self.seen {
            s.present = present.contains(k);
        }
        fit
    }

    /// The view is incomplete from `from` on (until [`see_clearly`]).
    ///
    /// [`see_clearly`]: Self::see_clearly
    pub fn blind_from(&mut self, from: Instant) {
        self.blind_open = Some(self.blind_open.map_or(from, |o| o.min(from)));
    }

    /// A complete view at `at`: an open blind span ends there.
    pub fn see_clearly(&mut self, at: Instant) {
        if let Some(from) = self.blind_open.take() {
            self.add_blind(from, at.max(from));
        }
    }

    fn add_blind(&mut self, from: Instant, to: Instant) {
        self.blind.push((from, to));
        self.blind.sort_by_key(|&(a, _)| a);
        let mut merged: Vec<(Instant, Instant)> = Vec::with_capacity(self.blind.len());
        for (a, b) in self.blind.drain(..) {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        while merged.len() > MAX_BLIND {
            // Wider, never narrower: the two oldest become one.
            let (_, b) = merged.remove(1);
            merged[0].1 = merged[0].1.max(b);
        }
        self.blind = merged;
    }

    /// Whether the window of an accept at `at` overlaps a blind span.
    fn blind_at(&self, at: Instant) -> bool {
        let (lo, hi) = (at.checked_sub(WINDOW), at + WINDOW);
        self.blind_open.is_some_and(|o| o <= hi)
            || self
                .blind
                .iter()
                .any(|&(a, b)| a <= hi && lo.is_none_or(|lo| b >= lo))
    }

    /// What a read whose rows are `sockets` says about the device socket
    /// of a connection accepted on `port` at `at`, if that connection's
    /// device side had sent nothing when the read was taken (see
    /// [`DeviceMapper`]'s proof): such a socket is in the read, in a state
    /// [`before_own_close`], first seen at most [`WINDOW`] before the
    /// accept. A row not noted by [`observe`](Self::observe) counts.
    fn clue(&self, sockets: &[GuestSocket], port: u16, at: Instant) -> Clue {
        let since = at.checked_sub(WINDOW);
        let mut uid = None;
        // Uids of the rows left out as too old: a row's first sight is
        // only as good as its key (a socket can end and another take its
        // key between two reads), so one of another app's leaves nothing
        // proven.
        let mut older = Vec::new();
        for s in sockets {
            // Every address: a row the proof can't place makes it
            // `Several`, never left out.
            if s.remote.port() != port || !before_own_close(s.state) {
                continue;
            }
            let first = self.seen.get(&(s.local_port, s.remote)).map(|x| x.first);
            if first.zip(since).is_some_and(|(f, since)| f < since) {
                older.push(s.uid);
                continue;
            }
            match uid {
                None => uid = Some(s.uid),
                Some(u) if u != s.uid => return Clue::Several,
                Some(_) => {}
            }
        }
        match uid {
            None => Clue::Missing,
            Some(u) if older.iter().any(|&o| o != u) => Clue::Several,
            Some(u) => Clue::One(u),
        }
    }

    /// Forgets every socket seen (a new run of the device).
    pub fn forget_sockets(&mut self) {
        self.seen.clear();
    }

    /// Notes a connection accepted on `port` at `at`.
    /// When too many are remembered it can't be counted: the view is
    /// blind from `at`.
    pub fn accept(&mut self, port: u16, at: Instant) {
        if self.accepts.len() >= MAX_SEEN {
            self.blind_from(at);
            return;
        }
        self.accepts.push_back((port, at));
    }

    /// The uid of the connection accepted on `port` at `at` (noted with
    /// [`accept`](Self::accept)), by the module's rules.
    /// Whether the sockets seen on `port` within [`WINDOW`] of `at` can
    /// account for every accept there (no more accepts than sockets) and no
    /// blind span overlaps that window. An accept no device socket explains
    /// (a host process or another emulator using this listener, or a
    /// connection that closed unseen) fails it.
    fn accounted(&self, port: u16, at: Instant) -> bool {
        if self.blind_at(at) {
            return false;
        }
        let accepts = self
            .accepts
            .iter()
            .filter(|&&(p, t)| p == port && within(t, at, WINDOW))
            .count()
            .max(1);
        let sockets = self
            .seen
            .iter()
            .filter(|((_, remote), s)| {
                s.host && remote.port() == port && within(s.first, at, WINDOW)
            })
            .count();
        accepts <= sockets
    }

    pub fn decide(&mut self, port: u16, at: Instant) -> Assignment {
        let accounted = self.accounted(port, at);
        self.decide_with(port, at, accounted)
    }

    /// [`decide`](Self::decide), with [`accounted`](Self::accounted)
    /// already known.
    fn decide_with(&mut self, port: u16, at: Instant, accounted: bool) -> Assignment {
        if !accounted {
            return Assignment::Unknown;
        }
        let window: Vec<&mut Seen> = self
            .seen
            .iter_mut()
            .filter(|((_, remote), s)| remote.port() == port && within(s.first, at, WINDOW))
            .map(|(_, s)| s)
            .collect();
        // A connection whose app is unknown, or one that can't be placed
        // (another address): any pairing could be someone else's.
        if window.iter().any(|s| s.owner.is_none() || !s.host) {
            return Assignment::Unknown;
        }
        let mut free = window.into_iter().filter(|s| !s.used);
        let Some(mut oldest) = free.next() else {
            return Assignment::Unknown;
        };
        let uid = oldest.owner;
        for s in free {
            if s.owner != uid {
                return Assignment::Unknown;
            }
            if s.first < oldest.first {
                oldest = s;
            }
        }
        oldest.used = true;
        uid.map_or(Assignment::Unknown, Assignment::Uid)
    }

    /// Forgets what no accept from `keep_from` on can need.
    /// Sockets still open are kept; gone ones, accepts and blind spans
    /// from before `keep_from` go.
    pub fn prune(&mut self, keep_from: Instant) {
        self.accepts.retain(|&(_, t)| t >= keep_from);
        self.seen.retain(|_, s| s.present || s.first >= keep_from);
        self.blind.retain(|&(_, b)| b >= keep_from);
    }

    /// Notes and decides at once an accept on the first listener port.
    pub fn assign(&mut self, accepted_at: Instant) -> Assignment {
        let port = self.ports.first().copied().unwrap_or(0);
        self.accept(port, accepted_at);
        self.decide(port, accepted_at)
    }
}

/// The package of `uid`: its name, `uid <n> (shared)` when several
/// packages share it, `unknown` when none has it.
pub fn package_for(uid: u32, table: &[(String, u32)]) -> String {
    let mut names = table.iter().filter(|(_, u)| *u == uid).map(|(n, _)| n);
    match (names.next(), names.next()) {
        (None, _) => UNKNOWN.to_owned(),
        (Some(name), None) => name.clone(),
        (Some(_), Some(_)) => format!("uid {uid} (shared)"),
    }
}

/// At most [`READS_PER_SECOND`] reads in any second.
#[derive(Debug, Default)]
pub(crate) struct ReadGate {
    reads: VecDeque<Instant>,
}

impl ReadGate {
    const SPAN: Duration = Duration::from_secs(1);

    /// `None` when a read may happen at `now`, else when it may.
    pub(crate) fn next_at(&self, now: Instant) -> Option<Instant> {
        if self.reads.len() < READS_PER_SECOND {
            return None;
        }
        let free = *self.reads.front()? + Self::SPAN;
        (free > now).then_some(free)
    }

    /// Takes a read at `now` if one may happen.
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        while self.reads.front().is_some_and(|&r| r + Self::SPAN <= now) {
            self.reads.pop_front();
        }
        if self.reads.len() >= READS_PER_SECOND {
            return false;
        }
        self.reads.push_back(now);
        true
    }
}

/// What the mapper asks of one device.
pub(crate) trait Guest {
    /// A Research device (root): only these are read.
    fn research(&self) -> bool;
    /// The device's listener ports now.
    fn ports(&self) -> Vec<u16>;
    /// The time now (a read is stamped with it once it completed).
    fn now(&self) -> Instant;
    /// Takes the device's slot of connections nobody was told about
    /// (`aemu_proxy::BlindSince`): since when, if any.
    fn take_blind(&mut self) -> Option<Instant>;
    /// The device's sockets and its run (a new run forgets what was seen).
    fn sockets(
        &mut self,
    ) -> impl Future<Output = Result<(u64, Vec<GuestSocket>, bool), String>> + Send;
    /// The device's packages with their uids.
    fn packages(&mut self) -> impl Future<Output = Result<Vec<(String, u32)>, String>> + Send;
    /// Whether the device's side of accepted connection `conn` is open with
    /// nothing from it waiting at the proxy now (no byte, close or reset).
    fn device_side_open(&self, conn: u64) -> bool;
    /// The device's run when accepted connection `conn` was taken (its
    /// generation as the accept arrived), if known.
    fn accept_run(&self, conn: u64) -> Option<u64>;
    /// For each accept: whether its other end (`client` to `local`) is a
    /// socket of the device's emulator process now (`None`: can't tell).
    /// Never on the proxy's path: the mapper waits for it.
    fn owned_by_device(
        &mut self,
        events: &[AcceptEvent],
    ) -> impl Future<Output = Vec<Option<bool>>> + Send;
}

/// Whether an accept came from the device's guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tie {
    /// Its other end was the device's emulator's.
    Device,
    /// Not the emulator's, looked up while the connection was open.
    Foreign,
    /// Can't tell.
    Unsure,
}

/// An accept waiting to be decided.
#[derive(Debug, Clone)]
struct Pending {
    conn: u64,
    port: u16,
    at: Instant,
    /// What each complete read since the accept said about its socket,
    /// with when that read completed (at most [`MAX_CLUES`]).
    clues: Vec<(Instant, Clue)>,
    tie: Tie,
    /// The device's run when it was accepted ([`Guest::accept_run`]; when
    /// that isn't known, the run read last, and before any read the first
    /// read's). Only reads of that run give it clues: a later run's tables
    /// can't hold its socket.
    run: Option<u64>,
}

/// What the proof says about one accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// Nothing proven; the window rules decide.
    None,
    /// Its socket has this uid.
    Uid(u32),
    /// The reads contradict the premises: `unknown`.
    Broken,
}

/// The mapping state of one device.
#[derive(Debug)]
pub(crate) struct DeviceMapper {
    corr: UidCorrelator,
    gate: ReadGate,
    run: Option<u64>,
    table: Vec<(String, u32)>,
    table_at: Option<Instant>,
    pending: Vec<Pending>,
    /// When the latest complete read finished.
    last_complete: Option<Instant>,
    /// When the mapper was made: its first read can't date what it shows.
    created: Instant,
}

impl DeviceMapper {
    pub(crate) fn new() -> Self {
        DeviceMapper {
            corr: UidCorrelator::new(0),
            gate: ReadGate::default(),
            run: None,
            table: Vec::new(),
            table_at: None,
            pending: Vec::new(),
            last_complete: None,
            created: Instant::now(),
        }
    }

    /// When the next read may happen (`None`: now).
    pub(crate) fn next_read(&self, now: Instant) -> Option<Instant> {
        self.gate.next_at(now)
    }

    /// Test helper: this run of the device was read completely at `at`.
    #[cfg(test)]
    fn prime(&mut self, run: u64, at: Instant) {
        self.run = Some(run);
        self.last_complete = Some(at);
    }

    /// When the oldest waiting accept is due to be decided.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.pending.iter().map(|p| p.at + WINDOW).min()
    }

    /// Takes new accepts: on a Play Store device they are `unknown` at once
    /// (returned); on a Research device they wait to be decided and the
    /// device is read (when the gate allows).
    pub(crate) async fn accept(
        &mut self,
        guest: &mut impl Guest,
        events: &[AcceptEvent],
        now: Instant,
    ) -> Vec<(u64, String)> {
        let unknown = |e: &AcceptEvent| (e.conn, UNKNOWN.to_owned());
        if !guest.research() {
            return events.iter().map(unknown).collect();
        }
        let owned = guest.owned_by_device(events).await;
        let mut out = Vec::new();
        for (i, e) in events.iter().enumerate() {
            self.corr.accept(e.port, e.at);
            if self.pending.len() >= MAX_PENDING {
                self.corr.blind_from(e.at);
                out.push(unknown(e));
                continue;
            }
            // Asked after the look: still open now, it was open throughout.
            let tie = match owned.get(i).copied().flatten() {
                Some(true) => Tie::Device,
                Some(false) if guest.device_side_open(e.conn) => Tie::Foreign,
                _ => Tie::Unsure,
            };
            self.pending.push(Pending {
                conn: e.conn,
                port: e.port,
                at: e.at,
                clues: Vec::new(),
                tie,
                run: guest.accept_run(e.conn).or(self.run),
            });
        }
        if !events.is_empty() {
            self.refresh_sockets(guest, now).await;
        }
        out
    }

    /// One read of the device's sockets, if the gate allows it at `now`,
    /// stamped with the time it completed (it may wait for the device's
    /// operation lock). The listener's ports are taken after the read.
    ///
    /// A skipped, failed or incomplete read, or sockets that couldn't be
    /// noted, make the view blind until the next complete read; the first
    /// read of a new run can't date what it shows either.
    async fn refresh_sockets(&mut self, guest: &mut impl Guest, now: Instant) {
        if !self.gate.take(now) {
            self.corr.blind_from(now);
            return;
        }
        // Every accept noted so far came before the device was read.
        let start = guest.now();
        let (run, sockets, complete) = match guest.sockets().await {
            Ok(read) => read,
            Err(why) => {
                tracing::debug!("device sockets not read: {why}");
                self.corr.blind_from(now);
                return;
            }
        };
        let done = guest.now();
        let new_run = self.run.is_some_and(|old| old != run);
        match self.run {
            // The first read: its sockets may be older than anything known.
            None => self.corr.blind_from(self.created.min(now)),
            Some(_) if new_run => {
                // Another run of the device: nothing seen holds, and no
                // waiting accept's socket can be in this one or any later
                // read of it (each keeps its own run).
                self.corr.forget_sockets();
                self.corr
                    .blind_from(self.last_complete.unwrap_or(now).min(now));
                self.table.clear();
                self.table_at = None;
                for p in &mut self.pending {
                    p.clues.clear();
                }
            }
            Some(_) => {}
        }
        self.run = Some(run);
        for p in &mut self.pending {
            p.run.get_or_insert(run);
        }
        self.corr.set_ports(&guest.ports());
        let fit = self.corr.observe(&sockets, done);
        if complete && fit {
            self.corr.see_clearly(done);
            self.last_complete = Some(done);
            if !new_run {
                for p in &mut self.pending {
                    if p.run == Some(run) && p.at <= start && p.clues.len() < MAX_CLUES {
                        p.clues.push((done, self.corr.clue(&sockets, p.port, p.at)));
                    }
                }
            }
        } else {
            self.corr.blind_from(now);
        }
    }

    /// What the reads since `p` was accepted prove about its socket, asked
    /// at `now`. Only reads that completed at least [`CLOSE_LAG`] before
    /// `now` count, and only while the device's side of the connection is
    /// open with nothing from it waiting: then it had sent no FIN and no
    /// reset when those reads were taken.
    fn proof(guest: &impl Guest, p: &Pending, now: Instant) -> Proof {
        let mut clues = p
            .clues
            .iter()
            .filter(|(done, _)| *done + CLOSE_LAG <= now)
            .map(|&(_, c)| c)
            .peekable();
        if clues.peek().is_none() || !guest.device_side_open(p.conn) {
            return Proof::None;
        }
        let mut proof = Proof::None;
        for clue in clues {
            proof = match (clue, proof) {
                (Clue::Missing, _) => return Proof::Broken,
                (Clue::Several, p) => p,
                (Clue::One(u), Proof::None) => Proof::Uid(u),
                (Clue::One(u), Proof::Uid(v)) if u == v => Proof::Uid(u),
                (Clue::One(_), _) => return Proof::Broken,
            };
        }
        proof
    }

    /// Decides the accepts whose window has passed at `now`, oldest first.
    pub(crate) async fn settle(
        &mut self,
        guest: &mut impl Guest,
        now: Instant,
    ) -> Vec<(u64, String)> {
        // Connections nobody was told about (closed over the budget, or an
        // event dropped), up to this moment: after every read of this
        // pass, right before the decisions, so none slips in between. The
        // span stays open until the next complete read.
        if let Some(from) = guest.take_blind() {
            self.corr.blind_from(from.min(now));
        }
        let (mut due, rest): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| p.at + WINDOW <= now);
        self.pending = rest;
        due.sort_by_key(|p| p.at);
        let mut out = Vec::with_capacity(due.len());
        for p in due {
            // Decided late, reads may have come and gone unseen.
            let late = now > p.at + WINDOW + SETTLE_SLACK;
            // Without the tie, the proof needs the window's count too: it
            // can't tell an accept that never came from the device.
            let accounted = self.corr.accounted(p.port, p.at);
            // The window rules always run (a foreign accept's included), so
            // what they give out stays as it was; the proof names what they
            // can't, never against them.
            let window = match self.corr.decide_with(p.port, p.at, accounted) {
                Assignment::Uid(uid) if !late => Some(uid),
                _ => None,
            };
            let uid = match (p.tie, Self::proof(guest, &p, now), window) {
                (Tie::Foreign, _, _) | (_, Proof::Broken, _) => None,
                (_, Proof::Uid(u), Some(w)) if u != w => None,
                (Tie::Device, Proof::Uid(u), _) => Some(u),
                (Tie::Unsure, Proof::Uid(u), _) if accounted => Some(u),
                (_, Proof::Uid(_) | Proof::None, w) => w,
            };
            let pkg = match uid {
                Some(uid) => self.package(guest, uid, now).await,
                None => UNKNOWN.to_owned(),
            };
            out.push((p.conn, pkg));
        }
        // Keep what the oldest waiting accept can still need.
        let oldest = self
            .pending
            .iter()
            .map(|p| p.at)
            .min()
            .unwrap_or(now)
            .min(now);
        if let Some(keep_from) = oldest.checked_sub(2 * WINDOW) {
            self.corr.prune(keep_from);
        }
        out
    }

    /// The package of `uid`, reading the table again on a miss (at most
    /// every [`TABLE_EVERY`]).
    async fn package(&mut self, guest: &mut impl Guest, uid: u32, now: Instant) -> String {
        let known = self.table.iter().any(|(_, u)| *u == uid);
        let stale = self
            .table_at
            .is_none_or(|at| now.saturating_duration_since(at) >= TABLE_EVERY);
        if !known && stale {
            self.table_at = Some(now);
            match guest.packages().await {
                Ok(table) => self.table = table,
                Err(why) => tracing::debug!("device packages not read: {why}"),
            }
        }
        package_for(uid, &self.table)
    }
}

/// Takes `events` (may be none), decides what is due at `now` and names
/// each decided connection's app in `store`.
pub(crate) async fn map_accepts(
    mapper: &mut DeviceMapper,
    guest: &mut impl Guest,
    store: &FlowStore,
    device: &str,
    events: &[AcceptEvent],
    now: Instant,
) {
    let mut labels = mapper.accept(guest, events, now).await;
    labels.extend(mapper.settle(guest, now).await);
    for (conn, pkg) in labels {
        store.set_package_for_conn(device, conn, pkg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{NewFlow, Protocol, StoreLimits, Transport};

    const PORT: u16 = 41138;

    fn sock(local_port: u16, remote: &str, uid: u32) -> GuestSocket {
        GuestSocket {
            local_port,
            remote: remote.parse().unwrap(),
            uid,
            state: 1,
            inode: 100_000 + u64::from(local_port),
        }
    }

    fn to_proxy(local_port: u16, uid: u32) -> GuestSocket {
        sock(local_port, &format!("10.0.2.2:{PORT}"), uid)
    }

    fn time_wait(local_port: u16) -> GuestSocket {
        GuestSocket {
            state: 6,
            inode: 0,
            ..to_proxy(local_port, 0)
        }
    }

    fn ms(t: Instant, n: u64) -> Instant {
        t + Duration::from_millis(n)
    }

    #[test]
    fn only_sockets_to_the_listener_port_count() {
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        let mut other_port = to_proxy(50001, 10191);
        other_port.remote.set_port(PORT + 1);
        let mut listen = to_proxy(50003, 10193);
        listen.state = LISTEN;
        // Another port and a listening socket are left out.
        c.observe(&[other_port, listen, to_proxy(50002, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10190));
        // A row to the listener port at another address can't be placed:
        // it blocks the window, and alone it accounts for no accept.
        for at in ["10.0.2.3", "8.8.8.8"] {
            let elsewhere = sock(50005, &format!("{at}:{PORT}"), 10190);
            let mut c = UidCorrelator::new(PORT);
            c.observe(&[to_proxy(50002, 10190), elsewhere], t);
            assert_eq!(c.assign(t), Assignment::Unknown, "{at}");
            let mut c = UidCorrelator::new(PORT);
            c.observe(&[elsewhere], t);
            assert_eq!(c.assign(t), Assignment::Unknown, "{at} alone");
        }
        // The listener through IPv4 and through the IPv6 host alias.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50010, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10190));
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[sock(50011, &format!("[fec0::2]:{PORT}"), 10196)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10196));
    }

    #[test]
    fn oldest_unassigned_within_2s_is_assigned() {
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50000, 10190)], t);
        c.observe(
            &[to_proxy(50000, 10190), to_proxy(50001, 10190)],
            ms(t, 500),
        );
        // Both are the same app: the oldest goes first.
        assert_eq!(c.assign(ms(t, 600)), Assignment::Uid(10190));
        assert_eq!(c.assign(ms(t, 700)), Assignment::Uid(10190));
        // A third accept: more accepts than sockets.
        assert_eq!(c.assign(ms(t, 800)), Assignment::Unknown);
        // Seen 1.9 s before the accept: still within the window.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50002, 10200)], t);
        assert_eq!(c.assign(ms(t, 1900)), Assignment::Uid(10200));
        // Seen after the accept (the read follows it).
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50003, 10201)], ms(t, 1500));
        assert_eq!(c.assign(t), Assignment::Uid(10201));
    }

    #[test]
    fn differing_uids_give_unknown() {
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50000, 10190), to_proxy(50001, 10191)], t);
        assert_eq!(c.assign(t), Assignment::Unknown);
        // Nothing was given out on a guess.
        assert_eq!(c.assign(t), Assignment::Unknown);
        // A socket that went away still counts within the window.
        c.observe(&[to_proxy(50000, 10190)], ms(t, 100));
        assert_eq!(c.assign(ms(t, 100)), Assignment::Unknown);
    }

    #[test]
    fn stale_sockets_are_not_reused() {
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50000, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10190));
        // Given out once: never again, though it is still open.
        c.observe(&[to_proxy(50000, 10190)], ms(t, 100));
        assert_eq!(c.assign(ms(t, 100)), Assignment::Unknown);
        // A socket first seen long before the accept is not it.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50001, 10191)], t);
        c.observe(&[to_proxy(50001, 10191)], ms(t, 3000));
        assert_eq!(c.assign(ms(t, 3000)), Assignment::Unknown);
        // A socket that closed is forgotten once no accept can count it,
        // and a new one on the same local port is new.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50002, 10192)], t);
        c.observe(&[], ms(t, 4500));
        c.prune(ms(t, 4500) - 2 * WINDOW);
        c.observe(&[to_proxy(50002, 10192)], ms(t, 5000));
        assert_eq!(c.assign(ms(t, 5000)), Assignment::Uid(10192));
    }

    #[test]
    fn a_socket_on_a_reused_key_is_a_new_socket() {
        // Notes' socket on local port 50000 is seen and given out; between
        // reads it ends and chat's new socket takes the same ports (another
        // inode). It is a new socket, first seen now, not given out yet.
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50000, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10190));
        let reused = GuestSocket {
            inode: 777,
            ..to_proxy(50000, 10191)
        };
        c.observe(&[reused], ms(t, 3000));
        assert_eq!(c.assign(ms(t, 3000)), Assignment::Uid(10191));
        // The same socket going to TIME_WAIT (inode 0) stays the one seen.
        c.observe(&[time_wait(50000)], ms(t, 3500));
        assert_eq!(c.assign(ms(t, 3500)), Assignment::Unknown);
    }

    #[test]
    fn a_moved_listener_matches_the_exact_port() {
        let t = Instant::now();
        let new = PORT + 7;
        let mut c = UidCorrelator::new(PORT);
        // While it moves, both ports are read, each matched on its own.
        c.set_ports(&[PORT, new]);
        c.observe(
            &[
                to_proxy(50000, 10191),
                sock(50001, &format!("10.0.2.2:{new}"), 10192),
            ],
            t,
        );
        c.accept(new, t);
        assert_eq!(c.decide(new, t), Assignment::Uid(10192));
        c.accept(PORT, t);
        assert_eq!(c.decide(PORT, t), Assignment::Uid(10191));
        // After the move the old port's sockets are forgotten.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50002, 10191)], t);
        c.set_ports(&[new]);
        c.accept(PORT, t);
        assert_eq!(c.decide(PORT, t), Assignment::Unknown);
    }

    #[test]
    fn a_closed_hostile_socket_launders_nothing() {
        // The hostile app's connection was accepted, then closed before the
        // read; a victim app connects in the same window.
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.accept(PORT, t);
        c.accept(PORT, ms(t, 300));
        c.observe(&[to_proxy(50000, 10190)], ms(t, 400));
        assert_eq!(c.decide(PORT, t), Assignment::Unknown);
        assert_eq!(c.decide(PORT, ms(t, 300)), Assignment::Unknown);
    }

    #[test]
    fn a_time_wait_socket_blocks_assignment() {
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[time_wait(50000), to_proxy(50001, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Unknown);
        // One that was seen with its owner first is that known connection.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50002, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10190));
        c.observe(&[time_wait(50002), to_proxy(50003, 10190)], ms(t, 500));
        assert_eq!(c.assign(ms(t, 500)), Assignment::Uid(10190));
    }

    #[test]
    fn shared_uid_is_labelled() {
        let table = aemu_adb::parse_packages_with_uid(aemu_testkit::fixtures::PM_LIST_PACKAGES_U);
        assert_eq!(package_for(10190, &table), "com.example.notes");
        assert_eq!(package_for(1000, &table), "uid 1000 (shared)");
        // An app installed for a second user, by its second uid.
        assert_eq!(package_for(1010200, &table), "com.example.chat");
        assert_eq!(package_for(4242, &table), "unknown");
        assert_eq!(package_for(0, &[]), "unknown");
    }

    /// A fake device: its sockets and packages, and what was read. Its
    /// clock moves by `read_takes` with each socket read.
    struct FakeGuest {
        research: bool,
        ports: Vec<u16>,
        run: u64,
        sockets: Vec<GuestSocket>,
        table: Vec<(String, u32)>,
        socket_reads: usize,
        table_reads: usize,
        clock: Instant,
        read_takes: Duration,
        /// The device's slot of missed connections (see `BlindSince`).
        blind: Option<Instant>,
        /// The read fails, or is cut (a cap hit).
        fail: bool,
        complete: bool,
        /// Connections whose device side is open now (none by default).
        open: HashSet<u64>,
        /// What the emulator's sockets say of each connection (can't tell
        /// by default).
        owned: HashMap<u64, bool>,
    }

    impl FakeGuest {
        fn research(sockets: Vec<GuestSocket>, clock: Instant) -> Self {
            FakeGuest {
                research: true,
                ports: vec![PORT],
                run: 1,
                sockets,
                table: vec![("com.example.notes".into(), 10190)],
                socket_reads: 0,
                table_reads: 0,
                clock,
                read_takes: Duration::ZERO,
                blind: None,
                fail: false,
                complete: true,
                open: HashSet::new(),
                owned: HashMap::new(),
            }
        }
    }

    impl Guest for FakeGuest {
        fn research(&self) -> bool {
            self.research
        }
        fn ports(&self) -> Vec<u16> {
            self.ports.clone()
        }
        fn now(&self) -> Instant {
            self.clock
        }
        fn take_blind(&mut self) -> Option<Instant> {
            self.blind.take()
        }
        async fn sockets(&mut self) -> Result<(u64, Vec<GuestSocket>, bool), String> {
            assert!(self.research, "a Play Store device is never read");
            self.socket_reads += 1;
            self.clock += self.read_takes;
            if self.fail {
                return Err("adb failed".into());
            }
            Ok((self.run, self.sockets.clone(), self.complete))
        }
        async fn packages(&mut self) -> Result<Vec<(String, u32)>, String> {
            assert!(self.research, "a Play Store device is never read");
            self.table_reads += 1;
            Ok(self.table.clone())
        }
        fn device_side_open(&self, conn: u64) -> bool {
            self.open.contains(&conn)
        }
        /// The fake's run when the accept is taken.
        fn accept_run(&self, _conn: u64) -> Option<u64> {
            Some(self.run)
        }
        async fn owned_by_device(&mut self, events: &[AcceptEvent]) -> Vec<Option<bool>> {
            events
                .iter()
                .map(|e| self.owned.get(&e.conn).copied())
                .collect()
        }
    }

    fn accept(conn: u64, at: Instant) -> AcceptEvent {
        AcceptEvent {
            device: "Phone".into(),
            conn,
            client: SocketAddr::from(([127, 0, 0, 1], 50000)),
            port: PORT,
            local: SocketAddr::from(([127, 0, 0, 1], PORT)),
            at,
        }
    }

    /// A mapper that has read this run of the device long before `t`.
    fn mapper(t: Instant) -> DeviceMapper {
        let mut m = DeviceMapper::new();
        m.prime(1, t.checked_sub(Duration::from_secs(10)).unwrap_or(t));
        m
    }

    /// Takes `events` at `at`, then decides them once their window passed.
    fn run(
        rt: &tokio::runtime::Runtime,
        m: &mut DeviceMapper,
        g: &mut FakeGuest,
        events: &[AcceptEvent],
        at: Instant,
    ) -> Vec<(u64, String)> {
        g.clock = g.clock.max(at);
        let mut out = rt.block_on(m.accept(g, events, at));
        out.extend(rt.block_on(m.settle(g, at + WINDOW)));
        out
    }

    #[test]
    fn the_single_app_case_still_assigns() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // The first read of the run can't date what it shows.
        let mut g = FakeGuest::research(vec![to_proxy(49999, 10190)], t);
        let mut m = DeviceMapper::new();
        let early = t - Duration::from_secs(5);
        g.clock = early;
        assert_eq!(
            run(&rt, &mut m, &mut g, &[accept(9, early)], early),
            [(9, "unknown".into())]
        );
        // Steady reads after it: named.
        g.sockets = vec![to_proxy(50000, 10190)];
        g.clock = t;
        // Not decided before its window has passed.
        assert!(rt.block_on(m.accept(&mut g, &[accept(1, t)], t)).is_empty());
        assert_eq!(m.next_deadline(), Some(t + WINDOW));
        assert!(rt.block_on(m.settle(&mut g, ms(t, 1999))).is_empty());
        assert_eq!(
            rt.block_on(m.settle(&mut g, t + WINDOW)),
            [(1, "com.example.notes".to_owned())]
        );
        assert_eq!(m.next_deadline(), None);
    }

    #[test]
    fn a_redirected_connection_keeps_its_certain_app() {
        // A connection a redirect named (its transparent listener's uid,
        // D21.8) is never relabelled by the time-based mapping, even if an
        // accept for it ever reached the mapper.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = FlowStore::new(dir.path().join("flows"), StoreLimits::default());
        store.set_redirect_package_for_conn("Phone", 1, "com.redirected".into());
        let id = store.begin(
            NewFlow {
                started: time::OffsetDateTime::now_utc(),
                device: "Phone".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "a.test".into(),
                path: "/".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_proxy::Origin::Device,
            },
            Vec::new(),
        );
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = mapper(t);
        rt.block_on(map_accepts(
            &mut m,
            &mut g,
            &store,
            "Phone",
            &[accept(1, t)],
            t,
        ));
        g.clock = t + WINDOW;
        rt.block_on(map_accepts(
            &mut m,
            &mut g,
            &store,
            "Phone",
            &[],
            t + WINDOW,
        ));
        let s = store.detail(id).unwrap().summary;
        assert_eq!(
            (s.package.as_deref(), s.app_source),
            (Some("com.redirected"), aemu_proxy::AppSource::Redirect)
        );
        assert_eq!(
            store.conn_package("Phone", 1).as_deref(),
            Some("com.redirected")
        );
    }

    #[test]
    fn a_hostile_accept_alone_in_its_batch_launders_nothing() {
        // The hostile accept comes alone; the read already shows the
        // victim's socket, whose accept comes in the next batch.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = mapper(t);
        assert!(rt.block_on(m.accept(&mut g, &[accept(1, t)], t)).is_empty());
        let later = ms(t, 300);
        g.clock = later;
        assert!(
            rt.block_on(m.accept(&mut g, &[accept(2, later)], later))
                .is_empty()
        );
        let mut out = rt.block_on(m.settle(&mut g, ms(t, 2300)));
        out.sort();
        assert_eq!(out, [(1, "unknown".into()), (2, "unknown".into())]);
    }

    #[test]
    fn a_read_after_a_long_wait_is_stamped_when_it_completed() {
        // The read waits 5 s for the device's operation lock; meanwhile the
        // accepted connection closed and a later app connected.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        g.read_takes = Duration::from_secs(5);
        let mut m = mapper(t);
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn reads_are_rate_limited_to_4_per_second() {
        let t = Instant::now();
        let mut gate = ReadGate::default();
        let taken = (0..20).filter(|n| gate.take(ms(t, n * 50))).count();
        assert_eq!(taken, 4, "20 tries in one second");
        assert_eq!(gate.next_at(ms(t, 950)), Some(ms(t, 1000)));
        assert_eq!(gate.next_at(ms(t, 1000)), None);
        assert!(gate.take(ms(t, 1000)));

        // Through the mapper: 20 accepts in a second, 4 reads.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![], t);
        let mut m = mapper(t);
        for n in 0..20u64 {
            let now = ms(t, n * 50);
            g.clock = now;
            g.sockets.push(to_proxy(50000 + n as u16, 10190));
            rt.block_on(m.accept(&mut g, &[accept(n, now)], now));
        }
        assert_eq!(g.socket_reads, 4);
        assert_eq!(m.next_read(ms(t, 999)), Some(ms(t, 1000)));
    }

    #[test]
    fn play_store_never_reads_and_says_unknown() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        g.research = false;
        let mut m = mapper(t);
        let labels = rt.block_on(m.accept(&mut g, &[accept(1, t), accept(2, t)], t));
        assert_eq!(labels, [(1, "unknown".into()), (2, "unknown".into())]);
        assert_eq!((g.socket_reads, g.table_reads), (0, 0));
        // Nothing waits, and the gate never holds it back.
        assert_eq!(m.next_deadline(), None);
        assert_eq!(m.next_read(t), None);
    }

    #[test]
    fn a_new_run_or_a_miss_reads_the_table_again() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10300)], t);
        let mut m = mapper(t);
        // A miss reads the table (once for the first lookup).
        let l = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(l, [(1, "unknown".into())]);
        assert_eq!(g.table_reads, 1);
        // Another miss within 5 s: not read again.
        g.sockets = vec![to_proxy(50001, 10300)];
        run(&rt, &mut m, &mut g, &[accept(2, ms(t, 3000))], ms(t, 3000));
        assert_eq!(g.table_reads, 1);
        // After 5 s it is, and the new app is found.
        g.table.push(("com.example.new".into(), 10300));
        g.sockets = vec![to_proxy(50002, 10300)];
        let l = run(&rt, &mut m, &mut g, &[accept(3, ms(t, 8000))], ms(t, 8000));
        assert_eq!(l, [(3, "com.example.new".into())]);
        assert_eq!(g.table_reads, 2);
        // A new run of the device forgets the sockets it saw; its first read
        // can't tell when they were opened, so that window is unknown.
        g.run = 2;
        let l = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(4, ms(t, 11_000))],
            ms(t, 11_000),
        );
        assert_eq!(l, [(4, "unknown".into())]);
        // Later it is named again.
        g.sockets = vec![to_proxy(50003, 10300)];
        let l = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(5, ms(t, 15_000))],
            ms(t, 15_000),
        );
        assert_eq!(l, [(5, "com.example.new".into())]);
    }

    #[test]
    fn a_budget_closed_victim_socket_launders_nothing() {
        // The hostile app holds the listener's budget full, so the victim's
        // connection is closed with no event (its socket is still open on
        // the device); then one hostile accept, whose socket closed at once.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut victim = to_proxy(50000, 10190);
        victim.state = 8; // CLOSE_WAIT: still owned.
        let mut g = FakeGuest::research(vec![victim], t);
        let mut m = mapper(t);
        // The engine marked the device's slot when it closed the victim's.
        g.blind = Some(t - Duration::from_secs(3));
        assert_eq!(
            run(&rt, &mut m, &mut g, &[accept(1, t)], t),
            [(1, "unknown".into())]
        );
    }

    #[test]
    fn a_miss_with_no_later_accept_gives_unknown() {
        // Read, then a connection is closed over the budget; no accept
        // follows, the waiting one settles on its deadline.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = mapper(t);
        assert!(rt.block_on(m.accept(&mut g, &[accept(1, t)], t)).is_empty());
        g.blind = Some(ms(t, 500));
        assert_eq!(
            rt.block_on(m.settle(&mut g, t + WINDOW)),
            [(1, "unknown".into())]
        );
    }

    #[test]
    fn a_drop_between_read_and_settle_gives_unknown() {
        // The read is done; then an event is dropped (a full queue) before
        // the waiting accept is decided, in the same pass.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = mapper(t);
        assert!(rt.block_on(m.accept(&mut g, &[accept(1, t)], t)).is_empty());
        g.blind = Some(ms(t, 1900));
        assert_eq!(
            rt.block_on(m.settle(&mut g, t + WINDOW)),
            [(1, "unknown".into())]
        );
        // The span lasts until the next complete read (at 5 s)...
        g.sockets = vec![to_proxy(50001, 10190)];
        g.clock = ms(t, 5000);
        let l = run(&rt, &mut m, &mut g, &[accept(2, ms(t, 5000))], ms(t, 5000));
        assert_eq!(l, [(2, "unknown".into())]);
        // ...and the slot was taken: a later accept is named again.
        g.sockets = vec![to_proxy(50002, 10190)];
        g.clock = ms(t, 8000);
        let l = run(&rt, &mut m, &mut g, &[accept(3, ms(t, 8000))], ms(t, 8000));
        assert_eq!(l, [(3, "com.example.notes".into())]);
    }

    #[test]
    fn the_first_read_of_a_run_gives_unknown() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // An app's socket left from before the mapper knew the run.
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = DeviceMapper::new();
        assert_eq!(
            run(&rt, &mut m, &mut g, &[accept(1, t)], t),
            [(1, "unknown".into())]
        );
    }

    #[test]
    fn a_full_pending_queue_gives_unknown() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let n = MAX_PENDING as u64 + 1;
        let sockets = (0..n).map(|i| to_proxy(20000 + i as u16, 10190)).collect();
        let mut g = FakeGuest::research(sockets, t);
        let mut m = mapper(t);
        let events: Vec<_> = (0..n).map(|i| accept(i, t)).collect();
        let now_unknown = rt.block_on(m.accept(&mut g, &events, t));
        assert_eq!(now_unknown, [(n - 1, "unknown".into())]);
        let out = rt.block_on(m.settle(&mut g, t + WINDOW));
        assert_eq!(out.len(), MAX_PENDING);
        assert!(out.iter().all(|(_, p)| p == "unknown"));
    }

    #[test]
    fn a_failed_or_incomplete_read_gives_unknown_for_its_span() {
        for failure in ["failed", "incomplete"] {
            let t = Instant::now();
            let rt = tokio::runtime::Runtime::new().unwrap();
            let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
            match failure {
                "failed" => g.fail = true,
                _ => g.complete = false,
            }
            let mut m = mapper(t);
            let l = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
            assert_eq!(l, [(1, "unknown".into())], "{failure}");
            // The next complete read ends the span; what it shows can't
            // be dated, so its own window is unknown too.
            (g.fail, g.complete) = (false, true);
            g.sockets.push(to_proxy(50001, 10190));
            let l = run(&rt, &mut m, &mut g, &[accept(2, ms(t, 5000))], ms(t, 5000));
            assert_eq!(l, [(2, "unknown".into())], "{failure}");
            // After that, accepts are named again.
            g.sockets.push(to_proxy(50002, 10190));
            let l = run(&rt, &mut m, &mut g, &[accept(3, ms(t, 8000))], ms(t, 8000));
            assert_eq!(l, [(3, "com.example.notes".into())], "{failure}");
        }
    }

    #[test]
    fn a_late_settle_gives_unknown() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = mapper(t);
        rt.block_on(m.accept(&mut g, &[accept(1, t)], t));
        let late = t + WINDOW + SETTLE_SLACK + Duration::from_millis(1);
        assert_eq!(rt.block_on(m.settle(&mut g, late)), [(1, "unknown".into())]);
    }

    #[test]
    fn pruning_keeps_what_a_pending_accept_needs() {
        let t = Instant::now();
        let mut c = UidCorrelator::new(PORT);
        c.accept(PORT, t);
        c.observe(&[to_proxy(50000, 10190)], t);
        // Much later: the socket is gone and a newer accept came.
        c.observe(&[], ms(t, 5000));
        c.accept(PORT, ms(t, 6000));
        // The accept at t still waits: everything from 2 windows before it
        // is kept.
        c.prune(t - 2 * WINDOW);
        assert_eq!(c.decide(PORT, t), Assignment::Uid(10190));
        // Once nothing waits for it, it goes.
        let mut c2 = c.clone();
        c2.prune(ms(t, 6000) - 2 * WINDOW);
        c2.accept(PORT, ms(t, 100));
        assert_eq!(c2.decide(PORT, ms(t, 100)), Assignment::Unknown);
    }

    /// The listener's port in the recorded Chrome run.
    const RUN_PORT: u16 = 49200;
    const CHROME: u32 = 10173;

    /// A device row to the recorded run's listener: `TIME_WAIT` rows carry
    /// uid 0, as the kernel prints them.
    fn run_row(local_port: u16, state: u8) -> GuestSocket {
        GuestSocket {
            local_port,
            remote: SocketAddr::from(([10, 0, 2, 2], RUN_PORT)),
            uid: if state == 6 { 0 } else { CHROME },
            state,
            inode: if state == 6 { 0 } else { u64::from(local_port) },
        }
    }

    /// A device whose reads are scripted: each read returns the next rows
    /// and moves the clock to when that read completed.
    struct ReplayGuest {
        clock: Instant,
        reads: VecDeque<(Instant, Vec<GuestSocket>)>,
        table: Vec<(String, u32)>,
        /// Connections that ended before they settled.
        ended: Vec<u64>,
        /// Every accept was found among the emulator's sockets.
        tied: bool,
    }

    impl Guest for ReplayGuest {
        fn research(&self) -> bool {
            true
        }
        fn ports(&self) -> Vec<u16> {
            vec![RUN_PORT]
        }
        fn now(&self) -> Instant {
            self.clock
        }
        fn take_blind(&mut self) -> Option<Instant> {
            None
        }
        async fn sockets(&mut self) -> Result<(u64, Vec<GuestSocket>, bool), String> {
            let (done, rows) = self.reads.pop_front().expect("a scripted read");
            self.clock = done;
            Ok((3, rows, true))
        }
        async fn packages(&mut self) -> Result<Vec<(String, u32)>, String> {
            Ok(self.table.clone())
        }
        fn device_side_open(&self, conn: u64) -> bool {
            !self.ended.contains(&conn)
        }
        fn accept_run(&self, _conn: u64) -> Option<u64> {
            Some(3)
        }
        async fn owned_by_device(&mut self, events: &[AcceptEvent]) -> Vec<Option<bool>> {
            vec![self.tied.then_some(true); events.len()]
        }
    }

    /// The recorded run (2026-12-18, Chrome on a Research device, the
    /// `UIDDBG` log): 17 accepts in 12 batches, each batch followed by one
    /// complete read (start = the batch's time), every accept settled on
    /// its deadline. Times are ms from the mapper's start. `ended` are the
    /// connections whose device side had closed by the time they settled.
    /// Returns each connection's label.
    fn replay_recorded_run(ended: &[u64], tied: bool) -> std::collections::BTreeMap<u64, String> {
        let t = Instant::now();
        let at = |n: u64| ms(t, n);
        // Rows of each read, as logged (`st=06 uid=0` is TIME_WAIT).
        let mut rows: Vec<GuestSocket> = vec![run_row(59286, 1)];
        let mut reads = Vec::new();
        let mut read = |done: u64, add: &[(u16, u8)]| {
            rows.extend(add.iter().map(|&(p, s)| run_row(p, s)));
            reads.push((at(done), rows.clone()));
        };
        read(23, &[]);
        read(842, &[(59300, 1)]);
        read(993, &[(59310, 6)]);
        read(1278, &[(59314, 1)]);
        read(1302, &[(59318, 1)]);
        read(1850, &[(59340, 1), (59346, 1), (59360, 1), (59344, 1)]);
        read(2489, &[(59368, 1)]);
        read(2574, &[(59384, 1)]);
        read(6746, &[(54816, 6), (54804, 1)]);
        read(6770, &[]);
        read(12391, &[(54820, 6)]);
        read(12447, &[(54836, 6)]);
        /// Connections accepted in one batch: (conn, accepted at).
        type Batch = &'static [(u64, u64)];
        // (batch time, its accepts)
        let batches: [(u64, Batch); 12] = [
            (0, &[(1, 0)]),
            (822, &[(2, 822)]),
            (969, &[(3, 969)]),
            (1248, &[(4, 1248)]),
            (1279, &[(5, 1278)]),
            (
                1824,
                &[
                    (6, 1280),
                    (7, 1287),
                    (8, 1471),
                    (9, 1508),
                    (10, 1540),
                    (11, 1647),
                ],
            ),
            (2468, &[(12, 2468)]),
            (2553, &[(13, 2553)]),
            (6660, &[(14, 6660)]),
            (6746, &[(15, 6734)]),
            (12369, &[(16, 12369)]),
            (12422, &[(17, 12422)]),
        ];
        let mut g = ReplayGuest {
            clock: t,
            reads: reads.into(),
            table: vec![("com.android.chrome".into(), CHROME)],
            ended: ended.to_vec(),
            tied,
        };
        let mut steps: Vec<(u64, Option<Batch>)> =
            batches.iter().map(|&(now, b)| (now, Some(b))).collect();
        steps.extend(
            batches
                .iter()
                .flat_map(|(_, b)| b.iter())
                .map(|&(_, a)| (a + WINDOW.as_millis() as u64, None)),
        );
        steps.sort_by_key(|&(when, batch)| (when, batch.is_none()));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut m = DeviceMapper::new();
        let mut out = std::collections::BTreeMap::new();
        for (when, batch) in steps {
            let now = at(when);
            let mut labels = Vec::new();
            if let Some(batch) = batch {
                g.clock = now;
                let events: Vec<_> = batch
                    .iter()
                    .map(|&(conn, a)| AcceptEvent {
                        port: RUN_PORT,
                        ..accept(conn, at(a))
                    })
                    .collect();
                labels.extend(rt.block_on(m.accept(&mut g, &events, now)));
            }
            labels.extend(rt.block_on(m.settle(&mut g, now)));
            for (conn, pkg) in labels {
                assert!(out.insert(conn, pkg).is_none(), "conn {conn} settled twice");
            }
        }
        assert!(g.reads.is_empty(), "every scripted read was taken");
        out
    }

    /// The connections the replay names, with their labels checked.
    fn named(out: &std::collections::BTreeMap<u64, String>) -> Vec<u64> {
        assert_eq!(out.len(), 17);
        out.iter()
            .filter(|(_, p)| *p != UNKNOWN)
            .inspect(|(c, p)| assert_eq!(*p, "com.android.chrome", "conn {c}"))
            .map(|(c, _)| *c)
            .collect()
    }

    #[test]
    fn the_recorded_chrome_run_names_what_can_be_proven() {
        // Which connections ended isn't in the log. Each socket first seen
        // in TIME_WAIT is one that ended: 59310 (conn 3), 54816 (conn 15,
        // accepted between the read's start and its end), 54820 (16) and
        // 54836 (17). The batch of conns 6 to 11 brought 4 new sockets for
        // 6 accepts: 2 of them ended unseen (taken as 6 and 7). So this is
        // a regression lock on a guessed history, not evidence of live
        // behaviour.
        //
        // A proof also needs its window's count (every accept there must
        // have a socket, or it could be a host process or another emulator):
        // conns 1 to 11 overlap the first read's blind span, and the two
        // that ended unseen leave 12 and 13 two sockets short. Only 14, an
        // open connection beside 15's TIME_WAIT socket, is named.
        let out = replay_recorded_run(&[3, 6, 7, 15, 16, 17], false);
        assert_eq!(named(&out), [14]);
    }

    #[test]
    fn the_recorded_run_names_nothing_that_ended() {
        // Every connection ended before it settled: no proof, and the old
        // rules give unknown, as before.
        let all: Vec<u64> = (1..=17).collect();
        assert_eq!(named(&replay_recorded_run(&all, false)), Vec::<u64>::new());
        assert_eq!(named(&replay_recorded_run(&all, true)), Vec::<u64>::new());
    }

    /// A device with notes (10190) and chat (10191), connections `open`.
    fn two_apps(sockets: Vec<GuestSocket>, t: Instant, open: &[u64]) -> FakeGuest {
        let mut g = FakeGuest::research(sockets, t);
        g.table.push(("com.example.chat".into(), 10191));
        g.open = open.iter().copied().collect();
        g
    }

    fn sorted(mut v: Vec<(u64, String)>) -> Vec<(u64, String)> {
        v.sort();
        v
    }

    #[test]
    fn an_open_connection_is_named_beside_a_short_one_of_its_app() {
        // The common case: the app's open connection (1) and one of its
        // short ones (2), already in TIME_WAIT at the read.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190), time_wait(50001)], t, &[1]);
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(1, t), accept(2, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(
            sorted(out),
            [(1, "com.example.notes".into()), (2, "unknown".into())]
        );
    }

    #[test]
    fn two_apps_open_at_once_name_neither() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let sockets = vec![to_proxy(50000, 10190), to_proxy(50001, 10191)];
        let mut g = two_apps(sockets, t, &[1, 2]);
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(1, t), accept(2, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(sorted(out), [(1, "unknown".into()), (2, "unknown".into())]);
    }

    #[test]
    fn apps_taking_turns_are_proven_only_when_alone() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[1, 2, 3]);
        let mut m = mapper(t);
        // Notes alone.
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "com.example.notes".into())]);
        // Chat 2.5 s later: notes' socket is older than any socket of this
        // accept can be.
        g.sockets.push(to_proxy(50001, 10191));
        let at = ms(t, 2500);
        let out = run(&rt, &mut m, &mut g, &[accept(2, at)], at);
        assert_eq!(out, [(2, "com.example.chat".into())]);
        // Notes again 100 ms after chat, beside a short connection (so the
        // window rules can't pair it): chat's socket could be this one.
        g.sockets.push(to_proxy(50002, 10190));
        g.sockets.push(time_wait(50003));
        let at = ms(t, 2600);
        let out = run(&rt, &mut m, &mut g, &[accept(3, at)], at);
        assert_eq!(out, [(3, "unknown".into())]);
    }

    #[test]
    fn a_reset_connection_beside_an_open_one_launders_nothing() {
        // The hostile app's connection (1) was reset before the read: its
        // socket is gone and its device side is closed. The victim's (2)
        // is open, but two accepts with one socket can't be told apart from
        // an accept that never came from the device: neither is named.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[2]);
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(1, t), accept(2, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(sorted(out), [(1, "unknown".into()), (2, "unknown".into())]);
    }

    #[test]
    fn another_apps_short_connection_stays_unknown() {
        // Chat holds an open connection (1); a short connection (2) is in
        // TIME_WAIT by the read. Its row has no owner: it may as well have
        // been notes' (not on the device's table any more), so it is never
        // given chat's uid.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10191), time_wait(50001)], t, &[1]);
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(1, t), accept(2, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(
            sorted(out),
            [(1, "com.example.chat".into()), (2, "unknown".into())]
        );
    }

    #[test]
    fn a_hostile_open_connection_is_named_as_itself_or_not_at_all() {
        // A hostile app (10191) keeps its connection (2) open beside the
        // victim's (1): both sockets are in the read, so neither is named.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let sockets = vec![to_proxy(50000, 10190), to_proxy(50001, 10191)];
        let mut g = two_apps(sockets, t, &[1, 2]);
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(2, t), accept(1, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(sorted(out), [(1, "unknown".into()), (2, "unknown".into())]);
    }

    #[test]
    fn a_read_too_close_to_the_decision_proves_nothing() {
        // A TIME_WAIT row keeps the window rules from naming it, so only
        // the proof could. Its read must have completed CLOSE_LAG before.
        for (takes, want) in [(900, "com.example.notes"), (1100, "unknown")] {
            let t = Instant::now();
            let rt = tokio::runtime::Runtime::new().unwrap();
            let mut g = two_apps(vec![to_proxy(50000, 10190), time_wait(50001)], t, &[1]);
            g.read_takes = Duration::from_millis(takes);
            let mut m = mapper(t);
            let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
            assert_eq!(out, [(1, want.into())], "read took {takes} ms");
        }
    }

    #[test]
    fn a_read_of_a_new_run_proves_nothing() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190), time_wait(50001)], t, &[1]);
        g.run = 2;
        let mut m = mapper(t);
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn a_later_read_of_a_new_run_proves_nothing_for_an_earlier_accept() {
        // Final review A I1: notes holds an idle keep-alive connection (1,
        // tied to the device, still open); a fast snapshot load replaces the
        // guest, and chat connects in a burst (2, 3). The second read of the
        // new run shows only chat's fresh socket: it says nothing about a
        // connection from before the load.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[1, 2, 3]);
        g.owned = [(1, true)].into();
        let mut m = mapper(t);
        let mut out = rt.block_on(m.accept(&mut g, &[accept(1, t)], t));
        g.run = 2;
        g.sockets = vec![to_proxy(50001, 10191)];
        for (conn, at) in [(2, ms(t, 300)), (3, ms(t, 600))] {
            g.clock = at;
            out.extend(rt.block_on(m.accept(&mut g, &[accept(conn, at)], at)));
        }
        out.extend(rt.block_on(m.settle(&mut g, t + WINDOW)));
        assert_eq!(g.socket_reads, 3);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn an_accept_keeps_its_run_when_the_first_read_fails_across_a_load() {
        // Re-review: the mapper's very first read fails, a snapshot load
        // completes, and only then is the device read. Notes' connection
        // (1, tied, open) is of the run before the load: the restored
        // tables (chat's burst, 2 and 3) must give it no clue.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[1, 2, 3]);
        g.owned = [(1, true)].into();
        g.fail = true;
        let mut m = DeviceMapper::new();
        let mut out = rt.block_on(m.accept(&mut g, &[accept(1, t)], t));
        g.fail = false;
        g.run = 2;
        g.sockets = vec![to_proxy(50001, 10191)];
        for (conn, at) in [(2, ms(t, 300)), (3, ms(t, 600))] {
            g.clock = at;
            out.extend(rt.block_on(m.accept(&mut g, &[accept(conn, at)], at)));
        }
        out.extend(rt.block_on(m.settle(&mut g, t + WINDOW)));
        assert_eq!(g.socket_reads, 3);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn a_proof_against_the_window_rule_names_nothing() {
        // Final review A M6: the read at the accept shows notes on key
        // 50000 (the proof's only counted clue). A later read, too recent to
        // count as a clue, shows chat on that key with a new inode (re-dated)
        // and a second chat socket: the window rule names chat, the proof
        // notes. They disagree, so even a tied, open connection is unknown.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[1]);
        g.owned = [(1, true)].into();
        let mut m = mapper(t);
        let mut out = rt.block_on(m.accept(&mut g, &[accept(1, t)], t));
        let later = ms(t, 1500);
        let reused = GuestSocket {
            inode: 777,
            ..to_proxy(50000, 10191)
        };
        g.sockets = vec![reused, to_proxy(50001, 10191)];
        g.clock = later;
        out.extend(rt.block_on(m.accept(&mut g, &[accept(2, later)], later)));
        out.extend(rt.block_on(m.settle(&mut g, t + WINDOW)));
        assert_eq!(g.socket_reads, 2);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn an_open_connection_missing_from_the_read_is_unknown() {
        // The premises fail (an open connection whose socket isn't there,
        // only an older one is): nothing is named.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![], t, &[1, 2]);
        let mut m = mapper(t);
        let before = ms(t, 0);
        g.sockets = vec![to_proxy(50000, 10190)];
        run(&rt, &mut m, &mut g, &[accept(1, before)], before);
        let at = ms(t, 3000);
        g.sockets.push(time_wait(50001));
        let out = run(&rt, &mut m, &mut g, &[accept(2, at)], at);
        assert_eq!(out, [(2, "unknown".into())]);
    }

    #[test]
    fn a_foreign_accept_beside_an_apps_open_socket_stays_unknown() {
        // Review C1: notes opens a connection (0, its socket fresh and
        // open); 300 ms later a host process (`curl -x 127.0.0.1:L`) or
        // another emulator's app connects to this device's listener (1). It
        // has no row on this device and keeps its connection open and
        // quiet: the read shows only notes' socket.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[0, 1]);
        let mut m = mapper(t);
        let mut out = rt.block_on(m.accept(&mut g, &[accept(0, t)], t));
        let at = ms(t, 300);
        g.clock = at;
        out.extend(rt.block_on(m.accept(&mut g, &[accept(1, at)], at)));
        out.extend(rt.block_on(m.settle(&mut g, at + WINDOW)));
        assert_eq!(sorted(out), [(0, "unknown".into()), (1, "unknown".into())]);
    }

    #[test]
    fn a_reused_socket_key_hides_nothing() {
        // Review C2: the hostile app (10191) connects from local port 50000
        // (accept 1, seen at t), resets it between reads, binds 50000 again
        // and connects (accept 2 at t + 3 s), keeping it open; the victim
        // (notes) connects at the same moment (accept 3). The kept first
        // sight of 50000 must not let the victim's row stand alone.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10191)], t, &[2, 3]);
        let mut m = mapper(t);
        run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        let at = ms(t, 3000);
        let rebound = GuestSocket {
            inode: 777,
            ..to_proxy(50000, 10191)
        };
        g.sockets = vec![rebound, to_proxy(50001, 10190)];
        let out = run(&rt, &mut m, &mut g, &[accept(2, at), accept(3, at)], at);
        assert_eq!(sorted(out), [(2, "unknown".into()), (3, "unknown".into())]);
    }

    #[test]
    fn a_row_at_another_address_accounts_for_no_untied_accept() {
        // Can't tell the tie, the accept is open, and the only row to the
        // listener port names 10.0.2.9: it may be another connection
        // entirely, so the proof has no count to stand on.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let elsewhere = sock(50001, &format!("10.0.2.9:{PORT}"), 10191);
        let mut g = two_apps(vec![elsewhere], t, &[1]);
        let mut m = mapper(t);
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn a_connection_through_another_host_alias_launders_nothing() {
        // Re-review 2, Important 1: slirp may send a guest connection to
        // any address of its network (10.0.2.9) to the host's loopback, so
        // the hostile app's (1) reaches the proxy from the emulator and is
        // tied, while its row names 10.0.2.9. The victim (notes) holds an
        // open socket to 10.0.2.2 (0). Neither may be named.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let hostile = sock(50001, &format!("10.0.2.9:{PORT}"), 10191);
        let mut g = two_apps(vec![to_proxy(50000, 10190), hostile], t, &[0, 1]);
        g.owned = [(0, true), (1, true)].into();
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(0, t), accept(1, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(sorted(out), [(0, "unknown".into()), (1, "unknown".into())]);
    }

    #[test]
    fn a_row_to_the_listener_port_anywhere_blocks_the_window_rules() {
        // Can't tell the tie: the window rules alone. One accept, notes'
        // socket to the host alias, and another app's row to the listener
        // port at another address: it could be the accepted one.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let other = sock(50001, &format!("10.0.2.9:{PORT}"), 10191);
        let mut g = two_apps(vec![to_proxy(50000, 10190), other], t, &[]);
        let mut m = mapper(t);
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn the_recorded_run_tied_to_the_emulator_names_its_open_connections() {
        // The same guessed history, with every accept found among the
        // emulator's sockets: a tied accept's proof needs no window count
        // and no blind span, so the first read's blind span and the two
        // accepts that ended unseen no longer block the open connections.
        // What ended (3, 6, 7, 15, 16, 17) is still unknown.
        let out = replay_recorded_run(&[3, 6, 7, 15, 16, 17], true);
        assert_eq!(named(&out), [1, 2, 4, 5, 8, 9, 10, 11, 12, 13, 14]);
    }

    #[test]
    fn a_foreign_accept_found_nowhere_on_the_emulator_stays_unknown() {
        // Review C1 with the tie: notes' accept (0) is one of the emulator's
        // connections; the host process's (1) is not, and stays open and
        // quiet. Notes is proven without the count; the other is unknown.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = two_apps(vec![to_proxy(50000, 10190)], t, &[0, 1]);
        g.owned = [(0, true), (1, false)].into();
        let mut m = mapper(t);
        let mut out = rt.block_on(m.accept(&mut g, &[accept(0, t)], t));
        let at = ms(t, 300);
        g.clock = at;
        out.extend(rt.block_on(m.accept(&mut g, &[accept(1, at)], at)));
        out.extend(rt.block_on(m.settle(&mut g, at + WINDOW)));
        assert_eq!(
            sorted(out),
            [(0, "com.example.notes".into()), (1, "unknown".into())]
        );
    }

    #[test]
    fn an_accept_not_from_the_emulator_is_unknown_whatever_the_window_says() {
        // One socket, one accept: the window rules alone would name notes.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        g.open = [1].into();
        g.owned = [(1, false)].into();
        let mut m = mapper(t);
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "unknown".into())]);
    }

    #[test]
    fn a_connection_not_found_after_it_ended_keeps_the_window_rules() {
        // Not found, but the connection had ended (its socket may have gone
        // before the look): can't tell, so the window rules decide.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        g.owned = [(1, false)].into();
        let mut m = mapper(t);
        let out = run(&rt, &mut m, &mut g, &[accept(1, t)], t);
        assert_eq!(out, [(1, "com.example.notes".into())]);
    }

    #[test]
    fn two_apps_open_at_once_name_neither_even_when_tied() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let sockets = vec![to_proxy(50000, 10190), to_proxy(50001, 10191)];
        let mut g = two_apps(sockets, t, &[1, 2]);
        g.owned = [(1, true), (2, true)].into();
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(1, t), accept(2, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(sorted(out), [(1, "unknown".into()), (2, "unknown".into())]);
    }

    #[test]
    fn a_tied_connection_that_ended_is_not_proven() {
        // Tied while open, ended before it was decided: no proof, and the
        // window (an ownerless socket beside it) blocks it.
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190), time_wait(50001)], t);
        g.owned = [(1, true), (2, true)].into();
        let mut m = mapper(t);
        let out = run(
            &rt,
            &mut m,
            &mut g,
            &[accept(1, t), accept(2, ms(t, 5))],
            ms(t, 5),
        );
        assert_eq!(sorted(out), [(1, "unknown".into()), (2, "unknown".into())]);
    }

    /// The re-review's slow read: notes' connection (0) is accepted at t,
    /// and the read waits 3 s for the device's lock, so notes' socket is
    /// first seen at t + 3 s. A host `curl -x 127.0.0.1:L` (1) arrives at
    /// t + 2.5 s and stays open: its window has one accept and one socket
    /// (notes', dated late). `curl` is what the emulator's sockets say of
    /// it. Returns the label of `curl`'s connection.
    fn slow_read(curl: Option<bool>) -> String {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        g.open = [0, 1].into();
        g.owned.insert(0, true);
        if let Some(c) = curl {
            g.owned.insert(1, c);
        }
        g.read_takes = Duration::from_secs(3);
        let mut m = mapper(t);
        let mut out = rt.block_on(m.accept(&mut g, &[accept(0, t)], t));
        g.read_takes = Duration::ZERO;
        let at = ms(t, 2500);
        out.extend(rt.block_on(m.accept(&mut g, &[accept(1, at)], ms(t, 3000))));
        out.extend(rt.block_on(m.settle(&mut g, at + WINDOW)));
        let curl = out.iter().find(|(c, _)| *c == 1).expect("curl was decided");
        curl.1.clone()
    }

    #[test]
    fn a_slow_read_lets_no_foreign_accept_take_an_apps_socket() {
        assert_eq!(slow_read(Some(false)), "unknown");
        // When the owner can't be told, the count rule stays as it was,
        // and this hole with it (the re-review's Out-of-Scope 1).
        assert_eq!(slow_read(None), "com.example.notes");
    }

    #[test]
    fn accept_event_sets_package_for_the_connection() {
        let t = Instant::now();
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(tmp.path().join("flows"), StoreLimits::default());
        let flow = |conn: u64| {
            store.begin(
                NewFlow {
                    started: time::OffsetDateTime::now_utc(),
                    device: "Phone".into(),
                    conn,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: "example.com".into(),
                    path: "/".into(),
                    protocol: Some(Protocol::Http1),
                    transport: Transport::Tcp,
                    origin: aemu_proxy::Origin::Device,
                },
                vec![],
            )
        };
        let (a, b, other) = (flow(7), flow(7), flow(8));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut g = FakeGuest::research(vec![to_proxy(50000, 10190)], t);
        let mut m = mapper(t);
        let pkg = |id| store.detail(id).unwrap().summary.package;
        rt.block_on(map_accepts(
            &mut m,
            &mut g,
            &store,
            "Phone",
            &[accept(7, t)],
            t,
        ));
        assert_eq!(pkg(a), None, "decided once its window passed");
        rt.block_on(map_accepts(
            &mut m,
            &mut g,
            &store,
            "Phone",
            &[],
            t + WINDOW,
        ));
        assert_eq!(pkg(a).as_deref(), Some("com.example.notes"));
        assert_eq!(pkg(b).as_deref(), Some("com.example.notes"));
        assert_eq!(pkg(other), None);
        // A later flow on the connection gets it too.
        assert_eq!(pkg(flow(7)).as_deref(), Some("com.example.notes"));
    }
}
