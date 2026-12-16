//! Which app opened a proxied connection, on a Research device (root).
//!
//! The proxy only sees the emulator's side of a connection (slirp makes a
//! new one to the host's loopback), so the device's own socket is found by
//! time: when the proxy accepts a connection, the device's TCP tables are
//! read (as root, at most [`READS_PER_SECOND`] times a second per device)
//! and the sockets to its listener (`10.0.2.2:<port>`, also IPv4-mapped
//! and the IPv6 host alias `fec0::2`) are noted with when they were first
//! seen. An accept gets the uid of the oldest socket not given out yet that
//! was first seen within [`WINDOW`] of it, and only when every such socket
//! has the same uid; otherwise it is `unknown` (never a guess between two
//! apps). The uid names a package from `pm list packages -U`, cached per
//! device and read again on a miss at most every [`TABLE_EVERY`].
//!
//! Play Store devices (no root) never read anything: their connections are
//! `unknown`. Package names are device output: stored as plain text, cut
//! by the store.

use aemu_adb::GuestSocket;
use aemu_proxy::{AcceptEvent, FlowStore};
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// How far apart an accept and the first sight of its device socket may be.
pub const WINDOW: Duration = Duration::from_secs(2);
/// Reads of the device's TCP tables per device and second, at most.
pub const READS_PER_SECOND: usize = 4;
/// The package table is read again on a miss at most this often.
pub const TABLE_EVERY: Duration = Duration::from_secs(5);
/// The label of a connection whose app isn't known.
pub const UNKNOWN: &str = "unknown";
/// The most device sockets to the listener remembered.
const MAX_SEEN: usize = 10_000;

/// The app of one accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assignment {
    Uid(u32),
    Unknown,
}

/// A device socket to the listener, as first seen.
#[derive(Debug, Clone)]
struct Seen {
    socket: GuestSocket,
    first: Instant,
    used: bool,
}

/// Pairs the accepts of one device's listener with the device sockets to it.
#[derive(Debug, Clone)]
pub struct UidCorrelator {
    ports: Vec<u16>,
    seen: Vec<Seen>,
}

/// The host's loopback as the guest sees it (slirp's IPv4 and IPv6 alias).
fn is_host(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(10, 0, 2, 2),
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 2),
    }
}

/// Kernel TCP states without the owner's uid (or not a connection):
/// `TIME_WAIT`, `CLOSE`, `LISTEN`.
fn has_owner(state: u8) -> bool {
    !matches!(state, 0x06 | 0x07 | 0x0A)
}

/// `a` and `b` at most [`WINDOW`] apart.
fn near(a: Instant, b: Instant) -> bool {
    a.max(b).duration_since(a.min(b)) <= WINDOW
}

impl UidCorrelator {
    pub fn new(listener_port: u16) -> Self {
        UidCorrelator {
            ports: vec![listener_port],
            seen: Vec::new(),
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
            .retain(|s| ports.contains(&s.socket.remote.port()));
    }

    fn to_listener(&self, s: &GuestSocket) -> bool {
        has_owner(s.state) && is_host(s.remote.ip()) && self.ports.contains(&s.remote.port())
    }

    /// One reading of the device's sockets at `now`: new sockets to the
    /// listener are noted, ones that are gone are forgotten.
    pub fn observe(&mut self, sockets: &[GuestSocket], now: Instant) {
        let current: Vec<GuestSocket> = sockets
            .iter()
            .filter(|s| self.to_listener(s))
            .copied()
            .collect();
        self.seen.retain(|s| current.contains(&s.socket));
        for s in current {
            if self.seen.len() >= MAX_SEEN {
                break;
            }
            if !self.seen.iter().any(|x| x.socket == s) {
                self.seen.push(Seen {
                    socket: s,
                    first: now,
                    used: false,
                });
            }
        }
    }

    /// The uid of the connection accepted at `accepted_at`: the oldest
    /// socket not given out yet and first seen within [`WINDOW`] of it,
    /// when every such socket has the same uid.
    pub fn assign(&mut self, accepted_at: Instant) -> Assignment {
        let mut candidates = self
            .seen
            .iter_mut()
            .filter(|s| !s.used && near(s.first, accepted_at));
        let Some(mut oldest) = candidates.next() else {
            return Assignment::Unknown;
        };
        let uid = oldest.socket.uid;
        for s in candidates {
            if s.socket.uid != uid {
                return Assignment::Unknown;
            }
            if s.first < oldest.first {
                oldest = s;
            }
        }
        oldest.used = true;
        Assignment::Uid(uid)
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
    /// The device's sockets and its run (a new run forgets what was seen).
    fn sockets(&mut self) -> impl Future<Output = Result<(u64, Vec<GuestSocket>), String>> + Send;
    /// The device's packages with their uids.
    fn packages(&mut self) -> impl Future<Output = Result<Vec<(String, u32)>, String>> + Send;
}

/// The mapping state of one device.
#[derive(Debug)]
pub(crate) struct DeviceMapper {
    corr: UidCorrelator,
    gate: ReadGate,
    run: Option<u64>,
    table: Vec<(String, u32)>,
    table_at: Option<Instant>,
}

impl DeviceMapper {
    pub(crate) fn new() -> Self {
        DeviceMapper {
            corr: UidCorrelator::new(0),
            gate: ReadGate::default(),
            run: None,
            table: Vec::new(),
            table_at: None,
        }
    }

    /// One read of the device's sockets, if the gate allows it now (else
    /// what was seen before is used). The listener's ports are taken after
    /// the read (which may wait for a move of the listener to finish).
    async fn refresh_sockets(&mut self, guest: &mut impl Guest, now: Instant) {
        let read = if self.gate.take(now) {
            match guest.sockets().await {
                Ok(read) => Some(read),
                Err(why) => {
                    tracing::debug!("device sockets not read: {why}");
                    None
                }
            }
        } else {
            None
        };
        if let Some((run, _)) = &read
            && self.run != Some(*run)
        {
            // Another run of the device: nothing seen holds.
            self.run = Some(*run);
            self.corr = UidCorrelator::new(0);
            self.table.clear();
            self.table_at = None;
        }
        self.corr.set_ports(&guest.ports());
        if let Some((_, sockets)) = read {
            self.corr.observe(&sockets, now);
        }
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

    /// When the next read may happen (`None`: now).
    pub(crate) fn next_read(&self, now: Instant) -> Option<Instant> {
        self.gate.next_at(now)
    }

    /// The package of each accepted connection (`unknown` when it can't be
    /// told), oldest accept first.
    pub(crate) async fn label(
        &mut self,
        guest: &mut impl Guest,
        events: &[AcceptEvent],
        now: Instant,
    ) -> Vec<(u64, String)> {
        let mut events: Vec<&AcceptEvent> = events.iter().collect();
        events.sort_by_key(|e| e.at);
        if !guest.research() {
            return events
                .iter()
                .map(|e| (e.conn, UNKNOWN.to_owned()))
                .collect();
        }
        self.refresh_sockets(guest, now).await;
        let mut out = Vec::with_capacity(events.len());
        for e in events {
            let pkg = match self.corr.assign(e.at) {
                Assignment::Uid(uid) => self.package(guest, uid, now).await,
                Assignment::Unknown => UNKNOWN.to_owned(),
            };
            out.push((e.conn, pkg));
        }
        out
    }
}

/// Labels `events` and names each connection's app in `store`.
pub(crate) async fn map_accepts(
    mapper: &mut DeviceMapper,
    guest: &mut impl Guest,
    store: &FlowStore,
    device: &str,
    events: &[AcceptEvent],
    now: Instant,
) {
    for (conn, pkg) in mapper.label(guest, events, now).await {
        store.set_package_for_conn(device, conn, pkg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{NewFlow, Protocol, StoreLimits, Transport};
    use std::net::SocketAddr;

    const PORT: u16 = 41138;

    fn sock(local_port: u16, remote: &str, uid: u32) -> GuestSocket {
        GuestSocket {
            local_port,
            remote: remote.parse().unwrap(),
            uid,
            state: 1,
        }
    }

    fn to_proxy(local_port: u16, uid: u32) -> GuestSocket {
        sock(local_port, &format!("10.0.2.2:{PORT}"), uid)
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
        let mut time_wait = to_proxy(50002, 0);
        time_wait.state = 6;
        let mut listen = to_proxy(50003, 10193);
        listen.state = 0x0A;
        c.observe(
            &[
                other_port,
                sock(50004, &format!("10.0.2.3:{PORT}"), 10194),
                sock(50005, &format!("8.8.8.8:{PORT}"), 10195),
                time_wait,
                listen,
            ],
            t,
        );
        assert_eq!(c.assign(t), Assignment::Unknown);
        // The listener through IPv4 and through the IPv6 host alias.
        c.observe(&[to_proxy(50010, 10190)], t);
        assert_eq!(c.assign(t), Assignment::Uid(10190));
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
        // None left.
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
        // Once the other app's socket is gone, the one left is clear.
        c.observe(&[to_proxy(50000, 10190)], ms(t, 100));
        assert_eq!(c.assign(ms(t, 100)), Assignment::Uid(10190));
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
        // A socket that closed is forgotten, and a new one on the same
        // local port is new.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50002, 10192)], t);
        c.observe(&[], ms(t, 2500));
        c.observe(&[to_proxy(50002, 10192)], ms(t, 5000));
        assert_eq!(c.assign(ms(t, 5000)), Assignment::Uid(10192));
    }

    #[test]
    fn a_moved_listener_follows_the_new_port() {
        let t = Instant::now();
        let new = PORT + 7;
        let mut c = UidCorrelator::new(PORT);
        // While it moves, both ports count.
        c.set_ports(&[PORT, new]);
        c.observe(
            &[
                to_proxy(50000, 10190),
                sock(50001, &format!("10.0.2.2:{new}"), 10190),
            ],
            t,
        );
        assert_eq!(c.assign(t), Assignment::Uid(10190));
        // After the move the old port's sockets are forgotten: an accept
        // on the new port never gets an old-port socket's app.
        let mut c = UidCorrelator::new(PORT);
        c.observe(&[to_proxy(50002, 10191)], t);
        c.set_ports(&[new]);
        assert_eq!(c.assign(t), Assignment::Unknown);
        c.observe(
            &[
                to_proxy(50002, 10191),
                sock(50003, &format!("10.0.2.2:{new}"), 10192),
            ],
            ms(t, 100),
        );
        assert_eq!(c.assign(ms(t, 100)), Assignment::Uid(10192));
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

    /// A fake device: its sockets and packages, and what was read.
    struct FakeGuest {
        research: bool,
        ports: Vec<u16>,
        run: u64,
        sockets: Vec<GuestSocket>,
        table: Vec<(String, u32)>,
        socket_reads: usize,
        table_reads: usize,
    }

    impl FakeGuest {
        fn research(sockets: Vec<GuestSocket>) -> Self {
            FakeGuest {
                research: true,
                ports: vec![PORT],
                run: 1,
                sockets,
                table: vec![("com.example.notes".into(), 10190)],
                socket_reads: 0,
                table_reads: 0,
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
        async fn sockets(&mut self) -> Result<(u64, Vec<GuestSocket>), String> {
            assert!(self.research, "a Play Store device is never read");
            self.socket_reads += 1;
            Ok((self.run, self.sockets.clone()))
        }
        async fn packages(&mut self) -> Result<Vec<(String, u32)>, String> {
            assert!(self.research, "a Play Store device is never read");
            self.table_reads += 1;
            Ok(self.table.clone())
        }
    }

    fn accept(conn: u64, at: Instant) -> AcceptEvent {
        AcceptEvent {
            device: "Phone".into(),
            conn,
            client: SocketAddr::from(([127, 0, 0, 1], 50000)),
            at,
        }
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

        // Through the mapper: 20 accepts in a second, 4 reads; each accept
        // still gets its app from what was read.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut guest = FakeGuest::research(vec![to_proxy(50000, 10190)]);
        let mut mapper = DeviceMapper::new();
        let mut labels = vec![];
        for n in 0..20u64 {
            let now = ms(t, n * 50);
            guest.sockets.push(to_proxy(50001 + n as u16, 10190));
            labels.extend(rt.block_on(mapper.label(&mut guest, &[accept(n, now)], now)));
        }
        assert_eq!(guest.socket_reads, 4);
        assert_eq!(guest.table_reads, 1, "the table is cached");
        assert!(labels.iter().take(4).all(|(_, p)| p == "com.example.notes"));
        assert_eq!(mapper.next_read(ms(t, 999)), Some(ms(t, 1000)));
    }

    #[test]
    fn play_store_never_reads_and_says_unknown() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut guest = FakeGuest::research(vec![to_proxy(50000, 10190)]);
        guest.research = false;
        let mut mapper = DeviceMapper::new();
        let labels = rt.block_on(mapper.label(&mut guest, &[accept(1, t), accept(2, t)], t));
        assert_eq!(labels, [(1, "unknown".into()), (2, "unknown".into())]);
        assert_eq!((guest.socket_reads, guest.table_reads), (0, 0));
        // Never held back by the gate either.
        assert_eq!(mapper.next_read(t), None);
    }

    #[test]
    fn a_new_run_or_a_miss_reads_the_table_again() {
        let t = Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut guest = FakeGuest::research(vec![to_proxy(50000, 10300)]);
        let mut mapper = DeviceMapper::new();
        // A miss reads the table (once for the first lookup).
        let l = rt.block_on(mapper.label(&mut guest, &[accept(1, t)], t));
        assert_eq!(l, [(1, "unknown".into())]);
        assert_eq!(guest.table_reads, 1);
        // Another miss within 5 s: not read again.
        guest.sockets = vec![to_proxy(50001, 10300)];
        let now = ms(t, 1000);
        rt.block_on(mapper.label(&mut guest, &[accept(2, now)], now));
        assert_eq!(guest.table_reads, 1);
        // After 5 s it is, and the new app is found.
        guest.table.push(("com.example.new".into(), 10300));
        guest.sockets = vec![to_proxy(50002, 10300)];
        let now = ms(t, 6000);
        let l = rt.block_on(mapper.label(&mut guest, &[accept(3, now)], now));
        assert_eq!(l, [(3, "com.example.new".into())]);
        assert_eq!(guest.table_reads, 2);
        // A new run of the device forgets the sockets it saw.
        guest.run = 2;
        let now = ms(t, 6100);
        let l = rt.block_on(mapper.label(&mut guest, &[accept(4, now)], now));
        assert_eq!(
            l,
            [(4, "com.example.new".into())],
            "the same socket, seen anew"
        );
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
                },
                vec![],
            )
        };
        let (a, b, other) = (flow(7), flow(7), flow(8));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut guest = FakeGuest::research(vec![to_proxy(50000, 10190)]);
        let mut mapper = DeviceMapper::new();
        rt.block_on(map_accepts(
            &mut mapper,
            &mut guest,
            &store,
            "Phone",
            &[accept(7, t)],
            t,
        ));
        let pkg = |id| store.detail(id).unwrap().summary.package;
        assert_eq!(pkg(a).as_deref(), Some("com.example.notes"));
        assert_eq!(pkg(b).as_deref(), Some("com.example.notes"));
        assert_eq!(pkg(other), None);
        // A later flow on the connection gets it too.
        assert_eq!(pkg(flow(7)).as_deref(), Some("com.example.notes"));
    }
}
