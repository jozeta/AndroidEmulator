//! Pinned dials for the connections hudsucker makes itself.
//!
//! hudsucker connects a raw CONNECT tunnel with its own
//! `TcpStream::connect`, past our connector (and past an upstream proxy).
//! (WebSocket upgrades are answered by the handler itself, see `ws`.) Such
//! a request is pointed at a one-shot loopback port of ours
//! instead: the first connection to it is relayed to the addresses checked
//! for the request, in order (the next one when one fails), and the outcome
//! is kept for the flow. The port counts as one of the engine's own while it
//! is open, so no request can be sent to it. It is open only while needed:
//! until it is used, cancelled, its last handle is dropped, or the wait
//! (10 s) runs out. Whichever local client connects first is served; it only
//! ever gets a connection to an address already checked for the request.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::dest::Policy;
use crate::engine::IDLE_TIMEOUT;

/// How long one address may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a dial's port waits for hudsucker to connect.
const ACCEPT_WAIT: Duration = Duration::from_secs(10);
/// Dials open at once over the whole engine. Each holds at most three
/// descriptors (its port or accepted socket, hudsucker's socket to it, and
/// the socket to the server).
///
/// Worst case for the engine's descriptors: 256 relayed connections × 3
/// (client, relay socket, hudsucker's end) + 512 dials × 3 + 1,024 server
/// connections (`upstream::MAX_SERVER_CONNECTIONS`) = 3,328, under the
/// 10,240 soft limit the app sets at start
/// (`aemu_platform::raise_open_file_limit`). Connections made straight to
/// a listener's inner port (by a local process, or by the guest through
/// 10.0.2.2) are not in this bound: hudsucker accepts those itself.
pub(crate) const MAX_DIALS: usize = 512;
/// One listener's share of [`MAX_DIALS`].
pub(crate) const MAX_DIALS_PER_LISTENER: usize = 256;
/// After one direction of a relay ends, the other is cut once no byte has
/// moved either way for this long.
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);
/// Addresses tried per dial, and the time all attempts together may take.
const MAX_ADDRESSES: usize = 4;
const CONNECT_BUDGET: Duration = Duration::from_secs(20);

pub(crate) const UNUSED_TEXT: &str = "The proxy closed the tunnel: it wasn't used in time";
pub(crate) const CANCELLED_TEXT: &str = "The connection closed before the proxy reached the server";

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where a dial is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DialState {
    /// The port is open, nothing connected yet.
    Waiting,
    /// hudsucker connected; the server is being reached.
    Connecting,
    /// Relaying to the server.
    Relaying,
    /// Ended after relaying, or cancelled before it was used.
    Finished,
    /// No server was reached (or the port wasn't used in time).
    Failed(String),
}

/// Why a dial couldn't be opened.
#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenError {
    /// The engine-wide limit ([`MAX_DIALS`]) or the listener's share is
    /// reached.
    #[error("too many connections through the proxy at once")]
    Busy,
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Counts a live dial task, engine-wide and in its listener's share.
struct Live(Arc<AtomicUsize>, Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
        self.1.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Takes one place under `limit` in `count`, or none.
fn reserve(count: &AtomicUsize, limit: usize) -> bool {
    if count.fetch_add(1, Ordering::SeqCst) >= limit {
        count.fetch_sub(1, Ordering::SeqCst);
        false
    } else {
        true
    }
}

/// The port while it is open: dropping it removes the own-port entry first,
/// then closes the listener (so the number can't be reused while listed).
struct Port {
    listener: TcpListener,
    policy: Arc<Policy>,
    port: u16,
}

impl Drop for Port {
    fn drop(&mut self) {
        self.policy.remove_own_port(self.port);
        // `listener` closes after this returns.
    }
}

/// Cancels the dial when the last handle goes.
struct Owner(CancellationToken);

impl Drop for Owner {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// One pinned dial; clones share it, and it is cancelled when the last
/// clone is dropped.
#[derive(Clone)]
pub(crate) struct Dial {
    addr: SocketAddr,
    /// Dropped with the last clone, which cancels the dial.
    _owner: Arc<Owner>,
    state: Arc<Mutex<DialState>>,
}

impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dial")
            .field("addr", &self.addr)
            .field("state", &self.state())
            .finish()
    }
}

/// Opens dials for one engine and counts the live ones.
pub(crate) struct Dialer {
    policy: Arc<Policy>,
    live: Arc<AtomicUsize>,
    limit: AtomicUsize,
    share: AtomicUsize,
    wait_ms: AtomicU64,
    grace_ms: AtomicU64,
}

impl Dialer {
    pub fn new(policy: Arc<Policy>) -> Dialer {
        Dialer {
            policy,
            live: Arc::new(AtomicUsize::new(0)),
            limit: AtomicUsize::new(MAX_DIALS),
            share: AtomicUsize::new(MAX_DIALS_PER_LISTENER),
            wait_ms: AtomicU64::new(millis(ACCEPT_WAIT)),
            grace_ms: AtomicU64::new(millis(HALF_CLOSE_GRACE)),
        }
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// How long a dial's port waits for hudsucker (default 10 s).
    pub fn set_wait(&self, wait: Duration) {
        self.wait_ms.store(millis(wait), Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Dials open at once (default [`MAX_DIALS`]).
    pub fn set_limit(&self, limit: usize) {
        self.limit.store(limit, Ordering::SeqCst);
    }

    #[cfg(test)]
    /// The engine-wide limit and a listener's share.
    pub fn set_limits(&self, limit: usize, share: usize) {
        self.limit.store(limit, Ordering::SeqCst);
        self.share.store(share, Ordering::SeqCst);
    }

    #[cfg(test)]
    /// How long a relay keeps one direction open after the other ended
    /// (default [`HALF_CLOSE_GRACE`]).
    pub fn set_grace(&self, grace: Duration) {
        self.grace_ms.store(millis(grace), Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Dials whose task hasn't ended (their port or relay is open).
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// [`open_shared`](Self::open_shared) with a share of its own.
    #[cfg(test)]
    pub async fn open(&self, addrs: Vec<SocketAddr>) -> Result<Dial, OpenError> {
        self.open_shared(addrs, &Arc::new(AtomicUsize::new(0)))
            .await
    }

    /// Opens the one-shot port for a connection to `addrs` (already checked
    /// and in the order to try), counted in `share` (the listener's dials).
    pub async fn open_shared(
        &self,
        addrs: Vec<SocketAddr>,
        share: &Arc<AtomicUsize>,
    ) -> Result<Dial, OpenError> {
        // Reserve a place first (released by `Live` on every path).
        if !reserve(share, self.share.load(Ordering::SeqCst)) {
            return Err(OpenError::Busy);
        }
        if !reserve(&self.live, self.limit.load(Ordering::SeqCst)) {
            share.fetch_sub(1, Ordering::SeqCst);
            return Err(OpenError::Busy);
        }
        let live = Live(Arc::clone(&self.live), Arc::clone(share));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        self.policy.add_own_port(addr.port());
        let port = Port {
            listener,
            policy: Arc::clone(&self.policy),
            port: addr.port(),
        };
        let token = CancellationToken::new();
        let dial = Dial {
            addr,
            _owner: Arc::new(Owner(token.clone())),
            state: Arc::new(Mutex::new(DialState::Waiting)),
        };
        let task = Task {
            port,
            addrs,
            policy: Arc::clone(&self.policy),
            token,
            state: Arc::clone(&dial.state),
            wait: Duration::from_millis(self.wait_ms.load(Ordering::Relaxed)),
            grace: Duration::from_millis(self.grace_ms.load(Ordering::Relaxed)),
        };
        tokio::spawn(async move {
            let _live = live;
            task.run().await;
        });
        Ok(dial)
    }
}

impl Dial {
    /// Where hudsucker is sent instead of the server.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Cuts the dial while handles remain (the code drops the last handle
    /// instead).
    #[cfg(test)]
    pub fn cancel(&self) {
        self._owner.0.cancel();
    }

    pub fn state(&self) -> DialState {
        lock(&self.state).clone()
    }

    /// The task has ended (nothing of it is open any more).
    pub fn is_done(&self) -> bool {
        matches!(self.state(), DialState::Finished | DialState::Failed(_))
    }

    /// Why no server was reached, once that has happened.
    #[cfg(test)]
    pub fn failure(&self) -> Option<String> {
        match self.state() {
            DialState::Failed(text) => Some(text),
            _ => None,
        }
    }
}

/// The dial's task (it holds no `Dial`, so dropping the handles cancels it).
struct Task {
    port: Port,
    addrs: Vec<SocketAddr>,
    policy: Arc<Policy>,
    token: CancellationToken,
    state: Arc<Mutex<DialState>>,
    wait: Duration,
    grace: Duration,
}

impl Task {
    async fn run(self) {
        let accepted = tokio::select! {
            r = tokio::time::timeout(self.wait, self.port.listener.accept()) => Some(r),
            () = self.token.cancelled() => None,
        };
        let Task {
            port,
            addrs,
            policy,
            token,
            state,
            grace,
            ..
        } = self;
        drop(port);
        let set = |s: DialState| *lock(&state) = s;
        let client = match accepted {
            None => return set(DialState::Finished),
            Some(Err(_)) => {
                tracing::debug!("a pinned dial wasn't used in time");
                return set(DialState::Failed(UNUSED_TEXT.into()));
            }
            Some(Ok(Err(e))) => {
                return set(DialState::Failed(format!(
                    "The proxy could not accept the tunnel ({e})"
                )));
            }
            Some(Ok(Ok((client, _)))) => client,
        };
        set(DialState::Connecting);
        let budget = tokio::time::timeout(CONNECT_BUDGET, connect_any(&addrs, &policy, &token));
        let server = match budget.await {
            Ok(Ok(server)) => server,
            Ok(Err(text)) => {
                tracing::debug!("a pinned connection could not reach its server");
                // Recorded before the client side closes, so the flow sees it.
                return set(DialState::Failed(text));
            }
            Err(_) => {
                return set(DialState::Failed(
                    "The proxy could not reach the server (the connection timed out)".into(),
                ));
            }
        };
        set(DialState::Relaying);
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        tokio::select! {
            () = relay(client, server, grace, IDLE_TIMEOUT) => {}
            () = token.cancelled() => {}
        }
        set(DialState::Finished);
    }
}

/// Copies both ways until one direction ends; the other is then cut once
/// no byte has moved either way for `grace`. Cut too when no byte moved
/// for `idle`.
async fn relay(client: TcpStream, server: TcpStream, grace: Duration, idle: Duration) {
    let start = tokio::time::Instant::now();
    let activity = AtomicU64::new(0);
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    let up = copy_half(client_read, server_write, &activity, start);
    let down = copy_half(server_read, client_write, &activity, start);
    tokio::pin!(up, down);
    let idle_cut = idle_watch(&activity, start, idle);
    tokio::pin!(idle_cut);
    tokio::select! {
        () = &mut up => {
            tokio::select! {
                () = &mut down => {}
                () = idle_watch(&activity, start, grace) => {}
            }
        }
        () = &mut down => {
            tokio::select! {
                () = &mut up => {}
                () = idle_watch(&activity, start, grace) => {}
            }
        }
        () = &mut idle_cut => {}
    }
}

/// Copies `from` to `to` until EOF or an error, then shuts `to` down.
async fn copy_half(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    activity: &AtomicU64,
    start: tokio::time::Instant,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        activity.store(millis(start.elapsed()), Ordering::Relaxed);
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

/// Returns once no byte moved either way for `idle`.
async fn idle_watch(activity: &AtomicU64, start: tokio::time::Instant, idle: Duration) {
    loop {
        let last = start + Duration::from_millis(activity.load(Ordering::Relaxed));
        let deadline = last + idle;
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

/// The first of `addrs` (at most [`MAX_ADDRESSES`]) that accepts, each
/// checked again (the engine's own ports change) and given
/// [`CONNECT_TIMEOUT`].
async fn connect_any(
    addrs: &[SocketAddr],
    policy: &Policy,
    token: &CancellationToken,
) -> Result<TcpStream, String> {
    let mut last = String::from("no address was left to try");
    for a in addrs.iter().take(MAX_ADDRESSES) {
        if let Err(r) = policy.check_ip(a.ip(), a.port()) {
            last = r.text().to_string();
            continue;
        }
        let attempt = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a));
        let result = tokio::select! {
            r = attempt => r,
            () = token.cancelled() => return Err(CANCELLED_TEXT.into()),
        };
        match result {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "the connection timed out".into(),
        }
    }
    Err(format!("The proxy could not reach the server ({last})"))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn echo() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tcp.into_split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// A loopback address that refuses connections. Tests that bind port 0
    /// are only handed ephemeral ports (49152 and up on macOS and Windows,
    /// 32768 and up on Linux), so a port below that range can't be taken by
    /// another test while this one runs. A bound socket that never listens
    /// does not do: macOS drops the SYN instead of refusing it. The port is
    /// only used when a connect to it is refused right now.
    fn shut_addr() -> SocketAddr {
        (20_000u16..30_000)
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .find(|addr| {
                matches!(
                    std::net::TcpStream::connect_timeout(addr, Duration::from_millis(500)),
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused
                )
            })
            .expect("a refused loopback port")
    }

    #[test]
    fn the_shut_address_refuses_connections() {
        let shut = shut_addr();
        assert!(std::net::TcpStream::connect(shut).is_err());
    }

    fn loopback_policy() -> Arc<Policy> {
        let p = Policy::default();
        p.set_allow_loopback(true);
        Arc::new(p)
    }

    #[tokio::test]
    async fn relays_to_the_first_address_that_answers() {
        let policy = loopback_policy();
        let up = echo().await;
        let shut = shut_addr();
        let dial = Dialer::new(Arc::clone(&policy))
            .open(vec![shut, up])
            .await
            .unwrap();
        let mut tcp = TcpStream::connect(dial.addr()).await.unwrap();
        tcp.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        tcp.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        assert_eq!(dial.failure(), None);
    }

    #[tokio::test]
    async fn the_port_is_an_own_port_until_used_and_takes_one_connection() {
        let policy = loopback_policy();
        let up = echo().await;
        let dial = Dialer::new(Arc::clone(&policy))
            .open(vec![up])
            .await
            .unwrap();
        let port = dial.addr().port();
        assert!(policy.check_ip(dial.addr().ip(), port).is_err());
        let _first = TcpStream::connect(dial.addr()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(policy.check_ip(dial.addr().ip(), port).is_ok());
        assert!(TcpStream::connect(dial.addr()).await.is_err());
    }

    #[tokio::test]
    async fn a_failure_is_kept_and_cancel_closes_the_port() {
        let policy = loopback_policy();
        let shut = shut_addr();
        let dial = Dialer::new(Arc::clone(&policy))
            .open(vec![shut])
            .await
            .unwrap();
        let mut tcp = TcpStream::connect(dial.addr()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut buf)).await;
        let text = dial.failure().unwrap();
        assert!(text.contains("could not reach"), "{text}");

        let unused = Dialer::new(Arc::clone(&policy))
            .open(vec![shut])
            .await
            .unwrap();
        unused.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(unused.addr()).await.is_err());
        assert!(
            policy
                .check_ip(unused.addr().ip(), unused.addr().port())
                .is_ok()
        );
    }

    async fn settle(dialer: &Dialer) {
        for _ in 0..50 {
            if dialer.live() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn dropping_the_last_clone_closes_the_port() {
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        let dial = dialer.open(vec![echo().await]).await.unwrap();
        let addr = dial.addr();
        let other = dial.clone();
        drop(dial);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(dialer.live(), 1, "a clone still holds it");
        drop(other);
        settle(&dialer).await;
        assert_eq!(dialer.live(), 0);
        assert_eq!(policy.own_port_count(), 0);
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn an_unused_port_closes_after_the_wait_with_a_failure() {
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        dialer.set_wait(Duration::from_millis(100));
        let dial = dialer.open(vec![echo().await]).await.unwrap();
        settle(&dialer).await;
        assert_eq!(dialer.live(), 0);
        assert_eq!(policy.own_port_count(), 0);
        assert!(TcpStream::connect(dial.addr()).await.is_err());
        let text = dial.failure().unwrap();
        assert!(text.contains("wasn't used"), "{text}");
    }

    #[tokio::test]
    async fn the_engine_wide_limit_refuses_one_more() {
        assert_eq!(MAX_DIALS, 512);
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        dialer.set_limit(3);
        let up = echo().await;
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(dialer.open(vec![up]).await.unwrap());
        }
        assert!(dialer.open(vec![up]).await.is_err(), "the 4th of 3");
        assert_eq!(dialer.live(), 3);
        assert_eq!(policy.own_port_count(), 3);
        held.pop();
        settle_to(&dialer, 2).await;
        assert!(dialer.open(vec![up]).await.is_ok(), "room again");
    }

    async fn settle_to(dialer: &Dialer, n: usize) {
        for _ in 0..100 {
            if dialer.live() == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{} dials live, wanted {n}", dialer.live());
    }

    /// A server that accepts and then never reads, writes or closes.
    async fn silent() -> (SocketAddr, Arc<Mutex<Vec<TcpStream>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let held = Arc::new(Mutex::new(Vec::new()));
        let h = Arc::clone(&held);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                lock(&h).push(tcp);
            }
        });
        (addr, held)
    }

    #[tokio::test]
    async fn a_closed_client_side_is_cut_after_the_grace() {
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        dialer.set_grace(Duration::from_millis(100));
        let (server, _held) = silent().await;
        let dial = dialer.open(vec![server]).await.unwrap();
        let mut tcp = TcpStream::connect(dial.addr()).await.unwrap();
        tcp.write_all(b"hello").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The client is done sending; the server never answers or closes.
        tcp.shutdown().await.unwrap();
        settle_to(&dialer, 0).await;
        assert_eq!(dial.state(), DialState::Finished);
    }

    /// A server that answers slowly, a few bytes at a time, after the
    /// client has shut down its sending side.
    async fn trickler(chunks: usize, every: Duration) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut sink = Vec::new();
                    let _ = tcp.read_to_end(&mut sink).await;
                    for _ in 0..chunks {
                        tokio::time::sleep(every).await;
                        if tcp.write_all(b"x").await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_slow_answer_after_shutdown_survives_the_grace() {
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        dialer.set_grace(Duration::from_millis(300));
        // Six bytes 100 ms apart: 600 ms in all, longer than the grace, but
        // never 300 ms without a byte.
        let server = trickler(6, Duration::from_millis(100)).await;
        let dial = dialer.open(vec![server]).await.unwrap();
        let mut tcp = TcpStream::connect(dial.addr()).await.unwrap();
        tcp.write_all(b"request").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut got)).await;
        assert_eq!(got, b"xxxxxx");
    }

    #[tokio::test]
    async fn a_listener_share_refuses_before_the_engine_limit() {
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        assert_eq!(MAX_DIALS_PER_LISTENER, 256);
        dialer.set_limits(4, 2);
        let up = echo().await;
        let a = Arc::new(AtomicUsize::new(0));
        let b = Arc::new(AtomicUsize::new(0));
        let _a1 = dialer.open_shared(vec![up], &a).await.unwrap();
        let _a2 = dialer.open_shared(vec![up], &a).await.unwrap();
        assert!(dialer.open_shared(vec![up], &a).await.is_err(), "a's share");
        let _b1 = dialer.open_shared(vec![up], &b).await.unwrap();
        let _b2 = dialer.open_shared(vec![up], &b).await.unwrap();
        assert!(dialer.open_shared(vec![up], &b).await.is_err(), "b's share");
        assert_eq!(dialer.live(), 4);
        assert_eq!(a.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn at_most_four_addresses_are_tried() {
        let policy = loopback_policy();
        let dialer = Dialer::new(Arc::clone(&policy));
        let shut = shut_addr();
        let up = echo().await;
        let dial = dialer.open(vec![shut, shut, shut, shut, up]).await.unwrap();
        let mut tcp = TcpStream::connect(dial.addr()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut buf)).await;
        assert!(dial.failure().is_some(), "the 5th address was tried");
    }
}
