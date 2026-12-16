//! Pinned dials for the connections hudsucker makes itself.
//!
//! hudsucker connects a raw CONNECT tunnel and a WebSocket upgrade with its
//! own `TcpStream::connect`, past our connector (and past an upstream
//! proxy). Such a request is pointed at a one-shot loopback port of ours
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

/// How long one address may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a dial's port waits for hudsucker to connect.
const ACCEPT_WAIT: Duration = Duration::from_secs(10);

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

/// Counts a live dial task.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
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
    wait_ms: AtomicU64,
}

impl Dialer {
    pub fn new(policy: Arc<Policy>) -> Dialer {
        Dialer {
            policy,
            live: Arc::new(AtomicUsize::new(0)),
            wait_ms: AtomicU64::new(millis(ACCEPT_WAIT)),
        }
    }

    /// How long a dial's port waits for hudsucker (default 10 s).
    pub fn set_wait(&self, wait: Duration) {
        self.wait_ms.store(millis(wait), Ordering::Relaxed);
    }

    /// Dials whose task hasn't ended (their port or relay is open).
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Opens the one-shot port for a connection to `addrs` (already checked
    /// and in the order to try).
    pub async fn open(&self, addrs: Vec<SocketAddr>) -> io::Result<Dial> {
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
        self.live.fetch_add(1, Ordering::SeqCst);
        let live = Live(Arc::clone(&self.live));
        let task = Task {
            port,
            addrs,
            policy: Arc::clone(&self.policy),
            token,
            state: Arc::clone(&dial.state),
            wait: Duration::from_millis(self.wait_ms.load(Ordering::Relaxed)),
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
            ..
        } = self;
        drop(port);
        let set = |s: DialState| *lock(&state) = s;
        let mut client = match accepted {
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
        let mut server = match connect_any(&addrs, &policy, &token).await {
            Ok(server) => server,
            Err(text) => {
                tracing::debug!("a pinned connection could not reach its server");
                // Recorded before the client side closes, so the flow sees it.
                return set(DialState::Failed(text));
            }
        };
        set(DialState::Relaying);
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
            () = token.cancelled() => {}
        }
        set(DialState::Finished);
    }
}

/// The first of `addrs` that accepts, each checked again (the engine's own
/// ports change) and given [`CONNECT_TIMEOUT`].
async fn connect_any(
    addrs: &[SocketAddr],
    policy: &Policy,
    token: &CancellationToken,
) -> Result<TcpStream, String> {
    let mut last = String::from("no address was left to try");
    for a in addrs {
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

    fn loopback_policy() -> Arc<Policy> {
        let p = Policy::default();
        p.set_allow_loopback(true);
        Arc::new(p)
    }

    #[tokio::test]
    async fn relays_to_the_first_address_that_answers() {
        let policy = loopback_policy();
        let up = echo().await;
        let shut = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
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
        let shut = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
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
}
