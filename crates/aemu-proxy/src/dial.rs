//! Pinned dials for the connections hudsucker makes itself.
//!
//! hudsucker connects a raw CONNECT tunnel and a WebSocket upgrade with its
//! own `TcpStream::connect`, past our connector (and past an upstream
//! proxy). Such a request is pointed at a one-shot loopback port of ours
//! instead: the first connection to it is relayed to the addresses checked
//! for the request, in order (the next one when one fails), and a failure is
//! kept for the flow. The port counts as one of the engine's own while it
//! is open, so no request can be sent to it.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::dest::Policy;

/// How long one address may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// One pinned dial; clones share it.
#[derive(Clone)]
pub(crate) struct Dial {
    addr: SocketAddr,
    token: CancellationToken,
    failure: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dial").field("addr", &self.addr).finish()
    }
}

impl Dial {
    /// Opens the one-shot port for a connection to `addrs` (already checked
    /// and in the order to try).
    pub async fn open(addrs: Vec<SocketAddr>, policy: Arc<Policy>) -> io::Result<Dial> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        policy.add_own_port(addr.port());
        let dial = Dial {
            addr,
            token: CancellationToken::new(),
            failure: Arc::new(Mutex::new(None)),
        };
        tokio::spawn(run(listener, addrs, policy, dial.clone()));
        Ok(dial)
    }

    /// Where hudsucker is sent instead of the server.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Not needed any more (the connection was inspected or has closed):
    /// the port closes, and a relayed connection is cut.
    pub fn cancel(&self) {
        self.token.cancel();
    }

    /// Why no server could be reached, once that has happened.
    pub fn failure(&self) -> Option<String> {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn fail(&self, text: String) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(text);
    }
}

async fn run(listener: TcpListener, addrs: Vec<SocketAddr>, policy: Arc<Policy>, dial: Dial) {
    let accepted = tokio::select! {
        r = listener.accept() => r,
        () = dial.token.cancelled() => Err(io::Error::other("cancelled")),
    };
    drop(listener);
    policy.remove_own_port(dial.addr.port());
    let Ok((mut client, _)) = accepted else {
        return;
    };
    let mut server = match connect_any(&addrs, &policy, &dial.token).await {
        Ok(server) => server,
        Err(text) => {
            tracing::debug!("a pinned connection could not reach its server");
            // Recorded before the client side closes, so the flow sees it.
            dial.fail(text);
            return;
        }
    };
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
        () = dial.token.cancelled() => {}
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
            () = token.cancelled() => return Err("cancelled".into()),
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
        let dial = Dial::open(vec![shut, up], Arc::clone(&policy))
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
        let dial = Dial::open(vec![up], Arc::clone(&policy)).await.unwrap();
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
        let dial = Dial::open(vec![shut], Arc::clone(&policy)).await.unwrap();
        let mut tcp = TcpStream::connect(dial.addr()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut buf)).await;
        let text = dial.failure().unwrap();
        assert!(text.contains("could not reach"), "{text}");

        let unused = Dial::open(vec![shut], Arc::clone(&policy)).await.unwrap();
        unused.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(unused.addr()).await.is_err());
        assert!(
            policy
                .check_ip(unused.addr().ip(), unused.addr().port())
                .is_ok()
        );
    }
}
