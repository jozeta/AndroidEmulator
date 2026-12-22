//! Transparent listeners (M7 F21, spec D21.7 as amended 2026-12-22, and
//! D21.8): one pair per redirected uid of a device, a TLS one (the uid's
//! port 443) and an HTTP one (its port 80), both on 127.0.0.1.
//!
//! The device's firewall rules send one uid's connections to its own pair,
//! so the listener a connection arrives on names the uid, and its flows
//! carry the uid's packages with certainty ([`AppSource::Redirect`]).
//!
//! A redirected client speaks to the listener as if it were the server:
//! - TLS: the ClientHello is read (at most [`MAX_HELLO`]) for its server
//!   name; an internal connection to the device's normal listener sends
//!   `CONNECT <name>:443` and then relays the hello and the rest, so
//!   everything after it is the normal path (MITM, flows, Intercept,
//!   rules). No server name: a failed row says [`NO_SNI_ROW`] and the
//!   connection closes.
//! - HTTP: the request head is read (at most [`MAX_HEAD`]) for its `Host`;
//!   the internal connection carries the request as it is, and the normal
//!   listener, which knows the connection by its tag, takes each origin-form
//!   request on it as `http://<Host>:80<path>` (hudsucker serves only `GET`
//!   as HTTP inside a CONNECT tunnel, so a tunnel isn't used: plan Task 28
//!   step 1).
//!
//! The internal connection is ours: the normal listener knows it by its
//! local port (in the engine's internal ports), never reports it as an
//! accept from the emulator (so the core's app mapping never sees it), and
//! names its app from the tag. Every accepted connection is first checked
//! to come from the device's emulator process (the engine's
//! [`PeerCheck`]); anything else, or a check that can't tell, is closed.
//!
//! [`AppSource::Redirect`]: crate::AppSource::Redirect

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::engine::{EngineInner, ProxyError, Tracked, idle_watch, relay_socket};
use crate::flow::{FlowState, NewFlow, Origin, Transport};
use crate::sni::{HeadParse, HelloParse, MAX_HEAD, MAX_HELLO, client_hello_sni, request_host};

/// The failed row of a TLS connection that names no server.
pub const NO_SNI_ROW: &str = "No server name in the TLS hello; can't redirect";

/// Whether a connection from `peer` to the listener's `local` address is a
/// socket of `device`'s emulator process (`false` when that can't be told).
/// Runs on a blocking worker.
pub type PeerCheck = Arc<dyn Fn(&str, SocketAddr, SocketAddr) -> bool + Send + Sync>;

/// A started pair: its ports and its generation (a stop names it, so a late
/// stop never closes a newer pair of the same uid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransparentPair {
    pub tls: u16,
    pub http: u16,
    pub generation: u64,
}

/// Connections one pair serves at once; more are closed at accept.
pub(crate) const MAX_PAIR_CONNECTIONS: usize = 128;
/// How long a redirected client has to send its hello or request head.
const FIRST_BYTES_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the emulator ownership check and the internal connection may
/// take.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest answer to the internal CONNECT that is read.
const MAX_CONNECT_REPLY: usize = 16 * 1024;

/// Which listener of a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Tls,
    Http,
}

/// The tag of one internal connection, by its local port: the device, the
/// app label and (HTTP) the original port of its requests.
#[derive(Clone)]
pub(crate) struct HopTag {
    /// Set by the engine (tells this connection's entry from a later one
    /// on the same port).
    pub(crate) id: u64,
    pub(crate) device: String,
    pub(crate) label: String,
    pub(crate) http_port: Option<u16>,
}

impl std::fmt::Debug for HopTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopTag")
            .field("device", &format_args!("<{} bytes>", self.device.len()))
            .field("label", &format_args!("<{} bytes>", self.label.len()))
            .field("http_port", &self.http_port)
            .finish()
    }
}

/// One running pair.
pub(crate) struct Pair {
    pub(crate) generation: u64,
    pub(crate) tls: u16,
    pub(crate) http: u16,
    pub(crate) token: CancellationToken,
    pub(crate) tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Pair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pair")
            .field("generation", &self.generation)
            .field("tls", &self.tls)
            .field("http", &self.http)
            .finish()
    }
}

/// The app label of a redirected uid's flows: its package, or every package
/// of a shared uid ("shared uid: a, b"; D21.8).
pub fn redirect_label(packages: &[String]) -> String {
    match packages {
        [] => "unknown".to_owned(),
        [one] => one.clone(),
        many => format!("shared uid: {}", many.join(", ")),
    }
}

/// What every connection of a pair shares.
struct PairCtx {
    engine: Arc<EngineInner>,
    device: String,
    label: String,
    token: CancellationToken,
    active: Arc<AtomicUsize>,
}

/// Binds a pair for `device`'s uid with `packages` on two free loopback
/// ports and starts its accept loops.
pub(crate) async fn bind_pair(
    engine: &Arc<EngineInner>,
    device: &str,
    packages: &[String],
    generation: u64,
) -> Result<Pair, ProxyError> {
    let bind = || async {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| ProxyError::Bind(e.to_string()))
    };
    let tls_listener = bind().await?;
    let http_listener = bind().await?;
    let port_of = |l: &TcpListener| {
        l.local_addr()
            .map(|a| a.port())
            .map_err(|e| ProxyError::Bind(e.to_string()))
    };
    let (tls, http) = (port_of(&tls_listener)?, port_of(&http_listener)?);
    let token = CancellationToken::new();
    let ctx = Arc::new(PairCtx {
        engine: Arc::clone(engine),
        device: device.to_owned(),
        label: redirect_label(packages),
        token: token.clone(),
        active: Arc::new(AtomicUsize::new(0)),
    });
    engine.policy.add_own_port(tls);
    engine.policy.add_own_port(http);
    let tasks = vec![
        tokio::spawn(accept_loop(Arc::clone(&ctx), tls_listener, Kind::Tls)),
        tokio::spawn(accept_loop(ctx, http_listener, Kind::Http)),
    ];
    tracing::info!(tls, http, "transparent listeners started");
    Ok(Pair {
        generation,
        tls,
        http,
        token,
        tasks,
    })
}

/// Stops a pair: its accept loops end (the ports are free when this
/// returns) and its live connections are cut.
pub(crate) async fn stop_pair(engine: &EngineInner, pair: Pair) {
    pair.token.cancel();
    for t in &pair.tasks {
        t.abort();
    }
    for t in pair.tasks {
        let _ = t.await;
    }
    engine.policy.remove_own_port(pair.tls);
    engine.policy.remove_own_port(pair.http);
    tracing::info!("transparent listeners stopped");
}

/// Cuts a pair without waiting (the engine is dropped).
pub(crate) fn cut_pair(pair: &Pair) {
    pair.token.cancel();
    for t in &pair.tasks {
        t.abort();
    }
}

async fn accept_loop(ctx: Arc<PairCtx>, listener: TcpListener, kind: Kind) {
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = ctx.token.cancelled() => break,
        };
        let (client, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "a transparent listener could not accept a connection");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if ctx.active.load(Ordering::SeqCst) >= MAX_PAIR_CONNECTIONS {
            tracing::debug!("over a transparent pair's connection budget; a connection was closed");
            drop(client);
            continue;
        }
        ctx.active.fetch_add(1, Ordering::SeqCst);
        let guard = Active(Arc::clone(&ctx.active));
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            let _guard = guard;
            let token = ctx.token.clone();
            tokio::select! {
                () = serve(&ctx, kind, client, peer) => {}
                () = token.cancelled() => {}
            }
        });
    }
}

/// Counts one connection against its pair's budget.
struct Active(Arc<AtomicUsize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether `peer` to `local` is a socket of the device's emulator process.
async fn owned_by_emulator(ctx: &PairCtx, peer: SocketAddr, local: SocketAddr) -> bool {
    let Some(check) = ctx.engine.peer_check() else {
        return false;
    };
    let device = ctx.device.clone();
    let looked = tokio::task::spawn_blocking(move || check(&device, peer, local));
    matches!(
        tokio::time::timeout(STEP_TIMEOUT, looked).await,
        Ok(Ok(true))
    )
}

/// Where the first bytes say a connection goes.
enum First {
    /// The bytes read, the destination's host and the HTTP listener's port.
    Go {
        bytes: Vec<u8>,
        host: String,
        port: u16,
    },
    NoSni,
    Close,
}

/// Reads the hello or head (within its cap and time) and parses it.
async fn read_first(client: &mut TcpStream, kind: Kind, ports: (u16, u16)) -> First {
    let cap = match kind {
        Kind::Tls => MAX_HELLO,
        Kind::Http => MAX_HEAD,
    };
    let mut bytes = Vec::with_capacity(4096);
    let mut chunk = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + FIRST_BYTES_TIMEOUT;
    loop {
        // One byte past the cap is read so the parser can see it.
        let room = (cap + 1).saturating_sub(bytes.len()).min(chunk.len());
        let Some(buf) = chunk.get_mut(..room) else {
            return First::Close;
        };
        let n = match tokio::time::timeout_at(deadline, client.read(buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return First::Close,
        };
        bytes.extend_from_slice(buf.get(..n).unwrap_or_default());
        match kind {
            Kind::Tls => match client_hello_sni(&bytes) {
                HelloParse::NeedMore if bytes.len() <= cap => {}
                HelloParse::Sni(host) => {
                    return First::Go {
                        bytes,
                        host,
                        port: ports.0,
                    };
                }
                HelloParse::NoSni => return First::NoSni,
                HelloParse::NeedMore | HelloParse::Malformed => return First::Close,
            },
            Kind::Http => match request_host(&bytes) {
                HeadParse::NeedMore if bytes.len() <= cap => {}
                HeadParse::Host { host, .. } => {
                    return First::Go {
                        bytes,
                        host,
                        port: ports.1,
                    };
                }
                HeadParse::NeedMore | HeadParse::NoHost | HeadParse::Malformed => {
                    return First::Close;
                }
            },
        }
    }
}

/// Serves one redirected connection until either side closes, it idles
/// out, or the pair stops (the caller cuts it then).
async fn serve(ctx: &PairCtx, kind: Kind, mut client: TcpStream, peer: SocketAddr) {
    let Ok(local) = client.local_addr() else {
        return;
    };
    if !owned_by_emulator(ctx, peer, local).await {
        tracing::debug!("a redirected connection that isn't the emulator's was closed");
        return;
    }
    let (bytes, host, port) = match read_first(&mut client, kind, ctx.engine.dest_ports()).await {
        First::Go { bytes, host, port } => (bytes, host, port),
        First::NoSni => {
            record_no_sni(ctx);
            return;
        }
        First::Close => {
            tracing::debug!("a redirected connection sent nothing usable; closed");
            return;
        }
    };
    let Some(listener) = ctx.engine.listener_addr(&ctx.device) else {
        return;
    };
    let Ok((socket, hop_addr)) = relay_socket() else {
        return;
    };
    // Tagged before it connects, so the listener knows it at accept.
    let _tag = ctx.engine.add_internal_port(
        hop_addr.port(),
        HopTag {
            id: 0,
            device: ctx.device.clone(),
            label: ctx.label.clone(),
            http_port: (kind == Kind::Http).then_some(port),
        },
    );
    let Ok(Ok(mut hop)) = tokio::time::timeout(STEP_TIMEOUT, socket.connect(listener)).await else {
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = hop.set_nodelay(true);
    if kind == Kind::Tls {
        match connect_through(&mut hop, &host, port).await {
            Some(rest) if rest.is_empty() => {}
            Some(rest) => {
                if client.write_all(&rest).await.is_err() {
                    return;
                }
            }
            // Refused: the normal listener recorded why.
            None => return,
        }
    }
    if hop.write_all(&bytes).await.is_err() {
        return;
    }
    drop(bytes);
    let activity = Arc::new(AtomicU64::new(0));
    let start = tokio::time::Instant::now();
    let mut hop = Tracked {
        io: hop,
        activity: Arc::clone(&activity),
        start,
    };
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut client, &mut hop) => {}
        () = idle_watch(&activity, start) => {}
    }
}

/// Sends `CONNECT <host>:<port>` on the internal connection and reads the
/// answer's head; any bytes after it (`None` unless the answer is 200).
async fn connect_through(hop: &mut TcpStream, host: &str, port: u16) -> Option<Vec<u8>> {
    let head = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    hop.write_all(head.as_bytes()).await.ok()?;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + FIRST_BYTES_TIMEOUT;
    let end = loop {
        let n = match tokio::time::timeout_at(deadline, hop.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return None,
        };
        reply.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if let Some(i) = reply.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if reply.len() > MAX_CONNECT_REPLY {
            return None;
        }
    };
    let ok = reply.starts_with(b"HTTP/1.1 200") || reply.starts_with(b"HTTP/1.0 200");
    ok.then(|| reply.get(end..).unwrap_or_default().to_vec())
}

/// The failed row of a hello without a server name, named for the uid.
fn record_no_sni(ctx: &PairCtx) {
    tracing::debug!("a redirected TLS connection named no server; closed");
    let engine = &ctx.engine;
    let conn = engine.next_conn.fetch_add(1, Ordering::Relaxed);
    engine
        .store
        .set_redirect_package_for_conn(&ctx.device, conn, ctx.label.clone());
    let id = engine.store.begin(
        NewFlow {
            started: OffsetDateTime::now_utc(),
            device: ctx.device.clone(),
            conn,
            method: "CONNECT".into(),
            scheme: "https".into(),
            host: String::new(),
            path: String::new(),
            protocol: None,
            transport: Transport::Tcp,
            origin: Origin::Device,
        },
        Vec::new(),
    );
    engine
        .store
        .finish(id, FlowState::Error(NO_SNI_ROW.to_owned()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_uid_label_names_all() {
        assert_eq!(redirect_label(&["com.a".to_owned()]), "com.a");
        assert_eq!(
            redirect_label(&["com.a".to_owned(), "com.b".to_owned()]),
            "shared uid: com.a, com.b"
        );
        assert_eq!(redirect_label(&[]), "unknown");
    }

    #[test]
    fn debug_shows_lengths_only() {
        let tag = HopTag {
            id: 1,
            device: "Pixel_Secret".into(),
            label: "com.secret".into(),
            http_port: Some(80),
        };
        let s = format!("{tag:?}");
        assert!(!s.contains("ecret"), "{s}");
    }
}
