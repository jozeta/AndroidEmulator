//! The proxy engine: one loopback listener per device.
//!
//! Each listener is our own accept loop on `127.0.0.1:<port>` that relays
//! every connection to a hudsucker instance on a second, private loopback
//! port. The relay gives each TCP connection an id and an `AcceptEvent`
//! (for the UID-to-package mapping), caps concurrent connections, closes
//! idle ones, and lets a stop cut every live connection at once (a revoked
//! CA must not keep intercepting). hudsucker refuses requests on
//! connections that didn't come through the relay (403, and an HTTP/1
//! connection is closed after it). hudsucker 0.25 owns the inner accept
//! loop, so such connections can't be dropped before their first request
//! and don't count against the budgets.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hudsucker::Proxy;
use hudsucker::hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use rcgen::{Issuer, KeyPair};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::ca::{LEAF_CACHE, LeafAuthority};
use crate::check::Checks;
use crate::dest::Policy;
use crate::dial::Dialer;
use crate::handler::{FlowHandler, ListenerCtx, WsDeps};
use crate::handler::{SharedRules, StripHsts};
use crate::intercept::InterceptHub;
use crate::rules::RuleSet;
use crate::sender::{
    self, MAX_SEND_SERVER_CONNECTIONS, MAX_SENDS_IN_FLIGHT, SendClient, SendError, SendRequest,
    SendResult,
};
use crate::store::FlowStore;
use crate::transparent::{self, HopTag, Pair, PeerCheck, TransparentPair};
use crate::upstream::{
    MAX_SERVER_CONNECTIONS, MAX_SERVER_PER_LISTENER, SERVER_WAIT, ServerSlots, Upstream,
    UpstreamConfig, UpstreamConnector,
};

/// Accept events waiting for the core; beyond it new ones are dropped.
const ACCEPT_QUEUE: usize = 1024;
/// The accept loop's pause after an accept error (EMFILE, ENFILE).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// h2 pings towards the device, and how long an answer may take.
const H2_KEEPALIVE: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
/// Client connections all listeners together serve at once; more are
/// closed at accept.
const MAX_CONNECTIONS_TOTAL: usize = 256;
/// Client connections one listener serves at once.
const MAX_CONNECTIONS_PER_LISTENER: usize = 128;
/// A connection with no byte either way for this long is closed.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// A client has this long to send a request's headers.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Request line plus headers (HTTP/1.1), and header list (h2).
const MAX_HEAD_BYTES: usize = 128 * 1024;
const MAX_HEADERS: usize = 200;
const MAX_H2_HEADER_LIST: u32 = 128 * 1024;
const MAX_H2_STREAMS: u32 = 128;
/// Default for an intercepted TLS connection without a request.
const TLS_REJECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle pooled upstream connections close after this (so an upstream
/// change reaches every connection within it).
const POOL_IDLE: Duration = Duration::from_secs(30);
/// Idle pooled upstream connections kept per server.
const MAX_IDLE_PER_HOST: usize = 16;

/// One accepted TCP connection from a device.
#[derive(Debug, Clone)]
pub struct AcceptEvent {
    pub device: String,
    pub conn: u64,
    pub client: SocketAddr,
    /// The listener's port that accepted it (where the device connected).
    pub port: u16,
    /// The proxy's own end of the connection (the listener's address), so
    /// `client` to `local` names the connection as its owner holds it.
    pub local: SocketAddr,
    pub at: Instant,
}

/// Since when a device had a connection nobody was told about: closed over
/// the budget, or its `AcceptEvent` lost to a full queue. One slot per
/// device, shared by its listeners (restarts and standbys included) and
/// by whoever else drops its events; marked at once, taken by the reader.
#[derive(Debug, Clone, Default)]
pub struct BlindSince(Arc<Mutex<Option<Instant>>>);

impl BlindSince {
    /// Notes a missed connection at `at` (the earliest is kept).
    pub fn mark(&self, at: Instant) {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some(slot.map_or(at, |s| s.min(at)));
    }

    /// The earliest missed connection since the last take.
    pub fn take(&self) -> Option<Instant> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    #[error("The proxy can't listen: {0}")]
    Bind(String),
    #[error("The certificate identity can't be used: {0}")]
    Ca(String),
    #[error("The upstream connection can't be set up: {0}")]
    Upstream(String),
}

/// A read-only view of the loopback ports the engine holds now: every
/// listener's and standby's port, their inner ports and waiting pinned dial
/// ports. A port leaves it once its socket is stopped.
#[derive(Clone)]
pub struct BoundPorts(Arc<Policy>);

impl BoundPorts {
    pub fn contains(&self, port: u16) -> bool {
        self.0.has_own_port(port)
    }
}

impl std::fmt::Debug for BoundPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoundPorts")
    }
}

/// Which devices have Remove HSTS on (see
/// [`ProxyEngine::set_strip_hsts`]), read-only.
#[derive(Clone)]
pub struct HstsSwitches(StripHsts);

impl HstsSwitches {
    /// Whether Remove HSTS is on for `device` now.
    pub fn contains(&self, device: &str) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(device)
    }
}

impl std::fmt::Debug for HstsSwitches {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HstsSwitches")
    }
}

/// The MITM proxy for every device. Dropping it stops every listener.
pub struct ProxyEngine {
    inner: Arc<EngineInner>,
}

pub(crate) struct EngineInner {
    pub(crate) store: Arc<FlowStore>,
    intercept: Arc<InterceptHub>,
    upstream: Arc<Upstream>,
    pub(crate) policy: Arc<Policy>,
    dialer: Arc<Dialer>,
    checks: Arc<Checks>,
    accept_tx: mpsc::Sender<AcceptEvent>,
    pub(crate) next_conn: AtomicU64,
    tls_timeout_ms: Arc<AtomicU64>,
    /// Devices with Remove HSTS on (shared with every listener, so the
    /// option survives a listener restart).
    strip_hsts: StripHsts,
    /// The Match & Replace rules in use (shared with every listener).
    rules: SharedRules,
    listeners: Mutex<HashMap<String, Running>>,
    /// Per device: see [`BlindSince`].
    blind: Mutex<HashMap<String, BlindSince>>,
    /// A second handle to each relayed connection's device-side socket,
    /// for [`ProxyEngine::device_side_open`].
    clients: ClientHandles,
    /// Client connections open over all listeners, and the budgets.
    active_total: Arc<AtomicUsize>,
    limit_total: AtomicUsize,
    limit_listener: AtomicUsize,
    /// Server connections: the engine-wide permits, a listener's share,
    /// and how long a request waits for one.
    servers: Mutex<Arc<Semaphore>>,
    server_share: AtomicUsize,
    server_wait_ms: AtomicU64,
    /// Outbound sends in flight (see [`ProxyEngine::send`]).
    sends: Arc<Semaphore>,
    /// The senders' client, made on first use (its own share of server
    /// connections and its own pool).
    send_client: Mutex<Option<SendClient>>,
    /// Whether listeners offer RFC 8441 (WebSockets over HTTP/2): never,
    /// except in a test that checks the refusal.
    h2_connect_protocol: AtomicBool,
    /// The transparent listener pairs, by device and uid (M7 F21).
    transparent: Mutex<HashMap<(String, u32), Pair>>,
    next_generation: AtomicU64,
    /// The local ports of our own internal connections from a transparent
    /// listener to a device's listener, with their tags.
    internal_ports: Mutex<HashMap<u16, HopTag>>,
    /// Whether a transparent listener's connection is the emulator's.
    peer_check: RwLock<Option<PeerCheck>>,
    /// The ports a transparent connection's destination is reached on
    /// (443 and 80; others only in tests).
    dest_tls: AtomicU16,
    dest_http: AtomicU16,
}

/// A listener started beside a device's current one
/// ([`ProxyEngine::start_standby`]); stopped when dropped unless promoted.
pub struct Standby {
    running: Option<Running>,
    policy: Arc<Policy>,
}

impl Standby {
    /// The loopback port it listens on.
    pub fn port(&self) -> u16 {
        self.running.as_ref().map_or(0, |r| r.addr.port())
    }
}

impl std::fmt::Debug for Standby {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Standby")
            .field("port", &self.port())
            .finish()
    }
}

impl Drop for Standby {
    fn drop(&mut self) {
        if let Some(r) = self.running.take() {
            r.token.cancel();
            r.accept.abort();
            r.proxy.abort();
            r.ctx.clear();
            self.policy.remove_own_port(r.addr.port());
            self.policy.remove_own_port(r.inner_port);
            tracing::info!("standby proxy listener stopped");
        }
    }
}

struct Running {
    addr: SocketAddr,
    inner_port: u16,
    token: CancellationToken,
    accept: JoinHandle<()>,
    proxy: JoinHandle<()>,
    ctx: Arc<ListenerCtx>,
    /// The handler's draining flag (see [`ProxyEngine::start_draining`]).
    draining: Arc<AtomicBool>,
}

impl std::fmt::Debug for ProxyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyEngine")
            .field("listeners", &self.inner.lock_listeners().len())
            .finish()
    }
}

impl EngineInner {
    /// A new listener's server slots.
    fn server_slots(&self) -> ServerSlots {
        self.server_slots_of(self.server_share.load(Ordering::SeqCst))
    }

    /// Server slots with a share of `share`, within the engine's total.
    fn server_slots_of(&self, share: usize) -> ServerSlots {
        let total = Arc::clone(&self.servers.lock().unwrap_or_else(PoisonError::into_inner));
        ServerSlots::new(
            total,
            share,
            Duration::from_millis(self.server_wait_ms.load(Ordering::SeqCst)),
        )
    }

    /// The senders' client: the proxy's own connector (destination policy,
    /// upstream proxy, server verification), with its own server share.
    fn send_client(&self) -> SendClient {
        self.send_client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(|| {
                send_client_builder().build(UpstreamConnector::new(
                    Arc::clone(&self.upstream),
                    self.server_slots_of(MAX_SEND_SERVER_CONNECTIONS),
                ))
            })
            .clone()
    }

    /// Drops the senders' client: the next send builds one with the
    /// settings now in force (a connection made under the old ones is
    /// never used for it).
    fn reset_send_client(&self) {
        *self
            .send_client
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn lock_listeners(&self) -> MutexGuard<'_, HashMap<String, Running>> {
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_transparent(&self) -> MutexGuard<'_, HashMap<(String, u32), Pair>> {
        self.transparent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_internal(&self) -> MutexGuard<'_, HashMap<u16, HopTag>> {
        self.internal_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The device's listener address now.
    pub(crate) fn listener_addr(&self, device: &str) -> Option<SocketAddr> {
        self.lock_listeners().get(device).map(|r| r.addr)
    }

    /// The emulator ownership check, if one is set.
    pub(crate) fn peer_check(&self) -> Option<PeerCheck> {
        self.peer_check
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Where transparent connections go: the TLS and the HTTP port.
    pub(crate) fn dest_ports(&self) -> (u16, u16) {
        (
            self.dest_tls.load(Ordering::SeqCst),
            self.dest_http.load(Ordering::SeqCst),
        )
    }

    /// Notes `port` as one of our internal connections' local port until
    /// the listener accepts it or the returned guard drops.
    pub(crate) fn add_internal_port(self: &Arc<Self>, port: u16, mut tag: HopTag) -> InternalPort {
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        tag.id = id;
        self.lock_internal().insert(port, tag);
        InternalPort {
            port,
            id,
            engine: Arc::clone(self),
        }
    }

    /// The tag of an accepted connection from `peer` to `device`'s
    /// listener, when it is one of our internal connections. Taken: each
    /// internal connection is accepted once, so a later connection from
    /// the same port (after ours closed) is never taken for ours.
    fn internal_tag(&self, device: &str, peer: SocketAddr) -> Option<HopTag> {
        if peer.ip() != std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return None;
        }
        let mut ports = self.lock_internal();
        if !ports.get(&peer.port()).is_some_and(|t| t.device == device) {
            return None;
        }
        ports.remove(&peer.port())
    }
}

/// One internal connection's port in the engine's set until accepted;
/// removed when dropped if it is still this connection's.
pub(crate) struct InternalPort {
    port: u16,
    id: u64,
    engine: Arc<EngineInner>,
}

impl Drop for InternalPort {
    fn drop(&mut self) {
        let mut ports = self.engine.lock_internal();
        if ports.get(&self.port).is_some_and(|t| t.id == self.id) {
            ports.remove(&self.port);
        }
    }
}

impl ProxyEngine {
    /// An engine recording into `store`, and the only receiver of its
    /// accept events (bounded; events beyond it are dropped).
    pub fn new(
        store: Arc<FlowStore>,
        upstream: UpstreamConfig,
    ) -> (ProxyEngine, mpsc::Receiver<AcceptEvent>) {
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_QUEUE);
        let policy = Arc::new(Policy::default());
        let engine = ProxyEngine {
            inner: Arc::new(EngineInner {
                store,
                intercept: Arc::new(InterceptHub::new()),
                upstream: Arc::new(Upstream::new(upstream, Arc::clone(&policy))),
                dialer: Arc::new(Dialer::new(Arc::clone(&policy))),
                policy,
                checks: Arc::new(Checks::default()),
                accept_tx,
                next_conn: AtomicU64::new(1),
                tls_timeout_ms: Arc::new(AtomicU64::new(millis(TLS_REJECT_TIMEOUT))),
                strip_hsts: StripHsts::default(),
                rules: SharedRules::default(),
                listeners: Mutex::new(HashMap::new()),
                blind: Mutex::new(HashMap::new()),
                clients: ClientHandles::default(),
                active_total: Arc::new(AtomicUsize::new(0)),
                limit_total: AtomicUsize::new(MAX_CONNECTIONS_TOTAL),
                limit_listener: AtomicUsize::new(MAX_CONNECTIONS_PER_LISTENER),
                servers: Mutex::new(Arc::new(Semaphore::new(MAX_SERVER_CONNECTIONS))),
                server_share: AtomicUsize::new(MAX_SERVER_PER_LISTENER),
                server_wait_ms: AtomicU64::new(millis(SERVER_WAIT)),
                sends: Arc::new(Semaphore::new(MAX_SENDS_IN_FLIGHT)),
                send_client: Mutex::new(None),
                h2_connect_protocol: AtomicBool::new(false),
                transparent: Mutex::new(HashMap::new()),
                next_generation: AtomicU64::new(1),
                internal_ports: Mutex::new(HashMap::new()),
                peer_check: RwLock::new(None),
                dest_tls: AtomicU16::new(443),
                dest_http: AtomicU16::new(80),
            }),
        };
        (engine, accept_rx)
    }

    /// Starts (or restarts) the device's listener on a free loopback port,
    /// signing leaves with `issuer` (whose CA certificate expires at
    /// `ca_expires`; leaves never outlive it).
    pub async fn start_listener(
        &self,
        device: &str,
        issuer: Issuer<'static, KeyPair>,
        ca_expires: OffsetDateTime,
    ) -> Result<u16, ProxyError> {
        self.start_listener_on(device, issuer, ca_expires, 0).await
    }

    /// [`start_listener`](Self::start_listener) on `port` (0: any free
    /// one), for a restart that keeps the device's proxy setting valid. A
    /// listener the device already has is stopped first.
    pub async fn start_listener_on(
        &self,
        device: &str,
        issuer: Issuer<'static, KeyPair>,
        ca_expires: OffsetDateTime,
        port: u16,
    ) -> Result<u16, ProxyError> {
        let ca = LeafAuthority::new(issuer, ca_expires, LEAF_CACHE)?;
        self.stop_listener(device).await;
        let running = self.bind_listener(device, ca, port).await?;
        let port = running.addr.port();
        self.install(device, running).await;
        Ok(port)
    }

    /// Make-before-break: a second listener for `device` on a new free
    /// port, while its current one keeps running. Nothing changes until
    /// [`promote`](Self::promote); a standby that is dropped is stopped.
    pub async fn start_standby(
        &self,
        device: &str,
        issuer: Issuer<'static, KeyPair>,
        ca_expires: OffsetDateTime,
    ) -> Result<Standby, ProxyError> {
        let ca = LeafAuthority::new(issuer, ca_expires, LEAF_CACHE)?;
        let running = self.bind_listener(device, ca, 0).await?;
        Ok(Standby {
            running: Some(running),
            policy: Arc::clone(&self.inner.policy),
        })
    }

    /// Makes `standby` the device's listener and stops the one it replaces;
    /// the standby's port.
    pub async fn promote(&self, device: &str, mut standby: Standby) -> u16 {
        let running = standby
            .running
            .take()
            .expect("a standby holds its listener");
        let port = running.addr.port();
        self.install(device, running).await;
        port
    }

    async fn install(&self, device: &str, running: Running) {
        let replaced = self
            .inner
            .lock_listeners()
            .insert(device.to_string(), running);
        // Another start for the same device raced this one (or a standby
        // replaces it): stop the old one.
        if let Some(old) = replaced {
            self.stop_running(old).await;
        }
    }

    async fn bind_listener(
        &self,
        device: &str,
        ca: LeafAuthority,
        port: u16,
    ) -> Result<Running, ProxyError> {
        let public = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(|e| ProxyError::Bind(e.to_string()))?;
        let internal = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|e| ProxyError::Bind(e.to_string()))?;
        let addr = public
            .local_addr()
            .map_err(|e| ProxyError::Bind(e.to_string()))?;
        let inner_addr = internal
            .local_addr()
            .map_err(|e| ProxyError::Bind(e.to_string()))?;
        let inner = &self.inner;
        let mut ctx = ListenerCtx::new(
            device.to_string(),
            Arc::clone(&inner.store),
            Arc::clone(&inner.policy),
            Arc::clone(&inner.dialer),
            Arc::clone(&inner.checks),
            Arc::clone(&inner.intercept),
            Arc::clone(&inner.tls_timeout_ms),
        );
        ctx.strip_hsts = Arc::clone(&inner.strip_hsts);
        ctx.rules = Arc::clone(&inner.rules);
        // HTTP requests and WebSockets share the listener's server slots.
        let slots = Arc::new(inner.server_slots());
        ctx.ws = Some(WsDeps {
            upstream: Arc::clone(&inner.upstream),
            slots: Arc::clone(&slots),
        });
        let ctx = Arc::new(ctx);
        let token = CancellationToken::new();
        let proxy = Proxy::builder()
            .with_listener(internal)
            .with_ca(ca)
            .with_http_connector(UpstreamConnector::new(Arc::clone(&inner.upstream), slots))
            .with_http_handler(FlowHandler::new(Arc::clone(&ctx)))
            .with_server(server_builder(
                inner.h2_connect_protocol.load(Ordering::SeqCst),
            ))
            .with_client(client_builder())
            .with_graceful_shutdown(token.clone().cancelled_owned())
            .build()
            .map_err(|e| ProxyError::Upstream(e.to_string()))?;
        inner.policy.add_own_port(addr.port());
        inner.policy.add_own_port(inner_addr.port());
        let proxy = tokio::spawn(async move {
            if let Err(e) = proxy.start().await {
                tracing::warn!(error = %e, "the proxy stopped with an error");
            }
        });
        let accept = tokio::spawn(accept_loop(AcceptLoop {
            port: addr.port(),
            public,
            inner_addr,
            device: device.to_string(),
            ctx: Arc::clone(&ctx),
            accept_tx: inner.accept_tx.clone(),
            engine: Arc::clone(inner),
            token: token.clone(),
            blind: self.blind_since(device),
        }));
        tracing::info!(port = addr.port(), "proxy listener started");
        Ok(Running {
            addr,
            inner_port: inner_addr.port(),
            token,
            accept,
            proxy,
            draining: Arc::clone(&ctx.draining),
            ctx,
        })
    }

    /// Marks the device's current listener as about to stop: from now on
    /// nothing it serves is held at an Intercept breakpoint (Intercept
    /// stays on for the device, and a standby not yet promoted is not
    /// affected). Call it before releasing the device's held items and
    /// promoting a standby, so no hold starts on connections that
    /// [`promote`](Self::promote) will cut.
    pub fn start_draining(&self, device: &str) {
        if let Some(running) = self.inner.lock_listeners().get(device) {
            running.draining.store(true, Ordering::SeqCst);
        }
    }

    /// Stops the device's listener and cuts its live connections; the port
    /// is free again when this returns.
    pub async fn stop_listener(&self, device: &str) {
        let running = self.inner.lock_listeners().remove(device);
        if let Some(running) = running {
            self.stop_running(running).await;
            tracing::info!("proxy listener stopped");
        }
    }

    async fn stop_running(&self, running: Running) {
        running.token.cancel();
        running.accept.abort();
        running.proxy.abort();
        let _ = running.accept.await;
        let _ = running.proxy.await;
        running.ctx.clear();
        self.inner.policy.remove_own_port(running.addr.port());
        self.inner.policy.remove_own_port(running.inner_port);
    }

    /// The device's [`BlindSince`] slot (the same one for every listener
    /// of the device, made on first use).
    pub fn blind_since(&self, device: &str) -> BlindSince {
        self.inner
            .blind
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(device.to_string())
            .or_default()
            .clone()
    }

    /// Whether the device's side of connection `conn` is still open with
    /// nothing from it waiting: no byte, no close and no reset has reached
    /// the proxy's socket, and the relay still holds it. `false` for a
    /// connection that ended or isn't known (or when it can't be told).
    pub fn device_side_open(&self, conn: u64) -> bool {
        self.inner.clients.quiet(conn)
    }

    /// Turns Remove HSTS on or off for `device`: while on, every
    /// `Strict-Transport-Security` header is taken out of its responses
    /// (rules first, so a held response shows it gone). Applies at once
    /// and to any later listener of the device; off for every device at
    /// the start.
    /// `true` when this changed it.
    pub fn set_strip_hsts(&self, device: &str, on: bool) -> bool {
        let mut set = self
            .inner
            .strip_hsts
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if on {
            set.insert(device.to_string())
        } else {
            set.remove(device)
        }
    }

    /// Sets the Match & Replace rules every listener applies (`None`: no
    /// rules, nothing is read ahead for them). Applies to the next message
    /// of every device at once; none at the start.
    pub fn set_rules(&self, rules: Option<Arc<RuleSet>>) {
        *self
            .inner
            .rules
            .write()
            .unwrap_or_else(PoisonError::into_inner) = rules;
    }

    /// A read-only view of the devices with Remove HSTS on (it stays valid
    /// after the engine is gone).
    pub fn hsts_switches(&self) -> HstsSwitches {
        HstsSwitches(Arc::clone(&self.inner.strip_hsts))
    }

    /// The Intercept hub shared by every listener of this engine.
    pub fn intercept(&self) -> Arc<InterceptHub> {
        Arc::clone(&self.inner.intercept)
    }

    /// See [`BoundPorts`].
    pub fn bound_ports(&self) -> BoundPorts {
        BoundPorts(Arc::clone(&self.inner.policy))
    }

    pub fn listener_port(&self, device: &str) -> Option<u16> {
        self.listener_addr(device).map(|a| a.port())
    }

    /// The address the device's listener is bound to (always 127.0.0.1).
    pub fn listener_addr(&self, device: &str) -> Option<SocketAddr> {
        self.inner.listener_addr(device)
    }

    /// Starts uid `uid`'s pair of transparent listeners on `device` (M7
    /// F21, D21.7: one pair per redirected uid, on 127.0.0.1); its TLS and
    /// HTTP ports. Its flows name `packages`. See
    /// [`start_transparent_pair`](Self::start_transparent_pair).
    pub async fn start_transparent(
        &self,
        device: &str,
        uid: u32,
        packages: Vec<String>,
    ) -> Result<(u16, u16), ProxyError> {
        let pair = self.start_transparent_pair(device, uid, packages).await?;
        Ok((pair.tls, pair.http))
    }

    /// Starts uid `uid`'s pair on `device`, with a new generation; a pair
    /// the uid still has (one whose stop hasn't come yet) is stopped first.
    /// The pair forwards to the device's listener of the moment, so a
    /// listener restart keeps it working.
    pub async fn start_transparent_pair(
        &self,
        device: &str,
        uid: u32,
        packages: Vec<String>,
    ) -> Result<TransparentPair, ProxyError> {
        let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed);
        let pair = transparent::bind_pair(&self.inner, device, &packages, generation).await?;
        let started = TransparentPair {
            tls: pair.tls,
            http: pair.http,
            generation,
        };
        let replaced = self
            .inner
            .lock_transparent()
            .insert((device.to_owned(), uid), pair);
        if let Some(old) = replaced {
            transparent::stop_pair(&self.inner, old).await;
        }
        Ok(started)
    }

    /// Stops uid `uid`'s pair on `device` whatever its generation (nothing
    /// when it has none); its ports are free when this returns.
    pub async fn stop_transparent(&self, device: &str, uid: u32) {
        let pair = self
            .inner
            .lock_transparent()
            .remove(&(device.to_owned(), uid));
        if let Some(pair) = pair {
            transparent::stop_pair(&self.inner, pair).await;
        }
    }

    /// Stops uid `uid`'s pair on `device` only while it is the one of
    /// `generation`: a late stop never closes a newer pair of the uid.
    pub async fn stop_transparent_pair(&self, device: &str, uid: u32, generation: u64) {
        let pair = {
            let mut pairs = self.inner.lock_transparent();
            let key = (device.to_owned(), uid);
            if pairs.get(&key).is_some_and(|p| p.generation == generation) {
                pairs.remove(&key)
            } else {
                None
            }
        };
        if let Some(pair) = pair {
            transparent::stop_pair(&self.inner, pair).await;
        }
    }

    /// The ports of uid `uid`'s pair on `device`, if it has one.
    pub fn transparent_ports(&self, device: &str, uid: u32) -> Option<TransparentPair> {
        self.inner
            .lock_transparent()
            .get(&(device.to_owned(), uid))
            .map(|p| TransparentPair {
                tls: p.tls,
                http: p.http,
                generation: p.generation,
            })
    }

    /// Sets how a transparent listener tells that a connection is its
    /// device's emulator's (`None`: none is; every one is closed).
    pub fn set_peer_check(&self, check: Option<PeerCheck>) {
        *self
            .inner
            .peer_check
            .write()
            .unwrap_or_else(PoisonError::into_inner) = check;
    }

    /// New upstream connections use `cfg`. A configuration that can't be
    /// used (a bad CA file) makes every request fail with the reason.
    pub fn set_upstream(&self, cfg: UpstreamConfig) {
        self.inner.upstream.set(cfg);
        self.inner.reset_send_client();
    }

    /// Resolves when `https://check.androidemulator.invalid/<nonce>` is
    /// fetched through any listener. At most 64 checks wait at once.
    pub fn register_check(&self, nonce: &str) -> oneshot::Receiver<()> {
        self.inner.checks.register(nonce)
    }

    /// Sends one request (Repeater, Intruder) the way a proxied request
    /// goes out: through the engine's upstream connector, so a refused
    /// destination, a failed lookup, the upstream proxy and the server's
    /// certificate check behave exactly as for a device's request. Only
    /// `req.target` names the server. At most [`MAX_SENDS_IN_FLIGHT`] run
    /// at once over the engine; the slot is taken when this is called, so
    /// one more call is [`SendError::Busy`] at once. With `record` the
    /// exchange becomes a flow with `req.origin`.
    pub fn send(
        &self,
        req: SendRequest,
    ) -> impl Future<Output = Result<SendResult, SendError>> + Send + 'static + use<> {
        let permit = Arc::clone(&self.inner.sends).try_acquire_owned().ok();
        let client = permit.as_ref().map(|_| self.inner.send_client());
        let store = Arc::clone(&self.inner.store);
        async move {
            let (Some(_permit), Some(client)) = (permit, client) else {
                return Err(SendError::Busy);
            };
            sender::send(client, store, req).await
        }
    }

    /// Allows destinations on this computer's loopback (off by default;
    /// for tests and local development servers). The engine's own ports,
    /// the unspecified and the link-local addresses stay refused.
    pub fn set_allow_loopback(&self, allow: bool) {
        self.inner.policy.set_allow_loopback(allow);
        self.inner.reset_send_client();
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: how long an intercepted TLS connection may stay without
    /// a request before it counts as rejected (default 10 s).
    #[doc(hidden)]
    pub fn set_tls_reject_timeout(&self, timeout: Duration) {
        self.inner
            .tls_timeout_ms
            .store(millis(timeout), Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: lowers the shortest Intercept auto-forward deadline
    /// (default [`MIN_AUTO_FORWARD`](crate::MIN_AUTO_FORWARD)).
    #[doc(hidden)]
    pub fn set_auto_forward_floor(&self, floor: Duration) {
        self.inner.intercept.set_auto_forward_floor(floor);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: the per-device Intercept buffer budget (default
    /// [`MAX_BUFFERED_PER_DEVICE`](crate::MAX_BUFFERED_PER_DEVICE)).
    #[doc(hidden)]
    pub fn set_intercept_buffer_budget(&self, bytes: usize) {
        self.inner.intercept.set_buffer_budget(bytes);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: off, servers are checked against the extra roots only
    /// (tests must not consult the OS trust store).
    #[doc(hidden)]
    pub fn set_os_trust(&self, on: bool) {
        self.inner.upstream.set_os_trust(on);
        self.inner.reset_send_client();
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: names resolve only through `hosts` (every other name
    /// fails to resolve), so tests never do a real lookup.
    #[doc(hidden)]
    pub fn set_test_hosts(&self, hosts: Vec<(String, Vec<std::net::IpAddr>)>) {
        self.inner.policy.set_test_hosts(Some(hosts));
        self.inner.reset_send_client();
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: a test-hosts lookup takes `delay`.
    #[doc(hidden)]
    pub fn set_test_lookup_delay(&self, delay: Duration) {
        self.inner.policy.set_test_lookup_delay(delay);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: how long a pinned dial's port waits to be used
    /// (default 10 s).
    #[doc(hidden)]
    pub fn set_dial_wait(&self, wait: Duration) {
        self.inner.dialer.set_wait(wait);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: pinned dials open at once over the engine (default 512).
    #[doc(hidden)]
    pub fn set_dial_limit(&self, limit: usize) {
        self.inner.dialer.set_limit(limit);
    }

    /// Test knob: server connections over the engine, a listener's share,
    /// and the wait for one (defaults 1024, 512, 10 s). Listeners started
    /// afterwards use them.
    #[cfg(any(test, feature = "test-knobs"))]
    #[doc(hidden)]
    pub fn set_server_limits(&self, total: usize, per_listener: usize, wait: Duration) {
        *self
            .inner
            .servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(Semaphore::new(total));
        self.inner
            .server_share
            .store(per_listener, Ordering::SeqCst);
        self.inner
            .server_wait_ms
            .store(millis(wait), Ordering::SeqCst);
        // The senders' client takes the new limits when next made.
        self.inner.reset_send_client();
    }

    /// Test knob: how long a server may stay silent after the proxy last
    /// wrote to it (default 180 s).
    #[cfg(any(test, feature = "test-knobs"))]
    #[doc(hidden)]
    pub fn set_response_timeout(&self, timeout: Duration) {
        self.inner.upstream.set_response_timeout(timeout);
        self.inner.reset_send_client();
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: the ports transparent connections reach their
    /// destinations on (default 443 and 80), so local test servers serve
    /// them.
    #[doc(hidden)]
    pub fn set_transparent_dest_ports(&self, tls: u16, http: u16) {
        self.inner.dest_tls.store(tls, Ordering::SeqCst);
        self.inner.dest_http.store(http, Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: pinned dials whose port or relay is still open.
    #[doc(hidden)]
    pub fn live_dials(&self) -> usize {
        self.inner.dialer.live()
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: the engine's own ports now open (two per listener, plus
    /// one per waiting pinned dial).
    #[doc(hidden)]
    pub fn own_port_count(&self) -> usize {
        self.inner.policy.own_port_count()
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: listeners started afterwards offer RFC 8441 (extended
    /// CONNECT), so a test can check that a WebSocket over HTTP/2 is
    /// refused with a reason. Off by default and in the app.
    #[doc(hidden)]
    pub fn set_h2_connect_protocol(&self, on: bool) {
        self.inner.h2_connect_protocol.store(on, Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Test knob: the connection budgets (engine-wide, per listener;
    /// defaults 256 and 128).
    #[doc(hidden)]
    pub fn set_connection_limits(&self, total: usize, per_listener: usize) {
        self.inner.limit_total.store(total, Ordering::SeqCst);
        self.inner
            .limit_listener
            .store(per_listener, Ordering::SeqCst);
    }
}

impl Drop for ProxyEngine {
    fn drop(&mut self) {
        for (_, running) in self.inner.lock_listeners().drain() {
            running.token.cancel();
            running.accept.abort();
            running.proxy.abort();
            running.ctx.clear();
        }
        for (_, pair) in self.inner.lock_transparent().drain() {
            transparent::cut_pair(&pair);
        }
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The server side towards the device: header size and count caps, a
/// header timeout (slowloris), bounded h2 streams.
/// RFC 8441 is not offered (`h2_connect_protocol` only in a test): clients
/// then open WebSockets over HTTP/1.1, which the proxy relays.
fn server_builder(h2_connect_protocol: bool) -> ServerBuilder<TokioExecutor> {
    let mut b = ServerBuilder::new(TokioExecutor::new());
    if h2_connect_protocol {
        b.http2().enable_connect_protocol();
    }
    b.http1()
        .title_case_headers(true)
        .preserve_header_case(true)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEAD_BYTES)
        .max_headers(MAX_HEADERS);
    b.http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_H2_HEADER_LIST)
        .max_concurrent_streams(MAX_H2_STREAMS)
        .keep_alive_interval(H2_KEEPALIVE)
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT);
    b
}

/// The client side towards servers.
fn client_builder() -> hyper_util::client::legacy::Builder {
    let mut b = Client::builder(TokioExecutor::new());
    b.http1_title_case_headers(true)
        .http1_preserve_header_case(true)
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(POOL_IDLE)
        .pool_max_idle_per_host(MAX_IDLE_PER_HOST)
        .timer(TokioTimer::new());
    b
}

/// The senders' client: no pooled connections (hyper-util's legacy pool
/// can't give an idle connection's server slot back on demand), so each
/// send opens its own connection, closed after the response, and a send
/// never waits on another send's idle connection.
fn send_client_builder() -> hyper_util::client::legacy::Builder {
    let mut b = client_builder();
    b.pool_max_idle_per_host(0);
    b
}

struct AcceptLoop {
    public: TcpListener,
    /// `public`'s port.
    port: u16,
    inner_addr: SocketAddr,
    device: String,
    ctx: Arc<ListenerCtx>,
    accept_tx: mpsc::Sender<AcceptEvent>,
    engine: Arc<EngineInner>,
    token: CancellationToken,
    /// The device's slot for connections nobody is told about.
    blind: BlindSince,
}

/// Whether the internal connection `client`, accepted from `peer`, is this
/// process's own. Only a proven "not ours" refuses: where the platform
/// can't tell (Linux), the tag's port check stands alone.
async fn hop_is_ours(client: &TcpStream, peer: SocketAddr) -> bool {
    let Ok(local) = client.local_addr() else {
        return false;
    };
    let pid = std::process::id();
    let owned = tokio::task::spawn_blocking(move || {
        aemu_platform::net::loopback_peer_owned_by(pid, peer, local)
    })
    .await;
    !matches!(owned, Ok(Ok(false)))
}

async fn accept_loop(l: AcceptLoop) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted = tokio::select! {
            r = l.public.accept() => r,
            () = l.token.cancelled() => break,
        };
        let (client, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                // Out of file descriptors (EMFILE, ENFILE) and the like:
                // don't spin.
                tracing::warn!(error = %e, "the proxy could not accept a connection");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let engine = &l.engine;
        let total = &engine.active_total;
        // Checked first: one of our own internal connections from a
        // transparent listener is never an accept from the emulator (no
        // event, no blind mark); its app is known from its tag.
        let hop = engine.internal_tag(&l.device, peer);
        if active.load(Ordering::SeqCst) >= engine.limit_listener.load(Ordering::SeqCst)
            || total.load(Ordering::SeqCst) >= engine.limit_total.load(Ordering::SeqCst)
        {
            tracing::debug!("over the proxy's connection budget; a connection was closed");
            if hop.is_some() {
                drop(client);
                continue;
            }
            // Marked before the close is seen: no app may be named for a
            // window this connection's socket can be in.
            l.blind.mark(Instant::now());
            drop(client);
            continue;
        }
        let conn = engine.next_conn.fetch_add(1, Ordering::Relaxed);
        if let Some(tag) = hop {
            active.fetch_add(1, Ordering::SeqCst);
            total.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveGuard(Arc::clone(&active), Arc::clone(total));
            let engine = Arc::clone(engine);
            let device = l.device.clone();
            let to = RelayTo {
                inner_addr: l.inner_addr,
                conn,
                redirect_http: tag.http_port,
            };
            let (ctx, token) = (Arc::clone(&l.ctx), l.token.clone());
            tokio::spawn(async move {
                // The tag names the port only: the connection must also be
                // our own (another process may share a port where the OS
                // allows it, as Windows does with SO_REUSEADDR).
                if !hop_is_ours(&client, peer).await {
                    tracing::warn!("a tagged connection wasn't this app's own; it was closed");
                    drop(guard);
                    return;
                }
                engine
                    .store
                    .set_redirect_package_for_conn(&device, conn, tag.label);
                relay(
                    DeviceSide {
                        _handle: None,
                        io: client,
                    },
                    to,
                    ctx,
                    token,
                    guard,
                )
                .await;
            });
            continue;
        }
        let at = Instant::now();
        // (Only looked up: a wrong address finds nothing.)
        let local = client
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], l.port)));
        // The handle is kept before anyone hears of the accept, so
        // `device_side_open` can answer for every accept it is asked about.
        let client = DeviceSide {
            _handle: engine.clients.add(conn, &client),
            io: client,
        };
        let sent = l.accept_tx.try_send(AcceptEvent {
            device: l.device.clone(),
            conn,
            client: peer,
            port: l.port,
            local,
            at,
        });
        if sent.is_err() {
            l.blind.mark(at);
        }
        active.fetch_add(1, Ordering::SeqCst);
        total.fetch_add(1, Ordering::SeqCst);
        let guard = ActiveGuard(Arc::clone(&active), Arc::clone(total));
        tokio::spawn(relay(
            client,
            RelayTo {
                inner_addr: l.inner_addr,
                conn,
                redirect_http: None,
            },
            Arc::clone(&l.ctx),
            l.token.clone(),
            guard,
        ));
    }
}

/// Where a relay goes and what its connection is.
struct RelayTo {
    inner_addr: SocketAddr,
    conn: u64,
    /// An internal connection from a transparent HTTP listener: the
    /// original port of its origin-form requests.
    redirect_http: Option<u16>,
}

/// Counts one connection against the listener's and the engine's budget.
struct ActiveGuard(Arc<AtomicUsize>, Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
        self.1.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A second handle to each relayed connection's device-side socket, by
/// connection (see [`ProxyEngine::device_side_open`]).
#[derive(Default)]
struct ClientHandles(Arc<Mutex<HashMap<u64, std::net::TcpStream>>>);

impl ClientHandles {
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, std::net::TcpStream>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps a handle to `client`'s socket until the returned entry drops
    /// (none when it can't be made: that connection is never open).
    fn add(&self, conn: u64, client: &TcpStream) -> Option<HandleEntry> {
        let handle = aemu_platform::net::tcp_handle(client).ok()?;
        self.lock().insert(conn, handle);
        Some(HandleEntry {
            conn,
            handles: Arc::clone(&self.0),
        })
    }

    /// A peek that would block: the socket is open and nothing from the
    /// device waits in it (a byte, a close or a reset would be seen).
    fn quiet(&self, conn: u64) -> bool {
        self.lock().get(&conn).is_some_and(
            |h| matches!(h.peek(&mut [0u8; 1]), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
        )
    }
}

/// Drops a connection's handle (so it holds the socket open no longer).
struct HandleEntry {
    conn: u64,
    handles: Arc<Mutex<HashMap<u64, std::net::TcpStream>>>,
}

impl Drop for HandleEntry {
    fn drop(&mut self) {
        self.handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.conn);
    }
}

/// The device's side of a relayed connection. Fields drop in order: the
/// second handle goes first, so the socket closes when the relay drops it.
struct DeviceSide {
    _handle: Option<HandleEntry>,
    io: TcpStream,
}

impl AsyncRead for DeviceSide {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for DeviceSide {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

/// Copies one client connection to hudsucker and back until either side
/// closes, it idles out, or the listener stops.
async fn relay(
    mut client: DeviceSide,
    to: RelayTo,
    ctx: Arc<ListenerCtx>,
    token: CancellationToken,
    _guard: ActiveGuard,
) {
    let RelayTo {
        inner_addr,
        conn,
        redirect_http,
    } = to;
    // The relay's own address is known (and registered) before it
    // connects, so hudsucker never sees one of our connections unknown.
    let Ok((socket, relay_addr)) = relay_socket() else {
        return;
    };
    ctx.opened(relay_addr, conn, redirect_http);
    let Ok(Ok(inner)) =
        tokio::time::timeout(Duration::from_secs(5), socket.connect(inner_addr)).await
    else {
        ctx.closed(relay_addr, conn);
        return;
    };
    let _ = client.io.set_nodelay(true);
    let _ = inner.set_nodelay(true);
    let activity = Arc::new(AtomicU64::new(0));
    let start = tokio::time::Instant::now();
    let mut inner = Tracked {
        io: inner,
        activity: Arc::clone(&activity),
        start,
    };
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut client, &mut inner) => {}
        () = idle_watch(&activity, start) => {}
        () = token.cancelled() => {}
    }
    ctx.closed(relay_addr, conn);
}

/// A loopback socket bound to a free port, and that address.
pub(crate) fn relay_socket() -> io::Result<(TcpSocket, SocketAddr)> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let addr = socket.local_addr()?;
    Ok((socket, addr))
}

/// Returns once nothing moved for `IDLE_TIMEOUT`.
pub(crate) async fn idle_watch(activity: &AtomicU64, start: tokio::time::Instant) {
    loop {
        let last = start + Duration::from_millis(activity.load(Ordering::Relaxed));
        let deadline = last + IDLE_TIMEOUT;
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

/// The relay's inner socket, noting when bytes move either way.
pub(crate) struct Tracked {
    pub(crate) io: TcpStream,
    pub(crate) activity: Arc<AtomicU64>,
    pub(crate) start: tokio::time::Instant,
}

impl Tracked {
    fn touch(&self) {
        self.activity
            .store(millis(self.start.elapsed()), Ordering::Relaxed);
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.touch();
        }
        res
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.io).poll_write(cx, data);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            this.touch();
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::flow::StoreLimits;

    fn issuer() -> (Issuer<'static, KeyPair>, OffsetDateTime) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let expires = OffsetDateTime::now_utc() + time::Duration::days(30);
        params.not_after = expires;
        let cert = params.self_signed(&key).unwrap();
        (Issuer::from_ca_cert_der(cert.der(), key).unwrap(), expires)
    }

    async fn engine() -> (tempfile::TempDir, ProxyEngine, u16) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FlowStore::new(
            dir.path().join("flows"),
            StoreLimits::default(),
        ));
        let (engine, _rx) = ProxyEngine::new(store, UpstreamConfig::default());
        engine.set_os_trust(false);
        let (issuer, expires) = issuer();
        let port = engine.start_listener("d", issuer, expires).await.unwrap();
        (dir, engine, port)
    }

    async fn read_some(tcp: &mut TcpStream) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        buf.truncate(n);
        buf
    }

    fn accepts(port: u16) -> bool {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    }

    #[tokio::test]
    async fn a_standby_runs_beside_the_listener_until_promoted_or_dropped() {
        let (_dir, engine, old) = engine().await;
        let (ca, expires) = issuer();
        let standby = engine.start_standby("d", ca, expires).await.unwrap();
        let new = standby.port();
        assert_ne!(new, old);
        // Both listen: the device's setting stays valid while it moves.
        assert!(accepts(old) && accepts(new));
        assert_eq!(engine.listener_port("d"), Some(old));
        // A dropped standby goes; the listener stays.
        drop(standby);
        // The aborted tasks let go of the socket at their next poll.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!accepts(new));
        assert!(accepts(old));
        // A promoted one replaces the listener.
        let (ca, expires) = issuer();
        let standby = engine.start_standby("d", ca, expires).await.unwrap();
        let new = standby.port();
        assert_eq!(engine.promote("d", standby).await, new);
        assert_eq!(engine.listener_port("d"), Some(new));
        assert!(!accepts(old));
        assert!(accepts(new));
        engine.stop_listener("d").await;
        assert!(!accepts(new));
    }

    #[tokio::test]
    async fn the_inner_port_refuses_direct_clients() {
        let (_dir, engine, _port) = engine().await;
        let inner = engine.inner.lock_listeners()["d"].inner_port;
        let mut tcp = TcpStream::connect(("127.0.0.1", inner)).await.unwrap();
        tcp.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let reply = read_some(&mut tcp).await;
        assert!(reply.starts_with(b"HTTP/1.1 403"), "{reply:?}");
        let text = String::from_utf8_lossy(&reply).to_ascii_lowercase();
        assert!(text.contains("connection: close"), "{text}");
        // And the connection is closed after the refusal, not kept alive.
        let mut rest = Vec::new();
        let eof = tokio::time::timeout(Duration::from_secs(2), tcp.read_to_end(&mut rest)).await;
        assert!(eof.is_ok(), "the inner port kept a direct client open");
    }

    #[tokio::test]
    async fn stop_cuts_live_connections() {
        let (_dir, engine, port) = engine().await;
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        engine.stop_listener("d").await;
        assert!(
            read_some(&mut tcp).await.is_empty(),
            "the connection is closed"
        );
    }

    #[tokio::test]
    async fn dropping_the_engine_frees_the_port() {
        let (_dir, engine, port) = engine().await;
        drop(engine);
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    }

    #[tokio::test]
    async fn an_internal_port_is_taken_once_and_its_guard_spares_a_newer_entry() {
        let (_dir, engine, _port) = engine().await;
        let inner = &engine.inner;
        let tag = |label: &str| HopTag {
            id: 0,
            device: "d".into(),
            label: label.into(),
            http_port: None,
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], 40_001));
        let first = inner.add_internal_port(40_001, tag("com.a"));
        // Another device's listener, or another address, never takes it.
        assert!(inner.internal_tag("e", peer).is_none());
        assert!(
            inner
                .internal_tag("d", SocketAddr::from(([127, 0, 0, 2], 40_001)))
                .is_none()
        );
        assert_eq!(inner.internal_tag("d", peer).unwrap().label, "com.a");
        // Accepted once: a later connection from the same port isn't ours.
        assert!(inner.internal_tag("d", peer).is_none());
        // A newer internal connection on the same port keeps its entry when
        // the older one's guard drops.
        let second = inner.add_internal_port(40_001, tag("com.b"));
        drop(first);
        assert_eq!(inner.internal_tag("d", peer).unwrap().label, "com.b");
        drop(second);
        let third = inner.add_internal_port(40_001, tag("com.c"));
        drop(third);
        assert!(inner.internal_tag("d", peer).is_none());
    }

    #[test]
    fn default_budgets() {
        assert_eq!(
            (MAX_CONNECTIONS_TOTAL, MAX_CONNECTIONS_PER_LISTENER),
            (256, 128)
        );
    }

    /// Closed at once (EOF), or still open after a moment.
    async fn closed(tcp: &mut TcpStream) -> bool {
        let mut buf = [0u8; 1];
        matches!(
            tokio::time::timeout(Duration::from_millis(300), tcp.read(&mut buf)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    async fn open(port: u16) -> TcpStream {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // Let the accept loop take it before the next one.
        tokio::time::sleep(Duration::from_millis(50)).await;
        tcp
    }

    #[tokio::test]
    async fn connection_budgets_per_listener_and_engine_wide() {
        let (_dir, engine, a) = engine().await;
        engine.set_connection_limits(3, 2);
        let (issuer, expires) = issuer();
        let b = engine.start_listener("e", issuer, expires).await.unwrap();
        // Listener a: two fit, the third is over its own budget.
        let mut a1 = open(a).await;
        let mut a2 = open(a).await;
        let mut a3 = open(a).await;
        assert!(!closed(&mut a1).await && !closed(&mut a2).await);
        assert!(closed(&mut a3).await, "over the per-listener budget");
        // Listener b: one fits, then the engine-wide budget (3) is full.
        let mut b1 = open(b).await;
        let mut b2 = open(b).await;
        assert!(!closed(&mut b1).await);
        assert!(closed(&mut b2).await, "over the engine-wide budget");
        // A closed connection frees its place.
        drop(a1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut b3 = open(b).await;
        assert!(!closed(&mut b3).await);
    }
}
