//! The hudsucker handler: turns proxied exchanges into flows.
//!
//! Requests and responses are forwarded unchanged; their bodies are teed
//! raw into the store. Destinations on the host itself are refused. An
//! intercepted TLS connection that sends no request within the timer, or is
//! closed by the client first, becomes a `TlsRejected` flow. Logs carry the
//! host and status only, never headers, bodies or paths.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::{Method, StatusCode, Version};
use hudsucker::hyper::{Request, Response};
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use rustls::server::ClientHello;
use time::OffsetDateTime;

use crate::check::{self, Checks, is_check_host};
use crate::dest::{Policy, Refusal, ResolveError};
use crate::dial::{CANCELLED_TEXT, Dial, DialState, Dialer, OpenError};
use crate::flow::{FlowId, FlowState, Header, NewFlow, Origin, Protocol, Side, Transport};
use crate::store::FlowStore;
use crate::tee::{End, tee_body, tee_body_then};
use crate::upstream::{ServerBusy, is_response_timeout};

/// The label a `TlsRejected` flow is shown with, picked when drawn from the
/// device's current trust: on Android 17 (API 37) and later with our CA in
/// the system store, apps that require Certificate Transparency refuse it.
pub fn tls_rejected_label(api: u32, system_trusted: bool) -> &'static str {
    if api >= 37 && system_trusted {
        "Likely blocked by Certificate Transparency (Android 17)"
    } else {
        "Client rejected the certificate (pinning or untrusted CA)"
    }
}

/// What one listener's handlers share.
pub(crate) struct ListenerCtx {
    pub device: String,
    pub store: Arc<FlowStore>,
    pub policy: Arc<Policy>,
    dialer: Arc<Dialer>,
    pub checks: Arc<Checks>,
    /// Milliseconds an intercepted TLS connection may stay without a
    /// request (shared with the engine, so a change applies at once).
    pub tls_timeout_ms: Arc<AtomicU64>,
    /// Our relay's socket (as hudsucker sees the client) → the connection.
    conns: Mutex<HashMap<SocketAddr, Conn>>,
    /// Intercepted TLS connections that haven't sent a request yet.
    pending: Mutex<HashMap<u64, PendingTls>>,
    next_token: AtomicU64,
    /// This listener's pinned dials (its share of the engine's).
    dial_share: Arc<AtomicUsize>,
}

/// Tunnels, and upgrade slots, one connection may hold at once (the h2
/// stream limit).
const MAX_TUNNELS: usize = 16;

#[derive(Debug)]
struct Conn {
    id: u64,
    /// CONNECTs on this connection not (yet) inspected, by tunnel id.
    tunnels: HashMap<u64, Tunnel>,
    /// The pinned dial of the latest WebSocket upgrade per request stream:
    /// the connection itself (`None`) or a tunnel.
    upgrades: HashMap<Option<u64>, Dial>,
}

/// A CONNECT on a connection. Dropping it drops its dial's handle (which
/// closes the dial's port unless hudsucker is relaying through it).
#[derive(Debug)]
struct Tunnel {
    host: String,
    dial: Dial,
    started: OffsetDateTime,
    /// hudsucker read the first bytes from the client.
    used: bool,
}

/// The tunnel a handler's requests came through (handlers are cloned per
/// request; one inside a tunnel carries it).
#[derive(Debug, Clone)]
struct TunnelRef {
    id: u64,
    host: String,
    port: u16,
    /// The `ip:port` hudsucker was given instead of the name: our pinned
    /// dial's port.
    pinned: String,
}

const WSS_TEXT: &str = "WebSocket over TLS isn't supported through the proxy yet";
const UPGRADE_SCHEME_TEXT: &str = "The proxy passes WebSocket upgrades only for http:// URLs";
const BAD_UPGRADE_TEXT: &str = "Not a valid WebSocket upgrade (HTTP/1.1, key and version 13)";
const CHECK_TUNNEL_TEXT: &str = "The proxy refused it: a tunnel to the check host that isn't TLS";
const UNUSED_TUNNEL_TEXT: &str = "The tunnel closed before the proxy connected it";
const TOO_MANY_TEXT: &str = "Too many tunnels at once on one connection";
const GONE_TEXT: &str = "The connection closed before the tunnel opened";
const NO_DATA_TEXT: &str = "Tunnel closed without data";
/// The error of a request whose server stayed silent too long.
pub(crate) const RESPONSE_TIMEOUT_TEXT: &str = "The server didn't answer within 3 minutes";

#[derive(Debug)]
struct PendingTls {
    token: u64,
    host: String,
    started: OffsetDateTime,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How a raw tunnel (one never inspected) is recorded.
fn raw_tunnel_state(host: &str, dial: DialState, used: bool) -> FlowState {
    if is_check_host(host) {
        return FlowState::Error(CHECK_TUNNEL_TEXT.into());
    }
    match dial {
        DialState::Failed(text) => FlowState::Error(text),
        DialState::Connecting => FlowState::Error(CANCELLED_TEXT.into()),
        DialState::Waiting if used => FlowState::Error(UNUSED_TUNNEL_TEXT.into()),
        DialState::Waiting => FlowState::Error(NO_DATA_TEXT.into()),
        _ => FlowState::Complete,
    }
}

impl ListenerCtx {
    pub fn new(
        device: String,
        store: Arc<FlowStore>,
        policy: Arc<Policy>,
        dialer: Arc<Dialer>,
        checks: Arc<Checks>,
        tls_timeout_ms: Arc<AtomicU64>,
    ) -> ListenerCtx {
        ListenerCtx {
            device,
            store,
            policy,
            dialer,
            checks,
            tls_timeout_ms,
            conns: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            dial_share: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The relay connected `relay` (its end of the inner socket) for `conn`.
    pub fn opened(&self, relay: SocketAddr, conn: u64) {
        lock(&self.conns).insert(
            relay,
            Conn {
                id: conn,
                tunnels: HashMap::new(),
                upgrades: HashMap::new(),
            },
        );
    }

    /// The connection is gone: a TLS interception without a request, and
    /// tunnels that carried neither TLS nor HTTP, are recorded now. Its
    /// pinned dials are cut (their handles drop with it).
    pub fn closed(&self, relay: SocketAddr, conn: u64) {
        let gone = lock(&self.conns).remove(&relay);
        let pending = lock(&self.pending).remove(&conn);
        if let Some(p) = pending {
            self.record_rejected(conn, p);
        }
        if let Some(c) = gone {
            for (_, t) in c.tunnels {
                self.record_raw_tunnel(conn, t);
            }
        }
    }

    /// Forgets everything and cuts every pinned dial (the listener stopped).
    pub fn clear(&self) {
        let conns: Vec<Conn> = lock(&self.conns).drain().map(|(_, c)| c).collect();
        drop(conns);
        lock(&self.pending).clear();
    }

    fn conn_id(&self, relay: SocketAddr) -> Option<u64> {
        lock(&self.conns).get(&relay).map(|c| c.id)
    }

    /// Adds a CONNECT's tunnel; tunnels whose dial has ended are recorded
    /// and dropped first. `Err` (the tunnel and its dial dropped) when the
    /// connection is gone or holds [`MAX_TUNNELS`].
    fn add_tunnel(&self, relay: SocketAddr, tunnel: Tunnel) -> Result<u64, &'static str> {
        let id = self.next_token.fetch_add(1, Ordering::Relaxed);
        let (conn, ended, result) = {
            let mut conns = lock(&self.conns);
            let Some(c) = conns.get_mut(&relay) else {
                return Err(GONE_TEXT);
            };
            let done: Vec<u64> = c
                .tunnels
                .iter()
                .filter(|(_, t)| t.dial.is_done())
                .map(|(id, _)| *id)
                .collect();
            let ended: Vec<Tunnel> = done.iter().filter_map(|id| c.tunnels.remove(id)).collect();
            let result = if c.tunnels.len() >= MAX_TUNNELS {
                Err(TOO_MANY_TEXT)
            } else {
                c.tunnels.insert(id, tunnel);
                Ok(id)
            };
            (c.id, ended, result)
        };
        for t in ended {
            self.record_raw_tunnel(conn, t);
        }
        result
    }

    /// hudsucker read the tunnel's first bytes.
    fn tunnel_used(&self, relay: SocketAddr, id: u64) {
        if let Some(t) = lock(&self.conns)
            .get_mut(&relay)
            .and_then(|c| c.tunnels.get_mut(&id))
        {
            t.used = true;
        }
    }

    /// TLS or HTTP showed up inside the tunnel: hudsucker won't dial it,
    /// so it is forgotten and its pinned port closes.
    fn inspected(&self, relay: SocketAddr, id: u64) {
        let gone = lock(&self.conns)
            .get_mut(&relay)
            .and_then(|c| c.tunnels.remove(&id));
        drop(gone);
    }

    /// Keeps an upgrade's dial in its stream's slot; the slot's previous
    /// dial is dropped, and slots whose dial has ended are cleared first.
    /// `Err` when the connection is gone or holds [`MAX_TUNNELS`] slots.
    fn set_upgrade(
        &self,
        relay: SocketAddr,
        slot: Option<u64>,
        dial: Dial,
    ) -> Result<(), &'static str> {
        let mut conns = lock(&self.conns);
        let Some(c) = conns.get_mut(&relay) else {
            return Err(GONE_TEXT);
        };
        c.upgrades.retain(|_, d| !d.is_done());
        if !c.upgrades.contains_key(&slot) && c.upgrades.len() >= MAX_TUNNELS {
            return Err(TOO_MANY_TEXT);
        }
        c.upgrades.insert(slot, dial);
        Ok(())
    }

    fn record_raw_tunnel(&self, conn: u64, t: Tunnel) {
        tracing::debug!(host = %t.host, "a tunnel that wasn't inspected ended");
        let state = raw_tunnel_state(&t.host, t.dial.state(), t.used);
        let id = self.store.begin(
            NewFlow {
                started: t.started,
                device: self.device.clone(),
                conn,
                method: "CONNECT".into(),
                scheme: "tunnel".into(),
                host: t.host,
                path: String::new(),
                protocol: None,
                transport: Transport::Tcp,
                origin: Origin::Device,
            },
            Vec::new(),
        );
        self.store.finish(id, state);
    }

    fn start_pending(self: &Arc<Self>, conn: u64, host: String) {
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        lock(&self.pending).insert(
            conn,
            PendingTls {
                token,
                host,
                started: OffsetDateTime::now_utc(),
            },
        );
        let timeout = Duration::from_millis(self.tls_timeout_ms.load(Ordering::Relaxed));
        let ctx = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let expired = {
                let mut pending = lock(&ctx.pending);
                match pending.get(&conn) {
                    Some(p) if p.token == token => pending.remove(&conn),
                    _ => None,
                }
            };
            if let Some(p) = expired {
                ctx.record_rejected(conn, p);
            }
        });
    }

    fn request_seen(&self, conn: u64) {
        lock(&self.pending).remove(&conn);
    }

    fn record_rejected(&self, conn: u64, p: PendingTls) {
        tracing::debug!(host = %p.host, "intercepted TLS connection sent no request");
        let id = self.store.begin(
            NewFlow {
                started: p.started,
                device: self.device.clone(),
                conn,
                method: "CONNECT".into(),
                scheme: "https".into(),
                host: p.host,
                path: String::new(),
                protocol: None,
                transport: Transport::Tcp,
                origin: Origin::Device,
            },
            Vec::new(),
        );
        self.store.finish(id, FlowState::TlsRejected);
    }

    /// A flow for a request the proxy refused or answered itself.
    fn record_local(&self, conn: u64, target: &Target, method: &Method, state: FlowState) {
        let id = self
            .store
            .begin(target.new_flow(self, conn, method), Vec::new());
        self.store.finish(id, state);
    }
}

/// Where a request goes, as the flow shows it.
struct Target {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    protocol: Option<Protocol>,
}

impl Target {
    fn of<B>(req: &Request<B>) -> Option<Target> {
        let uri = req.uri();
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = match uri.authority() {
            Some(a) => (a.host().to_string(), a.port_u16().unwrap_or(default_port)),
            None => {
                // An origin-form request: the Host header names the server.
                let value = req.headers().get(http::header::HOST)?.to_str().ok()?;
                let a: http::uri::Authority = value.parse().ok()?;
                (a.host().to_string(), a.port_u16().unwrap_or(default_port))
            }
        };
        let path = if req.method() == Method::CONNECT {
            String::new()
        } else {
            uri.path_and_query()
                .map_or_else(|| "/".to_string(), |p| p.as_str().to_string())
        };
        let protocol = match req.version() {
            Version::HTTP_2 => Some(Protocol::Http2),
            _ => Some(Protocol::Http1),
        };
        Some(Target {
            scheme,
            host,
            port,
            path,
            protocol,
        })
    }

    fn new_flow(&self, ctx: &ListenerCtx, conn: u64, method: &Method) -> NewFlow {
        NewFlow {
            started: OffsetDateTime::now_utc(),
            device: ctx.device.clone(),
            conn,
            method: method.as_str().to_string(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            protocol: self.protocol,
            transport: Transport::Tcp,
            origin: Origin::Device,
        }
    }
}

fn headers_of(map: &http::HeaderMap) -> Vec<Header> {
    map.iter()
        .map(|(name, value)| Header {
            name: name.as_str().to_string(),
            value: value.as_bytes().to_vec(),
        })
        .collect()
}

/// `true` for a WebSocket upgrade request, read byte for byte like
/// hyper-tungstenite does (so values that aren't valid text count too).
fn is_upgrade<B>(req: &Request<B>) -> bool {
    let has = |name: http::header::HeaderName, word: &[u8]| {
        req.headers().get_all(name).iter().any(|v| {
            v.as_bytes()
                .split(|b| *b == b',')
                .any(|part| part.trim_ascii().eq_ignore_ascii_case(word))
        })
    };
    has(http::header::CONNECTION, b"upgrade") && has(http::header::UPGRADE, b"websocket")
}

/// `uri` with its authority replaced by `authority` (scheme and path kept).
fn with_authority(uri: &http::Uri, authority: &str) -> Option<http::Uri> {
    let mut parts = uri.clone().into_parts();
    parts.authority = Some(authority.parse().ok()?);
    if parts.scheme.is_none() {
        parts.scheme = Some(http::uri::Scheme::HTTP);
    }
    if parts.path_and_query.is_none() {
        parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
    }
    http::Uri::from_parts(parts).ok()
}

/// `host:port` for a URI authority (IPv6 in brackets).
fn authority_text(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A flow's text for a refused or failed lookup.
fn resolve_refusal(e: &ResolveError) -> String {
    match e {
        ResolveError::Refused(r) => r.text().to_string(),
        ResolveError::Lookup(e) => {
            format!("The proxy refused it: the name could not be resolved ({e})")
        }
    }
}

enum ErrorKind {
    Busy,
    Timeout,
    Other,
}

/// Which of our own failures, if any, is behind a client error.
fn error_kind(err: &(dyn StdError + 'static)) -> ErrorKind {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<ServerBusy>() {
            return ErrorKind::Busy;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && is_response_timeout(io)
        {
            return ErrorKind::Timeout;
        }
        cur = e.source();
    }
    ErrorKind::Other
}

/// An error and its causes, one line (no request data in it).
fn error_text(err: &(dyn StdError + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        let text = e.to_string();
        if !parts.iter().any(|p| p.contains(&text)) {
            parts.push(text);
        }
        cur = e.source();
    }
    parts.join(": ")
}

/// One handler per request (hudsucker clones it); the clone starts with no
/// flow but keeps the tunnel it is in.
pub(crate) struct FlowHandler {
    ctx: Arc<ListenerCtx>,
    current: Option<(FlowId, String)>,
    tunnel: Option<TunnelRef>,
}

/// `true` when hyper-tungstenite would accept the upgrade (so hudsucker
/// connects to the server): HTTP/1.1, a key, and version 13.
fn valid_ws_handshake<B>(req: &Request<B>) -> bool {
    req.version() == Version::HTTP_11
        && req.headers().contains_key("sec-websocket-key")
        && req
            .headers()
            .get("sec-websocket-version")
            .is_some_and(|v| v.as_bytes() == b"13")
}

impl FlowHandler {
    pub fn new(ctx: Arc<ListenerCtx>) -> FlowHandler {
        FlowHandler {
            ctx,
            current: None,
            tunnel: None,
        }
    }

    fn refuse(&self, conn: u64, target: &Target, method: &Method, r: Refusal) -> Response<Body> {
        self.refuse_with(conn, target, method, r.text().into())
    }

    fn refuse_with(
        &self,
        conn: u64,
        target: &Target,
        method: &Method,
        text: String,
    ) -> Response<Body> {
        tracing::debug!(host = %target.host, "refused a destination");
        self.ctx
            .record_local(conn, target, method, FlowState::Error(text));
        check::plain(
            StatusCode::FORBIDDEN,
            "AndroidEmulator's proxy refused this destination: it is this computer or a link-local address.\n",
        )
    }

    /// Records `text` for a request the proxy can't take now (503).
    fn unavailable(
        &self,
        conn: u64,
        target: &Target,
        method: &Method,
        text: &str,
    ) -> Response<Body> {
        self.ctx
            .record_local(conn, target, method, FlowState::Error(text.into()));
        check::plain(
            StatusCode::SERVICE_UNAVAILABLE,
            "AndroidEmulator's proxy can't open this connection now.\n",
        )
    }

    async fn on_connect(
        &mut self,
        relay: SocketAddr,
        conn: u64,
        mut req: Request<Body>,
    ) -> RequestOrResponse {
        let Some(target) = Target::of(&req) else {
            return check::plain(StatusCode::BAD_REQUEST, "The CONNECT names no host.\n").into();
        };
        let method = req.method().clone();
        if let Err(r) = self.ctx.policy.check_host(&target.host, target.port) {
            return self.refuse(conn, &target, &method, r).into();
        }
        // A tunnel that turns out to be neither TLS nor HTTP is relayed by
        // hudsucker straight to the CONNECT's authority, past our connector
        // and any upstream proxy: so it is resolved and checked here, in
        // upstream mode too, and pointed at our pinned dial for those
        // addresses. The check host is never resolved: its dial has no
        // address, so a raw tunnel to it fails.
        let addrs = if is_check_host(&target.host) {
            Vec::new()
        } else {
            match self.ctx.policy.resolve(&target.host, target.port).await {
                Ok(addrs) => addrs,
                Err(e) => {
                    return self
                        .refuse_with(conn, &target, &method, resolve_refusal(&e))
                        .into();
                }
            }
        };
        let dial = match self.open_dial(addrs, &target, &method, conn).await {
            Ok(dial) => dial,
            Err(res) => return (*res).into(),
        };
        let pinned = dial.addr().to_string();
        match pinned.parse::<http::Uri>() {
            Ok(uri) => *req.uri_mut() = uri,
            Err(_) => {
                return check::plain(StatusCode::BAD_REQUEST, "The CONNECT names no host.\n")
                    .into();
            }
        }
        let tunnel = Tunnel {
            host: target.host.clone(),
            dial,
            started: OffsetDateTime::now_utc(),
            used: false,
        };
        match self.ctx.add_tunnel(relay, tunnel) {
            Ok(id) => {
                self.tunnel = Some(TunnelRef {
                    id,
                    host: target.host,
                    port: target.port,
                    pinned,
                });
                req.into()
            }
            Err(text) => self.unavailable(conn, &target, &method, text).into(),
        }
    }

    /// Opens a pinned dial to `addrs`; `Err` is the response to send.
    async fn open_dial(
        &self,
        addrs: Vec<SocketAddr>,
        target: &Target,
        method: &Method,
        conn: u64,
    ) -> Result<Dial, Box<Response<Body>>> {
        match self
            .ctx
            .dialer
            .open_shared(addrs, &self.ctx.dial_share)
            .await
        {
            Ok(dial) => Ok(dial),
            Err(OpenError::Busy) => {
                tracing::debug!("the proxy's pinned dials are all in use");
                let text = "Too many connections through the proxy at once";
                Err(Box::new(self.unavailable(conn, target, method, text)))
            }
            Err(e) => {
                tracing::warn!(error = %e, "the proxy could not open a pinned dial");
                self.ctx.record_local(
                    conn,
                    target,
                    method,
                    FlowState::Error(format!("The proxy could not open a connection ({e})")),
                );
                Err(Box::new(check::plain(
                    StatusCode::BAD_GATEWAY,
                    "AndroidEmulator's proxy could not reach the server.\n",
                )))
            }
        }
    }

    /// A WebSocket upgrade: hudsucker connects it itself (not through our
    /// connector or an upstream proxy), so it goes through a pinned dial to
    /// checked addresses, in upstream mode too. Not inspected (M3b); only
    /// valid upgrades to `http://` targets are passed (over TLS it isn't
    /// supported yet). One dial per request stream: a new upgrade drops
    /// the previous one's.
    async fn on_upgrade(
        &self,
        relay: SocketAddr,
        conn: u64,
        target: &Target,
        mut req: Request<Body>,
    ) -> RequestOrResponse {
        let method = req.method().clone();
        if target.scheme != "http" {
            let tls = target.scheme == "https" || target.scheme == "wss";
            let text = if tls { WSS_TEXT } else { UPGRADE_SCHEME_TEXT };
            self.ctx
                .record_local(conn, target, &method, FlowState::Error(text.into()));
            return check::plain(
                StatusCode::NOT_IMPLEMENTED,
                "AndroidEmulator's proxy passes WebSockets only for http:// URLs (not over TLS yet).\n",
            )
            .into();
        }
        if !valid_ws_handshake(&req) {
            self.ctx.record_local(
                conn,
                target,
                &method,
                FlowState::Error(BAD_UPGRADE_TEXT.into()),
            );
            return check::plain(StatusCode::BAD_REQUEST, "Not a valid WebSocket upgrade.\n")
                .into();
        }
        let addrs = match self.ctx.policy.resolve(&target.host, target.port).await {
            Ok(addrs) => addrs,
            Err(e) => {
                return self
                    .refuse_with(conn, target, &method, resolve_refusal(&e))
                    .into();
            }
        };
        let dial = match self.open_dial(addrs, target, &method, conn).await {
            Ok(dial) => dial,
            Err(res) => return (*res).into(),
        };
        // The client's Host header stays; only where hudsucker connects
        // changes.
        match with_authority(req.uri(), &dial.addr().to_string()) {
            Some(uri) => *req.uri_mut() = uri,
            None => {
                return check::plain(StatusCode::BAD_REQUEST, "The request names no host.\n")
                    .into();
            }
        }
        let slot = self.tunnel.as_ref().map(|t| t.id);
        if let Err(text) = self.ctx.set_upgrade(relay, slot, dial) {
            return self.unavailable(conn, target, &method, text).into();
        }
        self.ctx
            .record_local(conn, target, &method, FlowState::Complete);
        req.into()
    }

    fn on_check(&self, conn: u64, target: &Target, req: &Request<Body>) -> RequestOrResponse {
        if target.scheme == "https" {
            self.ctx.checks.hit(&target.path);
        }
        let res = check::page();
        let id = self.ctx.store.begin(
            target.new_flow(&self.ctx, conn, req.method()),
            headers_of(req.headers()),
        );
        self.ctx
            .store
            .respond(id, res.status().as_u16(), headers_of(res.headers()));
        let sink = self.ctx.store.body_sink(id, Side::Response);
        let store = Arc::clone(&self.ctx.store);
        res.map(|b| {
            tee_body_then(b, sink, move |end| {
                store.finish(id, end_state(end));
            })
        })
        .into()
    }
}

fn end_state(end: End) -> FlowState {
    match end {
        End::Complete => FlowState::Complete,
        End::Error(e) => FlowState::Error(e),
    }
}

impl Clone for FlowHandler {
    fn clone(&self) -> Self {
        FlowHandler {
            ctx: Arc::clone(&self.ctx),
            current: None,
            tunnel: self.tunnel.clone(),
        }
    }
}

impl Drop for FlowHandler {
    fn drop(&mut self) {
        // The request was dropped before a response (the client went away).
        if let Some((id, _)) = self.current.take() {
            self.ctx.store.finish(
                id,
                FlowState::Error("The request was cancelled before a response".into()),
            );
        }
    }
}

impl HttpHandler for FlowHandler {
    async fn handle_request(
        &mut self,
        hctx: &HttpContext,
        req: Request<Body>,
    ) -> RequestOrResponse {
        let Some(conn) = self.ctx.conn_id(hctx.client_addr) else {
            // Not through our relay (someone connected to the inner port):
            // refused, and over HTTP/1 the connection is closed after it.
            tracing::debug!("a connection to the inner port didn't come through the relay");
            let mut res = check::plain(StatusCode::FORBIDDEN, "Not a proxy connection.\n");
            if req.version() != Version::HTTP_2 {
                res.headers_mut().insert(
                    http::header::CONNECTION,
                    http::HeaderValue::from_static("close"),
                );
            }
            return res.into();
        };
        if req.method() == Method::CONNECT {
            return self.on_connect(hctx.client_addr, conn, req).await;
        }
        self.ctx.request_seen(conn);
        let mut req = req;
        if let Some(t) = &self.tunnel {
            self.ctx.inspected(hctx.client_addr, t.id);
            // hudsucker gives HTTP/1 requests inside a tunnel the CONNECT's
            // (pinned) authority: put the name back, so upstream TLS checks
            // it and the connector checks its addresses again.
            if req.version() != Version::HTTP_2
                && req
                    .uri()
                    .authority()
                    .is_some_and(|a| a.as_str() == t.pinned)
                && let Some(uri) = with_authority(req.uri(), &authority_text(&t.host, t.port))
            {
                *req.uri_mut() = uri;
            }
        }
        let Some(target) = Target::of(&req) else {
            return check::plain(StatusCode::BAD_REQUEST, "The request names no host.\n").into();
        };
        if is_check_host(&target.host) {
            return self.on_check(conn, &target, &req);
        }
        let method = req.method().clone();
        if let Err(r) = self.ctx.policy.check_host(&target.host, target.port) {
            return self.refuse(conn, &target, &method, r).into();
        }
        if is_upgrade(&req) {
            return self.on_upgrade(hctx.client_addr, conn, &target, req).await;
        }
        let id = self.ctx.store.begin(
            target.new_flow(&self.ctx, conn, &method),
            headers_of(req.headers()),
        );
        self.current = Some((id, target.host));
        let sink = self.ctx.store.body_sink(id, Side::Request);
        req.map(|b| tee_body(b, sink)).into()
    }

    async fn handle_response(
        &mut self,
        _hctx: &HttpContext,
        res: Response<Body>,
    ) -> Response<Body> {
        let Some((id, host)) = self.current.take() else {
            return res;
        };
        tracing::debug!(host = %host, status = res.status().as_u16(), "response");
        self.ctx
            .store
            .respond(id, res.status().as_u16(), headers_of(res.headers()));
        let sink = self.ctx.store.body_sink(id, Side::Response);
        let store = Arc::clone(&self.ctx.store);
        res.map(|b| {
            tee_body_then(b, sink, move |end| {
                store.finish(id, end_state(end));
            })
        })
    }

    async fn handle_error(
        &mut self,
        _hctx: &HttpContext,
        err: hyper_util::client::legacy::Error,
    ) -> Response<Body> {
        let (status, text, body) = match error_kind(&err) {
            ErrorKind::Busy => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Too many server connections at once".to_string(),
                "AndroidEmulator's proxy has too many server connections open; try again.\n",
            ),
            ErrorKind::Timeout => (
                StatusCode::GATEWAY_TIMEOUT,
                RESPONSE_TIMEOUT_TEXT.to_string(),
                "The server didn't answer AndroidEmulator's proxy in time.\n",
            ),
            ErrorKind::Other => (
                StatusCode::BAD_GATEWAY,
                error_text(&err),
                "AndroidEmulator's proxy could not reach the server.\n",
            ),
        };
        if let Some((id, host)) = self.current.take() {
            tracing::info!(host = %host, status = status.as_u16(), "the proxy could not reach a server");
            self.ctx.store.finish(id, FlowState::Error(text));
        }
        check::plain(status, body)
    }

    /// hudsucker read a tunnel's first bytes (this handler is the one that
    /// took its CONNECT).
    async fn should_intercept_connect(&mut self, hctx: &HttpContext, _req: &Request<Body>) -> bool {
        if let Some(t) = &self.tunnel {
            self.ctx.tunnel_used(hctx.client_addr, t.id);
        }
        true
    }

    async fn should_intercept_tls(&mut self, hctx: &HttpContext, hello: ClientHello<'_>) -> bool {
        if let Some(conn) = self.ctx.conn_id(hctx.client_addr) {
            if let Some(t) = &self.tunnel {
                self.ctx.inspected(hctx.client_addr, t.id);
            }
            let host = hello
                .server_name()
                .map(str::to_string)
                .or(self.tunnel.as_ref().map(|t| t.host.clone()))
                .unwrap_or_default();
            self.ctx.start_pending(conn, host);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_detection() {
        let req = Request::builder()
            .uri("http://h/")
            .header("connection", "keep-alive, Upgrade")
            .header("upgrade", "websocket")
            .body(())
            .unwrap();
        assert!(is_upgrade(&req));
        let plain = Request::builder().uri("http://h/").body(()).unwrap();
        assert!(!is_upgrade(&plain));
    }

    /// hyper-tungstenite reads the raw bytes, so a value that isn't valid
    /// text must still count, or an upgrade would slip past the checks.
    #[test]
    fn obs_text_connection_header_is_still_an_upgrade() {
        let req = Request::builder()
            .uri("http://h/")
            .header(
                "connection",
                http::HeaderValue::from_bytes(b"\xff\xfe, Upgrade").unwrap(),
            )
            .header(
                "upgrade",
                http::HeaderValue::from_bytes(b"websocket, \x80x").unwrap(),
            )
            .body(())
            .unwrap();
        assert!(is_upgrade(&req));
    }

    #[test]
    fn target_of_absolute_and_origin_form() {
        let req = Request::builder()
            .uri("http://example.com:8080/a?b=1")
            .body(())
            .unwrap();
        let t = Target::of(&req).unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("example.com", 8080, "/a?b=1")
        );
        let req = Request::builder()
            .uri("/x")
            .header("host", "example.org")
            .body(())
            .unwrap();
        let t = Target::of(&req).unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.scheme.as_str()),
            ("example.org", 80, "http")
        );
        let none = Request::builder().uri("/x").body(()).unwrap();
        assert!(Target::of(&none).is_none());
    }

    #[test]
    fn error_text_joins_causes_once() {
        let io = std::io::Error::other("invalid peer certificate: UnknownIssuer");
        let text = error_text(&io);
        assert_eq!(text, "invalid peer certificate: UnknownIssuer");
    }

    #[test]
    fn raw_tunnel_states() {
        let error = |s: FlowState| matches!(s, FlowState::Error(_));
        // Cut while reaching the server: an error, not complete.
        assert_eq!(
            raw_tunnel_state("a.test", DialState::Connecting, true),
            FlowState::Error(CANCELLED_TEXT.into())
        );
        assert!(error(raw_tunnel_state(
            "a.test",
            DialState::Failed("x".into()),
            true
        )));
        // Bytes came but the proxy never connected it.
        assert!(error(raw_tunnel_state("a.test", DialState::Waiting, true)));
        // A CONNECT that never carried a byte is noted, not complete.
        assert_eq!(
            raw_tunnel_state("a.test", DialState::Waiting, false),
            FlowState::Error(NO_DATA_TEXT.into())
        );
        assert_eq!(MAX_TUNNELS, 16);
        assert_eq!(
            raw_tunnel_state("a.test", DialState::Finished, true),
            FlowState::Complete
        );
        assert!(error(raw_tunnel_state(
            crate::CHECK_HOST,
            DialState::Finished,
            true
        )));
    }

    #[test]
    fn ws_handshake_needs_key_and_version_13() {
        let req = |key: bool, version: &str| {
            let mut b = Request::builder().uri("http://h/");
            if key {
                b = b.header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
            }
            b.header("sec-websocket-version", version).body(()).unwrap()
        };
        assert!(valid_ws_handshake(&req(true, "13")));
        assert!(!valid_ws_handshake(&req(false, "13")));
        assert!(!valid_ws_handshake(&req(true, "8")));
    }
}
