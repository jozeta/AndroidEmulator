//! The hudsucker handler: turns proxied exchanges into flows.
//!
//! Requests and responses are forwarded unchanged, unless an enabled Match &
//! Replace rule changed one, Remove HSTS took a response's
//! `Strict-Transport-Security` headers out, or the owner edited one at an
//! Intercept breakpoint; then the flow stores the version sent on and keeps
//! the original. Rules run off the async workers, within their time budget;
//! a message whose rules ran out of time goes on as it came.
//! Bodies are teed raw into the store as sent. Destinations on the host
//! itself are refused, and an edit never changes where a request goes. An
//! intercepted TLS connection that sends no request within the timer, or is
//! closed by the client first, becomes a `TlsRejected` flow. A WebSocket
//! upgrade is answered here (see `ws`): never held, never rewritten by
//! rules, connected to checked addresses also in upstream mode; over
//! HTTP/2 (RFC 8441) it is refused with a reason. Logs carry the host and
//! status only, never headers, bodies, paths or messages.

use std::collections::{HashMap, HashSet};
use std::error::Error as StdError;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Version};
use hudsucker::hyper::body::{Body as HttpBody, Bytes};
use hudsucker::hyper::{Request, Response};
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use rustls::server::ClientHello;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

use crate::check::{self, Checks, is_check_host};
use crate::collect::{Collected, collect_capped, keeping, resume, with_trailers};
use crate::dest::{Policy, Refusal, ResolveError};
use crate::dial::{CANCELLED_TEXT, Dial, DialState, Dialer, OpenError};
use crate::flow::{
    EditMark, FlowId, FlowState, FlowSummary, Header, NewFlow, Origin, Original, Protocol, Side,
    Transport, path_without_query,
};
use crate::intercept::{
    BufferPermit, HeldBody, HeldKind, InterceptConfig, InterceptHub, PauseFacts, Pending, Verdict,
};
use crate::raw::{
    HOP_BY_HOP, MAX_EDIT_BODY, RequestHead, ResponseHead, editable_text, fix_framing,
    fix_request_framing, parse_request_head, parse_response_head, render_request_head,
    render_response_head,
};
use crate::rules::{BodySkip, EditableMessage, RuleOutcome, RuleSet, RuleSide};
use crate::store::FlowStore;
use crate::tee::{End, tee_body, tee_body_then};
use crate::upstream::{ServerBusy, ServerSlots, Upstream, is_response_timeout};
use crate::ws::{self, Answer, Socket};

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
    /// Held requests and responses (shared by every listener).
    pub intercept: Arc<InterceptHub>,
    /// Milliseconds an intercepted TLS connection may stay without a
    /// request (shared with the engine, so a change applies at once).
    pub tls_timeout_ms: Arc<AtomicU64>,
    /// Set when this listener is about to stop (a restart moves the device
    /// to a new one): nothing it serves is held any more.
    pub draining: Arc<AtomicBool>,
    /// The engine's Remove HSTS switches (see [`StripHsts`]).
    pub strip_hsts: StripHsts,
    /// The engine's Match & Replace rules (see [`SharedRules`]).
    pub rules: SharedRules,
    /// Our relay's socket (as hudsucker sees the client) → the connection.
    conns: Mutex<HashMap<SocketAddr, Conn>>,
    /// Intercepted TLS connections that haven't sent a request yet.
    pending: Mutex<HashMap<u64, PendingTls>>,
    next_token: AtomicU64,
    /// This listener's pinned dials (its share of the engine's).
    dial_share: Arc<AtomicUsize>,
    /// What WebSockets connect with (the engine sets it; without it an
    /// upgrade gets 503).
    pub ws: Option<WsDeps>,
    /// Cancelled when the listener stops: its open WebSockets end.
    ws_cancel: CancellationToken,
}

/// The upstream settings (for `wss` server checks) and the listener's
/// server slots (one held per open WebSocket).
pub(crate) struct WsDeps {
    pub upstream: Arc<Upstream>,
    pub slots: Arc<ServerSlots>,
}

/// Tunnels one connection may hold at once (the h2 stream limit).
const MAX_TUNNELS: usize = 16;

#[derive(Debug)]
struct Conn {
    id: u64,
    /// CONNECTs on this connection not (yet) inspected, by tunnel id.
    tunnels: HashMap<u64, Tunnel>,
    /// One of our internal connections from a transparent HTTP listener
    /// (M7 F21): the original port of its origin-form requests.
    redirect_http: Option<u16>,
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

const UPGRADE_SCHEME_TEXT: &str =
    "The proxy passes WebSocket upgrades only for http, https, ws and wss URLs";
/// The error of a WebSocket over HTTP/2 (RFC 8441), which the proxy never
/// offers (clients then use HTTP/1.1).
const H2_WS_TEXT: &str =
    "WebSockets over HTTP/2 aren't passed by the proxy; the app can use HTTP/1.1 instead";
const WS_BUSY_TEXT: &str = "Too many server connections at once";
const BAD_UPGRADE_TEXT: &str = "Not a valid WebSocket upgrade (HTTP/1.1, key and version 13)";
const CHECK_TUNNEL_TEXT: &str = "The proxy refused it: a tunnel to the check host that isn't TLS";
const UNUSED_TUNNEL_TEXT: &str = "The tunnel closed before the proxy connected it";
const TOO_MANY_TEXT: &str = "Too many tunnels at once on one connection";
const GONE_TEXT: &str = "The connection closed before the tunnel opened";
const NO_DATA_TEXT: &str = "Tunnel closed without data";
/// The error of a request whose server stayed silent too long.
pub(crate) const RESPONSE_TIMEOUT_TEXT: &str = "The server didn't answer within 3 minutes";
/// The error of a flow dropped at a breakpoint, and what the device gets.
const DROPPED_TEXT: &str = "Dropped in Intercept";
const DROPPED_REQUEST: &str = "AndroidEmulator's proxy dropped this request in Intercept.\n";
const DROPPED_RESPONSE: &str = "AndroidEmulator's proxy dropped this response in Intercept.\n";
const CANCELLED_REQUEST_TEXT: &str = "The request was cancelled before a response";
const CANCELLED_RESPONSE_TEXT: &str =
    "The device's connection closed before the response was sent on";
/// The name a response changed by Remove HSTS shows under rules applied.
pub const REMOVE_HSTS_RULE: &str = "Remove HSTS";

/// The note a flow gets when its rules ran out of time: it went on as it
/// came (shown with the names of the rules that changed a flow).
pub const RULES_TIMED_OUT: &str = "Rules took too long; forwarded unchanged";

/// The Match & Replace rules in use (one for the engine, so a change
/// reaches every listener at once).
pub(crate) type SharedRules = Arc<RwLock<Option<Arc<RuleSet>>>>;

/// The devices whose responses lose their `Strict-Transport-Security`
/// headers (one set for the engine, so it outlives a listener restart).
pub(crate) type StripHsts = Arc<RwLock<HashSet<String>>>;

/// A held body that takes longer than this to arrive is held head-only.
const HOLD_BODY_WAIT: Duration = Duration::from_secs(30);
/// How long body rules wait for a body without a stated length (a stream
/// that isn't marked as one must not stall for long).
const RULES_UNSIZED_WAIT: Duration = Duration::from_secs(5);
/// How long a `package:` condition waits for the connection's app.
const PACKAGE_WAIT: Duration = Duration::from_millis(2500);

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
        intercept: Arc<InterceptHub>,
        tls_timeout_ms: Arc<AtomicU64>,
    ) -> ListenerCtx {
        ListenerCtx {
            device,
            store,
            policy,
            dialer,
            checks,
            intercept,
            tls_timeout_ms,
            draining: Arc::new(AtomicBool::new(false)),
            strip_hsts: StripHsts::default(),
            rules: SharedRules::default(),
            conns: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            dial_share: Arc::new(AtomicUsize::new(0)),
            ws: None,
            ws_cancel: CancellationToken::new(),
        }
    }

    /// The rules in use when any is for `side`.
    fn rules_for(&self, side: RuleSide) -> Option<Arc<RuleSet>> {
        self.rules
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|r| r.applies_to(side))
            .map(Arc::clone)
    }

    /// Whether Remove HSTS is on for this listener's device now.
    fn strips_hsts(&self) -> bool {
        self.strip_hsts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&self.device)
    }

    /// The relay connected `relay` (its end of the inner socket) for `conn`.
    /// `redirect_http`: an internal connection from a transparent HTTP
    /// listener, with the original port of its requests.
    pub fn opened(&self, relay: SocketAddr, conn: u64, redirect_http: Option<u16>) {
        lock(&self.conns).insert(
            relay,
            Conn {
                id: conn,
                tunnels: HashMap::new(),
                redirect_http,
            },
        );
    }

    /// The original port of a transparent HTTP connection's requests.
    fn redirect_http(&self, relay: SocketAddr) -> Option<u16> {
        lock(&self.conns).get(&relay).and_then(|c| c.redirect_http)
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

    /// Forgets everything, cuts every pinned dial and ends every open
    /// WebSocket (the listener stopped).
    pub fn clear(&self) {
        self.ws_cancel.cancel();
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

pub(crate) fn headers_of(map: &http::HeaderMap) -> Vec<Header> {
    map.iter()
        .map(|(name, value)| Header {
            name: name.as_str().to_string(),
            value: value.as_bytes().to_vec(),
        })
        .collect()
}

/// Whether an edit changed the body: `edited` is the body the edit sends
/// (`None`: the body goes on as it came), `held` the whole body as read
/// (`None`: not read in full, so an edited body replaces bytes never held).
fn body_differs(edited: Option<&[u8]>, held: Option<&Bytes>) -> bool {
    edited.is_some_and(|e| held.is_none_or(|h| h.as_ref() != e))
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

/// The absolute URI of a redirected app's origin-form request: `http`, the
/// `Host` header's name (without its port) and the port it connected to.
fn redirect_uri<B>(req: &Request<B>, port: u16) -> Option<http::Uri> {
    let value = req.headers().get(http::header::HOST)?.to_str().ok()?;
    let host: http::uri::Authority = value.parse().ok()?;
    with_authority(req.uri(), &authority_text(host.host(), port))
}

/// `host:port` for a URI authority (IPv6 in brackets).
pub(crate) fn authority_text(host: &str, port: u16) -> String {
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
pub(crate) fn error_text(err: &(dyn StdError + 'static)) -> String {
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
    current: Option<Current>,
    tunnel: Option<TunnelRef>,
}

/// The flow a handler is carrying, until its response is on its way.
struct Current {
    id: FlowId,
    conn: u64,
    host: String,
    /// The flow as a pause condition sees it (built like its `NewFlow`,
    /// kept up to date with edits).
    summary: FlowSummary,
    /// A `package:` condition already waited for the connection's app.
    package_waited: bool,
    /// The server's response arrived (it may be held).
    responded: bool,
}

/// A body read for a hold: whole (at most `MAX_EDIT_BODY`), or what came
/// before the cap or the wait ran out and the rest of the stream.
enum HeldRead {
    Whole(Bytes),
    Partial { prefix: Bytes, rest: Body },
}

impl HeldRead {
    /// Reads up to `MAX_EDIT_BODY` for at most [`HOLD_BODY_WAIT`]; `Err`
    /// when the body failed.
    async fn of(body: Body) -> Result<HeldRead, String> {
        match collect_capped(body, MAX_EDIT_BODY, HOLD_BODY_WAIT).await {
            Collected::Whole(b) => Ok(HeldRead::Whole(b)),
            // A hold can't edit a body with trailers: shown as too large.
            Collected::Trailed { data, trailers } => Ok(HeldRead::Partial {
                prefix: data,
                rest: with_trailers(Bytes::new(), trailers),
            }),
            Collected::Over { prefix, rest } | Collected::Slow { prefix, rest } => {
                Ok(HeldRead::Partial { prefix, rest })
            }
            Collected::Failed(e) => Err(e),
        }
    }

    fn whole(&self) -> Option<&Bytes> {
        match self {
            HeldRead::Whole(b) => Some(b),
            HeldRead::Partial { .. } => None,
        }
    }

    /// The body as the owner sees it.
    fn view(&self) -> HeldBody {
        match self {
            HeldRead::Whole(b) if b.is_empty() => HeldBody::Empty,
            HeldRead::Whole(b) => match editable_text(b) {
                Some(text) => HeldBody::Text(text.into()),
                None => HeldBody::Binary {
                    len: u64::try_from(b.len()).unwrap_or(u64::MAX),
                },
            },
            HeldRead::Partial { .. } => HeldBody::TooLarge,
        }
    }

    /// The body unchanged, every byte and trailer.
    fn into_body(self) -> Body {
        match self {
            HeldRead::Whole(b) => Body::from(b),
            HeldRead::Partial { prefix, rest } => resume(prefix, rest),
        }
    }
}

/// A message's body after the rule step: not read, or read for the rules
/// (whole, or what came before the cap or the wait and the rest; or whole
/// with its trailers) with the buffer room it uses.
enum Prepared {
    Unread(Body),
    Read(HeldRead, Option<BufferPermit>),
    Trailed {
        data: Bytes,
        trailers: HeaderMap,
        permit: Option<BufferPermit>,
    },
}

impl Prepared {
    fn whole(&self) -> Option<&Bytes> {
        match self {
            Prepared::Read(read, _) => read.whole(),
            Prepared::Trailed { data, .. } => Some(data),
            Prepared::Unread(_) => None,
        }
    }

    /// Whether trailers go on after the body (an unread body keeps any it
    /// has).
    fn keeps_trailers(&self) -> bool {
        match self {
            Prepared::Unread(_) | Prepared::Trailed { .. } => true,
            Prepared::Read(read, _) => read.whole().is_none(),
        }
    }

    /// The body as it is; buffered bytes keep their room until sent.
    fn into_body(self) -> Body {
        match self {
            Prepared::Unread(body) => body,
            Prepared::Read(read, permit) => keeping(read.into_body(), permit),
            Prepared::Trailed {
                data,
                trailers,
                permit,
            } => keeping(with_trailers(data, trailers), permit),
        }
    }
}

/// What the rules did to a message.
enum Ruled {
    /// Nothing changed (or the rules couldn't run): it goes on as it came.
    Same,
    /// Changed: the message as rewritten and the names of the rules.
    Changed(EditableMessage, Vec<String>),
}

/// Whether a message pauses: passed on with its body untouched, or to be
/// held with what was read of its body (and the buffer room it uses).
enum Pause {
    Pass(Body),
    Hold(HeldRead, Option<BufferPermit>),
}

/// Whether a hold ended with the message going on, or with an answer the
/// proxy gives the device itself.
enum Passed<T> {
    On(T),
    Answer(Response<Body>),
}

impl<T> Passed<T> {
    fn map(self, f: impl FnOnce(T) -> T) -> Passed<T> {
        match self {
            Passed::On(t) => Passed::On(f(t)),
            answer @ Passed::Answer(_) => answer,
        }
    }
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

    /// A WebSocket upgrade, answered here (hudsucker's own WebSocket code
    /// would connect past our checks): resolved and checked, also in
    /// upstream mode (which WebSockets never use), connected to those
    /// addresses (TLS with the upstream settings' verifier for `wss`) with
    /// one server slot held for the socket's life, and relayed with every
    /// message recorded. Never held at a breakpoint, never rewritten by
    /// rules. A server that refuses the upgrade has its answer passed on.
    async fn on_upgrade(
        &self,
        conn: u64,
        target: &Target,
        mut req: Request<Body>,
    ) -> RequestOrResponse {
        let method = req.method().clone();
        if target.scheme != "ws" && target.scheme != "wss" {
            self.ctx.record_local(
                conn,
                target,
                &method,
                FlowState::Error(UPGRADE_SCHEME_TEXT.into()),
            );
            return check::plain(
                StatusCode::NOT_IMPLEMENTED,
                "AndroidEmulator's proxy passes WebSockets only for http, https, ws and wss URLs.\n",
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
        let Some(deps) = self.ctx.ws.as_ref() else {
            return self
                .unavailable(conn, target, &method, "WebSockets aren't set up")
                .into();
        };
        let addrs = match self.ctx.policy.resolve(&target.host, target.port).await {
            Ok(addrs) => addrs,
            Err(e) => {
                return self
                    .refuse_with(conn, target, &method, resolve_refusal(&e))
                    .into();
            }
        };
        // The request as the server gets it: origin-form, HTTP/1.1, the
        // client's headers (its Host, key and subprotocol) without
        // extensions.
        let client_upgrade = hyper::upgrade::on(&mut req);
        let (mut parts, _) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        parts.uri = path.parse().unwrap_or_else(|_| http::Uri::from_static("/"));
        parts.version = Version::HTTP_11;
        ws::without_extensions(&mut parts.headers);
        if !parts.headers.contains_key(http::header::HOST)
            && let Ok(host) = HeaderValue::from_str(&authority_text(&target.host, target.port))
        {
            parts.headers.insert(http::header::HOST, host);
        }
        let store = Arc::clone(&self.ctx.store);
        let id = store.begin(
            target.new_flow(&self.ctx, conn, &method),
            headers_of(&parts.headers),
        );
        let Ok(permits) = deps.slots.acquire().await else {
            store.finish(id, FlowState::Error(WS_BUSY_TEXT.into()));
            return check::plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "AndroidEmulator's proxy has too many server connections open; try again.\n",
            )
            .into();
        };
        let tls = if target.scheme == "wss" {
            match deps.upstream.ws_tls() {
                Ok(cfg) => Some((cfg, target.host.as_str())),
                Err(text) => return ws_failed(&store, id, text),
            }
        } else {
            None
        };
        let server_req = Request::from_parts(parts, http_body_util::Empty::new());
        match ws::handshake(addrs, tls, server_req).await {
            Err(text) => ws_failed(&store, id, text),
            Ok(Answer::Refused(res)) => {
                tracing::debug!(host = %target.host, status = res.status().as_u16(), "a server refused a WebSocket upgrade");
                store.respond(id, res.status().as_u16(), headers_of(res.headers()));
                let (mut parts, body) = res.into_parts();
                for name in HOP_BY_HOP {
                    parts.headers.remove(name);
                }
                let sink = store.body_sink(id, Side::Response);
                let body = tee_body_then(Body::from(body), sink, move |end| {
                    // The server connection goes with the body.
                    drop(permits);
                    store.finish(id, end_state(end));
                });
                Response::from_parts(parts, body).into()
            }
            Ok(Answer::Switched { head, io }) => {
                tracing::debug!(host = %target.host, "WebSocket opened");
                let mut shown = head.headers.clone();
                ws::without_extensions(&mut shown);
                store.respond(
                    id,
                    StatusCode::SWITCHING_PROTOCOLS.as_u16(),
                    headers_of(&shown),
                );
                let socket = Socket {
                    store,
                    id,
                    cancel: self.ctx.ws_cancel.clone(),
                    permits,
                };
                tokio::spawn(socket.run(client_upgrade, io));
                ws::switching_response(head, Body::empty()).into()
            }
        }
    }

    /// A WebSocket over HTTP/2 (an extended CONNECT, RFC 8441): refused
    /// with a reason. The proxy never offers it, so only a client that
    /// ignores that gets here.
    fn refuse_h2_websocket(&self, conn: u64, req: &Request<Body>) -> RequestOrResponse {
        if let Some(mut target) = Target::of(req) {
            target.scheme = ws::ws_scheme(&target.scheme).unwrap_or("ws").into();
            target.path = req
                .uri()
                .path_and_query()
                .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
            self.ctx.record_local(
                conn,
                &target,
                req.method(),
                FlowState::Error(H2_WS_TEXT.into()),
            );
        }
        check::plain(
            StatusCode::NOT_IMPLEMENTED,
            "AndroidEmulator's proxy doesn't pass WebSockets over HTTP/2; use HTTP/1.1.\n",
        )
        .into()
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

/// A WebSocket that couldn't be opened: the flow's error and a 502.
fn ws_failed(store: &FlowStore, id: FlowId, text: String) -> RequestOrResponse {
    tracing::info!("a WebSocket couldn't be opened to the server");
    store.finish(id, FlowState::Error(text));
    check::plain(
        StatusCode::BAD_GATEWAY,
        "AndroidEmulator's proxy could not open the WebSocket to the server.\n",
    )
    .into()
}

fn end_state(end: End) -> FlowState {
    match end {
        End::Complete => FlowState::Complete,
        End::Error(e) => FlowState::Error(e),
    }
}

/// One rewrite step per side (Decision 1): the body is read up to the edit
/// cap when a rule or the pause condition needs it, the enabled rules run
/// on the message, then the breakpoint may hold it (showing what would be
/// sent); what comes out is forwarded.
impl FlowHandler {
    /// The device's settings when `side` may be held for the current flow:
    /// interception on for that side and the path not a skipped static one.
    fn intercepting(&self, side: Side) -> Option<InterceptConfig> {
        let cur = self.current.as_ref()?;
        if self.ctx.draining.load(Ordering::SeqCst) {
            return None;
        }
        let cfg = self.ctx.intercept.config(&self.ctx.device)?;
        let on = match side {
            Side::Request => cfg.requests,
            Side::Response => cfg.responses,
        };
        let path = path_without_query(&cur.summary.path);
        if !on || (cfg.skip_static)(path) {
            return None;
        }
        // Checked before anything is read: a full queue passes it at once.
        self.ctx.intercept.can_hold(&self.ctx.device).then_some(cfg)
    }

    /// Decides on the head first whether `side` pauses (Decision 1): the
    /// body is read (up to `MAX_EDIT_BODY`, at most [`HOLD_BODY_WAIT`], in
    /// the device's buffer budget) only when the item will be held or the
    /// condition looks at the body. A body read for the condition alone is
    /// passed on untouched when it doesn't match. Out of budget, an item to
    /// hold is held head-only, and a condition on the body doesn't match.
    /// The room is kept by the outgoing body until it has been sent. A body
    /// the rules read already is not read again. `Err` when the body failed
    /// while being read.
    async fn pause_read(
        &self,
        cfg: &InterceptConfig,
        side: Side,
        summary: &mut FlowSummary,
        headers: &[Header],
        body: Prepared,
    ) -> Result<Pause, String> {
        let needs_body = cfg.needs_body(side);
        if let Some(head) = &cfg.head_when {
            let facts = PauseFacts {
                side,
                summary,
                headers,
                body: None,
            };
            if !head(&facts) {
                return Ok(Pause::Pass(body.into_body()));
            }
        }
        if let Some(when) = &cfg.when
            && !needs_body
        {
            let facts = PauseFacts {
                side,
                summary,
                headers,
                body: None,
            };
            if !when(&facts) {
                return Ok(Pause::Pass(body.into_body()));
            }
        }
        let (read, permit) = match body {
            Prepared::Read(read, permit) => (read, permit),
            // A hold can't edit a body with trailers: shown as too large.
            Prepared::Trailed {
                data,
                trailers,
                permit,
            } => (
                HeldRead::Partial {
                    prefix: data,
                    rest: with_trailers(Bytes::new(), trailers),
                },
                permit,
            ),
            Prepared::Unread(body) => {
                let Some(permit) = self.ctx.intercept.reserve_buffer(&self.ctx.device) else {
                    if needs_body {
                        return Ok(Pause::Pass(body));
                    }
                    let unread = HeldRead::Partial {
                        prefix: Bytes::new(),
                        rest: body,
                    };
                    return Ok(Pause::Hold(unread, None));
                };
                (HeldRead::of(body).await?, Some(permit))
            }
        };
        if let Some(b) = read.whole() {
            let len = u64::try_from(b.len()).unwrap_or(u64::MAX);
            match side {
                Side::Request => summary.req_size = len,
                Side::Response => summary.res_size = len,
            }
        }
        if let Some(when) = &cfg.when
            && needs_body
        {
            let facts = PauseFacts {
                side,
                summary,
                headers,
                body: read.whole().map(|b| &b[..]),
            };
            if !when(&facts) {
                // Still buffered until it has left: the body keeps the room.
                return Ok(Pause::Pass(keeping(read.into_body(), permit)));
            }
        }
        Ok(Pause::Hold(read, permit))
    }

    /// The connection's app for a pause condition: waited for (once per
    /// flow, at most [`PACKAGE_WAIT`]) when the condition names `package:`.
    async fn package(&mut self, cfg: &InterceptConfig) -> Option<String> {
        let ctx = Arc::clone(&self.ctx);
        let cur = self.current.as_mut()?;
        if cfg.waits_for_package && !cur.package_waited {
            cur.package_waited = true;
            ctx.store
                .wait_conn_package(&ctx.device, cur.conn, PACKAGE_WAIT)
                .await
        } else {
            ctx.store.conn_package(&ctx.device, cur.conn)
        }
    }

    /// Ends the current flow with `text` (the proxy answers the device).
    fn end_current(&mut self, text: &str) {
        if let Some(cur) = self.current.take() {
            self.ctx
                .store
                .finish(cur.id, FlowState::Error(text.to_string()));
        }
    }

    async fn intercept_request(&mut self, req: Request<Body>) -> Passed<Request<Body>> {
        let (parts, body) = req.into_parts();
        // Rules first, then the breakpoint (Decision 1).
        let (parts, body) = match self.request_rules(parts, body).await {
            Ok(rewritten) => rewritten,
            Err(answer) => return Passed::Answer(*answer),
        };
        let Some(cfg) = self.intercepting(Side::Request) else {
            return Passed::On(Request::from_parts(parts, body.into_body()));
        };
        let package = self.package(&cfg).await;
        let Some(cur) = &self.current else {
            return Passed::On(Request::from_parts(parts, body.into_body()));
        };
        let id = cur.id;
        let mut summary = cur.summary.clone();
        summary.package = package;
        let headers = headers_of(&parts.headers);
        let (read, permit) = match self
            .pause_read(&cfg, Side::Request, &mut summary, &headers, body)
            .await
        {
            Ok(Pause::Hold(read, permit)) => (read, permit),
            Ok(Pause::Pass(body)) => return Passed::On(Request::from_parts(parts, body)),
            Err(e) => {
                self.end_current(&format!("The request body could not be read ({e})"));
                return Passed::Answer(check::plain(
                    StatusCode::BAD_REQUEST,
                    "AndroidEmulator's proxy could not read the request body.\n",
                ));
            }
        };
        // The owner sees where it goes: the destination's Host, as sent.
        let host = sent_host(&parts.uri);
        let shown: Vec<Header> = if host.is_some() {
            headers
                .into_iter()
                .filter(|h| !h.name.eq_ignore_ascii_case("host"))
                .collect()
        } else {
            headers
        };
        let head = request_text(
            parts.method.as_str(),
            &summary.path,
            &shown,
            host.as_deref(),
        );
        let item = Pending {
            kind: HeldKind::Request,
            flow: id,
            summary,
            head: head.into(),
            body: read.view(),
        };
        let passed = match self
            .ctx
            .intercept
            .try_hold(&self.ctx.device, item, &self.ctx.draining)
            .await
        {
            None => Passed::On(Request::from_parts(parts, read.into_body())),
            Some((verdict, outcome)) => {
                self.ctx.store.set_hold(id, Side::Request, outcome);
                match verdict {
                    Verdict::Forward => Passed::On(Request::from_parts(parts, read.into_body())),
                    Verdict::Drop => {
                        self.end_current(DROPPED_TEXT);
                        Passed::Answer(check::plain(StatusCode::BAD_GATEWAY, DROPPED_REQUEST))
                    }
                    Verdict::Edited { head, body } => self.edited_request(parts, read, &head, body),
                }
            }
        };
        // The outgoing body keeps the buffer room until it has left.
        passed.map(|req| req.map(|b| keeping(b, permit)))
    }

    /// The request as edited: method, target, headers and body from the
    /// owner; the scheme and authority (where it goes) stay.
    fn edited_request(
        &mut self,
        mut parts: http::request::Parts,
        read: HeldRead,
        head: &str,
        body: Option<String>,
    ) -> Passed<Request<Body>> {
        // Checked by the hub already; a failure here sends nothing.
        let edit = parse_request_head(head).ok();
        let method = edit
            .as_ref()
            .and_then(|e| Method::from_bytes(e.method.as_bytes()).ok());
        let uri = edit
            .as_ref()
            .and_then(|e| with_target(&parts.uri, &e.target));
        let (Some(edit), Some(method), Some(uri)) = (edit, method, uri) else {
            return self.unsendable_edit("request");
        };
        let mut headers = without_hop_by_hop(edit.headers);
        // hudsucker sets `Host` from the destination; the edit can't move it.
        headers.retain(|h| !h.name.eq_ignore_ascii_case("host"));
        let original = Original {
            body_changed: body_differs(body.as_deref().map(str::as_bytes), read.whole()),
            head: self.original_request_head(parts.uri.authority().map(|a| a.as_str())),
            body: read.whole().map(|b| b.to_vec()),
        };
        let body = match (body, read) {
            (Some(text), _) => {
                fix_request_framing(&edit.method, &mut headers, text.len());
                Body::from(text)
            }
            (None, HeldRead::Whole(b)) => {
                fix_request_framing(&edit.method, &mut headers, b.len());
                Body::from(b)
            }
            (None, read @ HeldRead::Partial { .. }) => {
                keep_framing(&parts.headers, &mut headers);
                read.into_body()
            }
        };
        let Some(map) = header_map(&headers) else {
            return self.unsendable_edit("request");
        };
        let mut sent = headers;
        join_cookies(&mut sent);
        if let Some(host) = sent_host(&uri) {
            sent.insert(
                0,
                Header {
                    name: "host".into(),
                    value: host.into_bytes(),
                },
            );
        }
        let sent = RequestHead {
            method: edit.method,
            target: edit.target,
            headers: sent,
        };
        if let Some(cur) = self.current.as_mut() {
            cur.summary.method.clone_from(&sent.method);
            cur.summary.path.clone_from(&sent.target);
            let mark = EditMark {
                rules: false,
                hand: true,
            };
            self.ctx
                .store
                .edit_request(cur.id, &sent, mark, Some(original), &[]);
        }
        parts.method = method;
        parts.uri = uri;
        parts.headers = map;
        Passed::On(Request::from_parts(parts, body))
    }

    /// The request head as the device sent it, from the stored (capped)
    /// headers.
    fn original_request_head(&self, authority: Option<&str>) -> String {
        let Some(d) = self
            .current
            .as_ref()
            .and_then(|cur| self.ctx.store.detail(cur.id))
        else {
            return String::new();
        };
        request_text(
            &d.summary.method,
            &d.summary.path,
            &d.req_headers,
            authority,
        )
    }

    async fn intercept_response(&mut self, res: Response<Body>) -> Passed<Response<Body>> {
        let (parts, body) = res.into_parts();
        // Rules first, then the breakpoint (Decision 1).
        let (parts, body) = match self.response_rules(parts, body).await {
            Ok(rewritten) => rewritten,
            Err(answer) => return Passed::Answer(*answer),
        };
        let Some(cfg) = self.intercepting(Side::Response) else {
            return Passed::On(Response::from_parts(parts, body.into_body()));
        };
        let package = self.package(&cfg).await;
        let Some(cur) = &self.current else {
            return Passed::On(Response::from_parts(parts, body.into_body()));
        };
        let id = cur.id;
        let mut summary = cur.summary.clone();
        let headers = headers_of(&parts.headers);
        summary.package = package;
        summary.status = Some(parts.status.as_u16());
        summary.content_type = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| String::from_utf8_lossy(&h.value).into_owned());
        let (read, permit) = match self
            .pause_read(&cfg, Side::Response, &mut summary, &headers, body)
            .await
        {
            Ok(Pause::Hold(read, permit)) => (read, permit),
            Ok(Pause::Pass(body)) => return Passed::On(Response::from_parts(parts, body)),
            Err(e) => {
                self.end_current(&format!("The response body could not be read ({e})"));
                return Passed::Answer(check::plain(
                    StatusCode::BAD_GATEWAY,
                    "AndroidEmulator's proxy could not read the server's response.\n",
                ));
            }
        };
        let original_head = render_response_head(&ResponseHead {
            status: parts.status.as_u16(),
            reason: reason_of(&parts),
            headers,
        });
        let item = Pending {
            kind: HeldKind::Response,
            flow: id,
            summary,
            head: original_head.as_str().into(),
            body: read.view(),
        };
        let passed = match self
            .ctx
            .intercept
            .try_hold(&self.ctx.device, item, &self.ctx.draining)
            .await
        {
            None => Passed::On(Response::from_parts(parts, read.into_body())),
            Some((verdict, outcome)) => {
                self.ctx.store.set_hold(id, Side::Response, outcome);
                match verdict {
                    Verdict::Forward => Passed::On(Response::from_parts(parts, read.into_body())),
                    Verdict::Drop => {
                        self.end_current(DROPPED_TEXT);
                        Passed::Answer(check::plain(StatusCode::BAD_GATEWAY, DROPPED_RESPONSE))
                    }
                    Verdict::Edited { head, body } => {
                        self.edited_response(parts, read, &head, body)
                    }
                }
            }
        };
        // The outgoing body keeps the buffer room until it has left.
        passed.map(|res| res.map(|b| keeping(b, permit)))
    }

    /// The response as edited: status, reason, headers and body.
    fn edited_response(
        &mut self,
        mut parts: http::response::Parts,
        read: HeldRead,
        head: &str,
        body: Option<String>,
    ) -> Passed<Response<Body>> {
        let edit = parse_response_head(head).ok();
        let status = edit
            .as_ref()
            .and_then(|e| StatusCode::from_u16(e.status).ok());
        let (Some(edit), Some(status)) = (edit, status) else {
            return self.unsendable_edit("response");
        };
        let mut headers = without_hop_by_hop(edit.headers);
        let original = Original {
            body_changed: body_differs(body.as_deref().map(str::as_bytes), read.whole()),
            head: self.original_response_head(&parts),
            body: read.whole().map(|b| b.to_vec()),
        };
        let body = match body {
            Some(text) => {
                fix_framing(&mut headers, text.len());
                Body::from(text)
            }
            // The body is unchanged, and so is its framing (a response to
            // HEAD keeps its Content-Length).
            None => {
                keep_framing(&parts.headers, &mut headers);
                read.into_body()
            }
        };
        let Some(map) = header_map(&headers) else {
            return self.unsendable_edit("response");
        };
        parts.extensions.remove::<hyper::ext::ReasonPhrase>();
        let canonical = status.canonical_reason().unwrap_or("");
        if !edit.reason.is_empty()
            && edit.reason != canonical
            && let Ok(reason) = hyper::ext::ReasonPhrase::try_from(edit.reason.as_bytes())
        {
            parts.extensions.insert(reason);
        }
        let sent = ResponseHead {
            status: edit.status,
            reason: edit.reason,
            headers,
        };
        if let Some(cur) = self.current.as_ref() {
            let mark = EditMark {
                rules: false,
                hand: true,
            };
            self.ctx
                .store
                .edit_response(cur.id, &sent, mark, Some(original), &[]);
        }
        parts.status = status;
        parts.headers = map;
        Passed::On(Response::from_parts(parts, body))
    }

    /// The response head as the server sent it, from the stored (capped)
    /// headers.
    fn original_response_head(&self, parts: &http::response::Parts) -> String {
        let headers = self
            .current
            .as_ref()
            .and_then(|cur| self.ctx.store.detail(cur.id))
            .map(|d| d.res_headers)
            .unwrap_or_default();
        render_response_head(&ResponseHead {
            status: parts.status.as_u16(),
            reason: reason_of(parts),
            headers,
        })
    }

    /// Reads `body` for the rules of `side` when a body rule in scope for
    /// `flow` needs it: up to `MAX_EDIT_BODY`, in the device's buffer
    /// budget, at most [`HOLD_BODY_WAIT`] with a known length and
    /// [`RULES_UNSIZED_WAIT`] without. A stream, a stated length over the
    /// cap or no buffer room skip body rules at once (nothing is read); a
    /// body over the cap or too slow skips them too and goes on whole. A
    /// skip is noted on the flow. `Err` when the body failed while being
    /// read.
    async fn rules_read(
        &self,
        rules: &RuleSet,
        side: RuleSide,
        flow: &FlowSummary,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<Prepared, String> {
        if !rules.needs_body_for(side, flow) {
            return Ok(Prepared::Unread(body));
        }
        let skip = |why: BodySkip| {
            self.ctx
                .store
                .note_rules(flow.id, &[why.note().to_string()]);
        };
        if is_stream(headers) {
            skip(match side {
                RuleSide::Request => BodySkip::StreamingRequest,
                RuleSide::Response => BodySkip::Streaming,
            });
            return Ok(Prepared::Unread(body));
        }
        let len = stated_length(headers).or_else(|| HttpBody::size_hint(&body).exact());
        if len.is_some_and(|n| n > MAX_EDIT_BODY as u64) {
            skip(BodySkip::Large);
            return Ok(Prepared::Unread(body));
        }
        let Some(permit) = self.ctx.intercept.reserve_buffer(&self.ctx.device) else {
            skip(BodySkip::BufferFull);
            return Ok(Prepared::Unread(body));
        };
        let wait = if len.is_some() {
            HOLD_BODY_WAIT
        } else {
            RULES_UNSIZED_WAIT
        };
        let permit = Some(permit);
        Ok(match collect_capped(body, MAX_EDIT_BODY, wait).await {
            Collected::Whole(b) => Prepared::Read(HeldRead::Whole(b), permit),
            Collected::Trailed { data, trailers } => Prepared::Trailed {
                data,
                trailers,
                permit,
            },
            Collected::Over { prefix, rest } => {
                skip(BodySkip::Large);
                Prepared::Read(HeldRead::Partial { prefix, rest }, permit)
            }
            Collected::Slow { prefix, rest } => {
                skip(if len.is_some() {
                    BodySkip::Slow
                } else {
                    BodySkip::SlowUnsized
                });
                Prepared::Read(HeldRead::Partial { prefix, rest }, permit)
            }
            Collected::Failed(e) => return Err(e),
        })
    }

    /// Runs the rules on `msg` on a blocking thread (they are CPU-bound,
    /// up to their time budget). A run out of time leaves the message as
    /// it came and notes it on the flow.
    async fn rule_message(
        &self,
        rules: Arc<RuleSet>,
        side: RuleSide,
        summary: FlowSummary,
        msg: EditableMessage,
    ) -> Ruled {
        let (id, host) = (summary.id, summary.host.clone());
        let names = Arc::clone(&rules);
        let run = tokio::task::spawn_blocking(move || {
            let mut msg = msg;
            let out = rules.apply(side, &summary, &mut msg);
            (msg, out)
        });
        let Ok((
            msg,
            RuleOutcome {
                changed,
                timed_out,
                body_skipped,
            },
        )) = run.await
        else {
            tracing::warn!(host = %host, "the Match & Replace rules could not run");
            return Ruled::Same;
        };
        if let Some(why) = body_skipped {
            self.ctx.store.note_rules(id, &[why.note().to_string()]);
        }
        if timed_out {
            tracing::info!(host = %host, "Match & Replace rules took too long; forwarded unchanged");
            self.ctx
                .store
                .note_rules(id, &[RULES_TIMED_OUT.to_string()]);
            return Ruled::Same;
        }
        if changed.is_empty() {
            return Ruled::Same;
        }
        Ruled::Changed(msg, changed.into_iter().map(|i| names.name(i)).collect())
    }

    /// The rule step of a request: the message as the rules left it, with
    /// its body (read when a body rule needed it). `Err` is the answer when
    /// the body failed while being read.
    async fn request_rules(
        &mut self,
        parts: http::request::Parts,
        body: Body,
    ) -> Result<(http::request::Parts, Prepared), Box<Response<Body>>> {
        let Some(rules) = self.ctx.rules_for(RuleSide::Request) else {
            return Ok((parts, Prepared::Unread(body)));
        };
        let Some(cur) = &self.current else {
            return Ok((parts, Prepared::Unread(body)));
        };
        // A rule's scope sees the app known so far (it doesn't wait).
        let mut summary = cur.summary.clone();
        summary.package = self.ctx.store.conn_package(&self.ctx.device, cur.conn);
        let prepared = match self
            .rules_read(&rules, RuleSide::Request, &summary, &parts.headers, body)
            .await
        {
            Ok(prepared) => prepared,
            Err(e) => {
                self.end_current(&format!("The request body could not be read ({e})"));
                return Err(Box::new(check::plain(
                    StatusCode::BAD_REQUEST,
                    "AndroidEmulator's proxy could not read the request body.\n",
                )));
            }
        };
        let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let msg = EditableMessage {
            start_line: format!("{} {target} HTTP/1.1", parts.method),
            headers: without_hop_by_hop(headers_of(&parts.headers)),
            body: prepared.whole().map(|b| b.to_vec()),
        };
        match self
            .rule_message(rules, RuleSide::Request, summary, msg)
            .await
        {
            Ruled::Same => Ok((parts, prepared)),
            Ruled::Changed(msg, names) => Ok(self.ruled_request(parts, prepared, msg, &names)),
        }
    }

    /// A request as the rules rewrote it: method, target, headers and body;
    /// where it goes stays (the `Host` comes from the destination). The
    /// flow records the wire version, the device's original and the rule
    /// names. A result that can't be sent leaves the request as it came.
    fn ruled_request(
        &mut self,
        mut parts: http::request::Parts,
        prepared: Prepared,
        msg: EditableMessage,
        names: &[String],
    ) -> (http::request::Parts, Prepared) {
        let head = parse_request_head(&format!("{}\r\n\r\n", msg.start_line)).ok();
        let method = head
            .as_ref()
            .and_then(|h| Method::from_bytes(h.method.as_bytes()).ok());
        let uri = head
            .as_ref()
            .and_then(|h| with_target(&parts.uri, &h.target));
        let (Some(head), Some(method), Some(uri)) = (head, method, uri) else {
            tracing::warn!("a Match & Replace result could not be sent; the request went on");
            return (parts, prepared);
        };
        let mut headers = without_hop_by_hop(msg.headers);
        let host = sent_host(&uri);
        if host.is_some() {
            // hudsucker sets `Host` from the destination.
            headers.retain(|h| !h.name.eq_ignore_ascii_case("host"));
        }
        if msg.body.is_none() {
            // The body wasn't read: it goes on as it came, and so does its
            // framing.
            keep_framing(&parts.headers, &mut headers);
        }
        keep_transfer(&parts.headers, &mut headers, prepared.keeps_trailers());
        if matches!(prepared, Prepared::Trailed { .. }) {
            // Sent with its trailers: chunked on h1, the only framing that
            // carries them.
            headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
        }
        let Some(map) = header_map(&headers) else {
            tracing::warn!("a Match & Replace result could not be sent; the request went on");
            return (parts, prepared);
        };
        let original = Original {
            body_changed: body_differs(msg.body.as_deref(), prepared.whole()),
            head: self.original_request_head(parts.uri.authority().map(|a| a.as_str())),
            body: prepared.whole().map(|b| b.to_vec()),
        };
        let mut sent = headers;
        join_cookies(&mut sent);
        if let Some(host) = host {
            sent.insert(
                0,
                Header {
                    name: "host".into(),
                    value: host.into_bytes(),
                },
            );
        }
        let sent = RequestHead {
            method: head.method,
            target: head.target,
            headers: sent,
        };
        if let Some(cur) = self.current.as_mut() {
            cur.summary.method.clone_from(&sent.method);
            cur.summary.path.clone_from(&sent.target);
            let mark = EditMark {
                rules: true,
                hand: false,
            };
            self.ctx
                .store
                .edit_request(cur.id, &sent, mark, Some(original), names);
        }
        parts.method = method;
        parts.uri = uri;
        parts.headers = map;
        (parts, with_rule_body(prepared, msg.body))
    }

    /// The rule step of a response, like [`request_rules`](Self::request_rules).
    /// The body of a response to `HEAD` is never read: it has none, and its
    /// `Content-Length` is the resource's.
    async fn response_rules(
        &mut self,
        parts: http::response::Parts,
        body: Body,
    ) -> Result<(http::response::Parts, Prepared), Box<Response<Body>>> {
        let Some(rules) = self.ctx.rules_for(RuleSide::Response) else {
            return Ok((parts, Prepared::Unread(body)));
        };
        let Some(cur) = &self.current else {
            return Ok((parts, Prepared::Unread(body)));
        };
        // A response to HEAD, a 1xx, 204 or 304 has no body to read (and
        // must not get one); a HEAD response's length is the resource's.
        let status = parts.status;
        let bodiless = cur.summary.method.eq_ignore_ascii_case("HEAD")
            || status.is_informational()
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED;
        let mut summary = cur.summary.clone();
        summary.package = self.ctx.store.conn_package(&self.ctx.device, cur.conn);
        summary.status = Some(parts.status.as_u16());
        summary.content_type = parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        let prepared = if bodiless {
            Prepared::Unread(body)
        } else {
            match self
                .rules_read(&rules, RuleSide::Response, &summary, &parts.headers, body)
                .await
            {
                Ok(prepared) => prepared,
                Err(e) => {
                    self.end_current(&format!("The response body could not be read ({e})"));
                    return Err(Box::new(check::plain(
                        StatusCode::BAD_GATEWAY,
                        "AndroidEmulator's proxy could not read the server's response.\n",
                    )));
                }
            }
        };
        let status = parts.status.as_u16();
        let reason = reason_of(&parts);
        let start_line = if reason.is_empty() {
            format!("HTTP/1.1 {status}")
        } else {
            format!("HTTP/1.1 {status} {reason}")
        };
        let msg = EditableMessage {
            start_line,
            headers: without_hop_by_hop(headers_of(&parts.headers)),
            body: prepared.whole().map(|b| b.to_vec()),
        };
        match self
            .rule_message(rules, RuleSide::Response, summary, msg)
            .await
        {
            Ruled::Same => Ok((parts, prepared)),
            Ruled::Changed(msg, names) => Ok(self.ruled_response(parts, prepared, msg, &names)),
        }
    }

    /// A response as the rules rewrote it: status, reason, headers and
    /// body; recorded like [`ruled_request`](Self::ruled_request).
    fn ruled_response(
        &mut self,
        mut parts: http::response::Parts,
        prepared: Prepared,
        msg: EditableMessage,
        names: &[String],
    ) -> (http::response::Parts, Prepared) {
        let head = parse_response_head(&format!("{}\r\n\r\n", msg.start_line)).ok();
        let status = head
            .as_ref()
            .and_then(|h| StatusCode::from_u16(h.status).ok());
        let (Some(head), Some(status)) = (head, status) else {
            tracing::warn!("a Match & Replace result could not be sent; the response went on");
            return (parts, prepared);
        };
        let mut headers = without_hop_by_hop(msg.headers);
        if msg.body.is_none() {
            // Not read (or a response to HEAD): framing as it came.
            keep_framing(&parts.headers, &mut headers);
        }
        keep_transfer(&parts.headers, &mut headers, prepared.keeps_trailers());
        if matches!(prepared, Prepared::Trailed { .. }) {
            // Sent with its trailers: chunked on h1, the only framing that
            // carries them.
            headers.retain(|h| !h.name.eq_ignore_ascii_case("content-length"));
        }
        let Some(map) = header_map(&headers) else {
            tracing::warn!("a Match & Replace result could not be sent; the response went on");
            return (parts, prepared);
        };
        let original = Original {
            body_changed: body_differs(msg.body.as_deref(), prepared.whole()),
            head: self.original_response_head(&parts),
            body: prepared.whole().map(|b| b.to_vec()),
        };
        parts.extensions.remove::<hyper::ext::ReasonPhrase>();
        let canonical = status.canonical_reason().unwrap_or("");
        if !head.reason.is_empty()
            && head.reason != canonical
            && let Ok(reason) = hyper::ext::ReasonPhrase::try_from(head.reason.as_bytes())
        {
            parts.extensions.insert(reason);
        }
        let sent = ResponseHead {
            status: head.status,
            reason: head.reason,
            headers,
        };
        if let Some(cur) = self.current.as_ref() {
            let mark = EditMark {
                rules: true,
                hand: false,
            };
            self.ctx
                .store
                .edit_response(cur.id, &sent, mark, Some(original), names);
        }
        parts.status = status;
        parts.headers = map;
        (parts, with_rule_body(prepared, msg.body))
    }

    /// The response without its `Strict-Transport-Security` headers when
    /// Remove HSTS is on for the device; a response that had one is
    /// recorded as changed by a rule, with the server's head kept.
    fn without_hsts(&mut self, res: Response<Body>) -> Response<Body> {
        if !res
            .headers()
            .contains_key(http::header::STRICT_TRANSPORT_SECURITY)
            || !self.ctx.strips_hsts()
        {
            return res;
        }
        let (mut parts, body) = res.into_parts();
        let original = Original {
            body_changed: false,
            head: self.original_response_head(&parts),
            body: None,
        };
        parts
            .headers
            .remove(http::header::STRICT_TRANSPORT_SECURITY);
        if let Some(cur) = self.current.as_ref() {
            let sent = ResponseHead {
                status: parts.status.as_u16(),
                reason: reason_of(&parts),
                headers: headers_of(&parts.headers),
            };
            let mark = EditMark {
                rules: true,
                hand: false,
            };
            self.ctx.store.edit_response(
                cur.id,
                &sent,
                mark,
                Some(original),
                &[REMOVE_HSTS_RULE.to_string()],
            );
        }
        Response::from_parts(parts, body)
    }

    /// An accepted edit that can't be put on the wire after all (the hub
    /// checked it, so this is not expected): nothing is sent.
    fn unsendable_edit<T>(&mut self, what: &str) -> Passed<T> {
        tracing::warn!("an Intercept edit could not be sent");
        self.end_current(&format!("The edited {what} could not be sent"));
        Passed::Answer(check::plain(
            StatusCode::BAD_GATEWAY,
            "AndroidEmulator's proxy could not send the edited message.\n",
        ))
    }
}

/// The body to send after the rules: the rewritten one when they had it
/// whole (it keeps the original's buffer room and trailers), else the body
/// as it came.
fn with_rule_body(prepared: Prepared, body: Option<Vec<u8>>) -> Prepared {
    match (body, prepared) {
        (Some(body), Prepared::Read(_, permit)) => {
            Prepared::Read(HeldRead::Whole(Bytes::from(body)), permit)
        }
        (
            Some(body),
            Prepared::Trailed {
                trailers, permit, ..
            },
        ) => Prepared::Trailed {
            data: Bytes::from(body),
            trailers,
            permit,
        },
        (_, prepared) => prepared,
    }
}

/// What a pause condition sees of a request: its `NewFlow` with no
/// response yet.
fn pause_summary(id: FlowId, new: NewFlow) -> FlowSummary {
    FlowSummary {
        id,
        seq: 0,
        conn: new.conn,
        started: new.started,
        device: new.device,
        package: None,
        method: new.method,
        scheme: new.scheme,
        host: new.host,
        path: new.path,
        status: None,
        content_type: None,
        req_size: 0,
        res_size: 0,
        duration_ms: None,
        state: FlowState::Pending,
        transport: new.transport,
        protocol: new.protocol,
        origin: new.origin,
        req_edit: EditMark::default(),
        res_edit: EditMark::default(),
        app_source: crate::flow::AppSource::Inferred,
        ws_messages: 0,
    }
}

/// A request head as editable text; without a `Host` header (h2) the
/// authority is shown as one.
fn request_text(method: &str, path: &str, headers: &[Header], authority: Option<&str>) -> String {
    let mut headers = headers.to_vec();
    if let Some(authority) = authority
        && !headers.iter().any(|h| h.name.eq_ignore_ascii_case("host"))
    {
        headers.insert(
            0,
            Header {
                name: "host".into(),
                value: authority.as_bytes().to_vec(),
            },
        );
    }
    render_request_head(&RequestHead {
        method: method.to_string(),
        target: path.to_string(),
        headers,
    })
}

/// The reason phrase a response came with (the canonical one unless the
/// server sent its own).
pub(crate) fn reason_of(parts: &http::response::Parts) -> String {
    match parts.extensions.get::<hyper::ext::ReasonPhrase>() {
        Some(r) => String::from_utf8_lossy(r.as_bytes()).into_owned(),
        None => parts.status.canonical_reason().unwrap_or("").to_string(),
    }
}

/// Drops the hop-by-hop headers and every header the `Connection` values
/// name (RFC 9110 7.6.1).
pub(crate) fn without_hop_by_hop(headers: Vec<Header>) -> Vec<Header> {
    let named: Vec<String> = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("connection"))
        .flat_map(|h| {
            String::from_utf8_lossy(&h.value)
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    headers
        .into_iter()
        .filter(|h| {
            !HOP_BY_HOP.iter().any(|n| h.name.eq_ignore_ascii_case(n))
                && !named.iter().any(|n| h.name.eq_ignore_ascii_case(n))
        })
        .collect()
}

/// A body that is a stream by its type (server-sent events, gRPC, a
/// multipart replace stream) or an upgrade: body rules never wait on it.
fn is_stream(headers: &HeaderMap) -> bool {
    if headers.contains_key(http::header::UPGRADE) {
        return true;
    }
    headers.get_all(http::header::CONTENT_TYPE).iter().any(|v| {
        let t = String::from_utf8_lossy(v.as_bytes()).to_ascii_lowercase();
        let t = t.split(';').next().unwrap_or("").trim().to_string();
        t == "text/event-stream"
            || t.starts_with("application/grpc")
            || t == "multipart/x-mixed-replace"
    })
}

/// The `Content-Length` the message states (one valid value), if any.
fn stated_length(headers: &HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(http::header::CONTENT_LENGTH).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()?.trim().parse().ok()
}

/// What the rule path keeps of the transfer headers it drops: `TE:
/// trailers` on a request (the one value allowed, and gRPC needs it), and
/// the `Trailer` announcement when the trailers go on.
fn keep_transfer(original: &HeaderMap, headers: &mut Vec<Header>, trailers_go_on: bool) {
    let te_trailers = original.get_all(http::header::TE).iter().any(|v| {
        String::from_utf8_lossy(v.as_bytes())
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
    });
    if te_trailers {
        headers.push(Header {
            name: "te".into(),
            value: b"trailers".to_vec(),
        });
    }
    if !trailers_go_on {
        return;
    }
    for value in original.get_all(http::header::TRAILER) {
        headers.push(Header {
            name: "trailer".into(),
            value: value.as_bytes().to_vec(),
        });
    }
}

/// Several `Cookie` headers as one, joined with `; `, where the first was
/// (as hudsucker sends them).
fn join_cookies(headers: &mut Vec<Header>) {
    let Some(first) = headers
        .iter()
        .position(|h| h.name.eq_ignore_ascii_case("cookie"))
    else {
        return;
    };
    let mut values: Vec<Vec<u8>> = Vec::new();
    headers.retain(|h| {
        if h.name.eq_ignore_ascii_case("cookie") {
            values.push(h.value.clone());
            false
        } else {
            true
        }
    });
    headers.insert(
        first,
        Header {
            name: "cookie".into(),
            value: values.join(&b"; "[..]),
        },
    );
}

/// An unchanged body keeps its framing: the edit's `Content-Length` and
/// `Transfer-Encoding` are replaced by the original `Content-Length` (if
/// any; without one the body is sent chunked).
fn keep_framing(original: &HeaderMap, headers: &mut Vec<Header>) {
    headers.retain(|h| {
        !(h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("transfer-encoding"))
    });
    for value in original.get_all(http::header::CONTENT_LENGTH) {
        headers.push(Header {
            name: "content-length".into(),
            value: value.as_bytes().to_vec(),
        });
    }
}

/// Headers checked by the edit parser, as a map (`None` if one isn't
/// valid after all).
pub(crate) fn header_map(headers: &[Header]) -> Option<HeaderMap> {
    let mut map = HeaderMap::with_capacity(headers.len());
    for h in headers {
        let name = HeaderName::from_bytes(h.name.as_bytes()).ok()?;
        let value = HeaderValue::from_bytes(&h.value).ok()?;
        map.append(name, value);
    }
    Some(map)
}

/// `uri` with its path and query replaced by an edited origin-form
/// `target` (scheme and authority kept).
fn with_target(uri: &http::Uri, target: &str) -> Option<http::Uri> {
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(target.parse().ok()?);
    http::Uri::from_parts(parts).ok()
}

/// The `Host` the client sends for `uri` (as hyper-util sets it: the port
/// only when it isn't the scheme's default).
pub(crate) fn sent_host(uri: &http::Uri) -> Option<String> {
    let host = uri.host()?;
    let default = if uri.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    Some(match uri.port_u16() {
        Some(port) if port != default => format!("{host}:{port}"),
        _ => host.to_string(),
    })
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
        // The request was dropped before a response (the client went away),
        // possibly while held: the hold's future went with it, and so did
        // its item in the Intercept queue.
        if let Some(cur) = self.current.take() {
            let text = if cur.responded {
                CANCELLED_RESPONSE_TEXT
            } else {
                CANCELLED_REQUEST_TEXT
            };
            self.ctx.store.finish(cur.id, FlowState::Error(text.into()));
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
        let redirect_http = self.ctx.redirect_http(hctx.client_addr);
        if req.method() == Method::CONNECT {
            if redirect_http.is_some() {
                // A redirected app spoke to its "server": no tunnels.
                return check::plain(
                    StatusCode::BAD_REQUEST,
                    "A redirected connection can't open a tunnel.\n",
                )
                .into();
            }
            if req.extensions().get::<hyper::ext::Protocol>().is_some() {
                return self.refuse_h2_websocket(conn, &req);
            }
            return self.on_connect(hctx.client_addr, conn, req).await;
        }
        self.ctx.request_seen(conn);
        let mut req = req;
        // A redirected app's request names its server only in `Host`; the
        // port is the one it connected to (D21.7).
        if let Some(port) = redirect_http {
            if req.uri().authority().is_some() {
                // Only `Host` names the server; a target of its own could
                // reach another port than the one the app connected to.
                return check::plain(
                    StatusCode::BAD_REQUEST,
                    "A redirected request names its server only in Host.\n",
                )
                .into();
            }
            let Some(uri) = redirect_uri(&req, port) else {
                return check::plain(StatusCode::BAD_REQUEST, "The request names no host.\n")
                    .into();
            };
            *req.uri_mut() = uri;
        }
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
        let Some(mut target) = Target::of(&req) else {
            return check::plain(StatusCode::BAD_REQUEST, "The request names no host.\n").into();
        };
        if is_check_host(&target.host) {
            return self.on_check(conn, &target, &req);
        }
        let upgrade = is_upgrade(&req);
        if upgrade && let Some(scheme) = ws::ws_scheme(&target.scheme) {
            // Shown as the WebSocket it is, refused or not.
            target.scheme = scheme.into();
        }
        let method = req.method().clone();
        if let Err(r) = self.ctx.policy.check_host(&target.host, target.port) {
            return self.refuse(conn, &target, &method, r).into();
        }
        if upgrade {
            return self.on_upgrade(conn, &target, req).await;
        }
        // Begun before any hold, so the table shows it as pending.
        let new = target.new_flow(&self.ctx, conn, &method);
        let id = self.ctx.store.begin(new.clone(), headers_of(req.headers()));
        self.current = Some(Current {
            id,
            conn,
            host: target.host.clone(),
            summary: pause_summary(id, new),
            package_waited: false,
            responded: false,
        });
        let req = match self.intercept_request(req).await {
            Passed::On(req) => req,
            Passed::Answer(res) => return res.into(),
        };
        let sink = self.ctx.store.body_sink(id, Side::Request);
        req.map(|b| tee_body(b, sink)).into()
    }

    async fn handle_response(
        &mut self,
        _hctx: &HttpContext,
        res: Response<Body>,
    ) -> Response<Body> {
        let Some(cur) = self.current.as_mut() else {
            return res;
        };
        cur.responded = true;
        let id = cur.id;
        tracing::debug!(host = %cur.host, status = res.status().as_u16(), "response");
        self.ctx
            .store
            .respond(id, res.status().as_u16(), headers_of(res.headers()));
        // Rules first, then the breakpoint (Decision 1): a held response
        // shows what would be sent.
        let res = self.without_hsts(res);
        // `current` stays set while the response may be held, so a client
        // that goes away meanwhile still ends the flow (see `Drop`).
        let res = match self.intercept_response(res).await {
            Passed::On(res) => res,
            Passed::Answer(res) => return res,
        };
        self.current = None;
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
        if let Some(cur) = self.current.take() {
            tracing::info!(host = %cur.host, status = status.as_u16(), "the proxy could not reach a server");
            self.ctx.store.finish(cur.id, FlowState::Error(text));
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
    fn an_edited_target_keeps_the_destination() {
        let uri: http::Uri = "https://example.com:8443/a?b=1".parse().unwrap();
        let edited = with_target(&uri, "/x/y?z=2").unwrap();
        assert_eq!(edited.to_string(), "https://example.com:8443/x/y?z=2");
        assert_eq!(sent_host(&edited).as_deref(), Some("example.com:8443"));
        let uri: http::Uri = "https://example.com:443/".parse().unwrap();
        assert_eq!(sent_host(&uri).as_deref(), Some("example.com"));
        let uri: http::Uri = "http://[::1]:80/".parse().unwrap();
        assert_eq!(sent_host(&uri).as_deref(), Some("[::1]"));
    }

    #[test]
    fn an_unchanged_body_keeps_its_original_framing() {
        let h = |name: &str, value: &str| Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        };
        let mut original = HeaderMap::new();
        original.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        let mut edited = vec![
            h("X-A", "1"),
            h("Content-Length", "3"),
            h("Transfer-Encoding", "chunked"),
        ];
        keep_framing(&original, &mut edited);
        assert_eq!(edited, vec![h("X-A", "1"), h("content-length", "42")]);
        // Without one, none is added (the body goes chunked).
        let mut edited = vec![h("Content-Length", "3")];
        keep_framing(&HeaderMap::new(), &mut edited);
        assert!(edited.is_empty());
        let hop: Vec<Header> = without_hop_by_hop(vec![
            h("Connection", "close"),
            h("TE", "trailers"),
            h("X-B", "2"),
        ]);
        assert_eq!(hop, vec![h("X-B", "2")]);
    }

    #[test]
    fn connection_named_headers_go_and_cookies_are_joined() {
        let h = |name: &str, value: &str| Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        };
        let kept = without_hop_by_hop(vec![
            h("Connection", "X-Hop , keep-alive"),
            h("x-hop", "1"),
            h("X-End", "2"),
        ]);
        assert_eq!(kept, vec![h("X-End", "2")]);
        let mut headers = vec![
            h("A", "1"),
            h("Cookie", "a=1"),
            h("B", "2"),
            h("cookie", "b=2"),
        ];
        join_cookies(&mut headers);
        assert_eq!(
            headers,
            vec![h("A", "1"), h("cookie", "a=1; b=2"), h("B", "2")]
        );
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
