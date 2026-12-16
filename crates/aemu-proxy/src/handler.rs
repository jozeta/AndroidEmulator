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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::{Method, StatusCode, Version};
use hudsucker::hyper::{Request, Response};
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use rustls::server::ClientHello;
use time::OffsetDateTime;

use crate::check::{self, Checks, is_check_host};
use crate::dest::{Policy, Refusal};
use crate::flow::{FlowId, FlowState, Header, NewFlow, Protocol, Side, Transport};
use crate::store::FlowStore;
use crate::tee::{End, tee_body, tee_body_then};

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
    pub checks: Arc<Checks>,
    /// Milliseconds an intercepted TLS connection may stay without a
    /// request (shared with the engine, so a change applies at once).
    pub tls_timeout_ms: Arc<AtomicU64>,
    /// Our relay's socket (as hudsucker sees the client) → the connection.
    conns: Mutex<HashMap<SocketAddr, Conn>>,
    /// Intercepted TLS connections that haven't sent a request yet.
    pending: Mutex<HashMap<u64, PendingTls>>,
    next_token: AtomicU64,
}

#[derive(Debug, Clone)]
struct Conn {
    id: u64,
    connect_host: Option<String>,
}

#[derive(Debug)]
struct PendingTls {
    token: u64,
    host: String,
    started: OffsetDateTime,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ListenerCtx {
    pub fn new(
        device: String,
        store: Arc<FlowStore>,
        policy: Arc<Policy>,
        checks: Arc<Checks>,
        tls_timeout_ms: Arc<AtomicU64>,
    ) -> ListenerCtx {
        ListenerCtx {
            device,
            store,
            policy,
            checks,
            tls_timeout_ms,
            conns: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
        }
    }

    /// The relay connected `relay` (its end of the inner socket) for `conn`.
    pub fn opened(&self, relay: SocketAddr, conn: u64) {
        lock(&self.conns).insert(
            relay,
            Conn {
                id: conn,
                connect_host: None,
            },
        );
    }

    /// The connection is gone: a TLS interception without a request is
    /// recorded now.
    pub fn closed(&self, relay: SocketAddr, conn: u64) {
        lock(&self.conns).remove(&relay);
        let pending = lock(&self.pending).remove(&conn);
        if let Some(p) = pending {
            self.record_rejected(conn, p);
        }
    }

    /// Forgets everything (the listener stopped).
    pub fn clear(&self) {
        lock(&self.conns).clear();
        lock(&self.pending).clear();
    }

    fn conn(&self, relay: SocketAddr) -> Option<Conn> {
        lock(&self.conns).get(&relay).cloned()
    }

    fn set_connect_host(&self, relay: SocketAddr, host: &str) {
        if let Some(c) = lock(&self.conns).get_mut(&relay) {
            c.connect_host = Some(host.to_string());
        }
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

/// `true` for a WebSocket upgrade request (hudsucker passes those through).
fn is_upgrade<B>(req: &Request<B>) -> bool {
    let has = |name: http::header::HeaderName, word: &str| {
        req.headers().get_all(name).iter().any(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case(word))
            })
        })
    };
    has(http::header::CONNECTION, "upgrade") && has(http::header::UPGRADE, "websocket")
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

/// One handler per request (hudsucker clones it); the clone starts empty.
pub(crate) struct FlowHandler {
    ctx: Arc<ListenerCtx>,
    current: Option<(FlowId, String)>,
}

impl FlowHandler {
    pub fn new(ctx: Arc<ListenerCtx>) -> FlowHandler {
        FlowHandler { ctx, current: None }
    }

    fn refuse(&self, conn: u64, target: &Target, method: &Method, r: Refusal) -> Response<Body> {
        tracing::info!(host = %target.host, "refused a destination on this computer");
        self.ctx
            .record_local(conn, target, method, FlowState::Error(r.text().into()));
        check::plain(
            StatusCode::FORBIDDEN,
            "AndroidEmulator's proxy refused this destination: it is this computer or a link-local address.\n",
        )
    }

    async fn on_connect(
        &mut self,
        relay: SocketAddr,
        conn: u64,
        req: Request<Body>,
    ) -> RequestOrResponse {
        let Some(target) = Target::of(&req) else {
            return req.into();
        };
        let method = req.method().clone();
        if let Err(r) = self.ctx.policy.check_host(&target.host, target.port) {
            return self.refuse(conn, &target, &method, r).into();
        }
        // A CONNECT whose tunnel turns out not to be TLS or HTTP is relayed
        // by hudsucker straight to the host, so check its addresses now.
        // The check host is never resolved.
        if !is_check_host(&target.host)
            && let Err(r) = self
                .ctx
                .policy
                .check_resolved(&target.host, target.port)
                .await
        {
            return self.refuse(conn, &target, &method, r).into();
        }
        self.ctx.set_connect_host(relay, &target.host);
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
        let Some(conn) = self.ctx.conn(hctx.client_addr) else {
            // Not through our relay (someone connected to the inner port).
            return check::plain(StatusCode::FORBIDDEN, "Not a proxy connection.\n").into();
        };
        if req.method() == Method::CONNECT {
            return self.on_connect(hctx.client_addr, conn.id, req).await;
        }
        self.ctx.request_seen(conn.id);
        let Some(target) = Target::of(&req) else {
            return check::plain(StatusCode::BAD_REQUEST, "The request names no host.\n").into();
        };
        if is_check_host(&target.host) {
            return self.on_check(conn.id, &target, &req);
        }
        let method = req.method().clone();
        if let Err(r) = self.ctx.policy.check_host(&target.host, target.port) {
            return self.refuse(conn.id, &target, &method, r).into();
        }
        if is_upgrade(&req) {
            // hudsucker connects WebSocket upgrades itself (not through our
            // connector): check the addresses now. Not inspected (M3b).
            if let Err(r) = self
                .ctx
                .policy
                .check_resolved(&target.host, target.port)
                .await
            {
                return self.refuse(conn.id, &target, &method, r).into();
            }
            self.ctx
                .record_local(conn.id, &target, &method, FlowState::Complete);
            return req.into();
        }
        let id = self.ctx.store.begin(
            target.new_flow(&self.ctx, conn.id, &method),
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
        let text = error_text(&err);
        if let Some((id, host)) = self.current.take() {
            tracing::info!(host = %host, "the proxy could not reach a server");
            self.ctx.store.finish(id, FlowState::Error(text));
        }
        check::plain(
            StatusCode::BAD_GATEWAY,
            "AndroidEmulator's proxy could not reach the server.\n",
        )
    }

    async fn should_intercept_tls(&mut self, hctx: &HttpContext, hello: ClientHello<'_>) -> bool {
        if let Some(conn) = self.ctx.conn(hctx.client_addr) {
            let host = hello
                .server_name()
                .map(str::to_string)
                .or(conn.connect_host)
                .unwrap_or_default();
            self.ctx.start_pending(conn.id, host);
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
}
