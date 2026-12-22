//! The HTTP side (D20.4): the listener, the checks in their fixed order
//! before the body is read, and the JSON-RPC answers.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::SystemTime;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use crate::jsonrpc::{self, Cancel, Message, RpcError};
use crate::limits::{
    BODY_READ_LIMIT, CALL_LIMIT, HEADER_READ_LIMIT, MAX_BODY, MAX_CONNECTIONS, MAX_HEADER_COUNT,
    MAX_HEADERS, MAX_RESPONSE, PROTOCOL_VERSIONS, RateWindow, STOP_GRACE,
};
use crate::session::{Admitted, Refused, SessionTable};
use crate::{Activity, McpHandler, McpToken};

/// The one path.
const ENDPOINT: &str = "/mcp";
const SESSION_HEADER: &str = "mcp-session-id";
const VERSION_HEADER: &str = "mcp-protocol-version";

/// A lock that survives a panic elsewhere (the data are plain counters).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The refusal classes the log records (D20.8).
#[derive(Debug, Clone, Copy)]
enum RefusalClass {
    Unauthorized,
    Forbidden,
    TooMany,
}

impl RefusalClass {
    fn index(self) -> usize {
        match self {
            RefusalClass::Unauthorized => 0,
            RefusalClass::Forbidden => 1,
            RefusalClass::TooMany => 2,
        }
    }

    fn status(self) -> u16 {
        match self {
            RefusalClass::Unauthorized => 401,
            RefusalClass::Forbidden => 403,
            RefusalClass::TooMany => 429,
        }
    }
}

/// Refusals counted per class and logged at most once a second per class,
/// with no header value (a flood can't fill the log).
#[derive(Debug, Default)]
struct RefusalLog {
    classes: [(Option<Instant>, u64); 3],
}

impl RefusalLog {
    fn note(&mut self, class: RefusalClass) {
        let now = Instant::now();
        let Some((last, pending)) = self.classes.get_mut(class.index()) else {
            return;
        };
        *pending = pending.saturating_add(1);
        if last.is_none_or(|t| now.saturating_duration_since(t).as_secs() >= 1) {
            tracing::info!(
                status = class.status(),
                count = *pending,
                "AI connection refused requests"
            );
            *last = Some(now);
            *pending = 0;
        }
    }
}

/// What every request's handling shares.
pub(crate) struct Shared {
    port: u16,
    token: RwLock<McpToken>,
    handler: Arc<dyn McpHandler>,
    app_version: String,
    activity: mpsc::Sender<Activity>,
    sessions: Mutex<SessionTable>,
    /// The rate of requests without a session (`initialize`).
    pre_session: Mutex<RateWindow>,
    refusals: Mutex<RefusalLog>,
    stopping: watch::Receiver<bool>,
}

impl Shared {
    pub(crate) fn new(
        port: u16,
        token: McpToken,
        handler: Arc<dyn McpHandler>,
        app_version: &str,
        activity: mpsc::Sender<Activity>,
        stopping: watch::Receiver<bool>,
    ) -> Shared {
        Shared {
            port,
            token: RwLock::new(token),
            handler,
            app_version: app_version.to_owned(),
            activity,
            sessions: Mutex::new(SessionTable::default()),
            pre_session: Mutex::new(RateWindow::default()),
            refusals: Mutex::new(RefusalLog::default()),
            stopping,
        }
    }

    pub(crate) fn replace_token(&self, token: McpToken) {
        *self.token.write().unwrap_or_else(|e| e.into_inner()) = token;
        lock(&self.sessions).clear();
    }

    /// Step 1: `Authorization: Bearer <token>`, compared in constant time.
    fn authorized(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return false;
        };
        let Some((scheme, presented)) = value.as_bytes().split_first_chunk::<7>() else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case(b"bearer ") {
            return false;
        }
        let token = self.token.read().unwrap_or_else(|e| e.into_inner());
        aws_lc_rs::constant_time::verify_slices_are_equal(presented, token.expose().as_bytes())
            .is_ok()
    }

    /// Step 3: one `Host`, `127.0.0.1:<port>` or `localhost:<port>`; an
    /// absolute request target must name the same.
    fn host_ok(&self, req: &Request<Incoming>) -> bool {
        let allowed = |h: &[u8]| {
            let Some((name, port)) = h.rsplit_once_byte(b':') else {
                return false;
            };
            (name == b"127.0.0.1" || name.eq_ignore_ascii_case(b"localhost"))
                && port == self.port.to_string().as_bytes()
        };
        let mut hosts = req.headers().get_all(header::HOST).iter();
        let (Some(host), None) = (hosts.next(), hosts.next()) else {
            return false;
        };
        allowed(host.as_bytes())
            && req
                .uri()
                .authority()
                .is_none_or(|a| allowed(a.as_str().as_bytes()))
    }

    fn refused(&self, class: RefusalClass) {
        lock(&self.refusals).note(class);
    }

    fn record(&self, tool: Option<String>, bytes: usize, ok: bool) {
        let at_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        // Full or closed: the activity list misses one; the answer goes on.
        let _ = self.activity.try_send(Activity {
            at_ms,
            tool,
            bytes,
            ok,
        });
    }
}

/// `rsplit_once` for bytes.
trait SplitByte {
    fn rsplit_once_byte(&self, b: u8) -> Option<(&[u8], &[u8])>;
}

impl SplitByte for [u8] {
    fn rsplit_once_byte(&self, b: u8) -> Option<(&[u8], &[u8])> {
        let at = self.iter().rposition(|c| *c == b)?;
        Some((self.get(..at)?, self.get(at + 1..)?))
    }
}

/// A request counted in flight in its session until it is answered.
struct InFlight {
    shared: Arc<Shared>,
    id: String,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        lock(&self.shared.sessions).release(&self.id);
    }
}

type Answer = Response<Full<Bytes>>;

fn empty(status: StatusCode) -> Answer {
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = status;
    r
}

fn json_answer(status: StatusCode, body: &Value) -> (Answer, usize) {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let len = bytes.len();
    let mut r = Response::new(Full::new(Bytes::from(bytes)));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (r, len)
}

fn rpc_error(status: StatusCode, id: &Value, err: &RpcError) -> Answer {
    json_answer(status, &jsonrpc::failure(id, err)).0
}

/// Every answer: never cached, never CORS. A refusal (401, 403, 429)
/// closes its connection, so a refused client holds no slot.
fn finish(mut r: Answer) -> Answer {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if matches!(
        r.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
    ) {
        r.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    r
}

/// The pause after a failed accept.
const ACCEPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);
/// How long an evicted connection has to give back its slot.
const EVICT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// One header's text; `Err` when it is repeated or not visible ASCII.
fn one_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v.to_str().map(Some).map_err(|_| ()),
        (Some(_), Some(_)) => Err(()),
    }
}

/// Accepts connections until `stop`, each served on its own task.
pub(crate) async fn serve(
    listener: TcpListener,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut conns = JoinSet::new();
    // Each open connection, oldest first: whether a request of it carried
    // the token, and its task.
    let mut open: VecDeque<(Arc<AtomicBool>, AbortHandle)> = VecDeque::new();
    loop {
        let accepted = tokio::select! {
            biased;
            () = until_set(&mut stop) => break,
            a = listener.accept() => a,
        };
        // Reap finished connections so the set stays small.
        while conns.try_join_next().is_some() {}
        open.retain(|(_, task)| !task.is_finished());
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(_) => {
                // Out of file descriptors and the like: never spin.
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let slot = match slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                // Over the connection cap: the oldest connection that never
                // carried the token makes room (a tokenless process can't
                // lock the client out); with none, the new one is closed.
                let Some(i) = open
                    .iter()
                    .position(|(authed, _)| !authed.load(Ordering::SeqCst))
                else {
                    drop(stream);
                    continue;
                };
                if let Some((_, task)) = open.remove(i) {
                    task.abort();
                }
                match tokio::time::timeout(EVICT_WAIT, slots.clone().acquire_owned()).await {
                    Ok(Ok(slot)) => slot,
                    _ => {
                        drop(stream);
                        continue;
                    }
                }
            }
        };
        let shared = shared.clone();
        let mut conn_stop = stop.clone();
        let authed = Arc::new(AtomicBool::new(false));
        let conn_authed = authed.clone();
        let task = conns.spawn(async move {
            let _slot = slot;
            let svc_shared = shared.clone();
            let svc = service_fn(move |req| {
                let shared = svc_shared.clone();
                let authed = conn_authed.clone();
                async move {
                    if shared.authorized(req.headers()) {
                        authed.store(true, Ordering::SeqCst);
                    }
                    Ok::<_, Infallible>(finish(handle(shared, req).await))
                }
            });
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_LIMIT)
                .max_header_size(MAX_HEADERS)
                .max_headers(MAX_HEADER_COUNT)
                .max_buf_size(MAX_BODY + MAX_HEADERS);
            let conn = builder.serve_connection(TokioIo::new(stream), svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                () = until_set(&mut conn_stop) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(STOP_GRACE, conn).await;
                }
            }
        });
        open.push_back((authed, task));
    }
    drop(listener);
    lock(&shared.sessions).clear();
    let _ = tokio::time::timeout(STOP_GRACE, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    tracing::info!("AI connection off");
}

/// Resolves once `rx` holds true, or its sender is gone.
async fn until_set(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// Resolves when the connection is turned off or the session ends.
async fn cancelled(mut stop: watch::Receiver<bool>, mut ended: watch::Receiver<bool>) -> Cancel {
    tokio::select! {
        biased;
        () = until_set(&mut stop) => Cancel::Stopped,
        () = until_set(&mut ended) => Cancel::SessionEnded,
    }
}

/// One request, through D20.4's checks in order.
async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Answer {
    // 1. The token.
    if !shared.authorized(req.headers()) {
        shared.refused(RefusalClass::Unauthorized);
        return empty(StatusCode::UNAUTHORIZED);
    }
    // 2. No browser origin, ever (DNS rebinding).
    if req.headers().contains_key(header::ORIGIN) {
        shared.refused(RefusalClass::Forbidden);
        return empty(StatusCode::FORBIDDEN);
    }
    // 3. The Host allow-list.
    if !shared.host_ok(&req) {
        shared.refused(RefusalClass::Forbidden);
        return empty(StatusCode::FORBIDDEN);
    }
    if req.uri().path() != ENDPOINT {
        return empty(StatusCode::NOT_FOUND);
    }
    // 4. The method.
    let session = match one_header(req.headers(), SESSION_HEADER) {
        Ok(s) => s.map(str::to_owned),
        Err(()) => return empty(StatusCode::BAD_REQUEST),
    };
    match *req.method() {
        Method::POST => {}
        Method::DELETE => {
            let Some(id) = session else {
                return empty(StatusCode::BAD_REQUEST);
            };
            return if lock(&shared.sessions).remove(&id) {
                empty(StatusCode::NO_CONTENT)
            } else {
                empty(StatusCode::NOT_FOUND)
            };
        }
        _ => {
            let mut r = empty(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST, DELETE"));
            return r;
        }
    }
    // 5. The protocol version, when given.
    let version = match one_header(req.headers(), VERSION_HEADER) {
        Ok(None) => None,
        Ok(Some(v)) => match PROTOCOL_VERSIONS.iter().find(|p| **p == v) {
            Some(p) => Some(*p),
            None => return empty(StatusCode::BAD_REQUEST),
        },
        Err(()) => return empty(StatusCode::BAD_REQUEST),
    };
    // 6 and 7. The session, then the rate and the in-flight cap. Without a
    // session only `initialize` can go on (known once the body is read).
    let now = Instant::now();
    let admitted = match &session {
        Some(id) => {
            let result = lock(&shared.sessions).admit(id, version, now);
            match result {
                Ok(a) => Some(a),
                Err(Refused::Unknown) => return empty(StatusCode::NOT_FOUND),
                Err(Refused::Version) => return empty(StatusCode::BAD_REQUEST),
                Err(Refused::Busy) => {
                    shared.refused(RefusalClass::TooMany);
                    return empty(StatusCode::TOO_MANY_REQUESTS);
                }
            }
        }
        None => {
            if !lock(&shared.pre_session).admit(now) {
                shared.refused(RefusalClass::TooMany);
                return empty(StatusCode::TOO_MANY_REQUESTS);
            }
            None
        }
    };
    let _in_flight = admitted.as_ref().map(|a| InFlight {
        shared: shared.clone(),
        id: a.id.clone(),
    });
    let json_type = one_header(req.headers(), header::CONTENT_TYPE.as_str())
        .ok()
        .flatten()
        .and_then(|t| t.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"));
    if !json_type {
        return empty(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    // 8. The body, capped.
    let body = Limited::new(req.into_body(), MAX_BODY);
    let bytes = match tokio::time::timeout(BODY_READ_LIMIT, body.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            return empty(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(Err(_)) => return empty(StatusCode::BAD_REQUEST),
        Err(_) => return empty(StatusCode::REQUEST_TIMEOUT),
    };
    match jsonrpc::parse(&bytes) {
        Err((id, err)) => rpc_error(StatusCode::BAD_REQUEST, &id, &err),
        Ok(Message::Notification | Message::Response) => match admitted {
            Some(_) => empty(StatusCode::ACCEPTED),
            None => empty(StatusCode::BAD_REQUEST),
        },
        Ok(Message::Request { id, method, params }) => {
            request(&shared, admitted, id, &method, params.as_ref()).await
        }
    }
}

/// A JSON-RPC request.
async fn request(
    shared: &Arc<Shared>,
    admitted: Option<Admitted>,
    id: Value,
    method: &str,
    params: Option<&Value>,
) -> Answer {
    let Some(admitted) = admitted else {
        if method != "initialize" {
            return empty(StatusCode::BAD_REQUEST);
        }
        let protocol = jsonrpc::negotiate(params);
        let created = lock(&shared.sessions).create(protocol, Instant::now());
        let Some(session) = created else {
            shared.refused(RefusalClass::TooMany);
            let err = RpcError::new(
                jsonrpc::TOO_MANY_SESSIONS,
                "Too many AI connection sessions are open.",
            );
            return rpc_error(StatusCode::TOO_MANY_REQUESTS, &id, &err);
        };
        let result = jsonrpc::initialize_result(protocol, &shared.app_version);
        let (mut r, len) = json_answer(StatusCode::OK, &jsonrpc::success(&id, result));
        if let Ok(v) = HeaderValue::from_str(&session) {
            r.headers_mut().insert(SESSION_HEADER, v);
        }
        shared.record(None, len, true);
        return r;
    };
    let (tool, answer) = match method {
        "initialize" => {
            let err = RpcError::new(
                jsonrpc::INVALID_REQUEST,
                "The session is already initialized.",
            );
            return rpc_error(StatusCode::BAD_REQUEST, &id, &err);
        }
        "ping" => (None, Ok(serde_json::json!({}))),
        "tools/list" => (None, Ok(jsonrpc::tools_list(shared.handler.as_ref()))),
        "tools/call" => {
            let cancel = cancelled(shared.stopping.clone(), admitted.ended.clone());
            let out = jsonrpc::call_tool(&shared.handler, params, CALL_LIMIT, cancel).await;
            (out.tool, out.answer)
        }
        _ => (
            None,
            Err(RpcError::new(
                jsonrpc::METHOD_NOT_FOUND,
                "Method not found.",
            )),
        ),
    };
    let ok = answer
        .as_ref()
        .is_ok_and(|v| v.get("isError") != Some(&Value::Bool(true)));
    let message = match answer {
        Ok(result) => jsonrpc::success(&id, result),
        Err(err) => jsonrpc::failure(&id, &err),
    };
    let (r, len) = json_answer(StatusCode::OK, &message);
    if len > MAX_RESPONSE {
        let err = RpcError::new(
            jsonrpc::ANSWER_TOO_LARGE,
            "The answer was over 256 KiB. Ask for a smaller page.",
        );
        let (r, len) = json_answer(StatusCode::OK, &jsonrpc::failure(&id, &err));
        shared.record(tool, len, false);
        return r;
    }
    shared.record(tool, len, ok);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_log_counts_without_header_values() {
        let mut log = RefusalLog::default();
        for _ in 0..5 {
            log.note(RefusalClass::Unauthorized);
        }
        // The first is logged at once; the next four wait for a second.
        assert_eq!(log.classes[0].1, 4);
        assert_eq!(log.classes[1].1, 0);
        assert!(format!("{log:?}").len() < 200);
    }

    #[test]
    fn rsplit_once_byte_splits_at_the_last() {
        assert_eq!(
            b"a:b:c".rsplit_once_byte(b':'),
            Some((&b"a:b"[..], &b"c"[..]))
        );
        assert_eq!(b"abc".rsplit_once_byte(b':'), None);
        assert_eq!(b":".rsplit_once_byte(b':'), Some((&b""[..], &b""[..])));
    }
}
