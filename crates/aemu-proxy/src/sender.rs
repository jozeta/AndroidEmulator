//! Outbound sends (Repeater and Intruder): one edited request through the
//! proxy's own upstream side.
//!
//! A send uses the engine's [`UpstreamConnector`](crate::upstream) (its own
//! share of server connections), so the destination policy, the
//! resolve-check-connect step, the upstream proxy and the server
//! verification are exactly the proxied path's: a refused host fails the
//! same way. Only [`SendTarget`] names the server; the `Host` header is
//! sent as written (or the target's authority when absent) and never picks
//! the destination. At most [`MAX_SENDS_IN_FLIGHT`] sends run at once over
//! the engine. Request contents are never logged.

use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::uri::{Authority, PathAndQuery, Scheme};
use http::{Method, Request, Uri, Version};
use http_body_util::{BodyExt, Full};
use hudsucker::hyper::body::Bytes;
use hudsucker::hyper_util::client::legacy::Client;
use time::OffsetDateTime;

use crate::body::BodySink;
use crate::dest::ResolveError;
use crate::flow::{FlowId, FlowState, Header, NewFlow, Origin, Protocol, Side, Transport};
use crate::handler::{
    authority_text, error_text, header_map, headers_of, reason_of, sent_host, without_hop_by_hop,
};
use crate::raw::{
    EditError, MAX_EDIT_BODY, MAX_TARGET, RequestHead, ResponseHead, fix_request_framing,
    validate_headers,
};
use crate::store::FlowStore;
use crate::upstream::{ServerBusy, UpstreamConnector, is_response_timeout};

/// Sends running at once over the whole engine; one more is `Busy`.
pub const MAX_SENDS_IN_FLIGHT: usize = 8;
/// How long a send may take when the caller has no other wish.
pub const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest timeout a send accepts (longer ones are cut to it).
pub const MAX_SEND_TIMEOUT: Duration = Duration::from_secs(180);
/// The most response body bytes a send reads (hashing them); a longer
/// body is cut here, so an endless one can't run on.
pub const MAX_SEND_BODY: u64 = 64 * 1024 * 1024;
/// The senders' share of the engine's server connections.
pub(crate) const MAX_SEND_SERVER_CONNECTIONS: usize = 16;
/// The most response body bytes a send returns, whatever `keep_body` asks
/// (the recorded flow keeps the body within the store's own caps).
const MAX_KEEP_BODY: usize = MAX_EDIT_BODY;
/// A send's text when its share of server connections stayed full.
const NO_FREE_CONNECTION: &str = "No free connection to the server; try again in a moment";
/// The longest method accepted (as in an edited head).
const MAX_METHOD: usize = 64;
/// The longest host name.
const MAX_HOST: usize = 253;

pub(crate) type SendClient = Client<UpstreamConnector, Full<Bytes>>;

/// Where a send goes: the only place that names the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendTarget {
    /// `http` or `https`.
    pub scheme: String,
    /// A name or an IP address (IPv6 with or without brackets).
    pub host: String,
    pub port: u16,
}

/// One request to send.
#[derive(Clone)]
pub struct SendRequest {
    /// The device the flow is recorded for.
    pub device: String,
    pub origin: Origin,
    pub target: SendTarget,
    /// Method, origin-form target (or `*`) and headers. Hop-by-hop headers
    /// are dropped before sending.
    pub head: RequestHead,
    /// At most [`MAX_EDIT_BODY`] bytes.
    pub body: Vec<u8>,
    /// Set `Content-Length` for the body (dropping `Transfer-Encoding` and
    /// any other `Content-Length`).
    pub update_length: bool,
    /// For the whole exchange, body included (0: the default; at most
    /// [`MAX_SEND_TIMEOUT`]).
    pub timeout: Duration,
    /// Record the exchange as a flow with `origin`.
    pub record: bool,
    /// The most response body bytes returned in [`SendResult::body`] (at
    /// most [`MAX_EDIT_BODY`]).
    pub keep_body: usize,
}

impl fmt::Debug for SendRequest {
    /// The head's safe form and the body's length only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendRequest")
            .field("device", &self.device)
            .field("origin", &self.origin)
            .field("target", &self.target)
            .field("head", &self.head)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("update_length", &self.update_length)
            .field("timeout", &self.timeout)
            .field("record", &self.record)
            .field("keep_body", &self.keep_body)
            .finish()
    }
}

/// The server's answer to a send.
#[derive(Clone)]
pub struct SendResult {
    /// The recorded flow (`None` when not recorded).
    pub flow: Option<FlowId>,
    pub status: u16,
    pub head: ResponseHead,
    /// The first `keep_body` bytes of the body (as sent: never decoded).
    pub body: Vec<u8>,
    /// The whole body's length (the bytes read, when cut at
    /// [`MAX_SEND_BODY`]).
    pub body_len: u64,
    /// The body was longer than `keep_body` (or cut at [`MAX_SEND_BODY`]).
    pub truncated: bool,
    /// The SHA-256 (lower hex) of the whole body; `None` only when it was
    /// cut at [`MAX_SEND_BODY`].
    pub sha256: Option<String>,
    pub elapsed: Duration,
    pub protocol: Protocol,
}

impl fmt::Debug for SendResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendResult")
            .field("flow", &self.flow)
            .field("status", &self.status)
            .field("head", &self.head)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("body_len", &self.body_len)
            .field("truncated", &self.truncated)
            .field("sha256", &self.sha256.is_some())
            .field("elapsed", &self.elapsed)
            .field("protocol", &self.protocol)
            .finish()
    }
}

/// Why a send failed (texts for the user; no request data in them).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The destination policy refused the host, as for a proxied request.
    #[error("{0}")]
    Refused(String),
    /// [`MAX_SENDS_IN_FLIGHT`] sends are running already.
    #[error("Too many requests are being sent at once")]
    Busy,
    #[error("The server didn't answer in time")]
    Timeout,
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    Invalid(EditError),
}

/// A checked request, ready for the client.
struct Prepared {
    request: Request<Full<Bytes>>,
    /// The flow's fields and the headers as sent (with the `Host`).
    scheme: String,
    host: String,
    method: String,
    path: String,
    headers: Vec<Header>,
}

/// Checks `req` and builds what goes on the wire.
fn prepare(req: &SendRequest) -> Result<Prepared, SendError> {
    let scheme = req.target.scheme.to_ascii_lowercase();
    let scheme_value = match scheme.as_str() {
        "http" => Scheme::HTTP,
        "https" => Scheme::HTTPS,
        _ => return Err(SendError::Failed("The scheme must be http or https".into())),
    };
    if req.target.port == 0 {
        return Err(SendError::Failed("The port must be from 1 to 65535".into()));
    }
    let bare = checked_host(&req.target.host)?;
    let head = &req.head;
    let method = (head.method.len() <= MAX_METHOD)
        .then(|| Method::from_bytes(head.method.as_bytes()).ok())
        .flatten()
        .ok_or_else(|| SendError::Invalid(EditError::StartLine("the method isn't valid".into())))?;
    if method == Method::CONNECT {
        return Err(SendError::Invalid(EditError::StartLine(
            "CONNECT can't be sent from here".into(),
        )));
    }
    if head.target.len() > MAX_TARGET {
        return Err(SendError::Invalid(EditError::StartLine(
            "the target is longer than 16 KiB".into(),
        )));
    }
    if !(head.target.starts_with('/') || head.target == "*") {
        return Err(SendError::Invalid(EditError::AbsoluteTarget));
    }
    if !head
        .target
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'#')
    {
        return Err(SendError::Invalid(EditError::Target));
    }
    validate_headers(&head.headers).map_err(SendError::Invalid)?;
    if req.body.len() > MAX_EDIT_BODY {
        return Err(SendError::Invalid(EditError::BodyTooLarge));
    }
    let authority = Authority::try_from(authority_text(bare, req.target.port).as_str())
        .map_err(|_| bad_host())?;
    let path = PathAndQuery::try_from(head.target.as_str())
        .map_err(|_| SendError::Invalid(EditError::Target))?;
    let uri = Uri::builder()
        .scheme(scheme_value)
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|_| SendError::Invalid(EditError::Target))?;
    // The URI must name exactly the target (nothing hidden in the host).
    let uri_host = uri.host().map(strip_brackets);
    if uri_host.is_none_or(|h| !h.eq_ignore_ascii_case(bare))
        || uri.port_u16() != Some(req.target.port)
    {
        return Err(bad_host());
    }

    let mut headers = without_hop_by_hop(head.headers.clone());
    if req.update_length {
        fix_request_framing(&head.method, &mut headers, req.body.len());
    }
    let map =
        header_map(&headers).ok_or_else(|| SendError::Failed("A header isn't valid".into()))?;
    // hyper-util sets the same `Host` when there is none; recorded as sent.
    let mut sent = headers;
    if !sent.iter().any(|h| h.name.eq_ignore_ascii_case("host"))
        && let Some(host) = sent_host(&uri)
    {
        sent.insert(
            0,
            Header {
                name: "host".into(),
                value: host.into_bytes(),
            },
        );
    }
    let flow_host = uri.host().unwrap_or(bare).to_string();
    let mut request = Request::new(Full::new(Bytes::from(req.body.clone())));
    *request.method_mut() = method;
    *request.uri_mut() = uri;
    *request.headers_mut() = map;
    Ok(Prepared {
        request,
        scheme,
        host: flow_host,
        method: head.method.clone(),
        path: head.target.clone(),
        headers: sent,
    })
}

fn bad_host() -> SendError {
    SendError::Failed(
        "The host must be a name or an IP address (a non-ASCII name in its xn-- form)".into(),
    )
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// The target host without brackets: an IP address, or a name of letters,
/// digits, `-`, `_` and dots (no user info, path, port or space).
fn checked_host(host: &str) -> Result<&str, SendError> {
    let bare = strip_brackets(host);
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return Ok(bare);
    }
    // Brackets only ever hold an IPv6 address.
    let name_ok = bare.len() == host.len()
        && !bare.is_empty()
        && bare.len() <= MAX_HOST
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if name_ok { Ok(bare) } else { Err(bad_host()) }
}

/// A send's flow; finished with an error if dropped before its end.
struct Recorder {
    store: Arc<FlowStore>,
    id: FlowId,
    done: bool,
}

impl Recorder {
    fn begin(store: Arc<FlowStore>, req: &SendRequest, p: &Prepared) -> Recorder {
        let id = store.begin(
            NewFlow {
                started: OffsetDateTime::now_utc(),
                device: req.device.clone(),
                conn: 0,
                method: p.method.clone(),
                scheme: p.scheme.clone(),
                host: p.host.clone(),
                path: p.path.clone(),
                protocol: None,
                transport: Transport::Tcp,
                origin: req.origin,
            },
            p.headers.clone(),
        );
        let mut sink = store.body_sink(id, Side::Request);
        sink.write(&req.body);
        sink.close();
        Recorder {
            store,
            id,
            done: false,
        }
    }

    fn finish(mut self, state: FlowState) {
        self.done = true;
        self.store.finish(self.id, state);
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if !self.done {
            self.store.finish(
                self.id,
                FlowState::Error("The send was stopped before it finished".into()),
            );
        }
    }
}

/// A failure: what the caller gets and the flow's text.
struct Failure {
    error: SendError,
    flow_text: String,
}

/// Sorts a client or body error as the proxied path does; the flow keeps
/// the full error text, as a proxied request's flow would.
fn failure(err: &(dyn StdError + 'static)) -> Failure {
    let flow_text = error_text(err);
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(ResolveError::Refused(r)) = e.downcast_ref::<ResolveError>() {
            return Failure {
                error: SendError::Refused(r.text().to_string()),
                flow_text,
            };
        }
        if e.is::<ServerBusy>() {
            // Not the in-flight budget: no server connection was free.
            return Failure {
                error: SendError::Failed(NO_FREE_CONNECTION.into()),
                flow_text,
            };
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && is_response_timeout(io)
        {
            return Failure {
                error: SendError::Timeout,
                flow_text,
            };
        }
        cur = e.source();
    }
    Failure {
        error: SendError::Failed(flow_text.clone()),
        flow_text,
    }
}

/// Sends `req` with `client` (the caller holds the in-flight permit).
pub(crate) async fn send(
    client: SendClient,
    store: Arc<FlowStore>,
    req: SendRequest,
) -> Result<SendResult, SendError> {
    let prepared = prepare(&req)?;
    let timeout = match req.timeout {
        t if t.is_zero() => DEFAULT_SEND_TIMEOUT,
        t => t.min(MAX_SEND_TIMEOUT),
    };
    let mut recorder = req
        .record
        .then(|| Recorder::begin(Arc::clone(&store), &req, &prepared));
    let host = prepared.host.clone();
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        timeout,
        exchange(
            client,
            prepared.request,
            &store,
            recorder.as_ref(),
            req.keep_body.min(MAX_KEEP_BODY),
        ),
    )
    .await;
    let elapsed = started.elapsed();
    let outcome = match outcome {
        Ok(r) => r,
        Err(_) => Err(Failure {
            error: SendError::Timeout,
            flow_text: format!(
                "The server didn't answer within the send's timeout ({} s)",
                timeout.as_secs_f32()
            ),
        }),
    };
    match outcome {
        Ok(mut result) => {
            tracing::debug!(host = %host, status = result.status, "a request was sent");
            result.flow = recorder.as_ref().map(|r| r.id);
            result.elapsed = elapsed;
            if let Some(r) = recorder.take() {
                r.finish(FlowState::Complete);
            }
            Ok(result)
        }
        Err(f) => {
            tracing::info!(host = %host, "a request could not be sent");
            if let Some(r) = recorder.take() {
                r.finish(FlowState::Error(f.flow_text));
            }
            Err(f.error)
        }
    }
}

/// The request and the whole response body (kept up to `keep_body`,
/// hashed, stored in the flow when recorded), read up to
/// [`MAX_SEND_BODY`].
async fn exchange(
    client: SendClient,
    request: Request<Full<Bytes>>,
    store: &FlowStore,
    recorder: Option<&Recorder>,
    keep_body: usize,
) -> Result<SendResult, Failure> {
    let res = client.request(request).await.map_err(|e| failure(&e))?;
    let (parts, mut body) = res.into_parts();
    let protocol = if parts.version == Version::HTTP_2 {
        Protocol::Http2
    } else {
        Protocol::Http1
    };
    let headers = headers_of(&parts.headers);
    let status = parts.status.as_u16();
    let head = ResponseHead {
        status,
        reason: reason_of(&parts),
        headers: headers.clone(),
    };
    let mut sink: Option<BodySink> = recorder.map(|r| {
        store.respond(r.id, status, headers);
        store.body_sink(r.id, Side::Response)
    });
    let mut kept = Vec::new();
    let mut body_len: u64 = 0;
    let mut hasher = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut cut = false;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| failure(&e))?;
        if let Some(data) = frame.data_ref() {
            if body_len >= MAX_SEND_BODY {
                cut = true;
                break;
            }
            hasher.update(data);
            body_len = body_len.saturating_add(data.len() as u64);
            let room = keep_body.saturating_sub(kept.len());
            kept.extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
            if let Some(s) = sink.as_mut() {
                s.write(data);
            }
        } else if let Some(trailers) = frame.trailers_ref()
            && let Some(s) = sink.as_ref()
        {
            s.trailers(trailers);
        }
    }
    if let Some(s) = sink.take() {
        s.close();
    }
    let sha256 = (!cut).then(|| hex::encode(hasher.finish().as_ref()));
    Ok(SendResult {
        flow: None,
        status,
        head,
        body: kept,
        body_len,
        truncated: cut || body_len > keep_body as u64,
        sha256,
        elapsed: Duration::ZERO,
        protocol,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_name_only_the_server() {
        assert_eq!(checked_host("example.com").ok(), Some("example.com"));
        assert_eq!(checked_host("[::1]").ok(), Some("::1"));
        assert_eq!(checked_host("::1").ok(), Some("::1"));
        for bad in ["a@b", "a/b", "a:80", "", "a b", "a?b", "a#b", "[a]"] {
            assert!(checked_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_budgets_are_as_designed() {
        assert_eq!(MAX_SENDS_IN_FLIGHT, 8);
        assert_eq!(DEFAULT_SEND_TIMEOUT, Duration::from_secs(30));
        assert_eq!(MAX_SEND_TIMEOUT, Duration::from_secs(180));
        assert_eq!(MAX_SEND_SERVER_CONNECTIONS, 16);
    }

    #[test]
    fn debug_hides_the_body() {
        let req = SendRequest {
            device: "d".into(),
            origin: Origin::Repeater,
            target: SendTarget {
                scheme: "http".into(),
                host: "h".into(),
                port: 80,
            },
            head: RequestHead {
                method: "POST".into(),
                target: "/a?secret=1".into(),
                headers: Vec::new(),
            },
            body: b"password=hunter2".to_vec(),
            update_length: true,
            timeout: DEFAULT_SEND_TIMEOUT,
            record: false,
            keep_body: 0,
        };
        let text = format!("{req:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }
}
