//! The Repeater: one edited request at a time per tab, sent through the
//! proxy engine's own sender (`ProxyEngine::send`: the destination policy,
//! the upstream proxy and the server checks of a proxied request), and
//! recorded as a flow with origin "Repeater" on the window's device.
//!
//! Only the tab's Target field (`http(s)://host[:port]`, [`parse_target`])
//! names the server: a head with an absolute-form target is refused, and
//! a `Host` header is sent as written but never picks the destination.
//! Rates (decision 13) are kept here, per window: one send in flight per
//! tab, at most [`MAX_WINDOW_SENDS`] per window and at least
//! [`MIN_SEND_GAP`] between a window's sends. A window's sends end when it
//! closes, every send at quit; a cancelled send says nothing.
//!
//! Requests and responses hold the user's and the network's data (tokens,
//! cookies): their `Debug` shows lengths only, and they are never logged.

use crate::Event;
use crate::state::{SharedCore, uerr};
use aemu_proxy::{
    EditError, FlowDetail, FlowId, FlowStore, Header, MAX_EDIT_BODY, MAX_SEND_TIMEOUT, Origin,
    Protocol, RequestHead, SendError, SendRequest, SendTarget, Side, parse_request_head,
    render_response_head,
};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Sends in flight per window at most.
pub const MAX_WINDOW_SENDS: usize = 4;
/// The least time between two sends of one window.
pub const MIN_SEND_GAP: Duration = Duration::from_millis(250);
/// The most response body bytes a send gives back.
pub const MAX_REPEATER_BODY: usize = 4 * 1024 * 1024;
/// What a send refused for its rate says.
pub const WAIT_BETWEEN_SENDS: &str = "Wait a moment between sends";
/// The title of every Repeater error.
pub const REPEATER_SEND_FAILED: &str = "Couldn't send the request";
/// The longest Target field accepted.
const MAX_TARGET_TEXT: usize = 300;
/// The longest host name.
const MAX_HOST: usize = 253;
/// How long quit waits for the sends to end.
const QUIT_WAIT: Duration = Duration::from_secs(3);

/// Where a tab's request goes: `http://` or `https://`, a host name (its
/// `xn--` form if not ASCII) or an IP address (IPv6 in brackets), an
/// optional port (else 80 or 443), and nothing after it but one `/`.
/// Spaces around it are ignored. The returned host has no brackets.
pub fn parse_target(text: &str) -> Result<SendTarget, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Type the server to send to, like https://api.example.com".into());
    }
    if text.chars().count() > MAX_TARGET_TEXT {
        return Err(format!(
            "The target is longer than {MAX_TARGET_TEXT} characters"
        ));
    }
    let lower = text.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("https://") {
        ("https", text.get("https://".len()..).unwrap_or_default())
    } else if lower.starts_with("http://") {
        ("http", text.get("http://".len()..).unwrap_or_default())
    } else {
        return Err("The target must start with http:// or https://".into());
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '\\']) {
        return Err(
            "The target is only the server (https://host[:port]); put the path in the request line"
                .into(),
        );
    }
    if authority.contains('@') {
        return Err("The target can't hold a user name or password; send them in a header".into());
    }
    if authority.is_empty() {
        return Err("The target has no host".into());
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((addr, after)) = inner.split_once(']') else {
            return Err("An IPv6 address needs its closing ]".into());
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("Only an IPv6 address goes in brackets".into());
        }
        let port = match after {
            "" => default_port,
            p => port_of(
                p.strip_prefix(':')
                    .ok_or_else(|| "After an IPv6 address only :port may follow".to_string())?,
            )?,
        };
        (addr, port)
    } else {
        let (host, port) = match authority.split_once(':') {
            None => (authority, default_port),
            Some((_, p)) if p.contains(':') => {
                return Err("Put an IPv6 address in brackets, like https://[::1]:8443".into());
            }
            Some((h, p)) => (h, port_of(p)?),
        };
        check_host(host)?;
        (host, port)
    };
    Ok(SendTarget {
        scheme: scheme.into(),
        host: host.into(),
        port,
    })
}

fn port_of(text: &str) -> Result<u16, String> {
    let bad = || "The port must be a number from 1 to 65535".to_string();
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match text.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(bad()),
    }
}

fn check_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("The target has no host".into());
    }
    if !host.is_ascii() {
        return Err("Give a non-ASCII host name in its xn-- form".into());
    }
    let ok = host.len() <= MAX_HOST
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err("The host must be a name or an IP address".into())
    }
}

/// A tab's body: its text, or a stored flow's request body (a binary one),
/// read from the store shown while it has epoch `epoch`.
#[derive(Clone, PartialEq, Eq)]
pub enum RepeaterBody {
    Text(String),
    Stored { flow: FlowId, epoch: u64 },
}

/// Lengths only.
impl fmt::Debug for RepeaterBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RepeaterBody::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            RepeaterBody::Stored { flow, epoch } => f
                .debug_struct("Stored")
                .field("flow", flow)
                .field("epoch", epoch)
                .finish(),
        }
    }
}

/// One send of a tab: the Target field, the raw head (request line and
/// headers), the body, whether to set `Content-Length`, and the timeout
/// (1 to 180 s).
#[derive(Clone, PartialEq, Eq)]
pub struct RepeaterRequest {
    pub target: String,
    pub head: String,
    pub body: RepeaterBody,
    pub update_length: bool,
    pub timeout_secs: u16,
}

/// Lengths only: the request may hold credentials.
impl fmt::Debug for RepeaterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepeaterRequest")
            .field("target", &format_args!("<{} bytes>", self.target.len()))
            .field("head", &format_args!("<{} bytes>", self.head.len()))
            .field("body", &self.body)
            .field("update_length", &self.update_length)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// A Repeater command (`Command::Repeater`); `window` is the device
/// window's AVD id (the flow is recorded on that device), `tab` the tab's
/// own number. A send is answered with `Event::RepeaterResult` carrying
/// its `send_id` (the UI's token for that one send, so a late answer of a
/// cancelled send is never taken for the next one's); a cancel is not
/// answered.
#[derive(Debug, Clone)]
pub enum RepeaterCommand {
    Send {
        window: String,
        tab: u64,
        send_id: u64,
        request: RepeaterRequest,
    },
    Cancel {
        window: String,
        tab: u64,
    },
}

/// What the response pane says for a compressed body cut at
/// [`MAX_REPEATER_BODY`] that couldn't be decoded.
pub const CUT_NOT_DECODED: &str = "Body larger than 4 MiB; showing the start, not decoded";

/// The response body for display: as it came (no `Content-Encoding`), its
/// gzip or deflate decoding (at most 1 MiB), cut at [`MAX_REPEATER_BODY`]
/// before it could be decoded, or why it isn't decoded.
#[derive(Clone, PartialEq, Eq)]
pub enum BodyDecoding {
    Plain,
    Decoded { encoding: String, body: Vec<u8> },
    Cut { encoding: String },
    NotDecoded { encoding: String, why: String },
}

/// Lengths only.
impl fmt::Debug for BodyDecoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyDecoding::Plain => f.write_str("Plain"),
            BodyDecoding::Decoded { encoding, body } => {
                write!(f, "Decoded({encoding}, <{} bytes>)", body.len())
            }
            BodyDecoding::Cut { encoding } => write!(f, "Cut({encoding})"),
            BodyDecoding::NotDecoded { encoding, why } => {
                write!(f, "NotDecoded({encoding}: {why})")
            }
        }
    }
}

/// The server's answer: the recorded flow, the response head as text, the
/// first [`MAX_REPEATER_BODY`] bytes of the body as sent (not decoded),
/// its whole length, how long the exchange took, and the body decoded for
/// display. Network data, untrusted.
#[derive(Clone, PartialEq, Eq)]
pub struct RepeaterResponse {
    pub flow: Option<FlowId>,
    pub head: String,
    pub body: Vec<u8>,
    pub body_len: u64,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub protocol: Protocol,
    pub decoded: BodyDecoding,
}

/// Lengths only.
impl fmt::Debug for RepeaterResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepeaterResponse")
            .field("flow", &self.flow)
            .field("head", &format_args!("<{} bytes>", self.head.len()))
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("body_len", &self.body_len)
            .field("truncated", &self.truncated)
            .field("elapsed_ms", &self.elapsed_ms)
            .field("protocol", &self.protocol)
            .field("decoded", &self.decoded)
            .finish()
    }
}

/// How the body `body` with response headers `headers` is shown: decoded
/// by its `Content-Encoding` with the capped decoder of `analysis` (gzip
/// and deflate, at most 1 MiB), else plain or with the reason it isn't.
/// `cut`: the body is only the start of a longer one (a decode that fails
/// then is `Cut`, not damaged data).
pub(crate) fn decoding_of(headers: &[Header], body: &[u8], cut: bool) -> BodyDecoding {
    let encoding = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| {
            String::from_utf8_lossy(&h.value)
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if body.is_empty() || encoding.is_empty() || encoding == "identity" {
        return BodyDecoding::Plain;
    }
    match crate::analysis::decode_capped(&encoding, body, body) {
        Ok(decoded) => BodyDecoding::Decoded {
            encoding,
            body: decoded,
        },
        Err(_) if cut => BodyDecoding::Cut { encoding },
        Err(why) => BodyDecoding::NotDecoded {
            encoding,
            why: why.to_string(),
        },
    }
}

/// The request of a send as a flow and its body, for "Copy as cURL"
/// (`to_curl_checked`): built from the request itself, never from a
/// stored flow. A stored body (`stored_len` bytes) is left out.
pub fn curl_parts(
    req: &RepeaterRequest,
    stored_len: u64,
) -> Result<(FlowDetail, Option<Vec<u8>>), String> {
    let target = parse_target(&req.target)?;
    let head = parse_request_head(&req.head).map_err(|e| head_problem(&e))?;
    let default = if target.scheme == "https" { 443 } else { 80 };
    let host = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let authority = if target.port == default {
        host
    } else {
        format!("{host}:{}", target.port)
    };
    let (body, len) = match &req.body {
        RepeaterBody::Text(t) => (Some(t.as_bytes().to_vec()), t.len() as u64),
        RepeaterBody::Stored { .. } => (None, stored_len),
    };
    // A compressed body (the user's own Content-Encoding) is never inlined.
    let encoding = head
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned());
    let info = aemu_proxy::BodyInfo {
        len,
        truncated: false,
        encoding,
        sha256: None,
        decoded: None,
    };
    let summary = aemu_proxy::FlowSummary {
        id: FlowId(0),
        seq: 0,
        conn: 0,
        started: time::OffsetDateTime::UNIX_EPOCH,
        device: String::new(),
        package: None,
        method: head.method,
        scheme: target.scheme,
        host: authority,
        path: head.target,
        status: None,
        content_type: None,
        req_size: len,
        res_size: 0,
        duration_ms: None,
        state: aemu_proxy::FlowState::Complete,
        transport: aemu_proxy::Transport::Tcp,
        protocol: None,
        origin: Origin::Repeater,
        req_edit: aemu_proxy::EditMark::default(),
        res_edit: aemu_proxy::EditMark::default(),
        app_source: aemu_proxy::AppSource::Inferred,
        ws_messages: 0,
    };
    let detail = FlowDetail {
        summary,
        req_headers: head.headers,
        res_headers: Vec::new(),
        headers_truncated: false,
        req_body: info.clone(),
        res_body: aemu_proxy::BodyInfo {
            len: 0,
            encoding: None,
            ..info.clone()
        },
        req_original: None,
        res_original: None,
        rules_applied: Vec::new(),
        req_hold: None,
        res_hold: None,
        trailers: Vec::new(),
    };
    Ok((detail, body))
}

/// The body to send: bytes, or a stored flow's request body (read when
/// sent).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum BodySource {
    Bytes(Vec<u8>),
    Stored(FlowId),
}

/// A checked request.
pub(crate) struct Prepared {
    pub(crate) target: SendTarget,
    pub(crate) head: RequestHead,
    pub(crate) body: BodySource,
    pub(crate) update_length: bool,
    pub(crate) timeout: Duration,
}

/// The reason for a head that can't be sent from a tab.
pub(crate) fn head_problem(e: &EditError) -> String {
    match e {
        EditError::AbsoluteTarget => "Line 1: the target must be a path like /index.html (or *); \
                                      the server goes in the Target field"
            .into(),
        other => other.to_string(),
    }
}

/// Checks `req` before any send: the target, the head (origin form only;
/// no CONNECT) and the body (a stored one only from the store shown, of
/// epoch `shown_epoch`).
pub(crate) fn prepare(req: &RepeaterRequest, shown_epoch: u64) -> Result<Prepared, String> {
    let target = parse_target(&req.target)?;
    let head = parse_request_head(&req.head).map_err(|e| head_problem(&e))?;
    if head.method.eq_ignore_ascii_case("CONNECT") {
        return Err(
            "Line 1: CONNECT can't be sent from here; the server goes in the Target field".into(),
        );
    }
    let body = match &req.body {
        RepeaterBody::Text(t) if t.len() > MAX_EDIT_BODY => {
            return Err(EditError::BodyTooLarge.to_string());
        }
        RepeaterBody::Text(t) => BodySource::Bytes(t.as_bytes().to_vec()),
        RepeaterBody::Stored { flow, epoch } if *epoch != shown_epoch => {
            return Err(format!(
                "The stored body of flow {} is gone: the traffic shown changed. Send the flow to the Repeater again",
                flow.0
            ));
        }
        RepeaterBody::Stored { flow, .. } => BodySource::Stored(*flow),
    };
    let secs = u64::from(req.timeout_secs.max(1));
    Ok(Prepared {
        target,
        head,
        body,
        update_length: req.update_length,
        timeout: Duration::from_secs(secs).min(MAX_SEND_TIMEOUT),
    })
}

/// A stored flow's request body, whole (blocking: it reads the store).
fn stored_body(store: &FlowStore, id: FlowId) -> Result<Vec<u8>, String> {
    let gone = || format!("The stored body of flow {} is no longer stored", id.0);
    let d = store.detail(id).ok_or_else(gone)?;
    if d.req_body.truncated {
        return Err(format!("The body of flow {} wasn't stored whole", id.0));
    }
    if d.req_body.len > MAX_EDIT_BODY as u64 {
        return Err(EditError::BodyTooLarge.to_string());
    }
    if d.req_body.len == 0 {
        return Ok(Vec::new());
    }
    store.sync();
    let body = store
        .body(
            id,
            Side::Request,
            aemu_proxy::BodyForm::Raw,
            0,
            MAX_EDIT_BODY,
        )
        .ok_or_else(gone)?;
    if body.len() as u64 != d.req_body.len {
        return Err(gone());
    }
    Ok(body)
}

/// The response body up to [`MAX_REPEATER_BODY`] from the recorded flow
/// (the sender itself gives back at most 1 MiB); blocking.
fn recorded_body(store: &FlowStore, id: FlowId) -> Option<Vec<u8>> {
    store.sync();
    store.body(
        id,
        Side::Response,
        aemu_proxy::BodyForm::Raw,
        0,
        MAX_REPEATER_BODY,
    )
}

fn send_error(e: &SendError) -> UserError {
    let next = match e {
        SendError::Busy => WAIT_BETWEEN_SENDS,
        SendError::Timeout => "Give it a longer timeout, or check that the server answers.",
        SendError::Invalid(_) => "Change the request and send again.",
        SendError::Refused(_) | SendError::Failed(_) => "Check the target, then send again.",
    };
    uerr(REPEATER_SEND_FAILED, next, e.to_string())
}

/// A refusal before the send.
fn refused(why: String) -> UserError {
    uerr(REPEATER_SEND_FAILED, "", why)
}

/// Sends `p` for `device` through the engine of `core` (`shown`: the
/// store a stored body is read from).
async fn send_with_core(
    core: std::sync::Weak<crate::state::Core>,
    device: String,
    mut p: Prepared,
    shown: Arc<FlowStore>,
) -> Result<RepeaterResponse, UserError> {
    let source = std::mem::replace(&mut p.body, BodySource::Bytes(Vec::new()));
    let body = body_of(source, shown).await?;
    let core = core
        .upgrade()
        .ok_or_else(|| refused("The app is closing".into()))?;
    let fut = send(&core.proxy, device, p, body);
    drop(core);
    fut.await
}

/// The bytes to send (a stored body read off the runtime).
async fn body_of(body: BodySource, shown: Arc<FlowStore>) -> Result<Vec<u8>, UserError> {
    match body {
        BodySource::Bytes(b) => Ok(b),
        BodySource::Stored(id) => tokio::task::spawn_blocking(move || stored_body(&shown, id))
            .await
            .unwrap_or_else(|e| Err(e.to_string()))
            .map_err(refused),
    }
}

/// Sends `p` with `body` for `device` through `proxy`'s engine, recorded
/// in its live store; a body longer than the sender gives back is read
/// from the recorded flow (up to [`MAX_REPEATER_BODY`]).
fn send(
    proxy: &crate::proxy::Proxy,
    device: String,
    p: Prepared,
    body: Vec<u8>,
) -> impl Future<Output = Result<RepeaterResponse, UserError>> + Send + 'static + use<> {
    let req = SendRequest {
        device,
        origin: Origin::Repeater,
        target: p.target,
        head: p.head,
        body,
        update_length: p.update_length,
        timeout: p.timeout,
        record: true,
        keep_body: MAX_REPEATER_BODY,
    };
    let fut = proxy.send(req);
    let live = proxy.live_store();
    async move {
        let r = fut.await.map_err(|e| send_error(&e))?;
        let mut body = r.body;
        if r.truncated
            && let Some(id) = r.flow
        {
            let more = tokio::task::spawn_blocking(move || recorded_body(&live, id))
                .await
                .ok()
                .flatten();
            if let Some(more) = more.filter(|m| m.len() > body.len()) {
                body = more;
            }
        }
        let headers = r.head.headers.clone();
        let cut = (body.len() as u64) < r.body_len;
        let (body, decoded) = tokio::task::spawn_blocking(move || {
            let decoded = decoding_of(&headers, &body, cut);
            (body, decoded)
        })
        .await
        .map_err(|e| refused(e.to_string()))?;
        Ok(RepeaterResponse {
            flow: r.flow,
            head: render_response_head(&r.head),
            truncated: (body.len() as u64) < r.body_len,
            body,
            body_len: r.body_len,
            elapsed_ms: u64::try_from(r.elapsed.as_millis()).unwrap_or(u64::MAX),
            protocol: r.protocol,
            decoded,
        })
    }
}

/// Handles a Repeater command.
pub(crate) fn handle(core: &SharedCore, cmd: RepeaterCommand) {
    match cmd {
        RepeaterCommand::Send {
            window,
            tab,
            send_id,
            request,
        } => {
            let weak = Arc::downgrade(core);
            let emit: Emit = Arc::new(move |w: &str, tab: u64, result| {
                if let Some(core) = weak.upgrade() {
                    core.emit(Event::RepeaterResult {
                        window: w.to_owned(),
                        tab,
                        send_id,
                        result,
                    });
                }
            });
            let (store, epoch) = {
                let shown = core.proxy.shown();
                let s = shown.lock().unwrap_or_else(|e| e.into_inner());
                (Arc::clone(&s.0), s.1)
            };
            let prepared = match prepare(&request, epoch) {
                Ok(p) => p,
                Err(why) => return emit(&window, tab, Err(refused(why))),
            };
            let fut = send_with_core(Arc::downgrade(core), window.clone(), prepared, store);
            let reps = Arc::clone(&core.proxy.repeaters);
            if let Err(why) = reps.start(&window, tab, Instant::now(), fut, Arc::clone(&emit)) {
                emit(&window, tab, Err(refused(why)));
            }
        }
        RepeaterCommand::Cancel { window, tab } => {
            core.proxy.repeaters.cancel(&window, tab);
        }
    }
}

/// Gives a tab's answer to the UI (sends the event).
pub(crate) type Emit = Arc<dyn Fn(&str, u64, Result<RepeaterResponse, UserError>) + Send + Sync>;

/// A send in flight.
struct Entry {
    generation: u64,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

/// A window's sends.
#[derive(Default)]
struct Window {
    last: Option<Instant>,
    sends: HashMap<u64, Entry>,
}

/// Every window's sends in flight and their rates.
#[derive(Default)]
pub(crate) struct Repeaters {
    map: Mutex<HashMap<String, Window>>,
    /// Sends cancelled or closed whose task may still be ending.
    retired: Mutex<Vec<JoinHandle<()>>>,
    generations: AtomicU64,
    running: Arc<AtomicUsize>,
    /// Quit has begun: no new send.
    closed: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Counts a send task while it lives.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Repeaters {
    fn retire(&self, entry: Entry) {
        entry.cancel.cancel();
        let mut retired = lock(&self.retired);
        retired.retain(|t| !t.is_finished());
        retired.push(entry.task);
    }

    /// Starts window `window`'s send for tab `tab` at `now` (`fut` does
    /// it; `emit` gets its answer unless it is cancelled first), or says
    /// why the rates don't let it start. Needs a tokio runtime.
    pub(crate) fn start<F>(
        self: &Arc<Self>,
        window: &str,
        tab: u64,
        now: Instant,
        fut: F,
        emit: Emit,
    ) -> Result<(), String>
    where
        F: Future<Output = Result<RepeaterResponse, UserError>> + Send + 'static,
    {
        // Checked under the lock: quit drains the map under it after
        // setting `closed`, so no send starts after the drain.
        let mut map = lock(&self.map);
        if self.closed.load(Ordering::SeqCst) {
            return Err("The app is closing".into());
        }
        let w = map.entry(window.to_owned()).or_default();
        if w.sends.contains_key(&tab) {
            return Err("This tab is still sending; wait for its answer or cancel it".into());
        }
        if w.sends.len() >= MAX_WINDOW_SENDS {
            return Err(format!(
                "{WAIT_BETWEEN_SENDS}: at most {MAX_WINDOW_SENDS} requests are sent at once from a window"
            ));
        }
        if w.last
            .is_some_and(|last| now.saturating_duration_since(last) < MIN_SEND_GAP)
        {
            return Err(WAIT_BETWEEN_SENDS.to_string());
        }
        w.last = Some(now);
        let generation = self.generations.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let reps = Arc::downgrade(self);
        let name = window.to_owned();
        self.running.fetch_add(1, Ordering::SeqCst);
        let running = Running(Arc::clone(&self.running));
        let task = tokio::spawn(async move {
            let _running = running;
            let result = tokio::select! {
                () = token.cancelled() => return,
                r = fut => r,
            };
            if let Some(reps) = reps.upgrade() {
                reps.finish(&name, tab, generation, result, &emit);
            }
        });
        w.sends.insert(
            tab,
            Entry {
                generation,
                cancel,
                task,
            },
        );
        Ok(())
    }

    /// The send of `generation` answered: the answer goes to the UI while
    /// the send is still the tab's (under the lock, so a cancel that came
    /// first keeps it from being said).
    fn finish(
        &self,
        window: &str,
        tab: u64,
        generation: u64,
        result: Result<RepeaterResponse, UserError>,
        emit: &Emit,
    ) {
        let mut map = lock(&self.map);
        let Some(w) = map.get_mut(window) else {
            return;
        };
        if w.sends
            .get(&tab)
            .is_some_and(|e| e.generation == generation)
        {
            w.sends.remove(&tab);
            emit(window, tab, result);
        }
    }

    /// Cancels tab `tab`'s send; whether there was one.
    pub(crate) fn cancel(&self, window: &str, tab: u64) -> bool {
        let entry = lock(&self.map)
            .get_mut(window)
            .and_then(|w| w.sends.remove(&tab));
        match entry {
            Some(e) => {
                self.retire(e);
                true
            }
            None => false,
        }
    }

    /// Window `window` closed: its sends end and it is forgotten.
    pub(crate) fn close(&self, window: &str) {
        let w = lock(&self.map).remove(window);
        if let Some(w) = w {
            for (_, e) in w.sends {
                self.retire(e);
            }
        }
    }

    /// Quit: every send ends (waited for, at most [`QUIT_WAIT`]) and no
    /// new one starts.
    pub(crate) async fn quit(&self) {
        let windows: Vec<Window> = {
            let mut map = lock(&self.map);
            self.closed.store(true, Ordering::SeqCst);
            map.drain().map(|(_, w)| w).collect()
        };
        let mut tasks: Vec<JoinHandle<()>> = std::mem::take(&mut *lock(&self.retired));
        for w in windows {
            for (_, e) in w.sends {
                e.cancel.cancel();
                tasks.push(e.task);
            }
        }
        if tokio::time::timeout(QUIT_WAIT, futures::future::join_all(tasks))
            .await
            .is_err()
        {
            tracing::warn!("a Repeater send took too long to end");
        }
    }

    /// Send tasks still running (also ones ending).
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Command;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    fn request(head: &str, body: RepeaterBody) -> RepeaterRequest {
        RepeaterRequest {
            target: "https://api.test".into(),
            head: head.into(),
            body,
            update_length: true,
            timeout_secs: 30,
        }
    }

    #[test]
    fn parse_target_accepts_hosts_ports_and_ipv6() {
        let t = |text: &str| parse_target(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        let st = |scheme: &str, host: &str, port: u16| SendTarget {
            scheme: scheme.into(),
            host: host.into(),
            port,
        };
        assert_eq!(
            t("https://api.example.com"),
            st("https", "api.example.com", 443)
        );
        assert_eq!(
            t("http://api.example.com/"),
            st("http", "api.example.com", 80)
        );
        assert_eq!(t("https://10.0.2.2:8443"), st("https", "10.0.2.2", 8443));
        assert_eq!(t("HTTPS://Example.COM:1"), st("https", "Example.COM", 1));
        assert_eq!(t("https://[::1]:8443"), st("https", "::1", 8443));
        assert_eq!(t("http://[2001:db8::1]/"), st("http", "2001:db8::1", 80));
        assert_eq!(t("  https://a.test  "), st("https", "a.test", 443));
        assert_eq!(
            t("https://under_score.test:65535"),
            st("https", "under_score.test", 65535)
        );
        assert_eq!(
            t("https://xn--exmple-cua.test"),
            st("https", "xn--exmple-cua.test", 443)
        );
    }

    #[test]
    fn parse_target_refuses_paths_userinfo_and_other_schemes() {
        for bad in [
            "",
            "a.test",
            "//a.test",
            "ftp://a.test",
            "javascript:alert(1)",
            "https://",
            "https://a.test/x",
            "https://a.test//",
            "https://a.test/?q",
            "https://a.test?q",
            "https://a.test#f",
            "https://user:pw@a.test",
            "https://user@a.test",
            "https://a.test:",
            "https://a.test:0",
            "https://a.test:65536",
            "https://a.test:80x",
            "https://a.test:+80",
            "https://::1",
            "https://[a.test]",
            "https://[::1",
            "https://[::1]x",
            "https://exämple.test",
            "https://a b.test",
            "https://a.test\\x",
        ] {
            assert!(parse_target(bad).is_err(), "{bad:?} was accepted");
        }
        let why = parse_target("https://a.test/path").unwrap_err();
        assert!(why.contains("request line"), "{why}");
        let why = parse_target("https://user@a.test").unwrap_err();
        assert!(why.contains("user name"), "{why}");
        let why = parse_target("ws://a.test").unwrap_err(); // nosemgrep: javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket -- fake test value
        assert!(why.contains("http:// or https://"), "{why}");
    }

    #[test]
    fn absolute_target_in_the_head_is_refused() {
        for head in [
            "GET http://evil.test/ HTTP/1.1\r\nHost: api.test\r\n",
            "GET https://evil.test:8443/x HTTP/1.1\r\n",
            "GET evil.test:443 HTTP/1.1\r\n",
        ] {
            let why = prepare(&request(head, RepeaterBody::Text(String::new())), 1)
                .err()
                .unwrap_or_else(|| panic!("{head:?} was accepted"));
            assert!(why.contains("Target field"), "{why}");
        }
        // CONNECT never goes out from here either.
        let why = prepare(
            &request(
                "CONNECT evil.test:443 HTTP/1.1\r\n",
                RepeaterBody::Text(String::new()),
            ),
            1,
        )
        .err()
        .expect("refused");
        assert!(
            why.contains("Target field") || why.contains("CONNECT"),
            "{why}"
        );
        // An origin-form head is fine; the target names the server.
        let p = prepare(
            &request(
                "POST /login HTTP/1.1\r\nHost: elsewhere.test\r\n",
                RepeaterBody::Text("a=1".into()),
            ),
            1,
        )
        .expect("prepared");
        assert_eq!(p.target.host, "api.test");
        assert_eq!(p.head.target, "/login");
    }

    #[test]
    fn stored_body_from_another_epoch_is_refused() {
        let stored = RepeaterBody::Stored {
            flow: FlowId(3),
            epoch: 5,
        };
        let why = prepare(&request("POST / HTTP/1.1\r\n", stored.clone()), 6)
            .err()
            .expect("refused");
        assert!(why.contains("flow 3"), "{why}");
        let p = prepare(&request("POST / HTTP/1.1\r\n", stored), 5).expect("same epoch");
        assert!(matches!(p.body, BodySource::Stored(FlowId(3))));
        // A text body over the edit cap is refused before any send.
        let big = RepeaterBody::Text("a".repeat(aemu_proxy::MAX_EDIT_BODY + 1));
        assert!(prepare(&request("POST / HTTP/1.1\r\n", big), 5).is_err());
    }

    #[test]
    fn repeater_command_debug_hides_the_request() {
        let cmd = Command::Repeater(RepeaterCommand::Send {
            window: "dev".into(),
            tab: 7,
            send_id: 3,
            request: RepeaterRequest {
                target: "https://secret-host.test".into(),
                head: "GET /?token=hunter2 HTTP/1.1\r\nCookie: sid=hunter2\r\n".into(),
                body: RepeaterBody::Text("password=hunter2".into()),
                update_length: true,
                timeout_secs: 30,
            },
        });
        let text = format!("{cmd:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("secret-host"), "{text}");
        assert!(text.contains("dev"), "{text}");
        let response = RepeaterResponse {
            flow: Some(FlowId(1)),
            head: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=hunter2\r\n".into(),
            body: b"hunter2".to_vec(),
            body_len: 7,
            truncated: false,
            elapsed_ms: 3,
            protocol: Protocol::Http1,
            decoded: BodyDecoding::Decoded {
                encoding: "gzip".into(),
                body: b"hunter2".to_vec(),
            },
        };
        let text = format!("{response:?}");
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn gzip_response_is_decoded_for_display() {
        use crate::analysis::testing::{gzip, header};
        let json = br#"{"a":1}"#;
        let ce = |v: &str| {
            vec![
                header("Content-Type", "application/json"),
                header("Content-Encoding", v),
            ]
        };
        assert_eq!(
            decoding_of(&ce("gzip"), &gzip(json), false),
            BodyDecoding::Decoded {
                encoding: "gzip".into(),
                body: json.to_vec()
            }
        );
        // No encoding (or identity): nothing to decode.
        assert_eq!(decoding_of(&[], json, false), BodyDecoding::Plain);
        assert_eq!(
            decoding_of(&ce("identity"), json, false),
            BodyDecoding::Plain
        );
        // br and zstd stay as they are, with the reason.
        let BodyDecoding::NotDecoded { encoding, why } = decoding_of(&ce("br"), b"\x0b\x02", false)
        else {
            panic!("br decoded");
        };
        assert_eq!(encoding, "br");
        assert!(why.contains("other than gzip or deflate"), "{why}");
        // Damaged gzip says so.
        let BodyDecoding::NotDecoded { why, .. } = decoding_of(&ce("gzip"), b"not gzip", false)
        else {
            panic!("damaged decoded");
        };
        assert!(why.contains("damaged"), "{why}");
        // An empty body needs nothing.
        assert_eq!(decoding_of(&ce("gzip"), b"", false), BodyDecoding::Plain);
        // A body cut at the display cap that can't be decoded says so,
        // not "damaged".
        let whole = gzip(json);
        let cut = whole.get(..whole.len() / 2).unwrap();
        assert_eq!(
            decoding_of(&ce("gzip"), cut, true),
            BodyDecoding::Cut {
                encoding: "gzip".into()
            }
        );
        assert!(CUT_NOT_DECODED.starts_with("Body larger than 4 MiB"));
    }

    #[test]
    fn curl_parts_are_the_request_as_sent() {
        let req = RepeaterRequest {
            target: "https://api.test:8443".into(),
            head: "POST /login?x=1 HTTP/1.1\r\nHost: api.test:8443\r\nContent-Type: text/plain\r\n"
                .into(),
            body: RepeaterBody::Text("a=1".into()),
            update_length: true,
            timeout_secs: 30,
        };
        let (d, body) = curl_parts(&req, 0).expect("parts");
        assert_eq!(d.summary.url(), "https://api.test:8443/login?x=1");
        assert_eq!(d.summary.method, "POST");
        assert_eq!(body.as_deref(), Some(&b"a=1"[..]));
        let curl = aemu_proxy::to_curl(&d, body.as_deref(), aemu_proxy::CredentialMode::Keep)
            .expect("curl");
        assert!(
            curl.contains("--url 'https://api.test:8443/login?x=1'"),
            "{curl}"
        );
        assert!(curl.contains("--data-raw 'a=1'"), "{curl}");
        // A stored body is left out with its size; IPv6 keeps its brackets.
        let stored = RepeaterRequest {
            target: "http://[::1]".into(),
            body: RepeaterBody::Stored {
                flow: FlowId(4),
                epoch: 1,
            },
            ..req
        };
        let (d, body) = curl_parts(&stored, 12).expect("parts");
        assert_eq!(d.summary.url(), "http://[::1]/login?x=1");
        assert!(body.is_none());
        let curl = aemu_proxy::to_curl(&d, None, aemu_proxy::CredentialMode::Keep).unwrap();
        assert!(curl.starts_with("# body (12 bytes) not included"), "{curl}");
    }

    // --- A real send through the engine (a loopback test server) ---

    /// A server that reads one request (head and `Content-Length` body)
    /// and answers 200 with `X-Got: <request body bytes, hex>` and a body
    /// of `size` bytes `a`.
    async fn server(size: usize) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                let n = s.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            while buf.len() < head_end + len {
                let n = s.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
            }
            let got: String = buf[head_end..head_end + len]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nX-Got: {got}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(reply.as_bytes()).await.unwrap();
            s.write_all(&vec![b'a'; size]).await.unwrap();
            s.shutdown().await.ok();
        });
        port
    }

    #[tokio::test]
    async fn a_send_records_a_repeater_flow_with_a_stored_body_and_a_long_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let proxy = crate::proxy::Proxy::new(tmp.path(), tmp.path().join("markers"));
        proxy.engine().set_allow_loopback(true);
        let live = proxy.live_store();
        // A binary request body, stored in the flow it came from.
        let from = crate::analysis::testing::add_flow(
            &live,
            "api.test",
            &[0, 1, 0xfe, 0xff],
            vec![],
            b"",
            false,
        );
        let size = 2 * 1024 * 1024 + 3;
        let port = server(size).await;
        let req = RepeaterRequest {
            target: format!("http://127.0.0.1:{port}"),
            head: "POST /upload HTTP/1.1\r\nHost: api.test\r\nContent-Length: 999\r\n".into(),
            body: RepeaterBody::Stored {
                flow: from,
                epoch: 9,
            },
            update_length: true,
            timeout_secs: 10,
        };
        let mut p = prepare(&req, 9).expect("prepared");
        let source = std::mem::replace(&mut p.body, BodySource::Bytes(Vec::new()));
        let body = body_of(source, Arc::clone(&live))
            .await
            .expect("stored body");
        let r = send(&proxy, "dev".into(), p, body).await.expect("answered");
        assert!(r.head.starts_with("HTTP/1.1 200 OK\r\n"), "{:?}", r.head);
        assert!(r.head.contains("x-got: 0001feff\r\n"), "{:?}", r.head);
        // Longer than the sender's own 1 MiB: read from the recorded flow.
        assert_eq!(r.body.len(), size);
        assert_eq!(r.body_len, size as u64);
        assert!(!r.truncated);
        assert_eq!(r.protocol, Protocol::Http1);
        let d = live.detail(r.flow.expect("recorded")).unwrap();
        assert_eq!(d.summary.origin, aemu_proxy::Origin::Repeater);
        assert_eq!(d.summary.device, "dev");
        assert_eq!(d.summary.path, "/upload");
        // A body flow gone from the store says so.
        let gone = body_of(BodySource::Stored(FlowId(9999)), live).await;
        assert!(gone.unwrap_err().details.contains("flow 9999"));
    }

    // --- Rates, cancel and close (with fake sends) ---

    type Seen = Arc<Mutex<Vec<(String, u64, bool)>>>;

    fn rig() -> (Arc<Repeaters>, Emit, Seen) {
        let seen: Seen = Arc::default();
        let s = Arc::clone(&seen);
        let emit: Emit = Arc::new(
            move |w: &str, tab: u64, r: Result<RepeaterResponse, UserError>| {
                s.lock().unwrap().push((w.to_owned(), tab, r.is_ok()));
            },
        );
        (Arc::default(), emit, seen)
    }

    fn answer() -> RepeaterResponse {
        RepeaterResponse {
            flow: None,
            head: "HTTP/1.1 204 No Content\r\n".into(),
            body: Vec::new(),
            body_len: 0,
            truncated: false,
            elapsed_ms: 1,
            protocol: Protocol::Http1,
            decoded: BodyDecoding::Plain,
        }
    }

    /// Sets its flag when dropped (the send's future went away).
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A send that answers when `release` fires (never, if dropped), and
    /// says when its future was dropped.
    fn held_send(
        release: tokio::sync::oneshot::Receiver<()>,
    ) -> (
        impl Future<Output = Result<RepeaterResponse, UserError>> + Send + 'static,
        Arc<AtomicBool>,
    ) {
        let flag = Arc::new(AtomicBool::new(false));
        let guard = Dropped(Arc::clone(&flag));
        let fut = async move {
            let _guard = guard;
            if release.await.is_err() {
                std::future::pending::<()>().await;
            }
            Ok(answer())
        };
        (fut, flag)
    }

    async fn until(what: &str, ok: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !ok() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn second_send_on_a_tab_waits() {
        let (reps, emit, seen) = rig();
        let t0 = Instant::now();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (first, _) = held_send(rx);
        reps.start("a", 1, t0, first, Arc::clone(&emit))
            .expect("first send");
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let (second, second_dropped) = held_send(rx2);
        let why = reps
            .start(
                "a",
                1,
                t0 + Duration::from_secs(1),
                second,
                Arc::clone(&emit),
            )
            .unwrap_err();
        assert!(why.contains("still sending"), "{why}");
        assert!(second_dropped.load(Ordering::SeqCst), "never started");
        // The first goes on and answers once.
        tx.send(()).unwrap();
        until("the answer", || seen.lock().unwrap().len() == 1).await;
        assert_eq!(seen.lock().unwrap()[0], ("a".to_owned(), 1, true));
        // Then the tab can send again.
        let (tx3, rx3) = tokio::sync::oneshot::channel();
        let (third, _) = held_send(rx3);
        reps.start("a", 1, t0 + Duration::from_secs(2), third, emit)
            .expect("after the answer");
        tx3.send(()).unwrap();
        until("the second answer", || seen.lock().unwrap().len() == 2).await;
    }

    #[tokio::test]
    async fn sends_closer_than_250_ms_are_refused() {
        let (reps, emit, _seen) = rig();
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut keep = Vec::new();
        let mut send = |window: &str, tab: u64, at: Instant| {
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            keep.push(tx);
            let (fut, _) = held_send(rx);
            reps.start(window, tab, at, fut, Arc::clone(&emit))
        };
        send("a", 1, t0).expect("first");
        let why = send("a", 2, t0 + ms(100)).unwrap_err();
        assert!(why.contains(WAIT_BETWEEN_SENDS), "{why}");
        // Another window has its own gap.
        send("b", 1, t0 + ms(100)).expect("other window");
        send("a", 2, t0 + ms(250)).expect("after 250 ms");
        send("a", 3, t0 + ms(500)).expect("third");
        send("a", 4, t0 + ms(750)).expect("fourth");
        // At most four in flight per window.
        let why = send("a", 5, t0 + ms(5000)).unwrap_err();
        assert!(why.contains(WAIT_BETWEEN_SENDS), "{why}");
        assert_eq!(MAX_WINDOW_SENDS, 4);
        assert_eq!(MIN_SEND_GAP, ms(250));
    }

    #[tokio::test]
    async fn cancel_ends_the_send() {
        let (reps, emit, seen) = rig();
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let (fut, dropped) = held_send(rx);
        let t0 = Instant::now();
        reps.start("a", 1, t0, fut, Arc::clone(&emit))
            .expect("send");
        assert!(reps.cancel("a", 1));
        until("the send to end", || dropped.load(Ordering::SeqCst)).await;
        until("the task to end", || reps.running() == 0).await;
        assert!(
            seen.lock().unwrap().is_empty(),
            "a cancelled send says nothing"
        );
        // Nothing left to cancel; the tab can send again.
        assert!(!reps.cancel("a", 1));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (fut, _) = held_send(rx);
        reps.start("a", 1, t0 + Duration::from_secs(1), fut, emit)
            .expect("again");
        tx.send(()).unwrap();
        until("the answer", || seen.lock().unwrap().len() == 1).await;
    }

    #[tokio::test]
    async fn window_close_cancels_its_sends() {
        let (reps, emit, seen) = rig();
        let t0 = Instant::now();
        let (_a1tx, rx) = tokio::sync::oneshot::channel();
        let (a1, a1_dropped) = held_send(rx);
        let (_a2tx, rx) = tokio::sync::oneshot::channel();
        let (a2, a2_dropped) = held_send(rx);
        let (btx, rx) = tokio::sync::oneshot::channel();
        let (b1, b1_dropped) = held_send(rx);
        reps.start("a", 1, t0, a1, Arc::clone(&emit)).unwrap();
        reps.start(
            "a",
            2,
            t0 + Duration::from_millis(300),
            a2,
            Arc::clone(&emit),
        )
        .unwrap();
        reps.start("b", 1, t0, b1, Arc::clone(&emit)).unwrap();
        reps.close("a");
        until("window a's sends to end", || {
            a1_dropped.load(Ordering::SeqCst) && a2_dropped.load(Ordering::SeqCst)
        })
        .await;
        assert!(!b1_dropped.load(Ordering::SeqCst));
        btx.send(()).unwrap();
        until("window b's answer", || seen.lock().unwrap().len() == 1).await;
        assert_eq!(seen.lock().unwrap()[0], ("b".to_owned(), 1, true));
        // A reopened window starts afresh (no gap left from before).
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let (again, _) = held_send(rx);
        reps.start(
            "a",
            1,
            t0 + Duration::from_millis(310),
            again,
            Arc::clone(&emit),
        )
        .expect("a new window");
        // Quit ends every send and refuses new ones.
        reps.quit().await;
        assert_eq!(reps.running(), 0);
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let (late, _) = held_send(rx);
        assert!(
            reps.start("c", 1, t0 + Duration::from_secs(9), late, emit)
                .is_err()
        );
    }
}
