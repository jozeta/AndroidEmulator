//! WebSockets through the proxy: the upgrade towards the server and the
//! relay that forwards and records the messages.
//!
//! The proxy answers a WebSocket upgrade itself (never through hudsucker's
//! own WebSocket code, which would connect past our checks): the server's
//! name is resolved and checked like any request's, also in upstream mode,
//! the connection goes to those checked addresses (TLS with the upstream
//! settings' verifier for `wss`), and the client's request is sent on
//! without `Sec-WebSocket-Extensions` (no compression to negotiate). The
//! subprotocol and the key pass unchanged both ways, so the client checks
//! the server's answer itself. A refusal (any status but 101) is passed on
//! as it came.
//!
//! Once both sides are upgraded, two forwarders (one per direction, in one
//! task) relay every message and record it: direction, time, kind, size and
//! its first [`MAX_WS_MESSAGE_KEPT`] bytes, up to [`MAX_WS_MESSAGES`]
//! messages and [`MAX_WS_KEPT`] bytes per flow (beyond them messages are
//! counted, not kept). A message or frame over [`WS_MAX_MESSAGE`] ends the
//! socket. When one direction fails the other ends with it; after a close
//! the other direction gets a short grace to answer it. The server slot is
//! held for the socket's life. Messages are not held or edited (M3b), and
//! never logged.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::{Sink, SinkExt, Stream, StreamExt};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::Empty;
use hudsucker::hyper::body::{Bytes, Incoming};
use hudsucker::hyper::upgrade::Upgraded;
use hudsucker::hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::CapacityError;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_util::sync::CancellationToken;

use crate::flow::{FlowId, FlowState};
use crate::store::FlowStore;

/// Messages kept per flow; beyond them messages are counted, not kept.
pub const MAX_WS_MESSAGES: usize = 10_000;
/// Message bytes kept per flow (each message's kept part counts).
pub const MAX_WS_KEPT: usize = 16 * 1024 * 1024;
/// Bytes kept of one message (its first ones); `len` has the full size.
pub const MAX_WS_MESSAGE_KEPT: usize = 64 * 1024;
/// The largest message, and frame, relayed; a larger one ends the socket.
pub const WS_MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// How long the server may take to answer the upgrade.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the TLS handshake with the server may take.
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the client's side may take to switch after our 101.
const CLIENT_UPGRADE_WAIT: Duration = Duration::from_secs(30);
/// After one direction closed, how long the other may take to end.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// The flow error when a message is over [`WS_MAX_MESSAGE`].
pub(crate) const TOO_LARGE_TEXT: &str =
    "A WebSocket message or frame was larger than 16 MiB; the proxy closed the socket";
const STOPPED_TEXT: &str = "The proxy stopped while the WebSocket was open";
const CLIENT_GONE_TEXT: &str = "The device's side closed before the WebSocket opened";

/// Who sent a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDir {
    /// From the device to the server.
    ToServer,
    /// From the server to the device.
    ToClient,
}

/// A message's kind; a close carries its status code when it had one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsKind {
    Text,
    Binary,
    Ping,
    Pong,
    Close(Option<u16>),
}

impl WsKind {
    /// The frame opcode (RFC 6455).
    pub fn opcode(self) -> u8 {
        match self {
            WsKind::Text => 1,
            WsKind::Binary => 2,
            WsKind::Close(_) => 8,
            WsKind::Ping => 9,
            WsKind::Pong => 10,
        }
    }

    /// The short name shown in lists and written to session files.
    pub fn label(self) -> &'static str {
        match self {
            WsKind::Text => "text",
            WsKind::Binary => "binary",
            WsKind::Ping => "ping",
            WsKind::Pong => "pong",
            WsKind::Close(_) => "close",
        }
    }

    /// The kind for a session file's label and code; `None` for a label
    /// that isn't one of ours.
    pub(crate) fn from_label(label: &str, code: Option<u16>) -> Option<WsKind> {
        Some(match label {
            "text" => WsKind::Text,
            "binary" => WsKind::Binary,
            "ping" => WsKind::Ping,
            "pong" => WsKind::Pong,
            "close" => WsKind::Close(code),
            _ => return None,
        })
    }

    /// Whether the kept bytes are meant as text (a text message or a
    /// close reason).
    pub fn is_text(self) -> bool {
        matches!(self, WsKind::Text | WsKind::Close(_))
    }
}

/// One recorded message: untrusted. `len` is its full size; `data` holds
/// at most its first [`MAX_WS_MESSAGE_KEPT`] bytes (a close: the reason).
/// `Debug` shows no data.
#[derive(Clone, PartialEq, Eq)]
pub struct WsMessage {
    pub at: OffsetDateTime,
    pub dir: WsDir,
    pub kind: WsKind,
    pub len: u64,
    pub data: Vec<u8>,
}

impl fmt::Debug for WsMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsMessage")
            .field("at", &self.at)
            .field("dir", &self.dir)
            .field("kind", &self.kind)
            .field("len", &self.len)
            .field("data", &format_args!("<{} bytes kept>", self.data.len()))
            .finish()
    }
}

impl WsMessage {
    /// Whether only the first part of the payload was kept (a close's
    /// size counts its two code bytes, which aren't in `data`).
    pub fn is_cut(&self) -> bool {
        let payload = match self.kind {
            WsKind::Close(Some(_)) => self.len.saturating_sub(2),
            _ => self.len,
        };
        (self.data.len() as u64) < payload
    }

    /// The record of `msg` (`None` for a raw frame, which reading never
    /// gives).
    fn of(dir: WsDir, msg: &Message) -> Option<WsMessage> {
        let (kind, len, bytes): (WsKind, usize, &[u8]) = match msg {
            Message::Text(t) => (WsKind::Text, t.len(), t.as_bytes()),
            Message::Binary(b) => (WsKind::Binary, b.len(), b),
            Message::Ping(b) => (WsKind::Ping, b.len(), b),
            Message::Pong(b) => (WsKind::Pong, b.len(), b),
            Message::Close(None) => (WsKind::Close(None), 0, &[]),
            Message::Close(Some(frame)) => (
                WsKind::Close(Some(u16::from(frame.code))),
                2 + frame.reason.len(),
                frame.reason.as_bytes(),
            ),
            Message::Frame(_) => return None,
        };
        let kept = bytes.get(..MAX_WS_MESSAGE_KEPT).unwrap_or(bytes);
        Some(WsMessage {
            at: OffsetDateTime::now_utc(),
            dir,
            kind,
            len: u64::try_from(len).unwrap_or(u64::MAX),
            data: kept.to_vec(),
        })
    }
}

/// A page of a flow's messages: `messages` from the asked index on;
/// `total` messages seen, `kept` of them stored, `dropped` counted only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsPage {
    pub messages: Vec<WsMessage>,
    pub total: u64,
    pub kept: usize,
    pub dropped: u64,
}

/// Both sides' framing limits: messages and frames up to
/// [`WS_MAX_MESSAGE`].
pub(crate) fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_MAX_MESSAGE))
        .max_frame_size(Some(WS_MAX_MESSAGE))
}

/// The `ws`/`wss` scheme a flow shows for an upgrade's scheme; `None` for
/// one the proxy doesn't pass (`ftp`, …).
pub(crate) fn ws_scheme(scheme: &str) -> Option<&'static str> {
    match scheme {
        "http" | "ws" => Some("ws"),
        "https" | "wss" => Some("wss"),
        _ => None,
    }
}

/// A connection to a server, plain or TLS.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// How the server answered the upgrade.
pub(crate) enum Answer {
    /// 101: its head and the upgraded connection.
    Switched {
        head: http::response::Parts,
        io: Upgraded,
    },
    /// Any other status, passed on as it came (its body still streaming).
    Refused(Response<Incoming>),
}

/// Sends the upgrade `req` (origin-form, the client's headers without
/// `Sec-WebSocket-Extensions`) to the first of the checked `addrs` that
/// answers, over TLS with `tls` and the name `host` when given. `Err` is
/// the flow's error text (no request data in it).
pub(crate) async fn handshake(
    addrs: Vec<std::net::SocketAddr>,
    tls: Option<(Arc<ClientConfig>, &str)>,
    req: Request<Empty<Bytes>>,
) -> Result<Answer, String> {
    let tcp = crate::upstream::connect_first(addrs)
        .await
        .map_err(|e| format!("The proxy could not reach the server ({e})"))?;
    let io: Box<dyn Io> = match tls {
        None => Box::new(tcp),
        Some((cfg, host)) => {
            let name = server_name(host)
                .ok_or_else(|| "The server's name can't be used for TLS".to_string())?;
            let connect = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp);
            match tokio::time::timeout(TLS_TIMEOUT, connect).await {
                Ok(Ok(tls)) => Box::new(tls),
                Ok(Err(e)) => {
                    return Err(format!(
                        "TLS to the server failed: {}",
                        crate::handler::error_text(&e)
                    ));
                }
                Err(_) => return Err("TLS to the server timed out".into()),
            }
        }
    };
    let (mut send, conn) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .preserve_header_case(true)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(io))
        .await
        .map_err(|e| format!("The upgrade couldn't be sent ({e})"))?;
    tokio::spawn(async move {
        // Ends once the connection is upgraded (handed over) or closed.
        let _ = conn.with_upgrades().await;
    });
    let mut res = match tokio::time::timeout(HANDSHAKE_TIMEOUT, send.send_request(req)).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            return Err(format!(
                "The server didn't answer the upgrade ({})",
                crate::handler::error_text(&e)
            ));
        }
        Err(_) => return Err("The server didn't answer the upgrade within 30 seconds".into()),
    };
    if res.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Ok(Answer::Refused(res));
    }
    let io = hyper::upgrade::on(&mut res)
        .await
        .map_err(|e| format!("The server's upgrade failed ({e})"))?;
    let (head, _) = res.into_parts();
    Ok(Answer::Switched { head, io })
}

/// A TLS server name for a URI host (an IPv6 literal without brackets).
fn server_name(host: &str) -> Option<ServerName<'static>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(bare.to_string()).ok()
}

/// The upgrade headers as the other side gets them: without
/// `Sec-WebSocket-Extensions` (no compression is negotiated through the
/// proxy) and the proxy's own hop headers.
pub(crate) fn without_extensions(headers: &mut HeaderMap) {
    for name in [
        "sec-websocket-extensions",
        "proxy-connection",
        "proxy-authorization",
    ] {
        headers.remove(name);
    }
}

/// The 101 the device gets: the server's headers (its accept key and
/// subprotocol among them) without extensions.
pub(crate) fn switching_response<B>(mut head: http::response::Parts, body: B) -> Response<B> {
    without_extensions(&mut head.headers);
    if !head.headers.contains_key(http::header::UPGRADE) {
        head.headers
            .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    if !head.headers.contains_key(http::header::CONNECTION) {
        head.headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
    }
    head.version = http::Version::HTTP_11;
    Response::from_parts(head, body)
}

/// What one side's socket is for the error text.
#[derive(Clone, Copy)]
enum Side {
    Device,
    Server,
}

impl Side {
    fn of_reader(dir: WsDir) -> Side {
        match dir {
            WsDir::ToServer => Side::Device,
            WsDir::ToClient => Side::Server,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Side::Device => "device's",
            Side::Server => "server's",
        }
    }
}

/// A flow's text for a socket error (no message data in it).
fn error_of(side: Side, e: &WsError) -> String {
    let who = side.name();
    match e {
        WsError::Capacity(CapacityError::MessageTooLong { .. }) => TOO_LARGE_TEXT.into(),
        WsError::Capacity(_) => format!("The {who} side sent a message the proxy can't hold"),
        WsError::Protocol(p) => {
            use tokio_tungstenite::tungstenite::error::ProtocolError;
            if matches!(p, ProtocolError::ResetWithoutClosingHandshake) {
                format!("The {who} side closed the connection without a WebSocket close")
            } else {
                format!("The {who} side broke the WebSocket protocol ({p})")
            }
        }
        WsError::Utf8(_) => format!("The {who} side sent a text message that isn't UTF-8"),
        WsError::Io(io) => format!("The {who} connection failed ({io})"),
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            format!("The {who} side closed the connection")
        }
        _ => format!("The {who} side of the WebSocket failed"),
    }
}

/// How one direction ended.
#[derive(Debug, PartialEq, Eq)]
enum Pumped {
    /// After a close frame went through it.
    Closed,
    /// Without a close: an error or a connection that went away.
    Failed(String),
}

/// Forwards messages from one side to the other, recording each, until the
/// reading side ends. A close is passed on; reading goes on to the end of
/// the closing handshake.
async fn pump<R, W>(mut from: R, mut to: W, dir: WsDir, store: &FlowStore, id: FlowId) -> Pumped
where
    R: Stream<Item = Result<Message, WsError>> + Unpin,
    W: Sink<Message, Error = WsError> + Unpin,
{
    let reader = Side::of_reader(dir);
    let writer = match reader {
        Side::Device => Side::Server,
        Side::Server => Side::Device,
    };
    let mut closed = false;
    loop {
        match from.next().await {
            None if closed => return Pumped::Closed,
            None => {
                return Pumped::Failed(format!(
                    "The {} side closed the connection without a WebSocket close",
                    reader.name()
                ));
            }
            Some(Err(_)) if closed => return Pumped::Closed,
            Some(Err(e)) => return Pumped::Failed(error_of(reader, &e)),
            Some(Ok(msg)) => {
                let Some(record) = WsMessage::of(dir, &msg) else {
                    continue;
                };
                store.push_ws(id, record);
                let is_close = matches!(msg, Message::Close(_));
                match to.send(msg).await {
                    Ok(()) => {}
                    // The other side is closing too (it answered a close
                    // already): nothing more goes to it.
                    Err(_) if closed || is_close => {}
                    Err(e) => return Pumped::Failed(error_of(writer, &e)),
                }
                closed |= is_close;
            }
        }
    }
}

/// Relays between the device's socket and the server's until both
/// directions end (or the proxy stops), and returns the flow's end state.
/// One direction failing ends the other at once; after a clean close the
/// other gets [`CLOSE_GRACE`]. Both sockets are dropped on return.
async fn relay<C, S>(
    client: WebSocketStream<C>,
    server: WebSocketStream<S>,
    store: &FlowStore,
    id: FlowId,
    cancel: &CancellationToken,
) -> FlowState
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_tx, client_rx) = client.split();
    let (server_tx, server_rx) = server.split();
    let up = pump(client_rx, server_tx, WsDir::ToServer, store, id);
    let down = pump(server_rx, client_tx, WsDir::ToClient, store, id);
    tokio::pin!(up, down);
    let (first, up_left) = tokio::select! {
        r = &mut up => (r, false),
        r = &mut down => (r, true),
        () = cancel.cancelled() => return FlowState::Error(STOPPED_TEXT.into()),
    };
    match first {
        Pumped::Failed(text) => FlowState::Error(text),
        Pumped::Closed => {
            let rest = async {
                if up_left {
                    (&mut up).await
                } else {
                    (&mut down).await
                }
            };
            tokio::select! {
                // Closed cleanly once a close went through either way.
                _ = tokio::time::timeout(CLOSE_GRACE, rest) => FlowState::Complete,
                () = cancel.cancelled() => FlowState::Complete,
            }
        }
    }
}

/// Everything the socket's task owns: dropped (the server slot given back)
/// when it ends, on every path.
pub(crate) struct Socket<P> {
    pub store: Arc<FlowStore>,
    pub id: FlowId,
    pub cancel: CancellationToken,
    /// The server slot's permits, held for the socket's life.
    pub permits: P,
}

impl<P: Send + 'static> Socket<P> {
    /// Waits for the device's side to switch, then relays until the end
    /// and finishes the flow. Spawned by the handler after its 101.
    pub(crate) async fn run(self, client: hyper::upgrade::OnUpgrade, server: Upgraded) {
        let state = match tokio::time::timeout(CLIENT_UPGRADE_WAIT, client).await {
            Ok(Ok(client)) => {
                let client = WebSocketStream::from_raw_socket(
                    TokioIo::new(client),
                    Role::Server,
                    Some(ws_config()),
                )
                .await;
                let server = WebSocketStream::from_raw_socket(
                    TokioIo::new(server),
                    Role::Client,
                    Some(ws_config()),
                )
                .await;
                relay(client, server, &self.store, self.id, &self.cancel).await
            }
            _ => FlowState::Error(CLIENT_GONE_TEXT.into()),
        };
        self.store.finish(self.id, state);
        drop(self.permits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    #[test]
    fn limits_are_the_design_values() {
        assert_eq!(MAX_WS_MESSAGES, 10_000);
        assert_eq!(MAX_WS_KEPT, 16 * 1024 * 1024);
        assert_eq!(MAX_WS_MESSAGE_KEPT, 64 * 1024);
        assert_eq!(WS_MAX_MESSAGE, 16 * 1024 * 1024);
        let cfg = ws_config();
        assert_eq!(cfg.max_message_size, Some(WS_MAX_MESSAGE));
        assert_eq!(cfg.max_frame_size, Some(WS_MAX_MESSAGE));
    }

    #[test]
    fn debug_shows_no_data() {
        let m = WsMessage::of(WsDir::ToServer, &Message::text("token=SECRETVALUE")).unwrap();
        let text = format!("{m:?}");
        assert!(!text.contains("SECRET"), "{text}");
        assert!(text.contains("17 bytes kept"), "{text}");
        assert_eq!(m.len, 17);
    }

    #[test]
    fn records_kinds_and_cuts_large_messages() {
        let big = vec![9u8; MAX_WS_MESSAGE_KEPT + 10];
        let m = WsMessage::of(WsDir::ToClient, &Message::binary(big)).unwrap();
        assert_eq!(m.kind, WsKind::Binary);
        assert_eq!(m.len, (MAX_WS_MESSAGE_KEPT + 10) as u64);
        assert_eq!(m.data.len(), MAX_WS_MESSAGE_KEPT);
        let close = Message::Close(Some(CloseFrame {
            code: CloseCode::Away,
            reason: "bye".into(),
        }));
        let m = WsMessage::of(WsDir::ToServer, &close).unwrap();
        assert_eq!(m.kind, WsKind::Close(Some(1001)));
        assert_eq!((m.len, m.data.as_slice()), (5, &b"bye"[..]));
        let m = WsMessage::of(WsDir::ToServer, &Message::Close(None)).unwrap();
        assert_eq!((m.kind, m.len), (WsKind::Close(None), 0));
        for (kind, op) in [
            (WsKind::Text, 1),
            (WsKind::Binary, 2),
            (WsKind::Close(None), 8),
            (WsKind::Ping, 9),
            (WsKind::Pong, 10),
        ] {
            assert_eq!(kind.opcode(), op);
            assert_eq!(WsKind::from_label(kind.label(), None), Some(kind));
        }
        assert_eq!(WsKind::from_label("frame", None), None);
    }

    #[test]
    fn schemes_map_to_ws() {
        assert_eq!(ws_scheme("http"), Some("ws"));
        assert_eq!(ws_scheme("ws"), Some("ws"));
        assert_eq!(ws_scheme("https"), Some("wss"));
        assert_eq!(ws_scheme("wss"), Some("wss"));
        assert_eq!(ws_scheme("ftp"), None);
    }

    #[test]
    fn extensions_and_proxy_headers_are_removed() {
        let mut h = HeaderMap::new();
        h.insert(
            "sec-websocket-extensions",
            "permessage-deflate".parse().unwrap(),
        );
        h.insert("sec-websocket-protocol", "chat".parse().unwrap());
        h.insert("proxy-authorization", "Basic x".parse().unwrap());
        without_extensions(&mut h);
        assert!(!h.contains_key("sec-websocket-extensions"));
        assert!(!h.contains_key("proxy-authorization"));
        assert_eq!(h["sec-websocket-protocol"], "chat");
    }

    #[test]
    fn server_names_for_tls() {
        assert!(server_name("example.com").is_some());
        assert!(server_name("[::1]").is_some());
        assert!(server_name("127.0.0.1").is_some());
        assert!(server_name("bad name").is_none());
    }
}
