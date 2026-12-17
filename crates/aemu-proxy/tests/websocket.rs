//! WebSockets through the proxy, all on 127.0.0.1: a tungstenite client
//! talks through a listener to local tungstenite echo servers (plain, and
//! over TLS with a test CA). Messages are relayed and recorded; nothing
//! leaves the machine.

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aemu_proxy::{
    CredentialMode, FlowDetail, FlowState, MAX_WS_KEPT, MAX_WS_MESSAGE_KEPT, MAX_WS_MESSAGES,
    UpstreamConfig, WS_MAX_MESSAGE, WsDir, WsKind, WsMessage,
};
use futures::{SinkExt, StreamExt};
use http::HeaderMap;
use support::{Rig, TestCa, eventually, rig, trusted_upstream};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

const WAIT: Duration = Duration::from_secs(10);

/// A large enough config for every test's messages.
fn big_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(64 << 20))
        .max_frame_size(Some(64 << 20))
}

fn test_host(name: &str) -> Vec<(String, Vec<std::net::IpAddr>)> {
    vec![(name.into(), vec!["127.0.0.1".parse().unwrap()])]
}

/// A WebSocket echo server: what it does with each connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Echo {
    /// Echoes text and binary messages; answers a close.
    Normal,
    /// Drops the TCP connection after the first message (no close frame).
    DropAfterFirst,
}

struct WsServer {
    port: u16,
    /// Connections that completed the WebSocket handshake.
    upgrades: Arc<AtomicU64>,
    /// Data messages the server received.
    messages: Arc<AtomicU64>,
    /// The headers of the last handshake request.
    last_request: Arc<Mutex<Option<HeaderMap>>>,
}

async fn ws_server(tls: Option<&TestCa>, mode: Echo) -> WsServer {
    let acceptor = tls.map(|ca| {
        let (certs, key) = ca.leaf();
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = WsServer {
        port,
        upgrades: Arc::new(AtomicU64::new(0)),
        messages: Arc::new(AtomicU64::new(0)),
        last_request: Arc::new(Mutex::new(None)),
    };
    let (upgrades, messages, last) = (
        Arc::clone(&server.upgrades),
        Arc::clone(&server.messages),
        Arc::clone(&server.last_request),
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let (upgrades, messages, last) = (
                Arc::clone(&upgrades),
                Arc::clone(&messages),
                Arc::clone(&last),
            );
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        serve_ws(tls, mode, upgrades, messages, last).await;
                    }
                    None => serve_ws(tcp, mode, upgrades, messages, last).await,
                }
            });
        }
    });
    server
}

async fn serve_ws<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    mode: Echo,
    upgrades: Arc<AtomicU64>,
    messages: Arc<AtomicU64>,
    last: Arc<Mutex<Option<HeaderMap>>>,
) {
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    let callback = move |req: &Request, mut res: Response| {
        *last.lock().unwrap() = Some(req.headers().clone());
        if let Some(p) = req.headers().get("sec-websocket-protocol") {
            let first = p.to_str().unwrap().split(',').next().unwrap().trim();
            res.headers_mut()
                .insert("sec-websocket-protocol", first.parse().unwrap());
        }
        Ok(res)
    };
    let Ok(mut ws) =
        tokio_tungstenite::accept_hdr_async_with_config(io, callback, Some(big_config())).await
    else {
        return;
    };
    upgrades.fetch_add(1, Ordering::SeqCst);
    while let Some(Ok(msg)) = ws.next().await {
        match msg {
            Message::Text(_) | Message::Binary(_) => {
                messages.fetch_add(1, Ordering::SeqCst);
                if mode == Echo::DropAfterFirst {
                    // Gone without a close frame.
                    return;
                }
                if ws.send(msg).await.is_err() {
                    return;
                }
            }
            Message::Close(_) => {
                // tungstenite answers the close; read on to the end.
            }
            _ => {}
        }
    }
}

/// An HTTP server that refuses every upgrade with 403.
async fn refusing_server() -> u16 {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|_req| async {
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(403)
                            .header("x-why", "not here")
                            .body(Full::new(Bytes::from_static(b"nope")))
                            .unwrap(),
                    )
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    port
}

fn connect_head(host: &str, port: u16) -> String {
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n")
}

/// A CONNECT tunnel through the proxy to `host:port`.
async fn tunnel(rig: &Rig, host: &str, port: u16) -> TcpStream {
    let (tcp, reply) = support::raw_request(rig.port, &connect_head(host, port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tcp
}

/// A `ws://` client through a CONNECT tunnel.
async fn ws_client(rig: &Rig, host: &str, port: u16) -> WebSocketStream<TcpStream> {
    let tcp = tunnel(rig, host, port).await;
    let (ws, res) = client_async_with_config(
        format!("ws://{host}:{port}/chat?room=1"),
        tcp,
        Some(big_config()),
    )
    .await
    .unwrap();
    assert_eq!(res.status(), 101);
    ws
}

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

/// TLS to the proxy inside a tunnel to `localhost:port` (the proxy's CA
/// trusted).
async fn tls_tunnel(rig: &Rig, port: u16) -> TlsStream {
    let tcp = tunnel(rig, "localhost", port).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            rig.proxy_ca.der.clone(),
        ))
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap()
}

/// Sends `msg` and returns the next data message back.
async fn round_trip<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    msg: Message,
) -> Message {
    ws.send(msg).await.unwrap();
    next_data(ws).await
}

/// The next text or binary message (pings and pongs passed over).
async fn next_data<S: AsyncRead + AsyncWrite + Unpin>(ws: &mut WebSocketStream<S>) -> Message {
    tokio::time::timeout(WAIT, async {
        loop {
            match ws.next().await {
                Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => return m,
                Some(Ok(_)) => {}
                other => panic!("expected a message, got {other:?}"),
            }
        }
    })
    .await
    .unwrap()
}

/// Closes from the client and reads to the end.
async fn close<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    frame: Option<CloseFrame>,
) {
    ws.close(frame).await.unwrap();
    let _ = tokio::time::timeout(WAIT, async { while ws.next().await.is_some() {} }).await;
}

fn all_messages(rig: &Rig, flow: &FlowDetail) -> Vec<WsMessage> {
    rig.store
        .ws_page(flow.summary.id, 0, MAX_WS_MESSAGES)
        .messages
}

// ---- Relaying and recording ----

#[tokio::test]
async fn ws_messages_are_relayed_and_recorded() {
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let mut ws = ws_client(&rig, "127.0.0.1", server.port).await;
    let back = round_trip(&mut ws, Message::text("hello")).await;
    assert_eq!(back, Message::text("hello"));
    let back = round_trip(&mut ws, Message::binary(vec![1u8, 2, 3])).await;
    assert_eq!(back, Message::binary(vec![1u8, 2, 3]));
    close(&mut ws, None).await;

    let flow = rig.finished_flow().await;
    let s = &flow.summary;
    assert_eq!(s.scheme, "ws");
    assert_eq!(s.host, "127.0.0.1");
    assert_eq!(s.path, "/chat?room=1");
    assert_eq!(s.status, Some(101));
    assert_eq!(s.state, FlowState::Complete);
    let msgs = all_messages(&rig, &flow);
    assert!(msgs.len() >= 4, "{msgs:?}");
    assert_eq!(u64::from(s.ws_messages), msgs.len() as u64);
    let (a, b, c, d) = (&msgs[0], &msgs[1], &msgs[2], &msgs[3]);
    assert_eq!(
        (a.dir, a.kind, a.len, a.data.as_slice()),
        (WsDir::ToServer, WsKind::Text, 5, &b"hello"[..])
    );
    assert_eq!((b.dir, b.kind, b.len), (WsDir::ToClient, WsKind::Text, 5));
    assert_eq!(
        (c.dir, c.kind, c.data.as_slice()),
        (WsDir::ToServer, WsKind::Binary, &[1u8, 2, 3][..])
    );
    assert_eq!((d.dir, d.kind), (WsDir::ToClient, WsKind::Binary));
    assert!(a.at <= d.at);
    assert!(
        msgs.iter()
            .any(|m| m.dir == WsDir::ToServer && matches!(m.kind, WsKind::Close(_)))
    );
    // Message data never shows in Debug.
    let text = format!("{msgs:?}");
    assert!(
        !text.contains("hello") && !text.contains("104, 101"),
        "{text}"
    );
    assert_eq!(server.upgrades.load(Ordering::SeqCst), 1);
    assert_eq!(
        s.req_size,
        5 + 3
            + msgs
                .iter()
                .skip(4)
                .filter(|m| m.dir == WsDir::ToServer)
                .map(|m| m.len)
                .sum::<u64>()
    );
}

#[tokio::test]
async fn wss_through_the_proxy_works() {
    let rig = rig().await;
    let server = ws_server(Some(&rig.server_ca), Echo::Normal).await;
    let tls = tls_tunnel(&rig, server.port).await;
    let (mut ws, res) = client_async_with_config(
        format!("wss://localhost:{}/secure", server.port),
        tls,
        Some(big_config()),
    )
    .await
    .unwrap();
    assert_eq!(res.status(), 101);
    let back = round_trip(&mut ws, Message::text("over tls")).await;
    assert_eq!(back, Message::text("over tls"));
    close(&mut ws, None).await;
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.scheme, "wss");
    assert_eq!(flow.summary.host, "localhost");
    assert_eq!(flow.summary.path, "/secure");
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(server.upgrades.load(Ordering::SeqCst), 1);
    let msgs = all_messages(&rig, &flow);
    assert_eq!(msgs[0].data, b"over tls");
}

#[tokio::test]
async fn binary_ping_and_close_are_recorded_with_kinds() {
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let mut ws = ws_client(&rig, "127.0.0.1", server.port).await;
    ws.send(Message::Ping(b"p1".to_vec().into())).await.unwrap();
    let back = round_trip(&mut ws, Message::binary(vec![0u8, 255])).await;
    assert_eq!(back, Message::binary(vec![0u8, 255]));
    close(
        &mut ws,
        Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "bye".into(),
        }),
    )
    .await;
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    let msgs = all_messages(&rig, &flow);
    let find = |dir: WsDir, kind: WsKind| msgs.iter().find(|m| m.dir == dir && m.kind == kind);
    let ping = find(WsDir::ToServer, WsKind::Ping).expect("the ping");
    assert_eq!(ping.data, b"p1");
    assert!(
        find(WsDir::ToClient, WsKind::Pong).is_some(),
        "the server's pong"
    );
    assert!(find(WsDir::ToServer, WsKind::Binary).is_some());
    assert!(find(WsDir::ToClient, WsKind::Binary).is_some());
    let close = find(WsDir::ToServer, WsKind::Close(Some(1000))).expect("the close");
    assert_eq!(close.data, b"bye");
    assert!(
        msgs.iter()
            .any(|m| m.dir == WsDir::ToClient && matches!(m.kind, WsKind::Close(_))),
        "the server's close answer"
    );
}

#[tokio::test]
async fn message_over_64_kib_is_kept_cut_with_full_len() {
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let mut ws = ws_client(&rig, "127.0.0.1", server.port).await;
    let big: String = (0..100 * 1024)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    let back = round_trip(&mut ws, Message::text(big.clone())).await;
    assert_eq!(back, Message::text(big.clone()));
    close(&mut ws, None).await;
    let flow = rig.finished_flow().await;
    let msgs = all_messages(&rig, &flow);
    assert_eq!(MAX_WS_MESSAGE_KEPT, 64 * 1024);
    for m in &msgs[..2] {
        assert_eq!(m.len, 100 * 1024);
        assert_eq!(m.data.len(), MAX_WS_MESSAGE_KEPT);
        assert_eq!(m.data, &big.as_bytes()[..MAX_WS_MESSAGE_KEPT]);
    }
}

#[tokio::test]
async fn messages_beyond_10000_are_counted_not_kept() {
    assert_eq!(MAX_WS_MESSAGES, 10_000);
    assert_eq!(MAX_WS_KEPT, 16 * 1024 * 1024);
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let mut ws = ws_client(&rig, "127.0.0.1", server.port).await;
    let n = 5_100;
    for i in 0..n {
        ws.feed(Message::binary(vec![(i % 256) as u8; 8]))
            .await
            .unwrap();
    }
    ws.flush().await.unwrap();
    for _ in 0..n {
        next_data(&mut ws).await;
    }
    close(&mut ws, None).await;
    let flow = rig.finished_flow().await;
    let page = rig.store.ws_page(flow.summary.id, 0, 20_000);
    assert!(page.total >= 2 * n as u64, "{}", page.total);
    assert_eq!(page.kept, MAX_WS_MESSAGES);
    assert_eq!(page.messages.len(), MAX_WS_MESSAGES);
    assert_eq!(page.dropped, page.total - MAX_WS_MESSAGES as u64);
    assert_eq!(u64::from(flow.summary.ws_messages), page.total);
    // Paging.
    let tail = rig.store.ws_page(flow.summary.id, 9_990, 500);
    assert_eq!(tail.messages.len(), 10);
}

#[tokio::test]
async fn message_over_16_mib_closes_the_socket() {
    assert_eq!(WS_MAX_MESSAGE, 16 * 1024 * 1024);
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let mut ws = ws_client(&rig, "127.0.0.1", server.port).await;
    let _ = ws
        .send(Message::binary(vec![7u8; WS_MAX_MESSAGE + 1]))
        .await;
    let end = tokio::time::timeout(WAIT, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(end.is_ok(), "the proxy closed the socket");
    let flow = rig.finished_flow().await;
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("16 MiB"), "{text}"),
        other => panic!("expected an error, got {other:?}"),
    }
    assert_eq!(server.messages.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn server_refusing_the_upgrade_passes_its_status() {
    let rig = rig().await;
    let port = refusing_server().await;
    let tcp = tunnel(&rig, "127.0.0.1", port).await;
    let err = client_async_with_config(format!("ws://127.0.0.1:{port}/ws"), tcp, None)
        .await
        .err()
        .unwrap();
    match err {
        WsError::Http(res) => {
            assert_eq!(res.status(), 403);
            assert_eq!(res.headers()["x-why"], "not here");
        }
        other => panic!("expected the server's status, got {other:?}"),
    }
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.status, Some(403));
    assert_eq!(flow.summary.scheme, "ws");
    assert_eq!(flow.summary.ws_messages, 0);
}

#[tokio::test]
async fn ws_to_a_name_resolving_to_loopback_is_refused() {
    let rig = rig().await;
    rig.engine.set_allow_loopback(false);
    rig.engine.set_test_hosts(test_host("evil.test"));
    let server = ws_server(None, Echo::Normal).await;
    for scheme in ["http", "ws"] {
        let host = format!("evil.test:{}", server.port);
        let head = format!(
            "GET {scheme}://{host}/ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        let (_tcp, reply) = support::raw_request(rig.port, &head).await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{scheme}: {reply}");
    }
    assert_eq!(server.upgrades.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ws_in_upstream_mode_resolves_locally_and_pins() {
    let rig = rig().await;
    // An upstream proxy nothing answers on: a WebSocket never uses it.
    rig.engine.set_upstream(UpstreamConfig {
        proxy: Some(("127.0.0.1".into(), 9)),
        ..trusted_upstream(&rig.server_ca)
    });
    // `ws.test` exists only in the engine's test hosts.
    rig.engine.set_test_hosts(test_host("ws.test"));
    let server = ws_server(None, Echo::Normal).await;
    let host = format!("ws.test:{}", server.port);
    let head = format!(
        "GET http://{host}/ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let (tcp, reply) = support::raw_request(rig.port, &head).await;
    assert!(reply.starts_with("HTTP/1.1 101"), "{reply}");
    let mut ws = WebSocketStream::from_raw_socket(tcp, Role::Client, None).await;
    let back = round_trip(&mut ws, Message::text("pinned")).await;
    assert_eq!(back, Message::text("pinned"));
    close(&mut ws, None).await;
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.host, "ws.test");
    assert_eq!(flow.summary.state, FlowState::Complete);
    // Refused when the checked address is refused, upstream mode or not.
    rig.engine.set_allow_loopback(false);
    let (_tcp, reply) = support::raw_request(rig.port, &head).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(server.upgrades.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn extensions_header_is_removed_and_subprotocol_passes() {
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let tcp = tunnel(&rig, "127.0.0.1", server.port).await;
    let mut req = format!("ws://127.0.0.1:{}/ws", server.port)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "sec-websocket-extensions",
        "permessage-deflate; client_max_window_bits"
            .parse()
            .unwrap(),
    );
    req.headers_mut()
        .insert("sec-websocket-protocol", "chat, superchat".parse().unwrap());
    let (mut ws, res) = client_async_with_config(req, tcp, None).await.unwrap();
    assert_eq!(res.headers()["sec-websocket-protocol"], "chat");
    assert!(!res.headers().contains_key("sec-websocket-extensions"));
    let seen = server.last_request.lock().unwrap().clone().unwrap();
    assert!(!seen.contains_key("sec-websocket-extensions"), "{seen:?}");
    assert_eq!(seen["sec-websocket-protocol"], "chat, superchat");
    let back = round_trip(&mut ws, Message::text("sub")).await;
    assert_eq!(back, Message::text("sub"));
    close(&mut ws, None).await;
    let flow = rig.finished_flow().await;
    assert!(
        !flow
            .req_headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("sec-websocket-extensions"))
    );
}

#[tokio::test]
async fn untrusted_wss_server_is_an_error_flow() {
    let rig = rig().await;
    let stranger = TestCa::new("Untrusted CA");
    let server = ws_server(Some(&stranger), Echo::Normal).await;
    let tls = tls_tunnel(&rig, server.port).await;
    let err = client_async_with_config(format!("wss://localhost:{}/ws", server.port), tls, None)
        .await
        .err()
        .unwrap();
    match err {
        WsError::Http(res) => assert_eq!(res.status(), 502),
        other => panic!("expected 502, got {other:?}"),
    }
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.scheme, "wss");
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("certificate"), "{text}"),
        other => panic!("expected an error, got {other:?}"),
    }
    assert_eq!(server.upgrades.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ws_failure_is_not_recorded_complete() {
    let rig = rig().await;
    let server = ws_server(None, Echo::DropAfterFirst).await;
    let mut ws = ws_client(&rig, "127.0.0.1", server.port).await;
    ws.send(Message::text("first")).await.unwrap();
    // The proxy ends the client's side too.
    let end = tokio::time::timeout(WAIT, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(end.is_ok(), "the client's socket ended with the server's");
    let flow = rig.finished_flow().await;
    assert!(
        matches!(flow.summary.state, FlowState::Error(_)),
        "{:?}",
        flow.summary.state
    );
    let msgs = all_messages(&rig, &flow);
    assert_eq!(msgs[0].data, b"first");
}

#[tokio::test]
async fn ws_over_h2_is_refused_with_a_reason() {
    use http_body_util::Empty;
    use hyper::body::Bytes;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let h2 = |port: u16| async move {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (send, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        send
    };
    let rig = rig().await;
    let server = ws_server(None, Echo::Normal).await;
    let http = support::http_server().await;
    let hello = || {
        hyper::Request::builder()
            .uri(format!("http://127.0.0.1:{}/hello", http.port))
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let ws_connect = || {
        let mut req = hyper::Request::builder()
            .method("CONNECT")
            .uri(format!("http://127.0.0.1:{}/ws", server.port))
            .header("sec-websocket-version", "13")
            .body(Empty::<Bytes>::new())
            .unwrap();
        req.extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        req
    };

    // The proxy never offers RFC 8441 (clients use HTTP/1.1 instead): a
    // `:protocol` request is reset before it reaches the handler.
    let mut send = h2(rig.port).await;
    // The server's SETTINGS are in once a response came.
    assert_eq!(send.send_request(hello()).await.unwrap().status(), 200);
    assert!(send.send_request(ws_connect()).await.is_err());

    // One that gets through anyway is refused with a reason.
    rig.engine.set_h2_connect_protocol(true);
    let port = rig
        .engine
        .start_listener(support::DEVICE, rig.proxy_ca.issuer(), rig.proxy_ca.expires)
        .await
        .unwrap();
    let mut send = h2(port).await;
    assert_eq!(send.send_request(hello()).await.unwrap().status(), 200);
    let res = send.send_request(ws_connect()).await.unwrap();
    assert_eq!(res.status(), 501);
    let refused = eventually(5, || {
        rig.store
            .summaries_since(0, 100)
            .rows
            .into_iter()
            .find(|r| matches!(&r.state, FlowState::Error(t) if t.contains("HTTP/2")))
    })
    .await;
    assert_eq!(refused.scheme, "ws");
    assert_eq!(server.upgrades.load(Ordering::SeqCst), 0);
}

// ---- Sessions and HAR ----

/// One finished exchange: "hello" and its echo, then a close.
async fn one_exchange(rig: &Rig) -> FlowDetail {
    let server = ws_server(None, Echo::Normal).await;
    let mut ws = ws_client(rig, "127.0.0.1", server.port).await;
    round_trip(&mut ws, Message::text("hello secret-token-1")).await;
    round_trip(&mut ws, Message::binary(vec![0u8, 1, 2])).await;
    close(&mut ws, None).await;
    rig.finished_flow().await
}

#[tokio::test]
async fn session_v2_roundtrips_ws_messages() {
    use std::io::Read as _;
    let rig = rig().await;
    let flow = one_exchange(&rig).await;
    let before = all_messages(&rig, &flow);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("ws.aemutraffic");
    aemu_proxy::save_session(&rig.store, &[flow.summary.id], &dest, "1.0.0").unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
    let name = format!("ws/{}.jsonl", flow.summary.id.0);
    let mut lines = String::new();
    zip.by_name(&name)
        .unwrap()
        .read_to_string(&mut lines)
        .unwrap();
    assert_eq!(lines.lines().count(), before.len());

    let (loaded, report) = aemu_proxy::load_session(&dest, dir.path().join("spill")).unwrap();
    assert_eq!(report.skipped, 0);
    let id = loaded.ids()[0];
    let page = loaded.ws_page(id, 0, MAX_WS_MESSAGES);
    assert_eq!(page.messages.len(), before.len());
    assert_eq!(page.total, before.len() as u64);
    for (a, b) in page.messages.iter().zip(&before) {
        assert_eq!(
            (a.dir, a.kind, a.len, &a.data),
            (b.dir, b.kind, b.len, &b.data)
        );
        assert_eq!(a.at, b.at);
    }
    let row = &loaded.summaries_since(0, 10).rows[0];
    assert_eq!(row.ws_messages, flow.summary.ws_messages);
    assert_eq!(row.scheme, "ws");
}

#[tokio::test]
async fn har_has_websocket_messages() {
    let rig = rig().await;
    let flow = one_exchange(&rig).await;
    let ids = [flow.summary.id];
    let mut out = Vec::new();
    aemu_proxy::write_har(&rig.store, &ids, CredentialMode::Keep, &mut out).unwrap();
    let har: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let entry = &har["log"]["entries"][0];
    assert_eq!(entry["response"]["status"], 101);
    let msgs = entry["_webSocketMessages"].as_array().unwrap();
    assert_eq!(msgs[0]["type"], "send");
    assert_eq!(msgs[0]["opcode"], 1);
    assert_eq!(msgs[0]["data"], "hello secret-token-1");
    assert!(msgs[0]["time"].as_f64().unwrap() > 1.0e9);
    assert_eq!(msgs[1]["type"], "receive");
    assert_eq!(msgs[2]["opcode"], 2);
    assert_eq!(msgs[2]["data"], "AAEC");

    // Redact mode leaves out what the rules flag and what can't be checked.
    let is_secret = |t: &str| t.contains("secret-token");
    let mut out = Vec::new();
    aemu_proxy::write_har_checked(
        &rig.store,
        &ids,
        CredentialMode::Redact,
        &is_secret,
        &mut out,
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("secret-token"), "{text}");
    let har: serde_json::Value = serde_json::from_str(&text).unwrap();
    let msgs = har["log"]["entries"][0]["_webSocketMessages"]
        .as_array()
        .unwrap();
    assert_eq!(msgs[0]["_omitted"], true);
    assert_eq!(msgs[2]["_omitted"], true);
    let check = aemu_proxy::flow_credential_check(&rig.store, flow.summary.id, &is_secret);
    assert!(check.found && check.unchecked, "{check:?}");
}
