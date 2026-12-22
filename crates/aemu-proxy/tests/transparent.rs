//! The transparent listeners of a redirected uid (M7 F21, D21.7, D21.8),
//! end to end on 127.0.0.1: a client speaks to a pair's port as if it were
//! the server, and the flow comes out of the device's normal listener with
//! the uid's app named for certain. Nothing leaves the machine.

mod support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aemu_proxy::{AppSource, FlowState, NO_SNI_ROW, PeerCheck, Protocol};
use rustls::pki_types::{CertificateDer, ServerName};
use support::{DEVICE, Rig, eventually, rig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const UID: u32 = 10_123;

fn allow_all() -> PeerCheck {
    Arc::new(|_: &str, _: SocketAddr, _: SocketAddr| true)
}

/// The rig with `local.test` resolving to 127.0.0.1 and every peer taken
/// as the emulator's.
async fn redirect_rig() -> Rig {
    let rig = rig().await;
    rig.engine.set_test_hosts(vec![(
        "local.test".into(),
        vec!["127.0.0.1".parse().unwrap()],
    )]);
    rig.engine.set_peer_check(Some(allow_all()));
    rig
}

/// A TLS client that trusts the proxy's CA.
fn tls_client(rig: &Rig) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(rig.proxy_ca.der.clone()))
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

/// Reads until `needle` shows up (or 10 s pass).
async fn read_until<S: AsyncReadExt + Unpin>(io: &mut S, needle: &[u8]) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !got.windows(needle.len()).any(|w| w == needle) {
        match tokio::time::timeout_at(deadline, io.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    got
}

/// Whether the connection is closed by the other side within 3 s.
async fn closed_by_peer(tcp: &mut TcpStream) -> bool {
    let mut buf = [0u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

fn accepts(port: u16) -> bool {
    std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
}

#[tokio::test]
async fn tls_client_through_transparent_listener_appears_with_redirect_source() {
    let mut rig = redirect_rig().await;
    let server = support::https_server(&rig.server_ca).await;
    rig.engine.set_transparent_dest_ports(server.port, 1);
    let (tls, _http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", tls)).await.unwrap();
    let mut s = tls_client(&rig)
        .connect(ServerName::try_from("local.test").unwrap(), tcp)
        .await
        .unwrap();
    s.write_all(b"GET /hello HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let reply = read_until(&mut s, b"hello").await;
    assert!(reply.starts_with(b"HTTP/1.1 200"), "{reply:?}");
    let flow = rig.finished_flow().await;
    let f = &flow.summary;
    assert_eq!(f.package.as_deref(), Some("com.a"));
    assert_eq!(f.app_source, AppSource::Redirect);
    assert_eq!(
        (f.scheme.as_str(), f.host.as_str()),
        ("https", "local.test")
    );
    assert_eq!(f.path, "/hello");
    assert_eq!(f.state, FlowState::Complete);
    assert_eq!(server.hits(), 1);
    // The internal hop to the device's listener is no accept from the
    // emulator: the core's app mapping never hears of it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rig.accepts.try_recv().is_err());
}

#[tokio::test]
async fn http_client_through_transparent_listener_keeps_every_request() {
    let rig = redirect_rig().await;
    let server = support::http_server().await;
    rig.engine.set_transparent_dest_ports(1, server.port);
    let (_tls, http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into(), "com.b".into()])
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    // A POST (which a CONNECT tunnel would only relay), then a second
    // request on the same connection.
    tcp.write_all(b"POST /hello HTTP/1.1\r\nHost: Local.Test\r\nContent-Length: 3\r\n\r\nabc")
        .await
        .unwrap();
    assert!(
        read_until(&mut tcp, b"hello")
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    tcp.write_all(b"GET /hello?x=1 HTTP/1.1\r\nHost: local.test:8080\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_until(&mut tcp, b"hello")
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    let flows = rig.finished_flows(2).await;
    let rows: Vec<_> = flows
        .iter()
        .map(|d| {
            let s = &d.summary;
            (
                s.method.clone(),
                s.scheme.clone(),
                s.host.clone(),
                s.path.clone(),
                s.package.clone(),
                s.app_source,
                s.protocol,
            )
        })
        .collect();
    let named = Some("shared uid: com.a, com.b".to_owned());
    assert_eq!(
        rows,
        vec![
            (
                "POST".into(),
                "http".into(),
                // As the app wrote it, as for any proxied request.
                "Local.Test".into(),
                "/hello".into(),
                named.clone(),
                AppSource::Redirect,
                Some(Protocol::Http1)
            ),
            (
                "GET".into(),
                "http".into(),
                "local.test".into(),
                "/hello?x=1".into(),
                named,
                AppSource::Redirect,
                Some(Protocol::Http1)
            ),
        ]
    );
    // Both went to the HTTP port the app connected to, not the Host's.
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn a_redirected_request_with_its_own_target_or_a_tunnel_is_refused() {
    let rig = redirect_rig().await;
    let server = support::http_server().await;
    rig.engine.set_transparent_dest_ports(1, server.port);
    let (_, http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: local.test\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_until(&mut tcp, b"hello")
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    // A later request on the connection may not pick another server or
    // port, nor open a tunnel.
    let other = format!(
        "GET http://local.test:{}/hello HTTP/1.1\r\nHost: local.test\r\n\r\n",
        server.port
    );
    tcp.write_all(other.as_bytes()).await.unwrap();
    assert!(
        read_until(&mut tcp, b"Host.")
            .await
            .starts_with(b"HTTP/1.1 400")
    );
    tcp.write_all(b"CONNECT local.test:22 HTTP/1.1\r\nHost: local.test:22\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_until(&mut tcp, b"tunnel.")
            .await
            .starts_with(b"HTTP/1.1 400")
    );
    assert_eq!(server.hits(), 1);
}

/// Final review item 21 (a): under the default destination policy (no
/// loopback), a redirected request for `localhost` and a TLS hello naming
/// it are refused; neither reaches the server on this computer.
#[tokio::test]
async fn redirected_localhost_and_loopback_sni_are_refused() {
    let rig = redirect_rig().await;
    rig.engine.set_allow_loopback(false);
    rig.engine.set_test_hosts(vec![(
        "localhost".into(),
        vec!["127.0.0.1".parse().unwrap()],
    )]);
    let server = support::http_server().await;
    let tls_server = support::https_server(&rig.server_ca).await;
    rig.engine
        .set_transparent_dest_ports(tls_server.port, server.port);
    let (tls, http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let got = read_until(&mut tcp, b"\r\n\r\n").await;
    assert!(
        !got.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let tcp = TcpStream::connect(("127.0.0.1", tls)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let r = tokio::time::timeout(Duration::from_secs(10), tls_client(&rig).connect(name, tcp))
        .await
        .unwrap();
    if let Ok(mut io) = r {
        let _ = io
            .write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let got = read_until(&mut io, b"\r\n\r\n").await;
        assert!(
            !got.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&got)
        );
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!((server.hits(), tls_server.hits()), (0, 0));
}

#[tokio::test]
async fn no_sni_closes_with_failed_row_text() {
    let rig = redirect_rig().await;
    let (tls, _) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    // rustls sends no server name for an IP address.
    let tcp = TcpStream::connect(("127.0.0.1", tls)).await.unwrap();
    let ip = ServerName::IpAddress("127.0.0.1".parse::<std::net::IpAddr>().unwrap().into());
    let r = tokio::time::timeout(Duration::from_secs(10), tls_client(&rig).connect(ip, tcp))
        .await
        .unwrap();
    assert!(r.is_err(), "the connection is closed");
    let flow = rig.finished_flow().await;
    let f = &flow.summary;
    assert_eq!(f.state, FlowState::Error(NO_SNI_ROW.to_owned()));
    assert_eq!(
        NO_SNI_ROW,
        "No server name in the TLS hello; can't redirect"
    );
    assert_eq!(f.package.as_deref(), Some("com.a"));
    assert_eq!(f.app_source, AppSource::Redirect);
}

#[tokio::test]
async fn internal_hop_never_counted_as_accept_or_sent_to_uidmap() {
    let mut rig = redirect_rig().await;
    let server = support::http_server().await;
    rig.engine.set_transparent_dest_ports(1, server.port);
    let (_, http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    for _ in 0..3 {
        let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: local.test\r\n\r\n")
            .await
            .unwrap();
        assert!(
            read_until(&mut tcp, b"hello")
                .await
                .starts_with(b"HTTP/1.1 200")
        );
    }
    rig.finished_flows(3).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        rig.accepts.try_recv().is_err(),
        "no accept for our own hops"
    );
    // A device's own connection to the listener still is one.
    let _direct = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), rig.accepts.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.port, rig.port);
    // Every flow so far is the redirect's.
    assert!(
        rig.store
            .summaries_since(0, 100)
            .rows
            .iter()
            .all(|r| r.app_source == AppSource::Redirect)
    );
}

#[tokio::test]
async fn peer_not_owned_by_emulator_closed() {
    let rig = redirect_rig().await;
    let server = support::http_server().await;
    rig.engine.set_transparent_dest_ports(1, server.port);
    let (tls, http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    // The check is asked with the device and both ends of the connection.
    let seen: Arc<Mutex<Vec<(String, SocketAddr, SocketAddr)>>> = Arc::default();
    let s = Arc::clone(&seen);
    rig.engine
        .set_peer_check(Some(Arc::new(move |d: &str, peer, local| {
            s.lock().unwrap().push((d.to_owned(), peer, local));
            false
        })));
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let mine = tcp.local_addr().unwrap();
    tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: local.test\r\n\r\n")
        .await
        .unwrap();
    assert!(closed_by_peer(&mut tcp).await);
    assert_eq!(
        seen.lock().unwrap().clone(),
        vec![(
            DEVICE.to_owned(),
            mine,
            SocketAddr::from(([127, 0, 0, 1], http))
        )]
    );
    // No check set: nothing is the emulator's.
    rig.engine.set_peer_check(None);
    let mut tcp = TcpStream::connect(("127.0.0.1", tls)).await.unwrap();
    assert!(closed_by_peer(&mut tcp).await);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rig.store.summaries_since(0, 100).rows.is_empty());
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn listeners_bind_loopback_only() {
    let rig = redirect_rig().await;
    let (tls, http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    assert_ne!(tls, http);
    for port in [tls, http] {
        assert!(accepts(port));
        // The engine's own ports are never a destination.
        assert!(rig.engine.bound_ports().contains(port));
        if let Some(lan) = support::non_loopback_addr(port) {
            let reached =
                tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(lan)).await;
            assert!(
                !matches!(reached, Ok(Ok(_))),
                "the transparent listener must not answer on {lan}"
            );
        }
    }
}

#[tokio::test]
async fn a_late_stop_never_closes_a_newer_pair() {
    let rig = redirect_rig().await;
    let old = rig
        .engine
        .start_transparent_pair(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    // A new redirect of the same uid before the old pair's stop came: the
    // old pair goes, the new one has its own generation.
    let new = rig
        .engine
        .start_transparent_pair(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    assert_ne!(old.generation, new.generation);
    assert!(!accepts(old.tls) && !accepts(old.http));
    assert!(accepts(new.tls) && accepts(new.http));
    // The old pair's stop arrives late: nothing happens.
    rig.engine
        .stop_transparent_pair(DEVICE, UID, old.generation)
        .await;
    assert!(accepts(new.tls) && accepts(new.http));
    assert_eq!(rig.engine.transparent_ports(DEVICE, UID), Some(new));
    // Its own stop ends it, and frees the ports.
    rig.engine
        .stop_transparent_pair(DEVICE, UID, new.generation)
        .await;
    assert!(!accepts(new.tls) && !accepts(new.http));
    assert!(!rig.engine.bound_ports().contains(new.tls));
    assert_eq!(rig.engine.transparent_ports(DEVICE, UID), None);
}

#[tokio::test]
async fn stopping_a_pair_cuts_its_live_connections_only() {
    let rig = redirect_rig().await;
    let server = support::http_server().await;
    rig.engine.set_transparent_dest_ports(1, server.port);
    let (_, a_http) = rig
        .engine
        .start_transparent(DEVICE, UID, vec!["com.a".into()])
        .await
        .unwrap();
    let (_, b_http) = rig
        .engine
        .start_transparent(DEVICE, 10_200, vec!["com.b".into()])
        .await
        .unwrap();
    let mut a = TcpStream::connect(("127.0.0.1", a_http)).await.unwrap();
    let mut b = TcpStream::connect(("127.0.0.1", b_http)).await.unwrap();
    for t in [&mut a, &mut b] {
        t.write_all(b"GET /hello HTTP/1.1\r\nHost: local.test\r\n\r\n")
            .await
            .unwrap();
        assert!(read_until(t, b"hello").await.starts_with(b"HTTP/1.1 200"));
    }
    rig.engine.stop_transparent(DEVICE, UID).await;
    assert!(
        closed_by_peer(&mut a).await,
        "the stopped pair's connection is cut"
    );
    // The other uid's pair and connection are untouched.
    b.write_all(b"GET /hello HTTP/1.1\r\nHost: local.test\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_until(&mut b, b"hello")
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    // Each uid's flows carry its own app (two apps at once, plan call 18).
    let flows = rig.finished_flows(3).await;
    let mut apps: Vec<_> = flows
        .iter()
        .map(|d| d.summary.package.clone().unwrap())
        .collect();
    apps.sort();
    assert_eq!(apps, vec!["com.a", "com.b", "com.b"]);
    eventually(5, || (!accepts(a_http)).then_some(())).await;
}
