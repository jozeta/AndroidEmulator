//! The proxy engine end to end, all on 127.0.0.1: a reqwest client sends
//! through a listener to local test servers. No request leaves the machine,
//! and the OS trust store is never consulted (the engine runs with
//! `set_os_trust(false)` and the test CA as an extra root).

mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aemu_proxy::{
    AcceptEvent, BodyForm, CHECK_HOST, FlowDetail, FlowState, FlowStore, Protocol, ProxyEngine,
    Side, StoreLimits, UpstreamConfig, tls_rejected_label,
};
use support::{TestCa, eventually};
use tokio::sync::mpsc::Receiver;

const DEVICE: &str = "Pixel_Research";

struct Rig {
    engine: ProxyEngine,
    accepts: Receiver<AcceptEvent>,
    store: Arc<FlowStore>,
    proxy_ca: TestCa,
    server_ca: TestCa,
    port: u16,
    _dir: tempfile::TempDir,
}

fn trusted_upstream(server_ca: &TestCa) -> UpstreamConfig {
    UpstreamConfig {
        proxy: None,
        extra_roots_pem: Some(server_ca.pem.as_bytes().to_vec()),
        accept_invalid: false,
    }
}

async fn rig_with(limits: StoreLimits, upstream: Option<UpstreamConfig>) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FlowStore::new(dir.path().join("flows"), limits));
    let server_ca = TestCa::new("Test upstream CA");
    let proxy_ca = TestCa::new("Test proxy CA");
    let cfg = upstream.unwrap_or_else(|| trusted_upstream(&server_ca));
    let (engine, accepts) = ProxyEngine::new(Arc::clone(&store), cfg);
    engine.set_os_trust(false);
    engine.set_allow_loopback(true);
    let port = engine
        .start_listener(DEVICE, proxy_ca.issuer(), proxy_ca.expires)
        .await
        .unwrap();
    Rig {
        engine,
        accepts,
        store,
        proxy_ca,
        server_ca,
        port,
        _dir: dir,
    }
}

async fn rig() -> Rig {
    rig_with(StoreLimits::default(), None).await
}

impl Rig {
    fn client(&self) -> reqwest::Client {
        self.client_builder().build().unwrap()
    }

    fn client_builder(&self) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", self.port)).unwrap())
            .tls_certs_only([self.proxy_ca.reqwest_cert()])
            .timeout(Duration::from_secs(30))
    }

    /// The only flow, once it has finished.
    async fn finished_flow(&self) -> FlowDetail {
        self.finished_flows(1).await.remove(0)
    }

    async fn finished_flows(&self, n: usize) -> Vec<FlowDetail> {
        let store = Arc::clone(&self.store);
        eventually(20, move || {
            let pull = store.summaries_since(0, 100);
            let done: Vec<_> = pull
                .rows
                .iter()
                .filter(|r| r.state != FlowState::Pending)
                .map(|r| store.detail(r.id).unwrap())
                .collect();
            (done.len() >= n).then_some(done)
        })
        .await
    }
}

#[tokio::test]
async fn listener_binds_loopback_only() {
    let rig = rig().await;
    assert_eq!(rig.engine.listener_port(DEVICE), Some(rig.port));
    let addr = rig.engine.listener_addr(DEVICE).unwrap();
    assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], rig.port)));
    tokio::net::TcpStream::connect(addr).await.unwrap();
    if let Some(lan) = support::non_loopback_addr(rig.port) {
        let reached =
            tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(lan)).await;
        assert!(
            !matches!(reached, Ok(Ok(_))),
            "the listener must not answer on {lan}"
        );
    }
}

#[tokio::test]
async fn http_get_is_recorded() {
    let rig = rig().await;
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/hello?q=1", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "hello");
    let flow = rig.finished_flow().await;
    let s = &flow.summary;
    assert_eq!(s.method, "GET");
    assert_eq!(s.scheme, "http");
    assert_eq!(s.host, "127.0.0.1");
    assert_eq!(s.path, "/hello?q=1");
    assert_eq!(s.status, Some(200));
    assert_eq!(s.res_size, 5);
    assert_eq!(s.req_size, 0);
    assert!(s.duration_ms.is_some());
    assert_eq!(s.device, DEVICE);
    assert_eq!(s.protocol, Some(Protocol::Http1));
    assert_eq!(s.state, FlowState::Complete);
    assert_eq!(
        rig.store
            .body(s.id, Side::Response, BodyForm::Raw, 0, 100)
            .unwrap(),
        b"hello"
    );
}

#[tokio::test]
async fn https_get_is_intercepted_and_recorded() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let res = rig
        .client()
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "hello");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.scheme, "https");
    assert_eq!(flow.summary.host, "localhost");
    assert_eq!(flow.summary.path, "/hello");
    assert_eq!(flow.summary.status, Some(200));
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(server.hits(), 1);
}

#[tokio::test]
async fn session_holds_no_key_material() {
    use base64::Engine as _;
    use std::io::Read as _;
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let client = rig.client();
    for path in ["/hello", "/echo-hash"] {
        let res = client
            .post(format!("https://localhost:{}{path}", server.port))
            .header("authorization", "Bearer test-token") // secret-scan:allow
            .body("request body")
            .send()
            .await
            .unwrap();
        assert!(res.status().is_success());
        res.bytes().await.unwrap();
    }
    let flows = rig.finished_flows(2).await;
    let ids: Vec<_> = flows.iter().map(|f| f.summary.id).collect();
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("keys.aemutraffic");
    aemu_proxy::save_session(&rig.store, &ids, &dest, "0.3.0").unwrap();

    // What the proxy signs with must not be in any entry, in any form.
    let mut needles: Vec<(String, Vec<u8>)> = Vec::new();
    for ca in [&rig.proxy_ca, &rig.server_ca] {
        let der = ca.key_der();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        needles.push(("PKCS#8 DER".into(), der));
        needles.push(("PEM".into(), ca.key_pem().as_bytes().to_vec()));
        needles.push(("base64".into(), b64.as_bytes().to_vec()));
        // Each PEM body line alone, too.
        for l in ca.key_pem().lines().filter(|l| !l.starts_with("-----")) {
            needles.push(("PEM line".into(), l.as_bytes().to_vec()));
        }
    }
    needles.push(("PEM marker".into(), b"PRIVATE KEY".to_vec()));
    let file = std::fs::File::open(&dest).unwrap();
    let mut zip = zip::ZipArchive::new(file).unwrap();
    let mut names = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).unwrap();
        let name = entry.name().unwrap().to_string();
        names.push(name.clone());
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).unwrap();
        for (what, needle) in &needles {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_slice()),
                "{} holds the CA key as {what}",
                name
            );
        }
    }
    names.sort();
    // Only what the flows carried: the list and their bodies.
    let (a, b) = (ids[0].0, ids[1].0);
    let mut want = vec![
        "flows.jsonl".to_string(),
        "manifest.json".to_string(),
        format!("bodies/{a}-req"),
        format!("bodies/{a}-res"),
        format!("bodies/{b}-req"),
        format!("bodies/{b}-res"),
    ];
    want.sort();
    assert_eq!(names, want);
    let flows_text = {
        let mut s = String::new();
        zip.by_name("flows.jsonl")
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        s
    };
    assert!(flows_text.contains("localhost"));
    assert_eq!(flows_text.lines().count(), 2);
}

#[tokio::test]
async fn h2_is_recorded_as_h2() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let client = rig
        .client_builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let res = client
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.version(), reqwest::Version::HTTP_2);
    assert_eq!(res.status(), 200);
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.protocol, Some(Protocol::Http2));
    assert_eq!(flow.summary.status, Some(200));
}

#[tokio::test]
async fn untrusted_upstream_is_an_error_flow() {
    let cfg = UpstreamConfig::default();
    let rig = rig_with(StoreLimits::default(), Some(cfg)).await;
    let server = support::https_server(&rig.server_ca).await;
    let res = rig
        .client()
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 502);
    let flow = rig.finished_flow().await;
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("certificate"), "{text}"),
        other => panic!("expected an error, got {other:?}"),
    }
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn accept_invalid_upstream_allows_it() {
    let cfg = UpstreamConfig {
        accept_invalid: true,
        ..UpstreamConfig::default()
    };
    let rig = rig_with(StoreLimits::default(), Some(cfg)).await;
    let server = support::https_server(&rig.server_ca).await;
    let res = rig
        .client()
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(rig.finished_flow().await.summary.status, Some(200));
}

#[tokio::test]
async fn set_upstream_applies_to_new_connections() {
    let rig = rig_with(StoreLimits::default(), Some(UpstreamConfig::default())).await;
    let server = support::https_server(&rig.server_ca).await;
    rig.engine.set_upstream(trusted_upstream(&rig.server_ca));
    let res = rig
        .client()
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn upstream_proxy_chaining_uses_connect() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let plain = support::http_server().await;
    let upstream = support::connect_proxy().await;
    rig.engine.set_upstream(UpstreamConfig {
        proxy: Some(("127.0.0.1".into(), upstream.port)),
        ..trusted_upstream(&rig.server_ca)
    });
    let client = rig.client();
    let res = client
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let res = client
        .get(format!("http://127.0.0.1:{}/hello", plain.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(upstream.hits(), 2, "both went through a CONNECT tunnel");
    assert_eq!(server.hits(), 1);
    assert_eq!(plain.hits(), 1);
}

#[tokio::test]
async fn post_body_is_teed_and_forwarded_intact() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let body: Vec<u8> = (0..3 * 1024 * 1024u32)
        .map(|i| (i * 7 % 251) as u8)
        .collect();
    let want = support::sha256_hex(&body);
    let res = rig
        .client()
        .post(format!("https://localhost:{}/echo-hash", server.port))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.text().await.unwrap(), want, "the server got it intact");
    let flow = rig.finished_flow().await;
    rig.store.sync();
    let flow = rig.store.detail(flow.summary.id).unwrap();
    assert_eq!(flow.summary.req_size, body.len() as u64);
    assert_eq!(flow.req_body.len, body.len() as u64);
    assert_eq!(flow.req_body.sha256.as_deref(), Some(want.as_str()));
    assert!(!flow.req_body.truncated);
}

#[tokio::test]
async fn gzip_bomb_is_forwarded_unchanged_and_stored_raw() {
    let rig = rig().await;
    let server = support::http_server().await;
    let bomb = support::gzip_bomb();
    assert!(bomb.len() < 2 * 1024 * 1024, "about 1 MiB: {}", bomb.len());
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/bomb", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "gzip");
    let got = res.bytes().await.unwrap();
    assert!(got.as_ref() == bomb, "the client gets the compressed bytes");
    let flow = rig.finished_flow().await;
    rig.store.sync();
    let flow = rig.store.detail(flow.summary.id).unwrap();
    assert_eq!(flow.res_body.len, bomb.len() as u64);
    assert_eq!(flow.res_body.encoding.as_deref(), Some("gzip"));
    assert_eq!(flow.res_body.decoded, None, "nothing is decoded on the way");
    let stored = rig
        .store
        .body(flow.summary.id, Side::Response, BodyForm::Raw, 0, 4 << 20)
        .unwrap();
    assert!(
        stored == bomb,
        "the stored raw body is the compressed bytes"
    );
}

#[tokio::test]
async fn endless_stream_does_not_grow_memory() {
    let limits = StoreLimits {
        max_body: 1024 * 1024,
        ..StoreLimits::default()
    };
    let rig = rig_with(limits.clone(), None).await;
    let server = support::http_server().await;
    let mut res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/endless", server.port))
        .send()
        .await
        .unwrap();
    let mut seen = 0u64;
    while let Some(chunk) = res.chunk().await.unwrap() {
        seen += chunk.len() as u64;
    }
    assert_eq!(
        seen,
        support::ENDLESS_TOTAL,
        "the stream reaches the client"
    );
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.res_size, support::ENDLESS_TOTAL);
    assert!(flow.res_body.len <= limits.max_body);
    assert!(flow.res_body.truncated);
}

#[tokio::test]
async fn one_accept_event_per_connection() {
    let mut rig = rig().await;
    let server = support::http_server().await;
    let client = rig.client();
    for _ in 0..2 {
        let res = client
            .get(format!("http://127.0.0.1:{}/hello", server.port))
            .send()
            .await
            .unwrap();
        assert_eq!(res.text().await.unwrap(), "hello");
    }
    let flows = rig.finished_flows(2).await;
    let event = tokio::time::timeout(Duration::from_secs(5), rig.accepts.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.device, DEVICE);
    assert!(event.client.ip().is_loopback());
    assert_eq!(event.port, rig.port, "the accepting listener's port");
    assert!(rig.accepts.try_recv().is_err(), "one event per connection");
    assert!(flows.iter().all(|f| f.summary.conn == event.conn));
}

#[tokio::test]
async fn a_connection_closed_over_budget_marks_the_device_blind_at_once() {
    use tokio::io::AsyncReadExt;
    let mut rig = rig().await;
    let blind = rig.engine.blind_since(DEVICE);
    rig.engine.set_connection_limits(100, 1);
    // The device's listener restarts on the same port: the slot is the
    // device's, so it still counts.
    let port = rig
        .engine
        .start_listener_on(
            DEVICE,
            rig.proxy_ca.issuer(),
            rig.proxy_ca.expires,
            rig.port,
        )
        .await
        .unwrap();
    assert_eq!(port, rig.port);
    let held = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), rig.accepts.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blind.take(), None, "nothing missed yet");
    // Over the budget: closed without an event, and the slot says so at
    // once (no later accept needed).
    let mut rejected = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), rejected.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "closed");
    assert!(rig.accepts.try_recv().is_err(), "no event for it");
    let since = blind.take().expect("blind since the close");
    assert!(since >= first.at && since <= std::time::Instant::now());
    assert_eq!(blind.take(), None, "taken");
    drop(held);
}

#[test]
fn blind_since_keeps_the_earliest_instant() {
    let t = std::time::Instant::now();
    let slot = aemu_proxy::BlindSince::default();
    slot.mark(t + Duration::from_millis(500));
    slot.mark(t);
    slot.mark(t + Duration::from_millis(900));
    let other = slot.clone();
    assert_eq!(other.take(), Some(t), "one slot, the earliest");
    assert_eq!(slot.take(), None);
}

#[tokio::test]
async fn tls_rejected_by_client_becomes_a_flow() {
    let rig = rig().await;
    rig.engine.set_tls_reject_timeout(Duration::from_secs(1));
    let server = support::https_server(&rig.server_ca).await;
    // A client that doesn't trust the proxy's CA (like an app with pinning).
    let other = TestCa::new("Some other CA");
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", rig.port)).unwrap())
        .tls_certs_only([other.reqwest_cert()])
        .build()
        .unwrap();
    let res = client
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await;
    assert!(res.is_err());
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::TlsRejected);
    assert_eq!(flow.summary.host, "localhost");
    assert_eq!(flow.summary.protocol, None);
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn silent_tls_connection_becomes_tls_rejected_after_the_timer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = rig().await;
    rig.engine
        .set_tls_reject_timeout(Duration::from_millis(500));
    // re-start so the listener takes the shorter timer
    let port = rig
        .engine
        .start_listener(DEVICE, rig.proxy_ca.issuer(), rig.proxy_ca.expires)
        .await
        .unwrap();
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    tcp.write_all(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 1024];
    let n = tcp.read(&mut buf).await.unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            rig.proxy_ca.der.clone(),
        ))
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    // The handshake worked; the client sends nothing.
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::TlsRejected);
    assert_eq!(flow.summary.host, "localhost");
    drop(tls);
}

#[test]
fn ct_label_on_api_37_with_system_trust() {
    let ct = "Likely blocked by Certificate Transparency (Android 17)";
    let rejected = "Client rejected the certificate (pinning or untrusted CA)";
    assert_eq!(tls_rejected_label(37, true), ct);
    assert_eq!(tls_rejected_label(38, true), ct);
    assert_eq!(tls_rejected_label(37, false), rejected);
    assert_eq!(tls_rejected_label(36, true), rejected);
}

#[tokio::test]
async fn check_host_is_answered_locally() {
    let rig = rig().await;
    let nonce = "n0nce-123";
    let seen = rig.engine.register_check(nonce);
    let res = rig
        .client()
        .get(format!("https://{CHECK_HOST}/{nonce}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert!(
        res.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let text = res.text().await.unwrap();
    assert!(
        text.len() < 1024 && text.contains("AndroidEmulator"),
        "{text}"
    );
    tokio::time::timeout(Duration::from_secs(5), seen)
        .await
        .unwrap()
        .unwrap();
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.host, CHECK_HOST);
    assert_eq!(flow.summary.status, Some(200));
}

#[tokio::test]
async fn unknown_check_nonce_does_not_resolve_another() {
    let rig = rig().await;
    let mut seen = rig.engine.register_check("right");
    let res = rig
        .client()
        .get(format!("https://{CHECK_HOST}/wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert!(seen.try_recv().is_err());
}

#[tokio::test]
async fn stop_listener_frees_the_port() {
    let rig = rig().await;
    rig.engine.stop_listener(DEVICE).await;
    assert_eq!(rig.engine.listener_port(DEVICE), None);
    std::net::TcpListener::bind(("127.0.0.1", rig.port)).expect("the port is free again");
}

#[tokio::test]
async fn restart_on_the_same_port_and_replace() {
    let rig = rig().await;
    rig.engine.stop_listener(DEVICE).await;
    let port = rig
        .engine
        .start_listener_on(
            DEVICE,
            rig.proxy_ca.issuer(),
            rig.proxy_ca.expires,
            rig.port,
        )
        .await
        .unwrap();
    assert_eq!(port, rig.port);
    // A second start for the same device replaces the first (same port).
    let again = rig
        .engine
        .start_listener_on(
            DEVICE,
            rig.proxy_ca.issuer(),
            rig.proxy_ca.expires,
            rig.port,
        )
        .await
        .unwrap();
    assert_eq!(again, rig.port);
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
}

#[tokio::test]
async fn expired_ca_cannot_start() {
    let rig = rig().await;
    let past = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let err = rig
        .engine
        .start_listener("other", rig.proxy_ca.issuer(), past)
        .await
        .unwrap_err();
    assert!(matches!(err, aemu_proxy::ProxyError::Ca(_)), "{err:?}");
}

/// The host's own services (the private adb port, the emulator's gRPC, our
/// own listeners) must not be reachable through the proxy.
#[tokio::test]
async fn host_loopback_and_link_local_are_refused() {
    let rig = rig().await;
    rig.engine.set_allow_loopback(false);
    let http = support::http_server().await;
    let https = support::https_server(&rig.server_ca).await;
    let client = rig.client();
    for url in [
        format!("http://127.0.0.1:{}/hello", http.port),
        format!("http://127.1.2.3:{}/hello", http.port),
        format!("http://localhost:{}/hello", http.port),
        format!("http://[::1]:{}/hello", http.port),
        format!("http://[::ffff:127.0.0.1]:{}/hello", http.port),
        format!("http://0.0.0.0:{}/hello", http.port),
        "http://169.254.169.254/latest".to_string(),
    ] {
        let res = client.get(&url).send().await.unwrap();
        assert_eq!(res.status(), 403, "{url}");
    }
    // CONNECT to the host is refused too.
    let res = client
        .get(format!("https://localhost:{}/hello", https.port))
        .send()
        .await;
    assert!(res.is_err(), "CONNECT to localhost must fail");
    assert_eq!(http.hits(), 0);
    assert_eq!(https.hits(), 0);
    let flows = rig.finished_flows(8).await;
    for f in &flows {
        match &f.summary.state {
            FlowState::Error(text) => assert!(text.contains("refused"), "{text}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn own_listener_port_is_refused_even_with_loopback_allowed() {
    let rig = rig().await;
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/hello", rig.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);
}

// ---- Fix round 1: raw tunnels, WebSockets, lookups, numeric hosts ----

fn ws_head(host_port: &str) -> String {
    format!(
        "GET http://{host_port}/ws HTTP/1.1\r\nHost: {host_port}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
}

fn connect_head(host: &str, port: u16) -> String {
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n")
}

fn test_host(name: &str) -> Vec<(String, Vec<std::net::IpAddr>)> {
    vec![(name.into(), vec!["127.0.0.1".parse().unwrap()])]
}

#[tokio::test]
async fn ws_upgrade_to_a_name_resolving_to_loopback_is_refused() {
    let rig = rig().await;
    rig.engine.set_allow_loopback(false);
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("evil.test"));
    for host in ["evil.test", "localhost."] {
        let (_tcp, reply) =
            support::raw_request(rig.port, &ws_head(&format!("{host}:{}", echo.port))).await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{host}: {reply}");
    }
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn wss_upgrade_gets_501_and_no_upstream_connect() {
    use tokio::io::AsyncWriteExt;
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let (tcp, reply) =
        support::raw_request(rig.port, &connect_head("localhost", server.port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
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
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let head = format!(
        "GET /ws HTTP/1.1\r\nHost: localhost:{}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        server.port
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    let reply = support::read_head(&mut tls).await;
    assert!(reply.starts_with("HTTP/1.1 501"), "{reply}");
    assert_eq!(server.hits(), 0);
    let flow = rig.finished_flow().await;
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("WebSocket over TLS"), "{text}"),
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test]
async fn failed_lookup_refuses_connect() {
    let rig = rig().await;
    // Test hosts on: every other name fails to resolve (no real DNS).
    rig.engine.set_test_hosts(Vec::new());
    let (_tcp, reply) = support::raw_request(rig.port, &connect_head("nowhere.test", 443)).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let flow = rig.finished_flow().await;
    assert!(matches!(flow.summary.state, FlowState::Error(_)));
}

#[tokio::test]
async fn raw_tunnel_connects_only_to_the_checked_address() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = rig().await;
    let echo = support::echo_server().await;
    // `raw.test` exists only in the engine's test hosts: hudsucker's own
    // lookup of it would fail, so an echo proves the CONNECT was pinned.
    rig.engine.set_test_hosts(test_host("raw.test"));
    let (mut tcp, reply) =
        support::raw_request(rig.port, &connect_head("raw.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tcp.write_all(b"PING\n").await.unwrap();
    let mut buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"PING\n");
    // Refused when the checked address is refused.
    rig.engine.set_allow_loopback(false);
    let (_tcp, reply) = support::raw_request(rig.port, &connect_head("raw.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(echo.hits(), 1);
}

#[tokio::test]
async fn raw_tunnel_is_recorded() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = rig().await;
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("raw.test"));
    let (mut tcp, reply) =
        support::raw_request(rig.port, &connect_head("raw.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tcp.write_all(b"PING\n").await.unwrap();
    let mut buf = [0u8; 5];
    tcp.read_exact(&mut buf).await.unwrap();
    drop(tcp);
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.method, "CONNECT");
    assert_eq!(flow.summary.scheme, "tunnel");
    assert_eq!(flow.summary.host, "raw.test");
    assert_eq!(flow.summary.state, FlowState::Complete);
}

#[tokio::test]
async fn tls_tunnels_are_not_recorded_twice() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let res = rig
        .client()
        .get(format!("https://localhost:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.text().await.unwrap(), "hello");
    rig.engine.stop_listener(DEVICE).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pull = rig.store.summaries_since(0, 100);
    assert_eq!(pull.rows.len(), 1, "{:?}", pull.rows);
    assert_eq!(pull.rows[0].scheme, "https");
}

#[tokio::test]
async fn raw_tunnel_to_check_host_is_refused() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = rig().await;
    // Test hosts on: no real lookup could happen even by mistake.
    rig.engine.set_test_hosts(Vec::new());
    let (mut tcp, reply) = support::raw_request(rig.port, &connect_head(CHECK_HOST, 443)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let _ = tcp.write_all(b"PING\n").await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "nothing comes back");
    drop(tcp);
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.scheme, "tunnel");
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("refused"), "{text}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn connect_without_target_gets_400() {
    let rig = rig().await;
    let (_tcp, reply) = support::raw_request(rig.port, "CONNECT / HTTP/1.1\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
}

// ---- Fix round 2: upstream mode, schemes, failed tunnels, fallback ----

/// An upstream proxy setting whose port nothing answers on: raw tunnels and
/// WebSockets must be checked locally even so (hudsucker dials them).
fn unused_upstream(rig: &Rig) -> UpstreamConfig {
    UpstreamConfig {
        proxy: Some(("127.0.0.1".into(), 9)),
        ..trusted_upstream(&rig.server_ca)
    }
}

#[tokio::test]
async fn upstream_mode_still_refuses_a_raw_tunnel_to_loopback() {
    let rig = rig().await;
    rig.engine.set_upstream(unused_upstream(&rig));
    rig.engine.set_allow_loopback(false);
    rig.engine.set_test_hosts(test_host("evil.test"));
    let echo = support::echo_server().await;
    let (_tcp, reply) = support::raw_request(rig.port, &connect_head("evil.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn upstream_mode_still_refuses_a_websocket_to_loopback() {
    let rig = rig().await;
    rig.engine.set_upstream(unused_upstream(&rig));
    rig.engine.set_allow_loopback(false);
    rig.engine.set_test_hosts(test_host("evil.test"));
    let echo = support::echo_server().await;
    let (_tcp, reply) =
        support::raw_request(rig.port, &ws_head(&format!("evil.test:{}", echo.port))).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn upgrades_other_than_plain_http_get_501() {
    let rig = rig().await;
    let echo = support::echo_server().await;
    for scheme in ["ws", "wss", "ftp"] {
        let host = format!("127.0.0.1:{}", echo.port);
        let head = ws_head(&host).replacen("GET http://", &format!("GET {scheme}://"), 1);
        let (_tcp, reply) = support::raw_request(rig.port, &head).await;
        assert!(reply.starts_with("HTTP/1.1 501"), "{scheme}: {reply}");
    }
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn a_raw_tunnel_that_cannot_connect_is_an_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = rig().await;
    // A port nothing listens on any more.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    rig.engine.set_test_hosts(test_host("down.test"));
    let (mut tcp, reply) = support::raw_request(rig.port, &connect_head("down.test", port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let _ = tcp.write_all(b"PING\n").await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "the client sees the tunnel close");
    drop(tcp);
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.scheme, "tunnel");
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("could not reach"), "{text}"),
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_raw_tunnel_tries_the_next_checked_address() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rig = rig().await;
    // Only on ::1; the name lists 127.0.0.1 first (where that port is shut).
    let echo = support::echo_server_on("[::1]:0").await;
    rig.engine.set_test_hosts(vec![(
        "two.test".into(),
        vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
    )]);
    let (mut tcp, reply) =
        support::raw_request(rig.port, &connect_head("two.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tcp.write_all(b"PING\n").await.unwrap();
    let mut buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"PING\n");
    drop(tcp);
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
}

#[tokio::test]
async fn non_canonical_numeric_hosts_are_refused() {
    // Loopback allowed: the canonical 127.0.0.1 would pass, these must not
    // (they mean other things to other parsers, and an upstream resolves them).
    let rig = rig().await;
    let http = support::http_server().await;
    for host in ["2130706433", "0177.0.0.1", "0x7f.1", "127.1"] {
        let (_tcp, reply) = support::raw_request(
            rig.port,
            &format!(
                "GET http://{host}:{p}/hello HTTP/1.1\r\nHost: {host}:{p}\r\n\r\n",
                p = http.port
            ),
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{host}: {reply}");
    }
    assert_eq!(http.hits(), 0);
}

// ---- Fix round 3: pinned dials never outlive their use ----

/// No pinned dial is left: no dial task, and only the listener's two own
/// ports (public and inner) remain.
async fn no_dials_left(rig: &Rig) {
    let engine = &rig.engine;
    eventually(5, || {
        (engine.live_dials() == 0 && engine.own_port_count() == 2).then_some(())
    })
    .await;
}

#[tokio::test]
async fn connect_closed_mid_resolve_leaves_no_dial() {
    use tokio::io::AsyncWriteExt;
    let rig = rig().await;
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("slow.test"));
    rig.engine.set_test_lookup_delay(Duration::from_millis(300));
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", rig.port))
        .await
        .unwrap();
    tcp.write_all(connect_head("slow.test", echo.port).as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(tcp);
    tokio::time::sleep(Duration::from_millis(500)).await;
    no_dials_left(&rig).await;
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn a_never_used_dial_closes_after_the_wait() {
    let rig = rig().await;
    rig.engine.set_dial_wait(Duration::from_millis(200));
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("idle.test"));
    // The client keeps the tunnel open and sends nothing.
    let (_tcp, reply) = support::raw_request(rig.port, &connect_head("idle.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(rig.engine.live_dials() >= 1);
    no_dials_left(&rig).await;
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn upgrades_without_a_key_open_no_dial() {
    use tokio::io::AsyncWriteExt;
    let rig = rig().await;
    let echo = support::echo_server().await;
    let host = format!("127.0.0.1:{}", echo.port);
    let head = ws_head(&host).replace("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", "");
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", rig.port))
        .await
        .unwrap();
    for _ in 0..3 {
        tcp.write_all(head.as_bytes()).await.unwrap();
        let reply = support::read_response(&mut tcp).await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    }
    assert_eq!(rig.engine.live_dials(), 0);
    no_dials_left(&rig).await;
    assert_eq!(echo.hits(), 0);
}

#[tokio::test]
async fn h2_connect_streams_keep_their_own_dials() {
    use http_body_util::Empty;
    use hyper::body::Bytes;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rig = rig().await;
    rig.engine.set_dial_wait(Duration::from_millis(300));
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("raw.test"));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", rig.port))
        .await
        .unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    let driver = tokio::spawn(conn);
    let connect = || {
        hyper::Request::builder()
            .method("CONNECT")
            .uri(format!("raw.test:{}", echo.port))
            .body(Empty::<Bytes>::new())
            .unwrap()
    };
    let res1 = send.send_request(connect()).await.unwrap();
    assert_eq!(res1.status(), 200);
    let one = hyper::upgrade::on(res1).await.unwrap();
    let res2 = send.send_request(connect()).await.unwrap();
    assert_eq!(res2.status(), 200);
    let mut two = TokioIo::new(hyper::upgrade::on(res2).await.unwrap());
    // Stream 1 is reset unused; stream 2 is used at once.
    drop(one);
    let mut buf = [0u8; 5];
    two.write_all(b"PING\n").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), two.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"PING\n");
    // Stream 1's dial runs out; stream 2's relay is untouched by it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    two.write_all(b"PONG\n").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), two.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"PONG\n");
    drop(two);
    drop(send);
    driver.abort();
    no_dials_left(&rig).await;
}

// ---- Fix round 4: bounded dials ----

type H2Send = hyper::client::conn::http2::SendRequest<http_body_util::Empty<hyper::body::Bytes>>;

async fn h2_client(port: u16) -> (H2Send, tokio::task::JoinHandle<()>) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, driver)
}

fn h2_connect(authority: &str) -> hyper::Request<http_body_util::Empty<hyper::body::Bytes>> {
    hyper::Request::builder()
        .method("CONNECT")
        .uri(authority)
        .body(http_body_util::Empty::new())
        .unwrap()
}

#[tokio::test]
async fn the_17th_tunnel_on_one_connection_is_refused() {
    let rig = rig().await;
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("raw.test"));
    let (mut send, driver) = h2_client(rig.port).await;
    let authority = format!("raw.test:{}", echo.port);
    let mut open = Vec::new();
    for i in 0..16 {
        let res = send.send_request(h2_connect(&authority)).await.unwrap();
        assert_eq!(res.status(), 200, "tunnel {i}");
        open.push(hyper::upgrade::on(res).await.unwrap());
    }
    let res = send.send_request(h2_connect(&authority)).await.unwrap();
    assert_eq!(res.status(), 503);
    let refused = eventually(5, || {
        rig.store
            .summaries_since(0, 100)
            .rows
            .into_iter()
            .find(|r| matches!(&r.state, FlowState::Error(t) if t.contains("Too many")))
    })
    .await;
    assert_eq!(refused.method, "CONNECT");
    drop(open);
    drop(send);
    driver.abort();
}

#[tokio::test]
async fn the_engine_wide_dial_limit_refuses_with_503() {
    let rig = rig().await;
    rig.engine.set_dial_limit(1);
    let echo = support::echo_server().await;
    rig.engine.set_test_hosts(test_host("raw.test"));
    let (_first, reply) =
        support::raw_request(rig.port, &connect_head("raw.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let (_second, reply) =
        support::raw_request(rig.port, &connect_head("raw.test", echo.port)).await;
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    eventually(5, || {
        rig.store
            .summaries_since(0, 100)
            .rows
            .into_iter()
            .find(|r| matches!(r.state, FlowState::Error(_)))
    })
    .await;
}

// ---- Fix round 5: bounded server connections, response timeout ----

fn client_for(rig: &Rig, port: u16) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
        .tls_certs_only([rig.proxy_ca.reqwest_cert()])
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_server_that_never_answers_gets_504() {
    let rig = rig().await;
    rig.engine.set_response_timeout(Duration::from_millis(300));
    let silent = support::silent_server().await;
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/slow", silent.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 504);
    let flow = rig.finished_flow().await;
    match &flow.summary.state {
        FlowState::Error(text) => assert!(text.contains("didn't answer"), "{text}"),
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test]
async fn server_connections_beyond_the_limit_get_503_until_one_ends() {
    let rig = rig().await;
    rig.engine
        .set_server_limits(1, 1, Duration::from_millis(200));
    rig.engine.set_response_timeout(Duration::from_millis(1500));
    // The limits apply to listeners started after the change.
    let port = rig
        .engine
        .start_listener(DEVICE, rig.proxy_ca.issuer(), rig.proxy_ca.expires)
        .await
        .unwrap();
    let silent = support::silent_server().await;
    let plain = support::http_server().await;
    let hold = {
        let client = client_for(&rig, port);
        let url = format!("http://127.0.0.1:{}/hold", silent.port);
        tokio::spawn(async move { client.get(url).send().await.map(|r| r.status()) })
    };
    eventually(5, || (silent.hits() == 1).then_some(())).await;
    let url = format!("http://127.0.0.1:{}/hello", plain.port);
    let res = client_for(&rig, port).get(&url).send().await.unwrap();
    assert_eq!(res.status(), 503);
    assert_eq!(plain.hits(), 0);
    eventually(5, || {
        rig.store
            .summaries_since(0, 100)
            .rows
            .into_iter()
            .find(|r| matches!(&r.state, FlowState::Error(t) if t.contains("Too many")))
    })
    .await;
    // The held request times out; its server connection, and permit, go.
    assert_eq!(hold.await.unwrap().unwrap(), 504);
    let res = client_for(&rig, port).get(&url).send().await.unwrap();
    assert_eq!(res.status(), 200);
}
