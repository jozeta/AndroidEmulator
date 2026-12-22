//! Local servers for the proxy's end-to-end tests: an HTTPS server with a
//! certificate from a test CA, a plain HTTP server with the same routes, and
//! a tiny CONNECT proxy that counts its tunnels. Everything listens on
//! 127.0.0.1; nothing here reaches the internet or the OS trust store.
#![allow(dead_code)]

use std::convert::Infallible;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use aemu_proxy::{
    AcceptEvent, FlowDetail, FlowState, FlowStore, ProxyEngine, StoreLimits, UpstreamConfig,
};
use tokio::sync::mpsc::Receiver;

/// The device every rig's listener is for.
pub const DEVICE: &str = "Pixel_Research";

/// A test CA: its PEM (for a client's roots) and an issuer for signing.
pub struct TestCa {
    pub pem: String,
    pub der: Vec<u8>,
    pub expires: time::OffsetDateTime,
    key_pem: String,
}

impl TestCa {
    pub fn new(name: &str) -> TestCa {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        let expires = (now + time::Duration::days(30))
            .replace_nanosecond(0)
            .unwrap();
        params.not_after = expires;
        let cert = params.self_signed(&key).unwrap();
        TestCa {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            expires,
            key_pem: key.serialize_pem(),
        }
    }

    /// An issuer as `CertStore::issuer` makes one (from the stored cert).
    pub fn issuer(&self) -> Issuer<'static, KeyPair> {
        let key = KeyPair::from_pem(&self.key_pem).unwrap();
        Issuer::from_ca_cert_der(&CertificateDer::from(self.der.clone()), key).unwrap()
    }

    /// The CA's private key: PKCS#8 DER and PEM (to check that nothing
    /// written out holds it).
    pub fn key_der(&self) -> Vec<u8> {
        KeyPair::from_pem(&self.key_pem).unwrap().serialize_der()
    }

    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    pub fn reqwest_cert(&self) -> reqwest::Certificate {
        reqwest::Certificate::from_pem(self.pem.as_bytes()).unwrap()
    }

    /// A server leaf for `localhost`, `local.test` and 127.0.0.1.
    pub fn leaf(&self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            CertificateParams::new(vec!["localhost".to_string(), "local.test".to_string()])
                .unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer()).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }
}

/// About 1 MiB of gzip that inflates to 1 GiB of zeros (made once).
pub fn gzip_bomb() -> &'static [u8] {
    static BOMB: OnceLock<Vec<u8>> = OnceLock::new();
    BOMB.get_or_init(|| {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![0u8; 1 << 20];
        for _ in 0..1024 {
            enc.write_all(&zeros).unwrap();
        }
        enc.finish().unwrap()
    })
}

/// The JSON the `/gzip-json` route sends gzip-compressed.
pub const GZIP_JSON: &str = r#"{"debug": false, "name": "app"}"#;

/// `bytes` gzip-compressed.
pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

/// The bytes the endless route streams.
pub const ENDLESS_TOTAL: u64 = 200 * 1024 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
}

type Out = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn full(status: u16, ctype: &str, body: impl Into<Bytes>) -> Response<Out> {
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .body(Full::new(body.into()).boxed())
        .unwrap()
}

/// The routes both servers answer.
async fn route(req: Request<Incoming>, hits: Arc<AtomicU64>) -> Result<Response<Out>, Infallible> {
    hits.fetch_add(1, Ordering::SeqCst);
    let path = req.uri().path().to_string();
    let res = match path.as_str() {
        "/hello" => full(200, "text/plain", "hello"),
        "/hsts" => Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .header("strict-transport-security", "max-age=31536000")
            .header("Strict-Transport-Security", "max-age=1; includeSubDomains")
            .body(Full::new(Bytes::from_static(b"secure")).boxed())
            .unwrap(),
        "/big" => full(200, "text/plain", vec![b'x'; BIG_BODY]),
        "/not-modified" => Response::builder()
            .status(304)
            .header("etag", "\"v1\"")
            .body(Full::new(Bytes::new()).boxed())
            .unwrap(),
        "/trickle" => Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(
                Trickle {
                    left: TRICKLE_CHUNKS,
                    total: TRICKLE_CHUNKS,
                    sleep: None,
                }
                .boxed(),
            )
            .unwrap(),
        "/slow-plain" => Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .body(
                Trickle {
                    left: SLOW_PLAIN_CHUNKS,
                    total: SLOW_PLAIN_CHUNKS,
                    sleep: None,
                }
                .boxed(),
            )
            .unwrap(),
        "/trailers" => Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .header("trailer", "x-check")
            .body(WithTrailers { step: 0 }.boxed())
            .unwrap(),
        "/echo-hash" => {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            full(200, "text/plain", sha256_hex(&body))
        }
        p if p.starts_with("/echo-all") => echo_all(req).await,
        "/gzip-json" => Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(Full::new(Bytes::from(gzip(GZIP_JSON.as_bytes()))).boxed())
            .unwrap(),
        "/bomb" => Response::builder()
            .status(200)
            .header("content-type", "application/octet-stream")
            .header("content-encoding", "gzip")
            .body(Full::new(Bytes::from_static(gzip_bomb())).boxed())
            .unwrap(),
        "/endless" => {
            let chunk = Bytes::from(vec![0u8; 64 * 1024]);
            let count = ENDLESS_TOTAL / chunk.len() as u64;
            Response::builder()
                .status(200)
                .header("content-type", "application/octet-stream")
                .body(Repeat { chunk, left: count }.boxed())
                .unwrap()
        }
        _ => full(404, "text/plain", "not found"),
    };
    Ok(res)
}

/// The request as the server got it, as text: the request line (method and
/// target), every header as `name: value`, a blank line, then the body.
async fn echo_all(req: Request<Incoming>) -> Response<Out> {
    let mut text = format!(
        "{} {}\n",
        req.method(),
        req.uri().path_and_query().map_or("/", |p| p.as_str())
    );
    for (name, value) in req.headers() {
        text.push_str(&format!(
            "{name}: {}\n",
            String::from_utf8_lossy(value.as_bytes())
        ));
    }
    text.push('\n');
    let body = req.into_body().collect().await.unwrap().to_bytes();
    text.push_str(&String::from_utf8_lossy(&body));
    full(200, "text/plain", text)
}

/// The length of the `/big` route's body (under the 1 MiB edit cap).
pub const BIG_BODY: usize = 900 * 1024;

/// Events the trickle route sends: one at once, then one a second.
pub const TRICKLE_CHUNKS: u32 = 5;

/// Frames the `/slow-plain` route sends (a plain-text body without a
/// length that takes longer than 5 s).
pub const SLOW_PLAIN_CHUNKS: u32 = 9;

/// The `/trailers` route's body, then its trailer `x-check: done`.
pub const TRAILERS_BODY: &str = "hello trailers";

/// A server-sent-events-like body: `data: n` frames a second apart.
struct Trickle {
    left: u32,
    total: u32,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl hyper::body::Body for Trickle {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.left == 0 {
            return std::task::Poll::Ready(None);
        }
        if let Some(sleep) = self.sleep.as_mut() {
            std::task::ready!(sleep.as_mut().poll(cx));
        }
        self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_secs(1))));
        self.left -= 1;
        let n = self.total - self.left;
        let data = Bytes::from(format!("data: {n}\n\n"));
        std::task::Poll::Ready(Some(Ok(Frame::data(data))))
    }
}

/// [`TRAILERS_BODY`] in one frame, then the trailer `x-check: done`.
struct WithTrailers {
    step: u8,
}

impl hyper::body::Body for WithTrailers {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.step += 1;
        let frame = match self.step {
            1 => Frame::data(Bytes::from_static(TRAILERS_BODY.as_bytes())),
            2 => {
                let mut trailers = hyper::HeaderMap::new();
                trailers.insert("x-check", hyper::header::HeaderValue::from_static("done"));
                Frame::trailers(trailers)
            }
            _ => return std::task::Poll::Ready(None),
        };
        std::task::Poll::Ready(Some(Ok(frame)))
    }
}

/// `left` copies of `chunk` as body frames.
struct Repeat {
    chunk: Bytes,
    left: u64,
}

impl hyper::body::Body for Repeat {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.left == 0 {
            return std::task::Poll::Ready(None);
        }
        self.left -= 1;
        std::task::Poll::Ready(Some(Ok(Frame::data(self.chunk.clone()))))
    }
}

/// A running test server: its port and how many requests it answered.
pub struct Server {
    pub port: u16,
    pub hits: Arc<AtomicU64>,
}

impl Server {
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::SeqCst)
    }
}

fn server_builder() -> ServerBuilder<TokioExecutor> {
    ServerBuilder::new(TokioExecutor::new())
}

/// A TCP server on 127.0.0.1 that accepts, reads and never answers or
/// closes; `hits` counts connections.
pub async fn silent_server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while matches!(tcp.read(&mut buf).await, Ok(n) if n > 0) {}
                // Held open until the client goes.
                std::future::pending::<()>().await;
            });
        }
    });
    Server { port, hits }
}

/// A plain HTTP server on 127.0.0.1.
pub async fn http_server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let h = Arc::clone(&h);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| route(req, Arc::clone(&h)));
                let _ = server_builder()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    Server { port, hits }
}

/// An HTTPS server on 127.0.0.1 (h2 and HTTP/1.1) with a leaf from `ca`.
pub async fn https_server(ca: &TestCa) -> Server {
    let (certs, key) = ca.leaf();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let h = Arc::clone(&h);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |req| route(req, Arc::clone(&h)));
                let _ = server_builder()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Server { port, hits }
}

/// A CONNECT-only proxy on 127.0.0.1; `hits` counts tunnels opened.
pub async fn connect_proxy() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                continue;
            };
            let h = Arc::clone(&h);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    if tcp.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let mut words = text.split_whitespace();
                if words.next() != Some("CONNECT") {
                    let _ = tcp.write_all(b"HTTP/1.1 405 Only CONNECT\r\n\r\n").await;
                    return;
                }
                let Some(target) = words.next() else { return };
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    let _ = tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                h.fetch_add(1, Ordering::SeqCst);
                if tcp
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut upstream).await;
            });
        }
    });
    Server { port, hits }
}

/// A raw TCP echo server on 127.0.0.1; `hits` counts connections.
pub async fn echo_server() -> Server {
    echo_server_on("127.0.0.1:0").await
}

/// [`echo_server`] on another loopback address (`"[::1]:0"`).
pub async fn echo_server_on(addr: &str) -> Server {
    let listener = TcpListener::bind(addr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    Server { port, hits }
}

/// Sends `head` on a new connection to the proxy and reads its reply head.
pub async fn raw_request(proxy_port: u16, head: &str) -> (TcpStream, String) {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    tcp.write_all(head.as_bytes()).await.unwrap();
    let reply = read_head(&mut tcp).await;
    (tcp, reply)
}

/// Reads up to the end of a response head (or EOF), at most 5 s.
pub async fn read_head<S: tokio::io::AsyncRead + Unpin>(io: &mut S) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while !head.ends_with(b"\r\n\r\n") && head.len() < 16384 {
            match io.read(&mut byte).await {
                Ok(1) => head.push(byte[0]),
                _ => break,
            }
        }
    })
    .await;
    String::from_utf8_lossy(&head).to_string()
}

/// Polls `f` until it gives `Some`, for at most `secs` seconds.
/// Reads one whole response (head and a `Content-Length` body) so the
/// connection can be used again; returns the head.
pub async fn read_response<S: tokio::io::AsyncRead + Unpin>(io: &mut S) -> String {
    let head = read_head(io).await;
    let len = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    let _ = tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut body)).await;
    head
}

pub async fn eventually<T>(secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met within {secs} s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The address a client of `port` on this machine's LAN address would use,
/// when the machine has one (found without sending a packet).
pub fn non_loopback_addr(port: u16) -> Option<SocketAddr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // A UDP "connect" only picks a route; nothing is sent.
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| SocketAddr::new(ip, port))
}

/// A proxy engine with one listener for [`DEVICE`], its store, and the CAs:
/// the proxy's (the client trusts it) and the test servers' (the engine
/// trusts it).
pub struct Rig {
    pub engine: ProxyEngine,
    pub accepts: Receiver<AcceptEvent>,
    pub store: Arc<FlowStore>,
    pub proxy_ca: TestCa,
    pub server_ca: TestCa,
    pub port: u16,
    _dir: tempfile::TempDir,
}

pub fn trusted_upstream(server_ca: &TestCa) -> UpstreamConfig {
    UpstreamConfig {
        proxy: None,
        extra_roots_pem: Some(server_ca.pem.as_bytes().to_vec()),
        accept_invalid: false,
    }
}

pub async fn rig_with(limits: StoreLimits, upstream: Option<UpstreamConfig>) -> Rig {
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

pub async fn rig() -> Rig {
    rig_with(StoreLimits::default(), None).await
}

impl Rig {
    pub fn client(&self) -> reqwest::Client {
        self.client_builder().build().unwrap()
    }

    pub fn client_builder(&self) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", self.port)).unwrap())
            .tls_certs_only([self.proxy_ca.reqwest_cert()])
            .timeout(Duration::from_secs(30))
    }

    /// The only flow, once it has finished.
    pub async fn finished_flow(&self) -> FlowDetail {
        self.finished_flows(1).await.remove(0)
    }

    pub async fn finished_flows(&self, n: usize) -> Vec<FlowDetail> {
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
