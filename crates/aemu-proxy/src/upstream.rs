//! The proxy's upstream side: how it connects to the real servers.
//!
//! Directly (resolving names ourselves, so every address is checked against
//! the destination policy before connecting) or through an upstream proxy
//! with HTTP CONNECT (hyper-util's `Tunnel`). TLS to the server uses rustls
//! with aws-lc-rs and the OS trust store (`rustls-platform-verifier`), plus
//! an imported upstream CA when set. `accept_invalid` swaps in a verifier
//! that accepts any certificate (only reachable through that setting).
//! The configuration can change at any time; new connections use it.

use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use http::Uri;
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_service::Service;

use crate::dest::{Policy, ResolveError};

type BoxError = Box<dyn StdError + Send + Sync>;
type Stream = TokioIo<Watched>;

/// The largest upstream CA file accepted.
pub const MAX_ROOTS_PEM: usize = 1024 * 1024;
/// How long one TCP connect may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Server connections open at once over the whole engine, and one
/// listener's share of them. Each holds one descriptor.
pub(crate) const MAX_SERVER_CONNECTIONS: usize = 1024;
pub(crate) const MAX_SERVER_PER_LISTENER: usize = 512;
/// How long a request waits for a free server connection.
pub(crate) const SERVER_WAIT: Duration = Duration::from_secs(10);
/// How long a server may stay silent after the proxy last sent it bytes.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(180);

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// No server connection was free in time (the request gets 503).
#[derive(Debug)]
pub(crate) struct ServerBusy;

impl fmt::Display for ServerBusy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Too many server connections at once")
    }
}

impl StdError for ServerBusy {}

/// The server sent nothing back in time (the request gets 504).
#[derive(Debug)]
struct ResponseTimeout;

impl fmt::Display for ResponseTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("The server didn't answer in time")
    }
}

impl StdError for ResponseTimeout {}

/// `true` for the error a [`Watched`] read gives when the server is silent.
pub(crate) fn is_response_timeout(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|i| i.is::<ResponseTimeout>())
}

/// How the proxy reaches servers.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct UpstreamConfig {
    /// An upstream HTTP proxy (host, port), reached with CONNECT for every
    /// request (plain HTTP too).
    pub proxy: Option<(String, u16)>,
    /// Extra trusted roots for servers (PEM certificates, at most 1 MiB).
    pub extra_roots_pem: Option<Vec<u8>>,
    /// Accept any server certificate (expired, self-signed, wrong name).
    pub accept_invalid: bool,
}

impl fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamConfig")
            .field("proxy", &self.proxy)
            .field(
                "extra_roots_pem",
                &self
                    .extra_roots_pem
                    .as_ref()
                    .map(|p| format!("<{} bytes>", p.len())),
            )
            .field("accept_invalid", &self.accept_invalid)
            .finish()
    }
}

/// The current upstream setup, shared by every listener's connector.
pub(crate) struct Upstream {
    policy: Arc<Policy>,
    os_trust: AtomicBool,
    /// [`RESPONSE_TIMEOUT`] in milliseconds (shared with the connectors).
    response_timeout_ms: Arc<AtomicU64>,
    cfg: RwLock<UpstreamConfig>,
    /// The built connector and WebSocket TLS, or why the configuration
    /// can't be used (then every connection fails with that text: fail
    /// closed).
    built: RwLock<Arc<Result<Built, String>>>,
}

/// What one configuration builds: the connector for HTTP(S) and the TLS
/// setup for WebSocket servers (the same verifier, ALPN `http/1.1`).
pub(crate) struct Built {
    https: HttpsConnector<Route>,
    ws_tls: Arc<ClientConfig>,
}

impl Upstream {
    pub fn new(cfg: UpstreamConfig, policy: Arc<Policy>) -> Upstream {
        let up = Upstream {
            policy,
            os_trust: AtomicBool::new(true),
            response_timeout_ms: Arc::new(AtomicU64::new(millis(RESPONSE_TIMEOUT))),
            cfg: RwLock::new(UpstreamConfig::default()),
            built: RwLock::new(Arc::new(Err("not configured".into()))),
        };
        up.set(cfg);
        up
    }

    pub fn set(&self, cfg: UpstreamConfig) {
        let built = build(
            &cfg,
            self.os_trust.load(Ordering::SeqCst),
            &self.policy,
            &self.response_timeout_ms,
        );
        if let Err(e) = &built {
            tracing::warn!(error = %e, "the upstream settings can't be used");
        }
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg;
        *self.built.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(built);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// Off: only the extra roots are trusted (tests never consult the OS
    /// store this way).
    pub fn set_os_trust(&self, on: bool) {
        self.os_trust.store(on, Ordering::SeqCst);
        let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        self.set(cfg);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// How long a server may stay silent (default 180 s).
    pub fn set_response_timeout(&self, timeout: Duration) {
        self.response_timeout_ms
            .store(millis(timeout), Ordering::Relaxed);
    }

    fn current(&self) -> Arc<Result<Built, String>> {
        Arc::clone(&self.built.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// TLS for a WebSocket server: the configuration's verifier (OS trust,
    /// the upstream CA, or "accept invalid"), with ALPN `http/1.1` only.
    /// WebSockets never go through the upstream proxy (they connect to
    /// checked addresses), but use the same server checks. `Err` is the
    /// reason the settings can't be used.
    pub(crate) fn ws_tls(&self) -> Result<Arc<ClientConfig>, String> {
        match self.current().as_ref() {
            Ok(built) => Ok(Arc::clone(&built.ws_tls)),
            Err(e) => Err(format!("Upstream settings: {e}")),
        }
    }
}

/// The certificates of an upstream CA file: at most [`MAX_ROOTS_PEM`]
/// bytes of PEM holding at least one certificate. The errors are the
/// reasons shown to the user.
fn parse_roots(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    if pem.len() > MAX_ROOTS_PEM {
        return Err("The upstream CA file is larger than 1 MiB".into());
    }
    let roots = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "The upstream CA file isn't valid PEM".to_string())?;
    if roots.is_empty() {
        return Err("The upstream CA file holds no certificate".into());
    }
    Ok(roots)
}

/// Checks an upstream CA file's contents as the engine will read them
/// (for settings validation); the number of certificates in it.
pub fn check_roots_pem(pem: &[u8]) -> Result<usize, String> {
    parse_roots(pem).map(|roots| roots.len())
}

fn build(
    cfg: &UpstreamConfig,
    os_trust: bool,
    policy: &Arc<Policy>,
    response_timeout_ms: &Arc<AtomicU64>,
) -> Result<Built, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = match &cfg.extra_roots_pem {
        None => Vec::new(),
        Some(pem) => parse_roots(pem)?,
    };
    let verifier: Arc<dyn ServerCertVerifier> = if cfg.accept_invalid {
        Arc::new(DangerousAcceptAny {
            provider: Arc::clone(&provider),
        })
    } else if os_trust {
        Arc::new(
            rustls_platform_verifier::Verifier::new_with_extra_roots(roots, Arc::clone(&provider))
                .map_err(|e| format!("The upstream CA can't be used: {e}"))?,
        )
    } else if roots.is_empty() {
        Arc::new(TrustNothing {
            provider: Arc::clone(&provider),
        })
    } else {
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store
                .add(root)
                .map_err(|e| format!("The upstream CA can't be used: {e}"))?;
        }
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(store),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| format!("The upstream CA can't be used: {e}"))?
    };
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let route = match &cfg.proxy {
        None => Route::Direct(TcpConnect {
            policy: Some(Arc::clone(policy)),
            response_timeout_ms: Arc::clone(response_timeout_ms),
        }),
        Some((host, port)) => {
            let uri: Uri = format!("http://{}:{port}", bracket(host))
                .parse()
                .map_err(|_| "The upstream proxy's host isn't valid".to_string())?;
            Route::Tunnel(Tunnel::new(
                uri,
                TcpConnect {
                    policy: None,
                    response_timeout_ms: Arc::clone(response_timeout_ms),
                },
            ))
        }
    };
    let mut ws_tls = tls.clone();
    ws_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(route);
    Ok(Built {
        https,
        ws_tls: Arc::new(ws_tls),
    })
}

/// An IPv6 literal in brackets, as a URI needs it.
fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Permits for server connections: the engine's and one listener's.
pub(crate) struct ServerSlots {
    total: Arc<Semaphore>,
    listener: Arc<Semaphore>,
    wait: Duration,
}

impl ServerSlots {
    /// A listener's slots: `share` of its own, all within `total`.
    pub fn new(total: Arc<Semaphore>, share: usize, wait: Duration) -> ServerSlots {
        ServerSlots {
            total,
            listener: Arc::new(Semaphore::new(share)),
            wait,
        }
    }

    /// Both permits, waiting at most `wait`.
    pub(crate) async fn acquire(&self) -> Result<[OwnedSemaphorePermit; 2], BoxError> {
        let listener = Arc::clone(&self.listener);
        let total = Arc::clone(&self.total);
        let both = async move {
            let l = listener.acquire_owned().await.ok()?;
            let t = total.acquire_owned().await.ok()?;
            Some([l, t])
        };
        match tokio::time::timeout(self.wait, both).await {
            Ok(Some(permits)) => Ok(permits),
            _ => Err(Box::new(ServerBusy)),
        }
    }
}

/// A server connection holding its permits until it is dropped.
pub(crate) struct Permitted<T> {
    io: T,
    _permits: [OwnedSemaphorePermit; 2],
}

impl<T: hyper::rt::Read + Unpin> hyper::rt::Read for Permitted<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: hyper::rt::Write + Unpin> hyper::rt::Write for Permitted<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
}

impl<T: Connection> Connection for Permitted<T> {
    fn connected(&self) -> Connected {
        self.io.connected()
    }
}

/// A TCP connection to a server that fails a read once the server has
/// been silent for the response timeout since the proxy last wrote to it
/// (no timer while nothing is outstanding, such as an idle pooled
/// connection or a body the server is still streaming).
pub(crate) struct Watched {
    io: TcpStream,
    timeout: Duration,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Watched {
    pub fn new(io: TcpStream, timeout: Duration) -> Watched {
        Watched {
            io,
            timeout,
            deadline: None,
        }
    }

    fn arm(&mut self) {
        let at = tokio::time::Instant::now() + self.timeout;
        match &mut self.deadline {
            Some(d) => d.as_mut().reset(at),
            None => self.deadline = Some(Box::pin(tokio::time::sleep_until(at))),
        }
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(r) => {
                if buf.filled().len() > before {
                    this.deadline = None;
                }
                Poll::Ready(r)
            }
            Poll::Pending => {
                let expired = this
                    .deadline
                    .as_mut()
                    .is_some_and(|d| d.as_mut().poll(cx).is_ready());
                if expired {
                    this.deadline = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        ResponseTimeout,
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.io).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            this.arm();
            // Register the task with the timer now: the reader may already
            // be parked on the socket and would otherwise never look again.
            if let Some(d) = this.deadline.as_mut() {
                let _ = d.as_mut().poll(cx);
            }
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl Connection for Watched {
    fn connected(&self) -> Connected {
        self.io.connected()
    }
}

/// The connector hudsucker's client uses: the current configuration's,
/// each connection holding a server slot.
#[derive(Clone)]
pub(crate) struct UpstreamConnector {
    up: Arc<Upstream>,
    slots: Arc<ServerSlots>,
}

impl UpstreamConnector {
    /// The connector, taking its server connections from `slots` (shared
    /// with the listener's WebSockets when given as an `Arc`).
    pub fn new(up: Arc<Upstream>, slots: impl Into<Arc<ServerSlots>>) -> UpstreamConnector {
        UpstreamConnector {
            up,
            slots: slots.into(),
        }
    }
}

impl Service<Uri> for UpstreamConnector {
    type Response = Permitted<MaybeHttpsStream<Stream>>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        // The literal check also covers the tunnel, where the upstream proxy
        // resolves names.
        let checked = match (dst.host(), port_of(&dst)) {
            (Some(host), port) => self
                .up
                .policy
                .check_host(host, port)
                .map_err(|r| Box::new(ResolveError::Refused(r)) as BoxError),
            (None, _) => Err("The request has no host".into()),
        };
        let current = self.up.current();
        let slots = Arc::clone(&self.slots);
        Box::pin(async move {
            checked?;
            let mut https = match current.as_ref() {
                Ok(built) => built.https.clone(),
                Err(e) => return Err(format!("Upstream settings: {e}").into()),
            };
            let permits = slots.acquire().await?;
            let io = https.call(dst).await?;
            Ok(Permitted {
                io,
                _permits: permits,
            })
        })
    }
}

fn port_of(uri: &Uri) -> u16 {
    uri.port_u16()
        .unwrap_or(if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        })
}

/// Direct to the server, or through the upstream proxy.
#[derive(Clone)]
pub(crate) enum Route {
    Direct(TcpConnect),
    Tunnel(Tunnel<TcpConnect>),
}

impl Service<Uri> for Route {
    type Response = Stream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Stream, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        match self {
            Route::Direct(c) => c.call(dst),
            Route::Tunnel(t) => {
                let fut = t.call(dst);
                Box::pin(async move { fut.await.map_err(|e| Box::new(e) as BoxError) })
            }
        }
    }
}

/// A TCP connection to the URI's host and port. With a policy, the names
/// are resolved here and every address is checked before connecting (no
/// second lookup an attacker could change in between).
#[derive(Clone)]
pub(crate) struct TcpConnect {
    policy: Option<Arc<Policy>>,
    response_timeout_ms: Arc<AtomicU64>,
}

impl Service<Uri> for TcpConnect {
    type Response = Stream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Stream, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let policy = self.policy.clone();
        let timeout = Duration::from_millis(self.response_timeout_ms.load(Ordering::Relaxed));
        Box::pin(async move {
            let host = dst.host().ok_or("The request has no host")?.to_string();
            let port = port_of(&dst);
            let addrs: Vec<SocketAddr> = match &policy {
                Some(policy) => policy.resolve(&host, port).await?,
                None => {
                    let bare = host.trim_start_matches('[').trim_end_matches(']');
                    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((bare, port)))
                        .await
                        .map_err(|_| "The name lookup timed out")??
                        .collect()
                }
            };
            let tcp = connect_first(addrs).await?;
            Ok(TokioIo::new(Watched::new(tcp, timeout)))
        })
    }
}

/// A TCP connection to the first of `addrs` that answers, in order, each
/// within the connect timeout. The addresses must already be checked.
pub(crate) async fn connect_first(addrs: Vec<SocketAddr>) -> Result<TcpStream, BoxError> {
    let mut last: Option<BoxError> = None;
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Err(e)) => last = Some(Box::new(e)),
            Err(_) => last = Some("The connection timed out".into()),
        }
    }
    Err(last.unwrap_or_else(|| "The name has no address".into()))
}

/// Accepts any server certificate; signatures are still checked. Used only
/// when the user turned on "accept invalid upstream certificates".
#[derive(Debug)]
struct DangerousAcceptAny {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for DangerousAcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Trusts no server (the OS store is off and no extra root is set).
#[derive(Debug)]
struct TrustNothing {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for TrustNothing {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(cfg: UpstreamConfig) -> Upstream {
        let up = Upstream {
            policy: Arc::new(Policy::default()),
            os_trust: AtomicBool::new(false),
            response_timeout_ms: Arc::new(AtomicU64::new(millis(RESPONSE_TIMEOUT))),
            cfg: RwLock::new(UpstreamConfig::default()),
            built: RwLock::new(Arc::new(Err("not configured".into()))),
        };
        up.set(cfg);
        up
    }

    fn error_of(up: &Upstream) -> Option<String> {
        up.current().as_ref().as_ref().err().cloned()
    }

    /// Long polls and hanging GETs (push channels, realtime SDKs) wait a
    /// few minutes for an answer: three minutes before a 504.
    #[test]
    fn a_silent_server_is_given_three_minutes() {
        assert_eq!(RESPONSE_TIMEOUT, Duration::from_secs(180));
        assert_eq!(
            crate::handler::RESPONSE_TIMEOUT_TEXT,
            "The server didn't answer within 3 minutes"
        );
    }

    #[test]
    fn roots_check_gives_the_same_reasons_as_the_engine() {
        assert!(
            check_roots_pem(&vec![b'a'; MAX_ROOTS_PEM + 1])
                .unwrap_err()
                .contains("1 MiB")
        );
        assert!(
            check_roots_pem(b"not a certificate")
                .unwrap_err()
                .contains("no certificate")
        );
        let ca = rcgen::generate_simple_self_signed(vec!["ca.test".into()]).unwrap();
        assert_eq!(check_roots_pem(ca.cert.pem().as_bytes()), Ok(1));
    }

    #[test]
    fn bad_roots_fail_closed() {
        let big = up(UpstreamConfig {
            extra_roots_pem: Some(vec![b'a'; MAX_ROOTS_PEM + 1]),
            ..UpstreamConfig::default()
        });
        assert!(error_of(&big).unwrap().contains("1 MiB"));
        let none = up(UpstreamConfig {
            extra_roots_pem: Some(b"not a certificate".to_vec()),
            ..UpstreamConfig::default()
        });
        assert!(error_of(&none).unwrap().contains("no certificate"));
        let fine = up(UpstreamConfig::default());
        assert_eq!(error_of(&fine), None);
    }

    #[test]
    fn debug_hides_the_roots() {
        let cfg = UpstreamConfig {
            extra_roots_pem: Some(b"-----BEGIN CERTIFICATE-----".to_vec()),
            ..UpstreamConfig::default()
        };
        let text = format!("{cfg:?}");
        assert!(!text.contains("BEGIN"), "{text}");
        assert!(text.contains("27 bytes"), "{text}");
    }

    #[test]
    fn ipv6_proxy_hosts_get_brackets() {
        assert_eq!(bracket("::1"), "[::1]");
        assert_eq!(bracket("[::1]"), "[::1]");
        assert_eq!(bracket("proxy.local"), "proxy.local");
    }

    #[tokio::test]
    async fn refused_literal_never_connects() {
        let up = Arc::new(up(UpstreamConfig::default()));
        let slots = ServerSlots::new(Arc::new(Semaphore::new(4)), 4, Duration::from_secs(1));
        let mut conn = UpstreamConnector::new(up, slots);
        let err = conn
            .call("http://127.0.0.1:1/".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("refused"), "{err}");
    }

    /// A server that accepts and holds connections without a byte.
    async fn holder() -> (Uri, Arc<std::sync::Mutex<Vec<TcpStream>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        let h = Arc::clone(&held);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                h.lock().unwrap().push(tcp);
            }
        });
        (format!("http://127.0.0.1:{port}/").parse().unwrap(), held)
    }

    fn loopback_up() -> Arc<Upstream> {
        let up = up(UpstreamConfig::default());
        up.policy.set_allow_loopback(true);
        Arc::new(up)
    }

    fn is_busy(e: &BoxError) -> bool {
        e.downcast_ref::<ServerBusy>().is_some()
    }

    #[tokio::test]
    async fn server_connections_are_capped_and_given_back() {
        assert_eq!(
            (MAX_SERVER_CONNECTIONS, MAX_SERVER_PER_LISTENER),
            (1024, 512)
        );
        let up = loopback_up();
        let (uri, _held) = holder().await;
        let total = Arc::new(Semaphore::new(2));
        let slots = ServerSlots::new(Arc::clone(&total), 2, Duration::from_millis(100));
        let mut conn = UpstreamConnector::new(Arc::clone(&up), slots);
        let one = conn.call(uri.clone()).await.unwrap();
        let _two = conn.call(uri.clone()).await.unwrap();
        let err = conn.call(uri.clone()).await.err().unwrap();
        assert!(is_busy(&err), "{err}");
        drop(one);
        assert!(conn.call(uri).await.is_ok(), "a permit came back");
    }

    #[tokio::test]
    async fn a_listener_share_caps_before_the_engine() {
        let up = loopback_up();
        let (uri, _held) = holder().await;
        let total = Arc::new(Semaphore::new(4));
        let wait = Duration::from_millis(100);
        let mut a = UpstreamConnector::new(
            Arc::clone(&up),
            ServerSlots::new(Arc::clone(&total), 1, wait),
        );
        let mut b = UpstreamConnector::new(
            Arc::clone(&up),
            ServerSlots::new(Arc::clone(&total), 1, wait),
        );
        let _a1 = a.call(uri.clone()).await.unwrap();
        assert!(is_busy(&a.call(uri.clone()).await.err().unwrap()));
        assert!(b.call(uri).await.is_ok(), "another listener still has room");
    }

    #[tokio::test]
    async fn a_server_that_never_answers_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (uri, _held) = holder().await;
        let port = uri.port_u16().unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut w = Watched::new(tcp, Duration::from_millis(100));
        w.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 8];
        let err = tokio::time::timeout(Duration::from_secs(5), w.read(&mut buf))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(is_response_timeout(&err), "{err}");
    }
}
