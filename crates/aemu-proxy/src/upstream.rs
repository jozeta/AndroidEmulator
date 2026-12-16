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
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use http::Uri;
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tower_service::Service;

use crate::dest::{Policy, ResolveError};

type BoxError = Box<dyn StdError + Send + Sync>;
type Stream = TokioIo<TcpStream>;

/// The largest upstream CA file accepted.
pub(crate) const MAX_ROOTS_PEM: usize = 1024 * 1024;
/// How long one TCP connect may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
    cfg: RwLock<UpstreamConfig>,
    /// The built connector, or why the configuration can't be used (then
    /// every connection fails with that text: fail closed).
    built: RwLock<Arc<Result<HttpsConnector<Route>, String>>>,
}

impl Upstream {
    pub fn new(cfg: UpstreamConfig, policy: Arc<Policy>) -> Upstream {
        let up = Upstream {
            policy,
            os_trust: AtomicBool::new(true),
            cfg: RwLock::new(UpstreamConfig::default()),
            built: RwLock::new(Arc::new(Err("not configured".into()))),
        };
        up.set(cfg);
        up
    }

    pub fn set(&self, cfg: UpstreamConfig) {
        let built = build(&cfg, self.os_trust.load(Ordering::SeqCst), &self.policy);
        if let Err(e) = &built {
            tracing::warn!(error = %e, "the upstream settings can't be used");
        }
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = cfg;
        *self.built.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(built);
    }

    /// Off: only the extra roots are trusted (tests never consult the OS
    /// store this way).
    pub fn set_os_trust(&self, on: bool) {
        self.os_trust.store(on, Ordering::SeqCst);
        let cfg = self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        self.set(cfg);
    }

    /// An upstream proxy is set (it resolves names, not us).
    pub fn via_proxy(&self) -> bool {
        self.cfg
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .proxy
            .is_some()
    }

    fn current(&self) -> Arc<Result<HttpsConnector<Route>, String>> {
        Arc::clone(&self.built.read().unwrap_or_else(|e| e.into_inner()))
    }
}

fn build(
    cfg: &UpstreamConfig,
    os_trust: bool,
    policy: &Arc<Policy>,
) -> Result<HttpsConnector<Route>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = match &cfg.extra_roots_pem {
        None => Vec::new(),
        Some(pem) if pem.len() > MAX_ROOTS_PEM => {
            return Err("The upstream CA file is larger than 1 MiB".into());
        }
        Some(pem) => {
            let roots = CertificateDer::pem_slice_iter(pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "The upstream CA file isn't valid PEM".to_string())?;
            if roots.is_empty() {
                return Err("The upstream CA file holds no certificate".into());
            }
            roots
        }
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
        }),
        Some((host, port)) => {
            let uri: Uri = format!("http://{}:{port}", bracket(host))
                .parse()
                .map_err(|_| "The upstream proxy's host isn't valid".to_string())?;
            Route::Tunnel(Tunnel::new(uri, TcpConnect { policy: None }))
        }
    };
    Ok(hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(route))
}

/// An IPv6 literal in brackets, as a URI needs it.
fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// The connector hudsucker's client uses: the current configuration's.
#[derive(Clone)]
pub(crate) struct UpstreamConnector {
    up: Arc<Upstream>,
}

impl UpstreamConnector {
    pub fn new(up: Arc<Upstream>) -> UpstreamConnector {
        UpstreamConnector { up }
    }
}

impl Service<Uri> for UpstreamConnector {
    type Response = MaybeHttpsStream<Stream>;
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
        Box::pin(async move {
            checked?;
            let mut https = match current.as_ref() {
                Ok(https) => https.clone(),
                Err(e) => return Err(format!("Upstream settings: {e}").into()),
            };
            https.call(dst).await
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
            let mut last: Option<BoxError> = None;
            for addr in addrs {
                match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(tcp)) => {
                        let _ = tcp.set_nodelay(true);
                        return Ok(TokioIo::new(tcp));
                    }
                    Ok(Err(e)) => last = Some(Box::new(e)),
                    Err(_) => last = Some("The connection timed out".into()),
                }
            }
            Err(last.unwrap_or_else(|| "The name has no address".into()))
        })
    }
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
            cfg: RwLock::new(UpstreamConfig::default()),
            built: RwLock::new(Arc::new(Err("not configured".into()))),
        };
        up.set(cfg);
        up
    }

    fn error_of(up: &Upstream) -> Option<String> {
        up.current().as_ref().as_ref().err().cloned()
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
        let mut conn = UpstreamConnector::new(up);
        let err = conn
            .call("http://127.0.0.1:1/".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("refused"), "{err}");
    }
}
