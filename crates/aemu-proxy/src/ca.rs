//! Leaf certificates for intercepted hosts, signed by the device's CA.
//!
//! Instead of hudsucker's `RcgenAuthority` (which reuses the CA's own key
//! as every leaf's key and gives leaves a year regardless of the CA): each
//! listener has its own leaf key (P-256, in memory only), leaves carry the
//! Authority Key Identifier, and a leaf never outlives its CA. Signed
//! configurations are cached per host, at most `cap` of them.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use hudsucker::certificate_authority::CertificateAuthority;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber, string::Ia5String,
};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use time::OffsetDateTime;

use crate::engine::ProxyError;

/// Leaf certificates the cache keeps (per listener).
pub(crate) const LEAF_CACHE: usize = 1_000;
/// A leaf's longest life (shorter when the CA expires sooner).
const LEAF_LIFE: time::Duration = time::Duration::days(365);
/// Leaves start a minute in the past (clock skew).
const BACKDATE: time::Duration = time::Duration::minutes(1);
/// A cached configuration is made again after this.
const CACHE_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// The longest common name (X.520 upper bound); longer hosts get none.
const MAX_CN: usize = 64;

pub(crate) struct LeafAuthority {
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    ca_expires: OffsetDateTime,
    provider: Arc<CryptoProvider>,
    cache: Mutex<Cache>,
    cap: usize,
    /// For a host no leaf can be made for: the handshake fails.
    refuse: Arc<ServerConfig>,
}

#[derive(Default)]
struct Cache {
    map: HashMap<String, (Arc<ServerConfig>, Instant)>,
    order: VecDeque<String>,
}

impl LeafAuthority {
    /// Checks that the issuer can sign (a test leaf) and that its CA hasn't
    /// expired.
    pub fn new(
        issuer: Issuer<'static, KeyPair>,
        ca_expires: OffsetDateTime,
        cap: usize,
    ) -> Result<LeafAuthority, ProxyError> {
        if ca_expires <= OffsetDateTime::now_utc() {
            return Err(ProxyError::Ca(
                "The certificate identity has expired".into(),
            ));
        }
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ProxyError::Ca(format!("A leaf key can't be made: {e}")))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let refuse = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| ProxyError::Ca(e.to_string()))?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCert)),
        );
        let authority = LeafAuthority {
            issuer,
            leaf_key,
            ca_expires,
            provider,
            cache: Mutex::new(Cache::default()),
            cap: cap.max(1),
            refuse,
        };
        authority
            .config(&authority.leaf("localhost")?)
            .map_err(|e| ProxyError::Ca(format!("The CA can't sign: {e}")))?;
        Ok(authority)
    }

    /// A leaf for `host` (a DNS name or an IP address).
    fn leaf(&self, host: &str) -> Result<CertificateDer<'static>, ProxyError> {
        let sign_err = |e: rcgen::Error| ProxyError::Ca(format!("The CA can't sign: {e}"));
        let mut params = CertificateParams::default();
        let now = OffsetDateTime::now_utc();
        params.not_before = now - BACKDATE;
        params.not_after = (now + LEAF_LIFE).min(self.ca_expires);
        params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let mut dn = DistinguishedName::new();
        if bare.len() <= MAX_CN {
            dn.push(DnType::CommonName, bare);
        }
        params.distinguished_name = dn;
        let san = match bare.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(
                Ia5String::try_from(bare.to_string())
                    .map_err(|_| ProxyError::Ca("The host name isn't plain ASCII".into()))?,
            ),
        };
        params.subject_alt_names = vec![san];
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(sign_err)?;
        Ok(cert.der().clone())
    }

    fn config(&self, leaf: &CertificateDer<'static>) -> Result<Arc<ServerConfig>, rustls::Error> {
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![leaf.clone()], key)?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    /// The server configuration for `host`, from the cache when there.
    pub fn config_for(&self, host: &str) -> Arc<ServerConfig> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((cfg, made)) = cache.map.get(&key)
                && made.elapsed() < CACHE_TTL
            {
                return Arc::clone(cfg);
            }
        }
        let made = self
            .leaf(&key)
            .map_err(|e| e.to_string())
            .and_then(|leaf| self.config(&leaf).map_err(|e| e.to_string()));
        let cfg = match made {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!(host = %key, error = %e, "no leaf certificate for a host");
                return Arc::clone(&self.refuse);
            }
        };
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache
            .map
            .insert(key.clone(), (Arc::clone(&cfg), Instant::now()))
            .is_none()
        {
            cache.order.push_back(key);
        }
        while cache.map.len() > self.cap {
            let Some(old) = cache.order.pop_front() else {
                break;
            };
            cache.map.remove(&old);
        }
        cfg
    }

    #[cfg(test)]
    fn cached(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .len()
    }
}

impl CertificateAuthority for LeafAuthority {
    async fn gen_server_config(&self, authority: &http::uri::Authority) -> Arc<ServerConfig> {
        self.config_for(authority.host())
    }
}

/// 16 random bytes, positive and without a leading zero byte (a minimal
/// DER integer).
fn random_serial() -> Result<[u8; 16], ProxyError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|_| ProxyError::Ca("The random generator failed".into()))?;
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(bytes)
}

/// Offers no certificate, so the handshake fails.
#[derive(Debug)]
struct NoCert;

impl ResolvesServerCert for NoCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use rcgen::BasicConstraints;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::prelude::*;

    use super::*;

    struct Ca {
        der: Vec<u8>,
        key_pem: String,
        expires: OffsetDateTime,
    }

    fn ca(days: i64) -> Ca {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - ::time::Duration::days(1);
        let expires = (now + ::time::Duration::days(days))
            .replace_nanosecond(0)
            .unwrap();
        params.not_after = expires;
        let cert = params.self_signed(&key).unwrap();
        Ca {
            der: cert.der().to_vec(),
            key_pem: key.serialize_pem(),
            expires,
        }
    }

    fn authority(ca: &Ca, cap: usize) -> LeafAuthority {
        let key = KeyPair::from_pem(&ca.key_pem).unwrap();
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(ca.der.clone()), key).unwrap();
        LeafAuthority::new(issuer, ca.expires, cap).unwrap()
    }

    #[test]
    fn leaf_has_aki_san_and_ends_with_its_ca() {
        let ca = ca(30);
        let auth = authority(&ca, 10);
        let der = auth.leaf("api.example.com").unwrap();
        let (_, leaf) = parse_x509_certificate(&der).unwrap();
        let (_, root) = parse_x509_certificate(&ca.der).unwrap();
        let ski = root
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
                _ => None,
            })
            .unwrap();
        let aki = leaf
            .extensions()
            .iter()
            .find_map(|e| match e.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(a) => {
                    a.key_identifier.as_ref().map(|k| k.0.to_vec())
                }
                _ => None,
            })
            .expect("leaf has an AKI");
        assert_eq!(aki, ski);
        assert!(leaf.validity().not_after.to_datetime() <= ca.expires);
        assert_eq!(leaf.issuer(), root.subject());
        let san = leaf.subject_alternative_name().unwrap().unwrap();
        assert_eq!(
            san.value.general_names,
            vec![GeneralName::DNSName("api.example.com")]
        );
        assert_ne!(
            leaf.public_key().raw,
            root.public_key().raw,
            "the leaf has its own key, not the CA's"
        );
        leaf.verify_signature(Some(root.public_key())).unwrap();
    }

    #[test]
    fn ip_hosts_get_an_ip_san() {
        let auth = authority(&ca(30), 10);
        let der = auth.leaf("[2001:db8::1]").unwrap();
        let (_, leaf) = parse_x509_certificate(&der).unwrap();
        let san = leaf.subject_alternative_name().unwrap().unwrap();
        assert!(matches!(
            san.value.general_names[0],
            GeneralName::IPAddress(b) if b.len() == 16
        ));
    }

    #[test]
    fn long_hosts_get_no_common_name() {
        let auth = authority(&ca(30), 10);
        let host = format!("{}.example.com", "a".repeat(60));
        let der = auth.leaf(&host).unwrap();
        let (_, leaf) = parse_x509_certificate(&der).unwrap();
        assert_eq!(leaf.subject().iter_common_name().count(), 0);
    }

    #[test]
    fn expired_ca_is_refused() {
        let ca = ca(30);
        let key = KeyPair::from_pem(&ca.key_pem).unwrap();
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(ca.der.clone()), key).unwrap();
        let past = OffsetDateTime::now_utc() - ::time::Duration::seconds(1);
        assert!(matches!(
            LeafAuthority::new(issuer, past, 10),
            Err(ProxyError::Ca(_))
        ));
    }

    #[test]
    fn cache_is_bounded() {
        let auth = authority(&ca(30), 3);
        for i in 0..10 {
            auth.config_for(&format!("h{i}.example"));
        }
        assert_eq!(auth.cached(), 3);
        let a = auth.config_for("same.example");
        let b = auth.config_for("SAME.example.");
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn unusable_host_gets_the_refusing_config() {
        let auth = authority(&ca(30), 3);
        let cfg = auth.config_for("bücher.example");
        assert!(Arc::ptr_eq(&cfg, &auth.refuse));
        assert_eq!(auth.cached(), 0);
    }
}
