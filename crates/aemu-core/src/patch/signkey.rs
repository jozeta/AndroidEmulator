//! The local APK signing key (M7 D19.6, §8.4): an RSA 3072 key made with
//! aws-lc-rs once, after the user's confirm, kept only in the `KeyStore`
//! as account [`APK_SIGNING_ACCOUNT`] (`<data>/keys/apk-signing.key`,
//! owner-only), and its public self-signed certificate
//! (`CN=AndroidEmulator debug`, 30 years) in `<data>/signing/cert.der`.
//!
//! The private key is read into `SecretBytes` for one signing and dropped
//! after it; it is never in settings, logs, `Debug`, workspaces, exports
//! or MCP answers. The certificate is made by rcgen through our own
//! [`rcgen::SigningKey`] over aws-lc-rs's key, so rcgen never holds a copy
//! of the private key.

use aemu_platform::{KeyStore, KeyStoreError, SecretBytes};
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

/// The `KeyStore` account of the APK signing key.
pub const APK_SIGNING_ACCOUNT: &str = "apk-signing";
/// The certificate's file name in `AppPaths::signing`.
pub const CERT_FILE: &str = "cert.der";
/// The certificate's subject common name.
pub const SIGNING_CN: &str = "AndroidEmulator debug";
/// How long the certificate is valid, in years.
pub const CERT_YEARS: i32 = 30;
/// The confirm before the key is made (D19.6).
pub const CREATE_KEY_CONFIRM: &str = "Create a local signing key? Patched apps are signed with it.";
/// The warning of "Replace signing key…" (D19.6).
pub const REPLACE_KEY_CONFIRM: &str = "Replace the signing key? Apps signed with the old key must be uninstalled from a device before a build signed with the new key can be installed there, and their data on the device is removed then. Patched APKs already made keep the old signature.";
/// The answer of a patch asked for before there is a key.
pub const NO_KEY: &str = "Create a local signing key first";
/// The largest certificate file read.
const MAX_CERT_BYTES: u64 = 64 * 1024;

/// One key change or signing at a time, so a signing never reads a new key
/// with the old certificate.
pub(crate) static KEY_TURN: Mutex<()> = Mutex::new(());

/// Why a key or certificate step failed. No text holds key bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatchError {
    #[error("{NO_KEY}")]
    NoKey,
    #[error("A local signing key exists already")]
    KeyExists,
    #[error("The signing key couldn't be made")]
    Generate,
    #[error("The signing certificate couldn't be read")]
    Cert,
    #[error("{0}")]
    Store(KeyStoreError),
    #[error("{0}")]
    Io(String),
}

impl PatchError {
    /// The error as the app shows it.
    pub(crate) fn user(&self) -> aemu_sdk::UserError {
        let next = match self {
            PatchError::NoKey => CREATE_KEY_CONFIRM,
            PatchError::KeyExists => "Use Replace signing key… to make a new one.",
            PatchError::Cert => "Replace the signing key to make a new certificate.",
            _ => "Nothing was changed. Try again.",
        };
        crate::state::uerr(self.to_string(), next, "")
    }
}

/// The key and its certificate for one signing: the key wiped when this is
/// dropped. `Debug` shows lengths only.
pub(crate) struct SigningKey {
    pub(crate) key: SecretBytes,
    pub(crate) cert: Vec<u8>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SigningKey(key: {} bytes, cert: {} bytes)",
            self.key.expose().len(),
            self.cert.len()
        )
    }
}

/// A new RSA 3072 key as PKCS#8 DER, wiped when dropped.
pub(crate) fn generate_rsa3072_pkcs8() -> Result<Zeroizing<Vec<u8>>, PatchError> {
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    let pair = KeyPair::generate(KeySize::Rsa3072).map_err(|_| PatchError::Generate)?;
    let der = pair.as_der().map_err(|_| PatchError::Generate)?;
    Ok(Zeroizing::new(der.as_ref().to_vec()))
}

/// rcgen's signer over aws-lc-rs's RSA key (PKCS#1 v1.5, SHA-256).
struct CertSigner {
    pair: aws_lc_rs::rsa::KeyPair,
}

impl rcgen::PublicKeyData for CertSigner {
    fn der_bytes(&self) -> &[u8] {
        use aws_lc_rs::signature::KeyPair;
        self.pair.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_RSA_SHA256
    }
}

impl rcgen::SigningKey for CertSigner {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let mut sig = vec![0u8; self.pair.public_modulus_len()];
        self.pair
            .sign(&aws_lc_rs::signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
            .map_err(|_| rcgen::Error::RingUnspecified)?;
        Ok(sig)
    }
}

/// `t` moved `years` on (28 February for a 29 February that doesn't exist
/// then).
fn years_later(t: OffsetDateTime, years: i32) -> OffsetDateTime {
    let y = t.year().saturating_add(years);
    t.replace_year(y)
        .or_else(|_| t.replace_day(28).and_then(|d| d.replace_year(y)))
        .unwrap_or_else(|_| t + Duration::days(i64::from(years) * 366))
}

/// The self-signed certificate of `pkcs8`: `CN=AndroidEmulator debug`,
/// valid from a day before `now` for [`CERT_YEARS`] years, a 16-byte random
/// serial, key usage digitalSignature.
pub(crate) fn self_signed_cert(pkcs8: &[u8], now: OffsetDateTime) -> Result<Vec<u8>, PatchError> {
    let pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(pkcs8).map_err(|_| PatchError::Generate)?;
    let signer = CertSigner { pair };
    let mut serial = [0u8; 16];
    aws_lc_rs::rand::fill(&mut serial).map_err(|_| PatchError::Generate)?;
    if let Some(first) = serial.first_mut() {
        // A positive serial.
        *first &= 0x7f;
    }
    let start = now
        .replace_nanosecond(0)
        .map_err(|_| PatchError::Generate)?
        - Duration::days(1);
    let mut params = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, SIGNING_CN);
    params.distinguished_name = dn;
    params.not_before = start;
    params.not_after = years_later(start, CERT_YEARS);
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let cert = params
        .self_signed(&signer)
        .map_err(|_| PatchError::Generate)?;
    Ok(cert.der().to_vec())
}

/// Writes the certificate through a temporary file renamed into place.
fn write_cert(cert_path: &Path, der: &[u8]) -> Result<(), PatchError> {
    if let Some(dir) = cert_path.parent() {
        aemu_platform::ensure_owner_only_dir(dir).map_err(|e| PatchError::Io(e.to_string()))?;
    }
    crate::proxy::write_replacing(cert_path, |out| {
        std::io::Write::write_all(out, der).map_err(|e| e.to_string())
    })
    .map_err(PatchError::Io)
}

/// Makes the signing key (only when there is none: `put_new`) and writes
/// its certificate to `cert_path`. Nothing is kept when either fails.
pub fn create_signing_key(store: &dyn KeyStore, cert_path: &Path) -> Result<(), PatchError> {
    let _turn = KEY_TURN.lock().unwrap_or_else(|e| e.into_inner());
    let key = generate_rsa3072_pkcs8()?;
    let cert = self_signed_cert(&key, OffsetDateTime::now_utc())?;
    store
        .put_new(APK_SIGNING_ACCOUNT, &key)
        .map_err(|e| match e {
            KeyStoreError::AlreadyExists => PatchError::KeyExists,
            e => PatchError::Store(e),
        })?;
    if let Err(e) = write_cert(cert_path, &cert) {
        let _ = store.delete(APK_SIGNING_ACCOUNT);
        return Err(e);
    }
    Ok(())
}

/// Replaces the signing key and its certificate (or makes them when there
/// is none). On a failed certificate write the old key is put back.
pub fn replace_signing_key(store: &dyn KeyStore, cert_path: &Path) -> Result<(), PatchError> {
    let _turn = KEY_TURN.lock().unwrap_or_else(|e| e.into_inner());
    let key = generate_rsa3072_pkcs8()?;
    let cert = self_signed_cert(&key, OffsetDateTime::now_utc())?;
    let old = store.get(APK_SIGNING_ACCOUNT).map_err(PatchError::Store)?;
    store
        .put(APK_SIGNING_ACCOUNT, &key)
        .map_err(PatchError::Store)?;
    if let Err(e) = write_cert(cert_path, &cert) {
        let _ = match &old {
            Some(old) => store.put(APK_SIGNING_ACCOUNT, old.expose()),
            None => store.delete(APK_SIGNING_ACCOUNT),
        };
        return Err(e);
    }
    Ok(())
}

/// The public certificate (DER) at `cert_path`: a plain file (never a link)
/// of at most 64 KiB.
pub fn signing_cert_der(cert_path: &Path) -> Result<Vec<u8>, PatchError> {
    let meta = std::fs::symlink_metadata(cert_path).map_err(|_| PatchError::Cert)?;
    if !meta.is_file() || meta.len() > MAX_CERT_BYTES {
        return Err(PatchError::Cert);
    }
    let mut der = Vec::new();
    std::fs::File::open(cert_path)
        .and_then(|f| f.take(MAX_CERT_BYTES + 1).read_to_end(&mut der))
        .map_err(|_| PatchError::Cert)?;
    if der.is_empty() || der.len() as u64 > MAX_CERT_BYTES {
        return Err(PatchError::Cert);
    }
    Ok(der)
}

/// Whether a signing key and its certificate are there.
pub(crate) fn key_present(store: &dyn KeyStore, cert_path: &Path) -> bool {
    matches!(store.get(APK_SIGNING_ACCOUNT), Ok(Some(_))) && signing_cert_der(cert_path).is_ok()
}

/// The key and certificate for one signing ([`PatchError::NoKey`] when
/// there is no key). Call under [`KEY_TURN`].
pub(crate) fn load_signing_key(
    store: &dyn KeyStore,
    cert_path: &Path,
) -> Result<SigningKey, PatchError> {
    let key = store
        .get(APK_SIGNING_ACCOUNT)
        .map_err(PatchError::Store)?
        .ok_or(PatchError::NoKey)?;
    let cert = signing_cert_der(cert_path)?;
    Ok(SigningKey { key, cert })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_platform::MemoryKeyStore;

    #[test]
    fn key_der_fits_max_secret() {
        assert!(generate_rsa3072_pkcs8().unwrap().len() <= aemu_platform::MAX_SECRET);
    }

    #[test]
    fn key_debug_redacted() {
        let key = generate_rsa3072_pkcs8().unwrap();
        let cert = self_signed_cert(&key, OffsetDateTime::now_utc()).unwrap();
        let k = SigningKey {
            key: SecretBytes::new(key.to_vec()),
            cert,
        };
        let text = format!("{k:?}");
        assert!(text.starts_with("SigningKey(key: "), "{text}");
        assert!(text.contains(&format!("{} bytes", key.len())));
        // No byte run of the key shows, in any common form.
        let hex: String = key.iter().take(8).map(|b| format!("{b:02x}")).collect();
        assert!(!text.contains(&hex));
        assert!(!text.contains(&format!("{:?}", &key[..8])));
        // The errors never carry key bytes either.
        for e in [PatchError::NoKey, PatchError::Generate, PatchError::Cert] {
            assert!(!format!("{e:?} {e}").contains(&hex));
        }
    }

    #[test]
    fn cert_cn_and_30_year_validity() {
        let key = generate_rsa3072_pkcs8().unwrap();
        let now = OffsetDateTime::now_utc();
        let der = self_signed_cert(&key, now).unwrap();
        let (rest, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(rest.is_empty());
        let subject: Vec<String> = cert
            .subject()
            .iter_attributes()
            .map(|a| a.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(subject, [SIGNING_CN]);
        let cn = cert.subject().iter_common_name().next().unwrap();
        assert_eq!(cn.as_str().unwrap(), SIGNING_CN);
        assert_eq!(cert.subject(), cert.issuer(), "self-signed");
        let not_before = cert.validity().not_before.to_datetime();
        let not_after = cert.validity().not_after.to_datetime();
        assert!(not_before <= now && not_before > now - Duration::days(2));
        assert_eq!(not_after.year() - not_before.year(), 30);
        assert_eq!(not_after.month(), not_before.month());
        assert!(not_after - not_before >= Duration::days(365 * 30 + 7));
        assert_eq!(
            cert.public_key().algorithm.algorithm,
            x509_parser::oid_registry::OID_PKCS1_RSAENCRYPTION
        );
        assert_eq!(
            cert.signature_algorithm.algorithm,
            x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA
        );
        // A 29 February start ends on 28 February.
        let leap = time::macros::datetime!(2028-02-29 12:00 UTC);
        assert_eq!(
            years_later(leap, 30),
            time::macros::datetime!(2058-02-28 12:00 UTC)
        );
    }

    #[test]
    fn create_needs_no_key_and_keeps_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("signing").join(CERT_FILE);
        let store = MemoryKeyStore::default();
        assert!(!key_present(&store, &cert));
        assert_eq!(
            load_signing_key(&store, &cert).unwrap_err(),
            PatchError::NoKey
        );
        create_signing_key(&store, &cert).unwrap();
        assert!(key_present(&store, &cert));
        let first = load_signing_key(&store, &cert).unwrap();
        // A second create is refused and changes nothing.
        assert_eq!(
            create_signing_key(&store, &cert).unwrap_err(),
            PatchError::KeyExists
        );
        let again = load_signing_key(&store, &cert).unwrap();
        assert_eq!(first.key.expose(), again.key.expose());
        assert_eq!(first.cert, again.cert);
        // Replace makes a new pair whose certificate is the new key's.
        replace_signing_key(&store, &cert).unwrap();
        let new = load_signing_key(&store, &cert).unwrap();
        assert_ne!(first.key.expose(), new.key.expose());
        assert_ne!(first.cert, new.cert);
        let spki = |k: &SigningKey| {
            use aws_lc_rs::encoding::AsDer;
            use aws_lc_rs::signature::KeyPair;
            let pair = aws_lc_rs::rsa::KeyPair::from_pkcs8(k.key.expose()).unwrap();
            pair.public_key().as_der().unwrap().as_ref().to_vec()
        };
        let parsed = x509_parser::parse_x509_certificate(&new.cert);
        assert!(parsed.is_ok());
        assert_ne!(spki(&first), spki(&new));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(cert.parent().unwrap()), 0o700);
            assert_eq!(mode(&cert), 0o600);
        }
    }

    #[test]
    fn replace_key_warns_uninstall() {
        assert!(REPLACE_KEY_CONFIRM.starts_with("Replace the signing key?"));
        assert!(REPLACE_KEY_CONFIRM.contains("must be uninstalled"));
        assert!(REPLACE_KEY_CONFIRM.contains("data on the device is removed"));
        assert_eq!(
            CREATE_KEY_CONFIRM,
            "Create a local signing key? Patched apps are signed with it."
        );
    }

    #[test]
    fn cert_file_is_capped_and_never_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.der");
        std::fs::write(&big, vec![0u8; (MAX_CERT_BYTES + 1) as usize]).unwrap();
        assert_eq!(signing_cert_der(&big).unwrap_err(), PatchError::Cert);
        assert_eq!(
            signing_cert_der(&dir.path().join("none")).unwrap_err(),
            PatchError::Cert
        );
        #[cfg(unix)]
        {
            let real = dir.path().join("real.der");
            std::fs::write(&real, b"x").unwrap();
            let link = dir.path().join("link.der");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert_eq!(signing_cert_der(&link).unwrap_err(), PatchError::Cert);
            assert_eq!(signing_cert_der(&real).unwrap(), b"x");
        }
    }
}
