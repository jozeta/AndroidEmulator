//! Certificate exports: the public certificate as PEM or DER, and, behind a
//! warning and a password, an encrypted PKCS#12 file with an active
//! identity's private key (the only way a key leaves the keystore).
//!
//! Every export goes to a path the user chose and never replaces a file:
//! the name is claimed with `create_new` (owner-only, 0600) and the bytes
//! are written to a temporary file in the same folder that is renamed over
//! that placeholder, so the name never holds a partial file.

use std::fmt;
use std::io::{self, Write};
use std::path::Path;

use p12_keystore::{
    Certificate, EncryptionAlgorithm, KeyStore as P12KeyStore, KeyStoreEntry, MacAlgorithm,
    PrivateKey, PrivateKeyChain,
};
use zeroize::Zeroizing;

use crate::{CertError, CertStore, IdentityId};

/// The warning shown before a private key is exported.
pub const PKCS12_WARNING: &str = "Anyone with this file and its password can intercept traffic of every device that trusts this certificate. Keep it private and delete it when done.";

/// PBKDF2-HMAC-SHA256 iterations for the key and certificate bags, and
/// PKCS#12 KDF iterations for the MAC (a weak MAC would let the password be
/// guessed quickly, so it gets the same count). OWASP's 2023 figure for
/// PBKDF2-HMAC-SHA256; `p12-keystore` reads files of up to 1 000 000.
const ITERATIONS: u32 = 600_000;

/// The fewest characters an export password may have.
pub const PASSWORD_MIN_CHARS: usize = 12;

/// The form of a public certificate export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicFormat {
    /// Base64 text between `-----BEGIN CERTIFICATE-----` lines (`.pem`, `.crt`).
    Pem,
    /// The binary certificate (`.der`, `.cer`).
    Der,
}

/// A checked PKCS#12 export password, wiped on drop. `Debug` prints
/// `[password]`.
#[derive(Clone)]
pub struct ExportPassword(Zeroizing<String>);

impl ExportPassword {
    /// The password typed twice: refused when shorter than
    /// [`PASSWORD_MIN_CHARS`] characters, when the two differ, or when it
    /// has a character outside Unicode's basic plane (PKCS#12 turns the
    /// password into UCS-2 for its MAC, which can't hold those).
    pub fn new(a: &str, b: &str) -> Result<ExportPassword, &'static str> {
        if a.chars().count() < PASSWORD_MIN_CHARS {
            return Err("Use at least 12 characters");
        }
        if a != b {
            return Err("The passwords don't match");
        }
        if a.chars().any(|c| u32::from(c) > 0xFFFF) {
            return Err("Emoji and some rare symbols can't be used in the password");
        }
        Ok(ExportPassword(Zeroizing::new(a.to_owned())))
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ExportPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[password]")
    }
}

/// Writes the identity's public certificate to `dest` (a new file). Works
/// for rotated and revoked identities too: a certificate is public.
pub fn export_public(
    store: &CertStore,
    id: &IdentityId,
    fmt: PublicFormat,
    dest: &Path,
) -> Result<(), CertError> {
    let bytes = match fmt {
        PublicFormat::Pem => store.cert_pem(id)?.into_bytes(),
        PublicFormat::Der => store.cert_der(id)?,
    };
    write_new_private(dest, &bytes)
}

/// The SHA-256 (64 lower-hex digits) of the DER of the one certificate in
/// `pem`, as an identity's `fingerprint_sha256` is. Refuses (`Parse`) text
/// that is not exactly one PEM `CERTIFICATE` block holding an X.509
/// certificate (only whitespace may follow it). For untrusted input.
pub fn pem_fingerprint(pem: &str) -> Result<String, CertError> {
    let not_one = || CertError::Parse("This is not one certificate".into());
    let (rest, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|_| not_one())?;
    if block.label != "CERTIFICATE" || !rest.iter().all(u8::is_ascii_whitespace) {
        return Err(not_one());
    }
    block.parse_x509().map_err(|_| not_one())?;
    Ok(hex::encode(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &block.contents).as_ref(),
    ))
}

/// Writes the identity's private key and certificate to `dest` (a new
/// file) as PKCS#12: both bags PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC,
/// [`ITERATIONS`]) and an HMAC-SHA-256 MAC, all under `password`. Only for
/// an active identity whose key is in the keystore and matches its
/// certificate.
///
/// `p12-keystore` copies the key into buffers of its own that are not
/// wiped when dropped; ours (`CaKey`, the password, the output) are.
pub fn export_pkcs12(
    store: &CertStore,
    id: &IdentityId,
    password: &ExportPassword,
    dest: &Path,
) -> Result<(), CertError> {
    let key = store.load_key(id)?;
    let der = store.cert_der(id)?;
    let pair = rcgen::KeyPair::try_from(key.expose())
        .map_err(|_| CertError::Parse("The stored key can't be read".into()))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| CertError::Parse("The stored certificate can't be read".into()))?;
    if rcgen::PublicKeyData::subject_public_key_info(&pair) != cert.tbs_certificate.subject_pki.raw
    {
        return Err(CertError::Parse("key does not match certificate".into()));
    }
    drop(pair);

    let build = || -> p12_keystore::Result<Zeroizing<Vec<u8>>> {
        let chain = PrivateKeyChain::new(
            id.as_str(),
            PrivateKey::from_der(key.expose())?,
            [Certificate::from_der(&der)?],
        );
        let mut p12 = P12KeyStore::new();
        p12.add_entry(&alias(store, id), KeyStoreEntry::PrivateKeyChain(chain));
        p12.writer(password.expose())
            .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
            .encryption_iterations(ITERATIONS)
            .mac_algorithm(MacAlgorithm::HmacSha256)
            .mac_iterations(ITERATIONS)
            .write()
            .map(Zeroizing::new)
    };
    // `p12-keystore`'s error text is not passed on: only our fixed text.
    let bytes = build().map_err(|_| CertError::Parse("The PKCS#12 file can't be made".into()))?;
    write_new_private(dest, &bytes)
}

/// The friendly name in the file: the identity's name, or its id when the
/// name has a character PKCS#12's UCS-2 names can't hold.
fn alias(store: &CertStore, id: &IdentityId) -> String {
    store
        .list()
        .iter()
        .find(|i| &i.id == id)
        .map(|i| i.name.as_str())
        .filter(|name| name.chars().all(|c| u32::from(c) <= 0xFFFF))
        .unwrap_or(id.as_str())
        .to_owned()
}

/// Writes `bytes` to `dest`, which must not exist (a file or a link under
/// the name is an error, never followed or replaced). The name is claimed
/// with an empty owner-only file; the bytes go to an owner-only temporary
/// file beside it that is synced and renamed over that placeholder. On any
/// failure both are removed.
fn write_new_private(dest: &Path, bytes: &[u8]) -> Result<(), CertError> {
    let name = dest
        .file_name()
        .ok_or_else(|| CertError::Io(format!("{}: not a file name", dest.display())))?;
    create_private(dest).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            CertError::Io(format!(
                "{}: a file with this name already exists",
                dest.display()
            ))
        } else {
            CertError::Io(format!("{}: {e}", dest.display()))
        }
    })?;
    let mut suffix = [0u8; 8];
    let written = aws_lc_rs::rand::fill(&mut suffix)
        .map_err(|_| io::Error::other("the random number generator failed"))
        .and_then(|()| {
            let mut tmp = name.to_owned();
            tmp.push(format!(".{}.part", hex::encode(suffix)));
            let tmp = dest.with_file_name(tmp);
            replace_placeholder(&tmp, dest, bytes).inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
        });
    written.map_err(|e| {
        let _ = std::fs::remove_file(dest);
        CertError::Io(format!("{}: {e}", dest.display()))
    })
}

/// Writes `bytes` to the new file `tmp` and renames it over our own
/// placeholder `dest`.
fn replace_placeholder(tmp: &Path, dest: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_private(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    // Windows can't rename onto an existing file.
    #[cfg(windows)]
    std::fs::remove_file(dest)?;
    std::fs::rename(tmp, dest)
}

/// A new file, owner-only (0600) from the start on unix.
fn create_private(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_platform::{KeyStore, MemoryKeyStore};
    use p12_keystore::{KeyStore as P12, Pkcs12ImportPolicy};
    use std::path::PathBuf;
    use std::sync::Arc;

    const PASSWORD: &str = "correct horse battery"; // secret-scan:allow

    struct Fixture {
        tmp: tempfile::TempDir,
        keys: Arc<MemoryKeyStore>,
        store: CertStore,
        id: IdentityId,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemoryKeyStore::new());
        let mut store = CertStore::open(&tmp.path().join("certs"), keys.clone()).unwrap();
        let id = store.create("Work").unwrap();
        Fixture {
            tmp,
            keys,
            store,
            id,
        }
    }

    #[test]
    fn pem_fingerprint_is_the_identitys() {
        let f = fixture();
        let pem = f.store.cert_pem(&f.id).unwrap();
        let fp = f
            .store
            .list()
            .iter()
            .find(|i| i.id == f.id)
            .unwrap()
            .fingerprint_sha256
            .clone();
        assert_eq!(pem_fingerprint(&pem).unwrap(), fp);
        assert_eq!(pem_fingerprint(&format!("{pem}\n  \n")).unwrap(), fp);
        // Two certificates, other text after it, another label, garbage.
        assert!(pem_fingerprint(&format!("{pem}{pem}")).is_err());
        assert!(pem_fingerprint(&format!("{pem}x")).is_err());
        assert!(pem_fingerprint(&pem.replace("CERTIFICATE", "PUBLIC KEY")).is_err());
        assert!(
            pem_fingerprint("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
                .is_err()
        );
        assert!(pem_fingerprint("").is_err());
    }

    impl Fixture {
        fn out(&self, name: &str) -> PathBuf {
            self.tmp.path().join(name)
        }

        fn key(&self) -> Vec<u8> {
            self.keys
                .get(&format!("ca-{}", self.id))
                .unwrap()
                .unwrap()
                .expose()
                .to_vec()
        }

        /// The names in the export folder other than the store's own.
        fn exported(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.tmp.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n != "certs")
                .collect();
            names.sort();
            names
        }
    }

    fn password() -> ExportPassword {
        ExportPassword::new(PASSWORD, PASSWORD).unwrap()
    }

    #[test]
    fn pem_and_der_exports_match_the_store() {
        let f = fixture();
        let pem = f.out("ca.pem");
        let der = f.out("ca.der");
        export_public(&f.store, &f.id, PublicFormat::Pem, &pem).unwrap();
        export_public(&f.store, &f.id, PublicFormat::Der, &der).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pem).unwrap(),
            f.store.cert_pem(&f.id).unwrap()
        );
        assert_eq!(
            std::fs::read(&der).unwrap(),
            f.store.cert_der(&f.id).unwrap()
        );
        assert_eq!(f.exported(), ["ca.der", "ca.pem"]);
    }

    #[test]
    fn public_export_of_a_rotated_identity_still_works() {
        let mut f = fixture();
        f.store.rotate(&f.id).unwrap();
        let der = f.out("old.der");
        export_public(&f.store, &f.id, PublicFormat::Der, &der).unwrap();
        assert_eq!(
            std::fs::read(&der).unwrap(),
            f.store.cert_der(&f.id).unwrap()
        );
    }

    #[test]
    fn public_export_never_overwrites() {
        let f = fixture();
        let dest = f.out("ca.pem");
        std::fs::write(&dest, "keep").unwrap();
        assert!(matches!(
            export_public(&f.store, &f.id, PublicFormat::Pem, &dest),
            Err(CertError::Io(_))
        ));
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "keep");
        assert_eq!(f.exported(), ["ca.pem"]);
    }

    #[test]
    fn pkcs12_needs_a_password_of_12() {
        assert_eq!(
            ExportPassword::new("elevenchars", "elevenchars").unwrap_err(),
            "Use at least 12 characters"
        );
        assert_eq!(
            ExportPassword::new("", "").unwrap_err(),
            "Use at least 12 characters"
        );
        // Characters, not bytes: 11 two-byte characters are still too few.
        let short = "é".repeat(11);
        assert_eq!(
            ExportPassword::new(&short, &short).unwrap_err(),
            "Use at least 12 characters"
        );
        assert!(ExportPassword::new("twelve chars", "twelve chars").is_ok());
        let accented = "é".repeat(12);
        assert!(ExportPassword::new(&accented, &accented).is_ok());
    }

    #[test]
    fn mismatched_passwords_are_refused() {
        assert_eq!(
            ExportPassword::new(PASSWORD, "correct horse battery!").unwrap_err(),
            "The passwords don't match"
        );
        assert_eq!(
            ExportPassword::new(PASSWORD, "").unwrap_err(),
            "The passwords don't match"
        );
    }

    #[test]
    fn password_outside_the_basic_plane_is_refused() {
        // PKCS#12 MACs use the password as UCS-2 (BMPString): no emoji.
        let pw = "twelve chars \u{1F512}";
        assert_eq!(
            ExportPassword::new(pw, pw).unwrap_err(),
            "Emoji and some rare symbols can't be used in the password"
        );
    }

    #[test]
    fn export_password_debug_hides_it() {
        let pw = password();
        assert_eq!(format!("{pw:?}"), "[password]");
        assert_eq!(format!("{:?}", Some(pw.clone())), "Some([password])");
        assert!(!format!("{pw:#?}").contains("horse"));
    }

    #[test]
    fn pkcs12_roundtrips_with_the_password() {
        let f = fixture();
        let dest = f.out("ca.p12");
        export_pkcs12(&f.store, &f.id, &password(), &dest).unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        let p12 = P12::from_pkcs12(&bytes, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();
        let (alias, chain) = p12.private_key_chain().unwrap();
        assert_eq!(alias, "Work");
        assert_eq!(chain.key().as_der(), f.key().as_slice());
        assert_eq!(chain.certs().len(), 1);
        assert_eq!(chain.certs()[0].as_der(), f.store.cert_der(&f.id).unwrap());
        // The key is encrypted: its DER is not in the file.
        assert!(!bytes.windows(f.key().len()).any(|w| w == f.key()));
        assert_eq!(f.exported(), ["ca.p12"]);
    }

    #[test]
    fn pkcs12_uses_pbes2_aes256_and_an_hmac_sha256_mac() {
        let f = fixture();
        let dest = f.out("ca.p12");
        export_pkcs12(&f.store, &f.id, &password(), &dest).unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        let has = |oid: &[u8]| bytes.windows(oid.len()).any(|w| w == oid);
        // DER object identifiers (tag 06, length, value).
        let pbes2 = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d,
        ];
        let pbkdf2 = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c,
        ];
        let hmac_sha256 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
        let aes256_cbc = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a,
        ];
        let sha256 = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ];
        for oid in [&pbes2[..], &pbkdf2, &hmac_sha256, &aes256_cbc, &sha256] {
            assert!(has(oid), "{oid:02x?}");
        }
        // No legacy PKCS#12 PBE (pbeWithSHAAnd..., 1.2.840.113549.1.12.1.x)
        // and no SHA-1 MAC.
        let legacy = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01];
        let sha1 = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a];
        assert!(!has(&legacy));
        assert!(!has(&sha1));
        // The iteration count (INTEGER 600 000 = 02 03 09 27 c0) for the
        // key derivation and the MAC.
        let count = [0x02, 0x03, 0x09, 0x27, 0xc0];
        assert!(
            bytes.windows(count.len()).filter(|w| *w == count).count() >= 3,
            "PBKDF2 of both bags and the MAC use {ITERATIONS} iterations"
        );
    }

    #[test]
    fn pkcs12_wrong_password_fails_to_open() {
        let f = fixture();
        let dest = f.out("ca.p12");
        export_pkcs12(&f.store, &f.id, &password(), &dest).unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        for wrong in ["correct horse battery!", "", "CORRECT HORSE BATTERY"] {
            assert!(
                P12::from_pkcs12(&bytes, wrong, Pkcs12ImportPolicy::Strict).is_err(),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn pkcs12_of_a_rotated_identity_is_refused() {
        let mut f = fixture();
        f.store.rotate(&f.id).unwrap();
        let dest = f.out("ca.p12");
        assert_eq!(
            export_pkcs12(&f.store, &f.id, &password(), &dest),
            Err(CertError::NotActive)
        );
        assert!(f.exported().is_empty(), "{:?}", f.exported());
    }

    #[test]
    fn pkcs12_of_a_revoked_or_unknown_identity_is_refused() {
        let mut f = fixture();
        let dest = f.out("ca.p12");
        let unknown = IdentityId::parse("0123456789abcdef").unwrap();
        assert_eq!(
            export_pkcs12(&f.store, &unknown, &password(), &dest),
            Err(CertError::NotFound)
        );
        f.store.revoke(&f.id).unwrap();
        assert_eq!(
            export_pkcs12(&f.store, &f.id, &password(), &dest),
            Err(CertError::NotActive)
        );
        assert!(f.exported().is_empty(), "{:?}", f.exported());
    }

    #[test]
    fn pkcs12_with_a_missing_key_is_refused() {
        let f = fixture();
        f.keys.delete(&format!("ca-{}", f.id)).unwrap();
        let dest = f.out("ca.p12");
        assert_eq!(
            export_pkcs12(&f.store, &f.id, &password(), &dest),
            Err(CertError::KeyMissing)
        );
        assert!(f.exported().is_empty(), "{:?}", f.exported());
    }

    #[test]
    fn pkcs12_never_overwrites() {
        let f = fixture();
        let dest = f.out("ca.p12");
        std::fs::write(&dest, "keep").unwrap();
        let err = export_pkcs12(&f.store, &f.id, &password(), &dest).unwrap_err();
        assert!(matches!(err, CertError::Io(_)), "{err:?}");
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "keep");
        assert_eq!(f.exported(), ["ca.p12"]);
    }

    #[cfg(unix)]
    #[test]
    fn pkcs12_never_writes_through_a_link() {
        let f = fixture();
        let victim = f.out("victim");
        std::fs::write(&victim, "keep").unwrap();
        let dest = f.out("ca.p12");
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        assert!(export_pkcs12(&f.store, &f.id, &password(), &dest).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(std::fs::read_link(&dest).unwrap(), victim);
    }

    #[test]
    fn export_into_a_missing_folder_fails_cleanly() {
        let f = fixture();
        let dest = f.out("missing").join("ca.p12");
        assert!(matches!(
            export_pkcs12(&f.store, &f.id, &password(), &dest),
            Err(CertError::Io(_))
        ));
        assert!(f.exported().is_empty(), "{:?}", f.exported());
    }

    #[cfg(unix)]
    #[test]
    fn pkcs12_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let f = fixture();
        let p12 = f.out("ca.p12");
        let pem = f.out("ca.pem");
        export_pkcs12(&f.store, &f.id, &password(), &p12).unwrap();
        export_public(&f.store, &f.id, PublicFormat::Pem, &pem).unwrap();
        for path in [&p12, &pem] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{path:?}");
        }
    }

    #[test]
    fn errors_hold_no_password_or_key() {
        let mut f = fixture();
        let dest = f.out("ca.p12");
        std::fs::write(&dest, "keep").unwrap();
        let mut errors = vec![export_pkcs12(&f.store, &f.id, &password(), &dest).unwrap_err()];
        f.store.rotate(&f.id).unwrap();
        errors.push(export_pkcs12(&f.store, &f.id, &password(), &f.out("x.p12")).unwrap_err());
        for e in errors {
            for text in [e.to_string(), format!("{e:?}")] {
                assert!(!text.contains("horse"), "{text}");
            }
        }
    }

    /// Dev check: the file opens with the system's OpenSSL (or LibreSSL)
    /// command, which verifies the MAC and decrypts both bags. Skipped where
    /// no `openssl` command is on the PATH.
    #[cfg(unix)]
    #[test]
    fn pkcs12_opens_with_openssl() {
        let f = fixture();
        let dest = f.out("ca.p12");
        export_pkcs12(&f.store, &f.id, &password(), &dest).unwrap();
        let run = |pass: &str, args: &[&str]| {
            std::process::Command::new("openssl")
                .args(["pkcs12", "-passin", "env:AEMU_P12_PASS", "-in"])
                .arg(&dest)
                .args(args)
                .env("AEMU_P12_PASS", pass)
                .output()
        };
        let Ok(out) = run(PASSWORD, &["-info", "-noout"]) else {
            eprintln!("openssl is not on the PATH; skipped");
            return;
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        eprintln!("openssl pkcs12 -info -noout:\n{text}");
        assert!(out.status.success(), "{text}");
        assert!(text.contains("Iteration 600000"), "{text}");
        if text.contains("MAC: ") {
            // OpenSSL 3 and later name the algorithms; LibreSSL only
            // prints "MAC verified OK" (the OID test pins them there).
            assert!(text.contains("MAC: sha256"), "{text}");
            let pbes2 = "PBES2, PBKDF2, AES-256-CBC, Iteration 600000, PRF hmacWithSHA256";
            assert_eq!(text.matches(pbes2).count(), 2, "{text}");
        } else {
            assert!(text.contains("MAC verified OK"), "{text}");
        }
        // The decrypted key is the keystore's (PKCS#8 PEM, as rcgen writes it).
        let key = run(PASSWORD, &["-nocerts", "-nodes"]).unwrap();
        assert!(key.status.success());
        let pem = rcgen::KeyPair::try_from(f.key().as_slice())
            .unwrap()
            .serialize_pem();
        let body = |text: &str| -> String {
            text.lines()
                .skip_while(|l| !l.starts_with("-----BEGIN PRIVATE KEY-----")) // secret-scan:allow
                .take_while(|l| !l.starts_with("-----END"))
                .collect()
        };
        assert_eq!(body(&String::from_utf8_lossy(&key.stdout)), body(&pem));
        assert!(!body(&pem).is_empty());
        let wrong = run("correct horse battery!", &["-info", "-noout"]).unwrap();
        assert!(!wrong.status.success());
    }
}
