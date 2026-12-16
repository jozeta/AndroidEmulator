//! The identity store: metadata in `identities.toml`, public certificates
//! as `<id>.pem` (folder 0700, files 0600), private keys only in the
//! keystore under `ca-<id>` (added with `put_new`, never over an existing
//! entry).
//!
//! Every change is made on a copy of the list and saved atomically before
//! it replaces the list in memory, so a failed save leaves the store as it
//! was. A new key is stored before the metadata that names it; a key is
//! deleted only after the metadata saying it is gone is saved.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aemu_platform::KeyStore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PublicKeyData, SerialNumber,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::CertError;
use crate::identity::{
    CaKey, Identity, IdentityId, IdentityStatus, STORED_NAME_MAX_CHARS, check_name,
    check_stored_name,
};

/// The metadata file in the certs folder.
pub const IDENTITIES_FILE: &str = "identities.toml";
/// The version of [`IDENTITIES_FILE`] this build reads and writes.
const FILE_VERSION: u32 = 1;
/// The largest metadata file read.
const MAX_IDENTITIES_FILE: u64 = 1024 * 1024;
/// The largest certificate file read.
const MAX_PEM_FILE: u64 = 64 * 1024;
/// The organization in every CA subject.
const SUBJECT_ORG: &str = "AndroidEmulator local MITM";
/// How long a CA is valid from its creation.
const VALIDITY: Duration = Duration::days(730);
/// How far `notBefore` is set back, for devices with a clock behind ours.
const BACKDATE: Duration = Duration::days(1);
/// The name of the identity made by [`CertStore::ensure_default`].
const DEFAULT_NAME: &str = "Default";

#[derive(Serialize, Deserialize)]
struct IdentitiesFile {
    version: u32,
    #[serde(default, rename = "identity")]
    identities: Vec<Identity>,
}

/// Certificate identities and their keys.
pub struct CertStore {
    dir: PathBuf,
    keys: Arc<dyn KeyStore>,
    identities: Vec<Identity>,
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertStore")
            .field("dir", &self.dir)
            .field("identities", &self.identities)
            .finish_non_exhaustive()
    }
}

/// A freshly generated CA: its metadata, PEM and key (not stored yet).
struct NewCa {
    identity: Identity,
    pem: String,
    key: KeyPair,
}

impl CertStore {
    /// Opens the store in `dir`, creating the folder (0700) when missing.
    /// A metadata file that can't be read or parsed is an error naming the
    /// file; it is left as it is, never replaced by an empty list.
    pub fn open(dir: &Path, keys: Arc<dyn KeyStore>) -> Result<CertStore, CertError> {
        aemu_platform::ensure_private_dir(dir).map_err(|e| io_error(dir, &e))?;
        let path = dir.join(IDENTITIES_FILE);
        let identities = match read_capped(&path, MAX_IDENTITIES_FILE) {
            Ok(bytes) => parse_identities(&path, &bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(io_error(&path, &e)),
        };
        Ok(CertStore {
            dir: dir.to_owned(),
            keys,
            identities,
        })
    }

    /// Every identity, in the order they were created.
    pub fn list(&self) -> &[Identity] {
        &self.identities
    }

    /// Creates an active identity named `name` (trimmed; see
    /// [`check_name`], and unique). The key goes to the keystore first; if
    /// anything after that fails, the key and certificate are removed again.
    pub fn create(&mut self, name: &str) -> Result<IdentityId, CertError> {
        let name = name.trim();
        check_name(name)?;
        if self.name_taken(name, None) {
            return Err(CertError::InvalidName(
                "An identity with this name already exists",
            ));
        }
        self.add_new(name.to_owned(), VALIDITY, |_, _| {})
    }

    /// Renames an identity (any status). The certificate keeps the name it
    /// was made with.
    pub fn rename(&mut self, id: &IdentityId, name: &str) -> Result<(), CertError> {
        let index = self.index(id)?;
        let name = name.trim();
        check_name(name)?;
        if self.name_taken(name, Some(id)) {
            return Err(CertError::InvalidName(
                "An identity with this name already exists",
            ));
        }
        let mut next = self.identities.clone();
        next[index].name = name.to_owned();
        self.commit(next)
    }

    /// Replaces an active identity: a new one takes its name, the old one is
    /// renamed `<name> (rotated <yyyy-mm-dd>)`, marked rotated, and its key
    /// is deleted from the keystore. If that delete fails, the rotation is
    /// still saved (the old identity can't sign either way) and the error is
    /// returned; [`CertStore::remove`] deletes the key again.
    pub fn rotate(&mut self, id: &IdentityId) -> Result<IdentityId, CertError> {
        let index = self.index(id)?;
        let old = &self.identities[index];
        if old.status != IdentityStatus::Active {
            return Err(CertError::NotActive);
        }
        let name = old.name.clone();
        let rotated_name = self.rotated_name(&name, &local_date());
        let new_id = self.add_new(name, VALIDITY, |next, _| {
            next[index].name = rotated_name;
            next[index].status = IdentityStatus::Rotated;
        })?;
        self.keys.delete(&id.account())?;
        Ok(new_id)
    }

    /// Marks an identity revoked and deletes its key (also for a rotated
    /// one, whose key should already be gone). Revoking twice is harmless.
    pub fn revoke(&mut self, id: &IdentityId) -> Result<(), CertError> {
        let index = self.index(id)?;
        if self.identities[index].status != IdentityStatus::Revoked {
            let mut next = self.identities.clone();
            next[index].status = IdentityStatus::Revoked;
            self.commit(next)?;
        }
        self.keys.delete(&id.account())?;
        Ok(())
    }

    /// Deletes a rotated or revoked identity: its metadata and certificate
    /// file (and its key, should one have been left behind). An active one
    /// is refused.
    pub fn remove(&mut self, id: &IdentityId) -> Result<(), CertError> {
        let index = self.index(id)?;
        if self.identities[index].status == IdentityStatus::Active {
            return Err(CertError::StillActive);
        }
        self.keys.delete(&id.account())?;
        let mut next = self.identities.clone();
        next.remove(index);
        self.commit(next)?;
        let pem = self.pem_path(id);
        match std::fs::remove_file(&pem) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_error(&pem, &e)),
            _ => Ok(()),
        }
    }

    /// The first active identity, or a new one named "Default" (or
    /// "Default 2", … when that name is taken) when there is none. An active
    /// identity whose key is missing is returned as it is, never replaced.
    pub fn ensure_default(&mut self) -> Result<IdentityId, CertError> {
        if let Some(active) = self
            .identities
            .iter()
            .find(|i| i.status == IdentityStatus::Active)
        {
            return Ok(active.id.clone());
        }
        let name = self.unique_name(DEFAULT_NAME);
        self.add_new(name, VALIDITY, |_, _| {})
    }

    /// The identity's certificate as PEM (checked against its fingerprint).
    pub fn cert_pem(&self, id: &IdentityId) -> Result<String, CertError> {
        self.load_cert(id).map(|(pem, _)| pem)
    }

    /// The identity's certificate as DER (checked against its fingerprint).
    pub fn cert_der(&self, id: &IdentityId) -> Result<Vec<u8>, CertError> {
        self.load_cert(id).map(|(_, der)| der)
    }

    /// An issuer that signs with the identity's key. Refused unless the
    /// identity is active; a key missing from the keystore is
    /// [`CertError::KeyMissing`]; a key that isn't the certificate's is
    /// `Parse("key does not match certificate")`; an expired one (by its
    /// recorded date or its certificate's `notAfter`) is
    /// [`CertError::Expired`].
    pub fn issuer(&self, id: &IdentityId) -> Result<rcgen::Issuer<'static, KeyPair>, CertError> {
        let index = self.index(id)?;
        let identity = &self.identities[index];
        if identity.status != IdentityStatus::Active {
            return Err(CertError::NotActive);
        }
        let now = OffsetDateTime::now_utc();
        if identity.expires <= now {
            return Err(CertError::Expired);
        }
        let der = self.cert_der(id)?;
        let key = self.load_key(id)?;
        let pair = KeyPair::try_from(key.expose())
            .map_err(|_| CertError::Parse("The stored key can't be read".into()))?;
        let (_, cert) = x509_parser::parse_x509_certificate(&der)
            .map_err(|_| CertError::Parse("The stored certificate can't be read".into()))?;
        if cert.validity().not_after.to_datetime() <= now {
            return Err(CertError::Expired);
        }
        if pair.subject_public_key_info() != cert.tbs_certificate.subject_pki.raw {
            return Err(CertError::Parse("key does not match certificate".into()));
        }
        rcgen::Issuer::from_ca_cert_der(&der.as_slice().into(), pair)
            .map_err(|e| CertError::Parse(format!("The stored certificate can't be used: {e}")))
    }

    /// The private key of an active identity, from the keystore.
    pub(crate) fn load_key(&self, id: &IdentityId) -> Result<CaKey, CertError> {
        let index = self.index(id)?;
        if self.identities[index].status != IdentityStatus::Active {
            return Err(CertError::NotActive);
        }
        self.keys
            .get(&id.account())?
            .map(CaKey::new)
            .ok_or(CertError::KeyMissing)
    }

    fn index(&self, id: &IdentityId) -> Result<usize, CertError> {
        self.identities
            .iter()
            .position(|i| &i.id == id)
            .ok_or(CertError::NotFound)
    }

    fn name_taken(&self, name: &str, except: Option<&IdentityId>) -> bool {
        self.identities
            .iter()
            .any(|i| i.name == name && Some(&i.id) != except)
    }

    /// `base`, or `base 2`, `base 3`, … whichever is free first.
    fn unique_name(&self, base: &str) -> String {
        if !self.name_taken(base, None) {
            return base.to_owned();
        }
        (2u32..)
            .map(|n| format!("{base} {n}"))
            .find(|name| !self.name_taken(name, None))
            .unwrap_or_else(|| base.to_owned())
    }

    /// `<name> (rotated <date>)`, or with ` 2`, ` 3`, … added, whichever is
    /// free first. The name part is shortened with `…` so the whole always
    /// fits [`STORED_NAME_MAX_CHARS`] (a longer name would make the file
    /// unreadable on the next start).
    fn rotated_name(&self, name: &str, date: &str) -> String {
        let candidate = |n: u32| {
            let suffix = if n < 2 {
                format!(" (rotated {date})")
            } else {
                format!(" (rotated {date}) {n}")
            };
            let room = STORED_NAME_MAX_CHARS.saturating_sub(suffix.chars().count());
            let base = if name.chars().count() <= room {
                name.to_owned()
            } else {
                let mut cut: String = name.chars().take(room.saturating_sub(1)).collect();
                cut.truncate(cut.trim_end().len());
                cut.push('…');
                cut
            };
            format!("{base}{suffix}")
        };
        (1u32..)
            .map(candidate)
            .find(|candidate| !self.name_taken(candidate, None))
            .unwrap_or_else(|| candidate(1))
    }

    fn pem_path(&self, id: &IdentityId) -> PathBuf {
        self.dir.join(format!("{id}.pem"))
    }

    /// Generates a CA named `name`, stores its key (add-only) and
    /// certificate, then saves the list with the new identity appended and
    /// `change` applied. Undoes the key and file if a later step fails.
    fn add_new(
        &mut self,
        name: String,
        validity: Duration,
        change: impl FnOnce(&mut Vec<Identity>, &IdentityId),
    ) -> Result<IdentityId, CertError> {
        let ca = generate(name, validity)?;
        let id = ca.identity.id.clone();
        self.keys.put_new(&id.account(), ca.key.serialized_der())?;
        drop(ca.key);
        let pem_path = self.pem_path(&id);
        let mut next = self.identities.clone();
        change(&mut next, &id);
        next.push(ca.identity);
        let stored =
            write_private_atomic(&pem_path, ca.pem.as_bytes()).and_then(|()| self.commit(next));
        if let Err(e) = stored {
            if let Err(cleanup) = std::fs::remove_file(&pem_path)
                && cleanup.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(path = %pem_path.display(), error = %cleanup, "could not remove the certificate of a failed identity");
            }
            if let Err(cleanup) = self.keys.delete(&id.account()) {
                // The account name only; key bytes are never logged.
                tracing::warn!(account = %id.account(), error = %cleanup, "could not delete the key of a failed identity");
            }
            return Err(e);
        }
        Ok(id)
    }

    /// Saves `next` and makes it the list.
    fn commit(&mut self, next: Vec<Identity>) -> Result<(), CertError> {
        let file = IdentitiesFile {
            version: FILE_VERSION,
            identities: next,
        };
        let text = toml::to_string(&file)
            .map_err(|e| CertError::Parse(format!("The identities can't be saved: {e}")))?;
        write_private_atomic(&self.dir.join(IDENTITIES_FILE), text.as_bytes())?;
        self.identities = file.identities;
        Ok(())
    }

    /// Reads the PEM, checks it holds one certificate whose SHA-256 is the
    /// identity's fingerprint, and returns it with its DER.
    fn load_cert(&self, id: &IdentityId) -> Result<(String, Vec<u8>), CertError> {
        let identity = &self.identities[self.index(id)?];
        let path = self.pem_path(id);
        let bytes = read_capped(&path, MAX_PEM_FILE).map_err(|e| io_error(&path, &e))?;
        let changed =
            || CertError::Parse(format!("{} was changed outside the app", path.display()));
        let pem = String::from_utf8(bytes).map_err(|_| changed())?;
        let (rest, block) =
            x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|_| changed())?;
        if block.label != "CERTIFICATE" || !rest.iter().all(u8::is_ascii_whitespace) {
            return Err(changed());
        }
        if sha256_hex(&block.contents) != identity.fingerprint_sha256 {
            return Err(changed());
        }
        Ok((pem, block.contents))
    }
}

/// Makes a new CA (ECDSA P-256, SHA-256): subject
/// `CN=AndroidEmulator CA (<name>) <id[0..8]>, O=AndroidEmulator local MITM`,
/// valid from a day before now for two years, `CA:true, pathlen:0`, key usage
/// `keyCertSign, cRLSign`, a 16-byte random serial.
fn generate(name: String, validity: Duration) -> Result<NewCa, CertError> {
    let id = IdentityId::random()?;
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| CertError::Parse(format!("The key can't be generated: {e}")))?;
    let created = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|_| CertError::Parse("The clock can't be read".into()))?;
    let expires = created + validity;
    let mut params = CertificateParams::default();
    params.not_before = created - BACKDATE;
    params.not_after = expires;
    params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
    let mut subject = DistinguishedName::new();
    subject.push(
        DnType::CommonName,
        format!("AndroidEmulator CA ({}) {}", cn_name(&name), id.short()),
    );
    subject.push(DnType::OrganizationName, SUBJECT_ORG);
    params.distinguished_name = subject;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = params
        .self_signed(&key)
        .map_err(|e| CertError::Parse(format!("The certificate can't be made: {e}")))?;
    let identity = Identity {
        id,
        name,
        created,
        expires,
        fingerprint_sha256: sha256_hex(cert.der()),
        status: IdentityStatus::Active,
    };
    Ok(NewCa {
        identity,
        pem: cert.pem(),
        key,
    })
}

/// The longest name part of a CN, in characters: with the fixed
/// `AndroidEmulator CA (`, `) ` and the 8-digit id it keeps the CN within
/// X.520's 64 characters.
const CN_NAME_MAX_CHARS: usize = 34;

/// The name as it goes into the CN: whole when it fits, otherwise its first
/// 33 characters and `…`. The store keeps the full name.
fn cn_name(name: &str) -> String {
    if name.chars().count() <= CN_NAME_MAX_CHARS {
        name.to_owned()
    } else {
        let mut part: String = name.chars().take(CN_NAME_MAX_CHARS - 1).collect();
        part.push('…');
        part
    }
}

/// 16 random bytes, positive and without a leading zero byte (a DER INTEGER
/// of exactly 16 bytes).
fn random_serial() -> Result<[u8; 16], CertError> {
    let mut serial = [0u8; 16];
    aws_lc_rs::rand::fill(&mut serial)
        .map_err(|_| CertError::Parse("The random number generator failed".into()))?;
    serial[0] = (serial[0] & 0x7f) | 0x01;
    Ok(serial)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
}

/// Today's date on this computer's clock, `yyyy-mm-dd`.
fn local_date() -> String {
    let now = OffsetDateTime::now_utc();
    let offset =
        UtcOffset::from_whole_seconds(aemu_platform::local_offset_secs(now.unix_timestamp()))
            .unwrap_or(UtcOffset::UTC);
    let date = now.to_offset(offset).date();
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

fn parse_identities(path: &Path, bytes: &[u8]) -> Result<Vec<Identity>, CertError> {
    let bad = |why: String| CertError::Parse(format!("{} can't be read: {why}", path.display()));
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not UTF-8 text".into()))?;
    let file: IdentitiesFile = toml::from_str(text).map_err(|e| bad(e.to_string()))?;
    if file.version != FILE_VERSION {
        return Err(bad(format!("version {} is not supported", file.version)));
    }
    let mut seen = std::collections::HashSet::new();
    for identity in &file.identities {
        if let Err(e) = check_stored_name(&identity.name) {
            return Err(bad(format!(
                "identity {} has a name that is not allowed ({e})",
                identity.id
            )));
        }
        if !seen.insert(&identity.id) {
            return Err(bad(format!("identity {} is listed twice", identity.id)));
        }
    }
    Ok(file.identities)
}

fn io_error(path: &Path, e: &io::Error) -> CertError {
    CertError::Io(format!("{}: {e}", path.display()))
}

/// Reads at most `cap` bytes; a longer file is an error.
fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(cap + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::other("the file is too large"));
    }
    Ok(bytes)
}

/// Writes `bytes` to `path` through a new owner-only (0600) temporary file
/// that is renamed over it. A leftover (or a planted link) under the
/// temporary name is removed first, never written through.
fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), CertError> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io_error(&tmp, &e)),
        _ => {}
    }
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    written.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io_error(path, &e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{CaKey, IdentityStatus};
    use crate::subject_hash_old;
    use aemu_platform::{KeyStoreError, MemoryKeyStore, RefusingKeyStore, SecretBytes};
    use rcgen::PublicKeyData;
    use x509_parser::prelude::*;

    struct Fixture {
        _tmp: tempfile::TempDir,
        dir: PathBuf,
        keys: Arc<MemoryKeyStore>,
        store: CertStore,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("certs");
        let keys = Arc::new(MemoryKeyStore::new());
        let store = CertStore::open(&dir, keys.clone()).unwrap();
        Fixture {
            _tmp: tmp,
            dir,
            keys,
            store,
        }
    }

    impl Fixture {
        fn reopen(&self) -> CertStore {
            CertStore::open(&self.dir, self.keys.clone()).unwrap()
        }

        fn key(&self, id: &IdentityId) -> Option<Vec<u8>> {
            self.keys
                .get(&format!("ca-{id}"))
                .unwrap()
                .map(|s| s.expose().to_vec())
        }

        fn identity(&self, id: &IdentityId) -> Identity {
            self.store
                .list()
                .iter()
                .find(|i| &i.id == id)
                .unwrap()
                .clone()
        }

        fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
            std::fs::read_dir(&self.dir)
                .unwrap()
                .map(|e| {
                    let path = e.unwrap().path();
                    let bytes = std::fs::read(&path).unwrap();
                    (path, bytes)
                })
                .collect()
        }
    }

    /// The forms a key could take in text: lower and upper hex, a slice of
    /// its base64 (as in a PEM), and the `{:?}` of its bytes.
    fn key_forms(key: &[u8]) -> Vec<String> {
        let pem = rcgen::KeyPair::try_from(key).unwrap().serialize_pem();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        vec![
            hex::encode(key),
            hex::encode_upper(key),
            hex::encode(&key[key.len() - 32..]),
            body[20..60].to_owned(),
            format!("{:?}", &key[..16]).trim_end_matches(']').to_owned(),
        ]
    }

    fn assert_no_key(text: &str, key: &[u8]) {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        for form in key_forms(key) {
            assert!(!text.contains(&form), "key form {form:?} in {text}");
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn parsed(der: &[u8]) -> X509Certificate<'_> {
        let (rest, cert) = parse_x509_certificate(der).unwrap();
        assert!(rest.is_empty());
        cert
    }

    #[test]
    fn created_ca_is_a_p256_ca_with_pathlen_0() {
        let mut f = fixture();
        let before = ::time::OffsetDateTime::now_utc();
        let id = f.store.create("Work").unwrap();
        let der = f.store.cert_der(&id).unwrap();
        let cert = parsed(&der);

        let bc = cert.basic_constraints().unwrap().unwrap();
        assert!(bc.critical);
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, Some(0));
        let ku = cert.key_usage().unwrap().unwrap().value;
        assert!(ku.key_cert_sign());
        assert!(ku.crl_sign());
        assert!(!ku.digital_signature());

        assert_eq!(
            cert.signature_algorithm.algorithm,
            x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256
        );
        assert_eq!(
            cert.public_key().algorithm.algorithm,
            x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        );
        let curve = cert
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .unwrap()
            .as_oid()
            .unwrap();
        assert_eq!(curve, x509_parser::oid_registry::OID_EC_P256);

        let not_before = cert.validity().not_before.to_datetime();
        let not_after = cert.validity().not_after.to_datetime();
        let span = not_after - not_before;
        assert!(span >= ::time::Duration::days(730) && span <= ::time::Duration::days(732));
        assert!(not_before <= before - ::time::Duration::hours(23));
        assert!(not_after >= before + ::time::Duration::days(729));

        let cn: Vec<_> = cert
            .subject()
            .iter_common_name()
            .map(|a| a.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            cn,
            vec![format!("AndroidEmulator CA (Work) {}", &id.as_str()[..8])]
        );
        let o: Vec<_> = cert
            .subject()
            .iter_organization()
            .map(|a| a.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(o, vec!["AndroidEmulator local MITM".to_owned()]);
        assert_eq!(cert.subject().as_raw(), cert.issuer().as_raw());
        assert_eq!(cert.raw_serial().len(), 16);
        assert!(cert.raw_serial()[0] < 0x80 && cert.raw_serial()[0] != 0);

        let identity = f.identity(&id);
        assert_eq!(identity.name, "Work");
        assert_eq!(identity.status, IdentityStatus::Active);
        assert_eq!(identity.expires, not_after);
        assert!(identity.created >= before - ::time::Duration::seconds(1));
        assert_eq!(f.store.list().len(), 1);

        // The certificate verifies against its own key (self-signed).
        assert!(cert.verify_signature(None).is_ok());
        // Two CAs never share a serial or an id.
        let other = f.store.create("Other").unwrap();
        assert_ne!(other, id);
        let other_der = f.store.cert_der(&other).unwrap();
        assert_ne!(parsed(&other_der).raw_serial(), cert.raw_serial());
    }

    #[test]
    fn fingerprint_is_sha256_of_der() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let der = f.store.cert_der(&id).unwrap();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
        let identity = f.identity(&id);
        assert_eq!(identity.fingerprint_sha256, hex::encode(digest.as_ref()));
        assert_eq!(identity.fingerprint_sha256.len(), 64);
        // The PEM is the same certificate.
        let pem = f.store.cert_pem(&id).unwrap();
        let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert_eq!(p.label, "CERTIFICATE");
        assert_eq!(p.contents, der);
    }

    #[test]
    fn key_goes_to_the_keystore_only() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let key = f.key(&id).expect("key in the keystore");
        let pair = rcgen::KeyPair::try_from(key.as_slice()).unwrap();
        assert!(pair.is_compatible(&rcgen::PKCS_ECDSA_P256_SHA256));
        let files = f.files();
        assert_eq!(files.len(), 2, "{files:?}");
        for (path, bytes) in &files {
            assert!(!contains(bytes, b"PRIVATE KEY"), "{path:?}");
            assert!(!contains(bytes, &key), "{path:?}");
            assert!(!contains(bytes, &key[key.len() - 32..]), "{path:?}");
            assert_no_key(&String::from_utf8_lossy(bytes), &key);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&f.dir), 0o700);
            for (path, _) in &files {
                assert_eq!(mode(path), 0o600, "{path:?}");
            }
        }
    }

    #[test]
    fn identities_file_holds_no_key() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let rotated = f.store.rotate(&id).unwrap();
        let key = f.key(&rotated).unwrap();
        let text = std::fs::read_to_string(f.dir.join(IDENTITIES_FILE)).unwrap();
        assert!(text.contains(id.as_str()) && text.contains(rotated.as_str()));
        assert!(text.contains("Work"));
        assert_no_key(&text, &key);
        assert!(!text.to_lowercase().contains("key"), "{text}");
    }

    #[test]
    fn identity_debug_and_errors_hold_no_key() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let key = f.key(&id).unwrap();
        let ca_key = CaKey::new(SecretBytes::new(key.clone()));
        assert_eq!(format!("{ca_key:?}"), "[private key]");
        assert_eq!(format!("{ca_key}"), "[private key]");
        assert_eq!(ca_key.expose(), key.as_slice());
        let mut shown = vec![
            format!("{:?}", f.identity(&id)),
            format!("{:?}", f.store.list()),
            format!("{:?}", f.store.issuer(&id).unwrap()),
        ];
        for e in [
            CertError::Keystore(KeyStoreError::Denied),
            CertError::Keystore(KeyStoreError::Unavailable("Keychain error -1".into())),
            CertError::Keystore(KeyStoreError::AlreadyExists),
            CertError::KeyMissing,
            CertError::NotActive,
            CertError::Expired,
            CertError::NotFound,
            CertError::StillActive,
            CertError::InvalidName("Enter a name"),
            CertError::Io("x".into()),
            CertError::Parse("key does not match certificate".into()),
        ] {
            shown.push(format!("{e:?}"));
            shown.push(e.to_string());
        }
        // Errors the store itself produced.
        f.keys.put(&format!("ca-{id}"), b"not a key").unwrap();
        let bad = f.store.issuer(&id).unwrap_err();
        shown.push(format!("{bad:?} {bad}"));
        for text in &shown {
            assert_no_key(text, &key);
            assert!(!text.contains("not a key"), "{text}");
        }
    }

    #[test]
    fn reopen_reads_the_same_identities() {
        let mut f = fixture();
        let a = f.store.create("Alpha").unwrap();
        let b = f.store.create("Beta").unwrap();
        f.store.rename(&a, "Gamma").unwrap();
        f.store.revoke(&b).unwrap();
        let c = f.store.rotate(&a).unwrap();
        let reopened = f.reopen();
        assert_eq!(reopened.list(), f.store.list());
        assert_eq!(reopened.list().len(), 3);
        assert_eq!(
            reopened.cert_der(&c).unwrap(),
            f.store.cert_der(&c).unwrap()
        );
        assert!(reopened.issuer(&c).is_ok());
    }

    fn today() -> String {
        let now = ::time::OffsetDateTime::now_utc();
        let offset = ::time::UtcOffset::from_whole_seconds(aemu_platform::local_offset_secs(
            now.unix_timestamp(),
        ))
        .unwrap();
        let d = now.to_offset(offset).date();
        format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
    }

    #[test]
    fn rotate_marks_old_rotated_and_deletes_its_key() {
        let mut f = fixture();
        let old = f.store.create("Work").unwrap();
        let other = f.store.create("Other").unwrap();
        let new = f.store.rotate(&old).unwrap();
        assert_ne!(new, old);

        let old_identity = f.identity(&old);
        assert_eq!(old_identity.status, IdentityStatus::Rotated);
        assert_eq!(old_identity.name, format!("Work (rotated {})", today()));
        let new_identity = f.identity(&new);
        assert_eq!(new_identity.status, IdentityStatus::Active);
        assert_eq!(new_identity.name, "Work");
        assert!(f.key(&old).is_none());
        assert!(f.key(&new).is_some());
        assert!(f.key(&other).is_some());
        assert_eq!(f.store.issuer(&old).unwrap_err(), CertError::NotActive);
        assert!(f.store.issuer(&new).is_ok());
        assert_eq!(f.store.rotate(&old).unwrap_err(), CertError::NotActive);
        // The old public certificate is kept (devices may still hold it).
        assert!(f.store.cert_der(&old).is_ok());

        // A second rotation on the same day gets a distinct name.
        let newer = f.store.rotate(&new).unwrap();
        assert_eq!(f.identity(&newer).name, "Work");
        assert_eq!(
            f.identity(&new).name,
            format!("Work (rotated {}) 2", today())
        );
        let names: std::collections::HashSet<_> =
            f.store.list().iter().map(|i| i.name.clone()).collect();
        assert_eq!(names.len(), f.store.list().len());
        assert_eq!(
            f.store
                .rotate(&IdentityId::parse("0000000000000000").unwrap())
                .unwrap_err(),
            CertError::NotFound
        );
    }

    #[test]
    fn rotated_and_new_identity_have_different_hashes() {
        let mut f = fixture();
        let old = f.store.create("Work").unwrap();
        let new = f.store.rotate(&old).unwrap();
        let hash = |s: &CertStore, id| subject_hash_old(&s.cert_der(id).unwrap()).unwrap();
        assert_ne!(hash(&f.store, &old), hash(&f.store, &new));

        // Rename, then create a new identity with the old name.
        let a = f.store.create("Lab").unwrap();
        f.store.rename(&a, "Lab old").unwrap();
        let b = f.store.create("Lab").unwrap();
        assert_ne!(hash(&f.store, &a), hash(&f.store, &b));
    }

    #[test]
    fn revoked_identity_refuses_to_sign() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        f.store.revoke(&id).unwrap();
        assert_eq!(f.identity(&id).status, IdentityStatus::Revoked);
        assert_eq!(f.identity(&id).name, "Work");
        assert!(f.key(&id).is_none());
        assert_eq!(f.store.issuer(&id).unwrap_err(), CertError::NotActive);
        assert_eq!(f.store.rotate(&id).unwrap_err(), CertError::NotActive);
        // Revoking again is harmless; it stays revoked after a reopen.
        f.store.revoke(&id).unwrap();
        let reopened = f.reopen();
        assert_eq!(reopened.list()[0].status, IdentityStatus::Revoked);
        assert_eq!(reopened.issuer(&id).unwrap_err(), CertError::NotActive);
        // A rotated identity can be revoked too.
        let a = f.store.create("A").unwrap();
        f.store.rotate(&a).unwrap();
        f.store.revoke(&a).unwrap();
        assert_eq!(f.identity(&a).status, IdentityStatus::Revoked);
    }

    #[test]
    fn issuer_with_mismatched_key_is_refused() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        f.keys
            .put(&format!("ca-{id}"), other.serialized_der())
            .unwrap();
        assert_eq!(
            f.store.issuer(&id).unwrap_err(),
            CertError::Parse("key does not match certificate".into())
        );
    }

    #[test]
    fn issuer_signs_with_the_stored_key() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let issuer = f.store.issuer(&id).unwrap();
        let der = f.store.cert_der(&id).unwrap();
        let ca = parsed(&der);
        assert_eq!(issuer.key().subject_public_key_info(), ca.public_key().raw);
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["example.com".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let leaf = parsed(leaf.der());
        assert_eq!(leaf.issuer().as_raw(), ca.subject().as_raw());
        assert!(leaf.verify_signature(Some(ca.public_key())).is_ok());
    }

    #[test]
    fn changed_certificate_file_is_refused() {
        let mut f = fixture();
        let a = f.store.create("A").unwrap();
        let b = f.store.create("B").unwrap();
        let other = std::fs::read(f.dir.join(format!("{b}.pem"))).unwrap();
        std::fs::write(f.dir.join(format!("{a}.pem")), other).unwrap();
        assert!(matches!(f.store.cert_der(&a), Err(CertError::Parse(_))));
        assert!(matches!(f.store.cert_pem(&a), Err(CertError::Parse(_))));
        assert!(matches!(f.store.issuer(&a), Err(CertError::Parse(_))));
        std::fs::remove_file(f.dir.join(format!("{a}.pem"))).unwrap();
        assert!(matches!(f.store.cert_der(&a), Err(CertError::Io(_))));
    }

    #[test]
    fn remove_active_is_refused() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        assert_eq!(f.store.remove(&id).unwrap_err(), CertError::StillActive);
        assert_eq!(f.store.list().len(), 1);
        assert!(f.key(&id).is_some());
        f.store.revoke(&id).unwrap();
        f.store.remove(&id).unwrap();
        assert!(f.store.list().is_empty());
        assert!(!f.dir.join(format!("{id}.pem")).exists());
        assert!(f.reopen().list().is_empty());
        assert_eq!(f.store.remove(&id).unwrap_err(), CertError::NotFound);
        // A rotated one can be removed; its successor stays.
        let a = f.store.create("A").unwrap();
        let b = f.store.rotate(&a).unwrap();
        f.store.remove(&a).unwrap();
        assert_eq!(f.store.list().len(), 1);
        assert_eq!(f.store.list()[0].id, b);
    }

    #[test]
    fn missing_key_is_reported_not_regenerated() {
        let mut f = fixture();
        let id = f.store.ensure_default().unwrap();
        f.keys.delete(&format!("ca-{id}")).unwrap();
        assert_eq!(f.store.issuer(&id).unwrap_err(), CertError::KeyMissing);
        assert_eq!(f.store.ensure_default().unwrap(), id);
        assert_eq!(f.store.issuer(&id).unwrap_err(), CertError::KeyMissing);
        assert!(f.key(&id).is_none());
        assert_eq!(f.store.list().len(), 1);
    }

    #[test]
    fn names_with_controls_or_invisible_characters_are_refused() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let long = "a".repeat(41);
        for name in [
            "",
            "   ",
            long.as_str(),
            "a\u{202e}b",
            "zero\u{200b}width",
            "joined\u{200d}",
            "soft\u{ad}hyphen",
            "tab\tname",
            "line\nbreak",
            "del\u{7f}",
            "esc\u{1b}[31m",
            "no\u{a0}break",
            "a/b",
            "a\\b",
            "tag\u{e0041}",
        ] {
            assert!(
                matches!(f.store.create(name), Err(CertError::InvalidName(_))),
                "{name:?}"
            );
            assert!(
                matches!(f.store.rename(&id, name), Err(CertError::InvalidName(_))),
                "{name:?}"
            );
        }
        assert!(matches!(
            f.store.create("Work"),
            Err(CertError::InvalidName(_))
        ));
        assert!(matches!(
            f.store.create("  Work "),
            Err(CertError::InvalidName(_))
        ));
        let other = f.store.create("Other").unwrap();
        assert!(matches!(
            f.store.rename(&other, "Work"),
            Err(CertError::InvalidName(_))
        ));
        // Nothing was created by the refusals; surrounding spaces are trimmed.
        assert_eq!(f.store.list().len(), 2);
        f.store.rename(&id, " Work ").unwrap();
        f.store.rename(&id, "Work 2").unwrap();
        assert_eq!(f.identity(&id).name, "Work 2");
        assert_eq!(
            f.store
                .rename(&IdentityId::parse("0000000000000000").unwrap(), "X")
                .unwrap_err(),
            CertError::NotFound
        );
    }

    #[test]
    fn failed_keystore_write_leaves_no_half_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("certs");
        let mut store = CertStore::open(&dir, Arc::new(RefusingKeyStore)).unwrap();
        assert!(matches!(store.create("Work"), Err(CertError::Keystore(_))));
        assert!(store.list().is_empty());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert!(matches!(
            store.ensure_default(),
            Err(CertError::Keystore(_))
        ));
        assert!(store.list().is_empty());
    }

    #[test]
    fn corrupt_identities_file_is_an_error_not_a_reset() {
        let mut f = fixture();
        f.store.create("Work").unwrap();
        let path = f.dir.join(IDENTITIES_FILE);
        for text in [
            "not = [toml",
            "version = 99\n",
            "version = 1\n[[identity]]\nid = \"../x\"\n",
        ] {
            std::fs::write(&path, text).unwrap();
            match CertStore::open(&f.dir, f.keys.clone()) {
                Err(CertError::Parse(message)) => {
                    assert!(message.contains(IDENTITIES_FILE), "{message}")
                }
                Err(other) => panic!("{other:?}"),
                Ok(_) => panic!("{text:?} opened"),
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn ensure_default_creates_once() {
        let mut f = fixture();
        let id = f.store.ensure_default().unwrap();
        assert_eq!(f.store.ensure_default().unwrap(), id);
        assert_eq!(f.store.list().len(), 1);
        assert_eq!(f.identity(&id).name, "Default");
        assert_eq!(f.reopen().list().len(), 1);
        // With every identity revoked, a new default is made.
        f.store.revoke(&id).unwrap();
        let next = f.store.ensure_default().unwrap();
        assert_ne!(next, id);
        assert_eq!(f.identity(&next).name, "Default 2");
        assert_eq!(f.store.ensure_default().unwrap(), next);
    }

    #[test]
    fn longest_name_makes_a_valid_certificate() {
        let mut f = fixture();
        let name = "ö".repeat(crate::NAME_MAX_CHARS);
        let id = f.store.create(&name).unwrap();
        let der = f.store.cert_der(&id).unwrap();
        let cert = parsed(&der);
        let cn = cert.subject().iter_common_name().next().unwrap();
        let cn = cn.as_str().unwrap();
        assert!(cn.chars().count() <= 64, "{cn}");
        assert!(cn.ends_with(&format!(") {}", id.short())), "{cn}");
        let part: String = name.chars().take(33).collect();
        assert_eq!(cn, format!("AndroidEmulator CA ({part}…) {}", id.short()));
        // The store keeps the full name.
        assert_eq!(f.identity(&id).name, name);
        assert!(f.store.issuer(&id).is_ok());
        assert_eq!(subject_hash_old(&der).unwrap().len(), 8);
        // A name of 34 characters fits whole.
        let name34 = "x".repeat(34);
        let id34 = f.store.create(&name34).unwrap();
        let der34 = f.store.cert_der(&id34).unwrap();
        let cert34 = parsed(&der34);
        let cn34 = cert34.subject().iter_common_name().next().unwrap();
        let cn34 = cn34.as_str().unwrap();
        assert_eq!(
            cn34,
            format!("AndroidEmulator CA ({name34}) {}", id34.short())
        );
        assert_eq!(cn34.chars().count(), 64);
    }

    #[test]
    fn bad_names_in_the_file_are_refused_on_load() {
        let mut f = fixture();
        f.store.create("Work").unwrap();
        let path = f.dir.join(IDENTITIES_FILE);
        let good = std::fs::read_to_string(&path).unwrap();
        let long = "a".repeat(200);
        for bad in ["bell\\u0007", "a\\u202eb", "a/b", "..", "", long.as_str()] {
            let text = good.replace("name = \"Work\"", &format!("name = \"{bad}\""));
            assert_ne!(text, good);
            std::fs::write(&path, &text).unwrap();
            match CertStore::open(&f.dir, f.keys.clone()) {
                Err(CertError::Parse(message)) => {
                    assert!(message.contains(IDENTITIES_FILE), "{message}")
                }
                Err(other) => panic!("{bad:?}: {other:?}"),
                Ok(_) => panic!("{bad:?} opened"),
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        // Rotated names longer than 40 characters (up to 128) still load.
        let rotated = "r".repeat(128);
        std::fs::write(
            &path,
            good.replace("name = \"Work\"", &format!("name = \"{rotated}\"")),
        )
        .unwrap();
        assert_eq!(f.reopen().list()[0].name, rotated);
    }

    #[test]
    fn expired_identity_refuses_to_sign() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let path = f.dir.join(IDENTITIES_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let expires = f.identity(&id).expires;
        let shown = expires
            .format(&::time::format_description::well_known::Rfc3339)
            .unwrap();
        assert!(text.contains(&shown), "{text}");
        std::fs::write(&path, text.replace(&shown, "2020-01-01T00:00:00Z")).unwrap();
        let reopened = f.reopen();
        assert_eq!(reopened.issuer(&id).unwrap_err(), CertError::Expired);
        assert!(!CertError::Expired.to_string().is_empty());
    }

    #[test]
    fn dot_names_are_refused() {
        let mut f = fixture();
        for name in [".", ".."] {
            assert!(matches!(
                f.store.create(name),
                Err(CertError::InvalidName(_))
            ));
        }
        f.store.create("..a").unwrap();
    }

    #[test]
    fn rotating_a_long_stored_name_keeps_the_store_loadable() {
        let mut f = fixture();
        let id = f.store.create("Work").unwrap();
        let path = f.dir.join(IDENTITIES_FILE);
        let long = "w".repeat(crate::identity::STORED_NAME_MAX_CHARS);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("name = \"Work\"", &format!("name = \"{long}\"")),
        )
        .unwrap();
        f.store = f.reopen();
        let first = f.store.rotate(&id).unwrap();
        let second = f.store.rotate(&first).unwrap();
        let reopened = f.reopen();
        assert_eq!(reopened.list().len(), 3);
        let suffix = format!(" (rotated {})", today());
        for identity in reopened.list() {
            assert!(
                identity.name.chars().count() <= crate::identity::STORED_NAME_MAX_CHARS,
                "{}",
                identity.name
            );
            assert_eq!(crate::identity::check_stored_name(&identity.name), Ok(()));
        }
        let old = reopened.list().iter().find(|i| i.id == id).unwrap();
        assert!(old.name.ends_with(&format!("…{suffix}")), "{}", old.name);
        let mid = reopened.list().iter().find(|i| i.id == first).unwrap();
        assert!(mid.name.ends_with(&format!("…{suffix} 2")), "{}", mid.name);
        assert_ne!(old.name, mid.name);
        let newest = reopened.list().iter().find(|i| i.id == second).unwrap();
        assert_eq!(newest.name, long);
    }

    #[test]
    fn stored_names_with_outer_spaces_are_refused_on_load() {
        let mut f = fixture();
        f.store.create("Work").unwrap();
        let path = f.dir.join(IDENTITIES_FILE);
        let good = std::fs::read_to_string(&path).unwrap();
        for bad in [" Work", "Work ", "   "] {
            let text = good.replace("name = \"Work\"", &format!("name = \"{bad}\""));
            std::fs::write(&path, &text).unwrap();
            match CertStore::open(&f.dir, f.keys.clone()) {
                Err(CertError::Parse(message)) => {
                    assert!(message.contains(IDENTITIES_FILE), "{message}")
                }
                Err(other) => panic!("{bad:?}: {other:?}"),
                Ok(_) => panic!("{bad:?} opened"),
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn expired_certificate_refuses_to_sign() {
        let mut f = fixture();
        // A CA whose notAfter is already past, while the list says it is not.
        let id = f
            .store
            .add_new(
                "Short".to_owned(),
                ::time::Duration::seconds(-10),
                |_, _| {},
            )
            .unwrap();
        let der = f.store.cert_der(&id).unwrap();
        assert!(
            parsed(&der).validity().not_after.to_datetime() < ::time::OffsetDateTime::now_utc()
        );
        let path = f.dir.join(IDENTITIES_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let shown = f
            .identity(&id)
            .expires
            .format(&::time::format_description::well_known::Rfc3339)
            .unwrap();
        std::fs::write(&path, text.replace(&shown, "2099-01-01T00:00:00Z")).unwrap();
        let reopened = f.reopen();
        assert!(reopened.list()[0].expires > ::time::OffsetDateTime::now_utc());
        assert_eq!(reopened.issuer(&id).unwrap_err(), CertError::Expired);
    }

    /// The OS key store as the app now uses it: only the source of the
    /// one-time move. Creating, rotating, revoking and removing identities
    /// never writes to it (it stays empty), and the keys sit in files.
    #[test]
    fn nothing_is_written_to_the_os_store() {
        use aemu_platform::{FileKeyStore, MigratingKeyStore};
        use std::sync::Mutex;

        #[derive(Default)]
        struct Os {
            inner: MemoryKeyStore,
            writes: Mutex<Vec<String>>,
        }
        impl KeyStore for Os {
            fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
                self.writes.lock().unwrap().push(format!("put {account}"));
                self.inner.put(account, secret)
            }
            fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
                self.writes
                    .lock()
                    .unwrap()
                    .push(format!("put_new {account}"));
                self.inner.put_new(account, secret)
            }
            fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
                self.inner.get(account)
            }
            fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
                self.inner.delete(account)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let os = Arc::new(Os::default());
        let keys = Arc::new(MigratingKeyStore::new(
            FileKeyStore::new(tmp.path().join("keys")),
            os.clone(),
        ));
        let mut store = CertStore::open(&tmp.path().join("certs"), keys).unwrap();
        let first = store.create("First").unwrap();
        let second = store.create("Second").unwrap();
        store.issuer(&first).unwrap();
        let rotated = store.rotate(&first).unwrap();
        store.issuer(&rotated).unwrap();
        store.revoke(&second).unwrap();
        store.remove(&first).unwrap();
        store.remove(&second).unwrap();
        assert!(os.writes.lock().unwrap().is_empty());
        for id in [&first, &second, &rotated] {
            assert!(os.inner.get(&id.account()).unwrap().is_none());
        }
        let files: Vec<String> = std::fs::read_dir(tmp.path().join("keys"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files, [format!("{}.key", rotated.account())]);
    }
}
