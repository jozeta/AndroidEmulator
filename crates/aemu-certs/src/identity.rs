//! Identity types: ids, status, metadata, the private-key wrapper and the
//! name rules.

use std::fmt;

use aemu_platform::SecretBytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::CertError;

/// The longest identity name a user can give, in characters.
pub const NAME_MAX_CHARS: usize = 40;

/// An identity's id: 16 lower-hex digits from a cryptographic RNG. It names
/// the keystore account (`ca-<id>`) and the certificate file (`<id>.pem`),
/// and its first 8 digits are part of the certificate's subject.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IdentityId(String);

impl IdentityId {
    /// `Some` when `text` is exactly 16 lower-hex digits.
    pub fn parse(text: &str) -> Option<IdentityId> {
        (text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| IdentityId(text.to_owned()))
    }

    /// A new random id (`aws_lc_rs::rand`, the OS CSPRNG).
    pub(crate) fn random() -> Result<IdentityId, CertError> {
        let mut bytes = [0u8; 8];
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| CertError::Parse("The random number generator failed".into()))?;
        Ok(IdentityId(hex::encode(bytes)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The first 8 digits, as shown in the certificate's subject.
    pub fn short(&self) -> &str {
        &self.0[..8]
    }

    /// The keystore account of this identity's private key.
    pub(crate) fn account(&self) -> String {
        format!("ca-{}", self.0)
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for IdentityId {
    type Error = String;

    fn try_from(text: String) -> Result<IdentityId, String> {
        IdentityId::parse(&text).ok_or_else(|| "an identity id is 16 lower-hex digits".to_owned())
    }
}

impl From<IdentityId> for String {
    fn from(id: IdentityId) -> String {
        id.0
    }
}

/// Where an identity is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityStatus {
    /// Its key is in the keystore and it may sign.
    Active,
    /// Replaced by a newer identity; its key is deleted.
    Rotated,
    /// Withdrawn; its key is deleted.
    Revoked,
}

/// A certificate identity's metadata. Holds no key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: IdentityId,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// The certificate's `notAfter`.
    #[serde(with = "time::serde::rfc3339")]
    pub expires: OffsetDateTime,
    /// SHA-256 of the certificate's DER, 64 lower-hex digits.
    pub fingerprint_sha256: String,
    pub status: IdentityStatus,
}

/// A CA private key (PKCS#8 DER), wiped on drop. Only this crate makes one;
/// `Debug` and `Display` print `[private key]`; no `Clone`, no `Serialize`.
pub struct CaKey(SecretBytes);

impl CaKey {
    pub(crate) fn new(secret: SecretBytes) -> CaKey {
        CaKey(secret)
    }

    /// The PKCS#8 DER. Never log or format it.
    pub(crate) fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for CaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[private key]")
    }
}

impl fmt::Display for CaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[private key]")
    }
}

/// Checks a name the user typed (already trimmed): 1 to
/// [`NAME_MAX_CHARS`] characters, no control or invisible characters (the
/// same set `aemu_adb` drops from device text), no whitespace other than a
/// plain space, no `/` or `\`, and not `.` or `..` (the name becomes part of
/// a file name on the device). Uniqueness is the store's check.
pub fn check_name(name: &str) -> Result<(), CertError> {
    if name.chars().count() > NAME_MAX_CHARS {
        return Err(CertError::InvalidName("Use at most 40 characters"));
    }
    check_name_chars(name)
}

/// The longest name accepted from `identities.toml` (rotated names add a
/// suffix to a name of up to [`NAME_MAX_CHARS`]).
pub(crate) const STORED_NAME_MAX_CHARS: usize = 128;

/// Checks a name read back from `identities.toml`: the rules of
/// [`check_name`], with room for the rotation suffix.
pub(crate) fn check_stored_name(name: &str) -> Result<(), CertError> {
    if name.chars().count() > STORED_NAME_MAX_CHARS {
        return Err(CertError::InvalidName("The name is too long"));
    }
    if name.trim() != name {
        return Err(CertError::InvalidName(
            "The name starts or ends with a space",
        ));
    }
    check_name_chars(name)
}

fn check_name_chars(name: &str) -> Result<(), CertError> {
    if name.is_empty() {
        return Err(CertError::InvalidName("Enter a name"));
    }
    if name == "." || name == ".." {
        return Err(CertError::InvalidName("Names can't be . or .."));
    }
    if name.chars().any(|c| {
        c.is_control() || aemu_adb::is_invisible_format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(CertError::InvalidName(
            "Use visible characters and plain spaces only",
        ));
    }
    if name.contains(['/', '\\']) {
        return Err(CertError::InvalidName("Names can't contain / or \\"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_16_lower_hex_and_random() {
        let a = IdentityId::random().unwrap();
        let b = IdentityId::random().unwrap();
        assert_ne!(a, b);
        assert_eq!(IdentityId::parse(a.as_str()), Some(a.clone()));
        assert_eq!(a.short(), &a.as_str()[..8]);
        assert_eq!(a.account(), format!("ca-{a}"));
        assert!(aemu_platform::valid_account(&a.account()));
        for bad in [
            "",
            "0123456789abcde",
            "0123456789abcdef0",
            "0123456789ABCDEF",
            "../../../../etc/x",
            "0123456789abcdeg",
        ] {
            assert_eq!(IdentityId::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn good_names_pass() {
        for name in [
            "Default",
            "Work 2 (test)",
            &"é".repeat(NAME_MAX_CHARS),
            "Bästa-CA_1.0",
        ] {
            assert_eq!(check_name(name), Ok(()), "{name:?}");
        }
    }
}
