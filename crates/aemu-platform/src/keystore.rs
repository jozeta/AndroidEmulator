//! Storage for secrets such as CA private keys behind the [`KeyStore`]
//! trait. The app keeps every secret in [`FileKeyStore`] (owner-only files
//! in the data folder; owner decision 2026-12-16). The OS keystore (macOS
//! Keychain, Windows Credential Manager, [`OsKeyStore`]) is only the source
//! of a one-time move ([`MigratingKeyStore`]): read, then deleted, never
//! written.
//!
//! Secret bytes live in [`SecretBytes`], which is wiped on drop and never
//! shows its content in `Debug`. Errors never carry the secret. Tests use
//! [`MemoryKeyStore`]; nothing falls back to the OS store by itself: a caller
//! without a configured store gets [`RefusingKeyStore`].

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use zeroize::Zeroizing;

mod file;
#[cfg(target_os = "macos")]
mod macos;
mod migrating;
pub(crate) mod winacl;

pub use file::FileKeyStore;
pub(crate) use file::prepare_key_dir;
pub use migrating::MigratingKeyStore;
#[cfg(windows)]
mod windows;

/// The service name every entry is stored under (Keychain service; the
/// Credential Manager target is `<service>/<account>`).
pub const KEYSTORE_SERVICE: &str = "io.github.jozeta.androidemulator";

/// The largest secret any store accepts, in bytes. Below Windows' Credential
/// Manager limit of 2 560 bytes (`CRED_MAX_CREDENTIAL_BLOB_SIZE`), so every
/// store behaves the same.
pub const MAX_SECRET: usize = 2048;
const _: () = assert!(MAX_SECRET < 2560);

/// Secret bytes: wiped on drop, `Debug` shows only the length.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes`; they are wiped when this value is dropped.
    pub fn new(bytes: Vec<u8>) -> SecretBytes {
        SecretBytes(Zeroizing::new(bytes))
    }

    /// The secret itself. Never log or format it.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[secret {} bytes]", self.0.len())
    }
}

/// Why a key store call failed. No variant ever holds the secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyStoreError {
    /// The user or the OS refused access (a cancelled prompt, a failed
    /// authentication, access denied).
    #[error("Access to the key store was denied")]
    Denied,
    /// The OS keystore refused to hand over a key for its one-time move
    /// into a key file (the user clicked Deny); nothing was changed.
    #[error("The Keychain didn't hand over this key for its one-time move to a private file")]
    MoveDenied,
    /// The store can't be used; the text says why (an OS error code or
    /// message, never the secret).
    #[error("{0}")]
    Unavailable(String),
    /// The secret is larger than [`MAX_SECRET`].
    #[error("The secret is larger than {MAX_SECRET} bytes")]
    TooLarge,
    /// The account name isn't 1 to 64 of `a-z`, `0-9` and `-`.
    #[error("Invalid key store account name")]
    InvalidAccount,
    /// [`KeyStore::put_new`] found an entry under the account already; it
    /// was left as it is.
    #[error("A key store entry with this name already exists")]
    AlreadyExists,
}

/// A place to keep secrets by account name.
pub trait KeyStore: Send + Sync {
    /// Stores `secret` under `account`, replacing any earlier value.
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError>;
    /// Stores `secret` under `account` only when there is no entry yet;
    /// otherwise fails with [`KeyStoreError::AlreadyExists`] and leaves the
    /// existing entry alone. New private keys use this, so an item planted
    /// under the name beforehand is never adopted or overwritten.
    fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError>;
    /// The secret under `account`, or `None` when there is none.
    fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError>;
    /// Removes `account`; removing one that doesn't exist is not an error.
    fn delete(&self, account: &str) -> Result<(), KeyStoreError>;
    /// True for stores that only live in memory (tests), so the UI can say so.
    fn is_test(&self) -> bool {
        false
    }
}

/// True when `account` matches `^[a-z0-9-]{1,64}$`.
pub fn valid_account(account: &str) -> bool {
    (1..=64).contains(&account.len())
        && account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The checks every store makes before it touches anything.
fn check_account(account: &str) -> Result<(), KeyStoreError> {
    if valid_account(account) {
        Ok(())
    } else {
        Err(KeyStoreError::InvalidAccount)
    }
}

fn check_put(account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
    check_account(account)?;
    if secret.len() > MAX_SECRET {
        return Err(KeyStoreError::TooLarge);
    }
    Ok(())
}

/// The OS keystore: the Keychain on macOS, Credential Manager on Windows.
/// Only the composition root creates one, as the old store a
/// [`MigratingKeyStore`] moves keys out of; tests never do.
#[derive(Debug, Default)]
pub struct OsKeyStore {
    _private: (),
}

impl OsKeyStore {
    pub fn new() -> OsKeyStore {
        OsKeyStore { _private: () }
    }
}

#[cfg(target_os = "macos")]
use macos as os;
#[cfg(windows)]
use windows as os;

/// Hosts without a supported keystore (never shipped): every call is
/// `Unavailable`.
#[cfg(not(any(target_os = "macos", windows)))]
mod os {
    use super::{KeyStoreError, SecretBytes};

    fn unsupported() -> KeyStoreError {
        KeyStoreError::Unavailable("No OS key store on this platform".into())
    }

    pub(super) fn put(_account: &str, _secret: &[u8]) -> Result<(), KeyStoreError> {
        Err(unsupported())
    }

    pub(super) fn put_new(_account: &str, _secret: &[u8]) -> Result<(), KeyStoreError> {
        Err(unsupported())
    }

    pub(super) fn get(_account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
        Err(unsupported())
    }

    pub(super) fn delete(_account: &str) -> Result<(), KeyStoreError> {
        Err(unsupported())
    }
}

impl KeyStore for OsKeyStore {
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_put(account, secret)?;
        os::put(account, secret)
    }

    fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_put(account, secret)?;
        os::put_new(account, secret)
    }

    fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
        check_account(account)?;
        os::get(account)
    }

    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        check_account(account)?;
        os::delete(account)
    }
}

/// An in-memory store for tests; never touches the OS.
#[derive(Debug, Default)]
pub struct MemoryKeyStore {
    entries: Mutex<HashMap<String, SecretBytes>>,
}

impl MemoryKeyStore {
    pub fn new() -> MemoryKeyStore {
        MemoryKeyStore::default()
    }
}

type Entries<'a> = std::sync::MutexGuard<'a, HashMap<String, SecretBytes>>;

impl MemoryKeyStore {
    fn entries(&self) -> Result<Entries<'_>, KeyStoreError> {
        self.entries
            .lock()
            .map_err(|_| KeyStoreError::Unavailable("The memory key store is poisoned".into()))
    }
}

impl KeyStore for MemoryKeyStore {
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_put(account, secret)?;
        self.entries()?
            .insert(account.to_owned(), SecretBytes::new(secret.to_vec()));
        Ok(())
    }

    fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        check_put(account, secret)?;
        match self.entries()?.entry(account.to_owned()) {
            std::collections::hash_map::Entry::Occupied(_) => Err(KeyStoreError::AlreadyExists),
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(SecretBytes::new(secret.to_vec()));
                Ok(())
            }
        }
    }

    fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
        check_account(account)?;
        Ok(self
            .entries()?
            .get(account)
            .map(|s| SecretBytes::new(s.expose().to_vec())))
    }

    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        check_account(account)?;
        self.entries()?.remove(account);
        Ok(())
    }

    fn is_test(&self) -> bool {
        true
    }
}

/// The store used when none is configured: every call fails with
/// `Unavailable("No key store configured")`. Never falls back to the OS.
#[derive(Debug, Default)]
pub struct RefusingKeyStore;

fn not_configured() -> KeyStoreError {
    KeyStoreError::Unavailable("No key store configured".into())
}

impl KeyStore for RefusingKeyStore {
    fn put(&self, _account: &str, _secret: &[u8]) -> Result<(), KeyStoreError> {
        Err(not_configured())
    }

    fn put_new(&self, _account: &str, _secret: &[u8]) -> Result<(), KeyStoreError> {
        Err(not_configured())
    }

    fn get(&self, _account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
        Err(not_configured())
    }

    fn delete(&self, _account: &str) -> Result<(), KeyStoreError> {
        Err(not_configured())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_roundtrips_and_deletes() {
        let store = MemoryKeyStore::new();
        assert!(store.is_test());
        store.put("ca-1", b"first").unwrap();
        store.put("ca-1", b"second").unwrap();
        store.put("ca-2", b"other").unwrap();
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"second");
        store.delete("ca-1").unwrap();
        assert!(store.get("ca-1").unwrap().is_none());
        assert_eq!(store.get("ca-2").unwrap().unwrap().expose(), b"other");
    }

    #[test]
    fn put_new_refuses_an_existing_entry() {
        let store = MemoryKeyStore::new();
        store.put_new("ca-1", b"first").unwrap();
        assert_eq!(
            store.put_new("ca-1", b"second"),
            Err(KeyStoreError::AlreadyExists)
        );
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"first");
        assert_eq!(
            store.put_new("ca-2", &vec![1u8; MAX_SECRET + 1]),
            Err(KeyStoreError::TooLarge)
        );
        assert_eq!(
            store.put_new("../x", b"s"),
            Err(KeyStoreError::InvalidAccount)
        );
        store.delete("ca-1").unwrap();
        store.put_new("ca-1", b"third").unwrap();
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"third");
        let refused = KeyStoreError::Unavailable("No key store configured".into());
        assert_eq!(RefusingKeyStore.put_new("k", b"s"), Err(refused));
        assert_eq!(
            KeyStoreError::AlreadyExists.to_string(),
            "A key store entry with this name already exists"
        );
    }

    #[test]
    fn get_missing_is_none() {
        let store = MemoryKeyStore::new();
        assert!(store.get("missing").unwrap().is_none());
    }

    #[test]
    fn delete_missing_is_ok() {
        let store = MemoryKeyStore::new();
        assert_eq!(store.delete("missing"), Ok(()));
    }

    #[test]
    fn odd_accounts_are_refused() {
        let store = MemoryKeyStore::new();
        let long = "a".repeat(65);
        for account in ["", "../x", long.as_str(), "A", "a b", "a/b", "ä"] {
            assert!(!valid_account(account), "{account:?}");
            assert_eq!(
                store.put(account, b"s"),
                Err(KeyStoreError::InvalidAccount),
                "{account:?}"
            );
            assert_eq!(
                store.get(account).map(|s| s.is_some()),
                Err(KeyStoreError::InvalidAccount)
            );
            assert_eq!(store.delete(account), Err(KeyStoreError::InvalidAccount));
        }
        for account in ["a", "ca-0123456789abcdef", &"z".repeat(64), "0-9"] {
            assert!(valid_account(account), "{account:?}");
        }
    }

    #[test]
    fn secret_bytes_debug_hides_content() {
        let secret = SecretBytes::new(b"hunter2-private-key".to_vec());
        let shown = format!("{secret:?}");
        assert_eq!(shown, "[secret 19 bytes]");
        assert!(!shown.contains("hunter2"));
        let store = MemoryKeyStore::new();
        store.put("k", b"hunter2-private-key").unwrap();
        assert!(!format!("{store:?}").contains("hunter2"));
    }

    #[test]
    fn put_over_max_secret_is_too_large() {
        let store = MemoryKeyStore::new();
        assert_eq!(
            store.put("k", &vec![7u8; MAX_SECRET + 1]),
            Err(KeyStoreError::TooLarge)
        );
        assert!(store.get("k").unwrap().is_none());
        store.put("k", &vec![7u8; MAX_SECRET]).unwrap();
        assert_eq!(store.get("k").unwrap().unwrap().expose().len(), MAX_SECRET);
    }

    #[test]
    fn refusing_store_refuses_everything() {
        let store = RefusingKeyStore;
        let refused = KeyStoreError::Unavailable("No key store configured".into());
        assert!(!store.is_test());
        assert_eq!(store.put("k", b"s"), Err(refused.clone()));
        assert_eq!(store.get("k").map(|s| s.is_some()), Err(refused.clone()));
        assert_eq!(store.delete("k"), Err(refused.clone()));
        assert_eq!(refused.to_string(), "No key store configured");
    }

    #[test]
    fn error_texts_hold_no_secret() {
        for e in [
            KeyStoreError::Denied,
            KeyStoreError::TooLarge,
            KeyStoreError::InvalidAccount,
            KeyStoreError::AlreadyExists,
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert_eq!(
            KeyStoreError::TooLarge.to_string(),
            "The secret is larger than 2048 bytes"
        );
    }

    /// Writes to the real Keychain or Credential Manager: run by hand only
    /// (`cargo test -p aemu-platform -- --ignored os_store_roundtrip_live`).
    #[test]
    #[ignore = "touches the real OS keystore"]
    fn os_store_roundtrip_live() {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        );
        h.write_u32(std::process::id());
        let account = format!("test-{:016x}", h.finish());
        let store = OsKeyStore::new();
        assert!(!store.is_test());
        let result = (|| {
            assert!(store.get(&account)?.is_none());
            store.put_new(&account, b"live-secret-1")?;
            assert_eq!(
                store.put_new(&account, b"live-secret-x"),
                Err(KeyStoreError::AlreadyExists)
            );
            store.put(&account, b"live-secret-2")?;
            let got = store.get(&account)?;
            Ok::<_, KeyStoreError>(got.map(|s| s.expose().to_vec()))
        })();
        let cleanup = store.delete(&account);
        assert_eq!(result, Ok(Some(b"live-secret-2".to_vec())));
        assert_eq!(cleanup, Ok(()));
        assert!(store.get(&account).unwrap().is_none());
        assert_eq!(store.delete(&account), Ok(()));
    }
}
