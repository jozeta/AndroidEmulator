//! Moves secrets out of an old store (the OS keystore) into the file store,
//! once per account. The old store is only ever read and deleted from,
//! never written to.

use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};

use super::{FileKeyStore, KeyStore, KeyStoreError, SecretBytes};

/// The file store in front of an old store. Writes go to the file store
/// only. A read that finds no file asks the old store once; a key found
/// there is written to a new file, read back and compared, and only then
/// deleted from the old store. `delete` removes the account from both.
pub struct MigratingKeyStore {
    primary: FileKeyStore,
    old: Arc<dyn KeyStore>,
    /// Accounts the old store no longer holds (missing there, or moved),
    /// so it is asked at most once per account per run. Held for the whole
    /// move, so two reads never move one key twice (or prompt twice).
    gone_from_old: Mutex<HashSet<String>>,
}

impl MigratingKeyStore {
    pub fn new(primary: FileKeyStore, old: Arc<dyn KeyStore>) -> MigratingKeyStore {
        MigratingKeyStore {
            primary,
            old,
            gone_from_old: Mutex::new(HashSet::new()),
        }
    }

    fn gone(&self) -> Result<std::sync::MutexGuard<'_, HashSet<String>>, KeyStoreError> {
        self.gone_from_old
            .lock()
            .map_err(|_| KeyStoreError::Unavailable("The key store is poisoned".into()))
    }
}

impl fmt::Debug for MigratingKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigratingKeyStore")
            .field("primary", &self.primary)
            .finish_non_exhaustive()
    }
}

/// The old store's answer, where an account it can't name (its rules are
/// stricter than the file store's) is simply not there.
fn absent_if_invalid<T: Default>(r: Result<T, KeyStoreError>) -> Result<T, KeyStoreError> {
    match r {
        Err(KeyStoreError::InvalidAccount) => Ok(T::default()),
        other => other,
    }
}

impl KeyStore for MigratingKeyStore {
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.primary.put(account, secret)
    }

    fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        self.primary.put_new(account, secret)
    }

    fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
        if let Some(secret) = self.primary.get(account)? {
            return Ok(Some(secret));
        }
        let mut gone = self.gone()?;
        // Another read may have moved it while this one waited.
        if let Some(secret) = self.primary.get(account)? {
            return Ok(Some(secret));
        }
        if gone.contains(account) {
            return Ok(None);
        }
        // Errors other than "not there" go back as they are, a refused
        // prompt as `MoveDenied` (which says what to do); the next read
        // asks again.
        let found = match absent_if_invalid(self.old.get(account)) {
            Err(KeyStoreError::Denied) => return Err(KeyStoreError::MoveDenied),
            other => other?,
        };
        let Some(old) = found else {
            gone.insert(account.to_owned());
            return Ok(None);
        };
        match self.primary.put_new(account, old.expose()) {
            Ok(()) | Err(KeyStoreError::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
        match self.primary.get(account)? {
            Some(moved) if moved.expose() == old.expose() => {
                // The file holds it now; should the old entry refuse to go,
                // it is tried again when the key is deleted.
                if self.old.delete(account).is_ok() {
                    gone.insert(account.to_owned());
                }
                Ok(Some(moved))
            }
            _ => Err(KeyStoreError::Unavailable(
                "The key moved from the OS key store didn't read back the same; it was left there"
                    .into(),
            )),
        }
    }

    fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
        self.primary.delete(account)?;
        let mut gone = self.gone()?;
        if gone.contains(account) {
            return Ok(());
        }
        absent_if_invalid(self.old.delete(account))?;
        gone.insert(account.to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{MemoryKeyStore, RefusingKeyStore};
    use std::sync::Mutex;

    /// An old store that records every call and can be told to refuse.
    #[derive(Default)]
    struct Old {
        inner: MemoryKeyStore,
        deny: bool,
        calls: Mutex<Vec<String>>,
    }

    impl Old {
        fn log(&self, call: &str, account: &str) {
            self.calls.lock().unwrap().push(format!("{call} {account}"));
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl KeyStore for Old {
        fn put(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.log("put", account);
            self.inner.put(account, secret)
        }
        fn put_new(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.log("put_new", account);
            self.inner.put_new(account, secret)
        }
        fn get(&self, account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
            self.log("get", account);
            if self.deny {
                return Err(KeyStoreError::Denied);
            }
            self.inner.get(account)
        }
        fn delete(&self, account: &str) -> Result<(), KeyStoreError> {
            self.log("delete", account);
            if self.deny {
                return Err(KeyStoreError::Denied);
            }
            self.inner.delete(account)
        }
    }

    fn stores(old: Old) -> (tempfile::TempDir, Arc<Old>, MigratingKeyStore) {
        let tmp = tempfile::tempdir().unwrap();
        let old = Arc::new(old);
        let store = MigratingKeyStore::new(FileKeyStore::new(tmp.path().join("keys")), old.clone());
        (tmp, old, store)
    }

    #[test]
    fn migrates_once_then_reads_the_file() {
        let old = Old::default();
        old.inner.put("ca-1", b"old-key").unwrap();
        let (tmp, old, store) = stores(old);
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"old-key");
        // The old store is empty afterwards; the key is in the file.
        assert!(old.inner.get("ca-1").unwrap().is_none());
        assert_eq!(
            std::fs::read(tmp.path().join("keys").join("ca-1.key")).unwrap(),
            b"old-key"
        );
        assert_eq!(old.calls(), ["get ca-1", "delete ca-1"]);
        // Later reads come from the file only.
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"old-key");
        assert_eq!(old.calls(), ["get ca-1", "delete ca-1"]);
        // Nothing is ever written to the old store.
        store.put_new("ca-2", b"new").unwrap();
        store.put("ca-3", b"new").unwrap();
        assert!(old.calls().iter().all(|c| !c.starts_with("put")));
        assert!(old.inner.get("ca-2").unwrap().is_none());
    }

    #[test]
    fn denied_old_store_error_is_returned() {
        let (_tmp, _old, store) = stores(Old {
            deny: true,
            ..Old::default()
        });
        // A refused prompt names the one-time move; nothing is written.
        let denied = store.get("ca-1").map(|s| s.is_some());
        assert_eq!(denied, Err(KeyStoreError::MoveDenied));
        let text = KeyStoreError::MoveDenied.to_string();
        assert!(
            text.contains("Keychain") && text.contains("one-time move"),
            "{text}"
        );
        assert!(!store.primary.dir().exists());
        let (_tmp, _old, store) = stores(Old::default());
        let refusing = MigratingKeyStore::new(store.primary.clone(), Arc::new(RefusingKeyStore));
        assert!(matches!(
            refusing.get("ca-1"),
            Err(KeyStoreError::Unavailable(_))
        ));
    }

    #[test]
    fn missing_everywhere_is_none() {
        let (_tmp, old, store) = stores(Old::default());
        assert!(store.get("ca-1").unwrap().is_none());
        assert!(store.get("ca-1").unwrap().is_none());
        // The old store is asked once per account, not on every read.
        assert_eq!(old.calls(), ["get ca-1"]);
        // An account the old store can't name (its rules are stricter) is
        // simply not there.
        assert!(store.get("Upper.Case").unwrap().is_none());
    }

    #[test]
    fn delete_reaches_both_stores() {
        let old = Old::default();
        old.inner.put("ca-1", b"never-moved").unwrap();
        let (_tmp, old, store) = stores(old);
        store.put_new("ca-2", b"file").unwrap();
        store.delete("ca-1").unwrap();
        store.delete("ca-2").unwrap();
        assert!(old.inner.get("ca-1").unwrap().is_none());
        assert!(store.get("ca-2").unwrap().is_none());
        // A file-only account name the old store can't hold is fine.
        store.delete("Upper.Case").unwrap();
    }

    #[test]
    fn a_file_key_wins_over_the_old_store() {
        let old = Old::default();
        old.inner.put("ca-1", b"old-key").unwrap();
        let (_tmp, old, store) = stores(old);
        // With a file under the account the old store is never asked.
        store.primary.put_new("ca-1", b"file-key").unwrap();
        assert_eq!(store.get("ca-1").unwrap().unwrap().expose(), b"file-key");
        assert!(old.inner.get("ca-1").unwrap().is_some());
        assert!(old.calls().is_empty());
    }
}
