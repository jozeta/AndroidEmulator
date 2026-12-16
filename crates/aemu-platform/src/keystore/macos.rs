//! macOS Keychain: generic passwords under [`KEYSTORE_SERVICE`], one per
//! account. Callers have already checked the account and the size.

use security_framework::base::Error;
use security_framework::passwords::{
    PasswordOptions, delete_generic_password, generic_password, set_generic_password,
};

use super::{KEYSTORE_SERVICE, KeyStoreError, SecretBytes};

/// `errSecItemNotFound`.
const ITEM_NOT_FOUND: i32 = -25300;
/// `errSecUserCanceled`: the user cancelled the Keychain prompt.
const USER_CANCELED: i32 = -128;
/// `errSecAuthFailed`: wrong password or access refused.
const AUTH_FAILED: i32 = -25293;

fn map_error(e: Error) -> KeyStoreError {
    match e.code() {
        USER_CANCELED | AUTH_FAILED => KeyStoreError::Denied,
        code => {
            // The OS message describes the status code only; it never holds
            // the secret.
            let message = e.message().unwrap_or_default();
            KeyStoreError::Unavailable(format!("Keychain error {code}: {message}"))
        }
    }
}

pub(super) fn put(account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
    set_generic_password(KEYSTORE_SERVICE, account, secret).map_err(map_error)
}

pub(super) fn get(account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
    // `generic_password` is the documented form of `get_generic_password`.
    match generic_password(PasswordOptions::new_generic_password(
        KEYSTORE_SERVICE,
        account,
    )) {
        Ok(bytes) => Ok(Some(SecretBytes::new(bytes))),
        Err(e) if e.code() == ITEM_NOT_FOUND => Ok(None),
        Err(e) => Err(map_error(e)),
    }
}

pub(super) fn delete(account: &str) -> Result<(), KeyStoreError> {
    match delete_generic_password(KEYSTORE_SERVICE, account) {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ITEM_NOT_FOUND => Ok(()),
        Err(e) => Err(map_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_map_without_touching_the_keychain() {
        assert_eq!(
            map_error(Error::from_code(USER_CANCELED)),
            KeyStoreError::Denied
        );
        assert_eq!(
            map_error(Error::from_code(AUTH_FAILED)),
            KeyStoreError::Denied
        );
        match map_error(Error::from_code(-25308)) {
            KeyStoreError::Unavailable(text) => assert!(text.starts_with("Keychain error -25308")),
            other => panic!("{other:?}"),
        }
    }
}
