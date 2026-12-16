//! macOS Keychain: generic passwords under [`KEYSTORE_SERVICE`], one per
//! account. Callers have already checked the account and the size.

use core_foundation::data::CFData;
use security_framework::base::Error;
use security_framework::item::{ItemAddOptions, ItemAddValue, ItemClass};
use security_framework::passwords::{
    PasswordOptions, delete_generic_password, generic_password, set_generic_password,
};

use super::{KEYSTORE_SERVICE, KeyStoreError, SecretBytes};

/// The label Keychain Access shows for items added by [`put_new`].
pub(super) const KEYCHAIN_LABEL: &str = "AndroidEmulator CA private key";

/// `errSecDuplicateItem`.
const DUPLICATE_ITEM: i32 = -25299;
/// `errSecItemNotFound`.
const ITEM_NOT_FOUND: i32 = -25300;
/// `errSecUserCanceled`: the user cancelled the Keychain prompt.
const USER_CANCELED: i32 = -128;
/// `errSecAuthFailed`: wrong password or access refused.
const AUTH_FAILED: i32 = -25293;

fn map_error(e: Error) -> KeyStoreError {
    match e.code() {
        DUPLICATE_ITEM => KeyStoreError::AlreadyExists,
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

/// Adds a new item (`SecItemAdd` only, never `SecItemUpdate`): an existing
/// item under the account is `errSecDuplicateItem`, so an item planted
/// beforehand is neither adopted nor overwritten. Like [`put`], the item goes
/// to the default (login) keychain, not synced, with the default access list
/// that trusts this app.
pub(super) fn put_new(account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
    // The CFData copy belongs to Core Foundation and is not wiped when it is
    // released (accepted residual, SECURITY.md).
    let mut options = ItemAddOptions::new(ItemAddValue::Data {
        class: ItemClass::generic_password(),
        data: CFData::from_buffer(secret),
    });
    options
        .set_service(KEYSTORE_SERVICE)
        .set_account_name(account)
        .set_label(KEYCHAIN_LABEL);
    options.add().map_err(map_error)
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
        assert_eq!(
            map_error(Error::from_code(DUPLICATE_ITEM)),
            KeyStoreError::AlreadyExists
        );
        match map_error(Error::from_code(-25308)) {
            KeyStoreError::Unavailable(text) => assert!(text.starts_with("Keychain error -25308")),
            other => panic!("{other:?}"),
        }
    }
}
