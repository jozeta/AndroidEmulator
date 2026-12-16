//! Windows Credential Manager: generic credentials with the target
//! `<KEYSTORE_SERVICE>/<account>`, persisted for this user on this machine.
//! Callers have already checked the account and the size.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_NOT_FOUND, GetLastError, WIN32_ERROR,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};

use super::{KEYSTORE_SERVICE, KeyStoreError, MAX_SECRET, SecretBytes};

/// A NUL-terminated UTF-16 copy of `text`.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn target(account: &str) -> Vec<u16> {
    wide(&format!("{KEYSTORE_SERVICE}/{account}"))
}

fn map_error(code: WIN32_ERROR) -> KeyStoreError {
    match code {
        ERROR_ACCESS_DENIED | ERROR_CANCELLED => KeyStoreError::Denied,
        code => KeyStoreError::Unavailable(format!("Credential Manager error {code}")),
    }
}

fn last_error() -> WIN32_ERROR {
    // SAFETY: GetLastError takes no arguments and only reads this thread's
    // last-error value.
    unsafe { GetLastError() }
}

pub(super) fn put(account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
    debug_assert!(secret.len() <= MAX_SECRET);
    let size = u32::try_from(secret.len()).map_err(|_| KeyStoreError::TooLarge)?;
    let mut target = target(account);
    let mut user = wide(account);
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        CredentialBlobSize: size,
        // CredWriteW only reads the blob; the field is `*mut` in the C API.
        CredentialBlob: secret.as_ptr().cast_mut(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: `credential` and the buffers it points to (`target`, `user`,
    // `secret`) are alive and unchanged for the whole call; both strings are
    // NUL-terminated and the blob size matches `secret`. CredWriteW copies
    // everything it keeps.
    let ok = unsafe { CredWriteW(&credential, 0) };
    if ok == 0 {
        return Err(map_error(last_error()));
    }
    Ok(())
}

/// Writes a new credential only when none exists under the account.
/// Credential Manager has no create-only write, so this reads first and
/// refuses an existing credential; another process of the same user could
/// still create one between the read and the write (no per-app boundary on
/// Windows, SECURITY.md).
pub(super) fn put_new(account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
    if get(account)?.is_some() {
        return Err(KeyStoreError::AlreadyExists);
    }
    put(account, secret)
}

pub(super) fn get(account: &str) -> Result<Option<SecretBytes>, KeyStoreError> {
    let target = target(account);
    let mut found: *mut CREDENTIALW = ptr::null_mut();
    // SAFETY: `target` is a live NUL-terminated UTF-16 string and `found` is a
    // valid place for the out pointer.
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) };
    if ok == 0 {
        let code = last_error();
        if code == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(map_error(code));
    }
    if found.is_null() {
        return Err(KeyStoreError::Unavailable(
            "Credential Manager returned no credential".into(),
        ));
    }
    // SAFETY: CredReadW succeeded, so `found` points to a CREDENTIALW the
    // system allocated, valid until CredFree. Its blob is `CredentialBlobSize`
    // bytes long (or null when empty). We copy it into wiped memory, overwrite
    // the system copy, and free the block exactly once; `found` is not used
    // afterwards.
    let secret = unsafe {
        let credential = &*found;
        let blob = credential.CredentialBlob;
        let len = credential.CredentialBlobSize as usize;
        let secret = if blob.is_null() || len == 0 {
            SecretBytes::new(Vec::new())
        } else {
            let copy = SecretBytes::new(std::slice::from_raw_parts(blob, len).to_vec());
            ptr::write_bytes(blob, 0, len);
            copy
        };
        CredFree(found.cast::<c_void>().cast_const());
        secret
    };
    Ok(Some(secret))
}

pub(super) fn delete(account: &str) -> Result<(), KeyStoreError> {
    let target = target(account);
    // SAFETY: `target` is a live NUL-terminated UTF-16 string for the call.
    let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let code = last_error();
        if code == ERROR_NOT_FOUND {
            return Ok(());
        }
        return Err(map_error(code));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_map_without_touching_credential_manager() {
        assert_eq!(map_error(ERROR_ACCESS_DENIED), KeyStoreError::Denied);
        assert_eq!(map_error(ERROR_CANCELLED), KeyStoreError::Denied);
        assert_eq!(
            map_error(87),
            KeyStoreError::Unavailable("Credential Manager error 87".into())
        );
        assert_eq!(target("ca-1").last(), Some(&0));
    }
}
