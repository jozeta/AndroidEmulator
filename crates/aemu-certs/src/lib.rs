//! Certificate identities for the traffic proxy: local CAs (ECDSA P-256)
//! generated with `rcgen`, their private keys kept only in the key store
//! (through `aemu_platform::KeyStore`; the app uses owner-only files), their public certificates and
//! metadata in the app's `certs` folder, and Android's `subject_hash_old`
//! file names.
//!
//! A private key never leaves this crate except as an `rcgen::Issuer` for the
//! proxy and in the warned, password-encrypted PKCS#12 export (`export`): it
//! is not written to a file in the clear, not part of any `Debug` output or
//! error text.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod device;
mod export;
mod hash;
mod identity;
mod store;

pub use device::{
    CertCurrency, CertRef, CertStatus, DeviceCert, DeviceCertState, INJECT_SH, InjectReport,
    InstallPlan, MAX_CERT_BYTES, MountMode, STATUS_SH, TrustStore, USER_SH, UserAdd, UserPlan,
    UserReport, cert_file_name, device_cert, evaluate, inject_args, parse_inject_output,
    parse_status, parse_user_output, status_args, user_args, user_copies, user_file_name,
    valid_cert_file_name,
};
pub use export::{
    ExportPassword, PASSWORD_MIN_CHARS, PKCS12_WARNING, PublicFormat, export_pkcs12, export_public,
    pem_fingerprint,
};
pub use hash::subject_hash_old;
pub use identity::{CaKey, Identity, IdentityId, IdentityStatus, NAME_MAX_CHARS, check_name};
pub use store::{CertStore, IDENTITIES_FILE};

use aemu_platform::KeyStoreError;

/// Why a certificate action failed. No variant ever holds key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    /// The key store refused or failed.
    #[error("{0}")]
    Keystore(#[from] KeyStoreError),
    /// The identity's private key is not in the keystore (deleted outside
    /// the app, or another computer's data folder). It is never regenerated
    /// silently: the identity has to be rotated or revoked.
    #[error("The private key of this identity is missing from the key store")]
    KeyMissing,
    /// The identity is rotated or revoked and can no longer sign.
    #[error("This identity is rotated or revoked and can't sign")]
    NotActive,
    /// The identity's certificate has expired; rotate it.
    #[error("This identity has expired; rotate it to make a new one")]
    Expired,
    /// No identity has this id.
    #[error("There is no such identity")]
    NotFound,
    /// An active identity can't be removed; rotate or revoke it first.
    #[error("Rotate or revoke this identity before removing it")]
    StillActive,
    /// The name is not allowed; the text says why.
    #[error("{0}")]
    InvalidName(&'static str),
    /// A file in the certs folder couldn't be read or written.
    #[error("{0}")]
    Io(String),
    /// A stored file or a certificate couldn't be parsed or generated.
    #[error("{0}")]
    Parse(String),
}
