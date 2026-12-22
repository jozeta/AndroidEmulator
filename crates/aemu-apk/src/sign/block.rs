//! Encoding the v2 and v3 scheme blocks and the APK Signing Block (see the
//! module notes in `sign/mod.rs` for the layout and its sources), and the
//! bounded length-prefix reader the verifier parses them with.
//!
//! `lp(x)` is a `u32le` length then `x`; a sequence is its items, each
//! length-prefixed, the whole length-prefixed again where it is a field.

use super::{
    SIG_RSA_PKCS1_SHA256, STRIPPING_PROTECTION, STRIPPING_PROTECTION_V3, V3_MAX_SDK, V3_MIN_SDK,
};
use crate::apk::SIG_BLOCK_MAGIC;

fn put_lp(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u32).to_le_bytes());
    out.extend_from_slice(x);
}

fn lp(x: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + x.len());
    put_lp(&mut out, x);
    out
}

/// The items of a sequence, each length-prefixed (not the whole).
fn seq(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in items {
        put_lp(&mut out, i);
    }
    out
}

/// `u32 id ‖ lp(bytes)`, the digest and signature items.
fn alg_item(alg: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = alg.to_le_bytes().to_vec();
    put_lp(&mut out, bytes);
    out
}

/// `lp(digests) ‖ lp(certificates)`, shared by v2 and v3.
fn digests_and_certs(top: &[u8; 32], cert: &[u8]) -> Vec<u8> {
    let mut out = lp(&seq(&[&alg_item(SIG_RSA_PKCS1_SHA256, top)]));
    put_lp(&mut out, &seq(&[cert]));
    out
}

/// v2 signed data: digests, certificates and the stripping-protection
/// attribute.
pub(super) fn v2_signed_data(top: &[u8; 32], cert: &[u8]) -> Vec<u8> {
    let mut attr = STRIPPING_PROTECTION.to_le_bytes().to_vec();
    attr.extend_from_slice(&STRIPPING_PROTECTION_V3.to_le_bytes());
    let mut out = digests_and_certs(top, cert);
    put_lp(&mut out, &seq(&[&attr]));
    out
}

/// v3 signed data: digests, certificates, the SDK range and no attributes.
pub(super) fn v3_signed_data(top: &[u8; 32], cert: &[u8]) -> Vec<u8> {
    let mut out = digests_and_certs(top, cert);
    out.extend_from_slice(&V3_MIN_SDK.to_le_bytes());
    out.extend_from_slice(&V3_MAX_SDK.to_le_bytes());
    put_lp(&mut out, &[]);
    out
}

/// A scheme block value holding one signer.
fn value_of(signer: &[u8]) -> Vec<u8> {
    lp(&seq(&[signer]))
}

/// The v2 scheme value: one signer of signed data, its signature and the
/// public key (SubjectPublicKeyInfo DER).
pub(super) fn v2_value(signed: &[u8], sig: &[u8], spki: &[u8]) -> Vec<u8> {
    let mut signer = lp(signed);
    put_lp(&mut signer, &seq(&[&alg_item(SIG_RSA_PKCS1_SHA256, sig)]));
    put_lp(&mut signer, spki);
    value_of(&signer)
}

/// The v3 scheme value: as v2's, with the SDK range after the signed data.
pub(super) fn v3_value(signed: &[u8], sig: &[u8], spki: &[u8]) -> Vec<u8> {
    let mut signer = lp(signed);
    signer.extend_from_slice(&V3_MIN_SDK.to_le_bytes());
    signer.extend_from_slice(&V3_MAX_SDK.to_le_bytes());
    put_lp(&mut signer, &seq(&[&alg_item(SIG_RSA_PKCS1_SHA256, sig)]));
    put_lp(&mut signer, spki);
    value_of(&signer)
}

/// The APK Signing Block: `u64 size ‖ pairs (u64 len ‖ u32 id ‖ value) ‖
/// u64 size ‖ magic`, the size counting everything after the first size.
pub(super) fn signing_block(pairs: &[(u32, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, value) in pairs {
        body.extend_from_slice(&((4 + value.len()) as u64).to_le_bytes());
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(value);
    }
    let size = (body.len() + 8 + SIG_BLOCK_MAGIC.len()) as u64;
    let mut out = size.to_le_bytes().to_vec();
    out.extend_from_slice(&body);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(SIG_BLOCK_MAGIC);
    out
}

/// A bounded reader of little-endian, length-prefixed fields. Every read
/// returns `None` past the end; nothing allocates.
#[derive(Debug, Clone, Copy)]
pub(super) struct Lp<'a> {
    buf: &'a [u8],
}

impl<'a> Lp<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Lp { buf }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.buf.split_first_chunk::<4>()?;
        self.buf = rest;
        Some(u32::from_le_bytes(*head))
    }

    /// The next length-prefixed field.
    pub(super) fn field(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        let (x, rest) = self.buf.split_at_checked(len)?;
        self.buf = rest;
        Some(x)
    }

    /// The next length-prefixed field, read as a sequence.
    pub(super) fn seq(&mut self) -> Option<Lp<'a>> {
        self.field().map(Lp::new)
    }
}
