//! Verifying an APK's v2 and v3 signatures, as the scheme pages' "Verification"
//! steps describe them (see `sign/mod.rs`), over a hostile file:
//!
//! 1. the file opens with [`open_apk`] (end record, directory, no zip64) and
//!    has a well-formed signing block right before the central directory,
//!    whose pairs are read whole: over 16 MiB of pairs, a damaged pair or
//!    bytes after the last is `Malformed`, since Android walks the whole
//!    block and could find a v3.1 pair where our walk stopped;
//! 2. for each of the first v2 and v3 blocks: every signer's `0x0103`
//!    signature checks against its public key over the signed data, which
//!    is only then parsed; the digest and signature algorithm lists match;
//!    the `0x0103` digest is the content digest computed here; the first
//!    certificate's public key is the signer's; v3's SDK range in the signed
//!    data is the signer's;
//! 3. a v2 signer whose stripping-protection attribute names v3 needs a v3
//!    block, and when both blocks are there their certificates must be the
//!    same.
//!
//! Our verifier never accepts what it can't fully check, so it may refuse
//! APKs Android accepts, never the other way round: any signature or digest
//! algorithm other than `0x0103`, any v3 additional attribute (such as
//! proof-of-rotation) and any v3.1 block (`0x1b93ad61`) are `Unsupported`,
//! and a v3 block must hold exactly one signer. Every read is bounded: the block's
//! pairs are capped at 16 MiB (`MAX_SIG_PAIR_BYTES`), signers at
//! `MAX_SIGNERS` and list items at `MAX_LIST_ITEMS`; the certificate is
//! walked only far enough to find its public key, with no recursion.

use std::path::Path;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

use super::block::Lp;
use super::{
    SIG_RSA_PKCS1_SHA256, STRIPPING_PROTECTION, STRIPPING_PROTECTION_V3, V2_BLOCK_ID, V3_BLOCK_ID,
    V31_BLOCK_ID, content_digest, hex,
};
use crate::apk::{block_pairs, walk_pairs};
use crate::{ApkError, open_apk};

/// Most signers read from one scheme block.
pub const MAX_SIGNERS: usize = 10;
/// Most items read from one digest, signature or attribute list.
pub const MAX_LIST_ITEMS: usize = 32;

/// What [`verify_apk`] found valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub v2: bool,
    pub v3: bool,
    /// SHA-256 of the signer's certificate (DER), lowercase hex.
    pub cert_sha256: String,
}

/// Why an APK's signature isn't valid. The scheme is named in the text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("{0}")]
    Read(ApkError),
    #[error("The APK has no v2 or v3 signature")]
    NotSigned,
    #[error("The {0} signature block is damaged")]
    Malformed(&'static str),
    #[error("The {0} signature uses an algorithm we don't check")]
    Unsupported(&'static str),
    #[error("The {0} signature doesn't match its key")]
    BadSignature(&'static str),
    #[error("The {0} signature's digest doesn't match the APK")]
    DigestMismatch(&'static str),
    #[error("The {0} certificate doesn't match its key")]
    CertMismatch(&'static str),
    #[error("The v2 signature says a v3 signature was removed")]
    Stripped,
    #[error("The v2 and v3 signers differ")]
    SignersDiffer,
}

/// Which scheme a block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    V2,
    V3,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Scheme::V2 => "v2",
            Scheme::V3 => "v3",
        }
    }
}

/// What one scheme block's first signer showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SchemeFacts<'a> {
    pub(super) cert: &'a [u8],
    /// v2 only: the stripping-protection attribute names v3.
    pub(super) needs_v3: bool,
    /// v3 only: the signer's SDK range.
    pub(super) sdk: Option<(u32, u32)>,
}

/// Verifies the v2 and v3 signatures of the APK at `path` (see the module
/// notes).
pub fn verify_apk(path: &Path) -> Result<Verified, VerifyError> {
    let apk = open_apk(path).map_err(VerifyError::Read)?;
    let layout = apk.layout();
    let block = block_pairs(apk.file(), layout.cd_offset).ok_or(VerifyError::NotSigned)?;
    let (pairs, whole) = walk_pairs(&block.bytes);
    // Android walks the whole block: a pair we couldn't reach (past 16 MiB
    // of pairs, behind a damaged pair) could be a v3.1 block it prefers.
    if block.cut || !whole {
        return Err(VerifyError::Malformed("APK"));
    }
    let mut v2 = None;
    let mut v3 = None;
    for (id, value) in pairs {
        match id {
            V2_BLOCK_ID if v2.is_none() => v2 = Some(value),
            V3_BLOCK_ID if v3.is_none() => v3 = Some(value),
            // Android 13 and later prefer a v3.1 block, which we don't check.
            V31_BLOCK_ID => return Err(VerifyError::Unsupported("v3.1")),
            _ => {}
        }
    }
    if v2.is_none() && v3.is_none() {
        return Err(VerifyError::NotSigned);
    }
    let top = content_digest(apk.file(), &layout).map_err(VerifyError::Read)?;
    let v2 = v2.map(|v| check_scheme(v, Scheme::V2, &top)).transpose()?;
    let v3 = v3.map(|v| check_scheme(v, Scheme::V3, &top)).transpose()?;
    if v2.as_ref().is_some_and(|f| f.needs_v3) && v3.is_none() {
        return Err(VerifyError::Stripped);
    }
    if let (Some(a), Some(b)) = (&v2, &v3)
        && a.cert != b.cert
    {
        return Err(VerifyError::SignersDiffer);
    }
    let cert = v3
        .as_ref()
        .or(v2.as_ref())
        .map(|f| f.cert)
        .ok_or(VerifyError::NotSigned)?;
    Ok(Verified {
        v2: v2.is_some(),
        v3: v3.is_some(),
        cert_sha256: hex(digest::digest(&digest::SHA256, cert).as_ref()),
    })
}

/// Checks one scheme block's value against the content digest `top`, and
/// returns its first signer's facts.
pub(super) fn check_scheme<'a>(
    value: &'a [u8],
    scheme: Scheme,
    top: &[u8; 32],
) -> Result<SchemeFacts<'a>, VerifyError> {
    let bad = VerifyError::Malformed(scheme.name());
    let mut signers = Lp::new(value).seq().ok_or(bad.clone())?;
    let mut first = None;
    let mut count = 0usize;
    while !signers.is_empty() {
        count += 1;
        if count > MAX_SIGNERS {
            return Err(bad);
        }
        let signer = signers.field().ok_or(bad.clone())?;
        let facts = check_signer(signer, scheme, top)?;
        first.get_or_insert(facts);
    }
    if scheme == Scheme::V3 && count != 1 {
        return Err(bad);
    }
    first.ok_or(bad)
}

/// Reads an `(algorithm, bytes)` list, at most `MAX_LIST_ITEMS` long.
fn alg_list<'a>(mut list: Lp<'a>, bad: &VerifyError) -> Result<Vec<(u32, &'a [u8])>, VerifyError> {
    let mut out = Vec::new();
    while !list.is_empty() {
        if out.len() == MAX_LIST_ITEMS {
            return Err(bad.clone());
        }
        let mut item = list.seq().ok_or(bad.clone())?;
        let alg = item.u32().ok_or(bad.clone())?;
        let bytes = item.field().ok_or(bad.clone())?;
        out.push((alg, bytes));
    }
    Ok(out)
}

fn check_signer<'a>(
    signer: &'a [u8],
    scheme: Scheme,
    top: &[u8; 32],
) -> Result<SchemeFacts<'a>, VerifyError> {
    let name = scheme.name();
    let bad = VerifyError::Malformed(name);
    let mut s = Lp::new(signer);
    let signed = s.field().ok_or(bad.clone())?;
    let sdk = match scheme {
        Scheme::V2 => None,
        Scheme::V3 => Some((s.u32().ok_or(bad.clone())?, s.u32().ok_or(bad.clone())?)),
    };
    let sigs = alg_list(s.seq().ok_or(bad.clone())?, &bad)?;
    let spki = s.field().ok_or(bad.clone())?;
    if sigs.is_empty() {
        return Err(bad);
    }
    // Android checks the strongest algorithm it supports, so a signer that
    // lists any other is refused rather than checked by `0x0103` alone.
    if sigs.iter().any(|(alg, _)| *alg != SIG_RSA_PKCS1_SHA256) {
        return Err(VerifyError::Unsupported(name));
    }
    let sig = sigs
        .iter()
        .find(|(alg, _)| *alg == SIG_RSA_PKCS1_SHA256)
        .map(|(_, sig)| *sig)
        .ok_or(VerifyError::Unsupported(name))?;
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, spki)
        .verify(signed, sig)
        .map_err(|_| VerifyError::BadSignature(name))?;

    // Signed data, parsed only now that its signature checked.
    let mut d = Lp::new(signed);
    let digests = alg_list(d.seq().ok_or(bad.clone())?, &bad)?;
    let mut certs = d.seq().ok_or(bad.clone())?;
    let cert = certs.field().ok_or(bad.clone())?;
    if let Some(range) = sdk {
        let signed_range = (d.u32().ok_or(bad.clone())?, d.u32().ok_or(bad.clone())?);
        if signed_range != range || range.0 > range.1 {
            return Err(bad);
        }
    }
    let mut attrs = d.seq().ok_or(bad.clone())?;
    // v3 attributes (such as proof-of-rotation, `0x3ba06f8c`) are checked by
    // Android and not by us, so any is refused.
    if scheme == Scheme::V3 && !attrs.is_empty() {
        return Err(VerifyError::Unsupported(name));
    }
    let mut needs_v3 = false;
    let mut n = 0usize;
    while !attrs.is_empty() {
        n += 1;
        if n > MAX_LIST_ITEMS {
            return Err(bad);
        }
        let mut attr = Lp::new(attrs.field().ok_or(bad.clone())?);
        let id = attr.u32().ok_or(bad.clone())?;
        if id == STRIPPING_PROTECTION && attr.u32() == Some(STRIPPING_PROTECTION_V3) {
            needs_v3 = scheme == Scheme::V2;
        }
    }
    let algs = |l: &[(u32, &[u8])]| l.iter().map(|(a, _)| *a).collect::<Vec<_>>();
    if algs(&digests) != algs(&sigs) {
        return Err(bad);
    }
    let digest = digests
        .iter()
        .find(|(alg, _)| *alg == SIG_RSA_PKCS1_SHA256)
        .map(|(_, d)| *d)
        .ok_or(bad)?;
    if digest != top.as_slice() {
        return Err(VerifyError::DigestMismatch(name));
    }
    if cert_spki(cert) != Some(spki) {
        return Err(VerifyError::CertMismatch(name));
    }
    Ok(SchemeFacts {
        cert,
        needs_v3,
        sdk,
    })
}

/// One DER element and the bytes after it.
struct Der<'a> {
    tag: u8,
    /// The whole element: tag, length and contents.
    whole: &'a [u8],
    contents: &'a [u8],
    rest: &'a [u8],
}

/// Reads one DER element. Only one-byte tags and definite lengths of up to
/// four bytes.
fn der(buf: &[u8]) -> Option<Der<'_>> {
    let (&tag, rest) = buf.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let (bytes, r) = rest.split_at_checked(n)?;
        rest = r;
        bytes.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b))
    };
    let header = buf.len() - rest.len();
    let (contents, after) = rest.split_at_checked(len)?;
    let whole = buf.get(..header.checked_add(len)?)?;
    Some(Der {
        tag,
        whole,
        contents,
        rest: after,
    })
}

/// The SubjectPublicKeyInfo (whole DER element) of an X.509 certificate:
/// `Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version
/// OPTIONAL, serialNumber, signature, issuer, validity, subject,
/// subjectPublicKeyInfo, … }, … }`.
pub(crate) fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    let outer = der(cert).filter(|d| d.tag == 0x30)?;
    let tbs = der(outer.contents).filter(|d| d.tag == 0x30)?;
    let mut rest = tbs.contents;
    let first = der(rest)?;
    if first.tag == 0xa0 {
        rest = first.rest;
    }
    // serialNumber, signature, issuer, validity, subject.
    for want in [0x02, 0x30, 0x30, 0x30, 0x30] {
        rest = der(rest).filter(|d| d.tag == want)?.rest;
    }
    der(rest).filter(|d| d.tag == 0x30).map(|d| d.whole)
}
