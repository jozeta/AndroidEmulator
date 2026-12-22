//! APK Signature Scheme v2 and v3 signing and verification (F19 D19.6),
//! our own implementation over aws-lc-rs, with no Java and no apksigner.
//!
//! The formats follow source.android.com's pages, read 2026-12-22:
//! - "APK Signature Scheme v2",
//!   <https://source.android.com/docs/security/features/apksigning/v2>;
//! - "APK Signature Scheme v3",
//!   <https://source.android.com/docs/security/features/apksigning/v3>.
//!
//! The v2 stripping-protection attribute (`0xbeeff00d` with the value 3,
//! which tells a v2 verifier that a v3 signature must be there too) is not
//! on those pages: it follows AOSP's apksig (Apache-2.0),
//! `V2SchemeSigner.generateAdditionalAttributes` and
//! `V2SchemeConstants.STRIPPING_PROTECTION_ATTR_ID`.
//!
//! An APK has four sections: [1] the entries, [2] the APK Signing Block,
//! [3] the central directory and [4] the end record. The content digest
//! covers sections 1, 3 and 4, each split into 1 MiB chunks (the last may
//! be shorter, and chunks never span sections), with the end record's
//! central-directory offset read as section 1's end:
//! `chunk = SHA-256(0xa5 ‖ u32le len ‖ bytes)` and
//! `top = SHA-256(0x5a ‖ u32le count ‖ chunk digests)`. Both schemes sign
//! their signed data with algorithm `0x0103` (RSASSA-PKCS1-v1_5, SHA2-256);
//! v3's signer is for SDK 28 to `0x7fffffff`. The block goes just before the
//! central directory, whose offset in the end record moves past it.
//!
//! The block is deliberately not padded to a multiple of 4096. apksigner
//! adds a verity-padding pair (id `0x42726577`, not to be confused with the
//! stripping-protection attribute `0xbeeff00d` above) for fs-verity and v4
//! incremental installs; Android's install-time v2/v3 verification doesn't
//! need it, and neither feature is used here.
//!
//! The private key is borrowed only for the signing, never copied, logged
//! or shown: no type here holds it.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};

use crate::apk::{ZipLayout, read_at};
use crate::{ApkError, open_apk};

mod block;
mod verify;

pub use verify::{MAX_LIST_ITEMS, MAX_SIGNERS, Verified, VerifyError, verify_apk};

/// The v2 scheme's id in the APK Signing Block.
pub const V2_BLOCK_ID: u32 = 0x7109_871a;
/// The v3 scheme's id in the APK Signing Block.
pub const V3_BLOCK_ID: u32 = 0xf053_68c0;
/// The v3.1 scheme's id, which we never write and our verifier refuses.
pub const V31_BLOCK_ID: u32 = 0x1b93_ad61;
/// RSASSA-PKCS1-v1_5 with SHA2-256.
pub const SIG_RSA_PKCS1_SHA256: u32 = 0x0103;
/// The content digest's chunk size.
pub const CHUNK: usize = 1 << 20;
/// The v2 additional attribute saying a v3 signature is also present.
pub const STRIPPING_PROTECTION: u32 = 0xbeef_f00d;
/// The stripping-protection attribute's value: scheme v3.
pub const STRIPPING_PROTECTION_V3: u32 = 3;
/// v3's signer SDK range.
pub const V3_MIN_SDK: u32 = 28;
pub const V3_MAX_SDK: u32 = 0x7fff_ffff;

const CHUNK_PREFIX: u8 = 0xa5;
const TOP_PREFIX: u8 = 0x5a;
/// Where the end record keeps the central directory's offset.
const EOCD_CD_OFFSET: usize = 16;
/// The end record without its comment.
const EOCD_LEN: u64 = 22;
/// Largest offset a non-zip64 archive can state.
const MAX_ZIP32: u64 = 0xffff_fffe;

/// Why signing failed. No text holds key bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    #[error("{0}")]
    Read(ApkError),
    #[error("The signing key couldn't be read")]
    Key,
    #[error("The certificate doesn't match the signing key")]
    CertMismatch,
    #[error("The certificate couldn't be read")]
    Cert,
    #[error("The APK couldn't be signed")]
    Crypto,
    #[error("Too large to sign")]
    TooLarge,
    #[error("{0}")]
    Io(String),
}

impl From<ApkError> for SignError {
    fn from(e: ApkError) -> Self {
        SignError::Read(e)
    }
}

fn io(e: std::io::Error) -> SignError {
    SignError::Io(e.to_string())
}

/// Signs the APK at `unsigned` with v2 and v3 and writes the result to
/// `dest`, a new file (never one that exists, so never through a link). Any
/// old signing block in `unsigned` is left out. `key_pkcs8` is an RSA key
/// (PKCS#8 DER) and `cert_der` its X.509 certificate, whose public key must
/// be the key's. Nothing is renamed: the caller verifies `dest` with
/// [`verify_apk`] and only then moves it into place. On an error `dest` may
/// hold a partial file the caller removes.
pub fn sign_apk(
    unsigned: &Path,
    dest: &Path,
    key_pkcs8: &[u8],
    cert_der: &[u8],
) -> Result<(), SignError> {
    let key = RsaKeyPair::from_pkcs8(key_pkcs8).map_err(|_| SignError::Key)?;
    let spki = key.public_key().as_der().map_err(|_| SignError::Key)?;
    let spki = spki.as_ref();
    let cert_spki = verify::cert_spki(cert_der).ok_or(SignError::Cert)?;
    if cert_spki != spki {
        return Err(SignError::CertMismatch);
    }
    let apk = open_apk(unsigned)?;
    let layout = apk.layout();
    let file = apk.file();
    let top = content_digest(file, &layout)?;

    let rng = SystemRandom::new();
    let sign = |data: &[u8]| {
        let mut sig = vec![0u8; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &rng, data, &mut sig)
            .map_err(|_| SignError::Crypto)?;
        Ok::<_, SignError>(sig)
    };
    let v2_signed = block::v2_signed_data(&top, cert_der);
    let v2 = block::v2_value(&v2_signed, &sign(&v2_signed)?, spki);
    let v3_signed = block::v3_signed_data(&top, cert_der);
    let v3 = block::v3_value(&v3_signed, &sign(&v3_signed)?, spki);
    let signing_block = block::signing_block(&[(V2_BLOCK_ID, &v2), (V3_BLOCK_ID, &v3)]);

    let new_cd_offset = layout
        .section1_end
        .checked_add(signing_block.len() as u64)
        .filter(|&o| o.saturating_add(layout.size - layout.cd_offset) <= MAX_ZIP32)
        .ok_or(SignError::TooLarge)?;
    let mut eocd = end_record(file, &layout)?;
    put_cd_offset(&mut eocd, new_cd_offset);

    // Owner-only from the start (no window with the umask's mode).
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let out = options.open(dest).map_err(io)?;
    let mut w = std::io::BufWriter::new(&out);
    copy_range(file, 0, layout.section1_end, &mut w)?;
    w.write_all(&signing_block).map_err(io)?;
    copy_range(file, layout.cd_offset, layout.eocd_offset, &mut w)?;
    w.write_all(&eocd).map_err(io)?;
    w.flush().map_err(io)?;
    drop(w);
    out.sync_all().map_err(io)?;
    Ok(())
}

/// Copies `[from, to)` of `file` into `w`, exactly.
fn copy_range(mut file: &File, from: u64, to: u64, w: &mut impl Write) -> Result<(), SignError> {
    let len = to.saturating_sub(from);
    file.seek(SeekFrom::Start(from)).map_err(io)?;
    let n = std::io::copy(&mut file.take(len), w).map_err(io)?;
    if n != len {
        return Err(SignError::Io("the file changed while it was signed".into()));
    }
    Ok(())
}

/// The end record (with its comment), at most 64 KiB + 22 bytes.
pub(crate) fn end_record(file: &File, layout: &ZipLayout) -> Result<Vec<u8>, ApkError> {
    let len = layout.size.saturating_sub(layout.eocd_offset);
    if !(EOCD_LEN..=EOCD_LEN + 0xffff).contains(&len) {
        return Err(ApkError::Malformed {
            part: "zip end record",
            offset: layout.eocd_offset,
        });
    }
    let mut eocd = vec![0u8; len as usize];
    read_at(file, layout.eocd_offset, &mut eocd)?;
    Ok(eocd)
}

fn put_cd_offset(eocd: &mut [u8], offset: u64) {
    if let Some(s) = eocd.get_mut(EOCD_CD_OFFSET..EOCD_CD_OFFSET + 4) {
        s.copy_from_slice(&(offset as u32).to_le_bytes());
    }
}

/// The content digest of an APK laid out as `layout` (see the module
/// notes), read from `file`.
pub(crate) fn content_digest(file: &File, layout: &ZipLayout) -> Result<[u8; 32], ApkError> {
    let mut eocd = end_record(file, layout)?;
    put_cd_offset(&mut eocd, layout.section1_end);
    let mut chunks = Vec::new();
    let mut f = file;
    f.seek(SeekFrom::Start(0))
        .map_err(|e| ApkError::Io(e.to_string()))?;
    chunk_digests(
        f.take(layout.section1_end),
        layout.section1_end,
        &mut chunks,
    )?;
    f.seek(SeekFrom::Start(layout.cd_offset))
        .map_err(|e| ApkError::Io(e.to_string()))?;
    let cd_len = layout.eocd_offset - layout.cd_offset;
    chunk_digests(f.take(cd_len), cd_len, &mut chunks)?;
    chunk_digests(&eocd[..], eocd.len() as u64, &mut chunks)?;
    Ok(top_digest(&chunks))
}

/// The content digest of in-memory sections, for tests.
#[cfg(test)]
pub(crate) fn digest_slices(sections: &[&[u8]]) -> [u8; 32] {
    let mut chunks = Vec::new();
    for s in sections {
        chunk_digests(*s, s.len() as u64, &mut chunks).unwrap();
    }
    top_digest(&chunks)
}

/// Appends the digests of `len` bytes of `src`, in 1 MiB chunks.
fn chunk_digests(mut src: impl Read, len: u64, out: &mut Vec<[u8; 32]>) -> Result<(), ApkError> {
    let mut buf = vec![0u8; CHUNK.min(usize::try_from(len).unwrap_or(CHUNK))];
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left.min(CHUNK as u64)).unwrap_or(CHUNK);
        let chunk = buf
            .get_mut(..n)
            .ok_or_else(|| ApkError::Io("chunk buffer".into()))?;
        src.read_exact(chunk)
            .map_err(|_| ApkError::Io("the file changed while it was read".into()))?;
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(&[CHUNK_PREFIX]);
        ctx.update(&(n as u32).to_le_bytes());
        ctx.update(chunk);
        let mut d = [0u8; 32];
        d.copy_from_slice(ctx.finish().as_ref());
        out.push(d);
        left -= n as u64;
    }
    Ok(())
}

fn top_digest(chunks: &[[u8; 32]]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&[TOP_PREFIX]);
    ctx.update(&(chunks.len() as u32).to_le_bytes());
    for c in chunks {
        ctx.update(c);
    }
    let mut d = [0u8; 32];
    d.copy_from_slice(ctx.finish().as_ref());
    d
}

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests;
