use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::block::Lp;
use super::verify::{Scheme, cert_spki, check_scheme};
use super::*;
use crate::apk::{block_pairs, walk_pairs};
use crate::zipwrite::tests::{repack_bytes, repack_fixture};
use crate::zipwrite::testzip::{build, entry, with_block};

/// A 2048-bit test key (PKCS#8) and its self-signed certificate, made once.
fn key() -> &'static (Vec<u8>, Vec<u8>) {
    static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(new_key)
}

fn new_key() -> (Vec<u8>, Vec<u8>) {
    let kp = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
        .unwrap();
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    let cert = params.self_signed(&kp).unwrap();
    (kp.serialize_der(), cert.der().to_vec())
}

struct Dir {
    dir: tempfile::TempDir,
}

impl Dir {
    fn new() -> Dir {
        Dir {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn put(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

fn sign_with(unsigned: &[u8], key: &(Vec<u8>, Vec<u8>)) -> Result<Vec<u8>, SignError> {
    let d = Dir::new();
    let src = d.put("unsigned.apk", unsigned);
    let dest = d.dir.path().join("signed.apk.tmp");
    sign_apk(&src, &dest, &key.0, &key.1)?;
    Ok(std::fs::read(&dest).unwrap())
}

fn sign_bytes(unsigned: &[u8]) -> Vec<u8> {
    sign_with(unsigned, key()).unwrap()
}

fn verify_bytes(bytes: &[u8]) -> Result<Verified, VerifyError> {
    let d = Dir::new();
    verify_apk(&d.put("x.apk", bytes))
}

/// A small, fixed, unsigned APK.
fn fixed_apk() -> Vec<u8> {
    build(&[
        entry("AndroidManifest.xml", &[1u8; 100], true),
        entry("classes.dex", b"dex\n035\0fixed", false),
        entry("res/raw/r.txt", b"a raw resource", false),
    ])
}

/// The fixed APK repacked with a new DEX, then signed: small, so every
/// byte can be flipped.
fn sign_fixture() -> Vec<u8> {
    let unsigned = repack_bytes(
        &fixed_apk(),
        &[("classes.dex".to_string(), b"dex\n035\0patched".to_vec())],
    )
    .unwrap()
    .bytes;
    sign_bytes(&unsigned)
}

fn layout_of(bytes: &[u8]) -> ZipLayout {
    let d = Dir::new();
    open_apk(&d.put("x.apk", bytes)).unwrap().layout()
}

/// Every offset of sections 1, 3 and 4.
fn signed_section_offsets(bytes: &[u8]) -> Vec<usize> {
    let l = layout_of(bytes);
    (0..l.section1_end as usize)
        .chain(l.cd_offset as usize..bytes.len())
        .collect()
}

/// The content digest of an APK in memory.
fn top_digest(bytes: &[u8]) -> [u8; 32] {
    let d = Dir::new();
    let apk = open_apk(&d.put("x.apk", bytes)).unwrap();
    content_digest(apk.file(), &apk.layout()).unwrap()
}

/// The first value of `id` in the signing block.
fn block_value(bytes: &[u8], id: u32) -> Option<Vec<u8>> {
    let d = Dir::new();
    let apk = open_apk(&d.put("x.apk", bytes)).unwrap();
    let (_, pairs) = block_pairs(apk.file(), apk.layout().cd_offset)?;
    walk_pairs(&pairs)
        .into_iter()
        .find(|(i, _)| *i == id)
        .map(|(_, v)| v.to_vec())
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(digest::digest(&digest::SHA256, b).as_ref());
    d
}

#[test]
fn our_verifier_accepts_our_output() {
    let unsigned = repack_fixture();
    let signed = sign_bytes(&unsigned);
    let v = verify_bytes(&signed).unwrap();
    assert!(v.v2 && v.v3);
    assert_eq!(v.cert_sha256, hex(&sha256(&key().1)));
    // Our reader sees both schemes, reads every entry, and section 1 is
    // the unsigned file's entries byte for byte.
    let d = Dir::new();
    let mut apk = open_apk(&d.put("s.apk", &signed)).unwrap();
    let s = apk.signing();
    assert!(s.v2 && s.v3 && !s.v1 && !s.v31);
    let names: Vec<String> = apk.entries().iter().map(|e| e.name.clone()).collect();
    for n in names {
        apk.read_entry(&n, 1 << 20).unwrap();
    }
    let ul = layout_of(&unsigned);
    let sl = apk.layout();
    assert_eq!(sl.section1_end, ul.cd_offset);
    assert_eq!(
        signed[..sl.section1_end as usize],
        unsigned[..ul.cd_offset as usize]
    );
    assert_eq!(
        signed[sl.cd_offset as usize..sl.eocd_offset as usize],
        unsigned[ul.cd_offset as usize..ul.eocd_offset as usize]
    );
}

#[test]
fn every_single_byte_flip_in_signed_sections_rejected() {
    let signed = sign_fixture();
    assert!(verify_bytes(&signed).is_ok());
    for off in signed_section_offsets(&signed) {
        let mut b = signed.clone();
        b[off] ^= 1;
        assert!(verify_bytes(&b).is_err(), "offset {off}");
    }
}

/// A regression pin, not an independent known answer (pre-flight #38):
/// computed once in this task from our own code, then frozen. Its
/// correctness rests on the Step 1 probe, the byte-flip test and our
/// verifier.
const FROZEN_TOP_DIGEST: &str = "17756209bd3771e3d6e9a0905b9aaf0c0c55be2f7309fba483b0d74dd3f6dd4b";

#[test]
fn known_answer_digest_frozen() {
    assert_eq!(hex(&top_digest(&fixed_apk())), FROZEN_TOP_DIGEST);
}

#[test]
fn chunk_prefixes_a5_and_5a() {
    let chunk = |b: &[u8]| {
        let mut m = vec![0xa5];
        m.extend_from_slice(&(b.len() as u32).to_le_bytes());
        m.extend_from_slice(b);
        sha256(&m)
    };
    let top = |chunks: &[[u8; 32]]| {
        let mut m = vec![0x5a];
        m.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        for c in chunks {
            m.extend_from_slice(c);
        }
        sha256(&m)
    };
    // One small section: one chunk.
    assert_eq!(digest_slices(&[b"abc"]), top(&[chunk(b"abc")]));
    // A section one byte over 1 MiB: two chunks; the next section starts
    // its own chunk (chunks never span sections).
    let big: Vec<u8> = (0..CHUNK + 1).map(|i| i as u8).collect();
    assert_eq!(
        digest_slices(&[&big, b"cd", b"eocd"]),
        top(&[
            chunk(&big[..CHUNK]),
            chunk(&big[CHUNK..]),
            chunk(b"cd"),
            chunk(b"eocd"),
        ])
    );
    // An empty section adds no chunk.
    assert_eq!(digest_slices(&[b"", b"abc"]), top(&[chunk(b"abc")]));
}

#[test]
fn eocd_cd_offset_replaced_for_digest() {
    let unsigned = repack_fixture();
    let signed = sign_bytes(&unsigned);
    // The signed file's digest reads its end record's offset as section
    // 1's end, which is the unsigned file's real offset.
    assert_eq!(top_digest(&signed), top_digest(&unsigned));
    let l = layout_of(&signed);
    let mut eocd = signed[l.eocd_offset as usize..].to_vec();
    assert_eq!(
        u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as u64,
        l.cd_offset
    );
    eocd[16..20].copy_from_slice(&(l.section1_end as u32).to_le_bytes());
    assert_eq!(
        top_digest(&signed),
        digest_slices(&[
            &signed[..l.section1_end as usize],
            &signed[l.cd_offset as usize..l.eocd_offset as usize],
            &eocd,
        ])
    );
    // And the v2 and v3 digests are that value.
    let top = top_digest(&signed);
    for (id, scheme) in [(V2_BLOCK_ID, Scheme::V2), (V3_BLOCK_ID, Scheme::V3)] {
        let v = block_value(&signed, id).unwrap();
        assert!(check_scheme(&v, scheme, &top).is_ok());
        let mut other = top;
        other[0] ^= 1;
        assert!(matches!(
            check_scheme(&v, scheme, &other),
            Err(VerifyError::DigestMismatch(_))
        ));
    }
}

/// The signer of a scheme value: (signed data, the bytes after it).
fn signer_of(value: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut signers = Lp::new(value).seq().unwrap();
    let signer = signers.field().unwrap();
    assert!(signers.is_empty());
    let mut s = Lp::new(signer);
    let signed = s.field().unwrap().to_vec();
    (signed.clone(), signer[4 + signed.len()..].to_vec())
}

#[test]
fn v3_min_sdk_28_max_7fffffff() {
    let signed = sign_fixture();
    let v3 = block_value(&signed, V3_BLOCK_ID).unwrap();
    let (data, after) = signer_of(&v3);
    // The signer: min and max SDK right after the signed data.
    assert_eq!(after[..8], [28, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f]);
    // The signed data: digests, certificates, then the same range and an
    // empty attribute list.
    let mut d = Lp::new(&data);
    let mut digests = d.seq().unwrap();
    let mut item = digests.seq().unwrap();
    assert_eq!(item.u32(), Some(0x0103));
    assert_eq!(item.field().unwrap().len(), 32);
    assert_eq!(d.seq().unwrap().field().unwrap(), key().1.as_slice());
    assert_eq!(d.u32(), Some(28));
    assert_eq!(d.u32(), Some(0x7fff_ffff));
    assert_eq!(d.field(), Some(&[][..]));
    assert!(d.is_empty());
    let top = top_digest(&signed);
    let facts = check_scheme(&v3, Scheme::V3, &top).unwrap();
    assert_eq!(facts.sdk, Some((28, 0x7fff_ffff)));
}

#[test]
fn stripping_protection_attribute_present() {
    let signed = sign_fixture();
    let v2 = block_value(&signed, V2_BLOCK_ID).unwrap();
    let (data, after) = signer_of(&v2);
    // v2's signer has no SDK range: the signatures follow the signed data.
    let mut sigs = Lp::new(&after).seq().unwrap();
    assert_eq!(sigs.seq().unwrap().u32(), Some(0x0103));
    let mut d = Lp::new(&data);
    d.seq().unwrap();
    d.seq().unwrap();
    let attrs = d.field().unwrap();
    assert_eq!(
        attrs,
        [8, 0, 0, 0, 0x0d, 0xf0, 0xef, 0xbe, 3, 0, 0, 0].as_slice()
    );
    assert!(d.is_empty());
    let top = top_digest(&signed);
    assert!(check_scheme(&v2, Scheme::V2, &top).unwrap().needs_v3);
    // With the v3 block removed, the v2 signature alone is refused.
    let l = layout_of(&signed);
    let mut unsigned = signed[..l.section1_end as usize].to_vec();
    unsigned.extend_from_slice(&signed[l.cd_offset as usize..]);
    let e = unsigned.len() - 22;
    unsigned[e + 16..e + 20].copy_from_slice(&(l.section1_end as u32).to_le_bytes());
    let only_v2 = with_block(&unsigned, &[(V2_BLOCK_ID, &v2)]);
    assert_eq!(verify_bytes(&only_v2), Err(VerifyError::Stripped));
    let v3 = block_value(&signed, V3_BLOCK_ID).unwrap();
    let only_v3 = with_block(&unsigned, &[(V3_BLOCK_ID, &v3)]);
    let v = verify_bytes(&only_v3).unwrap();
    assert!(!v.v2 && v.v3);
}

#[test]
fn unsigned_apk_is_not_signed() {
    assert_eq!(verify_bytes(&fixed_apk()), Err(VerifyError::NotSigned));
}

#[test]
fn signing_a_signed_apk_replaces_its_block() {
    let once = sign_fixture();
    let twice = sign_bytes(&once);
    assert_eq!(twice, once, "PKCS#1 v1.5 is deterministic");
    let other = new_key();
    let resigned = sign_with(&once, &other).unwrap();
    let v = verify_bytes(&resigned).unwrap();
    assert_eq!(v.cert_sha256, hex(&sha256(&other.1)));
    assert_eq!(
        resigned
            .windows(16)
            .filter(|w| w == b"APK Sig Block 42")
            .count(),
        1
    );
}

#[test]
fn certificate_of_another_key_is_refused() {
    let other = new_key();
    let mixed = (key().0.clone(), other.1);
    assert_eq!(
        sign_with(&fixed_apk(), &mixed),
        Err(SignError::CertMismatch)
    );
    assert_eq!(
        sign_with(&fixed_apk(), &(vec![1, 2, 3], key().1.clone())),
        Err(SignError::Key)
    );
    assert_eq!(
        SignError::Key.to_string(),
        "The signing key couldn't be read"
    );
    assert!(cert_spki(&key().1).is_some());
}

#[test]
fn an_existing_dest_is_never_overwritten() {
    let d = Dir::new();
    let src = d.put("u.apk", &fixed_apk());
    let dest = d.put("dest.apk.tmp", b"keep me");
    let k = key();
    assert!(matches!(
        sign_apk(&src, &dest, &k.0, &k.1),
        Err(SignError::Io(_))
    ));
    assert_eq!(std::fs::read(&dest).unwrap(), b"keep me");
}

/// xorshift64, so the inputs are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn random_signing_blocks_never_panic() {
    let start = Instant::now();
    let signed = sign_fixture();
    let top = top_digest(&signed);
    let v2 = block_value(&signed, V2_BLOCK_ID).unwrap();
    let v3 = block_value(&signed, V3_BLOCK_ID).unwrap();
    let cert = key().1.clone();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for i in 0..3000 {
        let (base, scheme) = if i % 2 == 0 {
            (&v2, Scheme::V2)
        } else {
            (&v3, Scheme::V3)
        };
        let mut v = base.clone();
        match i % 4 {
            0 => v.truncate(rng.below(v.len() + 1)),
            1 => {
                for _ in 0..1 + rng.below(4) {
                    let at = rng.below(v.len());
                    v[at] = rng.next() as u8;
                }
            }
            2 => {
                // A length field made huge.
                let at = rng.below(v.len().saturating_sub(4));
                v[at..at + 4].copy_from_slice(&(rng.next() as u32).to_le_bytes());
            }
            _ => v = (0..rng.below(300)).map(|_| rng.next() as u8).collect(),
        }
        let _ = check_scheme(&v, scheme, &top);
        let mut c = cert.clone();
        if !c.is_empty() {
            let at = rng.below(c.len());
            c[at] = rng.next() as u8;
            c.truncate(rng.below(c.len() + 1));
        }
        let _ = cert_spki(&c);
    }
    // Whole files whose signing block is damaged.
    let l = layout_of(&signed);
    for _ in 0..300 {
        let mut b = signed.clone();
        let at = l.section1_end as usize + rng.below((l.cd_offset - l.section1_end) as usize);
        b[at] = rng.next() as u8;
        let _ = verify_bytes(&b);
    }
    assert!(start.elapsed() < Duration::from_secs(60));
}
