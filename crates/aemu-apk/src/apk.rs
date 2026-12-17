//! APK files: a zip archive read the way Android's `libziparchive` reads it.
//! The end record and the APK Signing Block are found by our own bounded
//! reads (every length checked against the file size); the `zip` crate then
//! reads the central directory and entry data, and must agree with our end
//! record. Entry names are hostile text: they are shown, never used as paths.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use zip::read::{ArchiveOffset, Config};
use zip::{CompressionMethod, ZipArchive};

use crate::bytes::Reader;
use crate::{ApkError, MAX_APK_BYTES, MAX_ZIP_ENTRIES};

/// `EndOfCentralDirectoryRecord` without its comment.
const EOCD_LEN: usize = 22;
const EOCD_SIG: [u8; 4] = 0x0605_4b50u32.to_le_bytes();
/// The zip64 end-record locator, which would sit just before the end record.
const ZIP64_LOCATOR_SIG: [u8; 4] = 0x0706_4b50u32.to_le_bytes();
const ZIP64_LOCATOR_LEN: usize = 20;
const MAX_COMMENT: usize = 0xFFFF;
/// Largest central directory read (names, extras and comments of every
/// entry). Real APKs need a few MiB.
const MAX_CD_BYTES: u64 = 64 << 20;

const SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// The signing block's footer: its size (`u64`) and the magic.
const SIG_FOOTER_LEN: u64 = 24;
/// Most id-value pairs walked in a signing block; real ones hold a handful.
const MAX_SIG_PAIRS: usize = 256;
const V2_ID: u32 = 0x7109_871a;
const V3_ID: u32 = 0xf053_68c0;
const V31_ID: u32 = 0x1b93_ad61;

/// Names longer than this (in bytes) count as odd.
const MAX_NAME_BYTES: usize = 4096;
/// Entries listed in `PackageFacts::largest`.
const LARGEST: usize = 20;
/// Most ABI folders listed; longer names or other characters are skipped.
const MAX_ABIS: usize = 32;
const MAX_ABI_LEN: usize = 32;
/// Longest entry name quoted in an error text, in characters.
const MAX_QUOTED_NAME: usize = 200;
/// The text when the file changed between `open_apk` and a later read.
const CHANGED: &str = "the file changed since it was opened";

/// One zip entry, as its central directory record states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkEntry {
    /// The name, decoded lossily. Never a file-system path.
    pub name: String,
    /// Uncompressed size, as stated.
    pub size: u64,
    /// Compressed size, as stated.
    pub compressed: u64,
}

/// The signature schemes present. v1 is the JAR signature files in
/// `META-INF/`; v2, v3 and v3.1 are blocks in the APK Signing Block. Nothing
/// is verified: these say what is there, not that it is valid.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigningSchemes {
    pub v1: bool,
    pub v2: bool,
    pub v3: bool,
    pub v31: bool,
}

/// Facts about the package file itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFacts {
    pub size: u64,
    /// SHA-256 of the whole file, lowercase hex.
    pub sha256: String,
    pub entries: usize,
    /// `classes.dex`, `classes2.dex`, … at the top level.
    pub dex_files: u32,
    /// The folders under `lib/` that hold files, sorted.
    pub native_abis: Vec<String>,
    pub signing: SigningSchemes,
    /// The 20 largest entries by stated uncompressed size.
    pub largest: Vec<ApkEntry>,
    /// Names with a `..` part, absolute names (`/x`, `\x`, `C:\x`), names
    /// with a NUL, and names over 4 KiB.
    pub odd_names: usize,
}

/// An open APK. Keeps the file open, so later reads see the same file.
pub struct Apk {
    archive: ZipArchive<File>,
    /// A second handle on the same open file, for hashing.
    file: File,
    size: u64,
    entries: Vec<ApkEntry>,
    signing: SigningSchemes,
}

impl std::fmt::Debug for Apk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Apk")
            .field("size", &self.size)
            .field("entries", &self.entries.len())
            .field("signing", &self.signing)
            .finish_non_exhaustive()
    }
}

fn io(e: std::io::Error) -> ApkError {
    ApkError::Io(e.to_string())
}

fn zip_err(e: zip::result::ZipError) -> ApkError {
    ApkError::Zip(e.to_string())
}

/// Opens a plain file of at most `MAX_APK_BYTES` as an APK.
///
/// Refused: no end record (`NotAnApk`); an end record that is damaged,
/// zip64 or multi-disk, or a central directory over 64 MiB; duplicate entry
/// names (Android refuses them since the "master key" bug, where a checker
/// and the installer read different copies); a directory the `zip` crate
/// reads differently from our end record. A missing or damaged signing
/// block is not an error: it shows no v2/v3 signature.
pub fn open_apk(path: &Path) -> Result<Apk, ApkError> {
    // Checked before opening too, so a FIFO doesn't block the open.
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(ApkError::Io("not a plain file".to_string()));
    }
    let mut file = File::open(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(ApkError::Io("not a plain file".to_string()));
    }
    let size = meta.len();
    if size > MAX_APK_BYTES {
        return Err(ApkError::TooLarge("APK"));
    }
    let eocd = read_eocd(&mut file, size)?;
    let (v2, v3, v31) = signing_block(&mut file, eocd.cd_offset).unwrap_or_default();
    let hash_handle = file.try_clone().map_err(io)?;
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let archive = ZipArchive::with_config(config, file).map_err(zip_err)?;
    let directory = |part| ApkError::Malformed {
        part,
        offset: eocd.cd_offset,
    };
    if archive.central_directory_start() != eocd.cd_offset {
        return Err(directory("zip directory"));
    }
    if archive.has_duplicate_names() {
        return Err(directory("zip directory (duplicate entry names)"));
    }
    if archive.len() != eocd.entries {
        return Err(directory("zip directory"));
    }
    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let e = archive.by_index_data(i).map_err(zip_err)?;
        entries.push(ApkEntry {
            name: String::from_utf8_lossy(e.name_raw()).into_owned(),
            size: e.size(),
            compressed: e.compressed_size(),
        });
    }
    let v1 = has_v1(&entries);
    Ok(Apk {
        archive,
        file: hash_handle,
        size,
        entries,
        signing: SigningSchemes { v1, v2, v3, v31 },
    })
}

impl Apk {
    pub fn entries(&self) -> &[ApkEntry] {
        &self.entries
    }

    /// The bytes of entry `name` (its exact bytes, as Android looks names
    /// up), at most `cap` of them: `TooLarge` when the entry states or
    /// inflates to more. Only stored and deflated entries are read.
    pub fn read_entry(&mut self, name: &str, cap: usize) -> Result<Vec<u8>, ApkError> {
        let part = part_name(name);
        let index = self
            .archive
            .index_for_name_raw(name.as_bytes())
            .ok_or(ApkError::MissingEntry(part))?;
        let (method, size) = {
            let e = self.archive.by_index_data(index).map_err(zip_err)?;
            (e.compression(), e.size())
        };
        if !matches!(
            method,
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(ApkError::Zip(format!(
                "{}: unsupported compression method {method:?}",
                quoted(name)
            )));
        }
        let cap64 = u64::try_from(cap).unwrap_or(u64::MAX);
        if size > cap64 {
            return Err(ApkError::TooLarge(part));
        }
        let failed = |e: &dyn std::fmt::Display| ApkError::Zip(format!("{}: {e}", quoted(name)));
        let entry = self.archive.by_index(index).map_err(|e| failed(&e))?;
        // The zip reader stops at the stated size; `take` bounds it anyway.
        let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(cap).min(cap));
        entry
            .take(cap64.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| failed(&e))?;
        if out.len() > cap {
            return Err(ApkError::TooLarge(part));
        }
        Ok(out)
    }

    pub fn signing(&self) -> SigningSchemes {
        self.signing
    }
}

/// `TooLarge` and `MissingEntry` carry a static part name: the well-known
/// entries by name, any other as "zip entry".
fn part_name(name: &str) -> &'static str {
    match name {
        "AndroidManifest.xml" => "AndroidManifest.xml",
        "resources.arsc" => "resources.arsc",
        _ => "zip entry",
    }
}

/// An entry name for an error text, cut to a few hundred characters.
fn quoted(name: &str) -> String {
    match name.char_indices().nth(MAX_QUOTED_NAME) {
        Some((cut, _)) => format!("{}…", name.get(..cut).unwrap_or_default()),
        None => name.to_string(),
    }
}

/// What the end record says about the central directory.
struct Eocd {
    cd_offset: u64,
    entries: usize,
}

fn read_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), ApkError> {
    file.seek(SeekFrom::Start(offset)).map_err(io)?;
    file.read_exact(buf).map_err(io)
}

/// Finds the end record the way `libziparchive` does: the last signature in
/// the final 64 KiB + 22 bytes, whose comment must fit in the file and whose
/// central directory must end before it.
fn read_eocd(file: &mut File, size: u64) -> Result<Eocd, ApkError> {
    let tail_len = size.min((EOCD_LEN + MAX_COMMENT) as u64);
    if tail_len < EOCD_LEN as u64 {
        return Err(ApkError::NotAnApk);
    }
    let tail_start = size - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    read_at(file, tail_start, &mut tail)?;
    let at = tail
        .windows(4)
        .take(tail.len() - EOCD_LEN + 1)
        .rposition(|w| w == EOCD_SIG)
        .ok_or(ApkError::NotAnApk)?;
    let eocd_offset = tail_start + at as u64;
    let bad = |part| ApkError::Malformed {
        part,
        offset: eocd_offset,
    };
    let mut r = Reader::new(&tail, "zip end record").at(at + 4)?;
    let disk = r.u16()?;
    let cd_disk = r.u16()?;
    let on_disk = r.u16()?;
    let total = r.u16()?;
    let cd_size = u64::from(r.u32()?);
    let cd_offset = u64::from(r.u32()?);
    let comment = usize::from(r.u16()?);
    if r.remaining() < comment {
        return Err(bad("zip end record (comment)"));
    }
    if disk != 0 || cd_disk != 0 || on_disk != total {
        return Err(bad("zip end record (multi-disk archive)"));
    }
    let locator = at
        .checked_sub(ZIP64_LOCATOR_LEN)
        .and_then(|l| tail.get(l..l + 4));
    if locator == Some(ZIP64_LOCATOR_SIG.as_slice()) {
        return Err(bad("zip end record (zip64 is not supported)"));
    }
    if cd_offset.saturating_add(cd_size) > eocd_offset {
        return Err(bad("zip end record (directory past its end)"));
    }
    if cd_size > MAX_CD_BYTES {
        return Err(ApkError::TooLarge("zip directory"));
    }
    let entries = usize::from(total);
    if entries > MAX_ZIP_ENTRIES {
        return Err(ApkError::TooLarge("zip entries"));
    }
    Ok(Eocd { cd_offset, entries })
}

/// The (v2, v3, v3.1) ids in the APK Signing Block that ends where the
/// central directory starts. `None` for a missing or damaged block (sizes
/// that disagree or reach outside the file, a pair that runs past the
/// block, more than `MAX_SIG_PAIRS` pairs): Android would not accept it as
/// a signing block either.
fn signing_block(file: &mut File, cd_offset: u64) -> Option<(bool, bool, bool)> {
    let footer_at = cd_offset.checked_sub(SIG_FOOTER_LEN)?;
    let mut footer = [0u8; SIG_FOOTER_LEN as usize];
    read_at(file, footer_at, &mut footer).ok()?;
    let (size_bytes, magic) = footer.split_first_chunk::<8>()?;
    if magic != SIG_BLOCK_MAGIC {
        return None;
    }
    // The size counts everything but its own leading copy.
    let block_size = u64::from_le_bytes(*size_bytes);
    if block_size < SIG_FOOTER_LEN {
        return None;
    }
    let start = cd_offset.checked_sub(block_size.checked_add(8)?)?;
    let mut lead = [0u8; 8];
    read_at(file, start, &mut lead).ok()?;
    if u64::from_le_bytes(lead) != block_size {
        return None;
    }
    let (mut v2, mut v3, mut v31) = (false, false, false);
    let mut pos = start + 8;
    for _ in 0..=MAX_SIG_PAIRS {
        if pos == footer_at {
            return Some((v2, v3, v31));
        }
        let left = footer_at.checked_sub(pos)?;
        if left < 12 {
            return None;
        }
        let mut pair = [0u8; 12];
        read_at(file, pos, &mut pair).ok()?;
        let (len, id) = pair.split_first_chunk::<8>()?;
        let len = u64::from_le_bytes(*len);
        let id = u32::from_le_bytes(id.try_into().ok()?);
        if len < 4 || len > left - 8 {
            return None;
        }
        match id {
            V2_ID => v2 = true,
            V3_ID => v3 = true,
            V31_ID => v31 = true,
            _ => {}
        }
        pos += 8 + len;
    }
    None
}

/// A `.SF` file and a `.RSA`, `.DSA` or `.EC` file directly in `META-INF/`
/// (case-insensitive, as `JarFile` reads them).
fn has_v1(entries: &[ApkEntry]) -> bool {
    let mut sf = false;
    let mut sig = false;
    for e in entries {
        let Some(rest) = e.name.strip_prefix("META-INF/") else {
            continue;
        };
        if rest.contains('/') {
            continue;
        }
        let upper = rest.to_ascii_uppercase();
        if upper.ends_with(".SF") {
            sf = true;
        } else if upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC") {
            sig = true;
        }
    }
    sf && sig
}

/// Facts about the APK opened from `path`. The file is hashed through the
/// handle `open_apk` kept, so the facts are about the file that was read;
/// `path` must still have the same size.
pub fn package_facts(apk: &Apk, path: &Path) -> Result<PackageFacts, ApkError> {
    if std::fs::metadata(path).map_err(io)?.len() != apk.size {
        return Err(ApkError::Io(CHANGED.to_string()));
    }
    let sha256 = sha256_hex(&apk.file, apk.size)?;
    let entries = &apk.entries;
    let dex_files = entries.iter().filter(|e| is_dex(&e.name)).count();
    let mut abis = BTreeSet::new();
    for abi in entries.iter().filter_map(|e| abi_of(&e.name)) {
        if abis.len() >= MAX_ABIS {
            break;
        }
        abis.insert(abi.to_string());
    }
    let mut by_size: Vec<&ApkEntry> = entries.iter().collect();
    by_size.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    Ok(PackageFacts {
        size: apk.size,
        sha256,
        entries: entries.len(),
        dex_files: u32::try_from(dex_files).unwrap_or(u32::MAX),
        native_abis: abis.into_iter().collect(),
        signing: apk.signing,
        largest: by_size.into_iter().take(LARGEST).cloned().collect(),
        odd_names: entries.iter().filter(|e| is_odd(&e.name)).count(),
    })
}

/// SHA-256 of the `size` bytes behind `file`, streamed.
fn sha256_hex(file: &File, size: u64) -> Result<String, ApkError> {
    use std::fmt::Write as _;
    let mut f = file;
    f.seek(SeekFrom::Start(0)).map_err(io)?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 64 << 10];
    let mut left = size;
    while left > 0 {
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let chunk = buf.get_mut(..want).unwrap_or_default();
        let n = f.read(chunk).map_err(io)?;
        let read = chunk.get(..n).unwrap_or_default();
        if read.is_empty() {
            return Err(ApkError::Io(CHANGED.to_string()));
        }
        ctx.update(read);
        left -= read.len() as u64;
    }
    let mut hex = String::with_capacity(64);
    for b in ctx.finish().as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// `classes.dex` or `classes<N>.dex` at the top level.
fn is_dex(name: &str) -> bool {
    name.strip_prefix("classes")
        .and_then(|r| r.strip_suffix(".dex"))
        .is_some_and(|n| n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The ABI folder of `lib/<abi>/<file>`, when it is a short plain name.
fn abi_of(name: &str) -> Option<&str> {
    let (abi, file) = name.strip_prefix("lib/")?.split_once('/')?;
    let plain = !abi.is_empty()
        && abi.len() <= MAX_ABI_LEN
        && abi
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (plain && !file.is_empty()).then_some(abi)
}

fn is_odd(name: &str) -> bool {
    let b = name.as_bytes();
    let drive = b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':');
    name.len() > MAX_NAME_BYTES
        || name.starts_with('/')
        || name.starts_with('\\')
        || drive
        || name.contains('\0')
        || name.split(['/', '\\']).any(|part| part == "..")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::io::{Cursor, Write};
    use std::time::{Duration, Instant};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::testxml::{axml, sample_manifest};
    use crate::{MAX_MANIFEST_BYTES, parse_axml};

    const STORED: CompressionMethod = CompressionMethod::Stored;
    const DEFLATED: CompressionMethod = CompressionMethod::Deflated;

    /// A zip holding `files` (name, bytes, method), built in memory.
    fn zip_bytes(files: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data, method) in files {
            let opts = SimpleFileOptions::default()
                .compression_method(*method)
                .large_file(false);
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    struct Written {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
    }

    fn write(bytes: &[u8]) -> Written {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.apk");
        std::fs::write(&path, bytes).unwrap();
        Written { _dir: dir, path }
    }

    fn open(bytes: &[u8]) -> (Written, Result<Apk, ApkError>) {
        let w = write(bytes);
        let apk = open_apk(&w.path);
        (w, apk)
    }

    /// The end record of a zip without a comment: (central directory size,
    /// central directory offset).
    fn eocd(zip: &[u8]) -> (usize, usize) {
        let e = zip.len() - 22;
        assert_eq!(&zip[e..e + 4], &[0x50, 0x4b, 0x05, 0x06]);
        let size = u32::from_le_bytes(zip[e + 12..e + 16].try_into().unwrap()) as usize;
        let off = u32::from_le_bytes(zip[e + 16..e + 20].try_into().unwrap()) as usize;
        (size, off)
    }

    /// Calls `f` with the position of every central directory header and its
    /// local header.
    fn each_header(zip: &mut [u8], mut f: impl FnMut(&mut [u8], usize, usize)) {
        let (size, off) = eocd(zip);
        let mut p = off;
        while p < off + size {
            let name = u16::from_le_bytes([zip[p + 28], zip[p + 29]]) as usize;
            let extra = u16::from_le_bytes([zip[p + 30], zip[p + 31]]) as usize;
            let comment = u16::from_le_bytes([zip[p + 32], zip[p + 33]]) as usize;
            let local = u32::from_le_bytes(zip[p + 42..p + 46].try_into().unwrap()) as usize;
            f(zip, p, local);
            p += 46 + name + extra + comment;
        }
    }

    /// An APK Signing Block holding `pairs`, inserted before the central
    /// directory (the end record's offset moved to match).
    fn with_signing_block(zip: &[u8], pairs: &[(u32, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, value) in pairs {
            body.extend_from_slice(&((4 + value.len()) as u64).to_le_bytes());
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(value);
        }
        let size = (body.len() + 8 + 16) as u64;
        let mut block = size.to_le_bytes().to_vec();
        block.extend(body);
        block.extend_from_slice(&size.to_le_bytes());
        block.extend_from_slice(b"APK Sig Block 42");
        insert_before_cd(zip, &block)
    }

    fn insert_before_cd(zip: &[u8], block: &[u8]) -> Vec<u8> {
        let (_, off) = eocd(zip);
        let mut out = zip[..off].to_vec();
        out.extend_from_slice(block);
        out.extend_from_slice(&zip[off..]);
        let e = out.len() - 22;
        let new_off = (off + block.len()) as u32;
        out[e + 16..e + 20].copy_from_slice(&new_off.to_le_bytes());
        out
    }

    fn minimal() -> Vec<u8> {
        zip_bytes(&[
            ("AndroidManifest.xml", &axml(&sample_manifest()), DEFLATED),
            ("classes.dex", b"dex\n035\0", STORED),
            ("resources.arsc", &[0u8; 64], STORED),
        ])
    }

    #[test]
    fn opens_a_minimal_apk() {
        let (_w, apk) = open(&minimal());
        let mut apk = apk.unwrap();
        let names: Vec<&str> = apk.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["AndroidManifest.xml", "classes.dex", "resources.arsc"]
        );
        assert_eq!(apk.entries()[2].size, 64);
        let manifest = apk
            .read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES)
            .unwrap();
        let root = parse_axml(&manifest).unwrap();
        assert_eq!(root.name, "manifest");
        assert_eq!(apk.signing(), SigningSchemes::default());
        assert_eq!(
            apk.read_entry("missing.xml", 10),
            Err(ApkError::MissingEntry("zip entry"))
        );
        assert_eq!(
            apk.read_entry("AndroidManifest.xml", 10),
            Err(ApkError::TooLarge("AndroidManifest.xml"))
        );
    }

    #[test]
    fn not_a_zip_is_not_an_apk() {
        for bytes in [
            Vec::new(),
            b"hello".to_vec(),
            vec![0u8; 100_000],
            b"PK\x05\x06".to_vec(),
        ] {
            let (_w, apk) = open(&bytes);
            assert_eq!(
                apk.unwrap_err(),
                ApkError::NotAnApk,
                "{} bytes",
                bytes.len()
            );
        }
        // A folder is not a plain file.
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(open_apk(dir.path()), Err(ApkError::Io(_))));
        // An end record whose directory runs past it is damaged.
        let mut zip = minimal();
        let e = zip.len() - 22;
        zip[e + 16..e + 20].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        let (_w, apk) = open(&zip);
        assert!(matches!(apk, Err(ApkError::Malformed { .. })));
    }

    #[test]
    fn manifest_entry_over_8_mib_is_refused() {
        let big = vec![b'a'; MAX_MANIFEST_BYTES + 1];
        for method in [STORED, DEFLATED] {
            let (_w, apk) = open(&zip_bytes(&[("AndroidManifest.xml", &big, method)]));
            let mut apk = apk.unwrap();
            assert_eq!(
                apk.read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES),
                Err(ApkError::TooLarge("AndroidManifest.xml"))
            );
        }
        // Exactly the cap is fine.
        let ok = vec![b'a'; MAX_MANIFEST_BYTES];
        let (_w, apk) = open(&zip_bytes(&[("AndroidManifest.xml", &ok, DEFLATED)]));
        let data = apk
            .unwrap()
            .read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES)
            .unwrap();
        assert_eq!(data.len(), MAX_MANIFEST_BYTES);
    }

    #[test]
    fn zip_bomb_entry_stops_at_cap() {
        // 100 MiB of zeros, deflated, whose headers claim 1 KiB.
        let zeros = vec![0u8; 100 << 20];
        let mut zip = zip_bytes(&[("resources.arsc", &zeros, DEFLATED)]);
        drop(zeros);
        assert!(zip.len() < 1 << 20, "{} bytes", zip.len());
        let (_w, honest) = open(&zip);
        let inflated = honest.unwrap().read_entry("resources.arsc", 101 << 20);
        assert_eq!(inflated.map(|v| v.len()), Ok(100 << 20));
        each_header(&mut zip, |z, cd, local| {
            z[cd + 24..cd + 28].copy_from_slice(&1024u32.to_le_bytes());
            z[local + 22..local + 26].copy_from_slice(&1024u32.to_le_bytes());
        });
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        assert_eq!(apk.entries()[0].size, 1024);
        let start = Instant::now();
        let got = apk.read_entry("resources.arsc", 8 << 20);
        assert!(
            got.is_err(),
            "the bomb was read: {:?}",
            got.map(|v| v.len())
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        // An honest size over the cap is refused before reading.
        let mut zip = zip_bytes(&[("resources.arsc", &[0u8; 4096], DEFLATED)]);
        each_header(&mut zip, |z, cd, _| {
            z[cd + 24..cd + 28].copy_from_slice(&(100u32 << 20).to_le_bytes());
        });
        let (_w, apk) = open(&zip);
        assert_eq!(
            apk.unwrap().read_entry("resources.arsc", 8 << 20),
            Err(ApkError::TooLarge("resources.arsc"))
        );
    }

    #[test]
    fn unsupported_compression_names_the_entry() {
        let mut zip = zip_bytes(&[("res/raw/data.bin", b"abc", STORED)]);
        each_header(&mut zip, |z, cd, local| {
            z[cd + 10..cd + 12].copy_from_slice(&12u16.to_le_bytes()); // bzip2
            z[local + 8..local + 10].copy_from_slice(&12u16.to_le_bytes());
        });
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        let err = apk.read_entry("res/raw/data.bin", 1024).unwrap_err();
        let ApkError::Zip(text) = &err else {
            panic!("{err:?}")
        };
        assert!(text.contains("res/raw/data.bin"), "{text}");
        assert!(text.contains("compression"), "{text}");
    }

    #[test]
    fn duplicate_entry_names_are_refused() {
        // Android's libziparchive refuses duplicate names (the "master key"
        // bug); a second copy could hide what the device reads.
        let mut zip = zip_bytes(&[
            ("AndroidManifest.xml", b"one", STORED),
            ("AndroidManifest.xmm", b"two", STORED),
        ]);
        let all = zip.len();
        for i in 0..all - 19 {
            if &zip[i..i + 19] == b"AndroidManifest.xmm" {
                zip[i + 18] = b'l';
            }
        }
        let (_w, apk) = open(&zip);
        assert!(
            matches!(apk, Err(ApkError::Malformed { part, .. }) if part.contains("duplicate")),
            "{apk:?}"
        );
    }

    #[test]
    fn data_descriptor_entries_are_read_from_the_directory() {
        // A streamed entry: the local header has zero sizes and CRC, the real
        // ones follow the data and sit in the central directory.
        let mut w = ZipWriter::new_stream(Vec::new());
        w.start_file("AndroidManifest.xml", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"streamed manifest").unwrap();
        let zip = w.finish().unwrap().into_inner();
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        assert_eq!(
            apk.read_entry("AndroidManifest.xml", 100).unwrap(),
            b"streamed manifest"
        );
    }

    #[test]
    fn traversal_and_absolute_names_are_counted_odd() {
        let long = format!("assets/{}", "n".repeat(4100));
        let zip = zip_bytes(&[
            ("../x", b"1", STORED),
            ("/x", b"2", STORED),
            ("C:\\x", b"3", STORED),
            ("a/../../b", b"4", STORED),
            (&long, b"5", STORED),
            ("assets/ok..txt", b"6", STORED),
            ("res/raw/fine", b"7", STORED),
        ]);
        let w = write(&zip);
        let apk = open_apk(&w.path).unwrap();
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(facts.odd_names, 5);
        assert_eq!(facts.entries, 7);
    }

    #[test]
    fn v1_detected_from_meta_inf() {
        let only_sf = zip_bytes(&[("META-INF/CERT.SF", b"sf", STORED)]);
        let (_w, apk) = open(&only_sf);
        assert!(!apk.unwrap().signing().v1);
        for sig in ["META-INF/CERT.RSA", "META-INF/X.DSA", "META-INF/key.ec"] {
            let zip = zip_bytes(&[
                ("META-INF/MANIFEST.MF", b"mf", STORED),
                ("META-INF/CERT.SF", b"sf", STORED),
                (sig, b"sig", STORED),
            ]);
            let (_w, apk) = open(&zip);
            let s = apk.unwrap().signing();
            assert!(s.v1, "{sig}");
            assert!(!s.v2 && !s.v3 && !s.v31);
        }
        // Not directly in META-INF: not a v1 signature.
        let nested = zip_bytes(&[
            ("META-INF/x/CERT.SF", b"sf", STORED),
            ("META-INF/x/CERT.RSA", b"sig", STORED),
        ]);
        let (_w, apk) = open(&nested);
        assert!(!apk.unwrap().signing().v1);
    }

    #[test]
    fn v2_and_v3_ids_detected_in_signing_block() {
        let base = minimal();
        type Pairs<'a> = &'a [(u32, &'a [u8])];
        let cases: [(Pairs<'_>, SigningSchemes); 3] = [
            (
                &[(0x7109_871a, b"v2 data")],
                SigningSchemes {
                    v2: true,
                    ..SigningSchemes::default()
                },
            ),
            (
                &[
                    (0x7109_871a, b"v2"),
                    (0xf053_68c0, b"v3"),
                    (0x4272_7577, &[0u8; 32]), // verity padding
                ],
                SigningSchemes {
                    v2: true,
                    v3: true,
                    ..SigningSchemes::default()
                },
            ),
            (
                &[(0xf053_68c0, b"v3"), (0x1b93_ad61, b"v31")],
                SigningSchemes {
                    v3: true,
                    v31: true,
                    ..SigningSchemes::default()
                },
            ),
        ];
        for (pairs, want) in cases {
            let zip = with_signing_block(&base, pairs);
            let (_w, apk) = open(&zip);
            let mut apk = apk.unwrap();
            assert_eq!(apk.signing(), want);
            // Entries still read through the moved directory.
            assert!(apk.read_entry("classes.dex", 100).is_ok());
        }
    }

    #[test]
    fn signing_block_with_bad_size_is_ignored_not_fatal() {
        let base = minimal();
        let good = with_signing_block(&base, &[(0x7109_871a, b"v2")]);
        let (_, cd) = eocd(&good);
        let footer = cd - 24;
        let block_len = good.len() - base.len();
        let header = cd - block_len;
        let mut cases = Vec::new();
        // The two sizes differ.
        let mut v = good.clone();
        v[header..header + 8].copy_from_slice(&7u64.to_le_bytes());
        cases.push(v);
        // The footer size reaches before the file start.
        let mut v = good.clone();
        v[footer..footer + 8].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
        cases.push(v);
        // Smaller than its own footer.
        let mut v = good.clone();
        v[footer..footer + 8].copy_from_slice(&8u64.to_le_bytes());
        cases.push(v);
        // A pair length that runs past the block.
        let mut v = good.clone();
        v[header + 8..header + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        cases.push(v);
        // A pair length under the id size.
        let mut v = good.clone();
        v[header + 8..header + 16].copy_from_slice(&2u64.to_le_bytes());
        cases.push(v);
        for (i, zip) in cases.iter().enumerate() {
            let (_w, apk) = open(zip);
            let mut apk = apk.unwrap_or_else(|e| panic!("case {i}: {e}"));
            assert_eq!(apk.signing(), SigningSchemes::default(), "case {i}");
            assert!(apk.read_entry("classes.dex", 100).is_ok(), "case {i}");
        }
        // Many tiny pairs are capped, not walked one by one.
        let pairs: Vec<(u32, &[u8])> = (0..100_000).map(|i| (i, &[][..])).collect();
        let zip = with_signing_block(&base, &pairs);
        let start = Instant::now();
        let (_w, apk) = open(&zip);
        assert_eq!(apk.unwrap().signing(), SigningSchemes::default());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn native_abis_from_lib_folders() {
        let zip = zip_bytes(&[
            ("lib/arm64-v8a/libfoo.so", b"1", STORED),
            ("lib/x86_64/libfoo.so", b"2", STORED),
            ("lib/arm64-v8a/libbar.so", b"3", STORED),
            ("lib/../evil.so", b"4", STORED),
            ("lib/bad abi\u{202e}/x.so", b"5", STORED),
            ("lib/empty/", b"", STORED),
            ("assets/lib/armeabi-v7a/x.so", b"6", STORED),
        ]);
        let w = write(&zip);
        let apk = open_apk(&w.path).unwrap();
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(facts.native_abis, ["arm64-v8a", "x86_64"]);
    }

    #[test]
    fn dex_files_counted() {
        let zip = zip_bytes(&[
            ("classes.dex", b"1", STORED),
            ("classes2.dex", b"22", STORED),
            ("classes10.dex", b"333", STORED),
            ("classesX.dex", b"4", STORED),
            ("assets/classes3.dex", b"5", STORED),
            ("classes.dex.bak", b"6", STORED),
        ]);
        let w = write(&zip);
        let apk = open_apk(&w.path).unwrap();
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(facts.dex_files, 3);
        assert_eq!(facts.size, zip.len() as u64);
        assert_eq!(facts.entries, 6);
        assert_eq!(facts.largest[0].name, "classes10.dex");
        assert_eq!(facts.largest.len(), 6);
        // SHA-256 of the whole file, lowercase hex.
        let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &zip);
        let hex: String = want.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(facts.sha256, hex);
    }

    #[test]
    fn largest_keeps_twenty() {
        let names: Vec<String> = (0..30).map(|i| format!("assets/f{i:02}")).collect();
        let data: Vec<Vec<u8>> = (0..30).map(|i| vec![0u8; i * 10]).collect();
        let files: Vec<(&str, &[u8], CompressionMethod)> = names
            .iter()
            .zip(&data)
            .map(|(n, d)| (n.as_str(), d.as_slice(), STORED))
            .collect();
        let w = write(&zip_bytes(&files));
        let apk = open_apk(&w.path).unwrap();
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(facts.largest.len(), 20);
        assert_eq!(facts.largest[0].name, "assets/f29");
        assert_eq!(facts.largest[19].name, "assets/f10");
    }

    #[test]
    fn changed_file_is_refused_by_facts() {
        let zip = minimal();
        let w = write(&zip);
        let apk = open_apk(&w.path).unwrap();
        std::fs::write(&w.path, b"short").unwrap();
        assert!(matches!(package_facts(&apk, &w.path), Err(ApkError::Io(_))));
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
    fn damaged_zips_never_panic() {
        let start = Instant::now();
        let base = with_signing_block(&minimal(), &[(0x7109_871a, b"v2")]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.apk");
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for i in 0..1500 {
            let mut v = base.clone();
            if i % 3 == 0 {
                v.truncate(rng.below(v.len() + 1));
            } else {
                // Changes near the end (end record, directory, signing block)
                // are the interesting ones.
                for _ in 0..1 + rng.below(6) {
                    let span = v.len().min(400);
                    let at = v.len() - 1 - rng.below(span);
                    v[at] = rng.next() as u8;
                }
            }
            std::fs::write(&path, &v).unwrap();
            if let Ok(mut apk) = open_apk(&path) {
                let _ = apk.signing();
                let names: Vec<String> = apk.entries().iter().map(|e| e.name.clone()).collect();
                for n in names {
                    let _ = apk.read_entry(&n, 4096);
                }
                let _ = package_facts(&apk, &path);
            }
        }
        assert!(start.elapsed() < Duration::from_secs(20));
    }
}
