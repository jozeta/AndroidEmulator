//! Repacking an APK with some entries replaced (F19 D19.5), our own writer.
//!
//! The source is hostile input and is read through [`open_apk`] (end
//! record, central directory, duplicate names and zip64 refused as Android
//! refuses them). Entries are written in the source's central-directory
//! order:
//!
//! - an unchanged entry's 30-byte local header and name are copied
//!   verbatim (CRC, sizes, method and flags unchanged), then its data raw,
//!   and its data descriptor too when flag bit 3 is set;
//! - only the local extra field changes: any old `0xd935` alignment record
//!   is dropped and, for a stored entry, one new record is appended so the
//!   data starts at a multiple of 4 bytes, or of 16 KiB for a stored
//!   `lib/…/*.so` (16 KiB page devices, Android 15 and later, need that,
//!   and it satisfies 4 KiB too). The record is the one apksig and
//!   zipalign write: `u16` id `0xd935`, `u16` length, `u16` alignment, zero
//!   padding;
//! - a replaced entry is deflated with `flate2` when the source entry was
//!   compressed, stored otherwise, with a new CRC and sizes (and no data
//!   descriptor);
//! - the v1 signature files (`META-INF/MANIFEST.MF` and `META-INF/*.SF`,
//!   `.RSA`, `.DSA`, `.EC`) are left out, and so is the old APK Signing
//!   Block;
//! - the central directory is copied record by record with only the new
//!   local-header offset (and a replaced entry's flags, method, CRC and
//!   sizes) changed, then a new end record without a comment.
//!
//! Zip64 and more than 65 535 entries are "Too large to repack". Entry names
//! are never used as paths, and nothing here logs.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::apk::{CD_HEADER, FLAG_DATA_DESCRIPTOR, LOCAL_HEADER, METHOD_STORED, RawEntry, quoted};
use crate::{ApkError, open_apk};

/// The alignment of a stored entry's data.
pub const ALIGN_STORED: u64 = 4;
/// The alignment of a stored native library's data (16 KiB pages).
pub const ALIGN_NATIVE: u64 = 16_384;
/// The extra-field record that pads a local header for alignment.
pub const ALIGNMENT_EXTRA_ID: u16 = 0xd935;
/// Most entries a repacked APK may hold (no zip64).
pub const MAX_REPACK_ENTRIES: usize = 65_535;
/// Largest repacked file: what [`open_apk`] opens, less room for the
/// signing block. Alignment padding (up to 16 KiB an entry) can't grow a
/// hostile source past this.
pub const MAX_REPACK_BYTES: u64 = crate::MAX_APK_BYTES - (16 << 20);

const METHOD_DEFLATED: u16 = 8;
const DESCRIPTOR_SIG: u32 = 0x0807_4b50;
/// The end of central directory record without a comment.
const EOCD_SIG: u32 = 0x0605_4b50;
/// Largest offset or size a non-zip64 archive can state (`0xffff_ffff`
/// itself means zip64).
const MAX_ZIP32: u64 = 0xffff_fffe;

/// Why a repack failed. No text holds entry data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZipWriteError {
    /// Zip64, more than 65 535 entries, or offsets past 4 GiB.
    #[error("Too large to repack")]
    TooLarge,
    /// A replacement names an entry the APK doesn't have (name quoted).
    #[error("{0} isn't in the APK")]
    NotFound(String),
    /// The same entry was given twice in the replacements (name quoted).
    #[error("{0} is replaced twice")]
    ReplacedTwice(String),
    #[error("{0}")]
    Read(ApkError),
    #[error("{0}")]
    Io(String),
}

impl From<ApkError> for ZipWriteError {
    fn from(e: ApkError) -> Self {
        match e {
            // More than 65 535 entries needs zip64 too.
            ApkError::Zip64 { .. } => ZipWriteError::TooLarge,
            other => ZipWriteError::Read(other),
        }
    }
}

fn io(e: std::io::Error) -> ZipWriteError {
    ZipWriteError::Io(e.to_string())
}

/// What a repack wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepackSummary {
    /// Entries written.
    pub entries: usize,
    /// Entries whose data was replaced.
    pub replaced: usize,
    /// v1 signature files left out.
    pub removed_v1: usize,
    /// Bytes written.
    pub bytes: u64,
}

/// Repacks the APK at `src` into `out` (truncated first), with each
/// `(name, bytes)` of `replace` (exact entry names) as that entry's new
/// contents. See the module notes. On an error `out` holds a partial file
/// the caller throws away.
pub fn repack(
    src: &Path,
    replace: &[(String, Vec<u8>)],
    out: &mut File,
) -> Result<RepackSummary, ZipWriteError> {
    let apk = open_apk(src)?;
    let count = apk.entries().len();
    // `open_apk` reads a 16-bit count and refuses zip64, so this holds
    // already; checked here so the end record's `u16` below never wraps.
    if count > MAX_REPACK_ENTRIES {
        return Err(ZipWriteError::TooLarge);
    }
    let mut by_name: HashMap<&[u8], usize> = HashMap::with_capacity(replace.len());
    for (k, (name, _)) in replace.iter().enumerate() {
        if by_name.insert(name.as_bytes(), k).is_some() {
            return Err(ZipWriteError::ReplacedTwice(quoted(name)));
        }
    }
    let mut found = vec![false; replace.len()];
    for i in 0..count {
        if let Some(&k) = apk.raw_name(i).and_then(|n| by_name.get(n))
            && let Some(f) = found.get_mut(k)
        {
            *f = true;
        }
    }
    if let Some((name, _)) = replace
        .iter()
        .zip(&found)
        .find(|(_, f)| !**f)
        .map(|(r, _)| r)
    {
        return Err(ZipWriteError::NotFound(quoted(name)));
    }

    out.set_len(0).map_err(io)?;
    out.seek(SeekFrom::Start(0)).map_err(io)?;
    let mut w = Counted {
        inner: BufWriter::new(&mut *out),
        pos: 0,
    };
    let section1_end = apk.layout().section1_end;
    let mut directory = Vec::new();
    let mut summary = RepackSummary::default();
    // Raw bytes copied so far: entries that share bytes can't copy more
    // than the source's entries hold.
    let mut copied = 0u64;
    for i in 0..count {
        let raw_name = apk.raw_name(i).unwrap_or_default();
        if is_v1_file(raw_name) {
            summary.removed_v1 += 1;
            continue;
        }
        let e = apk.raw_entry(i)?;
        let local = w.pos;
        if local > MAX_ZIP32 {
            return Err(ZipWriteError::TooLarge);
        }
        let mut record = e.cd_record.clone();
        match by_name.get(raw_name).and_then(|&k| replace.get(k)) {
            Some((_, data)) => {
                write_replaced(&mut w, &e, data, &mut record)?;
                summary.replaced += 1;
            }
            None => write_unchanged(&mut w, &apk, &e, section1_end, &mut copied)?,
        }
        put_u32(&mut record, 42, local as u32);
        directory.extend_from_slice(&record);
        summary.entries += 1;
    }
    let cd_offset = w.pos;
    let cd_size = directory.len() as u64;
    if cd_offset.saturating_add(cd_size) > MAX_ZIP32 {
        return Err(ZipWriteError::TooLarge);
    }
    w.put(&directory)?;
    let n = summary.entries as u16;
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&EOCD_SIG.to_le_bytes());
    eocd.extend_from_slice(&[0, 0, 0, 0]);
    eocd.extend_from_slice(&n.to_le_bytes());
    eocd.extend_from_slice(&n.to_le_bytes());
    eocd.extend_from_slice(&(cd_size as u32).to_le_bytes());
    eocd.extend_from_slice(&(cd_offset as u32).to_le_bytes());
    eocd.extend_from_slice(&[0, 0]);
    w.put(&eocd)?;
    w.inner.flush().map_err(io)?;
    summary.bytes = w.pos;
    drop(w);
    out.sync_all().map_err(io)?;
    Ok(summary)
}

/// A writer that counts the bytes written, for the offsets.
struct Counted<W: Write> {
    inner: W,
    pos: u64,
}

impl<W: Write> Counted<W> {
    /// Refuses a write of `n` more bytes past [`MAX_REPACK_BYTES`].
    fn room(&self, n: u64) -> Result<(), ZipWriteError> {
        if self.pos.saturating_add(n) > MAX_REPACK_BYTES {
            return Err(ZipWriteError::TooLarge);
        }
        Ok(())
    }

    fn put(&mut self, b: &[u8]) -> Result<(), ZipWriteError> {
        self.room(b.len() as u64)?;
        self.inner.write_all(b).map_err(io)?;
        self.pos += b.len() as u64;
        Ok(())
    }
}

/// `META-INF/MANIFEST.MF` and `META-INF/*.SF`, `.RSA`, `.DSA`, `.EC` directly
/// in `META-INF/`, compared without case as `JarFile` reads them.
fn is_v1_file(name: &[u8]) -> bool {
    const DIR: &[u8] = b"META-INF/";
    let Some((head, rest)) = name.split_at_checked(DIR.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(DIR) || rest.contains(&b'/') {
        return false;
    }
    let upper = rest.to_ascii_uppercase();
    upper == b"MANIFEST.MF"
        || [&b".SF"[..], b".RSA", b".DSA", b".EC"]
            .iter()
            .any(|ext| upper.len() > ext.len() && upper.ends_with(ext))
}

/// The alignment a stored entry named `name` needs.
fn alignment_for(name: &[u8]) -> u64 {
    if name.starts_with(b"lib/") && name.ends_with(b".so") {
        ALIGN_NATIVE
    } else {
        ALIGN_STORED
    }
}

/// `extra` without its `0xd935` records. A damaged tail (a record that
/// doesn't fit) is dropped too: the local extra field is never read by
/// Android beyond its length.
fn without_alignment(extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(extra.len());
    let mut rest = extra;
    while let Some((head, tail)) = rest.split_first_chunk::<4>() {
        let id = u16::from_le_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let Some((data, next)) = tail.split_at_checked(len) else {
            break;
        };
        if id != ALIGNMENT_EXTRA_ID {
            out.extend_from_slice(head);
            out.extend_from_slice(data);
        }
        rest = next;
    }
    out
}

/// The local extra field for an entry whose header starts at `local`:
/// `kept` (the old records without alignment), plus for a stored entry one
/// alignment record so the data starts at a multiple of the alignment. When
/// `kept` leaves no room in the 64 KiB field, it is dropped.
fn local_extra(local: u64, name: &[u8], stored: bool, kept: Vec<u8>) -> Vec<u8> {
    if !stored {
        return kept;
    }
    let align = alignment_for(name);
    let build = |kept: Vec<u8>| {
        let base = local + LOCAL_HEADER as u64 + name.len() as u64 + kept.len() as u64 + 6;
        let pad = ((align - base % align) % align) as usize;
        let mut extra = kept;
        extra.extend_from_slice(&ALIGNMENT_EXTRA_ID.to_le_bytes());
        extra.extend_from_slice(&((2 + pad) as u16).to_le_bytes());
        extra.extend_from_slice(&(align as u16).to_le_bytes());
        extra.resize(extra.len() + pad, 0);
        extra
    };
    let extra = build(kept);
    if extra.len() <= usize::from(u16::MAX) {
        extra
    } else {
        build(Vec::new())
    }
}

fn put_u16(b: &mut [u8], at: usize, v: u16) {
    if let Some(s) = b.get_mut(at..at + 2) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// Copies an unchanged entry: header and name verbatim, a new extra field,
/// then the data and any data descriptor raw.
fn write_unchanged<W: Write>(
    w: &mut Counted<W>,
    apk: &crate::Apk,
    e: &RawEntry,
    section1_end: u64,
    copied_so_far: &mut u64,
) -> Result<(), ZipWriteError> {
    let mut f = apk.file();
    let mut tail = e.compressed;
    if e.flags & FLAG_DATA_DESCRIPTOR != 0 {
        // The descriptor: an optional signature, then CRC and both sizes.
        // Its length is told by the signature, as every zip reader must: an
        // unsigned one whose CRC equals the signature copies 4 bytes more
        // (or, last, fails the bound below). Harmless: entries are reached
        // through their directory offsets, never by walking descriptors.
        let mut sig = [0u8; 4];
        let at = e.data.saturating_add(e.compressed);
        f.seek(SeekFrom::Start(at)).map_err(io)?;
        f.read_exact(&mut sig).map_err(|_| malformed(e))?;
        tail += if u32::from_le_bytes(sig) == DESCRIPTOR_SIG {
            16
        } else {
            12
        };
    }
    if e.data.saturating_add(tail) > section1_end {
        return Err(malformed(e));
    }
    *copied_so_far = copied_so_far.saturating_add(tail);
    if *copied_so_far > section1_end {
        return Err(ZipWriteError::Read(ApkError::Malformed {
            part: "zip entries (entries share bytes)",
            offset: e.data,
        }));
    }
    let extra = local_extra(
        // The header goes where the writer is now.
        w.pos,
        &e.name,
        e.method == METHOD_STORED,
        without_alignment(&e.extra),
    );
    let mut header = e.header;
    put_u16(&mut header, 28, extra.len() as u16);
    w.put(&header)?;
    w.put(&e.name)?;
    w.put(&extra)?;
    w.room(tail)?;
    f.seek(SeekFrom::Start(e.data)).map_err(io)?;
    let copied = std::io::copy(&mut f.take(tail), &mut w.inner).map_err(io)?;
    if copied != tail {
        return Err(malformed(e));
    }
    w.pos += copied;
    Ok(())
}

fn malformed(e: &RawEntry) -> ZipWriteError {
    ZipWriteError::Read(ApkError::Malformed {
        part: "zip entry (data past the entries)",
        offset: e.data,
    })
}

/// Writes a replaced entry: deflated when the source entry was compressed,
/// stored otherwise, with its CRC and sizes in the header (no descriptor),
/// and updates its directory `record` to match.
fn write_replaced<W: Write>(
    w: &mut Counted<W>,
    e: &RawEntry,
    data: &[u8],
    record: &mut [u8],
) -> Result<(), ZipWriteError> {
    let stored = e.method == METHOD_STORED;
    let size = data.len() as u64;
    let crc = crc32fast::hash(data);
    let deflated;
    let (body, method) = if stored {
        (data, METHOD_STORED)
    } else {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).map_err(io)?;
        deflated = enc.finish().map_err(io)?;
        (deflated.as_slice(), METHOD_DEFLATED)
    };
    let compressed = body.len() as u64;
    if size > MAX_ZIP32 || compressed > MAX_ZIP32 {
        return Err(ZipWriteError::TooLarge);
    }
    let flags = e.flags & !FLAG_DATA_DESCRIPTOR;
    let extra = local_extra(w.pos, &e.name, stored, without_alignment(&e.extra));
    let mut header = e.header;
    put_u16(&mut header, 6, flags);
    put_u16(&mut header, 8, method);
    put_u32(&mut header, 14, crc);
    put_u32(&mut header, 18, compressed as u32);
    put_u32(&mut header, 22, size as u32);
    put_u16(&mut header, 28, extra.len() as u16);
    w.put(&header)?;
    w.put(&e.name)?;
    w.put(&extra)?;
    w.put(body)?;
    debug_assert!(record.len() >= CD_HEADER);
    put_u16(record, 8, flags);
    put_u16(record, 10, method);
    put_u32(record, 16, crc);
    put_u32(record, 20, compressed as u32);
    put_u32(record, 24, size as u32);
    Ok(())
}

/// A small zip writer for tests: full control over methods, extra fields
/// and data descriptors.
#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod testzip {
    use std::io::Write;

    #[derive(Clone)]
    pub(crate) struct TEntry {
        pub(crate) name: String,
        pub(crate) data: Vec<u8>,
        pub(crate) deflate: bool,
        pub(crate) descriptor: bool,
        pub(crate) extra: Vec<u8>,
    }

    pub(crate) fn entry(name: &str, data: &[u8], deflate: bool) -> TEntry {
        TEntry {
            name: name.to_string(),
            data: data.to_vec(),
            deflate,
            descriptor: false,
            extra: Vec::new(),
        }
    }

    pub(crate) fn build(entries: &[TEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for e in entries {
            let local = out.len() as u32;
            let crc = crc32fast::hash(&e.data);
            let body = if e.deflate {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(&e.data).unwrap();
                enc.finish().unwrap()
            } else {
                e.data.clone()
            };
            let method: u16 = if e.deflate { 8 } else { 0 };
            let flags: u16 = if e.descriptor { 8 } else { 0 };
            let (lcrc, lcs, lus) = if e.descriptor {
                (0, 0, 0)
            } else {
                (crc, body.len() as u32, e.data.len() as u32)
            };
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0x5021_0000u32.to_le_bytes());
            out.extend_from_slice(&lcrc.to_le_bytes());
            out.extend_from_slice(&lcs.to_le_bytes());
            out.extend_from_slice(&lus.to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(e.extra.len() as u16).to_le_bytes());
            out.extend_from_slice(e.name.as_bytes());
            out.extend_from_slice(&e.extra);
            out.extend_from_slice(&body);
            if e.descriptor {
                out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            }
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&0x0314u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0x5021_0000u32.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0x81a4_0000u32.to_le_bytes());
            cd.extend_from_slice(&local.to_le_bytes());
            cd.extend_from_slice(e.name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// An APK Signing Block holding `pairs`, inserted before the central
    /// directory of a comment-less zip (the end record's offset moved).
    pub(crate) fn with_block(zip: &[u8], pairs: &[(u32, &[u8])]) -> Vec<u8> {
        with_block_body(zip, &pair_bytes(pairs))
    }

    /// The pair bytes of a signing block holding `pairs`.
    pub(crate) fn pair_bytes(pairs: &[(u32, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, value) in pairs {
            body.extend_from_slice(&((4 + value.len()) as u64).to_le_bytes());
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(value);
        }
        body
    }

    /// As [`with_block`], with the block's pair bytes given raw.
    pub(crate) fn with_block_body(zip: &[u8], body: &[u8]) -> Vec<u8> {
        let size = (body.len() + 8 + 16) as u64;
        let mut block = size.to_le_bytes().to_vec();
        block.extend_from_slice(body);
        block.extend_from_slice(&size.to_le_bytes());
        block.extend_from_slice(b"APK Sig Block 42");
        let e = zip.len() - 22;
        let off = u32::from_le_bytes(zip[e + 16..e + 20].try_into().unwrap()) as usize;
        let mut out = zip[..off].to_vec();
        out.extend_from_slice(&block);
        out.extend_from_slice(&zip[off..]);
        let e = out.len() - 22;
        let new_off = (off + block.len()) as u32;
        out[e + 16..e + 20].copy_from_slice(&new_off.to_le_bytes());
        out
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::testzip::{TEntry, build, entry, with_block};
    use super::*;

    /// One entry of a written zip, read from its central directory and
    /// local header.
    #[derive(Debug)]
    struct Seen {
        name: String,
        stored: bool,
        method: u16,
        flags: u16,
        data_offset: usize,
        compressed: usize,
        local_extra: Vec<u8>,
    }

    fn u16_at(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }

    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn entries(zip: &[u8]) -> Vec<Seen> {
        let e = zip.len() - 22;
        assert_eq!(u32_at(zip, e), 0x0605_4b50);
        let count = u16_at(zip, e + 10) as usize;
        let mut p = u32_at(zip, e + 16) as usize;
        let mut out = Vec::new();
        for _ in 0..count {
            assert_eq!(u32_at(zip, p), 0x0201_4b50);
            let method = u16_at(zip, p + 10);
            let flags = u16_at(zip, p + 8);
            let compressed = u32_at(zip, p + 20) as usize;
            let n = u16_at(zip, p + 28) as usize;
            let x = u16_at(zip, p + 30) as usize;
            let c = u16_at(zip, p + 32) as usize;
            let local = u32_at(zip, p + 42) as usize;
            let name = String::from_utf8(zip[p + 46..p + 46 + n].to_vec()).unwrap();
            let ln = u16_at(zip, local + 26) as usize;
            let lx = u16_at(zip, local + 28) as usize;
            let data_offset = local + 30 + ln + lx;
            out.push(Seen {
                name,
                stored: method == 0,
                method,
                flags,
                data_offset,
                compressed,
                local_extra: zip[local + 30 + ln..data_offset].to_vec(),
            });
            p += 46 + n + x + c;
        }
        out
    }

    fn raw_data(zip: &[u8], e: &Seen) -> Vec<u8> {
        zip[e.data_offset..e.data_offset + e.compressed].to_vec()
    }

    fn raw_data_of(zip: &[u8], name: &str) -> Vec<u8> {
        let all = entries(zip);
        let e = all.iter().find(|e| e.name == name).unwrap();
        raw_data(zip, e)
    }

    /// The extra records (id, data) of a local extra field.
    fn records(extra: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut p = 0;
        while p + 4 <= extra.len() {
            let id = u16_at(extra, p);
            let len = u16_at(extra, p + 2) as usize;
            out.push((id, extra[p + 4..p + 4 + len].to_vec()));
            p += 4 + len;
        }
        assert_eq!(p, extra.len());
        out
    }

    const NEW_DEX: &[u8] = b"dex\n035\0new classes, replaced by the patch";

    pub(crate) fn src() -> Vec<u8> {
        // An old alignment record and another record on the stored DEX.
        let mut old_extra = Vec::new();
        old_extra.extend_from_slice(&0xd935u16.to_le_bytes());
        old_extra.extend_from_slice(&3u16.to_le_bytes());
        old_extra.extend_from_slice(&[4, 0, 0]);
        old_extra.extend_from_slice(&0xcafeu16.to_le_bytes());
        old_extra.extend_from_slice(&2u16.to_le_bytes());
        old_extra.extend_from_slice(&[7, 7]);
        let mut dex = entry("classes.dex", b"dex\n035\0old", false);
        dex.extra = old_extra;
        let mut desc = entry("assets/d.txt", &b"descriptor data ".repeat(40), true);
        desc.descriptor = true;
        let mut stored_desc = entry("assets/s.bin", b"stored with a descriptor", false);
        stored_desc.descriptor = true;
        build(&[
            entry("AndroidManifest.xml", &[3u8; 300], true),
            dex,
            entry("classes2.dex", b"dex\n035\0second, deflated", true),
            entry("lib/arm64-v8a/libnative-x.so", &[0x7f; 999], false),
            entry("lib/x86_64/libz.so", &[0x7e; 77], true),
            entry("res/raw/a.bin", &[1, 2, 3, 4, 5], false),
            desc,
            stored_desc,
            entry("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n", true),
            entry("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n", true),
            entry("META-INF/CERT.RSA", &[0x30; 20], true),
            entry("META-INF/x.ec", &[0x30; 20], false),
            entry("META-INF/sub/keep.SF", b"nested, kept", false),
            entry("META-INF/services/a.b", b"kept", false),
        ])
    }

    pub(crate) struct Out {
        _dir: tempfile::TempDir,
        pub(crate) bytes: Vec<u8>,
        summary: RepackSummary,
    }

    pub(crate) fn repack_bytes(
        source: &[u8],
        replace: &[(String, Vec<u8>)],
    ) -> Result<Out, ZipWriteError> {
        let dir = tempfile::tempdir().unwrap();
        let s = dir.path().join("src.apk");
        std::fs::write(&s, source).unwrap();
        let o = dir.path().join("out.apk");
        let mut f = File::create(&o).unwrap();
        let summary = repack(&s, replace, &mut f)?;
        drop(f);
        let bytes = std::fs::read(&o).unwrap();
        Ok(Out {
            _dir: dir,
            bytes,
            summary,
        })
    }

    pub(crate) fn repack_fixture() -> Vec<u8> {
        repack_bytes(&src(), &[("classes.dex".to_string(), NEW_DEX.to_vec())])
            .unwrap()
            .bytes
    }

    #[test]
    fn unchanged_entries_byte_equal_and_alignment_holds() {
        let out = repack_fixture();
        let source = src();
        for e in entries(&out) {
            if e.name != "classes.dex" {
                assert_eq!(
                    raw_data(&out, &e),
                    raw_data_of(&source, &e.name),
                    "{}",
                    e.name
                );
            }
        }
        let mut seen_so = false;
        for e in entries(&out).iter().filter(|e| e.stored) {
            let a = if e.name.starts_with("lib/") && e.name.ends_with(".so") {
                seen_so = true;
                16384
            } else {
                4
            };
            assert_eq!(e.data_offset % a, 0, "{}", e.name);
            // Exactly one alignment record, naming the alignment.
            let align: Vec<_> = records(&e.local_extra)
                .into_iter()
                .filter(|(id, _)| *id == 0xd935)
                .collect();
            assert_eq!(align.len(), 1, "{}", e.name);
            assert_eq!(u16_at(&align[0].1, 0) as usize, a, "{}", e.name);
        }
        assert!(seen_so);
        // Deflated entries get no alignment record.
        for e in entries(&out).iter().filter(|e| !e.stored) {
            assert!(records(&e.local_extra).iter().all(|(id, _)| *id != 0xd935));
        }
        // The other record of the DEX's old extra field is kept.
        let dex = entries(&out)
            .into_iter()
            .find(|e| e.name == "classes.dex")
            .unwrap();
        assert!(records(&dex.local_extra).contains(&(0xcafe, vec![7, 7])));
    }

    #[test]
    fn order_names_and_headers_kept_and_open_apk_reads_every_entry() {
        let source = src();
        let out = repack_fixture();
        let want: Vec<String> = entries(&source)
            .into_iter()
            .map(|e| e.name)
            .filter(|n| !is_v1_file(n.as_bytes()))
            .collect();
        let got: Vec<String> = entries(&out).into_iter().map(|e| e.name).collect();
        assert_eq!(got, want);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("o.apk");
        std::fs::write(&p, &out).unwrap();
        let mut apk = open_apk(&p).unwrap();
        let names: Vec<String> = apk.entries().iter().map(|e| e.name.clone()).collect();
        for n in &names {
            apk.read_entry(n, 1 << 20).unwrap();
        }
        assert_eq!(apk.read_entry("classes.dex", 1 << 20).unwrap(), NEW_DEX);
        // Unchanged local headers: the first 28 bytes are the source's.
        let s = entries(&source);
        for e in entries(&out).iter().filter(|e| e.name != "classes.dex") {
            let se = s.iter().find(|x| x.name == e.name).unwrap();
            let sl = se.data_offset - se.local_extra.len() - se.name.len() - 30;
            let ol = e.data_offset - e.local_extra.len() - e.name.len() - 30;
            assert_eq!(out[ol..ol + 28], source[sl..sl + 28], "{}", e.name);
        }
    }

    #[test]
    fn deflated_dex_stays_deflated_stored_stays_stored() {
        let new2 = b"dex\n035\0second, replaced".repeat(10);
        let o = repack_bytes(
            &src(),
            &[
                ("classes.dex".to_string(), NEW_DEX.to_vec()),
                ("classes2.dex".to_string(), new2.clone()),
            ],
        )
        .unwrap();
        assert_eq!(o.summary.replaced, 2);
        let all = entries(&o.bytes);
        let dex = all.iter().find(|e| e.name == "classes.dex").unwrap();
        assert_eq!(dex.method, 0);
        assert_eq!(raw_data(&o.bytes, dex), NEW_DEX);
        let dex2 = all.iter().find(|e| e.name == "classes2.dex").unwrap();
        assert_eq!(dex2.method, 8);
        let mut inflated = Vec::new();
        flate2::read::DeflateDecoder::new(&raw_data(&o.bytes, dex2)[..])
            .read_to_end(&mut inflated)
            .unwrap();
        assert_eq!(inflated, new2);
    }

    #[test]
    fn v1_files_and_old_block_removed() {
        let source = with_block(&src(), &[(0x7109_871a, b"old v2"), (0xf053_68c0, b"v3")]);
        let o = repack_bytes(&source, &[]).unwrap();
        assert_eq!(o.summary.removed_v1, 4);
        let names: Vec<String> = entries(&o.bytes).into_iter().map(|e| e.name).collect();
        for gone in [
            "META-INF/MANIFEST.MF",
            "META-INF/CERT.SF",
            "META-INF/CERT.RSA",
            "META-INF/x.ec",
        ] {
            assert!(!names.iter().any(|n| n == gone), "{gone}");
        }
        assert!(names.iter().any(|n| n == "META-INF/sub/keep.SF"));
        assert!(names.iter().any(|n| n == "META-INF/services/a.b"));
        assert!(!o.bytes.windows(16).any(|w| w == b"APK Sig Block 42"));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("o.apk");
        std::fs::write(&p, &o.bytes).unwrap();
        let apk = open_apk(&p).unwrap();
        assert_eq!(apk.signing(), crate::SigningSchemes::default());
        // Section 1 ends right at the directory: no gap where the block was.
        let l = apk.layout();
        assert_eq!(l.section1_end, l.cd_offset);
    }

    #[test]
    fn data_descriptor_entries_copied_raw() {
        let source = src();
        let out = repack_fixture();
        for name in ["assets/d.txt", "assets/s.bin"] {
            let s = entries(&source)
                .into_iter()
                .find(|e| e.name == name)
                .unwrap();
            let o = entries(&out).into_iter().find(|e| e.name == name).unwrap();
            assert_eq!(o.flags & 8, 8);
            let s_end = s.data_offset + s.compressed;
            let o_end = o.data_offset + o.compressed;
            assert_eq!(u32_at(&out, o_end), 0x0807_4b50, "{name}");
            assert_eq!(out[o_end..o_end + 16], source[s_end..s_end + 16], "{name}");
        }
    }

    #[test]
    fn zip64_refused() {
        // A directory record stating a zip64 size.
        let mut z = build(&[entry("a", b"x", false), entry("b", b"y", false)]);
        let e = z.len() - 22;
        let cd = u32_at(&z, e + 16) as usize;
        z[cd + 20..cd + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = repack_bytes(&z, &[]).err().unwrap();
        assert_eq!(err, ZipWriteError::TooLarge);
        assert_eq!(err.to_string(), "Too large to repack");
        // A zip64 end-record locator.
        let z = build(&[entry("a", b"x", false)]);
        let at = z.len() - 22;
        let mut with_locator = z[..at].to_vec();
        with_locator.extend_from_slice(&0x0706_4b50u32.to_le_bytes());
        with_locator.extend_from_slice(&[0u8; 16]);
        with_locator.extend_from_slice(&z[at..]);
        let e = with_locator.len() - 22;
        let cd_size = u32_at(&with_locator, e + 12);
        let cd_off = u32_at(&with_locator, e + 16);
        assert_eq!(cd_off + cd_size + 20, e as u32);
        assert_eq!(
            repack_bytes(&with_locator, &[]).err(),
            Some(ZipWriteError::TooLarge)
        );
    }

    #[test]
    fn over_65535_entries_refused() {
        use std::io::Cursor;
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for i in 0..65_536u32 {
            w.start_file(format!("{i}"), opts).unwrap();
        }
        let z = w.finish().unwrap().into_inner();
        assert_eq!(repack_bytes(&z, &[]).err(), Some(ZipWriteError::TooLarge));
    }

    #[test]
    fn replacement_names_are_checked() {
        let e = repack_bytes(&src(), &[("nope.dex".to_string(), vec![1])])
            .err()
            .unwrap();
        assert_eq!(e.to_string(), "nope.dex isn't in the APK");
        let r = vec![
            ("classes.dex".to_string(), vec![1]),
            ("classes.dex".to_string(), vec![2]),
        ];
        assert!(matches!(
            repack_bytes(&src(), &r),
            Err(ZipWriteError::ReplacedTwice(_))
        ));
    }

    #[test]
    fn entries_that_share_bytes_refused() {
        // "a" is stated to run to the directory, over all of "b".
        let mut z = build(&[entry("a", &[1; 10], false), entry("b", &[2; 100], false)]);
        let e = z.len() - 22;
        let cd = u32_at(&z, e + 16) as usize;
        let span = (cd - 31) as u32;
        z[cd + 20..cd + 28].copy_from_slice(&[span.to_le_bytes(), span.to_le_bytes()].concat());
        let err = repack_bytes(&z, &[]).err().unwrap();
        assert!(err.to_string().contains("share bytes"), "{err}");
    }

    #[test]
    fn damaged_extra_tail_dropped() {
        let mut t: TEntry = entry("a.bin", b"abc", false);
        t.extra = vec![0x01, 0x00, 0x09, 0x00, 1, 2];
        let o = repack_bytes(&build(&[t]), &[]).unwrap();
        let e = &entries(&o.bytes)[0];
        let recs = records(&e.local_extra);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].0, 0xd935);
        assert_eq!(e.data_offset % 4, 0);
    }
}
