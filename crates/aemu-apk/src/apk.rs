//! APK files, read the way Android reads them: our own bounded reads of the
//! end record, the APK Signing Block, the central directory and each local
//! header (no zip library), so what we show is what the device installs.
//!
//! - The end record is the last one in the final 64 KiB + 22 bytes whose
//!   comment ends exactly at the end of the file (`ZipUtils` in the
//!   framework's `android.util.apk`, and apksig). There is no fallback to an
//!   earlier record. Zip64 and multi-disk archives are refused.
//! - The central directory must end exactly where the end record starts
//!   (`ApkSigningBlockUtils.findSignature` and the v2 verifier: "ZIP Central
//!   Directory is not immediately followed by End of Central Directory"),
//!   and a signing block, when there is one, ends exactly where the central
//!   directory starts (`findApkSigningBlock` reads its footer just before
//!   `centralDirOffset`).
//! - Entries are read as `libziparchive` reads them: sizes, method and CRC
//!   from the central directory; the local header's name must match; method
//!   0 is stored and every other method is inflated as raw deflate; the
//!   encryption flag (bit 0) is ignored; the result must have the stated
//!   size and CRC-32. Duplicate names are refused (the "master key" bug).
//!   Overlapping entries and local-header sizes are not compared: each only
//!   makes us accept files Android refuses, never read other bytes than it.
//! - Entry names are hostile text: they are shown, never used as paths.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::bytes::Reader;
use crate::{ApkError, MAX_APK_BYTES, MAX_ZIP_ENTRIES};

/// `EndOfCentralDirectoryRecord` without its comment.
const EOCD_LEN: usize = 22;
const EOCD_SIG: [u8; 4] = 0x0605_4b50u32.to_le_bytes();
/// The zip64 end-record locator, which would sit just before the end record.
const ZIP64_LOCATOR_SIG: [u8; 4] = 0x0706_4b50u32.to_le_bytes();
const ZIP64_LOCATOR_LEN: usize = 20;
const MAX_COMMENT: usize = 0xFFFF;
/// Largest central directory read. Real APKs need a few MiB.
const MAX_CD_BYTES: u64 = 16 << 20;
pub(crate) const CD_SIG: u32 = 0x0201_4b50;
pub(crate) const CD_HEADER: usize = 46;
pub(crate) const LOCAL_SIG: u32 = 0x0403_4b50;
pub(crate) const LOCAL_HEADER: usize = 30;
const FLAG_ENCRYPTED: u16 = 0x0001;
pub(crate) const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
pub(crate) const METHOD_STORED: u16 = 0;

pub(crate) const SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// The signing block's footer: its size (`u64`) and the magic.
pub(crate) const SIG_FOOTER_LEN: u64 = 24;
/// Most bytes of a signing block's pairs read; real blocks are a few KiB to
/// a few MiB. Pairs past this are not seen.
pub(crate) const MAX_SIG_PAIR_BYTES: u64 = 16 << 20;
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
/// Most notes in `PackageFacts::oddities`.
const MAX_ODDITIES: usize = 32;
/// Longest entry name quoted in a text, in characters.
const MAX_QUOTED_NAME: usize = 200;
/// The text when the file changed between `open_apk` and a later read.
const CHANGED: &str = "the file changed since it was opened";
/// The piece size entries are streamed in.
const COPY_BUF: usize = 64 << 10;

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
    /// The signing block's pairs couldn't all be read (over 16 MiB of them,
    /// or a damaged pair or bytes after the last): a scheme shown as absent
    /// may be there.
    pub incomplete: bool,
}

/// Facts about the package file itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFacts {
    pub size: u64,
    /// SHA-256 of the whole file, lowercase hex.
    pub sha256: String,
    pub entries: usize,
    /// The dex files ART loads: `classes.dex`, `classes2.dex`, … up to the
    /// first gap.
    pub dex_files: u32,
    /// The folders under `lib/` that hold files, sorted.
    pub native_abis: Vec<String>,
    pub signing: SigningSchemes,
    /// The 20 largest entries by stated uncompressed size.
    pub largest: Vec<ApkEntry>,
    /// Names with a `..` part, absolute names (`/x`, `\x`, `C:\x`), names
    /// with control, bidi or invisible characters or invalid UTF-8, and
    /// names over 4 KiB.
    pub odd_names: usize,
    /// Things Android tolerates that analysis tools often don't (fixed
    /// texts, names escaped and cut), at most 32.
    pub oddities: Vec<String>,
}

/// One central directory record.
#[derive(Debug, Clone, Copy)]
struct Record {
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    local: u64,
    /// Where the record itself starts in the file, and its whole length
    /// (header, name, extra field and comment).
    cd_at: u64,
    cd_len: usize,
}

/// Where the four parts of an APK lie, as the APK Signature Scheme pages
/// name them: entries `[0, section1_end)`, the signing block (when there is
/// a valid one) `[section1_end, cd_offset)`, the central directory
/// `[cd_offset, eocd_offset)` and the end record `[eocd_offset, size)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZipLayout {
    pub(crate) section1_end: u64,
    pub(crate) cd_offset: u64,
    pub(crate) eocd_offset: u64,
    pub(crate) size: u64,
}

/// One entry's raw zip parts, for copying it unchanged ([`Apk::raw_entry`]).
#[derive(Debug, Clone)]
pub(crate) struct RawEntry {
    pub(crate) flags: u16,
    pub(crate) method: u16,
    pub(crate) compressed: u64,
    /// The 30 fixed bytes of the local header.
    pub(crate) header: [u8; LOCAL_HEADER],
    /// The local header's name, as the directory's.
    pub(crate) name: Vec<u8>,
    /// The local header's extra field.
    pub(crate) extra: Vec<u8>,
    /// Where the entry's data starts.
    pub(crate) data: u64,
    /// The central directory record, whole.
    pub(crate) cd_record: Vec<u8>,
}

/// An open APK. Keeps the file open, so later reads see the same file.
pub struct Apk {
    file: File,
    size: u64,
    cd_offset: u64,
    eocd_offset: u64,
    /// Where a valid signing block starts (`cd_offset` when there is none).
    section1_end: u64,
    entries: Vec<ApkEntry>,
    records: Vec<Record>,
    /// Raw name -> index.
    names: HashMap<Box<[u8]>, usize>,
    /// Index -> raw name (the local header must repeat it).
    raw_names: Vec<Box<[u8]>>,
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

pub(crate) fn read_at(mut file: &File, offset: u64, buf: &mut [u8]) -> Result<(), ApkError> {
    file.seek(SeekFrom::Start(offset)).map_err(io)?;
    file.read_exact(buf).map_err(io)
}

/// Opens a plain file of at most `MAX_APK_BYTES` as an APK.
///
/// Refused: no end record (`NotAnApk`); a damaged, zip64 or multi-disk end
/// record; a central directory that doesn't end at the end record, is over
/// 16 MiB, or is damaged; duplicate entry names. A missing or damaged
/// signing block is not an error: it shows no v2/v3 signature.
pub fn open_apk(path: &Path) -> Result<Apk, ApkError> {
    // Checked before opening too, so a FIFO doesn't block the open.
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(ApkError::Io("not a plain file".to_string()));
    }
    let file = File::open(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(ApkError::Io("not a plain file".to_string()));
    }
    let size = meta.len();
    if size > MAX_APK_BYTES {
        return Err(ApkError::TooLarge("APK"));
    }
    let eocd = read_eocd(&file, size)?;
    let (signing, section1_end) = signing_block(&file, eocd.cd_offset);
    let mut cd = vec![0u8; usize::try_from(eocd.cd_size).unwrap_or(0)];
    read_at(&file, eocd.cd_offset, &mut cd)?;
    let (entries, records, names) = read_directory(&cd, eocd.cd_offset, eocd.entries)?;
    let mut raw_names: Vec<Box<[u8]>> = vec![Box::default(); entries.len()];
    for (raw, &i) in &names {
        if let Some(slot) = raw_names.get_mut(i) {
            slot.clone_from(raw);
        }
    }
    let v1 = has_v1(&entries);
    Ok(Apk {
        file,
        size,
        cd_offset: eocd.cd_offset,
        eocd_offset: eocd.cd_offset + eocd.cd_size,
        section1_end,
        entries,
        records,
        names,
        raw_names,
        signing: SigningSchemes { v1, ..signing },
    })
}

type Directory = (Vec<ApkEntry>, Vec<Record>, HashMap<Box<[u8]>, usize>);

/// Parses `count` central directory records from `cd` (which starts at
/// `cd_offset` in the file).
fn read_directory(cd: &[u8], cd_offset: u64, count: usize) -> Result<Directory, ApkError> {
    let bad = |part: &'static str, at: usize| ApkError::Malformed {
        part,
        offset: cd_offset + at as u64,
    };
    // Each record is at least 46 bytes, so `count` is bounded by the bytes.
    if count.saturating_mul(CD_HEADER) > cd.len() {
        return Err(bad("zip directory", 0));
    }
    let mut entries = Vec::with_capacity(count);
    let mut records = Vec::with_capacity(count);
    let mut names = HashMap::with_capacity(count);
    let r = Reader::new(cd, "zip directory");
    let mut pos = 0usize;
    for i in 0..count {
        let mut h = r.at(pos).map_err(|_| bad("zip directory", pos))?;
        let fields = (|| {
            let sig = h.u32()?;
            let _made_by = h.u16()?;
            let _needed = h.u16()?;
            let flags = h.u16()?;
            let method = h.u16()?;
            let _time = h.u32()?;
            let crc = h.u32()?;
            let compressed = h.u32()?;
            let size = h.u32()?;
            let name_len = usize::from(h.u16()?);
            let extra_len = usize::from(h.u16()?);
            let comment_len = usize::from(h.u16()?);
            let _disk = h.u16()?;
            let _internal = h.u16()?;
            let _external = h.u32()?;
            let local = h.u32()?;
            let name = h.slice(name_len)?;
            h.slice(extra_len)?;
            h.slice(comment_len)?;
            Ok::<_, ApkError>((sig, flags, method, crc, compressed, size, local, name))
        })();
        let (sig, flags, method, crc, compressed, size, local, name) =
            fields.map_err(|_| bad("zip directory", pos))?;
        if sig != CD_SIG {
            return Err(bad("zip directory", pos));
        }
        if compressed == u32::MAX || size == u32::MAX || local == u32::MAX {
            return Err(ApkError::Zip64 {
                offset: cd_offset + pos as u64,
            });
        }
        if u64::from(local) >= cd_offset {
            return Err(bad("zip directory (entry offset past the directory)", pos));
        }
        if names.insert(Box::<[u8]>::from(name), i).is_some() {
            return Err(bad("zip directory (duplicate entry names)", pos));
        }
        entries.push(ApkEntry {
            name: String::from_utf8_lossy(name).into_owned(),
            size: u64::from(size),
            compressed: u64::from(compressed),
        });
        records.push(Record {
            flags,
            method,
            crc,
            compressed: u64::from(compressed),
            size: u64::from(size),
            local: u64::from(local),
            cd_at: cd_offset + pos as u64,
            cd_len: h.pos() - pos,
        });
        pos = h.pos();
    }
    Ok((entries, records, names))
}

impl Apk {
    pub fn entries(&self) -> &[ApkEntry] {
        &self.entries
    }

    /// The bytes of entry `name` (its exact bytes, as Android looks names
    /// up), at most `cap` of them: `TooLarge` when the entry states more.
    /// Read as `libziparchive` reads it (see the module notes); a result of
    /// another size or CRC than stated is `Malformed`.
    pub fn read_entry(&mut self, name: &str, cap: usize) -> Result<Vec<u8>, ApkError> {
        let part = part_name(name);
        let index = *self
            .names
            .get(name.as_bytes())
            .ok_or(ApkError::MissingEntry(part))?;
        let rec = *self
            .records
            .get(index)
            .ok_or(ApkError::MissingEntry(part))?;
        if rec.size > u64::try_from(cap).unwrap_or(u64::MAX) {
            return Err(ApkError::TooLarge(part));
        }
        // `rec.size <= cap`, so this fits in memory as the caller allowed.
        let size = usize::try_from(rec.size).map_err(|_| ApkError::TooLarge(part))?;
        let mut out = Vec::with_capacity(size);
        self.copy_record(index, &mut out)?;
        Ok(out)
    }

    /// Streams entry `name` (its exact bytes, as Android looks names up) into
    /// `out`, read as [`Apk::read_entry`] reads it but never held in memory
    /// whole: `TooLarge` when the entry states more than `cap` bytes, and
    /// never more than the stated size is written. Bytes are written before
    /// the size and CRC are known to be right, so on an error the caller
    /// throws away what was written. Returns the bytes written.
    pub fn copy_entry_to(
        &mut self,
        name: &str,
        out: &mut impl Write,
        cap: u64,
    ) -> Result<u64, ApkError> {
        let part = part_name(name);
        let index = *self
            .names
            .get(name.as_bytes())
            .ok_or(ApkError::MissingEntry(part))?;
        self.copy_entry_at(index, out, cap)
    }

    /// [`Apk::copy_entry_to`] for the entry at `index` in [`Apk::entries`]
    /// (a name that isn't valid UTF-8 can only be reached this way).
    pub fn copy_entry_at(
        &mut self,
        index: usize,
        out: &mut impl Write,
        cap: u64,
    ) -> Result<u64, ApkError> {
        let rec = *self
            .records
            .get(index)
            .ok_or(ApkError::MissingEntry("zip entry"))?;
        if rec.size > cap {
            return Err(ApkError::TooLarge("zip entry"));
        }
        self.copy_record(index, out)
    }

    /// At most the first `n` bytes of the entry at `index`, inflated as
    /// needed; neither its size nor its CRC is checked.
    pub fn entry_head(&self, index: usize, n: usize) -> Result<Vec<u8>, ApkError> {
        let (rec, data) = self.locate(index)?;
        let want = u64::try_from(n).unwrap_or(u64::MAX).min(rec.size);
        let mut out = Vec::with_capacity(usize::try_from(want).unwrap_or(0));
        let mut f = &self.file;
        f.seek(SeekFrom::Start(data)).map_err(io)?;
        let read = if rec.method == METHOD_STORED {
            f.take(rec.compressed.min(want)).read_to_end(&mut out)
        } else {
            flate2::read::DeflateDecoder::new(f.take(rec.compressed))
                .take(want)
                .read_to_end(&mut out)
        };
        read.map_err(|_| ApkError::Malformed {
            part: "zip entry",
            offset: rec.local,
        })?;
        Ok(out)
    }

    /// The exact name bytes of the entry at `index`, as its directory
    /// record holds them ([`ApkEntry::name`] is a lossy reading of these).
    pub fn raw_name(&self, index: usize) -> Option<&[u8]> {
        self.raw_names.get(index).map(|b| &b[..])
    }

    /// For each entry, in [`Apk::entries`] order, whether its name is odd
    /// (as [`PackageFacts::odd_names`] counts them).
    pub fn odd_entries(&self) -> Vec<bool> {
        self.raw_names.iter().map(|raw| is_odd(raw)).collect()
    }

    /// The record of entry `index` and where its data starts, once its
    /// local header was checked (its name must be the directory's).
    fn locate(&self, index: usize) -> Result<(Record, u64), ApkError> {
        let missing = ApkError::MissingEntry("zip entry");
        let rec = *self.records.get(index).ok_or(missing)?;
        let raw = self
            .raw_names
            .get(index)
            .ok_or(ApkError::MissingEntry("zip entry"))?;
        let bad = |part| ApkError::Malformed {
            part,
            offset: rec.local,
        };
        let mut local = [0u8; LOCAL_HEADER];
        read_at(&self.file, rec.local, &mut local).map_err(|_| bad("zip local header"))?;
        let mut h = Reader::new(&local, "zip local header");
        if h.u32()? != LOCAL_SIG {
            return Err(bad("zip local header"));
        }
        let mut h = h.at(26)?;
        let name_len = h.u16()?;
        let extra_len = h.u16()?;
        let mut local_name = vec![0u8; usize::from(name_len)];
        read_at(&self.file, rec.local + LOCAL_HEADER as u64, &mut local_name)
            .map_err(|_| bad("zip local header"))?;
        if *local_name != **raw {
            return Err(bad("zip local header (name differs from the directory)"));
        }
        let data = rec.local + LOCAL_HEADER as u64 + u64::from(name_len) + u64::from(extra_len);
        if data.saturating_add(rec.compressed) > self.cd_offset {
            return Err(bad("zip entry (data past the directory)"));
        }
        Ok((rec, data))
    }

    /// Streams entry `index` into `out` in pieces, read as `libziparchive`
    /// reads it (see the module notes): at most one byte more than stated is
    /// read, and another size or CRC than stated is `Malformed`.
    fn copy_record(&self, index: usize, out: &mut impl Write) -> Result<u64, ApkError> {
        let (rec, data) = self.locate(index)?;
        let bad = |part| ApkError::Malformed {
            part,
            offset: rec.local,
        };
        let stored = rec.method == METHOD_STORED;
        if stored && rec.compressed != rec.size {
            return Err(bad("zip entry (stored sizes differ)"));
        }
        let damaged = || {
            let name = self
                .entries
                .get(index)
                .map_or_else(String::new, |e| quoted(&e.name));
            ApkError::Zip(format!(
                "{name}: compressed data is damaged (compression method {})",
                rec.method
            ))
        };
        let mut f = &self.file;
        f.seek(SeekFrom::Start(data)).map_err(io)?;
        let mut src: Box<dyn Read + '_> = if stored {
            Box::new(f.take(rec.compressed))
        } else {
            Box::new(flate2::read::DeflateDecoder::new(f.take(rec.compressed)).take(rec.size + 1))
        };
        let mut crc = crc32fast::Hasher::new();
        let mut buf = vec![0u8; COPY_BUF];
        let mut total = 0u64;
        loop {
            let n = match src.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) if stored => return Err(bad("zip entry")),
                Err(_) => return Err(damaged()),
            };
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            total = total.saturating_add(n as u64);
            if total > rec.size {
                return Err(bad("zip entry (size differs from the directory)"));
            }
            crc.update(chunk);
            out.write_all(chunk).map_err(io)?;
        }
        if total != rec.size {
            return Err(bad("zip entry (size differs from the directory)"));
        }
        if crc.finalize() != rec.crc {
            return Err(bad("zip entry (CRC mismatch)"));
        }
        Ok(total)
    }

    pub fn signing(&self) -> SigningSchemes {
        self.signing
    }

    /// The open file, for reads at offsets from [`Apk::layout`].
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    pub(crate) fn layout(&self) -> ZipLayout {
        ZipLayout {
            section1_end: self.section1_end,
            cd_offset: self.cd_offset,
            eocd_offset: self.eocd_offset,
            size: self.size,
        }
    }

    /// Entry `index`'s raw parts: its local header (whose name must be the
    /// directory's), local extra field, data offset and directory record.
    /// The data must end before the signing block (or the central directory
    /// when there is none).
    pub(crate) fn raw_entry(&self, index: usize) -> Result<RawEntry, ApkError> {
        let (rec, data) = self.locate(index)?;
        let bad = |part| ApkError::Malformed {
            part,
            offset: rec.local,
        };
        let mut header = [0u8; LOCAL_HEADER];
        read_at(&self.file, rec.local, &mut header).map_err(|_| bad("zip local header"))?;
        let mut h = Reader::new(&header, "zip local header").at(26)?;
        let name_len = usize::from(h.u16()?);
        let extra_len = usize::from(h.u16()?);
        let mut name_extra = vec![0u8; name_len + extra_len];
        read_at(&self.file, rec.local + LOCAL_HEADER as u64, &mut name_extra)
            .map_err(|_| bad("zip local header"))?;
        let extra = name_extra.split_off(name_len);
        if data.saturating_add(rec.compressed) > self.section1_end {
            return Err(bad("zip entry (data past the entries)"));
        }
        let mut cd_record = vec![0u8; rec.cd_len];
        read_at(&self.file, rec.cd_at, &mut cd_record).map_err(|_| bad("zip directory"))?;
        if cd_record.get(..4) != Some(CD_SIG.to_le_bytes().as_slice()) {
            return Err(bad(CHANGED));
        }
        Ok(RawEntry {
            flags: rec.flags,
            method: rec.method,
            compressed: rec.compressed,
            header,
            name: name_extra,
            extra,
            data,
            cd_record,
        })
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

/// An entry name for a text: control, bidi and invisible characters shown
/// as `\u{…}`, cut to a few hundred characters.
pub(crate) fn quoted(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if i == MAX_QUOTED_NAME {
            out.push('…');
            break;
        }
        if c.is_control() || crate::axml::is_invisible(c) {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// What the end record says about the central directory.
struct Eocd {
    cd_offset: u64,
    cd_size: u64,
    entries: usize,
}

/// Finds and checks the end record (see the module notes).
fn read_eocd(file: &File, size: u64) -> Result<Eocd, ApkError> {
    let tail_len = size.min((EOCD_LEN + MAX_COMMENT) as u64);
    if tail_len < EOCD_LEN as u64 {
        return Err(ApkError::NotAnApk);
    }
    let tail_start = size - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    read_at(file, tail_start, &mut tail)?;
    // The last record whose comment ends exactly at the end of the file.
    let last = tail.len() - EOCD_LEN;
    let at = (0..=last)
        .rev()
        .find(|&p| {
            let sig = tail.get(p..p + 4) == Some(EOCD_SIG.as_slice());
            let comment = tail
                .get(p + 20..p + 22)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .map(|a| usize::from(u16::from_le_bytes(a)));
            sig && comment == Some(last - p)
        })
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
    let locator = at
        .checked_sub(ZIP64_LOCATOR_LEN)
        .and_then(|l| tail.get(l..l + 4));
    if locator == Some(ZIP64_LOCATOR_SIG.as_slice())
        || cd_size == u64::from(u32::MAX)
        || cd_offset == u64::from(u32::MAX)
    {
        return Err(ApkError::Zip64 {
            offset: eocd_offset,
        });
    }
    if disk != 0 || cd_disk != 0 || on_disk != total {
        return Err(bad("zip end record (multi-disk archive)"));
    }
    if cd_offset.checked_add(cd_size) != Some(eocd_offset) {
        return Err(bad("zip end record (directory doesn't end at it)"));
    }
    if cd_size > MAX_CD_BYTES {
        return Err(ApkError::TooLarge("zip directory"));
    }
    let entries = usize::from(total);
    // Always true while zip64 is refused (a u16 count); kept for the cap.
    if entries > MAX_ZIP_ENTRIES {
        return Err(ApkError::TooLarge("zip entries"));
    }
    Ok(Eocd {
        cd_offset,
        cd_size,
        entries,
    })
}

/// The schemes in the APK Signing Block that ends where the central
/// directory starts (v1 left false), and where that block starts
/// (`cd_offset` when there is none). Like the framework's
/// `findApkSignatureSchemeBlock`, pairs are walked in order and a scheme
/// counts when its id comes before the first damaged pair; a walk that
/// couldn't reach the block's end (pairs over 16 MiB, a damaged pair, bytes
/// after the last) is marked `incomplete`, since a scheme past that point
/// would show as absent. A block whose sizes disagree or reach outside the
/// file shows nothing.
fn signing_block(file: &File, cd_offset: u64) -> (SigningSchemes, u64) {
    let mut found = SigningSchemes::default();
    let Some(block) = block_pairs(file, cd_offset) else {
        return (found, cd_offset);
    };
    let (pairs, whole) = walk_pairs(&block.bytes);
    for (id, _) in pairs {
        match id {
            V2_ID => found.v2 = true,
            V3_ID => found.v3 = true,
            V31_ID => found.v31 = true,
            _ => {}
        }
    }
    found.incomplete = block.cut || !whole;
    (found, block.start)
}

/// A signing block's pairs as read.
pub(crate) struct BlockPairs {
    /// Where the block starts (its first size field).
    pub(crate) start: u64,
    /// The pair bytes, at most `MAX_SIG_PAIR_BYTES` of them.
    pub(crate) bytes: Vec<u8>,
    /// The block holds more pair bytes than were read.
    pub(crate) cut: bool,
}

/// The signing block that ends at `cd_offset`, when its footer, magic and
/// both sizes agree.
pub(crate) fn block_pairs(file: &File, cd_offset: u64) -> Option<BlockPairs> {
    let (start, pairs_len) = block_bounds(file, cd_offset)?;
    let len = usize::try_from(pairs_len.min(MAX_SIG_PAIR_BYTES)).ok()?;
    let mut bytes = vec![0u8; len];
    read_at(file, start + 8, &mut bytes).ok()?;
    Some(BlockPairs {
        start,
        bytes,
        cut: pairs_len > MAX_SIG_PAIR_BYTES,
    })
}

/// A signing block's (id, value) pairs in order, up to the first damaged
/// pair, and whether the walk used up `pairs` exactly (no damaged pair and
/// no bytes after the last).
pub(crate) fn walk_pairs(pairs: &[u8]) -> (Vec<(u32, &[u8])>, bool) {
    let mut out = Vec::new();
    let mut r = Reader::new(pairs, "signing block");
    while r.remaining() > 0 {
        let Some(pair_len) = r
            .slice(8)
            .ok()
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
        else {
            return (out, false);
        };
        if pair_len < 4 || pair_len > r.remaining() as u64 {
            return (out, false);
        }
        let Ok(id) = r.u32() else {
            return (out, false);
        };
        let Ok(value) = r.slice(pair_len as usize - 4) else {
            return (out, false);
        };
        out.push((id, value));
    }
    (out, true)
}

/// Where the signing block before `cd_offset` starts and how many bytes of
/// pairs it holds, when its footer, magic and both sizes agree.
fn block_bounds(file: &File, cd_offset: u64) -> Option<(u64, u64)> {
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
    Some((start, block_size - SIG_FOOTER_LEN))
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
    let mut abis = BTreeSet::new();
    for abi in entries.iter().filter_map(|e| abi_of(&e.name)) {
        if abis.len() >= MAX_ABIS {
            break;
        }
        abis.insert(abi.to_string());
    }
    let mut by_size: Vec<&ApkEntry> = entries.iter().collect();
    by_size.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    let (dex_files, unloaded) = dex_files(apk);
    let mut oddities = oddities(apk);
    for n in unloaded {
        oddities.push(format!(
            "classes{n}.dex comes after a gap (ART doesn't load it)"
        ));
    }
    oddities.truncate(MAX_ODDITIES);
    let odd_names = apk.names.keys().filter(|raw| is_odd(raw)).count();
    Ok(PackageFacts {
        size: apk.size,
        sha256,
        entries: entries.len(),
        dex_files,
        native_abis: abis.into_iter().collect(),
        signing: apk.signing,
        largest: by_size.into_iter().take(LARGEST).cloned().collect(),
        odd_names,
        oddities,
    })
}

/// Per-entry notes on methods and flags Android tolerates, in directory
/// order, then one note for data descriptors.
fn oddities(apk: &Apk) -> Vec<String> {
    let mut out = Vec::new();
    let mut descriptors = 0usize;
    for (e, r) in apk.entries.iter().zip(&apk.records) {
        if r.flags & FLAG_DATA_DESCRIPTOR != 0 {
            descriptors += 1;
        }
        if out.len() >= MAX_ODDITIES {
            continue;
        }
        if r.method != METHOD_STORED && r.method != 8 {
            out.push(format!(
                "Entry {} uses compression method {} (Android reads it as deflate)",
                quoted(&e.name),
                r.method
            ));
        }
        if r.flags & FLAG_ENCRYPTED != 0 {
            out.push(format!(
                "Encryption flag set on {} (Android ignores it)",
                quoted(&e.name)
            ));
        }
    }
    if descriptors > 0 {
        out.insert(
            0,
            format!(
                "Data descriptor on {descriptors} entries (Android uses the central directory's sizes)"
            ),
        );
    }
    out
}

/// The number of dex files ART loads (`classes.dex`, then `classes2.dex`,
/// `classes3.dex`, … until one is missing), and the numbers of other
/// `classes<N>.dex` files it skips.
fn dex_files(apk: &Apk) -> (u32, Vec<u32>) {
    let has = |n: u32| {
        let name = if n == 1 {
            "classes.dex".to_string()
        } else {
            format!("classes{n}.dex")
        };
        apk.names.contains_key(name.as_bytes())
    };
    let mut loaded = 0u32;
    while has(loaded + 1) {
        loaded += 1;
    }
    let mut skipped: Vec<u32> = apk
        .entries
        .iter()
        .filter_map(|e| {
            let n = e.name.strip_prefix("classes")?.strip_suffix(".dex")?;
            if n.is_empty() || n.len() > 5 || n.starts_with('0') {
                return None;
            }
            n.parse::<u32>().ok().filter(|&n| n > loaded && n >= 2)
        })
        .collect();
    skipped.sort_unstable();
    (loaded, skipped)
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

fn is_odd(raw: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(raw) else {
        return true;
    };
    let b = name.as_bytes();
    let drive = b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':');
    name.len() > MAX_NAME_BYTES
        || name.starts_with('/')
        || name.starts_with('\\')
        || drive
        || name
            .chars()
            .any(|c| c.is_control() || crate::axml::is_invisible(c))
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
        assert!(start.elapsed() < Duration::from_secs(5));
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
        let facts = package_facts(&apk, &_w.path).unwrap();
        assert_eq!(
            facts.oddities,
            ["Data descriptor on 1 entries (Android uses the central directory's sizes)"]
        );
    }

    /// Sets `method` on every entry, in the directory and the local header.
    fn set_method(zip: &mut [u8], method: u16) {
        each_header(zip, |z, cd, local| {
            z[cd + 10..cd + 12].copy_from_slice(&method.to_le_bytes());
            z[local + 8..local + 10].copy_from_slice(&method.to_le_bytes());
        });
    }

    #[test]
    fn unknown_method_is_read_as_deflate_like_android() {
        let manifest = axml(&sample_manifest());
        let mut zip = zip_bytes(&[("AndroidManifest.xml", &manifest, DEFLATED)]);
        set_method(&mut zip, 99);
        let w = write(&zip);
        let mut apk = open_apk(&w.path).unwrap();
        assert_eq!(
            apk.read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES),
            Ok(manifest)
        );
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(
            facts.oddities,
            ["Entry AndroidManifest.xml uses compression method 99 (Android reads it as deflate)"]
        );
    }

    #[test]
    fn encryption_flag_is_ignored_like_android() {
        let mut zip = zip_bytes(&[
            ("AndroidManifest.xml", b"stored text", STORED),
            ("resources.arsc", &[7u8; 300], DEFLATED),
        ]);
        each_header(&mut zip, |z, cd, local| {
            z[cd + 8] |= 1;
            z[local + 6] |= 1;
        });
        let w = write(&zip);
        let mut apk = open_apk(&w.path).unwrap();
        assert_eq!(
            apk.read_entry("AndroidManifest.xml", 100).unwrap(),
            b"stored text"
        );
        assert_eq!(apk.read_entry("resources.arsc", 1000).unwrap(), [7u8; 300]);
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(
            facts.oddities,
            [
                "Encryption flag set on AndroidManifest.xml (Android ignores it)",
                "Encryption flag set on resources.arsc (Android ignores it)"
            ]
        );
    }

    #[test]
    fn local_name_mismatch_is_malformed() {
        let mut zip = zip_bytes(&[("AndroidManifest.xml", b"real", STORED)]);
        each_header(&mut zip, |z, _, local| z[local + 30] = b'a');
        let (_w, apk) = open(&zip);
        let got = apk.unwrap().read_entry("AndroidManifest.xml", 100);
        assert!(
            matches!(got, Err(ApkError::Malformed { part, .. }) if part.contains("name differs")),
            "{got:?}"
        );
    }

    #[test]
    fn central_directory_must_end_at_eocd() {
        // Four bytes between the directory and the end record.
        let zip = minimal();
        let e = zip.len() - 22;
        let mut gap = zip[..e].to_vec();
        gap.extend_from_slice(&[0, 0, 0, 0]);
        gap.extend_from_slice(&zip[e..]);
        let (_w, apk) = open(&gap);
        assert!(
            matches!(apk, Err(ApkError::Malformed { part, .. }) if part.contains("doesn't end")),
            "{apk:?}"
        );
        // A zip64 locator before the end record.
        let mut z64 = zip[..e].to_vec();
        let mut locator = 0x0706_4b50u32.to_le_bytes().to_vec();
        locator.resize(20, 0);
        z64.extend_from_slice(&locator);
        z64.extend_from_slice(&zip[e..]);
        let (_w, apk) = open(&z64);
        assert!(matches!(apk, Err(ApkError::Zip64 { .. })), "{apk:?}");
        assert_eq!(
            apk.err().unwrap().to_string(),
            "Zip64 APKs aren't supported"
        );
    }

    #[test]
    fn earlier_eocd_is_not_used_when_the_last_is_bad() {
        // The real end record gets a 22-byte comment holding a decoy end
        // record (comment length 0, so it ends exactly at the end of the
        // file). The decoy is the last valid one, and it is damaged: no
        // fallback to the real record before it.
        let mut zip = minimal();
        let e = zip.len() - 22;
        zip[e + 20..e + 22].copy_from_slice(&22u16.to_le_bytes());
        let mut decoy = 0x0605_4b50u32.to_le_bytes().to_vec();
        decoy.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        decoy.extend_from_slice(&46u32.to_le_bytes());
        decoy.extend_from_slice(&0u32.to_le_bytes());
        decoy.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&decoy);
        let (_w, apk) = open(&zip);
        assert!(matches!(apk, Err(ApkError::Malformed { .. })), "{apk:?}");
        // The same comment without a signature: the real record is used.
        let n = zip.len();
        zip[n - 22..n - 18].copy_from_slice(b"note");
        let (_w, apk) = open(&zip);
        assert_eq!(apk.unwrap().entries().len(), 3);
    }

    #[test]
    fn crc_mismatch_is_malformed() {
        for method in [STORED, DEFLATED] {
            let mut zip = zip_bytes(&[("resources.arsc", &[5u8; 64], method)]);
            each_header(&mut zip, |z, cd, _| z[cd + 16] ^= 0xFF);
            let (_w, apk) = open(&zip);
            let got = apk.unwrap().read_entry("resources.arsc", 100);
            assert!(
                matches!(got, Err(ApkError::Malformed { part, .. }) if part.contains("CRC")),
                "{got:?}"
            );
        }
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
            ("lib/x86/libgpj\u{202e}os.so", b"8", STORED),
        ]);
        let w = write(&zip);
        let apk = open_apk(&w.path).unwrap();
        let facts = package_facts(&apk, &w.path).unwrap();
        assert_eq!(facts.odd_names, 6);
        assert_eq!(facts.entries, 8);
        // Quoted names show such characters escaped.
        assert_eq!(quoted("a\u{202e}b\n"), "a\\u{202e}b\\u{a}");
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
    fn a_partly_read_signing_block_is_incomplete() {
        let base = minimal();
        // A pair over 16 MiB hides the v3.1 pair after it.
        let pad = vec![0u8; (16 << 20) + 1];
        let zip = with_signing_block(
            &base,
            &[
                (0x7109_871a, b"v2"),
                (0x4272_6577, &pad),
                (0x1b93_ad61, b"v31"),
            ],
        );
        let (_w, apk) = open(&zip);
        let s = apk.unwrap().signing();
        assert!(s.v2 && !s.v31 && s.incomplete, "{s:?}");
        // Bytes after the last pair that aren't a pair.
        let mut block = Vec::new();
        block.extend_from_slice(&10u64.to_le_bytes());
        block.extend_from_slice(&0x7109_871au32.to_le_bytes());
        block.extend_from_slice(b"v2v2v2");
        block.extend_from_slice(&[1, 2, 3]);
        let size = (block.len() + 24) as u64;
        let mut whole = size.to_le_bytes().to_vec();
        whole.extend_from_slice(&block);
        whole.extend_from_slice(&size.to_le_bytes());
        whole.extend_from_slice(b"APK Sig Block 42");
        let (_w, apk) = open(&insert_before_cd(&base, &whole));
        let s = apk.unwrap().signing();
        assert!(s.v2 && s.incomplete, "{s:?}");
        // A whole block is complete.
        let (_w, apk) = open(&with_signing_block(&base, &[(0x7109_871a, b"v2")]));
        assert!(!apk.unwrap().signing().incomplete);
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
        // A v2 pair before a damaged one still counts, as on the device.
        let two = with_signing_block(&base, &[(0x7109_871a, b"v2"), (0xf053_68c0, b"v3")]);
        let (_, cd2) = eocd(&two);
        let second = cd2 - (two.len() - base.len()) + 8 + 8 + 4 + 2;
        let mut v = two.clone();
        v[second..second + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let (_w, apk) = open(&v);
        let s = apk.unwrap().signing();
        assert!(s.v2 && !s.v3 && s.incomplete, "{s:?}");
        for (i, zip) in cases.iter().enumerate() {
            let (_w, apk) = open(zip);
            let mut apk = apk.unwrap_or_else(|e| panic!("case {i}: {e}"));
            // A block that isn't read shows nothing; a damaged pair (cases
            // 3 and 4) shows nothing found so far, marked incomplete.
            let want = SigningSchemes {
                incomplete: i >= 3,
                ..SigningSchemes::default()
            };
            assert_eq!(apk.signing(), want, "case {i}");
            assert!(apk.read_entry("classes.dex", 100).is_ok(), "case {i}");
        }
        // Many tiny pairs are walked in memory, quickly.
        let pairs: Vec<(u32, &[u8])> = (0..100_000).map(|i| (i, &[][..])).collect();
        let zip = with_signing_block(&base, &pairs);
        let start = Instant::now();
        let (_w, apk) = open(&zip);
        assert_eq!(apk.unwrap().signing(), SigningSchemes::default());
        assert!(start.elapsed() < Duration::from_secs(5));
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
        // ART stops at the first gap: classes3.dex is missing.
        assert_eq!(facts.dex_files, 2);
        assert_eq!(
            facts.oddities,
            ["classes10.dex comes after a gap (ART doesn't load it)"]
        );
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
                    let _ = apk.copy_entry_to(&n, &mut std::io::sink(), 4096);
                }
                let _ = apk.odd_entries();
                let _ = package_facts(&apk, &path);
            }
        }
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    /// A writer that counts what it was given.
    #[derive(Default)]
    struct Counting {
        bytes: Vec<u8>,
        calls: usize,
    }

    impl Write for Counting {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.calls += 1;
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn copy_entry_streams_what_read_entry_reads() {
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let zip = zip_bytes(&[
            ("stored.bin", &big, STORED),
            ("deflated.bin", &big, DEFLATED),
            ("empty", b"", DEFLATED),
        ]);
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        for name in ["stored.bin", "deflated.bin", "empty"] {
            let mut out = Counting::default();
            let n = apk.copy_entry_to(name, &mut out, 1 << 20).unwrap();
            let whole = apk.read_entry(name, 1 << 20).unwrap();
            assert_eq!(n, whole.len() as u64, "{name}");
            assert_eq!(out.bytes, whole, "{name}");
        }
        // Streamed in pieces, not one buffer.
        let mut out = Counting::default();
        apk.copy_entry_to("deflated.bin", &mut out, 1 << 20)
            .unwrap();
        assert!(out.calls > 1);
        // The same entry by index.
        let mut out = Counting::default();
        assert_eq!(apk.copy_entry_at(1, &mut out, 1 << 20).unwrap(), 300_000);
        assert_eq!(out.bytes, big);
        assert!(matches!(
            apk.copy_entry_at(3, &mut Counting::default(), 1 << 20),
            Err(ApkError::MissingEntry(_))
        ));
        assert!(matches!(
            apk.copy_entry_to("nope", &mut Counting::default(), 1 << 20),
            Err(ApkError::MissingEntry(_))
        ));
    }

    #[test]
    fn copy_entry_over_the_cap_writes_nothing() {
        let zip = zip_bytes(&[("a.bin", &[7u8; 1000], DEFLATED)]);
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        let mut out = Counting::default();
        assert!(matches!(
            apk.copy_entry_to("a.bin", &mut out, 999),
            Err(ApkError::TooLarge(_))
        ));
        assert!(out.bytes.is_empty());
        assert_eq!(apk.copy_entry_to("a.bin", &mut out, 1000).unwrap(), 1000);
    }

    #[test]
    fn copy_entry_stops_a_bomb_at_its_stated_size() {
        // 4 MiB of zeros that says it is 1000 bytes.
        let zeros = vec![0u8; 4 << 20];
        let mut zip = zip_bytes(&[("bomb", &zeros, DEFLATED)]);
        each_header(&mut zip, |z, cd, _| {
            z[cd + 24..cd + 28].copy_from_slice(&1000u32.to_le_bytes());
        });
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        let mut out = Counting::default();
        let e = apk.copy_entry_to("bomb", &mut out, 1 << 30).unwrap_err();
        assert!(matches!(e, ApkError::Malformed { .. }), "{e:?}");
        assert!(out.bytes.len() <= 1000, "{}", out.bytes.len());
    }

    #[test]
    fn copy_entry_checks_the_crc() {
        let mut zip = zip_bytes(&[("a.bin", b"hello world", STORED)]);
        each_header(&mut zip, |z, cd, _| z[cd + 16] ^= 0xff);
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        let e = apk
            .copy_entry_to("a.bin", &mut Counting::default(), 100)
            .unwrap_err();
        assert!(matches!(e, ApkError::Malformed { part, .. } if part.contains("CRC")));
    }

    #[test]
    fn copy_entry_stops_when_the_writer_fails() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let zip = zip_bytes(&[("a.bin", &[1u8; 5000], DEFLATED)]);
        let (_w, apk) = open(&zip);
        let mut apk = apk.unwrap();
        let e = apk.copy_entry_to("a.bin", &mut Full, 1 << 20).unwrap_err();
        assert!(
            matches!(e, ApkError::Io(ref m) if m.contains("disk full")),
            "{e:?}"
        );
    }

    #[test]
    fn raw_name_is_the_directory_bytes() {
        let mut zip = zip_bytes(&[("tA", b"1", STORED), ("ok", b"2", STORED)]);
        for i in 0..zip.len() - 1 {
            if &zip[i..i + 2] == b"tA" {
                zip[i + 1] = 0xff;
            }
        }
        let (_w, apk) = open(&zip);
        let apk = apk.unwrap();
        assert_eq!(apk.raw_name(0), Some(&[b't', 0xff][..]));
        assert_eq!(apk.raw_name(1), Some(&b"ok"[..]));
        assert_eq!(apk.raw_name(2), None);
    }

    #[test]
    fn odd_entries_follow_directory_order() {
        let zip = zip_bytes(&[
            ("ok.txt", b"a", STORED),
            ("../evil", b"b", STORED),
            ("lib/x\u{202e}y", b"c", STORED),
        ]);
        let (_w, apk) = open(&zip);
        let apk = apk.unwrap();
        assert_eq!(apk.odd_entries(), vec![false, true, true]);
    }

    #[test]
    fn entry_head_reads_the_first_bytes() {
        let mut dex = b"dex\n039\0".to_vec();
        dex.extend_from_slice(&[0u8; 200]);
        let zip = zip_bytes(&[
            ("assets/a.bin", &dex, DEFLATED),
            ("assets/b.bin", &dex, STORED),
            ("tiny", b"de", STORED),
        ]);
        let (_w, apk) = open(&zip);
        let apk = apk.unwrap();
        assert_eq!(apk.entry_head(0, 8).unwrap(), &dex[..8]);
        assert_eq!(apk.entry_head(1, 8).unwrap(), &dex[..8]);
        assert_eq!(apk.entry_head(2, 8).unwrap(), b"de");
    }
}
