//! The viewer's hex data: needles with wildcards, the data inspector, copy
//! forms, strings and the byte diff.
//!
//! The bytes are hostile input and nothing here reads a clock or does I/O.
//! Every scan is bounded by the caller's chunk sizes and a hit or range cap,
//! and every cap that cuts says so (`more`, `cut`, or an error). `Debug` of
//! the types that hold bytes or text shows lengths only.
#![deny(clippy::indexing_slicing)]

use std::fmt;

use base64::Engine as _;

/// Which file the hex view shows.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum HexFile {
    Device {
        path: String,
    },
    /// A workbench's APK, raw, by its label (`WorkbenchUpdate::Opened`'s
    /// `apks`).
    Apk(String),
    /// A workbench's entry, inflated, by its key (`workbench::entry_key`).
    Entry(String),
}

impl fmt::Debug for HexFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexFile::Device { path } => write!(f, "HexFile::Device(path: {} bytes)", path.len()),
            HexFile::Apk(label) => write!(f, "HexFile::Apk({} bytes)", label.len()),
            HexFile::Entry(key) => write!(f, "HexFile::Entry({} bytes)", key.len()),
        }
    }
}

/// What a hex search looks for: at most 256 bytes or characters.
#[derive(Clone, PartialEq, Eq)]
pub enum HexNeedle {
    /// Bytes where `None` matches any byte (`??`).
    Bytes(Vec<Option<u8>>),
    Utf8(String),
    Utf16le(String),
}

impl fmt::Debug for HexNeedle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexNeedle::Bytes(b) => write!(f, "HexNeedle::Bytes({} bytes)", b.len()),
            HexNeedle::Utf8(s) => write!(f, "HexNeedle::Utf8({} bytes)", s.len()),
            HexNeedle::Utf16le(s) => write!(f, "HexNeedle::Utf16le({} bytes)", s.len()),
        }
    }
}

/// The most hits one search keeps.
pub const MAX_HEX_HITS: usize = 10_000;
/// The longest needle, in bytes or characters.
pub const MAX_NEEDLE: usize = 256;

fn pattern_of(needle: &HexNeedle) -> Vec<Option<u8>> {
    match needle {
        HexNeedle::Bytes(b) => b.clone(),
        HexNeedle::Utf8(s) => s.bytes().map(Some).collect(),
        HexNeedle::Utf16le(s) => s
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .map(Some)
            .collect(),
    }
}

/// Why a needle can't be searched for (empty, or over `MAX_NEEDLE` bytes),
/// or `None` when it can. Such a needle matches nothing; it is never shortened.
pub fn needle_problem(n: &HexNeedle) -> Option<&'static str> {
    let len = match n {
        HexNeedle::Bytes(b) => b.len(),
        HexNeedle::Utf8(s) => s.len(),
        HexNeedle::Utf16le(s) => s.len().saturating_mul(2),
    };
    if len > MAX_NEEDLE {
        return Some("A search pattern can be at most 256 bytes");
    }
    if len == 0 {
        return Some("Type something to search for");
    }
    None
}

/// A streaming matcher: feed consecutive chunks, hits are start offsets.
pub struct NeedleScan {
    pattern: Vec<Option<u8>>,
    tail: Vec<u8>,
    next: u64,
}

impl fmt::Debug for NeedleScan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NeedleScan(needle: {} bytes)", self.pattern.len())
    }
}

impl NeedleScan {
    pub fn new(needle: &HexNeedle) -> Self {
        Self {
            pattern: if needle_problem(needle).is_some() {
                Vec::new()
            } else {
                pattern_of(needle)
            },
            tail: Vec::new(),
            next: 0,
        }
    }

    /// Scan `chunk`, which starts at `offset`. Matches that straddle the
    /// previous chunk are found once. Stops adding at `cap` hits in `out`.
    /// A chunk that does not follow the last one starts the scan afresh.
    pub fn feed(&mut self, offset: u64, chunk: &[u8], out: &mut Vec<u64>, cap: usize) {
        let len = self.pattern.len();
        if len == 0 {
            return;
        }
        if offset != self.next {
            self.tail.clear();
        }
        let carried = self.tail.len();
        let mut buf = std::mem::take(&mut self.tail);
        buf.extend_from_slice(chunk);
        let base = offset.saturating_sub(carried as u64);
        for (i, window) in buf.windows(len).enumerate() {
            if out.len() >= cap {
                break;
            }
            // A match wholly inside the carried bytes was reported already.
            if i.saturating_add(len) <= carried {
                continue;
            }
            let hit = window
                .iter()
                .zip(self.pattern.iter())
                .all(|(b, p)| p.is_none_or(|p| p == *b));
            if hit {
                out.push(base.saturating_add(i as u64));
            }
        }
        let keep = len - 1;
        let start = buf.len().saturating_sub(keep);
        self.tail = buf.get(start..).map(<[u8]>::to_vec).unwrap_or_default();
        self.next = offset.saturating_add(chunk.len() as u64);
    }
}

/// Every hit in `bytes` up to `cap`, and whether more hits were left.
pub fn find_in(bytes: &[u8], needle: &HexNeedle, cap: usize) -> (Vec<u64>, bool) {
    let mut scan = NeedleScan::new(needle);
    let mut out = Vec::new();
    scan.feed(0, bytes, &mut out, cap.saturating_add(1));
    let more = out.len() > cap;
    out.truncate(cap);
    (out, more)
}

/// The values of the bytes at the cursor.
#[derive(Clone, PartialEq, Eq)]
pub struct Inspected {
    pub rows: Vec<(&'static str, String)>,
}

impl fmt::Debug for Inspected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Inspected({} rows)", self.rows.len())
    }
}

const DASH: &str = "\u{2014}";

fn take<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.get(..N)?.try_into().ok()
}

fn unix_time(seconds: i128, nanos: i128) -> String {
    let total = seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
    match time::OffsetDateTime::from_unix_timestamp_nanos(total) {
        Ok(t) if (0..=9999).contains(&t.year()) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        _ => DASH.to_string(),
    }
}

/// Inspect the bytes at the cursor. A type that needs more bytes than are
/// left shows an em dash.
pub fn inspect(bytes: &[u8]) -> Inspected {
    macro_rules! pair {
        ($rows:ident, $n:literal, $t:ty, $le:literal, $be:literal) => {
            $rows.push((
                $le,
                take::<$n>(bytes).map_or(DASH.into(), |a| <$t>::from_le_bytes(a).to_string()),
            ));
            $rows.push((
                $be,
                take::<$n>(bytes).map_or(DASH.into(), |a| <$t>::from_be_bytes(a).to_string()),
            ));
        };
    }
    let mut rows: Vec<(&'static str, String)> = Vec::new();
    rows.push((
        "int8",
        take::<1>(bytes).map_or(DASH.into(), |a| i8::from_le_bytes(a).to_string()),
    ));
    rows.push((
        "uint8",
        take::<1>(bytes).map_or(DASH.into(), |a| u8::from_le_bytes(a).to_string()),
    ));
    pair!(rows, 2, i16, "int16 LE", "int16 BE");
    pair!(rows, 2, u16, "uint16 LE", "uint16 BE");
    pair!(rows, 4, i32, "int32 LE", "int32 BE");
    pair!(rows, 4, u32, "uint32 LE", "uint32 BE");
    pair!(rows, 8, i64, "int64 LE", "int64 BE");
    pair!(rows, 8, u64, "uint64 LE", "uint64 BE");
    pair!(rows, 4, f32, "float32 LE", "float32 BE");
    pair!(rows, 8, f64, "float64 LE", "float64 BE");
    rows.push((
        "Unix time (s)",
        take::<4>(bytes).map_or(DASH.into(), |a| unix_time(i32::from_le_bytes(a).into(), 0)),
    ));
    rows.push((
        "Unix time (ms)",
        take::<8>(bytes).map_or(DASH.into(), |a| {
            let ms = i128::from(i64::from_le_bytes(a));
            unix_time(ms.div_euclid(1000), ms.rem_euclid(1000) * 1_000_000)
        }),
    ));
    Inspected { rows }
}

/// How a selection is copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyForm {
    Hex,
    Base64,
    CArray,
    PythonBytes,
}

/// The most bytes one copy takes.
pub const MAX_COPY: usize = 1024 * 1024;

/// The selection is over `MAX_COPY` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyTooLarge;

impl fmt::Display for CopyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "The selection is over 1 MiB; select less to copy it.")
    }
}

impl std::error::Error for CopyTooLarge {}

pub fn copy_as(bytes: &[u8], form: CopyForm) -> Result<String, CopyTooLarge> {
    if bytes.len() > MAX_COPY {
        return Err(CopyTooLarge);
    }
    let join =
        |f: &dyn Fn(&u8) -> String, sep: &str| bytes.iter().map(f).collect::<Vec<_>>().join(sep);
    Ok(match form {
        CopyForm::Hex => join(&|b| format!("{b:02x}"), " "),
        CopyForm::Base64 => base64::engine::general_purpose::STANDARD.encode(bytes),
        CopyForm::CArray => {
            if bytes.is_empty() {
                "{ }".to_string()
            } else {
                format!("{{ {} }}", join(&|b| format!("0x{b:02x}"), ", "))
            }
        }
        CopyForm::PythonBytes => format!("b'{}'", join(&|b| format!("\\x{b:02x}"), "")),
    })
}

/// The most strings one scan keeps.
pub const MAX_STRING_RUNS: usize = 50_000;
/// A string's text is cut at this many characters.
pub const MAX_STRING_CHARS: usize = 256;

/// A printable run found in the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct StringRun {
    pub offset: u64,
    pub utf16: bool,
    pub text: String,
    /// The text was cut at `MAX_STRING_CHARS`.
    pub cut: bool,
}

impl fmt::Debug for StringRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StringRun(offset: {}, utf16: {}, text: {} bytes, cut: {})",
            self.offset,
            self.utf16,
            self.text.len(),
            self.cut
        )
    }
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

/// A run being built: first unit, text so far, characters seen.
type Run = (usize, String, usize);

fn scan_runs(
    bytes: &[u8],
    base: u64,
    align: usize,
    utf16: bool,
    min_len: usize,
    out: &mut Vec<StringRun>,
    cap: usize,
) {
    let step = if utf16 { 2 } else { 1 };
    let data = bytes.get(align..).unwrap_or_default();
    let mut run: Option<Run> = None;
    let flush = |run: &mut Option<Run>, out: &mut Vec<StringRun>| {
        if let Some((start, text, chars)) = run.take()
            && chars >= min_len
            && out.len() < cap
        {
            out.push(StringRun {
                offset: base.saturating_add((align + start * step) as u64),
                utf16,
                cut: chars > MAX_STRING_CHARS,
                text,
            });
        }
    };
    for (idx, unit) in data.chunks_exact(step).enumerate() {
        let ch = match (unit.first(), unit.get(1)) {
            (Some(&b), None) if printable(b) => Some(b as char),
            (Some(&b), Some(&0)) if printable(b) => Some(b as char),
            _ => None,
        };
        match ch {
            Some(c) => {
                let r = run.get_or_insert((idx, String::new(), 0));
                if r.2 < MAX_STRING_CHARS {
                    r.1.push(c);
                }
                r.2 = r.2.saturating_add(1);
            }
            None => flush(&mut run, out),
        }
    }
    flush(&mut run, out);
}

/// Find ASCII and UTF-16 LE strings of at least `min_len` characters
/// (clamped to 2..=64) in `bytes`, which starts at `base`. Runs are added to
/// `out` in offset order, at most `cap` in all. Returns true when runs were
/// left out at the cap.
pub fn strings_in(
    bytes: &[u8],
    base: u64,
    min_len: usize,
    out: &mut Vec<StringRun>,
    cap: usize,
) -> bool {
    let min_len = min_len.clamp(2, 64);
    // Each pass collects one past the room left, so the lowest offsets of
    // all three survive the cut and a dropped run is known.
    let room = cap.saturating_sub(out.len());
    let limit = room.saturating_add(1);
    let mut found = Vec::new();
    scan_runs(bytes, base, 0, false, min_len, &mut found, limit);
    scan_runs(
        bytes,
        base,
        0,
        true,
        min_len,
        &mut found,
        limit.saturating_mul(2),
    );
    scan_runs(
        bytes,
        base,
        1,
        true,
        min_len,
        &mut found,
        limit.saturating_mul(3),
    );
    found.sort_by_key(|r| (r.offset, r.utf16));
    let cut = found.len() > room;
    found.truncate(room);
    out.append(&mut found);
    cut
}

/// The most differing ranges one comparison keeps.
pub const MAX_DIFF_RANGES: usize = 10_000;

/// Where two byte strings differ, position by position.
#[derive(Clone, PartialEq, Eq)]
pub struct ByteDiff {
    /// Differing runs as `(offset, len)` over the common length.
    pub ranges: Vec<(u64, u64)>,
    pub len_a: u64,
    pub len_b: u64,
    /// More ranges were left out at `max_ranges`.
    pub more: bool,
}

impl fmt::Debug for ByteDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ByteDiff(ranges: {}, len_a: {}, len_b: {}, more: {})",
            self.ranges.len(),
            self.len_a,
            self.len_b,
            self.more
        )
    }
}

pub fn byte_diff(a: &[u8], b: &[u8], max_ranges: usize) -> ByteDiff {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut more = false;
    let mut open: Option<(u64, u64)> = None;
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        if x != y {
            match open.as_mut() {
                Some(r) => r.1 += 1,
                None => {
                    if ranges.len() >= max_ranges {
                        more = true;
                        break;
                    }
                    open = Some((i as u64, 1));
                }
            }
        } else if let Some(r) = open.take() {
            ranges.push(r);
        }
    }
    if let Some(r) = open.take() {
        ranges.push(r);
    }
    ByteDiff {
        ranges,
        len_a: a.len() as u64,
        len_b: b.len() as u64,
        more,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn bytes_of(seed: &mut u64, n: usize) -> Vec<u8> {
        (0..n).map(|_| (rng(seed) & 0xff) as u8).collect()
    }

    #[test]
    fn needle_wildcards() {
        let n = HexNeedle::Bytes(vec![Some(0xde), None, Some(0xef)]);
        let (hits, more) = find_in(&[0xde, 0xad, 0xef, 0xde, 0x00, 0xef], &n, 10);
        assert_eq!(hits, vec![0, 3]);
        assert!(!more);
    }

    #[test]
    fn needle_across_chunks() {
        let n = HexNeedle::Bytes(vec![Some(1), Some(2), Some(3)]);
        let mut scan = NeedleScan::new(&n);
        let mut out = Vec::new();
        scan.feed(0, &[9, 1, 2], &mut out, 10);
        scan.feed(3, &[3], &mut out, 10);
        scan.feed(4, &[9, 9], &mut out, 10);
        assert_eq!(out, vec![1]);
    }

    #[test]
    fn utf16le_needle() {
        let n = HexNeedle::Utf16le("hi".into());
        let (hits, _) = find_in(&[0, b'h', 0, b'i', 0, 7], &n, 10);
        assert_eq!(hits, vec![1]);
        let (hits, _) = find_in(b"xhix", &HexNeedle::Utf8("hi".into()), 10);
        assert_eq!(hits, vec![1]);
    }

    #[test]
    fn hits_capped() {
        let n = HexNeedle::Bytes(vec![Some(0)]);
        let (hits, more) = find_in(&[0; 10], &n, 3);
        assert_eq!(hits, vec![0, 1, 2]);
        assert!(more);
        let (hits, more) = find_in(&[0; 3], &n, 3);
        assert_eq!(hits.len(), 3);
        assert!(!more);
    }

    #[test]
    fn needle_over_256_matches_nothing_and_is_named() {
        let long = HexNeedle::Utf8("a".repeat(257));
        assert_eq!(
            needle_problem(&long),
            Some("A search pattern can be at most 256 bytes")
        );
        let (hits, more) = find_in(&[b'a'; 600], &long, 10);
        assert!(hits.is_empty() && !more);
        let mut scan = NeedleScan::new(&long);
        let mut out = Vec::new();
        scan.feed(0, &[b'a'; 600], &mut out, 10);
        assert!(out.is_empty());
        let bytes = HexNeedle::Bytes(vec![Some(1); 257]);
        assert!(needle_problem(&bytes).is_some());
        let utf16 = HexNeedle::Utf16le("a".repeat(129));
        assert!(needle_problem(&utf16).is_some());
        assert!(needle_problem(&HexNeedle::Bytes(Vec::new())).is_some());
        assert!(needle_problem(&HexNeedle::Utf8(String::new())).is_some());
        let ok = HexNeedle::Utf8("a".repeat(256));
        assert_eq!(needle_problem(&ok), None);
        assert_eq!(find_in(&[b'a'; 256], &ok, 10).0, vec![0]);
    }

    fn row<'a>(i: &'a Inspected, name: &str) -> &'a str {
        i.rows
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or("missing")
    }

    #[test]
    fn inspect_values() {
        let i = inspect(&[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(row(&i, "uint32 LE"), "1");
        assert_eq!(row(&i, "uint32 BE"), "16777216");
        assert_eq!(row(&i, "uint64 LE"), "1");
        let t = inspect(&[0, 0, 0, 0]);
        assert_eq!(row(&t, "Unix time (s)"), "1970-01-01 00:00:00 UTC");
        let ms = inspect(&[0xe8, 0x03, 0, 0, 0, 0, 0, 0]);
        assert_eq!(row(&ms, "Unix time (ms)"), "1970-01-01 00:00:01 UTC");
        let huge = inspect(&[0, 0, 0, 0, 0, 0, 0, 0x7f]);
        assert_eq!(row(&huge, "Unix time (ms)"), DASH);
    }

    #[test]
    fn inspect_short_tail_shows_dash() {
        let i = inspect(&[1, 2, 3]);
        assert_eq!(row(&i, "uint16 LE"), "513");
        assert_eq!(row(&i, "uint32 LE"), DASH);
        assert_eq!(row(&i, "float64 BE"), DASH);
        assert_eq!(row(&i, "Unix time (s)"), DASH);
        let e = inspect(&[]);
        assert!(e.rows.iter().all(|(_, v)| v == DASH));
    }

    #[test]
    fn copy_forms() {
        let b = [0xde, 0xad];
        assert_eq!(copy_as(&b, CopyForm::Hex).unwrap(), "de ad");
        assert_eq!(copy_as(&b, CopyForm::Base64).unwrap(), "3q0=");
        assert_eq!(copy_as(&b, CopyForm::CArray).unwrap(), "{ 0xde, 0xad }");
        assert_eq!(copy_as(&b, CopyForm::PythonBytes).unwrap(), "b'\\xde\\xad'");
        assert_eq!(copy_as(&[], CopyForm::CArray).unwrap(), "{ }");
    }

    #[test]
    fn copy_over_1_mib_refused() {
        let big = vec![0u8; MAX_COPY + 1];
        assert_eq!(copy_as(&big, CopyForm::Hex), Err(CopyTooLarge));
        assert!(copy_as(&big[..MAX_COPY], CopyForm::Base64).is_ok());
    }

    #[test]
    fn strings_ascii_and_utf16() {
        let mut out = Vec::new();
        strings_in(b"\0hello\0", 0, 4, &mut out, 100);
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].offset, out[0].text.as_str(), out[0].utf16),
            (1, "hello", false)
        );
        let mut out = Vec::new();
        strings_in(b"h\0i\0!\0!\0", 10, 4, &mut out, 100);
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].offset, out[0].text.as_str(), out[0].utf16),
            (10, "hi!!", true)
        );
    }

    #[test]
    fn strings_capped_and_cut() {
        let mut out = Vec::new();
        strings_in(b"aaaa\0bbbb\0cccc\0dddd", 0, 4, &mut out, 2);
        assert_eq!(out.len(), 2);
        let long = vec![b'z'; 1000];
        let mut out = Vec::new();
        strings_in(&long, 0, 4, &mut out, 10);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text.len(), MAX_STRING_CHARS);
        assert!(out[0].cut);
        let mut out = Vec::new();
        strings_in(b"abcd", 0, 4, &mut out, 10);
        assert!(!out[0].cut);
    }

    #[test]
    fn strings_cut_is_reported() {
        let mut out = Vec::new();
        assert!(strings_in(b"aaaa\0bbbb\0cccc", 0, 4, &mut out, 2));
        assert_eq!(out.len(), 2);
        let mut out = Vec::new();
        assert!(!strings_in(b"aaaa\0bbbb", 0, 4, &mut out, 2));
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn strings_cap_keeps_lowest_offsets_across_ascii_and_utf16() {
        // A UTF-16 run at 0, then ASCII runs after it.
        let mut data = b"h\0e\0l\0l\0o\0\xff".to_vec();
        data.extend_from_slice(b"aaaa\0bbbb\0cccc");
        let mut out = Vec::new();
        assert!(strings_in(&data, 0, 4, &mut out, 2));
        let got: Vec<(u64, bool)> = out.iter().map(|r| (r.offset, r.utf16)).collect();
        assert_eq!(got, vec![(0, true), (11, false)]);
    }

    #[test]
    fn byte_diff_ranges() {
        let d = byte_diff(b"abcd", b"abXdY", 10);
        assert_eq!(d.ranges, vec![(2, 1)]);
        assert_eq!((d.len_a, d.len_b, d.more), (4, 5, false));
        let d = byte_diff(b"aXbXc", b"aYbYc", 1);
        assert_eq!(d.ranges, vec![(1, 1)]);
        assert!(d.more);
        let d = byte_diff(b"XXab", b"YYab", 5);
        assert_eq!(d.ranges, vec![(0, 2)]);
    }

    #[test]
    fn random_inputs_never_panic() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..300 {
            let n = (rng(&mut seed) % 300) as usize;
            let a = bytes_of(&mut seed, n);
            let b = bytes_of(&mut seed, n / 2);
            let _ = inspect(&a);
            let _ = byte_diff(&a, &b, 5);
            let mut out = Vec::new();
            strings_in(&a, 7, (rng(&mut seed) % 100) as usize, &mut out, 20);
            for form in [
                CopyForm::Hex,
                CopyForm::Base64,
                CopyForm::CArray,
                CopyForm::PythonBytes,
            ] {
                let _ = copy_as(&a, form);
            }
            let needle = HexNeedle::Bytes(
                b.iter()
                    .map(|x| if x % 3 == 0 { None } else { Some(*x) })
                    .collect(),
            );
            let mut scan = NeedleScan::new(&needle);
            let mut hits = Vec::new();
            let mut off = 0u64;
            for chunk in a.chunks(1 + (rng(&mut seed) % 17) as usize) {
                scan.feed(off, chunk, &mut hits, 50);
                off += chunk.len() as u64;
            }
            let _ = find_in(&a, &needle, 5);
            let _ = find_in(
                &a,
                &HexNeedle::Utf16le(String::from_utf8_lossy(&b).into()),
                5,
            );
        }
    }
}
