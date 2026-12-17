//! The string pool chunk (`ResStringPool_header` in AOSP `ResourceTypes.h`):
//! UTF-8 or UTF-16 strings addressed by index. Styles are ignored.

use std::collections::HashMap;

use crate::bytes::Reader;
use crate::{ApkError, MAX_STRING_CHARS, MAX_STRINGS};

pub(crate) const UTF8_FLAG: u32 = 1 << 8;

const PART: &str = "string pool";
/// `ResStringPool_header`: chunk header (8) + five `u32`s.
const HEADER_SIZE: usize = 28;
/// Most bytes one cut UTF-8 string keeps before decoding (4 per character).
const MAX_STRING_BYTES: usize = MAX_STRING_CHARS * 4;

/// The decoded strings of one pool. Indexes that share an offset share one
/// decoded string, and the decoded text is capped at a small multiple of the
/// chunk size, so overlapping offsets can't multiply memory.
#[derive(Debug, Default)]
pub(crate) struct StringPool {
    strings: Vec<String>,
    /// Index -> slot in `strings`.
    index: Vec<u32>,
}

impl StringPool {
    /// Parses a whole string pool chunk, header included. `Malformed`
    /// offsets are positions in `chunk`.
    pub(crate) fn parse(chunk: &[u8]) -> Result<StringPool, ApkError> {
        let mut r = Reader::new(chunk, PART);
        let _kind = r.u16()?;
        let header = usize::from(r.u16()?);
        let size = r.u32()? as usize;
        if header < HEADER_SIZE || size < header {
            return Err(r.err(0));
        }
        let chunk = chunk.get(..size).ok_or(r.err(4))?;
        let mut r = Reader::new(chunk, PART).at(8)?;
        let count = r.u32()? as usize;
        let _styles = r.u32()?;
        let flags = r.u32()?;
        let strings_start = r.u32()? as usize;
        if count > MAX_STRINGS {
            return Err(ApkError::TooLarge("strings"));
        }
        let mut offsets = r.at(header)?;
        if count.saturating_mul(4) > offsets.remaining() {
            return Err(offsets.err(header));
        }
        if count > 0 && strings_start > size {
            return Err(r.err(20));
        }
        let utf8 = flags & UTF8_FLAG != 0;
        // Decoded text never needs more than 3 bytes per source byte (UTF-16
        // unit or replaced UTF-8 byte); 4x leaves room and still bounds it.
        let budget = size.saturating_mul(4).saturating_add(MAX_STRING_BYTES);
        let mut used = 0usize;
        let mut slots: HashMap<u32, u32> = HashMap::with_capacity(count);
        let mut pool = StringPool {
            strings: Vec::new(),
            index: Vec::with_capacity(count),
        };
        let data = Reader::new(chunk, PART);
        for _ in 0..count {
            let off = offsets.u32()?;
            if let Some(slot) = slots.get(&off) {
                pool.index.push(*slot);
                continue;
            }
            let at = strings_start
                .checked_add(off as usize)
                .ok_or(data.err(strings_start))?;
            let mut s = data.at(at)?;
            let text = if utf8 {
                decode_utf8(&mut s)?
            } else {
                decode_utf16(&mut s)?
            };
            used = used.saturating_add(text.len());
            if used > budget {
                return Err(ApkError::TooLarge("string pool text"));
            }
            let slot =
                u32::try_from(pool.strings.len()).map_err(|_| ApkError::TooLarge("strings"))?;
            pool.strings.push(text);
            slots.insert(off, slot);
            pool.index.push(slot);
        }
        Ok(pool)
    }

    pub(crate) fn get(&self, i: u32) -> Option<&str> {
        let slot = *self.index.get(i as usize)?;
        self.strings.get(slot as usize).map(String::as_str)
    }
}

/// UTF-16: a length in units (one `u16`, or two when the high bit is set),
/// then the units. The whole string must fit; only the first
/// `MAX_STRING_CHARS` units are decoded.
fn decode_utf16(r: &mut Reader<'_>) -> Result<String, ApkError> {
    let start = r.pos();
    let first = r.u16()?;
    let units = if first & 0x8000 != 0 {
        (usize::from(first & 0x7FFF) << 16) | usize::from(r.u16()?)
    } else {
        usize::from(first)
    };
    if units.saturating_mul(2) > r.remaining() {
        return Err(r.err(start));
    }
    let keep = units.min(MAX_STRING_CHARS);
    let bytes = r.slice(keep * 2)?;
    let (pairs, _) = bytes.as_chunks::<2>();
    let text = char::decode_utf16(pairs.iter().map(|p| u16::from_le_bytes(*p)))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    Ok(text)
}

/// UTF-8: the length in UTF-16 units, then in bytes (each one byte, or two
/// when the high bit is set), then the bytes. Decoded lossily and cut to
/// `MAX_STRING_CHARS` characters.
fn decode_utf8(r: &mut Reader<'_>) -> Result<String, ApkError> {
    let start = r.pos();
    let _units = len8(r)?;
    let len = len8(r)?;
    if len > r.remaining() {
        return Err(r.err(start));
    }
    let bytes = r.slice(len.min(MAX_STRING_BYTES))?;
    let text = String::from_utf8_lossy(bytes);
    Ok(match text.char_indices().nth(MAX_STRING_CHARS) {
        Some((cut, _)) => text.get(..cut).unwrap_or_default().to_string(),
        None => text.into_owned(),
    })
}

fn len8(r: &mut Reader<'_>) -> Result<usize, ApkError> {
    let first = r.u8()?;
    if first & 0x80 != 0 {
        Ok((usize::from(first & 0x7F) << 8) | usize::from(r.u8()?))
    } else {
        Ok(usize::from(first))
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::MAX_STRING_CHARS;
    use crate::testxml::pool_chunk;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|t| t.to_string()).collect()
    }

    #[test]
    fn utf8_and_utf16_pools_parse() {
        let long = "x".repeat(300);
        let list = strings(&["", "manifest", "åäö ✓ 𝄞", &long]);
        for utf8 in [true, false] {
            let pool = StringPool::parse(&pool_chunk(&list, utf8)).unwrap();
            for (i, t) in list.iter().enumerate() {
                assert_eq!(pool.get(i as u32), Some(t.as_str()), "utf8={utf8} i={i}");
            }
            assert_eq!(pool.get(4), None);
            assert_eq!(pool.get(u32::MAX), None);
        }
    }

    #[test]
    fn long_strings_are_cut_and_bad_bytes_replaced() {
        // Only UTF-16 lengths reach past the cap (UTF-8 lengths stop at 0x7FFF).
        let long = "y".repeat(MAX_STRING_CHARS + 10);
        let pool = StringPool::parse(&pool_chunk(&strings(&[&long]), false)).unwrap();
        assert_eq!(pool.get(0).unwrap().chars().count(), MAX_STRING_CHARS);
        let long8 = "y".repeat(0x7FFF);
        let pool = StringPool::parse(&pool_chunk(&strings(&[&long8]), true)).unwrap();
        assert_eq!(pool.get(0).map(str::len), Some(0x7FFF));
        // An invalid UTF-8 byte in a UTF-8 pool decodes to U+FFFD.
        let mut chunk = pool_chunk(&strings(&["abc"]), true);
        let pos = chunk.windows(3).position(|w| w == b"abc").unwrap();
        chunk[pos + 1] = 0xFF;
        let pool = StringPool::parse(&chunk).unwrap();
        assert_eq!(pool.get(0), Some("a\u{FFFD}c"));
    }

    #[test]
    fn string_offset_past_end_is_malformed() {
        let mut chunk = pool_chunk(&strings(&["a", "b"]), false);
        // The second offset (after the 28-byte header and the first offset).
        chunk[32..36].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        assert!(matches!(
            StringPool::parse(&chunk),
            Err(ApkError::Malformed {
                part: "string pool",
                ..
            })
        ));
        // A length that runs past the end.
        let mut chunk = pool_chunk(&strings(&["abc"]), false);
        let data = 28 + 4;
        chunk[data..data + 2].copy_from_slice(&0x7000u16.to_le_bytes());
        assert!(matches!(
            StringPool::parse(&chunk),
            Err(ApkError::Malformed {
                part: "string pool",
                ..
            })
        ));
    }

    #[test]
    fn huge_counts_are_refused_before_allocating() {
        let mut chunk = pool_chunk(&strings(&["a"]), false);
        chunk[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(
            StringPool::parse(&chunk).unwrap_err(),
            ApkError::TooLarge("strings")
        );
        // Under the cap but more offsets than bytes: malformed, not allocated.
        chunk[8..12].copy_from_slice(&400_000u32.to_le_bytes());
        assert!(matches!(
            StringPool::parse(&chunk),
            Err(ApkError::Malformed { .. })
        ));
    }

    #[test]
    fn shared_offsets_do_not_multiply_memory() {
        // Many indexes pointing at one long string are decoded once.
        let long = "z".repeat(60_000);
        let mut chunk = pool_chunk(&strings(&[&long]), false);
        let n = 50_000u32;
        let mut offsets = Vec::new();
        for _ in 0..n {
            offsets.extend_from_slice(&0u32.to_le_bytes());
        }
        let data = chunk.split_off(32);
        let start = 28 + 4 * n as usize;
        chunk[8..12].copy_from_slice(&n.to_le_bytes());
        chunk[20..24].copy_from_slice(&(start as u32).to_le_bytes());
        chunk.truncate(28);
        chunk.extend(offsets);
        chunk.extend(data);
        let size = chunk.len() as u32;
        chunk[4..8].copy_from_slice(&size.to_le_bytes());
        let pool = StringPool::parse(&chunk).unwrap();
        assert_eq!(pool.get(n - 1).map(str::len), Some(60_000));
    }
}
