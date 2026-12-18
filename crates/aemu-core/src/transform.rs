//! The viewer's decoders: Base64, hex, URL, gzip and zlib.
//!
//! Input is hostile. It is capped at 4 MiB and the output at `MAX_DECODED`;
//! inflate reads in a bounded loop and stops at the cap (`cut`), so a
//! compression bomb costs at most the cap. Errors never carry content.
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

/// The most input bytes a decode takes.
pub const MAX_DECODE_INPUT: usize = 4 * 1024 * 1024;
/// The most output bytes a decode keeps.
pub const MAX_DECODED: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeKind {
    Base64,
    Hex,
    Url,
    Gzip,
    Zlib,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Decoded {
    pub bytes: Vec<u8>,
    /// Inflate stopped at `MAX_DECODED`; more output was left.
    pub cut: bool,
    /// The output as text when it is valid UTF-8.
    pub text: Option<String>,
}

impl fmt::Debug for Decoded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Decoded(bytes: {}, cut: {}, text: {})",
            self.bytes.len(),
            self.cut,
            self.text.as_ref().map_or(0, String::len)
        )
    }
}

fn finish(bytes: Vec<u8>, cut: bool) -> Decoded {
    let text = std::str::from_utf8(&bytes).ok().map(str::to_owned);
    Decoded { bytes, cut, text }
}

fn inflate<R: Read>(mut reader: R) -> Result<Decoded, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    // One byte past the cap tells whether the stream goes on.
    let limit = MAX_DECODED + 1;
    while out.len() < limit {
        let want = buf.len().min(limit - out.len());
        let slice = buf.get_mut(..want).ok_or("Decoding failed.")?;
        match reader.read(slice) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(slice.get(..n).ok_or("Decoding failed.")?),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err("The data is not valid compressed data.".into()),
        }
    }
    let cut = out.len() > MAX_DECODED;
    out.truncate(MAX_DECODED);
    Ok(finish(out, cut))
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn from_hex(input: &[u8]) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !digits.len().is_multiple_of(2) {
        return Err("Hex needs an even number of digits.".into());
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| match (p.first(), p.get(1)) {
            (Some(&h), Some(&l)) => match (hex_value(h), hex_value(l)) {
                (Some(h), Some(l)) => Ok(h << 4 | l),
                _ => Err("The text has a character that is not a hex digit.".to_string()),
            },
            _ => Err("Hex needs an even number of digits.".to_string()),
        })
        .collect()
}

fn from_url(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    let mut it = input.iter().copied();
    while let Some(b) = it.next() {
        if b == b'%' {
            let h = it.next().and_then(hex_value);
            let l = it.next().and_then(hex_value);
            match (h, l) {
                (Some(h), Some(l)) => out.push(h << 4 | l),
                _ => return Err("The text has a broken % escape.".into()),
            }
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

fn from_base64(input: &[u8]) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(v) = engine.decode(&clean) {
            return Ok(v);
        }
    }
    Err("The text is not valid Base64.".into())
}

/// Decode `input`. At most 4 MiB in and `MAX_DECODED` out.
pub fn decode(input: &[u8], kind: DecodeKind) -> Result<Decoded, String> {
    if input.len() > MAX_DECODE_INPUT {
        return Err("The input is over 4 MiB.".into());
    }
    match kind {
        DecodeKind::Gzip => inflate(flate2::read::GzDecoder::new(input)),
        DecodeKind::Zlib => inflate(flate2::read::ZlibDecoder::new(input)),
        DecodeKind::Base64 => from_base64(input).map(|b| finish(b, false)),
        DecodeKind::Hex => from_hex(input).map(|b| finish(b, false)),
        DecodeKind::Url => from_url(input).map(|b| finish(b, false)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use std::io::Write;

    fn text(d: Result<Decoded, String>) -> String {
        d.unwrap().text.unwrap()
    }

    #[test]
    fn decode_each_kind() {
        assert_eq!(text(decode(b"aGk=", DecodeKind::Base64)), "hi");
        assert_eq!(text(decode(b"aGk", DecodeKind::Base64)), "hi");
        assert_eq!(text(decode(b"6869", DecodeKind::Hex)), "hi");
        assert_eq!(text(decode(b"a%20b", DecodeKind::Url)), "a b");
        let mut g = GzEncoder::new(Vec::new(), Compression::default());
        g.write_all(b"hi").unwrap();
        assert_eq!(text(decode(&g.finish().unwrap(), DecodeKind::Gzip)), "hi");
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(b"hi").unwrap();
        let d = decode(&z.finish().unwrap(), DecodeKind::Zlib).unwrap();
        assert_eq!(d.text.as_deref(), Some("hi"));
        assert!(!d.cut);
    }

    #[test]
    fn errors_are_plain() {
        assert!(decode(b"zz", DecodeKind::Hex).is_err());
        assert!(decode(b"abc", DecodeKind::Hex).is_err());
        assert!(decode(b"%4", DecodeKind::Url).is_err());
        assert!(decode(b"!!!", DecodeKind::Base64).is_err());
        assert!(decode(b"nope", DecodeKind::Gzip).is_err());
        assert!(decode(&vec![0; MAX_DECODE_INPUT + 1], DecodeKind::Hex).is_err());
        assert!(decode(b"%ff", DecodeKind::Url).unwrap().text.is_none());
    }

    #[test]
    fn gzip_bomb_stops_at_cap() {
        let mut g = GzEncoder::new(Vec::new(), Compression::best());
        g.write_all(&vec![0u8; 10 * 1024 * 1024]).unwrap();
        let packed = g.finish().unwrap();
        let d = decode(&packed, DecodeKind::Gzip).unwrap();
        assert_eq!(d.bytes.len(), MAX_DECODED);
        assert!(d.cut);
    }

    #[test]
    fn exact_cap_is_not_cut() {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::best());
        z.write_all(&vec![1u8; MAX_DECODED]).unwrap();
        let d = decode(&z.finish().unwrap(), DecodeKind::Zlib).unwrap();
        assert_eq!(d.bytes.len(), MAX_DECODED);
        assert!(!d.cut);
    }

    #[test]
    fn random_inputs_never_panic() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        for _ in 0..300 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let n = (seed % 200) as usize;
            let mut s = seed;
            let data: Vec<u8> = (0..n)
                .map(|_| {
                    s = s
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (s >> 33) as u8
                })
                .collect();
            for k in [
                DecodeKind::Base64,
                DecodeKind::Hex,
                DecodeKind::Url,
                DecodeKind::Gzip,
                DecodeKind::Zlib,
            ] {
                let _ = decode(&data, k);
            }
        }
    }
}
