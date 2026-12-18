//! The viewer's text codec: bytes to editable text and back, without loss.
//!
//! A file opens as text only when it decodes losslessly (UTF-8 with or
//! without a BOM, UTF-16 with a BOM; Latin-1 only when the user picks it).
//! A save without edits writes the original bytes: the BOM, the line endings
//! and the encoding are kept. Device bytes are hostile input: no indexing,
//! no clock, no panic.
#![deny(clippy::indexing_slicing)]

use std::fmt;

/// How a file's bytes spell its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
    Latin1,
}

/// A file's line breaks. `CrLf`: every break is CRLF (edited as LF, written
/// back as CRLF). `Mixed`: left exactly as they are, no conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    Lf,
    CrLf,
    Mixed,
    None,
}

/// Decoded text with what is needed to write it back. `Debug` shows the
/// length only.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedText {
    /// The text as edited: `CrLf` files hold plain `\n` here.
    pub text: String,
    pub encoding: TextEncoding,
    pub ending: LineEnding,
}

impl fmt::Debug for DecodedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedText")
            .field("len", &self.text.len())
            .field("encoding", &self.encoding)
            .field("ending", &self.ending)
            .finish()
    }
}

/// Why text can't be written in its encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// The character at this byte offset of the text is above U+00FF.
    NotLatin1 { at: usize },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLatin1 { at } => {
                write!(f, "The character at byte {at} can't be written as Latin-1.")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

/// `bytes` as editable text, or `None` when that would lose something:
/// invalid UTF-8, UTF-16 without a BOM, an odd UTF-16 length or an unpaired
/// surrogate.
pub fn decode_text(bytes: &[u8]) -> Option<DecodedText> {
    let (encoding, text) = if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        (
            TextEncoding::Utf8Bom,
            std::str::from_utf8(rest).ok()?.to_owned(),
        )
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (TextEncoding::Utf16LeBom, decode_utf16(rest, false)?)
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (TextEncoding::Utf16BeBom, decode_utf16(rest, true)?)
    } else {
        (
            TextEncoding::Utf8,
            std::str::from_utf8(bytes).ok()?.to_owned(),
        )
    };
    Some(split_endings(text, encoding))
}

/// `bytes` as Latin-1: every byte is the character of the same number.
pub fn decode_latin1(bytes: &[u8]) -> DecodedText {
    let text: String = bytes.iter().map(|&b| char::from(b)).collect();
    split_endings(text, TextEncoding::Latin1)
}

/// `text` written back in `encoding` with `ending`'s breaks.
pub fn encode_text(
    text: &str,
    encoding: TextEncoding,
    ending: LineEnding,
) -> Result<Vec<u8>, EncodeError> {
    let crlf = ending == LineEnding::CrLf;
    let joined: std::borrow::Cow<'_, str> = if crlf && text.contains('\n') {
        text.replace('\n', "\r\n").into()
    } else {
        text.into()
    };
    let s: &str = &joined;
    Ok(match encoding {
        TextEncoding::Utf8 => s.as_bytes().to_vec(),
        TextEncoding::Utf8Bom => {
            let mut out = vec![0xEF, 0xBB, 0xBF];
            out.extend_from_slice(s.as_bytes());
            out
        }
        TextEncoding::Utf16LeBom => {
            let mut out = vec![0xFF, 0xFE];
            for u in s.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16BeBom => {
            let mut out = vec![0xFE, 0xFF];
            for u in s.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
        TextEncoding::Latin1 => {
            let mut out = Vec::with_capacity(s.len());
            for (at, c) in s.char_indices() {
                let b = u8::try_from(u32::from(c)).map_err(|_| EncodeError::NotLatin1 {
                    // The offset is in the text as given, not the CRLF form.
                    at: if crlf { original_offset(text, at) } else { at },
                })?;
                out.push(b);
            }
            out
        }
    })
}

/// The offset in `text` of the character at `joined_at` of its CRLF form.
fn original_offset(text: &str, joined_at: usize) -> usize {
    let mut joined = 0usize;
    for (at, c) in text.char_indices() {
        if joined >= joined_at {
            return at;
        }
        joined += c.len_utf8() + usize::from(c == '\n');
    }
    text.len()
}

fn decode_utf16(rest: &[u8], big: bool) -> Option<String> {
    if !rest.len().is_multiple_of(2) {
        return None;
    }
    let units = rest.as_chunks::<2>().0.iter().map(|&p| {
        if big {
            u16::from_be_bytes(p)
        } else {
            u16::from_le_bytes(p)
        }
    });
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

fn split_endings(text: String, encoding: TextEncoding) -> DecodedText {
    let (mut lf, mut crlf, mut cr) = (0usize, 0usize, 0usize);
    let mut prev_cr = false;
    for b in text.bytes() {
        match b {
            b'\n' if prev_cr => {
                crlf += 1;
                cr = cr.saturating_sub(1);
            }
            b'\n' => lf += 1,
            b'\r' => cr += 1,
            _ => {}
        }
        prev_cr = b == b'\r';
    }
    let ending = match (lf, crlf, cr) {
        (0, 0, 0) => LineEnding::None,
        (_, 0, 0) => LineEnding::Lf,
        (0, _, 0) => LineEnding::CrLf,
        _ => LineEnding::Mixed,
    };
    let text = if ending == LineEnding::CrLf {
        text.replace("\r\n", "\n")
    } else {
        text
    };
    DecodedText {
        text,
        encoding,
        ending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bodies() -> Vec<&'static str> {
        vec!["a\nb\n", "a\r\nb\r\n", "a\nb\r\nc\r", "abc", ""]
    }

    fn forms(body: &str) -> Vec<Vec<u8>> {
        let latin: Vec<u8> = body.chars().map(|c| c as u8).collect();
        let mut le = vec![0xFF, 0xFE];
        let mut be = vec![0xFE, 0xFF];
        for u in body.encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
            be.extend_from_slice(&u.to_be_bytes());
        }
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(body.as_bytes());
        vec![body.as_bytes().to_vec(), bom, le, be, latin]
    }

    #[test]
    fn no_edit_roundtrip_is_identical_for_every_form() {
        for body in bodies() {
            for (i, bytes) in forms(body).iter().enumerate() {
                let d = if i == 4 {
                    decode_latin1(bytes)
                } else {
                    decode_text(bytes).expect("decodes")
                };
                let back = encode_text(&d.text, d.encoding, d.ending).expect("encodes");
                assert_eq!(&back, bytes, "form {i} of {body:?}");
            }
        }
        let d = decode_text("é€\n".as_bytes()).unwrap();
        assert_eq!(
            encode_text(&d.text, d.encoding, d.ending).unwrap(),
            "é€\n".as_bytes()
        );
    }

    #[test]
    fn detects_encodings_and_endings() {
        let d = decode_text(b"a\nb").unwrap();
        assert_eq!((d.encoding, d.ending), (TextEncoding::Utf8, LineEnding::Lf));
        let d = decode_text(&[0xEF, 0xBB, 0xBF, b'a']).unwrap();
        assert_eq!(
            (d.encoding, d.ending),
            (TextEncoding::Utf8Bom, LineEnding::None)
        );
        let d = decode_text(&[0xFF, 0xFE, b'a', 0]).unwrap();
        assert_eq!(d.encoding, TextEncoding::Utf16LeBom);
        let d = decode_text(&[0xFE, 0xFF, 0, b'a']).unwrap();
        assert_eq!(d.encoding, TextEncoding::Utf16BeBom);
    }

    #[test]
    fn crlf_edits_as_lf_and_saves_as_crlf() {
        let d = decode_text(b"a\r\nb\r\n").unwrap();
        assert_eq!(d.text, "a\nb\n");
        assert_eq!(d.ending, LineEnding::CrLf);
        assert_eq!(
            encode_text(&d.text, d.encoding, d.ending).unwrap(),
            b"a\r\nb\r\n"
        );
    }

    #[test]
    fn lone_cr_is_mixed() {
        assert_eq!(decode_text(b"a\rb").unwrap().ending, LineEnding::Mixed);
        assert_eq!(decode_text(b"a\r\nb\n").unwrap().ending, LineEnding::Mixed);
        assert_eq!(decode_text(b"a\r\nb\r").unwrap().text, "a\r\nb\r");
    }

    #[test]
    fn invalid_utf8_is_not_text() {
        assert_eq!(decode_text(&[0x61, 0xFF, 0x62]), None);
        assert_eq!(decode_text(&[0xEF, 0xBB, 0xBF, 0xC3]), None);
    }

    #[test]
    fn utf16_without_bom_is_not_text() {
        // Non-ASCII UTF-16 without a BOM is not valid UTF-8.
        assert_eq!(decode_text(&[0x00, 0xE9, 0x20, 0xAC]), None);
        assert_eq!(decode_text(&[0xE9, 0x00, 0xAC, 0x20]), None);
    }

    #[test]
    fn odd_utf16_length_is_not_text() {
        assert_eq!(decode_text(&[0xFF, 0xFE, b'a', 0, b'b']), None);
        // An unpaired surrogate is a loss too.
        assert_eq!(decode_text(&[0xFF, 0xFE, 0x00, 0xD8]), None);
    }

    #[test]
    fn latin1_refuses_euro_sign() {
        assert_eq!(
            encode_text("a€", TextEncoding::Latin1, LineEnding::Lf),
            Err(EncodeError::NotLatin1 { at: 1 })
        );
        assert_eq!(
            encode_text("a\n€", TextEncoding::Latin1, LineEnding::CrLf),
            Err(EncodeError::NotLatin1 { at: 2 })
        );
    }

    #[test]
    fn debug_shows_lengths_only() {
        let d = decode_text(b"secret-token").unwrap();
        let s = format!("{d:?}");
        assert!(!s.contains("secret"));
        assert!(s.contains("12"));
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut x: u64 = 0x1234_5678_9abc_def0;
        let mut next = || {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            x >> 33
        };
        for _ in 0..2000 {
            let len = next() % 40;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            // Seed some BOMs so the UTF-16 paths run.
            match next() % 4 {
                0 => bytes.splice(0..0, [0xFF, 0xFE]).for_each(drop),
                1 => bytes.splice(0..0, [0xFE, 0xFF]).for_each(drop),
                2 => bytes.splice(0..0, [0xEF, 0xBB, 0xBF]).for_each(drop),
                _ => {}
            }
            if let Some(d) = decode_text(&bytes) {
                let _ = encode_text(&d.text, d.encoding, d.ending);
            }
            let l = decode_latin1(&bytes);
            let _ = encode_text(&l.text, l.encoding, l.ending);
        }
    }
}
