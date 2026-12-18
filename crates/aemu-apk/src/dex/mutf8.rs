//! MUTF-8 (the DEX string encoding), decoded by hand: NUL is `C0 80`,
//! characters past U+FFFF are two 3-byte surrogates, and the string ends at
//! a 0 byte. Anything else (a stray continuation byte, a 4-byte form, a lead
//! byte without its continuations, a lone surrogate) becomes U+FFFD, one per
//! byte or unit, and decoding goes on.

const REPLACEMENT: u16 = 0xFFFD;

/// One decoded string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoded {
    pub text: String,
    /// Bytes looked at, the closing 0 included.
    pub scanned: usize,
    /// Whether the string was cut at the unit limit.
    pub cut: bool,
}

/// Decodes `bytes` up to the first 0 byte (or their end), keeping at most
/// `max_units` UTF-16 units; a surrogate pair split by the cut ends in
/// U+FFFD. At most about `3 * max_units` bytes are looked at.
pub(crate) fn decode_mutf8(bytes: &[u8], max_units: usize) -> Decoded {
    let mut units: Vec<u16> = Vec::new();
    let mut i = 0usize;
    let mut cut = false;
    while let Some(&b0) = bytes.get(i) {
        if b0 == 0 {
            i += 1;
            break;
        }
        if units.len() >= max_units {
            cut = true;
            break;
        }
        let cont = |k: usize| {
            i.checked_add(k)
                .and_then(|at| bytes.get(at))
                .copied()
                .filter(|b| b & 0xC0 == 0x80)
                .map(|b| u16::from(b & 0x3F))
        };
        let (unit, len) = match b0 {
            0x01..=0x7F => (u16::from(b0), 1),
            0xC0..=0xDF => match cont(1) {
                Some(b1) => ((u16::from(b0 & 0x1F) << 6) | b1, 2),
                None => (REPLACEMENT, 1),
            },
            0xE0..=0xEF => match (cont(1), cont(2)) {
                (Some(b1), Some(b2)) => ((u16::from(b0 & 0x0F) << 12) | (b1 << 6) | b2, 3),
                _ => (REPLACEMENT, 1),
            },
            _ => (REPLACEMENT, 1),
        };
        units.push(unit);
        i = i.saturating_add(len);
    }
    let text = char::decode_utf16(units)
        .map(|c| c.unwrap_or('\u{FFFD}'))
        .collect();
    Decoded {
        text,
        scanned: i,
        cut,
    }
}
