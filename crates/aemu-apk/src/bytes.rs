//! A bounds-checked little-endian reader over untrusted bytes. Every read
//! returns `Malformed { part, offset }` instead of panicking when the bytes run
//! out; offsets are positions in the reader's slice.

use crate::ApkError;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    part: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8], part: &'static str) -> Reader<'a> {
        Reader { buf, pos: 0, part }
    }

    /// The same bytes, read from `offset` on.
    pub(crate) fn at(&self, offset: usize) -> Result<Reader<'a>, ApkError> {
        if offset > self.buf.len() {
            return Err(self.err(offset));
        }
        Ok(Reader {
            buf: self.buf,
            pos: offset,
            part: self.part,
        })
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// The next `len` bytes.
    pub(crate) fn slice(&mut self, len: usize) -> Result<&'a [u8], ApkError> {
        let end = self.pos.checked_add(len).ok_or(self.err(self.pos))?;
        let out = self.buf.get(self.pos..end).ok_or(self.err(self.pos))?;
        self.pos = end;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, ApkError> {
        let b = self.slice(1)?;
        b.first().copied().ok_or(self.err(self.pos))
    }

    pub(crate) fn u16(&mut self) -> Result<u16, ApkError> {
        let b = self.slice(2)?;
        let a: [u8; 2] = b.try_into().map_err(|_| self.err(self.pos))?;
        Ok(u16::from_le_bytes(a))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, ApkError> {
        let b = self.slice(4)?;
        let a: [u8; 4] = b.try_into().map_err(|_| self.err(self.pos))?;
        Ok(u32::from_le_bytes(a))
    }

    /// An unsigned LEB128 of at most 5 bytes, as ART's checked decoder reads
    /// it: a fifth byte that still has its continuation bit set is
    /// malformed, and bits past the 32nd are dropped.
    pub(crate) fn uleb128(&mut self) -> Result<u32, ApkError> {
        let start = self.pos;
        let mut result = 0u32;
        for i in 0..5u32 {
            let b = self.u8().map_err(|_| self.err(start))?;
            result |= u32::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(self.err(start))
    }

    /// A signed LEB128 of at most 5 bytes, sign-extended from its last
    /// byte.
    pub(crate) fn sleb128(&mut self) -> Result<i32, ApkError> {
        let start = self.pos;
        let mut result = 0u32;
        for i in 0..5u32 {
            let b = self.u8().map_err(|_| self.err(start))?;
            let shift = 7 * i;
            result |= u32::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                if shift + 7 < 32 && b & 0x40 != 0 {
                    result |= u32::MAX << (shift + 7);
                }
                return Ok(result as i32);
            }
        }
        Err(self.err(start))
    }

    /// `uleb128p1`: the value plus one as a ULEB128, so 0 reads as
    /// `u32::MAX` (DEX's "no index").
    pub(crate) fn uleb128p1(&mut self) -> Result<u32, ApkError> {
        Ok(self.uleb128()?.wrapping_sub(1))
    }

    /// A `Malformed` error for this reader's part at `offset`.
    pub(crate) fn err(&self, offset: usize) -> ApkError {
        ApkError::Malformed {
            part: self.part,
            offset: offset as u64,
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_and_stops_at_the_end() {
        let bytes = [1u8, 2, 3, 4, 5, 6, 7];
        let mut r = Reader::new(&bytes, "test");
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 0x0302);
        assert_eq!(r.u32().unwrap(), 0x0706_0504);
        assert_eq!(r.remaining(), 0);
        assert_eq!(
            r.u8(),
            Err(ApkError::Malformed {
                part: "test",
                offset: 7
            })
        );
        assert!(r.at(8).is_err());
        let mut r = r.at(5).unwrap();
        assert!(r.u32().is_err());
        assert_eq!(r.slice(2).unwrap(), &[6, 7]);
        assert!(r.slice(usize::MAX).is_err());
    }
}
