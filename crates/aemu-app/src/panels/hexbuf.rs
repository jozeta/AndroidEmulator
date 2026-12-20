//! The bytes an editable hex view holds, with our own undo and redo.
//!
//! Every change is one step `(at, old, new)`: overwriting a nibble or a
//! byte, inserting, deleting. At most [`MAX_UNDO_STEPS`] steps holding at
//! most [`MAX_UNDO_BYTES`] are kept, the oldest going first. A change that
//! would make the bytes larger than [`EDIT_CAP`] is refused
//! ([`GROW_REFUSED`]); one that keeps or shrinks the size never is.
//!
//! The bytes are file content: `Debug` shows lengths only.

use aemu_core::EDIT_CAP;
use std::fmt;
use std::ops::Range;

/// The most undo steps kept.
pub const MAX_UNDO_STEPS: usize = 1_000;
/// The most bytes the undo and redo steps hold together.
pub const MAX_UNDO_BYTES: usize = 64 * 1024 * 1024;
/// Why a change that grows the bytes past `EDIT_CAP` was refused.
pub const GROW_REFUSED: &str = "Files over 4 MiB can't grow here";

/// One change: at `at`, `old` was replaced by `new`.
struct HexEdit {
    at: usize,
    old: Vec<u8>,
    new: Vec<u8>,
}

impl HexEdit {
    fn held(&self) -> usize {
        self.old.len() + self.new.len()
    }
}

/// An editable copy of a file's bytes. See the module docs.
pub struct HexBuf {
    bytes: Vec<u8>,
    undo: Vec<HexEdit>,
    redo: Vec<HexEdit>,
    dirty: bool,
    /// The undo depth at which the bytes are as opened (or last saved);
    /// `None` once that state can't be reached by undo or redo.
    clean_at: Option<usize>,
    /// The bytes the steps in `undo` and `redo` hold.
    held: usize,
    /// Counts every change of the bytes (edits, undos and redos).
    version: u64,
}

impl fmt::Debug for HexBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HexBuf(bytes: {}, undo: {}, redo: {}, dirty: {})",
            self.bytes.len(),
            self.undo.len(),
            self.redo.len(),
            self.dirty
        )
    }
}

impl HexBuf {
    pub fn new(bytes: Vec<u8>) -> HexBuf {
        HexBuf {
            bytes,
            undo: Vec::new(),
            redo: Vec::new(),
            dirty: false,
            clean_at: Some(0),
            held: 0,
            version: 0,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Moves on at every change of the bytes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The bytes differ from the ones opened or last marked saved.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// The bytes as they are now were saved.
    pub fn mark_saved(&mut self) {
        self.clean_at = Some(self.undo.len());
        self.dirty = false;
    }

    /// Something other than the bytes as they are now was saved: no undo
    /// depth is clean any more.
    pub fn forget_clean(&mut self) {
        self.clean_at = None;
        self.dirty = true;
    }

    /// Whether the bytes differ from the ones opened or last saved; `None`
    /// when no undo depth holds them, so only a compare can tell.
    pub fn dirty_state(&self) -> Option<bool> {
        self.clean_at.map(|c| c != self.undo.len())
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Sets the high or low nibble of the byte at `at`; at the end it
    /// appends a byte (refused past `EDIT_CAP`).
    pub fn overwrite_nibble(
        &mut self,
        at: usize,
        high: bool,
        nibble: u8,
    ) -> Result<(), &'static str> {
        let nibble = nibble & 0x0f;
        let old = self.bytes.get(at).copied();
        let base = old.unwrap_or(0);
        let byte = if high {
            (base & 0x0f) | (nibble << 4)
        } else {
            (base & 0xf0) | nibble
        };
        self.overwrite_byte(at, byte)
    }

    /// Sets the byte at `at`; at or past the end it appends one (refused
    /// past `EDIT_CAP`).
    pub fn overwrite_byte(&mut self, at: usize, byte: u8) -> Result<(), &'static str> {
        match self.bytes.get(at) {
            Some(&old) if old == byte => Ok(()),
            Some(_) => self.replace(at, 1, &[byte]),
            None => self.replace(self.bytes.len(), 0, &[byte]),
        }
    }

    /// Inserts `bytes` before `at` (at the end past it); refused when the
    /// result would pass `EDIT_CAP`.
    pub fn insert(&mut self, at: usize, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.replace(at.min(self.bytes.len()), 0, bytes)
    }

    /// Deletes `range`, cut to the bytes there are; an empty cut does
    /// nothing.
    pub fn delete(&mut self, range: Range<usize>) {
        let end = range.end.min(self.bytes.len());
        let start = range.start.min(end);
        if start < end {
            // Shrinking is never refused.
            let _ = self.replace(start, end - start, &[]);
        }
    }

    /// Undoes the newest step; the offset it changed, or `None` when there
    /// is nothing to undo.
    pub fn undo(&mut self) -> Option<usize> {
        let edit = self.undo.pop()?;
        self.bytes
            .splice(edit.at..edit.at + edit.new.len(), edit.old.iter().copied());
        let at = edit.at;
        self.redo.push(edit);
        self.update_dirty();
        Some(at)
    }

    /// Redoes the newest undone step; the offset it changed, or `None`.
    pub fn redo(&mut self) -> Option<usize> {
        let edit = self.redo.pop()?;
        self.bytes
            .splice(edit.at..edit.at + edit.old.len(), edit.new.iter().copied());
        let at = edit.at;
        self.undo.push(edit);
        self.update_dirty();
        Some(at)
    }

    /// Replaces `old_len` bytes at `at` (both inside the bytes) with `new`
    /// as one step.
    fn replace(&mut self, at: usize, old_len: usize, new: &[u8]) -> Result<(), &'static str> {
        let len = self.bytes.len() - old_len + new.len();
        if len > EDIT_CAP && len > self.bytes.len() {
            return Err(GROW_REFUSED);
        }
        let old: Vec<u8> = self
            .bytes
            .splice(at..at + old_len, new.iter().copied())
            .collect();
        // What could be redone is gone, and with it a clean state there.
        if self.clean_at.is_some_and(|c| c > self.undo.len()) {
            self.clean_at = None;
        }
        for e in self.redo.drain(..) {
            self.held -= e.held();
        }
        let edit = HexEdit {
            at,
            old,
            new: new.to_vec(),
        };
        self.held += edit.held();
        self.undo.push(edit);
        while self.undo.len() > MAX_UNDO_STEPS
            || (self.held > MAX_UNDO_BYTES && self.undo.len() > 1)
        {
            let oldest = self.undo.remove(0);
            self.held -= oldest.held();
            self.clean_at = self.clean_at.and_then(|c| c.checked_sub(1));
        }
        self.update_dirty();
        Ok(())
    }

    fn update_dirty(&mut self) {
        self.version += 1;
        self.dirty = self.clean_at != Some(self.undo.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After a save that didn't hold the newest edit, no undo depth is
    /// clean: back at the opened bytes is dirty, and the state is unknown
    /// (the viewer compares with the saved bytes) until the next save.
    #[test]
    fn forget_clean_leaves_no_clean_depth() {
        let mut b = HexBuf::new(vec![0x00]);
        b.overwrite_byte(0, 0xa0).unwrap();
        b.overwrite_byte(0, 0xab).unwrap();
        b.forget_clean();
        assert!(b.is_dirty());
        assert_eq!(b.dirty_state(), None);
        b.undo();
        b.undo();
        assert_eq!(b.bytes(), [0x00]);
        assert!(b.is_dirty(), "the opened bytes aren't what was saved");
        assert_eq!(b.dirty_state(), None);
        b.redo();
        b.mark_saved();
        assert_eq!(b.dirty_state(), Some(false));
        assert!(!b.is_dirty());
        b.undo();
        assert_eq!(b.dirty_state(), Some(true));
    }

    #[test]
    fn overwrite_nibbles_then_undo_redo() {
        let mut b = HexBuf::new(vec![0x00]);
        assert!(!b.is_dirty());
        b.overwrite_nibble(0, true, 0xa).unwrap();
        b.overwrite_nibble(0, false, 0xb).unwrap();
        assert_eq!(b.bytes(), &[0xab]);
        assert!(b.is_dirty());
        assert_eq!(b.undo(), Some(0));
        assert_eq!(b.bytes(), &[0xa0]);
        assert_eq!(b.undo(), Some(0));
        assert_eq!(b.bytes(), &[0x00]);
        assert!(!b.is_dirty(), "back where it started");
        assert_eq!(b.undo(), None);
        assert_eq!(b.redo(), Some(0));
        assert_eq!(b.redo(), Some(0));
        assert_eq!(b.bytes(), &[0xab]);
        assert_eq!(b.redo(), None);
        assert!(b.is_dirty());
    }

    #[test]
    fn insert_and_delete_shift_offsets() {
        let mut b = HexBuf::new(b"abcdef".to_vec());
        b.insert(2, b"XY").unwrap();
        assert_eq!(b.bytes(), b"abXYcdef");
        b.delete(1..3);
        assert_eq!(b.bytes(), b"aYcdef");
        b.delete(4..100);
        assert_eq!(b.bytes(), b"aYcd", "a range past the end is cut");
        b.delete(10..12);
        assert_eq!(b.bytes(), b"aYcd", "nothing to delete is no step");
        assert_eq!(b.undo(), Some(4));
        assert_eq!(b.bytes(), b"aYcdef");
        assert_eq!(b.undo(), Some(1));
        assert_eq!(b.bytes(), b"abXYcdef");
        assert_eq!(b.undo(), Some(2));
        assert_eq!(b.bytes(), b"abcdef");
        assert_eq!(b.undo(), None);
        // A new edit after an undo drops what could be redone.
        b.redo();
        b.undo();
        b.insert(6, b"!").unwrap();
        assert_eq!(b.bytes(), b"abcdef!");
        assert_eq!(b.redo(), None);
        // Insert past the end appends.
        b.insert(100, b"?").unwrap();
        assert_eq!(b.bytes(), b"abcdef!?");
    }

    #[test]
    fn growth_past_4_mib_refused_with_note() {
        let mut b = HexBuf::new(vec![0; EDIT_CAP]);
        assert_eq!(b.insert(0, &[1]), Err(GROW_REFUSED));
        assert_eq!(GROW_REFUSED, "Files over 4 MiB can't grow here");
        assert_eq!(b.overwrite_nibble(EDIT_CAP, true, 1), Err(GROW_REFUSED));
        assert_eq!(b.bytes().len(), EDIT_CAP);
        assert!(!b.is_dirty());
        b.overwrite_nibble(EDIT_CAP - 1, true, 1).unwrap();
        assert_eq!(b.bytes().last(), Some(&0x10));
        b.delete(0..1);
        b.insert(0, &[7]).unwrap();
        assert_eq!(b.bytes().len(), EDIT_CAP);
        assert_eq!(b.insert(0, &[7]), Err(GROW_REFUSED));
    }

    #[test]
    fn undo_capped_at_1000() {
        let mut b = HexBuf::new(vec![0]);
        for i in 0..MAX_UNDO_STEPS + 1 {
            b.overwrite_nibble(0, true, 1 + (i % 2) as u8).unwrap();
        }
        let mut undone = 0;
        while b.undo().is_some() {
            undone += 1;
        }
        assert_eq!(undone, 1000);
        assert_eq!(MAX_UNDO_STEPS, 1000);
        assert_eq!(b.bytes(), &[0x10], "the oldest step went first");
        assert!(b.is_dirty(), "the start can't be reached any more");

        // The bytes the steps hold are capped too (64 MiB).
        let half = 2 * 1024 * 1024;
        let mut b = HexBuf::new(Vec::new());
        for _ in 0..17 {
            b.insert(0, &vec![1; half]).unwrap();
            b.delete(0..half);
        }
        let mut undone = 0;
        while b.undo().is_some() {
            undone += 1;
        }
        assert_eq!(undone, MAX_UNDO_BYTES / half);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let mut b = HexBuf::new(b"secret".to_vec());
        b.insert(0, b"token").unwrap();
        let shown = format!("{b:?}");
        assert!(
            !shown.contains("secret") && !shown.contains("token"),
            "{shown}"
        );
    }
}
