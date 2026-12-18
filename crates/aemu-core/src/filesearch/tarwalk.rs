//! A bounded walk over a tar stream that never writes anything, and the
//! name-header reading it shares with `tools::untar`.
//!
//! Every header field is untrusted: an entry's size is charged to a
//! [`ByteBudget`] before any of its data is read, GNU long-name and PAX
//! records are read only up to [`MAX_EXTENSION`], the entry count is capped,
//! and a cancel is seen between entries and between reads.
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};

/// Longest GNU long-name or PAX header the walk will read.
pub(crate) const MAX_EXTENSION: u64 = 64 * 1024;

/// Bytes read at a time while the walk drains an entry.
const DRAIN_CHUNK: usize = 64 * 1024;

/// What kind of entry the walk hands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    /// A regular file.
    File,
    Dir,
    /// A symbolic or hard link.
    Link,
    /// A device, a pipe, a sparse or contiguous file, or an unknown type.
    Special,
}

/// One entry's header, its name already taken from a GNU long-name or PAX
/// record when there was one. `Debug` shows the name's length only.
pub(crate) struct EntryHead {
    pub name: Vec<u8>,
    pub size: u64,
    pub kind: EntryKind,
}

impl fmt::Debug for EntryHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryHead")
            .field("name_len", &self.name.len())
            .field("size", &self.size)
            .field("kind", &self.kind)
            .finish()
    }
}

/// Why a walk stopped.
#[derive(Debug)]
pub(crate) enum WalkError {
    /// The stream isn't a readable tar (or a name header is malformed).
    Unreadable(String),
    /// The stream ended inside an entry's data.
    Cut,
    /// More entries than the walk allows.
    TooMany,
    /// The next entry's data is more than the budget has left; nothing of it
    /// was read.
    OverBudget {
        kind: EntryKind,
        size: u64,
    },
    Cancelled,
    /// The caller's own stop, with its note.
    Stop(&'static str),
}

/// The entry data a walk may read, charged before reading.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ByteBudget {
    limit: u64,
    charged: u64,
    read: u64,
}

impl ByteBudget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            limit,
            charged: 0,
            read: 0,
        }
    }

    /// Charges `n` bytes; false (and nothing charged) when they don't fit.
    fn take(&mut self, n: u64) -> bool {
        match self.charged.checked_add(n) {
            Some(total) if total <= self.limit => {
                self.charged = total;
                true
            }
            _ => false,
        }
    }

    /// Entry data actually read so far.
    pub(crate) fn read(&self) -> u64 {
        self.read
    }
}

/// What a finished walk saw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WalkStats {
    /// Entries read, name headers included.
    pub entries: u64,
}

/// The data of an extension entry, refused when it is larger than
/// [`MAX_EXTENSION`] before anything is read.
pub(crate) fn read_extension<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Vec<u8>, WalkError> {
    let size = entry.size();
    if size > MAX_EXTENSION {
        return Err(WalkError::Unreadable(
            "a name header in the archive is too large".into(),
        ));
    }
    let mut data = Vec::new();
    let got = entry
        .by_ref()
        .take(size)
        .read_to_end(&mut data)
        .map_err(|e| WalkError::Unreadable(e.to_string()))?;
    if got as u64 != size {
        return Err(WalkError::Unreadable("the archive ends early".into()));
    }
    Ok(data)
}

/// The `path` of a PAX header's records (`<len> <key>=<value>\n`). Records
/// that change the size or describe sparse files are refused: the walk must
/// see exactly the sizes the headers state.
pub(crate) fn pax_path(mut data: &[u8]) -> Result<Option<Vec<u8>>, WalkError> {
    let bad = || WalkError::Unreadable("a PAX header is malformed".into());
    let mut path = None;
    while !data.is_empty() {
        let space = data.iter().position(|b| *b == b' ').ok_or_else(bad)?;
        let len: usize = data
            .get(..space)
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|t| t.parse().ok())
            .ok_or_else(bad)?;
        if len <= space + 1 || len > data.len() {
            return Err(bad());
        }
        let record = data
            .get(space + 1..len)
            .and_then(|r| r.strip_suffix(b"\n"))
            .ok_or_else(bad)?;
        data = data.get(len..).ok_or_else(bad)?;
        let eq = record.iter().position(|b| *b == b'=').ok_or_else(bad)?;
        let (key, value) = record.split_at(eq);
        let value = value.get(1..).unwrap_or_default();
        if key == b"size" || key.starts_with(b"GNU.sparse") {
            return Err(WalkError::Unreadable(
                "a PAX header changes the size".into(),
            ));
        }
        if key == b"path" {
            path = Some(value.to_vec());
        }
    }
    Ok(path)
}

/// Whether an entry of this type only names or describes the next one.
pub(crate) fn is_name_header(kind: tar::EntryType) -> bool {
    kind.is_gnu_longname()
        || kind.is_pax_local_extensions()
        || kind.is_gnu_longlink()
        || kind.is_pax_global_extensions()
}

/// The name the next real entry takes from GNU long-name and PAX records.
#[derive(Default)]
pub(crate) struct PendingName {
    long_name: Option<Vec<u8>>,
    path_record: Option<Vec<u8>>,
}

impl PendingName {
    /// Reads a name header (see [`is_name_header`]): a GNU long name or a PAX
    /// `path` names the next entry; a long link target and global PAX
    /// records are read and dropped.
    pub(crate) fn absorb<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
    ) -> Result<(), WalkError> {
        let kind = entry.header().entry_type();
        let data = read_extension(entry)?;
        if kind.is_gnu_longname() {
            let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
            self.long_name = Some(data.get(..end).unwrap_or_default().to_vec());
        } else if kind.is_pax_local_extensions() {
            self.path_record = pax_path(&data)?;
        }
        Ok(())
    }

    /// The name of `entry`: a PAX path first, then a GNU long name, then the
    /// header's own. Both records are used up.
    pub(crate) fn take_name<R: Read>(&mut self, entry: &tar::Entry<'_, R>) -> Vec<u8> {
        let name = self
            .path_record
            .take()
            .or_else(|| self.long_name.take())
            .unwrap_or_else(|| entry.path_bytes().into_owned());
        self.long_name = None;
        name
    }
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), WalkError> {
    if cancel.load(Ordering::SeqCst) {
        Err(WalkError::Cancelled)
    } else {
        Ok(())
    }
}

fn kind_of(t: tar::EntryType) -> EntryKind {
    if t.is_file() {
        EntryKind::File
    } else if t.is_dir() {
        EntryKind::Dir
    } else if t.is_symlink() || t.is_hard_link() {
        EntryKind::Link
    } else {
        EntryKind::Special
    }
}

/// A reader that counts what it hands on.
struct Counted<'a> {
    inner: &'a mut dyn Read,
    n: u64,
}

impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n = self.n.saturating_add(n as u64);
        Ok(n)
    }
}

/// Reads the rest of an entry, checking `cancel` between reads. Returns the
/// bytes read.
fn drain(r: &mut dyn Read, cancel: &AtomicBool) -> Result<u64, WalkError> {
    let mut buf = vec![0u8; DRAIN_CHUNK];
    let mut total = 0u64;
    loop {
        check_cancel(cancel)?;
        match r.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => total = total.saturating_add(n as u64),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(WalkError::Unreadable(e.to_string())),
        }
    }
}

/// Walks the tar stream `r`, handing each entry that isn't a name header to
/// `f` with a reader over its data (at most `size` bytes). Each entry's size
/// is charged to `budget` before `f` sees it; what `f` leaves unread is read
/// here, and an entry that ends early is [`WalkError::Cut`]. At most
/// `max_entries` entries, name headers included.
pub(crate) fn walk_entries<R: Read>(
    r: R,
    max_entries: u64,
    budget: &mut ByteBudget,
    cancel: &AtomicBool,
    mut f: impl FnMut(EntryHead, &mut dyn Read) -> Result<(), WalkError>,
) -> Result<WalkStats, WalkError> {
    let unreadable = |e: io::Error| WalkError::Unreadable(e.to_string());
    let mut archive = tar::Archive::new(r);
    // Raw entries: the name headers are read here, with a size limit.
    let entries = archive.entries().map_err(unreadable)?.raw(true);
    let mut stats = WalkStats::default();
    let mut names = PendingName::default();
    for entry in entries {
        check_cancel(cancel)?;
        let mut entry = entry.map_err(unreadable)?;
        stats.entries = stats.entries.saturating_add(1);
        if stats.entries > max_entries {
            return Err(WalkError::TooMany);
        }
        let t = entry.header().entry_type();
        let size = entry.size();
        if is_name_header(t) {
            // An oversized one is refused by `absorb` without being read.
            if size <= MAX_EXTENSION && !budget.take(size) {
                return Err(WalkError::OverBudget {
                    kind: EntryKind::Special,
                    size,
                });
            }
            names.absorb(&mut entry)?;
            budget.read = budget.read.saturating_add(size);
            continue;
        }
        let name = names.take_name(&entry);
        let kind = kind_of(t);
        if !budget.take(size) {
            return Err(WalkError::OverBudget { kind, size });
        }
        let mut counted = Counted {
            inner: &mut entry,
            n: 0,
        };
        let outcome = f(EntryHead { name, size, kind }, &mut counted);
        let given = counted.n;
        budget.read = budget.read.saturating_add(given);
        outcome?;
        let rest = drain(&mut entry, cancel)?;
        budget.read = budget.read.saturating_add(rest);
        if given.saturating_add(rest) < size {
            return Err(WalkError::Cut);
        }
    }
    Ok(stats)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn pax_records_are_read_and_checked() {
        assert_eq!(
            pax_path(b"14 path=a/b/c\n").unwrap(),
            Some(b"a/b/c".to_vec())
        );
        assert_eq!(pax_path(b"9 uid=10\n").unwrap(), None);
        for bad in [
            &b"x path=a\n"[..],
            b"99 path=a\n",
            b"3 p",
            b"10 path=ab",
            b"8 pathx\n",
            b"11 size=10\n",
            b"",
        ] {
            if bad.is_empty() {
                assert_eq!(pax_path(bad).unwrap(), None);
            } else {
                assert!(pax_path(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
            }
        }
    }

    #[test]
    fn the_budget_refuses_what_does_not_fit() {
        let mut b = ByteBudget::new(10);
        assert!(b.take(6));
        assert!(!b.take(5));
        assert!(b.take(4));
        assert!(!b.take(u64::MAX));
    }

    #[test]
    fn a_walk_sees_names_kinds_and_sizes() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        let long = format!("top/{}", "n".repeat(150));
        b.append_data(&mut h, &long, &b"abc"[..]).unwrap();
        let tar = b.into_inner().unwrap();
        let mut budget = ByteBudget::new(1 << 20);
        let mut seen = Vec::new();
        let st = walk_entries(
            &tar[..],
            10,
            &mut budget,
            &AtomicBool::new(false),
            |head, _| {
                seen.push((head.name.clone(), head.size, head.kind));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(seen, [(long.into_bytes(), 3, EntryKind::File)]);
        assert_eq!(st.entries, 2);
        assert_eq!(budget.read(), 3 + 155);
    }
}
