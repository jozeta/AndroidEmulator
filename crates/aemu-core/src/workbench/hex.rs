//! The workbench's hex data: pages read from a session file, entries
//! inflated once into the session folder, and the streamed byte and text
//! search.
//!
//! Every file read here is ours (a session copy), but its bytes are hostile:
//! nothing is parsed, and nothing holds more than one page or one search
//! chunk. Inflating is streamed with a cap and a free-space floor, and a
//! half-written entry is removed on every error.
#![deny(clippy::indexing_slicing)]

use super::{MAX_HEX_ENTRY, WorkbenchUpdate};
use crate::hexdata::{HexNeedle, MAX_HEX_HITS, NeedleScan, needle_problem};
use crate::state::uerr;
use crate::tools::{HEX_PAGE, RemoveOnDrop};
use aemu_platform::{MIN_FREE_DISK, create_private_file};
use aemu_sdk::UserError;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// A search reads the file in pieces of this size.
pub(crate) const SEARCH_CHUNK: u64 = 1 << 20;
/// How many bytes are inflated between two looks at the free space.
pub(crate) const FREE_CHECK_EVERY: u64 = 64 << 20;
/// Reads the free space of the volume holding a path.
pub(crate) type FreeSpace<'a> = &'a (dyn Fn(&Path) -> io::Result<u64> + Sync);

fn read_failed(e: &io::Error) -> UserError {
    uerr(
        "Couldn't read the workbench's copy",
        "Close the workbench window and open it again.",
        e.to_string(),
    )
}

/// Page `page` (`HEX_PAGE` bytes from `page × HEX_PAGE`) of the file at
/// `path`, with the file's size. Only the last page may be short; a page
/// past the end, or one the file ends inside of early, is an error, never a
/// short or empty page. An empty file has one empty page 0.
pub(crate) fn read_page(path: &Path, page: u64) -> Result<(Vec<u8>, u64), UserError> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| read_failed(&e))?;
    let total = f.metadata().map_err(|e| read_failed(&e))?.len();
    let past = || {
        uerr(
            "That page is past the end of the file",
            "Go to an offset inside the file.",
            "",
        )
    };
    let start = page.checked_mul(HEX_PAGE).ok_or_else(past)?;
    if start > total || (start == total && total != 0) {
        return Err(past());
    }
    let len = HEX_PAGE.min(total - start);
    let mut buf = vec![0u8; usize::try_from(len).unwrap_or(0)];
    f.seek(SeekFrom::Start(start))
        .map_err(|e| read_failed(&e))?;
    f.read_exact(&mut buf).map_err(|e| read_failed(&e))?;
    Ok((buf, total))
}

pub(crate) fn too_large() -> UserError {
    uerr(
        "The entry is larger than 1 GiB",
        "Pull the app and look at this entry with another tool.",
        "",
    )
}

fn low_disk() -> UserError {
    uerr(
        "Not enough free disk space to unpack the entry",
        "Free some disk space and try again.",
        "",
    )
}

fn free_unknown(e: &io::Error) -> UserError {
    uerr(
        "Couldn't read the free disk space",
        "Nothing was unpacked. Check the disk and try again.",
        e.to_string(),
    )
}

fn stopped() -> UserError {
    super::session::closed()
}

/// Whether `dir`'s volume has `more` bytes free on top of `MIN_FREE_DISK`.
fn check_room(free: FreeSpace<'_>, dir: &Path, more: u64) -> Result<(), UserError> {
    match free(dir) {
        Ok(n) if n >= MIN_FREE_DISK.saturating_add(more) => Ok(()),
        Ok(_) => Err(low_disk()),
        Err(e) => Err(free_unknown(&e)),
    }
}

/// Why a [`Guarded`] writer stopped.
enum Stop {
    LowDisk,
    FreeUnknown(io::Error),
    Cancelled,
}

/// The inflated entry's file: stops at a cancel, and when the free space
/// falls under `MIN_FREE_DISK` (looked at every `check_every` bytes).
struct Guarded<'a, W: Write> {
    out: W,
    dir: &'a Path,
    free: FreeSpace<'a>,
    check_every: u64,
    since: u64,
    cancel: &'a AtomicBool,
    stop: Option<Stop>,
}

impl<W: Write> Write for Guarded<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::SeqCst) {
            self.stop = Some(Stop::Cancelled);
            return Err(io::Error::other("cancelled"));
        }
        self.since = self.since.saturating_add(buf.len() as u64);
        if self.since >= self.check_every {
            self.since = 0;
            match (self.free)(self.dir) {
                Ok(n) if n >= MIN_FREE_DISK => {}
                Ok(_) => {
                    self.stop = Some(Stop::LowDisk);
                    return Err(io::Error::other("low disk"));
                }
                Err(e) => {
                    self.stop = Some(Stop::FreeUnknown(e));
                    return Err(io::Error::other("free space unknown"));
                }
            }
        }
        self.out.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Inflates entry `index` of the APK at `apk` into the new owner-only file
/// `dest`, whose folder must already exist (it is never made here),
/// streamed: refused over
/// `MAX_HEX_ENTRY` (stated) and unless its stated size plus `MIN_FREE_DISK`
/// is free; stopped when the free space falls under `MIN_FREE_DISK` (looked
/// at every `check_every` bytes), at `cancel`, and past the stated size.
/// `dest` is removed on every error. Returns the size. Blocking.
pub(crate) fn inflate_entry(
    apk: &Path,
    index: usize,
    dest: &Path,
    free: FreeSpace<'_>,
    check_every: u64,
    cancel: &AtomicBool,
) -> Result<u64, UserError> {
    let mut apk = aemu_apk::open_apk(apk).map_err(|e| {
        uerr(
            "Couldn't read the workbench's copy",
            "Close the workbench window and open it again.",
            e.to_string(),
        )
    })?;
    let stated = apk
        .entries()
        .get(index)
        .map(|e| e.size)
        .ok_or_else(|| uerr("That entry isn't in this APK", "", ""))?;
    if stated > MAX_HEX_ENTRY {
        return Err(too_large());
    }
    let dir = dest
        .parent()
        .ok_or_else(|| read_failed(&io::Error::other("no folder")))?;
    // The session made `entries/`; it is never made here, so an inflate
    // racing a Close can't bring the removed folder back.
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Err(read_failed(&io::Error::other("not a plain folder"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(stopped()),
        Err(e) => return Err(read_failed(&e)),
    }
    check_room(free, dir, stated)?;
    if cancel.load(Ordering::SeqCst) {
        return Err(stopped());
    }
    let file = create_private_file(dest).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => stopped(),
        _ => read_failed(&e),
    })?;
    // Declared before the writer, so the file is closed before it goes.
    let mut guard = RemoveOnDrop::new(dest);
    let mut w = Guarded {
        out: io::BufWriter::with_capacity(256 << 10, file),
        dir,
        free,
        check_every: check_every.max(1),
        since: 0,
        cancel,
        stop: None,
    };
    let copied = apk.copy_entry_at(index, &mut w, MAX_HEX_ENTRY);
    let flushed = copied.and_then(|n| {
        w.flush()
            .map(|()| n)
            .map_err(|e| aemu_apk::ApkError::Io(e.to_string()))
    });
    let stop = w.stop.take();
    drop(w);
    match (flushed, stop) {
        (Ok(n), _) => {
            guard.disarm();
            Ok(n)
        }
        (Err(_), Some(Stop::LowDisk)) => Err(low_disk()),
        (Err(_), Some(Stop::FreeUnknown(e))) => Err(free_unknown(&e)),
        (Err(_), Some(Stop::Cancelled)) => Err(stopped()),
        (Err(aemu_apk::ApkError::TooLarge(_)), None) => Err(too_large()),
        (Err(e), None) => Err(uerr(
            "Couldn't unpack the entry",
            "The APK may be damaged: its data doesn't match what its directory says.",
            e.to_string(),
        )),
    }
}

/// Fills `buf` from `r` as far as it goes; fewer bytes only at the end.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while let Some(rest) = buf.get_mut(n..).filter(|b| !b.is_empty()) {
        match r.read(rest) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Searches `r` (positioned at offset `from`) for `needle` in
/// `SEARCH_CHUNK` pieces, never holding more than one. Hits go out as
/// `SearchHits { done: false }` per piece that has some; the search ends
/// with exactly one `SearchHits { done: true }` (`more` when it stopped
/// before the end: `MAX_HEX_HITS` hits, `cancel`, or `limit`, which a
/// `Progress` note names first) or one `Failed` (a needle that can't be
/// searched for, a read error). Blocking.
pub(crate) fn search_reader(
    mut r: impl Read,
    from: u64,
    needle: &HexNeedle,
    cancel: &AtomicBool,
    limit: Duration,
    emit: &mut dyn FnMut(WorkbenchUpdate),
) {
    let finish = |emit: &mut dyn FnMut(WorkbenchUpdate), more: bool| {
        emit(WorkbenchUpdate::SearchHits {
            hits: Vec::new(),
            done: true,
            more,
        });
    };
    if let Some(problem) = needle_problem(needle) {
        emit(WorkbenchUpdate::Failed(uerr(
            problem,
            "Change the search text.",
            "",
        )));
        return;
    }
    let deadline = Instant::now() + limit;
    let mut scan = NeedleScan::new(needle);
    let mut buf = vec![0u8; usize::try_from(SEARCH_CHUNK).unwrap_or(1 << 20)];
    let mut offset = from;
    let mut found = 0usize;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return finish(emit, true);
        }
        if Instant::now() >= deadline {
            emit(WorkbenchUpdate::Progress(format!(
                "The search stopped after {} seconds",
                limit.as_secs()
            )));
            return finish(emit, true);
        }
        let n = match read_full(&mut r, &mut buf) {
            Ok(n) => n,
            Err(e) => {
                emit(WorkbenchUpdate::Failed(read_failed(&e)));
                return;
            }
        };
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            return finish(emit, false);
        };
        let room = MAX_HEX_HITS.saturating_sub(found);
        let mut hits = Vec::new();
        scan.feed(offset, chunk, &mut hits, room.saturating_add(1));
        offset = offset.saturating_add(n as u64);
        let capped = hits.len() > room;
        hits.truncate(room);
        found = found.saturating_add(hits.len());
        if !hits.is_empty() {
            emit(WorkbenchUpdate::SearchHits {
                hits,
                done: false,
                more: false,
            });
        }
        if capped {
            return finish(emit, true);
        }
    }
}
