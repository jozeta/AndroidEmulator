//! Whole-file page accounting for the save preparation.
//!
//! SQLite 3.55's `PRAGMA integrity_check` takes its first root page as the
//! "partial check" marker. When the first table in its schema hash is a
//! view or a virtual table (root page 0), as it is when such an object was
//! made last, the check silently skips the free list and the "never used"
//! checks, so a free-list page that is also part of a table passes. This
//! counts every page itself: each b-tree page through `dbstat`, the free
//! list read from the file, the pointer-map pages and the lock-byte page.
//! Every page from 1 to the page count must be used exactly once.
//!
//! The file is hostile: every number read from it is checked before use,
//! and every walk is bounded by the page count.
#![deny(clippy::indexing_slicing)]

use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::ValueRef;

use crate::Fail;

/// Pages a file may have for the accounting (a counter byte each); larger
/// files are reported as not checked.
const MAX_PAGES: u64 = 1 << 26;
/// The byte SQLite locks at; the page holding it is never used.
const PENDING_BYTE: u64 = 0x4000_0000;

/// Problems the page accounting found, as plain lines (at most `max`).
/// Only a time limit or a cancel, from `dbstat` or `expired`, is an error.
pub(crate) fn account_pages(
    conn: &Connection,
    path: &Path,
    max: usize,
    expired: &dyn Fn() -> bool,
) -> Result<Vec<String>, Fail> {
    let int = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0));
    let page_size = u64::try_from(int("PRAGMA main.page_size")?).unwrap_or(0);
    let page_count = u64::try_from(int("PRAGMA main.page_count")?).unwrap_or(0);
    let auto_vacuum = int("PRAGMA main.auto_vacuum")? != 0;
    if page_size < 512 || page_count == 0 {
        return Ok(vec!["The file's page layout can't be read.".into()]);
    }
    if page_count > MAX_PAGES {
        return Ok(vec!["The file has too many pages to check here.".into()]);
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return Ok(vec!["The copy can't be read.".into()]);
    };
    let mut header = [0u8; 100];
    if file.read_exact(&mut header).is_err() {
        return Ok(vec!["The copy can't be read.".into()]);
    }
    let reserved = u64::from(header.get(20).copied().unwrap_or(0));
    let usable = page_size.saturating_sub(reserved);
    let first_trunk = be32(&header, 32).unwrap_or(0);
    let free_count = be32(&header, 36).unwrap_or(0);

    let mut ledger = Ledger::new(page_count);
    // Every b-tree page (overflow pages included), of every table and
    // index the schema names; the schema's own tree is page 1's.
    let listed = (|| -> rusqlite::Result<()> {
        let mut stmt = conn.prepare("SELECT pageno FROM dbstat('main')")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if let ValueRef::Integer(page) = row.get_ref(0)? {
                ledger.mark(u64::try_from(page).unwrap_or(0));
            }
        }
        Ok(())
    })();
    match listed {
        Ok(()) => {}
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) => {
            return Err(e.into());
        }
        Err(e) => {
            let message = crate::error_parts(&e).1;
            return Ok(vec![crate::plain_message(&format!(
                "The tables' pages can't be listed: {message}"
            ))]);
        }
    }
    let mut problems = Vec::new();
    let mut read = |page: u64| read_page(&mut file, page, page_size);
    walk_freelist(
        Freelist {
            first_trunk,
            free_count,
            page_count,
            usable,
        },
        &mut read,
        &mut ledger,
        &mut problems,
        expired,
    );
    if expired() {
        return Err(Fail::Own(crate::SqlError::Timeout));
    }
    let lock_page = PENDING_BYTE / page_size + 1;
    if lock_page <= page_count {
        ledger.mark(lock_page);
    }
    if auto_vacuum {
        for page in pointer_map_pages(page_count, usable, lock_page) {
            ledger.mark(page);
        }
    }
    problems.extend(ledger.problems());
    problems.truncate(max);
    Ok(problems)
}

/// The free list's facts from the header.
#[derive(Clone, Copy)]
struct Freelist {
    first_trunk: u32,
    free_count: u32,
    page_count: u64,
    usable: u64,
}

/// Walks the free list's trunk chain, marking each trunk and leaf page,
/// and notes a bad page number, an overlong trunk, a loop or a count that
/// differs from the header's. At most `page_count` trunks are read.
fn walk_freelist(
    list: Freelist,
    read: &mut dyn FnMut(u64) -> Option<Vec<u8>>,
    ledger: &mut Ledger,
    problems: &mut Vec<String>,
    expired: &dyn Fn() -> bool,
) {
    let max_leaves = (list.usable / 4).saturating_sub(2);
    let mut trunk = u64::from(list.first_trunk);
    let mut found: u64 = 0;
    let mut trunks: u64 = 0;
    while trunk != 0 {
        trunks += 1;
        if trunks > list.page_count || expired() {
            problems.push("Freelist: the trunk chain doesn't end.".into());
            return;
        }
        if trunk > list.page_count {
            problems.push(format!("Freelist: invalid page number {trunk}"));
            return;
        }
        ledger.mark(trunk);
        found += 1;
        let Some(page) = read(trunk) else {
            problems.push(format!("Freelist: page {trunk} can't be read"));
            return;
        };
        let next = be32(&page, 0).map_or(0, u64::from);
        let leaves = be32(&page, 4).map_or(0, u64::from);
        if leaves > max_leaves {
            problems.push(format!("Freelist: trunk page {trunk} lists too many pages"));
            return;
        }
        for i in 0..leaves {
            let leaf = usize::try_from(8 + 4 * i)
                .ok()
                .and_then(|at| be32(&page, at))
                .map_or(0, u64::from);
            if leaf == 0 || leaf > list.page_count {
                problems.push(format!("Freelist: invalid page number {leaf}"));
            } else {
                ledger.mark(leaf);
            }
            found += 1;
        }
        trunk = next;
    }
    if found != u64::from(list.free_count) {
        problems.push(format!(
            "Freelist: size is {found} but should be {}",
            list.free_count
        ));
    }
}

/// The pointer-map pages of an auto-vacuum file (as SQLite's
/// `ptrmapPageno` places them).
fn pointer_map_pages(page_count: u64, usable: u64, lock_page: u64) -> Vec<u64> {
    let per = usable / 5 + 1;
    let mut out = Vec::new();
    if per < 2 {
        return out;
    }
    let mut base = 2u64;
    while base <= page_count {
        let page = if base == lock_page { base + 1 } else { base };
        if page <= page_count {
            out.push(page);
        }
        base += per;
    }
    out
}

/// A big-endian u32 at `at`, if the bytes are there.
fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let b: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(b))
}

fn read_page(file: &mut std::fs::File, page: u64, page_size: u64) -> Option<Vec<u8>> {
    let offset = page.checked_sub(1)?.checked_mul(page_size)?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut out = vec![0u8; usize::try_from(page_size).ok()?];
    file.read_exact(&mut out).ok()?;
    Some(out)
}

/// How often each page is used (saturating at 255).
struct Ledger {
    uses: Vec<u8>,
    /// Page numbers outside the file that something named.
    outside: Vec<u64>,
}

impl Ledger {
    fn new(page_count: u64) -> Self {
        let len = usize::try_from(page_count).unwrap_or(0).saturating_add(1);
        Ledger {
            uses: vec![0; len],
            outside: Vec::new(),
        }
    }

    fn mark(&mut self, page: u64) {
        let slot = usize::try_from(page)
            .ok()
            .filter(|&p| p >= 1)
            .and_then(|p| self.uses.get_mut(p));
        match slot {
            Some(n) => *n = n.saturating_add(1),
            None if self.outside.len() < 20 => self.outside.push(page),
            None => {}
        }
    }

    /// `2nd reference to page N`, `Page N: never used` and pages outside
    /// the file, in page order, at most 200.
    fn problems(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .outside
            .iter()
            .map(|p| format!("Invalid page number {p}"))
            .collect();
        for (page, uses) in self.uses.iter().enumerate().skip(1) {
            if out.len() >= 200 {
                break;
            }
            match uses {
                0 => out.push(format!("Page {page}: never used")),
                1 => {}
                _ => out.push(format!("2nd reference to page {page}")),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small seeded generator (no dependency).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn random_free_lists_never_panic() {
        let mut rng = Rng(0x5eed_1234_abcd_0042);
        for _ in 0..2_000 {
            let page_count = rng.next() % 64 + 1;
            let sizes = [0u64, 4, 8, 12, 64, 512, 4096];
            let usable = *sizes.get((rng.next() % 7) as usize).unwrap_or(&512);
            let list = Freelist {
                first_trunk: (rng.next() % 80) as u32,
                free_count: (rng.next() % 100) as u32,
                page_count,
                usable,
            };
            let len = (rng.next() % 600) as usize;
            let mut read = |_page: u64| -> Option<Vec<u8>> {
                if rng.next().is_multiple_of(10) {
                    return None;
                }
                Some((0..len).map(|_| (rng.next() % 4) as u8).collect())
            };
            let mut ledger = Ledger::new(page_count);
            let mut problems = Vec::new();
            walk_freelist(list, &mut read, &mut ledger, &mut problems, &|| false);
            let _ = ledger.problems();
            let _ = pointer_map_pages(page_count, usable, page_count / 2);
        }
    }

    #[test]
    fn a_page_used_twice_or_never_is_reported() {
        let mut ledger = Ledger::new(4);
        ledger.mark(1);
        ledger.mark(2);
        ledger.mark(2);
        ledger.mark(4);
        ledger.mark(9);
        assert_eq!(
            ledger.problems(),
            vec![
                "Invalid page number 9".to_string(),
                "2nd reference to page 2".into(),
                "Page 3: never used".into()
            ]
        );
    }
}
