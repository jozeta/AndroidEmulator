//! One workbench session: its owner-only folder `<data>/tmp/apk-<hex>/`
//! with the APK copies (`apk/<n>.apk`) and the entries opened in hex
//! (`entries/e-<index>.bin`), and the file tree read once at open.
//!
//! Entry names are hostile text: they are shown and matched, never used as
//! host paths. The folder goes when the session is dropped (and Close and
//! quit remove it at once).
#![deny(clippy::indexing_slicing)]

use super::{TreeRow, entry_key, split_entry_key};
use crate::hexdata::HexFile;
use crate::state::uerr;
use crate::tools::RemoveOnDrop;
use aemu_apk::{ApkError, MAX_APK_BYTES};
use aemu_platform::{MIN_FREE_DISK, create_private_file};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

/// The folder in a session's folder that holds the inflated entries.
pub(crate) const ENTRIES_DIR: &str = "entries";
/// The most entries whose first bytes are read for the DEX magic at open.
pub(crate) const MAX_MAGIC_CHECKS: usize = 200_000;

/// One APK of a session: the label shown and used in [`HexFile::Apk`], and
/// its copy in the session folder.
pub(crate) struct SessionApk {
    pub(crate) label: String,
    pub(crate) path: PathBuf,
}

/// An open workbench.
pub(crate) struct Session {
    /// Declared first: dropped (and the folder removed) last.
    _folder: RemoveOnDrop,
    pub(crate) root: PathBuf,
    title: String,
    apks: Vec<SessionApk>,
    rows: Vec<TreeRow>,
    /// Per row: its APK and its index in that APK's directory.
    places: Vec<(usize, usize)>,
    dex_magic: Vec<String>,
    /// Rows inflated so far, with their size.
    pub(crate) inflated: Mutex<HashMap<usize, u64>>,
    /// One inflate at a time, so each entry is inflated once.
    pub(crate) inflate_turn: tokio::sync::Mutex<()>,
    /// The cancel flag of the inflate that runs.
    pub(crate) inflating: Mutex<Option<Arc<AtomicBool>>>,
    /// The cancel flag of this workbench's search (one at a time).
    pub(crate) search: Mutex<Option<Arc<AtomicBool>>>,
}

fn apk_error(e: &ApkError) -> UserError {
    match e {
        ApkError::NotAnApk => uerr("That file isn't an APK", "Choose an APK file.", ""),
        ApkError::TooLarge(_) => too_big(),
        other => uerr(
            "Couldn't open the APK",
            "The APK may be damaged. Pull it and look at it with another tool.",
            other.to_string(),
        ),
    }
}

pub(crate) fn too_big() -> UserError {
    uerr(
        "The APK is larger than 1 GiB",
        "Pull it and look at it with another tool.",
        "",
    )
}

fn copy_failed(e: &std::io::Error) -> UserError {
    uerr(
        "Couldn't copy the APK",
        "Check that the disk has free space and try again.",
        e.to_string(),
    )
}

/// Copies the local file `src` into the new owner-only file `dest`, never
/// reading more than `MAX_APK_BYTES` (one more byte is refused), and only
/// with its size plus `MIN_FREE_DISK` free. A FIFO or a folder is refused
/// before it is opened. Blocking.
pub(crate) fn copy_local(
    src: &Path,
    dest: &Path,
    free: super::hex::FreeSpace<'_>,
) -> Result<(), UserError> {
    use std::io::Read;
    let not_file = || uerr("That isn't a file", "Choose an APK file.", "");
    let unreadable = |e: &std::io::Error| {
        uerr(
            "Couldn't read that file",
            "Check that it still exists.",
            e.to_string(),
        )
    };
    let meta = std::fs::metadata(src).map_err(|e| unreadable(&e))?;
    if !meta.is_file() {
        return Err(not_file());
    }
    if meta.len() > MAX_APK_BYTES {
        return Err(too_big());
    }
    let dir = dest.parent().unwrap_or(dest);
    match free(dir) {
        Ok(n) if n >= MIN_FREE_DISK.saturating_add(meta.len()) => {}
        Ok(_) => {
            return Err(uerr(
                "Not enough free disk space to copy the APK",
                "Free some disk space and try again.",
                "",
            ));
        }
        Err(e) => {
            return Err(uerr(
                "Couldn't read the free disk space",
                "Nothing was copied. Check the disk and try again.",
                e.to_string(),
            ));
        }
    }
    let f = std::fs::File::open(src).map_err(|e| unreadable(&e))?;
    if !f.metadata().map_err(|e| unreadable(&e))?.is_file() {
        return Err(not_file());
    }
    let mut out = create_private_file(dest).map_err(|e| copy_failed(&e))?;
    let n = std::io::copy(&mut f.take(MAX_APK_BYTES + 1), &mut out).map_err(|e| copy_failed(&e))?;
    if n > MAX_APK_BYTES {
        return Err(too_big());
    }
    Ok(())
}

/// `label` made unique among `taken` and free of path separators.
pub(crate) fn unique_label(label: &str, taken: &[SessionApk]) -> String {
    let clean: String = label
        .chars()
        .map(|c| if c == '/' || c == '\\' { '_' } else { c })
        .collect();
    let clean = if clean.is_empty() {
        "file.apk".to_string()
    } else {
        clean
    };
    let mut candidate = clean.clone();
    let mut n = 2;
    while taken.iter().any(|a| a.label == candidate) {
        candidate = format!("{clean} ({n})");
        n += 1;
    }
    candidate
}

impl Session {
    /// Opens each of `apks` (copies inside `root`, which `folder` removes)
    /// and reads the tree: names, sizes, odd names, and the DEX magic of
    /// each entry large enough to hold one (at most `MAX_MAGIC_CHECKS`).
    /// Blocking.
    pub(crate) fn build(
        folder: RemoveOnDrop,
        root: PathBuf,
        title: String,
        apks: Vec<SessionApk>,
    ) -> Result<Session, UserError> {
        let mut rows = Vec::new();
        let mut places = Vec::new();
        let mut dex_magic = Vec::new();
        let mut checks = 0usize;
        for (a, apk) in apks.iter().enumerate() {
            let opened = aemu_apk::open_apk(&apk.path).map_err(|e| apk_error(&e))?;
            let odd = opened.odd_entries();
            for (i, e) in opened.entries().iter().enumerate() {
                let named = aemu_apk::is_dex_name(&e.name);
                let magic = e.size >= 8 && checks < MAX_MAGIC_CHECKS && {
                    checks += 1;
                    opened
                        .entry_head(i, 8)
                        .is_ok_and(|h| aemu_apk::has_dex_magic(&h))
                };
                if magic && !named {
                    dex_magic.push(entry_key(&apk.label, &e.name));
                }
                rows.push(TreeRow {
                    apk: apk.label.clone(),
                    name: e.name.clone(),
                    size: e.size,
                    compressed: e.compressed,
                    dex: named || magic,
                    odd: odd.get(i).copied().unwrap_or(true),
                });
                places.push((a, i));
            }
        }
        Ok(Session {
            _folder: folder,
            root,
            title,
            apks,
            rows,
            places,
            dex_magic,
            inflated: Mutex::default(),
            inflate_turn: tokio::sync::Mutex::new(()),
            inflating: Mutex::default(),
            search: Mutex::default(),
        })
    }

    pub(crate) fn opened(&self) -> super::WorkbenchUpdate {
        super::WorkbenchUpdate::Opened {
            title: self.title.clone(),
            apks: self.apks.iter().map(|a| a.label.clone()).collect(),
            entries: self.rows.len(),
            dex_magic: self.dex_magic.clone(),
        }
    }

    /// Rows `from..from + n` (`n` at most `MAX_TREE_ROWS`); none past the
    /// end.
    pub(crate) fn tree(&self, from: usize, n: usize) -> Vec<TreeRow> {
        let n = n.min(super::MAX_TREE_ROWS);
        self.rows.iter().skip(from).take(n).cloned().collect()
    }

    /// The row of entry `key` (`entry_key(apk, name)`): the first entry of
    /// that APK shown with that name.
    pub(crate) fn find_entry(&self, key: &str) -> Option<usize> {
        let (apk, name) = split_entry_key(key)?;
        self.rows
            .iter()
            .position(|r| r.apk == apk && r.name == name)
    }

    pub(crate) fn row(&self, row: usize) -> Option<&TreeRow> {
        self.rows.get(row)
    }

    /// The APK copy of `row` and the entry's index in it.
    pub(crate) fn place(&self, row: usize) -> Option<(&Path, usize)> {
        let (a, i) = *self.places.get(row)?;
        Some((self.apks.get(a)?.path.as_path(), i))
    }

    /// Where `row` is (or will be) inflated: `entries/e-<row>.bin`.
    pub(crate) fn entry_path(&self, row: usize) -> PathBuf {
        self.root.join(ENTRIES_DIR).join(format!("e-{row}.bin"))
    }

    /// The size of `row` once inflated.
    pub(crate) fn inflated_size(&self, row: usize) -> Option<u64> {
        self.inflated
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&row)
            .copied()
    }

    /// The session file `file` names: an APK copy, or an entry already
    /// inflated.
    pub(crate) fn file_path(&self, file: &HexFile) -> Result<PathBuf, UserError> {
        match file {
            HexFile::Apk(label) => self
                .apks
                .iter()
                .find(|a| &a.label == label)
                .map(|a| a.path.clone())
                .ok_or_else(|| uerr("That APK isn't in this workbench", "", "")),
            HexFile::Entry(key) => {
                let row = self
                    .find_entry(key)
                    .ok_or_else(|| uerr("That entry isn't in this APK", "", ""))?;
                if self.inflated_size(row).is_none() {
                    return Err(uerr(
                        "That entry isn't open yet",
                        "Open it in the hex view first.",
                        "",
                    ));
                }
                Ok(self.entry_path(row))
            }
            HexFile::Device { .. } => Err(uerr("That file isn't in this workbench", "", "")),
        }
    }

    /// Stops the search and the inflate that run.
    pub(crate) fn stop_all(&self) {
        for slot in [&self.search, &self.inflating] {
            if let Some(flag) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
}
