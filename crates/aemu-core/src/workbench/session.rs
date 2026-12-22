//! One workbench session: its owner-only folder `<data>/tmp/apk-<hex>/`
//! with the APK copies (`apk/<n>.apk`) and the entries opened in hex
//! (`entries/e-<index>.bin`), and the file tree read once at open.
//!
//! Entry names are hostile text: they are shown and matched, never used as
//! host paths. An entry is found by its exact raw name (or, for a raw name
//! that isn't UTF-8, by its row), never by the lossy text shown. The tree
//! is capped in rows and in name bytes. The folder goes when the session is
//! dropped (and Close and quit remove it at once); a closed session starts
//! no new inflate.
#![deny(clippy::indexing_slicing)]

use super::{TreeRow, entry_key};
use crate::hexdata::HexFile;
use crate::state::uerr;
use crate::tools::RemoveOnDrop;
use aemu_apk::{ApkError, MAX_APK_BYTES};
use aemu_platform::{MIN_FREE_DISK, create_private_file};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

/// The folder in a session's folder that holds the inflated entries.
pub(crate) const ENTRIES_DIR: &str = "entries";
/// The most entries whose first bytes are read for the DEX magic at open.
pub(crate) const MAX_MAGIC_CHECKS: usize = 200_000;
/// How many entries are read between two looks at the open's cancel.
const CANCEL_EVERY: usize = 4096;
/// The piece size a local file is copied in.
const COPY_PIECE: usize = 1 << 20;

/// What one session's tree may hold: rows, and bytes of entry names. The
/// entries past either are left out (counted in `Opened`'s `left_out`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TreeCaps {
    pub(crate) rows: usize,
    pub(crate) name_bytes: usize,
}

impl TreeCaps {
    /// 1 000 000 rows and 128 MiB of names: with the fixed part of each row
    /// (about 48 bytes), a session's tree stays under about 180 MiB.
    pub(crate) const DEFAULT: TreeCaps = TreeCaps {
        rows: 1_000_000,
        name_bytes: 128 << 20,
    };
}

/// One APK of a session: the label shown and used in [`HexFile::Apk`], and
/// its copy in the session folder.
pub(crate) struct SessionApk {
    pub(crate) label: String,
    pub(crate) path: PathBuf,
}

/// One tree row, kept compact: the label is filled in when it is asked.
struct Row {
    apk: u32,
    entry: u32,
    /// The name as shown (lossy when the raw name isn't UTF-8).
    name: Box<str>,
    size: u64,
    compressed: u64,
    dex: bool,
    odd: bool,
    /// The raw name is valid UTF-8, so `name` is exactly it.
    utf8: bool,
}

/// An open workbench.
pub(crate) struct Session {
    /// Declared first: dropped (and the folder removed) last.
    _folder: RemoveOnDrop,
    pub(crate) root: PathBuf,
    title: String,
    apks: Vec<SessionApk>,
    rows: Vec<Row>,
    left_out: usize,
    dex_magic: Vec<String>,
    /// Closed (Close or quit): no inflate starts any more.
    closed: AtomicBool,
    /// Rows inflated so far, with their size.
    pub(crate) inflated: Mutex<HashMap<usize, u64>>,
    /// One inflate at a time, so each entry is inflated once.
    pub(crate) inflate_turn: tokio::sync::Mutex<()>,
    /// The cancel flag of the inflate that runs.
    inflating: Mutex<Option<Arc<AtomicBool>>>,
    /// The cancel flag of this workbench's search (one at a time).
    pub(crate) search: Mutex<Option<Arc<AtomicBool>>>,
    /// The code, strings, xref and native caches (T11).
    pub(crate) code: super::code::CodeState,
    /// The last successful patch build (M7 F19), whose DEX waits in this
    /// folder for "Create patched APK…".
    pub(crate) patch: Mutex<Option<crate::patch::Pending>>,
    /// One patch build or create at a time.
    pub(crate) patch_turn: tokio::sync::Mutex<()>,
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

/// The answer of an open, a copy or an inflate stopped by Close or quit.
pub(crate) fn closed() -> UserError {
    uerr("The workbench was closed", "", "")
}

fn copy_failed(e: &std::io::Error) -> UserError {
    uerr(
        "Couldn't copy the APK",
        "Check that the disk has free space and try again.",
        e.to_string(),
    )
}

fn unreadable(e: &std::io::Error) -> UserError {
    uerr(
        "Couldn't read that file",
        "Check that it still exists.",
        e.to_string(),
    )
}

/// Opens the local file `src` for reading (non-blocking on Unix, so a FIFO
/// can't hang it): the handle and its size, or `None` when that handle
/// isn't a plain file.
fn open_plain(src: &Path) -> std::io::Result<Option<(std::fs::File, u64)>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let f = options.open(src)?;
    let meta = f.metadata()?;
    Ok(meta.is_file().then_some((f, meta.len())))
}

/// Whether the folder of `dest` has `size` plus `MIN_FREE_DISK` free.
fn check_room(dest: &Path, size: u64, free: super::hex::FreeSpace<'_>) -> Result<(), UserError> {
    let dir = dest.parent().unwrap_or(dest);
    match free(dir) {
        Ok(n) if n >= MIN_FREE_DISK.saturating_add(size) => Ok(()),
        Ok(_) => Err(uerr(
            "Not enough free disk space to copy the APK",
            "Free some disk space and try again.",
            "",
        )),
        Err(e) => Err(uerr(
            "Couldn't read the free disk space",
            "Nothing was copied. Check the disk and try again.",
            e.to_string(),
        )),
    }
}

/// Copies all of `src` into `out` in pieces, looking at `stop` between
/// them; more than `cap` bytes is `over`.
fn copy_pieces(
    src: std::fs::File,
    out: &mut impl std::io::Write,
    cap: u64,
    over: fn() -> UserError,
    stop: &CancellationToken,
) -> Result<(), UserError> {
    use std::io::Read;
    let mut src = src.take(cap.saturating_add(1));
    let mut buf = vec![0u8; COPY_PIECE];
    let mut total = 0u64;
    loop {
        if stop.is_cancelled() {
            return Err(closed());
        }
        let n = match src.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(unreadable(&e)),
        };
        let Some(piece) = buf.get(..n).filter(|p| !p.is_empty()) else {
            break;
        };
        total = total.saturating_add(n as u64);
        if total > cap {
            return Err(over());
        }
        out.write_all(piece).map_err(|e| copy_failed(&e))?;
    }
    Ok(())
}

/// Copies the local file `src` into the new owner-only file `dest` in
/// pieces, looking at `stop` between them, never reading more than
/// `MAX_APK_BYTES` (one more byte is refused), and only with its size plus
/// `MIN_FREE_DISK` free. The file is opened first (non-blocking on Unix, so
/// a FIFO can't hang it) and refused unless that handle is a plain file.
/// Blocking.
pub(crate) fn copy_local(
    src: &Path,
    dest: &Path,
    free: super::hex::FreeSpace<'_>,
    stop: &CancellationToken,
) -> Result<(), UserError> {
    let Some((f, len)) = open_plain(src).map_err(|e| unreadable(&e))? else {
        return Err(uerr("That isn't a file", "Choose an APK file.", ""));
    };
    if len > MAX_APK_BYTES {
        return Err(too_big());
    }
    check_room(dest, len, free)?;
    let mut out = create_private_file(dest).map_err(|e| copy_failed(&e))?;
    copy_pieces(f, &mut out, MAX_APK_BYTES, too_big, stop)
}

// ---- dumped files (M7 D6.4) ----

/// What a dumped file is: a DEX opened directly, or a `.jar`, `.zip` or
/// `.apk` (any ZIP archive) opened like an APK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DumpKind {
    Dex,
    Archive,
}

/// How a dump that fails [`check_dump`] starts its reason.
pub const NOT_A_DEX: &str = "Not a DEX we can read";
/// The entry a dump that isn't a DEX we can read is shown as, in hex only.
pub const DUMP_ENTRY: &str = "dump.bin";
/// The entry a raw DEX dump is shown as (the name Android loads first).
const DEX_ENTRY: &str = "classes.dex";
/// Longest reason text kept from a parser's error.
const REASON_CHARS: usize = 300;

fn dump_too_big() -> UserError {
    uerr(
        "The dumped file is larger than 128 MiB",
        "Look at it with another tool.",
        "",
    )
}

/// "Not a DEX we can read: <reason>" (plain, our own words and the
/// parser's).
fn not_a_dex(why: &str) -> String {
    let cut: String = why.chars().take(REASON_CHARS).collect();
    format!("{NOT_A_DEX}: {}", aemu_adb::sanitize_line(&cut, false))
}

/// The bytes of the plain file `f` (`len` long), at most `MAX_DEX_BYTES`.
fn read_dump(f: std::fs::File, len: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let max = aemu_apk::MAX_DEX_BYTES as u64;
    if len == 0 {
        return Err(not_a_dex("it is empty"));
    }
    if len > max {
        return Err(not_a_dex("it is over 128 MiB"));
    }
    let mut bytes = Vec::new();
    if f.take(max + 1).read_to_end(&mut bytes).is_err() {
        return Err(not_a_dex("it couldn't be read"));
    }
    if bytes.len() as u64 > max {
        return Err(not_a_dex("it is over 128 MiB"));
    }
    if bytes.is_empty() {
        return Err(not_a_dex("it is empty"));
    }
    Ok(bytes)
}

/// What the dump's `bytes` are; a ZIP archive is read from `archive_at`,
/// a file holding exactly these bytes.
fn kind_of(bytes: Vec<u8>, archive_at: &Path) -> Result<DumpKind, String> {
    let head = bytes.get(..8).unwrap_or_default();
    if aemu_apk::has_dex_magic(head) {
        return parse_model(bytes)
            .map(|()| DumpKind::Dex)
            .map_err(|e| not_a_dex(&e));
    }
    if !bytes.starts_with(b"PK\x03\x04") {
        return Err(not_a_dex(
            "it starts with neither the DEX magic nor a ZIP header",
        ));
    }
    drop(bytes);
    let mut apk = aemu_apk::open_apk(archive_at)
        .map_err(|e| not_a_dex(&format!("its archive can't be read ({e})")))?;
    if !apk.entries().iter().any(|e| e.name == DEX_ENTRY) {
        return Err(not_a_dex("its archive holds no classes.dex"));
    }
    let dex = apk
        .read_entry(DEX_ENTRY, aemu_apk::MAX_DEX_BYTES)
        .map_err(|e| not_a_dex(&format!("its classes.dex: {e}")))?;
    parse_model(dex)
        .map(|()| DumpKind::Archive)
        .map_err(|e| not_a_dex(&format!("its classes.dex: {e}")))
}

/// Checks the dumped file at `path` with the DEX model (hostile input, at
/// most `MAX_DEX_BYTES`): a DEX that parses is [`DumpKind::Dex`]; a ZIP
/// archive whose `classes.dex` parses is [`DumpKind::Archive`]. Anything
/// else is "Not a DEX we can read: <reason>" (plain, our own words and the
/// parser's). Blocking.
pub fn check_dump(path: &Path) -> Result<DumpKind, String> {
    let (f, len) = match open_plain(path) {
        Ok(Some(opened)) => opened,
        Ok(None) => return Err(not_a_dex("it isn't a plain file")),
        Err(_) => return Err(not_a_dex("it couldn't be read")),
    };
    kind_of(read_dump(f, len)?, path)
}

/// Parses `bytes` with the DEX model (a panic is a refusal too).
fn parse_model(bytes: Vec<u8>) -> Result<(), String> {
    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        aemu_apk::parse_dex(Arc::from(bytes))
    }));
    match parsed {
        Ok(Ok(dexes)) if !dexes.is_empty() => Ok(()),
        Ok(Ok(_)) => Err("it holds no DEX file".to_owned()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("its DEX model couldn't be read".to_owned()),
    }
}

/// Copies dump `src` into the session as the new owner-only file `dest`:
/// an archive as it is; a DEX as the one stored entry `classes.dex` of a
/// ZIP, and anything else as the stored entry [`DUMP_ENTRY`] (hex only), so
/// the session reads every dump as it reads an APK. Checked here again
/// ([`check_dump`]'s checks): the kind comes from the bytes, never from the
/// name. The file is opened once, and the bytes checked are the bytes
/// copied (an archive is checked as the session's own copy). At most
/// `MAX_DEX_BYTES`, with its size plus `MIN_FREE_DISK` free. Blocking.
pub(crate) fn copy_dump(
    src: &Path,
    dest: &Path,
    free: super::hex::FreeSpace<'_>,
    stop: &CancellationToken,
) -> Result<(), UserError> {
    use std::io::Read;
    let Some((f, len)) = open_plain(src).map_err(|e| unreadable(&e))? else {
        return Err(uerr("That isn't a file", "", ""));
    };
    let max = aemu_apk::MAX_DEX_BYTES as u64;
    if len > max {
        return Err(dump_too_big());
    }
    check_room(dest, len, free)?;
    let mut bytes = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e))?;
    if bytes.len() as u64 > max {
        return Err(dump_too_big());
    }
    if stop.is_cancelled() {
        return Err(closed());
    }
    let entry = if bytes.starts_with(b"PK\x03\x04") {
        write_private(dest, &bytes)?;
        if kind_of(bytes.clone(), dest) == Ok(DumpKind::Archive) {
            return Ok(());
        }
        std::fs::remove_file(dest).map_err(|e| copy_failed(&e))?;
        DUMP_ENTRY
    } else if !bytes.is_empty() && kind_of(bytes.clone(), dest) == Ok(DumpKind::Dex) {
        DEX_ENTRY
    } else {
        DUMP_ENTRY
    };
    let zip_failed = |e: zip::result::ZipError| copy_failed(&std::io::Error::other(e));
    let out = create_private_file(dest).map_err(|e| copy_failed(&e))?;
    let mut w = zip::ZipWriter::new(out);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .large_file(false);
    w.start_file(entry, options).map_err(zip_failed)?;
    std::io::Write::write_all(&mut w, &bytes).map_err(|e| copy_failed(&e))?;
    w.finish().map_err(zip_failed)?;
    Ok(())
}

/// `bytes` as the new owner-only file `dest`.
fn write_private(dest: &Path, bytes: &[u8]) -> Result<(), UserError> {
    use std::io::Write;
    let mut out = create_private_file(dest).map_err(|e| copy_failed(&e))?;
    out.write_all(bytes).map_err(|e| copy_failed(&e))
}

/// `label` made unique among `taken`, with no path separator and no
/// control character (so an entry key splits unambiguously).
pub(crate) fn unique_label(label: &str, taken: &[SessionApk]) -> String {
    let clean: String = label
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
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

/// The key of a row whose raw name isn't UTF-8: `<label>\0#<row>`. Labels
/// hold neither `/` nor control characters, so whichever of `/` and NUL
/// comes first tells the two key forms apart.
fn row_key(label: &str, row: usize) -> String {
    format!("{label}\0#{row}")
}

impl Session {
    /// Opens each of `apks` (copies inside `root`, which `folder` removes),
    /// makes the owner-only `entries/` folder, and reads the tree: names,
    /// sizes, odd names, and the DEX magic of each entry large enough to
    /// hold one (at most `MAX_MAGIC_CHECKS`), up to `caps`. Stops at
    /// `stop`. Blocking.
    pub(crate) fn build(
        folder: RemoveOnDrop,
        root: PathBuf,
        title: String,
        apks: Vec<SessionApk>,
        caps: TreeCaps,
        stop: &CancellationToken,
    ) -> Result<Session, UserError> {
        crate::tools::create_private_dir(&root.join(ENTRIES_DIR)).map_err(|e| {
            uerr(
                "Couldn't make a temporary folder",
                "Check that the disk has free space and try again.",
                e.to_string(),
            )
        })?;
        let mut rows: Vec<Row> = Vec::new();
        let mut name_bytes = 0usize;
        let mut left_out = 0usize;
        let mut dex_magic = Vec::new();
        let mut checks = 0usize;
        for (a, apk) in apks.iter().enumerate() {
            if stop.is_cancelled() {
                return Err(closed());
            }
            let opened = aemu_apk::open_apk(&apk.path).map_err(|e| apk_error(&e))?;
            let odd = opened.odd_entries();
            for (i, e) in opened.entries().iter().enumerate() {
                if i % CANCEL_EVERY == 0 && stop.is_cancelled() {
                    return Err(closed());
                }
                let fits = left_out == 0
                    && rows.len() < caps.rows
                    && name_bytes.saturating_add(e.name.len()) <= caps.name_bytes;
                if !fits {
                    left_out += 1;
                    continue;
                }
                name_bytes += e.name.len();
                let (Ok(apk_no), Ok(entry_no)) = (u32::try_from(a), u32::try_from(i)) else {
                    left_out += 1;
                    continue;
                };
                let utf8 = opened
                    .raw_name(i)
                    .is_some_and(|raw| std::str::from_utf8(raw).is_ok());
                let named = aemu_apk::is_dex_name(&e.name);
                let magic = e.size >= 8 && checks < MAX_MAGIC_CHECKS && {
                    checks += 1;
                    opened
                        .entry_head(i, 8)
                        .is_ok_and(|h| aemu_apk::has_dex_magic(&h))
                };
                let row = Row {
                    apk: apk_no,
                    entry: entry_no,
                    name: e.name.clone().into_boxed_str(),
                    size: e.size,
                    compressed: e.compressed,
                    dex: named || magic,
                    odd: odd.get(i).copied().unwrap_or(true),
                    utf8,
                };
                if magic && !named {
                    dex_magic.push(Self::key(&apk.label, &row, rows.len()));
                }
                rows.push(row);
            }
        }
        rows.shrink_to_fit();
        Ok(Session {
            _folder: folder,
            root,
            title,
            apks,
            rows,
            left_out,
            dex_magic,
            closed: AtomicBool::new(false),
            inflated: Mutex::default(),
            inflate_turn: tokio::sync::Mutex::new(()),
            inflating: Mutex::default(),
            search: Mutex::default(),
            code: super::code::CodeState::default(),
            patch: Mutex::default(),
            patch_turn: tokio::sync::Mutex::new(()),
        })
    }

    /// The APK index and exact entry name of `row`, for the patch flow
    /// (M7 F19): only a row whose raw name is UTF-8.
    pub(crate) fn patch_place(&self, row: usize) -> Option<(usize, String)> {
        let r = self.rows.get(row)?;
        if !r.utf8 {
            return None;
        }
        Some((usize::try_from(r.apk).ok()?, r.name.to_string()))
    }

    /// The exact key of row number `n`: by name when the raw name is UTF-8,
    /// by row otherwise.
    fn key(label: &str, row: &Row, n: usize) -> String {
        if row.utf8 {
            entry_key(label, &row.name)
        } else {
            row_key(label, n)
        }
    }

    fn label(&self, row: &Row) -> &str {
        usize::try_from(row.apk)
            .ok()
            .and_then(|a| self.apks.get(a))
            .map_or("", |a| a.label.as_str())
    }

    /// The session's title (package and version, or the file's name).
    pub(crate) fn title(&self) -> &str {
        &self.title
    }

    pub(crate) fn opened(&self) -> super::WorkbenchUpdate {
        super::WorkbenchUpdate::Opened {
            title: self.title.clone(),
            apks: self.apks.iter().map(|a| a.label.clone()).collect(),
            entries: self.rows.len(),
            dex_magic: self.dex_magic.clone(),
            left_out: self.left_out,
        }
    }

    /// Rows `from..from + n` (`n` at most `MAX_TREE_ROWS`); none past the
    /// end.
    pub(crate) fn tree(&self, from: usize, n: usize) -> Vec<TreeRow> {
        let n = n.min(super::MAX_TREE_ROWS);
        self.rows
            .iter()
            .enumerate()
            .skip(from)
            .take(n)
            .map(|(i, r)| {
                let label = self.label(r);
                TreeRow {
                    apk: label.to_owned(),
                    name: r.name.to_string(),
                    key: Self::key(label, r, i),
                    size: r.size,
                    compressed: r.compressed,
                    dex: r.dex,
                    odd: r.odd,
                }
            })
            .collect()
    }

    /// The row of entry `key` (a [`TreeRow::key`]): by exact raw name, or
    /// by row for a raw name that isn't UTF-8. The text shown for such a
    /// name finds nothing.
    pub(crate) fn find_entry(&self, key: &str) -> Option<usize> {
        let cut = key.find(['/', '\0'])?;
        let (label, rest) = key.split_at(cut);
        if let Some(name) = rest.strip_prefix('/') {
            return self
                .rows
                .iter()
                .position(|r| r.utf8 && self.label(r) == label && *r.name == *name);
        }
        let n: usize = rest.strip_prefix("\0#")?.parse().ok()?;
        let r = self.rows.get(n)?;
        (!r.utf8 && self.label(r) == label).then_some(n)
    }

    /// Each APK's label and copy, in order.
    pub(crate) fn apk_files(&self) -> Vec<(String, PathBuf)> {
        self.apks
            .iter()
            .map(|a| (a.label.clone(), a.path.clone()))
            .collect()
    }

    /// The rows the DEX browser reads (`classes*.dex`, and entries with the
    /// DEX magic), each with its place (`<label>!/<name>`, raw text) and
    /// its exact key.
    pub(crate) fn dex_rows(&self) -> Vec<(usize, String, String)> {
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.dex)
            .map(|(i, r)| {
                let label = self.label(r);
                (i, format!("{label}!/{}", r.name), Self::key(label, r, i))
            })
            .collect()
    }

    /// The DEX files Android loads, in its order: each APK in the session's
    /// order (base first), and in each `classes.dex`, then `classes2.dex`,
    /// `classes3.dex` … by number, stopping at the first number missing (as
    /// ART does). Each with its row, place (`<label>!/<name>`, raw) and
    /// exact key. Entries found only by their DEX magic are never here.
    pub(crate) fn loaded_dex_rows(&self) -> Vec<(usize, String, String)> {
        let mut named: HashMap<(u32, &str), usize> = HashMap::new();
        for (i, r) in self.rows.iter().enumerate() {
            if r.utf8 && aemu_apk::is_dex_name(&r.name) {
                named.entry((r.apk, &r.name)).or_insert(i);
            }
        }
        let mut out = Vec::new();
        for (a, apk) in self.apks.iter().enumerate() {
            let Ok(a) = u32::try_from(a) else { break };
            for n in 1..=aemu_apk::MAX_DEX_FILES {
                let name = if n == 1 {
                    "classes.dex".to_string()
                } else {
                    format!("classes{n}.dex")
                };
                let Some(&row) = named.get(&(a, name.as_str())) else {
                    break;
                };
                let Some(r) = self.rows.get(row) else { break };
                out.push((
                    row,
                    format!("{}!/{name}", apk.label),
                    Self::key(&apk.label, r, row),
                ));
            }
        }
        out
    }

    /// The places (raw) of DEX entries Android doesn't load: found by their
    /// magic, or named `classesN.dex` past a gap in the numbers.
    pub(crate) fn unloaded_dex_places(&self) -> Vec<String> {
        let loaded: std::collections::HashSet<usize> = self
            .loaded_dex_rows()
            .into_iter()
            .map(|(r, _, _)| r)
            .collect();
        self.dex_rows()
            .into_iter()
            .filter(|(r, _, _)| !loaded.contains(r))
            .map(|(_, place, _)| place)
            .collect()
    }

    /// Whether Close or quit closed the session.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// The stated size of `row`.
    pub(crate) fn row_size(&self, row: usize) -> Option<u64> {
        self.rows.get(row).map(|r| r.size)
    }

    /// The APK copy of `row` and the entry's index in it.
    pub(crate) fn place(&self, row: usize) -> Option<(&Path, usize)> {
        let r = self.rows.get(row)?;
        let apk = self.apks.get(usize::try_from(r.apk).ok()?)?;
        Some((apk.path.as_path(), usize::try_from(r.entry).ok()?))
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

    /// Makes `flag` the running inflate's cancel flag, unless the session
    /// is closed (then `false`, and nothing may start). Checked and set
    /// under the same lock `stop_all` takes after closing, so an inflate
    /// either sees the close or is stopped by it.
    pub(crate) fn register_inflate(&self, flag: Option<Arc<AtomicBool>>) -> bool {
        let mut slot = self.inflating.lock().unwrap_or_else(|e| e.into_inner());
        if flag.is_some() && self.closed.load(Ordering::SeqCst) {
            return false;
        }
        *slot = flag;
        true
    }

    /// Closes the session: no inflate starts any more, and the search and
    /// the inflate that run are stopped.
    pub(crate) fn stop_all(&self) {
        self.closed.store(true, Ordering::SeqCst);
        for slot in [&self.search, &self.inflating] {
            if let Some(flag) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }
}
