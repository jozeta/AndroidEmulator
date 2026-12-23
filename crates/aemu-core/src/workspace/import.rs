//! Importing a workspace bundle (`.aemuworkspace`) or a traffic recording
//! (`.aemutraffic`) as a new workspace. Both are hostile input (decision
//! 10): the file must be a plain file; the zip's end records are checked
//! and its central directory read within a budget before anything else;
//! entries are matched by their exact names and never used as paths
//! (anything else is skipped and counted, never extracted); every read is
//! capped (`take(cap + 1)`), and all of them together; the free disk space
//! is checked before writing and every 64 MiB written. Everything is
//! written under our own names into `<data>/tmp/wsimport-<hex>/`, then
//! moved into the store (through `.creating-<id>`) with a new id and
//! `origin: Imported`, set here and never read from the file. On any error
//! the staging folder is removed. No recursion over input; no indexing.
//!
//! Workbench notes (`annotations/a-<sha256>.json`, M7 D13.1) go into this
//! computer's notes store after the workspace is made, each read with its
//! cap and checked as the store checks its own file; notes already there
//! that differ are kept and reported, and only `replace_annotations` (the
//! user's click in the import report) replaces them.
#![deny(clippy::indexing_slicing)]

use std::cell::Cell;
use std::collections::HashMap;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use aemu_platform::{MIN_FREE_DISK, create_private_file, ensure_private_dir};
use aemu_proxy::MAX_SESSION_FILE;
use time::OffsetDateTime;

use super::bundle::{ANNOTATIONS_DIR, MAX_BUNDLE_ANNOTATIONS, annotation_entry};
use super::model::*;
use super::parts::{
    CAPTURE_EXT, CAPTURES_DIR, FreeSpace, TRAFFIC_DIR, TRAFFIC_EXT, stamp, trace_names,
};
use super::store::*;
use crate::annotations::{Annotations, Installed, MAX_ANNOTATION_BYTES, valid_sha256};
use crate::assessment::{ASSESSMENT_FILE, Assessment, MAX_ASSESSMENT_BYTES};
use crate::lab::{LAB_FILE, LabView, MAX_LAB_FILE_BYTES};

/// The most entries a bundle may hold.
pub const MAX_IMPORT_ENTRIES: usize = 128;
/// Bytes read while parsing a bundle's central directory.
pub(crate) const MAX_IMPORT_DIRECTORY: u64 = 1 << 20;
/// The largest capture part imported (or exported), in bytes.
pub const MAX_CAPTURE_BYTES: u64 = 2 << 30;
/// Every entry's bytes together, in one import.
pub(crate) const MAX_IMPORT_TOTAL: u64 = 32 << 30;
/// Free space is checked again after this many bytes written.
const FREE_EVERY: u64 = 64 << 20;
/// What a bundle may hold besides its entries' bytes (headers, the central
/// directory, compression overhead).
const BUNDLE_SLACK: u64 = 64 << 20;
/// The copy buffer for a part.
const CHUNK: usize = 64 * 1024;
/// A session file's workspace name when its file name can't be one.
const SESSION_NAME: &str = "Imported traffic";

/// The caps on an import. `Default` is decision 10's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportCaps {
    pub entries: usize,
    pub directory: u64,
    pub manifest: u64,
    pub scripts: u64,
    pub notes: u64,
    pub pem: u64,
    pub assessment: u64,
    /// `lab.json` (M7 F18).
    pub lab: u64,
    /// One APK's workbench notes (M7 D13.1).
    pub annotation: u64,
    pub traffic: u64,
    pub capture: u64,
    pub total: u64,
}

impl Default for ImportCaps {
    fn default() -> Self {
        ImportCaps {
            entries: MAX_IMPORT_ENTRIES,
            directory: MAX_IMPORT_DIRECTORY,
            manifest: MAX_MANIFEST_BYTES,
            scripts: MAX_SCRIPTS_BYTES,
            notes: MAX_NOTES_BYTES as u64,
            pem: MAX_PEM_BYTES,
            assessment: MAX_ASSESSMENT_BYTES,
            lab: MAX_LAB_FILE_BYTES,
            annotation: MAX_ANNOTATION_BYTES,
            traffic: MAX_SESSION_FILE,
            capture: MAX_CAPTURE_BYTES,
            total: MAX_IMPORT_TOTAL,
        }
    }
}

/// What an import made and what it left out.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportReport {
    /// The new workspace's id.
    pub id: String,
    pub name: String,
    /// Entries that are not ours, or parts the manifest does not list:
    /// never extracted.
    pub skipped_entries: usize,
    /// Parts the manifest lists that the bundle does not hold (dropped).
    pub missing_parts: Vec<String>,
    /// The notes were cut at `MAX_NOTES_BYTES`.
    pub notes_cut: bool,
    /// `identity.pem` was left out: not one certificate, or not the one
    /// the manifest names.
    pub certificate_dropped: bool,
    /// Made from a traffic recording, not a bundle.
    pub from_session: bool,
    /// The bundle's `assessment.json` (the suppressions) failed its checks,
    /// was over its cap or newer, and was left out whole (also counted in
    /// `skipped_entries`).
    pub assessment_dropped: bool,
    /// The bundle's `lab.json` failed its checks (a plain flag, damage),
    /// was over its cap or newer, and was left out whole (also counted in
    /// `skipped_entries`).
    pub lab_dropped: bool,
    /// APKs whose workbench notes the bundle brought where this computer
    /// had none (M7 D13.1).
    pub annotations_restored: usize,
    /// APKs (their base APK's SHA-256) whose notes here differ from the
    /// bundle's: kept, until the user chooses to replace them
    /// ([`replace_annotations`] with `annotations_from`).
    pub annotations_kept: Vec<String>,
    /// Notes entries that failed their checks and were left out.
    pub annotations_dropped: usize,
    /// The bundle, when `annotations_kept` names any.
    pub annotations_from: Option<PathBuf>,
}

impl std::fmt::Debug for ImportReport {
    // Lengths and counts only: the name and path are the user's.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportReport")
            .field("id", &self.id.len())
            .field("name", &self.name.len())
            .field("skipped_entries", &self.skipped_entries)
            .field("missing_parts", &self.missing_parts.len())
            .field("notes_cut", &self.notes_cut)
            .field("certificate_dropped", &self.certificate_dropped)
            .field("from_session", &self.from_session)
            .field("assessment_dropped", &self.assessment_dropped)
            .field("lab_dropped", &self.lab_dropped)
            .field("annotations_restored", &self.annotations_restored)
            .field("annotations_kept", &self.annotations_kept.len())
            .field("annotations_dropped", &self.annotations_dropped)
            .field(
                "annotations_from",
                &self.annotations_from.as_ref().map(|p| p.as_os_str().len()),
            )
            .finish()
    }
}

/// Imports `src` by its extension (any case): a bundle (`.aemuworkspace`)
/// or a traffic recording (`.aemutraffic`); anything else is refused.
pub(crate) fn import_file(
    store: &WorkspaceStore,
    src: &Path,
    tmp: &Path,
    free: FreeSpace,
) -> Result<ImportReport, WorkspaceError> {
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some(BUNDLE_EXT) => import_bundle(store, src, tmp, free),
        Some(TRAFFIC_EXT) => import_session_file(store, src, tmp, free),
        _ => Err(WorkspaceError::Refused(
            "Choose a workspace (.aemuworkspace) or a traffic recording (.aemutraffic)".into(),
        )),
    }
}

/// A reader that fails once `left` bytes were read (the zip's central
/// directory is parsed through it; afterwards it is lifted).
struct Metered<R> {
    inner: R,
    left: Rc<Cell<u64>>,
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left.get();
        if left == 0 {
            return Err(std::io::Error::other("read budget spent"));
        }
        let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        let n = self.inner.read(buf.get_mut(..want).unwrap_or_default())?;
        self.left.set(left.saturating_sub(n as u64));
        Ok(n)
    }
}

impl<R: Seek> Seek for Metered<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// The staging folder `<tmp>/wsimport-<hex>/`: removed on drop unless it
/// was moved into the store.
struct Staging {
    dir: PathBuf,
    done: bool,
}

impl Staging {
    fn new(tmp: &Path) -> Result<Staging, WorkspaceError> {
        ensure_private_dir(tmp).map_err(|e| io(&e))?;
        plain_dir(tmp)?;
        let dir = tmp.join(format!("{IMPORT_PREFIX}{}", crate::proxy::random_hex()));
        #[cfg_attr(not(unix), allow(unused_mut))] // the mode is set on Unix only
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        // A new folder: never one that was there already (or a link).
        b.create(&dir).map_err(|e| io(&e))?;
        let staging = Staging { dir, done: false };
        ensure_private_dir(&staging.dir).map_err(|e| io(&e))?;
        Ok(staging)
    }

    /// The owner-only folder `sub` in it.
    fn sub(&self, sub: &str) -> Result<PathBuf, WorkspaceError> {
        let dir = self.dir.join(sub);
        ensure_private_dir(&dir).map_err(|e| io(&e))?;
        plain_dir(&dir)?;
        Ok(dir)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.done && plain_dir(&self.dir).is_ok() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Counts what an import reads against the total cap, and checks the free
/// disk space as it writes.
struct Meter {
    free: FreeSpace,
    at: PathBuf,
    left: u64,
    every: u64,
    unchecked: u64,
}

impl Meter {
    fn new(free: FreeSpace, at: &Path, caps: &ImportCaps, every: u64) -> Meter {
        Meter {
            free,
            at: at.to_path_buf(),
            left: caps.total,
            every: every.max(1),
            unchecked: 0,
        }
    }

    /// Refuses unless `needed` bytes and `MIN_FREE_DISK` are free.
    fn ensure_free(&self, needed: u64) -> Result<(), WorkspaceError> {
        let available = (self.free)(&self.at)
            .map_err(|_| WorkspaceError::Refused("The free disk space couldn't be read".into()))?;
        if available < needed.saturating_add(MIN_FREE_DISK) {
            return Err(WorkspaceError::Refused(
                "Not enough free disk space to import this; free some space and try again".into(),
            ));
        }
        Ok(())
    }

    /// `n` more bytes read; `TooLarge` past the total cap.
    fn read(&mut self, n: u64) -> Result<(), WorkspaceError> {
        self.left = self
            .left
            .checked_sub(n)
            .ok_or(WorkspaceError::TooLarge("workspace"))?;
        Ok(())
    }

    /// `n` more bytes written; the free space is checked every `every`.
    fn wrote(&mut self, n: u64) -> Result<(), WorkspaceError> {
        self.unchecked = self.unchecked.saturating_add(n);
        if self.unchecked >= self.every {
            self.unchecked = 0;
            self.ensure_free(0)?;
        }
        Ok(())
    }
}

fn unreadable(what: &str) -> WorkspaceError {
    WorkspaceError::Damaged(format!("{} could not be read", display(what)))
}

/// At most `cap` bytes of `from`, and whether it held more.
fn read_capped_entry(
    from: impl Read,
    cap: u64,
    meter: &mut Meter,
    what: &str,
) -> Result<(Vec<u8>, bool), WorkspaceError> {
    let mut bytes = Vec::new();
    from.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| unreadable(what))?;
    meter.read(bytes.len() as u64)?;
    let over = bytes.len() as u64 > cap;
    bytes.truncate(usize::try_from(cap).unwrap_or(usize::MAX));
    Ok((bytes, over))
}

/// Copies `from` into the new owner-only file `dest`: at most `cap` bytes
/// (refused, naming `what`, beyond). Its size.
fn copy_capped(
    from: &mut dyn Read,
    dest: &Path,
    cap: u64,
    meter: &mut Meter,
    what: &str,
) -> Result<u64, WorkspaceError> {
    let mut to = create_private_file(dest).map_err(|e| io(&e))?;
    let mut from = from.take(cap.saturating_add(1));
    let mut buf = vec![0u8; CHUNK];
    let mut copied = 0u64;
    loop {
        let n = match from.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(unreadable(what)),
        };
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            break;
        };
        copied = copied.saturating_add(n as u64);
        if copied > cap {
            return Err(WorkspaceError::Refused(format!(
                "{} is too large to import",
                display(what)
            )));
        }
        meter.read(n as u64)?;
        to.write_all(chunk).map_err(|e| io(&e))?;
        meter.wrote(n as u64)?;
    }
    to.sync_all().map_err(|e| io(&e))?;
    Ok(copied)
}

/// A plain file to import (not a folder, a link or a FIFO).
fn open_source(src: &Path) -> Result<std::fs::File, WorkspaceError> {
    let meta = std::fs::symlink_metadata(src).map_err(|e| io(&e))?;
    if !meta.is_file() {
        return Err(WorkspaceError::Refused(
            "Choose a file (not a folder or a link)".into(),
        ));
    }
    open_plain(src).map_err(|e| io(&e))
}

/// What a bundle entry is, by its exact name.
enum Kind {
    Manifest,
    Scripts,
    Notes,
    Pem,
    Assessment,
    Lab,
    /// An APK's workbench notes, by its SHA-256.
    Annotations(String),
    Traffic(String),
    Capture(String),
}

/// The part name in `<dir>/<name>.<ext>` when it is one with `prefix`.
fn part_of(entry: &str, dir: &str, ext: &str, prefix: char) -> Option<String> {
    let name = entry
        .strip_prefix(dir)?
        .strip_prefix('/')?
        .strip_suffix(ext)?
        .strip_suffix('.')?;
    is_part_name(name, prefix).then(|| name.to_owned())
}

fn kind_of(entry: &str) -> Option<Kind> {
    match entry {
        MANIFEST_FILE => Some(Kind::Manifest),
        SCRIPTS_FILE => Some(Kind::Scripts),
        NOTES_FILE => Some(Kind::Notes),
        IDENTITY_FILE => Some(Kind::Pem),
        ASSESSMENT_FILE => Some(Kind::Assessment),
        LAB_FILE => Some(Kind::Lab),
        _ => part_of(entry, TRAFFIC_DIR, TRAFFIC_EXT, 't')
            .map(Kind::Traffic)
            .or_else(|| part_of(entry, CAPTURES_DIR, CAPTURE_EXT, 'c').map(Kind::Capture))
            .or_else(|| annotations_of(entry).map(Kind::Annotations)),
    }
}

/// The SHA-256 in `annotations/a-<sha256>.json`, exactly.
fn annotations_of(entry: &str) -> Option<String> {
    let sha = entry
        .strip_prefix(ANNOTATIONS_DIR)?
        .strip_prefix("/a-")?
        .strip_suffix(".json")?;
    (valid_sha256(sha) && annotation_entry(sha) == entry).then(|| sha.to_owned())
}

/// The bundle's entries we may read, by index; the others counted.
#[derive(Default)]
struct Found {
    manifest: Option<usize>,
    scripts: Option<usize>,
    notes: Option<usize>,
    pem: Option<usize>,
    assessment: Option<usize>,
    lab: Option<usize>,
    /// Workbench notes: each APK's SHA-256 and entry, at most
    /// [`MAX_BUNDLE_ANNOTATIONS`] (more are skipped and counted).
    annotations: Vec<(String, usize)>,
    traffic: HashMap<String, usize>,
    captures: HashMap<String, usize>,
    skipped: usize,
}

/// Sorts every entry by its exact name (from the central directory only).
/// An encrypted entry, or one compressed other than stored or deflated,
/// makes the bundle damaged; a folder, a link or a name that is none of
/// ours is skipped and counted.
fn scan<R: Read + Seek>(archive: &zip::ZipArchive<R>) -> Result<Found, WorkspaceError> {
    let mut found = Found::default();
    for index in 0..archive.len() {
        let entry = archive
            .by_index_data(index)
            .map_err(|_| WorkspaceError::Damaged("an entry could not be read".into()))?;
        if entry.encrypted() {
            return Err(WorkspaceError::Damaged("an entry is encrypted".into()));
        }
        if !matches!(
            entry.compression(),
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
        ) {
            return Err(WorkspaceError::Damaged(
                "an entry uses a compression this app doesn't read".into(),
            ));
        }
        let kind = if entry.is_dir() || entry.is_symlink() {
            None
        } else {
            std::str::from_utf8(entry.name_raw()).ok().and_then(kind_of)
        };
        match kind {
            None => found.skipped += 1,
            Some(Kind::Manifest) => found.manifest = Some(index),
            Some(Kind::Scripts) => found.scripts = Some(index),
            Some(Kind::Notes) => found.notes = Some(index),
            Some(Kind::Pem) => found.pem = Some(index),
            Some(Kind::Assessment) => found.assessment = Some(index),
            Some(Kind::Lab) => found.lab = Some(index),
            Some(Kind::Annotations(_)) if found.annotations.len() >= MAX_BUNDLE_ANNOTATIONS => {
                found.skipped += 1;
            }
            Some(Kind::Annotations(sha)) => found.annotations.push((sha, index)),
            Some(Kind::Traffic(name)) => {
                found.traffic.insert(name, index);
            }
            Some(Kind::Capture(name)) => {
                found.captures.insert(name, index);
            }
        }
    }
    Ok(found)
}

/// Entry `index`'s bytes (at most `cap`), and whether it held more.
fn read_index<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    index: usize,
    cap: u64,
    meter: &mut Meter,
    what: &str,
) -> Result<(Vec<u8>, bool), WorkspaceError> {
    let entry = archive.by_index(index).map_err(|_| unreadable(what))?;
    read_capped_entry(entry, cap, meter, what)
}

/// The end-record check's refusal as a workspace error.
fn end_error(e: aemu_proxy::SessionError) -> WorkspaceError {
    use aemu_proxy::SessionError;
    match e {
        SessionError::TooLarge("the file") => WorkspaceError::TooLarge("file"),
        SessionError::TooLarge("the number of entries") => {
            WorkspaceError::TooLarge("number of entries")
        }
        SessionError::TooLarge(_) => WorkspaceError::TooLarge("list of entries"),
        SessionError::Io(e) => WorkspaceError::Io(e),
        _ => WorkspaceError::NotAWorkspace,
    }
}

/// The manifest, read with `from_json`'s checks. `removed_captures` names
/// the other computer's captures, so any value of it is dropped first.
fn manifest_from(bytes: &[u8]) -> Result<WorkspaceManifest, WorkspaceError> {
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| WorkspaceError::NotAWorkspace)?;
    if let Some(fields) = value.as_object_mut() {
        fields.remove("removed_captures");
    }
    let bytes = serde_json::to_vec(&value).map_err(|_| WorkspaceError::NotAWorkspace)?;
    WorkspaceManifest::from_json(&bytes)
}

/// Notes as decision 9 keeps them: decoded lossily, made plain by
/// `sanitize_text` (line breaks and tabs kept), cut at `cap` bytes. The
/// text and whether it was cut.
fn clean_notes(bytes: &[u8], cap: u64) -> (String, bool) {
    let text = crate::sanitize_text(&String::from_utf8_lossy(bytes));
    let (kept, cut) = cut_at(&text, usize::try_from(cap).unwrap_or(usize::MAX));
    (kept.to_owned(), cut)
}

/// Whether `pem` is the public certificate `identity` names: one
/// certificate and nothing else, whose SHA-256 is its fingerprint.
fn is_identity_pem(pem: &str, identity: Option<&IdentityRef>) -> bool {
    identity.is_some_and(|i| {
        pem.starts_with("-----BEGIN CERTIFICATE-----")
            && !pem.contains("PRIVATE KEY")
            && aemu_certs::pem_fingerprint(pem).is_ok_and(|fp| fp == i.fingerprint_sha256)
    })
}

/// Imports the bundle `src` as a new workspace (see the module docs).
/// Blocking.
pub fn import_bundle(
    store: &WorkspaceStore,
    src: &Path,
    tmp: &Path,
    free: FreeSpace,
) -> Result<ImportReport, WorkspaceError> {
    import_bundle_with(store, src, tmp, free, &ImportCaps::default(), FREE_EVERY)
}

/// A part to copy: its entry, folder, extension, name and cap.
type PlannedPart = (usize, &'static str, &'static str, String, u64);

/// A bundle opened for reading.
type Bundle = zip::ZipArchive<std::io::BufReader<Metered<std::fs::File>>>;

/// Opens bundle `src` (a plain file) with the end records checked and its
/// central directory read within the budget, and sorts its entries.
fn open_bundle(src: &Path, caps: &ImportCaps) -> Result<(Bundle, Found), WorkspaceError> {
    let mut file = open_source(src)?;
    aemu_proxy::check_zip_end_records(
        &mut file,
        caps.total.saturating_add(BUNDLE_SLACK),
        caps.entries,
        caps.directory,
    )
    .map_err(end_error)?;
    let budget = Rc::new(Cell::new(caps.directory));
    let metered = Metered {
        inner: file,
        left: Rc::clone(&budget),
    };
    let archive = match zip::ZipArchive::new(std::io::BufReader::new(metered)) {
        Ok(archive) => archive,
        Err(_) if budget.get() == 0 => return Err(WorkspaceError::TooLarge("list of entries")),
        Err(_) => return Err(WorkspaceError::NotAWorkspace),
    };
    budget.set(u64::MAX);
    if archive.len() > caps.entries {
        return Err(WorkspaceError::TooLarge("number of entries"));
    }
    // Two entries of one name: zip tools could disagree on which is meant.
    if archive.has_duplicate_names() {
        return Err(WorkspaceError::Damaged(
            "an entry name is used twice".into(),
        ));
    }
    let found = scan(&archive)?;
    Ok((archive, found))
}

fn import_bundle_with(
    store: &WorkspaceStore,
    src: &Path,
    tmp: &Path,
    free: FreeSpace,
    caps: &ImportCaps,
    every: u64,
) -> Result<ImportReport, WorkspaceError> {
    let (mut archive, mut found) = open_bundle(src, caps)?;
    let mut meter = Meter::new(free, tmp, caps, every);

    // The manifest first: it says whether this is a workspace at all.
    let index = found.manifest.ok_or(WorkspaceError::NotAWorkspace)?;
    let (bytes, over) = read_index(
        &mut archive,
        index,
        caps.manifest,
        &mut meter,
        MANIFEST_FILE,
    )?;
    if over {
        return Err(WorkspaceError::TooLarge("manifest"));
    }
    let mut m = manifest_from(&bytes)?;

    let scripts = match found.scripts {
        Some(index) => {
            let (bytes, over) =
                read_index(&mut archive, index, caps.scripts, &mut meter, SCRIPTS_FILE)?;
            if over {
                return Err(WorkspaceError::TooLarge("scripts file"));
            }
            WorkspaceScripts::from_json(&bytes)?
        }
        None => default_scripts(),
    };
    let (notes, notes_cut) = match found.notes {
        Some(index) => {
            let (bytes, over) =
                read_index(&mut archive, index, caps.notes, &mut meter, NOTES_FILE)?;
            let (text, cut) = clean_notes(&bytes, caps.notes);
            (text, over || cut)
        }
        None => (String::new(), false),
    };
    let mut certificate_dropped = false;
    let pem = match found.pem {
        Some(index) => {
            let (bytes, over) =
                read_index(&mut archive, index, caps.pem, &mut meter, IDENTITY_FILE)?;
            let kept = String::from_utf8(bytes)
                .ok()
                .filter(|pem| !over && is_identity_pem(pem, m.identity.as_ref()));
            certificate_dropped = kept.is_none();
            kept
        }
        None => None,
    };
    // Suppressions (M7 F10): read with `Assessment::from_json`'s checks and
    // written again in our own form. A file that fails them, is over its
    // cap or is newer is left out whole and counted as skipped; the rest of
    // the workspace is imported.
    let mut assessment = None;
    let mut assessment_dropped = false;
    if let Some(index) = found.assessment {
        let (bytes, over) = read_index(
            &mut archive,
            index,
            caps.assessment,
            &mut meter,
            ASSESSMENT_FILE,
        )?;
        let read = match over {
            true => None,
            false => Assessment::from_json(&bytes)
                .and_then(|a| a.to_json().map(|json| (a, json)))
                .ok(),
        };
        match read {
            Some((a, json)) => assessment = (!a.suppressions.is_empty()).then_some(json),
            None => {
                found.skipped += 1;
                assessment_dropped = true;
            }
        }
    }

    // The lab (M7 F18 D18.3): the pack and its progress, read with
    // `LabView::from_json`'s checks (a key named `flag` anywhere refuses
    // it) and written again in our own form. One that fails them, is over
    // its cap or is newer is left out whole and counted as skipped.
    let mut lab = None;
    let mut lab_dropped = false;
    if let Some(index) = found.lab {
        let (bytes, over) = read_index(&mut archive, index, caps.lab, &mut meter, LAB_FILE)?;
        let read = match over {
            true => None,
            false => LabView::from_json(&bytes).and_then(|l| l.to_json()).ok(),
        };
        match read {
            Some(json) => lab = Some(json),
            None => {
                found.skipped += 1;
                lab_dropped = true;
            }
        }
    }

    // The parts the manifest lists and the bundle holds. The other listed
    // ones are dropped and named; unlisted ones are skipped and counted.
    let mut missing_parts = Vec::new();
    m.traffic.retain(|t| {
        let held = found.traffic.contains_key(&t.name);
        if !held {
            missing_parts.push(t.name.clone());
        }
        held
    });
    m.captures.retain(|c| {
        let held = found.captures.contains_key(&c.name);
        if !held {
            missing_parts.push(c.name.clone());
        }
        held
    });
    let mut plan: Vec<PlannedPart> = Vec::new();
    for t in &m.traffic {
        if let Some(index) = found.traffic.remove(&t.name) {
            plan.push((
                index,
                TRAFFIC_DIR,
                TRAFFIC_EXT,
                t.name.clone(),
                caps.traffic,
            ));
        }
    }
    for c in &m.captures {
        if let Some(index) = found.captures.remove(&c.name) {
            plan.push((
                index,
                CAPTURES_DIR,
                CAPTURE_EXT,
                c.name.clone(),
                caps.capture,
            ));
        }
    }
    found.skipped += found.traffic.len() + found.captures.len();

    // What the parts say they hold (each within its cap), against the
    // total and the free space, before anything is written.
    let declared = plan
        .iter()
        .map(|(index, _, _, _, cap)| {
            archive
                .by_index_data(*index)
                .map_or(*cap, |e| e.size().min(*cap))
        })
        .fold(0u64, u64::saturating_add);
    if declared > meter.left {
        return Err(WorkspaceError::TooLarge("workspace"));
    }
    meter.ensure_free(declared)?;

    let staging = Staging::new(tmp)?;
    let mut sizes: HashMap<String, u64> = HashMap::new();
    for (index, sub, ext, name, cap) in plan {
        let dir = staging.sub(sub)?;
        let mut entry = archive.by_index(index).map_err(|_| unreadable(&name))?;
        let size = copy_capped(
            &mut entry,
            &dir.join(format!("{name}.{ext}")),
            cap,
            &mut meter,
            &name,
        )?;
        sizes.insert(name, size);
    }
    // The sizes are what was written, not what the manifest said.
    for t in &mut m.traffic {
        t.bytes = sizes.get(&t.name).copied().unwrap_or(0);
    }
    for c in &mut m.captures {
        c.size = sizes.get(&c.name).copied().unwrap_or(0);
    }

    let scripts = scripts.to_json()?;
    if let Some(bytes) = &assessment {
        write_atomic(&staging.dir, ASSESSMENT_FILE, bytes)?;
    }
    if let Some(bytes) = &lab {
        write_atomic(&staging.dir, LAB_FILE, bytes)?;
    }
    let m = finish(store, staging, m, src, &scripts, &notes, pem.as_deref())?;
    // The workbench notes last, once the workspace is in place: they are
    // outside it, and a failure here leaves the workspace imported.
    let mut restored = 0;
    let mut kept = Vec::new();
    let mut dropped = 0;
    for (sha, index) in &found.annotations {
        match install_annotations(store, &mut archive, *index, sha, caps, &mut meter, false) {
            Ok(Installed::Added) => restored += 1,
            Ok(Installed::Kept) => kept.push(sha.clone()),
            Ok(Installed::Same | Installed::Replaced) => {}
            Err(_) => dropped += 1,
        }
    }
    Ok(ImportReport {
        id: m.id.to_string(),
        name: m.name,
        skipped_entries: found.skipped,
        missing_parts,
        notes_cut,
        certificate_dropped,
        from_session: false,
        assessment_dropped,
        lab_dropped,
        annotations_restored: restored,
        annotations_from: (!kept.is_empty()).then(|| src.to_path_buf()),
        annotations_kept: kept,
        annotations_dropped: dropped,
    })
}

/// Reads entry `index` (APK `sha`'s notes, at most `caps.annotation`
/// bytes) with `Annotations::from_json`'s checks and installs it.
fn install_annotations(
    store: &WorkspaceStore,
    archive: &mut Bundle,
    index: usize,
    sha: &str,
    caps: &ImportCaps,
    meter: &mut Meter,
    replace: bool,
) -> Result<Installed, WorkspaceError> {
    let what = "workbench notes";
    let (bytes, over) = read_index(archive, index, caps.annotation, meter, what)?;
    if over {
        return Err(WorkspaceError::TooLarge("workbench notes"));
    }
    let notes = Annotations::from_json(&bytes).map_err(|_| unreadable(what))?;
    store
        .annotations()
        .install(sha, &notes, replace)
        .map_err(|e| WorkspaceError::Io(e.to_string()))
}

/// Replaces this computer's workbench notes of the APKs `shas` with those
/// of bundle `src`: the user's answer to an import's `annotations_kept`.
/// The bundle is read again with every check. Returns how many were
/// replaced. Blocking.
pub fn replace_annotations(
    store: &WorkspaceStore,
    src: &Path,
    shas: &[String],
) -> Result<usize, WorkspaceError> {
    let caps = ImportCaps::default();
    let (mut archive, found) = open_bundle(src, &caps)?;
    let mut meter = Meter::new(never_short, src, &caps, FREE_EVERY);
    let mut replaced = 0;
    for (sha, index) in &found.annotations {
        if !shas.contains(sha) {
            continue;
        }
        if install_annotations(store, &mut archive, *index, sha, &caps, &mut meter, true)?
            == Installed::Replaced
        {
            replaced += 1;
        }
    }
    Ok(replaced)
}

/// Notes are small (at most 16 MiB each) and replace a file of their own:
/// the free space isn't checked for them.
fn never_short(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

/// Writes the small files into `staging` (the manifest last, with a new
/// id, `origin: Imported` naming `src`'s file name, `created` and
/// `updated` now and no removed captures) and moves it into the store. The manifest as saved.
fn finish(
    store: &WorkspaceStore,
    mut staging: Staging,
    mut m: WorkspaceManifest,
    src: &Path,
    scripts: &[u8],
    notes: &str,
    pem: Option<&str>,
) -> Result<WorkspaceManifest, WorkspaceError> {
    let now = OffsetDateTime::now_utc();
    // A file name that looks like a secret is not kept.
    let file = src
        .file_name()
        .map(|n| display(&n.to_string_lossy()))
        .filter(|n| crate::secrets::rule_ids_in(n).is_empty())
        .unwrap_or_default();
    m.id = store.fresh_id()?;
    m.origin = WorkspaceOrigin::Imported { file, at: now };
    // Created here, now: a Save adds only local captures made since the
    // import, never earlier ones the sender's date would let in.
    m.created = now;
    m.updated = now;
    m.removed_captures.clear();
    let manifest = m.to_json()?;
    write_atomic(&staging.dir, SCRIPTS_FILE, scripts)?;
    write_atomic(&staging.dir, NOTES_FILE, notes.as_bytes())?;
    if let Some(pem) = pem {
        write_atomic(&staging.dir, IDENTITY_FILE, pem.as_bytes())?;
    }
    write_atomic(&staging.dir, MANIFEST_FILE, &manifest)?;
    store.adopt(&staging.dir, &m.id)?;
    staging.done = true;
    WorkspaceManifest::from_json(&manifest)
}

/// Imports the traffic recording `src` as a new workspace with no device:
/// named after the file (when `check_name` takes its stem; "Imported
/// traffic" otherwise), the file as its one traffic part. The copy is
/// checked with `load_session` (spilling into a throwaway `wsimport-`
/// folder), so what is checked is what is kept. Blocking.
pub fn import_session_file(
    store: &WorkspaceStore,
    src: &Path,
    tmp: &Path,
    free: FreeSpace,
) -> Result<ImportReport, WorkspaceError> {
    import_session_with(store, src, tmp, free, &ImportCaps::default(), FREE_EVERY)
}

fn import_session_with(
    store: &WorkspaceStore,
    src: &Path,
    tmp: &Path,
    free: FreeSpace,
    caps: &ImportCaps,
    every: u64,
) -> Result<ImportReport, WorkspaceError> {
    let mut file = open_source(src)?;
    let len = file.metadata().map_err(|e| io(&e))?.len();
    if len > caps.traffic {
        return Err(WorkspaceError::TooLarge("traffic recording"));
    }
    let mut meter = Meter::new(free, tmp, caps, every);
    meter.ensure_free(len)?;
    let staging = Staging::new(tmp)?;
    let part = stamp('t');
    let copy = staging
        .sub(TRAFFIC_DIR)?
        .join(format!("{part}.{TRAFFIC_EXT}"));
    let bytes = copy_capped(
        &mut file,
        &copy,
        caps.traffic,
        &mut meter,
        "The traffic recording",
    )?;
    let spill = tmp.join(format!("{IMPORT_PREFIX}{}", crate::proxy::random_hex()));
    let report = match aemu_proxy::load_session(&copy, spill.clone()) {
        Ok((loaded, report)) => {
            // Its spill folder goes with it.
            drop(loaded);
            report
        }
        Err(e) => {
            if plain_dir(&spill).is_ok() {
                let _ = std::fs::remove_dir_all(&spill);
            }
            return Err(WorkspaceError::Refused(format!(
                "This file is not a traffic recording that can be read: {e}"
            )));
        }
    };
    let name = src
        .file_stem()
        .and_then(|s| check_name(&s.to_string_lossy()).ok())
        .unwrap_or_else(|| SESSION_NAME.to_owned());
    let now = OffsetDateTime::now_utc();
    let m = WorkspaceManifest {
        format: WORKSPACE_FORMAT.into(),
        version: WORKSPACE_VERSION,
        app: format!("AndroidEmulator {}", aemu_platform::app_version()),
        // `finish` sets the id and the origin.
        id: store.fresh_id()?,
        name,
        created: now,
        updated: now,
        origin: WorkspaceOrigin::Local,
        device: None,
        start_snapshot: None,
        identity: None,
        ca_installed: false,
        proxy: WorkspaceProxy {
            on: false,
            upstream: None,
            accept_invalid_upstream: false,
            block_quic: true,
        },
        traffic: vec![TrafficPart {
            name: part,
            saved: now,
            flows: report.flows as u64,
            traces: trace_names(&report),
            bytes,
        }],
        captures: Vec::new(),
        removed_captures: Vec::new(),
    };
    let scripts = default_scripts().to_json()?;
    let m = finish(store, staging, m, src, &scripts, "", None)?;
    Ok(ImportReport {
        id: m.id.to_string(),
        name: m.name,
        skipped_entries: 0,
        missing_parts: Vec::new(),
        notes_cut: false,
        certificate_dropped: false,
        from_session: true,
        annotations_restored: 0,
        annotations_kept: Vec::new(),
        annotations_dropped: 0,
        annotations_from: None,
        assessment_dropped: false,
        lab_dropped: false,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::super::bundle::{ExportOptions, export_workspace};
    use super::super::parts::{CAPTURE_EXT, CAPTURES_DIR, TRAFFIC_DIR, TRAFFIC_EXT};
    use super::*;
    use crate::{MatchMode, Rule, RuleSide, RuleTarget};
    use aemu_platform::AppPaths;
    use aemu_proxy::{FlowState, NewFlow, Origin, Protocol, Transport};
    use std::cell::Cell;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::Arc;
    use time::OffsetDateTime;

    const AWS: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value

    struct Fx {
        dir: tempfile::TempDir,
        paths: AppPaths,
        store: WorkspaceStore,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let store = WorkspaceStore::new(&paths);
        Fx { dir, paths, store }
    }

    fn plenty(_: &Path) -> std::io::Result<u64> {
        Ok(1 << 50)
    }

    fn none_free(_: &Path) -> std::io::Result<u64> {
        Ok(1024)
    }

    thread_local! {
        static FREE_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    /// Plenty at the first check, then too little.
    fn runs_out(_: &Path) -> std::io::Result<u64> {
        let n = FREE_CALLS.with(|c| {
            c.set(c.get() + 1);
            c.get()
        });
        Ok(if n == 1 { 1 << 50 } else { 1024 })
    }

    impl Fx {
        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn import(&self, src: &Path) -> Result<ImportReport, WorkspaceError> {
            import_bundle(&self.store, src, &self.paths.tmp, plenty)
        }

        fn import_capped(
            &self,
            src: &Path,
            caps: &ImportCaps,
        ) -> Result<ImportReport, WorkspaceError> {
            import_bundle_with(&self.store, src, &self.paths.tmp, plenty, caps, FREE_EVERY)
        }

        /// Staging and spill folders in tmp, and half-made workspaces.
        fn leftovers(&self) -> Vec<String> {
            let mut v = Vec::new();
            for dir in [&self.paths.tmp, &self.paths.workspaces] {
                if let Ok(rd) = std::fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if n.starts_with(IMPORT_PREFIX) || n.starts_with('.') {
                            v.push(n);
                        }
                    }
                }
            }
            v
        }

        fn count(&self) -> usize {
            self.store.list().len()
        }

        fn opened(&self, r: &ImportReport) -> (WorkspaceManifest, PathBuf) {
            let id = WorkspaceId::parse(&r.id).unwrap();
            (self.store.load(&id).unwrap(), self.store.dir_of(&id))
        }
    }

    fn manifest(traffic: &[&str], captures: &[&str]) -> WorkspaceManifest {
        let now = OffsetDateTime::now_utc();
        WorkspaceManifest {
            format: WORKSPACE_FORMAT.into(),
            version: WORKSPACE_VERSION,
            app: "AndroidEmulator 1.3.0".into(),
            id: WorkspaceId::parse("0123456789abcdef").unwrap(),
            name: "Their assessment".into(),
            created: now,
            updated: now,
            origin: WorkspaceOrigin::Local,
            device: None,
            start_snapshot: None,
            identity: None,
            ca_installed: false,
            proxy: WorkspaceProxy {
                on: true,
                upstream: None,
                accept_invalid_upstream: false,
                block_quic: true,
            },
            traffic: traffic
                .iter()
                .map(|n| TrafficPart {
                    name: (*n).into(),
                    saved: now,
                    flows: 1,
                    traces: Vec::new(),
                    bytes: 999,
                })
                .collect(),
            captures: captures
                .iter()
                .map(|n| CapturePart {
                    name: (*n).into(),
                    from: "emulator-5554.pcap".into(),
                    size: 999,
                    added: now,
                })
                .collect(),
            removed_captures: Vec::new(),
        }
    }

    fn json(m: &WorkspaceManifest) -> Vec<u8> {
        m.to_json().unwrap()
    }

    /// Writes a zip of `entries` (deflated) at `path`.
    fn zip_at(path: &Path, entries: &[(&str, &[u8])]) {
        let mut z = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, bytes) in entries {
            z.start_file(*name, opts).unwrap();
            z.write_all(bytes).unwrap();
        }
        z.finish().unwrap();
    }

    fn traffic_entry(name: &str) -> String {
        format!("{TRAFFIC_DIR}/{name}.{TRAFFIC_EXT}")
    }

    fn capture_entry(name: &str) -> String {
        format!("{CAPTURES_DIR}/{name}.{CAPTURE_EXT}")
    }

    /// Every file name under `root`, recursively.
    fn all_names(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let meta = std::fs::symlink_metadata(e.path()).unwrap();
                if meta.is_dir() {
                    stack.push(e.path());
                }
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        out
    }

    fn rule(name: &str, find: &str) -> Rule {
        Rule {
            name: name.into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: find.into(),
            replace: "x".into(),
            scope: String::new(),
        }
    }

    /// A session file with `flows` flows at `path`.
    fn session_file(path: &Path, flows: usize) {
        let spill = tempfile::tempdir().unwrap();
        let store =
            aemu_proxy::FlowStore::new(spill.path().join("s"), aemu_proxy::StoreLimits::default());
        for i in 0..flows {
            let id = store.begin(
                NewFlow {
                    started: OffsetDateTime::now_utc(),
                    device: "research_1".into(),
                    conn: 1,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: "example.com".into(),
                    path: format!("/{i}"),
                    protocol: Some(Protocol::Http1),
                    transport: Transport::Tcp,
                    origin: Origin::Device,
                },
                vec![],
            );
            store.respond(id, 200, vec![]);
            store.finish(id, FlowState::Complete);
        }
        aemu_proxy::save_session(&store, &store.ids(), path, "test").unwrap();
    }

    /// A local workspace with an identity, rules, notes and parts, exported
    /// in full to `out.aemuworkspace`.
    fn exported(f: &Fx) -> (WorkspaceId, PathBuf) {
        let keys = Arc::new(aemu_platform::MemoryKeyStore::new());
        let mut certs =
            aemu_certs::CertStore::open(&f.dir.path().join("certs-store"), keys).unwrap();
        let ident = certs.create("Lab CA").unwrap();
        let identity = identity_of(&certs, &ident.to_string()).unwrap();
        let init = NewWorkspace {
            device: None,
            start_snapshot: None,
            identity,
            ca_installed: false,
            proxy: WorkspaceProxy {
                on: false,
                upstream: None,
                accept_invalid_upstream: false,
                block_quic: true,
            },
            scripts: WorkspaceScripts {
                rules: vec![rule("plain", "a"), rule("aws", AWS)],
                intercept: crate::InterceptSettings::default(),
                frida: Vec::new(),
            },
        };
        let m = f.store.create("Assessment", init).unwrap();
        let folder = f.store.dir_of(&m.id);
        let session = f.path("s.aemutraffic");
        session_file(&session, 2);
        let mut m = f.store.load(&m.id).unwrap();
        for (name, sub, ext, bytes) in [
            (
                "t-one",
                TRAFFIC_DIR,
                TRAFFIC_EXT,
                std::fs::read(&session).unwrap(),
            ),
            ("c-one", CAPTURES_DIR, CAPTURE_EXT, vec![1u8; 3000]),
        ] {
            let dir = folder.join(sub);
            aemu_platform::ensure_private_dir(&dir).unwrap();
            std::fs::write(dir.join(format!("{name}.{ext}")), &bytes).unwrap();
            let now = OffsetDateTime::now_utc();
            if sub == TRAFFIC_DIR {
                m.traffic.push(TrafficPart {
                    name: name.into(),
                    saved: now,
                    flows: 2,
                    traces: Vec::new(),
                    bytes: bytes.len() as u64,
                });
            } else {
                m.captures.push(CapturePart {
                    name: name.into(),
                    from: "emulator-5554.pcap".into(),
                    size: bytes.len() as u64,
                    added: now,
                });
            }
        }
        f.store.save_manifest(&m).unwrap();
        f.store
            .set_notes(&m.id, "Login flow checked.\n\tTabbed line.")
            .unwrap();
        let dest = f.path("out.aemuworkspace");
        let opts = ExportOptions {
            traffic: vec!["t-one".into()],
            captures: vec!["c-one".into()],
            notes: true,
            secret_rules: true,
            secret_suppressions: false,
            annotations: vec![],
        };
        export_workspace(&f.store, &m.id, &opts, &dest, &|_, _| {}).unwrap();
        (m.id, dest)
    }

    #[test]
    fn roundtrip_export_import() {
        let f = fx();
        let (old, dest) = exported(&f);
        let r = f.import(&dest).unwrap();
        assert_eq!(r.name, "Assessment");
        assert_eq!(r.skipped_entries, 0);
        assert!(r.missing_parts.is_empty());
        assert!(!r.notes_cut && !r.certificate_dropped && !r.from_session);
        assert_ne!(r.id, old.to_string());
        let new = WorkspaceId::parse(&r.id).unwrap();
        let (m, folder) = f.opened(&r);
        let before = f.store.load(&old).unwrap();
        assert_eq!(m.traffic, before.traffic);
        assert_eq!(m.captures, before.captures);
        assert_eq!(m.identity, before.identity);
        assert_eq!(m.name, before.name);
        // Created at the import, not when the sender made it.
        assert!(m.created >= before.created);
        assert!(matches!(m.origin, WorkspaceOrigin::Imported { at, .. } if at == m.created));
        let old_folder = f.store.dir_of(&old);
        for rel in [
            PathBuf::from(TRAFFIC_DIR).join("t-one.aemutraffic"),
            PathBuf::from(CAPTURES_DIR).join("c-one.pcap"),
            PathBuf::from("identity.pem"),
        ] {
            assert_eq!(
                std::fs::read(folder.join(&rel)).unwrap(),
                std::fs::read(old_folder.join(&rel)).unwrap(),
                "{rel:?}"
            );
        }
        assert_eq!(
            f.store.scripts(&new).unwrap(),
            f.store.scripts(&old).unwrap()
        );
        assert_eq!(f.store.notes(&new).unwrap(), f.store.notes(&old).unwrap());
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&folder), 0o700);
            assert_eq!(mode(&folder.join(TRAFFIC_DIR)), 0o700);
            assert_eq!(mode(&folder.join(CAPTURES_DIR)), 0o700);
            for name in ["workspace.json", "scripts.json", "notes.md", "identity.pem"] {
                assert_eq!(mode(&folder.join(name)), 0o600, "{name}");
            }
            assert_eq!(
                mode(&folder.join(TRAFFIC_DIR).join("t-one.aemutraffic")),
                0o600
            );
        }
        // The imported traffic part opens as a session.
        let spill = f.paths.tmp.join("check");
        let (_, loaded) =
            aemu_proxy::load_session(&folder.join(TRAFFIC_DIR).join("t-one.aemutraffic"), spill)
                .unwrap();
        assert_eq!(loaded.flows, 2);
    }

    fn full_opts() -> ExportOptions {
        ExportOptions {
            traffic: vec!["t-one".into()],
            captures: vec!["c-one".into()],
            notes: true,
            secret_rules: false,
            secret_suppressions: false,
            annotations: vec![],
        }
    }

    const APK_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const APK_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const CHECK: &str = "La/b;->a(Ljava/lang/String;)Z";

    fn renamed(name: &str) -> crate::Annotations {
        let mut a = crate::Annotations::default();
        a.rename(
            &crate::annotations::RenameTarget::Method(CHECK.into()),
            Some(name),
        )
        .unwrap();
        a
    }

    /// M7 T24 (D13.1): an import restores the bundle's workbench notes
    /// where this computer has none, and never replaces existing ones
    /// unasked: they are named, and replaced only by `replace_annotations`.
    #[test]
    fn import_asks_before_replacing() {
        let f = fx();
        let (old, _) = exported(&f);
        let notes = f.store.annotations();
        notes.save(APK_A, &renamed("check")).unwrap();
        notes.save(APK_B, &renamed("verify")).unwrap();
        let dest = f.path("with-notes.aemuworkspace");
        let opts = ExportOptions {
            annotations: vec![APK_A.into(), APK_B.into()],
            ..full_opts()
        };
        export_workspace(&f.store, &old, &opts, &dest, &|_, _| {}).unwrap();
        // Here meanwhile: A changed, B gone.
        notes.save(APK_A, &renamed("mine")).unwrap();
        notes.save(APK_B, &crate::Annotations::default()).unwrap();
        let r = f.import(&dest).unwrap();
        assert_eq!(r.skipped_entries, 0);
        assert_eq!(r.annotations_restored, 1, "B was restored");
        assert_eq!(r.annotations_kept, vec![APK_A.to_owned()]);
        assert_eq!(r.annotations_dropped, 0);
        assert_eq!(r.annotations_from.as_deref(), Some(dest.as_path()));
        assert_eq!(notes.load(APK_B).unwrap(), renamed("verify"));
        assert_eq!(notes.load(APK_A).unwrap(), renamed("mine"), "kept");
        // The user said Replace: only the named ones are.
        assert_eq!(
            replace_annotations(&f.store, &dest, &[APK_A.to_owned()]).unwrap(),
            1
        );
        assert_eq!(notes.load(APK_A).unwrap(), renamed("check"));
        // A second import finds nothing to ask about.
        let r = f.import(&dest).unwrap();
        assert!(r.annotations_kept.is_empty());
        assert_eq!(r.annotations_from, None);
        assert!(!format!("{r:?}").contains("with-notes"), "{r:?}");
    }

    /// Fix round 1: a workspace at its part caps with notes for 64 apps
    /// still exports a bundle the import takes: the preview offers only as
    /// many apps as entries are left under `MAX_IMPORT_ENTRIES` (the rest
    /// counted as left out), and an export asking for more is refused.
    #[test]
    fn full_workspace_with_notes_still_imports() {
        use super::super::bundle::export_preview;
        let f = fx();
        let (id, _) = exported(&f);
        let folder = f.store.dir_of(&id);
        let mut m = f.store.load(&id).unwrap();
        let now = OffsetDateTime::now_utc();
        for n in m.traffic.len()..MAX_TRAFFIC_PARTS {
            let name = format!("t-n{n}");
            std::fs::write(
                folder
                    .join(TRAFFIC_DIR)
                    .join(format!("{name}.{TRAFFIC_EXT}")),
                b"PK",
            )
            .unwrap();
            m.traffic.push(TrafficPart {
                name,
                saved: now,
                flows: 0,
                traces: Vec::new(),
                bytes: 2,
            });
        }
        for n in m.captures.len()..MAX_CAPTURE_PARTS {
            let name = format!("c-n{n}");
            std::fs::write(
                folder
                    .join(CAPTURES_DIR)
                    .join(format!("{name}.{CAPTURE_EXT}")),
                b"pc",
            )
            .unwrap();
            m.captures.push(CapturePart {
                name,
                from: "emulator-5554.pcap".into(),
                size: 2,
                added: now,
            });
        }
        f.store.save_manifest(&m).unwrap();
        f.store.set_notes(&id, "Checked.").unwrap();
        // A lab too (M7 F18): one more small entry.
        f.store.load_lab(&id, &lab_pack_file(&f)).unwrap();
        let notes = f.store.annotations();
        for n in 0..MAX_BUNDLE_ANNOTATIONS {
            notes.save(&format!("{n:064x}"), &renamed("check")).unwrap();
        }
        let p = export_preview(&f.store, &id, &f.paths.avd_home).unwrap();
        let parts = MAX_TRAFFIC_PARTS + MAX_CAPTURE_PARTS;
        let room = MAX_IMPORT_ENTRIES - parts - 6;
        assert_eq!(p.annotation_apps.len(), room);
        assert_eq!(p.annotation_apps_left_out, MAX_BUNDLE_ANNOTATIONS - room);
        let mut opts = ExportOptions {
            traffic: m.traffic.iter().map(|t| t.name.clone()).collect(),
            captures: m.captures.iter().map(|c| c.name.clone()).collect(),
            notes: true,
            secret_rules: true,
            secret_suppressions: true,
            annotations: p.annotation_apps.iter().map(|a| a.sha256.clone()).collect(),
        };
        let dest = f.path("full.aemuworkspace");
        export_workspace(&f.store, &id, &opts, &dest, &|_, _| {}).unwrap();
        let r = f.import(&dest).unwrap();
        assert_eq!(r.skipped_entries, 0);
        // One more app than there is room for: refused, nothing written.
        let extra = (0..MAX_BUNDLE_ANNOTATIONS)
            .map(|n| format!("{n:064x}"))
            .find(|sha| !opts.annotations.contains(sha))
            .unwrap();
        opts.annotations.push(extra);
        let dest = f.path("over.aemuworkspace");
        assert!(matches!(
            export_workspace(&f.store, &id, &opts, &dest, &|_, _| {}),
            Err(WorkspaceError::Refused(_))
        ));
        assert!(!dest.exists());
    }

    /// A damaged notes entry is left out and counted; the rest imports.
    #[test]
    fn damaged_annotations_entry_dropped_and_counted() {
        let f = fx();
        let src = f.path("damaged.aemuworkspace");
        let m = manifest(&[], &[]);
        let file = std::fs::File::create(&src).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let o = zip::write::SimpleFileOptions::default();
        zip.start_file(MANIFEST_FILE, o).unwrap();
        zip.write_all(&m.to_json().unwrap()).unwrap();
        zip.start_file(format!("annotations/a-{APK_A}.json"), o)
            .unwrap();
        zip.write_all(b"{not json").unwrap();
        zip.start_file("annotations/a-short.json", o).unwrap();
        zip.write_all(b"{}").unwrap();
        zip.finish().unwrap();
        let r = f.import(&src).unwrap();
        assert_eq!(r.annotations_dropped, 1);
        assert_eq!(r.skipped_entries, 1, "a name that isn't ours");
        assert_eq!(r.annotations_restored, 0);
        assert!(!f.store.annotations().path(APK_A).unwrap().exists());
    }

    /// M7 T21: suppressions travel in `assessment.json`; those that look
    /// like secrets only when secret-looking items are included.
    #[test]
    fn export_and_import_carry_assessment_json() {
        use crate::assessment::{ASSESSMENT_FILE, SuppressKey};
        let f = fx();
        let (old, _) = exported(&f);
        let plain_key = SuppressKey::finding(crate::FindingKind::Cleartext, "a.example", "/x/1");
        let secret_key = SuppressKey::note("com.a", "n");
        f.store
            .suppress(&old, plain_key.clone(), "staging host only")
            .unwrap();
        f.store
            .suppress(&old, secret_key.clone(), &format!("test key {AWS}"))
            .unwrap();
        let dest = f.path("with-assessment.aemuworkspace");
        export_workspace(&f.store, &old, &full_opts(), &dest, &|_, _| {}).unwrap();
        let r = f.import(&dest).unwrap();
        assert_eq!(r.skipped_entries, 0);
        let new = WorkspaceId::parse(&r.id).unwrap();
        let got = f.store.suppressions(&new).unwrap();
        assert_eq!(got.len(), 1, "the secret-looking one is left out");
        assert_eq!(got[0].key, plain_key);
        assert_eq!(got[0].reason, "staging host only");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = f.store.dir_of(&new).join(ASSESSMENT_FILE);
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Included on purpose: both come back unchanged.
        let dest = f.path("with-secret.aemuworkspace");
        let opts = ExportOptions {
            secret_suppressions: true,
            ..full_opts()
        };
        export_workspace(&f.store, &old, &opts, &dest, &|_, _| {}).unwrap();
        let r = f.import(&dest).unwrap();
        let new = WorkspaceId::parse(&r.id).unwrap();
        assert_eq!(
            f.store.suppressions(&new).unwrap(),
            f.store.suppressions(&old).unwrap()
        );
        // No suppressions: no entry.
        f.store.unsuppress(&old, &plain_key).unwrap();
        f.store.unsuppress(&old, &secret_key).unwrap();
        let dest = f.path("without.aemuworkspace");
        export_workspace(&f.store, &old, &full_opts(), &dest, &|_, _| {}).unwrap();
        let mut z = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
        assert!(z.by_name(ASSESSMENT_FILE).is_err());
    }

    /// A lab pack file with two challenges (flags `FLAG{one-…}`, `FLAG{two-…}`).
    fn lab_pack_file(f: &Fx) -> PathBuf {
        let draft = crate::lab::PackDraft {
            title: "Lab".into(),
            author: "T".into(),
            description: String::new(),
            apps: vec![],
            challenges: ["c1", "c2"]
                .iter()
                .map(|id| crate::lab::DraftChallenge {
                    id: (*id).into(),
                    title: format!("Challenge {id}"),
                    description: String::new(),
                    flag_format: None,
                    hints: vec!["h1".into(), "h2".into()],
                })
                .collect(),
            flags: vec![
                zeroize::Zeroizing::new("FLAG{one-7d2c9a}".into()),
                zeroize::Zeroizing::new("FLAG{two-41be03}".into()),
            ],
        };
        let path = f.path("lab.aemulab");
        crate::lab::save_pack(draft, &path).unwrap();
        path
    }

    /// M7 D18.3: a workspace export includes `lab.json`; an imported
    /// workspace keeps the progress (the notes go with the notes tick).
    #[test]
    fn progress_survives_export_import() {
        use crate::lab::{FlagCheck, LAB_FILE};
        let f = fx();
        let (old, _) = exported(&f);
        let src = lab_pack_file(&f);
        f.store.load_lab(&old, &src).unwrap();
        let (check, _) = f
            .store
            .submit_flag(
                &old,
                "c1",
                &crate::SecretText::new("FLAG{one-7d2c9a}".into()),
            )
            .unwrap();
        assert_eq!(check, FlagCheck::Correct);
        f.store.reveal_hint(&old, "c2").unwrap();
        f.store
            .set_lab_notes(&old, "c2", "found in shared prefs")
            .unwrap();
        let want = f.store.lab(&old).unwrap().unwrap();

        let dest = f.path("with-lab.aemuworkspace");
        export_workspace(&f.store, &old, &full_opts(), &dest, &|_, _| {}).unwrap();
        let r = f.import(&dest).unwrap();
        assert_eq!(r.skipped_entries, 0);
        let new = WorkspaceId::parse(&r.id).unwrap();
        assert_eq!(f.store.lab(&new).unwrap().unwrap(), want);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = f.store.dir_of(&new).join(LAB_FILE);
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // The imported workspace goes on from there.
        let (check, view) = f
            .store
            .submit_flag(
                &new,
                "c2",
                &crate::SecretText::new("FLAG{two-41be03}".into()),
            )
            .unwrap();
        assert_eq!(check, FlagCheck::Correct);
        assert_eq!(view.solved(), 2);

        // Without the notes tick the lab still goes, its notes don't.
        let dest = f.path("no-notes.aemuworkspace");
        let opts = ExportOptions {
            notes: false,
            ..full_opts()
        };
        export_workspace(&f.store, &old, &opts, &dest, &|_, _| {}).unwrap();
        let r = f.import(&dest).unwrap();
        let got = f
            .store
            .lab(&WorkspaceId::parse(&r.id).unwrap())
            .unwrap()
            .unwrap();
        assert!(got.progress.challenges.iter().all(|p| p.notes.is_empty()));
        assert!(got.progress.challenges[0].solved_at.is_some());
        assert_eq!(got.progress.challenges[1].hints_revealed, 1);
    }

    /// The export preview counts the lab's notes with the notes and names
    /// their secret kinds, never their text.
    #[test]
    fn lab_notes_in_export_preview() {
        let f = fx();
        let (old, _) = exported(&f);
        let before = super::super::bundle::export_preview(&f.store, &old, f.dir.path()).unwrap();
        f.store.load_lab(&old, &lab_pack_file(&f)).unwrap();
        f.store
            .set_lab_notes(&old, "c1", &format!("key {AWS}"))
            .unwrap();
        let p = super::super::bundle::export_preview(&f.store, &old, f.dir.path()).unwrap();
        assert_eq!(p.notes_bytes, before.notes_bytes + 4 + AWS.len());
        assert!(!p.notes_secret_kinds.is_empty());
        assert!(!format!("{p:?}").contains(AWS));
    }

    /// A hostile `lab.json` in a bundle (a plain flag key, damage) is left
    /// out whole and counted; the workspace is imported.
    #[test]
    fn hostile_lab_json_in_bundle_left_out() {
        use crate::lab::LAB_FILE;
        let f = fx();
        let m = json(&manifest(&[], &[]));
        let pack = std::fs::read(lab_pack_file(&f)).unwrap();
        let good = format!(
            r#"{{"version":1,"pack":{},"progress":[]}}"#,
            String::from_utf8(pack).unwrap()
        );
        let with_flag = good.replacen(r#""id": "c1","#, r#""id": "c1", "flag": "FLAG{x}","#, 1);
        assert_ne!(good, with_flag);
        for (bytes, kept) in [
            (good.as_bytes(), true),
            (with_flag.as_bytes(), false),
            (&b"{not json"[..], false),
        ] {
            let src = f.path("lab-in.aemuworkspace");
            let _ = std::fs::remove_file(&src);
            zip_at(&src, &[(MANIFEST_FILE, &m[..]), (LAB_FILE, bytes)]);
            let r = f.import(&src).unwrap();
            let id = WorkspaceId::parse(&r.id).unwrap();
            assert_eq!(f.store.lab(&id).unwrap().is_some(), kept);
            assert_eq!(r.skipped_entries, usize::from(!kept));
            assert_eq!(r.lab_dropped, !kept);
        }
    }

    /// The names an M5 (1.4.0) import reads; everything else it skips and
    /// counts (`kind_of` as it was before M7).
    fn known_to_1_4(entry: &str) -> bool {
        matches!(
            entry,
            MANIFEST_FILE | SCRIPTS_FILE | NOTES_FILE | IDENTITY_FILE
        ) || part_of(entry, TRAFFIC_DIR, TRAFFIC_EXT, 't').is_some()
            || part_of(entry, CAPTURES_DIR, CAPTURE_EXT, 'c').is_some()
    }

    /// Spec §10: the bundle stays format 1 and 1.4.0 skips the new entry.
    #[test]
    fn bundle_1_5_imports_under_1_4_rules() {
        use crate::assessment::{ASSESSMENT_FILE, SuppressKey};
        let f = fx();
        let (old, _) = exported(&f);
        f.store
            .suppress(&old, SuppressKey::note("com.a", "n"), "fine")
            .unwrap();
        let dest = f.path("v15.aemuworkspace");
        export_workspace(&f.store, &old, &full_opts(), &dest, &|_, _| {}).unwrap();
        let mut z = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
        let mut unknown = Vec::new();
        for i in 0..z.len() {
            let e = z.by_index(i).unwrap();
            // Nothing 1.4.0 would call damaged.
            assert!(!e.encrypted());
            assert!(matches!(
                e.compression(),
                zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
            ));
            assert!(!e.is_dir() && !e.is_symlink());
            let name = String::from_utf8_lossy(e.name_raw()).into_owned();
            if !known_to_1_4(&name) {
                unknown.push(name);
            }
        }
        assert_eq!(unknown, [ASSESSMENT_FILE]);
        // The manifest is the same format and version 1.4.0 reads.
        let mut bytes = Vec::new();
        z.by_name(MANIFEST_FILE)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        let m = WorkspaceManifest::from_json(&bytes).unwrap();
        assert_eq!(m.format, WORKSPACE_FORMAT);
        assert_eq!(m.version, WORKSPACE_VERSION);
        assert_eq!(WORKSPACE_VERSION, 1);
        // The same mechanism here: a name this version doesn't know (a
        // later version's file) is skipped and counted, the rest imported.
        let entries: Vec<(String, Vec<u8>)> = (0..z.len())
            .map(|i| {
                let mut e = z.by_index(i).unwrap();
                let mut b = Vec::new();
                e.read_to_end(&mut b).unwrap();
                (String::from_utf8_lossy(e.name_raw()).into_owned(), b)
            })
            .chain([("future.json".to_owned(), b"{}".to_vec())])
            .collect();
        let later = f.path("later.aemuworkspace");
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        zip_at(&later, &refs);
        let r = f.import(&later).unwrap();
        assert_eq!(r.skipped_entries, 1);
        assert_eq!(
            f.store
                .suppressions(&WorkspaceId::parse(&r.id).unwrap())
                .unwrap()
                .len(),
            1
        );
    }

    /// A hostile `assessment.json` in a bundle never panics: it is either
    /// read within its rules or left out (counted as skipped), and the rest
    /// of the workspace is imported.
    #[test]
    fn assessment_json_mutations_never_panic() {
        use crate::assessment::{ASSESSMENT_FILE, Assessment, SuppressKey};
        let f = fx();
        let mut a = Assessment::default();
        a.suppress(
            SuppressKey::reject("com.a", "h.example", &crate::RejectReason::Unknown),
            "fine",
            OffsetDateTime::now_utc(),
        )
        .unwrap();
        let base = a.to_json().unwrap();
        let m = json(&manifest(&[], &[]));
        let mut seed: u64 = 0x1a55_e55e;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut dropped = 0;
        for round in 0..150 {
            let mut bytes = base.clone();
            for _ in 0..(1 + next() % 6) {
                let at = (next() as usize) % (bytes.len() + 1);
                match next() % 3 {
                    0 => bytes.insert(at, next() as u8),
                    1 if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ if at < bytes.len() => bytes[at] = next() as u8,
                    _ => {}
                }
            }
            if round % 10 == 0 {
                bytes.truncate((next() as usize) % (bytes.len() + 1));
            }
            let src = f.path(&format!("m{round}.aemuworkspace"));
            zip_at(&src, &[(MANIFEST_FILE, &m), (ASSESSMENT_FILE, &bytes)]);
            let r = f.import(&src).unwrap();
            let id = WorkspaceId::parse(&r.id).unwrap();
            match Assessment::from_json(&bytes) {
                Ok(want) => {
                    assert_eq!(r.skipped_entries, 0);
                    assert!(!r.assessment_dropped);
                    assert_eq!(f.store.suppressions(&id).unwrap(), want.suppressions);
                }
                Err(_) => {
                    dropped += 1;
                    // Counted as skipped, and said as itself (T22).
                    assert_eq!(r.skipped_entries, 1);
                    assert!(r.assessment_dropped);
                    assert!(f.store.suppressions(&id).unwrap().is_empty());
                    assert!(!f.store.dir_of(&id).join(ASSESSMENT_FILE).exists());
                }
            }
        }
        assert!(dropped > 0);
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
    }

    /// "Include N rules that look like they hold secrets" makes a file this
    /// app imports: the rules and the pause condition come back as they
    /// were (scripts are checked for size and validity, not for secrets).
    #[test]
    fn secret_rules_exported_on_purpose_import_unchanged() {
        let f = fx();
        let (old, _) = exported(&f);
        let mut s = f.store.scripts(&old).unwrap();
        assert!(
            s.rules.iter().any(|r| r.find == AWS),
            "a secret-looking rule"
        );
        s.intercept.pause_when = format!("host:{AWS}.example");
        f.store.set_scripts(&old, &s).unwrap();
        let dest = f.path("with-secrets.aemuworkspace");
        let opts = ExportOptions {
            traffic: vec!["t-one".into()],
            captures: vec!["c-one".into()],
            notes: true,
            secret_rules: true,
            secret_suppressions: false,
            annotations: vec![],
        };
        export_workspace(&f.store, &old, &opts, &dest, &|_, _| {}).unwrap();
        let r = f.import(&dest).unwrap();
        let new = WorkspaceId::parse(&r.id).unwrap();
        assert_eq!(f.store.scripts(&new).unwrap(), s);
        assert!(r.missing_parts.is_empty());
        assert_eq!(f.opened(&r).0.traffic.len(), 1);
    }

    #[test]
    fn newer_version_refused_naming_it() {
        let f = fx();
        let mut v: serde_json::Value = serde_json::from_slice(&json(&manifest(&[], &[]))).unwrap();
        v["version"] = 2.into();
        let p = f.path("new.aemuworkspace");
        zip_at(&p, &[("workspace.json", &serde_json::to_vec(&v).unwrap())]);
        let e = f.import(&p).unwrap_err();
        assert_eq!(e, WorkspaceError::NewerVersion(2));
        assert!(e.to_string().contains("newer version"), "{e}");
        assert!(e.to_string().contains('2'), "{e}");
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn not_a_zip_is_not_a_workspace() {
        let f = fx();
        let p = f.path("text.aemuworkspace");
        std::fs::write(&p, "just some text, not a zip").unwrap();
        assert_eq!(f.import(&p).unwrap_err(), WorkspaceError::NotAWorkspace);
        // A zip without a manifest, and one of another format.
        zip_at(&p, &[("notes.md", b"hello")]);
        assert_eq!(f.import(&p).unwrap_err(), WorkspaceError::NotAWorkspace);
        let mut v: serde_json::Value = serde_json::from_slice(&json(&manifest(&[], &[]))).unwrap();
        v["format"] = "aemu-traffic".into();
        zip_at(&p, &[("workspace.json", &serde_json::to_vec(&v).unwrap())]);
        assert_eq!(f.import(&p).unwrap_err(), WorkspaceError::NotAWorkspace);
        // An empty file, a folder and (on Unix) a link and a FIFO.
        std::fs::write(&p, b"").unwrap();
        assert!(f.import(&p).is_err());
        assert!(f.import(f.dir.path()).is_err());
        #[cfg(unix)]
        {
            let real = f.path("real.aemuworkspace");
            let (_, dest) = exported(&f);
            std::fs::rename(&dest, &real).unwrap();
            let link = f.path("link.aemuworkspace");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(f.import(&link).is_err());
            let fifo = f.path("fifo.aemuworkspace");
            let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            assert!(f.import(&fifo).is_err());
        }
        assert_eq!(f.count(), 1, "only the exported workspace");
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn traversal_and_absolute_names_are_skipped() {
        let f = fx();
        let m = json(&manifest(&[], &[]));
        let p = f.path("evil.aemuworkspace");
        zip_at(
            &p,
            &[
                ("workspace.json", &m),
                ("../x", b"up"),
                ("/etc/x", b"abs"),
                ("C:\\x", b"drive"),
                ("traffic/t-a/../../x.aemutraffic", b"dots"),
                ("traffic/../workspace.json", b"{}"),
            ],
        );
        let r = f.import(&p).unwrap();
        assert_eq!(r.skipped_entries, 5);
        let names = all_names(f.dir.path());
        assert!(
            !names
                .iter()
                .any(|n| n == "x" || n.contains("x.aemutraffic")),
            "{names:?}"
        );
        let (_, folder) = f.opened(&r);
        let mut inside = all_names(&folder);
        inside.sort();
        assert_eq!(
            inside,
            ["notes.md", "scripts.json", "workspace.json"],
            "only our own files"
        );
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn symlink_entries_are_skipped_never_followed() {
        let f = fx();
        let secret = f.path("secret.txt");
        std::fs::write(&secret, b"must not be copied").unwrap();
        let m = json(&manifest(&["t-one"], &[]));
        let p = f.path("links.aemuworkspace");
        let mut z = zip::ZipWriter::new(std::fs::File::create(&p).unwrap());
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        z.start_file("workspace.json", opts).unwrap();
        z.write_all(&m).unwrap();
        // Links under our own names: a listed part and the notes.
        let target = secret.to_string_lossy().into_owned();
        z.add_symlink(traffic_entry("t-one"), &target, opts)
            .unwrap();
        z.add_symlink("notes.md", &target, opts).unwrap();
        z.finish().unwrap();
        let r = f.import(&p).unwrap();
        assert_eq!(r.skipped_entries, 2);
        assert_eq!(r.missing_parts, ["t-one"]);
        let (m, folder) = f.opened(&r);
        assert!(m.traffic.is_empty());
        assert_eq!(f.store.notes(&m.id).unwrap(), "");
        let mut stack = vec![folder];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let meta = std::fs::symlink_metadata(e.path()).unwrap();
                assert!(!meta.file_type().is_symlink(), "{:?}", e.path());
                if meta.is_dir() {
                    stack.push(e.path());
                } else {
                    assert_ne!(std::fs::read(e.path()).unwrap(), b"must not be copied");
                }
            }
        }
        assert!(f.leftovers().is_empty());
    }

    /// A zip64 end (record, locator, end record) declaring `entries`, with
    /// the central directory at `cd_offset` of `cd_size` bytes; the
    /// locator points at `points_at`.
    fn zip64_end(points_at: u64, entries: u64, cd_size: u64, cd_offset: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x06\x06");
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(b"PK\x06\x07");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&points_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        // A small count here: only the zip64 record says more.
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// A real bundle with its end record swapped for a forged zip64 end.
    fn forged(f: &Fx, name: &str, entries: u64, locator_off: u64) -> PathBuf {
        let p = f.path(name);
        zip_at(&p, &[("workspace.json", &json(&manifest(&[], &[])))]);
        let mut bytes = std::fs::read(&p).unwrap();
        let eocd = bytes.split_off(bytes.len() - 22);
        let le32 =
            |b: &[u8], at: usize| u64::from(u32::from_le_bytes(b[at..at + 4].try_into().unwrap()));
        let (cd_size, cd_offset) = (le32(&eocd, 12), le32(&eocd, 16));
        let at = bytes.len() as u64;
        bytes.extend_from_slice(&zip64_end(
            at.saturating_sub(locator_off),
            entries,
            cd_size,
            cd_offset,
        ));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn forged_zip64_end_records_are_refused_before_the_zip_crate() {
        let f = fx();
        // 85 million entries declared: refused by the count, quickly.
        let huge = forged(&f, "huge.aemuworkspace", 85_000_000, 0);
        let started = std::time::Instant::now();
        assert_eq!(
            f.import(&huge).unwrap_err(),
            WorkspaceError::TooLarge("number of entries")
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // A locator that doesn't point at the record right before it.
        let astray = forged(&f, "astray.aemuworkspace", 1, 1000);
        assert_eq!(
            f.import(&astray).unwrap_err(),
            WorkspaceError::NotAWorkspace
        );
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn unlisted_entry_skipped_and_counted() {
        let f = fx();
        let m = json(&manifest(&["t-one"], &[]));
        let p = f.path("extra.aemuworkspace");
        zip_at(
            &p,
            &[
                ("workspace.json", &m),
                (&traffic_entry("t-one"), b"one"),
                (&traffic_entry("t-two"), b"two"),
                (&capture_entry("c-one"), b"cap"),
                ("readme.txt", b"hi"),
                ("traffic/", b""),
            ],
        );
        let r = f.import(&p).unwrap();
        assert_eq!(r.skipped_entries, 4);
        let (m, folder) = f.opened(&r);
        assert_eq!(m.traffic.len(), 1);
        assert_eq!(m.traffic[0].bytes, 3, "the size is what was written");
        assert!(m.captures.is_empty());
        assert_eq!(all_names(&folder.join(TRAFFIC_DIR)), ["t-one.aemutraffic"]);
        assert!(!folder.join(CAPTURES_DIR).exists());
    }

    #[test]
    fn listed_part_missing_is_dropped_with_note() {
        let f = fx();
        let m = json(&manifest(&["t-one", "t-two"], &["c-one"]));
        let p = f.path("partial.aemuworkspace");
        zip_at(
            &p,
            &[("workspace.json", &m), (&traffic_entry("t-two"), b"two")],
        );
        let r = f.import(&p).unwrap();
        assert_eq!(r.missing_parts, ["t-one", "c-one"]);
        let (m, _) = f.opened(&r);
        assert_eq!(
            m.traffic
                .iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>(),
            ["t-two"]
        );
        assert!(m.captures.is_empty());
    }

    #[test]
    fn duplicate_entry_names_are_damaged() {
        let f = fx();
        let m = json(&manifest(&[], &[]));
        let p = f.path("dup.aemuworkspace");
        zip_at(
            &p,
            &[
                ("workspace.json", &m),
                ("notes.md", b"a"),
                ("notes.mX", b"b"),
            ],
        );
        let mut bytes = std::fs::read(&p).unwrap();
        let mut n = 0;
        for i in 0..bytes.len() - 8 {
            if &bytes[i..i + 8] == b"notes.mX" {
                bytes[i + 7] = b'd';
                n += 1;
            }
        }
        assert_eq!(n, 2, "the local and the central header");
        std::fs::write(&p, &bytes).unwrap();
        assert!(
            matches!(f.import(&p), Err(WorkspaceError::Damaged(_))),
            "{:?}",
            f.import(&p)
        );
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn encrypted_or_unsupported_entries_are_damaged() {
        let f = fx();
        let m = json(&manifest(&[], &[]));
        let p = f.path("odd.aemuworkspace");
        zip_at(&p, &[("workspace.json", &m), ("notes.md", b"a")]);
        let clean = std::fs::read(&p).unwrap();
        // The general purpose flag's encryption bit, and the compression
        // method (bzip2), in both headers of the second entry.
        for (field, value) in [(6usize, 0x01u8), (8, 12)] {
            let mut bytes = clean.clone();
            let mut patched = 0;
            for (sig, off) in [(b"PK\x03\x04", 0usize), (b"PK\x01\x02", 2)] {
                let at: Vec<usize> = (0..bytes.len() - 4)
                    .filter(|&i| &bytes[i..i + 4] == sig)
                    .collect();
                let i = at[1];
                bytes[i + field + off] |= value;
                patched += 1;
            }
            assert_eq!(patched, 2);
            std::fs::write(&p, &bytes).unwrap();
            let e = f.import(&p).unwrap_err();
            assert!(matches!(e, WorkspaceError::Damaged(_)), "{e:?}");
        }
        assert_eq!(f.count(), 0);
    }

    #[test]
    fn entry_count_over_cap_refused() {
        let f = fx();
        let m = json(&manifest(&[], &[]));
        let names: Vec<String> = (0..200).map(|i| format!("junk-{i}")).collect();
        let mut entries: Vec<(&str, &[u8])> = vec![("workspace.json", &m)];
        entries.extend(names.iter().map(|n| (n.as_str(), &b"x"[..])));
        let p = f.path("many.aemuworkspace");
        zip_at(&p, &entries);
        let e = f.import(&p).unwrap_err();
        assert!(matches!(e, WorkspaceError::TooLarge(_)), "{e:?}");
        // Small caps: ten entries over a cap of five.
        zip_at(&p, &entries[..10]);
        let caps = ImportCaps {
            entries: 5,
            ..ImportCaps::default()
        };
        assert!(matches!(
            f.import_capped(&p, &caps),
            Err(WorkspaceError::TooLarge(_))
        ));
        assert!(f.import(&p).is_ok(), "ten are fine by default");
    }

    #[test]
    fn capture_bomb_stops_at_cap() {
        let f = fx();
        let m = json(&manifest(&[], &["c-bomb"]));
        let p = f.path("bomb.aemuworkspace");
        let zeros = vec![0u8; 8 << 20];
        zip_at(
            &p,
            &[("workspace.json", &m), (&capture_entry("c-bomb"), &zeros)],
        );
        assert!(std::fs::metadata(&p).unwrap().len() < 64 * 1024);
        let caps = ImportCaps {
            capture: 64 * 1024,
            ..ImportCaps::default()
        };
        let e = f.import_capped(&p, &caps).unwrap_err();
        assert!(e.to_string().contains("c-bomb"), "{e}");
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
        // A traffic part the same.
        let m = json(&manifest(&["t-bomb"], &[]));
        zip_at(
            &p,
            &[("workspace.json", &m), (&traffic_entry("t-bomb"), &zeros)],
        );
        let caps = ImportCaps {
            traffic: 64 * 1024,
            ..ImportCaps::default()
        };
        let e = f.import_capped(&p, &caps).unwrap_err();
        assert!(e.to_string().contains("t-bomb"), "{e}");
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn manifest_over_cap_refused() {
        let f = fx();
        let mut m = json(&manifest(&[], &[]));
        // Valid JSON, 300 KiB of white space.
        m.extend(std::iter::repeat_n(b' ', 300 * 1024));
        let p = f.path("big.aemuworkspace");
        zip_at(&p, &[("workspace.json", &m)]);
        assert_eq!(
            f.import(&p).unwrap_err(),
            WorkspaceError::TooLarge("manifest")
        );
        // Scripts over their cap likewise.
        let mut s = b"{}".to_vec();
        s.extend(std::iter::repeat_n(b' ', (1 << 20) + 10));
        zip_at(
            &p,
            &[
                ("workspace.json", &json(&manifest(&[], &[]))),
                ("scripts.json", &s),
            ],
        );
        assert_eq!(
            f.import(&p).unwrap_err(),
            WorkspaceError::TooLarge("scripts file")
        );
        assert_eq!(f.count(), 0);
    }

    #[test]
    fn total_over_cap_refused() {
        let f = fx();
        let m = json(&manifest(&["t-one", "t-two"], &[]));
        let p = f.path("total.aemuworkspace");
        let part = vec![5u8; 8 * 1024];
        zip_at(
            &p,
            &[
                ("workspace.json", &m),
                (&traffic_entry("t-one"), &part),
                (&traffic_entry("t-two"), &part),
            ],
        );
        let caps = ImportCaps {
            total: 12 * 1024,
            ..ImportCaps::default()
        };
        assert!(matches!(
            f.import_capped(&p, &caps),
            Err(WorkspaceError::TooLarge(_))
        ));
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn low_disk_stops_and_cleans_staging() {
        let f = fx();
        let m = json(&manifest(&[], &["c-one"]));
        let p = f.path("disk.aemuworkspace");
        zip_at(
            &p,
            &[
                ("workspace.json", &m),
                (&capture_entry("c-one"), &[3u8; 5000]),
            ],
        );
        // Too little before anything is written.
        let e = import_bundle(&f.store, &p, &f.paths.tmp, none_free).unwrap_err();
        assert!(e.to_string().contains("free"), "{e}");
        // Enough at first, then running out while the capture is written.
        FREE_CALLS.with(|c| c.set(0));
        let e = import_bundle_with(
            &f.store,
            &p,
            &f.paths.tmp,
            runs_out,
            &ImportCaps::default(),
            1024,
        )
        .unwrap_err();
        assert!(e.to_string().contains("free"), "{e}");
        assert!(FREE_CALLS.with(Cell::get) >= 2);
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
        // A session file the same.
        let s = f.path("s.aemutraffic");
        session_file(&s, 1);
        assert!(import_session_file(&f.store, &s, &f.paths.tmp, none_free).is_err());
        assert_eq!(f.count(), 0);
        assert!(f.leftovers().is_empty());
    }

    #[test]
    fn identity_pem_mismatch_dropped() {
        let f = fx();
        let keys = Arc::new(aemu_platform::MemoryKeyStore::new());
        let mut certs =
            aemu_certs::CertStore::open(&f.dir.path().join("certs-store"), keys).unwrap();
        let a = certs.create("A").unwrap();
        let b = certs.create("B").unwrap();
        let (ref_a, pem_a) = identity_of(&certs, &a.to_string()).unwrap().unwrap();
        let (_, pem_b) = identity_of(&certs, &b.to_string()).unwrap().unwrap();
        let mut m = manifest(&[], &[]);
        m.identity = Some(ref_a.clone());
        let mj = json(&m);
        let p = f.path("pem.aemuworkspace");
        // The matching certificate is kept.
        zip_at(
            &p,
            &[("workspace.json", &mj), ("identity.pem", pem_a.as_bytes())],
        );
        let r = f.import(&p).unwrap();
        assert!(!r.certificate_dropped);
        let (got, folder) = f.opened(&r);
        assert_eq!(got.identity, Some(ref_a.clone()));
        assert_eq!(
            std::fs::read_to_string(folder.join("identity.pem")).unwrap(),
            pem_a
        );
        // Another certificate, two, garbage, one with a key: dropped.
        let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"; // secret-scan:allow
        for bad in [
            pem_b.clone(),
            format!("{pem_a}{pem_a}"),
            "not a certificate".to_owned(),
            format!("{pem_a}{key}"),
        ] {
            zip_at(
                &p,
                &[("workspace.json", &mj), ("identity.pem", bad.as_bytes())],
            );
            let r = f.import(&p).unwrap();
            assert!(r.certificate_dropped);
            let (got, folder) = f.opened(&r);
            assert!(!folder.join("identity.pem").exists());
            assert_eq!(got.identity, Some(ref_a.clone()), "the reference stays");
        }
        // A certificate without an identity in the manifest: dropped.
        zip_at(
            &p,
            &[
                ("workspace.json", &json(&manifest(&[], &[]))),
                ("identity.pem", pem_a.as_bytes()),
            ],
        );
        let r = f.import(&p).unwrap();
        assert!(r.certificate_dropped);
        assert!(!f.opened(&r).1.join("identity.pem").exists());
    }

    #[test]
    fn imported_origin_is_ours_not_the_files() {
        let f = fx();
        let mut m = manifest(&[], &[]);
        m.origin = WorkspaceOrigin::Imported {
            file: "theirs.aemuworkspace".into(),
            at: OffsetDateTime::UNIX_EPOCH,
        };
        m.updated = OffsetDateTime::UNIX_EPOCH;
        let mut v: serde_json::Value = serde_json::from_slice(&json(&m)).unwrap();
        // Any value of `removed_captures` is ignored, even an oversize one.
        v["removed_captures"] = (0..400)
            .map(|i| serde_json::Value::from(format!("cap-{i}.pcap")))
            .collect();
        let p = f.path("Mine.aemuworkspace");
        zip_at(&p, &[("workspace.json", &serde_json::to_vec(&v).unwrap())]);
        let start = OffsetDateTime::now_utc();
        let r = f.import(&p).unwrap();
        let (got, _) = f.opened(&r);
        assert_ne!(got.id.as_str(), "0123456789abcdef");
        assert_eq!(got.id.as_str(), r.id);
        match got.origin {
            WorkspaceOrigin::Imported { file, at } => {
                assert_eq!(file, "Mine.aemuworkspace");
                assert!(at >= start);
            }
            WorkspaceOrigin::Local => panic!("not marked imported"),
        }
        assert!(got.updated >= start);
        assert!(got.removed_captures.is_empty());
        // A second import of the same file is another workspace.
        let r2 = f.import(&p).unwrap();
        assert_ne!(r2.id, r.id);
        assert_eq!(f.count(), 2);
    }

    #[test]
    fn notes_are_cleaned_and_cut() {
        let f = fx();
        let m = json(&manifest(&[], &[]));
        let p = f.path("notes.aemuworkspace");
        let notes = "Step 1\tok\r\nevil \u{202e}txt.exe\nred \u{1b}[31m\n\u{7f}end";
        zip_at(
            &p,
            &[("workspace.json", &m), ("notes.md", notes.as_bytes())],
        );
        let r = f.import(&p).unwrap();
        assert!(!r.notes_cut);
        let id = WorkspaceId::parse(&r.id).unwrap();
        let got = f.store.notes(&id).unwrap();
        assert_eq!(got, crate::sanitize_text(notes));
        assert!(got.contains("Step 1\tok\n"), "{got:?}");
        assert!(!got.contains('\u{202e}') && !got.contains('\u{1b}') && !got.contains('\r'));
        // Invalid UTF-8 is decoded lossily; long notes are cut at the cap.
        let mut bytes = b"caf\xff ".to_vec();
        bytes.extend("é".repeat(400).as_bytes());
        zip_at(&p, &[("workspace.json", &m), ("notes.md", &bytes)]);
        let caps = ImportCaps {
            notes: 101,
            ..ImportCaps::default()
        };
        let r = f.import_capped(&p, &caps).unwrap();
        assert!(r.notes_cut);
        let got = f.store.notes(&WorkspaceId::parse(&r.id).unwrap()).unwrap();
        assert!(got.len() <= 101, "{}", got.len());
        assert!(got.starts_with("caf\u{fffd} é"), "{got:?}");
        // Over the default cap.
        let big = "abcdefghi\n".repeat(MAX_NOTES_BYTES / 10 + 500);
        zip_at(&p, &[("workspace.json", &m), ("notes.md", big.as_bytes())]);
        let r = f.import(&p).unwrap();
        assert!(r.notes_cut);
        let got = f.store.notes(&WorkspaceId::parse(&r.id).unwrap()).unwrap();
        assert_eq!(got.len(), MAX_NOTES_BYTES);
    }

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn random_bytes_never_panic() {
        let f = fx();
        let p = f.path("random.aemuworkspace");
        let mut seed = 0x5eed_1234_abcd_ef01u64;
        for i in 0..2000 {
            let len = (xorshift(&mut seed) % 8193) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| xorshift(&mut seed) as u8).collect();
            // Some start like a zip, some end like one.
            if i % 3 == 0 && bytes.len() > 4 {
                bytes[..4].copy_from_slice(b"PK\x03\x04");
            }
            if i % 5 == 0 && bytes.len() > 22 {
                let at = bytes.len() - 22;
                bytes[at..at + 4].copy_from_slice(b"PK\x05\x06");
            }
            std::fs::write(&p, &bytes).unwrap();
            let _ = f.import(&p);
        }
        // Byte mutations of a valid bundle.
        let m = json(&manifest(&["t-one"], &["c-one"]));
        zip_at(
            &p,
            &[
                ("workspace.json", &m),
                ("scripts.json", b"{\"rules\":[]}"),
                ("notes.md", b"notes"),
                (&traffic_entry("t-one"), &[7u8; 700]),
                (&capture_entry("c-one"), &[9u8; 900]),
            ],
        );
        let valid = std::fs::read(&p).unwrap();
        assert!(f.import(&p).is_ok());
        for _ in 0..400 {
            let mut bytes = valid.clone();
            let flips = 1 + xorshift(&mut seed) % 8;
            for _ in 0..flips {
                let at = (xorshift(&mut seed) % bytes.len() as u64) as usize;
                bytes[at] = xorshift(&mut seed) as u8;
            }
            std::fs::write(&p, &bytes).unwrap();
            let _ = f.import(&p);
        }
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
    }

    #[test]
    fn session_file_becomes_unlinked_workspace() {
        let f = fx();
        let src = f.path("Bank app.aemutraffic");
        session_file(&src, 2);
        let r = import_session_file(&f.store, &src, &f.paths.tmp, plenty).unwrap();
        assert!(r.from_session);
        assert_eq!(r.name, "Bank app");
        assert_eq!(r.skipped_entries, 0);
        let (m, folder) = f.opened(&r);
        assert!(m.device.is_none() && m.identity.is_none() && m.start_snapshot.is_none());
        assert!(!m.proxy.on);
        assert!(matches!(
            m.origin,
            WorkspaceOrigin::Imported { ref file, .. } if file == "Bank app.aemutraffic"
        ));
        assert_eq!(m.traffic.len(), 1);
        let part = &m.traffic[0];
        assert!(is_part_name(&part.name, 't'));
        assert_eq!(part.flows, 2);
        let copy = folder
            .join(TRAFFIC_DIR)
            .join(format!("{}.{TRAFFIC_EXT}", part.name));
        assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&src).unwrap());
        assert_eq!(part.bytes, std::fs::metadata(&src).unwrap().len());
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
        // A name that looks like a secret is not used.
        let src = f.path(&format!("{AWS}.aemutraffic"));
        session_file(&src, 1);
        let r = import_session_file(&f.store, &src, &f.paths.tmp, plenty).unwrap();
        assert_eq!(r.name, "Imported traffic");
        let (m, _) = f.opened(&r);
        assert!(matches!(
            m.origin,
            WorkspaceOrigin::Imported { ref file, .. } if file.is_empty()
        ));
    }

    #[test]
    fn damaged_session_file_refused() {
        let f = fx();
        let src = f.path("broken.aemutraffic");
        std::fs::write(&src, "not a session").unwrap();
        assert!(import_session_file(&f.store, &src, &f.paths.tmp, plenty).is_err());
        // A workspace bundle under a traffic name is not a session either.
        let (_, bundle) = exported(&f);
        std::fs::copy(&bundle, &src).unwrap();
        assert!(import_session_file(&f.store, &src, &f.paths.tmp, plenty).is_err());
        assert_eq!(f.count(), 1, "only the exported workspace");
        assert!(f.leftovers().is_empty(), "{:?}", f.leftovers());
    }

    #[test]
    fn other_extension_refused() {
        let f = fx();
        let (_, bundle) = exported(&f);
        for name in ["w.zip", "w", "w.aemuworkspace.txt"] {
            let p = f.path(name);
            std::fs::copy(&bundle, &p).unwrap();
            let e = import_file(&f.store, &p, &f.paths.tmp, plenty).unwrap_err();
            assert!(matches!(e, WorkspaceError::Refused(_)), "{e:?}");
        }
        assert_eq!(f.count(), 1);
        // By extension, in any case.
        let p = f.path("W.AemuWorkspace");
        std::fs::copy(&bundle, &p).unwrap();
        assert!(
            !import_file(&f.store, &p, &f.paths.tmp, plenty)
                .unwrap()
                .from_session
        );
        let s = f.path("Upper.AEMUTRAFFIC");
        session_file(&s, 1);
        assert!(
            import_file(&f.store, &s, &f.paths.tmp, plenty)
                .unwrap()
                .from_session
        );
    }

    /// Waits up to 10 s for an event `pick` accepts.
    async fn wait_for<T>(
        events: &std::sync::mpsc::Receiver<crate::Event>,
        mut pick: impl FnMut(crate::Event) -> Option<T>,
    ) -> T {
        for _ in 0..1000 {
            while let Ok(e) = events.try_recv() {
                if let Some(t) = pick(e) {
                    return t;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no such event");
    }

    #[tokio::test]
    async fn import_command_answers_with_report_and_list() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let (core, events) = crate::test_core(paths);
        let src = dir.path().join("Bank app.aemutraffic");
        session_file(&src, 1);
        crate::workspace::handle(&core, crate::WorkspaceCommand::Import(src));
        let report = wait_for(&events, |e| match e {
            crate::Event::WorkspaceImported(r) => Some(r),
            crate::Event::Error(e) => panic!("{e:?}"),
            _ => None,
        })
        .await;
        assert!(report.from_session);
        assert_eq!(report.name, "Bank app");
        let list = wait_for(&events, |e| match e {
            crate::Event::Workspaces(list) => Some(list),
            _ => None,
        })
        .await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, report.id);
        assert!(list[0].imported);
        // Another kind of file is refused with an error.
        let other = dir.path().join("notes.txt");
        std::fs::write(&other, "x").unwrap();
        crate::workspace::handle(&core, crate::WorkspaceCommand::Import(other));
        let e = wait_for(&events, |e| match e {
            crate::Event::Error(e) => Some(e),
            _ => None,
        })
        .await;
        assert_eq!(e.title, "Couldn't import the workspace");
        // `Debug` names no path.
        let cmd = crate::WorkspaceCommand::Import("/Users/someone/Bank.aemuworkspace".into());
        assert!(!format!("{cmd:?}").contains("Bank"));
    }

    #[tokio::test]
    async fn secret_looking_details_are_named_on_import() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let (core, events) = crate::test_core(paths);
        let mut v: serde_json::Value = serde_json::from_slice(&json(&manifest(&[], &[]))).unwrap();
        v["name"] = AWS.into();
        let src = dir.path().join("their.aemuworkspace");
        zip_at(
            &src,
            &[("workspace.json", &serde_json::to_vec(&v).unwrap())],
        );
        crate::workspace::handle(&core, crate::WorkspaceCommand::Import(src));
        let e = wait_for(&events, |e| match e {
            crate::Event::Error(e) => Some(e),
            crate::Event::WorkspaceImported(_) => panic!("imported"),
            _ => None,
        })
        .await;
        assert_eq!(e.title, crate::IMPORT_FAILED);
        assert_eq!(e.next_step, crate::IMPORT_LOOKS_SECRET);
        assert_eq!(
            crate::IMPORT_LOOKS_SECRET,
            "This file's workspace details look like they hold a secret, so it wasn't imported."
        );
        assert!(!format!("{e:?}").contains(AWS));
        assert_eq!(crate::EXPORT_FAILED, "Couldn't export the workspace");
        assert_eq!(crate::EXPORT_PREVIEW_FAILED, "Couldn't prepare the export");
    }
}
