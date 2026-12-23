//! The workspace store: one owner-only folder per workspace,
//! `<data>/workspaces/<id>/` (0700; files 0600), holding `workspace.json`,
//! `scripts.json`, `notes.md`, when an identity was recorded,
//! `identity.pem` (the public certificate only) and, once something was
//! marked "Not an issue", `assessment.json` (the suppressions, M7 F10), and once a lab
//! was loaded, `lab.json` (the lab pack and its progress, M7 F18). There is no index: the
//! list is read from the folders.
//!
//! Every file is written atomically (a new owner-only temporary file, then
//! a rename) and never through a link; a link where a folder or a file of
//! ours should be is refused, also on read and delete. Blocking: callers
//! run it on a blocking thread. One change at a time per workspace
//! (`Busy` otherwise).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aemu_avd::Avd;
use aemu_certs::{CertStore, IdentityId};
use aemu_platform::{AppPaths, create_private_file, ensure_private_dir};
use time::OffsetDateTime;

use super::model::*;
use crate::assessment::{
    ASSESSMENT_FILE, Assessment, MAX_ASSESSMENT_BYTES, SuppressKey, Suppression,
};
use crate::lab::{FlagCheck, LAB_FILE, LabError, LabView, MAX_LAB_FILE_BYTES, MAX_PACK_BYTES};
use crate::{FlowId, Settings};

/// The most workspaces listed (the newest by `updated`).
pub const MAX_WORKSPACES: usize = 500;
/// The manifest's file name.
pub(crate) const MANIFEST_FILE: &str = "workspace.json";
/// The scripts' file name.
pub(crate) const SCRIPTS_FILE: &str = "scripts.json";
/// The notes' file name.
pub(crate) const NOTES_FILE: &str = "notes.md";
/// The public certificate of the recorded identity.
pub(crate) const IDENTITY_FILE: &str = "identity.pem";
/// The largest certificate kept or read, in bytes.
pub(crate) const MAX_PEM_BYTES: u64 = 64 * 1024;
/// A workspace folder being deleted (`.deleting-<id>`, swept at start).
pub(crate) const DELETING_PREFIX: &str = ".deleting-";
/// A workspace folder being made (`.creating-<id>`, swept at start).
pub(crate) const CREATING_PREFIX: &str = ".creating-";
/// An import being unpacked in `<data>/tmp` (`wsimport-<hex>`).
pub(crate) const IMPORT_PREFIX: &str = "wsimport-";
/// The most entries [`WorkspaceStore::size_of`] counts.
const MAX_SIZE_ENTRIES: usize = 100_000;

/// A workspace folder as listed.
#[derive(Debug, Clone, PartialEq)]
pub enum StoredWorkspace {
    Ready(Box<WorkspaceManifest>),
    /// The manifest is missing, damaged, oversize, newer, or names
    /// another id.
    Damaged {
        id: WorkspaceId,
    },
}

impl StoredWorkspace {
    pub fn id(&self) -> &WorkspaceId {
        match self {
            StoredWorkspace::Ready(m) => &m.id,
            StoredWorkspace::Damaged { id } => id,
        }
    }
}

/// What a new workspace starts with (see [`new_workspace_from`]).
#[derive(Debug, Clone)]
pub struct NewWorkspace {
    pub device: Option<DeviceRef>,
    pub start_snapshot: Option<String>,
    /// The identity and its public certificate (PEM).
    pub identity: Option<(IdentityRef, String)>,
    pub ca_installed: bool,
    pub proxy: WorkspaceProxy,
    pub scripts: WorkspaceScripts,
}

/// A workspace open on a device (in memory only; see `OpenWorkspaces`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenLink {
    pub id: WorkspaceId,
    /// New for every open (from `state::next_epoch`).
    pub epoch: u64,
    /// The newest flow saved into a part during this open (or an earlier
    /// open of this workspace on this device in the same store epoch).
    pub saved_through: Option<FlowId>,
    /// The live store's epoch `saved_through` belongs to (a store cleared
    /// since has another epoch, and the mark no longer counts).
    pub saved_epoch: u64,
    /// Flows above `saved_through` saved already (finished while an older
    /// one still streamed); in the same epoch.
    pub saved_above: std::collections::BTreeSet<FlowId>,
}

/// A closed link's save mark, kept for the next open of the same
/// workspace on the same device in this run.
#[derive(Debug, Clone)]
struct KeptMark {
    through: FlowId,
    store_epoch: u64,
    above: std::collections::BTreeSet<FlowId>,
}

/// Which workspace is open on which device: at most one each way.
#[derive(Debug, Default)]
pub(crate) struct OpenWorkspaces {
    links: Mutex<HashMap<String, OpenLink>>,
    /// The marks of closed links, per (workspace, device), in memory only:
    /// opening the pair again in the same live-store epoch resumes it.
    marks: Mutex<HashMap<(WorkspaceId, String), KeptMark>>,
    /// The saves running and the unsaved counts sent (see `parts`).
    pub(crate) parts: super::parts::PartsState,
    /// The reopens running, one per device (see `reopen`).
    pub(crate) reopens: super::reopen::Reopens,
}

impl OpenWorkspaces {
    fn links(&self) -> std::sync::MutexGuard<'_, HashMap<String, OpenLink>> {
        self.links.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The device workspace `id` is open on.
    pub(crate) fn device_of(&self, id: &WorkspaceId) -> Option<String> {
        self.links()
            .iter()
            .find(|(_, l)| l.id == *id)
            .map(|(d, _)| d.clone())
    }

    /// The link of `device`, if a workspace is open on it.
    pub(crate) fn link(&self, device: &str) -> Option<OpenLink> {
        self.links().get(device).cloned()
    }

    /// The devices with a workspace open.
    pub(crate) fn devices(&self) -> Vec<String> {
        self.links().keys().cloned().collect()
    }

    /// Opens workspace `id` of `store` on `device`; refused (`Busy`) when
    /// the device has a workspace open, the workspace is open elsewhere, or
    /// another change of it runs (its turn is held while it opens, so a
    /// Delete can't remove it meanwhile). The link resumes the mark this
    /// workspace had on this device when it was last closed in this run,
    /// if that mark is in the live store's epoch `store_epoch`; otherwise
    /// it starts without one, in `store_epoch`. Returns the link's epoch.
    pub(crate) fn open(
        &self,
        store: &WorkspaceStore,
        device: &str,
        id: &WorkspaceId,
        store_epoch: u64,
    ) -> Result<u64, WorkspaceError> {
        let _turn = store.lock(id)?;
        store.folder(id)?;
        let mut links = self.links();
        if links.contains_key(device) {
            return Err(WorkspaceError::Busy(
                "Close the workspace open on this device first".into(),
            ));
        }
        if links.values().any(|l| l.id == *id) {
            return Err(WorkspaceError::Busy(
                "This workspace is open on another device".into(),
            ));
        }
        let epoch = crate::state::next_epoch();
        let kept = self
            .kept()
            .remove(&(id.clone(), device.to_owned()))
            .filter(|k| k.store_epoch == store_epoch);
        let (saved_through, saved_above) = match kept {
            Some(k) => (Some(k.through), k.above),
            None => (None, std::collections::BTreeSet::new()),
        };
        links.insert(
            device.to_owned(),
            OpenLink {
                id: id.clone(),
                epoch,
                saved_through,
                saved_epoch: store_epoch,
                saved_above,
            },
        );
        Ok(epoch)
    }

    /// Moves `device`'s mark to `through` (and the saved ids above it) in
    /// the live store at `store_epoch`, if its link is still the one opened
    /// at `link_epoch`.
    pub(crate) fn set_mark(
        &self,
        device: &str,
        link_epoch: u64,
        store_epoch: u64,
        through: Option<FlowId>,
        above: std::collections::BTreeSet<FlowId>,
    ) {
        if let Some(l) = self.links().get_mut(device)
            && l.epoch == link_epoch
        {
            l.saved_through = through;
            l.saved_epoch = store_epoch;
            l.saved_above = above;
        }
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, HashMap<(WorkspaceId, String), KeptMark>> {
        self.marks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends `device`'s link, keeping its mark for the next open.
    pub(crate) fn close(&self, device: &str) -> Option<OpenLink> {
        self.parts.forget(device);
        let link = self.links().remove(device)?;
        if let Some(through) = link.saved_through {
            self.kept().insert(
                (link.id.clone(), device.to_owned()),
                KeptMark {
                    through,
                    store_epoch: link.saved_epoch,
                    above: link.saved_above.clone(),
                },
            );
        }
        Some(link)
    }

    /// Forgets the kept marks of workspace `id` (it was deleted).
    pub(crate) fn forget_marks(&self, id: &WorkspaceId) {
        self.kept().retain(|(w, _), _| w != id);
    }
}

/// The workspaces folder.
#[derive(Debug)]
pub struct WorkspaceStore {
    dir: PathBuf,
    busy: Mutex<HashSet<WorkspaceId>>,
    /// Parts taken off a list this run because their file was missing.
    missing: Mutex<HashMap<WorkspaceId, usize>>,
    /// The workbench notes, outside every workspace (M7 D13.1): an export
    /// may take them along and an import restores them.
    annotations: crate::AnnotationStore,
}

/// One workspace's turn; ends when dropped.
pub(crate) struct BusyGuard<'a> {
    store: &'a WorkspaceStore,
    id: WorkspaceId,
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.store
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

pub(super) fn io(e: &std::io::Error) -> WorkspaceError {
    WorkspaceError::Io(e.kind().to_string())
}

/// `Some` when `text` is a workspace id; `NotFound` otherwise (a name that
/// is not an id can't be one of ours).
pub(crate) fn parse_id(text: &str) -> Result<WorkspaceId, WorkspaceError> {
    WorkspaceId::parse(text).ok_or(WorkspaceError::NotFound)
}

/// Whether `path` is a real folder (not a link). `NotFound` when nothing is
/// there.
pub(super) fn plain_dir(path: &Path) -> Result<(), WorkspaceError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(WorkspaceError::Io(
            "the workspace folder is not a plain folder".into(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(WorkspaceError::NotFound),
        Err(e) => Err(io(&e)),
    }
}

/// Opens a plain file for reading, never through a link (and never
/// blocking on a FIFO).
pub(super) fn open_plain(path: &Path) -> std::io::Result<std::fs::File> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a plain file"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a plain file"));
    }
    Ok(file)
}

/// At most `cap` bytes of a plain file; `None` when there is no file.
fn read_prefix(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, WorkspaceError> {
    let file = match open_plain(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(&e)),
    };
    let mut bytes = Vec::new();
    file.take(cap).read_to_end(&mut bytes).map_err(|e| io(&e))?;
    Ok(Some(bytes))
}

/// A whole plain file of at most `cap` bytes (`TooLarge(what)` beyond).
pub(super) fn read_capped(
    path: &Path,
    cap: u64,
    what: &'static str,
) -> Result<Option<Vec<u8>>, WorkspaceError> {
    let bytes = read_prefix(path, cap.saturating_add(1))?;
    if bytes.as_ref().is_some_and(|b| b.len() as u64 > cap) {
        return Err(WorkspaceError::TooLarge(what));
    }
    Ok(bytes)
}

/// Writes `dir/name` atomically: a new owner-only temporary file, synced,
/// then renamed over the name. A link (or anything but a file) under the
/// name is refused; a link under the temporary name makes the create fail.
pub(super) fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), WorkspaceError> {
    plain_dir(dir)?;
    let path = dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if !m.is_file() => {
            return Err(WorkspaceError::Io(format!("{name} is not a plain file")));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(&e)),
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".{name}.{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let written = create_private_file(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        // On disk before the rename, so a power loss can't leave an empty
        // file under the name.
        f.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(&e));
    }
    sync_dir(dir);
    Ok(())
}

/// Syncs folder `dir` so the renames in it reach the disk before what
/// follows (Unix; elsewhere, and on any error, nothing is done).
pub(super) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The longest prefix of `text` of at most `max` bytes ending on a
/// character boundary, and whether anything was cut.
pub(super) fn cut_at(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text.get(..end).unwrap_or_default(), true)
}

/// `assessment.json` in `folder` (none: an empty one), read within its cap
/// and checked.
pub(super) fn read_assessment(folder: &Path) -> Result<Assessment, WorkspaceError> {
    match read_capped(
        &folder.join(ASSESSMENT_FILE),
        MAX_ASSESSMENT_BYTES,
        "assessment file",
    )? {
        Some(bytes) => Assessment::from_json(&bytes),
        None => Ok(Assessment::default()),
    }
}

impl From<LabError> for WorkspaceError {
    fn from(e: LabError) -> Self {
        match e {
            LabError::TooLarge(what) => WorkspaceError::TooLarge(what),
            LabError::Io(text) => WorkspaceError::Io(text),
            e => WorkspaceError::Refused(e.to_string()),
        }
    }
}

/// The lab in `lab.json` (hostile in an import): `None` when there is
/// none; the outer `Err` when it can't be read or is too large, the inner
/// one when it fails `LabView::from_json`'s checks.
fn read_lab_file(folder: &Path) -> Result<Option<Result<LabView, LabError>>, WorkspaceError> {
    Ok(
        read_capped(&folder.join(LAB_FILE), MAX_LAB_FILE_BYTES, "lab file")?
            .map(|bytes| LabView::from_json(&bytes)),
    )
}

/// `lab.json` in `folder`, read within its cap and checked; none when
/// there is no such file. A damaged one is an error, never read as none.
pub(super) fn read_lab(folder: &Path) -> Result<Option<LabView>, WorkspaceError> {
    Ok(read_lab_file(folder)?.transpose()?)
}

/// A `.aemulab` pack file the user chose (hostile input): a plain file
/// only, never through a link, at most `MAX_PACK_BYTES` read
/// (`take(cap + 1)`), then checked by `parse_pack`.
pub(crate) fn read_pack_file(src: &Path) -> Result<crate::lab::LabPack, WorkspaceError> {
    let file = open_plain(src).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => WorkspaceError::Refused("The lab pack wasn't found".into()),
        _ => WorkspaceError::Refused("Only a plain lab pack file can be loaded".into()),
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_PACK_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io(&e))?;
    Ok(crate::lab::parse_pack(&bytes)?)
}

pub(super) fn default_scripts() -> WorkspaceScripts {
    WorkspaceScripts {
        rules: Vec::new(),
        intercept: crate::InterceptSettings::default(),
        frida: Vec::new(),
    }
}

impl WorkspaceStore {
    pub fn new(paths: &AppPaths) -> Self {
        WorkspaceStore {
            dir: paths.workspaces.clone(),
            busy: Mutex::default(),
            missing: Mutex::default(),
            annotations: crate::AnnotationStore::new(paths.annotations.clone()),
        }
    }

    /// The workbench notes store (`<data>/annotations/`).
    pub(crate) fn annotations(&self) -> &crate::AnnotationStore {
        &self.annotations
    }

    /// The folder of workspace `id` (an id is never a path: 16 hex digits).
    pub fn dir_of(&self, id: &WorkspaceId) -> PathBuf {
        self.dir.join(id.as_str())
    }

    /// Takes workspace `id`'s turn; `Busy` while another change runs.
    pub(crate) fn lock(&self, id: &WorkspaceId) -> Result<BusyGuard<'_>, WorkspaceError> {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        if !busy.insert(id.clone()) {
            return Err(WorkspaceError::Busy(
                "This workspace is busy; try again in a moment".into(),
            ));
        }
        Ok(BusyGuard {
            store: self,
            id: id.clone(),
        })
    }

    /// Workspace `id`'s folder, checked: the store folder and it are real
    /// folders, not links.
    pub(super) fn folder(&self, id: &WorkspaceId) -> Result<PathBuf, WorkspaceError> {
        plain_dir(&self.dir)?;
        let path = self.dir_of(id);
        plain_dir(&path)?;
        Ok(path)
    }

    /// The workspaces, newest `updated` first, damaged ones after them; at
    /// most [`MAX_WORKSPACES`]. A name that is not an id, and a link, are
    /// not workspaces.
    pub fn list(&self) -> Vec<StoredWorkspace> {
        if plain_dir(&self.dir).is_err() {
            return Vec::new();
        }
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut ready = Vec::new();
        let mut damaged = Vec::new();
        for entry in entries.flatten() {
            let Some(id) = entry.file_name().to_str().and_then(WorkspaceId::parse) else {
                continue;
            };
            if plain_dir(&entry.path()).is_err() {
                continue;
            }
            match self.load(&id) {
                Ok(m) => ready.push(m),
                Err(_) => damaged.push(id),
            }
        }
        ready.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.id.cmp(&b.id)));
        damaged.sort();
        ready
            .into_iter()
            .map(|m| StoredWorkspace::Ready(Box::new(m)))
            .chain(
                damaged
                    .into_iter()
                    .map(|id| StoredWorkspace::Damaged { id }),
            )
            .take(MAX_WORKSPACES)
            .collect()
    }

    /// How many parts of workspace `id` were taken off its list this run
    /// because their file was missing.
    pub fn missing_parts(&self, id: &WorkspaceId) -> usize {
        self.missing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .copied()
            .unwrap_or(0)
    }

    /// Takes the parts whose file is missing (a crash before a rename
    /// reached the disk, a file removed by hand) off every listed manifest,
    /// keeping `updated`, and counts them for the card. A workspace busy
    /// with another change is left for the next start. Blocking.
    pub(crate) fn drop_missing_parts(&self) {
        use super::parts::{CAPTURE_EXT, CAPTURES_DIR, TRAFFIC_DIR, TRAFFIC_EXT};
        for stored in self.list() {
            let StoredWorkspace::Ready(m) = stored else {
                continue;
            };
            let folder = self.dir_of(&m.id);
            let present = |sub: &str, name: &str, ext: &str| {
                std::fs::symlink_metadata(folder.join(sub).join(format!("{name}.{ext}")))
                    .is_ok_and(|meta| meta.is_file())
            };
            let all_there = m
                .traffic
                .iter()
                .all(|t| present(TRAFFIC_DIR, &t.name, TRAFFIC_EXT))
                && m.captures
                    .iter()
                    .all(|c| present(CAPTURES_DIR, &c.name, CAPTURE_EXT));
            if all_there {
                continue;
            }
            let Ok(_turn) = self.lock(&m.id) else {
                continue;
            };
            let Ok(mut m) = self.load(&m.id) else {
                continue;
            };
            let before = m.traffic.len() + m.captures.len();
            m.traffic
                .retain(|t| present(TRAFFIC_DIR, &t.name, TRAFFIC_EXT));
            m.captures
                .retain(|c| present(CAPTURES_DIR, &c.name, CAPTURE_EXT));
            let dropped = before - (m.traffic.len() + m.captures.len());
            let written = m
                .to_json()
                .and_then(|bytes| write_atomic(&folder, MANIFEST_FILE, &bytes));
            match written {
                Ok(()) => {
                    *self
                        .missing
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(m.id.clone())
                        .or_default() += dropped;
                }
                Err(e) => tracing::warn!("a workspace's missing parts were not taken off: {e}"),
            }
        }
    }

    /// Workspace `id`'s manifest, checked (and naming the same id).
    pub fn load(&self, id: &WorkspaceId) -> Result<WorkspaceManifest, WorkspaceError> {
        let folder = self.folder(id)?;
        let bytes = read_capped(&folder.join(MANIFEST_FILE), MAX_MANIFEST_BYTES, "manifest")?
            .ok_or_else(|| WorkspaceError::Damaged("the manifest is missing".into()))?;
        let m = WorkspaceManifest::from_json(&bytes)?;
        if m.id != *id {
            return Err(WorkspaceError::Damaged(
                "the manifest belongs to another workspace".into(),
            ));
        }
        Ok(m)
    }

    /// Writes the manifest with `updated` set to now.
    pub fn save_manifest(&self, m: &WorkspaceManifest) -> Result<(), WorkspaceError> {
        let _turn = self.lock(&m.id)?;
        self.write_manifest(m)
    }

    /// Writes the manifest with `updated` set to now; the caller holds the
    /// workspace's turn.
    pub(super) fn write_manifest(&self, m: &WorkspaceManifest) -> Result<(), WorkspaceError> {
        let folder = self.folder(&m.id)?;
        let mut m = m.clone();
        m.updated = OffsetDateTime::now_utc();
        let bytes = m.to_json()?;
        write_atomic(&folder, MANIFEST_FILE, &bytes)
    }

    /// Whether `id` is used here, by a workspace or one being made.
    fn id_taken(&self, id: &WorkspaceId) -> bool {
        std::fs::symlink_metadata(self.dir_of(id)).is_ok()
            || std::fs::symlink_metadata(self.creating_dir(id)).is_ok()
    }

    fn creating_dir(&self, id: &WorkspaceId) -> PathBuf {
        self.dir.join(format!("{CREATING_PREFIX}{id}"))
    }

    /// A new random id no workspace here uses; makes the store folder
    /// (owner-only) when it is missing.
    pub(super) fn fresh_id(&self) -> Result<WorkspaceId, WorkspaceError> {
        ensure_private_dir(&self.dir).map_err(|e| io(&e))?;
        plain_dir(&self.dir)?;
        let mut id = WorkspaceId::random()?;
        for _ in 0..4 {
            if !self.id_taken(&id) {
                break;
            }
            id = WorkspaceId::random()?;
        }
        Ok(id)
    }

    /// Moves `staged`, a complete workspace folder made elsewhere in the
    /// data folder (an import's, holding the manifest of `id`), into the
    /// store: renamed to `.creating-<id>`, then into place, as `create`
    /// does. On an error `.creating-<id>` is removed; `staged` is the
    /// caller's to remove when it is still there.
    pub(super) fn adopt(&self, staged: &Path, id: &WorkspaceId) -> Result<(), WorkspaceError> {
        plain_dir(&self.dir)?;
        plain_dir(staged)?;
        let _turn = self.lock(id)?;
        let exists = || WorkspaceError::Busy("That workspace already exists".into());
        if self.id_taken(id) {
            return Err(exists());
        }
        let creating = self.creating_dir(id);
        std::fs::rename(staged, &creating).map_err(|e| io(&e))?;
        let placed = if std::fs::symlink_metadata(self.dir_of(id)).is_ok() {
            Err(exists())
        } else {
            std::fs::rename(&creating, self.dir_of(id)).map_err(|e| io(&e))
        };
        if placed.is_err() && plain_dir(&creating).is_ok() {
            let _ = std::fs::remove_dir_all(&creating);
        }
        placed
    }

    /// Makes a workspace named `name` (checked by `check_name`). It is
    /// built in `.creating-<id>` and renamed into place when complete, so
    /// the list never sees half of one.
    pub fn create(
        &self,
        name: &str,
        init: NewWorkspace,
    ) -> Result<WorkspaceManifest, WorkspaceError> {
        let name = check_name(name)?;
        let pem = match &init.identity {
            Some((_, pem)) => {
                if pem.len() as u64 > MAX_PEM_BYTES {
                    return Err(WorkspaceError::TooLarge("certificate"));
                }
                if !pem.starts_with("-----BEGIN CERTIFICATE-----") || pem.contains("PRIVATE KEY") {
                    return Err(WorkspaceError::Damaged(
                        "the certificate is not a public certificate".into(),
                    ));
                }
                Some(pem.as_bytes())
            }
            None => None,
        };
        let id = self.fresh_id()?;
        let now = OffsetDateTime::now_utc();
        let manifest = WorkspaceManifest {
            format: WORKSPACE_FORMAT.into(),
            version: WORKSPACE_VERSION,
            app: format!("AndroidEmulator {}", aemu_platform::app_version()),
            id: id.clone(),
            name,
            created: now,
            updated: now,
            origin: WorkspaceOrigin::Local,
            device: init.device,
            start_snapshot: init.start_snapshot,
            identity: init.identity.as_ref().map(|(r, _)| r.clone()),
            ca_installed: init.ca_installed,
            proxy: init.proxy,
            traffic: Vec::new(),
            captures: Vec::new(),
            removed_captures: Vec::new(),
        };
        // Everything is checked before anything is written.
        let manifest_bytes = manifest.to_json()?;
        let scripts_bytes = init.scripts.to_json()?;
        let _turn = self.lock(&id)?;
        let stage = self.creating_dir(&id);
        let made = (|| {
            #[cfg_attr(not(unix), allow(unused_mut))] // the mode is set on Unix only
            let mut b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(&stage).map_err(|e| io(&e))?;
            ensure_private_dir(&stage).map_err(|e| io(&e))?;
            write_atomic(&stage, SCRIPTS_FILE, &scripts_bytes)?;
            write_atomic(&stage, NOTES_FILE, b"")?;
            if let Some(pem) = pem {
                write_atomic(&stage, IDENTITY_FILE, pem)?;
            }
            write_atomic(&stage, MANIFEST_FILE, &manifest_bytes)?;
            if std::fs::symlink_metadata(self.dir_of(&id)).is_ok() {
                return Err(WorkspaceError::Busy("That workspace already exists".into()));
            }
            std::fs::rename(&stage, self.dir_of(&id)).map_err(|e| io(&e))
        })();
        if let Err(e) = made {
            if plain_dir(&stage).is_ok() {
                let _ = std::fs::remove_dir_all(&stage);
            }
            return Err(e);
        }
        WorkspaceManifest::from_json(&manifest_bytes)
    }

    /// Renames workspace `id` (the name checked by `check_name`).
    pub fn rename(&self, id: &WorkspaceId, name: &str) -> Result<(), WorkspaceError> {
        let name = check_name(name)?;
        let _turn = self.lock(id)?;
        let mut m = self.load(id)?;
        m.name = name;
        self.write_manifest(&m)
    }

    /// Deletes workspace `id`: renamed to `.deleting-<id>` first (so it is
    /// gone from the list at once, and a crash leaves it to the sweeper),
    /// then removed. A link is refused, never followed.
    pub fn delete(&self, id: &WorkspaceId) -> Result<(), WorkspaceError> {
        let _turn = self.lock(id)?;
        self.remove_folder(id)
    }

    /// [`Self::delete`], refused (`Busy`) while `id` is open on a device.
    pub(crate) fn delete_closed(
        &self,
        id: &WorkspaceId,
        open: &OpenWorkspaces,
    ) -> Result<(), WorkspaceError> {
        let _turn = self.lock(id)?;
        if open.device_of(id).is_some() {
            return Err(WorkspaceError::Busy(
                "Close this workspace on its device first".into(),
            ));
        }
        open.forget_marks(id);
        self.remove_folder(id)
    }

    fn remove_folder(&self, id: &WorkspaceId) -> Result<(), WorkspaceError> {
        let folder = self.folder(id)?;
        let gone = self.dir.join(format!("{DELETING_PREFIX}{id}"));
        match plain_dir(&gone) {
            Ok(()) => std::fs::remove_dir_all(&gone).map_err(|e| io(&e))?,
            Err(WorkspaceError::NotFound) => {}
            Err(e) => return Err(e),
        }
        std::fs::rename(&folder, &gone).map_err(|e| io(&e))?;
        // `remove_dir_all` removes links inside, never what they point to.
        if let Err(e) = std::fs::remove_dir_all(&gone) {
            tracing::warn!(
                "a deleted workspace's folder was not fully removed ({}); \
                 it is removed at the next start",
                e.kind()
            );
        }
        Ok(())
    }

    /// The notes, at most [`MAX_NOTES_BYTES`], decoded lossily; none when
    /// there is no notes file.
    pub fn notes(&self, id: &WorkspaceId) -> Result<String, WorkspaceError> {
        let folder = self.folder(id)?;
        let Some(bytes) = read_prefix(&folder.join(NOTES_FILE), MAX_NOTES_BYTES as u64)? else {
            return Ok(String::new());
        };
        let text = String::from_utf8_lossy(&bytes);
        Ok(cut_at(&text, MAX_NOTES_BYTES).0.to_owned())
    }

    /// Saves the notes, cut at [`MAX_NOTES_BYTES`] on a character
    /// boundary, and moves the manifest's `updated` to now (a damaged
    /// manifest is left as it is). Returns whether they were cut.
    pub fn set_notes(&self, id: &WorkspaceId, text: &str) -> Result<bool, WorkspaceError> {
        let _turn = self.lock(id)?;
        let folder = self.folder(id)?;
        let (kept, cut) = cut_at(text, MAX_NOTES_BYTES);
        write_atomic(&folder, NOTES_FILE, kept.as_bytes())?;
        if let Ok(m) = self.load(id) {
            self.write_manifest(&m)?;
        }
        Ok(cut)
    }

    /// The scripts; empty ones when there is no scripts file.
    pub fn scripts(&self, id: &WorkspaceId) -> Result<WorkspaceScripts, WorkspaceError> {
        let folder = self.folder(id)?;
        match read_capped(
            &folder.join(SCRIPTS_FILE),
            MAX_SCRIPTS_BYTES,
            "scripts file",
        )? {
            Some(bytes) => WorkspaceScripts::from_json(&bytes),
            None => Ok(default_scripts()),
        }
    }

    /// Saves the scripts (checked as on read).
    pub fn set_scripts(
        &self,
        id: &WorkspaceId,
        scripts: &WorkspaceScripts,
    ) -> Result<(), WorkspaceError> {
        let bytes = scripts.to_json()?;
        let _turn = self.lock(id)?;
        let folder = self.folder(id)?;
        write_atomic(&folder, SCRIPTS_FILE, &bytes)
    }

    /// The suppressions (M7 F10), from `assessment.json`; none when there
    /// is no such file. A damaged or newer file is an error (never read as
    /// empty, so a Suppress can't write over it).
    pub fn suppressions(&self, id: &WorkspaceId) -> Result<Vec<Suppression>, WorkspaceError> {
        let folder = self.folder(id)?;
        Ok(read_assessment(&folder)?.suppressions)
    }

    /// Records a suppression of `key` with `reason` (checked: 1 to 500
    /// characters; a new key past `MAX_SUPPRESSIONS` is refused), writes
    /// the file atomically and moves the manifest's `updated`. The list as
    /// saved.
    pub fn suppress(
        &self,
        id: &WorkspaceId,
        key: SuppressKey,
        reason: &str,
    ) -> Result<Vec<Suppression>, WorkspaceError> {
        self.change_assessment(id, |a| {
            a.suppress(key, reason, OffsetDateTime::now_utc())
                .map(|()| true)
        })
    }

    /// Removes the suppression of `key`; when there is none nothing is
    /// written (no file made, `updated` kept). The list as saved.
    pub fn unsuppress(
        &self,
        id: &WorkspaceId,
        key: &SuppressKey,
    ) -> Result<Vec<Suppression>, WorkspaceError> {
        self.change_assessment(id, |a| Ok(a.unsuppress(key)))
    }

    /// Applies `change` (which says whether it changed anything) under the
    /// workspace's turn. The manifest is read first, so one that can't be
    /// read refuses the change before anything is written; then the file is
    /// written and `updated` moved.
    fn change_assessment(
        &self,
        id: &WorkspaceId,
        change: impl FnOnce(&mut Assessment) -> Result<bool, WorkspaceError>,
    ) -> Result<Vec<Suppression>, WorkspaceError> {
        let _turn = self.lock(id)?;
        let folder = self.folder(id)?;
        let m = self.load(id)?;
        let mut a = read_assessment(&folder)?;
        if !change(&mut a)? {
            return Ok(a.suppressions);
        }
        write_atomic(&folder, ASSESSMENT_FILE, &a.to_json()?)?;
        self.write_manifest(&m)?;
        Ok(a.suppressions)
    }

    /// The lab (M7 F18), from `lab.json`; none when no lab was loaded. A
    /// damaged or newer file is an error.
    pub fn lab(&self, id: &WorkspaceId) -> Result<Option<LabView>, WorkspaceError> {
        let folder = self.folder(id)?;
        read_lab(&folder)
    }

    /// Loads the lab pack file `src` into workspace `id` as `lab.json`
    /// (D18.3): read and checked first, then written atomically under the
    /// workspace's turn, and `updated` moved. Loading a pack again keeps
    /// the progress of each challenge whose id and flag hash are unchanged;
    /// a damaged `lab.json` is replaced, a newer one is refused (its
    /// progress would be lost).
    pub fn load_lab(&self, id: &WorkspaceId, src: &Path) -> Result<LabView, WorkspaceError> {
        let pack = read_pack_file(src)?;
        let _turn = self.lock(id)?;
        let folder = self.folder(id)?;
        let m = self.load(id)?;
        let view = match read_lab_file(&folder)? {
            Some(Ok(old)) => old.with_new_pack(pack),
            Some(Err(e @ LabError::NewerFormat(_))) => return Err(e.into()),
            Some(Err(_)) | None => LabView::new(pack),
        };
        write_atomic(&folder, LAB_FILE, &view.to_json()?)?;
        self.write_manifest(&m)?;
        Ok(view)
    }

    /// Checks `flag` against challenge `challenge` (D18.2) and saves the
    /// attempt (and the solve); the typed text is hashed and goes nowhere.
    pub fn submit_flag(
        &self,
        id: &WorkspaceId,
        challenge: &str,
        flag: &crate::SecretText,
    ) -> Result<(FlagCheck, LabView), WorkspaceError> {
        let now = OffsetDateTime::now_utc();
        self.change_lab(id, |lab| lab.submit(challenge, flag.expose(), now))
    }

    /// Reveals challenge `challenge`'s next hint, in order; its index.
    pub fn reveal_hint(
        &self,
        id: &WorkspaceId,
        challenge: &str,
    ) -> Result<(usize, LabView), WorkspaceError> {
        self.change_lab(id, |lab| lab.reveal_hint(challenge))
    }

    /// Saves the user's notes on challenge `challenge` (cut at
    /// `MAX_CHALLENGE_NOTES`; whether they were cut).
    pub fn set_lab_notes(
        &self,
        id: &WorkspaceId,
        challenge: &str,
        text: &str,
    ) -> Result<(bool, LabView), WorkspaceError> {
        self.change_lab(id, |lab| lab.set_notes(challenge, text))
    }

    /// Applies `change` to the lab under the workspace's turn, then writes
    /// `lab.json` atomically and moves `updated`; nothing is written when
    /// it fails. Refused when no lab is loaded.
    fn change_lab<T>(
        &self,
        id: &WorkspaceId,
        change: impl FnOnce(&mut LabView) -> Result<T, LabError>,
    ) -> Result<(T, LabView), WorkspaceError> {
        let _turn = self.lock(id)?;
        let folder = self.folder(id)?;
        let m = self.load(id)?;
        let mut lab = read_lab(&folder)?.ok_or_else(|| {
            WorkspaceError::Refused("Load a lab into this workspace first".into())
        })?;
        let out = change(&mut lab)?;
        write_atomic(&folder, LAB_FILE, &lab.to_json()?)?;
        self.write_manifest(&m)?;
        Ok((out, lab))
    }

    /// The bytes of the files in workspace `id`'s folder (links not
    /// followed, at most [`MAX_SIZE_ENTRIES`] entries counted); 0 when it
    /// can't be read.
    pub fn size_of(&self, id: &WorkspaceId) -> u64 {
        let Ok(folder) = self.folder(id) else {
            return 0;
        };
        let mut total = 0u64;
        let mut seen = 0usize;
        let mut stack = vec![folder];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                seen += 1;
                if seen > MAX_SIZE_ENTRIES {
                    return total;
                }
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if meta.is_dir() {
                    stack.push(entry.path());
                } else if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }
}

/// The identity with id `id` in `store`, with its public certificate;
/// `None` when the store has no such identity.
pub(crate) fn identity_of(
    store: &CertStore,
    id: &str,
) -> Result<Option<(IdentityRef, String)>, WorkspaceError> {
    let Some(identity_id) = IdentityId::parse(id) else {
        return Ok(None);
    };
    let Some(identity) = store.list().iter().find(|i| i.id == identity_id) else {
        return Ok(None);
    };
    let pem = store
        .cert_pem(&identity_id)
        .map_err(|_| WorkspaceError::Io("the certificate could not be read".into()))?;
    Ok(Some((
        IdentityRef {
            id: identity.id.to_string(),
            name: identity.name.clone(),
            fingerprint_sha256: identity.fingerprint_sha256.clone(),
        },
        pem,
    )))
}

/// What a new workspace records. Always the current proxy choices (without
/// the upstream CA path: a host path), Match & Replace rules and Intercept
/// settings; with `device`, also its facts from `avds`, `start_snapshot`,
/// `identity` (the device's, see `certs::identity_for`), its
/// `ca_installed` and `proxy_on`. Without a device, the proxy is recorded
/// off and there is no identity or snapshot. An unknown device is
/// `NotFound`.
pub(crate) fn new_workspace_from(
    settings: &Settings,
    avds: &[Avd],
    device: Option<&str>,
    start_snapshot: Option<String>,
    proxy_on: bool,
    identity: Option<(IdentityRef, String)>,
) -> Result<NewWorkspace, WorkspaceError> {
    let p = &settings.proxy;
    let mut proxy = WorkspaceProxy {
        on: false,
        upstream: p.upstream_host.clone().zip(p.upstream_port),
        accept_invalid_upstream: p.accept_invalid_upstream,
        block_quic: p.block_quic,
    };
    let scripts = WorkspaceScripts {
        rules: settings.match_replace.rules.clone(),
        intercept: settings.intercept.clone(),
        frida: Vec::new(),
    };
    let Some(device) = device else {
        if start_snapshot.is_some() {
            return Err(WorkspaceError::BadName(
                "Choose a device for the start snapshot",
            ));
        }
        return Ok(NewWorkspace {
            device: None,
            start_snapshot: None,
            identity: None,
            ca_installed: false,
            proxy,
            scripts,
        });
    };
    let avd = avds
        .iter()
        .find(|a| a.id == device)
        .ok_or(WorkspaceError::NotFound)?;
    proxy.on = proxy_on;
    Ok(NewWorkspace {
        device: Some(DeviceRef {
            avd_id: avd.id.clone(),
            display_name: avd.display_name.clone(),
            kind: avd.meta.kind,
            api_level: avd.api_level(),
            abi: avd.abi(),
            profile_id: avd.meta.profile_id.clone(),
        }),
        start_snapshot,
        identity,
        ca_installed: avd.meta.ca_installed,
        proxy,
        scripts,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::workspace::WorkspaceCommand;
    use crate::{MatchMode, RuleSide, RuleTarget, Settings};
    use aemu_avd::{AvdMeta, DeviceKind, FormFactor};
    use std::sync::Arc;
    use time::macros::datetime;

    fn setup() -> (tempfile::TempDir, AppPaths, WorkspaceStore) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let store = WorkspaceStore::new(&paths);
        (dir, paths, store)
    }

    fn scripts() -> WorkspaceScripts {
        WorkspaceScripts {
            rules: Vec::new(),
            intercept: crate::InterceptSettings::default(),
            frida: Vec::new(),
        }
    }

    fn plain() -> NewWorkspace {
        NewWorkspace {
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
            scripts: scripts(),
        }
    }

    fn file_names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn create_lists_and_loads() {
        let (_d, _p, store) = setup();
        assert!(store.list().is_empty());
        let m = store.create("  Bank app test ", plain()).unwrap();
        assert_eq!(m.name, "Bank app test");
        assert_eq!(m.origin, WorkspaceOrigin::Local);
        assert!(m.app.contains(aemu_platform::app_version()));
        assert_eq!(store.load(&m.id).unwrap(), m);
        assert_eq!(
            file_names(&store.dir_of(&m.id)),
            vec!["notes.md", "scripts.json", "workspace.json"]
        );
        assert_eq!(store.notes(&m.id).unwrap(), "");
        assert_eq!(store.scripts(&m.id).unwrap(), scripts());
        assert!(store.size_of(&m.id) > 0);
        // A later `updated`, also on a coarse clock.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let second = store.create("Second", plain()).unwrap();
        let list = store.list();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|s| matches!(s, StoredWorkspace::Ready(_))));
        assert_eq!(list[0].id(), &second.id, "newest first");
        // Rename keeps the rest and moves `updated` on.
        store.rename(&m.id, "Renamed").unwrap();
        let renamed = store.load(&m.id).unwrap();
        assert_eq!(renamed.name, "Renamed");
        assert_eq!(renamed.created, m.created);
        assert!(renamed.updated >= m.updated);
        // Scripts round trip.
        let mut s = scripts();
        s.intercept.pause_when = "host:example.com".into();
        store.set_scripts(&m.id, &s).unwrap();
        assert_eq!(store.scripts(&m.id).unwrap(), s);
        // Nothing is left behind in the store folder but the two.
        assert_eq!(file_names(&store.dir).len(), 2);
        // A name that breaks the rule is refused before anything is made.
        assert!(matches!(
            store.create("   ", plain()),
            Err(WorkspaceError::BadName(_))
        ));
        assert_eq!(store.list().len(), 2);
    }

    fn fake_avd(home: &Path, id: &str, ca_installed: bool) {
        std::fs::create_dir_all(home.join(format!("{id}.avd"))).unwrap();
        std::fs::write(home.join(format!("{id}.ini")), "path=ignored\n").unwrap();
        std::fs::write(
            home.join(format!("{id}.avd")).join("config.ini"),
            "avd.ini.displayname=Pixel 8 (Research)\ntarget=android-36\nabi.type=arm64-v8a\n",
        )
        .unwrap();
        let meta = AvdMeta {
            kind: DeviceKind::Research,
            profile_id: "pixel_8".into(),
            form_factor: FormFactor::Phone,
            last_used: None,
            ca_installed,
            chrome_fix: None,
        };
        std::fs::write(
            home.join(format!("{id}.avd")).join("aemu.toml"),
            meta.to_toml().unwrap(),
        )
        .unwrap();
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn create_from_device_records_facts_identity_and_settings() {
        let (_d, paths, store) = setup();
        fake_avd(&paths.avd_home, "research_1", true);
        let keys = Arc::new(aemu_platform::MemoryKeyStore::new());
        let mut certs = CertStore::open(&paths.certs, keys).unwrap();
        let other = certs.create("Default CA").unwrap();
        let lab = certs.create("Lab CA").unwrap();
        let mut settings = Settings::default();
        settings.default_identity = Some(other.to_string());
        settings
            .device_identities
            .insert("research_1".into(), lab.to_string());
        settings.proxy.upstream_host = Some("127.0.0.1".into());
        settings.proxy.upstream_port = Some(8080);
        settings.proxy.upstream_ca = Some(PathBuf::from("/somewhere/ca.pem"));
        settings.proxy.accept_invalid_upstream = true;
        settings.proxy.block_quic = false;
        settings.intercept.pause_when = "host:bank.example".into();
        settings.match_replace.rules = vec![crate::Rule {
            name: "swap".into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: "a".into(),
            replace: "b".into(),
            scope: String::new(),
        }];
        let avds = aemu_avd::list_avds(&paths.avd_home);
        let ident = crate::certs::identity_for(&settings, "research_1").unwrap();
        let identity = identity_of(&certs, ident).unwrap();
        let init = new_workspace_from(
            &settings,
            &avds,
            Some("research_1"),
            Some("clean_start".into()),
            true,
            identity,
        )
        .unwrap();
        let m = store.create("From device", init).unwrap();
        let d = m.device.clone().unwrap();
        assert_eq!(d.avd_id, "research_1");
        assert_eq!(d.display_name, "Pixel 8 (Research)");
        assert_eq!(d.kind, DeviceKind::Research);
        assert_eq!(d.api_level, "36");
        assert_eq!(d.abi, "arm64-v8a");
        assert_eq!(d.profile_id, "pixel_8");
        assert_eq!(m.start_snapshot.as_deref(), Some("clean_start"));
        assert!(m.ca_installed);
        let i = m.identity.clone().unwrap();
        let lab_identity = certs.list().iter().find(|x| x.id == lab).unwrap();
        assert_eq!(i.id, lab.to_string(), "the device's own identity");
        assert_eq!(i.name, "Lab CA");
        assert_eq!(i.fingerprint_sha256, lab_identity.fingerprint_sha256);
        let pem = std::fs::read_to_string(store.dir_of(&m.id).join(IDENTITY_FILE)).unwrap();
        assert_eq!(pem, certs.cert_pem(&lab).unwrap());
        assert!(!pem.contains("PRIVATE KEY"));
        assert_eq!(
            m.proxy,
            WorkspaceProxy {
                on: true,
                upstream: Some(("127.0.0.1".into(), 8080)),
                accept_invalid_upstream: true,
                block_quic: false,
            }
        );
        let manifest = std::fs::read_to_string(store.dir_of(&m.id).join(MANIFEST_FILE)).unwrap();
        assert!(!manifest.contains("somewhere"), "no upstream CA path");
        let s = store.scripts(&m.id).unwrap();
        assert_eq!(s.rules, settings.match_replace.rules);
        assert_eq!(s.intercept, settings.intercept);
        assert!(s.frida.is_empty());
        // A device that follows the default gets the default identity.
        let mut follows = settings.clone();
        follows.device_identities.clear();
        assert_eq!(
            crate::certs::identity_for(&follows, "research_1"),
            Some(other.as_str())
        );
        // An unknown device is refused; no device records none of it.
        assert!(matches!(
            new_workspace_from(&settings, &avds, Some("missing"), None, false, None),
            Err(WorkspaceError::NotFound)
        ));
        let none = new_workspace_from(&settings, &avds, None, None, true, None).unwrap();
        assert!(none.device.is_none() && none.identity.is_none() && !none.ca_installed);
        assert!(!none.proxy.on);
        // A snapshot needs a device.
        assert!(new_workspace_from(&settings, &avds, None, Some("x".into()), false, None).is_err());
        // An identity id that isn't in the store records none.
        assert_eq!(identity_of(&certs, "0000000000000000").unwrap(), None);
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn folder_and_files_are_owner_only() {
        let (_d, _p, store) = setup();
        let mut init = plain();
        init.identity = Some((
            IdentityRef {
                id: "0123456789abcdef".into(),
                name: "Lab CA".into(),
                fingerprint_sha256: "ab".repeat(32),
            },
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        ));
        let m = store.create("Private", init).unwrap();
        store.set_notes(&m.id, "notes").unwrap();
        store.set_scripts(&m.id, &scripts()).unwrap();
        store.rename(&m.id, "Still private").unwrap();
        assert_eq!(mode(&store.dir), 0o700);
        let folder = store.dir_of(&m.id);
        assert_eq!(mode(&folder), 0o700);
        let names = file_names(&folder);
        assert_eq!(
            names,
            vec!["identity.pem", "notes.md", "scripts.json", "workspace.json"]
        );
        for name in names {
            assert_eq!(mode(&folder.join(&name)), 0o600, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_is_atomic_and_refuses_links() {
        let (d, _p, store) = setup();
        let m = store.create("Atomic", plain()).unwrap();
        let folder = store.dir_of(&m.id);
        let mut changed = m.clone();
        changed.name = "Changed".into();
        store.save_manifest(&changed).unwrap();
        assert_eq!(store.load(&m.id).unwrap().name, "Changed");
        assert!(
            file_names(&folder).iter().all(|n| !n.ends_with(".tmp")),
            "no temporary file is left"
        );
        // A refused manifest leaves the old one as it was.
        changed.name = "AKIAABCDEFGHIJKLMNOP".into(); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        assert_eq!(
            store.save_manifest(&changed),
            Err(WorkspaceError::LooksSecret)
        );
        assert_eq!(store.load(&m.id).unwrap().name, "Changed");
        // A link under a file's name is never written through or read.
        let outside = d.path().join("outside.txt");
        std::fs::write(&outside, b"keep").unwrap();
        for name in [MANIFEST_FILE, NOTES_FILE, SCRIPTS_FILE] {
            let path = folder.join(name);
            let saved = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&outside, &path).unwrap();
            let refused = match name {
                MANIFEST_FILE => store.save_manifest(&m).is_err() && store.load(&m.id).is_err(),
                NOTES_FILE => store.set_notes(&m.id, "x").is_err() && store.notes(&m.id).is_err(),
                _ => store.set_scripts(&m.id, &scripts()).is_err() && store.scripts(&m.id).is_err(),
            };
            assert!(refused, "{name}");
            assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, saved).unwrap();
        }
        // A workspace folder that is a link is never used.
        let elsewhere = d.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::rename(&folder, elsewhere.join("ws")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("ws"), &folder).unwrap();
        assert!(store.load(&m.id).is_err());
        assert!(store.set_notes(&m.id, "x").is_err());
        assert!(store.rename(&m.id, "Other").is_err());
        assert!(store.list().is_empty(), "a link is not listed");
        assert_eq!(store.size_of(&m.id), 0);
    }

    /// M7 T21: `assessment.json` is owner-only, written atomically, never
    /// through a link, and a damaged one is an error, never an empty list
    /// that the next Suppress would write over.
    #[cfg(unix)]
    #[test]
    fn assessment_json_atomic_owner_only() {
        use crate::assessment::{ASSESSMENT_FILE, SuppressKey};
        let (d, _p, store) = setup();
        let m = store.create("Assess", plain()).unwrap();
        let folder = store.dir_of(&m.id);
        // None yet: an empty list, and no file.
        assert!(store.suppressions(&m.id).unwrap().is_empty());
        assert!(!folder.join(ASSESSMENT_FILE).exists());
        let key = SuppressKey::note("com.a", "Cleartext HTTP is allowed");
        // Removing what isn't there writes nothing (no file, `updated` kept).
        let before = store.load(&m.id).unwrap().updated;
        assert!(store.unsuppress(&m.id, &key).unwrap().is_empty());
        assert!(!folder.join(ASSESSMENT_FILE).exists());
        assert_eq!(store.load(&m.id).unwrap().updated, before);
        // A manifest that can't be read refuses the change before anything
        // is written.
        let manifest = std::fs::read(folder.join(MANIFEST_FILE)).unwrap();
        std::fs::write(folder.join(MANIFEST_FILE), b"{ not json").unwrap();
        assert!(store.suppress(&m.id, key.clone(), "x").is_err());
        assert!(!folder.join(ASSESSMENT_FILE).exists());
        std::fs::write(folder.join(MANIFEST_FILE), manifest).unwrap();
        let list = store
            .suppress(&m.id, key.clone(), "test build only")
            .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].reason, "test build only");
        assert_eq!(mode(&folder.join(ASSESSMENT_FILE)), 0o600);
        assert!(file_names(&folder).iter().all(|n| !n.ends_with(".tmp")));
        assert_eq!(store.suppressions(&m.id).unwrap(), list);
        // A refused reason changes nothing.
        assert!(store.suppress(&m.id, key.clone(), "").is_err());
        assert_eq!(store.suppressions(&m.id).unwrap(), list);
        // A link under the name is never written through or read.
        let outside = d.path().join("outside.json");
        std::fs::write(&outside, b"keep").unwrap();
        let path = folder.join(ASSESSMENT_FILE);
        let saved = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(store.suppressions(&m.id).is_err());
        assert!(store.suppress(&m.id, key.clone(), "again").is_err());
        assert!(store.unsuppress(&m.id, &key).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        std::fs::remove_file(&path).unwrap();
        // A damaged file is an error and is left as it is.
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(store.suppressions(&m.id).is_err());
        assert!(store.suppress(&m.id, key.clone(), "again").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, saved).unwrap();
        // Unsuppress removes it.
        assert!(store.unsuppress(&m.id, &key).unwrap().is_empty());
        assert!(store.suppressions(&m.id).unwrap().is_empty());
    }

    #[test]
    fn damaged_manifest_lists_as_damaged() {
        let (_d, _p, store) = setup();
        let good = store.create("Good", plain()).unwrap();
        let bad = store.create("Bad", plain()).unwrap();
        let missing = store.create("Missing", plain()).unwrap();
        let big = store.create("Big", plain()).unwrap();
        std::fs::write(store.dir_of(&bad.id).join(MANIFEST_FILE), b"{ not json").unwrap();
        std::fs::remove_file(store.dir_of(&missing.id).join(MANIFEST_FILE)).unwrap();
        std::fs::write(
            store.dir_of(&big.id).join(MANIFEST_FILE),
            vec![b' '; MAX_MANIFEST_BYTES as usize + 1],
        )
        .unwrap();
        // A manifest copied from another folder names another id.
        let moved = store.create("Moved", plain()).unwrap();
        std::fs::copy(
            store.dir_of(&good.id).join(MANIFEST_FILE),
            store.dir_of(&moved.id).join(MANIFEST_FILE),
        )
        .unwrap();
        let list = store.list();
        assert_eq!(list.len(), 5);
        assert_eq!(list[0], StoredWorkspace::Ready(Box::new(good.clone())));
        let mut damaged: Vec<WorkspaceId> = list[1..].iter().map(|s| s.id().clone()).collect();
        damaged.sort();
        let mut want = vec![bad.id, missing.id.clone(), big.id.clone(), moved.id];
        want.sort();
        assert_eq!(damaged, want);
        assert!(
            list[1..]
                .iter()
                .all(|s| matches!(s, StoredWorkspace::Damaged { .. }))
        );
        assert!(store.load(&missing.id).is_err());
        assert_eq!(
            store.load(&big.id),
            Err(WorkspaceError::TooLarge("manifest"))
        );
    }

    #[test]
    fn notes_are_cut_at_cap_on_char_boundary() {
        let (_d, _p, store) = setup();
        let m = store.create("Notes", plain()).unwrap();
        assert!(!store.set_notes(&m.id, "Login works\nwith 2FA").unwrap());
        assert_eq!(store.notes(&m.id).unwrap(), "Login works\nwith 2FA");
        let mut long = "a".repeat(MAX_NOTES_BYTES - 1);
        long.push('é');
        assert!(store.set_notes(&m.id, &long).unwrap(), "cut");
        let kept = store.notes(&m.id).unwrap();
        assert_eq!(kept.len(), MAX_NOTES_BYTES - 1);
        assert!(kept.bytes().all(|b| b == b'a'));
        // Exactly at the cap is kept whole.
        let exact = "b".repeat(MAX_NOTES_BYTES);
        assert!(!store.set_notes(&m.id, &exact).unwrap());
        assert_eq!(store.notes(&m.id).unwrap(), exact);
    }

    #[test]
    fn invalid_utf8_notes_load_lossy() {
        let (_d, _p, store) = setup();
        let m = store.create("Lossy", plain()).unwrap();
        let path = store.dir_of(&m.id).join(NOTES_FILE);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"ok \xff\xfe end").unwrap();
        assert_eq!(store.notes(&m.id).unwrap(), "ok \u{fffd}\u{fffd} end");
        // A hand-made oversize file of bad bytes still loads within the cap.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, vec![0xff; MAX_NOTES_BYTES + 10]).unwrap();
        let text = store.notes(&m.id).unwrap();
        assert!(text.len() <= MAX_NOTES_BYTES);
        assert!(text.chars().all(|c| c == '\u{fffd}'));
        // No notes file is no notes.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(store.notes(&m.id).unwrap(), "");
    }

    #[test]
    fn delete_removes_folder_and_never_follows_links() {
        let (d, _p, store) = setup();
        let m = store.create("Delete me", plain()).unwrap();
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, store.dir_of(&m.id).join("traffic")).unwrap();
        store.delete(&m.id).unwrap();
        assert!(!store.dir_of(&m.id).exists());
        assert!(file_names(&store.dir).is_empty(), "no .deleting- left");
        assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");
        assert_eq!(store.delete(&m.id), Err(WorkspaceError::NotFound));
        // A workspace folder that is itself a link is refused, not followed.
        #[cfg(unix)]
        {
            let id = WorkspaceId::parse("00000000000000aa").unwrap();
            std::os::unix::fs::symlink(&outside, store.dir_of(&id)).unwrap();
            assert!(store.delete(&id).is_err());
            assert!(std::fs::symlink_metadata(store.dir_of(&id)).is_ok());
            assert_eq!(std::fs::read(outside.join("keep.txt")).unwrap(), b"keep");
        }
    }

    #[test]
    fn delete_refused_while_open() {
        let (_d, _p, store) = setup();
        let m = store.create("Open", plain()).unwrap();
        let open = OpenWorkspaces::default();
        open.open(&store, "research_1", &m.id, 0).unwrap();
        assert_eq!(open.device_of(&m.id).as_deref(), Some("research_1"));
        assert!(matches!(
            store.delete_closed(&m.id, &open),
            Err(WorkspaceError::Busy(_))
        ));
        assert!(store.dir_of(&m.id).is_dir());
        // One workspace per device and one device per workspace.
        let other = store.create("Other", plain()).unwrap();
        assert!(open.open(&store, "research_1", &other.id, 0).is_err());
        assert!(open.open(&store, "play_1", &m.id, 0).is_err());
        // An operation in progress makes another one wait its turn.
        {
            let _held = store.lock(&m.id).unwrap();
            assert!(matches!(
                store.rename(&m.id, "Busy"),
                Err(WorkspaceError::Busy(_))
            ));
        }
        let link = open.close("research_1").unwrap();
        assert_eq!(link.id, m.id);
        assert_eq!(link.saved_through, None);
        store.delete_closed(&m.id, &open).unwrap();
        assert!(!store.dir_of(&m.id).exists());
    }

    #[test]
    fn bad_id_is_refused() {
        let (_d, _p, store) = setup();
        for bad in [
            "../x",
            "ABCDEF0123456789",
            "",
            "0123456789abcde",
            "0123456789abcdef0",
        ] {
            assert!(WorkspaceId::parse(bad).is_none(), "{bad}");
            assert_eq!(parse_id(bad), Err(WorkspaceError::NotFound), "{bad}");
        }
        assert!(parse_id("0123456789abcdef").is_ok());
        // Folders whose names aren't ids are not workspaces.
        for name in ["ABCDEF0123456789", "x", ".deleting-0123456789abcdef"] {
            std::fs::create_dir(store.dir.join(name)).unwrap();
        }
        assert!(store.list().is_empty());
        let unknown = WorkspaceId::parse("fedcba9876543210").unwrap();
        assert_eq!(store.load(&unknown), Err(WorkspaceError::NotFound));
    }

    #[test]
    fn only_500_newest_are_listed() {
        let (_d, _p, store) = setup();
        let base = store.create("Template", plain()).unwrap();
        std::fs::remove_dir_all(store.dir_of(&base.id)).unwrap();
        let start = datetime!(2026-01-01 00:00:00 UTC);
        for n in 0..=MAX_WORKSPACES as u64 {
            let mut m = base.clone();
            m.id = WorkspaceId::parse(&format!("{n:016x}")).unwrap();
            m.name = format!("Workspace {n}");
            m.updated = start + time::Duration::minutes(n as i64);
            let folder = store.dir_of(&m.id);
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join(MANIFEST_FILE), m.to_json().unwrap()).unwrap();
        }
        let list = store.list();
        assert_eq!(list.len(), MAX_WORKSPACES);
        assert_eq!(list[0].id().as_str(), format!("{:016x}", MAX_WORKSPACES));
        assert!(
            list.iter().all(|s| s.id().as_str() != "0000000000000000"),
            "the oldest is left out"
        );
    }

    #[test]
    fn sweeper_removes_old_tmp_files_inside_workspaces() {
        use crate::workspace::parts::{CAPTURES_DIR, TRAFFIC_DIR};
        let (_d, paths, store) = setup();
        let m = store.create("Kept", plain()).unwrap();
        let folder = store.dir_of(&m.id);
        let traffic = folder.join(TRAFFIC_DIR);
        let captures = folder.join(CAPTURES_DIR);
        std::fs::create_dir(&traffic).unwrap();
        std::fs::create_dir(&captures).unwrap();
        let leftovers = [
            traffic.join("t-20261217-100000.aemutraffic.tmp"),
            captures.join("c-20261217-100000.pcap.tmp"),
            folder.join(".workspace.json.123-4.tmp"),
        ];
        let kept = [
            traffic.join("t-20261217-090000.aemutraffic"),
            captures.join("c-20261217-090000.pcap"),
        ];
        for f in leftovers.iter().chain(&kept) {
            std::fs::write(f, b"x").unwrap();
        }
        // Fresh ones may belong to a Save running now: kept.
        crate::sweep::sweep_workspaces_at(&paths, std::time::SystemTime::now());
        assert!(leftovers.iter().all(|f| f.exists()));
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(48 * 3600);
        crate::sweep::sweep_workspaces_at(&paths, later);
        for f in &leftovers {
            assert!(!f.exists(), "{}", f.display());
        }
        for f in &kept {
            assert!(f.exists(), "{}", f.display());
        }
        assert_eq!(store.load(&m.id).unwrap(), m);
    }

    #[test]
    fn parts_whose_file_is_missing_are_dropped_and_counted() {
        use crate::workspace::parts::{TRAFFIC_DIR, TRAFFIC_EXT};
        let (_d, _p, store) = setup();
        let mut m = store.create("Bank", plain()).unwrap();
        let traffic = store.dir_of(&m.id).join(TRAFFIC_DIR);
        std::fs::create_dir(&traffic).unwrap();
        for name in ["t-present", "t-gone"] {
            m.traffic.push(TrafficPart {
                name: name.into(),
                saved: OffsetDateTime::now_utc(),
                flows: 1,
                traces: Vec::new(),
                bytes: 1,
            });
        }
        m.captures.push(CapturePart {
            name: "c-gone".into(),
            from: "x.pcap".into(),
            size: 1,
            added: OffsetDateTime::now_utc(),
        });
        store.save_manifest(&m).unwrap();
        std::fs::write(traffic.join(format!("t-present.{TRAFFIC_EXT}")), b"x").unwrap();
        assert_eq!(store.missing_parts(&m.id), 0);
        store.drop_missing_parts();
        let after = store.load(&m.id).unwrap();
        let names: Vec<&str> = after.traffic.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["t-present"]);
        assert!(after.captures.is_empty());
        assert_eq!(store.missing_parts(&m.id), 2);
        // Nothing more is missing: the count stays as it was.
        store.drop_missing_parts();
        assert_eq!(store.missing_parts(&m.id), 2);
    }

    #[test]
    fn sweeper_removes_deleting_and_import_leftovers() {
        let (_d, paths, store) = setup();
        let kept = store.create("Kept", plain()).unwrap();
        let leftovers = [
            paths.workspaces.join(".deleting-0123456789abcdef"),
            paths.workspaces.join(".creating-0123456789abcdef"),
            paths.tmp.join("wsimport-00ff00ff00ff00ff"),
        ];
        for dir in &leftovers {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("part"), b"x").unwrap();
        }
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(48 * 3600);
        crate::sweep::sweep_workspaces_at(&paths, later);
        crate::sweep::sweep_stale_at(
            &paths.tmp,
            &crate::sweep::swept_prefixes(),
            crate::tools::STALE_DB_AGE,
            later,
        );
        for dir in &leftovers {
            assert!(!dir.exists(), "{}", dir.display());
        }
        assert_eq!(store.load(&kept.id).unwrap(), kept);
    }

    #[test]
    fn rename_to_secret_looking_name_is_refused() {
        let (_d, _p, store) = setup();
        let m = store.create("Plain", plain()).unwrap();
        assert_eq!(
            store.rename(&m.id, "AKIAABCDEFGHIJKLMNOP"), // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
            Err(WorkspaceError::LooksSecret)
        );
        assert_eq!(
            store.create("ASIAABCDEFGHIJKLMNOP", plain()), // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
            Err(WorkspaceError::LooksSecret)
        );
        assert_eq!(store.load(&m.id).unwrap().name, "Plain");
        assert!(matches!(
            store.rename(&m.id, "x".repeat(81).as_str()),
            Err(WorkspaceError::BadName(_))
        ));
    }

    #[test]
    fn command_debug_shows_lengths_only() {
        let cmd = WorkspaceCommand::SetNotes {
            id: "0123456789abcdef".into(),
            text: "password=hunter2".into(),
        };
        let shown = format!("{cmd:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("16"), "{shown}");
        let cmd = WorkspaceCommand::Create {
            name: "Bank secret".into(),
            device: Some("research_1".into()),
            snapshot: Some("clean_boot".into()),
            open: false,
        };
        let shown = format!("{cmd:?}");
        assert!(!shown.contains("Bank"), "{shown}");
        assert!(!shown.contains("research_1"), "{shown}");
        assert!(!shown.contains("clean_boot"), "{shown}");
        let cmd = WorkspaceCommand::AddTrafficFile {
            id: "0123456789abcdef".into(),
            src: "/Users/someone/Bank.aemutraffic".into(),
        };
        assert!(!format!("{cmd:?}").contains("Bank"));
        let cmd = WorkspaceCommand::OpenTraffic {
            id: "0123456789abcdef".into(),
            part: "t-20261217-101500".into(),
        };
        assert!(!format!("{cmd:?}").contains("t-2026"));
        // The notes event shows a length, never the text.
        let event = crate::Event::WorkspaceNotes {
            id: "0123456789abcdef".into(),
            text: crate::NotesText("password=hunter2".into()),
            cut: false,
        };
        let shown = format!("{event:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("<16 bytes>"), "{shown}");
        let cmd = WorkspaceCommand::Rename {
            id: "0123456789abcdef".into(),
            name: "Bank secret".into(),
        };
        assert!(!format!("{cmd:?}").contains("Bank"));
    }

    #[test]
    fn open_waits_for_the_workspaces_turn() {
        let (_d, _p, store) = setup();
        let m = store.create("Turn", plain()).unwrap();
        let open = OpenWorkspaces::default();
        {
            // A Delete (or any change) holds the turn: no open meanwhile.
            let _held = store.lock(&m.id).unwrap();
            assert!(matches!(
                open.open(&store, "research_1", &m.id, 0),
                Err(WorkspaceError::Busy(_))
            ));
        }
        assert_eq!(open.device_of(&m.id), None);
        // A deleted workspace can't be opened.
        store.delete(&m.id).unwrap();
        assert!(matches!(
            open.open(&store, "research_1", &m.id, 0),
            Err(WorkspaceError::NotFound)
        ));
        assert_eq!(open.device_of(&m.id), None);
    }

    #[test]
    fn set_notes_moves_updated() {
        let (_d, _p, store) = setup();
        let m = store.create("Notes", plain()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        store.set_notes(&m.id, "a note").unwrap();
        let after = store.load(&m.id).unwrap();
        assert!(after.updated > m.updated, "{} {}", after.updated, m.updated);
        assert_eq!(after.name, m.name);
    }
}
