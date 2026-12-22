//! Saving a device's new traffic, traces and captures into the workspace
//! open on it, as parts: `traffic/t-<stamp>.aemutraffic` (an ordinary
//! session file with the device's flows since the last Save and its traces
//! not in any part yet) and `captures/c-<stamp>.pcap` (a copy of a finished
//! capture made since the workspace was created). Also adding a session
//! file from elsewhere, removing a part and opening a traffic part.
//!
//! A part is written under a temporary name without the workspace's turn
//! (a big Save never makes a notes autosave or a Rename `Busy`); the turn
//! is taken only to rename the files into place and save the manifest,
//! which is read again under it. The manifest is saved last; on any error
//! the new files are removed and the device's mark stays where it was.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aemu_proxy::{
    Attachment, FlowState, FlowStore, MAX_ATTACHMENTS, MAX_SESSION_FILE, is_attachment_name,
};
use aemu_sdk::UserError;
use time::OffsetDateTime;

use super::model::*;
use super::store::*;
use crate::state::{SharedCore, uerr};
use crate::{Event, FlowId};

/// Reads the free space of the volume holding a path
/// (`aemu_platform::free_space` in the app).
pub(crate) type FreeSpace = fn(&Path) -> std::io::Result<u64>;

/// The folder of the traffic parts in a workspace.
pub(crate) const TRAFFIC_DIR: &str = "traffic";
/// The folder of the capture parts in a workspace.
pub(crate) const CAPTURES_DIR: &str = "captures";
/// A traffic part's file extension.
pub(crate) const TRAFFIC_EXT: &str = "aemutraffic";
/// A capture part's file extension.
pub(crate) const CAPTURE_EXT: &str = "pcap";
/// `Event::WorkspaceUnsaved` comes at most this often per device.
const UNSAVED_EVERY: Duration = Duration::from_secs(1);
/// How long a Save or an add waits for the workspace's turn.
const TURN_WAIT: Duration = Duration::from_secs(5);
const SAVE_FAILED: &str = "Couldn't save to the workspace";

/// What a device has that its workspace doesn't hold yet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnsavedCounts {
    pub flows: usize,
    pub traces: usize,
    pub captures: usize,
}

/// What a Save wrote. `part` is the new traffic part, `None` when no flow
/// or trace was new (captures can still have been added).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveReport {
    pub part: Option<String>,
    pub flows: u64,
    pub traces: usize,
    /// Traces that didn't fit the session's caps (not saved).
    pub traces_left_out: usize,
    pub captures: usize,
    /// Captures not added because the workspace holds `MAX_CAPTURE_PARTS`.
    pub captures_left_out: usize,
    /// Flows still streaming: left unsaved for the next Save.
    pub flows_streaming: usize,
    /// Traces still recording: left unsaved for the next Save.
    pub traces_recording: usize,
    /// Captures still being recorded or moved in: left for the next Save.
    pub captures_busy: usize,
}

/// The saves running and the unsaved counts sent, per device.
#[derive(Debug, Default)]
pub(crate) struct PartsState {
    saving: Mutex<HashSet<WorkspaceId>>,
    unsaved: Mutex<HashMap<String, Throttle>>,
}

#[derive(Debug, Default)]
struct Throttle {
    sent: Option<Instant>,
    pending: bool,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl PartsState {
    /// Forgets `device` (its link ended).
    pub(crate) fn forget(&self, device: &str) {
        lock(&self.unsaved).remove(device);
    }
}

/// One Save of workspace `id` at a time; ends when dropped.
struct Saving<'a> {
    state: &'a PartsState,
    id: WorkspaceId,
}

impl Drop for Saving<'_> {
    fn drop(&mut self) {
        lock(&self.state.saving).remove(&self.id);
    }
}

impl PartsState {
    fn begin(&self, id: &WorkspaceId) -> Result<Saving<'_>, WorkspaceError> {
        if !lock(&self.saving).insert(id.clone()) {
            return Err(WorkspaceError::Busy(
                "This workspace is being saved already".into(),
            ));
        }
        Ok(Saving {
            state: self,
            id: id.clone(),
        })
    }
}

/// What is new on a device for the workspace open on it.
struct Pending {
    link: OpenLink,
    manifest: WorkspaceManifest,
    live: std::sync::Arc<FlowStore>,
    store_epoch: u64,
    /// The finished flows not saved yet, in id order (saved now).
    ids: Vec<FlowId>,
    /// The flows not saved yet that are still streaming (left for later).
    open: Vec<FlowId>,
    /// The saved flows above the mark (see `OpenLink::saved_above`).
    above: BTreeSet<FlowId>,
    mark: Option<FlowId>,
    /// The wire bytes of `ids`.
    flows_bytes: u64,
    saved_traces: HashSet<String>,
    /// The finished captures not in the workspace (nor removed from it),
    /// oldest first.
    captures: Vec<crate::capture::CaptureFile>,
    /// The captures left for later: still written or being moved in.
    captures_busy: usize,
}

/// A capture's file name as a part's `from` shows it.
fn from_name(path: &Path) -> String {
    display(
        &path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    )
}

/// What `device` has that its workspace doesn't (blocking).
fn pending(core: &SharedCore, device: &str) -> Result<Option<Pending>, WorkspaceError> {
    let Some(link) = core.open_workspaces.link(device) else {
        return Ok(None);
    };
    let manifest = core.workspaces.load(&link.id)?;
    let live = core.proxy.live_store();
    let store_epoch = live.version().0;
    // A mark from another epoch (the store was cleared) doesn't count.
    let (mark, above) = if link.saved_epoch == store_epoch {
        (link.saved_through, link.saved_above.clone())
    } else {
        (None, BTreeSet::new())
    };
    // Only finished flows are saved: one still streaming (a long poll, a
    // download, a WebSocket) stays unsaved until it ends.
    let mut ids = Vec::new();
    let mut open = Vec::new();
    let mut flows_bytes = 0u64;
    for id in live.ids_of_device(device) {
        if mark.is_some_and(|m| id <= m) || above.contains(&id) {
            continue;
        }
        let Some(d) = live.detail(id) else {
            continue;
        };
        if d.summary.state == FlowState::Pending {
            open.push(id);
        } else {
            flows_bytes = flows_bytes
                .saturating_add(d.summary.req_size)
                .saturating_add(d.summary.res_size);
            ids.push(id);
        }
    }
    let saved_traces: HashSet<String> = manifest
        .traffic
        .iter()
        .flat_map(|p| p.traces.iter().cloned())
        .collect();
    let held: HashSet<&str> = manifest
        .captures
        .iter()
        .map(|c| c.from.as_str())
        .chain(manifest.removed_captures.iter().map(String::as_str))
        .collect();
    let created = manifest.created.unix_timestamp();
    let in_use = crate::capture::in_use(core);
    let (mut captures, busy): (Vec<_>, Vec<_>) =
        crate::capture::list_files(&core.paths.captures, device, &in_use)
            .into_iter()
            .filter(|f| f.modified >= created && !held.contains(from_name(&f.path).as_str()))
            .partition(|f| !f.running && !f.maybe_running);
    let mut captures_busy = busy.len();
    // Asked after the listing: a recording moved in meanwhile may have
    // been listed half-written. Its captures wait for the next Save.
    if crate::capture_record::is_moving_in(core, device) {
        captures_busy += captures.len();
        captures.clear();
    }
    captures.reverse();
    Ok(Some(Pending {
        link,
        manifest,
        live,
        store_epoch,
        ids,
        open,
        above,
        mark,
        flows_bytes,
        saved_traces,
        captures,
        captures_busy,
    }))
}

/// How many flows, traces and captures of `device` its workspace doesn't
/// hold yet (captures only as many as it has room for); `None` without a workspace open on it (or when its manifest
/// can't be read). Blocking.
pub(crate) fn unsaved(core: &SharedCore, device: &str) -> Option<UnsavedCounts> {
    let p = pending(core, device).ok()??;
    let traces = core
        .traces
        .traces(device)
        .iter()
        .filter(|t| !p.saved_traces.contains(&t.name))
        .count();
    // Only the captures a Save could add: past the cap, none are unsaved.
    let slots = MAX_CAPTURE_PARTS.saturating_sub(p.manifest.captures.len());
    Some(UnsavedCounts {
        flows: p.ids.len() + p.open.len(),
        traces,
        captures: p.captures.len().min(slots),
    })
}

/// After `FlowsChanged`: sends `Event::WorkspaceUnsaved` for each device
/// with a workspace open, at most once every [`UNSAVED_EVERY`] per device
/// (a change inside that time is sent when it ends).
pub(crate) fn flows_changed(core: &SharedCore) {
    for device in core.open_workspaces.devices() {
        send_unsaved(core, device);
    }
}

/// Sends `device`'s unsaved counts now, or when its last ones are
/// [`UNSAVED_EVERY`] old.
pub(crate) fn send_unsaved(core: &SharedCore, device: String) {
    let delay = {
        let mut map = lock(&core.open_workspaces.parts.unsaved);
        let t = map.entry(device.clone()).or_default();
        if t.pending {
            return;
        }
        t.pending = true;
        t.sent.map_or(Duration::ZERO, |s| {
            UNSAVED_EVERY.saturating_sub(s.elapsed())
        })
    };
    let core = core.clone();
    tokio::spawn(async move {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if let Some(t) = lock(&core.open_workspaces.parts.unsaved).get_mut(&device) {
            t.pending = false;
            t.sent = Some(Instant::now());
        }
        let (c, d) = (core.clone(), device.clone());
        let counts = tokio::task::spawn_blocking(move || unsaved(&c, &d))
            .await
            .ok()
            .flatten();
        if let Some(counts) = counts {
            core.emit(Event::WorkspaceUnsaved { device, counts });
        }
    });
}

/// `bytes` for a person: GiB or MiB with one decimal, or bytes.
pub(super) fn size_text(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= 1024.0 * MIB {
        format!("{:.1} GiB", b / (1024.0 * MIB))
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// `t-` or `c-` and the local time, `<prefix>-<yyyymmdd-hhmmss>`.
pub(super) fn stamp(prefix: char) -> String {
    let now = crate::capture::local_now();
    format!(
        "{prefix}-{:04}{:02}{:02}-{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Whether anything (a link included) is at `path`.
fn taken(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The first free part name from `base` (`base`, `base-2`, …): not in
/// `used` and with neither its file nor its temporary file in `dir`.
fn free_name(base: &str, ext: &str, dir: &Path, used: &HashSet<String>) -> Option<String> {
    (1..=99)
        .map(|n| {
            if n == 1 {
                base.to_owned()
            } else {
                format!("{base}-{n}")
            }
        })
        .find(|n| {
            !used.contains(n)
                && !taken(&dir.join(format!("{n}.{ext}")))
                && !taken(&dir.join(format!("{n}.{ext}.tmp")))
        })
}

/// Makes `dir` owner-only when it is missing; an existing one must be a
/// plain folder (left as it is).
fn part_dir(dir: &Path) -> Result<(), WorkspaceError> {
    match plain_dir(dir) {
        Ok(()) => Ok(()),
        Err(WorkspaceError::NotFound) => aemu_platform::ensure_private_dir(dir).map_err(|e| io(&e)),
        Err(e) => Err(e),
    }
}

/// The files a Save or an add made so far: removed on drop unless kept.
#[derive(Default)]
struct Made(Vec<PathBuf>);

impl Made {
    fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for Made {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Takes workspace `id`'s turn, waiting up to [`TURN_WAIT`] for a short
/// change (a notes save, a rename) to end.
pub(super) fn turn<'a>(
    store: &'a WorkspaceStore,
    id: &WorkspaceId,
) -> Result<BusyGuard<'a>, WorkspaceError> {
    let until = Instant::now() + TURN_WAIT;
    loop {
        match store.lock(id) {
            Err(WorkspaceError::Busy(_)) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// Copies the plain file `src` (never through a link) to the new
/// owner-only file `dest` (recorded in `made` once it exists), at most
/// `cap` bytes (`TooLarge` beyond). Its size.
fn copy_plain(
    src: &Path,
    dest: &Path,
    cap: u64,
    what: &'static str,
    made: &mut Made,
) -> Result<u64, WorkspaceError> {
    let from = open_plain(src).map_err(|e| io(&e))?;
    let mut to = aemu_platform::create_private_file(dest).map_err(|e| io(&e))?;
    made.0.push(dest.to_path_buf());
    let n = std::io::copy(
        &mut std::io::Read::take(from, cap.saturating_add(1)),
        &mut to,
    )
    .map_err(|e| io(&e))?;
    if n > cap {
        return Err(WorkspaceError::TooLarge(what));
    }
    to.flush().map_err(|e| io(&e))?;
    to.sync_all().map_err(|e| io(&e))?;
    Ok(n)
}

fn cap_text(n: usize, what: &str) -> String {
    format!("This workspace holds {n} {what}. Export it or remove one first.")
}

/// Saves `device`'s new flows, traces and captures into the workspace open
/// on it (see the module docs). The flows are the device's in the live
/// store newer than the link's mark (from the same store epoch); the
/// traces those of the device in no traffic part yet; the captures its
/// finished ones made since the workspace was created and not in it yet.
/// `free` must report the parts' estimated size plus `MIN_FREE_DISK`.
pub(crate) async fn save_parts(
    core: &SharedCore,
    device: &str,
    free: FreeSpace,
) -> Result<SaveReport, UserError> {
    let c = core.clone();
    let d = device.to_owned();
    tokio::task::spawn_blocking(move || save_blocking(&c, &d, free))
        .await
        .unwrap_or_else(|e| Err(WorkspaceError::Io(e.to_string())))
        .map_err(|e| uerr(SAVE_FAILED, e.to_string(), ""))
}

#[cfg(test)]
type Hook = Box<dyn Fn() + Send>;

/// Runs between writing a Save's files and taking the turn (tests only),
/// per workspace folder.
#[cfg(test)]
static MID_SAVE: Mutex<Vec<(PathBuf, Hook)>> = Mutex::new(Vec::new());

#[cfg(test)]
fn set_mid_save_hook(folder: &Path, f: Hook) {
    lock(&MID_SAVE).push((folder.to_path_buf(), f));
}

fn mid_save(_folder: &Path) {
    #[cfg(test)]
    for (dir, f) in lock(&MID_SAVE).iter() {
        if dir == _folder {
            f();
        }
    }
}

fn save_blocking(
    core: &SharedCore,
    device: &str,
    free: FreeSpace,
) -> Result<SaveReport, WorkspaceError> {
    let Some(link) = core.open_workspaces.link(device) else {
        return Err(WorkspaceError::Refused(
            "No workspace is open on this device. Open or create one first.".into(),
        ));
    };
    let _saving = core.open_workspaces.parts.begin(&link.id)?;
    let Some(p) = pending(core, device)? else {
        return Err(WorkspaceError::NotFound);
    };
    if p.link.id != link.id {
        return Err(WorkspaceError::Busy(
            "The workspace open on this device changed; save again".into(),
        ));
    }
    let (attachments, left_out) = core.traces.attachments_except(device, &p.saved_traces);
    let left = SaveReport {
        traces_left_out: left_out,
        flows_streaming: p.open.len(),
        traces_recording: core.traces.recording_except(device, &p.saved_traces),
        captures_busy: p.captures_busy,
        ..SaveReport::default()
    };
    let traffic = !p.ids.is_empty() || !attachments.is_empty();
    // As many captures as the workspace has room for, oldest first; the
    // rest are counted, never blocking the traffic part.
    let slots = MAX_CAPTURE_PARTS.saturating_sub(p.manifest.captures.len());
    let fit = p.captures.len().min(slots);
    let mut captures_left_out = p.captures.len() - fit;
    let to_copy = p.captures.get(..fit).unwrap_or_default();
    if !traffic && to_copy.is_empty() {
        return Ok(SaveReport {
            captures_left_out,
            ..left
        });
    }
    check_traffic_cap(&p.manifest, traffic)?;
    // The parts' estimated size: the flows' bytes on the wire, the traces
    // and the captures.
    let flows_bytes = p.flows_bytes;
    let traces_bytes: u64 = attachments
        .iter()
        .map(|a| (a.meta.len() + a.jsonl.len()) as u64)
        .fold(0, u64::saturating_add);
    let captures_bytes: u64 = to_copy.iter().map(|f| f.size).fold(0, u64::saturating_add);
    let needed = flows_bytes
        .saturating_add(traces_bytes)
        .saturating_add(captures_bytes)
        .saturating_add(aemu_platform::MIN_FREE_DISK);
    let folder = core.workspaces.folder(&link.id)?;
    let available = free(&folder)
        .map_err(|_| WorkspaceError::Refused("The free disk space couldn't be read".into()))?;
    if available < needed {
        return Err(WorkspaceError::Refused(format!(
            "Not enough free space: {} needed",
            size_text(needed)
        )));
    }

    let mut made = Made::default();
    // The traffic part, under a temporary name.
    let traffic_part = if traffic {
        Some(write_traffic(&folder, &p, &attachments, &mut made)?)
    } else {
        None
    };
    // The captures, each under a temporary name.
    let mut captures = Vec::new();
    if !to_copy.is_empty() {
        let dir = folder.join(CAPTURES_DIR);
        part_dir(&dir)?;
        let mut used: HashSet<String> =
            p.manifest.captures.iter().map(|c| c.name.clone()).collect();
        let base = stamp('c');
        for f in to_copy {
            let name = free_name(&base, CAPTURE_EXT, &dir, &used)
                .ok_or_else(|| WorkspaceError::Busy("No free capture name; save again".into()))?;
            used.insert(name.clone());
            let tmp = dir.join(format!("{name}.{CAPTURE_EXT}.tmp"));
            // A finished capture: copied whole.
            let copied = copy_plain(&f.path, &tmp, u64::MAX, "capture", &mut made)?;
            captures.push((name, tmp, from_name(&f.path), copied));
        }
    }
    mid_save(&folder);

    // Into place and into the manifest, under the turn, with the manifest
    // read again (a rename or notes save may have run meanwhile).
    let _turn = turn(&core.workspaces, &link.id)?;
    let mut m = core.workspaces.load(&link.id)?;
    check_traffic_cap(&m, traffic_part.is_some())?;
    // Room may have changed meanwhile: copies that no longer fit go.
    let slots = MAX_CAPTURE_PARTS.saturating_sub(m.captures.len());
    while captures.len() > slots {
        if let Some((_, tmp, _, _)) = captures.pop() {
            let _ = std::fs::remove_file(&tmp);
            captures_left_out += 1;
        }
    }
    let now = OffsetDateTime::now_utc();
    let mut report = SaveReport {
        captures_left_out,
        ..left
    };
    if let Some((name, tmp, bytes)) = traffic_part {
        if m.traffic.iter().any(|t| t.name == name) {
            return Err(WorkspaceError::Busy(
                "The part name is taken; save again".into(),
            ));
        }
        let dest = folder
            .join(TRAFFIC_DIR)
            .join(format!("{name}.{TRAFFIC_EXT}"));
        place(&tmp, &dest, &mut made)?;
        let traces: Vec<String> = attachments.iter().map(|a| a.name.clone()).collect();
        report.flows = p.ids.len() as u64;
        report.traces = traces.len();
        m.traffic.push(TrafficPart {
            name: name.clone(),
            saved: now,
            flows: report.flows,
            traces,
            bytes,
        });
        report.part = Some(name);
    }
    for (name, tmp, from, size) in captures {
        if m.captures.iter().any(|c| c.name == name) {
            return Err(WorkspaceError::Busy(
                "The capture name is taken; save again".into(),
            ));
        }
        let dest = folder
            .join(CAPTURES_DIR)
            .join(format!("{name}.{CAPTURE_EXT}"));
        place(&tmp, &dest, &mut made)?;
        m.captures.push(CapturePart {
            name,
            from,
            size,
            added: now,
        });
        report.captures += 1;
    }
    core.workspaces.write_manifest(&m)?;
    made.keep();
    if !p.ids.is_empty() {
        let (through, above) = next_mark(&p);
        core.open_workspaces
            .set_mark(device, link.epoch, p.store_epoch, through, above);
    }
    Ok(report)
}

/// The mark after `p.ids` were saved: through the flow before the first
/// one still streaming (or the newest), and the saved ids above it.
fn next_mark(p: &Pending) -> (Option<FlowId>, BTreeSet<FlowId>) {
    let newest = p.ids.last().copied().max(p.mark);
    let through = match p.open.first() {
        Some(first) => Some(FlowId(first.0.saturating_sub(1))).max(p.mark),
        None => newest,
    };
    let above = p
        .above
        .iter()
        .chain(p.ids.iter())
        .copied()
        .filter(|id| through.is_none_or(|t| *id > t))
        .collect();
    (through, above)
}

/// Refuses a new traffic part past the cap, with the next step.
fn check_traffic_cap(m: &WorkspaceManifest, traffic: bool) -> Result<(), WorkspaceError> {
    if traffic && m.traffic.len() >= MAX_TRAFFIC_PARTS {
        return Err(WorkspaceError::Refused(cap_text(
            m.traffic.len(),
            "traffic recordings",
        )));
    }
    Ok(())
}

/// Renames `tmp` to `dest` (nothing may be there, a link included); `dest`
/// is then the file to remove on an error.
fn place(tmp: &Path, dest: &Path, made: &mut Made) -> Result<(), WorkspaceError> {
    if taken(dest) {
        return Err(WorkspaceError::Busy(
            "The part name is taken; save again".into(),
        ));
    }
    std::fs::rename(tmp, dest).map_err(|e| io(&e))?;
    // On disk before the manifest names it.
    if let Some(dir) = dest.parent() {
        sync_dir(dir);
    }
    for p in &mut made.0 {
        if p == tmp {
            *p = dest.to_path_buf();
        }
    }
    Ok(())
}

/// Writes the traffic part of `p` (its flows and `attachments`) to a
/// temporary file: its name, the temporary path and its size. Refused when
/// the live store was cleared before or while it was written.
fn write_traffic(
    folder: &Path,
    p: &Pending,
    attachments: &[Attachment],
    made: &mut Made,
) -> Result<(String, PathBuf, u64), WorkspaceError> {
    let dir = folder.join(TRAFFIC_DIR);
    part_dir(&dir)?;
    let used: HashSet<String> = p.manifest.traffic.iter().map(|t| t.name.clone()).collect();
    let name = free_name(&stamp('t'), TRAFFIC_EXT, &dir, &used)
        .ok_or_else(|| WorkspaceError::Busy("No free part name; save again".into()))?;
    let tmp = dir.join(format!("{name}.{TRAFFIC_EXT}.tmp"));
    let cleared = || {
        WorkspaceError::Refused("The traffic was cleared while it was saved. Save again.".into())
    };
    if p.live.version().0 != p.store_epoch {
        return Err(cleared());
    }
    // `save_session_with` makes the file new (never through a link) and
    // removes it when it fails.
    aemu_proxy::save_session_with(
        &p.live,
        &p.ids,
        &tmp,
        aemu_platform::app_version(),
        attachments,
    )
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;
    made.0.push(tmp.clone());
    if p.live.version().0 != p.store_epoch {
        return Err(cleared());
    }
    let bytes = std::fs::symlink_metadata(&tmp).map_err(|e| io(&e))?.len();
    Ok((name, tmp, bytes))
}

/// Adds the session file `src` (a plain file of at most
/// [`MAX_SESSION_FILE`], never through a link) to workspace `id` as a new
/// traffic part. It is copied in first, then the copy is checked with
/// `load_session` (spilling into a throwaway `wsimport-` folder in `tmp`),
/// so what is checked is what is kept. Blocking. The part's name.
pub(crate) fn add_traffic_file(
    store: &WorkspaceStore,
    id: &WorkspaceId,
    src: &Path,
    tmp: &Path,
) -> Result<String, WorkspaceError> {
    let not_session =
        || WorkspaceError::Refused("This file is not a traffic recording (.aemutraffic).".into());
    let meta = std::fs::symlink_metadata(src).map_err(|e| io(&e))?;
    if !meta.is_file() {
        return Err(not_session());
    }
    if meta.len() > MAX_SESSION_FILE {
        return Err(WorkspaceError::TooLarge("traffic recording"));
    }
    let folder = store.folder(id)?;
    check_traffic_cap(&store.load(id)?, true)?;
    let dir = folder.join(TRAFFIC_DIR);
    part_dir(&dir)?;
    let mut made = Made::default();
    let used: HashSet<String> = store
        .load(id)?
        .traffic
        .into_iter()
        .map(|t| t.name)
        .collect();
    let name = free_name(&stamp('t'), TRAFFIC_EXT, &dir, &used)
        .ok_or_else(|| WorkspaceError::Busy("No free part name; try again".into()))?;
    let staged = dir.join(format!("{name}.{TRAFFIC_EXT}.tmp"));
    let bytes = copy_plain(
        src,
        &staged,
        MAX_SESSION_FILE,
        "traffic recording",
        &mut made,
    )?;
    aemu_platform::ensure_private_dir(tmp).map_err(|e| io(&e))?;
    let spill = tmp.join(format!("{IMPORT_PREFIX}{}", crate::proxy::random_hex()));
    let checked = aemu_proxy::load_session(&staged, spill.clone());
    let report = match checked {
        Ok((loaded, report)) => {
            // Its spill folder goes with it.
            drop(loaded);
            report
        }
        Err(_) => {
            if plain_dir(&spill).is_ok() {
                let _ = std::fs::remove_dir_all(&spill);
            }
            return Err(not_session());
        }
    };
    let traces = trace_names(&report);
    let _turn = turn(store, id)?;
    let mut m = store.load(id)?;
    check_traffic_cap(&m, true)?;
    if m.traffic.iter().any(|t| t.name == name) {
        return Err(WorkspaceError::Busy(
            "The part name is taken; try again".into(),
        ));
    }
    let dest = dir.join(format!("{name}.{TRAFFIC_EXT}"));
    place(&staged, &dest, &mut made)?;
    m.traffic.push(TrafficPart {
        name: name.clone(),
        saved: OffsetDateTime::now_utc(),
        flows: report.flows as u64,
        traces,
        bytes,
    });
    store.write_manifest(&m)?;
    made.keep();
    Ok(name)
}

/// The names of a loaded session's traces, as a `TrafficPart` lists them
/// (valid, once each, at most `MAX_ATTACHMENTS`).
pub(super) fn trace_names(report: &aemu_proxy::LoadReport) -> Vec<String> {
    let mut traces: Vec<String> = Vec::new();
    for a in &report.attachments {
        if is_attachment_name(&a.name)
            && !traces.contains(&a.name)
            && traces.len() < MAX_ATTACHMENTS
        {
            traces.push(a.name.clone());
        }
    }
    traces
}

/// Removes part `part` (a traffic part `t-…` or a capture `c-…`) from
/// workspace `id`: out of the manifest first, then its file.
pub(crate) fn remove_part(
    store: &WorkspaceStore,
    id: &WorkspaceId,
    part: &str,
) -> Result<(), WorkspaceError> {
    let not_found =
        || WorkspaceError::Refused(format!("{} is not in this workspace", display(part)));
    let (sub, ext) = if is_part_name(part, 't') {
        (TRAFFIC_DIR, TRAFFIC_EXT)
    } else if is_part_name(part, 'c') {
        (CAPTURES_DIR, CAPTURE_EXT)
    } else {
        return Err(not_found());
    };
    let _turn = turn(store, id)?;
    let folder = store.folder(id)?;
    let mut m = store.load(id)?;
    let before = m.traffic.len() + m.captures.len();
    m.traffic.retain(|t| t.name != part);
    // A removed capture's source is remembered, so a Save doesn't add it
    // again (the oldest names go past the cap).
    if let Some(c) = m.captures.iter().find(|c| c.name == part) {
        let from = c.from.clone();
        if !m.removed_captures.contains(&from) {
            m.removed_captures.push(from);
        }
        let over = m
            .removed_captures
            .len()
            .saturating_sub(MAX_REMOVED_CAPTURES);
        m.removed_captures.drain(..over);
    }
    m.captures.retain(|c| c.name != part);
    if m.traffic.len() + m.captures.len() == before {
        return Err(not_found());
    }
    store.write_manifest(&m)?;
    // A link there is removed itself, never what it points to.
    let file = folder.join(sub).join(format!("{part}.{ext}"));
    match std::fs::remove_file(&file) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(&e)),
    }
}

/// Opens traffic part `part` of workspace `id` as the session shown (with
/// its traces), as Open session does. Errors name the part.
pub(crate) async fn open_traffic(
    core: &SharedCore,
    id: &WorkspaceId,
    part: &str,
) -> Result<(String, aemu_proxy::LoadReport, crate::LoadedTraces), UserError> {
    let shown = display(part);
    let failed = |why: String| {
        uerr(
            format!("Couldn't open the traffic recording {shown}"),
            "The traffic shown hasn't changed.",
            why,
        )
    };
    if !is_part_name(part, 't') {
        return Err(failed("That is not a traffic recording's name.".into()));
    }
    let c = core.clone();
    let (wid, name) = (id.clone(), part.to_owned());
    let path = tokio::task::spawn_blocking(move || {
        let m = c.workspaces.load(&wid)?;
        if !m.traffic.iter().any(|t| t.name == name) {
            return Err(WorkspaceError::Refused(
                "The workspace doesn't list it.".into(),
            ));
        }
        let path = c
            .workspaces
            .folder(&wid)?
            .join(TRAFFIC_DIR)
            .join(format!("{name}.{TRAFFIC_EXT}"));
        // A plain file only: never through a link.
        open_plain(&path).map_err(|e| io(&e))?;
        Ok(path)
    })
    .await
    .unwrap_or_else(|e| Err(WorkspaceError::Io(e.to_string())))
    .map_err(|e| failed(e.to_string()))?;
    crate::proxy::load_session_into(&core.proxy, &core.traces, path)
        .await
        .map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RunState;
    use crate::state::Live;
    use aemu_frida::{Preset, RunId, TraceEvent};
    use aemu_platform::{AppPaths, ensure_private_dir};
    use aemu_proxy::{FlowState, NewFlow, Origin, Protocol, Side, Transport};
    use std::sync::Arc;

    const DEV: &str = "research_1";

    struct Fx {
        _dir: tempfile::TempDir,
        core: SharedCore,
        id: WorkspaceId,
        events: std::sync::mpsc::Receiver<Event>,
    }

    fn new_workspace() -> NewWorkspace {
        NewWorkspace {
            device: None,
            start_snapshot: None,
            identity: None,
            ca_installed: false,
            proxy: WorkspaceProxy {
                on: false,
                upstream: None,
                accept_invalid_upstream: false,
                block_quic: false,
            },
            scripts: WorkspaceScripts {
                rules: Vec::new(),
                intercept: crate::InterceptSettings::default(),
                frida: Vec::new(),
            },
        }
    }

    /// A core with workspace "Assessment" open on `DEV`.
    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        ensure_private_dir(&paths.captures).unwrap();
        let (core, events) = crate::test_core(paths);
        let m = core
            .workspaces
            .create("Assessment", new_workspace())
            .unwrap();
        core.open_workspaces
            .open(&core.workspaces, DEV, &m.id, 0)
            .unwrap();
        Fx {
            _dir: dir,
            core,
            id: m.id,
            events,
        }
    }

    impl Fx {
        fn flow(&self, device: &str, path: &str) -> FlowId {
            let id = self.open_flow(device, path);
            self.core.proxy.live_store().finish(id, FlowState::Complete);
            id
        }

        /// A flow still streaming (not finished).
        fn open_flow(&self, device: &str, path: &str) -> FlowId {
            let live = self.core.proxy.live_store();
            let id = live.begin(
                NewFlow {
                    started: OffsetDateTime::now_utc(),
                    device: device.into(),
                    conn: 1,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: "example.com".into(),
                    path: path.into(),
                    protocol: Some(Protocol::Http1),
                    transport: Transport::Tcp,
                    origin: Origin::Device,
                },
                vec![],
            );
            live.respond(id, 200, vec![]);
            let mut sink = live.body_sink(id, Side::Response);
            sink.write(b"hello");
            drop(sink);
            id
        }

        fn trace(&self, run: u64, package: &str) -> String {
            let name = self.open_trace(run, package);
            self.core.traces.end(DEV, RunId(run));
            name
        }

        /// A trace still recording.
        fn open_trace(&self, run: u64, package: &str) -> String {
            let t = &self.core.traces;
            let name = t.begin(
                DEV,
                RunId(run),
                package,
                &[Preset::Crypto],
                OffsetDateTime::now_utc(),
            );
            t.push(
                DEV,
                RunId(run),
                &[TraceEvent {
                    at_ms: 1_700_000_000_000,
                    preset: Preset::Crypto,
                    api: "javax.crypto.Cipher.init".into(),
                    args: vec!["AES".into()],
                    ret: None,
                    thread: Some(1),
                }],
            );
            name
        }

        fn manifest(&self) -> WorkspaceManifest {
            self.core.workspaces.load(&self.id).unwrap()
        }

        fn dir(&self, sub: &str) -> PathBuf {
            self.core.workspaces.dir_of(&self.id).join(sub)
        }

        /// The file names in the workspace's `sub` folder.
        fn files(&self, sub: &str) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.dir(sub))
                .map(|d| {
                    d.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        }

        /// The paths of the flows in traffic part `name`.
        fn part_paths(&self, name: &str) -> Vec<String> {
            let file = self.dir(TRAFFIC_DIR).join(format!("{name}.{TRAFFIC_EXT}"));
            let spill = self._dir.path().join(format!("check-{name}"));
            let (store, report) = aemu_proxy::load_session(&file, spill).unwrap();
            assert_eq!(report.skipped, 0);
            store
                .summaries_since(0, 10_000)
                .rows
                .into_iter()
                .map(|r| r.path)
                .collect()
        }

        fn unsaved(&self) -> UnsavedCounts {
            unsaved(&self.core, DEV).unwrap()
        }

        /// A capture file of `device` named for `stamp`, `bytes` long.
        fn capture(&self, device: &str, stamp: &str, bytes: &[u8]) -> PathBuf {
            let path = self
                .core
                .paths
                .captures
                .join(format!("{device}-{stamp}.pcap"));
            std::fs::write(&path, bytes).unwrap();
            path
        }

        /// Marks `path` as the capture running device `device` writes.
        fn running(&self, device: &str, path: &Path) {
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let mut live = Live::new(RunState::Running, "Phone".into(), tx);
            live.capture = Some(path.to_path_buf());
            live.capture_known = true;
            self.core.live().insert(device.into(), live);
        }
    }

    fn plenty(_: &Path) -> std::io::Result<u64> {
        Ok(u64::MAX)
    }

    fn just_the_minimum(_: &Path) -> std::io::Result<u64> {
        Ok(aemu_platform::MIN_FREE_DISK)
    }

    async fn save(fx: &Fx) -> Result<SaveReport, UserError> {
        save_parts(&fx.core, DEV, plenty).await
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn save_writes_only_this_devices_flows() {
        let fx = fx();
        fx.flow(DEV, "/a");
        fx.flow("play_1", "/other");
        fx.flow(DEV, "/b");
        let report = save(&fx).await.unwrap();
        let name = report.part.clone().unwrap();
        assert!(is_part_name(&name, 't'), "{name}");
        assert_eq!(report.flows, 2);
        assert_eq!(fx.part_paths(&name), ["/a", "/b"]);
        let m = fx.manifest();
        assert_eq!(m.traffic.len(), 1);
        assert_eq!(m.traffic[0].name, name);
        assert_eq!(m.traffic[0].flows, 2);
        let file = fx.dir(TRAFFIC_DIR).join(format!("{name}.{TRAFFIC_EXT}"));
        assert_eq!(m.traffic[0].bytes, std::fs::metadata(&file).unwrap().len());
        // Only the part: no temporary file is left.
        assert_eq!(fx.files(TRAFFIC_DIR), [format!("{name}.{TRAFFIC_EXT}")]);
        #[cfg(unix)]
        {
            assert_eq!(mode(&file), 0o600);
            assert_eq!(mode(&fx.dir(TRAFFIC_DIR)), 0o700);
        }
    }

    #[tokio::test]
    async fn second_save_writes_only_new_flows() {
        let fx = fx();
        fx.flow(DEV, "/a");
        let first = save(&fx).await.unwrap().part.unwrap();
        fx.flow(DEV, "/c");
        let report = save(&fx).await.unwrap();
        let second = report.part.unwrap();
        assert_ne!(first, second);
        assert_eq!(report.flows, 1);
        assert_eq!(fx.part_paths(&first), ["/a"]);
        assert_eq!(fx.part_paths(&second), ["/c"]);
        assert_eq!(fx.manifest().traffic.len(), 2);
    }

    #[tokio::test]
    async fn nothing_new_writes_no_part() {
        let fx = fx();
        let report = save(&fx).await.unwrap();
        assert_eq!(report, SaveReport::default());
        assert!(fx.files(TRAFFIC_DIR).is_empty());
        assert!(fx.manifest().traffic.is_empty());
        // Another device's flows are nothing new for this one.
        fx.flow("play_1", "/other");
        fx.flow(DEV, "/a");
        assert!(save(&fx).await.unwrap().part.is_some());
        let again = save(&fx).await.unwrap();
        assert_eq!(again.part, None);
        assert_eq!(fx.manifest().traffic.len(), 1);
    }

    #[tokio::test]
    async fn cleared_store_resets_the_mark() {
        let fx = fx();
        fx.flow(DEV, "/a");
        save(&fx).await.unwrap();
        let before = fx.core.open_workspaces.link(DEV).unwrap();
        assert!(before.saved_through.is_some());
        fx.core.proxy.live_store().clear();
        // The mark belongs to the old store epoch: it no longer counts.
        fx.flow(DEV, "/b");
        assert_eq!(fx.unsaved().flows, 1);
        let report = save(&fx).await.unwrap();
        assert_eq!(fx.part_paths(&report.part.unwrap()), ["/b"]);
        let after = fx.core.open_workspaces.link(DEV).unwrap();
        assert_ne!(after.saved_epoch, before.saved_epoch);
        assert_eq!(after.saved_epoch, fx.core.proxy.live_store().version().0);
    }

    /// Closes the workspace on `DEV` and opens it there again.
    fn reopen(fx: &Fx) {
        fx.core.open_workspaces.close(DEV);
        let epoch = fx.core.proxy.live_store().version().0;
        fx.core
            .open_workspaces
            .open(&fx.core.workspaces, DEV, &fx.id, epoch)
            .unwrap();
    }

    #[tokio::test]
    async fn reopening_in_the_same_run_keeps_the_mark() {
        let fx = fx();
        fx.flow(DEV, "/a");
        save(&fx).await.unwrap();
        reopen(&fx);
        assert_eq!(fx.unsaved().flows, 0);
        let again = save(&fx).await.unwrap();
        assert_eq!(again.part, None);
        assert_eq!(fx.manifest().traffic.len(), 1);
        // Only what is new after the reopen goes into the next part.
        fx.flow(DEV, "/b");
        let report = save(&fx).await.unwrap();
        assert_eq!(fx.part_paths(&report.part.unwrap()), ["/b"]);
    }

    #[tokio::test]
    async fn reopening_after_a_clear_starts_fresh() {
        let fx = fx();
        fx.flow(DEV, "/a");
        save(&fx).await.unwrap();
        fx.core.open_workspaces.close(DEV);
        fx.core.proxy.live_store().clear();
        fx.flow(DEV, "/b");
        let epoch = fx.core.proxy.live_store().version().0;
        fx.core
            .open_workspaces
            .open(&fx.core.workspaces, DEV, &fx.id, epoch)
            .unwrap();
        let link = fx.core.open_workspaces.link(DEV).unwrap();
        assert_eq!(link.saved_through, None);
        assert_eq!(fx.unsaved().flows, 1);
    }

    #[tokio::test]
    async fn traces_saved_once_across_parts() {
        let fx = fx();
        fx.flow(DEV, "/a");
        let t1 = fx.trace(1, "com.example.one");
        let first = save(&fx).await.unwrap();
        assert_eq!(first.traces, 1);
        assert_eq!(fx.manifest().traffic[0].traces, [t1]);
        fx.flow(DEV, "/b");
        let second = save(&fx).await.unwrap();
        assert_eq!(second.traces, 0);
        assert!(fx.manifest().traffic[1].traces.is_empty());
        // A new trace alone makes a part (with no flows).
        let t2 = fx.trace(2, "com.example.two");
        let third = save(&fx).await.unwrap();
        assert!(third.part.is_some());
        assert_eq!((third.flows, third.traces), (0, 1));
        assert_eq!(fx.manifest().traffic[2].traces, [t2]);
        assert_eq!(save(&fx).await.unwrap().part, None);
    }

    #[tokio::test]
    async fn captures_copied_once_and_running_ones_skipped() {
        let fx = fx();
        let done = fx.capture(DEV, "20261217-100000", b"finished capture");
        let busy = fx.capture(DEV, "20261217-100100", b"still written");
        fx.capture("play_1", "20261217-100000", b"another device");
        fx.running(DEV, &busy);
        assert_eq!(fx.unsaved().captures, 1);
        let report = save(&fx).await.unwrap();
        assert_eq!(report.captures, 1);
        assert_eq!(report.captures_busy, 1, "said, for the report");
        // Only captures: no traffic part.
        assert_eq!(report.part, None);
        let m = fx.manifest();
        assert_eq!(m.captures.len(), 1);
        let part = &m.captures[0];
        assert!(is_part_name(&part.name, 'c'), "{}", part.name);
        assert_eq!(part.from, "research_1-20261217-100000.pcap");
        assert_eq!(part.size, 16);
        let copy = fx
            .dir(CAPTURES_DIR)
            .join(format!("{}.{CAPTURE_EXT}", part.name));
        assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&done).unwrap());
        assert_eq!(
            fx.files(CAPTURES_DIR),
            [format!("{}.{CAPTURE_EXT}", part.name)]
        );
        #[cfg(unix)]
        assert_eq!(mode(&copy), 0o600);
        // Copied once.
        assert_eq!(save(&fx).await.unwrap().captures, 0);
        assert_eq!(fx.unsaved().captures, 0);
        // Once its device stopped, the other one is added.
        fx.core.live().clear();
        assert_eq!(save(&fx).await.unwrap().captures, 1);
        assert_eq!(fx.manifest().captures.len(), 2);
    }

    #[tokio::test]
    async fn captures_older_than_workspace_are_not_added() {
        let fx = fx();
        let old = fx.capture(DEV, "20200101-100000", b"old capture");
        let then = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_872_800);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(then)
            .unwrap();
        assert_eq!(fx.unsaved().captures, 0);
        let report = save(&fx).await.unwrap();
        assert_eq!(report.captures, 0);
        assert!(fx.manifest().captures.is_empty());
    }

    /// Sets `path`'s modified time to 2020-01-01.
    fn age(path: &Path) {
        let then = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_577_872_800);
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(then)
            .unwrap();
    }

    #[tokio::test]
    async fn imported_bundle_dated_1970_saves_no_earlier_local_captures() {
        let fx = fx();
        // A bundle whose manifest says it was created in 1970.
        let mut m = fx.manifest();
        m.created = OffsetDateTime::UNIX_EPOCH;
        fx.core.workspaces.save_manifest(&m).unwrap();
        let dest = fx._dir.path().join("old.aemuworkspace");
        let opts = super::super::bundle::ExportOptions {
            traffic: Vec::new(),
            captures: Vec::new(),
            notes: false,
            secret_rules: false,
            secret_suppressions: false,
            include_annotations: false,
        };
        super::super::bundle::export_workspace(
            &fx.core.workspaces,
            &fx.id,
            &opts,
            &dest,
            &|_, _| {},
        )
        .unwrap();
        let r = super::super::import::import_bundle(
            &fx.core.workspaces,
            &dest,
            &fx.core.paths.tmp,
            plenty,
        )
        .unwrap();
        let imported = WorkspaceId::parse(&r.id).unwrap();
        // A local capture of the matched device from before the import.
        let local = fx.capture(DEV, "20200101-100000", b"earlier session");
        age(&local);
        fx.core.open_workspaces.close(DEV);
        fx.core
            .open_workspaces
            .open(&fx.core.workspaces, DEV, &imported, 0)
            .unwrap();
        assert_eq!(fx.unsaved().captures, 0);
        let report = save(&fx).await.unwrap();
        assert_eq!(report.captures, 0);
        assert!(
            fx.core
                .workspaces
                .load(&imported)
                .unwrap()
                .captures
                .is_empty()
        );
    }

    #[test]
    fn created_in_the_future_reads_as_now() {
        let fx = fx();
        let mut m = fx.manifest();
        m.created = time::macros::datetime!(9999-01-01 00:00:00 UTC);
        fx.core.workspaces.save_manifest(&m).unwrap();
        assert!(fx.manifest().created <= OffsetDateTime::now_utc());
    }

    #[tokio::test]
    async fn part_cap_is_refused_with_next_step() {
        let fx = fx();
        let mut m = fx.manifest();
        m.traffic = (0..MAX_TRAFFIC_PARTS)
            .map(|n| TrafficPart {
                name: format!("t-old-{n}"),
                saved: OffsetDateTime::now_utc(),
                flows: 1,
                traces: Vec::new(),
                bytes: 1,
            })
            .collect();
        fx.core.workspaces.save_manifest(&m).unwrap();
        fx.flow(DEV, "/a");
        let e = save(&fx).await.unwrap_err();
        assert_eq!(
            e.next_step,
            "This workspace holds 32 traffic recordings. Export it or remove one first."
        );
        assert!(fx.files(TRAFFIC_DIR).is_empty());
        assert_eq!(fx.unsaved().flows, 1);
    }

    #[tokio::test]
    async fn low_disk_refuses_before_writing() {
        let fx = fx();
        fx.flow(DEV, "/a");
        fx.capture(DEV, "20261217-100000", b"capture");
        let e = save_parts(&fx.core, DEV, just_the_minimum)
            .await
            .unwrap_err();
        assert!(e.next_step.starts_with("Not enough free space: "), "{e:?}");
        assert!(e.next_step.ends_with(" needed"), "{e:?}");
        assert!(!fx.dir(TRAFFIC_DIR).exists());
        assert!(!fx.dir(CAPTURES_DIR).exists());
        let m = fx.manifest();
        assert!(m.traffic.is_empty() && m.captures.is_empty());
        assert_eq!(fx.unsaved().flows, 1);
        assert_eq!(fx.unsaved().captures, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn partial_part_removed_on_error() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fx();
        fx.flow(DEV, "/a");
        fx.trace(1, "com.example.one");
        fx.capture(DEV, "20261217-100000", b"capture");
        // The traffic part is written, then the captures folder refuses
        // the copy: halfway.
        let captures = fx.dir(CAPTURES_DIR);
        std::fs::create_dir(&captures).unwrap();
        std::fs::set_permissions(&captures, std::fs::Permissions::from_mode(0o500)).unwrap();
        let e = save(&fx).await.unwrap_err();
        assert!(!e.title.is_empty());
        std::fs::set_permissions(&captures, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            fx.files(TRAFFIC_DIR).is_empty(),
            "{:?}",
            fx.files(TRAFFIC_DIR)
        );
        assert!(fx.files(CAPTURES_DIR).is_empty());
        let m = fx.manifest();
        assert!(m.traffic.is_empty() && m.captures.is_empty());
        // The mark is unchanged: the same flows, trace and capture are new.
        let link = fx.core.open_workspaces.link(DEV).unwrap();
        assert_eq!(link.saved_through, None);
        assert_eq!(
            fx.unsaved(),
            UnsavedCounts {
                flows: 1,
                traces: 1,
                captures: 1
            }
        );
        let report = save(&fx).await.unwrap();
        assert_eq!((report.flows, report.traces, report.captures), (1, 1, 1));
    }

    #[tokio::test]
    async fn saved_part_loads_as_session_with_traces() {
        let fx = fx();
        fx.flow(DEV, "/a");
        fx.trace(1, "com.example.one");
        let part = save(&fx).await.unwrap().part.unwrap();
        let (file, report, traces) = open_traffic(&fx.core, &fx.id, &part).await.unwrap();
        assert_eq!(file, format!("{part}.{TRAFFIC_EXT}"));
        assert_eq!(report.flows, 1);
        assert_eq!(traces.traces, 1);
        assert_eq!(fx.core.traces.loaded_traces().len(), 1);
    }

    #[tokio::test]
    async fn opening_a_bad_part_names_the_part() {
        let fx = fx();
        let dir = fx.dir(TRAFFIC_DIR);
        ensure_private_dir(&dir).unwrap();
        std::fs::write(dir.join(format!("t-bad.{TRAFFIC_EXT}")), b"not a zip").unwrap();
        let mut m = fx.manifest();
        m.traffic.push(TrafficPart {
            name: "t-bad".into(),
            saved: OffsetDateTime::now_utc(),
            flows: 1,
            traces: Vec::new(),
            bytes: 9,
        });
        fx.core.workspaces.save_manifest(&m).unwrap();
        let e = open_traffic(&fx.core, &fx.id, "t-bad").await.unwrap_err();
        assert!(e.title.contains("t-bad"), "{e:?}");
        // A part the manifest doesn't list, and a name that is a path.
        let e = open_traffic(&fx.core, &fx.id, "t-missing")
            .await
            .unwrap_err();
        assert!(e.title.contains("t-missing"), "{e:?}");
        assert!(open_traffic(&fx.core, &fx.id, "../x").await.is_err());
        // A link where the part should be is refused.
        #[cfg(unix)]
        {
            let outside = fx._dir.path().join("outside.aemutraffic");
            fx.flow(DEV, "/a");
            aemu_proxy::save_session(
                &fx.core.proxy.live_store(),
                &fx.core.proxy.live_store().ids(),
                &outside,
                "test",
            )
            .unwrap();
            std::fs::remove_file(dir.join(format!("t-bad.{TRAFFIC_EXT}"))).unwrap();
            std::os::unix::fs::symlink(&outside, dir.join(format!("t-bad.{TRAFFIC_EXT}"))).unwrap();
            let e = open_traffic(&fx.core, &fx.id, "t-bad").await.unwrap_err();
            assert!(e.title.contains("t-bad"), "{e:?}");
        }
    }

    #[test]
    fn add_traffic_file_refuses_non_session() {
        let fx = fx();
        let store = &fx.core.workspaces;
        let tmp = &fx.core.paths.tmp;
        let text = fx._dir.path().join("notes.aemutraffic");
        std::fs::write(&text, "just text").unwrap();
        let e = add_traffic_file(store, &fx.id, &text, tmp).unwrap_err();
        assert!(matches!(e, WorkspaceError::Refused(_)), "{e:?}");
        assert!(fx.files(TRAFFIC_DIR).is_empty());
        assert!(fx.manifest().traffic.is_empty());
        let leftovers: Vec<_> = std::fs::read_dir(tmp)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(IMPORT_PREFIX))
            .collect();
        assert!(leftovers.is_empty());
        // A folder is not a file.
        assert!(add_traffic_file(store, &fx.id, fx._dir.path(), tmp).is_err());
        // A real session is added, with its flow count.
        fx.flow(DEV, "/a");
        fx.flow(DEV, "/b");
        let session = fx._dir.path().join("real.aemutraffic");
        let live = fx.core.proxy.live_store();
        aemu_proxy::save_session(&live, &live.ids(), &session, "test").unwrap();
        let name = add_traffic_file(store, &fx.id, &session, tmp).unwrap();
        let m = fx.manifest();
        assert_eq!(m.traffic.len(), 1);
        assert_eq!(
            (m.traffic[0].name.as_str(), m.traffic[0].flows),
            (name.as_str(), 2)
        );
        assert_eq!(fx.part_paths(&name), ["/a", "/b"]);
        assert_eq!(fx.files(TRAFFIC_DIR), [format!("{name}.{TRAFFIC_EXT}")]);
        // A link to a session is refused.
        #[cfg(unix)]
        {
            let link = fx._dir.path().join("link.aemutraffic");
            std::os::unix::fs::symlink(&session, &link).unwrap();
            assert!(add_traffic_file(store, &fx.id, &link, tmp).is_err());
            assert_eq!(fx.manifest().traffic.len(), 1);
        }
    }

    #[tokio::test]
    async fn unsaved_counts_follow_new_flows() {
        let fx = fx();
        assert_eq!(unsaved(&fx.core, "play_1"), None, "no workspace open there");
        assert_eq!(fx.unsaved(), UnsavedCounts::default());
        fx.flow(DEV, "/a");
        fx.flow("play_1", "/other");
        fx.flow(DEV, "/b");
        fx.trace(1, "com.example.one");
        assert_eq!(
            fx.unsaved(),
            UnsavedCounts {
                flows: 2,
                traces: 1,
                captures: 0
            }
        );
        save(&fx).await.unwrap();
        assert_eq!(fx.unsaved(), UnsavedCounts::default());
        fx.flow(DEV, "/c");
        assert_eq!(fx.unsaved().flows, 1);
    }

    #[tokio::test]
    async fn notes_save_during_a_long_save_is_not_busy() {
        let fx = fx();
        fx.flow(DEV, "/a");
        let seen: Arc<Mutex<Vec<Result<(), WorkspaceError>>>> = Arc::default();
        let (core, id, out) = (fx.core.clone(), fx.id.clone(), Arc::clone(&seen));
        set_mid_save_hook(
            &fx.core.workspaces.dir_of(&fx.id),
            Box::new(move || {
                let notes = core.workspaces.set_notes(&id, "typed during the save");
                let rename = core.workspaces.rename(&id, "Renamed meanwhile");
                let mut out = out.lock().unwrap();
                out.push(notes.map(drop));
                out.push(rename);
            }),
        );
        let report = save(&fx).await.unwrap();
        assert!(report.part.is_some());
        let seen = seen.lock().unwrap();
        assert_eq!(
            *seen,
            [Ok(()), Ok(())],
            "the part is written without the turn"
        );
        // The manifest was read again under the turn: the rename stays.
        let m = fx.manifest();
        assert_eq!(m.name, "Renamed meanwhile");
        assert_eq!(m.traffic.len(), 1);
        assert_eq!(
            fx.core.workspaces.notes(&fx.id).unwrap(),
            "typed during the save"
        );
    }

    #[tokio::test]
    async fn unsaved_event_comes_at_most_once_a_second() {
        let fx = fx();
        let unsaved_events = |fx: &Fx| -> Vec<UnsavedCounts> {
            fx.events
                .try_iter()
                .filter_map(|e| match e {
                    Event::WorkspaceUnsaved { device, counts } if device == DEV => Some(counts),
                    _ => None,
                })
                .collect()
        };
        fx.flow(DEV, "/a");
        flows_changed(&fx.core);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unsaved_events(&fx).len(), 1);
        // Changes within the second are sent once, when it ends.
        fx.flow(DEV, "/b");
        flows_changed(&fx.core);
        flows_changed(&fx.core);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(unsaved_events(&fx).is_empty());
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let sent = unsaved_events(&fx);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].flows, 2);
    }

    #[tokio::test]
    async fn remove_part_takes_it_out_and_its_traces_count_again() {
        let fx = fx();
        fx.flow(DEV, "/a");
        fx.trace(1, "com.example.one");
        fx.capture(DEV, "20261217-100000", b"capture");
        let part = save(&fx).await.unwrap().part.unwrap();
        let capture = fx.manifest().captures[0].name.clone();
        let store = &fx.core.workspaces;
        remove_part(store, &fx.id, &part).unwrap();
        remove_part(store, &fx.id, &capture).unwrap();
        let m = fx.manifest();
        assert!(m.traffic.is_empty() && m.captures.is_empty());
        assert!(fx.files(TRAFFIC_DIR).is_empty());
        assert!(fx.files(CAPTURES_DIR).is_empty());
        // The trace is new again; the removed capture stays out.
        let counts = fx.unsaved();
        assert_eq!((counts.traces, counts.captures), (1, 0));
        // Unknown and path-like names are refused.
        assert!(remove_part(store, &fx.id, &part).is_err());
        assert!(remove_part(store, &fx.id, "../workspace.json").is_err());
        assert!(fx.dir(MANIFEST_FILE).is_file());
    }

    #[tokio::test]
    async fn capture_being_moved_in_is_left_for_the_next_save() {
        let fx = fx();
        fx.flow(DEV, "/a");
        // A Record stop reserved its target and is still moving the
        // recording into it.
        let target = fx.capture(DEV, "20261217-100000", b"");
        let moving = fx.core.capture_moving.begin(DEV);
        let report = save(&fx).await.unwrap();
        assert_eq!((report.flows, report.captures), (1, 0));
        assert!(fx.manifest().captures.is_empty());
        std::fs::write(&target, b"the whole recording").unwrap();
        drop(moving);
        let report = save(&fx).await.unwrap();
        assert_eq!(report.captures, 1);
        let m = fx.manifest();
        assert_eq!(m.captures.len(), 1);
        assert_eq!(m.captures[0].size, 19);
    }

    #[tokio::test]
    async fn capture_cap_never_blocks_flows() {
        let fx = fx();
        let mut m = fx.manifest();
        m.captures = (0..MAX_CAPTURE_PARTS - 1)
            .map(|n| CapturePart {
                name: format!("c-old-{n}"),
                from: format!("old-{n}.pcap"),
                size: 1,
                added: OffsetDateTime::now_utc(),
            })
            .collect();
        fx.core.workspaces.save_manifest(&m).unwrap();
        fx.flow(DEV, "/a");
        fx.capture(DEV, "20261217-100000", b"first");
        fx.capture(DEV, "20261217-100100", b"second");
        fx.capture(DEV, "20261217-100200", b"third");
        let report = save(&fx).await.unwrap();
        assert!(report.part.is_some());
        assert_eq!(report.flows, 1);
        assert_eq!((report.captures, report.captures_left_out), (1, 2));
        let m = fx.manifest();
        assert_eq!(m.captures.len(), MAX_CAPTURE_PARTS);
        // Oldest first: the first capture got the free slot.
        let last = m.captures.last().unwrap();
        assert_eq!(last.from, "research_1-20261217-100000.pcap");
        assert_eq!(m.traffic.len(), 1);
        // Full: new flows still save, the captures are counted as left out.
        fx.flow(DEV, "/b");
        let report = save(&fx).await.unwrap();
        assert_eq!(report.flows, 1);
        assert_eq!((report.captures, report.captures_left_out), (0, 2));
    }

    #[test]
    fn captures_past_the_cap_are_not_counted_unsaved() {
        let fx = fx();
        let mut m = fx.manifest();
        m.captures = (0..MAX_CAPTURE_PARTS - 1)
            .map(|n| CapturePart {
                name: format!("c-old-{n}"),
                from: format!("old-{n}.pcap"),
                size: 1,
                added: OffsetDateTime::now_utc(),
            })
            .collect();
        fx.core.workspaces.save_manifest(&m).unwrap();
        fx.capture(DEV, "20261217-100000", b"first");
        fx.capture(DEV, "20261217-100100", b"second");
        // One slot left: only one capture can still be saved.
        assert_eq!(fx.unsaved().captures, 1);
        m.captures.push(CapturePart {
            name: "c-last".into(),
            from: "last.pcap".into(),
            size: 1,
            added: OffsetDateTime::now_utc(),
        });
        fx.core.workspaces.save_manifest(&m).unwrap();
        assert_eq!(
            fx.unsaved().captures,
            0,
            "a full workspace has nothing a Save could add"
        );
    }

    #[tokio::test]
    async fn removed_capture_does_not_come_back() {
        let fx = fx();
        fx.capture(DEV, "20261217-100000", b"capture");
        save(&fx).await.unwrap();
        let name = fx.manifest().captures[0].name.clone();
        remove_part(&fx.core.workspaces, &fx.id, &name).unwrap();
        assert_eq!(fx.unsaved().captures, 0);
        let report = save(&fx).await.unwrap();
        assert_eq!(report.captures, 0);
        let m = fx.manifest();
        assert!(m.captures.is_empty());
        assert_eq!(m.removed_captures, ["research_1-20261217-100000.pcap"]);
        // A new capture is still added.
        fx.capture(DEV, "20261217-100100", b"newer");
        assert_eq!(save(&fx).await.unwrap().captures, 1);
    }

    #[tokio::test]
    async fn streaming_flow_is_saved_once_finished() {
        let fx = fx();
        let a = fx.open_flow(DEV, "/a");
        fx.flow(DEV, "/b");
        let first = save(&fx).await.unwrap();
        assert_eq!(first.flows, 1);
        assert_eq!(first.flows_streaming, 1, "said, for the report");
        assert_eq!(fx.part_paths(&first.part.unwrap()), ["/b"]);
        // Not marked saved: it is still unsaved.
        assert_eq!(fx.unsaved().flows, 1);
        fx.core.proxy.live_store().finish(a, FlowState::Complete);
        fx.flow(DEV, "/c");
        let second = save(&fx).await.unwrap();
        assert_eq!(second.flows, 2);
        assert_eq!(fx.part_paths(&second.part.unwrap()), ["/a", "/c"]);
        assert_eq!(fx.unsaved().flows, 0);
        assert_eq!(save(&fx).await.unwrap().part, None);
    }

    #[tokio::test]
    async fn running_trace_is_saved_once_ended() {
        let fx = fx();
        fx.flow(DEV, "/a");
        let name = fx.open_trace(1, "com.example.one");
        let first = save(&fx).await.unwrap();
        assert_eq!((first.flows, first.traces), (1, 0));
        assert_eq!(first.traces_recording, 1, "said, for the report");
        assert!(fx.manifest().traffic[0].traces.is_empty());
        assert_eq!(fx.unsaved().traces, 1);
        fx.core.traces.end(DEV, RunId(1));
        let second = save(&fx).await.unwrap();
        assert_eq!((second.flows, second.traces), (0, 1));
        assert_eq!(fx.manifest().traffic[1].traces, [name]);
        assert_eq!(fx.unsaved().traces, 0);
    }

    #[tokio::test]
    async fn orphaned_import_in_progress_is_skipped_by_save() {
        let fx = fx();
        fx.flow(DEV, "/a");
        // An untracked recording is imported: its target is reserved, then
        // filled. A Save in between must not take the reserved file.
        let src = fx._dir.path().join("aemu-0123456789abcdef.pcap");
        std::fs::write(&src, b"an orphaned recording").unwrap();
        let during: Arc<Mutex<Vec<SaveReport>>> = Arc::default();
        let (core, out) = (fx.core.clone(), Arc::clone(&during));
        crate::capture_record::set_import_hook(
            &fx.core.paths.captures,
            Box::new(move || {
                let r = save_blocking(&core, DEV, plenty).unwrap();
                out.lock().unwrap().push(r);
            }),
        );
        let started = crate::capture::local_now();
        let target = crate::capture_record::import(
            &fx.core.capture_moving,
            &fx.core.paths,
            DEV,
            &src,
            started,
        )
        .unwrap()
        .unwrap();
        let during = during.lock().unwrap().clone();
        assert_eq!(during.len(), 1);
        assert_eq!((during[0].flows, during[0].captures), (1, 0));
        assert!(fx.manifest().captures.is_empty());
        // Once the import ended, the next Save adds it whole.
        assert!(!crate::capture_record::is_moving_in(&fx.core, DEV));
        let report = save(&fx).await.unwrap();
        assert_eq!(report.captures, 1);
        let m = fx.manifest();
        assert_eq!(
            m.captures[0].size,
            std::fs::metadata(&target).unwrap().len()
        );
        assert_eq!(m.captures[0].size, 21);
    }
}
