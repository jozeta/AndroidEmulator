//! Recording a pcap file on a device that is already running, with the
//! emulator console's `network capture start <file>` / `network capture
//! stop` (a boot capture uses `-tcpdump` instead, see `capture.rs`).
//!
//! A console argument can't hold a space, and the data folder on macOS
//! (`~/Library/Application Support/…`) has one. So, like a screen
//! recording, the emulator writes into a fresh, private, space-free
//! staging folder (`<temp>/aemu-pcap-XXXXXX`, 0700, file pre-created 0600);
//! when the recording stops (by the user, with the device, or because the
//! emulator died) the file is moved into `AppPaths::captures` under a newly
//! reserved, owner-only `<avd>-<yyyymmdd-hhmmss>.pcap` and listed.
//! Emulator 37.x refuses a path ("must be a bare filename"): the start is
//! then retried with a random bare name, which the emulator writes under the
//! AVD's `console_out/` (made 0700 first), and the file is moved from there
//! (`media::start_console_file`).
//!
//! One capture per device: the console's start would silently end a boot
//! capture, so Record is refused while one runs (or may run).
//!
//! The capture sees the QEMU (slirp) network only. Research devices, and
//! any device started with capture, are launched with
//! `-feature -WiFiPacketStream` so their Wi-Fi goes that way too; a Play
//! Store device started without capture sends Wi-Fi through the network
//! simulator, so Record is refused there.

use crate::Event;
use crate::capture::{InUse, create_capture_file, emit_list, file_name_for, list_files};
use crate::media::{console, staging_dir, start_console_file};
use crate::state::{SharedCore, not_running, uerr};
use aemu_avd::DeviceKind;
use aemu_emulator::{ConsoleCommand, RunState};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;

/// A pcap recording in progress (state of a running device).
pub(crate) struct PcapRec {
    /// Held only so the staging folder lives as long as the recording;
    /// dropping it removes the folder and anything left in it. `None` for
    /// a file the emulator writes in `console_out/`.
    pub _dir: Option<tempfile::TempDir>,
    /// The file the emulator writes.
    pub file: PathBuf,
    /// When it started (local time), for the final file name.
    pub started: OffsetDateTime,
    /// The console said the capture runs. Until then Stop is refused, a
    /// device stop saves nothing, and the staging folder stays with the
    /// pending start, which itself stops and saves what the emulator then
    /// writes (only from a folder we own, through a no-follow handle).
    pub confirmed: bool,
}

/// A recording in progress, as the UI sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapRecording {
    /// Start, Unix seconds.
    pub started: i64,
    /// Bytes written so far.
    pub size: u64,
}

/// The device's recording (path and start) for [`status_of`].
pub(crate) fn current(core: &SharedCore, id: &str) -> Option<(PathBuf, i64)> {
    core.live().get(id).and_then(|l| {
        l.pcap
            .as_ref()
            .map(|p| (p.file.clone(), p.started.unix_timestamp()))
    })
}

/// Reads the size of a recording (blocking: a file system call).
pub(crate) fn status_of(rec: Option<(PathBuf, i64)>) -> Option<PcapRecording> {
    rec.map(|(file, started)| PcapRecording {
        started,
        size: std::fs::symlink_metadata(&file)
            .map(|m| m.len())
            .unwrap_or(0),
    })
}

/// `CaptureCommand::Record`: starts a recording in the background; a
/// refusal or failure is reported as an error. The device's recorder state
/// and captures are sent either way.
pub(crate) fn record(core: &SharedCore, id: String) {
    let core = core.clone();
    tokio::spawn(async move {
        if let Err(e) = start(&core, &id).await {
            core.error(e);
        }
        emit_list(&core, id);
    });
}

/// `CaptureCommand::StopRecording`: stops and saves in the background.
pub(crate) fn stop_recording(core: &SharedCore, id: String) {
    let core = core.clone();
    tokio::spawn(async move {
        if let Err(e) = stop(&core, &id).await {
            core.error(e);
        }
        emit_list(&core, id);
    });
}

/// Why the device can't record now, or its console port.
fn may_start(
    core: &SharedCore,
    id: &str,
    kind: Option<DeviceKind>,
) -> Result<(u16, bool), UserError> {
    let live = core.live();
    let Some(l) = live.get(id).filter(|l| l.state == RunState::Running) else {
        return Err(not_running(id));
    };
    if l.pcap.is_some() {
        return Err(uerr(
            "Already recording packets",
            "Stop the current recording first.",
            "",
        ));
    }
    if l.capture.is_some() {
        return Err(uerr(
            "This device is already capturing from boot",
            "That capture ends when the device stops. Stop the device to record \
             a new capture.",
            "",
        ));
    }
    if kind == Some(DeviceKind::PlayStore) {
        return Err(uerr(
            "Start the device with capture to record its Wi-Fi traffic",
            "A Play Store device started without capture sends its Wi-Fi traffic through \
             the emulator's network simulator, which a capture can't see. Stop it and \
             choose Start with capture.",
            "",
        ));
    }
    let port = l.console_port.ok_or_else(|| not_running(id))?;
    Ok((port, l.capture_known))
}

async fn start(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let kind = crate::devices::find_avd(core, id).ok().map(|a| a.meta.kind);
    let (port, known) = may_start(core, id, kind)?;
    if !known {
        // Attached at startup: an earlier run may have started it with
        // capture. Its newest file is then possibly still written.
        let dir = core.paths.captures.clone();
        let mut u = InUse::default();
        u.unknown.push(id.to_string());
        let device = id.to_string();
        let maybe = tokio::task::spawn_blocking(move || {
            list_files(&dir, &device, &u)
                .first()
                .is_some_and(|f| f.maybe_running)
        })
        .await
        .unwrap_or(true);
        if maybe {
            return Err(uerr(
                "This device may already be capturing",
                "It was already running when the app started, maybe with capture. \
                 Stop the device and start it again to record.",
                "",
            ));
        }
    }
    let started = crate::capture::local_now();
    let dir = staging_dir("aemu-pcap-")?;
    let file = dir.path().join(file_name_for(id, started));
    aemu_platform::create_private_file(&file).map_err(|e| {
        uerr(
            "Couldn't start recording packets",
            "Check that the temporary folder is writable.",
            e.to_string(),
        )
    })?;
    // Registered before the console is asked, so a second Record is
    // refused at once; taken back if the start fails. The staging folder
    // stays with this start until the console answers (a device stop may
    // take the record meanwhile), so the file is never one in a folder
    // that is gone and could be made again by someone else.
    {
        let mut live = core.live();
        match live.get_mut(id) {
            Some(l) if l.state == RunState::Running && l.pcap.is_none() => {
                l.pcap = Some(PcapRec {
                    _dir: None,
                    file: file.clone(),
                    started,
                    confirmed: false,
                });
            }
            Some(l) if l.pcap.is_some() => {
                return Err(uerr(
                    "Already recording packets",
                    "Stop the current recording first.",
                    "",
                ));
            }
            _ => return Err(not_running(id)),
        }
    }
    let result = match console(core, id, port).await {
        Ok(mut c) => {
            start_console_file(core, id, &mut c, &file, ConsoleCommand::NetworkCaptureStart).await
        }
        Err(e) => Err(format!("{}: {}", e.title, e.details)),
    };
    let untracked = {
        let mut live = core.live();
        let mine = live
            .get_mut(id)
            .filter(|l| l.pcap.as_ref().is_some_and(|p| p.file == file));
        match (result, mine) {
            (Ok(written), Some(l)) => {
                // Where the emulator writes: the staging file, or a bare name
                // in the AVD's console_out/.
                if let Some(p) = l.pcap.as_mut() {
                    p.file = written;
                    p.confirmed = true;
                    p._dir = Some(dir);
                }
                // The console's start ends any capture that ran, so what this
                // device captures is known from here on.
                l.capture_known = true;
                tracing::info!("packet recording of {id} started");
                return Ok(());
            }
            // The device stopped (or was left running at quit) meanwhile,
            // and the not yet started recording was dropped: this capture
            // runs untracked.
            (Ok(written), None) => written,
            (Err(details), mine) => {
                // Removes the staging folder (after the lock is let go).
                let taken = mine.and_then(|l| l.pcap.take());
                drop(live);
                drop(taken);
                drop(dir);
                return Err(uerr(
                    "Couldn't start recording packets",
                    "Try again in a moment.",
                    details,
                ));
            }
        }
    };
    orphaned(core, id, port, untracked, dir, started).await
}

/// A recording the device's run no longer tracks (it stopped, or was left
/// running at quit, while the start was pending): the capture is stopped
/// if the console still answers, and what it wrote is saved. Only a file
/// in a folder we own is taken: the staging folder `dir` (still held), or
/// one of our bare names directly in the AVD's `console_out/`.
async fn orphaned(
    core: &SharedCore,
    id: &str,
    port: u16,
    written: PathBuf,
    dir: tempfile::TempDir,
    started: OffsetDateTime,
) -> Result<(), UserError> {
    match console(core, id, port).await {
        Ok(mut c) => {
            if let Err(e) = c.stop_capture().await {
                tracing::warn!("network capture stop of {id} failed: {e}");
            }
        }
        // The emulator is gone, and with it the capture.
        Err(e) => tracing::info!("no console to stop the capture of {id}: {}", e.details),
    }
    let console_out = crate::devices::find_avd(core, id)
        .ok()
        .map(|a| a.dir.join("console_out"));
    if !importable(&written, dir.path(), console_out.as_deref()) {
        tracing::warn!("a recording of {id} outside our folders was not taken");
        return Ok(());
    }
    let paths = core.paths.clone();
    let device = id.to_string();
    let moves = core.capture_moving.clone();
    let result = tokio::task::spawn_blocking(move || {
        let r = import(&moves, &paths, &device, &written, started);
        // The staging folder (and anything left in it) goes only now.
        drop(dir);
        r
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))
    .and_then(|r| r);
    match result {
        Ok(None) => Ok(()),
        Ok(Some(target)) => {
            tracing::info!("packet recording of {id} saved");
            core.emit(Event::Saved {
                what: "Packet capture".into(),
                path: target,
            });
            Ok(())
        }
        Err(e) => Err(uerr(
            format!(
                "The packet recording of {} couldn't be saved",
                core.name_of(id)
            ),
            "Check that the app's data folder is writable.",
            e.to_string(),
        )),
    }
}

/// Runs in `import` right after its target is reserved (tests only), per
/// captures folder.
#[cfg(test)]
type ImportHook = Box<dyn Fn() + Send>;

#[cfg(test)]
static IMPORT_HOOKS: Mutex<Vec<(PathBuf, ImportHook)>> = Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn set_import_hook(captures: &Path, f: ImportHook) {
    IMPORT_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((captures.to_path_buf(), f));
}

#[cfg(test)]
fn import_hook(captures: &Path) {
    for (dir, f) in IMPORT_HOOKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
    {
        if dir == captures {
            f();
        }
    }
}

/// Whether `written` lies in a folder we own: directly in the staging
/// folder `staging`, or one of our bare names directly in `console_out`.
fn importable(written: &Path, staging: &Path, console_out: Option<&Path>) -> bool {
    let parent = written.parent();
    let bare = written
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(crate::media::is_bare_recording);
    parent == Some(staging) || (bare && console_out.is_some() && parent == console_out)
}

/// Copies regular file `from` (opened without following a link; its
/// handle is checked, not the path) into a new owner-only capture file,
/// then removes `from`. `None` when there is no such file. The device is
/// marked in `moves` for the whole import.
pub(crate) fn import(
    moves: &CaptureMoves,
    paths: &aemu_platform::AppPaths,
    device: &str,
    from: &Path,
    started: OffsetDateTime,
) -> std::io::Result<Option<PathBuf>> {
    let mut src = match open_no_follow(from, false) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Marked until it is filled, so a workspace Save never takes it
    // half-written.
    let (target, _moving) = create_capture_file(moves, paths, device, started)?;
    #[cfg(test)]
    import_hook(&paths.captures);
    let copied = open_no_follow(&target, true).and_then(|mut dst| {
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()
    });
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&target);
        return Err(e);
    }
    drop(src);
    std::fs::remove_file(from)?;
    Ok(Some(target))
}

async fn stop(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let Some((port, confirmed)) = core
        .live()
        .get(id)
        .and_then(|l| l.pcap.as_ref().map(|p| (l.console_port, p.confirmed)))
    else {
        // Already saved by another path (a device stop that raced).
        return Ok(());
    };
    if !confirmed {
        return Err(uerr(
            "Still starting the packet recording",
            "Try again in a moment.",
            "",
        ));
    }
    let port = port.ok_or_else(|| not_running(id))?;
    let stopped = match console(core, id, port).await {
        Ok(mut c) => c.stop_capture().await.map_err(|e| e.to_string()),
        Err(e) => Err(format!("{}: {}", e.title, e.details)),
    };
    // Whoever takes the recording out of the state saves it.
    let rec = core.live().get_mut(id).and_then(|l| l.pcap.take());
    match (stopped, rec) {
        (_, None) => Ok(()),
        (Ok(()), Some(rec)) => save(core, id, rec).await,
        (Err(details), Some(rec)) => {
            // Still writing: put it back so a later stop (or the device's)
            // saves it.
            if let Some(l) = core.live().get_mut(id)
                && l.pcap.is_none()
            {
                l.pcap = Some(rec);
            }
            Err(uerr(
                "Couldn't stop recording packets",
                "Try again in a moment. Stopping the device also saves the recording.",
                details,
            ))
        }
    }
}

/// Before a device stops (or is left running at quit): ends a recording in
/// progress and saves it.
pub(crate) async fn save_before_stop(core: &SharedCore, id: &str) {
    let Some(port) = core
        .live()
        .get(id)
        .filter(|l| l.pcap.is_some())
        .map(|l| l.console_port)
    else {
        return;
    };
    let stopped = match port {
        Some(port) => match console(core, id, port).await {
            Ok(mut c) => c.stop_capture().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.details),
        },
        None => Err("no console port".into()),
    };
    if let Err(e) = stopped {
        // The file is kept anyway: a pcap cut short is still readable.
        tracing::warn!("network capture stop of {id} failed: {e}");
    }
    let rec = core.live().get_mut(id).and_then(|l| l.pcap.take());
    if let Some(rec) = rec.filter(|r| r.confirmed)
        && let Err(e) = save(core, id, rec).await
    {
        core.error(e);
    }
    emit_list(core, id.to_string());
}

/// The emulator is gone (it exited or died): keeps what it wrote.
pub(crate) fn keep_after_exit(core: &SharedCore, id: &str, rec: PcapRec) {
    if !rec.confirmed {
        // Not started yet: the pending start saves what was written.
        return;
    }
    let core = core.clone();
    let id = id.to_string();
    tokio::spawn(async move {
        if let Err(e) = save(&core, &id, rec).await {
            core.error(e);
        }
        emit_list(&core, id);
    });
}

/// The devices with a recording being moved or copied into the captures
/// folder now, each with how many moves run.
#[derive(Debug, Default, Clone)]
pub(crate) struct CaptureMoves(Arc<Mutex<HashMap<String, usize>>>);

impl CaptureMoves {
    fn moves(&self) -> std::sync::MutexGuard<'_, HashMap<String, usize>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Marks a move of `device`'s recording until the guard drops (moves
    /// are counted: overlapping ones keep the mark until the last ends).
    pub(crate) fn begin(&self, device: &str) -> MovingIn {
        let mut moves = self.moves();
        let n = moves.entry(device.to_owned()).or_insert(0);
        *n = n.saturating_add(1);
        drop(moves);
        MovingIn {
            moves: self.clone(),
            device: device.to_owned(),
        }
    }

    /// Whether a move of `device`'s recording runs.
    pub(crate) fn is_moving(&self, device: &str) -> bool {
        self.moves().contains_key(device)
    }
}

/// A device's recording is being moved into the captures folder: its
/// target there may be empty or partly written until this is dropped.
pub(crate) struct MovingIn {
    moves: CaptureMoves,
    device: String,
}

impl Drop for MovingIn {
    fn drop(&mut self) {
        let mut moves = self.moves.moves();
        if let Some(n) = moves.get_mut(&self.device) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                moves.remove(&self.device);
            }
        }
    }
}

/// Whether a recording of `device` is being moved into the captures folder.
pub(crate) fn is_moving_in(core: &SharedCore, device: &str) -> bool {
    core.capture_moving.is_moving(device)
}

/// Moves the recording into the captures folder under a new, owner-only
/// name; the staging folder goes with `rec`. The device is marked as
/// moving in (from before the target is made) until the move ended, so a
/// workspace Save leaves its captures for later.
async fn save(core: &SharedCore, id: &str, rec: PcapRec) -> Result<(), UserError> {
    let moves = core.capture_moving.clone();
    let paths = core.paths.clone();
    let device = id.to_string();
    // A file in console_out/ stays there when the move fails: say where.
    let staged = rec
        ._dir
        .as_ref()
        .is_some_and(|d| rec.file.starts_with(d.path()));
    let left = (!staged).then(|| rec.file.clone());
    let result = tokio::task::spawn_blocking(move || {
        let (target, _moving) = create_capture_file(&moves, &paths, &device, rec.started)?;
        if let Err(e) = move_into(&rec.file, &target) {
            let _ = std::fs::remove_file(&target);
            return Err(e);
        }
        drop(rec);
        Ok::<_, std::io::Error>(target)
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))
    .and_then(|r| r);
    match result {
        Ok(target) => {
            tracing::info!("packet recording of {id} saved");
            core.emit(Event::Saved {
                what: "Packet capture".into(),
                path: target,
            });
            Ok(())
        }
        Err(e) => Err(uerr(
            format!(
                "The packet recording of {} couldn't be saved",
                core.name_of(id)
            ),
            "Check that the app's data folder is writable.",
            match left {
                Some(p) => format!(
                    "{e}. The recording is still at {} until the device next starts.",
                    p.display()
                ),
                None => e.to_string(),
            },
        )),
    }
}

/// Moves regular file `from` (never a link) onto `to`, a file this app
/// just reserved, by rename or, across volumes, by copying into it; then
/// makes `to` owner-only (0600), whatever mode the emulator gave `from`.
pub(crate) fn move_into(from: &Path, to: &Path) -> std::io::Result<()> {
    if !std::fs::symlink_metadata(from)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", from.display()),
        ));
    }
    if std::fs::rename(from, to).is_err() {
        let mut src = open_no_follow(from, false)?;
        let mut dst = open_no_follow(to, true)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        std::fs::remove_file(from)?;
    }
    let f = open_no_follow(to, false)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    drop(f);
    Ok(())
}

/// Opens a regular file without following a link: to read, or to write
/// over (truncated, never created).
fn open_no_follow(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    let mut open = std::fs::OpenOptions::new();
    if write {
        open.write(true).truncate(true);
    } else {
        open.read(true);
    }
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut open, libc::O_NOFOLLOW);
    let f = open.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_untracked_recording_is_taken_only_from_folders_we_own() {
        let staging = Path::new("/tmp/aemu-pcap-AbC123");
        let out = Path::new("/avd/Phone.avd/console_out");
        let bare = "aemu-0123456789abcdef.pcap";
        assert!(importable(
            &staging.join("Phone-1.pcap"),
            staging,
            Some(out)
        ));
        assert!(importable(&out.join(bare), staging, Some(out)));
        // A staging folder that isn't the one still held, a name not ours,
        // a deeper path, or no known console_out.
        let other = Path::new("/tmp/aemu-pcap-Gone99");
        assert!(!importable(&other.join("Phone-1.pcap"), staging, Some(out)));
        assert!(!importable(&out.join("theirs.pcap"), staging, Some(out)));
        assert!(!importable(&out.join("x").join(bare), staging, Some(out)));
        assert!(!importable(&out.join(bare), staging, None));
    }

    #[cfg(unix)]
    #[test]
    fn an_untracked_recording_that_is_a_link_is_never_imported() {
        let root = tempfile::tempdir().unwrap();
        let paths = aemu_platform::AppPaths::from_root(root.path().join("data"));
        std::fs::create_dir_all(&paths.captures).unwrap();
        let out = root.path().join("console_out");
        std::fs::create_dir(&out).unwrap();
        let secret = root.path().join("secret");
        std::fs::write(&secret, b"not a capture").unwrap();
        let link = out.join("aemu-0123456789abcdef.pcap");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let now = crate::capture::local_now();
        let moves = CaptureMoves::default();
        assert!(import(&moves, &paths, "Phone", &link, now).is_err());
        assert_eq!(std::fs::read_dir(&paths.captures).unwrap().count(), 0);
        assert!(secret.exists());
        // A plain file is copied in, owner-only, and removed.
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, b"pcap").unwrap();
        let saved = import(&moves, &paths, "Phone", &link, now)
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read(&saved).unwrap(), b"pcap");
        assert!(!link.exists());
        assert!(
            import(&moves, &paths, "Phone", &link, now)
                .unwrap()
                .is_none()
        );
        assert!(!moves.is_moving("Phone"), "the guard ends with the import");
    }

    #[cfg(unix)]
    #[test]
    fn a_moved_recording_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let from = tmp.path().join("a.pcap");
        let to = tmp.path().join("b.pcap");
        std::fs::write(&from, b"pcap").unwrap();
        std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o644)).unwrap();
        aemu_platform::create_private_file(&to).unwrap();
        move_into(&from, &to).unwrap();
        assert!(!from.exists());
        assert_eq!(std::fs::read(&to).unwrap(), b"pcap");
        let mode = std::fs::metadata(&to).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_moved() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real.pcap");
        std::fs::write(&real, b"x").unwrap();
        let from = tmp.path().join("link.pcap");
        std::os::unix::fs::symlink(&real, &from).unwrap();
        let to = tmp.path().join("b.pcap");
        aemu_platform::create_private_file(&to).unwrap();
        assert!(move_into(&from, &to).is_err());
        assert!(std::fs::symlink_metadata(&from).is_ok());
    }

    #[test]
    fn overlapping_moves_keep_the_guard_until_the_last_ends() {
        let moves = CaptureMoves::default();
        let first = moves.begin("Phone");
        let second = moves.begin("Phone");
        let other = moves.begin("Tablet");
        drop(first);
        assert!(moves.is_moving("Phone"), "the second move still runs");
        drop(second);
        assert!(!moves.is_moving("Phone"));
        assert!(moves.is_moving("Tablet"));
        drop(other);
        assert!(!moves.is_moving("Tablet"));
    }
}
