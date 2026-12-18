//! Raw captures of a device's traffic, from boot (the emulator's
//! `-tcpdump`) or recorded on a running device (`capture_record.rs`): where
//! the files go, listing them per device, summarising one off the runtime,
//! revealing and deleting them.
//!
//! Every path from the UI is checked before use: it must name a regular
//! `.pcap` file (not a link) directly inside `AppPaths::captures`, after
//! canonicalising both. Capture files are hostile input; their summary is
//! bounded by `aemu_capture::Limits`.

use crate::Event;
use crate::state::{SharedCore, is_active, uerr};
use aemu_capture::{CaptureError, Limits, Summary};
use aemu_platform::AppPaths;
use aemu_sdk::UserError;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use time::OffsetDateTime;

/// What the UI asks about raw captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureCommand {
    /// List device `id`'s capture files (answered with `Event::Captures`).
    List(String),
    /// Summarise a capture file on a worker thread (answered with
    /// `Event::CaptureSummary` or `Event::CaptureFailed`). A summary that
    /// runs is cancelled first; a cancelled one sends nothing.
    Summarize(PathBuf),
    /// Cancel the summary that runs, if any.
    Cancel,
    /// Show the file in Finder / Explorer.
    Reveal(PathBuf),
    /// Delete the file (refused while its device writes it), then list the
    /// device's files again.
    Delete(PathBuf),
    /// Start recording running device `id`'s packets (refused while it
    /// records or captures from boot). Answered with
    /// `Event::CaptureRecorder` and `Event::Captures`, or an error.
    Record(String),
    /// Stop device `id`'s recording and save it into the captures folder,
    /// then list the device's files again.
    StopRecording(String),
}

/// One capture file of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureFile {
    pub path: PathBuf,
    pub size: u64,
    /// Last change, Unix seconds (0 if unknown).
    pub modified: i64,
    /// The device runs and writes this file now.
    pub running: bool,
    /// Its device runs but its capture file isn't known (it was running
    /// before the app started), and this is the device's newest file: it
    /// may still be written.
    pub maybe_running: bool,
}

const EXT: &str = "pcap";

/// Keeps a device id safe in a file name (ids are already plain; this is
/// belt and braces).
fn file_safe(avd: &str) -> String {
    avd.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// `<captures>/<avd>-<yyyymmdd-hhmmss>.pcap` for a capture started at `now`
/// (its own offset: the caller passes local time). Only the name; see
/// [`create_capture_file`] for the file.
pub fn capture_path(paths: &AppPaths, avd: &str, now: OffsetDateTime) -> PathBuf {
    paths.captures.join(file_name_for(avd, now))
}

/// `<avd>-<yyyymmdd-hhmmss>.pcap` for a capture started at `now`.
pub(crate) fn file_name_for(avd: &str, now: OffsetDateTime) -> String {
    format!(
        "{}-{:04}{:02}{:02}-{:02}{:02}{:02}.{EXT}",
        file_safe(avd),
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// The current local time (UTC if the offset isn't known).
pub(crate) fn local_now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    let offset = aemu_platform::local_offset_secs(now.unix_timestamp());
    time::UtcOffset::from_whole_seconds(offset)
        .map(|o| now.to_offset(o))
        .unwrap_or(now)
}

/// Pre-creates the capture file for a start of `avd` at `now`, owner-only
/// (0600, never an existing file or a link), in the owner-only captures
/// folder. A name already taken (two starts in one second) gets `-2`, `-3`….
/// The file is empty until its writer fills it: `avd` is marked in `moves`
/// (before the file exists) until the returned guard drops, so a workspace
/// Save never takes it half-written. Keep the guard until the file is
/// complete or its device tracks it as running.
pub(crate) fn create_capture_file(
    moves: &crate::capture_record::CaptureMoves,
    paths: &AppPaths,
    avd: &str,
    now: OffsetDateTime,
) -> std::io::Result<(PathBuf, crate::capture_record::MovingIn)> {
    let guard = moves.begin(avd);
    aemu_platform::ensure_private_dir(&paths.captures)?;
    let first = capture_path(paths, avd, now);
    let stem = first
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();
    let mut last = None;
    for n in 1..=9 {
        let path = if n == 1 {
            first.clone()
        } else {
            paths.captures.join(format!("{stem}-{n}.{EXT}"))
        };
        match aemu_platform::create_private_file(&path) {
            Ok(_) => return Ok((path, guard)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free capture name")))
}

/// The device a capture file name belongs to: `<avd>-<8 digits>-<6
/// digits>[-<digit>].pcap`, or `None` for any other name.
pub(crate) fn device_of(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(&format!(".{EXT}"))?;
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    // An optional `-N` for a second start in the same second.
    let stem = match stem.rsplit_once('-') {
        Some((head, n)) if digits(n, 1) => head,
        _ => stem,
    };
    let (head, hms) = stem.rsplit_once('-')?;
    let (avd, ymd) = head.rsplit_once('-')?;
    (digits(ymd, 8) && digits(hms, 6) && !avd.is_empty()).then_some(avd)
}

fn refused(what: &str) -> UserError {
    uerr(
        format!("Couldn't use this capture file: {what}"),
        "Pick a capture from the list.",
        "",
    )
}

/// Where a checked capture file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// Directly inside `AppPaths::captures`.
    Captures,
    /// A workspace's copy, directly inside `<workspaces>/<id>/captures/`.
    Workspace,
}

/// The canonical path of a capture file the UI named, and where it is, if
/// it is a regular `.pcap` file (not a link) directly inside the captures
/// folder or directly inside a workspace's `captures` folder (a workspace
/// folder with a valid id, directly inside `AppPaths::workspaces`). Both
/// are compared after canonicalising, so no link leads out of them.
pub(crate) fn checked(paths: &AppPaths, path: &Path) -> Result<(PathBuf, Place), UserError> {
    if path.extension().is_none_or(|e| e != EXT) {
        return Err(refused("not a .pcap file"));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| refused("it doesn't exist"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(refused("not a plain file"));
    }
    let real = std::fs::canonicalize(path).map_err(|_| refused("it doesn't exist"))?;
    let parent = real.parent();
    if let Ok(dir) = std::fs::canonicalize(&paths.captures)
        && parent == Some(dir.as_path())
    {
        return Ok((real, Place::Captures));
    }
    if let Ok(root) = std::fs::canonicalize(&paths.workspaces)
        && let Some(folder) = parent
        && folder.file_name() == Some(std::ffi::OsStr::new(crate::workspace::CAPTURES_DIR))
        && let Some(workspace) = folder.parent()
        && workspace.parent() == Some(root.as_path())
        && workspace
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(crate::workspace::WorkspaceId::parse)
            .is_some()
    {
        return Ok((real, Place::Workspace));
    }
    Err(refused("it isn't in the captures folder"))
}

/// Which captures devices may be writing now.
#[derive(Debug, Default, Clone)]
pub(crate) struct InUse {
    /// The file names that running devices of this app run write.
    pub running: Vec<std::ffi::OsString>,
    /// Running devices whose capture isn't known (attached at startup: an
    /// earlier run may have started them with capture). Their newest file
    /// may still be written.
    pub unknown: Vec<String>,
}

pub(crate) fn in_use(core: &SharedCore) -> InUse {
    let mut u = InUse::default();
    for (id, l) in core.live().iter().filter(|(_, l)| is_active(&l.state)) {
        if let Some(name) = l.capture.as_ref().and_then(|c| c.file_name()) {
            u.running.push(name.to_os_string());
        } else if !l.capture_known {
            u.unknown.push(id.clone());
        }
    }
    u
}

/// Why the capture at `real` (checked) can't be summarised or deleted now.
fn busy_reason(dir: &Path, u: &InUse, real: &Path, verb: &str) -> Option<UserError> {
    let name = real.file_name()?;
    if u.running.iter().any(|r| r == name) {
        return Some(uerr(
            "This capture is in use",
            format!("Stop the device before you {verb} the capture it writes."),
            "",
        ));
    }
    let device = device_of(name.to_str()?)?;
    let newest = list_files(dir, device, u).into_iter().next()?;
    (newest.maybe_running && newest.path.file_name() == Some(name)).then(|| {
        uerr(
            "This capture may still be recording",
            format!(
                "Its device was already running when the app started. Stop the device \
                 before you {verb} it."
            ),
            "",
        )
    })
}

/// Device `device`'s capture files, newest first. Links and anything but
/// regular files are left out.
pub(crate) fn list_files(dir: &Path, device: &str, u: &InUse) -> Vec<CaptureFile> {
    let running = &u.running;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<CaptureFile> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            if device_of(name.to_str()?)? != device {
                return None;
            }
            // `DirEntry::metadata` does not follow links.
            let meta = e.metadata().ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
                .unwrap_or(0);
            Some(CaptureFile {
                path: e.path(),
                size: meta.len(),
                modified,
                running: running.contains(&name),
                maybe_running: false,
            })
        })
        .collect();
    files.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.path.cmp(&a.path)));
    if u.unknown.iter().any(|d| d == device)
        && let Some(newest) = files.first_mut()
    {
        newest.maybe_running = !newest.running;
    }
    files
}

/// Sends device `device`'s recorder state and list (read off the runtime).
pub(crate) fn emit_list(core: &SharedCore, device: String) {
    let core = core.clone();
    tokio::spawn(async move {
        let dir = core.paths.captures.clone();
        let u = in_use(&core);
        let rec = crate::capture_record::current(&core, &device);
        let d = device.clone();
        let (recording, files) = tokio::task::spawn_blocking(move || {
            (
                crate::capture_record::status_of(rec),
                list_files(&dir, &d, &u),
            )
        })
        .await
        .unwrap_or_default();
        core.emit(Event::CaptureRecorder {
            device: device.clone(),
            recording,
        });
        core.emit(Event::Captures { device, files });
    });
}

fn failed(core: &SharedCore, path: PathBuf, error: UserError) {
    core.emit(Event::CaptureFailed { path, error });
}

pub(crate) fn handle(core: &SharedCore, cmd: CaptureCommand) {
    match cmd {
        CaptureCommand::List(device) => emit_list(core, device),
        CaptureCommand::Cancel => {
            if let Some(job) = core
                .capture_job
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                job.store(true, Ordering::Relaxed);
            }
        }
        CaptureCommand::Summarize(path) => {
            // A workspace's copy is never written by a device.
            let real = checked(&core.paths, &path).and_then(|(real, place)| {
                let busy = match place {
                    Place::Captures => {
                        busy_reason(&core.paths.captures, &in_use(core), &real, "summarise")
                    }
                    Place::Workspace => None,
                };
                match busy {
                    Some(e) => Err(e),
                    None => Ok(real),
                }
            });
            match real {
                Ok(real) => summarize_file(core, path, real),
                Err(e) => failed(core, path, e),
            }
        }
        CaptureCommand::Reveal(path) => match checked(&core.paths, &path) {
            Ok((real, _)) => {
                if !aemu_platform::reveal_in_file_manager(&real) {
                    failed(
                        core,
                        path,
                        uerr(
                            "Couldn't show the capture file",
                            "Open the folder yourself.",
                            "",
                        ),
                    );
                }
            }
            Err(e) => failed(core, path, e),
        },
        CaptureCommand::Delete(path) => delete(core, path),
        CaptureCommand::Record(id) => crate::capture_record::record(core, id),
        CaptureCommand::StopRecording(id) => crate::capture_record::stop_recording(core, id),
    }
}

fn delete(core: &SharedCore, path: PathBuf) {
    let real = match checked(&core.paths, &path) {
        Ok((real, Place::Captures)) => real,
        // The workspace lists it: removing the file alone would leave the
        // manifest naming a part that is gone.
        Ok((_, Place::Workspace)) => {
            return failed(
                core,
                path,
                uerr(
                    "Couldn't delete the capture",
                    "Remove it from the workspace instead.",
                    "",
                ),
            );
        }
        Err(e) => return failed(core, path, e),
    };
    let Some(name) = real.file_name().map(|n| n.to_os_string()) else {
        return failed(core, path, refused("no file name"));
    };
    if let Some(e) = busy_reason(&core.paths.captures, &in_use(core), &real, "delete") {
        return failed(core, path, e);
    }
    let device = name.to_str().and_then(device_of).map(str::to_string);
    let core = core.clone();
    tokio::spawn(async move {
        let r = tokio::task::spawn_blocking(move || std::fs::remove_file(&real)).await;
        match r {
            Ok(Ok(())) => {}
            Ok(Err(e)) => failed(
                &core,
                path,
                uerr("Couldn't delete the capture", "Try again.", e.to_string()),
            ),
            Err(e) => failed(
                &core,
                path,
                uerr("Couldn't delete the capture", "Try again.", e.to_string()),
            ),
        }
        if let Some(device) = device {
            emit_list(&core, device);
        }
    });
}

/// Opens the file without following a link (it was checked just before).
fn open_capture(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a plain file"));
    }
    Ok(file)
}

fn summarize_file(core: &SharedCore, shown: PathBuf, real: PathBuf) {
    let cancel = Arc::new(AtomicBool::new(false));
    if let Some(old) = core
        .capture_job
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace(cancel.clone())
    {
        old.store(true, Ordering::Relaxed);
    }
    let c = core.clone();
    let mine = cancel.clone();
    spawn_summary(
        cancel,
        move || open_capture(&real).map_err(|e| CaptureError::Io(e.kind().to_string())),
        move |result| {
            // Only the job still registered clears the slot.
            {
                let mut job = c.capture_job.lock().unwrap_or_else(|e| e.into_inner());
                if job.as_ref().is_some_and(|j| Arc::ptr_eq(j, &mine)) {
                    *job = None;
                }
            }
            match result {
                None => {}
                Some(Ok(summary)) => c.emit(Event::CaptureSummary {
                    path: shown,
                    summary,
                }),
                Some(Err(e)) => failed(
                    &c,
                    shown,
                    uerr(
                        "Couldn't summarise the capture",
                        "The file may be damaged or not a capture.",
                        e.to_string(),
                    ),
                ),
            }
        },
    );
}

/// Opens and summarises a capture on a blocking thread (never on the
/// runtime), then calls `done` with the result, or `None` if `cancel` was
/// set meanwhile.
pub(crate) fn spawn_summary<R, O, D>(
    cancel: Arc<AtomicBool>,
    open: O,
    done: D,
) -> tokio::task::JoinHandle<()>
where
    R: Read + Send,
    O: FnOnce() -> Result<R, CaptureError> + Send + 'static,
    D: FnOnce(Option<Result<Summary, CaptureError>>) + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let result = open().and_then(|r| aemu_capture::summarize(r, &Limits::default(), &cancel));
        done((!cancel.load(Ordering::Relaxed)).then_some(result));
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn device_names_are_read_back_from_file_names() {
        assert_eq!(device_of("Phone-20261216-101112.pcap"), Some("Phone"));
        assert_eq!(device_of("a-b-20261216-101112.pcap"), Some("a-b"));
        assert_eq!(device_of("Phone-20261216-101112-2.pcap"), Some("Phone"));
        for bad in [
            "Phone-20261216-101112.txt",
            "-20261216-101112.pcap",
            "Phone-2026121-101112.pcap",
            "Phone.pcap",
            "Phone-20261216-10111x.pcap",
        ] {
            assert_eq!(device_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_second_start_in_the_same_second_gets_its_own_file() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().to_path_buf());
        let now = OffsetDateTime::UNIX_EPOCH;
        let moves = crate::capture_record::CaptureMoves::default();
        let (a, _a) = create_capture_file(&moves, &paths, "d", now).unwrap();
        let (b, _b) = create_capture_file(&moves, &paths, "d", now).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            device_of(b.file_name().unwrap().to_str().unwrap()),
            Some("d")
        );
    }

    #[test]
    fn a_reserved_capture_is_marked_until_its_guard_drops() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().to_path_buf());
        let moves = crate::capture_record::CaptureMoves::default();
        let (path, guard) =
            create_capture_file(&moves, &paths, "d", OffsetDateTime::UNIX_EPOCH).unwrap();
        assert!(path.is_file());
        // Empty until its writer fills it or tracks it: a Save waits.
        assert!(moves.is_moving("d"));
        drop(guard);
        assert!(!moves.is_moving("d"));
        // A failed reservation leaves no mark.
        std::fs::remove_dir_all(&paths.captures).unwrap();
        std::fs::write(&paths.captures, b"a file, not a folder").unwrap();
        assert!(create_capture_file(&moves, &paths, "d", OffsetDateTime::UNIX_EPOCH).is_err());
        assert!(!moves.is_moving("d"));
    }

    /// A pcap stream: a header, then (after the gate opens) the same small
    /// UDP record over and over, without end.
    struct Gated {
        header: Option<Vec<u8>>,
        gate: mpsc::Receiver<()>,
        open: bool,
        record: Vec<u8>,
    }

    impl Read for Gated {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(h) = self.header.take() {
                buf[..h.len()].copy_from_slice(&h);
                return Ok(h.len());
            }
            if !self.open {
                let _ = self.gate.recv();
                self.open = true;
            }
            let n = buf.len().min(self.record.len());
            buf[..n].copy_from_slice(&self.record[..n]);
            Ok(n)
        }
    }

    fn header() -> Vec<u8> {
        let mut h = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&65535u32.to_le_bytes());
        h.extend_from_slice(&1u32.to_le_bytes());
        h
    }

    fn record() -> Vec<u8> {
        // Ethernet + IPv4 + UDP, no payload: 42 bytes.
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 2, 15, 1, 1, 1, 1,
        ]);
        frame.extend_from_slice(&[0x30, 0x39, 0x00, 0x35, 0, 8, 0, 0]);
        let mut r = Vec::new();
        r.extend_from_slice(&1u32.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        r.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        r.extend_from_slice(&frame);
        r
    }

    const WS: &str = "00112233aabbccdd";

    /// A workspace capture `c-first.pcap` (a header and one record) in a
    /// core's data folder.
    fn workspace_capture() -> (
        tempfile::TempDir,
        crate::state::SharedCore,
        mpsc::Receiver<Event>,
        PathBuf,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        paths.ensure_dirs().unwrap();
        let dir = paths.workspaces.join(WS).join("captures");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("c-first.pcap");
        let mut bytes = header();
        bytes.extend(record());
        std::fs::write(&file, bytes).unwrap();
        let (core, events) = crate::test_core(paths);
        (tmp, core, events, file)
    }

    fn next_capture_event(events: &mpsc::Receiver<Event>) -> Event {
        loop {
            let e = events.recv_timeout(Duration::from_secs(10)).unwrap();
            if matches!(
                e,
                Event::CaptureSummary { .. } | Event::CaptureFailed { .. }
            ) {
                return e;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn workspace_capture_summarizes() {
        let (_tmp, core, events, file) = workspace_capture();
        handle(&core, CaptureCommand::Summarize(file.clone()));
        let e = tokio::task::spawn_blocking(move || next_capture_event(&events))
            .await
            .unwrap();
        let Event::CaptureSummary { path, summary } = e else {
            panic!("{e:?}");
        };
        assert_eq!(path, file);
        assert_eq!(summary.packets, 1);
        // Shown in the file manager through the same check.
        assert!(checked(&core.paths, &file).is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn workspace_capture_delete_refused() {
        let (_tmp, core, events, file) = workspace_capture();
        handle(&core, CaptureCommand::Delete(file.clone()));
        let e = tokio::task::spawn_blocking(move || next_capture_event(&events))
            .await
            .unwrap();
        let Event::CaptureFailed { path, error } = e else {
            panic!("{e:?}");
        };
        assert_eq!(path, file);
        assert_eq!(error.next_step, "Remove it from the workspace instead.");
        assert!(file.exists());
    }

    #[test]
    fn capture_outside_workspace_folder_still_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        paths.ensure_dirs().unwrap();
        let pcap = |p: &Path| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, header()).unwrap();
            p.to_path_buf()
        };
        let ws = paths.workspaces.join(WS);
        let good = pcap(&ws.join("captures").join("c-first.pcap"));
        assert_eq!(checked(&paths, &good).unwrap().1, Place::Workspace);
        let bad = [
            // Not a workspace id.
            pcap(
                &paths
                    .workspaces
                    .join("not-an-id")
                    .join("captures")
                    .join("c-a.pcap"),
            ),
            pcap(
                &paths
                    .workspaces
                    .join("0011223344556677")
                    .join("traffic")
                    .join("c-a.pcap"),
            ),
            // Not directly in its captures folder.
            pcap(&ws.join("c-a.pcap")),
            pcap(&ws.join("captures").join("sub").join("c-a.pcap")),
            pcap(&paths.workspaces.join("captures").join("c-a.pcap")),
            // Outside the data folder.
            pcap(
                &tmp.path()
                    .join("elsewhere")
                    .join(WS)
                    .join("captures")
                    .join("c-a.pcap"),
            ),
        ];
        for path in &bad {
            assert!(checked(&paths, path).is_err(), "{}", path.display());
        }
        // A link to a capture elsewhere, and a workspace's captures folder
        // that is a link to elsewhere, are refused too.
        #[cfg(unix)]
        {
            let link = ws.join("captures").join("c-link.pcap");
            std::os::unix::fs::symlink(&bad[5], &link).unwrap();
            assert!(checked(&paths, &link).is_err());
            let other = paths.workspaces.join("8899aabbccddeeff");
            std::fs::create_dir_all(&other).unwrap();
            std::os::unix::fs::symlink(bad[5].parent().unwrap(), other.join("captures")).unwrap();
            let through = other.join("captures").join("c-a.pcap");
            assert!(through.exists());
            assert!(checked(&paths, &through).is_err());
        }
        // The captures folder itself still works.
        let own = pcap(&paths.captures.join("Phone-20261216-101112.pcap"));
        assert_eq!(checked(&paths, &own).unwrap().1, Place::Captures);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn summary_runs_off_the_runtime_and_cancels() {
        let (gate_tx, gate) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let reader = Gated {
            header: Some(header()),
            gate,
            open: false,
            record: record(),
        };
        let task = spawn_summary(
            cancel.clone(),
            move || Ok(reader),
            move |r| {
                let _ = done_tx.send(r.map(|r| r.map(|s| s.packets)));
            },
        );
        // The summary blocks in its reader, yet this single-threaded
        // runtime still runs: the work is on a blocking thread.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        cancel.store(true, Ordering::Relaxed);
        gate_tx.send(()).unwrap();
        let r = tokio::time::timeout(Duration::from_secs(10), done_rx)
            .await
            .expect("the summary stops soon after a cancel")
            .unwrap();
        assert!(r.is_none(), "a cancelled summary reports nothing: {r:?}");
    }
}
