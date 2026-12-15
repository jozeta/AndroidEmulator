//! The device file browser (list, pull, push) and the private host-side
//! saving that exports share. Everything saved from device data is readable
//! by the owner only (unix), because it can contain an app's private data.

use super::access::DataAccess;
use super::untar::{self, UntarError};
use super::{FileOpRequest, Target, ToolUpdate, target};
use crate::media::{exports_dir, safe_file_name};
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, FsOp, TransferLimits, valid_entry_name, validate_remote_path};
use aemu_avd::DeviceKind;
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Name of the private temporary folders a pull goes through (`.pull`,
/// `.pull-2`, ...) inside the exports folder. Backups unpack in them too.
pub(super) const PULL_TEMP: &str = ".pull";
/// A temporary pull folder older than this was left by an app that was
/// killed during a pull; it is removed at the next start.
pub(crate) const STALE_PULL_AGE: Duration = Duration::from_secs(60 * 60);

fn is_pull_temp(name: &str) -> bool {
    name == PULL_TEMP
        || name
            .strip_prefix(".pull-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Removes the temporary pull folders in `dir` last changed more than
/// `max_age` before `now`. Only real folders with the pull folders' names
/// are touched; a failure is only logged.
pub(crate) fn sweep_stale_pulls(dir: &Path, now: SystemTime, max_age: Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_str().is_some_and(is_pull_temp) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > max_age);
        if meta.is_dir()
            && stale
            && let Err(e) = std::fs::remove_dir_all(&path)
        {
            tracing::warn!(error = %e, "could not remove an old temporary pull folder");
        }
    }
}

pub(super) fn bad_path() -> UserError {
    uerr(
        "That isn't a device path",
        "Use a full path such as /sdcard.",
        "",
    )
}

/// The exports folder, created if needed.
pub(super) fn ensure_exports(core: &SharedCore) -> Result<PathBuf, UserError> {
    let dir = exports_dir(core)?;
    std::fs::create_dir_all(&dir).map_err(|e| {
        uerr(
            "Couldn't save the file",
            "Check that your Downloads folder exists and is writable.",
            e.to_string(),
        )
    })?;
    Ok(dir)
}

/// A new directory at `path`, readable by the owner only (unix).
pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

/// A fresh private directory `<dir>/<stem>` (`-2`, `-3`, ... if taken).
pub(super) fn new_private_dir(dir: &Path, stem: &str) -> std::io::Result<PathBuf> {
    let mut n = 1;
    loop {
        let p = if n == 1 {
            dir.join(stem)
        } else {
            dir.join(format!("{stem}-{n}"))
        };
        match create_private_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Files 0600 and folders 0700, links left alone. Every entry is tried even
/// when one fails; the first failure is returned at the end: the export must
/// not be left readable by others. No-op off unix.
pub(crate) fn make_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        private_walk(path, &mut |p, mode| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// [`make_private`] with the permission change given, so tests can fail one.
#[cfg(unix)]
fn private_walk(
    path: &Path,
    set: &mut dyn FnMut(&Path, u32) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    let mut first: Option<std::io::Error> = None;
    let mut note = |r: std::io::Result<()>| {
        if let Err(e) = r {
            first.get_or_insert(e);
        }
    };
    if meta.is_dir() {
        note(set(path, 0o700));
        match std::fs::read_dir(path) {
            Ok(entries) => {
                for e in entries {
                    match e {
                        Ok(e) => note(private_walk(&e.path(), set)),
                        Err(e) => note(Err(e)),
                    }
                }
            }
            Err(e) => note(Err(e)),
        }
    } else if meta.is_file() {
        note(set(path, 0o600));
    }
    first.map_or(Ok(()), Err)
}

/// Removes a file or folder (a temporary or partial export) when dropped,
/// unless disarmed; also runs if the owning future is cancelled.
pub(super) struct RemoveOnDrop {
    path: PathBuf,
    armed: bool,
}

impl RemoveOnDrop {
    pub(super) fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let is_dir = std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_dir());
        let removed = if is_dir {
            std::fs::remove_dir_all(&self.path)
        } else {
            std::fs::remove_file(&self.path)
        };
        if let Err(e) = removed
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "could not remove a temporary export");
        }
    }
}

pub(super) fn pull_error(what: &str, e: &AdbError) -> UserError {
    let next = match e {
        AdbError::TooLarge { .. } => "Pulls are limited to 2 GiB. Copy a smaller item.",
        AdbError::DiskLow { .. } => "Free some disk space and try again.",
        AdbError::FreeSpaceUnknown => {
            "The free disk space couldn't be read, so nothing was copied. Check the disk and try again."
        }
        _ => "Check that the file still exists on the device and try again.",
    };
    uerr(format!("Couldn't save {what}"), next, e.to_string())
}

pub(super) fn save_error(e: &std::io::Error) -> UserError {
    uerr(
        "Couldn't save the file",
        "Check that your Downloads folder is writable.",
        e.to_string(),
    )
}

/// The `n`th candidate for `name`: `name`, then `<stem>-2.<ext>`,
/// `<stem>-3.<ext>`, ...
pub(super) fn candidate(name: &str, n: u32) -> String {
    if n <= 1 {
        return name.to_owned();
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}-{n}.{ext}"),
        _ => format!("{name}-{n}"),
    }
}

/// Atomically claims an unused name in `dir` by creating an empty private
/// placeholder (a folder if `is_dir`). Two callers can never get the same path.
pub(super) fn reserve(dir: &Path, name: &str, is_dir: bool) -> std::io::Result<PathBuf> {
    for n in 1.. {
        let p = dir.join(candidate(name, n));
        let made = if is_dir {
            create_private_dir(&p)
        } else {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            o.open(&p).map(drop)
        };
        match made {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    unreachable!("the counter does not run out")
}

/// Moves `part` into `dir` under a name nobody else holds: the name is
/// reserved first and only our own placeholder is replaced.
pub(super) fn publish(part: &Path, dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    let is_dir = std::fs::symlink_metadata(part)?.is_dir();
    let dest = reserve(dir, name, is_dir)?;
    // Windows can't rename onto an existing entry.
    #[cfg(windows)]
    let _ = if is_dir {
        std::fs::remove_dir(&dest)
    } else {
        std::fs::remove_file(&dest)
    };
    if let Err(e) = std::fs::rename(part, &dest) {
        let _ = if is_dir {
            std::fs::remove_dir(&dest)
        } else {
            std::fs::remove_file(&dest)
        };
        return Err(e);
    }
    Ok(dest)
}

/// The device script that reads one file: `$1` is the path (after `--` it
/// can't be an option), `$2` the marker printed only when `cat` succeeded.
/// `$0` is the placeholder `sh`, as in every device script.
const FILE_CAT_SCRIPT: &str = r#"cat -- "$1" && printf %s "$2""#;

/// The `exec-out` arguments that read `remote` (see [`FILE_CAT_SCRIPT`]).
fn file_cat_args<'a>(remote: &'a str, marker: &'a str) -> Vec<&'a str> {
    vec!["sh", "-c", FILE_CAT_SCRIPT, "sh", remote, marker]
}

/// 16 hex digits, different at every call (seeded by the OS per process).
pub(super) fn fresh_marker() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(COUNT.fetch_add(1, Ordering::Relaxed));
    format!("{:016x}", h.finish())
}

/// The output without its trailing `marker`; `None` when it doesn't end with
/// it (the device command failed and the output is its error text).
pub(super) fn read_marked(mut out: Vec<u8>, marker: &str) -> Option<Vec<u8>> {
    if !out.ends_with(marker.as_bytes()) {
        return None;
    }
    out.truncate(out.len() - marker.len());
    Some(out)
}

/// Removes the trailing `marker` from the file at `path`. A file that doesn't
/// end with it is deleted: the device's `cat` failed and what came is its
/// error text.
pub(super) fn strip_marker(path: &Path, marker: &str) -> Result<(), UserError> {
    use std::io::{Read, Seek, SeekFrom};
    let failed = || {
        let line = aemu_adb::first_line(path);
        let _ = std::fs::remove_file(path);
        uerr(
            "Couldn't save the file",
            "The device couldn't read that file. Check that it exists and isn't a folder.",
            line,
        )
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| save_error(&e))?;
    let len = f.metadata().map_err(|e| save_error(&e))?.len();
    let n = marker.len() as u64;
    let mut tail = vec![0u8; marker.len()];
    let ends = len >= n
        && f.seek(SeekFrom::Start(len - n)).is_ok()
        && f.read_exact(&mut tail).is_ok()
        && tail == marker.as_bytes();
    if !ends {
        drop(f);
        return Err(failed());
    }
    f.set_len(len - n).map_err(|e| save_error(&e))
}

/// Pulls `remote` into `dir` as `name` (made unique) without ever exposing it
/// to other users: the pull goes into a private temporary folder, is made
/// private, and is then moved into place. Returns the saved path.
pub(super) async fn pull_private(
    t: &Target,
    remote: &str,
    dir: &Path,
    name: &str,
) -> Result<PathBuf, UserError> {
    // Also covers paths that come from the device (`pm path`).
    if !remote.starts_with('/') {
        return Err(bad_path());
    }
    let tmp = new_private_dir(dir, PULL_TEMP).map_err(|e| save_error(&e))?;
    let _cleanup = RemoveOnDrop::new(&tmp);
    let part = tmp.join("item");
    // One capped exec-out stream, no names from the device (`adb pull` would
    // create whatever tree the device describes). exec-out carries no exit
    // status, so the script prints a marker after a successful `cat`; without
    // it at the end, what arrived is an error message, not the file.
    let marker = fresh_marker();
    t.adb
        .exec_out_to_file_counted(
            &t.serial,
            &file_cat_args(remote, &marker),
            &part,
            TransferLimits::DEFAULT,
            &t.progress,
        )
        .await
        .map_err(|e| pull_error("the file", &e))?;
    strip_marker(&part, &marker)?;
    make_private(&part).map_err(|e| save_error(&e))?;
    publish(&part, dir, name).map_err(|e| save_error(&e))
}

/// The most text `SaveText` writes.
pub const MAX_SAVED_TEXT_BYTES: usize = 64 * 1024 * 1024;

/// `SaveText`: writes `text` to a new private file in the exports folder.
/// Needs no running device.
pub(crate) async fn save_text(
    core: &SharedCore,
    id: &str,
    stem: &str,
    ext: &str,
    text: String,
) -> Result<ToolUpdate, UserError> {
    let fail = |e: String| {
        uerr(
            "Couldn't save the file",
            "Check that your Downloads folder is writable.",
            e,
        )
    };
    if text.len() > MAX_SAVED_TEXT_BYTES {
        return Err(uerr(
            "This is too big to save",
            "At most 64 MiB can be saved at once. Save a smaller part.",
            format!("{} bytes", text.len()),
        ));
    }
    let ext = name_part(ext, "txt");
    let what = match ext.as_str() {
        "csv" => "CSV file",
        "txt" => "Text file",
        _ => "File",
    };
    let name = format!(
        "{}-{}-{}.{ext}",
        name_part(id, "device"),
        name_part(stem, "text"),
        crate::media::timestamp()
    );
    let dir = ensure_exports(core)?;
    // A new name, created owner-only.
    let path = reserve(&dir, &name, false).map_err(|e| fail(e.to_string()))?;
    let mut cleanup = RemoveOnDrop::new(&path);
    let target = path.clone();
    tokio::task::spawn_blocking(move || std::fs::write(target, text))
        .await
        .map_err(|e| fail(e.to_string()))?
        .map_err(|e| fail(e.to_string()))?;
    cleanup.disarm();
    Ok(ToolUpdate::Saved {
        what: what.into(),
        path,
    })
}

/// A part of a saved file's name: lower-case `a-z`, `0-9` and single `-`
/// (anything else becomes `-`), at most 40 characters, `fallback` when
/// nothing is left.
fn name_part(text: &str, fallback: &str) -> String {
    let mut out = String::new();
    for c in text.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) async fn list(
    core: &SharedCore,
    id: &str,
    path: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    Ok(vec![list_files(&t, path).await?])
}

/// What to do after a folder could not be opened.
pub(super) fn list_failure_next(kind: DeviceKind, path: &str) -> &'static str {
    match kind {
        DeviceKind::PlayStore
            if path.starts_with("/data/data/") || path.starts_with("/data/user/0/") =>
        {
            "Play Store devices can read an app's data folder only if the app is debuggable. Use a Research device for other apps."
        }
        DeviceKind::PlayStore => {
            "Play Store devices can't read system folders. Use a Research device."
        }
        DeviceKind::Research => "See Details.",
    }
}

/// What to do after a change was refused.
fn change_failure_next(kind: DeviceKind, path: &str) -> &'static str {
    match kind {
        DeviceKind::PlayStore
            if path.starts_with("/data/data/") || path.starts_with("/data/user/0/") =>
        {
            "Play Store devices can change an app's data folder only if the app is debuggable."
        }
        _ => "Check that the item still exists and that it may be changed.",
    }
}

async fn list_files(t: &Target, path: &str) -> Result<ToolUpdate, UserError> {
    let prefix = DataAccess::for_path(t, path).prefix();
    match t.adb.list_dir(&t.serial, &prefix, path).await {
        Ok(listing) => Ok(ToolUpdate::Files {
            path: path.to_owned(),
            listing,
        }),
        Err(AdbError::DeviceRefused { reason }) => {
            let next = list_failure_next(t.kind, path);
            Err(uerr(format!("Couldn't open {path}"), next, reason))
        }
        Err(e) => Err(uerr(
            format!("Couldn't open {path}"),
            "Try again in a moment.",
            e.to_string(),
        )),
    }
}

/// The folder of `path` (the root for a top-level item).
pub(super) fn parent_of(path: &str) -> String {
    match path.trim_end_matches('/').rsplit_once('/') {
        Some(("", _)) | None => "/".to_owned(),
        Some((dir, _)) => dir.to_owned(),
    }
}

fn bad_name() -> UserError {
    uerr(
        "That name can't be used",
        "Use a name of up to 255 bytes without / or control characters.",
        "",
    )
}

/// The last part of `path`, short and plain for a sentence.
pub(super) fn name_for_text(path: &str) -> String {
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let short: String = name.chars().take(60).collect();
    aemu_adb::sanitize_line(&short, false)
}

/// A device name as the rest of `parent` joined with `name`.
fn join(parent: &str, name: &str) -> String {
    format!("{}/{name}", parent.trim_end_matches('/'))
}

/// The title and next step shown for a change outside the user areas.
fn outside_user_storage() -> UserError {
    uerr(
        "That item is outside app and user storage",
        "Use the Shell tab for system files.",
        "",
    )
}

/// Where `path` really is (see `ToolCommand::ResolveItem`).
pub(crate) async fn resolve_item(
    core: &SharedCore,
    id: &str,
    path: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let prefix = DataAccess::for_path(&t, path).prefix();
    match t.adb.resolve_item(&t.serial, &prefix, path).await {
        Ok(resolved) => Ok(vec![ToolUpdate::ItemResolved {
            path: path.to_owned(),
            resolved,
        }]),
        Err(AdbError::ProtectedPath) => Err(outside_user_storage()),
        Err(AdbError::DeviceRefused { reason }) => Err(uerr(
            format!("Couldn't check {}", name_for_text(path)),
            "Try again in a moment.",
            reason,
        )),
        Err(e) => Err(uerr(
            "Couldn't check the item",
            "Try again in a moment.",
            e.to_string(),
        )),
    }
}

/// Deletes, renames or creates one item. Names and paths are checked before
/// anything is sent; the device sees each of them as one argument.
pub(crate) async fn file_op(
    core: &SharedCore,
    id: &str,
    req: FileOpRequest,
) -> Result<Vec<ToolUpdate>, UserError> {
    let parent = req.parent();
    let (op, at, summary, verb) = match req {
        FileOpRequest::Delete(path) => {
            validate_remote_path(&path).map_err(|_| bad_path())?;
            let summary = format!("Deleted {}", name_for_text(&path));
            (FsOp::Delete(path.clone()), path, summary, "delete")
        }
        FileOpRequest::Rename { path, new_name } => {
            validate_remote_path(&path).map_err(|_| bad_path())?;
            if !valid_entry_name(&new_name) {
                return Err(bad_name());
            }
            let to = join(&parent_of(&path), &new_name);
            let summary = format!("Renamed {} to {}", name_for_text(&path), name_for_text(&to));
            (
                FsOp::Rename {
                    from: path.clone(),
                    to,
                },
                path,
                summary,
                "rename",
            )
        }
        FileOpRequest::NewFolder { parent, name } => {
            validate_remote_path(&parent).map_err(|_| bad_path())?;
            if !valid_entry_name(&name) {
                return Err(bad_name());
            }
            let path = join(&parent, &name);
            let summary = format!("Created the folder {}", name_for_text(&path));
            (
                FsOp::Mkdir(path.clone()),
                path,
                summary,
                "create the folder",
            )
        }
    };
    let t = target(core, id).await?;
    let prefix = DataAccess::for_path(&t, &at).prefix();
    match t.adb.fs_op(&t.serial, &prefix, op).await {
        Ok(()) => Ok(vec![ToolUpdate::FileOpDone { parent, summary }]),
        Err(AdbError::ProtectedPath) => Err(outside_user_storage()),
        Err(AdbError::InvalidName) => Err(bad_name()),
        Err(AdbError::InvalidPath) => Err(bad_path()),
        Err(AdbError::DeviceRefused { reason }) => Err(uerr(
            format!("Couldn't {verb} {}", name_for_text(&at)),
            change_failure_next(t.kind, &at),
            reason,
        )),
        Err(e) => Err(uerr(
            format!("Couldn't {verb} {}", name_for_text(&at)),
            "Try again in a moment.",
            e.to_string(),
        )),
    }
}

/// How much of a file the viewer reads.
pub(crate) const VIEW_CAP: usize = 4 * 1024 * 1024;
/// The longest a read of the viewer's part of a file may take.
const VIEW_TIMEOUT: Duration = Duration::from_secs(60);

/// The device script that reads the start of a file: `$1` is the path (after
/// `--` it can't be an option), `$2` the byte count, `$3` the marker printed
/// only when `head` succeeded (`$0` is the placeholder `sh`).
const FILE_HEAD_SCRIPT: &str = r#"head -c "$2" -- "$1" && printf %s "$3""#;

/// The `exec-out` arguments that read the first `cap` bytes of `path` (see
/// [`FILE_HEAD_SCRIPT`]).
fn file_head_args<'a>(path: &'a str, cap: &'a str, marker: &'a str) -> Vec<&'a str> {
    vec!["sh", "-c", FILE_HEAD_SCRIPT, "sh", path, cap, marker]
}

/// Reads the first [`VIEW_CAP`] bytes of `path` for the viewer, as the
/// access that fits the path (`run-as` inside an app's data on Play Store).
pub(crate) async fn read_file(
    core: &SharedCore,
    id: &str,
    path: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    // One byte more than shown: a file of exactly the cap isn't "cut".
    let cap = (VIEW_CAP + 1).to_string();
    let marker = fresh_marker();
    let argv = DataAccess::for_path(&t, path).wrap(&file_head_args(path, &cap, &marker));
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let name = name_for_text(path);
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &args, VIEW_CAP + 1 + marker.len(), VIEW_TIMEOUT)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't open {name}"),
                "Try again in a moment.",
                e.to_string(),
            )
        })?;
    let Some(mut bytes) = read_marked(out.bytes.clone(), &marker) else {
        // What came is the device's error message, not the file.
        let head = &out.bytes[..out.bytes.len().min(400)];
        let line = String::from_utf8_lossy(head)
            .lines()
            .next()
            .map(|l| aemu_adb::sanitize_line(l, false))
            .unwrap_or_default();
        return Err(uerr(
            format!("Couldn't open {name}"),
            "The device couldn't read that file. Check that it exists, isn't a folder, and may be read.",
            line,
        ));
    };
    let truncated = bytes.len() > VIEW_CAP;
    bytes.truncate(VIEW_CAP);
    Ok(vec![ToolUpdate::FileContent {
        path: path.to_owned(),
        truncated,
        bytes: bytes.into(),
    }])
}

pub(crate) async fn pull(
    core: &SharedCore,
    id: &str,
    remote: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let exports = ensure_exports(core)?;
    let last = remote
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    let path = pull_private(&t, remote, &exports, &safe_file_name(last)).await?;
    Ok(vec![ToolUpdate::Saved {
        what: "File".into(),
        path,
    }])
}

/// The device shell script that archives one folder: `$1` is the parent (an
/// absolute path), `$2` the operand (`./<name>`), `$0` the placeholder `sh`. `--` ends the options, so a
/// folder named like a `tar` option stays a name; errors (unreadable files)
/// go to `/dev/null` so they can't end up inside the archive.
const FOLDER_TAR_SCRIPT: &str = r#"tar -cf - -C "$1" -- "$2" 2>/dev/null"#;

/// The `exec-out` arguments that archive `parent/name` (see
/// [`FOLDER_TAR_SCRIPT`]). `operand` is `./<name>`.
fn folder_tar_args<'a>(parent: &'a str, operand: &'a str) -> [&'a str; 6] {
    ["sh", "-c", FOLDER_TAR_SCRIPT, "sh", parent, operand]
}

/// Pulls a folder as `tar` output through the capped exec-out path into a
/// private temporary folder, extracts it with our own code (see `untar`) and
/// publishes the result. Links and unsafe names are skipped and reported.
pub(crate) async fn pull_folder(
    core: &SharedCore,
    id: &str,
    remote: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let exports = ensure_exports(core)?;
    let trimmed = remote.trim_end_matches('/');
    let (parent, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
    if name.is_empty() {
        return Err(uerr(
            "Choose a folder inside the device",
            "The whole device can't be copied at once.",
            "",
        ));
    }
    let parent = if parent.is_empty() { "/" } else { parent };
    // Validated paths are absolute, so `-C <parent>` can't be read as an option.
    if !parent.starts_with('/') {
        return Err(bad_path());
    }
    let operand = format!("./{name}");
    let tmp = new_private_dir(&exports, PULL_TEMP).map_err(|e| save_error(&e))?;
    let cleanup = RemoveOnDrop::new(&tmp);
    let archive = tmp.join("folder.tar");
    let cancel = super::cancel_signal();
    let tar_args = folder_tar_args(parent, &operand);
    let download = t.adb.exec_out_to_file_counted(
        &t.serial,
        &tar_args,
        &archive,
        TransferLimits::DEFAULT,
        &t.progress,
    );
    tokio::select! {
        r = download => { r.map_err(|e| pull_error("the folder", &e))?; }
        // The cleanup guard removes the temporary folder as this returns.
        () = cancel.cancelled() => return Ok(vec![]),
    }
    let item = tmp.join("item");
    create_private_dir(&item).map_err(|e| save_error(&e))?;
    let (top, to) = (name.to_owned(), item.clone());
    let signal = cancel.clone();
    // The cleanup guard goes with the extraction thread: it is removed only
    // after the thread has stopped writing, even if this task is dropped.
    let (extracted, mut cleanup) = tokio::task::spawn_blocking(move || {
        let r = untar::extract_folder_cancellable(
            &archive,
            &top,
            &to,
            TransferLimits::DEFAULT,
            untar::MAX_ENTRIES,
            signal.flag(),
        );
        let _ = std::fs::remove_file(&archive);
        (r, cleanup)
    })
    .await
    .map_err(|e| save_error(&std::io::Error::other(e)))?;
    let extracted = match extracted {
        Err(UntarError::Cancelled) => return Ok(vec![]),
        r => r.map_err(|e| untar_error(&e))?,
    };
    if cancel.is_cancelled() {
        return Ok(vec![]);
    }
    let _ = &mut cleanup;
    let path = publish(&item, &exports, &safe_file_name(name)).map_err(|e| save_error(&e))?;
    let mut out = vec![ToolUpdate::Saved {
        what: "Folder".into(),
        path,
    }];
    if extracted.stopped_early {
        out.push(ToolUpdate::Done(format!(
            "The copy stopped early; {} files were saved",
            extracted.files
        )));
    }
    let (links, names) = (extracted.links_skipped, extracted.names_skipped);
    if links + names > 0 {
        out.push(ToolUpdate::Done(format!(
            "{links} links skipped, {names} items skipped for unsafe or duplicate names"
        )));
    }
    Ok(out)
}

fn untar_error(e: &UntarError) -> UserError {
    let (next, details) = match e {
        UntarError::TooLarge => (
            "Folders are limited to 2 GiB. Copy a smaller folder.".to_owned(),
            String::new(),
        ),
        UntarError::TooMany => (
            "Folders are limited to 100,000 items. Copy a smaller folder.".to_owned(),
            String::new(),
        ),
        UntarError::DiskLow => (
            "Free some disk space and try again.".to_owned(),
            String::new(),
        ),
        UntarError::FreeSpaceUnknown => (
            "The free disk space couldn't be read, so nothing was copied. Check the disk and try again."
                .to_owned(),
            String::new(),
        ),
        UntarError::Empty => (
            "Nothing came from the device (the folder can't be read). Check that it exists."
                .to_owned(),
            String::new(),
        ),
        UntarError::Unreadable(d) => (
            "The device sent something that isn't a folder. Try again.".to_owned(),
            d.clone(),
        ),
        UntarError::Io(e) => (
            "Check that your Downloads folder is writable.".to_owned(),
            e.to_string(),
        ),
        UntarError::Cancelled => ("The copy was cancelled.".to_owned(), String::new()),
    };
    uerr("Couldn't save the folder", next, details)
}

pub(crate) async fn push(
    core: &SharedCore,
    id: &str,
    local: &[PathBuf],
    remote_dir: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote_dir).map_err(|_| bad_path())?;
    if local.is_empty() {
        return Err(uerr(
            "Nothing to copy",
            "Choose at least one file or folder.",
            "",
        ));
    }
    if let Some(missing) = local.iter().find(|p| std::fs::metadata(p).is_err()) {
        return Err(uerr(
            "Couldn't find that file",
            "Choose a file or folder that exists on this computer.",
            missing.display().to_string(),
        ));
    }
    let t = target(core, id).await?;
    let cancel = super::cancel_signal();
    for p in local {
        let name = p.file_name().map_or_else(
            || p.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let copying = t.adb.push(&t.serial, p, remote_dir);
        let done = tokio::select! {
            r = copying => r,
            // The adb child dies with the dropped future; what it had written
            // on the device is removed.
            () = cancel.cancelled() => {
                return Ok(vec![remove_partial(&t, remote_dir, p).await]);
            }
        };
        done.map_err(|e| match e {
            AdbError::DeviceRefused { reason } => uerr(
                format!("Couldn't copy {name}"),
                "The device refused. See Details.",
                reason,
            ),
            e => uerr(
                format!("Couldn't copy {name}"),
                "Check that the folder exists and can be written to.",
                e.to_string(),
            ),
        })?;
    }
    let mut out = vec![ToolUpdate::Done(format!(
        "Copied {} item(s) to {remote_dir}",
        local.len()
    ))];
    out.push(match list_files(&t, remote_dir).await {
        Ok(u) => u,
        Err(e) => ToolUpdate::Failed(e),
    });
    Ok(out)
}

/// After a cancelled push: removes the file that was being written on the
/// device (`rm -f -- <dir>/<name>`) and says what happened. A folder that was
/// being pushed is not removed: it may have existed before.
async fn remove_partial(t: &Target, remote_dir: &str, local: &Path) -> ToolUpdate {
    let Some(name) = local.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return ToolUpdate::Done("Cancelled".into());
    };
    if local.is_dir() {
        return ToolUpdate::Done(format!(
            "Cancelled. A partly copied {name} folder may remain in {remote_dir}"
        ));
    }
    let remote = format!("{}/{name}", remote_dir.trim_end_matches('/'));
    if validate_remote_path(&remote).is_err() {
        return ToolUpdate::Done("Cancelled".into());
    }
    match t.adb.shell(&t.serial, &["rm", "-f", "--", &remote]).await {
        Ok(_) => ToolUpdate::Done(format!("Cancelled. Removed the partly copied {remote}")),
        Err(e) => ToolUpdate::Done(format!(
            "Cancelled. Couldn't remove the partly copied {remote}: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    /// Runs device-script arguments (`sh -c <script> ...`) with the local
    /// shell in `dir`.
    pub(crate) fn run_local(args: &[&str], dir: &std::path::Path) -> std::process::Output {
        std::process::Command::new(args[0])
            .args(&args[1..])
            .current_dir(dir)
            .output()
            .unwrap()
    }

    /// Every device script is given a placeholder `sh` as `$0` and its
    /// values from `$1` on, so no value is ever taken for the shell's name.
    #[test]
    fn device_scripts_take_their_values_from_one_on() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f.txt");
        std::fs::write(&file, "hello").unwrap();
        let path = file.to_str().unwrap();
        let parent = dir.path().to_str().unwrap();
        let cat = file_cat_args(path, "MK");
        let head = file_head_args(path, "3", "MK");
        let tar = folder_tar_args(parent, "./f.txt");
        for args in [&cat[..], &head[..], &tar[..]] {
            assert_eq!(&args[..2], ["sh", "-c"], "{args:?}");
            assert_eq!(args[3], "sh", "{args:?}");
            assert!(!args[2].contains("$0"), "{}", args[2]);
        }
        assert_eq!(run_local(&cat, dir.path()).stdout, b"helloMK");
        assert_eq!(run_local(&head, dir.path()).stdout, b"helMK");
        let out = run_local(&tar, dir.path());
        assert!(out.status.success() && out.stdout.len() >= 512, "{out:?}");
    }

    #[test]
    fn the_folder_script_treats_an_option_like_name_as_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let name = "--checkpoint-action=exec=touch pwned";
        std::fs::create_dir(dir.path().join(name)).unwrap();
        std::fs::write(dir.path().join(name).join("f"), "x").unwrap();
        let parent = dir.path().to_str().unwrap();
        let operand = format!("./{name}");
        let args = folder_tar_args(parent, &operand);
        let work = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(args[0])
            .args(&args[1..])
            .current_dir(work.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(out.stdout.len() >= 1024, "an archive came out");
        assert!(!work.path().join("pwned").exists());
        assert!(!dir.path().join("pwned").exists());
    }

    #[cfg(unix)]
    #[test]
    fn making_private_goes_on_after_a_failure_and_reports_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        std::fs::create_dir(d.join("a")).unwrap();
        for f in ["a/one", "a/two", "three"] {
            std::fs::write(d.join(f), "x").unwrap();
        }
        let mut seen: Vec<String> = vec![];
        let r = private_walk(d, &mut |p, mode| {
            let name = p.strip_prefix(d).unwrap().display().to_string();
            seen.push(format!("{name}:{mode:o}"));
            if name == "a/one" {
                return Err(std::io::Error::other("refused"));
            }
            Ok(())
        });
        assert_eq!(r.unwrap_err().to_string(), "refused");
        seen.sort();
        assert_eq!(
            seen,
            [":700", "a/one:600", "a/two:600", "a:700", "three:600"]
        );
    }

    #[test]
    fn pull_errors_name_the_limit() {
        let big = pull_error("the file", &AdbError::TooLarge { limit: 1 });
        assert!(big.next_step.contains("2 GiB"), "{big:?}");
        let low = pull_error("the file", &AdbError::DiskLow { min_free: 1 });
        assert!(low.next_step.contains("disk space"), "{low:?}");
    }

    #[test]
    fn only_old_pull_folders_of_ours_are_swept() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for name in [".pull", ".pull-3", ".pull-x", ".pullish", "pull", "kept"] {
            std::fs::create_dir(d.join(name)).unwrap();
        }
        std::fs::write(d.join(".pull").join("item"), b"partial").unwrap();
        // A file with the name is not a folder of ours.
        std::fs::write(d.join(".pull-2"), b"x").unwrap();
        let names = || {
            let mut v: Vec<String> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        let all = names();
        // Fresh folders may belong to a pull in progress: kept.
        sweep_stale_pulls(d, SystemTime::now(), Duration::from_secs(3600));
        assert_eq!(names(), all);
        let later = SystemTime::now() + Duration::from_secs(2 * 3600);
        sweep_stale_pulls(d, later, Duration::from_secs(3600));
        assert_eq!(names(), [".pull-2", ".pull-x", ".pullish", "kept", "pull"]);
        // A missing folder is fine.
        sweep_stale_pulls(&d.join("missing"), later, Duration::from_secs(3600));
    }

    #[test]
    fn a_failed_app_data_folder_on_play_store_says_the_app_must_be_debuggable() {
        let play = list_failure_next(DeviceKind::PlayStore, "/data/data/com.example.app/files");
        assert!(play.contains("debuggable"), "{play}");
        let other = list_failure_next(DeviceKind::PlayStore, "/data/data");
        assert!(!other.contains("debuggable"), "{other}");
        assert_eq!(
            list_failure_next(DeviceKind::Research, "/data/data/com.example.app"),
            "See Details."
        );
    }
}
