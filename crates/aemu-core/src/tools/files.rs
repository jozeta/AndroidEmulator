//! The device file browser (list, pull, push) and the private host-side
//! saving that exports share. Everything saved from device data is readable
//! by the owner only (unix), because it can contain an app's private data.

use super::access::{DataAccess, MEDIA_BACKING, SHARED_AS_ROOT};
use super::untar::{self, UntarError};
use super::{FileOpRequest, Target, ToolUpdate, target};
use crate::media::{exports_dir, safe_file_name};
use crate::state::{SharedCore, uerr};
use aemu_adb::{
    AdbError, FsOp, PasteMode, TransferLimits, same_place, valid_entry_name, validate_remote_path,
};
use aemu_avd::DeviceKind;
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Name of the private temporary folders a pull goes through (`.pull`,
/// `.pull-2`, ...) inside the exports folder. Backups unpack in them too.
pub(crate) const PULL_TEMP: &str = ".pull";
/// A temporary pull folder older than this was left by an app that was
/// killed during a pull; it is removed at the next start.
pub(crate) const STALE_PULL_AGE: Duration = Duration::from_secs(60 * 60);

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
    #[cfg_attr(not(unix), allow(unused_mut))] // the mode is set on Unix only
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

/// A fresh private directory `<dir>/<stem>` (`-2`, `-3`, ... if taken).
pub(crate) fn new_private_dir(dir: &Path, stem: &str) -> std::io::Result<PathBuf> {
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
pub(crate) struct RemoveOnDrop {
    path: PathBuf,
    armed: bool,
}

impl RemoveOnDrop {
    pub(crate) fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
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

pub(crate) fn pull_error(what: &str, e: &AdbError) -> UserError {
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
    reserve_named(dir, name, is_dir, candidate)
}

/// The `n`th candidate for `name` in the style a person reads in a file
/// manager: `name`, then `<stem> (2).<ext>`, `<stem> (3).<ext>`, ... (the
/// names of a download to a place the user picked).
pub(super) fn candidate_spaced(name: &str, n: u32) -> String {
    if n <= 1 {
        return name.to_owned();
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({n}).{ext}"),
        _ => format!("{name} ({n})"),
    }
}

/// [`reserve`] with its own way of numbering a taken name.
pub(super) fn reserve_named(
    dir: &Path,
    name: &str,
    is_dir: bool,
    numbered: fn(&str, u32) -> String,
) -> std::io::Result<PathBuf> {
    for n in 1.. {
        let p = dir.join(numbered(name, n));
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
    publish_named(part, dir, name, candidate)
}

/// [`publish`] with its own way of numbering a taken name.
fn publish_named(
    part: &Path,
    dir: &Path,
    name: &str,
    numbered: fn(&str, u32) -> String,
) -> std::io::Result<PathBuf> {
    let is_dir = std::fs::symlink_metadata(part)?.is_dir();
    let dest = reserve_named(dir, name, is_dir, numbered)?;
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
pub(crate) fn fresh_marker() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(COUNT.fetch_add(1, Ordering::Relaxed));
    format!("{:016x}", h.finish())
}

/// The output without its trailing `marker`; `None` when it doesn't end with
/// it (the device command failed and the output is its error text).
pub(crate) fn read_marked(mut out: Vec<u8>, marker: &str) -> Option<Vec<u8>> {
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
    pull_private_with(t, remote, dir, name, TransferLimits::DEFAULT, &|e| {
        pull_error("the file", e)
    })
    .await
}

/// [`pull_private`] with its own transfer limits and its own words for an
/// adb failure (a limit that is the caller's, not the 2 GiB one).
pub(crate) async fn pull_private_with(
    t: &Target,
    remote: &str,
    dir: &Path,
    name: &str,
    limits: TransferLimits,
    on_error: &(dyn Fn(&AdbError) -> UserError + Sync),
) -> Result<PathBuf, UserError> {
    pull_private_named(t, remote, dir, name, limits, on_error, candidate).await
}

/// [`pull_private_with`] with its own way of numbering a taken name.
async fn pull_private_named(
    t: &Target,
    remote: &str,
    dir: &Path,
    name: &str,
    limits: TransferLimits,
    on_error: &(dyn Fn(&AdbError) -> UserError + Sync),
    numbered: fn(&str, u32) -> String,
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
            limits,
            &t.progress,
        )
        .await
        .map_err(|e| on_error(&e))?;
    strip_marker(&part, &marker)?;
    make_private(&part).map_err(|e| save_error(&e))?;
    publish_named(&part, dir, name, numbered).map_err(|e| save_error(&e))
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

/// The outside-storage refusal's title (also a paste plan's refusal).
pub(crate) const OUTSIDE_STORAGE: &str = "That item is outside app and user storage";

/// The title and next step shown for a change outside the user areas.
fn outside_user_storage() -> UserError {
    uerr(OUTSIDE_STORAGE, "Use the Shell tab for system files.", "")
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

/// What a [`FileOpRequest`] does on the device, once its names and paths
/// were checked.
#[derive(Debug)]
pub(crate) struct OpPlan {
    /// The device change.
    pub(crate) op: FsOp,
    /// The item it changes (its access decides `run-as`).
    pub(crate) at: String,
    /// The notice when it worked.
    pub(crate) summary: String,
    /// The verb of a failure's title ("Couldn't <verb> <name>").
    pub(crate) verb: &'static str,
}

/// Checks `req`'s path and names and says what it does; nothing is sent.
pub(crate) fn op_plan(req: FileOpRequest) -> Result<OpPlan, UserError> {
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
        FileOpRequest::NewFile { parent, name } => {
            validate_remote_path(&parent).map_err(|_| bad_path())?;
            if !valid_entry_name(&name) {
                return Err(bad_name());
            }
            let path = join(&parent, &name);
            let summary = format!("Created the file {}", name_for_text(&path));
            (
                FsOp::NewFile(path.clone()),
                path,
                summary,
                "create the file",
            )
        }
    };
    Ok(OpPlan {
        op,
        at,
        summary,
        verb,
    })
}

/// Deletes, renames or creates one item. Names and paths are checked before
/// anything is sent; the device sees each of them as one argument.
pub(crate) async fn file_op(
    core: &SharedCore,
    id: &str,
    req: FileOpRequest,
) -> Result<Vec<ToolUpdate>, UserError> {
    // Checked before the device is looked up.
    op_plan(req.clone())?;
    let t = target(core, id).await?;
    file_op_on(&t, req).await
}

/// [`file_op`] on the device `t`.
pub(crate) async fn file_op_on(
    t: &Target,
    req: FileOpRequest,
) -> Result<Vec<ToolUpdate>, UserError> {
    let parent = req.parent();
    let OpPlan {
        op,
        at,
        summary,
        verb,
    } = op_plan(req)?;
    if let Some(why) = DataAccess::change_refusal(t, &at) {
        return Err(uerr(
            format!("Couldn't {verb} {}", name_for_text(&at)),
            why,
            "",
        ));
    }
    let prefix = DataAccess::for_change(t, &at).prefix();
    match t.adb.fs_op(&t.serial, &prefix, op).await {
        Ok(()) => Ok(vec![ToolUpdate::FileOpDone { parent, summary }]),
        Err(AdbError::ProtectedPath) => Err(outside_user_storage()),
        Err(AdbError::SharedStorageAsRoot) => Err(uerr(
            format!("Couldn't {verb} {}", name_for_text(&at)),
            SHARED_AS_ROOT,
            "",
        )),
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

/// The most items one Paste (or its plan) takes.
pub const MAX_PASTE_ITEMS: usize = 1000;

/// Shown when the items and the destination are reached differently.
const TWO_APPS: &str = "Copying between two apps' folders needs root";
/// Shown on a Research device when a paste crosses between shared storage
/// (changed only as the shell user) and a place changed as root: one paste
/// runs as one user.
pub(crate) const SHARED_STORAGE_SPLIT: &str = "On a Research device, shared storage is changed only as the shell user and other folders as root, so Paste can't cross between them. Download the items and Upload them instead.";

/// Why a paste is refused before the device is asked (see
/// [`paste_precheck`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasteRefusal {
    Empty,
    TooMany,
    /// A touched path is outside the user areas.
    Outside,
    /// A touched path is in `/data/media/<n>` on a Research device.
    MediaBacking,
    /// Shared storage against a place changed as root (Research).
    SharedSplit,
    /// Two apps' private folders, or an app's and another place.
    TwoApps,
}

impl PasteRefusal {
    /// The plan's refusal text.
    fn text(self) -> String {
        match self {
            PasteRefusal::Empty => "Nothing to paste".to_owned(),
            PasteRefusal::TooMany => format!("Paste at most {MAX_PASTE_ITEMS} items at a time"),
            PasteRefusal::Outside => OUTSIDE_STORAGE.to_owned(),
            PasteRefusal::MediaBacking => MEDIA_BACKING.to_owned(),
            PasteRefusal::SharedSplit => SHARED_STORAGE_SPLIT.to_owned(),
            PasteRefusal::TwoApps => TWO_APPS.to_owned(),
        }
    }

    /// The paste's error.
    fn error(self) -> UserError {
        match self {
            PasteRefusal::Outside => outside_user_storage(),
            other => uerr("Couldn't paste", other.text(), ""),
        }
    }
}

/// Why `error` of a paste's checks means "can't paste", in plain words; `None`
/// when it is a real failure to report as one.
fn paste_refusal(error: &AdbError) -> Option<String> {
    let capital = |s: &str| {
        let mut c = s.chars();
        c.next()
            .map(|f| f.to_uppercase().chain(c).collect())
            .unwrap_or_default()
    };
    match error {
        AdbError::ProtectedPath => Some("That folder is outside app and user storage".into()),
        AdbError::SharedStorageAsRoot => Some(SHARED_AS_ROOT.into()),
        AdbError::InvalidName => Some("An item has a name that can't be used".into()),
        AdbError::InvalidPath => Some("That isn't a device path".into()),
        AdbError::DeviceRefused { reason } if reason.contains("Paste into another folder") => {
            Some("Paste into another folder".into())
        }
        AdbError::DeviceRefused { reason } if reason.contains("pasted into itself") => {
            Some("You can't paste a folder into itself".into())
        }
        AdbError::DeviceRefused { reason } if reason.contains("same name") => Some(capital(reason)),
        _ => None,
    }
}

/// The refusal for a paste that doesn't depend on the device, if any: no
/// items, too many, or items changed as another user than `dest` (one
/// paste runs as one user: `PASTE_SCRIPT` with one access for both sides).
/// On a Research device that is shared storage (the shell user) against
/// any place changed as root: refused rather than run as root on either
/// side.
fn paste_precheck(t: &Target, items: &[String], dest: &str) -> Option<PasteRefusal> {
    if items.is_empty() {
        return Some(PasteRefusal::Empty);
    }
    if items.len() > MAX_PASTE_ITEMS {
        return Some(PasteRefusal::TooMany);
    }
    // Fail closed: every path the paste touches is checked here, before
    // anything runs (never a partial paste of the items before a bad one):
    // each item and the name it gets in `dest` (the destination folder may
    // be an area root such as `/data/local/tmp`; what is made in it may not
    // be one, nor outside the areas).
    let touched: Vec<String> = items
        .iter()
        .flat_map(|i| {
            let name = i.trim_end_matches('/').rsplit('/').next().unwrap_or("");
            [i.clone(), join(dest, name)]
        })
        .collect();
    if touched.iter().any(|p| aemu_adb::protected_path(p)) {
        return Some(PasteRefusal::Outside);
    }
    if touched
        .iter()
        .any(|p| DataAccess::change_refusal(t, p).is_some())
    {
        return Some(PasteRefusal::MediaBacking);
    }
    // One paste runs as one user: the destination's, which every touched
    // path must need too.
    let want = DataAccess::for_change(t, dest);
    let split = touched
        .iter()
        .map(|p| DataAccess::for_change(t, p))
        .find(|a| *a != want)?;
    let shell_user = [&want, &split].contains(&&DataAccess::ShellUser);
    Some(if shell_user {
        PasteRefusal::SharedSplit
    } else {
        PasteRefusal::TwoApps
    })
}

/// The refusal of a paste whose check the device couldn't answer.
pub const PASTE_CHECK_FAILED: &str = "Couldn't check the folder. Try again in a moment.";

/// Answers `PastePlan`: the names that already exist in `dest`, or why the
/// paste can't be done. Nothing is changed. Every failure, the check's
/// own included, comes back on the plan as its refusal (never as a generic
/// `Failed`, which carries no request and would be anyone's).
pub(crate) async fn paste_plan(
    core: &SharedCore,
    id: &str,
    items: Vec<String>,
    dest: String,
    mode: PasteMode,
) -> Result<ToolUpdate, UserError> {
    let plan = |existing: Vec<String>, refusal: Option<String>| ToolUpdate::PastePlan {
        dest: dest.clone(),
        mode,
        items: items.clone(),
        existing,
        refusal,
    };
    let t = match target(core, id).await {
        Ok(t) => t,
        Err(e) => return Ok(plan(Vec::new(), Some(e.title))),
    };
    Ok(paste_plan_on(&t, items, dest, mode).await)
}

/// [`paste_plan`] on the device `t`.
pub(crate) async fn paste_plan_on(
    t: &Target,
    items: Vec<String>,
    dest: String,
    mode: PasteMode,
) -> ToolUpdate {
    let plan = |existing: Vec<String>, refusal: Option<String>| ToolUpdate::PastePlan {
        dest: dest.clone(),
        mode,
        items: items.clone(),
        existing,
        refusal,
    };
    if let Some(refusal) = paste_precheck(t, &items, &dest) {
        return plan(Vec::new(), Some(refusal.text()));
    }
    let prefix = DataAccess::for_change(t, &dest).prefix();
    match t
        .adb
        .paste_conflicts(&t.serial, &prefix, &items, &dest)
        .await
    {
        Ok(existing) => plan(existing, None),
        Err(e) => match paste_refusal(&e) {
            Some(reason) => plan(Vec::new(), Some(reason)),
            None => plan(Vec::new(), Some(PASTE_CHECK_FAILED.to_owned())),
        },
    }
}

/// Copies or moves `items` into `dest`, one at a time, stopping at the first
/// failure. Answers a `FileOpDone` for `dest` (and, on a move, for each
/// folder the items left) when anything was done, then the failure.
pub(crate) async fn paste(
    core: &SharedCore,
    id: &str,
    items: Vec<String>,
    dest: String,
    mode: PasteMode,
    replace: Vec<String>,
) -> Result<Vec<ToolUpdate>, UserError> {
    let t = target(core, id).await?;
    paste_on(&t, items, dest, mode, replace).await
}

/// [`paste`] on the device `t`.
pub(crate) async fn paste_on(
    t: &Target,
    items: Vec<String>,
    dest: String,
    mode: PasteMode,
    replace: Vec<String>,
) -> Result<Vec<ToolUpdate>, UserError> {
    if let Some(refusal) = paste_precheck(t, &items, &dest) {
        return Err(refusal.error());
    }
    let prefix = DataAccess::for_change(t, &dest).prefix();
    let total = items.len();
    let (done, failure) = match t
        .adb
        .paste_items(&t.serial, &prefix, &items, &dest, mode, &replace)
        .await
    {
        Ok(n) => (n, None),
        Err(stop) => (stop.done, Some(stop)),
    };
    let mut out = Vec::new();
    if done > 0 {
        let noun = if done == 1 { "item" } else { "items" };
        let verb = match mode {
            PasteMode::Copy => "Copied",
            PasteMode::Move => "Moved",
        };
        out.push(ToolUpdate::FileOpDone {
            parent: dest.clone(),
            summary: format!("{verb} {done} {noun} to {}", name_for_text(&dest)),
        });
        if mode == PasteMode::Move {
            let mut seen: Vec<String> = Vec::new();
            for item in items.iter().take(done) {
                let from = parent_of(item);
                if !same_place(&from, &dest) && !seen.contains(&from) {
                    seen.push(from.clone());
                    out.push(ToolUpdate::FileOpDone {
                        parent: from,
                        summary: format!("Moved items out of {}", name_for_text(item)),
                    });
                }
            }
        }
    }
    let Some(stop) = failure else {
        return Ok(out);
    };
    let error = match (&stop.item, &stop.error) {
        (None, AdbError::ProtectedPath) => outside_user_storage(),
        (None, e) => match paste_refusal(e) {
            Some(reason) => uerr("Couldn't paste", reason, ""),
            None => uerr("Couldn't paste", "Try again in a moment.", e.to_string()),
        },
        (Some(item), e) => {
            let details = match e {
                AdbError::DeviceRefused { reason } => reason.clone(),
                other => other.to_string(),
            };
            let why = match e {
                AdbError::SharedStorageAsRoot => format!(" {SHARED_AS_ROOT}"),
                _ => String::new(),
            };
            uerr(
                format!("Couldn't paste {}", name_for_text(item)),
                format!(
                    "{} of {total} items were pasted; the rest were not.{why}",
                    stop.done
                ),
                details,
            )
        }
    };
    if out.is_empty() {
        return Err(error);
    }
    out.push(ToolUpdate::Failed(error));
    Ok(out)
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
    let path = pull_private(&t, remote, &exports, &untar::host_file_name(last)).await?;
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

/// Pulls a folder into the exports folder (see [`pull_folder_to`]).
pub(crate) async fn pull_folder(
    core: &SharedCore,
    id: &str,
    remote: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let exports = ensure_exports(core)?;
    let cancel = super::cancel_signal();
    Ok(
        match pull_folder_to(&t, remote, &exports, &cancel, candidate).await? {
            None => vec![],
            Some((path, notes)) => {
                let mut out = vec![ToolUpdate::Saved {
                    what: "Folder".into(),
                    path,
                }];
                out.extend(notes);
                out
            }
        },
    )
}

/// Pulls a folder as `tar` output through the capped exec-out path into a
/// private temporary folder (inside `dest`), extracts it with our own code
/// (see `untar`) and publishes the result in `dest` under a name nobody
/// holds. Links and unsafe names are skipped and reported. The stream is
/// hostile input; adb's `exec-out` carries no exit status and none is read:
/// an unreadable folder shows as an empty or unreadable archive.
///
/// `None` when `cancel` was set (nothing is left behind); else the saved path
/// and the notes to tell the user.
pub(crate) async fn pull_folder_to(
    t: &Target,
    remote: &str,
    dest: &Path,
    cancel: &std::sync::Arc<super::Cancel>,
    numbered: fn(&str, u32) -> String,
) -> Result<Option<(PathBuf, Vec<ToolUpdate>)>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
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
    let tmp = new_private_dir(dest, PULL_TEMP).map_err(|e| save_error(&e))?;
    let cleanup = RemoveOnDrop::new(&tmp);
    let archive = tmp.join("folder.tar");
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
        () = cancel.cancelled() => return Ok(None),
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
        Err(UntarError::Cancelled) => return Ok(None),
        r => r.map_err(|e| untar_error(&e))?,
    };
    if cancel.is_cancelled() {
        return Ok(None);
    }
    let _ = &mut cleanup;
    let path =
        publish_named(&item, dest, &safe_file_name(name), numbered).map_err(|e| save_error(&e))?;
    let mut notes = vec![];
    if extracted.stopped_early {
        notes.push(ToolUpdate::Done(format!(
            "The copy stopped early; {} files were saved",
            extracted.files
        )));
    }
    let (links, names) = (extracted.links_skipped, extracted.names_skipped);
    if links + names > 0 {
        notes.push(ToolUpdate::Done(format!(
            "{links} links skipped, {names} items skipped for unsafe or duplicate names"
        )));
    }
    Ok(Some((path, notes)))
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

/// What `Download` needs from the folder the user chose: a plain existing
/// folder, never a link (so nothing is written through one).
fn plain_folder(dir: &Path) -> Result<(), UserError> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(m) if m.file_type().is_symlink() => Err(uerr(
            "Choose a different folder",
            "That folder is a link. Choose the folder itself.",
            dir.display().to_string(),
        )),
        Ok(_) => Err(uerr(
            "Choose a folder",
            "That place is not a folder.",
            dir.display().to_string(),
        )),
        Err(e) => Err(uerr(
            "Couldn't find that folder",
            "Choose a folder that exists on this computer.",
            format!("{}: {e}", dir.display()),
        )),
    }
}

/// `Download`: copies each item to the place the user chose. Names are never
/// overwritten (a taken name gets ` (2)`, ` (3)`, ...); an item that fails is
/// reported and the rest go on; a cancel removes what was being written and
/// keeps the items that were already saved. Files are one marked `cat`
/// stream (adb's `exec-out` carries no exit status), folders go through
/// [`pull_folder_to`].
pub(crate) async fn download(
    core: &SharedCore,
    id: &str,
    items: &[super::DownloadItem],
    dest: &super::DownloadDest,
) -> Result<Vec<ToolUpdate>, UserError> {
    if items.is_empty() {
        return Err(uerr(
            "Nothing to download",
            "Choose at least one file or folder.",
            "",
        ));
    }
    for i in items {
        validate_remote_path(&i.path).map_err(|_| bad_path())?;
    }
    let (dir, chosen) = match dest {
        super::DownloadDest::Folder(d) => (d.clone(), None),
        super::DownloadDest::File(p) => {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned());
            let (Some(parent), Some(name)) = (p.parent(), name) else {
                return Err(uerr(
                    "Choose a file name",
                    "The name to save the file under is missing.",
                    p.display().to_string(),
                ));
            };
            if items.len() != 1 || items.iter().any(|i| i.folder) {
                return Err(uerr(
                    "Choose a folder",
                    "A name can only be chosen for one file.",
                    "",
                ));
            }
            if name.chars().any(char::is_control) {
                return Err(uerr(
                    "Choose a different name",
                    "A file name can't hold control characters.",
                    "",
                ));
            }
            (parent.to_path_buf(), Some(name))
        }
    };
    plain_folder(&dir)?;
    let t = target(core, id).await?;
    let cancel = super::cancel_signal();
    let mut out = vec![];
    let mut saved = 0usize;
    for i in items {
        let last = i
            .path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        let shown = untar::host_file_name(last);
        let step = async {
            if i.folder {
                Ok(pull_folder_to(&t, &i.path, &dir, &cancel, candidate_spaced)
                    .await?
                    .map(|(path, notes)| (path, "Folder", notes)))
            } else {
                let name = chosen.clone().unwrap_or_else(|| shown.clone());
                let path = pull_private_named(
                    &t,
                    &i.path,
                    &dir,
                    &name,
                    TransferLimits::DEFAULT,
                    &|e| pull_error("the file", e),
                    candidate_spaced,
                )
                .await?;
                Ok::<_, UserError>(Some((path, "File", vec![])))
            }
        };
        let result = tokio::select! {
            r = step => r,
            // The dropped future removes its temporary folder.
            () = cancel.cancelled() => return Ok(out),
        };
        match result {
            Ok(Some((path, what, notes))) => {
                saved += 1;
                out.push(ToolUpdate::Saved {
                    what: what.into(),
                    path,
                });
                out.extend(notes);
            }
            Ok(None) => return Ok(out),
            Err(e) => out.push(ToolUpdate::Failed(UserError {
                title: format!("Couldn't download {shown}"),
                ..e
            })),
        }
    }
    if saved > 0 {
        let noun = if saved == 1 { "item" } else { "items" };
        out.push(ToolUpdate::Done(format!(
            "Downloaded {saved} {noun} to {}",
            dir.display()
        )));
    }
    Ok(out)
}

/// Hands the staging folder `$1` (root's, in `/data/local/tmp`) to the
/// shell user so it can read the pushed copy: `chown -hR` (a link is
/// changed itself, never what it points to), then touches the folder.
/// Prints the marker `$2`.
const UPLOAD_HANDOVER_SCRIPT: &str =
    r#"chown -hR 2000:2000 -- "$1" && touch -c -- "$1" && printf %s "$2""#;

/// The most names an upload tries for one item: `name`, `name (2).ext`, ...
/// up to `name (99).ext`; past that the item is refused.
pub(crate) const UPLOAD_MAX_NAMES: u32 = 99;

/// The device script that claims the first free name for an upload into
/// the folder `$1` (`""` for `/`): `$2` is the name, `$3` and `$4` the parts
/// around the number (see [`upload_parts`]), `$5` `f` for a file or `d` for a
/// folder, `$6` the marker, `$7` the most names to try. It enters the folder
/// with `cd -P` and works only on `./<name>` there: the folder must be in a
/// user area (else `<marker>:outside`) and, run as root, not in shared
/// storage (`<marker>:shared`; see `aemu_adb::root_shared_fn`). A name is
/// taken when `[ -e ]` or `[ -L ]` says so; the free one is claimed at once,
/// a file as an empty file made under `set -C` (`O_EXCL`), a folder by
/// `mkdir` (under `umask 077`: a claimed folder is owner-only, so no app
/// can put anything in it), so nothing that appears meanwhile is ever
/// replaced, and the
/// claim's inode number (`ls -di`) is answered as its id, which the move
/// into place checks ([`UPLOAD_PLACE_SCRIPT`]). The answer is in-band,
/// `<marker>:<n>:<id>` for the `n`th name, `<marker>:full`, `:gone` (the
/// folder can't be entered), `:outside` or `:shared`: the script always exits
/// 0.
const UPLOAD_NAME_SCRIPT: &str = concat!(
    aemu_adb::root_shared_fn!(),
    r#"umask 077; aemu_upload() { cd -P -- "${1:-/}" 2>/dev/null || { printf '%s:gone' "$6"; return; }; r=$(pwd -P) || { printf '%s:gone' "$6"; return; }; case "$r/$2" in "#,
    aemu_adb::user_areas!(),
    r#") ;; *) printf '%s:outside' "$6"; return;; esac; if aemu_rs "$r/$2"; then printf '%s:shared' "$6"; return; fi; i=1; while [ "$i" -le "$7" ]; do if [ "$i" -eq 1 ]; then n=$2; else n="$3 ($i)$4"; fi; if [ ! -e "./$n" ] && [ ! -L "./$n" ]; then if [ "$5" = d ]; then mkdir -- "./$n" 2>/dev/null; else (set -C; : > "./$n") 2>/dev/null; fi && { printf '%s:%s:' "$6" "$i"; ls -di -- "./$n" | { read -r a b; printf %s "$a"; }; return; }; fi; i=$((i + 1)); done; printf '%s:full' "$6"; }; aemu_upload "$@""#
);

/// Moves an upload's staged copy `$3` into its claimed name `$2` in the
/// folder `$1`, in ONE run as the upload's user (fix round 2: the claim and
/// the write used to reach the folder by name in separate steps, so a folder
/// swapped for a link in between redirected root's `adb push`). `$4` is `f`
/// or `d`, `$5` the claim's id, `$6` the marker. It enters the folder with
/// `cd -P`, checks the resolved path again (a user area, and root never in
/// shared storage), and acts only on `./<name>` when that is still the
/// claim (no link, the same inode, an empty file or a folder):
/// - a file is written to a new `./.aemu-upload-<marker>` under `set -C`,
///   then the empty claim is removed and the copy hard-linked to the name
///   (`ln` never follows a link and never replaces anything; where hard
///   links don't work, `mv -n` after a check, and `rename` never writes
///   through a link either), so Upload still never overwrites;
/// - a folder is entered (`cd -P`, the real path checked) and must still be
///   the claim (its inode) and empty; run as root it must also be owner-only
///   (0700) and owned by root (fix round 3: so no app can have planted a
///   link inside for root's `cp` to follow), else nothing is copied. The
///   staged items are copied in (`cp -R`, dot files too), then the folder
///   gets the mode a new folder gets under adbd's umask, as before.
///
/// The marker comes only when it worked; a refusal prints
/// `aemu-place:<code>` ([`PlaceFailure`]).
const UPLOAD_PLACE_SCRIPT: &str = concat!(
    aemu_adb::root_shared_fn!(),
    r#"no() { printf 'aemu-place:%s' "$1"; exit 1; }
o=$(umask) || no 69
umask 022
case "$2" in ""|*/*|.|..) no 64;; esac
cd -P -- "${1:-/}" 2>/dev/null || no 66
d=$(pwd -P) || no 66
case "$d/$2" in
  "#,
    aemu_adb::user_areas!(),
    r#") ;;
  *) no 67;;
esac
aemu_rs "$d/$2" && no 73
[ ! -L "./$2" ] || no 69
i=$(ls -di -- "./$2" 2>/dev/null | { read -r a b; printf %s "$a"; })
[ -n "$i" ] && [ "$i" = "$5" ] || no 69
if [ "$4" = d ]; then
  [ -d "./$2" ] || no 69
  cd -P -- "./$2" 2>/dev/null || no 69
  [ "$(pwd -P)" = "${d%/}/$2" ] || no 69
  i=$(ls -di . 2>/dev/null | { read -r a b; printf %s "$a"; })
  [ -n "$i" ] && [ "$i" = "$5" ] || no 69
  [ -z "$(ls -A . 2>/dev/null)" ] || no 69
  w=$(id -u) || no 69
  if [ "$w" = 0 ]; then
    m=$(ls -ldn . 2>/dev/null | { read -r p l u r; printf '%s %s' "$p" "$u"; })
    case "$m" in "drwx------ $w"|"drwx------"?" $w") ;; *) no 69;; esac
  fi
  cp -R -- "$3/." . || no 72
  chmod "$(printf %o $(( 8#777 & ~8#$o )))" . || no 72
else
  [ -f "./$2" ] && [ ! -s "./$2" ] || no 69
  t=".aemu-upload-$6"
  (set -C; cat < "$3" > "./$t") 2>/dev/null || { rm -f -- "./$t"; no 72; }
  rm -f -- "./$2" || { rm -f -- "./$t"; no 72; }
  if ! ln -- "./$t" "./$2" 2>/dev/null; then
    if [ -e "./$2" ] || [ -L "./$2" ]; then rm -f -- "./$t"; no 68; fi
    mv -n -- "./$t" "./$2" || { rm -f -- "./$t"; no 72; }
    [ -e "./$t" ] && { rm -f -- "./$t"; no 68; }
  fi
  rm -f -- "./$t"
fi
printf %s "$6""#
);

/// Removes what a failed or cancelled upload made in the folder `$1`: the
/// temporary copy `./.aemu-upload-$4` (when `$4` is given) and the claim
/// `./$2` when it is still the claim (no link, inode `$3`): an empty folder
/// by `rmdir`, a file by `rm -f`. Run as the upload's user, in the folder
/// entered with `cd -P`; a completed upload (a new inode) is never removed.
/// Prints the marker `$5`.
const UPLOAD_UNDO_SCRIPT: &str = r#"case "$2" in ""|*/*|.|..) exit 64;; esac
cd -P -- "${1:-/}" 2>/dev/null || exit 66
[ -n "$4" ] && rm -f -- "./.aemu-upload-$4"
if [ ! -L "./$2" ] && [ "$(ls -di -- "./$2" 2>/dev/null | { read -r a b; printf %s "$a"; })" = "$3" ]; then
  if [ -d "./$2" ]; then rmdir -- "./$2" 2>/dev/null; elif [ -f "./$2" ]; then rm -f -- "./$2"; fi
fi
printf %s "$5""#;

/// Why the move into place refused (its `aemu-place:<code>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceFailure {
    /// 64, 66: the name or folder can't be used.
    Folder,
    /// 67: the folder now leads out of the user areas.
    Outside,
    /// 73: root would write in shared storage.
    Shared,
    /// 69: the folder or the claim changed meanwhile.
    Changed,
    /// 68: the name was taken meanwhile.
    Taken,
    /// 72: the copy failed.
    Copy,
}

impl PlaceFailure {
    fn text(self) -> &'static str {
        match self {
            PlaceFailure::Folder => "Check that the folder exists and can be written to.",
            PlaceFailure::Outside => UPLOAD_OUTSIDE,
            PlaceFailure::Shared => SHARED_AS_ROOT,
            PlaceFailure::Changed => {
                "The folder or the new item changed on the device while it was uploading, so nothing was written. Try again."
            }
            PlaceFailure::Taken => {
                "Something with that name appeared while uploading, and Upload never replaces anything. Try again."
            }
            PlaceFailure::Copy => "The copy into place failed. Check the free space on the device.",
        }
    }
}

/// The refusal in the move into place's output, if there is one.
fn read_place_failure(out: &str) -> Option<PlaceFailure> {
    let (_, code) = out.rsplit_once("aemu-place:")?;
    Some(match code.trim() {
        "64" | "66" => PlaceFailure::Folder,
        "67" => PlaceFailure::Outside,
        "73" => PlaceFailure::Shared,
        "69" => PlaceFailure::Changed,
        "68" => PlaceFailure::Taken,
        "72" => PlaceFailure::Copy,
        _ => return None,
    })
}

/// The arguments of [`UPLOAD_PLACE_SCRIPT`].
fn upload_place_args<'a>(
    dir: &'a str,
    name: &'a str,
    staged: &'a str,
    folder: bool,
    id: &'a str,
    marker: &'a str,
) -> Vec<&'a str> {
    let kind = if folder { "d" } else { "f" };
    vec![
        "sh",
        "-c",
        UPLOAD_PLACE_SCRIPT,
        "sh",
        dir,
        name,
        staged,
        kind,
        id,
        marker,
    ]
}

/// The script of [`upload_name_args`] (for tests that run it).
#[cfg(test)]
fn upload_name_script() -> &'static str {
    UPLOAD_NAME_SCRIPT
}

/// What the name script answered.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UploadChoice {
    /// The `n`th name was free and is claimed; the claim's id (its inode
    /// number, digits only).
    Name(u32, String),
    /// Every name up to [`UPLOAD_MAX_NAMES`] is taken.
    Full,
    /// The folder can't be entered.
    Gone,
    /// The folder leads out of the user areas: nothing claimed.
    Outside,
    /// Root would have written into shared storage: nothing claimed.
    Shared,
}

/// The two parts of `name` around an upload's number, so that the script's
/// `<stem> (<n>)<ext>` is [`candidate_spaced`]`(name, n)` for `n >= 2`.
fn upload_parts(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => (stem, &name[stem.len()..]),
        _ => (name, ""),
    }
}

/// The arguments of [`UPLOAD_NAME_SCRIPT`] (`dir` without its trailing `/`).
fn upload_name_args<'a>(
    dir: &'a str,
    name: &'a str,
    folder: bool,
    marker: &'a str,
    most: &'a str,
) -> Vec<&'a str> {
    let (stem, ext) = upload_parts(name);
    let kind = if folder { "d" } else { "f" };
    vec![
        "sh",
        "-c",
        UPLOAD_NAME_SCRIPT,
        "sh",
        dir,
        name,
        stem,
        ext,
        kind,
        marker,
        most,
    ]
}

/// Which of an upload's names the script picked, or why none. Anything else
/// (no marker, a number out of range, an id that isn't a number) is `Err`:
/// the device didn't run the script.
fn read_upload_choice(out: &str, marker: &str) -> Result<UploadChoice, ()> {
    let tail = out
        .rsplit_once(&format!("{marker}:"))
        .map(|(_, t)| t.trim())
        .ok_or(())?;
    match tail {
        "full" => return Ok(UploadChoice::Full),
        "gone" => return Ok(UploadChoice::Gone),
        "outside" => return Ok(UploadChoice::Outside),
        "shared" => return Ok(UploadChoice::Shared),
        _ => {}
    }
    let (n, id) = tail.split_once(':').ok_or(())?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    match n.parse::<u32>() {
        Ok(n) if (1..=UPLOAD_MAX_NAMES).contains(&n) && digits(id) => {
            Ok(UploadChoice::Name(n, id.to_owned()))
        }
        _ => Err(()),
    }
}

/// An upload's claimed name and the claim's id (see [`UPLOAD_NAME_SCRIPT`]).
struct Claim {
    name: String,
    id: String,
}

/// The first free name for `name` in `dir` on the device (see
/// [`UPLOAD_NAME_SCRIPT`]), claimed for this upload (an empty file or a new
/// folder) as `user` (see [`upload_user`]).
async fn upload_name(
    t: &Target,
    user: &DataAccess,
    dir: &str,
    name: &str,
    folder: bool,
) -> Result<Claim, UserError> {
    let marker = fresh_marker();
    let most = UPLOAD_MAX_NAMES.to_string();
    let argv = user.wrap(&upload_name_args(dir, name, folder, &marker, &most));
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let failed = |details: String| {
        uerr(
            format!("Couldn't upload {name}"),
            "Check that the folder exists and can be written to.",
            details,
        )
    };
    let out = t
        .adb
        .shell(&t.serial, &args)
        .await
        .map_err(|e| failed(e.to_string()))?;
    match read_upload_choice(&out, &marker) {
        Ok(UploadChoice::Name(n, id)) => Ok(Claim {
            name: candidate_spaced(name, n),
            id,
        }),
        Ok(UploadChoice::Shared) => {
            Err(uerr(format!("Couldn't upload {name}"), SHARED_AS_ROOT, ""))
        }
        Ok(UploadChoice::Outside) => {
            Err(uerr(format!("Couldn't upload {name}"), UPLOAD_OUTSIDE, ""))
        }
        Ok(UploadChoice::Gone) => Err(failed(String::new())),
        Ok(UploadChoice::Full) => Err(uerr(
            format!("Couldn't upload {name}"),
            format!(
                "Every name from {name} to {} is taken in that folder, and Upload never replaces anything. Rename or remove one and try again.",
                candidate_spaced(name, UPLOAD_MAX_NAMES)
            ),
            "",
        )),
        Err(()) => Err(failed(aemu_adb::sanitize_line(&out, false))),
    }
}

/// Uploads `local` into `remote_dir`. Nothing on the device is ever
/// replaced: each item goes to its first free name (`name`, `name (2).ext`,
/// ... up to [`UPLOAD_MAX_NAMES`]), picked on the device just before it is
/// pushed. A cancel or a failed push removes only the file this upload made.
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
    let mut names = Vec::with_capacity(local.len());
    for p in local {
        match p.file_name().map(|n| n.to_string_lossy().into_owned()) {
            Some(n) if valid_entry_name(&n) => names.push(n),
            _ => {
                return Err(uerr(
                    "Couldn't upload that item",
                    "Its name can't be used on the device. Rename it on this computer first.",
                    "",
                ));
            }
        }
    }
    let t = target(core, id).await?;
    push_on(&t, local, &names, remote_dir).await
}

/// The uploads of [`push`] on the device `t`: `names` are the items'
/// checked names.
async fn push_on(
    t: &Target,
    local: &[PathBuf],
    names: &[String],
    remote_dir: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    let dir = remote_dir.trim_end_matches('/');
    let cancel = super::cancel_signal();
    let mut uploaded = Vec::with_capacity(local.len());
    for (p, name) in local.iter().zip(names) {
        let folder = p.is_dir();
        let target = format!("{dir}/{name}");
        let refused = |why: &str| uerr(format!("Couldn't upload {name}"), why, "");
        if let Some(why) = DataAccess::change_refusal(t, &target) {
            return Err(refused(why));
        }
        if aemu_adb::protected_path(&target) {
            return Err(refused(UPLOAD_OUTSIDE));
        }
        let mode = upload_user(t, &target);
        let user = mode.access();
        // Not raced with a cancel: the claim must be known before anything
        // is removed.
        let claim = upload_name(t, &user, dir, name, folder).await?;
        let remote = format!("{dir}/{}", claim.name);
        let fail = |details: String, next: &str| {
            uerr(format!("Couldn't upload {name}"), next.to_owned(), details)
        };
        if cancel.is_cancelled() {
            return Ok(vec![
                cancelled_upload(t, &user, dir, &claim, folder, "").await,
            ]);
        }
        if validate_remote_path(&remote).is_err() {
            let _ = undo_upload(t, &user, dir, &claim, "").await;
            return Err(fail(String::new(), "That path is too long for the device."));
        }
        let place = fresh_marker();
        let copying = upload_through_staging(t, mode, p, dir, &claim, folder, &place);
        let done = tokio::select! {
            r = copying => r,
            // The adb child dies with the dropped future (the staging
            // folder's guard removes it); what this upload made in the
            // folder is removed while it is still this upload's own.
            () = cancel.cancelled() => {
                return Ok(vec![
                    cancelled_upload(t, &user, dir, &claim, folder, &place).await,
                ]);
            }
        };
        if let Err(e) = done {
            let _ = undo_upload(t, &user, dir, &claim, &place).await;
            return Err(fail(e.details, &e.next));
        }
        uploaded.push(claim.name);
    }
    let mut out = vec![ToolUpdate::Done(uploaded_notice(&uploaded, remote_dir))];
    out.push(match list_files(t, remote_dir).await {
        Ok(u) => u,
        Err(e) => ToolUpdate::Failed(e),
    });
    Ok(out)
}

/// How many names an upload's notice lists before "and N more".
const UPLOAD_NAMES_SHOWN: usize = 5;

/// "Uploaded <name> to <dir>", or for several items their count and names,
/// each as it is on the device.
fn uploaded_notice(names: &[String], remote_dir: &str) -> String {
    if let [one] = names {
        return format!("Uploaded {one} to {remote_dir}");
    }
    let mut list = names
        .iter()
        .take(UPLOAD_NAMES_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > UPLOAD_NAMES_SHOWN {
        list.push_str(&format!(" and {} more", names.len() - UPLOAD_NAMES_SHOWN));
    }
    format!("Uploaded {} items to {remote_dir}: {list}", names.len())
}

/// The next step of an upload into a folder outside the user areas.
const UPLOAD_OUTSIDE: &str =
    "That folder is outside app and user storage. Use the Shell tab for system files.";

/// Removes what this upload made in `dir` ([`UPLOAD_UNDO_SCRIPT`]: the
/// temporary copy of the move `place` and the claim, while it is still the
/// claim), as `user`.
async fn undo_upload(
    t: &Target,
    user: &DataAccess,
    dir: &str,
    claim: &Claim,
    place: &str,
) -> Result<(), String> {
    use super::save::{SMALL_OUTPUT_CAP, SMALL_TIMEOUT, Step};
    let marker = fresh_marker();
    let words = [
        "sh",
        "-c",
        UPLOAD_UNDO_SCRIPT,
        "sh",
        dir,
        claim.name.as_str(),
        claim.id.as_str(),
        place,
        marker.as_str(),
    ];
    match super::save::step(t, user, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(_) => Ok(()),
        other => Err(super::save::step_error(other)),
    }
}

/// Who an upload runs as on the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UploadUser {
    /// adbd itself, with no prefix (root on a Research device, the shell
    /// user on a Play Store one), as before.
    Adbd,
    /// The shell user behind `su 2000` and its uid guard: shared storage on
    /// a Research device, where adbd runs as root.
    ShellUser,
}

impl UploadUser {
    /// The device commands' access: `Root` stands for "no prefix" there.
    fn access(self) -> DataAccess {
        match self {
            UploadUser::Adbd => DataAccess::Root,
            UploadUser::ShellUser => DataAccess::ShellUser,
        }
    }
}

/// Who an upload to `path` runs as ([`DataAccess::for_change`]).
fn upload_user(t: &Target, path: &str) -> UploadUser {
    match DataAccess::for_change(t, path) {
        DataAccess::ShellUser => UploadUser::ShellUser,
        _ => UploadUser::Adbd,
    }
}

/// The name of an upload's staging folder in `/data/local/tmp`, before its
/// 16 hex digits: not a save's `aemu-edit-`, so the save sweeps' hour rule
/// never takes it (the device-up sweep gives it a day, see
/// `save::SWEEP_SCRIPT`): it is touched only at its handover, and a push may
/// run long.
pub(crate) const UPLOAD_STAGING_PREFIX: &str = "aemu-upload-";

/// The longest the shell user's copy into place of `bytes` may take: 10
/// minutes, plus a second per MiB (FUSE writes are far faster), at most 12
/// hours (below the device-up sweep's day for an upload's staging folder).
fn upload_copy_limit(bytes: u64) -> Duration {
    const BASE: u64 = 600;
    const MOST: u64 = 12 * 3600;
    Duration::from_secs(BASE.saturating_add(bytes / (1024 * 1024)).min(MOST))
}

/// The bytes of the local file or folder `p` (links not followed; what
/// can't be read counts as nothing).
fn local_size(p: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if !meta.is_dir() {
        return if meta.is_file() { meta.len() } else { 0 };
    }
    let mut total = 0u64;
    let mut stack = vec![p.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(t) if t.is_file() => {
                    total = total.saturating_add(e.metadata().map_or(0, |m| m.len()));
                }
                _ => {}
            }
        }
    }
    total
}

/// Why an upload's copy failed: its next step and details.
struct UploadFailed {
    next: String,
    details: String,
}

/// Uploads `local` into its claim in `dir` (fix round 2: `adb push` never
/// names the destination). A new owner-only staging folder
/// `aemu-upload-<16 hex>` is made in `/data/local/tmp` by adbd itself (root
/// on a Research device; no app can reach it), the item is pushed into it,
/// for the shell user the folder is handed over ([`UPLOAD_HANDOVER_SCRIPT`],
/// links never followed), and ONE run as the upload's user moves it into
/// place ([`UPLOAD_PLACE_SCRIPT`]: the folder entered and checked again, the
/// claim proven by its id, nothing ever replaced). A failed drop to the shell
/// user prints no marker: refused. The staging folder is removed on every
/// way out (its guard, when this is dropped).
async fn upload_through_staging(
    t: &Target,
    mode: UploadUser,
    local: &Path,
    dir: &str,
    claim: &Claim,
    folder: bool,
    place: &str,
) -> Result<(), UploadFailed> {
    use super::save::{MKDIR_SCRIPT, SMALL_OUTPUT_CAP, SMALL_TIMEOUT, Staging, Step};
    let refused = |what: &str, s: Step| UploadFailed {
        next: "The device refused. See Details.".to_owned(),
        details: format!("{what}: {}", super::save::step_error(s)),
    };
    // adbd itself: no prefix (`Root` stands for that here).
    let adbd = DataAccess::Root;
    let staging_dir = format!(
        "{}/{UPLOAD_STAGING_PREFIX}{}",
        super::save::TMP_STAGING_ROOT,
        fresh_marker()
    );
    // Armed before the folder is made: a lost answer still removes it.
    let staging = Staging::new(t, &adbd, &staging_dir);
    let marker = fresh_marker();
    let words = ["sh", "-c", MKDIR_SCRIPT, "sh", &staging_dir, &marker];
    match super::save::step(t, &adbd, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(_) => {}
        other => return Err(refused("the staging folder couldn't be made", other)),
    }
    let staged = format!("{staging_dir}/{}", if folder { "d" } else { "f" });
    if let Err(e) = t.adb.push(&t.serial, local, &staged).await {
        return Err(match e {
            AdbError::DeviceRefused { reason } => UploadFailed {
                next: "The device refused. See Details.".to_owned(),
                details: reason,
            },
            e => UploadFailed {
                next: "Check the free space on the device.".to_owned(),
                details: e.to_string(),
            },
        });
    }
    if mode == UploadUser::ShellUser {
        let marker = fresh_marker();
        let words = [
            "sh",
            "-c",
            UPLOAD_HANDOVER_SCRIPT,
            "sh",
            &staging_dir,
            &marker,
        ];
        match super::save::step(t, &adbd, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
            Step::Done(_) => {}
            other => {
                return Err(refused(
                    "the copy couldn't be handed to the shell user",
                    other,
                ));
            }
        }
    }
    let args = upload_place_args(dir, &claim.name, &staged, folder, &claim.id, place);
    let placed = super::save::step(
        t,
        &mode.access(),
        &args,
        place,
        SMALL_OUTPUT_CAP,
        upload_copy_limit(local_size(local)),
    )
    .await;
    staging.remove().await;
    match placed {
        Step::Done(_) => Ok(()),
        Step::Refused(out) => {
            let text = String::from_utf8_lossy(&out).into_owned();
            Err(match read_place_failure(&text) {
                Some(f) => UploadFailed {
                    next: f.text().to_owned(),
                    details: String::new(),
                },
                None => UploadFailed {
                    next: if mode == UploadUser::ShellUser {
                        "The device couldn't switch to the shell user, so nothing was written."
                    } else {
                        "The device refused. See Details."
                    }
                    .to_owned(),
                    details: super::save::step_error(Step::Refused(out)),
                },
            })
        }
        other => Err(refused("the move into place failed", other)),
    }
}

/// After a cancel of the upload of `claim` in `dir`: what this upload made
/// there (the move `place`'s temporary copy, and the claim while it is still
/// the claim) is removed as `user` ([`undo_upload`]); a folder that already
/// holds items is left, with a note.
async fn cancelled_upload(
    t: &Target,
    user: &DataAccess,
    dir: &str,
    claim: &Claim,
    folder: bool,
    place: &str,
) -> ToolUpdate {
    let remote = format!("{dir}/{}", claim.name);
    match undo_upload(t, user, dir, claim, place).await {
        Ok(()) if folder => ToolUpdate::Done(format!(
            "Cancelled. A partly uploaded folder may remain at {remote}"
        )),
        Ok(()) => ToolUpdate::Done(format!("Cancelled. Removed the partly uploaded {remote}")),
        Err(e) => ToolUpdate::Done(format!(
            "Cancelled. Couldn't remove the partly uploaded {remote}: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs device-script arguments (`sh -c <script> ...`) with the local
    /// shell in `dir`.
    pub(crate) fn run_local(args: &[&str], dir: &std::path::Path) -> std::process::Output {
        std::process::Command::new(args[0])
            .args(&args[1..])
            .current_dir(dir)
            .output()
            .unwrap()
    }

    /// `script` with `root` (a real folder here) counted as one more user
    /// area, so its checks can run on this computer.
    pub(crate) fn in_area(script: &str, root: &std::path::Path) -> String {
        const AREA: &str = "/data/local/tmp/?*|";
        assert_eq!(script.matches(AREA).count(), 1, "one area list");
        script.replace(AREA, &format!("{}/?*|{AREA}", root.display()))
    }

    /// Every device script is given a placeholder `sh` as `$0` and its
    /// values from `$1` on, so no value is ever taken for the shell's name.
    /// The upload script numbers names as `candidate_spaced` does, claims a
    /// file's name (an empty file) and a folder's (a new folder), answers
    /// the claim's id, never touches a taken name, and says `full` after the
    /// most names.
    #[test]
    fn upload_name_script_matches_candidate_spaced() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let dir = root.join("in");
        std::fs::create_dir(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let script = in_area(upload_name_script(), &root);
        let run = |args: Vec<&str>| {
            let mut args = args;
            args[2] = &script;
            String::from_utf8(run_local(&args, &root).stdout).unwrap()
        };
        let named = |c: Result<UploadChoice, ()>| match c {
            Ok(UploadChoice::Name(n, id)) => {
                assert!(
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()),
                    "{id}"
                );
                Some(n)
            }
            _ => None,
        };
        for name in ["a.txt", "archive.tar.gz", ".bashrc", "plain", "x."] {
            std::fs::write(dir.join(name), "old").unwrap();
            let out = run(upload_name_args(d, name, false, "MK", "99"));
            assert_eq!(
                named(read_upload_choice(&out, "MK")),
                Some(2),
                "{name}: {out}"
            );
            let made = dir.join(candidate_spaced(name, 2));
            assert_eq!(std::fs::read(&made).unwrap(), b"", "{name}: claimed");
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"old");
        }
        std::fs::create_dir(dir.join("f.d")).unwrap();
        let out = run(upload_name_args(d, "f.d", true, "MK", "99"));
        assert_eq!(named(read_upload_choice(&out, "MK")), Some(2));
        assert!(dir.join("f (2).d").is_dir(), "a folder is claimed new");
        let out = run(upload_name_args(d, "a.txt", false, "MK", "2"));
        assert_eq!(read_upload_choice(&out, "MK"), Ok(UploadChoice::Full));
        assert_eq!(read_upload_choice("oops", "MK"), Err(()));
        assert_eq!(read_upload_choice("MK:100", "MK"), Err(()));
    }

    #[test]
    fn uploaded_notice_names_each_item_as_on_the_device() {
        let one = ["a (2).txt".to_string()];
        assert_eq!(
            uploaded_notice(&one, "/sdcard"),
            "Uploaded a (2).txt to /sdcard"
        );
        let many: Vec<String> = (1..=7).map(|i| format!("f{i}")).collect();
        assert_eq!(
            uploaded_notice(&many, "/sdcard"),
            "Uploaded 7 items to /sdcard: f1, f2, f3, f4, f5 and 2 more"
        );
    }

    #[test]
    fn device_scripts_take_their_values_from_one_on() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f.txt");
        std::fs::write(&file, "hello").unwrap();
        let path = file.to_str().unwrap();
        let parent = dir.path().to_str().unwrap();
        let cat = file_cat_args(path, "MK");
        let head = super::super::fileread::file_head_args(path, "3", "MK");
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

    /// Shared storage on a Research device is changed as the shell user
    /// (owner decision 2026-12-21): every write drops to uid 2000 through
    /// `su` behind the uid guard, refuses when the drop fails, and never
    /// runs again as root. Other places and Play Store devices are as
    /// before.
    mod shell_user_writes {
        use super::*;
        use aemu_adb::Adb;
        use aemu_testkit::scripts::{AdbRule, scripted_adb};

        const LAST: &str = r#"eval "m=\${$#}""#;
        const SU: &str = "'su' '2000' 'sh' '-c' '[ \"$(id -u)\" = 2000 ] || exit 125;";

        fn target_with(dir: &Path, rules: &[AdbRule], kind: DeviceKind) -> (Target, PathBuf) {
            let (bin, log) = scripted_adb(dir, rules);
            let t = Target {
                adb: Adb::new(bin, 5137, vec![]),
                serial: "emulator-5554".into(),
                kind,
                root: kind == DeviceKind::Research,
                generation: 0,
                progress: Default::default(),
            };
            (t, log)
        }

        /// The device calls, each as its argv lines joined with spaces.
        fn calls(log: &Path) -> Vec<String> {
            std::fs::read_to_string(log)
                .unwrap_or_default()
                .split("-P\n5137\n")
                .filter(|c| !c.is_empty())
                .map(|c| c.trim_end().replace('\n', " "))
                .collect()
        }

        fn ops(dir: &str) -> Vec<FileOpRequest> {
            vec![
                FileOpRequest::Delete(format!("{dir}/a")),
                FileOpRequest::Rename {
                    path: format!("{dir}/a"),
                    new_name: "b".into(),
                },
                FileOpRequest::NewFolder {
                    parent: dir.into(),
                    name: "d".into(),
                },
                FileOpRequest::NewFile {
                    parent: dir.into(),
                    name: "n.txt".into(),
                },
            ]
        }

        #[tokio::test]
        async fn file_changes_in_shared_storage_drop_to_the_shell_user() {
            for (kind, dir, su) in [
                (DeviceKind::Research, "/sdcard/Download", true),
                (DeviceKind::Research, "/storage/emulated/0/Music", true),
                (DeviceKind::Research, "/data/local/tmp", false),
                (DeviceKind::Research, "/data/data/com.x/files", false),
                (DeviceKind::PlayStore, "/sdcard/Download", false),
            ] {
                for req in ops(dir) {
                    let tmp = tempfile::tempdir().unwrap();
                    let (t, log) = target_with(tmp.path(), &[], kind);
                    file_op_on(&t, req.clone()).await.expect("done");
                    let c = calls(&log);
                    assert_eq!(c.len(), 1, "{req:?}: {c:?}");
                    assert_eq!(c[0].contains(SU), su, "{kind:?} {req:?}: {}", c[0]);
                }
            }
        }

        #[tokio::test]
        async fn a_failed_drop_refuses_the_change_and_runs_nothing_as_root() {
            for req in ops("/sdcard/Download") {
                let tmp = tempfile::tempdir().unwrap();
                let rules = [AdbRule::ok("*\"'su' '2000'\"*", "").exit(125)];
                let (t, log) = target_with(tmp.path(), &rules, DeviceKind::Research);
                let e = file_op_on(&t, req.clone()).await.expect_err("refused");
                assert!(e.title.starts_with("Couldn't"), "{e:?}");
                assert!(e.details.contains("shell user"), "{e:?}");
                let c = calls(&log);
                assert_eq!(c.len(), 1, "never tried again: {c:?}");
                assert!(c[0].contains(SU), "{}", c[0]);
            }
        }

        #[tokio::test]
        async fn paste_in_shared_storage_drops_to_the_shell_user() {
            let items = vec!["/sdcard/Download/a.txt".to_owned()];
            let tmp = tempfile::tempdir().unwrap();
            let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
            let plan =
                paste_plan_on(&t, items.clone(), "/sdcard/Music".into(), PasteMode::Copy).await;
            assert!(
                matches!(&plan, ToolUpdate::PastePlan { refusal: None, .. }),
                "{plan:?}"
            );
            paste_on(
                &t,
                items.clone(),
                "/sdcard/Music".into(),
                PasteMode::Move,
                vec![],
            )
            .await
            .expect("pasted");
            let c = calls(&log);
            assert_eq!(c.len(), 2, "{c:?}");
            for call in &c {
                assert!(call.contains(SU), "{call}");
            }
            // A failed drop: refused, the one call only.
            let tmp = tempfile::tempdir().unwrap();
            let rules = [AdbRule::ok("*\"'su' '2000'\"*", "").exit(125)];
            let (t, log) = target_with(tmp.path(), &rules, DeviceKind::Research);
            let e = paste_on(
                &t,
                items.clone(),
                "/sdcard/Music".into(),
                PasteMode::Move,
                vec![],
            )
            .await
            .expect_err("refused");
            assert!(e.details.contains("shell user"), "{e:?}");
            assert_eq!(calls(&log).len(), 1);
            // Play Store: as before.
            let tmp = tempfile::tempdir().unwrap();
            let (t, log) = target_with(tmp.path(), &[], DeviceKind::PlayStore);
            paste_on(&t, items, "/sdcard/Music".into(), PasteMode::Copy, vec![])
                .await
                .expect("pasted");
            assert!(!calls(&log)[0].contains("'su'"));
        }

        /// One Paste runs as one user (decision 8's one `DataAccess`), so
        /// on a Research device a paste between shared storage (the shell
        /// user) and app data or `/data/local/tmp` (root) is refused before
        /// the device is asked, with its reason.
        #[tokio::test]
        async fn paste_across_the_shell_user_boundary_is_refused_on_research() {
            for (items, dest) in [
                (vec!["/data/data/com.x/files/a.db"], "/sdcard/Download"),
                (vec!["/sdcard/Download/a.txt"], "/data/local/tmp"),
                (
                    vec!["/sdcard/Download/a.txt", "/data/local/tmp/b"],
                    "/sdcard/Music",
                ),
            ] {
                let items: Vec<String> = items.iter().map(|i| (*i).to_owned()).collect();
                let tmp = tempfile::tempdir().unwrap();
                let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
                let plan = paste_plan_on(&t, items.clone(), dest.into(), PasteMode::Copy).await;
                let ToolUpdate::PastePlan {
                    refusal: Some(reason),
                    ..
                } = plan
                else {
                    panic!("refused: {plan:?}");
                };
                assert_eq!(reason, SHARED_STORAGE_SPLIT);
                let e = paste_on(&t, items, dest.into(), PasteMode::Copy, vec![])
                    .await
                    .expect_err("refused");
                assert_eq!(e.next_step, SHARED_STORAGE_SPLIT);
                assert!(calls(&log).is_empty(), "nothing ran");
            }
            // Root on both sides is unchanged.
            let tmp = tempfile::tempdir().unwrap();
            let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
            let items = vec!["/data/data/com.x/files/a".to_owned()];
            paste_on(&t, items, "/data/local/tmp".into(), PasteMode::Copy, vec![])
                .await
                .expect("pasted");
            assert!(!calls(&log)[0].contains("'su'"));
        }

        /// A protected path anywhere in a paste (the destination or any
        /// item) refuses the whole paste before the device is asked, with
        /// the outside-storage reason: never a partial paste as root of the
        /// shared-storage items before the protected one is reached.
        #[tokio::test]
        async fn a_protected_path_in_a_paste_fails_closed_before_anything_runs() {
            for (items, dest) in [
                (vec!["/sdcard/a/x"], "/system/bin"),
                (vec!["/sdcard/a/x"], "/data/data"),
                (
                    vec!["/sdcard/Download/a.txt", "/system/etc/hosts"],
                    "/data/local/tmp",
                ),
                (
                    vec!["/system/etc/hosts", "/sdcard/Download/a.txt"],
                    "/sdcard/Music",
                ),
            ] {
                let items: Vec<String> = items.iter().map(|i| (*i).to_owned()).collect();
                let tmp = tempfile::tempdir().unwrap();
                let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
                let plan = paste_plan_on(&t, items.clone(), dest.into(), PasteMode::Copy).await;
                let ToolUpdate::PastePlan {
                    refusal: Some(reason),
                    ..
                } = plan
                else {
                    panic!("refused: {plan:?}");
                };
                assert_eq!(reason, OUTSIDE_STORAGE, "{items:?} -> {dest}");
                let e = paste_on(&t, items.clone(), dest.into(), PasteMode::Copy, vec![])
                    .await
                    .expect_err("refused");
                assert_eq!(e.title, OUTSIDE_STORAGE, "{items:?} -> {dest}");
                assert!(calls(&log).is_empty(), "nothing ran: {items:?} -> {dest}");
            }
        }

        /// Fix round 1, I-1: on a Research device, `/data/media/<n>/...` is
        /// refused with the way round for every change (the shell user
        /// can't reach it; root never changes shared storage), before the
        /// device is asked. Its `Android/data` stays root's.
        #[tokio::test]
        async fn data_media_changes_are_refused_with_the_way_round() {
            let dir = "/data/media/0/Download";
            for req in ops(dir) {
                let tmp = tempfile::tempdir().unwrap();
                let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
                let e = file_op_on(&t, req.clone()).await.expect_err("refused");
                assert_eq!(e.next_step, MEDIA_BACKING, "{req:?}");
                assert!(calls(&log).is_empty(), "{req:?}");
            }
            for (items, dest) in [
                (vec![format!("{dir}/a")], "/data/local/tmp"),
                (vec!["/data/local/tmp/a".to_owned()], dir),
            ] {
                let tmp = tempfile::tempdir().unwrap();
                let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
                let plan = paste_plan_on(&t, items.clone(), dest.into(), PasteMode::Move).await;
                let ToolUpdate::PastePlan {
                    refusal: Some(reason),
                    ..
                } = plan
                else {
                    panic!("refused: {plan:?}");
                };
                assert_eq!(reason, MEDIA_BACKING);
                let e = paste_on(&t, items, dest.into(), PasteMode::Move, vec![])
                    .await
                    .expect_err("refused");
                assert_eq!(e.next_step, MEDIA_BACKING);
                assert!(calls(&log).is_empty());
            }
            let tmp = tempfile::tempdir().unwrap();
            let local = tmp.path().join("up.txt");
            std::fs::write(&local, "x").unwrap();
            let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
            let e = push_on(&t, &[local], &["up.txt".to_owned()], dir)
                .await
                .expect_err("refused");
            assert_eq!(e.next_step, MEDIA_BACKING);
            assert!(calls(&log).is_empty());
            // Android/data under it stays root's, as under /sdcard.
            let tmp = tempfile::tempdir().unwrap();
            let (t, log) = target_with(tmp.path(), &[], DeviceKind::Research);
            let req = FileOpRequest::Delete("/data/media/0/Android/data/com.x/f".into());
            file_op_on(&t, req).await.expect("done");
            assert!(!calls(&log)[0].contains(SU));
        }

        /// Fix round 1, I-1: a change the device refused because root would
        /// have reached shared storage (exit 73: a link in app data or
        /// `/data/local/tmp`) says so.
        #[tokio::test]
        async fn the_device_s_shared_storage_refusal_is_said() {
            let tmp = tempfile::tempdir().unwrap();
            let rules = [AdbRule::ok("*\"'sh' '-c'\"*", "").exit(73)];
            let (t, _) = target_with(tmp.path(), &rules, DeviceKind::Research);
            let req = FileOpRequest::Delete("/data/data/com.x/files/sd/a".into());
            let e = file_op_on(&t, req).await.expect_err("refused");
            assert_eq!(e.next_step, SHARED_AS_ROOT);
            let tmp = tempfile::tempdir().unwrap();
            let rules = [AdbRule::ok("*\"'sh' '-c'\"*", "").exit(73)];
            let (t, _) = target_with(tmp.path(), &rules, DeviceKind::Research);
            let e = paste_on(
                &t,
                vec!["/data/data/com.x/files/sd/a".into()],
                "/data/local/tmp".into(),
                PasteMode::Move,
                vec![],
            )
            .await
            .expect_err("refused");
            assert!(e.next_step.contains(SHARED_AS_ROOT), "{e:?}");
        }

        /// Fix round 1, I-1: an upload as root into a folder that is a link
        /// into shared storage claims nothing and pushes nothing: the name
        /// script, run as root, answers `shared`.
        #[test]
        fn the_upload_claim_as_root_refuses_a_folder_in_shared_storage() {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().canonicalize().unwrap();
            std::fs::create_dir_all(root.join("shared/0")).unwrap();
            std::fs::create_dir_all(root.join("app")).unwrap();
            std::os::unix::fs::symlink(root.join("shared/0"), root.join("app/sd")).unwrap();
            let script = in_area(upload_name_script(), &root)
                .replace("u=$(id -u)", "u=0")
                .replace(
                    "/storage/*|/sdcard|/sdcard/*|/data/media/*|/mnt/*",
                    &format!("{}/shared/*", root.display()),
                );
            assert_ne!(script, upload_name_script(), "the guard is in the script");
            let sd = root.join("app/sd");
            let args = upload_name_args(sd.to_str().unwrap(), "a.txt", false, "MK", "99");
            let mut args: Vec<&str> = args;
            args[2] = &script;
            let out = run_local(&args, &root);
            let out = String::from_utf8(out.stdout).unwrap();
            assert_eq!(read_upload_choice(&out, "MK"), Ok(UploadChoice::Shared));
            assert!(!root.join("shared/0/a.txt").exists(), "nothing claimed");
            // Elsewhere the name is claimed as before.
            let app = root.join("app");
            let args = upload_name_args(app.to_str().unwrap(), "a.txt", false, "MK", "99");
            let mut args: Vec<&str> = args;
            args[2] = &script;
            let out = String::from_utf8(run_local(&args, &root).stdout).unwrap();
            assert!(matches!(
                read_upload_choice(&out, "MK"),
                Ok(UploadChoice::Name(1, _))
            ));
        }

        /// Fix round 1, m-3: the shell user's copy into place has a limit
        /// that grows with the item's size (10 minutes, plus a second per
        /// MiB, at most 12 hours: below the day after which the device-up
        /// sweep takes an upload's staging folder).
        #[test]
        fn the_copy_into_place_has_a_limit_that_grows_with_the_size() {
            const MIB: u64 = 1024 * 1024;
            assert_eq!(upload_copy_limit(0), Duration::from_secs(600));
            assert_eq!(upload_copy_limit(5 * MIB), Duration::from_secs(605));
            assert_eq!(
                upload_copy_limit(4096 * MIB),
                Duration::from_secs(600 + 4096)
            );
            assert_eq!(upload_copy_limit(u64::MAX), Duration::from_secs(12 * 3600));
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(tmp.path().join("d/e")).unwrap();
            std::fs::write(tmp.path().join("d/a"), vec![0u8; 1000]).unwrap();
            std::fs::write(tmp.path().join("d/e/b"), vec![0u8; 24]).unwrap();
            assert_eq!(local_size(&tmp.path().join("d")), 1024);
            assert_eq!(local_size(&tmp.path().join("d/a")), 1000);
        }

        /// The fake device for an upload: the name claim answers its first
        /// name (`<marker>:1`), every marked step its marker.
        fn upload_rules() -> Vec<AdbRule> {
            vec![
                AdbRule::ok("*aemu_upload*", "")
                    .then(r#"eval "m=\${$(($# - 1))}"; printf '%s:1:4242' "$m""#),
                AdbRule::ok("*\"'ls'\"*", ""),
                AdbRule::ok("*\"'sh' '-c'\"*", "").then(&format!(r#"{LAST}; printf %s "$m""#)),
            ]
        }

        fn local_file(dir: &Path) -> PathBuf {
            let p = dir.join("a.txt");
            std::fs::write(&p, b"hello").unwrap();
            p
        }

        /// `adb push` can't drop privileges: on a Research device the item
        /// is pushed (as root) into a new staging folder in
        /// `/data/local/tmp`, handed to the shell user, and copied into its
        /// claimed free name as uid 2000; root never writes in shared
        /// storage. The staging folder is removed.
        #[tokio::test]
        async fn upload_to_shared_storage_copies_into_place_as_the_shell_user() {
            let tmp = tempfile::tempdir().unwrap();
            let local = local_file(tmp.path());
            let (t, log) = target_with(tmp.path(), &upload_rules(), DeviceKind::Research);
            let names = vec!["a.txt".to_owned()];
            push_on(&t, &[local], &names, "/sdcard/Download")
                .await
                .expect("uploaded");
            let c = calls(&log);
            let claim = c
                .iter()
                .position(|x| x.contains("aemu_upload"))
                .expect("claim");
            assert!(c[claim].contains(SU), "the claim: {}", c[claim]);
            let push = c.iter().position(|x| x.contains(" push ")).expect("push");
            assert!(claim < push);
            assert!(
                c[push].contains("/data/local/tmp/aemu-upload-"),
                "staged, never pushed into shared storage: {}",
                c[push]
            );
            assert!(!c[push].contains("/sdcard"), "{}", c[push]);
            let handover = c.iter().position(|x| x.contains("chown")).expect("chown");
            assert!(push < handover && !c[handover].contains("'su'"));
            assert!(c[handover].contains("-hR"), "links never followed");
            let fill = c
                .iter()
                .position(|x| x.contains(".aemu-upload-"))
                .expect("the move into place");
            assert!(handover < fill);
            assert!(c[fill].contains(SU), "the copy: {}", c[fill]);
            assert!(
                c[fill].contains("'/sdcard/Download' 'a.txt'"),
                "{}",
                c[fill]
            );
            let rm = c.iter().rposition(|x| x.contains("rm -rf")).expect("rm");
            assert!(fill < rm && c[rm].contains("aemu-upload-"), "{c:?}");
            // Every call into shared storage went through su.
            for x in c.iter().filter(|x| x.contains("/sdcard")) {
                assert!(x.contains(SU) || x.contains("'ls'"), "{x}");
            }
        }

        #[tokio::test]
        async fn a_failed_drop_refuses_the_upload_before_anything_is_pushed() {
            let tmp = tempfile::tempdir().unwrap();
            let local = local_file(tmp.path());
            let mut rules = vec![AdbRule::ok("*\"'su' '2000'\"*", "").exit(125)];
            rules.extend(upload_rules());
            let (t, log) = target_with(tmp.path(), &rules, DeviceKind::Research);
            let names = vec!["a.txt".to_owned()];
            let e = push_on(&t, &[local], &names, "/sdcard/Download")
                .await
                .expect_err("refused");
            assert!(e.title.contains("Couldn't upload"), "{e:?}");
            let c = calls(&log);
            assert_eq!(c.len(), 1, "nothing else ran: {c:?}");
            assert!(c[0].contains(SU));
        }

        // ---- Fix round 2, item 1: Upload never writes past the checked folder ----

        /// The claim of `name` in `dir` here: its answer.
        fn claim_here(root: &Path, dir: &Path, name: &str, folder: bool) -> UploadChoice {
            let script = in_area(upload_name_script(), root);
            let mut args = upload_name_args(s(dir), name, folder, "MK", "99");
            args[2] = &script;
            let out = String::from_utf8(run_local(&args, root).stdout).unwrap();
            read_upload_choice(&out, "MK").unwrap_or_else(|()| panic!("{out}"))
        }

        /// The move into place of `staged` as `name` in `dir` here, for the
        /// claim `id`: its output.
        fn place_here(
            root: &Path,
            dir: &Path,
            name: &str,
            staged: &Path,
            folder: bool,
            id: &str,
        ) -> String {
            let script = in_area(UPLOAD_PLACE_SCRIPT, root);
            let args = upload_place_args(s(dir), name, s(staged), folder, id, "MK");
            let mut args: Vec<&str> = args;
            args[2] = &script;
            String::from_utf8(run_local(&args, root).stdout).unwrap()
        }

        /// An app folder `app/files`, a system stand-in `sys/` holding
        /// `a.txt` ("secret-old"), and a staged copy `stage/f` ("upload").
        fn race_layout() -> (tempfile::TempDir, PathBuf) {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().canonicalize().unwrap();
            std::fs::create_dir_all(root.join("app/files")).unwrap();
            std::fs::create_dir_all(root.join("sys")).unwrap();
            std::fs::write(root.join("sys/a.txt"), "secret-old").unwrap();
            std::fs::create_dir_all(root.join("stage")).unwrap();
            std::fs::write(root.join("stage/f"), "upload").unwrap();
            (tmp, root)
        }

        /// The app swaps its folder for a link to `sys/` (keeping the old
        /// folder aside).
        fn swap_for_link(root: &Path) {
            std::fs::rename(root.join("app/files"), root.join("app/files.old")).unwrap();
            std::os::unix::fs::symlink(root.join("sys"), root.join("app/files")).unwrap();
        }

        /// The scan's finding, as a test: the folder is swapped for a link
        /// between the claim and the write. Nothing is written or replaced
        /// past the folder that was checked; without a swap the file lands
        /// in place, under its claimed name.
        #[test]
        fn a_swap_between_the_claim_and_the_write_writes_nothing_elsewhere() {
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let staged = root.join("stage/f");
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "a.txt", false) else {
                panic!("claimed")
            };
            swap_for_link(&root);
            let out = place_here(&root, &files, "a.txt", &staged, false, &id);
            assert!(!out.ends_with("MK"), "refused: {out}");
            assert_eq!(
                read_place_failure(&out),
                Some(PlaceFailure::Changed),
                "{out}"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("sys/a.txt")).unwrap(),
                "secret-old"
            );
            let listed: Vec<_> = std::fs::read_dir(root.join("sys")).unwrap().collect();
            assert_eq!(listed.len(), 1, "nothing new in sys");
            // The same with no file of that name there: nothing is made.
            std::fs::remove_file(root.join("sys/a.txt")).unwrap();
            let out = place_here(&root, &files, "a.txt", &staged, false, &id);
            assert!(!out.ends_with("MK"), "{out}");
            assert_eq!(std::fs::read_dir(root.join("sys")).unwrap().count(), 0);
            // No swap: the claim is filled.
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let staged = root.join("stage/f");
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "a.txt", false) else {
                panic!("claimed")
            };
            let out = place_here(&root, &files, "a.txt", &staged, false, &id);
            assert!(out.ends_with("MK"), "{out}");
            assert_eq!(
                std::fs::read_to_string(files.join("a.txt")).unwrap(),
                "upload"
            );
            let left: Vec<_> = std::fs::read_dir(&files)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(left.len(), 1, "no temporary file left: {left:?}");
        }

        /// The claimed file swapped for a link (the app owns the folder) is
        /// never written through, and a file put in its place is never
        /// replaced: Upload never overwrites.
        #[test]
        fn a_claim_swapped_for_a_link_or_a_file_is_never_written() {
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let staged = root.join("stage/f");
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "a.txt", false) else {
                panic!("claimed")
            };
            std::fs::remove_file(files.join("a.txt")).unwrap();
            std::os::unix::fs::symlink(root.join("sys/a.txt"), files.join("a.txt")).unwrap();
            let out = place_here(&root, &files, "a.txt", &staged, false, &id);
            assert!(!out.ends_with("MK"), "{out}");
            assert_eq!(
                std::fs::read_to_string(root.join("sys/a.txt")).unwrap(),
                "secret-old"
            );
            std::fs::remove_file(files.join("a.txt")).unwrap();
            std::fs::write(files.join("a.txt"), "theirs").unwrap();
            let out = place_here(&root, &files, "a.txt", &staged, false, &id);
            assert!(!out.ends_with("MK"), "{out}");
            assert_eq!(
                std::fs::read_to_string(files.join("a.txt")).unwrap(),
                "theirs"
            );
        }

        /// A folder: claimed new, swapped for a link before the copy: nothing
        /// is copied into `sys/`; without a swap every item (dot files too)
        /// lands in the claimed folder.
        #[test]
        fn a_folder_upload_copies_only_into_its_own_claimed_folder() {
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let tree = root.join("stage/d");
            std::fs::create_dir_all(tree.join("sub")).unwrap();
            std::fs::write(tree.join(".hidden"), b"h").unwrap();
            std::fs::write(tree.join("sub/f"), b"f").unwrap();
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "d", true) else {
                panic!("claimed")
            };
            assert!(files.join("d").is_dir(), "a folder's name is claimed too");
            swap_for_link(&root);
            std::fs::create_dir(root.join("sys/d")).unwrap();
            let out = place_here(&root, &files, "d", &tree, true, &id);
            assert!(!out.ends_with("MK"), "{out}");
            assert_eq!(std::fs::read_dir(root.join("sys/d")).unwrap().count(), 0);
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let tree = root.join("stage/d");
            std::fs::create_dir_all(tree.join("sub")).unwrap();
            std::fs::write(tree.join(".hidden"), b"h").unwrap();
            std::fs::write(tree.join("sub/f"), b"f").unwrap();
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "d", true) else {
                panic!("claimed")
            };
            let out = place_here(&root, &files, "d", &tree, true, &id);
            assert!(out.ends_with("MK"), "{out}");
            assert_eq!(std::fs::read(files.join("d/.hidden")).unwrap(), b"h");
            assert_eq!(std::fs::read(files.join("d/sub/f")).unwrap(), b"f");
        }

        // ---- Fix round 3, R2-1: a folder's copy never follows what an app planted ----

        /// The place script's running-user line and its root-only check.
        const PLACE_UID: &str = r#"w=$(id -u) || no 69"#;
        const PLACE_ROOT_ONLY: &str = r#"if [ "$w" = 0 ]; then"#;

        /// The move into place as root would run it here: the root check
        /// always true, with `uid` as the running user.
        fn place_as(root: &Path, uid: &str) -> String {
            let script = in_area(UPLOAD_PLACE_SCRIPT, root);
            assert!(
                script.contains(PLACE_UID),
                "the user check is in the script"
            );
            assert!(
                script.contains(PLACE_ROOT_ONLY),
                "the root check is in the script"
            );
            script
                .replace(PLACE_UID, &format!("w={uid}"))
                .replace(PLACE_ROOT_ONLY, "if true; then")
        }

        fn my_uid() -> String {
            let out = std::process::Command::new("id").arg("-u").output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        }

        fn mode_of(p: &Path) -> u32 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
        }

        /// The folder claim is made owner-only (0700), whatever the umask.
        #[test]
        fn a_claimed_folder_is_owner_only() {
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let UploadChoice::Name(1, _) = claim_here(&root, &files, "d", true) else {
                panic!("claimed")
            };
            assert_eq!(mode_of(&files.join("d")), 0o700);
        }

        /// A tree staged in `stage/d` (`sub/f` and `.hidden`).
        fn staged_tree(root: &Path) -> PathBuf {
            let tree = root.join("stage/d");
            std::fs::create_dir_all(tree.join("sub")).unwrap();
            std::fs::write(tree.join(".hidden"), b"h").unwrap();
            std::fs::write(tree.join("sub/f"), b"f").unwrap();
            tree
        }

        fn run_place(
            root: &Path,
            script: &str,
            dir: &Path,
            name: &str,
            staged: &Path,
            id: &str,
        ) -> String {
            let args = upload_place_args(s(dir), name, s(staged), true, id, "MK");
            let mut args: Vec<&str> = args;
            args[2] = script;
            String::from_utf8(run_local(&args, root).stdout).unwrap()
        }

        /// As root, a claimed folder that is no longer 0700, or not owned by
        /// the running user, is refused before anything is copied, and
        /// nothing is removed.
        #[test]
        fn a_claimed_folder_not_owner_only_is_refused_before_any_copy() {
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let tree = staged_tree(&root);
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "d", true) else {
                panic!("claimed")
            };
            let claimed = files.join("d");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&claimed, std::fs::Permissions::from_mode(0o777)).unwrap();
            let out = run_place(&root, &place_as(&root, &my_uid()), &files, "d", &tree, &id);
            assert_eq!(
                read_place_failure(&out),
                Some(PlaceFailure::Changed),
                "{out}"
            );
            assert_eq!(
                std::fs::read_dir(&claimed).unwrap().count(),
                0,
                "nothing copied"
            );
            assert!(claimed.is_dir(), "nothing removed");
            // Owned by someone else than the running user.
            std::fs::set_permissions(&claimed, std::fs::Permissions::from_mode(0o700)).unwrap();
            let out = run_place(&root, &place_as(&root, "0"), &files, "d", &tree, &id);
            assert_eq!(
                read_place_failure(&out),
                Some(PlaceFailure::Changed),
                "{out}"
            );
            assert_eq!(std::fs::read_dir(&claimed).unwrap().count(), 0);
            // Owner-only and ours: copied, then given the mode a new folder
            // gets under the device's umask (as before).
            let out = run_place(&root, &place_as(&root, &my_uid()), &files, "d", &tree, &id);
            assert!(out.ends_with("MK"), "{out}");
            assert_eq!(std::fs::read(claimed.join("sub/f")).unwrap(), b"f");
            let umask = std::process::Command::new("sh")
                .args(["-c", "umask"])
                .output()
                .unwrap();
            let umask =
                u32::from_str_radix(String::from_utf8(umask.stdout).unwrap().trim(), 8).unwrap();
            assert_eq!(mode_of(&claimed), 0o777 & !umask);
        }

        /// A link planted inside the claimed folder is never followed: the
        /// copy runs only into an empty folder.
        #[test]
        fn a_link_planted_in_the_claimed_folder_is_never_followed() {
            let (_tmp, root) = race_layout();
            let files = root.join("app/files");
            let tree = staged_tree(&root);
            let UploadChoice::Name(1, id) = claim_here(&root, &files, "d", true) else {
                panic!("claimed")
            };
            std::os::unix::fs::symlink(root.join("sys"), files.join("d/sub")).unwrap();
            let out = run_place(&root, &place_as(&root, &my_uid()), &files, "d", &tree, &id);
            assert_eq!(
                read_place_failure(&out),
                Some(PlaceFailure::Changed),
                "{out}"
            );
            assert!(!root.join("sys/f").exists());
            assert_eq!(std::fs::read_dir(root.join("sys")).unwrap().count(), 1);
            // The same as the shell user (no root check): refused too.
            let out = run_place(
                &root,
                &in_area(UPLOAD_PLACE_SCRIPT, &root),
                &files,
                "d",
                &tree,
                &id,
            );
            assert_eq!(
                read_place_failure(&out),
                Some(PlaceFailure::Changed),
                "{out}"
            );
            assert!(!root.join("sys/f").exists());
        }

        /// Outside the user areas nothing is claimed.
        #[test]
        fn the_claim_refuses_a_folder_outside_the_user_areas() {
            let (_tmp, root) = race_layout();
            let outside = tempfile::tempdir().unwrap();
            let out = claim_here(&root, outside.path(), "a.txt", false);
            assert_eq!(out, UploadChoice::Outside);
            assert!(!outside.path().join("a.txt").exists());
        }

        /// Every upload goes through a staging folder in `/data/local/tmp`
        /// that no app can reach, then one checked move into place as the
        /// upload's user; root's `adb push` never names the destination.
        #[tokio::test]
        async fn every_upload_is_pushed_into_a_staging_folder_first() {
            for (kind, dir, su) in [
                (DeviceKind::PlayStore, "/sdcard/Download", false),
                (DeviceKind::Research, "/data/data/com.x/files", false),
                (DeviceKind::Research, "/data/local/tmp", false),
                (DeviceKind::Research, "/sdcard/Download", true),
            ] {
                let tmp = tempfile::tempdir().unwrap();
                let local = local_file(tmp.path());
                let (t, log) = target_with(tmp.path(), &upload_rules(), kind);
                let names = vec!["a.txt".to_owned()];
                push_on(&t, &[local], &names, dir).await.expect("uploaded");
                let c = calls(&log);
                let push = c.iter().position(|x| x.contains(" push ")).expect("push");
                assert!(
                    c[push].contains("/data/local/tmp/aemu-upload-")
                        && !c[push].contains(&format!("{dir}/a.txt")),
                    "{kind:?} {dir}: {}",
                    c[push]
                );
                let place = c
                    .iter()
                    .position(|x| x.contains("aemu-upload-$6") || x.contains(".aemu-upload-"))
                    .expect("the move into place");
                assert!(push < place, "{c:?}");
                assert!(c[place].contains(&format!("'{dir}'")), "{}", c[place]);
                assert!(c[place].contains("'4242'"), "the claim's id: {}", c[place]);
                assert_eq!(c[place].contains("'su'"), su, "{}", c[place]);
            }
        }

        /// Upload outside the user areas is refused before anything runs.
        #[tokio::test]
        async fn an_upload_outside_the_user_areas_is_refused() {
            let tmp = tempfile::tempdir().unwrap();
            let local = local_file(tmp.path());
            let (t, log) = target_with(tmp.path(), &upload_rules(), DeviceKind::Research);
            let names = vec!["a.txt".to_owned()];
            let e = push_on(&t, &[local], &names, "/system/etc")
                .await
                .expect_err("refused");
            assert!(e.title.contains("Couldn't upload"), "{e:?}");
            assert!(calls(&log).is_empty());
        }

        fn s(p: &Path) -> &str {
            p.to_str().unwrap()
        }
    }
}
