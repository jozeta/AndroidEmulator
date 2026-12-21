//! The device file browser (list, pull, push) and the private host-side
//! saving that exports share. Everything saved from device data is readable
//! by the owner only (unix), because it can contain an app's private data.

use super::access::DataAccess;
use super::access::access_kind;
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
    let parent = req.parent();
    let OpPlan {
        op,
        at,
        summary,
        verb,
    } = op_plan(req)?;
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

/// The most items one Paste (or its plan) takes.
pub const MAX_PASTE_ITEMS: usize = 1000;

/// Shown when the items and the destination are reached differently.
const TWO_APPS: &str = "Copying between two apps' folders needs root";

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
/// items, too many, or items reached differently from `dest`.
fn paste_precheck(t: &Target, items: &[String], dest: &str) -> Option<String> {
    if items.is_empty() {
        return Some("Nothing to paste".into());
    }
    if items.len() > MAX_PASTE_ITEMS {
        return Some(format!("Paste at most {MAX_PASTE_ITEMS} items at a time"));
    }
    let want = access_kind(t.root, dest);
    items
        .iter()
        .any(|i| access_kind(t.root, i) != want)
        .then(|| TWO_APPS.to_owned())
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
    if let Some(reason) = paste_precheck(&t, &items, &dest) {
        return Ok(plan(Vec::new(), Some(reason)));
    }
    let prefix = DataAccess::for_path(&t, &dest).prefix();
    match t
        .adb
        .paste_conflicts(&t.serial, &prefix, &items, &dest)
        .await
    {
        Ok(existing) => Ok(plan(existing, None)),
        Err(e) => match paste_refusal(&e) {
            Some(reason) => Ok(plan(Vec::new(), Some(reason))),
            None => Ok(plan(Vec::new(), Some(PASTE_CHECK_FAILED.to_owned()))),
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
    if let Some(reason) = paste_precheck(&t, &items, &dest) {
        return Err(uerr("Couldn't paste", reason, ""));
    }
    let prefix = DataAccess::for_path(&t, &dest).prefix();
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
            uerr(
                format!("Couldn't paste {}", name_for_text(item)),
                format!(
                    "{} of {total} items were pasted; the rest were not.",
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

/// The most names an upload tries for one item: `name`, `name (2).ext`, ...
/// up to `name (99).ext`; past that the item is refused.
pub(crate) const UPLOAD_MAX_NAMES: u32 = 99;

/// The device script that picks the first free name for an upload into the
/// folder `$1` (`""` for `/`): `$2` is the name, `$3` and `$4` the parts
/// around the number (see [`upload_parts`]), `$5` `f` for a file or `d` for a
/// folder, `$6` the marker, `$7` the most names to try. A name is taken when
/// `[ -e ]` or `[ -L ]` says so. A file's free name is also claimed at once
/// as an empty file made under `set -C` (`O_EXCL`), so nothing that appears
/// between the check and the push is ever replaced, and the file is known to
/// be this upload's own. A folder's name is only checked (`adb push` into an
/// existing folder would nest it). The answer is in-band, `<marker>:<n>` for
/// the `n`th name or `<marker>:full`: the script always exits 0.
const UPLOAD_NAME_SCRIPT: &str = r#"aemu_upload() { i=1; while [ "$i" -le "$7" ]; do if [ "$i" -eq 1 ]; then n=$2; else n="$3 ($i)$4"; fi; f="$1/$n"; if [ ! -e "$f" ] && [ ! -L "$f" ]; then if [ "$5" = d ] || (set -C; : > "$f") 2>/dev/null; then printf '%s:%s' "$6" "$i"; return; fi; fi; i=$((i + 1)); done; printf '%s:full' "$6"; }; aemu_upload "$@""#;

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

/// Which of an upload's names the script picked: `Ok(Some(n))`, or
/// `Ok(None)` when every name was taken. Anything else (no marker, a number
/// out of range) is `Err`: the device didn't run the script.
fn read_upload_choice(out: &str, marker: &str) -> Result<Option<u32>, ()> {
    let tail = out
        .rsplit_once(&format!("{marker}:"))
        .map(|(_, t)| t.trim())
        .ok_or(())?;
    if tail == "full" {
        return Ok(None);
    }
    match tail.parse::<u32>() {
        Ok(n) if (1..=UPLOAD_MAX_NAMES).contains(&n) => Ok(Some(n)),
        _ => Err(()),
    }
}

/// The first free name for `name` in `dir` on the device (see
/// [`UPLOAD_NAME_SCRIPT`]); for a file, that name is already claimed for
/// this upload as an empty file.
async fn upload_name(t: &Target, dir: &str, name: &str, folder: bool) -> Result<String, UserError> {
    let marker = fresh_marker();
    let most = UPLOAD_MAX_NAMES.to_string();
    let args = upload_name_args(dir, name, folder, &marker, &most);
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
        Ok(Some(n)) => Ok(candidate_spaced(name, n)),
        Ok(None) => Err(uerr(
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
    let dir = remote_dir.trim_end_matches('/');
    let t = target(core, id).await?;
    let cancel = super::cancel_signal();
    let mut uploaded = Vec::with_capacity(local.len());
    for (p, name) in local.iter().zip(&names) {
        let folder = p.is_dir();
        // Not raced with a cancel: the claim must be known before anything
        // is removed.
        let chosen = upload_name(&t, dir, name, folder).await?;
        let remote = format!("{dir}/{chosen}");
        let fail = |details: String, next: &str| {
            uerr(format!("Couldn't upload {name}"), next.to_owned(), details)
        };
        if cancel.is_cancelled() {
            return Ok(vec![cancelled_upload(&t, &remote, folder).await]);
        }
        if validate_remote_path(&remote).is_err() {
            if !folder {
                let _ = remove_created(&t, &remote).await;
            }
            return Err(fail(String::new(), "That path is too long for the device."));
        }
        let copying = t.adb.push(&t.serial, p, &remote);
        let done = tokio::select! {
            r = copying => r,
            // The adb child dies with the dropped future; what it had written
            // is removed when it is this upload's own.
            () = cancel.cancelled() => {
                return Ok(vec![cancelled_upload(&t, &remote, folder).await]);
            }
        };
        if let Err(e) = done {
            if !folder {
                let _ = remove_created(&t, &remote).await;
            }
            return Err(match e {
                AdbError::DeviceRefused { reason } => {
                    fail(reason, "The device refused. See Details.")
                }
                e => fail(
                    e.to_string(),
                    "Check that the folder exists and can be written to.",
                ),
            });
        }
        uploaded.push(chosen);
    }
    let mut out = vec![ToolUpdate::Done(uploaded_notice(&uploaded, remote_dir))];
    out.push(match list_files(&t, remote_dir).await {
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

/// Removes `remote`, a file this upload made (`rm -f -- <path>`).
async fn remove_created(t: &Target, remote: &str) -> Result<String, AdbError> {
    t.adb.shell(&t.serial, &["rm", "-f", "--", remote]).await
}

/// After a cancel of the upload to `remote`: a file there is this upload's
/// own (its name was free and claimed for it), so it is removed; a folder is
/// left, with a note.
async fn cancelled_upload(t: &Target, remote: &str, folder: bool) -> ToolUpdate {
    if folder {
        return ToolUpdate::Done(format!(
            "Cancelled. A partly uploaded folder may remain at {remote}"
        ));
    }
    match remove_created(t, remote).await {
        Ok(_) => ToolUpdate::Done(format!("Cancelled. Removed the partly uploaded {remote}")),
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

    /// Every device script is given a placeholder `sh` as `$0` and its
    /// values from `$1` on, so no value is ever taken for the shell's name.
    /// The upload script numbers names as `candidate_spaced` does, claims a
    /// file's name, only checks a folder's, never touches a taken name, and
    /// says `full` after the most names.
    #[test]
    fn upload_name_script_matches_candidate_spaced() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        for name in ["a.txt", "archive.tar.gz", ".bashrc", "plain", "x."] {
            std::fs::write(dir.path().join(name), "old").unwrap();
            let args = upload_name_args(d, name, false, "MK", "99");
            let out = run_local(&args, dir.path());
            let out = String::from_utf8(out.stdout).unwrap();
            assert_eq!(read_upload_choice(&out, "MK"), Ok(Some(2)), "{name}: {out}");
            let made = dir.path().join(candidate_spaced(name, 2));
            assert_eq!(std::fs::read(&made).unwrap(), b"", "{name}: claimed");
            assert_eq!(std::fs::read(dir.path().join(name)).unwrap(), b"old");
        }
        std::fs::create_dir(dir.path().join("f.d")).unwrap();
        let args = upload_name_args(d, "f.d", true, "MK", "99");
        let out = String::from_utf8(run_local(&args, dir.path()).stdout).unwrap();
        assert_eq!(read_upload_choice(&out, "MK"), Ok(Some(2)));
        assert!(
            !dir.path().join("f (2).d").exists(),
            "a folder is only checked"
        );
        let args = upload_name_args(d, "a.txt", false, "MK", "2");
        let out = String::from_utf8(run_local(&args, dir.path()).stdout).unwrap();
        assert_eq!(read_upload_choice(&out, "MK"), Ok(None));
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
}
