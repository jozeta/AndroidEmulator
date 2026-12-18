//! Saving an edited file back to the device (decision 9), and restoring a
//! host backup the same way.
//!
//! The order never changes: the path is checked; the file's facts are read
//! (a link or anything but a regular file is refused); its SHA-256 is
//! compared with the one opened (a conflict unless the user chose Overwrite
//! anyway); on the first write of a session its current bytes are kept as a
//! host backup; the new bytes go to a staging copy in a new owner-only
//! folder (`/data/local/tmp/aemu-edit-<16 hex>/`, or the app's `cache/` for
//! `run-as`), which is checked by SHA-256 since `exec-in` reports neither
//! the device's exit status nor its output; then one script checks again
//! that the path is a regular file and no link and copies the staging copy
//! into it in place (`cat > file`, so its owner, mode and label stay; as
//! root, run as the owner of the file's folder, see [`ROOT_WRITE_SCRIPT`]);
//! then
//! the file's SHA-256 is compared with the new bytes'. The staging folder
//! is removed on every way out (a guard spawns the removal when the save
//! itself is dropped); leftovers in `/data/local/tmp` are swept before the
//! first save after each device-up (see [`Sweeps`]), an app's in its
//! `cache/` before that app's next save.
//!
//! Every device command is one quoted line through `device_argv`, with each
//! path its own argument. Device output is hostile: only a marker, a code
//! or a hash is read from it. Nothing here logs a path or content.
#![deny(clippy::indexing_slicing)]

use super::access::DataAccess;
use super::fileread::{
    BadFacts, EDIT_CAP, FACTS_OUTPUT_CAP, FACTS_TIMEOUT, FileFacts, error_line, facts_args,
    file_head_args, parse_facts,
};
use super::files::{bad_path, name_for_text};
use super::props::parse_hash;
use super::{Target, ToolUpdate, target};
use crate::filebackup::{BackupId, BackupInfo, BackupStore};
use crate::sha256_hex;
use crate::state::{SharedCore, uerr};
use crate::tools::{fresh_marker, read_marked};
use aemu_adb::{Adb, validate_remote_path};
use aemu_sdk::UserError;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// What the conflict dialog says when the file changed since it was opened.
pub const CHANGED_ON_DEVICE: &str = "This file changed on the device since you opened it";
/// The start of a staging folder's name (16 hex digits follow).
pub const STAGING_PREFIX: &str = "aemu-edit-";
/// Where staging folders are made for root and the shell user.
const TMP_STAGING_ROOT: &str = "/data/local/tmp";
/// The staging copy's name inside its folder.
const STAGED_NAME: &str = "f";

/// The longest a hash of a file (at most [`EDIT_CAP`]) may take.
const HASH_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest the backup read, the staging write or the in-place write may
/// take.
const IO_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest a small step (a folder made or removed) may take.
const SMALL_TIMEOUT: Duration = Duration::from_secs(30);
/// The most output a hash, a code or a small step may give.
const SMALL_OUTPUT_CAP: usize = 8 * 1024;

/// The SHA-256 of `$1` when it is a regular file and no link, then the
/// marker `$2`.
pub(crate) const SHA_SCRIPT: &str =
    r#"[ ! -L "$1" ] && [ -f "$1" ] && sha256sum -- "$1" && printf %s "$2""#;
/// Makes the owner-only staging folder `$1` (a new one: `mkdir` fails on an
/// existing name), then prints the marker `$2`.
pub(crate) const MKDIR_SCRIPT: &str = r#"umask 077; mkdir -- "$1" && printf %s "$2""#;
/// Writes stdin to the staging copy `$1` (run through `exec-in`).
pub(crate) const STAGE_SCRIPT: &str = r#"umask 077; cat > "$1""#;
/// The in-place write, run by [`WRITE_SCRIPT`] or [`ROOT_WRITE_SCRIPT`] with
/// the staging copy already open on its stdin: checks again that `$1` is no
/// link (70) and a regular file (71), then copies stdin into it in place
/// (72 when that failed: the file may be cut). Prints `<code> <marker $2>`.
pub(crate) const INPLACE_SCRIPT: &str = r#"if [ -L "$1" ]; then r=70
elif [ ! -f "$1" ]; then r=71
elif cat > "$1"; then r=0
else r=72
fi
printf '%s %s' "$r" "$2""#;
/// The write as the user it already runs as (`run-as`, the shell user):
/// `$1` the file, `$2` the staging copy, `$3` [`INPLACE_SCRIPT`], `$4` the
/// marker. The staging copy is opened before the file is touched: 73 when
/// it can't be read (the file is untouched).
pub(crate) const WRITE_SCRIPT: &str = r#"[ -r "$2" ] || { printf '73 %s' "$4"; exit 0; }
sh -c "$3" sh "$1" "$4" < "$2""#;
/// The write as root (Research devices), with the arguments of
/// [`WRITE_SCRIPT`]. Between the checks and the write, whoever may change
/// any folder on the way to the file could swap it (or the file) for a
/// link, so:
/// - the path is pinned: it must be canonical (`readlink -f` gives it back
///   unchanged), else 74;
/// - every folder from `/` down to the parent is read (`stat -c '%u %a'`)
///   here, on the device, at write time. The write runs as the owner of the
///   deepest folder not owned by root (`su <uid>`, the staging copy opened
///   by root on its stdin), so a link leads only where that owner could
///   write anyway. Root writes only when root owns every folder and none
///   may be changed by its group or others. A root folder that may be
///   changed with no other owner below it, or an owner or mode that can't
///   be read, is 74 and nothing is written.
pub(crate) const ROOT_WRITE_SCRIPT: &str = r#"[ -r "$2" ] || { printf '73 %s' "$4"; exit 0; }
k=$4
no() { printf '74 %s' "$k"; exit 0; }
r=$(readlink -f -- "$1") || no
[ "$r" = "$1" ] || no
u=0; w=0; a=/; rest=${1#/}
while :; do
s=$(stat -c '%u %a' -- "$a") || no
o=${s%% *}; m=${s#* }
case $o in ''|*[!0-9]*) no;; esac
case $m in ''|*[!0-7]*) no;; esac
if [ "$o" != 0 ]; then u=$o; w=0
else case $m in *[2367]|*[2367]?) w=1;; esac
fi
case $rest in */*) ;; *) break;; esac
n=${rest%%/*}; rest=${rest#*/}
if [ "$a" = / ]; then a=/$n; else a=$a/$n; fi
done
[ "$w" = 0 ] || no
if [ "$u" = 0 ]; then
sh -c "$3" sh "$1" "$4" < "$2"
else
su "$u" sh -c "$3" sh "$1" "$4" < "$2"
fi"#;
/// Removes the staging folder `$1`, then prints the marker `$2`.
pub(crate) const RM_SCRIPT: &str = r#"rm -rf -- "$1"; printf %s "$2""#;
/// Removes an app's leftover staging folders in its cache folder `$1`
/// (`run-as`), then prints the marker `$2`.
pub(crate) const CACHE_SWEEP_SCRIPT: &str = r#"rm -rf -- "$1"/aemu-edit-*; printf %s "$2""#;
/// The device-up sweep of every leftover staging folder in
/// `/data/local/tmp`; prints the marker `$1`.
pub(crate) const SWEEP_SCRIPT: &str = r#"rm -rf -- /data/local/tmp/aemu-edit-*; printf %s "$1""#;

/// A request to write `bytes` to `path` (see `ToolCommand::SaveFile`).
#[derive(Clone, PartialEq, Eq)]
pub struct SaveRequest {
    /// The file that was opened (absolute).
    pub path: String,
    /// The new contents, at most [`EDIT_CAP`] bytes.
    pub bytes: crate::Content<Vec<u8>>,
    /// The SHA-256 (lower-case hex) of the file as it was opened.
    pub opened_sha256: String,
    /// Write even when the file changed on the device since it was opened
    /// (the user chose Overwrite anyway).
    pub overwrite_changed: bool,
    /// Keep the file's current bytes as a host backup first (the first
    /// write of a session).
    pub backup: bool,
    /// The files open in a viewer: their newest backup is never pruned.
    pub pinned: Vec<String>,
    /// The caller's number for this save; the answer echoes it.
    pub request: u64,
}

impl fmt::Debug for SaveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveRequest")
            .field("path_len", &self.path.len())
            .field("bytes", &self.bytes.len())
            .field("opened_sha256_len", &self.opened_sha256.len())
            .field("overwrite_changed", &self.overwrite_changed)
            .field("backup", &self.backup)
            .field("pinned", &self.pinned.len())
            .field("request", &self.request)
            .finish()
    }
}

/// The (device, path) pairs being saved or restored right now: a second
/// write of the same file is refused, never run alongside.
static WRITING: Mutex<Option<HashSet<(String, String)>>> = Mutex::new(None);

/// One running write of a file; ends on drop.
struct WriteSlot((String, String));

impl WriteSlot {
    fn take(device: &str, path: &str) -> Option<WriteSlot> {
        let mut set = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (device.to_owned(), path.to_owned());
        set.get_or_insert_with(HashSet::new)
            .insert(key.clone())
            .then_some(WriteSlot(key))
    }
}

impl Drop for WriteSlot {
    fn drop(&mut self) {
        let mut set = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = set.as_mut() {
            s.remove(&self.0);
        }
    }
}

/// A path the viewer may write: absolute, one line, no control character.
fn plain_path(path: &str) -> bool {
    validate_remote_path(path).is_ok() && !path.chars().any(char::is_control)
}

/// Lower-case hex SHA-256.
fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The staging folder for `access`: in the app's own `cache/` for `run-as`
/// (where the app may write), else in `/data/local/tmp`. Returns the
/// folder and, for `run-as`, the cache folder whose leftovers go first.
fn staging_dir(access: &DataAccess) -> (String, Option<String>) {
    let name = format!("{STAGING_PREFIX}{}", fresh_marker());
    match access {
        DataAccess::RunAs(package) => {
            let cache = format!("/data/data/{package}/cache");
            (format!("{cache}/{name}"), Some(cache))
        }
        DataAccess::Root | DataAccess::Shell => (format!("{TMP_STAGING_ROOT}/{name}"), None),
    }
}

/// How one device step ended.
enum Step {
    /// The marker came: what came before it.
    Done(Vec<u8>),
    /// The command ran but failed: its output (an error text).
    Refused(Vec<u8>),
    /// adb failed.
    Adb(aemu_adb::AdbError),
}

/// Runs `words` (a script and its arguments; the marker last) as `access`
/// through `exec-out`.
async fn step(
    t: &Target,
    access: &DataAccess,
    words: &[&str],
    marker: &str,
    cap: usize,
    timeout: Duration,
) -> Step {
    let argv = access.wrap(words);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    match t.adb.exec_out_bytes(&t.serial, &args, cap, timeout).await {
        Ok(out) => match read_marked(out.bytes.clone(), marker) {
            Some(body) => Step::Done(body),
            None => Step::Refused(out.bytes),
        },
        Err(e) => Step::Adb(e),
    }
}

/// A step's failure as a short plain text.
fn step_error(s: Step) -> String {
    match s {
        Step::Done(_) => String::new(),
        Step::Refused(out) => error_line(&out),
        Step::Adb(e) => e.to_string(),
    }
}

/// The SHA-256 of `path` on the device (a regular file, no link).
async fn device_sha(t: &Target, access: &DataAccess, path: &str) -> Result<String, String> {
    let marker = fresh_marker();
    let words = ["sh", "-c", SHA_SCRIPT, "sh", path, marker.as_str()];
    match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, HASH_TIMEOUT).await {
        Step::Done(body) => parse_hash("sha256sum", &body, 64),
        other => Err(step_error(other)),
    }
}

/// The staging folder on the device; removed by [`Staging::remove`], or,
/// when dropped before that (the save was aborted), by a spawned removal.
struct Staging {
    adb: Adb,
    serial: String,
    access: DataAccess,
    dir: String,
    armed: bool,
}

impl Staging {
    fn removal(&self) -> (Adb, String, Vec<String>, String) {
        let marker = fresh_marker();
        let argv = self
            .access
            .wrap(&["sh", "-c", RM_SCRIPT, "sh", &self.dir, &marker]);
        (self.adb.clone(), self.serial.clone(), argv, marker)
    }

    async fn run_removal((adb, serial, argv, marker): (Adb, String, Vec<String>, String)) {
        let args: Vec<&str> = argv.iter().map(String::as_str).collect();
        let done = adb
            .exec_out_bytes(&serial, &args, SMALL_OUTPUT_CAP, SMALL_TIMEOUT)
            .await
            .ok()
            .and_then(|out| read_marked(out.bytes, &marker));
        if done.is_none() {
            tracing::info!("an edit staging folder wasn't removed; the next device-up sweeps it");
        }
    }

    /// Removes the folder now.
    async fn remove(mut self) {
        self.armed = false;
        Self::run_removal(self.removal()).await;
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(Self::run_removal(self.removal()));
        }
    }
}

/// The answers of one save, built around its path and request number.
struct Answer<'a> {
    path: &'a str,
    request: u64,
    name: String,
}

impl Answer<'_> {
    fn failed(&self, error: UserError, touched: bool) -> ToolUpdate {
        ToolUpdate::SaveFailed {
            path: self.path.to_owned(),
            request: self.request,
            error,
            touched,
        }
    }

    /// Not saved and the file untouched: `next_step` says why.
    fn refused(&self, next_step: &str, details: impl Into<String>) -> ToolUpdate {
        self.failed(
            uerr(format!("Couldn't save {}", self.name), next_step, details),
            false,
        )
    }

    /// [`Self::refused`], boxed for a `Result`'s error.
    fn refused_boxed(&self, next_step: &str, details: impl Into<String>) -> Box<ToolUpdate> {
        Box::new(self.refused(next_step, details))
    }

    /// Written (or maybe written) in place, and then something failed.
    fn touched(&self, error: UserError) -> Box<ToolUpdate> {
        Box::new(self.failed(error, true))
    }

    fn conflict(&self) -> ToolUpdate {
        ToolUpdate::SaveConflict {
            path: self.path.to_owned(),
            request: self.request,
        }
    }
}

/// Writes `req.bytes` to `req.path` on `t` (the steps of the module's
/// documentation); backups go to `store` under `device`. Answers
/// `FileSaved`, `SaveConflict` or `SaveFailed`.
pub(crate) async fn save_on(
    t: &Target,
    store: &BackupStore,
    device: &str,
    req: SaveRequest,
) -> ToolUpdate {
    let a = Answer {
        path: &req.path,
        request: req.request,
        name: name_for_text(&req.path),
    };
    if !plain_path(&req.path) {
        return a.failed(bad_path(), false);
    }
    if req.bytes.len() > EDIT_CAP {
        return a.refused("Files over 4 MiB can't be saved from the viewer.", "");
    }
    if !req.overwrite_changed && !is_sha256(&req.opened_sha256) {
        return a.refused(
            "Open the file again, then save.",
            "No hash of the opened file",
        );
    }
    let path = req.path.as_str();
    let access = DataAccess::for_path(t, path);

    // The facts, read now: never trusted from earlier.
    let facts = match read_facts(t, &access, path).await {
        Ok(f) => f,
        Err((next_step, details)) => return a.refused(next_step, details),
    };
    if let Some(target) = &facts.link_target {
        return a.refused(
            &format!("This is a link to {target}; open the target to edit it"),
            "",
        );
    }
    if !facts.regular {
        return a.refused("Only a regular file can be saved.", "");
    }

    // Changed since it was opened?
    if !req.overwrite_changed {
        match device_sha(t, &access, path).await {
            Ok(sha) if sha == req.opened_sha256 => {}
            Ok(_) => return a.conflict(),
            Err(details) => {
                return a.refused(
                    "The file's hash couldn't be read on the device. Try again in a moment.",
                    details,
                );
            }
        }
    }

    // The backup: what is on the device now.
    let mut backup: Option<BackupInfo> = None;
    let mut pruned = 0;
    if req.backup {
        let current = match read_current(t, &access, path).await {
            Ok(bytes) => bytes,
            Err(details) => {
                return a.refused(
                    "The file couldn't be read for its backup, so nothing was written. Try again in a moment.",
                    details,
                );
            }
        };
        if current.len() > EDIT_CAP {
            // Longer than the viewer can hold: it changed.
            if !req.overwrite_changed {
                return a.conflict();
            }
            return a.refused(
                "The file on the device is now over 4 MiB, so it can't be backed up. Nothing was written.",
                "",
            );
        }
        if !req.overwrite_changed && sha256_hex(&current) != req.opened_sha256 {
            return a.conflict();
        }
        let (s, d, p, pins) = (
            store.clone(),
            device.to_owned(),
            path.to_owned(),
            req.pinned.clone(),
        );
        let put = tokio::task::spawn_blocking(move || s.put(&d, &p, &current, &pins)).await;
        match put {
            Ok(Ok((info, note))) => {
                backup = Some(info);
                pruned = note.removed;
            }
            Ok(Err(e)) => {
                return a.refused(
                    "The backup couldn't be kept on this computer, so nothing was written. Check the free space.",
                    e.kind().to_string(),
                );
            }
            Err(_) => {
                return a.refused("The backup couldn't be kept, so nothing was written.", "");
            }
        }
    }

    // Staging, the write and its check; the folder goes whatever happens.
    let (dir, cache) = staging_dir(&access);
    if let Some(cache) = &cache {
        // A leftover of this app's earlier save goes first.
        let marker = fresh_marker();
        let words = ["sh", "-c", CACHE_SWEEP_SCRIPT, "sh", cache, marker.as_str()];
        let _ = step(t, &access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await;
    }
    let staging = Staging {
        adb: t.adb.clone(),
        serial: t.serial.clone(),
        access: access.clone(),
        dir,
        armed: true,
    };
    let result = stage_and_write(t, &access, &staging.dir, path, &req.bytes, &a).await;
    staging.remove().await;
    match result {
        Ok(sha256) => ToolUpdate::FileSaved {
            path: req.path.clone(),
            request: req.request,
            sha256,
            backup,
            pruned,
        },
        Err(update) => *update,
    }
}

/// The facts of `path`, read now; the error is the next step and details.
async fn read_facts(
    t: &Target,
    access: &DataAccess,
    path: &str,
) -> Result<FileFacts, (&'static str, String)> {
    let marker = fresh_marker();
    let words = facts_args(path, &marker);
    match step(t, access, &words, &marker, FACTS_OUTPUT_CAP, FACTS_TIMEOUT).await {
        Step::Done(body) => parse_facts(&body).map_err(|BadFacts| {
            (
                "The device's answer about that file couldn't be read. Try again in a moment.",
                String::new(),
            )
        }),
        other @ Step::Refused(_) => Err((
            "The device couldn't read that file. Check that it still exists.",
            step_error(other),
        )),
        other => Err(("Try again in a moment.", step_error(other))),
    }
}

/// The file's current bytes, up to [`EDIT_CAP`] + 1 (one more than may be
/// kept, so a longer file shows).
async fn read_current(t: &Target, access: &DataAccess, path: &str) -> Result<Vec<u8>, String> {
    let cap = (EDIT_CAP + 1).to_string();
    let marker = fresh_marker();
    let words = file_head_args(path, &cap, &marker);
    let out_cap = EDIT_CAP + 1 + marker.len();
    match step(t, access, &words, &marker, out_cap, IO_TIMEOUT).await {
        Step::Done(bytes) => Ok(bytes),
        other => Err(step_error(other)),
    }
}

/// The in-place write may or may not have happened.
fn uncertain(name: &str, details: String) -> UserError {
    uerr(
        format!("Couldn't tell whether {name} was saved"),
        "Your edits are still open. Open the file again to see what it holds, or Restore backup brings back the original.",
        details,
    )
}

/// Makes the staging folder `dir`, sends `bytes` into it and checks them,
/// writes them into `path` in place and checks the file. The SHA-256 saved,
/// or the failure to answer with.
async fn stage_and_write(
    t: &Target,
    access: &DataAccess,
    dir: &str,
    path: &str,
    bytes: &[u8],
    a: &Answer<'_>,
) -> Result<String, Box<ToolUpdate>> {
    let marker = fresh_marker();
    let words = ["sh", "-c", MKDIR_SCRIPT, "sh", dir, marker.as_str()];
    match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(_) => {}
        other => {
            return Err(a.refused_boxed(
                "The copy to write couldn't be made on the device. Nothing was changed.",
                step_error(other),
            ));
        }
    }

    let staged = format!("{dir}/{STAGED_NAME}");
    let argv = access.wrap(&["sh", "-c", STAGE_SCRIPT, "sh", &staged]);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    if let Err(e) = t.adb.exec_in(&t.serial, &args, bytes, IO_TIMEOUT).await {
        return Err(a.refused_boxed(
            "The new contents couldn't be sent to the device. Nothing was changed.",
            e.to_string(),
        ));
    }
    // `exec-in` proves nothing: this is the only proof the bytes arrived.
    let want = sha256_hex(bytes);
    match device_sha(t, access, &staged).await {
        Ok(sha) if sha == want => {}
        Ok(_) => {
            return Err(a.refused_boxed(
                "The copy sent to the device didn't arrive whole. Nothing was changed; try again.",
                "",
            ));
        }
        Err(details) => {
            return Err(a.refused_boxed(
                "The copy sent to the device couldn't be checked. Nothing was changed; try again.",
                details,
            ));
        }
    }

    let marker = fresh_marker();
    // As root, the write runs as the folder's owner (see the script).
    let script = match access {
        DataAccess::Root => ROOT_WRITE_SCRIPT,
        DataAccess::Shell | DataAccess::RunAs(_) => WRITE_SCRIPT,
    };
    let words = [
        "sh",
        "-c",
        script,
        "sh",
        path,
        staged.as_str(),
        INPLACE_SCRIPT,
        marker.as_str(),
    ];
    let code = match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, IO_TIMEOUT).await {
        Step::Done(body) => String::from_utf8_lossy(&body).trim().to_owned(),
        other => return Err(a.touched(uncertain(&a.name, step_error(other)))),
    };
    match code.as_str() {
        "0" => {}
        "70" => {
            return Err(a.refused_boxed(
                "The file became a link since it was checked; nothing was written through it.",
                "",
            ));
        }
        "71" => {
            return Err(a.refused_boxed(
                "The file is no longer a regular file; nothing was written.",
                "",
            ));
        }
        "73" => {
            return Err(a.refused_boxed(
                "The copy on the device couldn't be read back. Nothing was changed; try again.",
                "",
            ));
        }
        "74" => {
            return Err(a.refused_boxed(
                "The folder can be changed by other apps; saving as root here isn't safe",
                "",
            ));
        }
        "72" => {
            return Err(a.touched(uerr(
                format!("Couldn't save {}", a.name),
                "Writing the file stopped part-way (the device may be out of space). Your edits are still open; Restore backup brings back the original.",
                "",
            )));
        }
        _ => return Err(a.touched(uncertain(&a.name, String::new()))),
    }

    match device_sha(t, access, path).await {
        Ok(sha) if sha == want => Ok(want),
        Ok(_) => Err(a.touched(uerr(
            "The file on the device doesn't match what was saved",
            "Your edits are still open. Save again, or Restore backup brings back the original.",
            "",
        ))),
        Err(details) => Err(a.touched(uerr(
            format!("Couldn't check {} after saving", a.name),
            "Your edits are still open. Open the file again to see what it holds, or Restore backup brings back the original.",
            details,
        ))),
    }
}

/// Why a backup couldn't be read: gone (not a backup of that path on that
/// device) or unreadable.
fn backup_error(e: Option<std::io::Error>) -> UserError {
    match e {
        None => uerr(
            "That backup isn't there any more",
            "Choose another backup of this file.",
            "",
        ),
        Some(e) => uerr(
            "That backup couldn't be read",
            "It may be damaged. Choose another backup of this file.",
            e.kind().to_string(),
        ),
    }
}

/// Backup `id`'s bytes, only when it is a backup of `path` on `device`.
async fn backup_bytes(
    store: &BackupStore,
    device: &str,
    path: &str,
    id: &BackupId,
) -> Result<Vec<u8>, UserError> {
    let (s, d, p, wanted) = (
        store.clone(),
        device.to_owned(),
        path.to_owned(),
        id.clone(),
    );
    tokio::task::spawn_blocking(move || {
        if !s.list(&d, &p).iter().any(|b| b.id == wanted) {
            return Err(None);
        }
        s.read(&d, &wanted).map_err(Some)
    })
    .await
    .unwrap_or_else(|_| Err(Some(std::io::Error::other("the read stopped"))))
    .map_err(backup_error)
}

/// Writes backup `id` of `path` back to the device: what is there now is
/// backed up first, and the write is a save with Overwrite anyway. Only a
/// backup taken of `path` on `device` is used.
pub(crate) async fn restore_on(
    t: &Target,
    store: &BackupStore,
    device: &str,
    path: &str,
    id: &BackupId,
    request: u64,
) -> ToolUpdate {
    let a = Answer {
        path,
        request,
        name: name_for_text(path),
    };
    if !plain_path(path) {
        return a.failed(bad_path(), false);
    }
    let bytes = match backup_bytes(store, device, path, id).await {
        Ok(bytes) => bytes,
        Err(e) => return a.failed(e, false),
    };
    let req = SaveRequest {
        path: path.to_owned(),
        bytes: bytes.into(),
        opened_sha256: String::new(),
        overwrite_changed: true,
        backup: true,
        pinned: vec![path.to_owned()],
        request,
    };
    save_on(t, store, device, req).await
}

/// The store of the core's backups.
fn store_of(core: &SharedCore) -> BackupStore {
    BackupStore::new(core.paths.backups.clone())
}

/// Refused while another save or restore of the same file runs.
fn busy(path: &str, request: u64) -> ToolUpdate {
    ToolUpdate::SaveFailed {
        path: path.to_owned(),
        request,
        error: uerr(
            "A save of this file is still running",
            "Wait for it to end, then try again.",
            "",
        ),
        touched: false,
    }
}

/// `SaveFile` on device `id`.
pub(crate) async fn save_file(core: &SharedCore, id: &str, req: SaveRequest) -> ToolUpdate {
    let Some(_slot) = WriteSlot::take(id, &req.path) else {
        return busy(&req.path, req.request);
    };
    match target(core, id).await {
        Ok(t) => {
            core.edit_sweeps.ensure_swept(&t, id).await;
            save_on(&t, &store_of(core), id, req).await
        }
        Err(error) => ToolUpdate::SaveFailed {
            path: req.path,
            request: req.request,
            error,
            touched: false,
        },
    }
}

/// `RestoreBackup` on device `id`.
pub(crate) async fn restore(
    core: &SharedCore,
    id: &str,
    path: String,
    backup: BackupId,
    request: u64,
) -> ToolUpdate {
    let Some(_slot) = WriteSlot::take(id, &path) else {
        return busy(&path, request);
    };
    match target(core, id).await {
        Ok(t) => {
            core.edit_sweeps.ensure_swept(&t, id).await;
            restore_on(&t, &store_of(core), id, &path, &backup, request).await
        }
        Err(error) => ToolUpdate::SaveFailed {
            path,
            request,
            error,
            touched: false,
        },
    }
}

/// `ListBackups`: `path`'s backups on device `id`, newest first.
pub(crate) async fn list_backups(core: &SharedCore, id: &str, path: String) -> ToolUpdate {
    let (s, d, p) = (store_of(core), id.to_owned(), path.clone());
    let list = tokio::task::spawn_blocking(move || s.list(&d, &p))
        .await
        .unwrap_or_default();
    ToolUpdate::Backups { path, list }
}

/// `ReadBackup`: the bytes of backup `backup` of `path` (only a backup of
/// that path on device `id`).
pub(crate) async fn read_backup(
    core: &SharedCore,
    id: &str,
    path: String,
    backup: BackupId,
) -> Result<ToolUpdate, UserError> {
    let bytes = backup_bytes(&store_of(core), id, &path, &backup).await?;
    Ok(ToolUpdate::BackupContent {
        path,
        id: backup,
        bytes: bytes.into(),
    })
}

/// Removes every leftover staging folder in `/data/local/tmp` (one fixed
/// script); `Err` when the device didn't confirm it.
pub(crate) async fn sweep_staging(t: &Target) -> Result<(), String> {
    let marker = fresh_marker();
    let words = ["sh", "-c", SWEEP_SCRIPT, "sh", marker.as_str()];
    let access = DataAccess::Shell;
    match step(t, &access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(_) => Ok(()),
        other => Err(step_error(other)),
    }
}

/// Per device, the adbd generation whose leftover staging folders were
/// swept. The sweep runs before the first save or restore of each device
/// run (and after each snapshot load, which starts a new generation), not
/// at the device-up itself: that would need `adb root` at every boot of a
/// Research device and race the other device-up jobs. Saves of one device
/// wait for its sweep, so a sweep never removes a save's own staging.
#[derive(Default)]
pub(crate) struct Sweeps {
    devices: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<u64>>>>>,
}

impl Sweeps {
    /// Device `device` came up: its next save sweeps first.
    pub(crate) fn device_up(&self, device: &str) {
        self.devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(device);
    }

    /// Sweeps `/data/local/tmp` on `t` unless that was done in its
    /// generation; a sweep the device didn't confirm stays due.
    pub(crate) async fn ensure_swept(&self, t: &Target, device: &str) {
        let slot = self
            .devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(device.to_owned())
            .or_default()
            .clone();
        let mut swept = slot.lock().await;
        if *swept == Some(t.generation) {
            return;
        }
        match sweep_staging(t).await {
            Ok(()) => *swept = Some(t.generation),
            Err(details) => {
                tracing::info!(device, details = %details, "edit staging sweep failed");
            }
        }
    }
}

/// Device `id` came up (a start, an attach or a snapshot load): leftover
/// staging folders of an earlier save are removed before its next save or
/// restore (see [`Sweeps`]).
pub(crate) fn on_device_up(core: &SharedCore, id: &str) {
    core.edit_sweeps.device_up(id);
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::filebackup::BackupStore;
    use crate::sha256_hex;
    use crate::tools::{Target, ToolUpdate};
    use aemu_adb::Adb;
    use aemu_avd::DeviceKind;
    use aemu_testkit::scripts::{AdbRule, scripted_adb};
    use std::path::{Path, PathBuf};

    const DEVICE: &str = "Phone";
    const FILE: &str = "/data/data/com.x/shared_prefs/a.xml";
    const OLD: &[u8] = b"<map>old</map>\n";
    const NEW: &[u8] = b"<map>new</map>\n";
    const REGULAR: &str = "15/regular file/660/u0_a1/u0_a1/1700000000";

    /// What the fake device answers at each step.
    struct Fake {
        /// The `stat` line of the facts.
        stat: String,
        /// The link target in the facts (empty: not a link).
        target: String,
        /// The file's bytes on the device before the write.
        current: Vec<u8>,
        /// The staging copy's SHA-256 (default: of what is sent).
        staged: Option<String>,
        /// What the in-place script prints as its code.
        write: &'static str,
        /// The file's SHA-256 after the write (default: of what is sent).
        after: Option<String>,
        mkdir_ok: bool,
    }

    impl Default for Fake {
        fn default() -> Self {
            Fake {
                stat: REGULAR.to_owned(),
                target: String::new(),
                current: OLD.to_vec(),
                staged: None,
                write: "0",
                after: None,
                mkdir_ok: true,
            }
        }
    }

    /// The fake's rules for `f` when `sent` is what Save sends. The state
    /// (whether the in-place write ran, what was staged) lives in `dir`.
    fn rules(dir: &Path, f: &Fake, sent: &[u8]) -> Vec<AdbRule> {
        let d = dir.display();
        std::fs::write(dir.join("current.bin"), &f.current).unwrap();
        let cur = sha256_hex(&f.current);
        let staged = f.staged.clone().unwrap_or_else(|| sha256_hex(sent));
        let after = f.after.clone().unwrap_or_else(|| sha256_hex(sent));
        let last = r#"eval "m=\${$#}""#;
        let mkdir = if f.mkdir_ok {
            format!(r#"{last}; printf %s "$m""#)
        } else {
            "echo 'mkdir: No space left on device'".to_owned()
        };
        vec![
            AdbRule::ok("*exec-in*", "").then(&format!("cat > '{d}/staged.bin'")),
            AdbRule::ok("*r=70*", "").then(&format!(
                r#"{last}; case {w} in 0|72) : > '{d}/written';; esac; printf '%s %s' {w} "$m""#,
                w = f.write
            )),
            AdbRule::ok("*readlink*", "").then(&format!(
                r#"{last}; printf '%s\0%s\0%s\0%s' '{}' '' '{}' "$m""#,
                f.stat, f.target
            )),
            AdbRule::ok("*sha256sum*", "").then(&format!(
                r#"{last}; eval "p=\${{$(($# - 1))}}"
case "$p" in *aemu-edit-*) h='{staged}';; *) if [ -f '{d}/written' ]; then h='{after}'; else h='{cur}'; fi;; esac
printf '%s  %s\n%s' "$h" "$p" "$m""#
            )),
            AdbRule::ok("*\"head -c\"*", "")
                .then(&format!(r#"cat '{d}/current.bin'; {last}; printf %s "$m""#)),
            AdbRule::ok("*\"rm -rf\"*", "").then(&format!(r#"{last}; printf %s "$m""#)),
            AdbRule::ok("*mkdir*", "").then(&mkdir),
        ]
    }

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

    /// The device calls in order, by what each runs.
    fn kinds(log: &Path) -> Vec<&'static str> {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        text.split("-P\n5137\n")
            .filter(|c| !c.is_empty())
            .map(|c| {
                if c.contains("\nexec-in\n") {
                    "exec-in"
                } else if c.contains("r=70") {
                    "write"
                } else if c.contains("readlink") {
                    "facts"
                } else if c.contains("sha256sum") {
                    "sha"
                } else if c.contains("head -c") {
                    "read"
                } else if c.contains("aemu-edit-*") {
                    "sweep"
                } else if c.contains("rm -rf") {
                    "rm"
                } else if c.contains("mkdir") {
                    "mkdir"
                } else {
                    "other"
                }
            })
            .collect()
    }

    fn log_text(log: &Path) -> String {
        std::fs::read_to_string(log).unwrap_or_default()
    }

    fn request(bytes: &[u8], backup: bool) -> SaveRequest {
        SaveRequest {
            path: FILE.to_owned(),
            bytes: bytes.to_vec().into(),
            opened_sha256: sha256_hex(OLD),
            overwrite_changed: false,
            backup,
            pinned: vec![FILE.to_owned()],
            request: 7,
        }
    }

    struct Run {
        update: ToolUpdate,
        kinds: Vec<&'static str>,
        log: String,
        store: BackupStore,
        dir: tempfile::TempDir,
    }

    async fn run_save(f: Fake, req: SaveRequest, kind: DeviceKind) -> Run {
        let dir = tempfile::tempdir().unwrap();
        let rules = rules(dir.path(), &f, &req.bytes);
        let (t, log) = target_with(dir.path(), &rules, kind);
        let store = BackupStore::new(dir.path().join("backups"));
        let update = save_on(&t, &store, DEVICE, req).await;
        Run {
            update,
            kinds: kinds(&log),
            log: log_text(&log),
            store,
            dir,
        }
    }

    fn failed(u: &ToolUpdate) -> (&aemu_sdk::UserError, bool) {
        match u {
            ToolUpdate::SaveFailed {
                path,
                request,
                error,
                touched,
            } => {
                assert_eq!(path, FILE);
                assert_eq!(*request, 7);
                (error, *touched)
            }
            other => panic!("expected SaveFailed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn save_happy_path_order() {
        let r = run_save(Fake::default(), request(NEW, true), DeviceKind::Research).await;
        assert_eq!(
            r.kinds,
            [
                "facts", "sha", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        match &r.update {
            ToolUpdate::FileSaved {
                path,
                request,
                sha256,
                backup,
                pruned,
            } => {
                assert_eq!(path, FILE);
                assert_eq!(*request, 7);
                assert_eq!(sha256, &sha256_hex(NEW));
                let b = backup.as_ref().expect("a backup was made");
                assert_eq!(b.path, FILE);
                assert_eq!(b.sha256, sha256_hex(OLD));
                assert_eq!(*pruned, 0);
                assert_eq!(r.store.read(DEVICE, &b.id).unwrap(), OLD);
            }
            other => panic!("expected FileSaved, got {other:?}"),
        }
        // The bytes were staged as sent, under a random staging folder.
        assert_eq!(std::fs::read(r.dir.path().join("staged.bin")).unwrap(), NEW);
        assert!(r.log.contains("/data/local/tmp/aemu-edit-"), "{}", r.log);
        assert!(r.log.contains("umask 077"), "{}", r.log);
        // Every path is its own argument after the script.
        assert!(r.log.contains(&format!("'{FILE}'")), "{}", r.log);
    }

    #[tokio::test]
    async fn no_backup_when_not_first_write() {
        let r = run_save(Fake::default(), request(NEW, false), DeviceKind::Research).await;
        assert_eq!(
            r.kinds,
            [
                "facts", "sha", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        match &r.update {
            ToolUpdate::FileSaved { backup, .. } => assert!(backup.is_none()),
            other => panic!("expected FileSaved, got {other:?}"),
        }
        assert!(r.store.list(DEVICE, FILE).is_empty());
    }

    #[tokio::test]
    async fn changed_on_device_answers_conflict() {
        let f = Fake {
            current: b"changed by the app\n".to_vec(),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        match &r.update {
            ToolUpdate::SaveConflict { path, request } => {
                assert_eq!(path, FILE);
                assert_eq!(*request, 7);
            }
            other => panic!("expected SaveConflict, got {other:?}"),
        }
        assert_eq!(r.kinds, ["facts", "sha"], "nothing written");
        assert!(r.store.list(DEVICE, FILE).is_empty());
        assert_eq!(
            CHANGED_ON_DEVICE,
            "This file changed on the device since you opened it"
        );
    }

    #[tokio::test]
    async fn overwrite_anyway_skips_conflict_and_backs_up_device_version() {
        let current = b"changed by the app\n".to_vec();
        let f = Fake {
            current: current.clone(),
            ..Fake::default()
        };
        let mut req = request(NEW, true);
        req.overwrite_changed = true;
        let r = run_save(f, req, DeviceKind::Research).await;
        assert_eq!(
            r.kinds,
            [
                "facts", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        match &r.update {
            ToolUpdate::FileSaved { backup, .. } => {
                let b = backup.as_ref().expect("backed up");
                assert_eq!(r.store.read(DEVICE, &b.id).unwrap(), current);
            }
            other => panic!("expected FileSaved, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn link_is_refused_with_target() {
        let f = Fake {
            stat: "20/symbolic link/777/root/root/1700000000".to_owned(),
            target: "/data/user_de/0/com.x/a.xml".to_owned(),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched);
        assert_eq!(
            e.next_step,
            "This is a link to /data/user_de/0/com.x/a.xml; open the target to edit it"
        );
        assert_eq!(r.kinds, ["facts"]);
        // Not regular (a folder) is refused too.
        let f = Fake {
            stat: "4096/directory/771/u0_a1/u0_a1/1700000000".to_owned(),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched);
        assert!(e.next_step.contains("regular file"), "{e:?}");
        assert_eq!(r.kinds, ["facts"]);
    }

    #[tokio::test]
    async fn became_link_at_write_time_is_refused() {
        let f = Fake {
            write: "70",
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched, "nothing was written");
        assert!(e.next_step.contains("link"), "{e:?}");
        assert_eq!(r.kinds.last(), Some(&"rm"));
        // Not regular any more (71) is refused the same way.
        let f = Fake {
            write: "71",
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (_, touched) = failed(&r.update);
        assert!(!touched);
    }

    #[tokio::test]
    async fn staging_hash_mismatch_fails_before_touching_file() {
        let f = Fake {
            staged: Some("0".repeat(64)),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (_, touched) = failed(&r.update);
        assert!(!touched);
        assert_eq!(
            r.kinds,
            ["facts", "sha", "read", "mkdir", "exec-in", "sha", "rm"]
        );
        assert!(!r.kinds.contains(&"write"));
    }

    #[tokio::test]
    async fn disk_full_in_place_keeps_edits_and_offers_restore() {
        let f = Fake {
            write: "72",
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(touched, "Restore backup is offered");
        assert!(e.next_step.contains("Restore backup"), "{e:?}");
        assert_eq!(r.kinds.last(), Some(&"rm"));
        // The backup made before is kept.
        assert_eq!(r.store.list(DEVICE, FILE).len(), 1);
    }

    #[tokio::test]
    async fn final_hash_mismatch_says_so() {
        let f = Fake {
            after: Some("f".repeat(64)),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(touched);
        assert_eq!(
            e.title,
            "The file on the device doesn't match what was saved"
        );
        assert_eq!(
            r.kinds,
            [
                "facts", "sha", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
    }

    #[tokio::test]
    async fn staging_removed_on_every_failure() {
        let cases = [
            Fake {
                write: "70",
                ..Fake::default()
            },
            Fake {
                write: "71",
                ..Fake::default()
            },
            Fake {
                write: "72",
                ..Fake::default()
            },
            Fake {
                // An answer that is no known code.
                write: "x9",
                ..Fake::default()
            },
            Fake {
                staged: Some("0".repeat(64)),
                ..Fake::default()
            },
            Fake {
                after: Some("f".repeat(64)),
                ..Fake::default()
            },
            Fake {
                mkdir_ok: false,
                ..Fake::default()
            },
        ];
        for f in cases {
            let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
            failed(&r.update);
            assert_eq!(r.kinds.last(), Some(&"rm"), "{:?}", r.kinds);
            assert_eq!(r.kinds.iter().filter(|k| **k == "rm").count(), 1);
        }
    }

    #[tokio::test]
    async fn run_as_stages_in_app_cache() {
        let r = run_save(Fake::default(), request(NEW, true), DeviceKind::PlayStore).await;
        assert!(
            matches!(r.update, ToolUpdate::FileSaved { .. }),
            "{:?}",
            r.update
        );
        assert_eq!(
            r.kinds,
            [
                "facts", "sha", "read", "sweep", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        // Every call runs as the app.
        let calls: Vec<&str> = r
            .log
            .split("-P\n5137\n")
            .filter(|c| !c.is_empty())
            .collect();
        for c in &calls {
            assert!(c.contains("run-as") && c.contains("com.x"), "{c}");
        }
        // The leftover sweep names the app's cache, the staging is inside it.
        let sweep = calls[3];
        assert!(sweep.contains("'/data/data/com.x/cache'"), "{sweep}");
        let staging = |c: &str| -> String {
            let at = c
                .find("/data/data/com.x/cache/aemu-edit-")
                .expect("staging path");
            c[at..at + "/data/data/com.x/cache/aemu-edit-".len() + 16].to_owned()
        };
        let made = staging(calls[4]);
        let hex = &made["/data/data/com.x/cache/aemu-edit-".len()..];
        assert_eq!(hex.len(), 16);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{hex}");
        assert_eq!(staging(calls[9]), made, "the same folder is removed");
        assert!(!r.log.contains("/data/local/tmp"), "{}", r.log);
    }

    #[tokio::test]
    async fn save_refuses_newline_path() {
        for bad in [
            "/sdcard/a\nb",
            "/sdcard/a\rb",
            "/sdcard/a\u{1b}b",
            "relative/a",
            "/sdcard/a\u{7f}",
        ] {
            let mut req = request(NEW, true);
            req.path = bad.to_owned();
            let dir = tempfile::tempdir().unwrap();
            let (t, log) = target_with(dir.path(), &[], DeviceKind::Research);
            let store = BackupStore::new(dir.path().join("backups"));
            match save_on(&t, &store, DEVICE, req).await {
                ToolUpdate::SaveFailed {
                    path,
                    error,
                    touched,
                    ..
                } => {
                    assert_eq!(path, bad);
                    assert!(!touched);
                    assert_eq!(error.title, "That isn't a device path");
                }
                other => panic!("expected SaveFailed, got {other:?}"),
            }
            assert!(kinds(&log).is_empty(), "no device call for {bad:?}");
        }
    }

    #[tokio::test]
    async fn restore_backs_up_current_then_writes_backup_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let store = BackupStore::new(dir.path().join("backups"));
        let (kept, _) = store.put(DEVICE, FILE, OLD, &[]).unwrap();
        // The device has the saved version now.
        let f = Fake {
            current: NEW.to_vec(),
            ..Fake::default()
        };
        let rules = rules(dir.path(), &f, OLD);
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let u = restore_on(&t, &store, DEVICE, FILE, &kept.id, 9).await;
        match &u {
            ToolUpdate::FileSaved {
                request,
                sha256,
                backup,
                ..
            } => {
                assert_eq!(*request, 9);
                assert_eq!(sha256, &sha256_hex(OLD));
                let b = backup.as_ref().expect("what it replaced is kept");
                assert_eq!(store.read(DEVICE, &b.id).unwrap(), NEW);
            }
            other => panic!("expected FileSaved, got {other:?}"),
        }
        assert_eq!(std::fs::read(dir.path().join("staged.bin")).unwrap(), OLD);
        assert_eq!(
            kinds(&log),
            [
                "facts", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        assert_eq!(store.list(DEVICE, FILE).len(), 2);
        // A backup of another file is refused, and nothing runs.
        let other = store.put(DEVICE, "/sdcard/other", OLD, &[]).unwrap().0;
        let before = kinds(&log).len();
        let u = restore_on(&t, &store, DEVICE, FILE, &other.id, 10).await;
        let ToolUpdate::SaveFailed { touched, .. } = u else {
            panic!("expected SaveFailed, got {u:?}");
        };
        assert!(!touched);
        assert_eq!(kinds(&log).len(), before);
    }

    #[tokio::test]
    async fn device_up_sweeps_staging() {
        let dir = tempfile::tempdir().unwrap();
        let rules = rules(dir.path(), &Fake::default(), NEW);
        let (mut t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let store = BackupStore::new(dir.path().join("backups"));
        let sweeps = Sweeps::default();
        // The first save of a device run sweeps first, the next one doesn't.
        sweeps.ensure_swept(&t, DEVICE).await;
        save_on(&t, &store, DEVICE, request(NEW, false)).await;
        sweeps.ensure_swept(&t, DEVICE).await;
        assert_eq!(
            kinds(&log),
            [
                "sweep", "facts", "sha", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        let text = log_text(&log);
        assert!(
            text.contains("rm -rf -- /data/local/tmp/aemu-edit-*"),
            "{text}"
        );
        assert!(SWEEP_SCRIPT.contains("/data/local/tmp/aemu-edit-*"));
        // A device-up makes it due again; so does a new adbd generation.
        sweeps.device_up(DEVICE);
        sweeps.ensure_swept(&t, DEVICE).await;
        sweeps.ensure_swept(&t, DEVICE).await;
        t.generation += 1;
        sweeps.ensure_swept(&t, DEVICE).await;
        let swept = kinds(&log).iter().filter(|k| **k == "sweep").count();
        assert_eq!(swept, 3);
        // Another device has its own.
        sweeps.ensure_swept(&t, "Other").await;
        let swept = kinds(&log).iter().filter(|k| **k == "sweep").count();
        assert_eq!(swept, 4);
        // A sweep the device didn't confirm stays due.
        let dir = tempfile::tempdir().unwrap();
        let (t, log) = target_with(dir.path(), &[], DeviceKind::Research);
        let sweeps = Sweeps::default();
        sweeps.ensure_swept(&t, DEVICE).await;
        sweeps.ensure_swept(&t, DEVICE).await;
        assert_eq!(kinds(&log), ["sweep", "sweep"]);
    }

    #[test]
    fn debug_of_save_request_shows_lengths() {
        let req = SaveRequest {
            path: "/sdcard/secret-name.txt".to_owned(),
            bytes: b"token=hunter2".to_vec().into(),
            opened_sha256: sha256_hex(b"x"),
            overwrite_changed: true,
            backup: false,
            pinned: vec!["/sdcard/pinned-name".to_owned()],
            request: 3,
        };
        let text = format!("{req:?}");
        for hidden in ["hunter2", "secret-name", "pinned-name", &sha256_hex(b"x")] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(text.contains("13"), "{text}");
        let cmd = crate::tools::ToolCommand::SaveFile(req);
        assert!(!format!("{cmd:?}").contains("hunter2"));
    }

    /// The scripts parse as shell, and the in-place script, run with the
    /// host's shell on real files, refuses a link and a folder, writes in
    /// place, and tells a staging copy it couldn't read.
    #[test]
    fn the_write_script_runs_on_the_host() {
        for script in [
            INPLACE_SCRIPT,
            WRITE_SCRIPT,
            ROOT_WRITE_SCRIPT,
            SHA_SCRIPT,
            MKDIR_SCRIPT,
            STAGE_SCRIPT,
            RM_SCRIPT,
        ] {
            let out = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .output()
                .unwrap();
            assert!(out.status.success(), "{script}: {out:?}");
            assert!(!script.contains("$0"), "{script}");
        }
        let dir = tempfile::tempdir().unwrap();
        let run = |file: &Path, staged: &Path| -> String {
            run_write(WRITE_SCRIPT, file, staged, None).0
        };
        let file = dir.path().join("a.xml");
        let staged = dir.path().join("staged");
        std::fs::write(&file, OLD).unwrap();
        std::fs::write(&staged, NEW).unwrap();
        assert_eq!(run(&file, &staged), "0 MK");
        assert_eq!(std::fs::read(&file).unwrap(), NEW);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        std::fs::write(&staged, b"x").unwrap();
        assert_eq!(run(&link, &staged), "70 MK");
        assert_eq!(std::fs::read(&file).unwrap(), NEW, "not written through");
        assert_eq!(run(dir.path(), &staged), "71 MK");
        assert_eq!(run(&file, &dir.path().join("missing")), "73 MK");
        assert_eq!(std::fs::read(&file).unwrap(), NEW, "not truncated");
    }

    /// Runs a write script (`$1` file, `$2` staging copy, `$3` the in-place
    /// script, `$4` the marker `MK`) with the host's shell. With
    /// `Some(table)`, `stat` is a stand-in (macOS has no `stat -c`) that
    /// answers `<uid> <mode>` for each folder of `table` and `0 755` (root,
    /// safe) for any other, and `su` one that records its arguments and
    /// runs the rest. Returns the output and what `su` was given (empty
    /// when it didn't run). Paths must be canonical (`readlink -f`).
    fn run_write(
        script: &str,
        file: &Path,
        staged: &Path,
        folders: Option<&[(&Path, &str, &str)]>,
    ) -> (String, String) {
        use std::os::unix::fs::PermissionsExt;
        let tools = tempfile::tempdir().unwrap();
        let su_log = tools.path().join("su.log");
        let mut cmd = std::process::Command::new("sh");
        cmd.args([
            "-c",
            script,
            "sh",
            file.to_str().unwrap(),
            staged.to_str().unwrap(),
            INPLACE_SCRIPT,
            "MK",
        ]);
        if let Some(folders) = folders {
            let table = tools.path().join("folders");
            let rows: String = folders
                .iter()
                .map(|(p, u, m)| format!("{}|{u}|{m}\n", p.display()))
                .collect();
            std::fs::write(&table, rows).unwrap();
            let stub = |name: &str, body: &str| {
                let p = tools.path().join(name);
                std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            };
            stub(
                "stat",
                &format!(
                    "[ \"$2\" = '%u %a' ] || exit 1\nwhile IFS='|' read -r p u m; do [ \"$p\" = \"$4\" ] && {{ printf '%s %s\\n' \"$u\" \"$m\"; exit 0; }}; done < '{}'\necho '0 755'",
                    table.display()
                ),
            );
            stub(
                "su",
                &format!(
                    "printf '%s\\n' \"$*\" > '{}'; shift; exec \"$@\"",
                    su_log.display()
                ),
            );
            cmd.env(
                "PATH",
                format!(
                    "{}:{}",
                    tools.path().display(),
                    std::env::var("PATH").unwrap()
                ),
            );
        }
        let out = cmd.output().unwrap();
        (
            String::from_utf8(out.stdout).unwrap(),
            std::fs::read_to_string(&su_log).unwrap_or_default(),
        )
    }

    /// A canonical temporary folder (macOS's temporary folder is behind a
    /// link) with `<root>/app/sub/a.xml` and a staging copy.
    struct Tree {
        _dir: tempfile::TempDir,
        root: PathBuf,
        app: PathBuf,
        sub: PathBuf,
        file: PathBuf,
        staged: PathBuf,
    }

    fn tree() -> Tree {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let app = root.join("app");
        let sub = app.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let file = sub.join("a.xml");
        let staged = root.join("staged");
        std::fs::write(&file, OLD).unwrap();
        std::fs::write(&staged, NEW).unwrap();
        Tree {
            _dir: dir,
            root,
            app,
            sub,
            file,
            staged,
        }
    }

    /// As root, the write in a folder an app owns runs as that app (`su
    /// <uid>`), so a link swapped in can only lead where the app could
    /// write anyway.
    #[test]
    fn root_write_in_app_folder_runs_as_folder_owner() {
        let t = tree();
        let folders: &[(&Path, &str, &str)] = &[(&t.sub, "10123", "771")];
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
        assert_eq!(out, "0 MK");
        assert!(su.starts_with("10123 sh -c "), "{su}");
        assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
        // The root write script is what a Research save sends; it carries
        // the in-place script as an argument.
        assert!(ROOT_WRITE_SCRIPT.contains(r#"su "$u" sh -c "$3""#));
        assert!(ROOT_WRITE_SCRIPT.contains("readlink -f"));
    }

    /// An app that owns a folder higher up could swap the folders below it
    /// for links: the write runs as that app even when root owns the
    /// parent; a root folder below it that others may change refuses.
    #[test]
    fn ancestor_owned_by_app_runs_as_that_uid() {
        let t = tree();
        let folders: &[(&Path, &str, &str)] = &[(&t.app, "10123", "771"), (&t.sub, "0", "755")];
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
        assert_eq!(out, "0 MK");
        assert!(su.starts_with("10123 sh -c "), "{su}");
        assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
        // The deepest non-root owner wins.
        std::fs::write(&t.file, OLD).unwrap();
        let folders: &[(&Path, &str, &str)] = &[(&t.app, "10123", "771"), (&t.sub, "2000", "771")];
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
        assert_eq!(out, "0 MK");
        assert!(su.starts_with("2000 sh -c "), "{su}");
        // A writable root folder below the app's: nobody takes over.
        std::fs::write(&t.file, OLD).unwrap();
        let folders: &[(&Path, &str, &str)] = &[(&t.app, "10123", "771"), (&t.sub, "0", "777")];
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
        assert_eq!(out, "74 MK");
        assert_eq!(su, "");
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD);
        // A writable root folder above an owned one: the owner takes over
        // (as with the sticky, shell-owned /data/local/tmp).
        let folders: &[(&Path, &str, &str)] = &[(&t.root, "0", "1777"), (&t.app, "2000", "771")];
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
        assert_eq!(out, "0 MK");
        assert!(su.starts_with("2000 sh -c "), "{su}");
    }

    #[test]
    fn all_root_only_ancestors_write_as_root() {
        let t = tree();
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(&[]));
        assert_eq!(out, "0 MK");
        assert_eq!(su, "", "no su when root owns every folder");
        assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
    }

    #[test]
    fn non_canonical_path_refused_74() {
        let t = tree();
        let link = t.root.join("link");
        std::os::unix::fs::symlink(&t.app, &link).unwrap();
        let through_link = link.join("sub").join("a.xml");
        let dotted = PathBuf::from(format!("{}/./a.xml", t.sub.display()));
        let doubled = PathBuf::from(format!("{}//a.xml", t.sub.display()));
        let up = PathBuf::from(format!("{}/../sub/a.xml", t.sub.display()));
        for p in [&through_link, &dotted, &doubled, &up] {
            let (out, su) = run_write(ROOT_WRITE_SCRIPT, p, &t.staged, Some(&[]));
            assert_eq!(out, "74 MK", "{}", p.display());
            assert_eq!(su, "");
        }
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD, "untouched");
    }

    #[test]
    fn root_write_in_world_writable_root_folder_refused() {
        let t = tree();
        for mode in ["777", "1777", "775", "771", "2770", "757"] {
            let folders: &[(&Path, &str, &str)] = &[(&t.sub, "0", mode)];
            let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
            assert_eq!(out, "74 MK", "{mode}");
            assert_eq!(su, "", "{mode}");
            assert_eq!(std::fs::read(&t.file).unwrap(), OLD, "untouched for {mode}");
        }
        // An owner or mode that isn't a plain number is refused the same way.
        for (uid, mode) in [("", "755"), ("root", "755"), ("0", "")] {
            let folders: &[(&Path, &str, &str)] = &[(&t.sub, uid, mode)];
            let (out, _) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders));
            assert_eq!(out, "74 MK", "{uid:?} {mode:?}");
        }
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD);
    }

    /// The save answers 74 with the reason, the file untouched.
    #[tokio::test]
    async fn unsafe_folder_answer_is_a_refusal() {
        let f = Fake {
            write: "74",
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched);
        assert_eq!(
            e.next_step,
            "The folder can be changed by other apps; saving as root here isn't safe"
        );
        assert_eq!(r.kinds.last(), Some(&"rm"));
    }

    /// Research (root) saves send the root write script; `run-as` and
    /// shell saves send the plain one, which never uses `su`.
    #[tokio::test]
    async fn run_as_write_unchanged() {
        let write_call = |r: &Run| -> String {
            r.log
                .split("-P\n5137\n")
                .find(|c| c.contains("r=70"))
                .expect("a write call")
                .to_owned()
        };
        let r = run_save(Fake::default(), request(NEW, true), DeviceKind::PlayStore).await;
        assert!(
            matches!(r.update, ToolUpdate::FileSaved { .. }),
            "{:?}",
            r.update
        );
        let w = write_call(&r);
        assert!(
            w.contains("run-as\ncom.x") || w.contains("'run-as' 'com.x'"),
            "{w}"
        );
        assert!(
            !w.contains("readlink -f") && !w.contains("su \"$u\""),
            "{w}"
        );
        let mut req = request(NEW, true);
        req.path = "/sdcard/a.xml".into();
        let r = run_save(Fake::default(), req, DeviceKind::PlayStore).await;
        let w = write_call(&r);
        assert!(!w.contains("run-as") && !w.contains("readlink -f"), "{w}");
        let r = run_save(Fake::default(), request(NEW, true), DeviceKind::Research).await;
        let w = write_call(&r);
        assert!(w.contains("readlink -f") && w.contains("su \"$u\""), "{w}");
    }
}
