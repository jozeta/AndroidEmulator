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
//! `cache/` before that app's next save, both only once untouched for an
//! hour; a live staging keeps its folders fresh (see
//! [`CACHE_SWEEP_SCRIPT`]), so a sweep never removes a live save's folder.
//!
//! Every device command is one quoted line through `device_argv`, with each
//! path its own argument. Device output is hostile: only a marker, a code
//! or a hash is read from it. Nothing here logs a path or content.
#![deny(clippy::indexing_slicing)]

use super::access::{DataAccess, SHARED_AS_ROOT};
use super::fileread::{
    BadFacts, EDIT_CAP, FACTS_OUTPUT_CAP, FACTS_TIMEOUT, FileFacts, error_line, facts_args,
    file_head_args, is_database_file, parse_facts,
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
pub(crate) const TMP_STAGING_ROOT: &str = "/data/local/tmp";
/// The staging copy's name inside its folder.
const STAGED_NAME: &str = "f";

/// The longest a device hash may take: of a file the viewer saves (at most
/// [`EDIT_CAP`]) or of a staged database file (at most 256 MiB).
const HASH_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest the backup read, the staging write or the in-place write may
/// take.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(120);
/// The longest a small step (a folder made or removed) may take.
pub(crate) const SMALL_TIMEOUT: Duration = Duration::from_secs(30);
/// The most output a hash, a code or a small step may give.
pub(crate) const SMALL_OUTPUT_CAP: usize = 8 * 1024;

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
/// link (70), a regular file (71) and writable by this user (77: it belongs
/// to someone else, nothing written), then copies stdin into it in place
/// (72 when that failed: the file may be cut). Prints `<code> <marker $2>`.
pub(crate) const INPLACE_SCRIPT: &str = r#"if [ -L "$1" ]; then r=70
elif [ ! -f "$1" ]; then r=71
elif [ ! -w "$1" ]; then r=77
elif cat > "$1"; then r=0
else r=72
fi
printf '%s %s' "$r" "$2""#;
/// The write as the user it already runs as (`run-as`, the shell user):
/// `$1` the file, `$2` the staging copy, `$3` the inner script
/// ([`INPLACE_SCRIPT`], or a database save's), `$4` the marker, `$5` and
/// `$6` passed on to the inner script as its `$3` and `$4` (empty for a
/// text save; a database save's package and app uid). The staging copy is
/// opened before the file is touched: 73 when it can't be read (the file is
/// untouched).
pub(crate) const WRITE_SCRIPT: &str = r#"[ -r "$2" ] || { printf '73 %s' "$4"; exit 0; }
sh -c "$3" sh "$1" "$4" "$5" "$6" < "$2""#;
/// The write as root (Research devices), with the arguments of
/// [`WRITE_SCRIPT`] (`$5` and `$6` passed on the same way); `$1` is the
/// canonical path the host resolved first.
/// Between the checks and the write, whoever may change a folder on the way
/// could swap it (or the file) for a link, so:
/// - the path is pinned: it must still be canonical (`readlink -f` gives it
///   back unchanged), else 75;
/// - the script then holds the parent folder itself (`cd -P`, checked with
///   `pwd -P`, else 75) and writes `./<name>` from inside it. A folder
///   higher up swapped from now on no longer matters, so only the parent is
///   checked (`stat -c '%u %g %a' .`, here, on the device, at write time);
///   an owner, group or mode that can't be read is 76;
/// - only root or the parent's owner may change its entries, else 74:
///   others may not write it, nor may a group other than the owner's own
///   (or, for an app, its cache group), unless the sticky bit is set; then
///   the file itself must belong to root or that owner (no one else can
///   then rename or remove it);
/// - a resolved path in shared storage (outside `Android/data` and
///   `Android/obb`) is never written as root: 82 (`aemu_adb::root_shared_fn`;
///   the host refuses it first when the resolved path shows it);
/// - the write runs as the parent's owner (`su <uid>`, keeping the working
///   folder and the staging copy root opened on its stdin), or as root
///   when root owns the parent, so a link leads only where the writer could
///   write anyway.
pub(crate) const ROOT_WRITE_SCRIPT: &str = concat!(
    aemu_adb::root_shared_fn!(),
    r#"[ -r "$2" ] || { printf '73 %s' "$4"; exit 0; }
k=$4
no() { printf '%s %s' "$1" "$k"; exit 0; }
r=$(readlink -f -- "$1") || no 75
[ "$r" = "$1" ] || no 75
d=${1%/*}; [ -n "$d" ] || d=/
n=./${1##*/}
cd -P -- "$d" 2>/dev/null || no 75
[ "$(pwd -P)" = "$d" ] || no 75
aemu_rs "$d/${n#./}" && no 82
s=$(stat -c '%u %g %a' -- .) || no 76
o=${s%% *}; s=${s#* }; g=${s%% *}; m=${s#* }
case $o in ''|*[!0-9]*|??????????*) no 76;; esac
case $g in ''|*[!0-9]*|??????????*) no 76;; esac
case $m in [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;; *) no 76;; esac
t=0
case $m in [1357]???) t=1;; esac
case $m in *[2367]) [ "$t" = 1 ] || no 74;; esac
case $m in *[2367]?)
a=$((o % 100000))
if [ "$g" != "$o" ] && { [ "$a" -lt 10000 ] || [ "$a" -gt 19999 ] || [ "$g" != $((o + 10000)) ]; }; then
[ "$t" = 1 ] || no 74
fi;;
esac
if [ "$t" = 1 ]; then
f=$(stat -c %u -- "$n") || no 76
[ "$f" = 0 ] || [ "$f" = "$o" ] || no 74
fi
if [ "$o" = 0 ]; then
sh -c "$3" sh "$n" "$k" "$5" "$6" < "$2"
else
su "$o" sh -c "$3" sh "$n" "$k" "$5" "$6" < "$2"
fi"#
);
/// `$1` with its parent folder made canonical (`cd -P`, `pwd -P`) and its
/// base name kept exactly as given, then the marker `$2`. The last name is
/// never followed: a link there stays a link, so the facts step sees it and
/// refuses it. Nothing (no marker) when the parent can't be entered or the
/// name is empty, `.` or `..`.
pub(crate) const RESOLVE_SCRIPT: &str = r#"d=${1%/*}; [ -n "$d" ] || d=/
n=${1##*/}
case $n in ''|.|..) exit 1;; esac
cd -P -- "$d" 2>/dev/null || exit 1
p=$(pwd -P) || exit 1
[ "$p" = / ] && p=
printf '%s/%s\n%s' "$p" "$n" "$2""#;
/// Removes the staging folder `$1`, then prints the marker `$2`.
pub(crate) const RM_SCRIPT: &str = r#"rm -rf -- "$1"; printf %s "$2""#;
/// Removes an app's leftover staging folders in its cache folder `$1`
/// (`run-as`), then prints the marker `$2`. Only a folder untouched for
/// over an hour (`-mmin +60`) goes: two saves of one app may run at once
/// (the write slot is per file). A live save's folder is kept fresh: it is
/// made, and its file written, within one step's time limit (at most
/// 240 s); a staging in chunks touches its folder (and the restore's other
/// live folders) after each chunk, and a restore touches its staged parts'
/// folders after each part (`dbstage::APPEND_SCRIPT`, `touch_staging`).
pub(crate) const CACHE_SWEEP_SCRIPT: &str = r#"for d in "$1"/aemu-edit-*; do
[ -n "$(find "$d" -maxdepth 0 -mmin +60 2>/dev/null)" ] && rm -rf -- "$d"
done; printf %s "$2""#;
/// The device-up sweep of the leftover staging folders in
/// `/data/local/tmp`, by the same age rule as [`CACHE_SWEEP_SCRIPT`] (a
/// sweep that failed runs again later, while other saves of the device may
/// run), and of Upload's `aemu-upload-` folders after a day untouched (they
/// are touched only at their handover, a push may run long, and the copy's
/// limit is at most 12 hours; fix round 1, m-3), and of the UI dump's
/// `aemu-ui-<hex>.xml` files a cut-off "Inspect screen" left (F14), after
/// ten minutes untouched (a dump's limit is 30 s); prints the marker `$1`.
pub(crate) const SWEEP_SCRIPT: &str = r#"for d in /data/local/tmp/aemu-edit-*; do
[ -n "$(find "$d" -maxdepth 0 -mmin +60 2>/dev/null)" ] && rm -rf -- "$d"
done
for d in /data/local/tmp/aemu-upload-*; do
[ -n "$(find "$d" -maxdepth 0 -mmin +1440 2>/dev/null)" ] && rm -rf -- "$d"
done
for f in /data/local/tmp/aemu-ui-*.xml; do
[ -n "$(find "$f" -maxdepth 0 -mmin +10 2>/dev/null)" ] && rm -f -- "$f"
done; printf %s "$1""#;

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
pub(crate) struct WriteSlot((String, String));

impl WriteSlot {
    pub(crate) fn take(device: &str, path: &str) -> Option<WriteSlot> {
        let mut set = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (device.to_owned(), path.to_owned());
        set.get_or_insert_with(HashSet::new)
            .insert(key.clone())
            .then(|| WriteSlot(key))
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
pub(crate) fn plain_path(path: &str) -> bool {
    validate_remote_path(path).is_ok() && !path.chars().any(char::is_control)
}

/// Shared storage (`/sdcard`, `/storage/...`, `/mnt/sdcard`, `/mnt/user/...`),
/// saved as the shell user on every device, never as root: it is served by
/// FUSE (or sdcardfs), where no one can make a link. Not a path with an
/// empty, `.` or `..` part (`/sdcard/../data/...` would leave it), and not
/// `Android/data` or `Android/obb` in any case: those are bind-mounted from
/// the app folders on ext4, where an app can make links. Every change there
/// (the save, Restore, Upload, Delete, Rename, New file and folder, Paste)
/// runs as the shell user (see `DataAccess::for_change`).
pub(crate) fn shared_storage(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return false;
    }
    let under = matches!(
        parts.as_slice(),
        ["sdcard", ..] | ["storage", ..] | ["mnt", "sdcard", ..] | ["mnt", "user", ..]
    );
    under && !app_owned(&parts)
}

/// Whether a path's `parts` lie below `Android/data/` or `Android/obb/`
/// (any case) right at a volume's root (`sdcard`, `storage/emulated/<n>`,
/// `storage/self/primary`, `data/media/<n>`, `storage/<volume id>`):
/// bind-mounted app folders on ext4, which stay root's. Never those folders
/// themselves, nor an `Android/data` deeper down (fix round 2), as the
/// device's guard reads it (`aemu_adb::root_shared_fn`).
pub(crate) fn app_owned(parts: &[&str]) -> bool {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let volume_id =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let rest: &[&str] = match parts {
        ["sdcard", rest @ ..] | ["storage", "self", "primary", rest @ ..] => rest,
        ["storage", "emulated", n, rest @ ..] | ["data", "media", n, rest @ ..] if number(n) => {
            rest
        }
        ["storage", v, rest @ ..] if *v != "emulated" && *v != "self" && volume_id(v) => rest,
        _ => return false,
    };
    matches!(rest, [a, b, _, ..] if a.eq_ignore_ascii_case("android")
        && (b.eq_ignore_ascii_case("data") || b.eq_ignore_ascii_case("obb")))
}

/// Whether only root can save `path` (the viewer's disabled reason), by the
/// route [`save_on`] takes: on a device where adbd runs as root (`root`)
/// every path is tried; without it, shared storage is written as the shell
/// user, an app's private data through `run-as` (which the device refuses
/// for an app that isn't debuggable), and `/data/local/tmp` as the shell
/// user who owns it. Everything else, `Android/data` and `Android/obb`
/// and paths with empty, `.` or `..` parts included, needs root.
pub fn save_needs_root(root: bool, path: &str) -> bool {
    if root || shared_storage(path) {
        return false;
    }
    match super::access::access_kind(false, path) {
        super::access::AccessKind::RunAs(_) => false,
        super::access::AccessKind::Root | super::access::AccessKind::Shell => !in_local_tmp(path),
    }
}

/// Inside `/data/local/tmp` (not the folder itself), with no empty, `.` or
/// `..` part.
fn in_local_tmp(path: &str) -> bool {
    path.strip_prefix("/data/local/tmp/").is_some_and(|rest| {
        rest.split('/')
            .all(|p| !p.is_empty() && p != "." && p != "..")
    })
}

/// Lower-case hex SHA-256.
pub(crate) fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The staging folder for `access`: in the app's own `cache/` for `run-as`
/// (where the app may write), else in `/data/local/tmp`. Returns the
/// folder and, for `run-as`, the cache folder whose leftovers go first.
pub(crate) fn staging_dir(access: &DataAccess) -> (String, Option<String>) {
    let name = format!("{STAGING_PREFIX}{}", fresh_marker());
    match access {
        DataAccess::RunAs(package) => {
            let cache = format!("/data/data/{package}/cache");
            (format!("{cache}/{name}"), Some(cache))
        }
        DataAccess::Root | DataAccess::Shell | DataAccess::ShellUser => {
            (format!("{TMP_STAGING_ROOT}/{name}"), None)
        }
    }
}

/// How one device step ended.
pub(crate) enum Step {
    /// The marker came: what came before it.
    Done(Vec<u8>),
    /// The command ran but failed: its output (an error text).
    Refused(Vec<u8>),
    /// adb failed.
    Adb(aemu_adb::AdbError),
}

/// Runs `words` (a script and its arguments; the marker last) as `access`
/// through `exec-out`.
pub(crate) async fn step(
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
pub(crate) fn step_error(s: Step) -> String {
    match s {
        Step::Done(_) => String::new(),
        Step::Refused(out) => error_line(&out),
        Step::Adb(e) => e.to_string(),
    }
}

/// The SHA-256 of `path` on the device (a regular file, no link).
pub(crate) async fn device_sha(
    t: &Target,
    access: &DataAccess,
    path: &str,
) -> Result<String, String> {
    let marker = fresh_marker();
    let words = ["sh", "-c", SHA_SCRIPT, "sh", path, marker.as_str()];
    match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, HASH_TIMEOUT).await {
        Step::Done(body) => parse_hash("sha256sum", &body, 64),
        other => Err(step_error(other)),
    }
}

/// The staging folder on the device; removed by [`Staging::remove`], or,
/// when dropped before that (the save was aborted), by a spawned removal.
pub(crate) struct Staging {
    adb: Adb,
    serial: String,
    access: DataAccess,
    dir: String,
    armed: bool,
}

impl Staging {
    /// The staging folder `dir` on `t`, reached as `access`, armed: it is
    /// removed when this is dropped unless [`Staging::remove`] ran.
    pub(crate) fn new(t: &Target, access: &DataAccess, dir: &str) -> Staging {
        Staging {
            adb: t.adb.clone(),
            serial: t.serial.clone(),
            access: access.clone(),
            dir: dir.to_owned(),
            armed: true,
        }
    }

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
    pub(crate) async fn remove(mut self) {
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
    // Database files and their companions are written only by the Database
    // save, which stops the app and handles the journal.
    if is_database_file(&req.path, &req.bytes) {
        return a.refused(DB_EDIT_ELSEWHERE, "");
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
    // Shared storage as the shell user: where adbd runs as root, every step
    // drops to it through `su 2000` behind the uid guard (a failed drop
    // fails the step; nothing falls back to root).
    let access = DataAccess::for_change(t, &req.path);
    // As root, every step works on the real path: the parent resolved once
    // here (`/data/user/0` is a link), the base name as opened, so a link
    // there is still refused below. The answer and the backup keep the
    // path the user opened.
    if let Some(why) = DataAccess::change_refusal(t, &req.path) {
        return a.refused(why, "");
    }
    let real = match access {
        DataAccess::Root => match resolve(t, &req.path).await {
            // Root never writes shared storage: a link that leads there is
            // refused before anything is read (the device checks again).
            Ok(real) if shared_storage(&real) || super::access::media_backing(&real) => {
                return a.refused(SHARED_AS_ROOT, "");
            }
            Ok(real) => real,
            Err((next_step, details)) => return a.refused(next_step, details),
        },
        DataAccess::Shell | DataAccess::ShellUser | DataAccess::RunAs(_) => req.path.clone(),
    };
    let path = real.as_str();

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
    // What is on the device now may have become a database since it was
    // opened: its first bytes, read before anything else is done.
    match read_head(t, &access, path).await {
        Ok(head) if is_database_file(&req.path, &head) => {
            return a.refused(DB_EDIT_ELSEWHERE, "");
        }
        Ok(_) => {}
        Err(details) => {
            return a.refused(
                "The file couldn't be read on the device, so nothing was written. Try again in a moment.",
                details,
            );
        }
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
            req.path.clone(),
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

/// `path` with its parent folder made canonical on the device (as root) and
/// its base name kept (see [`RESOLVE_SCRIPT`]); the error is the next step
/// and details. Only a plain absolute path is taken.
async fn resolve(t: &Target, path: &str) -> Result<String, (&'static str, String)> {
    let marker = fresh_marker();
    let words = ["sh", "-c", RESOLVE_SCRIPT, "sh", path, marker.as_str()];
    match step(
        t,
        &DataAccess::Root,
        &words,
        &marker,
        SMALL_OUTPUT_CAP,
        SMALL_TIMEOUT,
    )
    .await
    {
        Step::Done(body) => {
            let text = String::from_utf8(body).unwrap_or_default();
            let real = text.strip_suffix('\n').unwrap_or(&text);
            if plain_path(real) {
                Ok(real.to_owned())
            } else {
                Err((
                    "The file's real path on the device couldn't be read. Open it by its real path and save again.",
                    String::new(),
                ))
            }
        }
        other @ Step::Refused(_) => Err((
            "The device couldn't find that file. Check that it still exists.",
            step_error(other),
        )),
        other => Err(("Try again in a moment.", step_error(other))),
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

/// The first 16 bytes of the file (the length of a SQLite magic).
async fn read_head(t: &Target, access: &DataAccess, path: &str) -> Result<Vec<u8>, String> {
    let marker = fresh_marker();
    let words = file_head_args(path, "16", &marker);
    match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(mut bytes) => {
            bytes.truncate(16);
            Ok(bytes)
        }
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
        DataAccess::Shell | DataAccess::ShellUser | DataAccess::RunAs(_) => WRITE_SCRIPT,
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
        // No `$5` or `$6`: the inner script's `$3` and `$4` are empty.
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
        "75" => {
            return Err(a.refused_boxed(
                "A folder on the file's path changed while saving; nothing was written. Open the file again, then save.",
                "",
            ));
        }
        "76" => {
            return Err(a.refused_boxed(
                "The folder's owner or permissions couldn't be read on the device, so nothing was written. Try again in a moment.",
                "",
            ));
        }
        "77" => {
            return Err(a.refused_boxed(
                "This file belongs to another user than its folder, so it can't be saved safely",
                "",
            ));
        }
        "82" => return Err(a.refused_boxed(SHARED_AS_ROOT, "")),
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

/// Why Restore (and Compare) of the text path refuse a database backup.
pub const DATABASE_BACKUP_ELSEWHERE: &str =
    "This is a database backup: restore it from the Database view.";

/// Why the text and hex save refuse a database file or its companion.
pub const DB_EDIT_ELSEWHERE: &str =
    "Databases are edited in the Database view, which stops the app and handles its journal.";

/// Why a backup can't be read here.
enum BackupError {
    /// Not a backup of that path on that device (any more).
    Gone,
    /// A database record: the Database view restores it.
    Database,
    Unreadable(std::io::Error),
}

/// Why a backup couldn't be read: gone (not a backup of that path on that
/// device), a database record, or unreadable.
fn backup_error(e: BackupError) -> UserError {
    match e {
        BackupError::Gone => uerr(
            "That backup isn't there any more",
            "Choose another backup of this file.",
            "",
        ),
        BackupError::Database => uerr(
            "That backup can't be used here",
            DATABASE_BACKUP_ELSEWHERE,
            "",
        ),
        BackupError::Unreadable(e) => uerr(
            "That backup couldn't be read",
            "It may be damaged. Choose another backup of this file.",
            e.kind().to_string(),
        ),
    }
}

/// Backup `id`'s bytes, only when it is a text backup of `path` on
/// `device` (a database record is refused before anything is read).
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
        match s.list(&d, &p).iter().find(|b| b.id == wanted) {
            None => return Err(BackupError::Gone),
            Some(b) if b.is_database() => return Err(BackupError::Database),
            Some(_) => {}
        }
        s.read(&d, &wanted).map_err(BackupError::Unreadable)
    })
    .await
    .unwrap_or_else(|_| {
        Err(BackupError::Unreadable(std::io::Error::other(
            "the read stopped",
        )))
    })
    .map_err(backup_error)
}

/// Writes backup `id` of `path` back to the device: what is there now is
/// backed up first, and the write is a save with Overwrite anyway. Only a
/// backup taken of `path` on `device` is used. The newest backup of each
/// path in `pinned` (and of `path`) is never pruned.
pub(crate) async fn restore_on(
    t: &Target,
    store: &BackupStore,
    device: &str,
    path: &str,
    id: &BackupId,
    request: u64,
    pinned: &[String],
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
    // The files open in viewers, and always this one.
    let mut pinned = pinned.to_vec();
    if !pinned.iter().any(|p| p == path) {
        pinned.push(path.to_owned());
    }
    let req = SaveRequest {
        path: path.to_owned(),
        bytes: bytes.into(),
        opened_sha256: String::new(),
        overwrite_changed: true,
        backup: true,
        pinned,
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
    pinned: &[String],
    request: u64,
) -> ToolUpdate {
    let Some(_slot) = WriteSlot::take(id, &path) else {
        return busy(&path, request);
    };
    match target(core, id).await {
        Ok(t) => {
            core.edit_sweeps.ensure_swept(&t, id).await;
            restore_on(&t, &store_of(core), id, &path, &backup, request, pinned).await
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
/// wait for its sweep; a sweep that failed runs again at a later save while
/// others may still run, so it (like the app cache sweep) removes only
/// folders untouched for over an hour.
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
    use crate::tools::is_db_companion;
    use crate::tools::{Target, ToolUpdate};
    use aemu_adb::Adb;
    use aemu_avd::DeviceKind;
    use aemu_testkit::scripts::{AdbRule, scripted_adb};
    use std::path::{Path, PathBuf};

    /// A second take of a held slot is refused without freeing the first
    /// (and without locking the table twice).
    #[test]
    fn a_held_write_slot_refuses_a_second_and_stays_held() {
        let first = WriteSlot::take("slot-test", "/a").unwrap();
        assert!(WriteSlot::take("slot-test", "/a").is_none());
        assert!(WriteSlot::take("slot-test", "/a").is_none(), "still held");
        drop(first);
        assert!(WriteSlot::take("slot-test", "/a").is_some());
    }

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
        /// What `readlink -f` answers (default: the path as asked).
        resolved: Option<String>,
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
                resolved: None,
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
        let resolve = format!(
            r#"{last}; eval "p=\${{$(($# - 1))}}"; r='{}'; printf '%s\n%s' "${{r:-$p}}" "$m""#,
            f.resolved.clone().unwrap_or_default()
        );
        vec![
            AdbRule::ok("*exec-in*", "").then(&format!("cat > '{d}/staged.bin'")),
            AdbRule::ok("*r=70*", "").then(&format!(
                r#"{last}; case {w} in 0|72) : > '{d}/written';; esac; printf '%s %s' {w} "$m""#,
                w = f.write
            )),
            AdbRule::ok("*\"pwd -P\"*", "").then(&resolve),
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
                } else if c.contains("pwd -P") {
                    "resolve"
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
                "resolve", "facts", "read", "sha", "read", "mkdir", "exec-in", "sha", "write",
                "sha", "rm"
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

    const MAGIC: &[u8] = b"SQLite format 3\0rest of the file";

    fn assert_db_refused(r: &Run) {
        let (error, touched) = failed(&r.update);
        assert!(!touched);
        assert_eq!(error.next_step, DB_EDIT_ELSEWHERE);
        assert!(
            !r.kinds
                .iter()
                .any(|k| matches!(*k, "mkdir" | "exec-in" | "write" | "sweep" | "rm")),
            "no staging or write: {:?}",
            r.kinds
        );
    }

    #[tokio::test]
    async fn text_save_refuses_sqlite_bytes() {
        let r = run_save(Fake::default(), request(MAGIC, true), DeviceKind::Research).await;
        assert_db_refused(&r);
        assert!(r.store.list(DEVICE, FILE).is_empty(), "no backup");
        assert_eq!(
            DB_EDIT_ELSEWHERE,
            "Databases are edited in the Database view, which stops the app and handles its journal."
        );
    }

    #[tokio::test]
    async fn text_save_refuses_a_device_file_that_became_sqlite() {
        let f = Fake {
            current: MAGIC.to_vec(),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        assert_db_refused(&r);
        assert_eq!(r.kinds, ["resolve", "facts", "read"]);
        assert!(r.store.list(DEVICE, FILE).is_empty(), "no backup");
    }

    #[tokio::test]
    async fn text_save_refuses_companions() {
        for name in ["a.db-wal", "a.db-shm", "a.db-journal"] {
            let mut req = request(NEW, true);
            req.path = format!("/data/data/com.x/databases/{name}");
            let dir = tempfile::tempdir().unwrap();
            let rules = rules(dir.path(), &Fake::default(), &req.bytes);
            let (t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
            let store = BackupStore::new(dir.path().join("backups"));
            let u = save_on(&t, &store, DEVICE, req.clone()).await;
            let ToolUpdate::SaveFailed { error, touched, .. } = u else {
                panic!("expected SaveFailed for {name}");
            };
            assert!(!touched);
            assert_eq!(error.next_step, DB_EDIT_ELSEWHERE, "{name}");
            assert!(kinds(&log).is_empty(), "{name}: nothing reached the device");
        }
        assert!(is_db_companion("/x/a.db-wal") && !is_db_companion("/x/a.db"));
        assert!(is_database_file("/x/a.bin", b"SQLite format 3\0"));
        assert!(!is_database_file("/x/a.bin", b"SQLite format 3"));
    }

    #[tokio::test]
    async fn no_backup_when_not_first_write() {
        let r = run_save(Fake::default(), request(NEW, false), DeviceKind::Research).await;
        assert_eq!(
            r.kinds,
            [
                "resolve", "facts", "read", "sha", "mkdir", "exec-in", "sha", "write", "sha", "rm"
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
        assert_eq!(
            r.kinds,
            ["resolve", "facts", "read", "sha"],
            "nothing written"
        );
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
                "resolve", "facts", "read", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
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
        assert_eq!(r.kinds, ["resolve", "facts"]);
        // Not regular (a folder) is refused too.
        let f = Fake {
            stat: "4096/directory/771/u0_a1/u0_a1/1700000000".to_owned(),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched);
        assert!(e.next_step.contains("regular file"), "{e:?}");
        assert_eq!(r.kinds, ["resolve", "facts"]);
    }

    /// Runs [`RESOLVE_SCRIPT`] on the host for `path`; its output.
    fn run_resolve(path: &Path) -> String {
        let out = std::process::Command::new("sh")
            .args(["-c", RESOLVE_SCRIPT, "sh", path.to_str().unwrap(), "MK"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    /// A link at the opened name is never resolved to its target: the
    /// resolve keeps the name, so the facts see the link and the save is
    /// refused with its target, nothing written as root into it.
    #[tokio::test]
    async fn link_at_final_name_is_refused_not_resolved() {
        let t = tree();
        let target = t.root.join("root-owned.conf");
        std::fs::write(&target, OLD).unwrap();
        std::fs::remove_file(&t.file).unwrap();
        std::os::unix::fs::symlink(&target, &t.file).unwrap();
        assert_eq!(run_resolve(&t.file), format!("{}\nMK", t.file.display()));
        assert!(!RESOLVE_SCRIPT.contains("readlink"));

        let f = Fake {
            stat: "20/symbolic link/777/u0_a1/u0_a1/1700000000".to_owned(),
            target: "/system/etc/hosts".to_owned(),
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched);
        assert_eq!(
            e.next_step,
            "This is a link to /system/etc/hosts; open the target to edit it"
        );
        assert_eq!(r.kinds, ["resolve", "facts"]);
        let resolve_call = r.log.split("-P\n5137\n").find(|c| !c.is_empty()).unwrap();
        assert!(!resolve_call.contains("readlink -f"), "{resolve_call}");
    }

    /// The parent's links are resolved (`/data/user/0` → `/data/data`), the
    /// base name is kept as opened, even when it is a link itself.
    #[test]
    fn parent_alias_resolved_base_name_kept() {
        let t = tree();
        let alias = t.root.join("alias");
        std::os::unix::fs::symlink(&t.sub, &alias).unwrap();
        assert_eq!(
            run_resolve(&alias.join("a.xml")),
            format!("{}\nMK", t.file.display())
        );
        std::os::unix::fs::symlink(&t.staged, t.sub.join("l.xml")).unwrap();
        assert_eq!(
            run_resolve(&alias.join("l.xml")),
            format!("{}\nMK", t.sub.join("l.xml").display())
        );
        // A file at the top folder.
        assert_eq!(run_resolve(Path::new("/x.conf")), "/x.conf\nMK");
        // A parent that isn't there: no answer.
        assert_eq!(run_resolve(&t.root.join("none/a.xml")), "");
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
            [
                "resolve", "facts", "read", "sha", "read", "mkdir", "exec-in", "sha", "rm"
            ]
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
                "resolve", "facts", "read", "sha", "read", "mkdir", "exec-in", "sha", "write",
                "sha", "rm"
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
                "facts", "read", "sha", "read", "sweep", "mkdir", "exec-in", "sha", "write", "sha",
                "rm"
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
        let sweep = calls[4];
        assert!(sweep.contains("'/data/data/com.x/cache'"), "{sweep}");
        let staging = |c: &str| -> String {
            let at = c
                .find("/data/data/com.x/cache/aemu-edit-")
                .expect("staging path");
            c[at..at + "/data/data/com.x/cache/aemu-edit-".len() + 16].to_owned()
        };
        let made = staging(calls[5]);
        let hex = &made["/data/data/com.x/cache/aemu-edit-".len()..];
        assert_eq!(hex.len(), 16);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{hex}");
        assert_eq!(staging(calls[10]), made, "the same folder is removed");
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
        let u = restore_on(&t, &store, DEVICE, FILE, &kept.id, 9, &[FILE.to_owned()]).await;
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
                "resolve", "facts", "read", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
            ]
        );
        assert_eq!(store.list(DEVICE, FILE).len(), 2);
        // A backup of another file is refused, and nothing runs.
        let other = store.put(DEVICE, "/sdcard/other", OLD, &[]).unwrap().0;
        let before = kinds(&log).len();
        let u = restore_on(&t, &store, DEVICE, FILE, &other.id, 10, &[]).await;
        let ToolUpdate::SaveFailed { touched, .. } = u else {
            panic!("expected SaveFailed, got {u:?}");
        };
        assert!(!touched);
        assert_eq!(kinds(&log).len(), before);
    }

    /// Restore and Compare of a database record (the text path) are refused
    /// with a plain reason, before anything reaches the device.
    #[tokio::test]
    async fn text_restore_of_a_database_record_is_refused() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let store = BackupStore::new(dir.path().join("backups"));
        let draft = store.begin_database(DEVICE, FILE).unwrap();
        aemu_platform::create_owner_only_file(draft.part_file(crate::DbPart::Main))
            .unwrap()
            .write_all(OLD)
            .unwrap();
        let (rec, _) = draft.commit(&[crate::DbPart::Main], &[]).unwrap();
        let rules = rules(dir.path(), &Fake::default(), OLD);
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let u = restore_on(&t, &store, DEVICE, FILE, &rec.id, 9, &[]).await;
        match &u {
            ToolUpdate::SaveFailed {
                request,
                error,
                touched,
                ..
            } => {
                assert_eq!(*request, 9);
                assert!(!touched);
                assert_eq!(error.next_step, DATABASE_BACKUP_ELSEWHERE);
            }
            other => panic!("expected SaveFailed, got {other:?}"),
        }
        assert!(kinds(&log).is_empty(), "nothing reached the device");
        assert_eq!(
            DATABASE_BACKUP_ELSEWHERE,
            "This is a database backup: restore it from the Database view."
        );
        // Compare's read says the same.
        let e = backup_bytes(&store, DEVICE, FILE, &rec.id)
            .await
            .unwrap_err();
        assert_eq!(e.next_step, DATABASE_BACKUP_ELSEWHERE);
        assert_eq!(store.list(DEVICE, FILE).len(), 1, "no backup was taken");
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
                "sweep", "resolve", "facts", "read", "sha", "mkdir", "exec-in", "sha", "write",
                "sha", "rm"
            ]
        );
        let text = log_text(&log);
        assert!(
            text.contains("for d in /data/local/tmp/aemu-edit-*"),
            "{text}"
        );
        assert!(SWEEP_SCRIPT.contains("/data/local/tmp/aemu-edit-*"));
        let minutes = "-mmin +60";
        assert!(SWEEP_SCRIPT.contains(minutes) && CACHE_SWEEP_SCRIPT.contains(minutes));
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
            run_write(WRITE_SCRIPT, file, staged, None, "").0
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

    /// One folder for the stand-in `stat`: its path, owner, group and mode.
    type Folder<'a> = (&'a Path, &'a str, &'a str, &'a str);

    /// Runs a write script (`$1` file, `$2` staging copy, `$3` the in-place
    /// script, `$4` the marker `MK`) with the host's shell. With
    /// `Some(folders)`, `stat` is a stand-in (macOS has no `stat -c`) that
    /// answers `<uid> <gid> <mode>` for the folder it is run in (`.`, read
    /// with `pwd -P`) from `folders`, and `0 0 755` (root, safe) for any
    /// other; `su` is one that records its arguments, runs `su_before`,
    /// then runs the rest. Returns the output and what `su` was given
    /// (empty when it didn't run). Paths must be canonical.
    fn run_write(
        script: &str,
        file: &Path,
        staged: &Path,
        folders: Option<&[Folder<'_>]>,
        su_before: &str,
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
                .map(|(p, u, g, m)| format!("{}|{u}|{g}|{m}\n", p.display()))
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
                    "h=$(pwd -P)\nif [ \"$2\" = '%u' ]; then [ \"$3\" = -- ] || exit 1; key=\"$h/${{4#./}}\"\nelse [ \"$2\" = '%u %g %a' ] && [ \"$4\" = . ] || exit 1; key=$h; fi\nwhile IFS='|' read -r p u g m; do [ \"$p\" = \"$key\" ] && {{ if [ \"$2\" = '%u' ]; then echo \"$u\"; else printf '%s %s %s\\n' \"$u\" \"$g\" \"$m\"; fi; exit 0; }}; done < '{}'\nif [ \"$2\" = '%u' ]; then echo 0; else echo '0 0 755'; fi",
                    table.display()
                ),
            );
            stub(
                "su",
                &format!(
                    "printf '%s\\n' \"$*\" > '{}'\n{su_before}\nshift; exec \"$@\"",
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

    fn root_write(t: &Tree, file: &Path, folders: &[Folder<'_>]) -> (String, String) {
        run_write(ROOT_WRITE_SCRIPT, file, &t.staged, Some(folders), "")
    }

    /// As root, the write in a folder an app owns runs as that app (`su
    /// <uid>`), from inside the folder, on `./<name>`.
    #[test]
    fn root_write_in_app_folder_runs_as_folder_owner() {
        let t = tree();
        let (out, su) = root_write(&t, &t.file, &[(&t.sub, "10123", "10123", "771")]);
        assert_eq!(out, "0 MK");
        assert!(su.starts_with("10123 sh -c "), "{su}");
        assert!(su.contains(" ./a.xml MK"), "{su}");
        assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
        assert!(ROOT_WRITE_SCRIPT.contains(r#"su "$o" sh -c "$3""#));
        assert!(ROOT_WRITE_SCRIPT.contains("readlink -f"));
        assert!(ROOT_WRITE_SCRIPT.contains("cd -P"));
    }

    /// Once the script holds the parent folder (`cd -P`, checked with
    /// `pwd -P`), only the parent decides: a higher folder an app owns
    /// can't redirect the write any more, so root writes in a root folder.
    #[test]
    fn only_the_pinned_parent_decides_the_writer() {
        let t = tree();
        let folders: &[Folder<'_>] =
            &[(&t.app, "10123", "10123", "771"), (&t.sub, "0", "0", "755")];
        let (out, su) = root_write(&t, &t.file, folders);
        assert_eq!(out, "0 MK");
        assert_eq!(su, "");
        assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
    }

    #[test]
    fn all_root_only_ancestors_write_as_root() {
        let t = tree();
        let (out, su) = root_write(&t, &t.file, &[]);
        assert_eq!(out, "0 MK");
        assert_eq!(su, "", "no su when root owns the folder");
        assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
    }

    /// A path that isn't canonical at write time (a link in it, `.`, `..`
    /// or `//`) has its own code, 75, and nothing is written.
    #[test]
    fn non_canonical_path_refused() {
        let t = tree();
        let link = t.root.join("link");
        std::os::unix::fs::symlink(&t.app, &link).unwrap();
        let through_link = link.join("sub").join("a.xml");
        let dotted = PathBuf::from(format!("{}/./a.xml", t.sub.display()));
        let doubled = PathBuf::from(format!("{}//a.xml", t.sub.display()));
        let up = PathBuf::from(format!("{}/../sub/a.xml", t.sub.display()));
        for p in [&through_link, &dotted, &doubled, &up] {
            let (out, su) = root_write(&t, p, &[]);
            assert_eq!(out, "75 MK", "{}", p.display());
            assert_eq!(su, "");
        }
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD, "untouched");
    }

    /// The host resolved the path; then the parent folder was replaced by
    /// a link to another folder holding a file of the same name. The
    /// script sees the path is no longer canonical: 75, neither written.
    #[test]
    fn parent_swapped_after_resolve_refused() {
        let t = tree();
        let other = t.root.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("a.xml"), OLD).unwrap();
        std::fs::rename(&t.sub, t.app.join("sub.moved")).unwrap();
        std::os::unix::fs::symlink(&other, &t.sub).unwrap();
        let (out, su) = root_write(&t, &t.file, &[]);
        assert_eq!(out, "75 MK");
        assert_eq!(su, "");
        assert_eq!(std::fs::read(other.join("a.xml")).unwrap(), OLD);
        assert_eq!(std::fs::read(t.app.join("sub.moved/a.xml")).unwrap(), OLD);
    }

    /// The `cd -P` pin: the parent is swapped for a link after every check
    /// (inside `su`, just before the write). The write still lands in the
    /// folder that was checked, never in the link's target.
    #[test]
    fn cd_pin_holds_the_parent_through_a_swap() {
        let t = tree();
        let other = t.root.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("a.xml"), OLD).unwrap();
        let moved = t.app.join("sub.moved");
        let swap = format!(
            "mv '{}' '{}' && ln -s '{}' '{}'",
            t.sub.display(),
            moved.display(),
            other.display(),
            t.sub.display()
        );
        let folders: &[Folder<'_>] = &[(&t.sub, "10123", "10123", "771")];
        let (out, su) = run_write(ROOT_WRITE_SCRIPT, &t.file, &t.staged, Some(folders), &swap);
        assert!(su.starts_with("10123 "), "{su}");
        assert_eq!(out, "0 MK");
        assert_eq!(
            std::fs::read(other.join("a.xml")).unwrap(),
            OLD,
            "not redirected"
        );
        assert_eq!(
            std::fs::read(moved.join("a.xml")).unwrap(),
            NEW,
            "written where checked"
        );
    }

    /// A parent whose entries someone other than root or the writer could
    /// change is refused (74): writable by others, or by a group that isn't
    /// the owner's own (or an app's cache group), without the sticky bit.
    #[test]
    fn group_writable_non_sticky_parent_refused() {
        let t = tree();
        for (u, g, m) in [
            ("0", "1015", "770"),
            ("0", "1015", "775"),
            ("0", "0", "757"),
            ("0", "0", "777"),
            ("10123", "1015", "771"),
            ("10123", "10123", "777"),
            ("10123", "10123", "2777"),
            ("0", "10000", "770"),
        ] {
            let (out, su) = root_write(&t, &t.file, &[(&t.sub, u, g, m)]);
            assert_eq!(out, "74 MK", "{u} {g} {m}");
            assert_eq!(su, "", "{u} {g} {m}");
            assert_eq!(
                std::fs::read(&t.file).unwrap(),
                OLD,
                "untouched for {u} {g} {m}"
            );
        }
        // Allowed: the owner's own group, an app's cache group, root's
        // group, and a sticky folder (others can't replace our entry).
        for (u, g, m, by_su) in [
            ("10123", "10123", "771", true),
            ("10123", "20123", "771", true),
            ("0", "0", "770", false),
            ("0", "1015", "1777", false),
            ("2000", "2000", "771", true),
        ] {
            std::fs::write(&t.file, OLD).unwrap();
            let (out, su) = root_write(&t, &t.file, &[(&t.sub, u, g, m)]);
            assert_eq!(out, "0 MK", "{u} {g} {m}");
            assert_eq!(!su.is_empty(), by_su, "{u} {g} {m}: {su}");
            assert_eq!(std::fs::read(&t.file).unwrap(), NEW);
        }
        // In a sticky folder others may write, the file must be root's or
        // the folder owner's: its owner could rename it away.
        std::fs::write(&t.file, OLD).unwrap();
        let folders: &[Folder<'_>] = &[(&t.sub, "0", "1015", "1777"), (&t.file, "10000", "", "")];
        let (out, su) = root_write(&t, &t.file, folders);
        assert_eq!(out, "74 MK");
        assert_eq!(su, "");
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD);
    }

    /// An owner, group or mode that can't be read is its own code, 76.
    #[test]
    fn root_write_unreadable_owner_or_mode_is_76() {
        let t = tree();
        for (u, g, m) in [
            ("", "0", "755"),
            ("root", "0", "755"),
            ("0", "", "755"),
            ("0", "0", ""),
            ("0", "0", "75"),
            ("0", "0", "9x5"),
        ] {
            let (out, su) = root_write(&t, &t.file, &[(&t.sub, u, g, m)]);
            assert_eq!(out, "76 MK", "{u:?} {g:?} {m:?}");
            assert_eq!(su, "");
        }
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD);
    }

    /// A file the writer can't write (a root file in an app's folder) is
    /// refused before the write: 77, untouched, never "cut".
    #[test]
    fn read_only_file_is_untouched_not_cut() {
        use std::os::unix::fs::PermissionsExt;
        let t = tree();
        std::fs::set_permissions(&t.file, std::fs::Permissions::from_mode(0o444)).unwrap();
        if std::fs::OpenOptions::new()
            .write(true)
            .open(&t.file)
            .is_ok()
        {
            // Running as root: every file is writable, nothing to check.
            return;
        }
        let (out, _) = run_write(WRITE_SCRIPT, &t.file, &t.staged, None, "");
        assert_eq!(out, "77 MK");
        assert_eq!(std::fs::read(&t.file).unwrap(), OLD);
        let (out, su) = root_write(&t, &t.file, &[(&t.sub, "10123", "10123", "771")]);
        assert!(su.starts_with("10123 "), "{su}");
        assert_eq!(out, "77 MK");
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
            !w.contains("readlink -f") && !w.contains("su \"$o\"") && !w.contains("cd -P"),
            "{w}"
        );
        let mut req = request(NEW, true);
        req.path = "/sdcard/a.xml".into();
        let r = run_save(Fake::default(), req, DeviceKind::PlayStore).await;
        let w = write_call(&r);
        assert!(!w.contains("run-as") && !w.contains("readlink -f"), "{w}");
        let r = run_save(Fake::default(), request(NEW, true), DeviceKind::Research).await;
        let w = write_call(&r);
        assert!(w.contains("cd -P") && w.contains("su \"$o\""), "{w}");
    }

    /// The write call of a run.
    fn write_call(r: &Run) -> String {
        r.log
            .split("-P\n5137\n")
            .find(|c| c.contains("r=70"))
            .expect("a write call")
            .to_owned()
    }

    /// Shared storage is saved as the shell user on every device, never as
    /// root: no path resolution, the plain write script, staging in
    /// `/data/local/tmp`.
    #[tokio::test]
    async fn sdcard_save_on_research_uses_shell_access() {
        for path in [
            "/sdcard/notes.txt",
            "/storage/emulated/0/notes.txt",
            "/storage/self/primary/notes.txt",
            "/mnt/user/0/emulated/0/notes.txt",
        ] {
            let mut req = request(NEW, true);
            req.path = path.to_owned();
            let r = run_save(Fake::default(), req, DeviceKind::Research).await;
            match &r.update {
                ToolUpdate::FileSaved { path: p, .. } => assert_eq!(p, path),
                other => panic!("expected FileSaved for {path}, got {other:?}"),
            }
            assert_eq!(
                r.kinds,
                [
                    "facts", "read", "sha", "read", "mkdir", "exec-in", "sha", "write", "sha", "rm"
                ],
                "{path}"
            );
            let w = write_call(&r);
            assert!(!w.contains("cd -P") && !w.contains("su \"$o\""), "{w}");
            assert!(r.log.contains("/data/local/tmp/aemu-edit-"), "{path}");
            // adbd runs as root here: every step drops to the shell user
            // through `su 2000`, behind the guard that checks the uid.
            let calls: Vec<&str> = r
                .log
                .split("-P\n5137\n")
                .filter(|c| !c.is_empty())
                .collect();
            assert_eq!(calls.len(), r.kinds.len());
            for c in calls {
                assert!(
                    c.contains("'su' '2000' 'sh' '-c' '[ \"$(id -u)\" = 2000 ] || exit 125;"),
                    "{path}: {c}"
                );
            }
        }
        assert!(shared_storage("/sdcard"));
        assert!(!shared_storage("/sdcardx/a"));
        assert!(!shared_storage("/data/media/0/a"));
        assert!(!shared_storage("/storagex/a"));
        assert!(!shared_storage("/sdcard/../data/data/com.x/a"));
        assert!(!shared_storage("/sdcard/./a"));
        assert!(!shared_storage("/sdcard//a"));
        assert!(!shared_storage("/sdcard/Android/data/com.x/a"));
        assert!(!shared_storage("/storage/emulated/0/android/OBB/com.x/a"));
        assert!(shared_storage("/sdcard/Android/media/a"));
    }

    /// Runs `script` locally under sh with `args`; its stdout.
    fn sh_out(script: &str, args: &[&str]) -> String {
        let out = std::process::Command::new("sh")
            .args(["-c", script, "sh"])
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Makes the staging folder `name` in `cache` as a save does (the
    /// folder, then its staged copy).
    fn stage_locally(cache: &Path, name: &str) -> PathBuf {
        let dir = cache.join(name);
        assert_eq!(sh_out(MKDIR_SCRIPT, &[dir.to_str().unwrap(), "MK"]), "MK");
        std::fs::write(dir.join(STAGED_NAME), b"staged").unwrap();
        dir
    }

    /// Ages a folder: its modification time `minutes` ago.
    fn age(dir: &Path, minutes: u64) {
        let when = std::time::SystemTime::now() - Duration::from_secs(minutes * 60);
        std::fs::File::open(dir)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    /// Two saves of one app at once (two files, two write slots): the
    /// second's cache sweep leaves the first's live staging folder alone and
    /// removes only a leftover untouched for over an hour (final review).
    #[test]
    fn a_cache_sweep_keeps_another_save_s_live_staging() {
        let cache = tempfile::tempdir().unwrap();
        let first = stage_locally(cache.path(), "aemu-edit-00000000000000a1");
        let leftover = stage_locally(cache.path(), "aemu-edit-00000000000000b2");
        age(&leftover, 61);
        let recent = stage_locally(cache.path(), "aemu-edit-00000000000000c3");
        age(&recent, 30);
        let other = cache.path().join("keep-me");
        std::fs::create_dir(&other).unwrap();
        age(&other, 600);
        // The second save sweeps before making its own folder.
        let out = sh_out(CACHE_SWEEP_SCRIPT, &[cache.path().to_str().unwrap(), "MK"]);
        assert_eq!(out, "MK");
        assert_eq!(std::fs::read(first.join(STAGED_NAME)).unwrap(), b"staged");
        assert!(recent.exists());
        assert!(!leftover.exists(), "an old leftover goes");
        assert!(other.exists(), "only staging folders go");
        let second = stage_locally(cache.path(), "aemu-edit-00000000000000d4");
        assert!(first.exists() && second.exists());
    }

    /// The device-up sweep of `/data/local/tmp` (also run again when an
    /// earlier one failed, while other saves of the device run) keeps a live
    /// staging folder too.
    #[test]
    fn the_device_up_sweep_keeps_a_live_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let script = SWEEP_SCRIPT.replace(TMP_STAGING_ROOT, root.to_str().unwrap());
        assert_ne!(script, SWEEP_SCRIPT);
        let live = stage_locally(&root, "aemu-edit-00000000000000a1");
        let leftover = stage_locally(&root, "aemu-edit-00000000000000b2");
        age(&leftover, 120);
        assert_eq!(sh_out(&script, &["MK"]), "MK");
        assert!(live.join(STAGED_NAME).exists());
        assert!(!leftover.exists());
    }

    /// Fix round 1, m-3: an upload's staging folder (`aemu-upload-<hex>`)
    /// is touched only at its handover, and a push may run long, so the
    /// device-up sweep takes it only after a day untouched (a copy's limit
    /// is at most 12 hours); the hour rule of a save's folder doesn't apply.
    #[test]
    fn the_device_up_sweep_gives_an_upload_s_staging_a_day() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let script = SWEEP_SCRIPT.replace(TMP_STAGING_ROOT, root.to_str().unwrap());
        let pushing = stage_locally(&root, "aemu-upload-00000000000000a1");
        age(&pushing, 5 * 60);
        let leftover = stage_locally(&root, "aemu-upload-00000000000000b2");
        age(&leftover, 25 * 60);
        assert_eq!(sh_out(&script, &["MK"]), "MK");
        assert!(pushing.exists(), "a five-hour push stays");
        assert!(!leftover.exists(), "a day-old leftover goes");
    }

    /// F14: the device-up sweep takes a UI dump file an "Inspect screen"
    /// left (cut off past its cap or time limit) after ten minutes, and
    /// keeps a dump that may still be running.
    #[test]
    fn the_device_up_sweep_takes_old_ui_dumps() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let script = SWEEP_SCRIPT.replace(TMP_STAGING_ROOT, root.to_str().unwrap());
        let running = root.join("aemu-ui-00000000000000a1.xml");
        let leftover = root.join("aemu-ui-00000000000000b2.xml");
        let other = root.join("aemu-other.xml");
        for f in [&running, &leftover, &other] {
            std::fs::write(f, b"<hierarchy/>").unwrap();
        }
        age(&leftover, 11);
        age(&other, 600);
        assert_eq!(sh_out(&script, &["MK"]), "MK");
        assert!(running.exists(), "a dump that may still run stays");
        assert!(!leftover.exists(), "an old dump file goes");
        assert!(other.exists(), "only dump files go");
    }

    /// When `su 2000` can't drop to the shell user (the guard refuses, or
    /// su fails), the save of shared storage on a Research device stops
    /// before anything is written; it never runs as root instead.
    #[tokio::test]
    async fn sdcard_save_on_research_refuses_when_su_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut req = request(NEW, true);
        req.path = "/sdcard/notes.txt".to_owned();
        let mut all = vec![AdbRule::ok("*\"'su' '2000'\"*", "su: uid 2000 not allowed\n").exit(1)];
        all.extend(rules(dir.path(), &Fake::default(), &req.bytes));
        let (t, log) = target_with(dir.path(), &all, DeviceKind::Research);
        let store = BackupStore::new(dir.path().join("backups"));
        let update = save_on(&t, &store, DEVICE, req).await;
        assert!(
            matches!(update, ToolUpdate::SaveFailed { touched: false, .. }),
            "{update:?}"
        );
        let k = kinds(&log);
        assert!(!k.contains(&"write") && !k.contains(&"exec-in"), "{k:?}");
        assert!(!log_text(&log).contains("r=70"));
        // Every call went through su: nothing ran as root.
        for c in log_text(&log).split("-P\n5137\n").filter(|c| !c.is_empty()) {
            assert!(c.contains("'su' '2000'"), "{c}");
        }
    }

    /// A Play Store device's adbd already runs as the shell user: no su.
    #[tokio::test]
    async fn sdcard_save_on_play_store_has_no_su() {
        let mut req = request(NEW, true);
        req.path = "/sdcard/notes.txt".to_owned();
        let r = run_save(Fake::default(), req, DeviceKind::PlayStore).await;
        assert!(
            matches!(r.update, ToolUpdate::FileSaved { .. }),
            "{:?}",
            r.update
        );
        assert!(!r.log.contains("'su'"), "{}", r.log);
    }

    /// On a root device the path is resolved once on the device, first;
    /// every step uses the real path, the answer and the backup keep the
    /// path the user opened.
    #[tokio::test]
    async fn alias_path_is_resolved_before_checks() {
        const ALIAS: &str = "/data/user/0/com.x/shared_prefs/a.xml";
        let f = Fake {
            resolved: Some(FILE.to_owned()),
            ..Fake::default()
        };
        let mut req = request(NEW, true);
        req.path = ALIAS.to_owned();
        let r = run_save(f, req, DeviceKind::Research).await;
        assert_eq!(
            r.kinds,
            [
                "resolve", "facts", "read", "sha", "read", "mkdir", "exec-in", "sha", "write",
                "sha", "rm"
            ]
        );
        match &r.update {
            ToolUpdate::FileSaved { path, backup, .. } => {
                assert_eq!(path, ALIAS);
                assert_eq!(backup.as_ref().expect("backed up").path, ALIAS);
            }
            other => panic!("expected FileSaved, got {other:?}"),
        }
        let calls: Vec<&str> = r
            .log
            .split("-P\n5137\n")
            .filter(|c| !c.is_empty())
            .collect();
        assert!(calls[0].contains(ALIAS), "resolve asks about the alias");
        for c in &calls[1..] {
            assert!(
                !c.contains(ALIAS),
                "only the real path after resolving: {c}"
            );
        }
        for k in [1, 2, 3, 4, 8, 9] {
            assert!(calls[k].contains(&format!("'{FILE}'")), "{}", calls[k]);
        }
        // A resolution that isn't a plain absolute path is refused.
        for bad in ["relative/a", "/a\u{1b}b"] {
            let f = Fake {
                resolved: Some(bad.to_owned()),
                ..Fake::default()
            };
            let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
            let (_, touched) = failed(&r.update);
            assert!(!touched);
            assert_eq!(r.kinds, ["resolve"]);
        }
    }

    /// Fix round 1, I-1: a root save whose path resolves into shared
    /// storage (a link in app data to `/storage/emulated/0`) is refused
    /// before anything is read or written, and the device's own refusal
    /// (82, the backstop in `ROOT_WRITE_SCRIPT`) has its reason.
    #[tokio::test]
    async fn a_root_save_never_writes_shared_storage_through_a_link() {
        for real in ["/storage/emulated/0/a.xml", "/data/media/0/a.xml"] {
            let f = Fake {
                resolved: Some(real.to_owned()),
                ..Fake::default()
            };
            let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
            let (e, touched) = failed(&r.update);
            assert!(!touched, "{real}");
            assert_eq!(e.next_step, SHARED_AS_ROOT, "{real}");
            assert_eq!(r.kinds, ["resolve"], "{real}");
        }
        let f = Fake {
            write: "82",
            ..Fake::default()
        };
        let r = run_save(f, request(NEW, true), DeviceKind::Research).await;
        let (e, touched) = failed(&r.update);
        assert!(!touched);
        assert_eq!(e.next_step, SHARED_AS_ROOT);
        assert!(ROOT_WRITE_SCRIPT.contains("aemu_rs"), "the device backstop");
    }

    /// Fix round 1, I-1: `/data/media/<n>/...` is shared storage's backing
    /// folder; the shell user can't reach it, so a change there on a
    /// Research device is refused with the way round, never run as root.
    /// `Android/data` and `Android/obb` stay root's, as under `/sdcard`.
    #[test]
    fn data_media_is_shared_storage_s_backing_folder() {
        for p in [
            "/data/media/0/Download/a.txt",
            "/data/media/10/x",
            "/data/media/0/Android",
        ] {
            assert!(super::super::access::media_backing(p), "{p}");
        }
        for p in [
            "/data/media/0",
            "/data/media/obb/x",
            "/data/media/0/Android/data/com.x/f",
            "/data/media/0/android/OBB/com.x/f",
            "/data/media/0/../x",
            "/sdcard/x",
        ] {
            assert!(!super::super::access::media_backing(p), "{p}");
        }
    }

    /// Fix round 2: `Android/data` and `Android/obb` count as root's only
    /// right below a volume's root and only below the folder itself, as the
    /// device's guard (`aemu_adb::root_shared_fn`) reads them.
    #[test]
    fn the_android_data_exemption_is_anchored_to_the_volume_root() {
        for p in [
            "/sdcard/Download/Android/data/x",
            "/storage/emulated/0/Download/Android/data/x",
            "/sdcard/Android/data",
            "/storage/emulated/0/Android/DATA",
            "/storage/emulated/0/Android/obb",
            "/sdcard/a/Android/obb/b/c",
        ] {
            assert!(shared_storage(p), "{p}");
        }
        for p in [
            "/sdcard/Android/data/pkg/f",
            "/storage/emulated/0/Android/data/pkg",
            "/storage/emulated/10/android/OBB/pkg/x",
            "/storage/self/primary/Android/data/pkg/f",
            "/storage/1234-ABCD/Android/data/pkg/f",
        ] {
            assert!(!shared_storage(p), "{p}");
        }
        let media = super::super::access::media_backing;
        assert!(media("/data/media/0/Download/Android/data/x"));
        assert!(media("/data/media/0/Android/data"));
        assert!(!media("/data/media/0/Android/data/pkg/f"));
    }

    /// 75, 76 and 77 each have their own reason, none of them the unsafe
    /// folder's, and none is `touched`.
    #[tokio::test]
    async fn write_codes_have_their_own_reasons() {
        let unsafe_text = "The folder can be changed by other apps; saving as root here isn't safe";
        let mut seen = Vec::new();
        for (code, kind) in [
            ("75", DeviceKind::Research),
            ("76", DeviceKind::Research),
            ("77", DeviceKind::Research),
            ("77", DeviceKind::PlayStore),
        ] {
            let f = Fake {
                write: code,
                ..Fake::default()
            };
            let r = run_save(f, request(NEW, true), kind).await;
            let (e, touched) = failed(&r.update);
            assert!(!touched, "{code}");
            assert_ne!(e.next_step, unsafe_text, "{code}");
            seen.push(e.next_step.clone());
        }
        let read_only =
            "This file belongs to another user than its folder, so it can't be saved safely";
        assert_eq!(seen[2], read_only);
        assert_eq!(seen[3], read_only, "the same on a Play Store device");
        assert!(seen[0] != seen[1] && seen[0] != seen[2] && seen[1] != seen[2]);
    }

    /// A restore pins the files open in viewers: their newest backups
    /// aren't pruned by the backup it makes of what it replaces.
    #[tokio::test]
    async fn restore_never_prunes_a_pinned_backup() {
        let dir = tempfile::tempdir().unwrap();
        let store = BackupStore::with_limits(dir.path().join("backups"), 2, u64::MAX);
        let other = store.put(DEVICE, "/sdcard/other", b"x", &[]).unwrap().0;
        let (kept, _) = store.put(DEVICE, FILE, OLD, &[]).unwrap();
        let f = Fake {
            current: NEW.to_vec(),
            ..Fake::default()
        };
        let rules = rules(dir.path(), &f, OLD);
        let (t, _) = target_with(dir.path(), &rules, DeviceKind::Research);
        let pinned = vec![FILE.to_owned(), "/sdcard/other".to_owned()];
        let u = restore_on(&t, &store, DEVICE, FILE, &kept.id, 9, &pinned).await;
        match &u {
            ToolUpdate::FileSaved { pruned, .. } => assert_eq!(*pruned, 1),
            other => panic!("expected FileSaved, got {other:?}"),
        }
        let left = store.list(DEVICE, "/sdcard/other");
        assert_eq!(left.len(), 1, "the pinned file's newest backup stays");
        assert_eq!(left[0].id, other.id);
    }

    /// The viewer's disabled reason agrees with the route a save takes:
    /// without root only shared storage, `/data/local/tmp` (the shell
    /// user's) and an app's private data (`run-as`) can be written.
    #[test]
    fn save_needs_root_follows_the_save_route() {
        for path in [
            "/sdcard/a.txt",
            "/storage/emulated/0/Download/a",
            "/data/local/tmp/a",
            "/data/data/com.x/shared_prefs/a.xml",
            "/data/user/0/com.x/files/a",
        ] {
            assert!(!save_needs_root(false, path), "{path}");
            assert!(!save_needs_root(true, path), "{path}");
        }
        for path in [
            "/system/etc/hosts",
            "/data/system/packages.xml",
            "/sdcard/Android/data/com.x/a",
            "/sdcard/Android/obb/com.x/a",
            "/sdcard/../system/a",
            "/data/local/tmp/../../system/a",
            "/data/local/tmpx/a",
            "/data/local/tmp",
        ] {
            assert!(save_needs_root(false, path), "{path}");
            assert!(!save_needs_root(true, path), "{path}");
        }
    }
}
